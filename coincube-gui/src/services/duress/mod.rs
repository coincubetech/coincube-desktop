//! Duress mode — on-device state model and persistence.
//!
//! The desktop is where duress *happens*. The on-device trust anchor is an
//! atomic local wipe of all Cube data (implemented in later phases); this
//! module holds the durable state that survives that wipe and drives the
//! orchestration.
//!
//! Two files live at the **root** of the Coincube data directory, *outside*
//! the per-network `cubes/` tree, so they survive `wipe::execute_atomic()`:
//!
//!   * [`DURESS_STATE_FILE`] — [`DuressLocalState`], the per-device duress
//!     configuration and live status.
//!   * [`DURESS_QUEUE_FILE`] — the persistent retry queue of
//!     [`PendingActivation`]s (drained by the Phase 4 background loop). This is
//!     the source of truth that guarantees the activation `POST` eventually
//!     fires even if power is pulled mid-activation.
//!
//! Both stores are written atomically (temp file + `fsync` + `rename`) so a
//! crash never leaves a half-written JSON document on disk.

pub mod cipher;
pub mod clear_check;
pub mod decoy;
pub mod drain;
pub mod enroll;
pub mod journal;
pub mod orchestrator;
pub mod queue;
pub mod shred;
pub mod subprocesses;
pub mod wipe;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// UI-facing duress lifecycle events emitted by the orchestrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuressEvent {
    /// Local duress-PIN activation — Cube data was wiped on this device.
    Activated,
}

/// Filename for the persisted [`DuressLocalState`], relative to the Coincube
/// data-directory root.
pub const DURESS_STATE_FILE: &str = ".app-meta.bin";

/// Filename for the persisted activation retry queue, relative to the Coincube
/// data-directory root.
pub const DURESS_QUEUE_FILE: &str = ".sync-queue.bin";

/// Filename for this device's stable enrollment fingerprint, relative to the
/// Coincube data-directory root.
pub const DEVICE_FINGERPRINT_FILE: &str = ".device-id";

/// Pre-Layer-1 overt root filenames, kept private to this module for one-way
/// migration + cleanup via [`migrate_legacy_root_files`].
const LEGACY_DEVICE_KEY_FILE: &str = "duress.key";
const LEGACY_DURESS_STATE_FILE: &str = "duress-state.json";
const LEGACY_DURESS_QUEUE_FILE: &str = "duress-queue.json";
const LEGACY_DEVICE_FINGERPRINT_FILE: &str = "duress-device-fingerprint";
const LEGACY_WIPE_JOURNAL_FILE: &str = "duress-wipe.journal";

/// Dedicated leaf mutex serializing [`migrate_legacy_root_files`] without ever
/// re-entering [`STATE_FILE`] or [`OPERATION`].
static LEGACY_MIGRATION_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Idempotently migrates pre-Layer-1 overt root files (`duress.key`,
/// `duress-state.json`, `duress-queue.json`, `duress-device-fingerprint`,
/// `duress-wipe.journal`) to their neutral Layer 1 dotfiles, removing any
/// leftover overt files so upgraded installs preserve state and leave zero
/// `duress*` / `wipe*` filenames on disk.
///
/// Ordering:
/// 1. `duress.key` → `.app-cache.key` FIRST so the device key is in place for
///    decrypting/sealing all remaining stores.
/// 2. Each remaining `(legacy, current)` pair:
///    - `legacy` present & `current` absent: atomic `rename` (falling back to
///      atomic copy + fsync + unlink across filesystems) + parent-dir fsync.
///    - BOTH present: preserve `current` (newer) and unlink `legacy`.
/// 3. If a legacy wipe journal was migrated and `.app-cache.key` exists, seal
///    any plaintext JSON or legacy TSV content in-place atomically.
pub(crate) fn migrate_legacy_root_files(root: &Path) {
    let _guard = LEGACY_MIGRATION_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    // 1. Key FIRST so all subsequent decrypt/seal operations find it.
    let _ = migrate_one_legacy_file(root, LEGACY_DEVICE_KEY_FILE, cipher::DEVICE_KEY_FILE);

    // 2. Remaining stores.
    let _ = migrate_one_legacy_file(root, LEGACY_DURESS_STATE_FILE, DURESS_STATE_FILE);
    let _ = migrate_one_legacy_file(root, LEGACY_DURESS_QUEUE_FILE, DURESS_QUEUE_FILE);
    let _ = migrate_one_legacy_file(
        root,
        LEGACY_DEVICE_FINGERPRINT_FILE,
        DEVICE_FINGERPRINT_FILE,
    );
    let _ = migrate_one_legacy_file(root, LEGACY_WIPE_JOURNAL_FILE, journal::WIPE_JOURNAL_FILE);

    // 3. Seal a plaintext/TSV journal in-place when a key exists. Run on every
    //    pass, not only right after the rename: a run stopped between the
    //    rename and the seal leaves no legacy file behind, and the next pass
    //    must still seal the neutral file. Cheap when already sealed.
    journal::seal_migrated_journal_if_plaintext(root);
}

/// The file a reader should open for a migrated store: `current_name` once it
/// exists, else `legacy_name` while it still exists because migration could
/// not move it (a read-only data directory, say), else `current_name`.
///
/// A store that could not be migrated is not an absent one: reading the
/// legacy file keeps an active lock or a pending wipe in force.
pub(crate) fn readable_store_path(root: &Path, legacy_name: &str, current_name: &str) -> PathBuf {
    let current = root.join(current_name);
    if current.exists() {
        return current;
    }
    let legacy = root.join(legacy_name);
    if legacy.exists() {
        return legacy;
    }
    current
}

/// If migration renames the selected legacy file before it is opened, read
/// the current file. Permission and format errors must still reach the caller.
fn read_store_bytes(selected: &Path, current: &Path) -> io::Result<Vec<u8>> {
    match std::fs::read(selected) {
        Err(e) if e.kind() == io::ErrorKind::NotFound && selected != current => {
            std::fs::read(current)
        }
        result => result,
    }
}

/// See [`readable_store_path`]; the wipe journal's pair.
pub(crate) fn readable_journal_path(root: &Path) -> PathBuf {
    readable_store_path(root, LEGACY_WIPE_JOURNAL_FILE, journal::WIPE_JOURNAL_FILE)
}

/// Migrates one `(legacy_name, current_name)` root file pair under `root`.
/// Returns `true` when `legacy` was moved into `current` (as opposed to absent
/// or discarded because `current` already existed).
fn migrate_one_legacy_file(root: &Path, legacy_name: &str, current_name: &str) -> bool {
    let legacy = root.join(legacy_name);
    if !legacy.exists() {
        return false;
    }
    let current = root.join(current_name);
    if current.exists() {
        allow_overwrite(&legacy);
        if std::fs::remove_file(&legacy).is_ok() {
            let _ = sync_parent_dir(&legacy);
        }
        return false;
    }
    match std::fs::rename(&legacy, &current) {
        Ok(()) => {
            let _ = sync_parent_dir(&current);
            true
        }
        Err(_) => {
            // Fallback for cross-filesystem moves or platform rename quirks:
            // atomic copy + fsync into `current`, then remove `legacy`.
            if let Ok(bytes) = std::fs::read(&legacy) {
                if write_bytes_atomic(&current, &bytes).is_ok() {
                    allow_overwrite(&legacy);
                    let _ = std::fs::remove_file(&legacy);
                    let _ = sync_parent_dir(&legacy);
                    return true;
                }
            }
            false
        }
    }
}

/// Loads this device's **stable** duress enrollment fingerprint, generating and
/// persisting one (a random UUID) on first use.
///
/// The server keys its per-device duress rows and `this_device_registered`
/// semantics on this value, so it MUST be the same across launches, repeat
/// enrollments, and re-registrations on the same install — a fresh value each
/// time would make the server unable to recognise the same desktop. Persisted
/// at the data-directory root, outside the wiped `cubes/` tree.
pub fn device_fingerprint(coincube_dir: &Path) -> io::Result<String> {
    migrate_legacy_root_files(coincube_dir);
    let path = coincube_dir.join(DEVICE_FINGERPRINT_FILE);
    match std::fs::read_to_string(&path) {
        // Accept only a well-formed UUID. A non-empty-but-corrupt file (e.g. a
        // truncated write from a crash) must NOT be handed to the server as a
        // fingerprint — treat it like "missing" and re-mint.
        Ok(s) if uuid::Uuid::parse_str(s.trim()).is_ok() => Ok(s.trim().to_string()),
        Ok(_) => create_fingerprint(&path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => create_fingerprint(&path),
        Err(e) => Err(e),
    }
}

/// Mints a fresh fingerprint and persists it atomically (temp file created with
/// `0o600` on Unix + `fsync` + `rename`), so a crash mid-write can never leave
/// a truncated id at the final path — a reader sees either the old file or the
/// complete new one.
fn create_fingerprint(path: &Path) -> io::Result<String> {
    let fp = uuid::Uuid::new_v4().to_string();
    write_bytes_atomic(path, fp.as_bytes())?;
    Ok(fp)
}

/// This desktop's persisted duress configuration and live status.
///
/// `duress_code` is **this desktop's own** ~128-bit code, generated locally
/// with a CSPRNG and stored encrypted at rest with a key separate from the Cube
/// key (the encryption layer is added in Phase 3). The server holds only the
/// argon2id hash, on a per-device row; the plaintext never leaves this desktop
/// and the user never sees it. Other desktops on the same account each generate
/// their own independent code.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuressLocalState {
    /// Whether duress is enrolled for this account from this desktop's view.
    pub enrolled: bool,
    /// Whether duress is currently active (locks the app into the cryptic
    /// screen).
    pub active: bool,
    /// When the account can be cleared with the all-clear passphrase. Only the
    /// recovery flow on a *trusted device* ever renders this to the user.
    #[serde(default)]
    pub unlock_at: Option<DateTime<Utc>>,
    /// Timestamp of the last local activation attempt (diagnostic only).
    #[serde(default)]
    pub last_activation_attempt: Option<DateTime<Utc>>,
    /// The in-flight activation, mirrored from the retry queue for quick
    /// inspection. The queue file is the durable source of truth.
    #[serde(default)]
    pub pending_activation: Option<PendingActivation>,
    /// This desktop's own duress code (encrypted at rest in Phase 3).
    #[serde(default)]
    pub duress_code: Option<String>,
    /// Connect acknowledged this exact held code for `account_id`. Older files
    /// cannot distinguish a completed registration from one pending retry.
    #[serde(default)]
    pub device_code_registered: bool,
    /// The Connect account id this device enrolled under, persisted so the
    /// unauthenticated `trigger-with-code` POST can address the right account
    /// at activation time even without a live session. `None` for sovereign
    /// (no-Connect) enrollment — that path wipes locally with no server POST.
    #[serde(default)]
    pub account_id: Option<String>,
    /// The Connect account whose stream delivered a remote duress activation
    /// that locked this device. Cleared with the lock ([`Self::clear_lock`]).
    /// Kept apart from [`Self::account_id`], which is the on-device
    /// enrolment's identity: a remote lock raised by another account must
    /// not redirect that enrolment's activation POST or its remote-disable
    /// reconcile.
    ///
    /// A local lock records here the account its activation was sent to, if
    /// it was sent to one ([`Self::record_local_lock`]). That is the
    /// enrolling account at the time, kept so the lock stays judged by it
    /// when the enrolment on file changes afterwards.
    #[serde(default)]
    pub locked_by_account_id: Option<String>,
    /// The current lock was raised remotely, over a Connect stream. Such a
    /// lock is never judged by the enrolling account: when the raising
    /// account could not be told, it takes the check for a lock with no
    /// recorded account. Cleared with the lock.
    #[serde(default)]
    pub remote_lock: bool,
    /// Where the remote lock's account lives, when the stream that delivered
    /// it belonged to a Connect-served Cube: that Cube's Connect API and
    /// chain folder. A user id is only meaningful on the host that issued
    /// it, and the Cube's session is saved in its own chain's folder, so the
    /// locked screen asks that host and reads that folder instead of the
    /// configured API and the launch network's folder. `None` for a lock
    /// raised on the configured API. Recorded with
    /// [`Self::locked_by_account_id`] and cleared with the lock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_by_origin: Option<LockOrigin>,
    /// Set immediately **before** enrollment starts arming Cubes, cleared once
    /// the enrollment is fully recorded. `arming && !enrolled` is an orphan: a
    /// crash left live duress markers behind with no enrollment to explain
    /// them.
    ///
    /// This breadcrumb replaces the marker scan that used to detect the same
    /// thing. Since unit 6b every Cube carries a second slot whether or not
    /// duress is armed, and a marker is indistinguishable from a decoy on
    /// purpose — so no filesystem scan can find an orphan any more, and one
    /// that appeared to would be reading the decoy.
    ///
    /// It is also strictly better than the scan it replaces: it is set before
    /// the *first* write, so it catches a crash that armed some Cubes and not
    /// others, which "any Cube looks armed" could never distinguish from a
    /// healthy enrolment.
    #[serde(default)]
    pub arming: bool,
    /// A seed-file upgrade replaced this device's duress marker and disarmed
    /// it, and the user has not been told yet. Saved with the disarm and
    /// cleared only once the warning is on screen, so an unlock cancelled in
    /// between still leaves the next one to say so.
    #[serde(default)]
    pub migration_disarm_notice: bool,
    /// Whether this device actually armed local Cube duress PIN slots, as
    /// distinct from [`Self::enrolled`] (which is also set when a second
    /// desktop registers a Connect device code without ever receiving the
    /// duress PIN).
    ///
    /// `None` only on state files written before this field existed — treated
    /// by [`Self::is_locally_armed`] as falling back to `self.enrolled` so an
    /// existing first-desktop enrollment preserves its armed status across
    /// upgrades, while every new write sets `Some(true)` on local enrollment
    /// or `Some(false)` on second-device registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locally_armed: Option<bool>,
    /// Cube IDs whose duress PIN slots were armed on this device during local
    /// enrollment. Empty on pre-existing state files and on second desktops.
    /// Used to avoid falsely claiming "armed on every Cube on this device"
    /// after new Cubes are created post-enrollment or all armed Cubes are
    /// removed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub armed_cube_ids: Vec<String>,
    /// Secondary durable marker that a local duress wipe has been initiated
    /// and has not yet completed cleanly (or a stopping daemon/Tor subprocess
    /// may still flush Cube files). Mirrors
    /// [`WIPE_JOURNAL_FILE`](journal::WIPE_JOURNAL_FILE) inside
    /// [`DURESS_STATE_FILE`] so that even if creating the journal marker fails
    /// before shutdown waits, launch-time recovery and
    /// `clear_local_duress_state` still execute the wipe. Never set on remote
    /// locks.
    #[serde(default)]
    pub wipe_pending: bool,
    /// Cube ID designated as the Decoy Cube (Layer 1 Duress v2). When set,
    /// instant crypto-shredding strictly preserves this Cube's OS keystore
    /// device secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_cube_id: Option<String>,
    /// Whether entering Decoy Mode also scrubs real Vault files on disk in
    /// addition to instant crypto-shredding of real Cubes' device secrets.
    #[serde(default)]
    pub scrub_real_vaults_on_decoy: bool,
    /// Identifier of the last prepared local enrollment. It becomes effective
    /// only after the independent slot commit record durably matches it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_enrollment: Option<uuid::Uuid>,
    /// Whether this desktop is currently inside an active Decoy Mode session.
    /// Cleared alongside the lock by [`Self::clear_lock`].
    #[serde(default)]
    pub decoy_session_active: bool,
}

/// The Connect host and chain folder a remote lock's account belongs to
/// ([`DuressLocalState::locked_by_origin`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockOrigin {
    /// The Connect API base URL that issued the account's sessions.
    pub api_base_url: String,
    /// The chain folder whose `connect.json` holds the Cube's session.
    pub chain: crate::chain::ChainId,
}

/// A durably-enqueued activation `POST` that must eventually reach Connect.
///
/// Enqueued *before* the wipe begins so that even if power is pulled in the
/// next millisecond, the queue + journal together guarantee both the `POST` and
/// the wipe complete on next launch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingActivation {
    pub account_id: String,
    /// Copied from [`DuressLocalState::duress_code`] at enqueue time; carries
    /// the same encrypted-at-rest treatment.
    pub duress_code: String,
    pub enqueued_at: DateTime<Utc>,
    #[serde(default)]
    pub attempts: u32,
}

impl DuressLocalState {
    pub(crate) fn has_registered_code(&self, account_id: &str) -> bool {
        self.enrolled
            && self.device_code_registered
            && self.duress_code.is_some()
            && !account_id.is_empty()
            && self.account_id.as_deref() == Some(account_id)
    }

    /// Absolute path to the state file given the Coincube data-directory root.
    pub fn path(coincube_dir: &Path) -> PathBuf {
        coincube_dir.join(DURESS_STATE_FILE)
    }

    /// Loads the persisted state, returning [`DuressLocalState::default`] when
    /// the file does not exist yet (first launch / never enrolled).
    pub fn load(coincube_dir: &Path) -> io::Result<Self> {
        migrate_legacy_root_files(coincube_dir);
        let path = readable_store_path(coincube_dir, LEGACY_DURESS_STATE_FILE, DURESS_STATE_FILE);
        match read_store_bytes(&path, &Self::path(coincube_dir)) {
            Ok(bytes) => {
                let plain = cipher::open_json(coincube_dir, &bytes)?;
                serde_json::from_slice(&plain)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Atomically persists the state. Enrollment fields are sealed under
    /// [`DEVICE_KEY_FILE`](cipher::DEVICE_KEY_FILE) so `enrolled: true` is not
    /// readable as plaintext. A default state on a device with no key stays
    /// plaintext and does not create one.
    pub fn save(&self, coincube_dir: &Path) -> io::Result<()> {
        migrate_legacy_root_files(coincube_dir);
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let sensitive = self.enrolled
            || self.active
            || self.wipe_pending
            || self.arming
            || self.migration_disarm_notice
            || self.locally_armed.is_some()
            || !self.armed_cube_ids.is_empty()
            || self.duress_code.is_some()
            || self.account_id.is_some()
            || self.locked_by_account_id.is_some()
            || self.remote_lock
            || self.locked_by_origin.is_some()
            || self.pending_activation.is_some()
            || self.unlock_at.is_some()
            || self.last_activation_attempt.is_some()
            || self.decoy_cube_id.is_some()
            || self.slot_enrollment.is_some()
            || self.scrub_real_vaults_on_decoy
            || self.decoy_session_active;
        let bytes = cipher::seal_json(coincube_dir, &json, sensitive)?;
        #[cfg(test)]
        if save_failure_seam::should_fail(coincube_dir) {
            return Err(io::Error::other("injected state save failure"));
        }
        write_bytes_atomic(&Self::path(coincube_dir), &bytes)?;
        // Mirror the durable decoy-session flag in memory only after the
        // write lands: a failed save leaves any admitted session's record in
        // place, so the running session keeps its cover.
        if self.active && self.decoy_session_active {
            if let Some(id) = self
                .decoy_cube_id
                .as_deref()
                .filter(|id| !id.trim().is_empty())
            {
                note_decoy_session_admitted(coincube_dir, id);
            }
        } else {
            note_decoy_session_ended(coincube_dir);
        }
        Ok(())
    }

    /// Whether this device has actually armed local Cube duress PIN slots.
    ///
    /// Distinct from [`Self::enrolled`]: a second desktop registering its
    /// Connect device code sets `enrolled = true` with
    /// `locally_armed = Some(false)`, so it can participate in remote
    /// reconcile without falsely claiming that the duress PIN is armed here.
    /// Legacy state files written before `locally_armed` existed carry `None`
    /// and fall back to `self.enrolled`.
    pub fn is_locally_armed(&self) -> bool {
        self.enrolled && self.locally_armed.unwrap_or(true)
    }

    /// Marks the lock as raised remotely and records the account whose
    /// Connect stream delivered the activation, so the locked screen trusts
    /// only that account's sessions to confirm a clear (decision 26). An
    /// unknown account (`None`) does not replace one already recorded for
    /// this lock. [`Self::account_id`] is left alone.
    ///
    /// `origin` is where that account lives ([`Self::locked_by_origin`]). It
    /// is recorded together with the account, so the two always describe the
    /// same stream; an unknown account records it only when no account is
    /// recorded yet, so the check for such a lock reads the right folder on
    /// the right host.
    pub fn record_remote_lock_account(
        &mut self,
        activating_account: Option<String>,
        origin: Option<LockOrigin>,
    ) {
        if !self.remote_lock {
            // An account recorded for a local lock is the one its
            // activation was sent to. It did not raise this remote lock.
            self.locked_by_account_id = None;
        }
        self.remote_lock = true;
        if activating_account.is_some() {
            self.locked_by_account_id = activating_account;
            self.locked_by_origin = origin;
        } else if self.locked_by_account_id.is_none() {
            self.locked_by_origin = origin;
        }
    }

    /// Where the current lock's account lives, for a remote lock raised from
    /// a Connect-served Cube ([`Self::locked_by_origin`]).
    pub fn lock_origin(&self) -> Option<&LockOrigin> {
        if self.remote_lock {
            self.locked_by_origin.as_ref()
        } else {
            None
        }
    }

    /// Marks the lock as raised on this computer (a duress PIN or code),
    /// whatever an earlier remote lock left. `sent_to` is the account the
    /// activation was sent to, and the lock is judged by it.
    ///
    /// That is the enrolling account when the duress PIN was entered. It is
    /// recorded on the lock because the enrollment on file can change while
    /// the device is locked or as the lock is saved: an enrollment or a
    /// disarm in another tab does not wait for an activation. The
    /// server-side lock stays on the account the activation went to, and
    /// another account would answer "not active" and lift this one. With
    /// nothing sent (`None`: no Connect enrollment, or no code to send), the
    /// lock is left to the enrollment on file.
    pub fn record_local_lock(&mut self, sent_to: Option<&str>) {
        self.remote_lock = false;
        self.locked_by_origin = None;
        self.locked_by_account_id = sent_to.map(str::to_owned);
    }

    /// The account whose sessions alone may confirm that this lock was
    /// cleared: for a remote lock, the account that raised it; for a local
    /// one, the account its activation was sent to, or the enrolling
    /// account when none was recorded for the lock. `None` when that
    /// account is unknown.
    pub fn lock_account(&self) -> Option<&str> {
        if self.remote_lock {
            self.locked_by_account_id.as_deref()
        } else {
            self.locked_by_account_id
                .as_deref()
                .or(self.account_id.as_deref())
        }
    }

    /// Lifts the lock: not active, no unlock time, nothing recorded about
    /// who raised it.
    pub fn clear_lock(&mut self) {
        self.active = false;
        self.wipe_pending = false;
        self.unlock_at = None;
        self.locked_by_account_id = None;
        self.locked_by_origin = None;
        self.remote_lock = false;
        self.decoy_session_active = false;
    }

    /// Resets this state to the un-enrolled baseline for a duress *disable*
    /// (disarm, not wipe): zeroizes the encrypted device code (and any queued
    /// copy of it) in place before dropping it, then clears the enrollment —
    /// the `enrolled` flag, the Connect `account_id`, any mirrored pending
    /// activation — and a local lock with it. Cube funds and data are
    /// untouched (this struct holds none); the caller separately clears the
    /// per-Cube duress PIN hashes and the durable queue.
    ///
    /// A remote lock is kept. It was raised by an account's stream, not by
    /// this device's enrollment, and only a clear lifts it. A remote lock is
    /// written without waiting for a duress operation, so one can commit
    /// while a disarm is clearing Cubes; resetting it here would leave the
    /// device unlocked on disk under a lock the server still holds.
    pub fn disarm(&mut self) {
        use zeroize::Zeroize;
        if let Some(code) = self.duress_code.as_mut() {
            code.zeroize();
        }
        if let Some(pending) = self.pending_activation.as_mut() {
            pending.duress_code.zeroize();
        }
        let remote_lock = (self.active && self.remote_lock).then(|| {
            (
                self.unlock_at,
                self.locked_by_account_id.take(),
                self.locked_by_origin.take(),
            )
        });
        *self = DuressLocalState::default();
        if let Some((unlock_at, account, origin)) = remote_lock {
            self.active = true;
            self.remote_lock = true;
            self.unlock_at = unlock_at;
            self.locked_by_account_id = account;
            self.locked_by_origin = origin;
        }
    }
}

/// Clears any Windows read-only attribute on `path` so an atomic `rename` or
/// `remove_file` can replace/unlink it. No-op on Unix, where directory write
/// permission governs rename/unlink.
fn allow_overwrite(path: &Path) {
    #[cfg(windows)]
    {
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(path, perms);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}

#[cfg(unix)]
pub(crate) fn sync_parent_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn sync_parent_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Windows has no Unix-style directory fsync. Open the source with write-through
/// so NTFS flushes the rename metadata as well as the already-synced contents.
#[cfg(windows)]
pub(crate) fn replace_file(source: &Path, target: &Path) -> io::Result<()> {
    use std::convert::TryFrom;
    use std::mem::{offset_of, size_of, size_of_val};
    use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle};
    use windows::{
        core::HSTRING,
        Win32::{
            Foundation::{
                ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, HANDLE,
            },
            Storage::FileSystem::{
                FileRenameInfoEx, MoveFileExW, SetFileInformationByHandle, DELETE,
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH, FILE_RENAME_INFO,
                MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
            },
        },
    };

    const REPLACE_IF_EXISTS: u32 = 0x1;
    const POSIX_SEMANTICS: u32 = 0x2;
    let file = std::fs::OpenOptions::new()
        .access_mode(DELETE.0)
        .custom_flags(FILE_FLAG_WRITE_THROUGH.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(source)?;
    let target = std::path::absolute(target)?;
    let mut name: Vec<u16> = target.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL in rename target",
        ));
    }
    name.push(0);

    // FILE_RENAME_INFO ends in a variable-length UTF-16 name. Use aligned
    // storage large enough for the header and the name (including its NUL).
    let name_offset = offset_of!(FILE_RENAME_INFO, FileName);
    let name_size = size_of_val(name.as_slice());
    let buffer_size = size_of::<FILE_RENAME_INFO>().max(name_offset + name_size);
    let buffer_len = u32::try_from(buffer_size)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Rename target is too long"))?;
    let mut info =
        vec![FILE_RENAME_INFO::default(); buffer_size.div_ceil(size_of::<FILE_RENAME_INFO>())];
    info[0].Anonymous.Flags = REPLACE_IF_EXISTS | POSIX_SEMANTICS;
    info[0].FileNameLength = (name_size - size_of::<u16>()) as u32;

    // Legacy recovery pins an open handle to the original journal. POSIX
    // replacement rebinds the name while keeping that handle valid.
    // SAFETY: The aligned buffer has room for the header and entire name.
    // The file owns the handle for the duration of the call.
    let result = unsafe {
        let buffer = info.as_mut_ptr().cast::<u8>();
        std::ptr::copy_nonoverlapping(name.as_ptr(), buffer.add(name_offset).cast(), name.len());
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileRenameInfoEx,
            buffer.cast(),
            buffer_len,
        )
    };
    if let Err(error) = &result {
        let code = error.code();
        if code == ERROR_INVALID_FUNCTION.to_hresult()
            || code == ERROR_NOT_SUPPORTED.to_hresult()
            || code == ERROR_INVALID_PARAMETER.to_hresult()
        {
            drop(file);
            // Older Windows kernels reject the FileRenameInfoEx class as an
            // invalid parameter. Retain ordinary replacement there and on
            // filesystems without POSIX rename. Locked targets still fail.
            // SAFETY: HSTRING provides NUL-terminated UTF-16.
            return unsafe {
                MoveFileExW(
                    &HSTRING::from(source),
                    &HSTRING::from(target.as_path()),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            }
            .map_err(io::Error::from);
        }
    }
    result.map_err(io::Error::from)
}

#[cfg(not(windows))]
pub(crate) use std::fs::rename as replace_file;

/// Opaque transaction identifier only. Reading it does not require the device
/// key, and its bytes contain no policy, Cube identifiers or PIN verifier.
pub(crate) const SLOT_ENROLLMENT_FILE: &str = ".app-revision.bin";

pub(crate) fn commit_slot_enrollment(root: &Path, enrollment: uuid::Uuid) -> io::Result<()> {
    let path = root.join(SLOT_ENROLLMENT_FILE);
    write_bytes_atomic(&path, enrollment.as_bytes()).or_else(|error| {
        if slot_enrollment_committed(root, enrollment) {
            Ok(())
        } else {
            Err(error)
        }
    })
}

pub(crate) fn slot_enrollment_committed(root: &Path, enrollment: uuid::Uuid) -> bool {
    let path = root.join(SLOT_ENROLLMENT_FILE);
    std::fs::read(&path).is_ok_and(|bytes| bytes.as_slice() == enrollment.as_bytes())
        && sync_path_and_parent(&path).is_ok()
}

/// Call under the state file lock before disarming. A PIN proof captured
/// before the disarm must lose authority even if it is claimed afterwards.
pub(crate) fn revoke_slot_enrollment(root: &Path) -> io::Result<()> {
    if root.join(SLOT_ENROLLMENT_FILE).try_exists()? {
        commit_slot_enrollment(root, uuid::Uuid::new_v4())?;
    }
    Ok(())
}

/// Creates a brand-new exclusive file (`create_new(true)`) with `0o600`
/// permissions atomically at creation time on Unix (`OpenOptionsExt::mode`),
/// eliminating both the post-create `chmod` window and temp-file collisions
/// between concurrent writers.
fn create_unique_private_file(path: &Path) -> io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Syncs `path` itself and, on Unix, its containing parent directory so both
/// file contents and the directory entry are durable on disk. Used both after
/// atomic rename and when re-confirming durability of an already-visible state
/// file after a prior failed directory `sync_all`.
pub(crate) fn sync_path_and_parent(path: &Path) -> io::Result<()> {
    // On Windows, `FlushFileBuffers` (`File::sync_all`) requires a handle
    // opened with write access (`GENERIC_WRITE`); `File::open` is read-only
    // and fails with `ERROR_ACCESS_DENIED`.
    #[cfg(windows)]
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)?
        .sync_all()?;
    #[cfg(not(windows))]
    std::fs::File::open(path)?.sync_all()?;
    sync_parent_dir(path)?;
    Ok(())
}

/// Test seam: make `DuressLocalState::save` fail for one root while `load`
/// keeps working, which a filesystem fixture can't do without also breaking
/// the read.
#[cfg(test)]
pub(crate) mod save_failure_seam {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static FAILING_ROOTS: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

    pub(crate) fn fail_saves(root: &Path, fail: bool) {
        let mut roots = FAILING_ROOTS.lock().unwrap_or_else(|e| e.into_inner());
        if fail {
            roots.insert(root.to_path_buf());
        } else {
            roots.remove(root);
        }
    }

    pub(super) fn should_fail(root: &Path) -> bool {
        FAILING_ROOTS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(root)
    }
}

/// Writes `bytes` to `path` atomically: unique sibling `.{name}.{uuid}.tmp`
/// opened with `create_new(true)` (`0o600` on Unix), `fsync` of the file,
/// atomic `rename` (clearing Windows read-only attributes on `path` first),
/// then `fsync` of the parent directory on Unix. Cleans up the temp file on
/// any write, sync, or rename error.
pub(crate) fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("duress");
    let tmp_name = format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4());
    let tmp = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };
    let write_res = (|| -> io::Result<()> {
        let mut f = create_unique_private_file(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    allow_overwrite(path);
    if let Err(err) = replace_file(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    sync_parent_dir(path)?;
    Ok(())
}

static OPERATION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static STATE_FILE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Held across a whole multi-step duress operation: enrolling, disarming,
/// reconciling, registering this device's code, and a seed-file migration
/// that may disarm. No other operation then sees or overwrites one's
/// intermediate state; in particular a reconcile finds an enrollment either
/// before it set [`DuressLocalState::arming`] or after it recorded
/// `enrolled`, never in between, where the device looks like a crash's
/// orphan.
///
/// Taken before [`lock_state_file`], never while holding it. An operation
/// that calls another uses that one's unlocked form; none waits on the UI or
/// the network while holding this.
pub(crate) async fn lock_operation() -> tokio::sync::MutexGuard<'static, ()> {
    OPERATION.lock().await
}

/// Held for one load, change and save of [`DURESS_STATE_FILE`] by any writer
/// in this process, and never across an `.await`. The writers that must not
/// wait out an operation take only this: the UI thread, a duress-PIN
/// activation (which wipes), and every write that raises or lifts the lock
/// (a remote lock, whose write the lock screen follows, and the remote clear
/// and all-clear reset). A clear queued behind an operation could otherwise
/// land after a newer lock and undo it. This lock does not order the remote
/// lock and clear tasks themselves; [`remote_clear_is_current`] keeps a clear
/// from being written after a lock that arrived later. Their write is still
/// never lost to another's, because every operation re-reads the file in
/// each of its own steps under this lock. A disarm resets a local lock with
/// the enrollment and leaves a remote one ([`DuressLocalState::disarm`]); it
/// stays part of its operation.
pub(crate) fn lock_state_file() -> std::sync::MutexGuard<'static, ()> {
    STATE_FILE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// How many times each data directory's duress enrollment has changed in
/// this process.
///
/// In memory and process-wide: every tab runs in this one process, and the
/// decision it protects is one this process makes between its own server
/// read and its own reconcile. Keyed by data directory so separate ones, as
/// in tests, do not make each other's decisions look stale.
static ENROLLMENT_REVISIONS: std::sync::Mutex<std::collections::BTreeMap<PathBuf, u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Where a data directory's duress enrollment stood at some moment. A
/// decision drawn from a server answer read after that moment compares it
/// with the current one, under [`lock_operation`], to tell whether this
/// device's enrollment changed since, which would make the answer older than
/// the enrollment it would act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrollmentRevision(u64);

pub(crate) fn enrollment_revision(root: &Path) -> EnrollmentRevision {
    let revisions = ENROLLMENT_REVISIONS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    EnrollmentRevision(revisions.get(root).copied().unwrap_or(0))
}

/// [`enrollment_revision`] of the active data directory, the one a sign-in's
/// reconcile acts on. `None` when there is none.
pub(crate) fn active_enrollment_revision() -> Option<EnrollmentRevision> {
    crate::dir::CoincubeDirectory::active()
        .ok()
        .map(|dir| enrollment_revision(dir.path()))
}

/// Advances `root`'s [`EnrollmentRevision`]. Called by an operation once it
/// has saved a change to who is enrolled, inside [`lock_operation`] and as
/// its last step: a revision taken while the operation was still running is
/// then stale too.
///
/// Never called by an operation that failed or changed nothing. A reconcile
/// keeps a matching enrollment whose revision moved, so a revision that moved
/// for no change would make it skip a disable that is still due.
pub(crate) fn enrollment_changed(root: &Path) {
    let mut revisions = ENROLLMENT_REVISIONS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *revisions.entry(root.to_path_buf()).or_insert(0) += 1;
}

/// Decoy Sessions admitted in this process, per data-directory root, with the
/// admitted Decoy Cube ID.
///
/// The durable record of a Decoy Session is `decoy_session_active` in the
/// state file. This in-memory copy keeps the running session's cover when
/// that file cannot be read or the admission's save failed: readers fall
/// back to it instead of treating an unreadable or stale file as a confirmed
/// inactive session. It is set on admission and by every successful save of
/// an active decoy session, and dropped only by a successful save of a state
/// that is not one (a clear, or a loud lock that replaces the session).
static ADMITTED_DECOY_SESSIONS: std::sync::Mutex<std::collections::BTreeMap<PathBuf, String>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Records that a Decoy Session for `decoy_cube_id` was admitted under `root`.
pub(crate) fn note_decoy_session_admitted(root: &Path, decoy_cube_id: &str) {
    ADMITTED_DECOY_SESSIONS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(root.to_path_buf(), decoy_cube_id.to_string());
}

/// Drops the in-memory Decoy Session record for `root`.
pub(crate) fn note_decoy_session_ended(root: &Path) {
    ADMITTED_DECOY_SESSIONS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(root);
}

/// The Decoy Cube ID of a Decoy Session admitted in this process under
/// `root`, if one is still running.
pub(crate) fn admitted_decoy_cube_id(root: &Path) -> Option<String> {
    ADMITTED_DECOY_SESSIONS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(root)
        .cloned()
}

/// How many remote locks and clears have arrived in this process.
static LOCK_EVENTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The latest remote activation received for each data directory.
static REMOTE_LOCKS_ARRIVED: std::sync::Mutex<std::collections::BTreeMap<PathBuf, u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// When a remote lock or clear arrived, relative to the others. Each one is
/// written by a task of its own, and the tasks may run in any order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LockEventOrder(u64);

/// The order of a remote lock or clear that has just arrived. Taken on the
/// thread the events are delivered to, before its write is handed to a task.
pub(crate) fn lock_event_arrived() -> LockEventOrder {
    LockEventOrder(LOCK_EVENTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1)
}

/// Record arrival before handing the activation to its persistence task. An
/// older clear must yield even if that task has not run or its write fails.
pub(crate) fn remote_lock_arrived(root: &Path) {
    let mut arrived = REMOTE_LOCKS_ARRIVED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    arrived.insert(root.to_owned(), lock_event_arrived().0);
}

/// Whether a clear or status observation is newer than the last activation.
/// Called under [`lock_state_file`] immediately before applying a clear.
pub(crate) fn remote_clear_is_current(root: &Path, order: LockEventOrder) -> bool {
    let arrived = REMOTE_LOCKS_ARRIVED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    arrived.get(root).copied().unwrap_or(0) < order.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn reader_follows_legacy_file_moved_after_path_selection() {
        let dir = tempfile::tempdir().unwrap();
        for (legacy, current) in [
            (LEGACY_DEVICE_KEY_FILE, cipher::DEVICE_KEY_FILE),
            (LEGACY_DURESS_QUEUE_FILE, DURESS_QUEUE_FILE),
            (LEGACY_DURESS_STATE_FILE, DURESS_STATE_FILE),
        ] {
            let current_path = dir.path().join(current);
            std::fs::write(dir.path().join(legacy), b"original").unwrap();
            let selected = readable_store_path(dir.path(), legacy, current);
            std::fs::rename(&selected, &current_path).unwrap();
            assert_eq!(
                read_store_bytes(&selected, &current_path).unwrap(),
                b"original"
            );
            std::fs::remove_file(&current_path).unwrap();
            assert_eq!(
                read_store_bytes(&selected, &current_path)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
            std::fs::create_dir(&selected).unwrap();
            std::fs::write(&current_path, b"other").unwrap();
            assert!(read_store_bytes(&selected, &current_path).is_err());
        }
    }

    fn sample_state() -> DuressLocalState {
        DuressLocalState {
            enrolled: true,
            active: false,
            unlock_at: Some(Utc.with_ymd_and_hms(2026, 6, 9, 12, 0, 0).unwrap()),
            last_activation_attempt: None,
            pending_activation: Some(PendingActivation {
                account_id: "acct_123".to_string(),
                duress_code: "enc:deadbeef".to_string(),
                enqueued_at: Utc.with_ymd_and_hms(2026, 6, 8, 9, 30, 0).unwrap(),
                attempts: 2,
            }),
            duress_code: Some("enc:cafebabe".to_string()),
            device_code_registered: true,
            account_id: Some("acct_123".to_string()),
            locked_by_account_id: Some("acct_456".to_string()),
            remote_lock: true,
            locked_by_origin: Some(LockOrigin {
                api_base_url: "https://connect.example".to_string(),
                chain: crate::chain::ChainId::BitcoinBlake2b,
            }),
            arming: false,
            migration_disarm_notice: false,
            locally_armed: Some(true),
            armed_cube_ids: vec!["cube_1".to_string()],
            wipe_pending: false,
            decoy_cube_id: None,
            scrub_real_vaults_on_decoy: false,
            slot_enrollment: None,
            decoy_session_active: false,
        }
    }

    #[test]
    fn state_serde_round_trip() {
        let state = sample_state();
        let json = serde_json::to_string(&state).unwrap();
        let back: DuressLocalState = serde_json::from_str(&json).unwrap();
        assert_eq!(state, back);
    }

    #[test]
    fn camel_case_wire_shape() {
        let state = sample_state();
        let json = serde_json::to_string(&state).unwrap();
        // Field names must be camelCase on the wire.
        assert!(json.contains("\"lastActivationAttempt\""));
        assert!(json.contains("\"pendingActivation\""));
        assert!(json.contains("\"duressCode\""));
        assert!(json.contains("\"enqueuedAt\""));
    }

    #[test]
    fn device_fingerprint_is_stable_across_calls() {
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-fp-{}-{:p}",
            std::process::id(),
            &0u8
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let a = device_fingerprint(&dir).unwrap();
        let b = device_fingerprint(&dir).unwrap();
        assert_eq!(a, b, "fingerprint must be stable across calls");
        assert!(!a.trim().is_empty());
        // A fresh data dir yields a different fingerprint.
        let dir2 = dir.join("other");
        std::fs::create_dir_all(&dir2).unwrap();
        assert_ne!(device_fingerprint(&dir2).unwrap(), a);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn device_fingerprint_rejects_corrupt_file_and_remints() {
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-fp-corrupt-{}-{:p}",
            std::process::id(),
            &0u8
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A truncated / non-UUID value (e.g. left by a crash mid-write) must
        // not be accepted; it gets re-minted into a valid UUID.
        let path = dir.join(DEVICE_FINGERPRINT_FILE);
        std::fs::write(&path, b"not-a-uuid-truncat").unwrap();
        let fp = device_fingerprint(&dir).unwrap();
        assert!(
            uuid::Uuid::parse_str(&fp).is_ok(),
            "re-minted value must be a UUID"
        );
        // The corrupt content is gone, and the value is now stable.
        assert_eq!(device_fingerprint(&dir).unwrap(), fp);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disarm_resets_to_unenrolled_baseline() {
        // Locked by this device's own duress PIN: a disarm lifts a local
        // lock with the enrollment, whichever account it was sent to.
        let mut st = sample_state();
        st.active = true;
        st.record_local_lock(None);
        st.disarm();
        assert_eq!(st, DuressLocalState::default());
        let mut st = sample_state();
        st.active = true;
        st.record_local_lock(Some("acct_123"));
        st.disarm();
        assert_eq!(st, DuressLocalState::default());
        assert!(!st.enrolled);
        assert!(!st.active);
        assert!(st.unlock_at.is_none());
        assert!(st.duress_code.is_none());
        assert!(st.account_id.is_none());
        assert!(st.pending_activation.is_none());

        // A remote lock that is no longer active leaves nothing behind.
        let mut st = sample_state();
        assert!(st.remote_lock && !st.active);
        st.disarm();
        assert_eq!(st, DuressLocalState::default());
    }

    /// A local lock is judged by the account its activation was sent to,
    /// whatever the enrollment on file says before or after the lock is
    /// saved. A remote lock raised afterwards does not inherit that account.
    #[test]
    fn a_local_lock_is_judged_by_the_account_it_was_sent_to() {
        let mut st = DuressLocalState {
            enrolled: true,
            account_id: Some("acct_1".to_string()),
            ..Default::default()
        };
        st.active = true;
        st.record_local_lock(Some("acct_1"));
        assert_eq!(st.lock_account(), Some("acct_1"));

        // Another account enrolls after the lock was saved.
        st.account_id = Some("acct_2".to_string());
        assert_eq!(st.lock_account(), Some("acct_1"));

        // Another account enrolled while the activation ran.
        st.record_local_lock(Some("acct_1"));
        assert_eq!(st.lock_account(), Some("acct_1"));
        assert_eq!(st.account_id.as_deref(), Some("acct_2"));

        // A disarm saved while it ran: no enrollment is left on file.
        st.account_id = None;
        st.record_local_lock(Some("acct_1"));
        assert_eq!(st.lock_account(), Some("acct_1"));

        // Nothing was sent: the enrollment on file judges it.
        st.account_id = Some("acct_2".to_string());
        st.record_local_lock(None);
        assert_eq!(st.locked_by_account_id, None);
        assert_eq!(st.lock_account(), Some("acct_2"));

        // A remote lock whose account is unknown is not judged by the
        // account a local activation went to.
        st.record_local_lock(Some("acct_1"));
        st.record_remote_lock_account(None, None);
        assert_eq!(st.lock_account(), None);

        // Lifting the lock forgets the account.
        st.record_local_lock(Some("acct_1"));
        st.clear_lock();
        assert_eq!(st.locked_by_account_id, None);
        assert_eq!(st.lock_account(), Some("acct_2"));
    }

    /// A remote lock is not this device's enrollment: disarming removes the
    /// enrollment and leaves the device locked, by the account that locked it.
    #[test]
    fn disarm_keeps_an_active_remote_lock() {
        let mut st = sample_state();
        st.active = true;
        let locked = st.clone();
        st.disarm();
        assert!(!st.enrolled);
        assert!(st.duress_code.is_none());
        assert!(st.account_id.is_none());
        assert!(st.pending_activation.is_none());
        assert!(st.active && st.remote_lock);
        assert_eq!(st.unlock_at, locked.unlock_at);
        assert_eq!(st.locked_by_account_id, locked.locked_by_account_id);
        assert_eq!(st.locked_by_origin, locked.locked_by_origin);
        assert_eq!(st.lock_account(), Some("acct_456"));
        // Lifting the lock then leaves the baseline.
        st.clear_lock();
        assert_eq!(st, DuressLocalState::default());
    }

    #[test]
    fn load_missing_file_is_default() {
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-test-missing-{}",
            std::process::id()
        ));
        // Ensure it does not exist.
        let _ = std::fs::remove_dir_all(&dir);
        let loaded = DuressLocalState::load(&dir).unwrap();
        assert_eq!(loaded, DuressLocalState::default());
    }

    #[test]
    fn save_then_load_round_trips_on_disk() {
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-test-rt-{}-{:p}",
            std::process::id(),
            &0u8
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state = sample_state();
        state.save(&dir).unwrap();
        let loaded = DuressLocalState::load(&dir).unwrap();
        assert_eq!(state, loaded);
        let on_disk = std::fs::read(DuressLocalState::path(&dir)).unwrap();
        assert!(
            !on_disk.windows(8).any(|w| w == b"enrolled"),
            "enrollment must not be grep-able on disk"
        );
        // No stray temp file left behind.
        assert!(!DuressLocalState::path(&dir).with_extension("tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn layer1_decoy_fields_round_trip_encrypted_and_backcompat_defaults() {
        // Backward compatibility: a JSON state without the new Layer 1 fields
        // deserializes cleanly with defaults.
        let legacy_json = r#"{"enrolled":true,"active":false}"#;
        let legacy: DuressLocalState = serde_json::from_str(legacy_json).unwrap();
        assert!(legacy.enrolled);
        assert_eq!(legacy.decoy_cube_id, None);
        assert!(!legacy.scrub_real_vaults_on_decoy);
        assert!(!legacy.decoy_session_active);

        // Round-trip serialization + on-disk encryption with Layer 1 fields.
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-l1-rt-{}-{:p}",
            std::process::id(),
            &0u8
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let state = DuressLocalState {
            decoy_cube_id: Some("decoy-cube-42".to_string()),
            scrub_real_vaults_on_decoy: true,
            decoy_session_active: true,
            ..Default::default()
        };
        let wire = serde_json::to_string(&state).unwrap();
        assert!(wire.contains("\"decoyCubeId\""));
        assert!(wire.contains("\"scrubRealVaultsOnDecoy\""));
        assert!(wire.contains("\"decoySessionActive\""));

        // Even with enrolled == false, setting Layer 1 fields is sensitive and
        // must seal the file under DEVICE_KEY_FILE.
        state.save(&dir).unwrap();
        assert!(dir.join(cipher::DEVICE_KEY_FILE).exists());
        let raw = std::fs::read(DuressLocalState::path(&dir)).unwrap();
        assert!(
            !raw.windows(b"decoy-cube-42".len())
                .any(|w| w == b"decoy-cube-42"),
            "decoy_cube_id must not appear in plaintext on disk"
        );
        assert!(
            !raw.windows(b"decoyCubeId".len())
                .any(|w| w == b"decoyCubeId"),
            "Layer 1 field names must not appear in plaintext on disk"
        );

        let mut loaded = DuressLocalState::load(&dir).unwrap();
        assert_eq!(loaded, state);

        // clear_lock clears decoy_session_active while preserving enrollment config.
        loaded.clear_lock();
        assert!(!loaded.decoy_session_active);
        assert_eq!(loaded.decoy_cube_id.as_deref(), Some("decoy-cube-42"));
        assert!(loaded.scrub_real_vaults_on_decoy);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn root_storage_files_have_zero_overt_duress_or_wipe_telltales() {
        // 1. None of the 6 root storage filename constants contain "duress" or "wipe".
        let constants = [
            cipher::DEVICE_KEY_FILE,
            DURESS_STATE_FILE,
            DURESS_QUEUE_FILE,
            DEVICE_FINGERPRINT_FILE,
            journal::WIPE_JOURNAL_FILE,
            subprocesses::TRACKED_SUBPROCESSES_FILE,
        ];
        for name in constants {
            let lower = name.to_ascii_lowercase();
            assert!(
                !lower.contains("duress") && !lower.contains("wipe"),
                "root storage filename constant {:?} must not contain overt telltales",
                name
            );
        }

        // 2. Populate all 6 root stores under a fresh temp dir and verify zero
        //    overt filenames and zero plaintext telltales in any file's bytes.
        let dir = std::env::temp_dir().join(format!(
            "coincube-stealth-inv-{}-{:p}",
            std::process::id(),
            &0u8
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let test_account_id = "acct_stealth_invariant_98765";
        let state = DuressLocalState {
            enrolled: true,
            active: true,
            account_id: Some(test_account_id.to_string()),
            duress_code: Some("enc:opaque-payload".to_string()),
            decoy_cube_id: Some("decoy-cube-99".to_string()),
            scrub_real_vaults_on_decoy: true,
            decoy_session_active: true,
            ..Default::default()
        };
        state.save(&dir).unwrap();

        let queue = queue::DuressQueue::new(&dir);
        queue
            .enqueue(PendingActivation {
                account_id: test_account_id.to_string(),
                duress_code: "enc:opaque-payload".to_string(),
                enqueued_at: Utc::now(),
                attempts: 1,
            })
            .unwrap();

        let journal = journal::WipeJournal::new(&dir);
        journal.mark_pending_activation(test_account_id).unwrap();

        let _fp = device_fingerprint(&dir).unwrap();
        subprocesses::record_tracked_subprocess(
            &dir,
            4242,
            subprocesses::TrackedSubprocessKind::SparkBridge,
        );

        // Confirm all 6 expected files exist.
        for name in constants {
            assert!(
                dir.join(name).exists(),
                "expected root store {} to exist",
                name
            );
        }

        fn assert_tree_stealth(dir: &Path, account_id: &str) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
                assert!(
                    !fname.contains("duress") && !fname.contains("wipe"),
                    "filename {:?} under datadir contains overt duress/wipe telltale",
                    path
                );
                if path.is_dir() {
                    assert_tree_stealth(&path, account_id);
                } else {
                    let bytes = std::fs::read(&path).unwrap();
                    let lower_bytes: Vec<u8> = bytes.iter().map(u8::to_ascii_lowercase).collect();
                    for needle in [
                        b"duress".as_slice(),
                        b"enrolled".as_slice(),
                        account_id.as_bytes(),
                    ] {
                        let lower_needle: Vec<u8> =
                            needle.iter().map(u8::to_ascii_lowercase).collect();
                        assert!(
                            !lower_bytes
                                .windows(lower_needle.len())
                                .any(|w| w == lower_needle.as_slice()),
                            "file {:?} contains plaintext telltale {:?}",
                            path,
                            String::from_utf8_lossy(needle)
                        );
                    }
                }
            }
        }

        assert_tree_stealth(&dir, test_account_id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn is_locally_armed_separates_device_registration_from_local_slot_arming() {
        // Default / unenrolled is never armed.
        assert!(!DuressLocalState::default().is_locally_armed());
        // Legacy state written before `locally_armed` existed (`None`):
        // preserves armed status when `enrolled == true`.
        let legacy = DuressLocalState {
            enrolled: true,
            ..Default::default()
        };
        assert!(legacy.is_locally_armed());
        // Second desktop registered a Connect device code without arming slots.
        let second_desktop = DuressLocalState {
            enrolled: true,
            locally_armed: Some(false),
            ..Default::default()
        };
        assert!(!second_desktop.is_locally_armed());
        // First desktop that actually armed local Cube slots.
        let mut first_desktop = DuressLocalState {
            enrolled: true,
            locally_armed: Some(true),
            armed_cube_ids: vec!["cube-1".to_string()],
            ..Default::default()
        };
        assert!(first_desktop.is_locally_armed());
        // Disarm clears both `locally_armed` and `armed_cube_ids`.
        first_desktop.disarm();
        assert!(!first_desktop.is_locally_armed());
        assert_eq!(first_desktop.locally_armed, None);
        assert!(first_desktop.armed_cube_ids.is_empty());
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-mod-{}-{}-{}",
            tag,
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn legacy_root_files_migrate_preserve_state_seal_journal_and_remove_overt_names() {
        let dir = temp_dir("legacy-upgrade");

        // Build a complete pre-Layer-1 datadir using the old overt filenames.
        let key_bytes: [u8; 32] = rand::random();
        let key = cipher::DeviceKey::from_bytes(key_bytes);
        std::fs::write(dir.join(LEGACY_DEVICE_KEY_FILE), key_bytes).unwrap();

        let expected_fp = uuid::Uuid::new_v4().to_string();
        std::fs::write(dir.join(LEGACY_DEVICE_FINGERPRINT_FILE), &expected_fp).unwrap();

        let orig_state = DuressLocalState {
            enrolled: true,
            active: true,
            account_id: Some("acct_upgrade_42".to_string()),
            duress_code: Some(key.encrypt("code-upgrade-secret").unwrap()),
            locally_armed: Some(true),
            armed_cube_ids: vec!["cube-a".to_string()],
            ..Default::default()
        };
        let state_json = serde_json::to_string_pretty(&orig_state).unwrap();
        let sealed_state = key.encrypt(&state_json).unwrap();
        std::fs::write(dir.join(LEGACY_DURESS_STATE_FILE), sealed_state.as_bytes()).unwrap();

        let pending_item = PendingActivation {
            account_id: "acct_upgrade_42".to_string(),
            duress_code: orig_state.duress_code.clone().unwrap(),
            enqueued_at: Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap(),
            attempts: 2,
        };
        let queue_json = serde_json::to_string_pretty(std::slice::from_ref(&pending_item)).unwrap();
        let sealed_queue = key.encrypt(&queue_json).unwrap();
        std::fs::write(dir.join(LEGACY_DURESS_QUEUE_FILE), sealed_queue.as_bytes()).unwrap();

        // Pre-Layer-1 plaintext JSON journal.
        std::fs::write(
            dir.join(LEGACY_WIPE_JOURNAL_FILE),
            r#"{"accountId":"acct_upgrade_42","createdAt":"2026-12-01T10:00:00Z"}"#,
        )
        .unwrap();

        // Trigger migration via normal public load APIs.
        let loaded_state = DuressLocalState::load(&dir).unwrap();
        assert_eq!(loaded_state, orig_state);
        assert_eq!(device_fingerprint(&dir).unwrap(), expected_fp);
        let loaded_queue = queue::DuressQueue::new(&dir).entries().unwrap();
        assert_eq!(loaded_queue, vec![pending_item]);
        let j = journal::WipeJournal::new(&dir);
        assert!(j.is_pending());
        assert_eq!(j.pending_account_id().as_deref(), Some("acct_upgrade_42"));

        // Migrated journal must now be sealed (zero plaintext accountId or JSON keys).
        let journal_raw = std::fs::read(dir.join(journal::WIPE_JOURNAL_FILE)).unwrap();
        assert!(
            !journal_raw
                .windows(b"acct_upgrade_42".len())
                .any(|w| w == b"acct_upgrade_42")
                && !journal_raw
                    .windows(b"accountId".len())
                    .any(|w| w == b"accountId"),
            "migrated journal must be sealed in-place"
        );

        // Zero overt `duress*` or `wipe*` filenames may survive on disk.
        for entry in std::fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_lowercase();
            assert!(
                !name.contains("duress") && !name.contains("wipe"),
                "legacy overt filename survived migration: {}",
                name
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_migration_preserves_newer_files_and_removes_legacy_duplicates() {
        let dir = temp_dir("legacy-both-exist");

        // Write valid newer Layer 1 files first.
        let new_key = cipher::DeviceKey::load_or_create(&dir).unwrap();
        let new_fp = device_fingerprint(&dir).unwrap();
        let new_state = DuressLocalState {
            enrolled: true,
            active: false,
            account_id: Some("acct_newer".to_string()),
            duress_code: Some(new_key.encrypt("newer-code").unwrap()),
            locally_armed: Some(true),
            armed_cube_ids: vec!["cube-new".to_string()],
            ..Default::default()
        };
        new_state.save(&dir).unwrap();
        let new_queue_item = PendingActivation {
            account_id: "acct_newer".to_string(),
            duress_code: new_state.duress_code.clone().unwrap(),
            enqueued_at: Utc.with_ymd_and_hms(2026, 12, 2, 10, 0, 0).unwrap(),
            attempts: 1,
        };
        queue::DuressQueue::new(&dir)
            .enqueue(new_queue_item.clone())
            .unwrap();
        let new_journal = journal::WipeJournal::new(&dir);
        new_journal.mark_pending_activation("acct_newer").unwrap();

        // Plant stale legacy duplicates beside them.
        std::fs::write(dir.join(LEGACY_DEVICE_KEY_FILE), [0xAAu8; 32]).unwrap();
        std::fs::write(
            dir.join(LEGACY_DEVICE_FINGERPRINT_FILE),
            uuid::Uuid::new_v4().to_string(),
        )
        .unwrap();
        std::fs::write(
            dir.join(LEGACY_DURESS_STATE_FILE),
            r#"{"enrolled":false,"active":true}"#,
        )
        .unwrap();
        std::fs::write(dir.join(LEGACY_DURESS_QUEUE_FILE), b"[]").unwrap();
        std::fs::write(
            dir.join(LEGACY_WIPE_JOURNAL_FILE),
            b"acct_old\t2026-01-01T00:00:00Z\n",
        )
        .unwrap();

        // Loading must preserve the newer files and delete every legacy duplicate.
        assert_eq!(DuressLocalState::load(&dir).unwrap(), new_state);
        assert_eq!(device_fingerprint(&dir).unwrap(), new_fp);
        assert_eq!(
            queue::DuressQueue::new(&dir).entries().unwrap(),
            vec![new_queue_item]
        );
        assert_eq!(
            new_journal.pending_account_id().as_deref(),
            Some("acct_newer")
        );
        for legacy_name in [
            LEGACY_DEVICE_KEY_FILE,
            LEGACY_DURESS_STATE_FILE,
            LEGACY_DURESS_QUEUE_FILE,
            LEGACY_DEVICE_FINGERPRINT_FILE,
            LEGACY_WIPE_JOURNAL_FILE,
        ] {
            assert!(
                !dir.join(legacy_name).exists(),
                "legacy duplicate {} must be removed",
                legacy_name
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_bytes_atomic_replaces_an_open_target_and_preserves_its_reader() {
        use std::io::Read;

        let dir = temp_dir("atomic-open-target");
        let target = dir.join(DURESS_STATE_FILE);
        write_bytes_atomic(&target, b"original").unwrap();
        let mut original = std::fs::File::open(&target).unwrap();

        write_bytes_atomic(&target, b"replacement").unwrap();

        assert_eq!(std::fs::read(&target).unwrap(), b"replacement");
        let mut original_bytes = Vec::new();
        original.read_to_end(&mut original_bytes).unwrap();
        assert_eq!(original_bytes, b"original");

        drop(original);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn write_bytes_atomic_handles_concurrent_writers_without_tmp_leaks() {
        let dir = temp_dir("atomic-concurrent");
        let target = dir.join(DURESS_STATE_FILE);
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let p = target.clone();
                std::thread::spawn(move || {
                    for j in 0..10 {
                        let payload = format!("writer-{i}-iter-{j}");
                        write_bytes_atomic(&p, payload.as_bytes()).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert!(target.exists());
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "write_bytes_atomic left temp files behind: {:?}",
            leftovers
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
