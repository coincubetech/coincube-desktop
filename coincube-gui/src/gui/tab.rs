use coincube_ui::locale::copy as localized_copy;
use std::{collections::HashMap, sync::Arc, time::Instant};

use crate::services::unlock::DecoyScrubPolicy;
use iced::{Subscription, Task};
use tracing::{error, info, warn};
extern crate serde;
extern crate serde_json;

use coincube_core::miniscript::bitcoin;
use coincube_ui::widget::Element;

use crate::{
    app::{
        self,
        cache::Cache,
        settings::{update_settings_file, VaultIdentity, WalletSettings},
        wallet::Wallet,
        App,
    },
    chain::ChainIdExt,
    dir::{CoincubeDirectory, NetworkDirectory},
    export::import_backup_at_launch,
    home::{self, Home},
    installer::{self, Installer, UserFlow},
    loader::{self, Loader},
};

/// The unlock screen a Cube needs, decided in exactly one place.
///
/// Both routes into an unlock screen go through here: opening a Cube from the
/// launcher, and returning to the prompt after the idle timer re-locks one.
///
/// They used to decide separately, and on 2026-08-07 they disagreed. Re-lock
/// sent *every* Cube to PIN entry, so a passkey Cube that had opened correctly a
/// minute earlier became unopenable the moment it locked: a keypad with no PIN
/// to accept and no seed file for one to decrypt, answering every attempt with
/// "this Cube's seed isn't on this device" and offering only Back. A third
/// caller that forgets the branch is that same bug, so this is one function and
/// it is tested.
fn unlock_state(
    cube: crate::app::settings::CubeSettings,
    datadir_root: std::path::PathBuf,
    on_success: crate::pin_entry::PinEntrySuccess,
    duress_account_id: Option<String>,
) -> State {
    if cube.is_passkey_cube() {
        // `duress_account_id` is deliberately dropped: a passkey Cube has no
        // PIN, so it has no duress PIN to enrol and no duress arm to reach.
        State::PasskeyUnlock(crate::passkey_unlock::PasskeyUnlock::new(
            cube,
            datadir_root,
            on_success,
        ))
    } else {
        State::PinEntry(crate::pin_entry::PinEntry::new(
            cube,
            datadir_root,
            on_success,
            duress_account_id,
        ))
    }
}

pub enum State {
    Home(Home),
    Installer(Box<Installer>),
    Loader(Loader),
    PinEntry(crate::pin_entry::PinEntry),
    /// Unlock screen for a passkey Cube. Its own state rather than a mode of
    /// `PinEntry` because it shares nothing with one: no PIN buffer, no
    /// throttle, no duress arm — a passkey Cube has no PIN to guess at and no
    /// duress PIN to enrol.
    PasskeyUnlock(crate::passkey_unlock::PasskeyUnlock),
    App(App),
    /// Cryptic "Duress Mode Activated" dead-end. Entered when a duress PIN is
    /// detected at Cube unlock (after the wipe runs); the device is effectively
    /// retired until duress clears server-side.
    DuressActive(crate::app::view::duress::active_screen::DuressActiveScreen),
}

impl State {
    pub fn new(
        directory: CoincubeDirectory,
        network: Option<bitcoin::Network>,
    ) -> (Self, Task<Message>) {
        // Duress launch-time reconcile (Phase 5 Task 5.2, path 1). If this
        // device is locked into duress — or a wipe was interrupted (journal
        // marker present) — complete the wipe and route straight to the cryptic
        // screen. The user clears from another trusted device; the Sign-in
        // button here only confirms whether that has happened.
        let root = directory.path().to_path_buf();
        let journal = crate::services::duress::journal::WipeJournal::new(&root);
        // Phase 4: resume draining any pending activation POSTs left by a prior
        // session (the durable queue survives restarts). Started here so an
        // offline-at-activation device eventually signals Connect.
        let drain = duress_drain_task(&root);

        // Fail CLOSED: if `DURESS_STATE_FILE` can't be read (parse/IO error, not a
        // missing file — load() maps that to Ok(default)), assume the device may
        // be locked rather than skipping the lock and opening the normal flow.
        let launch_state = {
            let _file = crate::services::duress::lock_state_file();
            let state = crate::services::duress::DuressLocalState::load(&root);
            if let Ok(st) = &state {
                if st.active && st.decoy_session_active {
                    if let Some(id) = st
                        .decoy_cube_id
                        .as_deref()
                        .filter(|id| !id.trim().is_empty())
                    {
                        crate::services::duress::note_decoy_session_admitted(&root, id);
                    }
                }
            }
            state
        };
        match launch_state {
            Ok(st)
                if st.active
                    && st.decoy_session_active
                    && st
                        .decoy_cube_id
                        .as_deref()
                        .is_some_and(|id| !id.trim().is_empty()) =>
            {
                // Duress v2 Stealth Decoy Session: NEVER show `State::DuressActive`.
                // Complete any pending selective scrub (preserving the Decoy Cube),
                // resume Connect activation drain, run a silent background clear
                // check, and enter filtered `State::Home`.
                let observation = SilentDecoyCheck::new(&st);
                let decoy_id = st.decoy_cube_id.unwrap();
                if st.scrub_real_vaults_on_decoy && (st.wipe_pending || journal.is_pending()) {
                    complete_pending_decoy_scrub(&root, &decoy_id, &journal);
                }
                let decoy_network = network.or_else(|| {
                    crate::services::duress::decoy::find_decoy_cube(&root, &decoy_id)
                        .map(|(chain, _)| chain.bitcoin_network())
                });
                let silent_check =
                    silent_decoy_duress_check_task(directory.clone(), decoy_network, observation);
                let (home, command) = Home::new(directory, decoy_network);
                return (
                    State::Home(home),
                    Task::batch([command.map(Message::Launch), drain, silent_check]),
                );
            }
            Ok(st) if st.active || st.wipe_pending || journal.is_pending() => {
                complete_pending_wipe(&root, &journal);
                let queue_pending = crate::services::duress::queue::DuressQueue::new(&root)
                    .is_empty()
                    .map(|empty| !empty)
                    .unwrap_or(false);
                let mut screen =
                    crate::app::view::duress::active_screen::DuressActiveScreen::with_context(
                        directory, network,
                    );
                screen.queue_pending = queue_pending;
                return (State::DuressActive(screen), drain);
            }
            Err(e) => {
                error!("duress: reading duress state failed at launch; locking to be safe: {e}");
                complete_pending_wipe(&root, &journal);
                let queue_pending = crate::services::duress::queue::DuressQueue::new(&root)
                    .is_empty()
                    .map(|empty| !empty)
                    .unwrap_or(false);
                let mut screen =
                    crate::app::view::duress::active_screen::DuressActiveScreen::with_context(
                        directory, network,
                    );
                screen.queue_pending = queue_pending;
                return (State::DuressActive(screen), drain);
            }
            Ok(_) => {}
        }

        let (home, command) = Home::new(directory, network);
        (
            State::Home(home),
            Task::batch([command.map(Message::Launch), drain]),
        )
    }
}

/// The set of Cube material a duress wipe must obliterate, under EVERY
/// per-network directory below the data root. A duress wipe takes every Cube on
/// the device regardless of which network's Cube triggered it, so activation
/// and the launch-time reconcile must agree on this set.
///
/// Per network directory:
/// - `data/` — wallet databases (BDK, plus Spark per-Cube working data under
///   `data/<wallet_id>/`),
/// - `mnemonics/` — the master seed phrases (the crown jewels),
/// - `imported-local-keys/` — encrypted independent imported roots, public
///   account inventory and operation tombstones,
/// - `settings.json` — Cube metadata. (The PIN and duress-PIN hashes that used
///   to live here are gone; the duress *marker* now lives in `mnemonics/`, so
///   it is wiped by that entry.)
/// - Legacy root-level per-network daemon files (`coincubed.sqlite3`,
///   `coincubed.sqlite3-wal`, `coincubed.sqlite3-shm`, `daemon.toml`).
///
/// At the data-directory root:
/// - `spark/` — Spark SDK working dirs,
/// - `breez/` — legacy Liquid working data,
/// - `logs/` — application logs,
/// - local-signer identity/pairing JSON files and `.tmp` companions,
/// - managed node `debug.log` files (preserving blockchain `blocks/` and
///   `chainstate/`) and Tor identifying material.
///
/// `connect.json` (the cached Connect auth the cryptic screen needs to check
/// duress state) is deliberately NOT listed, so it survives — as do the
/// root-level duress stores (`DURESS_STATE_FILE`, `DURESS_QUEUE_FILE`,
/// `DEVICE_KEY_FILE`, `WIPE_JOURNAL_FILE`), which live outside any network
/// directory. Re-checking existence each call makes
/// this robust to an interrupted wipe: whatever remains is targeted again.
/// Result of discovering duress wipe targets under a Coincube data directory.
///
/// When `incomplete` is `true` (for example because listing the root data
/// directory failed), `targets` still contains best-effort fallback paths for
/// every known chain folder, root-level sensitive stores, and managed node
/// debug logs/keys, while callers MUST keep `WIPE_JOURNAL_FILE` /
/// `wipe_pending` armed so launch-time recovery retries once the directory is
/// readable.
struct WipeTargetDiscovery {
    targets: Vec<std::path::PathBuf>,
    incomplete: bool,
}

fn duress_wipe_targets(root: &std::path::Path) -> WipeTargetDiscovery {
    duress_wipe_targets_with(root, read_dir_paths_with_retry)
}

fn duress_wipe_targets_with(
    root: &std::path::Path,
    mut list_dir: impl FnMut(&std::path::Path) -> std::io::Result<Vec<std::path::PathBuf>>,
) -> WipeTargetDiscovery {
    // Root-level Cube / local-signer / log sensitive material (Spark SDK
    // working dirs, legacy Liquid `breez/` working dirs, app `logs/`, desktop
    // local-signer TLS keypairs, paired-phone bindings, and in-flight pairing
    // transactions). These live directly under `<root>`, outside per-network
    // dirs, so they must be named explicitly while leaving `DURESS_STATE_FILE`,
    // `DURESS_QUEUE_FILE`, `DEVICE_KEY_FILE`, `WIPE_JOURNAL_FILE`,
    // `DEVICE_FINGERPRINT_FILE`, `connect.json`, and `bitcoind/`
    // blockchain data intact.
    const ROOT_SENSITIVE_DIRS: &[&str] = &["spark", "breez", "logs"];
    const ROOT_SENSITIVE_FILES: &[&str] = &[
        "phone-signer-identity_v2.json",
        "phone-signer-identity_v2.json.tmp",
        "phone-signer-identity.json",
        "paired-phones.json",
        "paired-phones.json.tmp",
        "pairing-transactions.json",
        "pairing-transactions.json.tmp",
    ];
    let mut targets = Vec::new();

    // A duress wipe must never leave seeds or PIN hashes behind because a virus
    // scanner briefly locked a directory (a real transient on Windows). The
    // filesystem probes below therefore retry on transient errors and fail SAFE
    // toward wiping: a path whose existence can't be determined is targeted
    // anyway — CubeWiper deletes idempotently (a NotFound is a no-op), so an
    // extra target is harmless while a missed one is a security failure. If the
    // network enumeration itself can't be read, mark `incomplete = true` so
    // callers keep recovery markers armed AND still append best-effort fallback
    // targets for every known chain directory.
    let incomplete = match list_dir(root) {
        Ok(entries) => {
            for net_dir in entries {
                if !is_dir_or_unknown(&net_dir) {
                    continue;
                }
                push_network_dir_targets(&mut targets, &net_dir);
            }
            false
        }
        Err(e) => {
            error!(
                "duress: could not list networks under {} to wipe ({e}); falling back to \
                 known chain directories and keeping recovery markers pending",
                root.display()
            );
            for chain in crate::chain::ChainId::ALL {
                push_network_dir_targets(&mut targets, &root.join(chain.dir_name()));
            }
            true
        }
    };
    for name in ROOT_SENSITIVE_DIRS {
        let p = root.join(name);
        if exists_or_target_on_doubt(&p) && !targets.contains(&p) {
            targets.push(p);
        }
    }
    for name in ROOT_SENSITIVE_FILES {
        push_file_and_wiping(&mut targets, root.join(name));
    }
    push_managed_node_log_targets(root, &mut targets, &mut list_dir);
    // Identifying material from inbound-over-Tor: the managed Tor data directory
    // and bitcoind's onion-service key(s). These live under `<root>/bitcoind`,
    // which the loop above deliberately preserves (the blockchain is expensive
    // to re-sync and not sensitive), so they must be added explicitly — the
    // onion key would otherwise survive a wipe and remain a fingerprint of the
    // device. See `PLAN-inbound-tor-connectivity.md` Decision 4.
    targets.extend(crate::node::tor::duress_identifying_targets(root));
    WipeTargetDiscovery {
        targets,
        incomplete,
    }
}

fn push_network_dir_targets(targets: &mut Vec<std::path::PathBuf>, net_dir: &std::path::Path) {
    const CUBE_MATERIAL_DIRS: &[&str] = &[
        "data",
        "mnemonics",
        "imported-local-keys",
        "imports",
        "mcp-pairings",
    ];
    // Standalone per-network files. Each gets its `.wiping` companion checked
    // too so a crash after `zero_and_remove_file` renames `foo` -> `foo.wiping`
    // is still cleaned up on launch-time recovery even when `foo` is gone.
    const CUBE_MATERIAL_FILES: &[&str] = &[
        "settings.json",
        "connect_transport_key",
        "coincubed.sqlite3",
        "coincubed.sqlite3-wal",
        "coincubed.sqlite3-shm",
        "daemon.toml",
    ];
    for name in CUBE_MATERIAL_DIRS {
        let p = net_dir.join(name);
        if exists_or_target_on_doubt(&p) && !targets.contains(&p) {
            targets.push(p);
        }
    }
    for name in CUBE_MATERIAL_FILES {
        push_file_and_wiping(targets, net_dir.join(name));
    }
    // Pre-Layer-0 builds created `settings.wiping` via `with_extension("wiping")`
    // on `settings.json`. Probe it explicitly so an interrupted upgrade-era
    // wipe cannot strand `settings.wiping` even when `settings.json` is absent.
    let legacy_settings_wiping = net_dir.join("settings.wiping");
    if exists_or_target_on_doubt(&legacy_settings_wiping)
        && !targets.contains(&legacy_settings_wiping)
    {
        targets.push(legacy_settings_wiping);
    }
}

fn push_file_and_wiping(targets: &mut Vec<std::path::PathBuf>, path: std::path::PathBuf) {
    let wiping = crate::services::duress::wipe::wiping_companion_path(&path);
    if exists_or_target_on_doubt(&path) && !targets.contains(&path) {
        targets.push(path);
    }
    // `zero_and_remove_file` renames standalone files to
    // `wiping_companion_path(&path)` (appending `.wiping` to the full
    // filename) before zero-overwriting and unlinking. Probe the companion
    // even when the original filename is absent so an interrupted wipe
    // cannot clear the journal while leaving a renamed private key behind.
    if exists_or_target_on_doubt(&wiping) && !targets.contains(&wiping) {
        targets.push(wiping);
    }
}

/// Managed node debug logs (`debug.log` and `.wiping` companions) across
/// every chain family (`bitcoind`, `bitcoind-blake2b`), at the family root,
/// one-level `<net>` / `datadir` subdirectories, and `datadir/<net>`.
/// Blockchain data (`blocks/`, `chainstate/`) is preserved.
fn push_managed_node_log_targets(
    root: &std::path::Path,
    targets: &mut Vec<std::path::PathBuf>,
    list_dir: &mut impl FnMut(&std::path::Path) -> std::io::Result<Vec<std::path::PathBuf>>,
) {
    let coincube_datadir = CoincubeDirectory::new(root.to_path_buf());
    for family in crate::node::bitcoind::NodeChainFamily::ALL {
        let family_root =
            crate::node::bitcoind::internal_bitcoind_directory_for(&coincube_datadir, family);
        let family_datadir =
            crate::node::bitcoind::internal_bitcoind_datadir_for(&coincube_datadir, family);
        let mut log_dirs = Vec::new();
        for base in [&family_root, &family_datadir] {
            push_managed_node_log_dirs(
                &mut log_dirs,
                base,
                &family_root,
                &family_datadir,
                list_dir,
            );
        }
        for dir in log_dirs {
            push_file_and_wiping(targets, dir.join("debug.log"));
        }
    }
}

fn push_managed_node_log_dirs(
    log_dirs: &mut Vec<std::path::PathBuf>,
    base: &std::path::Path,
    family_root: &std::path::Path,
    family_datadir: &std::path::Path,
    list_dir: &mut impl FnMut(&std::path::Path) -> std::io::Result<Vec<std::path::PathBuf>>,
) {
    match list_dir(base) {
        Ok(entries) => {
            for entry in entries {
                if is_dir_or_unknown(&entry) && !log_dirs.contains(&entry) {
                    log_dirs.push(entry);
                }
            }
            if !log_dirs.iter().any(|dir| dir == base) {
                log_dirs.push(base.to_path_buf());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => extend_fallback_node_log_dirs(log_dirs, base, family_root, family_datadir),
    }
}

fn extend_fallback_node_log_dirs(
    log_dirs: &mut Vec<std::path::PathBuf>,
    base: &std::path::Path,
    family_root: &std::path::Path,
    family_datadir: &std::path::Path,
) {
    // Non-NotFound read_dir error: probe every known Bitcoin
    // Core / Knots network subdir so debug logs are not
    // silently spared.
    if !log_dirs.iter().any(|dir| dir == base) {
        log_dirs.push(base.to_path_buf());
    }
    for net in crate::node::bitcoind::MANAGED_NODE_NETWORK_DIRS {
        let candidate = base.join(net);
        if !log_dirs.contains(&candidate) {
            log_dirs.push(candidate);
        }
    }
    if base == family_root && !log_dirs.iter().any(|dir| dir == family_datadir) {
        log_dirs.push(family_datadir.to_path_buf());
    }
}

/// `read_dir` returning entry paths, retried on transient errors. On Windows a
/// virus scanner can briefly lock a directory; for a duress wipe an unread
/// directory means seeds could be left behind, so a first transient error is
/// not accepted as "nothing here". The whole scan is retried if `read_dir` or
/// any entry surfaces an error, and only a persistent error is returned.
fn read_dir_paths_with_retry(dir: &std::path::Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    let mut attempt = 0u32;
    loop {
        let scan = std::fs::read_dir(dir).and_then(|entries| {
            entries
                .map(|entry| entry.map(|e| e.path()))
                .collect::<std::io::Result<Vec<_>>>()
        });
        match scan {
            Ok(paths) => return Ok(paths),
            Err(_) if attempt < 5 => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(20 * u64::from(attempt)));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Whether `p` should be descended into as a network directory. A stat error
/// must not silently exclude a directory from the wipe, so treat "unknown" as
/// "descend": a non-directory simply has no Cube-material children to target.
fn is_dir_or_unknown(p: &std::path::Path) -> bool {
    std::fs::metadata(p).map(|m| m.is_dir()).unwrap_or(true)
}

/// Fail-safe existence check for a wipe target: retry transient errors and, if
/// existence still can't be determined, return `true` so the path is wiped
/// anyway. CubeWiper deletes idempotently, so targeting an absent path is a
/// harmless no-op, whereas skipping a present one leaves Cube material behind.
fn exists_or_target_on_doubt(p: &std::path::Path) -> bool {
    let mut attempt = 0u32;
    loop {
        match std::fs::exists(p) {
            Ok(present) => return present,
            Err(_) if attempt < 5 => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(20 * u64::from(attempt)));
            }
            Err(_) => return true,
        }
    }
}

/// In-flight managed Tor stop calls spawned by local duress activation, keyed
/// by normalized data-directory root. Inserted before spawning and removed on
/// drop (even on panic) so a server clear can never retire
/// `WIPE_JOURNAL_FILE` / `wipe_pending` while Tor is still shutting down for
/// that datadir.
static IN_FLIGHT_TOR_STOPS: std::sync::OnceLock<std::sync::Mutex<Vec<std::path::PathBuf>>> =
    std::sync::OnceLock::new();

fn in_flight_tor_stops() -> &'static std::sync::Mutex<Vec<std::path::PathBuf>> {
    IN_FLIGHT_TOR_STOPS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

struct InFlightTorStopGuard(std::path::PathBuf);

impl InFlightTorStopGuard {
    fn enter(root: &std::path::Path) -> Self {
        let key = crate::chain::normalized_path(root);
        in_flight_tor_stops()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(key.clone());
        Self(key)
    }
}

impl Drop for InFlightTorStopGuard {
    fn drop(&mut self) {
        let mut active = in_flight_tor_stops()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = active.iter().position(|p| p == &self.0) {
            active.swap_remove(pos);
        }
    }
}

/// In-flight local duress activation tasks spawned by `activate_local_duress`,
/// keyed by normalized data-directory root. Entered synchronously BEFORE
/// returning `Task::perform` and dropped only after `run_local_duress_activation`
/// completes (even on panic) so an early server-clear check cannot leave
/// `State::DuressActive` or clear wipe markers mid-activation.
static IN_FLIGHT_LOCAL_ACTIVATIONS: std::sync::OnceLock<std::sync::Mutex<Vec<std::path::PathBuf>>> =
    std::sync::OnceLock::new();

fn in_flight_local_activations() -> &'static std::sync::Mutex<Vec<std::path::PathBuf>> {
    IN_FLIGHT_LOCAL_ACTIVATIONS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

struct InFlightLocalActivationGuard(std::path::PathBuf);

impl InFlightLocalActivationGuard {
    fn enter(root: &std::path::Path) -> Self {
        let key = crate::chain::normalized_path(root);
        in_flight_local_activations()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(key.clone());
        Self(key)
    }
}

impl Drop for InFlightLocalActivationGuard {
    fn drop(&mut self) {
        let mut active = in_flight_local_activations()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = active.iter().position(|p| p == &self.0) {
            active.swap_remove(pos);
        }
    }
}

/// Number of local duress activation tasks in flight for `root`, counting
/// every [`InFlightLocalActivationGuard`] held for it (the caller's own
/// included, when it holds one).
fn local_activations_in_flight(root: &std::path::Path) -> usize {
    let root_key = crate::chain::normalized_path(root);
    in_flight_local_activations()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|p| *p == &root_key)
        .count()
}

fn local_activation_in_flight(root: &std::path::Path) -> bool {
    let root_key = crate::chain::normalized_path(root);
    in_flight_local_activations()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|p| p == &root_key)
}

/// True while any embedded daemon under `root` (or with an unknown directory)
/// or any duress-triggered managed Tor stop for `root` is still running in the
/// background in this process.
fn any_background_subprocess_stopping(root: &std::path::Path) -> bool {
    if crate::daemon::stopping::any_stopping_under(root) {
        return true;
    }
    let root_key = crate::chain::normalized_path(root);
    in_flight_tor_stops()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|p| p == &root_key)
}

/// True while any background daemon/Tor stop OR a local duress activation task
/// is still running for `root` in this process.
fn any_duress_subprocess_stopping(root: &std::path::Path) -> bool {
    any_background_subprocess_stopping(root) || local_activation_in_flight(root)
}

fn managed_bitcoind_has_live_owners(root: &std::path::Path) -> bool {
    let datadir = CoincubeDirectory::new(root.to_path_buf());
    match crate::node::bitcoind::managed_node_has_live_owners(&datadir) {
        Ok(has_owners) => has_owners,
        Err(e) => {
            warn!(
                "duress: checking managed bitcoind owners failed; treating as potentially live: {e}"
            );
            true
        }
    }
}

/// Ensures `DURESS_STATE_FILE` records `active = true` and `wipe_pending = true`
/// before an interrupted wipe clears `WIPE_JOURNAL_FILE` (or before shutdown
/// waits begin), so a crash mid-wipe or a failed journal write can never
/// silently unlock or skip the wipe on the subsequent launch.
fn persist_pending_wipe_lock(
    root: &std::path::Path,
    journal: &crate::services::duress::journal::WipeJournal,
    fallback_account_id: Option<&str>,
) -> bool {
    let lock_account = journal.pending_account_id().or_else(|| {
        fallback_account_id
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });
    let _file = crate::services::duress::lock_state_file();
    let mut st = match crate::services::duress::DuressLocalState::load(root) {
        Ok(st) => st,
        Err(e) => {
            // `DuressLocalState::load` already returns `Ok(Default::default())`
            // when the file is absent (`NotFound`), so `Err` means an existing
            // `DURESS_STATE_FILE` failed to read, decrypt, or parse. Never
            // overwrite it with a default struct (which would destroy
            // `duress_code` and enrollment fields); return `false` so
            // `complete_pending_wipe` keeps `WIPE_JOURNAL_FILE` intact and
            // relaunch stays fail-closed.
            error!(
                "duress: reading duress state during pending-wipe recovery failed; \
                 leaving state file untouched and keeping wipe journal pending: {e}"
            );
            return false;
        }
    };
    if st.active && st.wipe_pending {
        // Re-confirm file + parent-directory durability so an earlier failed
        // parent-dir `sync_all` after `rename` cannot masquerade as durable.
        return match crate::services::duress::sync_path_and_parent(
            &crate::services::duress::DuressLocalState::path(root),
        ) {
            Ok(()) => true,
            Err(e) => {
                error!(
                    "duress: syncing existing active duress state failed; \
                     keeping wipe journal pending: {e}"
                );
                false
            }
        };
    }
    st.active = true;
    st.wipe_pending = true;
    st.record_local_lock(lock_account.as_deref());
    st.last_activation_attempt
        .get_or_insert_with(chrono::Utc::now);
    match st.save(root) {
        Ok(()) => true,
        Err(e) => {
            error!("duress: failed to persist active lock during pending-wipe recovery: {e}");
            false
        }
    }
}

/// Clears `DuressLocalState::wipe_pending` after a wipe pass finishes cleanly
/// with no stopping daemon/Tor subprocesses remaining. Leaves `active` intact
/// and never overwrites an unreadable `DURESS_STATE_FILE`.
fn clear_state_wipe_pending(root: &std::path::Path) {
    let _file = crate::services::duress::lock_state_file();
    match crate::services::duress::DuressLocalState::load(root) {
        Ok(mut st) => {
            if st.wipe_pending {
                st.wipe_pending = false;
                if let Err(e) = st.save(root) {
                    error!("duress: failed to clear wipe_pending after recovery wipe: {e}");
                }
            }
        }
        Err(e) => {
            error!(
                "duress: reading duress state failed while clearing wipe_pending; \
                 leaving file untouched: {e}"
            );
        }
    }
}

/// Completes an interrupted duress wipe on launch or before a server-side
/// clear. Runs whenever either `WIPE_JOURNAL_FILE` is present OR
/// `DuressLocalState::wipe_pending` is set (handling the case where creating
/// `WIPE_JOURNAL_FILE` failed before shutdown waits).
fn complete_pending_wipe(
    root: &std::path::Path,
    journal: &crate::services::duress::journal::WipeJournal,
) {
    complete_pending_wipe_with(root, journal, read_dir_paths_with_retry);
}

fn complete_pending_wipe_with(
    root: &std::path::Path,
    journal: &crate::services::duress::journal::WipeJournal,
    list_dir: impl FnMut(&std::path::Path) -> std::io::Result<Vec<std::path::PathBuf>>,
) {
    use crate::services::duress::journal::WipeKind;
    use crate::services::duress::wipe::CubeWiper;
    let _file = crate::services::duress::lock_state_file();
    let state = crate::services::duress::DuressLocalState::load(root);
    let full_wipe_pending = match journal.pending_kind() {
        // A selective marker is never permission to delete the Decoy.
        Some(WipeKind::Selective) => false,
        // Even a typed full wipe yields to newer decoy admission.
        Some(WipeKind::Full) => !state.as_ref().is_ok_and(|st| st.decoy_session_active),
        None => state
            .as_ref()
            .is_ok_and(|st| st.wipe_pending && !st.decoy_session_active),
    };
    if !full_wipe_pending || crate::services::duress::admitted_decoy_cube_id(root).is_some() {
        return;
    }
    drop(_file);
    // Persist `active = true` + `wipe_pending = true` BEFORE wiping. Never
    // clear `WIPE_JOURNAL_FILE` or `wipe_pending` unless:
    // - `active = true` is already durably saved,
    // - target discovery succeeded cleanly (`!discovery.incomplete`), AND
    // - no embedded daemon, managed Tor, cross-process tracked Spark/Tor
    //   orphan, managed bitcoind owner, or in-flight local activation is live
    //   for `root` (checked both before and after the wipe pass).
    let lock_persisted = persist_pending_wipe_lock(root, journal, None);
    let tracked_reaped =
        crate::services::duress::subprocesses::terminate_and_reap_tracked_subprocesses(
            root,
            std::time::Duration::from_millis(500),
        );
    let subprocesses_stopped_before = !any_duress_subprocess_stopping(root)
        && tracked_reaped
        && !managed_bitcoind_has_live_owners(root);
    shred_cubes_for_pending_wipe(root);
    let discovery = duress_wipe_targets_with(root, list_dir);
    let wiper = CubeWiper::new(discovery.targets, journal.clone());
    let wipe_ok = match wiper.execute_with_journal_policy(false) {
        Ok(()) => true,
        Err(e) => {
            error!("duress: failed to complete interrupted wipe on launch: {e}");
            false
        }
    };
    let subprocesses_stopped = subprocesses_stopped_before
        && !any_duress_subprocess_stopping(root)
        && !managed_bitcoind_has_live_owners(root);
    if wipe_ok
        && !discovery.incomplete
        && subprocesses_stopped
        && (lock_persisted || persist_pending_wipe_lock(root, journal, None))
    {
        if journal.is_pending() {
            if let Err(e) = journal.clear() {
                error!("duress: failed to clear wipe journal after recovery wipe: {e}");
            }
        }
        clear_state_wipe_pending(root);
    }
}

fn shred_cubes_for_pending_wipe(root: &std::path::Path) {
    // Best-effort instant crypto-shred before file deletion so a crash during
    // shutdown waits (before `DuressOrchestrator` ran) still deletes real
    // Cubes' OS keystore secrets while preserving any configured Decoy Cube.
    // Skipped if `DuressLocalState` is unreadable so we never shred a Decoy
    // Cube whose ID could not be read.
    if let Ok(st) = {
        let _file = crate::services::duress::lock_state_file();
        crate::services::duress::DuressLocalState::load(root)
    } {
        #[cfg(not(test))]
        let shredder = crate::services::duress::shred::OsKeystoreShredder;
        #[cfg(test)]
        let shredder = crate::services::duress::shred::NoopShredder;
        let (report, _) = crate::services::duress::shred::crypto_shred_real_cubes(
            root,
            st.decoy_cube_id.as_deref(),
            &st.armed_cube_ids,
            &shredder,
        );
        if !report.all_succeeded() {
            warn!(
                "duress: launch-recovery crypto-shred failed for {} cube(s); continuing file wipe",
                report.failed_cube_ids.len()
            );
        }
    }
}

/// Durably records local duress activation intent (`WIPE_JOURNAL_FILE`,
/// `DuressLocalState { active: true, wipe_pending: true }`, and for Connect
/// accounts the encrypted `PendingActivation` in `DuressQueue`) BEFORE awaiting
/// Spark/Tor/embedded-daemon shutdown waits so a kill or crash during shutdown
/// always recovers both the wipe and the Connect alert on next launch.
///
/// Returns `true` when at least one local recovery marker (`WIPE_JOURNAL_FILE`
/// or `DURESS_STATE_FILE`) was durably saved. Returns `false` when BOTH failed
/// (e.g. full filesystem), signaling the caller to skip shutdown waits and
/// start best-effort wiping immediately.
fn persist_activation_intent(root: &std::path::Path, account_id: Option<&str>) -> bool {
    let journal = crate::services::duress::journal::WipeJournal::new(root);
    let journal_ok = match journal.mark_pending_activation(account_id.unwrap_or("")) {
        Ok(()) => true,
        Err(e) => {
            error!("duress: failed to persist wipe journal before shutdown waits: {e}");
            false
        }
    };
    let lock_ok = persist_pending_wipe_lock(root, &journal, account_id);

    // Durably enqueue the Connect activation BEFORE any shutdown waits so a
    // kill during shutdown still fires `trigger-with-code` on relaunch (and so
    // `activation_still_queued` already sees the pending POST).
    let connect_payload = {
        let _file = crate::services::duress::lock_state_file();
        crate::services::duress::DuressLocalState::load(root)
            .ok()
            .and_then(|st| {
                let effective_account = account_id
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or(st.account_id);
                match (effective_account, st.duress_code) {
                    (Some(acct), Some(encrypted)) => Some((acct, encrypted)),
                    _ => None,
                }
            })
    };
    if let Some((acct, encrypted)) = connect_payload {
        let pending = crate::services::duress::PendingActivation {
            account_id: acct,
            duress_code: encrypted,
            enqueued_at: chrono::Utc::now(),
            attempts: 0,
        };
        if let Err(e) = crate::services::duress::queue::DuressQueue::new(root).enqueue(pending) {
            error!("duress: failed to pre-enqueue Connect activation before shutdown waits: {e}");
        }
    }

    journal_ok || lock_ok
}

/// Durably persists Stealth Decoy Session activation intent BEFORE stopping
/// non-decoy daemons or entering the Decoy Session: sets `active = true`,
/// `decoy_session_active = true`, `decoy_cube_id = Some(decoy_cube_id)`,
/// `wipe_pending = st.scrub_real_vaults_on_decoy`, records the local lock
/// account, pre-enqueues the silent Connect activation POST, and marks
/// [`WipeJournal`] when `scrub_real_vaults_on_decoy == true`.
///
/// The Decoy Session is recorded in memory first
/// ([`crate::services::duress::note_decoy_session_admitted`]), so the live
/// session keeps the Decoy Cube restriction even when the state file cannot
/// be read or saved. A read error never falls back to defaults that a save
/// would write over the enrollment. A proof with a resolved scrub policy can
/// still authorize live selective scrubbing without a durable recovery intent.
fn persist_decoy_activation_intent(
    root: &std::path::Path,
    decoy_cube_id: &str,
    account_id: Option<&str>,
    scrub: DecoyScrubPolicy,
) -> DecoyActivationIntent {
    let (scrub_real_vaults, extra_known_cube_ids, effective_account, connect_payload, state_saved) = {
        let _file = crate::services::duress::lock_state_file();
        crate::services::duress::note_decoy_session_admitted(root, decoy_cube_id);
        // `load` maps an absent file to defaults; any error is a real read
        // failure. Retry it, and never replace unreadable state with defaults.
        let mut loaded = crate::services::duress::DuressLocalState::load(root);
        for _ in 1..3 {
            if loaded.is_ok() {
                break;
            }
            loaded = crate::services::duress::DuressLocalState::load(root);
        }
        let mut st = match loaded {
            Ok(st) => st,
            Err(e) => {
                error!(
                    "duress: failed reading state before decoy session activation; \
                     keeping the session in memory without overwriting state: {e}"
                );
                return DecoyActivationIntent {
                    scrub_real_vaults: scrub.should_scrub(root, None, decoy_cube_id),
                    extra_known_cube_ids: Vec::new(),
                    state_saved: false,
                };
            }
        };
        let scrub = scrub.should_scrub(root, Some(&st), decoy_cube_id);
        st.scrub_real_vaults_on_decoy = scrub;
        let armed = st.armed_cube_ids.clone();
        let effective_account = account_id
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| st.account_id.clone());
        let connect_payload = match (&effective_account, &st.duress_code) {
            (Some(acct), Some(enc)) => Some((acct.clone(), enc.clone())),
            _ => None,
        };
        st.active = true;
        st.decoy_session_active = true;
        st.decoy_cube_id = Some(decoy_cube_id.to_string());
        st.wipe_pending = scrub;
        st.record_local_lock(connect_payload.as_ref().map(|(a, _)| a.as_str()));
        st.last_activation_attempt = Some(chrono::Utc::now());
        let mut saved = false;
        for attempt in 1..=3 {
            match st.save(root) {
                Ok(()) => {
                    saved = true;
                    break;
                }
                Err(e) => {
                    error!(
                        "duress: failed to persist decoy session activation state (attempt {attempt}/3): {e}"
                    );
                }
            }
        }
        (scrub, armed, effective_account, connect_payload, saved)
    };

    // Only write `WipeJournal` when `decoy_session_active = true` was durably
    // persisted to `DuressLocalState`: if state save failed, a pending journal
    // without `decoy_session_active` would cause relaunch to run full
    // `complete_pending_wipe` and obliterate the Decoy Cube.
    if scrub_real_vaults && state_saved {
        let journal = crate::services::duress::journal::WipeJournal::new(root);
        if let Err(e) = journal.mark_pending_selective(effective_account.as_deref().unwrap_or("")) {
            error!("duress: failed to mark wipe journal for decoy selective scrub: {e}");
        }
    }

    if let Some((acct, encrypted)) = connect_payload {
        let pending = crate::services::duress::PendingActivation {
            account_id: acct,
            duress_code: encrypted,
            enqueued_at: chrono::Utc::now(),
            attempts: 0,
        };
        if let Err(e) = crate::services::duress::queue::DuressQueue::new(root).enqueue(pending) {
            error!("duress: failed to pre-enqueue Connect activation for decoy session: {e}");
        }
    }

    DecoyActivationIntent {
        scrub_real_vaults,
        extra_known_cube_ids,
        state_saved,
    }
}

/// What [`persist_decoy_activation_intent`] recorded.
struct DecoyActivationIntent {
    /// Whether the opened slot or its matching legacy enrollment authorizes a scrub.
    scrub_real_vaults: bool,
    /// Armed Cube IDs to include in the keystore shred.
    extra_known_cube_ids: Vec<String>,
    /// Whether `decoy_session_active = true` reached disk. When false, the
    /// session's cover lives only in memory and nothing about it survives a
    /// restart: the wipe journal is not written, so a selective scrub run
    /// now is best-effort and not resumable.
    state_saved: bool,
}

fn update_decoy_scrub_markers(root: &std::path::Path, ready: bool, state_saved: bool) {
    if ready && state_saved {
        let journal = crate::services::duress::journal::WipeJournal::new(root);
        if journal.is_pending() {
            if let Err(e) = journal.clear() {
                error!("duress: failed to clear wipe journal after decoy scrub: {e}");
            }
        }
        clear_state_wipe_pending(root);
    } else if !ready {
        warn!("duress: decoy teardown or selective scrub incomplete; retaining recovery markers");
    }
}

/// Completes a pending selective real-Cube scrub during a Stealth Decoy
/// Session (NEVER calling `complete_pending_wipe`, which would obliterate the
/// Decoy Cube!). Clears [`WipeJournal`] and `wipe_pending` only when the
/// selective scrub completes cleanly with no stopping real daemons remaining.
fn complete_pending_decoy_scrub(
    root: &std::path::Path,
    decoy_cube_id: &str,
    journal: &crate::services::duress::journal::WipeJournal,
) {
    let tracked_reaped =
        crate::services::duress::subprocesses::terminate_and_reap_tracked_subprocesses(
            root,
            std::time::Duration::from_millis(500),
        );
    let subprocesses_stopped_before = !any_duress_subprocess_stopping(root)
        && tracked_reaped
        && !managed_bitcoind_has_live_owners(root);
    let extra_known_cube_ids = {
        let _file = crate::services::duress::lock_state_file();
        crate::services::duress::DuressLocalState::load(root)
            .map(|st| st.armed_cube_ids)
            .unwrap_or_default()
    };
    #[cfg(not(test))]
    let shredder = crate::services::duress::shred::OsKeystoreShredder;
    #[cfg(test)]
    let shredder = crate::services::duress::shred::NoopShredder;
    let report = crate::services::duress::decoy::scrub_real_cubes_preserving_decoy(
        root,
        decoy_cube_id,
        &extra_known_cube_ids,
        &shredder,
    );
    let subprocesses_stopped = subprocesses_stopped_before
        && !any_duress_subprocess_stopping(root)
        && !managed_bitcoind_has_live_owners(root);
    if report.is_clean() && subprocesses_stopped {
        if journal.is_pending() {
            if let Err(e) = journal.clear() {
                error!("duress: failed to clear wipe journal after decoy scrub: {e}");
            }
        }
        clear_state_wipe_pending(root);
    } else if !report.is_clean() {
        warn!(
            "duress: decoy selective scrub incomplete (incomplete={}, errors={}, shred_failures={}); retaining recovery markers",
            report.incomplete,
            report.errors.len(),
            report.shred_report.failed_cube_ids.len()
        );
    }
}

/// The activation that a silent status request is allowed to clear.
#[derive(Debug)]
pub struct SilentDecoyCheck {
    decoy_cube_id: Option<String>,
    last_activation: Option<chrono::DateTime<chrono::Utc>>,
    order: crate::services::duress::LockEventOrder,
}

impl SilentDecoyCheck {
    fn new(state: &crate::services::duress::DuressLocalState) -> Self {
        Self {
            decoy_cube_id: state.decoy_cube_id.clone(),
            last_activation: state.last_activation_attempt,
            order: crate::services::duress::lock_event_arrived(),
        }
    }

    fn still_current(
        &self,
        root: &std::path::Path,
        state: &crate::services::duress::DuressLocalState,
    ) -> bool {
        state.active
            && state.decoy_session_active
            && state.decoy_cube_id == self.decoy_cube_id
            && state.last_activation_attempt == self.last_activation
            && crate::services::duress::remote_clear_is_current(root, self.order)
    }
}

/// Rechecks the observation and pending work under the state-file lock before
/// saving the clear.
fn persist_silent_decoy_clear(
    root: &std::path::Path,
    observation: &SilentDecoyCheck,
    journal: &crate::services::duress::journal::WipeJournal,
) -> bool {
    let _file = crate::services::duress::lock_state_file();
    let Ok(mut st) = crate::services::duress::DuressLocalState::load(root) else {
        return false;
    };
    if !observation.still_current(root, &st)
        || st.wipe_pending
        || journal.is_pending()
        || activation_still_queued(root)
        || local_activation_in_flight(root)
    {
        return false;
    }
    st.clear_lock();
    match st.save(root) {
        Ok(()) => true,
        Err(e) => {
            error!("duress: failed to silently clear decoy session state: {e}");
            false
        }
    }
}

/// Silent background Connect duress-state check for a Stealth Decoy Session.
/// Never surfaces errors or UI prompts; emits [`Message::SilentDecoyDuressChecked`].
fn silent_decoy_duress_check_task(
    datadir: CoincubeDirectory,
    network: Option<bitcoin::Network>,
    mut observation: SilentDecoyCheck,
) -> Task<Message> {
    use crate::services::duress::clear_check::duress_still_active_persisting_keyring;
    let api_base_url = crate::services::coincube_api_base_url();
    let keyring = keyring_session_for_duress_check(datadir.path());
    let result_dir = datadir.clone();
    Task::perform(
        async move {
            // The launch drain posts any queued activation alongside this
            // check. An inactive answer to a status request that Connect
            // handled before it accepted that activation would clear the
            // Decoy Session while the server records duress. So ask only once
            // the queue is empty, which the drain reaches after Connect
            // accepts the post; if it never empties, don't ask at all.
            let mut waited = 0u32;
            while activation_still_queued(datadir.path()) {
                if waited >= SILENT_CHECK_DRAIN_WAIT_SECS {
                    return (observation, None);
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                waited += 1;
            }
            observation.order = crate::services::duress::lock_event_arrived();
            let active =
                duress_still_active_persisting_keyring(&datadir, network, keyring, &api_base_url)
                    .await;
            (observation, active)
        },
        move |(observation, active)| {
            Message::SilentDecoyDuressChecked(result_dir, observation, active)
        },
    )
}

/// How long the launch-time silent clear check waits for a queued activation
/// to drain before giving up on clearing for this launch.
const SILENT_CHECK_DRAIN_WAIT_SECS: u32 = 120;

/// Builds the Phase 4 activation-queue drainer, or `None` when there's nothing
/// to drain (empty queue) or the device key can't be loaded. The drainer fires
/// queued `trigger-with-code` POSTs and retries them with backoff until they
/// land.
fn build_duress_drainer(
    root: &std::path::Path,
) -> Option<crate::services::duress::drain::DuressDrainer> {
    use crate::services::duress::{
        cipher::DeviceKey, drain::DuressDrainer, orchestrator::DuressTrigger, queue::DuressQueue,
    };
    let queue = DuressQueue::new(root);
    if queue.is_empty().unwrap_or(true) {
        return None;
    }
    // Load-only: never mint a fresh key here (see `build_duress_orchestrator`).
    // No usable key → don't drain now; keep the queued entry for a later launch
    // once the original key is readable, rather than minting a key that would
    // drop the entry as undecryptable.
    let cipher = match DeviceKey::load(root) {
        Ok(Some(cipher)) => cipher,
        Ok(None) => return None,
        Err(e) => {
            tracing::warn!("duress: device key unreadable; deferring activation drain: {e}");
            return None;
        }
    };
    let client: std::sync::Arc<dyn DuressTrigger> =
        std::sync::Arc::new(crate::services::coincube::CoincubeClient::new());
    Some(DuressDrainer::new(queue, cipher, client))
}

fn spawn_duress_drainer(root: &std::path::Path) {
    if let Some(drainer) = build_duress_drainer(root) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move { drainer.run_until_empty().await });
        }
    }
}

/// Launch-time drainer as an Iced `Task` (runs in Iced's executor, where
/// `Handle::try_current` may not be available yet). Resumes any pending
/// activation POSTs left by a prior session.
fn duress_drain_task(root: &std::path::Path) -> Task<Message> {
    match build_duress_drainer(root) {
        Some(drainer) => Task::perform(async move { drainer.run_until_empty().await }, |()| {
            Message::DuressDrainComplete
        }),
        None => Task::none(),
    }
}

/// The Connect session a Cube with a Vault restores at open: the active
/// account of its chain folder's `connect.json`, saved by an earlier sign-in.
/// A Bitcoin Cube and a Bitcoin Blake2b Cube on its own node share it; each
/// reads only its own chain's folder. Both sign in on the configured Connect
/// API, so a session another host issued (a Connect-served Cube's, saved in
/// the same folder) is never restored: its token would go to the configured
/// API.
pub(crate) fn saved_connect_session(
    datadir: &CoincubeDirectory,
    chain: crate::chain::ChainId,
) -> Option<(
    Arc<tokio::sync::RwLock<crate::services::connect::client::auth::AccessTokenResponse>>,
    String,
)> {
    crate::services::connect::client::cache::ConnectCache::from_file(
        &datadir.network_directory(chain),
    )
    .ok()
    .and_then(|c| c.active_account().cloned())
    .filter(|account| account.issued_by(None) && account.has_tokens())
    .map(|account| {
        (
            Arc::new(tokio::sync::RwLock::new(account.tokens)),
            account.email,
        )
    })
}

/// Asks Connect whether duress has been cleared, with a session already saved
/// on this computer (the locked screen offers no sign-in). Which saved
/// sessions are tried, and which are trusted, is
/// [`crate::services::duress::clear_check::duress_still_active`]: the OS
/// keyring's session and every chain folder's `connect.json` for a lock that
/// records its account, the launch network's folder only for one that does
/// not. The message is `Some(active)` from a trusted answer, or `None` when
/// none could be had; `None` is treated as "still locked" so a failed check
/// never opens a sign-in form.
fn duress_state_check_task(
    datadir: CoincubeDirectory,
    network: Option<bitcoin::Network>,
) -> Task<Message> {
    duress_state_check_task_at(datadir, network, crate::services::coincube_api_base_url())
}

/// [`duress_state_check_task`] against the Connect API at `api_base_url`.
fn duress_state_check_task_at(
    datadir: CoincubeDirectory,
    network: Option<bitcoin::Network>,
    api_base_url: String,
) -> Task<Message> {
    use crate::app::view::duress::active_screen::Message as DuressMsg;
    use crate::services::duress::clear_check::duress_still_active_persisting_keyring;
    let keyring = keyring_session_for_duress_check(datadir.path());
    Task::perform(
        async move {
            duress_still_active_persisting_keyring(&datadir, network, keyring, &api_base_url).await
        },
        |active: Option<bool>| Message::Duress(DuressMsg::StateChecked(active)),
    )
}

/// The saved keyring sign-in for the locked screen's check, read on the
/// update thread through the Connect panel's own reader, and only for a lock
/// that records its account: the check for one that does not never consults
/// the keyring, so it must not touch it (on macOS a keychain read can raise a
/// prompt over the locked screen).
fn keyring_session_for_duress_check(
    root: &std::path::Path,
) -> Option<crate::services::duress::clear_check::KeyringSession> {
    let records_account = crate::services::duress::DuressLocalState::load(root)
        .is_ok_and(|st| st.lock_account().is_some());
    if !records_account {
        return None;
    }
    let saved = crate::app::state::connect::account::load_session_from_keyring()?;
    Some(crate::services::duress::clear_check::KeyringSession {
        user_id: saved.user_id(),
        access_token: saved.access_token().to_string(),
        refresh_token: saved.refresh_token().to_string(),
    })
}

/// Whether an activation POST from this computer is still queued for Connect
/// and can still be sent. Without a readable device key the drainer never
/// runs (`build_duress_drainer`), so the entry would never leave the queue and
/// holding the lock on it would hold it for ever.
fn activation_still_queued(root: &std::path::Path) -> bool {
    let queued = crate::services::duress::queue::DuressQueue::new(root)
        .is_empty()
        .map(|empty| !empty)
        .unwrap_or(false);
    queued
        && matches!(
            crate::services::duress::cipher::DeviceKey::load(root),
            Ok(Some(_))
        )
}

/// Builds the [`DuressOrchestrator`] for this data directory — the single
/// production trust anchor for local duress activation (journal → enqueue →
/// spawn POST → wipe → persist; see
/// `services/duress/orchestrator.rs::activate`). Do NOT re-inline that sequence
/// here: keeping it in one place is the whole point of this consolidation.
///
/// Infallible by design: if the device key can't be read the orchestrator is
/// still built (with no cipher) so the wipe — the on-device trust anchor —
/// always runs; only the server POST is skipped. The wipe target set is every
/// network's Cube material, matching the launch-time reconcile, so a PIN unlock
/// on one network can't leave another network's Cubes on disk.
fn build_duress_orchestrator(
    root: &std::path::Path,
) -> (
    crate::services::duress::orchestrator::DuressOrchestrator,
    bool,
) {
    use crate::services::duress::{
        cipher::DeviceKey,
        journal::WipeJournal,
        orchestrator::{DuressOrchestrator, DuressTrigger},
        queue::DuressQueue,
        wipe::CubeWiper,
        DuressLocalState,
    };

    // load() maps a missing file to default; a real read error is logged and we
    // proceed with a default so the wipe + lock still happen (the local lock
    // takes priority over preserving an already-unreadable file).
    let local_state = DuressLocalState::load(root).unwrap_or_else(|e| {
        error!(
            "duress: reading duress state failed during activation; the server lock \
             may be skipped, but wiping and locking locally anyway: {e}"
        );
        DuressLocalState::default()
    });
    let journal = WipeJournal::new(root);
    let queue = DuressQueue::new(root);
    let discovery = duress_wipe_targets(root);
    let discovery_incomplete = discovery.incomplete;
    let wipe = CubeWiper::new(discovery.targets, journal.clone());
    // Load-only: NEVER mint a fresh key on the activation path. A fresh key
    // can't decrypt a `duress_code` sealed under the original, and minting one
    // would let the drainer drop the queued POST as undecryptable (and clobber
    // the key slot, defeating recovery if the original key later returns).
    // Absent or unreadable key → cipher = None → the POST is left for the
    // launch-time drainer once the key is back; the wipe never depends on it.
    let cipher = match DeviceKey::load(root) {
        Ok(cipher) => cipher,
        Err(e) => {
            error!("duress: device key unreadable at activation; server POST deferred: {e}");
            None
        }
    };
    let client: std::sync::Arc<dyn DuressTrigger> =
        std::sync::Arc::new(crate::services::coincube::CoincubeClient::new());
    #[cfg(not(test))]
    let shredder: std::sync::Arc<dyn crate::services::duress::shred::KeystoreShredder> =
        std::sync::Arc::new(crate::services::duress::shred::OsKeystoreShredder);
    #[cfg(test)]
    let shredder: std::sync::Arc<dyn crate::services::duress::shred::KeystoreShredder> =
        std::sync::Arc::new(crate::services::duress::shred::NoopShredder);

    (
        DuressOrchestrator::new(
            local_state,
            root.to_path_buf(),
            journal,
            queue,
            wipe,
            cipher,
            client,
            // No event channel: the caller transitions to the cryptic screen when
            // the activation task completes, not via DuressEvent.
            None,
        )
        .with_shredder(shredder),
        discovery_incomplete,
    )
}

/// Drives a local duress activation to completion through the orchestrator.
/// Errors are logged, never propagated — the caller locks into the cryptic
/// screen regardless (a wipe that failed every retry leaves the journal for the
/// launch-time reconcile to finish). When `keep_journal` is `true` (for example
/// because a sibling daemon or managed Tor timed out while stopping, or root
/// directory discovery was incomplete), the wipe still runs immediately on
/// quiescent files while retaining `WIPE_JOURNAL_FILE` / `wipe_pending` so
/// next launch cleans up any late writes or missed networks.
async fn run_local_duress_activation(
    root: &std::path::Path,
    account_id: Option<String>,
    keep_journal: bool,
) {
    let (mut orchestrator, discovery_incomplete) = build_duress_orchestrator(root);
    if let Err(e) = orchestrator
        .activate_with_journal_retention(account_id, keep_journal || discovery_incomplete)
        .await
    {
        error!(
            "duress: activation reported an error (device still locks into the cryptic \
             screen; the wipe is retried on next launch): {e}"
        );
    }
}

/// Bounded shutdown of Cube-writing subprocesses/daemons followed by local
/// duress activation. Factored out of [`Tab::activate_local_duress`] so both
/// production activation and deterministic timeout tests drive the exact same
/// shutdown-wait and journal-retention logic.
async fn run_shutdown_and_local_duress_activation(
    datadir: CoincubeDirectory,
    root: std::path::PathBuf,
    account_id: Option<String>,
    spark_backend: Option<Arc<crate::app::wallets::spark::SparkBackend>>,
    skip_shutdown_waits: bool,
    tor_timeout: std::time::Duration,
    daemon_timeout: std::time::Duration,
) {
    let keep_journal = if skip_shutdown_waits {
        warn!(
            "duress: no local recovery marker could be persisted before shutdown waits; \
             skipping shutdown waits to start best-effort wipe immediately"
        );
        true
    } else {
        let activating_spark_stopped = match spark_backend {
            Some(spark) => {
                spark
                    .shutdown_fast(
                        std::time::Duration::from_millis(500),
                        std::time::Duration::from_millis(500),
                    )
                    .await
            }
            None => true,
        };
        let all_spark_stopped = crate::app::breez_spark::client::shutdown_all_spark_clients_for(
            &root,
            std::time::Duration::from_millis(500),
            std::time::Duration::from_millis(500),
        )
        .await;
        let spark_stopped = activating_spark_stopped && all_spark_stopped;

        let tor_dir = datadir.clone();
        let tor_guard = InFlightTorStopGuard::enter(&root);
        let tor_stopped = matches!(
            tokio::time::timeout(
                tor_timeout,
                tokio::task::spawn_blocking(move || {
                    let _guard = tor_guard;
                    crate::node::tor::stop_managed_tor_for(&tor_dir);
                }),
            )
            .await,
            Ok(Ok(()))
        );
        let daemons_stopped = matches!(
            tokio::task::spawn_blocking(move || {
                crate::daemon::stopping::wait_for_all(daemon_timeout)
            })
            .await,
            Ok(true)
        );
        let reap_root = root.clone();
        let tracked_reaped = matches!(
            tokio::task::spawn_blocking(move || {
                crate::services::duress::subprocesses::terminate_and_reap_tracked_subprocesses(
                    &reap_root,
                    std::time::Duration::from_millis(500),
                )
            })
            .await,
            Ok(true)
        );
        let bitcoind_live = managed_bitcoind_has_live_owners(&root);
        let keep = !spark_stopped
            || !tor_stopped
            || !daemons_stopped
            || !tracked_reaped
            || bitcoind_live
            || any_background_subprocess_stopping(&root);
        if keep {
            warn!(
                "duress: subprocess/daemon shutdown not confirmed complete before wipe \
                 (spark_stopped={spark_stopped}, tor_stopped={tor_stopped}, \
                 daemons_stopped={daemons_stopped}, tracked_reaped={tracked_reaped}, \
                 bitcoind_live={bitcoind_live}); retaining recovery markers for cleanup"
            );
        }
        keep
    };
    run_local_duress_activation(&root, account_id, keep_journal).await;
}

#[derive(Debug)]
pub enum Message {
    StartClaimInstaller,
    /// The copy installer this tab hosts is done: cancelled, or `created` its
    /// Bitcoin Blake2b copy. The pane closes this tab and returns to the
    /// source App (`owner`); after a creation, to its Tools › Split coins.
    CopyInstallFinished {
        owner: app::cache::AppGeneration,
        created: bool,
    },
    /// An App callback is valid only for the App generation that emitted it.
    /// A retained Launcher tab can otherwise reuse this tab ID after Lock.
    AppAsync(u64, Box<Message>),
    /// A verified settings duress marker survives an App generation change.
    /// The proof is one-use and bound to the original data root/Cube.
    LocalDuress(crate::services::unlock::throttle::VerifiedSeedExportDuress),
    ForkAsync(u64, Box<Message>),
    ForkTaskFinished(u64, u64),
    Launch(home::Message),
    Install(installer::Message),
    Load(loader::Message),
    Run(app::Message),
    PinEntry(crate::pin_entry::Message),
    PasskeyUnlock(crate::passkey_unlock::Message),
    /// Frame clock only while a selected Launcher details face turns toward
    /// the existing PIN/passkey screen. It never changes unlock authority.
    UnlockMotionTick(Instant),
    /// Clock for the opening on the Cube: every frame while the Cube moves,
    /// slower while only its edge light breathes. Presentation only.
    OpeningTick(Instant),
    /// Cancel on a stalled opening: back to the Launcher, the Cube locked.
    CancelOpening,
    /// Go on into the Cube while its Spark wallet is still loading.
    OpenWithoutSpark,
    /// Messages from the cryptic "Duress Mode Activated" screen.
    Duress(crate::app::view::duress::active_screen::Message),
    /// The background activation-queue drainer finished (queue emptied). No-op
    /// at the UI level — the drainer did its work as a side effect.
    DuressDrainComplete,
    /// Silent background Connect clear check while inside a Stealth Decoy
    /// Session. If Connect confirms `Some(false)` and no activation POST or
    /// selective scrub is pending, clears `active` + `decoy_session_active`
    /// silently on disk.
    SilentDecoyDuressChecked(CoincubeDirectory, SilentDecoyCheck, Option<bool>),
    /// Selective real-Cube teardown and scrub during Stealth Decoy Session
    /// activation has finished. Now safe to launch the Decoy Cube directly
    /// without racing pre-existing Real Cube daemons or Spark/Tor shutdown.
    DecoyScrubComplete {
        datadir: CoincubeDirectory,
        chain: crate::chain::ChainId,
        decoy_cube_id: String,
        /// Which activation's stashed signer this completion may open.
        activation: u64,
        /// The required teardown and selective scrub both succeeded.
        ready: bool,
    },
    /// Local duress activation finished (orchestrator returned): lock into the
    /// cryptic screen. The wipe has already run inside the activation task, so
    /// no Cube data reaches this transition.
    DuressActivated {
        datadir: CoincubeDirectory,
        network: bitcoin::Network,
        queue_pending: bool,
    },
    /// A passkey unlock succeeded, but the session it parked its signer in was
    /// closed before the wallets finished loading — a lock, a return to the
    /// launcher, or a duress activation.
    ///
    /// Its own message rather than an `Err` through
    /// [`Message::WalletsLoadedAfterUnlock`]: that handler treats every signer
    /// error as "carry on with the session's signer", which would drop the
    /// user *inside* a Cube that is supposed to be locked, with no Spark and
    /// no P2P, and the explanation only in the log.
    ///
    /// Carries nothing — the tab is still in [`State::PasskeyUnlock`] at this
    /// point (nothing mutates it between the assertion and the load), so the
    /// screen just returns to its prompt.
    PasskeyRelocked,
    WalletsLoadedAfterUnlock {
        generation: u64,
        connect_client: Option<crate::services::coincube::CoincubeClient>,
        /// The session the App takes in place of `connect.json` / the
        /// keychain's, when the unlock carries the Launcher's adopted one
        /// (`PinEntry::carries_connect_session` /
        /// `PasskeyUnlock::carries_connect_session`). `None` keeps the App's
        /// own sign-in.
        app_session: Option<crate::services::coincube::CoincubeClient>,
        /// Set when the post-unlock seed-file migration aborted. The Cube still
        /// opens and its files are untouched, but the upgrade did not happen and
        /// the user is told rather than only the log.
        migration_error: Option<String>,
        /// Set when the Cube's Connect encryption key could not be derived
        /// *despite* a seed file being present (`PLAN-connect-blinding` D2).
        /// Same contract as `migration_error`: the Cube opens fine, but the
        /// consequence is invisible — the Cube never registers with Connect and
        /// its Contacts cannot share keys with it — so it is told, not only
        /// logged.
        enc_key_error: Option<String>,
        /// The Cube master signer the unlock resolved (`Ok(None)` for a
        /// seed-less Cube). On `Err` the handler falls back to the signer the
        /// unlock parked in the session ([`app::cube_signer::CubeSigner::after_failed_unlock_load`]).
        cube_signer:
            Result<Option<app::cube_signer::CubeSigner>, app::cube_signer::CubeSignerError>,
        /// The Spark load the unlock started as its own task, so that it
        /// runs beside the Vault's daemon start: the Loader waits for it only
        /// where it builds the App. Settled already for a Cube without a
        /// Vault, which has no daemon to start. Without a backend it settles
        /// to the reason; that is non-fatal, and the Spark panels explain it.
        /// Dropping it aborts a load still under way.
        spark: app::breez_spark::SparkStartup,
        config: app::Config,
        datadir: CoincubeDirectory,
        network: bitcoin::Network,
        cube: app::settings::CubeSettings,
        wallet_settings: Option<WalletSettings>,
        internal_bitcoind: Option<crate::node::bitcoind::Bitcoind>,
        backup: Option<crate::backup::Backup>,
    },
    /// Bubbles up to GUI level to toggle the theme
    ToggleTheme,
    /// Bubbles up to the pane so it can focus the Home tab on its
    /// Connect section — fired when the user clicks "Sign In" on the
    /// inline prompt rendered by a Connect-requiring feature page
    /// (Spark → Settings → Lightning Address, Cube → Settings →
    /// Members).
    OpenConnectSignIn,
    /// Bubbles up to the pane so it can focus the Home tab on its Connect →
    /// Plan & Billing section — fired when the user clicks "View plans" on a
    /// paid-feature locked card outside the Connect page (Settings → Vault
    /// Recovery Alerts).
    OpenPlanBilling,
    /// Bubbles up to the pane on a Home-tab login edge so it can
    /// broadcast a session re-check to every open Cube tab.
    ConnectSignedIn,
    /// Re-lock the open Cube: drop the `App` (and with it the decrypted signer,
    /// and the Spark bridge subprocess), zeroize the session
    /// PIN, and return to the PIN screen for the same Cube.
    ///
    /// Fired by the idle timer and by the explicit "Lock" control. Before this
    /// existed, the only route out of `App` was back to `Home`, which left the
    /// seed resident until the process exited, and there was no idle re-lock at
    /// all.
    LockCube,
    /// Show the Launcher without discarding this App session. The pane owns
    /// the tab switch, so this is bubbled up rather than handled here.
    OpenLauncher,
    /// Open the Launcher's Create Cube form without discarding this App
    /// session, for migrating a legacy Taproot Vault to a new P2WSH Vault.
    MigrateToP2wshVault,
    OpenSettings(PreferencesSource),
    OpenSettingsSection(
        PreferencesSource,
        crate::gui::settings_sheet::Area,
        crate::gui::settings_sheet::Section,
    ),
    /// The Launcher dock's network activity source. The GUI saves it only
    /// while the sending tab is still showing the Launcher.
    HomeDevicePreference(crate::app::settings::preferences::PreferenceChange),
    /// Explicitly lock the Cube and return to the Launcher in this tab.
    LockCubeToLauncher,
    /// [`Self::LockCubeToLauncher`], then open the Launcher's delete
    /// confirmation for that Cube (an import abandoned before it finished).
    LockCubeToDelete,
    /// Completion of an authenticated fork installer generation.
    ForkInstallCompleted(u64, installer::Message),
}

/// The screen that emitted a queued App Preferences request. App requests
/// retain their generation so a later Cube session cannot reuse the intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreferencesSource {
    Home,
    App(u64),
}

/// A closed loader can still have queued worker results with transferred
/// resource ownership. Reject the result without ever admitting a new App.
pub(crate) fn discard_closed_loader_result(message: Message) {
    fn stop_embedded(daemon: &Arc<dyn crate::daemon::Daemon + Sync + Send>) {
        if daemon.backend().is_embedded() {
            if let Err(error) = tokio::runtime::Handle::current().block_on(daemon.stop()) {
                tracing::error!("Closed loader daemon stop failed: {error}");
            }
        }
    }

    match message {
        Message::AppAsync(_, nested) | Message::ForkAsync(_, nested) => {
            discard_closed_loader_result(*nested);
        }
        Message::Load(loader::Message::Started(Ok((daemon, pending, _)))) => {
            stop_embedded(&daemon);
            // PendingForkNode owns its node until admitted by a live Loader.
            drop(pending);
        }
        Message::Load(loader::Message::Synced(Ok((_, _, daemon, node, _, _))))
        | Message::Load(loader::Message::App(Ok((_, _, _, daemon, _, node)))) => {
            stop_embedded(&daemon);
            if let Some(node) = node {
                node.stop();
            }
        }
        Message::Load(loader::Message::WalletsLoaded {
            daemon, bitcoind, ..
        }) => {
            stop_embedded(&daemon);
            if let Some(node) = bitcoind {
                node.stop();
            }
        }
        Message::Load(loader::Message::Loaded(Ok((daemon, _)))) => {
            stop_embedded(&daemon);
        }
        Message::WalletsLoadedAfterUnlock {
            internal_bitcoind: Some(node),
            ..
        } => node.stop(),
        _ => {}
    }
}

/// The Spark load an unlock hands on. With a Vault it is returned still
/// running, so the Loader starts the daemon beside it and waits for Spark
/// only where it builds the App. Without a Vault there is no daemon start to
/// overlap: the load is finished here, before the App is built, as it always
/// was. Both unlock paths (PIN and passkey) go through this.
async fn spark_for_unlock(
    spark: app::breez_spark::SparkStartup,
    wallet_settings: Option<&WalletSettings>,
) -> app::breez_spark::SparkStartup {
    if wallet_settings.is_some() {
        spark
    } else {
        spark.finish().await
    }
}

/// Spark for a Cube an installer has just saved: the one its restore started,
/// else the one the installer was launched with. With neither, a restore that
/// tried and failed says why; one that had nothing to start leaves the
/// installer's own reason.
fn restored_or_installer_spark(
    restored: app::breez_spark::SparkOutcome,
    installer: app::breez_spark::SparkOutcome,
) -> app::breez_spark::SparkOutcome {
    use app::breez_spark::SparkUnavailable;
    restored.or_else(|reason| {
        installer.map_err(|held| match reason {
            SparkUnavailable::NoSigner => held,
            tried => tried,
        })
    })
}

/// A Spark load's result as the App takes it: a failure is logged and the
/// Cube opens without Spark, knowing why.
fn spark_outcome(
    loaded: Result<Arc<app::breez_spark::SparkClient>, app::breez_spark::SparkLoadError>,
) -> app::breez_spark::SparkOutcome {
    match loaded {
        Ok(client) => Ok(Arc::new(app::wallets::SparkBackend::new(client))),
        Err(e) => {
            tracing::warn!("Spark did not start, continuing without it: {}", e);
            Err((&e).into())
        }
    }
}

#[cfg(test)]
mod admitted_app_startup_tests {
    use super::*;
    use iced_runtime::futures::futures::StreamExt;

    fn recovery_route(message: &Message) -> bool {
        matches!(message,
            Message::AppAsync(_, nested)
                if matches!(nested.as_ref(), Message::Run(app::Message::View(
                    app::view::Message::Menu(app::menu::Menu::Cube(
                        app::menu::CubeSubMenu::Settings(app::menu::CubeSettingsOption::Recovery)
                    ))
                )))
        )
    }

    async fn held_recovery_route(task: Task<Message>) -> Message {
        let mut stream = iced_runtime::task::into_stream(task).expect("admitted App startup work");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Some(action) = stream.next().await {
                if let iced_runtime::Action::Output(message) = action {
                    if recovery_route(&message) {
                        return message;
                    }
                }
            }
            panic!("admitted App startup lost its Recovery route");
        })
        .await
        .expect("Recovery route completed within the fixture bound")
    }

    #[test]
    fn newly_admitted_app_startup_and_recovery_route_reject_stale_generation() {
        std::thread::Builder::new()
            .name("admitted-app-startup".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                let _guard = crate::app::session::test_guard();
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _enter = runtime.enter();
                let path = std::env::temp_dir()
                    .join(format!("admitted-app-startup-{}", uuid::Uuid::new_v4()));
                let root = CoincubeDirectory::new(path.clone());
                let (fixture, wallet) = crate::app::shell_tests::bitcoin_app(&path);
                let settings = fixture.cube_settings().clone();
                let cache = fixture.cache().clone();
                let daemon = crate::app::shell_tests::fixture_daemon(&fixture);
                drop(fixture);
                let make_loader = || {
                    let (loader, startup) = Loader::new(
                        root.clone(),
                        app::Config::new(false),
                        settings.network.bitcoin_network(),
                        None,
                        None,
                        None,
                        settings.clone(),
                        None,
                        crate::app::breez_spark::SparkStartup::none(),
                    );
                    drop(startup);
                    loader
                };
                let admit = |tab: &mut Tab| {
                    tab.pending_recovery_route = Some((
                        root.clone(),
                        settings.network,
                        settings.id.clone(),
                    ));
                    tab.update(Message::Load(loader::Message::WalletsLoaded {
                        cube_signer: None,
                        cache: cache.clone(),
                        wallet: wallet.clone(),
                        config: app::Config::new(false),
                        daemon: daemon.clone(),
                        datadir: root.clone(),
                        bitcoind: None,
                        cube_settings: settings.clone(),
                    }))
                };

                let mut tab = Tab::new(1, State::Loader(make_loader()));
                let first = admit(&mut tab);
                assert!(matches!(tab.state, State::App(_)));
                let first_generation = tab.app_generation_token().unwrap();
                let stale = runtime.block_on(held_recovery_route(first));
                assert!(matches!(stale, Message::AppAsync(generation, _) if generation == first_generation));

                drop(tab.update(Message::LockCubeToLauncher));
                assert!(matches!(tab.state, State::Home(_)));
                tab.state = State::Loader(make_loader());
                let second = admit(&mut tab);
                let second_generation = tab.app_generation_token().unwrap();
                assert_ne!(first_generation, second_generation);
                let current = runtime.block_on(held_recovery_route(second));
                assert!(matches!(tab.state, State::App(_)));
                assert_eq!(tab.update(stale).units(), 0);
                let State::App(app) = &tab.state else { unreachable!() };
                assert!(!matches!(app.current_menu_for_test(),
                    app::menu::Menu::Cube(app::menu::CubeSubMenu::Settings(
                        app::menu::CubeSettingsOption::Recovery
                    ))));
                drop(tab.update(current));
                let State::App(app) = &tab.state else { unreachable!() };
                assert!(matches!(app.current_menu_for_test(),
                    app::menu::Menu::Cube(app::menu::CubeSubMenu::Settings(
                        app::menu::CubeSettingsOption::Recovery
                    ))));
                drop(tab);
                std::fs::remove_dir_all(path).ok();
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// Set when a Spark load's future is dropped, finished or not: what
    /// drops a half-built Spark client (its bridge is `kill_on_drop`).
    struct DropFlag(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn spark_fixture() -> Arc<app::wallets::SparkBackend> {
        Arc::new(app::wallets::SparkBackend::new(Arc::new(
            app::breez_spark::SparkClient::disconnected_for_test(),
        )))
    }

    #[test]
    fn a_saved_cube_takes_the_restored_spark_then_the_installers_then_the_reason() {
        use app::breez_spark::SparkUnavailable::{NoApiKey, NoSigner, StartFailed};
        let (restored, held) = (spark_fixture(), spark_fixture());

        let both = restored_or_installer_spark(Ok(restored.clone()), Ok(held.clone()));
        assert!(Arc::ptr_eq(&both.unwrap(), &restored));
        let kept = restored_or_installer_spark(Err(NoSigner), Ok(held.clone()));
        assert!(Arc::ptr_eq(&kept.unwrap(), &held));

        for (restored, installer, reason) in [
            (NoApiKey, NoSigner, NoApiKey),
            (NoSigner, NoApiKey, NoApiKey),
            (StartFailed, NoApiKey, StartFailed),
            (NoSigner, NoSigner, NoSigner),
        ] {
            let outcome = restored_or_installer_spark(Err(restored), Err(installer));
            assert_eq!(outcome.err(), Some(reason));
        }
    }

    /// A Spark load that runs until `gate` opens (or forever if it never
    /// does), raising `dropped` whenever its future goes away.
    fn gated_spark(
        gate: tokio::sync::oneshot::Receiver<()>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
        loads: Arc<std::sync::atomic::AtomicUsize>,
    ) -> app::breez_spark::SparkStartup {
        let flag = DropFlag(dropped);
        app::breez_spark::SparkStartup::spawn(async move {
            let _flag = flag;
            loads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match gate.await {
                Ok(()) => Ok(spark_fixture()),
                Err(_) => std::future::pending().await,
            }
        })
    }

    /// Run `test` on the bounded stack and current-thread runtime the App
    /// fixtures need, with a Bitcoin App fixture's parts.
    fn with_fixture(
        name: &'static str,
        test: impl FnOnce(
                &tokio::runtime::Runtime,
                CoincubeDirectory,
                app::settings::CubeSettings,
                app::cache::Cache,
                Arc<Wallet>,
                Arc<dyn crate::daemon::Daemon + Sync + Send>,
            ) + Send
            + 'static,
    ) {
        std::thread::Builder::new()
            .name(name.into())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let _guard = crate::app::session::test_guard();
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _enter = runtime.enter();
                let path = std::env::temp_dir().join(format!("{name}-{}", uuid::Uuid::new_v4()));
                let root = CoincubeDirectory::new(path.clone());
                let (fixture, wallet) = crate::app::shell_tests::bitcoin_app(&path);
                let settings = fixture.cube_settings().clone();
                let cache = fixture.cache().clone();
                let daemon = crate::app::shell_tests::fixture_daemon(&fixture);
                drop(fixture);
                test(&runtime, root, settings, cache, wallet, daemon);
                std::fs::remove_dir_all(path).ok();
            })
            .unwrap()
            .join()
            .unwrap();
    }

    fn loader_with(
        root: &CoincubeDirectory,
        settings: &app::settings::CubeSettings,
        spark: app::breez_spark::SparkStartup,
    ) -> Loader {
        let (loader, startup) = Loader::new(
            root.clone(),
            app::Config::new(false),
            settings.network.bitcoin_network(),
            None,
            None,
            None,
            settings.clone(),
            None,
            spark,
        );
        drop(startup);
        loader
    }

    fn vault_loaded(
        root: &CoincubeDirectory,
        settings: &app::settings::CubeSettings,
        cache: &app::cache::Cache,
        wallet: &Arc<Wallet>,
        daemon: &Arc<dyn crate::daemon::Daemon + Sync + Send>,
    ) -> Message {
        Message::Load(loader::Message::WalletsLoaded {
            cube_signer: None,
            cache: cache.clone(),
            wallet: wallet.clone(),
            config: app::Config::new(false),
            daemon: daemon.clone(),
            datadir: root.clone(),
            bitcoind: None,
            cube_settings: settings.clone(),
        })
    }

    fn vault_settings() -> WalletSettings {
        WalletSettings {
            name: "Vault".into(),
            alias: None,
            descriptor_checksum: "kt6ht0kt".into(),
            pinned_at: Some(1_720_000_000),
            keys: Vec::new(),
            hardware_wallets: Vec::new(),
            start_internal_bitcoind: Some(false),
            pending_rescan: None,
            keychain_keys_recorded: false,
        }
    }

    /// The choice both unlock paths make: hand a running Spark load on when
    /// there is a Vault (its daemon starts beside it), finish it first when
    /// there is none.
    #[test]
    fn an_unlock_overlaps_spark_only_when_there_is_a_vault() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let bound = std::time::Duration::from_secs(5);

        let (_release, gate) = tokio::sync::oneshot::channel();
        let spark = gated_spark(gate, Arc::default(), Arc::default());
        let handed = runtime
            .block_on(tokio::time::timeout(
                bound,
                spark_for_unlock(spark, Some(&vault_settings())),
            ))
            .expect("with a Vault the unlock does not wait for Spark");
        assert!(handed.outcome().is_none(), "handed on still loading");

        let (release, gate) = tokio::sync::oneshot::channel();
        let spark = gated_spark(gate, Arc::default(), Arc::default());
        let mut finishing = Box::pin(spark_for_unlock(spark, None));
        assert!(
            runtime
                .block_on(tokio::time::timeout(
                    std::time::Duration::from_millis(200),
                    &mut finishing,
                ))
                .is_err(),
            "without a Vault the unlock waits for Spark"
        );
        release.send(()).unwrap();
        let finished = runtime
            .block_on(tokio::time::timeout(bound, finishing))
            .expect("and finishes once Spark has");
        assert!(matches!(finished.outcome(), Some(Ok(_))));
    }

    #[test]
    fn an_unlocked_vault_starts_its_daemon_while_spark_still_loads() {
        with_fixture("unlock-overlap", |_runtime, root, settings, _, _, _| {
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (_release, gate) = tokio::sync::oneshot::channel();
            let spark = gated_spark(gate, dropped.clone(), Arc::default());
            let mut tab = Tab::new(1, State::Home(Home::new(root.clone(), None).0));
            let completion = |generation, spark| Message::WalletsLoadedAfterUnlock {
                generation,
                connect_client: None,
                app_session: None,
                migration_error: None,
                enc_key_error: None,
                cube_signer: Ok(None),
                spark,
                config: app::Config::new(false),
                datadir: root.clone(),
                network: settings.network.bitcoin_network(),
                cube: settings.clone(),
                wallet_settings: Some(vault_settings()),
                internal_bitcoind: None,
                backup: None,
            };
            let old_generation = tab.opening_generation;
            tab.stop_in_background();
            let obsolete = completion(old_generation, app::breez_spark::SparkStartup::none());
            assert_eq!(tab.update(obsolete).units(), 0);
            assert!(matches!(tab.state, State::Home(_)));
            let startup = tab.update(completion(tab.opening_generation, spark));
            let State::Loader(loader) = &tab.state else {
                panic!("the Vault's Loader opens without waiting for Spark");
            };
            assert!(loader.spark.outcome().is_none(), "Spark is still loading");
            assert!(
                startup.units() > 0,
                "the Loader's daemon connect/start is already issued"
            );
            assert!(!dropped.load(std::sync::atomic::Ordering::SeqCst));
        });
    }

    /// A seed-only Cube opened from a restore's Open it keeps the account the
    /// restore signed in with: the App takes the session its unlock carries
    /// in place of the keychain's. An unlock that carries none leaves the App
    /// to its own sign-in, as before.
    #[test]
    fn a_seed_only_cube_takes_the_session_its_unlock_carries() {
        with_fixture("unlock-carries-session", |_runtime, root, _, _, _, _| {
            let open = |app_session: Option<crate::services::coincube::CoincubeClient>| {
                let mut tab = Tab::new(1, State::Home(Home::new(root.clone(), None).0));
                let chain = crate::chain::ChainId::Bitcoin;
                drop(tab.update(Message::WalletsLoadedAfterUnlock {
                    generation: tab.opening_generation,
                    connect_client: app_session.clone(),
                    app_session,
                    migration_error: None,
                    enc_key_error: None,
                    cube_signer: Ok(None),
                    spark: app::breez_spark::SparkStartup::none(),
                    config: app::Config::new(false),
                    datadir: root.clone(),
                    network: chain.bitcoin_network(),
                    cube: app::settings::CubeSettings::new("Restored".into(), chain),
                    wallet_settings: None,
                    internal_bitcoind: None,
                    backup: None,
                }));
                let State::App(app) = &tab.state else {
                    panic!("a seed-only Cube opens its App at once");
                };
                app.authenticated_coincube_client()
                    .and_then(|client| client.token().map(str::to_owned))
            };

            let mut restore =
                crate::services::coincube::CoincubeClient::for_test("http://127.0.0.1:9");
            restore.set_token("restore-session");
            assert_eq!(open(Some(restore)).as_deref(), Some("restore-session"));
            assert_eq!(open(None), None, "the App signs in on its own");
        });
    }

    /// A Vault Cube opened from a restore's Open it keeps the account the
    /// restore signed in with instead of restoring another account cached in
    /// `connect.json`. An unlock that carries no session still restores
    /// `connect.json`, as before.
    #[test]
    fn a_vault_cube_takes_the_session_its_unlock_carries_over_connect_json() {
        use crate::services::connect::client::{
            auth::AccessTokenResponse,
            cache::{update_connect_cache, CacheAccountAction},
        };

        with_fixture(
            "unlock-vault-carries-session",
            |runtime, root, settings, cache, wallet, daemon| {
                let network_dir = root.network_directory(settings.network);
                std::fs::create_dir_all(network_dir.path()).unwrap();
                runtime
                    .block_on(update_connect_cache(
                        &network_dir,
                        &AccessTokenResponse {
                            access_token: "saved-account-99".into(),
                            refresh_token: "saved-refresh-99".into(),
                            expires_at: chrono::Utc::now().timestamp() + 3600,
                        },
                        "account99@example.invalid",
                        CacheAccountAction::NewLogin,
                    ))
                    .unwrap();
                assert_eq!(
                    saved_connect_session(&root, settings.network).map(|(_, email)| email),
                    Some("account99@example.invalid".to_string()),
                    "fixture pre-populates connect.json with another account"
                );

                let open = |app_session: Option<crate::services::coincube::CoincubeClient>| {
                    let mut tab = Tab::new(1, State::Home(Home::new(root.clone(), None).0));
                    drop(tab.update(Message::WalletsLoadedAfterUnlock {
                        generation: tab.opening_generation,
                        connect_client: app_session.clone(),
                        app_session,
                        migration_error: None,
                        enc_key_error: None,
                        cube_signer: Ok(None),
                        spark: app::breez_spark::SparkStartup::none(),
                        config: app::Config::new(false),
                        datadir: root.clone(),
                        network: settings.network.bitcoin_network(),
                        cube: settings.clone(),
                        wallet_settings: Some(vault_settings()),
                        internal_bitcoind: None,
                        backup: None,
                    }));
                    assert!(
                        matches!(tab.state, State::Loader(_)),
                        "a Vault Cube hands off through Loader"
                    );
                    drop(tab.update(vault_loaded(&root, &settings, &cache, &wallet, &daemon)));
                    let State::App(app) = &tab.state else {
                        panic!("Vault and Spark settled: the App opens");
                    };
                    let result = (
                        app.authenticated_coincube_client()
                            .and_then(|client| client.token().map(str::to_owned)),
                        app.cache().connect_email.clone(),
                        app.cache().connect_tokens.is_some(),
                    );
                    drop(tab);
                    result
                };

                let mut restore =
                    crate::services::coincube::CoincubeClient::for_test("http://127.0.0.1:9");
                restore.set_token("restore-session");
                assert_eq!(
                    open(Some(restore)),
                    (Some("restore-session".into()), None, false),
                    "Open it must adopt the restore account and ignore connect.json"
                );
                assert_eq!(
                    open(None),
                    (None, Some("account99@example.invalid".into()), true),
                    "ordinary Vault unlocks still restore connect.json"
                );
            },
        );
    }

    #[test]
    fn the_app_waits_for_both_the_vault_and_spark() {
        with_fixture(
            "unlock-joins-spark",
            |runtime, root, settings, cache, wallet, daemon| {
                let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let (release, gate) = tokio::sync::oneshot::channel();
                let spark = gated_spark(gate, dropped.clone(), Arc::default());
                let mut tab = Tab::new(1, State::Loader(loader_with(&root, &settings, spark)));

                // The Vault is ready first: the Loader holds it.
                let held = tab.update(vault_loaded(&root, &settings, &cache, &wallet, &daemon));
                assert!(matches!(tab.state, State::Loader(_)), "no App before Spark");
                // A wake-up before Spark has settled changes nothing.
                drop(tab.update(Message::Load(loader::Message::SparkSettled)));
                assert!(matches!(tab.state, State::Loader(_)));

                // Spark settles: the held task wakes the Loader.
                release.send(()).unwrap();
                let mut stream = iced_runtime::task::into_stream(held).expect("a wake-up task");
                let woke = runtime.block_on(tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    async {
                        while let Some(action) = stream.next().await {
                            if let iced_runtime::Action::Output(message) = action {
                                return message;
                            }
                        }
                        panic!("the hold never woke the Loader");
                    },
                ));
                let woke = woke.expect("Spark settled within the fixture bound");
                assert!(matches!(woke, Message::Load(loader::Message::SparkSettled)));
                drop(tab.update(woke));
                let State::App(app) = &tab.state else {
                    panic!("both loads done: the App is built");
                };
                assert!(app.spark_backend().is_some(), "with the Spark backend");
                drop(tab);
            },
        );
    }

    #[test]
    fn a_vault_ready_after_spark_opens_at_once() {
        with_fixture(
            "unlock-spark-first",
            |_runtime, root, settings, cache, wallet, daemon| {
                let spark = app::breez_spark::SparkStartup::ready(Ok(spark_fixture()));
                let mut tab = Tab::new(1, State::Loader(loader_with(&root, &settings, spark)));
                drop(tab.update(vault_loaded(&root, &settings, &cache, &wallet, &daemon)));
                let State::App(app) = &tab.state else {
                    panic!("Spark had settled: the App is built at once");
                };
                assert!(app.spark_backend().is_some());
                drop(tab);
            },
        );
    }

    #[test]
    fn the_app_and_an_installer_opened_from_it_know_why_spark_is_missing() {
        use app::breez_spark::{SparkStartup, SparkUnavailable};
        with_fixture(
            "unlock-spark-reason",
            |runtime, root, settings, cache, wallet, daemon| {
                let _entered = runtime.enter();
                let spark = SparkStartup::ready(Err(SparkUnavailable::NoApiKey));
                let mut tab = Tab::new(1, State::Loader(loader_with(&root, &settings, spark)));
                drop(tab.update(vault_loaded(&root, &settings, &cache, &wallet, &daemon)));
                let State::App(app) = &tab.state else {
                    panic!("Spark had settled: the App is built at once");
                };
                assert!(app.spark_backend().is_none());
                assert_eq!(app.spark_unavailable(), SparkUnavailable::NoApiKey);

                let (installer, _) = Tab::installer_from_running_app(app, UserFlow::AddWallet)
                    .expect("an installer opens");
                assert_eq!(installer.spark().err(), Some(SparkUnavailable::NoApiKey));
                drop(tab);
            },
        );
    }

    #[test]
    fn leaving_the_loader_aborts_its_spark_load() {
        for (name, hold, leave) in [
            ("spark-abort-cancel", false, true),
            ("spark-abort-cancel-held", true, true),
            ("spark-abort-drop-held", true, false),
        ] {
            with_fixture(
                name,
                move |runtime, root, settings, cache, wallet, daemon| {
                    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let (_release, gate) = tokio::sync::oneshot::channel();
                    let spark = gated_spark(gate, dropped.clone(), Arc::default());
                    let waiting = spark.settled();
                    let mut tab = Tab::new(1, State::Loader(loader_with(&root, &settings, spark)));
                    if hold {
                        drop(tab.update(vault_loaded(&root, &settings, &cache, &wallet, &daemon)));
                        assert!(matches!(tab.state, State::Loader(_)));
                    }
                    if leave {
                        // Cancel on a stalled loading face takes this route.
                        drop(tab.update(Message::Load(loader::Message::View(
                            loader::ViewMessage::SwitchNetwork,
                        ))));
                        assert!(matches!(tab.state, State::Home(_)));
                    } else {
                        drop(tab);
                    }
                    runtime
                        .block_on(tokio::time::timeout(
                            std::time::Duration::from_secs(5),
                            waiting,
                        ))
                        .expect("the abandoned Spark load settles its waiters");
                    assert!(
                        dropped.load(std::sync::atomic::Ordering::SeqCst),
                        "{}: the Spark load (and with it the bridge) was dropped",
                        name
                    );
                },
            );
        }
    }

    /// Cancel, lock or a dropped tab while a Vault waits for Spark stop its
    /// daemon, and never on the UI thread: the poller may be mid-request on
    /// a slow network. The daemon's stop is held open here, so a stop on the
    /// calling thread would block the update until the watchdog lets go.
    #[test]
    fn leaving_a_held_vault_stops_its_daemon_in_the_background() {
        for (name, how) in [
            ("held-stop-cancel", "cancel"),
            ("held-stop-lock", "lock"),
            ("held-stop-drop", "drop"),
        ] {
            with_fixture(
                name,
                move |_runtime, root, settings, cache, wallet, fixture| {
                    let config = fixture.config().cloned().expect("embedded fixture config");
                    let dir = config
                        .data_directory()
                        .expect("fixture data directory")
                        .path()
                        .to_path_buf();
                    let embedded = Arc::new(
                        crate::daemon::embedded::EmbeddedDaemon::unstarted_for_test(config, None),
                    );
                    let daemon: Arc<dyn crate::daemon::Daemon + Sync + Send> = embedded.clone();
                    // Keep its stop waiting until released (or the watchdog fires).
                    let held_open = embedded
                        .handle_for_test()
                        .try_lock_owned()
                        .expect("nothing else holds the fixture daemon");
                    let (release, released) = std::sync::mpsc::channel::<()>();
                    let watchdog = std::thread::spawn(move || {
                        let _ = released.recv_timeout(std::time::Duration::from_secs(10));
                        drop(held_open);
                    });

                    let (_spark_release, gate) = tokio::sync::oneshot::channel();
                    let spark = gated_spark(gate, Arc::default(), Arc::default());
                    let mut tab = Tab::new(1, State::Loader(loader_with(&root, &settings, spark)));
                    drop(tab.update(vault_loaded(&root, &settings, &cache, &wallet, &daemon)));
                    assert!(matches!(tab.state, State::Loader(_)), "the Vault is held");

                    let started = std::time::Instant::now();
                    match how {
                        "cancel" => {
                            drop(tab.update(Message::Load(loader::Message::View(
                                loader::ViewMessage::SwitchNetwork,
                            ))));
                            assert!(matches!(tab.state, State::Home(_)));
                        }
                        "lock" => {
                            tab.stop_in_background();
                            drop(tab);
                        }
                        _ => drop(tab),
                    }
                    assert!(
                        started.elapsed() < std::time::Duration::from_secs(5),
                        "{}: the UI thread did not wait for the daemon",
                        name
                    );
                    assert!(
                        crate::daemon::stopping::any_stopping(std::slice::from_ref(&dir)),
                        "{}: the held daemon is stopping in the background",
                        name
                    );
                    release.send(()).unwrap();
                    watchdog.join().unwrap();
                    assert!(
                        crate::daemon::stopping::wait_for_within(
                            &dir,
                            std::time::Duration::from_secs(5)
                        ),
                        "{}: and it finished stopping, so a reopen can proceed",
                        name
                    );
                },
            );
        }
    }

    #[test]
    fn a_holding_loader_keeps_one_daemon_held_twice() {
        with_fixture(
            "held-twice",
            |_runtime, root, settings, cache, wallet, fixture| {
                let config = fixture.config().cloned().expect("embedded fixture config");
                let dir = config
                    .data_directory()
                    .expect("fixture data directory")
                    .path()
                    .to_path_buf();
                let embedded = Arc::new(
                    crate::daemon::embedded::EmbeddedDaemon::unstarted_for_test(config, None),
                );
                let daemon: Arc<dyn crate::daemon::Daemon + Sync + Send> = embedded.clone();
                // A stop, if one were sent, would stay pending while this is held.
                let held_open = embedded
                    .handle_for_test()
                    .try_lock_owned()
                    .expect("nothing else holds the fixture daemon");
                let (_spark_release, gate) = tokio::sync::oneshot::channel();
                let spark = gated_spark(gate, Arc::default(), Arc::default());
                let mut loader = loader_with(&root, &settings, spark);
                let loaded = || match vault_loaded(&root, &settings, &cache, &wallet, &daemon) {
                    Message::Load(message) => message,
                    _ => unreachable!(),
                };
                drop(loader.hold_for_spark(loaded()));
                drop(loader.hold_for_spark(loaded()));
                assert!(
                    !crate::daemon::stopping::any_stopping(std::slice::from_ref(&dir)),
                    "the daemon the new hold carries was not stopped"
                );
                assert!(
                    loader.release_held_for_spark().is_none(),
                    "Spark still loads"
                );
                drop(held_open);
                drop(loader);
                assert!(crate::daemon::stopping::wait_for_within(
                    &dir,
                    std::time::Duration::from_secs(5)
                ));
            },
        );
    }

    #[test]
    fn a_retry_keeps_the_same_spark_load() {
        with_fixture("spark-retry", |runtime, root, settings, _, _, _| {
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let loads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (release, gate) = tokio::sync::oneshot::channel();
            let spark = gated_spark(gate, dropped.clone(), loads.clone());
            let mut loader = loader_with(&root, &settings, spark);
            runtime.block_on(tokio::task::yield_now());
            assert_eq!(loads.load(std::sync::atomic::Ordering::SeqCst), 1);
            loader.fail(loader::Error::Unexpected("fixture".into()));
            drop(loader.update(loader::Message::View(loader::ViewMessage::Retry)));
            runtime.block_on(tokio::task::yield_now());
            assert!(loader.spark.outcome().is_none(), "still the running load");
            assert!(
                !dropped.load(std::sync::atomic::Ordering::SeqCst),
                "the rebuild did not abort it"
            );
            assert_eq!(
                loads.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "no second bridge"
            );
            // And its backend reaches the rebuilt Loader.
            release.send(()).unwrap();
            runtime.block_on(loader.spark.settled());
            assert!(matches!(loader.spark.outcome(), Some(Ok(_))));
        });
    }
}

/// Resolve the Vault from its authoritative chain, never its address encoding.
fn vault_settings_for_cube(
    root: &CoincubeDirectory,
    chain: crate::chain::ChainId,
    cube: &app::settings::CubeSettings,
) -> Option<WalletSettings> {
    if cube.network != chain {
        return None;
    }
    let vault_id = cube.vault_wallet_id.as_ref()?;
    app::settings::Settings::from_file(&root.network_directory(chain))
        .ok()?
        .wallets
        .into_iter()
        .find(|wallet| wallet.wallet_id() == *vault_id)
}

/// What the unlock's seed-file step did, once it has finished.
struct UnlockMigration {
    outcome: crate::services::unlock::MigrationOutcome,
    /// The Cube's second slot as recorded in `settings.json` once this unlock
    /// finished: the one it backfilled, or the one already recorded, which an
    /// enrollment may have written after the caller read its copy of the Cube.
    slot_file: Option<String>,
}

/// Told to the user once migration has turned duress off on this device. A
/// log line is not telling the user: they believe a PIN still wipes this
/// device, and it no longer does.
const DURESS_DISARM_NOTICE: &str = "Upgrading this Cube's files turned duress mode off — your \
     duress PIN no longer erases this device. Turn duress mode on again to set it up.";

/// The duress-off warning, if a migration disarmed this device and the user
/// has not seen it yet.
fn duress_disarm_notice(root: &std::path::Path) -> Option<String> {
    crate::services::duress::DuressLocalState::load(root)
        .ok()
        .filter(|st| st.migration_disarm_notice)
        .map(|_| DURESS_DISARM_NOTICE.to_string())
}

/// The duress-off warning is on screen: stop repeating it.
fn acknowledge_duress_disarm_notice(root: &std::path::Path) {
    let _file = crate::services::duress::lock_state_file();
    if let Ok(mut st) = crate::services::duress::DuressLocalState::load(root) {
        if st.migration_disarm_notice {
            st.migration_disarm_notice = false;
            if let Err(e) = st.save(root) {
                error!("could not clear the duress-off notice: {e}");
            }
        }
    }
}

type UnlockMigrationResult =
    Result<Result<UnlockMigration, crate::services::unlock::UnlockError>, tokio::task::JoinError>;

/// Bring the Cube's seed files up to the current wire version, give it its
/// second slot if it has none, and make the device's settings and duress
/// state agree with what was written.
///
/// Each file write and the record that makes it reachable are one step, so
/// the work runs in a task of its own, spawned at the call. Cancel may drop
/// the returned future mid-way: a decoy written without its name recorded is
/// unreachable, and the next unlock would mint another; a marker replaced
/// without the disarm leaves an enrolment that nothing triggers. The spawned
/// task runs to the end regardless.
fn migrate_seed_files_on_unlock(
    root: std::path::PathBuf,
    network_dir: NetworkDirectory,
    cube: app::settings::CubeSettings,
    pin: zeroize::Zeroizing<String>,
) -> impl std::future::Future<Output = UnlockMigrationResult> {
    let task = tokio::spawn(migrate_seed_files_on_unlock_now(
        root,
        network_dir,
        cube,
        pin,
    ));
    async move { task.await.unwrap_or_else(Err) }
}

async fn migrate_seed_files_on_unlock_now(
    root: std::path::PathBuf,
    network_dir: NetworkDirectory,
    cube: app::settings::CubeSettings,
    pin: zeroize::Zeroizing<String>,
) -> UnlockMigrationResult {
    // An enrollment arming this Cube's slot while it is rewritten here would
    // leave either a live marker with the enrolment disarmed below, or the
    // enrolment recorded over a decoy.
    let _operation = crate::services::duress::lock_operation().await;
    // Re-read under the lock: an enrollment that ran while this waited may
    // have armed and recorded this Cube's slot, which the caller's copy
    // predates. Backfilling from that copy would record a decoy over it.
    //
    // If the re-read fails, nothing is known about the slot recorded now, so
    // nothing is migrated: the caller's copy may name no slot where an
    // enrollment has since recorded one, and a decoy backfilled from it would
    // take the enrolled slot's place in `settings.json`. The Cube still opens
    // on its files as they are, and the next unlock tries again.
    let cube = match app::settings::Settings::from_file(&network_dir) {
        Ok(settings) => settings
            .cubes
            .into_iter()
            .find(|c| c.id == cube.id)
            .unwrap_or(cube),
        Err(e) => {
            log::warn!("migration: could not re-read cube {}: {e}", cube.id);
            return Ok(Err(crate::services::unlock::UnlockError::Io(format!(
                "its settings couldn't be read ({e}), so its files were not upgraded. Your \
                 Cube is unchanged and still opens."
            ))));
        }
    };
    let cube_id = cube.id.clone();
    let recorded_slot = cube.duress_slot_file.clone();
    let blocking_root = root.clone();
    let joined = tokio::task::spawn_blocking(move || {
        let loc = crate::services::unlock::CubeLocation::new(&blocking_root, &cube);
        let outcome = crate::services::unlock::migrate_seed_files(&loc, &pin)?;
        // Give this Cube its second slot if it arrived without one — restored
        // from a Recovery Kit, or minted before unit 6b. Same blocking task:
        // it costs one Argon2 pass and must not run on the UI thread.
        let slot = crate::services::unlock::ensure_second_slot(&loc)?;
        Ok::<_, crate::services::unlock::UnlockError>((outcome, slot))
    })
    .await;
    let (outcome, new_slot) = match joined {
        Ok(Ok(done)) => done,
        Ok(Err(e)) => return Ok(Err(e)),
        Err(e) => return Err(e),
    };
    // Persist the backfilled slot name. Without this the decoy just written
    // is unreachable and the next unlock mints another one.
    if let Some(name) = new_slot.clone() {
        if let Err(e) = app::settings::update_settings_file(&network_dir, |mut s| {
            if let Some(c) = s.cubes.iter_mut().find(|c| c.id == cube_id) {
                c.duress_slot_file = Some(name);
            }
            Some(s)
        })
        .await
        {
            error!("could not record the second slot for cube {cube_id}: {e}");
        }
    }
    // Migration cannot re-seal a duress marker — that needs the duress PIN,
    // and this path holds the regular one — so it replaces the slot with a
    // decoy and the enrolment is gone. Make the device's own state agree
    // rather than keep claiming an enrolment whose trigger no longer exists.
    //
    // Acceptable only because duress is feature-gated and unreleased.
    // Revisit before it ships.
    if outcome.duress_was_cleared() {
        if let Err(err) = record_migration_disarm(&root, &cube_id) {
            return Ok(Err(err));
        }
    }
    Ok(Ok(UnlockMigration {
        outcome,
        slot_file: new_slot.or(recorded_slot),
    }))
}

fn record_migration_disarm(
    root: &std::path::Path,
    cube_id: &str,
) -> Result<(), crate::services::unlock::UnlockError> {
    log::warn!(
        "migration: duress enrolment on cube {cube_id} was cleared — its marker could not \
         be carried across the upgrade. Re-enroll to arm it again."
    );
    let _file = crate::services::duress::lock_state_file();
    if let Ok(mut st) = crate::services::duress::DuressLocalState::load(root) {
        // Only here, inside the enrolled check: the slot is rewritten
        // whenever its wire version is stale, so `duress_was_cleared` is
        // true for most Cubes and says nothing on its own about whether
        // there was an enrolment to lose. This branch is where one
        // demonstrably was.
        if st.enrolled || st.arming {
            if let Err(e) = crate::services::duress::revoke_slot_enrollment(root) {
                st.arming = true;
                if let Err(save_error) = st.save(root) {
                    error!("migration: could not record incomplete duress disarm: {save_error}");
                }
                return Err(crate::services::unlock::UnlockError::Io(format!(
                    "Could not finish disabling duress after the Cube upgrade: {e}. Disable duress again to finish."
                )));
            }
            st.disarm();
            // Saved with the disarm, so the warning survives a Cancel
            // that drops the unlock before it can show one.
            st.migration_disarm_notice = true;
            match st.save(root) {
                Ok(()) => crate::services::duress::enrollment_changed(root),
                Err(e) => {
                    error!("migration: could not record that duress is off on cube {cube_id}: {e}")
                }
            }
        }
    }
    Ok(())
}

/// Resolve either local Bitcoin wallet attached to this exact Cube. Imported
/// wallets keep the same WalletSettings/daemon directory lifecycle as Vaults,
/// while their descriptor and signing capabilities remain distinct.
fn bitcoin_wallet_settings_for_cube(
    root: &CoincubeDirectory,
    chain: crate::chain::ChainId,
    cube: &app::settings::CubeSettings,
) -> Option<WalletSettings> {
    if cube.network != chain {
        return None;
    }
    let Some(import) = &cube.bitcoin_import else {
        return vault_settings_for_cube(root, chain, cube);
    };
    if cube.vault_wallet_id.is_some() {
        return None;
    }
    let attachment = import.active_attachment()?;
    attachment.validate(chain).ok()?;
    app::settings::Settings::from_file(&root.network_directory(chain))
        .ok()?
        .wallets
        .into_iter()
        .find(|wallet| wallet.wallet_id() == attachment.wallet_id)
}

/// A Connect authentication change `GUI::update` broadcasts to every tab.
#[derive(Clone)]
pub enum AuthChange {
    /// A deliberate sign-out from any tab.
    LogOut,
    /// Connect ended the session; scrub only credentials that still match it.
    SessionEnded,
    /// A login or refresh result (`SetSession`) from any tab, for this
    /// Connect user.
    SignIn {
        user_id: u32,
        token: zeroize::Zeroizing<String>,
    },
}

impl std::fmt::Debug for AuthChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LogOut => f.write_str("LogOut"),
            Self::SessionEnded => f.write_str("SessionEnded"),
            Self::SignIn { user_id, .. } => f
                .debug_struct("SignIn")
                .field("user_id", user_id)
                .field("token", &"<redacted>")
                .finish(),
        }
    }
}

/// The opening on the Cube, from a verified unlock to the App.
struct CubeOpening {
    scene: home::launcher_opening::Opening,
    /// Starts with the unlock screen's quote, then cycles through others.
    quotes: home::launcher_opening::QuoteCycle,
    /// The unlock's wallet loads, aborted by Cancel before the Loader exists.
    loads: Vec<iced::task::Handle>,
    /// The user chose to go on while Spark was still loading.
    without_spark: bool,
    /// The motion preference read when the unlock was verified, which the
    /// opening face's turning Cube follows as the scene does.
    reduced: bool,
}

pub struct Tab {
    pub id: usize,
    pub state: State,
    /// Persisted theme mode — carried across state transitions so new App
    /// caches inherit the correct mode immediately.
    pub theme_mode: coincube_ui::theme::palette::ThemeMode,
    /// The effective reduce-motion preference, carried into new App caches.
    pub reduce_motion: bool,
    /// Connect, not the user, signed this computer out: the GUI relays it
    /// to every tab, and new App caches inherit it (L3).
    pub connect_signed_out_by: Option<crate::app::SignedOutBy>,
    pub balance_privacy: Option<crate::app::state::preferences::BalancePrivacyChrome>,
    unlock_motion: Option<Instant>,
    /// Safe, owned Launcher geometry retained only through this unlock.
    unlock_floor: Option<home::LauncherSceneContext>,
    /// The system's reduce-motion setting, as last observed.
    system_reduces_motion: Option<bool>,
    /// The verified Cube opening, until the App shows.
    opening: Option<CubeOpening>,
    /// Only the most recent verified opening may hand its wallets to a Loader.
    opening_generation: u64,
    /// A seed-migration warning waiting for a surface to show it on.
    ///
    /// Held rather than dispatched because only `State::App` handles
    /// `Message::Run`; see [`Tab::flush_migration_warning`].
    /// Non-fatal warnings raised during unlock, parked until an `App` exists
    /// to show them. `Loader` and `Login` cannot toast, so anything raised
    /// before the Cube is up waits here.
    pending_unlock_warnings: Vec<String>,
    /// The datadir whose duress-off notice is among
    /// `pending_unlock_warnings`; cleared on disk once `App` shows it.
    pending_duress_notice: Option<std::path::PathBuf>,
    app_generation: u64,
    seed_export_origins: Vec<(
        crate::app::cache::AppGeneration,
        std::path::PathBuf,
        String,
        crate::chain::ChainId,
    )>,
    pending_seed_export_trials: usize,
    closed_seed_export_origin: Option<usize>,
    /// The source App that launched this tab's Bitcoin Blake2b copy
    /// installer. The pane keeps that App open in its own tab; cancelling
    /// returns to it and closing it closes this installer. Cleared once the
    /// copy is saved, so the copy then opens as an ordinary Cube.
    copy_owner: Option<app::cache::AppGeneration>,
    fork_session_generation: u64,
    fork_save_task: Option<iced::task::Handle>,
    fork_tasks: HashMap<u64, iced::task::Handle>,
    next_fork_task: u64,
    /// An Account Recovery row may choose a destination before this Cube is
    /// unlocked. It applies only to the exact Cube that completes admission.
    pending_recovery_route: Option<(CoincubeDirectory, crate::chain::ChainId, String)>,
    /// Decrypted Decoy Cube signer stashed briefly while pre-launch selective
    /// real-Cube teardown/scrub completes before launching the Decoy Cube
    /// directly via [`Message::DecoyScrubComplete`].
    pending_decoy_signer: Option<(u64, String, Box<coincube_core::signer::MasterSigner>)>,
    /// Counter for Decoy Session activations on this tab, identifying each
    /// stashed signer.
    decoy_activation_seq: u64,
}

type TabDispatchResult = std::ops::ControlFlow<Task<Message>, Task<Message>>;

impl Tab {
    /// Exact on-disk Cube identity for an unlocked or still-loading owner.
    /// An installer without a known Cube ID is deliberately not matched.
    pub(crate) fn matches_cube_identity(
        &self,
        root: &CoincubeDirectory,
        chain: crate::chain::ChainId,
        cube_id: &str,
    ) -> bool {
        let same = |path: &CoincubeDirectory, settings: &app::settings::CubeSettings| {
            crate::chain::same_path(root.path(), path.path())
                && settings.network == chain
                && settings.id == cube_id
        };
        match &self.state {
            State::App(app) => same(app.datadir(), app.cube_settings()),
            State::Loader(loader) => same(&loader.datadir_path, &loader.cube_settings),
            State::Installer(installer) => {
                installer
                    .cube_settings
                    .as_ref()
                    .is_some_and(|settings| same(&installer.datadir, settings))
                    || installer
                        .source_cube
                        .as_ref()
                        .is_some_and(|source| same(&installer.datadir, &source.settings))
                    || (crate::chain::same_path(root.path(), installer.datadir.path())
                        && installer.context.bitcoin_config.chain == chain
                        && installer.context.cube_id.as_deref() == Some(cube_id))
            }
            _ => false,
        }
    }
    pub fn new(id: usize, state: State) -> Self {
        Tab {
            id,
            state,
            theme_mode: coincube_ui::theme::palette::ThemeMode::default(),
            reduce_motion: false,
            connect_signed_out_by: None,
            balance_privacy: None,
            unlock_motion: None,
            unlock_floor: None,
            system_reduces_motion: None,
            opening: None,
            opening_generation: 0,
            pending_unlock_warnings: Vec::new(),
            pending_duress_notice: None,
            app_generation: 0,
            seed_export_origins: Vec::new(),
            pending_seed_export_trials: 0,
            closed_seed_export_origin: None,
            copy_owner: None,
            fork_session_generation: 0,
            fork_save_task: None,
            fork_tasks: HashMap::new(),
            next_fork_task: 0,
            pending_recovery_route: None,
            pending_decoy_signer: None,
            decoy_activation_seq: 0,
        }
    }

    pub(crate) fn set_copy_owner(&mut self, owner: app::cache::AppGeneration) {
        self.copy_owner = Some(owner);
    }

    pub(crate) fn copy_owner(&self) -> Option<app::cache::AppGeneration> {
        self.copy_owner
    }

    pub fn cache(&self) -> Option<&Cache> {
        if let State::App(ref app) = self.state {
            Some(app.cache())
        } else {
            None
        }
    }

    pub fn set_theme_mode(&mut self, mode: coincube_ui::theme::palette::ThemeMode) {
        self.theme_mode = mode;
        match &mut self.state {
            State::App(app) => app.cache_mut().theme_mode = mode,
            State::Home(home) => home.theme_mode = mode,
            _ => {}
        }
    }

    /// The effective reduce-motion preference for an open Cube's chrome (the
    /// Connect light's pulse).
    pub fn set_reduce_motion(&mut self, reduce: bool) {
        self.reduce_motion = reduce;
        match &mut self.state {
            State::App(app) => app.cache_mut().reduce_motion = reduce,
            State::Home(home) => home.reduce_motion = reduce,
            _ => {}
        }
    }

    /// Show or clear the signed-out-by-Connect notice in this tab.
    pub fn set_connect_signed_out_by(&mut self, reason: Option<crate::app::SignedOutBy>) {
        self.connect_signed_out_by = reason;
        match &mut self.state {
            State::App(app) => app.set_connect_signed_out_by(reason),
            State::Home(home) => home.connect_account.signed_out_by = reason,
            _ => {}
        }
    }

    /// Feed the current native motion observation to a retained Launcher.
    pub fn set_system_reduces_motion(&mut self, observed: Option<bool>) {
        self.system_reduces_motion = observed;
        if let State::Home(home) = &mut self.state {
            home.set_system_reduces_motion(observed);
        }
    }

    /// Apply the tab's stored privacy display to the current state.
    pub fn set_balance_privacy(
        &mut self,
        chrome: Option<crate::app::state::preferences::BalancePrivacyChrome>,
    ) {
        self.balance_privacy = chrome;
        if let State::App(app) = &mut self.state {
            app.cache_mut().balance_privacy = chrome;
        }
    }

    /// Apply the tab's stored theme_mode (and balance-privacy display) to the
    /// current state. Call after any state transition to State::App or State::Home.
    fn sync_theme_mode(&mut self) {
        let mode = self.theme_mode;
        match &mut self.state {
            State::App(app) => {
                app.cache_mut().theme_mode = mode;
                app.cache_mut().reduce_motion = self.reduce_motion;
                app.cache_mut().balance_privacy = self.balance_privacy;
                app.set_connect_signed_out_by(self.connect_signed_out_by);
            }
            State::Home(home) => {
                home.theme_mode = mode;
                home.reduce_motion = self.reduce_motion;
                home.connect_account.signed_out_by = self.connect_signed_out_by;
            }
            _ => {}
        }
    }

    pub fn wallet(&self) -> Option<&Wallet> {
        if let State::App(ref app) = self.state {
            app.wallet()
        } else {
            None
        }
    }

    pub fn cube_settings(&self) -> Option<&app::settings::CubeSettings> {
        if let State::App(ref app) = self.state {
            Some(app.cube_settings())
        } else {
            None
        }
    }

    pub fn title(&self) -> &str {
        match &self.state {
            State::Installer(_) => "Installer",
            State::Loader(_) => "Loading...",
            State::Home(_) => localized_copy("Home"),
            State::PinEntry(_) => localized_copy("Enter PIN"),
            State::PasskeyUnlock(_) => localized_copy("Unlock with passkey"),
            State::App(a) => a.title(),
            State::DuressActive(_) => "COINCUBE",
        }
    }

    /// How long an open Cube may sit idle before it re-locks.
    ///
    /// Long enough not to interrupt someone reading their transaction history,
    /// short enough that a laptop left on a café table doesn't stay unlocked
    /// for the afternoon.
    const IDLE_LOCK_AFTER: std::time::Duration = std::time::Duration::from_secs(15 * 60);

    /// Admit the proposal or discard the rejected builder and show a locked launcher.
    #[cfg(feature = "mcp-proposals")]
    fn open_mcp_proposal_handoff(
        &mut self,
        mut install: Installer,
        settings: app::local_mcp::Settings,
        proposal: installer::proposal::Session,
    ) -> Task<Message> {
        match install.use_mcp_proposal(settings, proposal) {
            Ok(task) => {
                self.state = State::Installer(Box::new(install));
                task.map(Message::Install)
            }
            Err(error) => {
                let root = install.datadir.clone();
                let chain = install.context.bitcoin_config.chain;
                install.stop();
                drop(install);
                let (home, task) = Home::after_native_refusal(root, chain, error);
                self.state = State::Home(home);
                task.map(Message::Launch)
            }
        }
    }

    /// Emit the pending migration warning once the tab is actually in `App`.
    ///
    /// Open a Bitcoin Blake2b Cube that has no Vault yet. It lands where a
    /// Bitcoin Cube without a Vault lands, with Create Vault next, and never
    /// starts Spark. The caller has already opened the session; a
    /// refusal closes it and returns the reason for the unlock screen.
    fn open_fork_without_vault(
        &mut self,
        cek: Arc<crate::services::connect::crypto::CubeEncryptionKey>,
        client: Option<crate::services::coincube::CoincubeClient>,
        config: app::config::Config,
        datadir: CoincubeDirectory,
        cube: app::settings::CubeSettings,
    ) -> Result<Task<Message>, String> {
        let cube_id = cube.id.clone();
        match App::new_fork_without_wallet(cek, client, config, datadir, cube) {
            Ok((app, command)) => {
                self.state = State::App(app);
                Ok(command.map(Message::Run))
            }
            Err(error) => {
                app::session::close_cube(&cube_id);
                Err(crate::user_error::report(&error))
            }
        }
    }

    /// Open the Vault a Bitcoin Blake2b Cube just created from inside itself,
    /// through the fork loader the unlock screen would use, without asking
    /// for the PIN again. `None` when the session no longer holds this Cube's
    /// signer, or its backend needs a Connect session that is gone: the
    /// caller then falls back to the Cube's own unlock screen.
    fn open_fork_vault_in_session(
        &mut self,
        datadir: CoincubeDirectory,
        config: app::config::Config,
        cube: app::settings::CubeSettings,
        wallet_settings: Option<app::settings::WalletSettings>,
        client: Option<crate::services::coincube::CoincubeClient>,
    ) -> Option<Task<Message>> {
        let signer = app::session::unlocked_signer(&cube.id, cube.master_signer_fingerprint?)?;
        let wallet_settings = wallet_settings?;
        let requires_connect =
            !crate::chain::has_managed_local_fork(&datadir, cube.network, Some(&wallet_settings));
        let client = client.filter(|c| c.token().is_some());
        if requires_connect && client.is_none() {
            return None;
        }
        let cek = Arc::new(crate::services::connect::crypto::CubeEncryptionKey::derive(
            &signer,
            cube.network.bitcoin_network(),
        ));
        let (loader, command) = if requires_connect {
            Loader::new_for_chain(
                datadir,
                config,
                wallet_settings,
                cube,
                client.expect("authenticated backend checked"),
                cek,
            )
        } else {
            // The session rides along only for a resync, which moves the
            // Cube back to Connect and reopens it there.
            Loader::new_local_fork(datadir, config, wallet_settings, cube, cek, client)
        };
        self.state = State::Loader(loader);
        Some(command.map(Message::Load))
    }

    /// The toast rides on `Message::Run`, and the only arm that handles that is
    /// `(State::App(app), Message::Run(..))` — everything else falls through to
    /// `_ => Task::none()`. Queuing it behind the transition to `Loader` or
    /// `Login` therefore did not delay the warning, it discarded it: those
    /// states run for as long as a daemon start or a sign-in takes, and the
    /// message is consumed and dropped long before `App` exists. "Your seed
    /// files were not upgraded" going silent is the one outcome this warning
    /// exists to prevent, so hold it on the tab and flush it from the state
    /// that can render it.
    fn flush_migration_warning(&mut self) -> Task<Message> {
        if !matches!(self.state, State::App(_)) {
            return Task::none();
        }
        if let Some(root) = self.pending_duress_notice.take() {
            acknowledge_duress_disarm_notice(&root);
        }
        let queued = std::mem::take(&mut self.pending_unlock_warnings);
        if queued.is_empty() {
            return Task::none();
        }
        Task::batch(queued.into_iter().map(|msg| {
            Task::done(Message::Run(app::Message::View(
                app::view::Message::ShowToast(log::Level::Warn, msg),
            )))
        }))
    }

    pub(crate) fn reload_global_settings(&mut self, root: &CoincubeDirectory) -> Task<Message> {
        let enabled = crate::app::settings::global::GlobalSettings::load_bitcoin_blake2b_beta(
            &crate::app::settings::global::GlobalSettings::path(root),
        );
        let fork = match &self.state {
            State::App(app) => app.cube_settings().network.is_blake2b(),
            State::Loader(loader) => loader.cube_settings.network.is_blake2b(),
            State::PinEntry(pin) => pin.cube().network.is_blake2b(),
            State::PasskeyUnlock(unlock) => unlock.cube().network.is_blake2b(),
            State::Installer(installer) => installer.context.bitcoin_config.chain.is_blake2b(),
            _ => false,
        };
        let revoke = if fork && !enabled {
            self.invalidate_fork_state(AuthChange::LogOut, true, true)
        } else {
            Task::none()
        };
        let refresh = match &mut self.state {
            State::Home(home) => home.reload_global_settings().map(Message::Launch),
            State::App(app) => app.reload_global_settings().map(Message::Run),
            _ => Task::none(),
        };
        Task::batch([revoke, refresh])
    }

    pub fn on_tick(&mut self) -> Task<Message> {
        // Idle auto-lock.
        //
        // Activity is recorded from the real keyboard/mouse/touch listener in
        // `gui::subscription`, **not** from message traffic. Treating any
        // non-`Tick` message as activity did not work: this very tick spawns
        // `UpdateDaemonCache` and `BitcoindNetStats` every second, and their
        // results arrive back as non-`Tick` messages, so the timer reset once a
        // second and the lock never fired at all.
        let idle_expired = crate::app::session::idle_for()
            .map(|d| d >= Self::IDLE_LOCK_AFTER)
            .unwrap_or(false);

        let task = match &mut self.state {
            State::App(app) => {
                if idle_expired {
                    return if app.cube_settings().network.is_blake2b() {
                        self.guard_fork_task(Task::done(Message::LockCube))
                    } else {
                        Task::done(Message::AppAsync(
                            self.app_generation,
                            Box::new(Message::LockCube),
                        ))
                    };
                }
                app.on_tick().map(Message::Run)
            }
            // `Loader` and `Login` hold an open session too — the PIN and the
            // decrypted signer — and a hung daemon start can leave the app
            // sitting in `Loader` indefinitely.
            //
            // Drop the secrets rather than tearing the state down. Dropping a
            // `Loader` would kill an in-progress daemon start or full chain
            // scan that the user may be deliberately waiting on, and it is the
            // in-memory secret that matters, not which screen is showing. The
            // cost is that a Vault set up later in this session has no PIN to
            // encrypt with and fails with a clear "re-open the Cube" message.
            //
            // Once closed, `idle_for()` is `None`, so this does not repeat.
            #[cfg(feature = "mcp-proposals")]
            State::Installer(installer) if installer.context.mcp_proposal.is_some() => {
                if let Some((home, task)) = Self::expire_idle_proposal(installer, idle_expired) {
                    self.state = State::Home(home);
                    return task.map(Message::Launch);
                }
                Task::none()
            }
            State::Loader(_) => {
                if idle_expired {
                    tracing::info!("idle: dropping session secrets held during load / sign-in");
                    crate::app::session::close();
                }
                Task::none()
            }
            _ => Task::none(),
        };
        match &self.state {
            State::App(app) if app.cube_settings().network.is_blake2b() => {
                self.guard_fork_task(task)
            }
            State::App(_) => {
                let generation = self.app_generation;
                task.map(move |message| Message::AppAsync(generation, Box::new(message)))
            }
            _ => task,
        }
    }

    #[cfg(feature = "mcp-proposals")]
    fn expire_idle_proposal(
        installer: &mut Installer,
        idle_expired: bool,
    ) -> Option<(Home, Task<crate::home::Message>)> {
        if !idle_expired
            && installer
                .context
                .mcp_proposal
                .as_ref()
                .is_none_or(|p| p.unlocked())
        {
            return None;
        }
        installer.expire_mcp_proposal();
        if installer.proposal_install_dispatched && !installer.proposal_finished {
            return None;
        }
        let root = installer.datadir.clone();
        let chain = installer.context.bitcoin_config.chain;
        let failure = installer.proposal_failure.clone();
        installer.stop();
        let (mut home, task) = Home::new_for_chain(root, Some(chain));
        home.set_error(failure.unwrap_or_else(|| {
            "Proposal setup locked. Reopen the Cube and approve a new client to continue.".into()
        }));
        Some((home, task))
    }

    /// The global Connect auth boundary, broadcast by `GUI::update` to every
    /// tab for a log-out or a sign-in (`SetSession`) from any tab. The fork
    /// arms tear down or refuse regardless of the kind; the Bitcoin App arm
    /// decides from it — hold on a log-out, revoke for a re-read on a sibling
    /// same-account sign-in, hold on another account — and leaves its own
    /// sign-in to its own hook (`originated`).
    pub fn invalidate_fork_session(
        &mut self,
        change: AuthChange,
        originated: bool,
    ) -> Task<Message> {
        self.invalidate_fork_state(change, originated, false)
    }

    fn invalidate_fork_state(
        &mut self,
        change: AuthChange,
        originated: bool,
        capability_revoked: bool,
    ) -> Task<Message> {
        use crate::app::state::connect::ConnectSessionEndMode;

        let clear_mode = match (capability_revoked, &change) {
            (false, AuthChange::LogOut) => ConnectSessionEndMode::DeliberateSignOut,
            (false, AuthChange::SessionEnded) => ConnectSessionEndMode::SessionEnded,
            (true, _) | (false, AuthChange::SignIn { .. }) => {
                ConnectSessionEndMode::PreserveSavedSession
            }
        };
        // A local Bitcoin Blake2b App follows the account as a Bitcoin App
        // does (Desktop plan PR 5): it stays open, keeps its own Connect
        // session, and its in-flight work is not cancelled. A revoked feature
        // still closes it through the arm below.
        if !capability_revoked {
            if let State::App(app) = &mut self.state {
                if app.is_local_fork() {
                    return app
                        .on_global_auth_change(change, originated)
                        .map(Message::Run);
                }
            }
        }
        if !capability_revoked && self.clear_local_fork_auth(originated, clear_mode) {
            return Task::none();
        }
        self.fork_session_generation = self.fork_session_generation.wrapping_add(1);
        self.fork_save_task.take();
        self.fork_tasks.clear();
        let mut command = Task::none();
        let mut replacement = None;
        match &mut self.state {
            State::App(app) if app.cube_settings().network.is_blake2b() => {
                let (home, task) = Self::invalidate_fork_app(
                    app,
                    &change,
                    originated,
                    capability_revoked,
                    clear_mode,
                );
                command = task;
                replacement = Some(home);
            }
            // A Bitcoin App stays open across a Connect change — its wallet
            // does not depend on the session — but a claim in flight does.
            // The App decides from the kind of change and who made it: see
            // `App::on_global_auth_change`.
            State::App(app) => {
                command = app
                    .on_global_auth_change(change.clone(), originated)
                    .map(Message::Run);
            }
            State::Home(home) => {
                command = Self::apply_launcher_auth_change(home, &change, originated);
            }
            State::Loader(loader) if loader.cube_settings.network.is_blake2b() => {
                loader.invalidate_fork_session();
                if capability_revoked {
                    loader.fail(loader::Error::Unexpected("Bitcoin Blake2b is disabled. Check App preferences before reopening this Cube.".into()));
                }
            }
            State::PinEntry(pin) if pin.cube().network.is_blake2b() => {
                let crate::pin_entry::PinEntrySuccess::LoadApp { connect_client, .. } =
                    &mut pin.on_success;
                *connect_client = None;
                pin.fail_open(Self::fork_unlock_refusal(capability_revoked).into());
            }
            // The same for a passkey copy: its assertion must not open the
            // copy with the previous account's client.
            State::PasskeyUnlock(unlock) if unlock.cube().network.is_blake2b() => {
                let crate::pin_entry::PinEntrySuccess::LoadApp { connect_client, .. } =
                    &mut unlock.on_success;
                *connect_client = None;
                unlock.fail_open(Self::fork_unlock_refusal(capability_revoked).into());
            }
            State::Installer(installer) if installer.context.bitcoin_config.chain.is_blake2b() => {
                let (home, task) = Self::invalidate_fork_installer(installer, capability_revoked);
                command = task;
                replacement = Some(home);
            }
            _ => {}
        }
        if let Some(home) = replacement {
            self.copy_owner = None;
            self.state = State::Home(home);
        }
        command
    }

    fn fork_unlock_refusal(capability_revoked: bool) -> &'static str {
        if capability_revoked {
            "Bitcoin Blake2b is disabled. Check App preferences before reopening this Cube."
        } else {
            "Connect session changed. Return Home and sign in again."
        }
    }

    fn invalidate_fork_app(
        app: &mut app::App,
        change: &AuthChange,
        originated: bool,
        capability_revoked: bool,
        clear_mode: crate::app::state::connect::ConnectSessionEndMode,
    ) -> (Home, Task<Message>) {
        let cube = app.cube_settings().clone();
        let datadir = app.datadir().clone();
        app.invalidate_fork_session(clear_mode);
        let scrub = app.take_pending_connect_token_scrub();
        app::session::close_cube(&cube.id);
        // Dropping the fork App drops signing/export panels and its
        // wallet. EmbeddedDaemon Drop uses fork-scoped safe cleanup;
        // App::stop would also stop unrelated globally managed Tor.
        let (mut home, startup) = Home::new_for_chain(datadir, Some(cube.network));
        let adopted = match change {
            AuthChange::SignIn { token, .. } if !capability_revoked && !originated => {
                home.adopt_connect_session(token)
            }
            _ => Task::none(),
        };
        home.set_error(if capability_revoked {
            "Bitcoin Blake2b is disabled or its availability could not be verified. Check App preferences before reopening this Cube."
        } else { "Connect session changed. Reopen this Cube after the account check finishes." });
        (
            home,
            Task::batch([Task::batch([startup, adopted]).map(Message::Launch), scrub]),
        )
    }

    fn apply_launcher_auth_change(
        home: &mut Home,
        change: &AuthChange,
        originated: bool,
    ) -> Task<Message> {
        match change {
            AuthChange::SignIn { token, .. } if !originated => {
                home.adopt_connect_session(token).map(Message::Launch)
            }
            AuthChange::LogOut if !originated => home
                .on_global_connect_logout(
                    crate::app::state::connect::ConnectSessionEndMode::DeliberateSignOut,
                )
                .map(Message::Launch),
            AuthChange::SessionEnded if !originated => home
                .on_global_connect_logout(
                    crate::app::state::connect::ConnectSessionEndMode::SessionEnded,
                )
                .map(Message::Launch),
            AuthChange::LogOut | AuthChange::SessionEnded => {
                home.connect_account.invalidate_auth();
                Task::none()
            }
            _ => Task::none(),
        }
    }

    fn invalidate_fork_installer(
        installer: &mut Installer,
        capability_revoked: bool,
    ) -> (Home, Task<Message>) {
        installer.stop();
        // A Vault being built inside an open Cube leaves that Cube
        // here: its session must not outlive it on Home.
        if let Some(cube) = &installer.cube_settings {
            app::session::close_cube(&cube.id);
        }
        let (mut home, startup) = Home::new_for_chain(
            installer.datadir.clone(),
            Some(installer.context.bitcoin_config.chain),
        );
        home.set_error(
            if capability_revoked { "Bitcoin Blake2b is disabled. Check App preferences before restarting this installation." } else { "Connect session changed; restart this Cube's installation after signing in" },
        );
        (home, startup.map(Message::Launch))
    }

    fn clear_local_fork_auth(
        &mut self,
        originated: bool,
        mode: crate::app::state::connect::ConnectSessionEndMode,
    ) -> bool {
        match &mut self.state {
            // Only a Cube opened Connect-served and since promoted to its
            // managed node: it loses its Connect services and keeps its node
            // and its reopen notice. A local App never reaches here.
            State::App(app)
                if app.cube_settings().network.is_blake2b() && !app.requires_connect() =>
            {
                app.on_local_auth_change(originated, mode);
                true
            }
            State::Loader(loader)
                if loader.cube_settings.network.is_blake2b() && !loader.requires_connect() =>
            {
                loader.clear_connect_session();
                true
            }
            State::PinEntry(pin) if pin.cube().network.is_blake2b() && !pin.requires_connect() => {
                let crate::pin_entry::PinEntrySuccess::LoadApp { connect_client, .. } =
                    &mut pin.on_success;
                *connect_client = None;
                true
            }
            State::PasskeyUnlock(unlock)
                if unlock.cube().network.is_blake2b() && !unlock.requires_connect() =>
            {
                let crate::pin_entry::PinEntrySuccess::LoadApp { connect_client, .. } =
                    &mut unlock.on_success;
                *connect_client = None;
                true
            }
            State::Installer(installer)
                if installer.context.fork_local_vault_allowed()
                    && !installer.context.use_coincube_connect =>
            {
                installer.context.coincube_client = None;
                installer.context.connect_jwt = None;
                true
            }
            _ => false,
        }
    }

    pub(crate) fn accepts_fork_generation(&self, generation: u64) -> bool {
        generation == self.fork_session_generation
    }

    pub(crate) fn accepts_app_generation(&self, generation: u64) -> bool {
        generation == self.app_generation && matches!(self.state, State::App(_))
    }

    pub(crate) fn app_generation_token(&self) -> Option<u64> {
        matches!(self.state, State::App(_)).then_some(self.app_generation)
    }

    pub(crate) fn pending_seed_export_trials(&self) -> usize {
        self.pending_seed_export_trials
    }

    pub(crate) fn finish_stale_seed_export_trial(&mut self) {
        self.pending_seed_export_trials = self.pending_seed_export_trials.saturating_sub(1);
    }

    pub(crate) fn hold_closed_seed_export_trials(&mut self, origin: usize, count: usize) {
        self.closed_seed_export_origin = Some(origin);
        self.pending_seed_export_trials = count;
    }

    pub(crate) fn finish_closed_seed_export_trial(&mut self, origin: usize) -> Option<bool> {
        if self.closed_seed_export_origin != Some(origin) || self.pending_seed_export_trials == 0 {
            return None;
        }
        self.pending_seed_export_trials -= 1;
        Some(self.pending_seed_export_trials == 0)
    }

    #[cfg(test)]
    pub(crate) fn mark_seed_export_trial_pending_for_test(&mut self) {
        self.pending_seed_export_trials += 1;
    }

    pub(crate) fn preferences_source(&self) -> Option<PreferencesSource> {
        match &self.state {
            State::Home(_) => Some(PreferencesSource::Home),
            State::App(_) => Some(PreferencesSource::App(self.app_generation)),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn reviewer_fork_session_generation(&self) -> u64 {
        self.fork_session_generation
    }

    /// The sole emission boundary for App work started outside Tab::update.
    /// GUI/Pane may ask the current App to produce a Task, but its eventual
    /// result must re-enter through the generation checked by GUI::update.
    /// Synchronous user events still enter Tab::update directly.
    pub(crate) fn emit_app_task(&self, task: Task<app::Message>) -> Task<Message> {
        let Some(generation) = self.app_generation_token() else {
            drop(task);
            return Task::none();
        };
        task.map(move |message| Message::AppAsync(generation, Box::new(Message::Run(message))))
    }

    /// Pure admission checks shared by GUI's teardown barrier and this Tab's
    /// Home transition. A refused destination must leave the current public
    /// Cube and its process session untouched.
    pub(crate) fn validate_home_exit(&self, message: &home::Message) -> Result<(), String> {
        let State::Home(home) = &self.state else {
            return Err("The Launcher destination is no longer open.".into());
        };
        if !home.accepts_launcher_message(message) {
            return Err("Acknowledge the native refusal before opening another Cube.".into());
        }
        match message {
            home::Message::Run(root, _, chain, cube)
            | home::Message::RunFromFloor(root, _, chain, cube, _)
            | home::Message::RunToRecovery(root, _, chain, cube) => {
                if let home::Message::RunFromFloor(_, _, _, _, generation) = message {
                    if !home.floor_open_matches_queued(*generation, cube) {
                        return Err("This Cube changed while opening. Select it again to use the current details.".into());
                    }
                }
                Self::validate_launcher_cube(home, root, *chain, cube)
            }
            home::Message::Install(root, chain, flow, _) => {
                if !crate::chain::same_path(root.path(), home.datadir_path.path()) {
                    return Err("The installation belongs to another data directory.".into());
                }
                // Home has no Cube master to supply to Vault creation on any
                // chain. Refuse before GUI retires the unrelated open Cube/session.
                if matches!(flow, UserFlow::CreateWallet) {
                    return Err("Create or unlock a Cube before creating its Vault".into());
                }
                home.chain_availability(*chain)
                    .reason()
                    .map_or(Ok(()), |reason| Err(reason.to_string()))
            }
            _ => Err("This is not a Cube admission.".into()),
        }
    }

    fn validate_launcher_cube(
        home: &Home,
        root: &CoincubeDirectory,
        chain: crate::chain::ChainId,
        cube: &app::settings::CubeSettings,
    ) -> Result<(), String> {
        if !crate::chain::same_path(root.path(), home.datadir_path.path()) {
            return Err("The selected Cube belongs to another data directory.".into());
        }
        if cube.network != chain {
            return Err(format!(
                "This Cube's settings say it lives on {}, but it was found in the {} folder. COINCUBE Desktop won't open it until the two agree.",
                cube.network.label(),
                chain.label(),
            ));
        }
        if let Some(reason) = home.chain_availability(cube.network).reason() {
            return Err(reason.to_string());
        }
        if let crate::services::unlock::creation_gate::CreationGate::Blocked(reason) =
            crate::services::unlock::creation_gate::evaluate_for_cube(cube, None)
        {
            return Err(format!(
                "{reason}\n\n{}",
                crate::services::unlock::creation_gate::not_a_backup_copy(cube.is_passkey_cube())
            ));
        }
        // macOS 14 has no passkey API: refuse here, before any ceremony or
        // PRF call, with copy that names macOS 15 rather than the passkey.
        if cube.is_passkey_cube() && !crate::feature_flags::passkey_platform_supported() {
            return Err(crate::services::passkey::PasskeyError::PlatformUnsupported.user_message());
        }
        if cube.is_passkey_cube() && !crate::feature_flags::PASSKEY_ENABLED {
            return Err("This Cube is unlocked with a passkey, and passkey unlock is turned off in this build. Restore it from your Recovery Kit and its recovery password, or use a build with COINCUBE_ENABLE_PASSKEY set.".into());
        }
        if cube
            .bitcoin_import
            .as_deref()
            .and_then(app::settings::BitcoinImport::active_attachment)
            .is_some()
            && bitcoin_wallet_settings_for_cube(root, chain, cube).is_none()
        {
            return Err("This Cube's imported wallet registration is missing or inconsistent. Restore the wallet from its Recovery Kit before opening it.".into());
        }
        Ok(())
    }

    fn guard_fork_task(&mut self, task: Task<Message>) -> Task<Message> {
        if task.units() == 0 {
            return task;
        }
        let generation = self.fork_session_generation;
        let id = self.next_fork_task;
        self.next_fork_task = self.next_fork_task.wrapping_add(1);
        let (task, handle) = task
            .map(move |message| Message::ForkAsync(generation, Box::new(message)))
            .chain(Task::done(Message::ForkTaskFinished(generation, id)))
            .abortable();
        self.fork_tasks.insert(id, handle.abort_on_drop());
        task
    }

    fn preprocess_update(
        &mut self,
        message: Message,
    ) -> std::ops::ControlFlow<Task<Message>, Message> {
        use std::ops::ControlFlow::{Break, Continue};

        match message {
            Message::LocalDuress(proof) => Break(self.activate_verified_seed_export_duress(proof)),
            Message::Run(app::Message::View(app::view::Message::DuressActivateLocal(proof))) => {
                Break(self.activate_verified_seed_export_duress(proof))
            }
            Message::Run(app::Message::View(app::view::Message::DuressActivateDecoy(proof))) => {
                Break(self.activate_verified_decoy_unlock(proof).1)
            }
            Message::OpeningTick(now) => {
                self.sync_opening(now);
                Break(Task::none())
            }
            Message::CancelOpening => Break(self.cancel_opening()),
            Message::OpenWithoutSpark => {
                if let Some(opening) = self.opening.as_mut() {
                    opening.without_spark = true;
                }
                self.sync_opening(Instant::now());
                Break(Task::none())
            }
            message @ Message::WalletsLoadedAfterUnlock { generation, .. }
                if generation != self.opening_generation =>
            {
                // A load the user cancelled finished anyway: drop it and
                // stop anything it started, as for a closed loader.
                discard_closed_loader_result(message);
                Break(Task::none())
            }
            Message::UnlockMotionTick(now) => {
                if self.unlock_motion.is_some_and(|started| {
                    home::launcher_presenter::unlock_turn_progress(started, now) >= 1.0
                }) {
                    self.unlock_motion = None;
                }
                Break(Task::none())
            }
            Message::AppAsync(generation, message) => {
                if !self.accepts_app_generation(generation) {
                    discard_closed_loader_result(*message);
                    return Break(Task::none());
                }
                Continue(*message)
            }
            Message::ForkAsync(generation, message) => {
                if generation != self.fork_session_generation {
                    discard_closed_loader_result(*message);
                    return Break(Task::none());
                }
                Continue(*message)
            }
            Message::ForkTaskFinished(generation, id) => {
                if generation == self.fork_session_generation {
                    self.fork_tasks.remove(&id);
                }
                Break(Task::none())
            }
            message => Continue(message),
        }
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        if let (State::Home(home), Message::Launch(launch)) = (&self.state, &message) {
            if !home.accepts_launcher_message(launch) {
                return Task::none();
            }
        }
        self.remember_seed_export_origin();
        let message = match self.preprocess_update(message) {
            std::ops::ControlFlow::Continue(message) => message,
            std::ops::ControlFlow::Break(task) => return task,
        };
        if matches!(
            message,
            Message::StartClaimInstaller | Message::CopyInstallFinished { .. }
        ) {
            return Task::done(message);
        }
        let preserve_seed_export_trial = matches!(
            &message,
            Message::Run(app::Message::View(app::view::Message::Home(
                app::view::HomeMessage::UnlockOtherCube
            ))) | Message::Run(app::Message::View(app::view::Message::Settings(
                app::view::SettingsMessage::BackupMasterSeed(
                    app::view::BackupWalletMessage::VerifyPin
                ) | app::view::SettingsMessage::RecoveryKit(
                    app::view::RecoveryKitMessage::VerifyPin
                ) | app::view::SettingsMessage::RecoveryAlerts(
                    app::view::RecoveryAlertsMessage::ConfirmFullCube
                )
            )))
        );
        if super::is_seed_export_trial_result(&message) {
            self.pending_seed_export_trials = self.pending_seed_export_trials.saturating_sub(1);
        }
        let was_app = matches!(&self.state, State::App(_));
        let was_fork_app =
            matches!(&self.state, State::App(app) if app.cube_settings().network.is_blake2b());
        // The PIN screen's loading view also covers classification, which a
        // wrong or duress PIN ends; the opening starts only once it passed.
        let pin_verified = matches!(
            message,
            Message::PinEntry(crate::pin_entry::Message::PinVerified)
        );
        let mut result = self.update_inner(message);
        if preserve_seed_export_trial && result.units() > 0 {
            self.pending_seed_export_trials += 1;
        }
        result = self.track_opening(pin_verified, result);
        self.finish_update(was_app, was_fork_app, preserve_seed_export_trial, result)
    }

    fn remember_seed_export_origin(&mut self) {
        if let State::App(app) = &self.state {
            let origin = app.cache().app_generation;
            if !self
                .seed_export_origins
                .iter()
                .any(|(known, _, _, _)| *known == origin)
            {
                self.seed_export_origins.push((
                    origin,
                    app.datadir().path().to_path_buf(),
                    app.cube_settings().id.clone(),
                    app.cube_settings().network,
                ));
            }
        }
    }

    fn route_pending_recovery(&mut self, result: Task<Message>) -> Task<Message> {
        if let (Some((root, chain, cube_id)), State::App(app)) =
            (self.pending_recovery_route.take(), &self.state)
        {
            if app.datadir() == &root
                && app.cube_settings().network == chain
                && app.cube_settings().id == cube_id
            {
                return Task::batch([
                    result,
                    Task::done(Message::Run(app::Message::View(app::view::Message::Menu(
                        app::menu::Menu::Cube(app::menu::CubeSubMenu::Settings(
                            app::menu::CubeSettingsOption::Recovery,
                        )),
                    )))),
                ]);
            }
        }
        result
    }

    fn finish_update(
        &mut self,
        was_app: bool,
        was_fork_app: bool,
        preserve_seed_export_trial: bool,
        mut result: Task<Message>,
    ) -> Task<Message> {
        if !matches!(self.state, State::PinEntry(_) | State::PasskeyUnlock(_))
            || matches!(&self.state, State::PasskeyUnlock(passkey) if passkey.is_opening())
            || self.opening.is_some()
        {
            self.unlock_motion = None;
            self.unlock_floor = None;
        }
        let is_app = matches!(&self.state, State::App(_));
        if matches!(self.state, State::Home(_) | State::DuressActive(_)) {
            self.pending_recovery_route = None;
        }
        if was_app != is_app {
            self.app_generation = self.app_generation.wrapping_add(1);
        }
        if matches!(&self.state, State::App(app) if app.local_feature_revoked()) {
            drop(result);
            return self.invalidate_fork_state(AuthChange::LogOut, true, true);
        }
        if matches!(&self.state, State::App(app) if app.requires_connect() && app.authenticated_coincube_client().is_none())
        {
            drop(result);
            // A fork App that lost its client: its own arm tears it down; the
            // kind and origin only matter to the Bitcoin arm, not reached here.
            return self.invalidate_fork_session(AuthChange::LogOut, true);
        }
        if !was_app && is_app {
            result = self.route_pending_recovery(result);
        }
        self.guard_update_tasks(was_fork_app, is_app, preserve_seed_export_trial, result)
    }

    fn guard_update_tasks(
        &mut self,
        was_fork_app: bool,
        is_app: bool,
        preserve_seed_export_trial: bool,
        result: Task<Message>,
    ) -> Task<Message> {
        if matches!(&self.state, State::App(app) if app.cube_settings().network.is_blake2b()) {
            if preserve_seed_export_trial {
                // A confirmed duress marker is an emergency even when this
                // fork App is cancelled while Argon2 is running. Ordinary
                // words/JSON still pass through ForkAsync's stale fence.
                let generation = self.fork_session_generation;
                result.map(move |message| Message::ForkAsync(generation, Box::new(message)))
            } else {
                self.guard_fork_task(result)
            }
        } else {
            if was_fork_app {
                self.fork_session_generation = self.fork_session_generation.wrapping_add(1);
                self.fork_tasks.clear();
            }
            // A Loader -> App transition also returns App::new startup work.
            // Its callbacks must belong to the generation just admitted,
            // including the deferred Recovery destination.
            if is_app {
                let generation = self.app_generation;
                result.map(move |message| Message::AppAsync(generation, Box::new(message)))
            } else {
                result
            }
        }
    }

    fn activate_verified_seed_export_duress(
        &mut self,
        proof: crate::services::unlock::throttle::VerifiedSeedExportDuress,
    ) -> Task<Message> {
        let (origin_root, origin_cube, origin_chain, origin_app) = proof.origin();
        if !self
            .seed_export_origins
            .iter()
            .any(|(app, root, cube, chain)| {
                *app == origin_app
                    && crate::chain::same_path(root, origin_root)
                    && cube == origin_cube
                    && *chain == origin_chain
            })
        {
            return Task::none();
        }
        self.activate_trusted_seed_export_duress(proof)
    }

    /// The originating tab can be closed while its PIN task finishes. GUI
    /// checks the private proof against its own data directory before handing
    /// it to a surviving tab; that tab has no historical App origin to match.
    pub(super) fn activate_unhosted_seed_export_duress(
        &mut self,
        proof: crate::services::unlock::throttle::VerifiedSeedExportDuress,
    ) -> Task<Message> {
        self.activate_trusted_seed_export_duress(proof)
    }

    fn activate_trusted_seed_export_duress(
        &mut self,
        proof: crate::services::unlock::throttle::VerifiedSeedExportDuress,
    ) -> Task<Message> {
        let Some((root, cube_id, chain, _app, account_id)) = proof.claim() else {
            return Task::none();
        };
        if !root.is_absolute() || cube_id.is_empty() {
            return Task::none();
        }
        self.activate_local_duress(root, chain, account_id)
    }

    /// The unlock classifier itself minted this one-use proof. Its captured
    /// Cube survives a Back, closed tab, or another PinEntry at the same id.
    pub(super) fn activate_verified_unlock_duress(
        &mut self,
        proof: crate::pin_entry::VerifiedUnlockDuress,
    ) -> Task<Message> {
        let Some((root, cube_id, chain, account_id)) = proof.claim() else {
            return Task::none();
        };
        if !root.is_absolute() || cube_id.is_empty() {
            return Task::none();
        }
        self.activate_local_duress(root, chain, account_id)
    }

    /// The unlock classifier opened a Duress v2 Decoy slot (`CCDC1\0`). Enters
    /// Stealth Decoy Session Mode without EVER showing `State::DuressActive`.
    ///
    /// Returns `(admitted, task)` where `admitted == true` only when `proof`
    /// was valid and claimed (so callers in [`GUI`] can seal sibling tabs,
    /// panes, and overlay sheets unconditionally on admission).
    pub(super) fn activate_verified_decoy_unlock(
        &mut self,
        proof: crate::pin_entry::VerifiedDecoyUnlock,
    ) -> (bool, Task<Message>) {
        // A decoy activation already waiting on its scrub owns this tab's
        // stash; a second admission would replace its signer and overlap the
        // teardown with a new decoy session.
        if self.pending_decoy_signer.is_some() {
            return (false, Task::none());
        }
        let Some((root, cube_id, chain, decoy_cube_id, account_id, scrub, signer)) = proof.claim()
        else {
            return (false, Task::none());
        };
        if !root.is_absolute() || cube_id.is_empty() || decoy_cube_id.is_empty() {
            return (false, Task::none());
        }
        (
            true,
            self.activate_decoy_session(root, chain, decoy_cube_id, signer, account_id, scrub),
        )
    }

    /// Activates Stealth Decoy Session Mode:
    /// 1. Persists decoy lock state (retrying saves; writing [`WipeJournal`]
    ///    only when `decoy_session_active = true` was durably saved) and
    ///    pre-enqueues the silent Connect activation POST.
    /// 2. When `scrub_real_vaults_on_decoy == true`, immediately crypto-shreds
    ///    all Real Cubes' seed material BEFORE any daemon/Tor/Spark shutdown
    ///    waits, then completes pre-existing daemon/Spark/Tor teardown and
    ///    selective real-Cube scrubbing BEFORE launching the Decoy Cube
    ///    (gated via [`Message::DecoyScrubComplete`]).
    /// 3. Closes the prior Real Cube session (`app::session::close()`) and
    ///    launches the Decoy Cube directly with the already-decrypted decoy
    ///    [`MasterSigner`] (falling back to filtered [`State::Home`] only if
    ///    the Decoy Cube cannot be found or is on a dormant chain). NEVER
    ///    instantiates [`State::DuressActive`].
    fn activate_decoy_session(
        &mut self,
        root: std::path::PathBuf,
        chain: crate::chain::ChainId,
        decoy_cube_id: String,
        signer: Box<coincube_core::signer::MasterSigner>,
        account_id: Option<String>,
        scrub: DecoyScrubPolicy,
    ) -> Task<Message> {
        let datadir = CoincubeDirectory::new(root.clone());
        let spark_backend = match &self.state {
            State::App(app) => app.spark_backend(),
            State::Installer(installer) => installer.spark_backend.clone(),
            State::Loader(loader) => loader.spark.outcome().and_then(Result::ok),
            _ => None,
        };
        // 1. Durably persist Stealth Decoy Session activation intent BEFORE
        //    shredding, stopping daemons, or transitioning UI.
        let intent =
            persist_decoy_activation_intent(&root, &decoy_cube_id, account_id.as_deref(), scrub);
        if !intent.state_saved {
            warn!(
                "duress: decoy session state not saved; keeping its cover in memory for this session"
            );
        }
        let DecoyActivationIntent {
            scrub_real_vaults,
            extra_known_cube_ids,
            state_saved,
        } = intent;

        // 2. When `scrub_real_vaults_on_decoy == true`, crypto-shred all Real
        //    Cubes' seed material IMMEDIATELY (milliseconds, before any
        //    daemon/Spark/Tor shutdown waits) while preserving the Decoy Cube.
        if scrub_real_vaults {
            #[cfg(not(test))]
            let shredder = crate::services::duress::shred::OsKeystoreShredder;
            #[cfg(test)]
            let shredder = crate::services::duress::shred::NoopShredder;
            let _ = crate::services::duress::shred::crypto_shred_real_cubes(
                &root,
                Some(&decoy_cube_id),
                &extra_known_cube_ids,
                &shredder,
            );
        }

        let activation_guard = InFlightLocalActivationGuard::enter(&root);

        // 3. Stop prior Real Cube state and close any prior Real Cube session
        //    BEFORE storing the Decoy Cube's unlocked signer.
        self.stop_in_background();
        self.seed_export_origins.clear();
        self.pending_seed_export_trials = 0;
        self.pending_decoy_signer = None;
        crate::app::session::close();

        // 4. Immediately hide any open Real Cube UI. If we are already on the
        //    unlock keypad (`State::PinEntry`), keep it in its neutral loading
        //    state so unlocking into the Decoy Cube looks indistinguishable
        //    from a normal unlock. From any other surface (e.g. an open Real
        //    Cube's settings or seed export sheet), immediately swap to a
        //    neutral filtered `State::Home` (never `State::DuressActive` and
        //    never leaving Real Cube balances/secrets on screen).
        let decoy_network = crate::services::duress::decoy::find_decoy_cube(&root, &decoy_cube_id)
            .map(|(c, _)| c.bitcoin_network())
            .unwrap_or_else(|| chain.bitcoin_network());
        match &mut self.state {
            State::PinEntry(pin_entry) => {
                pin_entry.keep_loading();
            }
            _ => {
                let (home, _unused_cmd) = Home::new(datadir.clone(), Some(decoy_network));
                self.state = State::Home(home);
            }
        }

        // 5. Either open the Decoy Cube directly right away (hide-only mode),
        //    or finish pre-existing Real Cube daemon/Spark/Tor teardown and
        //    selective scrubbing FIRST so we never race or kill the Decoy
        //    Cube's own daemons/Spark client.
        if !scrub_real_vaults {
            let drain_root = root.clone();
            let drain_task = Task::perform(
                async move {
                    let _activation_guard = activation_guard;
                    spawn_duress_drainer(&drain_root);
                },
                |()| Message::DuressDrainComplete,
            );
            let open_task = self.open_decoy_cube_direct(datadir, chain, decoy_cube_id, signer);
            return Task::batch([open_task, drain_task]);
        }

        // Stash the decrypted decoy signer until pre-launch selective scrub
        // finishes and emits `Message::DecoyScrubComplete`. The activation
        // id ties the completion to this stash and no other.
        self.decoy_activation_seq = self.decoy_activation_seq.wrapping_add(1);
        let activation = self.decoy_activation_seq;
        self.pending_decoy_signer = Some((activation, decoy_cube_id.clone(), signer));
        let done_datadir = datadir.clone();
        let done_decoy_id = decoy_cube_id.clone();
        Task::perform(
            async move {
                let _activation_guard = activation_guard;
                spawn_duress_drainer(&root);
                let activating_spark_stopped = match spark_backend {
                    Some(spark) => {
                        spark
                            .shutdown_fast(
                                std::time::Duration::from_millis(500),
                                std::time::Duration::from_millis(500),
                            )
                            .await
                    }
                    None => true,
                };
                let all_spark_stopped =
                    crate::app::breez_spark::client::shutdown_all_spark_clients_for(
                        &root,
                        std::time::Duration::from_millis(500),
                        std::time::Duration::from_millis(500),
                    )
                    .await;
                let spark_stopped = activating_spark_stopped && all_spark_stopped;

                let tor_dir = datadir.clone();
                let tor_guard = InFlightTorStopGuard::enter(&root);
                let tor_stopped = matches!(
                    tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        tokio::task::spawn_blocking(move || {
                            let _guard = tor_guard;
                            crate::node::tor::stop_managed_tor_for(&tor_dir);
                        }),
                    )
                    .await,
                    Ok(Ok(()))
                );
                let daemons_stopped = matches!(
                    tokio::task::spawn_blocking(move || {
                        crate::daemon::stopping::wait_for_all(std::time::Duration::from_secs(5))
                    })
                    .await,
                    Ok(true)
                );
                let reap_root = root.clone();
                let tracked_reaped = matches!(
                    tokio::task::spawn_blocking(move || {
                        crate::services::duress::subprocesses::terminate_and_reap_tracked_subprocesses(
                            &reap_root,
                            std::time::Duration::from_millis(500),
                        )
                    })
                    .await,
                    Ok(true)
                );
                let bitcoind_live = managed_bitcoind_has_live_owners(&root);
                let subprocesses_stopped = spark_stopped
                    && tor_stopped
                    && daemons_stopped
                    && tracked_reaped
                    && !bitcoind_live
                    && !any_background_subprocess_stopping(&root);

                let scrub_root = root.clone();
                let scrub_decoy_id = decoy_cube_id.clone();
                let scrub_extra = extra_known_cube_ids;
                let report = tokio::task::spawn_blocking(move || {
                    #[cfg(not(test))]
                    let shredder = crate::services::duress::shred::OsKeystoreShredder;
                    #[cfg(test)]
                    let shredder = crate::services::duress::shred::NoopShredder;
                    crate::services::duress::decoy::scrub_real_cubes_preserving_decoy(
                        &scrub_root,
                        &scrub_decoy_id,
                        &scrub_extra,
                        &shredder,
                    )
                })
                .await;

                // This task still holds its own activation guard, so only
                // other activations count here: `any_duress_subprocess_stopping`
                // would always see this one and keep the markers forever.
                let ready = match report {
                    Ok(report) => {
                        report.is_clean()
                            && subprocesses_stopped
                            && !any_background_subprocess_stopping(&root)
                            && local_activations_in_flight(&root) <= 1
                            && !managed_bitcoind_has_live_owners(&root)
                    }
                    Err(e) => {
                        error!("duress: decoy selective scrub worker failed: {e}");
                        false
                    }
                };
                update_decoy_scrub_markers(&root, ready, state_saved);
                ready
            },
            move |ready| Message::DecoyScrubComplete {
                datadir: done_datadir,
                chain,
                decoy_cube_id: done_decoy_id,
                activation,
                ready,
            },
        )
    }

    fn on_decoy_scrub_complete(
        &mut self,
        datadir: CoincubeDirectory,
        chain: crate::chain::ChainId,
        decoy_cube_id: String,
        activation: u64,
        ready: bool,
    ) -> Task<Message> {
        // A completion for an activation other than the stashed one opens
        // nothing: its signer is not this stash's.
        if !matches!(&self.pending_decoy_signer, Some((id, _, _)) if *id == activation) {
            return Task::none();
        }
        let Some((_, stashed_id, signer)) = self.pending_decoy_signer.take() else {
            return Task::none();
        };
        // Admit the Decoy Cube only after its teardown and scrub succeeded.
        // Otherwise stay on the neutral, decoy-filtered Home; the retained
        // recovery markers finish the scrub on a later pass.
        if !ready || stashed_id != decoy_cube_id {
            drop(signer);
            let chain =
                crate::services::duress::decoy::find_decoy_cube(datadir.path(), &stashed_id)
                    .map(|(chain, _)| chain)
                    .unwrap_or(chain);
            return self.fallback_decoy_home(datadir, chain);
        }
        self.open_decoy_cube_direct(datadir, chain, decoy_cube_id, signer)
    }

    fn fallback_decoy_home(
        &mut self,
        datadir: CoincubeDirectory,
        chain: crate::chain::ChainId,
    ) -> Task<Message> {
        let (home, home_cmd) = Home::new(datadir, Some(chain.bitcoin_network()));
        self.state = State::Home(home);
        home_cmd.map(Message::Launch)
    }

    /// Launches the Decoy Cube directly using the already-decrypted decoy
    /// [`MasterSigner`] (`SeedSource::in_memory`), reusing the standard
    /// [`Message::WalletsLoadedAfterUnlock`] -> `Loader` / `App` pipeline so
    /// the user is NEVER kicked back to the Launcher for a suspicious
    /// double-unlock. Falls back to filtered [`State::Home`] only if the Decoy
    /// Cube is missing from disk or lives on a dormant chain.
    fn open_decoy_cube_direct(
        &mut self,
        datadir: CoincubeDirectory,
        fallback_chain: crate::chain::ChainId,
        decoy_cube_id: String,
        signer: Box<coincube_core::signer::MasterSigner>,
    ) -> Task<Message> {
        let Some((decoy_chain, decoy_cube)) =
            crate::services::duress::decoy::find_decoy_cube(datadir.path(), &decoy_cube_id)
        else {
            drop(signer);
            return self.fallback_decoy_home(datadir, fallback_chain);
        };
        if decoy_chain.is_blake2b() {
            drop(signer);
            return self.fallback_decoy_home(datadir, decoy_chain);
        }

        let decoy_network = decoy_chain.bitcoin_network();
        // The slot is decoded with the Real Cube's network, which may differ
        // from the Decoy Cube's (a Bitcoin Real Cube with a Regtest Decoy).
        // Store the signer under the Decoy Cube's own network, as a regular
        // unlock of that Cube would.
        let mut signer = signer;
        signer.set_network(decoy_network);
        let mut cfg_path = datadir.network_directory(decoy_chain).path().to_path_buf();
        cfg_path.push(app::config::DEFAULT_FILE_NAME);
        let config = app::Config::from_file(&cfg_path).unwrap_or_else(|_| app::Config::new(false));
        let wallet_settings = bitcoin_wallet_settings_for_cube(&datadir, decoy_chain, &decoy_cube);

        let secp = coincube_core::miniscript::bitcoin::secp256k1::Secp256k1::signing_only();
        let fingerprint = signer.fingerprint(&secp);
        if crate::services::duress::decoy::validate_direct_signers(
            datadir.path(),
            &decoy_cube,
            fingerprint,
        )
        .is_err()
        {
            return self.fallback_decoy_home(datadir, decoy_chain);
        }
        let Ok(cloned_signer) = signer.try_clone() else {
            drop(signer);
            return self.fallback_decoy_home(datadir, decoy_chain);
        };
        app::session::store_unlocked_signer(&decoy_cube.id, fingerprint, *signer);
        let signer = std::sync::Arc::new(cloned_signer);
        let generation = self.opening_generation;

        Task::perform(
            async move {
                let signer_result = app::cube_signer::CubeSigner::resolve(
                    datadir.path(),
                    decoy_network,
                    &app::seed_source::SeedSource::in_memory(std::sync::Arc::clone(&signer)),
                    &decoy_cube.id,
                );
                let spark = {
                    let spark_dir = datadir.path().to_path_buf();
                    let spark_cube_id = decoy_cube.id.clone();
                    app::breez_spark::SparkStartup::spawn(async move {
                        spark_outcome(
                            app::breez_spark::load_spark_client(
                                &spark_dir,
                                decoy_network,
                                app::seed_source::SeedSource::in_memory(signer),
                                &spark_cube_id,
                            )
                            .await,
                        )
                    })
                };
                let spark = spark_for_unlock(spark, wallet_settings.as_ref()).await;

                Message::WalletsLoadedAfterUnlock {
                    generation,
                    cube_signer: signer_result,
                    spark,
                    config,
                    datadir,
                    network: decoy_network,
                    cube: decoy_cube,
                    wallet_settings,
                    internal_bitcoind: None,
                    backup: None,
                    connect_client: None,
                    app_session: None,
                    migration_error: None,
                    enc_key_error: None,
                }
            },
            |msg| msg,
        )
    }

    fn activate_local_duress(
        &mut self,
        root: std::path::PathBuf,
        chain: crate::chain::ChainId,
        account_id: Option<String>,
    ) -> Task<Message> {
        let datadir = CoincubeDirectory::new(root.clone());
        let network = chain.bitcoin_network();
        let spark_backend = match &self.state {
            State::App(app) => app.spark_backend(),
            State::Installer(installer) => installer.spark_backend.clone(),
            State::Loader(loader) => loader.spark.outcome().and_then(Result::ok),
            _ => None,
        };
        // Persist activation intent (`WIPE_JOURNAL_FILE`, `active = true` /
        // `wipe_pending = true`, and for Connect accounts the queued
        // `PendingActivation`) BEFORE stopping daemons or waiting on subprocess
        // shutdowns, so a kill/exit during the shutdown waits always resumes
        // and finishes both the wipe and Connect delivery on next launch. If
        // BOTH local markers failed to persist (e.g. full disk), skip shutdown
        // waits so best-effort wiping starts immediately.
        let durable_intent = persist_activation_intent(&root, account_id.as_deref());
        let skip_shutdown_waits = !durable_intent;
        // Hold an in-flight local activation guard BEFORE returning the async
        // task so an early server-clear check cannot leave `DuressActive` or
        // retire wipe markers while shutdown waits or the wipe are running.
        let activation_guard = InFlightLocalActivationGuard::enter(&root);
        // Stop embedded daemons in the background (tracked by `daemon::stopping`)
        // so a wedged daemon never freezes the UI before switching to the cryptic
        // duress screen; the activation task below performs a bounded wait for
        // running daemons, Tor, and the Spark bridge to release file handles
        // before `CubeWiper` runs.
        self.stop_in_background();
        self.state = State::DuressActive(
            crate::app::view::duress::active_screen::DuressActiveScreen::with_context(
                datadir.clone(),
                Some(network),
            ),
        );
        self.seed_export_origins.clear();
        self.pending_seed_export_trials = 0;
        crate::app::session::close();
        Task::perform(
            async move {
                let _activation_guard = activation_guard;
                run_shutdown_and_local_duress_activation(
                    datadir.clone(),
                    root.clone(),
                    account_id,
                    spark_backend,
                    skip_shutdown_waits,
                    std::time::Duration::from_secs(2),
                    std::time::Duration::from_secs(3),
                )
                .await;
                let queue_pending = crate::services::duress::queue::DuressQueue::new(&root)
                    .is_empty()
                    .map(|empty| !empty)
                    .unwrap_or(false);
                (datadir, network, queue_pending)
            },
            |(datadir, network, queue_pending)| Message::DuressActivated {
                datadir,
                network,
                queue_pending,
            },
        )
    }

    fn installer_from_running_app(
        app: &app::App,
        user_flow: UserFlow,
    ) -> Result<(Box<Installer>, Task<installer::Message>), installer::Error> {
        use crate::app::settings::global::GlobalSettings;

        Installer::try_new_for_chain(
            app.datadir().clone(),
            app.cube_settings().network,
            user_flow,
            true,
            Some(app.cube_settings().clone()),
            app.cube_signer(),
            app.spark_backend(),
            GlobalSettings::load_developer_mode(&GlobalSettings::path(app.datadir())),
            app.authenticated_coincube_client(),
        )
        .map(|(mut install, command)| {
            install.set_spark_unavailable(app.spark_unavailable());
            (Box::new(install), command)
        })
    }

    fn allow_tab_launch_exit(&mut self, launch: &home::Message) -> bool {
        if let Err(error) = self.validate_home_exit(launch) {
            if let State::Home(home) = &mut self.state {
                home.set_error(error);
            }
            return false;
        }
        true
    }

    fn prepare_tab_update(
        &mut self,
        message: Message,
    ) -> std::ops::ControlFlow<Task<Message>, Message> {
        use std::ops::ControlFlow::{Break, Continue};
        let message = match message {
            Message::Launch(floor @ home::Message::RunFromFloor(..)) => {
                if !self.allow_tab_launch_exit(&floor) {
                    return Break(Task::none());
                }
                let home::Message::RunFromFloor(root, config, chain, cube, _) = floor else {
                    unreachable!();
                };
                self.pending_recovery_route = None;
                Message::Launch(home::Message::Run(root, config, chain, cube))
            }
            Message::Launch(home::Message::RunToRecovery(root, config, chain, cube)) => {
                self.pending_recovery_route = Some((root.clone(), chain, cube.id.clone()));
                Message::Launch(home::Message::Run(root, config, chain, cube))
            }
            Message::Launch(home::Message::Run(root, config, chain, cube)) => {
                self.pending_recovery_route = None;
                Message::Launch(home::Message::Run(root, config, chain, cube))
            }
            Message::ForkInstallCompleted(generation, msg) => {
                if generation != self.fork_session_generation {
                    return Break(Task::none());
                }
                self.fork_save_task.take();
                Message::Install(msg)
            }
            msg => msg,
        };

        if let Message::Launch(ref launch) = message {
            if matches!(
                launch,
                home::Message::Run(..)
                    | home::Message::RunToRecovery(..)
                    | home::Message::Install(..)
            ) && !self.allow_tab_launch_exit(launch)
            {
                return Break(Task::none());
            }
        }
        Continue(message)
    }

    fn finish_tab_dispatch(
        &mut self,
        result: Task<Message>,
        nickname_flush: Option<app::SparkNicknameWrite>,
    ) -> Task<Message> {
        self.sync_theme_mode();
        // Only if the App is gone: a refused Set up Vault keeps it, and its
        // field still saves as usual.
        let nickname_flush = nickname_flush
            .filter(|_| !matches!(self.state, State::App(_)))
            .map(|write| {
                Task::perform(write.run(), |result| {
                    if let Err(error) = result {
                        log::error!("Couldn't save the Spark nickname: {}", error);
                    }
                })
                .discard()
            })
            .unwrap_or_else(Task::none);
        // After the transition, not before: this is the point where the arm
        // above has already decided which state the tab is in, so a warning
        // parked on the way to `Loader` is released by whichever later update
        // finally reaches `App`.
        Task::batch([result, self.flush_migration_warning(), nickname_flush])
    }

    #[cfg(feature = "mcp-proposals")]
    fn close_mcp_installer(&mut self) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let State::Installer(installer) = &mut self.state else {
            unreachable!();
        };
        installer.expire_mcp_proposal();
        if installer.proposal_install_dispatched && !installer.proposal_finished {
            return Break(Task::none());
        }
        let root = installer.datadir.clone();
        let chain = installer.context.bitcoin_config.chain;
        let failure = installer.proposal_failure.clone();
        installer.stop();
        let (mut home, task) = Home::new_for_chain(root, Some(chain));
        if let Some(failure) = failure {
            home.set_error(failure);
        }
        self.state = State::Home(home);
        Continue(task.map(Message::Launch))
    }

    fn lock_app_to_launcher(&mut self, message: Message) -> Task<Message> {
        let State::App(app) = &mut self.state else {
            unreachable!();
        };
        let datadir = app.datadir().clone();
        let chain = app.cube_settings().network;
        let delete =
            matches!(message, Message::LockCubeToDelete).then(|| app.cube_settings().id.clone());
        // Stop owned services as well as revoking Claim before this
        // App is dropped. GUI dispatch already closed same-Cube
        // siblings across panes.
        crate::app::session::close();
        app.stop_in_background();
        let (home, command) = Home::new_for_chain(datadir, Some(chain));
        self.state = State::Home(home);
        let command = command.map(Message::Launch);
        match delete {
            // Not chained: the Launcher's startup includes Connect
            // requests, and the confirmation waits only for its list.
            Some(cube_id) => Task::batch([
                command,
                Task::done(Message::Launch(home::Message::View(
                    home::ViewMessage::DeleteCube(home::DeleteCubeMessage::ShowModalFor {
                        cube_id,
                        chain,
                    }),
                ))),
            ]),
            None => command,
        }
    }

    fn lock_app(&mut self) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let State::App(app) = &mut self.state else {
            unreachable!();
        };
        // Order matters. Zeroize the session PIN first, then drop the
        // `App`: dropping it takes the decrypted `MasterSigner` (which
        // now scrubs itself) and the Spark backend —
        // whose `Drop` sends `Method::Shutdown` to the bridge
        // subprocess, so the child process holding the plaintext
        // mnemonic exits too.
        let cube = app.cube_settings().clone();
        let datadir = app.datadir().clone();
        let network = app.cache().network;
        let chain = cube.network;
        // A claim in flight is revoked before the Cube's context goes:
        // the `App` is dropped a few lines down, and a queued
        // submission must not outlive the session it was confirmed in.
        // Unlocking again waits for the daemon this leaves stopping.
        app.stop_in_background();
        crate::app::session::close();

        let config = app::Config::from_file(
            &datadir
                .network_directory(chain)
                .path()
                .join(app::config::DEFAULT_FILE_NAME),
        );

        let Ok(config) = config else {
            // No readable gui config to hand the PIN screen. Fall all
            // the way back to the launcher rather than staying open.
            let (home, command) = Home::new_for_chain(datadir, Some(chain));
            self.state = State::Home(home);
            return Break(command.map(Message::Launch));
        };

        let wallet_settings = bitcoin_wallet_settings_for_cube(&datadir, chain, &cube);
        if cube
            .bitcoin_import
            .as_deref()
            .and_then(app::settings::BitcoinImport::active_attachment)
            .is_some()
            && wallet_settings.is_none()
        {
            let (mut home, command) = Home::new_for_chain(datadir, Some(chain));
            home.set_error("This Cube's imported wallet registration is missing or inconsistent. Restore the wallet from its Recovery Kit before opening it.");
            self.state = State::Home(home);
            return Break(command.map(Message::Launch));
        }
        let duress_account_id = crate::services::duress::DuressLocalState::load(datadir.path())
            .map(|st| st.account_id)
            .unwrap_or(None);
        let datadir_root = datadir.path().to_path_buf();
        let on_success = crate::pin_entry::PinEntrySuccess::LoadApp {
            datadir,
            config,
            network,
            internal_bitcoind: None,
            backup: None,
            wallet_settings,
            connect_client: app.authenticated_coincube_client(),
        };
        // The `PASSKEY_ENABLED` guard the open path carries is
        // deliberately not repeated here: this Cube is already open in
        // this process, so the build plainly has the feature on.
        self.state = unlock_state(cube, datadir_root, on_success, duress_account_id);
        Continue(Task::none())
    }

    fn install_from_home(
        &mut self,
        datadir: CoincubeDirectory,
        network: crate::chain::ChainId,
        init: UserFlow,
        coincube_client: Option<crate::services::coincube::CoincubeClient>,
    ) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let State::Home(l) = &mut self.state else {
            unreachable!();
        };
        if let Some(reason) = l.chain_availability(network).reason() {
            l.set_error(reason.to_string());
            return Break(Task::none());
        }

        let bitcoin_import_available = l.can_start_bitcoin_import();
        let phrase_descriptor_available = l.can_start_phrase_descriptor_restore();
        // `coincube_client` is populated when the home
        // already holds an authenticated Connect session (today
        // the Recovery-Kit restore path forwards it so the
        // installer step can skip a redundant email+OTP). Other
        // home entry points pass `None` and the relevant
        // installer step runs its own auth form as before.
        let (mut install, command) = match Installer::try_new_for_chain(
            datadir.clone(),
            network,
            init,
            false,
            None,
            None,
            None,
            false,
            coincube_client,
        ) {
            Ok(result) => result,
            Err(error) => {
                l.set_error(error.to_string());
                return Break(Task::none());
            }
        };
        install.set_restore_nav_availability(bitcoin_import_available, phrase_descriptor_available);
        if !network.is_blake2b() && !datadir.exists() {
            // datadir is created right before launching the installer
            // so logs can go in <datadir_path>/installer.log
            if let Err(e) = datadir.init() {
                error!("Failed to create datadir: {}", e);
            } else {
                info!(
                    "Created a fresh data directory at {}",
                    &datadir.path().to_string_lossy()
                );
            }
        }
        self.state = State::Installer(Box::new(install));
        Continue(command.map(Message::Install))
    }

    fn configure_home_unlock(state: &mut State, l: &Home) {
        match state {
            State::PinEntry(pin) => {
                pin.set_connect_provider(&l.connect_account.client.base_url);
                if pin.requires_connect() {
                    // The GUI supplies a scoped completed-account candidate;
                    // a raw Home token may still be behind its safety gate.
                    let crate::pin_entry::PinEntrySuccess::LoadApp { connect_client, .. } =
                        &mut pin.on_success;
                    *connect_client = None;
                } else if l.connect_account.holds_adopted_session() {
                    // The Launcher lists Cubes for a session it adopted (a
                    // restore's Open it), which the keychain may not hold. The
                    // App keeps that account rather than restore the saved one.
                    pin.carry_connect_session();
                }
            }
            State::PasskeyUnlock(unlock)
                if !unlock.requires_connect() && l.connect_account.holds_adopted_session() =>
            {
                unlock.carry_connect_session();
            }
            _ => {}
        }
    }

    fn focus_home_unlock(state: &State) -> Task<Message> {
        match state {
            State::PinEntry(_) => {
                iced::widget::operation::focus(crate::pin_input::first_digit_id())
            }
            // Opening a passkey Cube is the request to unlock it,
            // so raise the system prompt now rather than wait for a
            // second press. Only this route does: a re-lock must
            // not answer itself with a prompt, so it shows the
            // button and waits.
            State::PasskeyUnlock(_) => Task::batch([
                iced::widget::operation::focus(crate::passkey_unlock::begin_button_id()),
                Task::done(Message::PasskeyUnlock(
                    crate::passkey_unlock::Message::Begin,
                )),
            ]),
            _ => Task::none(),
        }
    }

    fn request_home_cube_unlock(
        &mut self,
        datadir_path: CoincubeDirectory,
        cfg: app::config::Config,
        chain: crate::chain::ChainId,
        cube: app::settings::CubeSettings,
    ) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let State::Home(l) = &mut self.state else {
            unreachable!();
        };
        self.unlock_floor = None;
        let opened_on_floor = l.launcher_floor_open_armed();
        let spin_from_details = l.take_launcher_details_face(&cube);
        if opened_on_floor && !l.floor_open_matches_current_cube(&cube) {
            l.set_error(
                "This Cube changed while opening. Select it again to use the current details.",
            );
            self.unlock_motion = None;
            return Break(Task::none());
        }
        // Every refusal below abandons this open: drop an armed Split
        // handoff with it rather than let a later open inherit it.
        // Chain gate — first, before anything below can touch a
        // seed file, an SDK, the daemon or a node. Two checks:
        //
        // 1. The directory this Cube was read from must be the one
        //    its own settings name. `Home` loaded it from
        //    `<datadir>/<chain.dir_name()>/settings.json`; a record
        //    claiming another chain is either a hand-edited file
        //    or a copy that landed in the wrong directory, and
        //    either way its seed folder, Connect string and
        //    provider would disagree with each other from here on.
        // 2. This build must be able to *run* the chain. Both
        //    Bitcoin Blake2b identities are dormant: their settings
        //    are kept intact and distinct, and that is all this
        //    version does with them.
        //
        // Only after both pass is the identity projected onto the
        // `bitcoin::Network` the unlock and load paths encode with.
        if cube.network != chain {
            l.set_error(format!(
                "This Cube's settings say it lives on {}, but it was found in \
                 the {} folder. COINCUBE Desktop won't open it until the two agree.",
                cube.network.label(),
                chain.label(),
            ));
            return Break(Task::none());
        }
        if let Some(reason) = l.chain_availability(cube.network).reason() {
            l.set_error(reason.to_string());
            return Break(Task::none());
        }
        let network = chain.bitcoin_network();

        // Mandatory-backup gate (PLAN-cube-unlock-hardening PR 7).
        // A Cube created under the gate is not usable until its
        // backup is demonstrated or explicitly bypassed: its seed is
        // sealed to this machine's keystore, so losing the machine
        // without a backup loses the funds outright. Cubes that
        // predate the gate are never blocked — see
        // `CubeSettings::creation_backup_required`.
        //
        // # Why `None` for the kit halves (X4)
        //
        // Passing `None` means `cube_backup_completeness` answers
        // `Unknown`, which `evaluate` fails **closed**. Read alone
        // that says a Cube backed up only by a server Recovery Kit
        // would be blocked here. It cannot be, and fetching the
        // halves would be worse than not:
        //
        // 1. **The shape is unreachable.** `home.rs` arms the flag
        //    and writes `backed_up` (or a `CreationBackupBypass`)
        //    in the *same* settings update — see
        //    `finalize_cube_creation` and the recovery path beside
        //    it. An armed Cube with neither piece of local evidence
        //    is never persisted, so `evaluate` returns
        //    `Satisfied`/`Bypassed` before it ever consults the
        //    kit. Pinned by
        //    `creation_never_persists_an_armed_cube_without_evidence`.
        // 2. **`backed_up` is monotone.** Nothing in the codebase
        //    clears it; the only writers set it to `true`. A Cube
        //    that satisfies the gate once satisfies it forever.
        // 3. **Fetching would put the network on the unlock path.**
        //    Failing closed on `Unknown` is right for a *creation*
        //    decision the user can retry. At open it would mean an
        //    offline user, an expired Connect session or a
        //    five-second API timeout locks a wallet whose seed is
        //    sitting decryptable on this machine. That converts an
        //    outage into a lost Cube — the exact class of failure
        //    this gate exists to prevent.
        //
        // Local evidence is therefore not a weaker check here, it
        // is the only one that can be made without introducing a
        // worse failure. The gate's own doc makes the same call for
        // creation: a written seed phrase alone satisfies it,
        // because "demanding a Connect account to create a local
        // wallet would be wrong".
        if let crate::services::unlock::creation_gate::CreationGate::Blocked(reason) =
            crate::services::unlock::creation_gate::evaluate_for_cube(&cube, None)
        {
            l.set_error(format!(
                "{reason}\n\n{}",
                crate::services::unlock::creation_gate::not_a_backup_copy(cube.is_passkey_cube())
            ));
            return Break(Task::none());
        }

        // A passkey Cube has no PIN and no encrypted seed file —
        // its master seed is re-derived from a WebAuthn PRF
        // assertion on every open. Route it to its own unlock
        // screen rather than the PIN keypad, which would ask for a
        // PIN that does not exist and then fail on a seed file that
        // is not there.
        //
        // The flag still gates it: `PASSKEY_ENABLED` off means no
        // build can *create* one of these, but a datadir carried
        // from a build where it was on can still contain one. Say
        // what is true and stop, rather than open a Cube whose
        // unlock path this build has deliberately turned off.
        let passkey_cube = cube.is_passkey_cube();
        // A Mac without the passkey API (macOS 14) can never run this Cube's
        // ceremony. Stop before the passkey screen, naming the real cause.
        if passkey_cube && !crate::feature_flags::passkey_platform_supported() {
            l.set_error(crate::services::passkey::PasskeyError::PlatformUnsupported.user_message());
            return Break(Task::none());
        }
        if passkey_cube && !crate::feature_flags::PASSKEY_ENABLED {
            l.set_error(
                "This Cube is unlocked with a passkey, and passkey unlock is \
                 turned off in this build. Restore it from your Recovery Kit \
                 and its recovery password, or use a build with \
                 COINCUBE_ENABLE_PASSKEY set.",
            );
            return Break(Task::none());
        }

        // Shared by both unlock paths from here down: the Vault's
        // wallet settings, the duress account id (PIN path only —
        // a passkey Cube has no duress PIN), and where to go on
        // success.
        let wallet_settings = bitcoin_wallet_settings_for_cube(&datadir_path, chain, &cube);
        if cube
            .bitcoin_import
            .as_deref()
            .and_then(app::settings::BitcoinImport::active_attachment)
            .is_some()
            && wallet_settings.is_none()
        {
            l.set_error("This Cube's imported wallet registration is missing or inconsistent. Restore the wallet from its Recovery Kit before opening it.");
            return Break(Task::none());
        }

        // Carry this device's enrolled Connect duress account id into
        // the PIN-entry path so a duress trigger hands it to the
        // orchestrator explicitly (Task A.1). `None` for sovereign
        // enrollment or an unreadable state file — the orchestrator
        // falls back to its own persisted copy, so the server lock is
        // never silently dropped.
        let duress_account_id =
            crate::services::duress::DuressLocalState::load(datadir_path.path())
                .map(|st| st.account_id)
                .unwrap_or(None);

        // Captured before `datadir_path` is moved into `on_success`.
        // PIN entry needs it to reach the seed file it verifies against.
        let datadir_root = datadir_path.path().to_path_buf();

        let on_success = crate::pin_entry::PinEntrySuccess::LoadApp {
            datadir: datadir_path,
            config: cfg,
            network,
            internal_bitcoind: None,
            backup: None,
            wallet_settings,
            connect_client: l.connect_account.authenticated_client(),
        };

        let unlock_floor = spin_from_details
            .then(|| l.launcher_scene_context(&cube))
            .flatten();
        let mut state = unlock_state(cube, datadir_root, on_success, duress_account_id);
        Self::configure_home_unlock(&mut state, l);
        self.state = state;
        self.unlock_motion = unlock_floor.as_ref().map(|_| Instant::now());
        self.unlock_floor = unlock_floor;
        Continue(Self::focus_home_unlock(&self.state))
    }

    fn route_app_message(&mut self, msg: app::Message) -> TabDispatchResult {
        let State::App(app) = &mut self.state else {
            unreachable!();
        };
        let task = match msg {
            #[cfg(feature = "mcp-proposals")]
            app::Message::View(app::view::Message::LocalMcp(ref review))
                if matches!(
                    review,
                    app::local_mcp::Message::ReviewProposal
                        | app::local_mcp::Message::ReviewPairedProposal(_)
                ) =>
            {
                return self.review_app_mcp_proposal(review)
            }
            app::Message::View(app::view::Message::SetupVault) => {
                return self.setup_vault_from_app()
            }
            app::Message::View(app::view::Message::StartClaimBlake2b) => {
                self.start_app_claim_installer()
            }
            app::Message::View(app::view::Message::SetupVaultRestoreFromKit) => {
                self.restore_vault_from_app()
            }
            app::Message::View(app::view::Message::ToggleTheme) => Task::done(Message::ToggleTheme),
            app::Message::View(app::view::Message::OpenLauncher) => {
                Task::done(Message::OpenLauncher)
            }
            app::Message::View(app::view::Message::MigrateToP2wshVault) => {
                Task::done(Message::MigrateToP2wshVault)
            }
            app::Message::View(app::view::Message::OpenSettings) => Task::done(
                Message::OpenSettings(PreferencesSource::App(self.app_generation)),
            ),
            app::Message::View(app::view::Message::LockCubeToLauncher) => {
                Task::done(Message::LockCubeToLauncher)
            }
            app::Message::View(app::view::Message::DeleteUnfinishedCube) => {
                self.delete_unfinished_app_cube()
            }
            app::Message::View(app::view::Message::DuressLockRemote) => {
                self.lock_running_app_for_remote_duress()
            }
            app::Message::View(app::view::Message::OpenConnectSignIn) => {
                self.open_connect_sign_in_from_app()
            }
            app::Message::View(app::view::Message::OpenConnectSwitchAccount) => {
                // Unlike OpenConnectSignIn there is no session to
                // restore: the user is already authenticated, just as
                // the wrong account. Always hand off to Home so they
                // can log out and sign back in.
                Task::done(Message::OpenConnectSignIn)
            }
            app::Message::View(
                app::view::Message::OpenPlanBilling | app::view::Message::OpenPlanBillingFrom(_),
            ) => {
                // Pure navigation: bubble to the pane so it focuses the
                // Home tab on Connect → Plan & Billing (the "View plans"
                // CTA on a paid-feature locked card outside Connect).
                Task::done(Message::OpenPlanBilling)
            }
            m => app.update(m).map(Message::Run),
        };
        std::ops::ControlFlow::Continue(task)
    }

    #[cfg(feature = "mcp-proposals")]
    fn review_app_mcp_proposal(&mut self, review: &app::local_mcp::Message) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let State::App(app) = &mut self.state else {
            unreachable!();
        };
        if !app.mcp_proposals_supported() {
            return Break(Task::none());
        }
        if app.fork_feature_unconfirmed() {
            return Break(Task::done(Message::Run(app::Message::View(
                app::view::Message::ShowError(
                    "Checking Bitcoin Blake2b availability. Try again in a moment.".into(),
                ),
            ))));
        }
        // Construct the normal builder only in response to the
        // user's native review click, never from an MCP worker.
        Continue(
            match Installer::try_new_for_chain(
                app.datadir().clone(),
                app.cube_settings().network,
                UserFlow::CreateWallet,
                true,
                Some(app.cube_settings().clone()),
                app.cube_signer(),
                app.spark_backend(),
                false,
                app.authenticated_coincube_client(),
            ) {
                Ok((install, _)) => {
                    let client = match review {
                        app::local_mcp::Message::ReviewPairedProposal(id) => Some(id.as_str()),
                        _ => None,
                    };
                    let Some((settings, session)) = app.take_mcp_proposal(client) else {
                        return Break(Task::none());
                    };
                    self.open_mcp_proposal_handoff(install, settings, session)
                }
                Err(error) => Task::done(Message::Run(app::Message::View(
                    app::view::Message::ShowError(error.to_string()),
                ))),
            },
        )
    }

    fn setup_vault_from_app(&mut self) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let State::App(app) = &mut self.state else {
            unreachable!();
        };
        // The installer would drop a revocation that lands
        // on it, so it waits for the Cube's first check.
        if app.fork_feature_unconfirmed() {
            return Break(Task::done(Message::Run(app::Message::View(
                app::view::Message::ShowError(
                    "Checking Bitcoin Blake2b availability. Try again in a moment.".into(),
                ),
            ))));
        }
        if app.cube_settings().bitcoin_import.is_some() {
            return Break(Task::done(Message::Run(app::Message::View(
                app::view::Message::ShowError(
                    "This Cube is reserved for an imported Bitcoin wallet. Resume its import from the Cube overview."
                        .into(),
                ),
            ))));
        }
        // Launch installer for vault setup from app - should return to app on Previous.
        // The installer is opened on the Cube's own chain through the
        // admission gate: `app.cache().network` is a `bitcoin::Network`
        // and cannot name a fork, so deriving the chain from it would
        // build a Bitcoin installer for a Bitcoin Blake2b Cube.
        Continue(
            match Self::installer_from_running_app(app, UserFlow::CreateWallet) {
                Ok((install, command)) => {
                    self.state = State::Installer(install);
                    command.map(Message::Install)
                }
                Err(error) => Task::done(Message::Run(app::Message::View(
                    app::view::Message::ShowError(error.to_string()),
                ))),
            },
        )
    }

    fn start_app_claim_installer(&mut self) -> Task<Message> {
        let State::App(app) = &mut self.state else {
            unreachable!();
        };
        // Tools › Split coins → Create copy. Re-checked here
        // rather than trusted from the button: the account
        // grant can lapse and a copy can appear meanwhile.
        app.refresh_copy_exists();
        let source = app.claim_source_cube();
        let refusal = app::features::claim_blake2b(source)
            .reason()
            .map(str::to_string)
            .or_else(|| {
                source
                    .already_claimed
                    .then(|| "This Cube already has a Bitcoin Blake2b copy.".to_string())
            });
        match refusal {
            Some(error) => Task::done(Message::Run(app::Message::View(
                app::view::Message::ShowError(error),
            ))),
            // The pane retains this source App while a
            // temporary installer builds its copy.
            None => Task::done(Message::StartClaimInstaller),
        }
    }

    fn restore_vault_from_app(&mut self) -> Task<Message> {
        let State::App(app) = &mut self.state else {
            unreachable!();
        };
        // W15 — same installer launch path as SetupVault,
        // but starts in the Recovery-Kit restore flow
        // instead of the new-vault descriptor editor.
        // Same chain derivation and admission gate as `SetupVault`;
        // a Bitcoin Blake2b Cube is refused here because the fork
        // admits only the Connect-backed creation flow.
        match Self::installer_from_running_app(app, UserFlow::RestoreVaultFromRecoveryKit) {
            Ok((install, command)) => {
                self.state = State::Installer(install);
                command.map(Message::Install)
            }
            Err(error) => Task::done(Message::Run(app::Message::View(
                app::view::Message::ShowError(error.to_string()),
            ))),
        }
    }

    fn delete_unfinished_app_cube(&mut self) -> Task<Message> {
        let State::App(app) = &mut self.state else {
            unreachable!();
        };
        // Deleting the Cube would leave its Spark funds
        // without it. A balance still loading does not
        // stop it; the Launcher still asks for the PIN.
        if app.holds_loaded_wallet_funds() {
            Task::done(Message::Run(app::Message::View(
                app::view::Message::ShowError(UNFINISHED_CUBE_HOLDS_FUNDS.to_string()),
            )))
        } else {
            Task::done(Message::LockCubeToDelete)
        }
    }

    fn lock_running_app_for_remote_duress(&mut self) -> Task<Message> {
        let State::App(app) = &mut self.state else {
            unreachable!();
        };
        // Phase 7b: remote duress activation. Lock the running
        // app into the cryptic screen immediately — WITHOUT
        // wiping (remote activation can be accidental; only a
        // local duress PIN wipes). The App's gRPC handler already
        // attempts to persist DuressLocalState.active, but a
        // failed write there would let the relaunch reconcile
        // (which keys off st.active) drop back to the normal Home
        // flow with Cube data intact. So re-persist here as a
        // durable backstop tied to the UI lock, before showing
        // the cryptic screen.
        let datadir = app.datadir().clone();
        let network = app.cache().network;
        let activating_account = app.duress_activating_account();
        let origin = app.duress_lock_origin();
        let root = datadir.path();
        // Skip the persist on a real read error (vs a missing
        // file) rather than clobbering valid state with a default.
        // The UI still locks below; the cryptic screen's own
        // server poll re-syncs durability.
        let file = crate::services::duress::lock_state_file();
        match crate::services::duress::DuressLocalState::load(root) {
            Ok(st) if st.decoy_session_active => {
                // Stealth Decoy Session is active (either from local decoy
                // unlock or Desktop's own activation echo on the Connect
                // stream). NEVER switch to `State::DuressActive` or tear down
                // the Decoy Cube.
                return Task::none();
            }
            Ok(mut st) if !st.active => {
                st.active = true;
                st.record_remote_lock_account(activating_account, origin);
                let mut saved = false;
                for attempt in 1..=3 {
                    match st.save(root) {
                        Ok(()) => {
                            saved = true;
                            break;
                        }
                        Err(e) => error!(
                            "duress: persist remote active state on UI lock \
                             attempt {attempt}/3 failed: {e}"
                        ),
                    }
                }
                if !saved {
                    error!(
                        "duress: remote active state not persisted; a relaunch \
                         may not stay locked"
                    );
                }
            }
            Ok(_) => {}
            Err(e) => {
                error!("duress: reading duress state failed; not overwriting: {e}")
            }
        }
        drop(file);
        let screen = crate::app::view::duress::active_screen::DuressActiveScreen::with_context(
            datadir,
            Some(network),
        );
        self.state = State::DuressActive(screen);
        Task::none()
    }

    fn open_connect_sign_in_from_app(&mut self) -> Task<Message> {
        let State::App(app) = &mut self.state else {
            unreachable!();
        };
        // Re-check this tab's ConnectAccountPanel against
        // the keyring before deciding whether to bubble
        // up. When the user already signed in on another
        // tab the session is in the shared keyring entry
        // and Init can refresh this tab's panel in place;
        // jumping to the Home tab in that case would be
        // an unnecessary context switch. We only bubble
        // when the panel has no path to authenticating
        // itself.
        let needs_home_handoff = !app.can_restore_connect_session();
        let init_task = app
            .update(app::Message::View(app::view::Message::ConnectAccount(
                app::view::ConnectAccountMessage::Init,
            )))
            .map(Message::Run);
        if needs_home_handoff {
            let bubble = Task::done(Message::OpenConnectSignIn);
            Task::batch([init_task, bubble])
        } else {
            init_task
        }
    }

    fn route_loader_message(&mut self, msg: loader::Message) -> TabDispatchResult {
        let State::Loader(loader) = &mut self.state else {
            unreachable!();
        };
        let task = match msg {
            loader::Message::View(loader::ViewMessage::SwitchNetwork) => {
                let (home, command) = Home::new(loader.datadir_path.clone(), Some(loader.network));
                loader.stop();
                self.state = State::Home(home);
                command.map(Message::Launch)
            }
            loader::Message::View(loader::ViewMessage::SetupVault) => {
                return self.setup_vault_from_loader()
            }
            // Fail closed: a seed-backed Cube the loader holds no signer
            // for, and that this session has not unlocked, goes to its
            // unlock screen instead of the App. This used to happen by
            // accident, when these arms errored without a Liquid client.
            msg @ (loader::Message::Synced(Ok(_)) | loader::Message::App(Ok(_)))
                if loader_admission_needs_unlock(
                    &loader.cube_settings,
                    loader.cube_signer.as_ref(),
                    loader.datadir_path.path(),
                ) =>
            {
                self.unlock_loader_cube(msg)
            }
            msg @ loader::Message::Synced(Ok(..)) => return self.admit_synced_loader(msg),
            loader::Message::App(Ok((cache, wallet, config, daemon, datadir, bitcoind))) => {
                Task::done(Message::Load(loader::Message::WalletsLoaded {
                    cube_signer: loader.cube_signer.clone(),
                    cache,
                    wallet,
                    config,
                    daemon,
                    datadir,
                    bitcoind,
                    cube_settings: loader.cube_settings.clone(),
                }))
            }
            msg @ loader::Message::WalletsLoaded { .. } => return self.finish_loader_wallets(msg),
            loader::Message::SparkSettled => match loader.release_held_for_spark() {
                Some(msg) => return self.finish_loader_wallets(msg),
                None => Task::none(),
            },
            loader::Message::App(Err(e)) => {
                tracing::error!("Failed to import backup: {e}");
                Task::none()
            }

            _ => loader.update(msg).map(Message::Load),
        };
        std::ops::ControlFlow::Continue(task)
    }

    fn setup_vault_from_loader(&mut self) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        use crate::app::settings::global::GlobalSettings;

        let State::Loader(loader) = &mut self.state else {
            unreachable!();
        };
        // A cached PIN outlives Loader auth revocation. Refuse the
        // stale intent before the installer can read the fork seed.
        if loader.cube_settings.network.is_blake2b() && loader.fork_revoked() {
            loader.fail(loader::Error::Unexpected(
                "Connect session changed; reopen this Cube".into(),
            ));
            return Break(Task::none());
        }
        if loader.cube_settings.bitcoin_import.is_some() {
            loader.fail(loader::Error::Unexpected(
                "This Cube is reserved for an imported Bitcoin wallet. Resume its import from the Cube overview."
                    .into(),
            ));
            return Break(Task::none());
        }
        // Launch installer for vault setup from loader - should return to app on Previous
        // Opened on the Cube's own chain through the admission gate,
        // like the App paths: `loader.network` cannot name a fork.
        Continue(
            match Installer::try_new_for_chain(
                loader.datadir_path.clone(),
                loader.cube_settings.network,
                UserFlow::CreateWallet,
                true, // launched from app (loader is part of app flow)
                Some(loader.cube_settings.clone()), // pass cube settings for returning
                loader.cube_signer.clone(), // and the Cube signer, for the Vault builder
                None, // spark_backend not available from loader path
                GlobalSettings::load_developer_mode(&GlobalSettings::path(&loader.datadir_path)),
                loader.connect_client.clone(), // the fork gate needs the session it was admitted with
            ) {
                Ok((mut install, command)) => {
                    if let Some(Err(reason)) = loader.spark.outcome() {
                        install.set_spark_unavailable(reason);
                    }
                    self.state = State::Installer(Box::new(install));
                    command.map(Message::Install)
                }
                Err(error) => {
                    loader.fail(loader::Error::Unexpected(error.to_string()));
                    Task::none()
                }
            },
        )
    }

    fn unlock_loader_cube(&mut self, msg: loader::Message) -> Task<Message> {
        let State::Loader(loader) = &mut self.state else {
            unreachable!();
        };
        tracing::warn!(
            "Loader finished for a Cube this session has not unlocked; \
             routing to its unlock screen"
        );
        // A backup still waiting to be imported travels with the
        // unlock; after `App(Ok)` it has already been imported.
        let backup = match &msg {
            loader::Message::Synced(Ok((_, _, _, _, backup, _))) => backup.clone(),
            _ => None,
        };
        let cube = loader.cube_settings.clone();
        let datadir = loader.datadir_path.clone();
        let app_session = loader.app_session.clone();
        let on_success = crate::pin_entry::PinEntrySuccess::LoadApp {
            datadir: datadir.clone(),
            config: loader.gui_config.clone(),
            network: loader.network,
            internal_bitcoind: None,
            backup,
            wallet_settings: loader.wallet_settings.clone(),
            connect_client: loader.connect_client.clone().or(app_session.clone()),
        };
        // The unlock starts a fresh Loader: stop the daemon and
        // release the node this result carried.
        drop(loader.internal_bitcoind.take());
        discard_closed_loader_result(Message::Load(msg));
        let duress_account_id = crate::services::duress::DuressLocalState::load(datadir.path())
            .map(|st| st.account_id)
            .unwrap_or(None);
        let mut state = unlock_state(
            cube,
            datadir.path().to_path_buf(),
            on_success,
            duress_account_id,
        );
        if app_session.is_some() {
            match &mut state {
                State::PinEntry(pin) => pin.carry_connect_session(),
                State::PasskeyUnlock(unlock) => unlock.carry_connect_session(),
                _ => {}
            }
        }
        self.state = state;
        // Like a re-lock, a passkey Cube shows its button and
        // waits rather than raising the system prompt by itself.
        match &self.state {
            State::PinEntry(_) => {
                iced::widget::operation::focus(crate::pin_input::first_digit_id())
            }
            _ => Task::none(),
        }
    }

    fn admit_synced_loader(&mut self, msg: loader::Message) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let State::Loader(loader) = &mut self.state else {
            unreachable!();
        };
        let loader::Message::Synced(Ok((wallet, cache, daemon, bitcoind, backup, cube_settings))) =
            msg
        else {
            unreachable!();
        };
        if loader.fork_revoked() {
            return Break(Task::none());
        }
        if cube_settings.network.is_blake2b() {
            let client = if loader.requires_connect() {
                let Some(client) = loader.connect_client.clone() else {
                    return Break(Task::done(Message::Load(loader::Message::Failure(
                        crate::daemon::DaemonError::Unexpected(
                            "Connect session lost; reopen this Cube".into(),
                        ),
                    ))));
                };
                Some(client)
            } else {
                None
            };
            let opened = if let Some(client) = client {
                App::new_for_chain_with_node(
                    cache,
                    wallet,
                    loader.cube_encryption_key.clone(),
                    client,
                    loader.gui_config.clone(),
                    daemon,
                    loader.datadir_path.clone(),
                    cube_settings,
                    bitcoind,
                )
            } else {
                // The same restore a Bitcoin Cube's open runs
                // (`finish_loader_wallets`), from this chain's own folder.
                let connect_auth = saved_connect_session(&loader.datadir_path, cache.chain());
                App::new_local_fork(
                    cache,
                    wallet,
                    loader.cube_encryption_key.clone(),
                    loader.gui_config.clone(),
                    daemon,
                    loader.datadir_path.clone(),
                    cube_settings,
                    bitcoind,
                    connect_auth,
                )
            };
            match opened {
                Ok((app, task)) => {
                    self.state = State::App(app);
                    return Break(task.map(Message::Run));
                }
                Err(error) => {
                    return Break(Task::done(Message::Load(loader::Message::Failure(
                        crate::daemon::DaemonError::Unexpected(error.to_string()),
                    ))));
                }
            }
        }
        Continue(if let Some(backup) = backup {
            let config = loader.gui_config.clone();
            let datadir = loader.datadir_path.clone();
            Task::perform(
                async move {
                    import_backup_at_launch(
                        cache, wallet, config, daemon, datadir, bitcoind, backup,
                    )
                    .await
                },
                |r| {
                    let r = r.map_err(loader::Error::RestoreBackup);
                    Message::Load(loader::Message::App(r))
                },
            )
        } else {
            // The Cube signer was resolved at unlock (it may be absent: a
            // seed-less Cube). The Spark load the unlock started joins in
            // `finish_loader_wallets`.
            Task::done(Message::Load(loader::Message::WalletsLoaded {
                cube_signer: loader.cube_signer.clone(),
                cache,
                wallet,
                config: loader.gui_config.clone(),
                daemon,
                datadir: loader.datadir_path.clone(),
                bitcoind,
                cube_settings,
            }))
        })
    }

    fn finish_loader_wallets(&mut self, msg: loader::Message) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let State::Loader(loader) = &mut self.state else {
            unreachable!();
        };
        // The App is built once both the Vault and the Spark load the unlock
        // started have finished. A Vault that is ready first waits here, held
        // by the Loader: a Cancel or lock stops its daemon and drops the
        // Spark load with the Loader.
        let Some(spark) = loader.spark.outcome() else {
            return Continue(loader.hold_for_spark(msg).map(Message::Load));
        };
        let loader::Message::WalletsLoaded {
            cube_signer,
            cache,
            wallet,
            config,
            daemon,
            datadir,
            bitcoind,
            cube_settings,
        } = msg
        else {
            unreachable!();
        };
        // When the unlock carried an adopted Connect session (such as a
        // restore's Open it), adopt that client instead of restoring another
        // account cached in `<network>/connect.json`. Otherwise restore the
        // cached session so local-node launches keep Connect-dependent
        // features (such as Sign via Mobile) available without re-signing in.
        let app_session = loader
            .app_session
            .clone()
            .filter(|client| client.token().is_some_and(|token| !token.is_empty()));
        let connect_auth = if app_session.is_some() {
            None
        } else {
            saved_connect_session(&datadir, cache.chain())
        };
        let offer_vault_kit_update = loader.offer_vault_kit_update;

        let admitted_app = App::new(
            cache,
            wallet,
            cube_signer,
            spark,
            config,
            daemon,
            datadir,
            bitcoind,
            cube_settings,
            connect_auth,
        );
        // App::new consumes only its exact target. Never leave a
        // staged operation globally armed after an error.
        let (mut app, command) = match admitted_app {
            Ok(app) => app,
            Err(error) => {
                let error = match error {
                    app::error::Error::Daemon(error) => loader::Error::Daemon(error),
                    error => loader::Error::Unexpected(crate::user_error::report(&error)),
                };
                return Break(Task::done(Message::Load(loader::Message::App(Err(error)))));
            }
        };
        let adopted = match app_session {
            Some(client) if app.can_adopt_shared_connect_session() => {
                app.adopt_shared_connect_client(client)
            }
            _ => Task::none(),
        };
        if offer_vault_kit_update {
            app.open_vault_kit_update();
        }
        self.state = State::App(app);
        Continue(Task::batch([command, adopted]).map(Message::Run))
    }

    fn route_active_duress_message(
        &mut self,
        message: crate::app::view::duress::active_screen::Message,
    ) -> TabDispatchResult {
        use crate::app::view::duress::active_screen::Message;
        match message {
            Message::SignInPressed => {
                std::ops::ControlFlow::Continue(self.check_duress_for_sign_in())
            }
            Message::StateChecked(active) => self.on_active_duress_checked(active),
        }
    }

    fn check_duress_for_sign_in(&mut self) -> Task<Message> {
        let State::DuressActive(screen) = &mut self.state else {
            unreachable!();
        };
        // Gated entirely on server-side duress state. Read cached
        // Connect auth (preserved through the wipe) and check
        // get_duress_state BEFORE rendering any sign-in surface. No
        // credential prompt ever appears here.
        match screen.datadir().cloned() {
            Some(datadir) => {
                screen.checking = true;
                screen.error = None;
                duress_state_check_task(datadir, screen.network())
            }
            None => {
                // No data directory to read a saved session from —
                // safe default is to stay locked.
                screen.error = Some("Duress mode is active. Try again later.".to_string());
                Task::none()
            }
        }
    }

    fn on_active_duress_checked(&mut self, active: Option<bool>) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let State::DuressActive(screen) = &mut self.state else {
            unreachable!();
        };
        Continue(match active {
            Some(false) => {
                // Server reports duress cleared from another device.
                // Update local state and exit into the normal flow.
                if let Some(datadir) = screen.datadir().cloned() {
                    let root = datadir.path();
                    // This computer's own activation has not reached
                    // Connect yet (or is still running locally): "not active"
                    // means the server has not heard of it, not that it was
                    // cleared. Stay locked until both local activation finishes
                    // and any queued drain lands it.
                    let still_queued = activation_still_queued(root);
                    if still_queued || local_activation_in_flight(root) {
                        screen.checking = false;
                        screen.queue_pending = still_queued;
                        screen.error = Some("Duress mode is active. Try again later.".to_string());
                        return Break(Task::none());
                    }
                    if !Self::clear_local_duress_state(screen, root) {
                        return Break(Task::none());
                    }
                    let network = screen.network();
                    let (home, command) = Home::new(datadir, network);
                    self.state = State::Home(home);
                    return Break(command.map(Message::Launch));
                }
                screen.checking = false;
                Task::none()
            }
            // Still active, or the check failed/was unreachable —
            // never reveal more than the cryptic message already does.
            _ => {
                screen.checking = false;
                screen.error = Some("Duress mode is active. Try again later.".to_string());
                Task::none()
            }
        })
    }

    fn clear_local_duress_state(
        screen: &mut crate::app::view::duress::active_screen::DuressActiveScreen,
        root: &std::path::Path,
    ) -> bool {
        // A server clear must NEVER drop us into the normal app with un-wiped
        // Cube data or while a stopping daemon/Tor subprocess could still
        // flush Cube files after the wipe pass. Check both durable wipe
        // markers (`WIPE_JOURNAL_FILE` AND `DuressLocalState::wipe_pending`)
        // — and fail closed if `DURESS_STATE_FILE` is unreadable (it could
        // hold `wipe_pending = true`). This is the same invariant `State::new`
        // enforces.
        let journal = crate::services::duress::journal::WipeJournal::new(root);
        let state_before = {
            let _file = crate::services::duress::lock_state_file();
            crate::services::duress::DuressLocalState::load(root)
        };
        let needs_wipe = journal.is_pending() || matches!(&state_before, Ok(st) if st.wipe_pending);
        if needs_wipe {
            complete_pending_wipe(root, &journal);
            if journal.is_pending() {
                screen.checking = false;
                screen.error = Some("Duress mode is active. Try again later.".to_string());
                return false;
            }
        }
        // Fail closed on a real read error (or if `wipe_pending` remained set
        // after `complete_pending_wipe`, e.g. because a daemon/Tor stop was
        // still in progress): never clobber an unreadable `DURESS_STATE_FILE`
        // and never drop into Home until wipe completion is confirmed.
        let _file = crate::services::duress::lock_state_file();
        match crate::services::duress::DuressLocalState::load(root) {
            Ok(mut st) => {
                if st.wipe_pending {
                    screen.checking = false;
                    screen.error = Some("Duress mode is active. Try again later.".to_string());
                    return false;
                }
                st.clear_lock();
                if let Err(e) = st.save(root) {
                    error!("duress: failed to clear local state: {e}");
                }
            }
            Err(e) => {
                error!(
                    "duress: reading duress state failed during clear; staying locked and not overwriting: {e}"
                );
                screen.checking = false;
                screen.error = Some("Duress mode is active. Try again later.".to_string());
                return false;
            }
        }
        true
    }

    /// Handles the silent background Connect duress-state check during a
    /// Stealth Decoy Session. Clears `active` + `decoy_session_active` ONLY
    /// when Connect confirms `Some(false)`, the activation POST queue is empty,
    /// no local activation is in flight, and no selective scrub is pending.
    ///
    /// When the lock clears while the user is on [`State::Home`], triggers a
    /// silent Home refresh so hidden Real Cubes reappear immediately without
    /// requiring a restart.
    fn on_silent_decoy_duress_checked(
        &mut self,
        datadir: CoincubeDirectory,
        observation: SilentDecoyCheck,
        active: Option<bool>,
    ) -> Task<Message> {
        if active != Some(false) {
            return Task::none();
        }
        let root = datadir.path();
        if activation_still_queued(root) || local_activation_in_flight(root) {
            return Task::none();
        }
        let journal = crate::services::duress::journal::WipeJournal::new(root);
        let state_before = {
            let _file = crate::services::duress::lock_state_file();
            crate::services::duress::DuressLocalState::load(root)
        };
        let Ok(st_before) = state_before else {
            return Task::none();
        };
        if !observation.still_current(root, &st_before) {
            return Task::none();
        }
        if st_before.scrub_real_vaults_on_decoy && (st_before.wipe_pending || journal.is_pending())
        {
            if let Some(decoy_id) = st_before.decoy_cube_id.as_deref() {
                complete_pending_decoy_scrub(root, decoy_id, &journal);
            }
            if journal.is_pending() {
                return Task::none();
            }
        }
        let cleared = persist_silent_decoy_clear(root, &observation, &journal);
        if cleared {
            if let State::Home(home) = &mut self.state {
                return Task::batch([
                    Task::done(home::Message::View(home::ViewMessage::Check)),
                    home.fetch_remote_cubes(),
                ])
                .map(Message::Launch);
            }
        }
        Task::none()
    }

    fn finish_wallets_after_unlock(&mut self, message: Message) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let Message::WalletsLoadedAfterUnlock {
            generation: _,
            cube_signer,
            spark,
            config,
            datadir,
            network,
            cube,
            wallet_settings,
            internal_bitcoind,
            backup,
            connect_client,
            app_session,
            migration_error,
            enc_key_error,
        } = message
        else {
            unreachable!();
        };
        // Surfaced through the app's normal toast path once the Cube is
        // up. Deliberately not fatal: the seed files were left exactly
        // as they were, so the Cube opens — but a silent "your files
        // were not upgraded" is what this whole PR exists to stop.
        //
        // Two of the three branches below land in `Loader` or `Login`,
        // which cannot show a toast, so park it and let
        // `flush_migration_warning` deliver it when `App` arrives.
        // The duress-off notice stays on disk until `App` shows it.
        self.pending_duress_notice = (migration_error.as_deref() == Some(DURESS_DISARM_NOTICE))
            .then(|| datadir.path().to_path_buf());
        self.pending_unlock_warnings = migration_error.into_iter().chain(enc_key_error).collect();
        // A failure to resolve the signer here does not stop the Cube
        // opening: fall back to the signer the unlock parked in the
        // session, so P2P, Connect blinding and the Vault builder keep
        // it.
        let cube_signer = cube_signer_after_unlock(cube_signer, &cube);
        Continue(if let Some(wallet_settings) = wallet_settings {
            let (mut loader, command) = if cube
                .bitcoin_import
                .as_ref()
                .is_some_and(|i| i.active_attachment().is_some())
            {
                Loader::new_imported(
                    datadir.clone(),
                    config.clone(),
                    network,
                    internal_bitcoind.clone(),
                    backup.clone(),
                    wallet_settings.clone(),
                    cube,
                    cube_signer,
                    spark,
                    connect_client,
                )
            } else {
                Loader::new(
                    datadir.clone(),
                    config.clone(),
                    network,
                    internal_bitcoind.clone(),
                    backup.clone(),
                    Some(wallet_settings.clone()),
                    cube,
                    cube_signer,
                    spark,
                )
            };
            loader.app_session =
                app_session.filter(|client| client.token().is_some_and(|token| !token.is_empty()));
            self.state = State::Loader(loader);
            command.map(Message::Load)
        } else {
            // Settled by the unlock already: without a Vault there is no
            // daemon start to overlap it with.
            let (mut app, command) = match App::new_without_wallet(
                cube_signer,
                spark.settled_outcome(),
                config,
                datadir,
                network,
                cube,
            ) {
                Ok(app) => app,
                Err(error) => {
                    let error = match error {
                        app::error::Error::Daemon(error) => loader::Error::Daemon(error),
                        error => loader::Error::Unexpected(crate::user_error::report(&error)),
                    };
                    return Break(Task::done(Message::Load(loader::Message::App(Err(error)))));
                }
            };
            // The Launcher's adopted session (a restore's Open it) is the
            // account this Cube was opened for: the App takes it, through the
            // admission a sibling tab's session gets, before its own sign-in
            // restores the keychain's. Without one, that sign-in runs as ever.
            let adopted = match app_session
                .filter(|client| client.token().is_some_and(|token| !token.is_empty()))
            {
                Some(client) if app.can_adopt_shared_connect_session() => {
                    app.adopt_shared_connect_client(client)
                }
                _ => Task::none(),
            };
            self.state = State::App(app);
            Task::batch([command, adopted]).map(Message::Run)
        })
    }

    fn persist_installer_exit(
        &mut self,
        settings_opt: Option<Box<WalletSettings>>,
        internal_bitcoind: Option<crate::node::bitcoind::Bitcoind>,
    ) -> Task<Message> {
        let State::Installer(i) = &mut self.state else {
            unreachable!();
        };
        // Associate wallet with cube, and — for the Recovery
        // Kit restore flow specifically — resolve the Cube
        // signer and the Spark backend in the same async task,
        // so the restored Cube opens with them.
        let chain = i.context.bitcoin_config.chain;
        let network_dir = i.datadir.network_directory(chain);
        let datadir = i.datadir.clone();
        // The Vault's identity, both halves. The installer context
        // is the only place the descriptor is in hand at exit —
        // `WalletSettings` carries the checksum but not the
        // descriptor. Persisting the fingerprint
        // now is what lets the home cube list render a vault id
        // without parsing a descriptor per row
        // (`plans/PLAN-vault-identity-unification.md` D1).
        let vault = settings_opt.as_ref().map(|s| {
            app::settings::VaultIdentity::new(s.wallet_id(), i.context.descriptor.as_ref())
        });
        let wallet_alias = settings_opt.as_ref().and_then(|s| s.alias.clone());
        let network = i.network;
        let originating_cube_id = i.cube_settings.as_ref().map(|c| c.id.clone());

        // Recovery-Kit *seed* restore: the deleted Cube's original
        // UUID + name, threaded through the context by
        // `RecoveryKitRestoreStep` from the decrypted kit.
        // `find_or_create_cube` re-mints the Cube with this UUID so
        // Connect re-registration reactivates the deleted Cube
        // instead of creating a duplicate. Gated on
        // `cube_settings.is_none()`: that's the wiped-install
        // recovery flow (launched from Home with no local Cube to
        // attach to). When a Cube shell already exists locally
        // (`cube_settings.is_some()`, e.g. AddWallet inside a Cube)
        // the `originating_cube_id` path owns that association, and
        // `context.cube_id` there is that existing Cube's identity —
        // not a restore target — so we deliberately skip it.
        let restored_cube = installer_exit_identity(i);

        // Capture restore-flow state up-front. Cloning the
        // `Zeroizing<String>` here means the PIN copy
        // carried into the Task is its own heap-zeroing
        // value — it's dropped (and zeroed) once the task
        // completes.
        // Only a *password* Recovery Kit evidences the flag the
        // Home badge reads. The keychain seal keeps its own record
        // and an heir has no kit of their own, yet both reach the
        // same commit seam — so this asks which restore it was, not
        // merely whether one happened.
        let from_password_kit = matches!(
            i.context.restore_source,
            Some(installer::RestoreSource::PasswordKit)
        );
        let restore_seed = installer_exit_seed(i);
        let imported_restore = i.context.restored_imported_wallet.clone();
        let imported_kit_source = match i.context.restore_source {
            Some(installer::RestoreSource::PasswordKit) => {
                Some(crate::services::bitcoin_import::RestoredKitSource::Password)
            }
            Some(installer::RestoreSource::KeychainSeal) => {
                Some(crate::services::bitcoin_import::RestoredKitSource::OwnerKeychain)
            }
            _ => None,
        };
        // Kit restore uses the authenticated Connect Esplora proxy;
        // imported wallets never enter the remote Vault backend.
        let imported_backend = i
            .context
            .connect_jwt
            .as_ref()
            .map(|jwt| {
                coincubed::config::BitcoinBackend::Esplora(installer::connect_esplora_config(
                    chain,
                    jwt.as_str(),
                ))
            })
            .or_else(|| i.context.bitcoin_backend.clone());

        let generation = self.fork_session_generation;
        let task = Task::perform(
            async move {
                let mut cube = if let Some(blob) = imported_restore.as_ref() {
                    find_or_create_cube_for_imported_restore(
                        &network_dir,
                        vault.as_ref(),
                        &wallet_alias,
                        chain,
                        originating_cube_id,
                        restored_cube,
                        restore_seed.as_ref(),
                        blob,
                    )
                    .await?
                } else {
                    find_or_create_cube(
                        &network_dir,
                        vault.as_ref(),
                        &wallet_alias,
                        chain,
                        originating_cube_id,
                        restored_cube,
                        restore_seed.as_ref(),
                    )
                    .await?
                };
                if let Some(blob) = &imported_restore {
                    let backend = imported_backend.ok_or_else(|| {
                        "Sign in to Connect to restore this imported Bitcoin wallet.".to_string()
                    })?;
                    cube = crate::services::bitcoin_import::restore_from_kit(
                        &network_dir,
                        &cube.id,
                        blob,
                        backend,
                        imported_kit_source.ok_or_else(|| {
                            "Imported wallets require owner recovery.".to_string()
                        })?,
                    )
                    .await?;
                }

                Self::open_installer_restore_session(chain, &cube, restore_seed.as_ref());

                Self::record_restored_password_kit(&network_dir, &cube, from_password_kit).await;

                // Only the restore path needs to resolve the
                // Cube signer up-front — the fresh-install flow
                // does it at PIN entry.
                if chain.is_blake2b() {
                    return Ok((
                        cube,
                        None,
                        Err(app::breez_spark::SparkUnavailable::UnsupportedNetwork),
                    ));
                }
                let cube_signer = Self::resolve_installer_restore_signer(
                    &datadir,
                    network,
                    &cube,
                    restore_seed.as_ref(),
                )?;

                // Mirror the PIN-entry path (tab.rs Spark
                // load near line 781): spawn the bridge
                // subprocess against the just-encrypted
                // mnemonic so the Loader can hand a live
                // SparkBackend to App. Failures here are
                // non-fatal — without this, the first
                // boot after restore landed in the app
                // with `spark_backend = None` and the
                // Spark panels only populated after the
                // user closed + re-opened the Cube.
                let spark = Self::load_installer_restore_spark(
                    &datadir,
                    network,
                    &cube,
                    restore_seed.as_ref(),
                )
                .await;

                Ok((cube, cube_signer, spark))
            },
            move |result| {
                let msg = installer::Message::CubeSaved(
                    result,
                    settings_opt.clone(),
                    internal_bitcoind.clone(),
                );
                if chain.is_blake2b() {
                    Message::ForkInstallCompleted(generation, msg)
                } else {
                    Message::Install(msg)
                }
            },
        );
        if chain.is_blake2b() {
            let (task, handle) = task.abortable();
            self.fork_save_task = Some(handle.abort_on_drop());
            task
        } else {
            task
        }
    }

    fn open_installer_restore_session(
        chain: crate::chain::ChainId,
        cube: &app::settings::CubeSettings,
        restore_seed: Option<&RestoreCubeSeed>,
    ) {
        // Hand the freshly minted Cube's PIN to the session.
        //
        // `session::open` is otherwise called from exactly
        // one place — the PIN-entry unlock screen — and a
        // restore never passes through it: it goes installer
        // → app directly. So the session held no PIN for the
        // Cube that had just been created, `pin_for` answered
        // `None`, and `Wallet::load_hotsigners` fell to its
        // no-credential branch. The Vault then could not open
        // the hot signer whose seed the installer had written
        // moments earlier, under this very PIN, and the
        // signing picker reported the key as unreachable
        // until the app was restarted and unlocked normally.
        //
        // Only the restore flows reach here with a PIN of
        // their own; a Vault installed inside an already-open
        // Cube inherits that Cube's live session.
        // Fork installs always return to the PIN screen.
        // An async metadata save must never reopen their
        // session after logout or account replacement.
        if !chain.is_blake2b() {
            if let Some(seed) = restore_seed {
                app::session::open(cube.id.clone(), seed.pin.clone());
            }
        }
    }

    async fn record_restored_password_kit(
        network_dir: &NetworkDirectory,
        cube: &app::settings::CubeSettings,
        from_password_kit: bool,
    ) {
        // Getting here through a kit *is* proof the Cube has
        // one: we just fetched and decrypted it. But
        // `has_recovery_kit()` reads three local flags, all
        // written only when a backup is made *from this
        // device* — so a Cube restored from a kit made
        // elsewhere had none of them set and the Home card
        // announced "Registered to Connect — no recovery
        // kit" about the very kit it had just been built
        // from. Recording it here is what makes the card
        // agree with what the user just did; Settings would
        // otherwise only correct it once its status loaded.
        if from_password_kit {
            if let Err(e) = app::settings::update_settings_file(network_dir, |settings| {
                Some(marked_kit_backed_up(settings, &cube.id))
            })
            .await
            {
                tracing::warn!(
                    "Could not record that this Cube was restored from a \
                     Recovery Kit: {}. The Home card may show it as having \
                     no kit until Settings reconciles with the server.",
                    e
                );
            }
        }
    }

    fn resolve_installer_restore_signer(
        datadir: &CoincubeDirectory,
        network: bitcoin::Network,
        cube: &app::settings::CubeSettings,
        restore_seed: Option<&RestoreCubeSeed>,
    ) -> Result<Option<app::cube_signer::CubeSigner>, String> {
        let cube_signer = if let Some(seed) = restore_seed {
            match app::cube_signer::CubeSigner::resolve(
                datadir.path(),
                network,
                &app::seed_source::SeedSource::encrypted_file(
                    seed.master_signer_fingerprint,
                    seed.pin.as_str(),
                ),
                &cube.id,
            ) {
                Ok(Some(signer)) => Some(signer),
                Ok(None) => {
                    // A restore just wrote this seed,
                    // so a missing signer means the
                    // file is absent or mislabelled
                    // (`CubeSigner::resolve` maps both
                    // to `None` for seed-less Cubes).
                    // Without the signer the Cube
                    // would open with no P2P identity
                    // or Connect key, so fail loudly
                    // instead.
                    return Err(format!(
                        "Failed to load the restored seed: no master \
                         signer found for {}",
                        seed.master_signer_fingerprint
                    ));
                }
                Err(e) => {
                    // The mnemonic is on disk but we
                    // can't decrypt it. Roll the whole
                    // post-install into an error so
                    // the user sees something
                    // actionable rather than silently
                    // landing on a broken Loader.
                    return Err(format!("Failed to load the restored Cube's signer: {}", e));
                }
            }
        } else {
            None
        };
        Ok(cube_signer)
    }

    async fn load_installer_restore_spark(
        datadir: &CoincubeDirectory,
        network: bitcoin::Network,
        cube: &app::settings::CubeSettings,
        restore_seed: Option<&RestoreCubeSeed>,
    ) -> app::breez_spark::SparkOutcome {
        let Some(seed) = restore_seed else {
            return Err(app::breez_spark::SparkUnavailable::NoSigner);
        };
        spark_outcome(
            app::breez_spark::load_spark_client(
                datadir.path(),
                network,
                app::seed_source::SeedSource::encrypted_file(
                    seed.master_signer_fingerprint,
                    seed.pin.as_str(),
                ),
                &cube.id,
            )
            .await,
        )
    }

    fn admit_saved_installer_cube(&mut self, msg: installer::Message) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let State::Installer(i) = &mut self.state else {
            unreachable!();
        };
        let installer::Message::CubeSaved(result, settings_opt, internal_bitcoind) = msg else {
            unreachable!();
        };
        // Handle cube save failure
        let (cube, restored_cube_signer, restored_spark) = match result {
            Ok(saved) => saved,
            Err(err) => {
                error!("Aborting loader transition due to cube save failure");
                #[cfg(feature = "mcp-proposals")]
                i.finish_proposal_failure("The wallet/Cube setup could not be saved completely. Partial local data is retained. Return to the launcher and inspect the outcome before retrying.");
                return Break(
                    i.update(installer::Message::CubeSaveFailed(err))
                        .map(Message::Install),
                );
            }
        };

        // An imported Recovery Kit attaches its wallet inside the
        // durable import journal after the installer handed us a
        // seed-only `settings_opt`. Resolve the newly persisted
        // wallet row now so this first open takes the same Loader
        // route as every later open.
        let settings_opt = if cube
            .bitcoin_import
            .as_deref()
            .and_then(app::settings::BitcoinImport::active_attachment)
            .is_some()
        {
            match bitcoin_wallet_settings_for_cube(&i.datadir, cube.network, &cube) {
                Some(wallet) => Some(Box::new(wallet)),
                None => {
                    return Break(i
                        .update(installer::Message::CubeSaveFailed(
                            "Imported wallet registration is missing or inconsistent after recovery. Retry this Recovery Kit before opening the Cube.".into(),
                        ))
                        .map(Message::Install));
                }
            }
        } else {
            settings_opt
        };

        #[cfg(feature = "mcp-proposals")]
        if i.context.mcp_proposal.is_some() {
            // Complete association, then drop all installer/client
            // handles. Even a still-open original session must unlock
            // afresh; old tokens/proposal IDs never become read grants.
            let root = i.datadir.clone();
            i.stop();
            let (mut home, task) = Home::new_for_chain(root, Some(cube.network));
            home.set_error("Vault created. Reopen this Cube to verify keys/backups and approve fresh read access.");
            self.state = State::Home(home);
            return Break(task.map(Message::Launch));
        }

        if cube.network.is_blake2b() {
            return Break(self.open_saved_fork_cube(cube, settings_opt));
        }

        if let Some(settings) = settings_opt {
            return Continue(self.load_saved_wallet_cube(
                cube,
                *settings,
                internal_bitcoind,
                restored_cube_signer,
                restored_spark,
            ));
        }
        self.open_saved_seed_only_cube(
            cube,
            internal_bitcoind,
            restored_cube_signer,
            restored_spark,
        )
    }

    fn open_saved_fork_cube(
        &mut self,
        cube: app::settings::CubeSettings,
        settings_opt: Option<Box<WalletSettings>>,
    ) -> Task<Message> {
        let State::Installer(i) = &mut self.state else {
            unreachable!();
        };
        // A copy (Tools › Split coins → Create copy) is
        // finished once saved. Its source App is still open in
        // the tab that launched it, so hand control back
        // there; the copy opens later from the Launcher like
        // any other Cube, which keeps one public Cube session.
        if i.source_cube.is_some() {
            i.claim_target_saved = true;
            if let Some(owner) = self.copy_owner.take() {
                return Task::done(Message::CopyInstallFinished {
                    owner,
                    created: true,
                });
            }
        }
        let config = match app::Config::from_file(
            &i.datadir
                .network_directory(cube.network)
                .path()
                .join(app::config::DEFAULT_FILE_NAME),
        ) {
            Ok(config) => config,
            Err(e) => {
                return i
                    .update(installer::Message::CubeSaveFailed(e.to_string()))
                    .map(Message::Install);
            }
        };
        // A Vault created inside an open Cube reopens it from
        // that Cube's session, as on Bitcoin.
        if i.launched_from_app && i.source_cube.is_none() {
            let datadir = i.datadir.clone();
            let client = i.context.coincube_client.clone();
            let wallet_settings = settings_opt.as_deref().cloned();
            if let Some(task) = self.open_fork_vault_in_session(
                datadir,
                config.clone(),
                cube.clone(),
                wallet_settings,
                client,
            ) {
                return task;
            }
            // The Cube's own unlock screen opens a fresh
            // session; the one this installer ran under ends.
            app::session::close_cube(&cube.id);
            let State::Installer(i) = &mut self.state else {
                return Task::none();
            };
            let on_success = crate::pin_entry::PinEntrySuccess::LoadApp {
                datadir: i.datadir.clone(),
                config,
                network: cube.network.bitcoin_network(),
                internal_bitcoind: None,
                backup: None,
                wallet_settings: settings_opt.map(|s| *s),
                connect_client: i.context.coincube_client.clone(),
            };
            self.state = unlock_state(cube, i.datadir.path().to_path_buf(), on_success, None);
            return Task::none();
        }
        let on_success = crate::pin_entry::PinEntrySuccess::LoadApp {
            datadir: i.datadir.clone(),
            config,
            network: cube.network.bitcoin_network(),
            internal_bitcoind: None,
            backup: None,
            wallet_settings: settings_opt.map(|s| *s),
            connect_client: i.context.coincube_client.clone(),
        };
        // A Cube this installer minted (a claim target or a
        // restore) opens its own PIN screen.
        self.state = unlock_state(cube, i.datadir.path().to_path_buf(), on_success, None);
        Task::none()
    }

    fn load_saved_wallet_cube(
        &mut self,
        cube: app::settings::CubeSettings,
        settings: WalletSettings,
        internal_bitcoind: Option<crate::node::bitcoind::Bitcoind>,
        restored_cube_signer: Option<app::cube_signer::CubeSigner>,
        restored_spark: app::breez_spark::SparkOutcome,
    ) -> Task<Message> {
        let State::Installer(i) = &mut self.state else {
            unreachable!();
        };
        let cfg = app::Config::from_file(
            &i.datadir
                .network_directory(i.network)
                .path()
                .join(app::config::DEFAULT_FILE_NAME),
        )
        .expect("A gui configuration file must be present");

        let imported = cube
            .bitcoin_import
            .as_ref()
            .is_some_and(|i| i.active_attachment().is_some());
        let (mut loader, command) = if imported {
            Loader::new_imported(
                i.datadir.clone(),
                cfg,
                i.network,
                internal_bitcoind,
                i.context.backup.clone(),
                settings,
                cube.clone(),
                restored_cube_signer.or_else(|| i.cube_signer.clone()),
                restored_or_installer_spark(restored_spark, i.spark()),
                i.context.coincube_client.clone(),
            )
        } else {
            Loader::new(
                i.datadir.clone(),
                cfg,
                i.network,
                internal_bitcoind,
                i.context.backup.clone(),
                Some(settings),
                cube.clone(),
                // The restored Cube signer (resolved against
                // the user's new PIN) wins over the
                // installer-launched one.
                restored_cube_signer.or_else(|| i.cube_signer.clone()),
                // Spark backend built against the user's
                // new PIN during the restore async block.
                // Falling back to the installer's existing
                // handle covers the non-restore flows that
                // already had Spark wired in before this
                // Message arm widened.
                restored_or_installer_spark(restored_spark, i.spark()),
            )
        };
        // A Vault Create Vault has just made opens with "Update your
        // Recovery Kit" over it. Restores, claims and imports don't.
        loader.offer_vault_kit_update = !imported && i.creates_vault();
        self.state = State::Loader(loader);
        command.map(Message::Load)
    }

    fn open_saved_seed_only_cube(
        &mut self,
        cube: app::settings::CubeSettings,
        internal_bitcoind: Option<crate::node::bitcoind::Bitcoind>,
        restored_cube_signer: Option<app::cube_signer::CubeSigner>,
        restored_spark: app::breez_spark::SparkOutcome,
    ) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let State::Installer(i) = &mut self.state else {
            unreachable!();
        };
        if let Some(bitcoind) = internal_bitcoind {
            tracing::info!("Stopping internal bitcoind as it is not needed for Seed-Only cubes");
            bitcoind.stop();
        }

        // Seed-only restore: the installer now writes
        // `gui.toml` (see `ensure_gui_config`), but this is the
        // one load site that historically ran with no config on
        // disk and panicked. A missing-or-corrupt config here
        // must degrade to defaults, not abort a restore that
        // already persisted the seed. The wallet-path load sites
        // keep `.expect(...)` — their installers guarantee the
        // file.
        let cfg = app::Config::from_file(
            &i.datadir
                .network_directory(i.network)
                .path()
                .join(app::config::DEFAULT_FILE_NAME),
        )
        .unwrap_or_else(|_| app::Config::new(false));

        let cube_signer = restored_cube_signer.or_else(|| i.cube_signer.clone());
        let spark = restored_or_installer_spark(restored_spark, i.spark());

        // The same fail-closed gate as the Loader's admission:
        // an installer that saved into a locked seed-backed
        // Cube it holds no signer for opens that Cube's unlock
        // screen rather than the App.
        if loader_admission_needs_unlock(&cube, cube_signer.as_ref(), i.datadir.path()) {
            tracing::warn!(
                "Installer saved into a Cube this session has not unlocked; \
                 routing to its unlock screen"
            );
            let datadir = i.datadir.clone();
            let on_success = crate::pin_entry::PinEntrySuccess::LoadApp {
                datadir: datadir.clone(),
                config: cfg,
                network: i.network,
                internal_bitcoind: None,
                backup: None,
                wallet_settings: None,
                connect_client: i.context.coincube_client.clone(),
            };
            let duress_account_id = crate::services::duress::DuressLocalState::load(datadir.path())
                .map(|st| st.account_id)
                .unwrap_or(None);
            i.stop();
            self.state = unlock_state(
                cube,
                datadir.path().to_path_buf(),
                on_success,
                duress_account_id,
            );
            return Break(match &self.state {
                State::PinEntry(_) => {
                    iced::widget::operation::focus(crate::pin_input::first_digit_id())
                }
                _ => Task::none(),
            });
        }

        let (app, command) = match app::App::new_without_wallet(
            cube_signer,
            spark,
            cfg,
            i.datadir.clone(),
            i.network,
            cube.clone(),
        ) {
            Ok(app) => app,
            Err(error) => {
                let error = match error {
                    app::error::Error::Daemon(error) => loader::Error::Daemon(error),
                    error => loader::Error::Unexpected(crate::user_error::report(&error)),
                };
                return Break(Task::done(Message::Load(loader::Message::App(Err(error)))));
            }
        };
        self.state = State::App(app);
        Continue(command.map(Message::Run))
    }

    fn route_installer_message(&mut self, msg: installer::Message) -> TabDispatchResult {
        use std::ops::ControlFlow::Continue;

        let State::Installer(i) = &mut self.state else {
            unreachable!();
        };
        #[cfg(feature = "mcp-proposals")]
        if i.proposal_failure.is_some() && !matches!(msg, installer::Message::BackToApp(..)) {
            // No automatic retry or late callback may reopen setup
            // after a classified partial failure.
            return std::ops::ControlFlow::Break(Task::none());
        }
        #[cfg(feature = "mcp-proposals")]
        if i.context
            .mcp_proposal
            .as_ref()
            .is_some_and(|p| !p.unlocked())
        {
            i.expire_mcp_proposal();
        }
        #[cfg(feature = "mcp-proposals")]
        if i.context.mcp_proposal.is_some() && matches!(msg, installer::Message::BackToApp(..)) {
            // This message is intercepted here, not by Installer.update.
            // Never reconstruct an unlocked App from retained clients.
            if i.proposal_install_dispatched && !i.proposal_finished {
                return std::ops::ControlFlow::Break(Task::none());
            }
            let root = i.datadir.clone();
            let chain = i.context.bitcoin_config.chain;
            let failure = i.proposal_failure.clone();
            i.stop();
            let (mut home, task) = Home::new_for_chain(root, Some(chain));
            if let Some(failure) = failure {
                home.set_error(failure);
            }
            self.state = State::Home(home);
            return std::ops::ControlFlow::Break(task.map(Message::Launch));
        }
        match msg {
            installer::Message::Exit(settings_opt, internal_bitcoind) => {
                Continue(self.persist_installer_exit(settings_opt, internal_bitcoind))
            }
            msg @ installer::Message::CubeSaved(..) => self.admit_saved_installer_cube(msg),
            installer::Message::BackToApp(network) => self.back_from_installer(network),
            msg => Continue(i.update(msg).map(Message::Install)),
        }
    }

    fn back_from_installer(&mut self, network: bitcoin::Network) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let State::Installer(i) = &mut self.state else {
            unreachable!();
        };
        if let Some(owner) = self.copy_owner.take() {
            return Break(Task::done(Message::CopyInstallFinished {
                owner,
                created: false,
            }));
        }
        // A claim was launched from a *different* Cube than the one
        // being built, so there is no `cube_settings` to go back to
        // — without this the user who backs out of a claim lands on
        // Home instead of the Cube they started in. Routed through
        // the Loader rather than `new_without_wallet` because the
        // source Cube has a Vault (that is what a claim reuses) and
        // rebuilding it Vault-less would hide it until relaunch.
        if let Some(source) = i.source_cube.take() {
            match reopen_claim_source(&i.datadir, &source) {
                Ok((state, task)) => {
                    self.state = state;
                    return Break(task);
                }
                Err(error) => {
                    i.source_cube = Some(source);
                    i.navigation_error = Some(error);
                    return Break(Task::none());
                }
            }
        }
        // A Bitcoin Blake2b Cube is given no Cube signer: go back to
        // it from its session, which still holds its master signer.
        if let Some(cube) = i
            .cube_settings
            .clone()
            .filter(|cube| cube.network.is_blake2b())
        {
            return Break(self.reopen_fork_after_installer(cube));
        }
        // Go back to the app without a Vault, using the stored
        // Cube settings and the Cube signer and Spark backend the
        // installer was launched with (no PIN re-entry needed).
        Continue(if let Some(cube) = &i.cube_settings {
            let cfg = app::Config::from_file(
                &i.datadir
                    .network_directory(network)
                    .path()
                    .join(app::config::DEFAULT_FILE_NAME),
            )
            .expect("A gui configuration file must be present");

            // The same fail-closed gate as the Loader's admission:
            // an installer holding no signer for a locked Cube
            // (one the Loader launched) goes back through that
            // Cube's unlock screen rather than into the App.
            if loader_admission_needs_unlock(cube, i.cube_signer.as_ref(), i.datadir.path()) {
                tracing::warn!(
                    "Installer backed out to a Cube this session has not \
                     unlocked; routing to its unlock screen"
                );
                let cube = cube.clone();
                let datadir = i.datadir.clone();
                let on_success = crate::pin_entry::PinEntrySuccess::LoadApp {
                    datadir: datadir.clone(),
                    config: cfg,
                    network,
                    internal_bitcoind: None,
                    backup: None,
                    wallet_settings: None,
                    connect_client: i.context.coincube_client.clone(),
                };
                let duress_account_id =
                    crate::services::duress::DuressLocalState::load(datadir.path())
                        .map(|st| st.account_id)
                        .unwrap_or(None);
                i.stop();
                self.state = unlock_state(
                    cube,
                    datadir.path().to_path_buf(),
                    on_success,
                    duress_account_id,
                );
                return Break(Task::none());
            }

            let (app, command) = match app::App::new_without_wallet(
                i.cube_signer.clone(),
                i.spark(),
                cfg,
                i.datadir.clone(),
                network,
                cube.clone(),
            ) {
                Ok(app) => app,
                Err(error) => {
                    let error = match error {
                        app::error::Error::Daemon(error) => loader::Error::Daemon(error),
                        error => loader::Error::Unexpected(crate::user_error::report(&error)),
                    };
                    return Break(Task::done(Message::Load(loader::Message::App(Err(error)))));
                }
            };
            self.state = State::App(app);
            command.map(Message::Run)
        } else {
            self.back_from_installer_to_launcher(network)
        })
    }

    fn reopen_fork_after_installer(&mut self, cube: app::settings::CubeSettings) -> Task<Message> {
        let State::Installer(i) = &mut self.state else {
            unreachable!();
        };
        let datadir = i.datadir.clone();
        let client = i.context.coincube_client.clone();
        let destination = i.destination_path();
        let reopened = cube
            .master_signer_fingerprint
            .and_then(|fp| app::session::unlocked_signer(&cube.id, fp))
            .zip(
                app::Config::from_file(
                    &datadir
                        .network_directory(cube.network)
                        .path()
                        .join(app::config::DEFAULT_FILE_NAME),
                )
                .ok(),
            );
        if let Some((signer, cfg)) = reopened {
            let cek = Arc::new(crate::services::connect::crypto::CubeEncryptionKey::derive(
                &signer,
                cube.network.bitcoin_network(),
            ));
            let chain = cube.network;
            match self.open_fork_without_vault(cek, client, cfg, datadir, cube) {
                Ok(task) => return task,
                Err(reason) => {
                    let (mut home, command) = Home::new_for_chain(destination, Some(chain));
                    home.set_error(reason);
                    self.state = State::Home(home);
                    return command.map(Message::Launch);
                }
            }
        }
        app::session::close_cube(&cube.id);
        let (home, command) = Home::new_for_chain(destination, Some(cube.network));
        self.state = State::Home(home);
        command.map(Message::Launch)
    }

    fn back_from_installer_to_launcher(&mut self, network: bitcoin::Network) -> Task<Message> {
        let State::Installer(i) = &mut self.state else {
            unreachable!();
        };
        // A kit whose Cube is already here opens that Cube, which is listed
        // on the installer's own chain. `network` cannot name it: a Bitcoin
        // Blake2b chain shares Bitcoin's `Network`.
        let open_cube = i.take_restore_open_cube();
        let chain = match open_cube {
            Some(_) => i.context.bitcoin_config.chain,
            None => network.into(),
        };
        // No cube settings stored, go to home, on the Import
        // or restore path a restore's path list left for.
        let (mut home, command) = Home::new_for_chain(i.destination_path(), Some(chain));
        if let Some(destination) = i.take_restore_exit() {
            home.open_restore_destination(destination);
        }
        // The restore offered that Cube to the account it signed in with, and
        // the Launcher lists Cubes for its own account. Admit the restore's
        // session, as a sibling tab's sign-in is admitted, rather than let
        // the Launcher restore another saved account that hides the Cube.
        let session = i.take_restore_open_session();
        let mut admitted = Task::none();
        if let Some(cube_id) = open_cube {
            if let Some(client) =
                session.filter(|_| home.connect_account.can_adopt_shared_session())
            {
                admitted = home.adopt_connect_client(client);
            }
            home.open_cube_when_listed(cube_id);
        }
        self.state = State::Home(home);
        Task::batch([command, admitted]).map(Message::Launch)
    }

    async fn migrate_pin_unlocked_cube(
        cube: &mut app::settings::CubeSettings,
        datadir_clone: &CoincubeDirectory,
        pin: &zeroize::Zeroizing<String>,
        network_val: bitcoin::Network,
    ) -> Option<String> {
        let mut migration_error: Option<String> = None;
        // Bring any legacy seed files up to the
        // current wire version now that the PIN is
        // in hand: plaintext files written by the
        // pre-hardening installer, `ENCRYPTED_V1`
        // files with unauthenticated headers, and
        // `ENCRYPTED_V2` files on a machine that now
        // has a device secret. Never eager — this
        // only runs after an unlock has already
        // succeeded. Logs a count, never content.
        {
            // Its own task: a Cancel that drops
            // this future cannot separate a file
            // write from the record that makes
            // the device agree with it.
            let joined = migrate_seed_files_on_unlock(
                datadir_clone.path().to_path_buf(),
                datadir_clone.network_directory(network_val),
                cube.clone(),
                pin.clone(),
            )
            .await;

            // Do not discard this. `let _ = …` threw
            // away the count *and* the `JoinError`,
            // so a panic inside migration — in code
            // that rewrites seed files — left no
            // trace at all.
            match joined {
                Ok(Ok(UnlockMigration { outcome, slot_file })) => {
                    if let Some(name) = slot_file {
                        cube.duress_slot_file = Some(name);
                    }
                    if outcome.did_work() {
                        info!(
                            "migration: {} seed file(s) upgraded for cube {}",
                            outcome.migrated, cube.id
                        );
                    }
                    if outcome.skipped_no_backup {
                        info!(
                            "migration: cube {} stays at v2 until it \
                             has a backup",
                            cube.id
                        );
                    }
                }
                // The keystore was reachable-but-broken.
                // The Cube still opens — the seed files
                // were left exactly as they were — but
                // the user has to know the upgrade did
                // not happen.
                Ok(Err(e)) => {
                    error!("migration aborted for cube {}: {e}", cube.id);
                    migration_error = Some(e.to_string());
                }
                Err(e) => {
                    error!("migration task failed for cube {}: {e}", cube.id);
                    migration_error = Some(
                        "Coincube couldn't finish upgrading this \
                         Cube's files. Your Cube is unchanged and \
                         still opens."
                            .to_string(),
                    );
                }
            }
            // Read from disk rather than from this
            // unlock's migration: a Cancel may have
            // dropped the unlock that disarmed. A
            // failure above takes the one slot; the
            // notice waits for the next unlock.
            if migration_error.is_none() {
                migration_error = duress_disarm_notice(datadir_clone.path());
            }
        }

        migration_error
    }

    async fn backfill_pin_unlock_fingerprint(
        cube: &mut app::settings::CubeSettings,
        datadir_clone: &CoincubeDirectory,
        pin: &zeroize::Zeroizing<String>,
    ) {
        // Backfill `master_signer_fingerprint` for
        // Cubes minted before the field existed —
        // without it, the Cube signer + Spark loaders
        // below silently skip and the Connect
        // Lightning Address claim flow / Spark
        // panels stay disabled. Only the cube's
        // own master seed will decrypt with this
        // PIN, so a successful match is sound.
        if cube.master_signer_fingerprint.is_none() {
            if let Some(fp) = app::settings::derive_master_signer_fingerprint(
                datadir_clone.path(),
                cube.network,
                pin,
                &cube.id,
                cube.created_at,
            ) {
                cube.master_signer_fingerprint = Some(fp);
                let cube_id = cube.id.clone();
                let network_dir = datadir_clone.network_directory(cube.network);
                if let Err(e) = app::settings::update_settings_file(&network_dir, |mut s| {
                    if let Some(c) = s.cubes.iter_mut().find(|c| c.id == cube_id) {
                        c.master_signer_fingerprint = Some(fp);
                    }
                    Some(s)
                })
                .await
                {
                    tracing::warn!(
                        "Failed to persist backfilled \
                         master_signer_fingerprint for cube {}: {}",
                        cube.id,
                        e
                    );
                } else {
                    tracing::info!(
                        "Backfilled master_signer_fingerprint {} \
                         for legacy cube {}",
                        fp,
                        cube.id
                    );
                }
            }
        }
    }

    async fn derive_pin_unlock_connect_key(
        cube: &mut app::settings::CubeSettings,
        datadir_clone: &CoincubeDirectory,
        pin: &zeroize::Zeroizing<String>,
        master_signer_fingerprint: Option<bitcoin::bip32::Fingerprint>,
    ) -> Option<String> {
        let mut enc_key_error: Option<String> = None;
        // Connect blinding (PLAN-connect-blinding
        // PR D2): the Cube's encryption *public*
        // key is seed-derived, so unlock is the
        // only moment it can be computed — the
        // registration wave that publishes it runs
        // later, after Connect sign-in, with no PIN
        // in hand. Derive once and persist; the
        // private half is never stored and is
        // re-derived on demand at decrypt time.
        if cube.connect_encryption_pubkey.is_some() {
            return None;
        }
        let fp = master_signer_fingerprint?;
        use app::settings::ConnectEncryptionKey as CEK;
        match app::settings::derive_connect_encryption_pubkey(
            datadir_clone.path(),
            cube.network,
            fp,
            pin,
            &cube.id,
        ) {
            CEK::Derived(pubkey) => {
                cube.connect_encryption_pubkey = Some(pubkey.clone());
                let cube_id = cube.id.clone();
                let network_dir = datadir_clone.network_directory(cube.network);
                if let Err(e) = app::settings::update_settings_file(&network_dir, |mut s| {
                    if let Some(c) = s.cubes.iter_mut().find(|c| c.id == cube_id) {
                        c.connect_encryption_pubkey = Some(pubkey.clone());
                    }
                    Some(s)
                })
                .await
                {
                    tracing::warn!(
                        "Failed to persist Connect encryption \
                         pubkey for cube {}: {}",
                        cube.id,
                        e
                    );
                }
            }
            // No seed on this device — expected for a
            // watch-only restore or a passkey Cube. Nothing
            // to derive and nothing wrong.
            CEK::NoSeed => {
                tracing::debug!(
                    "Cube {} has no master seed on this \
                     device; skipping Connect encryption-key \
                     derivation",
                    cube.id
                );
            }
            // The Cube just unlocked and a seed file IS
            // there, but it would not open for us — the
            // credentials disagree with the unlock path
            // (seed_crypt cube_id binding, or a v3 file
            // reached without the device secret). Never
            // skip this quietly: the Cube would silently
            // never register an encryption pubkey, its
            // Contacts could not enrol enveloped keys, and
            // it would sit in the A5 coverage report as a
            // straggler with no visible cause.
            CEK::Unreadable(why) => {
                tracing::error!(
                    cube_id = %cube.id,
                    fingerprint = %fp,
                    error = %why,
                    "Connect blinding: the master seed for \
                     this Cube exists but could not be \
                     opened to derive its encryption key. \
                     This Cube will not register with \
                     Connect and its Contacts cannot share \
                     keys with it until this is fixed."
                );
                enc_key_error = Some(format!(
                    "This Cube couldn't prepare its Connect \
                     encryption key, so contacts can't share \
                     keys with it yet. Details in the logs \
                     ({why})."
                ));
            }
        }

        enc_key_error
    }

    fn route_pin_entry_message(&mut self, message: crate::pin_entry::Message) -> TabDispatchResult {
        use crate::pin_entry::Message;
        use std::ops::ControlFlow::Continue;
        match message {
            Message::PinVerified => self.on_pin_verified(),
            Message::Back => Continue(self.back_from_pin_entry()),
            Message::DuressDetected { account_id } => {
                Continue(self.on_pin_duress_detected(account_id))
            }
            Message::DecoyUnlockDetected(proof) => {
                Continue(self.activate_verified_decoy_unlock(proof).1)
            }
            message => {
                let State::PinEntry(pin_entry) = &mut self.state else {
                    unreachable!();
                };
                Continue(pin_entry.update(message).map(self::Message::PinEntry))
            }
        }
    }

    fn on_pin_verified(&mut self) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let State::PinEntry(pin_entry) = &mut self.state else {
            unreachable!();
        };
        // After PIN verification, resolve the Cube signer and load
        // Spark before routing to App/Loader/Login
        match &pin_entry.on_success {
            crate::pin_entry::PinEntrySuccess::LoadApp {
                datadir,
                config,
                network,
                wallet_settings,
                internal_bitcoind,
                backup,
                connect_client,
            } => {
                let cube = pin_entry.cube().clone();
                let pin = pin_entry.pin();

                if cube.network.is_blake2b() && wallet_settings.is_none() {
                    return Break(self.open_pin_fork_without_vault(cube, pin));
                }
                if cube.network.is_blake2b() {
                    return Break(self.open_pin_fork_vault(cube, pin));
                }

                let Some(signer) = pin_entry.take_bitcoin_signer() else {
                    pin_entry
                        .fail_open("Unlock this Cube again to recover its verified signer".into());
                    return Break(Task::none());
                };
                let secp = coincube_core::miniscript::bitcoin::secp256k1::Secp256k1::signing_only();
                let fingerprint = signer.fingerprint(&secp);
                app::session::store_unlocked_signer(&cube.id, fingerprint, signer);

                // Resolve the Cube's wallets with the PIN first
                let config_clone = config.clone();
                let datadir_clone = datadir.clone();
                let network_val = *network;
                let wallet_settings_clone = wallet_settings.clone();
                let internal_bitcoind_clone = internal_bitcoind.clone();
                let backup_clone = backup.clone();
                let connect_client_clone = connect_client.clone();
                let app_session = connect_client
                    .clone()
                    .filter(|_| pin_entry.carries_connect_session());
                self.opening_generation = self.opening_generation.wrapping_add(1);
                let generation = self.opening_generation;
                // Admission and session installation are synchronous. A queued
                // worker cannot reopen this Real Cube after a decoy takes over.
                app::session::open(cube.id.clone(), pin.clone());

                Continue(Task::perform(
                    async move {
                        let mut cube = cube;
                        let migration_error = Self::migrate_pin_unlocked_cube(
                            &mut cube,
                            &datadir_clone,
                            &pin,
                            network_val,
                        )
                        .await;

                        Self::backfill_pin_unlock_fingerprint(&mut cube, &datadir_clone, &pin)
                            .await;

                        // The Cube signer and Spark load from the
                        // same master seed fingerprint.
                        let master_signer_fingerprint = cube.master_signer_fingerprint;

                        let enc_key_error = Self::derive_pin_unlock_connect_key(
                            &mut cube,
                            &datadir_clone,
                            &pin,
                            master_signer_fingerprint,
                        )
                        .await;

                        let signer_result = Self::resolve_pin_unlock_signer(
                            &datadir_clone,
                            network_val,
                            &cube,
                            &pin,
                            master_signer_fingerprint,
                        );

                        let spark = Self::start_pin_unlock_spark(
                            &datadir_clone,
                            network_val,
                            &cube,
                            &pin,
                            master_signer_fingerprint,
                        );
                        let spark = spark_for_unlock(spark, wallet_settings_clone.as_ref()).await;

                        (
                            config_clone,
                            datadir_clone,
                            network_val,
                            cube,
                            signer_result,
                            spark,
                            wallet_settings_clone,
                            internal_bitcoind_clone,
                            backup_clone,
                            connect_client_clone,
                            migration_error,
                            enc_key_error,
                        )
                    },
                    move |(
                        config,
                        datadir,
                        network,
                        cube,
                        signer_result,
                        spark,
                        wallet_settings,
                        internal_bitcoind,
                        backup,
                        connect_client,
                        migration_error,
                        enc_key_error,
                    )| {
                        Message::WalletsLoadedAfterUnlock {
                            generation,
                            cube_signer: signer_result,
                            spark,
                            config,
                            datadir,
                            network,
                            cube,
                            wallet_settings,
                            internal_bitcoind,
                            backup,
                            connect_client,
                            app_session,
                            migration_error,
                            enc_key_error,
                        }
                    },
                ))
            }
        }
    }

    fn open_pin_fork_without_vault(
        &mut self,
        cube: app::settings::CubeSettings,
        pin: zeroize::Zeroizing<String>,
    ) -> Task<Message> {
        let State::PinEntry(pin_entry) = &mut self.state else {
            unreachable!();
        };
        let crate::pin_entry::PinEntrySuccess::LoadApp {
            datadir,
            config,
            connect_client,
            ..
        } = &pin_entry.on_success;
        let Some(signer) = pin_entry.take_bitcoin_signer() else {
            pin_entry.fail_open("Unlock this Cube again to recover its chain-bound signer".into());
            return Task::none();
        };
        app::session::open(cube.id.clone(), pin.clone());
        // Kept for the Vault this Cube creates next:
        // its installer exit reopens the Cube from the
        // session instead of asking for the PIN again.
        let secp = coincube_core::miniscript::bitcoin::secp256k1::Secp256k1::signing_only();
        let fingerprint = signer.fingerprint(&secp);
        let key = crate::services::connect::crypto::CubeEncryptionKey::derive(
            &signer,
            cube.network.bitcoin_network(),
        );
        app::session::store_unlocked_signer(&cube.id, fingerprint, signer);
        let client = connect_client.clone();
        let (datadir, config) = (datadir.clone(), config.clone());
        match self.open_fork_without_vault(Arc::new(key), client, config, datadir, cube) {
            Ok(task) => task,
            Err(reason) => {
                if let State::PinEntry(pin_entry) = &mut self.state {
                    pin_entry.fail_open(reason);
                }
                Task::none()
            }
        }
    }

    fn open_pin_fork_vault(
        &mut self,
        cube: app::settings::CubeSettings,
        pin: zeroize::Zeroizing<String>,
    ) -> Task<Message> {
        let State::PinEntry(pin_entry) = &mut self.state else {
            unreachable!();
        };
        let crate::pin_entry::PinEntrySuccess::LoadApp {
            datadir,
            config,
            connect_client,
            wallet_settings,
            ..
        } = &pin_entry.on_success;
        let requires_connect = pin_entry.requires_connect();
        let client = connect_client.clone().filter(|c| c.token().is_some());
        if requires_connect && client.is_none() {
            pin_entry.fail_open(
                "Sign in to Connect from Home before opening this Bitcoin Blake2b Cube".into(),
            );
            return Task::none();
        }
        let Some(wallet_settings) = wallet_settings.clone() else {
            pin_entry.fail_open("Bitcoin Blake2b requires a local Connect-backed Vault".into());
            return Task::none();
        };
        let Some(signer) = pin_entry.take_fork_signer() else {
            pin_entry.fail_open("Unlock this Cube again to recover its chain-bound signer".into());
            return Task::none();
        };
        let cek = Arc::new(crate::services::connect::crypto::CubeEncryptionKey::derive(
            &signer,
            cube.network.bitcoin_network(),
        ));
        app::session::open(cube.id.clone(), pin.clone());
        let (loader, command) = if requires_connect {
            Loader::new_for_chain(
                datadir.clone(),
                config.clone(),
                wallet_settings,
                cube,
                client.expect("authenticated backend checked"),
                cek,
            )
        } else {
            // The session rides along only for a resync, which moves the Cube
            // back to Connect and reopens it there.
            Loader::new_local_fork(
                datadir.clone(),
                config.clone(),
                wallet_settings,
                cube,
                cek,
                client,
            )
        };
        self.state = State::Loader(loader);
        command.map(Message::Load)
    }

    fn resolve_pin_unlock_signer(
        datadir_clone: &CoincubeDirectory,
        network_val: bitcoin::Network,
        cube: &app::settings::CubeSettings,
        pin: &zeroize::Zeroizing<String>,
        master_signer_fingerprint: Option<bitcoin::bip32::Fingerprint>,
    ) -> Result<Option<app::cube_signer::CubeSigner>, app::cube_signer::CubeSignerError> {
        if let Some(fingerprint) = master_signer_fingerprint {
            app::cube_signer::CubeSigner::resolve(
                datadir_clone.path(),
                network_val,
                &app::seed_source::SeedSource::encrypted_file(fingerprint, pin),
                &cube.id,
            )
        } else {
            Err(app::cube_signer::CubeSignerError::Signer(
                "No master signer configured".to_string(),
            ))
        }
    }

    /// Start the Spark load of a PIN unlock as its own task (see
    /// [`app::breez_spark::SparkStartup`]). The load spawns the bridge
    /// subprocess (coincube-spark-bridge) and performs the init handshake
    /// with the Cube's mnemonic. Failures are non-fatal: they are logged and
    /// settle to the reason, so the Cube opens without Spark and the Spark panels
    /// show a placeholder.
    ///
    /// The task owns its own `Zeroizing` copy of the PIN, for the seed
    /// source, and drops it as soon as `Init` has answered (or when the load
    /// is aborted). The unlock task used to hold the PIN across the same
    /// load; it now ends without waiting for it.
    fn start_pin_unlock_spark(
        datadir_clone: &CoincubeDirectory,
        network_val: bitcoin::Network,
        cube: &app::settings::CubeSettings,
        pin: &zeroize::Zeroizing<String>,
        master_signer_fingerprint: Option<bitcoin::bip32::Fingerprint>,
    ) -> app::breez_spark::SparkStartup {
        let Some(fingerprint) = master_signer_fingerprint else {
            return app::breez_spark::SparkStartup::none();
        };
        let datadir = datadir_clone.path().to_path_buf();
        let cube_id = cube.id.clone();
        let pin = pin.clone();
        app::breez_spark::SparkStartup::spawn(async move {
            let loaded = app::breez_spark::load_spark_client(
                &datadir,
                network_val,
                app::seed_source::SeedSource::encrypted_file(fingerprint, &pin),
                &cube_id,
            )
            .await;
            drop(pin);
            spark_outcome(loaded)
        })
    }

    fn back_from_pin_entry(&mut self) -> Task<Message> {
        let State::PinEntry(pin_entry) = &mut self.state else {
            unreachable!();
        };
        // Go back to home. `Home` speaks `bitcoin::Network` (it
        // only ever lists the Bitcoin family), and a Cube on the
        // PIN screen is one that passed the open gate, so the
        // projection is lossless here.
        let network = pin_entry.cube().network.bitcoin_network();
        let (home, command) = Home::new(
            match &pin_entry.on_success {
                crate::pin_entry::PinEntrySuccess::LoadApp { datadir, .. } => datadir.clone(),
            },
            Some(network),
        );
        self.state = State::Home(home);
        command.map(Message::Launch)
    }

    fn on_pin_duress_detected(&mut self, account_id: Option<String>) -> Task<Message> {
        let State::PinEntry(pin_entry) = &mut self.state else {
            unreachable!();
        };
        // Duress PIN entered at Cube unlock. Delegate to the single
        // trust anchor — `DuressOrchestrator::activate`
        // (services/duress/orchestrator.rs) — which journals,
        // enqueues the server POST, drives it in the background, and
        // runs the atomic wipe in parallel (never gated on the
        // network). It is async (spawns the POST), so drive it from a
        // Task rather than re-inlining the sequence here. `account_id`
        // is the explicitly-threaded enrolled Connect account, `None`
        // for sovereign (Task A.1). Enter the cryptic screen now;
        // GUI seals sibling surfaces before this returned Task can
        // be polled, even if activation later stalls.
        let chain = pin_entry.cube().network;
        let datadir = match &pin_entry.on_success {
            crate::pin_entry::PinEntrySuccess::LoadApp { datadir, .. } => datadir.clone(),
        };
        // Delegate to `activate_local_duress` so unlock-screen duress shares
        // the same immediate intent persistence (`WIPE_JOURNAL_FILE` +
        // best-effort `active = true`), bounded Tor / sibling-daemon shutdown
        // wait, and `keep_journal` retention if any sibling daemon is still
        // stopping.
        self.activate_local_duress(datadir.path().to_path_buf(), chain, account_id)
    }

    fn route_passkey_message(
        &mut self,
        message: crate::passkey_unlock::Message,
    ) -> TabDispatchResult {
        use crate::passkey_unlock::Message;
        use std::ops::ControlFlow::Continue;
        match message {
            Message::Unlocked { fingerprint } => self.on_passkey_unlocked(fingerprint),
            Message::Back => Continue(self.back_from_passkey_unlock()),
            message => {
                let State::PasskeyUnlock(unlock) = &mut self.state else {
                    unreachable!();
                };
                Continue(unlock.update(message).map(self::Message::PasskeyUnlock))
            }
        }
    }

    fn on_passkey_unlocked(
        &mut self,
        fingerprint: bitcoin::bip32::Fingerprint,
    ) -> TabDispatchResult {
        use std::ops::ControlFlow::{Break, Continue};

        let State::PasskeyUnlock(unlock) = &mut self.state else {
            unreachable!();
        };
        if unlock.cube().network.is_blake2b() {
            return Break(self.open_verified_passkey_fork(fingerprint));
        }
        // The assertion succeeded and `passkey_unlock` has already
        // parked the derived signer in `app::session`. What follows
        // is the PIN path's post-unlock work minus everything that
        // needs a PIN, which for a passkey Cube is everything that
        // touches a seed file:
        //
        // * **No seed-file migration.** A passkey Cube has no seed
        //   file to bring up to `ENCRYPTED_V3`. `migrate_seed_files`
        //   would find nothing and needs a PIN it cannot be given.
        // * **No second (duress) slot.** Duress is triggered by
        //   entering a duress *PIN*; a Cube with no PIN has no
        //   trigger, so minting a decoy slot would be theatre.
        // * **No fingerprint backfill by trial decryption.** The
        //   fingerprint is not guessed from disk — the assertion
        //   just derived it. It is written through below for the
        //   Cubes minted before it was recorded.
        let crate::pin_entry::PinEntrySuccess::LoadApp {
            datadir,
            config,
            network,
            wallet_settings,
            internal_bitcoind,
            backup,
            connect_client,
        } = &unlock.on_success;

        let cube = unlock.cube().clone();
        let config_clone = config.clone();
        let datadir_clone = datadir.clone();
        let network_val = *network;
        let wallet_settings_clone = wallet_settings.clone();
        let internal_bitcoind_clone = internal_bitcoind.clone();
        let backup_clone = backup.clone();
        let connect_client_clone = connect_client.clone();
        let app_session = connect_client
            .clone()
            .filter(|_| unlock.carries_connect_session());
        self.opening_generation = self.opening_generation.wrapping_add(1);
        let generation = self.opening_generation;

        Continue(Task::perform(
            async move {
                let mut cube = cube;

                // The seed the assertion derived, from the session
                // it was parked in. It is not carried through the
                // message because iced clones messages freely and
                // every clone would be another master seed on the
                // heap.
                let signer = crate::app::session::unlocked_signer(&cube.id, fingerprint);
                let Some(signer) = signer else {
                    // The session was closed between the assertion
                    // and here. Send the user back to the unlock
                    // prompt rather than into a Cube that is
                    // supposed to be locked — see
                    // `Message::PasskeyRelocked`.
                    return Message::PasskeyRelocked;
                };
                let signer = std::sync::Arc::new(signer);

                Self::persist_verified_passkey_identity(
                    &mut cube,
                    &datadir_clone,
                    network_val,
                    fingerprint,
                    &signer,
                )
                .await;

                // The whole point of PR A: both loaders take the
                // signer the assertion produced, with no seed file
                // anywhere in the picture.
                let signer_result = app::cube_signer::CubeSigner::resolve(
                    datadir_clone.path(),
                    network_val,
                    &app::seed_source::SeedSource::in_memory(signer.clone()),
                    &cube.id,
                );

                // Its own task, so the Vault's daemon starts beside it. The
                // task owns this reference to the signer and drops it once
                // `Init` has answered, as the unlock task used to.
                let spark = {
                    let datadir = datadir_clone.path().to_path_buf();
                    let cube_id = cube.id.clone();
                    app::breez_spark::SparkStartup::spawn(async move {
                        spark_outcome(
                            app::breez_spark::load_spark_client(
                                &datadir,
                                network_val,
                                app::seed_source::SeedSource::in_memory(signer),
                                &cube_id,
                            )
                            .await,
                        )
                    })
                };
                let spark = spark_for_unlock(spark, wallet_settings_clone.as_ref()).await;

                Message::WalletsLoadedAfterUnlock {
                    generation,
                    cube_signer: signer_result,
                    spark,
                    config: config_clone,
                    datadir: datadir_clone,
                    network: network_val,
                    cube,
                    wallet_settings: wallet_settings_clone,
                    internal_bitcoind: internal_bitcoind_clone,
                    backup: backup_clone,
                    connect_client: connect_client_clone,
                    app_session,
                    // A passkey Cube has no seed file, so there is
                    // no migration that could have failed — and the
                    // encryption key is derived from a signer this
                    // task already holds, which cannot fail either.
                    migration_error: None,
                    enc_key_error: None,
                }
            },
            // The block builds its own message: the relock path
            // above needs to pick a *different* one, which a
            // fixed-shape tuple could not express.
            |msg| msg,
        ))
    }

    fn open_verified_passkey_fork(
        &mut self,
        fingerprint: bitcoin::bip32::Fingerprint,
    ) -> Task<Message> {
        let State::PasskeyUnlock(unlock) = &mut self.state else {
            unreachable!();
        };
        // A Bitcoin Blake2b copy of a passkey Cube unlocks with
        // the same passkey (decision 2026-10-29). It has a
        // Vault only: open it through the fork loader, as the
        // PIN path does, and never start Spark.
        let crate::pin_entry::PinEntrySuccess::LoadApp {
            datadir,
            config,
            wallet_settings,
            connect_client,
            ..
        } = &unlock.on_success;
        let cube = unlock.cube().clone();
        if wallet_settings.is_none() {
            // No Vault yet: open the Cube itself, as a Bitcoin
            // Cube without one opens, minus Spark.
            let Some(signer) = crate::app::session::unlocked_signer(&cube.id, fingerprint) else {
                crate::app::session::close_cube(&cube.id);
                unlock.relocked();
                return Task::none();
            };
            let client = connect_client.clone();
            let (datadir, config) = (datadir.clone(), config.clone());
            let key = Arc::new(crate::services::connect::crypto::CubeEncryptionKey::derive(
                &signer,
                cube.network.bitcoin_network(),
            ));
            return match self.open_fork_without_vault(key, client, config, datadir, cube) {
                Ok(task) => task,
                Err(reason) => {
                    if let State::PasskeyUnlock(unlock) = &mut self.state {
                        unlock.fail_open(reason);
                    }
                    Task::none()
                }
            };
        }
        // Every way out below that does not open the Vault
        // closes the session the assertion just opened, so a
        // copy that looks locked holds no seed.
        let requires_connect =
            !crate::chain::has_managed_local_fork(datadir, cube.network, wallet_settings.as_ref());
        let client = connect_client.clone().filter(|c| c.token().is_some());
        if requires_connect && client.is_none() {
            crate::app::session::close_cube(&cube.id);
            unlock.fail_open(
                "Sign in to Connect from Home before opening this Bitcoin Blake2b Cube".into(),
            );
            return Task::none();
        }
        let Some(wallet_settings) = wallet_settings.clone() else {
            crate::app::session::close_cube(&cube.id);
            unlock.fail_open("Bitcoin Blake2b requires a local Connect-backed Vault".into());
            return Task::none();
        };
        // The assertion parked the derived master seed in the
        // session under this Cube; the Vault's seed file opens
        // with the password derived from it
        // (`app::session::seed_file_password`).
        let Some(signer) = crate::app::session::unlocked_signer(&cube.id, fingerprint) else {
            crate::app::session::close_cube(&cube.id);
            unlock.relocked();
            return Task::none();
        };
        let cek = Arc::new(crate::services::connect::crypto::CubeEncryptionKey::derive(
            &signer,
            cube.network.bitcoin_network(),
        ));
        let (loader, command) = if requires_connect {
            Loader::new_for_chain(
                datadir.clone(),
                config.clone(),
                wallet_settings,
                cube,
                client.expect("authenticated backend checked"),
                cek,
            )
        } else {
            // The session rides along only for a resync, which moves the Cube
            // back to Connect and reopens it there.
            Loader::new_local_fork(
                datadir.clone(),
                config.clone(),
                wallet_settings,
                cube,
                cek,
                client,
            )
        };
        self.state = State::Loader(loader);
        command.map(Message::Load)
    }

    async fn persist_verified_passkey_identity(
        cube: &mut app::settings::CubeSettings,
        datadir_clone: &CoincubeDirectory,
        network_val: bitcoin::Network,
        fingerprint: bitcoin::bip32::Fingerprint,
        signer: &coincube_core::signer::MasterSigner,
    ) {
        // Record the fingerprint for a passkey Cube minted
        // before the field existed. Unlike the PIN path
        // this is not a trial decryption over the mnemonics
        // folder — the assertion is the authority.
        if cube.master_signer_fingerprint != Some(fingerprint) {
            cube.master_signer_fingerprint = Some(fingerprint);
            let cube_id = cube.id.clone();
            let network_dir = datadir_clone.network_directory(network_val);
            if let Err(e) = app::settings::update_settings_file(&network_dir, |mut s| {
                if let Some(c) = s.cubes.iter_mut().find(|c| c.id == cube_id) {
                    c.master_signer_fingerprint = Some(fingerprint);
                }
                Some(s)
            })
            .await
            {
                tracing::warn!(
                    "Failed to persist master_signer_fingerprint for \
                     passkey cube {}: {}",
                    cube.id,
                    e
                );
            }
        }

        // Connect blinding (PLAN-connect-blinding D2).
        //
        // Derived from the signer this task is already
        // holding, **not** through
        // `derive_connect_encryption_pubkey`. That helper
        // takes a fingerprint and a password and goes
        // looking for the seed again — session cache first,
        // seed file second — which is right for the PIN
        // path and wrong here twice over:
        //
        // 1. There is an `.await` above (the fingerprint
        //    backfill), so its session lookup is a *second*
        //    one and can miss where the first hit. A
        //    passkey Cube has no seed file for the fallback
        //    to read, so a miss became `NoSeed` — logged at
        //    debug and skipped. The Cube would then never
        //    register an encryption pubkey, its Contacts
        //    could never share keys with it, and it would
        //    sit in the coverage report as a straggler with
        //    no visible cause.
        // 2. The password it was handed was `""`, which is
        //    not a credential for anything.
        //
        // `CubeEncryptionKey::derive` is infallible given a
        // signer, so there is no failure to report and the
        // `NoSeed` / `Unreadable` arms this used to match on
        // are gone rather than merely unlikely.
        if cube.connect_encryption_pubkey.is_none() {
            let pubkey =
                crate::services::connect::crypto::CubeEncryptionKey::derive(signer, network_val)
                    .public_key_hex();
            cube.connect_encryption_pubkey = Some(pubkey.clone());
            let cube_id = cube.id.clone();
            let network_dir = datadir_clone.network_directory(network_val);
            if let Err(e) = app::settings::update_settings_file(&network_dir, |mut s| {
                if let Some(c) = s.cubes.iter_mut().find(|c| c.id == cube_id) {
                    c.connect_encryption_pubkey = Some(pubkey.clone());
                }
                Some(s)
            })
            .await
            {
                tracing::warn!(
                    "Failed to persist Connect encryption pubkey \
                     for passkey cube {}: {}",
                    cube.id,
                    e
                );
            }
        }
    }

    fn back_from_passkey_unlock(&mut self) -> Task<Message> {
        let State::PasskeyUnlock(unlock) = &mut self.state else {
            unreachable!();
        };
        // A failed open stays on this screen with the session the
        // assertion opened; leaving closes it.
        crate::app::session::close_cube(&unlock.cube().id);
        // Dropping the screen drops any in-flight ceremony, which
        // cancels the system prompt.
        let network = unlock.cube().network.bitcoin_network();
        let crate::pin_entry::PinEntrySuccess::LoadApp { datadir, .. } = &unlock.on_success;
        let (home, command) = Home::new(datadir.clone(), Some(network));
        self.state = State::Home(home);
        command.map(Message::Launch)
    }

    fn update_inner(&mut self, message: Message) -> Task<Message> {
        use std::ops::ControlFlow::{Break, Continue};

        let message = match self.prepare_tab_update(message) {
            std::ops::ControlFlow::Continue(message) => message,
            std::ops::ControlFlow::Break(task) => return task,
        };

        // A Spark nickname this App still owes is written when the tab
        // replaces the App (Lock Cube, Set up Vault), as leaving its tab
        // would. Taken before the App goes; started after, without waiting.
        let nickname_flush = match (&self.state, &message) {
            (
                State::App(app),
                Message::LockCube | Message::LockCubeToLauncher | Message::LockCubeToDelete,
            )
            | (
                State::App(app),
                Message::Run(app::Message::View(
                    app::view::Message::SetupVault | app::view::Message::SetupVaultRestoreFromKit,
                )),
            ) => app.spark_nickname_flush(),
            _ => None,
        };

        let routed = match (&mut self.state, message) {
            #[cfg(feature = "mcp-proposals")]
            (State::Installer(installer), Message::LockCube)
                if installer.context.mcp_proposal.is_some() =>
            {
                self.close_mcp_installer()
            }
            (
                State::App(_),
                message @ (Message::LockCubeToLauncher | Message::LockCubeToDelete),
            ) => Continue(self.lock_app_to_launcher(message)),
            (State::App(_), Message::LockCube) => self.lock_app(),
            (State::Home(l), Message::Launch(msg)) => match msg {
                home::Message::Install(datadir, network, init, coincube_client) => {
                    self.install_from_home(datadir, network, init, coincube_client)
                }
                home::Message::Run(datadir_path, cfg, chain, cube) => {
                    self.request_home_cube_unlock(datadir_path, cfg, chain, cube)
                }
                home::Message::View(home::ViewMessage::ToggleTheme) => {
                    Continue(Task::done(Message::ToggleTheme))
                }
                home::Message::View(home::ViewMessage::OpenLauncherSettings) => {
                    Continue(Task::done(Message::OpenSettingsSection(
                        PreferencesSource::Home,
                        crate::gui::settings_sheet::Area::ThisDevice,
                        crate::gui::settings_sheet::Section::Launcher,
                    )))
                }
                home::Message::View(home::ViewMessage::OpenSettings) => {
                    Continue(Task::done(Message::OpenSettings(PreferencesSource::Home)))
                }
                home::Message::View(home::ViewMessage::ChangeDevicePreference(change)) => {
                    Continue(Task::done(Message::HomeDevicePreference(change)))
                }
                home::Message::ConnectSignedInBubble => {
                    Continue(Task::done(Message::ConnectSignedIn))
                }
                _ => Continue(l.update(msg).map(Message::Launch)),
            },
            (State::Installer(_), Message::Install(msg)) => self.route_installer_message(msg),
            (State::Loader(_), Message::Load(msg)) => self.route_loader_message(msg),
            (State::App(_), Message::Run(msg)) => self.route_app_message(msg),
            (State::PinEntry(_), Message::PinEntry(msg)) => self.route_pin_entry_message(msg),
            (State::PasskeyUnlock(_), Message::PasskeyUnlock(msg)) => {
                self.route_passkey_message(msg)
            }
            (State::DuressActive(_), Message::Duress(msg)) => self.route_active_duress_message(msg),
            (_, Message::SilentDecoyDuressChecked(datadir, observation, active)) => {
                Continue(self.on_silent_decoy_duress_checked(datadir, observation, active))
            }
            (
                _,
                Message::DecoyScrubComplete {
                    datadir,
                    chain,
                    decoy_cube_id,
                    activation,
                    ready,
                },
            ) => Continue(self.on_decoy_scrub_complete(
                datadir,
                chain,
                decoy_cube_id,
                activation,
                ready,
            )),
            (
                _,
                Message::DuressActivated {
                    datadir,
                    network,
                    queue_pending,
                },
            ) => {
                // Local activation finished in the background task — the wipe
                // has run. Lock into the cryptic "Duress Mode Activated" screen.
                let mut screen =
                    crate::app::view::duress::active_screen::DuressActiveScreen::with_context(
                        datadir,
                        Some(network),
                    );
                screen.queue_pending = queue_pending;
                self.state = State::DuressActive(screen);
                Continue(Task::none())
            }
            // Still in `PasskeyUnlock` — nothing mutates the tab state between
            // the assertion and the wallet load — so the screen is reused in
            // place rather than rebuilt. If the user has since navigated away,
            // this falls through to the catch-all and is correctly ignored
            // rather than yanking them back.
            (State::PasskeyUnlock(unlock), Message::PasskeyRelocked) => {
                unlock.relocked();
                Continue(Task::none())
            }
            (_, msg @ Message::WalletsLoadedAfterUnlock { .. }) => {
                self.finish_wallets_after_unlock(msg)
            }
            _ => Continue(Task::none()),
        };
        let result = match routed {
            Continue(task) => task,
            Break(task) => return task,
        };
        self.finish_tab_dispatch(result, nickname_flush)
    }

    pub fn subscription(&self, foreground: bool) -> Subscription<Message> {
        let base = match &self.state {
            State::Installer(v) => v.subscription().map(Message::Install),
            State::Loader(v) => v.subscription().map(Message::Load),
            // `Subscription::map` requires a non-capturing closure, so the
            // generation travels through `with` instead of being captured.
            // `with` folds the value into the subscription's identity, which is
            // safe here: the generation only ever changes as this arm stops
            // being selected — `invalidate_fork_session` swaps the state to
            // `Home`, and `update` bumps it only once the state is no longer a
            // fork `App`. So it cannot restart a live subscription mid-session.
            State::App(v) if v.cube_settings().network.is_blake2b() => v
                .subscription()
                .with(self.fork_session_generation)
                .map(|(generation, message)| {
                    Message::ForkAsync(generation, Box::new(Message::Run(message)))
                }),
            State::App(v) => {
                v.subscription()
                    .with(self.app_generation)
                    .map(|(generation, message)| {
                        Message::AppAsync(generation, Box::new(Message::Run(message)))
                    })
            }
            State::Home(v) => v.subscription(foreground).map(Message::Launch),
            State::PinEntry(_) => Subscription::none(),
            // Unlike `PinEntry`, this one needs a subscription: the macOS
            // authorization delegate answers on a channel with no waker to
            // hook, so the ceremony has to be polled.
            State::PasskeyUnlock(v) => v.subscription().map(Message::PasskeyUnlock),
            State::DuressActive(_) => Subscription::none(),
        };
        if foreground
            && self.unlock_motion.is_some()
            && matches!(self.state, State::PinEntry(_) | State::PasskeyUnlock(_))
        {
            Subscription::batch([base, iced::window::frames().map(Message::UnlockMotionTick)])
        } else if let (true, Some(opening)) = (foreground, self.opening.as_ref()) {
            let now = Instant::now();
            let clock = if opening.scene.needs_frames(now) || opening.quotes.needs_frames(now) {
                iced::window::frames()
            } else if opening.scene.breathes() {
                iced::time::every(std::time::Duration::from_millis(50))
            } else {
                // Still the stall wait to count.
                iced::time::every(std::time::Duration::from_secs(1))
            };
            Subscription::batch([base, clock.map(Message::OpeningTick)])
        } else {
            base
        }
    }

    pub(crate) fn view(
        &self,
        worldview: crate::app::settings::preferences::WorldviewMode,
    ) -> Element<Message> {
        // Every turning Cube in the tab (the Cube loader, a panel's wait)
        // follows the motion preference; the opening's, the one it started
        // with.
        let reduced = self
            .opening
            .as_ref()
            .map_or(self.reduce_motion, |opening| opening.reduced);
        coincube_ui::component::design::turning_cube::render_with_motion(reduced, || {
            self.opening_or_state_view(worldview)
        })
    }

    fn opening_or_state_view(
        &self,
        worldview: crate::app::settings::preferences::WorldviewMode,
    ) -> Element<Message> {
        let Some(opening) = self.opening.as_ref() else {
            return self.state_view(worldview);
        };
        let now = Instant::now();
        let (cube, app) = match &self.state {
            State::PinEntry(pin) if pin.is_loading() => (pin.cube(), false),
            State::PasskeyUnlock(passkey) if passkey.is_opening() => (passkey.cube(), false),
            State::Loader(loader) if loader.opening_stage().is_some() => {
                (&loader.cube_settings, false)
            }
            State::App(app) => (app.cube_settings(), opening.scene.shows_app()),
            _ => return self.state_view(worldview),
        };
        if app {
            self.state_view(worldview)
        } else {
            let face = home::launcher_presenter::OpeningFace {
                cube,
                quote: opening.quotes.current(),
                outgoing: opening.quotes.outgoing(now),
                stage: opening.scene.stage(),
                stalled: opening.scene.stalled(now),
                reduced: opening.reduced,
                cancel: || Message::CancelOpening,
                without_spark: || Message::OpenWithoutSpark,
            };
            match opening.scene.floor() {
                Some(floor) => home::launcher_presenter::opening_on_floor(
                    floor,
                    face,
                    self.theme_mode,
                    &opening.scene,
                    now,
                ),
                None => home::launcher_presenter::opening_full_screen(
                    face,
                    self.theme_mode,
                    &opening.scene,
                    now,
                ),
            }
        }
    }

    fn state_view(
        &self,
        worldview: crate::app::settings::preferences::WorldviewMode,
    ) -> Element<Message> {
        match &self.state {
            State::Installer(v) => v.view().map(Message::Install),
            State::App(v) if v.cube_settings().network.is_blake2b() => {
                let generation = self.fork_session_generation;
                v.view().map(move |message| {
                    Message::ForkAsync(generation, Box::new(Message::Run(message)))
                })
            }
            State::App(v) => {
                let generation = self.app_generation;
                v.view().map(move |message| {
                    Message::AppAsync(generation, Box::new(Message::Run(message)))
                })
            }
            State::Home(v) => v.view_with_worldview(worldview).map(Message::Launch),
            State::Loader(v) => v.view().map(Message::Load),
            State::PinEntry(v) => {
                let progress = self
                    .unlock_motion
                    .map(|started| {
                        home::launcher_presenter::unlock_turn_progress(started, Instant::now())
                    })
                    .filter(|progress| *progress < 1.0);
                if let Some(floor) = self.unlock_floor.as_ref() {
                    home::launcher_presenter::unlock_turn_with_floor_controls(
                        v.cube(),
                        self.theme_mode,
                        floor,
                        progress,
                        v.view_with_theme_and_floor(self.theme_mode, Some(floor))
                            .map(Message::PinEntry),
                    )
                } else {
                    home::launcher_presenter::unlock_turn_with_controls(
                        v.cube(),
                        self.theme_mode,
                        progress,
                        v.view_with_theme(self.theme_mode).map(Message::PinEntry),
                    )
                }
            }
            State::PasskeyUnlock(v) => {
                let progress = self
                    .unlock_motion
                    .map(|started| {
                        home::launcher_presenter::unlock_turn_progress(started, Instant::now())
                    })
                    .filter(|progress| *progress < 1.0);
                if let Some(floor) = self.unlock_floor.as_ref() {
                    home::launcher_presenter::unlock_turn_with_floor_controls(
                        v.cube(),
                        self.theme_mode,
                        floor,
                        progress,
                        v.view_with_theme_and_floor(self.theme_mode, Some(floor))
                            .map(Message::PasskeyUnlock),
                    )
                } else {
                    home::launcher_presenter::unlock_turn_with_controls(
                        v.cube(),
                        self.theme_mode,
                        progress,
                        v.view_with_theme(self.theme_mode)
                            .map(Message::PasskeyUnlock),
                    )
                }
            }
            State::DuressActive(v) => v.view().map(Message::Duress),
        }
    }

    /// A tab still on its way into a Cube (unlock or loading) may be the
    /// open an armed Split handoff is waiting for.
    pub fn is_opening_cube(&self) -> bool {
        matches!(
            self.state,
            State::Loader(_) | State::PinEntry(_) | State::PasskeyUnlock(_)
        )
    }

    /// The opening's stage for the current state. `None` ends the opening;
    /// `Some(None)` keeps it but has no stage (a loader error page).
    fn opening_stage(&self) -> Option<Option<home::launcher_opening::Stage>> {
        use home::launcher_opening::Stage;
        match &self.state {
            State::PinEntry(pin) if pin.is_loading() => Some(Some(pin.on_success.opening_stage())),
            State::PasskeyUnlock(passkey) if passkey.is_opening() => {
                Some(Some(passkey.on_success.opening_stage()))
            }
            State::Loader(loader) => Some(loader.opening_stage()),
            // The App is up, but its Spark wallet may still be loading:
            // the face waits for it unless the user goes on without it.
            State::App(app)
                if !app.spark_settled()
                    && !self.opening.as_ref().is_some_and(|o| o.without_spark) =>
            {
                Some(Some(Stage::Spark))
            }
            State::App(_) => Some(Some(Stage::Ready)),
            _ => None,
        }
    }

    /// Start the opening once an unlock is verified, keep its abort handles
    /// while the unlock screen still owns the load, and follow its stage.
    fn track_opening(&mut self, pin_verified: bool, result: Task<Message>) -> Task<Message> {
        let now = Instant::now();
        // Every unlock reads the motion preference afresh, whichever route
        // (Launcher, auto-lock, a new Cube) brought it here.
        let datadir = |on_success: &crate::pin_entry::PinEntrySuccess| {
            let crate::pin_entry::PinEntrySuccess::LoadApp { datadir, .. } = on_success;
            datadir.clone()
        };
        let verified = match &self.state {
            State::PinEntry(pin) if pin_verified && pin.is_loading() => {
                Some((pin.loading_quote().clone(), datadir(&pin.on_success)))
            }
            // A passkey has no classification step to wait for: the update
            // that enters its Opening phase starts the same opening as a
            // verified PIN, so its face covers the passkey screen from the
            // first frame, from the floor or the list and with reduced motion.
            State::PasskeyUnlock(passkey) if passkey.is_opening() => Some((
                passkey.loading_quote().clone(),
                datadir(&passkey.on_success),
            )),
            _ => None,
        };
        if let (None, Some((quote, root))) = (self.opening.as_ref(), verified) {
            let reduced = home::motion_reduced(&root, self.system_reduces_motion);
            if let Some(Some(stage)) = self.opening_stage() {
                self.opening = Some(CubeOpening {
                    scene: home::launcher_opening::Opening::new(
                        self.unlock_floor.take(),
                        reduced,
                        stage,
                        now,
                    ),
                    quotes: home::launcher_opening::QuoteCycle::new(quote, reduced, now),
                    loads: Vec::new(),
                    without_spark: false,
                    reduced,
                });
            }
        }
        let preloader = matches!(&self.state, State::PinEntry(pin) if pin.is_loading())
            || matches!(&self.state, State::PasskeyUnlock(passkey) if passkey.is_opening());
        let result = match self.opening.as_mut() {
            Some(opening) if preloader && result.units() > 0 => {
                let (task, handle) = result.abortable();
                opening.loads.push(handle);
                task
            }
            _ => result,
        };
        self.sync_opening(now);
        result
    }

    fn sync_opening(&mut self, now: Instant) {
        let stage = self.opening_stage();
        let Some(opening) = self.opening.as_mut() else {
            return;
        };
        match stage {
            None => self.opening = None,
            Some(stage) => {
                match stage {
                    Some(stage) => opening.scene.set_stage(stage, now),
                    // The error page owns the screen; a Retry starts the
                    // stall wait from when it leaves.
                    None => opening.scene.hold(now),
                }
                opening.quotes.advance(now);
                if !matches!(self.state, State::PinEntry(_) | State::PasskeyUnlock(_)) {
                    // The Loader or App owns its work now; Cancel uses its routes.
                    opening.loads.clear();
                }
                if opening.scene.done() {
                    self.opening = None;
                }
            }
        }
    }

    /// Cancel from a stalled loading face. Before the Loader, the unlock's
    /// own loads are aborted and its Back route taken; in the Loader, its
    /// Back. Either way the session for this Cube is closed: it is locked.
    fn cancel_opening(&mut self) -> Task<Message> {
        // A press that lands after the Cube is ready changes nothing: the
        // App is already showing.
        let cube_id = match &self.state {
            State::PinEntry(pin) => pin.cube().id.clone(),
            State::PasskeyUnlock(passkey) => passkey.cube().id.clone(),
            State::Loader(loader) => loader.cube_settings.id.clone(),
            _ => return Task::none(),
        };
        let Some(opening) = self.opening.take() else {
            return Task::none();
        };
        self.opening_generation = self.opening_generation.wrapping_add(1);
        for load in opening.loads {
            load.abort();
        }
        let back = match &self.state {
            State::PinEntry(_) => Message::PinEntry(crate::pin_entry::Message::Back),
            State::PasskeyUnlock(_) => Message::PasskeyUnlock(crate::passkey_unlock::Message::Back),
            _ => Message::Load(loader::Message::View(loader::ViewMessage::SwitchNetwork)),
        };
        let task = self.update_inner(back);
        app::session::close_cube(&cube_id);
        task
    }

    pub fn stop(&mut self) {
        self.stop_with(false);
    }

    /// [`Self::stop`] for locking: an App's or Loader's daemon stops on its
    /// own thread instead of blocking the UI.
    pub fn stop_in_background(&mut self) {
        self.stop_with(true);
    }

    fn stop_with(&mut self, in_background: bool) {
        self.copy_owner = None;
        self.unlock_motion = None;
        self.unlock_floor = None;
        self.opening_generation = self.opening_generation.wrapping_add(1);
        if let Some(opening) = self.opening.take() {
            for load in opening.loads {
                load.abort();
            }
        }
        self.pending_decoy_signer = None;
        match &mut self.state {
            State::Loader(s) if in_background => s.stop_in_background(),
            State::Loader(s) => s.stop(),
            State::Home(s) => s.stop(),
            State::Installer(s) => s.stop(),
            State::App(s) if in_background => s.stop_in_background(),
            State::App(s) => s.stop(),
            State::PinEntry(_) => {}
            State::PasskeyUnlock(_) => {}
            State::DuressActive(_) => {}
        }
    }
}

/// Apply only the Cube changes selected by the installer. Each touched record
/// must still match its read snapshot (or already match the desired result).
/// Unrelated concurrent updates, wallet records and preferences remain intact.
fn merge_fork_cube_changes(
    mut latest: app::settings::Settings,
    expected: &app::settings::Settings,
    desired: &app::settings::Settings,
) -> Result<app::settings::Settings, app::settings::SettingsError> {
    let ids: std::collections::HashSet<_> = expected
        .cubes
        .iter()
        .chain(&desired.cubes)
        .map(|cube| cube.id.as_str())
        .collect();
    for id in ids {
        let before = expected.cubes.iter().find(|cube| cube.id == id);
        let after = desired.cubes.iter().find(|cube| cube.id == id);
        let current = latest.cubes.iter().find(|cube| cube.id == id);
        let encode = |cube: Option<&app::settings::CubeSettings>| {
            serde_json::to_value(cube)
                .map_err(|e| app::settings::SettingsError::WritingFile(e.to_string()))
        };
        let before_value = encode(before)?;
        let after_value = encode(after)?;
        if before_value == after_value {
            continue;
        }
        let current_value = encode(current)?;
        if current_value == after_value {
            continue;
        }
        if current_value != before_value {
            return Err(app::settings::SettingsError::WritingFile(
                "Cube settings changed during installation; reopen and retry without overwriting them".into()));
        }
        match (latest.cubes.iter().position(|cube| cube.id == id), after) {
            (Some(index), Some(cube)) => latest.cubes[index] = cube.clone(),
            (Some(index), None) => {
                latest.cubes.remove(index);
            }
            (None, Some(cube)) => latest.cubes.push(cube.clone()),
            (None, None) => (),
        }
    }
    Ok(latest)
}

async fn save_cube_settings(
    network_dir: &NetworkDirectory,
    cube: app::settings::CubeSettings,
    network: crate::chain::ChainId,
    settings_data: app::settings::Settings,
    expected: app::settings::Settings,
) -> Result<app::settings::CubeSettings, String> {
    let cube_name = cube.name.clone();
    let settings_path = network_dir.path().join("settings.json");

    let save_result = if network.is_blake2b() {
        app::settings::update_fork_settings_checked(network_dir, move |latest| {
            merge_fork_cube_changes(latest, &expected, &settings_data).map(Some)
        })
        .await
    } else {
        update_settings_file(network_dir, |_| Some(settings_data)).await
    };

    match save_result {
        Ok(_) => {
            if let Some(fp) = cube.master_signer_fingerprint {
                installer::phrase_descriptor::clear_pending_restore_in_network_dir(network_dir, fp);
            }
            info!(
                "Successfully saved cube '{}' on {} network",
                cube_name, network
            );
            Ok(cube)
        }
        Err(e) => {
            error!(
                "Failed to save cube '{}' on {} network to {:?}: {}",
                cube_name, network, settings_path, e
            );
            Err(e.to_string())
        }
    }
}

/// Bundle of restore-flow context that lets `find_or_create_cube`
/// mint a `CubeSettings` with the same shape a fresh-install Cube
/// produces: a PIN hash + master-signer fingerprint. Populated only
/// for `UserFlow::RestoreFromRecoveryKit` after `RestorePinSetupStep`;
/// `None` for every other flow preserves the previous behaviour.
pub(crate) struct RestoreCubeSeed {
    pub(crate) pin: zeroize::Zeroizing<String>,
    pub(crate) master_signer_fingerprint: bitcoin::bip32::Fingerprint,
    pub(crate) seed_backed_up: bool,
    /// For a Bitcoin Blake2b copy of a passkey Cube: the source's passkey,
    /// which the copy unlocks with. Its seed file was written under the
    /// password derived from that passkey's seed, and `pin` is empty and
    /// never read: a copy is a Blake2b Cube, and every use of `pin` at the
    /// exit seam is on a Bitcoin-family Cube.
    pub(crate) passkey: Option<app::settings::PasskeyMetadata>,
}

/// The deleted Cube's original identity, carried out of the decrypted
/// kit/envelope by the restore steps (via `ctx.cube_id` / `ctx.cube_name`).
/// Both fields are always present together: a restore either knows the full
/// original identity or it isn't a seed restore at all — which is why
/// `find_or_create_cube` takes `Option<RestoreCubeIdentity>` rather than a
/// struct of `Option`s.
/// The Cube identity the installer's exit seam mints from.
///
/// `find_or_create_cube` falls back to a **fresh UUID** when this is `None`, so
/// any flow that minted its own `cube_id` — and bound a seed file to it — must
/// be recognised here or the Cube that lands is one nothing can open.
///
/// `None` when a Cube shell already exists locally (`cube_settings.is_some()`,
/// e.g. AddWallet inside a Cube): there the `originating_cube_id` path owns the
/// association and `context.cube_id` is that existing Cube's identity.
pub(crate) fn installer_exit_identity(i: &Installer) -> Option<RestoreCubeIdentity> {
    if i.cube_settings.is_some() {
        return None;
    }
    i.context
        .cube_id
        .clone()
        .zip(i.context.cube_name.clone())
        .map(|(uuid, name)| RestoreCubeIdentity { uuid, name })
}

/// Reopen the source through its normal Vault loader.
/// This preserves the source's wallet identity and parked SDK handles.
fn reopen_claim_source(
    datadir: &CoincubeDirectory,
    source: &installer::SourceCube,
) -> Result<(State, Task<Message>), String> {
    let cfg = app::Config::from_file(
        &datadir
            .network_directory(source.settings.network)
            .path()
            .join(app::config::DEFAULT_FILE_NAME),
    )
    .map_err(|error| format!("Couldn’t reopen your Bitcoin Cube: {error}. Restore its gui.toml configuration, then try returning again."))?;
    // The same lookup the ordinary open path uses (`:1043`),
    // and for the same reason: `WalletId` is the checksum
    // *and* the timestamp, so matching on the checksum alone
    // can select a different Vault of the same descriptor —
    // a re-created one, or a pinned sibling. The return must
    // restore the Vault the Cube actually points at.
    let wallet_settings =
        vault_settings_for_cube(datadir, source.settings.network, &source.settings);
    let (loader, command) = Loader::new(
        datadir.clone(),
        cfg,
        source.settings.network.bitcoin_network(),
        None,
        None,
        wallet_settings,
        source.settings.clone(),
        source.cube_signer.clone(),
        source.spark(),
    );
    Ok((State::Loader(loader), command.map(Message::Load)))
}

/// The seed credentials the freshly minted Cube records: which master signer
/// its seed file belongs to, the PIN that file was written under, and whether
/// that seed is backed up.
///
/// Two flows reach this seam and each answers from a different place — a
/// Recovery-Kit restore from `restore_pin` + `recovered_signer`, and a Bitcoin
/// Blake2b **claim** from the source Cube it reuses. Vault creation never
/// mints a Cube here: it runs inside an existing one. A flow missing here
/// mints a Cube with no master signer recorded.
pub(crate) fn installer_exit_seed(i: &Installer) -> Option<RestoreCubeSeed> {
    if let Some(source) = &i.context.claim_source {
        // The claim target's seed file is the source Cube's mnemonic, written
        // under the source Cube's PIN (`Context::cube_pin`, resolved from the
        // source session at admission) — not a `restore_pin`, because nothing
        // was restored and no PIN was chosen.
        if let Some(passkey) = source.cube.passkey_metadata.clone() {
            return i
                .context
                .passkey_seed_password
                .as_ref()
                .map(|_| RestoreCubeSeed {
                    pin: zeroize::Zeroizing::new(String::new()),
                    master_signer_fingerprint: source.master_signer_fingerprint(),
                    seed_backed_up: source.seed_backed_up(),
                    passkey: Some(passkey),
                });
        }
        return i.context.cube_pin.clone().map(|pin| RestoreCubeSeed {
            pin,
            master_signer_fingerprint: source.master_signer_fingerprint(),
            seed_backed_up: source.seed_backed_up(),
            passkey: None,
        });
    }
    match (
        i.context.restore_pin.clone(),
        i.context.recovered_signer.as_ref().map(|s| s.fingerprint()),
    ) {
        (Some(pin), Some(fp)) => Some(RestoreCubeSeed {
            pin,
            master_signer_fingerprint: fp,
            seed_backed_up: false,
            passkey: None,
        }),
        _ => None,
    }
}

pub(crate) struct RestoreCubeIdentity {
    /// Original UUID, preserved verbatim (see `CubeSettings::new_with_raw_id`).
    pub(crate) uuid: String,
    /// Original display name, so the revived Cube doesn't inherit the
    /// wallet-alias default.
    pub(crate) name: String,
}

/// Attach `vault` to `cube`, or leave the Cube vaultless when the installer
/// exited without one. The `Option` mirrors the old `vault_wallet_id =
/// wallet_id.cloned()` assignment, minus the chance of writing one half of the
/// identity without the other.
fn attach_vault(cube: &mut app::settings::CubeSettings, vault: Option<&VaultIdentity>) {
    match vault {
        Some(v) => cube.set_vault(v.clone()),
        None => cube.clear_vault(),
    }
}

/// `settings` with this Cube recorded as having a Recovery Kit, and everything
/// else untouched.
///
/// Returns `Settings`, not `Option<Settings>`, on purpose — see
/// [`crate::app::cleared_pending_rescan`] for the hazard. An updater that
/// returns `None` makes [`app::settings::update_settings_file`] **delete**
/// `settings.json`, so a Cube id matching nothing must still yield the settings
/// unchanged rather than a `None` that wipes every Cube on this network.
fn marked_kit_backed_up(
    mut settings: app::settings::Settings,
    cube_id: &str,
) -> app::settings::Settings {
    if let Some(cube) = settings.cubes.iter_mut().find(|c| c.id == cube_id) {
        cube.recovery_kit_password_backed_up = true;
    }
    settings
}

/// Resume an imported Kit restore after its wallet was already attached but a
/// later installer step failed. The generic restore path deliberately refuses
/// every Cube with an import; only this exact wallet/Cube/seed match may reuse
/// that attachment and retry the journal's idempotent completion.
#[allow(clippy::too_many_arguments)]
async fn find_or_create_cube_for_imported_restore(
    network_dir: &NetworkDirectory,
    vault: Option<&VaultIdentity>,
    wallet_alias: &Option<String>,
    chain: crate::chain::ChainId,
    originating_cube_id: Option<String>,
    restored_cube: Option<RestoreCubeIdentity>,
    restore_seed: Option<&RestoreCubeSeed>,
    blob: &crate::services::recovery::ImportedDescriptorBlob,
) -> Result<app::settings::CubeSettings, String> {
    blob.validate(chain)?;
    if vault.is_some() {
        return Err("An imported Bitcoin restore cannot also attach a Vault.".into());
    }
    let expected = app::settings::ImportedWalletAttachment::new(
        blob.wallet.descriptor.clone(),
        chain,
        blob.wallet.birthday,
        blob.wallet.initial_lookahead,
    )?;
    let target_id = restored_cube
        .as_ref()
        .map(|identity| identity.uuid.as_str())
        .or(originating_cube_id.as_deref())
        .ok_or("The imported wallet restore has no original Cube identity.")?;
    if target_id != blob.cube.uuid {
        return Err("This imported wallet backup belongs to a different Cube.".into());
    }
    if let Ok(settings) = app::settings::Settings::from_file(network_dir) {
        if let Some(cube) = settings.cubes.iter().find(|cube| cube.id == target_id) {
            if let Some(intent) = &cube.bitcoin_import {
                if cube.network != chain
                    || cube.vault_wallet_id.is_some()
                    || intent.active_attachment() != Some(&expected)
                    || (restored_cube.is_some()
                        && !restore_seed.is_some_and(|seed| {
                            cube.master_signer_fingerprint == Some(seed.master_signer_fingerprint)
                        }))
                {
                    return Err("This Cube already has a different or unfinished Bitcoin wallet import. Resume that import before retrying recovery.".into());
                }
                if let Some(fp) = cube.master_signer_fingerprint {
                    installer::phrase_descriptor::clear_pending_restore_in_network_dir(
                        network_dir,
                        fp,
                    );
                }
                return Ok(cube.clone());
            }
        }
    }
    find_or_create_cube(
        network_dir,
        vault,
        wallet_alias,
        chain,
        originating_cube_id,
        restored_cube,
        restore_seed,
    )
    .await
}

pub(crate) async fn find_or_create_cube<C: Into<crate::chain::ChainId>>(
    network_dir: &NetworkDirectory,
    // Both halves of the Vault's identity, or `None` when the installer exited
    // without one. Deliberately not a bare `WalletId`: every attach site below
    // has to write the fingerprint too, and a two-argument signature is how
    // one of them ends up not doing so
    // (`plans/PLAN-vault-identity-unification.md` D1).
    vault: Option<&VaultIdentity>,
    wallet_alias: &Option<String>,
    network: C,
    originating_cube_id: Option<String>,
    // Original Cube identity for a Recovery-Kit *seed* restore. When present,
    // the restored Cube reuses the deleted Cube's UUID so the Connect
    // `register_cube` call (idempotent on UUID) reactivates it rather than
    // creating a duplicate. `None` for every non-restore flow.
    restored_cube: Option<RestoreCubeIdentity>,
    restore_seed: Option<&RestoreCubeSeed>,
) -> Result<app::settings::CubeSettings, String> {
    let network = network.into();
    // Helper: decorate a freshly-minted CubeSettings with
    // PIN + master-signer-fingerprint when we're on the restore path.
    // Pulled out so the "new cube" branches share one code path.
    let decorate_new =
        |cube: app::settings::CubeSettings| -> Result<app::settings::CubeSettings, String> {
            Ok(decorate_restored_cube(cube, restore_seed))
        };

    // Base CubeSettings for a *brand-new* Cube. On the Recovery-Kit restore
    // path we reuse the deleted Cube's original UUID + name (verbatim — see
    // `new_with_raw_id`); otherwise fall back to a fresh UUID + the wallet
    // alias.
    let new_cube_base = || -> app::settings::CubeSettings {
        match &restored_cube {
            Some(identity) => app::settings::CubeSettings::new_with_raw_id(
                identity.uuid.clone(),
                identity.name.clone(),
                network,
            ),
            None => app::settings::CubeSettings::new(
                wallet_alias
                    .clone()
                    .unwrap_or_else(|| format!("My {} Cube", network)),
                network,
            ),
        }
    };

    match app::settings::Settings::from_file(network_dir) {
        Ok(mut settings_data) => {
            let expected = settings_data.clone();
            if settings_data
                .cubes
                .iter()
                .any(|cube| cube.network != network)
            {
                return Err("Cube settings contain a different chain identity".into());
            }
            // First, check if a cube already has this wallet.
            // We don't decorate existing cubes with the restore PIN —
            // if the cube already has a PIN hash / fingerprint those
            // are its source of truth. The restore flow only overwrites
            // Cube-level credentials when we're actually minting a new
            // Cube for the restored wallet.
            if let Some(cube) =
                existing_cube_with_vault(&mut settings_data, vault, restored_cube.as_ref())
            {
                if let Some(fp) = cube.master_signer_fingerprint {
                    installer::phrase_descriptor::clear_pending_restore_in_network_dir(
                        network_dir,
                        fp,
                    );
                }
                return Ok(cube);
            }

            // Recovery-Kit restore: the restored Cube must carry the deleted
            // Cube's *original* UUID so the Connect `register_cube` call
            // (idempotent on UUID) reactivates it instead of minting a
            // duplicate — the reported bug where recovery produced a new Cube
            // and left the original still listed as recoverable. This is
            // checked before the originating / empty-cube reuse below on
            // purpose: attaching the wallet to a *different* local Cube (with
            // its own UUID) is exactly the duplicate we're trying to avoid. If
            // a local Cube already carries the original UUID (a re-run),
            // reuse it; otherwise mint one with that UUID.
            if let Some(RestoreCubeIdentity { uuid, .. }) = &restored_cube {
                let cube = reattach_restored_cube(
                    &mut settings_data,
                    uuid,
                    vault,
                    network,
                    decorate_new,
                    new_cube_base,
                )?;
                return save_cube_settings(network_dir, cube, network, settings_data, expected)
                    .await;
            }

            // Second, if we have an originating cube ID, validate and use it
            if let Some(target_cube_id) = originating_cube_id {
                let cube = attach_to_originating_cube(
                    &mut settings_data,
                    &target_cube_id,
                    vault,
                    network,
                    decorate_new,
                )?;
                return save_cube_settings(network_dir, cube, network, settings_data, expected)
                    .await;
            }

            // Third, find a cube without a vault and associate this wallet with it
            // Find by index so we can overwrite with a decorated clone without
            // fighting the borrow checker over a mutable reference that would
            // otherwise need `mem::take` (and `CubeSettings` doesn't implement
            // `Default`).
            if let Some(empty_idx) = settings_data
                .cubes
                .iter()
                .position(|c| c.vault_wallet_id.is_none() && c.bitcoin_import.is_none())
            {
                let mut empty_cube = settings_data.cubes[empty_idx].clone();
                attach_vault(&mut empty_cube, vault);
                // Reuse `decorate_new` so the fingerprint + PIN-hash
                // path matches the brand-new-Cube branches below. If
                // the Cube had its own `security_pin_hash`, `with_pin`
                // replaces it with one derived from the PIN the user
                // just chose — consistent with the newly-encrypted
                // mnemonic on disk (otherwise PIN entry against the
                // old hash would silently succeed but fail to decrypt
                // the mnemonic).
                let empty_cube = decorate_new(empty_cube)?;
                settings_data.cubes[empty_idx] = empty_cube.clone();
                let cube_name = empty_cube.name.clone();

                info!(
                    "Associating wallet {:?} with existing cube '{}' on {} network",
                    empty_cube.vault_wallet_id, cube_name, network
                );

                return save_cube_settings(
                    network_dir,
                    empty_cube,
                    network,
                    settings_data,
                    expected,
                )
                .await;
            }

            // Finally, create a new cube for this wallet. `restored_cube` is
            // `None` here (the restore branch above returns early), so
            // `new_cube_base` yields the alias-based fresh-UUID cube.
            let mut base_cube = new_cube_base();
            attach_vault(&mut base_cube, vault);
            let cube = decorate_new(base_cube)?;
            let cube_name = cube.name.clone();

            info!(
                "Creating new cube '{}' for wallet {:?} on {} network",
                cube_name, cube.vault_wallet_id, network
            );

            settings_data.cubes.push(cube.clone());
            save_cube_settings(network_dir, cube, network, settings_data, expected).await
        }
        Err(_) => {
            // No settings file yet, create first cube. On the restore path
            // `new_cube_base` reuses the deleted Cube's original UUID + name.
            let mut base_cube = new_cube_base();
            attach_vault(&mut base_cube, vault);
            let cube = decorate_new(base_cube)?;
            let cube_name = cube.name.clone();

            info!(
                "Creating first cube '{}' for wallet {:?} on {} network",
                cube_name, cube.vault_wallet_id, network
            );

            let mut new_settings = app::settings::Settings::default();
            new_settings.cubes.push(cube.clone());

            save_cube_settings(
                network_dir,
                cube,
                network,
                new_settings,
                app::settings::Settings::default(),
            )
            .await
        }
    }
}

fn decorate_restored_cube(
    mut cube: app::settings::CubeSettings,
    restore_seed: Option<&RestoreCubeSeed>,
) -> app::settings::CubeSettings {
    if let Some(seed) = restore_seed {
        // No PIN hash is recorded. The restored Cube's seed file was
        // just written encrypted under `seed.pin`, and decrypting it is
        // what verifies that PIN from now on (I1).
        cube = cube.with_master_signer(seed.master_signer_fingerprint);
        cube.backed_up |= seed.seed_backed_up;
        if let Some(passkey) = &seed.passkey {
            cube = cube.with_passkey(passkey.clone());
        }
    }
    cube
}

fn existing_cube_with_vault(
    settings_data: &mut app::settings::Settings,
    vault: Option<&VaultIdentity>,
    restored_cube: Option<&RestoreCubeIdentity>,
) -> Option<app::settings::CubeSettings> {
    if let Some(w_id) = vault.map(|v| &v.wallet_id) {
        if let Some(existing_idx) = settings_data
            .cubes
            .iter()
            .position(|c| c.vault_wallet_id.as_ref() == Some(w_id))
        {
            // On a Recovery-Kit restore we must reconcile identity *before*
            // returning this match: if the wallet is attached to a cube with
            // a **different** UUID than the one being restored, that's the
            // old-bug duplicate (a prior buggy recovery minted a new Cube).
            // Returning it here would leave the duplicate attached and the
            // original still recoverable — the very bug this flow fixes. So
            // drop the spurious duplicate entirely and fall through, letting
            // the restore reconciliation below re-attach the wallet to the
            // restored UUID (reused or minted). Identities agree (or no
            // restore) → normal return.
            match &restored_cube {
                Some(identity) if settings_data.cubes[existing_idx].id != identity.uuid => {
                    info!(
                        "Wallet {} was attached to duplicate cube '{}' ({}); removing it to \
                         reconcile with restored UUID {}",
                        w_id,
                        settings_data.cubes[existing_idx].name,
                        settings_data.cubes[existing_idx].id,
                        identity.uuid,
                    );
                    settings_data.cubes.remove(existing_idx);
                }
                _ => return Some(settings_data.cubes[existing_idx].clone()),
            }
        }
    }
    None
}

fn reattach_restored_cube(
    settings_data: &mut app::settings::Settings,
    uuid: &str,
    vault: Option<&VaultIdentity>,
    network: crate::chain::ChainId,
    decorate_new: impl FnOnce(
        app::settings::CubeSettings,
    ) -> Result<app::settings::CubeSettings, String>,
    new_cube_base: impl FnOnce() -> app::settings::CubeSettings,
) -> Result<app::settings::CubeSettings, String> {
    if let Some(idx) = settings_data.cubes.iter().position(|c| c.id == uuid) {
        if settings_data.cubes[idx].bitcoin_import.is_some() {
            return Err("The restored Cube is reserved for a Bitcoin wallet import.".into());
        }
        if settings_data.cubes[idx].vault_wallet_id.is_some() {
            return Err(format!(
                "Cube '{}' has already been recovered on this device.",
                settings_data.cubes[idx].name
            ));
        }
        let mut cube = settings_data.cubes[idx].clone();
        attach_vault(&mut cube, vault);
        let cube = decorate_new(cube)?;
        settings_data.cubes[idx] = cube.clone();

        info!(
            "Reactivating recovered cube '{}' ({}) with wallet {:?} on {} network",
            cube.name, uuid, cube.vault_wallet_id, network
        );

        return Ok(cube);
    }

    let mut base_cube = new_cube_base();
    attach_vault(&mut base_cube, vault);
    let cube = decorate_new(base_cube)?;

    info!(
        "Re-minting recovered cube '{}' ({}) for wallet {:?} on {} network",
        cube.name, uuid, cube.vault_wallet_id, network
    );

    settings_data.cubes.push(cube.clone());
    Ok(cube)
}

fn attach_to_originating_cube(
    settings_data: &mut app::settings::Settings,
    target_cube_id: &str,
    vault: Option<&VaultIdentity>,
    network: crate::chain::ChainId,
    decorate_new: impl FnOnce(
        app::settings::CubeSettings,
    ) -> Result<app::settings::CubeSettings, String>,
) -> Result<app::settings::CubeSettings, String> {
    if let Some(target_cube) = settings_data
        .cubes
        .iter_mut()
        .find(|c| c.id == target_cube_id)
    {
        if let Some(v) = vault {
            if target_cube.bitcoin_import.is_some() {
                return Err(format!(
                    "Cube '{}' is reserved for an imported Bitcoin wallet. Resume or cancel that import before creating a Vault.",
                    target_cube.name
                ));
            }
            if target_cube.vault_wallet_id.is_some() {
                return Err(format!(
                    "Cube '{}' already has a vault. Remove the existing vault before creating a new one.",
                    target_cube.name
                ));
            }
            target_cube.set_vault(v.clone());
        }
        // Apply restore-flow credentials (PIN hash + fingerprint) if
        // restoring to this cube — same rationale as the empty-cube
        // fallback: the hash must match the newly-encrypted mnemonic.
        let cube_clone = decorate_new(target_cube.clone())?;
        *target_cube = cube_clone.clone();
        let cube_name = target_cube.name.clone();

        info!(
            "Associating wallet {:?} with originating cube '{}' on {} network",
            cube_clone.vault_wallet_id, cube_name, network
        );

        Ok(cube_clone)
    } else {
        Err(format!(
            "Cannot find originating cube with ID '{}'. Please restart the app and try again.",
            target_cube_id
        ))
    }
}

#[cfg(test)]
mod duress_wipe_target_tests {
    use super::duress_wipe_targets;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn touch(path: &std::path::Path) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, b"x").unwrap();
    }

    #[test]
    fn wipes_all_cube_material_and_preserves_connect_auth() {
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-wipe-targets-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);

        let net = root.join("bitcoin");
        touch(&net.join("data").join("cube_a").join("wallet.db"));
        touch(&net.join("mnemonics").join("aabbccdd-master"));
        touch(
            &net.join("imported-local-keys")
                .join("operation-a")
                .join("record.key"),
        );
        touch(&net.join("settings.json"));
        touch(&net.join("connect.json"));
        touch(&root.join(crate::services::duress::DURESS_STATE_FILE));
        touch(&root.join(crate::services::duress::DURESS_QUEUE_FILE));
        touch(&root.join(crate::services::duress::cipher::DEVICE_KEY_FILE));
        touch(&root.join(crate::services::duress::journal::WIPE_JOURNAL_FILE));
        touch(&root.join(crate::services::duress::DEVICE_FINGERPRINT_FILE));
        // A second network is covered too.
        touch(&root.join("testnet").join("mnemonics").join("seed"));
        touch(
            &root
                .join("testnet")
                .join("imported-local-keys")
                .join("operation-b")
                .join("manifest.json"),
        );
        touch(&net.join("mcp-pairings").join("fixture").join("clients.enc"));
        touch(&net.join("imports").join("wallet-1").join("daemon.toml"));
        touch(&net.join("connect_transport_key"));
        touch(&root.join("spark").join("aabbccdd").join("spark.db"));
        touch(&root.join("phone-signer-identity_v2.json"));
        touch(&root.join("phone-signer-identity_v2.json.tmp"));
        touch(&root.join("phone-signer-identity.json"));
        touch(&root.join("paired-phones.json"));
        touch(&root.join("pairing-transactions.json"));
        touch(&root.join("pairing-transactions.json.tmp"));
        // bitcoind (root-level, not a network dir): the blockchain is preserved,
        // but inbound-over-Tor identifying material (Tor data + onion key) is
        // obliterated — see Decision 4.
        touch(
            &root
                .join("bitcoind")
                .join("datadir")
                .join("blocks")
                .join("blk0.dat"),
        );
        touch(&root.join("bitcoind").join("tor-data").join("state"));
        touch(
            &root
                .join("bitcoind")
                .join("datadir")
                .join("onion_v3_private_key"),
        );

        // duress_wipe_targets retries transient read_dir/exists failures
        // internally (see its helpers), so a single call is reliable even on
        // Windows where a virus scanner can briefly hide a just-created dir.
        let targets = duress_wipe_targets(&root).targets;

        assert!(targets.contains(&net.join("data")), "data/ must be wiped");
        assert!(
            targets.contains(&net.join("mcp-pairings")),
            "durable client authorization must be wiped"
        );
        assert!(
            targets.contains(&net.join("mnemonics")),
            "mnemonics/ (seeds) must be wiped"
        );
        assert!(
            targets.contains(&net.join("imported-local-keys")),
            "imported independent keys and inventory must be wiped"
        );
        assert!(
            targets.contains(&net.join("settings.json")),
            "settings.json (PIN hashes) must be wiped"
        );
        assert!(
            targets.contains(&root.join("testnet").join("mnemonics")),
            "every network's seeds must be wiped"
        );
        assert!(
            targets.contains(&root.join("testnet").join("imported-local-keys")),
            "every network's imported keys must be wiped"
        );
        assert!(
            targets.contains(&net.join("imports")),
            "per-network imported wallet storage must be wiped"
        );
        assert!(
            targets.contains(&net.join("connect_transport_key")),
            "per-network Connect transport private key must be wiped"
        );
        assert!(
            targets.contains(&root.join("spark")),
            "root-level Spark SDK storage must be wiped"
        );
        // Add root-level breez/ and logs/, legacy per-network daemon files,
        // and managed node debug.log files (tested below in dedicated test too).
        assert!(
            targets.contains(&root.join("phone-signer-identity_v2.json")),
            "desktop local-signer TLS keypair v2 must be wiped"
        );
        assert!(
            targets.contains(&root.join("phone-signer-identity_v2.json.tmp")),
            "in-flight local-signer TLS keypair temp file must be wiped"
        );
        assert!(
            targets.contains(&root.join("phone-signer-identity.json")),
            "legacy local-signer TLS keypair v1 must be wiped"
        );
        assert!(
            targets.contains(&root.join("paired-phones.json")),
            "paired-phones store must be wiped"
        );
        assert!(
            targets.contains(&root.join("pairing-transactions.json")),
            "pairing-transactions store must be wiped"
        );
        assert!(
            targets.contains(&root.join("pairing-transactions.json.tmp")),
            "in-flight pairing-transactions temp file must be wiped"
        );
        // Cached Connect auth is preserved.
        assert!(
            !targets.iter().any(|t| t.ends_with("connect.json")),
            "connect.json (cached auth) must survive"
        );
        for survived in [
            crate::services::duress::DURESS_STATE_FILE,
            crate::services::duress::DURESS_QUEUE_FILE,
            crate::services::duress::cipher::DEVICE_KEY_FILE,
            crate::services::duress::journal::WIPE_JOURNAL_FILE,
            crate::services::duress::DEVICE_FINGERPRINT_FILE,
        ] {
            assert!(
                !targets.iter().any(|t| t.ends_with(survived)),
                "root-level duress store {} must survive for activation recovery",
                survived
            );
        }
        // The blockchain is preserved (expensive to re-sync, not sensitive)...
        assert!(
            !targets.iter().any(|t| t.ends_with("blk0.dat")),
            "bitcoind blockchain must not be wiped"
        );
        // ...but the Tor state and onion-service key (identifying) are wiped.
        assert!(
            targets.contains(&root.join("bitcoind").join("tor-data")),
            "managed Tor data dir must be wiped"
        );
        assert!(
            targets.contains(
                &root
                    .join("bitcoind")
                    .join("datadir")
                    .join("onion_v3_private_key")
            ),
            "onion-service key must be wiped"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scan_targets_only_material_that_exists() {
        // Fail-safe wiping must not over-target in the normal case: material
        // that genuinely isn't present is excluded (existence returns a definite
        // "no", not the "on doubt, wipe it" fallback).
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-wipe-partial-{}-{}",
            std::process::id(),
            seq
        ));
        let net = root.join("bitcoin");
        touch(&net.join("data").join("wallet.db")); // only data/ exists

        let targets = duress_wipe_targets(&root).targets;

        assert!(
            targets.contains(&net.join("data")),
            "present data/ is targeted"
        );
        assert!(
            !targets.contains(&net.join("mnemonics")),
            "absent mnemonics/ must not be targeted"
        );
        assert!(
            !targets.contains(&net.join("imported-local-keys")),
            "absent imported-local-keys/ must not be targeted"
        );
        assert!(
            !targets.contains(&net.join("settings.json")),
            "absent settings.json must not be targeted"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scan_targets_interrupted_wiping_companions_when_originals_are_gone() {
        // Simulate a crash immediately after `zero_and_remove_file` renamed
        // standalone files via `wiping_companion_path` (appending `.wiping`
        // to the full filename): the originals are already gone, yet
        // launch-time recovery must still target the `.wiping` companions.
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-wipe-wiping-{}-{}",
            std::process::id(),
            seq
        ));
        let net = root.join("bitcoin");
        let expected_companions = [
            net.join("settings.json.wiping"),
            net.join("connect_transport_key.wiping"),
            net.join("coincubed.sqlite3.wiping"),
            net.join("coincubed.sqlite3-wal.wiping"),
            net.join("coincubed.sqlite3-shm.wiping"),
            net.join("daemon.toml.wiping"),
            root.join("phone-signer-identity_v2.json.wiping"),
            root.join("phone-signer-identity_v2.json.tmp.wiping"),
            root.join("phone-signer-identity.json.wiping"),
            root.join("paired-phones.json.wiping"),
            root.join("paired-phones.json.tmp.wiping"),
            root.join("pairing-transactions.json.wiping"),
            root.join("pairing-transactions.json.tmp.wiping"),
        ];
        for path in &expected_companions {
            touch(path);
        }

        let targets = duress_wipe_targets(&root).targets;
        for path in &expected_companions {
            assert!(
                targets.contains(path),
                "interrupted .wiping companion {} must be targeted even when original is absent",
                path.display()
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wipes_breez_logs_legacy_daemon_files_and_managed_node_debug_logs() {
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-wipe-layer0-targets-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);

        let net = root.join("bitcoin");
        touch(&root.join("breez").join("liquid.db"));
        touch(&root.join("logs").join("coincube.log"));
        touch(&net.join("coincubed.sqlite3"));
        touch(&net.join("coincubed.sqlite3-wal"));
        touch(&net.join("coincubed.sqlite3-shm"));
        touch(&net.join("daemon.toml"));
        // Managed node logs: family root, direct <net>, datadir, and datadir/<net>,
        // plus `.wiping` companion when original is absent.
        touch(&root.join("bitcoind").join("debug.log"));
        touch(&root.join("bitcoind").join("signet").join("debug.log"));
        touch(&root.join("bitcoind").join("datadir").join("debug.log"));
        touch(
            &root
                .join("bitcoind")
                .join("datadir")
                .join("testnet4")
                .join("debug.log"),
        );
        touch(&root.join("bitcoind-blake2b").join("debug.log"));
        touch(
            &root
                .join("bitcoind-blake2b")
                .join("testnet4")
                .join("debug.log"),
        );
        touch(
            &root
                .join("bitcoind-blake2b")
                .join("datadir")
                .join("debug.log.wiping"),
        );
        // Distinct `.wiping` companions for SQLite db/wal/shm & daemon.toml
        // when originals are already gone.
        let testnet = root.join("testnet4");
        touch(&testnet.join("coincubed.sqlite3.wiping"));
        touch(&testnet.join("coincubed.sqlite3-wal.wiping"));
        touch(&testnet.join("coincubed.sqlite3-shm.wiping"));
        touch(&testnet.join("daemon.toml.wiping"));
        // Blockchain data must still be preserved.
        touch(
            &root
                .join("bitcoind")
                .join("datadir")
                .join("blocks")
                .join("blk0.dat"),
        );

        let targets = duress_wipe_targets(&root).targets;
        let expected = [
            root.join("breez"),
            root.join("logs"),
            net.join("coincubed.sqlite3"),
            net.join("coincubed.sqlite3-wal"),
            net.join("coincubed.sqlite3-shm"),
            net.join("daemon.toml"),
            testnet.join("coincubed.sqlite3.wiping"),
            testnet.join("coincubed.sqlite3-wal.wiping"),
            testnet.join("coincubed.sqlite3-shm.wiping"),
            testnet.join("daemon.toml.wiping"),
            root.join("bitcoind").join("debug.log"),
            root.join("bitcoind").join("signet").join("debug.log"),
            root.join("bitcoind").join("datadir").join("debug.log"),
            root.join("bitcoind")
                .join("datadir")
                .join("testnet4")
                .join("debug.log"),
            root.join("bitcoind-blake2b").join("debug.log"),
            root.join("bitcoind-blake2b")
                .join("testnet4")
                .join("debug.log"),
            root.join("bitcoind-blake2b")
                .join("datadir")
                .join("debug.log.wiping"),
        ];
        for path in &expected {
            assert!(
                targets.contains(path),
                "expected wipe target {} to be included",
                path.display()
            );
        }
        assert!(
            !targets.iter().any(|t| t.ends_with("blk0.dat")),
            "blockchain data must remain untouched"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn complete_pending_wipe_persists_active_lock_when_crash_left_active_false() {
        use crate::services::duress::{journal::WipeJournal, DuressLocalState};

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-crash-mid-wipe-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        // Simulate crash mid-wipe: `WIPE_JOURNAL_FILE` is present and Cube
        // files remain on disk, but `DURESS_STATE_FILE` still has `active == false`.
        let initial = DuressLocalState {
            enrolled: true,
            active: false,
            account_id: Some("acct_crash".to_string()),
            locally_armed: Some(true),
            ..Default::default()
        };
        initial.save(&root).unwrap();
        let leftover = root.join("bitcoin").join("mnemonics").join("seed.enc");
        touch(&leftover);
        let journal = WipeJournal::new(&root);
        journal.mark_pending_activation("acct_crash").unwrap();

        super::complete_pending_wipe(&root, &journal);

        assert!(!leftover.exists(), "leftover Cube seed must be wiped");
        assert!(
            !journal.is_pending(),
            "journal must be cleared after wipe completes"
        );
        let recovered = DuressLocalState::load(&root).unwrap();
        assert!(
            recovered.active,
            "complete_pending_wipe must persist active = true so next launch stays locked"
        );
        assert_eq!(recovered.lock_account(), Some("acct_crash"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_typed_full_wipe_resumes_after_the_metadata_key_is_lost() {
        use crate::services::duress::{cipher, journal::WipeJournal, DuressLocalState};
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        cipher::DeviceKey::load_or_create(root).unwrap();
        let journal = WipeJournal::new(root);
        journal.mark_pending_activation("test-account").unwrap();
        // Simulate the cut before active/wipe_pending was written.
        std::fs::remove_file(root.join(cipher::DEVICE_KEY_FILE)).unwrap();
        let leftover = root.join("bitcoin/mnemonics/seed.enc");
        touch(&leftover);
        super::complete_pending_wipe(root, &journal);
        assert!(!leftover.exists() && !journal.is_pending());
        assert!(DuressLocalState::load(root).unwrap().active);
    }

    #[test]
    fn complete_pending_wipe_preserves_unreadable_duress_state_and_retains_journal() {
        use crate::services::duress::{journal::WipeJournal, DuressLocalState};

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-corrupt-state-wipe-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        // Simulate an unreadable `DURESS_STATE_FILE` on disk alongside a
        // sealed pending `WIPE_JOURNAL_FILE` and leftover Cube data.
        let _ = crate::services::duress::cipher::DeviceKey::load_or_create(&root).unwrap();
        let original_bytes = b"sealed-or-unreadable-duress-state-bytes";
        std::fs::write(DuressLocalState::path(&root), original_bytes).unwrap();
        let leftover = root.join("bitcoin").join("mnemonics").join("seed.enc");
        touch(&leftover);
        let journal = WipeJournal::new(&root);
        // Neither a legacy untyped marker nor a confirmed selective marker
        // permits deleting the Decoy while the state cannot identify it.
        std::fs::write(
            root.join(crate::services::duress::journal::WIPE_JOURNAL_FILE),
            [],
        )
        .unwrap();
        super::complete_pending_wipe(&root, &journal);
        assert!(leftover.exists() && journal.is_pending());
        journal.mark_pending_selective("acct_keep").unwrap();
        super::complete_pending_wipe(&root, &journal);
        assert!(leftover.exists() && journal.is_pending());

        journal.mark_pending_activation("acct_keep").unwrap();

        super::complete_pending_wipe(&root, &journal);

        assert!(
            !leftover.exists(),
            "leftover Cube seed must still be wiped even when DURESS_STATE_FILE is unreadable"
        );
        assert_eq!(
            std::fs::read(DuressLocalState::path(&root)).unwrap(),
            original_bytes,
            "unreadable DURESS_STATE_FILE must NOT be overwritten with Default::default()"
        );
        assert!(
            journal.is_pending(),
            "WIPE_JOURNAL_FILE must remain pending so relaunch stays fail-closed"
        );
        assert_eq!(journal.pending_account_id().as_deref(), Some("acct_keep"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn persist_activation_intent_marks_journal_and_active_lock_before_shutdown_waits() {
        use crate::services::duress::{journal::WipeJournal, DuressLocalState};

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-activation-intent-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let initial = DuressLocalState {
            enrolled: true,
            active: false,
            account_id: Some("acct_intent".to_string()),
            locally_armed: Some(true),
            ..Default::default()
        };
        initial.save(&root).unwrap();

        super::persist_activation_intent(&root, Some("acct_intent"));

        let journal = WipeJournal::new(&root);
        assert!(
            journal.is_pending(),
            "activation intent must durably mark WIPE_JOURNAL_FILE before shutdown waits"
        );
        assert_eq!(journal.pending_account_id().as_deref(), Some("acct_intent"));
        let st = DuressLocalState::load(&root).unwrap();
        assert!(
            st.active,
            "activation intent must durably persist active = true before shutdown waits"
        );
        assert!(
            st.wipe_pending,
            "activation intent must durably persist wipe_pending = true before shutdown waits"
        );
        assert_eq!(st.lock_account(), Some("acct_intent"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn clear_local_duress_state_defers_clear_while_daemon_stopping_then_wipes_late_write() {
        use crate::services::duress::{journal::WipeJournal, DuressLocalState};
        use std::sync::mpsc;
        use std::time::Duration;

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-clear-while-stopping-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let initial_seed = root.join("bitcoin").join("mnemonics").join("seed.enc");
        touch(&initial_seed);
        DuressLocalState {
            enrolled: true,
            active: false,
            account_id: Some("acct_slow".to_string()),
            locally_armed: Some(true),
            ..Default::default()
        }
        .save(&root)
        .unwrap();

        let (release, released) = mpsc::channel::<()>();
        let (started, daemon_started) = mpsc::channel::<()>();
        let (finished, daemon_finished) = mpsc::channel::<()>();
        let late_write_path = root.join("bitcoin").join("data").join("late-write.sqlite3");
        let late_write_clone = late_write_path.clone();

        // Hold an embedded daemon stop in `daemon::stopping` past the timeout.
        crate::daemon::stopping::run_in_background(Some(root.join("bitcoin")), move || {
            let _ = started.send(());
            let _ = released.recv();
            if let Some(parent) = late_write_clone.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&late_write_clone, b"LATE-DAEMON-FLUSH");
            let _ = finished.send(());
        });
        daemon_started
            .recv_timeout(Duration::from_secs(5))
            .expect("background daemon stop started");

        // Run local duress activation with `keep_journal = true` (the timeout path).
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(super::run_local_duress_activation(
            &root,
            Some("acct_slow".to_string()),
            true,
        ));
        assert!(
            !initial_seed.exists(),
            "quiescent targets must be wiped immediately"
        );
        let journal = WipeJournal::new(&root);
        assert!(journal.is_pending(), "journal stays pending on timeout");

        // Server clear while the daemon is STILL stopping must refuse to clear
        // the journal or unlock the device.
        let mut screen = crate::app::view::duress::active_screen::DuressActiveScreen::with_context(
            crate::dir::CoincubeDirectory::new(root.clone()),
            None,
        );
        assert!(
            !super::Tab::clear_local_duress_state(&mut screen, &root),
            "clear_local_duress_state must refuse while a daemon is still stopping"
        );
        assert!(screen.error.is_some());
        assert!(
            journal.is_pending(),
            "WIPE_JOURNAL_FILE must remain pending while daemon is stopping"
        );
        let st_mid = DuressLocalState::load(&root).unwrap();
        assert!(st_mid.active, "active lock must stay true");
        assert!(st_mid.wipe_pending, "wipe_pending must stay true");

        // Allow the stopping daemon to perform its late write and exit.
        release.send(()).unwrap();
        daemon_finished
            .recv_timeout(Duration::from_secs(5))
            .expect("background daemon stop finished");
        assert!(
            crate::daemon::stopping::wait_for_all(Duration::from_secs(5)),
            "all background daemon stops must finish before retry"
        );
        assert!(
            late_write_path.exists(),
            "precondition: late daemon write recreated a wipe target after initial pass"
        );

        // Once the stopping daemon exits, the next server clear wipes the late
        // write, clears the journal & wipe_pending, clears the lock, and returns true.
        assert!(
            super::Tab::clear_local_duress_state(&mut screen, &root),
            "clear_local_duress_state must succeed once stopping daemons finish"
        );
        assert!(
            !late_write_path.exists(),
            "late-written Cube file must be obliterated before unlocking"
        );
        assert!(
            !journal.is_pending(),
            "WIPE_JOURNAL_FILE must be cleared after final wipe"
        );
        let st_final = DuressLocalState::load(&root).unwrap();
        assert!(!st_final.active, "local lock must be cleared");
        assert!(!st_final.wipe_pending, "wipe_pending must be cleared");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wipe_pending_recovers_wipe_when_journal_creation_failed_before_exit() {
        use crate::services::duress::{
            journal::{WipeJournal, WIPE_JOURNAL_FILE},
            DuressLocalState,
        };

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-wipe-pending-no-journal-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let seed = root.join("bitcoin").join("mnemonics").join("seed.enc");
        let wallet_db = root.join("bitcoin").join("data").join("wallet.sqlite3");
        touch(&seed);
        touch(&wallet_db);
        DuressLocalState {
            enrolled: true,
            active: false,
            account_id: Some("acct_no_journal".to_string()),
            locally_armed: Some(true),
            ..Default::default()
        }
        .save(&root)
        .unwrap();

        // Block creating `WIPE_JOURNAL_FILE` by placing a non-empty directory
        // at that path so `WipeJournal::mark_pending_activation` fails on rename.
        let blocker_dir = root.join(WIPE_JOURNAL_FILE);
        std::fs::create_dir_all(&blocker_dir).unwrap();
        touch(&blocker_dir.join("occupant"));

        super::persist_activation_intent(&root, Some("acct_no_journal"));

        // Remove the blocker directory before relaunch so no journal exists on disk.
        std::fs::remove_dir_all(&blocker_dir).unwrap();
        let journal = WipeJournal::new(&root);
        assert!(
            !journal.is_pending(),
            "precondition: WIPE_JOURNAL_FILE is absent on relaunch"
        );

        let before_relaunch = DuressLocalState::load(&root).unwrap();
        assert!(before_relaunch.active, "active = true was persisted");
        assert!(
            before_relaunch.wipe_pending,
            "wipe_pending = true was persisted as secondary recovery marker"
        );
        assert_eq!(before_relaunch.lock_account(), Some("acct_no_journal"));

        // Part A: launch-time recovery (`complete_pending_wipe`) wipes Cube files
        // even though `WIPE_JOURNAL_FILE` does not exist.
        assert!(crate::daemon::stopping::wait_for_all(
            std::time::Duration::from_secs(5)
        ));
        super::complete_pending_wipe(&root, &journal);
        assert!(!seed.exists(), "seed must be wiped via wipe_pending marker");
        assert!(
            !wallet_db.exists(),
            "wallet db must be wiped via wipe_pending marker"
        );
        let after_relaunch = DuressLocalState::load(&root).unwrap();
        assert!(
            after_relaunch.active,
            "active lock must stay true after launch-time wipe recovery"
        );
        assert!(
            !after_relaunch.wipe_pending,
            "wipe_pending must clear once wipe finishes cleanly"
        );

        // Part B: `clear_local_duress_state` also executes the wipe if
        // `wipe_pending = true` with no journal before clearing the lock.
        let leftover = root.join("bitcoin").join("mnemonics").join("leftover.enc");
        touch(&leftover);
        let mut pending_again = after_relaunch;
        pending_again.wipe_pending = true;
        pending_again.save(&root).unwrap();
        assert!(!journal.is_pending());

        let mut screen = crate::app::view::duress::active_screen::DuressActiveScreen::with_context(
            crate::dir::CoincubeDirectory::new(root.clone()),
            None,
        );
        assert!(super::Tab::clear_local_duress_state(&mut screen, &root));
        assert!(
            !leftover.exists(),
            "clear_local_duress_state must wipe leftover files when wipe_pending is set without a journal"
        );
        let final_state = DuressLocalState::load(&root).unwrap();
        assert!(!final_state.active);
        assert!(!final_state.wipe_pending);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn duress_wipe_targets_falls_back_to_known_network_debug_logs_when_datadir_unreadable() {
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-unreadable-debuglog-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        let bitcoind_datadir = root.join("bitcoind").join("datadir");
        let signet_dir = bitcoind_datadir.join("signet");
        std::fs::create_dir_all(&signet_dir).unwrap();
        let signet_log = signet_dir.join("debug.log");
        touch(&signet_log);

        // Normal-path check: when `bitcoind/datadir` enumerates cleanly,
        // existing `signet/debug.log` is targeted while absent managed-node
        // debug logs for other networks are NOT spuriously added.
        let normal = super::duress_wipe_targets(&root);
        assert!(
            normal.targets.contains(&signet_log),
            "normal enumeration must include existing signet debug.log"
        );
        for net in crate::node::bitcoind::MANAGED_NODE_NETWORK_DIRS {
            if *net == "signet" {
                continue;
            }
            let absent = bitcoind_datadir.join(net).join("debug.log");
            assert!(
                !normal.targets.contains(&absent),
                "normal enumeration must not add absent managed-node debug log {}",
                absent.display()
            );
        }

        // Deterministic injection: `PermissionDenied` from `read_dir` on
        // `bitcoind/datadir` must fall back to probing all known Bitcoin Core /
        // Knots network subdirs regardless of OS or `CAP_DAC_OVERRIDE`.
        let injected = super::duress_wipe_targets_with(&root, |dir| {
            if dir == bitcoind_datadir {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected read_dir failure",
                ))
            } else {
                super::read_dir_paths_with_retry(dir)
            }
        });
        assert!(
            injected.targets.contains(&signet_log),
            "injected PermissionDenied fallback must include signet debug.log"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bitcoind_datadir, std::fs::Permissions::from_mode(0o000))
                .unwrap();
            let dac_enforced = std::fs::read_dir(&bitcoind_datadir).is_err();
            let targets_no_access = if dac_enforced {
                Some(super::duress_wipe_targets(&root).targets)
            } else {
                None
            };
            std::fs::set_permissions(&bitcoind_datadir, std::fs::Permissions::from_mode(0o700))
                .unwrap();

            if let Some(targets_no_access) = targets_no_access {
                for net in crate::node::bitcoind::MANAGED_NODE_NETWORK_DIRS {
                    let expected = bitcoind_datadir.join(net).join("debug.log");
                    assert!(
                        targets_no_access.contains(&expected),
                        "fail-closed fallback must include {} when bitcoind/datadir is unreadable",
                        expected.display()
                    );
                }
            }
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn complete_pending_wipe_retains_markers_while_tracked_orphan_alive_then_wipes_late_write() {
        use crate::services::duress::{
            journal::WipeJournal,
            subprocesses::{
                record_tracked_subprocess, TrackedSubprocessKind, WithholdTrackedTerminationGuard,
            },
            DuressLocalState,
        };

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-tracked-orphan-wipe-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let initial_spark = root.join("spark").join("initial.db");
        touch(&initial_spark);
        DuressLocalState {
            enrolled: true,
            active: true,
            wipe_pending: true,
            account_id: Some("acct_orphan".to_string()),
            ..Default::default()
        }
        .save(&root)
        .unwrap();
        let journal = WipeJournal::new(&root);
        journal.mark_pending_activation("acct_orphan").unwrap();

        // Spawn a real long-lived child process and record it as a tracked
        // cross-process subprocess for `root`.
        let mut orphan = std::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sleep");
        record_tracked_subprocess(
            &root,
            orphan.id(),
            TrackedSubprocessKind::TestChild {
                exe_hint: "sleep".to_string(),
            },
        );

        let mut screen = crate::app::view::duress::active_screen::DuressActiveScreen::with_context(
            crate::dir::CoincubeDirectory::new(root.clone()),
            None,
        );

        // While termination is withheld (simulating an orphan that outlives the
        // reap timeout), `complete_pending_wipe` / `clear_local_duress_state`
        // still wipe quiescent targets but MUST retain `WIPE_JOURNAL_FILE`
        // and `wipe_pending` and refuse to clear.
        {
            let _withhold = WithholdTrackedTerminationGuard::enter(&root);
            assert!(
                !super::Tab::clear_local_duress_state(&mut screen, &root),
                "clear_local_duress_state must stay locked while tracked orphan is alive"
            );
            assert!(!initial_spark.exists(), "initial spark file was wiped");
            assert!(journal.is_pending(), "journal must remain pending");
            assert!(
                DuressLocalState::load(&root).unwrap().wipe_pending,
                "wipe_pending must remain true"
            );
        }

        // Simulate the orphan writing a late file under `spark/` right before
        // exiting.
        let late_spark = root.join("spark").join("late-flush.db");
        touch(&late_spark);
        let _ = orphan.kill();
        let _ = orphan.wait();

        // Once the orphan exits, the next clear wipes the late file and retires
        // both recovery markers and the lock.
        assert!(
            super::Tab::clear_local_duress_state(&mut screen, &root),
            "clear_local_duress_state must succeed after tracked orphan exits"
        );
        assert!(
            !late_spark.exists(),
            "late spark file must be obliterated before unlocking"
        );
        assert!(!journal.is_pending());
        let final_state = DuressLocalState::load(&root).unwrap();
        assert!(!final_state.active);
        assert!(!final_state.wipe_pending);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn run_shutdown_and_local_duress_activation_retains_markers_on_daemon_timeout_then_wipes_late_write(
    ) {
        use crate::services::duress::{journal::WipeJournal, DuressLocalState};
        use std::sync::mpsc;
        use std::time::Duration;

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-shutdown-timeout-path-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let seed = root.join("bitcoin").join("mnemonics").join("seed.enc");
        touch(&seed);
        DuressLocalState {
            enrolled: true,
            active: false,
            account_id: Some("acct_timeout".to_string()),
            locally_armed: Some(true),
            ..Default::default()
        }
        .save(&root)
        .unwrap();

        let (release, released) = mpsc::channel::<()>();
        let (started, daemon_started) = mpsc::channel::<()>();
        let (finished, daemon_finished) = mpsc::channel::<()>();
        let late_file = root.join("bitcoin").join("data").join("late.sqlite3");
        let late_file_clone = late_file.clone();

        crate::daemon::stopping::run_in_background(Some(root.join("bitcoin")), move || {
            let _ = started.send(());
            let _ = released.recv();
            if let Some(parent) = late_file_clone.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&late_file_clone, b"LATE-WRITE");
            let _ = finished.send(());
        });
        daemon_started
            .recv_timeout(Duration::from_secs(5))
            .expect("daemon stop started");

        // Exercise the REAL `run_shutdown_and_local_duress_activation` timeout
        // path with a short 50ms `daemon_timeout`: `keep_journal` must be
        // computed automatically as `true`.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(super::run_shutdown_and_local_duress_activation(
            crate::dir::CoincubeDirectory::new(root.clone()),
            root.clone(),
            Some("acct_timeout".to_string()),
            None,
            false,
            Duration::from_millis(50),
            Duration::from_millis(50),
        ));

        assert!(!seed.exists(), "quiescent seed must be wiped immediately");
        let journal = WipeJournal::new(&root);
        assert!(
            journal.is_pending(),
            "timeout path must automatically keep WIPE_JOURNAL_FILE pending"
        );
        let st = DuressLocalState::load(&root).unwrap();
        assert!(st.active && st.wipe_pending);

        let mut screen = crate::app::view::duress::active_screen::DuressActiveScreen::with_context(
            crate::dir::CoincubeDirectory::new(root.clone()),
            None,
        );
        assert!(!super::Tab::clear_local_duress_state(&mut screen, &root));

        release.send(()).unwrap();
        daemon_finished
            .recv_timeout(Duration::from_secs(5))
            .expect("daemon stop finished");
        assert!(crate::daemon::stopping::wait_for_all(Duration::from_secs(
            5
        )));
        assert!(late_file.exists());

        assert!(super::Tab::clear_local_duress_state(&mut screen, &root));
        assert!(!late_file.exists(), "late write must be wiped on clear");
        assert!(!journal.is_pending());
        let final_st = DuressLocalState::load(&root).unwrap();
        assert!(!final_st.active && !final_st.wipe_pending);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn on_active_duress_checked_holds_duress_screen_while_local_activation_in_flight() {
        use crate::services::duress::{journal::WipeJournal, DuressLocalState};

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-inflight-activation-hold-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        // Sovereign / empty queue: `activation_still_queued` is `false`, so the
        // ONLY thing guarding against an early server-clear response during
        // shutdown waits is `InFlightLocalActivationGuard`.
        DuressLocalState {
            enrolled: true,
            active: true,
            wipe_pending: true,
            ..Default::default()
        }
        .save(&root)
        .unwrap();
        let journal = WipeJournal::new(&root);
        journal.mark_pending_activation("").unwrap();

        let screen = crate::app::view::duress::active_screen::DuressActiveScreen::with_context(
            crate::dir::CoincubeDirectory::new(root.clone()),
            None,
        );
        let mut tab = super::Tab::new(1, super::State::DuressActive(screen));

        let _guard = super::InFlightLocalActivationGuard::enter(&root);
        let _ = tab.on_active_duress_checked(Some(false));

        assert!(
            matches!(tab.state, super::State::DuressActive(_)),
            "Tab must remain on DuressActive while local activation is in flight"
        );
        assert!(
            journal.is_pending(),
            "WIPE_JOURNAL_FILE must not be cleared while activation is in flight"
        );
        assert!(
            DuressLocalState::load(&root).unwrap().wipe_pending,
            "wipe_pending must stay true while activation is in flight"
        );
        drop(_guard);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn persist_activation_intent_enqueues_connect_activation_before_shutdown_waits_for_relaunch_drain(
    ) {
        use crate::services::duress::{
            cipher::DeviceKey,
            drain::DuressDrainer,
            journal::WipeJournal,
            orchestrator::{DuressTrigger, TriggerError},
            queue::DuressQueue,
            DuressLocalState,
        };
        use std::sync::{Arc, Mutex};

        struct RecordingTrigger(Mutex<Vec<(String, String)>>);
        #[async_trait::async_trait]
        impl DuressTrigger for RecordingTrigger {
            async fn trigger(
                &self,
                account_id: &str,
                duress_code: &str,
            ) -> Result<(), TriggerError> {
                self.0
                    .lock()
                    .unwrap()
                    .push((account_id.to_string(), duress_code.to_string()));
                Ok(())
            }
        }

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-prewait-connect-enqueue-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let seed = root.join("bitcoin").join("mnemonics").join("seed.enc");
        touch(&seed);
        let key = DeviceKey::load_or_create(&root).unwrap();
        let raw_code = format!("code-{}", uuid::Uuid::new_v4());
        let encrypted = key.encrypt(&raw_code).unwrap();
        DuressLocalState {
            enrolled: true,
            active: false,
            account_id: Some("acct_connect_prewait".to_string()),
            duress_code: Some(encrypted),
            locally_armed: Some(true),
            ..Default::default()
        }
        .save(&root)
        .unwrap();

        // Call ONLY `persist_activation_intent` and simulate abrupt process
        // exit during shutdown waits (before the orchestrator ever runs).
        assert!(super::persist_activation_intent(
            &root,
            Some("acct_connect_prewait")
        ));
        assert!(
            !DuressQueue::new(&root).is_empty().unwrap(),
            "Connect activation must be durably enqueued BEFORE shutdown waits"
        );

        // Relaunch recovery: completes wipe AND drains the pre-enqueued Connect POST.
        let journal = WipeJournal::new(&root);
        super::complete_pending_wipe(&root, &journal);
        assert!(!seed.exists(), "relaunch must wipe Cube seed");
        assert!(!journal.is_pending());

        let trigger = Arc::new(RecordingTrigger(Mutex::new(Vec::new())));
        let drainer = DuressDrainer::new(DuressQueue::new(&root), key, trigger.clone());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let remaining = runtime.block_on(drainer.drain_once()).unwrap();
        assert_eq!(remaining, 0, "queued Connect activation must drain cleanly");
        assert_eq!(
            *trigger.0.lock().unwrap(),
            vec![("acct_connect_prewait".to_string(), raw_code)]
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn persist_activation_intent_returns_false_when_both_markers_fail_and_skips_shutdown_waits() {
        use crate::services::duress::{journal::WIPE_JOURNAL_FILE, DURESS_STATE_FILE};
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-both-markers-fail-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let seed = root.join("bitcoin").join("mnemonics").join("seed.enc");
        touch(&seed);

        // Block BOTH `WIPE_JOURNAL_FILE` and `DURESS_STATE_FILE` via non-empty
        // directories so both writes fail deterministically.
        let j_dir = root.join(WIPE_JOURNAL_FILE);
        let s_dir = root.join(DURESS_STATE_FILE);
        std::fs::create_dir_all(&j_dir).unwrap();
        std::fs::create_dir_all(&s_dir).unwrap();
        touch(&j_dir.join("block"));
        touch(&s_dir.join("block"));

        assert!(
            !super::persist_activation_intent(&root, Some("acct_full_disk")),
            "persist_activation_intent must return false when both markers fail"
        );

        // Hold a daemon stop while giving a long 60s daemon_timeout: with
        // `skip_shutdown_waits = true`, wiping must start immediately without
        // waiting out the 60s timeout (generous 15s upper bound tolerates
        // parallel test load on busy CI runners).
        let (release, released) = mpsc::channel::<()>();
        let (started, daemon_started) = mpsc::channel::<()>();
        let (finished, daemon_finished) = mpsc::channel::<()>();
        crate::daemon::stopping::run_in_background(Some(root.join("bitcoin")), move || {
            let _ = started.send(());
            let _ = released.recv();
            let _ = finished.send(());
        });
        daemon_started
            .recv_timeout(Duration::from_secs(5))
            .expect("daemon started");

        let start = Instant::now();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(super::run_shutdown_and_local_duress_activation(
            crate::dir::CoincubeDirectory::new(root.clone()),
            root.clone(),
            Some("acct_full_disk".to_string()),
            None,
            true,
            Duration::from_secs(60),
            Duration::from_secs(60),
        ));
        let elapsed = start.elapsed();

        release.send(()).unwrap();
        daemon_finished
            .recv_timeout(Duration::from_secs(5))
            .expect("daemon finished");

        assert!(
            elapsed < Duration::from_secs(15),
            "skip_shutdown_waits must not wait out 60s shutdown timeouts (took {:?})",
            elapsed
        );
        assert!(
            !seed.exists(),
            "best-effort wipe must still obliterate Cube seed immediately"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn duress_wipe_targets_marks_incomplete_on_root_error_includes_fallbacks_and_legacy_settings_wiping(
    ) {
        use crate::services::duress::{journal::WipeJournal, wipe::CubeWiper, DuressLocalState};

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-incomplete-discovery-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let btc_seed = root.join("bitcoin").join("mnemonics").join("seed.enc");
        let legacy_wiping = root.join("bitcoin").join("settings.wiping");
        touch(&btc_seed);
        touch(&legacy_wiping);

        // 1. Injected `PermissionDenied` on `root` listing: `incomplete == true`,
        //    known-chain fallback paths (including `settings.wiping`) are still
        //    targeted, AND `complete_pending_wipe_with` retains markers!
        let discovery = super::duress_wipe_targets_with(&root, |dir| {
            if dir == root {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected root list failure",
                ))
            } else {
                super::read_dir_paths_with_retry(dir)
            }
        });
        assert!(
            discovery.incomplete,
            "root listing error must set incomplete"
        );
        assert!(
            discovery
                .targets
                .contains(&root.join("bitcoin").join("mnemonics")),
            "fallback must still include standard chain mnemonics dir"
        );
        assert!(
            discovery.targets.contains(&legacy_wiping),
            "fallback must include legacy settings.wiping"
        );

        DuressLocalState {
            enrolled: true,
            active: true,
            wipe_pending: true,
            ..Default::default()
        }
        .save(&root)
        .unwrap();
        let journal = WipeJournal::new(&root);
        journal.mark_pending_activation("acct_inc").unwrap();

        super::complete_pending_wipe_with(&root, &journal, |dir| {
            if dir == root {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected root list failure",
                ))
            } else {
                super::read_dir_paths_with_retry(dir)
            }
        });
        assert!(
            !btc_seed.exists(),
            "fallback targets must still be wiped even when discovery is incomplete"
        );
        assert!(
            !legacy_wiping.exists(),
            "legacy settings.wiping must be wiped even when settings.json is absent"
        );
        assert!(
            journal.is_pending(),
            "journal must stay pending when target discovery was incomplete"
        );
        assert!(
            DuressLocalState::load(&root).unwrap().wipe_pending,
            "wipe_pending must stay true when target discovery was incomplete"
        );

        // 2. Normal discovery also finds and obliterates legacy `settings.wiping`
        //    when `settings.json` is absent.
        touch(&legacy_wiping);
        let normal = super::duress_wipe_targets(&root);
        assert!(!normal.incomplete);
        assert!(normal.targets.contains(&legacy_wiping));
        CubeWiper::new(normal.targets, journal.clone())
            .execute_atomic()
            .unwrap();
        assert!(!legacy_wiping.exists());
        assert!(!journal.is_pending());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn state_new_routes_decoy_session_to_home_and_legacy_duress_to_active_screen() {
        use crate::app::settings::{CubeSettings, Settings, SETTINGS_FILE_NAME};
        use crate::chain::ChainId;
        use crate::dir::CoincubeDirectory;
        use crate::services::duress::DuressLocalState;

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-decoy-launch-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bitcoin")).unwrap();

        let mut real = CubeSettings::new("Real".to_string(), ChainId::Bitcoin);
        real.id = "real-1".to_string();
        let mut decoy = CubeSettings::new("Spending".to_string(), ChainId::Bitcoin);
        decoy.id = "decoy-1".to_string();
        let settings = Settings {
            cubes: vec![real.clone(), decoy.clone()],
            ..Default::default()
        };
        std::fs::write(
            root.join("bitcoin").join(SETTINGS_FILE_NAME),
            serde_json::to_vec_pretty(&settings).unwrap(),
        )
        .unwrap();

        // 1. active = true, decoy_session_active = true, decoy_cube_id = Some(...)
        //    -> routes to State::Home (NEVER State::DuressActive), and visible cubes
        //    filter to ONLY the Decoy Cube.
        DuressLocalState {
            enrolled: true,
            active: true,
            decoy_cube_id: Some("decoy-1".to_string()),
            decoy_session_active: true,
            ..Default::default()
        }
        .save(&root)
        .unwrap();

        // A restarted process has no cached admission until startup reads the state.
        crate::services::duress::note_decoy_session_ended(&root);
        let (state_decoy, _task) = super::State::new(CoincubeDirectory::new(root.clone()), None);
        assert!(
            matches!(state_decoy, super::State::Home(_)),
            "Stealth Decoy Session must route to State::Home, never State::DuressActive"
        );
        std::fs::write(DuressLocalState::path(&root), b"broken state").unwrap();
        let visible =
            crate::services::duress::decoy::filter_visible_cubes(&root, vec![real, decoy]);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].id, "decoy-1");

        // 2. active = true, decoy_session_active = false -> legacy compatibility:
        //    still routes to State::DuressActive.
        DuressLocalState {
            enrolled: true,
            active: true,
            decoy_cube_id: Some("decoy-1".to_string()),
            decoy_session_active: false,
            ..Default::default()
        }
        .save(&root)
        .unwrap();

        let (state_legacy, _task) = super::State::new(CoincubeDirectory::new(root.clone()), None);
        assert!(
            matches!(state_legacy, super::State::DuressActive(_)),
            "Legacy active duress without decoy_session_active must still route to State::DuressActive"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn activate_decoy_session_hides_real_cubes_without_duress_screen_and_enqueues_connect() {
        use crate::app::settings::{CubeSettings, Settings, SETTINGS_FILE_NAME};
        use crate::chain::ChainId;
        use crate::dir::CoincubeDirectory;
        use crate::services::duress::{cipher::DeviceKey, queue::DuressQueue, DuressLocalState};
        use coincube_core::miniscript::bitcoin;

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-activate-decoy-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bitcoin")).unwrap();

        let mut real = CubeSettings::new("Real Vault".to_string(), ChainId::Bitcoin);
        real.id = "real-cube-1".to_string();
        let mut decoy = CubeSettings::new("Spending".to_string(), ChainId::Bitcoin);
        decoy.id = "decoy-cube-1".to_string();
        let settings = Settings {
            cubes: vec![real.clone(), decoy.clone()],
            ..Default::default()
        };
        std::fs::write(
            root.join("bitcoin").join(SETTINGS_FILE_NAME),
            serde_json::to_vec_pretty(&settings).unwrap(),
        )
        .unwrap();
        let real_seed = root.join("bitcoin").join("mnemonics").join("real-seed.txt");
        touch(&real_seed);

        let key = DeviceKey::load_or_create(&root).unwrap();
        let encrypted_code = key.encrypt("device-code-decoy-test").unwrap();
        DuressLocalState {
            enrolled: true,
            account_id: Some("acct_decoy_1".to_string()),
            duress_code: Some(encrypted_code),
            decoy_cube_id: Some("decoy-cube-1".to_string()),
            // Stale policy from prior enrollment; the newly opened slot is hide-only.
            scrub_real_vaults_on_decoy: true,
            ..Default::default()
        }
        .save(&root)
        .unwrap();

        let datadir = CoincubeDirectory::new(root.clone());
        let pin_entry = crate::pin_entry::PinEntry::new(
            real.clone(),
            root.clone(),
            crate::pin_entry::PinEntrySuccess::LoadApp {
                datadir: datadir.clone(),
                config: crate::app::Config::new(false),
                network: bitcoin::Network::Bitcoin,
                internal_bitcoind: None,
                backup: None,
                wallet_settings: None,
                connect_client: None,
            },
            Some("acct_decoy_1".to_string()),
        );
        let mut tab = super::Tab::new(1, super::State::PinEntry(pin_entry));
        let _session_guard = crate::app::session::test_guard();
        let signer = Box::new(
            coincube_core::signer::MasterSigner::generate(bitcoin::Network::Bitcoin).unwrap(),
        );
        let expected_decoy_fp = signer
            .fingerprint(&coincube_core::miniscript::bitcoin::secp256k1::Secp256k1::signing_only());
        let proof = crate::pin_entry::VerifiedDecoyUnlock::for_test(
            root.clone(),
            real.id.clone(),
            ChainId::Bitcoin,
            "decoy-cube-1".to_string(),
            Some("acct_decoy_1".to_string()),
            crate::services::unlock::DecoyScrubPolicy::Hide,
            signer,
        );

        let _task = tab.update(super::Message::PinEntry(
            crate::pin_entry::Message::DecoyUnlockDetected(proof),
        ));

        // Direct launch from PinEntry stays on the neutral loading spinner (NEVER
        // State::DuressActive and NEVER kicking back to Launcher for a second PIN)
        // while WalletsLoadedAfterUnlock opens the Decoy Cube directly with the
        // unlocked decoy signer already stored in `app::session`.
        assert!(
            matches!(tab.state, super::State::PinEntry(ref p) if p.is_loading()),
            "activate_decoy_session from PinEntry must stay in neutral loading state until Decoy Cube opens directly"
        );
        assert!(
            crate::app::session::unlocked_signer("decoy-cube-1", expected_decoy_fp).is_some(),
            "Decoy Cube's already-decrypted signer must be stored in app::session for direct launch"
        );
        let st = DuressLocalState::load(&root).unwrap();
        assert!(st.active);
        assert!(st.decoy_session_active);
        assert_eq!(st.decoy_cube_id.as_deref(), Some("decoy-cube-1"));
        assert!(!st.wipe_pending);

        // Connect activation POST was durably pre-enqueued.
        let queued = DuressQueue::new(&root).entries().unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].account_id, "acct_decoy_1");

        // Hide-only mode (`scrub_real_vaults_on_decoy == false`) leaves real files intact
        // on disk while hiding them from `filter_visible_cubes`.
        assert!(real_seed.exists());
        let visible =
            crate::services::duress::decoy::filter_visible_cubes(&root, vec![real, decoy]);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].id, "decoy-cube-1");

        crate::app::session::close();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn activate_decoy_session_with_scrub_shreds_real_seed_immediately_and_gates_launch_on_scrub_complete(
    ) {
        use crate::app::settings::{CubeSettings, Settings, SETTINGS_FILE_NAME};
        use crate::chain::ChainId;
        use crate::dir::CoincubeDirectory;
        use crate::services::duress::{journal::WipeJournal, DuressLocalState};
        use coincube_core::miniscript::bitcoin::{self, bip32::Fingerprint};
        use coincube_core::signer::MASTER_SEED_LABEL;

        // The production scrub waits on the process-wide daemon registry.
        // Run just this fixture in a child so other tests' stops cannot
        // exhaust that wait before this fixture checks the launch.
        const CHILD: &str = "COINCUBE_DECOY_SCRUB_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let test_name = "gui::tab::duress_wipe_target_tests::activate_decoy_session_with_scrub_shreds_real_seed_immediately_and_gates_launch_on_scrub_complete";
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test_name, "--nocapture", "--color", "never"])
                .env(CHILD, "1")
                .output()
                .expect("run the isolated Decoy Cube regression");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("test result: ok. 1 passed;"),
                "isolated Decoy Cube regression failed: {}\n{}",
                stdout,
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let _session_guard = crate::app::session::test_guard();
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-activate-decoy-scrub-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bitcoin")).unwrap();

        let real_fp = Fingerprint::from([0x11, 0x22, 0x33, 0x44]);
        let decoy_fp = Fingerprint::from([0xaa, 0xbb, 0xcc, 0xdd]);
        let mut real = CubeSettings::new("Real Vault".to_string(), ChainId::Bitcoin);
        real.id = "real-cube-scrub".to_string();
        real.master_signer_fingerprint = Some(real_fp);
        let mut decoy = CubeSettings::new("Spending".to_string(), ChainId::Bitcoin);
        decoy.id = "decoy-cube-scrub".to_string();
        decoy.master_signer_fingerprint = Some(decoy_fp);
        let settings = Settings {
            cubes: vec![real.clone(), decoy.clone()],
            ..Default::default()
        };
        std::fs::write(
            root.join("bitcoin").join(SETTINGS_FILE_NAME),
            serde_json::to_vec_pretty(&settings).unwrap(),
        )
        .unwrap();

        let real_seed = root.join("bitcoin").join("mnemonics").join(format!(
            "mnemonic-{real_fp}-{MASTER_SEED_LABEL}1700000000-1700000000.txt"
        ));
        let decoy_seed = root.join("bitcoin").join("mnemonics").join(format!(
            "mnemonic-{decoy_fp}-{MASTER_SEED_LABEL}1700000000-1700000000.txt"
        ));
        touch(&real_seed);
        touch(&decoy_seed);

        DuressLocalState {
            enrolled: true,
            decoy_cube_id: Some("decoy-cube-scrub".to_string()),
            // The opened slot carries the new scrub policy.
            scrub_real_vaults_on_decoy: false,
            ..Default::default()
        }
        .save(&root)
        .unwrap();

        let datadir = CoincubeDirectory::new(root.clone());
        let pin_entry = crate::pin_entry::PinEntry::new(
            real.clone(),
            root.clone(),
            crate::pin_entry::PinEntrySuccess::LoadApp {
                datadir: datadir.clone(),
                config: crate::app::Config::new(false),
                network: bitcoin::Network::Bitcoin,
                internal_bitcoind: None,
                backup: None,
                wallet_settings: None,
                connect_client: None,
            },
            None,
        );
        let mut tab = super::Tab::new(1, super::State::PinEntry(pin_entry));
        let signer = Box::new(
            coincube_core::signer::MasterSigner::generate(bitcoin::Network::Bitcoin).unwrap(),
        );
        let expected_decoy_fp = signer
            .fingerprint(&coincube_core::miniscript::bitcoin::secp256k1::Secp256k1::signing_only());
        let proof = crate::pin_entry::VerifiedDecoyUnlock::for_test(
            root.clone(),
            real.id.clone(),
            ChainId::Bitcoin,
            "decoy-cube-scrub".to_string(),
            None,
            crate::services::unlock::DecoyScrubPolicy::Scrub,
            signer,
        );

        // Before the async scrub task completes: intent + WipeJournal are persisted,
        // and Decoy Cube startup is gated behind `DecoyScrubComplete` (so pre-existing
        // Real Cube teardown never races Decoy Cube startup).
        let scrub_task = tab.update(super::Message::PinEntry(
            crate::pin_entry::Message::DecoyUnlockDetected(proof),
        ));
        assert!(
            WipeJournal::new(&root).is_pending(),
            "WipeJournal should be marked when state save succeeded and scrub_real_vaults == true"
        );
        assert!(
            crate::app::session::unlocked_signer("decoy-cube-scrub", expected_decoy_fp).is_none(),
            "Decoy Cube must not launch before selective teardown/scrub completes"
        );
        assert!(
            tab.pending_decoy_signer.is_some(),
            "Decoy signer must stay stashed until DecoyScrubComplete"
        );

        // Execute the returned selective scrub task: Real Cube seed file is scrubbed,
        // Decoy Cube seed file survives, and `Message::DecoyScrubComplete` is emitted.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let emitted: Vec<super::Message> = runtime.block_on(async {
            use iced::futures::StreamExt;
            let mut out = Vec::new();
            if let Some(mut stream) = iced_runtime::task::into_stream(scrub_task) {
                while let Some(action) = stream.next().await {
                    if let iced_runtime::Action::Output(msg) = action {
                        out.push(msg);
                    }
                }
            }
            out
        });
        assert!(
            !real_seed.exists(),
            "Real Cube seed file must be scrubbed during pre-launch selective scrub"
        );
        assert!(
            decoy_seed.exists(),
            "Decoy Cube seed file must be preserved"
        );
        let scrub_done = emitted
            .into_iter()
            .find(|m| matches!(m, super::Message::DecoyScrubComplete { .. }))
            .expect("selective scrub task must emit DecoyScrubComplete");

        // Feed DecoyScrubComplete into Tab: Decoy Cube now launches directly!
        let _open_task = tab.update(scrub_done);
        assert!(
            crate::app::session::unlocked_signer("decoy-cube-scrub", expected_decoy_fp).is_some(),
            "DecoyScrubComplete must open the Decoy Cube directly using the stashed signer"
        );

        crate::app::session::close();
        let _ = std::fs::remove_dir_all(&root);
    }

    fn write_legacy_decoy_slot(
        root: &std::path::Path,
    ) -> (
        crate::app::settings::CubeSettings,
        zeroize::Zeroizing<String>,
    ) {
        use crate::app::settings::CubeSettings;
        use crate::chain::ChainId;
        use crate::services::unlock;

        let mut real = CubeSettings::new("Real".into(), ChainId::Bitcoin);
        let slot = unlock::marker::new_file_name(real.created_at);
        let pin = zeroize::Zeroizing::new(format!("{:06}", rand::random::<u32>() % 1_000_000));
        // The original CCDC1 wire format contains only an ID and BIP-39 entropy.
        let mut payload = zeroize::Zeroizing::new(b"CCDC1\0\x05decoy\x10".to_vec());
        payload.extend_from_slice(&rand::random::<[u8; 16]>());
        let blob = coincube_core::seed_crypt::encrypt(&payload, &pin, &real.id, None).unwrap();
        let folder = unlock::seed_folder(root, ChainId::Bitcoin);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join(&slot), blob).unwrap();
        real.duress_slot_file = Some(slot);
        (real, pin)
    }

    fn open_legacy_decoy_slot(
        root: &std::path::Path,
        real: &crate::app::settings::CubeSettings,
        pin: &str,
    ) -> (String, super::DecoyScrubPolicy) {
        use crate::services::unlock::{self, PinOutcome};

        let loc = unlock::CubeLocation::new(root, real);
        let PinOutcome::DecoyUnlock {
            decoy_cube_id,
            scrub,
            ..
        } = unlock::unlock_blocking(&loc, pin).unwrap()
        else {
            panic!("expected an opened legacy Decoy slot");
        };
        (decoy_cube_id, scrub)
    }

    #[test]
    fn legacy_decoy_slot_retries_unreadable_policy_at_activation() {
        use crate::services::duress::{journal::WipeJournal, DuressLocalState, DURESS_STATE_FILE};
        use crate::services::unlock::DecoyScrubPolicy;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let (real, pin) = write_legacy_decoy_slot(root);
        std::fs::write(root.join(DURESS_STATE_FILE), b"unreadable enrollment").unwrap();
        let (decoy_cube_id, scrub) = open_legacy_decoy_slot(root, &real, &pin);
        assert_eq!(scrub, DecoyScrubPolicy::LegacyEnrollment);
        DuressLocalState {
            enrolled: true,
            decoy_cube_id: Some(decoy_cube_id.clone()),
            scrub_real_vaults_on_decoy: true,
            ..Default::default()
        }
        .save(root)
        .unwrap();

        let intent = super::persist_decoy_activation_intent(root, &decoy_cube_id, None, scrub);
        assert!(intent.scrub_real_vaults);
        assert!(intent.state_saved);
        let saved = DuressLocalState::load(root).unwrap();
        assert!(saved.scrub_real_vaults_on_decoy && saved.wipe_pending);
        assert!(WipeJournal::new(root).is_pending());
        crate::services::duress::note_decoy_session_ended(root);
    }

    #[test]
    fn legacy_decoy_proof_cannot_borrow_staged_or_committed_scrub_policy() {
        use crate::services::duress::{
            commit_slot_enrollment, journal::WipeJournal, DuressLocalState, DURESS_STATE_FILE,
        };
        use crate::services::unlock::DecoyScrubPolicy;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let (real, pin) = write_legacy_decoy_slot(root);
        std::fs::write(root.join(DURESS_STATE_FILE), b"unreadable enrollment").unwrap();
        let (decoy_id, unresolved) = open_legacy_decoy_slot(root, &real, &pin);

        let mut st = DuressLocalState {
            enrolled: true,
            decoy_cube_id: Some(decoy_id.clone()),
            scrub_real_vaults_on_decoy: true,
            ..Default::default()
        };
        st.save(root).unwrap();
        let (_, previously_readable) = open_legacy_decoy_slot(root, &real, &pin);
        assert_eq!(unresolved, DecoyScrubPolicy::LegacyEnrollment);
        assert_eq!(previously_readable, DecoyScrubPolicy::LegacyEnrollment);

        let generation = uuid::Uuid::new_v4();
        st.slot_enrollment = Some(generation);
        for committed in [false, true] {
            // Final state can be on disk before its commit witness is published.
            if committed {
                commit_slot_enrollment(root, generation).unwrap();
            }
            st.save(root).unwrap();
            let (_, current) = open_legacy_decoy_slot(root, &real, &pin);
            assert_eq!(current, DecoyScrubPolicy::Hide);

            for delayed in [unresolved, previously_readable] {
                st.save(root).unwrap();
                let intent = super::persist_decoy_activation_intent(root, &decoy_id, None, delayed);
                assert!(!intent.scrub_real_vaults);
                assert!(intent.state_saved);
                assert!(!DuressLocalState::load(root).unwrap().wipe_pending);
                assert!(!WipeJournal::new(root).is_pending());
            }
        }
        crate::services::duress::note_decoy_session_ended(root);
    }

    #[test]
    fn delayed_scrub_proofs_cannot_outlive_or_anticipate_enrollment_commit() {
        use crate::app::settings::CubeSettings;
        use crate::chain::ChainId;
        use crate::services::duress::{
            commit_slot_enrollment, journal::WipeJournal, DURESS_STATE_FILE,
        };
        use crate::services::unlock::{self, DecoyScrubPolicy, PinOutcome};
        use coincube_core::{miniscript::bitcoin::Network, signer::MasterSigner};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut real = CubeSettings::new("Real".into(), ChainId::Bitcoin);
        let slot = unlock::marker::new_file_name(real.created_at);
        let pin = zeroize::Zeroizing::new(format!("{:06}", rand::random::<u32>() % 1_000_000));
        let generation = uuid::Uuid::new_v4();
        let signer = MasterSigner::generate(Network::Bitcoin).unwrap();
        unlock::marker::write_decoy_slot(
            root,
            ChainId::Bitcoin,
            &real.id,
            &slot,
            &pin,
            None,
            "decoy",
            &signer.mnemonic_str(),
            Some(generation),
        )
        .unwrap();
        real.duress_slot_file = Some(slot);
        let loc = unlock::CubeLocation::new(root, &real);
        let classify = || {
            let PinOutcome::DecoyUnlock { scrub, .. } =
                unlock::unlock_blocking(&loc, &pin).unwrap()
            else {
                panic!("expected a verified Decoy unlock");
            };
            scrub
        };
        let staged = classify();
        assert_eq!(staged, DecoyScrubPolicy::Hide);
        commit_slot_enrollment(root, generation).unwrap();
        let committed = classify();
        assert_eq!(committed, DecoyScrubPolicy::CommittedScrub(generation));

        let path = root.join(DURESS_STATE_FILE);
        std::fs::write(&path, b"unreadable enrollment").unwrap();
        let activate = |policy| super::persist_decoy_activation_intent(root, "decoy", None, policy);
        assert!(!activate(staged).scrub_real_vaults);
        let current = activate(committed);
        assert!(current.scrub_real_vaults && !current.state_saved);

        commit_slot_enrollment(root, uuid::Uuid::new_v4()).unwrap();
        let retired = activate(committed);
        assert!(!retired.scrub_real_vaults && !retired.state_saved);
        assert_eq!(std::fs::read(path).unwrap(), b"unreadable enrollment");
        assert!(!WipeJournal::new(root).is_pending());
        crate::services::duress::note_decoy_session_ended(root);
    }

    #[test]
    fn unreadable_activation_state_keeps_slot_policy_and_only_in_memory_cover() {
        use crate::services::duress::{
            admitted_decoy_cube_id, journal::WipeJournal, DURESS_STATE_FILE,
        };
        use crate::services::unlock::DecoyScrubPolicy;

        for (policy, expected_scrub) in [
            (DecoyScrubPolicy::Scrub, true),
            (DecoyScrubPolicy::Hide, false),
            (DecoyScrubPolicy::LegacyEnrollment, false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let path = root.join(DURESS_STATE_FILE);
            std::fs::write(&path, b"unreadable enrollment").unwrap();
            let intent = super::persist_decoy_activation_intent(root, "decoy", None, policy);

            assert_eq!(intent.scrub_real_vaults, expected_scrub);
            assert!(!intent.state_saved);
            assert!(intent.extra_known_cube_ids.is_empty());
            assert_eq!(admitted_decoy_cube_id(root).as_deref(), Some("decoy"));
            assert_eq!(std::fs::read(path).unwrap(), b"unreadable enrollment");
            assert!(!WipeJournal::new(root).is_pending());
            crate::services::duress::note_decoy_session_ended(root);
        }
    }

    #[test]
    fn persist_decoy_activation_intent_skips_wipe_journal_when_state_save_fails() {
        use crate::services::duress::{journal::WipeJournal, DURESS_STATE_FILE};

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-decoy-intent-save-fail-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        // Readable state that enables selective scrub, so the journal branch
        // would run if it stopped checking `state_saved`. Only the save fails.
        crate::services::duress::DuressLocalState {
            enrolled: true,
            decoy_cube_id: Some("decoy-safe".to_string()),
            scrub_real_vaults_on_decoy: true,
            ..Default::default()
        }
        .save(&root)
        .unwrap();
        crate::services::duress::save_failure_seam::fail_saves(&root, true);

        // Without durable `decoy_session_active = true`, writing `WipeJournal`
        // would cause relaunch to wipe the Decoy Cube via `complete_pending_wipe`.
        let intent = super::persist_decoy_activation_intent(
            &root,
            "decoy-safe",
            None,
            super::DecoyScrubPolicy::Scrub,
        );
        crate::services::duress::save_failure_seam::fail_saves(&root, false);
        assert!(intent.scrub_real_vaults, "the saved scrub policy was read");
        assert!(!intent.state_saved);
        assert!(
            !WipeJournal::new(&root).is_pending(),
            "WipeJournal must NOT be written when DuressLocalState::save failed"
        );
        assert!(root.join(DURESS_STATE_FILE).is_file());

        crate::services::duress::note_decoy_session_ended(&root);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn silent_decoy_clear_waits_for_empty_queue_then_clears_decoy_session() {
        use crate::dir::CoincubeDirectory;
        use crate::services::duress::{
            cipher::DeviceKey, queue::DuressQueue, DuressLocalState, PendingActivation,
        };
        use coincube_core::miniscript::bitcoin;
        use iced::futures::StreamExt;

        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "coincube-silent-decoy-clear-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let key = DeviceKey::load_or_create(&root).unwrap();
        let encrypted_code = key.encrypt("device-code-clear").unwrap();
        DuressLocalState {
            enrolled: true,
            active: true,
            account_id: Some("acct_clear".to_string()),
            duress_code: Some(encrypted_code.clone()),
            decoy_cube_id: Some("decoy-1".to_string()),
            decoy_session_active: true,
            scrub_real_vaults_on_decoy: false,
            ..Default::default()
        }
        .save(&root)
        .unwrap();

        let queue = DuressQueue::new(&root);
        queue
            .enqueue(PendingActivation {
                account_id: "acct_clear".to_string(),
                duress_code: encrypted_code,
                enqueued_at: chrono::Utc::now(),
                attempts: 0,
            })
            .unwrap();

        let datadir = CoincubeDirectory::new(root.clone());
        let (home, _) = crate::home::Home::new(datadir.clone(), Some(bitcoin::Network::Bitcoin));
        let mut tab = super::Tab::new(1, super::State::Home(home));

        // While activation POST is still queued, Some(false) must NOT clear decoy session!
        let _ = tab.update(super::Message::SilentDecoyDuressChecked(
            datadir.clone(),
            super::SilentDecoyCheck::new(&DuressLocalState::load(&root).unwrap()),
            Some(false),
        ));
        let st_still = DuressLocalState::load(&root).unwrap();
        assert!(
            st_still.active && st_still.decoy_session_active,
            "must stay in decoy session while activation POST is still queued"
        );

        // Once queue is drained, Some(false) silently clears active + decoy_session_active
        // and emits `home::ViewMessage::Check` so hidden Real Cubes reappear immediately.
        queue.clear().unwrap();
        let stale = super::SilentDecoyCheck::new(&DuressLocalState::load(&root).unwrap());
        // The activation arrived after the status observation. Its worker
        // has not touched the state file yet.
        crate::services::duress::remote_lock_arrived(&root);
        let _ = tab.update(super::Message::SilentDecoyDuressChecked(
            datadir.clone(),
            stale,
            Some(false),
        ));
        assert!(DuressLocalState::load(&root).unwrap().decoy_session_active);
        let refresh_task = tab.update(super::Message::SilentDecoyDuressChecked(
            datadir,
            super::SilentDecoyCheck::new(&DuressLocalState::load(&root).unwrap()),
            Some(false),
        ));
        let st_cleared = DuressLocalState::load(&root).unwrap();
        assert!(!st_cleared.active);
        assert!(!st_cleared.decoy_session_active);
        assert_eq!(st_cleared.decoy_cube_id.as_deref(), Some("decoy-1"));

        let emitted: Vec<super::Message> = iced::futures::executor::block_on(async {
            let mut out = Vec::new();
            if let Some(mut stream) = iced_runtime::task::into_stream(refresh_task) {
                while let Some(action) = stream.next().await {
                    if let iced_runtime::Action::Output(msg) = action {
                        out.push(msg);
                    }
                }
            }
            out
        });
        assert!(
            emitted.iter().any(|m| matches!(
                m,
                super::Message::Launch(crate::home::Message::View(crate::home::ViewMessage::Check))
            )),
            "clearing decoy lock while on State::Home must trigger Home refresh immediately"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod migration_warning_tests {
    use super::*;

    /// A state that is not `App` — the shape the warning has to survive.
    ///
    /// The datadir gets its own directory rather than the shared temp root:
    /// `Home::new` only reads, but handing any code a datadir that *is*
    /// `$TMPDIR` is how a later change starts writing into every other test's
    /// scratch space.
    fn non_app_tab() -> Tab {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "coincube-tab-migration-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).expect("create test datadir");
        let (home, _) = Home::new(CoincubeDirectory::new(dir), None);
        Tab::new(1, State::Home(home))
    }

    // ── The Cube open gate (BTCB2 plan PR 2, dormant slice) ─────────────────

    /// Drive `home::Message::Run` for `cube` found under `found_in` and report
    /// where the tab ended up plus the home error, if it stayed home.
    fn open_from_home(
        cube: app::settings::CubeSettings,
        found_in: crate::chain::ChainId,
    ) -> (&'static str, Option<String>) {
        let mut tab = non_app_tab();
        let datadir = match &tab.state {
            State::Home(home) => home.datadir_path.clone(),
            _ => unreachable!(),
        };
        let _ = tab.update(Message::Launch(home::Message::Run(
            datadir,
            app::config::Config::new(false),
            found_in,
            cube,
        )));
        match &tab.state {
            State::Home(home) => ("Home", home.error().map(|e| e.to_string())),
            State::PinEntry(_) => ("PinEntry", None),
            State::PasskeyUnlock(_) => ("PasskeyUnlock", None),
            State::Loader(_) => ("Loader", None),
            State::App(_) => ("App", None),
            _ => ("other", None),
        }
    }

    #[test]
    fn refused_home_open_discards_any_prior_floor_snapshot() {
        let mut tab = non_app_tab();
        tab.unlock_floor = Some(home::LauncherSceneContext {
            selected: home::CubeCatalogKey {
                chain: crate::chain::ChainId::Bitcoin,
                cube_id: "prior".into(),
            },
            page: 0,
            selected_slot: 0,
            connect: String::new(),
            wallets: "Not yet known".into(),
            peers: Vec::new(),
            pages: 1,
            chrome: Default::default(),
        });
        let datadir = match &tab.state {
            State::Home(home) => home.datadir_path.clone(),
            _ => unreachable!(),
        };
        let cube = cube_on(crate::chain::ChainId::Bitcoin);
        drop(tab.update(Message::Launch(home::Message::Run(
            datadir,
            app::config::Config::new(false),
            crate::chain::ChainId::Signet,
            cube,
        ))));
        assert!(matches!(tab.state, State::Home(_)));
        assert!(tab.unlock_floor.is_none());
        assert!(tab.unlock_motion.is_none());
    }

    fn cube_on(chain: crate::chain::ChainId) -> app::settings::CubeSettings {
        let mut cube = app::settings::CubeSettings::new("Cube".to_string(), chain);
        // Predates the creation-backup gate, so that gate never interferes
        // with what these tests are about.
        cube.created_at = 0;
        cube
    }

    /// A persisted Bitcoin Blake2b Cube is refused at the open gate: the tab
    /// stays on Home, and no unlock screen — the step that resolves the Cube
    /// signer and reads seed files — is ever built. The fork route is admitted
    /// only through an authenticated Connect account whose feature flag is
    /// on; this fixture has neither, so the refusal names the account gate
    /// (the same reason `home::a_dormant_chain_record_in_its_own_directory_is_refused_for_the_runtime`
    /// pins), not the generic dormant-runtime copy.
    #[test]
    fn a_blake2b_cube_is_refused_before_any_unlock_screen() {
        for chain in [
            crate::chain::ChainId::BitcoinBlake2b,
            crate::chain::ChainId::BitcoinBlake2bTestnet4,
        ] {
            let (state, error) = open_from_home(cube_on(chain), chain);
            assert_eq!(state, "Home", "{:?}", chain);
            assert_eq!(
                error.as_deref(),
                Some("Bitcoin Blake2b is unavailable. Enable its beta preference in App preferences and verify feature availability."),
                "{:?}",
                chain
            );
        }
    }

    /// The gate is not "is this Bitcoin": a Bitcoin-family Cube still goes to
    /// its unlock screen (the PIN keypad here — the fixture has no seed file,
    /// which is a later, different refusal).
    #[test]
    fn a_bitcoin_family_cube_still_reaches_its_unlock_screen() {
        let (state, error) = open_from_home(
            cube_on(crate::chain::ChainId::Signet),
            crate::chain::ChainId::Signet,
        );
        assert_eq!(state, "PinEntry");
        assert_eq!(error, None);
    }

    /// Opening a passkey Cube from the Launcher raises the system prompt by
    /// itself: the open task carries `Begin`, so the user is not left on a
    /// face whose only job is to be pressed again. The task is inspected, not
    /// run, so no real prompt is raised here.
    /// macOS 14 (no passkey API, stubbed here): a passkey Cube is refused at
    /// both open guards with `PasskeyError::PlatformUnsupported`'s copy, and
    /// never reaches the passkey screen, its ceremony or a PRF call.
    #[test]
    fn passkey_cube_open_is_refused_with_platform_unsupported_without_passkey_api() {
        let _platform = crate::feature_flags::test_override::passkey_platform(false);
        let expected = crate::services::passkey::PasskeyError::PlatformUnsupported.user_message();
        let cube =
            cube_on(crate::chain::ChainId::Signet).with_passkey(app::settings::PasskeyMetadata {
                credential_id: "Y3JlZC1pZA==".to_string(),
                rp_id: "coincube.io".to_string(),
                created_at: 1_786_122_245,
                label: None,
            });

        // The admission guard GUI runs before it leaves the Launcher.
        let tab = non_app_tab();
        let datadir = match &tab.state {
            State::Home(home) => home.datadir_path.clone(),
            _ => unreachable!(),
        };
        assert_eq!(
            tab.validate_home_exit(&home::Message::Run(
                datadir,
                app::config::Config::new(false),
                crate::chain::ChainId::Signet,
                cube.clone(),
            )),
            Err(expected.clone())
        );

        // The open path itself.
        let (state, error) = open_from_home(cube.clone(), crate::chain::ChainId::Signet);
        assert_eq!(state, "Home", "no passkey unlock screen on macOS 14");
        assert_eq!(error, Some(expected));

        // A PIN Cube on the same Mac is untouched.
        let (state, error) = open_from_home(
            cube_on(crate::chain::ChainId::Signet),
            crate::chain::ChainId::Signet,
        );
        assert_eq!(state, "PinEntry");
        assert_eq!(error, None);
    }

    #[test]
    fn a_launcher_opened_passkey_cube_raises_its_prompt_at_once() {
        use iced_runtime::futures::futures::StreamExt;

        // A Mac with the passkey API; the behaviour this test pins is unchanged.
        let _platform = crate::feature_flags::test_override::passkey_platform(true);
        let cube =
            cube_on(crate::chain::ChainId::Signet).with_passkey(app::settings::PasskeyMetadata {
                credential_id: "Y3JlZC1pZA==".to_string(),
                rp_id: "coincube.io".to_string(),
                created_at: 1_786_122_245,
                label: None,
            });
        let mut tab = non_app_tab();
        let datadir = match &tab.state {
            State::Home(home) => home.datadir_path.clone(),
            _ => unreachable!(),
        };
        let task = tab.update(Message::Launch(home::Message::Run(
            datadir,
            app::config::Config::new(false),
            crate::chain::ChainId::Signet,
            cube,
        )));

        if !crate::feature_flags::PASSKEY_ENABLED {
            // The open path refuses passkey Cubes in this build; that refusal
            // has its own copy and is not what this test is about.
            assert!(matches!(tab.state, State::Home(_)));
            return;
        }
        assert!(matches!(tab.state, State::PasskeyUnlock(_)));
        let actions = iced_runtime::futures::futures::executor::block_on(
            iced_runtime::task::into_stream(task)
                .expect("the open returns a task")
                .collect::<Vec<_>>(),
        );
        assert!(
            actions.iter().any(|action| matches!(
                action,
                iced_runtime::Action::Output(Message::PasskeyUnlock(
                    crate::passkey_unlock::Message::Begin
                ))
            )),
            "the passkey prompt must start without a second press"
        );
    }

    /// Directory identity must agree with the persisted settings before any
    /// projection to `bitcoin::Network`: a Cube whose file says BTCB2 but was
    /// read from `bitcoin/` (or the reverse) is refused — not opened as
    /// whichever of the two the caller happened to hold.
    #[test]
    fn a_cube_found_in_the_wrong_chain_directory_is_refused() {
        let cases = [
            (
                crate::chain::ChainId::BitcoinBlake2b,
                crate::chain::ChainId::Bitcoin,
            ),
            (
                crate::chain::ChainId::Bitcoin,
                crate::chain::ChainId::BitcoinBlake2b,
            ),
            (
                crate::chain::ChainId::Testnet4,
                crate::chain::ChainId::BitcoinBlake2bTestnet4,
            ),
            (
                crate::chain::ChainId::Signet,
                crate::chain::ChainId::Testnet,
            ),
        ];
        for (persisted, found_in) in cases {
            let (state, error) = open_from_home(cube_on(persisted), found_in);
            assert_eq!(state, "Home", "{:?} in {:?}", persisted, found_in);
            let error = error.expect("an error is shown");
            assert!(error.contains(persisted.label()), "{}", error);
            assert!(error.contains(found_in.label()), "{}", error);
            assert!(!error.contains(crate::chain::BTCB2_DORMANT_REASON));
        }
    }

    /// Flushing while the tab is still loading would hand the toast to a state
    /// that drops `Message::Run` on the floor, which is how "your seed files
    /// were not upgraded" went silent for every Cube that routed through
    /// `Loader` or `Login`.
    #[test]
    fn the_warning_is_held_while_no_state_can_show_it() {
        let mut tab = non_app_tab();
        tab.pending_unlock_warnings = vec!["seed files were not upgraded".to_string()];

        let _ = tab.flush_migration_warning();

        assert_eq!(
            tab.pending_unlock_warnings,
            vec!["seed files were not upgraded".to_string()],
            "the warning was consumed by a state that cannot display it"
        );
    }

    /// The duress-off notice is cleared on disk only by the `App` that shows
    /// it. A tab still loading holds the toast in memory, and a Cancel or
    /// close from there must leave the next unlock to say it.
    #[test]
    fn the_duress_notice_stays_on_disk_until_the_app_shows_it() {
        let root = std::env::temp_dir().join(format!("duress-notice-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        crate::services::duress::DuressLocalState {
            migration_disarm_notice: true,
            ..Default::default()
        }
        .save(&root)
        .unwrap();
        let mut tab = non_app_tab();
        tab.pending_unlock_warnings = vec![DURESS_DISARM_NOTICE.to_string()];
        tab.pending_duress_notice = Some(root.clone());

        let _ = tab.flush_migration_warning();

        assert_eq!(tab.pending_duress_notice.as_ref(), Some(&root));
        assert_eq!(
            duress_disarm_notice(&root).as_deref(),
            Some(DURESS_DISARM_NOTICE)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Nothing pending must not manufacture a toast.
    #[test]
    fn flushing_without_a_warning_keeps_it_empty() {
        let mut tab = non_app_tab();
        let _ = tab.flush_migration_warning();
        assert!(tab.pending_unlock_warnings.is_empty());
    }

    /// Two independent things can fail in one unlock — a seed-file migration
    /// and the Connect encryption-key derivation. Neither may swallow the
    /// other: the queue was widened from a single slot precisely so the
    /// second one cannot go silent.
    #[test]
    fn both_unlock_warnings_are_held_together() {
        let mut tab = non_app_tab();
        tab.pending_unlock_warnings = vec![
            "seed files were not upgraded".to_string(),
            "couldn't prepare its Connect encryption key".to_string(),
        ];

        let _ = tab.flush_migration_warning();

        assert_eq!(
            tab.pending_unlock_warnings.len(),
            2,
            "a non-App state must hold every warning, not just the first"
        );
    }
}

#[cfg(test)]
mod find_or_create_cube_tests {
    //! Regression tests for the Recovery-Kit restore bug: recovering a
    //! deleted Cube must reuse the deleted Cube's *original* UUID so the
    //! Connect `register_cube` call (idempotent on UUID) reactivates it
    //! rather than minting a brand-new Cube (which left the original still
    //! listed as recoverable and let the flow be repeated indefinitely).
    use super::*;
    use app::settings::WalletId;
    use coincube_core::miniscript::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
    use coincube_core::miniscript::bitcoin::secp256k1::Secp256k1;
    use coincube_core::wallet_descriptor::ImportedWalletDescriptor;
    use std::str::FromStr;

    fn imported_restore_blob(seed_byte: u8) -> crate::services::recovery::ImportedDescriptorBlob {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(bitcoin::Network::Bitcoin, &[seed_byte; 32]).unwrap();
        let path = DerivationPath::from_str("m/84h/0h/0h").unwrap();
        let account = master.derive_priv(&secp, &path).unwrap();
        let xpub = Xpub::from_priv(&secp, &account);
        let key = format!("[{}/84h/0h/0h]{xpub}", master.fingerprint(&secp));
        let descriptor = ImportedWalletDescriptor::parse(
            &format!("wpkh({key}/0/*)"),
            Some(&format!("wpkh({key}/1/*)")),
            crate::chain::ChainId::Bitcoin,
        )
        .unwrap();
        crate::services::recovery::ImportedDescriptorBlob::new(
            ORIG_UUID.to_string(),
            crate::chain::ChainId::Bitcoin,
            crate::services::recovery::ImportedDescriptorBlobWallet {
                name: "My imported wallet".into(),
                descriptor,
                birthday: 0,
                initial_lookahead: 20,
                receive_index: 7,
                change_index: 3,
            },
        )
        .unwrap()
    }

    #[tokio::test]
    async fn imported_cube_resolves_its_normal_local_wallet_row() {
        let root_path =
            std::env::temp_dir().join(format!("imported-wallet-open-{}", uuid::Uuid::new_v4()));
        let root = CoincubeDirectory::new(root_path.clone());
        let network = root.network_directory(crate::chain::ChainId::Bitcoin);
        let blob = imported_restore_blob(31);
        let attachment = app::settings::ImportedWalletAttachment::new(
            blob.wallet.descriptor.clone(),
            crate::chain::ChainId::Bitcoin,
            blob.wallet.birthday,
            blob.wallet.initial_lookahead,
        )
        .unwrap();
        let mut cube =
            app::settings::CubeSettings::new("Imported".into(), crate::chain::ChainId::Bitcoin);
        cube.id = ORIG_UUID.into();
        cube.bitcoin_import = Some(Box::new(app::settings::BitcoinImport {
            operation_id: uuid::Uuid::new_v4(),
            stage: app::settings::BitcoinImportStage::Syncing {
                wallet: attachment.clone(),
            },
            last_error: None,
        }));
        let wallet = app::settings::WalletSettings {
            name: "Imported".into(),
            alias: None,
            descriptor_checksum: attachment.wallet_id.descriptor_checksum.clone(),
            pinned_at: None,
            keys: Vec::new(),
            hardware_wallets: Vec::new(),
            start_internal_bitcoind: Some(false),
            pending_rescan: None,
            keychain_keys_recorded: false,
        };
        update_settings_file(&network, |_| {
            Some(app::settings::Settings {
                cubes: vec![cube.clone()],
                wallets: vec![wallet.clone()],
                ..Default::default()
            })
        })
        .await
        .unwrap();

        assert_eq!(
            bitcoin_wallet_settings_for_cube(&root, crate::chain::ChainId::Bitcoin, &cube)
                .unwrap()
                .wallet_id(),
            attachment.wallet_id
        );
        assert!(
            bitcoin_wallet_settings_for_cube(&root, crate::chain::ChainId::Signet, &cube).is_none()
        );
        let mut pending = cube.clone();
        pending.bitcoin_import.as_mut().unwrap().stage =
            app::settings::BitcoinImportStage::PendingSource;
        assert!(
            bitcoin_wallet_settings_for_cube(&root, crate::chain::ChainId::Bitcoin, &pending)
                .is_none()
        );
        std::fs::remove_dir_all(root_path).unwrap();
    }

    #[tokio::test]
    async fn imported_restore_retries_exact_attached_cube_without_replacing_it() {
        let nd = temp_network_dir("imported-retry");
        let blob = imported_restore_blob(19);
        let attachment = app::settings::ImportedWalletAttachment::new(
            blob.wallet.descriptor.clone(),
            crate::chain::ChainId::Bitcoin,
            blob.wallet.birthday,
            blob.wallet.initial_lookahead,
        )
        .unwrap();
        let fp = bitcoin::bip32::Fingerprint::from([1, 2, 3, 4]);
        let seed = RestoreCubeSeed {
            pin: zeroize::Zeroizing::new("246810".to_string()),
            master_signer_fingerprint: fp,
            passkey: None,
            seed_backed_up: false,
        };
        let mut cube = app::settings::CubeSettings::new(
            "Restored".to_string(),
            crate::chain::ChainId::Bitcoin,
        )
        .with_master_signer(fp);
        cube.id = ORIG_UUID.to_string();
        cube.bitcoin_import = Some(Box::new(app::settings::BitcoinImport {
            operation_id: uuid::Uuid::new_v4(),
            stage: app::settings::BitcoinImportStage::Syncing { wallet: attachment },
            last_error: None,
        }));
        update_settings_file(&nd, |_| {
            Some(app::settings::Settings {
                cubes: vec![cube.clone()],
                ..Default::default()
            })
        })
        .await
        .unwrap();

        let returned = find_or_create_cube_for_imported_restore(
            &nd,
            None,
            &None,
            crate::chain::ChainId::Bitcoin,
            None,
            Some(RestoreCubeIdentity {
                uuid: ORIG_UUID.to_string(),
                name: "Restored".into(),
            }),
            Some(&seed),
            &blob,
        )
        .await
        .expect("exact published attachment may resume");
        assert_eq!(returned.id, ORIG_UUID);
        assert_eq!(reload(&nd).cubes.len(), 1);

        let different_blob = imported_restore_blob(20);
        let mismatch = find_or_create_cube_for_imported_restore(
            &nd,
            None,
            &None,
            crate::chain::ChainId::Bitcoin,
            None,
            Some(RestoreCubeIdentity {
                uuid: ORIG_UUID.to_string(),
                name: "Restored".into(),
            }),
            Some(&seed),
            &different_blob,
        )
        .await
        .expect_err("another imported wallet must not reuse the Cube");
        assert!(mismatch.contains("different or unfinished"));

        let wrong_seed = RestoreCubeSeed {
            pin: zeroize::Zeroizing::new("246810".to_string()),
            master_signer_fingerprint: bitcoin::bip32::Fingerprint::from([9, 9, 9, 9]),
            passkey: None,
            seed_backed_up: false,
        };
        let mismatch = find_or_create_cube_for_imported_restore(
            &nd,
            None,
            &None,
            crate::chain::ChainId::Bitcoin,
            None,
            Some(RestoreCubeIdentity {
                uuid: ORIG_UUID.to_string(),
                name: "Restored".into(),
            }),
            Some(&wrong_seed),
            &blob,
        )
        .await
        .expect_err("another Cube seed must not reuse the attachment");
        assert!(mismatch.contains("different or unfinished"));

        let returned = find_or_create_cube_for_imported_restore(
            &nd,
            None,
            &None,
            crate::chain::ChainId::Bitcoin,
            Some(ORIG_UUID.to_string()),
            None,
            None,
            &blob,
        )
        .await
        .expect("descriptor-only restore may resume its exact Cube");
        assert_eq!(returned.id, ORIG_UUID);
    }

    #[tokio::test]
    async fn fork_install_save_preserves_updates_after_its_snapshot() {
        let root = std::env::temp_dir().join(format!("fork-save-{}", uuid::Uuid::new_v4()));
        let dir = CoincubeDirectory::new(root.clone())
            .network_directory(crate::chain::ChainId::BitcoinBlake2b);
        let existing =
            app::settings::CubeSettings::new("other".into(), crate::chain::ChainId::BitcoinBlake2b);
        update_settings_file(&dir, |mut settings| {
            settings.cubes.push(existing);
            Some(settings)
        })
        .await
        .unwrap();
        let new_cube = app::settings::CubeSettings::new(
            "installed".into(),
            crate::chain::ChainId::BitcoinBlake2b,
        );
        save_cube_settings(
            &dir,
            new_cube.clone(),
            crate::chain::ChainId::BitcoinBlake2b,
            app::settings::Settings {
                cubes: vec![new_cube.clone()],
                ..Default::default()
            },
            app::settings::Settings::default(),
        )
        .await
        .unwrap();
        let saved = reload(&dir);
        assert_eq!(saved.cubes.len(), 2);
        assert_eq!(saved.cubes[0].name, "other");
        assert_eq!(saved.cubes[1].name, "installed");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn fork_existing_attachment_empty_reuse_and_duplicate_reconciliation_persist() {
        let chain = crate::chain::ChainId::BitcoinBlake2b;
        for mode in ["originating", "empty", "restore_duplicate"] {
            let root = std::env::temp_dir().join(format!("fork-attach-{}", uuid::Uuid::new_v4()));
            let dir = CoincubeDirectory::new(root.clone()).network_directory(chain);
            let target = app::settings::CubeSettings::new("target".into(), chain);
            let target_id = target.id.clone();
            let mut snapshot = app::settings::Settings {
                cubes: vec![target],
                ..Default::default()
            };
            if mode == "restore_duplicate" {
                snapshot.cubes.push(
                    app::settings::CubeSettings::new("duplicate".into(), chain)
                        .with_vault(vault_identity()),
                );
            }
            update_settings_file(&dir, |_| Some(snapshot))
                .await
                .unwrap();
            let result = find_or_create_cube(
                &dir,
                Some(&vault_identity()),
                &None,
                chain,
                (mode == "originating").then(|| target_id.clone()),
                (mode == "restore_duplicate").then(|| RestoreCubeIdentity {
                    uuid: target_id.clone(),
                    name: "target".into(),
                }),
                None,
            )
            .await
            .unwrap();
            assert_eq!(result.id, target_id);
            let saved = reload(&dir);
            assert_eq!(saved.cubes.len(), 1);
            assert_eq!(saved.cubes[0].id, target_id);
            assert_eq!(
                saved.cubes[0].vault_wallet_id,
                Some(vault_identity().wallet_id)
            );
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[tokio::test]
    async fn fork_delta_preserves_unrelated_edits_and_refuses_changed_target_without_write() {
        let chain = crate::chain::ChainId::BitcoinBlake2b;
        for conflicting in [false, true] {
            let root = std::env::temp_dir().join(format!("fork-conflict-{}", uuid::Uuid::new_v4()));
            let dir = CoincubeDirectory::new(root.clone()).network_directory(chain);
            let target = app::settings::CubeSettings::new("target".into(), chain);
            let other = app::settings::CubeSettings::new("other".into(), chain);
            let expected = app::settings::Settings {
                cubes: vec![target.clone(), other],
                ..Default::default()
            };
            let mut desired = expected.clone();
            desired.cubes[0].set_vault(vault_identity());
            let mut latest = expected.clone();
            latest.cubes[usize::from(!conflicting)].name = "concurrent edit".into();
            update_settings_file(&dir, |_| Some(latest)).await.unwrap();
            let before = std::fs::read(dir.path().join("settings.json")).unwrap();
            let result =
                save_cube_settings(&dir, desired.cubes[0].clone(), chain, desired, expected).await;
            if conflicting {
                assert!(result.is_err());
                assert_eq!(
                    std::fs::read(dir.path().join("settings.json")).unwrap(),
                    before
                );
            } else {
                result.unwrap();
                let saved = reload(&dir);
                assert_eq!(
                    saved.cubes[0].vault_wallet_id,
                    Some(vault_identity().wallet_id)
                );
                assert_eq!(saved.cubes[1].name, "concurrent edit");
            }
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    /// Same hazard as `cleared_pending_rescan`: `update_settings_file` deletes
    /// `settings.json` when its updater returns `None`, so a Cube id that
    /// matches nothing must leave the settings alone rather than wipe every
    /// Cube on the network.
    #[test]
    fn recording_a_kit_for_an_unknown_cube_changes_nothing() {
        let cube = |id: &str, backed_up: bool| {
            let mut c = app::settings::CubeSettings::new_with_raw_id(
                id.to_string(),
                format!("Cube {}", id),
                bitcoin::Network::Bitcoin,
            );
            c.recovery_kit_password_backed_up = backed_up;
            c
        };

        let before = app::settings::Settings {
            cubes: vec![cube("aaa", false), cube("bbb", false)],
            ..Default::default()
        };

        let after = marked_kit_backed_up(before.clone(), "nosuchcube");
        assert_eq!(after.cubes.len(), 2, "no Cube may be dropped");
        assert!(after
            .cubes
            .iter()
            .all(|c| !c.recovery_kit_password_backed_up));

        let after = marked_kit_backed_up(before, "bbb");
        assert_eq!(after.cubes.len(), 2);
        assert!(!after.cubes[0].recovery_kit_password_backed_up);
        assert!(
            after.cubes[1].recovery_kit_password_backed_up,
            "the restored Cube is the only one marked"
        );
    }

    #[tokio::test]
    async fn new_fork_cube_retains_identity_and_confirmed_seed_backup() {
        let nd = temp_network_dir("fork-create");
        let chain = crate::chain::ChainId::BitcoinBlake2b;
        let fp = bitcoin::bip32::Fingerprint::from([1, 2, 3, 4]);
        let seed = RestoreCubeSeed {
            pin: zeroize::Zeroizing::new("synthetic-pin".into()),
            master_signer_fingerprint: fp,
            passkey: None,
            seed_backed_up: true,
        };
        let cube = find_or_create_cube(
            &nd,
            Some(&vault_identity()),
            &Some("Fork Vault".into()),
            chain,
            None,
            Some(RestoreCubeIdentity {
                uuid: "synthetic-fork-cube".into(),
                name: "Fork Cube".into(),
            }),
            Some(&seed),
        )
        .await
        .unwrap();
        assert_eq!(cube.network, chain);
        assert_eq!(cube.id, "synthetic-fork-cube");
        assert_eq!(cube.master_signer_fingerprint, Some(fp));
        assert!(cube.backed_up);
        let before = std::fs::read(nd.path().join("settings.json")).unwrap();
        let wrong = find_or_create_cube(
            &nd,
            Some(&vault_identity()),
            &None,
            bitcoin::Network::Bitcoin,
            None,
            None,
            None,
        )
        .await;
        assert!(wrong.is_err());
        assert_eq!(
            before,
            std::fs::read(nd.path().join("settings.json")).unwrap()
        );
        std::fs::remove_dir_all(nd.path()).unwrap();
    }

    const ORIG_UUID: &str = "11111111-2222-3333-4444-555555555555";

    fn temp_network_dir(tag: &str) -> NetworkDirectory {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "coincube-foc-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        NetworkDirectory::new(path)
    }

    fn wallet_id() -> WalletId {
        WalletId::new("abcd1234".to_string(), Some(1_700_000_000))
    }

    /// The fingerprint the installer derives from the descriptor it just
    /// sealed. Distinct from the wallet id's checksum on purpose: the two are
    /// different things, and a test that reused one for the other would not
    /// catch them being confused again.
    const VAULT_FP: &str = "8099ee80";

    fn vault_identity() -> VaultIdentity {
        VaultIdentity {
            wallet_id: wallet_id(),
            fingerprint: Some(VAULT_FP.to_string()),
        }
    }

    /// An unrelated Cube's Vault — identified only by its storage key, as a
    /// Cube attached before `vault_fingerprint` existed would be.
    fn other_vault(checksum: &str, timestamp: i64) -> VaultIdentity {
        VaultIdentity::new(WalletId::new(checksum.to_string(), Some(timestamp)), None)
    }

    /// Reload settings written earlier in the test, tolerating the transient
    /// misses Windows raises when a virus scanner or search indexer briefly
    /// holds a just-written settings.json (surfacing as NotFound or a
    /// permission error). The file has always been written by this point, so a
    /// miss is transient — retry briefly before giving up.
    fn reload(nd: &NetworkDirectory) -> app::settings::Settings {
        for _ in 0..20 {
            if let Ok(settings) = app::settings::Settings::from_file(nd) {
                return settings;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        app::settings::Settings::from_file(nd).expect("reload settings after retries")
    }

    /// The reported scenario: recovery on a wiped install (no settings
    /// file). The restored Cube must carry the original UUID + name, not a
    /// freshly generated one.
    #[tokio::test]
    async fn restore_on_wiped_install_reuses_original_uuid() {
        let nd = temp_network_dir("wiped");
        let v = vault_identity();
        let wid = v.wallet_id.clone();
        let cube = find_or_create_cube(
            &nd,
            Some(&v),
            &Some("Ignored Alias".to_string()),
            bitcoin::Network::Bitcoin,
            None, // originating_cube_id
            Some(RestoreCubeIdentity {
                uuid: ORIG_UUID.to_string(),
                name: "My Vault".to_string(),
            }),
            None, // restore_seed
        )
        .await
        .expect("restore should succeed");

        assert_eq!(
            cube.id, ORIG_UUID,
            "restored Cube must keep the original UUID"
        );
        assert_eq!(
            cube.name, "My Vault",
            "restored Cube keeps the original name"
        );
        assert_eq!(cube.vault_wallet_id.as_ref(), Some(&wid));
    }

    /// Recovery on an install that already holds other, unrelated Cubes:
    /// the restore must mint a *new* Cube carrying the original UUID, never
    /// attach the restored wallet to an unrelated local Cube.
    #[tokio::test]
    async fn restore_with_other_cubes_mints_cube_with_original_uuid() {
        let nd = temp_network_dir("others");
        let mut settings = app::settings::Settings::default();
        let other =
            app::settings::CubeSettings::new("Other".to_string(), bitcoin::Network::Bitcoin)
                .with_vault(other_vault("otherchk", 1));
        let other_id = other.id.clone();
        settings.cubes.push(other);
        update_settings_file(&nd, |_| Some(settings)).await.unwrap();

        let v = vault_identity();
        let cube = find_or_create_cube(
            &nd,
            Some(&v),
            &None,
            bitcoin::Network::Bitcoin,
            None,
            Some(RestoreCubeIdentity {
                uuid: ORIG_UUID.to_string(),
                name: "My Vault".to_string(),
            }),
            None,
        )
        .await
        .expect("restore should succeed");

        assert_eq!(cube.id, ORIG_UUID);
        assert_ne!(cube.id, other_id, "must not reuse the unrelated Cube");
        let reloaded = reload(&nd);
        assert_eq!(reloaded.cubes.len(), 2, "unrelated Cube is preserved");
    }

    /// If a vault-less local Cube already carries the original UUID (e.g. a
    /// partial earlier run), reactivate it in place — don't duplicate it.
    #[tokio::test]
    async fn restore_reactivates_existing_cube_with_original_uuid() {
        let nd = temp_network_dir("reactivate");
        let mut settings = app::settings::Settings::default();
        let mut shell =
            app::settings::CubeSettings::new("Shell".to_string(), bitcoin::Network::Bitcoin);
        shell.id = ORIG_UUID.to_string();
        settings.cubes.push(shell);
        update_settings_file(&nd, |_| Some(settings)).await.unwrap();

        let v = vault_identity();
        let wid = v.wallet_id.clone();
        let cube = find_or_create_cube(
            &nd,
            Some(&v),
            &None,
            bitcoin::Network::Bitcoin,
            None,
            Some(RestoreCubeIdentity {
                uuid: ORIG_UUID.to_string(),
                name: "My Vault".to_string(),
            }),
            None,
        )
        .await
        .expect("restore should succeed");

        assert_eq!(cube.id, ORIG_UUID);
        assert_eq!(cube.vault_wallet_id.as_ref(), Some(&wid));
        let reloaded = reload(&nd);
        assert_eq!(
            reloaded.cubes.len(),
            1,
            "must reactivate in place, not create a duplicate"
        );
    }

    /// D1 (`plans/PLAN-vault-identity-unification.md`): every branch that
    /// attaches a Vault must persist *both* halves of its identity. The home
    /// cube list reads the fingerprint back from `settings.json` and has no
    /// descriptor in scope to recompute it, so a branch that wrote only the
    /// wallet id would leave that Cube identity-less until the next open.
    ///
    /// Exercises the three attach branches that mint or reuse a Cube — fresh
    /// install, originating cube, empty-cube reuse — and re-reads the file
    /// rather than trusting the returned value.
    #[tokio::test]
    async fn every_attach_branch_persists_the_vault_fingerprint() {
        // Fresh install: mint a new Cube.
        let nd = temp_network_dir("fp-fresh");
        let v = vault_identity();
        let cube = find_or_create_cube(
            &nd,
            Some(&v),
            &None,
            bitcoin::Network::Bitcoin,
            None,
            None,
            None,
        )
        .await
        .expect("install should succeed");
        assert_eq!(cube.vault_fingerprint.as_deref(), Some(VAULT_FP));
        assert_eq!(
            reload(&nd).cubes[0].vault_fingerprint.as_deref(),
            Some(VAULT_FP),
            "a minted Cube's identity must reach settings.json"
        );

        // Originating cube: attach to a Cube the caller named.
        let nd = temp_network_dir("fp-originating");
        let mut settings = app::settings::Settings::default();
        let shell =
            app::settings::CubeSettings::new("Shell".to_string(), bitcoin::Network::Bitcoin);
        let shell_id = shell.id.clone();
        settings.cubes.push(shell);
        update_settings_file(&nd, |_| Some(settings)).await.unwrap();
        let cube = find_or_create_cube(
            &nd,
            Some(&v),
            &None,
            bitcoin::Network::Bitcoin,
            Some(shell_id),
            None,
            None,
        )
        .await
        .expect("originating cube should be updated");
        assert_eq!(cube.vault_fingerprint.as_deref(), Some(VAULT_FP));
        assert_eq!(
            reload(&nd).cubes[0].vault_fingerprint.as_deref(),
            Some(VAULT_FP)
        );

        // Empty-cube reuse: adopt the first vault-less Cube.
        let nd = temp_network_dir("fp-empty");
        let mut settings = app::settings::Settings::default();
        settings.cubes.push(app::settings::CubeSettings::new(
            "Empty".to_string(),
            bitcoin::Network::Bitcoin,
        ));
        update_settings_file(&nd, |_| Some(settings)).await.unwrap();
        let cube = find_or_create_cube(
            &nd,
            Some(&v),
            &None,
            bitcoin::Network::Bitcoin,
            None,
            None,
            None,
        )
        .await
        .expect("empty cube should be reused");
        assert_eq!(cube.vault_fingerprint.as_deref(), Some(VAULT_FP));
        assert_eq!(
            reload(&nd).cubes[0].vault_fingerprint.as_deref(),
            Some(VAULT_FP)
        );
    }

    /// A seed-only restore attaches no Vault, so it must leave both halves
    /// empty — not just the wallet id.
    #[tokio::test]
    async fn a_vault_less_attach_leaves_no_stale_fingerprint() {
        let nd = temp_network_dir("fp-none");
        let cube = find_or_create_cube(
            &nd,
            None,
            &None,
            bitcoin::Network::Bitcoin,
            None,
            None,
            None,
        )
        .await
        .expect("vault-less install should succeed");
        assert_eq!(cube.vault_wallet_id, None);
        assert_eq!(cube.vault_fingerprint, None);
    }

    /// Non-restore install is unchanged: a fresh UUID and the wallet alias.
    #[tokio::test]
    async fn non_restore_install_mints_fresh_uuid() {
        let nd = temp_network_dir("fresh");
        let v = vault_identity();
        let wid = v.wallet_id.clone();
        let cube = find_or_create_cube(
            &nd,
            Some(&v),
            &Some("My Alias".to_string()),
            bitcoin::Network::Bitcoin,
            None,
            None, // no restored_cube
            None,
        )
        .await
        .expect("install should succeed");

        assert_ne!(cube.id, ORIG_UUID);
        assert_eq!(cube.name, "My Alias");
        assert_eq!(cube.vault_wallet_id.as_ref(), Some(&wid));
    }

    #[tokio::test]
    async fn existing_wallet_match_returns_its_cube_without_rewriting_settings() {
        let nd = temp_network_dir("existing-wallet");
        let v = vault_identity();
        let mut settings = app::settings::Settings::default();
        let existing =
            app::settings::CubeSettings::new("Existing".to_string(), bitcoin::Network::Bitcoin)
                .with_vault(v.clone());
        let existing_id = existing.id.clone();
        settings.cubes.push(existing);
        update_settings_file(&nd, |_| Some(settings)).await.unwrap();

        let cube = find_or_create_cube(
            &nd,
            Some(&v),
            &Some("Ignored Alias".to_string()),
            bitcoin::Network::Bitcoin,
            None,
            None,
            None,
        )
        .await
        .expect("existing wallet should be found");

        assert_eq!(cube.id, existing_id);
        assert_eq!(cube.name, "Existing");
        let reloaded = reload(&nd);
        assert_eq!(reloaded.cubes.len(), 1);
    }

    #[tokio::test]
    async fn restore_fails_when_original_cube_already_has_a_vault() {
        let nd = temp_network_dir("restore-conflict");
        let v = vault_identity();
        let mut settings = app::settings::Settings::default();
        let mut restored = app::settings::CubeSettings::new(
            "Already Restored".to_string(),
            bitcoin::Network::Bitcoin,
        )
        .with_vault(other_vault("otherwallet", 9));
        restored.id = ORIG_UUID.to_string();
        settings.cubes.push(restored);
        update_settings_file(&nd, |_| Some(settings)).await.unwrap();

        let err = find_or_create_cube(
            &nd,
            Some(&v),
            &None,
            bitcoin::Network::Bitcoin,
            None,
            Some(RestoreCubeIdentity {
                uuid: ORIG_UUID.to_string(),
                name: "My Vault".to_string(),
            }),
            None,
        )
        .await
        .expect_err("restore should reject an already recovered cube");

        assert!(err.contains("already been recovered"));
    }

    #[tokio::test]
    async fn originating_cube_attaches_wallet_and_restore_credentials() {
        let nd = temp_network_dir("originating");
        let v = vault_identity();
        let wid = v.wallet_id.clone();
        let fp = bitcoin::bip32::Fingerprint::from([0xaa, 0xbb, 0xcc, 0xdd]);
        let seed = RestoreCubeSeed {
            pin: zeroize::Zeroizing::new("135790".to_string()),
            master_signer_fingerprint: fp,
            passkey: None,
            seed_backed_up: false,
        };
        let mut settings = app::settings::Settings::default();
        let shell =
            app::settings::CubeSettings::new("Shell".to_string(), bitcoin::Network::Bitcoin);
        let shell_id = shell.id.clone();
        settings.cubes.push(shell);
        update_settings_file(&nd, |_| Some(settings)).await.unwrap();

        let cube = find_or_create_cube(
            &nd,
            Some(&v),
            &None,
            bitcoin::Network::Bitcoin,
            Some(shell_id.clone()),
            None,
            Some(&seed),
        )
        .await
        .expect("originating cube should be updated");

        assert_eq!(cube.id, shell_id);
        assert_eq!(cube.vault_wallet_id.as_ref(), Some(&wid));
        assert_eq!(cube.master_signer_fingerprint, Some(fp));
        // No PIN hash is recorded any more — the restored Cube's PIN is
        // whatever its (already-written) seed file decrypts under.
    }

    #[tokio::test]
    async fn originating_cube_errors_when_missing_or_already_vaulted() {
        let nd = temp_network_dir("originating-errors");
        let v = vault_identity();
        let mut settings = app::settings::Settings::default();
        let occupied =
            app::settings::CubeSettings::new("Occupied".to_string(), bitcoin::Network::Bitcoin)
                .with_vault(other_vault("otherwallet", 2));
        let occupied_id = occupied.id.clone();
        settings.cubes.push(occupied);
        update_settings_file(&nd, |_| Some(settings)).await.unwrap();

        let occupied_err = find_or_create_cube(
            &nd,
            Some(&v),
            &None,
            bitcoin::Network::Bitcoin,
            Some(occupied_id),
            None,
            None,
        )
        .await
        .expect_err("originating cube with an existing vault should fail");
        assert!(occupied_err.contains("already has a vault"));

        let missing_err = find_or_create_cube(
            &nd,
            Some(&v),
            &None,
            bitcoin::Network::Bitcoin,
            Some("missing-cube".to_string()),
            None,
            None,
        )
        .await
        .expect_err("missing originating cube should fail");
        assert!(missing_err.contains("Cannot find originating cube"));
    }

    #[tokio::test]
    async fn empty_cube_fallback_attaches_wallet_before_minting_new_cube() {
        let nd = temp_network_dir("empty-cube");
        let v = vault_identity();
        let wid = v.wallet_id.clone();
        let mut settings = app::settings::Settings::default();
        let empty =
            app::settings::CubeSettings::new("Empty".to_string(), bitcoin::Network::Bitcoin);
        let empty_id = empty.id.clone();
        settings.cubes.push(empty);
        update_settings_file(&nd, |_| Some(settings)).await.unwrap();

        let cube = find_or_create_cube(
            &nd,
            Some(&v),
            &Some("Should Not Mint".to_string()),
            bitcoin::Network::Bitcoin,
            None,
            None,
            None,
        )
        .await
        .expect("empty cube should be reused");

        assert_eq!(cube.id, empty_id);
        assert_eq!(cube.vault_wallet_id.as_ref(), Some(&wid));
        let reloaded = reload(&nd);
        assert_eq!(reloaded.cubes.len(), 1, "must reuse instead of minting");
    }

    #[tokio::test]
    async fn first_non_restore_cube_uses_default_alias_when_none_is_given() {
        let nd = temp_network_dir("first-default");
        let v = vault_identity();
        let wid = v.wallet_id.clone();

        let cube = find_or_create_cube(
            &nd,
            Some(&v),
            &None,
            bitcoin::Network::Signet,
            None,
            None,
            None,
        )
        .await
        .expect("first cube should be created");

        assert_eq!(cube.name, "My signet Cube");
        assert_eq!(cube.network, crate::chain::ChainId::Signet);
        assert_eq!(cube.vault_wallet_id.as_ref(), Some(&wid));
        let reloaded = reload(&nd);
        assert_eq!(reloaded.cubes.len(), 1);
    }

    /// Upgrade path: a previous (buggy) recovery left the wallet attached to a
    /// *duplicate* Cube with a different UUID, while the original Cube is still
    /// recoverable. Re-running recovery must reconcile — move the wallet onto
    /// the restored (original) UUID and remove the duplicate — rather than
    /// returning the stale duplicate match and leaving the original recoverable.
    #[tokio::test]
    async fn restore_reconciles_wallet_off_a_duplicate_uuid() {
        let nd = temp_network_dir("dup-uuid");
        let v = vault_identity();
        let wid = v.wallet_id.clone();

        // The exact state the old bug produced: a duplicate Cube (its own,
        // different UUID) already holds the wallet.
        let mut settings = app::settings::Settings::default();
        let dup =
            app::settings::CubeSettings::new("Duplicate".to_string(), bitcoin::Network::Bitcoin)
                .with_vault(v.clone());
        let dup_id = dup.id.clone();
        assert_ne!(
            dup_id, ORIG_UUID,
            "duplicate must not already carry the original UUID"
        );
        settings.cubes.push(dup);
        update_settings_file(&nd, |_| Some(settings)).await.unwrap();

        let cube = find_or_create_cube(
            &nd,
            Some(&v),
            &None,
            bitcoin::Network::Bitcoin,
            None,
            Some(RestoreCubeIdentity {
                uuid: ORIG_UUID.to_string(),
                name: "My Vault".to_string(),
            }),
            None,
        )
        .await
        .expect("restore should succeed");

        // The wallet now lives on the restored (original) UUID, not the duplicate.
        assert_eq!(cube.id, ORIG_UUID, "wallet must move to the restored UUID");
        assert_eq!(cube.vault_wallet_id.as_ref(), Some(&wid));

        let reloaded = reload(&nd);
        assert!(
            reloaded.cubes.iter().all(|c| c.id != dup_id),
            "the spurious duplicate Cube must be removed outright"
        );
        assert_eq!(
            reloaded.cubes.len(),
            1,
            "only the restored Cube should remain"
        );
        let restored = reloaded
            .cubes
            .iter()
            .find(|c| c.id == ORIG_UUID)
            .expect("restored cube exists");
        assert_eq!(restored.vault_wallet_id.as_ref(), Some(&wid));
    }

    /// Seed-only (Vault-less) Recovery-Kit restore: `wallet_id` is `None`
    /// because a seed-only Cube has no Vault descriptor to attach. The restored
    /// Cube must still reuse the deleted Cube's original UUID + name, leave
    /// `vault_wallet_id` empty, and carry the restore credentials (PIN hash +
    /// master-signer fingerprint) so PIN entry decrypts the just-persisted
    /// mnemonic.
    #[tokio::test]
    async fn restore_seed_only_reuses_uuid_and_applies_credentials() {
        let nd = temp_network_dir("seed-only");
        let fp = bitcoin::bip32::Fingerprint::from([0xde, 0xad, 0xbe, 0xef]);
        let seed = RestoreCubeSeed {
            pin: zeroize::Zeroizing::new("246810".to_string()),
            master_signer_fingerprint: fp,
            passkey: None,
            seed_backed_up: false,
        };

        let cube = find_or_create_cube(
            &nd,
            None, // seed-only: no Vault wallet to attach
            &Some("Ignored Alias".to_string()),
            bitcoin::Network::Bitcoin,
            None, // originating_cube_id
            Some(RestoreCubeIdentity {
                uuid: ORIG_UUID.to_string(),
                name: "My Seed Cube".to_string(),
            }),
            Some(&seed),
        )
        .await
        .expect("seed-only restore should succeed");

        assert_eq!(
            cube.id, ORIG_UUID,
            "restored seed-only Cube keeps the original UUID"
        );
        assert_eq!(cube.name, "My Seed Cube", "restored Cube keeps its name");
        assert_eq!(
            cube.vault_wallet_id, None,
            "seed-only Cube has no Vault wallet"
        );
        assert_eq!(
            cube.master_signer_fingerprint,
            Some(fp),
            "restore fingerprint applied"
        );
        // No `security_pin_hash` to assert on: the restore PIN is proved by
        // the seed file it encrypted, not by a second stored verifier.
    }

    /// Non-restore install with `wallet_id: None` and no originating cube and no
    /// restored identity: this must not error, and — critically — must not
    /// steal an unrelated existing vault-less Cube's identity in a way that
    /// clobbers its credentials. With `restore_seed = None`, `decorate_new` is a
    /// no-op, so the reused empty Cube keeps whatever fingerprint it already had.
    #[tokio::test]
    async fn seed_only_non_restore_does_not_clobber_existing_cube_credentials() {
        let nd = temp_network_dir("seed-only-guard");

        // An existing vault-less Cube that already carries its own credentials.
        let mut settings = app::settings::Settings::default();
        let existing =
            app::settings::CubeSettings::new("Existing".to_string(), bitcoin::Network::Bitcoin)
                .with_master_signer(bitcoin::bip32::Fingerprint::from([1, 2, 3, 4]));
        let existing_id = existing.id.clone();
        settings.cubes.push(existing);
        update_settings_file(&nd, |_| Some(settings)).await.unwrap();

        let cube = find_or_create_cube(
            &nd,
            None, // no Vault wallet
            &None,
            bitcoin::Network::Bitcoin,
            None, // no originating cube
            None, // no restored identity
            None, // no restore seed
        )
        .await
        .expect("non-restore seed-only path should not error");

        // The vault-less Cube is reused (empty-cube branch) but its credentials
        // are left intact — no restore seed means no re-hash.
        assert_eq!(cube.id, existing_id, "reuses the existing vault-less Cube");
        assert_eq!(
            cube.master_signer_fingerprint,
            Some(bitcoin::bip32::Fingerprint::from([1, 2, 3, 4])),
            "existing fingerprint is preserved, not clobbered"
        );
        assert_eq!(cube.vault_wallet_id, None);
    }
}

/// The Cube signer the unlock handler opens the Cube with.
///
/// Every feature that hangs off the master seed — the Connect encryption key
/// ([`app::App::new`] derives it from this signer), P2P and the Vault builder
/// — needs the *signer*. A resolution that failed after the unlock decrypted
/// the seed must therefore not leave the Cube signer-less: that would leave
/// `Cache::cube_encryption_key` unset and every blinded Connect key (the phone
/// recovery key included) failing as `Locked` with advice to "restore from
/// seed" on a Cube that has its seed on disk.
///
/// The unlock parked its decrypted signer in the session (both the PIN and the
/// passkey paths do), so it is recovered from there. `None` only when
/// resolution found no signer (a seed-less Cube) or the session holds none.
fn cube_signer_after_unlock(
    resolved: Result<Option<app::cube_signer::CubeSigner>, app::cube_signer::CubeSignerError>,
    cube: &app::settings::CubeSettings,
) -> Option<app::cube_signer::CubeSigner> {
    match resolved {
        Ok(signer) => signer,
        Err(e) => {
            tracing::warn!(
                "Cube signer unavailable after unlock, falling back to the session's: {}",
                e
            );
            app::cube_signer::CubeSigner::after_failed_unlock_load(cube)
        }
    }
}

/// Whether a finished Loader must send `cube` to its unlock screen rather than
/// admit the App.
///
/// A Cube with a master-signer fingerprint is seed-backed and PIN- or
/// passkey-protected; its unlock either hands the Loader a signer or leaves one
/// in the session. A Loader holding neither was not reached through that
/// unlock. A Cube from before the fingerprint was recorded has none until its
/// first unlock backfills it, so for those the encrypted seed on disk under
/// `datadir_root` decides (`CubeSettings::has_pin`, which also fails closed on
/// an unreadable seed), and a passkey Cube always needs its passkey. Seed-less
/// Cubes have nothing to unlock, and Bitcoin
/// Blake2b Cubes deliberately carry no Cube signer (they open with a Cube
/// encryption key), so both are admitted as before.
fn loader_admission_needs_unlock(
    cube: &app::settings::CubeSettings,
    cube_signer: Option<&app::cube_signer::CubeSigner>,
    datadir_root: &std::path::Path,
) -> bool {
    if cube.network.is_blake2b() || cube_signer.is_some() {
        return false;
    }
    match cube.master_signer_fingerprint {
        Some(fp) => app::session::unlocked_signer(&cube.id, fp).is_none(),
        // A passkey Cube has no seed file, so `has_pin` is false for it; its
        // passkey metadata alone says it has a signer to unlock.
        None => cube.is_passkey_cube() || cube.has_pin(datadir_root),
    }
}

#[cfg(test)]
mod loader_unlock_gate_tests {
    use super::*;
    use crate::app::settings::{CubeSettings, PasskeyMetadata};
    use coincube_core::miniscript::bitcoin::{bip32::Fingerprint, secp256k1::Secp256k1};
    use coincube_core::signer::{MasterSigner, MASTER_SEED_LABEL};

    /// Which admission site the fixture drives.
    #[derive(Clone, Copy, Debug)]
    enum Arm {
        /// The Loader's `Synced(Ok)` result.
        Synced,
        /// The Loader's `App(Ok)` result (after a launch backup import).
        App,
        /// The installer's seed-only `CubeSaved` exit, which opens the App
        /// without a Loader.
        SeedOnlySave,
        /// Backing out of an installer that holds the Cube's settings but no
        /// signer for it (as one the Loader launched does), which reopens
        /// the App without a Vault.
        BackToApp,
    }

    const ARMS: [Arm; 4] = [Arm::Synced, Arm::App, Arm::SeedOnlySave, Arm::BackToApp];

    /// Drives `adjust(fixture settings, fingerprint, datadir root)` through
    /// `arm` and returns the resulting tab state's name. `session_signer`
    /// parks the Cube's signer in the session first, as a real unlock does.
    fn finish(
        arm: Arm,
        adjust: impl FnOnce(CubeSettings, Fingerprint, &std::path::Path) -> CubeSettings
            + Send
            + 'static,
        session_signer: bool,
    ) -> &'static str {
        std::thread::Builder::new()
            .name("loader-unlock-gate".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let _guard = crate::app::session::test_guard();
                crate::app::session::close();
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _enter = runtime.enter();
                let path = std::env::temp_dir()
                    .join(format!("loader-unlock-gate-{}", uuid::Uuid::new_v4()));
                let root = CoincubeDirectory::new(path.clone());
                let (fixture, wallet) = crate::app::shell_tests::bitcoin_app(&path);
                let signer = MasterSigner::generate(bitcoin::Network::Bitcoin).unwrap();
                let fp = signer.fingerprint(&Secp256k1::signing_only());
                let settings = adjust(fixture.cube_settings().clone(), fp, &path);
                let cache = fixture.cache().clone();
                let daemon = crate::app::shell_tests::fixture_daemon(&fixture);
                drop(fixture);
                if session_signer {
                    crate::app::session::open(
                        settings.id.clone(),
                        zeroize::Zeroizing::new("2468".into()),
                    );
                    crate::app::session::store_unlocked_signer(&settings.id, fp, signer);
                }
                let (mut tab, message) = match arm {
                    Arm::Synced | Arm::App => {
                        let (loader, startup) = Loader::new(
                            root.clone(),
                            app::Config::new(false),
                            settings.network.bitcoin_network(),
                            None,
                            None,
                            None,
                            settings.clone(),
                            None,
                            crate::app::breez_spark::SparkStartup::none(),
                        );
                        drop(startup);
                        let message = if matches!(arm, Arm::Synced) {
                            loader::Message::Synced(Ok((
                                wallet, cache, daemon, None, None, settings,
                            )))
                        } else {
                            loader::Message::App(Ok((
                                cache,
                                wallet,
                                app::Config::new(false),
                                daemon,
                                root,
                                None,
                            )))
                        };
                        (Tab::new(1, State::Loader(loader)), Message::Load(message))
                    }
                    Arm::SeedOnlySave => {
                        drop((wallet, cache, daemon));
                        // Launched from Home: no Cube, no signer, no Spark.
                        let (installer, startup) = Installer::try_new_for_chain(
                            root,
                            settings.network,
                            UserFlow::AddWallet,
                            false,
                            None,
                            None,
                            None,
                            false,
                            None,
                        )
                        .unwrap();
                        drop(startup);
                        (
                            Tab::new(1, State::Installer(Box::new(installer))),
                            Message::Install(installer::Message::CubeSaved(
                                Ok((settings, None, Err(Default::default()))),
                                None,
                                None,
                            )),
                        )
                    }
                    Arm::BackToApp => {
                        drop((wallet, cache, daemon));
                        let network = settings.network.bitcoin_network();
                        let network_dir = root.network_directory(settings.network);
                        network_dir.init().unwrap();
                        app::Config::new(false)
                            .to_file(&network_dir.path().join(app::config::DEFAULT_FILE_NAME))
                            .unwrap();
                        let (installer, startup) = Installer::try_new_for_chain(
                            root,
                            settings.network,
                            UserFlow::AddWallet,
                            true,
                            Some(settings),
                            None,
                            None,
                            false,
                            None,
                        )
                        .unwrap();
                        drop(startup);
                        (
                            Tab::new(1, State::Installer(Box::new(installer))),
                            Message::Install(installer::Message::BackToApp(network)),
                        )
                    }
                };
                drain_loader_gate(&mut tab, message, &runtime);
                let state = match &tab.state {
                    State::App(_) => "App",
                    State::PinEntry(_) => "PinEntry",
                    State::PasskeyUnlock(_) => "PasskeyUnlock",
                    State::Loader(_) => "Loader",
                    State::Installer(_) => "Installer",
                    _ => "other",
                };
                drop(tab);
                crate::app::session::close();
                std::fs::remove_dir_all(path).ok();
                state
            })
            .unwrap()
            .join()
            .unwrap()
    }

    fn drain_loader_gate(tab: &mut Tab, message: Message, runtime: &tokio::runtime::Runtime) {
        let mut queue = vec![message];
        // Synced/App(Ok) hand off through WalletsLoaded; follow it.
        while let Some(message) = queue.pop() {
            let task = tab.update(message);
            if matches!(tab.state, State::Loader(_)) {
                if let Some(stream) = iced_runtime::task::into_stream(task) {
                    use iced_runtime::futures::futures::StreamExt;
                    let mut stream = std::pin::pin!(stream);
                    while let Some(action) = runtime.block_on(stream.next()) {
                        if let iced_runtime::Action::Output(message) = action {
                            queue.push(message);
                        }
                    }
                }
            }
        }
    }

    fn seed_backed(cube: CubeSettings, fp: Fingerprint, _: &std::path::Path) -> CubeSettings {
        cube.with_master_signer(fp)
    }

    fn passkey(cube: CubeSettings, fp: Fingerprint, root: &std::path::Path) -> CubeSettings {
        seed_backed(cube, fp, root).with_passkey(PasskeyMetadata {
            credential_id: "Y3JlZC1pZA==".to_string(),
            rp_id: "coincube.io".to_string(),
            created_at: 1_786_122_245,
            label: None,
        })
    }

    /// A Cube from before `master_signer_fingerprint` was recorded: no
    /// fingerprint in its settings, an encrypted seed found by its creation
    /// window.
    fn legacy_pin(cube: CubeSettings, _: Fingerprint, root: &std::path::Path) -> CubeSettings {
        let secp = Secp256k1::signing_only();
        MasterSigner::generate(bitcoin::Network::Bitcoin)
            .unwrap()
            .store_encrypted(
                root,
                bitcoin::Network::Bitcoin,
                &secp,
                Some((
                    format!("{}{}", MASTER_SEED_LABEL, cube.created_at),
                    cube.created_at,
                )),
                "1234",
                &cube.id,
                None,
            )
            .unwrap();
        assert!(cube.master_signer_fingerprint.is_none());
        assert!(cube.has_pin(root), "fixture must find its encrypted seed");
        cube
    }

    /// A passkey Cube from before `master_signer_fingerprint` was recorded: no
    /// fingerprint and, like every passkey Cube, no seed file.
    fn legacy_passkey(cube: CubeSettings, _: Fingerprint, root: &std::path::Path) -> CubeSettings {
        let cube = cube.with_passkey(PasskeyMetadata {
            credential_id: "Y3JlZC1pZA==".to_string(),
            rp_id: "coincube.io".to_string(),
            created_at: 1_786_122_245,
            label: None,
        });
        assert!(cube.master_signer_fingerprint.is_none());
        assert!(!cube.has_pin(root), "a passkey Cube has no seed file");
        cube
    }

    fn seedless(cube: CubeSettings, _: Fingerprint, root: &std::path::Path) -> CubeSettings {
        assert!(cube.master_signer_fingerprint.is_none());
        assert!(!cube.has_pin(root), "fixture must have no seed file");
        cube
    }

    #[test]
    fn a_locked_seed_backed_cube_routes_to_pin_entry() {
        for arm in ARMS {
            assert_eq!(finish(arm, seed_backed, false), "PinEntry", "{arm:?}");
        }
    }

    #[test]
    fn a_locked_cube_without_a_recorded_fingerprint_routes_to_pin_entry() {
        for arm in ARMS {
            assert_eq!(finish(arm, legacy_pin, false), "PinEntry", "{arm:?}");
        }
    }

    #[test]
    fn a_locked_passkey_cube_routes_to_passkey_unlock() {
        for arm in ARMS {
            assert_eq!(finish(arm, passkey, false), "PasskeyUnlock", "{arm:?}");
        }
    }

    #[test]
    fn a_locked_passkey_cube_without_a_recorded_fingerprint_routes_to_passkey_unlock() {
        for arm in ARMS {
            assert_eq!(
                finish(arm, legacy_passkey, false),
                "PasskeyUnlock",
                "{arm:?}"
            );
        }
    }

    #[test]
    fn a_session_unlocked_seed_backed_cube_is_admitted() {
        for arm in ARMS {
            assert_eq!(finish(arm, seed_backed, true), "App", "{arm:?}");
        }
    }

    #[test]
    fn a_seedless_cube_is_admitted() {
        for arm in ARMS {
            assert_eq!(finish(arm, seedless, false), "App", "{arm:?}");
        }
    }

    #[test]
    fn the_gate_exempts_blake2b_signer_holding_and_seedless_cubes() {
        let _guard = crate::app::session::test_guard();
        crate::app::session::close();
        let root = std::env::temp_dir().join(format!("unlock-gate-{}", uuid::Uuid::new_v4()));
        let signer = MasterSigner::generate(bitcoin::Network::Bitcoin).unwrap();
        let fp = signer.fingerprint(&Secp256k1::signing_only());
        let bitcoin = CubeSettings::new("Seed".into(), bitcoin::Network::Bitcoin);
        assert!(!loader_admission_needs_unlock(&bitcoin, None, &root));
        let seeded = bitcoin.with_master_signer(fp);
        assert!(loader_admission_needs_unlock(&seeded, None, &root));
        let fork = CubeSettings::new("Fork".into(), crate::chain::ChainId::BitcoinBlake2b)
            .with_master_signer(fp);
        assert!(!loader_admission_needs_unlock(&fork, None, &root));
        // A session signer for another fingerprint does not unlock this Cube.
        let other = MasterSigner::generate(bitcoin::Network::Bitcoin).unwrap();
        let other_fp = other.fingerprint(&Secp256k1::signing_only());
        crate::app::session::open(seeded.id.clone(), zeroize::Zeroizing::new("2468".into()));
        crate::app::session::store_unlocked_signer(&seeded.id, other_fp, other);
        assert!(loader_admission_needs_unlock(&seeded, None, &root));
        crate::app::session::store_unlocked_signer(&seeded.id, fp, signer);
        assert!(!loader_admission_needs_unlock(&seeded, None, &root));
        crate::app::session::close();
    }
}

#[cfg(test)]
mod breez_fallback_tests {
    use super::cube_signer_after_unlock;
    use crate::app::cube_signer::{golden, CubeSignerError};
    use crate::app::session;
    use crate::app::settings::CubeSettings;
    use coincube_core::miniscript::bitcoin::{secp256k1::Secp256k1, Network};
    use coincube_core::signer::MasterSigner;

    fn failed() -> Result<Option<crate::app::cube_signer::CubeSigner>, CubeSignerError> {
        Err(CubeSignerError::Signer("synthetic load failure".into()))
    }

    /// A resolution that failed *after* the unlock decrypted the seed must not
    /// cost the Cube its signer: `App::new` derives the Connect encryption key
    /// from it, and without it every blinded key (the phone recovery key
    /// included) reports `Locked` on a Cube whose seed is right there on disk.
    #[test]
    fn fallback_keeps_the_signer_the_unlock_parked() {
        let _g = session::test_guard();
        session::close();
        let signer = MasterSigner::generate(Network::Bitcoin).unwrap();
        let fingerprint = signer.fingerprint(&Secp256k1::signing_only());
        let cube = CubeSettings::new("Fallback".to_string(), Network::Bitcoin)
            .with_master_signer(fingerprint);
        session::store_unlocked_signer(&cube.id, fingerprint, signer);

        assert!(
            cube_signer_after_unlock(failed(), &cube).is_some(),
            "the fallback must carry the session's signer"
        );
        session::close();
    }

    /// Golden vector (Liquid removal PR 2, master I2): when the unlock's load
    /// fails, the fallback built from the session's signer yields the same
    /// Connect encryption key and P2P mnemonic as a successful load.
    #[test]
    fn fallback_yields_the_golden_key_and_mnemonic() {
        let _g = session::test_guard();
        for network in golden::NETWORKS {
            for (signer, mnemonic, identity, enc_key) in [
                (
                    golden::pin_signer(network),
                    golden::PIN_MNEMONIC,
                    golden::PIN_P2P_IDENTITY,
                    golden::pin_enc_key(network),
                ),
                (
                    golden::passkey_signer(network),
                    golden::PASSKEY_MNEMONIC,
                    golden::PASSKEY_P2P_IDENTITY,
                    golden::passkey_enc_key(network),
                ),
            ] {
                session::close();
                let fingerprint = signer.fingerprint(&Secp256k1::signing_only());
                let cube = CubeSettings::new("Golden".to_string(), network)
                    .with_master_signer(fingerprint);
                session::store_unlocked_signer(&cube.id, fingerprint, signer);

                let signer = cube_signer_after_unlock(failed(), &cube).expect("session signer");
                let p2p = signer.p2p_mnemonic().unwrap();
                assert_eq!(p2p.as_str(), mnemonic);
                // Against the pinned identity, not a second derivation of the
                // same mnemonic: a change to the derivation must fail here.
                assert_eq!(golden::p2p_identity(&p2p), identity);
                assert_eq!(
                    signer.encryption_key(network).unwrap().public_key_hex(),
                    enc_key
                );
            }
        }
        session::close();
    }

    /// A seed-less Cube (or a session closed since the unlock) has nothing to
    /// preserve, and the fallback stays signer-less as it always was.
    #[test]
    fn fallback_is_signerless_without_a_parked_signer() {
        let _g = session::test_guard();
        session::close();
        let cube = CubeSettings::new("NoSeed".to_string(), Network::Bitcoin).with_master_signer(
            coincube_core::miniscript::bitcoin::bip32::Fingerprint::from([9, 9, 9, 9]),
        );

        assert!(cube_signer_after_unlock(failed(), &cube).is_none());
    }

    /// A resolution that *succeeded* without a signer (a seed-less Cube) is
    /// never replaced by whatever the session holds.
    #[test]
    fn a_seedless_resolution_is_not_overridden_by_the_session() {
        let _g = session::test_guard();
        session::close();
        let signer = MasterSigner::generate(Network::Bitcoin).unwrap();
        let fingerprint = signer.fingerprint(&Secp256k1::signing_only());
        let cube = CubeSettings::new("Seedless".to_string(), Network::Bitcoin)
            .with_master_signer(fingerprint);
        session::store_unlocked_signer(&cube.id, fingerprint, signer);
        assert!(cube_signer_after_unlock(Ok(None), &cube).is_none());
        session::close();
    }
}

#[cfg(test)]
mod unlock_routing_tests {
    use super::{unlock_state, State};
    use crate::app::settings::{CubeSettings, PasskeyMetadata};
    use coincube_core::miniscript::bitcoin::Network;

    fn on_success() -> crate::pin_entry::PinEntrySuccess {
        crate::pin_entry::PinEntrySuccess::LoadApp {
            datadir: crate::dir::CoincubeDirectory::new(std::path::PathBuf::from("/tmp/unused")),
            config: crate::app::Config::new(false),
            network: Network::Bitcoin,
            internal_bitcoind: None,
            backup: None,
            wallet_settings: None,
            connect_client: None,
        }
    }

    /// The 2026-08-07 regression, stated as a test.
    ///
    /// A passkey Cube must never be shown PIN entry. There is no PIN to accept
    /// and no seed file for one to decrypt, so the screen is a dead end: it
    /// rejects every attempt and offers only Back. This is reachable from the
    /// idle re-lock path, which is how a Cube that opened correctly became
    /// unopenable a minute later.
    #[test]
    fn a_passkey_cube_never_routes_to_pin_entry() {
        let cube = CubeSettings::new("Passkey Cube".to_string(), Network::Bitcoin).with_passkey(
            PasskeyMetadata {
                credential_id: "Y3JlZC1pZA==".to_string(),
                rp_id: "coincube.io".to_string(),
                created_at: 1_786_122_245,
                label: None,
            },
        );
        assert!(
            cube.is_passkey_cube(),
            "test fixture must be a passkey Cube"
        );

        let state = unlock_state(
            cube,
            std::path::PathBuf::from("/tmp/unused"),
            on_success(),
            // Non-`None` on purpose: a duress id must not drag a passkey Cube
            // into the PIN path, which is the only place duress is honoured.
            Some("acct-123".to_string()),
        );

        assert!(
            matches!(state, State::PasskeyUnlock(_)),
            "a passkey Cube must unlock with its passkey, not a PIN keypad"
        );
    }

    /// #947 review: after the assertion parked the seed, a refused open
    /// (here: no Connect sign-in) must close the session, and so must Back.
    #[test]
    fn a_refused_passkey_copy_open_closes_the_session() {
        use crate::chain::ChainId;
        use coincube_core::{miniscript::bitcoin::secp256k1::Secp256k1, signer::MasterSigner};
        let _guard = crate::app::session::test_guard();
        crate::app::session::close();
        let signer = MasterSigner::generate(Network::Bitcoin).unwrap();
        let fingerprint = signer.fingerprint(&Secp256k1::signing_only());
        let cube = CubeSettings::new("Copy".to_string(), ChainId::BitcoinBlake2b).with_passkey(
            PasskeyMetadata {
                credential_id: "Y3JlZC1pZA==".to_string(),
                rp_id: "coincube.io".to_string(),
                created_at: 1_786_122_245,
                label: None,
            },
        );
        let id = cube.id.clone();
        // The copy has a Vault: a Vault-less fork Cube opens without Connect.
        let mut with_vault = on_success();
        let crate::pin_entry::PinEntrySuccess::LoadApp {
            wallet_settings, ..
        } = &mut with_vault;
        *wallet_settings = Some(
            serde_json::from_value(serde_json::json!({
                "name":"synthetic", "alias":"copy", "descriptor_checksum":"copy-vault",
                "pinned_at":1700000000
            }))
            .unwrap(),
        );
        let mut tab = super::Tab::new(
            1,
            unlock_state(
                cube,
                std::path::PathBuf::from("/tmp/unused"),
                with_vault,
                None,
            ),
        );
        crate::app::session::open_without_pin(id.clone());
        crate::app::session::store_unlocked_signer(&id, fingerprint, signer);
        let _ = tab.update(super::Message::PasskeyUnlock(
            crate::passkey_unlock::Message::Unlocked { fingerprint },
        ));
        assert!(
            matches!(tab.state, State::PasskeyUnlock(_)),
            "the open was refused"
        );
        assert!(crate::app::session::unlocked_signer(&id, fingerprint).is_none());
        assert!(!crate::app::session::is_open());

        // Back from a failed open closes it too.
        let signer = MasterSigner::generate(Network::Bitcoin).unwrap();
        let fingerprint = signer.fingerprint(&Secp256k1::signing_only());
        crate::app::session::open_without_pin(id.clone());
        crate::app::session::store_unlocked_signer(&id, fingerprint, signer);
        let _ = tab.update(super::Message::PasskeyUnlock(
            crate::passkey_unlock::Message::Back,
        ));
        assert!(!crate::app::session::is_open());
    }

    /// A passkey Blake2b Cube with no Vault has nothing for Connect to serve:
    /// a sign-in or sign-out elsewhere drops its client and leaves the prompt
    /// waiting, as the PIN screen does.
    #[test]
    fn a_connect_change_spares_a_vault_less_passkey_open() {
        use crate::chain::ChainId;
        let cube = CubeSettings::new("Fork".to_string(), ChainId::BitcoinBlake2b).with_passkey(
            PasskeyMetadata {
                credential_id: "Y3JlZC1pZA==".to_string(),
                rp_id: "coincube.io".to_string(),
                created_at: 1_786_122_245,
                label: None,
            },
        );
        let mut success = on_success();
        let crate::pin_entry::PinEntrySuccess::LoadApp { connect_client, .. } = &mut success;
        *connect_client = Some(crate::services::coincube::CoincubeClient::for_test(
            "https://connect.example/",
        ));
        let mut tab = super::Tab::new(
            1,
            unlock_state(cube, std::path::PathBuf::from("/tmp/unused"), success, None),
        );
        drop(tab.invalidate_fork_state(super::AuthChange::LogOut, false, false));
        let State::PasskeyUnlock(unlock) = &tab.state else {
            panic!("still at the prompt");
        };
        assert!(!unlock.requires_connect());
        assert!(
            unlock.error_for_test().is_none(),
            "the prompt is not failed"
        );
        let crate::pin_entry::PinEntrySuccess::LoadApp { connect_client, .. } = &unlock.on_success;
        assert!(connect_client.is_none(), "the old client is dropped");
    }

    /// Signed in, a Vault-less passkey Blake2b Cube is held to its account
    /// as the PIN screen holds it: an account change fails the prompt.
    #[test]
    fn a_connect_change_fails_a_signed_in_vault_less_passkey_open() {
        use crate::chain::ChainId;
        let cube = CubeSettings::new("Fork".to_string(), ChainId::BitcoinBlake2b).with_passkey(
            PasskeyMetadata {
                credential_id: "Y3JlZC1pZA==".to_string(),
                rp_id: "coincube.io".to_string(),
                created_at: 1_786_122_245,
                label: None,
            },
        );
        let mut success = on_success();
        let crate::pin_entry::PinEntrySuccess::LoadApp { connect_client, .. } = &mut success;
        let mut client =
            crate::services::coincube::CoincubeClient::for_test("https://connect.example/");
        client.set_token("account-a");
        *connect_client = Some(client);
        let mut tab = super::Tab::new(
            1,
            unlock_state(cube, std::path::PathBuf::from("/tmp/unused"), success, None),
        );
        drop(tab.invalidate_fork_state(super::AuthChange::LogOut, false, false));
        let State::PasskeyUnlock(unlock) = &tab.state else {
            panic!("still at the prompt");
        };
        assert!(unlock.error_for_test().is_some(), "the prompt is failed");
        let crate::pin_entry::PinEntrySuccess::LoadApp { connect_client, .. } = &unlock.on_success;
        assert!(connect_client.is_none(), "the old client is dropped");
    }

    /// #947 review: a Connect change while a Connect-backed passkey copy is
    /// at its prompt drops the old client and fails the open, as PIN entry
    /// does, so the assertion cannot open it under the previous account.
    #[test]
    fn a_connect_change_fails_a_waiting_passkey_copy_open() {
        use crate::chain::ChainId;
        let cube = CubeSettings::new("Copy".to_string(), ChainId::BitcoinBlake2b).with_passkey(
            PasskeyMetadata {
                credential_id: "Y3JlZC1pZA==".to_string(),
                rp_id: "coincube.io".to_string(),
                created_at: 1_786_122_245,
                label: None,
            },
        );
        let mut success = on_success();
        let crate::pin_entry::PinEntrySuccess::LoadApp {
            connect_client,
            wallet_settings,
            ..
        } = &mut success;
        *connect_client = Some(crate::services::coincube::CoincubeClient::for_test(
            "https://connect.example/",
        ));
        // A Connect-backed copy has a Vault; a Vault-less one ignores the
        // change (`a_connect_change_spares_a_vault_less_passkey_open`).
        *wallet_settings = Some(
            serde_json::from_value(serde_json::json!({
                "name":"synthetic", "alias":"copy", "descriptor_checksum":"copy-vault",
                "pinned_at":1700000000
            }))
            .unwrap(),
        );
        let mut tab = super::Tab::new(
            1,
            unlock_state(cube, std::path::PathBuf::from("/tmp/unused"), success, None),
        );
        drop(tab.invalidate_fork_state(super::AuthChange::LogOut, false, false));
        let State::PasskeyUnlock(unlock) = &tab.state else {
            panic!("still at the prompt");
        };
        assert!(unlock.requires_connect());
        let crate::pin_entry::PinEntrySuccess::LoadApp { connect_client, .. } = &unlock.on_success;
        assert!(connect_client.is_none(), "the old client is dropped");
        assert_eq!(
            unlock.error_for_test(),
            Some("Connect session changed. Return Home and sign in again.")
        );
    }

    fn blake2b_error_loader() -> super::State {
        use crate::chain::ChainId;
        let (loader, _task) = crate::loader::Loader::new(
            crate::dir::CoincubeDirectory::new(std::path::PathBuf::from("/nonexistent")),
            crate::app::config::Config::new(false),
            ChainId::BitcoinBlake2b.bitcoin_network(),
            None,
            None,
            None,
            CubeSettings::new_with_raw_id(
                "split-loader".to_string(),
                "Fork".to_string(),
                ChainId::BitcoinBlake2b,
            ),
            None,
            crate::app::breez_spark::SparkStartup::none(),
        );
        super::State::Loader(loader)
    }

    #[test]
    fn revoked_fork_loader_cannot_create_a_vault_with_a_leftover_session_pin() {
        use crate::dir::CoincubeDirectory;
        use coincube_core::miniscript::bitcoin;
        let _guard = crate::app::session::test_guard();
        let root =
            std::env::temp_dir().join(format!("revoked-installer-761-{}", uuid::Uuid::new_v4()));
        let master = crate::signer::Signer::generate(bitcoin::Network::Bitcoin).unwrap();
        master
            .store_encrypted_seed_only_for_chain(
                &CoincubeDirectory::new(root.clone()),
                crate::chain::ChainId::BitcoinBlake2b,
                "2468",
                "split-loader",
                None,
            )
            .unwrap();
        crate::app::session::open("split-loader", zeroize::Zeroizing::new("2468".into()));
        let mut tab = super::Tab::new(1, blake2b_error_loader());
        let State::Loader(loader) = &mut tab.state else {
            unreachable!()
        };
        loader.datadir_path = CoincubeDirectory::new(root.clone());
        loader.cube_settings.master_signer_fingerprint = Some(master.fingerprint());
        loader.invalidate_fork_session();
        // Even a stale auth completion must not reopen this revoked generation.
        let mut client = crate::services::coincube::CoincubeClient::new();
        client.set_token("synthetic-stale-token");
        loader.connect_client = Some(client);
        assert!(crate::app::session::pin_for("split-loader").is_some());
        drop(
            tab.update(super::Message::Load(crate::loader::Message::View(
                crate::loader::ViewMessage::SetupVault,
            ))),
        );
        let State::Loader(loader) = &tab.state else {
            panic!("a revoked Loader must never release a root to an installer");
        };
        assert!(loader.fork_revoked());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn global_beta_off_invalidates_a_fork_loader_and_rejects_late_results() {
        let _guard = crate::app::session::test_guard();
        let root_path =
            std::env::temp_dir().join(format!("coincube-beta-tab-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root_path).unwrap();
        let root = crate::dir::CoincubeDirectory::new(root_path.clone());
        let mut tab = super::Tab::new(1, blake2b_error_loader());
        let before = tab.fork_session_generation;
        drop(tab.reload_global_settings(&root));
        assert_ne!(tab.fork_session_generation, before);
        assert!(!tab.accepts_fork_generation(before));
        assert_eq!(
            tab.update(super::Message::ForkAsync(
                before,
                Box::new(super::Message::LockCube)
            ))
            .units(),
            0
        );
        assert!(
            matches!(tab.state, super::State::Loader(_)),
            "stale results must not replace the refused loader"
        );
        std::fs::remove_dir_all(root_path).unwrap();
    }

    /// The other half: the PIN path is untouched by the fix. Without this, a
    /// future "just always use PasskeyUnlock" simplification passes the test
    /// above and breaks every PIN Cube.
    #[test]
    fn a_pin_cube_still_routes_to_pin_entry() {
        let cube = CubeSettings::new("PIN Cube".to_string(), Network::Bitcoin);
        assert!(!cube.is_passkey_cube());

        let state = unlock_state(
            cube,
            std::path::PathBuf::from("/tmp/unused"),
            on_success(),
            None,
        );

        assert!(
            matches!(state, State::PinEntry(_)),
            "a PIN Cube must still get PIN entry"
        );
    }
}

#[cfg(test)]
mod fork_completion_tests {
    use super::*;
    use crate::chain::ChainId;

    #[test]
    fn sibling_connect_refresh_is_adopted_without_another_keyring_refresh() {
        let root_path =
            std::env::temp_dir().join(format!("coincube-sibling-refresh-{}", uuid::Uuid::new_v4()));
        let root = CoincubeDirectory::new(root_path.clone());
        let (home, startup) = Home::new_for_chain(root, Some(ChainId::BitcoinBlake2b));
        drop(startup);
        let mut tab = Tab::new(2, State::Home(home));
        let previous_epoch = match &tab.state {
            State::Home(home) => home.connect_account.auth_epoch(),
            _ => unreachable!(),
        };
        drop(tab.invalidate_fork_session(
            AuthChange::SignIn {
                user_id: 7,
                token: zeroize::Zeroizing::new("fresh-bearer".into()),
            },
            false,
        ));
        let State::Home(home) = &tab.state else {
            panic!("the sibling Home should stay open");
        };
        assert!(home.connect_account.auth_epoch() > previous_epoch);
        assert_eq!(
            home.connect_account
                .authenticated_client()
                .and_then(|client| client.token().map(str::to_owned)),
            Some("fresh-bearer".into())
        );
        let _ = std::fs::remove_dir_all(root_path);
    }

    async fn outputs(task: Task<Message>) -> Vec<Message> {
        use iced_runtime::futures::futures::StreamExt;
        match iced_runtime::task::into_stream(task) {
            Some(stream) => {
                stream
                    .filter_map(|action| async move {
                        match action {
                            iced_runtime::Action::Output(msg) => Some(msg),
                            _ => None,
                        }
                    })
                    .collect()
                    .await
            }
            None => Vec::new(),
        }
    }

    fn wallet(alias: &str) -> WalletSettings {
        serde_json::from_value(serde_json::json!({
            "name":"synthetic", "alias":alias, "descriptor_checksum":"same-vault", "pinned_at":1700000000
        })).unwrap()
    }

    #[tokio::test]
    async fn production_reopen_lookup_selects_fork_wallet_over_bitcoin_encoding_twin() {
        let root_path =
            std::env::temp_dir().join(format!("fork-vault-lookup-{}", uuid::Uuid::new_v4()));
        let root = CoincubeDirectory::new(root_path.clone());
        for (chain, alias) in [
            (ChainId::Bitcoin, "bitcoin-twin"),
            (ChainId::BitcoinBlake2b, "fork-vault"),
        ] {
            let dir = root.network_directory(chain);
            dir.init().unwrap();
            app::settings::update_settings_file(&dir, |_| {
                Some(app::settings::Settings {
                    wallets: vec![wallet(alias)],
                    ..Default::default()
                })
            })
            .await
            .unwrap();
        }
        let cube = app::settings::CubeSettings::new("Synthetic".into(), ChainId::BitcoinBlake2b)
            .with_vault(VaultIdentity::new(wallet("fork-vault").wallet_id(), None));
        assert_eq!(
            vault_settings_for_cube(&root, cube.network, &cube)
                .unwrap()
                .alias
                .as_deref(),
            Some("fork-vault")
        );
        assert!(vault_settings_for_cube(&root, ChainId::Bitcoin, &cube).is_none());
        std::fs::remove_dir_all(root.network_directory(ChainId::BitcoinBlake2b).path()).unwrap();
        assert!(vault_settings_for_cube(&root, cube.network, &cube).is_none());
        std::fs::remove_dir_all(root_path).unwrap();
    }

    #[test]
    fn invalidation_cancels_or_discards_real_post_install_completion_without_reopening_pin() {
        let _guard = app::session::test_guard();
        // This finite debug fixture moves several inline 31 KiB Tab/State
        // values through the real update path. Measured by the independent
        // reviewer: 2 MiB aborts, 2176 KiB passes (not recursive growth).
        // Give only each fixture ordering 8 MiB, with coverage headroom;
        // production State layout and the global test runner stay unchanged.
        for (completed_before_logout, local_capability) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let result = std::thread::Builder::new()
                .name(format!("fork-save-ordering-{completed_before_logout}"))
                .stack_size(8 * 1024 * 1024)
                .spawn(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(post_install_completion_ordering(
                            completed_before_logout,
                            local_capability,
                        ));
                })
                .unwrap()
                .join();
            if let Err(panic) = result {
                std::panic::resume_unwind(panic);
            }
        }
        app::session::close();
    }

    async fn post_install_completion_ordering(
        completed_before_logout: bool,
        local_capability: bool,
    ) {
        app::session::close();
        let root_path =
            std::env::temp_dir().join(format!("fork-save-cancel-{}", uuid::Uuid::new_v4()));
        let root = CoincubeDirectory::new(root_path.clone());
        root.network_directory(ChainId::BitcoinBlake2b)
            .init()
            .unwrap();
        // Stage an already-installed synthetic fork at the real Exit seam.
        // No daemon or unlock/runtime gate is used to make this test pass.
        let (mut installer, _) = Installer::new(
            root.clone(),
            bitcoin::Network::Bitcoin,
            installer::UserFlow::RestoreFromRecoveryKit { cube_uuid: None },
            false,
            None,
            None,
            None,
            false,
            None,
        )
        .expect("a Bitcoin fixture installer");
        installer.context.bitcoin_config.chain = ChainId::BitcoinBlake2b;
        installer.context.use_coincube_connect = !local_capability;
        // A restored fork Cube: the exit seam mints it from the recovered
        // signer and its chosen PIN, under the original identity.
        installer.context.recovered_signer = Some(std::sync::Arc::new(
            crate::signer::Signer::generate(bitcoin::Network::Bitcoin).unwrap(),
        ));
        installer.context.cube_id = Some("synthetic-save-cube".into());
        installer.context.cube_name = Some("fork-vault".into());
        installer.context.restore_pin = Some(zeroize::Zeroizing::new("2468".to_string()));
        let mut tab = Box::new(Tab::new(1, State::Installer(Box::new(installer))));
        let mut save = Some(tab.update(Message::Install(installer::Message::Exit(
            Some(Box::new(wallet("fork-vault"))),
            None,
        ))));
        let mut completed = if completed_before_logout {
            outputs(save.take().unwrap()).await
        } else {
            Vec::new()
        };
        if completed_before_logout {
            assert!(matches!(
                completed.as_slice(),
                [Message::ForkInstallCompleted(
                    _,
                    installer::Message::CubeSaved(Ok(_), _, _)
                )]
            ));
            assert!(app::session::pin_for("synthetic-save-cube").is_none());
        }
        let startup = tab.invalidate_fork_state(AuthChange::LogOut, false, local_capability);
        // The Home task is preserved and its actual asynchronous directory
        // result is consumed. Auth Init itself is not run by this fixture.
        for result in outputs(startup).await {
            if matches!(result, Message::Launch(home::Message::Checked { .. })) {
                let _ = tab.update(result);
            }
        }
        if let Some(save) = save {
            assert!(outputs(save).await.is_empty());
        }
        for result in completed.drain(..) {
            assert!(outputs(tab.update(result)).await.is_empty());
        }
        assert!(matches!(&tab.state, State::Home(home) if home.is_checked_for_test()));
        assert!(app::session::pin_for("synthetic-save-cube").is_none());
        std::fs::remove_dir_all(root_path).unwrap();
    }
}

#[cfg(test)]
mod layout_tests {
    #[test]
    fn tab_state_stays_within_debug_stack_budget() {
        // #481: inline Panels grew State to 32 KiB, multiplying temporaries
        // in update_inner until Windows' 2 MiB test-thread stack overflowed.
        // The lint compares variants; this also catches balanced growth.
        let bytes = std::mem::size_of::<super::State>();
        assert!(
            bytes <= 8 * 1024,
            "Tab State is {} bytes (Home {}, Installer {}, Loader {}, App {}); review stack use and box bulky state",
            bytes,
            std::mem::size_of::<crate::home::Home>(),
            std::mem::size_of::<crate::installer::Installer>(),
            std::mem::size_of::<crate::loader::Loader>(),
            std::mem::size_of::<crate::app::App>(),
        );
    }
}

#[cfg(test)]
mod seed_export_duress_routing_tests {
    use super::*;

    #[test]
    fn cancelled_or_switched_export_still_activates_verified_duress_without_session() {
        let _guard = app::session::test_guard();
        app::session::close();
        let root = std::env::temp_dir().join(format!("seed-duress-tab-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let directory = CoincubeDirectory::new(root.clone());
        let (home, startup) = home::Home::new_for_chain(directory, None);
        drop(startup);
        let mut tab = Tab::new(1, State::Home(home));
        let app_generation = app::cache::AppGeneration::next();
        tab.seed_export_origins.push((
            app_generation,
            root.clone(),
            "verified-cube".into(),
            crate::chain::ChainId::Bitcoin,
        ));
        let proof = crate::services::unlock::throttle::verified_seed_export_duress_for_test(
            root.clone(),
            "verified-cube".into(),
            crate::chain::ChainId::Bitcoin,
            app_generation,
        );
        drop(tab.update(Message::LocalDuress(proof)));
        assert!(matches!(tab.state, State::DuressActive(_)));
        assert!(!app::session::is_open());
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A duress PIN for the other Cube of a cross-Cube Transfer is minted
    /// with the open Cube as its origin, so the hosting tab activates it.
    #[test]
    fn other_cube_transfer_duress_activates_from_the_open_cubes_app() {
        let _guard = app::session::test_guard();
        app::session::close();
        let root =
            std::env::temp_dir().join(format!("transfer-duress-tab-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let (home, startup) = home::Home::new_for_chain(CoincubeDirectory::new(root.clone()), None);
        drop(startup);
        let mut tab = Tab::new(1, State::Home(home));
        let app_generation = app::cache::AppGeneration::next();
        tab.seed_export_origins.push((
            app_generation,
            root.clone(),
            "open-cube".into(),
            crate::chain::ChainId::Bitcoin,
        ));
        let proof = crate::services::unlock::throttle::destination_unlock_duress(
            &root,
            "open-cube",
            crate::chain::ChainId::Bitcoin,
            app_generation,
        );
        drop(tab.update(Message::Run(app::Message::View(
            app::view::Message::DuressActivateLocal(proof),
        ))));
        assert!(matches!(tab.state, State::DuressActive(_)));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unrelated_or_replayed_proof_cannot_activate_or_clear_another_session() {
        let _guard = app::session::test_guard();
        let root = std::env::temp_dir().join(format!("seed-duress-other-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let (home, startup) = home::Home::new_for_chain(CoincubeDirectory::new(root.clone()), None);
        drop(startup);
        let mut tab = Tab::new(1, State::Home(home));
        let app_generation = app::cache::AppGeneration::next();
        tab.seed_export_origins.push((
            app_generation,
            root.clone(),
            "expected".into(),
            crate::chain::ChainId::Bitcoin,
        ));
        app::session::open("other-cube", zeroize::Zeroizing::new("2468".into()));
        let forged = crate::services::unlock::throttle::verified_seed_export_duress_for_test(
            root.clone(),
            "unrelated".into(),
            crate::chain::ChainId::Bitcoin,
            app_generation,
        );
        assert_eq!(tab.update(Message::LocalDuress(forged)).units(), 0);
        assert!(matches!(tab.state, State::Home(_)));
        assert_eq!(
            app::session::current_cube_id().as_deref(),
            Some("other-cube")
        );
        let proof = crate::services::unlock::throttle::verified_seed_export_duress_for_test(
            root.clone(),
            "expected".into(),
            crate::chain::ChainId::Bitcoin,
            app_generation,
        );
        drop(tab.update(Message::LocalDuress(proof.clone())));
        assert!(matches!(tab.state, State::DuressActive(_)));
        assert!(!app::session::is_open());
        assert_eq!(tab.update(Message::LocalDuress(proof)).units(), 0);
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(all(test, feature = "mcp-proposals"))]
mod mcp_proposal_routing_tests {
    use super::*;
    use crate::installer::proposal::tests::TestDir;
    use coincube_core::miniscript::bitcoin::Network;
    fn proposal_tab(
        root: &std::path::Path,
    ) -> (Tab, std::sync::Arc<crate::installer::proposal::Session>) {
        proposal_tab_on_chain(root, crate::chain::ChainId::Regtest)
    }
    fn proposal_tab_on_chain(
        root: &std::path::Path,
        chain: crate::chain::ChainId,
    ) -> (Tab, std::sync::Arc<crate::installer::proposal::Session>) {
        let (ctx, proposal) =
            crate::installer::proposal::tests::authenticated_fixture_for_chain(root, chain);
        let cube = crate::app::settings::Settings::from_file(
            &ctx.coincube_directory.network_directory(chain),
        )
        .unwrap()
        .cubes
        .remove(0);
        let (mut installer, _) = Installer::try_new_for_chain(
            ctx.coincube_directory.clone(),
            chain,
            UserFlow::CreateWallet,
            true,
            Some(cube),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        installer.context = ctx;
        (Tab::new(1, State::Installer(Box::new(installer))), proposal)
    }
    #[test]
    fn mcp_proposal_completion_locks_every_production_chain_before_native_reopen() {
        let _guard = crate::app::session::test_guard();
        for network in coincube_mcp::Chain::ALL {
            let root = TestDir::new();
            let chain = network.as_str().parse().unwrap();
            let (mut tab, proposal) = proposal_tab_on_chain(root.path(), chain);
            let State::Installer(installer) = &mut tab.state else {
                panic!()
            };
            installer.proposal_install_dispatched = true;
            let cube = installer.cube_settings.clone().unwrap();
            let _ = tab.update(Message::Install(installer::Message::CubeSaved(
                Ok((cube, None, Err(Default::default()))),
                None,
                None,
            )));
            assert!(matches!(tab.state, State::Home(_)));
            assert!(!proposal.active());
            assert!(!crate::app::session::is_open());
        }
    }
    #[test]
    fn rejected_proposal_handoff_returns_to_the_native_chain_with_an_error() {
        use crate::chain::ChainId;
        let _guard = crate::app::session::test_guard();
        for (target, proposed) in [
            (ChainId::Bitcoin, ChainId::BitcoinBlake2b),
            (ChainId::BitcoinBlake2b, ChainId::Bitcoin),
        ] {
            let root = TestDir::new();
            let (prepared, original) = proposal_tab_on_chain(root.path(), target);
            let State::Installer(mut install) = prepared.state else {
                panic!()
            };
            install.context.mcp_proposal = None;
            drop(original);
            let cube = install.cube_settings.clone().unwrap();

            let foreign = TestDir::new();
            let (mut context, session) =
                crate::installer::proposal::tests::fixture_for_chain(foreign.path(), proposed);
            context.mcp_proposal = None;
            drop(context);
            let session = Arc::try_unwrap(session).ok().unwrap();
            assert!(session.active());
            let (home, startup) = Home::new_for_chain(
                CoincubeDirectory::new(root.path().to_path_buf()),
                Some(target),
            );
            drop(startup);
            let mut tab = Tab::new(1, State::Home(home));
            drop(tab.open_mcp_proposal_handoff(
                *install,
                app::local_mcp::Settings::default(),
                session,
            ));
            let State::Home(home) = &tab.state else {
                panic!("a refused handoff must discard the ordinary installer")
            };
            assert_eq!(home.chain_for_test(), target);
            assert_eq!(home.error(), Some(
                "This proposal belongs to a different network than this Cube. Reopen the Cube and prepare a new proposal."
            ));
            // Deliver the startup feature result through the real tab route;
            // the initial synchronous launcher state is not the final screen.
            drop(
                tab.update(Message::Launch(home::Message::GlobalFeatureLoaded(
                    0, false,
                ))),
            );
            let State::Home(home) = &tab.state else {
                panic!("startup must leave the rejected handoff locked")
            };
            assert_eq!(home.chain_for_test(), target);
            assert_eq!(home.error(), Some(
                "This proposal belongs to a different network than this Cube. Reopen the Cube and prepare a new proposal."
            ));
            let root = CoincubeDirectory::new(root.path().to_path_buf());
            for queued in [
                home::Message::Install(root.clone(), target, UserFlow::CreateWallet, None),
                home::Message::Run(
                    root.clone(),
                    app::config::Config::new(false),
                    target,
                    cube.clone(),
                ),
                home::Message::RunFromFloor(
                    root.clone(),
                    app::config::Config::new(false),
                    target,
                    cube.clone(),
                    0,
                ),
                home::Message::RunToRecovery(
                    root.clone(),
                    app::config::Config::new(false),
                    target,
                    cube.clone(),
                ),
                home::Message::CubeCreated(Ok(cube.clone())),
                home::Message::StartRecovery,
            ] {
                assert!(tab.validate_home_exit(&queued).is_err());
                assert_eq!(tab.update(Message::Launch(queued)).units(), 0);
                assert!(matches!(tab.state, State::Home(_)));
                assert!(tab.pending_recovery_route.is_none());
            }
            assert!(!crate::app::session::is_open());
        }
    }
    #[test]
    fn proposal_back_and_lock_never_reopen_an_app_from_retained_clients() {
        let _guard = crate::app::session::test_guard();
        for manual_lock in [false, true] {
            let root = TestDir::new();
            let (mut tab, proposal) = proposal_tab(root.path());
            assert!(proposal.active());
            let _ = tab.update(if manual_lock {
                Message::LockCube
            } else {
                Message::Install(installer::Message::BackToApp(Network::Regtest))
            });
            assert!(matches!(tab.state, State::Home(_)));
            assert!(!proposal.active());
            assert!(!crate::app::session::is_open());
        }
    }
    #[test]
    fn proposal_exit_preserves_exact_chain_for_back_lock_and_expiry() {
        use crate::app::settings::global::GlobalSettings;
        let _guard = crate::app::session::test_guard();
        for network in coincube_mcp::Chain::ALL {
            for exit in 0..4 {
                let root = TestDir::new();
                // Match native admission of the test networks; retain the
                // launcher's existing developer-mode preference behavior.
                GlobalSettings::update_developer_mode(
                    &GlobalSettings::path(&CoincubeDirectory::new(root.path().to_path_buf())),
                    true,
                )
                .unwrap();
                let chain = network.as_str().parse().unwrap();
                let (mut tab, proposal) = proposal_tab_on_chain(root.path(), chain);
                let task = match exit {
                    // The generic navigation message has only a Bitcoin
                    // encoding; the proposal must retain its own exact chain.
                    0 => tab.update(Message::Install(installer::Message::BackToApp(
                        Network::Regtest,
                    ))),
                    1 => tab.update(Message::LockCube),
                    2 => {
                        crate::app::session::close();
                        tab.on_tick()
                    }
                    _ => {
                        crate::app::session::age_for_proposal_test(
                            Tab::IDLE_LOCK_AFTER + std::time::Duration::from_secs(1),
                        );
                        tab.on_tick()
                    }
                };
                drop(task);
                let State::Home(home) = &tab.state else {
                    panic!("proposal exit must return to the locked launcher")
                };
                assert_eq!(home.chain_for_test(), chain, "exit {exit}");
                assert!(!proposal.active());
                assert!(!crate::app::session::is_open());
            }
        }
    }
    #[test]
    fn proposal_closed_generation_drops_setup_before_admission() {
        let _guard = crate::app::session::test_guard();
        let root = TestDir::new();
        let (mut tab, proposal) = proposal_tab(root.path());
        crate::app::session::close();
        let _ = tab.on_tick();
        assert!(matches!(tab.state, State::Home(_)));
        assert!(!proposal.active());
        assert!(!root.path().join("regtest/data").exists());
    }
    #[test]
    fn proposal_pending_install_cannot_back_out_and_completion_requires_unlock() {
        let _guard = crate::app::session::test_guard();
        let root = TestDir::new();
        let (mut tab, proposal) = proposal_tab(root.path());
        let State::Installer(installer) = &mut tab.state else {
            panic!()
        };
        installer.proposal_install_dispatched = true;
        let cube = installer.cube_settings.clone().unwrap();
        let _ = tab.update(Message::Install(installer::Message::BackToApp(
            Network::Regtest,
        )));
        assert!(matches!(tab.state, State::Installer(_)));
        let _ = tab.update(Message::LockCube);
        let State::Installer(installer) = &tab.state else {
            panic!()
        };
        assert!(installer.proposal_locked);
        assert!(!proposal.active());
        drop(installer.view()); // Only locked text, no old step rendering.
        let _ = tab.update(Message::Install(installer::Message::BackToApp(
            Network::Regtest,
        )));
        assert!(matches!(tab.state, State::Installer(_)));
        let _ = tab.update(Message::Install(installer::Message::CubeSaved(
            Ok((cube, None, Err(Default::default()))),
            None,
            None,
        )));
        assert!(matches!(tab.state, State::Home(_)));
        assert!(!crate::app::session::is_open());
    }
    #[test]
    fn proposal_idle_timeout_discards_unadmitted_setup_and_hides_admitted_work() {
        let _guard = crate::app::session::test_guard();
        for pending in [false, true] {
            let root = TestDir::new();
            let (mut tab, proposal) = proposal_tab(root.path());
            if let State::Installer(installer) = &mut tab.state {
                installer.proposal_install_dispatched = pending;
            }
            crate::app::session::age_for_proposal_test(
                Tab::IDLE_LOCK_AFTER + std::time::Duration::from_secs(1),
            );
            let _ = tab.on_tick();
            assert!(!proposal.active());
            assert!(!crate::app::session::is_open());
            if pending {
                let State::Installer(installer) = &tab.state else {
                    panic!()
                };
                assert!(installer.proposal_locked);
            } else {
                assert!(matches!(tab.state, State::Home(_)));
            }
        }
    }
    #[test]
    fn proposal_association_failure_can_exit_without_reopening_or_retrying() {
        let _guard = crate::app::session::test_guard();
        for locked in [false, true] {
            let root = TestDir::new();
            let (mut tab, proposal) = proposal_tab(root.path());
            if let State::Installer(installer) = &mut tab.state {
                installer.proposal_install_dispatched = true;
            }
            if locked {
                let _ = tab.update(Message::LockCube);
            }
            let _ = tab.update(Message::Install(installer::Message::CubeSaved(
                Err("synthetic association failure".into()),
                None,
                None,
            )));
            let State::Installer(installer) = &tab.state else {
                panic!()
            };
            assert!(installer.proposal_finished);
            assert!(installer.proposal_locked);
            assert!(installer.proposal_failure.is_some());
            assert!(!proposal.active());
            drop(installer.view());
            let retry = tab.update(Message::Install(installer::Message::RetryCubeSave));
            assert_eq!(retry.units(), 0);
            let _ = tab.update(Message::Install(installer::Message::BackToApp(
                Network::Regtest,
            )));
            assert!(matches!(tab.state, State::Home(_)));
            assert!(!crate::app::session::is_open());
        }
    }
    #[test]
    fn ordinary_native_failure_releases_reservation_only_after_owned_cleanup() {
        let _guard = crate::app::session::test_guard();
        let root = TestDir::new();
        let (mut tab, _) = proposal_tab(root.path());
        let State::Installer(installer) = &mut tab.state else {
            panic!()
        };
        installer.context.mcp_proposal = None;
        let ctx = installer.context.clone();
        *ctx.creation_lease.lock().unwrap() = crate::installer::proposal::reserve(&ctx).unwrap();
        let wallet = crate::app::settings::WalletId::generate(ctx.descriptor.as_ref().unwrap());
        let directory = ctx
            .coincube_directory
            .network_directory(crate::chain::ChainId::Regtest)
            .coincubed_data_directory(&wallet);
        directory.init().unwrap();
        // A second rejected request does not own the first operation's lease.
        let _ = tab.update(Message::Install(installer::Message::Installed(
            Some(wallet.clone()),
            Err(installer::Error::CreationAdmission("duplicate".into())),
        )));
        assert!(ctx.creation_lease.lock().unwrap().is_some());
        assert!(directory.path().exists());
        // An ordinary failed operation completes its real cleanup before release.
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _enter = runtime.enter();
        let _ = tab.update(Message::Install(installer::Message::Installed(
            Some(wallet),
            Err(installer::Error::Unexpected(
                "synthetic install failure".into(),
            )),
        )));
        assert!(!directory.path().exists());
        assert!(ctx.creation_lease.lock().unwrap().is_none());
        let _retry = crate::installer::proposal::reserve(&ctx)
            .expect("same-context retry must regain the reservation");
        crate::app::session::close();
    }
}

#[cfg(test)]
mod opening_tests {
    use super::{home, unlock_state, Message, State, Tab};
    use crate::app::settings::CubeSettings;
    use crate::chain::ChainId;
    use coincube_core::miniscript::bitcoin::Network;
    use iced::Task;

    fn datadir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "coincube-opening-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn floor() -> home::LauncherSceneContext {
        home::LauncherSceneContext {
            selected: home::CubeCatalogKey {
                chain: ChainId::Bitcoin,
                cube_id: "everyday".into(),
            },
            page: 0,
            selected_slot: 0,
            connect: String::new(),
            wallets: "Not yet known".into(),
            peers: Vec::new(),
            pages: 1,
            chrome: Default::default(),
        }
    }

    /// A tab on a PIN screen that was opened from the floor and has just
    /// had its PIN submitted: the loading view is up, classification runs.
    fn submitted(root: &std::path::Path) -> Tab {
        submitted_with(root, None)
    }

    fn submitted_with(
        root: &std::path::Path,
        wallet_settings: Option<crate::app::settings::WalletSettings>,
    ) -> Tab {
        let cube = CubeSettings::new("Everyday".into(), ChainId::Bitcoin);
        let state = unlock_state(
            cube,
            root.to_path_buf(),
            crate::pin_entry::PinEntrySuccess::LoadApp {
                datadir: crate::dir::CoincubeDirectory::new(root.to_path_buf()),
                config: crate::app::Config::new(false),
                network: Network::Bitcoin,
                internal_bitcoind: None,
                backup: None,
                wallet_settings,
                connect_client: None,
            },
            None,
        );
        let mut tab = Tab::new(1, state);
        let State::PinEntry(pin) = &mut tab.state else {
            unreachable!("a PIN Cube");
        };
        pin.start_loading_for_test();
        tab.unlock_floor = Some(floor());
        tab
    }

    #[test]
    fn the_cube_opens_only_once_its_pin_is_verified() {
        let root = datadir();
        let mut tab = submitted(&root);
        // Classifying: a wrong or duress PIN can still end it, so the Cube
        // keeps its unlock face and the floor it stands on.
        let result = tab.track_opening(false, Task::none());
        drop(result);
        assert!(tab.opening.is_none());
        assert!(tab.unlock_floor.is_some());
        // Verified: the opening takes the floor and holds the load's handle.
        let result = tab.track_opening(true, Task::done(Message::CancelOpening));
        let opening = tab.opening.as_ref().expect("a verified PIN opens the Cube");
        assert!(opening.scene.floor().is_some());
        assert_eq!(opening.loads.len(), 1);
        // Without a Vault there is no daemon: the wallets load next.
        assert_eq!(
            opening.scene.stage(),
            home::launcher_opening::Stage::AlmostThere
        );
        assert!(tab.unlock_floor.is_none());
        drop(result);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A verified passkey opens the Cube exactly as a verified PIN does
    /// (Robert, 2026-11-27: "this passkey path also uses the same loading
    /// screen as the PIN one"). There is no PIN check to wait for, so the
    /// update that enters the passkey's Opening phase starts the opening:
    /// from the floor or the list, with motion or without. The tab then
    /// draws the opening face (its heading names the Cube, then the Cube
    /// loader: the turning Cube, the quote, the stage), not the passkey
    /// screen.
    #[test]
    fn a_verified_passkey_opens_through_the_same_face_as_a_pin() {
        use crate::app::view::shared::landing::capture;
        use home::launcher_opening::{Opening, Stage};
        let root = datadir();
        for from_floor in [true, false] {
            for reduced in [false, true] {
                let cube = CubeSettings::new("Everyday".into(), ChainId::Bitcoin).with_passkey(
                    crate::app::settings::PasskeyMetadata {
                        credential_id: "Y3JlZC1pZA==".to_string(),
                        rp_id: "coincube.io".to_string(),
                        created_at: 1_786_122_245,
                        label: None,
                    },
                );
                let state = unlock_state(
                    cube,
                    root.clone(),
                    crate::pin_entry::PinEntrySuccess::LoadApp {
                        datadir: crate::dir::CoincubeDirectory::new(root.clone()),
                        config: crate::app::Config::new(false),
                        network: Network::Bitcoin,
                        internal_bitcoind: None,
                        backup: None,
                        wallet_settings: None,
                        connect_client: None,
                    },
                    None,
                );
                let mut tab = Tab::new(1, state);
                tab.system_reduces_motion = Some(reduced);
                if from_floor {
                    tab.unlock_floor = Some(floor());
                }
                let State::PasskeyUnlock(passkey) = &mut tab.state else {
                    unreachable!("a passkey Cube");
                };
                passkey.enter_opening_for_test();
                let quote = passkey.loading_quote().clone();
                // The ceremony's next poll is the update that lands in Opening;
                // the tab's own update follows it with `track_opening`.
                drop(tab.update(Message::PasskeyUnlock(crate::passkey_unlock::Message::Tick)));
                let case = format!("floor {from_floor}, reduced {reduced}");
                let opening = tab.opening.as_mut().unwrap_or_else(|| {
                    panic!("{}", format!("{case}: a verified passkey opens the Cube"))
                });
                assert_eq!(opening.scene.floor().is_some(), from_floor, "{case}");
                assert_eq!(opening.scene.stage(), Stage::AlmostThere, "{case}");
                assert_eq!(opening.reduced, reduced, "{case}");
                assert!(
                    tab.unlock_floor.is_none(),
                    "{}",
                    format!("{case}: the opening took the floor")
                );
                // Well into the opening, past the tumble, so the face's
                // content shows on the floor too.
                opening.scene = Opening::new(
                    from_floor.then(floor),
                    reduced,
                    Stage::AlmostThere,
                    std::time::Instant::now() - std::time::Duration::from_secs(5),
                );
                let shown = capture::inspect_filled(
                    &format!("passkey-opening-face-{from_floor}-{reduced}"),
                    tab.view(Default::default()),
                    (1024, 768),
                    "dark",
                    coincube_ui::theme::Theme::dark(),
                    (1024, 768),
                );
                assert!(
                    shown.contains(coincube_ui::locale::Text::Opening.get()),
                    "{}",
                    format!("{case}")
                );
                assert!(
                    shown.contains("Everyday"),
                    "{}",
                    format!("{case}: the face names the Cube")
                );
                let side = shown.turning_cubes().first().map_or(0.0, |cube| cube.width);
                assert!(
                    side == crate::loader::CUBE_LOADER_SIZE
                        || side == crate::loader::CUBE_LOADER_COMPACT_SIZE,
                    "{}",
                    format!("{case}: the Cube loader's Cube, not {side} px")
                );
                shown.assert_cube_loader(
                    &case,
                    side,
                    quote.localized_text(),
                    &format!("\u{2014} {}, {}", quote.author, quote.source),
                    Stage::AlmostThere.text(),
                );
                // The face is built inside `responsive`, at layout, after
                // `Tab::view` returned: the opening's own preference must
                // still reach its Cube.
                assert_eq!(
                    shown.still_cubes().len(),
                    usize::from(reduced),
                    "{case}: the Cube holds still exactly under reduced motion"
                );
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// The passkey prompt's wait (a 24 px turning Cube under "Confirm with
    /// Touch ID") is also built inside `responsive`. Under reduced motion it
    /// holds the logo pose, on the floor and in the list.
    #[test]
    fn the_passkey_prompt_holds_its_cube_still_under_reduced_motion() {
        use crate::app::view::shared::landing::capture;
        let root = datadir();
        for from_floor in [true, false] {
            for reduced in [false, true] {
                let cube = CubeSettings::new("Everyday".into(), ChainId::Bitcoin).with_passkey(
                    crate::app::settings::PasskeyMetadata {
                        credential_id: "Y3JlZC1pZA==".to_string(),
                        rp_id: "coincube.io".to_string(),
                        created_at: 1_786_122_245,
                        label: None,
                    },
                );
                let state = unlock_state(
                    cube,
                    root.clone(),
                    crate::pin_entry::PinEntrySuccess::LoadApp {
                        datadir: crate::dir::CoincubeDirectory::new(root.clone()),
                        config: crate::app::Config::new(false),
                        network: Network::Bitcoin,
                        internal_bitcoind: None,
                        backup: None,
                        wallet_settings: None,
                        connect_client: None,
                    },
                    None,
                );
                let mut tab = Tab::new(1, state);
                tab.set_reduce_motion(reduced);
                if from_floor {
                    tab.unlock_floor = Some(floor());
                }
                let State::PasskeyUnlock(passkey) = &mut tab.state else {
                    unreachable!("a passkey Cube");
                };
                passkey.enter_authenticating_for_test();
                let case = format!("passkey-prompt-floor-{from_floor}-reduced-{reduced}");
                let shown = capture::inspect_filled(
                    &case,
                    tab.view(Default::default()),
                    (1024, 768),
                    "dark",
                    coincube_ui::theme::Theme::dark(),
                    (1024, 768),
                );
                assert!(shown.contains("Confirm with Touch ID"), "{}", case);
                let cubes = shown.turning_cubes();
                assert_eq!(cubes.len(), 1, "{case}: {cubes:?}");
                assert_eq!((cubes[0].width, cubes[0].height), (24.0, 24.0), "{}", case);
                assert_eq!(shown.still_cubes().len(), usize::from(reduced), "{}", case);
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A Cube whose Bitcoin wallet is imported has no Vault id, but its
    /// unlock carries wallet settings and routes to the Loader. The opening
    /// has to start where the Loader does, or the stage line and the light
    /// step back when the Loader takes over.
    #[test]
    fn an_imported_wallet_opens_at_the_loaders_first_stage() {
        let root = datadir();
        let imported: crate::app::settings::WalletSettings =
            serde_json::from_value(serde_json::json!({
                "name": "imported", "alias": null, "descriptor_checksum": "imported",
                "pinned_at": null
            }))
            .unwrap();
        let mut tab = submitted_with(&root, Some(imported));
        let State::PinEntry(pin) = &tab.state else {
            unreachable!("a PIN Cube");
        };
        assert!(pin.cube().vault_wallet_id.is_none());
        drop(tab.track_opening(true, Task::none()));
        let opening = tab.opening.as_ref().expect("a verified PIN opens the Cube");
        assert_eq!(
            opening.scene.stage(),
            home::launcher_opening::Stage::Connecting
        );
        assert_eq!(
            loader_at_connecting(&root).opening_stage(),
            Some(home::launcher_opening::Stage::Connecting)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A PIN Cube on disk (seed under "1234") and listed in `settings.json`,
    /// with `slot` as its recorded second slot.
    async fn cube_on_disk(
        root: &std::path::Path,
        slot: Option<String>,
    ) -> (CubeSettings, crate::dir::NetworkDirectory) {
        use crate::app::settings::{update_settings_file, Settings};
        use coincube_core::miniscript::bitcoin::secp256k1::Secp256k1;
        use coincube_core::signer::{MasterSigner, MASTER_SEED_LABEL};

        let secp = Secp256k1::signing_only();
        let signer = MasterSigner::generate(Network::Bitcoin).unwrap();
        let mut cube = CubeSettings::new("Everyday".into(), ChainId::Bitcoin);
        cube.created_at = 1000;
        cube.master_signer_fingerprint = Some(signer.fingerprint(&secp));
        cube.duress_slot_file = slot;
        signer
            .store_encrypted(
                root,
                Network::Bitcoin,
                &secp,
                Some((format!("{}{}", MASTER_SEED_LABEL, 1000), 1000)),
                "1234",
                &cube.id,
                None,
            )
            .unwrap();
        let network_dir = crate::dir::CoincubeDirectory::new(root.to_path_buf())
            .network_directory(ChainId::Bitcoin);
        network_dir.init().unwrap();
        let listed = cube.clone();
        update_settings_file(&network_dir, |_| {
            Some(Settings {
                cubes: vec![listed],
                ..Default::default()
            })
        })
        .await
        .unwrap();
        (cube, network_dir)
    }

    #[tokio::test]
    async fn only_a_verified_full_wipe_slot_can_resume_the_original_legacy_journal() {
        use crate::services::duress::{
            journal::{resume_legacy_full_wipe, WipeJournal, WipeKind, WIPE_JOURNAL_FILE},
            DuressLocalState,
        };
        use crate::services::unlock::marker;
        let root = datadir();
        let slot = marker::new_file_name(1000);
        let (cube, _) = cube_on_disk(&root, Some(slot.clone())).await;
        marker::write(&root, ChainId::Bitcoin, &cube.id, &slot, "8765", None).unwrap();
        let journal = WipeJournal::new(&root);
        let path = root.join(WIPE_JOURNAL_FILE);
        // Old keyless builds emitted an empty journal before setting wipe_pending.
        std::fs::write(&path, []).unwrap();
        super::complete_pending_wipe(&root, &journal);
        assert!(journal.is_pending());
        let resume = |pin: &str| {
            resume_legacy_full_wipe(&root, &cube.id, || {
                Ok(zeroize::Zeroizing::new(pin.to_owned()))
            })
        };
        assert!(
            resume("1234").is_err(),
            "regular PIN cannot authorize deletion"
        );
        assert!(
            resume("8888").is_err(),
            "wrong PIN cannot authorize deletion"
        );
        assert_eq!(std::fs::read(&path).unwrap(), Vec::<u8>::new());

        // Even replacement with identical legacy bytes invalidates a delayed proof.
        assert!(resume_legacy_full_wipe(&root, &cube.id, || {
            crate::services::duress::write_bytes_atomic(&path, &[])?;
            Ok(zeroize::Zeroizing::new("8765".into()))
        })
        .is_err());
        assert!(resume_legacy_full_wipe(&root, &cube.id, || {
            journal.mark_pending_selective("")?;
            Ok(zeroize::Zeroizing::new("8765".into()))
        })
        .is_err());
        assert_eq!(journal.pending_kind(), Some(WipeKind::Selective));

        std::fs::write(&path, []).unwrap();
        let prior = DuressLocalState {
            decoy_cube_id: Some("separate-cube".into()),
            ..Default::default()
        };
        prior.save(&root).unwrap();
        assert!(
            resume("8765").is_err(),
            "existing Decoy enrollment takes precedence"
        );
        DuressLocalState::default().save(&root).unwrap();
        resume("8765").unwrap();
        assert_eq!(journal.pending_kind(), Some(WipeKind::Full));
        super::complete_pending_wipe(&root, &journal);
        assert!(!journal.is_pending());
        assert!(DuressLocalState::load(&root).unwrap().active);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn legacy_full_wipe_requires_a_committed_local_enrollment_when_recorded() {
        use crate::services::duress::{
            commit_slot_enrollment,
            journal::{resume_legacy_full_wipe, WipeJournal, WipeKind, WIPE_JOURNAL_FILE},
            DuressLocalState,
        };
        use crate::services::unlock::marker;
        let root = datadir();
        let slot = marker::new_file_name(1000);
        let (cube, _) = cube_on_disk(&root, Some(slot.clone())).await;
        marker::write(&root, ChainId::Bitcoin, &cube.id, &slot, "8765", None).unwrap();
        let path = root.join(WIPE_JOURNAL_FILE);
        std::fs::write(&path, []).unwrap();
        let enrollment = uuid::Uuid::new_v4();
        let modern = DuressLocalState {
            enrolled: true,
            locally_armed: Some(true),
            armed_cube_ids: vec![cube.id.clone()],
            slot_enrollment: Some(enrollment),
            ..Default::default()
        };
        let reject = |st: &DuressLocalState| {
            st.save(&root).unwrap();
            assert!(resume_legacy_full_wipe(&root, &cube.id, || panic!(
                "ineligible before prompting"
            ))
            .is_err());
            assert!(std::fs::read(&path).unwrap().is_empty());
        };
        reject(&DuressLocalState {
            arming: true,
            ..Default::default()
        });
        reject(&DuressLocalState {
            enrolled: true,
            locally_armed: Some(false),
            ..Default::default()
        });
        reject(&modern); // state published but no commit witness
        commit_slot_enrollment(&root, uuid::Uuid::new_v4()).unwrap();
        reject(&modern); // superseded
        reject(&DuressLocalState::default()); // orphaned modern witness
        commit_slot_enrollment(&root, enrollment).unwrap();
        reject(&DuressLocalState {
            armed_cube_ids: vec!["another".into()],
            ..modern.clone()
        });
        modern.save(&root).unwrap();
        resume_legacy_full_wipe(&root, &cube.id, || {
            Ok(zeroize::Zeroizing::new("8765".into()))
        })
        .unwrap();
        assert_eq!(WipeJournal::new(&root).pending_kind(), Some(WipeKind::Full));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn legacy_full_wipe_rechecks_slot_selection_bytes_and_identity_after_prompt() {
        use crate::app::settings::{Settings, SETTINGS_FILE_NAME};
        use crate::services::duress::{
            journal::{resume_legacy_full_wipe, WIPE_JOURNAL_FILE},
            write_bytes_atomic,
        };
        use crate::services::unlock::marker;
        let root = datadir();
        let slot = marker::new_file_name(1000);
        let (cube, dir) = cube_on_disk(&root, Some(slot.clone())).await;
        let path = marker::path(&root, cube.network, &slot);
        let other = marker::new_file_name(1000);
        marker::write(&root, cube.network, &cube.id, &slot, "8765", None).unwrap();
        marker::write(&root, cube.network, &cube.id, &other, "4321", None).unwrap();
        let before = std::fs::read(&path).unwrap();
        let after = std::fs::read(marker::path(&root, cube.network, &other)).unwrap();
        let journal = root.join(WIPE_JOURNAL_FILE);
        std::fs::write(&journal, []).unwrap();
        assert!(resume_legacy_full_wipe(&root, &cube.id, || {
            write_bytes_atomic(&path, &before)?;
            Ok(zeroize::Zeroizing::new("8765".into()))
        })
        .is_err());
        assert!(resume_legacy_full_wipe(&root, &cube.id, || {
            std::fs::write(&path, &after)?;
            Ok(zeroize::Zeroizing::new("4321".into()))
        })
        .is_err());
        std::fs::write(&path, before).unwrap();
        assert!(resume_legacy_full_wipe(&root, &cube.id, || {
            let mut settings = Settings::from_file(&dir).unwrap();
            settings.cubes[0].duress_slot_file = Some(other);
            write_bytes_atomic(
                &dir.path().join(SETTINGS_FILE_NAME),
                &serde_json::to_vec(&settings).unwrap(),
            )?;
            Ok(zeroize::Zeroizing::new("8765".into()))
        })
        .is_err());
        assert!(std::fs::read(&journal).unwrap().is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Start the unlock's seed-file step, poll it once so the work has
    /// begun, then drop it the way Cancel drops the unlock's load.
    async fn start_then_cancel(
        root: &std::path::Path,
        network_dir: &crate::dir::NetworkDirectory,
        cube: &CubeSettings,
    ) {
        use std::future::Future;
        let mut load = Box::pin(super::migrate_seed_files_on_unlock(
            root.to_path_buf(),
            network_dir.clone(),
            cube.clone(),
            zeroize::Zeroizing::new("1234".to_string()),
        ));
        std::future::poll_fn(|cx| {
            assert!(
                load.as_mut().poll(cx).is_pending(),
                "one Argon2 pass is not instant"
            );
            std::task::Poll::Ready(())
        })
        .await;
        drop(load);
    }

    /// Wait for `done`, or fail with `what` after two minutes.
    async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while !done() {
            assert!(std::time::Instant::now() < deadline, "{}", what);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// Cancel drops the unlock's load mid-way. If that lands after the second
    /// slot is written but before its name is recorded, the slot is
    /// unreachable and the next unlock mints another. The name must still
    /// reach `settings.json`, and the next unlock must reuse that slot.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancel_mid_backfill_still_records_the_second_slot() {
        use crate::app::settings::Settings;
        use coincube_core::signer::MasterSigner;

        let root = datadir();
        let (cube, network_dir) = cube_on_disk(&root, None).await;
        let folder = MasterSigner::mnemonics_folder(&root, Network::Bitcoin);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);

        start_then_cancel(&root, &network_dir, &cube).await;
        let recorded = || Settings::from_file(&network_dir).unwrap().cubes[0].clone();
        eventually("the cancelled backfill never recorded its slot", || {
            recorded().duress_slot_file.is_some()
        })
        .await;
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 2);

        // The next unlock finds the recorded slot and mints nothing.
        let again = super::migrate_seed_files_on_unlock(
            root.clone(),
            network_dir.clone(),
            recorded(),
            zeroize::Zeroizing::new("1234".to_string()),
        )
        .await;
        assert!(matches!(
            &again,
            Ok(Ok(m)) if m.slot_file == recorded().duress_slot_file
        ));
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 2);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// The unlock's copy of the Cube names no second slot, and `settings.json`
    /// cannot be read again under the lock. An enrollment may have recorded
    /// a slot since that copy was taken, so nothing is backfilled from it: a
    /// decoy minted here would later be recorded in the enrolled slot's
    /// place. The migration reports the failure and writes no file.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_settings_re_read_migrates_nothing() {
        use crate::app::settings::SETTINGS_FILE_NAME;
        use coincube_core::signer::MasterSigner;

        let root = datadir();
        let (cube, network_dir) = cube_on_disk(&root, None).await;
        let folder = MasterSigner::mnemonics_folder(&root, Network::Bitcoin);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
        let settings_file = network_dir.path().join(SETTINGS_FILE_NAME);
        std::fs::write(&settings_file, b"not json").unwrap();

        let migrated = super::migrate_seed_files_on_unlock(
            root.clone(),
            network_dir.clone(),
            cube,
            zeroize::Zeroizing::new("1234".to_string()),
        )
        .await;
        assert!(
            matches!(
                &migrated,
                Ok(Err(crate::services::unlock::UnlockError::Io(_)))
            ),
            "the migration ran on the unlock's own copy of the Cube"
        );
        assert_eq!(
            std::fs::read_dir(&folder).unwrap().count(),
            1,
            "a second slot was minted from a copy that may be out of date"
        );
        assert_eq!(std::fs::read(&settings_file).unwrap(), b"not json");
        std::fs::remove_dir_all(root).unwrap();
    }

    /// The same Cancel, on an enrolled Cube whose slot migration replaces.
    /// The marker is gone once the slot is rewritten; if the disarm did not
    /// follow, `duress.json` would keep claiming an enrolment nothing
    /// triggers, and the next unlock, with current files, would never notice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancel_mid_migration_still_disarms_a_replaced_duress_marker() {
        use crate::services::duress::DuressLocalState;
        use crate::services::unlock::marker;

        let root = datadir();
        // A slot at the wrong wire version: an ungated Cube with no device
        // secret targets v2, so this v3 slot is rewritten as a decoy.
        let slot = marker::new_file_name(1000);
        let (cube, network_dir) = cube_on_disk(&root, Some(slot.clone())).await;
        let secret: coincube_core::seed_crypt::DeviceSecret = zeroize::Zeroizing::new([0x33; 32]);
        marker::write_decoy(&root, ChainId::Bitcoin, &cube.id, &slot, Some(&secret)).unwrap();
        DuressLocalState {
            enrolled: true,
            ..Default::default()
        }
        .save(&root)
        .unwrap();

        start_then_cancel(&root, &network_dir, &cube).await;
        eventually("the cancelled migration never disarmed duress", || {
            !DuressLocalState::load(&root).unwrap().enrolled
        })
        .await;

        // The next unlock: its files are current, so its own migration has
        // nothing to report. The warning the cancelled one never showed has
        // to come from disk, and it stays there until it is shown.
        let again = super::migrate_seed_files_on_unlock(
            root.clone(),
            network_dir.clone(),
            cube.clone(),
            zeroize::Zeroizing::new("1234".to_string()),
        )
        .await;
        assert!(matches!(&again, Ok(Ok(m)) if !m.outcome.duress_was_cleared()));
        assert_eq!(
            super::duress_disarm_notice(&root).as_deref(),
            Some(super::DURESS_DISARM_NOTICE),
            "the duress-off warning was lost with the cancelled unlock"
        );
        assert_eq!(
            super::duress_disarm_notice(&root).as_deref(),
            Some(super::DURESS_DISARM_NOTICE),
            "reading the notice must not clear it"
        );
        super::acknowledge_duress_disarm_notice(&root);
        assert_eq!(super::duress_disarm_notice(&root), None);
        assert!(!DuressLocalState::load(&root).unwrap().enrolled);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// An enrollment arms this Cube while the unlock's migration waits for
    /// the duress operation lock, so the slot it records is newer than the
    /// unlock's copy of the Cube. The migration must keep that live slot,
    /// not mint a decoy and record it over the reference, and must hand the
    /// slot back for the Cube being opened.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_migration_queued_behind_an_enrollment_keeps_the_slot_it_armed() {
        use crate::app::settings::{update_settings_file, Settings};
        use crate::services::duress::DuressLocalState;
        use crate::services::unlock::marker;
        use coincube_core::signer::MasterSigner;

        let root = datadir();
        let (cube, network_dir) = cube_on_disk(&root, None).await;
        let folder = MasterSigner::mnemonics_folder(&root, Network::Bitcoin);

        let operation = crate::services::duress::lock_operation().await;
        let migration = super::migrate_seed_files_on_unlock(
            root.clone(),
            network_dir.clone(),
            cube.clone(),
            zeroize::Zeroizing::new("1234".to_string()),
        );
        // The enrollment, inside the lock: arm a live slot and record it.
        let slot = marker::new_file_name(cube.created_at);
        marker::write(&root, ChainId::Bitcoin, &cube.id, &slot, "8765", None).unwrap();
        let recorded = slot.clone();
        update_settings_file(&network_dir, |mut s| {
            s.cubes[0].duress_slot_file = Some(recorded);
            Some(s)
        })
        .await
        .unwrap();
        DuressLocalState {
            enrolled: true,
            ..Default::default()
        }
        .save(&root)
        .unwrap();
        drop(operation);

        let Ok(Ok(migrated)) = migration.await else {
            panic!("the migration failed");
        };
        assert_eq!(migrated.slot_file.as_deref(), Some(slot.as_str()));
        assert_eq!(
            Settings::from_file(&network_dir).unwrap().cubes[0]
                .duress_slot_file
                .as_deref(),
            Some(slot.as_str()),
            "the migration replaced the recorded slot"
        );
        assert!(
            marker::verify(&root, ChainId::Bitcoin, &cube.id, Some(&slot), "8765", None),
            "the duress PIN no longer opens the Cube"
        );
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 2);
        assert!(DuressLocalState::load(&root).unwrap().enrolled);
        std::fs::remove_dir_all(root).unwrap();
    }

    fn loader_at_connecting(root: &std::path::Path) -> super::Loader {
        let (loader, startup) = super::Loader::new(
            crate::dir::CoincubeDirectory::new(root.to_path_buf()),
            crate::app::Config::new(false),
            Network::Bitcoin,
            None,
            None,
            None,
            CubeSettings::new("Everyday".into(), ChainId::Bitcoin),
            None,
            crate::app::breez_spark::SparkStartup::none(),
        );
        // Not polled: no daemon starts in this test.
        drop(startup);
        loader
    }

    #[test]
    fn a_retry_from_a_background_error_page_waits_afresh_before_cancel() {
        use home::launcher_opening::{Opening, Stage, STALL};
        let root = datadir();
        let t0 = std::time::Instant::now();
        let mut tab = Tab::new(1, State::Loader(loader_at_connecting(&root)));
        tab.opening = Some(super::CubeOpening {
            scene: Opening::new(None, false, Stage::Connecting, t0),
            quotes: home::launcher_opening::QuoteCycle::new(
                coincube_ui::component::quote_display::Quote {
                    id: "test".into(),
                    text: "A quote.".into(),
                    author: "Someone".into(),
                    source: "Somewhere".into(),
                    category: String::new(),
                    length: String::new(),
                    contexts: Vec::new(),
                },
                false,
                t0,
            ),
            loads: Vec::new(),
            without_spark: false,
            reduced: false,
        });
        // The loader fails; the error page holds the wait once, then the
        // tab goes to the background and gets no more ticks.
        let State::Loader(loader) = &mut tab.state else {
            unreachable!()
        };
        loader.fail(crate::loader::Error::Unexpected("refused".into()));
        tab.sync_opening(t0 + std::time::Duration::from_secs(2));
        assert!(tab.opening.is_some(), "an error keeps the opening");
        // A minute later the user is back and presses Retry: the Loader is
        // at Connecting again, the very stage it failed on.
        let retry = t0 + std::time::Duration::from_secs(62);
        tab.state = State::Loader(loader_at_connecting(&root));
        tab.sync_opening(retry);
        let opening = &tab.opening.as_ref().unwrap().scene;
        assert_eq!(opening.stage(), Stage::Connecting);
        assert!(!opening.stalled(retry), "no Cancel straight after Retry");
        assert!(opening.stalled(retry + STALL));
        std::fs::remove_dir_all(root).unwrap();
    }

    /// The opening waits on Spark inside the App, then hands over to the App
    /// at once: no Ready beat, rush or wash holds a ready Cube back.
    #[test]
    fn the_app_shows_as_soon_as_spark_settles() {
        // Keep the finite App/Tab fixture on the same bounded stack used by
        // nearby App tests, including instrumented coverage builds.
        std::thread::Builder::new()
            .name("opening-ready".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                use crate::app::view::{HomeMessage, Message as ViewMessage};
                use home::launcher_opening::{Opening, Stage};
                use std::sync::Arc;
                use std::time::{Duration, Instant};
                let root = datadir();
                let spark = Arc::new(crate::app::wallets::SparkBackend::new(Arc::new(
                    crate::app::breez_spark::SparkClient::disconnected_for_test(),
                )));
                let (app, _load) = crate::app::App::new_without_wallet(
                    None,
                    Ok(spark),
                    crate::app::Config::new(false),
                    crate::dir::CoincubeDirectory::new(root.clone()),
                    Network::Bitcoin,
                    CubeSettings::new("Everyday".into(), ChainId::Bitcoin),
                )
                .unwrap();
                let mut tab = Tab::new(1, State::App(app));
                // Opened from the floor well before: the tumble is long over.
                let t0 = Instant::now() - Duration::from_secs(10);
                tab.opening = Some(super::CubeOpening {
                    scene: Opening::new(Some(floor()), false, Stage::AlmostThere, t0),
                    quotes: home::launcher_opening::QuoteCycle::new(
                        coincube_ui::component::quote_display::Quote {
                            id: "test".into(),
                            text: "A quote.".into(),
                            author: "Someone".into(),
                            source: "Somewhere".into(),
                            category: String::new(),
                            length: String::new(),
                            contexts: Vec::new(),
                        },
                        false,
                        t0,
                    ),
                    loads: Vec::new(),
                    without_spark: false,
                    reduced: false,
                });
                tab.sync_opening(Instant::now());
                let stage = |tab: &Tab| tab.opening.as_ref().map(|o| o.scene.stage());
                assert_eq!(stage(&tab), Some(Stage::Spark), "the App waits on Spark");

                // `Synced` lands while the App's first fetch is in flight, so that
                // fetch's answer is stale and only the next one settles Spark.
                let home = |m| Message::Run(crate::app::Message::View(ViewMessage::Home(m)));
                let balance = || HomeMessage::SparkBalanceUpdated {
                    btc: coincube_core::miniscript::bitcoin::Amount::from_sat(1_000),
                    usdb_balance: None,
                    identity_pubkey: "spark-identity".into(),
                };
                drop(tab.update(home(HomeMessage::SparkSyncedObserved)));
                drop(tab.update(home(balance())));
                assert_eq!(
                    stage(&tab),
                    Some(Stage::Spark),
                    "a stale balance still waits"
                );
                drop(tab.update(home(balance())));
                // Ready drops the opening on the spot: the App is drawn.
                assert!(
                    tab.opening.is_none(),
                    "a synced balance shows the App at once"
                );
                std::fs::remove_dir_all(root).unwrap();
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn an_unlock_without_the_launcher_still_honours_reduced_motion() {
        // Auto-lock and a freshly created Cube reach the PIN screen without
        // the Launcher; the system setting alone must still be read.
        let root = datadir();
        let mut tab = submitted(&root);
        tab.unlock_floor = None;
        tab.set_system_reduces_motion(Some(true));
        drop(tab.track_opening(true, Task::none()));
        let opening = tab.opening.as_ref().expect("a verified PIN opens the Cube");
        assert!(opening.scene.floor().is_none());
        assert!(!opening.scene.breathes(), "no flicker or breath");

        let mut tab = submitted(&root);
        tab.set_system_reduces_motion(Some(false));
        drop(tab.track_opening(true, Task::none()));
        assert!(tab.opening.as_ref().unwrap().scene.breathes());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cancel_aborts_the_load_and_returns_to_the_launcher_locked() {
        let _session = crate::app::session::test_guard();
        let root = datadir();
        let mut tab = submitted(&root);
        let cube_id = match &tab.state {
            State::PinEntry(pin) => pin.cube().id.clone(),
            _ => unreachable!(),
        };
        crate::app::session::open(cube_id.clone(), zeroize::Zeroizing::new("1234".into()));
        let (load, handle) = Task::<Message>::none().abortable();
        drop(load);
        let result = tab.track_opening(true, Task::none());
        drop(result);
        tab.opening.as_mut().unwrap().loads.push(handle.clone());
        drop(tab.update(Message::CancelOpening));
        assert!(matches!(tab.state, State::Home(_)));
        assert!(tab.opening.is_none());
        assert_ne!(tab.opening_generation, 0, "a late load result is dropped");
        assert!(handle.is_aborted());
        assert_ne!(
            crate::app::session::current_cube_id().as_deref(),
            Some(cube_id.as_str()),
            "the Cube is locked"
        );
        // Cancel with nothing opening does nothing.
        drop(tab.update(Message::CancelOpening));
        assert!(matches!(tab.state, State::Home(_)));
        crate::app::session::close();
        std::fs::remove_dir_all(root).unwrap();
    }
}

/// Why an unfinished import's Cube was kept rather than deleted.
const UNFINISHED_CUBE_HOLDS_FUNDS: &str =
    "This Cube holds Spark funds, so it was not deleted. Move them to another wallet first.";

#[cfg(test)]
mod lock_to_delete_tests {
    use super::*;

    /// An import abandoned before it finished locks its Cube and asks the
    /// Launcher for that Cube's delete confirmation.
    #[test]
    fn deleting_an_unfinished_cube_locks_it_and_asks_the_launcher() {
        std::thread::Builder::new()
            .name("lock-to-delete".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                let _guard = crate::app::session::test_guard();
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _enter = runtime.enter();
                let path =
                    std::env::temp_dir().join(format!("lock-to-delete-{}", uuid::Uuid::new_v4()));
                let (app, _) = crate::app::shell_tests::bitcoin_app(&path);
                let cube_id = app.cube_settings().id.clone();
                let cube_chain = app.cube_settings().network;
                let mut tab = Tab::new(1, State::App(app));
                let task = tab.update(Message::LockCubeToDelete);
                assert!(matches!(tab.state, State::Home(_)));
                assert!(!crate::app::session::is_open());
                let mut asked = false;
                if let Some(stream) = iced_runtime::task::into_stream(task) {
                    use iced_runtime::futures::futures::StreamExt;
                    let mut stream = Box::pin(stream);
                    let _ = runtime.block_on(tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        async {
                            while let Some(action) = stream.next().await {
                                if let iced_runtime::Action::Output(Message::Launch(
                                    home::Message::View(home::ViewMessage::DeleteCube(
                                        home::DeleteCubeMessage::ShowModalFor {
                                            cube_id: id,
                                            chain,
                                        },
                                    )),
                                )) = action
                                {
                                    asked = id == cube_id && chain == cube_chain;
                                    break;
                                }
                            }
                        },
                    ));
                }
                assert!(asked, "the Launcher is asked to delete this Cube");
                let _ = std::fs::remove_dir_all(&path);
            })
            .unwrap()
            .join()
            .unwrap();
    }
}

#[cfg(test)]
mod unfinished_cube_funds_tests {
    use super::*;

    fn deletion_outputs(tab: &mut Tab, runtime: &tokio::runtime::Runtime) -> Vec<Message> {
        let task = tab.update(Message::Run(app::Message::View(
            app::view::Message::DeleteUnfinishedCube,
        )));
        let mut outputs = Vec::new();
        if let Some(stream) = iced_runtime::task::into_stream(task) {
            use iced_runtime::futures::futures::StreamExt;
            let mut stream = Box::pin(stream);
            let _ = runtime.block_on(tokio::time::timeout(
                std::time::Duration::from_secs(10),
                async {
                    while let Some(action) = stream.next().await {
                        // App-bound output is tagged with the
                        // App's generation.
                        if let iced_runtime::Action::Output(message) = action {
                            outputs.push(match message {
                                Message::AppAsync(_, inner) => *inner,
                                message => message,
                            });
                        }
                    }
                },
            ));
        }
        outputs
    }

    /// A Cube whose loaded Spark balance is not zero stays open: Delete
    /// this Cube, or Close on an abandoned import, says why instead of
    /// locking it for deletion.
    #[test]
    fn a_cube_holding_funds_is_kept_rather_than_deleted() {
        std::thread::Builder::new()
            .name("unfinished-cube-funds".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                let _guard = crate::app::session::test_guard();
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _enter = runtime.enter();
                let path = std::env::temp_dir()
                    .join(format!("unfinished-cube-funds-{}", uuid::Uuid::new_v4()));
                let (mut app, _) = crate::app::shell_tests::bitcoin_app(&path);
                app.set_loaded_spark_balance_for_test(1_000);
                let mut tab = Tab::new(1, State::App(app));
                let sent = deletion_outputs(&mut tab, &runtime);
                assert!(matches!(tab.state, State::App(_)));
                assert!(!sent
                    .iter()
                    .any(|message| matches!(message, Message::LockCubeToDelete)));
                assert!(sent.iter().any(|message| matches!(
                    message,
                    Message::Run(app::Message::View(app::view::Message::ShowError(error)))
                        if error == UNFINISHED_CUBE_HOLDS_FUNDS
                )));
                drop(tab);

                // No balance loaded: the Launcher's confirmation decides.
                let unloaded = path.join("unloaded");
                let (app, _) = crate::app::shell_tests::bitcoin_app(&unloaded);
                let mut tab = Tab::new(2, State::App(app));
                let sent = deletion_outputs(&mut tab, &runtime);
                assert!(sent
                    .iter()
                    .any(|message| matches!(message, Message::LockCubeToDelete)));
                drop(tab);
                let _ = std::fs::remove_dir_all(&path);
            })
            .unwrap()
            .join()
            .unwrap();
    }
}

#[cfg(test)]
mod spark_nickname_flush_tests {
    use super::*;

    /// Lock Cube replaces the App, so a Spark nickname typed on Balances &
    /// conversion and not yet saved is written as the tab locks, as leaving
    /// the tab would write it.
    #[test]
    fn locking_writes_a_typed_spark_nickname() {
        std::thread::Builder::new()
            .name("spark-nickname-lock".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                let _guard = crate::app::session::test_guard();
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _enter = runtime.enter();
                let path = std::env::temp_dir()
                    .join(format!("spark-nickname-lock-{}", uuid::Uuid::new_v4()));
                let (mut app, _) = crate::app::shell_tests::bitcoin_app(&path);
                let network_dir = app.datadir().network_directory(app.cube_settings().network);
                let cube = app.cube_settings().clone();
                let cube_id = cube.id.clone();
                runtime
                    .block_on(app::settings::update_settings_file(
                        &network_dir,
                        move |mut s| {
                            s.cubes.push(cube);
                            Some(s)
                        },
                    ))
                    .unwrap();
                drop(app.update(app::Message::View(app::view::Message::Menu(
                    app::menu::Menu::Spark(app::menu::SparkSubMenu::Settings(Some(
                        app::menu::SparkSettingsOption::General,
                    ))),
                ))));
                drop(
                    app.update(app::Message::View(app::view::Message::SparkSettings(
                        app::view::SparkSettingsMessage::NicknameEdited("Daily spending".into()),
                    ))),
                );

                let mut tab = Tab::new(1, State::App(app));
                let task = tab.update(Message::LockCubeToLauncher);
                assert!(matches!(tab.state, State::Home(_)));
                // Run the lock's tasks, the write among them; the launcher's
                // own loading may take longer, so this waits only so long.
                if let Some(stream) = iced_runtime::task::into_stream(task) {
                    use iced_runtime::futures::futures::StreamExt;
                    let _ = runtime.block_on(tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        stream.for_each(|_| async {}),
                    ));
                }
                let saved = app::settings::Settings::from_file(&network_dir)
                    .unwrap()
                    .cubes
                    .into_iter()
                    .find(|cube| cube.id == cube_id)
                    .and_then(|cube| cube.spark_alias);
                assert_eq!(saved.as_deref(), Some("Daily spending"));
                let _ = std::fs::remove_dir_all(&path);
            })
            .unwrap()
            .join()
            .unwrap();
    }
}

#[cfg(test)]
mod duress_clear_check_tests {
    use super::*;
    use crate::app::view::duress::active_screen::{DuressActiveScreen, Message as DuressMsg};
    use crate::services::duress::clear_check::tests::{
        crate_dir_entries, mock_duress, mock_status, mock_user, write_connect_json, write_lock,
        TempRoot,
    };
    use coincube_core::miniscript::bitcoin::Network;
    use httpmock::MockServer;

    fn save_keyring_session(user_id: u32, token: &str) {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "requires_2fa": false, "token": token, "refresh_token": "synthetic-refresh",
            "user": {"id": user_id, "email": "fixture@example.invalid"},
        }))
        .unwrap();
        crate::app::state::connect::write_connect_secret(
            crate::app::state::connect::CONNECT_KEYRING_USER,
            &bytes,
        )
        .unwrap();
    }

    fn clear_keyring() {
        crate::app::state::connect::delete_connect_secret(
            crate::app::state::connect::CONNECT_KEYRING_USER,
        );
    }

    fn outputs(task: Task<Message>) -> Vec<Message> {
        use iced::futures::StreamExt;
        let Some(stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(stream.collect::<Vec<_>>())
            .into_iter()
            .filter_map(|action| match action {
                iced_runtime::Action::Output(message) => Some(message),
                _ => None,
            })
            .collect()
    }

    /// What Sign in does on the locked screen, against `server`.
    fn press_sign_in(tab: &mut Tab, server: &MockServer) {
        let State::DuressActive(screen) = &tab.state else {
            panic!("not on the locked screen");
        };
        let task = duress_state_check_task_at(
            screen.datadir().unwrap().clone(),
            screen.network(),
            server.base_url(),
        );
        for message in outputs(task) {
            drop(tab.update(message));
        }
    }

    /// The screen a remote lock leaves on screen in a running session.
    fn locked_tab(root: &TempRoot, network: Network) -> Tab {
        Tab::new(
            1,
            State::DuressActive(DuressActiveScreen::with_context(root.dir(), Some(network))),
        )
    }

    /// The screen a relaunch builds from the launch network.
    fn relaunched_tab(root: &TempRoot) -> Tab {
        let (state, drain) = State::new(root.dir(), Some(Network::Bitcoin));
        drop(drain);
        assert!(matches!(state, State::DuressActive(_)));
        Tab::new(1, state)
    }

    /// A remote lock raised by account 7 on a data directory with only BTCB2
    /// Cubes.
    fn btcb2_only_lock(label: &str) -> TempRoot {
        let root = TempRoot::new(label);
        write_lock(&root.0, None);
        let mut state = crate::services::duress::DuressLocalState::load(&root.0).unwrap();
        state.record_remote_lock_account(Some("7".into()), None);
        state.save(&root.0).unwrap();
        std::fs::create_dir_all(root.0.join("bitcoin-blake2b")).unwrap();
        root
    }

    fn assert_cleared(tab: &Tab, root: &TempRoot) {
        assert!(matches!(tab.state, State::Home(_)));
        let state = crate::services::duress::DuressLocalState::load(&root.0).unwrap();
        assert!(!state.active);
        assert_eq!(state.locked_by_account_id, None);
    }

    #[test]
    fn a_server_clear_exits_the_locked_screen_from_the_keyring_session() {
        let before = crate_dir_entries();
        let server = MockServer::start();
        mock_duress(&server, "kr", false);
        save_keyring_session(7, "kr");
        for relaunch in [false, true] {
            let root = btcb2_only_lock("tab-clear-keyring");
            let mut tab = if relaunch {
                relaunched_tab(&root)
            } else {
                locked_tab(&root, Network::Bitcoin)
            };
            press_sign_in(&mut tab, &server);
            assert_cleared(&tab, &root);
        }
        clear_keyring();
        assert_eq!(crate_dir_entries(), before);
    }

    #[test]
    fn with_the_keyring_empty_the_btcb2_folder_session_exits_the_locked_screen() {
        let before = crate_dir_entries();
        clear_keyring();
        let server = MockServer::start();
        mock_user(&server, "b2", 7);
        mock_duress(&server, "b2", false);
        for relaunch in [false, true] {
            let root = btcb2_only_lock("tab-clear-file");
            write_connect_json(
                &root.0,
                crate::chain::ChainId::BitcoinBlake2b,
                Some("a@example.com"),
                &[("a@example.com", "b2")],
            );
            let mut tab = if relaunch {
                relaunched_tab(&root)
            } else {
                locked_tab(&root, Network::Bitcoin)
            };
            press_sign_in(&mut tab, &server);
            assert_cleared(&tab, &root);
        }
        assert_eq!(crate_dir_entries(), before);
    }

    #[test]
    fn the_keyring_is_read_only_for_a_lock_that_records_its_account() {
        save_keyring_session(7, "kr");
        let unrecorded = TempRoot::new("tab-keyring-unrecorded");
        write_lock(&unrecorded.0, None);
        assert!(keyring_session_for_duress_check(&unrecorded.0).is_none());
        let recorded = btcb2_only_lock("tab-keyring-recorded");
        let session = keyring_session_for_duress_check(&recorded.0).unwrap();
        assert_eq!(session.user_id, 7);
        assert_eq!(session.access_token, "kr");
        clear_keyring();
    }

    #[test]
    fn a_network_failure_shows_try_again_later_and_tries_nothing_further() {
        let root = btcb2_only_lock("tab-clear-network");
        write_connect_json(
            &root.0,
            crate::chain::ChainId::BitcoinBlake2b,
            Some("a@example.com"),
            &[("a@example.com", "b2")],
        );
        save_keyring_session(7, "kr");
        let server = MockServer::start();
        mock_status(&server, "/api/v1/connect/duress", "kr", 503);
        let next = mock_user(&server, "b2", 7);
        let mut tab = locked_tab(&root, Network::Bitcoin);
        press_sign_in(&mut tab, &server);
        clear_keyring();
        let State::DuressActive(screen) = &tab.state else {
            panic!("left the locked screen");
        };
        assert_eq!(
            screen.error.as_deref(),
            Some("Duress mode is active. Try again later.")
        );
        assert!(!screen.checking);
        next.assert_hits(0);
        assert!(
            crate::services::duress::DuressLocalState::load(&root.0)
                .unwrap()
                .active
        );
    }

    #[test]
    fn this_computers_queued_activation_holds_the_lock_on_a_not_active_answer() {
        let root = btcb2_only_lock("tab-clear-queued");
        crate::services::duress::queue::DuressQueue::new(&root.0)
            .enqueue(crate::services::duress::PendingActivation {
                account_id: "7".into(),
                duress_code: "sealed".into(),
                enqueued_at: chrono::Utc::now(),
                attempts: 0,
            })
            .unwrap();
        let mut tab = locked_tab(&root, Network::Bitcoin);
        drop(tab.update(Message::Duress(DuressMsg::StateChecked(Some(false)))));
        let State::DuressActive(screen) = &tab.state else {
            panic!("a queued activation must hold the lock");
        };
        assert!(screen.queue_pending);
        assert_eq!(
            screen.error.as_deref(),
            Some("Duress mode is active. Try again later.")
        );
        assert!(
            crate::services::duress::DuressLocalState::load(&root.0)
                .unwrap()
                .active
        );

        // A queue that can never drain does not hold it: without the device
        // key the drainer is never built.
        let key = root
            .0
            .join(crate::services::duress::cipher::DEVICE_KEY_FILE);
        let saved_key = std::fs::read(&key).unwrap();
        std::fs::remove_file(&key).unwrap();
        assert!(!activation_still_queued(&root.0));
        std::fs::write(&key, saved_key).unwrap();
        assert!(activation_still_queued(&root.0));

        // Once it has landed, the same answer clears.
        crate::services::duress::queue::DuressQueue::new(&root.0)
            .clear()
            .unwrap();
        drop(tab.update(Message::Duress(DuressMsg::StateChecked(Some(false)))));
        assert_cleared(&tab, &root);
    }
}

/// What a kit file restore hands back to the Launcher when it leaves the
/// installer before anything is written.
#[cfg(test)]
mod kit_file_restore_exit_tests {
    use super::*;
    use crate::installer::step::recovery_kit_file_restore::tests as fixtures;
    use crate::installer::{RestoreDestination, UserFlow};

    fn installer_tab(root: &CoincubeDirectory) -> Tab {
        let (installer, startup) = Installer::try_new_for_chain(
            root.clone(),
            fixtures::CHAIN,
            UserFlow::RestoreFromRecoveryKitFile {
                kit: fixtures::kit_source(fixtures::here(), true),
                limit: fixtures::roomy_limit(),
            },
            false,
            None,
            None,
            None,
            false,
            None,
        )
        .unwrap();
        drop(startup);
        Tab::new(1, State::Installer(Box::new(installer)))
    }

    fn root() -> CoincubeDirectory {
        CoincubeDirectory::new(
            std::env::temp_dir().join(format!("kit-file-exit-{}", uuid::Uuid::new_v4())),
        )
    }

    #[tokio::test]
    async fn open_it_returns_to_the_launcher_with_the_cube_to_open() {
        let root = root();
        let mut tab = installer_tab(&root);
        drop(
            tab.update(Message::Install(installer::Message::OpenExistingCube(
                fixtures::CUBE_UUID.to_string(),
            ))),
        );
        // The installer answers with its own leave.
        assert!(matches!(tab.state, State::Installer(_)));
        drop(tab.update(Message::Install(installer::Message::BackToApp(
            fixtures::CHAIN.bitcoin_network(),
        ))));
        let State::Home(home) = &tab.state else {
            panic!("back at the Launcher");
        };
        assert_eq!(
            home.queued_after_installer(),
            (Some(fixtures::CUBE_UUID), None)
        );
        assert!(!root.path().exists(), "nothing was restored");
    }

    /// A Connect kit restore on a Bitcoin Blake2b chain leaves through
    /// `BackToApp(Network::Bitcoin)`, which names plain Bitcoin. Open it still
    /// lands on the restore's own chain, where that Cube is listed.
    #[tokio::test]
    async fn open_it_returns_to_the_launcher_on_the_restores_own_chain() {
        use crate::chain::ChainId;

        for chain in [ChainId::BitcoinBlake2b, ChainId::BitcoinBlake2bTestnet4] {
            let root = root();
            let (installer, startup) = Installer::try_new_for_chain(
                root.clone(),
                chain,
                UserFlow::RestoreFromRecoveryKit { cube_uuid: None },
                false,
                None,
                None,
                None,
                false,
                None,
            )
            .unwrap();
            drop(startup);
            let mut tab = Tab::new(1, State::Installer(Box::new(installer)));
            drop(
                tab.update(Message::Install(installer::Message::OpenExistingCube(
                    fixtures::CUBE_UUID.to_string(),
                ))),
            );
            drop(tab.update(Message::Install(installer::Message::BackToApp(
                chain.bitcoin_network(),
            ))));
            let State::Home(home) = &tab.state else {
                panic!("{}: back at the Launcher", chain);
            };
            assert_eq!(home.chain_for_test(), chain);
            assert_eq!(
                home.queued_after_installer(),
                (Some(fixtures::CUBE_UUID), None)
            );
            let _ = std::fs::remove_dir_all(root.path());
        }
    }

    /// A Connect kit restore offered its Cube to the account it ran under.
    /// Open it hands that session to the Launcher, which admits it rather
    /// than restore another saved account that would hide the Cube. A
    /// restore that ran under no session hands none.
    #[tokio::test]
    async fn open_it_admits_the_restores_session_in_the_launcher() {
        let leave = |session: Option<crate::services::coincube::CoincubeClient>| {
            let root = root();
            let (installer, startup) = Installer::try_new_for_chain(
                root.clone(),
                fixtures::CHAIN,
                UserFlow::RestoreFromRecoveryKit { cube_uuid: None },
                false,
                None,
                None,
                None,
                false,
                session,
            )
            .unwrap();
            drop(startup);
            let mut tab = Tab::new(1, State::Installer(Box::new(installer)));
            drop(
                tab.update(Message::Install(installer::Message::OpenExistingCube(
                    fixtures::CUBE_UUID.to_string(),
                ))),
            );
            drop(tab.update(Message::Install(installer::Message::BackToApp(
                fixtures::CHAIN.bitcoin_network(),
            ))));
            let _ = std::fs::remove_dir_all(root.path());
            let State::Home(home) = tab.state else {
                panic!("back at the Launcher");
            };
            home
        };

        let mut client = crate::services::coincube::CoincubeClient::for_test("http://127.0.0.1:9");
        client.set_token("restore-session");
        let home = leave(Some(client));
        assert_eq!(
            home.connect_account
                .authenticated_client()
                .as_ref()
                .and_then(|client| client.token()),
            Some("restore-session")
        );
        assert_eq!(
            home.queued_after_installer(),
            (Some(fixtures::CUBE_UUID), None)
        );

        let home = leave(None);
        assert!(home.connect_account.authenticated_client().is_none());
        assert_eq!(
            home.queued_after_installer(),
            (Some(fixtures::CUBE_UUID), None)
        );
    }

    fn restore_session() -> crate::services::coincube::CoincubeClient {
        let mut client = crate::services::coincube::CoincubeClient::for_test("http://127.0.0.1:9");
        client.set_token("restore-session");
        client
    }

    /// The Launcher Open it admitted the restore's session into hands it to
    /// the PIN screen of the Cube it opens, marked for the App to keep. A
    /// Launcher on its own sign-in, or on none, leaves the App to restore the
    /// saved one, as before.
    #[tokio::test]
    async fn a_cube_opened_on_the_restores_session_carries_it_through_the_unlock() {
        let open = |sign_in: fn(&mut Home)| {
            let root = root();
            let chain = crate::chain::ChainId::Bitcoin;
            let (mut home, startup) = Home::new_for_chain(root.clone(), Some(chain));
            drop(startup);
            sign_in(&mut home);
            let mut tab = Tab::new(1, State::Home(home));
            let mut cube = app::settings::CubeSettings::new("Restored".into(), chain);
            // Predates the creation-backup gate.
            cube.created_at = 0;
            drop(tab.update(Message::Launch(home::Message::Run(
                root.clone(),
                app::config::Config::new(false),
                chain,
                cube,
            ))));
            let _ = std::fs::remove_dir_all(root.path());
            let State::PinEntry(pin) = &tab.state else {
                panic!("a PIN Cube reaches its keypad");
            };
            let crate::pin_entry::PinEntrySuccess::LoadApp { connect_client, .. } = &pin.on_success;
            (
                pin.carries_connect_session(),
                connect_client
                    .as_ref()
                    .and_then(|client| client.token().map(str::to_owned)),
            )
        };

        assert_eq!(
            open(|home| drop(home.adopt_connect_client(restore_session()))),
            (true, Some("restore-session".into()))
        );
        assert_eq!(
            open(|home| {
                let mut client = restore_session();
                client.set_token("saved-session");
                home.connect_account.client = client;
                home.connect_account.step =
                    crate::app::state::connect::account::ConnectFlowStep::Dashboard;
                home.connect_account.user = Some(crate::services::coincube::User {
                    id: 99,
                    email: "fixture@example.invalid".into(),
                    email_verified: Some(true),
                    display_name: None,
                });
            }),
            (false, Some("saved-session".into())),
            "a Launcher's own sign-in is the keychain's"
        );
        assert_eq!(open(|_| {}), (false, None));
    }

    #[tokio::test]
    async fn choose_another_file_returns_to_the_file_step() {
        let root = root();
        let mut tab = installer_tab(&root);
        drop(
            tab.update(Message::Install(installer::Message::LeaveRestore(
                RestoreDestination::KitFile,
            ))),
        );
        drop(tab.update(Message::Install(installer::Message::BackToApp(
            fixtures::CHAIN.bitcoin_network(),
        ))));
        let State::Home(home) = &tab.state else {
            panic!("back at the Launcher");
        };
        assert_eq!(
            home.queued_after_installer(),
            (None, Some(RestoreDestination::KitFile))
        );
        assert!(!root.path().exists());
    }
}

#[cfg(test)]
mod launcher_sibling_sign_in_tests {
    use super::*;
    use crate::app::settings::{CubeSettings, Settings, SETTINGS_FILE_NAME};
    use crate::app::state::connect::account::ConnectFlowStep;
    use crate::app::view::{ConnectAccountMessage, DuressMessage};
    use crate::chain::ChainId;
    use crate::services::duress::DuressLocalState;

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "coincube-sibling-sign-in-{tag}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    /// A Home tab signed in to Connect as `user_id`, with a Duress enrollment
    /// waiting on the server.
    fn enrolling_home_tab(root: &std::path::Path, user_id: u32) -> Tab {
        let (mut home, startup) =
            Home::new_for_chain(CoincubeDirectory::new(root.into()), Some(ChainId::Bitcoin));
        drop(startup);
        let mut client = crate::services::coincube::CoincubeClient::for_test("http://127.0.0.1:1");
        client.set_token("first-bearer");
        home.connect_account.client = client;
        home.connect_account.step = ConnectFlowStep::Dashboard;
        home.connect_account.user = Some(crate::services::coincube::User {
            id: user_id,
            email: "fixture@example.invalid".into(),
            email_verified: Some(true),
            display_name: None,
        });
        home.connect_account
            .submitting_enrollment_for_test("1234", "synthetic-code");
        Tab::new(2, State::Home(home))
    }

    fn home(tab: &mut Tab) -> &mut Home {
        match &mut tab.state {
            State::Home(home) => home,
            _ => panic!("a sibling sign-in must leave the launcher open"),
        }
    }

    fn sign_in(tab: &mut Tab, user_id: u32, token: &str) {
        drop(tab.invalidate_fork_session(
            AuthChange::SignIn {
                user_id,
                token: zeroize::Zeroizing::new(token.into()),
            },
            false,
        ));
    }

    fn drain<T: Send + 'static>(task: Task<T>) -> Vec<T> {
        use iced_runtime::futures::futures::StreamExt;
        let Some(stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(
                stream
                    .filter_map(|action| async move {
                        match action {
                            iced_runtime::Action::Output(message) => Some(message),
                            _ => None,
                        }
                    })
                    .collect(),
            )
    }

    fn enroll_result(
        home: &mut Home,
        generation: u64,
    ) -> Vec<app::message::DuressEnrollmentPayload> {
        drain(
            home.update(home::Message::View(home::ViewMessage::ConnectAccount(
                ConnectAccountMessage::Duress(DuressMessage::EnrollResult(Ok(()), generation)),
            ))),
        )
        .into_iter()
        .filter_map(|message| match message {
            home::Message::PersistDuressEnrollment(payload) => Some(payload),
            _ => None,
        })
        .collect()
    }

    fn write_one_cube(root: &std::path::Path) {
        let mut cube =
            CubeSettings::new_with_raw_id("btc".to_string(), "btc".to_string(), ChainId::Bitcoin);
        cube.created_at = 1_700_000_000;
        let dir = root.join("bitcoin");
        std::fs::create_dir_all(&dir).unwrap();
        let settings = Settings {
            cubes: vec![cube],
            ..Settings::default()
        };
        std::fs::write(
            dir.join(SETTINGS_FILE_NAME),
            serde_json::to_vec_pretty(&settings).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn a_sibling_sign_in_resets_the_home_session() {
        for user_id in [7, 8] {
            let root = temp_root("reset");
            let mut tab = enrolling_home_tab(&root, 7);
            let generation = home(&mut tab).connect_account.session_generation();
            let epoch = home(&mut tab).connect_account.auth_epoch();

            sign_in(&mut tab, user_id, "new-bearer");

            let home = home(&mut tab);
            let account = &home.connect_account;
            assert_ne!(account.session_generation(), generation, "{}", user_id);
            assert!(account.auth_epoch() > epoch, "{}", user_id);
            assert!(
                matches!(account.step, ConnectFlowStep::CheckingSession),
                "{}",
                user_id
            );
            assert!(account.user.is_none(), "{}", user_id);
            assert!(account.duress_enroll.is_none(), "{}", user_id);
            assert_eq!(account.client.token(), Some("new-bearer"), "{}", user_id);
            assert!(enroll_result(home, generation).is_empty(), "{}", user_id);
            let _ = std::fs::remove_dir_all(root);
        }
    }

    /// A sibling logs out, then signs back in to the same account: Home is
    /// no longer signed in, so it takes the full reset.
    #[test]
    fn a_same_account_sign_in_after_a_sibling_logout_resets_the_home_session() {
        let root = temp_root("relogin");
        let mut tab = enrolling_home_tab(&root, 7);
        let generation = home(&mut tab).connect_account.session_generation();

        drop(tab.invalidate_fork_session(AuthChange::LogOut, false));
        let logged_out = home(&mut tab).connect_account.session_generation();
        assert!(home(&mut tab).connect_account.duress_enroll.is_none());
        sign_in(&mut tab, 7, "new-bearer");

        let home = home(&mut tab);
        let account = &home.connect_account;
        assert_ne!(account.session_generation(), logged_out);
        assert!(matches!(account.step, ConnectFlowStep::CheckingSession));
        assert!(account.user.is_none());
        assert!(account.duress_enroll.is_none());
        assert!(enroll_result(home, generation).is_empty());
        let _ = std::fs::remove_dir_all(root);
    }

    /// The server accepts the enrollment, then a sibling signs in, to this
    /// account or another, before Home writes the duress PIN: the sign-in
    /// replaced the session, so nothing is written.
    #[test]
    fn an_enrollment_finished_across_a_sibling_sign_in_is_not_armed() {
        for user_id in [7, 8] {
            let root = temp_root("refused");
            write_one_cube(&root);
            let mut tab = enrolling_home_tab(&root, 7);
            let generation = home(&mut tab).connect_account.session_generation();

            let mut payloads = enroll_result(home(&mut tab), generation);
            assert_eq!(payloads.len(), 1);
            sign_in(&mut tab, user_id, "new-bearer");

            let persisted = drain(
                home(&mut tab).update(home::Message::PersistDuressEnrollment(payloads.remove(0))),
            );
            assert!(persisted.is_empty(), "{}", user_id);
            assert_eq!(
                DuressLocalState::load(&root).unwrap(),
                DuressLocalState::default(),
                "{}",
                user_id
            );
            let _ = std::fs::remove_dir_all(root);
        }
    }

    /// COIN-701. A Connect request Home sent with its own bearer is answered
    /// 401 only after a sibling signed in to the same account and saved its
    /// new session. The refusal belongs to the replaced session: Home keeps
    /// the sibling's bearer and is not signed out, and the account's saved
    /// session in `connect.json` survives the scrub a sign-out would run.
    #[test]
    fn a_late_session_end_from_before_a_same_account_sign_in_keeps_the_new_session() {
        use crate::app::view::{
            DeleteAccountMessage, DeletionFailure, YourNameFailure, YourNameMessage,
        };
        use crate::services::connect::client::{
            auth::AccessTokenResponse,
            cache::{update_connect_cache, CacheAccountAction, ConnectCache},
        };

        fn session_ended(
            request: &str,
            account: &mut crate::app::state::connect::ConnectAccountPanel,
        ) -> ConnectAccountMessage {
            match request {
                "deletion status" => {
                    let seq = account.delete_account.open();
                    ConnectAccountMessage::DeleteAccount(DeleteAccountMessage::StatusLoaded(
                        Err(DeletionFailure::SessionEnded),
                        seq,
                    ))
                }
                "deletion request" => {
                    let seq = account.delete_account.open();
                    assert!(account
                        .delete_account
                        .status_loaded(Ok(None), seq)
                        .is_none());
                    account.delete_account.review(true);
                    let seq = account.delete_account.begin_request().unwrap();
                    ConnectAccountMessage::DeleteAccount(DeleteAccountMessage::Requested(
                        Err(DeletionFailure::SessionEnded),
                        seq,
                    ))
                }
                _ => {
                    let seq = account.your_name.begin_load();
                    account.your_name.loaded(Ok(Some("Alice".into())), seq);
                    account.your_name.edit("Bob".into());
                    let (_, seq) = account.your_name.begin_save().unwrap();
                    ConnectAccountMessage::YourName(YourNameMessage::Saved(
                        Err(YourNameFailure::SessionEnded),
                        seq,
                    ))
                }
            }
        }

        for request in ["deletion status", "deletion request", "your name"] {
            let root = temp_root("late-401");
            let btc_dir = CoincubeDirectory::new(root.clone()).network_directory(ChainId::Bitcoin);
            std::fs::create_dir_all(btc_dir.path()).unwrap();
            let sibling_session = AccessTokenResponse {
                access_token: "sibling-bearer".into(),
                refresh_token: "sibling-refresh".into(),
                expires_at: chrono::Utc::now().timestamp() + 3600,
            };
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(update_connect_cache(
                    &btc_dir,
                    &sibling_session,
                    "fixture@example.invalid",
                    CacheAccountAction::NewLogin,
                ))
                .unwrap();
            let mut tab = enrolling_home_tab(&root, 7);

            let refused = session_ended(request, &mut home(&mut tab).connect_account);

            sign_in(&mut tab, 7, "sibling-bearer");
            drop(drain(home(&mut tab).update(home::Message::View(
                home::ViewMessage::ConnectAccount(refused),
            ))));

            let account = &home(&mut tab).connect_account;
            assert!(
                !matches!(account.step, ConnectFlowStep::Login { .. }),
                "{}: Home was signed out",
                request
            );
            assert!(account.signed_out_by.is_none(), "{}", request);
            assert_eq!(
                account.client.token(),
                Some("sibling-bearer"),
                "{}: the sibling's session was dropped",
                request
            );
            let saved = ConnectCache::from_file(&btc_dir).unwrap();
            let entry = saved
                .accounts
                .iter()
                .find(|a| a.email == "fixture@example.invalid")
                .unwrap();
            assert_eq!(
                entry.tokens.access_token, "sibling-bearer",
                "{}: the sibling's saved session was scrubbed",
                request
            );
            assert_eq!(entry.tokens.refresh_token, "sibling-refresh", "{}", request);

            // Positive control: the same refusal still ends and scrubs the
            // session when it belongs to Home's current bearer.
            let refused = session_ended(request, &mut home(&mut tab).connect_account);
            drop(drain(home(&mut tab).update(home::Message::View(
                home::ViewMessage::ConnectAccount(refused),
            ))));
            assert!(
                matches!(
                    home(&mut tab).connect_account.step,
                    ConnectFlowStep::Login { .. }
                ),
                "{}: the matching session was not signed out",
                request
            );
            let saved = ConnectCache::from_file(&btc_dir).unwrap();
            let entry = saved
                .accounts
                .iter()
                .find(|a| a.email == "fixture@example.invalid")
                .unwrap();
            assert!(
                entry.tokens.access_token.is_empty() && entry.tokens.refresh_token.is_empty(),
                "{}: the matching saved session was not scrubbed",
                request
            );
            let _ = std::fs::remove_dir_all(root);
        }
    }
}
