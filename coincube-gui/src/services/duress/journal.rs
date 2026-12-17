//! Wipe-pending journal (Phase 3; stealth storage in Layer 1).
//!
//! The atomicity invariant: either every Cube file is gone or none is. The
//! journal is the durability anchor — a marker is written *before* the wipe
//! enumeration begins and removed only *after* the last file is deleted. On the
//! next launch, if the marker still exists, the wipe was interrupted (power
//! pulled, crash) and must be completed before anything else runs.
//!
//! The marker lives at the data-directory root ([`WIPE_JOURNAL_FILE`]),
//! outside `cubes/`, so it survives a partial wipe. When a device key already
//! exists, the JSON payload is sealed via [`cipher::seal_json`](super::cipher::seal_json)
//! with `create_key = false` so the marker never leaks plaintext account IDs
//! on disk while never minting a fresh key on unkeyed/sovereign launches.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;
use std::path::{Path, PathBuf};

/// Filename of the wipe-pending marker, relative to the data-directory root.
pub const WIPE_JOURNAL_FILE: &str = ".cleanup-journal";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JournalPayload {
    account_id: String,
    created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<WipeKind>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(crate) enum WipeKind {
    Full,
    Selective,
}

impl WipeKind {
    // Disjoint versioned tags. A digest binds the entire tag and payload to
    // detect storage corruption even when the original metadata key is gone.
    fn tag(self) -> &'static [u8; 8] {
        match self {
            Self::Full => b"\xff\x02\x9d\x3a\x57\xa1\xc4\x6b",
            Self::Selective => b"\xff\x02\x62\xc5\xa8\x5e\x3b\x94",
        }
    }

    // Unkeyed sentinels carry no account ID or Decoy Cube identity.
    fn sentinel(self) -> &'static [u8] {
        match self {
            Self::Full => &[0, 1, 1],
            Self::Selective => &[0, 1, 2],
        }
    }
}

/// Durable marker that a duress wipe is in progress / pending completion.
#[derive(Clone)]
pub struct WipeJournal {
    path: PathBuf,
}

impl WipeJournal {
    pub fn new(coincube_dir: &Path) -> Self {
        Self {
            path: coincube_dir.join(WIPE_JOURNAL_FILE),
        }
    }

    /// Writes the wipe-pending marker atomically with `0o600` permissions on
    /// Unix (`fsync` + `rename`). Records the activating account id and a
    /// timestamp as JSON (`{"accountId": ..., "createdAt": ...}`), sealed via
    /// [`DeviceKey`](super::cipher::DeviceKey) when a valid device key already
    /// exists (never minting a fresh key). When no valid key is available,
    /// writes only a typed sentinel rather than plaintext JSON so
    /// [`is_pending`](Self::is_pending) still drives crash recovery on relaunch
    /// with zero plaintext account IDs or JSON keys on disk.
    pub fn mark_pending_activation(&self, account_id: &str) -> io::Result<()> {
        self.mark_pending(account_id, WipeKind::Full)
    }

    pub(crate) fn mark_pending_selective(&self, account_id: &str) -> io::Result<()> {
        self.mark_pending(account_id, WipeKind::Selective)
    }

    fn mark_pending(&self, account_id: &str, kind: WipeKind) -> io::Result<()> {
        let _journal = self.lock_mutations()?;
        self.mark_pending_locked(account_id, kind)
    }

    // Stable across replacement of the journal file. Coordinate the offline
    // recovery compare-and-replace with every activation and retirement.
    fn lock_mutations(&self) -> io::Result<std::fs::File> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(dir)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(dir.join(".cleanup-coordination"))?;
        fs4::fs_std::FileExt::lock_exclusive(&file)?;
        Ok(file)
    }

    fn mark_pending_locked(&self, account_id: &str, kind: WipeKind) -> io::Result<()> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        super::migrate_legacy_root_files(dir);
        let payload = JournalPayload {
            account_id: account_id.to_string(),
            created_at: Utc::now().to_rfc3339(),
            kind: Some(kind),
        };
        let json = serde_json::to_string(&payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        // Never mint a new device key on activation, and never fall back to
        // plaintext JSON on disk. If the key is absent, unreadable, or corrupt,
        // write only the wipe kind so crash recovery still fires on
        // relaunch without leaking plaintext metadata.
        let sealed = super::cipher::DeviceKey::load_no_migrate(dir)
            .ok()
            .flatten()
            .and_then(|key| key.encrypt(&json).ok());
        let mut frame = kind.tag().to_vec();
        if let Some(sealed) = sealed {
            frame.extend_from_slice(sealed.as_bytes());
        }
        let digest = Sha256::digest(&frame);
        frame.extend_from_slice(&digest);
        super::write_bytes_atomic(&self.path, &frame)
    }

    /// True when a wipe is pending (marker present).
    pub fn is_pending(&self) -> bool {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        super::migrate_legacy_root_files(dir);
        // A legacy journal that migration could not move still marks a wipe.
        self.path.exists() || super::readable_journal_path(dir).exists()
    }

    fn pending_bytes(&self) -> io::Result<Vec<u8>> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        super::migrate_legacy_root_files(dir);
        std::fs::read(super::readable_journal_path(dir))
    }

    // This check detects corruption, not deliberate local file replacement.
    // Account metadata remains authenticated by its original device key.
    fn frame(bytes: &[u8]) -> Option<(WipeKind, &[u8])> {
        let (body, digest) = bytes.split_at(bytes.len().checked_sub(32)?);
        if Sha256::digest(body).as_slice() != digest {
            return None;
        }
        for kind in [WipeKind::Full, WipeKind::Selective] {
            if let Some(payload) = body.strip_prefix(kind.tag().as_slice()) {
                if !payload.is_empty() {
                    super::cipher::decode_envelope(payload).ok()?;
                }
                return Some((kind, payload));
            }
        }
        None
    }

    /// Legacy untyped journals and unreadable markers cannot authorize a full wipe alone.
    pub(crate) fn pending_kind(&self) -> Option<WipeKind> {
        let bytes = self.pending_bytes().ok()?;
        let dir = self.path.parent()?;
        if let Some((kind, payload)) = Self::frame(&bytes) {
            return framed_kind(dir, kind, payload);
        }
        for kind in [WipeKind::Full, WipeKind::Selective] {
            if bytes == kind.sentinel() {
                return Some(kind);
            }
        }
        // The previous typed writer used authenticated ciphertext or a
        // sentinel. Plaintext metadata only existed before typing.
        let key = super::cipher::DeviceKey::load_no_migrate(dir).ok()??;
        let plain = key.decrypt(std::str::from_utf8(&bytes).ok()?).ok()?;
        serde_json::from_str::<JournalPayload>(&plain).ok()?.kind
    }

    /// Reads the activating account id recorded in the journal, if present and
    /// non-empty. Used by launch-time pending-wipe recovery so a crash before
    /// [`DURESS_STATE_FILE`](super::DURESS_STATE_FILE) was saved still records
    /// which account locked the device.
    ///
    /// Returns `None` for an empty sentinel (`&[]`). Reads sealed or legacy
    /// plaintext JSON via [`cipher::open_json`](super::cipher::open_json) and
    /// falls back to legacy tab-separated lines (`<account_id>\t<timestamp>`)
    /// if present.
    pub fn pending_account_id(&self) -> Option<String> {
        self.account_from_bytes(&self.pending_bytes().ok()?)
    }

    fn account_from_bytes(&self, bytes: &[u8]) -> Option<String> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        let bytes = match Self::frame(bytes) {
            Some((_, payload)) => payload,
            None if bytes.first() == Some(&0xff) => return None,
            None => bytes,
        };
        if bytes.is_empty() {
            return None;
        }
        if let Ok(plain) = super::cipher::open_json(dir, bytes) {
            if let Ok(payload) = serde_json::from_slice::<JournalPayload>(&plain) {
                let acct = payload.account_id.trim();
                return (!acct.is_empty()).then(|| acct.to_string());
            }
        }
        // Legacy TSV fallback (`<account_id>\t<rfc3339>\n`). Requiring a tab
        // avoids mistaking undecryptable base64 ciphertext for an account id
        // when the device key is absent.
        let contents = std::str::from_utf8(bytes).ok()?;
        let (acct, _) = contents.lines().next()?.split_once('\t')?;
        let acct = acct.trim();
        (!acct.is_empty()).then(|| acct.to_string())
    }

    fn legacy_full_recovery_candidate(
        &self,
        root: &Path,
        cube_id: &str,
    ) -> io::Result<RecoveryCandidate> {
        let st = super::DuressLocalState::load(root)?;
        validate_legacy_recovery_enrollment(root, cube_id, &st)?;
        let journal = CapturedFile::open(&super::readable_journal_path(root))?;
        let bytes = &journal.bytes;
        let untyped = bytes.is_empty()
            || super::cipher::open_json(root, bytes)
                .ok()
                .and_then(|plain| serde_json::from_slice::<JournalPayload>(&plain).ok())
                .is_some_and(|p| {
                    p.kind.is_none() && chrono::DateTime::parse_from_rfc3339(&p.created_at).is_ok()
                })
            || std::str::from_utf8(bytes)
                .ok()
                .and_then(|line| line.trim_end_matches(['\r', '\n']).split_once('\t'))
                .is_some_and(|(account, time)| {
                    !account.contains(['\r', '\n'])
                        && chrono::DateTime::parse_from_rfc3339(time).is_ok()
                });
        if !untyped {
            return Err(io::Error::other(
                "No recognizable untyped legacy journal to recover.",
            ));
        }
        if let (Some(journal_id), Some(state_id)) =
            (self.account_from_bytes(bytes), st.account_id.as_deref())
        {
            if journal_id != state_id {
                return Err(io::Error::other(
                    "The pending journal belongs to another enrollment.",
                ));
            }
        }
        let inventory = crate::app::duress_cube_inventory(root).map_err(io::Error::other)?;
        let mut matches = inventory
            .iter()
            .flat_map(|dir| &dir.settings.cubes)
            .filter(|cube| cube.id == cube_id);
        let Some(cube) = matches.next() else {
            return Err(io::Error::other("No matching local Cube."));
        };
        if matches.next().is_some() || cube.is_passkey_cube() {
            return Err(io::Error::other(
                "A unique PIN-protected Cube with a recorded slot is required.",
            ));
        }
        let filename = cube
            .duress_slot_file
            .as_deref()
            .ok_or_else(|| io::Error::other("No recorded slot on the selected Cube."))?;
        if Path::new(filename).file_name() != Some(std::ffi::OsStr::new(filename)) {
            return Err(io::Error::other("Invalid recorded slot filename."));
        }
        let slot = CapturedFile::open(&crate::services::unlock::marker::path(
            root,
            cube.network,
            filename,
        ))?;
        Ok(RecoveryCandidate {
            journal,
            slot,
            state: st,
            cube: cube.clone(),
        })
    }

    /// Removes the marker — called only after the wipe has fully completed.
    pub fn clear(&self) -> io::Result<()> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        if !dir.exists() {
            return Ok(());
        }
        let _journal = self.lock_mutations()?;
        super::migrate_legacy_root_files(dir);
        let remove = |path: &Path| match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        };
        remove(&self.path)?;
        // A legacy journal that migration could not move also marks the wipe
        // (see `is_pending`), so it goes too.
        let legacy = super::readable_journal_path(dir);
        if legacy != self.path {
            remove(&legacy)?;
        }
        Ok(())
    }
}

fn framed_kind(dir: &Path, kind: WipeKind, payload: &[u8]) -> Option<WipeKind> {
    if !payload.is_empty() {
        if let Ok(Some(key)) = super::cipher::DeviceKey::load_no_migrate(dir) {
            // A valid device key can be a replacement minted after
            // the crash. The framed kind survives loss of the old key.
            if let Ok(plaintext) = key.decrypt(std::str::from_utf8(payload).ok()?) {
                let inner: JournalPayload = serde_json::from_str(&plaintext).ok()?;
                if inner.kind != Some(kind) {
                    return None;
                }
            }
        }
    }
    Some(kind)
}

fn validate_legacy_recovery_enrollment(
    root: &Path,
    cube_id: &str,
    st: &super::DuressLocalState,
) -> io::Result<()> {
    let witness_path = root.join(super::SLOT_ENROLLMENT_FILE);
    let witness = match std::fs::read(&witness_path) {
        Ok(bytes) => {
            let id = uuid::Uuid::from_slice(&bytes).map_err(io::Error::other)?;
            super::sync_path_and_parent(&witness_path)?;
            Some(id)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let lists_cube = st.armed_cube_ids.iter().any(|id| id == cube_id);
    if st.arming
        || (st.locally_armed.is_some() && !st.is_locally_armed())
        || st.slot_enrollment != witness
        || (witness.is_some() && (!st.is_locally_armed() || !lists_cube))
        || (!st.armed_cube_ids.is_empty() && !lists_cube)
        || st.decoy_cube_id.is_some()
        || st.decoy_session_active
        || st.scrub_real_vaults_on_decoy
        || st.wipe_pending
        || st.remote_lock
        || super::admitted_decoy_cube_id(root).is_some()
    {
        return Err(io::Error::other(
            "Current enrollment or lock state does not permit legacy full-wipe recovery.",
        ));
    }
    Ok(())
}

// Keep the original handle open across the interactive proof: an atomic
// replacement cannot reuse its identity even when both records are empty.
#[cfg(unix)]
fn journal_identity(file: &std::fs::File) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

#[cfg(windows)]
fn journal_identity(file: &std::fs::File) -> io::Result<(u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION},
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the borrowed file owns a live handle throughout this call.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
        .map_err(io::Error::other)?;
    Ok((
        u64::from(info.dwVolumeSerialNumber),
        u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow),
    ))
}

struct CapturedFile {
    file: std::fs::File,
    bytes: Vec<u8>,
}

impl CapturedFile {
    fn open(path: &Path) -> io::Result<Self> {
        use std::io::Read;
        if !std::fs::symlink_metadata(path)?.is_file() {
            return Err(io::Error::other(
                "A regular local recovery file is required.",
            ));
        }
        let mut file = std::fs::File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other(
                "A regular local recovery file is required.",
            ));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(Self { file, bytes })
    }

    fn matches(&self, other: &Self) -> io::Result<bool> {
        Ok(self.bytes == other.bytes
            && journal_identity(&self.file)? == journal_identity(&other.file)?)
    }
}

struct RecoveryCandidate {
    journal: CapturedFile,
    slot: CapturedFile,
    state: super::DuressLocalState,
    cube: crate::app::settings::CubeSettings,
}

impl RecoveryCandidate {
    fn verify_current(&self, current: Self) -> io::Result<()> {
        if self.state != current.state
            || self.cube.id != current.cube.id
            || self.cube.network != current.cube.network
            || self.cube.created_at != current.cube.created_at
            || self.cube.master_signer_fingerprint != current.cube.master_signer_fingerprint
            || self.cube.duress_slot_file != current.cube.duress_slot_file
            || !self.journal.matches(&current.journal)?
            || !self.slot.matches(&current.slot)?
        {
            return Err(io::Error::other(
                "The journal, Cube or enrollment changed during verification.",
            ));
        }
        Ok(())
    }
}

/// Explicit offline recovery of an old untyped journal. The PIN trial must
/// authenticate a full-wipe slot on a Cube recorded under this exact root.
/// This re-establishes full intent; it never opens a wallet or clears a lock.
pub fn resume_legacy_full_wipe(
    root: &Path,
    cube_id: &str,
    read_pin: impl FnOnce() -> io::Result<zeroize::Zeroizing<String>>,
) -> io::Result<()> {
    use crate::services::unlock::{throttle, CubeLocation, PinOutcome};
    let journal = WipeJournal::new(root);
    let original = {
        let _state = super::lock_state_file();
        let _journal = journal.lock_mutations()?;
        journal.legacy_full_recovery_candidate(root, cube_id)?
    };
    let loc = CubeLocation::new(root, &original.cube);
    let pin = read_pin()?;
    if pin.len() != 4 || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err(io::Error::other("Expected a four-digit PIN."));
    }
    {
        let _state = super::lock_state_file();
        let _journal = journal.lock_mutations()?;
        original.verify_current(journal.legacy_full_recovery_candidate(root, cube_id)?)?;
    }
    let trial = throttle::classify_recovery_pin(root, &loc, &pin, &original.slot.bytes)
        .map_err(io::Error::other)?;
    match trial {
        throttle::PinAttempt::Classified(PinOutcome::Duress) => {}
        throttle::PinAttempt::Locked(remaining) => {
            return Err(io::Error::other(throttle::lockout_message(remaining)))
        }
        _ => return Err(io::Error::other("The full-wipe PIN was not verified.")),
    }
    let _state = super::lock_state_file();
    let _journal = journal.lock_mutations()?;
    original.verify_current(journal.legacy_full_recovery_candidate(root, cube_id)?)?;
    let account = journal.account_from_bytes(&original.journal.bytes);
    journal.mark_pending_locked(account.as_deref().unwrap_or_default(), WipeKind::Full)
}

/// Seals a newly migrated `.cleanup-journal` in-place when it holds legacy
/// plaintext JSON (`{...}`) or legacy TSV (`<account_id>\t<timestamp>`) and a
/// valid [`DeviceKey`](super::cipher::DeviceKey) already exists in `dir`.
/// Called only from [`super::migrate_legacy_root_files`] after `duress.key`
/// has already been migrated to `.app-cache.key`.
pub(super) fn seal_migrated_journal_if_plaintext(dir: &Path) {
    let path = dir.join(WIPE_JOURNAL_FILE);
    let Ok(bytes) = std::fs::read(&path) else {
        return;
    };
    if bytes.is_empty() {
        return;
    }
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| bytes[i])
        .unwrap_or(0);
    let plaintext_json = if start == b'{' {
        serde_json::from_slice::<JournalPayload>(&bytes)
            .ok()
            .and_then(|mut payload| {
                // Plaintext predates typed journals. Migration must never promote
                // an untrusted kind field to an authenticated wipe decision.
                payload.kind = None;
                serde_json::to_string(&payload).ok()
            })
    } else if let Ok(text) = std::str::from_utf8(&bytes) {
        text.lines()
            .next()
            .and_then(|line| line.split_once('\t'))
            .and_then(|(acct, ts)| {
                chrono::DateTime::parse_from_rfc3339(ts.trim()).ok()?;
                let payload = JournalPayload {
                    account_id: acct.trim().to_string(),
                    created_at: ts.trim().to_string(),
                    kind: None,
                };
                serde_json::to_string(&payload).ok()
            })
    } else {
        None
    };
    if let Some(json) = plaintext_json {
        // Load the key only for a journal that still needs sealing.
        let Ok(Some(key)) = super::cipher::DeviceKey::load_no_migrate(dir) else {
            return;
        };
        if let Ok(sealed) = key.encrypt(&json) {
            let _ = super::write_bytes_atomic(&path, sealed.as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-journal-{}-{}-{:p}",
            tag,
            std::process::id(),
            &0u8
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn mark_is_pending_then_clear() {
        let dir = temp_dir("basic");
        let j = WipeJournal::new(&dir);
        assert!(!j.is_pending());
        j.mark_pending_activation("acct_1").unwrap();
        assert!(j.is_pending());
        // Unkeyed launch writes only a typed sentinel (no plaintext accountId) and
        // must NOT mint a new device key.
        assert_eq!(j.pending_account_id(), None);
        assert_eq!(j.pending_kind(), Some(WipeKind::Full));
        assert!(
            !dir.join(super::super::cipher::DEVICE_KEY_FILE).exists(),
            "mark_pending_activation must not create a device key when none exists"
        );
        j.clear().unwrap();
        assert!(!j.is_pending());
        // Clearing an absent marker is a no-op.
        j.clear().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_or_corrupt_device_key_writes_typed_sentinel_without_metadata() {
        // Case 1: missing `.app-cache.key`.
        let dir_missing = temp_dir("missing-key");
        let j_missing = WipeJournal::new(&dir_missing);
        j_missing
            .mark_pending_activation("acct_sensitive_missing")
            .unwrap();
        assert!(j_missing.is_pending());
        assert_eq!(j_missing.pending_account_id(), None);
        let raw_missing = std::fs::read(dir_missing.join(WIPE_JOURNAL_FILE)).unwrap();
        assert_eq!(
            WipeJournal::frame(&raw_missing),
            Some((WipeKind::Full, &[][..]))
        );
        assert!(!dir_missing
            .join(super::super::cipher::DEVICE_KEY_FILE)
            .exists());
        let _ = std::fs::remove_dir_all(&dir_missing);

        // Case 2: corrupt `.app-cache.key` (wrong length).
        let dir_corrupt = temp_dir("corrupt-key");
        std::fs::write(
            dir_corrupt.join(super::super::cipher::DEVICE_KEY_FILE),
            b"short-corrupt-key",
        )
        .unwrap();
        let j_corrupt = WipeJournal::new(&dir_corrupt);
        j_corrupt
            .mark_pending_activation("acct_sensitive_corrupt")
            .unwrap();
        assert!(j_corrupt.is_pending());
        assert_eq!(j_corrupt.pending_account_id(), None);
        let raw_corrupt = std::fs::read(dir_corrupt.join(WIPE_JOURNAL_FILE)).unwrap();
        assert_eq!(
            WipeJournal::frame(&raw_corrupt),
            Some((WipeKind::Full, &[][..]))
        );
        assert!(
            !raw_corrupt
                .windows(b"acct_sensitive_corrupt".len())
                .any(|w| w == b"acct_sensitive_corrupt")
                && !raw_corrupt
                    .windows(b"accountId".len())
                    .any(|w| w == b"accountId")
                && !raw_corrupt
                    .windows(b"createdAt".len())
                    .any(|w| w == b"createdAt"),
            "corrupt-key fallback must never write plaintext accountId or JSON keys"
        );
        let _ = std::fs::remove_dir_all(&dir_corrupt);
    }

    #[test]
    fn sealed_journal_hides_account_id_and_round_trips() {
        let dir = temp_dir("sealed");
        let _key = super::super::cipher::DeviceKey::load_or_create(&dir).unwrap();
        let j = WipeJournal::new(&dir);
        j.mark_pending_activation("acct_secret_99").unwrap();

        let raw = std::fs::read(dir.join(WIPE_JOURNAL_FILE)).unwrap();
        assert!(
            !raw.windows(b"acct_secret_99".len())
                .any(|w| w == b"acct_secret_99"),
            "sealed journal must not contain plaintext account id"
        );
        assert!(
            !raw.windows(b"accountId".len()).any(|w| w == b"accountId"),
            "sealed journal must not contain plaintext JSON keys"
        );
        assert_eq!(j.pending_account_id().as_deref(), Some("acct_secret_99"));

        // If the key is removed, pending_account_id returns None rather than
        // misinterpreting ciphertext as a legacy TSV account id.
        std::fs::remove_file(dir.join(super::super::cipher::DEVICE_KEY_FILE)).unwrap();
        assert_eq!(j.pending_account_id(), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keyed_kind_survives_metadata_key_loss_but_rejects_corrupt_or_retagged_frames() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let journal = WipeJournal::new(root);
        let key_path = root.join(super::super::cipher::DEVICE_KEY_FILE);
        super::super::cipher::DeviceKey::load_or_create(root).unwrap();
        let key = std::fs::read(&key_path).unwrap();
        for kind in [WipeKind::Selective, WipeKind::Full] {
            journal.mark_pending("test-account", kind).unwrap();
            std::fs::remove_file(&key_path).unwrap();
            assert_eq!(journal.pending_kind(), Some(kind));
            assert_eq!(journal.pending_account_id(), None);
            super::super::cipher::DeviceKey::load_or_create(root).unwrap();
            assert_eq!(
                journal.pending_kind(),
                Some(kind),
                "the metadata key was replaced"
            );
            assert_eq!(journal.pending_account_id(), None);
            let mut bytes = std::fs::read(&journal.path).unwrap();
            std::fs::write(&journal.path, &bytes[..bytes.len() - 1]).unwrap();
            assert_eq!(journal.pending_kind(), None, "truncated frame");
            let mut malformed = kind.tag().to_vec();
            malformed.extend_from_slice(b"eA=="); // Base64 without a complete nonce and tag.
            malformed.extend_from_slice(&Sha256::digest(&malformed));
            std::fs::write(&journal.path, &malformed).unwrap();
            assert_eq!(
                journal.pending_kind(),
                None,
                "checksum alone is insufficient"
            );
            let other = if kind == WipeKind::Full {
                WipeKind::Selective
            } else {
                WipeKind::Full
            };
            bytes[..8].copy_from_slice(other.tag());
            std::fs::write(&journal.path, &bytes).unwrap();
            assert_eq!(journal.pending_kind(), None);
            std::fs::write(&key_path, &key).unwrap();
            let size = bytes.len() - 32;
            let digest = Sha256::digest(&bytes[..size]);
            bytes[size..].copy_from_slice(&digest);
            std::fs::write(&journal.path, &bytes).unwrap();
            assert_eq!(
                journal.pending_kind(),
                None,
                "authenticated payload disagrees"
            );
        }
    }

    #[test]
    fn pending_account_id_falls_back_to_legacy_tsv() {
        let dir = temp_dir("legacy-tsv");
        let j = WipeJournal::new(&dir);
        std::fs::write(
            dir.join(WIPE_JOURNAL_FILE),
            b"acct_legacy_tsv\t2026-06-08T12:00:00Z\n",
        )
        .unwrap();
        assert_eq!(j.pending_account_id().as_deref(), Some("acct_legacy_tsv"));

        std::fs::write(dir.join(WIPE_JOURNAL_FILE), b"\t2026-06-08T12:00:00Z\n").unwrap();
        assert_eq!(j.pending_account_id(), None);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
