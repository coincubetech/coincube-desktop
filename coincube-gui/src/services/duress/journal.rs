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
        let bytes = match super::cipher::DeviceKey::load_no_migrate(dir) {
            Ok(Some(key)) => match key.encrypt(&json) {
                Ok(sealed) => sealed.into_bytes(),
                Err(_) => kind.sentinel().to_vec(),
            },
            Ok(None) | Err(_) => kind.sentinel().to_vec(),
        };
        super::write_bytes_atomic(&self.path, &bytes)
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

    /// Legacy untyped journals and unreadable markers cannot authorize a full wipe alone.
    pub(crate) fn pending_kind(&self) -> Option<WipeKind> {
        let bytes = self.pending_bytes().ok()?;
        for kind in [WipeKind::Full, WipeKind::Selective] {
            if bytes == kind.sentinel() {
                return Some(kind);
            }
        }
        let dir = self.path.parent()?;
        let plain = super::cipher::open_json(dir, &bytes).ok()?;
        serde_json::from_slice::<JournalPayload>(&plain).ok()?.kind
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
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        let bytes = self.pending_bytes().ok()?;
        if bytes.is_empty() {
            return None;
        }
        if let Ok(plain) = super::cipher::open_json(dir, &bytes) {
            if let Ok(payload) = serde_json::from_slice::<JournalPayload>(&plain) {
                let acct = payload.account_id.trim();
                return (!acct.is_empty()).then(|| acct.to_string());
            }
        }
        // Legacy TSV fallback (`<account_id>\t<rfc3339>\n`). Requiring a tab
        // avoids mistaking undecryptable base64 ciphertext for an account id
        // when the device key is absent.
        let contents = std::str::from_utf8(&bytes).ok()?;
        let (acct, _) = contents.lines().next()?.split_once('\t')?;
        let acct = acct.trim();
        (!acct.is_empty()).then(|| acct.to_string())
    }

    /// Removes the marker — called only after the wipe has fully completed.
    pub fn clear(&self) -> io::Result<()> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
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
        std::str::from_utf8(&bytes).ok().map(str::to_owned)
    } else if let Ok(text) = std::str::from_utf8(&bytes) {
        text.lines()
            .next()
            .and_then(|line| line.split_once('\t'))
            .and_then(|(acct, ts)| {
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
        assert_eq!(raw_missing, WipeKind::Full.sentinel());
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
        assert_eq!(raw_corrupt, WipeKind::Full.sentinel());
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
