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
    /// [`cipher::seal_json`](super::cipher::seal_json) when a device key
    /// already exists (`create_key = false`, never minting a fresh key). The
    /// mere existence of the file is what drives wipe-completion on relaunch.
    pub fn mark_pending_activation(&self, account_id: &str) -> io::Result<()> {
        let payload = JournalPayload {
            account_id: account_id.to_string(),
            created_at: Utc::now().to_rfc3339(),
        };
        let json = serde_json::to_string(&payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        // Never mint a new device key on activation (`create_key = false`).
        // If an existing key file is transiently unreadable or corrupt, fall
        // back to plaintext JSON rather than losing the crash-recovery marker.
        let bytes = match super::cipher::seal_json(dir, &json, false) {
            Ok(bytes) => bytes,
            Err(_) => json.into_bytes(),
        };
        super::write_bytes_atomic(&self.path, &bytes)
    }

    /// True when a wipe is pending (marker present).
    pub fn is_pending(&self) -> bool {
        self.path.exists()
    }

    /// Reads the activating account id recorded in the journal, if present and
    /// non-empty. Used by launch-time pending-wipe recovery so a crash before
    /// [`DURESS_STATE_FILE`](super::DURESS_STATE_FILE) was saved still records
    /// which account locked the device.
    ///
    /// Reads sealed or plaintext JSON via
    /// [`cipher::open_json`](super::cipher::open_json) and falls back to
    /// legacy tab-separated lines (`<account_id>\t<timestamp>`) if present.
    pub fn pending_account_id(&self) -> Option<String> {
        let bytes = std::fs::read(&self.path).ok()?;
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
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
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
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
        assert_eq!(j.pending_account_id().as_deref(), Some("acct_1"));
        // Unkeyed launch must NOT mint a new device key.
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
