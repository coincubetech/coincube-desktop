//! Durable activation retry queue (Phase 3 persistence; Phase 4 drain loop).
//!
//! This file is the **source of truth** that guarantees the activation `POST`
//! eventually fires. It is committed *before* the wipe starts and *before* the
//! POST is kicked off, so even if power is pulled in the next millisecond the
//! queue + journal together drive both the POST and the wipe to completion on
//! next launch.
//!
//! It lives at [`DURESS_QUEUE_FILE`] in the data-directory root and is **never**
//! touched by [`CubeWiper`](super::wipe::CubeWiper).
//!
//! Phase 4 adds the background drain loop (exponential backoff on launch and
//! after activation) on top of the primitives here.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::{PendingActivation, DURESS_QUEUE_FILE};

/// A cheaply-clonable handle to the persistent queue file. Cloning shares the
/// same path and serialization lock, so the orchestrator's main thread and the
/// spawned POST task can both touch the queue without racing.
#[derive(Clone)]
pub struct DuressQueue {
    path: Arc<PathBuf>,
    lock: Arc<Mutex<()>>,
}

impl DuressQueue {
    pub fn new(coincube_dir: &Path) -> Self {
        Self {
            path: Arc::new(coincube_dir.join(DURESS_QUEUE_FILE)),
            lock: Arc::new(Mutex::new(())),
        }
    }

    /// All pending activations currently queued (empty when the file is
    /// absent).
    pub fn entries(&self) -> io::Result<Vec<PendingActivation>> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.read_locked()
    }

    pub fn is_empty(&self) -> io::Result<bool> {
        Ok(self.entries()?.is_empty())
    }

    /// Appends an activation, de-duplicating by `account_id` so a repeated
    /// activation doesn't pile up multiple rows for the same account.
    pub fn enqueue(&self, item: PendingActivation) -> io::Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut items = self.read_locked()?;
        items.retain(|e| e.account_id != item.account_id);
        items.push(item);
        self.write_locked(&items)
    }

    /// Removes the queued activation for `account_id` (called when its POST
    /// succeeds). A no-op if it isn't present.
    pub fn dequeue(&self, account_id: &str) -> io::Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut items = self.read_locked()?;
        let before = items.len();
        items.retain(|e| e.account_id != account_id);
        if items.len() == before {
            return Ok(());
        }
        self.write_locked(&items)
    }

    /// Replaces the persisted entries wholesale (used by the Phase 4 drain loop
    /// to bump `attempts`).
    pub fn replace_all(&self, items: &[PendingActivation]) -> io::Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.write_locked(items)
    }

    /// Drops every queued activation. Used by the duress *disable* (disarm)
    /// path — no pending activation should survive an un-enroll. Idempotent: an
    /// already-empty (or absent) queue is left empty.
    pub fn clear(&self) -> io::Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.write_locked(&[])
    }

    fn read_locked(&self) -> io::Result<Vec<PendingActivation>> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        super::migrate_legacy_root_files(dir);
        let path =
            super::readable_store_path(dir, super::LEGACY_DURESS_QUEUE_FILE, DURESS_QUEUE_FILE);
        let bytes = match super::read_store_bytes(&path, self.path.as_path()) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let plain = super::cipher::open_json(dir, &bytes)?;
        serde_json::from_slice(&plain).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    fn write_locked(&self, items: &[PendingActivation]) -> io::Result<()> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        super::migrate_legacy_root_files(dir);
        let json = serde_json::to_string_pretty(items)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        // A nonempty queue creates the device key. An empty queue does not,
        // so saving "nothing pending" on a fresh install does not plant
        // `DEVICE_KEY_FILE`.
        let bytes = super::cipher::seal_json(dir, &json, !items.is_empty())?;
        super::write_bytes_atomic(self.path.as_path(), &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-queue-{}-{}-{:p}",
            tag,
            std::process::id(),
            &0u8
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn item(account: &str) -> PendingActivation {
        PendingActivation {
            account_id: account.to_string(),
            duress_code: "enc:abc".to_string(),
            enqueued_at: Utc::now(),
            attempts: 0,
        }
    }

    #[cfg(unix)]
    #[test]
    fn queued_activation_in_a_read_only_legacy_store_is_not_lost() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let path = dir.join(super::super::LEGACY_DURESS_QUEUE_FILE);
        std::fs::write(&path, serde_json::to_vec(&[item("legacy")]).unwrap()).unwrap();
        let perms = std::fs::metadata(dir).unwrap().permissions();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let entries = DuressQueue::new(dir).entries();
        std::fs::set_permissions(dir, perms).unwrap();
        assert_eq!(entries.unwrap()[0].account_id, "legacy");
    }

    #[test]
    fn enqueue_dequeue_roundtrip() {
        let dir = temp_dir("rt");
        let q = DuressQueue::new(&dir);
        assert!(q.is_empty().unwrap());
        q.enqueue(item("acct_1")).unwrap();
        assert_eq!(q.entries().unwrap().len(), 1);
        q.dequeue("acct_1").unwrap();
        assert!(q.is_empty().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enqueue_dedupes_by_account() {
        let dir = temp_dir("dedupe");
        let q = DuressQueue::new(&dir);
        q.enqueue(item("acct_1")).unwrap();
        q.enqueue(item("acct_1")).unwrap();
        assert_eq!(q.entries().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dequeue_missing_is_noop() {
        let dir = temp_dir("noop");
        let q = DuressQueue::new(&dir);
        q.dequeue("nope").unwrap();
        assert!(q.is_empty().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clear_empties_the_queue() {
        let dir = temp_dir("clear");
        let q = DuressQueue::new(&dir);
        q.enqueue(item("acct_1")).unwrap();
        q.enqueue(item("acct_2")).unwrap();
        assert_eq!(q.entries().unwrap().len(), 2);
        q.clear().unwrap();
        assert!(q.is_empty().unwrap());
        // Idempotent: clearing an already-empty queue is fine.
        q.clear().unwrap();
        assert!(q.is_empty().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn survives_reload_via_new_handle() {
        let dir = temp_dir("reload");
        DuressQueue::new(&dir).enqueue(item("acct_9")).unwrap();
        // A fresh handle (simulating relaunch) sees the persisted entry.
        let q2 = DuressQueue::new(&dir);
        assert_eq!(q2.entries().unwrap()[0].account_id, "acct_9");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
