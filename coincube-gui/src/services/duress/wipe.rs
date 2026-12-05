//! Atomic Cube wipe (Phase 3, Task 3.2/3.3).
//!
//! The wipe is the on-device trust anchor: at duress activation every byte of
//! Cube data on disk is obliterated. The sequence per file is
//! `rename → flush → fsync → overwrite-with-zeros → delete`, bracketed by the
//! [`WipeJournal`](super::journal::WipeJournal) so a power-pull mid-wipe is
//! completed on next launch.
//!
//! ## What is and isn't wiped
//!
//! Wiped: everything under the configured Cube data roots — wallet databases
//! (BDK), seed/signer material, Spark working dirs, any decrypted-at-rest
//! tempfiles, and the per-Cube PIN hashes.
//!
//! **Never** wiped (these live at the data-directory root, outside the Cube
//! roots, and are what make recovery and the eventual `POST` possible):
//! [`DURESS_STATE_FILE`](super::DURESS_STATE_FILE),
//! [`DURESS_QUEUE_FILE`](super::DURESS_QUEUE_FILE),
//! [`DEVICE_KEY_FILE`](super::cipher::DEVICE_KEY_FILE),
//! [`WIPE_JOURNAL_FILE`](super::journal::WIPE_JOURNAL_FILE), and the cached
//! Connect auth under `connect/`.
//!
//! Connect tokens stay on purpose. The cryptic screen calls `get_duress_state`
//! with the cached session before it asks for a credential; wiping the tokens
//! would leave that check with no session and trap the user on the screen.
//! Enrollment itself is not stored as grep-able JSON:
//! [`DURESS_STATE_FILE`](super::DURESS_STATE_FILE) and a nonempty queue are
//! sealed with [`DEVICE_KEY_FILE`](super::cipher::DEVICE_KEY_FILE).
//!
//! Secure-erase guarantees on SSDs are weak (wear-levelling relocates blocks),
//! so the zero-overwrite is defence-in-depth layered on top of the
//! filesystem-level delete — the real guarantee is "the file is gone", not
//! "the physical sectors are scrubbed".

use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use super::journal::WipeJournal;

/// One overwrite pass of zeros. SSD wear-levelling makes additional passes
/// pointless; the delete is the real guarantee.
const ZERO_CHUNK: [u8; 4096] = [0u8; 4096];

/// Obliterates a fixed set of Cube data roots atomically with respect to the
/// wipe journal.
#[derive(Clone)]
pub struct CubeWiper {
    /// Absolute paths to wipe — typically the per-network `data/` directories
    /// plus any auxiliary Cube working dirs. May include files or directories.
    targets: Vec<PathBuf>,
    journal: WipeJournal,
}

impl CubeWiper {
    pub fn new(targets: Vec<PathBuf>, journal: WipeJournal) -> Self {
        Self { targets, journal }
    }

    /// Runs the wipe. Requires the journal marker to already be set by the
    /// caller (the orchestrator writes it *before* spawning the POST so the
    /// ordering invariant holds); this method clears the marker only after all
    /// targets are gone.
    ///
    /// Best-effort across targets: if one target fails (e.g. a transient file
    /// lock on Windows), every remaining target is still wiped before returning
    /// the first error, and the journal marker stays set so launch-time
    /// recovery retries.
    ///
    /// Idempotent: targets that don't exist are skipped, so re-running after an
    /// interrupted wipe completes cleanly.
    pub fn execute_atomic(&self) -> io::Result<()> {
        self.execute_with_journal_policy(true)
    }

    /// Runs the wipe with explicit control over whether
    /// [`WIPE_JOURNAL_FILE`](super::journal::WIPE_JOURNAL_FILE) is cleared once
    /// all targets are obliterated.
    ///
    /// Pass `clear_journal = false` when the caller cannot guarantee that
    /// durable lock state (`active = true`) is saved or that all sibling
    /// daemons have finished stopping — the journal stays on disk without any
    /// clear-then-rearm crash window so the next launch completes any
    /// remaining cleanup and keeps the device fail-closed.
    pub fn execute_with_journal_policy(&self, clear_journal: bool) -> io::Result<()> {
        let mut first_err: Option<io::Error> = None;
        for target in &self.targets {
            if let Err(e) = obliterate(target) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        if clear_journal {
            self.journal.clear()?;
        }
        Ok(())
    }

    /// Completes a wipe that the journal says was interrupted. Called on launch
    /// when `journal.is_pending()`. Same operation as [`execute_atomic`] —
    /// every target is re-enumerated and removed.
    pub fn complete_if_pending(&self) -> io::Result<bool> {
        self.complete_if_pending_with_policy(true)
    }

    /// Completes an interrupted wipe, clearing
    /// [`WIPE_JOURNAL_FILE`](super::journal::WIPE_JOURNAL_FILE) only when
    /// `clear_journal` is `true` and every target was obliterated cleanly.
    pub fn complete_if_pending_with_policy(&self, clear_journal: bool) -> io::Result<bool> {
        if !self.journal.is_pending() {
            return Ok(false);
        }
        self.execute_with_journal_policy(clear_journal)?;
        Ok(true)
    }
}

/// Recursively obliterates a path. Directories are emptied depth-first then
/// removed; files are zero-overwritten then unlinked. Missing paths are a
/// no-op so the operation is idempotent.
pub(super) fn obliterate(path: &Path) -> io::Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };

    if meta.file_type().is_dir() {
        clear_readonly_best_effort(path);
        // Recurse into every child even if one fails so a single locked or
        // unreadable file cannot spare sibling seeds or databases.
        let mut first_err: Option<io::Error> = None;
        match std::fs::read_dir(path) {
            Ok(entries) => {
                for entry in entries {
                    match entry {
                        Ok(entry) => {
                            if let Err(e) = obliterate(&entry.path()) {
                                if first_err.is_none() {
                                    first_err = Some(e);
                                }
                            }
                        }
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
        match std::fs::remove_dir(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    } else if meta.file_type().is_symlink() {
        // Never follow a symlink out of the Cube tree; just unlink it.
        remove_file_idempotent(path)
    } else {
        zero_and_remove_file(path, meta.len())
    }
}

/// Clears the read-only attribute (and ensures owner write permission on Unix)
/// so seed files hardened with `0o400` / Windows `FILE_ATTRIBUTE_READONLY` can
/// be zero-overwritten and unlinked during a duress wipe.
fn clear_readonly_best_effort(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    // Never follow a symlink with `set_permissions`.
    if meta.file_type().is_symlink() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        let desired = if meta.is_dir() { 0o700 } else { 0o600 };
        if mode & desired != desired {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode | desired));
        }
    }
    #[cfg(not(unix))]
    {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
}

/// Companion path used when renaming a file before zero-overwriting and
/// unlinking it.
///
/// Appends `.wiping` to the full filename (e.g. `coincubed.sqlite3` →
/// `coincubed.sqlite3.wiping`, `coincubed.sqlite3-wal` →
/// `coincubed.sqlite3-wal.wiping`, `coincubed.sqlite3-shm` →
/// `coincubed.sqlite3-shm.wiping`) rather than replacing the extension with
/// `Path::with_extension("wiping")`, so sibling files sharing a stem never
/// collide on the same companion path.
///
/// If `path` already ends with `.wiping` (for example when launch-time recovery
/// targets a leftover companion directly), returns `path` unchanged so wiping a
/// companion never appends `.wiping.wiping`.
pub fn wiping_companion_path(path: &Path) -> PathBuf {
    if path.extension().is_some_and(|ext| ext == "wiping") {
        return path.to_path_buf();
    }
    let mut os = path.as_os_str().to_os_string();
    os.push(".wiping");
    PathBuf::from(os)
}

/// `rename → fsync → zero-overwrite → delete` for a single regular file.
fn zero_and_remove_file(path: &Path, len: u64) -> io::Result<()> {
    clear_readonly_best_effort(path);
    // Rename to a sibling `.wiping` name first so a crash leaves an obviously
    // partial artifact rather than a file that still looks like live data.
    // Skip renaming if `path` is already a `.wiping` companion.
    let wiping = wiping_companion_path(path);
    let working = if wiping == path {
        path.to_path_buf()
    } else {
        match std::fs::rename(path, &wiping) {
            Ok(()) => wiping,
            // If the rename target collides or the FS refuses, fall back to
            // operating on the original path.
            Err(_) => path.to_path_buf(),
        }
    };
    clear_readonly_best_effort(&working);

    if len > 0 {
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&working) {
            f.seek(SeekFrom::Start(0))?;
            let mut remaining = len;
            while remaining > 0 {
                let n = remaining.min(ZERO_CHUNK.len() as u64) as usize;
                f.write_all(&ZERO_CHUNK[..n])?;
                remaining -= n as u64;
            }
            f.flush()?;
            let _ = f.sync_all();
        }
    }

    remove_file_idempotent(&working)
}

fn remove_file_idempotent(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-wipe-{}-{}-{:p}",
            tag,
            std::process::id(),
            &0u8
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_file(path: &Path, contents: &[u8]) {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(path, contents).unwrap();
    }

    #[test]
    fn wipe_removes_all_cube_files_and_clears_journal() {
        let root = temp_dir("removes");
        let cube_root = root.join("bitcoin").join("data");
        write_file(&cube_root.join("cube_a").join("wallet.db"), b"SECRET-A");
        write_file(&cube_root.join("cube_a").join("seed"), b"SEED-A");
        write_file(&cube_root.join("cube_b").join("wallet.db"), b"SECRET-B");

        // Files that must survive: duress stores at the root.
        write_file(&root.join(super::super::DURESS_QUEUE_FILE), b"[{...}]");
        write_file(&root.join(super::super::DURESS_STATE_FILE), b"{...}");

        let journal = WipeJournal::new(&root);
        journal.mark_pending_activation("acct_1").unwrap();
        let wiper = CubeWiper::new(vec![cube_root.clone()], journal.clone());
        wiper.execute_atomic().unwrap();

        assert!(!cube_root.exists(), "cube data root must be gone");
        assert!(!journal.is_pending(), "journal marker must be cleared");
        // Survivors intact.
        assert!(root.join(super::super::DURESS_QUEUE_FILE).exists());
        assert!(root.join(super::super::DURESS_STATE_FILE).exists());

        // Penetration check: the known cube string must not appear anywhere
        // under the data root.
        let mut found = false;
        fn scan(p: &Path, needle: &[u8], found: &mut bool) {
            if let Ok(rd) = std::fs::read_dir(p) {
                for e in rd.flatten() {
                    let path = e.path();
                    if path.is_dir() {
                        scan(&path, needle, found);
                    } else if let Ok(bytes) = std::fs::read(&path) {
                        if bytes.windows(needle.len()).any(|w| w == needle) {
                            *found = true;
                        }
                    }
                }
            }
        }
        scan(&root, b"SECRET-A", &mut found);
        assert!(!found, "no cube material may remain on disk");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wipe_is_idempotent() {
        let root = temp_dir("idempotent");
        let cube_root = root.join("data");
        write_file(&cube_root.join("x.db"), b"x");
        let journal = WipeJournal::new(&root);
        journal.mark_pending_activation("a").unwrap();
        let wiper = CubeWiper::new(vec![cube_root.clone()], journal);
        wiper.execute_atomic().unwrap();
        // Second run on already-wiped targets must succeed.
        wiper.execute_atomic().unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn complete_if_pending_runs_only_when_marked() {
        let root = temp_dir("pending");
        let cube_root = root.join("data");
        write_file(&cube_root.join("x.db"), b"x");
        let journal = WipeJournal::new(&root);
        let wiper = CubeWiper::new(vec![cube_root.clone()], journal.clone());

        // No marker → nothing happens, files remain.
        assert!(!wiper.complete_if_pending().unwrap());
        assert!(cube_root.join("x.db").exists());

        // With marker (simulating an interrupted wipe) → completes.
        journal.mark_pending_activation("a").unwrap();
        assert!(wiper.complete_if_pending().unwrap());
        assert!(!cube_root.exists());
        assert!(!journal.is_pending());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wipe_clears_readonly_and_removes_protected_seed_files() {
        let root = temp_dir("readonly");
        let mnemonics = root.join("bitcoin").join("mnemonics");
        let seed_file = mnemonics.join("cube-seed.enc");
        write_file(&seed_file, b"TOP-SECRET-SEED-BYTES");
        let mut perms = std::fs::metadata(&seed_file).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&seed_file, perms).unwrap();

        let journal = WipeJournal::new(&root);
        journal.mark_pending_activation("acct_ro").unwrap();
        let wiper = CubeWiper::new(vec![mnemonics.clone()], journal.clone());
        wiper
            .execute_atomic()
            .expect("read-only seed file must be wiped");

        assert!(!seed_file.exists(), "read-only seed file must be removed");
        assert!(!mnemonics.exists(), "mnemonics directory must be removed");
        assert!(!journal.is_pending(), "journal must clear after full wipe");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn wipe_continues_remaining_targets_when_one_fails_and_keeps_journal_pending() {
        use std::os::unix::fs::PermissionsExt;

        let root = temp_dir("best-effort");
        // Make parent dir read-only/non-writable so deleting the child file inside it fails,
        // while a sibling target further down the list is still reachable and must be wiped.
        let blocked_parent = root.join("blocked-parent");
        let blocked_file = blocked_parent.join("locked.db");
        write_file(&blocked_file, b"BLOCKED");
        std::fs::set_permissions(&blocked_parent, std::fs::Permissions::from_mode(0o500)).unwrap();

        let later_seed = root.join("bitcoin").join("mnemonics").join("seed.enc");
        write_file(&later_seed, b"LATER-SEED");

        let journal = WipeJournal::new(&root);
        journal.mark_pending_activation("acct_err").unwrap();
        let wiper = CubeWiper::new(
            vec![blocked_file.clone(), root.join("bitcoin").join("mnemonics")],
            journal.clone(),
        );
        let res = wiper.execute_atomic();
        // Restore permissions before assertions so cleanup always succeeds.
        let _ = std::fs::set_permissions(&blocked_parent, std::fs::Permissions::from_mode(0o700));

        assert!(res.is_err(), "failing target must still report an error");
        assert!(
            !later_seed.exists(),
            "subsequent target must still be wiped even when an earlier target failed"
        );
        assert!(
            journal.is_pending(),
            "journal must remain pending for retry when any target failed"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wiping_companion_path_appends_wiping_and_never_collides_or_doubles() {
        let dir = Path::new("/tmp/net");
        let db = wiping_companion_path(&dir.join("coincubed.sqlite3"));
        let wal = wiping_companion_path(&dir.join("coincubed.sqlite3-wal"));
        let shm = wiping_companion_path(&dir.join("coincubed.sqlite3-shm"));

        assert_eq!(db, dir.join("coincubed.sqlite3.wiping"));
        assert_eq!(wal, dir.join("coincubed.sqlite3-wal.wiping"));
        assert_eq!(shm, dir.join("coincubed.sqlite3-shm.wiping"));
        assert_ne!(db, wal);
        assert_ne!(db, shm);
        assert_ne!(wal, shm);

        // Already a `.wiping` companion → returned unchanged (never `.wiping.wiping`).
        assert_eq!(wiping_companion_path(&db), db);
        assert_eq!(wiping_companion_path(&wal), wal);
        assert_eq!(wiping_companion_path(&shm), shm);
    }

    #[test]
    fn wiping_an_existing_companion_does_not_create_double_wiping_extension() {
        let root = temp_dir("companion-direct");
        let companion = root.join("coincubed.sqlite3.wiping");
        let doubled = root.join("coincubed.sqlite3.wiping.wiping");
        write_file(&companion, b"LEFTOVER-DB-BYTES");

        let journal = WipeJournal::new(&root);
        journal.mark_pending_activation("acct_1").unwrap();
        let wiper = CubeWiper::new(vec![companion.clone()], journal.clone());
        wiper.execute_atomic().unwrap();

        assert!(!companion.exists(), "companion file must be removed");
        assert!(
            !doubled.exists(),
            "wiping a companion directly must never create .wiping.wiping"
        );
        assert!(!journal.is_pending());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn execute_with_journal_policy_false_wipes_targets_without_clearing_journal() {
        let root = temp_dir("keep-journal-policy");
        let secret = root.join("mnemonics").join("seed.enc");
        write_file(&secret, b"SENSITIVE-SEED");

        let journal = WipeJournal::new(&root);
        let journal_path = root.join(crate::services::duress::journal::WIPE_JOURNAL_FILE);
        journal.mark_pending_activation("acct_keep").unwrap();
        let journal_bytes_before = std::fs::read(&journal_path).unwrap();

        let wiper = CubeWiper::new(vec![secret.clone()], journal.clone());
        wiper.execute_with_journal_policy(false).unwrap();

        assert!(!secret.exists(), "target must still be obliterated");
        assert!(
            journal.is_pending(),
            "journal must stay pending when clear_journal = false"
        );
        assert_eq!(
            std::fs::read(&journal_path).unwrap(),
            journal_bytes_before,
            "journal file must never have been cleared or rewritten"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
