//! Instant crypto-shred primitive for Duress Mode v2 (Layer 1).
//!
//! Deleting a Cube's per-device OS keystore secret renders its v3 encrypted
//! seed file (`ENCRYPTED_V3`) cryptographically unrecoverable in milliseconds
//! — BEFORE file deletion even begins. Even if power is pulled mid-wipe or
//! an attacker recovers unlinked disk blocks, a shredded Cube cannot be
//! unlocked without its Recovery Kit.
//!
//! All keystore operations go through [`KeystoreShredder`] so unit tests can
//! inject deterministic mocks without touching the host OS keychain.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::app::settings::SETTINGS_FILE_NAME;
use crate::chain::ChainId;

/// Abstraction over deleting a Cube's OS keystore device secret.
pub trait KeystoreShredder: Send + Sync {
    /// Deletes both current and legacy OS keystore entries for `cube_id`.
    /// Deleting a non-existent entry must succeed (`Ok(())`).
    fn delete_device_secret(&self, cube_id: &str) -> Result<(), String>;
}

/// Production [`KeystoreShredder`] backed by the host OS keystore.
pub struct OsKeystoreShredder;

impl KeystoreShredder for OsKeystoreShredder {
    fn delete_device_secret(&self, cube_id: &str) -> Result<(), String> {
        crate::services::unlock::device_secret::delete_for_cube(cube_id).map_err(|e| e.to_string())
    }
}

/// No-op [`KeystoreShredder`] for tests that do not exercise crypto-shredding
/// and must never touch the host OS keychain.
pub struct NoopShredder;

impl KeystoreShredder for NoopShredder {
    fn delete_device_secret(&self, _cube_id: &str) -> Result<(), String> {
        Ok(())
    }
}

/// Outcome of a best-effort crypto-shred pass across a set of Cube IDs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CryptoShredReport {
    /// Cube IDs whose device secrets were deleted successfully.
    pub shredded_cube_ids: Vec<String>,
    /// Cube IDs intentionally skipped (e.g. the active Decoy Cube).
    pub preserved_cube_ids: Vec<String>,
    /// Cube IDs whose device-secret deletion returned an error (`(cube_id, error)`).
    pub failed_cube_ids: Vec<(String, String)>,
}

impl CryptoShredReport {
    /// True when every targeted Cube ID was shredded without error.
    pub fn all_succeeded(&self) -> bool {
        self.failed_cube_ids.is_empty()
    }
}

#[derive(Deserialize)]
struct MinimalSettings {
    #[serde(default)]
    cubes: Vec<MinimalCube>,
}

#[derive(Deserialize)]
struct MinimalCube {
    id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathKind {
    Dir,
    File,
    Other,
}

fn real_list_dir(root: &Path) -> io::Result<(Vec<PathBuf>, bool)> {
    let mut paths = Vec::new();
    let mut partial_err = false;
    for entry in std::fs::read_dir(root)? {
        match entry {
            Ok(e) => paths.push(e.path()),
            Err(_) => partial_err = true,
        }
    }
    Ok((paths, partial_err))
}

fn real_path_kind(path: &Path) -> io::Result<PathKind> {
    let meta = std::fs::metadata(path)?;
    if meta.is_dir() {
        Ok(PathKind::Dir)
    } else if meta.is_file() {
        Ok(PathKind::File)
    } else {
        Ok(PathKind::Other)
    }
}

fn real_read_file(path: &Path) -> io::Result<Vec<u8>> {
    std::fs::read(path)
}

/// Scans all per-network directories under `root` for `settings.json` and
/// returns `(deduplicated_cube_ids, incomplete)`.
///
/// Uses `std::fs::metadata` to distinguish `NotFound` (absent `settings.json`,
/// not an error) from real I/O or JSON parse errors. Sets `incomplete = true`
/// on any non-`NotFound` read/metadata/parse error while still collecting
/// every Cube ID it could read. Returned IDs are deduplicated in deterministic
/// order.
pub fn discover_cube_ids(root: &Path) -> (Vec<String>, bool) {
    discover_cube_ids_with(root, real_list_dir, real_path_kind, real_read_file)
}

fn discover_cube_ids_with<L, M, R>(
    root: &Path,
    mut list_dir: L,
    mut path_kind: M,
    mut read_file: R,
) -> (Vec<String>, bool)
where
    L: FnMut(&Path) -> io::Result<(Vec<PathBuf>, bool)>,
    M: FnMut(&Path) -> io::Result<PathKind>,
    R: FnMut(&Path) -> io::Result<Vec<u8>>,
{
    let mut incomplete = false;
    let known_chain_dirs = || {
        ChainId::ALL
            .iter()
            .map(|chain| root.join(chain.dir_name()))
            .collect::<Vec<_>>()
    };
    let mut candidate_dirs: Vec<PathBuf> = match list_dir(root) {
        Ok((entries, partial_err)) => {
            // Only supported chain directories are Cube catalogs. A copied
            // settings.json in an archive folder can name Cubes of another
            // installation, and the keystore delete is keyed by Cube ID
            // alone, so it would remove a secret that installation needs.
            let mut dirs: Vec<PathBuf> = entries
                .into_iter()
                .filter(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| ChainId::from_dir_name(name).is_some())
                })
                .collect();
            if partial_err {
                // A skipped entry may be a chain directory: probe every
                // known one, as the total-error branch does.
                incomplete = true;
                dirs.extend(known_chain_dirs());
            }
            dirs
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return (Vec::new(), false),
        Err(e) => {
            incomplete = true;
            log::warn!(
                "duress: could not list {} while discovering Cube IDs for crypto-shred ({e}); \
                 falling back to known chain directories",
                root.display()
            );
            known_chain_dirs()
        }
    };

    candidate_dirs.sort();
    candidate_dirs.dedup();

    let mut cube_ids = Vec::new();
    let mut seen = HashSet::new();

    for entry_path in candidate_dirs {
        match path_kind(&entry_path) {
            Ok(PathKind::Dir) => {}
            Ok(PathKind::File | PathKind::Other) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                incomplete = true;
                log::warn!(
                    "duress: failed to inspect {} while discovering Cube IDs: {e}",
                    entry_path.display()
                );
                continue;
            }
        }

        let settings_path = entry_path.join(SETTINGS_FILE_NAME);
        match path_kind(&settings_path) {
            Ok(PathKind::File) => {}
            Ok(PathKind::Dir | PathKind::Other) => {
                incomplete = true;
                log::warn!(
                    "duress: {} is not a regular file while discovering Cube IDs",
                    settings_path.display()
                );
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                incomplete = true;
                log::warn!(
                    "duress: failed to stat {} while discovering Cube IDs: {e}",
                    settings_path.display()
                );
                continue;
            }
        }

        match read_file(&settings_path) {
            Ok(bytes) => match serde_json::from_slice::<MinimalSettings>(&bytes) {
                Ok(parsed) => {
                    for cube in parsed.cubes {
                        if !cube.id.is_empty() && seen.insert(cube.id.clone()) {
                            cube_ids.push(cube.id);
                        }
                    }
                }
                Err(e) => {
                    incomplete = true;
                    log::warn!(
                        "duress: failed to parse {} while discovering Cube IDs: {e}",
                        settings_path.display()
                    );
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                incomplete = true;
                log::warn!(
                    "duress: failed to read {} while discovering Cube IDs: {e}",
                    settings_path.display()
                );
            }
        }
    }

    (cube_ids, incomplete)
}

/// Best-effort crypto-shred across `cube_ids`, strictly preserving
/// `preserve_cube_id` (if `Some`).
///
/// Deduplicates `cube_ids` while preserving input order. **Never** invokes
/// `shredder.delete_device_secret` on `preserve_cube_id`, recording it in
/// [`CryptoShredReport::preserved_cube_ids`] instead. If deletion fails for
/// one Cube, continues shredding all remaining Cube IDs and records every
/// failure in [`CryptoShredReport::failed_cube_ids`].
pub fn crypto_shred_cubes(
    cube_ids: &[String],
    preserve_cube_id: Option<&str>,
    shredder: &dyn KeystoreShredder,
) -> CryptoShredReport {
    let mut report = CryptoShredReport::default();
    let mut seen = HashSet::new();

    for cube_id in cube_ids {
        if cube_id.is_empty() || !seen.insert(cube_id.as_str()) {
            continue;
        }
        if preserve_cube_id == Some(cube_id.as_str()) {
            report.preserved_cube_ids.push(cube_id.clone());
            continue;
        }
        match shredder.delete_device_secret(cube_id) {
            Ok(()) => report.shredded_cube_ids.push(cube_id.clone()),
            Err(err) => report.failed_cube_ids.push((cube_id.clone(), err)),
        }
    }

    report
}

/// Discovers Cube IDs across all per-network `settings.json` files under
/// `root`, unions them with `extra_known_cube_ids` (such as
/// `DuressLocalState::armed_cube_ids`), and crypto-shreds every Cube except
/// `preserve_cube_id`.
///
/// Unioning with `extra_known_cube_ids` ensures that even if `settings.json`
/// was already deleted or corrupted during crash recovery, every tracked armed
/// Cube still has its OS keystore device secret shredded.
pub fn crypto_shred_real_cubes(
    root: &Path,
    preserve_cube_id: Option<&str>,
    extra_known_cube_ids: &[String],
    shredder: &dyn KeystoreShredder,
) -> (CryptoShredReport, bool) {
    crypto_shred_real_cubes_with(
        root,
        preserve_cube_id,
        extra_known_cube_ids,
        shredder,
        real_list_dir,
        real_path_kind,
        real_read_file,
    )
}

fn crypto_shred_real_cubes_with<L, M, R>(
    root: &Path,
    preserve_cube_id: Option<&str>,
    extra_known_cube_ids: &[String],
    shredder: &dyn KeystoreShredder,
    list_dir: L,
    path_kind: M,
    read_file: R,
) -> (CryptoShredReport, bool)
where
    L: FnMut(&Path) -> io::Result<(Vec<PathBuf>, bool)>,
    M: FnMut(&Path) -> io::Result<PathKind>,
    R: FnMut(&Path) -> io::Result<Vec<u8>>,
{
    let (mut all_ids, discovery_incomplete) =
        discover_cube_ids_with(root, list_dir, path_kind, read_file);
    for id in extra_known_cube_ids {
        if !id.is_empty() && !all_ids.iter().any(|existing| existing == id) {
            all_ids.push(id.clone());
        }
    }
    let report = crypto_shred_cubes(&all_ids, preserve_cube_id, shredder);
    (report, discovery_incomplete)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct MockShredder {
        deleted: Mutex<Vec<String>>,
        failures: HashMap<String, String>,
    }

    impl MockShredder {
        fn new() -> Self {
            Self {
                deleted: Mutex::new(Vec::new()),
                failures: HashMap::new(),
            }
        }

        fn failing(mut self, cube_id: &str, err: &str) -> Self {
            self.failures.insert(cube_id.to_string(), err.to_string());
            self
        }

        fn calls(&self) -> Vec<String> {
            self.deleted.lock().unwrap().clone()
        }
    }

    impl KeystoreShredder for MockShredder {
        fn delete_device_secret(&self, cube_id: &str) -> Result<(), String> {
            self.deleted.lock().unwrap().push(cube_id.to_string());
            if let Some(err) = self.failures.get(cube_id) {
                Err(err.clone())
            } else {
                Ok(())
            }
        }
    }

    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-shred-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_settings(root: &Path, net: &str, cube_ids: &[&str]) {
        let dir = root.join(net);
        std::fs::create_dir_all(&dir).unwrap();
        let cubes: Vec<serde_json::Value> = cube_ids
            .iter()
            .map(|id| serde_json::json!({ "id": id, "name": format!("Cube {id}") }))
            .collect();
        let json = serde_json::json!({ "cubes": cubes });
        std::fs::write(
            dir.join(SETTINGS_FILE_NAME),
            serde_json::to_vec(&json).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn shreds_all_real_cubes_across_multiple_networks_and_preserves_decoy() {
        let root = temp_dir("multi-net");
        write_settings(
            &root,
            "bitcoin",
            &["real-btc-1", "decoy-cube", "real-btc-2"],
        );
        write_settings(&root, "testnet4", &["real-tn4-1", "real-btc-1"]);
        // A non-network root directory without settings.json must not mark incomplete.
        std::fs::create_dir_all(root.join("bitcoind")).unwrap();
        std::fs::write(root.join("global_settings.json"), b"{}").unwrap();

        let shredder = MockShredder::new();
        let (report, incomplete) =
            crypto_shred_real_cubes(&root, Some("decoy-cube"), &[], &shredder);

        assert!(
            !incomplete,
            "healthy multi-network discovery must be complete"
        );
        assert!(report.all_succeeded());
        assert_eq!(
            report.shredded_cube_ids,
            vec!["real-btc-1", "real-btc-2", "real-tn4-1"]
        );
        assert_eq!(report.preserved_cube_ids, vec!["decoy-cube"]);
        assert!(report.failed_cube_ids.is_empty());

        let calls = shredder.calls();
        assert!(
            !calls.iter().any(|id| id == "decoy-cube"),
            "decoy cube must NEVER be passed to delete_device_secret"
        );
        assert_eq!(calls, vec!["real-btc-1", "real-btc-2", "real-tn4-1"]);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn best_effort_continues_when_one_cube_fails_deletion() {
        let shredder = MockShredder::new().failing("cube-b", "keychain locked");
        let ids = vec![
            "cube-a".to_string(),
            "cube-b".to_string(),
            "decoy".to_string(),
            "cube-c".to_string(),
            "cube-a".to_string(),
        ];

        let report = crypto_shred_cubes(&ids, Some("decoy"), &shredder);

        assert!(!report.all_succeeded());
        assert_eq!(report.shredded_cube_ids, vec!["cube-a", "cube-c"]);
        assert_eq!(report.preserved_cube_ids, vec!["decoy"]);
        assert_eq!(
            report.failed_cube_ids,
            vec![("cube-b".to_string(), "keychain locked".to_string())]
        );
        assert_eq!(shredder.calls(), vec!["cube-a", "cube-b", "cube-c"]);
    }

    #[test]
    fn shreds_extra_known_cube_ids_when_settings_absent_or_corrupt_and_marks_incomplete() {
        // Case 1: settings.json absent (already wiped before crash recovery)
        let root_absent = temp_dir("absent-settings");
        let shredder = MockShredder::new();
        let extra = vec![
            "armed-real-1".to_string(),
            "decoy-1".to_string(),
            "armed-real-2".to_string(),
        ];
        let (report, incomplete) =
            crypto_shred_real_cubes(&root_absent, Some("decoy-1"), &extra, &shredder);
        assert!(!incomplete);
        assert!(report.all_succeeded());
        assert_eq!(
            report.shredded_cube_ids,
            vec!["armed-real-1", "armed-real-2"]
        );
        assert_eq!(report.preserved_cube_ids, vec!["decoy-1"]);
        let _ = std::fs::remove_dir_all(&root_absent);

        // Case 2: one network's settings.json is corrupt, another is healthy
        let root_corrupt = temp_dir("corrupt-settings");
        std::fs::create_dir_all(root_corrupt.join("bitcoin")).unwrap();
        std::fs::write(
            root_corrupt.join("bitcoin").join(SETTINGS_FILE_NAME),
            b"{corrupt-json",
        )
        .unwrap();
        write_settings(&root_corrupt, "signet", &["sig-cube-1"]);

        let shredder2 = MockShredder::new();
        let (report2, incomplete2) = crypto_shred_real_cubes(
            &root_corrupt,
            None,
            &["armed-from-corrupt-net".to_string()],
            &shredder2,
        );
        assert!(
            incomplete2,
            "corrupt settings.json must set discovery_incomplete = true"
        );
        assert!(report2.all_succeeded());
        assert_eq!(
            report2.shredded_cube_ids,
            vec!["sig-cube-1", "armed-from-corrupt-net"]
        );
        let _ = std::fs::remove_dir_all(&root_corrupt);

        // Case 3: root directory listing fails (injectable helper — works even
        // under Linux CAP_DAC_OVERRIDE where chmod 0o000 is still readable).
        let root_unreadable = temp_dir("unreadable-root");
        write_settings(&root_unreadable, "bitcoin", &["fallback-btc-cube"]);
        let shredder3 = MockShredder::new();
        let (report3, incomplete3) = crypto_shred_real_cubes_with(
            &root_unreadable,
            None,
            &["extra-armed-cube".to_string()],
            &shredder3,
            |_dir| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "simulated unreadable root",
                ))
            },
            real_path_kind,
            real_read_file,
        );
        assert!(
            incomplete3,
            "unreadable root directory must set discovery_incomplete = true"
        );
        assert!(report3.all_succeeded());
        assert_eq!(
            report3.shredded_cube_ids,
            vec!["fallback-btc-cube", "extra-armed-cube"]
        );
        let _ = std::fs::remove_dir_all(&root_unreadable);

        // Case 4: settings.json stat/read returns PermissionDenied (injectable).
        let root_perm = temp_dir("unreadable-settings");
        write_settings(&root_perm, "bitcoin", &["blocked-cube"]);
        write_settings(&root_perm, "testnet4", &["readable-cube"]);
        let blocked_settings = root_perm.join("bitcoin").join(SETTINGS_FILE_NAME);
        let shredder4 = MockShredder::new();
        let (report4, incomplete4) = crypto_shred_real_cubes_with(
            &root_perm,
            None,
            &["extra-cube".to_string()],
            &shredder4,
            real_list_dir,
            real_path_kind,
            |p| {
                if p == blocked_settings {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "simulated unreadable settings.json",
                    ))
                } else {
                    std::fs::read(p)
                }
            },
        );
        assert!(
            incomplete4,
            "non-NotFound settings.json read error must set discovery_incomplete = true"
        );
        assert!(report4.all_succeeded());
        assert_eq!(
            report4.shredded_cube_ids,
            vec!["readable-cube", "extra-cube"]
        );
        let _ = std::fs::remove_dir_all(&root_perm);
    }
}
