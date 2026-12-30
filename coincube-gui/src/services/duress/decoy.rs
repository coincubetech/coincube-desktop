//! Stealth Decoy Session Mode & selective real-Cube scrubbing (Duress v2,
//! Layer 1, Slice 2).
//!
//! When a user enters their Duress PIN on a Real Cube armed with a Decoy slot
//! (`CCDC1\0`), the desktop never renders the overt cryptic duress screen.
//! Instead it enters a Stealth Decoy Session where:
//!
//! - UI cube lists filter down to ONLY the designated Decoy Cube
//!   ([`filter_visible_cubes`]),
//! - Connect cloud cubes and duress UI sections are suppressed,
//! - If `scrub_real_vaults_on_decoy` is enabled, [`scrub_real_cubes_preserving_decoy`]
//!   instantly crypto-shreds all Real Cubes' OS keystore device secrets and
//!   selectively obliterates Real Cubes' on-disk material while preserving the
//!   Decoy Cube's seed, slot, wallet data, Spark directory, cached Connect
//!   auth, stealth root metadata, and synced blockchain data.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use coincube_core::signer::MnemonicFileName;

use crate::app::settings::{CubeSettings, Settings, SettingsError, SETTINGS_FILE_NAME};
use crate::chain::ChainId;
use crate::dir::CoincubeDirectory;
use crate::services::unlock;

use super::shred::{crypto_shred_real_cubes, CryptoShredReport, KeystoreShredder};
use super::wipe::{obliterate, wiping_companion_path};
use super::{lock_state_file, write_bytes_atomic, DuressLocalState};

/// Returns the active Decoy Cube ID when the desktop is currently inside a
/// Stealth Decoy Session (`active && decoy_session_active` with a non-empty
/// `decoy_cube_id`). Returns `None` otherwise.
///
/// A session admitted in this process keeps its cover when the state file
/// cannot be read, or still holds the pre-admission state because the
/// admission's save failed: an unreadable or stale record is not a confirmed
/// inactive session (see [`super::admitted_decoy_cube_id`]).
pub fn active_decoy_cube_id(root: &Path) -> Option<String> {
    let _guard = lock_state_file();
    match DuressLocalState::load(root) {
        Ok(st) if st.active && st.decoy_session_active => st
            .decoy_cube_id
            .filter(|id| !id.trim().is_empty())
            .or_else(|| super::admitted_decoy_cube_id(root)),
        Ok(_) | Err(_) => super::admitted_decoy_cube_id(root),
    }
}

/// Filters a list of local Cubes for UI presentation. During an active Stealth
/// Decoy Session, returns ONLY the designated Decoy Cube; outside a Decoy
/// Session, returns `cubes` unchanged.
pub fn filter_visible_cubes(root: &Path, cubes: Vec<CubeSettings>) -> Vec<CubeSettings> {
    match active_decoy_cube_id(root) {
        Some(decoy_id) => cubes
            .into_iter()
            .filter(|cube| cube.id == decoy_id)
            .collect(),
        None => cubes,
    }
}

/// Scans every chain's `settings.json` under `root` for `cube.id == decoy_cube_id`.
pub fn find_decoy_cube(root: &Path, decoy_cube_id: &str) -> Option<(ChainId, CubeSettings)> {
    if decoy_cube_id.trim().is_empty() {
        return None;
    }
    let datadir = CoincubeDirectory::new(root.to_path_buf());
    for chain in ChainId::ALL {
        let net_dir = datadir.network_directory(chain);
        if let Ok(settings) = Settings::from_file(&net_dir) {
            if let Some(cube) = settings.cubes.into_iter().find(|c| c.id == decoy_cube_id) {
                return Some((chain, cube));
            }
        }
    }
    None
}

/// Direct opening supplies only the Decoy Cube's master signer. A separate
/// local Vault seed would require the regular Decoy PIN and would be lost in
/// a selective scrub. External cosigners do not need a local seed.
pub(crate) fn validate_direct_signers(
    root: &Path,
    cube: &CubeSettings,
    master: coincube_core::miniscript::bitcoin::bip32::Fingerprint,
) -> Result<(), String> {
    let Some(id) = cube.vault_wallet_id.as_ref() else {
        return Ok(());
    };
    let verify_error = || {
        format!(
            "Couldn't verify the Vault signers for '{}'. Pick another Decoy Cube.",
            cube.name
        )
    };
    let dir = CoincubeDirectory::new(root.to_path_buf()).network_directory(cube.network);
    let config = coincubed::config::Config::from_file(Some(
        dir.coincubed_data_directory(id).path().join("daemon.toml"),
    ))
    .map_err(|_| verify_error())?;
    let descriptor = config.main_descriptor.as_vault().ok_or_else(verify_error)?;
    if config.bitcoin_config.chain != cube.network
        || !descriptor
            .to_string()
            .ends_with(&format!("#{}", id.descriptor_checksum))
    {
        return Err(verify_error());
    }
    let keys = crate::app::wallet::Wallet::new(descriptor.clone()).descriptor_keys();
    for entry in std::fs::read_dir(dir.path().join("mnemonics")).map_err(|_| verify_error())? {
        let name = entry.map_err(|_| verify_error())?.file_name();
        if let Some(seed) = name
            .to_str()
            .and_then(|name| name.parse::<MnemonicFileName>().ok())
        {
            if seed.fingerprint != master && keys.contains(&seed.fingerprint) {
                return Err(format!("Vault '{}' uses a separate local signing key. Choose a Decoy Cube that can open with its Cube seed alone.", cube.name));
            }
        }
    }
    Ok(())
}

/// Outcome of a selective real-Cube scrub that preserves the Decoy Cube.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectiveScrubReport {
    pub shred_report: CryptoShredReport,
    pub scrubbed_paths: Vec<PathBuf>,
    pub preserved_decoy_cube_id: String,
    pub incomplete: bool,
    pub errors: Vec<String>,
}

impl SelectiveScrubReport {
    /// True only when discovery was complete, no filesystem errors occurred,
    /// and every targeted Real Cube's OS keystore device secret was shredded.
    pub fn is_clean(&self) -> bool {
        !self.incomplete && self.errors.is_empty() && self.shred_report.all_succeeded()
    }
}

const OTHER_CHAIN_DIRS: &[&str] = &[
    "mnemonics",
    "data",
    "imported-local-keys",
    "imports",
    "mcp-pairings",
    // A legacy Vault keeps its watch-only wallet directly under the chain
    // directory.
    LEGACY_WATCHONLY_DIR,
];

/// The legacy-layout Vault's watch-only wallet directory, which sits directly
/// under the chain directory.
const LEGACY_WATCHONLY_DIR: &str = "coincubed_watchonly_wallet";

const DECOY_CHAIN_NON_DECOY_DIRS: &[&str] = &["imported-local-keys", "imports", "mcp-pairings"];

const CHAIN_NON_DECOY_FILES: &[&str] = &[
    "connect_transport_key",
    "coincubed.sqlite3",
    "coincubed.sqlite3-wal",
    "coincubed.sqlite3-shm",
    "daemon.toml",
];

const ROOT_SENSITIVE_DIRS: &[&str] = &["breez", "logs"];

const ROOT_SENSITIVE_FILES: &[&str] = &[
    "phone-signer-identity_v2.json",
    "phone-signer-identity_v2.json.tmp",
    "phone-signer-identity.json",
    "paired-phones.json",
    "paired-phones.json.tmp",
    "pairing-transactions.json",
    "pairing-transactions.json.tmp",
];

/// Non-chain root directories that must never be treated as chain folders.
const NON_CHAIN_ROOT_DIRS: &[&str] = &[
    "bitcoind",
    "bitcoind-blake2b",
    "spark",
    "breez",
    "logs",
    "connect",
];

/// Shred the OS secrets of known Real Cubes by Cube ID immediately. The
/// filesystem scrub additionally requires a verified Decoy signer inventory.
pub fn scrub_real_cubes_preserving_decoy(
    root: &Path,
    decoy_cube_id: &str,
    extra_known_cube_ids: &[String],
    shredder: &dyn KeystoreShredder,
) -> SelectiveScrubReport {
    // 1. Always crypto-shred all non-decoy Cubes FIRST so their v3 seeds are
    //    cryptographically unrecoverable immediately, even if local settings
    //    cannot be read or power is pulled mid-scrub.
    let (shred_report, discovery_incomplete) =
        crypto_shred_real_cubes(root, Some(decoy_cube_id), extra_known_cube_ids, shredder);

    let mut report = SelectiveScrubReport {
        shred_report,
        scrubbed_paths: Vec::new(),
        preserved_decoy_cube_id: decoy_cube_id.to_string(),
        incomplete: discovery_incomplete,
        errors: Vec::new(),
    };

    // 2. Locate the Decoy Cube's chain + metadata before deleting any files.
    let Some((decoy_chain, decoy_settings)) =
        find_decoy_cube(root, decoy_cube_id).filter(|(chain, cube)| *chain == cube.network)
    else {
        report.incomplete = true;
        report.errors.push(
            "decoy cube not found in settings.json; skipping filesystem scrub to protect decoy"
                .to_string(),
        );
        return report;
    };

    // Collect every file/directory identity belonging to the Decoy Cube.
    let decoy_loc = unlock::CubeLocation::new(root, &decoy_settings);
    let decoy_master_seed_name = unlock::master_seed_path(&decoy_loc)
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
    let decoy_slot_name = decoy_settings.duress_slot_file.clone();
    let decoy_fp = decoy_settings.master_signer_fingerprint.or_else(|| {
        decoy_master_seed_name
            .as_deref()
            .and_then(|name| MnemonicFileName::from_str(name).ok())
            .map(|parsed| parsed.fingerprint)
    });
    // A Vault may acquire another local signer after enrollment. Until its
    // signer inventory is verified, leave every file in place for recovery.
    let Some(decoy_fp) = decoy_fp else {
        report.incomplete = true;
        report
            .errors
            .push("Could not identify the Decoy Cube's master signer.".into());
        return report;
    };
    if let Err(reason) = validate_direct_signers(root, &decoy_settings, decoy_fp) {
        report.incomplete = true;
        report.errors.push(reason);
        return report;
    }
    let decoy_wallet_is_legacy = decoy_settings
        .vault_wallet_id
        .as_ref()
        .is_some_and(crate::app::settings::WalletId::is_legacy);
    let decoy_wallet_dir_name = decoy_settings
        .vault_wallet_id
        .as_ref()
        .map(ToString::to_string);
    let decoy_spark_dir_name = decoy_fp.to_string();

    let decoy_chain_dir = root.join(decoy_chain.dir_name());

    // A Real Cube that isn't armed is known only from its settings record. If
    // its keystore deletion failed, removing that record would hide it from
    // the retry, which could then report clean with the key still present.
    // Keep every Cube catalog until all deletions succeed; the report is
    // already not clean, so recovery keeps retrying.
    let keep_cube_catalogs = discovery_incomplete || !report.shred_report.all_succeeded();
    if keep_cube_catalogs {
        report
            .errors
            .push("kept settings.json so incomplete keystore cleanup can be retried".to_string());
    }

    // 3. Rewrite decoy_chain/settings.json atomically to retain ONLY the Decoy Cube
    //    (and its own wallet entry, if any), stripping all Real Cubes.
    if !keep_cube_catalogs {
        rewrite_decoy_settings_only(&decoy_chain_dir, &decoy_settings, &mut report);
    }

    // 4. Scrub decoy_chain's non-decoy material.
    scrub_decoy_chain_mnemonics(
        &decoy_chain_dir.join(coincube_core::signer::MNEMONICS_FOLDER_NAME),
        decoy_master_seed_name.as_deref(),
        decoy_slot_name.as_deref(),
        Some(decoy_fp),
        &mut report,
    );
    scrub_decoy_chain_data(
        &decoy_chain_dir.join("data"),
        decoy_wallet_dir_name.as_deref(),
        &mut report,
    );
    for dir_name in DECOY_CHAIN_NON_DECOY_DIRS {
        obliterate_if_present(&decoy_chain_dir.join(dir_name), &mut report);
    }
    if decoy_wallet_is_legacy {
        // Legacy wallets store `coincubed.sqlite3*`, `daemon.toml`, and
        // `coincubed_watchonly_wallet` directly at `<decoy_chain_dir>/`;
        // preserve them when the Decoy Cube owns the legacy Vault.
        obliterate_file_and_wiping(&decoy_chain_dir.join("connect_transport_key"), &mut report);
    } else {
        for file_name in CHAIN_NON_DECOY_FILES {
            obliterate_file_and_wiping(&decoy_chain_dir.join(file_name), &mut report);
        }
        // A current-layout Decoy Vault doesn't use the legacy watch-only
        // directory, so one here belongs to a Real legacy Vault.
        obliterate_if_present(&decoy_chain_dir.join(LEGACY_WATCHONLY_DIR), &mut report);
    }
    obliterate_if_present(
        &wiping_companion_path(&decoy_chain_dir.join(SETTINGS_FILE_NAME)),
        &mut report,
    );
    obliterate_if_present(&decoy_chain_dir.join("settings.wiping"), &mut report);

    // 5. Scrub every OTHER chain directory completely (leaving connect.json intact).
    scrub_other_chains(root, decoy_chain, keep_cube_catalogs, &mut report);

    // 6. Selectively scrub <root>/spark/ preserving ONLY the Decoy Cube's Spark dir.
    scrub_spark_dir(
        &root.join("spark"),
        Some(&decoy_spark_dir_name),
        &mut report,
    );

    // 7. Scrub root-level non-decoy sensitive dirs/files, managed-node debug.log
    //    files, and Tor identifying material (preserving blocks/chainstate and
    //    all stealth root metadata).
    for dir_name in ROOT_SENSITIVE_DIRS {
        obliterate_if_present(&root.join(dir_name), &mut report);
    }
    for file_name in ROOT_SENSITIVE_FILES {
        obliterate_file_and_wiping(&root.join(file_name), &mut report);
    }
    scrub_managed_node_debug_logs(root, &mut report);
    for tor_target in crate::node::tor::duress_identifying_targets(root) {
        obliterate_if_present(&tor_target, &mut report);
    }

    report
}

fn rewrite_decoy_settings_only(
    decoy_chain_dir: &Path,
    decoy_settings: &CubeSettings,
    report: &mut SelectiveScrubReport,
) {
    let settings_path = decoy_chain_dir.join(SETTINGS_FILE_NAME);
    let network_dir = crate::dir::NetworkDirectory::new(decoy_chain_dir.to_path_buf());
    // Hold the stable writer lock that ordinary settings writers share
    // (`settings.lock`) from the read through the replace. Without it, a
    // writer that read the old file first could rename its copy last and put
    // the Real Cube records back.
    let _writer_lock = match lock_settings_writer(decoy_chain_dir) {
        Ok(lock) => lock,
        Err(e) => {
            report.incomplete = true;
            report.errors.push(format!(
                "failed locking {} to strip real cubes: {e}",
                settings_path.display()
            ));
            return;
        }
    };
    let mut settings = match Settings::from_file(&network_dir) {
        Ok(s) => s,
        Err(SettingsError::NotFound) => Settings::default(),
        Err(e) => {
            report.incomplete = true;
            report.errors.push(format!(
                "failed reading {} to strip real cubes: {e}",
                settings_path.display()
            ));
            return;
        }
    };

    // Keep the Decoy Cube's record as read under the lock, so an edit that
    // landed since the scrub started survives.
    let decoy_record = settings
        .cubes
        .iter()
        .find(|cube| cube.id == decoy_settings.id)
        .cloned()
        .unwrap_or_else(|| decoy_settings.clone());
    let decoy_settings = &decoy_record;
    settings.cubes = vec![decoy_settings.clone()];
    match &decoy_settings.vault_wallet_id {
        Some(wid) => settings.wallets.retain(|w| &w.wallet_id() == wid),
        None => settings.wallets.clear(),
    }

    match serde_json::to_vec_pretty(&settings) {
        Ok(bytes) => {
            if let Err(e) = write_bytes_atomic(&settings_path, &bytes) {
                report
                    .errors
                    .push(format!("failed rewriting {}: {e}", settings_path.display()));
            }
        }
        Err(e) => {
            report.errors.push(format!(
                "failed serializing decoy-only {}: {e}",
                settings_path.display()
            ));
        }
    }
}

/// Takes the exclusive lock on `<chain>/settings.lock`, the stable sibling
/// file every settings writer locks (see `update_settings_file`). Released
/// when the returned file is dropped.
fn lock_settings_writer(chain_dir: &Path) -> io::Result<std::fs::File> {
    std::fs::create_dir_all(chain_dir)?;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(chain_dir.join("settings.lock"))?;
    lock.lock()?;
    Ok(lock)
}

fn scrub_decoy_chain_mnemonics(
    mnemonics_dir: &Path,
    decoy_master_seed_name: Option<&str>,
    decoy_slot_name: Option<&str>,
    decoy_fp: Option<coincube_core::miniscript::bitcoin::bip32::Fingerprint>,
    report: &mut SelectiveScrubReport,
) {
    let entries = match std::fs::read_dir(mnemonics_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            report.incomplete = true;
            report
                .errors
                .push(format!("failed listing {}: {e}", mnemonics_dir.display()));
            return;
        }
    };

    // If we know neither the master seed filename, nor the slot filename, nor
    // the Decoy Cube's fingerprint, refuse to delete entries blindly.
    if decoy_master_seed_name.is_none() && decoy_slot_name.is_none() && decoy_fp.is_none() {
        report.incomplete = true;
        report.errors.push(
            "decoy cube has no identifiable seed or fingerprint; skipping mnemonics scrub"
                .to_string(),
        );
        return;
    }

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                report.incomplete = true;
                report.errors.push(format!(
                    "failed reading entry in {}: {e}",
                    mnemonics_dir.display()
                ));
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_decoy_file = decoy_master_seed_name == Some(name.as_str())
            || decoy_slot_name == Some(name.as_str())
            || decoy_fp.is_some_and(|fp| {
                MnemonicFileName::from_str(&name)
                    .ok()
                    .is_some_and(|parsed| parsed.fingerprint == fp)
            });
        if !is_decoy_file {
            obliterate_existing(&path, report);
        }
    }
}

fn scrub_decoy_chain_data(
    data_dir: &Path,
    decoy_wallet_dir_name: Option<&str>,
    report: &mut SelectiveScrubReport,
) {
    let entries = match std::fs::read_dir(data_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            report.incomplete = true;
            report
                .errors
                .push(format!("failed listing {}: {e}", data_dir.display()));
            return;
        }
    };

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                report.incomplete = true;
                report.errors.push(format!(
                    "failed reading entry in {}: {e}",
                    data_dir.display()
                ));
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if decoy_wallet_dir_name == Some(name.as_str()) {
            continue;
        }
        obliterate_existing(&path, report);
    }
}

fn scrub_spark_dir(
    spark_dir: &Path,
    decoy_spark_dir_name: Option<&str>,
    report: &mut SelectiveScrubReport,
) {
    let entries = match std::fs::read_dir(spark_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            report.incomplete = true;
            report
                .errors
                .push(format!("failed listing {}: {e}", spark_dir.display()));
            return;
        }
    };

    let Some(keep_name) = decoy_spark_dir_name else {
        report.incomplete = true;
        report.errors.push(
            "decoy cube has no master fingerprint; skipping spark/ scrub to protect decoy"
                .to_string(),
        );
        return;
    };

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                report.incomplete = true;
                report.errors.push(format!(
                    "failed reading entry in {}: {e}",
                    spark_dir.display()
                ));
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == keep_name {
            continue;
        }
        obliterate_existing(&path, report);
    }
}

fn scrub_other_chains(
    root: &Path,
    decoy_chain: ChainId,
    keep_cube_catalogs: bool,
    report: &mut SelectiveScrubReport,
) {
    let other_chain_dirs = discover_other_chain_dirs(root, decoy_chain, report);
    for net_dir in other_chain_dirs {
        for dir_name in OTHER_CHAIN_DIRS {
            obliterate_if_present(&net_dir.join(dir_name), report);
        }
        if !keep_cube_catalogs {
            obliterate_file_and_wiping(&net_dir.join(SETTINGS_FILE_NAME), report);
        }
        obliterate_if_present(&net_dir.join("settings.wiping"), report);
        for file_name in CHAIN_NON_DECOY_FILES {
            obliterate_file_and_wiping(&net_dir.join(file_name), report);
        }
    }
}

fn discover_other_chain_dirs(
    root: &Path,
    decoy_chain: ChainId,
    report: &mut SelectiveScrubReport,
) -> Vec<PathBuf> {
    let decoy_dir_name = decoy_chain.dir_name();
    let (mut dirs, mut seen) = list_other_chain_dirs(root, decoy_dir_name, report);

    // Always include every known non-decoy chain directory as fallback.
    for chain in ChainId::ALL {
        let name = chain.dir_name();
        if name == decoy_dir_name {
            continue;
        }
        if seen.insert(name.to_string()) {
            let p = root.join(name);
            if p.exists() {
                dirs.push(p);
            }
        }
    }

    // Another entry can resolve to the Decoy chain directory (a symlink or
    // other alias), and its basename wouldn't show that. Destroying through
    // it would delete the Decoy Cube's own settings, seed and wallet data, so
    // drop every candidate that resolves there, or that can't be resolved.
    let decoy_canonical = std::fs::canonicalize(root.join(decoy_dir_name)).ok();
    dirs.retain(|path| match std::fs::canonicalize(path) {
        Ok(resolved) => decoy_canonical.as_ref() != Some(&resolved),
        Err(e) => {
            report.incomplete = true;
            report
                .errors
                .push(format!("failed resolving {}: {e}", path.display()));
            false
        }
    });

    dirs.sort();
    dirs
}

fn list_other_chain_dirs(
    root: &Path,
    decoy_dir_name: &str,
    report: &mut SelectiveScrubReport,
) -> (Vec<PathBuf>, HashSet<String>) {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) => {
            report.incomplete = true;
            report
                .errors
                .push(format!("failed listing {}: {e}", root.display()));
            return (dirs, seen);
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                report.incomplete = true;
                report
                    .errors
                    .push(format!("failed reading root dir entry: {e}"));
                continue;
            }
        };
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == decoy_dir_name || NON_CHAIN_ROOT_DIRS.contains(&name.as_str()) {
            continue;
        }
        if seen.insert(name) {
            dirs.push(path);
        }
    }
    (dirs, seen)
}

fn scrub_managed_node_debug_logs(root: &Path, report: &mut SelectiveScrubReport) {
    let coincube_datadir = CoincubeDirectory::new(root.to_path_buf());
    for family in crate::node::bitcoind::NodeChainFamily::ALL {
        let family_root =
            crate::node::bitcoind::internal_bitcoind_directory_for(&coincube_datadir, family);
        let family_datadir =
            crate::node::bitcoind::internal_bitcoind_datadir_for(&coincube_datadir, family);
        let mut log_dirs = Vec::new();
        for base in [&family_root, &family_datadir] {
            collect_managed_node_log_dirs(base, &mut log_dirs, report);
        }
        for dir in log_dirs {
            obliterate_file_and_wiping(&dir.join("debug.log"), report);
        }
    }
}

fn collect_managed_node_log_dirs(
    base: &Path,
    log_dirs: &mut Vec<PathBuf>,
    report: &mut SelectiveScrubReport,
) {
    let needs_fallback = match std::fs::read_dir(base) {
        Ok(entries) => collect_existing_node_log_dirs(entries, base, log_dirs, report),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(_) => true,
    };
    if !log_dirs.iter().any(|p| p == base) {
        log_dirs.push(base.to_path_buf());
    }
    if needs_fallback {
        for net in crate::node::bitcoind::MANAGED_NODE_NETWORK_DIRS {
            let candidate = base.join(net);
            if !log_dirs.contains(&candidate) {
                log_dirs.push(candidate);
            }
        }
    }
}

/// Returns true if a directory entry could not be read.
fn collect_existing_node_log_dirs(
    entries: std::fs::ReadDir,
    base: &Path,
    log_dirs: &mut Vec<PathBuf>,
    report: &mut SelectiveScrubReport,
) -> bool {
    let mut partial = false;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                // A skipped entry may hold a debug.log, so
                // the pass can't call itself clean.
                partial = true;
                report.incomplete = true;
                report.errors.push(format!(
                    "failed reading an entry of {}: {e}",
                    base.display()
                ));
                continue;
            }
        };
        let p = entry.path();
        if p.is_dir() && !log_dirs.contains(&p) {
            log_dirs.push(p);
        }
    }
    partial
}

fn obliterate_file_and_wiping(path: &Path, report: &mut SelectiveScrubReport) {
    obliterate_if_present(path, report);
    let wiping = wiping_companion_path(path);
    if wiping != path {
        obliterate_if_present(&wiping, report);
    }
}

fn obliterate_if_present(path: &Path, report: &mut SelectiveScrubReport) {
    match std::fs::symlink_metadata(path) {
        Ok(_) => obliterate_existing(path, report),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            report.incomplete = true;
            report
                .errors
                .push(format!("failed inspecting {}: {e}", path.display()));
        }
    }
}

fn obliterate_existing(path: &Path, report: &mut SelectiveScrubReport) {
    match obliterate(path) {
        Ok(()) => report.scrubbed_paths.push(path.to_path_buf()),
        Err(e) => report
            .errors
            .push(format!("failed scrubbing {}: {e}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use coincube_core::miniscript::bitcoin::bip32::Fingerprint;
    use coincube_core::signer::MASTER_SEED_LABEL;

    struct RecordingShredder {
        deleted: Mutex<Vec<String>>,
    }

    impl RecordingShredder {
        fn new() -> Self {
            Self {
                deleted: Mutex::new(Vec::new()),
            }
        }
        fn calls(&self) -> Vec<String> {
            self.deleted.lock().unwrap().clone()
        }
    }

    impl KeystoreShredder for RecordingShredder {
        fn delete_device_secret(&self, cube_id: &str) -> Result<(), String> {
            self.deleted.lock().unwrap().push(cube_id.to_string());
            Ok(())
        }
    }

    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-decoy-{}-{}-{}",
            tag,
            std::process::id(),
            seq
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

    fn make_cube(
        id: &str,
        name: &str,
        chain: ChainId,
        fp: Fingerprint,
        slot: &str,
        wallet_id: Option<crate::app::settings::WalletId>,
    ) -> CubeSettings {
        let mut c = CubeSettings::new(name.to_string(), chain);
        c.id = id.to_string();
        c.created_at = 1_700_000_000;
        c.master_signer_fingerprint = Some(fp);
        c.duress_slot_file = Some(slot.to_string());
        c.vault_wallet_id = wallet_id;
        c
    }

    const VAULT_DESC: &str = "wsh(or_d(pk([f5acc2fd]tpubD6NzVbkrYhZ4YgUx2ZLNt2rLYAMTdYysCRzKoLu2BeSHKvzqPaBDvf17GeBPnExUVPkuBpx4kniP964e2MxyzzazcXLptxLXModSVCVEV1T/<0;1>/*),and_v(v:pkh([8a64f2a9]tpubD6NzVbkrYhZ4WmzFjvQrp7sDa4ECUxTi9oby8K4FZkd3XCBtEdKwUiQyYJaxiJo5y42gyDWEczrFpozEjeLxMPxjf2WtkfcbpUdfvNnozWF/<0;1>/*),older(10))))#d72le4dr";

    fn write_vault_config(data_dir: &Path, descriptor: &str) {
        let descriptor = toml::Value::String(descriptor.to_owned());
        let path = toml::Value::String(data_dir.display().to_string());
        let config = format!("main_descriptor = {descriptor}\ndata_directory = {path}\n[bitcoin_config]\nnetwork = 'regtest'\n[esplora_config]\naddr = 'http://127.0.0.1:9'\n");
        write_file(&data_dir.join("daemon.toml"), config.as_bytes());
    }

    #[test]
    fn direct_decoy_open_requires_only_the_master_seed() {
        let root = temp_dir("direct-signers");
        let master = Fingerprint::from_str("f5acc2fd").unwrap();
        let mut cube = make_cube("decoy", "Everyday", ChainId::Regtest, master, "slot", None);
        validate_direct_signers(&root, &cube, master).unwrap();
        let wallet_id = crate::app::settings::WalletId::new("d72le4dr".into(), Some(123));
        let dir = CoincubeDirectory::new(root.clone()).network_directory(cube.network);
        let data = dir.coincubed_data_directory(&wallet_id);
        cube.vault_wallet_id = Some(wallet_id);
        write_vault_config(data.path(), VAULT_DESC);
        let seeds = dir.path().join("mnemonics");
        write_file(&seeds.join("mnemonic-f5acc2fd.txt"), b"master");
        validate_direct_signers(&root, &cube, master).unwrap();
        write_file(&seeds.join("mnemonic-8a64f2a9.txt"), b"local vault signer");
        assert!(validate_direct_signers(&root, &cube, master)
            .unwrap_err()
            .contains("separate local signing key"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn changed_decoy_signers_preserve_files_while_real_keystore_secrets_are_shredded() {
        use crate::app::settings::WalletId;
        use coincube_core::descriptors::CoincubeDescriptor;
        use coincube_core::miniscript::bitcoin::{
            bip32::DerivationPath, secp256k1::Secp256k1, Network,
        };
        use coincube_core::signer::MasterSigner;
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let data = CoincubeDirectory::new(root.to_path_buf());
        let chain = ChainId::Regtest;
        let dir = data.network_directory(chain);
        let secp = Secp256k1::signing_only();
        let master = MasterSigner::generate(Network::Regtest).unwrap();
        let vault_signer = MasterSigner::generate(Network::Regtest).unwrap();
        let master_fp = master.fingerprint(&secp);
        let vault_fp = vault_signer.fingerprint(&secp);
        let path = DerivationPath::from_str("48'/1'/0'/2'").unwrap();
        let master_xpub = master.xpub_at(&path, &secp);
        let vault_xpub = vault_signer.xpub_at(&path, &secp);
        let descriptor = CoincubeDescriptor::from_str(&format!(
            "wsh(or_d(pk([{master_fp}/48'/1'/0'/2']{master_xpub}/<0;1>/*),and_v(v:pkh([{vault_fp}/48'/1'/0'/2']{vault_xpub}/<0;1>/*),older(3))))"
        )).unwrap();
        let wallet_id = WalletId::generate(&descriptor);
        write_vault_config(
            dir.coincubed_data_directory(&wallet_id).path(),
            &descriptor.to_string(),
        );
        let mut decoy = CubeSettings::new("Everyday".into(), chain).with_master_signer(master_fp);
        decoy.vault_wallet_id = Some(wallet_id.clone());
        let real = CubeSettings::new("Savings".into(), chain);
        let settings = Settings {
            cubes: vec![decoy.clone(), real.clone()],
            ..Default::default()
        };
        let catalog = dir.path().join(SETTINGS_FILE_NAME);
        let before = serde_json::to_vec(&settings).unwrap();
        write_file(&catalog, &before);
        let pin = uuid::Uuid::new_v4().to_string();
        master
            .store_encrypted(root, Network::Regtest, &secp, None, &pin, &decoy.id, None)
            .unwrap();
        validate_direct_signers(root, &decoy, master_fp).unwrap();
        let mut state = DuressLocalState {
            enrolled: true,
            decoy_cube_id: Some(decoy.id.clone()),
            scrub_real_vaults_on_decoy: true,
            armed_cube_ids: vec![real.id.clone()],
            ..Default::default()
        };
        state.save(root).unwrap();

        // After enrollment the Decoy gains a second, PIN-encrypted local seed.
        let info = (wallet_id.descriptor_checksum, 100);
        vault_signer
            .store_encrypted(
                root,
                Network::Regtest,
                &secp,
                Some(info.clone()),
                &pin,
                &decoy.id,
                None,
            )
            .unwrap();
        let hot_seed = dir.path().join("mnemonics").join(
            MnemonicFileName {
                fingerprint: vault_fp,
                descriptor_info: Some(info),
            }
            .to_string(),
        );
        let ciphertext = std::fs::read(&hot_seed).unwrap();
        let journal = super::super::journal::WipeJournal::new(root);
        state.active = true;
        state.decoy_session_active = true;
        state.wipe_pending = true;
        state.save(root).unwrap();
        journal.mark_pending_selective("").unwrap();
        let shredder = RecordingShredder::new();

        let scrub =
            scrub_real_cubes_preserving_decoy(root, &decoy.id, &state.armed_cube_ids, &shredder);
        assert!(!scrub.is_clean());
        assert!(scrub
            .errors
            .iter()
            .any(|e| e.contains("separate local signing key")));
        assert_eq!(shredder.calls(), vec![real.id.clone()]);
        assert_eq!(scrub.shred_report.shredded_cube_ids, vec![real.id.clone()]);
        assert_eq!(
            scrub.shred_report.preserved_cube_ids,
            vec![decoy.id.clone()]
        );
        assert!(scrub.scrubbed_paths.is_empty());
        let (screen, _) = crate::gui::tab::State::new(data, Some(Network::Regtest));
        assert!(matches!(screen, crate::gui::tab::State::Home(_)));
        assert_eq!(std::fs::read(hot_seed).unwrap(), ciphertext);
        assert_eq!(std::fs::read(catalog).unwrap(), before);
        assert!(journal.is_pending() && DuressLocalState::load(root).unwrap().wipe_pending);
        assert_eq!(
            active_decoy_cube_id(root).as_deref(),
            Some(decoy.id.as_str())
        );
    }

    #[test]
    fn filter_visible_cubes_returns_all_normally_and_only_decoy_when_active() {
        let root = temp_dir("filter");
        let fp1 = Fingerprint::from([0x11, 0x22, 0x33, 0x44]);
        let fp2 = Fingerprint::from([0xaa, 0xbb, 0xcc, 0xdd]);
        let real = make_cube("real-cube", "Real", ChainId::Bitcoin, fp1, "slot-r", None);
        let decoy = make_cube("decoy-cube", "Decoy", ChainId::Bitcoin, fp2, "slot-d", None);

        // Unenrolled / inactive -> all cubes visible.
        assert_eq!(
            filter_visible_cubes(&root, vec![real.clone(), decoy.clone()]).len(),
            2
        );
        assert_eq!(active_decoy_cube_id(&root), None);

        // Active WITHOUT decoy_session_active -> still not a decoy session.
        let st_legacy = DuressLocalState {
            enrolled: true,
            active: true,
            decoy_cube_id: Some("decoy-cube".to_string()),
            decoy_session_active: false,
            ..Default::default()
        };
        st_legacy.save(&root).unwrap();
        assert_eq!(active_decoy_cube_id(&root), None);
        assert_eq!(
            filter_visible_cubes(&root, vec![real.clone(), decoy.clone()]).len(),
            2
        );

        // Active WITH decoy_session_active -> ONLY decoy cube visible.
        let st_decoy = DuressLocalState {
            enrolled: true,
            active: true,
            decoy_cube_id: Some("decoy-cube".to_string()),
            decoy_session_active: true,
            ..Default::default()
        };
        st_decoy.save(&root).unwrap();
        assert_eq!(active_decoy_cube_id(&root).as_deref(), Some("decoy-cube"));
        let filtered = filter_visible_cubes(&root, vec![real, decoy]);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "decoy-cube");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scrub_real_cubes_preserving_decoy_scrubs_real_material_and_keeps_decoy_intact() {
        let root = temp_dir("selective-scrub");
        let fp_real_btc = Fingerprint::from([0x11, 0x11, 0x11, 0x11]);
        let fp_decoy_btc = Fingerprint::from([0x22, 0x22, 0x22, 0x22]);
        let fp_real_sig = Fingerprint::from([0x33, 0x33, 0x33, 0x33]);

        let real_btc_wid =
            crate::app::settings::WalletId::new("real1234".to_string(), Some(1_700_000_000));
        let real_btc_slot = format!(
            "mnemonic-aaaa0001-{}1700000000-1700000000.txt",
            MASTER_SEED_LABEL
        );
        let decoy_btc_slot = format!(
            "mnemonic-bbbb0002-{}1700000000-1700000000.txt",
            MASTER_SEED_LABEL
        );
        let real_sig_slot = format!(
            "mnemonic-cccc0003-{}1700000000-1700000000.txt",
            MASTER_SEED_LABEL
        );

        let real_btc = make_cube(
            "real-btc",
            "Real Vault",
            ChainId::Bitcoin,
            fp_real_btc,
            &real_btc_slot,
            Some(real_btc_wid.clone()),
        );
        let decoy_btc = make_cube(
            "decoy-btc",
            "Spending",
            ChainId::Bitcoin,
            fp_decoy_btc,
            &decoy_btc_slot,
            None,
        );
        let real_sig = make_cube(
            "real-sig",
            "Signet Real",
            ChainId::Signet,
            fp_real_sig,
            &real_sig_slot,
            None,
        );

        // Write bitcoin and signet settings.json.
        let btc_settings = Settings {
            cubes: vec![real_btc.clone(), decoy_btc.clone()],
            ..Default::default()
        };
        write_file(
            &root.join("bitcoin").join(SETTINGS_FILE_NAME),
            &serde_json::to_vec_pretty(&btc_settings).unwrap(),
        );
        let sig_settings = Settings {
            cubes: vec![real_sig.clone()],
            ..Default::default()
        };
        write_file(
            &root.join("signet").join(SETTINGS_FILE_NAME),
            &serde_json::to_vec_pretty(&sig_settings).unwrap(),
        );

        // Seed files & second slots.
        let real_btc_seed = root.join("bitcoin").join("mnemonics").join(format!(
            "mnemonic-{fp_real_btc}-{MASTER_SEED_LABEL}1700000000-1700000000.txt"
        ));
        let real_btc_slot_path = root.join("bitcoin").join("mnemonics").join(&real_btc_slot);
        let decoy_btc_seed = root.join("bitcoin").join("mnemonics").join(format!(
            "mnemonic-{fp_decoy_btc}-{MASTER_SEED_LABEL}1700000000-1700000000.txt"
        ));
        let decoy_btc_slot_path = root.join("bitcoin").join("mnemonics").join(&decoy_btc_slot);
        let real_sig_seed = root.join("signet").join("mnemonics").join(format!(
            "mnemonic-{fp_real_sig}-{MASTER_SEED_LABEL}1700000000-1700000000.txt"
        ));

        write_file(&real_btc_seed, b"REAL-BTC-SEED");
        write_file(&real_btc_slot_path, b"REAL-BTC-SLOT");
        write_file(&decoy_btc_seed, b"DECOY-BTC-SEED");
        write_file(&decoy_btc_slot_path, b"DECOY-BTC-SLOT");
        write_file(&real_sig_seed, b"REAL-SIG-SEED");

        // Wallet data dirs.
        let real_btc_data = root
            .join("bitcoin")
            .join("data")
            .join(real_btc_wid.to_string())
            .join("wallet.db");
        write_file(&real_btc_data, b"REAL-WALLET-DB");

        // Spark dirs.
        let real_spark = root
            .join("spark")
            .join(fp_real_btc.to_string())
            .join("spark.db");
        let decoy_spark = root
            .join("spark")
            .join(fp_decoy_btc.to_string())
            .join("spark.db");
        write_file(&real_spark, b"REAL-SPARK");
        write_file(&decoy_spark, b"DECOY-SPARK");

        // Root sensitive artifacts (must be scrubbed).
        write_file(&root.join("logs").join("app.log"), b"LOG");
        write_file(&root.join("breez").join("liquid.db"), b"BREEZ");
        write_file(&root.join("paired-phones.json"), b"PHONES");
        write_file(
            &root.join("bitcoind").join("datadir").join("debug.log"),
            b"NODE-DEBUG",
        );

        // Files that MUST survive.
        let connect_json = root.join("bitcoin").join("connect.json");
        let blk_file = root
            .join("bitcoind")
            .join("datadir")
            .join("blocks")
            .join("blk0.dat");
        // Shared by every Cube: without it, a decoy would ask the API for the
        // Breez key again, which a real Cube would not.
        let spark_api_key = root.join(crate::app::breez_spark::api_key::CACHE_FILE_NAME);
        write_file(&connect_json, b"{\"token\":\"ok\"}");
        write_file(&blk_file, b"BLOCKCHAIN");
        write_file(&spark_api_key, b"{}");
        let st = DuressLocalState {
            enrolled: true,
            active: true,
            decoy_cube_id: Some("decoy-btc".to_string()),
            decoy_session_active: true,
            scrub_real_vaults_on_decoy: true,
            ..Default::default()
        };
        st.save(&root).unwrap();

        let shredder = RecordingShredder::new();
        let report = scrub_real_cubes_preserving_decoy(&root, "decoy-btc", &[], &shredder);

        assert!(
            report.is_clean(),
            "selective scrub must complete cleanly: {:?}",
            report
        );
        assert_eq!(report.preserved_decoy_cube_id, "decoy-btc");
        assert_eq!(shredder.calls(), vec!["real-btc", "real-sig"]);
        assert_eq!(report.shred_report.preserved_cube_ids, vec!["decoy-btc"]);

        // bitcoin/settings.json rewritten to ONLY decoy-btc; signet/settings.json deleted.
        let btc_after = Settings::from_file(
            &CoincubeDirectory::new(root.clone()).network_directory(ChainId::Bitcoin),
        )
        .unwrap();
        assert_eq!(btc_after.cubes.len(), 1);
        assert_eq!(btc_after.cubes[0].id, "decoy-btc");
        assert!(!root.join("signet").join(SETTINGS_FILE_NAME).exists());

        // Real material gone.
        assert!(!real_btc_seed.exists());
        assert!(!real_btc_slot_path.exists());
        assert!(!real_sig_seed.exists());
        assert!(!real_btc_data.exists());
        assert!(!real_spark.exists());
        assert!(!root.join("logs").exists());
        assert!(!root.join("breez").exists());
        assert!(!root.join("paired-phones.json").exists());
        assert!(!root
            .join("bitcoind")
            .join("datadir")
            .join("debug.log")
            .exists());

        // Decoy Cube + connect.json + stealth root files + blockchain intact!
        assert!(decoy_btc_seed.exists());
        assert!(decoy_btc_slot_path.exists());
        assert!(decoy_spark.exists());
        assert!(connect_json.exists());
        assert!(blk_file.exists());
        assert!(spark_api_key.exists());
        assert!(root.join(super::super::DURESS_STATE_FILE).exists());
        assert!(root.join(super::super::cipher::DEVICE_KEY_FILE).exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn incomplete_discovery_retains_catalogs_until_retry() {
        let root = tempfile::tempdir().unwrap();
        let decoy = CubeSettings::new("Decoy".into(), ChainId::Bitcoin)
            .with_master_signer(Fingerprint::from([1, 2, 3, 4]));
        let catalog = root.path().join("bitcoin").join(SETTINGS_FILE_NAME);
        let settings = Settings {
            cubes: vec![
                decoy.clone(),
                CubeSettings::new("Real".into(), ChainId::Bitcoin),
            ],
            ..Default::default()
        };
        let before = serde_json::to_vec(&settings).unwrap();
        write_file(&catalog, &before);
        let unreadable = root.path().join("signet").join(SETTINGS_FILE_NAME);
        write_file(&unreadable, b"invalid");
        let shredder = RecordingShredder::new();
        let report = scrub_real_cubes_preserving_decoy(root.path(), &decoy.id, &[], &shredder);
        assert!(report.incomplete);
        assert_eq!(std::fs::read(&catalog).unwrap(), before);
        assert_eq!(std::fs::read(&unreadable).unwrap(), b"invalid");
        write_file(
            &unreadable,
            &serde_json::to_vec(&Settings::default()).unwrap(),
        );
        let report = scrub_real_cubes_preserving_decoy(root.path(), &decoy.id, &[], &shredder);
        assert!(report.is_clean(), "{:?}", report);
        let cleaned: Settings = serde_json::from_slice(&std::fs::read(catalog).unwrap()).unwrap();
        assert_eq!(cleaned.cubes.len(), 1);
    }

    #[test]
    fn scrub_fails_safe_when_decoy_not_found_and_still_shreds_extra_real_cubes() {
        let root = temp_dir("missing-decoy");
        let seed_path = root.join("bitcoin").join("mnemonics").join("some-seed.txt");
        let spark_path = root.join("spark").join("22222222").join("spark.db");
        write_file(&seed_path, b"KEEP-ME-SAFE");
        write_file(&spark_path, b"KEEP-SPARK-SAFE");

        let shredder = RecordingShredder::new();
        let extra = vec![
            "real-armed-1".to_string(),
            "missing-decoy".to_string(),
            "real-armed-2".to_string(),
        ];
        let report = scrub_real_cubes_preserving_decoy(&root, "missing-decoy", &extra, &shredder);

        assert!(report.incomplete);
        assert!(!report.is_clean());
        assert!(!report.errors.is_empty());
        // Crypto-shred still ran on all real cubes while strictly preserving decoy!
        assert_eq!(shredder.calls(), vec!["real-armed-1", "real-armed-2"]);
        assert_eq!(
            report.shred_report.preserved_cube_ids,
            vec!["missing-decoy"]
        );
        // mnemonics/ and spark/ were NOT blindly wiped!
        assert!(seed_path.exists());
        assert!(spark_path.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scrub_preserves_legacy_vault_decoy_cube_root_files_and_scrubs_real_vault() {
        use crate::app::settings::WalletId;

        let root = temp_dir("legacy-decoy-vault");
        let real_fp = Fingerprint::from([0x11, 0x22, 0x33, 0x44]);
        let decoy_fp = Fingerprint::from([0xaa, 0xbb, 0xcc, 0xdd]);
        let real_wid = WalletId::new(real_fp.to_string(), Some(100));
        // Legacy wallet (`timestamp == None`): daemon stores sqlite3/toml/watchonly
        // directly under `<chain_dir>/` AND may hold `data/legacy`.
        let decoy_legacy_wid = WalletId::new("d72le4dr".into(), None);
        assert!(decoy_legacy_wid.is_legacy());

        let mut real = CubeSettings::new("Real".to_string(), ChainId::Regtest);
        real.id = "real-legacy-peer".to_string();
        real.master_signer_fingerprint = Some(real_fp);
        real.vault_wallet_id = Some(real_wid.clone());

        let mut decoy = CubeSettings::new("Legacy Decoy".to_string(), ChainId::Regtest);
        decoy.id = "decoy-legacy-vault".to_string();
        decoy.master_signer_fingerprint = Some(decoy_fp);
        decoy.vault_wallet_id = Some(decoy_legacy_wid.clone());

        let settings = Settings {
            cubes: vec![real.clone(), decoy.clone()],
            ..Default::default()
        };
        write_file(
            &root.join("regtest").join(SETTINGS_FILE_NAME),
            &serde_json::to_vec_pretty(&settings).unwrap(),
        );

        let btc_dir = root.join("regtest");
        let decoy_sqlite = btc_dir.join("coincubed.sqlite3");
        let decoy_sqlite_wal = btc_dir.join("coincubed.sqlite3-wal");
        let decoy_daemon_toml = btc_dir.join("daemon.toml");
        let decoy_watchonly = btc_dir
            .join("coincubed_watchonly_wallet")
            .join("wallet.dat");
        let decoy_data_legacy = btc_dir
            .join("data")
            .join(decoy_legacy_wid.to_string())
            .join("state.bin");
        let real_data = btc_dir
            .join("data")
            .join(real_wid.to_string())
            .join("coincubed.sqlite3");
        let transport_key = btc_dir.join("connect_transport_key");
        let real_seed = btc_dir.join("mnemonics").join(format!(
            "mnemonic-{real_fp}-{MASTER_SEED_LABEL}1700000000-1700000000.txt"
        ));
        let decoy_seed = btc_dir.join("mnemonics").join(format!(
            "mnemonic-{decoy_fp}-{MASTER_SEED_LABEL}1700000000-1700000000.txt"
        ));

        write_file(&decoy_sqlite, b"DECOY-LEGACY-DB");
        write_file(&decoy_sqlite_wal, b"DECOY-LEGACY-WAL");
        write_vault_config(&btc_dir, VAULT_DESC);
        write_file(&decoy_watchonly, b"DECOY-LEGACY-WATCHONLY");
        write_file(&decoy_data_legacy, b"DECOY-LEGACY-DATA-SUBDIR");
        write_file(&real_data, b"REAL-VAULT-DB");
        write_file(&transport_key, b"CONNECT-TRANSPORT-KEY");
        write_file(&real_seed, b"REAL-SEED");
        write_file(&decoy_seed, b"DECOY-SEED");

        let shredder = RecordingShredder::new();
        let report = scrub_real_cubes_preserving_decoy(&root, "decoy-legacy-vault", &[], &shredder);

        assert!(
            report.is_clean(),
            "legacy decoy selective scrub must be clean: {:?}",
            report
        );
        // Legacy Decoy Vault files MUST survive untouched!
        assert!(decoy_sqlite.exists());
        assert!(decoy_sqlite_wal.exists());
        assert!(decoy_daemon_toml.exists());
        assert!(decoy_watchonly.exists());
        assert!(decoy_data_legacy.exists());
        assert!(decoy_seed.exists());
        // Real Cube material and Connect transport key MUST be scrubbed!
        assert!(!real_data.exists());
        assert!(!real_seed.exists());
        assert!(!transport_key.exists());

        let _ = std::fs::remove_dir_all(&root);
    }
}
