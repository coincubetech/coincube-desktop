//! The descriptor half of "Recovery phrase plus Vault descriptor" (CDSK-6).
//!
//! Two jobs, both pure so they can be tested without a window:
//!
//! * [`read_vault_descriptor`] reads what the person pasted or chose, using the
//!   existing parser ([`CoincubeDescriptor::from_str`]) and, for a chain-tagged
//!   descriptor file, the existing chain checks ([`Backup::chain_identity`]).
//!   It refuses anything that is not a Bitcoin descriptor for the launcher's
//!   network, before anything is written.
//! * [`VaultKeyReview`] says, key by key, whether the recovered phrase can sign
//!   for it. A key "Signs here" only when it derives from the phrase (same
//!   fingerprint *and* the same extended key at its origin path); every other
//!   key is "Not on this device". Nothing in it claims a signature the device
//!   cannot make.

use std::{collections::HashSet, path::PathBuf, str::FromStr};

use coincube_ui::{locale::copy, localized_format};

use coincube_core::{
    descriptors::CoincubeDescriptor,
    miniscript::{
        bitcoin::{
            self,
            bip32::{ChildNumber, DerivationPath, Fingerprint},
            hashes::{sha256, Hash},
            secp256k1, Network,
        },
        descriptor::DescriptorPublicKey,
    },
    signer::{MasterSigner, MnemonicFileName, MASTER_SEED_LABEL},
};

use crate::{
    app::settings,
    backup::Backup,
    chain::{ChainId, ChainIdExt},
    dir::{CoincubeDirectory, NetworkDirectory},
    installer::step::recovery_kit_file_restore::ExistingCube,
    signer::Signer,
};

/// Why a descriptor was refused. Every refusal happens before anything is
/// written, so each message ends by saying nothing has been installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DescriptorRefusal {
    /// Test-network keys while restoring on Bitcoin.
    TestNetworkOnBitcoin,
    /// Bitcoin keys while restoring on a test network.
    BitcoinOnTestNetwork { selected: ChainId },
    /// A chain-tagged file for another Bitcoin network.
    FileForOtherNetwork { file: ChainId, selected: ChainId },
    /// A chain-tagged file for Bitcoin Blake2b (or a Blake2b launcher network).
    Blake2b,
    /// A Taproot (`tr()`) Vault. Vaults are P2WSH only, as at creation.
    Taproot,
    /// Not a descriptor this app can read.
    Unreadable,
}

impl DescriptorRefusal {
    /// The note's title sentence.
    pub fn title(&self) -> String {
        match self {
            Self::TestNetworkOnBitcoin => localized_format!(
                "This descriptor is for a test network.",
                "Este descriptor es de una red de pruebas."
            ),
            Self::BitcoinOnTestNetwork { .. } => localized_format!(
                "This descriptor is for Bitcoin.",
                "Este descriptor es de Bitcoin."
            ),
            Self::FileForOtherNetwork { file, .. } => localized_format!(
                "This descriptor file is for {}.",
                "Este archivo de descriptor es de {}.",
                file.label()
            ),
            Self::Blake2b => localized_format!(
                "This descriptor file is for Bitcoin Blake2b.",
                "Este archivo de descriptor es de Bitcoin Blake2b."
            ),
            Self::Taproot => {
                copy("This Vault uses Taproot, which COINCUBE doesn't support.").to_owned()
            }
            Self::Unreadable => localized_format!(
                "COINCUBE can't read this descriptor.",
                "COINCUBE no puede leer este descriptor."
            ),
        }
    }

    /// The detail under the title: what is wrong, the remedy, and (for every
    /// refusal of a readable descriptor) that nothing was installed.
    pub fn detail(&self) -> String {
        let nothing = localized_format!("Nothing has been installed.", "No se ha instalado nada.");
        match self {
            Self::TestNetworkOnBitcoin => format!(
                "{} {}",
                localized_format!(
                    "You're restoring on Bitcoin. Use this Vault's Bitcoin descriptor, or switch networks from the Launcher.",
                    "Estás restaurando en Bitcoin. Usa el descriptor de Bitcoin de este Vault o cambia de red desde el Lanzador."
                ),
                nothing
            ),
            Self::BitcoinOnTestNetwork { selected } => format!(
                "{} {}",
                localized_format!(
                    "You're restoring on {}. Use this Vault's {} descriptor, or switch networks from the Launcher.",
                    "Estás restaurando en {}. Usa el descriptor de {} de este Vault o cambia de red desde el Lanzador.",
                    selected.label(),
                    selected.label()
                ),
                nothing
            ),
            Self::FileForOtherNetwork { selected, .. } => format!(
                "{} {}",
                localized_format!(
                    "You're restoring on {}. Switch networks from the Launcher, or choose this Vault's {} file.",
                    "Estás restaurando en {}. Cambia de red desde el Lanzador o elige el archivo de {} de este Vault.",
                    selected.label(),
                    selected.label()
                ),
                nothing
            ),
            Self::Blake2b => format!(
                "{} {}",
                localized_format!(
                    "This restore brings back Bitcoin Vaults only.",
                    "Esta restauración recupera únicamente Vaults de Bitcoin."
                ),
                nothing
            ),
            Self::Taproot => format!("{} {}", copy("Use a P2WSH Vault descriptor."), nothing),
            Self::Unreadable => localized_format!(
                "Paste the whole descriptor, including the checksum after the #, or choose the file you exported.",
                "Pega el descriptor completo, incluida la suma de verificación después del #, o elige el archivo que exportaste."
            ),
        }
    }
}

/// Whether every key's network fits the launcher's chain. Extended keys only
/// tell Bitcoin apart from "some test network", so any test network accepts
/// test-network keys (a chain-tagged file is checked exactly).
fn keys_fit_chain(
    descriptor: &CoincubeDescriptor,
    chain: ChainId,
) -> Result<(), DescriptorRefusal> {
    if chain.bitcoin_network() == Network::Bitcoin {
        if descriptor.all_xpubs_net_is(Network::Bitcoin) {
            Ok(())
        } else {
            Err(DescriptorRefusal::TestNetworkOnBitcoin)
        }
    } else if descriptor.all_xpubs_net_is(Network::Testnet) {
        Ok(())
    } else {
        Err(DescriptorRefusal::BitcoinOnTestNetwork { selected: chain })
    }
}

/// Whether a parsed descriptor can be restored as a Vault on `chain`: its keys
/// fit the chain and it is P2WSH (Vaults are never Taproot, as at creation in
/// [`crate::installer::proposal`]).
fn restorable_vault(
    descriptor: CoincubeDescriptor,
    chain: ChainId,
) -> Result<CoincubeDescriptor, DescriptorRefusal> {
    keys_fit_chain(&descriptor, chain)?;
    if descriptor.is_taproot() {
        return Err(DescriptorRefusal::Taproot);
    }
    Ok(descriptor)
}

/// Read a pasted descriptor or the contents of a descriptor file for a restore
/// on `chain`. A file may be the bare descriptor text or the single-account,
/// chain-tagged JSON that [`crate::export::import_descriptor`] also accepts;
/// only the descriptor and the chain tag are used.
pub fn read_vault_descriptor(
    input: &str,
    chain: ChainId,
) -> Result<CoincubeDescriptor, DescriptorRefusal> {
    if chain.is_blake2b() {
        return Err(DescriptorRefusal::Blake2b);
    }
    let input = input.trim();
    if let Ok(descriptor) = CoincubeDescriptor::from_str(input) {
        return restorable_vault(descriptor, chain);
    }
    let backup: Backup = serde_json::from_str(input).map_err(|_| DescriptorRefusal::Unreadable)?;
    let file_chain = backup
        .chain_identity()
        .map_err(|_| DescriptorRefusal::Unreadable)?;
    if file_chain.is_blake2b() {
        return Err(DescriptorRefusal::Blake2b);
    }
    if !backup.matches_chain(chain) {
        // Name the networks as the person knows them.
        return Err(
            match (
                file_chain.bitcoin_network() == Network::Bitcoin,
                chain.bitcoin_network() == Network::Bitcoin,
            ) {
                (false, true) => DescriptorRefusal::TestNetworkOnBitcoin,
                (true, false) => DescriptorRefusal::BitcoinOnTestNetwork { selected: chain },
                _ => DescriptorRefusal::FileForOtherNetwork {
                    file: file_chain,
                    selected: chain,
                },
            },
        );
    }
    let [account] = backup.accounts.as_slice() else {
        return Err(DescriptorRefusal::Unreadable);
    };
    let descriptor = CoincubeDescriptor::from_str(account.descriptor.trim())
        .map_err(|_| DescriptorRefusal::Unreadable)?;
    restorable_vault(descriptor, chain)
}

/// One key of the Vault, as the review lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewedKey {
    pub fingerprint: Fingerprint,
    /// The key's origin path, as written in the descriptor.
    pub origin_path: DerivationPath,
    /// True only when this key derives from the recovered phrase.
    pub signs_here: bool,
}

/// A spending path: how many signatures it needs, and how many of its keys
/// this device holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathCount {
    pub threshold: usize,
    pub total: usize,
    pub held: usize,
}

impl PathCount {
    pub fn can_sign_alone(&self) -> bool {
        self.held >= self.threshold
    }
}

/// What the descriptor step shows under the field, and what Done repeats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultKeyReview {
    /// Every distinct key in the descriptor, in the order it appears.
    pub keys: Vec<ReviewedKey>,
    pub primary: PathCount,
    /// Recovery paths by their timelock, in blocks.
    pub recovery: Vec<(u16, PathCount)>,
    /// The first receive address, at index 0.
    pub first_address: bitcoin::Address,
}

/// Whether `key` derives from `signer`: same master fingerprint and the same
/// extended public key at the key's origin path. A fingerprint alone could
/// collide; the extended key cannot.
fn derives_from(key: &DescriptorPublicKey, signer: &Signer) -> bool {
    let DescriptorPublicKey::MultiXPub(xkey) = key else {
        return false;
    };
    let Some((fingerprint, path)) = xkey.origin.as_ref() else {
        return false;
    };
    if *fingerprint != signer.fingerprint() {
        return false;
    }
    let derived = signer.get_extended_pubkey(path);
    derived.public_key == xkey.xkey.public_key && derived.chain_code == xkey.xkey.chain_code
}

fn origin(key: &DescriptorPublicKey) -> (Fingerprint, DerivationPath) {
    match key {
        DescriptorPublicKey::MultiXPub(xkey) => xkey
            .origin
            .clone()
            .unwrap_or_else(|| (key.master_fingerprint(), DerivationPath::master())),
        _ => (key.master_fingerprint(), DerivationPath::master()),
    }
}

fn path_keys(path: &coincube_core::descriptors::PathInfo) -> (usize, Vec<DescriptorPublicKey>) {
    match path {
        coincube_core::descriptors::PathInfo::Single(key) => (1, vec![key.clone()]),
        coincube_core::descriptors::PathInfo::Multi(k, keys) => (*k, keys.clone()),
    }
}

impl VaultKeyReview {
    pub fn new(descriptor: &CoincubeDescriptor, signer: Option<&Signer>, network: Network) -> Self {
        let signs = |key: &DescriptorPublicKey| signer.is_some_and(|s| derives_from(key, s));
        let mut keys: Vec<ReviewedKey> = Vec::new();
        let mut note = |key: &DescriptorPublicKey| {
            let (fingerprint, origin_path) = origin(key);
            let signs_here = signs(key);
            if !keys.iter().any(|k| {
                k.fingerprint == fingerprint
                    && k.origin_path == origin_path
                    && k.signs_here == signs_here
            }) {
                keys.push(ReviewedKey {
                    fingerprint,
                    origin_path,
                    signs_here,
                });
            }
        };
        let count = |path: &coincube_core::descriptors::PathInfo,
                     note: &mut dyn FnMut(&DescriptorPublicKey)| {
            let (threshold, path_keys) = path_keys(path);
            for key in &path_keys {
                note(key);
            }
            PathCount {
                threshold,
                total: path_keys.len(),
                held: path_keys.iter().filter(|key| signs(key)).count(),
            }
        };
        let policy = descriptor.policy();
        let primary = count(policy.primary_path(), &mut note);
        let recovery = policy
            .recovery_paths()
            .iter()
            .map(|(timelock, path)| (*timelock, count(path, &mut note)))
            .collect();
        let secp = secp256k1::Secp256k1::verification_only();
        let first_address = descriptor
            .receive_descriptor()
            .derive(ChildNumber::from_normal_idx(0).expect("0 is normal"), &secp)
            .address(network);
        Self {
            keys,
            primary,
            recovery,
            first_address,
        }
    }

    /// Whether any key derives from the phrase.
    pub fn holds_any(&self) -> bool {
        self.keys.iter().any(|k| k.signs_here)
    }

    /// Keys whose signatures must come from somewhere else.
    pub fn signers_not_on_this_device(&self) -> impl Iterator<Item = &ReviewedKey> {
        self.keys.iter().filter(|k| !k.signs_here)
    }

    /// Whether this device alone meets the primary path's threshold.
    pub fn can_sign_alone(&self) -> bool {
        self.primary.can_sign_alone()
    }

    /// The badge for one key. Never "Signs here" for a key the phrase does not
    /// derive.
    pub fn badge(key: &ReviewedKey) -> String {
        if key.signs_here {
            localized_format!("Signs here", "Firma aquí")
        } else {
            localized_format!("Not on this device", "No está en este dispositivo")
        }
    }

    /// "Spending" line: what the primary path needs.
    pub fn spending_line(&self) -> String {
        if self.primary.total == 1 {
            localized_format!("1 key signs", "Firma 1 clave")
        } else {
            localized_format!(
                "{} of {} keys sign",
                "Firman {} de {} claves",
                self.primary.threshold,
                self.primary.total
            )
        }
    }

    /// "This device" line: counts both what the device holds and what
    /// spending needs, and claims solo signing only when it is true.
    pub fn device_line(&self) -> String {
        let p = self.primary;
        if p.held == 0 {
            if self.holds_any() {
                localized_format!(
                    "Holds none of the primary spending keys. This device can't spend on the primary path.",
                    "No tiene ninguna de las claves de gasto principales. Este dispositivo no puede gastar en la ruta principal."
                )
            } else {
                localized_format!(
                    "Holds none of the keys. This device can't sign for this Vault.",
                    "No tiene ninguna de las claves. Este dispositivo no puede firmar por este Vault."
                )
            }
        } else if p.total == 1 {
            localized_format!(
                "Holds the key. This Cube can sign on its own.",
                "Tiene la clave. Este Cube puede firmar por sí solo."
            )
        } else if p.can_sign_alone() {
            localized_format!(
                "Holds {} of the {} keys. Spending needs {}, so this Cube can sign on its own.",
                "Tiene {} de las {} claves. Gastar requiere {}, así que este Cube puede firmar por sí solo.",
                p.held,
                p.total,
                p.threshold
            )
        } else {
            localized_format!(
                "Holds {} of the {} keys. Spending needs {}, so another signer must sign too.",
                "Tiene {} de las {} claves. Gastar requiere {}, así que otro firmante también debe firmar.",
                p.held,
                p.total,
                p.threshold
            )
        }
    }

    /// One line per recovery path.
    pub fn recovery_lines(&self) -> Vec<String> {
        self.recovery
            .iter()
            .map(|(blocks, p)| {
                let who = if p.held >= p.threshold {
                    localized_format!(
                        "this device can spend alone",
                        "este dispositivo puede gastar solo"
                    )
                } else if p.held == 0 {
                    localized_format!(
                        "the keys are not on this device",
                        "las claves no están en este dispositivo"
                    )
                } else {
                    localized_format!(
                        "another signer must sign too",
                        "otro firmante también debe firmar"
                    )
                };
                localized_format!(
                    "After {} blocks without spending, {} of {} keys can spend; {}.",
                    "Tras {} bloques sin gastar, {} de {} claves pueden gastar; {}.",
                    blocks,
                    p.threshold,
                    p.total,
                    who
                )
            })
            .collect()
    }

    /// The warning shown above the key list when the phrase holds none of
    /// the Vault's keys. The Vault still installs.
    pub fn no_match_warning() -> (String, String) {
        (
            localized_format!(
                "This recovery phrase holds none of this Vault's keys.",
                "Esta frase de recuperación no tiene ninguna de las claves de este Vault."
            ),
            localized_format!(
                "The Vault still installs, so you can see its balance and addresses. This device can't sign for it: every spend needs the signers below.",
                "El Vault se instala igualmente, para que veas su saldo y sus direcciones. Este dispositivo no puede firmar por él: cada gasto necesita los firmantes de abajo."
            ),
        )
    }
}

/// Tolerance between a master-seed file's timestamp and its Cube's
/// `created_at`, mirroring `services::unlock` and `app::settings`.
const MASTER_SEED_CREATION_WINDOW_SECS: u64 = 2;

/// An existing Cube and/or mnemonic file on this datadir for a phrase's master
/// fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExistingSeedMatch {
    /// The Cube in `settings.json` that owns this fingerprint or mnemonic file,
    /// when it is recorded there.
    pub(crate) cube: Option<ExistingCube>,
    /// The Connect account recorded as owning `cube`, if any.
    pub(crate) connect_owner: Option<settings::ConnectOwner>,
    /// All mnemonic files in `mnemonics/` on this chain whose filename carries
    /// the phrase's fingerprint (excluding any Cube's recorded duress slot).
    pub(crate) mnemonic_files: Vec<PathBuf>,
}

/// Why [`inspect_existing_seed`] could not confirm whether this fingerprint is
/// already on this datadir. Callers fail closed rather than write over an
/// unreadable state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExistingSeedCheckError {
    Unreadable,
}

/// Structured pre-write refusal when a recovered phrase collides with an
/// existing Cube or seed file on this datadir. Formatted in `Display` on the
/// UI thread so Spanish localization matches the active language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DuplicateSeedRefusal {
    NamedCube(String),
    HiddenCube,
    UnnamedSeed,
    Unreadable,
}

impl std::fmt::Display for DuplicateSeedRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NamedCube(name) => write!(f, "{}", existing_cube_refusal_error(name)),
            Self::HiddenCube => write!(f, "{}", existing_hidden_cube_error()),
            Self::UnnamedSeed => write!(f, "{}", existing_seed_unnamed_error()),
            Self::Unreadable => write!(f, "{}", existing_seed_unreadable_error()),
        }
    }
}

/// Inspect `settings.json` and `mnemonics/` on `chain` for an existing Cube or
/// mnemonic file matching `fingerprint`.
///
/// Writing a second mnemonic file for the same fingerprint under a different
/// Cube id breaks unlock: `services::unlock::master_seed_path` and
/// `open_seed_by_fingerprint` return the first matching entry and authenticate
/// its AEAD AAD against only the current Cube id.
pub(crate) fn inspect_existing_seed(
    datadir_root: &CoincubeDirectory,
    chain: ChainId,
    fingerprint: Fingerprint,
) -> Result<Option<ExistingSeedMatch>, ExistingSeedCheckError> {
    let network_dir = datadir_root.network_directory(chain);
    match std::fs::symlink_metadata(network_dir.path()) {
        Ok(meta) if meta.file_type().is_symlink() => {
            std::fs::metadata(network_dir.path())
                .map_err(|_| ExistingSeedCheckError::Unreadable)?;
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(ExistingSeedCheckError::Unreadable),
    }
    let settings_path = network_dir.path().join(settings::SETTINGS_FILE_NAME);
    let cubes = match std::fs::symlink_metadata(&settings_path) {
        Ok(_) => {
            settings::Settings::from_file(&network_dir)
                .map_err(|_| ExistingSeedCheckError::Unreadable)?
                .cubes
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(_) => return Err(ExistingSeedCheckError::Unreadable),
    };

    let duress_slots: HashSet<&str> = cubes
        .iter()
        .filter_map(|cube| cube.duress_slot_file.as_deref())
        .collect();

    let mnemonics_folder = MasterSigner::mnemonics_folder_for_chain(datadir_root.path(), chain);
    match std::fs::symlink_metadata(&mnemonics_folder) {
        Ok(meta) if meta.file_type().is_symlink() => {
            std::fs::metadata(&mnemonics_folder).map_err(|_| ExistingSeedCheckError::Unreadable)?;
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(ExistingSeedCheckError::Unreadable),
    }
    let mut matched_files: Vec<(PathBuf, MnemonicFileName)> = Vec::new();
    match std::fs::read_dir(&mnemonics_folder) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|_| ExistingSeedCheckError::Unreadable)?;
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if duress_slots.contains(name.as_str()) {
                    continue;
                }
                let Ok(parsed) = MnemonicFileName::from_str(&name) else {
                    continue;
                };
                if parsed.fingerprint == fingerprint {
                    matched_files.push((entry.path(), parsed));
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(ExistingSeedCheckError::Unreadable),
    }
    matched_files.sort_by(|a, b| a.0.cmp(&b.0));

    let matched_cube = cubes
        .iter()
        .find(|cube| cube.master_signer_fingerprint == Some(fingerprint))
        .or_else(|| {
            cubes.iter().find(|cube| {
                let Some(wallet_id) = cube.vault_wallet_id.as_ref() else {
                    return false;
                };
                matched_files.iter().any(|(_, parsed)| {
                    parsed.descriptor_info.as_ref().is_some_and(|(sum, ts)| {
                        *sum == wallet_id.descriptor_checksum && wallet_id.timestamp == Some(*ts)
                    })
                })
            })
        })
        .or_else(|| {
            cubes.iter().find(|cube| {
                cube.master_signer_fingerprint.is_none()
                    && matched_files.iter().any(|(_, parsed)| {
                        parsed.descriptor_info.as_ref().is_some_and(|(sum, ts)| {
                            sum.starts_with(MASTER_SEED_LABEL)
                                && ts.abs_diff(cube.created_at) <= MASTER_SEED_CREATION_WINDOW_SECS
                        })
                    })
            })
        });

    let connect_owner = matched_cube.and_then(|cube| cube.connect_owner.clone());
    let matched_cube = matched_cube.map(|cube| ExistingCube {
        id: cube.id.clone(),
        name: cube.name.clone(),
    });

    if matched_cube.is_none() && matched_files.is_empty() {
        return Ok(None);
    }

    Ok(Some(ExistingSeedMatch {
        cube: matched_cube,
        connect_owner,
        mnemonic_files: matched_files.into_iter().map(|(path, _)| path).collect(),
    }))
}

/// Durable marker for an in-flight restore that has written (or is about to
/// write) its encrypted seed file before the Cube record is persisted to
/// `settings.json`. Lets a relaunched restore safely resume its own unfinished
/// attempt while continuing to refuse any unverified orphan seed file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PendingRestoreSeed {
    pub(crate) cube_id: String,
    /// Per-installer-attempt token binding cleanup to the exact attempt that
    /// wrote this marker. Optional for deserializing legacy markers written
    /// before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) attempt_id: Option<String>,
    pub(crate) fingerprint: String,
    /// SHA-256 hex digest of the compressed master public key (33 bytes):
    /// public-key-derived 256-bit identity binding the attempt to the exact
    /// seed without writing any secret or chaincode to disk.
    pub(crate) master_pubkey_sha256: String,
    /// Exact filenames under `mnemonics/` owned by this unfinished restore
    /// attempt. Every matching file on disk must be in this list to resume.
    pub(crate) mnemonic_files: Vec<String>,
}

pub(crate) fn master_pubkey_sha256(signer: &Signer) -> String {
    let pubkey = signer
        .get_extended_pubkey(&DerivationPath::master())
        .public_key
        .serialize();
    sha256::Hash::hash(&pubkey).to_string()
}

pub(crate) fn pending_restore_path(
    network_dir: &NetworkDirectory,
    fingerprint: Fingerprint,
) -> PathBuf {
    network_dir
        .path()
        .join(format!(".pending-restore-v2-{fingerprint}.json"))
}

pub(crate) fn legacy_pending_restore_path(
    network_dir: &NetworkDirectory,
    fingerprint: Fingerprint,
) -> PathBuf {
    network_dir
        .path()
        .join(format!(".pending-restore-{fingerprint}.json"))
}

fn read_pending_restore_file(
    path: &std::path::Path,
) -> Result<Option<PendingRestoreSeed>, ExistingSeedCheckError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(ExistingSeedCheckError::Unreadable);
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ExistingSeedCheckError::Unreadable),
    }
    let bytes = std::fs::read(path).map_err(|_| ExistingSeedCheckError::Unreadable)?;
    let record: PendingRestoreSeed =
        serde_json::from_slice(&bytes).map_err(|_| ExistingSeedCheckError::Unreadable)?;
    Ok(Some(record))
}

pub(crate) fn read_pending_restore(
    datadir_root: &CoincubeDirectory,
    chain: ChainId,
    fingerprint: Fingerprint,
) -> Result<Option<PendingRestoreSeed>, ExistingSeedCheckError> {
    let network_dir = datadir_root.network_directory(chain);
    let path = pending_restore_path(&network_dir, fingerprint);
    let record = match read_pending_restore_file(&path)? {
        Some(record) => record,
        None => {
            let legacy_path = legacy_pending_restore_path(&network_dir, fingerprint);
            match read_pending_restore_file(&legacy_path)? {
                Some(record) => record,
                None => return Ok(None),
            }
        }
    };
    if record.cube_id.is_empty()
        || record.fingerprint != fingerprint.to_string()
        || record.master_pubkey_sha256.is_empty()
    {
        return Err(ExistingSeedCheckError::Unreadable);
    }
    Ok(Some(record))
}

pub(crate) fn write_pending_restore(
    datadir_root: &CoincubeDirectory,
    chain: ChainId,
    fingerprint: Fingerprint,
    record: &PendingRestoreSeed,
) -> std::io::Result<()> {
    use std::io::Write;

    let network_dir = datadir_root.network_directory(chain);
    network_dir
        .init()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let target = pending_restore_path(&network_dir, fingerprint);
    if let Ok(meta) = std::fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Refusing to overwrite symlinked pending-restore record",
            ));
        }
    }
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let tmp = network_dir
        .path()
        .join(format!(".tmp-pending-restore-{}", uuid::Uuid::new_v4()));
    let write_res: std::io::Result<()> = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    // Remove any legacy marker so an older desktop binary cannot resume this
    // restore and remove the standalone master seed file.
    let _ = std::fs::remove_file(legacy_pending_restore_path(&network_dir, fingerprint));
    Ok(())
}

pub(crate) fn clear_pending_restore_in_network_dir(
    network_dir: &NetworkDirectory,
    fingerprint: Fingerprint,
) {
    let _ = std::fs::remove_file(pending_restore_path(network_dir, fingerprint));
    let _ = std::fs::remove_file(legacy_pending_restore_path(network_dir, fingerprint));
}

pub(crate) fn clear_pending_restore(
    datadir_root: &CoincubeDirectory,
    chain: ChainId,
    fingerprint: Fingerprint,
) {
    let network_dir = datadir_root.network_directory(chain);
    clear_pending_restore_in_network_dir(&network_dir, fingerprint);
}

/// Returns the pending-restore record when `found` has no saved Cube in
/// `settings.json` and every existing mnemonic file on disk for `signer` is an
/// encrypted v2/v3 file explicitly tracked by a valid pending-restore record
/// for the exact same master key.
pub(crate) fn resumable_pending_restore(
    datadir_root: &CoincubeDirectory,
    chain: ChainId,
    signer: &Signer,
    found: &ExistingSeedMatch,
) -> Result<Option<PendingRestoreSeed>, ExistingSeedCheckError> {
    if found.cube.is_some() {
        return Ok(None);
    }
    let Some(record) = read_pending_restore(datadir_root, chain, signer.fingerprint())? else {
        return Ok(None);
    };
    if record.master_pubkey_sha256 != master_pubkey_sha256(signer) {
        return Ok(None);
    }
    for path in &found.mnemonic_files {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return Ok(None);
        };
        if !record.mnemonic_files.iter().any(|tracked| tracked == name) {
            return Ok(None);
        }
        let meta =
            std::fs::symlink_metadata(path).map_err(|_| ExistingSeedCheckError::Unreadable)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(ExistingSeedCheckError::Unreadable);
        }
        let bytes = std::fs::read(path).map_err(|_| ExistingSeedCheckError::Unreadable)?;
        let version = coincube_core::seed_crypt::format_version(&bytes);
        if !matches!(version, Some(2) | Some(3)) {
            return Ok(None);
        }
    }
    Ok(Some(record))
}

pub(crate) fn existing_hidden_cube_error() -> String {
    localized_format!(
        "This Cube is already on this device under another Connect account. Nothing has been installed.",
        "Este Cube ya está en este dispositivo con otra cuenta de Connect. No se ha instalado nada."
    )
}

pub(crate) fn existing_seed_unreadable_error() -> String {
    localized_format!(
        "Couldn't check the Cubes on this device. Nothing has been installed.",
        "No se pudieron comprobar los Cubes de este dispositivo. No se ha instalado nada."
    )
}

pub(crate) fn existing_seed_unnamed_error() -> String {
    localized_format!(
        "A seed for this recovery phrase is already on this device. Nothing has been installed.",
        "Ya existe una semilla para esta frase de recuperación en este dispositivo. No se ha instalado nada."
    )
}

pub(crate) fn existing_cube_refusal_error(name: &str) -> String {
    localized_format!(
        "\"{}\" is already on this device. Open that Cube instead. Nothing has been installed.",
        "\"{}\" ya está en este dispositivo. Abre ese Cube en su lugar. No se ha instalado nada.",
        name
    )
}
