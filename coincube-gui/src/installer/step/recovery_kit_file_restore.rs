//! Installer step: restore a Cube from a Recovery Kit file (`.cubekit`) and
//! its recovery password, with no Connect session.
//!
//! The Launcher picks the file and reads its plain header, so a file that is
//! not a kit, a kit from a newer version and a kit for another network are
//! refused before this step exists. The step asks for the password, opens
//! the kit off the UI thread and shows what will come back. Its `apply`
//! commits through [`apply_password_kit`], the same seam the Connect kit
//! restore uses, so there is one restore path for a password kit.
//!
//! Nothing is written until the installer's later steps run, and none of
//! them runs unless this step reaches [`Phase::Ready`]: every refusal here
//! restores nothing.

use std::path::Path;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use coincube_ui::widget::Element;
use iced::Task;
use zeroize::Zeroizing;

use crate::{
    app::settings,
    chain::{ChainId, ChainIdExt},
    dir::NetworkDirectory,
    hw::HardwareWallets,
    installer::{
        context::Context,
        message::{Message, RecoveryKitFileRestoreMsg},
        step::{
            recovery_kit_restore::{apply_password_kit, revert_password_kit, RestoreScope},
            Step,
        },
        view,
    },
    services::recovery::{
        kit_file::{self, KitFileError, KitFileHeader},
        RecoveredWalletBlob, SeedBlob, MAX_KIT_FILE_BYTES,
    },
};

/// A Recovery Kit file the user picked: its name and its bytes, which are
/// still encrypted. Cheap to clone, and safe to carry in a message.
#[derive(Clone)]
pub struct KitFileSource {
    name: String,
    bytes: Arc<[u8]>,
}

// The parts are encrypted, but nothing reads better for being printed.
impl std::fmt::Debug for KitFileSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KitFileSource")
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

impl KitFileSource {
    /// Wraps bytes already in memory. [`Self::read`] is the way in from disk.
    pub fn new(name: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            bytes: bytes.into(),
        }
    }

    /// Reads the file at `path` and its plain header.
    ///
    /// A file over [`MAX_KIT_FILE_BYTES`] is refused from its size alone,
    /// before any of it is read, and the read itself stops one byte past the
    /// cap in case the file grew in between. A file that cannot be read is
    /// reported as not a kit: the user's remedy is the same, another file.
    pub fn read(path: &Path) -> Result<(Self, KitFileHeader), KitFileError> {
        use std::io::Read;

        let file = std::fs::File::open(path).map_err(|_| KitFileError::NotAKitFile)?;
        let metadata = file.metadata().map_err(|_| KitFileError::NotAKitFile)?;
        if !metadata.is_file() || metadata.len() > MAX_KIT_FILE_BYTES as u64 {
            return Err(KitFileError::NotAKitFile);
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_KIT_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| KitFileError::NotAKitFile)?;
        if bytes.len() > MAX_KIT_FILE_BYTES {
            return Err(KitFileError::NotAKitFile);
        }
        let header = kit_file::read_header(&bytes)?;
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        Ok((Self::new(name, bytes), header))
    }

    /// The file's name, for showing.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The file's plain header. Every field is a claim until the password
    /// opens the kit.
    pub fn header(&self) -> Result<KitFileHeader, KitFileError> {
        kit_file::read_header(&self.bytes)
    }
}

/// What a kit file held once its password opened it, and whether its Cube
/// is already on this device.
#[derive(Clone)]
pub struct OpenedKit {
    seed: SeedBlob,
    wallet: Option<RecoveredWalletBlob>,
    /// The Cube already on this device with the kit's id or its master
    /// seed, when there is one.
    existing: Option<ExistingCube>,
    /// Each Cube recorded on this network, by id and owner, as read with
    /// `existing`: what the plan's Cube limit is checked against.
    cubes_here: CubesHere,
    /// The kit's own Cube id.
    kit_cube_id: String,
}

/// The plan's Cube limit as the Launcher knew it when it started the
/// restore. The step counts this network's Cubes again from disk after the
/// kit opens, so a Cube another window added since is counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KitFileCubeLimit {
    /// Cubes the plan allows on this network.
    pub limit: usize,
    /// The ids of the Cubes registered in Connect for this network that
    /// were not on this device when the restore started. The step leaves
    /// out the kit's own Cube and any that has since reached this device,
    /// so a Cube is never counted twice.
    pub remote_ids: Vec<String>,
    /// The plan, for the refusal's words.
    pub tier: crate::app::settings::global::AccountTier,
    /// Whether a Connect account is signed in, and which: Cubes another
    /// account owns are hidden from the list and not counted, as the
    /// Launcher counts.
    pub signed_in: bool,
    pub user_id: Option<u32>,
}

impl KitFileCubeLimit {
    /// The refusal when restoring the kit's Cube (`kit_cube_id`) would
    /// pass the limit, given the Cubes on this network (id, owner); `None`
    /// while there is room.
    ///
    /// Restoring a Cube Connect already lists turns a Connect-only Cube
    /// into one on this device and adds nothing, so the kit's own Cube is
    /// never counted; nor is a Connect Cube that has since reached this
    /// device (another window restored it), which the device's own count
    /// already holds.
    fn refusal(
        &self,
        chain: ChainId,
        kit_cube_id: &str,
        cubes: &[(String, Option<settings::ConnectOwner>)],
    ) -> Option<String> {
        let local = cubes
            .iter()
            .filter(|(_, owner)| {
                !settings::cube_hidden_from_account(owner.as_ref(), self.signed_in, self.user_id)
            })
            .count();
        let remote = self
            .remote_ids
            .iter()
            .filter(|id| id.as_str() != kit_cube_id)
            .filter(|id| !cubes.iter().any(|(here, _)| here == *id))
            .count();
        (local + remote >= self.limit).then(|| {
            crate::home::cube_limit_refusal(
                crate::home::launcher_network_name(chain),
                Some(local),
                remote,
                self.limit,
                self.tier,
            )
        })
    }
}

/// A Cube on this device that already is the kit's Cube: it has the kit's
/// Cube id, or it was made from the kit's master seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingCube {
    pub id: String,
    pub name: String,
}

// Never prints what the kit protects.
impl std::fmt::Debug for OpenedKit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedKit")
            .field("wallet", &self.wallet.is_some())
            .field("existing", &self.existing.is_some())
            .finish()
    }
}

/// The Cubes recorded on a network, by id and Connect owner.
type CubesHere = Vec<(String, Option<settings::ConnectOwner>)>;

/// Why a kit file is not restored. None restores anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Not a Recovery Kit file.
    NotAKit,
    /// Made by a newer version of the app.
    Newer,
    /// For another network; the kit's own network name.
    WrongNetwork(String),
    /// The kit opened but its contents could not be staged.
    Unusable(String),
    /// This device's record of its Cubes could not be read, so whether the
    /// kit's Cube is already here is not known.
    CubesUnreadable,
    /// The kit's Cube is new here and the plan's Cube limit for this network
    /// is reached; the refusal in Create's words.
    AtLimit(String),
}

impl Refusal {
    /// "This kit is for {kitNetwork}, but you're restoring on {network}."
    pub(crate) fn wrong_network(kit_network: &str, chain: ChainId) -> String {
        coincube_ui::localized_format!(
            "This kit is for {}, but you're restoring on {}.",
            "Este kit es para {}, pero estás restaurando en {}.",
            crate::home::restore_frame::network_label(kit_network),
            chain.label()
        )
    }

    /// The refusal in the design's words, for a restore on `chain`.
    pub(crate) fn message(&self, chain: ChainId) -> String {
        match self {
            Self::NotAKit => coincube_ui::locale::copy(
                "This file isn't a COINCUBE Recovery Kit. Choose the file that ends in .cubekit.",
            )
            .to_owned(),
            Self::Newer => coincube_ui::locale::copy(
                "This kit was made by a newer version of COINCUBE. Update the app, then try again.",
            )
            .to_owned(),
            Self::WrongNetwork(kit_network) => Self::wrong_network(kit_network, chain),
            Self::Unusable(why) => coincube_ui::locale::notice(why.clone()),
            Self::CubesUnreadable => coincube_ui::locale::copy(
                "Couldn't read the Cubes on this device. Nothing was restored.",
            )
            .to_owned(),
            Self::AtLimit(why) => why.clone(),
        }
    }
}

/// How a kit file error reads to the user before the password is asked for.
/// A header that names itself a kit but is malformed is shown as not a kit:
/// no password can help, and another file is the remedy.
pub(crate) fn header_refusal(error: &KitFileError) -> Refusal {
    match error {
        KitFileError::UnsupportedVersion { .. } | KitFileError::UnsupportedContents(_) => {
            Refusal::Newer
        }
        _ => Refusal::NotAKit,
    }
}

pub enum Phase {
    /// Asking for the recovery password. `failed` after a password that did
    /// not open the kit.
    Password { failed: bool },
    /// Opening the kit off the UI thread.
    Decrypting,
    /// The kit's Cube is already on this device. Nothing to restore.
    Exists(ExistingCube),
    /// Opened; waiting for Continue. `apply` commits these.
    Ready {
        seed: SeedBlob,
        wallet: Option<RecoveredWalletBlob>,
    },
    /// The file is not restored here.
    Refused(Refusal),
}

static NEXT_UI_INSTANCE: AtomicU64 = AtomicU64::new(1);
/// Names each attempt to open a kit, across every step in the process. The
/// GUI hands an installer message to whichever installer is current, so a
/// result must say which attempt it answers.
static NEXT_ATTEMPT: AtomicU64 = AtomicU64::new(1);

pub struct RecoveryKitFileRestoreStep {
    ui_instance: u64,
    kit: KitFileSource,
    /// The header as read when the step was built, for the file card.
    header: Option<KitFileHeader>,
    chain: ChainId,
    /// Where this network's Cubes are recorded, to tell whether the kit's
    /// Cube is already here.
    network_dir: NetworkDirectory,
    /// The plan's Cube limit, checked after the kit opens and before
    /// anything is written.
    limit: KitFileCubeLimit,
    phase: Phase,
    /// The attempt in flight while the phase is `Decrypting`.
    attempt: Option<u64>,
    password: Zeroizing<String>,
}

impl RecoveryKitFileRestoreStep {
    pub fn new(
        kit: KitFileSource,
        chain: ChainId,
        network_dir: NetworkDirectory,
        limit: KitFileCubeLimit,
    ) -> Self {
        // The Launcher checked the header before starting the restore. Check
        // again: the step must hold on its own.
        let (header, phase) = match kit.header() {
            Ok(header) if header.network == chain.api_str() => {
                (Some(header), Phase::Password { failed: false })
            }
            Ok(header) => {
                let refusal = Refusal::WrongNetwork(header.network.clone());
                (Some(header), Phase::Refused(refusal))
            }
            Err(error) => (None, Phase::Refused(header_refusal(&error))),
        };
        Self {
            ui_instance: NEXT_UI_INSTANCE.fetch_add(1, Ordering::Relaxed),
            kit,
            header,
            chain,
            network_dir,
            limit,
            phase,
            attempt: None,
            password: Zeroizing::new(String::new()),
        }
    }

    fn submit_password(&mut self) -> Task<Message> {
        // No minimum length: the kit's own authentication is the only judge
        // of the password it was sealed with.
        if !matches!(self.phase, Phase::Password { .. }) || self.password.is_empty() {
            return Task::none();
        }
        self.phase = Phase::Decrypting;
        let attempt = NEXT_ATTEMPT.fetch_add(1, Ordering::Relaxed);
        self.attempt = Some(attempt);
        let kit = self.kit.clone();
        let password = Zeroizing::new(self.password.to_string());
        let chain = self.chain;
        let network_dir = self.network_dir.clone();
        Task::perform(
            async move {
                // Argon2id at 256 MiB per part: never on the UI thread.
                tokio::task::spawn_blocking(move || open_kit(&kit, &password, chain, &network_dir))
                    .await
                    .unwrap_or(Err(OpenError::Kit(KitFileError::Damaged)))
            },
            move |result| {
                Message::RecoveryKitFileRestore(RecoveryKitFileRestoreMsg::Opened {
                    attempt,
                    result,
                })
            },
        )
    }

    fn opened(&mut self, attempt: u64, result: Result<OpenedKit, OpenError>) {
        // Only the answer to this step's attempt in flight: another kit's
        // result, or one from an attempt the user has left, opens nothing.
        if !matches!(self.phase, Phase::Decrypting) || self.attempt != Some(attempt) {
            return;
        }
        self.attempt = None;
        self.phase = match result {
            // Already here comes first: a Cube already on this device adds
            // nothing, so the limit does not apply to it.
            Ok(OpenedKit {
                existing: Some(cube),
                ..
            }) => Phase::Exists(cube),
            Ok(OpenedKit {
                seed,
                wallet,
                cubes_here,
                kit_cube_id,
                ..
            }) => match self.limit.refusal(self.chain, &kit_cube_id, &cubes_here) {
                Some(why) => Phase::Refused(Refusal::AtLimit(why)),
                None => Phase::Ready { seed, wallet },
            },
            // A wrong password and a damaged file are one answer by design.
            Err(OpenError::Kit(KitFileError::BadPasswordOrCorrupt | KitFileError::Damaged)) => {
                Phase::Password { failed: true }
            }
            Err(OpenError::Kit(error)) => Phase::Refused(header_refusal(&error)),
            Err(OpenError::WrongNetwork(network)) => Phase::Refused(Refusal::WrongNetwork(network)),
            Err(OpenError::CubesUnreadable) => Phase::Refused(Refusal::CubesUnreadable),
        };
        // The password has done its work once the kit is open.
        if !matches!(self.phase, Phase::Password { .. }) {
            self.password = Zeroizing::new(String::new());
        }
    }
}

/// Why [`open_kit`] returned nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    Kit(KitFileError),
    /// The kit opened and is for another network; its network name.
    WrongNetwork(String),
    /// The kit opened, but this device's Cubes could not be read to tell
    /// whether the kit's Cube is among them.
    CubesUnreadable,
}

/// Opens `kit` with `password` and looks for its Cube on this device.
///
/// Blocking: each part costs one Argon2id derivation. Writes nothing.
pub(crate) fn open_kit(
    kit: &KitFileSource,
    password: &Zeroizing<String>,
    chain: ChainId,
    network_dir: &NetworkDirectory,
) -> Result<OpenedKit, OpenError> {
    let unpacked = kit_file::unpack(&kit.bytes, password).map_err(OpenError::Kit)?;
    // `unpack` holds the header's network to the seed part's, so this is the
    // authenticated network.
    if unpacked.seed.cube.network != chain.api_str() {
        return Err(OpenError::WrongNetwork(unpacked.seed.cube.network.clone()));
    }
    let seed_fingerprint = seed_fingerprint(chain, &unpacked.seed);
    let (existing, cubes_here) =
        existing_cube(network_dir, &unpacked.seed.cube.uuid, seed_fingerprint)?;
    let kit_cube_id = unpacked.seed.cube.uuid.clone();
    Ok(OpenedKit {
        seed: unpacked.seed,
        wallet: unpacked.wallet,
        existing,
        cubes_here,
        kit_cube_id,
    })
}

/// The master fingerprint of the seed a kit carries. A phrase that derives no
/// signer matches no Cube here; `apply` refuses it when it stages the
/// restore.
pub(crate) fn seed_fingerprint(
    chain: ChainId,
    seed: &SeedBlob,
) -> Option<coincube_core::miniscript::bitcoin::bip32::Fingerprint> {
    coincube_core::signer::MasterSigner::from_str(chain.bitcoin_network(), &seed.mnemonic.phrase)
        .ok()
        .map(|master| crate::signer::Signer::new(master).fingerprint())
}

/// The Cube on this network that a full restore of `seed` would duplicate,
/// by the rule the kit file applies on open (see [`existing_cube`]). The
/// Connect Recovery Kit restore asks it too, so neither path puts a second
/// Cube from one seed on this device. With it, the Connect account that owns
/// it, if one is recorded, so the caller can keep a Cube the Launcher hides
/// hidden. `Err` when this device's record of its Cubes could not be read.
pub(crate) fn existing_cube_for_seed(
    network_dir: &NetworkDirectory,
    chain: ChainId,
    seed: &SeedBlob,
) -> Result<Option<(ExistingCube, Option<settings::ConnectOwner>)>, OpenError> {
    let (existing, here) =
        existing_cube(network_dir, &seed.cube.uuid, seed_fingerprint(chain, seed))?;
    Ok(existing.map(|cube| {
        let owner = here
            .into_iter()
            .find(|(id, _)| *id == cube.id)
            .and_then(|(_, owner)| owner);
        (cube, owner)
    }))
}

/// The Cube recorded on this network that already is the kit's Cube: the
/// one with the kit's Cube id, else one made from the kit's master seed.
///
/// A second Cube from one seed cannot be installed: the seed file is named
/// for the seed's fingerprint, so the install would stop part-way at a file
/// that is already there. Each Cube's settings record that fingerprint
/// (`master_signer_fingerprint`) once the Cube has been created or opened by
/// a build that tracks it. A Cube with none recorded cannot be matched here.
///
/// A record that cannot be read is an error, not an empty list: restoring
/// over a Cube this could not see is the harm this check exists to stop.
fn existing_cube(
    network_dir: &NetworkDirectory,
    cube_id: &str,
    seed_fingerprint: Option<coincube_core::miniscript::bitcoin::bip32::Fingerprint>,
) -> Result<(Option<ExistingCube>, CubesHere), OpenError> {
    // No settings file is a network with no Cubes. Asking the loader would
    // spend its retry budget on a file that is not there.
    if !network_dir
        .path()
        .join(settings::SETTINGS_FILE_NAME)
        .exists()
    {
        return Ok((None, Vec::new()));
    }
    let cubes = settings::Settings::from_file(network_dir)
        .map_err(|_| OpenError::CubesUnreadable)?
        .cubes;
    let same_seed = |cube: &settings::CubeSettings| {
        seed_fingerprint.is_some() && cube.master_signer_fingerprint == seed_fingerprint
    };
    let existing = cubes
        .iter()
        .find(|cube| cube.id == cube_id)
        .or_else(|| cubes.iter().find(|cube| same_seed(cube)))
        .map(|cube| ExistingCube {
            id: cube.id.clone(),
            name: cube.name.clone(),
        });
    let here = cubes
        .iter()
        .map(|cube| (cube.id.clone(), cube.connect_owner.clone()))
        .collect();
    Ok((existing, here))
}

/// The wallet part a file restore brings back. An imported Bitcoin wallet's
/// restore scans through Connect, which this path never calls, so such a kit
/// brings back the Cube alone.
fn restorable_wallet(wallet: Option<&RecoveredWalletBlob>) -> Option<&RecoveredWalletBlob> {
    wallet.filter(|wallet| matches!(wallet, RecoveredWalletBlob::Vault(_)))
}

impl From<RecoveryKitFileRestoreStep> for Box<dyn Step> {
    fn from(step: RecoveryKitFileRestoreStep) -> Box<dyn Step> {
        Box::new(step)
    }
}

impl Step for RecoveryKitFileRestoreStep {
    fn restore_stage(&self) -> Option<crate::installer::RestoreStage> {
        Some(crate::installer::RestoreStage::Password)
    }

    #[cfg(all(feature = "integration-tests", target_os = "macos"))]
    fn qa_kit_restore(&self) -> Option<crate::qa_recovery_controls::KitRestore> {
        use coincube_core::miniscript::bitcoin::hashes::{sha256, Hash};
        let header = self.header.as_ref()?;
        if self.chain != ChainId::Testnet4 || !header.includes_wallet_descriptor {
            return None;
        }
        let (cube, input) = match &self.phase {
            Phase::Password { failed: false } => (
                header.cube_id.as_str(),
                Some((
                    format!("tenshu.installer.kit-file.{}.password", self.ui_instance),
                    self.password.is_empty(),
                )),
            ),
            Phase::Ready {
                seed,
                wallet: Some(RecoveredWalletBlob::Vault(_)),
            } => (seed.cube.uuid.as_str(), None),
            _ => return None,
        };
        crate::qa_recovery_controls::KitRestore::new(
            self.ui_instance,
            cube,
            Some(sha256::Hash::hash(&self.kit.bytes).to_string()),
            None,
            input,
        )
        .map(|kit| {
            kit.with_continue(format!(
                "tenshu.installer.kit-file.{}.continue",
                self.ui_instance
            ))
        })
    }

    fn update(&mut self, _hws: &mut HardwareWallets, message: Message) -> Task<Message> {
        let Message::RecoveryKitFileRestore(message) = message else {
            return Task::none();
        };
        match message {
            RecoveryKitFileRestoreMsg::PasswordEdited(password) => {
                if let Phase::Password { failed } = &mut self.phase {
                    // The old value is wiped as it is dropped.
                    self.password = password;
                    *failed = false;
                }
                Task::none()
            }
            RecoveryKitFileRestoreMsg::SubmitPassword => self.submit_password(),
            RecoveryKitFileRestoreMsg::Opened { attempt, result } => {
                self.opened(attempt, result);
                Task::none()
            }
        }
    }

    fn apply(&mut self, ctx: &mut Context) -> bool {
        let Phase::Ready { seed, wallet } = &self.phase else {
            return false;
        };
        match apply_password_kit(
            ctx,
            RestoreScope::Full,
            Some(seed),
            restorable_wallet(wallet.as_ref()),
        ) {
            Ok(()) => true,
            Err(message) => {
                self.phase = Phase::Refused(Refusal::Unusable(message));
                false
            }
        }
    }

    fn revert(&mut self, ctx: &mut Context) {
        revert_password_kit(ctx, RestoreScope::Full);
    }

    fn view<'a>(
        &'a self,
        _hws: &'a HardwareWallets,
        _progress: (usize, usize),
    ) -> Element<'a, Message> {
        view::recovery_kit_file::restore(
            self.ui_instance,
            self.kit.name(),
            self.header.as_ref(),
            self.chain,
            &self.phase,
            self.password.as_str(),
        )
    }
}

impl Phase {
    /// Whether a ready kit brings back the Vault as well as the Cube.
    pub(crate) fn restores_vault(wallet: Option<&RecoveredWalletBlob>) -> bool {
        restorable_wallet(wallet).is_some()
    }

    /// The name of the imported Bitcoin wallet a ready kit holds and this
    /// restore leaves out, if it holds one.
    pub(crate) fn imported_wallet(wallet: Option<&RecoveredWalletBlob>) -> Option<&str> {
        match wallet {
            Some(RecoveredWalletBlob::Imported(imported)) => Some(imported.wallet.name.as_str()),
            _ => None,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::dir::CoincubeDirectory;
    use crate::installer::context::RestoreSource;
    use crate::services::recovery::{
        encrypt, DescriptorBlob, DescriptorBlobCube, DescriptorBlobVault, KdfParams, SeedBlobCube,
        SeedBlobMnemonic, BLOB_VERSION,
    };

    // Cheap Argon2id cost so the suite stays fast. A kit file may ask for
    // less work than the app spends sealing one, never more.
    const TEST_PARAMS: KdfParams = KdfParams {
        memory_kib: 512,
        t_cost: 1,
        p_cost: 1,
    };
    pub(crate) const CUBE_UUID: &str = "0e2b7d0a-3f5c-4a67-9d1e-2b6c8f4a1d33";
    pub(crate) const CUBE_NAME: &str = "Family Cube";
    pub(crate) const PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    // A Vault descriptor the restore can parse, on the test network the
    // kits below are made for.
    const DESCRIPTOR: &str = "wsh(or_d(multi(2,[ffd63c8d/48'/1'/0'/2']tpubDExA3EC3iAsPxPhFn4j6gMiVup6V2eH3qKyk69RcTc9TTNRfFYVPad8bJD5FCHVQxyBT4izKsvr7Btd2R4xmQ1hZkvsqGBaeE82J71uTK4N/<0;1>/*,[de6eb005/48'/1'/0'/2']tpubDFGuYfS2JwiUSEXiQuNGdT3R7WTDhbaE6jbUhgYSSdhmfQcSx7ZntMPPv7nrkvAqjpj3jX9wbhSGMeKVao4qAzhbNyBi7iQmv5xxQk6H6jz/<0;1>/*),and_v(v:pkh([ffd63c8d/48'/1'/0'/2']tpubDExA3EC3iAsPxPhFn4j6gMiVup6V2eH3qKyk69RcTc9TTNRfFYVPad8bJD5FCHVQxyBT4izKsvr7Btd2R4xmQ1hZkvsqGBaeE82J71uTK4N/<2;3>/*),older(3))))#p9ax3xxp";
    /// The network the tests restore on, and its kits' network name.
    pub(crate) const CHAIN: ChainId = ChainId::Testnet4;
    pub(crate) fn here() -> &'static str {
        CHAIN.api_str()
    }
    /// Another network's name, for a kit made elsewhere.
    pub(crate) fn elsewhere() -> &'static str {
        ChainId::Bitcoin.api_str()
    }

    pub(crate) fn password() -> Zeroizing<String> {
        Zeroizing::new("MapleOrbit27Canyon".to_string())
    }

    fn seed(network: &str) -> SeedBlob {
        SeedBlob {
            version: BLOB_VERSION,
            cube: SeedBlobCube {
                uuid: CUBE_UUID.to_string(),
                name: CUBE_NAME.to_string(),
                network: network.to_string(),
                created_at: "2026-11-30T09:00:00Z".to_string(),
                lightning_address: None,
            },
            mnemonic: SeedBlobMnemonic {
                phrase: PHRASE.to_string(),
                language: "en".to_string(),
            },
        }
    }

    fn vault(network: &str) -> DescriptorBlob {
        DescriptorBlob {
            version: BLOB_VERSION,
            cube: DescriptorBlobCube {
                uuid: CUBE_UUID.to_string(),
                network: network.to_string(),
            },
            vault: DescriptorBlobVault {
                name: "Family Vault".to_string(),
                descriptor: DESCRIPTOR.to_string(),
                change_descriptor: None,
                signers: Vec::new(),
                birthday: Some(871_000),
            },
        }
    }

    /// A kit file as the app writes one, sealed at the test cost. `full`
    /// adds the Vault descriptor part.
    pub(crate) fn kit_json(network: &str, full: bool) -> serde_json::Value {
        kit_json_holding(
            network,
            full.then(|| serde_json::to_vec(&vault(network)).unwrap()),
        )
    }

    /// A kit file whose wallet part, when it has one, is `wallet`.
    fn kit_json_holding(network: &str, wallet: Option<Vec<u8>>) -> serde_json::Value {
        // Sealed to a local Cube id, as a Cube Connect has never seen is.
        kit_json_bound_to(network, CUBE_UUID, wallet)
    }

    /// A kit file sealed to `bound_to` (either a local UUID or a decimal
    /// Connect Cube id), whose seed blob still carries `CUBE_UUID`.
    fn kit_json_bound_to(
        network: &str,
        bound_to: &str,
        wallet: Option<Vec<u8>>,
    ) -> serde_json::Value {
        let part = |plain: Vec<u8>| encrypt(&plain, &password(), TEST_PARAMS, bound_to).unwrap();
        let mut file = serde_json::json!({
            "format": kit_file::KIT_FILE_FORMAT,
            "version": kit_file::KIT_FILE_VERSION,
            "cube_id": bound_to,
            "network": network,
            "created_at": "2026-12-02T18:04:05Z",
            "includes_wallet_descriptor": wallet.is_some(),
            "encrypted_cube_seed": part(serde_json::to_vec(&seed(network)).unwrap()),
        });
        if let Some(wallet) = wallet {
            file["encrypted_wallet_descriptor"] = part(wallet).into();
        }
        file
    }

    /// A Bitcoin mainnet kit whose wallet part is an imported Bitcoin
    /// wallet named "Existing Bitcoin", not a Vault.
    pub(crate) fn imported_kit_source() -> KitFileSource {
        let blob = crate::installer::step::recovery_kit_restore::tests::imported_blob_for_restore(
            CUBE_UUID,
        );
        KitFileSource::new(
            "Family Cube Recovery Kit 2026-12-02.cubekit",
            serde_json::to_vec(&kit_json_holding(
                ChainId::Bitcoin.api_str(),
                Some(serde_json::to_vec(&blob).unwrap()),
            ))
            .unwrap(),
        )
    }

    pub(crate) fn kit_source(network: &str, full: bool) -> KitFileSource {
        KitFileSource::new(
            "Family Cube Recovery Kit 2026-12-02.cubekit",
            serde_json::to_vec(&kit_json(network, full)).unwrap(),
        )
    }

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("kit-file-restore-{tag}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn network_dir(&self) -> NetworkDirectory {
            CoincubeDirectory::new(self.0.clone()).network_directory(CHAIN)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn context(dir: &TempDir) -> Context {
        Context::new_for_chain(CHAIN, CoincubeDirectory::new(dir.0.clone()), None, None)
    }

    /// Everything a kit restore writes to the context, to show a refusal
    /// left it alone.
    fn assert_untouched(ctx: &Context) {
        assert!(ctx.recovered_signer.is_none());
        assert!(ctx.descriptor.is_none());
        assert!(ctx.restored_imported_wallet.is_none());
        assert!(ctx.cube_id.is_none() && ctx.cube_name.is_none());
        assert!(ctx.restore_source.is_none());
        assert!(ctx.restored_wallet_birthday.is_none());
        assert!(ctx.connect_jwt.is_none() && !ctx.use_coincube_connect);
    }

    /// Nothing under the data directory: no Cube, seed or settings written.
    fn assert_nothing_on_disk(dir: &TempDir) {
        let entries: Vec<_> = std::fs::read_dir(&dir.0)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert!(entries.is_empty(), "{:?}", entries);
    }

    /// Types the password and runs the open the way the step's task does.
    fn open_with(step: &mut RecoveryKitFileRestoreStep, typed: &str) {
        let mut hws = hardware_wallets();
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitFileRestore(RecoveryKitFileRestoreMsg::PasswordEdited(
                Zeroizing::new(typed.to_string()),
            )),
        );
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitFileRestore(RecoveryKitFileRestoreMsg::SubmitPassword),
        );
        assert!(matches!(step.phase, Phase::Decrypting));
        let attempt = step.attempt.expect("an attempt in flight");
        let result = open_kit(
            &step.kit,
            &Zeroizing::new(typed.to_string()),
            step.chain,
            &step.network_dir,
        );
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitFileRestore(RecoveryKitFileRestoreMsg::Opened { attempt, result }),
        );
        assert!(step.attempt.is_none());
    }

    /// A limit with room to spare, for tests about something else.
    pub(crate) fn roomy_limit() -> KitFileCubeLimit {
        KitFileCubeLimit {
            limit: 10,
            remote_ids: Vec::new(),
            tier: crate::app::settings::global::AccountTier::Estate,
            signed_in: false,
            user_id: None,
        }
    }

    #[cfg(all(feature = "integration-tests", target_os = "macos"))]
    #[test]
    fn protected_file_observation_requires_a_full_kit_and_never_carries_password_bytes() {
        let dir = TempDir::new("protected-observation");
        let kit = kit_source(here(), true);
        let mut step = step_for(kit, &dir);
        let empty = serde_json::to_value(step.qa_kit_restore().unwrap()).unwrap();
        assert_eq!(empty["password_empty"], true);
        assert_eq!(empty["file_sha256"].as_str().unwrap().len(), 64);
        assert!(empty.get("input").is_none());

        let probe = "test-only password bytes";
        step.password = Zeroizing::new(probe.to_string());
        let typed = serde_json::to_string(&step.qa_kit_restore().unwrap()).unwrap();
        assert!(!typed.contains(probe));
        assert!(typed.contains("\"password_empty\":false"));

        let partial = step_for(kit_source(here(), false), &dir);
        assert!(partial.qa_kit_restore().is_none());
    }

    #[cfg(all(feature = "integration-tests", target_os = "macos"))]
    #[test]
    fn connect_sealed_kit_file_binds_header_id_for_password_and_seed_uuid_after_open() {
        use crate::qa_recovery_controls::Stage;
        use coincube_core::miniscript::bitcoin::hashes::{sha256, Hash};

        let dir = TempDir::new("connect-sealed-observation");
        let connect_id = "42";
        let bytes = serde_json::to_vec(&kit_json_bound_to(
            here(),
            connect_id,
            Some(serde_json::to_vec(&vault(here())).unwrap()),
        ))
        .unwrap();
        let expected_file_sha = sha256::Hash::hash(&bytes).to_string();
        let kit = KitFileSource::new("Family Cube Recovery Kit 2026-12-02.cubekit", bytes);
        let mut step = step_for(kit, &dir);

        let before = step
            .qa_kit_restore()
            .expect("Connect-sealed full kit must publish restore_kit_password");
        assert!(matches!(before.stage(), Stage::RestoreKitPassword));
        let before_json = serde_json::to_value(&before).unwrap();
        assert_eq!(
            before_json["cube_sha256"],
            sha256::Hash::hash(connect_id.as_bytes()).to_string()
        );
        assert_eq!(before_json["file_sha256"], expected_file_sha);
        assert_eq!(before_json["password_empty"], true);

        open_with(&mut step, password().as_str());
        assert!(matches!(step.phase, Phase::Ready { .. }));

        let opened = step
            .qa_kit_restore()
            .expect("opened Connect-sealed kit must publish restore_kit_opened");
        assert!(matches!(opened.stage(), Stage::RestoreKitOpened));
        let opened_json = serde_json::to_value(&opened).unwrap();
        let expected_seed_sha = sha256::Hash::hash(CUBE_UUID.as_bytes()).to_string();
        assert_eq!(opened_json["cube_sha256"], expected_seed_sha);
        assert_eq!(opened_json["file_sha256"], expected_file_sha);
        assert!(opened_json["password_empty"].is_null());

        let mut ctx = context(&dir);
        assert!(step.apply(&mut ctx));
        assert_eq!(ctx.cube_id.as_deref(), Some(CUBE_UUID));
        assert_eq!(
            sha256::Hash::hash(ctx.cube_id.as_deref().unwrap().as_bytes()).to_string(),
            opened_json["cube_sha256"].as_str().unwrap()
        );
    }

    fn step_for(kit: KitFileSource, dir: &TempDir) -> RecoveryKitFileRestoreStep {
        RecoveryKitFileRestoreStep::new(kit, CHAIN, dir.network_dir(), roomy_limit())
    }

    fn hardware_wallets() -> HardwareWallets {
        HardwareWallets::new(
            CoincubeDirectory::new("/synthetic/kit-file-restore".into()),
            CHAIN.bitcoin_network(),
        )
    }

    #[tokio::test]
    async fn a_full_kit_brings_back_the_cube_and_its_vault() {
        let dir = TempDir::new("full");
        let mut step = step_for(kit_source(here(), true), &dir);
        assert!(matches!(step.phase, Phase::Password { failed: false }));
        let mut ctx = context(&dir);
        assert!(
            !step.apply(&mut ctx),
            "nothing to apply before the password"
        );

        open_with(&mut step, password().as_str());
        let Phase::Ready { wallet, .. } = &step.phase else {
            panic!("a full kit opens to Ready");
        };
        assert!(Phase::restores_vault(wallet.as_ref()));
        assert!(
            step.password.is_empty(),
            "the password is dropped once used"
        );
        // Opening wrote nothing: the installer's later steps do.
        assert_untouched(&ctx);
        assert_nothing_on_disk(&dir);

        assert!(step.apply(&mut ctx));
        assert!(ctx.recovered_signer.is_some());
        assert!(ctx.installs_vault(), "the Vault descriptor is staged");
        assert_eq!(ctx.restored_wallet_birthday, Some(871_000));
        assert_eq!(ctx.cube_id.as_deref(), Some(CUBE_UUID));
        assert_eq!(ctx.cube_name.as_deref(), Some(CUBE_NAME));
        assert_eq!(ctx.restore_source, Some(RestoreSource::PasswordKit));
        // No Connect session is made or needed.
        assert!(ctx.connect_jwt.is_none() && !ctx.use_coincube_connect);
        assert!(ctx.coincube_client.is_none());

        // Backing out of the next step leaves no trace.
        step.revert(&mut ctx);
        assert_untouched(&ctx);
    }

    #[tokio::test]
    async fn a_partial_kit_brings_back_the_cube_from_its_seed() {
        let dir = TempDir::new("partial");
        let mut step = step_for(kit_source(here(), false), &dir);
        open_with(&mut step, password().as_str());
        let Phase::Ready { wallet, .. } = &step.phase else {
            panic!("a partial kit opens to Ready");
        };
        assert!(!Phase::restores_vault(wallet.as_ref()));

        let mut ctx = context(&dir);
        assert!(step.apply(&mut ctx));
        assert!(ctx.recovered_signer.is_some());
        assert!(
            !ctx.installs_vault(),
            "a seed-only restore installs no Vault"
        );
        assert!(ctx.restored_wallet_birthday.is_none());
        assert_eq!(ctx.cube_id.as_deref(), Some(CUBE_UUID));
        assert_eq!(ctx.cube_name.as_deref(), Some(CUBE_NAME));
        assert_eq!(ctx.restore_source, Some(RestoreSource::PasswordKit));
    }

    #[tokio::test]
    async fn a_wrong_password_restores_nothing_and_asks_again() {
        let dir = TempDir::new("wrong-password");
        let mut step = step_for(kit_source(here(), true), &dir);
        open_with(&mut step, "not the password");
        assert!(matches!(step.phase, Phase::Password { failed: true }));
        let mut ctx = context(&dir);
        assert!(!step.apply(&mut ctx));
        assert_untouched(&ctx);
        assert_nothing_on_disk(&dir);

        // Typing again clears the error, and the right password then opens it.
        open_with(&mut step, password().as_str());
        assert!(matches!(step.phase, Phase::Ready { .. }));
    }

    #[tokio::test]
    async fn a_damaged_kit_reads_as_a_wrong_password_and_restores_nothing() {
        let dir = TempDir::new("damaged");
        let mut file = kit_json(here(), true);
        // One bit of the wallet part, after its header.
        let part = file["encrypted_wallet_descriptor"].as_str().unwrap();
        let mut raw = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(part)
                .unwrap()
        };
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        file["encrypted_wallet_descriptor"] = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(raw).into()
        };
        let kit = KitFileSource::new("kit.cubekit", serde_json::to_vec(&file).unwrap());
        let mut step = step_for(kit, &dir);
        open_with(&mut step, password().as_str());
        assert!(matches!(step.phase, Phase::Password { failed: true }));
        let mut ctx = context(&dir);
        assert!(!step.apply(&mut ctx));
        assert_untouched(&ctx);
        assert_nothing_on_disk(&dir);
    }

    #[tokio::test]
    async fn a_kit_for_another_network_restores_nothing() {
        let dir = TempDir::new("wrong-network");
        // The header says so before any password.
        let mut step = step_for(kit_source(elsewhere(), true), &dir);
        assert!(
            matches!(&step.phase, Phase::Refused(Refusal::WrongNetwork(n)) if n == elsewhere())
        );
        let mut hws = hardware_wallets();
        // A password is not taken, and nothing opens.
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitFileRestore(RecoveryKitFileRestoreMsg::PasswordEdited(password())),
        );
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitFileRestore(RecoveryKitFileRestoreMsg::SubmitPassword),
        );
        assert!(step.password.is_empty());
        assert!(matches!(step.phase, Phase::Refused(_)));
        let mut ctx = context(&dir);
        assert!(!step.apply(&mut ctx));
        assert_untouched(&ctx);
        assert_nothing_on_disk(&dir);

        // The opened kit's own network is checked too, not the header alone.
        assert_eq!(
            open_kit(
                &kit_source(elsewhere(), false),
                &password(),
                CHAIN,
                &dir.network_dir()
            )
            .err(),
            Some(OpenError::WrongNetwork(elsewhere().to_string()))
        );
    }

    #[tokio::test]
    async fn a_file_that_is_not_a_kit_restores_nothing() {
        let dir = TempDir::new("not-a-kit");
        for bytes in [
            b"not json at all".to_vec(),
            br#"{"descriptor":"wsh(...)","name":"wallet backup"}"#.to_vec(),
            Vec::new(),
        ] {
            let mut step = step_for(KitFileSource::new("notes.txt", bytes), &dir);
            assert!(matches!(step.phase, Phase::Refused(Refusal::NotAKit)));
            let mut ctx = context(&dir);
            assert!(!step.apply(&mut ctx));
            assert_untouched(&ctx);
        }
        assert_nothing_on_disk(&dir);

        // From disk, the same answer.
        let path = dir.0.join("notes.txt");
        std::fs::write(&path, b"not a kit").unwrap();
        assert_eq!(
            KitFileSource::read(&path).err(),
            Some(KitFileError::NotAKitFile)
        );
        assert_eq!(
            KitFileSource::read(&dir.0.join("missing.cubekit")).err(),
            Some(KitFileError::NotAKitFile)
        );
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn a_kit_from_a_newer_version_restores_nothing() {
        let dir = TempDir::new("newer");
        let mut file = kit_json(here(), true);
        file["version"] = (kit_file::KIT_FILE_VERSION + 1).into();
        let kit = KitFileSource::new("kit.cubekit", serde_json::to_vec(&file).unwrap());
        let mut step = step_for(kit, &dir);
        assert!(matches!(step.phase, Phase::Refused(Refusal::Newer)));
        let mut ctx = context(&dir);
        assert!(!step.apply(&mut ctx));
        assert_untouched(&ctx);
        assert_nothing_on_disk(&dir);
    }

    /// A full plan: a kit whose Cube is new here is refused once it opens,
    /// in Create's words, and nothing is written; one whose Cube is already
    /// here still reaches "already on this device". Cubes another Connect
    /// account owns are not counted, as the Launcher does not count them.
    #[tokio::test]
    async fn a_new_cube_past_the_plan_limit_is_refused_after_the_kit_opens() {
        use crate::app::settings::global::AccountTier;
        let full = KitFileCubeLimit {
            limit: 1,
            remote_ids: Vec::new(),
            tier: AccountTier::Free,
            signed_in: true,
            user_id: Some(7),
        };
        let mine = |id: &str| {
            let mut cube =
                settings::CubeSettings::new_with_raw_id(id.to_string(), id.to_string(), CHAIN);
            cube.connect_owner = Some(settings::ConnectOwner {
                user_id: 7,
                email: "founder@example.com".to_string(),
            });
            cube
        };
        let theirs = |id: &str| {
            let mut cube =
                settings::CubeSettings::new_with_raw_id(id.to_string(), id.to_string(), CHAIN);
            cube.connect_owner = Some(settings::ConnectOwner {
                user_id: 99,
                email: "someone@example.com".to_string(),
            });
            cube
        };
        async fn with_cubes(dir: &TempDir, cubes: Vec<settings::CubeSettings>) -> Vec<u8> {
            let network_dir = dir.network_dir();
            network_dir.init().unwrap();
            settings::update_settings_file(&network_dir, |mut settings| {
                settings.cubes.extend(cubes.iter().cloned());
                Some(settings)
            })
            .await
            .unwrap();
            std::fs::read(network_dir.path().join(settings::SETTINGS_FILE_NAME)).unwrap()
        }

        // Full with one of this account's Cubes: the kit's new Cube is refused.
        let dir = TempDir::new("at-limit");
        let before = with_cubes(&dir, vec![mine("other-cube")]).await;
        let mut step = RecoveryKitFileRestoreStep::new(
            kit_source(here(), true),
            CHAIN,
            dir.network_dir(),
            full.clone(),
        );
        open_with(&mut step, password().as_str());
        let Phase::Refused(Refusal::AtLimit(why)) = &step.phase else {
            panic!("refused at the limit");
        };
        assert!(why.starts_with("Cube limit reached."), "{}", why);
        assert_eq!(Refusal::AtLimit(why.clone()).message(CHAIN), *why);
        assert!(step.password.is_empty());
        let mut ctx = context(&dir);
        assert!(!step.apply(&mut ctx));
        assert_untouched(&ctx);
        let settings_path = dir.network_dir().path().join(settings::SETTINGS_FILE_NAME);
        assert_eq!(
            std::fs::read(&settings_path).unwrap(),
            before,
            "nothing written"
        );

        // Full, but the kit's Cube is the one already here.
        let dir = TempDir::new("at-limit-exists");
        let _ = with_cubes(&dir, vec![mine(CUBE_UUID)]).await;
        let mut step = RecoveryKitFileRestoreStep::new(
            kit_source(here(), true),
            CHAIN,
            dir.network_dir(),
            full.clone(),
        );
        open_with(&mut step, password().as_str());
        assert!(
            matches!(&step.phase, Phase::Exists(ExistingCube { id, .. }) if id == CUBE_UUID),
            "already here wins over the limit"
        );

        // Another account's Cube does not fill this account's plan.
        let dir = TempDir::new("at-limit-hidden");
        let _ = with_cubes(&dir, vec![theirs("their-cube")]).await;
        let mut step = RecoveryKitFileRestoreStep::new(
            kit_source(here(), true),
            CHAIN,
            dir.network_dir(),
            full.clone(),
        );
        open_with(&mut step, password().as_str());
        assert!(matches!(step.phase, Phase::Ready { .. }));

        // The kit's own Cube, listed on Connect but not on this device, is
        // not counted against it: restoring it adds no Cube (a new device,
        // Free, its one Cube on Connect).
        let dir = TempDir::new("at-limit-own-connect-cube");
        let mut own = full.clone();
        own.remote_ids = vec![CUBE_UUID.to_string()];
        let mut step = RecoveryKitFileRestoreStep::new(
            kit_source(here(), true),
            CHAIN,
            dir.network_dir(),
            own,
        );
        open_with(&mut step, password().as_str());
        assert!(
            matches!(step.phase, Phase::Ready { .. }),
            "its own Cube adds nothing"
        );

        // A Connect Cube another window restored since (on disk now, still
        // in the list the Launcher passed) is counted once, not twice.
        let dir = TempDir::new("at-limit-restored-elsewhere");
        let _ = with_cubes(&dir, vec![mine("restored-elsewhere")]).await;
        let mut two = full.clone();
        two.limit = 2;
        two.remote_ids = vec!["restored-elsewhere".to_string()];
        let mut step = RecoveryKitFileRestoreStep::new(
            kit_source(here(), true),
            CHAIN,
            dir.network_dir(),
            two,
        );
        open_with(&mut step, password().as_str());
        assert!(matches!(step.phase, Phase::Ready { .. }), "counted once");

        // Another Connect-only Cube counts toward it.
        let dir = TempDir::new("at-limit-remote");
        let mut remote_full = full.clone();
        remote_full.remote_ids = vec!["connect-only-cube".to_string()];
        let mut step = RecoveryKitFileRestoreStep::new(
            kit_source(here(), true),
            CHAIN,
            dir.network_dir(),
            remote_full,
        );
        open_with(&mut step, password().as_str());
        assert!(matches!(step.phase, Phase::Refused(Refusal::AtLimit(_))));
    }

    #[tokio::test]
    async fn a_cube_already_on_this_device_is_not_restored_over() {
        let dir = TempDir::new("exists");
        let network_dir = dir.network_dir();
        network_dir.init().unwrap();
        let cube = settings::CubeSettings::new_with_raw_id(
            CUBE_UUID.to_string(),
            "My Cube".to_string(),
            CHAIN,
        );
        settings::update_settings_file(&network_dir, |mut settings| {
            settings.cubes.push(cube.clone());
            Some(settings)
        })
        .await
        .unwrap();
        let settings_path = network_dir.path().join(settings::SETTINGS_FILE_NAME);
        let before = std::fs::read(&settings_path).unwrap();

        let mut step = step_for(kit_source(here(), true), &dir);
        open_with(&mut step, password().as_str());
        // Named as this device names it.
        assert!(matches!(
            &step.phase,
            Phase::Exists(ExistingCube { id, name }) if id == CUBE_UUID && name == "My Cube"
        ));
        assert!(step.password.is_empty());
        let mut ctx = context(&dir);
        assert!(!step.apply(&mut ctx));
        assert_untouched(&ctx);
        assert_eq!(std::fs::read(&settings_path).unwrap(), before);

        // Another Cube on this device does not stand in for the kit's.
        let other = TempDir::new("exists-other");
        let other_dir = other.network_dir();
        other_dir.init().unwrap();
        let unrelated = settings::CubeSettings::new_with_raw_id(
            "another-cube".to_string(),
            "Other".to_string(),
            CHAIN,
        );
        settings::update_settings_file(&other_dir, |mut settings| {
            settings.cubes.push(unrelated.clone());
            Some(settings)
        })
        .await
        .unwrap();
        let mut step = step_for(kit_source(here(), true), &other);
        open_with(&mut step, password().as_str());
        assert!(matches!(step.phase, Phase::Ready { .. }));
    }

    /// The master fingerprint of the kits' phrase, as a Cube's settings
    /// record it.
    fn kit_seed_fingerprint() -> coincube_core::miniscript::bitcoin::bip32::Fingerprint {
        crate::signer::Signer::new(
            coincube_core::signer::MasterSigner::from_str(CHAIN.bitcoin_network(), PHRASE).unwrap(),
        )
        .fingerprint()
    }

    /// Records `cubes` as this device's Cubes on the test network.
    async fn record_cubes(dir: &TempDir, cubes: Vec<settings::CubeSettings>) -> Vec<u8> {
        let network_dir = dir.network_dir();
        network_dir.init().unwrap();
        settings::update_settings_file(&network_dir, |mut settings| {
            settings.cubes.extend(cubes.clone());
            Some(settings)
        })
        .await
        .unwrap();
        std::fs::read(network_dir.path().join(settings::SETTINGS_FILE_NAME)).unwrap()
    }

    #[tokio::test]
    async fn a_cube_made_from_the_same_seed_under_another_id_is_not_restored_over() {
        // A second Cube from one seed cannot install: the seed file is named
        // for the seed. The kit's Cube id is not on this device, but its
        // seed is, in the Cube named "Imported earlier".
        let dir = TempDir::new("same-seed");
        let before = record_cubes(
            &dir,
            vec![
                settings::CubeSettings::new_with_raw_id(
                    "an-unrelated-cube".to_string(),
                    "Unrelated".to_string(),
                    CHAIN,
                )
                .with_master_signer([9, 9, 9, 9].into()),
                settings::CubeSettings::new_with_raw_id(
                    "another-id-same-seed".to_string(),
                    "Imported earlier".to_string(),
                    CHAIN,
                )
                .with_master_signer(kit_seed_fingerprint()),
            ],
        )
        .await;

        for full in [true, false] {
            let mut step = step_for(kit_source(here(), full), &dir);
            open_with(&mut step, password().as_str());
            assert!(
                matches!(
                    &step.phase,
                    Phase::Exists(ExistingCube { id, name })
                        if id == "another-id-same-seed" && name == "Imported earlier"
                ),
                "full: {}",
                full
            );
            let mut ctx = context(&dir);
            assert!(!step.apply(&mut ctx));
            assert_untouched(&ctx);
        }
        let settings_path = dir.network_dir().path().join(settings::SETTINGS_FILE_NAME);
        assert_eq!(std::fs::read(settings_path).unwrap(), before);

        // Cubes from other seeds, and a Cube whose seed was never recorded,
        // do not stand in for the kit's.
        let other = TempDir::new("other-seeds");
        record_cubes(
            &other,
            vec![
                settings::CubeSettings::new_with_raw_id(
                    "an-unrelated-cube".to_string(),
                    "Unrelated".to_string(),
                    CHAIN,
                )
                .with_master_signer([9, 9, 9, 9].into()),
                settings::CubeSettings::new_with_raw_id(
                    "no-fingerprint".to_string(),
                    "Legacy".to_string(),
                    CHAIN,
                ),
            ],
        )
        .await;
        let mut step = step_for(kit_source(here(), true), &other);
        open_with(&mut step, password().as_str());
        assert!(matches!(step.phase, Phase::Ready { .. }));
    }

    #[tokio::test]
    async fn a_cube_list_that_cannot_be_read_restores_nothing() {
        // Whether the kit's Cube is already here is not known, so the
        // restore stops rather than risk writing over it.
        let dir = TempDir::new("unreadable");
        let network_dir = dir.network_dir();
        network_dir.init().unwrap();
        let settings_path = network_dir.path().join(settings::SETTINGS_FILE_NAME);
        std::fs::write(&settings_path, b"{ this is not settings").unwrap();

        assert_eq!(
            open_kit(&kit_source(here(), true), &password(), CHAIN, &network_dir).err(),
            Some(OpenError::CubesUnreadable)
        );
        let mut step = step_for(kit_source(here(), true), &dir);
        open_with(&mut step, password().as_str());
        assert!(matches!(
            step.phase,
            Phase::Refused(Refusal::CubesUnreadable)
        ));
        assert!(step.password.is_empty());
        let mut ctx = context(&dir);
        assert!(!step.apply(&mut ctx));
        assert_untouched(&ctx);
        assert_eq!(
            std::fs::read(&settings_path).unwrap(),
            b"{ this is not settings"
        );
    }

    /// Presses Restore with `typed` and returns the attempt it started.
    fn submit(step: &mut RecoveryKitFileRestoreStep, typed: &str) -> u64 {
        let mut hws = hardware_wallets();
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitFileRestore(RecoveryKitFileRestoreMsg::PasswordEdited(
                Zeroizing::new(typed.to_string()),
            )),
        );
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitFileRestore(RecoveryKitFileRestoreMsg::SubmitPassword),
        );
        assert!(matches!(step.phase, Phase::Decrypting));
        step.attempt.expect("an attempt in flight")
    }

    fn deliver(
        step: &mut RecoveryKitFileRestoreStep,
        attempt: u64,
        result: Result<OpenedKit, OpenError>,
    ) {
        let _ = step.update(
            &mut hardware_wallets(),
            Message::RecoveryKitFileRestore(RecoveryKitFileRestoreMsg::Opened { attempt, result }),
        );
    }

    #[tokio::test]
    async fn another_attempts_result_opens_nothing() {
        // The GUI hands an installer message to whichever installer is
        // current. Kit A is opening when the user leaves for kit B, a
        // partial kit, and starts opening that: A's result arrives at B.
        let dir = TempDir::new("stale");
        let mut a = step_for(kit_source(here(), true), &dir);
        let mut b = step_for(kit_source(here(), false), &dir);
        let a_attempt = submit(&mut a, password().as_str());
        let b_attempt = submit(&mut b, "not b's password");
        assert_ne!(a_attempt, b_attempt, "attempts are named across steps");

        let from_a = open_kit(&a.kit, &password(), CHAIN, &a.network_dir);
        assert!(from_a.is_ok());
        deliver(&mut b, a_attempt, from_a.clone());
        assert!(
            matches!(b.phase, Phase::Decrypting),
            "kit A's result must not open kit B's step"
        );
        let mut ctx = context(&dir);
        assert!(!b.apply(&mut ctx));
        assert_untouched(&ctx);

        // B's own answer still lands: its password was wrong.
        deliver(
            &mut b,
            b_attempt,
            Err(OpenError::Kit(KitFileError::BadPasswordOrCorrupt)),
        );
        assert!(matches!(b.phase, Phase::Password { failed: true }));
        // And nothing answers it twice, or outside an attempt.
        deliver(&mut b, b_attempt, from_a.clone());
        deliver(&mut b, a_attempt, from_a.clone());
        assert!(matches!(b.phase, Phase::Password { failed: true }));

        // An earlier attempt on the same step is stale too.
        let first = submit(&mut a, "first try");
        deliver(
            &mut a,
            first,
            Err(OpenError::Kit(KitFileError::BadPasswordOrCorrupt)),
        );
        let second = submit(&mut a, password().as_str());
        deliver(
            &mut a,
            first,
            Err(OpenError::Kit(KitFileError::BadPasswordOrCorrupt)),
        );
        assert!(matches!(a.phase, Phase::Decrypting));
        deliver(&mut a, second, from_a);
        assert!(matches!(a.phase, Phase::Ready { .. }));
    }

    #[test]
    fn a_file_over_the_size_cap_is_refused_from_its_size_alone() {
        let dir = TempDir::new("oversize");
        let path = dir.0.join("huge.cubekit");
        // Sparse: a length with nothing written, so the test stays cheap
        // and a reader that ignored the size would still see the bytes.
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_KIT_FILE_BYTES as u64 + 1).unwrap();
        drop(file);
        assert_eq!(
            KitFileSource::read(&path).err(),
            Some(KitFileError::NotAKitFile)
        );
        // A directory is not a file to read either.
        assert_eq!(
            KitFileSource::read(&dir.0).err(),
            Some(KitFileError::NotAKitFile)
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_kit_read_from_disk_carries_its_name_and_header() {
        let dir = TempDir::new("read");
        let path = dir.0.join("Family Cube Recovery Kit 2026-12-02.cubekit");
        std::fs::write(&path, serde_json::to_vec(&kit_json(here(), true)).unwrap()).unwrap();
        let (kit, header) = KitFileSource::read(&path).unwrap();
        assert_eq!(kit.name(), "Family Cube Recovery Kit 2026-12-02.cubekit");
        assert_eq!(header.network, here());
        assert!(header.includes_wallet_descriptor);
        assert_eq!(kit.header().unwrap(), header);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn an_imported_wallet_kit_brings_back_the_cube_alone() {
        // Its wallet restore scans through Connect. The file path never
        // calls Connect, so the wallet part is left out, not half restored.
        let dir = TempDir::new("imported");
        let network_dir = CoincubeDirectory::new(dir.0.clone()).network_directory(ChainId::Bitcoin);
        let kit = imported_kit_source();
        // The header cannot say what kind of wallet the kit holds.
        assert!(kit.header().unwrap().includes_wallet_descriptor);
        let mut step =
            RecoveryKitFileRestoreStep::new(kit, ChainId::Bitcoin, network_dir, roomy_limit());
        open_with(&mut step, password().as_str());
        let Phase::Ready { wallet, .. } = &step.phase else {
            panic!("an imported wallet kit opens to Ready");
        };
        assert!(matches!(wallet, Some(RecoveredWalletBlob::Imported(_))));
        assert!(!Phase::restores_vault(wallet.as_ref()));
        // The step names the wallet it leaves out.
        assert_eq!(
            Phase::imported_wallet(wallet.as_ref()),
            Some("Existing Bitcoin")
        );
        assert_eq!(Phase::imported_wallet(None), None);

        let mut ctx = Context::new_for_chain(
            ChainId::Bitcoin,
            CoincubeDirectory::new(dir.0.clone()),
            None,
            None,
        );
        assert!(step.apply(&mut ctx));
        assert!(ctx.recovered_signer.is_some());
        assert!(ctx.restored_imported_wallet.is_none());
        assert!(!ctx.installs_vault());
        assert_eq!(ctx.cube_id.as_deref(), Some(CUBE_UUID));
    }

    #[test]
    fn nothing_the_kit_protects_reaches_a_debug_line() {
        let typed = "MapleOrbit27Canyon";
        let edited = RecoveryKitFileRestoreMsg::PasswordEdited(Zeroizing::new(typed.to_string()));
        let kit = kit_source(here(), true);
        let opened = open_kit(
            &kit,
            &password(),
            CHAIN,
            &NetworkDirectory::new(std::env::temp_dir().join("kit-file-restore-no-such-dir")),
        )
        .unwrap();
        let shown = format!(
            "{:?} {:?} {:?} {:?} {:?}",
            edited,
            RecoveryKitFileRestoreMsg::Opened {
                attempt: 1,
                result: Ok(opened.clone())
            },
            opened,
            kit,
            Message::RecoveryKitFileRestore(RecoveryKitFileRestoreMsg::Opened {
                attempt: 2,
                result: Err(OpenError::Kit(KitFileError::BadPasswordOrCorrupt))
            }),
        );
        // The message names the fixture's index, never the secret or the
        // text that holds it.
        for (index, secret) in [typed, "abandon", CUBE_UUID, CUBE_NAME, "tpubD"]
            .iter()
            .enumerate()
        {
            assert!(
                !shown.contains(secret),
                "secret #{} is in the debug output",
                index
            );
        }
        // An error names no password and nothing from the kit.
        for error in [
            KitFileError::BadPasswordOrCorrupt,
            KitFileError::Damaged,
            KitFileError::NotAKitFile,
        ] {
            let text = format!("{} {:?}", error, OpenError::Kit(error.clone()));
            assert!(!text.contains(typed) && !text.contains("abandon"));
        }
    }
}
