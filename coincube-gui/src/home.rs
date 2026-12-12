use coincube_ui::locale::copy as localized_copy;
use coincube_ui::localized_format;
use iced::{
    advanced::widget::Id,
    alignment::Horizontal,
    widget::{scrollable, Space, Stack, Toggler},
    Alignment, Length, Subscription, Task,
};

use coincube_core::{
    bip39,
    miniscript::bitcoin::{secp256k1, Network},
    seed_crypt::DeviceSecret,
};
use coincube_ui::{
    component::{button, card, notification, spinner, text::*},
    icon, theme,
    widget::{
        action::Action as FocusableAction, modal::Modal, CheckBox, Column, ColumnExt, Container,
        Element, Row,
    },
};
use coincubed::config::ConfigError;
use tokio::runtime::Handle;

use crate::chain::{ChainId, ChainIdExt};
use crate::feature_flags;
use crate::pin_input;
use crate::recover_vault::{self, RecoverVaultMessage, RecoverVaultPanel};
use crate::services::coincube::{
    vault_presence_report, CoincubeClient, CoincubeError, CubeLimitsResponse, CubeResponse,
    OwnerSelfRecoverySummary, RegisterCubeRequest, UpdateCubeRequest,
};
#[cfg(not(target_os = "macos"))]
use crate::services::passkey::CeremonyMode;
use crate::services::passkey::{self as passkey_svc, CeremonyOutcome, PasskeyCeremony};
use crate::services::unlock::{self, creation_gate};
use crate::{
    app::{
        self,
        settings::{
            self,
            global::{AccountTier, GlobalSettings},
            BitcoinImport, CubeSettings, WalletSettings,
        },
        state::{
            connect::{
                account::{RecoveryServiceTarget, RecoveryServicesState},
                ConnectAccountPanel,
            },
            settings::general,
        },
        view::{BackupWalletMessage, ConnectAccountMessage, RecoveryKitMessage},
    },
    delete::{delete_wallet, DeleteError},
    dir::{CoincubeDirectory, NetworkDirectory},
    installer::UserFlow,
};
use coincube_core::signer::{MasterSigner, MASTER_SEED_LABEL};

mod creation_kit;
pub(crate) mod kit_step;
mod launcher_activity;
#[cfg(test)]
pub(crate) mod launcher_capture;
mod launcher_catalog;
mod launcher_chrome;
/// The network names the Launcher uses, for the kit file restore's limit copy.
pub(crate) use launcher_chrome::network_name as launcher_network_name;
pub(crate) mod launcher_coin;
mod launcher_gpu;
pub(crate) mod launcher_opening;
pub(crate) mod launcher_presenter;
pub(crate) mod launcher_scene;
mod remote_catalog;
pub(crate) mod restore_frame;
mod restore_hub;
mod restore_kit_file;
#[cfg(all(feature = "integration-tests", target_os = "macos"))]
pub(crate) const QA_RESTORE_KIT_FILE_CHOOSE_ID: &str = restore_kit_file::CHOOSE_ID;
pub(crate) use launcher_catalog::LauncherSceneContext;
pub use restore_kit_file::KitFileMessage;
#[cfg(feature = "integration-tests")]
pub mod integration;

/// The firmware advisory whose one-time incident notice this install still
/// owes the user, if any.
///
/// One notice per advisory id, recorded in the app-wide global settings. If
/// the settings file can't be read the notice shows: a security notice seen
/// twice costs a click, one never seen costs the whole point of shipping it.
fn pending_advisory_notice(
    datadir_path: &CoincubeDirectory,
) -> Option<&'static crate::hw_advisory::Advisory> {
    let path = GlobalSettings::path(datadir_path);
    crate::hw_advisory::ADVISORIES
        .iter()
        .find(|advisory| !GlobalSettings::advisory_notice_seen(&path, advisory.id))
}

const NETWORKS: [ChainId; 5] = ChainId::LAUNCHER;

/// A pre-unlock catalog action names the persisted Cube, never its position
/// in a list that a background refresh may have reordered.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CubeCatalogKey {
    pub chain: ChainId,
    pub cube_id: String,
}

fn catalog_display_name(name: &str) -> String {
    crate::cube_display::name(name)
}

/// Connect registration and remote-Cube matching must inspect every chain's
/// settings directory, including BTCB2. `NETWORKS` is only the baseline
/// launcher selector and intentionally excludes the two fork identities.
fn locally_stored_cubes(datadir: &CoincubeDirectory) -> Vec<CubeSettings> {
    let cubes: Vec<CubeSettings> = ChainId::ALL
        .iter()
        .flat_map(|chain| {
            settings::Settings::from_file(&datadir.network_directory(*chain))
                .map(|settings| settings.cubes)
                .unwrap_or_default()
        })
        .collect();
    crate::services::duress::decoy::filter_visible_cubes(datadir.path(), cubes)
}

#[derive(Debug, Clone)]
pub enum RecoveryServiceDestination {
    Local(ChainId, CubeSettings, app::Config),
    Remote(ChainId),
}

/// The Account row is only a selector. Resolve its server ID and network
/// against a fresh authenticated response, then match the resulting UUID in
/// that chain's local settings before admitting the ordinary unlock path.
fn resolve_recovery_service_destination(
    datadir: &CoincubeDirectory,
    target: &RecoveryServiceTarget,
    cubes: &[CubeResponse],
) -> Result<RecoveryServiceDestination, String> {
    let chain = ChainId::from_api_str(&target.network)
        .ok_or_else(|| "Unsupported Connect Cube network".to_string())?;
    let mut matches = cubes
        .iter()
        .filter(|cube| cube.id == target.cube_id && cube.network == target.network);
    let server_cube = matches
        .next()
        .ok_or_else(|| "Connect Cube no longer belongs to this account".to_string())?;
    if matches.next().is_some() || server_cube.uuid.trim().is_empty() {
        return Err("Connect returned an ambiguous Cube identity".to_string());
    }

    let network_dir = datadir.network_directory(chain);
    let local_cubes = match settings::Settings::from_file(&network_dir) {
        Ok(settings) => settings.cubes,
        Err(settings::SettingsError::NotFound) => {
            return Ok(RecoveryServiceDestination::Remote(chain))
        }
        Err(error) => return Err(format!("Could not read local Cube settings: {error}")),
    };
    let mut local_matches = local_cubes
        .iter()
        .filter(|cube| cube.id == server_cube.uuid);
    let Some(local_cube) = local_matches.next() else {
        return Ok(RecoveryServiceDestination::Remote(chain));
    };
    if local_matches.next().is_some() || local_cube.network != chain {
        return Err("Local Cube identity does not match its chain".to_string());
    }
    let config_path = network_dir.path().join(app::config::DEFAULT_FILE_NAME);
    let config = match app::Config::from_file(&config_path) {
        Ok(config) => config,
        Err(app::config::ConfigError::NotFound) => {
            let config = app::Config::new(false);
            config.to_file(&config_path).map_err(|error| {
                format!("Could not initialize local GUI configuration: {error}")
            })?;
            config
        }
        Err(error) => return Err(format!("Could not read local GUI configuration: {error}")),
    };
    Ok(RecoveryServiceDestination::Local(
        chain,
        local_cube.clone(),
        config,
    ))
}

#[derive(Debug, Clone)]
pub enum State {
    Unchecked,
    Cubes {
        cubes: Vec<CubeSettings>,
        create_cube: bool,
        /// The chain whose directory these records were read from
        /// (`<datadir>/<source.dir_name()>/settings.json`). Carried with the
        /// list, not re-derived from a record, so that opening a Cube can
        /// check the record's own `network` against where it actually came
        /// from — a copied or edited file claiming another chain is refused
        /// instead of being trusted about its own directory.
        source: crate::chain::ChainId,
    },
    /// No Cube on this device. Carries the same `create_cube` flag as
    /// [`State::Cubes`] because this screen is not always empty: remote Cubes
    /// registered in Connect are listed here for restore, and that list needs
    /// the same "Create Cube" button → dedicated form navigation rather than a
    /// form stacked underneath it. An empty first run stays on the Launcher
    /// until creation is explicitly opened.
    NoCube {
        create_cube: bool,
    },
    RecoveryInput,
    /// The creation-time backup step, between "Create Cube" and the Cube
    /// actually existing. See [`CreationBackupStep`].
    CreationBackup(CreationBackupStep),
}

/// Where the user is inside the creation-time backup step.
///
/// # Why creation has to ask
///
/// Sealing the seed file to an OS-keystore device secret (`ENCRYPTED_V3`)
/// means a copied datadir no longer opens — see
/// [`crate::services::unlock::creation_gate`]. That removed the accidental
/// backup users used to have, so the Recovery Kit stopped being advisory. A
/// user who creates a Cube, skips the backup and loses the machine has lost
/// the funds, and no support action gets them back.
///
/// # Nothing is on disk while this runs
///
/// The seed is generated into memory only. The seed file, the settings entry
/// and the OS-keystore device secret are all written by
/// [`Home::finalize_cube_creation`] *after* this step resolves, so abandoning
/// it leaves no half-created Cube behind — see
/// `abandoning_the_backup_step_leaves_no_half_created_cube`.
///
/// The screens themselves are the Settings backup wizard's, reused verbatim
/// via [`app::view::settings::backup`]'s message-generic views, so the two
/// places a user is shown their seed phrase cannot drift apart. The Recovery
/// Kit screens come from the Settings Kit flow the same way.
///
/// # One flow, both unlock methods
///
/// PIN and passkey Cubes run the *same* step machine and get the same three
/// exits: create a Recovery Kit (where every creation starts, see
/// [`creation_kit`]), write the phrase down, or take the recorded
/// acknowledgement. That is only possible because both derive a **12-word**
/// mnemonic — `generate` and `from_prf_output` produce the same shape, so one
/// phrase screen and one 12-word restore grid serve both. Nothing here
/// branches on the unlock method except the copy that has to (a passkey Cube's
/// folder-copy warning is not the PIN one) and whether the kit can also be
/// kept on Connect, which depends on the plan and session, not on the Cube.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreationBackupStep {
    /// Intro + security warning; the bool is the "I understand" checkbox.
    Intro(bool),
    /// The seed phrase itself, in a grid.
    Phrase,
    /// Type back three of the words to prove they were written down.
    Verification {
        word_indices: [usize; 3],
        word_inputs: [String; 3],
        error: Option<String>,
    },
    /// "I'll do this later". The bool is active acceptance of
    /// [`creation_gate::BYPASS_ACKNOWLEDGEMENT`], which is what gets persisted
    /// to the Cube as a [`creation_gate::CreationBackupBypass`].
    Bypass { acknowledged: bool },

    /// The backup hub: Seed phrase and Recovery Kit, either or both. Each
    /// method's screens return here when they finish, and Continue writes the
    /// Cube with whatever evidence was collected. The entry point for every
    /// Cube, whichever unlock method it uses.
    Choice,
    /// "Create your Recovery Kit": every creation starts here. Its progress
    /// lives on [`Home`] (`creation_kit` and the password fields) rather than
    /// in the variant, because this enum is `Clone + PartialEq + Eq` and a
    /// password has no business being either. See [`creation_kit`].
    Kit(creation_kit::KitStep),
}

/// A passkey credential that has been registered but whose Cube has **not** been
/// written to disk yet.
///
/// Passkey creation used to persist the Cube the instant the ceremony returned,
/// which meant it never passed through the creation-backup step and reached
/// `settings.json` with `creation_backup_required = false` — the shape
/// [`creation_gate::evaluate_for_cube`] reads as "predates the gate" and waves
/// through. A user could fund a Cube whose only recovery was the credential
/// itself, without ever being shown the acknowledgement, let alone accepting it.
///
/// So the registration result is parked here instead, and the Cube is written
/// only by [`Home::finalize_passkey_cube_creation`] once the step resolves.
/// Abandoning leaves nothing behind — the credential exists in the platform
/// authenticator, which is inert without a Cube that references it.
///
/// # What is *not* kept here
///
/// Neither the PRF output nor the derived signer: the fingerprint is taken at
/// ceremony time and both are dropped before this struct is built. A passkey
/// Cube stores no seed either — it re-derives from the credential on every
/// open.
///
/// The derived *phrase* is a different matter, and is not kept in this struct
/// but does outlive the ceremony. `passkey_registration_succeeded` puts it in
/// `creation_backup_words` under `Zeroizing`, where it stays until the backup
/// step ends and `scrub_creation_seed` clears each word. That is deliberate:
/// the Recovery Kit branch has to encrypt the seed, and the PRF output is
/// reachable at the ceremony and nowhere afterwards without a second Touch ID
/// prompt. It is the same bargain, the same field and the same scrub the PIN
/// path already uses.
#[derive(Debug, Clone)]
struct PendingPasskeyCube {
    /// Base64 WebAuthn credential id, as persisted in `PasskeyMetadata`.
    credential_id: String,
    /// Fingerprint of the master signer this credential derives.
    master_fingerprint: coincube_core::miniscript::bitcoin::bip32::Fingerprint,
}

fn bip39_suggestions(prefix: &str, limit: usize) -> Vec<String> {
    if prefix.is_empty() || limit == 0 {
        return Vec::new();
    }

    bip39::Language::English
        .words_by_prefix(&prefix.to_lowercase())
        .iter()
        .take(limit)
        .map(|word| (*word).to_string())
        .collect()
}

/// A cube that exists on the Connect server but has no local data on this machine.
#[derive(Debug, Clone)]
pub struct RemoteCube {
    /// Numeric Connect cube id — needed to launch the phone (owner-keychain)
    /// restore flow, which keys off the id rather than the uuid.
    pub id: u64,
    pub uuid: String,
    pub name: String,
    pub network: String, // API string: "mainnet", "testnet", etc.
    /// Whether the server holds a Cube Recovery Kit for this cube.
    pub has_recovery_kit: bool,
    /// Whether that kit carries the encrypted seed half — the piece a
    /// full restore needs. Password recovery is offered only when this is
    /// `true` (kit present *and* the seed inside it).
    pub has_encrypted_seed: bool,
    /// The Recovery Kit status probe for this Cube failed with a transport
    /// or server error, so `has_encrypted_seed` and the phone fields are not
    /// known (they read `false`). A NotFound is an answer, "no kit", and
    /// leaves this `false`.
    pub status_probe_failed: bool,
    /// Whether an owner-keychain ("phone") envelope set has been sealed and
    /// uploaded for this cube — the signal that passwordless phone recovery
    /// is available. Derived from `/recovery-kit/status`'s `ownerSelf` block.
    pub phone_recoverable: bool,
    /// Whether the phone envelope set includes the seed (Full Cube) vs only
    /// the descriptor (Vault-only). Drives the restore scope + label.
    pub phone_full_cube: bool,
    /// The Connect-blinding public key registered for this Cube, derived
    /// from its seed. A recovery phrase typed for this Cube must derive the
    /// same key before the import takes the Cube's identity.
    pub encryption_pubkey: Option<String>,
    /// Whether Connect reports a Vault on this Cube; `None` when no device
    /// has reported it, or the API predates the field.
    pub has_vault: Option<bool>,
    /// The Cube's ring-mark variation as Connect keeps it; 0 when the API
    /// predates the field. Drawn in the muted colour inside the dashed
    /// treatment, since the Cube lives on another computer.
    pub mark_variation: u32,
    /// The Cube's mark style as Connect keeps it (master plan D8); 0, Rings,
    /// when the API predates the field.
    pub mark_style: u8,
}

impl RemoteCube {
    /// The seed this Cube's ring mark is drawn from: its UUID and the
    /// variation Connect keeps. `None` when the UUID is malformed.
    pub fn mark_seed(&self) -> Option<String> {
        coincube_ui::component::ring_mark::seed(&self.uuid, self.mark_variation)
    }

    /// The style this Cube's mark is drawn in; Rings for a number this
    /// build does not know.
    pub fn cube_mark_style(&self) -> coincube_ui::component::cube_mark::CubeMarkStyle {
        coincube_ui::component::cube_mark::CubeMarkStyle::from_u8(self.mark_style)
    }
}

/// Whether the motion preference saved under `root`, against the system's,
/// reduces motion: the opening that follows an unlock then holds still.
pub(crate) fn motion_reduced(root: &CoincubeDirectory, system: Option<bool>) -> bool {
    use crate::app::settings::global::GlobalSettings;
    GlobalSettings::load_preferences(&GlobalSettings::path(root))
        .unwrap_or_default()
        .resolve(None, system)
        .reduce_motion
}

/// Which step of the 2-step recovery-phrase restore flow is active.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum RecoveryStep {
    /// Step 1: Enter and validate the 12-word recovery phrase before setting a PIN.
    #[default]
    Phrase,
    /// Step 2: Name the Cube and set a 4-digit PIN to encrypt it on this device.
    Secure,
}

/// A ghost the recovery-phrase import is restoring: Connect's record of the
/// Cube the user picked on the floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GhostImport {
    pub uuid: String,
    pub name: String,
    pub encryption_pubkey: Option<String>,
    /// The chain Connect registered the Cube on. Test networks share a coin
    /// type, so the key alone cannot tell them apart.
    pub network: ChainId,
    /// The Connect account whose list held the ghost.
    pub account: Option<u32>,
}

/// Whether a parsed recovery phrase may take a ghost's identity: only when
/// Connect registered a seed-derived key for it and the phrase derives the
/// same one. Without a registered key nothing proves the phrase is this
/// Cube's, so the import makes a new Cube instead (`Ok(None)`).
pub(crate) fn ghost_import_identity(
    ghost: &GhostImport,
    network: ChainId,
    mnemonic: &bip39::Mnemonic,
) -> Result<Option<uuid::Uuid>, String> {
    if network != ghost.network {
        return Err(format!(
            "{} is registered on {}. Switch back to {} to restore it, or cancel.",
            catalog_display_name(&ghost.name),
            ghost.network.label(),
            ghost.network.label()
        ));
    }
    let Some(registered) = ghost.encryption_pubkey.as_deref() else {
        return Ok(None);
    };
    let signer = MasterSigner::from_mnemonic(network.bitcoin_network(), mnemonic.clone())
        .map_err(|e| format!("Failed to restore from mnemonic: {}", e))?;
    let derived = crate::services::connect::crypto::CubeEncryptionKey::derive(
        &signer,
        network.bitcoin_network(),
    )
    .public_key_hex();
    if !derived.eq_ignore_ascii_case(registered) {
        return Err(coincube_ui::localized_format!(
            "This recovery phrase doesn't belong to {}. Check the words, or create a new Cube from them.",
            "Esta frase de recuperación no pertenece a {}. Revisa las palabras o crea un Cube nuevo con ellas.",
            catalog_display_name(&ghost.name)
        ));
    }
    uuid::Uuid::parse_str(&ghost.uuid)
        .map(Some)
        .map_err(|_| "This Cube's Connect record has no usable ID.".to_string())
}

/// Context stashed for firing a remote cube update after local rename succeeds.
struct PendingRemoteRename {
    cube_id: String,
    cube_network: crate::chain::ChainId,
    new_name: String,
}

struct NativeReturn {
    chain: ChainId,
    notice: String,
}

pub struct Home {
    global_blake2b_enabled: bool,
    global_feature_request: u64,
    state: State,
    displayed_networks: Vec<ChainId>,
    /// The Cubes of every other listed network, read-only, so the Launcher
    /// can show and filter all networks at once (P-Launcher's All / Live /
    /// Test / Network filters). Display only: acting on one of these Cubes
    /// first makes its network current, and the checked `state` takes over.
    network_catalog: Vec<(ChainId, Vec<CubeSettings>)>,
    /// The networks `network_catalog` was last asked to load.
    network_catalog_requested: Vec<ChainId>,
    /// Each load claims a generation; an older read is dropped on arrival.
    network_catalog_generation: u64,
    /// Networks whose last read failed. Their previous list, if any, stays.
    network_catalog_unread: Vec<ChainId>,
    network: ChainId,
    pub datadir_path: CoincubeDirectory,
    error: Option<String>,
    /// True when the latest datadir probe returned an error while still
    /// [`State::Unchecked`], so the loading screen shows the error and a Retry
    /// control instead of spinning indefinitely.
    check_failed: bool,
    /// A locked native refusal survives asynchronous launcher reconciliation
    /// until the user explicitly returns to the ordinary Cube list.
    native_return: Option<NativeReturn>,
    delete_cube_modal: Option<DeleteCubeModal>,
    create_cube_name: coincube_ui::component::form::Value<String>,
    create_cube_pin: pin_input::PinInput,
    create_cube_pin_confirm: pin_input::PinInput,
    /// Presentation only: the Create sheet's network menu is open. No seed,
    /// unlock or persistence decision depends on this flag.
    create_network_menu: bool,
    /// Keep the Create form open when its network picker triggers a datadir
    /// probe. The probe replaces `State`, including its navigation flag.
    create_network_selection_pending: bool,
    /// A stable operation identity selected before Cube creation. It is
    /// persisted with the Cube only after the normal backup gate succeeds.
    pending_bitcoin_import: Option<Box<BitcoinImport>>,
    /// Import or restore shows its Overview (P-Restore's hub) rather than a
    /// path. Presentation only: it holds no wallet material.
    restore_hub: bool,
    /// Import or restore shows its Recover with phone path.
    restore_phone: bool,
    /// Import or restore shows the heir "Recover a Vault" discovery surface.
    restore_recover_vault: bool,
    /// The Overview's Advanced restore section is open. Presentation only.
    restore_advanced: bool,
    /// Import or restore shows its kit file path's file step. It holds a
    /// picked kit file, still encrypted, and never a password.
    restore_kit_file: Option<restore_kit_file::KitFilePick>,
    /// Recover with phone's Cube step lists every network's Cubes, not
    /// only the current network's.
    restore_all_networks: bool,
    /// The Import or restore path to open once the Cube list is checked:
    /// the installer's restore left for it from its path list.
    pending_restore_destination: Option<crate::installer::RestoreDestination>,
    /// Opens a newly created Cube through the ordinary unlock path after the
    /// settings reload makes its row available, so the Cube's own screens
    /// (Create Vault, or an import's descriptor steps) come next.
    open_created_cube: Option<String>,
    /// A Cube whose unfinished import asked to delete it. Its delete
    /// confirmation opens once the checked list has its row.
    delete_after_check: Option<String>,
    /// A newly created Cube whose Connect registration is still in flight.
    /// It opens once the result lands: leaving Home first would drop that
    /// result, and the Cube would never be marked synced.
    open_after_registration: Option<String>,
    creating_cube: bool,
    /// UUID pre-generated on the first creation attempt and reused on retries
    /// so that each logical cube has a stable client-side identifier.
    pending_cube_id: Option<uuid::Uuid>,
    /// The ghost a recovery-phrase import was started from, if any.
    ghost_import: Option<GhostImport>,
    /// True only after Step 1 verified the recovery phrase against the ghost's
    /// registered `encryption_pubkey` (`ghost_import_identity` returned `Ok(Some(_))`).
    /// When `false`, Connect has no registered key on file for this ghost, so
    /// submit will restore as a new Cube rather than reclaiming the registration.
    ghost_phrase_matched: bool,
    /// A ghost import's write in flight: the reclaimed ID and the account
    /// it was listed under.
    ghost_claim: Option<(String, Option<u32>)>,
    /// True while leaving local phrase restore left an interim `State::NoCube`
    /// awaiting `reload()`'s datadir probe. Until that probe settles, this
    /// device's local Cube count for `self.network` is unknown (not zero), and
    /// slot-consuming creation stays blocked.
    local_count_pending: bool,
    /// True when the pending local-Cube reload above failed, so the Create
    /// footer offers Retry alongside the error.
    local_count_reload_failed: bool,
    recovery_words: Box<[zeroize::Zeroizing<String>; 12]>,
    recovery_active_index: Option<usize>,
    /// Which step of the 2-step recovery-phrase restore flow is showing:
    /// verify the 12 words first, then set Cube name and local PIN.
    recovery_step: RecoveryStep,
    /// The recovery form was opened by Import or restore's "Restore from
    /// recovery phrase" path (CDSK-5): a new local seed Cube, with no ghost
    /// and no Connect claim. Cleared when the form is left or the Cube lands.
    local_restore: bool,
    /// The local restore form's inline phrase error (checksum or unknown
    /// word), shown under the word grid, and the word it names, if any.
    restore_phrase_error: Option<Box<(String, Option<usize>)>>,
    /// This device's Cubes on the local restore's network, as the launcher
    /// counts them, for the plan's Cube limit. Taken from the checked list
    /// when the form opens and from each datadir probe while it is open;
    /// `None` until the network the header retargeted the form to has been
    /// read. The form replaces the checked list, so without this the count
    /// there would read as empty and a full plan could be exceeded.
    local_restore_ids: Option<(ChainId, Vec<String>)>,
    /// The Cube on this device made from the phrase the local restore was
    /// given, found on submit (its id, its name). Nothing is written while
    /// it is set; the form offers to open that Cube instead. Boxed: the
    /// tab's state has a stack budget (`tab_state_stays_within_debug_stack_budget`).
    restore_existing: Option<Box<(String, String, bool)>>,
    /// The seed phrase of the Cube currently being created, held in memory
    /// only for the duration of [`State::CreationBackup`]. `Zeroizing` because
    /// this is the whole wallet; cleared on every exit from the step —
    /// completion, bypass, abandonment and failure alike.
    creation_backup_words: Option<zeroize::Zeroizing<Vec<String>>>,
    /// The Cube list parked while [`State::CreationBackup`] owns the screen,
    /// so cancelling puts the user back where they were. Empty at every other
    /// time. Not secret — these entries are already in `settings.json`.
    creation_backup_cubes: Vec<CubeSettings>,
    developer_mode: bool,
    /// Connect account tier — controls how many Cubes can be created per network.
    account_tier: AccountTier,
    /// Account-level Connect panel (login, plan, security, etc.)
    pub connect_account: ConnectAccountPanel,
    /// Reject older Account-row lookups after a newer selection.
    recovery_open_request: u64,
    /// Heir "Recover a Vault" discovery surface state (COIN-377 / PR 1).
    pub recover_vault: RecoverVaultPanel,
    /// Current theme mode (dark/light) — used for theme-aware rendering
    pub theme_mode: coincube_ui::theme::palette::ThemeMode,
    /// App preferences is open over this Launcher; its top-bar entry shows
    /// the current state (`.tbtn.on`). Set by the GUI that owns the sheet.
    pub(crate) app_preferences_open: bool,
    /// The effective reduce-motion preference: the Connect light holds steady.
    pub(crate) reduce_motion: bool,
    /// The pulsing Connect light's dim phase.
    pub(crate) connect_light_dim: bool,
    /// Last native accessibility observation; motion follows the OS.
    system_reduces_motion: Option<bool>,
    /// Whether the user has chosen to create a passkey-derived Cube (no PIN).
    passkey_mode: bool,
    /// A registered passkey credential awaiting the creation-backup step. See
    /// [`PendingPasskeyCube`]. `Some` only while `State::CreationBackup` is on
    /// screen for a passkey Cube, and it is what tells that step — and the
    /// finalizer — which of the two creation paths it is resolving.
    pending_passkey_cube: Option<PendingPasskeyCube>,
    /// Recovery password for a Kit being created during Cube creation, and its
    /// confirmation. Held here rather than in [`CreationBackupStep`] so the
    /// step stays `Clone + Eq`, and in `Zeroizing` so the password is wiped
    /// when the step ends. Cleared by [`Home::scrub_creation_kit`].
    creation_kit_password: zeroize::Zeroizing<String>,
    creation_kit_confirm: zeroize::Zeroizing<String>,
    /// Active acceptance of "I've written this password down" — the same gate
    /// the Settings Kit flow applies.
    creation_kit_acknowledged: bool,
    /// The backup hub's progress: the seed phrase was written down and its
    /// challenge words typed back. Either this or a Kit lets Continue finish
    /// creation; both are recorded on the Cube when both are done.
    creation_seed_confirmed: bool,
    /// The Kit made during this creation, held until Continue writes the Cube
    /// with it. Paired with the account that registered it, captured before
    /// upload, so a later account switch cannot misattribute the registration.
    /// `Some` only after Connect confirmed it is holding the seed.
    creation_kit_evidence: Option<(u32, creation_gate::CreationRecoveryKit)>,
    /// "Create your Recovery Kit": the sealed kit, the file and Connect
    /// copies saved from it, and the step's view state. No secret. Boxed:
    /// `Home` lives inline in the tab state, which has a stack budget.
    creation_kit: Box<creation_kit::CreationKit>,
    /// Active passkey ceremony (webview open, awaiting IPC result).
    passkey_ceremony: Option<PasskeyCeremony>,
    /// Active native macOS passkey ceremony (uses AuthenticationServices).
    #[cfg(target_os = "macos")]
    native_passkey_ceremony: Option<crate::services::passkey::macos::NativePasskeyCeremony>,
    /// Whether a Connect session exists in the OS keyring (cached to avoid
    /// synchronous keyring I/O on every render).
    has_stored_session: bool,
    /// Server-authoritative cube limit per network, if fetched from the API.
    /// Takes precedence over `account_tier.cube_limit()` when set.
    server_cube_limit: Option<usize>,
    /// Why a local Cube is still unsynced, keyed by cube id — the server's own
    /// reason for refusing its registration.
    ///
    /// The client-side limit check in `CreateCube` is advisory, not
    /// authoritative: it counts local Cubes plus the `remote_cubes` this device
    /// has fetched, which undercounts whenever that fetch is stale, partial, or
    /// (running against a fresh datadir) has barely started. The server counts
    /// every Cube on the account for that network and is the one that decides.
    /// So a Cube can be created locally and then refused registration, and
    /// before this map the only trace was a log line: the Cubes list went on
    /// promising "it will sync automatically in a moment" forever.
    ///
    /// Written by every path that registers a Cube (creation, catch-up sync) on
    /// both outcomes, so an entry means "the last attempt failed, for this
    /// reason" and its absence means "no attempt has failed".
    cube_sync_errors: std::collections::HashMap<String, String>,
    /// Rename cube modal: stable chain and Cube ID, plus the name input.
    /// A background catalog refresh may reorder the list while it is open.
    rename_cube_modal: Option<(CubeCatalogKey, String)>,
    /// Transient List selection and name search. Presentation only: never
    /// persisted, never an action target on its own.
    catalog: Box<launcher_catalog::CatalogState>,
    /// Pending remote rename: stashed after local rename succeeds so the
    /// `CubeRenamed` handler can fire the API update.
    pending_remote_rename: Option<PendingRemoteRename>,
    /// Cubes that exist on the Connect server but not locally on this machine.
    remote_cubes: Vec<RemoteCube>,
    /// UUIDs of this account's Cubes whose Connect features are off because
    /// they are over the plan's Cube limit (`connectFeaturesDisabled`). Holds
    /// local and Connect-only Cubes alike, but only local rows show the tag:
    /// a Connect-only Cube has no Connect features here until it is restored.
    /// Display only: opening the Cube and every wallet action stay available.
    /// Refreshed with `remote_cubes`.
    connect_off_cubes: std::collections::HashSet<String>,
    /// Generation counter identifying the newest *valid* remote-cube fetch.
    ///
    /// `fetch_remote_cubes` has three independent triggers (sign-in, local
    /// delete, remote-delete settled) with nothing serialising them, and each
    /// call is a `list_cubes()` plus one status probe per remote cube — so two
    /// fetches can be in flight and finish in either order. Without a
    /// generation, `RemoteCubesLoaded` is last-writer-wins by *arrival*, and a
    /// slow older fetch overwrites a newer one with a stale list.
    ///
    /// Logout bumps this too (see `invalidate_remote_cubes`), so a fetch issued
    /// for the previous account cannot repopulate the list after it is cleared.
    remote_cubes_request: u64,
    /// Modal for deleting a remote-only cube from the Connect server.
    delete_remote_cube_modal: Option<DeleteRemoteCubeModal>,
    /// Recovery-method picker, shown when a remote cube can be recovered by
    /// *both* a password Recovery Kit and a phone envelope.
    recovery_method_modal: Option<RecoveryMethodModal>,
    /// One-time, app-wide incident notice for a firmware advisory, shown on
    /// the first launch after the update that introduced it and dismissed for
    /// good once acknowledged. `None` once seen — or if there is no advisory
    /// to announce.
    ///
    /// It is shown to *everyone*, not only to people holding the affected
    /// device: a descriptor key records no source device, so there is nothing
    /// to target on. The copy self-selects instead.
    advisory_notice: Option<&'static crate::hw_advisory::Advisory>,
}

impl Home {
    pub fn new(datadir_path: CoincubeDirectory, network: Option<Network>) -> (Self, Task<Message>) {
        Self::new_for_chain(datadir_path, network.map(ChainId::from))
    }

    pub fn new_for_chain(
        datadir_path: CoincubeDirectory,
        network: Option<ChainId>,
    ) -> (Self, Task<Message>) {
        Self::new_for_chain_inner(datadir_path, network, None)
    }

    /// Show a native refusal on its trusted chain without carrying an unlock
    /// or granting access to a chain that is currently unavailable.
    #[cfg(feature = "mcp-proposals")]
    pub(crate) fn after_native_refusal(
        datadir_path: CoincubeDirectory,
        chain: ChainId,
        notice: impl Into<String>,
    ) -> (Self, Task<Message>) {
        Self::new_for_chain_inner(
            datadir_path,
            Some(chain),
            Some(NativeReturn {
                chain,
                notice: notice.into(),
            }),
        )
    }

    fn new_for_chain_inner(
        datadir_path: CoincubeDirectory,
        network: Option<ChainId>,
        native_return: Option<NativeReturn>,
    ) -> (Self, Task<Message>) {
        let system_reduces_motion = crate::app::settings::system_accessibility::reduces_motion();
        let developer_mode =
            GlobalSettings::load_developer_mode(&GlobalSettings::path(&datadir_path));
        let mut connect_account = ConnectAccountPanel::new();
        connect_account.bitcoin_blake2b_opt_in =
            GlobalSettings::load_bitcoin_blake2b_beta(&GlobalSettings::path(&datadir_path));
        let selected_network = network.unwrap_or(
            NETWORKS
                .iter()
                .find(|net| has_existing_wallet(&datadir_path, **net))
                .cloned()
                .unwrap_or(ChainId::Bitcoin),
        );
        let network = if let Some(context) = &native_return {
            context.chain
        } else if developer_mode || selected_network.is_blake2b() {
            selected_network
        } else {
            ChainId::Bitcoin
        };
        let network_dir = datadir_path.network_directory(network);
        (
            Self {
                global_blake2b_enabled: false,
                global_feature_request: 0,
                state: State::Unchecked,
                network_catalog: Vec::new(),
                network_catalog_requested: Vec::new(),
                network_catalog_generation: 0,
                network_catalog_unread: Vec::new(),
                displayed_networks: if developer_mode {
                    NETWORKS.to_vec()
                } else {
                    vec![ChainId::Bitcoin]
                },
                network,
                datadir_path: datadir_path.clone(),
                error: None,
                check_failed: false,
                native_return,
                delete_cube_modal: None,
                create_cube_name: coincube_ui::component::form::Value::default(),
                create_cube_pin: pin_input::PinInput::new(),
                create_cube_pin_confirm: pin_input::PinInput::new(),
                create_network_menu: false,
                create_network_selection_pending: false,
                pending_bitcoin_import: None,
                restore_hub: false,
                restore_phone: false,
                restore_recover_vault: false,
                restore_advanced: false,
                restore_kit_file: None,
                restore_all_networks: false,
                pending_restore_destination: None,
                open_created_cube: None,
                delete_after_check: None,
                open_after_registration: None,
                creating_cube: false,
                pending_cube_id: None,
                ghost_import: None,
                ghost_phrase_matched: false,
                ghost_claim: None,
                local_count_pending: false,
                local_count_reload_failed: false,
                recovery_words: Default::default(),
                recovery_active_index: None,
                recovery_step: RecoveryStep::Phrase,
                local_restore: false,
                restore_phrase_error: None,
                local_restore_ids: None,
                restore_existing: None,
                creation_backup_words: None,
                creation_backup_cubes: Vec::new(),
                developer_mode,
                account_tier: GlobalSettings::load_account_tier(&GlobalSettings::path(
                    &datadir_path,
                )),
                connect_account,
                recovery_open_request: 0,
                recover_vault: RecoverVaultPanel::new(),
                theme_mode: GlobalSettings::load_theme_mode(&GlobalSettings::path(&datadir_path)),
                app_preferences_open: false,
                reduce_motion: false,
                connect_light_dim: false,
                system_reduces_motion,
                // Recomputed whenever the Create Cube form opens — see
                // `Home::default_passkey_mode`. A freshly constructed `Home`
                // starts on PIN until creation capabilities are checked.
                passkey_mode: false,
                pending_passkey_cube: None,
                creation_kit_password: zeroize::Zeroizing::new(String::new()),
                creation_kit_confirm: zeroize::Zeroizing::new(String::new()),
                creation_kit_acknowledged: false,
                creation_seed_confirmed: false,
                creation_kit_evidence: None,
                creation_kit: Default::default(),
                passkey_ceremony: None,
                #[cfg(target_os = "macos")]
                native_passkey_ceremony: None,
                has_stored_session: false, // Will be checked when cube UUID is set
                server_cube_limit: None,
                cube_sync_errors: std::collections::HashMap::new(),
                rename_cube_modal: None,
                catalog: Box::new(launcher_catalog::CatalogState {
                    mode: Self::load_launcher_mode(&datadir_path, system_reduces_motion),
                    activity: launcher_activity::ActivityState::load(&datadir_path),
                    ..Default::default()
                }),
                pending_remote_rename: None,
                remote_cubes: Vec::new(),
                connect_off_cubes: std::collections::HashSet::new(),
                remote_cubes_request: 0,
                delete_remote_cube_modal: None,
                recovery_method_modal: None,
                advisory_notice: pending_advisory_notice(&datadir_path),
            },
            // Kick a Connect session check alongside the datadir probe
            // so the sidebar reflects authenticated state immediately
            // when a session is already in the keyring — without
            // waiting for the user to navigate to the Connect section.
            Task::batch([
                Task::perform(
                    crate::chain::global_blake2b_enabled(CoincubeClient::new()),
                    |enabled| Message::GlobalFeatureLoaded(0, enabled),
                ),
                probe_network_datadir(network, network_dir),
                Task::done(Message::View(ViewMessage::ConnectAccount(
                    ConnectAccountMessage::Init,
                ))),
            ]),
        )
    }

    #[cfg(test)]
    pub(crate) fn is_checked_for_test(&self) -> bool {
        !matches!(self.state, State::Unchecked)
    }

    #[cfg(all(test, feature = "mcp-proposals"))]
    pub(crate) fn chain_for_test(&self) -> ChainId {
        self.network
    }

    /// A sibling tab has just accepted a Connect login.
    /// Reuse that accepted bearer instead of starting another keyring refresh:
    /// concurrent refreshes can rotate the token while a Cube is opening.
    /// The session is replaced even when the sibling signed in to the account
    /// already signed in here: a request sent with the old bearer may still
    /// be refused, and that refusal must land as stale, not sign the new
    /// session out and scrub it from `connect.json`.
    pub(crate) fn adopt_connect_session(&mut self, token: &str) -> Task<Message> {
        let mut client = self.connect_account.client.clone();
        client.set_token(token);
        self.adopt_connect_client(client)
    }

    pub(crate) fn adopt_connect_client(&mut self, client: CoincubeClient) -> Task<Message> {
        self.connect_account.invalidate_auth();
        self.connect_account.install_shared_client(client);
        map_connect_task(
            self.connect_account
                .update_message(ConnectAccountMessage::Init),
        )
    }

    pub(crate) fn on_global_connect_logout(
        &mut self,
        mode: app::state::connect::ConnectSessionEndMode,
    ) -> Task<Message> {
        self.connect_account.invalidate_auth();
        map_connect_task(self.connect_account.log_out_locally(mode))
    }

    /// Refresh persisted completion/reorg changes when returning to the list,
    /// without replacing an in-progress creation, recovery, or account screen.
    pub fn on_focus(&self) -> Task<Message> {
        if self.can_refresh_cube_list() {
            self.reload().map(|message| match message {
                Message::Checked { for_chain, res } => Message::FocusedCubes { for_chain, res },
                other => other,
            })
        } else {
            Task::none()
        }
    }

    fn can_refresh_cube_list(&self) -> bool {
        matches!(
            self.state,
            State::Cubes {
                create_cube: false,
                ..
            } | State::NoCube { create_cube: false }
        )
    }

    pub fn reload(&self) -> Task<Message> {
        probe_network_datadir(
            self.network,
            self.datadir_path.network_directory(self.network),
        )
    }

    fn catalog_index(&self, key: &CubeCatalogKey) -> Option<usize> {
        let State::Cubes { cubes, source, .. } = &self.state else {
            return None;
        };
        if *source != key.chain || self.network != key.chain {
            return None;
        }
        let mut matches = cubes
            .iter()
            .enumerate()
            .filter(|(_, cube)| cube.id == key.cube_id && cube.network == key.chain);
        let (index, _) = matches.next()?;
        matches.next().is_none().then_some(index)
    }

    /// Returns the effective per-network cube limit, preferring the
    /// server-authoritative value when available.
    fn cube_limit(&self) -> usize {
        self.server_cube_limit
            .unwrap_or_else(|| self.account_tier.cube_limit())
    }

    /// Cubes on `chain` that count toward its limit: (on this device,
    /// registered in Connect but not on this device).
    ///
    /// The local count is `None` when this device's list for `chain` cannot be
    /// counted right now: the checked list is still another network's (a
    /// network switch whose read is pending or failed), or `chain` is not
    /// listed here (Developer mode off) or its catalog read failed. Callers
    /// show that as unknown rather than as 0 — a 0 would misstate a network
    /// that may hold Cubes on disk.
    pub(super) fn cube_usage(&self, chain: ChainId) -> (Option<usize>, usize) {
        let restoring = chain == self.network && self.showing_local_restore();
        let restore_ids = self
            .local_restore_ids
            .as_ref()
            .filter(|(source, _)| *source == chain && restoring)
            .map(|(_, ids)| ids);
        let local = if restoring {
            restore_ids.map(Vec::len)
        } else {
            self.checked_local_cubes(chain).map(<[_]>::len)
        };
        let network_str = settings::network_to_api_str(chain);
        let remote = self
            .remote_cubes
            .iter()
            .filter(|rc| rc.network == network_str)
            .filter(|rc| !restore_ids.is_some_and(|ids| ids.contains(&rc.uuid)))
            .count();
        (local, remote)
    }

    fn checked_local_cubes(&self, chain: ChainId) -> Option<&[CubeSettings]> {
        match &self.state {
            State::Cubes { cubes, source, .. } if *source == chain => Some(cubes),
            State::NoCube { .. } if chain == self.network && !self.local_count_pending => Some(&[]),
            _ if self.local_count_pending && chain == self.network => None,
            _ if self.network_catalog_unread.contains(&chain) => None,
            _ => self
                .network_catalog
                .iter()
                .find(|(source, _)| *source == chain)
                .map(|(_, cubes)| cubes.as_slice()),
        }
    }

    /// Total cube count (local + remote) for the current network.
    /// The server limit applies across all devices, so remote-only cubes
    /// must be included when checking the limit. While this device's count
    /// is unknown (see [`Self::cube_usage`]) only the Connect-only Cubes are
    /// counted: the client check is advisory, and Connect refuses a
    /// registration over the limit, leaving that Cube on this device only.
    fn total_cube_count(&self) -> usize {
        let (local, remote) = self.cube_usage(self.network);
        local.unwrap_or(0) + remote
    }

    /// "Bitcoin mainnet: 7/7 Cubes on the Estate plan, 2 of them not on this
    /// device." The limit is per network and counts Cubes registered from
    /// other devices, so the copy names both rather than a bare ratio that
    /// disagrees with the Cubes the user can see here. `chain` is the network
    /// the copy is about: the current one for Create, the refused Cube's own
    /// for a sync refusal, which may be listed from another network.
    fn cube_limit_summary(&self, chain: ChainId) -> String {
        let (local, remote) = self.cube_usage(chain);
        cube_limit_summary(
            launcher_chrome::network_name(chain),
            local,
            remote,
            self.cube_limit(),
            self.account_tier,
        )
    }

    /// The Create Cube refusal at the limit, stored from `update()` in the
    /// window's language.
    fn cube_limit_error(&self) -> String {
        let (local, remote) = self.cube_usage(self.network);
        cube_limit_refusal(
            launcher_chrome::network_name(self.network),
            local,
            remote,
            self.cube_limit(),
            self.account_tier,
        )
    }

    /// The server's reason for refusing this Cube's registration, as user copy —
    /// `None` when no attempt has failed, which is the "still mid-sync" case.
    ///
    /// The limit refusal gets expanded into the same wording the Create Cube
    /// form uses, because "Cube limit reached for this network" alone doesn't
    /// tell the user how many they have, on what plan, or what to do about it.
    /// Anything else is shown verbatim: an unrecognised reason is still far more
    /// use than a promise to sync that we know will not be kept.
    fn cube_sync_hint(&self, cube: &CubeSettings) -> Option<String> {
        let reason = self.cube_sync_errors.get(&cube.id)?;
        // Matched on the message rather than the error code because the client
        // keeps only `error.message` from the API envelope (see
        // `NotSuccessResponseInfo::message`). Paired with
        // `responses.ErrCubeLimitReached` / "Cube limit reached for this
        // network" in the API's cube handler — change both together.
        if reason.contains("Cube limit reached") {
            // Estate has no higher plan: deleting is the only remedy.
            if launcher_chrome::is_top_tier(self.account_tier.display_name()) {
                return Some(localized_format!(
                    "Out of Cube slots — this Cube is saved on this device only.\n\n\
                     {} Delete a Cube on this network you no longer need, and \
                     this one will sync automatically.", "Alcanzaste el límite de Cubes. Este Cube se guardó solo en este dispositivo.\n\n{} Elimina un Cube de esta red que ya no necesites. Este Cube se sincronizará automáticamente.",
                    self.cube_limit_summary(cube.network),
                ));
            }
            return Some(localized_format!(
                "Out of Cube slots — this Cube is saved on this device only.\n\n\
                 {} Upgrade your Connect account, or delete a Cube on this \
                 network you no longer need, and this one will sync \
                 automatically.", "Alcanzaste el límite de Cubes. Este Cube se guardó solo en este dispositivo.\n\n{} Mejora tu plan de Connect o elimina un Cube de esta red que ya no necesites. Este Cube se sincronizará automáticamente.",
                self.cube_limit_summary(cube.network),
            ));
        }
        Some(localized_format!(
            "Connect refused to register this Cube, so it is saved on this \
             device only.\n\n{reason}", "Connect rechazó el registro de este Cube. Solo se guardó en este dispositivo.\n\n{reason}"
        ))
    }

    /// Whether this screen has any Cubes to list under the Launcher's network
    /// filter — local ones, or remote ones registered in Connect for the
    /// selected network. False on a genuinely fresh device, and when the
    /// filter shows nothing. Empty catalogs remain on the Launcher.
    fn has_cube_list(&self) -> bool {
        self.has_cube_list_under(self.effective_filter())
    }

    /// [`Self::has_cube_list`] for a given filter. The Launcher lists every
    /// listed network's Cubes, so another network's count too, unless the
    /// filter hides it. The selected network's own list always counts.
    fn has_cube_list_under(&self, filter: launcher_catalog::NetworkFilter) -> bool {
        if let State::Cubes { cubes, .. } = &self.state {
            if !cubes.is_empty() {
                return true;
            }
        }
        if self
            .displayed_networks
            .iter()
            .any(|chain| filter.matches(*chain) && !self.network_catalog(*chain).is_empty())
        {
            return true;
        }
        let network_str = settings::network_to_api_str(self.network);
        self.remote_cubes.iter().any(|rc| rc.network == network_str)
    }

    /// Creation is an explicit Launcher action, including on a fresh device.
    /// Neither an empty catalog nor Connect authentication opens the form.
    fn showing_create_form(&self) -> bool {
        match &self.state {
            State::Cubes { create_cube, .. } | State::NoCube { create_cube } => *create_cube,
            _ => false,
        }
    }

    pub(crate) fn showing_create_journey(&self) -> bool {
        !matches!(self.state, State::Unchecked)
            && (matches!(self.state, State::CreationBackup(_) | State::RecoveryInput)
                || self.showing_create_form())
    }

    #[cfg(test)]
    pub(crate) fn showing_restore_hub(&self) -> bool {
        self.restore_hub && self.showing_create_journey()
    }

    /// Dismiss transient Launcher popovers and drop any pending cross-network
    /// Cube open when the GUI opens the Connect sheet over this Home tab.
    pub(crate) fn prepare_for_connect_sheet(&mut self) {
        self.catalog.dismiss_popovers();
        self.catalog.pending_select = None;
    }

    /// The Create journey shows Import or restore (P-Restore): its Overview,
    /// the local recovery-phrase path, or the Bitcoin import path through Cube
    /// creation and its backup.
    fn showing_import_or_restore(&self) -> bool {
        self.restore_hub || self.pending_bitcoin_import.is_some() || self.showing_local_restore()
    }

    /// The Launcher remains a destination even when its catalog is empty.
    /// Backup and in-flight creation still retain their existing exit gates.
    fn can_leave_create_journey(&self) -> bool {
        !matches!(self.state, State::CreationBackup(_)) && !self.creating_cube
    }

    pub fn stop(&mut self) {}

    /// Opens Import or restore on `destination` once the Cube list is
    /// checked: the installer's restore left for it from its path list.
    pub fn open_restore_destination(&mut self, destination: crate::installer::RestoreDestination) {
        self.pending_restore_destination = Some(destination);
    }

    /// Opens the Cube with this id through the ordinary unlock path once
    /// the checked list has its row: a kit file restore found it already on
    /// this device.
    pub fn open_cube_when_listed(&mut self, cube_id: String) {
        self.open_created_cube = Some(cube_id);
    }

    /// The Cube queued to open once it is listed, and the Import or restore
    /// path queued to open, for tests of the hand-back from the installer.
    #[cfg(test)]
    pub(crate) fn queued_after_installer(
        &self,
    ) -> (Option<&str>, Option<crate::installer::RestoreDestination>) {
        (
            self.open_created_cube.as_deref(),
            self.pending_restore_destination,
        )
    }

    /// Set a top-level error message shown on the home screen.
    /// Used by outer state machines (e.g. `gui::tab`) to surface issues
    /// they detect while handling home-originated messages.
    pub fn set_error(&mut self, msg: impl Into<String>) {
        self.error = Some(msg.into());
    }

    /// A Recovery Services selection belongs to the Overview visit that
    /// started it. Leaving that route invalidates even a result delivered
    /// after the user returns to Overview.
    pub(crate) fn leave_recovery_services(&mut self) {
        if matches!(
            self.connect_account.active_sub,
            app::menu::ConnectSubMenu::Overview
        ) {
            self.recovery_open_request = self.recovery_open_request.wrapping_add(1);
        }
    }

    /// The top-level error currently shown on the home screen, if any.
    pub fn error(&self) -> Option<&str> {
        self.native_return
            .as_ref()
            .map(|context| context.notice.as_str())
            .or(self.error.as_deref())
    }

    pub fn subscription(&self, foreground: bool) -> Subscription<Message> {
        // The Connect light pulses while the session is checked or Connect
        // can't be reached, unless motion is reduced.
        let pulse = self
            .connect_light_ticks(foreground)
            .map(|_| Message::ConnectLightTick);
        // A stored session that couldn't be checked is checked again (L1).
        let recheck = self.session_recheck_ticks(foreground).map(|_| {
            Message::View(ViewMessage::ConnectAccount(
                app::view::ConnectAccountMessage::RecheckSession,
            ))
        });
        let base = Subscription::batch([
            self.launcher_subscription(foreground),
            self.activity_subscription(foreground),
            pulse,
            recheck,
        ]);
        // Escape closes the network menu first, then the activity source
        // menu, then the plan menu, then shuts the Key card.
        let menu = self.catalog.network_menu;
        let activity = self.catalog.activity.menu;
        let plan = self.catalog.plan_menu;
        if foreground
            && (menu || activity || plan || self.catalog.key_open())
            && launcher_catalog::catalog_visible(self)
        {
            let escape = iced::keyboard::listen()
                .with((menu, activity, plan))
                .filter_map(|((menu, activity, plan), event)| match event {
                    iced::keyboard::Event::KeyPressed {
                        key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
                        ..
                    } => Some(Message::View(ViewMessage::Catalog(if menu {
                        launcher_catalog::CatalogMessage::NetworkMenu(false)
                    } else if activity {
                        launcher_catalog::CatalogMessage::Activity(
                            launcher_activity::ActivityMessage::Menu(false),
                        )
                    } else if plan {
                        launcher_catalog::CatalogMessage::PlanMenu(false)
                    } else {
                        launcher_catalog::CatalogMessage::KeyClose
                    }))),
                    _ => None,
                });
            return Subscription::batch([base, escape]);
        }
        base
    }

    fn connect_light_ticks(&self, foreground: bool) -> Subscription<std::time::Instant> {
        if foreground
            && !self.reduce_motion
            && matches!(
                launcher_chrome::launcher_connect_state(self).1,
                Some(crate::app::ConnectLight::Connecting | crate::app::ConnectLight::Reconnecting)
            )
        {
            iced::time::every(std::time::Duration::from_millis(800))
        } else {
            Subscription::none()
        }
    }

    fn session_recheck_ticks(&self, foreground: bool) -> Subscription<std::time::Instant> {
        match self.connect_account.unverified.as_ref() {
            Some(unverified) if foreground => unverified.recheck(),
            _ => Subscription::none(),
        }
    }

    fn launcher_subscription(&self, foreground: bool) -> Subscription<Message> {
        if let Some(ceremony) = &self.passkey_ceremony {
            if ceremony.active_webview.is_some() {
                return ceremony
                    .webview_manager
                    .subscription(std::time::Duration::from_millis(25))
                    .map(Message::PasskeyWebviewUpdate);
            }
        }

        // Native macOS passkey ceremony — poll the channel periodically.
        #[cfg(target_os = "macos")]
        {
            if self.native_passkey_ceremony.is_some() {
                return iced::time::every(std::time::Duration::from_millis(50))
                    .map(|_| Message::NativePasskeyTick);
            }
        }

        // The floor's ordinary controls retain focus/activation. Listen only
        // while there is a second page. Focused widgets keep captured keys;
        // sideways wheel deltas also work through the vertical scrollable.
        if foreground
            && self.delete_cube_modal.is_none()
            && self.delete_remote_cube_modal.is_none()
            && self.recovery_method_modal.is_none()
            && self.rename_cube_modal.is_none()
            && self.advisory_notice.is_none()
            && launcher_catalog::catalog_visible(self)
        {
            let projection = launcher_catalog::project(self);
            if projection.floor_eligible(self.catalog.mode)
                && projection.floor_len() > self.catalog.page_size()
            {
                let paging = iced::event::listen_with(launcher_catalog::floor_event);
                if self.catalog.animating() {
                    return Subscription::batch([
                        paging,
                        iced::window::frames().map(|now| {
                            Message::View(ViewMessage::Catalog(
                                launcher_catalog::CatalogMessage::MotionTick(now),
                            ))
                        }),
                    ]);
                }
                return paging;
            }
        }
        if foreground && self.catalog.animating() && launcher_catalog::catalog_visible(self) {
            return iced::window::frames().map(|now| {
                Message::View(ViewMessage::Catalog(
                    launcher_catalog::CatalogMessage::MotionTick(now),
                ))
            });
        }
        Subscription::none()
    }

    /// Local-node visibility uses the anonymous flag; Connect retains its own grant.
    pub(crate) fn chain_availability(&self, chain: ChainId) -> app::features::Availability {
        if !chain.is_blake2b() {
            return app::features::Availability::Available;
        }
        if self.connect_account.bitcoin_blake2b_opt_in
            && (self.global_blake2b_enabled
                || self.connect_chain_availability(chain).is_available())
        {
            app::features::Availability::Available
        } else {
            app::features::Availability::Unavailable { reason: "Bitcoin Blake2b is unavailable. Enable its beta preference in App preferences and verify feature availability.".into() }
        }
    }

    /// Account-scoped admission for the explicit Connect-only fork route.
    pub(crate) fn connect_chain_availability(&self, chain: ChainId) -> app::features::Availability {
        if !chain.is_blake2b() {
            return app::features::Availability::Available;
        }
        app::features::bitcoin_blake2b(app::features::BitcoinBlake2bServerFlag {
            server_enabled: self.connect_account.bitcoin_blake2b_opt_in
                && self
                    .connect_account
                    .authenticated_client()
                    .is_some_and(|c| c.token().is_some())
                && self
                    .connect_account
                    .features
                    .as_ref()
                    .and_then(|f| f.bitcoin_blake2b_enabled)
                    == Some(true),
        })
    }

    fn recheck_global_feature(&mut self) -> Task<Message> {
        self.global_feature_request = self.global_feature_request.wrapping_add(1);
        let request = self.global_feature_request;
        let client = self.connect_account.client.clone();
        Task::perform(
            crate::chain::global_blake2b_enabled(client),
            move |enabled| Message::GlobalFeatureLoaded(request, enabled),
        )
    }

    /// Re-check the anonymous Bitcoin Blake2b feature flag when opening App
    /// preferences while the device already opted into the beta, so a transient
    /// startup denial can recover without restarting.
    pub(crate) fn recheck_global_feature_if_needed(&mut self) -> Option<Task<Message>> {
        (self.connect_account.bitcoin_blake2b_opt_in && !self.global_blake2b_enabled)
            .then(|| self.recheck_global_feature())
    }

    fn load_launcher_mode(
        root: &CoincubeDirectory,
        system_reduces_motion: Option<bool>,
    ) -> launcher_catalog::LauncherMode {
        launcher_catalog::load_launcher_mode(root, system_reduces_motion)
    }

    fn apply_launcher_mode(&mut self) {
        self.catalog.activity.apply_preferences(&self.datadir_path);
        let launcher_mode =
            Self::load_launcher_mode(&self.datadir_path, self.system_reduces_motion);
        if self.catalog.mode != launcher_mode {
            self.catalog.mode = launcher_mode;
            self.catalog.query.clear();
            self.catalog.page = 0;
            self.catalog.selected = None;
            self.catalog.motion = None;
            self.catalog.open_from_floor = false;
        }
    }

    /// Refresh only the Launcher presentation after a device style or motion
    /// edit. Feature reconciliation can cancel an in-progress Split flow and
    /// belongs to actual developer/network preference changes.
    pub(crate) fn refresh_launcher_mode(&mut self) {
        self.apply_launcher_mode();
    }

    /// Update the purely visual Launcher mode when macOS Accessibility changes.
    pub(crate) fn set_system_reduces_motion(&mut self, observed: Option<bool>) {
        if self.system_reduces_motion != observed {
            self.system_reduces_motion = observed;
            self.apply_launcher_mode();
        }
    }

    /// Refresh saved preferences after a successful edit in any Home tab.
    pub(crate) fn reload_global_settings(&mut self) -> Task<Message> {
        let task = self.reload_global_settings_inner();
        // Developer mode and the Blake2b beta change which networks show.
        match self.refresh_network_catalog(false) {
            Some(load) => Task::batch([task, load]),
            None => task,
        }
    }

    fn reload_global_settings_inner(&mut self) -> Task<Message> {
        let path = GlobalSettings::path(&self.datadir_path);
        self.apply_launcher_mode();
        self.developer_mode = GlobalSettings::load_developer_mode(&path);
        let was_blake2b_opt_in = self.connect_account.bitcoin_blake2b_opt_in;
        self.connect_account.bitcoin_blake2b_opt_in =
            GlobalSettings::load_bitcoin_blake2b_beta(&path);
        let recheck_feature = if !was_blake2b_opt_in && self.connect_account.bitcoin_blake2b_opt_in
        {
            Some(self.recheck_global_feature())
        } else {
            None
        };
        self.refresh_displayed_networks();
        if self.native_return.is_none() && !self.displayed_networks.contains(&self.network) {
            self.abandon_creation_backup();
            self.create_cube_pin.clear();
            self.create_cube_pin_confirm.clear();
            self.clear_recovery_words();
            self.pending_cube_id = None;
            self.ghost_import = None;
            self.recovery_step = RecoveryStep::Phrase;
            self.local_restore = false;
            self.local_restore_ids = None;
            self.restore_phrase_error = None;
            self.restore_existing = None;
            self.restore_recover_vault = false;
            self.network = ChainId::Bitcoin;
            self.error = None;
            self.check_failed = false;
            self.server_cube_limit = None;
            // The selected chain has changed under an in-progress Create
            // journey. Its pending row selection belongs to the old chain.
            self.create_network_menu = false;
            self.create_network_selection_pending = false;
            self.state = State::Unchecked;
            let probe = probe_network_datadir(
                self.network,
                self.datadir_path.network_directory(self.network),
            );
            return match recheck_feature {
                Some(recheck) => Task::batch([probe, recheck]),
                None => probe,
            };
        }
        recheck_feature.unwrap_or_else(Task::none)
    }

    fn refresh_displayed_networks(&mut self) {
        self.displayed_networks = if self.developer_mode {
            NETWORKS.to_vec()
        } else {
            vec![ChainId::Bitcoin]
        };
        if self
            .chain_availability(ChainId::BitcoinBlake2b)
            .is_available()
        {
            self.displayed_networks.push(ChainId::BitcoinBlake2b);
            if self.developer_mode {
                self.displayed_networks
                    .push(ChainId::BitcoinBlake2bTestnet4);
            }
        }
    }

    /// A refusal admits only its dismissal and background launcher results.
    /// Tab uses the same boundary before dispatching queued lifecycle outputs.
    pub(crate) fn accepts_launcher_message(&self, message: &Message) -> bool {
        self.native_return.is_none()
            || matches!(
                message,
                Message::ConnectLightTick
                    | Message::ConnectSignedOutBy(_)
                    | Message::GlobalFeatureLoaded(..)
                    | Message::FocusedCubes { .. }
                    | Message::Checked { .. }
                    | Message::NetworkCatalogLoaded { .. }
                    | Message::RemoteCubesLoaded { .. }
                    | Message::CubeLimitsLoaded(_)
                    | Message::CatchUpSyncFinished(_)
                    | Message::ConnectSignedInBubble
                    | Message::CloseConnectSheet
                    | Message::View(
                        ViewMessage::DismissNativeReturn
                            | ViewMessage::Check
                            | ViewMessage::RetryCheck
                            | ViewMessage::ConnectAccount(_)
                            | ViewMessage::ConnectSheetAccount(_)
                    )
            )
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        if !self.accepts_launcher_message(&message) {
            return Task::none();
        }
        if matches!(&message, Message::View(ViewMessage::DismissNativeReturn)) {
            if self.native_return.take().is_some() {
                self.error = None;
                return self.reload_global_settings();
            }
            return Task::none();
        }
        // List presentation messages never enter the lifecycle dispatch. The
        // transient selection is reconciled with whatever screen and list
        // each message leaves, including after an early return.
        // Connect results can grant or withdraw Bitcoin Blake2b, which changes
        // which networks are listed (the GUI's preference reload covers the
        // other causes).
        let connect = matches!(
            &message,
            Message::View(ViewMessage::ConnectAccount(_) | ViewMessage::ConnectSheetAccount(_))
        );
        let checked = matches!(&message, Message::Checked { .. });
        let task = match message {
            Message::View(ViewMessage::Catalog(message)) => self.update_catalog(message),
            Message::ConnectLightTick => {
                self.connect_light_dim = !self.connect_light_dim;
                Task::none()
            }
            // Connect, not the user, ended the session; the GUI mirrors it to
            // every tab (L3).
            Message::ConnectSignedOutBy(reason) => {
                self.connect_account.signed_out_by = Some(reason);
                Task::none()
            }
            Message::View(ViewMessage::DismissConnectSignOut) => {
                self.connect_account.signed_out_by = None;
                Task::none()
            }
            message => self.update_lifecycle(message),
        };
        self.reconcile_catalog();
        self.finish_launcher_update(task, checked, connect)
    }

    fn finish_launcher_update(
        &mut self,
        task: Task<Message>,
        checked: bool,
        connect: bool,
    ) -> Task<Message> {
        // The path a restore left for opens through its own message, with
        // that path's guards, once the list it opens over is checked.
        if checked && matches!(self.state, State::Cubes { .. } | State::NoCube { .. }) {
            if let Some(destination) = self.pending_restore_destination.take() {
                use crate::installer::RestoreDestination;
                let open = match destination {
                    RestoreDestination::Overview => ViewMessage::ShowRestoreHub,
                    RestoreDestination::ImportBitcoin => ViewMessage::ShowImportBitcoin,
                    RestoreDestination::Kit => ViewMessage::RestoreFromAnyRecoveryKit,
                    RestoreDestination::KitFile => {
                        ViewMessage::RestoreKitFile(KitFileMessage::Show)
                    }
                    RestoreDestination::Phone => ViewMessage::ShowRestorePhone,
                };
                return Task::batch([task, Task::done(Message::View(open))]);
            }
        }
        // Once the first probe has finished, read the networks such a change
        // lists, whatever screen Home is on: a creation backup or recovery
        // returns to the list without another check. A Bitcoin-only start
        // never claims a generation, so the generation cannot stand for
        // "in use".
        if connect && !matches!(self.state, State::Unchecked) {
            if let Some(load) = self.refresh_network_catalog(false) {
                return Task::batch([task, load]);
            }
        }
        task
    }

    /// Read the other listed networks' Cubes whenever the set changes: the
    /// current network's list was checked (it may have moved), or settings
    /// changed which networks are listed.
    /// `force` rereads even an unchanged set, after the current list was
    /// checked, so another tab's create or delete shows here too.
    fn refresh_network_catalog(&mut self, force: bool) -> Option<Task<Message>> {
        let wanted: Vec<ChainId> = self
            .displayed_networks
            .iter()
            .copied()
            .filter(|chain| *chain != self.network)
            .collect();
        if wanted == self.network_catalog_requested && (!force || wanted.is_empty()) {
            return None;
        }
        self.network_catalog_generation += 1;
        let generation = self.network_catalog_generation;
        self.network_catalog
            .retain(|(chain, _)| wanted.contains(chain));
        self.network_catalog_unread
            .retain(|chain| wanted.contains(chain));
        self.network_catalog_requested = wanted.clone();
        Some(Task::batch(wanted.into_iter().map(|chain| {
            let dir = self.datadir_path.network_directory(chain);
            Task::perform(read_network_catalog(chain, dir), move |cubes| {
                Message::NetworkCatalogLoaded {
                    generation,
                    chain,
                    cubes,
                }
            })
        })))
    }

    /// Another network's Cubes, as last read; empty until loaded.
    pub(crate) fn network_catalog(&self, chain: ChainId) -> &[CubeSettings] {
        self.network_catalog
            .iter()
            .find(|(c, _)| *c == chain)
            .map(|(_, cubes)| cubes.as_slice())
            .unwrap_or(&[])
    }

    /// The Launcher's message handling, unchanged by the List body.
    fn update_lifecycle(&mut self, message: Message) -> Task<Message> {
        let message = match message {
            Message::View(ViewMessage::RunCatalog(key)) => {
                self.catalog.open_from_floor = false;
                let Some(index) = self.catalog_index(&key) else {
                    // A Cube read from another network, or one whose network
                    // is still being checked: switch, then open it once the
                    // checked list confirms it.
                    return self
                        .select_on_other_network(&key, launcher_catalog::PendingIntent::Open)
                        .unwrap_or_else(Task::none);
                };
                Message::View(ViewMessage::Run(index))
            }
            Message::View(ViewMessage::RunFloorCatalog(key)) => {
                self.catalog.open_from_floor = false;
                let Some(index) = self.catalog_index(&key) else {
                    return self
                        .select_on_other_network(&key, launcher_catalog::PendingIntent::Open)
                        .unwrap_or_else(Task::none);
                };
                self.catalog.open_from_floor = self.catalog.selected.as_ref() == Some(&key)
                    && self.catalog.mode == launcher_catalog::LauncherMode::Cubes;
                if self.catalog.open_from_floor {
                    self.catalog.floor_open_generation =
                        self.catalog.floor_open_generation.wrapping_add(1);
                }
                Message::View(ViewMessage::Run(index))
            }
            Message::View(ViewMessage::RenameCatalog(key)) => {
                let Some(index) = self.catalog_index(&key) else {
                    return Task::none();
                };
                Message::View(ViewMessage::RenameCube(index))
            }
            Message::View(ViewMessage::DeleteCatalog(key)) => {
                let Some(index) = self.catalog_index(&key) else {
                    return Task::none();
                };
                Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::ShowModal(index)))
            }
            message => message,
        };
        let message = match message {
            Message::FocusedCubes { for_chain, res } => {
                if !self.can_refresh_cube_list() {
                    return Task::none();
                }
                Message::Checked { for_chain, res }
            }
            other => other,
        };
        self.update_inner(message)
    }

    fn update_inner(&mut self, message: Message) -> Task<Message> {
        if let Message::GlobalFeatureLoaded(request, enabled) = message {
            if request == self.global_feature_request {
                self.global_blake2b_enabled = enabled;
                return self.reload_global_settings();
            }
            return Task::none();
        }
        self.refresh_displayed_networks();
        if self.network.is_blake2b() && !self.permit_blake2b_launcher_message(&message) {
            return Task::none();
        }
        match message {
            Message::View(ViewMessage::Check) => {
                if self.local_count_pending {
                    self.local_count_reload_failed = false;
                    self.error = None;
                    self.reload()
                } else {
                    self.on_focus()
                }
            }
            Message::View(ViewMessage::RetryCheck) => {
                if matches!(self.state, State::Unchecked) {
                    self.check_failed = false;
                    self.error = None;
                    self.reload()
                } else {
                    self.on_focus()
                }
            }
            Message::View(ViewMessage::ImportWallet) => {
                let datadir_path = self.datadir_path.clone();
                let network = self.network;
                Task::perform(async move { (datadir_path, network) }, |(d, n)| {
                    Message::Install(d, n, UserFlow::AddWallet, None)
                })
            }
            Message::View(ViewMessage::CreateWallet) => {
                let datadir_path = self.datadir_path.clone();
                let network = self.network;
                Task::perform(async move { (datadir_path, network) }, |(d, n)| {
                    Message::Install(d, n, UserFlow::CreateWallet, None)
                })
            }
            Message::View(ViewMessage::RestoreFromRecoveryKit(cube_uuid)) => {
                self.restore_from_kit(cube_uuid)
            }
            Message::View(ViewMessage::ShowRecoveryMethodPicker(cube_uuid)) => {
                self.show_recovery_method(cube_uuid)
            }
            Message::View(ViewMessage::CloseRecoveryMethodPicker) => {
                self.recovery_method_modal = None;
                Task::none()
            }
            Message::View(ViewMessage::ShowCreateCube(show)) => self.show_create_cube(show),
            Message::View(ViewMessage::ShowRestoreAllNetworks(all)) => {
                self.restore_all_networks = all;
                Task::none()
            }
            Message::View(ViewMessage::RestoreWithPhoneOn {
                chain,
                cube_id,
                full_cube,
            }) => self.restore_with_phone_on(chain, cube_id, full_cube),
            Message::View(ViewMessage::CreateNetworkMenu(open)) => {
                self.set_create_network_menu(open)
            }
            Message::View(ViewMessage::ShowRestoreHub) => self.show_restore_hub(),
            Message::View(ViewMessage::ToggleRestoreAdvanced) => {
                self.restore_advanced = !self.restore_advanced;
                Task::none()
            }
            Message::View(ViewMessage::RestoreKitFile(message)) => {
                self.update_restore_kit_file(message)
            }
            Message::View(ViewMessage::ShowRestorePhone) => self.show_restore_phone(),
            Message::View(ViewMessage::ShowRecoverVault) => self.show_recover_vault(),
            Message::View(ViewMessage::RestoreFromAnyRecoveryKit) => self.restore_from_any_kit(),
            Message::View(ViewMessage::ShowImportBitcoin) => self.show_import_bitcoin(),
            // Lock recovery name and PIN inputs while its write runs, as words
            // and Cancel are locked.
            Message::View(
                ViewMessage::CubeNameEdited(_)
                | ViewMessage::PinInput(_)
                | ViewMessage::PinConfirmInput(_),
            ) if self.creating_cube && matches!(self.state, State::RecoveryInput) => Task::none(),
            Message::View(ViewMessage::CubeNameEdited(name)) => {
                self.create_cube_name.value = name;
                self.create_cube_name.valid = !self.create_cube_name.value.trim().is_empty();
                self.error = None; // Clear error when user makes changes
                Task::none()
            }
            Message::View(ViewMessage::PinInput(msg)) => {
                self.error = None;
                self.create_cube_pin
                    .update(msg)
                    .map(|m| Message::View(ViewMessage::PinInput(m)))
            }
            Message::View(ViewMessage::PinConfirmInput(msg)) => {
                self.error = None;
                self.create_cube_pin_confirm
                    .update(msg)
                    .map(|m| Message::View(ViewMessage::PinConfirmInput(m)))
            }
            Message::View(ViewMessage::TogglePasskeyMode(enabled)) => {
                // Import sets a PIN only: a passkey can't hold an imported
                // secret.
                self.passkey_mode = enabled
                    && feature_flags::passkey_creation_available()
                    && self.pending_bitcoin_import.is_none();
                self.error = None;
                Task::none()
            }
            Message::View(ViewMessage::CreateCube) => self.begin_create_cube(),
            Message::StartRecovery => {
                self.state = State::RecoveryInput;
                self.recovery_active_index = None;
                self.recovery_step = RecoveryStep::Phrase;
                Task::none()
            }
            Message::View(ViewMessage::RestoreGhostFromKitFile(uuid)) => {
                self.restore_ghost_from_kit_file(uuid)
            }
            Message::View(ViewMessage::ImportGhostWithPhrase(uuid)) => {
                let Some(ghost) = self.remote_cubes.iter().find(|cube| cube.uuid == uuid) else {
                    return Task::none();
                };
                // A ghost's face is shown only on its own network.
                let Some(network) = launcher_catalog::ghost_chain(ghost) else {
                    return Task::none();
                };
                if let Some(reason) = self.chain_availability(network).reason() {
                    self.set_error(reason.to_string());
                    return Task::none();
                }
                self.network = network;
                self.ghost_import = Some(GhostImport {
                    uuid: ghost.uuid.clone(),
                    name: ghost.name.clone(),
                    encryption_pubkey: ghost.encryption_pubkey.clone(),
                    network,
                    account: self.connect_account_id(),
                });
                self.create_cube_name = coincube_ui::component::form::Value {
                    value: catalog_display_name(&ghost.name),
                    warning: None,
                    valid: true,
                };
                self.create_cube_pin = pin_input::PinInput::new();
                self.create_cube_pin_confirm = pin_input::PinInput::new();
                self.clear_recovery_words();
                self.catalog.dismiss_popovers();
                self.catalog.selected = None;
                self.catalog.motion = None;
                self.restore_hub = false;
                self.restore_phone = false;
                self.restore_recover_vault = false;
                self.restore_kit_file = None;
                self.pending_bitcoin_import = None;
                self.error = None;
                self.ghost_phrase_matched = false;
                self.local_restore = false;
                self.local_restore_ids = None;
                self.restore_phrase_error = None;
                self.restore_existing = None;
                self.recovery_step = RecoveryStep::Phrase;
                self.update(Message::StartRecovery)
            }
            Message::View(ViewMessage::RestoreFromPhrase) => self.start_local_restore(),
            Message::View(ViewMessage::OpenCubeAlreadyHere(id)) => {
                if self.creating_cube
                    || !self.showing_local_restore()
                    || !matches!(self.restore_existing.as_deref(), Some((found, _, true)) if *found == id)
                {
                    return Task::none();
                }
                // Cancel zeroes the form and reads the list again; the
                // Cube opens once that list shows it.
                let task = self.cancel_recovery();
                self.open_cube_when_listed(id);
                task
            }
            Message::View(ViewMessage::CreationBackup(msg)) => self.update_creation_backup(msg),
            Message::View(ViewMessage::CreationBackupBypassRequested) => {
                self.request_creation_backup_bypass()
            }
            Message::View(ViewMessage::CreationBackupAcknowledgeBypass(acknowledged)) => {
                self.acknowledge_creation_backup_bypass(acknowledged)
            }
            Message::View(ViewMessage::CreationBackupBypassConfirmed) => {
                self.confirm_creation_backup_bypass()
            }
            Message::View(ViewMessage::CreationBackupChoiceRequested) => {
                self.choose_creation_backup()
            }
            Message::View(ViewMessage::CreationKitRequested) => self.request_creation_kit(),
            Message::View(ViewMessage::CreationKit(msg)) => self.update_creation_kit(msg),
            Message::View(ViewMessage::CreationKitFlow(msg)) => self.update_creation_kit_flow(msg),
            Message::View(ViewMessage::CreationBackupContinue) => self.finish_creation_backup(),
            Message::View(ViewMessage::CancelCreationBackup) => {
                self.abandon_creation_backup();
                Task::none()
            }
            Message::CubeCreated(res) => self.cube_created(res),
            // --- Passkey ceremony flow ---
            Message::PasskeyWindowId(window_id) => self.attach_passkey_webview(window_id),
            Message::PasskeyWebviewUpdate(msg) => self.update_passkey_webview(msg),
            Message::CubeRemoteRegistered {
                cube_id,
                network,
                result,
            } => self.cube_remote_registered(cube_id, network, result),
            Message::CatchUpSyncFinished(Err(())) => {
                // The round never ran, so it has no verdict to give. Keep the
                // reasons already on record: wiping them here would drop a
                // Cube back to "it will sync automatically in a moment" — the
                // false promise this whole map exists to replace — on nothing
                // more than a flaky `list_cubes` during a sign-in.
                Task::none()
            }
            Message::CatchUpSyncFinished(Ok(outcomes)) => self.catch_up_sync_finished(outcomes),
            Message::CubeLimitsLoaded(result) => self.cube_limits_loaded(result),
            Message::PasskeyCeremonyResult(result) => self.finish_passkey_ceremony(result),
            Message::CancelPasskeyCeremony => self.cancel_passkey_ceremony(),
            #[cfg(target_os = "macos")]
            Message::NativePasskeyTick => self.poll_native_passkey(),
            #[cfg(not(target_os = "macos"))]
            Message::NativePasskeyTick => Task::none(),
            Message::NetworkCatalogLoaded {
                generation,
                chain,
                cubes,
            } => self.network_catalog_loaded(generation, chain, cubes),
            Message::RemoteCubesLoaded {
                request_id,
                result,
                connect_off,
                marks,
            } => self.apply_remote_cubes(request_id, result, connect_off, marks),
            Message::CubeRemoteUpdated {
                cube_id,
                network,
                result,
            } => self.cube_remote_updated(cube_id, network, result),
            Message::CubeBackupDeleted(result) => self.cube_backup_deleted(result),
            Message::RemoteCubeDeleted(result) => self.remote_cube_deleted(result),
            Message::CubeRenamed(result) => self.cube_renamed(result),
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::ShowModalFor {
                cube_id,
                chain,
            })) => self.show_delete_for(cube_id, chain),
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::ShowModal(i))) => {
                self.show_delete_modal(i)
            }
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::ShowRemoteModal(uuid))) => {
                self.show_remote_delete_modal(uuid)
            }
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::CloseRemoteModal)) => {
                self.close_remote_delete_modal()
            }
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::RemoteNameInput(name))) => {
                self.edit_remote_delete_name(name)
            }
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::RestoreInstead(uuid))) => {
                self.restore_remote_instead(uuid)
            }
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::ConfirmRemoteDelete(
                uuid,
            ))) => self.confirm_remote_delete(uuid),
            Message::View(ViewMessage::SelectNetwork(network)) => self.select_network(network),
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::Deleted)) => {
                self.local_cube_deleted()
            }
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::CloseModal)) => {
                self.close_delete_modal()
            }
            Message::Checked { for_chain, res } => self.checked_result(for_chain, res),
            Message::View(ViewMessage::Run(index)) => self.run_cube(index),
            Message::View(ViewMessage::ToggleRecoveryCheckBox) => Task::none(),
            Message::View(ViewMessage::RecoveryWordInput { index, word }) => {
                self.edit_recovery_word(index, word)
            }
            Message::View(ViewMessage::SelectRecoverySuggestion { index, word }) => {
                self.select_recovery_suggestion(index, word)
            }
            Message::View(ViewMessage::VerifyRecoveryPhrase) => self.verify_recovery_phrase(),
            Message::View(ViewMessage::RecoveryBackToPhrase) => self.recovery_back_to_phrase(),
            Message::View(ViewMessage::SubmitRecovery) => self.submit_recovery(),
            Message::View(ViewMessage::CancelRecovery) => self.cancel_recovery(),

            Message::View(ViewMessage::OpenConnect(sub)) => self.open_connect_section(sub),
            Message::View(ViewMessage::FocusLauncher) => self.focus_launcher(),
            Message::CloseConnectSheet => Task::none(),

            // Heir clicked "Recover" on an actionable row: launch the installer's
            // inheritance-recovery flow (COIN-377 PR 3). Intercepted here (not
            // forwarded to the panel) because launching the installer is a
            // home-level action — the heir's authenticated Connect client is
            // threaded into the installer Context so the decrypt step can fetch
            // the envelopes + build the gRPC relay client.
            Message::View(ViewMessage::RecoverVault(RecoverVaultMessage::Launch {
                cube_id,
                full_cube,
            })) => self.launch_inherited_recovery(cube_id, full_cube),
            Message::View(ViewMessage::RecoverVault(msg)) => {
                // Forward to the discovery panel with the heir's authenticated
                // Connect client; map the panel's task back into home messages.
                // The session generation lets the panel drop a list fetch that
                // resolves after a logout / account switch.
                let client = self.connect_account.authenticated_client();
                let gen = self.connect_account.session_generation();
                self.recover_vault
                    .update(msg, client, gen)
                    .map(|m| Message::View(ViewMessage::RecoverVault(m)))
            }

            // Owner chose passwordless phone recovery for a Cube: launch the
            // installer's owner-keychain flow (PLAN-owner-keychain-recovery).
            // Launching the installer is a home-level action — the owner's
            // authenticated Connect client is threaded into the installer
            // Context for the decrypt step.
            Message::View(ViewMessage::RestoreWithPhone { cube_id, full_cube }) => {
                self.restore_with_phone(cube_id, full_cube)
            }

            Message::View(ViewMessage::RenameCube(index)) => self.show_rename_modal(index),
            Message::View(ViewMessage::RenameCubeNameEdited(name)) => self.edit_rename_name(name),
            Message::View(ViewMessage::RenameCubeConfirm) => self.confirm_rename(),
            Message::View(ViewMessage::RenameCubeCancel) => self.close_rename_modal(),

            Message::PersistDuressEnrollment(payload) => self.persist_duress_enrollment(payload),
            Message::ArmLocalDuressCubes(payload) => self.arm_local_duress_cubes(payload),
            Message::View(ViewMessage::ConnectAccount(
                ConnectAccountMessage::OpenRecoveryService(target),
            )) => self.open_recovery_service(target),
            Message::RecoveryServiceResolved {
                target,
                session_generation,
                user_id,
                request,
                result,
            } => {
                self.recovery_service_resolved(target, session_generation, user_id, request, result)
            }
            Message::View(
                view @ (ViewMessage::ConnectAccount(_) | ViewMessage::ConnectSheetAccount(_)),
            ) => self.update_connect_account(view),

            Message::View(ViewMessage::DismissAdvisoryNotice) => self.dismiss_advisory(),

            Message::View(ViewMessage::OpenUrl(url)) => {
                if let Err(e) = crate::browser::open_url(&url) {
                    log::error!("[LAUNCHER] Error opening '{}': {}", url, e);
                }
                Task::none()
            }

            _ => self.update_delete_modal(message),
        }
    }

    fn request_creation_backup_bypass(&mut self) -> Task<Message> {
        // Not while the kit is being sealed or saved: that result decides
        // what the Cube is written with, and taking the acknowledgement
        // underneath it would race two finalizers.
        //
        // Never from "Create your Recovery Kit": creation is finished by
        // saving a kit (design decision, 2 Dec). Only the old backup hub,
        // which the integration-tests QA runner still drives, offers it.
        if self.creation_kit_in_flight()
            || self.creation_backup_hub().any()
            || matches!(
                self.state,
                State::CreationBackup(CreationBackupStep::Kit(_))
            )
        {
            // A finished backup is written by Continue; the bypass
            // would record "no backup" over it.
            return Task::none();
        }
        if matches!(self.state, State::CreationBackup(_)) {
            self.state = State::CreationBackup(CreationBackupStep::Bypass {
                acknowledged: false,
            });
            self.error = None;
        }
        Task::none()
    }

    fn acknowledge_creation_backup_bypass(&mut self, acknowledged: bool) -> Task<Message> {
        if let State::CreationBackup(CreationBackupStep::Bypass { .. }) = &self.state {
            self.state = State::CreationBackup(CreationBackupStep::Bypass { acknowledged });
        }
        Task::none()
    }

    fn confirm_creation_backup_bypass(&mut self) -> Task<Message> {
        // Only an *acknowledged* bypass proceeds. Reaching this message
        // with the box unticked means the view let a click through, and
        // the safe answer is to do nothing rather than create an
        // unbacked-up Cube the user never agreed to.
        if !matches!(
            self.state,
            State::CreationBackup(CreationBackupStep::Bypass { acknowledged: true })
        ) || self.creation_backup_hub().any()
        {
            return Task::none();
        }
        let bypass = creation_gate::CreationBackupBypass {
            at: chrono::Utc::now().timestamp(),
            // Verbatim, so a later support conversation is about the
            // same words the user actually agreed to.
            acknowledged: creation_gate::BYPASS_ACKNOWLEDGEMENT.to_string(),
        };
        // Same acknowledgement, same recorded evidence, either shape of
        // Cube. Only the write differs: a passkey Cube has no seed file
        // or device secret to mint.
        if self.creating_passkey_cube() {
            self.finalize_passkey_cube_creation(false, Some(bypass), None)
        } else {
            self.finalize_cube_creation(false, Some(bypass), None)
        }
    }

    fn choose_creation_backup(&mut self) -> Task<Message> {
        // Never while the kit is being sealed or saved: that result decides
        // what the Cube is written with. And never from "Create your Recovery
        // Kit", which has no way to the old hub: "Back up now" is the bypass
        // screen's.
        if self.creation_kit_in_flight()
            || matches!(
                self.state,
                State::CreationBackup(CreationBackupStep::Kit(_))
            )
        {
            return Task::none();
        }
        if matches!(self.state, State::CreationBackup(_)) {
            self.scrub_creation_kit();
            self.state = State::CreationBackup(CreationBackupStep::Choice);
            self.error = None;
        }
        Task::none()
    }

    /// The kit is being sealed, or a copy of it saved: its result decides
    /// what the Cube is written with.
    fn creation_kit_in_flight(&self) -> bool {
        matches!(
            self.state,
            State::CreationBackup(CreationBackupStep::Kit(creation_kit::KitStep::Packing))
        ) || self.creation_kit.busy()
    }

    fn attach_passkey_webview(&mut self, window_id: iced_wry::ExtractedWindowId) -> Task<Message> {
        if let Some(ceremony) = &mut self.passkey_ceremony {
            if !ceremony.create_webview(window_id) {
                self.creating_cube = false;
                self.passkey_ceremony = None;
                self.error = Some(
                    "Failed to open passkey webview. Check your system's WebView support."
                        .to_string(),
                );
            }
        }
        Task::none()
    }

    fn update_passkey_webview(&mut self, msg: iced_wry::IcedWryMessage) -> Task<Message> {
        if let Some(ceremony) = &mut self.passkey_ceremony {
            ceremony.webview_manager.update(msg);

            // Poll for IPC result
            if let Some(result) = ceremony.try_recv_result() {
                return Task::done(Message::PasskeyCeremonyResult(result));
            }
        }
        Task::none()
    }

    fn cube_remote_registered(
        &mut self,
        cube_id: String,
        network: ChainId,
        result: Result<CubeResponse, String>,
    ) -> Task<Message> {
        let open = self.open_after_registration.as_ref() == Some(&cube_id);
        if open {
            self.open_after_registration = None;
            self.open_created_cube = Some(cube_id.clone());
        }
        match result {
            Ok(resp) => {
                log::info!(
                    "[LAUNCHER] Cube {} registered remotely (server ID: {})",
                    resp.uuid,
                    resp.id
                );
                self.cube_sync_errors.remove(&cube_id);
                let network_dir = self.datadir_path.network_directory(network);
                // The owner was recorded on disk when the Cube was created
                // (PIN, passkey or phrase restore).
                // Whoever is active when this reply lands may be a different
                // account (or one that signed in after a signed-out
                // creation), so an ownerless Cube stays ownerless.
                Task::perform(
                    async move {
                        settings::mark_cube_synced(&network_dir, &cube_id, None)
                            .await
                            .ok();
                    },
                    |_| Message::View(ViewMessage::Check),
                )
            }
            Err(e) => {
                log::warn!(
                    "[LAUNCHER] Failed to register cube {} remotely: {}",
                    cube_id,
                    e
                );
                // Keep the reason: this is the only signal the Cubes list
                // has that the Cube is not merely mid-sync.
                self.cube_sync_errors.insert(cube_id, e);
                // The Cube still opens; the catch-up sync registers it.
                if open {
                    self.reload()
                } else {
                    Task::none()
                }
            }
        }
    }

    fn finish_passkey_ceremony(
        &mut self,
        result: Result<CeremonyOutcome, passkey_svc::PasskeyError>,
    ) -> Task<Message> {
        // Close the ceremony webview
        if let Some(mut ceremony) = self.passkey_ceremony.take() {
            ceremony.close();
        }

        match result {
            Ok(CeremonyOutcome::Registered(registration)) => {
                // Shared with the native macOS path: one place decides
                // what a successful registration does, so the two
                // ceremony backends cannot drift on whether the Cube is
                // gated (they did — this one persisted immediately).
                self.passkey_registration_succeeded(
                    registration.credential_id.clone(),
                    &registration.prf_output,
                )
            }
            Ok(CeremonyOutcome::Authenticated(_auth)) => {
                // Authentication during creation shouldn't happen,
                // but handle gracefully.
                self.creating_cube = false;
                self.error =
                    Some("Unexpected authentication response during registration.".to_string());
                Task::none()
            }
            Err(e) => {
                self.creating_cube = false;
                // `Display` is the developer string ("Passkey ceremony
                // failed: …"); the user gets the registration copy, and
                // the detail goes to the log where it is of use.
                tracing::warn!("passkey registration failed: {e}");
                self.error = Some(e.registration_message());
                Task::none()
            }
        }
    }

    fn cancel_passkey_ceremony(&mut self) -> Task<Message> {
        if let Some(mut ceremony) = self.passkey_ceremony.take() {
            ceremony.close();
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(ceremony) = self.native_passkey_ceremony.take() {
                ceremony.cancel();
            }
        }
        self.creating_cube = false;
        Task::none()
    }

    #[cfg(target_os = "macos")]
    fn poll_native_passkey(&mut self) -> Task<Message> {
        use crate::services::passkey::macos::NativeOutcome;
        let outcome = self
            .native_passkey_ceremony
            .as_ref()
            .and_then(|c| c.try_recv());
        let Some(outcome) = outcome else {
            return Task::none();
        };
        // Drop the ceremony now that we have a result.
        self.native_passkey_ceremony = None;

        match outcome {
            NativeOutcome::Registered {
                credential_id,
                prf_output,
            } => {
                // Same shared transition as the webview ceremony.
                self.passkey_registration_succeeded_raw(&credential_id, &prf_output)
            }
            NativeOutcome::Authenticated { .. } => {
                self.creating_cube = false;
                self.error =
                    Some("Unexpected authentication response during registration.".to_string());
                Task::none()
            }
            NativeOutcome::Failed(e) => {
                self.creating_cube = false;
                // Registration, not unlock — but the same rule applies:
                // a cancelled Touch ID prompt must read as "nothing
                // happened", not as a failure the user has to interpret.
                // Nothing has been written to disk at this point, which
                // is why `registration_message` and not `user_message`:
                // the unlock copy would name a Cube that doesn't exist
                // and send the user to a Recovery Kit they can't have.
                tracing::warn!("passkey registration failed: {e}");
                self.error = Some(e.registration_message());
                Task::none()
            }
        }
    }

    fn permit_blake2b_launcher_message(&mut self, message: &Message) -> bool {
        // Explicitly supported launcher actions only: the Create Cube
        // journey (name, PIN or passkey, backup), opening, renaming and
        // deleting a Cube, and bringing a Connect Cube back from its
        // recovery phrase, its Recovery Kit or a paired phone. Its Vault
        // is created from inside the Cube. No Bitcoin wallet import or
        // duress completion route.
        let allowed = match message {
            // An unfinished import's Cube is never on this chain; its
            // request switches the Launcher to the Cube's network.
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::ShowModalFor {
                chain,
                ..
            })) => !chain.is_blake2b(),
            Message::View(view) => matches!(
                view,
                ViewMessage::CreateCube
                    | ViewMessage::ShowCreateCube(_)
                    | ViewMessage::CubeNameEdited(_)
                    | ViewMessage::PinInput(_)
                    | ViewMessage::PinConfirmInput(_)
                    | ViewMessage::TogglePasskeyMode(_)
                    | ViewMessage::CreationBackup(_)
                    | ViewMessage::CreationBackupBypassRequested
                    | ViewMessage::CreationBackupChoiceRequested
                    | ViewMessage::CreationBackupContinue
                    | ViewMessage::CreationBackupAcknowledgeBypass(_)
                    | ViewMessage::CreationBackupBypassConfirmed
                    | ViewMessage::CancelCreationBackup
                    | ViewMessage::CreationKitRequested
                    | ViewMessage::CreationKit(_)
                    | ViewMessage::CreationKitFlow(_)
                    | ViewMessage::CreateNetworkMenu(_)
                    | ViewMessage::ShowRestoreHub
                    | ViewMessage::ShowRestorePhone
                    | ViewMessage::ShowRestoreAllNetworks(_)
                    | ViewMessage::SelectNetwork(_)
                    | ViewMessage::Check
                    | ViewMessage::RetryCheck
                    | ViewMessage::Run(_)
                    | ViewMessage::ConnectAccount(_)
                    | ViewMessage::ConnectSheetAccount(_)
                    | ViewMessage::ToggleTheme
                    | ViewMessage::OpenAppPreferences
                    | ViewMessage::ChangeDevicePreference(_)
                    | ViewMessage::OpenConnect(_)
                    | ViewMessage::FocusLauncher
                    | ViewMessage::OpenUrl(_)
                    | ViewMessage::DismissAdvisoryNotice
                    | ViewMessage::RenameCube(_)
                    | ViewMessage::RenameCubeNameEdited(_)
                    | ViewMessage::RenameCubeConfirm
                    | ViewMessage::RenameCubeCancel
                    | ViewMessage::RestoreGhostFromKitFile(_)
                    | ViewMessage::ImportGhostWithPhrase(_)
                    | ViewMessage::RecoveryWordInput { .. }
                    | ViewMessage::SelectRecoverySuggestion { .. }
                    | ViewMessage::VerifyRecoveryPhrase
                    | ViewMessage::RecoveryBackToPhrase
                    | ViewMessage::SubmitRecovery
                    | ViewMessage::CancelRecovery
                    | ViewMessage::RestoreFromRecoveryKit(_)
                    | ViewMessage::RestoreFromAnyRecoveryKit
                    | ViewMessage::RestoreWithPhone { .. }
                    | ViewMessage::RestoreWithPhoneOn { .. }
                    | ViewMessage::ShowRecoveryMethodPicker(_)
                    | ViewMessage::CloseRecoveryMethodPicker
                    | ViewMessage::DeleteCube(
                        DeleteCubeMessage::ShowModal(_)
                            | DeleteCubeMessage::CloseModal
                            | DeleteCubeMessage::Confirm(_)
                            | DeleteCubeMessage::DeleteConnectBackup(_)
                            | DeleteCubeMessage::Deleted
                            | DeleteCubeMessage::DaemonStopped(_)
                            | DeleteCubeMessage::PinInput(_)
                            | DeleteCubeMessage::PasskeyChecked { .. }
                            | DeleteCubeMessage::ConnectKitStatusLoaded { .. }
                            | DeleteCubeMessage::ShowRemoteModal(_)
                            | DeleteCubeMessage::CloseRemoteModal
                            | DeleteCubeMessage::RemoteNameInput(_)
                            | DeleteCubeMessage::ConfirmRemoteDelete(_)
                            | DeleteCubeMessage::RestoreInstead(_)
                    )
            ),
            Message::StartRecovery
            | Message::Checked { .. }
            | Message::CubeLimitsLoaded(_)
            | Message::RemoteCubesLoaded { .. }
            | Message::NetworkCatalogLoaded { .. }
            | Message::ConnectSignedInBubble
            | Message::CloseConnectSheet
            | Message::RecoveryServiceResolved { .. }
            | Message::CatchUpSyncFinished(_)
            | Message::CubeRemoteRegistered { .. }
            | Message::CubeRemoteUpdated { .. }
            | Message::CubeCreated(_)
            | Message::CubeBackupDeleted(_)
            | Message::RemoteCubeDeleted(_)
            | Message::CubeRenamed(_)
            | Message::PasskeyWindowId(_)
            | Message::PasskeyWebviewUpdate(_)
            | Message::PasskeyCeremonyResult(_)
            | Message::CancelPasskeyCeremony
            | Message::NativePasskeyTick => true,
            _ => false,
        };
        if !allowed {
            self.set_error("Bitcoin Blake2b Cubes can't be imported or restored here yet");
            return false;
        }
        // Nothing on the Create Cube or recovery-phrase journey runs while
        // this chain is unavailable: no seed, keystore or passkey work starts.
        if matches!(
            message,
            Message::View(
                ViewMessage::CreateCube
                    | ViewMessage::ShowCreateCube(true)
                    | ViewMessage::Run(_)
                    | ViewMessage::TogglePasskeyMode(_)
                    | ViewMessage::CreationBackup(_)
                    | ViewMessage::CreationBackupBypassConfirmed
                    | ViewMessage::CreationBackupContinue
                    | ViewMessage::CreationKitRequested
                    | ViewMessage::CreationKit(_)
                    | ViewMessage::CreationKitFlow(_)
                    | ViewMessage::VerifyRecoveryPhrase
                    | ViewMessage::SubmitRecovery
            )
        ) {
            if let Some(reason) = self.chain_availability(self.network).reason() {
                self.set_error(reason.to_string());
                return false;
            }
        }
        true
    }

    fn restore_with_phone_on(
        &mut self,
        chain: ChainId,
        cube_id: u64,
        full_cube: bool,
    ) -> Task<Message> {
        let switch = if chain == self.network {
            Task::none()
        } else {
            self.update_inner(Message::View(ViewMessage::SelectNetwork(chain)))
        };
        if self.network != chain {
            // The switch was refused; its reason is on screen.
            return switch;
        }
        Task::batch([
            switch,
            self.update_inner(Message::View(ViewMessage::RestoreWithPhone {
                cube_id,
                full_cube,
            })),
        ])
    }

    fn show_restore_hub(&mut self) -> Task<Message> {
        // Leaving a path for the Overview drops that path's intent;
        // the Cube name and PIN stay as entered (unless leaving phrase restore,
        // which zeroes the phrase and PIN).
        let leaving_phrase = self.showing_local_restore();
        if self.creating_cube
            || !(leaving_phrase || matches!(self.state, State::Cubes { .. } | State::NoCube { .. }))
        {
            return Task::none();
        }
        let reload = if leaving_phrase {
            self.close_local_restore_to_hub();
            self.reload()
        } else {
            Task::none()
        };
        self.catalog.dismiss_popovers();
        self.pending_bitcoin_import = None;
        // Arriving from outside the Overview closes Advanced restore again.
        if !self.restore_hub
            || self.restore_phone
            || self.restore_recover_vault
            || self.restore_kit_file.is_some()
        {
            self.restore_advanced = false;
        }
        self.restore_hub = true;
        self.restore_phone = false;
        self.restore_recover_vault = false;
        self.restore_kit_file = None;
        self.restore_all_networks = false;
        if let State::Cubes { create_cube, .. } | State::NoCube { create_cube } = &mut self.state {
            *create_cube = true;
        }
        self.error = None;
        reload
    }

    fn show_restore_phone(&mut self) -> Task<Message> {
        let leaving_phrase = self.showing_local_restore();
        if self.creating_cube
            || !(leaving_phrase || matches!(self.state, State::Cubes { .. } | State::NoCube { .. }))
            || !feature_flags::OWNER_KEYCHAIN_RECOVERY_ENABLED
        {
            return Task::none();
        }
        let reload = if leaving_phrase {
            self.close_local_restore_to_hub();
            self.reload()
        } else {
            Task::none()
        };
        self.catalog.dismiss_popovers();
        self.pending_bitcoin_import = None;
        self.restore_hub = true;
        self.restore_phone = true;
        self.restore_recover_vault = false;
        self.restore_kit_file = None;
        if let State::Cubes { create_cube, .. } | State::NoCube { create_cube } = &mut self.state {
            *create_cube = true;
        }
        self.error = None;
        reload
    }

    fn show_recover_vault(&mut self) -> Task<Message> {
        let leaving_phrase = self.showing_local_restore();
        if self.creating_cube
            || !self.recover_vault_offered()
            || !(leaving_phrase || matches!(self.state, State::Cubes { .. } | State::NoCube { .. }))
        {
            return Task::none();
        }
        let reload = if leaving_phrase {
            self.close_local_restore_to_hub();
            self.reload()
        } else {
            Task::none()
        };
        self.catalog.dismiss_popovers();
        self.catalog.pending_select = None;
        self.pending_bitcoin_import = None;
        self.restore_hub = true;
        self.restore_phone = false;
        self.restore_recover_vault = true;
        self.restore_kit_file = None;
        if let State::Cubes { create_cube, .. } | State::NoCube { create_cube } = &mut self.state {
            *create_cube = true;
        }
        self.error = None;
        let load = if !self.recover_vault.is_loaded() {
            let client = self.connect_account.authenticated_client();
            let gen = self.connect_account.session_generation();
            self.recover_vault
                .update(RecoverVaultMessage::Load, client, gen)
                .map(|m| Message::View(ViewMessage::RecoverVault(m)))
        } else {
            Task::none()
        };
        Task::batch([reload, load])
    }

    fn persist_duress_enrollment(
        &mut self,
        payload: app::message::DuressEnrollmentPayload,
    ) -> Task<Message> {
        // Drop a completion that outlived its Connect session: a logout
        // or session reset bumps `session_generation`, and persisting
        // now would arm the duress PIN + DuressLocalState for an account
        // the user is no longer signed into.
        if payload.gen != self.connect_account.session_generation() {
            log::warn!("duress: ignoring enrollment completion from a stale session");
            return Task::none();
        }
        let app::message::DuressEnrollmentPayload {
            duress_pin,
            duress_code,
            account_id,
            decoy,
            ..
        } = payload;
        // The persist waits for the duress operation lock: it asks this
        // again before it writes.
        let session = self.connect_account.session_watch();
        Task::perform(
            app::persist_duress_enrollment_with_decoy_in_session(
                self.datadir_path.clone(),
                duress_pin,
                duress_code,
                account_id,
                decoy,
                Some(session),
            ),
            |res| res,
        )
        .then(|res| match res {
            Ok(false) => {
                log::warn!("duress: enrollment not persisted: its session ended first");
                Task::none()
            }
            Ok(true) => Task::batch([
                // Reflect the enabled state only now that the duress PIN
                // is actually armed on every Cube.
                Task::done(Message::View(ViewMessage::ConnectAccount(
                    ConnectAccountMessage::Duress(
                        app::view::DuressMessage::EnrollmentPersisted,
                    ),
                ))),
                Task::done(Message::View(ViewMessage::Check)),
            ]),
            Err(e) => {
                log::error!("duress: failed to persist enrollment: {e}");
                // Surface via the Connect panel's error display.
                Task::done(Message::View(ViewMessage::ConnectAccount(
                    ConnectAccountMessage::Error(crate::user_error::UserError::logged(
                        "Couldn't finish enabling duress mode",
                        "Try again. If it keeps failing, contact support and quote the reference below.",
                        crate::user_error::CC_API_BADRESP,
                        true,
                        e,
                    )),
                )))
            }
        })
    }

    fn arm_local_duress_cubes(
        &mut self,
        payload: app::message::DuressLocalArmPayload,
    ) -> Task<Message> {
        if payload.gen != self.connect_account.session_generation() {
            log::warn!("duress: ignoring local arming request from a stale session");
            return Task::none();
        }
        let app::message::DuressLocalArmPayload {
            duress_pin,
            decoy,
            account_id,
            registered_code,
            gen,
            attempt,
        } = payload;
        let session = self.connect_account.session_watch();
        Task::perform(
            app::arm_local_cubes_for_duress_in_session(
                self.datadir_path.clone(),
                duress_pin,
                decoy,
                account_id,
                registered_code,
                Some(session),
            ),
            |res| res,
        )
        .then(move |res| match res {
            Ok(false) => {
                log::warn!("duress: local arming aborted: its session ended first");
                Task::none()
            }
            Ok(true) => Task::batch([
                Task::done(Message::View(ViewMessage::ConnectAccount(
                    ConnectAccountMessage::Duress(app::view::DuressMessage::LocalArmComplete(
                        Ok(()),
                        gen,
                        attempt,
                    )),
                ))),
                Task::done(Message::View(ViewMessage::Check)),
            ]),
            Err(e) => Task::done(Message::View(ViewMessage::ConnectAccount(
                ConnectAccountMessage::Duress(app::view::DuressMessage::LocalArmComplete(
                    Err(e),
                    gen,
                    attempt,
                )),
            ))),
        })
    }

    fn open_recovery_service(&mut self, target: RecoveryServiceTarget) -> Task<Message> {
        if !matches!(
            self.connect_account.active_sub,
            app::menu::ConnectSubMenu::Overview
        ) || !self.connect_account.is_authenticated()
            || !matches!(
                &self.connect_account.recovery_services,
                RecoveryServicesState::Ready(rows)
                    if rows.iter().filter(|row| row.target == target).count() == 1
            )
        {
            return Task::none();
        }
        let (Some(client), Some(user)) = (
            self.connect_account.authenticated_client(),
            self.connect_account.user.as_ref(),
        ) else {
            return Task::none();
        };
        let user_id = user.id;
        let session_generation = self.connect_account.session_generation();
        self.recovery_open_request = self.recovery_open_request.wrapping_add(1);
        let request = self.recovery_open_request;
        self.connect_account.error = None;
        let datadir = self.datadir_path.clone();
        let resolve_target = target.clone();
        Task::perform(
            async move {
                let cubes = client
                    .list_cubes()
                    .await
                    .map_err(|error| error.to_string())?;
                resolve_recovery_service_destination(&datadir, &resolve_target, &cubes)
            },
            move |result| Message::RecoveryServiceResolved {
                target: target.clone(),
                session_generation,
                user_id,
                request,
                result,
            },
        )
    }

    fn focus_launcher(&mut self) -> Task<Message> {
        self.catalog.dismiss_popovers();
        self.leave_recovery_services();
        self.on_focus()
    }

    fn open_connect_section(&mut self, sub: app::menu::ConnectSubMenu) -> Task<Message> {
        self.prepare_for_connect_sheet();
        // Duress launch kill-switch backstop: a deep-linked or otherwise
        // programmatic navigation to the Duress section while it's gated
        // off (the nav hides the entry, so a click can't produce this)
        // redirects to Overview — fail-closed, hidden not greyed, the
        // same shape as the Marketplace route guard. See
        // `ConnectAccountPanel::show_duress`.
        let sub = if matches!(sub, app::menu::ConnectSubMenu::Duress)
            && !self.connect_account.show_duress()
        {
            app::menu::ConnectSubMenu::Overview
        } else {
            sub
        };
        if !matches!(sub, app::menu::ConnectSubMenu::Overview) {
            self.leave_recovery_services();
        }
        self.connect_account.active_sub = sub;
        self.load_connect_section_data()
    }

    fn load_connect_section_data(&mut self) -> Task<Message> {
        // If navigating to Connect and not yet initialized, trigger Init
        if matches!(
            self.connect_account.step,
            crate::app::state::connect::ConnectFlowStep::CheckingSession
        ) {
            return map_connect_task(
                self.connect_account
                    .update_message(ConnectAccountMessage::Init),
            );
        }
        if !self.connect_account.is_authenticated() {
            return Task::none();
        }
        match self.connect_account.active_sub {
            // Load Security data on demand (mirrors App::set_current_panel)
            app::menu::ConnectSubMenu::Security => {
                map_connect_task(self.connect_account.reload_security())
            }
            // Load Overview summary counts on demand
            app::menu::ConnectSubMenu::Overview => {
                map_connect_task(self.connect_account.reload_overview())
            }
            // Load Contacts data on demand
            app::menu::ConnectSubMenu::Contacts => {
                map_connect_task(self.connect_account.reload_contacts())
            }
            // Load duress Emergency-contacts on demand (Estate Notifications).
            // `reload_duress_contacts` no-ops for non-Estate accounts, so this
            // never fires a request that would just 403.
            app::menu::ConnectSubMenu::Duress => map_connect_task(iced::Task::batch([
                self.connect_account.reload_duress_contacts(),
                self.connect_account.reload_duress_cubes(),
                self.connect_account.reload_duress_state(),
            ])),
            app::menu::ConnectSubMenu::PlanBilling => Task::none(),
        }
    }

    fn update_connect_account(&mut self, view: ViewMessage) -> Task<Message> {
        let msg = match view {
            ViewMessage::ConnectAccount(msg) | ViewMessage::ConnectSheetAccount(msg) => msg,
            _ => unreachable!(),
        };
        if matches!(
            msg,
            ConnectAccountMessage::OpenPlanBilling | ConnectAccountMessage::RenewCurrentPlan
        ) {
            self.leave_recovery_services();
        }
        let deliberate_sign_out = matches!(&msg, ConnectAccountMessage::LogOut);
        let explicit_logout =
            deliberate_sign_out || matches!(&msg, ConnectAccountMessage::SessionRevokedLogOut);
        let email_before = self.connect_account.session_email();
        let ending_tokens = self.connect_account.ending_session_tokens();
        let gen_before = self.connect_account.session_generation();
        if deliberate_sign_out {
            self.connect_account.forget_shared_session_for_logout();
        } else if explicit_logout {
            self.connect_account.forget_shared_session_for_session_end();
        }
        let was_authenticated = self.connect_account.is_authenticated();
        let account_before = self.launcher_account_key();
        let task = map_connect_task(self.connect_account.update_message(msg));
        // `clear_session` records the mode it actually applied. A message that
        // does not tear the session down leaves this empty, and the message
        // inference below is the same fallback Home used before.
        let session_end_mode =
            self.connect_account
                .take_session_end_mode()
                .unwrap_or(if deliberate_sign_out {
                    app::state::connect::ConnectSessionEndMode::DeliberateSignOut
                } else {
                    app::state::connect::ConnectSessionEndMode::SessionEnded
                });
        let now_authenticated = self.connect_account.is_authenticated();
        let panel_session_cleared = self.connect_account.session_generation() != gen_before
            && self.connect_account.session_email().is_none()
            && self.connect_account.client.token().is_none();
        let scrub_cache = self.scrub_launcher_connect_cache(
            !now_authenticated && (was_authenticated || explicit_logout || panel_session_cleared),
            deliberate_sign_out,
            session_end_mode,
            email_before,
            ending_tokens,
        );
        let task = Task::batch([task, scrub_cache]);
        let task = self.refresh_launcher_cubes_after_account_change(task, account_before);
        self.refresh_displayed_networks();
        self.reconcile_launcher_session(was_authenticated, now_authenticated, explicit_logout);
        self.redirect_unavailable_duress();
        let tier_changed = self.sync_launcher_account_tier();

        // On first login: catch-up sync unsynced cubes + fetch limits
        if !was_authenticated && now_authenticated {
            return self.first_connect_login(task);
        }

        // A mid-session upgrade or downgrade changes which Cubes
        // Connect keeps on (billing v2: the oldest N per network), so
        // re-read the list for the Connect-off tags. The fetch claims a
        // new generation, so one started under the old tier is dropped.
        // The sign-in edge above already fetched.
        if tier_changed && now_authenticated {
            return Task::batch([task, self.fetch_remote_cubes()]);
        }

        task
    }

    fn scrub_launcher_connect_cache(
        &self,
        should_scrub: bool,
        deliberate_sign_out: bool,
        session_end_mode: app::state::connect::ConnectSessionEndMode,
        email: Option<String>,
        (ending_access_token, ending_refresh_token): (Option<String>, Option<String>),
    ) -> Task<Message> {
        if !should_scrub {
            return Task::none();
        }

        let datadir = self.datadir_path.clone();
        if deliberate_sign_out {
            crate::services::connect::client::cache::bump_token_scrub_epoch_for_chains(
                &datadir,
                crate::chain::ChainId::ALL,
            );
        }
        Task::future(async move {
            match session_end_mode {
                app::state::connect::ConnectSessionEndMode::DeliberateSignOut => {
                    crate::services::connect::client::cache::clear_tokens_in_chain_folders_for_email_or_active(
                        &datadir,
                        email.as_deref(),
                        crate::chain::ChainId::ALL,
                        None,
                    )
                    .await;
                }
                app::state::connect::ConnectSessionEndMode::SessionEnded => {
                    crate::services::connect::client::cache::clear_tokens_in_chain_folders_for_session_end(
                        &datadir,
                        email.as_deref(),
                        crate::chain::ChainId::ALL,
                        None,
                        ending_access_token.as_deref(),
                        ending_refresh_token.as_deref(),
                    )
                    .await;
                }
                app::state::connect::ConnectSessionEndMode::PreserveSavedSession => {}
            }
        })
        .discard()
    }

    fn refresh_launcher_cubes_after_account_change(
        &mut self,
        task: Task<Message>,
        account_before: (bool, Option<u32>),
    ) -> Task<Message> {
        // The Cube list is filtered by the signed-in account, so a sign-in,
        // sign-out, account switch or profile load must re-read it.
        if self.launcher_account_key() != account_before {
            // Drop the previous account's Cubes from what is cached now, so
            // they cannot be opened while the re-reads below are in flight,
            // or linger if one of them fails.
            self.hide_cached_foreign_cubes();
            // A creation's pending auto-open belongs to the account it was
            // queued under. Once that account is replaced, the Cube may be
            // hidden, and the open would otherwise fire when it returns.
            // (A profile loading for the same session is not a switch.)
            if account_before.1.is_some() && self.launcher_account_key().1 != account_before.1 {
                self.open_created_cube = None;
                self.open_after_registration = None;
            }
            // Other listed networks' Cubes are filtered when read, so they
            // are re-read too, or one account's Cubes would linger there.
            let others = self.refresh_network_catalog(true);
            Task::batch(vec![task, self.reload()].into_iter().chain(others))
        } else {
            task
        }
    }

    fn reconcile_launcher_session(
        &mut self,
        was_authenticated: bool,
        now_authenticated: bool,
        explicit_logout: bool,
    ) {
        // Update cached keyring state on login/logout transitions
        if was_authenticated != now_authenticated {
            self.has_stored_session = now_authenticated;
        }
        // A rejected stored-session refresh dispatches `LogOut` into
        // a fresh Home that is already unauthenticated. Treat that
        // explicit invalidation like a signed-in -> signed-out edge so
        // a pending post-install Split intent cannot survive and resume
        // after a later login.
        if !now_authenticated && (was_authenticated || explicit_logout) {
            self.server_cube_limit = None;
            // Refusal reasons are account-scoped: they say what
            // *that* account's server said about a Cube. The local
            // Cube outlives the sign-out, so leaving them keyed by
            // its id would show the previous account's refusal —
            // rendered with the new account's tier and limits — to
            // someone who may have slots to spare. Nothing else
            // clears them promptly: the next catch-up sync only
            // replaces them if it completes, and an aborted round
            // deliberately keeps what it already has.
            self.cube_sync_errors.clear();
            self.remote_cubes.clear();
            self.connect_off_cubes.clear();
            // Clearing alone isn't enough: a fetch issued for the
            // account we just left is still in flight and would
            // repopulate the list. Bump the generation so its
            // result is discarded on arrival.
            self.invalidate_remote_cubes();
            // Reset the heir discovery surface back to Idle so the
            // next sign-in re-fetches: otherwise its `Loaded` state
            // (and `is_loaded()` re-fetch guard) would persist and a
            // later account would see the prior account's vault rows.
            self.recover_vault = RecoverVaultPanel::new();
            // Leaving a signed-in session withdraws "Recover a Vault" from
            // Import or restore's path list, so return to the Overview instead
            // of staying on an item that is no longer offered.
            self.restore_recover_vault = false;
            // Drop any open recovery-method picker so it can't
            // reference a prior account's remote cube.
            self.recovery_method_modal = None;
        }
    }

    fn redirect_unavailable_duress(&mut self) {
        // Duress launch kill-switch backstop for a mid-session flip: if
        // the features refetch (or a duress-state change) that just flowed
        // through `update_message` turned the gate off while the user is
        // sitting on the Duress section, redirect to Overview. The surface
        // is hidden, not greyed, so a stale route must not keep rendering
        // it — a server flag flip propagates on the next `/connect/
        // features` poll without a restart. See `show_duress`.
        if matches!(
            self.connect_account.active_sub,
            app::menu::ConnectSubMenu::Duress
        ) && !self.connect_account.show_duress()
        {
            // Hiding the surface out from under an in-flight enrollment
            // wizard or step-up dialog: scrub its secrets the same way
            // Cancel would, so the flag flip can't strand duress
            // PINs/codes on the heap once the route is unreachable.
            self.connect_account.scrub_duress_dialogs();
            self.connect_account.active_sub = app::menu::ConnectSubMenu::Overview;
        }
    }

    fn sync_launcher_account_tier(&mut self) -> bool {
        // Sync account tier from the Connect plan data
        let old_tier = self.account_tier;
        self.account_tier =
            self.connect_account
                .plan
                .as_ref()
                .map_or(AccountTier::default(), |plan| match plan.tier() {
                    crate::services::coincube::PlanTier::Free => AccountTier::Free,
                    crate::services::coincube::PlanTier::Pro => AccountTier::Pro,
                    crate::services::coincube::PlanTier::Estate => AccountTier::Estate,
                });
        // When the plan tier changes (e.g. upgrade), invalidate the
        // cached server limit so `cube_limit()` uses the new tier
        // until fresh limits are fetched.
        let tier_changed = old_tier != self.account_tier;
        if tier_changed {
            self.server_cube_limit = None;
        }
        if let Err(e) = GlobalSettings::update_account_tier(
            &GlobalSettings::path(&self.datadir_path),
            self.account_tier,
        ) {
            log::error!("[LAUNCHER] Failed to persist account tier: {e}");
        }
        tier_changed
    }

    fn first_connect_login(&mut self, task: Task<Message>) -> Task<Message> {
        // The startup probe may precede Connect's session restore
        // and its local settings updates. Refresh the visible list
        // even when every Cube is already synced (so catch-up has
        // nothing to do). FocusedCubes preserves an in-progress form.
        let mut tasks = vec![task, self.on_focus()];

        // Tell the pane so it can rebroadcast the session
        // check to every other open Cube tab — those panels
        // hold their own ConnectAccountPanel and would
        // otherwise stay on the "Sign in" prompt until the
        // user clicked it or restarted the tab.
        tasks.push(Task::done(Message::ConnectSignedInBubble));

        // Fetch cube limits for the current network from the server
        if let Some(limits_client) = self.connect_account.authenticated_client() {
            let network_str = settings::network_to_api_string(self.network);
            tasks.push(Task::perform(
                async move {
                    limits_client
                        .get_cube_limits(&network_str)
                        .await
                        .map_err(|e| e.to_string())
                },
                Message::CubeLimitsLoaded,
            ));
        }

        // Sync all unsynced cubes across ALL networks with the API.
        // Loads settings from each network directory, collects
        // unsynced cubes, fetches the server cube list once, then
        // for each unsynced local cube either registers (new) or
        // updates (already exists but name may have changed).
        if let Some(client) = self.connect_account.authenticated_client() {
            let datadir = self.datadir_path.clone();
            // Never register a Cube another account already owns under this
            // one: that would hand it over on the first sign-in.
            //
            // Nor does catch-up ever *record* an owner. A Cube still without
            // one here was created signed out (one created signed in is
            // stamped at creation), so whoever happens to sign in first has
            // no claim to it; stamping them would hide it from its creator
            // on every other account. It stays ownerless, and so visible.
            let unsynced: Vec<CubeSettings> = locally_stored_cubes(&datadir)
                .into_iter()
                .filter(|cube| !cube.remote_synced)
                .filter(|cube| !self.cube_hidden_from_account(cube))
                .collect();
            if !unsynced.is_empty() {
                tasks.push(Task::perform(
                    async move {
                        // One entry per Cube this round examines,
                        // so the handler can say *why* a Cube is
                        // still unsynced instead of promising a
                        // sync that will never land — and can leave
                        // Cubes outside this round alone.
                        let mut outcomes: Vec<(String, Option<String>)> = Vec::new();
                        // Fetch all server cubes once — bail if this
                        // fails so we don't re-register everything.
                        let server_cubes = match client.list_cubes().await {
                            Ok(cubes) => cubes,
                            Err(e) => {
                                log::warn!(
                                    "[LAUNCHER] Catch-up sync aborted: \
                                     failed to list server cubes: {}",
                                    e
                                );
                                // Aborting says nothing about any
                                // individual Cube — reported as a
                                // distinct outcome so the handler
                                // keeps what it already knows
                                // instead of reading an empty list
                                // as "all clear".
                                return Err(());
                            }
                        };

                        for cube in &unsynced {
                            let server_match = server_cubes.iter().find(|sc| sc.uuid == cube.id);
                            let outcome =
                                Self::sync_catch_up_cube(&client, cube, server_match).await;
                            match outcome {
                                Ok(()) => {
                                    let nd = datadir.network_directory(cube.network);
                                    let _ = settings::mark_cube_synced(&nd, &cube.id, None).await;
                                    outcomes.push((cube.id.clone(), None));
                                }
                                Err(e) => {
                                    log::warn!(
                                        "[LAUNCHER] Catch-up sync failed for cube \
                                         {}: {}",
                                        cube.id,
                                        e
                                    );
                                    outcomes.push((cube.id.clone(), Some(e)));
                                }
                            }
                        }
                        Ok(outcomes)
                    },
                    Message::CatchUpSyncFinished,
                ));
            }
        }

        // Fetch full server cube list and compare with local cubes
        // to identify remote-only cubes.
        tasks.push(self.fetch_remote_cubes());

        Task::batch(tasks)
    }

    async fn sync_catch_up_cube(
        client: &CoincubeClient,
        cube: &CubeSettings,
        server_match: Option<&CubeResponse>,
    ) -> Result<(), String> {
        match server_match {
            Some(sc) => {
                // Already registered — re-sync if the name differs
                // or this device can *upgrade* the Vault flag
                // (PLAN-duress-vault-gate PR 3: a Vault created
                // while offline is reported on the next launch).
                //
                // Upgrade-only: report `hasVault=true` solely when
                // this device holds the Vault and the server doesn't
                // already show it. Never send `false` — this device
                // can't tell a vaultless Cube from one whose Vault
                // lives on another device, and a spurious `false`
                // would clobber a `true` that device reported and
                // silently unblock its duress gate.
                let vault_report = vault_presence_report(cube.holds_vault(), sc.has_vault);
                // Seed the server's Spark Stable Balance record
                // from this device's decision only while the
                // server has none: once it does, the live
                // App reconciles against it and pushes changes
                // as they're made, so catch-up never overrides.
                let stable_report = cube
                    .spark_stable_balance
                    .filter(|_| sc.spark_stable_balance.is_none());
                let name_drift = sc.name != cube.name;
                if name_drift || vault_report.is_some() || stable_report.is_some() {
                    let req = UpdateCubeRequest {
                        name: name_drift.then(|| cube.name.clone()),
                        status: None,
                        has_vault: vault_report,
                        spark_stable_balance: stable_report,
                    };
                    client
                        .update_cube(&sc.id.to_string(), req)
                        .await
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                } else {
                    Ok(())
                }
            }
            None => {
                // Not registered — create. Monotonic upgrade-only:
                // report the Vault only when present.
                let req = RegisterCubeRequest {
                    uuid: cube.id.clone(),
                    name: cube.name.clone(),
                    network: cube.api_network_string(),
                    has_vault: cube.holds_vault().then_some(true),
                    spark_stable_balance: cube.spark_stable_balance,
                    // A Cube regenerated before it ever registered keeps
                    // its mark: the server takes this number when it
                    // creates the row (API CA1).
                    mark_variation: RegisterCubeRequest::mark_variation_for(cube.mark_variation),
                    mark_style: RegisterCubeRequest::mark_style_for(cube.mark_style),
                };
                client
                    .register_cube(req)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }
        }
    }

    fn show_import_bitcoin(&mut self) -> Task<Message> {
        self.catalog.dismiss_popovers();
        let leaving_phrase = self.showing_local_restore();
        if self.creating_cube
            || !(leaving_phrase || matches!(self.state, State::Cubes { .. } | State::NoCube { .. }))
        {
            return Task::none();
        }
        if self.network != ChainId::Bitcoin {
            self.set_error("Import a Bitcoin wallet from the Bitcoin Cube list.");
            return Task::none();
        }
        // Wait for a verified Bitcoin Cube count before admitting Import.
        if self.cube_usage(ChainId::Bitcoin).0.is_none() {
            self.error = Some(localized_format!(
                "This device's Cubes on {} are still being counted. Try again in a moment.",
                "Aún se están contando los Cubes de este dispositivo en {}. Inténtalo de nuevo en un momento.",
                launcher_chrome::network_name(ChainId::Bitcoin)
            ));
            return self.reload();
        }
        // Every entry is disabled at the limit; this refuses a queued
        // or stale press before the user fills in a name and PIN.
        if launcher_catalog::project(self).at_limit() {
            self.set_error(
                if launcher_chrome::is_top_tier(self.account_tier.display_name()) {
                    "Bitcoin mainnet has no free Cube slot on your plan. Delete a \
                     Bitcoin mainnet Cube to import a wallet."
                } else {
                    "Bitcoin mainnet has no free Cube slot on your plan. Upgrade, or \
                     delete a Bitcoin mainnet Cube, to import a wallet."
                },
            );
            return Task::none();
        }
        let reload = if leaving_phrase {
            self.close_local_restore_to_hub();
            self.reload()
        } else {
            Task::none()
        };
        if self.pending_bitcoin_import.is_none() {
            self.pending_bitcoin_import = Some(Box::new(BitcoinImport::pending()));
        }
        self.restore_hub = false;
        self.restore_phone = false;
        self.restore_recover_vault = false;
        self.restore_kit_file = None;
        // A passkey can't hold an imported secret: import sets a PIN.
        self.passkey_mode = false;
        match &mut self.state {
            State::Cubes { create_cube, .. } | State::NoCube { create_cube } => {
                *create_cube = true;
            }
            _ => return Task::none(),
        }
        self.error = None;
        reload
    }

    /// Zeroes the recovery form's words. Each word's buffer is scrubbed as
    /// it is dropped, not merely emptied.
    fn clear_recovery_words(&mut self) {
        for word in self.recovery_words.iter_mut() {
            *word = zeroize::Zeroizing::default();
        }
    }

    fn edit_recovery_word(&mut self, index: usize, word: String) -> Task<Message> {
        // A word of the recovery phrase: every copy is scrubbed on drop.
        let word = zeroize::Zeroizing::new(word);
        if index < 12 {
            let mut normalized = zeroize::Zeroizing::new(
                word.chars()
                    .filter(|c| c.is_ascii_alphabetic())
                    .collect::<String>(),
            );
            normalized.make_ascii_lowercase();

            let mut valid_prefix = zeroize::Zeroizing::new(String::new());
            for ch in normalized.chars() {
                let mut next = valid_prefix.clone();
                next.push(ch);
                if bip39_suggestions(&next, 1).is_empty() {
                    break;
                }
                valid_prefix = next;
            }

            let empty = valid_prefix.is_empty();
            self.recovery_words[index] = valid_prefix;
            self.recovery_active_index = if empty { None } else { Some(index) };
            self.error = None;
            self.restore_phrase_error = None;
            self.restore_existing = None;
            self.ghost_phrase_matched = false;
        }
        Task::none()
    }

    fn select_recovery_suggestion(&mut self, index: usize, word: String) -> Task<Message> {
        let word = zeroize::Zeroizing::new(word);
        if index < 12 {
            self.recovery_words[index] = word;
            self.recovery_active_index = None;
            self.error = None;
            self.restore_phrase_error = None;
            self.restore_existing = None;
            self.ghost_phrase_matched = false;
        }
        Task::none()
    }

    /// Import or restore's "Restore from recovery phrase" (CDSK-5): the
    /// recovery form for a new local seed Cube on the launcher's network.
    /// Needs no Connect session and claims no ghost.
    fn start_local_restore(&mut self) -> Task<Message> {
        if self.creating_cube || !matches!(self.state, State::Cubes { .. } | State::NoCube { .. }) {
            return Task::none();
        }
        if self.network.is_blake2b() {
            self.set_error(Self::LOCAL_RESTORE_NETWORKS);
            return Task::none();
        }
        // Counted from the checked list before the form replaces it. An
        // unknown count opens the form; its submit waits for a count.
        let (local, remote) = self.cube_usage(self.network);
        if local.is_some_and(|local| local + remote >= self.cube_limit()) {
            self.error = Some(self.cube_limit_error());
            return Task::none();
        }
        self.local_restore_ids = self.checked_local_cubes(self.network).map(|cubes| {
            (
                self.network,
                cubes.iter().map(|cube| cube.id.clone()).collect(),
            )
        });
        self.catalog.dismiss_popovers();
        self.catalog.selected = None;
        self.catalog.motion = None;
        self.ghost_import = None;
        self.ghost_phrase_matched = false;
        self.ghost_claim = None;
        self.pending_bitcoin_import = None;
        self.restore_hub = false;
        self.restore_phone = false;
        self.restore_recover_vault = false;
        // The kit file step's pick and any file waiting in it go too, as
        // Import, phone, Create and Overview drop them: a later return to
        // the hub must not reopen it with the old file attached.
        self.restore_kit_file = None;
        self.passkey_mode = false;
        self.clear_recovery_words();
        self.create_cube_name = coincube_ui::component::form::Value {
            value: localized_copy("Restored Cube").to_string(),
            warning: None,
            valid: true,
        };
        self.create_cube_pin = pin_input::PinInput::new();
        self.create_cube_pin_confirm = pin_input::PinInput::new();
        self.error = None;
        self.restore_phrase_error = None;
        self.restore_existing = None;
        self.local_restore = true;
        self.update(Message::StartRecovery)
    }

    /// Where a seed Cube can be restored from its phrase.
    /// Defensive: the hub, the path list and the Bitcoin Blake2b message
    /// filter all stop a press there first, and switching to Bitcoin
    /// Blake2b closes the form.
    const LOCAL_RESTORE_NETWORKS: &'static str =
        "Seed Cubes restore on Bitcoin, Testnet, Testnet4, Signet and Regtest.";

    /// The local restore form is showing.
    fn showing_local_restore(&self) -> bool {
        self.local_restore
            && self.ghost_import.is_none()
            && matches!(self.state, State::RecoveryInput)
    }

    /// The local restore form's copy for a phrase `bip39` refused. The raw
    /// error strings name no remedy; these do, and never repeat a word.
    fn restore_phrase_error_copy(error: &bip39::Error) -> (String, Option<usize>) {
        match error {
            bip39::Error::UnknownWord(index) => (
                coincube_ui::localized_format!(
                    "Word {} isn't on the recovery word list. Check its spelling.",
                    "La palabra {} no está en la lista de palabras de recuperación. Revisa cómo está escrita.",
                    index + 1
                ),
                Some(*index),
            ),
            bip39::Error::BadWordCount(_) => (localized_copy("Enter all 12 words.").to_string(), None),
            _ => Self::invalid_phrase_error(),
        }
    }

    /// "These 12 words aren't a valid recovery phrase…", naming no word.
    fn invalid_phrase_error() -> (String, Option<usize>) {
        (
            localized_copy(
                "These 12 words aren't a valid recovery phrase. Check that each word is \
                 spelled right and in the order you wrote them down.",
            )
            .to_string(),
            None,
        )
    }

    /// Open the `.cubekit` Recovery Kit file restore step directly from a
    /// Ghost Cube card (e.g. a Free-plan Cube whose kit was saved locally).
    fn restore_ghost_from_kit_file(&mut self, uuid: String) -> Task<Message> {
        if self.creating_cube || !matches!(self.state, State::Cubes { .. } | State::NoCube { .. }) {
            return Task::none();
        }
        let Some(ghost) = self.remote_cubes.iter().find(|cube| cube.uuid == uuid) else {
            return Task::none();
        };
        let Some(network) = launcher_catalog::ghost_chain(ghost) else {
            return Task::none();
        };
        if network.is_blake2b() {
            return Task::none();
        }
        if let Some(reason) = self.chain_availability(network).reason() {
            self.set_error(reason.to_string());
            return Task::none();
        }
        if self.network != network && !(self.developer_mode || network == ChainId::Bitcoin) {
            return Task::none();
        }
        // Check local slot eligibility on the ghost's network *before*
        // dismissing the ghost card. A ghost that is the only Cube (no local
        // copy) stays eligible; only local Cubes already filling the limit
        // close the kit-file step, and keeping the card visible lets the user
        // see the refusal right away.
        let (local, remote) = self.cube_usage(network);
        if local.is_some_and(|local| local >= self.cube_limit()) {
            self.error = Some(cube_limit_refusal(
                launcher_chrome::network_name(network),
                local,
                remote,
                self.cube_limit(),
                self.account_tier,
            ));
            return Task::none();
        }
        let switch = if self.network != network {
            let task = self.select_network(network);
            if self.network != network {
                return task;
            }
            task
        } else {
            Task::none()
        };
        self.catalog.dismiss_popovers();
        self.catalog.selected = None;
        self.catalog.motion = None;
        let show = self.update_restore_kit_file(restore_kit_file::KitFileMessage::Show);
        Task::batch([switch, show])
    }

    fn cancel_recovery(&mut self) -> Task<Message> {
        // Once the write has started it runs to completion; the
        // form's Cancel is disabled until it does.
        if self.creating_cube {
            return Task::none();
        }
        self.clear_recovery_words();
        self.recovery_active_index = None;
        self.recovery_step = RecoveryStep::Phrase;
        self.create_cube_name = coincube_ui::component::form::Value::default();
        self.create_cube_pin = pin_input::PinInput::new();
        self.create_cube_pin_confirm = pin_input::PinInput::new();
        self.pending_bitcoin_import = None;
        self.ghost_import = None;
        self.ghost_phrase_matched = false;
        self.local_restore = false;
        self.local_restore_ids = None;
        self.restore_phrase_error = None;
        self.restore_existing = None;
        self.error = None;
        self.reload()
    }

    /// Leave the local restore form for the Import or restore hub without
    /// waiting for a datadir probe: the phrase, name and PIN are zeroed now.
    /// The next checked list replaces the interim empty state, and until that
    /// probe settles `local_count_pending` keeps the local Cube count unknown
    /// rather than zero.
    fn close_local_restore_to_hub(&mut self) {
        self.clear_recovery_words();
        self.recovery_active_index = None;
        self.recovery_step = RecoveryStep::Phrase;
        self.create_cube_name = coincube_ui::component::form::Value::default();
        self.create_cube_pin = pin_input::PinInput::new();
        self.create_cube_pin_confirm = pin_input::PinInput::new();
        self.ghost_phrase_matched = false;
        self.local_restore = false;
        self.local_restore_ids = None;
        self.restore_phrase_error = None;
        self.restore_existing = None;
        self.restore_hub = true;
        self.restore_phone = false;
        self.restore_recover_vault = false;
        // Back on the Overview, never on a kit file step.
        self.restore_kit_file = None;
        self.local_count_pending = true;
        self.local_count_reload_failed = false;
        self.state = State::NoCube { create_cube: true };
    }

    /// Leave `State::RecoveryInput` synchronously for the Launcher catalog
    /// without firing a redundant probe on the previous network (the caller
    /// immediately switches to and probes the target network).
    fn exit_recovery_input_for_catalog(&mut self) {
        self.clear_recovery_words();
        self.recovery_active_index = None;
        self.recovery_step = RecoveryStep::Phrase;
        self.create_cube_name = coincube_ui::component::form::Value::default();
        self.create_cube_pin = pin_input::PinInput::new();
        self.create_cube_pin_confirm = pin_input::PinInput::new();
        self.pending_bitcoin_import = None;
        self.ghost_import = None;
        self.ghost_phrase_matched = false;
        self.local_restore = false;
        self.local_restore_ids = None;
        self.restore_phrase_error = None;
        self.restore_existing = None;
        self.restore_hub = false;
        self.restore_phone = false;
        self.restore_recover_vault = false;
        self.restore_kit_file = None;
        self.error = None;
        self.catalog.dismiss_popovers();
        self.local_count_pending = true;
        self.local_count_reload_failed = false;
        self.state = State::NoCube { create_cube: false };
    }

    /// Assemble and parse the 12 recovery words inside a zeroizing buffer.
    fn parse_recovery_mnemonic(&self) -> Result<bip39::Mnemonic, bip39::Error> {
        // The whole phrase in one buffer, scrubbed when it drops.
        // Sized up front: growing it would leave an unscrubbed copy behind.
        let mut words = zeroize::Zeroizing::new(String::with_capacity(128));
        for (index, word) in self.recovery_words.iter().enumerate() {
            if index > 0 {
                words.push(' ');
            }
            words.push_str(word.trim());
        }
        bip39::Mnemonic::parse_in(bip39::Language::English, words.as_str())
    }

    /// Step 1 of recovery-phrase restore: validate the 12 words (plus ghost
    /// identity or local duplicate/limit checks) before asking for a PIN.
    fn verify_recovery_phrase(&mut self) -> Task<Message> {
        if self.creating_cube || !matches!(self.state, State::RecoveryInput) {
            return Task::none();
        }
        if let Some(reason) = self.chain_availability(self.network).reason() {
            self.set_error(reason.to_string());
            return Task::none();
        }
        self.recovery_active_index = None;
        let mnemonic = match self.parse_recovery_mnemonic() {
            Ok(mnemonic) => mnemonic,
            Err(error) => {
                // Keep the words so a typo can be fixed in place.
                self.error = None;
                self.restore_existing = None;
                self.ghost_phrase_matched = false;
                self.restore_phrase_error = Some(Box::new(Self::restore_phrase_error_copy(&error)));
                return Task::none();
            }
        };

        let mut ghost_matched = false;
        if let Some(ghost) = &self.ghost_import {
            match self
                .ghost_still_registered(ghost)
                .and_then(|()| ghost_import_identity(ghost, self.network, &mnemonic))
            {
                Ok(id) => {
                    ghost_matched = id.is_some();
                }
                Err(e) => {
                    self.error = None;
                    self.restore_existing = None;
                    self.ghost_phrase_matched = false;
                    self.restore_phrase_error = Some(Box::new((e, None)));
                    return Task::none();
                }
            }
        } else if self.showing_local_restore() {
            if let Err(task) = self.check_local_phrase_restore(&mnemonic) {
                return task;
            }
        }

        self.error = None;
        self.restore_phrase_error = None;
        self.restore_existing = None;
        self.ghost_phrase_matched = ghost_matched;
        self.create_cube_pin = pin_input::PinInput::new();
        self.create_cube_pin_confirm = pin_input::PinInput::new();
        self.recovery_step = RecoveryStep::Secure;
        Task::none()
    }

    /// Step 2 → Step 1: keep the 12 words so they can be edited, and zero the
    /// PIN inputs so the user enters a fresh PIN after any change.
    fn recovery_back_to_phrase(&mut self) -> Task<Message> {
        if self.creating_cube || !matches!(self.state, State::RecoveryInput) {
            return Task::none();
        }
        self.create_cube_pin = pin_input::PinInput::new();
        self.create_cube_pin_confirm = pin_input::PinInput::new();
        self.ghost_phrase_matched = false;
        self.error = None;
        self.recovery_step = RecoveryStep::Phrase;
        Task::none()
    }

    fn submit_recovery(&mut self) -> Task<Message> {
        match self.parse_recovery_mnemonic() {
            Ok(mnemonic) => self.recover_cube_from_mnemonic(mnemonic),
            // Keep the words so a typo can be fixed in place; nothing is
            // written. The PIN is cleared, so a second try enters it on
            // purpose.
            Err(error) if matches!(self.state, State::RecoveryInput) => {
                if self.creating_cube {
                    return Task::none();
                }
                self.recovery_active_index = None;
                self.create_cube_pin = pin_input::PinInput::new();
                self.create_cube_pin_confirm = pin_input::PinInput::new();
                self.error = None;
                self.restore_phrase_error = Some(Box::new(Self::restore_phrase_error_copy(&error)));
                self.recovery_step = RecoveryStep::Phrase;
                Task::none()
            }
            Err(error) => {
                // Clear recovery words on error
                self.clear_recovery_words();
                self.recovery_active_index = None;
                self.error = Some(error.to_string());
                Task::none()
            }
        }
    }

    fn recover_cube_from_mnemonic(&mut self, mnemonic: bip39::Mnemonic) -> Task<Message> {
        log::info!("Mnemonic parsed successfully");

        if self.creating_cube {
            return Task::none();
        }

        if let Some(reason) = self.chain_availability(self.network).reason() {
            self.set_error(reason.to_string());
            return Task::none();
        }

        if self.create_cube_name.value.trim().is_empty() {
            return Task::none();
        }

        // Validate PIN (always required)
        if !self.validate_creation_pin() {
            return Task::none();
        }

        // The local restore adds a Cube like Create does, so it follows
        // Create's network and plan rules. The ghost path restores a Cube
        // its account already counts.
        let local = self.showing_local_restore();
        if local {
            if let Err(task) = self.check_local_phrase_restore(&mnemonic) {
                // Duplicate-seed and signer-derivation refusals render on
                // Step 1 (alongside "Open it" / inline phrase error), not on
                // Secure. Return to Step 1 preserving the 12 words and
                // scrubbing both PIN inputs; keep plan/datadir errors on
                // Secure so the user can retry.
                if self.recovery_step == RecoveryStep::Secure
                    && (self.restore_existing.is_some() || self.restore_phrase_error.is_some())
                {
                    self.recovery_active_index = None;
                    self.create_cube_pin = pin_input::PinInput::new();
                    self.create_cube_pin_confirm = pin_input::PinInput::new();
                    self.recovery_step = RecoveryStep::Phrase;
                }
                return task;
            }
        }

        self.creating_cube = true;
        let network = self.network;
        let cube_name = self.create_cube_name.value.trim().to_string();
        let pin = self.create_cube_pin.value();
        let datadir_path = self.datadir_path.clone();
        let pending_bitcoin_import = self.pending_bitcoin_import.clone();
        // A ghost's import takes the ghost's identity only when
        // the phrase proves it is that Cube's seed, so Connect's
        // registration is reclaimed rather than duplicated. The
        // ghost's ID never enters `pending_cube_id`: that slot
        // outlives this form (a failed write keeps it for a
        // retry), and a later Create or import must not reuse it.
        let ghost_id = match &self.ghost_import {
            Some(ghost) => match self
                .ghost_still_registered(ghost)
                .and_then(|()| ghost_import_identity(ghost, network, &mnemonic))
            {
                Ok(id) => id,
                Err(e) => {
                    self.creating_cube = false;
                    self.error = Some(e);
                    return Task::none();
                }
            },
            // No ghost: the local restore (CDSK-5) and any other plain
            // recovery make a new Cube under the retry slot's UUID with the
            // name the user typed. Nothing is claimed on Connect; signed in,
            // the post-create step registers it as it does any new Cube.
            None => None,
        };
        // Held until the write lands: its registration must
        // go only to the account the ghost was listed under.
        self.ghost_claim = ghost_id.map(|id| {
            (
                id.to_string(),
                self.ghost_import.as_ref().and_then(|ghost| ghost.account),
            )
        });
        // Otherwise reuse the UUID that was pre-generated when
        // the user first clicked "Create Cube" (recovery path).
        let cube_id = match ghost_id {
            Some(id) => id,
            None => *self.pending_cube_id.get_or_insert_with(uuid::Uuid::new_v4),
        };
        let owner = self.restoring_account();

        Task::perform(
            async move {
                // Same device-secret mint + refusal as the
                // non-recovery path above.
                let device_secret = Self::require_pin_cube_device_secret(&datadir_path, cube_id)?;

                // Restore MasterSigner from recovery mnemonic
                let master_signer =
                    MasterSigner::from_mnemonic(network.bitcoin_network(), mnemonic)
                        .map_err(|e| format!("Failed to restore from mnemonic: {}", e))?;

                // Create secp context for fingerprint calculation
                let secp = coincube_core::miniscript::bitcoin::secp256k1::Secp256k1::new();
                let master_fingerprint = master_signer.fingerprint(&secp);

                // Store master seed mnemonic (encrypted with PIN)
                let network_dir = datadir_path.network_directory(network);
                network_dir
                    .init()
                    .map_err(|e| format!("Failed to create network directory: {}", e))?;

                // One timestamp for the seed file and the Cube
                // — see the note on the non-recovery path (X7).
                let timestamp = Self::store_pin_cube_master_seed(
                    &master_signer,
                    &datadir_path,
                    network,
                    &secp,
                    &pin,
                    cube_id,
                    &device_secret,
                )?;

                tracing::info!(
                    "Master signer created and stored (encrypted with PIN) with fingerprint: {}",
                    master_fingerprint
                );

                // Build Cube settings using the pre-generated,
                // stable UUID. No PIN hash — see the note on
                // the non-recovery path above.
                let mut cube = CubeSettings::new_with_id(cube_id, cube_name, network)
                    .with_master_signer(master_fingerprint);
                cube.bitcoin_import = pending_bitcoin_import;
                // Same instant the seed file carries (X7).
                cube.created_at = timestamp;
                // The Cube's second slot, written at creation —
                // see the note on the non-recovery path (6b).
                Self::write_pin_cube_decoy(
                    &mut cube,
                    &datadir_path,
                    network,
                    cube_id,
                    timestamp,
                    &device_secret,
                );
                // Reaching here means the user typed all twelve
                // words of this seed back into the app and they
                // passed the BIP39 checksum. That *is* the
                // backup demonstration — a stricter one than
                // the creation flow's three-word challenge, and
                // it is the same claim `backed_up` makes
                // everywhere else ("the user wrote the seed
                // phrase down and confirmed it").
                //
                // Recording it is what makes arming the gate
                // below safe: a restored Cube satisfies
                // `creation_gate::evaluate` on its own local
                // evidence and opens immediately.
                cube.backed_up = true;
                cube.creation_backup_required = true;
                cube.connect_owner = owner;

                // Save Cube settings to settings file.
                // Idempotency: skip insert if UUID already exists.
                settings::update_settings_file(&network_dir, |mut settings| {
                    if settings.cubes.iter().any(|c| c.id == cube.id) {
                        return Some(settings);
                    }
                    settings.cubes.push(cube.clone());
                    Some(settings)
                })
                .await
                .map(|_| cube)
                .map_err(|e| {
                    // The seed file and device secret are already stored, so
                    // the local restore's banner must not say nothing was.
                    if local {
                        local_restore_settings_failure(&e.to_string())
                    } else {
                        e.to_string()
                    }
                })
            },
            Message::CubeCreated,
        )
    }

    fn check_local_phrase_restore(
        &mut self,
        mnemonic: &bip39::Mnemonic,
    ) -> Result<(), Task<Message>> {
        if self.network.is_blake2b() {
            self.set_error(Self::LOCAL_RESTORE_NETWORKS);
            return Err(Task::none());
        }
        // Only a count known for this network decides: an unknown one
        // is not read as zero. It asks for the count and refuses this
        // press; the next one decides on it.
        if self.cube_usage(self.network).0.is_none() {
            self.error = Some(localized_format!(
                "This device's Cubes on {} are still being counted. Try again in a moment.",
                "Aún se están contando los Cubes de este dispositivo en {}. Inténtalo de nuevo en un momento.",
                launcher_chrome::network_name(self.network)
            ));
            return Err(self.reload());
        }
        // Read this network's Cubes again now, before the first write:
        // another window may have added one since the count was taken.
        // A record that cannot be read refuses, as the kit file does.
        let network_dir = self.datadir_path.network_directory(self.network);
        let Ok(cubes) = local_restore_network_cubes(&network_dir) else {
            self.error = Some(
                localized_copy("Couldn't read the Cubes on this device. Nothing was restored.")
                    .to_string(),
            );
            return Err(Task::none());
        };
        // A seed already on this network is not restored twice: the kit
        // file restore's rule. "Open it" is offered only for a Cube the
        // list shows; one another Connect account owns stays hidden.
        let found = match local_restore_seed_match(&cubes, self.network, mnemonic) {
            Ok(found) => found,
            // No signer from a phrase that passed its checksum: refuse
            // as an invalid phrase, writing nothing.
            Err(()) => {
                self.error = None;
                self.restore_phrase_error = Some(Box::new(Self::invalid_phrase_error()));
                return Err(Task::none());
            }
        };
        if let Some(existing) = found {
            let listed = !self.cube_hidden_from_account(existing);
            self.error = None;
            self.restore_existing = Some(Box::new((
                existing.id.clone(),
                existing.name.clone(),
                listed,
            )));
            return Err(Task::none());
        }
        // Keep the Connect recovery rows intact. Another window can delete
        // its local copy after this read, making that row useful again.
        let listed: Vec<_> = cubes
            .iter()
            .filter(|cube| !self.cube_hidden_from_account(cube))
            .map(|cube| cube.id.clone())
            .collect();
        let counted = listed.len();
        self.local_restore_ids = Some((self.network, listed));
        let (_, remote) = self.cube_usage(self.network);
        if counted + remote >= self.cube_limit() {
            self.error = Some(self.cube_limit_error());
            return Err(Task::none());
        }
        Ok(())
    }

    fn recovery_service_resolved(
        &mut self,
        target: RecoveryServiceTarget,
        session_generation: u64,
        user_id: u32,
        request: u64,
        result: Result<RecoveryServiceDestination, String>,
    ) -> Task<Message> {
        if request != self.recovery_open_request
            || session_generation != self.connect_account.session_generation()
            || !self.connect_account.is_authenticated()
            || self.connect_account.user.as_ref().map(|user| user.id) != Some(user_id)
            || !matches!(
                self.connect_account.active_sub,
                app::menu::ConnectSubMenu::Overview
            )
            || !matches!(
                &self.connect_account.recovery_services,
                RecoveryServicesState::Ready(rows)
                    if rows.iter().filter(|row| row.target == target).count() == 1
            )
        {
            return Task::none();
        }
        let destination = match result {
            Ok(destination) => destination,
            Err(detail) => {
                self.connect_account.error =
                    Some(crate::app::state::connect::account::PanelError::settled(
                        crate::user_error::UserError::logged(
                            "Couldn't open this Cube",
                            "Refresh Recovery services, then try again.",
                            crate::user_error::CC_API_BADRESP,
                            false,
                            detail,
                        ),
                    ));
                return Task::none();
            }
        };
        self.open_recovery_service_destination(destination)
    }

    fn open_recovery_service_destination(
        &mut self,
        destination: RecoveryServiceDestination,
    ) -> Task<Message> {
        let chain = match &destination {
            RecoveryServiceDestination::Local(chain, ..)
            | RecoveryServiceDestination::Remote(chain) => *chain,
        };
        if !(self.developer_mode
            || chain == ChainId::Bitcoin
            || chain == ChainId::BitcoinBlake2b && self.chain_availability(chain).is_available())
            || !self.chain_availability(chain).is_available()
        {
            self.connect_account.error =
                Some(crate::app::state::connect::account::PanelError::settled(
                    crate::user_error::UserError::new(
                        "This Cube network is unavailable",
                        "Enable its network in App preferences before opening this Cube.",
                        crate::user_error::CC_API_BADRESP,
                        false,
                    ),
                ));
            return Task::none();
        }
        self.connect_account.error = None;
        match destination {
            RecoveryServiceDestination::Local(chain, cube, config) => Task::done(
                Message::RunToRecovery(self.datadir_path.clone(), config, chain, cube),
            ),
            RecoveryServiceDestination::Remote(chain) => {
                if chain.is_blake2b() {
                    self.connect_account.error = Some(
                        crate::app::state::connect::account::PanelError::settled(
                            crate::user_error::UserError::new(
                                "This Cube cannot be opened here",
                                "This remote Bitcoin Blake2b Cube is not available in the local Cube catalog. Recover it on its original device.",
                                crate::user_error::CC_API_BADRESP,
                                false,
                            ),
                        ),
                    );
                    return Task::none();
                }
                if matches!(self.state, State::CreationBackup(_)) || self.creating_cube {
                    self.connect_account.error =
                        Some(crate::app::state::connect::account::PanelError::settled(
                            crate::user_error::UserError::new(
                                "This Cube cannot be opened here",
                                "Finish or cancel creating this Cube before opening another Cube.",
                                crate::user_error::CC_API_BADRESP,
                                false,
                            ),
                        ));
                    return Task::none();
                }
                // A Connect record is not an unlock credential. Close the
                // Connect overlay and any underlying Create/Restore journey,
                // then show the existing remote-only restore card in the Cube
                // catalog; the user chooses its normal recovery flow.
                // Refresh the catalog as its earlier account-scoped fetch may
                // predate this newly selected server row.
                self.leave_recovery_services();
                if matches!(self.state, State::RecoveryInput) {
                    self.exit_recovery_input_for_catalog();
                } else if self.showing_create_journey() {
                    // Discard any redundant reload on the old network:
                    // `SelectNetwork(chain)` below probes `chain`.
                    drop(self.show_create_cube(false));
                }
                Task::batch([
                    self.update(Message::View(ViewMessage::SelectNetwork(chain))),
                    self.fetch_remote_cubes(),
                    Task::done(Message::CloseConnectSheet),
                ])
            }
        }
    }

    fn show_create_cube(&mut self, show: bool) -> Task<Message> {
        // A queued navigation event must not clear the name while a
        // passkey ceremony or PIN creation task is using it.
        if !show && self.creating_cube {
            return Task::none();
        }
        if !show && matches!(self.state, State::RecoveryInput) {
            return self.cancel_recovery();
        }
        self.catalog.dismiss_popovers();
        self.restore_hub = false;
        self.restore_phone = false;
        self.restore_recover_vault = false;
        self.restore_kit_file = None;
        if show {
            self.pending_bitcoin_import = None;
            self.create_network_menu = false;
            self.create_network_selection_pending = false;
            // Opening the form picks the default afresh: whether the
            // passkey path can demonstrate a backup depends on the
            // Connect session, which can change between visits.
            self.passkey_mode = self.default_passkey_mode();
        }
        // Both list screens navigate to the same form, so both carry
        // the flag, including an empty Launcher on a fresh device.
        let toggled = match &mut self.state {
            State::Cubes { create_cube, .. } | State::NoCube { create_cube } => {
                *create_cube = show;
                true
            }
            _ => false,
        };
        if toggled && !show {
            self.create_network_menu = false;
            self.create_network_selection_pending = false;
            self.pending_bitcoin_import = None;
            self.create_cube_name = coincube_ui::component::form::Value::default();
            self.create_cube_pin = pin_input::PinInput::new();
            self.create_cube_pin_confirm = pin_input::PinInput::new();
            // Back to the default unlock method — dismissing the
            // form discards the custody choice along with the rest
            // of the inputs, so reopening it starts from the same
            // state a first-time user sees.
            self.passkey_mode = self.default_passkey_mode();
            // Clear recovery words when exiting create cube flow
            self.clear_recovery_words();
            self.recovery_active_index = None;
            // Show every Cube when returning from an empty filter.
            if !self.has_cube_list() {
                self.catalog.filter = launcher_catalog::NetworkFilter::All;
                self.catalog.page = 0;
            }
            if self.local_count_pending {
                self.local_count_reload_failed = false;
                return self.reload();
            }
        }
        Task::none()
    }

    fn begin_create_cube(&mut self) -> Task<Message> {
        if self.creating_cube {
            return Task::none();
        }
        if self.pending_bitcoin_import.is_some() && self.network != ChainId::Bitcoin {
            self.set_error("Import a Bitcoin wallet from the Bitcoin Cube list.");
            return Task::none();
        }

        if self.create_cube_name.value.trim().is_empty() {
            return Task::none();
        }

        // Enforce per-network Cube limit based on Connect account tier.
        // Includes remote cubes (on server but not local) since the
        // limit applies across all devices. Never treat an unknown local
        // count as zero.
        let (local, remote) = self.cube_usage(self.network);
        let Some(local) = local else {
            self.local_count_reload_failed = false;
            self.error = Some(localized_format!(
                "This device's Cubes on {} are still being counted. Try again in a moment.",
                "Aún se están contando los Cubes de este dispositivo en {}. Inténtalo de nuevo en un momento.",
                launcher_chrome::network_name(self.network)
            ));
            return self.reload();
        };
        let cube_count = local + remote;
        let limit = self.cube_limit();
        if cube_count >= limit {
            self.error = Some(self.cube_limit_error());
            return Task::none();
        }

        // Defensive guard: even if `self.passkey_mode` somehow became
        // true while the feature is disabled (stale state, manual
        // toggle before a hot-reload, etc.), always fall through to
        // the PIN flow when the build or runtime capability is unavailable.
        let passkey_mode = self.passkey_mode && feature_flags::passkey_creation_available();
        self.passkey_mode = passkey_mode;

        if !passkey_mode && !self.validate_creation_pin() {
            return Task::none();
        }

        self.creating_cube = true;
        let cube_name = self.create_cube_name.value.trim().to_string();

        // Pre-generate the UUID before the async task so that retries
        // reuse the same identifier (idempotent creation). The
        // PIN-based path re-reads it in `finalize_cube_creation`, which
        // is what actually persists the Cube.
        let cube_id = *self.pending_cube_id.get_or_insert_with(uuid::Uuid::new_v4);

        if passkey_mode {
            self.start_creation_passkey(cube_id, cube_name)
        } else {
            self.start_pin_creation_backup()
        }
    }

    fn validate_creation_pin(&mut self) -> bool {
        // PIN-based flow: validate PIN
        if !self.create_cube_pin.is_complete() {
            self.error = Some("Please enter all 4 PIN digits".to_string());
            return false;
        }
        if !self.create_cube_pin_confirm.is_complete() {
            self.error = Some("Please confirm all 4 PIN digits".to_string());
            return false;
        }
        if self.create_cube_pin.value() != self.create_cube_pin_confirm.value() {
            self.error = Some("PIN codes do not match".to_string());
            return false;
        }
        true
    }

    fn start_creation_passkey(&mut self, cube_id: uuid::Uuid, cube_name: String) -> Task<Message> {
        // Passkey-based Cube creation.
        // On macOS: use the native AuthenticationServices framework
        //   (WKWebView doesn't have the entitlement to call WebAuthn).
        // On other platforms: fall back to the embedded webview ceremony.
        #[cfg(target_os = "macos")]
        {
            let user_id_bytes = cube_id.as_bytes().to_vec();
            match crate::services::passkey::macos::NativePasskeyCeremony::register(
                passkey_svc::RP_ID,
                &user_id_bytes,
                &cube_name,
            ) {
                Ok(ceremony) => {
                    self.native_passkey_ceremony = Some(ceremony);
                    Task::none()
                }
                Err(e) => {
                    self.creating_cube = false;
                    self.error = Some(coincube_ui::localized_format!(
                        "Failed to start passkey ceremony: {}",
                        "No se pudo iniciar la verificación con llave de acceso: {}",
                        e
                    ));
                    Task::none()
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let user_id = cube_id.to_string();
            let ceremony = PasskeyCeremony::new(CeremonyMode::Register {
                user_id,
                user_name: cube_name,
            });
            self.passkey_ceremony = Some(ceremony);
            // Extract the window ID so we can attach the webview
            iced_wry::extract_window_id(None).map(Message::PasskeyWindowId)
        }
    }

    fn start_pin_creation_backup(&mut self) -> Task<Message> {
        // PIN-based Cube creation, phase 1: generate the seed into
        // memory and hand it to the backup step.
        //
        // Nothing is written to disk here — not the seed file, not
        // the settings entry, not the OS-keystore device secret.
        // All of that is `finalize_cube_creation`, which runs only
        // once the user has demonstrated a backup or explicitly
        // bypassed. Abandoning the step therefore leaves no
        // half-created Cube and no orphaned keystore entry.
        //
        // Probe the keystore **here**, before a single word is
        // shown. `finalize_cube_creation` mints the real secret,
        // and if the keystore is unusable it refuses (I7) — but
        // refusing there means the user has already written down
        // twelve words and verified three of them, for a Cube that
        // will never exist. Probe early, mint late: `capability()`
        // writes and deletes a throwaway item, so it stakes no
        // claim on this Cube and leaves 3a's
        // no-writes-until-committed property intact.
        if let unlock::device_secret::Capability::Unavailable(why) =
            unlock::device_secret::capability()
        {
            self.creating_cube = false;
            self.error = Some(why);
            return Task::none();
        }
        match MasterSigner::generate(self.network.bitcoin_network()) {
            Ok(signer) => {
                self.creating_cube = false;
                self.error = None;
                self.enter_creation_backup(signer.words().iter().map(|w| w.to_string()).collect());
                Task::none()
            }
            Err(e) => {
                self.creating_cube = false;
                self.error = Some(coincube_ui::localized_format!(
                    "Failed to generate master seed signer: {}",
                    "No se pudo generar el firmante de la frase maestra: {}",
                    e
                ));
                Task::none()
            }
        }
    }

    fn cube_created(&mut self, res: Result<CubeSettings, String>) -> Task<Message> {
        self.creating_cube = false;
        match res {
            Ok(cube) => self.apply_created_cube(cube),
            Err(e) => self.handle_cube_creation_error(e),
        }
    }

    fn apply_created_cube(&mut self, cube: CubeSettings) -> Task<Message> {
        // UUID was consumed successfully — reset it so the next
        // cube creation starts with a fresh identifier.
        self.pending_cube_id = None;
        self.ghost_import = None;
        self.recovery_step = RecoveryStep::Phrase;
        self.local_restore = false;
        self.local_restore_ids = None;
        self.restore_phrase_error = None;
        self.restore_existing = None;
        let ghost_claim = self.ghost_claim.take();
        // The operation identity is now durable on this exact
        // Cube. A fresh creation must not reuse it.
        self.pending_bitcoin_import = None;
        self.open_created_cube = None;
        self.open_after_registration = None;
        // Clear any previous error state
        self.error = None;
        // Reset form fields
        self.create_cube_name = coincube_ui::component::form::Value::default();
        self.create_cube_pin = pin_input::PinInput::new();
        self.create_cube_pin_confirm = pin_input::PinInput::new();
        // The creation-time backup step's copy of the seed has
        // done its job — scrub it. The step itself is replaced
        // just below, and `reload()` refreshes that list.
        self.scrub_creation_seed();
        self.scrub_creation_kit();
        self.reset_creation_backup_progress();
        // The passkey registration has been consumed by the
        // write; holding it would let a second finalize insert
        // a duplicate.
        self.pending_passkey_cube = None;
        // Off the backup hub now, not when the reload lands:
        // in between, its Continue and "I'll do this later"
        // would act on a Cube that is already written.
        let parked = std::mem::take(&mut self.creation_backup_cubes);
        if matches!(self.state, State::CreationBackup(_)) {
            self.state = State::Cubes {
                cubes: parked,
                create_cube: false,
                source: self.network,
            };
        }
        // Explicitly clear recovery words to prevent mnemonic from lingering in memory
        self.clear_recovery_words();
        self.recovery_active_index = None;
        let reload_task = self.reload();

        // If logged in, register the new cube with the Connect API.
        // A Cube whose Recovery Kit was made during creation is
        // already registered — the Kit could not have been
        // uploaded otherwise — and registering again would
        // create a duplicate server-side record.
        if cube.remote_synced {
            tracing::debug!(
                "Cube {} was registered by the creation Recovery Kit — \
                 skipping the post-creation registration",
                cube.id
            );
            // Only a Cube this account may see is opened. One created under
            // an account that has since switched away stays hidden, and a
            // queued open would fire, unprompted, once its owner returns.
            if !self.cube_hidden_from_account(&cube) {
                self.open_created_cube = Some(cube.id.clone());
            }
            reload_task
        } else if ghost_claim.as_ref().is_some_and(|(uuid, account)| {
            *uuid == cube.id && *account != self.connect_account_id()
        }) {
            // A ghost's Cube reclaims a registration in the
            // account that listed it. Signed out or switched
            // since, it stays local: the catch-up sync
            // registers it once that account is back.
            tracing::warn!(
                "Cube {} reclaimed a Connect registration from another session; \
                 not registering it with the current account",
                cube.id
            );
            // As on the Kit branch: an account that switched in during the
            // write may not see this Cube, so no open is queued for it.
            if !self.cube_hidden_from_account(&cube) {
                self.open_created_cube = Some(cube.id.clone());
            }
            reload_task
        } else if self.connect_account.authenticated_client().is_some()
            && cube.connect_owner.as_ref().is_some_and(|owner| {
                self.connect_account.user.as_ref().map(|u| u.id) != Some(owner.user_id)
            })
        {
            // The account signed in when the Cube was created owns it. If
            // another account (or none with a loaded profile) is active now,
            // registering here would put the Cube under the wrong account;
            // it stays unsynced for catch-up under its owner.
            // It is hidden from this account, so it is not auto-opened
            // either: a pending open would fire, unprompted, once its owner
            // signs back in.
            tracing::warn!(
                "Cube {} was created under another Connect account; \
                 not registering it with the current account",
                cube.id
            );
            reload_task
        } else if let Some(client) = self.connect_account.authenticated_client() {
            let cube_id = cube.id.clone();
            let cube_network = cube.network;
            let req = RegisterCubeRequest {
                uuid: cube.id.clone(),
                name: cube.name.clone(),
                network: cube.api_network_string(),
                // Monotonic upgrade-only report: a freshly-
                // created Cube has no Vault yet, so omit the
                // flag (server default `false`). It flips later
                // via the vault-creation re-report
                // (PLAN-duress-vault-gate PR 3).
                has_vault: cube.holds_vault().then_some(true),
                spark_stable_balance: cube.spark_stable_balance,
                mark_variation: RegisterCubeRequest::mark_variation_for(cube.mark_variation),
                mark_style: RegisterCubeRequest::mark_style_for(cube.mark_style),
            };
            self.open_after_registration = Some(cube.id.clone());
            let register_task = Task::perform(
                async move { client.register_cube(req).await.map_err(|e| e.to_string()) },
                move |result| Message::CubeRemoteRegistered {
                    cube_id,
                    network: cube_network,
                    result,
                },
            );
            Task::batch([reload_task, register_task])
        } else {
            self.open_created_cube = Some(cube.id.clone());
            reload_task
        }
    }

    fn handle_cube_creation_error(&mut self, e: String) -> Task<Message> {
        self.ghost_claim = None;
        // Retain pending_cube_id so a retry reuses the same UUID,
        // unless a Kit was saved for it (`abandon_creation_backup`).
        // Clear recovery words on error unless still on the recovery form,
        // which keeps them (with its name and PIN) so the user can retry
        // after fixing the system problem; Cancel and success still zero them.
        if !matches!(self.state, State::RecoveryInput) {
            self.clear_recovery_words();
        }
        self.recovery_active_index = None;
        // A failed write means no Cube exists, so the seed the
        // user was just shown is worthless — scrub it and send
        // them back to the create form, where the error below
        // is visible and a retry generates a fresh seed.
        if matches!(self.state, State::CreationBackup(_)) {
            self.abandon_creation_backup();
        } else {
            self.scrub_creation_seed();
        }
        // The local restore's banner claims nothing about what was stored:
        // the Cube's device secret is minted first, and a failure after the
        // seed file says so itself (`local_restore_settings_failure`). A
        // retry reuses this Cube's id, so it finishes the same Cube.
        self.error = Some(if self.showing_local_restore() {
            coincube_ui::localized_format!(
                "The Cube wasn't saved. {} Try again.",
                "El Cube no se guardó. {} Inténtalo de nuevo.",
                as_sentence(&e)
            )
        } else {
            coincube_ui::localized_format!(
                "Failed to create Cube: {}",
                "No se pudo crear el Cube: {}",
                e
            )
        });
        Task::none()
    }

    fn checked_result(&mut self, for_chain: ChainId, res: Result<State, String>) -> Task<Message> {
        match res {
            // The probe was started for a network the user has since
            // switched away from: its result describes another
            // directory. Dropping it keeps `State::Cubes::source` — and
            // the list it labels — in step with `self.network`.
            _ if for_chain != self.network => {
                tracing::debug!(
                    "Ignoring stale datadir probe for {} (now on {})",
                    for_chain,
                    self.network
                );
                Task::none()
            }
            Err(e) => {
                self.catalog.pending_select = None;
                self.create_network_selection_pending = false;
                self.delete_after_check = None;
                self.check_failed = true;
                if self.local_count_pending {
                    self.local_count_reload_failed = true;
                }
                self.error = Some(e.to_string());
                Task::none()
            }
            Ok(mut state) if matches!(self.state, State::CreationBackup(_)) => {
                self.hide_foreign_cubes(&mut state);
                // The backup step owns the screen and an unwritten Cube's
                // seed. A reload that lands now (the catch-up sync after
                // signing in from the hub, say) must not replace it; it
                // only refreshes the list a Cancel returns to.
                // Replace it for an emptied list too: a reload that hid
                // every parked Cube must not have Cancel bring them back.
                match &mut state {
                    State::Cubes { cubes, .. } => {
                        self.creation_backup_cubes = std::mem::take(cubes);
                    }
                    State::NoCube { .. } => self.creation_backup_cubes.clear(),
                    _ => {}
                }
                Task::none()
            }
            // The local restore form stays open when its network changes
            // under it: the header's network picker re-targets the restore
            // rather than closing it. Cancel and success re-check the list.
            // The probe's count is the form's count for the plan's limit.
            Ok(mut state) if self.showing_local_restore() => {
                self.catalog.pending_select = None;
                self.create_network_selection_pending = false;
                self.hide_foreign_cubes(&mut state);
                self.local_restore_ids = match &state {
                    State::Cubes { cubes, .. } => Some((
                        for_chain,
                        cubes.iter().map(|cube| cube.id.clone()).collect(),
                    )),
                    State::NoCube { .. } => Some((for_chain, Vec::new())),
                    _ => None,
                };
                Task::none()
            }
            Ok(mut state) => {
                self.local_count_pending = false;
                self.local_count_reload_failed = false;
                if self.check_failed {
                    self.check_failed = false;
                    self.error = None;
                }
                self.hide_foreign_cubes(&mut state);
                self.apply_checked_state(state)
            }
        }
    }

    fn apply_checked_state(&mut self, mut state: State) -> Task<Message> {
        self.preserve_checked_view(&mut state);
        self.reconcile_checked_catalog(&state);
        self.state = state;
        // Taken before the import's own Open returns early, so
        // a pending pick never outlives this checked list.
        let pending = self.catalog.pending_select.take();
        if let Some(task) = self.checked_delete_task() {
            return task;
        }
        if let Some(task) = self.checked_created_cube_task() {
            return task;
        }
        // A Cube picked on another network made that network
        // current; now that its list is checked, select it.
        // Open replays as `RunCatalog`, which resolves the Cube
        // through `catalog_index` on this checked list again.
        let select = match pending {
            Some((key, intent)) if key.chain == self.network => {
                Task::done(Message::View(match intent {
                    launcher_catalog::PendingIntent::Select => {
                        ViewMessage::Catalog(launcher_catalog::CatalogMessage::SelectFloor(key))
                    }
                    launcher_catalog::PendingIntent::Open => ViewMessage::RunCatalog(key),
                }))
            }
            _ => Task::none(),
        };
        match self.refresh_network_catalog(true) {
            Some(load) => Task::batch([select, load]),
            None => select,
        }
    }

    fn preserve_checked_view(&mut self, state: &mut State) {
        if self.create_network_selection_pending || self.showing_create_form() {
            if let State::Cubes { create_cube, .. } | State::NoCube { create_cube } = &mut *state {
                *create_cube = true;
            }
            self.create_network_selection_pending = false;
        }
        if self.showing_import_or_restore() {
            match &mut *state {
                State::Cubes { create_cube, .. } | State::NoCube { create_cube } => {
                    *create_cube = true
                }
                _ => {}
            }
        }
    }

    fn reconcile_checked_catalog(&mut self, state: &State) {
        // Prune remote cubes that now exist locally
        if let State::Cubes { cubes, .. } = state {
            let local_ids: std::collections::HashSet<&str> =
                cubes.iter().map(|cube| cube.id.as_str()).collect();
            self.remote_cubes
                .retain(|rc| !local_ids.contains(rc.uuid.as_str()));
        }
        // The list this replaces keeps showing as another
        // network's, so the floor does not lose those Cubes while
        // they are read again from disk.
        if let State::Cubes { cubes, source, .. } = &self.state {
            if *source != self.network {
                let (source, cubes) = (*source, cubes.clone());
                match self.network_catalog.iter_mut().find(|(c, _)| *c == source) {
                    Some((_, list)) => *list = cubes,
                    None => self.network_catalog.push((source, cubes)),
                }
            }
        }
    }

    fn checked_delete_task(&mut self) -> Option<Task<Message>> {
        // One checked list answers the request: a Cube missing
        // from it is not asked about by a later reload.
        if let Some(id) = self.delete_after_check.take() {
            if let State::Cubes { cubes, .. } = &self.state {
                if let Some(index) = cubes.iter().position(|cube| cube.id == id) {
                    return Some(self.update_inner(Message::View(ViewMessage::DeleteCube(
                        DeleteCubeMessage::ShowModal(index),
                    ))));
                }
            }
        }
        None
    }

    fn checked_created_cube_task(&mut self) -> Option<Task<Message>> {
        if let (Some(id), State::Cubes { cubes, .. }) = (&self.open_created_cube, &self.state) {
            if let Some(index) = cubes.iter().position(|cube| &cube.id == id) {
                self.open_created_cube = None;
                return Some(self.update_inner(Message::View(ViewMessage::Run(index))));
            }
        }
        None
    }

    fn run_cube(&mut self, index: usize) -> Task<Message> {
        let State::Cubes { cubes, source, .. } = &self.state else {
            return Task::none();
        };
        let Some(cube) = cubes.get(index) else {
            return Task::none();
        };
        let source = *source;
        // The record was read from `source`'s directory. Its
        // own `network` must say the same, and this build must
        // be able to run that chain — both decided here, before
        // any file the *record* would point at is read. A
        // record that disagrees is a copied or hand-edited
        // settings.json; trusting it would open the wrong
        // chain's config, seed folder and provider.
        if cube.network != source {
            self.error = Some(coincube_ui::localized_format!(
                "This Cube's settings say it lives on {}, but it was found in \
                 the {} folder. COINCUBE Desktop won't open it until the two agree.",
                "Los ajustes de este Cube indican que está en {}, pero se encontró \
                 en la carpeta {}. COINCUBE Desktop no lo abrirá hasta que coincidan.",
                cube.network.label(),
                source.label(),
            ));
            return Task::none();
        }
        if let Some(reason) = self.chain_availability(cube.network).reason() {
            self.error = Some(reason.to_string());
            return Task::none();
        }
        // The GUI config of the directory the record came from —
        // never the one a record's claim would select.
        let datadir_path = self.datadir_path.clone();
        let mut path = self
            .datadir_path
            .network_directory(source)
            .path()
            .to_path_buf();
        path.push(app::config::DEFAULT_FILE_NAME);
        // `check_network_datadir` created this file if it was
        // missing, but the disk is not frozen between that probe
        // and this click: surface a read failure, don't panic.
        let cfg = match app::Config::from_file(&path) {
            Ok(cfg) => cfg,
            Err(e) => {
                self.error = Some(coincube_ui::localized_format!(
                    "Couldn't read the {} folder's configuration ({}): {}",
                    "No se pudo leer la configuración de la carpeta {} ({}): {}",
                    source.label(),
                    path.display(),
                    e
                ));
                return Task::none();
            }
        };
        let cube = cube.clone();
        let floor_generation = self
            .catalog
            .open_from_floor
            .then_some(self.catalog.floor_open_generation);
        Task::perform(
            async move { (datadir_path, cfg, source, cube, floor_generation) },
            |(root, cfg, chain, cube, generation)| match generation {
                Some(generation) => Message::RunFromFloor(root, cfg, chain, cube, generation),
                None => Message::Run(root, cfg, chain, cube),
            },
        )
    }

    fn restore_from_kit(&mut self, cube_uuid: String) -> Task<Message> {
        // Selecting a method closes the picker (a no-op when the
        // launch came straight from a single-method row).
        self.recovery_method_modal = None;
        // W13 — same launch shape as CreateWallet; the
        // installer picks the Recovery-Kit step sequence off
        // the UserFlow. The clicked cube's `uuid` is threaded
        // through so the step preselects it and skips the cube
        // picker.
        //
        // Forward the home's already-authenticated Connect
        // client so `RecoveryKitRestoreStep` can skip its own
        // email + OTP form (the user already signed in to see
        // the list of remote cubes on this very screen —
        // re-prompting them for the same credentials right
        // after they clicked "restore this one" is pure churn).
        // Falls back to `None` when the session isn't active
        // yet (developer-mode path, or stale cached home
        // state), in which case the step's own auth form
        // kicks in.
        let datadir_path = self.datadir_path.clone();
        let network = self.network;
        let client = self.connect_account.authenticated_client();
        Task::perform(
            async move { (datadir_path, network, client) },
            move |(d, n, c)| {
                Message::Install(
                    d,
                    n,
                    UserFlow::RestoreFromRecoveryKit {
                        cube_uuid: Some(cube_uuid),
                    },
                    c,
                )
            },
        )
    }

    fn show_recovery_method(&mut self, cube_uuid: String) -> Task<Message> {
        // Open the picker for a cube that offers both methods. Snapshot
        // the row so the modal stays valid even if the list reloads.
        if let Some(cube) = self.remote_cubes.iter().find(|r| r.uuid == cube_uuid) {
            self.recovery_method_modal = Some(RecoveryMethodModal { cube: cube.clone() });
        }
        Task::none()
    }

    fn set_create_network_menu(&mut self, open: bool) -> Task<Message> {
        self.create_network_menu = open && self.create_network_menu_editable();
        if !open {
            return create_journey_focus_task(Id::new(restore_frame::NETWORK_CONTROL_ID));
        }
        Task::none()
    }

    fn restore_from_any_kit(&mut self) -> Task<Message> {
        // The Recovery Kit path: the installer signs in to Connect
        // (or reuses this session) and lists the account's Cubes.
        self.recovery_method_modal = None;
        let datadir_path = self.datadir_path.clone();
        let network = self.network;
        let client = self.connect_account.authenticated_client();
        Task::perform(
            async move { (datadir_path, network, client) },
            move |(d, n, c)| {
                Message::Install(
                    d,
                    n,
                    UserFlow::RestoreFromRecoveryKit { cube_uuid: None },
                    c,
                )
            },
        )
    }

    fn launch_inherited_recovery(&mut self, cube_id: u64, full_cube: bool) -> Task<Message> {
        let datadir_path = self.datadir_path.clone();
        let network = self.network;
        let client = self.connect_account.authenticated_client();
        Task::perform(
            async move { (datadir_path, network, client) },
            move |(d, n, c)| {
                Message::Install(
                    d,
                    n,
                    UserFlow::RecoverInheritedVault { cube_id, full_cube },
                    c,
                )
            },
        )
    }

    fn restore_with_phone(&mut self, cube_id: u64, full_cube: bool) -> Task<Message> {
        // Selecting a method closes the picker (a no-op when the launch
        // came straight from a single-method row).
        self.recovery_method_modal = None;
        let datadir_path = self.datadir_path.clone();
        let network = self.network;
        let client = self.connect_account.authenticated_client();
        Task::perform(
            async move { (datadir_path, network, client) },
            move |(d, n, c)| {
                Message::Install(
                    d,
                    n,
                    UserFlow::RecoverOwnCubeWithPhone { cube_id, full_cube },
                    c,
                )
            },
        )
    }

    fn dismiss_advisory(&mut self) -> Task<Message> {
        if let Some(advisory) = self.advisory_notice.take() {
            match GlobalSettings::mark_advisory_notice_seen(
                &GlobalSettings::path(&self.datadir_path),
                advisory.id,
            ) {
                // Re-ask rather than just clearing: a fresh install
                // owes a notice for every advisory we ship, and
                // deferring the second one to the next launch would
                // let someone who opens the app rarely sit on it for
                // weeks.
                Ok(()) => self.advisory_notice = pending_advisory_notice(&self.datadir_path),
                // This modal has no other way out — no blur dismiss,
                // one button. A settings file we cannot write must
                // therefore not re-ask, or "Got it" would reopen the
                // same notice forever. Stay quiet for this session and
                // let the next launch owe it again.
                Err(e) => {
                    log::error!("[LAUNCHER] Failed to persist advisory notice: {}", e)
                }
            }
        }
        Task::none()
    }

    fn update_delete_modal(&mut self, message: Message) -> Task<Message> {
        if let Some(modal) = &mut self.delete_cube_modal {
            return modal.update(message);
        }
        Task::none()
    }

    fn remote_rename_after_local(&mut self, reload_task: Task<Message>) -> Task<Message> {
        // Fire remote update now that local write succeeded
        if let Some(pending) = self.pending_remote_rename.take() {
            if let Some(client) = self.connect_account.authenticated_client() {
                let update_req = UpdateCubeRequest {
                    name: Some(pending.new_name),
                    status: None,
                    // Name-only rename: leave server Vault presence
                    // and the Spark Stable Balance record untouched.
                    has_vault: None,
                    spark_stable_balance: None,
                };
                let cube_uuid = pending.cube_id.clone();
                let cube_id = pending.cube_id;
                let cube_network = pending.cube_network;
                let remote_task = Task::perform(
                    async move {
                        let cubes = client.list_cubes().await.map_err(|e| e.to_string())?;
                        let server_cube = cubes.iter().find(|c| c.uuid == cube_uuid);
                        if let Some(sc) = server_cube {
                            let server_id = sc.id.to_string();
                            client
                                .update_cube(&server_id, update_req)
                                .await
                                .map_err(|e| e.to_string())
                        } else {
                            Err("Cube not yet registered remotely".to_string())
                        }
                    },
                    move |result| Message::CubeRemoteUpdated {
                        cube_id,
                        network: cube_network,
                        result,
                    },
                );
                return Task::batch([reload_task, remote_task]);
            }
        }
        reload_task
    }

    fn cube_renamed(&mut self, result: Result<(), String>) -> Task<Message> {
        match result {
            Ok(()) => {
                self.rename_cube_modal = None;
                let reload_task = self.reload();

                self.remote_rename_after_local(reload_task)
            }
            Err(e) => {
                // Clear pending remote rename on local failure
                self.pending_remote_rename = None;
                self.error = Some(format!("Failed to rename Cube: {}", e));
                Task::none()
            }
        }
    }

    fn show_delete_for(&mut self, cube_id: String, chain: ChainId) -> Task<Message> {
        // The Launcher may be listing another network. Its probe
        // then reads the Cube's network.
        let load = if chain == self.network {
            self.reload()
        } else {
            self.update_inner(Message::View(ViewMessage::SelectNetwork(chain)))
        };
        if self.network != chain {
            // The switch was refused; its reason is on screen.
            return load;
        }
        // Never the row already listed: a retained Launcher may hold
        // one from before the import moved on, and the delete checks
        // its snapshot against the Cube's current settings.
        self.delete_after_check = Some(cube_id);
        load
    }

    fn show_delete_modal(&mut self, i: usize) -> Task<Message> {
        if let State::Cubes { cubes, .. } = &self.state {
            if let Some(cube) = cubes.get(i) {
                if crate::services::duress::decoy::active_decoy_cube_id(self.datadir_path.path())
                    .as_deref()
                    == Some(cube.id.as_str())
                {
                    self.error = Some(
                        "This Cube is currently busy and can't be removed right now. Try again later."
                            .to_string(),
                    );
                    return Task::none();
                }
                let wallet_datadir = self.datadir_path.network_directory(cube.network);
                let config_path = wallet_datadir.path().join(app::config::DEFAULT_FILE_NAME);

                // Get wallet settings if vault exists
                let (wallet_settings, internal_bitcoind) =
                    delete_wallet_context(cube, &wallet_datadir, &config_path);

                let mut modal = DeleteCubeModal::new(
                    cube.clone(),
                    wallet_datadir,
                    self.datadir_path.path().to_path_buf(),
                    wallet_settings,
                    internal_bitcoind,
                    self.connect_account.is_authenticated(),
                );
                let probe_task = if modal.can_delete_backup {
                    if let Some(client) = self.connect_account.authenticated_client() {
                        // Unique across the process: closing and reopening Delete
                        // for the same Cube starts a new visit, so a delayed probe
                        // from an earlier visit cannot overwrite the current status.
                        static NEXT_KIT_PROBE: std::sync::atomic::AtomicU64 =
                            std::sync::atomic::AtomicU64::new(1);
                        let request_id =
                            NEXT_KIT_PROBE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        modal.connect_kit_request = Some(request_id);
                        modal.connect_kit_status = ConnectKitStatus::Checking;
                        let cube_id = cube.id.clone();
                        Task::perform(
                            async move {
                                let status = probe_connect_kit_status(&client, &cube_id).await;
                                (cube_id, request_id, status)
                            },
                            |(cube_id, request_id, status)| {
                                Message::View(ViewMessage::DeleteCube(
                                    DeleteCubeMessage::ConnectKitStatusLoaded {
                                        cube_id,
                                        request_id,
                                        status,
                                    },
                                ))
                            },
                        )
                    } else {
                        Task::none()
                    }
                } else {
                    Task::none()
                };
                self.delete_cube_modal = Some(modal);
                return probe_task;
            }
        }
        Task::none()
    }

    fn restore_remote_instead(&mut self, uuid: String) -> Task<Message> {
        // A Cube with nothing this build can restore keeps its modal
        // open: no button offers this, and a stale press must not
        // close it.
        let Some(modal) = self
            .delete_remote_cube_modal
            .take_if(|modal| !modal.deleting && modal.cube.uuid == uuid && modal.restorable())
        else {
            return Task::none();
        };
        match launcher_catalog::remote_restore(&modal.cube).action {
            Some((restore, _)) => self.update_inner(Message::View(restore)),
            None => Task::none(),
        }
    }

    fn confirm_remote_delete(&mut self, uuid: String) -> Task<Message> {
        // The view only offers Delete once the name matches; a stale
        // press for another Cube, or one before that, does nothing.
        match &mut self.delete_remote_cube_modal {
            Some(modal) if !modal.deleting && modal.cube.uuid == uuid && modal.name_confirmed() => {
                modal.deleting = true;
            }
            _ => return Task::none(),
        }
        if let Some(client) = self.connect_account.authenticated_client() {
            Task::perform(
                async move {
                    let cubes = client.list_cubes().await.map_err(|e| e.to_string())?;
                    let server_cube = cubes.iter().find(|c| c.uuid == uuid);
                    if let Some(cube) = server_cube {
                        let server_id = cube.id.to_string();
                        client
                            .delete_cube(&server_id)
                            .await
                            .map_err(|e| e.to_string())
                    } else {
                        Err("Cube not found on server".to_string())
                    }
                },
                Message::RemoteCubeDeleted,
            )
        } else {
            if let Some(modal) = &mut self.delete_remote_cube_modal {
                modal.deleting = false;
                modal.error = Some("Not authenticated with Connect".to_string());
            }
            Task::none()
        }
    }

    fn remote_delete_after_local(&self) -> Option<Task<Message>> {
        // Only delete from the Connect API if user opted in
        let should_delete_remote = self
            .delete_cube_modal
            .as_ref()
            .is_some_and(|m| m.delete_connect_backup);

        if should_delete_remote {
            if let Some(client) = self.connect_account.authenticated_client() {
                self.delete_cube_modal
                    .as_ref()
                    .map(|m| m.cube.id.clone())
                    .map(|uuid| {
                        Task::perform(
                            async move {
                                let cubes = client.list_cubes().await.map_err(|e| e.to_string())?;
                                let server_cube = cubes.iter().find(|c| c.uuid == uuid);
                                if let Some(cube) = server_cube {
                                    let server_id = cube.id.to_string();
                                    client
                                        .delete_cube(&server_id)
                                        .await
                                        .map_err(|e| e.to_string())
                                } else {
                                    Ok(())
                                }
                            },
                            Message::CubeBackupDeleted,
                        )
                    })
            } else {
                None
            }
        } else {
            None
        }
    }

    fn local_cube_deleted(&mut self) -> Task<Message> {
        let delete_task = self.remote_delete_after_local();

        // Close modal and reload cubes.
        self.delete_cube_modal = None;
        let reload_task = self.reload();
        // The deleted Cube may still exist on Connect — that's the whole
        // point of leaving the box unchecked — in which case it just
        // became remote-only and belongs in the restore list. `reload`
        // alone can't discover that: `Message::Checked` only *prunes*
        // `remote_cubes`, so without a re-fetch the Cube vanishes from
        // the page entirely and looks unrecoverable until the next
        // sign-in. Re-fetch after the remote delete (when there was one)
        // so the list reflects the server's post-delete state rather
        // than racing it.
        if let Some(delete_task) = delete_task {
            Task::batch([reload_task, delete_task])
        } else {
            Task::batch([reload_task, self.fetch_remote_cubes()])
        }
    }

    fn close_delete_modal(&mut self) -> Task<Message> {
        if let Some(modal) = &mut self.delete_cube_modal {
            modal.cancel_passkey_check();
        }
        let opener = self.delete_cube_modal.as_ref().map(|modal| CubeCatalogKey {
            chain: modal.cube.network,
            cube_id: modal.cube.id.clone(),
        });
        self.delete_cube_modal = None;
        if self.network == ChainId::Testnet
            && !has_existing_wallet(&self.datadir_path, Network::Testnet)
        {
            self.network = ChainId::Testnet4;
        }
        opener
            .as_ref()
            .map(|key| focus_local_delete_opener(self, key))
            .unwrap_or_else(Task::none)
    }

    fn confirm_rename(&mut self) -> Task<Message> {
        let Some((ref key, ref new_name)) = self.rename_cube_modal else {
            return Task::none();
        };
        let new_name = new_name.trim().to_string();
        if new_name.is_empty() {
            return Task::none();
        }
        let Some(index) = self.catalog_index(key) else {
            self.rename_cube_modal = None;
            self.error = Some(
                "This Cube is no longer in the current catalog. Review the list and try again."
                    .into(),
            );
            return Task::none();
        };
        let Some(cube) = (if let State::Cubes { cubes, .. } = &self.state {
            cubes.get(index).cloned()
        } else {
            None
        }) else {
            return Task::none();
        };

        let network_dir = self.datadir_path.network_directory(cube.network);
        let cube_id = cube.id.clone();
        let name_for_settings = new_name.clone();

        // Stash context for remote update — will be consumed in
        // CubeRenamed handler only if the local write succeeds.
        if self.connect_account.is_authenticated() {
            self.pending_remote_rename = Some(PendingRemoteRename {
                cube_id: cube.id.clone(),
                cube_network: cube.network,
                new_name: new_name.clone(),
            });
        }

        // Update local settings file first; remote update follows
        // in the CubeRenamed success handler.
        Task::perform(
            async move {
                settings::update_settings_file(&network_dir, |mut s| {
                    if let Some(c) = s.cubes.iter_mut().find(|c| c.id == cube_id) {
                        c.name = name_for_settings;
                        // Mark unsynced so catch-up can pick up the
                        // name change if the remote update fails or
                        // we're offline. A Cube that was synced has a
                        // Connect row; keep that fact first (older files
                        // record it only as `remote_synced`).
                        c.connect_registered |= c.remote_synced;
                        c.remote_synced = false;
                    }
                    Some(s)
                })
                .await
                .map_err(|e| e.to_string())
            },
            Message::CubeRenamed,
        )
    }

    fn catch_up_sync_finished(&mut self, outcomes: Vec<(String, Option<String>)>) -> Task<Message> {
        // Apply per Cube rather than replacing the map. A Cube the
        // round synced loses its reason (a slot freed up, a rename went
        // through); one it could not sync gains the current one. A Cube
        // the round never examined — created after it snapshotted the
        // unsynced set, and refused in the meantime — keeps what
        // `CubeRemoteRegistered` recorded, which a blanket clear would
        // have erased.
        for (cube_id, outcome) in outcomes {
            match outcome {
                Some(reason) => {
                    self.cube_sync_errors.insert(cube_id, reason);
                }
                None => {
                    self.cube_sync_errors.remove(&cube_id);
                }
            }
        }
        // Successes wrote `remote_synced` to disk; reload so the list
        // reflects them.
        self.reload()
    }

    fn cube_limits_loaded(&mut self, result: Result<CubeLimitsResponse, String>) -> Task<Message> {
        match result {
            Ok(limits) => {
                self.server_cube_limit = Some(limits.max_allowed);
            }
            Err(e) => {
                log::warn!("[LAUNCHER] Failed to fetch cube limits: {}", e);
            }
        }
        Task::none()
    }

    fn network_catalog_loaded(
        &mut self,
        generation: u64,
        chain: ChainId,
        cubes: Result<Vec<CubeSettings>, String>,
    ) -> Task<Message> {
        // A read superseded by a newer load, or for a network that
        // has since become current or stopped being listed, is
        // dropped: it describes nothing on screen.
        if generation != self.network_catalog_generation
            || !self.network_catalog_requested.contains(&chain)
        {
            return Task::none();
        }
        self.network_catalog_unread.retain(|c| *c != chain);
        match cubes {
            Ok(mut cubes) => {
                cubes.retain(|cube| !self.cube_hidden_from_account(cube));
                cubes = crate::services::duress::decoy::filter_visible_cubes(
                    self.datadir_path.path(),
                    cubes,
                );
                match self.network_catalog.iter_mut().find(|(c, _)| *c == chain) {
                    Some((_, list)) => *list = cubes,
                    None => self.network_catalog.push((chain, cubes)),
                }
            }
            // Keep whatever was last read; the menu says the
            // network is unavailable rather than showing 0 Cubes.
            Err(_) => self.network_catalog_unread.push(chain),
        }
        Task::none()
    }

    fn cube_remote_updated(
        &mut self,
        cube_id: String,
        network: ChainId,
        result: Result<CubeResponse, String>,
    ) -> Task<Message> {
        match result {
            Ok(_) => {
                log::info!("[LAUNCHER] Cube {} updated remotely", cube_id);
                let network_dir = self.datadir_path.network_directory(network);
                // A rename re-syncs the Cube (`confirm_rename` clears
                // `remote_synced`), but it is not the creation's own
                // registration: an ownerless Cube must stay ownerless rather
                // than be claimed by whoever renamed it.
                Task::perform(
                    async move {
                        settings::mark_cube_synced(&network_dir, &cube_id, None)
                            .await
                            .ok();
                    },
                    |_| Message::View(ViewMessage::Check),
                )
            }
            Err(e) => {
                log::warn!(
                    "[LAUNCHER] Failed to update cube {} remotely: {}",
                    cube_id,
                    e
                );
                Task::none()
            }
        }
    }

    fn cube_backup_deleted(&mut self, result: Result<(), String>) -> Task<Message> {
        match &result {
            Ok(()) => log::info!("[LAUNCHER] Cube Connect backup deleted"),
            Err(e) => log::warn!("[LAUNCHER] Failed to delete cube backup: {}", e),
        }
        // Either outcome changes what the restore list should show, and
        // the delete has now settled: on success the Cube is gone from
        // Connect and must not reappear as restorable; on failure its
        // Connect copy survived the local delete, so it *is* restorable
        // and has to show up. Both are one re-fetch away.
        self.fetch_remote_cubes()
    }

    fn remote_cube_deleted(&mut self, result: Result<(), String>) -> Task<Message> {
        match result {
            Ok(()) => {
                log::info!("[LAUNCHER] Remote cube deleted");
                if let Some(modal) = self.delete_remote_cube_modal.take() {
                    self.remote_cubes.retain(|rc| rc.uuid != modal.cube.uuid);
                    let reload_task = self.reload();
                    // Dropping the row locally is not enough: a fetch
                    // issued before the delete settled is still in
                    // flight, and its pre-delete list still contains
                    // this Cube. `Message::Checked` only *prunes*
                    // `remote_cubes`, so nothing in `reload` would stop
                    // that result from putting the deleted row back on
                    // screen. Re-fetching claims a new generation,
                    // which discards the in-flight result, and replaces
                    // it with the server's post-delete state.
                    return Task::batch([reload_task, self.fetch_remote_cubes()]);
                }
            }
            Err(e) => {
                log::warn!("[LAUNCHER] Failed to delete remote cube: {}", e);
                if let Some(modal) = &mut self.delete_remote_cube_modal {
                    modal.deleting = false;
                    modal.error = Some(e);
                }
            }
        }
        Task::none()
    }

    fn show_remote_delete_modal(&mut self, uuid: String) -> Task<Message> {
        if let Some(rc) = self.remote_cubes.iter().find(|r| r.uuid == uuid) {
            self.delete_remote_cube_modal = Some(DeleteRemoteCubeModal {
                cube: rc.clone(),
                deleting: false,
                error: None,
                typed_name: String::new(),
            });
        }
        Task::none()
    }

    fn close_remote_delete_modal(&mut self) -> Task<Message> {
        let opener = self
            .delete_remote_cube_modal
            .as_ref()
            .map(|modal| modal.cube.uuid.clone());
        self.delete_remote_cube_modal = None;
        opener
            .as_deref()
            .map(|uuid| focus_remote_delete_opener(self, uuid))
            .unwrap_or_else(Task::none)
    }

    fn edit_remote_delete_name(&mut self, name: String) -> Task<Message> {
        if let Some(modal) = &mut self.delete_remote_cube_modal {
            if !modal.deleting {
                modal.typed_name = name;
            }
        }
        Task::none()
    }

    fn show_rename_modal(&mut self, index: usize) -> Task<Message> {
        if let State::Cubes { cubes, .. } = &self.state {
            if let Some(cube) = cubes.get(index) {
                self.rename_cube_modal = Some((
                    CubeCatalogKey {
                        chain: cube.network,
                        cube_id: cube.id.clone(),
                    },
                    cube.name.clone(),
                ));
            }
        }
        Task::none()
    }

    fn edit_rename_name(&mut self, name: String) -> Task<Message> {
        if let Some((_, ref mut input)) = self.rename_cube_modal {
            *input = name;
        }
        Task::none()
    }

    fn close_rename_modal(&mut self) -> Task<Message> {
        self.rename_cube_modal = None;
        Task::none()
    }

    fn select_network(&mut self, network: ChainId) -> Task<Message> {
        self.catalog.network_menu = false;
        self.create_network_menu = false;
        // Not while a Cube is mid-creation: its seed, passkey and any
        // Recovery Kit were made for this network, and the write reads
        // `self.network`. The header menu is closed in the step; this
        // refuses the other routes too.
        if matches!(self.state, State::CreationBackup(_)) || self.creating_cube {
            self.catalog.pending_select = None;
            self.set_error(
                "Finish or cancel creating this Cube before switching networks.".to_string(),
            );
            return Task::none();
        }
        if !(self.developer_mode
            || network == ChainId::Bitcoin
            || network == ChainId::BitcoinBlake2b
                && self.chain_availability(network).is_available())
        {
            tracing::debug!("Ignoring SelectNetwork action because developer mode is disabled");
            self.catalog.pending_select = None;
            return Task::none();
        }
        if let Some(reason) = self.chain_availability(network).reason() {
            self.set_error(reason.to_string());
            self.catalog.pending_select = None;
            return Task::none();
        }
        self.create_network_selection_pending =
            self.showing_create_form() && self.pending_bitcoin_import.is_none();
        if network != self.network && matches!(self.state, State::NoCube { .. }) {
            self.local_count_pending = true;
            self.local_count_reload_failed = false;
        }
        self.network = network;
        self.check_failed = false;
        // Unknown until the probe below reads this network, and a Cube
        // found on the old one is not on this one.
        self.local_restore_ids = None;
        self.restore_existing = None;
        if network.is_blake2b() {
            if self.showing_local_restore() {
                // Seed Cubes don't restore on Bitcoin Blake2b: close the form at
                // once, zeroing the phrase and PIN, and go back to the hub,
                // which shows why the path is closed there.
                self.close_local_restore_to_hub();
            }
            // Recover a Vault is not offered on Bitcoin Blake2b: return to the
            // Import or restore Overview cleanly.
            self.restore_recover_vault = false;
        }
        self.open_created_cube = None;
        self.delete_after_check = None;
        self.open_after_registration = None;
        if network != ChainId::Bitcoin {
            // Import Bitcoin wallet is Bitcoin only: leaving Bitcoin
            // drops a pending import. Import or restore itself stays
            // open and re-filters for the new network.
            self.pending_bitcoin_import = None;
        }
        self.error = None;
        // Clear stale limit from previous network
        self.server_cube_limit = None;
        let network_dir = self.datadir_path.network_directory(self.network);
        let mut tasks: Vec<Task<Message>> = vec![probe_network_datadir(self.network, network_dir)];
        // Re-fetch limits for the new network if authenticated
        if let Some(client) = self.connect_account.authenticated_client() {
            let network_str = settings::network_to_api_string(self.network);
            tasks.push(Task::perform(
                async move {
                    client
                        .get_cube_limits(&network_str)
                        .await
                        .map_err(|e| e.to_string())
                },
                Message::CubeLimitsLoaded,
            ));
        }
        Task::batch(tasks)
    }

    /// Drive the creation-time backup step.
    ///
    /// The payload is the Settings backup wizard's message type because the
    /// screens are the Settings wizard's screens. The variants that only make
    /// sense there are inert: `PinEntry`/`VerifyPin`/`PinVerified` exist to
    /// decrypt a seed file the user already owns, and at creation the seed has
    /// not been written yet and the PIN was typed seconds ago.
    fn update_creation_backup(&mut self, msg: BackupWalletMessage) -> Task<Message> {
        let State::CreationBackup(step) = &self.state else {
            return Task::none();
        };

        match (step, msg) {
            (CreationBackupStep::Intro(_), BackupWalletMessage::ToggleBackupIntroCheck) => {
                let State::CreationBackup(CreationBackupStep::Intro(checked)) = &self.state else {
                    return Task::none();
                };
                let flipped = !*checked;
                self.state = State::CreationBackup(CreationBackupStep::Intro(flipped));
                Task::none()
            }
            (CreationBackupStep::Intro(true), BackupWalletMessage::NextStep) => {
                self.state = State::CreationBackup(CreationBackupStep::Phrase);
                Task::none()
            }
            (CreationBackupStep::Phrase, BackupWalletMessage::NextStep) => {
                let Some(words) = self.creation_backup_words.as_ref() else {
                    return self.lose_creation_seed();
                };
                match general::generate_random_word_indices(words.len()) {
                    Some(word_indices) => {
                        self.state = State::CreationBackup(CreationBackupStep::Verification {
                            word_indices,
                            word_inputs: Default::default(),
                            error: None,
                        });
                        Task::none()
                    }
                    None => self.lose_creation_seed(),
                }
            }
            (CreationBackupStep::Phrase, BackupWalletMessage::PreviousStep) => {
                self.state = State::CreationBackup(CreationBackupStep::Intro(true));
                Task::none()
            }
            (CreationBackupStep::Verification { .. }, BackupWalletMessage::PreviousStep) => {
                self.state = State::CreationBackup(CreationBackupStep::Phrase);
                Task::none()
            }
            // "Back up now" from the bypass screen — return to the wizard with
            // the intro already acknowledged, since they read it to get here.
            (CreationBackupStep::Bypass { .. }, BackupWalletMessage::PreviousStep) => {
                self.state = State::CreationBackup(CreationBackupStep::Intro(true));
                Task::none()
            }
            // Back out of the first screen: nothing has been written, so this
            // is a plain abandonment.
            // Stepping back off the first phrase screen returns to the choice,
            // where the other two exits are.
            (CreationBackupStep::Choice, BackupWalletMessage::NextStep) => {
                if !self.creation_seed_confirmed {
                    self.state = State::CreationBackup(CreationBackupStep::Intro(false));
                }
                Task::none()
            }
            (CreationBackupStep::Intro(_), BackupWalletMessage::PreviousStep) => {
                // Back to the choice, not out of creation: the other two exits
                // are there and the gate still has to be resolved. Cancelling
                // outright is `CancelCreationBackup`, offered on that screen.
                self.state = State::CreationBackup(CreationBackupStep::Choice);
                Task::none()
            }
            (
                CreationBackupStep::Verification {
                    word_indices,
                    word_inputs,
                    ..
                },
                BackupWalletMessage::WordInput { index, input },
            ) => {
                let Some(pos) = word_indices.iter().position(|&i| i == index as usize) else {
                    return Task::none();
                };
                let mut word_inputs = word_inputs.clone();
                word_inputs[pos] = input;
                self.state = State::CreationBackup(CreationBackupStep::Verification {
                    word_indices: *word_indices,
                    word_inputs,
                    error: None,
                });
                Task::none()
            }
            (
                CreationBackupStep::Verification {
                    word_indices,
                    word_inputs,
                    ..
                },
                BackupWalletMessage::VerifyPhrase,
            ) => {
                let Some(words) = self.creation_backup_words.as_ref() else {
                    return self.lose_creation_seed();
                };
                // `word_indices` are 1-based, matching what the user is shown.
                let all_correct = word_indices.iter().enumerate().all(|(i, &word_idx)| {
                    words
                        .get(word_idx - 1)
                        .is_some_and(|expected| word_inputs[i].trim() == expected)
                });

                if all_correct {
                    // Back to the hub, which now shows the phrase as
                    // confirmed. The Cube is written by Continue there, so a
                    // Recovery Kit can still be added first.
                    self.creation_seed_confirmed = true;
                    self.state = State::CreationBackup(CreationBackupStep::Choice);
                    Task::none()
                } else {
                    self.state = State::CreationBackup(CreationBackupStep::Verification {
                        word_indices: *word_indices,
                        word_inputs: word_inputs.clone(),
                        error: Some(
                            "The words you entered don't match. Please try again.".to_string(),
                        ),
                    });
                    Task::none()
                }
            }
            _ => Task::none(),
        }
    }

    /// The seed vanished from memory between screens — only reachable via a
    /// bug. Throw the half-finished creation away rather than persisting a
    /// Cube whose seed phrase nobody has.
    fn lose_creation_seed(&mut self) -> Task<Message> {
        self.abandon_creation_backup();
        self.error = Some(
            "Lost this Cube's seed phrase before it was saved. Nothing was written to disk — \
             please start again."
                .to_string(),
        );
        Task::none()
    }

    /// Scrub the in-memory seed of the Cube being created.
    ///
    /// `Zeroizing` already wipes the `Vec`'s own buffer on drop, but not the
    /// heap allocations of the `String`s inside it — the words themselves.
    /// Clearing each one first is what actually removes the phrase from
    /// memory, matching the treatment of `recovery_words`.
    /// The signed-in Connect account, as the owner to record on a Cube this
    /// session registers. `None` while the account's profile hasn't loaded.
    fn connect_owner(&self) -> Option<settings::ConnectOwner> {
        self.connect_account
            .user
            .as_ref()
            .map(settings::ConnectOwner::from_user)
    }

    /// The owner to stamp on a Cube created now: the signed-in account, or
    /// `None` when signed out (or its profile hasn't loaded). A Cube created
    /// signed out stays ownerless for good: the catch-up sync in
    /// [`Self::first_connect_login`] registers it but never claims it.
    fn creating_account(&self) -> Option<settings::ConnectOwner> {
        self.connect_account
            .authenticated_client()
            .and_then(|_| self.connect_owner())
    }

    /// The owner to stamp on a Cube restored from its phrase now. A restore is
    /// a creation, so this is [`Self::creating_account`]; but a ghost's Cube
    /// belongs to the account that listed it, which `ghost_still_registered`
    /// requires to be the signed-in one. If it is not, the Cube stays
    /// ownerless rather than going to the wrong account.
    fn restoring_account(&self) -> Option<settings::ConnectOwner> {
        match &self.ghost_claim {
            Some((_, account)) if *account != self.connect_account_id() => None,
            _ => self.creating_account(),
        }
    }

    /// Whether `cube` belongs to a different Connect account than the one
    /// signed in. See [`settings::cube_hidden_from_account`].
    fn cube_hidden_from_account(&self, cube: &CubeSettings) -> bool {
        settings::cube_hidden_from_account(
            cube.connect_owner.as_ref(),
            self.connect_account.authenticated_client().is_some(),
            self.connect_account.user.as_ref().map(|u| u.id),
        )
    }

    /// Drops Cubes owned by another Connect account from a freshly read list.
    ///
    /// Filtering the list at its source (rather than in each view) keeps every
    /// consumer honest: the floor, the list, the details panel and all the
    /// index- and key-addressed open / rename / delete handlers only ever see
    /// Cubes this account may use. A list emptied this way becomes `NoCube`.
    fn hide_foreign_cubes(&self, state: &mut State) {
        let State::Cubes {
            cubes, create_cube, ..
        } = state
        else {
            return;
        };
        cubes.retain(|cube| !self.cube_hidden_from_account(cube));
        *cubes = crate::services::duress::decoy::filter_visible_cubes(
            self.datadir_path.path(),
            std::mem::take(cubes),
        );
        if cubes.is_empty() {
            *state = State::NoCube {
                create_cube: *create_cube,
            };
        }
    }

    /// Applies [`Self::cube_hidden_from_account`] to every Cube list already
    /// held: the current list (or the one parked by the creation backup step)
    /// and each other network's catalog. Used when the signed-in account
    /// changes, before the lists are read again.
    fn hide_cached_foreign_cubes(&mut self) {
        let mut state = std::mem::replace(&mut self.state, State::Unchecked);
        self.hide_foreign_cubes(&mut state);
        self.state = state;
        let mut parked = std::mem::take(&mut self.creation_backup_cubes);
        parked.retain(|cube| !self.cube_hidden_from_account(cube));
        parked =
            crate::services::duress::decoy::filter_visible_cubes(self.datadir_path.path(), parked);
        self.creation_backup_cubes = parked;
        let mut catalog = std::mem::take(&mut self.network_catalog);
        for (_, cubes) in &mut catalog {
            cubes.retain(|cube| !self.cube_hidden_from_account(cube));
            *cubes = crate::services::duress::decoy::filter_visible_cubes(
                self.datadir_path.path(),
                std::mem::take(cubes),
            );
        }
        self.network_catalog = catalog;
    }

    /// The signed-in account as the launcher list sees it: whether a session
    /// exists, and whose profile is loaded.
    fn launcher_account_key(&self) -> (bool, Option<u32>) {
        (
            self.connect_account.authenticated_client().is_some(),
            self.connect_account.user.as_ref().map(|u| u.id),
        )
    }

    fn scrub_creation_seed(&mut self) {
        if let Some(words) = &mut self.creation_backup_words {
            for word in words.iter_mut() {
                word.clear();
                word.shrink_to_fit();
            }
        }
        self.creation_backup_words = None;
    }

    /// Enter the creation-time backup step, parking the Cube list.
    ///
    /// The step owns the whole `State`, so the list the user was looking at has
    /// to be held somewhere for [`Self::abandon_creation_backup`] to put back.
    fn enter_creation_backup(&mut self, words: Vec<String>) {
        self.creation_backup_cubes = match &mut self.state {
            State::Cubes { cubes, .. } => std::mem::take(cubes),
            _ => Vec::new(),
        };
        self.creation_backup_words = Some(zeroize::Zeroizing::new(words));
        self.reset_creation_backup_progress();
        self.state = State::CreationBackup(CreationBackupStep::Kit(creation_kit::KitStep::Intro));
    }

    /// Continue from the backup hub, or Open Cube when "Create your Recovery
    /// Kit" is done: write the Cube with every backup the user finished, the
    /// confirmed phrase, the kit file, the kit's Connect copy, or several.
    /// Does nothing until at least one is done; "I'll do this later" is the
    /// other way out.
    ///
    /// The two finalizers differ only in what they write — a PIN Cube gets a
    /// device secret and a sealed seed file, a passkey Cube gets neither — so
    /// the hub does not need to know which it is talking to.
    fn finish_creation_backup(&mut self) -> Task<Message> {
        if !matches!(
            self.state,
            State::CreationBackup(
                CreationBackupStep::Choice | CreationBackupStep::Kit(creation_kit::KitStep::Done)
            )
        ) || self.creating_cube
            || self.creation_kit_in_flight()
        {
            return Task::none();
        }
        let backed_up = self.creation_seed_confirmed;
        // A Connect copy belongs to the account that made it. The kit step
        // keeps that account and records the Cube as its own whoever is
        // signed in now (`creation_kit_records`), so its records stay true.
        // A copy with no such record of its account cannot be attributed
        // and is refused. A registration with no Connect copy never blocks:
        // the file is the kit, and the Cube is written unregistered.
        if let Some((account_id, _)) = &self.creation_kit_evidence {
            let owner_known = self
                .creation_kit
                .owner
                .as_ref()
                .is_some_and(|owner| owner.user_id == *account_id);
            if Some(*account_id) != self.connect_account_id() && !owner_known {
                self.error = Some(
                    "Sign back in to the Connect account you used to create this Recovery Kit \
                     before continuing. Nothing was written."
                        .to_string(),
                );
                return Task::none();
            }
        }
        let kit = self
            .creation_kit_evidence
            .as_ref()
            .map(|(_, evidence)| evidence.clone());
        if !backed_up && kit.is_none() && !self.creation_kit.file_saved() {
            return Task::none();
        }
        if self.creating_passkey_cube() {
            self.finalize_passkey_cube_creation(backed_up, None, kit)
        } else {
            self.finalize_cube_creation(backed_up, None, kit)
        }
    }

    /// Both passkey ceremonies land here — the native macOS one and the
    /// webview one — so there is exactly one answer to "what happens when a
    /// credential is registered", and it is testable without a real ceremony.
    ///
    /// It derives the Cube's fingerprint, drops the PRF output and the signer,
    /// keeps the phrase for the duration of the step (see
    /// [`PendingPasskeyCube`]), and hands over to the creation-backup step.
    ///
    /// **Nothing is written to disk**: that is
    /// [`Self::finalize_passkey_cube_creation`], reached once the step resolves
    /// through any of its three exits — the written phrase, a Recovery Kit, or
    /// the recorded bypass acknowledgement. The acknowledgement was the only
    /// one a passkey Cube had until both paths moved to a 12-word mnemonic and
    /// the same wizard; [`Self::default_passkey_mode`] records that change.
    fn passkey_registration_succeeded(
        &mut self,
        credential_id: String,
        prf_output: &zeroize::Zeroizing<[u8; 32]>,
    ) -> Task<Message> {
        // Derive the signer, take its fingerprint, and keep the phrase only for
        // the duration of the step.
        //
        // The seed is held because the Recovery Kit branch has to encrypt it,
        // and the credential's PRF output is available *here* and nowhere later
        // without a second Touch ID ceremony. It is the same bargain the PIN
        // path already makes with `creation_backup_words` — the same field, the
        // same `Zeroizing`, and the same `scrub_creation_seed` on every exit —
        // and unlike the PIN path this phrase is never displayed.
        let (master_fingerprint, words) = {
            let master_signer =
                match MasterSigner::from_prf_output(self.network.bitcoin_network(), prf_output) {
                    Ok(signer) => signer,
                    Err(e) => {
                        self.creating_cube = false;
                        self.error = Some(coincube_ui::localized_format!(
                            "Failed to derive master signer: {}",
                            "No se pudo derivar el firmante maestro: {}",
                            e
                        ));
                        return Task::none();
                    }
                };
            let secp = coincube_core::miniscript::bitcoin::secp256k1::Secp256k1::new();
            let words: Vec<String> = master_signer
                .words()
                .iter()
                .map(|w| w.to_string())
                .collect();
            (master_signer.fingerprint(&secp), words)
        };

        self.pending_passkey_cube = Some(PendingPasskeyCube {
            credential_id,
            master_fingerprint,
        });
        self.creation_backup_words = Some(zeroize::Zeroizing::new(words));
        self.pending_cube_id.get_or_insert_with(uuid::Uuid::new_v4);
        self.creating_cube = false;
        self.error = None;

        // Park the Cube list exactly as the PIN path does, so cancelling puts
        // the user back where they were.
        self.creation_backup_cubes = match &mut self.state {
            State::Cubes { cubes, .. } => std::mem::take(cubes),
            _ => Vec::new(),
        };
        // The same entry point a PIN Cube gets, starting from nothing done.
        // Which methods the hub offers depends on the session, not on the
        // unlock method.
        self.reset_creation_backup_progress();
        self.state = State::CreationBackup(CreationBackupStep::Kit(creation_kit::KitStep::Intro));
        Task::none()
    }

    /// Which unlock method the Create Cube form starts on.
    ///
    /// **Passkey wherever the platform supports it.**
    ///
    /// This used to be conditional on a Connect session, because the Recovery
    /// Kit was the only backup a passkey Cube could get and the Kit needs an
    /// account. It no longer is: both creation paths derive a 12-word mnemonic
    /// and run the same wizard, so a signed-out passkey Cube can write its
    /// phrase down and leave creation with verified, offline-checkable
    /// evidence — exactly like a PIN Cube. With the exits equal, there is
    /// nothing left for the default to protect against.
    fn default_passkey_mode(&self) -> bool {
        feature_flags::passkey_creation_available()
    }

    /// The recovery-password screen of "Create your Recovery Kit".
    ///
    /// Shares the Settings Kit flow's message type, and its password rule
    /// ([`creation_kit::password_strong_enough`]). Variants that belong to
    /// Settings alone (PIN re-entry, protection-mode choice, removal) are
    /// inert here.
    fn update_creation_kit(&mut self, msg: RecoveryKitMessage) -> Task<Message> {
        if !matches!(
            self.state,
            State::CreationBackup(CreationBackupStep::Kit(creation_kit::KitStep::Password))
        ) {
            return Task::none();
        }
        match msg {
            RecoveryKitMessage::PasswordChanged(v) => {
                self.creation_kit_password = v;
                self.creation_kit.error = None;
                Task::none()
            }
            RecoveryKitMessage::ConfirmChanged(v) => {
                self.creation_kit_confirm = v;
                self.creation_kit.error = None;
                Task::none()
            }
            RecoveryKitMessage::AcknowledgeToggled(v) => {
                self.creation_kit_acknowledged = v;
                Task::none()
            }
            RecoveryKitMessage::Cancel => {
                // Back into the kit step, not out of creation: the user still
                // has to resolve the gate one way or the other.
                self.cancel_kit_password();
                Task::none()
            }
            RecoveryKitMessage::SubmitPassword => self.start_kit_seal(),
            _ => Task::none(),
        }
    }

    /// Wipe the recovery password and its confirmation.
    ///
    /// Called on every exit from the Kit branch — success, failure, cancel —
    /// alongside [`Self::scrub_creation_seed`]. `Zeroizing` wipes the buffer
    /// on drop; replacing the value is what makes that drop happen now rather
    /// than whenever the panel is next reused.
    fn scrub_creation_kit(&mut self) {
        self.creation_kit_password = zeroize::Zeroizing::new(String::new());
        self.creation_kit_confirm = zeroize::Zeroizing::new(String::new());
        self.creation_kit_acknowledged = false;
        self.creation_kit.show_password = false;
    }

    /// The native macOS ceremony hands back a raw credential id where the
    /// webview one hands back base64. That encoding is the *only* difference
    /// between the two completion paths; everything else is
    /// [`Self::passkey_registration_succeeded`].
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn passkey_registration_succeeded_raw(
        &mut self,
        credential_id: &[u8],
        prf_output: &zeroize::Zeroizing<[u8; 32]>,
    ) -> Task<Message> {
        let credential_id =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, credential_id);
        self.passkey_registration_succeeded(credential_id, prf_output)
    }

    /// Forget the backup hub's progress. Called on every way into the step
    /// (PIN and passkey) and every way out (abandon, write, failure), so one
    /// creation's confirmed phrase or Kit can never be carried into the next.
    fn reset_creation_backup_progress(&mut self) {
        self.creation_seed_confirmed = false;
        self.creation_kit_evidence = None;
        self.creation_kit.reset();
    }

    /// What the backup hub has collected for the Cube being created.
    fn creation_backup_hub(&self) -> CreationBackupHub {
        CreationBackupHub {
            seed_confirmed: self.creation_seed_confirmed,
            kit_saved: self.creation_kit_evidence.is_some() || self.creation_kit.file_saved(),
        }
    }

    /// Whether the creation-backup step on screen belongs to a passkey Cube.
    fn creating_passkey_cube(&self) -> bool {
        self.pending_passkey_cube.is_some()
    }

    /// Phase 2 of **passkey** creation: the only place a passkey Cube is
    /// written to `settings.json`.
    ///
    /// Mirrors [`Self::finalize_cube_creation`] and arms the same gate. There is
    /// no seed file, no device secret and no PIN to write — a passkey Cube is
    /// its metadata plus a fingerprint — so the write is just the settings
    /// insert, but the *evidence* rules are identical: `backed_up` or a recorded
    /// bypass, and `creation_backup_required = true` either way.
    ///
    /// Refuses outright if none is present. That combination — armed, no
    /// evidence — is the one shape `creation_gate::evaluate_for_cube` blocks,
    /// and writing it would produce a Cube that cannot be opened.
    fn finalize_passkey_cube_creation(
        &mut self,
        backed_up: bool,
        bypass: Option<creation_gate::CreationBackupBypass>,
        recovery_kit: Option<creation_gate::CreationRecoveryKit>,
    ) -> Task<Message> {
        let Some(pending) = self.pending_passkey_cube.clone() else {
            self.error = Some(
                "This passkey Cube's registration was lost before it could be saved. \
                 Nothing was written — please start again."
                    .to_string(),
            );
            self.abandon_creation_backup();
            return Task::none();
        };
        let kit_records = self.creation_kit_records();
        if !backed_up && bypass.is_none() && recovery_kit.is_none() && kit_records.file_at.is_none()
        {
            // Unreachable through the UI; a hard refusal rather than a Cube
            // nobody can open if it ever becomes reachable.
            tracing::error!("refusing to persist a passkey Cube with no backup evidence");
            self.error = Some(
                "This Cube can't be created without a backup or an acknowledgement. \
                 Nothing was written."
                    .to_string(),
            );
            return Task::none();
        }

        self.creating_cube = true;
        self.error = None;
        let network = self.network;
        let cube_name = self.create_cube_name.value.trim().to_string();
        let datadir_path = self.datadir_path.clone();
        let cube_id = *self.pending_cube_id.get_or_insert_with(uuid::Uuid::new_v4);
        let owner = self.creating_account();
        let pending_bitcoin_import = self.pending_bitcoin_import.clone();

        Task::perform(
            async move {
                let network_dir = datadir_path.network_directory(network);
                network_dir
                    .init()
                    .map_err(|e| format!("Failed to create network directory: {}", e))?;
                crate::installer::ensure_gui_config(&network_dir, false)
                    .map_err(|e| format!("Failed to initialize GUI configuration: {}", e))?;

                // Passkey Cube: no encrypted seed file, no PIN, no device
                // secret. The credential is the key.
                let passkey_metadata = settings::PasskeyMetadata {
                    credential_id: pending.credential_id,
                    rp_id: passkey_svc::RP_ID.to_string(),
                    created_at: chrono::Utc::now().timestamp(),
                    label: None,
                };

                let mut cube = CubeSettings::new_with_id(cube_id, cube_name, network)
                    .with_master_signer(pending.master_fingerprint)
                    .with_passkey(passkey_metadata);
                cube.bitcoin_import = pending_bitcoin_import;
                cube.backed_up = backed_up;
                cube.creation_backup_bypass = bypass;
                // The Kit was uploaded before this write, so the Cube is
                // registered with Connect by definition — recording that here
                // stops `CubeCreated` registering it a second time.
                if recovery_kit.is_some() {
                    cube.remote_synced = true;
                    cube.connect_registered = true;
                }
                // The account signed in while the Cube is created is its
                // owner, registered or not: a registration that fails now is
                // retried by catch-up, which never records an owner itself.
                cube.connect_owner = owner;
                cube.creation_recovery_kit = recovery_kit;
                // The kit file and Connect copy saved by "Create your Recovery
                // Kit", and the registration its seal needed.
                kit_records.apply(&mut cube);
                // Armed, like every Cube created under the gate. Without this a
                // passkey Cube reads as one that predates the gate and is waved
                // through unbacked-up forever — the audited hole.
                cube.creation_backup_required = true;

                tracing::info!(
                    "Passkey Cube created with fingerprint: {} (no seed on disk, \
                     backed_up={}, bypass={}, recovery_kit={}, kit_file={})",
                    pending.master_fingerprint,
                    backed_up,
                    cube.creation_backup_bypass.is_some(),
                    cube.creation_recovery_kit.is_some(),
                    cube.creation_recovery_kit_file.is_some(),
                );

                settings::update_settings_file(&network_dir, |mut settings| {
                    if settings.cubes.iter().any(|c| c.id == cube.id) {
                        return Some(settings);
                    }
                    settings.cubes.push(cube.clone());
                    Some(settings)
                })
                .await
                .map(|_| cube)
                .map_err(|e| e.to_string())
            },
            Message::CubeCreated,
        )
    }

    /// Leave the backup step without creating anything, scrubbing the seed.
    fn abandon_creation_backup(&mut self) {
        // Take the parked list *before* anything else can replace the state.
        //
        // Rebuilding `State::Cubes` with an empty vector instead made a
        // cancelled creation look like it had wiped every Cube on the device,
        // and left `total_cube_count` — the check that enforces the per-network
        // Cube limit — reading zero until the next reload.
        let cubes = std::mem::take(&mut self.creation_backup_cubes);
        // A Kit saved during this creation is on Connect under
        // `pending_cube_id`, sealing *this* seed. A retry generates a new
        // seed, so it must not reuse that UUID: the server record would then
        // hold a Kit for a seed the new Cube doesn't have. The abandoned
        // record stays on Connect as a Cube that holds no funds.
        //
        // The same goes for a kit file saved, or a kit sealed for Connect
        // (which registered the Cube): both are bound to this UUID.
        let kit_bound = self.creation_kit_evidence.is_some()
            || self.creation_kit.file_saved()
            || self.creation_kit.registration().is_some();
        #[cfg(all(feature = "integration-tests", target_os = "macos"))]
        let kit_bound = kit_bound || self.is_initial_qa_kit();
        if kit_bound {
            self.pending_cube_id = None;
        }
        self.scrub_creation_seed();
        self.scrub_creation_kit();
        self.reset_creation_backup_progress();
        // A registered-but-unsaved passkey credential goes with it. The
        // credential itself stays in the platform authenticator — harmless,
        // since nothing references it — but this process must not still be
        // holding something it could turn into a Cube later.
        self.pending_passkey_cube = None;
        self.creating_cube = false;
        self.error = None;
        // Back to the create form the user came from. `pending_cube_id` is
        // kept until there is Kit or QA credential evidence: a retry reuses the UUID,
        // matching the existing failure path. A Cube opened later than its
        // creation would surprise the user, so a pending auto-open goes too.
        self.open_created_cube = None;
        self.open_after_registration = None;
        self.state = State::Cubes {
            cubes,
            create_cube: true,
            source: self.network,
        };
    }

    /// Phase 2 of PIN-based creation: everything that touches disk.
    ///
    /// Mints the device secret, writes the sealed seed file and inserts the
    /// Cube into `settings.json` — in that order, and only now, so that a user
    /// who walked away during the backup step left nothing behind.
    ///
    /// Exactly one of the three exits is meaningful, and all three are
    /// recorded on the Cube: `backed_up` when the user typed the challenge
    /// words back correctly, `recovery_kit` when they made a Kit, `bypass`
    /// when they accepted [`creation_gate::BYPASS_ACKNOWLEDGEMENT`] instead.
    fn finalize_cube_creation(
        &mut self,
        backed_up: bool,
        bypass: Option<creation_gate::CreationBackupBypass>,
        recovery_kit: Option<creation_gate::CreationRecoveryKit>,
    ) -> Task<Message> {
        let Some(words) = self.creation_backup_words.clone() else {
            return self.lose_creation_seed();
        };
        let mnemonic = match bip39::Mnemonic::parse_in(bip39::Language::English, words.join(" ")) {
            Ok(mnemonic) => mnemonic,
            Err(e) => {
                self.abandon_creation_backup();
                self.error = Some(format!(
                    "The generated seed phrase failed its own checksum ({}). Nothing was \
                     written to disk — please start again.",
                    e
                ));
                return Task::none();
            }
        };

        self.creating_cube = true;
        self.error = None;
        let network = self.network;
        let cube_name = self.create_cube_name.value.trim().to_string();
        let pin = self.create_cube_pin.value();
        let datadir_path = self.datadir_path.clone();
        let cube_id = *self.pending_cube_id.get_or_insert_with(uuid::Uuid::new_v4);
        let owner = self.creating_account();
        let pending_bitcoin_import = self.pending_bitcoin_import.clone();
        let kit_records = self.creation_kit_records();

        #[cfg(all(feature = "integration-tests", target_os = "macos"))]
        let retain_qa_pin = self.is_initial_qa_kit();

        Task::perform(
            async move {
                #[cfg(all(feature = "integration-tests", target_os = "macos"))]
                if retain_qa_pin
                    && crate::qa_recovery_controls::retain_creation_credential(
                        cube_id,
                        crate::qa_recovery_controls::CreationCredential::Pin,
                        pin.as_bytes(),
                    ) != Some(true)
                {
                    return Err("Unable to retain the disposable QA PIN.".to_owned());
                }

                // Mint this Cube's device secret in the OS keystore
                // BEFORE anything is written to disk.
                //
                // The seed file is sealed under PIN + device secret
                // (`ENCRYPTED_V3`), which is what makes a copied
                // datadir useless. If the keystore is unusable — the
                // common case on headless Linux and minimal WMs —
                // this **refuses** rather than silently falling back
                // to PIN-only. A user who believes they have
                // two-factor protection and has one factor is worse
                // off than a user who was told the truth (I7).
                let device_secret = Self::require_pin_cube_device_secret(&datadir_path, cube_id)?;

                // Rebuild the signer from the phrase the user was just shown.
                // Same call the recovery path makes, so "what the user wrote
                // down" and "what gets sealed" are the same words by
                // construction.
                let master_signer =
                    MasterSigner::from_mnemonic(network.bitcoin_network(), mnemonic)
                        .map_err(|e| format!("Failed to build master seed signer: {}", e))?;

                // Create secp context for fingerprint calculation
                let secp = coincube_core::miniscript::bitcoin::secp256k1::Secp256k1::new();
                let master_fingerprint = master_signer.fingerprint(&secp);

                // Store master seed mnemonic (encrypted with PIN)
                let network_dir = datadir_path.network_directory(network);
                network_dir
                    .init()
                    .map_err(|e| format!("Failed to create network directory: {}", e))?;
                crate::installer::ensure_gui_config(&network_dir, false)
                    .map_err(|e| format!("Failed to initialize GUI configuration: {}", e))?;

                // **One** timestamp for the seed file and the Cube (X7).
                //
                // This used to be read here and again inside
                // `CubeSettings::new_with_id`, with the ~831 ms Argon2
                // derivation of `store_encrypted` in between. Two consequences,
                // both real:
                //
                // 1. The duress marker stamps itself with the Cube's
                //    `created_at`, so on any machine slow enough for the two
                //    reads to differ, the file whose timestamps match
                //    `settings.json` exactly is the marker. A distinguisher for
                //    free.
                // 2. `settings::derive_master_signer_fingerprint` only
                //    considers seed files within
                //    `MASTER_SEED_CREATION_WINDOW_SECS` (2) of `created_at`. A
                //    creation slower than that made the Cube's *own* seed file
                //    invisible to the backfill.
                //
                // Taking it once removes both. `cube.created_at` is overwritten
                // with this value below.
                let timestamp = Self::store_pin_cube_master_seed(
                    &master_signer,
                    &datadir_path,
                    network,
                    &secp,
                    &pin,
                    cube_id,
                    &device_secret,
                )?;

                tracing::info!(
                    "Master signer created and stored (encrypted with PIN) \
                     with fingerprint: {}",
                    master_fingerprint
                );

                // Build Cube settings. No PIN hash is stored: the
                // Cube's PIN is the one the seed file above was
                // encrypted under, and it is verified by decrypting
                // that file. A second, cheaper verifier next to it
                // is the bug this whole change removes (I1).
                let mut cube = CubeSettings::new_with_id(cube_id, cube_name, network)
                    .with_master_signer(master_fingerprint);
                cube.bitcoin_import = pending_bitcoin_import;
                // Same instant the seed file carries — see the note above.
                cube.created_at = timestamp;

                // The Cube's second `mnemonics/` slot, written **now** rather
                // than at duress enrolment (plan unit 6b).
                //
                // It holds a decoy until duress is armed, and arming simply
                // overwrites it. Creating it at enrolment instead would make
                // mtime the oracle the decoy exists to remove — a slot whose
                // timestamp is months newer than its Cube's seed file announces
                // the day duress was turned on. Written with the same device
                // secret as the seed file above so its wire version matches.
                //
                // Best-effort: a Cube that opens is worth more than a Cube with
                // a perfect on-disk shape, and migration backfills a missing
                // slot on the next unlock. The failure is logged, never
                // surfaced — telling the user "the duress decoy failed" on a
                // machine with no duress enrolled would leak more than the
                // missing file does.
                Self::write_pin_cube_decoy(
                    &mut cube,
                    &datadir_path,
                    network,
                    cube_id,
                    timestamp,
                    &device_secret,
                );
                // The outcome of the backup step above. `backed_up` is the
                // same flag Settings → Backup Master Seed sets, and it is what
                // satisfies `creation_gate::evaluate`.
                cube.backed_up = backed_up;
                cube.creation_backup_bypass = bypass;
                // A Kit could only have been uploaded against a registered
                // Cube, so recording it also means "already registered" — see
                // `finalize_passkey_cube_creation`, which does the same.
                if recovery_kit.is_some() {
                    cube.remote_synced = true;
                    cube.connect_registered = true;
                }
                // The creating account owns it, as on the passkey path.
                cube.connect_owner = owner;
                cube.creation_recovery_kit = recovery_kit;
                // The kit file and Connect copy saved by "Create your Recovery
                // Kit", and the registration its seal needed.
                kit_records.apply(&mut cube);
                // Arm the gate. Reaching this line means one of the
                // records above is set: the user typed the challenge words
                // back correctly, saved a Recovery Kit (as a file or on
                // Connect) or accepted `BYPASS_ACKNOWLEDGEMENT`.
                // `creation_gate::evaluate` is satisfied by any of them, so a
                // Cube written here always opens.
                //
                // The flag is per-Cube rather than global precisely so that
                // Cubes predating the backup step are never retroactively
                // held to it — see `cubes_that_predate_the_gate_are_never_blocked`.
                cube.creation_backup_required = true;

                // Save Cube settings
                settings::update_settings_file(&network_dir, |mut settings| {
                    if settings.cubes.iter().any(|c| c.id == cube.id) {
                        return Some(settings);
                    }
                    settings.cubes.push(cube.clone());
                    Some(settings)
                })
                .await
                .map(|_| cube)
                .map_err(|e| e.to_string())
            },
            Message::CubeCreated,
        )
    }

    fn require_pin_cube_device_secret(
        datadir_path: &CoincubeDirectory,
        cube_id: uuid::Uuid,
    ) -> Result<DeviceSecret, String> {
        match unlock::device_secret::capability() {
            unlock::device_secret::Capability::Available => {
                unlock::device_secret::get_or_create(datadir_path.path(), &cube_id.to_string())
                    .map_err(|e| e.to_string())
            }
            unlock::device_secret::Capability::Unavailable(why) => Err(why),
        }
    }

    fn store_pin_cube_master_seed(
        master_signer: &MasterSigner,
        datadir_path: &CoincubeDirectory,
        network: ChainId,
        secp: &secp256k1::Secp256k1<impl secp256k1::Signing>,
        pin: &str,
        cube_id: uuid::Uuid,
        device_secret: &DeviceSecret,
    ) -> Result<i64, String> {
        let timestamp = chrono::Utc::now().timestamp();
        let master_checksum = format!("{}{}", MASTER_SEED_LABEL, timestamp);
        master_signer
            .store_encrypted_for_chain(
                datadir_path.path(),
                network,
                secp,
                Some((master_checksum, timestamp)),
                pin,
                &cube_id.to_string(),
                Some(device_secret),
            )
            .map_err(|e| format!("Failed to store master seed mnemonic: {}", e))?;
        Ok(timestamp)
    }

    fn write_pin_cube_decoy(
        cube: &mut CubeSettings,
        datadir_path: &CoincubeDirectory,
        network: ChainId,
        cube_id: uuid::Uuid,
        timestamp: i64,
        device_secret: &DeviceSecret,
    ) {
        let slot_name = unlock::marker::new_file_name(timestamp);
        match unlock::marker::write_decoy(
            datadir_path.path(),
            network,
            &cube_id.to_string(),
            &slot_name,
            Some(device_secret),
        ) {
            Ok(()) => cube.duress_slot_file = Some(slot_name),
            Err(e) => tracing::warn!("could not write the Cube's second slot: {}", e),
        }
    }

    fn creation_passkey_mode(&self) -> bool {
        self.passkey_mode
            && feature_flags::passkey_creation_available()
            && self.pending_bitcoin_import.is_none()
    }

    fn creation_form(&self, submit_in_form: bool) -> Element<ViewMessage> {
        create_cube_form(
            &self.create_cube_name,
            &self.create_cube_pin,
            &self.create_cube_pin_confirm,
            &self.error,
            CreateCubeFormOptions {
                spark_available: crate::app::features::spark(self.network).is_available(),
                creating_cube: self.creating_cube,
                passkey_mode: self.creation_passkey_mode(),
                importing_bitcoin: self.pending_bitcoin_import.is_some(),
                // Import or restore is reachable wherever Home lets it open.
                can_import_bitcoin: !self.network.is_blake2b(),
                submit_in_form,
            },
        )
    }

    /// Return the ID of the Connect control actually mounted by Home.
    pub(crate) fn connect_sheet_origin_id(&self) -> Id {
        // Explicit creation takes precedence over the catalog. The backup
        // hub returns focus to its Recovery Kit row; the empty Launcher uses
        // the catalog IDs below.
        if matches!(
            self.state,
            State::CreationBackup(CreationBackupStep::Choice)
        ) && self.showing_create_journey()
        {
            return Id::new(CREATE_BACKUP_KIT_ID);
        }
        if self.showing_create_journey() {
            if self.restore_hub && self.restore_phone && !self.connect_account.is_authenticated() {
                return Id::new(RESTORE_SIGN_IN_ID);
            }
            if self.restore_start_kit_row_visible() {
                return Id::new(RESTORE_START_KIT_ID);
            }
            return Id::new(
                if self.showing_import_or_restore() || matches!(self.state, State::RecoveryInput) {
                    RESTORE_CLOSE_ID
                } else {
                    CREATE_CLOSE_ID
                },
            );
        }
        // The Launcher's control keeps one id in every state (L6).
        launcher_catalog::connect_id()
    }

    /// Whether `view_with_worldview` currently mounts `network_unavailable_view`.
    fn showing_network_unavailable(&self) -> bool {
        self.native_return.is_none()
            && !matches!(self.state, State::Unchecked)
            && self.chain_availability(self.network).reason().is_some()
            && !matches!(self.state, State::CreationBackup(_))
            && !self.creating_cube
    }

    #[cfg(test)]
    pub(crate) fn set_network_for_test(&mut self, network: ChainId) {
        self.network = network;
    }

    #[cfg(test)]
    pub(crate) fn recovery_open_request_for_test(&self) -> u64 {
        self.recovery_open_request
    }

    /// The focusable control that opened App preferences from Home.
    pub(crate) fn preferences_sheet_origin_id(&self) -> Id {
        if self.showing_network_unavailable() {
            Id::new(NETWORK_UNAVAILABLE_PREFERENCES_ID)
        } else {
            launcher_catalog::settings_id()
        }
    }

    /// Resolve a mounted focus target when App preferences closes on Home.
    /// If a preference change replaced the screen behind the sheet (for
    /// example enabling or disabling a beta network), focus the mounted control
    /// on the new screen instead of an unmounted ID.
    pub(crate) fn preferences_sheet_return_id(&self, saved: &Id) -> Option<Id> {
        if self.showing_network_unavailable() {
            Some(Id::new(NETWORK_UNAVAILABLE_PREFERENCES_ID))
        } else if launcher_catalog::catalog_visible(self) {
            Some(launcher_catalog::settings_id())
        } else if self.showing_create_journey() {
            Some(Id::new(
                if self.showing_import_or_restore() || matches!(self.state, State::RecoveryInput) {
                    RESTORE_CLOSE_ID
                } else {
                    CREATE_CLOSE_ID
                },
            ))
        } else if *saved != Id::new(NETWORK_UNAVAILABLE_PREFERENCES_ID)
            && *saved != launcher_catalog::settings_id()
        {
            Some(saved.clone())
        } else {
            None
        }
    }

    /// Replace a saved Connect control when it belongs to the Launcher, a
    /// restore row that disappeared after sign-in, or a Create/Restore journey
    /// that exited behind the Connect sheet.
    /// Other sheet triggers retain their exact return target.
    pub(crate) fn connect_sheet_return_id(&self, saved: &Id) -> Option<Id> {
        let launcher_connect_if_ready = || {
            (launcher_catalog::catalog_visible(self)
                && (!self.connect_account.is_checking_session()
                    || self.connect_account.unverified.is_some()))
            .then(launcher_catalog::connect_id)
        };
        if *saved == launcher_catalog::connect_id() || *saved == launcher_catalog::sign_in_id() {
            // Both Launcher modes make the control inert while the session is
            // first checked, so there is no control to focus then. A stored
            // session waiting to be re-checked keeps it pressable.
            (!self.connect_account.is_checking_session()
                || self.connect_account.unverified.is_some())
            .then(|| self.connect_sheet_origin_id())
        } else if *saved == Id::new(RESTORE_SIGN_IN_ID) {
            if self.showing_create_journey() {
                if self.connect_account.is_authenticated() {
                    // Signing in from "Recover with phone" replaces the sign-in button
                    // with the phone-recoverable Cube list; fall back to the sheet close.
                    Some(Id::new(RESTORE_CLOSE_ID))
                } else if self.restore_hub && self.restore_phone {
                    Some(saved.clone())
                } else {
                    Some(Id::new(RESTORE_CLOSE_ID))
                }
            } else {
                launcher_connect_if_ready()
            }
        } else if *saved == Id::new(RESTORE_START_KIT_ID) {
            // Signing in to a Free account with no restorable Connect kits
            // removes the Restore from Connect row from the hub; keep the
            // saved ID while the row survives, otherwise focus the close button
            // (or the Launcher Connect control if Restore has exited).
            if self.restore_start_kit_row_visible() {
                Some(saved.clone())
            } else if self.showing_create_journey() {
                Some(Id::new(RESTORE_CLOSE_ID))
            } else {
                launcher_connect_if_ready()
            }
        } else if *saved == Id::new(RESTORE_CLOSE_ID) {
            if self.showing_create_journey()
                && (self.showing_import_or_restore() || matches!(self.state, State::RecoveryInput))
            {
                Some(saved.clone())
            } else if self.showing_create_journey() {
                Some(Id::new(CREATE_CLOSE_ID))
            } else {
                launcher_connect_if_ready()
            }
        } else if *saved == Id::new(CREATE_CLOSE_ID) {
            if self.showing_create_journey()
                && !self.showing_import_or_restore()
                && !matches!(self.state, State::RecoveryInput)
            {
                Some(saved.clone())
            } else if self.showing_create_journey() {
                Some(Id::new(RESTORE_CLOSE_ID))
            } else {
                launcher_connect_if_ready()
            }
        } else {
            Some(saved.clone())
        }
    }

    #[cfg(test)]
    pub fn view(&self) -> Element<Message> {
        self.view_with_worldview(Default::default())
    }

    pub(crate) fn view_with_worldview(
        &self,
        worldview: crate::app::settings::preferences::WorldviewMode,
    ) -> Element<Message> {
        if let Some(context) = &self.native_return {
            return Container::new(
                Column::new()
                    .spacing(16)
                    .push(h3(context.chain.label()))
                    .push(text(coincube_ui::locale::notice(context.notice.clone())))
                    .push(
                        button::secondary(None, localized_copy("Back to Cube list"))
                            .on_press(Message::View(ViewMessage::DismissNativeReturn)),
                    ),
            )
            .padding(30)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into();
        }
        // Every Home state renders in the modern Launcher, Create/Restore
        // sheet, or branded status shell; there is no legacy sidebar fallback.
        let layout: Element<Message> = if matches!(self.state, State::Unchecked) {
            self.checking_cubes_view()
        } else if let Some(reason) = self.chain_availability(self.network).reason() {
            if matches!(self.state, State::CreationBackup(_)) || self.creating_cube {
                self.create_journey_view_with_worldview(worldview)
            } else {
                self.network_unavailable_view(reason)
            }
        } else if self.showing_create_journey() {
            self.create_journey_view_with_worldview(worldview)
        } else {
            debug_assert!(launcher_catalog::catalog_visible(self));
            launcher_catalog::launcher_view_with_worldview(self, worldview).map(Message::View)
        };

        // No test-network banner here: the Launcher lists Cubes from every
        // network, and each Cube's own screens show the banner for its network.
        // If passkey ceremony webview is active, overlay it on top
        let layout = if let Some(ceremony) = &self.passkey_ceremony {
            if let Some(active) = &ceremony.active_webview {
                let cancel_btn = button::secondary(None, localized_copy("Cancel"))
                    .on_press(Message::CancelPasskeyCeremony)
                    .width(Length::Fixed(150.0));

                let webview_modal = Container::new(
                    Column::new()
                        .spacing(15)
                        .align_x(Alignment::Center)
                        .push(h4_bold(localized_copy("Passkey Registration")))
                        .push(
                            p1_regular(localized_copy(
                                "Complete the passkey setup in the window below.",
                            ))
                            .style(theme::text::secondary),
                        )
                        .push(active.view(Length::Fixed(500.0), Length::Fixed(400.0)))
                        .push(cancel_btn)
                        .width(550),
                )
                .padding(20)
                .style(theme::card::modal);

                Modal::new(Container::new(layout).height(Length::Fill), webview_modal)
                    .on_blur(Some(Message::CancelPasskeyCeremony))
                    .into()
            } else {
                layout
            }
        } else {
            layout
        };

        // Native macOS passkey ceremony status modal
        #[cfg(target_os = "macos")]
        let layout = if self.native_passkey_ceremony.is_some() {
            let cancel_btn = button::secondary(None, localized_copy("Cancel"))
                .on_press(Message::CancelPasskeyCeremony)
                .width(Length::Fixed(150.0));

            let status_modal = Container::new(
                Column::new()
                    .spacing(20)
                    .align_x(Alignment::Center)
                    .push(h4_bold(localized_copy("Passkey Registration")))
                    .push(
                        p1_regular(localized_copy(
                            "Authenticate with Touch ID to create your passkey.\n\
                             Look for the system prompt.",
                        ))
                        .style(theme::text::secondary),
                    )
                    .push(cancel_btn)
                    .width(450),
            )
            .padding(30)
            .style(theme::card::modal);

            Modal::new(Container::new(layout).height(Length::Fill), status_modal)
                .on_blur(Some(Message::CancelPasskeyCeremony))
                .into()
        } else {
            layout
        };

        self.launcher_modal(layout)
    }

    #[cfg(all(feature = "integration-tests", target_os = "macos"))]
    pub(crate) fn qa_public_recovery_chain(&self) -> Option<&'static str> {
        match self.network {
            ChainId::Testnet4 => Some("testnet4"),
            ChainId::BitcoinBlake2bTestnet4 => Some("bitcoin_blake2b_testnet4"),
            _ => None,
        }
    }

    #[cfg(all(feature = "integration-tests", target_os = "macos"))]
    pub(crate) fn qa_public_recovery_stage(&self) -> crate::qa_recovery_controls::Stage {
        use crate::qa_recovery_controls::Stage;
        if self.passkey_ceremony.is_some()
            || self.native_passkey_ceremony.is_some()
            || self.delete_cube_modal.is_some()
            || self.delete_remote_cube_modal.is_some()
            || self.recovery_method_modal.is_some()
            || self.rename_cube_modal.is_some()
            || self.create_network_menu
            || self.creating_cube
        {
            return Stage::Unavailable;
        }
        if let Some(advisory) = self.advisory_notice {
            return match advisory.id {
                crate::hw_advisory::COLDCARD_RNG_2026_07 => Stage::ColdcardAdvisory,
                crate::hw_advisory::BITBOX_FIRMWARE_2026_08 => Stage::BitboxAdvisory,
                _ => Stage::Unavailable,
            };
        }
        let testnet = matches!(
            self.network,
            ChainId::Testnet4 | ChainId::BitcoinBlake2bTestnet4
        );
        if self.showing_create_journey() && testnet {
            return self.qa_create_recovery_stage();
        }
        if launcher_catalog::catalog_visible(self) {
            return if self.catalog.network_menu {
                Stage::NetworkMenu
            } else if self.catalog.plan_menu || self.catalog.key_open() {
                Stage::Unavailable
            } else if testnet {
                Stage::Launcher
            } else {
                Stage::ChooseTestnet
            };
        }
        Stage::Unavailable
    }

    #[cfg(all(feature = "integration-tests", target_os = "macos"))]
    fn qa_create_recovery_stage(&self) -> crate::qa_recovery_controls::Stage {
        use crate::qa_recovery_controls::Stage;
        if self.restore_hub
            && !self.restore_phone
            && !self.restore_recover_vault
            && !matches!(self.state, State::CreationBackup(_))
        {
            return match (self.network, self.restore_kit_file.is_some()) {
                (_, false) => Stage::RestoreHub,
                (ChainId::Testnet4, true) => Stage::RestoreKitFile,
                _ => Stage::Unavailable,
            };
        }
        if let State::CreationBackup(step) = &self.state {
            return match step {
                CreationBackupStep::Choice => Stage::CreateBackupChoice,
                CreationBackupStep::Kit(creation_kit::KitStep::Intro) => Stage::CreateKitIntro,
                CreationBackupStep::Kit(creation_kit::KitStep::Password) => {
                    Stage::CreateKitPassword
                }
                CreationBackupStep::Kit(creation_kit::KitStep::File) => Stage::CreateKitFile,
                CreationBackupStep::Kit(creation_kit::KitStep::Done) => Stage::CreateKitDone,
                _ => Stage::Unavailable,
            };
        }
        if self.showing_create_form() && !self.showing_import_or_restore() {
            return Stage::CreateForm;
        }
        Stage::Unavailable
    }

    fn launcher_modal<'a>(&'a self, layout: Element<'a, Message>) -> Element<'a, Message> {
        if let Some(modal) = &self.delete_cube_modal {
            Modal::new(Container::new(layout).height(Length::Fill), modal.view())
                .on_blur(Some(Message::View(ViewMessage::DeleteCube(
                    DeleteCubeMessage::CloseModal,
                ))))
                .into()
        } else if let Some(modal) = &self.delete_remote_cube_modal {
            Modal::new(Container::new(layout).height(Length::Fill), modal.view())
                .on_blur(if modal.deleting {
                    None
                } else {
                    Some(Message::View(ViewMessage::DeleteCube(
                        DeleteCubeMessage::CloseRemoteModal,
                    )))
                })
                .into()
        } else if let Some(modal) = &self.recovery_method_modal {
            Modal::new(Container::new(layout).height(Length::Fill), modal.view())
                .on_blur(Some(Message::View(ViewMessage::CloseRecoveryMethodPicker)))
                .into()
        } else if let Some((_, ref name_input)) = self.rename_cube_modal {
            Self::rename_cube_overlay(layout, name_input)
        } else if let Some(advisory) = self.advisory_notice {
            // Last in the chain: every other modal is something the user just
            // asked for, and this one waits its turn. No `on_blur` — it is
            // dismissed by the button, once, and then never again.
            Modal::new(
                Container::new(layout).height(Length::Fill),
                advisory_notice_modal(advisory),
            )
            .into()
        } else {
            layout
        }
    }

    fn rename_cube_overlay<'a>(
        layout: Element<'a, Message>,
        name_input: &str,
    ) -> Element<'a, Message> {
        use coincube_ui::widget::TextInput;
        let modal_content = Container::new(
            Column::new()
                .spacing(15)
                .padding(20)
                .width(Length::Fixed(400.0))
                .push(h4_bold("Rename Cube"))
                .push(
                    TextInput::new("Cube Name", name_input)
                        .on_input(|s| Message::View(ViewMessage::RenameCubeNameEdited(s)))
                        .padding(10)
                        .size(16),
                )
                .push(
                    Row::new()
                        .spacing(10)
                        .push(
                            button::secondary(Some(icon::cross_icon()), localized_copy("Cancel"))
                                .on_press(Message::View(ViewMessage::RenameCubeCancel))
                                .width(Length::Fill),
                        )
                        .push(if name_input.trim().is_empty() {
                            button::primary(Some(icon::check_icon()), localized_copy("Save"))
                                .width(Length::Fill)
                        } else {
                            button::primary(Some(icon::check_icon()), localized_copy("Save"))
                                .on_press(Message::View(ViewMessage::RenameCubeConfirm))
                                .width(Length::Fill)
                        }),
                ),
        )
        .style(theme::card::simple);
        Modal::new(Container::new(layout).height(Length::Fill), modal_content)
            .on_blur(Some(Message::View(ViewMessage::RenameCubeCancel)))
            .into()
    }

    #[cfg(test)]
    fn create_journey_view(&self) -> Element<Message> {
        self.create_journey_view_with_worldview(Default::default())
    }

    /// Create-only presentation around the existing network, Cube and backup
    /// state machines. The controls below dispatch their original messages;
    /// the journey does not hold a second copy of any wallet material.
    fn create_journey_view_with_worldview(
        &self,
        worldview: crate::app::settings::preferences::WorldviewMode,
    ) -> Element<Message> {
        // Presented like Connect and App preferences: a sheet over the
        // inert, dimmed Launcher, its top bar left in view. The backdrop
        // drops the dock, which the sheet would otherwise half cover.
        crate::gui::compose_overlay(
            launcher_catalog::launcher_backdrop(self, worldview).map(Message::View),
            self.create_journey_frame().map(Message::View),
            true,
        )
    }

    /// The journey before it is mapped into Home's messages, so tests can
    /// press its controls as the user does. It is the sheet only; `view`
    /// lays it over the dimmed Launcher.
    fn create_journey_frame(&self) -> Element<ViewMessage> {
        let backing_up = matches!(self.state, State::CreationBackup(_));
        let in_recovery = matches!(self.state, State::RecoveryInput);
        let ghost_recovery = in_recovery && self.ghost_import.is_some();
        // Import or restore (P-Restore) shares this frame.
        let restoring = self.showing_import_or_restore();
        let hub = restoring && self.restore_hub && !backing_up && !in_recovery;
        let light = matches!(
            self.theme_mode,
            coincube_ui::theme::palette::ThemeMode::Light
        );
        // The import path after the Cube: the imported-wallet screens inside
        // it (Source, Review, Scan) finish the import.
        // Recover with phone's first step, its Cube, is drawn here; the
        // installer draws the rest of the path.
        let phone = hub && self.restore_phone;
        // The kit file path's first step, its file, is drawn here too.
        let kit_file = hub && self.restore_kit_file.is_some();
        let steps = self.create_journey_steps(kit_file, phone, restoring, in_recovery);
        // Import sets a PIN only, so its Cube step has no Passkey after it.
        let passkey_step = self.creation_passkey_mode() && !restoring && !in_recovery;
        let active_step = if in_recovery {
            match self.recovery_step {
                RecoveryStep::Phrase => 0,
                RecoveryStep::Secure => 1,
            }
        } else {
            match (backing_up, passkey_step) {
                (true, true) => 2,
                (true, false) => 1,
                (false, true) if self.creating_cube => 1,
                (false, _) => 0,
            }
        };

        // The network is chosen in the header, and only before the Cube is
        // being written; after that the chip is static.
        let menu_open = self.create_network_menu_editable() && self.create_network_menu;
        let network = restore_frame::network_control(
            self.network,
            light,
            self.create_network_menu_editable()
                .then_some(ViewMessage::CreateNetworkMenu(!self.create_network_menu)),
            menu_open,
            create_journey_focus,
        );
        let title = if restoring {
            localized_copy("Import or restore")
        } else if ghost_recovery {
            localized_copy("Restore Cube")
        } else {
            localized_copy("Create Cube")
        };
        let header = restore_frame::sheet_header(
            title,
            network,
            restore_frame::close_button(
                if restoring || ghost_recovery {
                    RESTORE_CLOSE_ID
                } else {
                    CREATE_CLOSE_ID
                },
                self.can_leave_create_journey()
                    .then_some(ViewMessage::ShowCreateCube(false)),
                create_journey_focus,
            ),
        );

        let body: Element<ViewMessage> = self.create_journey_body(hub, restoring);
        let body: Element<ViewMessage> =
            // Every step's column is centred in the sheet, so a narrow form
            // does not leave a dead gutter on its right.
            scrollable(Container::new(body).padding(28).center_x(Length::Fill))
                .id(Id::new(CREATE_BODY_SCROLL_ID))
                .height(Length::Fill)
                .into();

        // The Overview has no steps. The backup hub has a footer; the
        // method screens it opens carry their own actions.
        let rail = (!hub || phone || kit_file || in_recovery)
            .then(|| restore_frame::step_rail(steps, active_step));
        let on_backup_hub = matches!(
            self.state,
            State::CreationBackup(CreationBackupStep::Choice)
        );
        let footer: Option<Element<ViewMessage>> =
            self.create_journey_footer(on_backup_hub, hub, backing_up);
        let region = restore_frame::region(rail, body, footer);
        // Import or restore: its path list beside the path.
        let content = if restoring {
            restore_frame::with_nav(self.restore_nav(backing_up), region)
        } else {
            region
        };
        let menu = menu_open.then(|| {
            (
                restore_frame::network_menu(title, self.create_network_menu_rows(light)),
                ViewMessage::CreateNetworkMenu(false),
            )
        });
        restore_frame::sheet(header, content, menu)
    }

    fn create_journey_steps(
        &self,
        kit_file: bool,
        phone: bool,
        restoring: bool,
        in_recovery: bool,
    ) -> &'static [&'static str] {
        if in_recovery {
            &["Recovery phrase", "Secure Cube"]
        } else if kit_file {
            crate::installer::RestorePath::KitFile.step_labels()
        } else if phone {
            crate::installer::RestorePath::Phone.steps()
        } else if restoring {
            restore_frame::import_steps()
        } else {
            create_cube_steps(self.creation_passkey_mode())
        }
    }

    fn create_journey_body(&self, hub: bool, restoring: bool) -> Element<ViewMessage> {
        if matches!(self.state, State::RecoveryInput) {
            match self.recovery_step {
                RecoveryStep::Phrase => self.recovery_phrase_step_view(),
                RecoveryStep::Secure => self.recovery_secure_step_view(),
            }
        } else if hub {
            let content = if self.restore_kit_file.is_some() {
                self.restore_kit_file_view()
            } else if self.restore_phone {
                self.restore_phone_view()
            } else if self.restore_recover_vault {
                recover_vault::view(&self.recover_vault).map(ViewMessage::RecoverVault)
            } else {
                self.restore_hub_view()
            };
            if self.local_count_reload_failed {
                if let Some(error) = &self.error {
                    return Column::new()
                        .spacing(16)
                        .max_width(760)
                        .push(card::inset(text(coincube_ui::locale::notice(
                            error.clone(),
                        ))))
                        .push(content)
                        .into();
                }
            }
            content
        } else if let State::CreationBackup(step) = &self.state {
            // Wide enough for the 4×150 word grid and its gutters.
            Container::new(
                Column::new()
                    .spacing(24)
                    .push(
                        self.error
                            .as_ref()
                            // Inside the panel-filled journey sheet: background fill (R4).
                            .map(|e| card::inset(text(coincube_ui::locale::notice(e.clone())))),
                    )
                    .push(creation_backup_view(
                        step,
                        self.creation_backup_words.as_ref().map(|w| w.as_slice()),
                        self.creating_cube,
                        self.creating_passkey_cube(),
                        self.creation_kit_view(),
                        self.creation_backup_hub(),
                        self.network,
                    )),
            )
            .max_width(760)
            .into()
        } else {
            let form = self.creation_form(false);
            if restoring {
                form
            } else if let Some(line) = coincube_ui::worldview_copy::VoiceLine::CreateCube.get() {
                Column::new()
                    .spacing(12)
                    .push(p2_regular(line).style(theme::text::secondary))
                    .push(form)
                    .into()
            } else {
                form
            }
        }
    }

    fn create_journey_footer(
        &self,
        on_backup_hub: bool,
        hub: bool,
        backing_up: bool,
    ) -> Option<Element<ViewMessage>> {
        if matches!(self.state, State::RecoveryInput) {
            Some(match self.recovery_step {
                RecoveryStep::Phrase => self.recovery_phrase_step_footer(),
                RecoveryStep::Secure => self.recovery_secure_step_footer(),
            })
        } else if on_backup_hub {
            Some(creation_choice_footer(
                self.creating_cube,
                self.creation_backup_hub(),
            ))
        } else if hub && self.restore_kit_file.is_some() {
            match (
                self.restore_kit_file_footer(),
                self.local_count_reload_failed,
            ) {
                (Some(footer), true) => Some(
                    Row::new()
                        .spacing(12)
                        .align_y(Alignment::Center)
                        .push(
                            button::secondary_action(
                                "tenshu.create:cube-retry",
                                None,
                                coincube_ui::locale::copy("Retry"),
                                create_journey_focus,
                            )
                            .width(Length::Shrink)
                            .on_press_maybe((!self.creating_cube).then_some(ViewMessage::Check)),
                        )
                        .push(Container::new(footer).width(Length::Fill))
                        .into(),
                ),
                (None, true) => Some(
                    Row::new()
                        .spacing(12)
                        .align_y(Alignment::Center)
                        .push(
                            button::secondary_action(
                                "tenshu.create:cube-retry",
                                None,
                                coincube_ui::locale::copy("Retry"),
                                create_journey_focus,
                            )
                            .width(Length::Shrink)
                            .on_press_maybe((!self.creating_cube).then_some(ViewMessage::Check)),
                        )
                        .push(Space::new().width(Length::Fill))
                        .into(),
                ),
                (footer, false) => footer,
            }
        } else if hub {
            self.local_count_reload_failed.then(|| {
                Row::new()
                    .spacing(12)
                    .align_y(Alignment::Center)
                    .push(
                        button::secondary_action(
                            "tenshu.create:cube-retry",
                            None,
                            coincube_ui::locale::copy("Retry"),
                            create_journey_focus,
                        )
                        .width(Length::Shrink)
                        .on_press_maybe((!self.creating_cube).then_some(ViewMessage::Check)),
                    )
                    .push(Space::new().width(Length::Fill))
                    .into()
            })
        } else {
            (!hub && !backing_up).then(|| {
                use coincube_ui::widget::RowExt;
                Row::new()
                    .spacing(12)
                    .align_y(Alignment::Center)
                    .push_maybe(self.local_count_reload_failed.then(|| {
                        button::secondary_action(
                            "tenshu.create:cube-retry",
                            None,
                            coincube_ui::locale::copy("Retry"),
                            create_journey_focus,
                        )
                        .width(Length::Shrink)
                        .on_press_maybe((!self.creating_cube).then_some(ViewMessage::Check))
                    }))
                    .push(Space::new().width(Length::Fill))
                    .push(
                        button::primary_action(
                            "tenshu.create:cube-submit",
                            None,
                            if self.creating_cube {
                                "Creating…"
                            } else {
                                "Create Cube"
                            },
                            create_journey_focus,
                        )
                        .width(Length::Shrink)
                        .on_press_maybe(
                            (!self.local_count_pending
                                && create_cube_can_submit(
                                    &self.create_cube_name,
                                    &self.create_cube_pin,
                                    &self.create_cube_pin_confirm,
                                    self.creation_passkey_mode(),
                                    self.creating_cube,
                                ))
                            .then_some(ViewMessage::CreateCube),
                        ),
                    )
                    .into()
            })
        }
    }

    /// The header's network menu is open to changes on Create's first step
    /// and on Import or restore's Overview, Phrase step and Cube steps, where
    /// a change re-filters; not once a Cube is being made, on a ghost import,
    /// on the Secure step, or while an import is under way.
    fn create_network_menu_editable(&self) -> bool {
        self.pending_bitcoin_import.is_none()
            && self.ghost_import.is_none()
            && !self.creating_cube
            && !matches!(self.state, State::CreationBackup(_))
            && !(matches!(self.state, State::RecoveryInput)
                && self.recovery_step == RecoveryStep::Secure)
    }

    /// The network menu's rows, as the Network step listed them: Live
    /// networks, then Test networks while Developer mode is on.
    fn create_network_menu_rows(&self, light: bool) -> Element<ViewMessage> {
        let mut live = self
            .displayed_networks
            .iter()
            .copied()
            .filter(|chain| matches!(chain, ChainId::Bitcoin | ChainId::BitcoinBlake2b))
            .collect::<Vec<_>>();
        let mut test = self
            .displayed_networks
            .iter()
            .copied()
            .filter(|chain| !matches!(chain, ChainId::Bitcoin | ChainId::BitcoinBlake2b))
            .collect::<Vec<_>>();
        // The per-device toggle controls visibility. An enabled device may
        // still be waiting for feature verification: explain that state
        // with disabled rows, while SelectNetwork remains fail-closed.
        if self.connect_account.bitcoin_blake2b_opt_in {
            if !live.contains(&ChainId::BitcoinBlake2b) {
                live.push(ChainId::BitcoinBlake2b);
            }
            if self.developer_mode && !test.contains(&ChainId::BitcoinBlake2bTestnet4) {
                test.push(ChainId::BitcoinBlake2bTestnet4);
            }
        }
        let mut rows = Column::new()
            .spacing(2)
            .push(restore_frame::menu_heading("Live networks"));
        for chain in live {
            rows = rows.push(self.create_network_menu_row(chain, light));
        }
        if self.developer_mode {
            rows = rows.push(restore_frame::menu_heading("Test networks"));
            for chain in test {
                rows = rows.push(self.create_network_menu_row(chain, light));
            }
        } else {
            rows = rows.push(
                Container::new(
                    Row::new()
                        .spacing(12)
                        .align_y(Alignment::Center)
                        .push(
                            p2_regular(localized_copy(
                                "Test networks appear when Developer mode is on.",
                            ))
                            .size(12)
                            .style(theme::text::secondary)
                            .width(Length::Fill),
                        )
                        .push(
                            button::secondary_action(
                                "tenshu.create:app-preferences",
                                None,
                                coincube_ui::locale::copy("App preferences"),
                                create_journey_focus,
                            )
                            .width(Length::Shrink)
                            .on_press(ViewMessage::OpenAppPreferences),
                        ),
                )
                .padding([8, 10]),
            );
        }
        rows.into()
    }

    fn create_network_menu_row(&self, chain: ChainId, light: bool) -> Element<ViewMessage> {
        let available = self.chain_availability(chain).is_available();
        let selected = chain == self.network;
        let subtitle = if chain.is_blake2b() && !available {
            localized_copy(
                "Bitcoin Blake2b availability could not be verified. Vault creation is disabled.",
            )
        } else {
            match chain {
                ChainId::Bitcoin => "Spark · Vault",
                ChainId::Regtest => "Spark · Vault",
                ChainId::BitcoinBlake2b => {
                    localized_copy("Vault only. Spark isn't available on Bitcoin Blake2b.")
                }
                ChainId::BitcoinBlake2bTestnet4 => {
                    localized_copy("Vault only. Spark isn't available on Bitcoin Blake2b Testnet4.")
                }
                ChainId::Testnet => localized_copy("Vault only. Spark isn't available on Testnet."),
                ChainId::Testnet4 => {
                    localized_copy("Vault only. Spark isn't available on Testnet4.")
                }
                ChainId::Signet => localized_copy("Vault only. Spark isn't available on Signet."),
            }
        };
        let id = create_network_row_id(chain);
        let mut name = Row::new()
            .spacing(8)
            .align_y(Alignment::Center)
            .push(create_journey_coin(chain, light, 18.0))
            .push(p2_regular(chain.label()));
        if chain.is_blake2b() && !launcher_coin::is_test_network(chain) {
            name = name.push(create_journey_tag("Blake2b", true));
        }
        if launcher_coin::is_test_network(chain) {
            name = name.push(create_journey_tag(chain.label(), false));
        }
        let row = FocusableAction::new(
            id.clone(),
            Row::new()
                .spacing(12)
                .align_y(Alignment::Center)
                .push(Container::new(selected.then(icon::check_icon)).width(Length::Fixed(16.0)))
                .push(
                    Column::new()
                        .spacing(3)
                        .push(name)
                        .push(p2_regular(subtitle).size(12).style(theme::text::secondary)),
                ),
            create_journey_focus,
        )
        .width(Length::Fill)
        .padding([8, 10])
        .style(move |theme, status| {
            // A selected option stays at normal contrast even though
            // activating it only closes the menu.
            let mut style = theme::button::transparent(
                theme,
                if selected {
                    iced::widget::button::Status::Active
                } else {
                    status
                },
            );
            if selected {
                style.background = Some(iced::Background::Color(theme.colors.shell.selected));
                style.text_color = theme.colors.shell.ink;
            }
            style.border.radius = 6.0.into();
            style
        });
        row.on_press_maybe(create_network_row_action(chain, available, selected))
            .into()
    }

    /// Import Bitcoin wallet is open while Bitcoin mainnet is current, its
    /// local Cube count has been verified, and it has a free Cube slot on the
    /// plan.
    fn can_start_bitcoin_import(&self) -> bool {
        self.network == ChainId::Bitcoin
            && self.cube_usage(ChainId::Bitcoin).0.is_some()
            && !launcher_catalog::project(self).at_limit()
    }

    /// Why Import Bitcoin wallet is closed on this network, if it is. The
    /// design opens it on Bitcoin and Bitcoin Blake2b; this build's import
    /// reads Bitcoin descriptors only, so Blake2b says so.
    fn bitcoin_import_network_reason(&self) -> Option<&'static str> {
        match self.network {
            ChainId::Bitcoin => None,
            ChainId::BitcoinBlake2b => Some("Not yet on Bitcoin Blake2b in this build."),
            _ => Some("Bitcoin and Bitcoin Blake2b only."),
        }
    }

    /// Restore from recovery phrase opens on every launcher network except
    /// Bitcoin Blake2b, while the plan has a Cube slot left. It needs no
    /// Connect session.
    fn can_start_phrase_restore(&self) -> bool {
        !self.network.is_blake2b() && !launcher_catalog::project(self).at_limit()
    }

    /// Recovery Kit and phone restores open Cubes saved on Connect, so they
    /// need a session.
    fn connect_restore_reason(&self) -> Option<&'static str> {
        if !self.connect_account.is_authenticated() {
            Some("Sign in to Connect")
        } else {
            None
        }
    }

    /// Recover a Vault, where this build turns it on.
    fn recover_vault_offered(&self) -> bool {
        self.connect_account.is_authenticated()
            && !self.network.is_blake2b()
            && feature_flags::RECOVER_VAULT_ENABLED
    }

    /// Connect Cubes on the current network that Restore from Connect can
    /// bring back: those with a password Recovery Kit that holds the seed.
    /// A Cube Connect lists without one is not counted.
    fn kit_restorable_here(&self) -> usize {
        let network = settings::network_to_api_string(self.network);
        self.remote_cubes
            .iter()
            .filter(|cube| cube.network == network)
            .filter(|cube| launcher_catalog::remote_recovery(cube).0)
            .count()
    }

    /// Whether a Recovery Kit status probe failed for a Connect Cube on the
    /// current network, so [`Self::kit_restorable_here`] may undercount: a
    /// failed probe reads as "no kit" there.
    fn kit_count_unknown_here(&self) -> bool {
        let network = settings::network_to_api_string(self.network);
        self.remote_cubes
            .iter()
            .any(|cube| cube.network == network && cube.status_probe_failed)
    }

    /// Import or restore's path list (P-Restore's `nav`). A Cube being
    /// created or backed up keeps the user on its path. A path closed on
    /// this network or without Connect says why under its name.
    fn restore_nav(&self, backing_up: bool) -> Element<ViewMessage> {
        let locked = backing_up || self.creating_cube;
        let item = |id: &'static str,
                    label: &'static str,
                    sub: Option<String>,
                    current: bool,
                    message: ViewMessage| {
            let open = sub.is_none();
            let content = Column::new()
                .spacing(2)
                .push(p2_regular(label).style(move |theme| {
                    if open || current {
                        theme::text::primary(theme)
                    } else {
                        theme::text::secondary(theme)
                    }
                }))
                .push_maybe(sub.map(|sub| p2_regular(sub).size(12).style(theme::text::secondary)));
            FocusableAction::new(Id::new(id), content, create_journey_focus)
                .width(Length::Fill)
                .padding([10, 12])
                .style(restore_frame::nav_style(current))
                .on_press_maybe((!locked && !current && open).then_some(message))
        };
        let importing = self.pending_bitcoin_import.is_some();
        let connect_sub = self.connect_restore_reason().map(str::to_owned);
        let mut nav = restore_frame::nav()
            .push(item(
                RESTORE_OVERVIEW_ID,
                "Overview",
                None,
                self.restore_hub
                    && !importing
                    && !self.restore_phone
                    && !self.restore_recover_vault
                    && self.restore_kit_file.is_none(),
                ViewMessage::ShowRestoreHub,
            ))
            .push(
                item(
                    RESTORE_IMPORT_ID,
                    "Import Bitcoin wallet",
                    (!importing && self.network != ChainId::Bitcoin)
                        .then(|| format!("Not on {}", self.network.label())),
                    importing,
                    ViewMessage::ShowImportBitcoin,
                )
                // A full plan closes it too, without a line under it: the
                // Overview says why.
                .on_press_maybe(
                    (!locked && !importing && self.can_start_bitcoin_import())
                        .then_some(ViewMessage::ShowImportBitcoin),
                ),
            );
        nav = nav.push(item(
            RESTORE_KIT_ID,
            "Recovery Kit",
            connect_sub.clone(),
            false,
            ViewMessage::RestoreFromAnyRecoveryKit,
        ));
        let on_kit_file = self.restore_kit_file.is_some() && !importing;
        nav = nav.push(
            item(
                RESTORE_KIT_FILE_ID,
                localized_copy("Recovery Kit file"),
                (!on_kit_file)
                    .then(|| {
                        self.kit_file_restore_reason()
                            .map(|why| localized_copy(why).to_owned())
                    })
                    .flatten(),
                on_kit_file,
                ViewMessage::RestoreKitFile(KitFileMessage::Show),
            )
            // A full plan closes it too, as it closes Import, without a line
            // under it: the Overview says why.
            .on_press_maybe(
                (!locked && !on_kit_file && self.can_start_kit_file_restore())
                    .then_some(ViewMessage::RestoreKitFile(KitFileMessage::Show)),
            ),
        );
        // After both Recovery Kit paths, as under Advanced restore on the
        // Overview, where it is the secondary path.
        let on_phrase = self.showing_local_restore();
        nav = nav.push(
            item(
                RESTORE_PHRASE_ID,
                "Recovery phrase",
                // Closed where the kit file is, with its reason.
                (!on_phrase)
                    .then(|| {
                        self.kit_file_restore_reason()
                            .map(|why| localized_copy(why).to_owned())
                    })
                    .flatten(),
                on_phrase,
                ViewMessage::RestoreFromPhrase,
            )
            // A full plan closes it as it closes Import.
            .on_press_maybe(
                (!locked && !on_phrase && self.can_start_phrase_restore())
                    .then_some(ViewMessage::RestoreFromPhrase),
            ),
        );
        nav = nav.push_maybe(feature_flags::OWNER_KEYCHAIN_RECOVERY_ENABLED.then(|| {
            item(
                RESTORE_PHONE_ID,
                "Recover with phone",
                connect_sub,
                self.restore_phone && !importing && self.restore_kit_file.is_none(),
                ViewMessage::ShowRestorePhone,
            )
        }));
        nav = nav.push_maybe(self.recover_vault_offered().then(|| {
            item(
                RESTORE_RECOVER_VAULT_ID,
                "Recover a Vault",
                None,
                self.restore_recover_vault
                    && !importing
                    && !self.restore_phone
                    && self.restore_kit_file.is_none(),
                ViewMessage::ShowRecoverVault,
            )
        }));
        nav.into()
    }

    fn restore_hub_layout(&self) -> restore_hub::HubLayout {
        restore_hub::layout(
            self.connect_account.is_authenticated(),
            self.account_tier,
            // A failed probe may hide a kit: offer Connect rather than
            // drop it on a count that may be wrong.
            self.kit_restorable_here() > 0 || self.kit_count_unknown_here(),
            self.recover_vault_offered(),
        )
    }

    fn restore_start_kit_row_visible(&self) -> bool {
        self.showing_create_journey()
            && self.restore_hub
            && !self.restore_phone
            && !self.restore_recover_vault
            && self.restore_kit_file.is_none()
            && self.pending_bitcoin_import.is_none()
            && !matches!(self.state, State::RecoveryInput | State::CreationBackup(_))
            && self
                .restore_hub_layout()
                .main
                .contains(&restore_hub::HubOption::Connect)
    }

    /// Import or restore's Overview (P-Restore's hub): every way to bring a
    /// wallet or Cube in, on the network the header shows. Each row is one
    /// press target. [`restore_hub::layout`] picks the rows and their order.
    fn restore_hub_view(&self) -> Element<ViewMessage> {
        let layout = self.restore_hub_layout();
        let projection = launcher_catalog::project(self);
        let rows = |options: &[restore_hub::HubOption]| {
            options.iter().fold(Column::new(), |column, option| {
                column.push(self.restore_hub_row(*option))
            })
        };
        // A row's text sits 12px inside its hover fill; the lines around
        // the rows line up with that text.
        let inset = |element: Element<'static, ViewMessage>| -> Element<'static, ViewMessage> {
            Container::new(element).padding([0, 12]).into()
        };
        let mut content = Column::new()
            .spacing(16)
            .max_width(760)
            .push(inset(
                Column::new()
                    .spacing(4)
                    .push(h4_bold(localized_copy("Choose what to bring in")))
                    .push(
                        p2_regular(localized_format!(
                            "Into a new Cube on {}.",
                            "A un nuevo Cube en {}.",
                            self.network.label()
                        ))
                        .style(theme::text::secondary),
                    )
                    .into(),
            ))
            .push(rows(&layout.main));
        if !layout.advanced.is_empty() {
            let mut advanced = Column::new().push(
                FocusableAction::new(
                    Id::new(RESTORE_ADVANCED_ID),
                    Row::new()
                        .spacing(6)
                        .align_y(Alignment::Center)
                        .push(
                            if self.restore_advanced {
                                icon::down_icon()
                            } else {
                                icon::collapsed_icon()
                            }
                            .size(12)
                            .style(theme::text::secondary),
                        )
                        .push(
                            p2_medium(localized_copy("Advanced restore"))
                                .style(theme::text::secondary),
                        ),
                    create_journey_focus,
                )
                .padding([8, 12])
                .style(restore_frame::hub_row_style)
                .on_press(ViewMessage::ToggleRestoreAdvanced),
            );
            if self.restore_advanced {
                advanced = advanced.push(rows(&layout.advanced));
            }
            content = content.push(advanced);
        }
        if projection.at_limit() {
            content = content.push(inset(
                // Estate has no higher plan, at the limit or over it:
                // deleting a Cube is the only remedy.
                p2_regular(if launcher_chrome::is_top_tier(projection.tier) {
                    localized_format!(
                        "You have {} {} on {}; {} includes {}. Existing Cubes keep working. Delete a Cube on this network to bring one in.",
                        "Tienes {} {} en {}; {} incluye {}. Los Cubes existentes siguen funcionando. Elimina un Cube en esta red para traer uno.",
                        projection.total_count,
                        if projection.total_count == 1 { "Cube" } else { "Cubes" },
                        launcher_chrome::network_name(self.network),
                        projection.tier,
                        projection.cube_limit
                    )
                } else if projection.total_count > projection.cube_limit {
                    localized_format!(
                        "You have {} {} on {}; {} includes {}. Existing Cubes keep working. Upgrade, or delete a Cube on this network, to bring one in.",
                        "Tienes {} {} en {}; {} incluye {}. Los Cubes existentes siguen funcionando. Mejora tu plan, o elimina un Cube en esta red, para traer uno.",
                        projection.total_count,
                        if projection.total_count == 1 { "Cube" } else { "Cubes" },
                        launcher_chrome::network_name(self.network),
                        projection.tier,
                        projection.cube_limit
                    )
                } else {
                    localized_format!(
                        "{}: {} of {} Cubes on the {} plan. Upgrade, or delete a Cube on this network, to bring one in.", "{}: {} de {} Cubes en el plan {}. Actualizar, o eliminar un Cube en esta red, para traer uno en.",
                        launcher_chrome::network_name(self.network),
                        projection.total_count,
                        projection.cube_limit,
                        projection.tier
                    )
                })
                .style(theme::text::warning)
                .into(),
            ));
        }
        content.into()
    }

    /// One Overview row: what it brings in, where it leads, and for
    /// Connect alone what it can restore or that it needs a sign-in.
    fn restore_hub_row(&self, option: restore_hub::HubOption) -> Element<'static, ViewMessage> {
        use restore_hub::HubOption;
        match option {
            HubOption::Connect => {
                let (state, press) = if self.connect_account.is_authenticated() {
                    // Counts the Connect Cubes missing from this device
                    // that a kit on Connect can restore. When a probe
                    // failed the count is not known: no count is shown.
                    let count = self.kit_restorable_here();
                    (
                        if self.kit_count_unknown_here() {
                            None
                        } else if count == 1 {
                            Some(localized_format!(
                                "{count} Cube to restore",
                                "{count} Cube para restaurar"
                            ))
                        } else {
                            Some(localized_format!(
                                "{count} Cubes to restore",
                                "{count} Cubes para restaurar"
                            ))
                        },
                        Some(ViewMessage::RestoreFromAnyRecoveryKit),
                    )
                } else {
                    (
                        Some(localized_copy("Sign in").to_string()),
                        (!self.connect_account.is_checking_session()).then_some(
                            ViewMessage::OpenConnect(app::menu::ConnectSubMenu::Overview),
                        ),
                    )
                };
                Self::restore_hub_path(
                    RESTORE_START_KIT_ID,
                    localized_copy("Restore from Connect"),
                    localized_copy("A Recovery Kit saved to Connect."),
                    state,
                    None,
                    press,
                )
            }
            HubOption::KitFile => {
                let why = self.kit_file_restore_reason();
                Self::restore_hub_path(
                    RESTORE_START_FILE_ID,
                    localized_copy("Restore from a Recovery Kit file"),
                    localized_copy("A .cubekit file and its recovery password."),
                    None,
                    why.map(|why| {
                        p2_regular(localized_copy(why))
                            .size(12)
                            .style(theme::text::warning)
                            .into()
                    }),
                    // A full plan closes it too, as it closes Import: the
                    // Overview's limit line says why.
                    self.can_start_kit_file_restore()
                        .then_some(ViewMessage::RestoreKitFile(KitFileMessage::Show)),
                )
            }
            HubOption::ImportBitcoin => {
                let why = self.bitcoin_import_network_reason().map(|why| {
                    Row::new()
                        .spacing(8)
                        .align_y(Alignment::Center)
                        .push(
                            p2_regular(localized_copy(why))
                                .size(12)
                                .style(theme::text::warning),
                        )
                        .push(
                            FocusableAction::new(
                                Id::new(RESTORE_SWITCH_TO_BITCOIN_ID),
                                p2_regular(localized_copy("Switch to Bitcoin")).size(12),
                                create_journey_focus,
                            )
                            .padding(0)
                            .style(theme::button::link)
                            .on_press(ViewMessage::SelectNetwork(ChainId::Bitcoin)),
                        )
                        .into()
                });
                Self::restore_hub_path(
                    RESTORE_START_IMPORT_ID,
                    localized_copy("Import Bitcoin wallet"),
                    localized_copy(
                        "Another wallet's recovery phrase, descriptor or hardware wallet, as a new Cube's Vault.",
                    ),
                    None,
                    why,
                    self.can_start_bitcoin_import()
                        .then_some(ViewMessage::ShowImportBitcoin),
                )
            }
            // A native seed Cube's 12 words, restored on this device with
            // no account (CDSK-5). Closed where the kit file is, with the
            // same reason.
            HubOption::Phrase => {
                let why = self.kit_file_restore_reason();
                Self::restore_hub_path(
                    RESTORE_START_PHRASE_ID,
                    localized_copy("Recovery phrase"),
                    localized_copy(
                        "Brings back the Cube. A Vault also needs its Vault descriptor.",
                    ),
                    None,
                    why.map(|why| {
                        p2_regular(localized_copy(why))
                            .size(12)
                            .style(theme::text::warning)
                            .into()
                    }),
                    self.can_start_phrase_restore()
                        .then_some(ViewMessage::RestoreFromPhrase),
                )
            }
            HubOption::RecoverVault => Self::restore_hub_path(
                RESTORE_START_RECOVER_VAULT_ID,
                localized_copy("Recover a Vault"),
                localized_copy("Vaults you're a keyholder for."),
                None,
                None,
                Some(ViewMessage::ShowRecoverVault),
            ),
        }
    }

    /// A row is one press target with a chevron: its title, one line, and
    /// a state where it has one. A closed row is greyed, and the reason
    /// (with its remedy) sits under it, outside the press target.
    fn restore_hub_path(
        id: &'static str,
        title: &'static str,
        line: &'static str,
        state: Option<String>,
        why: Option<Element<'static, ViewMessage>>,
        press: Option<ViewMessage>,
    ) -> Element<'static, ViewMessage> {
        let open = press.is_some();
        let ink = move |theme: &theme::Theme| {
            if open {
                theme::text::primary(theme)
            } else {
                theme::text::secondary(theme)
            }
        };
        let row = FocusableAction::new(
            Id::new(id),
            Row::new()
                .spacing(16)
                .align_y(Alignment::Center)
                .push(
                    Column::new()
                        .spacing(3)
                        .width(Length::Fill)
                        .push(
                            p2_regular(title)
                                .font(coincube_ui::font::SEMIBOLD)
                                .style(ink),
                        )
                        .push(p2_regular(line).size(13).style(theme::text::secondary)),
                )
                .push(state.map(|state| p2_regular(state).size(13).style(theme::text::secondary)))
                .push(icon::chevron_right().size(12).style(theme::text::secondary)),
            create_journey_focus,
        )
        .width(Length::Fill)
        .padding([14, 12])
        .style(restore_frame::hub_row_style)
        .on_press_maybe(press);
        Column::new()
            .push(row)
            .push_maybe(why.map(|why| {
                Container::new(why).padding(iced::Padding {
                    top: 0.0,
                    right: 12.0,
                    bottom: 10.0,
                    left: 12.0,
                })
            }))
            .into()
    }

    /// Recover with phone's Cube step: the Connect Cubes on this network
    /// whose backup a paired phone can decrypt, then the count on other
    /// networks and a switch to list them all. Picking a Cube on another
    /// network switches to that network.
    fn restore_phone_view(&self) -> Element<ViewMessage> {
        let rule = || -> Element<ViewMessage> { restore_frame::full_rule() };
        let content = Column::new()
            .spacing(16)
            .max_width(760)
            .push(h4_bold(localized_copy("Which Cube?")))
            .push(
                p2_regular(localized_format!(
                    "Cubes on your Connect account · {}",
                    "Cubes en tu cuenta de Connect · {}",
                    self.network.label()
                ))
                .style(theme::text::secondary),
            );
        if !self.connect_account.is_authenticated() {
            return content
                .push(
                    p2_regular(localized_copy(
                        "Sign in to Connect to see the Cubes your phone can recover.",
                    ))
                    .style(theme::text::secondary),
                )
                .push(
                    button::secondary_action(
                        RESTORE_SIGN_IN_ID,
                        Some(icon::person_icon()),
                        coincube_ui::locale::copy("Sign in to Connect"),
                        create_journey_focus,
                    )
                    .width(Length::Shrink)
                    .on_press_maybe(
                        (!self.connect_account.is_checking_session()).then_some(
                            ViewMessage::OpenConnect(app::menu::ConnectSubMenu::Overview),
                        ),
                    ),
                )
                .into();
        }
        let network = settings::network_to_api_string(self.network);
        // A descriptor-only phone recovery restores a Vault into an existing
        // Cube, not a Cube.
        let phones: Vec<(ChainId, &RemoteCube)> = self
            .remote_cubes
            .iter()
            .filter(|cube| cube.phone_recoverable && cube.phone_full_cube)
            .filter_map(|cube| restore_chain(&cube.network).map(|chain| (chain, cube)))
            .collect();
        let here = phones
            .iter()
            .filter(|(_, cube)| cube.network == network)
            .count();
        let others = phones.len() - here;
        let shown: Vec<&(ChainId, &RemoteCube)> = phones
            .iter()
            .filter(|(_, cube)| self.restore_all_networks || cube.network == network)
            .collect();
        let mut column = content;
        if shown.is_empty() {
            column = column.push(
                p2_regular(localized_format!(
                    "No Cube on your Connect account can be recovered with a phone on {}.",
                    "Ningún Cube de tu cuenta de Connect se puede recuperar con un teléfono en {}.",
                    self.network.label()
                ))
                .style(theme::text::secondary),
            );
        } else {
            let light = matches!(
                self.theme_mode,
                coincube_ui::theme::palette::ThemeMode::Light
            );
            let mut cubes = Column::new();
            for (chain, cube) in shown {
                let mut name = Row::new()
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .push(p1_regular(cube.name.clone()));
                if *chain != self.network {
                    name = name
                        .push(create_journey_coin(*chain, light, 14.0))
                        .push(create_journey_tag(chain.label(), false));
                }
                cubes = cubes.push(rule()).push(
                    Row::new()
                        .spacing(12)
                        .align_y(Alignment::Center)
                        .padding([12, 0])
                        .push(Container::new(name).width(Length::Fill))
                        .push(
                            button::secondary_action(
                                Id::from(format!("tenshu.restore:phone:{}", cube.uuid)),
                                None,
                                coincube_ui::locale::copy("Recover"),
                                create_journey_focus,
                            )
                            .width(Length::Shrink)
                            .on_press(
                                ViewMessage::RestoreWithPhoneOn {
                                    chain: *chain,
                                    cube_id: cube.id,
                                    full_cube: cube.phone_full_cube,
                                },
                            ),
                        ),
                );
            }
            column = column.push(cubes.push(rule()));
        }
        if others > 0 {
            column = column.push(
                Row::new()
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .push(
                        p2_regular(localized_format!(
                            "{others} more on other networks",
                            "{others} más en otras redes"
                        ))
                        .style(theme::text::secondary),
                    )
                    .push(p2_regular("·").style(theme::text::secondary))
                    .push(
                        FocusableAction::new(
                            Id::new(RESTORE_ALL_NETWORKS_ID),
                            p2_regular(if self.restore_all_networks {
                                localized_format!(
                                    "Show {} only",
                                    "Mostrar solo {}",
                                    self.network.label()
                                )
                            } else {
                                "Show all networks".to_string()
                            }),
                            create_journey_focus,
                        )
                        .padding(0)
                        .style(theme::button::link)
                        .on_press(ViewMessage::ShowRestoreAllNetworks(
                            !self.restore_all_networks,
                        )),
                    ),
            );
        }
        column.into()
    }

    /// Initial startup / datadir probe screen while [`State::Unchecked`].
    /// Keeps creation actions out of view until probing settles; if a probe
    /// fails, surfaces the error with a retry action rather than spinning.
    fn checking_cubes_view(&self) -> Element<Message> {
        let mut status = Column::new()
            .spacing(12)
            .align_x(Alignment::Center)
            .max_width(480);

        if self.check_failed {
            status = status.push(h4_bold(localized_copy("Couldn't check for Cubes")));
            if let Some(error) = &self.error {
                status = status.push(
                    p2_regular(coincube_ui::locale::notice(error.clone()))
                        .style(theme::text::secondary),
                );
            }
            let mut actions = Row::new().spacing(12).align_y(Alignment::Center).push(
                button::primary(None, localized_copy("Try again"))
                    .on_press(Message::View(ViewMessage::RetryCheck)),
            );
            if self.network != ChainId::Bitcoin {
                actions = actions.push(
                    button::secondary(None, localized_copy("Back to Bitcoin"))
                        .on_press(Message::View(ViewMessage::SelectNetwork(ChainId::Bitcoin))),
                );
            }
            status = status.push(actions);
        } else {
            status = status
                .push(h4_bold(localized_copy("Checking for Cubes")))
                .push(
                    p2_regular(localized_copy("Loading local Cube settings…"))
                        .style(theme::text::secondary),
                );
            if let Some(error) = &self.error {
                status = status.push(
                    p2_regular(coincube_ui::locale::notice(error.clone()))
                        .style(theme::text::secondary),
                );
            }
        }

        Column::new()
            .width(Length::Fill)
            .height(Length::Fill)
            .push(restore_frame::brand_bar(self.network))
            .push(
                Container::new(status)
                    .padding(32)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .center_x(Length::Fill)
                    .center_y(Length::Fill)
                    .style(theme::container::background),
            )
            .into()
    }

    /// Branded fallback when the selected network is unavailable (for example,
    /// Bitcoin Blake2b without its beta preference or server availability).
    /// Renders no Launcher catalog controls so `has_any_catalog_control` stays
    /// false while still letting the user return to Bitcoin or open App
    /// preferences.
    fn network_unavailable_view(&self, reason: &str) -> Element<Message> {
        let body = Column::new()
            .spacing(16)
            .max_width(520)
            .push(h3(self.network.label()))
            .push(
                p1_regular(coincube_ui::locale::notice(reason.to_string()))
                    .style(theme::text::secondary),
            )
            .push(
                Row::new()
                    .spacing(12)
                    .align_y(Alignment::Center)
                    .push(
                        button::primary(None, localized_copy("Back to Bitcoin"))
                            .on_press(Message::View(ViewMessage::SelectNetwork(ChainId::Bitcoin))),
                    )
                    .push(
                        button::secondary_action(
                            NETWORK_UNAVAILABLE_PREFERENCES_ID,
                            None,
                            localized_copy("App preferences"),
                            |id| Message::View(create_journey_focus(id)),
                        )
                        .on_press(Message::View(ViewMessage::OpenAppPreferences)),
                    ),
            );

        Column::new()
            .width(Length::Fill)
            .height(Length::Fill)
            .push(restore_frame::brand_bar(self.network))
            .push(
                Container::new(body)
                    .padding(32)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .center_x(Length::Fill)
                    .center_y(Length::Fill)
                    .style(theme::container::background),
            )
            .into()
    }
}

/// The one-time incident notice. Deliberately says what happened, what it does
/// and doesn't mean for a multisig Cube, and what to do — and then gets out of
/// the way. It is not a warning about anything the app is currently doing.
fn advisory_notice_modal(
    advisory: &'static crate::hw_advisory::Advisory,
) -> Element<'static, Message> {
    Container::new(
        Container::new(
            scrollable(
                Column::new()
                    .spacing(15)
                    .padding(25)
                    .width(Length::Fill)
                    .push(h4_bold(advisory.headline))
                    .push(p1_regular(advisory.notice))
                    .push(
                        Row::new()
                            .spacing(10)
                            .push(
                                button::secondary(Some(icon::link_icon()), advisory.guide_label)
                                    .on_press(Message::View(ViewMessage::OpenUrl(
                                        advisory.url.to_string(),
                                    )))
                                    .width(Length::Fill),
                            )
                            .push(
                                button::primary_action(
                                    "tenshu.launcher.advisory.acknowledge",
                                    Some(icon::check_icon()),
                                    localized_copy("Got it"),
                                    |id| Message::View(create_journey_focus(id)),
                                )
                                .on_press(Message::View(ViewMessage::DismissAdvisoryNotice))
                                .width(Length::Fill),
                            ),
                    ),
            )
            .id(iced::advanced::widget::Id::new(
                "tenshu.launcher.advisory.scroll",
            )),
        )
        .width(Length::Fill)
        .max_width(560)
        .max_height(700)
        .style(theme::card::modal),
    )
    .padding(16)
    .center_x(Length::Fill)
    .into()
}

pub(crate) const CREATE_BODY_SCROLL_ID: &str = "tenshu.create:body";
pub(crate) const NETWORK_UNAVAILABLE_PREFERENCES_ID: &str =
    "tenshu.home.network-unavailable:preferences";
const CREATE_CLOSE_ID: &str = "tenshu.create:close";
const CREATE_IMPORT_OR_RESTORE_ID: &str = "tenshu.create:import-or-restore";
const RESTORE_CLOSE_ID: &str = "tenshu.restore:close";
const RESTORE_OVERVIEW_ID: &str = "tenshu.restore:nav:overview";
const RESTORE_IMPORT_ID: &str = "tenshu.restore:nav:import";
const RESTORE_RECOVER_VAULT_ID: &str = "tenshu.restore:nav:recover-vault";
const RESTORE_START_IMPORT_ID: &str = "tenshu.restore:start:import";
const RESTORE_START_RECOVER_VAULT_ID: &str = "tenshu.restore:start:recover-vault";
const RESTORE_SIGN_IN_ID: &str = "tenshu.restore:sign-in";
const RESTORE_KIT_ID: &str = "tenshu.restore:nav:kit";
const RESTORE_KIT_FILE_ID: &str = "tenshu.restore:nav:kit-file";
const RESTORE_PHONE_ID: &str = "tenshu.restore:nav:phone";
const RESTORE_START_KIT_ID: &str = "tenshu.restore:start:kit";
const RESTORE_START_FILE_ID: &str = "tenshu.restore:start:kit-file";
const RESTORE_ADVANCED_ID: &str = "tenshu.restore:advanced";
const RESTORE_SWITCH_TO_BITCOIN_ID: &str = "tenshu.restore:switch-to-bitcoin";
const RESTORE_PHRASE_ID: &str = "tenshu.restore:nav:phrase";
const RESTORE_START_PHRASE_ID: &str = "tenshu.restore:start:phrase";
const RESTORE_ALL_NETWORKS_ID: &str = "tenshu.restore:all-networks";

/// The network a Connect Cube's API string names.
fn restore_chain(api: &str) -> Option<ChainId> {
    [
        ChainId::Bitcoin,
        ChainId::BitcoinBlake2b,
        ChainId::Testnet,
        ChainId::Testnet4,
        ChainId::Signet,
        ChainId::Regtest,
        ChainId::BitcoinBlake2bTestnet4,
    ]
    .iter()
    .copied()
    .find(|chain| settings::network_to_api_string(*chain) == api)
}

fn create_journey_focus(id: Id) -> ViewMessage {
    ViewMessage::Catalog(launcher_catalog::CatalogMessage::Focus(id))
}

fn create_journey_focus_task(id: Id) -> Task<Message> {
    Task::done(Message::View(create_journey_focus(id)))
}

fn create_network_row_id(chain: ChainId) -> Id {
    Id::from(format!(
        "tenshu.create:network:{}",
        settings::network_to_api_string(chain)
    ))
}

fn create_network_row_action(
    chain: ChainId,
    available: bool,
    selected: bool,
) -> Option<ViewMessage> {
    if !available {
        None
    } else if selected {
        // The current row stays in Tab order; choosing it again only closes
        // the menu, without restarting a network probe.
        Some(ViewMessage::CreateNetworkMenu(false))
    } else {
        Some(ViewMessage::SelectNetwork(chain))
    }
}

/// The same supplied coin art used by the Launcher, including the dashed and
/// faded ring on test networks. Kept in Home so Create can render it without
/// changing the Launcher or a shared widget.
fn create_journey_coin(chain: ChainId, light: bool, size: f32) -> Element<'static, ViewMessage> {
    iced::widget::Svg::new(iced::widget::svg::Handle::from_memory(
        launcher_coin::widget_source(chain, size, 1.0, light).into_bytes(),
    ))
    .width(Length::Fixed(size))
    .height(Length::Fixed(size))
    .into()
}

fn create_journey_tag<'a>(label: &'a str, blake2b: bool) -> Element<'a, ViewMessage> {
    Container::new(p2_regular(label).size(12))
        .padding([2, 6])
        .style(move |theme: &theme::Theme| iced::widget::container::Style {
            border: iced::Border {
                color: if blake2b {
                    theme.colors.shell.warn
                } else {
                    theme.colors.shell.muted
                },
                width: 1.0,
                radius: 4.0.into(),
            },
            ..Default::default()
        })
        .into()
}

/// The Create Cube journey's steps. It ends once the Cube is written: the
/// Vault is created later, from inside the Cube, by its own wizard.
fn create_cube_steps(passkey_mode: bool) -> &'static [&'static str] {
    if passkey_mode {
        &["Cube", "Passkey", "Backup", "Done"]
    } else {
        &["Cube", "Backup", "Done"]
    }
}

#[derive(Clone, Copy)]
struct CreateCubeFormOptions {
    spark_available: bool,
    creating_cube: bool,
    passkey_mode: bool,
    importing_bitcoin: bool,
    can_import_bitcoin: bool,
    submit_in_form: bool,
}

/// Live comparison of the Create form's two PIN fields, shown as the user
/// types so a mismatch is caught before they press Create Cube.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CreatePinMatch {
    /// The first PIN is incomplete, or the confirmation agrees so far.
    Pending,
    /// A confirmation digit differs from the one entered above it.
    Mismatch,
    /// Both PINs are complete and equal.
    Match,
}

fn create_cube_pin_match(
    pin: &pin_input::PinInput,
    pin_confirm: &pin_input::PinInput,
) -> CreatePinMatch {
    if !pin.is_complete() {
        return CreatePinMatch::Pending;
    }
    let differs = pin
        .digits
        .iter()
        .zip(pin_confirm.digits.iter())
        .any(|(entered, confirmed)| !confirmed.is_empty() && entered != confirmed);
    if differs {
        CreatePinMatch::Mismatch
    } else if pin_confirm.is_complete() {
        CreatePinMatch::Match
    } else {
        CreatePinMatch::Pending
    }
}

fn create_cube_can_submit(
    cube_name: &coincube_ui::component::form::Value<String>,
    pin: &pin_input::PinInput,
    pin_confirm: &pin_input::PinInput,
    passkey_mode: bool,
    creating_cube: bool,
) -> bool {
    !creating_cube
        && cube_name.valid
        && !cube_name.value.trim().is_empty()
        && (passkey_mode || create_cube_pin_match(pin, pin_confirm) == CreatePinMatch::Match)
}

fn create_cube_form<'a>(
    cube_name: &coincube_ui::component::form::Value<String>,
    pin: &'a pin_input::PinInput,
    pin_confirm: &'a pin_input::PinInput,
    error: &'a Option<String>,
    options: CreateCubeFormOptions,
) -> Element<'a, ViewMessage> {
    use coincube_ui::component::form;
    let CreateCubeFormOptions {
        spark_available,
        creating_cube,
        passkey_mode,
        importing_bitcoin,
        can_import_bitcoin,
        submit_in_form,
    } = options;

    let passkey_available = feature_flags::passkey_creation_available() && !importing_bitcoin;
    let passkey_mode = passkey_mode && passkey_available;
    let mut column = create_cube_form_intro(importing_bitcoin, spark_available);

    // Unlock-method toggle — hidden entirely when the passkey feature is off,
    // or the native PRF API is unavailable on this Mac. The Windows Hello and
    // security-key labels this used to carry offered a choice whose unlock path
    // does not exist yet; taking it would have produced a Cube the build could
    // not open. See `passkey_creation_available`.
    //
    // Styled as a two-label A/B row to match the General Settings toggles
    // (BTC/Sats, Fiat/Bitcoin): left label = toggler off. Passkey sits on the
    // left because it is the default.
    if passkey_available {
        let toggle = Toggler::new(!passkey_mode)
            .on_toggle(|is_pin| ViewMessage::TogglePasskeyMode(!is_pin))
            .width(50)
            .style(theme::toggler::orange);
        #[cfg(all(feature = "integration-tests", target_os = "macos"))]
        let toggle = Container::new(toggle).id(Id::new(CREATE_PIN_MODE_ID));
        column = column.push(
            // Drawn on the page and inside the panel-filled journey sheet: keeps its outline (R4).
            card::outlined(
                Row::new()
                    .spacing(20)
                    .align_y(Alignment::Center)
                    .push(text(localized_copy("Unlock method:")).bold())
                    .push(Space::new().width(Length::Fill))
                    .push(text("Passkey"))
                    .push(toggle)
                    .push(text("PIN")),
            )
            .width(Length::Fill),
        );
    }
    column = column.push(
        Container::new(
            form::Form::new(
                coincube_ui::locale::copy("Cube Name"),
                cube_name,
                ViewMessage::CubeNameEdited,
            )
            .id(CREATE_NAME_ID)
            .warning(localized_copy("Please enter a name"))
            .size(20)
            .padding(10),
        )
        .width(Length::Fill),
    );

    column = create_cube_auth_fields(column, pin, pin_confirm, passkey_mode, false);

    column = column.push(Space::new().height(Length::Fixed(10.0)));

    // Show error above the button
    if let Some(err) = error {
        column = column.push(
            p1_regular(coincube_ui::locale::notice(err.to_owned())).style(theme::text::error),
        );
    }

    // The Create journey keeps its submit action in a fixed footer so PIN
    // fields remain scrollable at the minimum window height. The legacy
    // Bitcoin import form still renders its own submit action here.
    if submit_in_form {
        let submit_button = if creating_cube {
            iced::widget::button(
                Container::new(
                    Row::new()
                        .spacing(5)
                        .align_y(Alignment::Center)
                        .push(text(localized_copy("Creating")))
                        .push(
                            Container::new(spinner::typing_text_carousel(
                                "...",
                                true,
                                std::time::Duration::from_millis(500),
                                text,
                            ))
                            .width(Length::Fixed(20.0)),
                        ),
                )
                .center_x(Length::Fill)
                .center_y(Length::Fill),
            )
            .width(Length::Fixed(200.0))
            .height(Length::Fixed(44.0))
            .style(theme::button::primary)
        } else {
            button::primary(None, localized_copy("Create Cube"))
                .width(Length::Fixed(200.0))
                .on_press_maybe(
                    create_cube_can_submit(
                        cube_name,
                        pin,
                        pin_confirm,
                        passkey_mode,
                        creating_cube,
                    )
                    .then_some(ViewMessage::CreateCube),
                )
        };
        column = column.push(submit_button);
    }
    if !importing_bitcoin && can_import_bitcoin {
        column = column.push(
            Row::new()
                .spacing(8)
                .align_y(Alignment::Center)
                .push(
                    p2_regular(localized_copy("Already have a wallet or a Recovery Kit?"))
                        .style(theme::text::secondary),
                )
                .push(
                    FocusableAction::new(
                        Id::new(CREATE_IMPORT_OR_RESTORE_ID),
                        p2_regular(localized_copy("Import or restore instead")),
                        create_journey_focus,
                    )
                    .padding(0)
                    .style(theme::button::link)
                    .on_press_maybe((!creating_cube).then_some(ViewMessage::ShowRestoreHub)),
                ),
        );
    }

    Container::new(column)
        .padding(if importing_bitcoin { 20 } else { 0 })
        .center_x(Length::Fill)
        .into()
}

fn create_cube_form_intro<'a>(
    importing_bitcoin: bool,
    spark_available: bool,
) -> Column<'a, ViewMessage> {
    Column::new()
        .spacing(20)
        .align_x(if importing_bitcoin { Alignment::Center } else { Alignment::Start })
        .width(Length::Fill)
        .max_width(if importing_bitcoin { 500.0 } else { 640.0 })
        .push(h4_bold(if importing_bitcoin {
            localized_copy("Create a Cube for your Bitcoin wallet")
        } else {
            localized_copy("Create a new Cube")
        }))
        .push(
            p1_regular(if importing_bitcoin {
                localized_copy("Create and back up your Cube first, then import the public descriptors for your existing Bitcoin wallet. Your original wallet signers remain necessary to spend.")
            } else if spark_available {
                localized_copy("A Cube is an account. It holds a Spark wallet and a Vault.")
            } else {
                localized_copy("A Cube is an account. On this network it holds a Vault.")
            })
            .style(theme::text::secondary),
        )
}

fn create_cube_auth_fields<'a>(
    mut column: Column<'a, ViewMessage>,
    pin: &'a pin_input::PinInput,
    pin_confirm: &'a pin_input::PinInput,
    passkey_mode: bool,
    // The digits ignore typing while the form's write runs.
    locked: bool,
) -> Column<'a, ViewMessage> {
    // PIN or passkey info section
    if passkey_mode {
        // Passkey mode: no PIN needed — biometric auth replaces it
        let description = if cfg!(target_os = "macos") {
            "Your Cube will be secured with a passkey. No PIN is needed \u{2014} \
             you'll use Touch ID to unlock it."
        } else if cfg!(target_os = "windows") {
            "Your Cube will be secured with a passkey. No PIN is needed \u{2014} \
             you'll use Windows Hello to unlock it."
        } else {
            "Your Cube will be secured with a passkey. No PIN is needed \u{2014} \
             you'll use a FIDO2 security key to unlock it."
        };
        column = column.push(p1_regular(description).style(theme::text::secondary));
    } else {
        // Enter and Confirm sit side by side, using the Launcher unlock
        // face's compact row (276px each), and wrap onto two lines where
        // the form is narrower than both — the 500px Bitcoin-import form.
        let pin_field = |label: &'static str, input: Element<'a, ViewMessage>| {
            Column::new()
                .spacing(8)
                .width(Length::Fixed(276.0))
                .push(p1_regular(localized_copy(label)).style(theme::text::secondary))
                .push(input)
        };
        column = column.push(
            Row::new()
                .spacing(32)
                .push(pin_field(
                    "Enter PIN:",
                    pin.face_view_locked_with_ids(locked, Some(CREATE_PIN_ENTRY_IDS))
                        .map(ViewMessage::PinInput),
                ))
                .push(pin_field(
                    "Confirm PIN:",
                    pin_confirm
                        .face_view_locked_with_ids(locked, Some(CREATE_PIN_CONFIRM_IDS))
                        .map(ViewMessage::PinConfirmInput),
                ))
                .wrap()
                .vertical_spacing(20),
        );
        // The status line keeps its height while empty so the form doesn't
        // shift when the result appears.
        let status: Element<'a, ViewMessage> = match create_cube_pin_match(pin, pin_confirm) {
            CreatePinMatch::Mismatch => Row::new()
                .spacing(8)
                .align_y(Alignment::Center)
                .push(icon::cross_icon().style(theme::text::error))
                .push(
                    p2_regular(localized_copy("Doesn't match the PIN you entered."))
                        .style(theme::text::error),
                )
                .into(),
            CreatePinMatch::Match => Row::new()
                .spacing(8)
                .align_y(Alignment::Center)
                .push(icon::check_icon().style(theme::text::success))
                .push(p2_regular(localized_copy("PINs match")).style(theme::text::success))
                .into(),
            CreatePinMatch::Pending => Space::new().into(),
        };
        column = column.push(Container::new(status).height(Length::Fixed(20.0)));
    }
    column
}

/// The Vault line under a Cube's name on the Cubes list.
///
/// Three states, matching Keychain's cubes list character for character
/// (`plans/PLAN-vault-identity-unification.md` D2):
///
/// - no Vault → `No Vault configured`
/// - a Vault whose fingerprint is known → `Vault 8099ee80`, the same id shown
///   in Vault settings, sent in the pairing QR, and displayed by Keychain
/// - a Vault predating [`CubeSettings::vault_fingerprint`] → `Vault
///   configured`, no id, until the backfill runs on its first open
///
/// The last case deliberately shows nothing rather than falling back to
/// `WalletId::descriptor_checksum` or `wallet_name()`. Neither identifies the
/// vault — the checksum is a storage key and the name is a placeholder — and
/// rendering one as if it did is the bug this replaced.
fn vault_subtitle(cube: &CubeSettings) -> String {
    if let Some(import) = &cube.bitcoin_import {
        return match &import.stage {
            settings::BitcoinImportStage::PendingSource => "Vault import pending".into(),
            settings::BitcoinImportStage::Installing { .. } => {
                "Vault import interrupted — resume import".into()
            }
            settings::BitcoinImportStage::Syncing { .. } => {
                "Vault · Imported wallet · Sync incomplete".into()
            }
            settings::BitcoinImportStage::Ready { .. } => "Vault · Imported wallet".into(),
        };
    }
    match (&cube.vault_wallet_id, &cube.vault_fingerprint) {
        (None, _) => "No Vault configured".to_string(),
        (Some(_), None) => "Vault configured".to_string(),
        (Some(_), Some(fp)) => format!("Vault {}", fp),
    }
}

fn wallet_internal_bitcoind(
    wallet: &WalletSettings,
    config_path: &std::path::Path,
) -> Option<bool> {
    if wallet.start_internal_bitcoind.is_some() {
        wallet.start_internal_bitcoind
    } else if let Ok(cfg) = app::Config::from_file(config_path) {
        Some(cfg.start_internal_bitcoind)
    } else {
        None
    }
}

fn delete_wallet_context(
    cube: &CubeSettings,
    wallet_datadir: &NetworkDirectory,
    config_path: &std::path::Path,
) -> (Option<WalletSettings>, Option<bool>) {
    if let Some(vault_id) = &cube.vault_wallet_id {
        match settings::Settings::from_file(wallet_datadir) {
            Ok(s) => {
                if let Some(wallet) = s.wallets.iter().find(|w| w.wallet_id() == *vault_id) {
                    let internal_bitcoind = wallet_internal_bitcoind(wallet, config_path);
                    (Some(wallet.clone()), internal_bitcoind)
                } else {
                    (None, None)
                }
            }
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    }
}

/// Derive phone (owner-keychain) recovery availability from the `ownerSelf`
/// block of a `/recovery-kit/status` response. Returns
/// `(phone_recoverable, phone_full_cube)`:
///   * `phone_recoverable` — a recipient is registered *and* an envelope set
///     has actually been sealed to it. A bare recipient with nothing uploaded
///     is **not** recoverable (the phone can register the key before the
///     desktop seals + uploads), so the "Recover" action wouldn't dead-end.
///   * `phone_full_cube` — the sealed set includes the seed artifact (Full
///     Cube) rather than the descriptor alone (Vault-only). Drives the restore
///     scope + label.
fn derive_phone_recovery(owner_self: Option<&OwnerSelfRecoverySummary>) -> (bool, bool) {
    match owner_self {
        Some(o) => (
            o.has_recipient && o.has_envelope(),
            o.envelope_kinds.iter().any(|k| k == "seed"),
        ),
        None => (false, false),
    }
}

/// The creation-time backup step.
///
/// The three seed phrase screens are the Settings ones, reused verbatim
/// through `app::view::settings::backup`'s message-generic views with
/// [`ViewMessage::CreationBackup`] as the mapper; the Kit password screen is
/// the Settings Kit flow's. What is creation-specific belongs here:
///
/// - The hub ([`creation_choice_view`]), which carries
///   [`creation_gate::not_a_backup_copy`], because the mistake this step
///   exists to prevent is a user believing the datadir folder is their backup.
/// - The "I'll do this later" escape, offered from the hub until a backup
///   exists, and its acknowledgement screen. Settings has no equivalent:
///   there, declining just closes a panel.
#[allow(clippy::too_many_arguments)]
fn creation_backup_view<'a>(
    step: &'a CreationBackupStep,
    words: Option<&'a [String]>,
    saving: bool,
    is_passkey: bool,
    kit: creation_kit::CreationKitView<'a>,
    hub: CreationBackupHub,
    chain: ChainId,
) -> Element<'a, ViewMessage> {
    use crate::app::view::settings::backup;

    // The method screens return to the hub (their Back or Cancel), where
    // "I'll do this later" and Cancel live; they don't repeat them.
    match step {
        CreationBackupStep::Intro(checked) => {
            backup::intro_view(*checked, None, ViewMessage::CreationBackup)
        }
        CreationBackupStep::Phrase => match words {
            Some(words) => backup::recovery_phrase_view(words, chain, ViewMessage::CreationBackup),
            // Only reachable if the seed was scrubbed underneath the view;
            // `update_creation_backup` turns the same condition into an error
            // and abandons. Render nothing rather than an empty word grid.
            None => Column::new().into(),
        },
        CreationBackupStep::Verification {
            word_indices,
            word_inputs,
            error,
        } => backup::verification_view(
            word_indices,
            word_inputs,
            error.as_deref(),
            saving,
            ViewMessage::CreationBackup,
        ),
        CreationBackupStep::Bypass { acknowledged } => {
            creation_backup_bypass_view(*acknowledged, is_passkey)
        }
        CreationBackupStep::Choice => creation_choice_view(saving, is_passkey, hub),
        CreationBackupStep::Kit(step) => creation_kit::creation_kit_view(*step, kit),
    }
}

/// What the backup hub has collected so far for the Cube being created.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CreationBackupHub {
    seed_confirmed: bool,
    kit_saved: bool,
}

impl CreationBackupHub {
    fn any(self) -> bool {
        self.seed_confirmed || self.kit_saved
    }
}

pub(crate) const CREATE_NAME_ID: &str = "tenshu.create:cube-name";
pub(crate) const CREATE_PIN_ENTRY_IDS: [&str; 4] = [
    "tenshu.create:pin-entry:0",
    "tenshu.create:pin-entry:1",
    "tenshu.create:pin-entry:2",
    "tenshu.create:pin-entry:3",
];
pub(crate) const CREATE_PIN_CONFIRM_IDS: [&str; 4] = [
    "tenshu.create:pin-confirm:0",
    "tenshu.create:pin-confirm:1",
    "tenshu.create:pin-confirm:2",
    "tenshu.create:pin-confirm:3",
];
#[cfg(all(feature = "integration-tests", target_os = "macos"))]
pub(crate) const CREATE_PIN_MODE_ID: &str = "tenshu.create:pin-mode";

const CREATE_BACKUP_SEED_ID: &str = "tenshu.create:backup-seed";
const CREATE_BACKUP_KIT_ID: &str = "tenshu.create:backup-kit";
const CREATE_BACKUP_CANCEL_ID: &str = "tenshu.create:backup-cancel";
const CREATE_BACKUP_LATER_ID: &str = "tenshu.create:backup-later";
const CREATE_BACKUP_CONTINUE_ID: &str = "tenshu.create:backup-continue";

/// The backup hub: Seed phrase and Recovery Kit as two rows, named and worded
/// as in Settings › Backup methods. Either or both; each one's screens return
/// here, its row then shows the result, and the footer's Continue writes the
/// Cube (see [`Home::finish_creation_backup`]).
///
/// Every creation starts on "Create your Recovery Kit"; this hub is reached
/// from "I'll do this later" › "Back up now", and keeps the written-phrase
/// exit. Its Recovery Kit row opens "Create your Recovery Kit" again.
fn creation_choice_view(
    saving: bool,
    is_passkey: bool,
    hub: CreationBackupHub,
) -> Element<'static, ViewMessage> {
    use crate::app::view::settings::page;

    let seed_row = page::row(localized_copy("Seed phrase"))
        .description(localized_copy("12 words, written down offline."));
    let seed_row = if hub.seed_confirmed {
        seed_row.accessory(page::status(page::Status::Ok, localized_copy("Confirmed")))
    } else {
        seed_row.control(
            button::secondary_action(
                CREATE_BACKUP_SEED_ID,
                None,
                coincube_ui::locale::copy("Write it down"),
                create_journey_focus,
            )
            .width(Length::Shrink)
            .on_press_maybe(
                (!saving).then_some(ViewMessage::CreationBackup(BackupWalletMessage::NextStep)),
            ),
        )
    };

    // The kit is made by "Create your Recovery Kit", which needs no Connect
    // account: a kit file works on every plan, signed out.
    let kit_row = page::row(localized_copy("Recovery Kit"));
    let kit_row = if hub.kit_saved {
        kit_row.accessory(page::status(page::Status::Ok, localized_copy("Backed up")))
    } else {
        kit_row
            .description(localized_copy(
                "Master seed, encrypted with a recovery password only you know.",
            ))
            .control(
                button::secondary_action(
                    CREATE_BACKUP_KIT_ID,
                    None,
                    coincube_ui::locale::copy("Create Recovery Kit"),
                    create_journey_focus,
                )
                .width(Length::Shrink)
                .on_press_maybe((!saving).then_some(ViewMessage::CreationKitRequested)),
            )
    };

    Column::new()
        .width(Length::Fill)
        .max_width(640)
        .spacing(20)
        .push(h4_bold(localized_copy("Back up this Cube")))
        .push(
            p1_regular(if is_passkey {
                localized_copy(
                    "Set up one or both. Either one restores this Cube on another computer, \
                 even without your passkey.",
                )
            } else {
                localized_copy(
                    "Set up one or both. Either one restores this Cube on another computer, \
                 even without your PIN.",
                )
            })
            .style(theme::text::secondary),
        )
        .push(page::rows([seed_row.into(), kit_row.into()]))
        .push(
            p2_regular(creation_gate::not_a_backup_copy(is_passkey)).style(theme::text::secondary),
        )
        .into()
}

/// The backup hub's footer: Cancel on the left; "I'll do this later" until a
/// backup exists, then Continue, on the right.
fn creation_choice_footer(saving: bool, hub: CreationBackupHub) -> Element<'static, ViewMessage> {
    let mut row = Row::new()
        .spacing(12)
        .align_y(Alignment::Center)
        .push(
            button::secondary_action(
                CREATE_BACKUP_CANCEL_ID,
                None,
                coincube_ui::locale::copy("Cancel"),
                create_journey_focus,
            )
            .width(Length::Shrink)
            .on_press_maybe((!saving).then_some(ViewMessage::CancelCreationBackup)),
        )
        .push(Space::new().width(Length::Fill));
    if !hub.any() {
        row = row.push(
            button::secondary_action(
                CREATE_BACKUP_LATER_ID,
                None,
                coincube_ui::locale::copy("I'll do this later"),
                create_journey_focus,
            )
            .width(Length::Shrink)
            .on_press_maybe((!saving).then_some(ViewMessage::CreationBackupBypassRequested)),
        );
    }
    row.push(
        button::primary_action(
            CREATE_BACKUP_CONTINUE_ID,
            None,
            if saving { "Creating…" } else { "Continue" },
            create_journey_focus,
        )
        .width(Length::Shrink)
        .on_press_maybe((hub.any() && !saving).then_some(ViewMessage::CreationBackupContinue)),
    )
    .into()
}

/// The bypass screen: the acknowledgement, a checkbox that must be actively
/// ticked, and no way past it that does not go through the checkbox.
///
/// `is_passkey` swaps the folder-copy copy — the PIN version's device-secret
/// reasoning is false of a passkey Cube (`creation_gate::not_a_backup_copy`).
/// "Back up now" returns to the choice screen for both shapes, because both
/// have the same exits waiting there.
fn creation_backup_bypass_view(
    acknowledged: bool,
    is_passkey: bool,
) -> Element<'static, ViewMessage> {
    Container::new(
        Column::new()
            .width(Length::Fill)
            .align_x(Alignment::Center)
            .spacing(20)
            .push(
                text(localized_copy("Create this Cube without a backup?"))
                    .size(24)
                    .bold(),
            )
            .push(
                Container::new(
                    p1_regular(creation_gate::not_a_backup_copy(is_passkey))
                        .style(theme::text::secondary)
                        .align_x(iced::alignment::Horizontal::Center),
                )
                .max_width(500),
            )
            .push(
                Container::new(
                    CheckBox::new(acknowledged)
                        .label(creation_gate::BYPASS_ACKNOWLEDGEMENT)
                        .on_toggle(ViewMessage::CreationBackupAcknowledgeBypass)
                        .style(theme::checkbox::primary)
                        .size(20),
                )
                .max_width(500),
            )
            .push(
                Row::new()
                    .spacing(20)
                    .push(
                        button::secondary(
                            Some(icon::previous_icon()),
                            localized_copy("Back up now"),
                        )
                        .on_press(ViewMessage::CreationBackupChoiceRequested)
                        .width(Length::Fixed(240.0)),
                    )
                    .push(
                        button::primary(None, localized_copy("Create without a backup"))
                            .on_press_maybe(
                                acknowledged.then_some(ViewMessage::CreationBackupBypassConfirmed),
                            )
                            .width(Length::Fixed(240.0)),
                    ),
            )
            .push(
                button::transparent(None, localized_copy("Cancel"))
                    .on_press(ViewMessage::CancelCreationBackup),
            ),
    )
    .width(Length::Fill)
    .into()
}

/// Why Step 1 ("Continue") of recovery-phrase restore can't proceed yet.
fn recovery_phrase_blocker(recovery_words: &[zeroize::Zeroizing<String>; 12]) -> Option<String> {
    let filled = recovery_words
        .iter()
        .filter(|word| !word.trim().is_empty())
        .count();
    if filled == 0 {
        return Some(localized_copy("Enter all 12 words").to_string());
    }
    if filled < 12 {
        let left = 12 - filled;
        return Some(if left == 1 {
            localized_copy("1 word to go").to_string()
        } else {
            localized_format!("{} words to go", "Faltan {} palabras", left)
        });
    }
    if let Some(index) = recovery_words
        .iter()
        .position(|word| bip39::Language::English.find_word(word.trim()).is_none())
    {
        return Some(localized_format!(
            "Word {} isn't a full word yet",
            "La palabra {} aún no está completa",
            index + 1
        ));
    }
    None
}

/// Why Step 2 ("Restore Cube") of recovery-phrase restore can't proceed yet.
fn recovery_secure_blocker(
    cube_name: &coincube_ui::component::form::Value<String>,
    pin: &pin_input::PinInput,
    pin_confirm: &pin_input::PinInput,
) -> Option<String> {
    if cube_name.value.trim().is_empty() {
        return Some(localized_copy("Enter a name").to_string());
    }
    match create_cube_pin_match(pin, pin_confirm) {
        CreatePinMatch::Match => None,
        CreatePinMatch::Mismatch => Some(localized_copy("PINs do not match.").to_string()),
        CreatePinMatch::Pending => Some(localized_copy("Set a 4-digit PIN").to_string()),
    }
}

/// Why "Restore Cube" can't be pressed yet, one reason at a time in form
/// order, or `None` once it can.
#[cfg(test)]
fn local_restore_blocker(
    recovery_words: &[zeroize::Zeroizing<String>; 12],
    cube_name: &coincube_ui::component::form::Value<String>,
    pin: &pin_input::PinInput,
    pin_confirm: &pin_input::PinInput,
) -> Option<String> {
    recovery_phrase_blocker(recovery_words)
        .or_else(|| recovery_secure_blocker(cube_name, pin, pin_confirm))
}

const RECOVERY_INPUT_WIDTH: f32 = 136.0;
const RECOVERY_INPUT_ROW_HEIGHT: f32 = 46.0;
const RECOVERY_GRID_COL_SPACING: f32 = 16.0;
const RECOVERY_GRID_ROW_SPACING: f32 = 16.0;
const RECOVERY_OVERLAY_TOP_GAP: f32 = 6.0;
const RECOVERY_GRID_WIDTH: f32 = (RECOVERY_INPUT_WIDTH * 4.0) + (RECOVERY_GRID_COL_SPACING * 3.0);

fn recovery_suggestions_overlay(
    recovery_words: &[zeroize::Zeroizing<String>; 12],
    index: usize,
) -> Option<Element<'_, ViewMessage>> {
    let word_value = recovery_words.get(index)?;
    if word_value.len() < 2 {
        return None;
    }

    let suggestions: Vec<String> = bip39_suggestions(word_value, 12)
        .into_iter()
        .filter(|s| s.as_str() != word_value.as_str())
        .take(6)
        .collect();
    if suggestions.is_empty() {
        return None;
    }

    let suggestion_list = suggestions.into_iter().fold(
        Column::new().spacing(2).width(Length::Fill),
        |col, suggestion| {
            col.push(
                iced::widget::button(text(suggestion.clone()))
                    .style(theme::button::secondary)
                    .width(Length::Fill)
                    .on_press(ViewMessage::SelectRecoverySuggestion {
                        index,
                        word: suggestion,
                    }),
            )
        },
    );

    let row = index / 4;
    let col = index % 4;
    let top_offset = row as f32 * (RECOVERY_INPUT_ROW_HEIGHT + RECOVERY_GRID_ROW_SPACING)
        + RECOVERY_INPUT_ROW_HEIGHT
        + RECOVERY_OVERLAY_TOP_GAP;
    let left_offset = col as f32 * (RECOVERY_INPUT_WIDTH + RECOVERY_GRID_COL_SPACING);

    Some(
        Column::new()
            .push(Space::new().height(Length::Fixed(top_offset)))
            .push(
                Row::new()
                    .push(Space::new().width(Length::Fill))
                    .push(
                        Container::new(
                            Row::new()
                                .push(Space::new().width(Length::Fixed(left_offset)))
                                .push(
                                    Container::new(suggestion_list)
                                        .width(Length::Fixed(RECOVERY_INPUT_WIDTH))
                                        .padding(6)
                                        .style(theme::card::simple),
                                )
                                .push(Space::new().width(Length::Fill)),
                        )
                        .width(Length::Fixed(RECOVERY_GRID_WIDTH)),
                    )
                    .push(Space::new().width(Length::Fill)),
            )
            .into(),
    )
}

impl Home {
    /// Step 1 body of recovery-phrase restore inside `create_journey_frame`:
    /// 12-word phrase grid with inline validation and no PIN fields yet.
    fn recovery_phrase_step_view(&self) -> Element<'_, ViewMessage> {
        use coincube_ui::widget::TextInput;

        const OVERLAY_BOTTOM_RESERVE: f32 = 140.0;

        let bad_word = self
            .restore_phrase_error
            .as_deref()
            .and_then(|(_, index)| *index);
        let words_locked = self.creating_cube;

        let mut grid = Column::new()
            .spacing(RECOVERY_GRID_ROW_SPACING)
            .align_x(Alignment::Center);

        for row in 0..3 {
            let mut row_widget = Row::new()
                .spacing(RECOVERY_GRID_COL_SPACING)
                .align_y(Alignment::Center);

            for col in 0..4 {
                let index = row * 4 + col;
                let word_value = &self.recovery_words[index];
                let placeholder = format!("{}.", index + 1);

                let text_input = TextInput::new(&placeholder, word_value)
                    .on_input_maybe((!words_locked).then_some(move |input| {
                        ViewMessage::RecoveryWordInput { index, word: input }
                    }))
                    .padding(12)
                    .width(Length::Fixed(RECOVERY_INPUT_WIDTH))
                    .style(if bad_word == Some(index) {
                        theme::text_input::invalid
                    } else {
                        theme::text_input::primary
                    });

                row_widget = row_widget.push(text_input);
            }

            grid = grid.push(row_widget);
        }

        let suggestions_overlay = self
            .recovery_active_index
            .and_then(|index| recovery_suggestions_overlay(&self.recovery_words, index));

        let overlay_layer: Element<ViewMessage> = suggestions_overlay.unwrap_or_else(|| {
            Container::new(Space::new())
                .width(Length::Fill)
                .height(Length::Shrink)
                .into()
        });

        let grid_row: Element<ViewMessage> = Row::new()
            .width(Length::Fill)
            .align_y(Alignment::Center)
            .push(Space::new().width(Length::Fill))
            .push(grid)
            .push(Space::new().width(Length::Fill))
            .into();

        let phrase_error: Element<ViewMessage> = match (
            self.restore_existing.as_deref(),
            self.restore_phrase_error.as_deref(),
        ) {
            (Some((_, name, _)), _) => p2_regular(localized_format!(
                "\"{}\" is already on this device.",
                "\"{}\" ya está en este dispositivo.",
                name
            ))
            .into(),
            (None, Some((message, _))) => Row::new()
                .spacing(8)
                .align_y(Alignment::Center)
                .push(icon::cross_icon().style(theme::text::error))
                .push(p2_regular(message.clone()).style(theme::text::error))
                .into(),
            (None, None) => Space::new().height(Length::Fixed(20.0)).into(),
        };

        let filled = self
            .recovery_words
            .iter()
            .filter(|word| !word.trim().is_empty())
            .count();
        let count = Row::new()
            .width(Length::Fixed(RECOVERY_GRID_WIDTH))
            .align_y(Alignment::Center)
            .push(
                Container::new(
                    p1_regular(localized_copy("Recovery phrase")).style(theme::text::secondary),
                )
                .width(Length::Fill),
            )
            .push(
                p2_regular(localized_format!("{} of 12", "{} de 12", filled))
                    .style(theme::text::secondary),
            );

        let section_base: Element<ViewMessage> = Column::new()
            .width(Length::Fill)
            .align_x(Alignment::Center)
            .push(grid_row)
            .push(Space::new().height(Length::Fixed(14.0)))
            .push(Container::new(phrase_error).width(Length::Fixed(RECOVERY_GRID_WIDTH)))
            .push(Space::new().height(Length::Fixed(OVERLAY_BOTTOM_RESERVE)))
            .into();

        let ghost_context = self.ghost_import.as_ref().map(|ghost| {
            card::inset(
                p2_regular(localized_format!(
                    "Restoring \"{}\"",
                    "Restaurando \"{}\"",
                    catalog_display_name(&ghost.name)
                ))
                .style(theme::text::secondary),
            )
        });

        let subtitle = match &self.ghost_import {
            Some(ghost) if ghost.encryption_pubkey.is_none() => localized_copy(
                "Connect has no key on file for this Cube, so this phrase can't be verified \
                 against it. Continuing will restore the phrase as a new Cube on this device.",
            ),
            Some(_) => localized_copy(
                "Enter the 12-word recovery phrase for this Cube. We'll verify it matches \
                 Connect before you set a PIN on this device.",
            ),
            None => localized_copy(LOCAL_RESTORE_SCOPE),
        };

        Column::new()
            .spacing(16)
            .width(Length::Fixed(RECOVERY_GRID_WIDTH))
            .push_maybe(ghost_context)
            .push_maybe(
                self.error
                    .as_ref()
                    .map(|e| card::inset(text(coincube_ui::locale::notice(e.clone())))),
            )
            .push(h4_bold(localized_copy("Restore from recovery phrase")))
            .push(p1_regular(subtitle).style(theme::text::secondary))
            .push(Space::new().height(Length::Fixed(4.0)))
            // Outside the stack: the suggestions overlay is placed at fixed
            // offsets from the grid's top.
            .push(count)
            .push(Stack::new().push(section_base).push(overlay_layer))
            .into()
    }

    /// Step 1 footer: Cancel on the left; status + Continue (or Open it) on the right.
    fn recovery_phrase_step_footer(&self) -> Element<'_, ViewMessage> {
        use coincube_ui::widget::RowExt;
        let network = launcher_chrome::network_name(self.network);
        let blocker = recovery_phrase_blocker(&self.recovery_words);
        let inline = if self.restore_existing.is_some() {
            Some(localized_copy("Already on this device").to_string())
        } else if self.restore_phrase_error.is_some() {
            Some(localized_copy("Check the words above").to_string())
        } else {
            None
        };
        let status = match inline.as_ref().or(blocker.as_ref()) {
            Some(reason) => localized_format!(
                "Restores on {} · {}",
                "Se restaura en {} · {}",
                network,
                reason
            ),
            None => localized_format!("Restores on {}", "Se restaura en {}", network),
        };
        let can_continue =
            !self.creating_cube && blocker.is_none() && self.restore_existing.is_none();

        Row::new()
            .spacing(12)
            .align_y(Alignment::Center)
            .push(
                button::secondary_action(
                    "tenshu.restore:phrase-cancel",
                    None,
                    coincube_ui::locale::copy("Cancel"),
                    create_journey_focus,
                )
                .width(Length::Shrink)
                .on_press_maybe((!self.creating_cube).then_some(ViewMessage::CancelRecovery)),
            )
            .push(
                Container::new(p2_regular(status).style(theme::text::secondary))
                    .width(Length::Fill),
            )
            .push_maybe(match self.restore_existing.as_deref() {
                Some((_, _, false)) => None,
                Some((id, _, true)) => Some(
                    button::primary_action(
                        "tenshu.restore:phrase-open-existing",
                        None,
                        coincube_ui::locale::copy("Open it"),
                        create_journey_focus,
                    )
                    .width(Length::Shrink)
                    .on_press_maybe(
                        (!self.creating_cube).then(|| ViewMessage::OpenCubeAlreadyHere(id.clone())),
                    ),
                ),
                None => Some(
                    button::primary_action(
                        "tenshu.restore:phrase-continue",
                        None,
                        coincube_ui::locale::copy("Continue"),
                        create_journey_focus,
                    )
                    .width(Length::Shrink)
                    .on_press_maybe(can_continue.then_some(ViewMessage::VerifyRecoveryPhrase)),
                ),
            })
            .into()
    }

    /// Step 2 body of recovery-phrase restore inside `create_journey_frame`:
    /// verified phrase pill, Cube name, and vertically stacked 4-digit PIN +
    /// Confirm PIN fields (so both visibility eye buttons remain fully visible).
    fn recovery_secure_step_view(&self) -> Element<'_, ViewMessage> {
        use coincube_ui::component::form;

        let network = launcher_chrome::network_name(self.network);
        let verified_banner = match &self.ghost_import {
            Some(ghost) if self.ghost_phrase_matched => card::inset(
                Row::new()
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .push(icon::check_icon().style(theme::text::success))
                    .push(p2_regular(localized_format!(
                        "Recovery phrase verified · Matches \"{}\"",
                        "Frase de recuperación verificada · Coincide con \"{}\"",
                        catalog_display_name(&ghost.name)
                    ))),
            ),
            Some(ghost) => card::inset(
                Row::new()
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .push(icon::warning_icon().style(theme::text::warning))
                    .push(p2_regular(localized_format!(
                        "Phrase can't be verified against \"{}\" · Restores as a new Cube",
                        "La frase no se puede verificar con \"{}\" · Se restaurará como un Cube nuevo",
                        catalog_display_name(&ghost.name)
                    ))),
            ),
            None => card::inset(
                Row::new()
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .push(icon::check_icon().style(theme::text::success))
                    .push(p2_regular(localized_format!(
                        "Recovery phrase verified · Ready to restore on {}",
                        "Frase de recuperación verificada · Listo para restaurar en {}",
                        network
                    ))),
            ),
        };

        let pin_status: Element<ViewMessage> =
            match create_cube_pin_match(&self.create_cube_pin, &self.create_cube_pin_confirm) {
                CreatePinMatch::Mismatch => Row::new()
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .push(icon::cross_icon().style(theme::text::error))
                    .push(
                        p2_regular(localized_copy("Doesn't match the PIN you entered."))
                            .style(theme::text::error),
                    )
                    .into(),
                CreatePinMatch::Match => Row::new()
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .push(icon::check_icon().style(theme::text::success))
                    .push(p2_regular(localized_copy("PINs match")).style(theme::text::success))
                    .into(),
                CreatePinMatch::Pending => Space::new().into(),
            };

        fn pin_field<'a>(
            label: &'static str,
            input: Element<'a, ViewMessage>,
        ) -> Element<'a, ViewMessage> {
            Column::new()
                .spacing(6)
                .push(p1_regular(localized_copy(label)).style(theme::text::secondary))
                .push(input)
                .into()
        }

        Column::new()
            .spacing(14)
            .width(Length::Fixed(520.0))
            .push(verified_banner)
            .push_maybe(
                self.error
                    .as_ref()
                    .map(|e| card::inset(text(coincube_ui::locale::notice(e.clone())))),
            )
            .push(h4_bold(localized_copy("Secure this Cube")))
            .push(
                p1_regular(localized_copy(
                    "Set a 4-digit PIN to encrypt this Cube's seed on this device. You'll use \
                     this PIN whenever you unlock the Cube here.",
                ))
                .style(theme::text::secondary),
            )
            .push(
                Column::new()
                    .spacing(6)
                    .push(p1_regular(localized_copy("Cube name")).style(theme::text::secondary))
                    .push(
                        if self.creating_cube {
                            form::Form::new_disabled(
                                coincube_ui::locale::copy("Cube name"),
                                &self.create_cube_name,
                            )
                        } else {
                            form::Form::new(
                                coincube_ui::locale::copy("Cube name"),
                                &self.create_cube_name,
                                ViewMessage::CubeNameEdited,
                            )
                        }
                        .warning(localized_copy("Please enter a name"))
                        .size(20)
                        .padding(10),
                    ),
            )
            // Stacked vertically so neither PIN visibility toggle can collide
            // or get clipped at any window width.
            .push(pin_field(
                "Enter PIN:",
                self.create_cube_pin
                    .face_view_locked_with_ids(self.creating_cube, Some(CREATE_PIN_ENTRY_IDS))
                    .map(ViewMessage::PinInput),
            ))
            .push(pin_field(
                "Confirm PIN:",
                self.create_cube_pin_confirm
                    .face_view_locked_with_ids(self.creating_cube, Some(CREATE_PIN_CONFIRM_IDS))
                    .map(ViewMessage::PinConfirmInput),
            ))
            .push(Container::new(pin_status).height(Length::Fixed(20.0)))
            .into()
    }

    /// Step 2 footer: Back + Cancel on the left; status + Restore Cube on the right.
    fn recovery_secure_step_footer(&self) -> Element<'_, ViewMessage> {
        let network = launcher_chrome::network_name(self.network);
        let blocker = recovery_secure_blocker(
            &self.create_cube_name,
            &self.create_cube_pin,
            &self.create_cube_pin_confirm,
        );
        let can_submit = !self.creating_cube && blocker.is_none();
        let status = if self.creating_cube {
            localized_format!("Restoring on {}…", "Restaurando en {}…", network)
        } else {
            match blocker.as_ref() {
                Some(reason) => localized_format!(
                    "Restores on {} · {}",
                    "Se restaura en {} · {}",
                    network,
                    reason
                ),
                None => localized_format!("Restores on {}", "Se restaura en {}", network),
            }
        };

        Row::new()
            .spacing(12)
            .align_y(Alignment::Center)
            .push(
                button::secondary_action(
                    "tenshu.restore:secure-back",
                    None,
                    coincube_ui::locale::copy("Back"),
                    create_journey_focus,
                )
                .width(Length::Shrink)
                .on_press_maybe((!self.creating_cube).then_some(ViewMessage::RecoveryBackToPhrase)),
            )
            .push(
                button::secondary_action(
                    "tenshu.restore:secure-cancel",
                    None,
                    coincube_ui::locale::copy("Cancel"),
                    create_journey_focus,
                )
                .width(Length::Shrink)
                .on_press_maybe((!self.creating_cube).then_some(ViewMessage::CancelRecovery)),
            )
            .push(
                Container::new(p2_regular(status).style(theme::text::secondary))
                    .width(Length::Fill),
            )
            .push(
                button::primary_action(
                    "tenshu.restore:secure-submit",
                    None,
                    if self.creating_cube {
                        coincube_ui::locale::copy("Restoring…")
                    } else {
                        coincube_ui::locale::copy("Restore Cube")
                    },
                    create_journey_focus,
                )
                .width(Length::Shrink)
                .on_press_maybe(can_submit.then_some(ViewMessage::SubmitRecovery)),
            )
            .into()
    }
}

/// The Cubes recorded on `network_dir`, read from disk.
///
/// No settings file is a network with no Cubes. A record that cannot be read
/// is an error, not an empty list: restoring over a Cube this could not see
/// is what the already-here check exists to stop.
fn local_restore_network_cubes(network_dir: &NetworkDirectory) -> Result<Vec<CubeSettings>, ()> {
    if !network_dir
        .path()
        .join(settings::SETTINGS_FILE_NAME)
        .exists()
    {
        return Ok(Vec::new());
    }
    settings::Settings::from_file(network_dir)
        .map(|settings| settings.cubes)
        .map_err(|_| ())
}

/// The Cube in `cubes` that was made from `mnemonic`'s seed: the rule a
/// Recovery Kit file restore applies before it restores
/// (`recovery_kit_file_restore::existing_cube`), on the master seed's
/// fingerprint alone, since a phrase restore makes a new Cube id. A Cube
/// with no fingerprint recorded cannot be matched. Never logs the phrase.
///
/// `Err` when the phrase derives no signer: then whether its Cube is here
/// is not known, and the caller refuses rather than skip the check.
fn local_restore_seed_match<'a>(
    cubes: &'a [CubeSettings],
    network: ChainId,
    mnemonic: &bip39::Mnemonic,
) -> Result<Option<&'a CubeSettings>, ()> {
    // A signer whose seed is scrubbed when it drops; only the fingerprint
    // leaves this function.
    let signer =
        MasterSigner::from_mnemonic(network.bitcoin_network(), mnemonic.clone()).map_err(|_| ())?;
    let fingerprint =
        signer.fingerprint(&coincube_core::miniscript::bitcoin::secp256k1::Secp256k1::new());
    drop(signer);
    Ok(cubes
        .iter()
        .find(|cube| cube.master_signer_fingerprint == Some(fingerprint)))
}

/// `detail` as a sentence of its own, so it reads apart from the copy
/// around it: a full stop is added when it ends without one.
fn as_sentence(detail: &str) -> String {
    let detail = detail.trim_end();
    if detail.is_empty() || detail.ends_with(['.', '!', '?', '…']) {
        detail.to_string()
    } else {
        format!("{}.", detail)
    }
}

/// The local restore's error when its Cube's settings could not be saved:
/// by then its encrypted seed file and device secret are on this device, so
/// the copy says so rather than that nothing was written.
fn local_restore_settings_failure(error: &str) -> String {
    localized_format!(
        "{} Its encrypted seed is already on this device, but the Cube isn't in this device's list.",
        "{} Su semilla cifrada ya está en este dispositivo, pero el Cube no está en la lista de este dispositivo.",
        as_sentence(error)
    )
}

/// The scope line of the local restore form: native seed Cubes only.
const LOCAL_RESTORE_SCOPE: &str = "Restores a COINCUBE seed Cube from its 12-word recovery \
     phrase. A Vault also needs its Vault descriptor. Passkey Cubes and imported wallets can't \
     be restored here.";

/// "Bitcoin mainnet: 7/7 Cubes on the Estate plan, 2 of them not on this
/// device." for a network named `name` with `local` Cubes on this device
/// (`None` when they could not be counted) and `remote` registered in
/// Connect only. Shared by the Launcher and the kit file restore step.
pub(crate) fn cube_limit_summary(
    name: &str,
    local: Option<usize>,
    remote: usize,
    limit: usize,
    tier: AccountTier,
) -> String {
    let tier = tier.display_name();
    let Some(local) = local else {
        return localized_format!(
            "{name}: {remote} Cubes registered in Connect, of {limit} on the \
                 {tier} plan; this device's Cubes there could not be counted.",
            "{name}: {remote} Cubes registrados en Connect, de {limit} en el plan \
                 {tier}; no se pudieron contar los Cubes de este dispositivo en esa red."
        );
    };
    let total = local + remote;
    let mut summary = if total > limit {
        // Already over (the limit dropped, or the plan changed): say how
        // many the plan includes rather than an impossible ratio.
        if total == 1 {
            localized_format!(
                "You have {total} Cube on {name}; {tier} includes {limit}",
                "Tienes {total} Cube en {name}; {tier} incluye {limit}"
            )
        } else {
            localized_format!(
                "You have {total} Cubes on {name}; {tier} includes {limit}",
                "Tienes {total} Cubes en {name}; {tier} incluye {limit}"
            )
        }
    } else {
        localized_format!(
            "{name}: {}/{limit} Cubes on the {tier} plan",
            "{name}: {}/{limit} Cubes en el plan {tier}",
            total
        )
    };
    if remote > 0 {
        summary.push_str(&localized_format!(
            ", {} of them registered in Connect but not on this device",
            ", {} de ellos registrados en Connect pero no en este dispositivo",
            remote
        ));
    }
    summary.push('.');
    summary
}

/// The refusal at the plan's Cube limit, in the window's language: Create's
/// words, which the phrase restore and the kit file restore use too.
pub(crate) fn cube_limit_refusal(
    name: &str,
    local: Option<usize>,
    remote: usize,
    limit: usize,
    tier: AccountTier,
) -> String {
    // Over the limit after a plan change or the 1/3/10 limits: every
    // existing Cube keeps working (billing v2 decision 8, I8); only new
    // Cubes are blocked.
    if tier == AccountTier::Estate {
        // The top plan has nothing to upgrade to.
        return localized_format!(
            "Cube limit reached. {} Existing Cubes keep working. Delete a \
                 Cube on this network to create more.",
            "Alcanzaste el límite de Cubes. {} Los Cubes existentes siguen \
                 funcionando. Elimina un Cube de esta red para crear más.",
            cube_limit_summary(name, local, remote, limit, tier),
        );
    }
    localized_format!(
        "Cube limit reached. {} Existing Cubes keep working. Upgrade your \
             Connect account or delete a Cube on this network to create more.",
        "Alcanzaste el límite de Cubes. {} Los Cubes existentes siguen \
             funcionando. Mejora tu plan de Connect o elimina un Cube de esta \
             red para crear más.",
        cube_limit_summary(name, local, remote, limit, tier),
    )
}

fn has_existing_wallet(data_dir: &CoincubeDirectory, network: impl Into<ChainId>) -> bool {
    data_dir
        .path()
        .join(network.into().dir_name())
        .join(settings::SETTINGS_FILE_NAME)
        .exists()
}

/// Map a `Task<app::message::Message>` (from ConnectAccountPanel) into a
/// `Task<home::Message>` by extracting the ConnectAccountMessage.
fn map_connect_task(task: Task<app::message::Message>) -> Task<Message> {
    task.map(|app_msg| match app_msg {
        app::message::Message::View(app::view::Message::ConnectAccount(acct_msg)) => {
            Message::View(ViewMessage::ConnectAccount(acct_msg))
        }
        app::message::Message::View(app::view::Message::OpenUrl(url)) => {
            Message::View(ViewMessage::OpenUrl(url))
        }
        // Duress enrollment persistence (Phases 2 & 8): relay to Home, which
        // has the datadir + Cube settings to actually write it.
        app::message::Message::CompleteDuressEnrollment(payload) => {
            Message::PersistDuressEnrollment(payload)
        }
        app::message::Message::ArmLocalDuressCubes(payload) => {
            Message::ArmLocalDuressCubes(payload)
        }
        app::message::Message::ConnectSignedOutBy(reason) => Message::ConnectSignedOutBy(reason),
        // The duress-disable confirmation toast (Issue 2). Home has no toast
        // surface; the Duress panel already reflects the disabled state in its
        // own fields, so swallow it quietly rather than warn.
        app::message::Message::View(app::view::Message::ShowSuccess(_)) => {
            Message::View(ViewMessage::Check)
        }
        _ => {
            log::warn!("[LAUNCHER] Unexpected message from ConnectAccountPanel");
            Message::View(ViewMessage::Check)
        }
    })
}

#[derive(Debug, Clone)]
pub enum Message {
    /// Flips the pulsing Connect light between its bright and dim phase.
    ConnectLightTick,
    /// Connect, not the user, ended the session (from this Launcher's account
    /// panel or relayed by the GUI from another tab).
    ConnectSignedOutBy(crate::app::SignedOutBy),
    GlobalFeatureLoaded(u64, bool),
    RecoveryServiceResolved {
        target: RecoveryServiceTarget,
        session_generation: u64,
        user_id: u32,
        request: u64,
        result: Result<RecoveryServiceDestination, String>,
    },
    View(ViewMessage),
    /// A focus refresh must not replace a form opened while the read ran.
    FocusedCubes {
        for_chain: crate::chain::ChainId,
        res: Result<State, String>,
    },
    /// Bubbles up to the pane on the auth-success edge so it can
    /// broadcast a session re-check to every open Cube tab. Carries
    /// no payload — the Cube tabs read the keyring themselves.
    ConnectSignedInBubble,
    /// Explicit navigation result telling GUI to close the Launcher's Connect
    /// sheet overlay and reveal the Cube catalog (for example after selecting
    /// a remote-only Cube in Recovery Services).
    CloseConnectSheet,
    /// Launch the installer. The trailing `Option<CoincubeClient>`
    /// forwards the home's already-authenticated Connect session
    /// into the installer so steps like `RecoveryKitRestoreStep` don't
    /// demand the user retype email + OTP a second time. `None` means
    /// "home had no Connect session" — the relevant installer step
    /// then falls back to its own auth form.
    Install(CoincubeDirectory, ChainId, UserFlow, Option<CoincubeClient>),
    /// Result of probing a chain directory. `for_chain` is the chain the probe
    /// was started for; a result that arrives after the user has switched
    /// networks is stale and must not replace the current list.
    Checked {
        for_chain: crate::chain::ChainId,
        res: Result<State, String>,
    },
    /// Open a Cube: the datadir, the GUI config read from the Cube's chain
    /// directory, the chain that directory belongs to, and the Cube. The tab
    /// checks that the Cube's own `network` agrees with the directory it was
    /// found in and that this build can run that chain before anything is
    /// unlocked or started.
    Run(
        CoincubeDirectory,
        app::config::Config,
        crate::chain::ChainId,
        CubeSettings,
    ),
    /// The same open, with an immutable floor origin attached before the
    /// asynchronous handoff. GUI validates it before retiring public owners.
    RunFromFloor(
        CoincubeDirectory,
        app::config::Config,
        crate::chain::ChainId,
        CubeSettings,
        u64,
    ),
    /// Open the selected local Cube through its normal unlock path, then show
    /// its existing Cube → Settings → Recovery management screen.
    RunToRecovery(
        CoincubeDirectory,
        app::config::Config,
        crate::chain::ChainId,
        CubeSettings,
    ),
    StartRecovery,
    CubeCreated(Result<CubeSettings, String>),
    /// Relay of `app::Message::CompleteDuressEnrollment` from the Connect panel
    /// hosted here. Home owns the datadir + Cube settings, so it persists the
    /// duress PIN + device code (the panel itself can't). Without this the
    /// enrollment would be silently dropped by `map_connect_task`.
    PersistDuressEnrollment(app::message::DuressEnrollmentPayload),
    /// Relay of `app::Message::ArmLocalDuressCubes` from the Connect panel
    /// hosted here (re-arming newly created Real Cubes or arming a 2nd desktop).
    ArmLocalDuressCubes(app::message::DuressLocalArmPayload),
    /// Window ID extracted for passkey webview.
    PasskeyWindowId(iced_wry::ExtractedWindowId),
    /// Passkey webview manager update.
    PasskeyWebviewUpdate(iced_wry::IcedWryMessage),
    /// Passkey ceremony completed (registration or authentication).
    PasskeyCeremonyResult(Result<CeremonyOutcome, passkey_svc::PasskeyError>),
    /// Cancel an in-progress passkey ceremony.
    CancelPasskeyCeremony,
    /// Poll tick for native (macOS) passkey ceremony.
    NativePasskeyTick,
    /// Result of registering a cube with the remote Connect API.
    CubeRemoteRegistered {
        cube_id: String,
        network: crate::chain::ChainId,
        result: Result<CubeResponse, String>,
    },
    /// Catch-up sync finished.
    ///
    /// `Ok` carries one `(cube_id, outcome)` entry per Cube the round actually
    /// examined — `None` where it synced, `Some(reason)` where the server
    /// refused it. It deliberately speaks for *only* those Cubes: the round
    /// works from a snapshot of the unsynced set taken when it started, so a
    /// Cube created and refused while it was running is not in it and must keep
    /// the reason `CubeRemoteRegistered` recorded.
    ///
    /// `Err` means the round never got that far (the initial `list_cubes`
    /// failed), so it says nothing about any Cube at all and must not be read
    /// as "nothing is wrong".
    CatchUpSyncFinished(Result<Vec<(String, Option<String>)>, ()>),
    /// Result of fetching cube limits from the Connect API.
    CubeLimitsLoaded(Result<CubeLimitsResponse, String>),
    /// Result of updating a cube on the remote Connect API.
    CubeRemoteUpdated {
        cube_id: String,
        network: crate::chain::ChainId,
        result: Result<CubeResponse, String>,
    },
    /// Result of deleting a local cube's Connect backup.
    CubeBackupDeleted(Result<(), String>),
    /// Result of deleting a remote-only cube from the Connect API.
    RemoteCubeDeleted(Result<(), String>),
    /// Result of renaming a cube locally (settings file updated).
    CubeRenamed(Result<(), String>),
    /// Remote-only cubes (on server but not local) computed off the UI thread.
    /// Completion of a `fetch_remote_cubes`. `request_id` is the generation the
    /// fetch claimed; the handler drops anything that isn't the current one, so
    /// out-of-order completions and post-logout stragglers can't apply.
    RemoteCubesLoaded {
        request_id: u64,
        result: Result<Vec<RemoteCube>, String>,
        /// UUIDs of every listed Cube (local ones included) with Connect
        /// features off. Applied only with an `Ok` result.
        connect_off: Vec<String>,
        /// Every listed Cube's ring-mark variation and style, local ones
        /// included. Applied only with an `Ok` result.
        marks: remote_catalog::ListedMarks,
    },
    /// Another network's Cubes, read without touching its directory.
    NetworkCatalogLoaded {
        generation: u64,
        chain: ChainId,
        cubes: Result<Vec<CubeSettings>, String>,
    },
}

#[derive(Debug, Clone)]
pub enum ViewMessage {
    /// Acknowledge a locked native refusal and resume normal launcher policy.
    DismissNativeReturn,
    /// "Not now" on the Connect sheet's signed-out notice: clears the red
    /// light everywhere (the GUI relays it to every tab).
    DismissConnectSignOut,
    /// A message from the creation-time backup step. The payload is the
    /// Settings backup wizard's own message type: `State::CreationBackup`
    /// renders that wizard's views, and this variant is the `fn` mapper they
    /// are parameterised over. Variants that belong to the Settings flow only
    /// (the PIN re-entry gate, `Start`) are inert here — at creation the PIN
    /// was just typed and the seed is already in hand, so there is nothing to
    /// re-authenticate and nothing to decrypt.
    CreationBackup(BackupWalletMessage),
    /// "I'll do this later" — open the bypass screen.
    CreationBackupBypassRequested,
    /// "Back up now" — return to the choice screen from the bypass. The
    /// acknowledgement is reversible while the Cube is still unwritten.
    CreationBackupChoiceRequested,
    /// The bypass acknowledgement checkbox. Bypassing requires an active
    /// acceptance, not a dismissal.
    CreationBackupAcknowledgeBypass(bool),
    /// Accept the acknowledgement and finish creation with no backup. Records
    /// a `CreationBackupBypass` on the Cube so support can answer "did this
    /// user skip the backup?" from the datadir.
    CreationBackupBypassConfirmed,
    /// Leave the backup step without creating anything.
    CancelCreationBackup,
    /// Continue from the backup hub once the seed phrase, a Recovery Kit or
    /// both are done: write the Cube with that evidence.
    CreationBackupContinue,

    // ── "Create your Recovery Kit" ───────────────────────────────────────
    /// "Create Recovery Kit" from [`CreationBackupStep::Choice`] — opens
    /// "Create your Recovery Kit".
    CreationKitRequested,
    /// The password screen's inputs, in the Settings Kit flow's own message
    /// type. Variants belonging to Settings alone are inert here.
    CreationKit(RecoveryKitMessage),
    /// Everything else on "Create your Recovery Kit": its steps, the seal,
    /// and the file and Connect saves with their results.
    CreationKitFlow(creation_kit::CreationKitMessage),
    ImportWallet,
    CreateWallet,
    /// W13 — launch the installer in "restore from Cube Recovery Kit"
    /// mode for a specific remote cube (payload is its `uuid`). The
    /// installer preselects the cube and skips the picker. This is the
    /// password-based recovery path.
    RestoreFromRecoveryKit(String),
    /// Restore the ghost with this `uuid` from a local `.cubekit` file: opens
    /// Import or restore's Recovery Kit file step on the ghost's network.
    RestoreGhostFromKitFile(String),
    /// Import the ghost with this `uuid` from its recovery phrase: the
    /// recovery form, prefilled with its name, reclaims its identity once the
    /// phrase matches it (see [`ghost_import_identity`]).
    ImportGhostWithPhrase(String),
    /// Import or restore's "Restore from recovery phrase": the recovery form
    /// for a new local seed Cube on the launcher's network. No Connect
    /// session or ghost is involved (CDSK-5).
    RestoreFromPhrase,
    /// The local restore found its phrase's Cube already on this device:
    /// leave the form, writing nothing, and open the Cube with this id.
    OpenCubeAlreadyHere(String),
    /// Launch the installer in passwordless owner-keychain ("phone")
    /// restore mode for a specific remote cube. `cube_id` is the numeric
    /// Connect id; `full_cube` picks Full-Cube vs Vault-only scope. Home
    /// forwards this to `UserFlow::RecoverOwnCubeWithPhone`.
    RestoreWithPhone {
        cube_id: u64,
        full_cube: bool,
    },
    /// Open the recovery-method picker for a remote cube (payload is its
    /// `uuid`). Shown only when a cube has *both* a password Recovery Kit
    /// and a phone envelope; the user chooses which to use.
    ShowRecoveryMethodPicker(String),
    /// Dismiss the recovery-method picker without choosing.
    CloseRecoveryMethodPicker,
    ShowCreateCube(bool),
    /// Open or close the Create sheet's network menu.
    CreateNetworkMenu(bool),
    /// Recover with phone's Cube step: list every network's Cubes.
    ShowRestoreAllNetworks(bool),
    /// Recover with phone for a Cube on another network: switch to it first.
    RestoreWithPhoneOn {
        chain: ChainId,
        cube_id: u64,
        full_cube: bool,
    },
    ShowImportBitcoin,
    /// Import or restore's Overview: every way to bring a wallet or Cube in.
    ShowRestoreHub,
    /// Opens or closes the Overview's Advanced restore section.
    ToggleRestoreAdvanced,
    /// Import or restore's kit file path, at its file step.
    RestoreKitFile(KitFileMessage),
    /// Import or restore's Recover with phone path: the Connect Cubes a
    /// paired phone can recover.
    ShowRestorePhone,
    /// Import or restore's Recovery Kit path, with no Cube chosen yet.
    RestoreFromAnyRecoveryKit,
    CubeNameEdited(String),
    CreateCube,
    PinInput(pin_input::Message),
    PinConfirmInput(pin_input::Message),
    SelectNetwork(ChainId),
    StartInstall(ChainId),
    Check,
    /// Retry the initial datadir probe after a failure left Home in
    /// [`State::Unchecked`].
    RetryCheck,
    Run(usize),
    RunCatalog(CubeCatalogKey),
    /// Open from the mounted floor details face, which can turn toward unlock.
    RunFloorCatalog(CubeCatalogKey),
    RenameCatalog(CubeCatalogKey),
    DeleteCatalog(CubeCatalogKey),
    /// List selection, search and focus. Presentation only; see
    /// [`launcher_catalog::CatalogMessage`].
    Catalog(launcher_catalog::CatalogMessage),
    DeleteCube(DeleteCubeMessage),
    ToggleRecoveryCheckBox,
    RecoveryWordInput {
        index: usize,
        word: String,
    },
    SelectRecoverySuggestion {
        index: usize,
        word: String,
    },
    /// Step 1 of recovery-phrase restore: validate the 12 words before asking
    /// for a local encryption PIN.
    VerifyRecoveryPhrase,
    /// Step 2 → Step 1 of recovery-phrase restore: return to the 12-word grid
    /// while scrubbing the PIN inputs.
    RecoveryBackToPhrase,
    SubmitRecovery,
    CancelRecovery,
    /// Open the rename modal for a cube at the given index.
    RenameCube(usize),
    /// Update the name input in the rename modal.
    RenameCubeNameEdited(String),
    /// Confirm the rename and persist it.
    RenameCubeConfirm,
    /// Cancel the rename modal.
    RenameCubeCancel,
    /// Open the Connect sheet on a specific submenu (intercepted by GUI).
    OpenConnect(app::menu::ConnectSubMenu),
    /// Open the heir "Recover a Vault" view inside the Import or restore sheet.
    ShowRecoverVault,
    /// Focus/refresh the Launcher Cube list when returning from another tab.
    FocusLauncher,
    /// Account-level Connect messages (login, plan, security, etc.)
    ConnectAccount(ConnectAccountMessage),
    /// Account action from the GUI-owned sheet; retain the Launcher section.
    ConnectSheetAccount(ConnectAccountMessage),
    /// Heir "Recover a Vault" discovery-surface messages (COIN-377 / PR 1).
    RecoverVault(RecoverVaultMessage),
    /// Toggle light/dark theme
    ToggleTheme,
    /// Open the device-wide preferences sheet over the current screen.
    OpenAppPreferences,
    /// The dock's network activity source, bubbled to the GUI to save. The
    /// Launcher has no hide-balances eye; only open Cubes show one.
    ChangeDevicePreference(crate::app::settings::preferences::PreferenceChange),
    /// Toggle passkey mode for Cube creation (no PIN when enabled).
    TogglePasskeyMode(bool),
    /// Open a URL in the default browser
    OpenUrl(String),
    /// Acknowledge the one-time firmware-advisory incident notice. Persisted,
    /// so the notice never fires again on this install.
    DismissAdvisoryNotice,
}

/// Live Connect Recovery Kit status probed when opening [`DeleteCubeModal`].
/// `CubeSettings::has_recovery_kit()` is a local cache that can lag behind
/// uploads or deletions made on another device, so the modal only promises
/// registration-only deletion when Connect live-confirms [`Self::ConfirmedAbsent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectKitStatus {
    /// Live probe is in flight.
    Checking,
    /// Connect status could not be confirmed (offline, unauthenticated, or probe failed).
    Unknown,
    /// Connect confirmed a Recovery Kit or phone recovery envelope is stored.
    ConfirmedPresent,
    /// Connect confirmed neither a Recovery Kit nor a phone recovery envelope is stored.
    ConfirmedAbsent,
}

async fn probe_connect_kit_status(client: &CoincubeClient, cube_uuid: &str) -> ConnectKitStatus {
    let Ok(cubes) = client.list_cubes().await else {
        return ConnectKitStatus::Unknown;
    };
    let Some(server_cube) = cubes.iter().find(|cube| cube.uuid == cube_uuid) else {
        return ConnectKitStatus::ConfirmedAbsent;
    };
    if server_cube.has_recovery_kit {
        return ConnectKitStatus::ConfirmedPresent;
    }
    match client.get_recovery_kit_status(server_cube.id).await {
        Ok(status) => {
            let has_phone = derive_phone_recovery(status.owner_self.as_ref()).0;
            if status.has_recovery_kit
                || status.has_encrypted_seed
                || status.has_encrypted_wallet_descriptor
                || has_phone
            {
                ConnectKitStatus::ConfirmedPresent
            } else {
                ConnectKitStatus::ConfirmedAbsent
            }
        }
        Err(CoincubeError::NotFound) => ConnectKitStatus::ConfirmedAbsent,
        Err(e) => {
            log::warn!(
                "[LAUNCHER] Connect Recovery Kit status probe failed for delete modal ({}): {}",
                cube_uuid,
                e
            );
            ConnectKitStatus::Unknown
        }
    }
}

#[derive(Debug, Clone)]
pub enum DeleteCubeMessage {
    ShowModal(usize),
    /// [`Self::ShowModal`] for a Cube on `chain`, once a list checked after
    /// this request has its row.
    ShowModalFor {
        cube_id: String,
        chain: ChainId,
    },
    ShowRemoteModal(String), // uuid of remote-only cube
    CloseModal,
    Confirm(String), // Cube ID
    DeleteConnectBackup(bool),
    /// Live Connect Recovery Kit status for the open delete modal visit.
    /// `request_id` binds the probe to the specific visit that started it so a
    /// delayed answer from a closed modal cannot overwrite a reopened one.
    ConnectKitStatusLoaded {
        cube_id: String,
        request_id: u64,
        status: ConnectKitStatus,
    },
    Deleted,
    /// A daemon this Cube left stopping when it was locked has finished, so
    /// a confirmed delete can go ahead. Carries the Cube ID.
    DaemonStopped(String),
    PinInput(pin_input::Message),
    /// How the passkey check a passkey Cube's Delete started ended. `Ok`
    /// admits the delete; `Err` carries the copy to show. Never key material:
    /// the derived seed is dropped inside the task. `attempt` names the check
    /// that produced it, so a result from an earlier check cannot admit a
    /// later one.
    PasskeyChecked {
        cube_id: String,
        attempt: u64,
        result: Result<(), String>,
    },
    // Remote-only cube deletion
    ConfirmRemoteDelete(String), // uuid
    CloseRemoteModal,
    RemoteNameInput(String),
    /// Close the remote delete and start that Cube's restore instead.
    RestoreInstead(String), // uuid
}

struct DeleteCubeModal {
    cube: CubeSettings,
    network_directory: NetworkDirectory,
    wallet_settings: Option<WalletSettings>,
    warning: Option<DeleteError>,
    deleted: bool,
    /// Whether to also delete the cube from the Connect API (frees a cube slot).
    delete_connect_backup: bool,
    /// Whether the user is authenticated and the cube is synced (backup exists).
    can_delete_backup: bool,
    /// Live server confirmation of whether Connect holds a Recovery Kit or
    /// phone recovery envelope for this Cube. Defaults to `Unknown` until a
    /// live probe answers so a stale local cache never promises registration-only.
    connect_kit_status: ConnectKitStatus,
    /// Monotonic request ID of the live kit-status probe for this modal visit.
    connect_kit_request: Option<u64>,
    // `None` means we were not able to determine whether wallet uses internal bitcoind.
    internal_bitcoind: Option<bool>,
    /// Data root. The PIN is verified by decrypting this Cube's seed file, so
    /// the modal needs to reach `<root>/<network>/mnemonics/` — the
    /// `network_directory` above is already one level in.
    datadir_root: std::path::PathBuf,
    pin_input: pin_input::PinInput,
    pin_error: Option<String>,
    /// The passkey check in flight, if any: the system Touch ID sheet is up
    /// and Delete waits for this attempt's answer, and no other's. Cleared
    /// when the check answers or is cancelled.
    passkey_attempt: Option<u64>,
    /// Why the last passkey check did not admit the delete.
    passkey_error: Option<String>,
    /// The PIN was accepted, and the delete waits for a daemon this Cube left
    /// stopping when it was locked.
    waiting_for_stop: bool,
    /// That daemon outlasted the wait, so nothing was deleted. Delete can be
    /// pressed again.
    stop_refused: bool,
}

/// Modal for deleting a remote-only cube (exists on server, not locally).
struct DeleteRemoteCubeModal {
    cube: RemoteCube,
    deleting: bool,
    error: Option<String>,
    /// The name typed to confirm deleting a Cube Connect could restore.
    typed_name: String,
}

/// Copy for a passkey check that did not admit a Cube's Delete.
///
/// Not [`crate::services::passkey::PasskeyError::user_message`]: that copy is
/// about unlocking ("this Cube stayed locked") and points to the Recovery Kit,
/// neither of which fits a delete the user can simply try again. Each message
/// says the Cube was not deleted. The detail goes to the log, so the copy
/// stays fixed and translatable.
fn passkey_delete_message(error: &crate::services::passkey::PasskeyError) -> String {
    use crate::services::passkey::PasskeyError;
    tracing::warn!(%error, "passkey check for Cube delete did not complete");
    match error {
        PasskeyError::Cancelled => "Touch ID was cancelled, so this Cube was not deleted.",
        PasskeyError::CredentialNotFound(_) => {
            "This Mac couldn't find this Cube's passkey, so the Cube was not deleted. \
             Sign in to the Apple ID that created it (with iCloud Keychain on), then try again."
        }
        PasskeyError::AppIdentityMissing(_) => {
            "This copy of COINCUBE can't run the Touch ID check, so this Cube was not \
             deleted. Reinstall COINCUBE from an official release, then try again."
        }
        // macOS 14: trying again can't help, so the copy doesn't suggest it.
        PasskeyError::PlatformUnsupported => {
            "This Mac can't run the passkey check, because passkeys need macOS 15 or \
             later, so this Cube was not deleted. Delete it from a Mac with macOS 15."
        }
        _ => "Couldn't complete the passkey check, so this Cube was not deleted. Try again.",
    }
    .to_string()
}

fn delete_modal_focus(id: Id) -> ViewMessage {
    ViewMessage::Catalog(launcher_catalog::CatalogMessage::Focus(id))
}

fn focus_local_delete_opener(home: &Home, key: &CubeCatalogKey) -> Task<Message> {
    if !launcher_catalog::catalog_visible(home) {
        return Task::none();
    }
    let projection = launcher_catalog::project(home);
    let row = projection
        .locals
        .iter()
        .position(|row| row.key == *key && row.actionable);
    let mounted = row.is_some_and(|index| projection.selected == Some(index));
    if mounted {
        iced::widget::operation::focus(launcher_catalog::delete_id(key))
    } else {
        Task::none()
    }
}

fn focus_remote_delete_opener(home: &Home, uuid: &str) -> Task<Message> {
    if !launcher_catalog::catalog_visible(home) {
        return Task::none();
    }
    let projection = launcher_catalog::project(home);
    let mounted = !projection.floor_eligible(home.catalog.mode)
        && projection.remotes.iter().any(|cube| cube.uuid == uuid);
    if mounted {
        iced::widget::operation::focus(launcher_catalog::remote_delete_id(uuid))
    } else {
        Task::none()
    }
}

fn delete_modal_card(theme: &theme::Theme) -> iced::widget::container::Style {
    let mut style = theme::card::modal(theme);
    style.background = Some(iced::Background::Color(theme.colors.shell.panel));
    style.border.color = theme.colors.shell.line;
    style.border.width = 1.0;
    style.border.radius = 12.0.into();
    style
}

fn delete_modal_danger_text(theme: &theme::Theme) -> iced::widget::text::Style {
    iced::widget::text::Style {
        color: Some(theme.colors.shell.bad),
    }
}

fn delete_modal_danger_button(
    theme: &theme::Theme,
    status: iced::widget::button::Status,
) -> iced::widget::button::Style {
    use iced::widget::button::Status;

    let bad = theme.colors.shell.bad;
    let mut style = theme::button::secondary(theme, status);
    style.border.color = bad;
    style.background = Some(iced::Background::Color(theme.colors.shell.panel));
    match status {
        Status::Active => style.text_color = bad,
        Status::Hovered | Status::Pressed => {
            style.background = Some(iced::Background::Color(bad));
            style.text_color = theme.colors.shell.background;
        }
        Status::Disabled => {
            style.text_color = iced::Color { a: 0.5, ..bad };
            style.border.color = iced::Color { a: 0.5, ..bad };
        }
    }
    style
}

const DELETE_LOCAL_CANCEL_ID: &str = "tenshu.delete-cube:cancel";
const DELETE_LOCAL_CONFIRM_ID: &str = "tenshu.delete-cube:confirm";
const DELETE_REMOTE_CANCEL_ID: &str = "tenshu.delete-remote-cube:cancel";
const DELETE_REMOTE_CONFIRM_ID: &str = "tenshu.delete-remote-cube:confirm";

const DELETE_REMOTE_NAME_ID: &str = "tenshu.delete-remote-cube:name";
const DELETE_REMOTE_RESTORE_ID: &str = "tenshu.delete-remote-cube:restore";

fn delete_modal_callout(theme: &theme::Theme) -> iced::widget::container::Style {
    iced::widget::container::Style {
        background: Some(iced::Background::Color(theme.colors.shell.background)),
        border: iced::Border {
            color: theme.colors.shell.line,
            width: 1.0,
            radius: 10.0.into(),
        },
        ..Default::default()
    }
}

fn delete_modal_warn_icon(theme: &theme::Theme) -> iced::widget::text::Style {
    iced::widget::text::Style {
        color: Some(theme.colors.shell.warn),
    }
}

impl DeleteRemoteCubeModal {
    /// Connect holds a way to restore this Cube here (the test the ghost's
    /// edge uses), so deleting it may take the Cube's only backup with it.
    fn restorable(&self) -> bool {
        launcher_catalog::remote_restore(&self.cube)
            .action
            .is_some()
    }

    /// Delete removes recorded backup material even when this build can't
    /// restore the whole Cube from it.
    fn holds_backup(&self) -> bool {
        self.cube.has_recovery_kit || self.cube.phone_recoverable
    }

    /// A Cube with a backup in Connect is confirmed by typing its name as the
    /// Launcher shows it; one with none needs only the button.
    fn name_confirmed(&self) -> bool {
        !self.holds_backup() || self.typed_name.trim() == catalog_display_name(&self.cube.name)
    }

    fn view(&self) -> Element<Message> {
        let display_name = catalog_display_name(&self.cube.name);
        let restorable = self.restorable();
        let holds_backup = self.holds_backup();
        let network = ChainId::from_api_str(&self.cube.network)
            .map(|chain| chain.label())
            .unwrap_or("Unknown network");
        let backup = localized_copy(match launcher_catalog::remote_recovery(&self.cube) {
            (true, _) => "Recovery Kit in Connect",
            (false, true) => "Phone recovery in Connect",
            (false, false) if self.cube.has_recovery_kit => "Recovery Kit has no Master Seed",
            (false, false) if self.cube.phone_recoverable => "Phone recovery in Connect",
            (false, false) => "No Recovery Kit in Connect",
        });

        let header = Row::new()
            .spacing(16)
            .align_y(Alignment::Center)
            .push(launcher_presenter::ghost_avatar(
                self.cube.cube_mark_style(),
                self.cube.mark_seed().as_deref(),
                44.0,
            ))
            .push(
                Column::new()
                    .spacing(6)
                    .width(Length::Fill)
                    .push(h4_bold(format!(
                        "Delete \u{201c}{}\u{201d} from Connect?",
                        display_name
                    )))
                    .push(
                        p2_regular(format!("{} \u{b7} {}", network, backup))
                            .style(theme::text::secondary),
                    ),
            );

        let consequence = |line: &'static str| {
            Row::new()
                .spacing(10)
                .align_y(Alignment::Center)
                .push(icon::dash_circle_icon().style(theme::text::secondary))
                .push(p1_regular(line))
        };
        let consequences = Column::new()
            .spacing(8)
            .push(consequence("Its Cube slot is freed"))
            .push_maybe(if restorable {
                Some(consequence(
                    "You can\u{2019}t restore it from Connect anymore",
                ))
            } else {
                holds_backup.then(|| consequence("Its backup in Connect is deleted"))
            })
            .push(consequence(
                "Its members, Lightning address and Vault monitoring end",
            ));

        let mut col = Column::new()
            .spacing(0)
            .push(header)
            .push(Space::new().height(24.0))
            .push(p1_regular(
                "It\u{2019}s only in your Connect account, not on this device. \
                 This can\u{2019}t be undone.",
            ))
            .push(Space::new().height(16.0))
            .push(iced::widget::rule::horizontal(1))
            .push(Space::new().height(14.0))
            .push(consequences);

        if holds_backup {
            col = self.add_backup_warning(col, restorable);
        }

        col = col.push(Space::new().height(12.0)).push(
            p2_regular(localized_copy(
                "On another device too? Delete it there, or it registers again \
                 and takes the slot back.",
            ))
            .style(theme::text::secondary),
        );

        if holds_backup {
            use coincube_ui::widget::TextInput;
            let mut input = TextInput::new(&display_name, &self.typed_name)
                .id(DELETE_REMOTE_NAME_ID)
                .padding(12)
                .size(16);
            if !self.deleting {
                input = input
                    .on_input(|s| ViewMessage::DeleteCube(DeleteCubeMessage::RemoteNameInput(s)));
            }
            col = col
                .push(Space::new().height(20.0))
                .push(p1_medium(localized_format!(
                    "Type {} to confirm",
                    "Tipo {} para confirmar",
                    display_name
                )))
                .push(Space::new().height(8.0))
                .push(input);
        }

        if let Some(err) = &self.error {
            let message = match err.as_str() {
                "Cube not found on server" => {
                    "It\u{2019}s already gone from Connect. Another device may have deleted it."
                        .to_string()
                }
                "Not authenticated with Connect" => {
                    "You\u{2019}re signed out of Connect. Sign in again, then delete. \
                     Nothing was deleted."
                        .to_string()
                }
                other => other.to_string(),
            };
            col = col
                .push(Space::new().height(16.0))
                .push(notification::warning(message.clone(), message).width(Length::Fill));
        }

        let delete_btn = button::secondary_action(
            DELETE_REMOTE_CONFIRM_ID,
            None,
            if self.deleting {
                "Deleting\u{2026}"
            } else {
                "Delete from Connect"
            },
            delete_modal_focus,
        )
        .width(Length::Fixed(200.0))
        .style(delete_modal_danger_button)
        .on_press_maybe((!self.deleting && self.name_confirmed()).then(|| {
            ViewMessage::DeleteCube(DeleteCubeMessage::ConfirmRemoteDelete(
                self.cube.uuid.clone(),
            ))
        }));

        let cancel_btn = button::secondary_action(
            DELETE_REMOTE_CANCEL_ID,
            None,
            coincube_ui::locale::copy("Cancel"),
            delete_modal_focus,
        )
        .width(Length::Fixed(120.0))
        .on_press_maybe(
            (!self.deleting)
                .then_some(ViewMessage::DeleteCube(DeleteCubeMessage::CloseRemoteModal)),
        );

        col = col.push(Space::new().height(24.0)).push(
            Row::new()
                .spacing(10)
                .push(Space::new().width(Length::Fill))
                .push(cancel_btn)
                .push(delete_btn),
        );

        Into::<Element<ViewMessage>>::into(
            Container::new(col)
                .padding([32.0, 32.0])
                .width(Length::Fixed(560.0))
                .style(delete_modal_card),
        )
        .map(Message::View)
    }

    fn add_backup_warning<'a>(
        &self,
        col: Column<'a, ViewMessage>,
        restorable: bool,
    ) -> Column<'a, ViewMessage> {
        // Only where this build can restore the Cube is there anything to
        // restore instead.
        let restore_btn = restorable.then(|| {
            button::secondary_compact_action(
                DELETE_REMOTE_RESTORE_ID,
                None,
                "Restore instead",
                delete_modal_focus,
            )
            .on_press_maybe((!self.deleting).then(|| {
                ViewMessage::DeleteCube(DeleteCubeMessage::RestoreInstead(self.cube.uuid.clone()))
            }))
        });
        col.push(Space::new().height(18.0)).push(
            Container::new(
                Row::new()
                    .spacing(12)
                    .align_y(Alignment::Center)
                    .push(icon::warning_icon().style(delete_modal_warn_icon))
                    .push(
                        Column::new()
                            .width(Length::Fill)
                            .spacing(2)
                            .push(p1_bold(localized_copy("Is Connect its only backup?")))
                            .push(p2_regular(localized_copy(if restorable {
                                "Without its recovery phrase or another device, any funds \
                                 in this Cube will be lost. Restore it first if you\u{2019}re \
                                 not sure."
                            } else {
                                "Without its recovery phrase or another device, any funds \
                                 in this Cube will be lost."
                            }))),
                    )
                    .push(restore_btn),
            )
            .padding([12, 14])
            .width(Length::Fill)
            .style(delete_modal_callout),
        )
    }
}

/// Recovery-method picker for a remote cube that can be recovered by *both* a
/// password Recovery Kit and a phone (owner-keychain) envelope. Both restore
/// the same seed/descriptor content — the choice is purely which key unlocks
/// it. Shown only when both methods are available; a cube with a single method
/// launches that flow directly without this step.
struct RecoveryMethodModal {
    cube: RemoteCube,
}

impl RecoveryMethodModal {
    fn view(&self) -> Element<Message> {
        let display_name = catalog_display_name(&self.cube.name);
        let col = Column::new()
            .spacing(15)
            .padding(20)
            .width(Length::Fixed(460.0))
            .push(
                h4_bold(localized_format!(
                    "Recover \"{}\"",
                    "Recuperar \"{}\"",
                    display_name
                ))
                .width(Length::Fill),
            )
            .push(
                p1_regular(localized_copy(
                    "This Cube has two backups. Choose how to recover it — \
                     both restore the same wallet.",
                ))
                .style(theme::text::secondary),
            )
            .push(
                button::secondary(
                    Some(icon::key_icon()),
                    localized_copy("Recover with password"),
                )
                .width(Length::Fill)
                .on_press(ViewMessage::RestoreFromRecoveryKit(self.cube.uuid.clone())),
            )
            .push(
                button::secondary(
                    Some(icon::phone_icon()),
                    localized_copy("Recover with phone"),
                )
                .width(Length::Fill)
                .on_press(ViewMessage::RestoreWithPhone {
                    cube_id: self.cube.id,
                    full_cube: self.cube.phone_full_cube,
                }),
            )
            .push(
                button::secondary(Some(icon::cross_icon()), localized_copy("Cancel"))
                    .width(Length::Fill)
                    .on_press(ViewMessage::CloseRecoveryMethodPicker),
            );

        Into::<Element<ViewMessage>>::into(card::simple(col)).map(Message::View)
    }
}

impl DeleteCubeModal {
    fn new(
        cube: CubeSettings,
        network_directory: NetworkDirectory,
        datadir_root: std::path::PathBuf,
        wallet_settings: Option<WalletSettings>,
        internal_bitcoind: Option<bool>,
        is_authenticated: bool,
    ) -> Self {
        let can_delete_backup = is_authenticated && cube.remote_synced;
        Self {
            cube,
            wallet_settings,
            network_directory,
            datadir_root,
            warning: None,
            deleted: false,
            delete_connect_backup: false,
            can_delete_backup,
            connect_kit_status: ConnectKitStatus::Unknown,
            connect_kit_request: None,
            internal_bitcoind,
            pin_input: pin_input::PinInput::new(),
            pin_error: None,
            passkey_attempt: None,
            passkey_error: None,
            waiting_for_stop: false,
            stop_refused: false,
        }
    }

    /// Whether Delete is confirmed with this Cube's passkey rather than a PIN.
    ///
    /// A passkey Cube has no PIN on any chain, so the confirmation is the
    /// same assertion that unlocks it: Touch ID, or whatever the passkey was
    /// set up with. macOS only, because only macOS can run that ceremony
    /// (`reauth::begin` refuses everywhere else). A passkey Cube carried to
    /// another OS deletes as before, with no prompt, rather than becoming a
    /// Cube that can never be deleted there.
    fn confirms_with_passkey(&self) -> bool {
        cfg!(target_os = "macos") && self.cube.is_passkey_cube()
    }

    /// Start the passkey confirmation. It runs on the UI thread because the
    /// native ceremony is main-thread-only; `reauth::begin` parks it and
    /// hands back a plain future.
    fn begin_passkey_check(&mut self) -> Task<Message> {
        // Unique across the process, not just this modal: closing and
        // reopening Delete builds a new modal, and a success the closed
        // one's check had already received can still be queued. A per-modal
        // counter would restart and let that stale answer match.
        static NEXT_ATTEMPT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

        self.passkey_error = None;
        let cube_id = self.cube.id.clone();
        match crate::services::passkey::reauth::begin(&self.cube) {
            Ok(fut) => {
                let attempt = NEXT_ATTEMPT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.passkey_attempt = Some(attempt);
                Task::perform(
                    async move {
                        // The words are dropped (and zeroized) right here.
                        // What admits the delete is that the assertion
                        // succeeded and derived this Cube's own fingerprint,
                        // which `reauth::begin` enforces. The seed itself
                        // is not wanted, and must not ride in a message iced
                        // will clone.
                        fut.await.map(drop).map_err(|e| passkey_delete_message(&e))
                    },
                    move |result| {
                        Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::PasskeyChecked {
                            cube_id,
                            attempt,
                            result,
                        }))
                    },
                )
            }
            Err(e) => {
                self.passkey_error = Some(passkey_delete_message(&e));
                Task::none()
            }
        }
    }

    /// Cancel a passkey confirmation still in flight, so closing the modal
    /// also takes down the system sheet. Forgetting the attempt is what
    /// stops its answer, if one is already on its way, from admitting
    /// anything.
    fn cancel_passkey_check(&mut self) {
        if self.passkey_attempt.take().is_some() {
            crate::services::passkey::reauth::cancel();
        }
    }

    /// Directories whose daemon a delete must wait for: the Vault's, or an
    /// imported wallet's staged and final ones.
    fn daemon_directories(&self) -> Vec<std::path::PathBuf> {
        let mut directories = Vec::new();
        if let Some(wallet) = &self.wallet_settings {
            directories.push(
                self.network_directory
                    .coincubed_data_directory(&wallet.wallet_id())
                    .path()
                    .to_path_buf(),
            );
        }
        if let Some(import) = &self.cube.bitcoin_import {
            directories.push(
                self.network_directory
                    .path()
                    .join("data")
                    .join(format!(".import-{}", import.operation_id)),
            );
            if let Some(wallet) = import.attachment() {
                directories.push(
                    self.network_directory
                        .coincubed_data_directory(&wallet.wallet_id)
                        .path()
                        .to_path_buf(),
                );
            }
        }
        directories
    }

    /// The confirmed delete, once the PIN or passkey is accepted and no daemon
    /// of this Cube is still stopping.
    fn delete(&mut self) -> Task<Message> {
        // Protect an active Decoy Cube from deletion so a Stealth Decoy Session
        // cannot strand itself in `State::NoCube`, using mundane copy with zero
        // duress telltales.
        if crate::services::duress::decoy::active_decoy_cube_id(&self.datadir_root).as_deref()
            == Some(self.cube.id.as_str())
        {
            self.warning = Some(DeleteError::Io(std::io::Error::other(
                "This Cube is currently busy and can't be removed right now. Try again later.",
            )));
            return Task::none();
        }
        // Never remove a directory a daemon may still write to, and never wait
        // for one here on the UI thread.
        if crate::daemon::stopping::any_stopping(&self.daemon_directories()) {
            self.stop_refused = true;
            return Task::none();
        }
        self.warning = None;

        // Pairing is identifying authorization material. Remove it
        // before deleting the Cube, while its exact identity is known.
        if let Err(error) =
            crate::app::local_mcp::remove_cube_pairings(&self.datadir_root, &self.cube)
        {
            self.warning = Some(DeleteError::Settings(settings::SettingsError::WritingFile(
                error.to_string(),
            )));
            return Task::none();
        }

        // Imported wallets have no Vault id. Their database and
        // journal belong to an exact Cube/import operation, so use
        // the ownership-checked removal path rather than the generic
        // wallet deletion below.
        if self.cube.bitcoin_import.is_some() {
            return self.delete_imported_cube();
        }

        // Delete vault if it exists
        if let Some(wallet_settings) = &self.wallet_settings {
            if let Err(e) =
                Handle::current().block_on(delete_wallet(&self.network_directory, wallet_settings))
            {
                if matches!(e, DeleteError::DaemonStopping) {
                    self.stop_refused = true;
                } else {
                    self.warning = Some(e);
                }
                return Task::none();
            }
        }

        self.delete_cube_settings()
    }

    fn delete_cube_settings(&mut self) -> Task<Message> {
        // Delete the cube from settings
        let network_dir = self.network_directory.clone();
        let cube_id = self.cube.id.clone();
        if let Err(e) = Handle::current().block_on(async {
            settings::update_settings_file(&network_dir, |mut settings| {
                settings.cubes.retain(|cube| cube.id != cube_id);
                // Delete file if both cubes and wallets are empty
                if settings.cubes.is_empty() && settings.wallets.is_empty() {
                    None
                } else {
                    Some(settings)
                }
            })
            .await
        }) {
            self.warning = Some(DeleteError::Settings(e));
        } else {
            self.deleted = true;
            return Task::perform(async {}, |_| {
                Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::Deleted))
            });
        }
        Task::none()
    }

    fn delete_imported_cube(&mut self) -> Task<Message> {
        if let Err(error) =
            Handle::current().block_on(crate::services::bitcoin_import::remove_cube_import(
                &self.network_directory,
                &self.cube,
            ))
        {
            if error == crate::daemon::stopping::STILL_STOPPING {
                self.stop_refused = true;
            } else {
                self.warning = Some(DeleteError::Settings(settings::SettingsError::WritingFile(
                    error,
                )));
            }
            return Task::none();
        }
        self.deleted = true;
        Task::perform(async {}, |_| {
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::Deleted))
        })
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::Confirm(cube_id))) => {
                return self.confirm_delete(cube_id);
            }
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::DaemonStopped(cube_id))) => {
                if cube_id == self.cube.id && self.waiting_for_stop {
                    self.waiting_for_stop = false;
                    return self.delete();
                }
            }
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::DeleteConnectBackup(
                delete,
            ))) => {
                self.delete_connect_backup = delete;
            }
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::ConnectKitStatusLoaded {
                cube_id,
                request_id,
                status,
            })) => {
                if cube_id == self.cube.id && self.connect_kit_request == Some(request_id) {
                    self.connect_kit_status = status;
                }
            }
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::PinInput(msg))) => {
                self.pin_error = None;
                return self.pin_input.update(msg).map(|m| {
                    Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::PinInput(m)))
                });
            }
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::PasskeyChecked {
                cube_id,
                attempt,
                result,
            })) => {
                // Only the check in flight may admit it. A late answer after
                // Cancel, one from an earlier check, or one for another Cube
                // does nothing.
                if cube_id != self.cube.id || self.passkey_attempt != Some(attempt) {
                    return Task::none();
                }
                self.passkey_attempt = None;
                match result {
                    Ok(()) => return self.admit(cube_id),
                    Err(message) => self.passkey_error = Some(message),
                }
            }
            _ => {}
        }
        Task::none()
    }

    fn confirm_delete(&mut self, cube_id: String) -> Task<Message> {
        if cube_id != self.cube.id {
            return Task::none();
        }

        // A passkey Cube has no PIN, so it never takes the PIN path below.
        // Confirming is a fresh assertion with its own passkey, as Settings
        // asks before showing the master seed. A second press while the
        // system sheet is up must not stack another ceremony.
        if self.confirms_with_passkey() {
            if self.passkey_attempt.is_some() {
                return Task::none();
            }
            return self.begin_passkey_check();
        }

        // Verify the PIN before proceeding with deletion. There is no
        // stored PIN hash any more: the check is a trial decryption of
        // this Cube's seed file, which costs ~831 ms. That is a
        // blocking call on the UI thread, consistent with the
        // `block_on(delete_wallet(...))` in `delete` below — this modal
        // has always been synchronous. A confirm dialog that takes a
        // beat to answer is acceptable; a cheap verifier next to an
        // expensive one is not (I1).
        if self.cube.has_pin(&self.datadir_root) {
            let pin = self.pin_input.value();
            let loc = crate::services::unlock::CubeLocation::new(&self.datadir_root, &self.cube);
            // The generic unlock refuses a Bitcoin Blake2b Cube before
            // it reads the PIN (the chain is dormant to it), which
            // left these Cubes undeletable behind an "update Tenshu"
            // notice. Check their PIN with the fork's own trial, as
            // the PIN screen does. Deleting runs nothing on the fork,
            // so the PIN is the whole admission; the fork trial has no
            // duress outcome, so a duress PIN is a wrong PIN here too.
            let attempt = if self.cube.network.is_blake2b() {
                crate::services::unlock::throttle::classify_connect_fork(
                    &self.datadir_root,
                    &loc,
                    &pin,
                )
            } else {
                crate::services::unlock::throttle::classify_regular_pin(
                    &self.datadir_root,
                    &loc,
                    &pin,
                )
            };
            match attempt {
                Ok(crate::services::unlock::throttle::PinAttempt::Classified(
                    crate::services::unlock::PinOutcome::Unlock(_),
                )) => {}
                Ok(crate::services::unlock::throttle::PinAttempt::Locked(remaining)) => {
                    self.pin_error = Some(crate::services::unlock::throttle::lockout_message(
                        remaining,
                    ));
                    self.pin_input.clear();
                    return Task::none();
                }
                // A duress PIN must not delete the Cube here — that
                // would be a quieter, unlogged wipe than the duress
                // path itself, and would confirm to an observer that
                // the PIN meant something. Treat it as a wrong PIN.
                Ok(_) => {
                    self.pin_error = Some("Incorrect PIN. Please try again.".to_string());
                    self.pin_input.clear();
                    return Task::none();
                }
                Err(e) => {
                    // Keystore failures are not wrong PINs (I7).
                    self.pin_error = Some(e.to_string());
                    self.pin_input.clear();
                    return Task::none();
                }
            }
        }

        self.admit(cube_id)
    }

    /// The delete is confirmed and authorized, by PIN, by passkey, or because
    /// the Cube has neither.
    fn admit(&mut self, cube_id: String) -> Task<Message> {
        // Deleting a Cube right after locking it: its daemon may still
        // be stopping in the directories removed below. Wait for that in
        // a task, not in `delete_wallet` on the UI thread.
        self.stop_refused = false;
        let directories = self.daemon_directories();
        if crate::daemon::stopping::any_stopping(&directories) {
            self.waiting_for_stop = true;
            return Task::perform(
                async move {
                    // A wait that runs out is caught by `delete`,
                    // which refuses while the stop is registered.
                    for dir in directories {
                        if !crate::daemon::stopping::wait_for_async(dir).await {
                            break;
                        }
                    }
                },
                move |_| {
                    Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::DaemonStopped(
                        cube_id,
                    )))
                },
            );
        }
        self.delete()
    }

    fn view(&self) -> Element<Message> {
        let passkey = self.confirms_with_passkey();
        // Reads the seed folder, so it is asked once per render, and never
        // for a passkey Cube, which has no PIN.
        let has_pin = !passkey && self.cube.has_pin(&self.datadir_root);
        let auth_ready = if passkey {
            self.passkey_attempt.is_none()
        } else {
            !has_pin || self.pin_input.is_complete()
        };
        let can_delete = auth_ready && self.warning.is_none() && !self.waiting_for_stop;
        let display_name = catalog_display_name(&self.cube.name);
        let mut confirm_button = button::secondary_action(
            DELETE_LOCAL_CONFIRM_ID,
            None,
            coincube_ui::locale::copy("Delete Cube"),
            delete_modal_focus,
        )
        .width(Length::Fixed(200.0))
        .style(delete_modal_danger_button);
        if can_delete {
            confirm_button = confirm_button.on_press(ViewMessage::DeleteCube(
                DeleteCubeMessage::Confirm(self.cube.id.clone()),
            ));
        }

        // Determine what's being deleted
        let has_vault = self.wallet_settings.is_some();

        let help_text_1 = if has_vault {
            format!(
                "Are you sure you want to delete the Cube \"{}\" and all its associated data (including Vault)?",
                display_name,
            )
        } else {
            format!(
                "Are you sure you want to delete the Cube \"{}\"?",
                display_name
            )
        };

        let help_text_2 = match self.internal_bitcoind {
            Some(true) => Some("(The COINCUBE-managed Bitcoin node for this network will not be affected by this action.)"),
            Some(false) => None,
            None if has_vault => Some("(If you are using a COINCUBE-managed Bitcoin node, it will not be affected by this action.)"),
            _ => None,
        };
        let help_text_3 = "WARNING: This cannot be undone.";

        let mut col = Column::new()
            .spacing(10)
            .push(Container::new(
                h4_bold(localized_format!(
                    "Delete Cube \"{}\"",
                    "Borrar Cube \"{}\"",
                    display_name
                ))
                .style(delete_modal_danger_text)
                .width(Length::Fill),
            ))
            .push(Row::new().push(text(help_text_1)))
            .push(help_text_2.map(|t| Row::new().push(p1_regular(t).style(theme::text::secondary))))
            .push(Row::new())
            .push(Row::new().push(text(help_text_3)));

        // Option to also delete the Connect API backup (only when relevant)
        col = self.add_connect_backup_option(col);

        col = self.add_delete_auth_sections(col, passkey, has_pin);

        if self.stop_refused {
            col = col.push(
                Container::new(
                    p1_regular(crate::daemon::stopping::STILL_STOPPING).style(theme::text::warning),
                )
                .center_x(Length::Fill),
            );
        }
        if self.waiting_for_stop {
            col = col.push(
                Container::new(
                    p1_regular(localized_copy(
                        "Finishing locking this Cube before deleting it…",
                    ))
                    .style(theme::text::secondary),
                )
                .center_x(Length::Fill),
            );
        }

        col = col
            .push(
                self.warning.as_ref().map(|w| {
                    notification::warning(w.to_string(), w.to_string()).width(Length::Fill)
                }),
            )
            .push(
                Container::new(if !self.deleted {
                    Row::new()
                        .spacing(10)
                        .push(
                            button::secondary_action(
                                DELETE_LOCAL_CANCEL_ID,
                                None,
                                coincube_ui::locale::copy("Cancel"),
                                delete_modal_focus,
                            )
                            .width(Length::Fixed(120.0))
                            .on_press(ViewMessage::DeleteCube(DeleteCubeMessage::CloseModal)),
                        )
                        .push(confirm_button)
                } else {
                    Row::new()
                        .spacing(10)
                        .push(icon::square_check_icon().style(theme::text::success))
                        .push(
                            text(localized_copy("Cube successfully deleted"))
                                .style(theme::text::success),
                        )
                })
                .align_x(Horizontal::Center)
                .width(Length::Fill),
            );

        Into::<Element<ViewMessage>>::into(
            Container::new(col)
                .padding([28.0, 32.0])
                .width(Length::Fixed(700.0))
                .style(delete_modal_card),
        )
        .map(Message::View)
    }

    fn add_delete_auth_sections<'a>(
        &'a self,
        mut col: Column<'a, ViewMessage>,
        passkey: bool,
        has_pin: bool,
    ) -> Column<'a, ViewMessage> {
        // Passkey confirmation section: no PIN field, since there is no PIN.
        // Delete raises the system sheet, which asks for Touch ID or whatever
        // this passkey was set up with.
        if passkey {
            col = col.push(Space::new().height(Length::Fixed(5.0))).push(
                p1_regular(localized_copy(if self.passkey_attempt.is_some() {
                    "Confirm with Touch ID to delete this Cube. Look for the system prompt."
                } else {
                    "You'll be asked to confirm with Touch ID."
                }))
                .style(theme::text::secondary),
            );
            if let Some(err) = &self.passkey_error {
                col = col.push(
                    Container::new(
                        p1_regular(coincube_ui::locale::notice(err.to_owned()))
                            .style(theme::text::error),
                    )
                    .center_x(Length::Fill),
                );
            }
        }

        // PIN entry section
        if has_pin {
            col = col
                .push(Space::new().height(Length::Fixed(5.0)))
                .push(
                    p1_regular(localized_copy("Enter your PIN to confirm:"))
                        .style(theme::text::secondary),
                )
                .push(
                    Container::new(
                        self.pin_input
                            .view()
                            .map(|m| ViewMessage::DeleteCube(DeleteCubeMessage::PinInput(m))),
                    )
                    .center_x(Length::Fill),
                );
            if let Some(err) = &self.pin_error {
                col = col.push(
                    Container::new(
                        p1_regular(coincube_ui::locale::notice(err.to_owned()))
                            .style(theme::text::error),
                    )
                    .center_x(Length::Fill),
                );
            }
        }
        col
    }

    fn add_connect_backup_option<'a>(
        &self,
        mut col: Column<'a, ViewMessage>,
    ) -> Column<'a, ViewMessage> {
        if self.can_delete_backup {
            // Only promise registration-only deletion when Connect live-confirmed
            // there is no Recovery Kit or phone recovery envelope. A stale local
            // `has_recovery_kit() == false` cache must never claim Connect holds
            // no Recovery Kit, because `remote_delete_after_local` deletes the
            // whole Cube record on Connect.
            let effective_status = match self.connect_kit_status {
                ConnectKitStatus::ConfirmedPresent => ConnectKitStatus::ConfirmedPresent,
                ConnectKitStatus::ConfirmedAbsent => ConnectKitStatus::ConfirmedAbsent,
                ConnectKitStatus::Checking | ConnectKitStatus::Unknown
                    if self.cube.has_recovery_kit() =>
                {
                    ConnectKitStatus::ConfirmedPresent
                }
                other => other,
            };
            let checkbox_label = match effective_status {
                ConnectKitStatus::ConfirmedPresent => localized_copy(
                    "Also delete Connect Recovery Kit & registration (frees a Cube slot)",
                ),
                ConnectKitStatus::ConfirmedAbsent => {
                    localized_copy("Also remove Cube registration from Connect (frees a Cube slot)")
                }
                ConnectKitStatus::Checking | ConnectKitStatus::Unknown => {
                    localized_copy("Also remove from Connect (frees a Cube slot)")
                }
            };
            col = col.push(Space::new().height(Length::Fixed(5.0))).push(
                CheckBox::new(self.delete_connect_backup)
                    .label(checkbox_label)
                    .on_toggle(|checked| {
                        ViewMessage::DeleteCube(DeleteCubeMessage::DeleteConnectBackup(checked))
                    }),
            );
            if self.delete_connect_backup {
                let warning = match effective_status {
                    ConnectKitStatus::ConfirmedPresent => localized_copy(
                        "This Cube's Recovery Kit and registration will be permanently deleted \
                         from Connect. This frees a Cube slot on your account.",
                    ),
                    ConnectKitStatus::ConfirmedAbsent => localized_copy(
                        "Connect does not hold a Recovery Kit for this Cube. Removing the \
                         registration frees a Cube slot; any local .cubekit files and funds are \
                         untouched.",
                    ),
                    ConnectKitStatus::Checking | ConnectKitStatus::Unknown => localized_copy(
                        "This Cube's Connect registration — and any Recovery Kit stored in \
                         Connect — will be permanently deleted. This frees a Cube slot on your \
                         account.",
                    ),
                };
                col = col.push(p1_regular(warning).style(theme::text::warning));
            } else {
                let note = match effective_status {
                    ConnectKitStatus::ConfirmedPresent => None,
                    ConnectKitStatus::ConfirmedAbsent => Some(localized_copy(
                        "Connect holds this Cube's registration only (no Recovery Kit). Make \
                         sure you have your .cubekit file or recovery phrase before deleting.",
                    )),
                    ConnectKitStatus::Checking => Some(localized_copy(
                        "Checking whether Connect holds a Recovery Kit for this Cube… Removing \
                         from Connect deletes the registration and any Recovery Kit stored there.",
                    )),
                    ConnectKitStatus::Unknown => Some(localized_copy(
                        "Couldn't confirm whether Connect holds a Recovery Kit for this Cube. \
                         Removing from Connect can also delete recovery material stored from \
                         another device.",
                    )),
                };
                if let Some(note) = note {
                    col = col.push(p2_regular(note).style(theme::text::secondary));
                }
            }
        }
        col
    }
}

/// Probe the selected network's directory and report through
/// [`Message::Checked`], tagged with the chain it was started for.
fn probe_network_datadir<C: Into<crate::chain::ChainId>>(
    network: C,
    dir: NetworkDirectory,
) -> Task<Message> {
    let for_chain = network.into();
    Task::perform(check_network_datadir(for_chain, dir), move |res| {
        Message::Checked { for_chain, res }
    })
}

/// Another network's Cubes for the Launcher's all-network view. Strictly
/// read-only: unlike [`check_network_datadir`] it creates no directory or
/// config, so browsing never writes to a network. Records that claim another
/// chain are left out, as the open path would refuse them.
async fn read_network_catalog(
    chain: ChainId,
    dir: NetworkDirectory,
) -> Result<Vec<CubeSettings>, String> {
    if !dir.path().join(settings::SETTINGS_FILE_NAME).exists() {
        return Ok(Vec::new());
    }
    match settings::Settings::from_file(&dir) {
        Ok(settings) => Ok(settings
            .cubes
            .into_iter()
            .filter(|cube| cube.network == chain)
            .collect()),
        Err(e) => {
            tracing::warn!("Couldn't read the {} Cube list: {}", chain, e);
            Err(e.to_string())
        }
    }
}

/// Probe `path` — the directory of `source` — and load the Cubes stored there.
/// The returned [`State::Cubes`] carries `source` so nothing downstream has to
/// trust a record's own `network` field about where it lives.
async fn check_network_datadir(
    source: crate::chain::ChainId,
    path: NetworkDirectory,
) -> Result<State, String> {
    // Fork discovery is read-only. Admission, not browsing, creates its files.
    if source.is_blake2b() {
        if !path.path().join(settings::SETTINGS_FILE_NAME).exists() {
            return Ok(State::NoCube { create_cube: false });
        }
        let settings = settings::Settings::from_file(&path).map_err(|e| e.to_string())?;
        return Ok(State::Cubes {
            cubes: settings.cubes,
            create_cube: false,
            source,
        });
    }
    // Ensure the network directory exists
    if let Err(e) = tokio::fs::create_dir_all(path.path()).await {
        return Err(format!(
            "Failed to create directory {}: {}",
            path.path().to_string_lossy(),
            e
        ));
    }

    let mut config_path = path.clone().path().to_path_buf();
    config_path.push(app::config::DEFAULT_FILE_NAME);

    if let Err(e) = app::Config::from_file(&config_path) {
        if e == app::config::ConfigError::NotFound {
            // Create default config file
            let default_config = app::Config::new(false);
            if let Err(e) = default_config.to_file(&config_path) {
                return Err(format!("Failed to create default GUI config file: {}", e));
            }
            return Ok(State::NoCube { create_cube: false });
        } else {
            return Err(format!(
                "Failed to read GUI configuration file in the directory: {}",
                path.path().to_string_lossy()
            ));
        }
    }

    let mut daemon_config_path = path.clone().path().to_path_buf();
    daemon_config_path.push("daemon.toml");

    validate_existing_network_daemon_config(&daemon_config_path)?;

    // Try to load cubes from settings
    match settings::Settings::from_file(&path) {
        Ok(s) => {
            // All cubes are required to have PINs
            if s.cubes.is_empty() {
                Ok(State::NoCube { create_cube: false })
            } else {
                Ok(State::Cubes {
                    cubes: s.cubes,
                    create_cube: false,
                    source,
                })
            }
        }
        Err(settings::SettingsError::NotFound) => Ok(State::NoCube { create_cube: false }),
        Err(e) => Err(format!("Failed to read settings: {}", e)),
    }
}

fn validate_existing_network_daemon_config(
    daemon_config_path: &std::path::Path,
) -> Result<(), String> {
    if daemon_config_path.exists() {
        coincubed::config::Config::from_file(Some(daemon_config_path.to_path_buf())).map_err(
            |e| match e {
                ConfigError::FileNotFound | ConfigError::DatadirNotFound => {
                    format!(
                        "Failed to read daemon configuration file in the directory: {}",
                        daemon_config_path.to_string_lossy()
                    )
                }
                ConfigError::ReadingFile(e) => {
                    if e.starts_with("Parsing configuration file: Error parsing descriptor") {
                        "There is an issue with the configuration for this network. You most likely use a descriptor containing one or more public key(s) without origin.".to_string()
                    } else {
                        format!(
                            "Failed to read daemon configuration file in the directory: {}",
                            daemon_config_path.to_string_lossy()
                        )
                    }
                }
                ConfigError::UnexpectedDescriptor(_) => {
                    "There is an issue with the configuration for this network. You most likely use a descriptor containing one or more public key(s) without origin.".to_string()
                }
                ConfigError::Unexpected(e) => {
                    format!("Unexpected {}", e)
                }
            },
        )?;
    }
    Ok(())
}

#[cfg(all(test, feature = "mcp-proposals"))]
mod native_return_tests;

#[cfg(test)]
mod network_catalog_tests {
    use super::*;

    #[tokio::test]
    async fn reading_another_network_never_writes_to_it() {
        let root = std::env::temp_dir().join(format!("catalog-{}", uuid::Uuid::new_v4()));
        let datadir = CoincubeDirectory::new(root.clone());
        let dir = datadir.network_directory(ChainId::Testnet4);
        assert!(read_network_catalog(ChainId::Testnet4, dir.clone())
            .await
            .unwrap()
            .is_empty());
        assert!(
            !dir.path().exists(),
            "browsing must not create the network's directory"
        );

        std::fs::create_dir_all(dir.path()).unwrap();
        let settings = settings::Settings {
            cubes: vec![
                CubeSettings::new_with_raw_id("t1".into(), "Lab".into(), ChainId::Testnet4),
                // A record claiming another chain is left out, as opening would.
                CubeSettings::new_with_raw_id("x".into(), "Stray".into(), ChainId::Bitcoin),
            ],
            ..Default::default()
        };
        std::fs::write(
            dir.path().join(settings::SETTINGS_FILE_NAME),
            serde_json::to_vec(&settings).unwrap(),
        )
        .unwrap();
        let cubes = read_network_catalog(ChainId::Testnet4, dir.clone())
            .await
            .unwrap();
        assert_eq!(
            cubes.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
            ["t1"]
        );
        std::fs::remove_dir_all(root).ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use crate::{app::state::connect::ConnectFlowStep, services::coincube::User};

    fn owner_self(has_recipient: bool, tier: &str, kinds: &[&str]) -> OwnerSelfRecoverySummary {
        OwnerSelfRecoverySummary {
            has_recipient,
            tier: tier.to_string(),
            envelope_kinds: kinds.iter().map(|k| k.to_string()).collect(),
            updated_at: None,
        }
    }

    fn test_datadir() -> CoincubeDirectory {
        CoincubeDirectory::new(PathBuf::new())
    }

    /// D2 (`plans/PLAN-vault-identity-unification.md`): the Cubes list shows
    /// the vault's *fingerprint* — the same id as Vault settings, the pairing
    /// QR, and Keychain — and shows **no** id rather than falling back to the
    /// descriptor checksum when it isn't known yet. The checksum fallback
    /// (`Vault: Coincube-njhdtwde`) is the bug this replaced: it rendered a
    /// local storage key as though it identified the vault.
    #[test]
    fn the_cubes_list_shows_the_vault_fingerprint_and_never_the_checksum() {
        use crate::app::settings::{VaultIdentity, WalletId};

        let no_vault = CubeSettings::new("Empty".to_string(), Network::Bitcoin);
        assert_eq!(vault_subtitle(&no_vault), "No Vault configured");

        // A Cube attached before `vault_fingerprint` existed: known Vault,
        // unknown id, until the backfill runs on its first open.
        let checksum = "njhdtwde".to_string();
        let pre_backfill =
            CubeSettings::new("Legacy".to_string(), Network::Bitcoin).with_vault(VaultIdentity {
                wallet_id: WalletId::new(checksum.clone(), Some(1)),
                fingerprint: None,
            });
        let subtitle = vault_subtitle(&pre_backfill);
        assert_eq!(subtitle, "Vault configured");
        assert!(
            !subtitle.contains(&checksum),
            "the descriptor checksum is a storage key and must never be shown as a vault id"
        );

        let identified =
            CubeSettings::new("Family".to_string(), Network::Bitcoin).with_vault(VaultIdentity {
                wallet_id: WalletId::new(checksum.clone(), Some(1)),
                fingerprint: Some("8099ee80".to_string()),
            });
        let subtitle = vault_subtitle(&identified);
        assert_eq!(subtitle, "Vault 8099ee80");
        assert!(!subtitle.contains(&checksum));
    }

    pub(super) fn home() -> Home {
        Home::new(test_datadir(), Some(Network::Bitcoin)).0
    }

    /// A restore that left from the installer's path list opens that path
    /// over the checked list, through the path's own message, and only once.
    #[test]
    fn a_restore_left_from_its_path_list_opens_that_path() {
        use crate::installer::RestoreDestination;
        for (destination, opens) in [
            (RestoreDestination::Overview, "ShowRestoreHub"),
            (RestoreDestination::ImportBitcoin, "ShowImportBitcoin"),
            (RestoreDestination::Kit, "RestoreFromAnyRecoveryKit"),
            (RestoreDestination::KitFile, "RestoreKitFile(Show)"),
            (RestoreDestination::Phone, "ShowRestorePhone"),
        ] {
            let mut home = home();
            home.open_restore_destination(destination);
            let checked = || Message::Checked {
                for_chain: ChainId::Bitcoin,
                res: Ok(State::NoCube { create_cube: false }),
            };
            let next = drain(home.update(checked()));
            let opened: Vec<_> = next
                .iter()
                .filter_map(|message| match message {
                    Message::View(view) => Some(format!("{view:?}")),
                    _ => None,
                })
                .collect();
            assert_eq!(opened, [opens], "{:?}", destination);
            assert!(drain(home.update(checked()))
                .iter()
                .all(|message| !matches!(message, Message::View(_))));
        }

        let mut home = home();
        home.open_restore_destination(RestoreDestination::Overview);
        for message in drain(home.update(Message::Checked {
            for_chain: ChainId::Bitcoin,
            res: Ok(State::NoCube { create_cube: false }),
        })) {
            drop(home.update(message));
        }
        assert!(home.restore_hub && home.showing_create_form());
    }

    #[test]
    fn blake2b_create_goes_through_the_cube_journey() {
        let mut home = home();
        enable_btcb2(&mut home);
        home.network = ChainId::BitcoinBlake2b;
        home.state = State::NoCube { create_cube: true };

        // The sheet opens on the Cube step, as on Bitcoin. Nothing starts
        // the Vault installer: the Vault is created inside the Cube.
        let next = drain(home.update(Message::View(ViewMessage::CreateNetworkMenu(true))));
        assert!(!next
            .iter()
            .any(|message| matches!(message, Message::Install(..))));
        assert!(home.create_network_menu);
        assert!(home.error.is_none());

        drop(home.update(Message::View(ViewMessage::CubeNameEdited("Fork".into()))));
        assert_eq!(home.create_cube_name.value, "Fork");
        drop(home.update(Message::View(ViewMessage::TogglePasskeyMode(false))));
        assert!(
            home.error.is_none(),
            "PIN or passkey is a Cube choice here too"
        );

        // An incomplete Cube form creates nothing and installs nothing.
        assert!(!drain(home.update(Message::View(ViewMessage::CreateCube)))
            .iter()
            .any(|message| matches!(message, Message::Install(..))));

        // The fresh-fork installer route is gone from Home.
        assert!(
            !drain(home.update(Message::View(ViewMessage::CreateWallet)))
                .iter()
                .any(|message| matches!(message, Message::Install(..)))
        );
    }

    #[test]
    fn blake2b_verified_backup_continue_schedules_persistence() {
        for chain in [ChainId::BitcoinBlake2b, ChainId::BitcoinBlake2bTestnet4] {
            for confirmed in [false, true] {
                let mut home = home();
                enable_btcb2(&mut home);
                home.network = chain;
                home.state = State::CreationBackup(CreationBackupStep::Choice);
                home.creation_backup_words = Some(zeroize::Zeroizing::new(
                    bip39::Mnemonic::from_entropy(&[0; 16])
                        .unwrap()
                        .words()
                        .map(str::to_owned)
                        .collect(),
                ));
                home.creation_seed_confirmed = confirmed;

                let task = home.update(Message::View(ViewMessage::CreationBackupContinue));
                // Inspect, but never poll, the real CubeCreated persistence
                // task: this test must not access the OS keystore or disk.
                assert_eq!(iced_runtime::task::into_stream(task).is_some(), confirmed);
                assert_eq!(home.creating_cube, confirmed);
                assert!(home.error.is_none());
            }
        }
    }

    #[test]
    fn blake2b_backup_continue_refuses_a_now_unavailable_chain() {
        for chain in [ChainId::BitcoinBlake2b, ChainId::BitcoinBlake2bTestnet4] {
            let mut home = home();
            enable_btcb2(&mut home);
            home.network = chain;
            home.state = State::CreationBackup(CreationBackupStep::Choice);
            home.creation_seed_confirmed = true;
            // Availability can change while the user is on the backup hub.
            home.connect_account.bitcoin_blake2b_opt_in = false;
            let task = home.update(Message::View(ViewMessage::CreationBackupContinue));
            assert!(iced_runtime::task::into_stream(task).is_none());
            assert!(!home.creating_cube);
            assert_eq!(
                home.error.as_deref(),
                home.chain_availability(chain).reason()
            );
        }
    }

    #[test]
    fn a_late_network_probe_preserves_creation_opened_after_network_selection() {
        for with_cubes in [false, true] {
            let mut home = home();
            home.developer_mode = true;
            home.state = State::NoCube { create_cube: false };
            drop(home.update(Message::View(ViewMessage::SelectNetwork(ChainId::Signet))));
            assert!(!home.create_network_selection_pending);
            drop(home.update(Message::View(ViewMessage::ShowCreateCube(true))));
            drop(home.update(Message::View(ViewMessage::CubeNameEdited("Travel".into()))));
            let checked = || Message::Checked {
                for_chain: ChainId::Signet,
                res: Ok(if with_cubes {
                    State::Cubes {
                        cubes: vec![CubeSettings::new("Existing".into(), ChainId::Signet)],
                        create_cube: false,
                        source: ChainId::Signet,
                    }
                } else {
                    State::NoCube { create_cube: false }
                }),
            };
            drop(home.update(checked()));
            assert!(
                home.showing_create_form(),
                "late probe hid explicit creation"
            );
            assert_eq!(home.create_cube_name.value, "Travel");
            assert!(!home.create_network_selection_pending);

            drop(home.update(Message::View(ViewMessage::ShowCreateCube(false))));
            drop(home.update(checked()));
            assert!(
                !home.showing_create_form(),
                "late probe reopened cancelled creation"
            );
            assert!(launcher_catalog::catalog_visible(&home));
        }
    }

    #[test]
    fn create_network_probe_keeps_the_form_after_stale_result() {
        let mut home = home();
        home.developer_mode = true;
        home.state = State::Cubes {
            cubes: vec![CubeSettings::new("Existing".into(), ChainId::Bitcoin)],
            create_cube: true,
            source: ChainId::Bitcoin,
        };
        drop(home.update(Message::View(ViewMessage::SelectNetwork(ChainId::Signet))));
        assert_eq!(home.network, ChainId::Signet);
        assert!(home.create_network_selection_pending);

        drop(home.update(Message::Checked {
            for_chain: ChainId::Bitcoin,
            res: Ok(State::NoCube { create_cube: false }),
        }));
        assert!(home.create_network_selection_pending);

        drop(home.update(Message::Checked {
            for_chain: ChainId::Signet,
            res: Ok(State::Cubes {
                cubes: vec![CubeSettings::new("Signet cube".into(), ChainId::Signet)],
                create_cube: false,
                source: ChainId::Signet,
            }),
        }));
        assert!(matches!(
            home.state,
            State::Cubes {
                create_cube: true,
                source: ChainId::Signet,
                ..
            }
        ));
        assert!(!home.create_network_selection_pending);
    }

    #[test]
    fn create_journey_actions_route_focus_through_catalog() {
        let id = Id::new("tenshu.create:network-continue");
        assert!(matches!(
            create_journey_focus(id.clone()),
            ViewMessage::Catalog(launcher_catalog::CatalogMessage::Focus(target)) if target == id
        ));
        // The Action widget owns Enter/Space and disabled-action behavior;
        // its keyboard tests exercise those semantics in coincube-ui.
    }

    #[test]
    fn create_network_menu_opens_on_the_cube_step_only() {
        let mut home = home();
        home.state = State::NoCube { create_cube: true };
        drop(home.update(Message::View(ViewMessage::CreateNetworkMenu(true))));
        assert!(home.create_network_menu);
        // Closing returns focus to the header's network control.
        let close_messages =
            drain(home.update(Message::View(ViewMessage::CreateNetworkMenu(false))));
        assert!(!home.create_network_menu);
        assert!(matches!(
            close_messages.as_slice(),
            [Message::View(ViewMessage::Catalog(launcher_catalog::CatalogMessage::Focus(id)))]
                if id == &Id::new(restore_frame::NETWORK_CONTROL_ID)
        ));

        // Once the Cube is being written the chip is static.
        home.creating_cube = true;
        drop(home.update(Message::View(ViewMessage::CreateNetworkMenu(true))));
        assert!(!home.create_network_menu);
        home.creating_cube = false;

        // Import or restore's Overview re-filters on a change, but an
        // import under way keeps its network.
        home.restore_hub = true;
        drop(home.update(Message::View(ViewMessage::CreateNetworkMenu(true))));
        assert!(home.create_network_menu);
        drop(home.update(Message::View(ViewMessage::CreateNetworkMenu(false))));
        home.restore_hub = false;
        home.pending_bitcoin_import = Some(Box::new(BitcoinImport::pending()));
        drop(home.update(Message::View(ViewMessage::CreateNetworkMenu(true))));
        assert!(!home.create_network_menu);
    }

    #[test]
    fn selected_create_network_remains_keyboard_actionable_without_reprobing() {
        assert!(matches!(
            create_network_row_action(ChainId::Bitcoin, true, true),
            Some(ViewMessage::CreateNetworkMenu(false))
        ));
        assert!(matches!(
            create_network_row_action(ChainId::Signet, true, false),
            Some(ViewMessage::SelectNetwork(ChainId::Signet))
        ));
        assert!(create_network_row_action(ChainId::Bitcoin, false, true).is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn selected_create_network_is_in_rendered_tab_order() {
        use iced::advanced::{
            layout,
            renderer::Headless,
            widget::operation::{self, focusable, Outcome},
            widget::{Operation, Tree},
            Layout,
        };

        #[derive(Default)]
        struct Focusables {
            actions: Vec<Id>,
            scrolls: Vec<Id>,
        }
        impl Operation for Focusables {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
            fn focusable(
                &mut self,
                id: Option<&Id>,
                _: iced::Rectangle,
                _: &mut dyn iced::advanced::widget::operation::Focusable,
            ) {
                if let Some(id) = id {
                    self.actions.push(id.clone());
                }
            }
            fn scrollable(
                &mut self,
                id: Option<&Id>,
                _: iced::Rectangle,
                _: iced::Rectangle,
                _: iced::Vector,
                _: &mut dyn iced::advanced::widget::operation::Scrollable,
            ) {
                if let Some(id) = id {
                    self.scrolls.push(id.clone());
                }
            }
        }

        let mut home = home();
        home.state = State::NoCube { create_cube: true };
        home.developer_mode = true;
        home.refresh_displayed_networks();
        home.create_network_menu = true;
        let mut element = home.create_journey_view();
        let renderer = <iced::Renderer as Headless>::new(
            coincube_ui::font::REGULAR,
            iced::Pixels(14.0),
            Some("tiny-skia"),
        )
        .await
        .expect("software renderer");
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1024.0, 768.0)),
        );
        let mut focusables = Focusables::default();
        element
            .as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut focusables);
        assert!(focusables
            .actions
            .contains(&Id::new("tenshu.create:network:mainnet")));
        assert!(focusables.scrolls.contains(&Id::new(CREATE_BODY_SCROLL_ID)));

        let focused_id = create_network_row_id(ChainId::Bitcoin);
        let mut focus: Box<dyn Operation<()>> = Box::new(focusable::focus(focused_id.clone()));
        loop {
            element.as_widget_mut().operate(
                &mut tree,
                Layout::new(&node),
                &renderer,
                &mut operation::black_box(focus.as_mut()),
            );
            match focus.finish() {
                Outcome::Chain(next) => focus = next,
                Outcome::None | Outcome::Some(()) => break,
            }
        }
        let mut before: Box<dyn Operation<Id>> = Box::new(focusable::find_focused());
        let initially_focused = loop {
            element.as_widget_mut().operate(
                &mut tree,
                Layout::new(&node),
                &renderer,
                &mut operation::black_box(before.as_mut()),
            );
            match before.finish() {
                Outcome::None => break None,
                Outcome::Some(id) => break Some(id),
                Outcome::Chain(next) => before = next,
            }
        };
        assert_eq!(initially_focused, Some(focused_id.clone()));
        drop(element);

        // A switch across live/test groups changes the header's tag, but the
        // open menu stays at the same tree index and retains row focus.
        home.network = ChainId::Testnet4;
        let mut element = home.create_journey_view();
        tree.diff(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1024.0, 768.0)),
        );
        let mut after_focusables = Focusables::default();
        element.as_widget_mut().operate(
            &mut tree,
            Layout::new(&node),
            &renderer,
            &mut after_focusables,
        );
        assert!(after_focusables.actions.contains(&focused_id));
        let mut find: Box<dyn Operation<Id>> = Box::new(focusable::find_focused());
        let restored = loop {
            element.as_widget_mut().operate(
                &mut tree,
                Layout::new(&node),
                &renderer,
                &mut operation::black_box(find.as_mut()),
            );
            match find.finish() {
                Outcome::None => break None,
                Outcome::Some(id) => break Some(id),
                Outcome::Chain(next) => find = next,
            }
        };
        assert_eq!(restored, Some(focused_id));
    }

    #[test]
    fn empty_home_waits_for_explicit_creation_after_probe() {
        let mut home = home();
        assert!(matches!(home.state, State::Unchecked));
        assert!(!home.showing_create_journey());

        home.state = State::NoCube { create_cube: false };
        assert!(!home.showing_create_journey());
        assert!(launcher_catalog::catalog_visible(&home));
        drop(home.update(Message::View(ViewMessage::ShowCreateCube(true))));
        assert!(home.showing_create_journey());
    }

    #[cfg(all(feature = "integration-tests", target_os = "macos"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn protected_recovery_control_layout_tracks_visible_testnet_views() {
        use crate::qa_recovery_controls::mapped_roles;

        let mut home = home();
        home.advisory_notice = None;
        home.network = ChainId::Testnet4;
        home.state = State::NoCube { create_cube: false };
        home.server_cube_limit = Some(2);

        let launcher = mapped_roles(home.qa_public_recovery_stage(), home.view()).await;
        assert_eq!(launcher, ["create_cube", "open_restore"]);

        let _ = home.update(Message::View(ViewMessage::ShowCreateCube(true)));
        home.passkey_mode = false;
        let create = mapped_roles(home.qa_public_recovery_stage(), home.view()).await;
        assert!(create.contains(&"close_create"), "{:?}", create);
        assert!(create.contains(&"create_name"), "{:?}", create);
        for role in [
            "create_pin_0",
            "create_pin_1",
            "create_pin_2",
            "create_pin_3",
            "create_pin_confirm_0",
            "create_pin_confirm_1",
            "create_pin_confirm_2",
            "create_pin_confirm_3",
        ] {
            assert!(create.contains(&role), "{:?}", create);
        }
        assert!(!create.contains(&"submit_create"));

        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        let hub = mapped_roles(home.qa_public_recovery_stage(), home.view()).await;
        assert!(hub.contains(&"restore_kit_file"), "{:?}", hub);
        assert!(!hub.contains(&"create_cube"));
        drop(home.update(Message::View(ViewMessage::RestoreKitFile(
            KitFileMessage::Show,
        ))));
        let file_stage = home.qa_public_recovery_stage();
        assert!(matches!(
            file_stage,
            crate::qa_recovery_controls::Stage::RestoreKitFile
        ));
        let file_controls = mapped_roles(file_stage, home.view()).await;
        assert!(file_controls.contains(&"choose_kit_file"));

        // Blake2b's ordinary file row is disabled in the native view. Only
        // the Connect entry can start a Recovery Kit restore on that chain.
        let mut blake2b = signed_in_home();
        blake2b.advisory_notice = None;
        enable_btcb2(&mut blake2b);
        blake2b.global_blake2b_enabled = true;
        blake2b.developer_mode = true;
        blake2b.network = ChainId::BitcoinBlake2bTestnet4;
        blake2b.state = State::NoCube { create_cube: false };
        blake2b.remote_cubes = vec![connect_cube(1, ChainId::BitcoinBlake2bTestnet4, true)];
        drop(blake2b.update(Message::View(ViewMessage::ShowRestoreHub)));
        let blake2b_stage = blake2b.qa_public_recovery_stage();
        assert!(
            matches!(
                blake2b_stage,
                crate::qa_recovery_controls::Stage::RestoreHub
            ),
            "Blake2b restore stage: {:?}",
            blake2b_stage
        );
        let blake2b_hub = mapped_roles(blake2b.qa_public_recovery_stage(), blake2b.view()).await;
        assert!(
            blake2b_hub.contains(&"restore_kit_connect"),
            "{:?}",
            blake2b_hub
        );
        assert!(!blake2b_hub.contains(&"restore_kit_file"));

        home.network = ChainId::Bitcoin;
        assert!(mapped_roles(home.qa_public_recovery_stage(), home.view())
            .await
            .is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unchecked_home_renders_loading_without_creation_actions() {
        use iced::advanced::{
            layout,
            renderer::Headless,
            widget::{Id, Operation, Tree},
            Layout,
        };

        #[derive(Default)]
        struct Labels(Vec<String>);
        impl Operation for Labels {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
            fn text(&mut self, _: Option<&Id>, _: iced::Rectangle, text: &str) {
                self.0.push(text.to_owned());
            }
        }

        let mut home = home();
        home.advisory_notice = None;
        assert!(matches!(home.state, State::Unchecked));
        let mut element = home.view();
        let renderer = <iced::Renderer as Headless>::new(
            coincube_ui::font::REGULAR,
            iced::Pixels(14.0),
            Some("tiny-skia"),
        )
        .await
        .expect("software renderer");
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1024.0, 768.0)),
        );
        let mut labels = Labels::default();
        element
            .as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut labels);
        assert!(labels.0.iter().any(|label| label == "Checking for Cubes"));
        assert!(!labels
            .0
            .iter()
            .any(|label| label == "Create Cube" || label == "Create a new Cube"));

        // A datadir probe error while still Unchecked surfaces the error and a
        // retry action instead of spinning on "Checking for Cubes" forever.
        drop(element);
        drop(home.update(Message::Checked {
            for_chain: ChainId::Bitcoin,
            res: Err("disk read error".into()),
        }));
        assert!(home.check_failed);
        let mut failed = home.view();
        let mut tree = Tree::new(failed.as_widget());
        let node = failed.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1024.0, 768.0)),
        );
        let mut labels = Labels::default();
        failed
            .as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut labels);
        assert!(labels
            .0
            .iter()
            .any(|label| label == "Couldn't check for Cubes"));
        assert!(labels.0.iter().any(|label| label == "Try again"));
        assert!(!labels.0.iter().any(|label| label == "Checking for Cubes"));
        drop(failed);

        // Retrying clears the failure state and re-runs the datadir probe.
        let retry = home.update(Message::View(ViewMessage::RetryCheck));
        assert!(retry.units() > 0);
        assert!(!home.check_failed);
        assert!(home.error.is_none());
    }

    #[test]
    fn in_flight_create_cannot_leave_and_clear_its_name() {
        let mut home = home();
        home.state = State::Cubes {
            cubes: vec![CubeSettings::new("Existing".into(), ChainId::Bitcoin)],
            create_cube: true,
            source: ChainId::Bitcoin,
        };
        home.create_cube_name.value = "Travel".into();
        home.creating_cube = true;
        assert!(!home.can_leave_create_journey());

        drop(home.update(Message::View(ViewMessage::ShowCreateCube(false))));
        assert!(matches!(
            home.state,
            State::Cubes {
                create_cube: true,
                ..
            }
        ));
        assert_eq!(home.create_cube_name.value, "Travel");

        home.creating_cube = false;
        assert!(home.can_leave_create_journey());
    }

    #[test]
    fn create_journey_footer_preserves_name_pin_and_busy_gates() {
        let mut home = home();
        assert!(!create_cube_can_submit(
            &home.create_cube_name,
            &home.create_cube_pin,
            &home.create_cube_pin_confirm,
            false,
            false,
        ));
        home.create_cube_name.value = "Travel".into();
        home.create_cube_name.valid = true;
        assert!(!create_cube_can_submit(
            &home.create_cube_name,
            &home.create_cube_pin,
            &home.create_cube_pin_confirm,
            false,
            false,
        ));
        assert!(create_cube_can_submit(
            &home.create_cube_name,
            &home.create_cube_pin,
            &home.create_cube_pin_confirm,
            true,
            false,
        ));
        assert!(!create_cube_can_submit(
            &home.create_cube_name,
            &home.create_cube_pin,
            &home.create_cube_pin_confirm,
            true,
            true,
        ));
    }

    #[test]
    fn create_pin_match_is_checked_while_typing() {
        fn pin(digits: [&str; 4]) -> pin_input::PinInput {
            let mut input = pin_input::PinInput::new();
            input.digits = digits.map(str::to_string);
            input
        }
        let entered = pin(["2", "4", "2", "1"]);

        // Nothing to compare until the first PIN is complete.
        assert_eq!(
            create_cube_pin_match(&pin(["2", "4", "", ""]), &pin(["9", "", "", ""])),
            CreatePinMatch::Pending
        );
        // A confirmation that agrees so far is not yet a result.
        assert_eq!(
            create_cube_pin_match(&entered, &pin(["2", "4", "", ""])),
            CreatePinMatch::Pending
        );
        // The first differing digit is a mismatch, before the field is full.
        assert_eq!(
            create_cube_pin_match(&entered, &pin(["2", "4", "1", ""])),
            CreatePinMatch::Mismatch
        );
        assert_eq!(
            create_cube_pin_match(&entered, &pin(["2", "4", "1", "7"])),
            CreatePinMatch::Mismatch
        );
        assert_eq!(
            create_cube_pin_match(&entered, &pin(["2", "4", "2", "1"])),
            CreatePinMatch::Match
        );

        // Create Cube stays disabled until the PINs match.
        let mut home = home();
        home.create_cube_name.value = "Travel".into();
        home.create_cube_name.valid = true;
        let mismatched = pin(["2", "4", "1", "7"]);
        assert!(!create_cube_can_submit(
            &home.create_cube_name,
            &entered,
            &mismatched,
            false,
            false,
        ));
        assert!(create_cube_can_submit(
            &home.create_cube_name,
            &entered,
            &pin(["2", "4", "2", "1"]),
            false,
            false,
        ));
    }

    /// Synthetic Create frames for comparing the minimum window with P-Create.
    #[test]
    #[ignore = "writes PNG frames; needs a headless renderer"]
    fn create_journey_capture_1024() {
        use iced::advanced::renderer::Headless;

        let Ok(directory) = std::env::var("CREATE_CAPTURE_DIR") else {
            return;
        };
        std::fs::create_dir_all(&directory).unwrap();
        for bytes in coincube_ui::font::load() {
            iced::advanced::graphics::text::font_system()
                .write()
                .unwrap()
                .load_font(bytes);
        }
        let mut renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
            coincube_ui::font::REGULAR,
            iced::Pixels(14.0),
            Some("wgpu"),
        ))
        .expect("headless renderer");
        let size = iced::Size::new(1024.0, 768.0);

        for light in [false, true] {
            let (appearance, palette, theme_mode) = create_capture_appearance(light);
            let mut home = home();
            home.state = State::NoCube { create_cube: true };
            home.developer_mode = true;
            home.displayed_networks = vec![
                ChainId::Bitcoin,
                ChainId::Testnet4,
                ChainId::Signet,
                ChainId::Regtest,
            ];
            home.theme_mode = theme_mode;
            let words: Vec<String> = MasterSigner::generate(Network::Bitcoin)
                .unwrap()
                .words()
                .iter()
                .map(|w| w.to_string())
                .collect();
            home.creation_backup_words = Some(zeroize::Zeroizing::new(words));
            for (name, chain, confirmed, bottom, backup) in [
                ("network", ChainId::Bitcoin, false, false, None),
                ("cube", ChainId::Bitcoin, true, false, None),
                ("cube-bottom", ChainId::Bitcoin, true, true, None),
                ("test-network", ChainId::Testnet4, false, false, None),
                (
                    "backup-choice",
                    ChainId::Testnet4,
                    true,
                    false,
                    Some(CreationBackupStep::Choice),
                ),
                (
                    "backup-intro",
                    ChainId::Testnet4,
                    true,
                    false,
                    Some(CreationBackupStep::Intro(false)),
                ),
                (
                    "backup-phrase",
                    ChainId::Testnet4,
                    true,
                    false,
                    Some(CreationBackupStep::Phrase),
                ),
                (
                    "backup-verify",
                    ChainId::Testnet4,
                    true,
                    false,
                    Some(CreationBackupStep::Verification {
                        word_indices: [2, 6, 11],
                        word_inputs: Default::default(),
                        error: Some("Word 6 doesn't match. Check your list.".into()),
                    }),
                ),
                (
                    "backup-bypass",
                    ChainId::Testnet4,
                    true,
                    false,
                    Some(CreationBackupStep::Bypass {
                        acknowledged: false,
                    }),
                ),
                (
                    "backup-kit-intro",
                    ChainId::Testnet4,
                    true,
                    false,
                    Some(CreationBackupStep::Kit(creation_kit::KitStep::Intro)),
                ),
                (
                    "backup-kit-password",
                    ChainId::Testnet4,
                    true,
                    false,
                    Some(CreationBackupStep::Kit(creation_kit::KitStep::Password)),
                ),
                (
                    "backup-kit-packing",
                    ChainId::Testnet4,
                    true,
                    false,
                    Some(CreationBackupStep::Kit(creation_kit::KitStep::Packing)),
                ),
            ] {
                home.network = chain;
                // The old Network step is the header's open menu.
                home.create_network_menu = !confirmed && backup.is_none();
                home.state = match backup {
                    Some(step) => State::CreationBackup(step),
                    None => State::NoCube { create_cube: true },
                };
                let pixels = render_create_journey_capture(
                    home.create_journey_view(),
                    &mut renderer,
                    &palette,
                    size,
                    bottom,
                );
                ::image::save_buffer(
                    format!("{directory}/{appearance}-{name}-1024x768.png"),
                    &pixels,
                    1024,
                    768,
                    ::image::ColorType::Rgba8,
                )
                .unwrap();
            }
        }
    }

    fn create_capture_appearance(
        light: bool,
    ) -> (
        &'static str,
        theme::Theme,
        coincube_ui::theme::palette::ThemeMode,
    ) {
        use coincube_ui::theme::palette::ThemeMode;
        if light {
            ("light", theme::Theme::light(), ThemeMode::Light)
        } else {
            ("dark", theme::Theme::dark(), ThemeMode::Dark)
        }
    }

    fn render_create_journey_capture(
        mut element: Element<Message>,
        renderer: &mut iced::Renderer,
        palette: &theme::Theme,
        size: iced::Size,
        bottom: bool,
    ) -> Vec<u8> {
        use iced::advanced::{
            layout, mouse, renderer::Headless, widget::Tree, Layout, Renderer as _, Shell,
        };

        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            renderer,
            &layout::Limits::new(iced::Size::ZERO, size),
        );
        if bottom {
            let mut snap = iced::advanced::widget::operation::scrollable::snap_to(
                Id::new(CREATE_BODY_SCROLL_ID),
                iced::widget::scrollable::RelativeOffset {
                    x: None,
                    y: Some(1.0),
                },
            );
            element
                .as_widget_mut()
                .operate(&mut tree, Layout::new(&node), renderer, &mut snap);
        }
        let viewport = iced::Rectangle::with_size(size);
        renderer.reset(viewport);
        let mut messages = Vec::new();
        element.as_widget_mut().update(
            &mut tree,
            &iced::Event::Window(iced::window::Event::RedrawRequested(
                std::time::Instant::now(),
            )),
            Layout::new(&node),
            mouse::Cursor::Unavailable,
            renderer,
            &mut iced::advanced::clipboard::Null,
            &mut Shell::new(&mut messages),
            &viewport,
        );
        element.as_widget().draw(
            &tree,
            renderer,
            palette,
            &iced::advanced::renderer::Style {
                text_color: palette.colors.shell.ink,
            },
            Layout::new(&node),
            mouse::Cursor::Unavailable,
            &viewport,
        );
        renderer.screenshot(
            iced::Size::new(1024, 768),
            1.0,
            palette.colors.shell.background,
        )
    }

    #[test]
    fn import_entry_preserves_one_operation_until_creation_is_cancelled() {
        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::ShowImportBitcoin));
        assert!(matches!(home.state, State::NoCube { create_cube: true }));
        let first = home
            .pending_bitcoin_import
            .as_ref()
            .expect("import intent")
            .operation_id;

        let _ = home.update(Message::View(ViewMessage::ShowImportBitcoin));
        assert_eq!(
            home.pending_bitcoin_import.as_ref().unwrap().operation_id,
            first
        );

        let _ = home.update(Message::View(ViewMessage::ShowCreateCube(false)));
        assert!(home.pending_bitcoin_import.is_none());
        assert!(matches!(home.state, State::NoCube { create_cube: false }));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bitcoin_import_legacy_form_keeps_its_create_submit() {
        use iced::advanced::{
            layout,
            renderer::Headless,
            widget::{Id, Operation, Tree},
            Layout,
        };

        #[derive(Default)]
        struct Labels(Vec<String>);
        impl Operation for Labels {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
            fn text(&mut self, _: Option<&Id>, _: iced::Rectangle, text: &str) {
                self.0.push(text.to_owned());
            }
        }

        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::ShowImportBitcoin));
        assert!(home.pending_bitcoin_import.is_some());
        let mut element = home.creation_form(true);
        let renderer = <iced::Renderer as Headless>::new(
            coincube_ui::font::REGULAR,
            iced::Pixels(14.0),
            Some("tiny-skia"),
        )
        .await
        .expect("software renderer");
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1024.0, 1800.0)),
        );
        let mut labels = Labels::default();
        element
            .as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut labels);
        assert!(
            labels.0.iter().any(|label| label == "Create Cube"),
            "rendered labels: {:?}",
            labels.0
        );
    }

    /// Import Bitcoin wallet opens Import or restore in the Create frame,
    /// never the legacy sidebar form; its Overview lists the other paths.
    #[tokio::test(flavor = "multi_thread")]
    async fn import_opens_import_or_restore_in_the_create_frame() {
        use iced::advanced::{
            layout,
            renderer::Headless,
            widget::{Id, Operation, Tree},
            Layout,
        };

        #[derive(Default)]
        struct Labels(Vec<String>);
        impl Operation for Labels {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
            fn text(&mut self, _: Option<&Id>, _: iced::Rectangle, text: &str) {
                self.0.push(text.to_owned());
            }
        }
        let renderer = <iced::Renderer as Headless>::new(
            coincube_ui::font::REGULAR,
            iced::Pixels(14.0),
            Some("tiny-skia"),
        )
        .await
        .expect("software renderer");
        use coincube_ui::{theme::WorldviewMode, worldview_copy};
        let labels = |home: &Home| {
            let mut element =
                worldview_copy::render_in(WorldviewMode::Suitcoiner, || home.create_journey_view());
            let mut tree = Tree::new(element.as_widget());
            let node = element.as_widget_mut().layout(
                &mut tree,
                &renderer,
                &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1440.0, 900.0)),
            );
            let mut labels = Labels::default();
            element
                .as_widget_mut()
                .operate(&mut tree, Layout::new(&node), &renderer, &mut labels);
            labels.0
        };

        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::ShowImportBitcoin));
        assert!(home.showing_create_journey());
        let shown = labels(&home);
        for label in [
            "Import or restore",
            "Overview",
            "Import Bitcoin wallet",
            "Create a Cube for your Bitcoin wallet",
            "Source",
            "Create Cube",
        ] {
            assert!(
                shown.iter().any(|l| l == label),
                "missing {:?}: {:?}",
                label,
                shown
            );
        }
        // Neither the legacy sidebar nor Create's network step.
        for label in [
            "Cubes",
            "Light Mode",
            "Live networks",
            "Establish a new position.",
        ] {
            assert!(
                !shown.iter().any(|l| l == label),
                "{:?} shown: {:?}",
                label,
                shown
            );
        }

        // The Overview drops the import intent and lists the paths.
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        assert!(home.pending_bitcoin_import.is_none());
        assert!(home.restore_hub);
        assert!(home.showing_create_journey());
        let shown = labels(&home);
        for label in [
            "Choose what to bring in",
            "Restore from a Recovery Kit file",
            "A .cubekit file and its recovery password.",
            "Restore from Connect",
            "A Recovery Kit saved to Connect.",
            "Sign in",
            "Another wallet's recovery phrase, descriptor or hardware wallet, as a new Cube's \
             Vault.",
        ] {
            assert!(
                shown.iter().any(|l| l == label),
                "missing {:?}: {:?}",
                label,
                shown
            );
        }
        // Each row is its own press target: no Start buttons, no pills,
        // and no wallet backup file to restore from.
        for label in ["Create Cube", "Start", "No sign-in"] {
            assert!(
                !shown.iter().any(|l| l == label),
                "{:?} shown: {:?}",
                label,
                shown
            );
        }
        assert!(
            !shown.iter().any(|l| {
                let l = l.to_lowercase();
                l.contains("backup file") || l.contains("json")
            }),
            "{:?}",
            shown
        );

        // Back to the import path, then Close leaves both.
        let _ = home.update(Message::View(ViewMessage::ShowImportBitcoin));
        assert!(home.pending_bitcoin_import.is_some());
        assert!(!home.restore_hub);
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        let _ = home.update(Message::View(ViewMessage::ShowCreateCube(false)));
        assert!(!home.restore_hub);
        assert!(!home.showing_import_or_restore());

        let _ = home.update(Message::View(ViewMessage::ShowCreateCube(true)));
        let shown = labels(&home);
        assert!(shown
            .iter()
            .any(|label| label == "Establish a new position."));
    }

    /// Changing the network in the header re-filters Import or restore
    /// instead of closing it. Import Bitcoin wallet closes off Bitcoin, with
    /// its reason and a way back; Kit and phone wait for Connect sign-in.
    #[tokio::test(flavor = "multi_thread")]
    async fn import_or_restore_refilters_on_a_network_change() {
        let mut home = home();
        home.developer_mode = true;
        home.refresh_displayed_networks();
        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        assert!(home.create_network_menu_editable());
        let _ = home.update(Message::View(ViewMessage::SelectNetwork(ChainId::Testnet4)));
        assert_eq!(home.network, ChainId::Testnet4);
        assert!(home.restore_hub, "the wizard stays open");
        assert!(home.showing_import_or_restore());
        assert!(!home.can_start_bitcoin_import());

        let shown = restore_frame::rendered_labels(home.create_journey_frame()).await;
        for label in [
            "Into a new Cube on Testnet4.",
            "Bitcoin and Bitcoin Blake2b only.",
            "Switch to Bitcoin",
            "Sign in",
        ] {
            assert!(
                shown.iter().any(|l| l == label),
                "missing {:?}: {:?}",
                label,
                shown
            );
        }
        assert_eq!(home.connect_restore_reason(), Some("Sign in to Connect"));

        // Signed in, Kit and phone open on every non-Blake2b network and
        // say how many Cubes they can restore here.
        let mut home = signed_in_home();
        home.account_tier = AccountTier::Pro;
        home.developer_mode = true;
        home.refresh_displayed_networks();
        home.state = State::NoCube { create_cube: false };
        home.network = ChainId::Signet;
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        assert_eq!(home.connect_restore_reason(), None);
        let shown = restore_frame::rendered_labels(home.create_journey_frame()).await;
        assert!(
            shown.iter().any(|l| l == "0 Cubes to restore"),
            "{:?}",
            shown
        );
        // The recovery phrase shows signed in too, under Advanced restore,
        // and opens.
        let _ = home.update(Message::View(ViewMessage::ToggleRestoreAdvanced));
        let shown = restore_frame::rendered_labels(home.create_journey_frame()).await;
        for label in [
            "Recovery phrase",
            "Brings back the Cube. A Vault also needs its Vault descriptor.",
        ] {
            assert!(shown.iter().any(|l| l == label), "{:?}", shown);
        }
        assert!(home.can_start_phrase_restore());
    }

    async fn assert_advanced_restore_rows(home: &mut Home, name: &str, shown: &[String]) {
        use coincube_ui::locale::{render_in, Language};

        // Advanced restore always holds the recovery phrase, then
        // Recover a Vault where this build offers it, closed until
        // opened.
        assert!(
            shown.iter().any(|l| l == "Advanced restore"),
            "{}: {:?}",
            name,
            shown
        );
        for folded in ["Recovery phrase", "Recover a Vault"] {
            assert!(!shown.iter().any(|l| l == folded), "{}: {}", name, folded);
        }
        let _ = home.update(Message::View(ViewMessage::ToggleRestoreAdvanced));
        let open = restore_frame::rendered_labels(home.restore_hub_view()).await;
        let advanced: Vec<&str> = open
            .iter()
            .map(String::as_str)
            .filter(|l| *l == "Recovery phrase" || *l == "Recover a Vault")
            .collect();
        let mut expected = vec!["Recovery phrase"];
        if home.recover_vault_offered() {
            expected.push("Recover a Vault");
        }
        assert_eq!(advanced, expected, "{}: {:?}", name, open);
        assert!(
            open.iter()
                .any(|l| l == "Brings back the Cube. A Vault also needs its Vault descriptor."),
            "{}: {:?}",
            name,
            open
        );
        let view = render_in(Language::Spanish, || home.restore_hub_view());
        let open = restore_frame::rendered_labels(view).await;
        for label in [
            "Frase de recuperación",
            "Recupera el Cube. Un Vault también necesita su descriptor.",
        ] {
            assert!(open.iter().any(|l| l == label), "{}: {:?}", name, open);
        }
        let _ = home.update(Message::View(ViewMessage::ToggleRestoreAdvanced));
    }

    /// The Overview's rows follow the plan and the sign-in state, in the
    /// design's order and words, in both languages.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_overview_orders_its_rows_by_plan_and_sign_in() {
        use coincube_ui::locale::{english_leaks, render_in, Language};
        const FILE: (&str, &str) = (
            "Restore from a Recovery Kit file",
            "Restaurar desde un archivo del Kit de recuperación",
        );
        const CONNECT: (&str, &str) = ("Restore from Connect", "Restaurar desde Connect");
        const IMPORT: (&str, &str) = ("Import Bitcoin wallet", "Importar cartera de Bitcoin");
        const ROWS: [(&str, &str); 3] = [FILE, CONNECT, IMPORT];
        let titled = |shown: &[String], spanish: bool| -> Vec<String> {
            shown
                .iter()
                .filter(|label| {
                    ROWS.iter()
                        .any(|row| *label == if spanish { row.1 } else { row.0 })
                })
                .cloned()
                .collect()
        };
        let signed_in = |tier: AccountTier| {
            let mut home = signed_in_home();
            home.account_tier = tier;
            home
        };
        let mut signed_out_pro = home();
        signed_out_pro.account_tier = AccountTier::Pro;
        type Pair = (&'static str, &'static str);
        let cases: [(&str, Home, Vec<Pair>, Option<Pair>); 5] = [
            (
                "signed out",
                home(),
                vec![FILE, CONNECT, IMPORT],
                Some(("Sign in", "Iniciar sesión")),
            ),
            (
                "signed out, Pro last seen",
                signed_out_pro,
                vec![FILE, CONNECT, IMPORT],
                Some(("Sign in", "Iniciar sesión")),
            ),
            (
                "Free",
                signed_in(AccountTier::Free),
                vec![FILE, IMPORT],
                None,
            ),
            (
                "Pro",
                signed_in(AccountTier::Pro),
                vec![CONNECT, FILE, IMPORT],
                Some(("0 Cubes to restore", "0 Cubes para restaurar")),
            ),
            (
                "Estate",
                signed_in(AccountTier::Estate),
                vec![CONNECT, FILE, IMPORT],
                Some(("0 Cubes to restore", "0 Cubes para restaurar")),
            ),
        ];
        for (name, mut home, rows, state) in cases {
            home.network = ChainId::Bitcoin;
            home.state = State::NoCube { create_cube: false };
            let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
            assert!(home.restore_hub, "{}", name);

            let shown = restore_frame::rendered_labels(home.restore_hub_view()).await;
            let english: Vec<&str> = rows.iter().map(|row| row.0).collect();
            assert_eq!(titled(&shown, false), english, "{}: {:?}", name, shown);
            for gone in ["Start", "Recover with phone", "No sign-in"] {
                assert!(!shown.iter().any(|l| l == gone), "{}: {} shown", name, gone);
            }
            match state {
                Some((state, _)) => {
                    assert!(shown.iter().any(|l| l == state), "{}: {:?}", name, shown)
                }
                None => assert!(
                    !shown
                        .iter()
                        .any(|l| l == "Sign in" || l.ends_with("to restore")),
                    "{}: {:?}",
                    name,
                    shown
                ),
            }
            assert_advanced_restore_rows(&mut home, name, &shown).await;

            let view = render_in(Language::Spanish, || home.restore_hub_view());
            let shown = restore_frame::rendered_labels(view).await;
            let spanish: Vec<&str> = rows.iter().map(|row| row.1).collect();
            assert_eq!(titled(&shown, true), spanish, "{}: {:?}", name, shown);
            for label in ["Elige qué quieres traer", "A un nuevo Cube en Bitcoin."] {
                assert!(shown.iter().any(|l| l == label), "{}: {:?}", name, shown);
            }
            if let Some((_, state)) = state {
                assert!(shown.iter().any(|l| l == state), "{}: {:?}", name, shown);
            }
            let leaks = english_leaks(shown.iter().map(String::as_str));
            assert!(leaks.is_empty(), "{}: {:?}", name, leaks);
        }
    }

    /// A Connect Cube for the hub's tests: on `chain`, with a password
    /// Recovery Kit that holds its seed when `kit` is set.
    fn connect_cube(id: u64, chain: ChainId, kit: bool) -> RemoteCube {
        RemoteCube {
            mark_variation: 0,
            mark_style: 0,
            id,
            uuid: format!("uuid-{id}"),
            name: format!("Cube {id}"),
            network: settings::network_to_api_string(chain),
            has_recovery_kit: kit,
            has_encrypted_seed: kit,
            status_probe_failed: false,
            phone_recoverable: false,
            phone_full_cube: false,
            encryption_pubkey: None,
            has_vault: None,
        }
    }

    /// A failed Recovery Kit status probe is not "no kit": Free still sees
    /// Restore from Connect, and no plan prints a count that claims zero. A
    /// NotFound (no kit, `status_probe_failed` false) still hides the row
    /// for Free.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_kit_probe_keeps_restore_from_connect_without_a_count() {
        // As the probe leaves a kit-backed Cube whose status call failed.
        let mut failed = connect_cube(1, ChainId::Bitcoin, false);
        failed.has_recovery_kit = true;
        failed.status_probe_failed = true;
        // As it leaves one whose status call said NotFound.
        let not_found = connect_cube(2, ChainId::Bitcoin, false);
        let at = |tier: AccountTier, cube: &RemoteCube| {
            let mut home = signed_in_home();
            home.account_tier = tier;
            home.network = ChainId::Bitcoin;
            home.state = State::NoCube { create_cube: false };
            home.remote_cubes = vec![cube.clone()];
            let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
            home
        };

        let home = at(AccountTier::Free, &failed);
        assert_eq!(home.kit_restorable_here(), 0);
        assert!(home.kit_count_unknown_here());
        let shown = restore_frame::rendered_labels(home.restore_hub_view()).await;
        assert!(
            shown.iter().any(|l| l == "Restore from Connect"),
            "{:?}",
            shown
        );
        assert!(
            !shown.iter().any(|l| l.ends_with("to restore")),
            "{:?}",
            shown
        );
        assert!(matches!(
            launcher_catalog::tests::press_in_journey(&home, RESTORE_START_KIT_ID).as_slice(),
            [ViewMessage::RestoreFromAnyRecoveryKit]
        ));

        let home = at(AccountTier::Free, &not_found);
        assert!(!home.kit_count_unknown_here());
        let shown = restore_frame::rendered_labels(home.restore_hub_view()).await;
        assert!(
            !shown.iter().any(|l| l == "Restore from Connect"),
            "{:?}",
            shown
        );

        for tier in [AccountTier::Pro, AccountTier::Estate] {
            let home = at(tier, &failed);
            let shown = restore_frame::rendered_labels(home.restore_hub_view()).await;
            assert!(
                shown.iter().any(|l| l == "Restore from Connect"),
                "{:?}",
                shown
            );
            assert!(
                !shown.iter().any(|l| l == "0 Cubes to restore"),
                "{:?}: {:?}",
                tier,
                shown
            );
            let home = at(tier, &not_found);
            let shown = restore_frame::rendered_labels(home.restore_hub_view()).await;
            assert!(
                shown.iter().any(|l| l == "0 Cubes to restore"),
                "{:?}",
                shown
            );
        }
    }

    /// Restore from Connect counts only the Cubes a kit on Connect can
    /// bring back: not a Cube Connect lists without a kit, a kit without
    /// its seed, or a Cube on another network.
    #[tokio::test(flavor = "multi_thread")]
    async fn restore_from_connect_counts_only_cubes_with_a_kit() {
        use coincube_ui::locale::{render_in, Language};
        let mut seedless = connect_cube(4, ChainId::Bitcoin, true);
        seedless.has_encrypted_seed = false;
        let mut phone_only = connect_cube(5, ChainId::Bitcoin, false);
        phone_only.phone_recoverable = true;
        phone_only.phone_full_cube = true;
        let mut home = signed_in_home();
        home.account_tier = AccountTier::Pro;
        home.network = ChainId::Bitcoin;
        home.state = State::NoCube { create_cube: false };
        home.remote_cubes = vec![
            connect_cube(1, ChainId::Bitcoin, true),
            connect_cube(2, ChainId::Bitcoin, false),
            connect_cube(3, ChainId::Signet, true),
            seedless,
            phone_only,
        ];
        assert_eq!(home.kit_restorable_here(), 1);
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        let shown = restore_frame::rendered_labels(home.restore_hub_view()).await;
        assert!(
            shown.iter().any(|l| l == "1 Cube to restore"),
            "{:?}",
            shown
        );
        let view = render_in(Language::Spanish, || home.restore_hub_view());
        let shown = restore_frame::rendered_labels(view).await;
        assert!(
            shown.iter().any(|l| l == "1 Cube para restaurar"),
            "{:?}",
            shown
        );

        home.remote_cubes
            .push(connect_cube(6, ChainId::Bitcoin, true));
        let shown = restore_frame::rendered_labels(home.restore_hub_view()).await;
        assert!(
            shown.iter().any(|l| l == "2 Cubes to restore"),
            "{:?}",
            shown
        );

        // With only kit-less Cubes listed there is nothing to restore.
        home.remote_cubes = vec![connect_cube(2, ChainId::Bitcoin, false)];
        let shown = restore_frame::rendered_labels(home.restore_hub_view()).await;
        assert!(
            shown.iter().any(|l| l == "0 Cubes to restore"),
            "{:?}",
            shown
        );
    }

    /// Free, signed in: Restore from Connect follows the kit file only
    /// while Connect holds a kit to restore.
    #[tokio::test(flavor = "multi_thread")]
    async fn free_signed_in_lists_connect_only_while_it_holds_a_kit() {
        const FILE: &str = "Restore from a Recovery Kit file";
        const CONNECT: &str = "Restore from Connect";
        let rows = |shown: &[String]| -> Vec<String> {
            shown
                .iter()
                .filter(|l| *l == FILE || *l == CONNECT)
                .cloned()
                .collect()
        };
        let mut home = signed_in_home();
        home.account_tier = AccountTier::Free;
        home.network = ChainId::Bitcoin;
        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));

        // A Cube Connect lists without a kit does not bring the row in.
        home.remote_cubes = vec![connect_cube(2, ChainId::Bitcoin, false)];
        let shown = restore_frame::rendered_labels(home.restore_hub_view()).await;
        assert_eq!(rows(&shown), [FILE], "{:?}", shown);

        home.remote_cubes
            .push(connect_cube(1, ChainId::Bitcoin, true));
        let shown = restore_frame::rendered_labels(home.restore_hub_view()).await;
        assert_eq!(rows(&shown), [FILE, CONNECT], "{:?}", shown);
        assert!(
            shown.iter().any(|l| l == "1 Cube to restore"),
            "{:?}",
            shown
        );
        let pressed =
            crate::home::launcher_catalog::tests::press_in_journey(&home, RESTORE_START_KIT_ID);
        assert!(
            matches!(pressed.as_slice(), [ViewMessage::RestoreFromAnyRecoveryKit]),
            "{:?}",
            pressed
        );
    }

    /// Import's reason on another network reads in the accepted language.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_import_reason_is_localized() {
        use coincube_ui::locale::{english_leaks, render_in, Language};
        let mut home = home();
        home.developer_mode = true;
        home.refresh_displayed_networks();
        home.network = ChainId::Testnet4;
        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        let shown = restore_frame::rendered_labels(home.restore_hub_view()).await;
        assert!(
            shown
                .iter()
                .any(|l| l == "Bitcoin and Bitcoin Blake2b only."),
            "{:?}",
            shown
        );
        let view = render_in(Language::Spanish, || home.restore_hub_view());
        let shown = restore_frame::rendered_labels(view).await;
        for label in ["Solo Bitcoin y Bitcoin Blake2b.", "Cambiar a Bitcoin"] {
            assert!(shown.iter().any(|l| l == label), "{:?}: {:?}", label, shown);
        }
        let leaks = english_leaks(shown.iter().map(String::as_str));
        assert!(leaks.is_empty(), "{:?}", leaks);
    }

    fn assert_restore_hub_layout(
        home: &Home,
        name: &str,
        appearance: &str,
        palette: theme::Theme,
        language: coincube_ui::locale::Language,
    ) {
        use crate::app::view::shared::landing::capture;
        use coincube_ui::locale::{render_in, Language};
        const SIZE: (u32, u32) = (1024, 768);
        let (width, height) = (SIZE.0 as f32, (SIZE.1 - 100) as f32);
        let scenario = format!("restore-hub-{}-{}-{:?}", name, appearance, language);
        let shown = capture::inspect_full_window(
            &scenario,
            render_in(language, || home.create_journey_frame()),
            SIZE,
            appearance,
            palette,
        );
        assert!(
            shown.contains(if language == Language::Spanish {
                "Elige qué quieres traer"
            } else {
                "Choose what to bring in"
            }),
            "{}",
            scenario
        );
        for (text, bounds) in &shown.text {
            assert!(
                bounds.x >= 0.0
                    && bounds.x + bounds.width <= width
                    && bounds.y + bounds.height <= height,
                "{}: {:?} at {:?} leaves the window",
                scenario,
                text,
                bounds
            );
        }
        // The Overview's own rows show no English in Spanish.
        // The path list beside them is checked with its owner.
        if language == Language::Spanish {
            capture::inspect_full_window(
                &scenario,
                render_in(language, || home.restore_hub_view()),
                SIZE,
                appearance,
                palette,
            )
            .assert_spanish(&scenario);
        }
    }

    /// The Overview fits the smallest window, 1024×768, in both themes and
    /// both languages, for every plan and sign-in state.
    #[test]
    fn the_overview_fits_the_smallest_window_in_both_themes_and_languages() {
        use coincube_ui::locale::Language;
        let signed_in = |tier: AccountTier, kits: u64| {
            let mut home = signed_in_home();
            home.account_tier = tier;
            home.remote_cubes = (1..=kits)
                .map(|id| connect_cube(id, ChainId::Bitcoin, true))
                .collect();
            home
        };
        let mut other_network = home();
        other_network.developer_mode = true;
        other_network.refresh_displayed_networks();
        other_network.network = ChainId::Testnet4;
        let cases = vec![
            ("signed-out", home()),
            ("free", signed_in(AccountTier::Free, 0)),
            ("free-with-kit", signed_in(AccountTier::Free, 1)),
            ("pro", signed_in(AccountTier::Pro, 12)),
            ("estate", signed_in(AccountTier::Estate, 3)),
            ("import-closed", other_network),
        ];
        for (name, mut home) in cases {
            if name != "import-closed" {
                home.network = ChainId::Bitcoin;
            }
            home.state = State::NoCube { create_cube: false };
            let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
            assert!(home.restore_hub, "{}", name);
            for (appearance, palette, mode) in [
                (
                    "dark",
                    theme::Theme::dark(),
                    coincube_ui::theme::palette::ThemeMode::Dark,
                ),
                (
                    "light",
                    theme::Theme::light(),
                    coincube_ui::theme::palette::ThemeMode::Light,
                ),
            ] {
                home.theme_mode = mode;
                for language in [Language::English, Language::Spanish] {
                    assert_restore_hub_layout(&home, name, appearance, palette, language);
                }
            }
        }
    }

    /// Recover with phone's Cube step lists this network's Cubes, then
    /// counts the rest, which "Show all networks" lists.
    #[tokio::test(flavor = "multi_thread")]
    async fn phone_cube_step_counts_and_shows_other_networks() {
        let remote = |id: u64, name: &str, chain: ChainId| RemoteCube {
            mark_variation: 0,
            mark_style: 0,
            id,
            uuid: format!("uuid-{id}"),
            name: name.to_string(),
            network: settings::network_to_api_string(chain),
            has_recovery_kit: true,
            has_encrypted_seed: true,
            status_probe_failed: false,
            phone_recoverable: true,
            phone_full_cube: true,
            encryption_pubkey: None,
            has_vault: None,
        };
        let mut home = signed_in_home();
        home.state = State::NoCube { create_cube: false };
        home.remote_cubes = vec![
            remote(1, "Everyday", ChainId::Bitcoin),
            remote(2, "Sandbox", ChainId::Signet),
        ];
        let _ = home.update(Message::View(ViewMessage::ShowRestorePhone));
        let shown = restore_frame::rendered_labels(home.create_journey_frame()).await;
        assert!(shown.iter().any(|l| l == "Everyday"), "{:?}", shown);
        assert!(!shown.iter().any(|l| l == "Sandbox"), "{:?}", shown);
        assert!(shown.iter().any(|l| l == "1 more on other networks"));
        assert!(
            shown.iter().any(|l| l == "Approve"),
            "phone rail: {:?}",
            shown
        );

        let _ = home.update(Message::View(ViewMessage::ShowRestoreAllNetworks(true)));
        let shown = restore_frame::rendered_labels(home.create_journey_frame()).await;
        assert!(shown.iter().any(|l| l == "Sandbox"), "{:?}", shown);
    }

    /// Import sets a PIN only: a passkey can't hold an imported secret.
    #[test]
    fn import_sets_a_pin_only() {
        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        home.passkey_mode = true;
        let _ = home.update(Message::View(ViewMessage::ShowImportBitcoin));
        assert!(!home.passkey_mode);
        let _ = home.update(Message::View(ViewMessage::TogglePasskeyMode(true)));
        assert!(!home.passkey_mode);
    }

    /// Estate has no higher plan. At its limit, not only over it, the import
    /// page names deletion as the remedy and never says to upgrade.
    #[tokio::test(flavor = "multi_thread")]
    async fn estate_at_its_limit_is_not_told_to_upgrade_on_the_import_page() {
        use iced::advanced::{
            layout,
            renderer::Headless,
            widget::{Id, Operation, Tree},
            Layout,
        };

        #[derive(Default)]
        struct Labels(Vec<String>);
        impl Operation for Labels {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
            fn text(&mut self, _: Option<&Id>, _: iced::Rectangle, text: &str) {
                self.0.push(text.to_owned());
            }
        }
        let renderer = <iced::Renderer as Headless>::new(
            coincube_ui::font::REGULAR,
            iced::Pixels(14.0),
            Some("tiny-skia"),
        )
        .await
        .expect("software renderer");
        use coincube_ui::{theme::WorldviewMode, worldview_copy};
        let labels = |home: &Home| {
            let mut element =
                worldview_copy::render_in(WorldviewMode::Suitcoiner, || home.create_journey_view());
            let mut tree = Tree::new(element.as_widget());
            let node = element.as_widget_mut().layout(
                &mut tree,
                &renderer,
                &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1440.0, 900.0)),
            );
            let mut labels = Labels::default();
            element
                .as_widget_mut()
                .operate(&mut tree, Layout::new(&node), &renderer, &mut labels);
            labels.0
        };

        let mut home = home();
        home.network = ChainId::Bitcoin;
        home.state = State::Cubes {
            cubes: vec![CubeSettings::new_with_raw_id(
                "a".to_string(),
                "A".to_string(),
                ChainId::Bitcoin,
            )],
            create_cube: false,
            source: ChainId::Bitcoin,
        };
        home.account_tier = AccountTier::Estate;
        home.server_cube_limit = Some(1);
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        assert!(home.restore_hub);
        let shown = labels(&home);
        assert!(
            shown.iter().any(|l| l
                == "You have 1 Cube on Bitcoin mainnet; Estate includes 1. Existing Cubes \
                    keep working. Delete a Cube on this network to bring one in."),
            "{:?}",
            shown
        );
        assert!(!shown.iter().any(|l| l.contains("Upgrade")), "{:?}", shown);
    }

    /// A queued or stale Import press is refused before a name and PIN, and
    /// the refusal follows the plan: Estate can only delete, every lower tier
    /// can still upgrade. A plan with a free slot still opens the import.
    #[test]
    fn a_stale_import_press_at_the_limit_follows_the_plan() {
        let full = |tier: AccountTier| {
            let mut home = home();
            home.network = ChainId::Bitcoin;
            home.account_tier = tier;
            home.server_cube_limit = Some(1);
            home.state = State::Cubes {
                cubes: vec![cube("a", "A", Network::Bitcoin)],
                create_cube: false,
                source: ChainId::Bitcoin,
            };
            home
        };

        let mut estate = full(AccountTier::Estate);
        let _ = estate.update(Message::View(ViewMessage::ShowImportBitcoin));
        let err = estate.error.expect("a full plan must refuse the import");
        assert!(
            err.contains("Delete a Bitcoin mainnet Cube to import a wallet."),
            "{}",
            err
        );
        assert!(!err.contains("Upgrade"), "{}", err);
        assert!(estate.pending_bitcoin_import.is_none());

        let mut free = full(AccountTier::Free);
        let _ = free.update(Message::View(ViewMessage::ShowImportBitcoin));
        let err = free.error.expect("a full plan must refuse the import");
        assert!(err.contains("Upgrade"), "{}", err);
        assert!(
            err.contains("delete a Bitcoin mainnet Cube, to import a wallet."),
            "{}",
            err
        );
        assert!(free.pending_bitcoin_import.is_none());

        let mut room = full(AccountTier::Estate);
        room.server_cube_limit = Some(2);
        let _ = room.update(Message::View(ViewMessage::ShowImportBitcoin));
        assert!(room.error.is_none(), "{:?}", room.error);
        assert!(room.pending_bitcoin_import.is_some());
    }

    /// Create's own refusal, and the banner shown when the only free slot is
    /// a Cube registered from another device, name deletion on Estate and an
    /// upgrade on every lower tier.
    #[test]
    fn create_limit_copy_follows_the_plan() {
        let mut home = home();
        home.network = ChainId::Bitcoin;
        home.server_cube_limit = Some(1);
        home.state = State::NoCube { create_cube: true };
        home.remote_cubes = vec![remote_cube("remote-a", "Remote A", Network::Bitcoin)];

        home.account_tier = AccountTier::Estate;
        let created = home.cube_limit_error();
        assert!(
            created.contains("Delete a Cube on this network"),
            "{}",
            created
        );
        assert!(!created.contains("Upgrade"), "{}", created);

        home.account_tier = AccountTier::Pro;
        let created = home.cube_limit_error();
        assert!(
            created.contains("Upgrade your Connect account"),
            "{}",
            created
        );
    }

    #[test]
    fn a_full_bitcoin_plan_closes_the_import_path() {
        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        assert!(home.can_start_bitcoin_import());
        home.server_cube_limit = Some(0);
        assert!(!home.can_start_bitcoin_import());
        home.server_cube_limit = Some(10);
        home.network = ChainId::Testnet4;
        assert!(!home.can_start_bitcoin_import(), "Import is Bitcoin only");
    }

    #[test]
    fn first_run_import_entry_and_cube_subtitle_are_distinct_from_vault() {
        let mut home = home();
        // `State::Unchecked` has an unverified Cube count and must refuse
        // Import; a checked empty first-run Bitcoin directory admits it.
        home.state = State::Unchecked;
        let _ = home.update(Message::View(ViewMessage::ShowImportBitcoin));
        assert!(home.pending_bitcoin_import.is_none());

        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::ShowImportBitcoin));
        assert!(home.pending_bitcoin_import.is_some());
        let mut cube = CubeSettings::new("Imported".to_string(), Network::Bitcoin);
        cube.bitcoin_import = home.pending_bitcoin_import.clone();
        assert_eq!(vault_subtitle(&cube), "Vault import pending");
    }

    /// The Launcher's control describes the account (it has no live updates):
    /// the light and words follow the session, never "Sign in" for a session
    /// that is only waiting for the network.
    #[test]
    fn the_launcher_connect_control_describes_the_account() {
        use crate::app::state::connect::account::UnverifiedSession;
        use crate::app::view::shared::connect_control::ConnectDetail;
        use crate::app::{ConnectLight, SignedOutBy};
        use crate::services::connect::grpc::trouble::Trouble;
        let state = |home: &Home| {
            let (detail, light, label) = launcher_chrome::launcher_connect_state(home);
            (format!("{detail:?}"), light, label)
        };
        let signed_in = signed_in_home();
        let (detail, light, label) = state(&signed_in);
        assert_eq!(
            detail,
            format!("{:?}", ConnectDetail::Account("founder@example.com"))
        );
        assert_eq!(light, Some(ConnectLight::On));
        assert_eq!(label, "Connect account, founder@example.com, signed in");

        let idle = || ConnectFlowStep::Login {
            email: String::new(),
            loading: false,
        };
        let waiting = |trouble| {
            let mut home = home();
            home.connect_account.step = idle();
            home.connect_account.unverified = Some(UnverifiedSession {
                email: "alex@example.test".into(),
                trouble,
                attempts: 1,
            });
            home
        };
        let (detail, light, label) = state(&waiting(Trouble::Offline));
        assert_eq!(detail, format!("{:?}", ConnectDetail::Offline));
        assert_eq!(light, Some(ConnectLight::Offline));
        assert!(label.ends_with("offline: no internet connection"));
        let (detail, light, _) = state(&waiting(Trouble::Unreachable));
        assert_eq!(
            detail,
            format!("{:?}", ConnectDetail::Account("alex@example.test"))
        );
        assert_eq!(light, Some(ConnectLight::Reconnecting));

        let mut ended = home();
        ended.connect_account.step = idle();
        ended.connect_account.signed_out_by = Some(SignedOutBy::SessionEnded);
        let (detail, light, label) = state(&ended);
        assert_eq!(detail, format!("{:?}", ConnectDetail::SignIn));
        assert_eq!(light, Some(ConnectLight::NeedsYou));
        assert!(label.contains("needs attention"));

        let mut plain = home();
        plain.connect_account.step = idle();
        let (detail, light, label) = state(&plain);
        assert_eq!(detail, format!("{:?}", ConnectDetail::SignIn));
        assert_eq!(light, None);
        assert_eq!(label, "Connect: Sign in");
    }

    /// Not now and the relayed notice reach the Launcher's account (L3).
    #[test]
    fn the_signed_out_notice_comes_and_goes() {
        use crate::app::SignedOutBy;
        let mut home = home();
        drop(home.update(Message::ConnectSignedOutBy(SignedOutBy::ComputerRemoved)));
        assert_eq!(
            home.connect_account.signed_out_by,
            Some(SignedOutBy::ComputerRemoved)
        );
        drop(home.update(Message::View(ViewMessage::DismissConnectSignOut)));
        assert_eq!(home.connect_account.signed_out_by, None);
    }

    fn owned_cube(name: &str, owner: Option<u32>) -> CubeSettings {
        let mut cube = CubeSettings::new(name.to_string(), ChainId::Bitcoin);
        cube.connect_owner = owner.map(|user_id| settings::ConnectOwner {
            user_id,
            email: format!("user{user_id}@example.com"),
        });
        cube
    }

    fn listed_names(state: &State) -> Vec<String> {
        match state {
            State::Cubes { cubes, .. } => cubes.iter().map(|c| c.name.clone()).collect(),
            _ => Vec::new(),
        }
    }

    #[test]
    fn a_signed_in_account_never_lists_another_accounts_cubes() {
        let home = signed_in_home(); // signed in as user 7
        let mut state = State::Cubes {
            cubes: vec![
                owned_cube("mine", Some(7)),
                owned_cube("theirs", Some(9)),
                owned_cube("unowned", None),
            ],
            create_cube: false,
            source: ChainId::Bitcoin,
        };
        home.hide_foreign_cubes(&mut state);
        assert_eq!(listed_names(&state), vec!["mine", "unowned"]);
    }

    #[test]
    fn another_networks_catalog_hides_other_accounts_cubes() {
        let mut home = signed_in_home(); // signed in as user 7
        home.network_catalog_generation = 1;
        home.network_catalog_requested = vec![ChainId::Testnet4];
        let mut mine = owned_cube("mine", Some(7));
        let mut theirs = owned_cube("theirs", Some(9));
        mine.network = ChainId::Testnet4;
        theirs.network = ChainId::Testnet4;
        drop(home.network_catalog_loaded(1, ChainId::Testnet4, Ok(vec![mine, theirs])));
        let names: Vec<_> = home
            .network_catalog(ChainId::Testnet4)
            .iter()
            .map(|c| c.name.clone())
            .collect();
        assert_eq!(names, vec!["mine"]);
    }

    #[test]
    fn a_list_of_only_foreign_cubes_becomes_the_empty_launcher() {
        let home = signed_in_home();
        let mut state = State::Cubes {
            cubes: vec![owned_cube("theirs", Some(9))],
            create_cube: false,
            source: ChainId::Bitcoin,
        };
        home.hide_foreign_cubes(&mut state);
        assert!(matches!(state, State::NoCube { create_cube: false }));
    }

    #[test]
    fn signed_out_lists_every_cube() {
        let home = home();
        let mut state = State::Cubes {
            cubes: vec![owned_cube("theirs", Some(9)), owned_cube("unowned", None)],
            create_cube: false,
            source: ChainId::Bitcoin,
        };
        home.hide_foreign_cubes(&mut state);
        assert_eq!(listed_names(&state), vec!["theirs", "unowned"]);
    }

    pub(super) fn signed_in_home() -> Home {
        let mut home = home();
        home.connect_account.step = ConnectFlowStep::Dashboard;
        home.connect_account.user = Some(User {
            id: 7,
            email: "founder@example.com".to_string(),
            email_verified: Some(true),
            display_name: None,
        });
        home
    }

    pub(super) fn enable_btcb2(home: &mut Home) {
        let mut client = CoincubeClient::new();
        client.set_token("synthetic-btcb2-token");
        home.connect_account.install_admitted_client(client);
        home.connect_account.bitcoin_blake2b_opt_in = true;
        home.connect_account.step = ConnectFlowStep::Dashboard;
        home.connect_account.user = Some(User {
            id: 7,
            email: "founder@example.com".to_string(),
            email_verified: Some(true),
            display_name: None,
        });
        home.connect_account.features = Some(
            serde_json::from_value(serde_json::json!({
                "plans": [],
                "bitcoinBlake2bEnabled": true
            }))
            .unwrap(),
        );
    }

    /// A fresh, empty datadir — see the same helper in
    /// `phone_signer::pairing_store`.
    fn fresh_datadir() -> CoincubeDirectory {
        let mut path = std::env::temp_dir();
        path.push(format!("coincube-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("mkdir tempdir");
        CoincubeDirectory::new(path)
    }

    #[test]
    fn connect_catch_up_and_remote_matching_include_btcb2_cubes() {
        let datadir = fresh_datadir();
        for chain in [ChainId::Bitcoin, ChainId::BitcoinBlake2b] {
            let mut cube = CubeSettings::new(chain.api_str().to_string(), chain);
            cube.remote_synced = chain == ChainId::Bitcoin;
            let directory = datadir.network_directory(chain);
            std::fs::create_dir_all(directory.path()).unwrap();
            std::fs::write(
                directory.path().join(settings::SETTINGS_FILE_NAME),
                serde_json::to_vec(&settings::Settings {
                    cubes: vec![cube],
                    ..Default::default()
                })
                .unwrap(),
            )
            .unwrap();
        }

        let cubes = locally_stored_cubes(&datadir);
        assert_eq!(cubes.len(), 2, "remote matching must see both chains");
        assert_eq!(
            cubes
                .iter()
                .filter(|cube| !cube.remote_synced)
                .map(|cube| cube.network)
                .collect::<Vec<_>>(),
            vec![ChainId::BitcoinBlake2b],
            "catch-up must register the unsynced BTCB2 Cube",
        );
        std::fs::remove_dir_all(datadir.path()).unwrap();
    }

    #[test]
    fn each_advisory_notice_fires_once_per_install() {
        let datadir = fresh_datadir();

        // A fresh install owes one notice per advisory we ship, in table
        // order, and each is acknowledged exactly once.
        for expected in crate::hw_advisory::ADVISORIES {
            let advisory = pending_advisory_notice(&datadir).expect("notice pending");
            assert_eq!(advisory.id, expected.id);
            assert!(!advisory.notice.is_empty());

            // Acknowledging is what `ViewMessage::DismissAdvisoryNotice` does.
            GlobalSettings::mark_advisory_notice_seen(&GlobalSettings::path(&datadir), advisory.id)
                .expect("persist");
        }

        // Every launch after that, including a fresh `Home`.
        assert!(pending_advisory_notice(&datadir).is_none());
        let home = Home::new(datadir, Some(Network::Bitcoin)).0;
        assert!(home.advisory_notice.is_none());
    }

    #[test]
    fn acknowledging_one_notice_surfaces_the_next_without_a_relaunch() {
        let datadir = fresh_datadir();
        let mut home = Home::new(datadir, Some(Network::Bitcoin)).0;

        // Walk the whole queue through the message the button sends, and
        // check it drains in one session rather than one notice per launch.
        for expected in crate::hw_advisory::ADVISORIES {
            assert_eq!(
                home.advisory_notice.expect("notice pending").id,
                expected.id
            );
            let _ = home.update(Message::View(ViewMessage::DismissAdvisoryNotice));
        }
        assert!(home.advisory_notice.is_none());
    }

    #[test]
    fn advisory_notice_is_owed_on_a_brand_new_install() {
        // Nothing about the notice is conditional on owning the device: a
        // descriptor key doesn't record where it came from, so everyone sees
        // it and the copy self-selects.
        let home = Home::new(fresh_datadir(), Some(Network::Bitcoin)).0;
        assert!(home.advisory_notice.is_some());
    }

    fn cube(id: &str, name: &str, network: Network) -> CubeSettings {
        CubeSettings::new_with_raw_id(id.to_string(), name.to_string(), network)
    }

    fn remote_cube(uuid: &str, name: &str, network: Network) -> RemoteCube {
        RemoteCube {
            mark_variation: 0,
            mark_style: 0,
            id: 42,
            uuid: uuid.to_string(),
            name: name.to_string(),
            network: settings::network_to_api_string(network),
            has_recovery_kit: true,
            has_encrypted_seed: true,
            status_probe_failed: false,
            phone_recoverable: false,
            phone_full_cube: false,
            encryption_pubkey: None,
            has_vault: None,
        }
    }

    fn abandon_phrase() -> bip39::Mnemonic {
        bip39::Mnemonic::parse_in(
            bip39::Language::English,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap()
    }

    fn registered_key(mnemonic: &bip39::Mnemonic, chain: ChainId) -> String {
        let signer =
            MasterSigner::from_mnemonic(chain.bitcoin_network(), mnemonic.clone()).unwrap();
        crate::services::connect::crypto::CubeEncryptionKey::derive(
            &signer,
            chain.bitcoin_network(),
        )
        .public_key_hex()
    }

    #[test]
    fn a_ghost_import_takes_the_ghost_identity_only_for_its_own_phrase() {
        let uuid = "6f1c7a3e-2b4d-4c8e-9a10-3f2e1d0c9b8a";
        let phrase = abandon_phrase();
        let mut ghost = GhostImport {
            uuid: uuid.into(),
            name: "Old laptop".into(),
            encryption_pubkey: Some(registered_key(&phrase, ChainId::Bitcoin)),
            network: ChainId::Bitcoin,
            account: None,
        };
        assert_eq!(
            ghost_import_identity(&ghost, ChainId::Bitcoin, &phrase),
            Ok(Some(uuid::Uuid::parse_str(uuid).unwrap()))
        );
        // Another Cube's phrase is refused, naming the Cube it was typed for.
        let other = bip39::Mnemonic::parse_in(
            bip39::Language::English,
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        )
        .unwrap();
        let refused = ghost_import_identity(&ghost, ChainId::Bitcoin, &other).unwrap_err();
        assert!(
            refused.contains("doesn't belong to Old laptop"),
            "{}",
            refused
        );
        // The key is per network: the same seed on Testnet4 is not this Cube.
        assert!(ghost_import_identity(&ghost, ChainId::Testnet4, &phrase).is_err());
        // Test networks share a coin type, so the same key matches on each;
        // only the registered chain may take the identity.
        let mut testnet = GhostImport {
            encryption_pubkey: Some(registered_key(&phrase, ChainId::Testnet4)),
            network: ChainId::Testnet4,
            ..ghost.clone()
        };
        assert_eq!(
            registered_key(&phrase, ChainId::Testnet4),
            registered_key(&phrase, ChainId::Signet),
            "the premise: one key on both test networks"
        );
        assert!(ghost_import_identity(&testnet, ChainId::Testnet4, &phrase).is_ok());
        let switched = ghost_import_identity(&testnet, ChainId::Signet, &phrase).unwrap_err();
        assert!(switched.contains("registered on Testnet4"), "{}", switched);
        testnet.encryption_pubkey = None;
        assert!(
            ghost_import_identity(&testnet, ChainId::Signet, &phrase).is_err(),
            "even with no key, the form belongs to its own chain"
        );
        // Nothing registered proves the phrase, so it becomes a new Cube.
        ghost.encryption_pubkey = None;
        assert_eq!(
            ghost_import_identity(&ghost, ChainId::Bitcoin, &phrase),
            Ok(None)
        );
    }

    #[test]
    fn a_ghost_import_never_leaves_its_identity_for_the_next_cube() {
        let phrase = abandon_phrase();
        let uuid = "6f1c7a3e-2b4d-4c8e-9a10-3f2e1d0c9b8a";
        let mut home = home();
        let mut ghost = remote_cube(uuid, "Old laptop", Network::Bitcoin);
        ghost.encryption_pubkey = Some(registered_key(&phrase, ChainId::Bitcoin));
        home.remote_cubes = vec![ghost];
        let _ = home.update(Message::View(ViewMessage::ImportGhostWithPhrase(
            uuid.into(),
        )));
        for (index, word) in phrase.words().enumerate() {
            home.recovery_words[index] = zeroize::Zeroizing::new(word.to_string());
        }
        for (index, digit) in ["1", "2", "3", "4"].iter().enumerate() {
            let _ = home
                .create_cube_pin
                .update(pin_input::Message::DigitChanged(index, digit.to_string()));
            let _ = home
                .create_cube_pin_confirm
                .update(pin_input::Message::DigitChanged(index, digit.to_string()));
        }
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(home.creating_cube, "the matching phrase is accepted");
        // The ghost's ID was used for this write only: the retry slot that
        // a failed write keeps, and that Create reuses, never holds it.
        assert_ne!(
            home.pending_cube_id.map(|id| id.to_string()).as_deref(),
            Some(uuid)
        );
        let _ = home.update(Message::CubeCreated(Err("disk full".into())));
        let _ = home.update(Message::View(ViewMessage::CancelRecovery));
        assert_ne!(
            home.pending_cube_id.map(|id| id.to_string()).as_deref(),
            Some(uuid)
        );
    }

    #[test]
    fn a_blake2b_ghost_imports_from_its_recovery_phrase() {
        let phrase = abandon_phrase();
        let uuid = "0b2b2b2b-2b4d-4c8e-9a10-3f2e1d0c9b8a";
        let mut home = home();
        enable_btcb2(&mut home);
        home.network = ChainId::BitcoinBlake2b;
        home.state = State::NoCube { create_cube: false };
        let mut ghost = remote_cube(uuid, "Old laptop", Network::Bitcoin);
        ghost.network = settings::network_to_api_string(ChainId::BitcoinBlake2b);
        ghost.encryption_pubkey = Some(registered_key(&phrase, ChainId::BitcoinBlake2b));
        home.remote_cubes = vec![ghost];
        let _ = home.update(Message::View(ViewMessage::ImportGhostWithPhrase(
            uuid.into(),
        )));
        assert!(home.error.is_none(), "{:?}", home.error);
        assert!(matches!(home.state, State::RecoveryInput));
        assert_eq!(
            home.ghost_import.as_ref().map(|ghost| ghost.network),
            Some(ChainId::BitcoinBlake2b)
        );
        for (index, word) in phrase.words().enumerate() {
            home.recovery_words[index] = zeroize::Zeroizing::new(word.to_string());
        }
        for (index, digit) in ["1", "2", "3", "4"].iter().enumerate() {
            let _ = home
                .create_cube_pin
                .update(pin_input::Message::DigitChanged(index, digit.to_string()));
            let _ = home
                .create_cube_pin_confirm
                .update(pin_input::Message::DigitChanged(index, digit.to_string()));
        }
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(home.error.is_none(), "{:?}", home.error);
        assert!(home.creating_cube, "the matching phrase is accepted");
        // It reclaims the ghost's Connect identity, as on Bitcoin.
        assert_eq!(
            home.ghost_claim.as_ref().map(|(id, _)| id.as_str()),
            Some(uuid)
        );
    }

    /// A Home on the ghost import form with `phrase` and a PIN typed in.
    fn ghost_import_form(phrase: &bip39::Mnemonic, uuid: &str) -> Home {
        let mut home = home();
        let mut ghost = remote_cube(uuid, "Old laptop", Network::Bitcoin);
        ghost.encryption_pubkey = Some(registered_key(phrase, ChainId::Bitcoin));
        home.remote_cubes = vec![ghost];
        let _ = home.update(Message::View(ViewMessage::ImportGhostWithPhrase(
            uuid.into(),
        )));
        for (index, word) in phrase.words().enumerate() {
            home.recovery_words[index] = zeroize::Zeroizing::new(word.to_string());
        }
        for (index, digit) in ["1", "2", "3", "4"].iter().enumerate() {
            let _ = home
                .create_cube_pin
                .update(pin_input::Message::DigitChanged(index, digit.to_string()));
            let _ = home
                .create_cube_pin_confirm
                .update(pin_input::Message::DigitChanged(index, digit.to_string()));
        }
        home
    }

    #[test]
    fn a_ghost_import_is_refused_once_its_account_no_longer_lists_it() {
        let phrase = abandon_phrase();
        let uuid = "6f1c7a3e-2b4d-4c8e-9a10-3f2e1d0c9b8a";
        // Signed out with the form open: the logout path empties the list.
        let mut home = ghost_import_form(&phrase, uuid);
        home.remote_cubes.clear();
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(!home.creating_cube, "no write starts");
        assert!(home.ghost_claim.is_none());
        let error = home.error.clone().unwrap_or_default();
        assert!(error.contains("no longer lists Old laptop"), "{}", error);
        // Another account signed in since the ghost was picked.
        let mut home = ghost_import_form(&phrase, uuid);
        home.ghost_import.as_mut().unwrap().account = Some(41);
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(!home.creating_cube);
        // The same account still listing it goes ahead and holds the claim.
        let mut home = ghost_import_form(&phrase, uuid);
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(home.creating_cube);
        assert_eq!(home.ghost_claim, Some((uuid.to_string(), None)));
    }

    #[test]
    fn cancel_waits_for_a_ghost_import_that_is_already_writing() {
        let phrase = abandon_phrase();
        let uuid = "6f1c7a3e-2b4d-4c8e-9a10-3f2e1d0c9b8a";
        let mut home = ghost_import_form(&phrase, uuid);
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(home.creating_cube);
        let _ = home.update(Message::View(ViewMessage::CancelRecovery));
        assert!(home.creating_cube, "the write is not abandoned mid-way");
        assert!(home.ghost_import.is_some() && home.ghost_claim.is_some());
        assert!(matches!(home.state, State::RecoveryInput));
        // A failed write releases the form, and Cancel works again.
        let _ = home.update(Message::CubeCreated(Err("disk full".into())));
        assert!(home.ghost_claim.is_none());
        let _ = home.update(Message::View(ViewMessage::CancelRecovery));
        assert!(home.ghost_import.is_none());
    }

    #[test]
    fn import_with_phrase_opens_the_recovery_form_named_for_the_ghost() {
        let mut home = home();
        let mut ghost = remote_cube("ghost-a", "Old laptop", Network::Bitcoin);
        ghost.encryption_pubkey = Some("02ab".into());
        home.remote_cubes = vec![ghost];
        let _ = home.update(Message::View(ViewMessage::ImportGhostWithPhrase(
            "ghost-a".into(),
        )));
        assert!(matches!(home.state, State::RecoveryInput));
        assert_eq!(home.create_cube_name.value, "Old laptop");
        assert_eq!(
            home.ghost_import,
            Some(GhostImport {
                uuid: "ghost-a".into(),
                name: "Old laptop".into(),
                encryption_pubkey: Some("02ab".into()),
                network: ChainId::Bitcoin,
                account: None,
            })
        );
        // Cancel forgets the ghost, so a later import is a plain new Cube.
        let _ = home.update(Message::View(ViewMessage::CancelRecovery));
        assert_eq!(home.ghost_import, None);
        // An unknown registration changes nothing.
        let _ = home.update(Message::View(ViewMessage::ImportGhostWithPhrase(
            "missing".into(),
        )));
        assert_eq!(home.ghost_import, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ghost_recovery_uses_modern_sheet_two_step_phrase_then_pin() {
        let phrase = abandon_phrase();
        let wrong =
            bip39::Mnemonic::parse_in(bip39::Language::English, LOCAL_RESTORE_PHRASE).unwrap();
        let uuid = "6f1c7a3e-2b4d-4c8e-9a10-3f2e1d0c9b8a";
        let mut home = home();
        let mut ghost = remote_cube(uuid, "Grace cube 2 - signed in", Network::Bitcoin);
        ghost.encryption_pubkey = Some(registered_key(&phrase, ChainId::Bitcoin));
        home.remote_cubes = vec![ghost];

        let _ = home.update(Message::View(ViewMessage::ImportGhostWithPhrase(
            uuid.into(),
        )));
        assert!(matches!(home.state, State::RecoveryInput));
        assert!(
            home.showing_create_journey(),
            "renders in modern sheet, never legacy_frame"
        );
        assert_eq!(home.recovery_step, RecoveryStep::Phrase);

        // Step 1 shows phrase inputs and Continue, with no PIN fields.
        let step1 = restore_frame::rendered_labels(home.create_journey_frame()).await;
        assert!(step1.iter().any(|l| l == "Restore from recovery phrase"));
        assert!(step1.iter().any(|l| l == "Continue"));
        assert!(!step1.iter().any(|l| l == "Enter PIN:"));
        assert!(!step1.iter().any(|l| l == "Recover Wallet"));

        // A non-matching phrase stays on Step 1, keeps words intact, and shows an inline error.
        for (index, word) in wrong.words().enumerate() {
            home.recovery_words[index] = zeroize::Zeroizing::new(word.to_string());
        }
        let _ = home.update(Message::View(ViewMessage::VerifyRecoveryPhrase));
        assert_eq!(home.recovery_step, RecoveryStep::Phrase);
        assert!(home.restore_phrase_error.is_some());
        assert!(
            !home.recovery_words[0].is_empty(),
            "words stay in place for correction"
        );

        // Matching phrase advances to Step 2 ("Secure this Cube") with stacked PIN fields.
        for (index, word) in phrase.words().enumerate() {
            home.recovery_words[index] = zeroize::Zeroizing::new(word.to_string());
        }
        let _ = home.update(Message::View(ViewMessage::VerifyRecoveryPhrase));
        assert_eq!(home.recovery_step, RecoveryStep::Secure);
        assert!(home.restore_phrase_error.is_none());
        let step2 = restore_frame::rendered_labels(home.create_journey_frame()).await;
        assert!(step2.iter().any(|l| l == "Secure this Cube"));
        assert!(step2.iter().any(|l| l == "Enter PIN:"));
        assert!(step2.iter().any(|l| l == "Confirm PIN:"));
        assert!(step2.iter().any(|l| l == "Back"));
        assert!(step2.iter().any(|l| l == "Restore Cube"));

        // Going Back returns to Step 1 keeping words intact and clearing PINs.
        type_restore_pin(&mut home, "1234");
        let _ = home.update(Message::View(ViewMessage::RecoveryBackToPhrase));
        assert_eq!(home.recovery_step, RecoveryStep::Phrase);
        assert_eq!(home.recovery_words[0].as_str(), "abandon");
        assert!(!home.create_cube_pin.is_complete());
        assert!(!home.create_cube_pin_confirm.is_complete());

        // Re-verify, enter PIN, and submit reclaims the ghost identity.
        let _ = home.update(Message::View(ViewMessage::VerifyRecoveryPhrase));
        assert_eq!(home.recovery_step, RecoveryStep::Secure);
        type_restore_pin(&mut home, "1234");
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(home.creating_cube);
        assert_eq!(
            home.ghost_claim.as_ref().map(|(id, _)| id.as_str()),
            Some(uuid)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pins_match_status_is_localized_in_spanish_for_create_and_recovery() {
        use coincube_ui::locale::{render_in, Language};

        // Recovery Step 2
        let mut recovery = home();
        recovery.state = State::NoCube { create_cube: false };
        let _ = recovery.update(Message::View(ViewMessage::RestoreFromPhrase));
        type_phrase(&mut recovery, LOCAL_RESTORE_PHRASE);
        let _ = recovery.update(Message::View(ViewMessage::VerifyRecoveryPhrase));
        assert_eq!(recovery.recovery_step, RecoveryStep::Secure);
        type_restore_pin(&mut recovery, "1234");
        let recovery_labels = restore_frame::rendered_labels(render_in(Language::Spanish, || {
            recovery.recovery_secure_step_view()
        }))
        .await;
        assert!(
            recovery_labels.iter().any(|l| l == "Los PIN coinciden"),
            "missing Spanish PINs match in recovery: {:?}",
            recovery_labels
        );
        assert!(
            !recovery_labels.iter().any(|l| l == "PINs match"),
            "raw English PINs match leaked in recovery: {:?}",
            recovery_labels
        );

        // Create Cube form
        let mut create = home();
        create.state = State::NoCube { create_cube: true };
        type_restore_pin(&mut create, "1234");
        let create_labels = restore_frame::rendered_labels(render_in(Language::Spanish, || {
            create.create_journey_frame()
        }))
        .await;
        assert!(
            create_labels.iter().any(|l| l == "Los PIN coinciden"),
            "missing Spanish PINs match in create form: {:?}",
            create_labels
        );
        assert!(
            !create_labels.iter().any(|l| l == "PINs match"),
            "raw English PINs match leaked in create form: {:?}",
            create_labels
        );
    }

    #[test]
    fn ghost_restore_from_kit_file_opens_kit_file_sheet_on_ghost_network() {
        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        home.network = ChainId::Bitcoin;
        home.account_tier = AccountTier::Free;
        let ghost = remote_cube("ghost-kit-file", "Free cube", Network::Bitcoin);
        home.remote_cubes = vec![ghost];

        // A Connect-only ghost is not a local Cube, so a Free plan with zero
        // local Cubes still opens the kit-file restore step.
        let _ = home.update(Message::View(ViewMessage::RestoreGhostFromKitFile(
            "ghost-kit-file".into(),
        )));
        assert!(home.showing_create_journey());
        assert!(home.restore_hub);
        assert!(home.restore_kit_file.is_some());
        assert_eq!(home.network, ChainId::Bitcoin);
    }

    #[test]
    fn ghost_restore_from_kit_file_keeps_selection_and_reports_limit_when_local_full() {
        let mut home = home();
        let local = CubeSettings::new("Existing local".into(), ChainId::Bitcoin);
        home.state = State::Cubes {
            cubes: vec![local],
            source: ChainId::Bitcoin,
            create_cube: false,
        };
        home.network = ChainId::Bitcoin;
        home.account_tier = AccountTier::Free;
        let ghost = remote_cube("ghost-kit-blocked", "Other laptop", Network::Bitcoin);
        let ghost_key = launcher_catalog::ghost_key(&ghost);
        home.remote_cubes = vec![ghost];
        home.catalog.selected = Some(ghost_key.clone());

        let _ = home.update(Message::View(ViewMessage::RestoreGhostFromKitFile(
            "ghost-kit-blocked".into(),
        )));
        assert_eq!(
            home.catalog.selected.as_ref(),
            Some(&ghost_key),
            "ghost details face must stay selected when local Cube limit blocks kit-file restore"
        );
        assert!(home.restore_kit_file.is_none());
        assert!(!home.showing_create_journey());
        assert!(
            home.error
                .as_deref()
                .unwrap_or_default()
                .starts_with("Cube limit reached."),
            "expected Cube limit refusal, got {:?}",
            home.error
        );
    }

    #[test]
    fn bitcoin_import_waits_for_verified_count_after_phrase_network_switch() {
        let dir = tmp_datadir("import-waits-verified-count");
        write_cubes(
            &dir,
            ChainId::Bitcoin,
            vec![CubeSettings::new("Mainnet Local".into(), ChainId::Bitcoin)],
        );
        // Simulate an existing Bitcoin datadir (gui.toml already present) so
        // the first Bitcoin probe reads `settings.json` directly.
        let btc_config = CoincubeDirectory::new(dir.clone())
            .network_directory(ChainId::Bitcoin)
            .path()
            .join(app::config::DEFAULT_FILE_NAME);
        app::Config::new(false).to_file(&btc_config).unwrap();
        let mut home = launcher_on(&dir, ChainId::Signet);
        home.account_tier = AccountTier::Free;
        assert!(matches!(home.state, State::NoCube { .. }));

        // Start local phrase recovery on Signet, then switch to Bitcoin.
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        assert!(home.showing_local_restore());
        let probe = home.update(Message::View(ViewMessage::SelectNetwork(ChainId::Bitcoin)));
        assert_eq!(home.network, ChainId::Bitcoin);
        assert_eq!(home.cube_usage(ChainId::Bitcoin).0, None);
        assert!(
            !home.can_start_bitcoin_import(),
            "Import nav must stay disabled while Bitcoin count is unknown"
        );

        // Attempting Import before the Bitcoin probe completes refuses without
        // installing an interim NoCube or setting pending_bitcoin_import.
        let _ = home.update(Message::View(ViewMessage::ShowImportBitcoin));
        assert!(home.pending_bitcoin_import.is_none());
        assert!(home.showing_local_restore());
        assert_eq!(
            home.error.as_deref(),
            Some(
                "This device's Cubes on Bitcoin mainnet are still being counted. Try again in \
                 a moment."
            )
        );

        // Even if the user leaves phrase restore to the hub and the reload
        // probe fails, the interim NoCube must NOT read as a verified zero
        // count for Import or Create Cube.
        home.close_local_restore_to_hub();
        assert_eq!(home.cube_usage(ChainId::Bitcoin).0, None);
        assert!(!home.can_start_bitcoin_import());
        let _ = home.update(Message::Checked {
            for_chain: ChainId::Bitcoin,
            res: Err("disk error".into()),
        });
        assert_eq!(home.cube_usage(ChainId::Bitcoin).0, None);
        assert!(!home.can_start_bitcoin_import());
        let _ = home.update(Message::View(ViewMessage::ShowImportBitcoin));
        assert!(home.pending_bitcoin_import.is_none());
        home.create_cube_name.value = "Attempt".into();
        type_restore_pin(&mut home, "1234");
        let _ = home.update(Message::View(ViewMessage::CreateCube));
        assert!(
            !home.creating_cube && !matches!(home.state, State::CreationBackup(_)),
            "Create handler must not advance on an unverified count"
        );

        // Once the Bitcoin probe completes and finds the existing local Cube,
        // Import remains blocked and reports the plan-limit error.
        for result in drain(probe) {
            let _ = drain(home.update(result));
        }
        assert_eq!(home.cube_usage(ChainId::Bitcoin).0, Some(1));
        assert!(!home.can_start_bitcoin_import());
        let _ = home.update(Message::View(ViewMessage::ShowImportBitcoin));
        assert!(home.pending_bitcoin_import.is_none());
        assert!(
            home.error
                .as_deref()
                .unwrap_or_default()
                .contains("no free Cube slot"),
            "expected limit message, got {:?}",
            home.error
        );

        // When the plan has room, the verified read enables Import.
        home.server_cube_limit = Some(2);
        assert!(home.can_start_bitcoin_import());
        let _ = home.update(Message::View(ViewMessage::ShowImportBitcoin));
        assert!(home.pending_bitcoin_import.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connect_sheet_return_focus_falls_back_to_close_when_free_account_drops_kit_row() {
        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        home.account_tier = AccountTier::Free;
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        // Signed out: Restore from Connect row is mounted and is the sheet origin.
        assert_eq!(
            home.connect_sheet_origin_id(),
            Id::new(RESTORE_START_KIT_ID)
        );
        assert_eq!(
            home.connect_sheet_return_id(&Id::new(RESTORE_START_KIT_ID)),
            Some(Id::new(RESTORE_START_KIT_ID))
        );

        // Sign in to a Free account with a verified empty remote cube list
        // (no restorable Connect kits): the hub drops the Connect row, so
        // closing Connect focuses the restore sheet's close button instead.
        home.connect_account.step = ConnectFlowStep::Dashboard;
        home.connect_account.user = Some(User {
            id: 7,
            email: "free@example.com".to_string(),
            email_verified: Some(true),
            display_name: None,
        });
        home.remote_cubes.clear();
        assert_eq!(
            home.connect_sheet_return_id(&Id::new(RESTORE_START_KIT_ID)),
            Some(Id::new(RESTORE_CLOSE_ID))
        );

        // If the account has a restorable kit (or is Pro), the row survives
        // and keeps its original return focus ID.
        home.account_tier = AccountTier::Pro;
        assert_eq!(
            home.connect_sheet_return_id(&Id::new(RESTORE_START_KIT_ID)),
            Some(Id::new(RESTORE_START_KIT_ID))
        );
    }

    #[test]
    fn local_restore_secure_step_returns_to_phrase_with_open_it_when_final_check_finds_existing_cube(
    ) {
        let dir = tmp_datadir("phrase-final-check-existing");
        let mut home = launcher_on(&dir, ChainId::Signet);
        assert!(matches!(home.state, State::NoCube { .. }));

        // Step 1: enter valid phrase and advance to Step 2 (Secure).
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        let _ = home.update(Message::View(ViewMessage::VerifyRecoveryPhrase));
        assert_eq!(home.recovery_step, RecoveryStep::Secure);

        // Another window restores the same phrase on Signet before Step 2 submits.
        let mut existing = CubeSettings::new("Already Here".into(), ChainId::Signet);
        existing.master_signer_fingerprint = Some(local_restore_fingerprint());
        write_cubes(&dir, ChainId::Signet, vec![existing.clone()]);

        // Fill Step 2 PINs and press Restore Cube.
        home.create_cube_name.value = "Duplicate Attempt".into();
        type_restore_pin(&mut home, "1357");
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));

        assert!(!home.creating_cube);
        assert_eq!(
            home.recovery_step,
            RecoveryStep::Phrase,
            "finding an existing Cube on final submit must return to the Phrase step"
        );
        assert_eq!(
            home.restore_existing.as_deref(),
            Some(&(existing.id, existing.name, true))
        );
        assert!(
            !home.create_cube_pin.is_complete() && !home.create_cube_pin_confirm.is_complete(),
            "PINs must be cleared when returning to Phrase"
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let labels = rt.block_on(restore_frame::rendered_labels(home.create_journey_view()));
        assert!(
            labels.iter().any(|l| l == "Open it"),
            "returned Phrase step must render Open it action: {:?}",
            labels
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn delete_cube_modal_distinguishes_connect_kit_from_registration_only() {
        let dir = std::env::temp_dir().join(format!("del-modal-copy-{}", uuid::Uuid::new_v4()));
        let net_dir = CoincubeDirectory::new(dir.clone()).network_directory(ChainId::Bitcoin);

        // Stale local cache (has_recovery_kit() == false) with unconfirmed Connect status
        // must NOT claim Connect holds no Recovery Kit: warn instead that removing from
        // Connect can also delete recovery material uploaded from another device.
        let mut stale_local = CubeSettings::new("Free Cube".into(), ChainId::Bitcoin);
        stale_local.remote_synced = true;
        let cube_id = stale_local.id.clone();
        let mut modal =
            DeleteCubeModal::new(stale_local, net_dir.clone(), dir.clone(), None, None, true);
        let unknown_labels = restore_frame::rendered_labels(modal.view()).await;
        assert!(
            unknown_labels
                .iter()
                .any(|l| l == "Also remove from Connect (frees a Cube slot)"),
            "{:?}",
            unknown_labels
        );
        assert!(
            !unknown_labels
                .iter()
                .any(|l| l.contains("registration only")),
            "{:?}",
            unknown_labels
        );
        let _ = modal.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::DeleteConnectBackup(true),
        )));
        let unknown_checked = restore_frame::rendered_labels(modal.view()).await;
        assert!(
            unknown_checked
                .iter()
                .any(|l| l.contains("and any Recovery Kit stored in Connect")),
            "{:?}",
            unknown_checked
        );
        assert!(
            !unknown_checked
                .iter()
                .any(|l| l.contains("Connect does not hold a Recovery Kit")),
            "{:?}",
            unknown_checked
        );

        // Once Connect live-confirms no Recovery Kit and no phone envelope exist
        // for this modal visit's request_id, registration-only copy is shown.
        modal.connect_kit_request = Some(42);
        // A stale answer from an earlier modal visit for the same Cube is ignored.
        let _ = modal.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ConnectKitStatusLoaded {
                cube_id: cube_id.clone(),
                request_id: 41,
                status: ConnectKitStatus::ConfirmedAbsent,
            },
        )));
        assert_eq!(modal.connect_kit_status, ConnectKitStatus::Unknown);

        let _ = modal.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ConnectKitStatusLoaded {
                cube_id: cube_id.clone(),
                request_id: 42,
                status: ConnectKitStatus::ConfirmedAbsent,
            },
        )));
        let absent_checked = restore_frame::rendered_labels(modal.view()).await;
        assert!(
            absent_checked
                .iter()
                .any(|l| l == "Also remove Cube registration from Connect (frees a Cube slot)"),
            "{:?}",
            absent_checked
        );
        assert!(
            absent_checked
                .iter()
                .any(|l| l.contains("Connect does not hold a Recovery Kit")),
            "{:?}",
            absent_checked
        );

        // When Connect live-confirms a Kit uploaded on another device (even with
        // local cache still false), show full Recovery Kit & registration deletion copy,
        // and ensure a delayed ConfirmedAbsent from a prior visit cannot overwrite it.
        modal.connect_kit_request = Some(43);
        let _ = modal.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ConnectKitStatusLoaded {
                cube_id: cube_id.clone(),
                request_id: 43,
                status: ConnectKitStatus::ConfirmedPresent,
            },
        )));
        let _ = modal.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ConnectKitStatusLoaded {
                cube_id,
                request_id: 42,
                status: ConnectKitStatus::ConfirmedAbsent,
            },
        )));
        assert_eq!(modal.connect_kit_status, ConnectKitStatus::ConfirmedPresent);
        let present_labels = restore_frame::rendered_labels(modal.view()).await;
        assert!(
            present_labels
                .iter()
                .any(|l| l == "Also delete Connect Recovery Kit & registration (frees a Cube slot)"),
            "{:?}",
            present_labels
        );

        // Local cache true still shows Recovery Kit deletion warning immediately.
        let mut with_kit = CubeSettings::new("Pro Cube".into(), ChainId::Bitcoin);
        with_kit.remote_synced = true;
        with_kit.recovery_kit_password_backed_up = true;
        let modal = DeleteCubeModal::new(with_kit, net_dir, dir, None, None, true);
        let labels = restore_frame::rendered_labels(modal.view()).await;
        assert!(
            labels
                .iter()
                .any(|l| l == "Also delete Connect Recovery Kit & registration (frees a Cube slot)"),
            "{:?}",
            labels
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn probe_connect_kit_status_reflects_live_server_state() {
        use httpmock::{Method::GET, MockServer};
        use serde_json::json;

        // 1. Server reports password kit present on list_cubes.
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/api/v1/connect/cubes");
            then.status(200).json_body(json!({
                "data": [{
                    "id": 11,
                    "uuid": "cube-with-kit",
                    "name": "Pro",
                    "network": "bitcoin",
                    "status": "active",
                    "hasRecoveryKit": true
                }]
            }));
        });
        let client = CoincubeClient::for_test(server.base_url());
        assert_eq!(
            probe_connect_kit_status(&client, "cube-with-kit").await,
            ConnectKitStatus::ConfirmedPresent
        );

        // 2. No password kit, but phone recovery envelope exists on /recovery-kit/status.
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/api/v1/connect/cubes");
            then.status(200).json_body(json!({
                "data": [{
                    "id": 12,
                    "uuid": "cube-phone-kit",
                    "name": "Phone",
                    "network": "bitcoin",
                    "status": "active",
                    "hasRecoveryKit": false
                }]
            }));
        });
        server.mock(|when, then| {
            when.method(GET)
                .path("/api/v1/connect/cubes/12/recovery-kit/status");
            then.status(200).json_body(json!({
                "data": {
                    "hasRecoveryKit": false,
                    "hasEncryptedSeed": false,
                    "hasEncryptedWalletDescriptor": false,
                    "encryptionScheme": "argon2id",
                    "ownerSelf": {
                        "hasRecipient": true,
                        "tier": "seed_only",
                        "envelopeKinds": ["seed"]
                    }
                }
            }));
        });
        let client = CoincubeClient::for_test(server.base_url());
        assert_eq!(
            probe_connect_kit_status(&client, "cube-phone-kit").await,
            ConnectKitStatus::ConfirmedPresent
        );

        // 3. No password kit and 404 on /recovery-kit/status -> ConfirmedAbsent.
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/api/v1/connect/cubes");
            then.status(200).json_body(json!({
                "data": [{
                    "id": 13,
                    "uuid": "cube-reg-only",
                    "name": "Free",
                    "network": "bitcoin",
                    "status": "active",
                    "hasRecoveryKit": false
                }]
            }));
        });
        server.mock(|when, then| {
            when.method(GET)
                .path("/api/v1/connect/cubes/13/recovery-kit/status");
            then.status(404);
        });
        let client = CoincubeClient::for_test(server.base_url());
        assert_eq!(
            probe_connect_kit_status(&client, "cube-reg-only").await,
            ConnectKitStatus::ConfirmedAbsent
        );

        // 4. Status probe fails (500) -> Unknown (never ConfirmedAbsent).
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/api/v1/connect/cubes");
            then.status(200).json_body(json!({
                "data": [{
                    "id": 14,
                    "uuid": "cube-flaky",
                    "name": "Flaky",
                    "network": "bitcoin",
                    "status": "active",
                    "hasRecoveryKit": false
                }]
            }));
        });
        server.mock(|when, then| {
            when.method(GET)
                .path("/api/v1/connect/cubes/14/recovery-kit/status");
            then.status(500);
        });
        let client = CoincubeClient::for_test(server.base_url());
        assert_eq!(
            probe_connect_kit_status(&client, "cube-flaky").await,
            ConnectKitStatus::Unknown
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ghost_phrase_without_encryption_pubkey_does_not_claim_match() {
        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        home.network = ChainId::Bitcoin;
        let uuid = "22222222-2222-4222-8222-222222222222";
        let mut ghost = remote_cube(uuid, "Legacy Ghost", Network::Bitcoin);
        ghost.encryption_pubkey = None;
        home.remote_cubes = vec![ghost];

        let _ = home.update(Message::View(ViewMessage::ImportGhostWithPhrase(
            uuid.into(),
        )));
        let step1 = restore_frame::rendered_labels(home.create_journey_frame()).await;
        assert!(
            step1
                .iter()
                .any(|l| l.contains("Connect has no key on file for this Cube")),
            "{:?}",
            step1
        );

        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        let _ = home.update(Message::View(ViewMessage::VerifyRecoveryPhrase));
        assert_eq!(home.recovery_step, RecoveryStep::Secure);
        assert!(!home.ghost_phrase_matched);
        let step2 = restore_frame::rendered_labels(home.create_journey_frame()).await;
        assert!(
            step2.iter().any(|l| l.contains("Restores as a new Cube")),
            "{:?}",
            step2
        );
        assert!(
            !step2.iter().any(|l| l.contains("Matches \"Legacy Ghost\"")),
            "{:?}",
            step2
        );
    }

    #[test]
    fn late_duplicate_on_secure_step_returns_to_phrase_and_shows_open_it() {
        let dir = tmp_datadir("late-dup-secure");
        let mut home = launcher_on(&dir, ChainId::Signet);
        home.account_tier = AccountTier::Estate;
        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        assert!(home.showing_local_restore());

        // Pass Step 1 before the duplicate exists on disk.
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        let _ = home.update(Message::View(ViewMessage::VerifyRecoveryPhrase));
        assert_eq!(home.recovery_step, RecoveryStep::Secure);
        type_restore_pin(&mut home, "2468");

        // Another window restores the same seed before the user clicks Restore Cube.
        let mut existing = CubeSettings::new("Late Arrival".to_string(), ChainId::Signet);
        existing.master_signer_fingerprint = Some(local_restore_fingerprint());
        write_cubes(&dir, ChainId::Signet, vec![existing.clone()]);

        let task = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(drain(task).is_empty(), "no write starts on late duplicate");
        assert!(!home.creating_cube);
        assert_eq!(home.recovery_step, RecoveryStep::Phrase);
        assert!(
            !home.create_cube_pin.is_complete(),
            "PINs scrubbed on return"
        );
        assert!(!home.create_cube_pin_confirm.is_complete());
        assert_eq!(home.recovery_words[0].as_str(), "legal", "words kept");
        assert_eq!(
            home.restore_existing.as_deref(),
            Some(&(existing.id.clone(), "Late Arrival".to_string(), true))
        );

        let shown = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(restore_frame::rendered_labels(home.create_journey_frame()));
        assert!(
            shown
                .iter()
                .any(|l| l == "\"Late Arrival\" is already on this device."),
            "{:?}",
            shown
        );
        assert!(shown.iter().any(|l| l == "Open it"), "{:?}", shown);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blake2b_loss_of_availability_refuses_recovery_submit_and_keeps_cancel() {
        let phrase = abandon_phrase();
        let mut home = home();
        enable_btcb2(&mut home);
        home.state = State::NoCube { create_cube: false };
        home.network = ChainId::BitcoinBlake2b;
        let uuid = "33333333-3333-4333-8333-333333333333";
        let mut ghost = remote_cube(uuid, "Blake2b Ghost", Network::Bitcoin);
        ghost.network = settings::network_to_api_string(ChainId::BitcoinBlake2b);
        ghost.encryption_pubkey = Some(registered_key(&phrase, ChainId::BitcoinBlake2b));
        home.remote_cubes = vec![ghost];

        let _ = home.update(Message::View(ViewMessage::ImportGhostWithPhrase(
            uuid.into(),
        )));
        for (index, word) in phrase.words().enumerate() {
            home.recovery_words[index] = zeroize::Zeroizing::new(word.to_string());
        }
        let _ = home.update(Message::View(ViewMessage::VerifyRecoveryPhrase));
        assert_eq!(home.recovery_step, RecoveryStep::Secure);
        type_restore_pin(&mut home, "1234");

        // Same Connect session loses its Blake2b grant while Secure is open and
        // the anonymous global flag is off.
        home.global_blake2b_enabled = false;
        home.connect_account.features = Some(
            serde_json::from_value(serde_json::json!({
                "plans": [],
                "bitcoinBlake2bEnabled": false,
                "bitcoinBlake2bTestnet4Enabled": false,
            }))
            .unwrap(),
        );
        assert!(home
            .chain_availability(ChainId::BitcoinBlake2b)
            .reason()
            .is_some());

        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(
            !home.creating_cube,
            "unavailable Blake2b must not start recovery write"
        );
        assert!(home.error.is_some(), "refusal shown in recovery sheet");

        // Cancel remains available and exits the recovery form cleanly.
        let _ = home.update(Message::View(ViewMessage::CancelRecovery));
        assert!(home.ghost_import.is_none());
        assert!(!home.creating_cube);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bitcoin_import_handoff_keeps_local_count_unknown_until_reload_settles() {
        let mut home = home();
        home.network = ChainId::Bitcoin;
        home.account_tier = AccountTier::Estate;
        let existing = cube("local-1", "Existing BTC", Network::Bitcoin);
        home.state = State::Cubes {
            cubes: vec![existing.clone()],
            source: ChainId::Bitcoin,
            create_cube: false,
        };

        // Start local phrase restore, then hand off to Bitcoin import.
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        assert!(home.showing_local_restore());
        let _ = home.update(Message::View(ViewMessage::ShowImportBitcoin));
        assert!(home.pending_bitcoin_import.is_some());
        assert!(home.local_count_pending);
        assert_eq!(
            home.cube_usage(ChainId::Bitcoin).0,
            None,
            "local count must be unknown, not zero, until reload completes"
        );

        // Even if the plan limit drops to 1 during the reload window, Create Cube is refused.
        home.account_tier = AccountTier::Free;
        home.create_cube_name = coincube_ui::component::form::Value {
            value: "Second Cube".into(),
            warning: None,
            valid: true,
        };
        type_restore_pin(&mut home, "1234");
        let _ = home.update(Message::View(ViewMessage::CreateCube));
        assert!(
            !home.creating_cube,
            "Create must not proceed while local Cube count is unknown"
        );
        assert!(home.error.is_some());

        // Reload failure keeps count unknown, shows error, and offers Retry in footer.
        let _ = home.update(Message::Checked {
            for_chain: ChainId::Bitcoin,
            res: Err("disk read failed".into()),
        });
        assert!(home.local_count_pending);
        assert!(home.local_count_reload_failed);
        assert_eq!(home.cube_usage(ChainId::Bitcoin).0, None);
        let labels = restore_frame::rendered_labels(home.create_journey_frame()).await;
        assert!(labels.iter().any(|l| l == "Retry"), "{:?}", labels);

        // Pressing Retry clears failed flag and re-probes; once Checked succeeds,
        // the real count (1) is restored and blocks Create on Free plan.
        let _ = home.update(Message::View(ViewMessage::Check));
        assert!(!home.local_count_reload_failed);
        let _ = home.update(Message::Checked {
            for_chain: ChainId::Bitcoin,
            res: Ok(State::Cubes {
                cubes: vec![existing],
                source: ChainId::Bitcoin,
                create_cube: false,
            }),
        });
        assert!(!home.local_count_pending);
        assert_eq!(home.cube_usage(ChainId::Bitcoin).0, Some(1));
        let _ = home.update(Message::View(ViewMessage::CreateCube));
        assert!(!home.creating_cube);
        assert!(home.error.is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn phrase_to_overview_and_phone_show_reload_error_and_retry_on_failure() {
        for (destination, label) in [
            (ViewMessage::ShowRestoreHub, "Overview"),
            (ViewMessage::ShowRestorePhone, "Recover with phone"),
        ] {
            let mut home = home();
            home.network = ChainId::Bitcoin;
            home.account_tier = AccountTier::Estate;
            let existing = cube("local-1", "Existing BTC", Network::Bitcoin);
            home.state = State::Cubes {
                cubes: vec![existing.clone()],
                source: ChainId::Bitcoin,
                create_cube: false,
            };

            let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
            assert!(home.showing_local_restore(), "{}", label);
            let _ = home.update(Message::View(destination));
            assert!(home.restore_hub, "{}", label);
            assert!(home.local_count_pending, "{}", label);

            let _ = home.update(Message::Checked {
                for_chain: ChainId::Bitcoin,
                res: Err("disk read failed".into()),
            });
            assert!(home.local_count_pending, "{}", label);
            assert!(home.local_count_reload_failed, "{}", label);
            let labels = restore_frame::rendered_labels(home.create_journey_frame()).await;
            assert!(
                labels.iter().any(|l| l.contains("disk read failed")),
                "{}: expected reload error in {:?}",
                label,
                labels
            );
            assert!(
                labels.iter().any(|l| l == "Retry"),
                "{}: expected Retry action in {:?}",
                label,
                labels
            );

            // Pressing Retry clears the failed flag and lets a fresh Checked settle.
            let _ = home.update(Message::View(ViewMessage::Check));
            assert!(!home.local_count_reload_failed, "{}", label);
            let _ = home.update(Message::Checked {
                for_chain: ChainId::Bitcoin,
                res: Ok(State::Cubes {
                    cubes: vec![existing],
                    source: ChainId::Bitcoin,
                    create_cube: false,
                }),
            });
            assert!(!home.local_count_pending, "{}", label);
            assert_eq!(home.cube_usage(ChainId::Bitcoin).0, Some(1), "{}", label);
        }
    }

    #[test]
    fn delete_cube_modal_reopen_assigns_fresh_probe_request_id() {
        let mut home = home();
        let mut client = CoincubeClient::new();
        client.set_token("synthetic-delete-probe-token");
        home.connect_account.install_admitted_client(client);
        home.connect_account.step = ConnectFlowStep::Dashboard;
        home.connect_account.user = Some(User {
            id: 7,
            email: "founder@example.com".to_string(),
            email_verified: Some(true),
            display_name: None,
        });
        let mut synced = cube("synced-cube", "Synced", Network::Bitcoin);
        synced.remote_synced = true;
        home.state = State::Cubes {
            cubes: vec![synced],
            source: ChainId::Bitcoin,
            create_cube: false,
        };

        // Visit 1 opens Delete and receives a probe request ID.
        let _ = home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ShowModal(0),
        )));
        let req1 = home
            .delete_cube_modal
            .as_ref()
            .and_then(|m| m.connect_kit_request)
            .expect("visit 1 must assign a probe request_id");

        // Close and reopen Delete for the same Cube -> Visit 2 gets a newer request ID.
        let _ = home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::CloseModal,
        )));
        let _ = home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ShowModal(0),
        )));
        let req2 = home
            .delete_cube_modal
            .as_ref()
            .and_then(|m| m.connect_kit_request)
            .expect("visit 2 must assign a probe request_id");
        assert_ne!(req1, req2);

        // Visit 2 confirms a Kit is present; delayed Visit 1 answer claiming absence is ignored.
        let _ = home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ConnectKitStatusLoaded {
                cube_id: "synced-cube".into(),
                request_id: req2,
                status: ConnectKitStatus::ConfirmedPresent,
            },
        )));
        let _ = home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ConnectKitStatusLoaded {
                cube_id: "synced-cube".into(),
                request_id: req1,
                status: ConnectKitStatus::ConfirmedAbsent,
            },
        )));
        assert_eq!(
            home.delete_cube_modal
                .as_ref()
                .map(|m| m.connect_kit_status),
            Some(ConnectKitStatus::ConfirmedPresent)
        );
    }

    #[test]
    fn ghost_kit_file_restore_keeps_card_visible_when_local_limit_reached() {
        let mut home = home();
        home.network = ChainId::Bitcoin;
        home.account_tier = AccountTier::Free;
        let local = cube("local-btc", "Local BTC", Network::Bitcoin);
        home.state = State::Cubes {
            cubes: vec![local],
            source: ChainId::Bitcoin,
            create_cube: false,
        };
        let ghost = remote_cube("ghost-btc", "Ghost BTC", Network::Bitcoin);
        let ghost_key = launcher_catalog::ghost_key(&ghost);
        home.remote_cubes = vec![ghost];
        home.catalog.selected = Some(ghost_key.clone());

        let _ = home.update(Message::View(ViewMessage::RestoreGhostFromKitFile(
            "ghost-btc".into(),
        )));
        assert!(
            home.restore_kit_file.is_none(),
            "kit-file step must not open when local Cube fills the 1-Cube limit"
        );
        assert_eq!(
            home.catalog.selected.as_ref(),
            Some(&ghost_key),
            "ghost card stays visible when refused"
        );
        assert!(
            home.error.is_some(),
            "refusal reason must be displayed instead of silent no-op"
        );
    }

    #[test]
    fn bip39_suggestions_are_lowercase_limited_and_prefix_checked() {
        assert!(bip39_suggestions("", 5).is_empty());
        assert!(bip39_suggestions("ab", 0).is_empty());

        let suggestions = bip39_suggestions("AB", 3);
        assert_eq!(suggestions.len(), 3);
        assert!(suggestions.iter().all(|word| word.starts_with("ab")));
    }

    #[test]
    fn cube_limit_prefers_server_limit_and_counts_remote_cubes_on_current_network() {
        let mut home = home();
        home.account_tier = AccountTier::Free;
        assert_eq!(home.cube_limit(), 1);

        home.server_cube_limit = Some(5);
        assert_eq!(home.cube_limit(), 5);

        home.state = State::Cubes {
            cubes: vec![
                cube("local-a", "Local A", Network::Bitcoin),
                cube("local-b", "Local B", Network::Bitcoin),
            ],
            create_cube: false,
            source: crate::chain::ChainId::Bitcoin,
        };
        home.remote_cubes = vec![
            remote_cube("remote-mainnet", "Remote Mainnet", Network::Bitcoin),
            remote_cube("remote-signet", "Remote Signet", Network::Signet),
        ];

        assert_eq!(home.total_cube_count(), 3);
    }

    #[test]
    fn create_cube_form_toggles_and_resets_transient_inputs() {
        let mut home = home();
        home.state = State::Cubes {
            cubes: Vec::new(),
            create_cube: false,
            source: crate::chain::ChainId::Bitcoin,
        };

        let _ = home.update(Message::View(ViewMessage::ShowCreateCube(true)));
        assert!(matches!(
            home.state,
            State::Cubes {
                create_cube: true,
                ..
            }
        ));

        let _ = home.update(Message::View(ViewMessage::CubeNameEdited("  ".to_string())));
        assert!(!home.create_cube_name.valid);
        assert!(home.error.is_none());

        home.create_cube_name.value = "Temporary".to_string();
        home.create_cube_pin.digits = [
            "1".to_string(),
            "2".to_string(),
            "3".to_string(),
            "4".to_string(),
        ];
        home.create_cube_pin_confirm.digits = [
            "1".to_string(),
            "2".to_string(),
            "3".to_string(),
            "4".to_string(),
        ];
        home.recovery_words[0] = zeroize::Zeroizing::new("abandon".to_string());
        home.recovery_active_index = Some(0);
        home.passkey_mode = !home.default_passkey_mode();

        let _ = home.update(Message::View(ViewMessage::ShowCreateCube(false)));

        assert!(matches!(
            home.state,
            State::Cubes {
                create_cube: false,
                ..
            }
        ));
        assert!(home.create_cube_name.value.is_empty());
        assert_eq!(home.create_cube_pin.value().as_str(), "");
        assert_eq!(home.create_cube_pin_confirm.value().as_str(), "");
        assert!(home.recovery_words.iter().all(|word| word.is_empty()));
        assert!(home.recovery_active_index.is_none());
        let expected_default = home.default_passkey_mode();
        assert_eq!(
            home.passkey_mode, expected_default,
            "dismissing restores the default unlock method"
        );
    }

    /// With no local Cube but remote ones to restore, `NoCube` is a list
    /// screen: it shows the list plus a "Create Cube" button, and the form is
    /// only reached by pressing it. Stacking the form under the list is what
    /// made this screen read as two pages at once.
    #[test]
    fn no_cube_with_remote_cubes_lists_them_instead_of_showing_the_form() {
        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        home.remote_cubes = vec![remote_cube("remote-a", "Remote A", Network::Bitcoin)];

        assert!(home.has_cube_list());
        assert!(
            !home.showing_create_form(),
            "the list, not the form, is the landing screen when there is something to list"
        );

        let _ = home.update(Message::View(ViewMessage::ShowCreateCube(true)));
        assert!(matches!(home.state, State::NoCube { create_cube: true }));
        assert!(home.showing_create_form());

        let _ = home.update(Message::View(ViewMessage::ShowCreateCube(false)));
        assert!(matches!(home.state, State::NoCube { create_cube: false }));
        assert!(!home.showing_create_form());
        home.view();
    }

    #[test]
    fn no_local_cubes_land_on_launcher_regardless_of_connect_session() {
        for signed_in in [false, true] {
            let mut home = home();
            if signed_in {
                let mut client = CoincubeClient::new();
                client.set_token("synthetic-launcher-session");
                home.connect_account.install_admitted_client(client);
                home.connect_account.step = ConnectFlowStep::Dashboard;
            }
            assert_eq!(home.connect_account.is_authenticated(), signed_in);
            drop(home.update(Message::Checked {
                for_chain: ChainId::Bitcoin,
                res: Ok(State::NoCube { create_cube: false }),
            }));
            assert!(!home.has_cube_list());
            assert!(!home.showing_create_form());
            assert!(launcher_catalog::catalog_visible(&home));
            home.view();

            drop(home.update(Message::View(ViewMessage::ShowCreateCube(true))));
            assert!(home.showing_create_journey());
            assert!(home.can_leave_create_journey());
            drop(home.update(Message::View(ViewMessage::ShowCreateCube(false))));
            assert!(launcher_catalog::catalog_visible(&home));
        }
    }

    /// A late Connect response must preserve explicitly opened creation.
    #[test]
    fn a_remote_cube_fetch_does_not_steal_a_create_form_being_filled_in() {
        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        drop(home.update(Message::View(ViewMessage::ShowCreateCube(true))));
        assert!(home.showing_create_form());
        assert!(matches!(home.state, State::NoCube { create_cube: true }));

        let _ = home.update(Message::View(ViewMessage::CubeNameEdited(
            "Half typed".to_string(),
        )));

        let current = home.remote_cubes_request;
        let _ = home.update(Message::RemoteCubesLoaded {
            request_id: current,
            connect_off: Vec::new(),
            marks: Default::default(),
            result: Ok(vec![remote_cube("remote-a", "Remote A", Network::Bitcoin)]),
        });

        assert!(home.has_cube_list(), "the fetch did land a list");
        assert!(
            matches!(home.state, State::NoCube { create_cube: true }),
            "the explicit creation choice survives the fetch"
        );
        assert!(
            home.showing_create_form(),
            "the user keeps the form they were filling in"
        );
        assert_eq!(home.create_cube_name.value, "Half typed");
    }

    /// A late Connect response populates the Launcher without opening creation.
    #[test]
    fn a_remote_cube_fetch_keeps_the_launcher_visible() {
        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        assert!(!home.showing_create_form());

        let current = home.remote_cubes_request;
        let _ = home.update(Message::RemoteCubesLoaded {
            request_id: current,
            connect_off: Vec::new(),
            marks: Default::default(),
            result: Ok(vec![remote_cube("remote-a", "Remote A", Network::Bitcoin)]),
        });

        assert!(matches!(home.state, State::NoCube { create_cube: false }));
        assert!(
            !home.showing_create_form(),
            "the freshly-loaded list stays on the Launcher"
        );
        home.view();
    }

    /// An empty network stays on the Launcher even with remote Cubes elsewhere.
    #[test]
    fn remote_cubes_on_another_network_do_not_count_as_a_list() {
        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        home.remote_cubes = vec![remote_cube(
            "remote-signet",
            "Remote Signet",
            Network::Signet,
        )];

        assert!(!home.has_cube_list());
        assert!(!home.showing_create_form());
    }

    #[test]
    fn create_cube_validation_reports_pin_and_limit_errors_before_side_effects() {
        let mut home = home();
        home.state = State::Cubes {
            cubes: Vec::new(),
            create_cube: true,
            source: crate::chain::ChainId::Bitcoin,
        };
        home.create_cube_name.value = "My Cube".to_string();
        // PIN-path validation: the form defaults to a passkey where one is
        // available, which skips every check below.
        home.passkey_mode = false;

        let _ = home.update(Message::View(ViewMessage::CreateCube));
        assert_eq!(home.error.as_deref(), Some("Please enter all 4 PIN digits"));

        home.create_cube_pin.digits = [
            "1".to_string(),
            "2".to_string(),
            "3".to_string(),
            "4".to_string(),
        ];
        let _ = home.update(Message::View(ViewMessage::CreateCube));
        assert_eq!(
            home.error.as_deref(),
            Some("Please confirm all 4 PIN digits")
        );

        home.create_cube_pin_confirm.digits = [
            "1".to_string(),
            "2".to_string(),
            "3".to_string(),
            "5".to_string(),
        ];
        let _ = home.update(Message::View(ViewMessage::CreateCube));
        assert_eq!(home.error.as_deref(), Some("PIN codes do not match"));

        home.state = State::Cubes {
            cubes: vec![
                cube("local-a", "Local A", Network::Bitcoin),
                cube("local-b", "Local B", Network::Bitcoin),
            ],
            create_cube: true,
            source: crate::chain::ChainId::Bitcoin,
        };
        home.create_cube_pin_confirm.digits = [
            "1".to_string(),
            "2".to_string(),
            "3".to_string(),
            "4".to_string(),
        ];
        home.account_tier = AccountTier::Free;
        home.server_cube_limit = None;

        let _ = home.update(Message::View(ViewMessage::CreateCube));
        // Two Cubes on Free's one (billing v2 limits): over the limit, the
        // copy says what the plan includes and that existing Cubes keep working.
        let error = home.error.clone().unwrap_or_default();
        assert!(
            error.contains(
                "Cube limit reached. You have 2 Cubes on Bitcoin mainnet; Free includes 1."
            ),
            "{}",
            error
        );
        assert!(error.contains("Existing Cubes keep working."), "{}", error);
        assert!(!home.creating_cube);

        // Exactly at the limit keeps the ratio.
        home.error = None;
        home.state = State::Cubes {
            cubes: vec![cube("local-a", "Local A", Network::Bitcoin)],
            create_cube: true,
            source: crate::chain::ChainId::Bitcoin,
        };
        let _ = home.update(Message::View(ViewMessage::CreateCube));
        let error = home.error.clone().unwrap_or_default();
        assert!(
            error.contains("Bitcoin mainnet: 1/1 Cubes on the Free plan."),
            "{}",
            error
        );
    }

    #[test]
    fn recovery_word_input_normalizes_to_valid_bip39_prefixes() {
        let mut home = home();
        home.error = Some("old".to_string());

        let _ = home.update(Message::View(ViewMessage::RecoveryWordInput {
            index: 0,
            word: "ABANDON123!".to_string(),
        }));

        assert_eq!(home.recovery_words[0].as_str(), "abandon");
        assert_eq!(home.recovery_active_index, Some(0));
        assert!(home.error.is_none());

        let _ = home.update(Message::View(ViewMessage::SelectRecoverySuggestion {
            index: 0,
            word: "ability".to_string(),
        }));
        assert_eq!(home.recovery_words[0].as_str(), "ability");
        assert!(home.recovery_active_index.is_none());

        let _ = home.update(Message::View(ViewMessage::RecoveryWordInput {
            index: 20,
            word: "zoo".to_string(),
        }));
        assert_eq!(home.recovery_words[0].as_str(), "ability");
    }

    #[test]
    fn invalid_recovery_submit_clears_words_and_sets_parse_error() {
        let mut home = home();
        home.recovery_words[0] = zeroize::Zeroizing::new("abandon".to_string());
        home.recovery_active_index = Some(0);

        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));

        assert!(home.recovery_words.iter().all(|word| word.is_empty()));
        assert!(home.recovery_active_index.is_none());
        assert!(home.error.is_some());
    }

    #[test]
    fn remote_cube_and_recovery_method_modals_follow_selected_cube() {
        let mut home = home();
        home.remote_cubes = vec![remote_cube("remote-a", "Remote A", Network::Bitcoin)];

        let _ = home.update(Message::View(ViewMessage::ShowRecoveryMethodPicker(
            "remote-a".to_string(),
        )));
        assert!(matches!(
            &home.recovery_method_modal,
            Some(modal) if modal.cube.uuid == "remote-a"
        ));

        let _ = home.update(Message::View(ViewMessage::CloseRecoveryMethodPicker));
        assert!(home.recovery_method_modal.is_none());

        let _ = home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ShowRemoteModal("remote-a".to_string()),
        )));
        assert!(matches!(
            &home.delete_remote_cube_modal,
            Some(modal) if modal.cube.uuid == "remote-a" && !modal.deleting
        ));

        // Connect could restore this Cube, so Delete waits for its name.
        let _ = home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ConfirmRemoteDelete("remote-a".to_string()),
        )));
        assert!(matches!(
            &home.delete_remote_cube_modal,
            Some(modal) if !modal.deleting && modal.error.is_none()
        ));
        let typed =
            catalog_display_name(&home.delete_remote_cube_modal.as_ref().unwrap().cube.name);
        let _ = home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::RemoteNameInput(typed),
        )));
        let _ = home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ConfirmRemoteDelete("remote-a".to_string()),
        )));
        assert!(matches!(
            &home.delete_remote_cube_modal,
            Some(modal)
                if !modal.deleting
                    && modal.error.as_deref() == Some("Not authenticated with Connect")
        ));

        let _ = home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::CloseRemoteModal,
        )));
        assert!(home.delete_remote_cube_modal.is_none());
    }

    #[test]
    fn remote_delete_requires_the_name_when_connect_holds_any_backup() {
        let restorable = remote_cube("remote-a", "Remote A", Network::Bitcoin);
        let mut bare = remote_cube("remote-b", "Remote B", Network::Bitcoin);
        bare.has_recovery_kit = false;
        bare.has_encrypted_seed = false;
        let modal = |cube: RemoteCube, typed: &str| DeleteRemoteCubeModal {
            cube,
            deleting: false,
            error: None,
            typed_name: typed.to_string(),
        };

        assert!(!modal(restorable.clone(), "").name_confirmed());
        assert!(!modal(restorable.clone(), "Remote").name_confirmed());
        assert!(modal(restorable.clone(), " Remote A ").name_confirmed());
        assert!(modal(bare, "").name_confirmed());

        let mut descriptor_only = remote_cube("remote-c", "Remote C", Network::Bitcoin);
        descriptor_only.network = settings::network_to_api_string(ChainId::BitcoinBlake2b);
        descriptor_only.has_encrypted_seed = false;
        let guarded = modal(descriptor_only.clone(), "");
        assert!(guarded.holds_backup());
        assert!(!guarded.restorable());
        assert!(!guarded.name_confirmed());
        assert!(modal(descriptor_only, "Remote C").name_confirmed());

        // Restore instead closes the delete and hands over to the restore.
        let mut home = home();
        home.remote_cubes = vec![restorable.clone()];
        home.delete_remote_cube_modal = Some(modal(restorable, ""));
        let _ = home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::RestoreInstead("remote-a".to_string()),
        )));
        assert!(home.delete_remote_cube_modal.is_none());
    }

    #[test]
    fn loaded_remote_cubes_limits_and_checked_state_update_home_cache() {
        let mut home = home();

        let _ = home.update(Message::CubeLimitsLoaded(Ok(CubeLimitsResponse {
            network: "mainnet".to_string(),
            current_count: 1,
            max_allowed: 4,
        })));
        assert_eq!(home.server_cube_limit, Some(4));

        let remote = remote_cube("local-a", "Remote A", Network::Bitcoin);
        let current = home.remote_cubes_request;
        let _ = home.update(Message::RemoteCubesLoaded {
            request_id: current,
            connect_off: Vec::new(),
            marks: Default::default(),
            result: Ok(vec![remote.clone()]),
        });
        assert_eq!(home.remote_cubes.len(), 1);

        let _ = home.update(Message::RemoteCubesLoaded {
            request_id: current,
            connect_off: Vec::new(),
            marks: Default::default(),
            result: Err("offline".to_string()),
        });
        assert_eq!(home.remote_cubes.len(), 1);

        let _ = home.update(Message::Checked {
            for_chain: crate::chain::ChainId::Bitcoin,
            res: Ok(State::Cubes {
                cubes: vec![cube("local-a", "Local A", Network::Bitcoin)],
                create_cube: false,
                source: crate::chain::ChainId::Bitcoin,
            }),
        });

        assert!(home.remote_cubes.is_empty());
        assert!(matches!(home.state, State::Cubes { .. }));
    }

    /// Two fetches in flight, the newer one finishing first. The older result
    /// must not be applied: `fetch_remote_cubes` has three unsynchronised
    /// triggers and each call's latency scales with the number of remote cubes
    /// to probe, so arrival order is not issue order. Applying by arrival rolls
    /// the list back to a stale server view.
    #[test]
    fn a_late_remote_cube_fetch_does_not_clobber_a_newer_one() {
        let mut home = signed_in_home();

        // Two overlapping fetches, each claiming its own generation.
        let _ = home.fetch_remote_cubes();
        let older = home.remote_cubes_request;
        let _ = home.fetch_remote_cubes();
        let newer = home.remote_cubes_request;
        assert_ne!(older, newer, "each fetch must claim its own generation");

        // The newer fetch lands first and is applied.
        let _ = home.update(Message::RemoteCubesLoaded {
            request_id: newer,
            connect_off: Vec::new(),
            marks: Default::default(),
            result: Ok(vec![remote_cube("newer", "Newer", Network::Bitcoin)]),
        });
        assert_eq!(home.remote_cubes.len(), 1);
        assert_eq!(home.remote_cubes[0].uuid, "newer");

        // The older one straggles in afterwards and must be dropped.
        let _ = home.update(Message::RemoteCubesLoaded {
            request_id: older,
            connect_off: Vec::new(),
            marks: Default::default(),
            result: Ok(vec![
                remote_cube("stale-a", "Stale A", Network::Bitcoin),
                remote_cube("stale-b", "Stale B", Network::Bitcoin),
            ]),
        });
        assert_eq!(
            home.remote_cubes.len(),
            1,
            "a superseded fetch must not overwrite the newer server view"
        );
        assert_eq!(home.remote_cubes[0].uuid, "newer");
    }

    /// Deleting a remote Cube while a fetch is in flight. The fetch was issued
    /// before the delete settled, so its list still contains the deleted Cube —
    /// applying it would put the row the user just deleted back on screen. The
    /// delete branch must invalidate it and re-fetch.
    #[test]
    fn a_fetch_in_flight_at_remote_delete_cannot_restore_the_deleted_cube() {
        let mut home = signed_in_home();
        home.remote_cubes = vec![
            remote_cube("remote-a", "Remote A", Network::Bitcoin),
            remote_cube("remote-b", "Remote B", Network::Bitcoin),
        ];

        // A fetch starts, then the delete for "remote-a" confirms and settles
        // before that fetch's response arrives.
        let _ = home.fetch_remote_cubes();
        let inflight = home.remote_cubes_request;

        let _ = home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ShowRemoteModal("remote-a".to_string()),
        )));
        let _ = home.update(Message::RemoteCubeDeleted(Ok(())));

        assert!(
            home.delete_remote_cube_modal.is_none(),
            "a settled delete must close its modal"
        );
        assert_eq!(
            home.remote_cubes
                .iter()
                .map(|rc| rc.uuid.as_str())
                .collect::<Vec<_>>(),
            vec!["remote-b"],
        );
        assert_ne!(
            home.remote_cubes_request, inflight,
            "the delete must supersede the pre-delete fetch"
        );

        // The pre-delete response straggles in, still listing the deleted Cube.
        let _ = home.update(Message::RemoteCubesLoaded {
            request_id: inflight,
            connect_off: Vec::new(),
            marks: Default::default(),
            result: Ok(vec![
                remote_cube("remote-a", "Remote A", Network::Bitcoin),
                remote_cube("remote-b", "Remote B", Network::Bitcoin),
            ]),
        });
        assert_eq!(
            home.remote_cubes
                .iter()
                .map(|rc| rc.uuid.as_str())
                .collect::<Vec<_>>(),
            vec!["remote-b"],
            "a fetch issued before the delete must not restore the deleted Cube"
        );

        // The refreshed fetch the delete kicked off is authoritative.
        let refreshed = home.remote_cubes_request;
        let _ = home.update(Message::RemoteCubesLoaded {
            request_id: refreshed,
            connect_off: Vec::new(),
            marks: Default::default(),
            result: Ok(vec![remote_cube("remote-b", "Remote B", Network::Bitcoin)]),
        });
        assert_eq!(
            home.remote_cubes
                .iter()
                .map(|rc| rc.uuid.as_str())
                .collect::<Vec<_>>(),
            vec!["remote-b"],
        );
    }

    /// Logging out while a fetch is in flight. The logout branch clears
    /// `remote_cubes`, but the running fetch belongs to the account just left —
    /// if its result still applied, the previous account's Cubes would reappear
    /// on screen after sign-out.
    #[test]
    fn a_fetch_in_flight_at_logout_cannot_repopulate_the_list() {
        use crate::app::view::ConnectAccountMessage;

        let mut home = signed_in_home();
        let _ = home.fetch_remote_cubes();
        let inflight = home.remote_cubes_request;

        // Real logout path, not a direct poke at the generation: this is the
        // branch that clears the list, and it has to invalidate too.
        let _ = home.update(Message::View(ViewMessage::ConnectAccount(
            ConnectAccountMessage::LogOut,
        )));
        assert!(!home.connect_account.is_authenticated());
        assert!(home.remote_cubes.is_empty());

        let _ = home.update(Message::RemoteCubesLoaded {
            request_id: inflight,
            connect_off: Vec::new(),
            marks: Default::default(),
            result: Ok(vec![remote_cube(
                "prior-account",
                "Prior Account Cube",
                Network::Bitcoin,
            )]),
        });
        assert!(
            home.remote_cubes.is_empty(),
            "a fetch issued for the signed-out account must not repopulate the list"
        );
    }

    #[test]
    fn decoy_session_filters_local_cubes_and_suppresses_remote_cubes() {
        let dir = tmp_datadir("decoy-session-home");
        let mut home = signed_in_home_with_datadir(&dir);

        let real = cube("real-vault-1", "Real Vault", Network::Bitcoin);
        let decoy = cube("decoy-spark-1", "Spending", Network::Bitcoin);

        let decoy_state = crate::services::duress::DuressLocalState {
            enrolled: true,
            active: true,
            decoy_cube_id: Some("decoy-spark-1".to_string()),
            decoy_session_active: true,
            ..Default::default()
        };
        decoy_state.save(&dir).unwrap();

        // Checked local cubes are filtered down to ONLY the Decoy Cube.
        let _ = home.update(Message::Checked {
            for_chain: ChainId::Bitcoin,
            res: Ok(State::Cubes {
                cubes: vec![real, decoy],
                create_cube: false,
                source: ChainId::Bitcoin,
            }),
        });
        match &home.state {
            State::Cubes { cubes, .. } => {
                assert_eq!(cubes.len(), 1);
                assert_eq!(cubes[0].id, "decoy-spark-1");
            }
            _ => panic!("expected State::Cubes with only decoy cube"),
        }

        // Pre-existing remote_cubes are cleared and new RemoteCubesLoaded results
        // are suppressed while the Decoy Session is active.
        home.remote_cubes = vec![remote_cube("cloud-real-1", "Cloud Real", Network::Bitcoin)];
        let _ = home.fetch_remote_cubes();
        assert!(
            home.remote_cubes.is_empty(),
            "fetch_remote_cubes must clear remote_cubes during Decoy Session"
        );
        let current_req = home.remote_cubes_request;
        let _ = home.update(Message::RemoteCubesLoaded {
            request_id: current_req,
            connect_off: Vec::new(),
            marks: Default::default(),
            result: Ok(vec![remote_cube(
                "cloud-real-2",
                "Cloud Real 2",
                Network::Bitcoin,
            )]),
        });
        assert!(
            home.remote_cubes.is_empty(),
            "apply_remote_cubes must suppress remote_cubes during Decoy Session"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Billing v2: an upgrade or downgrade mid-session changes which Cubes
    /// Connect keeps on. A plan load that changes the tier must re-read the
    /// list so a "Connect off" tag doesn't outlive the upgrade, and must
    /// supersede a fetch started under the old tier.
    #[test]
    fn a_tier_change_refetches_the_cube_list_for_connect_off_tags() {
        use crate::app::view::ConnectAccountMessage;

        // The tier change persists to the datadir: keep it out of the crate.
        let dir = tmp_datadir("tier-change-refetch");
        let mut home = signed_in_home_with_datadir(&dir);
        home.account_tier = AccountTier::default();
        home.connect_off_cubes.insert("cube-1".to_string());
        let _ = home.fetch_remote_cubes();
        let inflight = home.remote_cubes_request;

        // Same tier: nothing to re-read.
        let generation = home.connect_account.session_generation();
        let _ = home.update(Message::View(ViewMessage::ConnectAccount(
            ConnectAccountMessage::PlanLoaded(None, generation),
        )));
        assert_eq!(home.remote_cubes_request, inflight);

        // Upgrade to Pro.
        let _ = home.update(Message::View(ViewMessage::ConnectAccount(
            ConnectAccountMessage::PlanLoaded(Some(duress_entitled_plan()), generation),
        )));
        assert_eq!(home.account_tier, AccountTier::Pro);
        assert_ne!(
            home.remote_cubes_request, inflight,
            "a tier change must start a fresh catalog fetch"
        );

        // The fetch from before the upgrade lands late with an old view.
        let _ = home.update(Message::RemoteCubesLoaded {
            request_id: inflight,
            connect_off: vec!["cube-2".to_string()],
            marks: Default::default(),
            result: Ok(Vec::new()),
        });
        assert!(
            !home.connect_off_cubes.contains("cube-2"),
            "a fetch from the old tier must be dropped"
        );
        // The fresh one says Connect is back on.
        let refreshed = home.remote_cubes_request;
        let _ = home.update(Message::RemoteCubesLoaded {
            request_id: refreshed,
            connect_off: Vec::new(),
            marks: Default::default(),
            result: Ok(Vec::new()),
        });
        assert!(home.connect_off_cubes.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A refusal reason describes what *one account's* server said. The local
    /// Cube outlives the sign-out, so a reason left behind would be shown under
    /// the next account — rendered with that account's tier and limits — to
    /// someone who may have slots to spare.
    #[test]
    fn a_refusal_reason_does_not_follow_the_local_cube_into_the_next_account() {
        use crate::app::view::ConnectAccountMessage;

        let mut home = signed_in_home();
        let local = cube("local-a", "Local A", Network::Bitcoin);
        home.state = State::Cubes {
            cubes: vec![local.clone()],
            create_cube: false,
            source: crate::chain::ChainId::Bitcoin,
        };
        home.cube_sync_errors.insert(
            local.id.clone(),
            "Cube limit reached for this network".to_string(),
        );

        // Real logout path — the branch that already clears the rest of the
        // account-scoped state.
        let _ = home.update(Message::View(ViewMessage::ConnectAccount(
            ConnectAccountMessage::LogOut,
        )));
        assert!(!home.connect_account.is_authenticated());

        assert!(
            home.cube_sync_hint(&local).is_none(),
            "the previous account's refusal must not describe this Cube under the next one"
        );
    }

    #[test]
    fn rename_modal_edits_and_cancels_without_touching_disk() {
        let mut home = home();
        home.state = State::Cubes {
            cubes: vec![cube("local-a", "Local A", Network::Bitcoin)],
            create_cube: false,
            source: crate::chain::ChainId::Bitcoin,
        };

        let _ = home.update(Message::View(ViewMessage::RenameCube(0)));
        let key = CubeCatalogKey {
            chain: ChainId::Bitcoin,
            cube_id: "local-a".into(),
        };
        assert_eq!(
            home.rename_cube_modal,
            Some((key.clone(), "Local A".to_string()))
        );

        let _ = home.update(Message::View(ViewMessage::RenameCubeNameEdited(
            "Renamed".to_string(),
        )));
        assert_eq!(home.rename_cube_modal, Some((key, "Renamed".to_string())));

        let _ = home.update(Message::View(ViewMessage::RenameCubeCancel));
        assert!(home.rename_cube_modal.is_none());
    }

    #[test]
    fn a_blake2b_cube_renames_on_its_own_launcher() {
        let datadir = fresh_datadir();
        let directory = datadir.network_directory(ChainId::BitcoinBlake2b);
        std::fs::create_dir_all(directory.path()).unwrap();
        let fork =
            CubeSettings::new_with_raw_id("fork".into(), "Fork".into(), ChainId::BitcoinBlake2b);
        let settings_path = directory.path().join(settings::SETTINGS_FILE_NAME);
        std::fs::write(
            &settings_path,
            serde_json::to_vec(&settings::Settings {
                cubes: vec![fork.clone()],
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
        let mut home = Home::new_for_chain(datadir.clone(), Some(ChainId::Bitcoin)).0;
        enable_btcb2(&mut home);
        home.network = ChainId::BitcoinBlake2b;
        home.state = State::Cubes {
            cubes: vec![fork.clone()],
            create_cube: false,
            source: ChainId::BitcoinBlake2b,
        };
        let key = CubeCatalogKey {
            chain: ChainId::BitcoinBlake2b,
            cube_id: fork.id.clone(),
        };

        drop(home.update(Message::View(ViewMessage::RenameCatalog(key.clone()))));
        assert_eq!(home.rename_cube_modal, Some((key, "Fork".to_string())));
        drop(home.update(Message::View(ViewMessage::RenameCubeNameEdited(
            "Fork renamed".into(),
        ))));
        let output = drain(home.update(Message::View(ViewMessage::RenameCubeConfirm)));
        assert!(matches!(output.as_slice(), [Message::CubeRenamed(Ok(()))]));
        assert!(home.error().is_none());
        let saved: settings::Settings =
            serde_json::from_slice(&std::fs::read(&settings_path).unwrap()).unwrap();
        assert_eq!(saved.cubes[0].name, "Fork renamed");

        // The local write's result closes the dialog on this chain too.
        drop(home.update(Message::CubeRenamed(Ok(()))));
        assert!(home.rename_cube_modal.is_none());
        assert!(home.error().is_none());
    }

    #[test]
    fn a_blake2b_connect_only_cube_restores_or_deletes_from_connect() {
        let mut home = home();
        enable_btcb2(&mut home);
        home.network = ChainId::BitcoinBlake2b;
        home.state = State::NoCube { create_cube: false };
        let mut kept = remote_cube("kept", "Kept", Network::Bitcoin);
        kept.network = settings::network_to_api_string(ChainId::BitcoinBlake2b);
        home.remote_cubes = vec![kept];
        assert_eq!(home.total_cube_count(), 1);

        let open = Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::ShowRemoteModal(
            "kept".to_string(),
        )));
        drop(home.update(open));
        assert!(home.error().is_none());
        let modal = home
            .delete_remote_cube_modal
            .as_ref()
            .expect("remote modal");
        // Connect holds its Recovery Kit, and it restores as on Bitcoin.
        assert!(modal.restorable());
        assert!(modal.holds_backup());

        // Restore instead closes the modal and starts the restore.
        let restore = drain(home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::RestoreInstead("kept".to_string()),
        ))));
        assert!(home.error().is_none());
        assert!(home.delete_remote_cube_modal.is_none());
        assert!(
            home.recovery_method_modal.is_some()
                || matches!(
                    restore.as_slice(),
                    [Message::Install(_, ChainId::BitcoinBlake2b, _, _)]
                ),
            "{:?}",
            restore.len()
        );
        home.recovery_method_modal = None;
        drop(home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ShowRemoteModal("kept".to_string()),
        ))));
        assert!(home.delete_remote_cube_modal.is_some());

        // Its backup goes with it, so Delete still waits for its name.
        drop(home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ConfirmRemoteDelete("kept".to_string()),
        ))));
        assert!(!home.delete_remote_cube_modal.as_ref().unwrap().deleting);
        drop(home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::RemoteNameInput("Kept".to_string()),
        ))));
        drop(home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ConfirmRemoteDelete("kept".to_string()),
        ))));
        assert!(home.error().is_none());
        assert!(home.delete_remote_cube_modal.as_ref().unwrap().deleting);

        // Connect's answer frees the slot.
        drop(home.update(Message::RemoteCubeDeleted(Ok(()))));
        assert!(home.error().is_none());
        assert!(home.delete_remote_cube_modal.is_none());
        assert!(home.remote_cubes.is_empty());
        assert_eq!(home.total_cube_count(), 0);
    }

    #[test]
    fn rename_confirmation_resolves_the_same_cube_after_reorder_and_refuses_removal() {
        let datadir = fresh_datadir();
        let directory = datadir.network_directory(ChainId::Bitcoin);
        std::fs::create_dir_all(directory.path()).unwrap();
        let first = CubeSettings::new_with_raw_id("first".into(), "First".into(), ChainId::Bitcoin);
        let second =
            CubeSettings::new_with_raw_id("second".into(), "Second".into(), ChainId::Bitcoin);
        let settings_path = directory.path().join(settings::SETTINGS_FILE_NAME);
        std::fs::write(
            &settings_path,
            serde_json::to_vec(&settings::Settings {
                cubes: vec![first.clone(), second.clone()],
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
        let mut home = Home::new_for_chain(datadir.clone(), Some(ChainId::Bitcoin)).0;
        home.state = State::Cubes {
            cubes: vec![first.clone(), second.clone()],
            create_cube: false,
            source: ChainId::Bitcoin,
        };
        drop(
            home.update(Message::View(ViewMessage::RenameCatalog(CubeCatalogKey {
                chain: ChainId::Bitcoin,
                cube_id: first.id.clone(),
            }))),
        );
        drop(home.update(Message::View(ViewMessage::RenameCubeNameEdited(
            "Renamed first".into(),
        ))));
        drop(home.update(Message::FocusedCubes {
            for_chain: ChainId::Bitcoin,
            res: Ok(State::Cubes {
                cubes: vec![second.clone(), first.clone()],
                create_cube: false,
                source: ChainId::Bitcoin,
            }),
        }));
        assert!(matches!(&home.state, State::Cubes { cubes, .. }
            if cubes.first().is_some_and(|cube| cube.id == second.id)));
        let output = drain(home.update(Message::View(ViewMessage::RenameCubeConfirm)));
        assert!(matches!(output.as_slice(), [Message::CubeRenamed(Ok(()))]));
        let saved: settings::Settings =
            serde_json::from_slice(&std::fs::read(&settings_path).unwrap()).unwrap();
        assert_eq!(
            saved
                .cubes
                .iter()
                .find(|cube| cube.id == first.id)
                .unwrap()
                .name,
            "Renamed first"
        );
        assert_eq!(
            saved
                .cubes
                .iter()
                .find(|cube| cube.id == second.id)
                .unwrap()
                .name,
            "Second"
        );

        enable_btcb2(&mut home);
        assert!(home.connect_account.is_authenticated());

        // The row may disappear while the dialog remains open. No local or
        // remote rename is then scheduled for whichever row took its place.
        drop(
            home.update(Message::View(ViewMessage::RenameCatalog(CubeCatalogKey {
                chain: ChainId::Bitcoin,
                cube_id: second.id.clone(),
            }))),
        );
        drop(home.update(Message::FocusedCubes {
            for_chain: ChainId::Bitcoin,
            res: Ok(State::Cubes {
                cubes: vec![first.clone()],
                create_cube: false,
                source: ChainId::Bitcoin,
            }),
        }));
        assert!(drain(home.update(Message::View(ViewMessage::RenameCubeConfirm))).is_empty());
        assert!(home.rename_cube_modal.is_none());
        assert!(home.error().is_some());
        assert!(home.pending_remote_rename.is_none());
        let saved: settings::Settings =
            serde_json::from_slice(&std::fs::read(&settings_path).unwrap()).unwrap();
        assert_eq!(
            saved
                .cubes
                .iter()
                .find(|cube| cube.id == second.id)
                .unwrap()
                .name,
            "Second"
        );

        drop(
            home.update(Message::View(ViewMessage::RenameCatalog(CubeCatalogKey {
                chain: ChainId::Bitcoin,
                cube_id: first.id.clone(),
            }))),
        );
        drop(home.update(Message::FocusedCubes {
            for_chain: ChainId::Bitcoin,
            res: Ok(State::Cubes {
                cubes: vec![first.clone(), first.clone()],
                create_cube: false,
                source: ChainId::Bitcoin,
            }),
        }));
        assert!(drain(home.update(Message::View(ViewMessage::RenameCubeConfirm))).is_empty());
        assert!(
            home.rename_cube_modal.is_none(),
            "ambiguous identity invalidates the draft"
        );
        assert!(home.pending_remote_rename.is_none());

        drop(home.update(Message::FocusedCubes {
            for_chain: ChainId::Bitcoin,
            res: Ok(State::Cubes {
                cubes: vec![first.clone()],
                create_cube: false,
                source: ChainId::Bitcoin,
            }),
        }));
        drop(
            home.update(Message::View(ViewMessage::RenameCatalog(CubeCatalogKey {
                chain: ChainId::Bitcoin,
                cube_id: first.id.clone(),
            }))),
        );
        home.network = ChainId::Testnet4;
        assert!(drain(home.update(Message::View(ViewMessage::RenameCubeConfirm))).is_empty());
        assert!(
            home.rename_cube_modal.is_none(),
            "another chain cannot inherit a rename draft"
        );
        assert!(home.pending_remote_rename.is_none());
        let saved: settings::Settings =
            serde_json::from_slice(&std::fs::read(&settings_path).unwrap()).unwrap();
        assert_eq!(
            saved
                .cubes
                .iter()
                .find(|cube| cube.id == first.id)
                .unwrap()
                .name,
            "Renamed first"
        );
        std::fs::remove_dir_all(datadir.path()).unwrap();
    }

    #[test]
    fn no_owner_self_block_is_not_phone_recoverable() {
        assert_eq!(derive_phone_recovery(None), (false, false));
    }

    #[test]
    fn registered_recipient_without_envelope_is_not_recoverable() {
        // The phone can register the `owner-self` key before the desktop seals
        // + uploads anything. A bare recipient must not offer recovery, or the
        // launch would dead-end on an empty-envelope fetch.
        let s = owner_self(true, "full_cube", &[]);
        assert_eq!(derive_phone_recovery(Some(&s)), (false, false));
    }

    #[test]
    fn recipient_absent_but_kinds_present_is_not_recoverable() {
        // has_recipient gates recoverability even if kinds somehow arrive.
        let s = owner_self(false, "full_cube", &["seed", "descriptor"]);
        let (recoverable, _) = derive_phone_recovery(Some(&s));
        assert!(!recoverable);
    }

    #[test]
    fn sealed_seed_envelope_is_full_cube_recoverable() {
        let s = owner_self(true, "full_cube", &["descriptor", "seed"]);
        assert_eq!(derive_phone_recovery(Some(&s)), (true, true));
    }

    #[test]
    fn sealed_descriptor_only_envelope_is_vault_only_recoverable() {
        // Descriptor sealed but no seed → recoverable, but Vault-only scope.
        let s = owner_self(true, "vault_only", &["descriptor"]);
        assert_eq!(derive_phone_recovery(Some(&s)), (true, false));
    }

    #[test]
    fn view_builds_home_sections_and_create_recovery_states() {
        let mut home = home();
        home.view();

        home.state = State::NoCube { create_cube: false };
        home.error = Some("create error".to_string());
        home.view();

        home.state = State::RecoveryInput;
        home.recovery_words[0] = zeroize::Zeroizing::new("ab".to_string());
        home.recovery_active_index = Some(0);
        home.view();

        home.state = State::Cubes {
            cubes: vec![cube("local-a", "Local A", Network::Bitcoin)],
            create_cube: true,
            source: crate::chain::ChainId::Bitcoin,
        };
        home.create_cube_name.value = "New Cube".to_string();
        home.create_cube_name.valid = true;
        home.create_cube_pin.digits = [
            "1".to_string(),
            "2".to_string(),
            "3".to_string(),
            "4".to_string(),
        ];
        home.create_cube_pin_confirm.digits = [
            "1".to_string(),
            "2".to_string(),
            "3".to_string(),
            "4".to_string(),
        ];
        home.view();

        let mut signed_in = signed_in_home();
        signed_in.state = State::Cubes {
            cubes: vec![cube("local-a", "Local A", Network::Bitcoin)],
            create_cube: false,
            source: crate::chain::ChainId::Bitcoin,
        };
        signed_in.remote_cubes = vec![remote_cube("remote-a", "Remote A", Network::Bitcoin)];
        signed_in.view();

        signed_in.restore_hub = true;
        signed_in.restore_recover_vault = true;
        if let State::Cubes { create_cube, .. } = &mut signed_in.state {
            *create_cube = true;
        }
        signed_in.view();

        signed_in.network = ChainId::BitcoinBlake2b;
        signed_in.view();
    }

    // ── Duress launch kill-switch route backstop (PLAN-feature-flags PR 2) ──

    /// A Pro plan carrying the paid `duress` entitlement.
    fn duress_entitled_plan() -> crate::services::coincube::ConnectPlan {
        use crate::services::coincube::{ConnectPlan, PlanEntitlements, PlanStatus, PlanTier};
        ConnectPlan {
            plan: PlanTier::Pro,
            status: PlanStatus::Active,
            renewal_at: None,
            entitlements: PlanEntitlements {
                duress: true,
                ..PlanEntitlements::default()
            },
            billing_cycle: None,
            plan_provenance: None,
            pending_plan: None,
            pending_plan_at: None,
            pending_billing_cycle: None,
            payment_method: None,
            auto_renew: None,
            next_charge_at: None,
            next_charge_amount: None,
            grace_ends_at: None,
        }
    }

    /// A features payload with the duress launch flag explicitly off.
    fn features_duress_off() -> crate::services::coincube::FeaturesResponse {
        crate::services::coincube::FeaturesResponse {
            plans: Vec::new(),
            pricing_schema_version: None,
            purchasing_enabled: None,
            marketplace_enabled: None,
            buy_sell_enabled: None,
            p2p_enabled: None,
            duress_enabled: Some(false),
            bitcoin_blake2b_enabled: None,
            card_payments_enabled: None,
            ai_access_enabled: None,
        }
    }

    #[test]
    fn duress_route_redirects_to_overview_when_gated_off() {
        // Entitled Pro, launch flag off, not enrolled → the surface is hidden.
        // A programmatic or restored navigation to it fails closed onto
        // Overview rather than rendering the gated-off panel.
        let mut home = signed_in_home();
        home.connect_account.plan = Some(duress_entitled_plan());
        home.connect_account.features = Some(features_duress_off());
        assert!(!home.connect_account.show_duress());

        let _ = home.update(Message::View(ViewMessage::OpenConnect(
            app::menu::ConnectSubMenu::Duress,
        )));

        assert_eq!(
            home.connect_account.active_sub,
            app::menu::ConnectSubMenu::Overview
        );
    }

    #[test]
    fn duress_route_reachable_when_enrolled_with_flag_off() {
        // Grandfathered: enrolled on this device, launch flag off → the surface
        // stays fully reachable. Navigation to it sticks rather than redirecting.
        let mut home = signed_in_home();
        home.connect_account.plan = Some(duress_entitled_plan());
        home.connect_account.features = Some(features_duress_off());
        home.connect_account.duress_arm_status = app::LocalDuressArmStatus::Armed {
            has_unarmed_cubes: false,
        };
        assert!(home.connect_account.show_duress());

        let _ = home.update(Message::View(ViewMessage::OpenConnect(
            app::menu::ConnectSubMenu::Duress,
        )));

        assert_eq!(
            home.connect_account.active_sub,
            app::menu::ConnectSubMenu::Duress
        );
    }

    fn registered_cube_response(uuid: &str) -> CubeResponse {
        CubeResponse {
            id: 193,
            uuid: uuid.to_string(),
            name: "Local A".to_string(),
            network: "bitcoin".to_string(),
            lightning_address: None,
            status: "active".to_string(),
            has_recovery_kit: false,
            has_vault: None,
            spark_stable_balance: None,
            encryption_pubkey: None,
            members: Vec::new(),
            pending_invites: Vec::new(),
            vault: None,
            connect_features_disabled: false,
            mark_variation: None,
            mark_style: None,
            mark_version: None,
        }
    }

    #[test]
    fn launcher_catalog_uses_sanitized_names_and_chain_bound_ids() {
        assert_eq!(
            catalog_display_name("  Family\n\u{202e} Cube  "),
            "Family Cube"
        );
        assert_eq!(catalog_display_name("\u{0000}\n"), "Unnamed Cube");

        let mut home = home();
        home.network = ChainId::Bitcoin;
        home.state = State::Cubes {
            cubes: vec![
                CubeSettings::new_with_raw_id("b".into(), "B".into(), ChainId::Bitcoin),
                CubeSettings::new_with_raw_id("a".into(), "A".into(), ChainId::Bitcoin),
            ],
            create_cube: false,
            source: ChainId::Bitcoin,
        };
        let key = CubeCatalogKey {
            chain: ChainId::Bitcoin,
            cube_id: "a".into(),
        };
        assert_eq!(home.catalog_index(&key), Some(1));
        if let State::Cubes { cubes, .. } = &mut home.state {
            cubes.reverse();
        }
        assert_eq!(home.catalog_index(&key), Some(0));
        assert_eq!(
            home.catalog_index(&CubeCatalogKey {
                chain: ChainId::Testnet4,
                cube_id: "a".into(),
            }),
            None
        );
        if let State::Cubes { cubes, .. } = &mut home.state {
            cubes.push(cubes[0].clone());
        }
        assert_eq!(home.catalog_index(&key), None);
    }

    #[test]
    fn recovery_service_open_resolves_exact_server_and_local_identity() {
        let datadir = fresh_datadir();
        let directory = datadir.network_directory(ChainId::Bitcoin);
        std::fs::create_dir_all(directory.path()).unwrap();
        let local = CubeSettings::new_with_raw_id(
            "local-uuid".to_string(),
            "Local Cube".to_string(),
            ChainId::Bitcoin,
        );
        std::fs::write(
            directory.path().join(settings::SETTINGS_FILE_NAME),
            serde_json::to_vec(&settings::Settings {
                cubes: vec![local],
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
        let target = RecoveryServiceTarget {
            cube_id: 193,
            network: "mainnet".to_string(),
        };
        let mut server = registered_cube_response("local-uuid");
        server.network = "mainnet".to_string();
        assert!(matches!(
            resolve_recovery_service_destination(&datadir, &target, &[server.clone()]).unwrap(),
            RecoveryServiceDestination::Local(ChainId::Bitcoin, cube, _) if cube.id == "local-uuid"
        ));
        assert!(matches!(
            resolve_recovery_service_destination(
                &datadir,
                &target,
                &[CubeResponse {
                    uuid: "other-device-uuid".to_string(),
                    ..server.clone()
                }],
            )
            .unwrap(),
            RecoveryServiceDestination::Remote(ChainId::Bitcoin)
        ));
        let mut wrong_network = server.clone();
        wrong_network.network = "testnet4".to_string();
        assert!(resolve_recovery_service_destination(&datadir, &target, &[wrong_network]).is_err());
        assert!(
            resolve_recovery_service_destination(&datadir, &target, &[server.clone(), server])
                .is_err()
        );
        std::fs::remove_dir_all(datadir.path()).unwrap();
    }

    #[test]
    fn recovery_service_completion_only_opens_the_current_account_selection() {
        let mut home = signed_in_home();
        home.connect_account.active_sub = app::menu::ConnectSubMenu::Overview;
        let target = RecoveryServiceTarget {
            cube_id: 193,
            network: "mainnet".to_string(),
        };
        let mut server = registered_cube_response("local-uuid");
        server.network = "mainnet".to_string();
        home.connect_account.recovery_services = RecoveryServicesState::Ready(vec![server.into()]);
        home.recovery_open_request = 4;
        let generation = home.connect_account.session_generation();
        let result = || {
            Ok(RecoveryServiceDestination::Local(
                ChainId::Bitcoin,
                CubeSettings::new_with_raw_id(
                    "local-uuid".to_string(),
                    "Local Cube".to_string(),
                    ChainId::Bitcoin,
                ),
                app::Config::new(false),
            ))
        };

        assert!(drain(home.update(Message::RecoveryServiceResolved {
            target: target.clone(),
            session_generation: generation,
            user_id: 7,
            request: 3,
            result: result(),
        }))
        .is_empty());
        assert!(drain(home.update(Message::RecoveryServiceResolved {
            target: target.clone(),
            session_generation: generation,
            user_id: 8,
            request: 4,
            result: result(),
        }))
        .is_empty());
        let outputs = drain(home.update(Message::RecoveryServiceResolved {
            target,
            session_generation: generation,
            user_id: 7,
            request: 4,
            result: result(),
        }));
        assert!(
            matches!(outputs.as_slice(), [Message::RunToRecovery(_, _, ChainId::Bitcoin, cube)] if cube.id == "local-uuid")
        );
    }

    #[test]
    fn remote_fork_recovery_selection_stays_on_connect_with_a_truthful_error() {
        for chain in [ChainId::BitcoinBlake2b, ChainId::BitcoinBlake2bTestnet4] {
            let mut home = signed_in_home();
            enable_btcb2(&mut home);
            home.global_blake2b_enabled = true;
            home.developer_mode = true; // testnet4 is available only in developer mode
            home.connect_account.active_sub = app::menu::ConnectSubMenu::Overview;
            let original_network = home.network;
            let target = RecoveryServiceTarget {
                cube_id: 193,
                network: settings::network_to_api_string(chain),
            };
            let mut server = registered_cube_response("remote-only-fork");
            server.network = target.network.clone();
            home.connect_account.recovery_services =
                RecoveryServicesState::Ready(vec![server.into()]);
            drop(home.update(Message::View(ViewMessage::ConnectAccount(
                ConnectAccountMessage::OpenRecoveryService(target.clone()),
            ))));
            let request = home.recovery_open_request;
            assert!(drain(home.update(Message::RecoveryServiceResolved {
                target,
                session_generation: home.connect_account.session_generation(),
                user_id: 7,
                request,
                result: Ok(RecoveryServiceDestination::Remote(chain)),
            }))
            .is_empty());
            assert!(matches!(
                home.connect_account.active_sub,
                app::menu::ConnectSubMenu::Overview
            ));
            assert_eq!(home.network, original_network);
            let error = &home.connect_account.error.as_ref().unwrap().user;
            assert!(error.guidance.contains("original device"));
            assert!(!error.retryable);
        }
    }

    #[test]
    fn remote_bitcoin_recovery_selection_opens_the_catalog() {
        let mut home = signed_in_home();
        home.state = State::NoCube { create_cube: false };
        // Start from inside the Restore hub to verify a remote Recovery Services
        // selection exits the underlying journey and asks GUI to close Connect.
        drop(home.update(Message::View(ViewMessage::ShowRestoreHub)));
        assert!(home.showing_create_journey());
        home.connect_account.active_sub = app::menu::ConnectSubMenu::Overview;
        let target = RecoveryServiceTarget {
            cube_id: 193,
            network: "mainnet".to_string(),
        };
        let mut server = registered_cube_response("remote-bitcoin");
        server.network = target.network.clone();
        home.connect_account.recovery_services = RecoveryServicesState::Ready(vec![server.into()]);
        drop(home.update(Message::View(ViewMessage::ConnectAccount(
            ConnectAccountMessage::OpenRecoveryService(target.clone()),
        ))));
        let request = home.recovery_open_request;
        let outputs = drain(home.update(Message::RecoveryServiceResolved {
            target,
            session_generation: home.connect_account.session_generation(),
            user_id: 7,
            request,
            result: Ok(RecoveryServiceDestination::Remote(ChainId::Bitcoin)),
        }));
        assert_ne!(home.recovery_open_request, request);
        assert_eq!(home.network, ChainId::Bitcoin);
        assert!(home.connect_account.error.is_none());
        assert!(
            !home.showing_create_journey(),
            "remote Recovery Services selection must leave the underlying Restore journey"
        );
        assert!(
            outputs
                .iter()
                .any(|msg| matches!(msg, Message::CloseConnectSheet)),
            "remote Recovery Services selection must tell GUI to close Connect: {:?}",
            outputs
        );
    }

    #[test]
    fn remote_recovery_from_recovery_input_exits_synchronously_to_catalog() {
        let mut home = signed_in_home();
        home.state = State::NoCube { create_cube: false };
        drop(home.update(Message::View(ViewMessage::RestoreFromPhrase)));
        assert!(matches!(home.state, State::RecoveryInput));
        home.recovery_words[0] = zeroize::Zeroizing::new("abandon".to_string());
        home.connect_account.active_sub = app::menu::ConnectSubMenu::Overview;
        let target = RecoveryServiceTarget {
            cube_id: 193,
            network: "mainnet".to_string(),
        };
        let mut server = registered_cube_response("remote-bitcoin");
        server.network = target.network.clone();
        home.connect_account.recovery_services = RecoveryServicesState::Ready(vec![server.into()]);
        drop(home.update(Message::View(ViewMessage::ConnectAccount(
            ConnectAccountMessage::OpenRecoveryService(target.clone()),
        ))));
        let request = home.recovery_open_request;
        let outputs = drain(home.update(Message::RecoveryServiceResolved {
            target,
            session_generation: home.connect_account.session_generation(),
            user_id: 7,
            request,
            result: Ok(RecoveryServiceDestination::Remote(ChainId::Bitcoin)),
        }));
        assert!(
            !matches!(home.state, State::RecoveryInput) && !home.showing_create_journey(),
            "remote Recovery Services selection must exit State::RecoveryInput synchronously"
        );
        assert!(home.local_count_pending);
        assert!(home.recovery_words[0].is_empty());
        assert!(outputs
            .iter()
            .any(|msg| matches!(msg, Message::CloseConnectSheet)));
    }

    #[test]
    fn remote_recovery_refuses_during_creation_backup_or_creating_cube() {
        for (case, setup_backup) in [("creation-backup", true), ("creating-cube", false)] {
            let mut home = signed_in_home();
            if setup_backup {
                home.state = State::CreationBackup(CreationBackupStep::Choice);
            } else {
                home.state = State::NoCube { create_cube: true };
                home.creating_cube = true;
            }
            home.connect_account.active_sub = app::menu::ConnectSubMenu::Overview;
            let target = RecoveryServiceTarget {
                cube_id: 193,
                network: "mainnet".to_string(),
            };
            let mut server = registered_cube_response("remote-bitcoin");
            server.network = target.network.clone();
            home.connect_account.recovery_services =
                RecoveryServicesState::Ready(vec![server.into()]);
            drop(home.update(Message::View(ViewMessage::ConnectAccount(
                ConnectAccountMessage::OpenRecoveryService(target.clone()),
            ))));
            let request = home.recovery_open_request;
            let outputs = drain(home.update(Message::RecoveryServiceResolved {
                target,
                session_generation: home.connect_account.session_generation(),
                user_id: 7,
                request,
                result: Ok(RecoveryServiceDestination::Remote(ChainId::Bitcoin)),
            }));
            assert!(
                !outputs
                    .iter()
                    .any(|msg| matches!(msg, Message::CloseConnectSheet)),
                "{}: refusal must not close Connect",
                case
            );
            assert!(
                home.connect_account
                    .error
                    .as_ref()
                    .is_some_and(|err| err.user.guidance.contains("Finish or cancel creating")),
                "{}: expected creating-cube refusal error in Connect",
                case
            );
            assert!(
                home.showing_create_journey(),
                "{}: refusal must keep creation journey open",
                case
            );
        }
    }

    #[test]
    fn remote_bitcoin_recovery_selection_works_from_blake2b_launcher() {
        let mut home = signed_in_home();
        enable_btcb2(&mut home);
        home.network = ChainId::BitcoinBlake2b;
        home.state = State::NoCube { create_cube: false };
        home.connect_account.active_sub = app::menu::ConnectSubMenu::Overview;
        let target = RecoveryServiceTarget {
            cube_id: 193,
            network: "mainnet".to_string(),
        };
        let mut server = registered_cube_response("remote-bitcoin");
        server.network = target.network.clone();
        home.connect_account.recovery_services = RecoveryServicesState::Ready(vec![server.into()]);
        drop(home.update(Message::View(ViewMessage::ConnectAccount(
            ConnectAccountMessage::OpenRecoveryService(target.clone()),
        ))));
        let request = home.recovery_open_request;
        let outputs = drain(home.update(Message::RecoveryServiceResolved {
            target,
            session_generation: home.connect_account.session_generation(),
            user_id: 7,
            request,
            result: Ok(RecoveryServiceDestination::Remote(ChainId::Bitcoin)),
        }));
        assert_eq!(home.network, ChainId::Bitcoin);
        assert!(home.error.is_none());
        assert!(home.connect_account.error.is_none());
        assert!(outputs
            .iter()
            .any(|msg| matches!(msg, Message::CloseConnectSheet)));
    }

    #[test]
    fn recovery_selection_is_invalidated_on_security_plan_and_leave_return() {
        for leave in [
            app::menu::ConnectSubMenu::Security,
            app::menu::ConnectSubMenu::PlanBilling,
        ] {
            let mut home = signed_in_home();
            home.connect_account.active_sub = app::menu::ConnectSubMenu::Overview;
            let target = RecoveryServiceTarget {
                cube_id: 193,
                network: "mainnet".to_string(),
            };
            let mut server = registered_cube_response("local-uuid");
            server.network = "mainnet".to_string();
            home.connect_account.recovery_services =
                RecoveryServicesState::Ready(vec![server.into()]);
            drop(home.update(Message::View(ViewMessage::ConnectAccount(
                ConnectAccountMessage::OpenRecoveryService(target.clone()),
            ))));
            let old_request = home.recovery_open_request;
            let session_generation = home.connect_account.session_generation();
            if matches!(leave, app::menu::ConnectSubMenu::PlanBilling) {
                drop(home.update(Message::View(ViewMessage::ConnectAccount(
                    ConnectAccountMessage::OpenPlanBilling,
                ))));
            } else {
                drop(home.update(Message::View(ViewMessage::OpenConnect(leave))));
            }
            assert_ne!(home.recovery_open_request, old_request);
            let completion = |request| Message::RecoveryServiceResolved {
                target: target.clone(),
                session_generation,
                user_id: 7,
                request,
                result: Ok(RecoveryServiceDestination::Remote(ChainId::Bitcoin)),
            };
            let after_leave = home.recovery_open_request;
            assert!(drain(home.update(completion(old_request))).is_empty());
            assert_eq!(home.recovery_open_request, after_leave);
            drop(home.update(Message::View(ViewMessage::OpenConnect(
                app::menu::ConnectSubMenu::Overview,
            ))));
            assert!(drain(home.update(completion(old_request))).is_empty());
            assert_eq!(home.recovery_open_request, after_leave);
            // Returning to Overview refreshes the row list. Model that
            // completion before making a new selection; the old selection
            // must still remain invalid across the page visit.
            let mut server = registered_cube_response("local-uuid");
            server.network = "mainnet".to_string();
            home.connect_account.recovery_services =
                RecoveryServicesState::Ready(vec![server.into()]);
            drop(home.update(Message::View(ViewMessage::ConnectAccount(
                ConnectAccountMessage::OpenRecoveryService(target.clone()),
            ))));
            assert!(home.recovery_open_request > old_request);
            // A fresh selection on the returned Overview is still actionable.
            let fresh = home.recovery_open_request;
            drop(home.update(completion(fresh)));
            assert!(home.recovery_open_request > fresh);
        }
    }

    /// The client-side limit check is advisory; the server is authoritative and
    /// can refuse a Cube that was already created locally. When it does, the
    /// Cubes list must stop promising a sync that will never happen.
    #[test]
    fn a_refused_cube_reports_the_servers_reason_not_a_promise_to_sync() {
        let mut home = signed_in_home();
        let local = cube("local-a", "Local A", Network::Bitcoin);
        home.state = State::Cubes {
            cubes: vec![local.clone()],
            create_cube: false,
            source: crate::chain::ChainId::Bitcoin,
        };
        home.remote_cubes = vec![remote_cube("remote-a", "Remote A", Network::Bitcoin)];
        home.server_cube_limit = Some(2);

        // Nothing has failed yet, so the Cube genuinely is mid-sync.
        assert!(home.cube_sync_hint(&local).is_none());

        // The limit refusal is expanded into copy that says where the user
        // stands and what to do about it — the bare server string does not.
        home.cube_sync_errors.insert(
            local.id.clone(),
            "Cube limit reached for this network".to_string(),
        );
        let hint = home
            .cube_sync_hint(&local)
            .expect("a refusal must be shown");
        assert!(hint.contains("Out of Cube slots"), "{}", hint);
        assert!(hint.contains("2/2"), "{}", hint);
        assert!(hint.contains("Upgrade"), "{}", hint);

        // Estate has no higher plan: the hint names deletion only.
        home.account_tier = AccountTier::Estate;
        let hint = home
            .cube_sync_hint(&local)
            .expect("a refusal must be shown");
        assert!(hint.contains("Out of Cube slots"), "{}", hint);
        assert!(!hint.contains("Upgrade"), "{}", hint);
        assert!(hint.contains("Delete a Cube on this network"), "{}", hint);
        home.account_tier = AccountTier::default();

        // A Cube listed from another network's read-only catalog is described
        // by its own network's count, not the current network's.
        let mut other = local.clone();
        other.id = "testnet4-cube".to_string();
        other.network = ChainId::Testnet4;
        home.network_catalog = vec![(ChainId::Testnet4, vec![other.clone()])];
        home.cube_sync_errors.insert(
            other.id.clone(),
            "Cube limit reached for this network".to_string(),
        );
        let hint = home
            .cube_sync_hint(&other)
            .expect("a refusal must be shown");
        assert!(hint.contains("Testnet4: 1/2"), "{}", hint);
        assert!(!hint.contains("Bitcoin mainnet"), "{}", hint);

        // Any other refusal is surfaced verbatim rather than mislabelled.
        home.cube_sync_errors
            .insert(local.id.clone(), "Network unreachable".to_string());
        let hint = home
            .cube_sync_hint(&local)
            .expect("a refusal must be shown");
        assert!(hint.contains("Network unreachable"), "{}", hint);
        assert!(!hint.contains("Out of Cube slots"), "{}", hint);
    }

    /// The catch-up sync speaks for the Cubes it examined, and only those: a
    /// Cube it synced loses its reason, one it could not sync gains the current
    /// one, and a Cube outside the round is left alone. That last part matters
    /// because the round works from a snapshot taken when it started — a Cube
    /// created and refused while it was running is not in it, and a blanket
    /// replace would erase what `CubeRemoteRegistered` had just recorded.
    #[test]
    fn catch_up_sync_results_apply_only_to_the_cubes_it_examined() {
        let mut home = signed_in_home();
        home.cube_sync_errors
            .insert("went-through".to_string(), "Cube limit reached".to_string());
        home.cube_sync_errors.insert(
            "refused-mid-round".to_string(),
            "Cube limit reached for this network".to_string(),
        );

        let _ = home.update(Message::CatchUpSyncFinished(Ok(vec![
            ("went-through".to_string(), None),
            (
                "still-stuck".to_string(),
                Some("Cube limit reached for this network".to_string()),
            ),
        ])));

        assert!(
            !home.cube_sync_errors.contains_key("went-through"),
            "a Cube the round synced must lose its stale reason"
        );
        assert_eq!(
            home.cube_sync_errors.get("still-stuck").map(String::as_str),
            Some("Cube limit reached for this network"),
        );
        assert_eq!(
            home.cube_sync_errors
                .get("refused-mid-round")
                .map(String::as_str),
            Some("Cube limit reached for this network"),
            "a Cube created after the round snapshotted the unsynced set must \
             keep the reason its own registration recorded",
        );
    }

    /// A sync that never ran has no verdict to give. Wiping the recorded
    /// reasons on an aborted round would drop a refused Cube back to "it will
    /// sync automatically in a moment" — the false promise the map replaces —
    /// on nothing more than a flaky `list_cubes` during sign-in.
    #[test]
    fn an_aborted_catch_up_sync_keeps_what_is_already_known() {
        let mut home = signed_in_home();
        home.cube_sync_errors.insert(
            "refused".to_string(),
            "Cube limit reached for this network".to_string(),
        );

        let _ = home.update(Message::CatchUpSyncFinished(Err(())));

        assert_eq!(
            home.cube_sync_errors.get("refused").map(String::as_str),
            Some("Cube limit reached for this network"),
            "an aborted round must not be read as \"nothing is wrong\"",
        );

        // A round that *did* examine it still gets the last word.
        let _ = home.update(Message::CatchUpSyncFinished(Ok(vec![(
            "refused".to_string(),
            None,
        )])));
        assert!(
            home.cube_sync_errors.is_empty(),
            "a completed round that synced the Cube must clear its reason"
        );
    }

    /// A successful registration clears the reason; a failed one records it.
    #[test]
    fn remote_registration_outcomes_track_the_sync_reason() {
        let dir = tmp_datadir("sync-reason");
        let mut home = signed_in_home_with_datadir(&dir);

        let _ = home.update(Message::CubeRemoteRegistered {
            cube_id: "c1".to_string(),
            network: crate::chain::ChainId::Bitcoin,
            result: Err("Cube limit reached for this network".to_string()),
        });
        assert_eq!(
            home.cube_sync_errors.get("c1").map(String::as_str),
            Some("Cube limit reached for this network"),
        );

        let _ = home.update(Message::CubeRemoteRegistered {
            cube_id: "c1".to_string(),
            network: crate::chain::ChainId::Bitcoin,
            result: Ok(registered_cube_response("c1")),
        });
        assert!(
            !home.cube_sync_errors.contains_key("c1"),
            "a Cube that registered must not keep showing a warning"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pure_home_view_helpers_build_for_local_remote_and_form_variants() {
        use crate::app::settings::KitBadge;
        use launcher_catalog::{recovery_kit_words, registration_refusal, remote_restore};
        let refused = || Some("Out of Cube slots".to_string());
        let mut local = cube("local-a", "Local A", Network::Bitcoin);
        assert!(!local.holds_vault());
        // Local only and signed out: no kit, and nothing was refused.
        assert_eq!(local.recovery_kit_badge(), KitBadge::NoKit);
        assert_eq!(registration_refusal(&local, false, refused()), None);
        // Unregistered and signed in, with the server's refusal recorded: its
        // reason stays visible beside the badge.
        assert_eq!(registration_refusal(&local, true, refused()), refused());
        assert_eq!(
            recovery_kit_words(KitBadge::NoKit, refused().as_deref()),
            "No kit · Out of Cube slots"
        );
        // Still syncing is not a refusal.
        assert_eq!(registration_refusal(&local, true, None), None);

        // Registered: an old refusal no longer applies. Connect may now hold
        // a kit this device has no sign of, so "No kit" would be a guess.
        local.remote_synced = true;
        assert_eq!(registration_refusal(&local, true, refused()), None);
        assert_eq!(local.recovery_kit_badge(), KitBadge::NotChecked);
        assert_eq!(
            recovery_kit_words(local.recovery_kit_badge(), None),
            "Not checked"
        );

        // A kit on Connect and no Vault yet. The fixed faces show the badge
        // word alone: the hint would not fit.
        local.recovery_kit_password_backed_up = true;
        assert_eq!(local.recovery_kit_badge(), KitBadge::PartialNoVault);
        for badge in [
            KitBadge::PartialNoVault,
            KitBadge::PartialVaultNotCovered,
            KitBadge::PartialVaultChanged,
        ] {
            assert_eq!(recovery_kit_words(badge, None), "Partial");
        }
        assert_eq!(recovery_kit_words(KitBadge::Full, None), "Full");
        assert_eq!(
            recovery_kit_words(KitBadge::NotChecked, None),
            "Not checked"
        );

        let mut remote = remote_cube("remote-a", "Remote A", Network::Bitcoin);
        let restore = remote_restore(&remote);
        assert_eq!(restore.status, "Recovery Kit available");
        assert!(matches!(
            restore.action,
            Some((ViewMessage::RestoreFromRecoveryKit(ref uuid), _)) if uuid == "remote-a"
        ));
        remote.has_encrypted_seed = false;
        let restore = remote_restore(&remote);
        assert!(restore.action.is_none());
        assert!(restore
            .status
            .starts_with("Recovery Kit has no Master Seed"));

        let valid_name = coincube_ui::component::form::Value {
            value: "New Cube".to_string(),
            valid: true,
            warning: None,
        };
        let invalid_name = coincube_ui::component::form::Value {
            value: String::new(),
            valid: false,
            warning: None,
        };
        let mut pin = pin_input::PinInput::new();
        pin.digits = [
            "1".to_string(),
            "2".to_string(),
            "3".to_string(),
            "4".to_string(),
        ];
        let _ = create_cube_form(
            &valid_name,
            &pin,
            &pin,
            &None,
            CreateCubeFormOptions {
                spark_available: true,
                creating_cube: false,
                passkey_mode: false,
                importing_bitcoin: false,
                can_import_bitcoin: true,
                submit_in_form: true,
            },
        );
        let _ = create_cube_form(
            &invalid_name,
            &pin_input::PinInput::new(),
            &pin_input::PinInput::new(),
            &Some("form error".to_string()),
            CreateCubeFormOptions {
                spark_available: false,
                creating_cube: true,
                passkey_mode: true,
                importing_bitcoin: true,
                can_import_bitcoin: true,
                submit_in_form: true,
            },
        );

        let mut recovery_home = home();
        recovery_home.state = State::RecoveryInput;
        recovery_home.recovery_words[0] = zeroize::Zeroizing::new("ab".to_string());
        recovery_home.recovery_active_index = Some(0);
        let _ = recovery_home.recovery_phrase_step_view();
        recovery_home
            .recovery_words
            .fill(zeroize::Zeroizing::new("abandon".to_string()));
        recovery_home.recovery_active_index = None;
        recovery_home.creating_cube = true;
        let _ = recovery_home.recovery_phrase_step_view();
        recovery_home.recovery_step = RecoveryStep::Secure;
        let _ = recovery_home.recovery_secure_step_view();
    }

    /// The Liquid wallet has been removed, so creating or recovering a Cube
    /// names no Liquid wallet.
    #[test]
    fn create_and_recovery_copy_names_no_liquid_wallet() {
        use crate::app::view::shared::landing::capture;
        fn inspect(content: Element<'_, Message>) -> capture::Inspection {
            capture::inspect_full_window(
                "create-recovery-no-liquid",
                content,
                (1440, 900),
                "dark",
                theme::Theme::dark(),
            )
        }
        let mut home = home();
        home.state = State::NoCube { create_cube: true };
        home.developer_mode = true;
        home.displayed_networks = vec![
            ChainId::Bitcoin,
            ChainId::Testnet,
            ChainId::Testnet4,
            ChainId::Signet,
            ChainId::Regtest,
        ];

        home.create_network_menu = true;
        let networks = inspect(home.create_journey_view());
        assert!(networks.contains("Spark · Vault"));
        for chain in ["Testnet", "Testnet4", "Signet"] {
            assert!(networks.contains(&format!("Vault only. Spark isn't available on {chain}.")));
        }
        assert!(!networks.contains("Liquid"));

        home.create_network_menu = false;
        let cube = inspect(home.create_journey_view());
        assert!(cube.contains("A Cube is an account. It holds a Spark wallet and a Vault."));
        assert!(!cube.contains("Liquid"));

        // Without Spark on the network, the Cube copy does not promise it.
        home.network = ChainId::Testnet4;
        let cube = inspect(home.create_journey_view());
        assert!(cube.contains("A Cube is an account. On this network it holds a Vault."));
        assert!(!cube.contains("Spark wallet"));

        home.state = State::RecoveryInput;
        home.local_restore = true;
        home.recovery_step = RecoveryStep::Phrase;
        let recovery = inspect(home.create_journey_view());
        assert!(recovery.contains("Restore from recovery phrase"));
        assert!(!recovery.contains("Liquid"));
    }

    /// Deleting a Cube right after locking it: its daemon may still be
    /// stopping. The confirm must return at once and leave the files alone,
    /// and the delete runs when the daemon has stopped. Before, the update
    /// blocked the UI thread in `delete_wallet` for up to two minutes.
    #[test]
    fn a_delete_waits_for_a_stopping_daemon_off_the_ui_thread() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let root = std::env::temp_dir().join(format!("delete-stopping-{}", uuid::Uuid::new_v4()));
        let datadir = CoincubeDirectory::new(root.clone());
        let network_dir = datadir.network_directory(Network::Bitcoin);
        let wallet = WalletSettings {
            name: "Coincube-kt6ht0kt".to_string(),
            alias: None,
            descriptor_checksum: "kt6ht0kt".to_string(),
            pinned_at: Some(1_720_000_000),
            keys: Vec::new(),
            hardware_wallets: Vec::new(),
            start_internal_bitcoind: Some(false),
            pending_rescan: None,
            keychain_keys_recorded: false,
        };
        let wallet_dir = network_dir
            .coincubed_data_directory(&wallet.wallet_id())
            .path()
            .to_path_buf();
        std::fs::create_dir_all(&wallet_dir).unwrap();
        std::fs::write(wallet_dir.join("coincubed.sqlite3"), b"synthetic").unwrap();
        let cube = cube("local-a", "Local A", Network::Bitcoin);
        let mut modal = DeleteCubeModal::new(
            cube.clone(),
            network_dir,
            root.clone(),
            Some(wallet),
            Some(false),
            false,
        );

        let (release, released) = std::sync::mpsc::channel::<()>();
        // Registered as production does: the daemon config's canonical path,
        // while the modal looks the directory up from the Cube's settings.
        let registered = std::fs::canonicalize(&wallet_dir).unwrap();
        crate::daemon::stopping::run_in_background(Some(registered), move || {
            released.recv().unwrap();
        });
        let started = std::time::Instant::now();
        let _ = modal.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::Confirm(cube.id.clone()),
        )));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the confirm must not wait for the daemon on the UI thread"
        );
        assert!(modal.waiting_for_stop);
        assert!(!modal.deleted);
        assert!(wallet_dir.join("coincubed.sqlite3").is_file());
        let _ = modal.view();

        release.send(()).unwrap();
        assert!(crate::daemon::stopping::wait_for(&wallet_dir));
        assert!(!crate::daemon::stopping::any_stopping(
            std::slice::from_ref(&wallet_dir)
        ));
        let _ = modal.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::DaemonStopped(cube.id.clone()),
        )));
        assert!(!modal.waiting_for_stop);
        assert!(
            !wallet_dir.exists(),
            "the delete ran once the daemon stopped"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A daemon that outlasts the wait: the delete is refused, the files
    /// stay, the modal says why, and Delete can be pressed again.
    #[test]
    fn a_delete_refuses_when_the_daemon_outlasts_the_wait() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let root = std::env::temp_dir().join(format!("delete-outlast-{}", uuid::Uuid::new_v4()));
        let datadir = CoincubeDirectory::new(root.clone());
        let network_dir = datadir.network_directory(Network::Bitcoin);
        let wallet = WalletSettings {
            name: "Coincube-kt6ht0kt".to_string(),
            alias: None,
            descriptor_checksum: "kt6ht0kt".to_string(),
            pinned_at: Some(1_720_000_000),
            keys: Vec::new(),
            hardware_wallets: Vec::new(),
            start_internal_bitcoind: Some(false),
            pending_rescan: None,
            keychain_keys_recorded: false,
        };
        let wallet_dir = network_dir
            .coincubed_data_directory(&wallet.wallet_id())
            .path()
            .to_path_buf();
        std::fs::create_dir_all(&wallet_dir).unwrap();
        std::fs::write(wallet_dir.join("coincubed.sqlite3"), b"synthetic").unwrap();
        let cube = cube("local-a", "Local A", Network::Bitcoin);
        let mut modal = DeleteCubeModal::new(
            cube.clone(),
            network_dir,
            root.clone(),
            Some(wallet),
            Some(false),
            false,
        );
        let (release, released) = std::sync::mpsc::channel::<()>();
        // Registered as production does: the daemon config's canonical path,
        // while the modal looks the directory up from the Cube's settings.
        let registered = std::fs::canonicalize(&wallet_dir).unwrap();
        crate::daemon::stopping::run_in_background(Some(registered), move || {
            released.recv().unwrap();
        });
        let _ = modal.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::Confirm(cube.id.clone()),
        )));
        assert!(modal.waiting_for_stop);

        // The task's wait ran out with the stop still registered.
        let started = std::time::Instant::now();
        let _ = modal.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::DaemonStopped(cube.id.clone()),
        )));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert!(!modal.waiting_for_stop);
        assert!(modal.stop_refused);
        assert!(!modal.deleted);
        assert!(modal.warning.is_none(), "Delete stays available to retry");
        assert!(wallet_dir.join("coincubed.sqlite3").is_file());
        let _ = modal.view();

        // Once the stop has finished, pressing Delete again deletes.
        release.send(()).unwrap();
        assert!(crate::daemon::stopping::wait_for(&wallet_dir));
        let _ = modal.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::Confirm(cube.id.clone()),
        )));
        assert!(!modal.stop_refused);
        assert!(!wallet_dir.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Bitcoin Blake2b Cubes are dormant to the generic unlock, so the
    /// delete confirmation refused them before reading the PIN with "update
    /// Tenshu…" and they could not be deleted at all. Their PIN is checked
    /// with the fork's own trial: a wrong PIN still refuses, the right one
    /// deletes.
    #[test]
    fn a_blake2b_cube_deletes_with_its_pin() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let enter_pin = |modal: &mut DeleteCubeModal, pin: &str| {
            for (index, digit) in pin.chars().enumerate() {
                let _ = modal.update(Message::View(ViewMessage::DeleteCube(
                    DeleteCubeMessage::PinInput(pin_input::Message::DigitChanged(
                        index,
                        digit.to_string(),
                    )),
                )));
            }
        };
        for chain in [ChainId::BitcoinBlake2b, ChainId::BitcoinBlake2bTestnet4] {
            let root =
                std::env::temp_dir().join(format!("delete-blake2b-{}", uuid::Uuid::new_v4()));
            let network_dir = CoincubeDirectory::new(root.clone()).network_directory(chain);
            let secp = coincube_core::miniscript::bitcoin::secp256k1::Secp256k1::new();
            let signer =
                coincube_core::signer::MasterSigner::generate(chain.bitcoin_network()).unwrap();
            let mut cube =
                CubeSettings::new_with_raw_id("blake2b-delete".into(), "Fork".into(), chain);
            cube.master_signer_fingerprint = Some(signer.fingerprint(&secp));
            signer
                .store_encrypted_for_chain(&root, chain, &secp, None, "1234", &cube.id, None)
                .unwrap();
            let listed = cube.clone();
            Handle::current()
                .block_on(settings::update_settings_file(&network_dir, |mut s| {
                    s.cubes.push(listed);
                    Some(s)
                }))
                .unwrap();
            let on_disk = || {
                settings::Settings::from_file(&network_dir)
                    .map(|s| s.cubes.iter().any(|c| c.id == "blake2b-delete"))
                    .unwrap_or(false)
            };
            let mut modal = DeleteCubeModal::new(
                cube.clone(),
                network_dir.clone(),
                root.clone(),
                None,
                None,
                false,
            );
            assert!(modal.cube.has_pin(&root), "{:?}", chain);

            enter_pin(&mut modal, "9999");
            let _ = modal.update(Message::View(ViewMessage::DeleteCube(
                DeleteCubeMessage::Confirm(cube.id.clone()),
            )));
            assert_eq!(
                modal.pin_error.as_deref(),
                Some("Incorrect PIN. Please try again."),
                "{:?}",
                chain
            );
            assert!(
                !modal.deleted && on_disk(),
                "{:?}: a wrong PIN deleted",
                chain
            );

            enter_pin(&mut modal, "1234");
            let _ = modal.update(Message::View(ViewMessage::DeleteCube(
                DeleteCubeMessage::Confirm(cube.id.clone()),
            )));
            assert!(
                modal
                    .pin_error
                    .as_deref()
                    .is_none_or(|error| !error.contains(crate::chain::BTCB2_DORMANT_REASON)),
                "{:?}: {:?}",
                chain,
                modal.pin_error
            );
            assert!(modal.deleted, "{:?}: {:?}", chain, modal.pin_error);
            assert!(!on_disk(), "{:?}: the Cube is still listed", chain);
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    /// A Bitcoin Blake2b passkey Cube has no PIN, but its chain is dormant and
    /// the dormant check failed closed to "PIN required" before the passkey
    /// one ran. Its Delete then showed a PIN field, and every confirm failed
    /// with "encrypted master seed is unavailable". It must ask for no PIN. On
    /// macOS it confirms with its passkey, and only an accepted check for this
    /// Cube deletes it.
    #[test]
    fn a_blake2b_passkey_cube_deletes_without_a_pin() {
        use crate::app::view::shared::landing::capture;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let checked = |id: &str, attempt: u64, result: Result<(), String>| {
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::PasskeyChecked {
                cube_id: id.to_string(),
                attempt,
                result,
            }))
        };
        for chain in [ChainId::BitcoinBlake2b, ChainId::BitcoinBlake2bTestnet4] {
            let root = std::env::temp_dir()
                .join(format!("delete-blake2b-passkey-{}", uuid::Uuid::new_v4()));
            let network_dir = CoincubeDirectory::new(root.clone()).network_directory(chain);
            let mut cube =
                CubeSettings::new_with_raw_id("blake2b-passkey".into(), "Fork".into(), chain);
            cube.passkey_metadata = Some(settings::PasskeyMetadata {
                credential_id: "Y3JlZGVudGlhbA==".into(),
                rp_id: "coincube.io".into(),
                created_at: 0,
                label: None,
            });
            let listed = cube.clone();
            Handle::current()
                .block_on(settings::update_settings_file(&network_dir, |mut s| {
                    s.cubes.push(listed);
                    Some(s)
                }))
                .unwrap();
            let on_disk = || {
                settings::Settings::from_file(&network_dir)
                    .map(|s| s.cubes.iter().any(|c| c.id == "blake2b-passkey"))
                    .unwrap_or(false)
            };
            let mut modal = DeleteCubeModal::new(
                cube.clone(),
                network_dir.clone(),
                root.clone(),
                None,
                None,
                false,
            );
            assert!(!modal.cube.has_pin(&root), "{:?}: told it has a PIN", chain);

            let shown = capture::inspect_full_window(
                "delete-blake2b-passkey",
                modal.view(),
                (1024, 768),
                "dark",
                theme::Theme::dark(),
            );
            assert!(
                !shown.contains("Enter your PIN to confirm:"),
                "{:?}: a passkey Cube was asked for a PIN",
                chain
            );
            assert_eq!(
                shown.contains("You'll be asked to confirm with Touch ID."),
                cfg!(target_os = "macos"),
                "{:?}",
                chain
            );

            if !cfg!(target_os = "macos") {
                // No ceremony to run here, so Delete goes ahead as it does
                // for a passkey Cube on any other chain.
                let _ = modal.update(Message::View(ViewMessage::DeleteCube(
                    DeleteCubeMessage::Confirm(cube.id.clone()),
                )));
                assert!(modal.deleted && !on_disk(), "{:?}", chain);
                let _ = std::fs::remove_dir_all(&root);
                continue;
            }

            // The ceremony itself cannot run in a test, so stand in for the
            // attempts `Confirm` would start and drive their outcomes.
            modal.passkey_attempt = Some(1);
            let _ = modal.update(checked(
                &cube.id,
                1,
                Err("Touch ID was cancelled, so this Cube was not deleted.".into()),
            ));
            assert_eq!(modal.passkey_attempt, None);
            assert!(modal.passkey_error.is_some(), "{:?}", chain);
            assert!(
                !modal.deleted && on_disk(),
                "{:?}: a failed check deleted",
                chain
            );

            // An answer nobody is waiting for (a late one after Cancel)
            // admits nothing.
            let _ = modal.update(checked(&cube.id, 1, Ok(())));
            assert!(
                !modal.deleted && on_disk(),
                "{:?}: a stale check deleted",
                chain
            );

            // Nor does an earlier attempt's success that lands while a newer
            // check is in flight, as after Cancel and a second Delete. The
            // newer check stays in flight for its own answer.
            modal.passkey_attempt = Some(3);
            let _ = modal.update(checked(&cube.id, 2, Ok(())));
            assert!(
                !modal.deleted && on_disk(),
                "{:?}: an earlier attempt's success deleted",
                chain
            );
            assert_eq!(modal.passkey_attempt, Some(3), "{:?}", chain);

            // Nor one for another Cube.
            let _ = modal.update(checked("another-cube", 3, Ok(())));
            assert!(
                !modal.deleted && on_disk(),
                "{:?}: another Cube's check",
                chain
            );

            // Cancelling forgets the attempt, so its answer is stale too.
            modal.cancel_passkey_check();
            assert_eq!(modal.passkey_attempt, None);
            let _ = modal.update(checked(&cube.id, 3, Ok(())));
            assert!(
                !modal.deleted && on_disk(),
                "{:?}: a cancelled check deleted",
                chain
            );

            modal.passkey_attempt = Some(4);
            let _ = modal.update(checked(&cube.id, 4, Ok(())));
            assert!(modal.deleted, "{:?}: {:?}", chain, modal.passkey_error);
            assert!(!on_disk(), "{:?}: the Cube is still listed", chain);
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    /// macOS 14 (passkey API stubbed off): Delete still requires the passkey
    /// check, which can't run here, so the Cube stays, with the macOS 15 copy.
    /// No ceremony starts and there is no type-the-name way around it.
    #[cfg(target_os = "macos")]
    #[test]
    fn passkey_cube_delete_stays_blocked_without_passkey_api() {
        let _platform = feature_flags::test_override::passkey_platform(false);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let root =
            std::env::temp_dir().join(format!("delete-passkey-macos14-{}", uuid::Uuid::new_v4()));
        let network_dir = CoincubeDirectory::new(root.clone()).network_directory(ChainId::Bitcoin);
        let mut cube =
            CubeSettings::new_with_raw_id("macos14".into(), "Travel".into(), ChainId::Bitcoin);
        cube.passkey_metadata = Some(settings::PasskeyMetadata {
            credential_id: "Y3JlZGVudGlhbA==".into(),
            rp_id: "coincube.io".into(),
            created_at: 0,
            label: None,
        });
        let listed = cube.clone();
        Handle::current()
            .block_on(settings::update_settings_file(&network_dir, |mut s| {
                s.cubes.push(listed);
                Some(s)
            }))
            .unwrap();
        let mut modal = DeleteCubeModal::new(
            cube.clone(),
            network_dir.clone(),
            root.clone(),
            None,
            None,
            false,
        );
        let _ = modal.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::Confirm(cube.id.clone()),
        )));
        assert!(!modal.deleted);
        assert_eq!(modal.passkey_attempt, None, "no ceremony may start");
        assert_eq!(
            modal.passkey_error.as_deref(),
            Some(
                "This Mac can't run the passkey check, because passkeys need macOS 15 or \
                 later, so this Cube was not deleted. Delete it from a Mac with macOS 15."
            )
        );
        assert!(settings::Settings::from_file(&network_dir)
            .map(|s| s.cubes.iter().any(|c| c.id == "macos14"))
            .unwrap_or(false));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn modal_views_and_non_destructive_modal_updates_build() {
        let cube = cube("local-a", "Local A", Network::Bitcoin);
        let network_dir = test_datadir().network_directory(Network::Bitcoin);
        let mut delete_modal = DeleteCubeModal::new(
            cube.clone(),
            network_dir,
            test_datadir().path().to_path_buf(),
            None,
            Some(true),
            true,
        );

        let _ = delete_modal.view();
        let _ = delete_modal.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::DeleteConnectBackup(true),
        )));
        assert!(delete_modal.delete_connect_backup);

        let remote = remote_cube("remote-a", "Remote A", Network::Bitcoin);
        let _ = DeleteRemoteCubeModal {
            cube: remote.clone(),
            deleting: false,
            error: Some("server refused".to_string()),
            typed_name: String::new(),
        }
        .view();
        let _ = DeleteRemoteCubeModal {
            cube: remote.clone(),
            deleting: true,
            error: None,
            typed_name: String::new(),
        }
        .view();
        let _ = RecoveryMethodModal { cube: remote }.view();

        let mut home = signed_in_home();
        home.state = State::Cubes {
            cubes: vec![cube],
            create_cube: false,
            source: crate::chain::ChainId::Bitcoin,
        };
        home.rename_cube_modal = Some((
            CubeCatalogKey {
                chain: ChainId::Bitcoin,
                cube_id: "local-a".into(),
            },
            "Renamed Cube".to_string(),
        ));
        home.view();
        home.rename_cube_modal = None;
        home.delete_remote_cube_modal = Some(DeleteRemoteCubeModal {
            cube: remote_cube("remote-b", "Remote B", Network::Bitcoin),
            deleting: false,
            error: None,
            typed_name: String::new(),
        });
        home.view();
        home.delete_remote_cube_modal = None;
        home.recovery_method_modal = Some(RecoveryMethodModal {
            cube: remote_cube("remote-c", "Remote C", Network::Bitcoin),
        });
        home.view();
    }

    #[test]
    fn delete_cube_modals_focus_and_activate_their_actions() {
        use crate::app::view::shared::landing::capture;
        use iced::keyboard::key::Named;

        let datadir = test_datadir();
        let local = || {
            DeleteCubeModal::new(
                cube("local-a", "Local A", Network::Bitcoin),
                datadir.network_directory(Network::Bitcoin),
                datadir.path().to_path_buf(),
                None,
                Some(true),
                true,
            )
        };
        let remote = |deleting| DeleteRemoteCubeModal {
            cube: remote_cube("remote-a", "Remote A", Network::Bitcoin),
            deleting,
            error: None,
            typed_name: "Remote A".to_string(),
        };
        let size = (1024, 768);
        let local_cancel = Id::new(DELETE_LOCAL_CANCEL_ID);
        let local_confirm = Id::new(DELETE_LOCAL_CONFIRM_ID);
        let remote_cancel = Id::new(DELETE_REMOTE_CANCEL_ID);
        let remote_confirm = Id::new(DELETE_REMOTE_CONFIRM_ID);

        let local_view = capture::inspect_full_window(
            "delete-cube-keyboard",
            local().view(),
            size,
            "dark",
            theme::Theme::dark(),
        );
        assert!(local_view.has_focus(local_cancel.clone()));
        assert!(local_view.has_focus(local_confirm.clone()));
        assert!(
            local_view
                .focus
                .iter()
                .position(|(id, _)| id == &local_cancel)
                < local_view
                    .focus
                    .iter()
                    .position(|(id, _)| id == &local_confirm)
        );

        let remote_view = capture::inspect_full_window(
            "delete-remote-cube-keyboard",
            remote(false).view(),
            size,
            "light",
            theme::Theme::light(),
        );
        assert!(remote_view.has_focus(remote_cancel.clone()));
        assert!(remote_view.has_focus(remote_confirm.clone()));
        assert!(
            remote_view
                .focus
                .iter()
                .position(|(id, _)| id == &remote_cancel)
                < remote_view
                    .focus
                    .iter()
                    .position(|(id, _)| id == &remote_confirm)
        );

        let local_light = capture::inspect_full_window(
            "delete-cube-keyboard",
            local().view(),
            size,
            "light",
            theme::Theme::light(),
        );
        assert!(local_light.has_focus(local_cancel.clone()));
        assert!(local_light.has_focus(local_confirm.clone()));
        let remote_dark = capture::inspect_full_window(
            "delete-remote-cube-keyboard",
            remote(false).view(),
            size,
            "dark",
            theme::Theme::dark(),
        );
        assert!(remote_dark.has_focus(remote_cancel.clone()));
        assert!(remote_dark.has_focus(remote_confirm.clone()));

        for key in [Named::Enter, Named::Space] {
            assert!(matches!(
                capture::activate_with_key(local().view(), local_cancel.clone(), size, false, key)
                    .as_slice(),
                [Message::View(ViewMessage::DeleteCube(
                    DeleteCubeMessage::CloseModal
                ))]
            ));
            assert!(matches!(
                capture::activate_with_key(local().view(), local_confirm.clone(), size, false, key)
                    .as_slice(),
                [Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::Confirm(id)))]
                    if id == "local-a"
            ));
            assert!(matches!(
                capture::activate_with_key(
                    remote(false).view(),
                    remote_cancel.clone(),
                    size,
                    false,
                    key
                )
                .as_slice(),
                [Message::View(ViewMessage::DeleteCube(
                    DeleteCubeMessage::CloseRemoteModal
                ))]
            ));
            assert!(matches!(
                capture::activate_with_key(remote(false).view(), remote_confirm.clone(), size, false, key)
                    .as_slice(),
                [Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::ConfirmRemoteDelete(id)))]
                    if id == "remote-a"
            ));
        }

        let mut blocked_local = local();
        blocked_local.warning = Some(DeleteError::Io(std::io::Error::other("blocked")));
        let blocked_view = capture::inspect_full_window(
            "delete-cube-blocked-keyboard",
            blocked_local.view(),
            size,
            "dark",
            theme::Theme::dark(),
        );
        assert!(blocked_view.has_focus(local_cancel));
        assert!(!blocked_view.has_focus(local_confirm));

        let deleting_view = capture::inspect_full_window(
            "delete-remote-cube-deleting-keyboard",
            remote(true).view(),
            size,
            "light",
            theme::Theme::light(),
        );
        assert!(!deleting_view.has_focus(remote_cancel));
        assert!(!deleting_view.has_focus(remote_confirm));
    }

    #[test]
    fn delete_modal_danger_ink_matches_canvas_and_meets_body_contrast() {
        use iced::widget::button::Status;

        for (name, theme) in [
            ("dark", theme::Theme::dark()),
            ("light", theme::Theme::light()),
        ] {
            let bad = theme.colors.shell.bad;
            let panel = theme.colors.shell.panel;
            let title = delete_modal_danger_text(&theme);
            let active = delete_modal_danger_button(&theme, Status::Active);
            let hovered = delete_modal_danger_button(&theme, Status::Hovered);
            let disabled = delete_modal_danger_button(&theme, Status::Disabled);

            assert_eq!(title.color, Some(bad), "{name} title");
            assert_eq!(active.text_color, bad, "{name} action ink");
            assert_eq!(active.border.color, bad, "{name} action border");
            assert!(
                theme::design::contrast(active.text_color, panel) >= 4.5,
                "{} action label on panel",
                name
            );
            assert!(
                theme::design::contrast(hovered.text_color, bad) >= 4.5,
                "{} hovered action label on danger fill",
                name
            );
            assert_eq!(disabled.text_color.a, 0.5, "{name} disabled label");
        }
    }

    #[test]
    fn an_abandoned_import_opens_the_delete_confirmation_for_its_cube() {
        let other = cube("other", "Other", Network::Bitcoin);
        let unfinished = cube("unfinished", "Unfinished", Network::Bitcoin);
        let ask = || {
            Message::View(ViewMessage::DeleteCube(DeleteCubeMessage::ShowModalFor {
                cube_id: "unfinished".into(),
                chain: ChainId::Bitcoin,
            }))
        };
        let checked = |chain: ChainId, cubes: Vec<CubeSettings>| Message::Checked {
            for_chain: chain,
            res: Ok(State::Cubes {
                cubes,
                create_cube: false,
                source: chain,
            }),
        };
        let asked = |home: &Home| {
            home.delete_cube_modal
                .as_ref()
                .map(|m| (m.cube.id.clone(), m.cube.name.clone()))
        };
        let fresh = Some(("unfinished".to_string(), "Unfinished".to_string()));

        // A listed row may predate the import's later stages: the
        // confirmation waits for a list checked after the request.
        let mut home = home();
        home.network = ChainId::Bitcoin;
        let mut stale = unfinished.clone();
        stale.name = "Stale".into();
        home.state = State::Cubes {
            cubes: vec![other.clone(), stale],
            create_cube: false,
            source: ChainId::Bitcoin,
        };
        let _ = home.update(ask());
        assert!(home.delete_cube_modal.is_none());
        let _ = home.update(checked(
            ChainId::Bitcoin,
            vec![other.clone(), unfinished.clone()],
        ));
        assert_eq!(asked(&home), fresh);
        assert!(home.delete_after_check.is_none());

        // A Launcher left on another network, Bitcoin Blake2b included,
        // switches to the Cube's network; that network's list opens it.
        let mut home = self::home();
        home.network = ChainId::BitcoinBlake2b;
        let _ = home.update(ask());
        assert_eq!(home.network, ChainId::Bitcoin);
        assert!(home.error.is_none());
        let _ = home.update(checked(ChainId::BitcoinBlake2b, vec![]));
        assert!(home.delete_cube_modal.is_none());
        let _ = home.update(checked(
            ChainId::Bitcoin,
            vec![other.clone(), unfinished.clone()],
        ));
        assert_eq!(asked(&home), fresh);

        // One checked list answers the request. A Cube missing from it is
        // not asked about by a later reload that lists it.
        let mut home = self::home();
        home.network = ChainId::Bitcoin;
        let _ = home.update(ask());
        let _ = home.update(checked(ChainId::Bitcoin, vec![other.clone()]));
        assert!(home.delete_after_check.is_none());
        let _ = home.update(checked(ChainId::Bitcoin, vec![other, unfinished]));
        assert!(home.delete_cube_modal.is_none());
    }

    #[test]
    fn closing_delete_modals_returns_focus_only_to_a_visible_opener() {
        use iced_runtime::futures::futures::StreamExt;

        fn has_focus_operation(task: Task<Message>) -> bool {
            let Some(stream) = iced_runtime::task::into_stream(task) else {
                return false;
            };
            iced_runtime::futures::futures::executor::block_on(stream.collect::<Vec<_>>())
                .iter()
                .any(|action| matches!(action, iced_runtime::Action::Widget(_)))
        }

        let local_cube = cube("local-a", "Local A", Network::Bitcoin);
        let mut home = home();
        home.state = State::Cubes {
            cubes: vec![local_cube.clone()],
            create_cube: false,
            source: ChainId::Bitcoin,
        };
        home.catalog.mode = launcher_catalog::LauncherMode::List;
        let local_key = CubeCatalogKey {
            chain: ChainId::Bitcoin,
            cube_id: local_cube.id.clone(),
        };
        home.catalog.selected = Some(local_key.clone());
        home.delete_cube_modal = Some(DeleteCubeModal::new(
            local_cube.clone(),
            home.datadir_path.network_directory(Network::Bitcoin),
            home.datadir_path.path().to_path_buf(),
            None,
            Some(true),
            false,
        ));
        assert!(has_focus_operation(home.update(Message::View(
            ViewMessage::DeleteCube(DeleteCubeMessage::CloseModal)
        ))));
        assert!(home.delete_cube_modal.is_none());

        home.catalog.selected = None;
        assert!(!has_focus_operation(focus_local_delete_opener(
            &home, &local_key
        )));
        home.catalog.mode = launcher_catalog::LauncherMode::Cubes;
        home.catalog.selected = Some(local_key.clone());
        assert!(has_focus_operation(focus_local_delete_opener(
            &home, &local_key
        )));
        home.catalog.selected = None;
        assert!(!has_focus_operation(focus_local_delete_opener(
            &home, &local_key
        )));
        home.catalog.mode = launcher_catalog::LauncherMode::List;
        home.catalog.query = "not this Cube".into();
        assert!(!has_focus_operation(focus_local_delete_opener(
            &home, &local_key
        )));
        home.catalog.query.clear();
        home.state = State::Cubes {
            cubes: vec![],
            create_cube: false,
            source: ChainId::Bitcoin,
        };
        assert!(!has_focus_operation(focus_local_delete_opener(
            &home, &local_key
        )));
        home.state = State::Cubes {
            cubes: vec![local_cube],
            create_cube: false,
            source: ChainId::Bitcoin,
        };

        let remote_cube = remote_cube("remote-a", "Remote A", Network::Bitcoin);
        home.remote_cubes = vec![remote_cube.clone()];
        home.delete_remote_cube_modal = Some(DeleteRemoteCubeModal {
            cube: remote_cube.clone(),
            deleting: false,
            error: None,
            typed_name: String::new(),
        });
        assert!(has_focus_operation(home.update(Message::View(
            ViewMessage::DeleteCube(DeleteCubeMessage::CloseRemoteModal)
        ))));
        assert!(home.delete_remote_cube_modal.is_none());

        home.catalog.mode = launcher_catalog::LauncherMode::Cubes;
        assert!(!has_focus_operation(focus_remote_delete_opener(
            &home,
            &remote_cube.uuid
        )));
        home.catalog.query.clear();
        home.remote_cubes.clear();
        assert!(!has_focus_operation(focus_remote_delete_opener(
            &home,
            &remote_cube.uuid
        )));
        home.catalog.mode = launcher_catalog::LauncherMode::List;
        home.catalog.query = "not this Cube".into();
        assert!(!has_focus_operation(focus_remote_delete_opener(
            &home,
            &remote_cube.uuid
        )));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn delete_and_recovery_modals_render_safe_names_without_changing_action_identity() {
        use iced::advanced::{
            layout,
            renderer::Headless,
            widget::{Id, Operation, Tree},
            Layout,
        };

        #[derive(Default)]
        struct Labels(Vec<String>);

        impl Operation for Labels {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }

            fn text(&mut self, _: Option<&Id>, _: iced::Rectangle, text: &str) {
                self.0.push(text.to_owned());
            }
        }

        let renderer = <iced::Renderer as Headless>::new(
            coincube_ui::font::REGULAR,
            iced::Pixels(16.0),
            Some("tiny-skia"),
        )
        .await
        .expect("software renderer for modal text");
        let labels = |mut element: Element<Message>| {
            let mut tree = Tree::new(element.as_widget());
            let node = element.as_widget_mut().layout(
                &mut tree,
                &renderer,
                &layout::Limits::new(iced::Size::ZERO, iced::Size::new(900.0, 1200.0)),
            );
            let mut labels = Labels::default();
            element
                .as_widget_mut()
                .operate(&mut tree, Layout::new(&node), &renderer, &mut labels);
            labels.0
        };

        let raw_bidi_name = "  Family\n\u{202e}\u{200b} Cube  ";
        let remote = remote_cube("remote-uuid", raw_bidi_name, Network::Bitcoin);
        let delete_remote_labels = labels(
            DeleteRemoteCubeModal {
                cube: remote.clone(),
                deleting: false,
                error: None,
                typed_name: String::new(),
            }
            .view(),
        );
        assert!(delete_remote_labels
            .contains(&"Delete \u{201c}Family Cube\u{201d} from Connect?".into()));
        assert!(delete_remote_labels.contains(&"Delete from Connect".into()));
        assert!(delete_remote_labels.contains(&"Type Family Cube to confirm".into()));
        let recovery_labels = labels(
            RecoveryMethodModal {
                cube: remote.clone(),
            }
            .view(),
        );
        assert!(recovery_labels.contains(&"Recover \"Family Cube\"".into()));
        assert!(recovery_labels.contains(&"Recover with password".into()));
        assert!(recovery_labels.contains(&"Recover with phone".into()));
        assert!(delete_remote_labels
            .iter()
            .chain(recovery_labels.iter())
            .all(|label| !label.contains('\u{202e}') && !label.contains('\u{200b}')));
        assert_eq!(remote.name, raw_bidi_name);
        assert_eq!(remote.uuid, "remote-uuid");

        let raw_long_name = "界".repeat(300);
        let local = cube("local-id", &raw_long_name, Network::Bitcoin);
        let datadir = test_datadir();
        let delete_local_labels = labels(
            DeleteCubeModal::new(
                local.clone(),
                datadir.network_directory(Network::Bitcoin),
                datadir.path().to_path_buf(),
                None,
                Some(true),
                false,
            )
            .view(),
        );
        let bounded_name = format!("{}…", "界".repeat(79));
        assert!(delete_local_labels.contains(&format!("Delete Cube \"{bounded_name}\"")));
        assert!(delete_local_labels.contains(&format!(
            "Are you sure you want to delete the Cube \"{bounded_name}\"?"
        )));
        assert!(delete_local_labels.contains(&"Delete Cube".into()));
        assert!(!delete_local_labels
            .iter()
            .any(|label| label.contains(&raw_long_name)));
        assert_eq!(local.id, "local-id");
        assert_eq!(local.name, raw_long_name);
    }

    // ---------------------------------------------------------------------
    // Creation-time backup step
    // ---------------------------------------------------------------------

    /// A `Home` pointed at a real, empty datadir.
    fn home_with_datadir(dir: &std::path::Path) -> Home {
        let mut home = Home::new(
            CoincubeDirectory::new(dir.to_path_buf()),
            Some(Network::Bitcoin),
        )
        .0;
        home.state = State::Cubes {
            cubes: Vec::new(),
            create_cube: true,
            source: crate::chain::ChainId::Bitcoin,
        };
        home
    }

    fn tmp_datadir(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "coincube-creation-{}-{}-{}",
            tag,
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Run a `Task` to completion and collect the messages it emitted.
    ///
    /// This is what makes the tests below end-to-end rather than helper-only:
    /// the async work `Home::update` hands back is actually executed and its
    /// output fed straight back into `update`, exactly as the iced runtime
    /// does in the running application.
    fn drain(task: Task<Message>) -> Vec<Message> {
        use iced_runtime::futures::futures::StreamExt;

        let Some(stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            stream
                .filter_map(|action| async move {
                    match action {
                        iced_runtime::Action::Output(msg) => Some(msg),
                        _ => None,
                    }
                })
                .collect::<Vec<_>>()
                .await
        })
    }

    /// Type a 4-digit PIN into a `PinInput` the way the keypad does.
    fn type_pin(input: &mut pin_input::PinInput, pin: &str) {
        for (i, digit) in pin.chars().enumerate() {
            let _ = input.update(pin_input::Message::DigitChanged(i, digit.to_string()));
        }
    }

    /// Fill in the create form and click "Create Cube".
    ///
    /// On a machine whose keystore is unusable this refuses at phase 1 by
    /// design (3b: probe early, mint late), so it does not always land in the
    /// backup step. Tests that need the wizard regardless of the machine use
    /// [`enter_backup_step`].
    fn start_creation(home: &mut Home, name: &str, pin: &str) -> Task<Message> {
        home.create_cube_name = coincube_ui::component::form::Value {
            value: name.to_string(),
            ..Default::default()
        };
        // The PIN path explicitly: `passkey_mode` defaults on wherever passkeys
        // are available, and a passkey creation would launch a real ceremony.
        home.passkey_mode = false;
        type_pin(&mut home.create_cube_pin, pin);
        type_pin(&mut home.create_cube_pin_confirm, pin);
        home.update(Message::View(ViewMessage::CreateCube))
    }

    /// Put `home` into the backup step without going through the keystore
    /// probe, reproducing exactly the state phase 1 leaves behind.
    ///
    /// This is a fixture for testing the wizard's **state machine**, not a
    /// shortcut around production behaviour. Entry into the step is a real
    /// property of the machine and is covered separately at both ends:
    /// `an_unusable_keystore_refuses_before_any_seed_word_is_shown` for the
    /// refusal, `creating_a_cube_walks_the_backup_step_and_the_cube_opens` for
    /// the full production walk. Without this, every wizard test would silently
    /// stop running on an unsigned macOS build — the machines this is developed
    /// on — and the state machine would go untested exactly where it is
    /// hardest to notice.
    fn enter_backup_step(home: &mut Home, name: &str, pin: &str) {
        home.create_cube_name = coincube_ui::component::form::Value {
            value: name.to_string(),
            ..Default::default()
        };
        home.passkey_mode = false;
        type_pin(&mut home.create_cube_pin, pin);
        type_pin(&mut home.create_cube_pin_confirm, pin);
        let signer =
            MasterSigner::generate(home.network.bitcoin_network()).expect("seed generation");
        home.pending_cube_id.get_or_insert_with(uuid::Uuid::new_v4);
        home.creating_cube = false;
        home.error = None;
        // The real transition, so the Cube list is parked exactly as it is in
        // production rather than by a copy of the logic that can drift.
        home.enter_creation_backup(signer.words().iter().map(|w| w.to_string()).collect());
    }

    /// The first screen of every creation.
    const KIT_INTRO: CreationBackupStep = CreationBackupStep::Kit(creation_kit::KitStep::Intro);

    /// From "Create your Recovery Kit" to the old backup hub. The user has
    /// no way there any more (the kit step refuses the skip, see
    /// `the_kit_intro_offers_no_way_past_without_a_kit`); only the
    /// integration-tests QA runner moves there, the same way. These tests
    /// keep the hub's own exits, and the gate evidence they write, covered.
    fn go_to_hub(home: &mut Home) {
        assert_eq!(step(home), KIT_INTRO, "creation must open on the kit step");
        let _ = home.update(Message::View(ViewMessage::CreationBackupBypassRequested));
        assert_eq!(step(home), KIT_INTRO, "the kit step offers no skip");
        home.state = State::CreationBackup(CreationBackupStep::Choice);
    }

    /// The backup step the flow is currently on. Panics if it left the step —
    /// which is the assertion every caller actually wants.
    fn step(home: &Home) -> CreationBackupStep {
        match &home.state {
            State::CreationBackup(step) => step.clone(),
            other => panic!("expected the creation backup step, got {:?}", other),
        }
    }

    fn backup(msg: BackupWalletMessage) -> Message {
        Message::View(ViewMessage::CreationBackup(msg))
    }

    /// The words the step is currently showing, copied out for the test to
    /// answer the verification challenge with.
    fn shown_words(home: &Home) -> Vec<String> {
        home.creation_backup_words
            .as_ref()
            .expect("the backup step must be holding the new Cube's seed phrase")
            .to_vec()
    }

    /// Walk intro → phrase → verification, answer the challenge correctly,
    /// then Continue from the backup hub. Returns the task Continue produced.
    fn walk_backup_to_verified(home: &mut Home) -> Task<Message> {
        // Every creation opens on the recovery-kit intro. Use the QA-only
        // transition to exercise the legacy phrase verification path.
        go_to_hub(home);
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        let _ = home.update(backup(BackupWalletMessage::ToggleBackupIntroCheck));
        assert_eq!(
            step(home),
            CreationBackupStep::Intro(true),
            "ticking the intro checkbox must be what unlocks the phrase screen"
        );
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        assert_eq!(step(home), CreationBackupStep::Phrase);

        let words = shown_words(home);
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        let State::CreationBackup(CreationBackupStep::Verification { word_indices, .. }) =
            home.state.clone()
        else {
            panic!("expected the verification screen, got {:?}", home.state);
        };

        for &index in &word_indices {
            let _ = home.update(backup(BackupWalletMessage::WordInput {
                index: index as u8,
                input: words[index - 1].clone(),
            }));
        }
        let verified = drain(home.update(backup(BackupWalletMessage::VerifyPhrase)));
        assert!(
            verified.is_empty(),
            "a confirmed phrase returns to the backup hub; it must not write the Cube itself"
        );
        assert_eq!(step(home), CreationBackupStep::Choice);
        assert!(home.creation_seed_confirmed);
        home.update(Message::View(ViewMessage::CreationBackupContinue))
    }

    /// Read back what actually landed in `settings.json`.
    fn cubes_on_disk(dir: &std::path::Path) -> Vec<CubeSettings> {
        let network_dir =
            CoincubeDirectory::new(dir.to_path_buf()).network_directory(Network::Bitcoin);
        match settings::Settings::from_file(&network_dir) {
            Ok(s) => s.cubes,
            Err(_) => Vec::new(),
        }
    }

    /// **The end-to-end creation test.**
    ///
    /// Drives the production message sequence — create form → intro → phrase →
    /// verification → the real async write — and then asserts the Cube that
    /// landed on disk is one the creation gate will open. No helper shortcuts:
    /// every step goes through `Home::update`, and the task it returns is
    /// actually run.
    #[test]
    #[cfg_attr(
        target_os = "macos",
        ignore = "needs a code-signed binary (data-protection keychain returns -34018 unsigned)"
    )]
    fn creating_a_cube_walks_the_backup_step_and_the_cube_opens() {
        create_verify_and_reopen_cube(Network::Bitcoin, "Fresh");
    }

    #[test]
    #[cfg_attr(
        target_os = "macos",
        ignore = "needs the signed macOS test runner for the data-protection keychain"
    )]
    fn creating_a_testnet4_cube_walks_the_backup_step_and_reopens() {
        create_verify_and_reopen_cube(Network::Testnet4, "E2E-Testnet4");
    }

    fn create_verify_and_reopen_cube(network: Network, name: &str) {
        let dir = tmp_datadir("e2e");
        let mut home = home_with_datadir(&dir);
        GlobalSettings::update_developer_mode(&GlobalSettings::path(&home.datadir_path), true)
            .unwrap();
        let _ = drain(home.reload_global_settings());
        let select = Message::View(ViewMessage::SelectNetwork(network.into()));
        for result in drain(home.update(select)) {
            let _ = drain(home.update(result));
        }
        assert_eq!(home.network, network.into());

        // This PIN is used only for the disposable test Cube.
        let pin = zeroize::Zeroizing::new(format!("{:04}", rand::random::<u16>() % 10_000));
        let task = start_creation(&mut home, name, &pin);
        assert!(
            drain(task).is_empty(),
            "clicking Create must not create anything on its own — the backup step comes first"
        );
        assert_eq!(
            step(&home),
            KIT_INTRO,
            "creation must land on the recovery-kit intro before a Cube is written"
        );
        assert!(
            settings::Settings::from_file(&home.datadir_path.network_directory(network))
                .map_or(true, |settings| settings.cubes.is_empty()),
            "no Cube may exist on disk while the backup step is still running"
        );

        let words = shown_words(&home);
        assert_eq!(words.len(), 12, "a generated Cube gets a 12-word phrase");

        let finalize = walk_backup_to_verified(&mut home);
        let out = drain(finalize);
        let [Message::CubeCreated(result)] = out.as_slice() else {
            panic!("expected exactly one CubeCreated, got {:?}", out);
        };
        let created = result
            .as_ref()
            .unwrap_or_else(|e| panic!("creation failed after a completed backup: {}", e));

        // Feed the result back in, as the runtime would.
        let _ = home.update(Message::CubeCreated(Ok(created.clone())));
        assert!(
            home.creation_backup_words.is_none(),
            "the seed phrase must not outlive the creation flow"
        );

        // Reconstruct Home from disk and run its startup probe before unlocking.
        drop(home);
        let directory = CoincubeDirectory::new(dir.clone());
        let network_dir = directory.network_directory(network);
        let (mut reopened, startup) = Home::new(directory, Some(network));
        for result in drain(startup) {
            let _ = drain(reopened.update(result));
        }
        assert_eq!(reopened.network, network.into());
        assert!(matches!(
            &reopened.state,
            State::Cubes { cubes, .. } if cubes.iter().any(|cube| cube.name == name)
        ));
        let on_disk = settings::Settings::from_file(&network_dir).unwrap().cubes;
        if network == Network::Testnet4 {
            assert!(cubes_on_disk(&dir).is_empty());
        }
        assert_eq!(
            on_disk.len(),
            1,
            "expected exactly one Cube, got {:?}",
            on_disk
        );
        let cube = &on_disk[0];
        assert_eq!(cube.network, network.into());
        assert_eq!(cube.name, name);
        assert!(
            cube.backed_up,
            "a completed verification must be recorded as a backup"
        );
        assert!(
            cube.creation_backup_bypass.is_none(),
            "a Cube that was backed up must not also record a bypass"
        );
        assert_eq!(
            creation_gate::evaluate_for_cube(cube, None),
            creation_gate::CreationGate::Satisfied,
            "a Cube created through the backup step must open"
        );

        // …and it opens for real: the production unlock path, the PIN the user
        // typed into the create form, and the seed file that was actually
        // sealed. This is the assertion the bricking bug would have failed.
        let loc = unlock::CubeLocation::new(&dir, cube);
        let result = unlock::unlock_blocking(&loc, &pin);
        unlock::device_secret::delete(&cube.id).expect("remove the disposable device secret");
        std::fs::remove_dir_all(&dir).expect("remove the disposable Cube");
        let Ok(unlock::PinOutcome::Unlock(signer)) = result else {
            panic!("a freshly created Cube did not unlock");
        };
        assert!(
            signer.words() == words,
            "the verified phrase must match the phrase that was sealed"
        );
    }

    // ---------------------------------------------------------------------
    // CDSK-5: restore a native seed Cube from its recovery phrase, signed out
    // ---------------------------------------------------------------------

    /// The recovery form's words, joined as typed.
    fn recovery_phrase(home: &Home) -> String {
        recovery_word_list(home).join(" ")
    }

    /// The recovery form's words, each as a plain `String`.
    fn recovery_word_list(home: &Home) -> Vec<String> {
        home.recovery_words
            .iter()
            .map(|word| word.as_str().to_string())
            .collect()
    }

    /// Every network the launcher lists: mainnet and the test networks.
    const LOCAL_RESTORE_CHAINS: [ChainId; 5] = [
        ChainId::Bitcoin,
        ChainId::Testnet,
        ChainId::Testnet4,
        ChainId::Signet,
        ChainId::Regtest,
    ];

    /// A fixed BIP39 test-vector phrase (12 words, valid checksum).
    const LOCAL_RESTORE_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";

    /// A signed-out Home on an empty temp datadir, showing the empty
    /// launcher (`State::NoCube`) of `chain`, reached the way the app does:
    /// Developer mode lists the test networks, the header selects one, and
    /// the real datadir probe reports it empty.
    fn empty_launcher_on(dir: &std::path::Path, chain: ChainId) -> Home {
        let mut home = Home::new(
            CoincubeDirectory::new(dir.to_path_buf()),
            Some(Network::Bitcoin),
        )
        .0;
        GlobalSettings::update_developer_mode(&GlobalSettings::path(&home.datadir_path), true)
            .unwrap();
        let _ = drain(home.reload_global_settings());
        let probe = if chain == home.network {
            probe_network_datadir(chain, home.datadir_path.network_directory(chain))
        } else {
            home.update(Message::View(ViewMessage::SelectNetwork(chain)))
        };
        for result in drain(probe) {
            let _ = drain(home.update(result));
        }
        assert_eq!(home.network, chain);
        assert!(
            matches!(home.state, State::NoCube { .. }),
            "{chain}: expected the empty launcher, got {:?}",
            home.state
        );
        // No Connect session and no client: nothing here can reach Connect.
        assert!(!home.connect_account.is_authenticated());
        assert!(home.connect_account.authenticated_client().is_none());
        home
    }

    /// The first BIP84 receive address (`m/84'/coin'/0'/0/0`) of a seed on
    /// `chain`. One helper for both sides of the comparison: the restored
    /// Cube's unlocked signer and a signer built directly from the phrase.
    fn first_receive_address(
        signer: &MasterSigner,
        chain: ChainId,
    ) -> coincube_core::miniscript::bitcoin::Address {
        use coincube_core::miniscript::bitcoin::{
            bip32::DerivationPath, secp256k1::Secp256k1, Address, CompressedPublicKey,
        };
        let network = chain.bitcoin_network();
        let coin = if network == Network::Bitcoin { 0 } else { 1 };
        let path: DerivationPath = format!("m/84'/{coin}'/0'/0/0").parse().unwrap();
        let xpub = signer.xpub_at(&path, &Secp256k1::new());
        Address::p2wpkh(&CompressedPublicKey(xpub.public_key), network)
    }

    /// Type `phrase` into the form word by word, as the keyboard does.
    fn type_phrase(home: &mut Home, phrase: &str) {
        for (index, word) in phrase.split_whitespace().enumerate() {
            let _ = home.update(Message::View(ViewMessage::RecoveryWordInput {
                index,
                word: word.to_string(),
            }));
        }
    }

    /// Type the same PIN into both PIN fields through the form's messages.
    fn type_restore_pin(home: &mut Home, pin: &str) {
        for (index, digit) in pin.chars().enumerate() {
            let digit = pin_input::Message::DigitChanged(index, digit.to_string());
            let _ = home.update(Message::View(ViewMessage::PinInput(digit.clone())));
            let _ = home.update(Message::View(ViewMessage::PinConfirmInput(digit)));
        }
    }

    /// Everything under a datadir, with each file's bytes, so a refused
    /// restore can be shown to have written nothing.
    fn datadir_snapshot(dir: &std::path::Path) -> Vec<(PathBuf, Vec<u8>)> {
        fn walk(path: &std::path::Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
            let Ok(entries) = std::fs::read_dir(path) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    out.push((path.clone(), Vec::new()));
                    walk(&path, out);
                } else {
                    out.push((path.clone(), std::fs::read(&path).unwrap_or_default()));
                }
            }
        }
        let mut out = Vec::new();
        walk(dir, &mut out);
        out.sort();
        out
    }

    /// From the empty launcher on a clean, signed-out datadir, "Restore from
    /// recovery phrase" opens the recovery form as a local restore: no
    /// ghost, the launcher's own network, and the name the design gives.
    #[test]
    fn restore_from_phrase_opens_the_local_form_on_every_network_signed_out() {
        for chain in LOCAL_RESTORE_CHAINS {
            let dir = tmp_datadir("phrase-open");
            let mut home = empty_launcher_on(&dir, chain);
            let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
            assert!(
                matches!(home.state, State::RecoveryInput),
                "{chain}: {:?}",
                home.state
            );
            assert_eq!(home.ghost_import, None, "{chain}");
            assert!(home.showing_local_restore(), "{}", chain);
            assert_eq!(home.network, chain, "restores on the launcher's network");
            assert_eq!(home.create_cube_name.value, "Restored Cube");
            assert!(home.pending_bitcoin_import.is_none());
            assert!(home.error.is_none(), "{chain}: {:?}", home.error);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The hub the empty launcher opens offers the path, and its Start
    /// lands on the same form.
    #[test]
    fn the_hub_from_the_empty_launcher_opens_the_phrase_restore() {
        let dir = tmp_datadir("phrase-hub");
        let mut home = empty_launcher_on(&dir, ChainId::Signet);
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        assert!(home.restore_hub);
        assert!(home.can_start_phrase_restore());
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        assert!(matches!(home.state, State::RecoveryInput));
        assert!(!home.restore_hub, "the hub hands over to the form");
        assert_eq!(home.ghost_import, None);
        // Cancel leaves the form and zeroes the phrase.
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        let _ = home.update(Message::View(ViewMessage::CancelRecovery));
        assert!(!home.local_restore);
        assert!(home.recovery_words.iter().all(|word| word.is_empty()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Bitcoin Blake2b has no seed restore here; the hub closes the path and
    /// a stale press opens nothing.
    #[test]
    fn the_phrase_restore_is_closed_on_bitcoin_blake2b() {
        let mut home = home();
        enable_btcb2(&mut home);
        home.network = ChainId::BitcoinBlake2b;
        home.state = State::NoCube { create_cube: false };
        assert!(!home.can_start_phrase_restore());
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        assert!(matches!(home.state, State::NoCube { .. }));
        assert!(!home.local_restore);
        assert!(home.error.is_some());
    }

    /// Restoring the fixed phrase on each network writes exactly one native
    /// seed Cube with the typed name, whose seed file opens with the PIN and
    /// derives the same first receive address as the phrase itself. Signed
    /// out, with no Connect client, nothing is registered.
    ///
    /// Runs the real write, so it needs a usable keystore for the Cube's
    /// device secret, like the creation end-to-end tests above.
    #[test]
    #[cfg_attr(
        target_os = "macos",
        ignore = "needs a code-signed binary (data-protection keychain returns -34018 unsigned)"
    )]
    fn a_signed_out_phrase_restore_writes_one_seed_cube_on_every_network() {
        let phrase =
            bip39::Mnemonic::parse_in(bip39::Language::English, LOCAL_RESTORE_PHRASE).unwrap();
        for chain in LOCAL_RESTORE_CHAINS {
            let dir = tmp_datadir("phrase-restore");
            let mut home = empty_launcher_on(&dir, chain);
            let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
            let name = format!("Home laptop {chain}");
            let _ = home.update(Message::View(ViewMessage::CubeNameEdited(name.clone())));
            type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
            // This PIN is used only for the disposable test Cube.
            let pin = zeroize::Zeroizing::new(format!("{:04}", rand::random::<u16>() % 10_000));
            type_restore_pin(&mut home, &pin);

            let out = drain(home.update(Message::View(ViewMessage::SubmitRecovery)));
            let [Message::CubeCreated(Ok(cube))] = out.as_slice() else {
                panic!(
                    "{chain}: expected exactly one CubeCreated(Ok), got {:?}",
                    out
                );
            };
            assert!(home.ghost_claim.is_none(), "no ghost is claimed");
            let after = drain(home.update(Message::CubeCreated(Ok(cube.clone()))));
            assert!(
                !after
                    .iter()
                    .any(|m| matches!(m, Message::CubeRemoteRegistered { .. })),
                "{}: a signed-out restore must not register with Connect",
                chain
            );
            assert!(home.recovery_words.iter().all(|word| word.is_empty()));
            assert!(!home.local_restore);

            let on_disk =
                settings::Settings::from_file(&home.datadir_path.network_directory(chain))
                    .unwrap()
                    .cubes;
            assert_eq!(on_disk.len(), 1, "{chain}: {:?}", on_disk);
            let restored = &on_disk[0];
            assert_eq!(restored.name, name);
            assert_eq!(restored.network, chain);
            assert_eq!(restored.id, cube.id);
            // A native seed Cube: a PIN-encrypted master seed, no passkey,
            // no imported wallet, no Connect owner, already backed up.
            assert!(restored.master_signer_fingerprint.is_some());
            assert!(restored.passkey_metadata.is_none());
            assert!(restored.bitcoin_import.is_none());
            assert!(restored.vault_wallet_id.is_none());
            assert!(restored.connect_owner.is_none());
            assert!(!restored.remote_synced);
            assert!(restored.backed_up);
            assert_eq!(
                creation_gate::evaluate_for_cube(restored, None),
                creation_gate::CreationGate::Satisfied,
                "a restored Cube opens straight away"
            );

            let loc = unlock::CubeLocation::new(&dir, restored);
            let result = unlock::unlock_blocking(&loc, &pin);
            unlock::device_secret::delete(&restored.id).expect("remove the test device secret");
            std::fs::remove_dir_all(&dir).expect("remove the disposable Cube");
            let Ok(unlock::PinOutcome::Unlock(signer)) = result else {
                panic!(
                    "{}: the restored seed file did not open with its PIN",
                    chain
                );
            };
            assert_eq!(signer.words(), phrase.words().collect::<Vec<_>>());
            let direct =
                MasterSigner::from_mnemonic(chain.bitcoin_network(), phrase.clone()).unwrap();
            assert_eq!(
                first_receive_address(&signer, chain),
                first_receive_address(&direct, chain),
                "{chain}: the restored Cube derives the phrase's own first address"
            );
        }
    }

    /// The submit path up to the write, which needs no keystore: the local
    /// branch takes no ghost identity, holds no claim, and starts one write.
    #[test]
    fn a_local_phrase_restore_starts_one_write_without_a_ghost() {
        let dir = tmp_datadir("phrase-submit");
        let mut home = empty_launcher_on(&dir, ChainId::Testnet4);
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        type_restore_pin(&mut home, "1357");
        let task = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(home.creating_cube);
        assert!(home.ghost_claim.is_none());
        assert!(
            home.pending_cube_id.is_some(),
            "a fresh UUID for the new Cube"
        );
        assert!(home.restore_phrase_error.is_none());
        // While it writes, the form can't be left and a second submit is
        // ignored.
        let _ = home.update(Message::View(ViewMessage::CancelRecovery));
        assert!(matches!(home.state, State::RecoveryInput));
        let out = drain(task);
        assert!(
            matches!(out.as_slice(), [Message::CubeCreated(_)]),
            "exactly one result: {:?}",
            out
        );
        if let [Message::CubeCreated(Ok(cube))] = out.as_slice() {
            let _ = unlock::device_secret::delete(&cube.id);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A failed write leaves the local form filled in for a retry.
    #[test]
    fn a_failed_local_restore_write_keeps_the_form_for_a_retry() {
        let dir = tmp_datadir("phrase-write-failed");
        let mut home = empty_launcher_on(&dir, ChainId::Regtest);
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        type_restore_pin(&mut home, "2468");
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        let _ = home.update(Message::CubeCreated(Err("disk full".into())));
        assert!(!home.creating_cube);
        assert!(matches!(home.state, State::RecoveryInput));
        assert!(home.showing_local_restore());
        assert_eq!(recovery_phrase(&home), LOCAL_RESTORE_PHRASE);
        assert!(home.create_cube_pin.is_complete());
        assert!(home
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("disk full"));
        let _ = home.update(Message::View(ViewMessage::CancelRecovery));
        assert!(home.recovery_words.iter().all(|word| word.is_empty()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An invalid checksum and an unknown word each set the inline error,
    /// keep the words for fixing, clear the PIN, and write nothing.
    #[test]
    fn a_bad_phrase_sets_the_inline_error_and_writes_nothing() {
        // Words 9 and 10 swapped: every word is real, the checksum is not.
        let swapped = "legal winner thank year wave sausage worth useful winner legal thank yellow";
        assert!(bip39::Mnemonic::parse_in(bip39::Language::English, swapped).is_err());
        let mut unknown: Vec<String> = LOCAL_RESTORE_PHRASE
            .split_whitespace()
            .map(str::to_string)
            .collect();
        unknown[2] = "canyons".to_string();

        for (case, words, expected, bad_word) in [
            (
                "checksum",
                swapped
                    .split_whitespace()
                    .map(str::to_string)
                    .collect::<Vec<_>>(),
                "These 12 words aren't a valid recovery phrase.",
                None,
            ),
            (
                "unknown word",
                unknown,
                "Word 3 isn't on the recovery word list.",
                Some(2),
            ),
        ] {
            let dir = tmp_datadir("phrase-invalid");
            let mut home = empty_launcher_on(&dir, ChainId::Signet);
            let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
            // Set directly: the input filter would stop an unknown word.
            for (index, word) in words.iter().enumerate() {
                home.recovery_words[index] = zeroize::Zeroizing::new(word.clone());
            }
            type_restore_pin(&mut home, "1234");
            let settings_file = home
                .datadir_path
                .network_directory(ChainId::Signet)
                .path()
                .join(settings::SETTINGS_FILE_NAME);
            let seeds = MasterSigner::mnemonics_folder_for_chain(&dir, ChainId::Signet);
            let before = datadir_snapshot(&dir);

            let out = drain(home.update(Message::View(ViewMessage::SubmitRecovery)));
            assert!(out.is_empty(), "{case}: nothing runs: {:?}", out);
            assert!(!home.creating_cube, "{}", case);
            let (message, word) = home
                .restore_phrase_error
                .as_deref()
                .cloned()
                .unwrap_or_else(|| panic!("{}: no inline error", case));
            assert!(message.starts_with(expected), "{}: {}", case, message);
            assert_eq!(word, bad_word, "{}", case);
            assert!(home.error.is_none(), "{}: inline, not a banner", case);
            // The words stay so the typo can be fixed; the PIN goes.
            assert_eq!(recovery_word_list(&home), words, "{}", case);
            assert!(!home.create_cube_pin.is_complete(), "{}", case);
            assert!(!home.create_cube_pin_confirm.is_complete(), "{}", case);
            assert!(matches!(home.state, State::RecoveryInput));
            // Settings file and seed directory unchanged (neither exists).
            assert_eq!(datadir_snapshot(&dir), before, "{}", case);
            assert!(!settings_file.exists(), "{}", case);
            assert!(!seeds.exists(), "{}", case);
            // Editing a word clears the error.
            let _ = home.update(Message::View(ViewMessage::RecoveryWordInput {
                index: 0,
                word: "legal".into(),
            }));
            assert!(home.restore_phrase_error.is_none(), "{}", case);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The form's copy: it restores native seed Cubes only, shows the
    /// launcher's network, and offers no passkey, Bitcoin Blake2b or
    /// imported-key option.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_local_restore_form_says_what_it_restores_and_where() {
        let mut home = home();
        home.developer_mode = true;
        home.refresh_displayed_networks();
        home.state = State::NoCube { create_cube: false };
        home.network = ChainId::Testnet4;
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        assert!(home.showing_local_restore());
        assert!(home.showing_create_journey());
        // Step 1: Recovery phrase only — no PIN fields yet.
        let shown = restore_frame::rendered_labels(home.create_journey_frame()).await;
        for label in [
            "Restore from recovery phrase",
            LOCAL_RESTORE_SCOPE,
            "Restores on Bitcoin Testnet4 · Enter all 12 words",
            "Cancel",
            "Continue",
        ] {
            assert!(
                shown.iter().any(|l| l == label),
                "missing {:?}: {:?}",
                label,
                shown
            );
        }
        assert!(LOCAL_RESTORE_SCOPE.contains("seed Cube"));
        assert!(LOCAL_RESTORE_SCOPE.contains("A Vault also needs its Vault descriptor."));
        assert!(!LOCAL_RESTORE_SCOPE.contains("seed phrase"));
        // Step 1 shows no PIN fields, no unlock-method toggle, and none of the
        // old Liquid-era copy.
        for absent in [
            "Enter PIN:",
            "Confirm PIN:",
            "Passkey",
            "PIN",
            "Unlock method:",
            "Already have a wallet or a Recovery Kit?",
            "Enter Recovery Phrase",
            "Recover Wallet",
        ] {
            assert!(
                !shown.iter().any(|l| l == absent),
                "{:?} offered: {:?}",
                absent,
                shown
            );
        }
        assert!(
            !shown.iter().any(|l| l.contains("Blake2b")),
            "no Bitcoin Blake2b option: {:?}",
            shown
        );

        // Typing all 12 valid words clears the Step 1 blocker; verifying
        // advances to Step 2 ("Secure this Cube") with Cube name and PINs.
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        let shown = restore_frame::rendered_labels(home.create_journey_frame()).await;
        assert!(shown.iter().any(|l| l == "Restores on Bitcoin Testnet4"));
        let _ = home.update(Message::View(ViewMessage::VerifyRecoveryPhrase));
        assert_eq!(home.recovery_step, RecoveryStep::Secure);
        let shown = restore_frame::rendered_labels(home.create_journey_frame()).await;
        for label in [
            "Secure this Cube",
            "Cube name",
            "Enter PIN:",
            "Confirm PIN:",
            "Restores on Bitcoin Testnet4 · Set a 4-digit PIN",
            "Back",
            "Cancel",
            "Restore Cube",
        ] {
            assert!(
                shown.iter().any(|l| l == label),
                "missing {:?}: {:?}",
                label,
                shown
            );
        }
        type_restore_pin(&mut home, "1234");
        let shown = restore_frame::rendered_labels(home.create_journey_frame()).await;
        assert!(shown.iter().any(|l| l == "Restores on Bitcoin Testnet4"));
        assert!(shown.iter().any(|l| l == "PINs match"));

        // The ghost form also renders in the modern sheet with its own subtitle.
        let _ = home.update(Message::View(ViewMessage::CancelRecovery));
        let mut ghost = remote_cube("ghost-a", "Old laptop", Network::Bitcoin);
        ghost.encryption_pubkey = Some("02ab".into());
        home.remote_cubes = vec![ghost];
        home.network = ChainId::Bitcoin;
        let _ = home.update(Message::View(ViewMessage::ImportGhostWithPhrase(
            "ghost-a".into(),
        )));
        assert!(home.showing_create_journey());
        let shown = restore_frame::rendered_labels(home.create_journey_frame()).await;
        assert!(shown.iter().any(|l| l == "Restore Cube"));
        assert!(shown.iter().any(|l| l == "Restore from recovery phrase"));
        assert!(shown.iter().any(|l| l == "Restoring \"Old laptop\""));
        assert!(!shown.iter().any(|l| l == LOCAL_RESTORE_SCOPE));
        assert!(!shown.iter().any(|l| l == "Enter PIN:"));
    }

    /// A network change in the header re-targets the open form instead of
    /// closing it, and the footer follows.
    #[test]
    fn the_local_restore_form_follows_the_header_network() {
        let dir = tmp_datadir("phrase-network");
        let mut home = empty_launcher_on(&dir, ChainId::Bitcoin);
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        for result in drain(home.update(Message::View(ViewMessage::SelectNetwork(ChainId::Signet))))
        {
            let _ = drain(home.update(result));
        }
        assert_eq!(home.network, ChainId::Signet);
        assert!(home.showing_local_restore(), "{:?}", home.state);
        assert_eq!(recovery_phrase(&home), LOCAL_RESTORE_PHRASE);
        let _ = home.update(Message::View(ViewMessage::CancelRecovery));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_restore_closes_when_the_header_switches_to_blake2b() {
        let dir = tmp_datadir("phrase-network-blake2b");
        let mut home = empty_launcher_on(&dir, ChainId::Bitcoin);
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        type_restore_pin(&mut home, "2468");
        enable_btcb2(&mut home);

        // Do not poll Connect tasks: the synchronous transition must close
        // the form before a network probe or limits request can finish.
        let _ = home.update(Message::View(ViewMessage::SelectNetwork(
            ChainId::BitcoinBlake2b,
        )));
        assert_eq!(home.network, ChainId::BitcoinBlake2b);
        assert!(!matches!(home.state, State::RecoveryInput));
        assert!(!home.local_restore);
        assert!(home.recovery_words.iter().all(|word| word.is_empty()));
        assert!(!home.create_cube_pin.is_complete());
        assert!(!home.create_cube_pin_confirm.is_complete());
        assert!(home.restore_hub);
        assert!(!home.can_start_phrase_restore());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_restore_write_failure_explains_the_retry_in_both_languages() {
        use coincube_ui::locale::{render_in, Language};
        for (language, expected) in [
            (
                Language::English,
                "The Cube wasn't saved. disk full. Try again.",
            ),
            (
                Language::Spanish,
                "El Cube no se guardó. disk full. Inténtalo de nuevo.",
            ),
        ] {
            let mut home = home();
            home.state = State::NoCube { create_cube: false };
            let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
            render_in(language, || {
                let _ = home.update(Message::CubeCreated(Err("disk full".into())));
            });
            assert_eq!(home.error.as_deref(), Some(expected));

            home.local_restore = false;
            let _ = home.update(Message::CubeCreated(Err("disk full".into())));
            assert_eq!(
                home.error.as_deref(),
                Some("Failed to create Cube: disk full")
            );
        }
    }

    /// A settings failure comes after the seed file and device secret are
    /// stored: the banner says so instead of claiming nothing was written,
    /// in both languages (Bugbot, medium).
    #[test]
    fn a_local_restore_settings_failure_says_the_seed_is_already_stored() {
        use coincube_ui::locale::{render_in, Language};
        for (language, expected) in [
            (
                Language::English,
                "The Cube wasn't saved. Permission denied. Its encrypted seed is already on \
                 this device, but the Cube isn't in this device's list. Try again.",
            ),
            (
                Language::Spanish,
                "El Cube no se guardó. Permission denied. Su semilla cifrada ya está en este \
                 dispositivo, pero el Cube no está en la lista de este dispositivo. \
                 Inténtalo de nuevo.",
            ),
        ] {
            let mut home = home();
            home.state = State::NoCube { create_cube: false };
            let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
            render_in(language, || {
                let error = local_restore_settings_failure("Permission denied");
                let _ = home.update(Message::CubeCreated(Err(error)));
            });
            assert_eq!(home.error.as_deref(), Some(expected));
            assert!(!expected.contains("Nothing was written"));
            assert!(home.showing_local_restore(), "kept for a retry");
        }
    }

    /// A Cube another window wrote after the form counted this network:
    /// submit reads the network again before the first write and refuses at
    /// the plan's limit, writing nothing.
    #[test]
    fn a_local_restore_rereads_the_count_before_writing() {
        let dir = tmp_datadir("phrase-stale-count");
        let mut home = launcher_on(&dir, ChainId::Signet);
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        assert_eq!(home.cube_usage(ChainId::Signet).0, Some(0));
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        type_restore_pin(&mut home, "1357");
        let limit = home.cube_limit();
        write_cubes(
            &dir,
            ChainId::Signet,
            (0..limit)
                .map(|n| CubeSettings::new(format!("Other window {n}"), ChainId::Signet))
                .collect(),
        );
        let before = datadir_snapshot(&dir);
        let task = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(drain(task).is_empty(), "no write is started");
        assert!(!home.creating_cube);
        assert!(home.pending_cube_id.is_none());
        assert_eq!(home.cube_usage(ChainId::Signet).0, Some(limit));
        assert!(
            home.error
                .as_deref()
                .unwrap_or_default()
                .starts_with("Cube limit reached."),
            "{:?}",
            home.error
        );
        assert_eq!(datadir_snapshot(&dir), before, "nothing was written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The phrase's Cube is on this device but owned by another Connect
    /// account, so the list hides it: still refused, nothing written, and
    /// no "Open it" to press.
    #[test]
    fn a_hidden_cube_with_the_phrase_is_refused_without_open_it() {
        let dir = tmp_datadir("phrase-hidden-match");
        let mut theirs = CubeSettings::new("Their Cube".to_string(), ChainId::Signet);
        theirs.master_signer_fingerprint = Some(local_restore_fingerprint());
        theirs.connect_owner = Some(settings::ConnectOwner {
            user_id: 99,
            email: "someone@example.com".to_string(),
        });
        write_cubes(&dir, ChainId::Signet, vec![theirs.clone()]);
        let mut home = launcher_on(&dir, ChainId::Signet);
        home.connect_account.user = Some(User {
            id: 7,
            email: "founder@example.com".to_string(),
            email_verified: Some(true),
            display_name: None,
        });
        home.account_tier = AccountTier::Estate;
        assert!(home.cube_hidden_from_account(&theirs));
        home.state = State::NoCube { create_cube: false };
        home.local_restore_ids = None;
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        assert!(home.showing_local_restore());
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        type_restore_pin(&mut home, "2468");
        let before = datadir_snapshot(&dir);
        let task = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(drain(task).is_empty(), "no write is started");
        assert!(!home.creating_cube);
        assert_eq!(
            home.restore_existing.as_deref(),
            Some(&(theirs.id.clone(), "Their Cube".to_string(), false))
        );
        assert_eq!(datadir_snapshot(&dir), before, "nothing was written");
        let shown = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(restore_frame::rendered_labels(home.create_journey_frame()));
        assert!(
            shown
                .iter()
                .any(|l| l == "\"Their Cube\" is already on this device."),
            "{:?}",
            shown
        );
        // Neither "Open it" nor "Restore Cube": nothing here can be opened
        // or restored, and no control says otherwise.
        assert!(!shown.iter().any(|l| l == "Restore Cube"), "{:?}", shown);
        assert!(!shown.iter().any(|l| l == "Open it"), "{:?}", shown);
        let _ = home.update(Message::View(ViewMessage::OpenCubeAlreadyHere(
            theirs.id.clone(),
        )));
        assert!(home.showing_local_restore(), "a hidden Cube is not opened");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn assert_local_restore_layout(
        home: &Home,
        name: &str,
        appearance: &str,
        palette: theme::Theme,
        language: coincube_ui::locale::Language,
    ) {
        use crate::app::view::shared::landing::capture;
        use coincube_ui::locale::{render_in, Language};
        const SIZE: (u32, u32) = (1024, 768);
        let width = SIZE.0 as f32;
        let scenario = format!("local-restore-{}-{}-{:?}", name, appearance, language);
        let shown = capture::inspect_filled(
            &scenario,
            render_in(language, || home.create_journey_frame()),
            SIZE,
            appearance,
            palette,
            SIZE,
        );
        assert!(!shown.text.is_empty(), "{}", scenario);
        // The checksum message wraps at the form's width; its
        // box grows to hold both lines instead of clipping them
        // under the field below.
        if name == "bad-checksum" {
            let message = shown
                .text
                .iter()
                .find(|(text, _)| {
                    text.starts_with("These 12 words") || text.starts_with("Estas 12")
                })
                .map(|(_, bounds)| *bounds)
                .expect("the checksum message is shown");
            assert!(message.height > 30.0, "{}: {:?}", scenario, message);
        }
        for (text, bounds) in &shown.text {
            assert!(
                bounds.x >= 0.0 && bounds.x + bounds.width <= width,
                "{}: {:?} at {:?} leaves the window",
                scenario,
                text,
                bounds
            );
        }
        for (i, (a, ra)) in shown.text.iter().enumerate() {
            for (b, rb) in shown.text.iter().skip(i + 1) {
                let overlap_x = ra.x.max(rb.x) < (ra.x + ra.width).min(rb.x + rb.width) - 1.0;
                let overlap_y = ra.y.max(rb.y) < (ra.y + ra.height).min(rb.y + rb.height) - 1.0;
                assert!(
                    !(overlap_x && overlap_y),
                    "{}: {:?} at {:?} overlaps {:?} at {:?}",
                    scenario,
                    a,
                    ra,
                    b,
                    rb
                );
            }
        }
        if language == Language::Spanish {
            // Check the step's own rail, body and footer in Spanish (the
            // Launcher's shared restore_nav stays untouched by this change).
            let step = render_in(language, || {
                let active = match home.recovery_step {
                    RecoveryStep::Phrase => 0,
                    RecoveryStep::Secure => 1,
                };
                let (body, footer) = match home.recovery_step {
                    RecoveryStep::Phrase => (
                        home.recovery_phrase_step_view(),
                        home.recovery_phrase_step_footer(),
                    ),
                    RecoveryStep::Secure => (
                        home.recovery_secure_step_view(),
                        home.recovery_secure_step_footer(),
                    ),
                };
                restore_frame::region(
                    Some(restore_frame::step_rail(
                        &["Recovery phrase", "Secure Cube"],
                        active,
                    )),
                    scrollable(Container::new(body).padding(28).center_x(Length::Fill))
                        .height(Length::Fill)
                        .into(),
                    Some(footer),
                )
            });
            let step_shown =
                capture::inspect_filled(&scenario, step, SIZE, appearance, palette, SIZE);
            step_shown.assert_spanish(&scenario);
            if name == "secure-step" {
                assert!(
                    step_shown
                        .text
                        .iter()
                        .any(|(label, _)| label == "Los PIN coinciden"),
                    "{}: expected Spanish PIN match label in {:?}",
                    scenario,
                    step_shown.text
                );
            }
        }
    }

    /// The form at 1024x768, in English and Spanish, dark and light: every
    /// line inside the window's width, no two lines on top of each other,
    /// and no English on the Spanish form. Covers the empty form, a bad
    /// checksum (the longest inline message), the write in progress, a
    /// failed write, the Cube already here and the plan's limit.
    #[test]
    fn the_local_restore_form_fits_in_both_languages_and_themes() {
        use coincube_ui::locale::{render_in, Language};
        let swapped = "legal winner thank year wave sausage worth useful winner legal thank yellow";
        let open = |home: &mut Home| {
            home.state = State::NoCube { create_cube: false };
            home.network = ChainId::Bitcoin;
            let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
            assert!(home.showing_local_restore());
        };
        // Built under the language it is shown in: the form keeps each
        // message in the language it was raised in.
        let build = || {
            let mut scenes: Vec<(&str, Home)> = Vec::new();
            let mut empty = home();
            open(&mut empty);
            scenes.push(("empty", empty));
            let mut bad = home();
            open(&mut bad);
            type_phrase(&mut bad, swapped);
            type_restore_pin(&mut bad, "1234");
            let _ = bad.update(Message::View(ViewMessage::SubmitRecovery));
            assert!(bad.restore_phrase_error.is_some());
            scenes.push(("bad-checksum", bad));
            let mut creating = home();
            open(&mut creating);
            type_phrase(&mut creating, LOCAL_RESTORE_PHRASE);
            creating.recovery_step = RecoveryStep::Secure;
            creating.creating_cube = true;
            scenes.push(("creating", creating));
            let mut secure = home();
            open(&mut secure);
            type_phrase(&mut secure, LOCAL_RESTORE_PHRASE);
            secure.recovery_step = RecoveryStep::Secure;
            type_restore_pin(&mut secure, "1234");
            scenes.push(("secure-step", secure));
            let mut failed = home();
            open(&mut failed);
            type_phrase(&mut failed, LOCAL_RESTORE_PHRASE);
            failed.recovery_step = RecoveryStep::Secure;
            let _ = failed.update(Message::CubeCreated(Err(local_restore_settings_failure(
                "Permission denied (os error 13)",
            ))));
            assert!(failed.error.is_some());
            scenes.push(("write-failed", failed));
            let mut here = home();
            open(&mut here);
            type_phrase(&mut here, LOCAL_RESTORE_PHRASE);
            here.restore_existing = Some(Box::new((
                "cube-id".to_string(),
                "A Cube with a rather long name".to_string(),
                true,
            )));
            scenes.push(("already-here", here));
            let mut full = home();
            open(&mut full);
            full.error = Some(full.cube_limit_error());
            scenes.push(("plan-limit", full));
            scenes
        };
        for language in [Language::English, Language::Spanish] {
            for (name, mut home) in render_in(language, build) {
                for (appearance, palette, mode) in [
                    (
                        "dark",
                        theme::Theme::dark(),
                        coincube_ui::theme::palette::ThemeMode::Dark,
                    ),
                    (
                        "light",
                        theme::Theme::light(),
                        coincube_ui::theme::palette::ThemeMode::Light,
                    ),
                ] {
                    home.theme_mode = mode;
                    assert_local_restore_layout(&home, name, appearance, palette, language);
                }
            }
        }
    }

    /// Two PINs that differ say so in the app's words; an unfinished PIN
    /// still asks for one. A raw error detail reads as its own sentence.
    #[test]
    fn local_restore_footer_and_error_details_read_as_sentences() {
        use std::convert::TryInto;
        let words: [zeroize::Zeroizing<String>; 12] = LOCAL_RESTORE_PHRASE
            .split_whitespace()
            .map(|word| zeroize::Zeroizing::new(word.to_string()))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let name = coincube_ui::component::form::Value {
            value: "Restored Cube".to_string(),
            warning: None,
            valid: true,
        };
        let pin = |digits: &str| {
            let mut input = pin_input::PinInput::new();
            for (index, digit) in digits.chars().enumerate() {
                let _ = input.update(pin_input::Message::DigitChanged(index, digit.to_string()));
            }
            input
        };
        assert_eq!(
            local_restore_blocker(&words, &name, &pin("1234"), &pin("1243")).as_deref(),
            Some("PINs do not match.")
        );
        assert_eq!(
            local_restore_blocker(&words, &name, &pin("12"), &pin("")).as_deref(),
            Some("Set a 4-digit PIN")
        );
        assert_eq!(
            local_restore_blocker(&words, &name, &pin("1234"), &pin("1234")),
            None
        );
        assert_eq!(as_sentence("disk full"), "disk full.");
        assert_eq!(as_sentence("No space left."), "No space left.");
        assert_eq!(as_sentence("Is it? "), "Is it?");
    }

    /// The path list puts the recovery phrase after both Recovery Kit paths,
    /// as the Overview puts it under Advanced restore.
    #[test]
    fn the_path_list_puts_the_phrase_after_both_recovery_kit_paths() {
        use crate::app::view::shared::landing::capture;
        // Signed in, so every path can be pressed and is focusable.
        let mut home = signed_in_home();
        home.account_tier = AccountTier::Estate;
        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        let shown = capture::inspect_full_window(
            "restore-path-list",
            home.create_journey_frame(),
            (1024, 768),
            "dark",
            theme::Theme::dark(),
        );
        let y = |id: &'static str| {
            shown
                .focus
                .iter()
                .find(|(focus, _)| *focus == Id::new(id))
                .map(|(_, bounds)| bounds.y)
                .unwrap_or_else(|| panic!("{} not in the path list", id))
        };
        let phrase = y(RESTORE_PHRASE_ID);
        assert!(phrase > y(RESTORE_KIT_ID));
        assert!(phrase > y(RESTORE_KIT_FILE_ID));
        assert!(phrase > y(RESTORE_IMPORT_ID));
    }

    /// While the inline line shows a refused phrase or the Cube already
    /// here, the footer says so instead of reading as ready, in both
    /// languages; a changed word brings back the ready line.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_footer_names_an_inline_refusal_instead_of_reading_as_ready() {
        use coincube_ui::locale::{render_in, Language};
        let swapped = "legal winner thank year wave sausage worth useful winner legal thank yellow";
        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        home.network = ChainId::Bitcoin;
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        type_phrase(&mut home, swapped);
        type_restore_pin(&mut home, "1234");
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(home.restore_phrase_error.is_some());
        // The PIN is entered again with the words unchanged: Restore Cube
        // can be pressed (a retry), but the footer is not "ready".
        type_restore_pin(&mut home, "1234");
        async fn labels(home: &Home, language: Language) -> Vec<String> {
            let view = render_in(language, || home.create_journey_frame());
            restore_frame::rendered_labels(view).await
        }
        let shown = labels(&home, Language::English).await;
        assert!(
            shown
                .iter()
                .any(|l| l == "Restores on Bitcoin mainnet · Check the words above"),
            "{:?}",
            shown
        );
        assert!(
            !shown.iter().any(|l| l == "Restores on Bitcoin mainnet"),
            "{:?}",
            shown
        );
        let shown = labels(&home, Language::Spanish).await;
        assert!(
            shown
                .iter()
                .any(|l| l
                    == "Se restaura en Red principal de Bitcoin · Revisa las palabras de arriba"),
            "{:?}",
            shown
        );

        home.restore_phrase_error = None;
        home.restore_existing = Some(Box::new((
            "cube-id".to_string(),
            "Family Cube".to_string(),
            true,
        )));
        let shown = labels(&home, Language::English).await;
        assert!(
            shown
                .iter()
                .any(|l| l == "Restores on Bitcoin mainnet · Already on this device"),
            "{:?}",
            shown
        );
        assert!(!shown.iter().any(|l| l == "Restore Cube"), "{:?}", shown);
        let shown = labels(&home, Language::Spanish).await;
        assert!(
            shown
                .iter()
                .any(|l| l
                    == "Se restaura en Red principal de Bitcoin · Ya está en este dispositivo"),
            "{:?}",
            shown
        );

        // A changed word clears both: the ready line is back.
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        let shown = labels(&home, Language::English).await;
        assert!(
            shown.iter().any(|l| l == "Restores on Bitcoin mainnet"),
            "{:?}",
            shown
        );
    }

    /// Writes `cubes` as `chain`'s settings file under `dir`.
    fn write_cubes(dir: &std::path::Path, chain: ChainId, cubes: Vec<CubeSettings>) {
        let network_dir = CoincubeDirectory::new(dir.to_path_buf()).network_directory(chain);
        std::fs::create_dir_all(network_dir.path()).unwrap();
        std::fs::write(
            network_dir.path().join(settings::SETTINGS_FILE_NAME),
            serde_json::to_vec(&settings::Settings {
                cubes,
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
    }

    /// The fixed phrase's master fingerprint.
    fn local_restore_fingerprint() -> coincube_core::miniscript::bitcoin::bip32::Fingerprint {
        let mnemonic =
            bip39::Mnemonic::parse_in(bip39::Language::English, LOCAL_RESTORE_PHRASE).unwrap();
        MasterSigner::from_mnemonic(Network::Signet, mnemonic)
            .unwrap()
            .fingerprint(&coincube_core::miniscript::bitcoin::secp256k1::Secp256k1::new())
    }

    /// A signed-out Home on `dir`, Developer mode on, showing `chain`'s
    /// checked list as the probe reads it from disk.
    fn launcher_on(dir: &std::path::Path, chain: ChainId) -> Home {
        let mut home = Home::new(
            CoincubeDirectory::new(dir.to_path_buf()),
            Some(Network::Bitcoin),
        )
        .0;
        GlobalSettings::update_developer_mode(&GlobalSettings::path(&home.datadir_path), true)
            .unwrap();
        let _ = drain(home.reload_global_settings());
        for result in drain(home.update(Message::View(ViewMessage::SelectNetwork(chain)))) {
            let _ = drain(home.update(result));
        }
        assert_eq!(home.network, chain);
        home
    }

    /// Retargeting the open form to a full network: until that network is
    /// read, the plan's limit is not checked against an empty count, so
    /// nothing is written; once read, the full plan refuses (Bugbot, high).
    #[test]
    fn a_retargeted_local_restore_checks_the_limit_on_a_known_count() {
        let dir = tmp_datadir("phrase-retarget-limit");
        let mut home = launcher_on(&dir, ChainId::Signet);
        assert!(matches!(home.state, State::NoCube { .. }));
        let limit = home.cube_limit();
        write_cubes(
            &dir,
            ChainId::Testnet4,
            (0..limit)
                .map(|n| CubeSettings::new(format!("Full {n}"), ChainId::Testnet4))
                .collect(),
        );
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        type_restore_pin(&mut home, "1357");

        // The header retargets the form; its probe has not answered yet.
        let probe = home.update(Message::View(ViewMessage::SelectNetwork(ChainId::Testnet4)));
        assert!(home.showing_local_restore(), "the form follows the header");
        assert_eq!(
            home.cube_usage(ChainId::Testnet4).0,
            None,
            "not counted yet"
        );
        let refused = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(!home.creating_cube, "an unknown count is not read as zero");
        assert!(home.pending_cube_id.is_none());
        assert_eq!(
            home.error.as_deref(),
            Some(
                "This device's Cubes on Bitcoin Testnet4 are still being counted. Try again in \
                 a moment."
            )
        );

        // The probes answer: the network is full, so the press is refused.
        for result in drain(probe).into_iter().chain(drain(refused)) {
            let _ = drain(home.update(result));
        }
        // After the probes, which record the network's node settings.
        let before = datadir_snapshot(&dir);
        assert!(home.showing_local_restore());
        assert_eq!(home.cube_usage(ChainId::Testnet4).0, Some(limit));
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(!home.creating_cube);
        assert!(home.pending_cube_id.is_none());
        assert!(
            home.error
                .as_deref()
                .unwrap_or_default()
                .starts_with("Cube limit reached."),
            "{:?}",
            home.error
        );
        assert_eq!(datadir_snapshot(&dir), before, "nothing was written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Connect Cube another window restored after the Launcher read its
    /// Connect list is on disk now and still in that list. Submit counts it
    /// once, so a plan with room is not refused; a Cube still only on
    /// Connect keeps counting (Bugbot, medium).
    #[test]
    fn a_local_restore_counts_a_connect_cube_now_on_disk_once() {
        let dir = tmp_datadir("phrase-remote-now-local");
        let mut home = launcher_on(&dir, ChainId::Signet);
        assert!(matches!(home.state, State::NoCube { .. }));
        home.server_cube_limit = Some(2);
        // Read before the other window wrote it: Connect-only then.
        home.remote_cubes = vec![remote_cube(
            "restored-elsewhere",
            "Elsewhere",
            Network::Signet,
        )];
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        assert!(home.showing_local_restore());
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        type_restore_pin(&mut home, "1357");
        assert_eq!(home.cube_usage(ChainId::Signet), (Some(0), 1));

        // The other window restores it here.
        write_cubes(
            &dir,
            ChainId::Signet,
            vec![CubeSettings::new_with_raw_id(
                "restored-elsewhere".to_string(),
                "Elsewhere".to_string(),
                ChainId::Signet,
            )],
        );
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(home.error.is_none(), "{:?}", home.error);
        assert!(home.creating_cube, "one Cube of two: there is room");
        assert_eq!(home.cube_usage(ChainId::Signet), (Some(1), 0));
        assert_eq!(home.remote_cubes[0].uuid, "restored-elsewhere");

        // The other window deletes its copy before the next catalog fetch.
        write_cubes(&dir, ChainId::Signet, vec![]);
        home.creating_cube = false;
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert_eq!(home.cube_usage(ChainId::Signet), (Some(0), 1));
        assert_eq!(home.remote_cubes[0].uuid, "restored-elsewhere");
        let _ = std::fs::remove_dir_all(&dir);

        // A Cube still only on Connect counts with the one on disk.
        let dir = tmp_datadir("phrase-remote-still-remote");
        let mut home = launcher_on(&dir, ChainId::Signet);
        home.server_cube_limit = Some(2);
        home.remote_cubes = vec![remote_cube("connect-only", "Remote", Network::Signet)];
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        type_restore_pin(&mut home, "1357");
        write_cubes(
            &dir,
            ChainId::Signet,
            vec![CubeSettings::new("Here".to_string(), ChainId::Signet)],
        );
        let before = datadir_snapshot(&dir);
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(!home.creating_cube);
        assert!(
            home.error
                .as_deref()
                .unwrap_or_default()
                .starts_with("Cube limit reached."),
            "{:?}",
            home.error
        );
        assert_eq!(home.remote_cubes.len(), 1);
        assert_eq!(datadir_snapshot(&dir), before, "nothing was written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The phrase's seed already on this network: the form names that Cube
    /// in the kit file restore's words, writes nothing, and opens it. A Cube
    /// with no fingerprint, or the seed on another network, does not stop
    /// the restore.
    #[test]
    fn a_phrase_already_on_this_device_is_not_restored_twice() {
        let fingerprint = local_restore_fingerprint();
        let dir = tmp_datadir("phrase-already-here");
        let mut family = CubeSettings::new("Family Cube".to_string(), ChainId::Signet);
        family.master_signer_fingerprint = Some(fingerprint);
        let unrecorded = CubeSettings::new("Old Cube".to_string(), ChainId::Signet);
        write_cubes(&dir, ChainId::Signet, vec![unrecorded, family.clone()]);
        let mut elsewhere = CubeSettings::new("Elsewhere".to_string(), ChainId::Testnet4);
        elsewhere.master_signer_fingerprint = Some(fingerprint);
        write_cubes(&dir, ChainId::Testnet4, vec![elsewhere]);

        let mut home = launcher_on(&dir, ChainId::Signet);
        home.account_tier = AccountTier::Estate;
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        assert!(home.showing_local_restore());
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        type_restore_pin(&mut home, "2468");
        let before = datadir_snapshot(&dir);
        let task = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(drain(task).is_empty(), "no write is started");
        assert!(!home.creating_cube);
        assert!(home.pending_cube_id.is_none());
        assert_eq!(
            home.restore_existing.as_deref(),
            Some(&(family.id.clone(), "Family Cube".to_string(), true))
        );
        assert_eq!(datadir_snapshot(&dir), before, "nothing was written");
        // `drain` runs its own runtime, so this test is not async.
        let shown = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(restore_frame::rendered_labels(home.create_journey_frame()));
        for label in ["\"Family Cube\" is already on this device.", "Open it"] {
            assert!(shown.iter().any(|l| l == label), "{:?}", shown);
        }
        // "Open it" is the one primary action: no "Continue" or "Restore Cube" to press.
        assert!(!shown.iter().any(|l| l == "Continue"), "{:?}", shown);
        assert!(!shown.iter().any(|l| l == "Restore Cube"), "{:?}", shown);

        // A changed word is another phrase: the note goes, and "Continue"
        // is back.
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        assert!(home.restore_existing.is_none());
        let shown = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(restore_frame::rendered_labels(home.create_journey_frame()));
        assert!(shown.iter().any(|l| l == "Continue"), "{:?}", shown);
        assert!(!shown.iter().any(|l| l == "Open it"), "{:?}", shown);
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(home.restore_existing.is_some());

        // Open it: the form closes and zeroes, and the Cube opens once listed.
        let _ = home.update(Message::View(ViewMessage::OpenCubeAlreadyHere(
            "another".to_string(),
        )));
        assert!(home.showing_local_restore(), "only the Cube it found");
        let reload = home.update(Message::View(ViewMessage::OpenCubeAlreadyHere(
            family.id.clone(),
        )));
        assert!(!home.local_restore);
        assert!(home.restore_existing.is_none());
        assert!(home.recovery_words.iter().all(|word| word.is_empty()));
        assert_eq!(home.queued_after_installer().0, Some(family.id.as_str()));
        assert!(!drain(reload).is_empty(), "the list is read again");
        assert_eq!(datadir_snapshot(&dir), before, "still nothing written");

        // Without a recorded fingerprint there is nothing to match: the
        // restore goes ahead (its write needs a keystore; only its start is
        // checked here).
        write_cubes(
            &dir,
            ChainId::Signet,
            vec![CubeSettings::new("Old Cube".to_string(), ChainId::Signet)],
        );
        let mut home = launcher_on(&dir, ChainId::Signet);
        home.account_tier = AccountTier::Estate;
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        type_restore_pin(&mut home, "2468");
        let task = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(home.restore_existing.is_none());
        assert!(home.creating_cube, "the write starts");
        for message in drain(task) {
            if let Message::CubeCreated(Ok(cube)) = message {
                let _ = unlock::device_secret::delete(&cube.id);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn local_restore_shows_the_filled_word_count_in_both_languages() {
        use coincube_ui::locale::{render_in, Language};
        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        for (phrase, english, spanish) in [
            ("", "0 of 12", "0 de 12"),
            ("legal winner thank year wave sausage", "6 of 12", "6 de 12"),
            (LOCAL_RESTORE_PHRASE, "12 of 12", "12 de 12"),
        ] {
            type_phrase(&mut home, phrase);
            for (language, expected) in [(Language::English, english), (Language::Spanish, spanish)]
            {
                let view = render_in(language, || home.create_journey_frame());
                let labels = restore_frame::rendered_labels(view).await;
                assert!(labels.iter().any(|label| label == expected), "{:?}", labels);
            }
        }
    }

    #[test]
    fn local_restore_locks_name_and_both_pins_until_the_write_finishes() {
        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        type_phrase(&mut home, LOCAL_RESTORE_PHRASE);
        type_restore_pin(&mut home, "2468");
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(home.creating_cube);

        let _ = home.update(Message::View(ViewMessage::CubeNameEdited("Changed".into())));
        type_restore_pin(&mut home, "1357");
        assert_eq!(home.create_cube_name.value, "Restored Cube");
        assert_eq!(home.create_cube_pin.value().as_str(), "2468");
        assert_eq!(home.create_cube_pin_confirm.value().as_str(), "2468");

        let _ = home.update(Message::CubeCreated(Err("disk full".into())));
        let _ = home.update(Message::View(ViewMessage::CubeNameEdited("Changed".into())));
        type_restore_pin(&mut home, "1357");
        assert_eq!(home.create_cube_name.value, "Changed");
        assert_eq!(home.create_cube_pin.value().as_str(), "1357");
        assert_eq!(home.create_cube_pin_confirm.value().as_str(), "1357");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn local_restore_rendered_name_and_pin_fields_ignore_typing_while_saving() {
        use iced::advanced::{
            layout, mouse,
            renderer::Headless,
            widget::{Operation, Tree},
            Layout, Shell,
        };
        use iced::keyboard::{self, key};

        struct FocusField(usize);
        impl Operation for FocusField {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
            fn focusable(
                &mut self,
                _: Option<&Id>,
                _: iced::Rectangle,
                state: &mut dyn iced::advanced::widget::operation::Focusable,
            ) {
                if self.0 == 0 {
                    state.focus();
                } else {
                    state.unfocus();
                }
                self.0 = self.0.wrapping_sub(1);
            }
        }

        let renderer = <iced::Renderer as Headless>::new(
            coincube_ui::font::REGULAR,
            iced::Pixels(14.0),
            Some("tiny-skia"),
        )
        .await
        .expect("software renderer");
        let mut home = home();
        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        home.recovery_step = RecoveryStep::Secure;
        for creating in [false, true] {
            home.creating_cube = creating;
            // On Step 2 ("Secure this Cube"): name, first PIN digit, first confirm digit.
            for field in [0, 1, 5] {
                let mut view = home.recovery_secure_step_view();
                let mut tree = Tree::new(view.as_widget());
                let size = iced::Size::new(1440.0, 1400.0);
                let node = view.as_widget_mut().layout(
                    &mut tree,
                    &renderer,
                    &layout::Limits::new(iced::Size::ZERO, size),
                );
                view.as_widget_mut().operate(
                    &mut tree,
                    Layout::new(&node),
                    &renderer,
                    &mut FocusField(field),
                );
                let key = keyboard::Key::Character("7".into());
                let event = iced::Event::Keyboard(keyboard::Event::KeyPressed {
                    key: key.clone(),
                    modified_key: key,
                    physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
                    location: keyboard::Location::Standard,
                    modifiers: keyboard::Modifiers::empty(),
                    text: Some("7".into()),
                    repeat: false,
                });
                let mut messages = Vec::new();
                view.as_widget_mut().update(
                    &mut tree,
                    &event,
                    Layout::new(&node),
                    mouse::Cursor::Unavailable,
                    &renderer,
                    &mut iced::advanced::clipboard::Null,
                    &mut Shell::new(&mut messages),
                    &iced::Rectangle::with_size(size),
                );
                if creating {
                    assert!(messages.is_empty(), "field {}: {:?}", field, messages);
                } else {
                    assert!(
                        matches!(
                            (field, messages.as_slice()),
                            (0, [ViewMessage::CubeNameEdited(_)])
                                | (
                                    1,
                                    [ViewMessage::PinInput(pin_input::Message::DigitChanged(
                                        0,
                                        _
                                    ))]
                                )
                                | (
                                    5,
                                    [ViewMessage::PinConfirmInput(
                                        pin_input::Message::DigitChanged(0, _)
                                    )]
                                )
                        ),
                        "field {}: {:?}",
                        field,
                        messages
                    );
                }
            }
        }
    }

    /// The bypass completes creation and leaves the evidence support needs.
    #[test]
    #[cfg_attr(
        target_os = "macos",
        ignore = "needs a code-signed binary (data-protection keychain returns -34018 unsigned)"
    )]
    fn the_bypass_path_completes_and_records_the_bypass() {
        let dir = tmp_datadir("bypass");
        let mut home = home_with_datadir(&dir);
        let _ = drain(start_creation(&mut home, "Skipped", "4321"));
        go_to_hub(&mut home);

        let _ = home.update(Message::View(ViewMessage::CreationBackupBypassRequested));
        assert_eq!(
            step(&home),
            CreationBackupStep::Bypass {
                acknowledged: false
            }
        );

        // Confirming without acknowledging must do nothing at all.
        let out = drain(home.update(Message::View(ViewMessage::CreationBackupBypassConfirmed)));
        assert!(
            out.is_empty(),
            "an unacknowledged bypass must not create a Cube, got {:?}",
            out
        );
        assert!(cubes_on_disk(&dir).is_empty());

        let _ = home.update(Message::View(ViewMessage::CreationBackupAcknowledgeBypass(
            true,
        )));
        let out = drain(home.update(Message::View(ViewMessage::CreationBackupBypassConfirmed)));
        let [Message::CubeCreated(result)] = out.as_slice() else {
            panic!("expected exactly one CubeCreated, got {:?}", out);
        };
        result
            .as_ref()
            .unwrap_or_else(|e| panic!("bypassed creation failed: {}", e));

        let on_disk = cubes_on_disk(&dir);
        assert_eq!(
            on_disk.len(),
            1,
            "expected exactly one Cube, got {:?}",
            on_disk
        );
        let cube = &on_disk[0];
        assert!(
            !cube.backed_up,
            "a bypass is not a backup and must not be recorded as one"
        );
        let bypass = cube
            .creation_backup_bypass
            .as_ref()
            .expect("the bypass must be persisted so support can identify these Cubes");
        assert_eq!(
            bypass.acknowledged,
            creation_gate::BYPASS_ACKNOWLEDGEMENT,
            "the acknowledgement must be stored verbatim"
        );
        assert!(bypass.at > 0, "the bypass must be timestamped");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Walking away mid-backup must leave nothing behind — not a settings
    /// entry, not a seed file, not a keystore item.
    ///
    /// This is why nothing is written until the step resolves. Needs no
    /// keychain precisely because the abandoned path never reaches one.
    #[test]
    fn abandoning_the_backup_step_leaves_no_half_created_cube() {
        let dir = tmp_datadir("abandon");
        let mut home = home_with_datadir(&dir);
        enter_backup_step(&mut home, "Abandoned", "1111");
        go_to_hub(&mut home);

        // Get as deep as the flow allows before walking away: choice → intro →
        // phrase → verification.
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        let _ = home.update(backup(BackupWalletMessage::ToggleBackupIntroCheck));
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        assert!(matches!(
            home.state,
            State::CreationBackup(CreationBackupStep::Verification { .. })
        ));

        let out = drain(home.update(Message::View(ViewMessage::CancelCreationBackup)));
        assert!(
            out.is_empty(),
            "abandoning must not create a Cube: {:?}",
            out
        );

        assert!(
            cubes_on_disk(&dir).is_empty(),
            "an abandoned creation must leave no Cube in settings.json"
        );
        assert!(
            home.creation_backup_words.is_none(),
            "an abandoned creation must scrub the seed phrase"
        );
        assert!(!home.creating_cube);
        assert!(
            matches!(
                home.state,
                State::Cubes {
                    create_cube: true,
                    ..
                }
            ),
            "abandoning returns to the create form, got {:?}",
            home.state
        );

        // Nothing at all was written under the datadir — no seed file, no
        // network directory, no marker.
        let stray: Vec<_> = walk_files(&dir);
        assert!(
            stray.is_empty(),
            "an abandoned creation left files behind: {:?}",
            stray
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Cancelling a *second* Cube's creation must not look like the first one
    /// was deleted.
    ///
    /// The backup step owns the whole `State`, and rebuilding `State::Cubes`
    /// with an empty vector on the way out emptied the list on screen and made
    /// `total_cube_count` read zero — the count the per-network Cube limit is
    /// enforced against — until something else triggered a reload.
    #[test]
    fn cancelling_the_backup_step_puts_the_existing_cubes_back() {
        let dir = tmp_datadir("cancel-keeps-cubes");
        let mut home = home_with_datadir(&dir);
        let existing = cube("already-here", "First", home.network.bitcoin_network());
        home.state = State::Cubes {
            cubes: vec![existing.clone()],
            create_cube: true,
            source: crate::chain::ChainId::Bitcoin,
        };

        enter_backup_step(&mut home, "Second", "1111");
        assert!(matches!(home.state, State::CreationBackup(_)));

        let _ = home.update(Message::View(ViewMessage::CancelCreationBackup));

        let State::Cubes {
            cubes, create_cube, ..
        } = &home.state
        else {
            panic!(
                "cancelling must return to the Cube list, got {:?}",
                home.state
            );
        };
        assert!(create_cube, "cancelling returns to the create form");
        assert_eq!(
            cubes.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
            vec![existing.id.as_str()],
            "the Cube the user already had vanished from the list"
        );
        assert_eq!(
            home.total_cube_count(),
            1,
            "the Cube limit would be computed against a list that lost a Cube"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn walk_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(walk_files(&path));
            } else {
                out.push(path);
            }
        }
        out
    }

    /// The same walk as the strict test above, asserting the invariant that
    /// holds on **every** platform: what is on disk agrees with what
    /// `CubeCreated` reported, and a creation that failed leaves nothing.
    ///
    /// This is the locally-runnable half of the end-to-end coverage. It enters
    /// the wizard through [`enter_backup_step`] so the state machine and the
    /// real async write are exercised even where the keystore refuses; the
    /// write itself then fails there, and the `Err` arm asserts the refusal is
    /// clean — which is the property that actually protects the user. The
    /// strict version above starts from the create form and asserts the
    /// success branch unconditionally.
    #[test]
    fn what_lands_on_disk_always_agrees_with_the_creation_result() {
        let dir = tmp_datadir("agrees");
        let mut home = home_with_datadir(&dir);
        enter_backup_step(&mut home, "Consistent", "5555");

        let words = shown_words(&home);
        let out = drain(walk_backup_to_verified(&mut home));
        let [Message::CubeCreated(result)] = out.as_slice() else {
            panic!(
                "verification must produce exactly one CubeCreated, got {:?}",
                out
            );
        };

        let _ = home.update(Message::CubeCreated(result.clone()));
        assert!(
            home.creation_backup_words.is_none(),
            "the seed must be scrubbed whichever way creation went"
        );

        match result {
            Ok(cube) => {
                let on_disk = cubes_on_disk(&dir);
                assert_eq!(on_disk.len(), 1, "expected one Cube, got {:?}", on_disk);
                assert_eq!(on_disk[0].id, cube.id);
                assert!(
                    on_disk[0].backed_up,
                    "a completed verification must be recorded as a backup"
                );
                assert!(
                    on_disk[0].creation_backup_required,
                    "the gate is armed for Cubes created under it"
                );
                match unlock::unlock_blocking(&unlock::CubeLocation::new(&dir, &on_disk[0]), "5555")
                {
                    Ok(unlock::PinOutcome::Unlock(signer)) => {
                        assert_eq!(signer.words(), words)
                    }
                    other => panic!("a freshly created Cube did not unlock: {:?}", other),
                }
            }
            Err(e) => {
                // The refusal path. Nothing may be left behind — that is the
                // whole reason the writes happen after the backup step.
                assert!(
                    cubes_on_disk(&dir).is_empty(),
                    "a failed creation left a Cube in settings.json ({})",
                    e
                );
                assert!(
                    matches!(
                        home.state,
                        State::Cubes {
                            create_cube: true,
                            ..
                        }
                    ),
                    "a failed creation must return to the create form, got {:?}",
                    home.state
                );
                assert!(
                    home.error
                        .as_deref()
                        .is_some_and(|m| m.contains(e.as_str())),
                    "a failed creation must surface the reason; error was {:?}",
                    home.error
                );
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Restore is not creation: recovering a Cube from a phrase the user
    /// already holds must not send them through a backup step for it.
    #[test]
    fn restoring_from_a_recovery_phrase_is_not_gated_by_the_backup_step() {
        let dir = tmp_datadir("restore");
        let mut home = home_with_datadir(&dir);
        home.create_cube_name = coincube_ui::component::form::Value {
            value: "Restored".to_string(),
            ..Default::default()
        };
        type_pin(&mut home.create_cube_pin, "2468");
        type_pin(&mut home.create_cube_pin_confirm, "2468");

        // A real BIP39 phrase, entered word by word as the recovery grid does.
        let mnemonic = "abandon abandon abandon abandon abandon abandon \
                        abandon abandon abandon abandon abandon about";
        for (i, word) in mnemonic.split_whitespace().enumerate() {
            let _ = home.update(Message::View(ViewMessage::RecoveryWordInput {
                index: i,
                word: word.to_string(),
            }));
        }
        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));

        assert!(
            home.creating_cube,
            "the phrase must have been accepted — otherwise this test proves nothing"
        );
        assert!(
            !matches!(home.state, State::CreationBackup(_)),
            "restore must go straight to creation, not through the backup step; state was {:?}",
            home.state
        );
        assert!(
            home.creation_backup_words.is_none(),
            "restore must not stage a seed phrase for backup"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A phrase restore is a creation: the account signed in while it runs
    /// owns the restored Cube, a restore made signed out leaves it ownerless,
    /// and a ghost's Cube never goes to an account other than the one that
    /// listed it. (The write itself needs the macOS data-protection keychain,
    /// which unsigned test builds lack, so the owner choice is tested here.)
    #[test]
    fn a_phrase_restore_is_owned_by_the_account_signed_in_at_restore() {
        let dir = tmp_datadir("restore-owner");
        let mut home = signed_in_home_with_datadir(&dir);
        assert_eq!(home.restoring_account().map(|o| o.user_id), Some(7));
        home.ghost_claim = Some(("ghost".to_string(), Some(7)));
        assert_eq!(home.restoring_account().map(|o| o.user_id), Some(7));
        home.ghost_claim = Some(("ghost".to_string(), Some(8)));
        assert_eq!(home.restoring_account(), None);
        let signed_out = home_with_datadir(&dir);
        assert_eq!(signed_out.restoring_account(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The verification challenge is real: wrong words do not pass, and a
    /// failed attempt neither creates a Cube nor loses the seed.
    #[test]
    fn wrong_verification_words_do_not_create_a_cube() {
        let dir = tmp_datadir("wrong-words");
        let mut home = home_with_datadir(&dir);
        enter_backup_step(&mut home, "Typo", "9876");
        go_to_hub(&mut home);

        let _ = home.update(backup(BackupWalletMessage::NextStep));
        let _ = home.update(backup(BackupWalletMessage::ToggleBackupIntroCheck));
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        let State::CreationBackup(CreationBackupStep::Verification { word_indices, .. }) =
            home.state.clone()
        else {
            panic!("expected the verification screen, got {:?}", home.state);
        };

        for &index in &word_indices {
            let _ = home.update(backup(BackupWalletMessage::WordInput {
                index: index as u8,
                input: "zoo".to_string(),
            }));
        }
        let out = drain(home.update(backup(BackupWalletMessage::VerifyPhrase)));
        assert!(
            out.is_empty(),
            "a failed verification must not create a Cube: {:?}",
            out
        );
        assert!(cubes_on_disk(&dir).is_empty());

        let State::CreationBackup(CreationBackupStep::Verification { error, .. }) = &home.state
        else {
            panic!(
                "expected to stay on the verification screen, got {:?}",
                home.state
            );
        };
        assert!(
            error.is_some(),
            "a failed verification must say so rather than silently doing nothing"
        );
        assert!(
            home.creation_backup_words.is_some(),
            "a failed attempt must keep the seed so the user can retry"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The intro checkbox actually gates the phrase.
    #[test]
    fn the_phrase_is_not_shown_until_the_intro_is_acknowledged() {
        let dir = tmp_datadir("intro-gate");
        let mut home = home_with_datadir(&dir);
        enter_backup_step(&mut home, "Careful", "1357");
        go_to_hub(&mut home);

        let _ = home.update(backup(BackupWalletMessage::NextStep));
        assert_eq!(
            step(&home),
            CreationBackupStep::Intro(false),
            "Next must do nothing until the user acknowledges the warning"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The default stays `false` even though creation now arms the gate.
    ///
    /// `new_*` is reused to *reconstruct* Cubes in the installer restore paths
    /// (`gui/tab.rs`, `app/mod.rs`), which must not be gated — the Cube being
    /// restored predates this machine. Only the two creation sites in `home.rs`
    /// set the flag, and each sets evidence alongside it.
    #[test]
    fn the_constructor_default_stays_unarmed_for_restore_paths() {
        let cube = CubeSettings::new("Restored".to_string(), Network::Bitcoin);
        assert!(
            !cube.creation_backup_required,
            "restore paths reconstruct Cubes through `new_*` and must not be gated"
        );
        assert_eq!(
            creation_gate::evaluate_for_cube(&cube, None),
            creation_gate::CreationGate::Satisfied
        );
    }

    /// **Unit 6b: the slot is written at Cube creation, not at enrolment.**
    ///
    /// Creating it when duress is armed instead would make mtime the oracle
    /// the decoy exists to remove — a slot months newer than its Cube's seed
    /// file announces the day duress was turned on. So it has to be here, in
    /// the creation path, before any enrolment exists.
    ///
    /// Runs wherever the keystore works; where it does not, creation refuses
    /// at phase 1 and there is no Cube to inspect.
    #[test]
    fn the_second_slot_is_written_at_creation_not_at_enrolment() {
        let dir = tmp_datadir("slot-at-creation");
        let mut home = home_with_datadir(&dir);
        enter_backup_step(&mut home, "Slotted", "1234");

        let out = drain(walk_backup_to_verified(&mut home));
        let [Message::CubeCreated(Ok(cube))] = out.as_slice() else {
            // The keystore refused, so nothing was created — covered by
            // `an_unusable_keystore_refuses_before_any_seed_word_is_shown`.
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };

        let slot = cube
            .duress_slot_file
            .as_deref()
            .expect("a Cube must leave creation with its second slot recorded");
        assert!(
            unlock::marker::exists(&dir, Network::Bitcoin, Some(slot)),
            "the recorded slot {} is not on disk",
            slot
        );

        // Two blobs, and no PIN opens the second one — it is a decoy, and no
        // duress enrolment has happened.
        let folder = coincube_core::signer::MasterSigner::mnemonics_folder(&dir, Network::Bitcoin);
        let count = std::fs::read_dir(&folder).unwrap().count();
        assert_eq!(count, 2, "expected a seed file and a slot, found {}", count);
        for pin in ["1234", "0000", "8765"] {
            assert!(
                !unlock::marker::verify(&dir, Network::Bitcoin, &cube.id, Some(slot), pin, None),
                "PIN {} opened the slot of a Cube with no duress enrolled",
                pin
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **The invariant that makes X4's `None` sound** (see `gui/tab.rs`).
    ///
    /// Creation must never persist a Cube that is armed but carries neither
    /// piece of local backup evidence, because that shape is what the open
    /// gate would block with "couldn't confirm this Cube's backup". Both
    /// exits from the backup step are checked against what actually lands in
    /// `settings.json`.
    ///
    /// The verified exit runs the real write, so it needs the keystore; the
    /// assertion is written to hold on either outcome, and the strict
    /// keystore-dependent version is
    /// `creating_a_cube_walks_the_backup_step_and_the_cube_opens`.
    #[test]
    fn creation_never_persists_an_armed_cube_without_evidence() {
        let dir = tmp_datadir("armed-evidence");
        let mut home = home_with_datadir(&dir);
        enter_backup_step(&mut home, "Evidence", "1234");

        let _ = drain(walk_backup_to_verified(&mut home));
        for cube in cubes_on_disk(&dir) {
            assert!(
                cube.creation_backup_required,
                "a Cube written by the creation flow must be armed"
            );
            assert!(
                cube.backed_up || cube.creation_backup_bypass.is_some(),
                "an armed Cube reached disk with no backup evidence — it would be \
                 blocked at open; cube was {:?}",
                cube.id
            );
            assert!(
                !matches!(
                    creation_gate::evaluate_for_cube(&cube, None),
                    creation_gate::CreationGate::Blocked(_)
                ),
                "a Cube straight out of creation must not be blocked at open"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **Probe early, mint late.**
    ///
    /// On a machine whose keystore is unusable, creation must refuse *before*
    /// a single seed word is shown. 3a moved the `capability()` probe into
    /// `finalize_cube_creation`, which meant the user wrote down twelve words
    /// and verified three of them before being told the Cube could not be
    /// created — left holding a written phrase for a wallet that will never
    /// exist.
    ///
    /// The assertion is conditioned on the platform's actual answer rather
    /// than mocked, because the refusal is a real property of the machine:
    /// where the keystore works there is nothing to refuse, and where it does
    /// not — an unsigned macOS build, headless Linux — the seed must never
    /// appear. On this repo's macOS dev machines it is the second branch that
    /// runs, which is the branch that regressed.
    #[test]
    fn an_unusable_keystore_refuses_before_any_seed_word_is_shown() {
        let dir = tmp_datadir("probe-order");
        let mut home = home_with_datadir(&dir);
        let out = drain(start_creation(&mut home, "No Keystore", "1234"));
        assert!(
            out.is_empty(),
            "phase 1 must not create anything: {:?}",
            out
        );

        match unlock::device_secret::capability() {
            unlock::device_secret::Capability::Unavailable(why) => {
                assert!(
                    home.creation_backup_words.is_none(),
                    "a seed phrase was generated for a Cube that cannot be created"
                );
                assert!(
                    !matches!(home.state, State::CreationBackup(_)),
                    "the backup wizard opened despite an unusable keystore; state was {:?}",
                    home.state
                );
                assert_eq!(
                    home.error.as_deref(),
                    Some(why.as_str()),
                    "the refusal must carry the keystore's own explanation"
                );
                assert!(!home.creating_cube, "the creating-cube spinner must clear");
                assert!(
                    cubes_on_disk(&dir).is_empty(),
                    "a refused creation must write nothing"
                );
            }
            unlock::device_secret::Capability::Available => {
                // The keystore works, so there is nothing to refuse and the
                // wizard is expected to be open with a phrase staged.
                assert!(
                    matches!(home.state, State::CreationBackup(_)),
                    "a usable keystore must let creation proceed; state was {:?}",
                    home.state
                );
                assert!(home.creation_backup_words.is_some());
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every screen of the step renders, including the bypass acknowledgement.
    #[test]
    fn creation_backup_screens_render() {
        let words: Vec<String> = MasterSigner::generate(Network::Bitcoin)
            .unwrap()
            .words()
            .iter()
            .map(|w| w.to_string())
            .collect();

        let password = zeroize::Zeroizing::new("correct horse battery staple".to_string());
        let empty = zeroize::Zeroizing::new(String::new());

        for step in [
            CreationBackupStep::Intro(false),
            CreationBackupStep::Intro(true),
            CreationBackupStep::Phrase,
            CreationBackupStep::Verification {
                word_indices: [1, 5, 9],
                word_inputs: Default::default(),
                error: Some("nope".to_string()),
            },
            CreationBackupStep::Bypass {
                acknowledged: false,
            },
            CreationBackupStep::Bypass { acknowledged: true },
            CreationBackupStep::Choice,
            CreationBackupStep::Kit(creation_kit::KitStep::Intro),
            CreationBackupStep::Kit(creation_kit::KitStep::Save),
            CreationBackupStep::Kit(creation_kit::KitStep::Password),
            CreationBackupStep::Kit(creation_kit::KitStep::Packing),
            CreationBackupStep::Kit(creation_kit::KitStep::Keep),
            CreationBackupStep::Kit(creation_kit::KitStep::File),
            CreationBackupStep::Kit(creation_kit::KitStep::Done),
        ] {
            render_creation_backup_step(&step, &words, &password, &empty);
        }
    }

    fn render_creation_backup_step(
        step: &CreationBackupStep,
        words: &[String],
        password: &zeroize::Zeroizing<String>,
        empty: &zeroize::Zeroizing<String>,
    ) {
        let mut home = home();
        for is_passkey in [false, true] {
            for (pw, confirm, ack) in [
                (empty, empty, false),
                (password, password, true),
                (password, empty, false),
            ] {
                home.creation_kit_password = pw.clone();
                home.creation_kit_confirm = confirm.clone();
                home.creation_kit_acknowledged = ack;
                for saving in [false, true] {
                    for (seed_confirmed, kit_saved) in
                        [(false, false), (true, false), (false, true), (true, true)]
                    {
                        let hub = CreationBackupHub {
                            seed_confirmed,
                            kit_saved,
                        };
                        let _ = creation_backup_view(
                            step,
                            Some(words),
                            saving,
                            is_passkey,
                            home.creation_kit_view(),
                            hub,
                            ChainId::BitcoinBlake2b,
                        );
                        let _ = creation_choice_footer(saving, hub);
                    }
                }
                // The seed being gone mid-render must not panic.
                let _ = creation_backup_view(
                    step,
                    None,
                    false,
                    is_passkey,
                    home.creation_kit_view(),
                    CreationBackupHub::default(),
                    ChainId::Bitcoin,
                );
            }
        }
    }

    // ── Passkey creation is gated like every other creation ──────────────────
    //
    // These run everywhere, including unsigned macOS: a passkey Cube writes no
    // seed file and mints no device secret, so nothing here touches the
    // data-protection keychain that makes the PIN-path tests `#[ignore]`d.

    /// A PRF output to derive from. Not a real ceremony result — the value is
    /// irrelevant, only that the same 32 bytes always produce the same Cube.
    fn fake_prf(byte: u8) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new([byte; 32])
    }

    /// Complete a registration through the **webview** ceremony's real message,
    /// exactly as `PasskeyCeremony` delivers it.
    fn webview_registration(home: &mut Home, credential_id: &str, prf: u8) -> Task<Message> {
        home.update(Message::PasskeyCeremonyResult(Ok(
            CeremonyOutcome::Registered(passkey_svc::PasskeyRegistration {
                credential_id: credential_id.to_string(),
                prf_output: fake_prf(prf),
            }),
        )))
    }

    /// Complete a registration through the **native macOS** ceremony's entry
    /// point. The channel-and-ObjC-controller half cannot be built in a unit
    /// test, so this is the deepest common point both paths share — and it is
    /// the whole of the native arm apart from reading the channel.
    fn native_registration(home: &mut Home, credential_id: &[u8], prf: u8) -> Task<Message> {
        home.passkey_registration_succeeded_raw(credential_id, &fake_prf(prf))
    }

    /// Put the panel in "the user pressed Create Cube in passkey mode".
    fn passkey_create_form(home: &mut Home, name: &str) {
        home.passkey_mode = true;
        home.create_cube_name.value = name.to_string();
        home.create_cube_name.valid = true;
    }

    /// Accept the acknowledgement and let the write run.
    fn acknowledge_and_confirm(home: &mut Home) -> Vec<Message> {
        // The acknowledgement is one exit of the old backup hub.
        if step(home) == KIT_INTRO {
            go_to_hub(home);
        }
        if !matches!(
            home.state,
            State::CreationBackup(CreationBackupStep::Bypass { .. })
        ) {
            let _ = home.update(Message::View(ViewMessage::CreationBackupBypassRequested));
        }
        let _ = home.update(Message::View(ViewMessage::CreationBackupAcknowledgeBypass(
            true,
        )));
        drain(home.update(Message::View(ViewMessage::CreationBackupBypassConfirmed)))
    }

    #[test]
    fn passkey_creation_initializes_gui_config_before_opening_a_blake2b_cube() {
        for chain in [ChainId::BitcoinBlake2b, ChainId::BitcoinBlake2bTestnet4] {
            for existing in [false, true] {
                let dir = tmp_datadir("passkey-gui-config");
                let mut home = home_with_datadir(&dir);
                enable_btcb2(&mut home);
                home.network = chain;
                let network_dir = home.datadir_path.network_directory(chain);
                let config_path = network_dir.path().join(app::config::DEFAULT_FILE_NAME);
                let original = existing.then(|| {
                    network_dir.init().unwrap();
                    app::Config::new(true).to_file(&config_path).unwrap();
                    std::fs::read(&config_path).unwrap()
                });
                passkey_create_form(&mut home, "Config fixture");
                assert!(drain(webview_registration(&mut home, "fixture", 31)).is_empty());
                go_to_hub(&mut home);
                home.creation_seed_confirmed = true;
                let output = drain(home.update(Message::View(ViewMessage::CreationBackupContinue)));
                let [Message::CubeCreated(Ok(cube))] = output.as_slice() else {
                    panic!("expected successful passkey persistence");
                };
                let config = app::Config::from_file(&config_path).expect("loadable GUI config");
                assert_eq!(config.start_internal_bitcoind, existing);
                if let Some(original) = original {
                    assert_eq!(std::fs::read(&config_path).unwrap(), original);
                }
                home.state = State::Cubes {
                    cubes: vec![cube.clone()],
                    create_cube: false,
                    source: chain,
                };
                let opened = drain(home.update(Message::View(ViewMessage::Run(0))));
                assert!(
                    matches!(opened.as_slice(), [Message::Run(_, _, source, _)] if *source == chain)
                );
                std::fs::remove_dir_all(dir).unwrap();
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn passkey_creation_refuses_when_gui_config_cannot_be_written() {
        let dir = tmp_datadir("passkey-gui-config-failure");
        let mut home = home_with_datadir(&dir);
        enable_btcb2(&mut home);
        home.network = ChainId::BitcoinBlake2bTestnet4;
        let network_dir = home.datadir_path.network_directory(home.network);
        network_dir.init().unwrap();
        let config_path = network_dir.path().join(app::config::DEFAULT_FILE_NAME);
        // A deterministic write failure inside this test's private temp tree.
        std::os::unix::fs::symlink(dir.join("absent-parent/gui.toml"), &config_path).unwrap();
        passkey_create_form(&mut home, "Config failure fixture");
        assert!(drain(webview_registration(&mut home, "fixture", 32)).is_empty());
        go_to_hub(&mut home);
        home.creation_seed_confirmed = true;
        let output = drain(home.update(Message::View(ViewMessage::CreationBackupContinue)));
        assert!(
            matches!(output.as_slice(), [Message::CubeCreated(Err(error))]
            if error.starts_with("Failed to initialize GUI configuration:"))
        );
        assert!(!network_dir
            .path()
            .join(settings::SETTINGS_FILE_NAME)
            .exists());
        assert!(config_path.is_symlink());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// **The audited hole, as a test.** Registration alone must not put a Cube
    /// on disk — and it must never put one there in the shape that reads as
    /// "predates the gate" (`creation_backup_required == false`) while carrying
    /// no backup evidence at all.
    #[test]
    fn a_passkey_registration_alone_never_reaches_disk() {
        for native in [false, true] {
            let dir = tmp_datadir("passkey-no-write");
            let mut home = home_with_datadir(&dir);
            passkey_create_form(&mut home, "Registered");

            let out = drain(if native {
                native_registration(&mut home, b"raw-credential", 7)
            } else {
                webview_registration(&mut home, "b64-credential", 7)
            });

            assert!(
                out.is_empty(),
                "registration must not produce a CubeCreated on its own: {:?}",
                out
            );
            assert!(
                cubes_on_disk(&dir).is_empty(),
                "a registered passkey credential wrote a Cube before any backup step"
            );
            assert!(
                matches!(home.state, State::CreationBackup(KIT_INTRO)),
                "registration must hand over to the creation-backup step, got {:?}",
                home.state
            );
            assert!(home.creating_passkey_cube());
            assert!(!home.creating_cube, "the spinner must clear for the step");

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The forbidden combination, stated directly: no Cube may be persisted
    /// with `backed_up == false`, no bypass, and the gate disarmed. That is the
    /// shape `evaluate_for_cube` waves through as legacy, and it is exactly
    /// what passkey creation used to write.
    #[test]
    fn no_passkey_cube_lands_ungated_without_evidence() {
        let dir = tmp_datadir("passkey-shape");
        let mut home = home_with_datadir(&dir);
        passkey_create_form(&mut home, "Shape");
        let _ = drain(webview_registration(&mut home, "cred", 3));
        let _ = acknowledge_and_confirm(&mut home);

        let on_disk = cubes_on_disk(&dir);
        assert_eq!(on_disk.len(), 1, "expected one Cube, got {:?}", on_disk);
        for cube in &on_disk {
            assert!(cube.is_passkey_cube(), "the Cube must carry its passkey");
            assert!(
                cube.creation_backup_required,
                "a passkey Cube reached disk disarmed — it would be treated as \
                 predating the gate and never asked for a backup again"
            );
            assert!(
                cube.backed_up || cube.creation_backup_bypass.is_some(),
                "a passkey Cube reached disk with no backup evidence"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Cancelling before evidence leaves nothing behind — no Cube, and no
    /// registration this process could still turn into one.
    #[test]
    fn cancelling_passkey_creation_leaves_no_cube() {
        let dir = tmp_datadir("passkey-cancel");
        let mut home = home_with_datadir(&dir);
        passkey_create_form(&mut home, "Cancelled");
        let _ = drain(webview_registration(&mut home, "cred", 9));
        assert!(home.creating_passkey_cube());

        let out = drain(home.update(Message::View(ViewMessage::CancelCreationBackup)));
        assert!(out.is_empty(), "cancelling must create nothing: {:?}", out);
        assert!(
            cubes_on_disk(&dir).is_empty(),
            "a cancelled passkey creation must leave no Cube in settings.json"
        );
        assert!(
            !home.creating_passkey_cube(),
            "the registration must not survive a cancel"
        );
        assert!(matches!(
            home.state,
            State::Cubes {
                create_cube: true,
                ..
            }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A passkey Cube that completed creation opens: the gate is armed *and*
    /// satisfied by the recorded bypass, never `Blocked`.
    #[test]
    fn a_created_passkey_cube_passes_the_creation_gate() {
        for native in [false, true] {
            let dir = tmp_datadir("passkey-gate");
            let mut home = home_with_datadir(&dir);
            passkey_create_form(&mut home, "Openable");
            let _ = drain(if native {
                native_registration(&mut home, b"raw", 5)
            } else {
                webview_registration(&mut home, "b64", 5)
            });
            let out = acknowledge_and_confirm(&mut home);

            let [Message::CubeCreated(Ok(cube))] = out.as_slice() else {
                panic!("expected exactly one successful CubeCreated, got {:?}", out);
            };
            assert_eq!(
                creation_gate::evaluate_for_cube(cube, None),
                creation_gate::CreationGate::Bypassed,
            );
            for on_disk in cubes_on_disk(&dir) {
                assert!(
                    !matches!(
                        creation_gate::evaluate_for_cube(&on_disk, None),
                        creation_gate::CreationGate::Blocked(_)
                    ),
                    "a passkey Cube straight out of creation must not be blocked at open"
                );
            }

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The bypass a passkey Cube records is the same evidence the PIN flow
    /// records — same constant, stored verbatim, with a timestamp — so support
    /// can answer "did this user bypass?" identically for both shapes.
    #[test]
    fn a_bypassed_passkey_cube_records_the_same_evidence_as_the_pin_flow() {
        let dir = tmp_datadir("passkey-evidence");
        let mut home = home_with_datadir(&dir);
        passkey_create_form(&mut home, "Bypassed");
        let _ = drain(webview_registration(&mut home, "cred", 11));

        // The unticked box must not be enough.
        let out = drain(home.update(Message::View(ViewMessage::CreationBackupBypassConfirmed)));
        assert!(
            out.is_empty(),
            "an unacknowledged bypass must not create a Cube: {:?}",
            out
        );
        assert!(cubes_on_disk(&dir).is_empty());

        let _ = acknowledge_and_confirm(&mut home);
        let on_disk = cubes_on_disk(&dir);
        assert_eq!(on_disk.len(), 1);
        let bypass = on_disk[0]
            .creation_backup_bypass
            .as_ref()
            .expect("the bypass must be recorded on the Cube");
        assert_eq!(
            bypass.acknowledged,
            creation_gate::BYPASS_ACKNOWLEDGEMENT,
            "the acknowledgement must be stored verbatim, as the PIN flow does"
        );
        assert!(bypass.at > 0, "the bypass must carry when it happened");
        assert!(
            !on_disk[0].backed_up,
            "a bypass is not a backup and must not be recorded as one"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Both ceremony backends produce the same Cube from the same PRF output,
    /// and both go through the same gate. If one path ever stops routing
    /// through the shared transition, this diverges.
    #[test]
    fn both_ceremony_paths_produce_the_same_gated_cube() {
        let mut fingerprints = Vec::new();
        for native in [false, true] {
            let dir = tmp_datadir("passkey-parity");
            let mut home = home_with_datadir(&dir);
            passkey_create_form(&mut home, "Parity");
            let _ = drain(if native {
                // Same bytes either way: the webview delivers the base64 of
                // what the native path delivers raw.
                native_registration(&mut home, b"same-credential", 21)
            } else {
                webview_registration(
                    &mut home,
                    &base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        b"same-credential",
                    ),
                    21,
                )
            });
            let out = acknowledge_and_confirm(&mut home);
            let [Message::CubeCreated(Ok(cube))] = out.as_slice() else {
                panic!("expected one CubeCreated, got {:?}", out);
            };
            assert_eq!(
                cube.passkey_metadata
                    .as_ref()
                    .map(|m| m.credential_id.clone()),
                Some(base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    b"same-credential"
                )),
                "both paths must persist the same base64 credential id"
            );
            assert!(cube.creation_backup_required);
            assert!(cube.creation_backup_bypass.is_some());
            fingerprints.push(cube.master_signer_fingerprint);

            let _ = std::fs::remove_dir_all(&dir);
        }
        assert_eq!(
            fingerprints[0], fingerprints[1],
            "the same PRF output must derive the same master signer on both paths"
        );
        assert!(
            fingerprints[0].is_some(),
            "the fingerprint must be recorded"
        );
    }

    /// **A passkey Cube can now write its phrase down.** Same wizard, same
    /// screens, same verification, same evidence as a PIN Cube — which is only
    /// possible because both derive a 12-word mnemonic the restore grid takes
    /// back.
    ///
    /// This is the exit that works with no Connect account at all.
    #[test]
    fn a_passkey_cube_can_take_the_written_phrase_exit() {
        let dir = tmp_datadir("passkey-phrase-exit");
        // Signed *out*: the phrase is still on offer from the backup hub,
        // beside the kit file, and it is a real backup.
        let mut home = home_with_datadir(&dir);
        passkey_create_form(&mut home, "WrittenDown");
        let _ = drain(webview_registration(&mut home, "cred", 13));
        assert_eq!(step(&home), KIT_INTRO);

        let words = shown_words(&home);
        assert_eq!(words.len(), 12, "the wizard shows a 12-word phrase");

        let out = drain(walk_backup_to_verified(&mut home));
        let [Message::CubeCreated(Ok(cube))] = out.as_slice() else {
            panic!("verification must create the Cube, got {:?}", out);
        };

        assert!(cube.is_passkey_cube());
        assert!(
            cube.backed_up,
            "a completed verification is the same evidence for either shape of Cube"
        );
        assert!(cube.creation_backup_required, "the gate is still armed");
        assert!(cube.creation_backup_bypass.is_none());
        assert!(cube.creation_recovery_kit.is_none());
        assert_eq!(
            creation_gate::evaluate_for_cube(cube, None),
            creation_gate::CreationGate::Satisfied,
            "a written-down passkey Cube must open, with no network"
        );

        // And the phrase it showed is the one that rebuilds it.
        let restored = MasterSigner::from_str(Network::Bitcoin, &words.join(" ")).unwrap();
        let secp = coincube_core::miniscript::bitcoin::secp256k1::Secp256k1::signing_only();
        assert_eq!(
            Some(restored.fingerprint(&secp)),
            cube.master_signer_fingerprint,
            "the phrase shown must rebuild this exact Cube"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A PIN Cube gets the Recovery Kit exit too. One flow, three exits, both
    /// unlock methods — the Kit's availability depends on the Connect session,
    /// never on how the Cube is unlocked.
    #[test]
    fn a_pin_cube_can_take_the_recovery_kit_exit() {
        let dir = tmp_datadir("pin-kit-exit");
        let mut home = signed_in_home_with_datadir(&dir);
        enter_backup_step(&mut home, "PinWithKit", "4321");
        assert_eq!(step(&home), KIT_INTRO);
        assert!(!home.creating_passkey_cube(), "this is the PIN path");

        creation_kit::test_support::save_on_connect(&mut home, 7, 77);
        assert_eq!(
            step(&home),
            CreationBackupStep::Kit(creation_kit::KitStep::Done),
            "a saved kit waits on Done; Open Cube writes the Cube"
        );
        assert!(cubes_on_disk(&dir).is_empty());
        let out = drain(home.update(Message::View(ViewMessage::CreationBackupContinue)));
        let [Message::CubeCreated(result)] = out.as_slice() else {
            panic!("expected one CubeCreated, got {:?}", out);
        };
        // The PIN write can refuse on an unsigned macOS build (no keystore);
        // what matters is that when it succeeds it carries the Kit evidence,
        // and when it fails it leaves nothing behind.
        match result {
            Ok(cube) => {
                assert_eq!(
                    cube.creation_recovery_kit.as_ref().map(|k| k.cube_id),
                    Some(77)
                );
                assert!(cube.creation_backup_required);
                assert!(!cube.backed_up, "a Kit is not the written-phrase backup");
                assert_eq!(
                    creation_gate::evaluate_for_cube(cube, None),
                    creation_gate::CreationGate::Satisfied
                );
            }
            Err(_) => assert!(cubes_on_disk(&dir).is_empty()),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The default creation method no longer has to hedge: both paths run the
    /// same wizard and reach the same exits, so passkey is the default wherever
    /// the platform supports it — signed in or not.
    #[test]
    fn the_default_creation_method_is_passkey_wherever_it_is_supported() {
        let dir = tmp_datadir("passkey-default");

        for mut home in [home_with_datadir(&dir), signed_in_home_with_datadir(&dir)] {
            assert_eq!(
                home.default_passkey_mode(),
                feature_flags::passkey_creation_available(),
                "the default must not depend on the Connect session — the \
                 written-phrase exit needs no account"
            );

            // Opening the form applies it.
            home.passkey_mode = !home.default_passkey_mode();
            let expected = home.default_passkey_mode();
            let _ = home.update(Message::View(ViewMessage::ShowCreateCube(true)));
            assert_eq!(home.passkey_mode, expected);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn creation_defaults_and_toggle_follow_runtime_passkey_capability() {
        for available in [false, true] {
            let _capability = feature_flags::test_override::passkey_creation(available);
            let dir = tmp_datadir("passkey-capability");
            for mut home in [home_with_datadir(&dir), signed_in_home_with_datadir(&dir)] {
                drop(home.update(Message::View(ViewMessage::ShowCreateCube(true))));
                assert_eq!(home.passkey_mode, available);
                drop(home.update(Message::View(ViewMessage::TogglePasskeyMode(true))));
                assert_eq!(home.passkey_mode, available);
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn create_journey_masks_stale_passkey_mode_when_creation_is_unavailable() {
        use crate::app::view::shared::landing::capture;
        let _capability = feature_flags::test_override::passkey_creation(false);
        let mut home = home();
        home.state = State::NoCube { create_cube: true };
        home.passkey_mode = true;
        home.create_cube_name.value = "Candidate".into();
        home.create_cube_name.valid = true;
        for complete_pin in [false, true] {
            if complete_pin {
                home.create_cube_pin.digits = ["1", "2", "3", "4"].map(str::to_string);
                home.create_cube_pin_confirm.digits = home.create_cube_pin.digits.clone();
            }
            let frame = capture::inspect_full_window(
                "journey-passkey-unavailable",
                home.create_journey_frame().map(Message::View),
                (1440, 900),
                "dark",
                theme::Theme::dark(),
            );
            assert!(frame.contains("Enter PIN:"));
            assert!(frame.contains("Confirm PIN:"));
            assert!(!frame.contains("Passkey"));
            assert!(frame.contains("Create Cube"));
            // Action exposes focusability only while its on_press is present.
            let submit_enabled = frame
                .focus
                .iter()
                .any(|(id, _)| *id == Id::new("tenshu.create:cube-submit"));
            assert_eq!(submit_enabled, complete_pin);
        }
    }

    /// macOS 14 (passkey API stubbed off through the platform capability, not
    /// the creation override): Create Cube is the existing PIN-only form, with
    /// no Passkey/PIN switch, no Passkey step and no explanation.
    #[test]
    fn create_cube_form_is_pin_only_without_the_passkey_platform_api() {
        use crate::app::view::shared::landing::capture;
        let _platform = feature_flags::test_override::passkey_platform(false);
        assert!(!feature_flags::passkey_creation_available());
        let dir = tmp_datadir("passkey-platform-unsupported");
        let mut home = home_with_datadir(&dir);
        drop(home.update(Message::View(ViewMessage::ShowCreateCube(true))));
        assert!(!home.passkey_mode);
        home.create_cube_name.value = "Savings".to_string();
        let form = capture::inspect_full_window(
            "passkey-platform-unsupported",
            home.creation_form(true).map(Message::View),
            (1440, 900),
            "dark",
            theme::Theme::dark(),
        );
        assert!(form.contains("Enter PIN:"));
        assert!(form.contains("Confirm PIN:"));
        assert!(!form.contains("Unlock method:"));
        assert!(!form.contains("Passkey"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A passkey Cube can't be deleted on macOS 14: the passkey check can't
    /// run, so the delete stays blocked with copy that says why and doesn't
    /// suggest trying again.
    #[test]
    fn passkey_delete_refusal_without_passkey_api_names_macos_15() {
        let message =
            passkey_delete_message(&crate::services::passkey::PasskeyError::PlatformUnsupported);
        assert_eq!(
            message,
            "This Mac can't run the passkey check, because passkeys need macOS 15 or later, \
             so this Cube was not deleted. Delete it from a Mac with macOS 15."
        );
        assert!(!message.to_lowercase().contains("try again"));
    }

    #[test]
    fn unsupported_passkey_creation_renders_and_validates_pin_despite_stale_mode() {
        use crate::app::view::shared::landing::capture;
        let _capability = feature_flags::test_override::passkey_creation(false);
        let dir = tmp_datadir("passkey-unavailable");
        let mut home = home_with_datadir(&dir);
        drop(home.update(Message::View(ViewMessage::ShowCreateCube(true))));
        home.passkey_mode = true;
        home.create_cube_name.value = "Candidate".to_string();
        let form = capture::inspect_full_window(
            "passkey-unavailable",
            home.creation_form(true).map(Message::View),
            (1440, 900),
            "dark",
            theme::Theme::dark(),
        );
        assert!(form.contains("Enter PIN:"));
        assert!(form.contains("Confirm PIN:"));
        assert!(!form.contains("Unlock method:"));
        drop(home.update(Message::View(ViewMessage::CreateCube)));
        assert_eq!(home.error.as_deref(), Some("Please enter all 4 PIN digits"));
        assert!(!home.passkey_mode);
        assert!(!home.creating_cube);
        assert!(cubes_on_disk(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── Recovery Kit during creation ─────────────────────────────────────

    /// A signed-in Home rooted at `dir`, so the kit step can offer Connect.
    /// No network call is made by any test below: every one either stops at a
    /// synchronous gate or feeds the upload result in directly.
    /// The account signed in at creation owns the Cube even when it is not
    /// registered yet: catch-up registers it later but never records an
    /// owner, so a Cube made signed out stays ownerless — and visible to its
    /// creator — however many accounts sign in after it.
    #[test]
    fn only_the_account_signed_in_at_creation_owns_a_cube() {
        for signed_in in [true, false] {
            let dir = tmp_datadir(if signed_in {
                "owner-signed-in"
            } else {
                "owner-signed-out"
            });
            let mut home = if signed_in {
                signed_in_home_with_datadir(&dir)
            } else {
                home_with_datadir(&dir)
            };
            passkey_create_form(&mut home, "Owned");
            let _ = drain(webview_registration(&mut home, "cred", 13));
            let out = drain(walk_backup_to_verified(&mut home));
            let [Message::CubeCreated(Ok(cube))] = out.as_slice() else {
                panic!("verification must create the Cube, got {:?}", out);
            };
            assert!(!cube.remote_synced, "no Kit, so not registered yet");
            assert_eq!(
                cube.connect_owner.as_ref().map(|owner| owner.user_id),
                signed_in.then_some(7),
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A Cube created under one account is not registered with another
    /// account's client when the account changed during the async write; it
    /// stays unsynced so catch-up registers it under its owner.
    #[test]
    fn a_created_cube_is_registered_only_under_its_owner() {
        let dir = tmp_datadir("register-owner-only");
        let mut home = signed_in_home_with_datadir(&dir);
        let mut cube = CubeSettings::new("Owned".to_string(), Network::Bitcoin);
        cube.creation_backup_required = true;
        cube.connect_owner = Some(settings::ConnectOwner {
            user_id: 7,
            email: "founder@example.com".to_string(),
        });
        // Account 8 became active before the write returned.
        home.connect_account.user.as_mut().unwrap().id = 8;
        let out = drain(home.update(Message::CubeCreated(Ok(cube.clone()))));
        assert!(
            !out.iter()
                .any(|m| matches!(m, Message::CubeRemoteRegistered { .. })),
            "another account must not register the Cube: {:?}",
            out
        );
        assert!(home.open_after_registration.is_none());
        assert!(
            home.open_created_cube.is_none(),
            "a Cube hidden from this account must not be auto-opened later"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Cube registered by its creation Kit is auto-opened only when it
    /// belongs to the active account; otherwise the queued open would fire,
    /// unprompted, once its owner signs back in.
    #[test]
    fn a_kit_registered_cube_is_auto_opened_only_for_its_owner() {
        for (active, opens) in [(7, true), (8, false)] {
            let dir = tmp_datadir("kit-open-owner-only");
            let mut home = signed_in_home_with_datadir(&dir);
            home.connect_account.user.as_mut().unwrap().id = active;
            let mut cube = CubeSettings::new("Kit".to_string(), Network::Bitcoin);
            cube.remote_synced = true;
            cube.creation_backup_required = true;
            cube.creation_recovery_kit = Some(kit_evidence(99));
            cube.connect_owner = Some(settings::ConnectOwner {
                user_id: 7,
                email: "founder@example.com".to_string(),
            });
            let _ = drain(home.update(Message::CubeCreated(Ok(cube.clone()))));
            assert_eq!(
                home.open_created_cube.as_deref(),
                opens.then_some(cube.id.as_str()),
                "active account {active}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A ghost reclaimed under account 7 whose write lands after account 8
    /// switched in is not queued to open: it is hidden from 8, and the open
    /// would fire, unprompted, once 7 signs back in.
    #[test]
    fn a_ghost_reclaimed_under_another_account_is_not_auto_opened() {
        let dir = tmp_datadir("ghost-open-owner-only");
        let mut home = signed_in_home_with_datadir(&dir);
        let mut cube = CubeSettings::new("Ghost".to_string(), Network::Bitcoin);
        cube.creation_backup_required = true;
        cube.backed_up = true;
        cube.connect_owner = Some(settings::ConnectOwner {
            user_id: 7,
            email: "founder@example.com".to_string(),
        });
        home.ghost_claim = Some((cube.id.clone(), Some(7)));
        home.connect_account.user.as_mut().unwrap().id = 8;
        let out = drain(home.update(Message::CubeCreated(Ok(cube))));
        assert!(
            !out.iter()
                .any(|m| matches!(m, Message::CubeRemoteRegistered { .. })),
            "the reclaim must not register under account 8: {:?}",
            out
        );
        assert!(home.open_created_cube.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A pending auto-open belongs to the account it was queued under: an
    /// account switch drops it (so a late registration reply cannot queue it
    /// again), while a profile loading for the same session keeps it.
    #[test]
    fn an_account_switch_drops_pending_auto_opens() {
        use crate::app::view::ConnectAccountMessage;
        let profile = |id: u32| User {
            id,
            email: format!("user{id}@example.com"),
            email_verified: Some(true),
            display_name: None,
        };
        let dir = tmp_datadir("switch-drops-open");
        let mut home = signed_in_home_with_datadir(&dir);
        home.open_after_registration = Some("pending".to_string());
        home.open_created_cube = Some("queued".to_string());
        let _ = home.update(Message::View(ViewMessage::ConnectAccount(
            ConnectAccountMessage::UserProfileLoaded(profile(8), 0),
        )));
        assert!(home.open_after_registration.is_none());
        assert!(home.open_created_cube.is_none());
        let _ = drain(home.update(Message::CubeRemoteRegistered {
            cube_id: "pending".to_string(),
            network: Network::Bitcoin.into(),
            result: Ok(registered_cube_response("pending")),
        }));
        assert!(
            home.open_created_cube.is_none(),
            "a reply landing after the switch must not queue the open"
        );

        // The session's own profile arriving is not a switch.
        home.connect_account.user = None;
        home.open_after_registration = Some("pending".to_string());
        let _ = home.update(Message::View(ViewMessage::ConnectAccount(
            ConnectAccountMessage::UserProfileLoaded(profile(8), 0),
        )));
        assert_eq!(home.open_after_registration.as_deref(), Some("pending"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The reply to a creation's registration does not record whoever is
    /// active when it lands: a Cube created signed out (or before the
    /// profile loaded) stays ownerless even if an account signs in, or
    /// switches, before the reply arrives.
    #[test]
    fn a_registration_reply_does_not_claim_an_ownerless_cube() {
        let dir = tmp_datadir("register-reply-no-claim");
        let mut home = signed_in_home_with_datadir(&dir);
        let cube = CubeSettings::new("Unowned".to_string(), Network::Bitcoin);
        let network_dir = CoincubeDirectory::new(dir.clone()).network_directory(Network::Bitcoin);
        std::fs::create_dir_all(network_dir.path()).unwrap();
        std::fs::write(
            network_dir.path().join(settings::SETTINGS_FILE_NAME),
            serde_json::to_vec(&settings::Settings {
                cubes: vec![cube.clone()],
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
        let _ = drain(home.update(Message::CubeRemoteRegistered {
            cube_id: cube.id.clone(),
            network: Network::Bitcoin.into(),
            result: Ok(registered_cube_response(&cube.id)),
        }));
        let stored = cubes_on_disk(&dir);
        let [stored] = stored.as_slice() else {
            panic!("expected one Cube on disk, got {:?}", stored);
        };
        assert!(stored.remote_synced);
        assert_eq!(stored.connect_owner, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A rename re-syncs a Cube, but it is not the creation's registration:
    /// an ownerless Cube must not be claimed by the account that renamed it.
    #[test]
    fn a_remote_rename_does_not_claim_an_ownerless_cube() {
        let dir = tmp_datadir("rename-no-claim");
        let mut home = signed_in_home_with_datadir(&dir);
        let cube = CubeSettings::new("Shared".to_string(), Network::Bitcoin);
        let network_dir = CoincubeDirectory::new(dir.clone()).network_directory(Network::Bitcoin);
        std::fs::create_dir_all(network_dir.path()).unwrap();
        std::fs::write(
            network_dir.path().join(settings::SETTINGS_FILE_NAME),
            serde_json::to_vec(&settings::Settings {
                cubes: vec![cube.clone()],
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
        let _ = drain(home.update(Message::CubeRemoteUpdated {
            cube_id: cube.id.clone(),
            network: Network::Bitcoin.into(),
            result: Ok(registered_cube_response(&cube.id)),
        }));
        let stored = cubes_on_disk(&dir);
        let [stored] = stored.as_slice() else {
            panic!("expected one Cube on disk, got {:?}", stored);
        };
        assert!(stored.remote_synced);
        assert_eq!(stored.connect_owner, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A reload landing during the creation backup step that hides every
    /// parked Cube must empty the parked list, or Cancel restores them.
    #[test]
    fn a_reload_that_hides_every_parked_cube_empties_the_parked_list() {
        let dir = tmp_datadir("parked-nocube");
        let mut home = signed_in_home_with_datadir(&dir);
        home.network = Network::Bitcoin.into();
        let foreign = owned_cube("Theirs", Some(99));
        home.creation_backup_cubes = vec![foreign.clone()];
        home.state = State::CreationBackup(CreationBackupStep::Choice);
        let _ = home.update(Message::Checked {
            for_chain: home.network,
            res: Ok(State::Cubes {
                cubes: vec![foreign],
                create_cube: false,
                source: home.network,
            }),
        });
        assert!(home.creation_backup_cubes.is_empty());
        assert!(matches!(home.state, State::CreationBackup(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn signed_in_home_with_datadir(dir: &std::path::Path) -> Home {
        let mut home = home_with_datadir(dir);
        home.connect_account.step = ConnectFlowStep::Dashboard;
        home.connect_account.user = Some(User {
            id: 7,
            email: "founder@example.com".to_string(),
            email_verified: Some(true),
            display_name: None,
        });
        home
    }

    fn kit_evidence(cube_id: u64) -> creation_gate::CreationRecoveryKit {
        creation_gate::CreationRecoveryKit {
            at: 1_700_000_000,
            cube_id,
            has_seed: true,
        }
    }

    /// Fill in a valid recovery password on the Kit screen.
    fn type_kit_password(home: &mut Home, password: &str) {
        let _ = home.update(Message::View(ViewMessage::CreationKit(
            RecoveryKitMessage::PasswordChanged(zeroize::Zeroizing::new(password.to_string())),
        )));
        let _ = home.update(Message::View(ViewMessage::CreationKit(
            RecoveryKitMessage::ConfirmChanged(zeroize::Zeroizing::new(password.to_string())),
        )));
        let _ = home.update(Message::View(ViewMessage::CreationKit(
            RecoveryKitMessage::AcknowledgeToggled(true),
        )));
    }

    /// The backup hub collects either or both: a confirmed phrase and a Kit
    /// return to it, Continue does nothing until one exists, and the Cube it
    /// writes records both.
    #[test]
    fn backup_hub_records_the_seed_phrase_and_recovery_kit_together() {
        let dir = tmp_datadir("hub-both");
        let mut home = signed_in_home_with_datadir(&dir);
        passkey_create_form(&mut home, "Both");
        let _ = drain(webview_registration(&mut home, "cred", 9));
        go_to_hub(&mut home);
        assert!(
            drain(home.update(Message::View(ViewMessage::CreationBackupContinue))).is_empty(),
            "Continue must not write a Cube with no backup"
        );
        assert!(cubes_on_disk(&dir).is_empty());

        // Seed phrase, back to the hub.
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        let _ = home.update(backup(BackupWalletMessage::ToggleBackupIntroCheck));
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        let words = shown_words(&home);
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        let State::CreationBackup(CreationBackupStep::Verification { word_indices, .. }) =
            home.state.clone()
        else {
            panic!("expected the verification screen, got {:?}", home.state);
        };
        for &index in &word_indices {
            let _ = home.update(backup(BackupWalletMessage::WordInput {
                index: index as u8,
                input: words[index - 1].clone(),
            }));
        }
        assert!(drain(home.update(backup(BackupWalletMessage::VerifyPhrase))).is_empty());
        assert_eq!(step(&home), CreationBackupStep::Choice);
        assert!(
            cubes_on_disk(&dir).is_empty(),
            "nothing is written before Continue"
        );
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        assert_eq!(
            step(&home),
            CreationBackupStep::Choice,
            "a confirmed phrase is not walked again"
        );

        // Recovery Kit, from the hub's row, ending on Done.
        creation_kit::test_support::save_on_connect(&mut home, 7, 5);
        assert_eq!(
            step(&home),
            CreationBackupStep::Kit(creation_kit::KitStep::Done)
        );
        assert!(
            cubes_on_disk(&dir).is_empty(),
            "nothing is written before Open Cube"
        );
        let _ = drain(home.update(Message::View(ViewMessage::CreationKitRequested)));
        assert_eq!(
            step(&home),
            CreationBackupStep::Kit(creation_kit::KitStep::Done),
            "a second Kit is not offered for the same creation"
        );

        let out = drain(home.update(Message::View(ViewMessage::CreationBackupContinue)));
        let [Message::CubeCreated(Ok(cube))] = out.as_slice() else {
            panic!("expected exactly one successful CubeCreated, got {:?}", out);
        };
        assert!(cube.backed_up, "the confirmed phrase must be recorded");
        assert_eq!(
            cube.creation_recovery_kit.as_ref().map(|k| k.cube_id),
            Some(5),
            "and so must the Kit"
        );
        assert_eq!(
            creation_gate::evaluate_for_cube(cube, None),
            creation_gate::CreationGate::Satisfied
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Kit belongs to its registering account even if the session changes
    /// before the upload result arrives or before Open Cube. Both creation
    /// paths write it as that account's, never another's, including with a
    /// confirmed seed phrase.
    #[test]
    fn backup_hub_requires_the_kits_registering_account() {
        for passkey in [false, true] {
            for switch_during_upload in [false, true] {
                check_backup_hub_account_binding(passkey, switch_during_upload);
            }
        }
    }

    fn check_backup_hub_account_binding(passkey: bool, switch_during_upload: bool) {
        let dir = tmp_datadir("hub-kit-account");
        let mut home = signed_in_home_with_datadir(&dir);
        if passkey {
            passkey_create_form(&mut home, "AccountBound");
            let _ = drain(webview_registration(&mut home, "cred", 19));
        } else {
            enter_backup_step(&mut home, "AccountBound", "4321");
        }
        confirm_seed_from_hub(&mut home);
        creation_kit::test_support::start_connect_copy(&mut home, 7, 42);
        if switch_during_upload {
            home.connect_account.user.as_mut().unwrap().id = 8;
        }
        creation_kit::test_support::finish_connect_copy(&mut home, 42, Ok(()));
        assert_eq!(
            home.creation_kit_evidence.as_ref().map(|(id, _)| *id),
            Some(7)
        );
        // Another account signed in (or none) by Open Cube. The copy is on
        // Connect under account 7, so the Cube is written as account 7's,
        // never as the account signed in now (CDSK-33 review item 4).
        home.connect_account.user.as_mut().unwrap().id = 8;
        if passkey {
            home.connect_account.user = None;
        }
        let out = drain(home.update(Message::View(ViewMessage::CreationBackupContinue)));
        let [Message::CubeCreated(result)] = out.as_slice() else {
            panic!("expected one CubeCreated, got {:?}", out);
        };
        // The PIN write can refuse on a machine with no usable keystore; then
        // nothing may be on disk.
        match result {
            Ok(cube) => {
                assert!(home.error.is_none());
                assert!(cube.remote_synced);
                assert!(cube.backed_up);
                assert_eq!(
                    cube.connect_owner.as_ref().map(|owner| owner.user_id),
                    Some(7)
                );
                assert_eq!(
                    cube.creation_recovery_kit.as_ref().map(|kit| kit.cube_id),
                    Some(42)
                );
            }
            Err(_) => assert!(cubes_on_disk(&dir).is_empty()),
        }
        let _ = drain(home.update(Message::CubeCreated(result.clone())));
        assert!(
            home.creation_kit_evidence.is_none(),
            "the registering account is cleared too"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn backup_hub_shows_why_another_account_cannot_continue() {
        let dir = tmp_datadir("hub-kit-account-warning");
        let mut home = signed_in_home_with_datadir(&dir);
        home.state = State::CreationBackup(CreationBackupStep::Choice);
        home.creation_kit_evidence = Some((8, kit_evidence(42)));
        drop(home.finish_creation_backup());

        let shown = restore_frame::rendered_labels(home.create_journey_frame()).await;
        assert!(shown.iter().any(|label| Some(label) == home.error.as_ref()));
        assert!(home.error.as_deref().unwrap().contains("Sign back in"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An authenticated client without its user record cannot identify the
    /// registering account, so the kit step offers no Connect copy yet: it
    /// is the file flow, which registers nothing.
    #[test]
    fn a_creation_kit_waits_for_the_connect_account_to_load() {
        let dir = tmp_datadir("kit-account-loading");
        let mut home = signed_in_home_with_datadir(&dir);
        home.account_tier = AccountTier::Pro;
        passkey_create_form(&mut home, "Loading");
        let _ = drain(webview_registration(&mut home, "cred", 20));
        home.connect_account
            .install_shared_client(home.connect_account.client.clone());
        home.connect_account.user = None;
        assert!(!home.kit_connect_able());
        let _ = home.update(Message::View(ViewMessage::CreationKitFlow(
            creation_kit::CreationKitMessage::Start,
        )));
        assert_eq!(
            step(&home),
            CreationBackupStep::Kit(creation_kit::KitStep::Password),
            "no Connect step while the account is unknown"
        );
        assert!(!home.creation_kit.connect_plan);
        assert!(home.creation_kit_evidence.is_none());
        assert!(cubes_on_disk(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Walk the seed phrase from the hub and answer it correctly; ends back on
    /// the hub with the phrase confirmed.
    fn confirm_seed_from_hub(home: &mut Home) {
        if step(home) == KIT_INTRO {
            go_to_hub(home);
        }
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        let _ = home.update(backup(BackupWalletMessage::ToggleBackupIntroCheck));
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        let words = shown_words(home);
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        let State::CreationBackup(CreationBackupStep::Verification { word_indices, .. }) =
            home.state.clone()
        else {
            panic!("expected the verification screen, got {:?}", home.state);
        };
        for &index in &word_indices {
            let _ = home.update(backup(BackupWalletMessage::WordInput {
                index: index as u8,
                input: words[index - 1].clone(),
            }));
        }
        let _ = drain(home.update(backup(BackupWalletMessage::VerifyPhrase)));
        assert_eq!(step(home), CreationBackupStep::Choice);
        assert!(home.creation_seed_confirmed);
    }

    /// A written Cube leaves the hub at once, and its confirmed phrase and Kit
    /// are not carried into the next creation in the same session.
    #[test]
    fn backup_hub_progress_does_not_outlive_its_cube() {
        let dir = tmp_datadir("hub-twice");
        let mut home = signed_in_home_with_datadir(&dir);
        passkey_create_form(&mut home, "First");
        let _ = drain(webview_registration(&mut home, "cred-1", 11));
        confirm_seed_from_hub(&mut home);
        creation_kit::test_support::save_on_connect(&mut home, 7, 21);
        let out = drain(home.update(Message::View(ViewMessage::CreationBackupContinue)));
        let [Message::CubeCreated(result)] = out.as_slice() else {
            panic!("expected one CubeCreated, got {:?}", out);
        };
        let _ = drain(home.update(Message::CubeCreated(result.clone())));
        assert!(
            !matches!(home.state, State::CreationBackup(_)),
            "a written Cube must not leave its hub (and its Continue) on screen"
        );
        assert_eq!(home.creation_backup_hub(), CreationBackupHub::default());
        assert!(drain(home.update(Message::View(ViewMessage::CreationBackupContinue))).is_empty());

        passkey_create_form(&mut home, "Second");
        let _ = drain(webview_registration(&mut home, "cred-2", 12));
        go_to_hub(&mut home);
        assert_eq!(
            home.creation_backup_hub(),
            CreationBackupHub::default(),
            "the second Cube must start with nothing backed up"
        );
        assert!(
            drain(home.update(Message::View(ViewMessage::CreationBackupContinue))).is_empty(),
            "Continue must not write the second Cube with the first one's backups"
        );
        assert_eq!(cubes_on_disk(&dir).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A reload landing while the hub is open (the catch-up sync after Sign
    /// in, say) refreshes the list Cancel returns to and leaves the step alone.
    #[test]
    fn a_reload_during_the_backup_step_keeps_the_unwritten_cube() {
        let dir = tmp_datadir("hub-reload");
        let mut home = signed_in_home_with_datadir(&dir);
        passkey_create_form(&mut home, "Pending");
        let _ = drain(webview_registration(&mut home, "cred", 6));
        confirm_seed_from_hub(&mut home);

        let network = home.network;
        drop(home.update(Message::Checked {
            for_chain: network,
            res: Ok(State::Cubes {
                cubes: vec![CubeSettings::new("Synced".into(), network)],
                create_cube: false,
                source: network,
            }),
        }));
        assert_eq!(step(&home), CreationBackupStep::Choice);
        assert!(home.creation_seed_confirmed);
        assert!(home.creation_backup_words.is_some());
        assert!(home.pending_passkey_cube.is_some());

        let _ = home.update(Message::View(ViewMessage::CancelCreationBackup));
        let State::Cubes { cubes, .. } = &home.state else {
            panic!("expected the Cube list after Cancel, got {:?}", home.state);
        };
        assert_eq!(cubes.len(), 1, "Cancel returns to the refreshed list");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Cancel after a Kit was saved: the retry must not reuse the UUID that
    /// Connect now holds a Kit for, sealing the abandoned seed. (The kit's
    /// Done screen has no Cancel; the message still has to be safe.)
    #[test]
    fn cancelling_after_a_saved_kit_gives_the_retry_a_new_uuid() {
        let dir = tmp_datadir("hub-cancel-kit");
        let mut home = signed_in_home_with_datadir(&dir);
        passkey_create_form(&mut home, "Abandoned");
        let _ = drain(webview_registration(&mut home, "cred", 8));
        let kit_uuid = home.pending_cube_id;
        assert!(kit_uuid.is_some());
        creation_kit::test_support::save_on_connect(&mut home, 7, 31);
        let _ = home.update(Message::View(ViewMessage::CancelCreationBackup));
        assert_eq!(home.pending_cube_id, None);
        assert_eq!(home.creation_backup_hub(), CreationBackupHub::default());

        // Without a Kit, a retry keeps its UUID as before.
        passkey_create_form(&mut home, "Plain");
        let _ = drain(webview_registration(&mut home, "cred-2", 9));
        let plain_uuid = home.pending_cube_id;
        let _ = home.update(Message::View(ViewMessage::CancelCreationBackup));
        assert_eq!(home.pending_cube_id, plain_uuid);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Once a backup exists the bypass is refused: it would record "no backup"
    /// over a finished one.
    #[test]
    fn the_bypass_is_refused_once_a_backup_exists() {
        let dir = tmp_datadir("hub-bypass");
        let mut home = signed_in_home_with_datadir(&dir);
        passkey_create_form(&mut home, "Kept");
        let _ = drain(webview_registration(&mut home, "cred", 10));
        confirm_seed_from_hub(&mut home);
        let _ = home.update(Message::View(ViewMessage::CreationBackupBypassRequested));
        assert_eq!(step(&home), CreationBackupStep::Choice);
        let _ = home.update(Message::View(ViewMessage::CreationBackupBypassConfirmed));
        assert!(cubes_on_disk(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The hub's guards hold even for messages its screens don't send: an
    /// acknowledged bypass with a Kit already saved, a network switch, and a
    /// Kit result the step isn't waiting for.
    #[test]
    fn the_backup_hub_refuses_messages_that_would_discard_or_misfile_a_backup() {
        let dir = tmp_datadir("hub-guards");
        let mut home = signed_in_home_with_datadir(&dir);
        passkey_create_form(&mut home, "Guarded");
        let _ = drain(webview_registration(&mut home, "cred", 13));

        // A stray Connect result outside the upload is ignored.
        creation_kit::test_support::finish_connect_copy(&mut home, 40, Ok(()));
        assert_eq!(home.creation_backup_hub(), CreationBackupHub::default());

        // Acknowledge the bypass, then make a Kit from there.
        let _ = home.update(Message::View(ViewMessage::CreationBackupBypassRequested));
        let _ = home.update(Message::View(ViewMessage::CreationBackupAcknowledgeBypass(
            true,
        )));
        creation_kit::test_support::save_on_connect(&mut home, 7, 41);
        assert!(home.creation_backup_hub().kit_saved);

        // Even forced back onto an acknowledged bypass, confirming it must not
        // write "no backup" over the Kit.
        home.state = State::CreationBackup(CreationBackupStep::Bypass { acknowledged: true });
        assert!(
            drain(home.update(Message::View(ViewMessage::CreationBackupBypassConfirmed)))
                .is_empty()
        );
        assert!(cubes_on_disk(&dir).is_empty());

        // The network can't change under the unwritten Cube. Developer mode
        // makes Signet selectable, so only the creation guard refuses it.
        home.state = State::CreationBackup(CreationBackupStep::Choice);
        home.developer_mode = true;
        let network = home.network;
        assert_ne!(network, ChainId::Signet);
        assert!(
            drain(home.update(Message::View(ViewMessage::SelectNetwork(ChainId::Signet))))
                .is_empty()
        );
        assert_eq!(home.network, network);
        assert!(home.error.is_some(), "the refusal says why");
        assert_eq!(step(&home), CreationBackupStep::Choice);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Sign in from the hub's Recovery Kit row opens Connect over the step;
    /// coming back finds the same unwritten Cube and its seed.
    #[test]
    fn signing_in_from_the_backup_hub_keeps_the_unwritten_cube() {
        let dir = tmp_datadir("hub-sign-in");
        let mut home = home_with_datadir(&dir);
        passkey_create_form(&mut home, "Later");
        let _ = drain(webview_registration(&mut home, "cred", 4));
        go_to_hub(&mut home);

        let _ = home.update(Message::View(ViewMessage::OpenConnect(
            app::menu::ConnectSubMenu::Overview,
        )));
        let _ = home.update(Message::View(ViewMessage::FocusLauncher));
        assert_eq!(step(&home), CreationBackupStep::Choice);
        assert!(home.creation_backup_words.is_some());
        assert!(home.pending_passkey_cube.is_some());
        assert!(cubes_on_disk(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// "Create your Recovery Kit" is the entry point either way, and needs no
    /// Connect account: signed out it is the file flow. Signed in on Pro it
    /// leads with Connect. The written-phrase exit stays on the hub.
    #[test]
    fn the_kit_step_needs_no_connect_account() {
        // Signed out: the kit step, straight to the password.
        let dir = tmp_datadir("kit-offer-out");
        let mut home = home_with_datadir(&dir);
        passkey_create_form(&mut home, "SignedOut");
        let _ = drain(webview_registration(&mut home, "cred", 3));
        assert_eq!(step(&home), KIT_INTRO);
        assert!(!home.kit_connect_able());
        let _ = home.update(Message::View(ViewMessage::CreationKitFlow(
            creation_kit::CreationKitMessage::Start,
        )));
        assert_eq!(
            step(&home),
            CreationBackupStep::Kit(creation_kit::KitStep::Password)
        );
        // Back out to the hub: the hub's kit row reopens the step, and the
        // written-phrase exit is still there.
        let _ = home.update(Message::View(ViewMessage::CreationKit(
            RecoveryKitMessage::Cancel,
        )));
        go_to_hub(&mut home);
        let _ = drain(home.update(Message::View(ViewMessage::CreationKitRequested)));
        assert_eq!(step(&home), KIT_INTRO);
        go_to_hub(&mut home);
        let _ = home.update(backup(BackupWalletMessage::NextStep));
        assert_eq!(step(&home), CreationBackupStep::Intro(false));
        let _ = std::fs::remove_dir_all(&dir);

        // Signed in on Pro: the save step, leading with Connect.
        let dir = tmp_datadir("kit-offer-in");
        let mut home = signed_in_home_with_datadir(&dir);
        home.account_tier = AccountTier::Pro;
        passkey_create_form(&mut home, "SignedIn");
        let _ = drain(webview_registration(&mut home, "cred", 3));
        assert!(home.kit_connect_able());
        let _ = home.update(Message::View(ViewMessage::CreationKitFlow(
            creation_kit::CreationKitMessage::Start,
        )));
        assert_eq!(
            step(&home),
            CreationBackupStep::Kit(creation_kit::KitStep::Save)
        );
        assert!(cubes_on_disk(&dir).is_empty(), "still nothing written");
        let _ = std::fs::remove_dir_all(&dir);

        // Signed in on Free: the file flow, with no Connect call.
        let dir = tmp_datadir("kit-offer-free");
        let mut home = signed_in_home_with_datadir(&dir);
        home.account_tier = AccountTier::Free;
        passkey_create_form(&mut home, "Free");
        let _ = drain(webview_registration(&mut home, "cred", 3));
        assert!(!home.kit_connect_able());
        let _ = home.update(Message::View(ViewMessage::CreationKitFlow(
            creation_kit::CreationKitMessage::Start,
        )));
        assert_eq!(
            step(&home),
            CreationBackupStep::Kit(creation_kit::KitStep::Password)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The password gates are re-checked in the handler, not just in the view:
    /// weak, mismatched, or unacknowledged never starts the seal and never
    /// writes a Cube. The rule is Settings' own (12 characters, zxcvbn Strong).
    #[test]
    fn a_weak_or_unconfirmed_recovery_password_never_starts_an_upload() {
        let dir = tmp_datadir("kit-password-gates");
        let mut home = signed_in_home_with_datadir(&dir);
        passkey_create_form(&mut home, "Gates");
        let _ = drain(webview_registration(&mut home, "cred", 5));
        let _ = home.update(Message::View(ViewMessage::CreationKitFlow(
            creation_kit::CreationKitMessage::Start,
        )));
        let password = CreationBackupStep::Kit(creation_kit::KitStep::Password);
        assert_eq!(step(&home), password);

        let submit = |home: &mut Home| {
            home.update(Message::View(ViewMessage::CreationKit(
                RecoveryKitMessage::SubmitPassword,
            )))
        };

        // Too short, and long but weak (the length alone used to pass here).
        for weak in ["short", "aaaaaaaaaaaaaaaa"] {
            type_kit_password(&mut home, weak);
            assert!(drain(submit(&mut home)).is_empty());
            assert_eq!(step(&home), password);
        }

        // Strong, but the confirmation doesn't match.
        type_kit_password(&mut home, "correct horse battery staple");
        let _ = home.update(Message::View(ViewMessage::CreationKit(
            RecoveryKitMessage::ConfirmChanged(zeroize::Zeroizing::new("something else".into())),
        )));
        assert!(drain(submit(&mut home)).is_empty());
        assert_eq!(step(&home), password);

        // Matching, but not acknowledged.
        type_kit_password(&mut home, "correct horse battery staple");
        let _ = home.update(Message::View(ViewMessage::CreationKit(
            RecoveryKitMessage::AcknowledgeToggled(false),
        )));
        assert!(drain(submit(&mut home)).is_empty());
        assert_eq!(step(&home), password);

        assert!(
            cubes_on_disk(&dir).is_empty(),
            "no refused password may write a Cube"
        );
        assert!(!home.creating_cube);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Kit made during creation is what satisfies the gate — and the Cube
    /// records it, so the gate is satisfied **offline**, which is the only way
    /// it is ever evaluated at open time.
    #[test]
    fn a_cube_created_with_a_kit_is_satisfied_not_bypassed() {
        let dir = tmp_datadir("kit-satisfies");
        let mut home = signed_in_home_with_datadir(&dir);
        passkey_create_form(&mut home, "Kitted");
        let _ = drain(webview_registration(&mut home, "cred", 7));

        // The upload's result, fed in directly — the network half is the
        // Connect client's, not this state machine's.
        creation_kit::test_support::save_on_connect(&mut home, 7, 42);
        assert_eq!(
            step(&home),
            CreationBackupStep::Kit(creation_kit::KitStep::Done)
        );
        let out = drain(home.update(Message::View(ViewMessage::CreationBackupContinue)));
        let [Message::CubeCreated(Ok(cube))] = out.as_slice() else {
            panic!("expected exactly one successful CubeCreated, got {:?}", out);
        };

        assert_eq!(
            creation_gate::evaluate_for_cube(cube, None),
            creation_gate::CreationGate::Satisfied,
            "a Kit is a backup, not a bypass"
        );
        let on_disk = cubes_on_disk(&dir);
        assert_eq!(on_disk.len(), 1);
        let saved = &on_disk[0];
        assert_eq!(
            saved.creation_recovery_kit.as_ref().map(|k| k.cube_id),
            Some(42),
            "the Cube must record the Kit it was created with"
        );
        assert!(saved.creation_backup_required, "the gate is still armed");
        assert!(
            saved.creation_backup_bypass.is_none(),
            "a Kit must not also record a bypass"
        );
        assert!(
            !saved.backed_up,
            "a Kit is not the written-phrase backup and must not claim to be"
        );
        assert!(
            saved.remote_synced,
            "the Kit could only be uploaded against a registered Cube"
        );
        assert_eq!(
            creation_gate::evaluate_for_cube(saved, None),
            creation_gate::CreationGate::Satisfied,
            "the gate must be satisfiable with no server status at all"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A failed upload writes nothing and leaves the Connect retry and the
    /// file save open. There is no skip (design decision, 2 Dec).
    #[test]
    fn a_failed_kit_upload_writes_no_cube_and_keeps_both_exits() {
        let dir = tmp_datadir("kit-upload-fails");
        let mut home = signed_in_home_with_datadir(&dir);
        passkey_create_form(&mut home, "Failed");
        let _ = drain(webview_registration(&mut home, "cred", 11));
        creation_kit::test_support::start_connect_copy(&mut home, 7, 11);
        creation_kit::test_support::finish_connect_copy(
            &mut home,
            11,
            Err(creation_kit::ConnectRefusal::Unreachable),
        );
        assert!(cubes_on_disk(&dir).is_empty());
        assert!(!home.creating_cube);
        assert_eq!(
            home.creation_kit.connect,
            creation_kit::ConnectCopy::Failed,
            "the Connect row offers Try again"
        );
        assert_eq!(
            step(&home),
            CreationBackupStep::Kit(creation_kit::KitStep::Keep)
        );
        // The seed is still staged, so a retry doesn't need a second ceremony.
        assert!(home.creation_backup_words.is_some());

        // The file is still there to finish with; no skip is offered.
        let _ = home.update(Message::View(ViewMessage::CreationBackupBypassRequested));
        assert_eq!(
            step(&home),
            CreationBackupStep::Kit(creation_kit::KitStep::Keep)
        );
        assert!(cubes_on_disk(&dir).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// "I'll do this later" is reversible while the Cube is still unwritten:
    /// the user can go back and make the Kit after all.
    #[test]
    fn choosing_later_can_be_reversed_back_into_the_kit() {
        let dir = tmp_datadir("kit-later-reversible");
        let mut home = signed_in_home_with_datadir(&dir);
        passkey_create_form(&mut home, "Reversible");
        let _ = drain(webview_registration(&mut home, "cred", 13));
        // From the old hub, which only the QA runner reaches now.
        go_to_hub(&mut home);
        let _ = drain(home.update(Message::View(ViewMessage::CreationBackupBypassRequested)));
        assert!(matches!(
            home.state,
            State::CreationBackup(CreationBackupStep::Bypass { .. })
        ));

        let _ = drain(home.update(Message::View(ViewMessage::CreationKitRequested)));
        assert_eq!(
            step(&home),
            KIT_INTRO,
            "the acknowledgement must be reversible while nothing is written"
        );
        assert!(cubes_on_disk(&dir).is_empty());

        // Cancelling the password screen goes back into the kit step, not
        // out of creation — the gate still has to be resolved.
        let _ = home.update(Message::View(ViewMessage::CreationKitFlow(
            creation_kit::CreationKitMessage::Start,
        )));
        let _ = drain(home.update(Message::View(ViewMessage::CreationKit(
            RecoveryKitMessage::Cancel,
        ))));
        assert!(matches!(
            home.state,
            State::CreationBackup(CreationBackupStep::Kit(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The recovery password and the staged seed are wiped on every exit from
    /// the Kit branch — success and cancellation alike.
    #[test]
    fn the_recovery_password_and_seed_are_scrubbed_on_every_exit() {
        // Success.
        let dir = tmp_datadir("kit-scrub-success");
        let mut home = signed_in_home_with_datadir(&dir);
        passkey_create_form(&mut home, "Scrubbed");
        let _ = drain(webview_registration(&mut home, "cred", 17));
        creation_kit::test_support::save_on_connect(&mut home, 7, 1);
        assert!(
            home.creation_kit_password.is_empty(),
            "the seal took the password"
        );
        let out = drain(home.update(Message::View(ViewMessage::CreationBackupContinue)));
        let [Message::CubeCreated(result)] = out.as_slice() else {
            panic!("expected one CubeCreated, got {:?}", out);
        };
        let _ = drain(home.update(Message::CubeCreated(result.clone())));
        assert!(
            home.creation_kit_password.is_empty() && home.creation_kit_confirm.is_empty(),
            "the recovery password must not outlive the creation flow"
        );
        assert!(!home.creation_kit_acknowledged);
        assert!(
            home.creation_backup_words.is_none(),
            "the staged seed must be scrubbed once the Cube exists"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Cancellation.
        let dir = tmp_datadir("kit-scrub-cancel");
        let mut home = signed_in_home_with_datadir(&dir);
        passkey_create_form(&mut home, "Cancelled");
        let _ = drain(webview_registration(&mut home, "cred", 19));
        let _ = home.update(Message::View(ViewMessage::CreationKitFlow(
            creation_kit::CreationKitMessage::Start,
        )));
        type_kit_password(&mut home, "correct horse battery staple");
        assert!(!home.creation_kit_password.is_empty());

        let _ = drain(home.update(Message::View(ViewMessage::CancelCreationBackup)));
        assert!(home.creation_kit_password.is_empty());
        assert!(home.creation_kit_confirm.is_empty());
        assert!(home.creation_backup_words.is_none());
        assert!(!home.creating_passkey_cube());
        assert!(cubes_on_disk(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Cube registered by the Kit branch must not be registered a second time
    /// when creation completes — that would leave two server-side records for
    /// one Cube.
    #[test]
    fn a_kit_registered_cube_is_not_registered_again() {
        let dir = tmp_datadir("kit-no-double-register");
        let mut home = signed_in_home_with_datadir(&dir);
        let mut cube = CubeSettings::new("Registered".to_string(), Network::Bitcoin);
        cube.remote_synced = true;
        cube.creation_backup_required = true;
        cube.creation_recovery_kit = Some(kit_evidence(99));

        let out = drain(home.update(Message::CubeCreated(Ok(cube))));
        assert!(
            !out.iter()
                .any(|m| matches!(m, Message::CubeRemoteRegistered { .. })),
            "a Cube registered during the Kit upload must not be registered again: {:?}",
            out
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Create Cube journey ends with the Cube. Vault steps belong to the
    /// Create Vault wizard inside the Cube.
    #[test]
    fn create_cube_header_lists_only_cube_steps() {
        // The network is chosen in the sheet header, not on a step.
        assert_eq!(create_cube_steps(false), &["Cube", "Backup", "Done"]);
        assert_eq!(
            create_cube_steps(true),
            &["Cube", "Passkey", "Backup", "Done"]
        );
        for vault_step in ["Connect", "Vault", "Policy", "Keys", "Node"] {
            assert!(!create_cube_steps(false).contains(&vault_step));
            assert!(!create_cube_steps(true).contains(&vault_step));
        }
    }

    /// A newly created Cube opens next, so its Create Vault screen follows
    /// the Create Cube journey. Signed out, nothing waits on Connect.
    #[test]
    fn a_created_cube_opens_once_written() {
        let dir = tmp_datadir("open-created-signed-out");
        let mut home = home_with_datadir(&dir);
        let cube = CubeSettings::new("Opened".to_string(), Network::Bitcoin);
        let id = cube.id.clone();

        let out = drain(home.update(Message::CubeCreated(Ok(cube.clone()))));
        assert!(
            !out.iter()
                .any(|m| matches!(m, Message::CubeRemoteRegistered { .. })),
            "a signed-out Cube is not registered: {:?}",
            out
        );
        assert_eq!(home.open_created_cube.as_ref(), Some(&id));
        assert!(home.open_after_registration.is_none());
        assert_checked_list_opens(&mut home, cube);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The reloaded list that holds the created Cube hands it to the unlock
    /// path, once.
    fn assert_checked_list_opens(home: &mut Home, cube: CubeSettings) {
        let id = cube.id.clone();
        let checked = |cube: CubeSettings| Message::Checked {
            for_chain: ChainId::Bitcoin,
            res: Ok(State::Cubes {
                cubes: vec![cube],
                create_cube: false,
                source: ChainId::Bitcoin,
            }),
        };
        let out = drain(home.update(checked(cube.clone())));
        assert!(
            out.iter().any(|m| matches!(
                m,
                Message::Run(_, _, ChainId::Bitcoin, opened) if opened.id == id
            )),
            "the created Cube opens from the checked list: {:?}",
            out
        );
        assert!(home.open_created_cube.is_none());
        let again = drain(home.update(checked(cube)));
        assert!(
            !again.iter().any(|m| matches!(m, Message::Run(..))),
            "a later reload does not open it again: {:?}",
            again
        );
    }

    /// Signed in, the Cube opens only after its registration result lands.
    /// Leaving Home first would drop that result, so a registered Cube would
    /// never be marked synced. A failed registration still opens it.
    #[test]
    fn a_created_cube_waits_for_its_registration_before_opening() {
        let dir = tmp_datadir("open-created-signed-in");
        let mut home = signed_in_home_with_datadir(&dir);
        let cube = CubeSettings::new("Registering".to_string(), Network::Bitcoin);
        let id = cube.id.clone();

        let out = drain(home.update(Message::CubeCreated(Ok(cube.clone()))));
        assert!(
            out.iter()
                .any(|m| matches!(m, Message::CubeRemoteRegistered { .. })),
            "a signed-in Cube is registered: {:?}",
            out
        );
        assert!(home.open_created_cube.is_none());
        assert_eq!(home.open_after_registration.as_ref(), Some(&id));

        let _ = home.update(Message::CubeRemoteRegistered {
            cube_id: id.clone(),
            network: ChainId::Bitcoin,
            result: Err("offline".to_string()),
        });
        assert!(home.open_after_registration.is_none());
        assert_eq!(home.open_created_cube.as_ref(), Some(&id));
        assert_checked_list_opens(&mut home, cube);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An upload that comes back without the seed half is not a backup, and
    /// must not be recorded as one. The upload task refuses to write that
    /// evidence — but `has_seed` is read back off disk, so the gate itself has
    /// to hold the line for a record written by anything else.
    #[test]
    fn only_a_kit_that_holds_the_seed_counts_as_evidence() {
        let kitted = |has_seed| {
            let mut cube = CubeSettings::new("SeedOnly".to_string(), Network::Bitcoin);
            cube.creation_backup_required = true;
            cube.creation_recovery_kit = Some(creation_gate::CreationRecoveryKit {
                at: 1_700_000_000,
                cube_id: 5,
                has_seed,
            });
            cube
        };

        let cube = kitted(true);
        assert!(cube
            .creation_recovery_kit
            .as_ref()
            .is_some_and(|k| k.has_seed));
        assert_eq!(
            creation_gate::evaluate_for_cube(&cube, None),
            creation_gate::CreationGate::Satisfied
        );

        // A Kit that never got the seed restores nothing. Its mere presence
        // must not stand in for a backup.
        assert!(
            matches!(
                creation_gate::evaluate_for_cube(&kitted(false), None),
                creation_gate::CreationGate::Blocked(_)
            ),
            "a seedless Kit satisfied the gate — the Cube it cannot restore is \
             free to be funded"
        );
    }

    // ── Passkey seed word count ──────────────────────────────────────────

    /// **The reason the two paths derive the same shape of phrase.** A passkey
    /// Cube's mnemonic is 12 words, so the app's own 12-word restore grid can
    /// take it back — it is a recovery artifact, not something we can only
    /// display.
    ///
    /// This drives the real restore path with a real passkey-derived phrase.
    #[test]
    fn a_passkey_cubes_phrase_goes_back_into_the_12_word_restore_grid() {
        let signer = MasterSigner::from_prf_output(Network::Bitcoin, &[0x5A; 32]).unwrap();
        let words: Vec<String> = signer.words().iter().map(|w| w.to_string()).collect();
        assert_eq!(
            words.len(),
            12,
            "a passkey Cube's phrase must fit the restore grid"
        );

        let dir = tmp_datadir("passkey-phrase-restore");
        let mut home = home_with_datadir(&dir);
        home.create_cube_name = coincube_ui::component::form::Value {
            value: "FromPasskeyPhrase".to_string(),
            ..Default::default()
        };
        type_pin(&mut home.create_cube_pin, "2468");
        type_pin(&mut home.create_cube_pin_confirm, "2468");

        // Typed word by word, exactly as the grid does — and the grid has
        // twelve slots, which is the whole point.
        for (i, word) in words.iter().enumerate() {
            let _ = home.update(Message::View(ViewMessage::RecoveryWordInput {
                index: i,
                word: word.clone(),
            }));
        }
        assert_eq!(
            recovery_word_list(&home),
            words,
            "every word of a passkey phrase must fit the grid"
        );

        let _ = home.update(Message::View(ViewMessage::SubmitRecovery));
        assert!(
            home.creating_cube,
            "the passkey Cube's own phrase was rejected by the restore screen"
        );
        assert!(home.error.is_none(), "restore reported: {:?}", home.error);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Both creation paths stage a phrase of the same shape, so one backup
    /// wizard can serve both.
    #[test]
    fn both_creation_paths_stage_a_twelve_word_phrase() {
        let dir = tmp_datadir("phrase-parity");

        // Passkey: staged by the ceremony transition.
        let mut home = home_with_datadir(&dir);
        passkey_create_form(&mut home, "Passkey");
        let _ = drain(webview_registration(&mut home, "cred", 23));
        let passkey_words = shown_words(&home).len();

        // PIN: staged by `generate`.
        let pin_words = MasterSigner::generate(Network::Bitcoin)
            .unwrap()
            .words()
            .len();

        assert_eq!(passkey_words, 12);
        assert_eq!(pin_words, 12);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod chain_identity_open_tests {
    //! Opening a Cube from the launcher, driven from the real datadir probe
    //! through the real click handler (BTCB2 plan PR 2, review P2 on
    //! coincube#370).
    //!
    //! A settings.json record is not trusted about where it lives: the chain
    //! whose directory the list was read from travels with the list
    //! (`State::Cubes::source`), and a click checks the record's own `network`
    //! against it — and this build's ability to run that chain — *before*
    //! reading any config the record would point at. No `expect`, no panic.

    use super::*;
    use crate::chain::{ChainId, BTCB2_DORMANT_REASON};

    fn tmp_datadir(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "coincube-open-gate-{}-{}-{}",
            tag,
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Run a `Task` to completion and collect its messages (same as the main
    /// test module's helper).
    fn drain(task: Task<Message>) -> Vec<Message> {
        use iced_runtime::futures::futures::StreamExt;
        let Some(stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            stream
                .filter_map(|action| async move {
                    match action {
                        iced_runtime::Action::Output(msg) => Some(msg),
                        _ => None,
                    }
                })
                .collect::<Vec<_>>()
                .await
        })
    }

    fn record(id: &str, chain: ChainId) -> CubeSettings {
        let mut c = CubeSettings::new_with_raw_id(id.to_string(), id.to_string(), chain);
        c.created_at = 0; // predates the creation-backup gate
        c
    }

    /// A datadir whose `bitcoin/` directory holds a real GUI config and a
    /// settings.json with the given records — exactly what a copied or edited
    /// file looks like on disk.
    fn bitcoin_datadir_with(records: Vec<CubeSettings>) -> std::path::PathBuf {
        let dir = tmp_datadir("records");
        let bitcoin = dir.join("bitcoin");
        std::fs::create_dir_all(&bitcoin).unwrap();
        app::Config::new(false)
            .to_file(&bitcoin.join(app::config::DEFAULT_FILE_NAME))
            .unwrap();
        let settings = settings::Settings {
            cubes: records,
            ..Default::default()
        };
        std::fs::write(
            bitcoin.join(settings::SETTINGS_FILE_NAME),
            serde_json::to_vec_pretty(&settings).unwrap(),
        )
        .unwrap();
        dir
    }

    /// `Home` on the Bitcoin network, its list loaded through the real probe
    /// (`reload` → `check_network_datadir` → `Message::Checked`).
    fn loaded_home(dir: &std::path::Path) -> Home {
        let mut home = Home::new(
            CoincubeDirectory::new(dir.to_path_buf()),
            Some(Network::Bitcoin),
        )
        .0;
        assert_eq!(home.network, ChainId::Bitcoin);
        let msgs = drain(home.reload());
        assert_eq!(msgs.len(), 1, "one probe result expected");
        for m in msgs {
            let _ = home.update(m);
        }
        home
    }

    #[test]
    fn recheck_from_empty_cube_list_restores_local_rows() {
        let dir = bitcoin_datadir_with(vec![record("formerly-hidden", ChainId::Bitcoin)]);
        let mut home = loaded_home(&dir);
        home.state = State::NoCube { create_cube: false };
        for message in drain(home.update(Message::View(ViewMessage::Check))) {
            drop(home.update(message));
        }
        assert!(
            matches!(home.state, State::Cubes { ref cubes, .. } if cubes.iter().any(|c| c.id == "formerly-hidden"))
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn connect_cube_recheck_refreshes_startup_snapshot_without_network_switch() {
        let local = record("local", ChainId::Bitcoin);
        let dir = bitcoin_datadir_with(vec![local.clone()]);
        let mut home = loaded_home(&dir);
        let mut connected = record("connected", ChainId::Bitcoin);
        connected.remote_synced = true;
        std::fs::write(
            dir.join("bitcoin").join(settings::SETTINGS_FILE_NAME),
            serde_json::to_vec(&settings::Settings {
                cubes: vec![local, connected],
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();

        let messages = drain(home.update(Message::View(ViewMessage::Check)));
        assert_eq!(messages.len(), 1, "recheck must run the directory probe");
        for message in messages {
            let _ = home.update(message);
        }
        assert_eq!(home.network, ChainId::Bitcoin);
        let State::Cubes { cubes, .. } = &home.state else {
            panic!("expected the Cube list");
        };
        assert_eq!(cubes.len(), 2);
        assert!(cubes.iter().any(|cube| cube.id == "connected"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn connect_startup_completion_refreshes_list_and_preserves_creation_form() {
        use crate::app::view::ConnectAccountMessage;
        use crate::services::coincube::{DuressCheckOutcome, DuressState};

        for editing in [false, true] {
            let mut connected = record("connected", ChainId::Bitcoin);
            connected.remote_synced = true;
            let dir = bitcoin_datadir_with(vec![connected]);
            let mut home = loaded_home(&dir);
            // Model a list read before startup's settings reconciliation.
            home.state = State::Cubes {
                cubes: vec![],
                create_cube: editing,
                source: ChainId::Bitcoin,
            };
            home.create_cube_name.value = "In progress".into();
            let generation = home.connect_account.session_generation();
            // No client/user is installed: exercise the dashboard transition
            // without making network requests or accessing account storage.
            let messages = drain(home.update(Message::View(ViewMessage::ConnectAccount(
                ConnectAccountMessage::DuressStateChecked(
                    DuressCheckOutcome::Ok(DuressState {
                        active: false,
                        unlock_at: None,
                        enrolled: false,
                        this_device_registered: false,
                    }),
                    generation,
                    0,
                    crate::services::duress::active_enrollment_revision(),
                ),
            ))));
            let refreshes: Vec<_> = messages
                .into_iter()
                .filter(|message| matches!(message, Message::FocusedCubes { .. }))
                .collect();
            assert_eq!(refreshes.len(), usize::from(!editing));
            for message in refreshes {
                let _ = home.update(message);
            }
            let State::Cubes {
                cubes, create_cube, ..
            } = &home.state
            else {
                panic!("expected Cube state");
            };
            assert_eq!(*create_cube, editing);
            assert_eq!(cubes.len(), usize::from(!editing));
            assert_eq!(home.create_cube_name.value, "In progress");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// Click record `index`: the messages the click emitted, and the home
    /// error afterwards. A panic here is the P2 failure mode.
    fn click(home: &mut Home, index: usize) -> (Vec<Message>, Option<String>) {
        let msgs = drain(home.update(Message::View(ViewMessage::Run(index))));
        (msgs, home.error().map(|e| e.to_string()))
    }

    fn is_run_for(msg: &Message, chain: ChainId, id: &str) -> bool {
        matches!(msg, Message::Run(_, _, c, cube) if *c == chain && cube.id == id)
    }

    #[test]
    fn anonymous_feature_refresh_recovers_and_discards_stale_denial() {
        let _guard = crate::app::session::test_guard();
        let root = CoincubeDirectory::new(tmp_datadir("anonymous-refresh"));
        GlobalSettings::update_bitcoin_blake2b_beta(&GlobalSettings::path(&root), true).unwrap();
        let (mut home, task) = Home::new_for_chain(root.clone(), None);
        drop(task);
        drop(home.update(Message::GlobalFeatureLoaded(0, false)));
        assert!(!home
            .chain_availability(ChainId::BitcoinBlake2b)
            .is_available());
        // Opening App preferences while already opted in re-checks the global
        // flag so a transient startup denial can recover without restarting.
        let recheck = home
            .recheck_global_feature_if_needed()
            .expect("opted-in home should recheck global flag");
        drop(recheck);
        let request = home.global_feature_request;
        assert_eq!(request, 1);
        drop(home.update(Message::GlobalFeatureLoaded(request, true)));
        drop(home.update(Message::GlobalFeatureLoaded(0, false)));
        assert!(home
            .chain_availability(ChainId::BitcoinBlake2b)
            .is_available());
        assert!(home.connect_account.features.is_none());
        assert!(!home.connect_account.is_authenticated());
        std::fs::remove_dir_all(root.path()).unwrap();
    }

    #[test]
    fn anonymous_global_flag_offers_local_creation_without_connect_entitlements() {
        let _guard = crate::app::session::test_guard();
        let root = CoincubeDirectory::new(tmp_datadir("anonymous-local"));
        let (mut home, task) = Home::new_for_chain(root.clone(), None);
        drop(task);
        home.connect_account.bitcoin_blake2b_opt_in = true;
        home.global_blake2b_enabled = true;
        home.refresh_displayed_networks();
        assert!(home.displayed_networks.contains(&ChainId::BitcoinBlake2b));
        assert!(home.connect_account.features.is_none());
        assert!(!home.connect_account.is_authenticated());
        assert!(!home
            .connect_chain_availability(ChainId::BitcoinBlake2b)
            .is_available());
        home.network = ChainId::BitcoinBlake2b;
        home.state = State::Cubes {
            cubes: vec![],
            create_cube: false,
            source: ChainId::BitcoinBlake2b,
        };
        // Signed out, the Create Cube journey opens as on Bitcoin; the
        // Vault comes later, from inside the Cube.
        let produced = drain(home.update(Message::View(ViewMessage::ShowCreateCube(true))));
        assert!(!produced
            .iter()
            .any(|message| matches!(message, Message::Install(..))));
        assert!(home.error.is_none());
        assert!(home.showing_create_form());
        home.connect_account.bitcoin_blake2b_opt_in = false;
        home.refresh_displayed_networks();
        assert!(!home.displayed_networks.contains(&ChainId::BitcoinBlake2b));
        std::fs::remove_dir_all(root.path()).unwrap();
    }

    #[test]
    fn global_beta_requires_both_switches_and_blocks_direct_entry() {
        let dir = tmp_datadir("global-beta-gate");
        let root = CoincubeDirectory::new(dir.clone());
        let mut home = Home::new(root.clone(), Some(Network::Bitcoin)).0;
        let cube = CubeSettings::new("Source".into(), Network::Bitcoin).with_vault(
            settings::VaultIdentity {
                wallet_id: settings::WalletId::new("source".into(), Some(1)),
                fingerprint: None,
            },
        );
        home.state = State::Cubes {
            cubes: vec![cube],
            create_cube: false,
            source: ChainId::Bitcoin,
        };
        super::tests::enable_btcb2(&mut home);
        for server in [false, true] {
            home.connect_account.features = Some(
                serde_json::from_value(serde_json::json!({
                    "plans": [], "bitcoinBlake2bEnabled": server,
                }))
                .unwrap(),
            );
            for opted_in in [false, true] {
                home.connect_account.bitcoin_blake2b_opt_in = opted_in;
                home.refresh_displayed_networks();
                assert_eq!(
                    home.displayed_networks.contains(&ChainId::BitcoinBlake2b),
                    server && opted_in
                );
                if !(server && opted_in) {
                    assert!(drain(home.update(Message::View(ViewMessage::SelectNetwork(
                        ChainId::BitcoinBlake2b
                    ))))
                    .is_empty());
                    assert_eq!(home.network, ChainId::Bitcoin);
                }
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn global_settings_reload_rechecks_blake2b_feature_and_refreshes_sibling_home() {
        let dir = tmp_datadir("global-beta-tabs");
        let root = CoincubeDirectory::new(dir.clone());
        let mut home = Home::new(root.clone(), Some(Network::Bitcoin)).0;
        let mut sibling = Home::new(root.clone(), Some(Network::Bitcoin)).0;
        super::tests::enable_btcb2(&mut home);
        super::tests::enable_btcb2(&mut sibling);
        home.connect_account.bitcoin_blake2b_opt_in = false;
        sibling.connect_account.bitcoin_blake2b_opt_in = false;
        let path = GlobalSettings::path(&root);
        GlobalSettings::update_bitcoin_blake2b_beta(&path, true).unwrap();
        let before_req = home.global_feature_request;
        drop(home.reload_global_settings());
        assert_eq!(home.global_feature_request, before_req + 1);
        drop(sibling.reload_global_settings());
        assert!(sibling
            .connect_chain_availability(ChainId::BitcoinBlake2b)
            .is_available());
        home.network = ChainId::BitcoinBlake2b;
        sibling.network = ChainId::BitcoinBlake2b;
        GlobalSettings::update_bitcoin_blake2b_beta(&path, false).unwrap();
        drop(home.reload_global_settings());
        drop(sibling.reload_global_settings());
        assert_eq!(home.network, ChainId::Bitcoin);
        assert_eq!(sibling.network, ChainId::Bitcoin);
        assert!(!sibling
            .displayed_networks
            .contains(&ChainId::BitcoinBlake2b));
        assert!(
            !Home::new(root, Some(Network::Bitcoin))
                .0
                .connect_account
                .bitcoin_blake2b_opt_in
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn launcher_motion_observation_updates_open_home_without_overwriting_choice() {
        use crate::app::settings::preferences::{LauncherStyle, PreferenceChange};

        let dir = tmp_datadir("launcher-system-motion");
        let root = CoincubeDirectory::new(dir.clone());
        let path = GlobalSettings::path(&root);
        GlobalSettings::save_preference(
            &path,
            PreferenceChange::LauncherStyle(LauncherStyle::Cubes),
        )
        .unwrap();
        let mut home = Home::new(root.clone(), Some(Network::Bitcoin)).0;
        home.set_system_reduces_motion(Some(false));
        assert_eq!(home.catalog.mode, launcher_catalog::LauncherMode::Cubes);
        home.set_system_reduces_motion(Some(true));
        assert_eq!(home.catalog.mode, launcher_catalog::LauncherMode::List);
        home.set_system_reduces_motion(Some(false));
        assert_eq!(home.catalog.mode, launcher_catalog::LauncherMode::Cubes);
        assert_eq!(
            GlobalSettings::load_preferences(&path)
                .unwrap()
                .launcher_style,
            LauncherStyle::Cubes
        );

        // A `motion_preference` saved by an older build no longer overrides the OS.
        let mut raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        raw["motion_preference"] = "reduced".into();
        std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
        drop(home.reload_global_settings());
        assert_eq!(home.catalog.mode, launcher_catalog::LauncherMode::Cubes);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn global_settings_network_reset_scrubs_staged_creation_and_recovery() {
        let dir = tmp_datadir("global-settings-creation");
        let mut home = Home::new(CoincubeDirectory::new(dir.clone()), Some(Network::Signet)).0;
        home.network = ChainId::Signet;
        home.developer_mode = true;
        home.creation_backup_words = Some(zeroize::Zeroizing::new(vec!["synthetic".into()]));
        home.recovery_words[0] = zeroize::Zeroizing::new("synthetic".to_string());
        home.state = State::CreationBackup(CreationBackupStep::Choice);
        home.creating_cube = true;
        home.create_network_menu = true;
        home.create_network_selection_pending = true;
        drop(home.reload_global_settings());
        assert_eq!(home.network, ChainId::Bitcoin);
        assert!(!home.create_network_menu);
        assert!(!home.create_network_selection_pending);
        assert!(matches!(home.state, State::Unchecked));
        drop(home.update(Message::Checked {
            for_chain: ChainId::Bitcoin,
            res: Ok(State::NoCube { create_cube: false }),
        }));
        assert!(!home.showing_create_journey());
        assert!(!home.create_network_menu);
        assert!(home.creation_backup_words.is_none());
        assert!(home.recovery_words.iter().all(|word| word.is_empty()));
        assert!(!home.creating_cube);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unavailable_network_renders_modern_shell_with_app_preferences_action() {
        let dir = tmp_datadir("unavailable-network-view");
        let mut home = Home::new(CoincubeDirectory::new(dir.clone()), Some(Network::Bitcoin)).0;
        home.advisory_notice = None;
        home.network = ChainId::BitcoinBlake2b;
        home.state = State::NoCube { create_cube: false };
        let labels = restore_frame::rendered_labels(home.view()).await;
        assert!(
            labels.iter().any(|l| l == "Bitcoin Blake2b"),
            "{:?}",
            labels
        );
        assert!(
            labels.iter().any(|l| l == "Back to Bitcoin"),
            "{:?}",
            labels
        );
        assert!(
            labels.iter().any(|l| l == "App preferences"),
            "{:?}",
            labels
        );
        assert!(
            labels
                .iter()
                .any(|l| l.contains("Enable its beta preference in App preferences")),
            "{:?}",
            labels
        );
        assert!(
            !labels.iter().any(|l| l == "Global Settings"),
            "{:?}",
            labels
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn recover_vault_renders_inside_restore_sheet_and_exits_cleanly() {
        let dir = tmp_datadir("recover-vault-sheet");
        let mut home = Home::new(CoincubeDirectory::new(dir.clone()), Some(Network::Bitcoin)).0;
        home.advisory_notice = None;
        super::tests::enable_btcb2(&mut home);
        home.global_blake2b_enabled = true;
        home.state = State::NoCube { create_cube: false };

        let task = home.update(Message::View(ViewMessage::ShowRecoverVault));
        assert_eq!(
            home.restore_recover_vault,
            feature_flags::RECOVER_VAULT_ENABLED
        );
        if feature_flags::RECOVER_VAULT_ENABLED {
            assert!(home.showing_create_journey());
            assert!(task.units() > 0);
        } else {
            drop(task);
            // Force-mount the sheet state to verify rendering even when the
            // compile-time flag defaults off.
            home.restore_hub = true;
            home.restore_recover_vault = true;
            home.state = State::NoCube { create_cube: true };
        }

        let labels = restore_frame::rendered_labels(home.create_journey_frame()).await;
        assert!(
            labels.iter().any(|l| l == "Import or restore"),
            "{:?}",
            labels
        );
        assert!(
            labels.iter().any(|l| l == "Recover a Vault"),
            "{:?}",
            labels
        );

        // Switching to Bitcoin Blake2b closes Recover a Vault back to Overview.
        drop(home.update(Message::View(ViewMessage::SelectNetwork(
            ChainId::BitcoinBlake2b,
        ))));
        assert!(!home.restore_recover_vault);

        // Closing the sheet resets restore_recover_vault and returns to Launcher.
        home.restore_recover_vault = true;
        drop(home.update(Message::View(ViewMessage::ShowCreateCube(false))));
        assert!(!home.restore_recover_vault);
        assert!(!home.showing_create_journey());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn authenticated_flag_controls_fork_launcher_and_its_restore() {
        let dir = tmp_datadir("fork-feature-entry");
        let mut home = Home::new(CoincubeDirectory::new(dir.clone()), Some(Network::Bitcoin)).0;
        let mut client = CoincubeClient::new();
        client.set_token("synthetic-feature-token");
        home.connect_account.install_admitted_client(client);
        home.connect_account.bitcoin_blake2b_opt_in = true;
        for flag in [None, Some(false), Some(true)] {
            home.connect_account.features = Some(
                serde_json::from_value(serde_json::json!({
                    "plans": [], "bitcoinBlake2bEnabled": flag
                }))
                .unwrap(),
            );
            home.refresh_displayed_networks();
            assert_eq!(
                home.displayed_networks.contains(&ChainId::BitcoinBlake2b),
                flag == Some(true)
            );
            assert!(!home
                .displayed_networks
                .contains(&ChainId::BitcoinBlake2bTestnet4));
            let messages = drain(home.update(Message::View(ViewMessage::SelectNetwork(
                ChainId::BitcoinBlake2b,
            ))));
            if flag != Some(true) {
                assert!(messages.is_empty());
                assert_eq!(home.network, ChainId::Bitcoin);
            } else {
                for msg in messages {
                    let _ = home.update(msg);
                }
                assert_eq!(home.network, ChainId::BitcoinBlake2b);
                assert!(!dir.join("bitcoin-blake2b").exists());
                // Creation is the Cube journey; the Vault installer's own
                // create and import routes stay closed.
                for event in [ViewMessage::CreateWallet, ViewMessage::ImportWallet] {
                    assert!(drain(home.update(Message::View(event))).is_empty());
                }
                // A Connect Cube restores from its Recovery Kit as on Bitcoin.
                let restore = drain(home.update(Message::View(
                    ViewMessage::RestoreFromRecoveryKit("synthetic".into()),
                )));
                assert!(matches!(
                    restore.as_slice(),
                    [Message::Install(
                        _,
                        ChainId::BitcoinBlake2b,
                        UserFlow::RestoreFromRecoveryKit { cube_uuid: Some(uuid) },
                        _,
                    )] if uuid == "synthetic"
                ));
                assert!(!dir.join("bitcoin-blake2b").exists());
                home.developer_mode = true;
                home.refresh_displayed_networks();
                assert!(home
                    .displayed_networks
                    .contains(&ChainId::BitcoinBlake2bTestnet4));
                let messages = drain(home.update(Message::View(ViewMessage::SelectNetwork(
                    ChainId::BitcoinBlake2bTestnet4,
                ))));
                for msg in messages {
                    let _ = home.update(msg);
                }
                assert_eq!(home.network, ChainId::BitcoinBlake2bTestnet4);
                assert!(!dir.join("bitcoin-blake2b-testnet4").exists());
            }
        }
        home.connect_account.features = None;
        assert!(drain(home.update(Message::View(ViewMessage::CreateWallet))).is_empty());
        assert!(home
            .connect_chain_availability(home.network)
            .reason()
            .is_some());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dormant_home_refuses_creation_and_recovery_before_side_effects() {
        for chain in [ChainId::BitcoinBlake2b, ChainId::BitcoinBlake2bTestnet4] {
            let dir = tmp_datadir("dormant-home");
            let mut home = Home::new_for_chain(CoincubeDirectory::new(dir.clone()), Some(chain)).0;
            assert_eq!(home.network, chain);
            assert!(!home.displayed_networks.contains(&chain));
            for event in [
                ViewMessage::CreateCube,
                ViewMessage::CreateWallet,
                ViewMessage::ImportWallet,
                ViewMessage::SubmitRecovery,
                ViewMessage::ShowCreateCube(true),
                ViewMessage::TogglePasskeyMode(true),
            ] {
                assert!(drain(home.update(Message::View(event))).is_empty());
                assert!(home.error().is_some());
                assert!(!home.creating_cube);
                assert!(home.pending_cube_id.is_none());
                assert!(home.creation_backup_words.is_none());
                assert!(!dir.join(chain.dir_name()).exists());
                assert!(!dir.join(chain.bitcoin_network().to_string()).exists());
            }
            let _ = home.view();
            home.developer_mode = false;
            let _ = home.update(Message::View(ViewMessage::SelectNetwork(ChainId::Bitcoin)));
            assert_eq!(home.network, ChainId::Bitcoin);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn a_direct_dormant_selection_cannot_change_the_active_chain() {
        let dir = tmp_datadir("dormant-selection");
        let mut home = Home::new(CoincubeDirectory::new(dir.clone()), Some(Network::Bitcoin)).0;
        home.developer_mode = true;
        assert!(drain(home.update(Message::View(ViewMessage::SelectNetwork(
            ChainId::BitcoinBlake2b
        ))))
        .is_empty());
        assert_eq!(home.network, ChainId::Bitcoin);
        assert!(home.error().is_some());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn home_installer_handoff_retains_selected_chain() {
        let dir = tmp_datadir("installer-chain");
        let mut home = Home::new(CoincubeDirectory::new(dir.clone()), Some(Network::Bitcoin)).0;
        home.developer_mode = true;
        home.network = ChainId::Testnet4;
        let messages = drain(home.update(Message::View(ViewMessage::CreateWallet)));
        assert!(matches!(
            messages.as_slice(),
            [Message::Install(
                _,
                ChainId::Testnet4,
                UserFlow::CreateWallet,
                _
            )]
        ));
        assert!(!dir.join("testnet4").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_probe_stamps_the_list_with_the_directory_it_was_read_from() {
        let dir = bitcoin_datadir_with(vec![record("main", ChainId::Bitcoin)]);
        let home = loaded_home(&dir);
        match &home.state {
            State::Cubes { cubes, source, .. } => {
                assert_eq!(*source, ChainId::Bitcoin);
                assert_eq!(cubes.len(), 1);
            }
            other => panic!("expected the Cube list, got {:?}", other),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_ordinary_bitcoin_cube_still_opens() {
        let dir = bitcoin_datadir_with(vec![record("main", ChainId::Bitcoin)]);
        let mut home = loaded_home(&dir);
        let (msgs, error) = click(&mut home, 0);
        assert_eq!(error, None);
        assert!(
            msgs.iter().any(|m| is_run_for(m, ChainId::Bitcoin, "main")),
            "expected a Run for the Bitcoin Cube"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The reviewer's reproduction: records in `bitcoin/settings.json`
    /// claiming another chain. With the claimed chain's config absent this
    /// used to panic on `expect("Already checked")` before any refusal.
    #[test]
    fn a_record_claiming_another_chain_is_refused_not_panicked_when_its_config_is_absent() {
        for claimed in [
            ChainId::BitcoinBlake2b,
            ChainId::BitcoinBlake2bTestnet4,
            ChainId::Signet,
        ] {
            let dir = bitcoin_datadir_with(vec![
                record("main", ChainId::Bitcoin),
                record("claimant", claimed),
            ]);
            assert!(!dir.join(claimed.dir_name()).exists());
            let mut home = loaded_home(&dir);
            // Both records are listed (the probe does not validate them).
            assert!(matches!(&home.state, State::Cubes { cubes, .. } if cubes.len() == 2));

            let (msgs, error) = click(&mut home, 1);
            assert!(
                msgs.is_empty(),
                "{:?}: a refused click must emit nothing",
                claimed
            );
            let error = error.unwrap_or_else(|| panic!("{:?}: no home error", claimed));
            assert!(error.contains(claimed.label()), "{}", error);
            assert!(error.contains(ChainId::Bitcoin.label()), "{}", error);
            // Refused for *where it was found*, before the dormant question.
            assert!(!error.contains(BTCB2_DORMANT_REASON));
            // Nothing was created for the claimed chain either.
            assert!(!dir.join(claimed.dir_name()).exists());

            // The ordinary Cube beside it is unaffected (the banner from the
            // refused click is dismissed first — Home keeps it until the next
            // action clears it, as for every other error).
            home.error = None;
            let (msgs, error) = click(&mut home, 0);
            assert_eq!(error, None);
            assert!(msgs.iter().any(|m| is_run_for(m, ChainId::Bitcoin, "main")));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// With the claimed chain's config *present* the record is still refused:
    /// the decision is about the directory the record came from, not about
    /// whether the file its claim points at happens to exist.
    #[test]
    fn a_record_claiming_another_chain_is_refused_even_when_its_config_exists() {
        for claimed in [ChainId::BitcoinBlake2b, ChainId::Signet] {
            let dir = bitcoin_datadir_with(vec![record("claimant", claimed)]);
            let other = dir.join(claimed.dir_name());
            std::fs::create_dir_all(&other).unwrap();
            app::Config::new(true)
                .to_file(&other.join(app::config::DEFAULT_FILE_NAME))
                .unwrap();
            let mut home = loaded_home(&dir);
            let (msgs, error) = click(&mut home, 0);
            assert!(msgs.is_empty(), "{:?}", claimed);
            let error = error.expect("home error");
            assert!(
                error.contains(claimed.label()) && error.contains("Bitcoin folder"),
                "{}",
                error
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A list genuinely read from a BTCB2 directory (unreachable through the
    /// launcher today, which is typed on `bitcoin::Network`, but the handler
    /// must not depend on that): the record agrees with its directory and is
    /// refused for the dormant runtime, without reading any config.
    #[test]
    fn a_dormant_chain_record_in_its_own_directory_is_refused_for_the_runtime() {
        let dir = tmp_datadir("dormant");
        let mut home = Home::new(CoincubeDirectory::new(dir.clone()), Some(Network::Bitcoin)).0;
        for chain in [ChainId::BitcoinBlake2b, ChainId::BitcoinBlake2bTestnet4] {
            home.state = State::Cubes {
                cubes: vec![record("fork", chain)],
                create_cube: false,
                source: chain,
            };
            home.error = None;
            let (msgs, error) = click(&mut home, 0);
            assert!(msgs.is_empty(), "{:?}", chain);
            assert_eq!(
                error.as_deref(),
                Some("Bitcoin Blake2b is unavailable. Enable its beta preference in App preferences and verify feature availability."),
                "{:?}",
                chain
            );
            assert!(
                !dir.join(chain.dir_name()).exists(),
                "no config was read or created"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A probe result that arrives for a network the user has already
    /// switched away from must not replace the current list (its `source`
    /// would then disagree with `self.network`).
    #[test]
    fn a_stale_probe_result_for_another_network_is_dropped() {
        let dir = bitcoin_datadir_with(vec![record("main", ChainId::Bitcoin)]);
        let mut home = loaded_home(&dir);
        let before = format!("{:?}", home.state);

        let _ = home.update(Message::Checked {
            for_chain: ChainId::Signet,
            res: Ok(State::Cubes {
                cubes: vec![record("stale", ChainId::Signet)],
                create_cube: false,
                source: ChainId::Signet,
            }),
        });
        assert_eq!(
            format!("{:?}", home.state),
            before,
            "stale result replaced the list"
        );
        assert_eq!(home.error(), None);

        // A stale *error* is dropped too.
        let _ = home.update(Message::Checked {
            for_chain: ChainId::Signet,
            res: Err("boom".to_string()),
        });
        assert_eq!(home.error(), None);

        // …while a fresh result for the current network is applied.
        let _ = home.update(Message::Checked {
            for_chain: ChainId::Bitcoin,
            res: Ok(State::NoCube { create_cube: false }),
        });
        assert!(matches!(home.state, State::NoCube { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Launcher's catch-up registers a never-registered Cube with its
    /// locally regenerated mark number, which the server keeps when it
    /// creates the row (API CA1); at 0 it sends none.
    #[tokio::test]
    async fn catch_up_registration_sends_the_cubes_mark_number() {
        use httpmock::{Method::POST, MockServer};
        let server = MockServer::start_async().await;
        let avatar = server.mock(|when, then| {
            when.path_contains("/avatar");
            then.status(410);
        });
        let client = crate::services::coincube::CoincubeClient::for_test(server.base_url());
        let mut cube = CubeSettings::new("Mark".into(), crate::chain::ChainId::Bitcoin);
        cube.mark_variation = 3;
        let mut with_mark = server.mock(|when, then| {
            when.method(POST)
                .path("/api/v1/connect/cubes")
                .json_body_partial(r#"{ "markVariation": 3 }"#);
            then.status(503);
        });
        assert!(Home::sync_catch_up_cube(&client, &cube, None)
            .await
            .is_err());
        with_mark.assert();
        with_mark.delete();

        cube.mark_variation = 0;
        let without_mark = server.mock(|when, then| {
            when.method(POST)
                .path("/api/v1/connect/cubes")
                .matches(|request| {
                    request
                        .body
                        .as_ref()
                        .is_none_or(|body| !String::from_utf8_lossy(body).contains("markVariation"))
                });
            then.status(503);
        });
        assert!(Home::sync_catch_up_cube(&client, &cube, None)
            .await
            .is_err());
        without_mark.assert();
        avatar.assert_hits(0);
    }

    /// The catch-up registration also sends a locally chosen style (API
    /// CA6, create-only like the number); Rings, and a number this build does
    /// not know, send none.
    #[tokio::test]
    async fn catch_up_registration_sends_the_cubes_mark_style() {
        use httpmock::{Method::POST, MockServer};
        let server = MockServer::start_async().await;
        let client = crate::services::coincube::CoincubeClient::for_test(server.base_url());
        let mut cube = CubeSettings::new("Style".into(), crate::chain::ChainId::Bitcoin);
        cube.mark_style = 2;
        let mut with_style = server.mock(|when, then| {
            when.method(POST)
                .path("/api/v1/connect/cubes")
                .json_body_partial(r#"{ "markStyle": 2 }"#);
            then.status(503);
        });
        assert!(Home::sync_catch_up_cube(&client, &cube, None)
            .await
            .is_err());
        with_style.assert();
        with_style.delete();

        for style in [0, 9] {
            cube.mark_style = style;
            let mut without_style = server.mock(|when, then| {
                when.method(POST)
                    .path("/api/v1/connect/cubes")
                    .matches(|request| {
                        request
                            .body
                            .as_ref()
                            .is_none_or(|body| !String::from_utf8_lossy(body).contains("markStyle"))
                    });
                then.status(503);
            });
            assert!(Home::sync_catch_up_cube(&client, &cube, None)
                .await
                .is_err());
            without_style.assert();
            without_style.delete();
        }
    }

    #[tokio::test]
    async fn cold_start_session_revoked_logout_scrubs_connect_cache_without_loaded_user() {
        use crate::services::connect::client::{
            auth::AccessTokenResponse,
            cache::{update_connect_cache, CacheAccountAction, ConnectCache},
        };
        use iced::futures::StreamExt;

        let root = tempfile::tempdir().unwrap();
        let datadir = CoincubeDirectory::new(root.path().to_path_buf());
        let btc_dir = datadir.network_directory(crate::chain::ChainId::Bitcoin);
        std::fs::create_dir_all(btc_dir.path()).unwrap();

        let seeded = AccessTokenResponse {
            access_token: format!("tok-{}", uuid::Uuid::new_v4()),
            refresh_token: format!("ref-{}", uuid::Uuid::new_v4()),
            expires_at: chrono::Utc::now().timestamp() + 3600,
        };
        update_connect_cache(
            &btc_dir,
            &seeded,
            "coldstart@example.invalid",
            CacheAccountAction::NewLogin,
        )
        .await
        .unwrap();

        let (mut home, _) = Home::new(datadir, None);
        assert!(home.connect_account.user.is_none());
        assert!(home.connect_account.session_email().is_none());
        // Cold start restores by refreshing the saved session; Connect then
        // refuses it. The refresh token identifies the session that ended.
        drop(
            home.connect_account
                .update_message(ConnectAccountMessage::RefreshSession {
                    refresh_token: seeded.refresh_token.clone(),
                }),
        );

        let task = home.update(Message::View(ViewMessage::ConnectAccount(
            ConnectAccountMessage::SessionRevokedLogOut,
        )));
        if let Some(mut stream) = iced_runtime::task::into_stream(task) {
            while stream.next().await.is_some() {}
        }

        let after = ConnectCache::from_file(&btc_dir).unwrap();
        assert!(after.active_account().is_none());
        let acct = after
            .accounts
            .iter()
            .find(|a| a.email == "coldstart@example.invalid")
            .unwrap();
        assert!(acct.tokens.access_token.is_empty());
        assert!(acct.tokens.refresh_token.is_empty());
        assert_eq!(acct.tokens.expires_at, 0);
    }

    /// An admitted Home refuses a replacement login with `PreserveSavedSession`.
    /// That clear must not scrub a `connect.json` whose tokens match the panel.
    #[tokio::test]
    async fn admitted_home_preserves_matching_connect_cache_on_replacement_refusal() {
        use crate::services::connect::client::{
            auth::AccessTokenResponse,
            cache::{update_connect_cache, CacheAccountAction, ConnectCache},
        };
        use iced::futures::StreamExt;

        let root = tempfile::tempdir().unwrap();
        let datadir = CoincubeDirectory::new(root.path().to_path_buf());
        let btc_dir = datadir.network_directory(crate::chain::ChainId::Bitcoin);
        std::fs::create_dir_all(btc_dir.path()).unwrap();

        let seeded = AccessTokenResponse {
            access_token: format!("tok-{}", uuid::Uuid::new_v4()),
            refresh_token: format!("ref-{}", uuid::Uuid::new_v4()),
            expires_at: chrono::Utc::now().timestamp() + 3600,
        };
        update_connect_cache(
            &btc_dir,
            &seeded,
            "admitted@example.invalid",
            CacheAccountAction::NewLogin,
        )
        .await
        .unwrap();

        let (mut home, _) = Home::new(datadir, None);
        let mut client = CoincubeClient::new();
        client.set_token(&seeded.access_token);
        home.connect_account.install_admitted_client(client);

        let task = home.update(Message::View(ViewMessage::ConnectAccount(
            ConnectAccountMessage::RefreshSession {
                refresh_token: seeded.refresh_token.clone(),
            },
        )));
        if let Some(mut stream) = iced_runtime::task::into_stream(task) {
            while stream.next().await.is_some() {}
        }

        assert!(home.connect_account.client.token().is_none());
        assert!(home.connect_account.requires_authenticated_reopen());
        let after = ConnectCache::from_file(&btc_dir).unwrap();
        let acct = after
            .accounts
            .iter()
            .find(|a| a.email == "admitted@example.invalid")
            .unwrap();
        assert_eq!(acct.tokens.access_token, seeded.access_token);
        assert_eq!(acct.tokens.refresh_token, seeded.refresh_token);
        assert_eq!(acct.tokens.expires_at, seeded.expires_at);
        assert_eq!(
            after.active_email.as_deref(),
            Some("admitted@example.invalid")
        );
    }

    #[test]
    fn delete_cube_modal_blocks_deleting_active_decoy_cube_with_mundane_copy() {
        use crate::app::settings::CubeSettings;
        use crate::chain::ChainId;
        use crate::services::duress::DuressLocalState;

        let root = tempfile::tempdir().unwrap();
        let datadir = CoincubeDirectory::new(root.path().to_path_buf());
        DuressLocalState {
            enrolled: true,
            active: true,
            decoy_session_active: true,
            decoy_cube_id: Some("decoy-cube-protected".into()),
            ..Default::default()
        }
        .save(root.path())
        .unwrap();

        let decoy_cube = CubeSettings::new_with_raw_id(
            "decoy-cube-protected".into(),
            "Spending".into(),
            ChainId::Bitcoin,
        );
        let (mut home, _) = Home::new(
            datadir.clone(),
            Some(coincube_core::miniscript::bitcoin::Network::Bitcoin),
        );
        home.state = State::Cubes {
            cubes: vec![decoy_cube.clone()],
            create_cube: false,
            source: ChainId::Bitcoin,
        };

        // 1. `show_delete_modal` blocks opening the delete modal for the active Decoy Cube.
        let _ = home.update(Message::View(ViewMessage::DeleteCube(
            DeleteCubeMessage::ShowModal(0),
        )));
        assert!(
            home.delete_cube_modal.is_none(),
            "active Decoy Cube must not open delete modal"
        );
        let err = home
            .error
            .as_deref()
            .expect("mundane error should be surfaced");
        assert!(
            !err.to_ascii_lowercase().contains("duress")
                && !err.to_ascii_lowercase().contains("decoy"),
            "error copy must contain zero duress/decoy telltales: {}",
            err
        );

        // 2. Direct `DeleteCubeModal::delete` also refuses defensively.
        let mut modal = DeleteCubeModal::new(
            decoy_cube,
            datadir.network_directory(ChainId::Bitcoin),
            root.path().to_path_buf(),
            None,
            Some(false),
            false,
        );
        let _ = modal.delete();
        let modal_err = modal
            .warning
            .as_ref()
            .expect("DeleteCubeModal::delete must refuse active Decoy Cube")
            .to_string();
        assert!(
            !modal_err.to_ascii_lowercase().contains("duress")
                && !modal_err.to_ascii_lowercase().contains("decoy"),
            "modal error copy must contain zero duress/decoy telltales: {}",
            modal_err
        );
    }
}
