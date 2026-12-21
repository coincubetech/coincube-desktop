//! Cube Recovery Kit state machine + message handler.
//!
//! The state is held as a sub-struct on `GeneralSettingsState` so that
//! the existing local-paper-backup flow (`BackupSeedState`) coexists
//! untouched — the two features live side-by-side per the plan (§1).
//!
//! Dispatch uses the same pattern as `state::connect::cube_members`:
//! the handler is a free function, and the parent (App-level) injects
//! the authenticated `CoincubeClient`, the Connect-numeric cube id,
//! and the live `Wallet` because those are not reachable from the
//! generic `State::update` trait signature.
//!
//! See `plans/PLAN-cube-recovery-kit-desktop.md` §2.3 (state machine)
//! and §2.4 (card rendering).

use std::sync::Arc;

#[cfg(test)]
use coincube_core::miniscript::bitcoin::Network;
use coincube_core::wallet_descriptor::ImportedWalletDescriptor;
use iced::Task;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::app::cache::Cache;
use crate::app::message::Message;
use crate::app::settings::{self, update_settings_file};
use crate::app::view;
use crate::app::view::settings::general::backup_overview;
use crate::app::view::{
    PhoneKeyOutcome, PhoneSealOutcome, RecoveryKitMessage, RecoveryKitMode,
    RecoveryKitUploadOutcome, RecoveryProtectionMode, RemoveFailure,
};
use crate::app::wallet::Wallet;
use crate::chain::ChainId;
use crate::daemon::Daemon;
use crate::feature_flags;
use crate::pin_input::PinInput;
use crate::services::coincube::{
    CoincubeClient, CoincubeError, RecoveryKit as ApiRecoveryKit, RecoveryKitStatus,
    RECOVERY_KIT_SCHEME_AES_256_GCM,
};
use crate::services::connect::crypto::CubeEncryptionKey;
use crate::services::inheritance::{
    find_owner_self_recipient, resolve_owner_self_recipient, seal_and_upload_owner_self_resolved,
    OwnerSelfError, ResolvedOwnerSelf,
};
use crate::services::recovery::{
    self, DescriptorBlob, DescriptorBlobCube, DescriptorBlobSigner, DescriptorBlobVault,
    ImportedDescriptorBlob, ImportedDescriptorBlobWallet, KdfParams, RecoveredWalletBlob, SeedBlob,
    SeedBlobCube, SeedBlobMnemonic, BLOB_VERSION, MIN_PASSWORD_LEN,
};

/// Live source for the imported half of a Recovery Kit. The daemon is queried
/// when the upload starts so a just-issued address cannot be omitted from the
/// backed-up allocation high-water mark.
#[derive(Clone)]
pub struct ImportedBackupSource {
    pub import_operation_id: uuid::Uuid,
    pub imported_claim_source: Option<Box<crate::app::settings::bitcoin_import::ImportedClaimPair>>,
    pub signer_metadata: Option<crate::app::settings::WalletSettings>,
    pub descriptor: ImportedWalletDescriptor,
    pub name: String,
    pub birthday: u32,
    pub initial_lookahead: u32,
    pub chain: ChainId,
    pub daemon: Arc<dyn Daemon + Send + Sync>,
}

#[cfg(test)]
mod seed_export_duress_tests {
    use super::*;

    #[test]
    fn cancelled_kit_rejects_late_seed_words() {
        let cache = Cache::default();
        let mut kit = RecoveryKit::new();
        let attempt = crate::app::cache::AppGeneration::next();
        kit.flow = RecoveryKitState::PinEntry {
            mode: RecoveryKitMode::Create,
            error: None,
        };
        kit.pin_attempt = Some(attempt);
        kit.pin.digits = ["9".into(), "9".into(), "9".into(), "9".into()];
        let run = |kit: &mut RecoveryKit, message| {
            update_with_imported(
                kit,
                message,
                &cache,
                "destination",
                SeedSource::Mnemonic,
                None,
                None,
                None,
                None,
            )
        };
        drop(run(&mut kit, RecoveryKitMessage::Cancel));
        drop(run(
            &mut kit,
            RecoveryKitMessage::PinVerifiedAttempt(
                attempt,
                Ok(Zeroizing::new(vec!["abandon".into(); 12])),
            ),
        ));
        assert!(matches!(kit.flow, RecoveryKitState::None));
        assert!(kit.pin_attempt.is_none());
        assert_eq!(kit.pin.value().as_str(), "");
    }

    #[test]
    fn kit_second_submit_cannot_start_another_pin_trial() {
        let cache = Cache::default();
        let mut kit = RecoveryKit::new();
        let attempt = crate::app::cache::AppGeneration::next();
        kit.flow = RecoveryKitState::PinEntry {
            mode: RecoveryKitMode::Create,
            error: None,
        };
        kit.pin_attempt = Some(attempt);
        kit.pin.digits = ["1".into(), "2".into(), "3".into(), "4".into()];
        assert_eq!(verify_pin(&mut kit, &cache, "destination").units(), 0);
        assert_eq!(kit.pin_attempt, Some(attempt));
    }
}

impl ImportedBackupSource {
    async fn snapshot(&self, cube_uuid: &str) -> Result<ImportedDescriptorBlob, String> {
        let info = self.daemon.get_info().await.map_err(|e| e.to_string())?;
        let expected_identity = self
            .descriptor
            .identity(self.chain)
            .map_err(|e| e.to_string())?
            .to_string();
        let status = info.imported_wallet.ok_or_else(|| {
            "Imported wallet status is unavailable; reopen this Cube and retry".to_string()
        })?;
        if !imported_snapshot_matches(
            &status,
            info.chain_id,
            &expected_identity,
            self.chain,
            self.birthday,
            self.initial_lookahead,
        ) {
            return Err(
                "Imported wallet identity changed; reopen this Cube before backing it up".into(),
            );
        }
        ImportedDescriptorBlob::new_with_pair(
            cube_uuid.to_string(),
            self.chain,
            ImportedDescriptorBlobWallet {
                name: self.name.clone(),
                descriptor: self.descriptor.clone(),
                birthday: self.birthday,
                initial_lookahead: self.initial_lookahead,
                receive_index: info.receive_index,
                change_index: info.change_index,
            },
            self.imported_claim_source.clone(),
            self.signer_metadata.clone(),
            Some(self.import_operation_id),
        )
    }
}

fn imported_snapshot_matches(
    status: &coincubed::commands::ImportedWalletSync,
    reported_chain: Option<ChainId>,
    expected_identity: &str,
    chain: ChainId,
    birthday: u32,
    initial_lookahead: u32,
) -> bool {
    reported_chain == Some(chain)
        && status.chain_id == chain
        && status.wallet_identity == expected_identity
        && status.birthday == birthday
        && status.initial_lookahead == initial_lookahead
}

fn imported_attachment_error(
    cube: &settings::CubeSettings,
    source: Option<(&ImportedWalletDescriptor, u32, u32, ChainId)>,
) -> Option<&'static str> {
    let attachment = cube
        .bitcoin_import
        .as_ref()
        .and_then(|intent| intent.active_attachment());
    match (attachment, source) {
        (Some(_), None) => Some(IMPORTED_BACKUP_SOURCE_UNAVAILABLE),
        (Some(attachment), Some((descriptor, birthday, lookahead, chain)))
            if cube.network == chain
                && &attachment.descriptor == descriptor
                && attachment.birthday == birthday
                && attachment.initial_lookahead == lookahead =>
        {
            None
        }
        (Some(_), Some(_)) | (None, Some(_)) => {
            Some("The imported wallet attachment changed; reopen this Cube before backing it up.")
        }
        (None, None) => None,
    }
}

fn imported_backup_source_error(
    cache: &Cache,
    local_cube_id: &str,
    imported: Option<&ImportedBackupSource>,
) -> Option<&'static str> {
    let Some(cube) = lookup_cube(cache, local_cube_id) else {
        return (cache.has_imported_bitcoin || imported.is_some())
            .then_some("Could not verify this Cube's imported wallet attachment.");
    };
    imported_attachment_error(
        &cube,
        imported.map(|source| {
            (
                &source.descriptor,
                source.birthday,
                source.initial_lookahead,
                source.chain,
            )
        }),
    )
}

const IMPORTED_BACKUP_SOURCE_UNAVAILABLE: &str =
    "Open the imported Bitcoin wallet before updating its Recovery Kit.";

/// How this Cube's seed is re-obtained for the Kit. Both shapes can produce
/// it; they differ only in the ceremony that unlocks it — a PIN and an Argon2id
/// pass over the seed file, or a WebAuthn assertion and an HKDF.
///
/// Both re-prompt. The open Cube's signer is already in `app::session`, so
/// neither prompt is fetching something we do not have; both are asking for
/// **consent** to export the master seed to Connect, which is not the same act
/// as opening the wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedSource {
    Mnemonic,
    Passkey,
}

/// Snapshot of the user's `PasswordEntry` inputs at the moment they
/// hit Submit. Carried through `Uploading` so a transient upload
/// failure can restore the entry screen without making the user
/// re-type their password (and, for mnemonic cubes, re-enter their
/// PIN to re-decrypt the mnemonic).
///
/// `Debug` is manual — the derived version would deref through
/// `Zeroizing<String>` / `Zeroizing<Vec<String>>` and print the
/// password and mnemonic words in plaintext to any `{:?}` site,
/// which defeats the whole reason those fields are Zeroizing-wrapped
/// in the first place. Keep the manual impl in sync with the fields.
pub struct PasswordEntryPending {
    pub mode: RecoveryKitMode,
    pub mnemonic: Option<Zeroizing<Vec<String>>>,
    pub password: Zeroizing<String>,
    pub confirm: Zeroizing<String>,
    pub acknowledged: bool,
}

impl std::fmt::Debug for PasswordEntryPending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordEntryPending")
            .field("mode", &self.mode)
            .field("mnemonic", &self.mnemonic.as_ref().map(|_| "<redacted>"))
            .field("password", &"<redacted>")
            .field("confirm", &"<redacted>")
            .field("acknowledged", &self.acknowledged)
            .finish()
    }
}

/// Auto-detection status of the owner's `owner-self` Keychain recovery key,
/// shown on the protection-choice screen. The check runs automatically on
/// entry (and via the "Check again" link); its result gates the phone options —
/// "Use my phone" / "Use both" are only selectable while `Present`. Registration
/// is phone-initiated (COIN-390): the desktop only *detects* whether the
/// Keychain app has minted + registered the key yet.
#[derive(Debug, Clone)]
pub enum PhoneKey {
    /// Detection request in flight.
    Checking,
    /// A registered `owner-self` key exists — phone options are enabled.
    Present,
    /// No key registered yet — phone options disabled, with guidance to create
    /// one in the Keychain app under the same Connect account.
    Absent,
    /// Detection failed (network / auth / not signed in). Shown inline; the
    /// "Check again" link lets the user retry.
    Error(String),
}

/// The actual UI state of the wizard. `None` = card view; any other
/// variant = wizard is taking over the settings page.
///
/// `Debug` is manual — the `PasswordEntry` variant holds the live
/// password/confirm inputs and (for mnemonic cubes) the decrypted
/// mnemonic; a derived `Debug` would print all three in plaintext.
/// `Uploading` is also manual because it carries `PasswordEntryPending`
/// which has its own redacting impl we want to delegate to. Other
/// variants are non-sensitive and get straightforward formatting.
pub enum RecoveryKitState {
    None,
    PinEntry {
        mode: RecoveryKitMode,
        error: Option<String>,
    },
    /// Protection-mode choice (PLAN-owner-keychain-recovery PR 2). Only reached
    /// when `OWNER_KEYCHAIN_RECOVERY_ENABLED`; with the flag off the wizard goes
    /// straight to `PasswordEntry` as before. Carries the unlocked mnemonic
    /// (mnemonic cubes) so the phone seal can build the seed blob without
    /// re-asking for the PIN. `Debug` is manual to redact the mnemonic.
    ProtectionChoice {
        mode: RecoveryKitMode,
        mnemonic: Option<Zeroizing<Vec<String>>>,
        /// Auto-detection status of the owner's phone (`owner-self`) key. Gates
        /// whether the phone/both options are selectable.
        phone: PhoneKey,
        /// Seal-preflight error (e.g. a settings read failing after the user
        /// picks Phone/Both). Distinct from a `PhoneKey::Error` detection
        /// failure — this is a later-stage error surfaced inline.
        error: Option<String>,
    },
    /// In-flight phone seal+upload (PR 2). Reached from `ProtectionChoice` (phone
    /// only) or chained after a password upload (the "Both" mode).
    PhoneSealing {
        mode: RecoveryKitMode,
    },
    /// Fetching and opening the phone recovery key before anything is sealed
    /// (CDSK-79 D1). Carries the unlocked mnemonic on to the verification step.
    PhonePreparing {
        mode: RecoveryKitMode,
        mnemonic: Option<Zeroizing<Vec<String>>>,
    },
    /// The owner compares the key's verification code with COINCUBE Mobile and,
    /// for a Full-Cube key, agrees to seal the Master Seed Phrase to it
    /// (CDSK-79 D1). Skipped when the key matches the Cube's stored pin.
    PhoneVerify {
        mode: RecoveryKitMode,
        mnemonic: Option<Zeroizing<Vec<String>>>,
        resolved: ResolvedOwnerSelf,
        /// A different key was checked before: say so.
        key_changed: bool,
        code_confirmed: bool,
        seed_confirmed: bool,
    },
    /// A passkey Cube's stand-in for `PinEntry`: the system Touch ID sheet is
    /// up, re-authenticating so the Kit can carry the master seed (**I11**).
    ///
    /// There is no input to collect here — the prompt is the system's — so this
    /// carries only the mode, which the shared `PinVerified` handler reads back
    /// out when the seed arrives.
    PasskeyReauth {
        mode: RecoveryKitMode,
    },
    PasswordEntry {
        mode: RecoveryKitMode,
        /// Present for mnemonic cubes once PIN has been verified. `None`
        /// for passkey cubes (descriptor-only upload).
        mnemonic: Option<Zeroizing<Vec<String>>>,
        password: Zeroizing<String>,
        confirm: Zeroizing<String>,
        /// "I've written this down" gate — Submit is inert until true.
        acknowledged: bool,
        error: Option<String>,
    },
    /// In-flight upload. Carries the pending `PasswordEntry` snapshot
    /// so we can restore the entry screen intact if the upload fails —
    /// previously the user had to re-type their password (and PIN) on
    /// every transient network error.
    Uploading {
        pending: PasswordEntryPending,
    },
    Completed {
        updated_at: String,
        now_has_seed: bool,
        now_has_descriptor: bool,
    },
    /// The kit file is being sealed (CDSK-13). Carries the password step's
    /// inputs, as `Uploading` does, so a failed seal returns to it intact.
    SealingFile {
        pending: PasswordEntryPending,
    },
    /// The kit is sealed and waits to be saved as a file. `kit` holds the
    /// sealed kit (ciphertext) and the save's progress; `fingerprint` is the
    /// digest of the wallet descriptor part, `None` for a seed-only kit.
    KitFile {
        kit: Box<crate::home::kit_step::KitFlow>,
        fingerprint: Option<String>,
        cube_name: String,
    },
    /// Full-page confirmation before any delete happens (master F5). Lists which
    /// backup paths will be torn down (derived from the current `rk.status` in
    /// the view) and waits for an explicit `ConfirmRemove`. No payload — the
    /// delete set is rebuilt from `rk.status` at confirm time.
    ConfirmRemove,
    Removing,
    Error {
        message: String,
    },
}

impl std::fmt::Debug for RecoveryKitState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => write!(f, "None"),
            Self::PinEntry { mode, error } => f
                .debug_struct("PinEntry")
                .field("mode", mode)
                .field("error", error)
                .finish(),
            Self::PasskeyReauth { mode } => {
                f.debug_struct("PasskeyReauth").field("mode", mode).finish()
            }
            Self::ProtectionChoice {
                mode,
                mnemonic,
                phone,
                error,
            } => f
                .debug_struct("ProtectionChoice")
                .field("mode", mode)
                .field("mnemonic", &mnemonic.as_ref().map(|_| "<redacted>"))
                .field("phone", phone)
                .field("error", error)
                .finish(),
            Self::PhoneSealing { mode } => {
                f.debug_struct("PhoneSealing").field("mode", mode).finish()
            }
            Self::PhonePreparing { mode, mnemonic } => f
                .debug_struct("PhonePreparing")
                .field("mode", mode)
                .field("mnemonic", &mnemonic.as_ref().map(|_| "<redacted>"))
                .finish(),
            Self::PhoneVerify {
                mode,
                mnemonic,
                resolved,
                key_changed,
                code_confirmed,
                seed_confirmed,
            } => f
                .debug_struct("PhoneVerify")
                .field("mode", mode)
                .field("mnemonic", &mnemonic.as_ref().map(|_| "<redacted>"))
                .field("resolved", resolved)
                .field("key_changed", key_changed)
                .field("code_confirmed", code_confirmed)
                .field("seed_confirmed", seed_confirmed)
                .finish(),
            Self::PasswordEntry {
                mode,
                mnemonic,
                acknowledged,
                error,
                // `password` and `confirm` intentionally omitted
                // from the Debug output — printing them would
                // leak the live recovery password. The `..`
                // pattern keeps this impl compilable if fields
                // are added later, but the "add new field" path
                // should deliberately decide whether to expose it.
                ..
            } => f
                .debug_struct("PasswordEntry")
                .field("mode", mode)
                .field("mnemonic", &mnemonic.as_ref().map(|_| "<redacted>"))
                .field("password", &"<redacted>")
                .field("confirm", &"<redacted>")
                .field("acknowledged", acknowledged)
                .field("error", error)
                .finish(),
            Self::Uploading { pending } => f
                .debug_struct("Uploading")
                // `pending`'s own Debug is redacting — delegate.
                .field("pending", pending)
                .finish(),
            Self::Completed {
                updated_at,
                now_has_seed,
                now_has_descriptor,
            } => f
                .debug_struct("Completed")
                .field("updated_at", updated_at)
                .field("now_has_seed", now_has_seed)
                .field("now_has_descriptor", now_has_descriptor)
                .finish(),
            Self::SealingFile { pending } => f
                .debug_struct("SealingFile")
                .field("pending", pending)
                .finish(),
            Self::KitFile { kit, .. } => f.debug_struct("KitFile").field("kit", kit).finish(),
            Self::ConfirmRemove => write!(f, "ConfirmRemove"),
            Self::Removing => write!(f, "Removing"),
            Self::Error { message } => f.debug_struct("Error").field("message", message).finish(),
        }
    }
}

/// Top-level container held on `GeneralSettingsState`. Separates the
/// Recovery-Kit concern from the local-paper-backup state so each has
/// its own independent lifecycle.
pub struct RecoveryKit {
    /// Last-known status from Connect. Drives the card copy. `None`
    /// until the first `LoadStatus` fires and resolves.
    pub status: Option<RecoveryKitStatus>,
    /// True while a `LoadStatus` round-trip is in flight. Card can
    /// show a skeleton while this is set.
    pub status_loading: bool,
    /// Incremented when a seal invalidates answers from earlier requests.
    status_generation: u64,
    /// A failed refresh leaves the last response visible for context, but it
    /// must not be presented as current or used to start a mutation.
    pub status_stale: bool,
    /// Wizard state; `None` when the card is visible.
    pub flow: RecoveryKitState,
    /// PIN widget — separate from `backup_pin` so the two flows can
    /// be active at once without stepping on each other (in practice
    /// they won't be, but keeping them isolated avoids accidental
    /// coupling).
    pub pin: PinInput,
    pin_attempt: Option<crate::app::cache::AppGeneration>,
    /// One-shot flag: when the next `StatusLoaded` message resolves
    /// (regardless of which code path fired the corresponding
    /// `LoadStatus`), emit the post-vault-creation nudge toast iff
    /// the loaded status indicates the user doesn't yet have a
    /// descriptor backed up. Set by the W10 code path in
    /// `App::update`; cleared on handle so subsequent Settings-page
    /// entries don't re-nag.
    pub nudge_on_next_status_load: bool,
    /// "Both" protection mode (PR 2): after a successful password upload, also
    /// seal the same material to the owner's phone. Set when the user picks
    /// `RecoveryProtectionMode::Both`; consumed in the `UploadResult` handler;
    /// cleared on `reset_flow`.
    pub also_phone_seal: bool,
    /// "Both" protection mode: what the password upload stored
    /// (`now_has_seed`, `now_has_descriptor`) before the chained phone seal
    /// started, so the completion screen can report the union of both halves
    /// once the phone half succeeds. Set only when the chain starts; taken by
    /// the `PhoneSealResult` handler; cleared on `reset_flow`.
    chained_password_halves: Option<(bool, bool)>,
    /// The plan's Connect kit limit per network
    /// (`PlanEntitlements::recovery_kit_limit`, 0 for a lapsed plan), `None`
    /// while the plan is not loaded. Set by the App before each update.
    pub plan_kit_limit: Option<u32>,
    /// True when the latest plan fetch failed and no plan has loaded yet.
    /// Lets Backup offer a retry while keeping uploads gated until a plan loads.
    pub plan_fetch_failed: bool,
    /// The account's Cubes from the last `list_cubes()`, `None` until one
    /// answered. Feeds [`hosted_kit_slot`].
    connect_cubes: Option<Vec<ConnectCubeKit>>,
    /// Whether the last `list_cubes()` reported a Connect kit for this Cube.
    /// Feeds [`hosted_kit_slot`] when detailed `status` has not caught up yet;
    /// cleared when fresh status loads or the Cube list is dropped.
    connect_target_has_kit: bool,
    /// Incremented by each `list_cubes()` request; older answers are dropped.
    connect_cubes_generation: u64,
    /// "Save to Connect…" was pressed and the slot is being checked again:
    /// the wizard opens in this mode once `list_cubes()` answers `Allowed`.
    connect_recheck: Option<RecoveryKitMode>,
    /// Connect refused an upload with `RECOVERY_KIT_LIMIT_REACHED` after the
    /// check allowed it. Holds the row on the refused line until a fresh
    /// `list_cubes()` answer replaces what the check knew.
    connect_refused: bool,
    /// The last `list_cubes()` failed and no newer one is in flight. With no
    /// list to count, the row offers "Save to Connect…" instead of waiting
    /// on an answer that is not coming: the press asks again.
    connect_cubes_failed: bool,
    /// Where the open wizard keeps the kit: a file, or Connect.
    destination: KitDestination,
    /// Incremented when a kit file seal starts and when the flow is reset;
    /// a seal's answer for an older flow is dropped.
    file_generation: u64,
}

/// Where the wizard keeps the kit it makes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KitDestination {
    /// A `.cubekit` file. Needs nothing from Connect, on any plan.
    File,
    /// This Cube's kit on Connect, as on master.
    #[default]
    Connect,
}

// ── Connect kit slot (CDSK-13) ───────────────────────────────────────────────

/// One of the account's Cubes as `list_cubes()` reports it, reduced to what
/// the Connect kit slot check reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectCubeKit {
    pub id: u64,
    /// The API network string (`mainnet`, `testnet4`, …).
    pub network: String,
    pub has_recovery_kit: bool,
}

impl From<&crate::services::coincube::CubeResponse> for ConnectCubeKit {
    fn from(cube: &crate::services::coincube::CubeResponse) -> Self {
        Self {
            id: cube.id,
            network: cube.network.clone(),
            has_recovery_kit: cube.has_recovery_kit,
        }
    }
}

/// Whether Connect has a kit slot for this Cube's copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostedKitSlot {
    Allowed,
    /// Every slot the plan has on this network is in use (`limit` 0: the
    /// plan keeps no kits on Connect).
    Refused {
        limit: u32,
        used: u32,
    },
    /// The plan or the account's Cubes have not loaded yet.
    Unknown,
}

/// The Connect kit slot check. A Cube that already has a kit on Connect
/// keeps its slot on any plan, so it is allowed before the plan is read.
/// Otherwise `limit` is the plan's per-network limit (`None` while the plan
/// is not loaded) and `cubes` the account's Cubes (`None` until listed);
/// only kits on `network` count against it.
pub fn hosted_kit_slot(
    limit: Option<u32>,
    cubes: Option<&[ConnectCubeKit]>,
    network: &str,
    target_has_connect_kit: bool,
) -> HostedKitSlot {
    if target_has_connect_kit {
        return HostedKitSlot::Allowed;
    }
    let Some(limit) = limit else {
        return HostedKitSlot::Unknown;
    };
    let used = cubes.map(|cubes| {
        let count = cubes
            .iter()
            .filter(|cube| cube.has_recovery_kit && cube.network == network)
            .count();
        <u32 as std::convert::TryFrom<usize>>::try_from(count).unwrap_or(u32::MAX)
    });
    match used {
        // A plan with no slots needs no count.
        None if limit == 0 => HostedKitSlot::Refused { limit, used: 0 },
        None => HostedKitSlot::Unknown,
        Some(used) if used < limit => HostedKitSlot::Allowed,
        Some(used) => HostedKitSlot::Refused { limit, used },
    }
}

/// The Recovery Kit row's Connect copy control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectCopyControl {
    /// No separate Connect action: the status is not usable, or the Cube
    /// already has a kit on Connect (Update and Remove cover it).
    Hidden,
    /// "Save to Connect…", enabled.
    Offer,
    /// "Checking your plan…", disabled.
    Checking,
    /// One muted Off line naming the plan's limit, in place of the button.
    Refused { limit: u32 },
}

/// Whether Connect already holds any kit for this Cube — a password kit or
/// phone (`owner-self`) envelopes. Both share the Cube's one Connect kit slot,
/// and a status payload or test fixture may report `owner_self` envelopes with
/// `has_recovery_kit: false`.
fn status_has_connect_kit(status: Option<&RecoveryKitStatus>) -> bool {
    status.is_some_and(|s| s.has_recovery_kit || backup_overview(Some(s)).any_enabled())
}

impl RecoveryKit {
    /// The slot check for this Cube's Connect copy on `network` (the API
    /// network string).
    pub fn connect_slot(&self, network: &str) -> HostedKitSlot {
        let status_has = status_has_connect_kit(self.status.as_ref());
        let target_has = status_has || self.connect_target_has_kit;
        let slot = hosted_kit_slot(
            self.plan_kit_limit,
            self.connect_cubes.as_deref(),
            network,
            target_has,
        );
        match slot {
            // Connect's own refusal outranks a count or cached list match it disagrees with.
            _ if self.connect_refused && !status_has => {
                let limit = self.plan_kit_limit.unwrap_or(0);
                let used = match slot {
                    HostedKitSlot::Refused { used, .. } => used,
                    _ => limit,
                };
                HostedKitSlot::Refused { limit, used }
            }
            slot => slot,
        }
    }

    /// What the row shows for the Connect copy. The kit file action is
    /// never read from here: it ignores the plan.
    pub fn connect_copy_control(&self, network: &str) -> ConnectCopyControl {
        let Some(status) = self.status.as_ref() else {
            return ConnectCopyControl::Hidden;
        };
        if self.status_stale || status_has_connect_kit(Some(status)) {
            return ConnectCopyControl::Hidden;
        }
        if self.connect_recheck.is_some() {
            return ConnectCopyControl::Checking;
        }
        match self.connect_slot(network) {
            HostedKitSlot::Allowed => ConnectCopyControl::Offer,
            // The plan is loaded but the Cube list failed, or the plan request
            // failed while no plan is loaded: offer a retry without allowing an
            // unchecked upload.
            HostedKitSlot::Unknown
                if (self.connect_cubes_failed && self.plan_kit_limit.is_some())
                    || (self.plan_fetch_failed && self.plan_kit_limit.is_none()) =>
            {
                ConnectCopyControl::Offer
            }
            HostedKitSlot::Unknown => ConnectCopyControl::Checking,
            HostedKitSlot::Refused { limit, .. } => ConnectCopyControl::Refused { limit },
        }
    }
}

/// The refused line: the plan's slots on this network are all in use, or
/// (limit 0, Free or lapsed) the plan keeps none. The count is never 0.
pub fn connect_refusal_line(limit: u32, chain: ChainId) -> String {
    use coincube_ui::locale::Text as CopyText;
    if limit == 0 {
        CopyText::KitConnectPlanKeepsNone.get().to_string()
    } else {
        CopyText::KitConnectSlotsFull
            .get()
            .replace("{limit}", &limit.to_string())
            .replace("{network}", crate::home::launcher_network_name(chain))
    }
}

/// Ask Connect for the account's Cubes, for the slot check.
fn load_connect_cubes(rk: &mut RecoveryKit, client: Option<CoincubeClient>) -> Task<Message> {
    let Some(client) = client else {
        return Task::none();
    };
    rk.connect_cubes_generation = rk.connect_cubes_generation.wrapping_add(1);
    rk.connect_cubes_failed = false;
    let generation = rk.connect_cubes_generation;
    Task::perform(
        async move {
            client
                .list_cubes()
                .await
                .map(|cubes| cubes.iter().map(ConnectCubeKit::from).collect())
                .map_err(|e| e.to_string())
        },
        move |res| {
            Message::View(view::Message::Settings(view::SettingsMessage::RecoveryKit(
                RecoveryKitMessage::ConnectCubesLoaded(res, generation),
            )))
        },
    )
}

/// "Save to Connect…": show Checking at once and list the Cubes again. A
/// second press while the check runs does nothing.
fn start_connect_copy(
    rk: &mut RecoveryKit,
    mode: RecoveryKitMode,
    network: &str,
    client: Option<CoincubeClient>,
) -> Task<Message> {
    if rk.connect_recheck.is_some()
        || !matches!(rk.flow, RecoveryKitState::None)
        || rk.connect_copy_control(network) != ConnectCopyControl::Offer
    {
        return Task::none();
    }
    if client.is_none() {
        return Task::done(Message::View(view::Message::ShowError(
            "Sign in to Connect to back up your Recovery Kit.".to_owned(),
        )));
    }
    rk.connect_recheck = Some(mode);
    load_connect_cubes(rk, client)
}

/// A `list_cubes()` answer. A fresh list replaces what the check knew,
/// Connect's earlier refusal included. When "Save to Connect…" is waiting
/// on it, an `Allowed` answer opens the wizard; any other leaves the row
/// showing the answer.
#[allow(clippy::too_many_arguments)]
fn apply_connect_cubes(
    rk: &mut RecoveryKit,
    res: Result<Vec<ConnectCubeKit>, String>,
    network: &str,
    scope: RecoveryKitScope<'_>,
    seed_source: SeedSource,
    client: Option<&CoincubeClient>,
    server_cube_id: Option<u64>,
    imported: Option<&ImportedBackupSource>,
) -> Task<Message> {
    let recheck = rk.connect_recheck.take();
    match res {
        Ok(cubes) => {
            // Connect's list may know of a kit this Cube gained elsewhere.
            let listed_kit = server_cube_id.is_some_and(|id| {
                cubes
                    .iter()
                    .any(|cube| cube.id == id && cube.has_recovery_kit)
            });
            rk.connect_cubes = Some(cubes);
            rk.connect_target_has_kit = listed_kit;
            rk.connect_refused = false;
            rk.connect_cubes_failed = false;
            let Some(mode) = recheck else {
                // If Connect's Cube list already reports a kit for this Cube
                // that detailed status does not show yet, refresh status so
                // the row catches up instead of treating the kit as absent.
                if listed_kit && !status_has_connect_kit(rk.status.as_ref()) {
                    return force_load_status(rk, client.cloned(), server_cube_id);
                }
                return Task::none();
            };
            // Another flow opened while the check ran. Its start clears the
            // check; this is the second guard. The answer updates the row
            // and opens nothing.
            if !matches!(rk.flow, RecoveryKitState::None) {
                return Task::none();
            }
            let target_has = listed_kit || status_has_connect_kit(rk.status.as_ref());
            match hosted_kit_slot(
                rk.plan_kit_limit,
                rk.connect_cubes.as_deref(),
                network,
                target_has,
            ) {
                HostedKitSlot::Allowed => start_recovery_kit(
                    rk,
                    mode,
                    KitDestination::Connect,
                    scope,
                    seed_source,
                    client,
                    server_cube_id,
                    imported,
                ),
                // The row now shows the refused line in place of the
                // button; nothing opens. Focus moves to the next button
                // (Remove… when the row has one), else the one before.
                HostedKitSlot::Refused { .. } => {
                    use crate::app::view::settings::general::{KIT_PRIMARY_ID, KIT_REMOVE_ID};
                    let remove_shown = backup_overview(rk.status.as_ref()).any_enabled()
                        && !rk.status_stale
                        && !rk.status_loading;
                    let next = if remove_shown {
                        KIT_REMOVE_ID
                    } else {
                        KIT_PRIMARY_ID
                    };
                    Task::done(Message::View(view::Message::FocusAction(
                        iced::advanced::widget::Id::new(next),
                    )))
                }
                // The plan is still loading: the row keeps Checking.
                HostedKitSlot::Unknown => Task::none(),
            }
        }
        Err(e) => {
            tracing::warn!("list_cubes for the Connect kit slot failed: {}", e);
            // The cached count is no longer trusted after a failed refresh.
            rk.connect_cubes = None;
            rk.connect_target_has_kit = false;
            rk.connect_cubes_failed = true;
            match recheck {
                Some(_) => Task::done(Message::View(view::Message::ShowError(kit_toast(
                    "Couldn't check your plan",
                    "Check your internet connection and try again.",
                    &e,
                )))),
                None => Task::none(),
            }
        }
    }
}

/// Connect refused the upload: no slot is free. The wizard closes, the row
/// shows the refused line, and the kit file action stays as it was.
fn apply_upload_limit_reached(rk: &mut RecoveryKit) -> Task<Message> {
    let in_flight = matches!(rk.flow, RecoveryKitState::Uploading { .. })
        || (matches!(rk.flow, RecoveryKitState::PhoneSealing { .. })
            && rk.chained_password_halves.is_none());
    if !in_flight {
        return Task::none();
    }
    rk.reset_flow();
    rk.connect_refused = true;
    rk.connect_target_has_kit = false;
    // Invalidate any `list_cubes()` started before Connect refused the upload
    // so an older response cannot clear this refusal.
    rk.connect_cubes_generation = rk.connect_cubes_generation.wrapping_add(1);
    Task::none()
}

impl RecoveryKit {
    pub fn new() -> Self {
        Self {
            status: None,
            status_loading: false,
            status_generation: 0,
            status_stale: false,
            flow: RecoveryKitState::None,
            pin: PinInput::new(),
            pin_attempt: None,
            nudge_on_next_status_load: false,
            also_phone_seal: false,
            chained_password_halves: None,
            plan_kit_limit: None,
            plan_fetch_failed: false,
            connect_cubes: None,
            connect_target_has_kit: false,
            connect_cubes_generation: 0,
            connect_recheck: None,
            connect_refused: false,
            connect_cubes_failed: false,
            destination: KitDestination::default(),
            file_generation: 0,
        }
    }

    /// Drop any in-flight flow state (PIN, password, decrypted
    /// mnemonic). Called on Cancel and on wizard completion.
    pub fn reset_flow(&mut self) {
        self.flow = RecoveryKitState::None;
        self.pin.clear();
        self.pin_attempt = None;
        self.also_phone_seal = false;
        self.chained_password_halves = None;
        // A "Save to Connect…" check still in flight must not open the
        // wizard after the flow it belonged to was closed.
        self.connect_recheck = None;
        self.destination = KitDestination::default();
        self.file_generation = self.file_generation.wrapping_add(1);
    }

    /// Drop any pending "Save to Connect…" recheck so a delayed `list_cubes()`
    /// answer only refreshes the row instead of opening the wizard.
    pub(crate) fn clear_connect_recheck(&mut self) {
        self.connect_recheck = None;
    }

    pub(crate) fn has_pending_connect_recheck(&self) -> bool {
        self.connect_recheck.is_some()
    }

    /// Drop the signed-in account's Connect slot cache and invalidate any
    /// `list_cubes()` request still in flight for the previous session.
    pub(crate) fn clear_connect_slot_state(&mut self) {
        self.plan_kit_limit = None;
        self.plan_fetch_failed = false;
        self.connect_cubes = None;
        self.connect_target_has_kit = false;
        self.connect_cubes_generation = self.connect_cubes_generation.wrapping_add(1);
        self.connect_recheck = None;
        self.connect_refused = false;
        self.connect_cubes_failed = false;
    }

    #[cfg(test)]
    pub(crate) fn connect_cubes_generation_for_tests(&self) -> u64 {
        self.connect_cubes_generation
    }

    #[cfg(test)]
    pub(crate) fn seed_connect_slot_for_tests(
        &mut self,
        limit: Option<u32>,
        cubes: Vec<ConnectCubeKit>,
        target_has_kit: bool,
        refused: bool,
        failed: bool,
    ) -> u64 {
        self.plan_kit_limit = limit;
        self.connect_cubes = Some(cubes);
        self.connect_target_has_kit = target_has_kit;
        self.connect_refused = refused;
        self.connect_cubes_failed = failed;
        self.connect_recheck = Some(RecoveryKitMode::Create);
        self.connect_cubes_generation
    }

    #[cfg(test)]
    pub(crate) fn connect_slot_cache_empty_for_tests(&self) -> bool {
        self.plan_kit_limit.is_none()
            && self.connect_cubes.is_none()
            && !self.connect_target_has_kit
            && self.connect_recheck.is_none()
            && !self.connect_refused
            && !self.connect_cubes_failed
    }

    /// Where the Recovery Kit action keeps the kit. A Cube with a kit on
    /// Connect — a password kit or phone (`owner-self`) envelopes — updates
    /// that kit on Connect so `Rotate` can reach `ProtectionChoice` and
    /// re-seal the phone copy. Any other Cube makes a kit file, which no plan
    /// limits; "Save to Connect…" is its Connect copy.
    fn kit_action_destination(&self) -> KitDestination {
        if status_has_connect_kit(self.status.as_ref()) {
            KitDestination::Connect
        } else {
            KitDestination::File
        }
    }
}

impl Default for RecoveryKit {
    fn default() -> Self {
        Self::new()
    }
}

/// Entry point. Intended to be called from `App::update` for every
/// `SettingsMessage::RecoveryKit(_)` it sees. The caller injects the
/// authenticated Connect client, the numeric cube id, and the current
/// Wallet (if any) — these aren't reachable from the generic
/// `State::update` trait signature.
#[allow(clippy::too_many_arguments)]
pub fn update(
    rk: &mut RecoveryKit,
    msg: RecoveryKitMessage,
    cache: &Cache,
    local_cube_id: &str,
    seed_source: SeedSource,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
    wallet: Option<Arc<Wallet>>,
) -> Task<Message> {
    update_with_imported(
        rk,
        msg,
        cache,
        local_cube_id,
        seed_source,
        client,
        server_cube_id,
        wallet,
        None,
    )
}

/// Imported-wallet variant used by the App dispatcher. `wallet` remains the
/// strict Vault path; `imported` is an independent descriptor-backed source.
#[allow(clippy::too_many_arguments)]
pub fn update_with_imported(
    rk: &mut RecoveryKit,
    msg: RecoveryKitMessage,
    cache: &Cache,
    local_cube_id: &str,
    seed_source: SeedSource,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
    wallet: Option<Arc<Wallet>>,
    imported: Option<ImportedBackupSource>,
) -> Task<Message> {
    if let Some(task) = reject_kit_update(rk, &msg, wallet.is_some() && imported.is_some()) {
        return task;
    }
    match msg {
        RecoveryKitMessage::LoadStatus => {
            let was_loading = rk.status_loading;
            let status = load_status(rk, client.clone(), server_cube_id);
            if !was_loading && rk.status_loading {
                // A fresh status load spawns a new `list_cubes()` and supersedes
                // any earlier "Save to Connect…" recheck: its answer only refreshes
                // the row instead of opening the wizard.
                rk.connect_recheck = None;
                // The slot check reads the account's Cubes; list them with
                // every fresh status.
                Task::batch([status, load_connect_cubes(rk, client)])
            } else {
                status
            }
        }

        RecoveryKitMessage::StartConnectCopy(mode) => {
            start_connect_copy(rk, mode, &network_str(cache.chain()), client)
        }

        RecoveryKitMessage::ConnectCubesLoaded(res, generation)
            if generation == rk.connect_cubes_generation =>
        {
            apply_connect_cubes(
                rk,
                res,
                &network_str(cache.chain()),
                RecoveryKitScope {
                    cache,
                    local_cube_id,
                },
                seed_source,
                client.as_ref(),
                server_cube_id,
                imported.as_ref(),
            )
        }
        RecoveryKitMessage::ConnectCubesLoaded(..) => Task::none(),

        RecoveryKitMessage::UploadLimitReached => apply_upload_limit_reached(rk),

        RecoveryKitMessage::KitFileSealed(generation, res) => {
            apply_kit_file_sealed(rk, generation, res, cache, local_cube_id)
        }

        RecoveryKitMessage::KitFile(msg) => update_kit_file(rk, msg, cache, local_cube_id),

        RecoveryKitMessage::StatusLoaded(res, generation) if generation == rk.status_generation => {
            apply_kit_status(rk, res, cache, local_cube_id)
        }
        RecoveryKitMessage::StatusLoaded(..) => Task::none(),

        RecoveryKitMessage::Start(mode) => start_recovery_kit(
            rk,
            mode,
            rk.kit_action_destination(),
            RecoveryKitScope {
                cache,
                local_cube_id,
            },
            seed_source,
            client.as_ref(),
            server_cube_id,
            imported.as_ref(),
        ),

        RecoveryKitMessage::StartFile => start_recovery_kit(
            rk,
            RecoveryKitMode::Create,
            KitDestination::File,
            RecoveryKitScope {
                cache,
                local_cube_id,
            },
            seed_source,
            client.as_ref(),
            server_cube_id,
            imported.as_ref(),
        ),

        RecoveryKitMessage::Cancel => {
            // Drops the parked ceremony, which dismisses the system sheet and
            // wakes the waiting task with a disconnect. No-op off the passkey
            // path.
            crate::services::passkey::reauth::cancel();
            rk.reset_flow();
            Task::none()
        }

        RecoveryKitMessage::PinInput(pin_msg) => {
            if let RecoveryKitState::PinEntry { error, .. } = &mut rk.flow {
                *error = None;
            }
            rk.pin.update(pin_msg).map(|m| {
                Message::View(view::Message::Settings(view::SettingsMessage::RecoveryKit(
                    RecoveryKitMessage::PinInput(m),
                )))
            })
        }

        RecoveryKitMessage::VerifyPin => verify_pin(rk, cache, local_cube_id),

        RecoveryKitMessage::PinVerifiedAttempt(attempt, result) => {
            if rk.pin_attempt != Some(attempt)
                || !matches!(rk.flow, RecoveryKitState::PinEntry { .. })
            {
                return Task::none();
            }
            update_with_imported(
                rk,
                RecoveryKitMessage::PinVerified(result),
                cache,
                local_cube_id,
                seed_source,
                client,
                server_cube_id,
                wallet,
                imported,
            )
        }

        RecoveryKitMessage::PinVerified(res) => apply_kit_unlock(rk, res, client, server_cube_id),

        RecoveryKitMessage::PasswordChanged(value) => {
            if let RecoveryKitState::PasswordEntry {
                password, error, ..
            } = &mut rk.flow
            {
                // `value` is already `Zeroizing<String>` from the
                // message payload — move it straight in. The
                // previous `password` drops here, wiping its heap.
                *password = value;
                *error = None;
            }
            Task::none()
        }

        RecoveryKitMessage::ConfirmChanged(value) => {
            if let RecoveryKitState::PasswordEntry { confirm, error, .. } = &mut rk.flow {
                *confirm = value;
                *error = None;
            }
            Task::none()
        }

        RecoveryKitMessage::AcknowledgeToggled(checked) => {
            if let RecoveryKitState::PasswordEntry { acknowledged, .. } = &mut rk.flow {
                *acknowledged = checked;
            }
            Task::none()
        }

        RecoveryKitMessage::SelectProtectionMode(protection) => select_kit_protection(
            rk,
            protection,
            RecoveryKitScope {
                cache,
                local_cube_id,
            },
            client,
            server_cube_id,
            wallet,
            imported,
        ),

        RecoveryKitMessage::ProvisionPhone => retry_phone_detection(rk, client, server_cube_id),

        RecoveryKitMessage::ProvisionResult(outcome) => apply_phone_detection_result(rk, outcome),

        RecoveryKitMessage::PhoneSealResult(res) => {
            apply_phone_seal_result(rk, res, cache, local_cube_id, client, server_cube_id)
        }

        RecoveryKitMessage::PhonePrepared(res) => apply_phone_prepared(
            rk,
            res,
            cache,
            local_cube_id,
            client,
            server_cube_id,
            wallet,
            imported,
        ),

        RecoveryKitMessage::PhoneVerifyCodeConfirmed(checked) => {
            if let RecoveryKitState::PhoneVerify { code_confirmed, .. } = &mut rk.flow {
                *code_confirmed = checked;
            }
            Task::none()
        }

        RecoveryKitMessage::PhoneVerifySeedConfirmed(checked) => {
            if let RecoveryKitState::PhoneVerify { seed_confirmed, .. } = &mut rk.flow {
                *seed_confirmed = checked;
            }
            Task::none()
        }

        RecoveryKitMessage::PhoneVerifySubmit => submit_phone_verify(
            rk,
            cache,
            local_cube_id,
            client,
            server_cube_id,
            wallet,
            imported,
        ),

        RecoveryKitMessage::SubmitPassword => submit_password(
            rk,
            cache,
            local_cube_id,
            client,
            server_cube_id,
            wallet,
            imported,
        ),

        RecoveryKitMessage::UploadResult(res) => apply_kit_upload_result(
            rk,
            res,
            RecoveryKitScope {
                cache,
                local_cube_id,
            },
            client,
            server_cube_id,
            wallet,
            imported,
        ),

        RecoveryKitMessage::DismissCompleted => {
            rk.reset_flow();
            // Re-fetch status so the card shows the new state.
            reload_after_change(rk, client, server_cube_id)
        }

        RecoveryKitMessage::Remove => {
            // Removal is destructive and irreversible (master F5): don't delete
            // on the first press. Take over the page with a confirmation screen
            // that names exactly which backup paths will be torn down; the
            // actual delete runs only on `ConfirmRemove`. Cancel → `reset_flow`.
            rk.connect_recheck = None;
            rk.flow = RecoveryKitState::ConfirmRemove;
            Task::none()
        }

        RecoveryKitMessage::ConfirmRemove => confirm_kit_removal(rk, client, server_cube_id),

        RecoveryKitMessage::RemoveResult(res) => {
            apply_kit_removal_result(rk, res, cache, local_cube_id, client, server_cube_id)
        }
    }
}

struct RecoveryKitScope<'a> {
    cache: &'a Cache,
    local_cube_id: &'a str,
}

fn reject_kit_update(
    rk: &mut RecoveryKit,
    msg: &RecoveryKitMessage,
    conflicting_wallet_sources: bool,
) -> Option<Task<Message>> {
    if conflicting_wallet_sources {
        rk.flow = RecoveryKitState::Error {
            message: "This Cube has conflicting wallet sources; reopen it before backing up".into(),
        };
        return Some(Task::none());
    }
    // UI buttons are disabled while status is unknown or stale, but messages
    // can already be queued when a refresh fails (especially ConfirmRemove).
    // Enforce the same gate at the reducer before collecting a PIN or issuing
    // any destructive request.
    if matches!(
        msg,
        RecoveryKitMessage::Start(_)
            | RecoveryKitMessage::StartConnectCopy(_)
            | RecoveryKitMessage::Remove
            | RecoveryKitMessage::ConfirmRemove
    ) && (rk.status_loading || rk.status_stale || rk.status.is_none())
    {
        rk.reset_flow();
        let guidance = if rk.status_loading {
            "Wait for the Recovery Kit status check to finish before making changes."
        } else {
            "Recovery Kit status is unavailable. Refresh it before making changes."
        };
        return Some(Task::done(Message::View(view::Message::ShowError(
            guidance.to_owned(),
        ))));
    }
    None
}

fn apply_kit_status(
    rk: &mut RecoveryKit,
    res: Result<Option<RecoveryKitStatus>, String>,
    cache: &Cache,
    local_cube_id: &str,
) -> Task<Message> {
    rk.status_loading = false;
    match res {
        Ok(Some(s)) => {
            rk.status = Some(s);
            rk.status_stale = false;
            rk.connect_target_has_kit = false;
        }
        Ok(None) => {
            // 404 — no kit on the server; render card in
            // "Create" state.
            rk.status = Some(RecoveryKitStatus {
                min_envelope_version: None,
                has_recovery_kit: false,
                has_encrypted_seed: false,
                has_encrypted_wallet_descriptor: false,
                encryption_scheme: String::new(),
                created_at: None,
                updated_at: None,
                owner_self: None,
            });
            rk.status_stale = false;
            rk.connect_target_has_kit = false;
        }
        Err(e) => {
            tracing::warn!("get_recovery_kit_status failed: {}", e);
            // Keep the prior cached status (if any) so the
            // card doesn't flicker; surface a toast only —
            // no state transition. Also clear the nudge
            // flag — we don't want to defer the toast
            // indefinitely because of a transient error.
            rk.nudge_on_next_status_load = false;
            rk.status_stale = true;
            // A confirmation prepared from the old delete set can no
            // longer be trusted. Dismiss it even if its Confirm event
            // was already queued; the reducer gate above also catches
            // that late event.
            if matches!(rk.flow, RecoveryKitState::ConfirmRemove) {
                rk.reset_flow();
            }
            return Task::done(Message::View(view::Message::ShowError(kit_toast(
                "Couldn't load your Recovery Kit",
                "Check your internet connection and try again.",
                &e,
            ))));
        }
    }
    // Reconcile the persisted password-kit presence flag against what
    // the server just told us. `has_recovery_kit()` — and so the Home
    // card — is otherwise a record of backups made *from this device*,
    // which leaves two stale cases: a Cube backed up before this flag
    // existed, and one backed up (or removed) from another device. The
    // status response is authoritative for the password kit, so adopt
    // it. Only written on an actual mismatch: a settings write on every
    // Settings-page visit would be pure churn.
    let presence = presence_to_reconcile(
        rk.status.as_ref().map(|s| s.has_recovery_kit),
        cache.recovery_kit_password_backed_up,
    );
    // The same for what the copies on Connect hold. The Launcher cannot ask
    // Connect, so without this a kit made on another device, or restored
    // here, could not be told from one that leaves the Vault out, nor a
    // removed kit from one this device once saved to. The status says which
    // halves the password kit and the phone copy each hold, not which
    // descriptor.
    let holds = holds_to_reconcile(
        rk.status
            .as_ref()
            .map(|s| backup_overview(Some(s)).connect_holds()),
        cache.recovery_kit_connect_holds,
    );
    // One settings write for both, so they cannot race each other.
    let reconcile = (presence.is_some() || holds.is_some()).then(|| {
        update_cube_settings(cache, local_cube_id, move |cube| {
            apply_status_reconciliation(cube, presence, holds)
        })
    });
    // W10 post-vault-creation nudge: fires only against a
    // freshly-loaded status so we don't nag users whose kit
    // already has a descriptor backed up. One-shot flag is
    // cleared here regardless of outcome.
    let nudge = if rk.nudge_on_next_status_load {
        rk.nudge_on_next_status_load = false;
        should_nudge_for_status(rk.status.as_ref()).then(|| {
            Task::done(Message::View(view::Message::ShowToast(
                log::Level::Info,
                "Your new Vault is ready — back up your Wallet Descriptor in \
                 Settings → General → Cube Recovery Kit."
                    .to_string(),
            )))
        })
    } else {
        None
    };
    Task::batch(reconcile.into_iter().chain(nudge))
}

#[allow(clippy::too_many_arguments)]
fn start_recovery_kit(
    rk: &mut RecoveryKit,
    mode: RecoveryKitMode,
    destination: KitDestination,
    scope: RecoveryKitScope<'_>,
    seed_source: SeedSource,
    client: Option<&CoincubeClient>,
    server_cube_id: Option<u64>,
    imported: Option<&ImportedBackupSource>,
) -> Task<Message> {
    let RecoveryKitScope {
        cache,
        local_cube_id,
    } = scope;
    rk.pin.clear();
    rk.pin_attempt = None;
    // This flow replaces a "Save to Connect…" check still in flight: its
    // late answer must not start the wizard over.
    rk.connect_recheck = None;
    rk.destination = destination;
    if let Some(error) = imported_backup_source_error(cache, local_cube_id, imported) {
        rk.flow = RecoveryKitState::Error {
            message: error.into(),
        };
        return Task::none();
    }
    // Gate the whole wizard on Connect auth + cube
    // registration *before* we collect anything sensitive
    // (PIN, password). Without those, the final upload in
    // `submit_password` would always fail — and the user
    // would've re-entered their PIN and typed a password
    // for nothing. Fail fast and point them at sign-in.
    // A kit file needs neither: it is sealed and saved on this computer.
    let guard = match destination {
        KitDestination::File => StartGuard::Ok,
        KitDestination::Connect => start_guard(client, server_cube_id),
    };
    match guard {
        StartGuard::Ok => {}
        StartGuard::NotSignedIn => {
            rk.flow = RecoveryKitState::Error {
                message: "Sign in to Connect to back up your Recovery Kit. \
                          You can sign in from Home → Sign In."
                    .to_string(),
            };
            return Task::none();
        }
        StartGuard::CubeNotRegistered => {
            rk.flow = RecoveryKitState::Error {
                message: "This Cube isn't registered with Connect yet. \
                          Open the Connect panel to finish setup, then try again."
                    .to_string(),
            };
            return Task::none();
        }
    }
    match seed_source {
        SeedSource::Mnemonic => {
            rk.flow = RecoveryKitState::PinEntry { mode, error: None };
        }
        SeedSource::Passkey => {
            // **I11**: a passkey Cube's Kit carries the encrypted
            // master seed. The seed comes from a re-authentication
            // ceremony *here*, at Kit time, not from anything captured
            // at creation — which is what lets a Cube whose owner
            // skipped the Kit at creation come back and build one.
            //
            // The Vault guard this replaced is gone with it. It said
            // "create a Vault first, a passkey Cube can only back up
            // its Wallet Descriptor"; a vaultless passkey Cube now has
            // exactly one thing to back up and it is the important one.
            let Some(cube) = lookup_cube(cache, local_cube_id) else {
                rk.flow = RecoveryKitState::Error {
                    message: "Couldn't read this Cube's settings.".to_string(),
                };
                return Task::none();
            };
            match crate::services::passkey::reauth::begin(&cube) {
                Ok(fut) => {
                    rk.flow = RecoveryKitState::PasskeyReauth { mode };
                    // Resolves into the same `PinVerified` handler the
                    // PIN path uses: by then both shapes are holding
                    // the same thing, a `Zeroizing<Vec<String>>`.
                    return Task::perform(fut, |res| {
                        Message::View(view::Message::Settings(view::SettingsMessage::RecoveryKit(
                            RecoveryKitMessage::PinVerified(res.map_err(|e| e.user_message())),
                        )))
                    });
                }
                Err(e) => {
                    rk.flow = RecoveryKitState::Error {
                        message: e.user_message(),
                    };
                    return Task::none();
                }
            }
        }
    }
    Task::none()
}

fn apply_kit_unlock(
    rk: &mut RecoveryKit,
    res: Result<Zeroizing<Vec<String>>, String>,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
) -> Task<Message> {
    rk.pin.clear();
    rk.pin_attempt = None;
    // Both unlock shapes land here. `PasskeyReauth` has no input to
    // restore on failure, so it is tracked separately below.
    let (mode, from_passkey) = match &rk.flow {
        RecoveryKitState::PinEntry { mode, .. } => (*mode, false),
        RecoveryKitState::PasskeyReauth { mode } => (*mode, true),
        _ => return Task::none(),
    };
    if from_passkey {
        // The ceremony is finished; drop the parked controller so the
        // next Start is not replacing a live one.
        crate::services::passkey::reauth::cancel();
    }
    match res {
        Ok(words) => {
            // `words: Zeroizing<Vec<String>>` — the wrap
            // already happened at the async boundary in
            // `verify_pin`'s task. Just move it into state. When the
            // owner-keychain flag is on, the seed is now unlocked so we
            // offer the protection-mode choice (PR 2), auto-detecting the
            // phone key on entry; otherwise go straight to the password
            // entry as before.
            enter_after_seed_unlock(rk, mode, Some(words), client, server_cube_id)
        }
        Err(e) => {
            rk.flow = if from_passkey {
                // No keypad to return to — the prompt was the system's.
                // The message is already I12-compliant copy from
                // `PasskeyError::user_message`, so show it as-is and let
                // the user start the wizard again.
                RecoveryKitState::Error { message: e }
            } else {
                RecoveryKitState::PinEntry {
                    mode,
                    error: Some(e),
                }
            };
            Task::none()
        }
    }
}

fn select_kit_protection(
    rk: &mut RecoveryKit,
    protection: RecoveryProtectionMode,
    scope: RecoveryKitScope<'_>,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
    wallet: Option<Arc<Wallet>>,
    imported: Option<ImportedBackupSource>,
) -> Task<Message> {
    let RecoveryKitScope {
        cache,
        local_cube_id,
    } = scope;
    // Pull mode + the unlocked mnemonic out of the choice screen (ends
    // the borrow before we reassign `rk.flow`).
    let (mode, mnemonic) = match &mut rk.flow {
        RecoveryKitState::ProtectionChoice { mode, mnemonic, .. } => (*mode, mnemonic.take()),
        _ => return Task::none(),
    };
    match protection {
        RecoveryProtectionMode::Password => {
            rk.also_phone_seal = false;
            rk.flow = password_entry(mode, mnemonic);
            Task::none()
        }
        RecoveryProtectionMode::Both => {
            // Run the password path now; chain the phone seal after the
            // upload succeeds (see the `UploadResult` handler).
            rk.also_phone_seal = true;
            rk.flow = password_entry(mode, mnemonic);
            Task::none()
        }
        RecoveryProtectionMode::Phone => {
            rk.also_phone_seal = false;
            rk.chained_password_halves = None;
            start_phone_seal(
                rk,
                cache,
                local_cube_id,
                client,
                server_cube_id,
                wallet,
                imported,
                mode,
                mnemonic,
            )
        }
    }
}

fn retry_phone_detection(
    rk: &mut RecoveryKit,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
) -> Task<Message> {
    // Re-run detection (the "Check again" link). Two guards:
    //   * Off the choice screen → no-op.
    //   * Already `Checking` → no-op. Dropping a duplicate request
    //     (e.g. a double-click) keeps a single detection outstanding,
    //     so a late `ProvisionResult` can't be a stale duplicate that
    //     clobbers a newer one. Results that arrive after the user has
    //     left the choice screen are already discarded by
    //     `set_phone_detection` (the same flow guard `PhoneSealResult`
    //     uses). `begin_phone_detection` sets `PhoneKey::Checking` and
    //     handles the not-signed-in / unregistered cases inline.
    match &rk.flow {
        RecoveryKitState::ProtectionChoice {
            phone: PhoneKey::Checking,
            ..
        } => Task::none(),
        RecoveryKitState::ProtectionChoice { .. } => {
            begin_phone_detection(rk, client, server_cube_id)
        }
        _ => Task::none(),
    }
}

fn apply_phone_seal_result(
    rk: &mut RecoveryKit,
    res: Result<PhoneSealOutcome, String>,
    cache: &Cache,
    local_cube_id: &str,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
) -> Task<Message> {
    // Ignore a stale result: the seal runs async, so the user may have
    // cancelled or started a new flow while it was in flight. Only a
    // wizard still in `PhoneSealing` should react — otherwise a late
    // result would show a false "backed up" toast or replace an
    // unrelated in-progress wizard with an error screen. Mirrors the
    // `ProvisionResult` staleness guard.
    if !matches!(rk.flow, RecoveryKitState::PhoneSealing { .. }) {
        return Task::none();
    }
    // In "Both" mode the password half already uploaded; take what it
    // stored so the completion screen reports both halves together.
    let password_halves = rk.chained_password_halves.take();
    match res {
        Ok(outcome) => {
            // End on the same "Recovery Kit backed up" screen the password
            // path shows (CDSK-58). Dropping straight back to the card made
            // the phone step look like it had failed, and the card's button
            // reopened the chooser with "Use my phone" ready again. What the
            // screen reports is what the seal actually stored, merged with the
            // password half in "Both" mode.
            let (password_seed, password_descriptor) = password_halves.unwrap_or((false, false));
            let completed = RecoveryKitState::Completed {
                updated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                now_has_seed: outcome.has_seed || password_seed,
                now_has_descriptor: outcome.has_descriptor || password_descriptor,
            };
            rk.reset_flow();
            rk.flow = completed;
            // The cached answer predates the seal. Until Connect answers again,
            // Settings and the Launcher both use the newly persisted record.
            rk.status = None;
            rk.status_generation = rk.status_generation.wrapping_add(1);
            rk.status_loading = false;
            // Persist the keychain drift slot from the descriptor that was
            // actually sealed (per-method drift, PR 3). Mirror
            // `next_fingerprint_to_persist`'s rule: only a seal that
            // included a descriptor writes the slot — never wipe a stored
            // fingerprint on a descriptor-less seal (a vaultless Cube seals
            // seed-only, so `None` is the normal case until it has a Vault).
            //
            // The same write records what Connect now holds. The reload
            // below would say so too, but it can fail, and the record must
            // not go on saying Connect holds nothing.
            let persist = update_cube_settings(cache, local_cube_id, move |cube| {
                apply_phone_sealed(cube, outcome)
            });
            let reload = reload_after_change(rk, client, server_cube_id);
            let toast = Task::done(Message::View(view::Message::ShowToast(
                log::Level::Info,
                "Backed up to your phone. You can restore this Cube by approving in \
                 COINCUBE Mobile."
                    .to_string(),
            )));
            Task::batch([toast, persist.chain(reload)])
        }
        Err(e) => {
            rk.flow = RecoveryKitState::Error { message: e.clone() };
            // "Both" mode chains this seal *after* a successful password
            // upload, so the kit on Connect has already changed even though
            // the phone half failed. Refresh status now (it only updates
            // `rk.status`, not the `Error` flow) so the inline card reflects
            // the real server state once the user dismisses the error —
            // otherwise it keeps showing the pre-upload cache.
            let reload = reload_after_change(rk, client, server_cube_id);
            Task::batch([
                Task::done(Message::View(view::Message::ShowError(kit_toast(
                    "Couldn't finish sealing your Recovery Kit",
                    "Your phone's copy wasn't saved. Try again from Settings.",
                    &e,
                )))),
                reload,
            ])
        }
    }
}

fn apply_kit_upload_result(
    rk: &mut RecoveryKit,
    res: Result<RecoveryKitUploadOutcome, String>,
    scope: RecoveryKitScope<'_>,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
    wallet: Option<Arc<Wallet>>,
    imported: Option<ImportedBackupSource>,
) -> Task<Message> {
    let RecoveryKitScope {
        cache,
        local_cube_id,
    } = scope;
    match res {
        Ok(outcome) => {
            let updated_at = outcome.updated_at.clone();
            let now_has_seed = outcome.now_has_seed;
            let now_has_descriptor = outcome.now_has_descriptor;
            // Mark the password kit present, and only refresh the
            // cached drift fingerprint when *this* upload actually
            // included a descriptor half. Passing through `None`
            // would wipe a previously-stored fingerprint on a
            // seed-only upload (e.g. `AddSeed`), which then
            // silently disables drift detection for the descriptor
            // that's still on the server. The `Remove` path clears
            // both through its own dedicated call.
            let persist = persist_password_kit_uploaded(
                cache,
                local_cube_id,
                next_fingerprint_to_persist(&outcome),
                (now_has_seed, now_has_descriptor),
            );
            // "Both" protection mode (PR 2): the password kit is now
            // uploaded; chain the phone seal with the same material. Pull
            // the unlocked mnemonic out of the `Uploading` snapshot (ends
            // the borrow before `start_phone_seal` reborrows `rk`).
            if rk.also_phone_seal {
                rk.also_phone_seal = false;
                rk.chained_password_halves = Some((now_has_seed, now_has_descriptor));
                let (mode, mnemonic) = match &mut rk.flow {
                    RecoveryKitState::Uploading { pending } => {
                        (pending.mode, pending.mnemonic.take())
                    }
                    _ => (RecoveryKitMode::Create, None),
                };
                let phone = start_phone_seal(
                    rk,
                    cache,
                    local_cube_id,
                    client,
                    server_cube_id,
                    wallet,
                    imported,
                    mode,
                    mnemonic,
                );
                Task::batch([persist, phone])
            } else {
                rk.flow = RecoveryKitState::Completed {
                    updated_at,
                    now_has_seed,
                    now_has_descriptor,
                };
                persist
            }
        }
        Err(e) => {
            // Restore the user's password-entry inputs from
            // the `Uploading` snapshot so a transient network
            // failure doesn't force them to retype their
            // password (and re-enter their PIN to decrypt
            // the mnemonic again). See `restore_entry_on_upload_error`.
            restore_entry_on_upload_error(&mut rk.flow, &e);
            Task::done(Message::View(view::Message::ShowError(kit_toast(
                "Couldn't save your Recovery Kit",
                "Your password is still filled in. Check your internet connection and try again.",
                &e,
            ))))
        }
    }
}

fn confirm_kit_removal(
    rk: &mut RecoveryKit,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
) -> Task<Message> {
    // Only the review screen may authorize deletion. A delayed or
    // duplicated confirm event must not start a new removal after
    // Cancel or a failed status refresh closed that screen.
    if !matches!(rk.flow, RecoveryKitState::ConfirmRemove) {
        return Task::none();
    }
    let Some(client) = client else {
        return Task::done(Message::View(view::Message::ShowError(
            "Sign in to Connect to remove your Recovery Kit.".to_string(),
        )));
    };
    let Some(cube_id) = server_cube_id else {
        return Task::done(Message::View(view::Message::ShowError(
            "This Cube isn't registered with Connect yet.".to_string(),
        )));
    };
    // Build the delete set from the current status — the same
    // per-method view the confirm screen showed the user. The password
    // kit is always torn down (idempotent, 404-tolerant); the keychain
    // half only when a phone envelope set is present.
    let overview = backup_overview(rk.status.as_ref());
    let delete_keychain = overview.keychain.is_some();
    if !overview.any_enabled() {
        // No-op guard: nothing enabled (e.g. status changed underneath
        // us). Return to the card rather than firing empty deletes.
        rk.reset_flow();
        return reload_after_change(rk, Some(client), server_cube_id);
    }
    rk.flow = RecoveryKitState::Removing;
    Task::perform(
        async move { remove_backups(client, cube_id, delete_keychain).await },
        |res| {
            Message::View(view::Message::Settings(view::SettingsMessage::RecoveryKit(
                RecoveryKitMessage::RemoveResult(res),
            )))
        },
    )
}

fn apply_kit_removal_result(
    rk: &mut RecoveryKit,
    res: Result<(), RemoveFailure>,
    cache: &Cache,
    local_cube_id: &str,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
) -> Task<Message> {
    match res {
        Ok(()) => {
            rk.reset_flow();
            // Clear the password presence flag and both local drift
            // fingerprint slots — Remove-all left nothing backed up, by
            // either method (per-method drift, PR 3).
            let persist = clear_recovery_kit_state(cache, local_cube_id);
            let reload = reload_after_change(rk, client, server_cube_id);
            Task::batch([persist, reload])
        }
        Err(RemoveFailure {
            message,
            password_kit_deleted,
        }) => {
            rk.flow = RecoveryKitState::Error {
                message: message.clone(),
            };
            // Removal runs sequentially and can partially succeed — e.g.
            // the password kit was deleted, then the phone (Keychain)
            // step failed. The server state has already changed even
            // though the overall op reports failure, so refresh status
            // now (it only updates `rk.status`, not the `Error` flow) —
            // otherwise the card keeps showing a password backup Connect
            // no longer has once the user dismisses the error. Mirrors
            // the `PhoneSealResult` partial-failure handling.
            // What the phone copy held when this device last saw the status,
            // read before the reload below can replace it.
            let remaining = holds_after_password_removal(rk.status.as_ref());
            let reload = reload_after_change(rk, client, server_cube_id);
            // `load_status` only fixes the in-memory `rk.status`; the
            // persisted per-method state drives `has_recovery_kit()` /
            // `connect_state()`. When the password kit was already torn
            // down before the failure, its local presence flag and
            // fingerprint now describe a kit Connect no longer holds, so
            // clear just that method. The keychain slot stays: its copy may
            // well survive the failure (the very reason we failed loudly),
            // and a retry — or the phone-seal path — reconciles it.
            let clear_stale_password = if password_kit_deleted {
                clear_password_kit_state(cache, local_cube_id, remaining)
            } else {
                Task::none()
            };
            Task::batch([
                Task::done(Message::View(view::Message::ShowError(kit_toast(
                    "Couldn't remove your Recovery Kit",
                    "Some copies may still be stored. Reopen Settings to see what's left, then try again.",
                    &message,
                )))),
                clear_stale_password,
                reload,
            ])
        }
    }
}

fn apply_phone_detection_result(rk: &mut RecoveryKit, outcome: PhoneKeyOutcome) -> Task<Message> {
    let status = match outcome {
        // The `owner-self` recipient exists; the phone/both options unlock.
        PhoneKeyOutcome::Present => PhoneKey::Present,
        // No key yet — show guidance rather than an error.
        PhoneKeyOutcome::Absent => PhoneKey::Absent,
        PhoneKeyOutcome::Failed(e) => PhoneKey::Error(e),
    };
    set_phone_detection(rk, status);
    Task::none()
}

/// Reload after this Cube's backups on Connect changed (a kit saved, sealed
/// or removed). The listed Cubes predate the change, and a count that still
/// includes a kit this Cube no longer has would keep the Connect copy
/// refused, so the list is dropped and asked for again with the status: the
/// row shows Checking until Connect answers.
fn reload_after_change(
    rk: &mut RecoveryKit,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
) -> Task<Message> {
    let status = force_load_status(rk, client.clone(), server_cube_id);
    if client.is_some() {
        rk.connect_cubes = None;
        rk.connect_target_has_kit = false;
    }
    Task::batch([status, load_connect_cubes(rk, client)])
}

/// Supersede any in-flight status load so an older status response cannot
/// overwrite a newer state transition (for example, when `list_cubes()`
/// already discovered a Connect kit for this Cube or after a Connect
/// mutation).
fn force_load_status(
    rk: &mut RecoveryKit,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
) -> Task<Message> {
    if client.is_none() || server_cube_id.is_none() {
        return Task::none();
    }
    if rk.status_loading {
        rk.status_generation = rk.status_generation.wrapping_add(1);
        rk.status_loading = false;
    }
    load_status(rk, client, server_cube_id)
}

fn load_status(
    rk: &mut RecoveryKit,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
) -> Task<Message> {
    let Some(client) = client else {
        return Task::none();
    };
    let Some(cube_id) = server_cube_id else {
        return Task::none();
    };
    if rk.status_loading {
        return Task::none();
    }
    rk.status_loading = true;
    let generation = rk.status_generation;
    Task::perform(
        async move {
            match client.get_recovery_kit_status(cube_id).await {
                Ok(s) => Ok(Some(s)),
                // 404 is the "no kit yet" signal — not an error for
                // our card logic. Collapse it to Ok(None).
                Err(CoincubeError::NotFound) => Ok(None),
                Err(e) => Err(e.to_string()),
            }
        },
        move |res| {
            Message::View(view::Message::Settings(view::SettingsMessage::RecoveryKit(
                RecoveryKitMessage::StatusLoaded(res, generation),
            )))
        },
    )
}

fn verify_pin(rk: &mut RecoveryKit, cache: &Cache, local_cube_id: &str) -> Task<Message> {
    if rk.pin_attempt.is_some() {
        return Task::none();
    }
    let mode = match &rk.flow {
        RecoveryKitState::PinEntry { mode, .. } => *mode,
        _ => return Task::none(),
    };
    if !rk.pin.is_complete() {
        rk.flow = RecoveryKitState::PinEntry {
            mode,
            error: Some("Please enter all 4 PIN digits".to_string()),
        };
        return Task::none();
    }
    let unlock = match seed_unlock(cache, local_cube_id, rk.pin.value()) {
        Ok(unlock) => unlock,
        Err(error) => {
            rk.flow = RecoveryKitState::PinEntry {
                mode,
                error: Some(error),
            };
            return Task::none();
        }
    };
    let attempt = crate::app::cache::AppGeneration::next();
    rk.pin_attempt = Some(attempt);
    Task::perform(unlock, move |outcome| {
        seed_unlock_message(outcome, |result| {
            Message::View(view::Message::Settings(view::SettingsMessage::RecoveryKit(
                RecoveryKitMessage::PinVerifiedAttempt(attempt, result),
            )))
        })
    })
}

/// What a PIN seed unlock ([`seed_unlock`]) answered.
pub(crate) enum SeedUnlock {
    /// The PIN opened the seed file.
    Words(Zeroizing<Vec<String>>),
    /// The duress PIN: handled by the App's local duress path.
    Duress(crate::services::unlock::throttle::VerifiedSeedExportDuress),
    /// A Duress v2 decoy PIN: handled by Stealth Decoy Session Mode.
    DecoyUnlock(crate::pin_entry::VerifiedDecoyUnlock),
    /// A wrong PIN, a lockout, or a failure, as the line to show.
    Failed(String),
}

/// Unlock this Cube's master seed with `pin`, for a Recovery Kit.
///
/// The one PIN unlock every Recovery Kit flow uses (Settings › Cube › Backup & protection and the
/// Vault creation's kit update): the seed file is opened under the shared
/// per-Cube unlock throttle, so guesses accumulate against the same counter
/// as every other route to the seed. `Err` is a line to show before any
/// attempt is made (the Cube's settings could not be read).
pub(crate) fn seed_unlock(
    cache: &Cache,
    local_cube_id: &str,
    pin: Zeroizing<String>,
) -> Result<impl std::future::Future<Output = SeedUnlock>, String> {
    // Reach into the on-disk settings for this cube to get the
    // fingerprint + PIN hash. Matches `handle_backup_message`.
    let network_dir = cache.datadir_path.network_directory(cache.chain());
    let Ok(s) = settings::Settings::from_file(&network_dir) else {
        return Err("Failed to read settings file".to_string());
    };
    let Some(cube) = s
        .cubes
        .iter()
        .find(|c| c.id == local_cube_id && c.network == cache.chain())
        .cloned()
    else {
        return Err("Cube not found in settings".to_string());
    };
    let Some(fingerprint) = cube.master_signer_fingerprint else {
        return Err("This Cube has no master signer.".to_string());
    };
    let datadir = cache.datadir_path.path().to_path_buf();
    let network = cache.chain();
    let cube_id = cube.id.clone();

    // Same reasoning as the Backup-Master-Seed flow in `general.rs`: this is a
    // second route to the same permanent secret, so guesses accumulate against
    // the shared per-Cube unlock counter rather than starting fresh here.
    let throttle_root = datadir.clone();
    let app_generation = cache.app_generation;
    Ok(async move {
        // Wrap the decrypted mnemonic in `Zeroizing` at the
        // async boundary — before the value enters the message
        // queue — so every in-flight copy of the subsequent
        // `PinVerified` message gets wiped on drop, not just
        // the final one stashed in state. `load_mnemonic_words`
        // returns a plain `Vec<String>` because the local
        // paper-backup flow doesn't need Zeroizing wrapping
        // (its final consumer is a `Zeroizing<Vec<String>>`
        // state field); here we promote at the earliest
        // reachable point.
        let res = tokio::task::spawn_blocking(move || {
            // `load_mnemonic_words` is the PIN check: the PIN the unlock
            // authenticated when a session can answer, the seed file's GCM
            // tag when it cannot. The cheap `verify_pin` hash that used to
            // gate this is gone (I1).
            crate::services::unlock::throttle::classify_seed_export_cube(
                &throttle_root,
                &cube,
                app_generation,
                &pin,
                || {
                    super::general::load_mnemonic_words(
                        &datadir,
                        network,
                        fingerprint,
                        &pin,
                        &cube_id,
                    )
                },
            )
        })
        .await
        .map_err(|e| format!("PIN verification task failed: {}", e))
        .and_then(|res| res);
        match res {
            Ok(crate::services::unlock::throttle::SeedExportCubeAttempt::Words(words)) => {
                SeedUnlock::Words(words)
            }
            Ok(crate::services::unlock::throttle::SeedExportCubeAttempt::Duress(proof)) => {
                SeedUnlock::Duress(proof)
            }
            Ok(crate::services::unlock::throttle::SeedExportCubeAttempt::DecoyUnlock(proof)) => {
                SeedUnlock::DecoyUnlock(proof)
            }
            Ok(crate::services::unlock::throttle::SeedExportCubeAttempt::Wrong(penalty)) => {
                SeedUnlock::Failed(if penalty.is_zero() {
                    "Incorrect PIN. Please try again.".into()
                } else {
                    crate::services::unlock::throttle::lockout_message(penalty)
                })
            }
            Ok(crate::services::unlock::throttle::SeedExportCubeAttempt::Locked(remaining)) => {
                SeedUnlock::Failed(crate::services::unlock::throttle::lockout_message(
                    remaining,
                ))
            }
            Err(error) => SeedUnlock::Failed(error),
        }
    })
}

/// The message a [`SeedUnlock`] becomes: the words or the line go to the
/// flow that asked through `to_flow`, and the duress PIN always goes to the
/// App's local duress path.
pub(crate) fn seed_unlock_message(
    outcome: SeedUnlock,
    to_flow: impl FnOnce(Result<Zeroizing<Vec<String>>, String>) -> Message,
) -> Message {
    match outcome {
        SeedUnlock::Words(words) => to_flow(Ok(words)),
        SeedUnlock::Duress(proof) => Message::View(view::Message::DuressActivateLocal(proof)),
        SeedUnlock::DecoyUnlock(proof) => Message::View(view::Message::DuressActivateDecoy(proof)),
        SeedUnlock::Failed(error) => to_flow(Err(error)),
    }
}

fn submit_password(
    rk: &mut RecoveryKit,
    cache: &Cache,
    // Use the dispatcher-injected local cube id rather than
    // `cache.cube_id`. Both come from `self.cube_settings.id` today,
    // but they refresh on different cadences — routing everything in
    // this module through the same `local_cube_id` parameter keeps
    // PIN verification, password submission, and the upload settings write
    // pointed at the same Cube across a mid-session settings reload.
    local_cube_id: &str,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
    wallet: Option<Arc<Wallet>>,
    imported: Option<ImportedBackupSource>,
) -> Task<Message> {
    if let Some(error) = imported_backup_source_error(cache, local_cube_id, imported.as_ref()) {
        set_pw_error(rk, error);
        return Task::none();
    }
    // Pull validation + cloneable inputs out of the state without
    // moving fields — we'll set `rk.flow = Uploading { pending }`
    // once all checks pass and the task is on its way. The `pending`
    // snapshot lets us restore `PasswordEntry` intact if the upload
    // fails, so a transient network error doesn't force the user to
    // re-type their password (and re-enter their PIN to unlock the
    // mnemonic again).
    let (password_copy, mnemonic_clone_opt, pending) = match &rk.flow {
        RecoveryKitState::PasswordEntry {
            mode: m,
            mnemonic,
            password,
            confirm,
            acknowledged,
            ..
        } => {
            if password.as_str() != confirm.as_str() {
                set_pw_error(rk, "Passwords don't match.");
                return Task::none();
            }
            if password.len() < MIN_PASSWORD_LEN {
                set_pw_error(
                    rk,
                    &format!("Password must be at least {} characters.", MIN_PASSWORD_LEN),
                );
                return Task::none();
            }
            // Scored against the account email and Cube name (CDSK-79 D7).
            let (strength, _) = recovery::score_with_identity(
                password,
                cache.connect_email.as_deref(),
                &cache.cube_name,
            );
            if !strength.is_acceptable() {
                set_pw_error(
                    rk,
                    &format!(
                        "Password is too weak ({}). Try a longer passphrase or add complexity.",
                        strength.label()
                    ),
                );
                return Task::none();
            }
            if !*acknowledged {
                set_pw_error(rk, "Please confirm that you've written down this password.");
                return Task::none();
            }
            let pending = PasswordEntryPending {
                mode: *m,
                mnemonic: mnemonic.clone(),
                password: password.clone(),
                confirm: confirm.clone(),
                acknowledged: *acknowledged,
            };
            (
                Zeroizing::new(password.to_string()),
                mnemonic.clone(),
                pending,
            )
        }
        _ => return Task::none(),
    };

    // Pull cube-scoped metadata from settings so the blob is complete.
    let network_dir = cache.datadir_path.network_directory(cache.chain());
    let Ok(s) = settings::Settings::from_file(&network_dir) else {
        set_pw_error(rk, "Failed to read settings file.");
        return Task::none();
    };
    let Some(cube) = s
        .cubes
        .iter()
        .find(|c| c.id == local_cube_id && c.network == cache.chain())
        .cloned()
    else {
        set_pw_error(rk, "Cube not found in settings.");
        return Task::none();
    };
    let cube_uuid = cube.id.clone();
    let cube_name = cube.name.clone();
    let network = network_str(cube.network);
    let lightning_address = cache.lightning_address.clone();
    let created_at_str = chrono::DateTime::<chrono::Utc>::from_timestamp(cube.created_at, 0)
        .map(|t| t.to_rfc3339())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());

    if rk.destination == KitDestination::File {
        // No Connect session, registration or plan is read from here on.
        let descriptor_blob = wallet
            .as_ref()
            .and_then(|w| descriptor_blob_from_wallet(w, &cube_uuid, &network))
            .map(RecoveredWalletBlob::Vault);
        return seal_kit_file(
            rk,
            pending,
            password_copy,
            mnemonic_clone_opt,
            descriptor_blob,
            imported,
            SeedBlobCube {
                uuid: cube_uuid,
                name: cube_name,
                network,
                created_at: created_at_str,
                lightning_address,
            },
        );
    }

    let Some(client) = client else {
        set_pw_error(rk, "Sign in to Connect to back up your Recovery Kit.");
        return Task::none();
    };
    let Some(cube_id_num) = server_cube_id else {
        set_pw_error(rk, "This Cube isn't registered with Connect yet.");
        return Task::none();
    };
    if let Some(held) = upload_hold(cache) {
        set_pw_error(rk, held);
        return Task::none();
    }

    // Build descriptor blob when we have a live wallet.
    let descriptor_blob = wallet
        .as_ref()
        .and_then(|w| descriptor_blob_from_wallet(w, &cube_uuid, &network))
        .map(RecoveredWalletBlob::Vault);

    let report_slot_refusal = !status_has_connect_kit(rk.status.as_ref());
    rk.flow = RecoveryKitState::Uploading { pending };

    let mnemonic = mnemonic_clone_opt;
    Task::perform(
        async move {
            encrypt_and_upload_wallet(
                client,
                cube_id_num,
                mnemonic,
                descriptor_blob,
                imported,
                SeedBlobCube {
                    uuid: cube_uuid,
                    name: cube_name,
                    network,
                    created_at: created_at_str,
                    lightning_address,
                },
                password_copy,
            )
            .await
        },
        move |res| {
            Message::View(view::Message::Settings(view::SettingsMessage::RecoveryKit(
                KitUploadError::upload_message(res, report_slot_refusal),
            )))
        },
    )
}

// ── The kit file (CDSK-13) ───────────────────────────────────────────────────

/// What the kit file's seal returns: the sealed kit and the fingerprint of
/// the wallet descriptor part it holds, if any.
type SealedKitFile = (Box<recovery::PackedKit>, Option<String>);

/// Seal the kit for a file. Nothing here reaches Connect: the kit is sealed
/// to the Cube's local id, on a blocking thread, and the plan is not read.
/// The password step's inputs ride along in `SealingFile` so a failed seal
/// returns to it intact.
fn seal_kit_file(
    rk: &mut RecoveryKit,
    pending: PasswordEntryPending,
    password: Zeroizing<String>,
    mnemonic: Option<Zeroizing<Vec<String>>>,
    descriptor_blob: Option<RecoveredWalletBlob>,
    imported: Option<ImportedBackupSource>,
    cube: SeedBlobCube,
) -> Task<Message> {
    // A kit file always holds the master seed (`kit_file::pack`).
    let Some(words) = mnemonic else {
        set_pw_error(
            rk,
            "This Cube's master seed isn't unlocked. Cancel and start again.",
        );
        return Task::none();
    };
    rk.file_generation = rk.file_generation.wrapping_add(1);
    let generation = rk.file_generation;
    rk.flow = RecoveryKitState::SealingFile { pending };
    Task::perform(
        async move {
            let chain = ChainId::from_api_str(&cube.network)
                .ok_or_else(|| "This Cube has an unsupported Recovery Kit network".to_string())?;
            let wallet = resolve_wallet_blob(descriptor_blob, imported, &cube.uuid, chain).await?;
            let fingerprint = wallet.as_ref().and_then(wallet_blob_fingerprint);
            let to = crate::home::kit_step::SealTo::Local(cube.uuid.clone());
            let seed = SeedBlob {
                version: BLOB_VERSION,
                cube,
                mnemonic: SeedBlobMnemonic {
                    phrase: words.join(" "),
                    language: "en".to_string(),
                },
            };
            drop(words);
            let kit = crate::home::kit_step::seal(seed, wallet, password, to, chrono::Utc::now())
                .await
                .map_err(|_| "Couldn't seal the Recovery Kit.".to_string())?;
            Ok::<SealedKitFile, String>((Box::new(kit), fingerprint))
        },
        move |res| {
            Message::View(view::Message::Settings(view::SettingsMessage::RecoveryKit(
                RecoveryKitMessage::KitFileSealed(generation, res),
            )))
        },
    )
}

/// The seal's answer: on to the save step, or back to the password step
/// with its inputs. An answer for a flow that was cancelled or replaced is
/// dropped.
fn apply_kit_file_sealed(
    rk: &mut RecoveryKit,
    generation: u64,
    res: Result<SealedKitFile, String>,
    cache: &Cache,
    local_cube_id: &str,
) -> Task<Message> {
    if generation != rk.file_generation || !matches!(rk.flow, RecoveryKitState::SealingFile { .. })
    {
        return Task::none();
    }
    match res {
        Ok((kit, fingerprint)) => {
            use crate::home::kit_step::{KitFlow, Sealed};
            let cube_name = lookup_cube(cache, local_cube_id)
                .map(|cube| cube.name)
                .unwrap_or_default();
            // Dropping `SealingFile` wipes the password and the seed words.
            rk.flow = RecoveryKitState::KitFile {
                kit: Box::new(KitFlow {
                    sealed: Some(Sealed {
                        kit: *kit,
                        registration: None,
                        connect_unreachable: false,
                    }),
                    generation,
                    ..KitFlow::default()
                }),
                fingerprint,
                cube_name,
            };
            Task::none()
        }
        Err(e) => {
            restore_entry_on_upload_error(&mut rk.flow, &e);
            Task::done(Message::View(view::Message::ShowError(kit_toast(
                "Couldn't create your Recovery Kit",
                "Your password is still filled in. Try again.",
                &e,
            ))))
        }
    }
}

/// The save step: "Save kit file…" opens the save dialog and writes the
/// sealed kit; a saved file is recorded on the Cube at once, so the badge
/// reads it. Cancelling the dialog leaves the step as it was.
fn update_kit_file(
    rk: &mut RecoveryKit,
    msg: crate::home::kit_step::KitFlowMessage,
    cache: &Cache,
    local_cube_id: &str,
) -> Task<Message> {
    use crate::home::kit_step::{localized_file_name, KitFlowMessage, KitRoute, KitStep};
    let RecoveryKitState::KitFile {
        kit,
        fingerprint,
        cube_name,
    } = &mut rk.flow
    else {
        return Task::none();
    };
    match kit.route(KitStep::File, msg) {
        KitRoute::SaveFile => {
            let name = localized_file_name(cube_name, chrono::Local::now().date_naive());
            let generation = kit.generation;
            match kit.begin_file_save(name) {
                Some(save) => Task::perform(save, move |result| {
                    Message::View(view::Message::Settings(view::SettingsMessage::RecoveryKit(
                        RecoveryKitMessage::KitFile(KitFlowMessage::FileSaved(generation, result)),
                    )))
                }),
                None => Task::none(),
            }
        }
        KitRoute::FileSaved(at) => {
            let fingerprint = fingerprint.clone();
            update_cube_settings(cache, local_cube_id, move |cube| {
                cube.record_recovery_kit_file(at, fingerprint)
            })
        }
        _ => Task::none(),
    }
}

/// Wrap a Recovery Kit failure for display.
///
/// The failures in this module are internal `String`s assembled deep in the
/// upload/remove paths ("serialize descriptor: …", "PIN verification task
/// failed: …", a bare `CoincubeError`). Sanitising each producer would mean
/// touching a dozen call sites; this is the one boundary they all cross on
/// their way to a toast, so it is where the detail goes to the log and the
/// user gets a sentence instead.
fn kit_toast(title: &str, guidance: &str, detail: &str) -> String {
    crate::user_error::UserError::logged(
        title,
        guidance,
        crate::user_error::CC_BACKUP,
        true,
        detail,
    )
    .toast()
}

/// Why an upload to Connect waits (C6): Recovery Kit and Cube backups go to
/// Connect only while this computer's live updates are On, the same promise
/// the Connect panel makes.
fn upload_hold(cache: &Cache) -> Option<&'static str> {
    use crate::app::ConnectionStatus as S;
    match cache.connect_stream_status {
        S::Inactive | S::Connected => None,
        S::Offline => Some("No internet connection. Back up once you’re back online."),
        S::Connecting => Some("Connect is still starting. Back up in a moment."),
        S::Reconnecting | S::Renewing => {
            Some("COINCUBE Desktop can’t reach Connect right now. Back up once it’s back.")
        }
        S::RenewFailed => Some(
            "Couldn’t reconnect this computer to Connect. Press Try again in the Connect \
             control, then back up.",
        ),
    }
}

fn set_pw_error(rk: &mut RecoveryKit, msg: &str) {
    if let RecoveryKitState::PasswordEntry { error, .. } = &mut rk.flow {
        *error = Some(msg.to_string());
    }
}

// ── Owner keychain recovery — protection mode (PR 1 + PR 2) ──────────────────

/// Where the wizard goes once the seed is unlocked. With the owner-keychain flag
/// on, the owner picks a protection mode (PR 2); with it off, straight to the
/// password entry (unchanged behaviour).
fn next_after_seed_unlock(
    mode: RecoveryKitMode,
    mnemonic: Option<Zeroizing<Vec<String>>>,
) -> RecoveryKitState {
    if feature_flags::OWNER_KEYCHAIN_RECOVERY_ENABLED {
        RecoveryKitState::ProtectionChoice {
            mode,
            mnemonic,
            // Detection is kicked off immediately on entry (see
            // `enter_after_seed_unlock`), so start in `Checking` rather than
            // showing the phone options in an indeterminate state.
            phone: PhoneKey::Checking,
            error: None,
        }
    } else {
        password_entry(mode, mnemonic)
    }
}

/// Move into the post-seed-unlock state and, when that's the protection-choice
/// screen, immediately kick off the owner-self phone-key detection so the phone
/// options reflect reality without the user having to click anything. With the
/// flag off (`password_entry`) there's nothing to detect.
fn enter_after_seed_unlock(
    rk: &mut RecoveryKit,
    mode: RecoveryKitMode,
    mnemonic: Option<Zeroizing<Vec<String>>>,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
) -> Task<Message> {
    if rk.destination == KitDestination::File {
        // A kit file is always sealed under a recovery password; the phone
        // copy is Connect's.
        rk.flow = password_entry(mode, mnemonic);
        return Task::none();
    }
    rk.flow = next_after_seed_unlock(mode, mnemonic);
    if matches!(rk.flow, RecoveryKitState::ProtectionChoice { .. }) {
        begin_phone_detection(rk, client, server_cube_id)
    } else {
        Task::none()
    }
}

/// Set `PhoneKey::Checking` and spawn the detection task. Shared by the auto-run
/// on entry and the "Check again" link. On a missing client / cube id, records
/// the reason as a `PhoneKey::Error` inline (retryable) rather than spawning.
fn begin_phone_detection(
    rk: &mut RecoveryKit,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
) -> Task<Message> {
    let Some(client) = client else {
        set_phone_detection(
            rk,
            PhoneKey::Error("Sign in to Connect to check for your phone key.".to_string()),
        );
        return Task::none();
    };
    let Some(cube_id) = server_cube_id else {
        set_phone_detection(
            rk,
            PhoneKey::Error("This Cube isn't registered with Connect yet.".to_string()),
        );
        return Task::none();
    };
    set_phone_detection(rk, PhoneKey::Checking);
    Task::perform(
        async move { detect_owner_self_recipient(client, cube_id).await },
        |res| {
            Message::View(view::Message::Settings(view::SettingsMessage::RecoveryKit(
                RecoveryKitMessage::ProvisionResult(res),
            )))
        },
    )
}

/// Update the phone-key detection status on the choice screen. No-op off it
/// (e.g. a stale detection result arriving after the user navigated away).
fn set_phone_detection(rk: &mut RecoveryKit, status: PhoneKey) {
    if let RecoveryKitState::ProtectionChoice { phone, .. } = &mut rk.flow {
        *phone = status;
    }
}

/// A fresh `PasswordEntry` state carrying the unlocked mnemonic (if any).
fn password_entry(
    mode: RecoveryKitMode,
    mnemonic: Option<Zeroizing<Vec<String>>>,
) -> RecoveryKitState {
    RecoveryKitState::PasswordEntry {
        mode,
        mnemonic,
        password: Zeroizing::new(String::new()),
        confirm: Zeroizing::new(String::new()),
        acknowledged: false,
        error: None,
    }
}

/// Set the inline error on the protection-choice screen (no-op off that screen).
fn set_protection_error(rk: &mut RecoveryKit, msg: &str) {
    match &mut rk.flow {
        // On the protection-choice screen, surface the failure inline so the
        // user stays put and can pick another mode or retry.
        RecoveryKitState::ProtectionChoice { error, .. } => {
            *error = Some(msg.to_string());
        }
        // Reached from the "Both" chain (the password kit already uploaded; the
        // phone seal couldn't even start). The flow is `Uploading`, so an inline
        // choice-screen error would be a silent no-op and leave the wizard stuck
        // on the uploading screen forever. Fall back to the terminal error state.
        _ => {
            rk.flow = RecoveryKitState::Error {
                message: msg.to_string(),
            };
        }
    }
}

/// This Cube's settings entry, read fresh from `settings.json`.
///
/// The passkey path needs the credential id and the network, and neither is
/// carried in `Cache`. Same read `gather_cube_meta` does, narrowed to the Cube.
fn lookup_cube(cache: &Cache, local_cube_id: &str) -> Option<settings::CubeSettings> {
    let network_dir = cache.datadir_path.network_directory(cache.chain());
    let s = settings::Settings::from_file(&network_dir).ok()?;
    s.cubes
        .iter()
        .find(|c| c.id == local_cube_id && c.network == cache.chain())
        .cloned()
}

/// Read cube-scoped metadata from settings: the `SeedBlobCube` (for a seed blob)
/// plus the cube uuid + canonical network string (for the descriptor blob).
/// Mirrors the gathering `submit_password` does inline.
fn gather_cube_meta(cache: &Cache, local_cube_id: &str) -> Option<(SeedBlobCube, String, String)> {
    let network_dir = cache.datadir_path.network_directory(cache.chain());
    let s = settings::Settings::from_file(&network_dir).ok()?;
    let cube = s
        .cubes
        .iter()
        .find(|c| c.id == local_cube_id && c.network == cache.chain())
        .cloned()?;
    let cube_uuid = cube.id.clone();
    let network = network_str(cube.network);
    let created_at_str = chrono::DateTime::<chrono::Utc>::from_timestamp(cube.created_at, 0)
        .map(|t| t.to_rfc3339())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());
    let meta = SeedBlobCube {
        uuid: cube_uuid.clone(),
        name: cube.name.clone(),
        network: network.clone(),
        created_at: created_at_str,
        lightning_address: cache.lightning_address.clone(),
    };
    Some((meta, cube_uuid, network))
}

/// Bail out of `start_phone_seal` after a synchronous preflight failure
/// (missing client / cube / settings), branching by the caller's flow:
///   * Direct Phone path — the flow is still `ProtectionChoice` and the unlocked
///     `mnemonic` was lifted out for the seal. Put it back so a retry can still
///     escrow the seed instead of silently downgrading to descriptor-only.
///   * "Both" chain — the flow is `Uploading` (the password kit already
///     uploaded); the lifted mnemonic is no longer needed and is dropped.
///
/// `set_protection_error` then shows the message inline on the choice screen, or
/// routes the `Uploading` flow to the terminal error state so the wizard isn't
/// stranded mid-upload.
fn fail_phone_preflight(
    rk: &mut RecoveryKit,
    mnemonic: Option<Zeroizing<Vec<String>>>,
    msg: &str,
) -> Task<Message> {
    if let RecoveryKitState::ProtectionChoice { mnemonic: slot, .. } = &mut rk.flow {
        *slot = mnemonic;
    }
    set_protection_error(rk, msg);
    Task::none()
}

/// Start the phone backup: preflight, then fetch and open the phone recovery
/// key (`PhonePreparing`). Nothing is sealed until the key is checked against
/// the Cube's pin or the owner compares its verification code (CDSK-79 D1).
/// Used by both the direct phone path and the "Both" chain. On a missing
/// client / cube / settings, hands off to `fail_phone_preflight` (inline error
/// and mnemonic restored on the choice screen, or terminal error for the "Both"
/// chain).
#[allow(clippy::too_many_arguments)]
fn start_phone_seal(
    rk: &mut RecoveryKit,
    cache: &Cache,
    local_cube_id: &str,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
    _wallet: Option<Arc<Wallet>>,
    imported: Option<ImportedBackupSource>,
    mode: RecoveryKitMode,
    mnemonic: Option<Zeroizing<Vec<String>>>,
) -> Task<Message> {
    if let Some(error) = imported_backup_source_error(cache, local_cube_id, imported.as_ref()) {
        return fail_phone_preflight(rk, mnemonic, error);
    }
    let Some(client) = client else {
        return fail_phone_preflight(rk, mnemonic, "Sign in to Connect to back up to your phone.");
    };
    let Some(cube_id) = server_cube_id else {
        return fail_phone_preflight(rk, mnemonic, "This Cube isn't registered with Connect yet.");
    };
    if let Some(held) = upload_hold(cache) {
        return fail_phone_preflight(rk, mnemonic, held);
    }
    if gather_cube_meta(cache, local_cube_id).is_none() {
        return fail_phone_preflight(rk, mnemonic, "Failed to read settings file.");
    }
    // Connect blinding (PR D3 / API A3): the recipients list serves the phone
    // key's xpub as an envelope sealed to this Cube's encryption key, so
    // reading the recipient needs that key.
    let cube_enc_key = cache.cube_encryption_key.clone();
    let network = cache.chain().bitcoin_network();
    rk.flow = RecoveryKitState::PhonePreparing { mode, mnemonic };
    Task::perform(
        async move { prepare_phone_seal(client, cube_id, cube_enc_key.as_deref(), network).await },
        |res| {
            Message::View(view::Message::Settings(view::SettingsMessage::RecoveryKit(
                RecoveryKitMessage::PhonePrepared(res),
            )))
        },
    )
}

/// Find the Cube's `owner-self` recipient and open its key (CDSK-79 D1).
async fn prepare_phone_seal(
    client: CoincubeClient,
    cube_id: u64,
    cube_enc_key: Option<&CubeEncryptionKey>,
    network: coincube_core::miniscript::bitcoin::Network,
) -> Result<ResolvedOwnerSelf, String> {
    let recipient = find_owner_self_recipient(&client, cube_id)
        .await
        .map_err(|e| e.to_string())?;
    resolve_owner_self_recipient(&recipient, cube_id, cube_enc_key, network)
        .map_err(|e| e.to_string())
}

/// The phone key this Cube last checked, read fresh from `settings.json`.
fn stored_owner_self_pin(cache: &Cache, local_cube_id: &str) -> Option<settings::OwnerSelfKeyPin> {
    lookup_cube(cache, local_cube_id).and_then(|c| c.owner_self_key_pin)
}

fn pin_for(resolved: &ResolvedOwnerSelf) -> settings::OwnerSelfKeyPin {
    settings::OwnerSelfKeyPin {
        xpub_sha256: resolved.pin_digest(),
        includes_seed: resolved.includes_seed,
    }
}

/// The opened phone key is back. Seal straight away only when it is the key
/// (and seed choice) the owner already checked; otherwise ask them to compare
/// the verification code with their phone.
#[allow(clippy::too_many_arguments)]
fn apply_phone_prepared(
    rk: &mut RecoveryKit,
    res: Result<ResolvedOwnerSelf, String>,
    cache: &Cache,
    local_cube_id: &str,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
    wallet: Option<Arc<Wallet>>,
    imported: Option<ImportedBackupSource>,
) -> Task<Message> {
    // Stale result: the owner cancelled or moved on while it was in flight.
    if !matches!(rk.flow, RecoveryKitState::PhonePreparing { .. }) {
        return Task::none();
    }
    let RecoveryKitState::PhonePreparing { mode, mnemonic } =
        std::mem::replace(&mut rk.flow, RecoveryKitState::None)
    else {
        unreachable!("checked above");
    };
    let resolved = match res {
        Ok(resolved) => resolved,
        Err(e) => {
            // Same terminal handling as a failed seal (it is one: nothing was
            // sealed), including the "Both" chain's status refresh.
            rk.flow = RecoveryKitState::PhoneSealing { mode };
            return apply_phone_seal_result(
                rk,
                Err(e),
                cache,
                local_cube_id,
                client,
                server_cube_id,
            );
        }
    };
    let stored = stored_owner_self_pin(cache, local_cube_id);
    if stored.as_ref() == Some(&pin_for(&resolved)) {
        return begin_phone_seal(
            rk,
            cache,
            local_cube_id,
            client,
            server_cube_id,
            wallet,
            imported,
            mode,
            mnemonic,
            resolved,
        );
    }
    rk.flow = RecoveryKitState::PhoneVerify {
        mode,
        mnemonic,
        key_changed: stored.is_some(),
        resolved,
        code_confirmed: false,
        seed_confirmed: false,
    };
    Task::none()
}

/// "Back up to this phone" on the verification screen. Inert until the owner
/// has confirmed the code and, for a Full-Cube key, the seed.
#[allow(clippy::too_many_arguments)]
fn submit_phone_verify(
    rk: &mut RecoveryKit,
    cache: &Cache,
    local_cube_id: &str,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
    wallet: Option<Arc<Wallet>>,
    imported: Option<ImportedBackupSource>,
) -> Task<Message> {
    let ready = matches!(
        &rk.flow,
        RecoveryKitState::PhoneVerify { resolved, code_confirmed: true, seed_confirmed, .. }
            if *seed_confirmed || !resolved.includes_seed
    );
    if !ready {
        return Task::none();
    }
    let RecoveryKitState::PhoneVerify {
        mode,
        mnemonic,
        resolved,
        ..
    } = std::mem::replace(&mut rk.flow, RecoveryKitState::None)
    else {
        unreachable!("checked above");
    };
    begin_phone_seal(
        rk,
        cache,
        local_cube_id,
        client,
        server_cube_id,
        wallet,
        imported,
        mode,
        mnemonic,
        resolved,
    )
}

/// Transition into `PhoneSealing` and seal to a checked key. The preflight is
/// re-run because settings or the session may have changed while the owner
/// compared codes; a failure here ends in the terminal error state.
#[allow(clippy::too_many_arguments)]
fn begin_phone_seal(
    rk: &mut RecoveryKit,
    cache: &Cache,
    local_cube_id: &str,
    client: Option<CoincubeClient>,
    server_cube_id: Option<u64>,
    wallet: Option<Arc<Wallet>>,
    imported: Option<ImportedBackupSource>,
    mode: RecoveryKitMode,
    mnemonic: Option<Zeroizing<Vec<String>>>,
    resolved: ResolvedOwnerSelf,
) -> Task<Message> {
    let preflight = || -> Result<_, &'static str> {
        if let Some(error) = imported_backup_source_error(cache, local_cube_id, imported.as_ref()) {
            return Err(error);
        }
        let client = client
            .clone()
            .ok_or("Sign in to Connect to back up to your phone.")?;
        let cube_id = server_cube_id.ok_or("This Cube isn't registered with Connect yet.")?;
        if let Some(held) = upload_hold(cache) {
            return Err(held);
        }
        let meta = gather_cube_meta(cache, local_cube_id).ok_or("Failed to read settings file.")?;
        Ok((client, cube_id, meta))
    };
    let (client, cube_id, (cube_meta, cube_uuid, network)) = match preflight() {
        Ok(v) => v,
        Err(msg) => {
            rk.flow = RecoveryKitState::Error {
                message: msg.to_string(),
            };
            return Task::none();
        }
    };
    let descriptor_blob = wallet
        .as_ref()
        .and_then(|w| descriptor_blob_from_wallet(w, &cube_uuid, &network))
        .map(RecoveredWalletBlob::Vault);
    let cube_network = cache.chain();
    let report_slot_refusal =
        rk.chained_password_halves.is_none() && !status_has_connect_kit(rk.status.as_ref());
    rk.flow = RecoveryKitState::PhoneSealing { mode };
    Task::perform(
        async move {
            seal_phone_wallet(
                client,
                cube_id,
                resolved,
                cube_network,
                descriptor_blob,
                imported,
                mnemonic,
                cube_meta,
            )
            .await
        },
        move |res| {
            Message::View(view::Message::Settings(view::SettingsMessage::RecoveryKit(
                KitUploadError::phone_seal_message(res, report_slot_refusal),
            )))
        },
    )
}

/// Seal the owner's recovery material to their `owner-self` Keychain key and
/// upload the envelope set (PR 2). Owner-side desktop crypto only. The seed half
/// is included iff the recipient's registered tier is Full-Cube. The seed
/// plaintext stays `Zeroizing` exactly as the password path keeps it.
///
/// The descriptor half is included iff a live Vault exists on this device
/// (`descriptor_blob.is_some()`) — the same rule as the password path's
/// `include_halves`. A Cube backs up its Master Seed Phrase the moment it is
/// created, before it has a Vault, and adds the Wallet Descriptor later by
/// re-sealing (the card's "Finish backing up" → Rotate); a seed-only set is a
/// legitimate kit. What is refused is an *empty* set — no Vault **and** a
/// Vault-only phone key — which `build_owner_self_envelope_set` reports as
/// `OwnerSelfError::NothingToSeal` with copy that names the way out.
///
/// `cube_enc_key` is this Cube's seed-derived encryption key
/// (`Cache::cube_encryption_key`): under Connect blinding the recipient's xpub
/// arrives as an envelope only this key can open. `None` (no on-disk seed)
/// fails closed inside `build_owner_self_envelope_set` with copy that names
/// the way out. `network` is the Cube's, checked against the resolved xpub.
///
/// The result records the uploaded halves and the descriptor fingerprint,
/// when available, for the keychain drift slot.
#[cfg(test)]
async fn seal_phone(
    client: CoincubeClient,
    cube_id: u64,
    cube_enc_key: Option<&CubeEncryptionKey>,
    network: impl Into<crate::chain::ChainId>,
    descriptor_blob: Option<DescriptorBlob>,
    mnemonic: Option<Zeroizing<Vec<String>>>,
    cube_meta: SeedBlobCube,
) -> Result<PhoneSealOutcome, String> {
    let network = network.into();
    let resolved = prepare_phone_seal(
        client.clone(),
        cube_id,
        cube_enc_key,
        network.bitcoin_network(),
    )
    .await?;
    seal_phone_wallet(
        client,
        cube_id,
        resolved,
        network,
        descriptor_blob.map(RecoveredWalletBlob::Vault),
        None,
        mnemonic,
        cube_meta,
    )
    .await
    .map_err(|e| match e {
        KitUploadError::LimitReached(message) | KitUploadError::Other(message) => message,
    })
}

async fn resolve_wallet_blob(
    existing: Option<RecoveredWalletBlob>,
    imported: Option<ImportedBackupSource>,
    cube_uuid: &str,
    chain: ChainId,
) -> Result<Option<RecoveredWalletBlob>, String> {
    match (existing, imported) {
        (Some(_), Some(_)) => Err("This Cube has conflicting wallet sources".into()),
        (Some(blob), None) => Ok(Some(blob)),
        (None, Some(source)) => {
            if source.chain != chain {
                return Err("Imported wallet chain differs from this Cube".into());
            }
            Ok(Some(RecoveredWalletBlob::Imported(
                source.snapshot(cube_uuid).await?,
            )))
        }
        (None, None) => Ok(None),
    }
}

pub(crate) fn wallet_blob_fingerprint(blob: &RecoveredWalletBlob) -> Option<String> {
    match blob {
        RecoveredWalletBlob::Vault(blob) => descriptor_blob_fingerprint(blob),
        RecoveredWalletBlob::Imported(blob) => recovery::imported_descriptor_blob_fingerprint(blob),
    }
}

fn serialize_wallet_blob(blob: &RecoveredWalletBlob) -> Result<Zeroizing<Vec<u8>>, String> {
    let bytes = match blob {
        RecoveredWalletBlob::Vault(blob) => serde_json::to_vec(blob),
        RecoveredWalletBlob::Imported(blob) => serde_json::to_vec(blob),
    }
    .map_err(|e| format!("serialize descriptor: {e}"))?;
    Ok(Zeroizing::new(bytes))
}

#[allow(clippy::too_many_arguments)]
async fn seal_phone_wallet(
    client: CoincubeClient,
    cube_id: u64,
    resolved: ResolvedOwnerSelf,
    network: impl Into<crate::chain::ChainId>,
    descriptor_blob: Option<RecoveredWalletBlob>,
    imported: Option<ImportedBackupSource>,
    mnemonic: Option<Zeroizing<Vec<String>>>,
    cube_meta: SeedBlobCube,
) -> Result<PhoneSealOutcome, KitUploadError> {
    let network = network.into();
    let descriptor_blob =
        resolve_wallet_blob(descriptor_blob, imported, &cube_meta.uuid, network).await?;
    // Fingerprint the exact descriptor being sealed, before it's serialized into
    // the envelope, so the keychain drift slot reflects what the phone now holds.
    let descriptor_fingerprint = descriptor_blob.as_ref().and_then(wallet_blob_fingerprint);
    let descriptor_json: Option<Zeroizing<Vec<u8>>> = descriptor_blob
        .as_ref()
        .map(serialize_wallet_blob)
        .transpose()?;
    // The owner confirmed this seed choice on the verification screen (or it
    // matches the pin they confirmed before).
    let include_seed = resolved.includes_seed;
    let seed_json = if include_seed {
        let words = mnemonic
            .ok_or_else(|| "This Cube can't back up its seed to your phone.".to_string())?;
        let blob = SeedBlob {
            version: BLOB_VERSION,
            cube: cube_meta,
            mnemonic: SeedBlobMnemonic {
                phrase: words.join(" "),
                language: "en".to_string(),
            },
        };
        Some(Zeroizing::new(
            serde_json::to_vec(&blob).map_err(|e| format!("serialize seed: {}", e))?,
        ))
    } else {
        None
    };
    seal_and_upload_owner_self_resolved(
        &client,
        cube_id,
        &resolved,
        descriptor_json.as_deref().map(Vec::as_slice),
        seed_json,
    )
    .await
    .map_err(KitUploadError::from_owner_self)?;
    Ok(PhoneSealOutcome {
        has_seed: include_seed,
        has_descriptor: descriptor_blob.is_some(),
        descriptor_fingerprint,
        owner_self_pin: Some(pin_for(&resolved)),
    })
}

/// Detect the owner's phone-registered `owner-self` recovery recipient (PR 1).
/// Provisioning is phone-initiated (COIN-390): the Keychain app mints + attaches
/// the key and registers the recipient (tier `full_cube`). The desktop never
/// mints or registers — it polls the recipients list and reports whether the
/// `owner-self` row exists yet. Maps the absent case
/// ([`OwnerSelfError::NoRecipient`]) to [`PhoneKeyOutcome::Absent`] — a normal
/// "not set up yet" state that drives guidance copy, *not* an error — and any
/// other failure to [`PhoneKeyOutcome::Failed`].
async fn detect_owner_self_recipient(client: CoincubeClient, cube_id: u64) -> PhoneKeyOutcome {
    match find_owner_self_recipient(&client, cube_id).await {
        Ok(_) => PhoneKeyOutcome::Present,
        Err(OwnerSelfError::NoRecipient) => PhoneKeyOutcome::Absent,
        Err(e) => PhoneKeyOutcome::Failed(e.to_string()),
    }
}

/// Network string used inside `SeedBlob`/`DescriptorBlob`. Routed
/// through the canonical `settings::network_to_api_string` so blobs
/// written here agree with the Connect API's convention (`"mainnet"`
/// for Bitcoin mainnet). A mismatch would leak into `DescriptorBlob.
/// cube.network`, the fingerprint hash, and the restore-side
/// network-filter — and silently break cross-client interop.
fn network_str<C: Into<crate::chain::ChainId>>(n: C) -> String {
    settings::network_to_api_string(n)
}

/// Result of the pre-flight check run at the top of
/// `RecoveryKitMessage::Start`. Split out so the branch table is
/// unit-testable without an authenticated Connect client or a full
/// `App` instance.
#[derive(Debug, PartialEq, Eq)]
enum StartGuard {
    /// User is signed in and the cube is registered with Connect —
    /// proceed into the PIN/password wizard.
    Ok,
    /// No authenticated client available. Before we collect any
    /// secrets (PIN, password), route the user to sign in.
    NotSignedIn,
    /// User is signed in but this Cube hasn't been registered with
    /// Connect yet (missing `server_cube_id`). Rare — happens when
    /// the `register_cube` call is still pending at the time the
    /// user hits the Recovery-Kit CTA.
    CubeNotRegistered,
}

fn start_guard(client: Option<&CoincubeClient>, server_cube_id: Option<u64>) -> StartGuard {
    if client.is_none() {
        return StartGuard::NotSignedIn;
    }
    if server_cube_id.is_none() {
        return StartGuard::CubeNotRegistered;
    }
    StartGuard::Ok
}

/// After a successful upload, what fingerprint (if any) should be
/// written to the local drift cache? `None` means "leave the existing
/// cache untouched" — the key distinction from "clear it", which the
/// Remove path handles when clearing the removed method’s slot. Seed-only
/// uploads compute no descriptor fingerprint, so they must keep the old one
/// — otherwise the still-on-server descriptor would become invisible
/// to drift detection.
fn next_fingerprint_to_persist(outcome: &RecoveryKitUploadOutcome) -> Option<String> {
    outcome.descriptor_fingerprint.clone()
}

/// Should the post-vault-creation nudge toast be shown, given a
/// `RecoveryKitStatus` loaded fresh from Connect?
///
/// Returns `true` when the user clearly needs to back up a descriptor:
/// no kit at all, or a kit without the descriptor half. `None` is
/// treated as "needs nudge" — the only way to reach `None` after a
/// successful `StatusLoaded(Ok(...))` is if the in-memory slot was
/// never populated, which means the 404 fallback also didn't fire,
/// and nudging is the conservative choice.
fn should_nudge_for_status(status: Option<&RecoveryKitStatus>) -> bool {
    status
        .map(|s| !s.has_recovery_kit || !s.has_encrypted_wallet_descriptor)
        .unwrap_or(true)
}

pub(crate) fn descriptor_blob_from_wallet(
    wallet: &Wallet,
    cube_uuid: &str,
    network: &str,
) -> Option<DescriptorBlob> {
    let descriptor = wallet.inheritance_descriptor()?;
    // The descriptor string embeds the full signer xpubs inline, so
    // restore is self-contained from `vault.descriptor` alone. The
    // separate `signers` array is metadata the UI can show pre-restore
    // (fingerprint, friendly name) — xpubs are extracted by the
    // restorer from the descriptor itself. Leaving `xpub` empty here
    // is deliberate: we'd need a miniscript-level traversal to pull
    // per-fingerprint xpubs out cleanly, which is a larger change.
    //
    // `descriptor_keys()` returns a `HashSet`, whose iteration order
    // is randomised per-process by Rust's default hasher. We sort
    // the fingerprints by their lowercase hex form before building
    // the `DescriptorBlobSigner` list — otherwise every `App` tick
    // serialises `signers` in a different order, making the
    // SHA-256 descriptor fingerprint (W12 drift detection) flip
    // randomly and fire a bogus drift banner on every refresh.
    let mut fps: Vec<_> = wallet.descriptor_keys().into_iter().collect();
    fps.sort_by_key(|fp| format!("{}", fp).to_lowercase());
    let signers: Vec<DescriptorBlobSigner> = fps
        .into_iter()
        .map(|fp| DescriptorBlobSigner {
            name: wallet
                .keys_aliases
                .get(&fp)
                .cloned()
                .unwrap_or_else(|| "Signer".to_string()),
            fingerprint: format!("{}", fp).to_lowercase(),
            xpub: String::new(),
        })
        .collect();
    Some(DescriptorBlob {
        version: BLOB_VERSION,
        cube: DescriptorBlobCube {
            uuid: cube_uuid.to_string(),
            network: network.to_string(),
        },
        vault: DescriptorBlobVault {
            name: wallet.name.clone(),
            descriptor: descriptor.to_string(),
            change_descriptor: None,
            signers,
            // `pinned_at` is the Vault's `WalletId` timestamp — when it was
            // created — which is exactly how far back a restoring node has to
            // scan. Carrying it turns a restore's rescan from a question for
            // the user into something the app just does.
            birthday: wallet
                .pinned_at
                .and_then(|t| <u32 as std::convert::TryFrom<i64>>::try_from(t).ok()),
        },
    })
}

/// SHA-256 over the canonical JSON of the descriptor blob. Used as
/// the drift fingerprint cached on `CubeSettings`. Deterministic so
/// long as `serde_json::to_vec` is called consistently.
pub fn descriptor_blob_fingerprint(blob: &DescriptorBlob) -> Option<String> {
    // `birthday` is deliberately excluded.
    //
    // This fingerprint answers exactly one question — has the *descriptor*
    // changed since the last backup? — and drives a banner urging the user to
    // re-back-up when it has. A birthday is metadata about when the Vault was
    // created, not descriptor content: a kit that gains one describes precisely
    // the same wallet, with the same keys and the same spending paths.
    //
    // Hashing it would make every Cube whose kit was sealed before the field
    // existed report drift the moment this build ran — no re-backup required,
    // because the live blob is rebuilt from the wallet on every tick while the
    // stored fingerprint stays as sealed. That is a false alarm on the one
    // signal the user has that their backup is stale, which is worse than
    // having no signal.
    //
    // Excluding it also keeps every pre-existing fingerprint byte-identical:
    // `birthday` is `skip_serializing_if`, so `None` serialises exactly as the
    // field never having been there.
    let mut blob = blob.clone();
    blob.vault.birthday = None;
    let bytes = serde_json::to_vec(&blob).ok()?;
    let digest = Sha256::digest(&bytes);
    Some(hex::encode(digest))
}

/// Compute the live descriptor fingerprint for a wallet. Used by
/// `App::update` to populate `cache.current_descriptor_fingerprint`
/// each tick, which the Settings card compares against the last-
/// backed-up fingerprint to surface the drift banner (W12).
pub fn live_descriptor_fingerprint(
    wallet: &Wallet,
    cube_uuid: &str,
    network: &str,
) -> Option<String> {
    let blob = descriptor_blob_from_wallet(wallet, cube_uuid, network)?;
    descriptor_blob_fingerprint(&blob)
}

/// Decide which halves to include in the upload. Per master plan §5,
/// every update re-encrypts **all present blobs** under the new
/// password — otherwise the kit's two halves end up encrypted under
/// different passwords and a single-password restore becomes
/// impossible. The mode is therefore **not** a filter here: it only
/// gates earlier UI decisions (whether to prompt for PIN, wizard
/// copy). At upload time we always send every half for which we have
/// plaintext available.
///
/// - `mnemonic.is_some()` → we have a mnemonic (mnemonic cubes after
///   PIN verify). Passkey cubes never reach this branch because they
///   never populate `mnemonic` in state.
/// - `descriptor_blob.is_some()` → a live Vault exists on this
///   device. Cubes without a Vault legitimately upload seed-only.
#[cfg(test)]
fn include_halves(
    mnemonic: &Option<Zeroizing<Vec<String>>>,
    descriptor_blob: &Option<DescriptorBlob>,
) -> (bool, bool) {
    (mnemonic.is_some(), descriptor_blob.is_some())
}

/// Treat a `CoincubeError::NotFound` from `delete_recovery_kit` as
/// success — the server state we wanted (no kit) is already what the
/// server reports, so DELETE is idempotent from the caller's
/// perspective. The `RemoveResult(Ok)` branch runs the same local cleanup
/// and status reload as on a first-time-successful delete, instead of hitting
/// the Error screen and leaving a stale local fingerprint cache
/// behind. Other errors (auth, 429, 5xx) propagate as `Err(String)`
/// so the user can retry.
fn normalize_delete_result(res: Result<(), CoincubeError>) -> Result<(), String> {
    match res {
        Ok(()) | Err(CoincubeError::NotFound) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Tear down every backup path for this Cube (master F5). "Remove clears
/// everything", so the password-kit delete runs **unconditionally** — it's
/// idempotent and a `404` (envelope-only Cube, or a kit already removed from
/// another device) counts as success — while the keychain teardown runs only
/// when a phone envelope set is present. The deletes run **sequentially** and
/// **fail loudly** on the first hard error, naming the path that's still
/// restorable so the caller never reports success while recovery material
/// survives:
///
///   * always → `DELETE /recovery-kit` (the password kit), `404`-tolerant;
///   * `delete_keychain` → resolve the `owner-self` recipient and
///     `DELETE .../recipients/{keyId}`, which cascade-deletes its envelopes
///     server-side. A `404` on the recipient DELETE is idempotent success; a
///     *missing* recipient is **verified** gone via [`verify_phone_copy_gone`]
///     rather than assumed (F5).
///
/// A password-kit failure returns **before** touching the keychain half, so the
/// envelopes stay untouched and the user can retry cleanly. Both deletes are
/// idempotent, so a retry after a partial success finishes the teardown.
async fn remove_backups(
    client: CoincubeClient,
    cube_id: u64,
    delete_keychain: bool,
) -> Result<(), RemoveFailure> {
    normalize_delete_result(client.delete_recovery_kit(cube_id).await).map_err(|e| {
        RemoveFailure {
            message: format!(
                "Couldn't remove your password-encrypted Recovery Kit ({}). It's still \
                 restorable — try Remove again.",
                e
            ),
            // The delete itself failed, so the password kit is still on Connect
            // and the local fingerprint slot is still accurate — don't drop it.
            password_kit_deleted: false,
        }
    })?;
    // The password kit is now gone (deleted, or a 404 meaning it was already
    // absent). The phone-half work below can still fail, but the password half
    // is torn down — tag any failure so the caller clears the now-stale local
    // password fingerprint slot instead of leaving it pointing at a dead kit.
    remove_phone_copy(&client, cube_id, delete_keychain)
        .await
        .map_err(|message| RemoveFailure {
            message,
            password_kit_deleted: true,
        })
}

/// Tear down (or verify absent) the owner-keychain (phone) copy — the second
/// half of [`remove_backups`], split out so the password-half and phone-half
/// failures can carry different `password_kit_deleted` flags. Returns the
/// user-facing error string on failure; the caller wraps it in [`RemoveFailure`].
async fn remove_phone_copy(
    client: &CoincubeClient,
    cube_id: u64,
    delete_keychain: bool,
) -> Result<(), String> {
    if delete_keychain {
        match find_owner_self_recipient(client, cube_id).await {
            Ok(recipient) => match client
                .delete_recovery_kit_recipient(cube_id, recipient.key_id)
                .await
            {
                // 404 → the recipient was already gone; the cascade left nothing
                // to remove. Idempotent success.
                Ok(()) | Err(CoincubeError::NotFound) => {}
                Err(e) => {
                    return Err(format!(
                        "Couldn't remove the copy sealed to your phone (COINCUBE Mobile) ({}). The \
                         phone copy is still restorable — try Remove again.",
                        e
                    ))
                }
            },
            // No owner-self recipient to delete. The cached status said the
            // phone copy existed, so this normally means it was already torn
            // down elsewhere (the recipient DELETE cascades its envelopes) — but
            // F5 forbids *assuming* a restorable path is gone. Re-fetch status
            // and only succeed if the phone envelopes are confirmed absent; a
            // survivor (or a state we can't confirm) fails loudly so we never
            // clear the drift slots over a live phone copy. A survivor here has
            // no recipient key left to target, so it can't be removed from this
            // device — the user must contact support.
            Err(OwnerSelfError::NoRecipient) => {
                verify_phone_copy_gone(
                    client,
                    cube_id,
                    "The copy sealed to your phone (COINCUBE Mobile) is still restorable but its \
                     recovery key is no longer registered, so it couldn't be removed from this \
                     device. Contact support to clear it.",
                )
                .await?;
            }
            Err(e) => {
                return Err(format!(
                "Couldn't reach the copy sealed to your phone (COINCUBE Mobile) ({}). The phone \
                     copy may still be restorable — try Remove again.",
                e
            ))
            }
        }
    } else {
        // The cached overview showed no phone copy, so we skipped the keychain
        // teardown — but that view can be stale (a phone copy sealed elsewhere,
        // or a status race). F5 forbids *assuming* a restorable path is gone,
        // and the caller is about to clear the keychain drift slot on the
        // strength of this removal. Confirm no phone envelopes survive before
        // returning success; a survivor fails loudly so we never wipe the local
        // fingerprint over a live copy. Unlike the orphaned case above, a
        // recipient may well still exist — a fresh Remove (with up-to-date
        // status) would target it — so the message says to retry.
        verify_phone_copy_gone(
            client,
            cube_id,
            "The copy sealed to your phone (COINCUBE Mobile) is still restorable. Reopen Settings and \
             try Remove again to clear it.",
        )
        .await?;
    }
    Ok(())
}

/// Confirm the owner-keychain (phone) copy is actually gone before a removal
/// reports success and the caller clears the keychain drift slot (F5). Reached
/// from two branches of [`remove_backups`]:
///   * the `NoRecipient` branch, where the cached status said envelopes existed
///     but no owner-self recipient remains to delete; and
///   * the `delete_keychain == false` branch, where the cached overview showed
///     no phone copy at all and the teardown was skipped — that view can be
///     stale, so we verify rather than assume.
///
/// Re-fetches `/recovery-kit/status`:
///   * envelopes still present → hard error with the caller-supplied
///     `present_msg` (the advice differs: orphaned recipient → contact support;
///     stale overview → retry Remove);
///   * no envelopes / no kit at all → the copy is confirmed gone → `Ok`;
///   * the check itself fails → uncertain → hard error, so we never claim a
///     removal we couldn't confirm.
async fn verify_phone_copy_gone(
    client: &CoincubeClient,
    cube_id: u64,
    present_msg: &str,
) -> Result<(), String> {
    match client.get_recovery_kit_status(cube_id).await {
        Ok(status) => {
            let phone_present = status
                .owner_self
                .as_ref()
                .map(|o| o.has_envelope())
                .unwrap_or(false);
            if phone_present {
                Err(present_msg.to_string())
            } else {
                Ok(())
            }
        }
        // No kit at all on the server → nothing restorable survives.
        Err(CoincubeError::NotFound) => Ok(()),
        Err(e) => Err(format!(
            "Removed your password kit, but couldn't confirm the copy sealed to your phone \
             (COINCUBE Mobile) was cleared ({}). Reopen Settings to check before relying on removal.",
            e
        )),
    }
}

/// On upload failure, restore the `PasswordEntry` screen from the
/// snapshot we stashed inside `Uploading { pending }` at submit
/// time. The user keeps their password, confirm, acknowledge flag,
/// and (for mnemonic cubes) the decrypted mnemonic — so a transient
/// network error doesn't throw away their PIN-decryption work.
///
/// Uses `mem::replace` so the `Zeroizing`-wrapped fields stay
/// wrapped the whole time (no plain-`String` copy on the stack).
///
/// If the incoming state isn't `Uploading` — which would only
/// happen on a stale message arriving after `Cancel` or similar —
/// we fall back to a terminal `Error` screen, preserving the old
/// behavior for the edge case.
fn restore_entry_on_upload_error(flow: &mut RecoveryKitState, err: &str) {
    let prev = std::mem::replace(
        flow,
        RecoveryKitState::Error {
            message: err.to_string(),
        },
    );
    if let RecoveryKitState::Uploading { pending } | RecoveryKitState::SealingFile { pending } =
        prev
    {
        *flow = RecoveryKitState::PasswordEntry {
            mode: pending.mode,
            mnemonic: pending.mnemonic,
            password: pending.password,
            confirm: pending.confirm,
            acknowledged: pending.acknowledged,
            error: Some(err.to_string()),
        };
    }
    // Otherwise `flow` has already been set to the Error variant by
    // the `mem::replace` above — leave it.
}

/// Encrypt the Kit halves under `password` and PUT them to Connect.
///
/// `pub(crate)` because the **creation flow** uses it too: a Cube can now be
/// given its Recovery Kit before it is written to disk (`home.rs`), and that
/// must produce a byte-identical Kit to the one Settings produces later — same
/// blob version, same KDF params, same scheme string. One function is how that
/// stays true.
///
/// Since CDSK-33 the creation flow seals with `kit_file::pack` instead, and
/// the only caller left is the native recovery runner.
#[cfg(feature = "integration-tests")]
pub(crate) async fn encrypt_and_upload(
    client: CoincubeClient,
    cube_id_num: u64,
    mnemonic: Option<Zeroizing<Vec<String>>>,
    descriptor_blob: Option<DescriptorBlob>,
    cube_meta: SeedBlobCube,
    password: Zeroizing<String>,
) -> Result<RecoveryKitUploadOutcome, String> {
    encrypt_and_upload_wallet(
        client,
        cube_id_num,
        mnemonic,
        descriptor_blob.map(RecoveredWalletBlob::Vault),
        None,
        cube_meta,
        password,
    )
    .await
    .map_err(KitUploadError::into_message)
}

/// Why the Settings upload failed. Connect's plan refusal is kept apart so
/// the row can show the plan's limit instead of the error path.
#[derive(Debug)]
enum KitUploadError {
    /// 403 `RECOVERY_KIT_LIMIT_REACHED`, carrying the raw error string for
    /// callers that cannot switch to the row's refusal (such as a chained
    /// "Both" phone seal after the password kit already uploaded).
    LimitReached(String),
    Other(String),
}

impl From<String> for KitUploadError {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

impl KitUploadError {
    /// Connect's answer to `put_recovery_kit`, sorted.
    fn from_connect(error: &CoincubeError) -> Self {
        match crate::home::kit_step::classify_refusal(error) {
            crate::home::kit_step::ConnectRefusal::SlotsFull => {
                Self::LimitReached(error.to_string())
            }
            _ => Self::Other(error.to_string()),
        }
    }

    /// Connect's answer to `seal_and_upload_owner_self`, sorted.
    fn from_owner_self(error: OwnerSelfError) -> Self {
        match &error {
            OwnerSelfError::Connect(connect_err)
                if matches!(
                    crate::home::kit_step::classify_refusal(connect_err),
                    crate::home::kit_step::ConnectRefusal::SlotsFull
                ) =>
            {
                Self::LimitReached(error.to_string())
            }
            _ => Self::Other(error.to_string()),
        }
    }

    #[cfg_attr(not(feature = "integration-tests"), allow(dead_code))]
    fn into_message(self) -> String {
        match self {
            Self::LimitReached(_) => "RECOVERY_KIT_LIMIT_REACHED".to_string(),
            Self::Other(message) => message,
        }
    }

    /// The message a password upload's answer becomes. A new Connect copy on a
    /// Cube with no Connect kit switches the row to its plan refusal on 403
    /// `RECOVERY_KIT_LIMIT_REACHED`; an update on a Cube that already holds a
    /// Connect kit keeps the error path so the failure is not silently hidden.
    fn upload_message(
        res: Result<RecoveryKitUploadOutcome, Self>,
        report_slot_refusal: bool,
    ) -> RecoveryKitMessage {
        match res {
            Ok(outcome) => RecoveryKitMessage::UploadResult(Ok(outcome)),
            Err(Self::LimitReached(_)) if report_slot_refusal => {
                RecoveryKitMessage::UploadLimitReached
            }
            Err(Self::LimitReached(message) | Self::Other(message)) => {
                RecoveryKitMessage::UploadResult(Err(message))
            }
        }
    }

    /// The message a phone seal's answer becomes. A direct phone seal on a
    /// Cube with no Connect kit switches the row to its plan refusal on 403
    /// `RECOVERY_KIT_LIMIT_REACHED`; a chained "Both" seal (password kit
    /// already uploaded) or an update on a Cube that already holds a Connect
    /// kit keeps the error + status-reload path so the row does not silently
    /// hide the failure.
    fn phone_seal_message(
        res: Result<PhoneSealOutcome, Self>,
        report_slot_refusal: bool,
    ) -> RecoveryKitMessage {
        match res {
            Ok(outcome) => RecoveryKitMessage::PhoneSealResult(Ok(outcome)),
            Err(Self::LimitReached(_)) if report_slot_refusal => {
                RecoveryKitMessage::UploadLimitReached
            }
            Err(Self::LimitReached(message) | Self::Other(message)) => {
                RecoveryKitMessage::PhoneSealResult(Err(message))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn encrypt_and_upload_wallet(
    client: CoincubeClient,
    cube_id_num: u64,
    mnemonic: Option<Zeroizing<Vec<String>>>,
    descriptor_blob: Option<RecoveredWalletBlob>,
    imported: Option<ImportedBackupSource>,
    cube_meta: SeedBlobCube,
    password: Zeroizing<String>,
) -> Result<RecoveryKitUploadOutcome, KitUploadError> {
    let chain = ChainId::from_api_str(&cube_meta.network)
        .ok_or_else(|| "This Cube has an unsupported Recovery Kit network".to_string())?;
    let descriptor_blob =
        resolve_wallet_blob(descriptor_blob, imported, &cube_meta.uuid, chain).await?;
    let include_seed = mnemonic.is_some();
    let include_descriptor = descriptor_blob.is_some();

    if !include_seed && !include_descriptor {
        return Err(
            "Nothing to back up — mnemonic cubes need a PIN, passkey cubes need a Vault."
                .to_string()
                .into(),
        );
    }

    // Seed blob. Zeroisation invariants we maintain here:
    //
    // 1. The `phrase` string is constructed inline into the
    //    `SeedBlobMnemonic` initializer (no named binding) so it
    //    moves straight into the field. `SeedBlobMnemonic` derives
    //    `ZeroizeOnDrop`, so when `blob` drops at the end of this
    //    block the phrase's heap allocation is wiped.
    //
    // 2. `serde_json::to_vec` returns a plain `Vec<u8>` containing
    //    the JSON-serialised mnemonic — i.e. a second copy of the
    //    phrase bytes. Wrapping in `Zeroizing<Vec<u8>>` ensures those
    //    bytes are also wiped on drop. Without this wrap the JSON
    //    copy would linger on the heap past the end of this scope.
    //    `recovery::encrypt` takes `&[u8]` and `Zeroizing<Vec<u8>>`
    //    derefs cleanly.
    let seed_ct = if include_seed {
        let words = mnemonic.as_ref().unwrap();
        let blob = SeedBlob {
            version: BLOB_VERSION,
            cube: cube_meta.clone(),
            mnemonic: SeedBlobMnemonic {
                phrase: words.join(" "),
                language: "en".to_string(),
            },
        };
        let bytes: Zeroizing<Vec<u8>> = Zeroizing::new(
            serde_json::to_vec(&blob).map_err(|e| format!("serialize seed: {}", e))?,
        );
        Some(
            recovery::encrypt(&bytes, &password, KdfParams::SEED, &cube_id_num.to_string())
                .map_err(|e| format!("encrypt seed: {}", e))?,
        )
    } else {
        None
    };

    // Descriptor blob. Wrapping the serialised JSON in `Zeroizing<Vec<u8>>`
    // mirrors the seed-blob site above and ensures the plaintext bytes —
    // which embed the wallet's xpubs — are wiped when `bytes` drops at
    // the end of this block. The descriptor halves aren't as sensitive
    // as the mnemonic, but xpubs give watch-only spend access to every
    // address on the wallet and match the privacy discipline applied
    // to `DescriptorBlob`'s redacting Debug impl.
    let (desc_ct, desc_fp) = if include_descriptor {
        let blob = descriptor_blob.as_ref().unwrap();
        let bytes = serialize_wallet_blob(blob)?;
        let ct = recovery::encrypt(&bytes, &password, KdfParams::SEED, &cube_id_num.to_string())
            .map_err(|e| format!("encrypt descriptor: {}", e))?;
        let fp = wallet_blob_fingerprint(blob);
        (Some(ct), fp)
    } else {
        (None, None)
    };

    let seed_ref = seed_ct.as_deref();
    let desc_ref = desc_ct.as_deref();
    let kit: ApiRecoveryKit = client
        .put_recovery_kit(
            cube_id_num,
            seed_ref,
            desc_ref,
            RECOVERY_KIT_SCHEME_AES_256_GCM,
        )
        .await
        .map_err(|e| KitUploadError::from_connect(&e))?;

    Ok(RecoveryKitUploadOutcome {
        updated_at: kit.updated_at,
        now_has_seed: !kit.encrypted_cube_seed.is_empty(),
        now_has_descriptor: !kit.encrypted_wallet_descriptor.is_empty(),
        descriptor_fingerprint: desc_fp,
    })
}

/// Which per-method descriptor drift slot a persist targets (per-method drift,
/// PR 3). The password kit and the phone (Keychain) envelope each cache their
/// own last-sealed descriptor fingerprint so drift is judged independently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DescriptorFingerprintSlot {
    Password,
    Keychain,
}

/// Write one method's cached descriptor fingerprint onto a `CubeSettings`. Pure
/// (no IO) so the slot routing is unit-testable; the upload, phone-seal and
/// removal writes apply it inside the settings-file update.
fn apply_descriptor_fingerprint(
    cube: &mut settings::CubeSettings,
    slot: DescriptorFingerprintSlot,
    fingerprint: Option<String>,
) {
    match slot {
        DescriptorFingerprintSlot::Password => {
            cube.recovery_kit_last_backed_up_descriptor_fingerprint = fingerprint;
        }
        DescriptorFingerprintSlot::Keychain => {
            cube.recovery_kit_last_backed_up_keychain_descriptor_fingerprint = fingerprint;
        }
    }
}

/// Apply one mutation to this Cube's entry in `settings.json`. Every
/// Recovery-Kit bookkeeping write goes through here so a single write carries
/// all the fields one outcome touches (presence flag *and* drift slot), rather
/// than racing two settings updates against each other.
pub(crate) fn update_cube_settings(
    cache: &Cache,
    local_cube_id: &str,
    mutate: impl FnOnce(&mut settings::CubeSettings) + Send + 'static,
) -> Task<Message> {
    let network_dir = cache.datadir_path.network_directory(cache.chain());
    let cube_id = local_cube_id.to_string();
    let chain = cache.chain();
    Task::perform(
        async move {
            update_settings_file(&network_dir, |mut s| {
                if let Some(cube) = s.cubes.iter_mut().find(|c| c.id == cube_id && c.network == chain) {
                    mutate(cube);
                }
                Some(s)
            })
            .await
            .map_err(|e| {
                kit_toast(
                    "Couldn't save that setting",
                    "Try again. If it keeps failing, contact support and quote the reference below.",
                    &e.to_string(),
                )
            })
        },
        |res: Result<(), String>| match res {
            Ok(()) => Message::SettingsSaved,
            Err(e) => Message::View(view::Message::ShowError(e)),
        },
    )
}

/// Record a successful **password** kit upload: the presence flag (which is what
/// `has_recovery_kit()` reads for this method) plus, when this upload actually
/// carried a descriptor, the password drift slot. Both in one write.
///
/// The flag is separate from the fingerprint because a Cube with no Vault
/// uploads a seed-only kit — a real, restorable Recovery Kit with no descriptor
/// to fingerprint. Deriving presence from the fingerprint left those Cubes
/// reading "Registered to Connect — no recovery kit" on the Home card while the
/// Settings card, which asks the server, read "Recovery Kit backed up".
fn persist_password_kit_uploaded(
    cache: &Cache,
    local_cube_id: &str,
    fingerprint: Option<String>,
    now_holds: (bool, bool),
) -> Task<Message> {
    update_cube_settings(cache, local_cube_id, move |cube| {
        apply_password_kit_uploaded(cube, fingerprint, now_holds)
    })
}

/// Pure half of [`persist_password_kit_uploaded`]. `now_holds` is whether the
/// password kit holds the seed and a wallet descriptor after this upload, as
/// Connect answered it.
pub(crate) fn apply_password_kit_uploaded(
    cube: &mut settings::CubeSettings,
    fingerprint: Option<String>,
    (seed, descriptor): (bool, bool),
) {
    cube.recovery_kit_password_backed_up = true;
    // `None` means "this upload had no descriptor" — leave the drift slot
    // pointing at the descriptor still on the server rather than wiping it.
    if fingerprint.is_some() {
        apply_descriptor_fingerprint(cube, DescriptorFingerprintSlot::Password, fingerprint);
    }
    cube.recovery_kit_connect_holds = Some(holds_after_password_upload(
        cube.recovery_kit_connect_holds,
        seed,
        descriptor,
    ));
}

/// What Connect holds once the password kit holds `seed` and `descriptor`.
/// The phone copy is not touched by a password upload, so whatever more the
/// record already credited to Connect stands.
fn holds_after_password_upload(
    before: Option<settings::ConnectKitHolds>,
    seed: bool,
    descriptor: bool,
) -> settings::ConnectKitHolds {
    use settings::ConnectKitHolds as Holds;
    let rank = |holds: Holds| match holds {
        Holds::Nothing | Holds::Unknown => 0,
        Holds::DescriptorOnly => 1,
        Holds::Seed => 2,
        Holds::SeedAndDescriptor => 3,
    };
    let password = Holds::from_copies(seed || descriptor, seed, seed && descriptor);
    match before {
        Some(before) if rank(before) > rank(password) => before,
        _ => password,
    }
}

/// What Connect holds once the password kit is gone and the phone copy is
/// all that can be left, read from the last status this device loaded.
///
/// This is only asked after a removal failed past the password kit: the
/// phone step failed, or the check that the phone copy is gone found one or
/// could not run. So a status that showed no phone copy is not proof there
/// is none, and neither is having no status: both are unknown, never
/// "nothing". A phone copy sealed on another device leaves no trace here.
fn holds_after_password_removal(
    last_status: Option<&RecoveryKitStatus>,
) -> settings::ConnectKitHolds {
    use settings::ConnectKitHolds as Holds;
    match last_status.and_then(|status| backup_overview(Some(status)).keychain) {
        Some(phone) => Holds::from_copies(true, phone.seed, phone.seed && phone.descriptor),
        None => Holds::Unknown,
    }
}

/// Record a successful phone seal: the keychain drift slot when a descriptor
/// was sealed, and what Connect now holds. Pure half of the write
/// [`apply_phone_seal_result`] makes.
fn apply_phone_sealed(cube: &mut settings::CubeSettings, outcome: PhoneSealOutcome) {
    use settings::ConnectKitHolds as Holds;
    let previous = cube.recovery_kit_connect_holds;
    let has_password_evidence = cube.recovery_kit_password_backed_up
        || cube
            .recovery_kit_last_backed_up_descriptor_fingerprint
            .is_some()
        || cube.creation_recovery_kit.is_some();
    // A full phone copy settles the aggregate by itself. For a partial
    // replacement, the previous aggregate may include the old phone copy.
    let holds = match (outcome.has_seed, outcome.has_descriptor) {
        (true, true) => Holds::SeedAndDescriptor,
        (seed, _) => {
            let phone_only = if seed {
                Holds::Seed
            } else {
                Holds::DescriptorOnly
            };
            match previous {
                Some(Holds::Nothing | Holds::DescriptorOnly) => phone_only,
                None if !has_password_evidence => phone_only,
                Some(Holds::Seed) if seed => Holds::Seed,
                _ => Holds::Unknown,
            }
        }
    };
    cube.recovery_kit_connect_holds = Some(holds);
    if let Some(pin) = outcome.owner_self_pin.clone() {
        cube.owner_self_key_pin = Some(pin);
    }
    if outcome.descriptor_fingerprint.is_some() {
        apply_descriptor_fingerprint(
            cube,
            DescriptorFingerprintSlot::Keychain,
            outcome.descriptor_fingerprint,
        );
    }
}

/// Given the server's password-kit verdict from a fresh status load and the
/// locally-cached one, what (if anything) should be persisted? `None` means
/// "leave it alone" — either the status never loaded, or the two already agree
/// and a settings write would be pure churn on every Settings-page visit.
fn presence_to_reconcile(server: Option<bool>, local: bool) -> Option<bool> {
    server.filter(|s| *s != local)
}

/// The same decision for what Connect's copies hold
/// ([`settings::CubeSettings::recovery_kit_connect_holds`]): the server's
/// answer when it differs from the local one, including the first answer
/// this build ever gets. `None` means "leave it alone".
fn holds_to_reconcile(
    server: Option<settings::ConnectKitHolds>,
    local: Option<settings::ConnectKitHolds>,
) -> Option<settings::ConnectKitHolds> {
    server.filter(|answer| Some(*answer) != local)
}

/// Adopt the server's verdicts from a fresh status load: whether a password
/// Recovery Kit exists, and what the copies on Connect hold. Either may be
/// `None`, which leaves that fact as it is.
///
/// Called from the status-load handler on a mismatch. Deliberately leaves the
/// descriptor drift slots alone: the server knows whether a *kit* exists and
/// what it holds, but a slot records which descriptor **this device** last
/// uploaded — a kit created elsewhere gives us nothing to compare against,
/// and clobbering the slot either way would manufacture a false drift
/// verdict. Presence, contents and drift stay separate facts.
fn apply_status_reconciliation(
    cube: &mut settings::CubeSettings,
    presence: Option<bool>,
    holds: Option<settings::ConnectKitHolds>,
) {
    if let Some(present) = presence {
        cube.recovery_kit_password_backed_up = present;
    }
    if let Some(holds) = holds {
        cube.recovery_kit_connect_holds = Some(holds);
    }
}

/// Clear the password kit's presence flag and drift slot — used when the
/// password kit was torn down on the server but the overall Remove failed part
/// way through, so the keychain copy's state must be left alone. `remaining`
/// is what Connect is left holding ([`holds_after_password_removal`]).
fn clear_password_kit_state(
    cache: &Cache,
    local_cube_id: &str,
    remaining: settings::ConnectKitHolds,
) -> Task<Message> {
    update_cube_settings(cache, local_cube_id, move |cube| {
        apply_password_kit_cleared(cube, remaining)
    })
}

/// Pure half of [`clear_password_kit_state`].
fn apply_password_kit_cleared(
    cube: &mut settings::CubeSettings,
    remaining: settings::ConnectKitHolds,
) {
    cube.recovery_kit_password_backed_up = false;
    apply_descriptor_fingerprint(cube, DescriptorFingerprintSlot::Password, None);
    cube.recovery_kit_connect_holds = Some(remaining);
}

/// Clear **all** local kit bookkeeping in a single settings write — the
/// Remove-all path leaves nothing backed up, by either method, and so nothing to
/// compare a live descriptor against (per-method drift, PR 3).
fn clear_recovery_kit_state(cache: &Cache, local_cube_id: &str) -> Task<Message> {
    update_cube_settings(cache, local_cube_id, apply_recovery_kit_cleared)
}

/// Pure half of [`clear_recovery_kit_state`].
fn apply_recovery_kit_cleared(cube: &mut settings::CubeSettings) {
    // Nothing is left on Connect.
    apply_password_kit_cleared(cube, settings::ConnectKitHolds::Nothing);
    apply_descriptor_fingerprint(cube, DescriptorFingerprintSlot::Keychain, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_status_refresh_marks_cached_kit_stale() {
        let mut kit = RecoveryKit::new();
        kit.status = Some(status_complete());
        kit.status_loading = true;
        let _ = update(
            &mut kit,
            RecoveryKitMessage::StatusLoaded(Err("offline".into()), 0),
            &Cache::default(),
            "fixture-cube",
            SeedSource::Mnemonic,
            None,
            None,
            None,
        );
        assert!(!kit.status_loading);
        assert!(kit.status_stale);
        assert!(kit.status.is_some());
    }

    #[test]
    fn failed_refresh_dismisses_old_removal_and_rejects_late_mutations() {
        let mut kit = RecoveryKit::new();
        kit.status = Some(status_complete());
        kit.flow = RecoveryKitState::ConfirmRemove;
        kit.status_loading = true;
        let cache = Cache::default();
        let _ = update(
            &mut kit,
            RecoveryKitMessage::StatusLoaded(Err("offline".into()), 0),
            &cache,
            "fixture-cube",
            SeedSource::Mnemonic,
            None,
            None,
            None,
        );
        assert!(kit.status_stale);
        assert!(matches!(kit.flow, RecoveryKitState::None));

        let _ = update(
            &mut kit,
            RecoveryKitMessage::ConfirmRemove,
            &cache,
            "fixture-cube",
            SeedSource::Mnemonic,
            Some(CoincubeClient::new()),
            Some(42),
            None,
        );
        assert!(matches!(kit.flow, RecoveryKitState::None));

        let _ = update(
            &mut kit,
            RecoveryKitMessage::Start(RecoveryKitMode::Create),
            &cache,
            "fixture-cube",
            SeedSource::Mnemonic,
            Some(CoincubeClient::new()),
            Some(42),
            None,
        );
        assert!(matches!(kit.flow, RecoveryKitState::None));
    }

    #[test]
    fn loading_status_rejects_removal_before_confirmation() {
        let mut kit = RecoveryKit::new();
        kit.status = Some(status_complete());
        kit.status_loading = true;
        let _ = update(
            &mut kit,
            RecoveryKitMessage::Remove,
            &Cache::default(),
            "fixture-cube",
            SeedSource::Mnemonic,
            Some(CoincubeClient::new()),
            Some(42),
            None,
        );
        assert!(matches!(kit.flow, RecoveryKitState::None));
        kit.status_loading = false;
        kit.status = None;
        let _ = update(
            &mut kit,
            RecoveryKitMessage::Start(RecoveryKitMode::Create),
            &Cache::default(),
            "fixture-cube",
            SeedSource::Mnemonic,
            Some(CoincubeClient::new()),
            Some(42),
            None,
        );
        assert!(matches!(kit.flow, RecoveryKitState::None));
    }

    #[test]
    fn direct_confirm_without_review_screen_cannot_remove_a_fresh_kit() {
        let mut kit = RecoveryKit::new();
        kit.status = Some(status_complete());
        let _ = update(
            &mut kit,
            RecoveryKitMessage::ConfirmRemove,
            &Cache::default(),
            "fixture-cube",
            SeedSource::Mnemonic,
            Some(CoincubeClient::new()),
            Some(42),
            None,
        );
        assert!(matches!(kit.flow, RecoveryKitState::None));
    }

    fn imported_test_descriptor() -> ImportedWalletDescriptor {
        use coincube_core::miniscript::bitcoin::{
            bip32::{DerivationPath, Xpriv, Xpub},
            secp256k1::Secp256k1,
        };
        use std::str::FromStr;

        let secp = Secp256k1::new();
        let master = Xpriv::new_master(Network::Bitcoin, &[29; 32]).unwrap();
        let account = master
            .derive_priv(&secp, &DerivationPath::from_str("m/84h/0h/0h").unwrap())
            .unwrap();
        let xpub = Xpub::from_priv(&secp, &account);
        let key = format!("[{}/84h/0h/0h]{xpub}", master.fingerprint(&secp));
        ImportedWalletDescriptor::parse(
            &format!("wpkh({key}/0/*)"),
            Some(&format!("wpkh({key}/1/*)")),
            ChainId::Bitcoin,
        )
        .unwrap()
    }

    #[test]
    fn imported_backup_requires_exact_persisted_cube_attachment() {
        let descriptor = imported_test_descriptor();
        let wallet =
            settings::ImportedWalletAttachment::new(descriptor.clone(), ChainId::Bitcoin, 123, 200)
                .unwrap();
        let mut cube = settings::CubeSettings::new_with_raw_id(
            "import-cube".into(),
            "Import Cube".into(),
            ChainId::Bitcoin,
        );
        cube.bitcoin_import = Some(Box::new(settings::BitcoinImport {
            operation_id: uuid::Uuid::new_v4(),
            stage: settings::BitcoinImportStage::Syncing { wallet },
            last_error: None,
        }));
        assert_eq!(
            imported_attachment_error(&cube, None),
            Some(IMPORTED_BACKUP_SOURCE_UNAVAILABLE)
        );
        assert_eq!(
            imported_attachment_error(&cube, Some((&descriptor, 123, 200, ChainId::Bitcoin))),
            None
        );
        for stale in [
            (&descriptor, 124, 200, ChainId::Bitcoin),
            (&descriptor, 123, 201, ChainId::Bitcoin),
            (&descriptor, 123, 200, ChainId::Testnet),
        ] {
            assert!(imported_attachment_error(&cube, Some(stale)).is_some());
        }
        cube.bitcoin_import = None;
        assert!(
            imported_attachment_error(&cube, Some((&descriptor, 123, 200, ChainId::Bitcoin)))
                .is_some()
        );
    }

    #[test]
    fn imported_backup_fails_closed_when_settings_cannot_be_read() {
        use crate::dir::CoincubeDirectory;
        let missing_root = std::env::temp_dir().join(format!(
            "missing-import-kit-settings-{}",
            uuid::Uuid::new_v4()
        ));
        let mut cache = Cache {
            datadir_path: CoincubeDirectory::new(missing_root),
            has_imported_bitcoin: true,
            ..Cache::default()
        };
        assert!(imported_backup_source_error(&cache, "cube", None).is_some());
        cache.has_imported_bitcoin = false;
        assert!(imported_backup_source_error(&cache, "cube", None).is_none());
    }

    #[test]
    fn imported_backup_snapshot_rejects_missing_or_changed_daemon_identity() {
        let descriptor = imported_test_descriptor();
        let identity = descriptor.identity(ChainId::Bitcoin).unwrap().to_string();
        let status = coincubed::commands::ImportedWalletSync {
            wallet_identity: identity.clone(),
            chain_id: ChainId::Bitcoin,
            birthday: 123,
            initial_lookahead: 200,
            discovery_target: 200,
            receive_scanned: 400,
            change_scanned: 400,
            history_complete: true,
        };
        assert!(imported_snapshot_matches(
            &status,
            Some(ChainId::Bitcoin),
            &identity,
            ChainId::Bitcoin,
            123,
            200,
        ));
        assert!(!imported_snapshot_matches(
            &status,
            None,
            &identity,
            ChainId::Bitcoin,
            123,
            200,
        ));
        assert!(!imported_snapshot_matches(
            &status,
            Some(ChainId::Bitcoin),
            "other",
            ChainId::Bitcoin,
            123,
            200,
        ));
        assert!(!imported_snapshot_matches(
            &status,
            Some(ChainId::Bitcoin),
            &identity,
            ChainId::Bitcoin,
            123,
            300,
        ));
    }

    #[tokio::test]
    async fn backup_metadata_keeps_twin_cubes_separate() {
        use crate::{chain::ChainId, dir::CoincubeDirectory};
        let root_path = std::env::temp_dir().join(format!("backup-meta-{}", uuid::Uuid::new_v4()));
        let root = CoincubeDirectory::new(root_path.clone());
        for chain in [ChainId::Bitcoin, ChainId::BitcoinBlake2b] {
            let cube = settings::CubeSettings::new_with_raw_id(
                "same-id".into(),
                chain.api_str().into(),
                chain,
            );
            crate::app::settings::update_settings_file(
                &root.network_directory(chain),
                move |mut s| {
                    s.cubes.push(cube);
                    Some(s)
                },
            )
            .await
            .unwrap();
        }
        let mut cache = Cache {
            datadir_path: root.clone(),
            fiat_chain: ChainId::BitcoinBlake2b,
            ..Cache::default()
        };
        assert_eq!(
            lookup_cube(&cache, "same-id").map(|c| c.name).as_deref(),
            Some("bitcoin-blake2b")
        );
        cache.fiat_chain = ChainId::BitcoinBlake2bTestnet4;
        assert!(lookup_cube(&cache, "same-id").map(|c| c.name).is_none());
        std::fs::remove_dir_all(root_path).unwrap();
    }

    /// `gather_cube_meta` is the `start_phone_seal` feed: its chain string goes
    /// straight into the sealed phone recovery kit. The test above pins which
    /// Cube is selected; this pins the label that travels with it. A fork Cube
    /// spends on Bitcoin, so sourcing this from the address network yields
    /// "mainnet" while still selecting the correct Cube — the wrong value is
    /// sealed silently rather than refused.
    #[tokio::test]
    async fn gather_cube_meta_records_the_fork_chain_for_twin_cubes() {
        use crate::{chain::ChainId, dir::CoincubeDirectory};
        let root_path = std::env::temp_dir().join(format!("phone-meta-{}", uuid::Uuid::new_v4()));
        let root = CoincubeDirectory::new(root_path.clone());
        for chain in [ChainId::Bitcoin, ChainId::BitcoinBlake2b] {
            let cube = settings::CubeSettings::new_with_raw_id(
                "same-id".into(),
                "Twin Cube".into(),
                chain,
            );
            crate::app::settings::update_settings_file(
                &root.network_directory(chain),
                move |mut s| {
                    s.cubes.push(cube);
                    Some(s)
                },
            )
            .await
            .unwrap();
        }
        let mut cache = Cache {
            datadir_path: root.clone(),
            fiat_chain: ChainId::BitcoinBlake2b,
            // Deliberately the default Bitcoin address network: the fixture only
            // has teeth while the two possible sources disagree.
            ..Cache::default()
        };
        assert_ne!(
            ChainId::BitcoinBlake2b.api_str(),
            ChainId::from(cache.network).api_str(),
            "fixture is pointless unless the two sources disagree"
        );
        let (meta, uuid, network) =
            gather_cube_meta(&cache, "same-id").expect("fork Cube is present in settings");
        assert_eq!(uuid, "same-id");
        assert_eq!(
            meta.network,
            ChainId::BitcoinBlake2b.api_str(),
            "phone seal metadata recorded {} for a fork Cube",
            meta.network
        );
        assert_eq!(
            network, meta.network,
            "the returned network string and the blob's must not diverge"
        );
        // The twin on the other chain is still reachable under its own chain,
        // and carries its own label rather than the fork's.
        cache.fiat_chain = ChainId::Bitcoin;
        let (bitcoin_meta, _, _) =
            gather_cube_meta(&cache, "same-id").expect("Bitcoin twin is present too");
        assert_eq!(bitcoin_meta.network, ChainId::Bitcoin.api_str());
        std::fs::remove_dir_all(root_path).unwrap();
    }

    use crate::services::recovery::{
        DescriptorBlob, DescriptorBlobCube, DescriptorBlobSigner, DescriptorBlobVault,
    };

    fn status_complete() -> RecoveryKitStatus {
        RecoveryKitStatus {
            min_envelope_version: None,
            has_recovery_kit: true,
            has_encrypted_seed: true,
            has_encrypted_wallet_descriptor: true,
            encryption_scheme: "aes-256-gcm".into(),
            created_at: Some("2026-04-23T00:00:00Z".into()),
            updated_at: Some("2026-04-23T00:00:00Z".into()),
            owner_self: None,
        }
    }

    fn status_seed_only() -> RecoveryKitStatus {
        RecoveryKitStatus {
            min_envelope_version: None,
            has_recovery_kit: true,
            has_encrypted_seed: true,
            has_encrypted_wallet_descriptor: false,
            encryption_scheme: "aes-256-gcm".into(),
            created_at: Some("2026-04-23T00:00:00Z".into()),
            updated_at: Some("2026-04-23T00:00:00Z".into()),
            owner_self: None,
        }
    }

    fn status_absent() -> RecoveryKitStatus {
        RecoveryKitStatus {
            min_envelope_version: None,
            has_recovery_kit: false,
            has_encrypted_seed: false,
            has_encrypted_wallet_descriptor: false,
            encryption_scheme: String::new(),
            created_at: None,
            updated_at: None,
            owner_self: None,
        }
    }

    // Regression tests for the delete-is-idempotent behaviour: a
    // second delete of a already-removed kit (or any race where the
    // server no longer has the kit) should count as success so the
    // local-fingerprint cache gets cleared and the card refreshes —
    // not dead-end on an error screen that would leave a stale cache.

    #[test]
    fn normalize_delete_ok_stays_ok() {
        assert!(matches!(normalize_delete_result(Ok(())), Ok(())));
    }

    #[test]
    fn normalize_delete_not_found_becomes_ok() {
        // Second-delete / race case — treat as the desired end state.
        assert!(matches!(
            normalize_delete_result(Err(CoincubeError::NotFound)),
            Ok(())
        ));
    }

    #[test]
    fn normalize_delete_rate_limited_propagates() {
        // Server is asking us to back off — not idempotent success.
        let err = normalize_delete_result(Err(CoincubeError::RateLimited {
            retry_after: std::time::Duration::from_secs(30),
        }));
        assert!(err.is_err());
    }

    #[test]
    fn normalize_delete_api_error_propagates() {
        let err = normalize_delete_result(Err(CoincubeError::Api("boom".to_string())));
        assert!(matches!(err, Err(ref msg) if msg.contains("boom")));
    }

    // Regression tests for the upload-error-preserves-password-entry
    // flow: a transient upload failure must restore the user's
    // `PasswordEntry` screen with inputs intact, not drop them on
    // the floor and force a full PIN + password re-type.

    fn sample_pending() -> PasswordEntryPending {
        PasswordEntryPending {
            mode: RecoveryKitMode::Create,
            mnemonic: Some(Zeroizing::new(vec!["abandon".to_string(); 12])),
            password: Zeroizing::new("correct-horse-battery-staple".to_string()),
            confirm: Zeroizing::new("correct-horse-battery-staple".to_string()),
            acknowledged: true,
        }
    }

    // Regression tests for the Debug redaction on
    // `PasswordEntryPending` and `RecoveryKitState`. Without manual
    // impls, the derived versions would deref through `Zeroizing`
    // and print the password + mnemonic words to any `{:?}` site,
    // defeating the whole reason those fields are Zeroizing-wrapped.
    // Canary strings are unlikely to collide with `<redacted>` or
    // field names.

    const PASSWORD_CANARY: &str = "pwd-canary-XYZZY-XYZZY-XYZZY";
    const MNEMONIC_CANARY: &str = "mnemonic-canary-word-XYZZY";

    fn pending_with_canaries() -> PasswordEntryPending {
        PasswordEntryPending {
            mode: RecoveryKitMode::Create,
            mnemonic: Some(Zeroizing::new(vec![MNEMONIC_CANARY.to_string(); 12])),
            password: Zeroizing::new(PASSWORD_CANARY.to_string()),
            confirm: Zeroizing::new(PASSWORD_CANARY.to_string()),
            acknowledged: true,
        }
    }

    #[test]
    fn password_entry_pending_debug_redacts_secrets() {
        let p = pending_with_canaries();
        let r = format!("{:?}", p);
        assert!(
            !r.contains(PASSWORD_CANARY),
            "password leaked through PasswordEntryPending Debug: {}",
            r
        );
        assert!(
            !r.contains(MNEMONIC_CANARY),
            "mnemonic leaked through PasswordEntryPending Debug: {}",
            r
        );
        // Non-sensitive metadata is preserved for diagnostics.
        assert!(r.contains("Create"), "mode should be visible: {}", r);
        assert!(
            r.contains("acknowledged: true"),
            "acknowledged should be visible: {}",
            r
        );
    }

    #[test]
    fn recovery_kit_state_password_entry_debug_redacts_secrets() {
        let state = RecoveryKitState::PasswordEntry {
            mode: RecoveryKitMode::Create,
            mnemonic: Some(Zeroizing::new(vec![MNEMONIC_CANARY.to_string(); 12])),
            password: Zeroizing::new(PASSWORD_CANARY.to_string()),
            confirm: Zeroizing::new(PASSWORD_CANARY.to_string()),
            acknowledged: false,
            error: Some("wrong password".to_string()),
        };
        let r = format!("{:?}", state);
        assert!(
            !r.contains(PASSWORD_CANARY),
            "password leaked through PasswordEntry Debug: {}",
            r
        );
        assert!(
            !r.contains(MNEMONIC_CANARY),
            "mnemonic leaked through PasswordEntry Debug: {}",
            r
        );
        // Error messages are diagnostic and non-secret; surface them.
        assert!(
            r.contains("wrong password"),
            "error field should be visible: {}",
            r
        );
    }

    #[test]
    fn recovery_kit_state_uploading_debug_redacts_via_pending() {
        // The `Uploading { pending }` branch delegates to
        // `PasswordEntryPending`'s redacting Debug; verify the
        // composite doesn't re-expose the secrets.
        let state = RecoveryKitState::Uploading {
            pending: pending_with_canaries(),
        };
        let r = format!("{:?}", state);
        assert!(!r.contains(PASSWORD_CANARY), "pwd leaked: {}", r);
        assert!(!r.contains(MNEMONIC_CANARY), "mnemonic leaked: {}", r);
    }

    #[test]
    fn upload_error_restores_password_entry_from_uploading_snapshot() {
        let mut flow = RecoveryKitState::Uploading {
            pending: sample_pending(),
        };
        restore_entry_on_upload_error(&mut flow, "Connect timed out");
        match flow {
            RecoveryKitState::PasswordEntry {
                mode,
                mnemonic,
                password,
                confirm,
                acknowledged,
                error,
            } => {
                assert_eq!(mode, RecoveryKitMode::Create);
                assert!(mnemonic.is_some(), "mnemonic must survive the round-trip");
                assert_eq!(mnemonic.as_ref().unwrap().len(), 12);
                assert_eq!(password.as_str(), "correct-horse-battery-staple");
                assert_eq!(confirm.as_str(), "correct-horse-battery-staple");
                assert!(acknowledged);
                assert_eq!(error.as_deref(), Some("Connect timed out"));
            }
            other => panic!("expected PasswordEntry, got {:?}", other),
        }
    }

    #[test]
    fn upload_error_from_non_uploading_state_falls_back_to_error() {
        // State drift — e.g. a stale `UploadResult` arrives after
        // the user hit Cancel and the flow is already `None`.
        // Don't crash or silently revert; surface the error.
        let mut flow = RecoveryKitState::None;
        restore_entry_on_upload_error(&mut flow, "stale upload result");
        assert!(matches!(
            flow,
            RecoveryKitState::Error { ref message } if message == "stale upload result"
        ));
    }

    #[test]
    fn set_protection_error_shows_inline_on_choice_screen() {
        // On the protection-choice screen a synchronous phone-seal
        // bail-out should surface inline so the user stays put.
        let mut rk = RecoveryKit::new();
        rk.flow = RecoveryKitState::ProtectionChoice {
            mode: RecoveryKitMode::Create,
            mnemonic: None,
            phone: PhoneKey::Absent,
            error: None,
        };
        set_protection_error(&mut rk, "Sign in to Connect to back up to your phone.");
        assert!(matches!(
            rk.flow,
            RecoveryKitState::ProtectionChoice { ref error, .. }
                if error.as_deref() == Some("Sign in to Connect to back up to your phone.")
        ));
    }

    #[test]
    fn set_protection_error_from_uploading_falls_back_to_error() {
        // The "Both" chain reaches `start_phone_seal` with the flow in
        // `Uploading` (the password kit already uploaded). A synchronous
        // bail-out there must NOT silently no-op — that left the wizard
        // stuck on the uploading screen forever — but transition to the
        // terminal error state so the failure is visible.
        let mut rk = RecoveryKit::new();
        rk.flow = RecoveryKitState::Uploading {
            pending: sample_pending(),
        };
        set_protection_error(&mut rk, "Failed to read settings file.");
        assert!(matches!(
            rk.flow,
            RecoveryKitState::Error { ref message } if message == "Failed to read settings file."
        ));
    }

    #[test]
    fn fail_phone_preflight_restores_mnemonic_on_choice_screen() {
        // Direct Phone path: `SelectProtectionMode` lifts the mnemonic
        // out of the choice screen for the seal, so the flow is
        // `ProtectionChoice` with `mnemonic: None`. A preflight bail-out
        // must put the mnemonic back (so a retry can still escrow the
        // seed) AND surface the error inline.
        let mut rk = RecoveryKit::new();
        rk.flow = RecoveryKitState::ProtectionChoice {
            mode: RecoveryKitMode::Create,
            mnemonic: None,
            phone: PhoneKey::Absent,
            error: None,
        };
        let mnemonic = Some(Zeroizing::new(vec!["word".to_string(); 12]));
        let _ = fail_phone_preflight(
            &mut rk,
            mnemonic,
            "Sign in to Connect to back up to your phone.",
        );
        match &rk.flow {
            RecoveryKitState::ProtectionChoice {
                mnemonic, error, ..
            } => {
                assert_eq!(
                    mnemonic.as_ref().map(|m| m.len()),
                    Some(12),
                    "mnemonic must be restored so a retry can still escrow the seed"
                );
                assert_eq!(
                    error.as_deref(),
                    Some("Sign in to Connect to back up to your phone.")
                );
            }
            other => panic!("expected ProtectionChoice, got {:?}", other),
        }
    }

    #[test]
    fn fail_phone_preflight_from_uploading_transitions_to_error() {
        // "Both" chain: the password kit already uploaded and the flow is
        // `Uploading`. A preflight bail-out must not strand the wizard
        // there — it transitions to the terminal error state (the lifted
        // mnemonic is no longer needed and is dropped).
        let mut rk = RecoveryKit::new();
        rk.flow = RecoveryKitState::Uploading {
            pending: sample_pending(),
        };
        let mnemonic = Some(Zeroizing::new(vec!["word".to_string(); 12]));
        let _ = fail_phone_preflight(&mut rk, mnemonic, "Failed to read settings file.");
        assert!(matches!(
            rk.flow,
            RecoveryKitState::Error { ref message } if message == "Failed to read settings file."
        ));
    }

    // Regression tests for the Start-handler auth gate: the wizard
    // must not push the user into PIN/password entry when the
    // upload is guaranteed to fail at the end (not signed in, or
    // the Cube isn't registered yet). Without these, users waste
    // re-entering their PIN + typing a password only to hit "Sign
    // in to Connect" on Submit.

    #[test]
    fn start_guard_fails_without_client() {
        assert_eq!(start_guard(None, Some(42)), StartGuard::NotSignedIn);
        assert_eq!(start_guard(None, None), StartGuard::NotSignedIn);
    }

    #[test]
    fn start_guard_fails_without_cube_id() {
        let client = CoincubeClient::for_test("http://localhost");
        assert_eq!(
            start_guard(Some(&client), None),
            StartGuard::CubeNotRegistered
        );
    }

    #[test]
    fn start_guard_ok_when_authed_and_registered() {
        let client = CoincubeClient::for_test("http://localhost");
        assert_eq!(start_guard(Some(&client), Some(42)), StartGuard::Ok);
    }

    // Regression tests for the seed-only-upload fingerprint-clobber
    // bug: a seed-only upload (AddSeed mode on a mnemonic cube) must
    // not wipe a previously-stored drift fingerprint. Otherwise the
    // descriptor that's still on the server becomes invisible to
    // W12 drift detection.

    #[test]
    fn next_fingerprint_none_on_seed_only_upload() {
        let outcome = RecoveryKitUploadOutcome {
            updated_at: "2026-04-23T00:00:00Z".into(),
            now_has_seed: true,
            now_has_descriptor: false,
            descriptor_fingerprint: None,
        };
        assert!(
            next_fingerprint_to_persist(&outcome).is_none(),
            "seed-only upload must signal 'skip persist' so the \
             previously-stored fingerprint is preserved",
        );
    }

    #[test]
    fn next_fingerprint_some_when_descriptor_uploaded() {
        let outcome = RecoveryKitUploadOutcome {
            updated_at: "2026-04-23T00:00:00Z".into(),
            now_has_seed: true,
            now_has_descriptor: true,
            descriptor_fingerprint: Some("a".repeat(64)),
        };
        assert_eq!(next_fingerprint_to_persist(&outcome), Some("a".repeat(64)));
    }

    // ── Per-method descriptor drift slots (plan §PR3) ───────────────────────
    //
    // The password kit and the phone (Keychain) envelope each cache their own
    // last-sealed descriptor fingerprint so drift is judged independently. These
    // pin the slot routing the phone-seal and upload writes /
    // `clear_descriptor_fingerprints` apply inside the settings-file update.

    fn cube_with_both_slots() -> settings::CubeSettings {
        let mut cube = settings::CubeSettings::new("Slots".to_string(), Network::Bitcoin);
        cube.recovery_kit_last_backed_up_descriptor_fingerprint = Some("pw-fp".to_string());
        cube.recovery_kit_last_backed_up_keychain_descriptor_fingerprint =
            Some("kc-fp".to_string());
        cube
    }

    #[test]
    fn keychain_persist_writes_only_the_keychain_slot() {
        // A phone seal persists the keychain slot and must not touch the
        // password slot (they're independent restore paths).
        let mut cube = settings::CubeSettings::new("C".to_string(), Network::Bitcoin);
        cube.recovery_kit_last_backed_up_descriptor_fingerprint = Some("pw-fp".to_string());
        apply_descriptor_fingerprint(
            &mut cube,
            DescriptorFingerprintSlot::Keychain,
            Some("kc-fp".to_string()),
        );
        assert_eq!(
            cube.recovery_kit_last_backed_up_keychain_descriptor_fingerprint
                .as_deref(),
            Some("kc-fp")
        );
        assert_eq!(
            cube.recovery_kit_last_backed_up_descriptor_fingerprint
                .as_deref(),
            Some("pw-fp"),
            "keychain persist must leave the password slot intact"
        );
    }

    #[test]
    fn password_persist_writes_only_the_password_slot() {
        let mut cube = settings::CubeSettings::new("C".to_string(), Network::Bitcoin);
        cube.recovery_kit_last_backed_up_keychain_descriptor_fingerprint =
            Some("kc-fp".to_string());
        apply_descriptor_fingerprint(
            &mut cube,
            DescriptorFingerprintSlot::Password,
            Some("pw-fp".to_string()),
        );
        assert_eq!(
            cube.recovery_kit_last_backed_up_descriptor_fingerprint
                .as_deref(),
            Some("pw-fp")
        );
        assert_eq!(
            cube.recovery_kit_last_backed_up_keychain_descriptor_fingerprint
                .as_deref(),
            Some("kc-fp"),
            "password persist must leave the keychain slot intact"
        );
    }

    #[test]
    fn remove_clears_both_slots() {
        // `clear_recovery_kit_state` applies both clears — plus the password
        // presence flag — in one write: Remove-all leaves nothing backed up, and
        // so nothing to drift against, by either method.
        let mut cube = cube_with_both_slots();
        cube.recovery_kit_password_backed_up = true;
        apply_recovery_kit_cleared(&mut cube);
        assert!(cube
            .recovery_kit_last_backed_up_descriptor_fingerprint
            .is_none());
        assert!(cube
            .recovery_kit_last_backed_up_keychain_descriptor_fingerprint
            .is_none());
        assert!(
            !cube.has_recovery_kit(),
            "Remove-all must leave the Cube reading as having no recovery kit"
        );
    }

    // ── Password-kit presence is independent of the descriptor (Vault-less
    //    Cubes) ────────────────────────────────────────────────────────────────

    #[test]
    fn seed_only_upload_marks_the_cube_backed_up() {
        // A Cube with no Vault uploads a seed-only kit: a real, restorable
        // Recovery Kit with no descriptor to fingerprint. It must still read as
        // backed up, otherwise the Home card says "Registered to Connect — no
        // recovery kit" while the Settings card (which asks the server) says
        // "Recovery Kit backed up".
        let mut cube = settings::CubeSettings::new("Cube only".to_string(), Network::Bitcoin);
        cube.remote_synced = true;
        assert!(cube.vault_wallet_id.is_none());

        let outcome = RecoveryKitUploadOutcome {
            updated_at: "2026-08-08T17:35:00Z".to_string(),
            now_has_seed: true,
            now_has_descriptor: false,
            descriptor_fingerprint: None,
        };
        apply_password_kit_uploaded(
            &mut cube,
            next_fingerprint_to_persist(&outcome),
            (outcome.now_has_seed, outcome.now_has_descriptor),
        );

        assert!(cube.recovery_kit_password_backed_up);
        assert!(
            cube.recovery_kit_last_backed_up_descriptor_fingerprint
                .is_none(),
            "a seed-only upload has no descriptor to fingerprint"
        );
        assert!(cube.has_recovery_kit());
        assert_eq!(
            cube.connect_state(),
            settings::CubeConnectState::BackedUp,
            "a Vault-less Cube with a kit on Connect is backed up, not merely registered"
        );
    }

    #[test]
    fn seed_only_upload_does_not_wipe_an_existing_descriptor_fingerprint() {
        // `AddSeed` on a Cube that already has a descriptor half on the server
        // uploads seed-only. The presence flag flips on, but the drift slot must
        // keep pointing at the descriptor Connect still holds.
        let mut cube = settings::CubeSettings::new("Add seed".to_string(), Network::Bitcoin);
        cube.recovery_kit_last_backed_up_descriptor_fingerprint = Some("pw-fp".to_string());
        apply_password_kit_uploaded(&mut cube, None, (true, true));
        assert_eq!(
            cube.recovery_kit_last_backed_up_descriptor_fingerprint
                .as_deref(),
            Some("pw-fp"),
            "a seed-only upload must not disable drift detection for the stored descriptor"
        );
        assert!(cube.recovery_kit_password_backed_up);
    }

    #[test]
    fn status_load_reconciles_presence_only_on_a_mismatch() {
        // Heals a Cube backed up before the presence flag existed, and one
        // backed up from another device: the server is authoritative for the
        // password kit, so adopt its verdict.
        assert_eq!(presence_to_reconcile(Some(true), false), Some(true));
        // ...and the reverse — a kit removed from another device.
        assert_eq!(presence_to_reconcile(Some(false), true), Some(false));
        // Agreement writes nothing: otherwise every Settings-page visit would
        // rewrite settings.json and fire a `SettingsSaved` round-trip.
        assert_eq!(presence_to_reconcile(Some(true), true), None);
        assert_eq!(presence_to_reconcile(Some(false), false), None);
        // No status loaded (a failed fetch keeps the prior cache) — leave the
        // persisted flag alone rather than treating "unknown" as "absent".
        assert_eq!(presence_to_reconcile(None, true), None);
        assert_eq!(presence_to_reconcile(None, false), None);
    }

    use settings::{ConnectKitHolds as Holds, KitBadge};

    #[test]
    fn status_load_reconciles_what_connect_holds_including_the_first_answer() {
        // Never learned on this build: any answer is news.
        for answer in [Holds::Nothing, Holds::Seed, Holds::SeedAndDescriptor] {
            assert_eq!(holds_to_reconcile(Some(answer), None), Some(answer));
        }
        // Changed from another device.
        assert_eq!(
            holds_to_reconcile(Some(Holds::Nothing), Some(Holds::SeedAndDescriptor)),
            Some(Holds::Nothing)
        );
        // A removal this device could not confirm is settled by the status.
        assert_eq!(
            holds_to_reconcile(Some(Holds::Seed), Some(Holds::Unknown)),
            Some(Holds::Seed)
        );
        // Agreement writes nothing.
        assert_eq!(
            holds_to_reconcile(Some(Holds::Seed), Some(Holds::Seed)),
            None
        );
        // No status loaded: what is recorded stays as it was.
        assert_eq!(holds_to_reconcile(None, None), None);
        assert_eq!(holds_to_reconcile(None, Some(Holds::Seed)), None);
    }

    /// The answer a status load persists, from the status itself.
    fn status_holds(status: &RecoveryKitStatus) -> Holds {
        backup_overview(Some(status)).connect_holds()
    }

    fn phone_copy(kinds: &[&str]) -> crate::services::coincube::OwnerSelfRecoverySummary {
        crate::services::coincube::OwnerSelfRecoverySummary {
            has_recipient: true,
            tier: "full_cube".into(),
            envelope_kinds: kinds.iter().map(|kind| kind.to_string()).collect(),
            updated_at: None,
        }
    }

    fn status_nothing() -> RecoveryKitStatus {
        RecoveryKitStatus {
            min_envelope_version: None,
            has_recovery_kit: false,
            has_encrypted_seed: false,
            has_encrypted_wallet_descriptor: false,
            ..status_complete()
        }
    }

    #[test]
    fn the_status_says_what_the_connect_copies_hold() {
        assert_eq!(status_holds(&status_nothing()), Holds::Nothing);
        // The password kit, from its two halves.
        assert_eq!(status_holds(&status_complete()), Holds::SeedAndDescriptor);
        let mut seed_only = status_complete();
        seed_only.has_encrypted_wallet_descriptor = false;
        assert_eq!(status_holds(&seed_only), Holds::Seed);
        // The phone copy, from its envelope kinds.
        let mut phone = status_nothing();
        phone.owner_self = Some(phone_copy(&["seed", "descriptor"]));
        assert_eq!(status_holds(&phone), Holds::SeedAndDescriptor);
        phone.owner_self = Some(phone_copy(&["seed"]));
        assert_eq!(status_holds(&phone), Holds::Seed);
        // A recipient with nothing sealed to it is not a copy.
        phone.owner_self = Some(phone_copy(&[]));
        assert_eq!(status_holds(&phone), Holds::Nothing);
        // A descriptor with no seed in any copy: a Vault-only phone key, or
        // an older passkey kit.
        phone.owner_self = Some(phone_copy(&["descriptor"]));
        assert_eq!(status_holds(&phone), Holds::DescriptorOnly);
        let mut descriptor_only = status_complete();
        descriptor_only.has_encrypted_seed = false;
        assert_eq!(status_holds(&descriptor_only), Holds::DescriptorOnly);
        // The seed in one copy and the descriptor in the other do not make
        // one copy that brings back the Vault.
        let mut split = seed_only.clone();
        split.owner_self = Some(phone_copy(&["descriptor"]));
        assert_eq!(status_holds(&split), Holds::Seed);
    }

    fn cube_with_vault() -> settings::CubeSettings {
        settings::CubeSettings::new("C".to_string(), Network::Bitcoin).with_vault(
            settings::VaultIdentity {
                wallet_id: settings::WalletId::new("vault".to_string(), Some(1)),
                fingerprint: Some("aaaaaaaa".to_string()),
            },
        )
    }

    #[test]
    fn a_kit_made_elsewhere_reads_full_in_the_launcher_once_the_status_loads() {
        // Restored here, with its Vault: the presence flag is all there is.
        let mut cube = cube_with_vault();
        cube.recovery_kit_password_backed_up = true;
        assert_eq!(cube.recovery_kit_badge(), KitBadge::NotChecked);

        // The status loads and Connect's kit holds the descriptor.
        let holds = holds_to_reconcile(
            Some(status_holds(&status_complete())),
            cube.recovery_kit_connect_holds,
        );
        apply_status_reconciliation(&mut cube, None, holds);
        assert_eq!(
            cube.recovery_kit_connect_holds,
            Some(Holds::SeedAndDescriptor)
        );
        assert_eq!(cube.recovery_kit_badge(), KitBadge::Full);
        assert!(
            cube.recovery_kit_last_backed_up_descriptor_fingerprint
                .is_none(),
            "reconciling never invents a drift slot"
        );

        // Or it does not: the warning is now a known one.
        let mut seed_only = status_complete();
        seed_only.has_encrypted_wallet_descriptor = false;
        let holds = holds_to_reconcile(
            Some(status_holds(&seed_only)),
            cube.recovery_kit_connect_holds,
        );
        apply_status_reconciliation(&mut cube, None, holds);
        assert_eq!(cube.recovery_kit_connect_holds, Some(Holds::Seed));
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialVaultNotCovered);

        // Presence and contents are reconciled together or apart.
        apply_status_reconciliation(&mut cube, Some(false), None);
        assert!(!cube.recovery_kit_password_backed_up);
        assert_eq!(cube.recovery_kit_connect_holds, Some(Holds::Seed));
    }

    #[test]
    fn an_upload_records_what_the_password_kit_now_holds() {
        let upload = |before, seed, descriptor| {
            let mut cube = settings::CubeSettings::new("C".to_string(), Network::Bitcoin);
            cube.recovery_kit_connect_holds = before;
            apply_password_kit_uploaded(&mut cube, None, (seed, descriptor));
            cube.recovery_kit_connect_holds
        };
        // The first kit: seed only, or with the Vault.
        assert_eq!(upload(None, true, false), Some(Holds::Seed));
        assert_eq!(upload(None, true, true), Some(Holds::SeedAndDescriptor));
        // The descriptor added to a seed-only kit.
        assert_eq!(
            upload(Some(Holds::Seed), true, true),
            Some(Holds::SeedAndDescriptor)
        );
        // The seed added beside a descriptor that stood alone.
        assert_eq!(
            upload(Some(Holds::DescriptorOnly), true, true),
            Some(Holds::SeedAndDescriptor)
        );
        // A seed-only upload leaves a phone copy that holds the Vault alone.
        assert_eq!(
            upload(Some(Holds::SeedAndDescriptor), true, false),
            Some(Holds::SeedAndDescriptor)
        );
        // An unconfirmed removal is settled by what was just uploaded.
        assert_eq!(upload(Some(Holds::Unknown), true, false), Some(Holds::Seed));
    }

    #[test]
    fn a_removal_records_what_is_left_from_the_last_known_status() {
        // Remove-all leaves nothing on Connect.
        let mut all = cube_with_both_slots();
        all.recovery_kit_password_backed_up = true;
        apply_recovery_kit_cleared(&mut all);
        assert_eq!(all.recovery_kit_connect_holds, Some(Holds::Nothing));
        assert!(!all.has_any_recovery_kit());

        // The password kit is gone and the phone step failed. What is left
        // is the phone copy the last status showed, whichever device sealed
        // it.
        assert_eq!(
            holds_after_password_removal(Some(&status_both_modes())),
            Holds::SeedAndDescriptor
        );
        let mut seed_phone = status_complete();
        seed_phone.owner_self = Some(phone_copy(&["seed"]));
        assert_eq!(holds_after_password_removal(Some(&seed_phone)), Holds::Seed);
        // The last status showed no phone copy. This path is only reached
        // when the phone step failed, or the check that the copy is gone
        // found one or could not run, so that is not proof: unknown.
        assert_eq!(
            holds_after_password_removal(Some(&status_complete())),
            Holds::Unknown
        );
        // No status to read: unknown, never "nothing".
        assert_eq!(holds_after_password_removal(None), Holds::Unknown);
    }

    #[test]
    fn a_phone_seal_records_what_it_is_known_to_have_stored() {
        let sealed = |before: Option<Holds>, seed: bool, descriptor: bool| {
            let mut cube = settings::CubeSettings::new("C".to_string(), Network::Bitcoin);
            cube.recovery_kit_connect_holds = before;
            apply_phone_sealed(
                &mut cube,
                PhoneSealOutcome {
                    has_seed: seed,
                    has_descriptor: descriptor,
                    descriptor_fingerprint: descriptor.then(|| "kc-fp".to_string()),
                    owner_self_pin: None,
                },
            );
            assert_eq!(
                cube.recovery_kit_last_backed_up_keychain_descriptor_fingerprint
                    .as_deref(),
                descriptor.then_some("kc-fp"),
                "the slot is written only for a sealed descriptor"
            );
            cube.recovery_kit_connect_holds
        };
        // An empty seal is refused, so a seal with no descriptor carried
        // the seed. Connect held nothing, or no seed: now it holds the seed.
        for before in [
            None,
            Some(Holds::Nothing),
            Some(Holds::DescriptorOnly),
            Some(Holds::Seed),
        ] {
            assert_eq!(
                sealed(before, true, false),
                Some(Holds::Seed),
                "{:?}",
                before
            );
        }
        // Which copy held the seed and descriptor is not recorded, so after
        // a seed-only seal that is unknown, as an unconfirmed removal stays.
        for before in [Some(Holds::SeedAndDescriptor), Some(Holds::Unknown)] {
            assert_eq!(
                sealed(before, true, false),
                Some(Holds::Unknown),
                "{:?}",
                before
            );
        }
        for before in [
            None,
            Some(Holds::Nothing),
            Some(Holds::Seed),
            Some(Holds::Unknown),
            Some(Holds::SeedAndDescriptor),
        ] {
            assert_eq!(sealed(before, true, true), Some(Holds::SeedAndDescriptor));
        }
        assert_eq!(
            sealed(Some(Holds::Nothing), false, true),
            Some(Holds::DescriptorOnly)
        );
        assert_eq!(sealed(Some(Holds::Seed), false, true), Some(Holds::Unknown));

        // Never reconciled, with signs of a password kit this device cannot
        // weigh against the seal: unknown.
        let mut flagged = settings::CubeSettings::new("C".to_string(), Network::Bitcoin);
        flagged.recovery_kit_password_backed_up = true;
        apply_phone_sealed(
            &mut flagged,
            PhoneSealOutcome {
                has_seed: true,
                has_descriptor: false,
                descriptor_fingerprint: None,
                owner_self_pin: None,
            },
        );
        assert_eq!(flagged.recovery_kit_connect_holds, Some(Holds::Unknown));
        // A seal must not drop a slot it did not write.
        let mut slotted = cube_with_both_slots();
        apply_phone_sealed(
            &mut slotted,
            PhoneSealOutcome {
                has_seed: true,
                has_descriptor: false,
                descriptor_fingerprint: None,
                owner_self_pin: None,
            },
        );
        assert_eq!(
            slotted
                .recovery_kit_last_backed_up_keychain_descriptor_fingerprint
                .as_deref(),
            Some("kc-fp")
        );
        assert_eq!(slotted.recovery_kit_connect_holds, Some(Holds::Unknown));
    }

    /// A Cube saved in a datadir of its own, and the cache that points at
    /// it, so a handler's settings write can be read back.
    pub(super) struct SavedCube {
        root: tempfile::TempDir,
        runtime: tokio::runtime::Runtime,
        cache: Cache,
        id: String,
    }

    impl SavedCube {
        pub(super) fn new(cube: settings::CubeSettings) -> Self {
            let root = tempfile::tempdir().unwrap();
            let cache = Cache {
                datadir_path: crate::dir::CoincubeDirectory::new(root.path().to_path_buf()),
                recovery_kit_password_backed_up: cube.recovery_kit_password_backed_up,
                recovery_kit_connect_holds: cube.recovery_kit_connect_holds,
                ..Cache::default()
            };
            assert_eq!(cache.chain(), cube.network);
            let dir = cache.datadir_path.network_directory(cache.chain());
            std::fs::create_dir_all(dir.path()).unwrap();
            let id = cube.id.clone();
            let saved = settings::Settings {
                cubes: vec![cube],
                ..Default::default()
            };
            std::fs::write(
                dir.path().join(settings::SETTINGS_FILE_NAME),
                serde_json::to_vec(&saved).unwrap(),
            )
            .unwrap();
            Self {
                root,
                runtime: tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap(),
                cache,
                id,
            }
        }

        /// Send `msg` to the Recovery Kit reducer, signed out so no request
        /// leaves, and run every task it returns.
        pub(super) fn send(&self, rk: &mut RecoveryKit, msg: RecoveryKitMessage) {
            drop(self.answers(rk, msg));
        }

        /// The reducer with this Cube and a signed-in, registered Connect
        /// session, the returned task not run.
        pub(super) fn update_signed_in(
            &self,
            rk: &mut RecoveryKit,
            msg: RecoveryKitMessage,
            server_cube_id: u64,
        ) -> Task<Message> {
            update(
                rk,
                msg,
                &self.cache,
                &self.id,
                SeedSource::Mnemonic,
                Some(CoincubeClient::new()),
                Some(server_cube_id),
                None,
            )
        }

        /// The reducer with this Cube and no Connect session or
        /// registration, the returned task not run.
        pub(super) fn update(
            &self,
            rk: &mut RecoveryKit,
            msg: RecoveryKitMessage,
        ) -> Task<Message> {
            update(
                rk,
                msg,
                &self.cache,
                &self.id,
                SeedSource::Mnemonic,
                None,
                None,
                None,
            )
        }

        /// As [`Self::send`], returning the Recovery Kit messages the tasks
        /// answered with.
        pub(super) fn answers(
            &self,
            rk: &mut RecoveryKit,
            msg: RecoveryKitMessage,
        ) -> Vec<RecoveryKitMessage> {
            use iced::futures::StreamExt;
            let task = self.update(rk, msg);
            let Some(stream) = iced_runtime::task::into_stream(task) else {
                return Vec::new();
            };
            self.runtime
                .block_on(stream.collect::<Vec<_>>())
                .into_iter()
                .filter_map(|action| match action {
                    iced_runtime::Action::Output(Message::View(view::Message::Settings(
                        view::SettingsMessage::RecoveryKit(msg),
                    ))) => Some(msg),
                    _ => None,
                })
                .collect()
        }

        /// The Cube as `settings.json` now has it.
        pub(super) fn saved(&self) -> settings::CubeSettings {
            assert!(self.root.path().exists());
            let dir = self
                .cache
                .datadir_path
                .network_directory(self.cache.chain());
            settings::Settings::from_file(&dir)
                .unwrap()
                .cubes
                .into_iter()
                .find(|cube| cube.id == self.id)
                .expect("the Cube is still saved")
        }
    }

    #[test]
    fn a_status_load_saves_what_connect_holds_even_when_presence_agrees() {
        // The presence flag already agrees with Connect, so the write is for
        // what the kit holds alone.
        let mut cube = cube_with_vault();
        cube.recovery_kit_password_backed_up = true;
        let saved = SavedCube::new(cube);
        assert_eq!(saved.saved().recovery_kit_badge(), KitBadge::NotChecked);
        let mut rk = RecoveryKit::new();
        saved.send(
            &mut rk,
            RecoveryKitMessage::StatusLoaded(Ok(Some(status_complete())), 0),
        );
        let after = saved.saved();
        assert_eq!(
            after.recovery_kit_connect_holds,
            Some(Holds::SeedAndDescriptor)
        );
        assert!(after.recovery_kit_password_backed_up);
        assert_eq!(after.recovery_kit_badge(), KitBadge::Full);
    }

    #[test]
    fn a_status_load_that_finds_no_kit_is_not_overridden_by_old_digests() {
        // This device saved to both copies; they were then removed from
        // another device. Connect answers 404.
        let mut cube = cube_with_both_slots();
        cube.recovery_kit_password_backed_up = true;
        let saved = SavedCube::new(cube);
        assert!(saved.saved().has_any_recovery_kit());
        let mut rk = RecoveryKit::new();
        saved.send(&mut rk, RecoveryKitMessage::StatusLoaded(Ok(None), 0));
        let after = saved.saved();
        assert!(!after.recovery_kit_password_backed_up);
        assert_eq!(after.recovery_kit_connect_holds, Some(Holds::Nothing));
        // The digests are still there, and no longer count as a kit.
        assert!(after
            .recovery_kit_last_backed_up_descriptor_fingerprint
            .is_some());
        assert!(after
            .recovery_kit_last_backed_up_keychain_descriptor_fingerprint
            .is_some());
        assert_eq!(after.recovery_kit_badge(), KitBadge::NoKit);
    }

    #[test]
    fn an_upload_saves_the_flag_the_digest_and_what_the_kit_holds() {
        let saved = SavedCube::new(cube_with_vault());
        let mut rk = RecoveryKit::new();
        saved.send(
            &mut rk,
            RecoveryKitMessage::UploadResult(Ok(RecoveryKitUploadOutcome {
                updated_at: "2026-08-08T17:35:00Z".to_string(),
                now_has_seed: true,
                now_has_descriptor: true,
                descriptor_fingerprint: Some("pw-fp".to_string()),
            })),
        );
        let after = saved.saved();
        assert!(after.recovery_kit_password_backed_up);
        assert_eq!(
            after
                .recovery_kit_last_backed_up_descriptor_fingerprint
                .as_deref(),
            Some("pw-fp")
        );
        assert_eq!(
            after.recovery_kit_connect_holds,
            Some(Holds::SeedAndDescriptor)
        );
        assert_eq!(after.recovery_kit_badge(), KitBadge::Full);
    }

    #[test]
    fn a_removal_saves_what_is_left() {
        let backed_up = || {
            let mut cube = cube_with_vault();
            cube.recovery_kit_password_backed_up = true;
            cube.recovery_kit_last_backed_up_descriptor_fingerprint = Some("pw-fp".to_string());
            cube.recovery_kit_connect_holds = Some(Holds::SeedAndDescriptor);
            cube
        };
        // Remove-all.
        let saved = SavedCube::new(backed_up());
        let mut rk = RecoveryKit::new();
        rk.status = Some(status_both_modes());
        rk.flow = RecoveryKitState::Removing;
        saved.send(&mut rk, RecoveryKitMessage::RemoveResult(Ok(())));
        let after = saved.saved();
        assert_eq!(after.recovery_kit_connect_holds, Some(Holds::Nothing));
        assert!(!after.recovery_kit_password_backed_up);
        assert!(after
            .recovery_kit_last_backed_up_descriptor_fingerprint
            .is_none());
        assert_eq!(after.recovery_kit_badge(), KitBadge::NoKit);

        let partly_failed = |last_status: Option<RecoveryKitStatus>| {
            let saved = SavedCube::new(backed_up());
            let mut rk = RecoveryKit::new();
            rk.status = last_status;
            rk.flow = RecoveryKitState::Removing;
            saved.send(
                &mut rk,
                RecoveryKitMessage::RemoveResult(Err(RemoveFailure {
                    message: "phone step failed".to_string(),
                    password_kit_deleted: true,
                })),
            );
            saved.saved()
        };
        // The password kit is gone, the phone step failed, and the status
        // cannot be reloaded. The phone copy was sealed on another install,
        // so this device has no digest for it: the last status is the only
        // sign of it, and it must not read "No kit".
        let after = partly_failed(Some(status_both_modes()));
        assert!(!after.recovery_kit_password_backed_up);
        assert!(after
            .recovery_kit_last_backed_up_keychain_descriptor_fingerprint
            .is_none());
        assert_eq!(
            after.recovery_kit_connect_holds,
            Some(Holds::SeedAndDescriptor)
        );
        assert_eq!(after.recovery_kit_badge(), KitBadge::Full);
        // With no status to read, or one that showed no phone copy, what
        // is left is unknown.
        for last_status in [None, Some(status_complete())] {
            let after = partly_failed(last_status);
            assert!(!after.recovery_kit_password_backed_up);
            assert_eq!(after.recovery_kit_connect_holds, Some(Holds::Unknown));
            assert_eq!(after.recovery_kit_badge(), KitBadge::NotChecked);
        }
    }

    #[test]
    fn a_phone_seal_saves_what_connect_holds_when_the_status_reload_fails() {
        // Connect was known to hold nothing. The seal succeeds and the
        // reload that follows never answers (signed out here, so none is
        // sent): the Launcher must not go on reading "No kit".
        let sealing = |cube: settings::CubeSettings, sealed: Option<&str>| {
            let saved = SavedCube::new(cube);
            let mut rk = RecoveryKit::new();
            rk.flow = RecoveryKitState::PhoneSealing {
                mode: RecoveryKitMode::Create,
            };
            rk.status = Some(status_both_modes());
            rk.status_loading = true;
            let before_seal = rk.status_generation;
            saved.send(
                &mut rk,
                RecoveryKitMessage::PhoneSealResult(Ok(PhoneSealOutcome {
                    has_seed: true,
                    has_descriptor: sealed.is_some(),
                    descriptor_fingerprint: sealed.map(str::to_string),
                    owner_self_pin: None,
                })),
            );
            assert!(!rk.status_loading, "no reload went out");
            saved.send(
                &mut rk,
                RecoveryKitMessage::StatusLoaded(Ok(None), before_seal),
            );
            assert!(rk.status.is_none(), "a late pre-seal 404 is obsolete");
            let after_seal = rk.status_generation;
            saved.send(
                &mut rk,
                RecoveryKitMessage::StatusLoaded(Err("offline".into()), after_seal),
            );
            assert!(
                rk.status.is_none(),
                "Settings falls back to the device record"
            );
            saved.saved()
        };
        // A Cube with no Vault seals its seed alone, and leaves no digest.
        let mut cube = settings::CubeSettings::new("C".to_string(), Network::Bitcoin);
        cube.recovery_kit_connect_holds = Some(Holds::Nothing);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::NoKit);
        let after = sealing(cube, None);
        assert_eq!(after.recovery_kit_connect_holds, Some(Holds::Seed));
        assert!(after
            .recovery_kit_last_backed_up_keychain_descriptor_fingerprint
            .is_none());
        assert_eq!(after.recovery_kit_badge(), KitBadge::PartialNoVault);

        // A Cube with a Vault seals its descriptor: the digest and the
        // record go out in one write.
        let mut cube = cube_with_vault();
        cube.recovery_kit_connect_holds = Some(Holds::Nothing);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::NoKit);
        let after = sealing(cube, Some("kc-fp"));
        assert_eq!(
            after
                .recovery_kit_last_backed_up_keychain_descriptor_fingerprint
                .as_deref(),
            Some("kc-fp")
        );
        assert_eq!(
            after.recovery_kit_connect_holds,
            Some(Holds::SeedAndDescriptor)
        );
        assert_eq!(after.recovery_kit_badge(), KitBadge::Full);
    }

    /// The "Last updated" time on a completion screen reached by a phone seal
    /// is the seal's own time: RFC 3339, like the password path's, and now.
    fn assert_backed_up_just_now(updated_at: &str) {
        let at = chrono::DateTime::parse_from_rfc3339(updated_at)
            .unwrap_or_else(|e| panic!("{:?} is not RFC 3339: {}", updated_at, e));
        let age = chrono::Utc::now().signed_duration_since(at);
        assert!(
            age >= chrono::Duration::seconds(-5) && age <= chrono::Duration::seconds(60),
            "backed-up time {} is not the time of the seal",
            updated_at
        );
    }

    #[test]
    fn phone_seal_success_ends_on_completed_screen() {
        // CDSK-58: "Use my phone" succeeded but dropped straight back to the
        // card, whose button reopened the chooser with "Use my phone" ready
        // again. It must end on the "Recovery Kit backed up" screen, reporting
        // what the seal actually stored.
        for (seed, descriptor) in [(true, true), (true, false), (false, true)] {
            let saved = SavedCube::new(cube_with_vault());
            let mut rk = RecoveryKit::new();
            rk.flow = RecoveryKitState::PhoneSealing {
                mode: RecoveryKitMode::Create,
            };
            saved.send(
                &mut rk,
                RecoveryKitMessage::PhoneSealResult(Ok(PhoneSealOutcome {
                    has_seed: seed,
                    has_descriptor: descriptor,
                    descriptor_fingerprint: descriptor.then(|| "kc-fp".to_string()),
                    owner_self_pin: None,
                })),
            );
            match &rk.flow {
                RecoveryKitState::Completed {
                    updated_at,
                    now_has_seed,
                    now_has_descriptor,
                } => {
                    assert_eq!(
                        (*now_has_seed, *now_has_descriptor),
                        (seed, descriptor),
                        "the screen reports what the seal stored"
                    );
                    assert_backed_up_just_now(updated_at);
                }
                other => panic!(
                    "({}, {}): expected Completed, got {:?}",
                    seed, descriptor, other
                ),
            }
            assert!(!rk.also_phone_seal);
            assert!(rk.chained_password_halves.is_none());
            // The device record was still written, so the row that follows
            // "Back to Settings" reads the phone copy even before Connect
            // answers.
            assert!(saved.saved().recovery_kit_connect_holds.is_some());

            // "Back to Settings" leaves the wizard for the card.
            saved.send(&mut rk, RecoveryKitMessage::DismissCompleted);
            assert!(matches!(rk.flow, RecoveryKitState::None));
        }
    }

    #[test]
    fn both_mode_phone_seal_success_ends_on_completed_screen() {
        // "Both": the password upload succeeds and chains the phone seal. Once
        // the phone half succeeds, the wizard ends on the same completion
        // screen, holding what either half stored.
        let saved = SavedCube::new(cube_with_vault());
        let mut rk = RecoveryKit::new();
        rk.also_phone_seal = true;
        rk.flow = RecoveryKitState::Uploading {
            pending: sample_pending(),
        };
        saved.send(
            &mut rk,
            RecoveryKitMessage::UploadResult(Ok(RecoveryKitUploadOutcome {
                updated_at: "2026-04-22T00:00:00Z".to_string(),
                now_has_seed: true,
                now_has_descriptor: false,
                descriptor_fingerprint: None,
            })),
        );
        // The chain went on to the phone half rather than ending on the
        // password-only completion screen. (Signed out here, so its
        // preflight stops it; the seal itself is driven below.)
        assert!(!rk.also_phone_seal, "the chain was consumed");
        assert!(!matches!(rk.flow, RecoveryKitState::Completed { .. }));
        assert_eq!(rk.chained_password_halves, Some((true, false)));

        rk.flow = RecoveryKitState::PhoneSealing {
            mode: RecoveryKitMode::Create,
        };
        saved.send(
            &mut rk,
            RecoveryKitMessage::PhoneSealResult(Ok(PhoneSealOutcome {
                has_seed: false,
                has_descriptor: true,
                descriptor_fingerprint: Some("kc-fp".to_string()),
                owner_self_pin: None,
            })),
        );
        match &rk.flow {
            RecoveryKitState::Completed {
                updated_at,
                now_has_seed,
                now_has_descriptor,
            } => {
                assert!(*now_has_seed, "the password half stored the seed");
                assert!(*now_has_descriptor, "the phone half stored the descriptor");
                assert_backed_up_just_now(updated_at);
            }
            other => panic!("expected Completed, got {:?}", other),
        }
        assert!(rk.chained_password_halves.is_none());

        // A later phone-only seal does not inherit the old password half.
        rk.reset_flow();
        rk.flow = RecoveryKitState::PhoneSealing {
            mode: RecoveryKitMode::Rotate,
        };
        saved.send(
            &mut rk,
            RecoveryKitMessage::PhoneSealResult(Ok(PhoneSealOutcome {
                has_seed: false,
                has_descriptor: true,
                descriptor_fingerprint: Some("kc-fp".to_string()),
                owner_self_pin: None,
            })),
        );
        assert!(matches!(
            rk.flow,
            RecoveryKitState::Completed {
                now_has_seed: false,
                now_has_descriptor: true,
                ..
            }
        ));
    }

    #[test]
    fn stale_phone_seal_result_leaves_flow_alone() {
        // A seal result that lands after the user cancelled, finished, or
        // started another flow must change nothing: no completion screen, no
        // status reset, no settings write.
        let stale_flows = || {
            vec![
                RecoveryKitState::None,
                RecoveryKitState::ProtectionChoice {
                    mode: RecoveryKitMode::Create,
                    mnemonic: None,
                    phone: PhoneKey::Absent,
                    error: None,
                },
                RecoveryKitState::Completed {
                    updated_at: "2026-04-22T00:00:00Z".to_string(),
                    now_has_seed: true,
                    now_has_descriptor: false,
                },
                RecoveryKitState::Error {
                    message: "earlier failure".to_string(),
                },
            ]
        };
        for flow in stale_flows() {
            let before_flow = format!("{:?}", flow);
            let mut cube = cube_with_vault();
            cube.recovery_kit_connect_holds = Some(settings::ConnectKitHolds::Nothing);
            let saved = SavedCube::new(cube);
            let mut rk = RecoveryKit::new();
            rk.flow = flow;
            rk.status = Some(status_complete());
            let generation = rk.status_generation;
            for res in [
                Ok(PhoneSealOutcome {
                    has_seed: true,
                    has_descriptor: true,
                    descriptor_fingerprint: Some("kc-fp".to_string()),
                    owner_self_pin: None,
                }),
                Err("late failure".to_string()),
            ] {
                saved.send(&mut rk, RecoveryKitMessage::PhoneSealResult(res));
                assert_eq!(format!("{:?}", rk.flow), before_flow);
                assert!(rk.status.is_some(), "{}: status kept", before_flow);
                assert_eq!(rk.status_generation, generation, "{}", before_flow);
                assert_eq!(
                    saved.saved().recovery_kit_connect_holds,
                    Some(settings::ConnectKitHolds::Nothing),
                    "{}: nothing persisted",
                    before_flow
                );
            }
        }
    }

    #[test]
    fn clearing_the_password_kit_leaves_the_phone_copy_backed_up() {
        // Partial Remove: the password kit is gone from Connect but the phone
        // envelope survived. The Cube still has a recovery kit.
        let mut cube = cube_with_both_slots();
        cube.recovery_kit_password_backed_up = true;
        apply_password_kit_cleared(
            &mut cube,
            holds_after_password_removal(Some(&status_both_modes())),
        );
        assert!(!cube.recovery_kit_password_backed_up);
        assert!(cube
            .recovery_kit_last_backed_up_descriptor_fingerprint
            .is_none());
        assert_eq!(
            cube.recovery_kit_last_backed_up_keychain_descriptor_fingerprint
                .as_deref(),
            Some("kc-fp"),
            "clearing the password method must not touch the keychain copy"
        );
        assert!(cube.has_recovery_kit());
    }

    #[test]
    fn seal_persists_the_sealed_descriptor_fingerprint() {
        // The keychain slot the seal writes is exactly `descriptor_blob_fingerprint`
        // of the sealed blob (the same SHA-256 helper the password path uses), so
        // a later re-render compares like-for-like and reports no spurious drift.
        let blob = descriptor_some().unwrap();
        let sealed_fp = descriptor_blob_fingerprint(&blob).unwrap();
        let mut cube = settings::CubeSettings::new("C".to_string(), Network::Bitcoin);
        apply_descriptor_fingerprint(
            &mut cube,
            DescriptorFingerprintSlot::Keychain,
            Some(sealed_fp.clone()),
        );
        assert_eq!(
            cube.recovery_kit_last_backed_up_keychain_descriptor_fingerprint,
            Some(sealed_fp)
        );
    }

    // Regression tests for the W10 post-vault-creation nudge: the
    // decision must be based on a *freshly-loaded* status, not the
    // in-memory cache at the moment the vault transition fires. A
    // pre-fetch `None` used to produce a spurious nudge for users
    // with a complete kit.

    #[test]
    fn nudge_when_no_kit_on_server() {
        assert!(should_nudge_for_status(Some(&status_absent())));
    }

    #[test]
    fn nudge_when_kit_has_seed_but_no_descriptor() {
        assert!(should_nudge_for_status(Some(&status_seed_only())));
    }

    #[test]
    fn no_nudge_when_kit_already_has_descriptor() {
        assert!(!should_nudge_for_status(Some(&status_complete())));
    }

    #[test]
    fn nudge_when_status_is_none_defensively() {
        // `None` should not normally reach this function after a
        // successful `StatusLoaded(Ok(_))` (the handler assigns
        // `rk.status` before calling). Defensive default is to
        // nudge rather than silently drop.
        assert!(should_nudge_for_status(None));
    }

    // Regression test for the Bitcoin-mainnet restore bug: the local
    // network string used by the restore step's cube-picker filter
    // (and by blob content) must match the Connect API's canonical
    // form — otherwise mainnet users see zero matching cubes when
    // trying to restore.
    #[test]
    fn network_str_matches_api_for_all_networks() {
        use coincube_core::miniscript::bitcoin::Network as BtcNet;
        assert_eq!(network_str(BtcNet::Bitcoin), "mainnet");
        assert_eq!(network_str(BtcNet::Testnet), "testnet");
        assert_eq!(network_str(BtcNet::Testnet4), "testnet4");
        assert_eq!(network_str(BtcNet::Signet), "signet");
        assert_eq!(network_str(BtcNet::Regtest), "regtest");
    }

    /// A birthday must not move the drift fingerprint.
    ///
    /// The fingerprint drives the "your Recovery Kit is out of date" banner. If
    /// adding `birthday` changed it, every Cube whose kit was sealed before the
    /// field existed would report drift the moment this build ran — the live
    /// blob is rebuilt from the wallet each tick while the stored fingerprint
    /// stays as sealed, so no re-backup is even needed to trigger it. A false
    /// alarm on the only staleness signal the user has is worse than none.
    #[test]
    fn the_birthday_does_not_move_the_drift_fingerprint() {
        let base = DescriptorBlob {
            version: BLOB_VERSION,
            cube: DescriptorBlobCube {
                uuid: "u".into(),
                network: "bitcoin".into(),
            },
            vault: DescriptorBlobVault {
                name: "n".into(),
                descriptor: "d".into(),
                change_descriptor: None,
                signers: vec![DescriptorBlobSigner {
                    name: "s".into(),
                    fingerprint: "deadbeef".into(),
                    xpub: String::new(),
                }],
                birthday: None,
            },
        };

        let mut dated = base.clone();
        dated.vault.birthday = Some(1_784_953_848);

        assert_eq!(
            descriptor_blob_fingerprint(&base).unwrap(),
            descriptor_blob_fingerprint(&dated).unwrap(),
            "the same wallet, dated or not, is not drift"
        );

        // ...but a real descriptor change still is. Excluding one metadata field
        // must not have blunted the thing the fingerprint is for.
        let mut changed = dated.clone();
        changed.vault.descriptor = "d2".into();
        assert_ne!(
            descriptor_blob_fingerprint(&dated).unwrap(),
            descriptor_blob_fingerprint(&changed).unwrap(),
            "a changed descriptor must still register as drift"
        );
    }

    #[test]
    fn descriptor_fingerprint_is_deterministic() {
        let blob = DescriptorBlob {
            version: BLOB_VERSION,
            cube: DescriptorBlobCube {
                uuid: "u".into(),
                network: "bitcoin".into(),
            },
            vault: DescriptorBlobVault {
                name: "n".into(),
                descriptor: "d".into(),
                change_descriptor: None,
                signers: vec![DescriptorBlobSigner {
                    name: "s".into(),
                    fingerprint: "deadbeef".into(),
                    xpub: String::new(),
                }],
                birthday: None,
            },
        };
        let a = descriptor_blob_fingerprint(&blob).unwrap();
        let b = descriptor_blob_fingerprint(&blob).unwrap();
        assert_eq!(a, b, "fingerprint must be deterministic");
        assert_eq!(a.len(), 64, "SHA-256 hex is 64 chars");
    }

    fn mnemonic_some() -> Option<Zeroizing<Vec<String>>> {
        Some(Zeroizing::new(vec!["word".to_string(); 12]))
    }

    fn descriptor_some() -> Option<DescriptorBlob> {
        Some(DescriptorBlob {
            version: BLOB_VERSION,
            cube: DescriptorBlobCube {
                uuid: "u".into(),
                network: "bitcoin".into(),
            },
            vault: DescriptorBlobVault {
                name: "n".into(),
                descriptor: "d".into(),
                change_descriptor: None,
                signers: vec![],
                birthday: None,
            },
        })
    }

    // Regression tests for the AddDescriptor/AddSeed re-encryption
    // bug: the upload decision must NOT be gated on mode, otherwise
    // the two halves end up encrypted under different passwords.
    // Plan §5 requires every update to re-encrypt all present blobs
    // under the new password.

    #[test]
    fn include_halves_add_descriptor_uploads_seed_too() {
        // User is in AddDescriptor mode on a mnemonic cube. The PIN
        // verify populated `mnemonic`, and the local Vault provides
        // `descriptor_blob`. Both halves must go up so the server
        // state ends up with BOTH encrypted under the new password.
        let m = mnemonic_some();
        let d = descriptor_some();
        assert_eq!(include_halves(&m, &d), (true, true));
    }

    #[test]
    fn include_halves_add_seed_uploads_descriptor_too() {
        // User is in AddSeed mode on a mnemonic cube with a Vault.
        // Both halves must go up — the seed under the new password
        // (the whole point of AddSeed) AND the descriptor re-encrypted
        // from the live wallet under the new password.
        let m = mnemonic_some();
        let d = descriptor_some();
        assert_eq!(include_halves(&m, &d), (true, true));
    }

    #[test]
    fn include_halves_passkey_uploads_the_seed_too() {
        // **I11**. This test used to assert the opposite — that a passkey Cube
        // uploaded a descriptor and no seed, because its seed was held to be
        // unextractable on-device. It is not: the re-auth ceremony at Kit time
        // re-derives it from the WebAuthn PRF output, so a passkey Cube's Kit
        // carries both halves exactly like a mnemonic Cube's.
        //
        // That is the whole recovery story for a passkey user whose iCloud
        // Keychain is off, which is a state we can neither require nor detect.
        let m = mnemonic_some();
        let d = descriptor_some();
        assert_eq!(include_halves(&m, &d), (true, true));
    }

    #[test]
    fn include_halves_passkey_no_vault_seed_only() {
        // A passkey Cube with no Vault. There is nothing to pair the seed with,
        // and it used to be blocked from building a Kit at all ("create a Vault
        // first"). It now backs up the one thing it has.
        let m = mnemonic_some();
        let d: Option<DescriptorBlob> = None;
        assert_eq!(include_halves(&m, &d), (true, false));
    }

    #[test]
    fn include_halves_no_vault_seed_only() {
        // Mnemonic cube without a Vault (or user hasn't created one
        // yet). Seed goes up alone; descriptor will be added later
        // via AddDescriptor.
        let m = mnemonic_some();
        let d: Option<DescriptorBlob> = None;
        assert_eq!(include_halves(&m, &d), (true, false));
    }

    #[test]
    fn include_halves_nothing_is_rejected() {
        let m: Option<Zeroizing<Vec<String>>> = None;
        let d: Option<DescriptorBlob> = None;
        assert_eq!(include_halves(&m, &d), (false, false));
    }

    #[test]
    fn descriptor_fingerprint_differs_on_content_change() {
        let mut blob = DescriptorBlob {
            version: BLOB_VERSION,
            cube: DescriptorBlobCube {
                uuid: "u".into(),
                network: "bitcoin".into(),
            },
            vault: DescriptorBlobVault {
                name: "n".into(),
                descriptor: "d".into(),
                change_descriptor: None,
                signers: vec![],
                birthday: None,
            },
        };
        let before = descriptor_blob_fingerprint(&blob).unwrap();
        blob.vault.descriptor = "different".into();
        let after = descriptor_blob_fingerprint(&blob).unwrap();
        assert_ne!(before, after);
    }

    // Regression test for the HashSet-order determinism bug:
    // `Wallet::descriptor_keys()` returns a `HashSet<Fingerprint>`
    // whose iteration order is randomised per-process. If
    // `descriptor_blob_from_wallet` had serialised signers in
    // HashSet order, each App tick would compute a different
    // fingerprint and fire spurious W12 drift banners every time
    // the live fingerprint was re-hashed. The fix is to sort the
    // fingerprints by lowercase hex before building the signer
    // list; this test pins the underlying invariant that justifies
    // that sort.
    fn signer(fp_hex: &str) -> DescriptorBlobSigner {
        DescriptorBlobSigner {
            name: "Signer".into(),
            fingerprint: fp_hex.to_string(),
            xpub: String::new(),
        }
    }

    #[test]
    fn descriptor_fingerprint_depends_on_signer_order() {
        // Two blobs with identical signer *sets* but different
        // orderings must produce different fingerprints — this is
        // precisely why `descriptor_blob_from_wallet` sorts before
        // building the list.
        let base_vault = DescriptorBlobVault {
            name: "n".into(),
            descriptor: "d".into(),
            change_descriptor: None,
            signers: vec![signer("aaaaaaaa"), signer("bbbbbbbb")],
            birthday: None,
        };
        let a = DescriptorBlob {
            version: BLOB_VERSION,
            cube: DescriptorBlobCube {
                uuid: "u".into(),
                network: "bitcoin".into(),
            },
            vault: base_vault.clone(),
        };
        let mut b = a.clone();
        b.vault.signers.reverse();
        assert_ne!(
            descriptor_blob_fingerprint(&a).unwrap(),
            descriptor_blob_fingerprint(&b).unwrap(),
            "signer order changes the fingerprint — production must sort before hashing",
        );
    }

    #[test]
    fn descriptor_fingerprint_stable_when_signers_are_presented_in_sorted_order() {
        // Two independent Vec<DescriptorBlobSigner> constructions
        // that both follow the "sort by lowercase hex" convention
        // produce identical fingerprints — confirms the sort
        // strategy used by `descriptor_blob_from_wallet`.
        fn build_sorted(fps: &[&str]) -> DescriptorBlob {
            let mut v: Vec<&str> = fps.to_vec();
            v.sort_by_key(|s| s.to_lowercase());
            DescriptorBlob {
                version: BLOB_VERSION,
                cube: DescriptorBlobCube {
                    uuid: "u".into(),
                    network: "bitcoin".into(),
                },
                vault: DescriptorBlobVault {
                    name: "n".into(),
                    descriptor: "d".into(),
                    change_descriptor: None,
                    signers: v.into_iter().map(signer).collect(),
                    birthday: None,
                },
            }
        }
        // Two callers pass fingerprints in different "observed"
        // orderings (simulating two HashSet iteration orders), but
        // both sort before building — fingerprints must match.
        let a = build_sorted(&["cafebabe", "deadbeef", "aabbccdd"]);
        let b = build_sorted(&["aabbccdd", "deadbeef", "cafebabe"]);
        assert_eq!(
            descriptor_blob_fingerprint(&a).unwrap(),
            descriptor_blob_fingerprint(&b).unwrap(),
        );
    }

    // ── Remove-clears-everything behind confirmation (plan §PR2, master F5) ──

    use crate::services::coincube::OwnerSelfRecoverySummary;
    use httpmock::{Method as MockMethod, MockServer};
    use serde_json::json;

    fn status_both_modes() -> RecoveryKitStatus {
        RecoveryKitStatus {
            min_envelope_version: None,
            owner_self: Some(OwnerSelfRecoverySummary {
                has_recipient: true,
                tier: "full_cube".into(),
                envelope_kinds: vec!["seed".into(), "descriptor".into()],
                updated_at: Some("2026-06-01T00:00:00Z".into()),
            }),
            ..status_complete()
        }
    }

    /// One `owner-self` recipient row (keyId 7) as the recipients endpoint
    /// returns it; `remove_backups` reads `keyId` to target the DELETE.
    fn owner_self_recipients_body() -> serde_json::Value {
        json!({
            "success": true,
            "data": [{ "id": 1, "keyId": 7, "role": "owner-self", "tier": "full_cube" }]
        })
    }

    fn phone_seal_cube_meta() -> SeedBlobCube {
        SeedBlobCube {
            uuid: "cube-uuid".to_string(),
            name: "Vaultless Cube".to_string(),
            network: "bitcoin".to_string(),
            created_at: "2026-09-07T00:00:00Z".to_string(),
            lightning_address: None,
        }
    }

    /// The phone key as an honest server serves it under blinding (CDSK-79
    /// D1 refuses a plaintext-only owner-self row): an envelope sealed to this
    /// Cube's key. Returns the Cube key and the `xpubEnvelope` JSON.
    fn phone_seal_blinded_key() -> (CubeEncryptionKey, serde_json::Value) {
        use crate::services::connect::crypto::cube_enc_key::seal_to_cube_pubkey;
        use coincube_core::miniscript::bitcoin::secp256k1::{PublicKey, SecretKey};
        use coincube_core::signer::MasterSigner;

        let signer = MasterSigner::from_str(
            Network::Bitcoin,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let cube_key = CubeEncryptionKey::derive(&signer, Network::Bitcoin);
        let recipient = PublicKey::from_slice(&cube_key.public_key()).unwrap();
        let env = seal_to_cube_pubkey(
            &recipient,
            &SecretKey::from_slice(&[0x11; 32]).unwrap(),
            &[0x22; 12],
            42,
            7,
            phone_seal_xpub().as_bytes(),
        )
        .unwrap();
        (cube_key, serde_json::to_value(env).unwrap())
    }

    fn phone_seal_xpub() -> String {
        use coincube_core::miniscript::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
        use coincube_core::miniscript::bitcoin::secp256k1::Secp256k1;
        use std::str::FromStr;

        let secp = Secp256k1::new();
        let master = Xpriv::new_master(
            Network::Bitcoin,
            b"recovery-kit-phone-seal-test-vector-0000000000",
        )
        .unwrap();
        let path = DerivationPath::from_str("m/48'/0'/0'/2'").unwrap();
        let account = master.derive_priv(&secp, &path).unwrap();
        Xpub::from_priv(&secp, &account).to_string()
    }

    /// CDSK-79 D7: re-creating a kit that Connect reports as v1 goes through
    /// the ordinary upload, which must replace **both** halves with version-2
    /// envelopes at the seed-file cost, bound to the Cube, and openable with
    /// the password the owner entered. Nothing of the old kit is read.
    #[tokio::test]
    async fn recreating_a_v1_kit_uploads_v2_envelopes_for_both_halves() {
        use base64::Engine;
        use std::sync::{Mutex, OnceLock};

        static BODY: OnceLock<Mutex<Option<Vec<u8>>>> = OnceLock::new();
        BODY.get_or_init(|| Mutex::new(None));

        let server = MockServer::start();
        let put = server.mock(|when, then| {
            when.method(MockMethod::PUT)
                .path("/api/v1/connect/cubes/42/recovery-kit")
                .matches(|req| {
                    *BODY.get().unwrap().lock().unwrap() = req.body.clone();
                    true
                });
            then.status(200).json_body(json!({
                "success": true,
                "data": {
                    "id": 5,
                    "cubeId": 42,
                    "encryptedCubeSeed": "S",
                    "encryptedWalletDescriptor": "D",
                    "encryptionScheme": "aes-256-gcm",
                    "createdAt": "2026-01-01T00:00:00Z",
                    "updatedAt": "2026-12-21T00:00:00Z"
                }
            }));
        });

        let password = Zeroizing::new("correct horse battery staple 2026".to_string());
        let outcome = encrypt_and_upload_wallet(
            CoincubeClient::for_test(server.base_url()),
            42,
            mnemonic_some(),
            descriptor_some().map(|mut blob| {
                blob.cube.network = "mainnet".into();
                RecoveredWalletBlob::Vault(blob)
            }),
            None,
            SeedBlobCube {
                network: "mainnet".into(),
                ..phone_seal_cube_meta()
            },
            password.clone(),
        )
        .await
        .expect("re-creating the kit should upload");
        put.assert();
        assert!(outcome.now_has_seed && outcome.now_has_descriptor);

        let body = BODY
            .get()
            .unwrap()
            .lock()
            .unwrap()
            .take()
            .expect("PUT body");
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        for field in ["encryptedCubeSeed", "encryptedWalletDescriptor"] {
            let envelope = body[field]
                .as_str()
                .unwrap_or_else(|| panic!("{} sent", field));
            let raw = base64::engine::general_purpose::STANDARD
                .decode(envelope)
                .unwrap();
            assert_eq!(raw[0], recovery::ENVELOPE_VERSION_V2, "{} header", field);
            assert_eq!(raw[1], recovery::KDF_ID_ARGON2ID_V1, "{} kdf", field);
            assert_eq!(
                u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]),
                KdfParams::SEED.memory_kib,
                "{} memory",
                field
            );
            assert_eq!(
                (raw[6], raw[7]),
                (KdfParams::SEED.t_cost, KdfParams::SEED.p_cost),
                "{} t/p",
                field
            );
            recovery::decrypt(envelope, &password, "42")
                .unwrap_or_else(|e| panic!("{} opens with the entered password: {}", field, e));
        }
    }

    /// End-to-end regression for PR #354: a Full-Cube phone key can protect a
    /// Cube before its first Vault exists. The orchestration must upload the
    /// seed envelope and return no descriptor fingerprint for the caller to
    /// persist.
    #[tokio::test]
    async fn seal_phone_without_vault_uploads_seed_only_and_has_no_fingerprint() {
        let server = MockServer::start();
        let (cube_key, envelope) = phone_seal_blinded_key();
        let recipients = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients");
            then.status(200).json_body(json!({
                "success": true,
                "data": [{
                    "id": 1,
                    "keyId": 7,
                    "role": "owner-self",
                    "tier": "full_cube",
                    "key": {
                        "id": 7,
                        "xpub": "",
                        "xpubEnvelope": envelope,
                        "derivationPath": "m/48'/0'/0'/2'"
                    }
                }]
            }));
        });
        let upload = server.mock(|when, then| {
            when.method(MockMethod::PUT)
                .path("/api/v1/connect/cubes/42/recovery-kit/envelope")
                .json_body_partial(r#"{"envelopes":[{"artifactKind":"seed","keyholderKeyId":7}]}"#)
                // `json_body_partial` matches an array element-wise from index 0,
                // so on its own it would still pass if a second envelope were
                // appended after the seed. Pin the length too: a seed-only seal
                // uploads exactly one envelope, never a descriptor alongside it.
                .matches(|req| {
                    req.body
                        .as_deref()
                        .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
                        .and_then(|v| v["envelopes"].as_array().map(Vec::len))
                        == Some(1)
                });
            then.status(200)
                .json_body(json!({ "success": true, "data": {} }));
        });

        let outcome = seal_phone(
            CoincubeClient::for_test(server.base_url()),
            42,
            Some(&cube_key),
            Network::Bitcoin,
            None,
            Some(Zeroizing::new(vec!["abandon".to_string(); 12])),
            phone_seal_cube_meta(),
        )
        .await
        .expect("a vaultless Full-Cube recipient should accept a seed-only seal");

        assert!(outcome.has_seed);
        assert!(!outcome.has_descriptor);
        assert_eq!(outcome.descriptor_fingerprint, None);
        recipients.assert();
        upload.assert();
    }

    /// A Vault-only phone key cannot protect a Cube that has no Vault. Verify
    /// the specific refusal reaches the orchestration layer and, critically,
    /// that no empty envelope set is sent to Connect.
    #[tokio::test]
    async fn seal_phone_without_vault_rejects_vault_only_before_upload() {
        let server = MockServer::start();
        let (cube_key, envelope) = phone_seal_blinded_key();
        let recipients = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients");
            then.status(200).json_body(json!({
                "success": true,
                "data": [{
                    "id": 1,
                    "keyId": 7,
                    "role": "owner-self",
                    "tier": "vault_only",
                    "key": {
                        "id": 7,
                        "xpub": "",
                        "xpubEnvelope": envelope,
                        "derivationPath": "m/48'/0'/0'/2'"
                    }
                }]
            }));
        });
        let upload = server.mock(|when, then| {
            when.method(MockMethod::PUT)
                .path("/api/v1/connect/cubes/42/recovery-kit/envelope");
            then.status(200)
                .json_body(json!({ "success": true, "data": {} }));
        });

        let error = seal_phone(
            CoincubeClient::for_test(server.base_url()),
            42,
            Some(&cube_key),
            Network::Bitcoin,
            None,
            Some(Zeroizing::new(vec!["abandon".to_string(); 12])),
            phone_seal_cube_meta(),
        )
        .await
        .expect_err("a vaultless Cube plus a Vault-only key has nothing to seal");

        recipients.assert();
        assert_eq!(
            upload.hits(),
            0,
            "an empty envelope set must never be uploaded"
        );
        assert!(
            error.contains("Nothing to back up to your phone yet"),
            "the user-facing error should explain the empty-set refusal: {}",
            error
        );
    }

    // ---- Remove is confirm-gated: it deletes nothing, Cancel is intact ----

    #[test]
    fn remove_enters_confirm_and_deletes_nothing() {
        // Pressing Remove must NOT fire a delete — it only takes over the page
        // with the confirmation screen. The handler never touches the client,
        // so no network call is possible from this transition.
        let mut rk = RecoveryKit::new();
        rk.status = Some(status_both_modes());
        let _ = update(
            &mut rk,
            RecoveryKitMessage::Remove,
            &Cache::default(),
            "cube-1",
            SeedSource::Mnemonic,
            None,
            Some(42),
            None,
        );
        assert!(matches!(rk.flow, RecoveryKitState::ConfirmRemove));
        // Status is untouched — the confirm view reads it to name the paths.
        assert!(rk.status.is_some());
    }

    #[test]
    fn cancel_from_confirm_restores_card_with_status_intact() {
        let mut rk = RecoveryKit::new();
        rk.status = Some(status_both_modes());
        rk.flow = RecoveryKitState::ConfirmRemove;
        let _ = update(
            &mut rk,
            RecoveryKitMessage::Cancel,
            &Cache::default(),
            "cube-1",
            SeedSource::Mnemonic,
            None,
            Some(42),
            None,
        );
        assert!(matches!(rk.flow, RecoveryKitState::None));
        let s = rk.status.as_ref().expect("status must survive Cancel");
        assert!(s.has_encrypted_seed && s.has_encrypted_wallet_descriptor);
    }

    #[test]
    fn remove_failure_refreshes_status_for_partial_removal() {
        // A partial removal (password kit deleted, then the phone step failed)
        // leaves the cached status stale — Connect no longer has the password
        // kit. The error handler must kick off a status refresh so the card
        // reflects reality once the user dismisses the error, rather than keep
        // showing a password backup that's already gone.
        let mut rk = RecoveryKit::new();
        rk.status = Some(status_both_modes());
        rk.flow = RecoveryKitState::Removing;
        assert!(!rk.status_loading);
        let client = CoincubeClient::for_test("http://localhost");
        let _ = update(
            &mut rk,
            RecoveryKitMessage::RemoveResult(Err(RemoveFailure {
                message: "phone step failed".to_string(),
                password_kit_deleted: true,
            })),
            &Cache::default(),
            "cube-1",
            SeedSource::Mnemonic,
            Some(client),
            Some(42),
            None,
        );
        assert!(matches!(rk.flow, RecoveryKitState::Error { .. }));
        assert!(
            rk.status_loading,
            "RemoveResult(Err) must refresh status so the card drops the deleted kit"
        );
    }

    // ---- remove_backups delete set (the ConfirmRemove teardown) ----

    #[tokio::test]
    async fn remove_backups_keychain_only_tolerates_kit_404_and_deletes_recipient() {
        // Envelope-only Cube: the password-kit DELETE 404s (tolerated), then the
        // owner-self recipient is resolved and DELETEd (cascading its envelopes).
        let server = MockServer::start();
        let kit = server.mock(|when, then| {
            when.method(MockMethod::DELETE)
                .path("/api/v1/connect/cubes/42/recovery-kit");
            then.status(404);
        });
        let list = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients");
            then.status(200)
                .header("content-type", "application/json")
                .json_body(owner_self_recipients_body());
        });
        let recip = server.mock(|when, then| {
            when.method(MockMethod::DELETE)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients/7");
            then.status(200)
                .header("content-type", "application/json")
                .json_body(json!({ "success": true, "data": { "deleted": true } }));
        });

        let client = CoincubeClient::for_test(server.base_url());
        remove_backups(client, 42, true)
            .await
            .expect("keychain-only remove should succeed");
        kit.assert();
        list.assert();
        recip.assert();
    }

    #[tokio::test]
    async fn remove_backups_both_modes_deletes_kit_and_recipient() {
        let server = MockServer::start();
        let kit = server.mock(|when, then| {
            when.method(MockMethod::DELETE)
                .path("/api/v1/connect/cubes/42/recovery-kit");
            then.status(200)
                .header("content-type", "application/json")
                .json_body(json!({ "success": true, "data": { "status": "deleted" } }));
        });
        let list = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients");
            then.status(200)
                .header("content-type", "application/json")
                .json_body(owner_self_recipients_body());
        });
        let recip = server.mock(|when, then| {
            when.method(MockMethod::DELETE)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients/7");
            then.status(200)
                .header("content-type", "application/json")
                .json_body(json!({ "success": true, "data": { "deleted": true } }));
        });

        let client = CoincubeClient::for_test(server.base_url());
        remove_backups(client, 42, true)
            .await
            .expect("both-modes remove should succeed");
        kit.assert();
        list.assert();
        recip.assert();
    }

    #[tokio::test]
    async fn remove_backups_password_only_deletes_kit_and_skips_recipient() {
        let server = MockServer::start();
        let kit = server.mock(|when, then| {
            when.method(MockMethod::DELETE)
                .path("/api/v1/connect/cubes/42/recovery-kit");
            then.status(200)
                .header("content-type", "application/json")
                .json_body(json!({ "success": true, "data": { "status": "deleted" } }));
        });
        // No keychain half → the recipients endpoint must never be touched. We
        // still verify no phone copy survives before reporting success (F5), so
        // `/status` is fetched and confirms nothing is sealed to the phone.
        let list = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients");
            then.status(200).json_body(owner_self_recipients_body());
        });
        let status = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/status");
            then.status(200)
                .header("content-type", "application/json")
                .json_body(json!({
                    "success": true,
                    "data": {
                        "hasRecoveryKit": false,
                        "hasEncryptedSeed": false,
                        "hasEncryptedWalletDescriptor": false,
                        "encryptionScheme": "",
                        "ownerSelf": null
                    }
                }));
        });

        let client = CoincubeClient::for_test(server.base_url());
        remove_backups(client, 42, false)
            .await
            .expect("password-only remove should succeed");
        kit.assert();
        status.assert();
        assert_eq!(list.hits(), 0, "recipient path must not be resolved");
    }

    #[tokio::test]
    async fn remove_backups_password_only_surviving_phone_copy_fails_loudly() {
        // `delete_keychain == false` because the cached overview showed no phone
        // copy — but the status re-fetch reveals owner-self envelopes still
        // present (a stale/racy overview hid a live copy). F5: this must fail
        // loudly rather than report success and let the caller clear the
        // keychain drift slot over a restorable copy. The recipients endpoint is
        // never touched (we skipped the teardown), and the message tells the
        // user to retry — a fresh Remove would target the now-visible copy.
        let server = MockServer::start();
        let kit = server.mock(|when, then| {
            when.method(MockMethod::DELETE)
                .path("/api/v1/connect/cubes/42/recovery-kit");
            then.status(200)
                .header("content-type", "application/json")
                .json_body(json!({ "success": true, "data": { "status": "deleted" } }));
        });
        let list = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients");
            then.status(200).json_body(owner_self_recipients_body());
        });
        let status = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/status");
            then.status(200)
                .header("content-type", "application/json")
                .json_body(json!({
                    "success": true,
                    "data": {
                        "hasRecoveryKit": false,
                        "hasEncryptedSeed": false,
                        "hasEncryptedWalletDescriptor": false,
                        "encryptionScheme": "",
                        "ownerSelf": {
                            "hasRecipient": true,
                            "tier": "",
                            "envelopeKinds": ["descriptor"]
                        }
                    }
                }));
        });

        let client = CoincubeClient::for_test(server.base_url());
        let err = remove_backups(client, 42, false)
            .await
            .expect_err("a stale-overview-hidden phone copy must fail loudly (F5)");
        kit.assert();
        status.assert();
        assert_eq!(list.hits(), 0, "recipient path must not be resolved");
        assert!(
            err.password_kit_deleted,
            "password kit was deleted before the verify failed — the caller must drop its slot"
        );
        assert!(
            err.message.contains("phone") || err.message.contains("Mobile"),
            "error must name the surviving phone path: {}",
            err.message
        );
        assert!(
            err.message.contains("try Remove again"),
            "stale-overview survivor must advise a retry, not contact support: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn remove_backups_kit_delete_failure_names_password_and_leaves_envelopes() {
        // A hard (non-404) kit-delete error must fail loudly, name the password
        // path, and return BEFORE touching the recipient — envelopes untouched.
        let server = MockServer::start();
        let kit = server.mock(|when, then| {
            when.method(MockMethod::DELETE)
                .path("/api/v1/connect/cubes/42/recovery-kit");
            then.status(500);
        });
        let list = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients");
            then.status(200).json_body(owner_self_recipients_body());
        });
        let recip = server.mock(|when, then| {
            when.method(MockMethod::DELETE)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients/7");
            then.status(200)
                .json_body(json!({ "success": true, "data": {} }));
        });

        let client = CoincubeClient::for_test(server.base_url());
        let err = remove_backups(client, 42, true)
            .await
            .expect_err("hard kit-delete error must fail loudly");
        kit.assert();
        assert!(
            !err.password_kit_deleted,
            "the delete itself failed, so the kit is still on Connect — the local slot stays"
        );
        assert!(
            err.message.contains("password"),
            "error must name the password path: {}",
            err.message
        );
        assert_eq!(
            list.hits(),
            0,
            "must not resolve recipient after kit failure"
        );
        assert_eq!(recip.hits(), 0, "envelopes must be left untouched");
    }

    #[tokio::test]
    async fn remove_backups_recipient_delete_failure_after_kit_names_phone() {
        // Kit deleted OK, then the recipient DELETE fails — the error must name
        // the phone (Keychain) path that's still restorable (F5).
        let server = MockServer::start();
        let kit = server.mock(|when, then| {
            when.method(MockMethod::DELETE)
                .path("/api/v1/connect/cubes/42/recovery-kit");
            then.status(200)
                .json_body(json!({ "success": true, "data": { "status": "deleted" } }));
        });
        let list = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients");
            then.status(200)
                .header("content-type", "application/json")
                .json_body(owner_self_recipients_body());
        });
        let recip = server.mock(|when, then| {
            when.method(MockMethod::DELETE)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients/7");
            then.status(500);
        });

        let client = CoincubeClient::for_test(server.base_url());
        let err = remove_backups(client, 42, true)
            .await
            .expect_err("recipient-delete failure must fail loudly");
        kit.assert();
        list.assert();
        recip.assert();
        assert!(
            err.password_kit_deleted,
            "password kit was deleted before the recipient step failed — its slot must drop"
        );
        assert!(
            err.message.contains("phone") || err.message.contains("Mobile"),
            "error must name the phone path: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn remove_backups_missing_recipient_verified_gone_is_success() {
        // Keychain flagged enabled but the recipient is already gone (404 on the
        // list). The status re-fetch confirms no phone envelopes survive (the
        // recipient DELETE cascaded them elsewhere) → success.
        let server = MockServer::start();
        let kit = server.mock(|when, then| {
            when.method(MockMethod::DELETE)
                .path("/api/v1/connect/cubes/42/recovery-kit");
            then.status(404);
        });
        let list = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients");
            then.status(404);
        });
        // Verification: no owner-self envelopes remain → the phone copy is gone.
        let status = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/status");
            then.status(200)
                .header("content-type", "application/json")
                .json_body(json!({
                    "success": true,
                    "data": {
                        "hasRecoveryKit": false,
                        "hasEncryptedSeed": false,
                        "hasEncryptedWalletDescriptor": false,
                        "encryptionScheme": "",
                        "ownerSelf": null
                    }
                }));
        });

        let client = CoincubeClient::for_test(server.base_url());
        remove_backups(client, 42, true)
            .await
            .expect("verified-gone phone copy must be idempotent success");
        kit.assert();
        list.assert();
        status.assert();
    }

    #[tokio::test]
    async fn remove_backups_orphaned_envelopes_fail_loudly() {
        // The recipient is gone (404 on the list) but the status re-fetch shows
        // owner-self envelopes still present — an orphaned, still-restorable
        // phone copy the desktop can't delete (no recipient key to target). F5:
        // this must fail loudly, not report success while a path survives.
        let server = MockServer::start();
        let kit = server.mock(|when, then| {
            when.method(MockMethod::DELETE)
                .path("/api/v1/connect/cubes/42/recovery-kit");
            then.status(404);
        });
        let list = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients");
            then.status(404);
        });
        let status = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/status");
            then.status(200)
                .header("content-type", "application/json")
                .json_body(json!({
                    "success": true,
                    "data": {
                        "hasRecoveryKit": false,
                        "hasEncryptedSeed": false,
                        "hasEncryptedWalletDescriptor": false,
                        "encryptionScheme": "",
                        "ownerSelf": {
                            "hasRecipient": false,
                            "tier": "",
                            "envelopeKinds": ["descriptor"]
                        }
                    }
                }));
        });

        let client = CoincubeClient::for_test(server.base_url());
        let err = remove_backups(client, 42, true)
            .await
            .expect_err("a surviving phone copy must fail loudly (F5)");
        kit.assert();
        list.assert();
        status.assert();
        assert!(
            err.password_kit_deleted,
            "the kit 404 counts as torn down (idempotent), so its slot must drop"
        );
        assert!(
            err.message.contains("phone") || err.message.contains("Mobile"),
            "error must name the surviving phone path: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn remove_backups_missing_recipient_unverifiable_fails() {
        // Recipient gone, and the verification status fetch itself fails (500) —
        // we can't confirm the phone copy was cleared, so we must not claim
        // success (F5); the error tells the user to re-check.
        let server = MockServer::start();
        let kit = server.mock(|when, then| {
            when.method(MockMethod::DELETE)
                .path("/api/v1/connect/cubes/42/recovery-kit");
            then.status(404);
        });
        let list = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/recipients");
            then.status(404);
        });
        let status = server.mock(|when, then| {
            when.method(MockMethod::GET)
                .path("/api/v1/connect/cubes/42/recovery-kit/status");
            then.status(500);
        });

        let client = CoincubeClient::for_test(server.base_url());
        let err = remove_backups(client, 42, true)
            .await
            .expect_err("an unconfirmable phone copy must not report success");
        kit.assert();
        list.assert();
        status.assert();
        assert!(
            err.password_kit_deleted,
            "the kit 404 counts as torn down (idempotent), so its slot must drop"
        );
        assert!(
            err.message.contains("confirm"),
            "error must flag the unconfirmed removal: {}",
            err.message
        );
    }
}

/// Settings › Backup: the Connect copy when no slot is free (CDSK-13).
#[cfg(test)]
mod connect_slot_tests {
    use super::*;
    use crate::app::state::preferences::BalancePrivacy;
    use crate::app::view::nav::shell::capture_tests;
    use crate::app::view::settings::general::{
        recovery_kit_row, KIT_CONNECT_ID, KIT_PRIMARY_ID, KIT_REMOVE_ID,
    };
    use crate::app::view::shared::landing::capture::{self, Inspection};
    use crate::services::coincube::OwnerSelfRecoverySummary;
    use iced::advanced::widget::Id;

    const MAINNET: &str = "mainnet";
    const PLAN_KEEPS_NONE: &str = "Your plan keeps no kits on Connect.";
    const SAVE: &str = "Save to Connect…";
    const CHECKING: &str = "Checking your plan…";

    fn cube(id: u64, network: &str, has_recovery_kit: bool) -> ConnectCubeKit {
        ConnectCubeKit {
            id,
            network: network.to_string(),
            has_recovery_kit,
        }
    }

    fn no_kit() -> RecoveryKitStatus {
        RecoveryKitStatus {
            has_recovery_kit: false,
            has_encrypted_seed: false,
            has_encrypted_wallet_descriptor: false,
            encryption_scheme: String::new(),
            created_at: None,
            updated_at: None,
            owner_self: None,
            min_envelope_version: None,
        }
    }

    fn connect_kit() -> RecoveryKitStatus {
        RecoveryKitStatus {
            has_recovery_kit: true,
            has_encrypted_seed: true,
            has_encrypted_wallet_descriptor: false,
            encryption_scheme: RECOVERY_KIT_SCHEME_AES_256_GCM.to_string(),
            created_at: Some("2026-12-01T00:00:00Z".into()),
            updated_at: Some("2026-12-01T00:00:00Z".into()),
            owner_self: None,
            min_envelope_version: None,
        }
    }

    /// A phone copy only: the row has Remove…, but no password kit.
    fn phone_only() -> RecoveryKitStatus {
        RecoveryKitStatus {
            owner_self: Some(OwnerSelfRecoverySummary {
                has_recipient: true,
                tier: "full_cube".into(),
                envelope_kinds: vec!["seed".into()],
                updated_at: None,
            }),
            ..no_kit()
        }
    }

    /// A kit with this status, the plan's limit and the account's Cubes.
    fn kit(
        status: RecoveryKitStatus,
        limit: Option<u32>,
        cubes: Option<Vec<ConnectCubeKit>>,
    ) -> RecoveryKit {
        let mut kit = RecoveryKit::new();
        kit.status = Some(status);
        kit.plan_kit_limit = limit;
        kit.connect_cubes = cubes;
        kit
    }

    /// Three mainnet Cubes with a kit on Connect, one on Testnet4, and this
    /// Cube (7) with none.
    fn three_used() -> Vec<ConnectCubeKit> {
        vec![
            cube(1, MAINNET, true),
            cube(2, MAINNET, true),
            cube(3, MAINNET, true),
            cube(4, "testnet4", true),
            cube(7, MAINNET, false),
        ]
    }

    fn run(kit: &mut RecoveryKit, message: RecoveryKitMessage) -> Task<Message> {
        update(
            kit,
            message,
            &Cache::default(),
            "fixture-cube",
            SeedSource::Mnemonic,
            Some(CoincubeClient::new()),
            Some(7),
            None,
        )
    }

    /// A signed-in, registered Cube with no Vault on mainnet.
    fn signed_in_cache() -> Cache {
        let mut cache = capture_tests::cache(false, BalancePrivacy::Shown);
        cache.has_vault = false;
        cache.has_imported_bitcoin = false;
        cache.connect_authenticated = true;
        cache.current_cube_server_id = Some(7);
        cache.fiat_chain = ChainId::Bitcoin;
        cache
    }

    fn row(kit: &RecoveryKit, scenario: &str) -> Inspection {
        let cache = signed_in_cache();
        let (element, _) = recovery_kit_row(&cache, kit);
        capture::inspect(
            scenario,
            element,
            (1440, 900),
            "dark",
            coincube_ui::theme::Theme::dark(),
        )
    }

    fn slots_full(limit: u32) -> String {
        format!(
            "All {limit} of your Connect kit slots on {} are in use.",
            crate::home::launcher_network_name(ChainId::Bitcoin)
        )
    }

    fn refusal(status: u16, code: &str) -> CoincubeError {
        CoincubeError::Unsuccessful(crate::services::http::NotSuccessResponseInfo {
            status_code: status,
            text: format!(r#"{{"success":false,"error":{{"code":"{code}","message":"x"}}}}"#),
        })
    }

    fn uploading(kit: &mut RecoveryKit) {
        kit.flow = RecoveryKitState::Uploading {
            pending: PasswordEntryPending {
                mode: RecoveryKitMode::Create,
                mnemonic: None,
                password: Zeroizing::new("correct horse battery".into()),
                confirm: Zeroizing::new("correct horse battery".into()),
                acknowledged: true,
            },
        };
    }

    fn tap(kit: &mut RecoveryKit) -> u64 {
        let _ = run(
            kit,
            RecoveryKitMessage::StartConnectCopy(RecoveryKitMode::Create),
        );
        kit.connect_cubes_generation
    }

    // ── The slot check ──────────────────────────────────────────────────

    #[test]
    fn existing_connect_kit_is_allowed_before_the_plan_is_read() {
        for limit in [None, Some(0), Some(3)] {
            for cubes in [None, Some(three_used())] {
                assert_eq!(
                    hosted_kit_slot(limit, cubes.as_deref(), MAINNET, true),
                    HostedKitSlot::Allowed,
                    "limit {limit:?}"
                );
            }
        }
    }

    #[test]
    fn new_connect_copy_with_no_loaded_plan_is_unknown() {
        assert_eq!(
            hosted_kit_slot(None, Some(&[]), MAINNET, false),
            HostedKitSlot::Unknown
        );
        assert_eq!(
            hosted_kit_slot(None, None, MAINNET, false),
            HostedKitSlot::Unknown
        );
        // A paid plan still needs the Cubes before it can count.
        assert_eq!(
            hosted_kit_slot(Some(3), None, MAINNET, false),
            HostedKitSlot::Unknown
        );
    }

    #[test]
    fn new_connect_copy_counts_only_kits_on_the_same_network() {
        let cubes = vec![
            cube(1, MAINNET, true),
            cube(2, MAINNET, true),
            cube(3, "testnet4", true),
            cube(4, "testnet4", true),
            cube(5, MAINNET, false),
        ];
        assert_eq!(
            hosted_kit_slot(Some(3), Some(&cubes), MAINNET, false),
            HostedKitSlot::Allowed
        );
        assert_eq!(
            hosted_kit_slot(Some(1), Some(&cubes), "signet", false),
            HostedKitSlot::Allowed
        );
        assert_eq!(
            hosted_kit_slot(Some(2), Some(&cubes), "testnet4", false),
            HostedKitSlot::Refused { limit: 2, used: 2 }
        );
    }

    #[test]
    fn new_connect_copy_is_refused_at_limit_zero_or_when_full() {
        assert_eq!(
            hosted_kit_slot(Some(0), Some(&[]), MAINNET, false),
            HostedKitSlot::Refused { limit: 0, used: 0 }
        );
        // Limit 0 needs no Cube list.
        assert_eq!(
            hosted_kit_slot(Some(0), None, MAINNET, false),
            HostedKitSlot::Refused { limit: 0, used: 0 }
        );
        assert_eq!(
            hosted_kit_slot(Some(3), Some(&three_used()), MAINNET, false),
            HostedKitSlot::Refused { limit: 3, used: 3 }
        );
        // Over the limit after a downgrade.
        assert_eq!(
            hosted_kit_slot(Some(2), Some(&three_used()), MAINNET, false),
            HostedKitSlot::Refused { limit: 2, used: 3 }
        );
    }

    // ── The row ─────────────────────────────────────────────────────────

    #[test]
    fn connect_copy_offered_when_slot_free() {
        let kit = kit(no_kit(), Some(3), Some(vec![cube(1, MAINNET, true)]));
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
        let page = row(&kit, "kit-connect-allowed");
        assert!(page.contains(SAVE));
        assert!(page.has_focus(Id::new(KIT_CONNECT_ID)), "enabled");
        assert!(page.contains("Create Recovery Kit…"));
        assert!(page.has_focus(Id::new(KIT_PRIMARY_ID)));
        assert!(!page.contains(CHECKING));
    }

    #[test]
    fn connect_copy_busy_and_disabled_while_unknown() {
        for (name, kit) in [
            ("plan", kit(no_kit(), None, Some(vec![]))),
            ("cubes", kit(no_kit(), Some(3), None)),
        ] {
            assert_eq!(
                kit.connect_copy_control(MAINNET),
                ConnectCopyControl::Checking,
                "{name}"
            );
            let page = row(&kit, "kit-connect-unknown");
            assert!(page.contains(CHECKING), "{}", name);
            assert!(
                !page.has_focus(Id::new(KIT_CONNECT_ID)),
                "{}: disabled",
                name
            );
            assert!(!page.contains(SAVE), "{}", name);
            // The kit file action stays live.
            assert!(page.has_focus(Id::new(KIT_PRIMARY_ID)), "{}", name);
        }
    }

    #[test]
    fn connect_copy_refused_on_free_and_lapsed() {
        // Free and lapsed plans both reach the state as limit 0.
        let kit = kit(no_kit(), Some(0), Some(vec![]));
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 0 }
        );
        let page = row(&kit, "kit-connect-free");
        assert!(page.contains(PLAN_KEEPS_NONE));
        assert!(!page.contains(SAVE) && !page.contains(CHECKING));
        assert!(!page.has_focus(Id::new(KIT_CONNECT_ID)));
        assert!(!page.contains("Compare plans") && !page.contains("Upgrade"));
        assert!(page.has_focus(Id::new(KIT_PRIMARY_ID)), "kit file action");
    }

    #[test]
    fn connect_copy_refused_names_pro_limit() {
        let kit = kit(no_kit(), Some(3), Some(three_used()));
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 3 }
        );
        assert_eq!(connect_refusal_line(3, ChainId::Bitcoin), slots_full(3));
        let page = row(&kit, "kit-connect-pro-full");
        assert!(page.contains(&slots_full(3)));
        assert!(!page.contains(SAVE) && !page.contains(PLAN_KEEPS_NONE));
        assert!(page.has_focus(Id::new(KIT_PRIMARY_ID)), "kit file action");
    }

    #[test]
    fn connect_copy_refused_names_estate_limit() {
        let cubes: Vec<_> = (1..=10).map(|id| cube(id, MAINNET, true)).collect();
        let kit = kit(no_kit(), Some(10), Some(cubes));
        let page = row(&kit, "kit-connect-estate-full");
        assert!(page.contains(&slots_full(10)));
        assert!(!page.contains(SAVE));
        assert!(page.has_focus(Id::new(KIT_PRIMARY_ID)), "kit file action");
    }

    #[test]
    fn existing_connect_kit_keeps_update_and_remove_on_full_plan() {
        // Pro 3/3, lapsed (0) and an unloaded plan: never gated.
        for (name, limit) in [
            ("pro-full", Some(3)),
            ("lapsed", Some(0)),
            ("unknown", None),
        ] {
            let mut kit = kit(connect_kit(), limit, Some(three_used()));
            assert_eq!(
                kit.connect_copy_control(MAINNET),
                ConnectCopyControl::Hidden,
                "{name}"
            );
            let page = row(&kit, "kit-connect-existing");
            assert!(page.has_focus(Id::new(KIT_PRIMARY_ID)), "{}: Update", name);
            assert!(page.contains("Remove…"), "{}", name);
            assert!(page.has_focus(Id::new(KIT_REMOVE_ID)), "{}: Remove", name);
            assert!(!page.has_focus(Id::new(KIT_CONNECT_ID)), "{}", name);
            for gone in [SAVE, CHECKING, PLAN_KEEPS_NONE, slots_full(3).as_str()] {
                assert!(!page.contains(gone), "{}: {}", name, gone);
            }
            // Its Update and Remove still start their flows.
            let _ = run(&mut kit, RecoveryKitMessage::Start(RecoveryKitMode::Rotate));
            assert!(
                matches!(kit.flow, RecoveryKitState::PinEntry { .. }),
                "{}: Update opens",
                name
            );
            kit.reset_flow();
            let _ = run(&mut kit, RecoveryKitMessage::Remove);
            assert!(
                matches!(kit.flow, RecoveryKitState::ConfirmRemove),
                "{}: Remove opens",
                name
            );
        }
    }

    #[test]
    fn kit_file_action_starts_in_every_slot_state() {
        for (name, limit, cubes) in [
            ("allowed", Some(3), Some(vec![])),
            ("unknown", None, None),
            ("refused", Some(0), Some(vec![])),
        ] {
            let mut kit = kit(no_kit(), limit, cubes);
            let page = row(&kit, "kit-file-action");
            assert!(page.contains("Create Recovery Kit…"), "{}", name);
            assert!(page.has_focus(Id::new(KIT_PRIMARY_ID)), "{}", name);
            let _ = run(&mut kit, RecoveryKitMessage::Start(RecoveryKitMode::Create));
            assert!(
                matches!(kit.flow, RecoveryKitState::PinEntry { .. }),
                "{}",
                name
            );
            // It makes a file: the unlocked seed goes straight to the
            // recovery password, with no Connect protection choice.
            assert_eq!(kit.destination, KitDestination::File, "{}", name);
            let _ = run(&mut kit, RecoveryKitMessage::PinVerified(Ok(words())));
            assert!(
                matches!(kit.flow, RecoveryKitState::PasswordEntry { .. }),
                "{}",
                name
            );
        }
    }

    fn words() -> Zeroizing<Vec<String>> {
        let mut words = vec!["abandon".to_string(); 11];
        words.push("about".to_string());
        Zeroizing::new(words)
    }

    const PASSWORD: &str = "SYNTHETIC recovery fixture 2026!";

    /// The kit file action from the row to a sealed kit waiting to be saved,
    /// on `saved`'s Cube: signed out, unregistered, whatever the plan.
    fn seal_a_kit_file(saved: &super::tests::SavedCube, kit: &mut RecoveryKit) {
        let _ = saved.update(kit, RecoveryKitMessage::Start(RecoveryKitMode::Create));
        assert!(matches!(kit.flow, RecoveryKitState::PinEntry { .. }));
        let _ = saved.update(kit, RecoveryKitMessage::PinVerified(Ok(words())));
        for message in [
            RecoveryKitMessage::PasswordChanged(Zeroizing::new(PASSWORD.into())),
            RecoveryKitMessage::ConfirmChanged(Zeroizing::new(PASSWORD.into())),
            RecoveryKitMessage::AcknowledgeToggled(true),
        ] {
            let _ = saved.update(kit, message);
        }
        let mut answers = saved.answers(kit, RecoveryKitMessage::SubmitPassword);
        assert!(
            matches!(kit.flow, RecoveryKitState::SealingFile { .. }),
            "{:?}",
            kit.flow
        );
        assert_eq!(answers.len(), 1, "the seal answers once");
        let sealed = answers.remove(0);
        assert!(
            matches!(sealed, RecoveryKitMessage::KitFileSealed(_, Ok(_))),
            "{:?}",
            sealed
        );
        let _ = saved.update(kit, sealed);
    }

    #[test]
    fn kit_file_is_made_and_saved_with_no_connect_upload() {
        use crate::home::kit_step::KitFlowMessage;
        use crate::services::recovery::kit_file;
        // Free, Pro with every slot in use, and a plan that never loaded. The
        // Cube has no Connect session and no registration: an upload cannot
        // even be sent, and none is needed.
        for (name, limit, cubes) in [
            ("free", Some(0), None),
            ("full", Some(3), Some(three_used())),
            ("unknown", None, None),
        ] {
            let saved = super::tests::SavedCube::new(settings::CubeSettings::new(
                "Family".to_string(),
                Network::Bitcoin,
            ));
            assert_eq!(saved.saved().recovery_kit_file, None);
            let mut kit = kit(no_kit(), limit, cubes);
            seal_a_kit_file(&saved, &mut kit);

            // The sealed kit is a real kit file: it opens with the password
            // and holds the master seed.
            let RecoveryKitState::KitFile { kit: file, .. } = &kit.flow else {
                panic!("{name}: expected the save step, got {:?}", kit.flow);
            };
            let bytes = file.sealed.as_ref().unwrap().kit.to_file_bytes().unwrap();
            let opened = kit_file::unpack(&bytes, &Zeroizing::new(PASSWORD.into())).unwrap();
            assert_eq!(opened.seed.mnemonic.phrase, words().join(" "), "{name}");
            let generation = file.generation;

            // "Save kit file…" opens the save dialog (not run here).
            let task = saved.update(
                &mut kit,
                RecoveryKitMessage::KitFile(KitFlowMessage::SaveFile),
            );
            assert_eq!(task.units(), 1, "{name}: the save dialog");
            // Cancelling the dialog leaves the step ready to save again.
            saved.send(
                &mut kit,
                RecoveryKitMessage::KitFile(KitFlowMessage::FileSaved(generation, Ok(None))),
            );
            assert_eq!(saved.saved().recovery_kit_file, None, "{name}");
            let _ = saved.update(
                &mut kit,
                RecoveryKitMessage::KitFile(KitFlowMessage::SaveFile),
            );
            saved.send(
                &mut kit,
                RecoveryKitMessage::KitFile(KitFlowMessage::FileSaved(
                    generation,
                    Ok(Some("USB Drive/COINCUBE".into())),
                )),
            );
            let RecoveryKitState::KitFile { kit: file, .. } = &kit.flow else {
                panic!("{}: the save step stays open", name);
            };
            assert!(file.file_saved() && !file.busy(), "{}", name);
            // The saved file is on the Cube's record, which the badge reads.
            assert!(saved.saved().recovery_kit_file.is_some(), "{}", name);

            // Back to Settings: the row is as it was for the plan.
            saved.send(&mut kit, RecoveryKitMessage::Cancel);
            assert!(matches!(kit.flow, RecoveryKitState::None), "{}", name);
            assert!(row(&kit, "kit-file-saved").has_focus(Id::new(KIT_PRIMARY_ID)));
        }
    }

    #[test]
    fn a_failed_kit_file_seal_returns_to_the_password_step() {
        let mut kit = kit(no_kit(), Some(0), None);
        let _ = run(&mut kit, RecoveryKitMessage::Start(RecoveryKitMode::Create));
        kit.file_generation = 4;
        kit.flow = RecoveryKitState::SealingFile {
            pending: PasswordEntryPending {
                mode: RecoveryKitMode::Create,
                mnemonic: Some(words()),
                password: Zeroizing::new(PASSWORD.into()),
                confirm: Zeroizing::new(PASSWORD.into()),
                acknowledged: true,
            },
        };
        // An answer for an older flow is dropped.
        let _ = run(
            &mut kit,
            RecoveryKitMessage::KitFileSealed(3, Err("stale".into())),
        );
        assert!(matches!(kit.flow, RecoveryKitState::SealingFile { .. }));
        let task = run(
            &mut kit,
            RecoveryKitMessage::KitFileSealed(4, Err("seal".into())),
        );
        assert_eq!(task.units(), 1, "error toast");
        let RecoveryKitState::PasswordEntry {
            password, mnemonic, ..
        } = &kit.flow
        else {
            panic!("expected the password step, got {:?}", kit.flow);
        };
        assert_eq!(password.as_str(), PASSWORD);
        assert!(mnemonic.is_some(), "no second PIN entry");
        assert_eq!(kit.destination, KitDestination::File);
    }

    #[test]
    fn a_cancelled_kit_file_flow_drops_its_late_seal() {
        use crate::home::kit_step::KitFlowMessage;
        let saved = super::tests::SavedCube::new(settings::CubeSettings::new(
            "Family".to_string(),
            Network::Bitcoin,
        ));
        let mut kit = kit(no_kit(), Some(0), None);
        seal_a_kit_file(&saved, &mut kit);
        let RecoveryKitState::KitFile { kit: file, .. } = &kit.flow else {
            panic!("expected the save step");
        };
        let generation = file.generation;
        let _ = saved.update(
            &mut kit,
            RecoveryKitMessage::KitFile(KitFlowMessage::SaveFile),
        );
        saved.send(&mut kit, RecoveryKitMessage::Cancel);
        // The dialog's answer and a seal's arrive after the flow closed.
        saved.send(
            &mut kit,
            RecoveryKitMessage::KitFile(KitFlowMessage::FileSaved(
                generation,
                Ok(Some("USB Drive".into())),
            )),
        );
        saved.send(
            &mut kit,
            RecoveryKitMessage::KitFileSealed(generation, Err("late".into())),
        );
        assert!(matches!(kit.flow, RecoveryKitState::None));
        assert_eq!(saved.saved().recovery_kit_file, None);
    }

    #[test]
    fn a_cube_with_a_connect_kit_updates_it_on_connect() {
        // Update on a Cube whose kit is on Connect is the flow master has.
        let mut kit = kit(connect_kit(), Some(0), Some(three_used()));
        let _ = run(&mut kit, RecoveryKitMessage::Start(RecoveryKitMode::Rotate));
        assert_eq!(kit.destination, KitDestination::Connect);
        // And so is the Connect copy once the check allows it.
        let mut kit = self::kit(no_kit(), Some(3), Some(vec![]));
        let generation = tap(&mut kit);
        let _ = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), generation),
        );
        assert!(matches!(kit.flow, RecoveryKitState::PinEntry { .. }));
        assert_eq!(kit.destination, KitDestination::Connect);
    }

    // ── A check that another flow outran ────────────────────────────────

    #[test]
    fn a_late_recheck_does_not_restart_a_newer_flow() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![]));
        let generation = tap(&mut kit);
        // Create Recovery Kit… before list_cubes() answers, then progress.
        let _ = run(&mut kit, RecoveryKitMessage::Start(RecoveryKitMode::Create));
        assert_eq!(kit.connect_recheck, None, "the start drops the check");
        let _ = run(&mut kit, RecoveryKitMessage::PinVerified(Ok(words())));
        let _ = run(
            &mut kit,
            RecoveryKitMessage::PasswordChanged(Zeroizing::new(PASSWORD.into())),
        );

        let task = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), generation),
        );
        assert_eq!(task.units(), 0);
        let RecoveryKitState::PasswordEntry { password, .. } = &kit.flow else {
            panic!("the newer flow was replaced: {:?}", kit.flow);
        };
        assert_eq!(password.as_str(), PASSWORD, "its progress is kept");
        assert_eq!(kit.destination, KitDestination::File);
        // The answer still updates what the row knows.
        assert_eq!(kit.connect_cubes, Some(vec![]));
    }

    #[test]
    fn a_late_recheck_does_not_reopen_a_cancelled_wizard() {
        for close in [RecoveryKitMessage::Cancel, RecoveryKitMessage::Remove] {
            let mut kit = kit(no_kit(), Some(3), Some(vec![]));
            let generation = tap(&mut kit);
            assert_eq!(generation, 1, "{close:?}: recheck started");
            let _ = run(&mut kit, RecoveryKitMessage::Start(RecoveryKitMode::Create));
            let _ = run(&mut kit, close.clone());
            // Cancel again, for the confirmation Remove… opened.
            let _ = run(&mut kit, RecoveryKitMessage::Cancel);
            assert!(matches!(kit.flow, RecoveryKitState::None));
            let _ = run(
                &mut kit,
                RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), generation),
            );
            assert!(
                matches!(kit.flow, RecoveryKitState::None),
                "{close:?}: reopened as {:?}",
                kit.flow
            );
            assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
        }
    }

    #[test]
    fn a_recheck_answer_never_replaces_an_open_flow() {
        // The second guard: even with the check still recorded, an answer
        // that finds a flow open opens nothing.
        let mut kit = kit(no_kit(), Some(3), Some(vec![]));
        let generation = tap(&mut kit);
        kit.flow = RecoveryKitState::ConfirmRemove;
        let _ = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), generation),
        );
        assert!(matches!(kit.flow, RecoveryKitState::ConfirmRemove));
        assert_eq!(kit.connect_recheck, None);
    }

    #[test]
    fn cancelling_during_an_in_flight_recheck_drops_it_directly() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![]));
        let generation = tap(&mut kit);
        assert!(kit.connect_recheck.is_some());
        let _ = run(&mut kit, RecoveryKitMessage::Cancel);
        assert_eq!(kit.connect_recheck, None);
        let task = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), generation),
        );
        assert_eq!(task.units(), 0);
        assert!(matches!(kit.flow, RecoveryKitState::None));
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
    }

    #[test]
    fn a_fresh_status_load_drops_an_in_flight_connect_recheck() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![]));
        let first = tap(&mut kit);
        assert!(kit.connect_recheck.is_some());
        // Returning to Backup & protection fires LoadStatus, which starts a
        // fresh list_cubes(). Its answer must only refresh the row, not open
        // the wizard on behalf of the superseded press.
        let _ = run(&mut kit, RecoveryKitMessage::LoadStatus);
        let refreshed = kit.connect_cubes_generation;
        assert_ne!(refreshed, first);
        assert_eq!(kit.connect_recheck, None);
        let _ = run(&mut kit, RecoveryKitMessage::StatusLoaded(Ok(None), 0));
        let task = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), refreshed),
        );
        assert_eq!(task.units(), 0);
        assert!(matches!(kit.flow, RecoveryKitState::None));
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
    }

    // ── A Cube list that failed ─────────────────────────────────────────

    #[test]
    fn a_failed_first_cube_list_does_not_leave_the_row_checking() {
        let mut kit = kit(no_kit(), Some(3), None);
        let _ = run(&mut kit, RecoveryKitMessage::LoadStatus);
        let generation = kit.connect_cubes_generation;
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Checking,
            "while list_cubes() is in flight"
        );
        let task = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Err("offline".into()), generation),
        );
        assert_eq!(task.units(), 0, "a background failure is quiet");
        let _ = run(&mut kit, RecoveryKitMessage::StatusLoaded(Ok(None), 0));

        // Nothing is being checked: the button is live, and it is the retry.
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
        let page = row(&kit, "kit-connect-list-failed");
        assert!(page.contains(SAVE) && !page.contains(CHECKING));
        assert!(page.has_focus(Id::new(KIT_CONNECT_ID)));

        // The press lists the Cubes again before anything opens.
        let retry = tap(&mut kit);
        assert_ne!(retry, generation);
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Checking
        );
        assert!(matches!(kit.flow, RecoveryKitState::None));
        // Still failing: a toast, and the button again.
        let task = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Err("offline".into()), retry),
        );
        assert_eq!(task.units(), 1, "error toast");
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
        // Connect answers: a full plan is refused, never opened.
        let retry = tap(&mut kit);
        let _ = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(three_used()), retry),
        );
        assert!(matches!(kit.flow, RecoveryKitState::None));
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 3 }
        );
    }

    #[test]
    fn a_failed_cube_list_keeps_checking_while_the_plan_is_not_loaded() {
        // Unknown is for a plan that has not loaded.
        let mut kit = kit(no_kit(), None, None);
        let _ = run(&mut kit, RecoveryKitMessage::LoadStatus);
        let generation = kit.connect_cubes_generation;
        let _ = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Err("offline".into()), generation),
        );
        let _ = run(&mut kit, RecoveryKitMessage::StatusLoaded(Ok(None), 0));
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Checking
        );
        // A plan with no slots needs no list.
        kit.plan_kit_limit = Some(0);
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 0 }
        );
    }

    // ── Tapping Save to Connect… ────────────────────────────────────────

    #[test]
    fn tapping_connect_copy_rechecks_before_the_password_step() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![]));
        let generation = tap(&mut kit);
        // Checking at once, with list_cubes() asked again; nothing opens.
        assert_eq!(generation, 1);
        assert!(matches!(kit.flow, RecoveryKitState::None));
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Checking
        );
        assert!(row(&kit, "kit-connect-tapped").contains(CHECKING));
        // A second tap does nothing.
        assert_eq!(tap(&mut kit), generation);

        let _ = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![cube(1, MAINNET, true)]), generation),
        );
        assert!(matches!(
            kit.flow,
            RecoveryKitState::PinEntry {
                mode: RecoveryKitMode::Create,
                ..
            }
        ));
    }

    #[test]
    fn tapping_connect_copy_switches_to_refused_when_now_full() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![cube(1, MAINNET, true)]));
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
        let generation = tap(&mut kit);
        // Another device used the last slots meanwhile.
        let task = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(three_used()), generation),
        );
        assert_eq!(task.units(), 1, "focus moves on");
        assert!(
            matches!(kit.flow, RecoveryKitState::None),
            "no password step"
        );
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 3 }
        );
        let page = row(&kit, "kit-connect-recheck-refused");
        assert!(page.contains(&slots_full(3)));
        assert!(!page.contains(SAVE) && !page.contains(CHECKING));
        assert!(page.has_focus(Id::new(KIT_PRIMARY_ID)));
    }

    #[test]
    fn a_kit_this_cube_gained_elsewhere_opens_the_wizard_on_a_full_plan() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![]));
        let generation = tap(&mut kit);
        let mut cubes = three_used();
        cubes.retain(|cube| cube.id != 7);
        cubes.push(cube(7, MAINNET, true));
        let _ = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(cubes), generation),
        );
        assert!(matches!(kit.flow, RecoveryKitState::PinEntry { .. }));
    }

    #[test]
    fn a_stale_cube_list_does_not_answer_the_tap() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![]));
        let generation = tap(&mut kit);
        let _ = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), generation + 1),
        );
        assert!(matches!(kit.flow, RecoveryKitState::None));
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Checking
        );
    }

    #[test]
    fn a_failed_recheck_opens_nothing_and_offers_the_button_again() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![]));
        let generation = tap(&mut kit);
        let task = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Err("offline".into()), generation),
        );
        assert_eq!(task.units(), 1, "error toast");
        assert!(matches!(kit.flow, RecoveryKitState::None));
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
    }

    #[test]
    fn phone_only_cube_keeps_connect_rotate_and_remove_on_every_plan() {
        // A Cube that already has phone (`owner_self`) envelopes holds a
        // Connect kit even when `has_recovery_kit` is false on the status
        // payload. Its primary Rotate action ("Update" on a vaultless Cube,
        // "Finish backing up" / "Update Recovery Kit…" on a Vault Cube missing
        // the descriptor) must stay on Connect, open ProtectionChoice, and
        // start `start_phone_seal` on every plan (full, Free/lapsed, unknown).
        for (name, limit, cubes) in [
            ("pro-full", Some(3), Some(three_used())),
            ("lapsed", Some(0), Some(vec![])),
            ("unknown", None, None),
        ] {
            let saved = super::tests::SavedCube::new(settings::CubeSettings::new(
                "Family".to_string(),
                Network::Bitcoin,
            ));
            let mut kit = kit(phone_only(), limit, cubes);
            assert_eq!(
                kit.connect_slot(MAINNET),
                HostedKitSlot::Allowed,
                "{name}: phone-only Cube already holds a Connect slot"
            );
            assert_eq!(
                kit.connect_copy_control(MAINNET),
                ConnectCopyControl::Hidden,
                "{name}: existing Connect phone kit hides Save to Connect"
            );
            for has_vault in [false, true] {
                let mut cache = signed_in_cache();
                cache.has_vault = has_vault;
                let (element, _) = recovery_kit_row(&cache, &kit);
                let page = capture::inspect(
                    &format!("kit-phone-only-{name}-vault-{has_vault}"),
                    element,
                    (1440, 900),
                    "dark",
                    coincube_ui::theme::Theme::dark(),
                );
                assert!(
                    page.has_focus(Id::new(KIT_PRIMARY_ID)),
                    "{} vault={}",
                    name,
                    has_vault
                );
                assert!(
                    page.has_focus(Id::new(KIT_REMOVE_ID)),
                    "{} vault={}",
                    name,
                    has_vault
                );
                assert!(
                    !page.has_focus(Id::new(KIT_CONNECT_ID)),
                    "{} vault={}",
                    name,
                    has_vault
                );
                for gone in [SAVE, CHECKING, PLAN_KEEPS_NONE, slots_full(3).as_str()] {
                    assert!(
                        !page.contains(gone),
                        "{} vault={}: unexpected {:?}",
                        name,
                        has_vault,
                        gone
                    );
                }
            }

            let _ = saved.update_signed_in(
                &mut kit,
                RecoveryKitMessage::Start(RecoveryKitMode::Rotate),
                7,
            );
            assert_eq!(kit.destination, KitDestination::Connect, "{name}");
            assert!(
                matches!(
                    kit.flow,
                    RecoveryKitState::PinEntry {
                        mode: RecoveryKitMode::Rotate,
                        ..
                    }
                ),
                "{name}: got {:?}",
                kit.flow
            );
            let _ =
                saved.update_signed_in(&mut kit, RecoveryKitMessage::PinVerified(Ok(words())), 7);
            if feature_flags::OWNER_KEYCHAIN_RECOVERY_ENABLED {
                assert!(
                    matches!(
                        kit.flow,
                        RecoveryKitState::ProtectionChoice {
                            mode: RecoveryKitMode::Rotate,
                            phone: PhoneKey::Checking,
                            ..
                        }
                    ),
                    "{name}: expected ProtectionChoice, got {:?}",
                    kit.flow
                );
                let _ = saved.update_signed_in(
                    &mut kit,
                    RecoveryKitMessage::ProvisionResult(PhoneKeyOutcome::Present),
                    7,
                );
                let seal_task = saved.update_signed_in(
                    &mut kit,
                    RecoveryKitMessage::SelectProtectionMode(RecoveryProtectionMode::Phone),
                    7,
                );
                assert_eq!(seal_task.units(), 1, "{name}: phone seal task spawned");
                assert!(
                    matches!(
                        kit.flow,
                        RecoveryKitState::PhonePreparing {
                            mode: RecoveryKitMode::Rotate,
                            ..
                        }
                    ),
                    "{}: expected PhonePreparing",
                    name
                );
            } else {
                assert!(
                    matches!(kit.flow, RecoveryKitState::PasswordEntry { .. }),
                    "{name}: got {:?}",
                    kit.flow
                );
            }
        }
    }

    #[test]
    fn phone_recipient_without_envelopes_does_not_hold_a_connect_slot() {
        // A registered recipient with no envelopes yet does not use a Connect
        // slot (matching the API contract and `backup_overview` F1): the
        // primary action makes a local file and Save to Connect… is gated.
        let status = RecoveryKitStatus {
            owner_self: Some(OwnerSelfRecoverySummary {
                has_recipient: true,
                tier: "full_cube".into(),
                envelope_kinds: vec![],
                updated_at: None,
            }),
            ..no_kit()
        };
        let mut kit = kit(status, Some(0), Some(vec![]));
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 0 }
        );
        let _ = run(&mut kit, RecoveryKitMessage::Start(RecoveryKitMode::Create));
        assert_eq!(kit.destination, KitDestination::File);
    }

    #[test]
    fn direct_phone_seal_limit_reached_closes_wizard_and_shows_refusal() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![cube(1, MAINNET, true)]));
        let generation = tap(&mut kit);
        let _ = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![cube(1, MAINNET, true)]), generation),
        );
        assert_eq!(kit.destination, KitDestination::Connect);
        let _ = run(&mut kit, RecoveryKitMessage::PinVerified(Ok(words())));
        if feature_flags::OWNER_KEYCHAIN_RECOVERY_ENABLED {
            assert!(matches!(
                kit.flow,
                RecoveryKitState::ProtectionChoice { .. }
            ));
        }

        // Direct phone seal hitting 403 RECOVERY_KIT_LIMIT_REACHED maps to
        // UploadLimitReached and switches the row to the refused line.
        kit.flow = RecoveryKitState::PhoneSealing {
            mode: RecoveryKitMode::Create,
        };
        let limit_err = KitUploadError::from_owner_self(OwnerSelfError::Connect(refusal(
            403,
            "RECOVERY_KIT_LIMIT_REACHED",
        )));
        let direct_msg = KitUploadError::phone_seal_message(Err(limit_err), true);
        assert!(matches!(direct_msg, RecoveryKitMessage::UploadLimitReached));
        let task = run(&mut kit, direct_msg);
        assert_eq!(task.units(), 0, "no error toast on plan refusal");
        assert!(matches!(kit.flow, RecoveryKitState::None), "wizard closed");
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 3 }
        );
        let page = row(&kit, "kit-connect-phone-403");
        assert!(page.contains(&slots_full(3)));
        assert!(
            page.has_focus(Id::new(KIT_PRIMARY_ID)),
            "kit file action stays live"
        );

        // When `report_slot_refusal` is false (e.g. "Both" after the password
        // kit uploaded, or an existing Connect kit), the same 403 stays on the
        // phone-seal error path instead of silently hiding the failure.
        let chained_err = KitUploadError::from_owner_self(OwnerSelfError::Connect(refusal(
            403,
            "RECOVERY_KIT_LIMIT_REACHED",
        )));
        let chained_msg = KitUploadError::phone_seal_message(Err(chained_err), false);
        assert!(matches!(
            chained_msg,
            RecoveryKitMessage::PhoneSealResult(Err(_))
        ));
    }

    // ── Connect's own refusal ───────────────────────────────────────────

    #[test]
    fn connect_limit_reached_after_an_allowed_check_shows_the_plan_refusal() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![cube(1, MAINNET, true)]));
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
        uploading(&mut kit);

        let message = KitUploadError::upload_message(
            Err(KitUploadError::from_connect(&refusal(
                403,
                "RECOVERY_KIT_LIMIT_REACHED",
            ))),
            true,
        );
        assert!(matches!(message, RecoveryKitMessage::UploadLimitReached));
        let task = run(&mut kit, message);
        assert_eq!(task.units(), 0, "no error toast");

        assert!(matches!(kit.flow, RecoveryKitState::None), "wizard closed");
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 3 }
        );
        let page = row(&kit, "kit-connect-403");
        assert!(page.contains(&slots_full(3)));
        assert!(!page.contains(SAVE));
        assert!(page.has_focus(Id::new(KIT_PRIMARY_ID)), "kit file action");
        // The kit file action still starts.
        let _ = run(&mut kit, RecoveryKitMessage::Start(RecoveryKitMode::Create));
        assert!(matches!(kit.flow, RecoveryKitState::PinEntry { .. }));

        // A fresh Cube list replaces what Connect's refusal said.
        kit.reset_flow();
        let _ = run(&mut kit, RecoveryKitMessage::LoadStatus);
        let generation = kit.connect_cubes_generation;
        let _ = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), generation),
        );
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
    }

    #[test]
    fn connect_limit_reached_on_a_lapsed_plan_says_it_keeps_none() {
        let mut kit = kit(no_kit(), Some(0), None);
        uploading(&mut kit);
        let _ = run(&mut kit, RecoveryKitMessage::UploadLimitReached);
        let page = row(&kit, "kit-connect-403-free");
        assert!(page.contains(PLAN_KEEPS_NONE));
        assert!(page.has_focus(Id::new(KIT_PRIMARY_ID)));
    }

    #[test]
    fn other_connect_answers_keep_the_existing_error_path() {
        for error in [
            refusal(403, "PLAN_PRO_REQUIRED"),
            refusal(403, "SOMETHING_ELSE"),
            refusal(409, "RECOVERY_KIT_LIMIT_REACHED"),
            refusal(500, "INTERNAL"),
        ] {
            let message =
                KitUploadError::upload_message(Err(KitUploadError::from_connect(&error)), true);
            let RecoveryKitMessage::UploadResult(Err(text)) = &message else {
                panic!("{}: expected the error path", error);
            };
            assert_eq!(text, &error.to_string());

            let mut kit = kit(no_kit(), Some(3), Some(vec![]));
            uploading(&mut kit);
            let task = run(&mut kit, message);
            assert_eq!(task.units(), 1, "{error}: error toast");
            assert!(
                matches!(kit.flow, RecoveryKitState::PasswordEntry { .. }),
                "{}: password kept",
                error
            );
            assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
        }
    }

    #[test]
    fn a_late_limit_answer_does_not_touch_an_idle_row() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![]));
        let _ = run(&mut kit, RecoveryKitMessage::UploadLimitReached);
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
    }

    // ── The Cube list after this Cube's kit changes ─────────────────────

    /// A Pro plan at its limit, this Cube (7) holding one of the three kits.
    fn at_limit_with_own_kit() -> RecoveryKit {
        kit(
            connect_kit(),
            Some(3),
            Some(vec![
                cube(1, MAINNET, true),
                cube(2, MAINNET, true),
                cube(7, MAINNET, true),
            ]),
        )
    }

    #[test]
    fn removing_this_cubes_kit_at_the_limit_frees_its_slot() {
        let mut kit = at_limit_with_own_kit();
        kit.flow = RecoveryKitState::Removing;
        let listed = kit.connect_cubes_generation;

        let _ = run(&mut kit, RecoveryKitMessage::RemoveResult(Ok(())));
        let generation = kit.connect_cubes_generation;
        assert_ne!(generation, listed, "list_cubes() asked again");

        // The status answers first: the list that still counted this Cube's
        // kit is gone, so the row checks instead of refusing.
        let _ = run(&mut kit, RecoveryKitMessage::StatusLoaded(Ok(None), 0));
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Checking
        );
        let page = row(&kit, "kit-connect-after-remove");
        assert!(page.contains(CHECKING) && !page.contains(&slots_full(3)));

        let _ = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(
                Ok(vec![
                    cube(1, MAINNET, true),
                    cube(2, MAINNET, true),
                    cube(7, MAINNET, false),
                ]),
                generation,
            ),
        );
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
        assert!(row(&kit, "kit-connect-after-remove-listed").contains(SAVE));
    }

    #[test]
    fn a_partly_failed_removal_lists_the_cubes_again() {
        let mut kit = at_limit_with_own_kit();
        kit.flow = RecoveryKitState::Removing;
        let listed = kit.connect_cubes_generation;
        let _ = run(
            &mut kit,
            RecoveryKitMessage::RemoveResult(Err(RemoveFailure {
                message: "phone copy".into(),
                password_kit_deleted: true,
            })),
        );
        assert_ne!(kit.connect_cubes_generation, listed);
        let _ = run(&mut kit, RecoveryKitMessage::StatusLoaded(Ok(None), 0));
        assert_eq!(
            kit.connect_slot(MAINNET),
            HostedKitSlot::Unknown,
            "the old count is not trusted"
        );
    }

    #[test]
    fn dismissing_the_completed_screen_lists_the_cubes_again() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![]));
        kit.flow = RecoveryKitState::Completed {
            updated_at: "2026-12-01T00:00:00Z".into(),
            now_has_seed: true,
            now_has_descriptor: false,
        };
        let listed = kit.connect_cubes_generation;
        let _ = run(&mut kit, RecoveryKitMessage::DismissCompleted);
        assert_ne!(kit.connect_cubes_generation, listed);
    }

    #[test]
    fn opening_the_tab_keeps_the_listed_cubes_while_they_refresh() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![]));
        let _ = run(&mut kit, RecoveryKitMessage::LoadStatus);
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
    }

    #[test]
    fn spanish_copy_for_the_connect_copy() {
        use coincube_ui::locale::{render_in, Language, Text as CopyText};
        render_in(Language::Spanish, || {
            assert_eq!(
                connect_refusal_line(0, ChainId::Bitcoin),
                "Tu plan no guarda kits en Connect."
            );
            assert_eq!(CopyText::KitConnectCopyAction.get(), "Guardar en Connect…");
            assert_eq!(CopyText::KitConnectChecking.get(), "Comprobando tu plan…");
        });
    }

    // ── PR #441 CodeRabbit review regressions ───────────────────────────

    #[test]
    fn start_file_starts_from_fresh_recovery_kit_without_connect_status() {
        use crate::home::kit_step::KitFlowMessage;
        let saved = super::tests::SavedCube::new(settings::CubeSettings::new(
            "Family".to_string(),
            Network::Bitcoin,
        ));
        let mut kit = RecoveryKit::new();
        assert!(kit.status.is_none());

        // StartFile works from a fresh RecoveryKit::new() with no client,
        // no server Cube ID, and no status response, and seals a real file.
        let _ = saved.update(&mut kit, RecoveryKitMessage::StartFile);
        assert!(matches!(kit.flow, RecoveryKitState::PinEntry { .. }));
        assert_eq!(kit.destination, KitDestination::File);
        let _ = saved.update(&mut kit, RecoveryKitMessage::PinVerified(Ok(words())));
        for message in [
            RecoveryKitMessage::PasswordChanged(Zeroizing::new(PASSWORD.into())),
            RecoveryKitMessage::ConfirmChanged(Zeroizing::new(PASSWORD.into())),
            RecoveryKitMessage::AcknowledgeToggled(true),
        ] {
            let _ = saved.update(&mut kit, message);
        }
        let mut answers = saved.answers(&mut kit, RecoveryKitMessage::SubmitPassword);
        assert!(matches!(kit.flow, RecoveryKitState::SealingFile { .. }));
        assert_eq!(answers.len(), 1);
        let sealed = answers.remove(0);
        assert!(matches!(
            sealed,
            RecoveryKitMessage::KitFileSealed(_, Ok(_))
        ));
        let _ = saved.update(&mut kit, sealed);
        assert!(matches!(kit.flow, RecoveryKitState::KitFile { .. }));
        let RecoveryKitState::KitFile { kit: file, .. } = &kit.flow else {
            panic!("expected kit file step");
        };
        let generation = file.generation;
        let task = saved.update(
            &mut kit,
            RecoveryKitMessage::KitFile(KitFlowMessage::SaveFile),
        );
        assert_eq!(task.units(), 1, "the save dialog opens");
        saved.send(
            &mut kit,
            RecoveryKitMessage::KitFile(KitFlowMessage::FileSaved(
                generation,
                Ok(Some("USB Drive".into())),
            )),
        );
        assert!(saved.saved().recovery_kit_file.is_some());

        // StartFile also succeeds when Connect status is stale or loading.
        for (stale, loading) in [(true, false), (false, true)] {
            let mut kit = RecoveryKit::new();
            kit.status_stale = stale;
            kit.status_loading = loading;
            let _ = saved.update(&mut kit, RecoveryKitMessage::StartFile);
            assert!(matches!(kit.flow, RecoveryKitState::PinEntry { .. }));
            assert_eq!(kit.destination, KitDestination::File);
        }

        // Conflicting wallet sources still block StartFile.
        let mut kit = RecoveryKit::new();
        let task = reject_kit_update(&mut kit, &RecoveryKitMessage::StartFile, true);
        assert!(task.is_some());
        assert!(matches!(kit.flow, RecoveryKitState::Error { .. }));

        // Connect-backed actions remain gated when status is missing/stale/loading.
        for msg in [
            RecoveryKitMessage::Start(RecoveryKitMode::Create),
            RecoveryKitMessage::StartConnectCopy(RecoveryKitMode::Create),
            RecoveryKitMessage::Remove,
            RecoveryKitMessage::ConfirmRemove,
        ] {
            let mut kit = RecoveryKit::new();
            let task = reject_kit_update(&mut kit, &msg, false);
            assert!(task.is_some(), "expected status gate to reject action");
        }
    }

    #[test]
    fn failed_list_refresh_clears_cached_cubes_and_offers_retry_when_limit_positive() {
        // Cached full list on Pro: refresh failure clears it so the row offers retry.
        let mut kit = kit(no_kit(), Some(3), Some(three_used()));
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 3 }
        );
        let _ = run(&mut kit, RecoveryKitMessage::LoadStatus);
        let generation = kit.connect_cubes_generation;
        let _ = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Err("offline".into()), generation),
        );
        assert_eq!(kit.connect_cubes, None);
        assert!(!kit.connect_target_has_kit);
        assert!(kit.connect_cubes_failed);
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);

        // Limit 0 stays refused even after a failed list refresh.
        let mut free_kit = kit_with_limit(Some(0), Some(vec![]));
        let generation = free_kit.connect_cubes_generation;
        let _ = run(
            &mut free_kit,
            RecoveryKitMessage::ConnectCubesLoaded(Err("offline".into()), generation),
        );
        assert_eq!(
            free_kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 0 }
        );

        // Server-side refusal still outranks a failed refresh.
        let mut refused_kit = kit_with_limit(Some(3), Some(three_used()));
        refused_kit.connect_refused = true;
        let generation = refused_kit.connect_cubes_generation;
        let _ = run(
            &mut refused_kit,
            RecoveryKitMessage::ConnectCubesLoaded(Err("offline".into()), generation),
        );
        assert_eq!(
            refused_kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 3 }
        );
    }

    fn kit_with_limit(limit: Option<u32>, cubes: Option<Vec<ConnectCubeKit>>) -> RecoveryKit {
        kit(no_kit(), limit, cubes)
    }

    #[test]
    fn existing_kit_update_limit_reached_stays_on_upload_error_path() {
        let mut kit = kit(connect_kit(), Some(3), Some(three_used()));
        uploading(&mut kit);
        let message = KitUploadError::upload_message(
            Err(KitUploadError::from_connect(&refusal(
                403,
                "RECOVERY_KIT_LIMIT_REACHED",
            ))),
            false,
        );
        assert!(matches!(message, RecoveryKitMessage::UploadResult(Err(_))));
        let task = run(&mut kit, message);
        assert_eq!(task.units(), 1, "error toast shown for refused update");
        assert!(matches!(kit.flow, RecoveryKitState::PasswordEntry { .. }));
        assert!(!kit.connect_refused);
    }

    #[test]
    fn background_list_matching_target_kit_allows_row_and_refreshes_status() {
        let cache = signed_in_cache();
        let client = CoincubeClient::with_base_url("http://127.0.0.1:1".into());

        // Target Cube 7 gained a kit elsewhere using the last slot; detailed
        // status still says no kit. Background list must not falsely refuse
        // and must trigger a detailed status refresh when a client is present.
        let mut kit = self::kit(no_kit(), Some(3), Some(vec![]));
        let generation = kit.connect_cubes_generation;
        let task = update(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(
                Ok(vec![
                    cube(1, MAINNET, true),
                    cube(2, MAINNET, true),
                    cube(7, MAINNET, true),
                ]),
                generation,
            ),
            &cache,
            "local-id",
            SeedSource::Mnemonic,
            Some(client.clone()),
            Some(7),
            None,
        );
        assert_eq!(task.units(), 1, "triggers detailed status refresh");
        assert!(kit.status_loading);
        assert!(kit.connect_target_has_kit);
        assert_eq!(kit.connect_slot(MAINNET), HostedKitSlot::Allowed);
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);

        // Fresh status clears `connect_target_has_kit`.
        let _ = run(&mut kit, RecoveryKitMessage::StatusLoaded(Ok(None), 0));
        assert!(!kit.connect_target_has_kit);

        // A kit on a different Cube (99) must NOT match target Cube 7.
        let mut other = self::kit(no_kit(), Some(3), Some(vec![]));
        let generation = other.connect_cubes_generation;
        let task = update(
            &mut other,
            RecoveryKitMessage::ConnectCubesLoaded(
                Ok(vec![
                    cube(1, MAINNET, true),
                    cube(2, MAINNET, true),
                    cube(99, MAINNET, true),
                ]),
                generation,
            ),
            &cache,
            "local-id",
            SeedSource::Mnemonic,
            Some(client),
            Some(7),
            None,
        );
        assert_eq!(task.units(), 0, "no status refresh for foreign Cube kit");
        assert!(!other.connect_target_has_kit);
        assert_eq!(
            other.connect_slot(MAINNET),
            HostedKitSlot::Refused { limit: 3, used: 3 }
        );
        assert_eq!(
            other.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 3 }
        );
    }

    #[test]
    fn clear_connect_slot_state_drops_cache_and_invalidates_inflight_list() {
        let mut kit = self::kit(no_kit(), Some(3), Some(three_used()));
        kit.connect_target_has_kit = true;
        kit.connect_refused = true;
        kit.connect_cubes_failed = true;
        kit.connect_recheck = Some(RecoveryKitMode::Create);
        let stale_generation = kit.connect_cubes_generation;

        kit.clear_connect_slot_state();
        assert!(kit.connect_slot_cache_empty_for_tests());
        assert_ne!(kit.connect_cubes_generation, stale_generation);

        // Stale list response from the prior account is dropped.
        let task = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(three_used()), stale_generation),
        );
        assert_eq!(task.units(), 0);
        assert!(kit.connect_slot_cache_empty_for_tests());
    }

    #[test]
    fn cancel_own_screen_flow_preserves_busy_kit_file_save_and_resets_idle() {
        use crate::home::kit_step::KitFlowMessage;
        let saved = super::tests::SavedCube::new(settings::CubeSettings::new(
            "Family".to_string(),
            Network::Bitcoin,
        ));
        let mut settings_state = super::super::SettingsState::new(
            "Family".into(),
            crate::app::settings::fiat::PriceSetting::default(),
            crate::app::settings::unit::UnitSetting::default(),
        );
        settings_state.recovery_kit.status = Some(no_kit());
        seal_a_kit_file(&saved, &mut settings_state.recovery_kit);
        let RecoveryKitState::KitFile { kit: file, .. } = &settings_state.recovery_kit.flow else {
            panic!("expected kit file step");
        };
        let generation = file.generation;
        let _ = saved.update(
            &mut settings_state.recovery_kit,
            RecoveryKitMessage::KitFile(KitFlowMessage::SaveFile),
        );
        let RecoveryKitState::KitFile { kit: file, .. } = &settings_state.recovery_kit.flow else {
            panic!("expected busy kit file step");
        };
        assert!(file.busy());

        // Busy save survives tab-switch cancel and records the save on completion.
        settings_state.cancel_own_screen_flow();
        assert!(matches!(
            settings_state.recovery_kit.flow,
            RecoveryKitState::KitFile { .. }
        ));
        saved.send(
            &mut settings_state.recovery_kit,
            RecoveryKitMessage::KitFile(KitFlowMessage::FileSaved(
                generation,
                Ok(Some("USB Drive".into())),
            )),
        );
        assert!(saved.saved().recovery_kit_file.is_some());

        // Idle KitFile is reset by cancel_own_screen_flow.
        let RecoveryKitState::KitFile { kit: file, .. } = &settings_state.recovery_kit.flow else {
            panic!("expected kit file step after save completion");
        };
        assert!(!file.busy());
        settings_state.cancel_own_screen_flow();
        assert!(matches!(
            settings_state.recovery_kit.flow,
            RecoveryKitState::None
        ));
    }

    #[test]
    fn failed_plan_fetch_offers_retry_without_allowing_unchecked_upload() {
        let mut kit = kit(no_kit(), None, Some(vec![]));
        kit.plan_fetch_failed = true;
        assert_eq!(kit.connect_slot(MAINNET), HostedKitSlot::Unknown);
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);

        // Tapping Save to Connect starts a recheck, but without a loaded plan
        // a Cube list response keeps the wizard closed.
        let generation = tap(&mut kit);
        assert!(kit.has_pending_connect_recheck());
        let task = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), generation),
        );
        assert_eq!(task.units(), 0);
        assert!(matches!(kit.flow, RecoveryKitState::None));
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
    }

    #[test]
    fn latched_upload_refusal_overrides_cached_target_kit_match() {
        let mut kit = kit(no_kit(), Some(3), Some(three_used()));
        kit.connect_target_has_kit = true;
        assert_eq!(kit.connect_slot(MAINNET), HostedKitSlot::Allowed);
        uploading(&mut kit);

        let _ = run(&mut kit, RecoveryKitMessage::UploadLimitReached);
        assert!(matches!(kit.flow, RecoveryKitState::None));
        assert!(kit.connect_refused);
        assert!(!kit.connect_target_has_kit);
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 3 }
        );

        // Even if a stale cached target flag were still set while detailed
        // status reports no kit, the latched refusal still wins.
        kit.connect_target_has_kit = true;
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 3 }
        );

        // Detailed status holding a kit keeps the existing update error path.
        let mut existing = self::kit(connect_kit(), Some(3), Some(three_used()));
        uploading(&mut existing);
        let msg = KitUploadError::upload_message(
            Err(KitUploadError::from_connect(&refusal(
                403,
                "RECOVERY_KIT_LIMIT_REACHED",
            ))),
            false,
        );
        assert!(matches!(msg, RecoveryKitMessage::UploadResult(Err(_))));
    }

    #[test]
    fn upload_refusal_invalidates_pre_refusal_cube_lists() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![]));
        let _ = run(&mut kit, RecoveryKitMessage::LoadStatus);
        let pre_refusal_gen = kit.connect_cubes_generation;
        uploading(&mut kit);

        let _ = run(&mut kit, RecoveryKitMessage::UploadLimitReached);
        assert!(kit.connect_refused);
        assert_ne!(kit.connect_cubes_generation, pre_refusal_gen);

        // A list started before the refusal must not clear it.
        let _ = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), pre_refusal_gen),
        );
        assert!(kit.connect_refused);
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Refused { limit: 3 }
        );

        // Only a fresh list requested after the refusal clears it.
        let _ = run(&mut kit, RecoveryKitMessage::LoadStatus);
        let post_refusal_gen = kit.connect_cubes_generation;
        assert_ne!(post_refusal_gen, pre_refusal_gen);
        let _ = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), post_refusal_gen),
        );
        assert!(!kit.connect_refused);
        assert_eq!(kit.connect_copy_control(MAINNET), ConnectCopyControl::Offer);
    }

    #[test]
    fn listed_kit_during_in_flight_status_load_forces_refresh_and_ignores_stale_status() {
        let mut kit = kit(no_kit(), Some(3), Some(vec![]));
        let _ = run(&mut kit, RecoveryKitMessage::LoadStatus);
        assert!(kit.status_loading);
        let stale_status_gen = kit.status_generation;
        let cubes_gen = kit.connect_cubes_generation;

        // While the initial status request is still in flight, list_cubes()
        // discovers this Cube already holds a Connect kit on a full plan.
        let task = run(
            &mut kit,
            RecoveryKitMessage::ConnectCubesLoaded(
                Ok(vec![
                    cube(7, MAINNET, true),
                    cube(2, MAINNET, true),
                    cube(3, MAINNET, true),
                ]),
                cubes_gen,
            ),
        );
        assert_eq!(task.units(), 1);
        assert!(kit.status_loading);
        assert_ne!(kit.status_generation, stale_status_gen);
        assert!(kit.connect_target_has_kit);
        assert_eq!(kit.connect_slot(MAINNET), HostedKitSlot::Allowed);

        // The older in-flight status response must be ignored so it cannot
        // clear `connect_target_has_kit` and refuse a Cube that owns a slot.
        let _ = run(
            &mut kit,
            RecoveryKitMessage::StatusLoaded(Ok(None), stale_status_gen),
        );
        assert!(kit.status_loading);
        assert!(kit.connect_target_has_kit);
        assert_eq!(kit.connect_slot(MAINNET), HostedKitSlot::Allowed);

        // The newer status response settles both the slot and the row control.
        let fresh_status_gen = kit.status_generation;
        let _ = run(
            &mut kit,
            RecoveryKitMessage::StatusLoaded(Ok(Some(connect_kit())), fresh_status_gen),
        );
        assert!(!kit.status_loading);
        assert!(!kit.connect_target_has_kit);
        assert_eq!(kit.connect_slot(MAINNET), HostedKitSlot::Allowed);
        assert_eq!(
            kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Hidden
        );
    }
}

/// CDSK-79 D1: nothing is sealed to the phone key until the owner has compared
/// its verification code, or the key matches the one they checked before.
#[cfg(test)]
mod owner_self_verify_tests {
    use super::*;
    use crate::chain::ChainId;
    use crate::dir::CoincubeDirectory;
    use crate::services::connect::crypto::owner_self_key_code;
    use coincube_core::miniscript::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
    use coincube_core::miniscript::bitcoin::secp256k1::Secp256k1;
    use std::str::FromStr;

    fn resolved(seed: &[u8], includes_seed: bool) -> ResolvedOwnerSelf {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(Network::Bitcoin, seed).unwrap();
        let path = DerivationPath::from_str("m/48'/0'/0'/2'").unwrap();
        let xpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap());
        ResolvedOwnerSelf {
            key_id: 7,
            code: owner_self_key_code(&xpub),
            xpub,
            account_derivation: "m/48'/0'/0'/2'".into(),
            includes_seed,
        }
    }

    /// A Cache over a temp datadir holding one Cube, optionally pinned.
    async fn cache_with_cube(pin: Option<settings::OwnerSelfKeyPin>) -> Cache {
        let root_path =
            std::env::temp_dir().join(format!("owner-self-pin-{}", uuid::Uuid::new_v4()));
        let root = CoincubeDirectory::new(root_path);
        let mut cube =
            settings::CubeSettings::new_with_raw_id("cube".into(), "Cube".into(), ChainId::Bitcoin);
        cube.owner_self_key_pin = pin;
        crate::app::settings::update_settings_file(
            &root.network_directory(ChainId::Bitcoin),
            move |mut s| {
                s.cubes.push(cube);
                Some(s)
            },
        )
        .await
        .unwrap();
        Cache {
            datadir_path: root,
            fiat_chain: ChainId::Bitcoin,
            ..Cache::default()
        }
    }

    fn send(rk: &mut RecoveryKit, cache: &Cache, msg: RecoveryKitMessage) {
        drop(update_with_imported(
            rk,
            msg,
            cache,
            "cube",
            SeedSource::Mnemonic,
            None,
            None,
            None,
            None,
        ));
    }

    fn preparing(rk: &mut RecoveryKit) {
        rk.flow = RecoveryKitState::PhonePreparing {
            mode: RecoveryKitMode::Create,
            mnemonic: Some(Zeroizing::new(vec!["abandon".into(); 12])),
        };
    }

    #[tokio::test]
    async fn an_unchecked_key_stops_at_the_verification_screen() {
        let cache = cache_with_cube(None).await;
        let mut rk = RecoveryKit::new();
        preparing(&mut rk);
        let key = resolved(b"owner-self-verify-unchecked-vector-0000000", true);
        let code = key.code.clone();
        send(&mut rk, &cache, RecoveryKitMessage::PhonePrepared(Ok(key)));
        match &rk.flow {
            RecoveryKitState::PhoneVerify {
                resolved,
                key_changed,
                code_confirmed,
                seed_confirmed,
                mnemonic,
                ..
            } => {
                assert_eq!(resolved.code, code);
                assert!(!key_changed);
                assert!(!code_confirmed && !seed_confirmed);
                assert!(mnemonic.is_some(), "the seed must survive the check");
            }
            other => panic!("expected PhoneVerify, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn submit_is_inert_until_code_and_seed_are_confirmed() {
        let cache = cache_with_cube(None).await;
        let mut rk = RecoveryKit::new();
        preparing(&mut rk);
        let key = resolved(b"owner-self-verify-submit-vector-0000000000", true);
        send(&mut rk, &cache, RecoveryKitMessage::PhonePrepared(Ok(key)));

        send(&mut rk, &cache, RecoveryKitMessage::PhoneVerifySubmit);
        assert!(matches!(rk.flow, RecoveryKitState::PhoneVerify { .. }));

        send(
            &mut rk,
            &cache,
            RecoveryKitMessage::PhoneVerifyCodeConfirmed(true),
        );
        send(&mut rk, &cache, RecoveryKitMessage::PhoneVerifySubmit);
        assert!(
            matches!(rk.flow, RecoveryKitState::PhoneVerify { .. }),
            "a Full-Cube key also needs the seed confirmed"
        );

        send(
            &mut rk,
            &cache,
            RecoveryKitMessage::PhoneVerifySeedConfirmed(true),
        );
        send(&mut rk, &cache, RecoveryKitMessage::PhoneVerifySubmit);
        // Confirmed: the seal starts, and its preflight (no Connect client in
        // this fixture) is what stops it.
        assert!(
            matches!(rk.flow, RecoveryKitState::Error { ref message } if message.contains("Sign in")),
            "{:?}",
            rk.flow
        );
    }

    #[tokio::test]
    async fn a_vault_only_key_needs_only_the_code() {
        let cache = cache_with_cube(None).await;
        let mut rk = RecoveryKit::new();
        preparing(&mut rk);
        let key = resolved(b"owner-self-verify-vault-only-vector-000000", false);
        send(&mut rk, &cache, RecoveryKitMessage::PhonePrepared(Ok(key)));
        send(
            &mut rk,
            &cache,
            RecoveryKitMessage::PhoneVerifyCodeConfirmed(true),
        );
        send(&mut rk, &cache, RecoveryKitMessage::PhoneVerifySubmit);
        assert!(
            matches!(rk.flow, RecoveryKitState::Error { .. }),
            "{:?}",
            rk.flow
        );
    }

    #[tokio::test]
    async fn the_pinned_key_skips_the_check() {
        let key = resolved(b"owner-self-verify-pinned-vector-0000000000", true);
        let cache = cache_with_cube(Some(pin_for(&key))).await;
        let mut rk = RecoveryKit::new();
        preparing(&mut rk);
        send(&mut rk, &cache, RecoveryKitMessage::PhonePrepared(Ok(key)));
        // Straight to sealing; the fixture's missing client stops it there.
        assert!(
            matches!(rk.flow, RecoveryKitState::Error { ref message } if message.contains("Sign in")),
            "{:?}",
            rk.flow
        );
    }

    #[tokio::test]
    async fn a_different_key_or_seed_choice_asks_again() {
        let pinned = resolved(b"owner-self-verify-pinned-vector-0000000000", false);
        let cache = cache_with_cube(Some(pin_for(&pinned))).await;

        // Same key, but Connect now reports a Full-Cube tier.
        let mut rk = RecoveryKit::new();
        preparing(&mut rk);
        let upgraded = resolved(b"owner-self-verify-pinned-vector-0000000000", true);
        send(
            &mut rk,
            &cache,
            RecoveryKitMessage::PhonePrepared(Ok(upgraded)),
        );
        assert!(matches!(
            rk.flow,
            RecoveryKitState::PhoneVerify {
                key_changed: true,
                ..
            }
        ));

        // A different key altogether.
        let mut rk = RecoveryKit::new();
        preparing(&mut rk);
        let swapped = resolved(b"owner-self-verify-swapped-vector-000000000", false);
        send(
            &mut rk,
            &cache,
            RecoveryKitMessage::PhonePrepared(Ok(swapped)),
        );
        assert!(matches!(
            rk.flow,
            RecoveryKitState::PhoneVerify {
                key_changed: true,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn a_stale_prepared_result_is_ignored() {
        let cache = cache_with_cube(None).await;
        let mut rk = RecoveryKit::new();
        let key = resolved(b"owner-self-verify-stale-vector-00000000000", true);
        send(&mut rk, &cache, RecoveryKitMessage::PhonePrepared(Ok(key)));
        assert!(matches!(rk.flow, RecoveryKitState::None));
    }

    #[tokio::test]
    async fn a_failed_prepare_seals_nothing_and_shows_the_error() {
        let cache = cache_with_cube(None).await;
        let mut rk = RecoveryKit::new();
        preparing(&mut rk);
        send(
            &mut rk,
            &cache,
            RecoveryKitMessage::PhonePrepared(Err("key not blinded".into())),
        );
        assert!(matches!(
            rk.flow,
            RecoveryKitState::Error { ref message } if message == "key not blinded"
        ));
    }

    #[test]
    fn a_successful_seal_records_the_pin() {
        let key = resolved(b"owner-self-verify-record-vector-0000000000", true);
        let mut cube =
            settings::CubeSettings::new_with_raw_id("cube".into(), "Cube".into(), ChainId::Bitcoin);
        apply_phone_sealed(
            &mut cube,
            PhoneSealOutcome {
                has_seed: true,
                has_descriptor: false,
                descriptor_fingerprint: None,
                owner_self_pin: Some(pin_for(&key)),
            },
        );
        assert_eq!(cube.owner_self_key_pin, Some(pin_for(&key)));
    }

    #[test]
    fn the_verify_state_debug_redacts_the_mnemonic() {
        let state = RecoveryKitState::PhoneVerify {
            mode: RecoveryKitMode::Create,
            mnemonic: Some(Zeroizing::new(vec!["zebra".into(); 12])),
            resolved: resolved(b"owner-self-verify-debug-vector-00000000000", true),
            key_changed: false,
            code_confirmed: false,
            seed_confirmed: false,
        };
        let rendered = format!("{:?}", state);
        assert!(!rendered.contains("zebra"), "{}", rendered);
        assert!(!rendered.contains("xpub"), "{}", rendered);
    }
}

/// CDSK-79 D7: the Settings submit gate scores the password against the
/// account email and the Cube name.
#[cfg(test)]
mod identity_password_tests {
    use super::*;

    #[test]
    fn a_password_built_from_the_cube_name_is_refused() {
        let cache = Cache {
            cube_name: "Family Savings".into(),
            ..Cache::default()
        };
        let pw = Zeroizing::new("familysavings2026".to_string());
        assert!(
            recovery::score_password(&pw, &[]).0.is_acceptable(),
            "fixture must pass without identity data"
        );
        let mut rk = RecoveryKit::new();
        rk.flow = RecoveryKitState::PasswordEntry {
            mode: RecoveryKitMode::Create,
            mnemonic: None,
            password: pw.clone(),
            confirm: pw,
            acknowledged: true,
            error: None,
        };
        drop(update_with_imported(
            &mut rk,
            RecoveryKitMessage::SubmitPassword,
            &cache,
            "cube",
            SeedSource::Mnemonic,
            None,
            None,
            None,
            None,
        ));
        assert!(
            matches!(
                &rk.flow,
                RecoveryKitState::PasswordEntry { error: Some(e), .. } if e.contains("too weak")
            ),
            "{:?}",
            rk.flow
        );
    }
}
