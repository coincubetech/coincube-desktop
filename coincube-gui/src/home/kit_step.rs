//! The Password Recovery Kit step that two flows share: Cube creation's
//! "Create your Recovery Kit" (CDSK-33, [`super::creation_kit`]) and Vault
//! creation's "Update your Recovery Kit" (CDSK-34, `app::vault_kit`).
//!
//! The user chooses a recovery password, the kit is sealed once
//! ([`kit_file::pack`]) and that one [`PackedKit`] feeds both places a kit can
//! be kept: a `.cubekit` file, and on Pro and Estate while signed in, a copy
//! on Connect. Both always hold the same encrypted parts, from the same seal.
//!
//! What differs between the flows is a parameter, never a copy:
//!
//! - [`KitMode`]: create (a new kit) or update (the kit after a Vault was
//!   made), which chooses the wording, the badge and what Done says.
//! - [`KitFlow::full`]: whether the kit holds the master seed alone or the
//!   master seed and the Vault descriptor. A full flow refuses to save a
//!   Connect copy or a file that lacks the descriptor part.
//!
//! The host (the Launcher's [`super::Home`], or the open Cube's App) owns the
//! step it is on, the password fields and the unlocked seed, and does what
//! [`KitFlow::route`] hands back: start, save to Connect, save the file,
//! record a saved copy, finish. Messages reach the views through
//! [`KitHostMessage`].
//!
//! # Secrets
//!
//! Nothing here holds the recovery password or the seed. [`seal`] takes both
//! by value and drops them when the seal ends, success or failure, on a
//! blocking thread (Argon2id at 256 MiB), never on the UI thread. A
//! [`PackedKit`] is ciphertext.

use std::path::Path;

use coincube_ui::{
    component::{
        button, card,
        design::{self, Tone},
    },
    icon,
    locale::Text as CopyText,
    theme,
    widget::{CheckBox, Column, ColumnExt, Container, Element, Row},
};
use iced::{
    widget::{progress_bar, Id, Space, TextInput},
    Alignment, Length,
};
use zeroize::Zeroizing;

use super::launcher_chrome;
use crate::app::settings::{self, global::AccountTier, KitBadge};
use crate::app::view::shared::kit_badge;
use crate::app::view::RecoveryKitMessage;
use crate::chain::ChainId;
use crate::services::coincube::{CoincubeClient, CoincubeError, RECOVERY_KIT_SCHEME_AES_256_GCM};
use crate::services::recovery::{
    self, kit_file, KitCubeId, PackedKit, RecoveredWalletBlob, SeedBlob, MIN_PASSWORD_LEN,
};
use crate::services::unlock::creation_gate;

/// Where the user is inside the kit step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitStep {
    /// The step's first screen: what a kit is, and the way in.
    Intro,
    /// Pro and Estate, signed in: the Password Recovery Kit row, which leads
    /// to the password and, once the kit exists, to where it is kept.
    Save,
    /// Step 1 of 2: choose the recovery password.
    Password,
    /// Sealing the kit (and registering the Cube first on Pro and Estate).
    Packing,
    /// Pro and Estate, step 2 of 2: keep it on Connect, as a file, or both.
    Keep,
    /// Free or signed out, step 2 of 2: save the kit file.
    File,
    /// The kit is ready (created) or up to date (updated).
    Done,
}

/// Whether the step makes a new kit or updates one after a Vault was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitMode {
    /// Cube creation: "Create your Recovery Kit".
    Create,
    /// Vault creation: the kit after the Cube gained a Vault.
    /// `had_kit` is whether the Cube had any kit before: with one the step
    /// reads "Update your Recovery Kit", without one it uses the create
    /// wording. `had_password_kit` is whether it had a Password Recovery
    /// Kit, and `connect_had_kit` whether Connect held it: each relabels its
    /// button "Update". `had_file` is whether an older kit file is on
    /// record, the only case in which the old-file note is true.
    /// `unchecked` is a kit this device cannot judge until Connect's status
    /// loads: the step still says "update", but shows Not checked, not
    /// Partial, as the badge it starts from.
    Update {
        had_kit: bool,
        unchecked: bool,
        had_password_kit: bool,
        connect_had_kit: bool,
        had_file: bool,
    },
}

impl KitMode {
    /// The Vault creation's step, with or without an earlier kit.
    fn update(self) -> bool {
        matches!(self, Self::Update { .. })
    }

    /// The step updates a kit the Cube already has, so it says "update".
    fn updates_kit(self) -> bool {
        matches!(self, Self::Update { had_kit: true, .. })
    }

    /// The badge the Cube has before this step's kit is saved, when the
    /// step shows the change: Partial (a Vault no kit holds), No kit, or
    /// Not checked, as Settings would show it.
    pub(crate) fn badge_before(self) -> Option<KitBadge> {
        match self {
            Self::Create => None,
            Self::Update {
                unchecked: true, ..
            } => Some(KitBadge::NotChecked),
            Self::Update { had_kit: true, .. } => Some(KitBadge::PartialVaultNotCovered),
            Self::Update { had_kit: false, .. } => Some(KitBadge::NoKit),
        }
    }
}

/// The Connect copy's state in [`KitStep::Keep`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ConnectCopy {
    #[default]
    NotSaved,
    Saving,
    Saved,
    /// Connect could not be reached, or did not keep every part.
    Failed,
    /// Connect refused with `RECOVERY_KIT_LIMIT_REACHED`: every kit slot the
    /// plan has on this network is in use.
    SlotsFull,
    /// Connect refused with `PLAN_PRO_REQUIRED`: the plan keeps no kits on
    /// Connect (its limit is 0).
    PlanExcludes,
}

impl ConnectCopy {
    /// Connect refused this Cube's kit; only the file is left.
    pub(crate) fn refused(self) -> bool {
        matches!(self, Self::SlotsFull | Self::PlanExcludes)
    }
}

/// Why sealing the kit did not finish. Says nothing about the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackFailure {
    /// Sealing failed. A failed Connect registration is not a failure: the
    /// kit is sealed to the local id and kept as a file.
    Seal,
}

/// Why the Connect copy was not saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectRefusal {
    /// 403 `RECOVERY_KIT_LIMIT_REACHED`.
    SlotsFull,
    /// 403 `PLAN_PRO_REQUIRED`.
    PlanExcludes,
    /// Anything else: the network, the server, or a kit stored without a
    /// part it was sent.
    Unreachable,
}

/// A sealed kit and, when it was sealed for Connect, the account that
/// registered the Cube and the Cube's Connect id.
#[derive(Debug, Clone)]
pub struct Sealed {
    pub(crate) kit: PackedKit,
    pub(crate) registration: Option<(u32, u64)>,
    /// The flow offered Connect but registering the Cube failed, so the kit
    /// was sealed to the local id and only a file can be kept.
    pub(crate) connect_unreachable: bool,
}

/// What Connect answered for a saved copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectCopySaved {
    /// When, for which Connect Cube, and that the seed part is held.
    pub(crate) evidence: creation_gate::CreationRecoveryKit,
    pub(crate) has_descriptor: bool,
}

#[derive(Debug, Clone)]
pub enum KitFlowMessage {
    /// The Intro's primary button.
    Start,
    /// Back from Save (to Intro) or Keep (to Save).
    Back,
    /// "Set password…" (or "Update") on the Save step.
    SetPassword,
    /// "Choose where to keep it…" or "Save it another way…".
    ChooseWhereToKeep,
    /// Show or hide the recovery password.
    ToggleShowPassword,
    /// The seal finished. The first field is the flow generation it belongs to.
    Sealed(u64, Result<Sealed, PackFailure>),
    /// Save to Connect, or Try again.
    SaveToConnect,
    ConnectSaved(u64, Result<ConnectCopySaved, ConnectRefusal>),
    /// "Save kit file…" or "Save another copy…".
    SaveFile,
    /// `Ok(None)`: the dialog was cancelled. `Ok(Some(folder))`: saved there.
    FileSaved(u64, Result<Option<String>, ()>),
    /// Continue from Keep, File or Save.
    Continue,
    /// Done's button: Open Cube on a new Cube, Done on an update.
    OpenCube,
}

/// A kit file this flow saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KitFileSaved {
    /// Unix seconds.
    pub at: i64,
    /// The folder it was saved to, for "Saved to {folder}.".
    pub folder: String,
}

/// The kit flow's progress. Holds no secret: the password is with the host
/// until the seal takes it, and the packed kit is ciphertext.
#[derive(Debug, Default)]
pub struct KitFlow {
    /// Whether this flow offers Connect: Pro or Estate, signed in. Decided
    /// when the user starts, so the steps don't change under them.
    pub(crate) connect_plan: bool,
    /// The kit must hold the Vault descriptor beside the seed. Set by the
    /// update flow; a Connect copy or file without that part is refused.
    pub(crate) full: bool,
    pub(crate) show_password: bool,
    pub(crate) error: Option<PackFailure>,
    pub(crate) sealed: Option<Sealed>,
    pub(crate) file: Option<KitFileSaved>,
    pub(crate) file_error: bool,
    pub(crate) file_busy: bool,
    pub(crate) connect: ConnectCopy,
    /// Whether the saved Connect copy holds a descriptor part, as Connect
    /// answered it.
    pub(crate) connect_descriptor: bool,
    /// The account signed in when the seal registered the Cube. A Connect
    /// copy saved under it is recorded as that account's, even if the
    /// session changes afterwards.
    pub(crate) owner: Option<settings::ConnectOwner>,
    /// Results from an abandoned flow carry an older generation and are
    /// dropped.
    pub(crate) generation: u64,
}

/// What the host does after [`KitFlow::route`].
#[derive(Debug)]
pub(crate) enum KitRoute {
    /// Nothing, or nothing more.
    None,
    /// Go to this step.
    Go(KitStep),
    /// Scrub the password fields, then go to this step.
    Scrub(KitStep),
    /// The Intro's primary: the host decides where the flow starts.
    Start,
    /// Start the Connect copy ([`KitFlow::begin_connect_copy`]).
    SaveToConnect,
    /// Start the file save ([`KitFlow::begin_file_save`]).
    SaveFile,
    /// A Connect copy was saved: the host records it.
    ConnectSaved(ConnectCopySaved),
    /// A kit file was saved at this time (unix seconds): the host records
    /// it.
    FileSaved(i64),
    /// Done's button.
    Finish,
}

impl KitFlow {
    /// A flow for a kit that must hold the Vault descriptor beside the seed.
    pub(crate) fn full() -> Self {
        Self {
            full: true,
            ..Self::default()
        }
    }

    /// Forget everything but the generation and whether the kit is full.
    /// The generation moves on so that a result still in flight for the old
    /// flow is ignored.
    pub(crate) fn reset(&mut self) {
        let generation = self.generation.wrapping_add(1);
        let full = self.full;
        *self = Self {
            generation,
            full,
            ..Self::default()
        };
    }

    pub(crate) fn file_saved(&self) -> bool {
        self.file.is_some()
    }

    pub(crate) fn connect_saved(&self) -> bool {
        self.connect == ConnectCopy::Saved
    }

    pub(crate) fn any_saved(&self) -> bool {
        self.file_saved() || self.connect_saved()
    }

    /// Something is in flight that decides what this flow writes.
    pub(crate) fn busy(&self) -> bool {
        self.file_busy || self.connect == ConnectCopy::Saving
    }

    /// The Cube's Connect registration this flow sealed for, if any.
    pub(crate) fn registration(&self) -> Option<(u32, u64)> {
        self.sealed.as_ref().and_then(|sealed| sealed.registration)
    }

    /// Where Start leads once the host has set [`Self::connect_plan`].
    pub(crate) fn start_step(&self) -> KitStep {
        if self.connect_plan {
            KitStep::Save
        } else if self.sealed.is_some() {
            KitStep::File
        } else {
            KitStep::Password
        }
    }

    /// Where Cancel on the password leads.
    pub(crate) fn password_cancel_step(&self) -> KitStep {
        if self.connect_plan {
            KitStep::Save
        } else {
            KitStep::Intro
        }
    }

    /// The step's shared state machine. `step` is where the host is.
    pub(crate) fn route(&mut self, step: KitStep, msg: KitFlowMessage) -> KitRoute {
        match msg {
            KitFlowMessage::Start if step == KitStep::Intro => KitRoute::Start,
            KitFlowMessage::Back => match step {
                KitStep::Save => KitRoute::Go(KitStep::Intro),
                KitStep::Keep if !self.busy() => KitRoute::Go(KitStep::Save),
                _ => KitRoute::None,
            },
            KitFlowMessage::SetPassword if step == KitStep::Save && self.sealed.is_none() => {
                KitRoute::Scrub(KitStep::Password)
            }
            KitFlowMessage::ChooseWhereToKeep if step == KitStep::Save && self.sealed.is_some() => {
                KitRoute::Go(KitStep::Keep)
            }
            KitFlowMessage::ToggleShowPassword if step == KitStep::Password => {
                self.show_password = !self.show_password;
                KitRoute::None
            }
            KitFlowMessage::Sealed(generation, result) => {
                match self.sealed_result(step, generation, result) {
                    Some(next) => KitRoute::Go(next),
                    None => KitRoute::None,
                }
            }
            KitFlowMessage::SaveToConnect if step == KitStep::Keep => KitRoute::SaveToConnect,
            KitFlowMessage::ConnectSaved(generation, result) => {
                match self.connect_result(generation, result) {
                    Some(saved) => KitRoute::ConnectSaved(saved),
                    None => KitRoute::None,
                }
            }
            KitFlowMessage::SaveFile if matches!(step, KitStep::Keep | KitStep::File) => {
                KitRoute::SaveFile
            }
            KitFlowMessage::FileSaved(generation, result) => {
                match self.file_result(generation, result) {
                    Some(at) => KitRoute::FileSaved(at),
                    None => KitRoute::None,
                }
            }
            KitFlowMessage::Continue => {
                if self.busy() {
                    return KitRoute::None;
                }
                match step {
                    KitStep::Keep if self.any_saved() => KitRoute::Go(KitStep::Save),
                    KitStep::File | KitStep::Save if self.any_saved() => {
                        KitRoute::Go(KitStep::Done)
                    }
                    _ => KitRoute::None,
                }
            }
            KitFlowMessage::OpenCube if step == KitStep::Done => KitRoute::Finish,
            _ => KitRoute::None,
        }
    }

    /// The seal's result: on to Keep for a kit sealed for Connect, else to
    /// File, or back to the password on failure. `None` for a stale result.
    fn sealed_result(
        &mut self,
        step: KitStep,
        generation: u64,
        result: Result<Sealed, PackFailure>,
    ) -> Option<KitStep> {
        if generation != self.generation || step != KitStep::Packing {
            return None;
        }
        match result {
            Ok(sealed) => {
                let next = if sealed.registration.is_some() {
                    KitStep::Keep
                } else {
                    // Signed out mid-flow, or Connect unreachable: only a
                    // file can be kept.
                    self.connect_plan = false;
                    self.owner = None;
                    KitStep::File
                };
                self.sealed = Some(sealed);
                Some(next)
            }
            Err(failure) => {
                // The password is already gone; the user types it again.
                tracing::warn!("sealing the Recovery Kit failed: {:?}", failure);
                self.error = Some(failure);
                Some(KitStep::Password)
            }
        }
    }

    /// Start the Connect copy from the sealed kit's parts. `client` is the
    /// session to send it with, `None` when the account that registered the
    /// Cube is no longer signed in (the copy then fails, and the file is
    /// left). Returns the request to run, or `None` when nothing is sent.
    pub(crate) fn begin_connect_copy(
        &mut self,
        client: Option<CoincubeClient>,
    ) -> Option<impl std::future::Future<Output = Result<ConnectCopySaved, ConnectRefusal>>> {
        if self.busy()
            || matches!(
                self.connect,
                ConnectCopy::Saved | ConnectCopy::SlotsFull | ConnectCopy::PlanExcludes
            )
        {
            return None;
        }
        let sealed = self.sealed.as_ref()?;
        sealed.registration?;
        let parts = sealed.kit.connect_parts()?;
        // Both parts go in one upsert, from one seal. A full kit never sends
        // the seed alone over a copy that may hold the Vault, and no kit ever
        // sends a descriptor without the seed (`pack` always seals it).
        let descriptor = parts.encrypted_wallet_descriptor().map(str::to_string);
        if self.full && descriptor.is_none() {
            return None;
        }
        let Some(client) = client else {
            self.connect = ConnectCopy::Failed;
            return None;
        };
        let cube_id = parts.cube_id();
        let seed = parts.encrypted_cube_seed().to_string();
        let full = self.full;
        self.connect = ConnectCopy::Saving;
        Some(async move {
            let kit = client
                .put_recovery_kit(
                    cube_id,
                    Some(&seed),
                    descriptor.as_deref(),
                    RECOVERY_KIT_SCHEME_AES_256_GCM,
                )
                .await
                .map_err(|e| classify_refusal(&e))?;
            if kit.encrypted_cube_seed.is_empty() {
                // Accepted, but not holding the seed: not a backup.
                return Err(ConnectRefusal::Unreachable);
            }
            let has_descriptor = !kit.encrypted_wallet_descriptor.is_empty();
            if full && !has_descriptor {
                // Accepted, but without the Vault it was sent.
                return Err(ConnectRefusal::Unreachable);
            }
            Ok(ConnectCopySaved {
                evidence: creation_gate::CreationRecoveryKit {
                    at: chrono::Utc::now().timestamp(),
                    cube_id,
                    has_seed: true,
                },
                has_descriptor,
            })
        })
    }

    /// The Connect copy's result. Returns what was saved, for the host to
    /// record; `None` for a refusal, a failure or a stale result.
    fn connect_result(
        &mut self,
        generation: u64,
        result: Result<ConnectCopySaved, ConnectRefusal>,
    ) -> Option<ConnectCopySaved> {
        if generation != self.generation || self.connect != ConnectCopy::Saving {
            return None;
        }
        match result {
            Ok(saved) => {
                self.connect = ConnectCopy::Saved;
                self.connect_descriptor = saved.has_descriptor;
                Some(saved)
            }
            Err(ConnectRefusal::SlotsFull) => {
                self.connect = ConnectCopy::SlotsFull;
                None
            }
            Err(ConnectRefusal::PlanExcludes) => {
                self.connect = ConnectCopy::PlanExcludes;
                None
            }
            Err(ConnectRefusal::Unreachable) => {
                tracing::warn!("saving the Recovery Kit to Connect failed");
                self.connect = ConnectCopy::Failed;
                None
            }
        }
    }

    /// Start the file save: the save dialog, named `name`, then the safe
    /// write of the sealed kit's bytes. Returns the task to run, or `None`
    /// when nothing can be saved now.
    pub(crate) fn begin_file_save(
        &mut self,
        name: String,
    ) -> Option<impl std::future::Future<Output = Result<Option<String>, ()>>> {
        self.begin_file_save_with(name, write_kit_file)
    }

    pub(crate) fn begin_file_save_with(
        &mut self,
        name: String,
        write: fn(&Path, &[u8]) -> std::io::Result<()>,
    ) -> Option<impl std::future::Future<Output = Result<Option<String>, ()>>> {
        if self.busy() {
            return None;
        }
        let sealed = self.sealed.as_ref()?;
        if self.full && !sealed.kit.header().includes_wallet_descriptor {
            return None;
        }
        let bytes = match sealed.kit.to_file_bytes() {
            Ok(bytes) => bytes,
            Err(_) => {
                self.file_error = true;
                return None;
            }
        };
        self.file_busy = true;
        Some(async move {
            let Some(handle) = rfd::AsyncFileDialog::new()
                .set_file_name(name)
                .save_file()
                .await
            else {
                return Ok(None);
            };
            let path = handle.path().to_path_buf();
            let folder = folder_label(&path);
            tokio::task::spawn_blocking(move || write(&path, &bytes))
                .await
                .map_err(|_| ())?
                .map_err(|e| {
                    tracing::warn!("writing the Recovery Kit file failed: {}", e.kind());
                })?;
            Ok::<Option<String>, ()>(Some(folder))
        })
    }

    /// The file save's result. Returns when the file was saved, for the host
    /// to record; `None` when cancelled, failed or stale.
    fn file_result(&mut self, generation: u64, result: Result<Option<String>, ()>) -> Option<i64> {
        if generation != self.generation || !self.file_busy {
            return None;
        }
        self.file_busy = false;
        match result {
            Ok(Some(folder)) => {
                let at = chrono::Utc::now().timestamp();
                self.file_error = false;
                self.file = Some(KitFileSaved { at, folder });
                Some(at)
            }
            // Cancelled: the step stays as it was.
            Ok(None) => None,
            Err(()) => {
                self.file_error = true;
                None
            }
        }
    }
}

/// The id a kit is sealed to, owned so it can move into the sealing task.
#[derive(Debug, Clone)]
pub(crate) enum SealTo {
    Connect(u64),
    Local(String),
}

/// Seal `seed`, and `wallet` when given, under `password`, on a blocking
/// thread. `seed`, `wallet` and `password` are moved in and dropped when the
/// seal ends, whatever the result.
pub(crate) async fn seal(
    seed: SeedBlob,
    wallet: Option<RecoveredWalletBlob>,
    password: Zeroizing<String>,
    to: SealTo,
    created_at: chrono::DateTime<chrono::Utc>,
) -> Result<PackedKit, PackFailure> {
    tokio::task::spawn_blocking(move || {
        let id = match &to {
            SealTo::Connect(id) => KitCubeId::Connect(*id),
            SealTo::Local(id) => KitCubeId::Local(id),
        };
        // `seed`, `wallet` and `password` drop at the end of this closure.
        kit_file::pack(&seed, wallet.as_ref(), &password, id, created_at)
    })
    .await
    .map_err(|_| PackFailure::Seal)?
    .map_err(|_| PackFailure::Seal)
}

/// The password rule, the same as Settings › Cube › Backup & protection applies: 12 characters
/// or more and a zxcvbn reading of Strong or better, scored against the
/// account email and Cube name (`identity`, from [`recovery::identity_inputs`]).
pub(crate) fn password_strong_enough(password: &Zeroizing<String>, identity: &[String]) -> bool {
    let refs: Vec<&str> = identity.iter().map(String::as_str).collect();
    password.len() >= MIN_PASSWORD_LEN
        && recovery::score_password(password, &refs).0.is_acceptable()
}

/// Whether the password step's button may start the seal: a strong password,
/// confirmed, and written down.
pub(crate) fn password_ready(
    password: &Zeroizing<String>,
    confirm: &Zeroizing<String>,
    acknowledged: bool,
    identity: &[String],
) -> bool {
    password_strong_enough(password, identity)
        && password.as_str() == confirm.as_str()
        && acknowledged
}

/// How many Cubes' kits a plan keeps on Connect per network, from the plan's
/// published limits. Used only to word a refusal: Connect is what decides.
pub(crate) fn plan_kit_limit(tier: AccountTier) -> u32 {
    match tier {
        AccountTier::Free => 0,
        AccountTier::Pro => 3,
        AccountTier::Estate => 10,
    }
}

/// Whether a Connect refusal is the plan's: no free kit slot, or no kits on
/// Connect at all.
pub(crate) fn classify_refusal(error: &CoincubeError) -> ConnectRefusal {
    match error {
        CoincubeError::Unsuccessful(info) if info.status_code == 403 => {
            match info.code().as_deref() {
                Some("RECOVERY_KIT_LIMIT_REACHED") => ConnectRefusal::SlotsFull,
                Some("PLAN_PRO_REQUIRED") | Some("PLAN_ESTATE_REQUIRED") => {
                    ConnectRefusal::PlanExcludes
                }
                _ => ConnectRefusal::Unreachable,
            }
        }
        _ => ConnectRefusal::Unreachable,
    }
}

/// The kit file's name in the reader's language, from
/// [`kit_file::file_name`], whose sanitising of the Cube name it keeps: only
/// the words "Recovery Kit" are translated.
pub(crate) fn localized_file_name(cube_name: &str, date: chrono::NaiveDate) -> String {
    let english = kit_file::file_name(cube_name, date);
    let suffix = format!(
        " Recovery Kit {}.{}",
        date.format("%Y-%m-%d"),
        recovery::KIT_FILE_EXTENSION
    );
    match english.strip_suffix(&suffix) {
        Some(stem) => format!(
            "{stem} {} {}.{}",
            CopyText::KitFileNameLabel.get(),
            date.format("%Y-%m-%d"),
            recovery::KIT_FILE_EXTENSION
        ),
        None => english,
    }
}

/// Write `bytes` to `path` so that a failed or partial write never leaves a
/// file that looks like a kit: the bytes go to a temporary file beside it
/// (not named `.cubekit`, removed if anything fails), are synced, and only
/// then renamed over `path`. Replacing an existing file is the save dialog's
/// decision, which asks the user first.
pub(crate) fn write_kit_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::Builder::new()
        .prefix(".coincube-kit-")
        .suffix(".partial")
        .tempfile_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    // Make the rename itself durable. The file is already whole, so a
    // failure here is not reported as a failed save. What remains open if
    // it fails: on a filesystem that does not make a rename durable by
    // itself, a power loss before the directory entry reaches disk can
    // leave the folder without the new kit (or with the file it replaced).
    // That is not surfaced: the bytes are synced, the save dialog's file is
    // readable now, and there is nothing the user could do about it but save
    // again, which the same window would cover.
    #[cfg(unix)]
    let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    Ok(())
}

/// The folder a kit was saved to, as "Saved to {folder}." shows it: its last
/// two components, such as `USB Drive/COINCUBE`.
pub(crate) fn folder_label(path: &Path) -> String {
    let Some(parent) = path.parent() else {
        return String::new();
    };
    let parts: Vec<String> = parent
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    let start = parts.len().saturating_sub(2);
    if parts.is_empty() {
        parent.display().to_string()
    } else {
        parts[start..].join("/")
    }
}

// ── Views ────────────────────────────────────────────────────────────────

/// How a host's message type carries the step's messages.
pub(crate) trait KitHostMessage: Clone + 'static {
    /// The step's own messages.
    fn flow(msg: KitFlowMessage) -> Self;
    /// The password fields, Submit and Cancel, which share the Settings Kit
    /// flow's message type.
    fn password(msg: RecoveryKitMessage) -> Self;
    /// A button took keyboard focus.
    fn focus(id: Id) -> Self;
}

/// Everything the step's screens read.
pub(crate) struct KitView<'a> {
    pub(crate) password: &'a Zeroizing<String>,
    pub(crate) confirm: &'a Zeroizing<String>,
    pub(crate) acknowledged: bool,
    pub(crate) kit: &'a KitFlow,
    /// Pro or Estate and signed in now, for the Intro's button.
    pub(crate) connect_able: bool,
    pub(crate) passkey: bool,
    pub(crate) cube_name: &'a str,
    /// The signed-in Connect account's email, scored against with the Cube
    /// name so a password built from either is refused (CDSK-79 D7).
    pub(crate) email: Option<String>,
    pub(crate) chain: ChainId,
    pub(crate) tier: AccountTier,
    /// The host is writing what the step collected.
    pub(crate) saving: bool,
    pub(crate) mode: KitMode,
}

impl KitView<'_> {
    fn update(&self) -> bool {
        self.mode.update()
    }

    /// The badge the kit gets: Full when it holds the Vault descriptor, else
    /// Partial with no Vault yet.
    fn badge(&self) -> KitBadge {
        if self.kit.full {
            KitBadge::Full
        } else {
            KitBadge::PartialNoVault
        }
    }
}

pub(crate) const KIT_BACK_ID: &str = "tenshu.create:kit-back";
pub(crate) const KIT_CANCEL_ID: &str = "tenshu.create:kit-cancel";
pub(crate) const KIT_PRIMARY_ID: &str = "tenshu.create:kit-primary";
pub(crate) const KIT_PASSWORD_ID: &str = "tenshu.create:kit-password";
pub(crate) const KIT_CONFIRM_ID: &str = "tenshu.create:kit-confirm";
#[cfg(all(feature = "integration-tests", target_os = "macos"))]
pub(crate) const KIT_ACK_ID: &str = "tenshu.create:kit-ack";
const KIT_PASSWORD_ROW_ID: &str = "tenshu.create:kit-password-row";
const KIT_CONNECT_ID: &str = "tenshu.create:kit-connect";
pub(crate) const KIT_FILE_ID: &str = "tenshu.create:kit-file";
const KIT_AGAIN_ID: &str = "tenshu.create:kit-again";

fn flow<M: KitHostMessage>(msg: KitFlowMessage) -> M {
    M::flow(msg)
}

/// The crumb: the flow's name, then the step when it has one.
pub(crate) fn crumb<'a, M: 'a>(mode: KitMode, step: Option<CopyText>) -> Element<'a, M> {
    let name = if mode.update() {
        CopyText::VaultKitCrumb
    } else {
        CopyText::NewCubeKitCrumb
    };
    let text = match step {
        Some(step) => format!("{} · {}", name.get(), step.get()),
        None => name.get().to_string(),
    };
    design::caption(text).into()
}

/// A title, with its (i) when it has one.
pub(crate) fn title<'a, M: 'a>(text: CopyText, tip: Option<CopyText>) -> Element<'a, M> {
    let mut row = Row::new()
        .spacing(6)
        .align_y(Alignment::Center)
        .push(design::heading(text.get()));
    if let Some(tip) = tip {
        row = row.push(kit_badge::tip(tip.get()));
    }
    row.into()
}

pub(crate) fn body<'a, M: 'a>(text: impl Into<String>) -> Element<'a, M> {
    design::body(text.into())
        .style(theme::design::text::muted)
        .into()
}

pub(crate) fn toned<'a, M: 'a>(text: impl Into<String>, tone: Tone) -> Element<'a, M> {
    design::caption(text.into())
        .style(move |t| theme::design::text::tone(t, tone))
        .into()
}

fn status<'a, M: 'a>(text: CopyText) -> Element<'a, M> {
    status_line(text.get().to_string())
}

fn status_line<'a, M: 'a>(text: String) -> Element<'a, M> {
    design::status_badge(text, Tone::Good)
        .icon(icon::check_circle_icon())
        .into()
}

/// Why the Connect row can't save, when Connect refused: the plan's slots on
/// this network are all in use, or the plan keeps no kits on Connect. The
/// slot count is never shown as 0.
pub(crate) fn refusal_line(
    connect: ConnectCopy,
    tier: AccountTier,
    chain: ChainId,
) -> Option<String> {
    let limit = plan_kit_limit(tier);
    match connect {
        ConnectCopy::SlotsFull if limit > 0 => Some(
            CopyText::KitConnectSlotsFull
                .get()
                .replace("{limit}", &limit.to_string())
                .replace("{network}", launcher_chrome::network_name(chain)),
        ),
        ConnectCopy::SlotsFull | ConnectCopy::PlanExcludes => {
            Some(coincube_ui::locale::copy("Your plan doesn't include this").to_string())
        }
        _ => None,
    }
}

fn date_label(date: chrono::NaiveDate) -> String {
    let pattern = coincube_ui::locale::date_pattern("%-d %b %Y", &date);
    date.format(&pattern).to_string()
}

/// What the kit holds, its network and today's date.
fn kit_meta(full: bool, chain: ChainId) -> String {
    let today = chrono::Local::now().date_naive();
    if full {
        CopyText::KitMetaFull
    } else {
        CopyText::KitMetaSeedOnly
    }
    .get()
    .replace("{network}", launcher_chrome::network_name(chain))
    .replace("{date}", &date_label(today))
}

/// The badge, its (i) and what the kit holds: said once under the title. On
/// the Vault creation's step, before its kit is saved, it shows the change
/// from `before` (Partial, or No kit) to Full.
fn holds<'a, M: 'a>(badge: KitBadge, before: Option<KitBadge>, caption: String) -> Element<'a, M> {
    let mut row = Row::new().spacing(8).align_y(Alignment::Center);
    if let Some(before) = before {
        row = row.push(kit_badge::badge(before)).push(
            icon::arrow_right()
                .size(14)
                .style(theme::design::text::muted),
        );
    }
    row.push(kit_badge::badge(badge))
        .push(kit_badge::tip(CopyText::KitBadgeSettingsTip.get()))
        .push(design::caption(caption))
        .into()
}

/// The kit card: the file as it will be saved, what it holds, its badge.
/// A box by fill, drawn once the kit exists.
fn kit_card<'a, M: 'a>(view: &KitView<'a>) -> Element<'a, M> {
    let name = localized_file_name(view.cube_name, chrono::Local::now().date_naive());
    card::inset(
        Row::new()
            .spacing(12)
            .align_y(Alignment::Center)
            .push(icon::file_earmark_icon().size(20))
            .push(
                Column::new()
                    .spacing(2)
                    .width(Length::Fill)
                    .push(design::label(name))
                    .push(design::caption(kit_meta(view.kit.full, view.chain))),
            )
            .push(kit_badge::badge(view.badge())),
    )
    .width(Length::Fill)
    .into()
}

/// One row: label (with its (i)), description lines, and its control.
fn row<'a, M: 'a>(
    label: CopyText,
    tip: Option<CopyText>,
    lines: Vec<Element<'a, M>>,
    control: Element<'a, M>,
) -> Element<'a, M> {
    let mut head = Row::new()
        .spacing(6)
        .align_y(Alignment::Center)
        .push(design::label(label.get()));
    if let Some(tip) = tip {
        head = head.push(kit_badge::tip(tip.get()));
    }
    let text = lines
        .into_iter()
        .fold(Column::new().spacing(2).push(head), |c, line| c.push(line));
    card::inset(
        Row::new()
            .spacing(16)
            .align_y(Alignment::Center)
            .push(Container::new(text).width(Length::Fill))
            .push(control),
    )
    .width(Length::Fill)
    .into()
}

pub(crate) fn primary<'a, M: KitHostMessage>(
    id: &'static str,
    label: CopyText,
    on: Option<M>,
) -> Element<'a, M> {
    button::primary_action(id, None, label.get(), M::focus)
        .width(Length::Shrink)
        .on_press_maybe(on)
        .into()
}

pub(crate) fn secondary<'a, M: KitHostMessage>(
    id: &'static str,
    label: CopyText,
    on: Option<M>,
) -> Element<'a, M> {
    button::secondary_action(id, None, label.get(), M::focus)
        .width(Length::Shrink)
        .on_press_maybe(on)
        .into()
}

/// A row's button: the step's one primary when `lead`, else secondary.
fn action<'a, M: KitHostMessage>(
    id: &'static str,
    label: CopyText,
    lead: bool,
    on: Option<M>,
) -> Element<'a, M> {
    if lead {
        primary(id, label, on)
    } else {
        secondary(id, label, on)
    }
}

/// The footer: left control, then the right group (an optional caption and
/// the step's main button).
pub(crate) fn footer<'a, M: 'a>(
    left: Option<Element<'a, M>>,
    caption: Option<CopyText>,
    right: Option<Element<'a, M>>,
) -> Element<'a, M> {
    let mut row = Row::new().spacing(12).align_y(Alignment::Center);
    if let Some(left) = left {
        row = row.push(left);
    }
    row = row.push(Space::new().width(Length::Fill));
    if let Some(caption) = caption {
        row = row.push(design::caption(caption.get()));
    }
    if let Some(right) = right {
        row = row.push(right);
    }
    row.into()
}

/// A notice by fill, its first sentence in the bold title.
pub(crate) fn alert<'a, M: 'a>(text: &'static str, tone: Tone) -> Element<'a, M> {
    let (head, rest) = match text.split_once(". ") {
        Some((head, rest)) => (format!("{head}."), Some(rest)),
        None => (text.to_string(), None),
    };
    let mut column = Column::new()
        .spacing(2)
        .push(design::label(head).style(move |t| theme::design::text::tone(t, tone)));
    if let Some(rest) = rest {
        column = column.push(design::caption(rest));
    }
    card::inset(column).width(Length::Fill).into()
}

/// The step's screens after its Intro, which each host draws itself.
pub(crate) fn step_view<'a, M: KitHostMessage>(
    step: KitStep,
    view: &KitView<'a>,
) -> Option<Element<'a, M>> {
    Some(match step {
        KitStep::Intro => return None,
        KitStep::Save => save(view),
        KitStep::Password => password(view),
        KitStep::Packing => packing(view.mode),
        KitStep::Keep => keep(view),
        KitStep::File => file(view),
        KitStep::Done => done(view),
    })
}

/// The update's note once the new file is saved: the old file can go.
fn old_file_note<'a, M: 'a>(view: &KitView<'a>) -> Option<Element<'a, M>> {
    // Only true when an older kit file is on record.
    (matches!(view.mode, KitMode::Update { had_file: true, .. }) && view.kit.file_saved())
        .then(|| design::caption(CopyText::VaultKitOldFile.get()).into())
}

fn saved_password_kit_control<'a, M: KitHostMessage>(kit: &KitFlow) -> Element<'a, M> {
    let both = kit.connect_saved() && kit.file_saved();
    let saved = if both {
        CopyText::KitSavedBothWays
    } else if kit.connect_saved() {
        CopyText::KitSavedToConnect
    } else {
        CopyText::KitSavedAsFile
    };
    let mut control = Row::new()
        .spacing(12)
        .align_y(Alignment::Center)
        .push(status(saved));
    // Nothing else to offer once both are kept, or once the file is
    // kept and Connect refused this Cube.
    if !both && !(kit.file_saved() && kit.connect.refused()) {
        control = control.push(
            button::link(None, CopyText::KitSaveAnotherWay.get())
                .on_press(flow(KitFlowMessage::ChooseWhereToKeep)),
        );
    }
    control.into()
}

/// Pro and Estate: the Password Recovery Kit, before and after it is kept.
fn save<'a, M: KitHostMessage>(view: &KitView<'a>) -> Element<'a, M> {
    let kit = view.kit;
    let sealed = kit.sealed.is_some();
    let any = kit.any_saved();
    let had_password_kit = matches!(
        view.mode,
        KitMode::Update {
            had_password_kit: true,
            ..
        }
    );
    let update = view.mode.updates_kit();
    let (lines, control): (Vec<Element<'a, M>>, Element<'a, M>) = if any {
        (Vec::new(), saved_password_kit_control(kit))
    } else if sealed {
        (
            vec![design::caption(CopyText::KitPasswordSetNotSaved.get()).into()],
            primary(
                KIT_PASSWORD_ROW_ID,
                CopyText::KitChooseWhereToKeep,
                Some(flow(KitFlowMessage::ChooseWhereToKeep)),
            ),
        )
    } else {
        (
            // An update of a kit the Cube already has needs no description.
            if had_password_kit {
                Vec::new()
            } else {
                vec![design::caption(CopyText::KitPasswordDescription.get()).into()]
            },
            primary(
                KIT_PASSWORD_ROW_ID,
                if had_password_kit {
                    CopyText::KitUpdate
                } else {
                    CopyText::KitSetPassword
                },
                Some(flow(KitFlowMessage::SetPassword)),
            ),
        )
    };
    let (heading, lead) = if update {
        (CopyText::VaultKitTitle, CopyText::VaultKitSaveBody)
    } else {
        (CopyText::KitSaveTitle, CopyText::KitCantOpenKits)
    };
    let mut column = Column::new()
        .spacing(12)
        .push(crumb(view.mode, None))
        .push(title(heading, None))
        .push(body(lead.get()))
        .push(holds(
            view.badge(),
            view.mode.badge_before().filter(|_| !any),
            kit_meta(kit.full, view.chain),
        ))
        .push(row(
            CopyText::KitPassword,
            Some(CopyText::KitPasswordTip),
            lines,
            control,
        ));
    if let Some(note) = old_file_note(view) {
        column = column.push(note);
    }
    let need = if update {
        CopyText::VaultKitNeed
    } else {
        CopyText::KitSaveNeedAny
    };
    column
        .push(Space::new().height(12))
        .push(footer(
            Some(secondary(
                KIT_BACK_ID,
                CopyText::Back,
                Some(flow(KitFlowMessage::Back)),
            )),
            (!any).then_some(need),
            Some(action(
                KIT_PRIMARY_ID,
                CopyText::KitStepContinue,
                any,
                (any && !view.saving).then(|| flow(KitFlowMessage::Continue)),
            )),
        ))
        .into()
}

fn password_strength_caption<'a, M: KitHostMessage>(typed: bool, strong: bool) -> Row<'a, M> {
    let strength_word = if strong {
        CopyText::KitPwStrong
    } else {
        CopyText::KitPwWeakWord
    };
    let mut caps = Row::new()
        .spacing(12)
        .push(Container::new(design::caption(CopyText::KitPwHint.get())).width(Length::Fill));
    if typed {
        let line = CopyText::PasswordStrength
            .get()
            .replacen("{strength}", strength_word.get(), 1);
        caps = caps.push(if strong {
            design::caption(line).into()
        } else {
            toned(line, Tone::Bad)
        });
    }
    caps
}

fn password<'a, M: KitHostMessage>(view: &KitView<'a>) -> Element<'a, M> {
    let pw = view.password;
    let identity = recovery::identity_inputs(view.email.as_deref(), view.cube_name);
    let refs: Vec<&str> = identity.iter().map(String::as_str).collect();
    let (strength, _) = recovery::score_password(pw, &refs);
    let strong = password_strong_enough(pw, &identity);
    let typed = !pw.is_empty();
    let mismatch = !view.confirm.is_empty() && pw.as_str() != view.confirm.as_str();
    let ready = password_ready(pw, view.confirm, view.acknowledged, &identity);
    let show = view.kit.show_password;

    let input = TextInput::new("", pw.as_str())
        .id(KIT_PASSWORD_ID)
        .on_input(|value| M::password(RecoveryKitMessage::PasswordChanged(Zeroizing::new(value))))
        .secure(!show)
        .size(14)
        .padding([10, 12])
        .width(Length::Fill)
        .style(move |t, s| theme::design::control::field(t, s, 8.0, typed && !strong));
    let toggle = button::link(
        None,
        if show {
            CopyText::KitPwHide.get()
        } else {
            CopyText::KitPwShow.get()
        },
    )
    .on_press(flow(KitFlowMessage::ToggleShowPassword));
    let caps = password_strength_caption::<M>(typed, strong);
    let fields = Column::new()
        .spacing(6)
        .push(design::label(CopyText::RecoveryPassword.get()))
        .push(
            Row::new()
                .spacing(12)
                .align_y(Alignment::Center)
                .push(input)
                .push(toggle),
        )
        .push(
            progress_bar(0.0..=1.0, if typed { strength.fraction() } else { 0.0 })
                .girth(4)
                .style(move |t: &theme::Theme| {
                    let mut style = theme::progress_bar::primary(t);
                    let tone = if strong { Tone::Good } else { Tone::Bad };
                    style.bar = tone.color(t).into();
                    style
                }),
        )
        .push(caps)
        .push_maybe((typed && !strong).then(|| toned(CopyText::KitPwWeak.get(), Tone::Bad)));
    let confirm = TextInput::new("", view.confirm.as_str())
        .id(KIT_CONFIRM_ID)
        .on_input(|value| M::password(RecoveryKitMessage::ConfirmChanged(Zeroizing::new(value))))
        .secure(!show)
        .size(14)
        .padding([10, 12])
        .width(Length::Fill)
        .style(move |t, s| theme::design::control::field(t, s, 8.0, mismatch));
    let fields = fields
        .push(Space::new().height(6))
        .push(design::label(CopyText::ConfirmRecoveryPassword.get()))
        .push(confirm)
        .push_maybe(mismatch.then(|| toned(CopyText::PasswordsDonTMatch.get(), Tone::Bad)));

    let (heading, tip, detail, submit) = if view.mode.updates_kit() {
        (
            CopyText::VaultKitPwTitle,
            CopyText::VaultKitPwTitleTip,
            CopyText::VaultKitPwDetail,
            CopyText::VaultKitUpdate,
        )
    } else {
        (
            CopyText::ChooseARecoveryPassword,
            CopyText::KitPwTitleTip,
            CopyText::KitPwDetail,
            CopyText::KitPwCreate,
        )
    };
    let acknowledgement = CheckBox::new(view.acknowledged)
        .label(CopyText::IVeWrittenItDown.get())
        .on_toggle(|v| M::password(RecoveryKitMessage::AcknowledgeToggled(v)))
        .text_size(14)
        .size(18)
        .spacing(10)
        .style(theme::checkbox::primary);
    #[cfg(all(feature = "integration-tests", target_os = "macos"))]
    let acknowledgement =
        Container::new(acknowledgement).id(iced::advanced::widget::Id::new(KIT_ACK_ID));
    let mut column = Column::new()
        .spacing(12)
        .push(crumb(view.mode, Some(CopyText::KitStepOf1)))
        .push(title(heading, Some(tip)))
        .push(body(detail.get()))
        .push(fields)
        .push(acknowledgement);
    if let Some(error) = view.kit.error {
        column = column.push(alert(
            match error {
                PackFailure::Seal => CopyText::CouldnTCompleteRecoveryKitAction.get(),
            },
            Tone::Bad,
        ));
    }
    column
        .push(Space::new().height(12))
        .push(footer(
            Some(secondary(
                KIT_BACK_ID,
                CopyText::Cancel,
                Some(M::password(RecoveryKitMessage::Cancel)),
            )),
            None,
            Some(primary(
                KIT_PRIMARY_ID,
                submit,
                ready.then(|| M::password(RecoveryKitMessage::SubmitPassword)),
            )),
        ))
        .into()
}

/// A screen that waits: the turning Cube, a title and a line under it.
pub(crate) fn waiting<'a, M: 'a>(
    crumb_line: Element<'a, M>,
    heading: &'static str,
    detail: &'static str,
) -> Element<'a, M> {
    Column::new()
        .spacing(12)
        .width(Length::Fill)
        .push(crumb_line)
        .push(Space::new().height(48))
        .push(
            Column::new()
                .spacing(8)
                .width(Length::Fill)
                .align_x(Alignment::Center)
                .push(coincube_ui::component::design::turning_cube::turning_cube(
                    48.0,
                    coincube_ui::component::design::turning_cube::motion_reduced(),
                ))
                .push(design::heading(heading))
                .push(body(detail)),
        )
        .into()
}

fn packing<'a, M: 'a>(mode: KitMode) -> Element<'a, M> {
    let heading = if mode.updates_kit() {
        CopyText::VaultKitBusyTitle
    } else {
        CopyText::NewCubeKitBusyTitle
    };
    waiting(
        crumb(mode, None),
        heading.get(),
        CopyText::KitStepBusyBody.get(),
    )
}

/// Pro and Estate, step 2 of 2: Connect, a file, or both.
fn keep<'a, M: KitHostMessage>(view: &KitView<'a>) -> Element<'a, M> {
    let kit = view.kit;
    let any = kit.any_saved();
    let connect_open = !kit.connect.refused();
    // The one primary: Connect while it can be saved, else the file, and
    // nothing once either is kept (Continue takes it).
    let lead_connect = !any && connect_open;
    let lead_file = !any && !connect_open;
    let connect_label = match view.mode {
        KitMode::Update {
            connect_had_kit: true,
            ..
        } => CopyText::KitUpdate,
        _ => CopyText::KitOnConnectSave,
    };

    let mut connect_lines: Vec<Element<'a, M>> =
        vec![design::caption(CopyText::KitOnConnectDescription.get()).into()];
    match kit.connect {
        ConnectCopy::Failed => {
            connect_lines.push(toned(CopyText::KitConnectUnreachable.get(), Tone::Bad))
        }
        refused if refused.refused() => {
            if let Some(line) = refusal_line(refused, view.tier, view.chain) {
                connect_lines.push(design::caption(line).into());
            }
        }
        _ => {}
    }
    let connect_control = match kit.connect {
        ConnectCopy::Saved => status(CopyText::KitSavedToConnect),
        ConnectCopy::Failed => action(
            KIT_CONNECT_ID,
            CopyText::KitTryAgain,
            lead_connect,
            (!kit.busy()).then(|| flow(KitFlowMessage::SaveToConnect)),
        ),
        ConnectCopy::SlotsFull | ConnectCopy::PlanExcludes => {
            secondary(KIT_CONNECT_ID, connect_label, None)
        }
        ConnectCopy::Saving | ConnectCopy::NotSaved => action(
            KIT_CONNECT_ID,
            connect_label,
            lead_connect,
            (!kit.busy()).then(|| flow(KitFlowMessage::SaveToConnect)),
        ),
    };
    let connect_row = row(CopyText::KitOnConnect, None, connect_lines, connect_control);

    let file_row = file_row(view, lead_file);
    let rows = if connect_open {
        Column::new().spacing(8).push(connect_row).push(file_row)
    } else {
        Column::new().spacing(8).push(file_row).push(connect_row)
    };

    let mut column = Column::new()
        .spacing(12)
        .push(crumb(view.mode, Some(CopyText::KitStepOf2)))
        .push(title(
            CopyText::KitKeepTitle,
            Some(CopyText::KitKeepTitleTip),
        ))
        .push(body(CopyText::KitKeepBody.get()))
        .push(kit_card(view))
        .push(rows);
    if let Some(note) = old_file_note(view) {
        column = column.push(note);
    }
    column
        .push(Space::new().height(12))
        .push(footer(
            Some(secondary(
                KIT_BACK_ID,
                CopyText::Back,
                (!kit.busy()).then(|| flow(KitFlowMessage::Back)),
            )),
            (!any).then_some(CopyText::KitKeepNeedOne),
            Some(action(
                KIT_PRIMARY_ID,
                CopyText::KitStepContinue,
                any,
                (any && !kit.busy()).then(|| flow(KitFlowMessage::Continue)),
            )),
        ))
        .into()
}

fn file_row<'a, M: KitHostMessage>(view: &KitView<'a>, lead: bool) -> Element<'a, M> {
    let kit = view.kit;
    let mut lines: Vec<Element<'a, M>> = Vec::new();
    let control = match &kit.file {
        Some(saved) => {
            lines.push(
                design::caption(
                    CopyText::KitSavedTo
                        .get()
                        .replace("{folder}", &saved.folder),
                )
                .into(),
            );
            status(CopyText::KitSaved)
        }
        None => {
            lines.push(design::caption(CopyText::KitAsFileDescription.get()).into());
            if kit.file_error {
                lines.push(toned(CopyText::KitSaveError.get(), Tone::Bad));
            }
            action(
                KIT_FILE_ID,
                CopyText::KitSaveFile,
                lead,
                (!kit.busy()).then(|| flow(KitFlowMessage::SaveFile)),
            )
        }
    };
    row(CopyText::KitAsFile, None, lines, control)
}

/// Free or signed out, step 2 of 2: save the kit file.
fn file<'a, M: KitHostMessage>(view: &KitView<'a>) -> Element<'a, M> {
    let kit = view.kit;
    let mut column = Column::new()
        .spacing(12)
        .push(crumb(view.mode, Some(CopyText::KitStepOf2)))
        .push(title(
            CopyText::KitSaveTitle,
            Some(CopyText::KitSaveBodyTip),
        ))
        .push(body(CopyText::KitSaveBody.get()))
        .push(kit_card(view));
    if kit
        .sealed
        .as_ref()
        .is_some_and(|sealed| sealed.connect_unreachable)
    {
        // The flow offered Connect but couldn't register the Cube: say the
        // Connect copy wasn't made. The file needs no Connect.
        column = column.push(alert(CopyText::KitConnectUnreachable.get(), Tone::Warn));
    }
    let foot = match &kit.file {
        Some(saved) => {
            column = column.push(status_line(
                CopyText::KitSavedTo
                    .get()
                    .replace("{folder}", &saved.folder),
            ));
            if let Some(note) = old_file_note(view) {
                column = column.push(note);
            }
            footer(
                Some(secondary(
                    KIT_AGAIN_ID,
                    CopyText::KitSaveAnotherCopy,
                    (!kit.busy()).then(|| flow(KitFlowMessage::SaveFile)),
                )),
                None,
                Some(primary(
                    KIT_PRIMARY_ID,
                    CopyText::KitStepContinue,
                    (!kit.busy()).then(|| flow(KitFlowMessage::Continue)),
                )),
            )
        }
        None => {
            if kit.file_error {
                column = column.push(alert(CopyText::KitSaveError.get(), Tone::Bad));
            }
            footer(
                None,
                None,
                Some(primary(
                    KIT_FILE_ID,
                    CopyText::KitSaveFile,
                    (!kit.busy()).then(|| flow(KitFlowMessage::SaveFile)),
                )),
            )
        }
    };
    column.push(Space::new().height(12)).push(foot).into()
}

fn done<'a, M: KitHostMessage>(view: &KitView<'a>) -> Element<'a, M> {
    let kit = view.kit;
    let saved = if kit.connect_saved() && kit.file_saved() {
        CopyText::KitSavedBothWays
    } else if kit.connect_saved() {
        CopyText::KitSavedToConnect
    } else {
        CopyText::KitSavedAsFile
    };
    let heading = if view.mode.updates_kit() {
        CopyText::VaultKitDone
    } else {
        CopyText::NewCubeKitReady
    };
    let holds_text = if kit.full {
        CopyText::KitIncludesSeedAndDescriptor
    } else {
        CopyText::KitHoldsSeed
    };
    let finish = if view.update() {
        CopyText::Done
    } else {
        CopyText::OpenCube
    };
    Column::new()
        .spacing(12)
        .push(crumb(view.mode, None))
        .push(
            Row::new()
                .spacing(8)
                .align_y(Alignment::Center)
                .push(
                    icon::check_circle_icon()
                        .size(20)
                        .style(|t| theme::design::text::tone(t, Tone::Good)),
                )
                .push(design::heading(heading.get())),
        )
        .push(holds(view.badge(), None, holds_text.get().to_string()))
        .push(row(CopyText::KitPassword, None, Vec::new(), status(saved)))
        .push(Space::new().height(12))
        .push(footer(
            None,
            None,
            Some(primary(
                KIT_PRIMARY_ID,
                finish,
                (!view.saving).then(|| flow(KitFlowMessage::OpenCube)),
            )),
        ))
        .into()
}
