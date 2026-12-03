//! Cube creation's last step: "Create your Recovery Kit" (CDSK-33).
//!
//! The user chooses a recovery password once, the seed is sealed once
//! ([`kit_file::pack`]) and that one pack feeds both places a kit can be kept:
//! a `.cubekit` file, on every plan and with no Connect account, and, on Pro
//! and Estate while signed in, a copy on Connect.
//!
//! # Steps
//!
//! Signed out, or on Free: Intro → Password → Packing → File → Done. No
//! Connect call is made, and the kit is sealed to the Cube's local id.
//!
//! Pro or Estate, signed in: Intro → Save → Password → Packing → Keep → Save
//! → Done. Packing registers the Cube with Connect first, because a kit that
//! Connect is to hold must be sealed to the Cube's Connect id, and seals the
//! kit to that id. The file and the Connect copy are then written from the
//! same [`PackedKit`], so both always hold the same two encrypted parts.
//!
//! Nothing here writes the Cube. Done's "Open Cube" hands the collected
//! evidence to the same finalizers the rest of the creation step uses, and
//! the creation gate opens a Cube with a saved kit file signed out
//! ([`creation_gate::CreationRecoveryKitFile`]).
//!
//! # Secrets
//!
//! The recovery password lives in the `Zeroizing` fields on [`Home`] while it
//! is typed. Starting the pack moves it out of them into the sealing task,
//! which drops it when the seal ends, success or failure; cancelling scrubs
//! it. It is never stored, sent, logged or put in an error. The pack runs on
//! a blocking thread (Argon2id at 256 MiB), never on the UI thread.

use std::path::Path;

use coincube_ui::{
    component::{
        button, card,
        design::{self, Tone},
    },
    icon,
    locale::Text as CopyText,
    theme,
    widget::{CheckBox, Column, Container, Element, Row},
};
use iced::{
    widget::{progress_bar, Space, TextInput},
    Alignment, Length, Task,
};
use zeroize::Zeroizing;

use super::{
    create_journey_focus, launcher_chrome, CreationBackupStep, Home, Message, ViewMessage,
};
use crate::app::settings::{self, global::AccountTier, ConnectKitHolds, CubeSettings, KitBadge};
use crate::app::view::shared::kit_badge;
use crate::chain::ChainId;
use crate::services::coincube::{
    CoincubeError, RegisterCubeRequest, RECOVERY_KIT_SCHEME_AES_256_GCM,
};
use crate::services::recovery::{
    self, kit_file, KitCubeId, PackedKit, SeedBlob, SeedBlobCube, SeedBlobMnemonic, BLOB_VERSION,
    MIN_PASSWORD_LEN,
};
use crate::services::unlock::creation_gate;

/// Where the user is inside "Create your Recovery Kit".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitStep {
    /// "Create your Recovery Kit": what a kit is, and the way in.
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
    /// "Your Recovery Kit is ready", with Open Cube.
    Done,
}

/// The Connect copy's state in [`KitStep::Keep`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ConnectCopy {
    #[default]
    NotSaved,
    Saving,
    Saved,
    /// Connect could not be reached, or did not keep the seed.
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
    fn refused(self) -> bool {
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
    /// Anything else: the network, the server, or a kit stored without its
    /// seed part.
    Unreachable,
}

/// A sealed kit and, when it was sealed for Connect, the account that
/// registered the Cube and the Cube's Connect id.
#[derive(Debug, Clone)]
pub struct Sealed {
    kit: PackedKit,
    registration: Option<(u32, u64)>,
    /// The flow offered Connect but registering the Cube failed, so the kit
    /// was sealed to the local id and only a file can be kept.
    connect_unreachable: bool,
}

/// What Connect answered for a saved copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectCopySaved {
    evidence: creation_gate::CreationRecoveryKit,
    has_descriptor: bool,
}

#[derive(Debug, Clone)]
pub enum CreationKitMessage {
    /// The Intro's primary button.
    Start,
    /// Back from Save (to Intro) or Keep (to Save).
    Back,
    /// "Set password…" on the Save step.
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
    /// Open Cube from Done.
    OpenCube,
}

/// A kit file this creation saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KitFileSaved {
    /// Unix seconds.
    pub at: i64,
    /// The folder it was saved to, for "Saved to {folder}.".
    pub folder: String,
}

/// The kit flow's progress. Holds no secret: the password is on [`Home`]
/// until the seal takes it, and the packed kit is ciphertext.
#[derive(Debug, Default)]
pub struct CreationKit {
    /// Whether this flow offers Connect: Pro or Estate, signed in. Decided
    /// when the user starts, so the steps don't change under them.
    pub(super) connect_plan: bool,
    pub(super) show_password: bool,
    pub(super) error: Option<PackFailure>,
    pub(super) sealed: Option<Sealed>,
    pub(super) file: Option<KitFileSaved>,
    pub(super) file_error: bool,
    pub(super) file_busy: bool,
    pub(super) connect: ConnectCopy,
    /// Whether the saved Connect copy holds a descriptor part. Never at
    /// creation, but recorded as Connect answered it.
    pub(super) connect_descriptor: bool,
    /// The account signed in when the seal registered the Cube. A Connect
    /// copy saved under it is recorded as that account's, even if the
    /// session changes before Open Cube.
    pub(super) owner: Option<settings::ConnectOwner>,
    /// Results from an abandoned flow carry an older generation and are
    /// dropped.
    pub(super) generation: u64,
}

impl CreationKit {
    /// Forget everything but the generation, which moves on so that a
    /// result still in flight for the old flow is ignored.
    pub(super) fn reset(&mut self) {
        let generation = self.generation.wrapping_add(1);
        *self = Self {
            generation,
            ..Self::default()
        };
    }

    pub(super) fn file_saved(&self) -> bool {
        self.file.is_some()
    }

    fn connect_saved(&self) -> bool {
        self.connect == ConnectCopy::Saved
    }

    fn any_saved(&self) -> bool {
        self.file_saved() || self.connect_saved()
    }

    /// Something is in flight that decides what this creation writes.
    pub(super) fn busy(&self) -> bool {
        self.file_busy || self.connect == ConnectCopy::Saving
    }

    /// The Cube's Connect registration made by this flow, if any.
    pub(super) fn registration(&self) -> Option<(u32, u64)> {
        self.sealed.as_ref().and_then(|sealed| sealed.registration)
    }
}

/// What the kit flow writes onto the new Cube, taken when the Cube is
/// written. See [`Home::creation_kit_records`].
#[derive(Debug, Clone, Default)]
pub(super) struct CreationKitRecords {
    pub(super) file_at: Option<i64>,
    /// Whether the Connect copy holds the seed and a descriptor.
    pub(super) connect: Option<(bool, bool)>,
    pub(super) registered: bool,
    /// The owner to record when it is not the account signed in now: the
    /// account that registered the Cube and holds its Connect copy.
    pub(super) owner: Option<settings::ConnectOwner>,
}

impl CreationKitRecords {
    /// Write the records onto a Cube about to be inserted.
    ///
    /// The file goes in twice: the badge's record, which follows the last
    /// file saved, and the creation gate's, which is never cleared. The
    /// Connect copy is recorded as Settings records an upload: the presence
    /// flag and what Connect now holds (`recovery_kit_connect_holds`). A new
    /// Cube had nothing on Connect before, so what it holds is this copy.
    pub(super) fn apply(&self, cube: &mut CubeSettings) {
        if let Some(at) = self.file_at {
            cube.record_recovery_kit_file(at, None);
            cube.creation_recovery_kit_file = Some(creation_gate::CreationRecoveryKitFile {
                at,
                // `pack` always seals the seed part.
                has_seed: true,
            });
        }
        if let Some((seed, descriptor)) = self.connect {
            cube.recovery_kit_password_backed_up = true;
            cube.recovery_kit_connect_holds = Some(ConnectKitHolds::from_copies(
                seed || descriptor,
                seed,
                seed && descriptor,
            ));
        }
        if self.registered {
            cube.remote_synced = true;
            cube.connect_registered = true;
        }
        if let Some(owner) = &self.owner {
            cube.connect_owner = Some(owner.clone());
        }
    }
}

/// The password rule, the same as Settings › Backup applies: 12 characters
/// or more and a zxcvbn reading of Strong or better.
pub(super) fn password_strong_enough(password: &Zeroizing<String>) -> bool {
    password.len() >= MIN_PASSWORD_LEN && recovery::score_password(password, &[]).0.is_acceptable()
}

/// How many Cubes' kits a plan keeps on Connect per network, from the plan's
/// published limits. Used only to word a refusal: Connect is what decides.
fn plan_kit_limit(tier: AccountTier) -> u32 {
    match tier {
        AccountTier::Free => 0,
        AccountTier::Pro => 3,
        AccountTier::Estate => 10,
    }
}

/// Whether a Connect refusal is the plan's: no free kit slot, or no kits on
/// Connect at all.
fn classify_refusal(error: &CoincubeError) -> ConnectRefusal {
    match error {
        CoincubeError::Unsuccessful(info) if info.status_code == 403 => {
            match info.code().as_deref() {
                Some("RECOVERY_KIT_LIMIT_REACHED") => ConnectRefusal::SlotsFull,
                Some("PLAN_PRO_REQUIRED") => ConnectRefusal::PlanExcludes,
                _ => ConnectRefusal::Unreachable,
            }
        }
        _ => ConnectRefusal::Unreachable,
    }
}

/// The kit file's name in the reader's language, from
/// [`kit_file::file_name`], whose sanitising of the Cube name it keeps: only
/// the words "Recovery Kit" are translated.
pub(super) fn localized_file_name(cube_name: &str, date: chrono::NaiveDate) -> String {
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
pub(super) fn write_kit_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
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
fn folder_label(path: &Path) -> String {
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

impl Home {
    /// Whether the kit flow offers Connect now: Pro or Estate, signed in.
    pub(super) fn kit_connect_able(&self) -> bool {
        matches!(self.account_tier, AccountTier::Pro | AccountTier::Estate)
            && self.connect_account.authenticated_client().is_some()
            && self.connect_account_id().is_some()
    }

    fn kit_step(&self) -> Option<KitStep> {
        match self.state {
            super::State::CreationBackup(CreationBackupStep::Kit(step)) => Some(step),
            _ => None,
        }
    }

    fn set_kit_step(&mut self, step: KitStep) {
        self.state = super::State::CreationBackup(CreationBackupStep::Kit(step));
    }

    /// Enter "Create your Recovery Kit" from the backup hub.
    pub(super) fn request_creation_kit(&mut self) -> Task<Message> {
        if !matches!(
            self.state,
            super::State::CreationBackup(
                CreationBackupStep::Choice | CreationBackupStep::Bypass { .. }
            )
        ) || self.creation_kit.any_saved()
        {
            return Task::none();
        }
        self.scrub_creation_kit();
        self.set_kit_step(KitStep::Intro);
        Task::none()
    }

    /// The step's own messages.
    pub(super) fn update_creation_kit_flow(&mut self, msg: CreationKitMessage) -> Task<Message> {
        let Some(step) = self.kit_step() else {
            return Task::none();
        };
        match msg {
            CreationKitMessage::Start if step == KitStep::Intro => {
                self.creation_kit.connect_plan = self.kit_connect_able();
                self.set_kit_step(if self.creation_kit.connect_plan {
                    KitStep::Save
                } else if self.creation_kit.sealed.is_some() {
                    KitStep::File
                } else {
                    KitStep::Password
                });
                Task::none()
            }
            CreationKitMessage::Back => {
                match step {
                    KitStep::Save => self.set_kit_step(KitStep::Intro),
                    KitStep::Keep if !self.creation_kit.busy() => self.set_kit_step(KitStep::Save),
                    _ => {}
                }
                Task::none()
            }
            CreationKitMessage::SetPassword
                if step == KitStep::Save && self.creation_kit.sealed.is_none() =>
            {
                self.scrub_creation_kit();
                self.set_kit_step(KitStep::Password);
                Task::none()
            }
            CreationKitMessage::ChooseWhereToKeep
                if step == KitStep::Save && self.creation_kit.sealed.is_some() =>
            {
                self.set_kit_step(KitStep::Keep);
                Task::none()
            }
            CreationKitMessage::ToggleShowPassword if step == KitStep::Password => {
                self.creation_kit.show_password = !self.creation_kit.show_password;
                Task::none()
            }
            CreationKitMessage::Sealed(generation, result) => {
                self.kit_sealed(generation, result);
                Task::none()
            }
            CreationKitMessage::SaveToConnect if step == KitStep::Keep => {
                self.save_kit_to_connect()
            }
            CreationKitMessage::ConnectSaved(generation, result) => {
                self.kit_connect_saved(generation, result);
                Task::none()
            }
            CreationKitMessage::SaveFile if matches!(step, KitStep::Keep | KitStep::File) => {
                self.save_kit_file()
            }
            CreationKitMessage::FileSaved(generation, result) => {
                self.kit_file_saved(generation, result);
                Task::none()
            }
            CreationKitMessage::Continue => {
                if self.creation_kit.busy() {
                    return Task::none();
                }
                match step {
                    KitStep::Keep if self.creation_kit.any_saved() => {
                        self.set_kit_step(KitStep::Save)
                    }
                    KitStep::File | KitStep::Save if self.creation_kit.any_saved() => {
                        self.set_kit_step(KitStep::Done)
                    }
                    _ => {}
                }
                Task::none()
            }
            CreationKitMessage::OpenCube if step == KitStep::Done => self.finish_creation_backup(),
            _ => Task::none(),
        }
    }

    /// Cancel on the password step: back to where it was opened from, with
    /// the password scrubbed.
    pub(super) fn cancel_kit_password(&mut self) {
        self.scrub_creation_kit();
        self.set_kit_step(if self.creation_kit.connect_plan {
            KitStep::Save
        } else {
            KitStep::Intro
        });
    }

    /// "Create Recovery Kit": check the password, move it into the sealing
    /// task and seal the kit off the UI thread.
    pub(super) fn start_kit_seal(&mut self) -> Task<Message> {
        if self.kit_step() != Some(KitStep::Password) || self.creation_kit.sealed.is_some() {
            return Task::none();
        }
        // The same rule the button applies; the message has other ways in.
        if !password_strong_enough(&self.creation_kit_password)
            || self.creation_kit_password.as_str() != self.creation_kit_confirm.as_str()
            || !self.creation_kit_acknowledged
        {
            return Task::none();
        }
        let Some(words) = self.creation_backup_words.clone() else {
            return self.lose_creation_seed();
        };
        // Signed out since the step started: no Connect copy this time.
        let connect = if self.creation_kit.connect_plan {
            match (
                self.connect_account.authenticated_client(),
                self.connect_account_id(),
            ) {
                (Some(client), Some(account)) => Some((client, account)),
                _ => {
                    self.creation_kit.connect_plan = false;
                    None
                }
            }
        } else {
            None
        };
        // Out of the fields and into the task, which drops it when the seal
        // ends. The confirmation and acknowledgement go with it.
        let password = std::mem::replace(
            &mut self.creation_kit_password,
            Zeroizing::new(String::new()),
        );
        self.scrub_creation_kit();

        let cube_id = *self.pending_cube_id.get_or_insert_with(uuid::Uuid::new_v4);
        let cube_name = self.create_cube_name.value.trim().to_string();
        let api_network = settings::network_to_api_string(self.network);
        let created_at = chrono::Utc::now();
        let generation = self.creation_kit.generation;
        self.creation_kit.error = None;
        self.creation_kit.owner = connect.as_ref().and_then(|_| self.connect_owner());
        self.set_kit_step(KitStep::Packing);

        Task::perform(
            async move {
                let cube_uuid = cube_id.to_string();
                // A kit Connect is to hold is sealed to the Cube's Connect id,
                // which exists once the Cube is registered.
                let offered_connect = connect.is_some();
                let registration = match connect {
                    Some((client, account)) => {
                        let request = RegisterCubeRequest {
                            uuid: cube_uuid.clone(),
                            name: cube_name.clone(),
                            network: api_network.clone(),
                            has_vault: None,
                            spark_stable_balance: None,
                            mark_variation: None,
                            mark_style: None,
                        };
                        let id = match client.register_cube(request).await {
                            Ok(resp) => Some(resp.id),
                            // Not idempotent: a retry finds the record an
                            // earlier attempt made.
                            Err(_) => client.list_cubes().await.ok().and_then(|cubes| {
                                cubes
                                    .into_iter()
                                    .find(|c| c.uuid == cube_uuid)
                                    .map(|c| c.id)
                            }),
                        };
                        // No Connect is needed to make and keep a kit file:
                        // a failed registration seals to the local id.
                        id.map(|id| (account, id))
                    }
                    None => None,
                };
                let connect_unreachable = offered_connect && registration.is_none();
                let seed = SeedBlob {
                    version: BLOB_VERSION,
                    cube: SeedBlobCube {
                        uuid: cube_uuid.clone(),
                        name: cube_name,
                        network: api_network,
                        created_at: created_at.to_rfc3339(),
                        lightning_address: None,
                    },
                    mnemonic: SeedBlobMnemonic {
                        phrase: words.join(" "),
                        language: "en".to_string(),
                    },
                };
                drop(words);
                let kit = tokio::task::spawn_blocking(move || {
                    let id = match registration {
                        Some((_, id)) => KitCubeId::Connect(id),
                        None => KitCubeId::Local(&cube_uuid),
                    };
                    // `seed` and `password` drop at the end of this closure,
                    // whatever the result.
                    kit_file::pack(&seed, None, &password, id, created_at)
                })
                .await
                .map_err(|_| PackFailure::Seal)?
                .map_err(|_| PackFailure::Seal)?;
                Ok::<Sealed, PackFailure>(Sealed {
                    kit,
                    registration,
                    connect_unreachable,
                })
            },
            move |result| {
                Message::View(ViewMessage::CreationKitFlow(CreationKitMessage::Sealed(
                    generation, result,
                )))
            },
        )
    }

    fn kit_sealed(&mut self, generation: u64, result: Result<Sealed, PackFailure>) {
        if generation != self.creation_kit.generation || self.kit_step() != Some(KitStep::Packing) {
            return;
        }
        match result {
            Ok(sealed) => {
                let next = if sealed.registration.is_some() {
                    KitStep::Keep
                } else {
                    // Signed out mid-flow, or Connect unreachable: only a
                    // file can be kept.
                    self.creation_kit.connect_plan = false;
                    self.creation_kit.owner = None;
                    KitStep::File
                };
                self.creation_kit.sealed = Some(sealed);
                self.set_kit_step(next);
            }
            Err(failure) => {
                // The password is already gone; the user types it again.
                tracing::warn!(
                    "sealing the Recovery Kit during creation failed: {:?}",
                    failure
                );
                self.creation_kit.error = Some(failure);
                self.set_kit_step(KitStep::Password);
            }
        }
    }

    fn save_kit_to_connect(&mut self) -> Task<Message> {
        if self.creation_kit.busy()
            || matches!(
                self.creation_kit.connect,
                ConnectCopy::Saved | ConnectCopy::SlotsFull | ConnectCopy::PlanExcludes
            )
        {
            return Task::none();
        }
        let Some(sealed) = self.creation_kit.sealed.as_ref() else {
            return Task::none();
        };
        let (Some((account, _)), Some(parts)) = (sealed.registration, sealed.kit.connect_parts())
        else {
            return Task::none();
        };
        let client = match self.connect_account.authenticated_client() {
            Some(client) if self.connect_account_id() == Some(account) => client,
            _ => {
                self.creation_kit.connect = ConnectCopy::Failed;
                return Task::none();
            }
        };
        let cube_id = parts.cube_id();
        let seed = parts.encrypted_cube_seed().to_string();
        let descriptor = parts.encrypted_wallet_descriptor().map(str::to_string);
        let generation = self.creation_kit.generation;
        self.creation_kit.connect = ConnectCopy::Saving;
        Task::perform(
            async move {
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
                Ok::<ConnectCopySaved, ConnectRefusal>(ConnectCopySaved {
                    evidence: creation_gate::CreationRecoveryKit {
                        at: chrono::Utc::now().timestamp(),
                        cube_id,
                        has_seed: true,
                    },
                    has_descriptor: !kit.encrypted_wallet_descriptor.is_empty(),
                })
            },
            move |result| {
                Message::View(ViewMessage::CreationKitFlow(
                    CreationKitMessage::ConnectSaved(generation, result),
                ))
            },
        )
    }

    fn kit_connect_saved(
        &mut self,
        generation: u64,
        result: Result<ConnectCopySaved, ConnectRefusal>,
    ) {
        if generation != self.creation_kit.generation
            || self.creation_kit.connect != ConnectCopy::Saving
        {
            return;
        }
        match result {
            Ok(saved) => {
                let account = self
                    .creation_kit
                    .registration()
                    .map(|(account, _)| account)
                    .unwrap_or_default();
                self.creation_kit.connect = ConnectCopy::Saved;
                self.creation_kit.connect_descriptor = saved.has_descriptor;
                self.creation_kit_evidence = Some((account, saved.evidence));
            }
            Err(ConnectRefusal::SlotsFull) => {
                self.creation_kit.connect = ConnectCopy::SlotsFull;
            }
            Err(ConnectRefusal::PlanExcludes) => {
                self.creation_kit.connect = ConnectCopy::PlanExcludes;
            }
            Err(ConnectRefusal::Unreachable) => {
                tracing::warn!("saving the Recovery Kit to Connect during creation failed");
                self.creation_kit.connect = ConnectCopy::Failed;
            }
        }
    }

    fn save_kit_file(&mut self) -> Task<Message> {
        if self.creation_kit.busy() {
            return Task::none();
        }
        let Some(sealed) = self.creation_kit.sealed.as_ref() else {
            return Task::none();
        };
        let bytes = match sealed.kit.to_file_bytes() {
            Ok(bytes) => bytes,
            Err(_) => {
                self.creation_kit.file_error = true;
                return Task::none();
            }
        };
        let name = localized_file_name(
            self.create_cube_name.value.trim(),
            chrono::Local::now().date_naive(),
        );
        let generation = self.creation_kit.generation;
        self.creation_kit.file_busy = true;
        Task::perform(
            async move {
                let Some(handle) = rfd::AsyncFileDialog::new()
                    .set_file_name(name)
                    .save_file()
                    .await
                else {
                    return Ok(None);
                };
                let path = handle.path().to_path_buf();
                let folder = folder_label(&path);
                tokio::task::spawn_blocking(move || write_kit_file(&path, &bytes))
                    .await
                    .map_err(|_| ())?
                    .map_err(|e| {
                        tracing::warn!("writing the Recovery Kit file failed: {}", e.kind());
                    })?;
                Ok::<Option<String>, ()>(Some(folder))
            },
            move |result| {
                Message::View(ViewMessage::CreationKitFlow(CreationKitMessage::FileSaved(
                    generation, result,
                )))
            },
        )
    }

    fn kit_file_saved(&mut self, generation: u64, result: Result<Option<String>, ()>) {
        if generation != self.creation_kit.generation || !self.creation_kit.file_busy {
            return;
        }
        self.creation_kit.file_busy = false;
        match result {
            Ok(Some(folder)) => {
                self.creation_kit.file_error = false;
                self.creation_kit.file = Some(KitFileSaved {
                    at: chrono::Utc::now().timestamp(),
                    folder,
                });
            }
            // Cancelled: the step stays as it was.
            Ok(None) => {}
            Err(()) => self.creation_kit.file_error = true,
        }
    }

    /// What the kit flow writes onto the Cube.
    ///
    /// A Connect copy is recorded with the registration and the account that
    /// made both, whoever is signed in now: those records are true of the
    /// server. A registration with no Connect copy is recorded only while
    /// the registering account is still signed in; otherwise the Cube is
    /// written as unregistered (the file is its kit) and Connect's catch-up
    /// sync treats it like any Cube made signed out.
    pub(super) fn creation_kit_records(&self) -> CreationKitRecords {
        let kit = &self.creation_kit;
        let connect_saved = kit.connect_saved();
        let same_account = kit
            .registration()
            .is_some_and(|(account, _)| self.connect_account_id() == Some(account));
        CreationKitRecords {
            file_at: kit.file.as_ref().map(|file| file.at),
            connect: connect_saved.then_some((true, kit.connect_descriptor)),
            registered: kit.registration().is_some() && (connect_saved || same_account),
            owner: if connect_saved {
                kit.owner.clone()
            } else {
                None
            },
        }
    }

    /// Everything the kit screens read.
    pub(super) fn creation_kit_view(&self) -> CreationKitView<'_> {
        CreationKitView {
            password: &self.creation_kit_password,
            confirm: &self.creation_kit_confirm,
            acknowledged: self.creation_kit_acknowledged,
            kit: &self.creation_kit,
            connect_able: self.kit_connect_able(),
            passkey: self.creating_passkey_cube(),
            cube_name: self.create_cube_name.value.trim(),
            chain: self.network,
            tier: self.account_tier,
            saving: self.creating_cube,
        }
    }
}

/// A snapshot of what the kit screens show.
pub(super) struct CreationKitView<'a> {
    password: &'a Zeroizing<String>,
    confirm: &'a Zeroizing<String>,
    acknowledged: bool,
    kit: &'a CreationKit,
    /// Pro or Estate and signed in now, for the Intro's button.
    connect_able: bool,
    passkey: bool,
    cube_name: &'a str,
    chain: ChainId,
    tier: AccountTier,
    /// The Cube is being written.
    saving: bool,
}

const KIT_BACK_ID: &str = "tenshu.create:kit-back";
const KIT_CANCEL_ID: &str = "tenshu.create:kit-cancel";
const KIT_PRIMARY_ID: &str = "tenshu.create:kit-primary";
const KIT_PASSWORD_ROW_ID: &str = "tenshu.create:kit-password-row";
const KIT_CONNECT_ID: &str = "tenshu.create:kit-connect";
const KIT_FILE_ID: &str = "tenshu.create:kit-file";
const KIT_AGAIN_ID: &str = "tenshu.create:kit-again";

fn flow(msg: CreationKitMessage) -> ViewMessage {
    ViewMessage::CreationKitFlow(msg)
}

fn crumb<'a>(step: Option<CopyText>) -> Element<'a, ViewMessage> {
    let text = match step {
        Some(step) => format!("{} · {}", CopyText::NewCubeKitCrumb.get(), step.get()),
        None => CopyText::NewCubeKitCrumb.get().to_string(),
    };
    design::caption(text).into()
}

/// A title, with its (i) when it has one.
fn title<'a>(text: CopyText, tip: Option<CopyText>) -> Element<'a, ViewMessage> {
    let mut row = Row::new()
        .spacing(6)
        .align_y(Alignment::Center)
        .push(design::heading(text.get()));
    if let Some(tip) = tip {
        row = row.push(kit_badge::tip(tip.get()));
    }
    row.into()
}

fn body<'a>(text: impl Into<String>) -> Element<'a, ViewMessage> {
    design::body(text.into())
        .style(theme::design::text::muted)
        .into()
}

fn toned<'a>(text: impl Into<String>, tone: Tone) -> Element<'a, ViewMessage> {
    design::caption(text.into())
        .style(move |t| theme::design::text::tone(t, tone))
        .into()
}

fn status<'a>(text: CopyText) -> Element<'a, ViewMessage> {
    status_line(text.get().to_string())
}

fn status_line<'a>(text: String) -> Element<'a, ViewMessage> {
    design::status_badge(text, Tone::Good)
        .icon(icon::check_circle_icon())
        .into()
}

/// Why the Connect row can't save, when Connect refused: the plan's slots on
/// this network are all in use, or the plan keeps no kits on Connect. The
/// slot count is never shown as 0.
fn refusal_line(connect: ConnectCopy, tier: AccountTier, chain: ChainId) -> Option<String> {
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

fn kit_meta(chain: ChainId) -> String {
    let today = chrono::Local::now().date_naive();
    CopyText::KitMetaSeedOnly
        .get()
        .replace("{network}", launcher_chrome::network_name(chain))
        .replace("{date}", &date_label(today))
}

/// The badge, its (i) and what the kit holds: said once under the title.
fn holds<'a>(caption: String) -> Element<'a, ViewMessage> {
    Row::new()
        .spacing(8)
        .align_y(Alignment::Center)
        .push(kit_badge::badge(KitBadge::PartialNoVault))
        .push(kit_badge::tip(CopyText::KitBadgeSettingsTip.get()))
        .push(design::caption(caption))
        .into()
}

/// The kit card: the file as it will be saved, what it holds, its badge.
/// A box by fill, drawn once the kit exists.
fn kit_card<'a>(view: &CreationKitView<'a>) -> Element<'a, ViewMessage> {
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
                    .push(design::caption(kit_meta(view.chain))),
            )
            .push(kit_badge::badge(KitBadge::PartialNoVault)),
    )
    .width(Length::Fill)
    .into()
}

/// One row: label (with its (i)), description lines, and its control.
fn row<'a>(
    label: CopyText,
    tip: Option<CopyText>,
    lines: Vec<Element<'a, ViewMessage>>,
    control: Element<'a, ViewMessage>,
) -> Element<'a, ViewMessage> {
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

fn primary<'a>(
    id: &'static str,
    label: CopyText,
    on: Option<ViewMessage>,
) -> Element<'a, ViewMessage> {
    button::primary_action(id, None, label.get(), create_journey_focus)
        .width(Length::Shrink)
        .on_press_maybe(on)
        .into()
}

fn secondary<'a>(
    id: &'static str,
    label: CopyText,
    on: Option<ViewMessage>,
) -> Element<'a, ViewMessage> {
    button::secondary_action(id, None, label.get(), create_journey_focus)
        .width(Length::Shrink)
        .on_press_maybe(on)
        .into()
}

/// A row's button: the step's one primary when `lead`, else secondary.
fn action<'a>(
    id: &'static str,
    label: CopyText,
    lead: bool,
    on: Option<ViewMessage>,
) -> Element<'a, ViewMessage> {
    if lead {
        primary(id, label, on)
    } else {
        secondary(id, label, on)
    }
}

/// The footer: left control, then the right group (an optional caption and
/// the step's main button).
fn footer<'a>(
    left: Option<Element<'a, ViewMessage>>,
    caption: Option<CopyText>,
    right: Option<Element<'a, ViewMessage>>,
) -> Element<'a, ViewMessage> {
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
fn alert<'a>(text: &'static str, tone: Tone) -> Element<'a, ViewMessage> {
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

/// The screen for `step`.
pub(super) fn creation_kit_view<'a>(
    step: KitStep,
    view: CreationKitView<'a>,
) -> Element<'a, ViewMessage> {
    let content = match step {
        KitStep::Intro => intro(&view),
        KitStep::Save => save(&view),
        KitStep::Password => password(&view),
        KitStep::Packing => packing(),
        KitStep::Keep => keep(&view),
        KitStep::File => file(&view),
        KitStep::Done => done(&view),
    };
    Container::new(content)
        .width(Length::Fill)
        .max_width(640)
        .into()
}

fn intro<'a>(view: &CreationKitView<'a>) -> Element<'a, ViewMessage> {
    let mut column = Column::new()
        .spacing(12)
        .push(crumb(None))
        .push(title(
            CopyText::NewCubeKitTitle,
            Some(CopyText::NewCubeKitTitleTip),
        ))
        .push(body(CopyText::NewCubeKitBody.get()));
    if !view.connect_able {
        column = column.push(body(CopyText::NewCubeKitFree.get()));
        if view.passkey {
            column = column.push(body(CopyText::NewCubeKitPasskeyFree.get()));
        }
    }
    // Leaving creation here discards the new Cube, so the button says so,
    // as the backup hub's did. No way past this step without a kit.
    let left = secondary(
        KIT_CANCEL_ID,
        CopyText::Cancel,
        Some(ViewMessage::CancelCreationBackup),
    );
    let start = if view.connect_able {
        CopyText::KitStepContinue
    } else {
        CopyText::ChooseAPassword
    };
    column
        .push(Space::new().height(12))
        .push(footer(
            Some(left),
            None,
            Some(primary(
                KIT_PRIMARY_ID,
                start,
                Some(flow(CreationKitMessage::Start)),
            )),
        ))
        .into()
}

/// Pro and Estate: the Password Recovery Kit, before and after it is kept.
fn save<'a>(view: &CreationKitView<'a>) -> Element<'a, ViewMessage> {
    let kit = view.kit;
    let sealed = kit.sealed.is_some();
    let any = kit.any_saved();
    let (lines, control): (Vec<Element<'a, ViewMessage>>, Element<'a, ViewMessage>) = if any {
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
                    .on_press(flow(CreationKitMessage::ChooseWhereToKeep)),
            );
        }
        (Vec::new(), control.into())
    } else if sealed {
        (
            vec![design::caption(CopyText::KitPasswordSetNotSaved.get()).into()],
            primary(
                KIT_PASSWORD_ROW_ID,
                CopyText::KitChooseWhereToKeep,
                Some(flow(CreationKitMessage::ChooseWhereToKeep)),
            ),
        )
    } else {
        (
            vec![design::caption(CopyText::KitPasswordDescription.get()).into()],
            primary(
                KIT_PASSWORD_ROW_ID,
                CopyText::KitSetPassword,
                Some(flow(CreationKitMessage::SetPassword)),
            ),
        )
    };
    Column::new()
        .spacing(12)
        .push(crumb(None))
        .push(title(CopyText::KitSaveTitle, None))
        .push(body(CopyText::KitCantOpenKits.get()))
        .push(holds(kit_meta(view.chain)))
        .push(row(
            CopyText::KitPassword,
            Some(CopyText::KitPasswordTip),
            lines,
            control,
        ))
        .push(Space::new().height(12))
        .push(footer(
            Some(secondary(
                KIT_BACK_ID,
                CopyText::Back,
                Some(flow(CreationKitMessage::Back)),
            )),
            (!any).then_some(CopyText::KitSaveNeedAny),
            Some(action(
                KIT_PRIMARY_ID,
                CopyText::KitStepContinue,
                any,
                (any && !view.saving).then(|| flow(CreationKitMessage::Continue)),
            )),
        ))
        .into()
}

fn password<'a>(view: &CreationKitView<'a>) -> Element<'a, ViewMessage> {
    let pw = view.password;
    let (strength, _) = recovery::score_password(pw, &[]);
    let strong = password_strong_enough(pw);
    let typed = !pw.is_empty();
    let mismatch = !view.confirm.is_empty() && pw.as_str() != view.confirm.as_str();
    let ready = strong && !mismatch && pw.as_str() == view.confirm.as_str() && view.acknowledged;
    let show = view.kit.show_password;

    let input = TextInput::new("", pw.as_str())
        .on_input(|value| {
            ViewMessage::CreationKit(crate::app::view::RecoveryKitMessage::PasswordChanged(
                Zeroizing::new(value),
            ))
        })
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
    .on_press(flow(CreationKitMessage::ToggleShowPassword));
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
    let mut fields = Column::new()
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
        .push(caps);
    if typed && !strong {
        fields = fields.push(toned(CopyText::KitPwWeak.get(), Tone::Bad));
    }
    let confirm = TextInput::new("", view.confirm.as_str())
        .on_input(|value| {
            ViewMessage::CreationKit(crate::app::view::RecoveryKitMessage::ConfirmChanged(
                Zeroizing::new(value),
            ))
        })
        .secure(!show)
        .size(14)
        .padding([10, 12])
        .width(Length::Fill)
        .style(move |t, s| theme::design::control::field(t, s, 8.0, mismatch));
    fields = fields
        .push(Space::new().height(6))
        .push(design::label(CopyText::ConfirmRecoveryPassword.get()))
        .push(confirm);
    if mismatch {
        fields = fields.push(toned(CopyText::PasswordsDonTMatch.get(), Tone::Bad));
    }

    let mut column = Column::new()
        .spacing(12)
        .push(crumb(Some(CopyText::KitStepOf1)))
        .push(title(
            CopyText::ChooseARecoveryPassword,
            Some(CopyText::KitPwTitleTip),
        ))
        .push(body(CopyText::KitPwDetail.get()))
        .push(fields)
        .push(
            CheckBox::new(view.acknowledged)
                .label(CopyText::IVeWrittenItDown.get())
                .on_toggle(|v| {
                    ViewMessage::CreationKit(
                        crate::app::view::RecoveryKitMessage::AcknowledgeToggled(v),
                    )
                })
                .text_size(14)
                .size(18)
                .spacing(10)
                .style(theme::checkbox::primary),
        );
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
                Some(ViewMessage::CreationKit(
                    crate::app::view::RecoveryKitMessage::Cancel,
                )),
            )),
            None,
            Some(primary(
                KIT_PRIMARY_ID,
                CopyText::KitPwCreate,
                ready.then(|| {
                    ViewMessage::CreationKit(crate::app::view::RecoveryKitMessage::SubmitPassword)
                }),
            )),
        ))
        .into()
}

fn packing<'a>() -> Element<'a, ViewMessage> {
    Column::new()
        .spacing(12)
        .width(Length::Fill)
        .push(crumb(None))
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
                .push(design::heading(CopyText::NewCubeKitBusyTitle.get()))
                .push(body(CopyText::KitStepBusyBody.get())),
        )
        .into()
}

/// Pro and Estate, step 2 of 2: Connect, a file, or both.
fn keep<'a>(view: &CreationKitView<'a>) -> Element<'a, ViewMessage> {
    let kit = view.kit;
    let any = kit.any_saved();
    let connect_open = !kit.connect.refused();
    // The one primary: Connect while it can be saved, else the file, and
    // nothing once either is kept (Continue takes it).
    let lead_connect = !any && connect_open;
    let lead_file = !any && !connect_open;

    let mut connect_lines: Vec<Element<'a, ViewMessage>> =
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
            (!kit.busy()).then(|| flow(CreationKitMessage::SaveToConnect)),
        ),
        ConnectCopy::SlotsFull | ConnectCopy::PlanExcludes => {
            secondary(KIT_CONNECT_ID, CopyText::KitOnConnectSave, None)
        }
        ConnectCopy::Saving | ConnectCopy::NotSaved => action(
            KIT_CONNECT_ID,
            CopyText::KitOnConnectSave,
            lead_connect,
            (!kit.busy()).then(|| flow(CreationKitMessage::SaveToConnect)),
        ),
    };
    let connect_row = row(CopyText::KitOnConnect, None, connect_lines, connect_control);

    let file_row = file_row(view, lead_file);
    let rows = if connect_open {
        Column::new().spacing(8).push(connect_row).push(file_row)
    } else {
        Column::new().spacing(8).push(file_row).push(connect_row)
    };

    Column::new()
        .spacing(12)
        .push(crumb(Some(CopyText::KitStepOf2)))
        .push(title(
            CopyText::KitKeepTitle,
            Some(CopyText::KitKeepTitleTip),
        ))
        .push(body(CopyText::KitKeepBody.get()))
        .push(kit_card(view))
        .push(rows)
        .push(Space::new().height(12))
        .push(footer(
            Some(secondary(
                KIT_BACK_ID,
                CopyText::Back,
                (!kit.busy()).then(|| flow(CreationKitMessage::Back)),
            )),
            (!any).then_some(CopyText::KitKeepNeedOne),
            Some(action(
                KIT_PRIMARY_ID,
                CopyText::KitStepContinue,
                any,
                (any && !kit.busy()).then(|| flow(CreationKitMessage::Continue)),
            )),
        ))
        .into()
}

fn file_row<'a>(view: &CreationKitView<'a>, lead: bool) -> Element<'a, ViewMessage> {
    let kit = view.kit;
    let mut lines: Vec<Element<'a, ViewMessage>> = Vec::new();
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
                (!kit.busy()).then(|| flow(CreationKitMessage::SaveFile)),
            )
        }
    };
    row(CopyText::KitAsFile, None, lines, control)
}

/// Free or signed out, step 2 of 2: save the kit file.
fn file<'a>(view: &CreationKitView<'a>) -> Element<'a, ViewMessage> {
    let kit = view.kit;
    let mut column = Column::new()
        .spacing(12)
        .push(crumb(Some(CopyText::KitStepOf2)))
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
            footer(
                Some(secondary(
                    KIT_AGAIN_ID,
                    CopyText::KitSaveAnotherCopy,
                    (!kit.busy()).then(|| flow(CreationKitMessage::SaveFile)),
                )),
                None,
                Some(primary(
                    KIT_PRIMARY_ID,
                    CopyText::KitStepContinue,
                    (!kit.busy()).then(|| flow(CreationKitMessage::Continue)),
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
                    (!kit.busy()).then(|| flow(CreationKitMessage::SaveFile)),
                )),
            )
        }
    };
    column.push(Space::new().height(12)).push(foot).into()
}

fn done<'a>(view: &CreationKitView<'a>) -> Element<'a, ViewMessage> {
    let kit = view.kit;
    let saved = if kit.connect_saved() && kit.file_saved() {
        CopyText::KitSavedBothWays
    } else if kit.connect_saved() {
        CopyText::KitSavedToConnect
    } else {
        CopyText::KitSavedAsFile
    };
    Column::new()
        .spacing(12)
        .push(crumb(None))
        .push(
            Row::new()
                .spacing(8)
                .align_y(Alignment::Center)
                .push(
                    icon::check_circle_icon()
                        .size(20)
                        .style(|t| theme::design::text::tone(t, Tone::Good)),
                )
                .push(design::heading(CopyText::NewCubeKitReady.get())),
        )
        .push(holds(CopyText::KitHoldsSeed.get().to_string()))
        .push(row(CopyText::KitPassword, None, Vec::new(), status(saved)))
        .push(Space::new().height(12))
        .push(footer(
            None,
            None,
            Some(primary(
                KIT_PRIMARY_ID,
                CopyText::OpenCube,
                (!view.saving).then(|| flow(CreationKitMessage::OpenCube)),
            )),
        ))
        .into()
}

/// Drives the step for tests elsewhere in the Launcher.
#[cfg(test)]
pub(super) mod test_support {
    use std::sync::OnceLock;

    use coincube_core::miniscript::bitcoin::Network;

    use super::*;

    pub(super) const STRONG: &str = "maple orbit canyon lantern 27";

    /// One real seal per Cube id kind, shared by the tests that inject it.
    pub(in crate::home) fn packed(connect_id: Option<u64>) -> PackedKit {
        static LOCAL: OnceLock<PackedKit> = OnceLock::new();
        static CONNECT: OnceLock<PackedKit> = OnceLock::new();
        let make = || {
            let words: Vec<String> =
                coincube_core::signer::MasterSigner::generate(Network::Bitcoin)
                    .unwrap()
                    .words()
                    .iter()
                    .map(|w| w.to_string())
                    .collect();
            let seed = SeedBlob {
                version: BLOB_VERSION,
                cube: SeedBlobCube {
                    uuid: "00000000-0000-4000-8000-000000000001".to_string(),
                    name: "Family Cube".to_string(),
                    network: "mainnet".to_string(),
                    created_at: chrono::Utc::now().to_rfc3339(),
                    lightning_address: None,
                },
                mnemonic: SeedBlobMnemonic {
                    phrase: words.join(" "),
                    language: "en".to_string(),
                },
            };
            let id = match connect_id {
                Some(id) => KitCubeId::Connect(id),
                None => KitCubeId::Local("00000000-0000-4000-8000-000000000001"),
            };
            kit_file::pack(
                &seed,
                None,
                &Zeroizing::new(STRONG.to_string()),
                id,
                chrono::Utc::now(),
            )
            .unwrap()
        };
        match connect_id {
            Some(_) => CONNECT.get_or_init(make).clone(),
            None => LOCAL.get_or_init(make).clone(),
        }
    }

    fn send(home: &mut Home, msg: CreationKitMessage) {
        drop(home.update(Message::View(ViewMessage::CreationKitFlow(msg))));
    }

    /// From the kit step's Intro, or the backup hub, to a Connect copy in
    /// flight for `cube_id`, registered by `account`, as a Pro user. The
    /// network calls are not made: the seal's result is injected.
    pub(in crate::home) fn start_connect_copy(home: &mut Home, account: u32, cube_id: u64) {
        if matches!(
            home.state,
            super::super::State::CreationBackup(
                CreationBackupStep::Choice | CreationBackupStep::Bypass { .. }
            )
        ) {
            drop(home.update(Message::View(ViewMessage::CreationKitRequested)));
        }
        home.account_tier = AccountTier::Pro;
        send(home, CreationKitMessage::Start);
        send(home, CreationKitMessage::SetPassword);
        home.creation_kit_password = Zeroizing::new(STRONG.to_string());
        home.creation_kit_confirm = Zeroizing::new(STRONG.to_string());
        home.creation_kit_acknowledged = true;
        drop(home.start_kit_seal());
        let generation = home.creation_kit.generation;
        send(
            home,
            CreationKitMessage::Sealed(
                generation,
                Ok(Sealed {
                    kit: packed(Some(42)),
                    registration: Some((account, cube_id)),
                    connect_unreachable: false,
                }),
            ),
        );
        assert!(
            matches!(
                home.state,
                super::super::State::CreationBackup(CreationBackupStep::Kit(KitStep::Keep))
            ),
            "expected Keep, got {:?}",
            home.state
        );
        send(home, CreationKitMessage::SaveToConnect);
        assert_eq!(home.creation_kit.connect, ConnectCopy::Saving);
    }

    /// The Connect copy in flight lands with `result`; on success the step
    /// goes on to Done.
    pub(in crate::home) fn finish_connect_copy(
        home: &mut Home,
        cube_id: u64,
        result: Result<(), ConnectRefusal>,
    ) {
        let generation = home.creation_kit.generation;
        send(
            home,
            CreationKitMessage::ConnectSaved(
                generation,
                result.map(|()| ConnectCopySaved {
                    evidence: creation_gate::CreationRecoveryKit {
                        at: 1_700_000_000,
                        cube_id,
                        has_seed: true,
                    },
                    has_descriptor: false,
                }),
            ),
        );
        if home.creation_kit.connect == ConnectCopy::Saved {
            send(home, CreationKitMessage::Continue);
            send(home, CreationKitMessage::Continue);
        }
    }

    /// Both halves: a Connect copy saved for `cube_id`, ending on Done.
    pub(in crate::home) fn save_on_connect(home: &mut Home, account: u32, cube_id: u64) {
        start_connect_copy(home, account, cube_id);
        finish_connect_copy(home, cube_id, Ok(()));
    }
}

#[cfg(test)]
mod tests {
    use coincube_core::miniscript::bitcoin::Network;
    use coincube_ui::locale::{render_in, Language};

    use super::super::{State, ViewMessage};
    use super::test_support::{packed, STRONG};
    use super::*;
    use crate::app::state::connect::ConnectFlowStep;
    use crate::app::view::shared::landing::capture;
    use crate::app::view::RecoveryKitMessage;
    use crate::dir::CoincubeDirectory;
    use crate::services::coincube::User;

    fn tmp_datadir(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "coincube-creation-kit-{}-{}-{}",
            tag,
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Run a task to completion and collect what it emitted.
    fn drain(task: Task<Message>) -> Vec<Message> {
        use iced_runtime::futures::futures::StreamExt;
        let Some(stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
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

    fn fake_prf(seed: u8) -> Zeroizing<[u8; 32]> {
        Zeroizing::new([seed; 32])
    }

    /// A passkey Cube on the kit step, signed out: no keystore needed to
    /// write it, so the whole flow runs on any machine.
    fn passkey_home(dir: &Path, signed_in: Option<AccountTier>) -> Home {
        let mut home = Home::new(
            CoincubeDirectory::new(dir.to_path_buf()),
            Some(Network::Bitcoin),
        )
        .0;
        home.state = State::Cubes {
            cubes: Vec::new(),
            create_cube: true,
            source: ChainId::Bitcoin,
        };
        if let Some(tier) = signed_in {
            home.connect_account.step = ConnectFlowStep::Dashboard;
            home.connect_account.user = Some(User {
                id: 7,
                email: "founder@example.com".to_string(),
                email_verified: Some(true),
                display_name: None,
            });
            home.account_tier = tier;
        }
        home.passkey_mode = true;
        home.create_cube_name.value = "Family Cube".to_string();
        home.create_cube_name.valid = true;
        let _ = drain(home.passkey_registration_succeeded("cred".to_string(), &fake_prf(9)));
        assert_eq!(
            step(&home),
            KitStep::Intro,
            "creation opens on the kit step"
        );
        home
    }

    fn step(home: &Home) -> KitStep {
        match &home.state {
            State::CreationBackup(CreationBackupStep::Kit(step)) => *step,
            other => panic!("expected the kit step, got {:?}", other),
        }
    }

    fn kit(home: &mut Home, msg: CreationKitMessage) -> Task<Message> {
        home.update(Message::View(ViewMessage::CreationKitFlow(msg)))
    }

    fn type_password(home: &mut Home, password: &str, confirm: &str, ack: bool) {
        let pw = |m| Message::View(ViewMessage::CreationKit(m));
        let _ = home.update(pw(RecoveryKitMessage::PasswordChanged(Zeroizing::new(
            password.to_string(),
        ))));
        let _ = home.update(pw(RecoveryKitMessage::ConfirmChanged(Zeroizing::new(
            confirm.to_string(),
        ))));
        let _ = home.update(pw(RecoveryKitMessage::AcknowledgeToggled(ack)));
    }

    fn submit(home: &mut Home) -> Task<Message> {
        home.update(Message::View(ViewMessage::CreationKit(
            RecoveryKitMessage::SubmitPassword,
        )))
    }

    /// Pro, signed in: through Save and the password to Keep, with the kit
    /// sealed for Connect id 42 by account 7.
    fn reach_keep(home: &mut Home) {
        let _ = kit(home, CreationKitMessage::Start);
        assert_eq!(step(home), KitStep::Save, "Pro leads with the save step");
        let _ = kit(home, CreationKitMessage::SetPassword);
        assert_eq!(step(home), KitStep::Password);
        type_password(home, STRONG, STRONG, true);
        // Not drained: it would register with a real Connect.
        let _ = submit(home);
        assert_eq!(step(home), KitStep::Packing);
        assert!(
            home.creation_kit_password.is_empty(),
            "the seal took the password"
        );
        let generation = home.creation_kit.generation;
        let _ = kit(
            home,
            CreationKitMessage::Sealed(
                generation,
                Ok(Sealed {
                    kit: packed(Some(42)),
                    registration: Some((7, 42)),
                    connect_unreachable: false,
                }),
            ),
        );
        assert_eq!(step(home), KitStep::Keep);
    }

    fn connect_saved(home: &mut Home, result: Result<ConnectCopySaved, ConnectRefusal>) {
        let generation = home.creation_kit.generation;
        let _ = kit(home, CreationKitMessage::ConnectSaved(generation, result));
    }

    fn file_saved(home: &mut Home, result: Result<Option<String>, ()>) {
        let generation = home.creation_kit.generation;
        let _ = kit(home, CreationKitMessage::FileSaved(generation, result));
    }

    fn connect_ok() -> Result<ConnectCopySaved, ConnectRefusal> {
        Ok(ConnectCopySaved {
            evidence: creation_gate::CreationRecoveryKit {
                at: 1_700_000_000,
                cube_id: 42,
                has_seed: true,
            },
            has_descriptor: false,
        })
    }

    /// Open Cube from Done and return the Cube the write produced.
    fn open_cube(home: &mut Home) -> CubeSettings {
        assert_eq!(step(home), KitStep::Done);
        let out = drain(kit(home, CreationKitMessage::OpenCube));
        let [Message::CubeCreated(Ok(cube))] = out.as_slice() else {
            panic!("expected one successful CubeCreated, got {:?}", out);
        };
        cube.clone()
    }

    /// Free and signed out: password, seal, save the file, open. No Connect
    /// call, the kit is sealed to the local id, and the Cube passes the
    /// creation gate with nothing but the file.
    #[test]
    fn a_signed_out_cube_opens_once_its_kit_file_is_saved() {
        let dir = tmp_datadir("file");
        let mut home = passkey_home(&dir, None);
        let _ = kit(&mut home, CreationKitMessage::Start);
        assert_eq!(
            step(&home),
            KitStep::Password,
            "Free goes straight to the password"
        );
        type_password(&mut home, STRONG, STRONG, true);

        // The real seal, off the UI thread.
        for msg in drain(submit(&mut home)) {
            let _ = home.update(msg);
        }
        assert_eq!(step(&home), KitStep::File);
        assert!(home.creation_kit_password.is_empty() && home.creation_kit_confirm.is_empty());
        let sealed = home.creation_kit.sealed.as_ref().expect("sealed");
        assert!(sealed.registration.is_none(), "no Connect call signed out");
        assert!(
            sealed.kit.connect_parts().is_none(),
            "sealed to the local id"
        );
        assert_eq!(
            sealed.kit.header().cube_id,
            home.pending_cube_id.unwrap().to_string()
        );

        // Nothing saved: Continue does nothing and nothing is recorded.
        let _ = kit(&mut home, CreationKitMessage::Continue);
        assert_eq!(step(&home), KitStep::File);
        let _ = kit(&mut home, CreationKitMessage::SaveFile);
        assert!(home.creation_kit.file_busy);
        file_saved(&mut home, Ok(Some("USB Drive/COINCUBE".to_string())));
        assert_eq!(
            home.creation_kit.file.as_ref().map(|f| f.folder.as_str()),
            Some("USB Drive/COINCUBE")
        );
        let _ = kit(&mut home, CreationKitMessage::Continue);

        let cube = open_cube(&mut home);
        assert!(cube.creation_recovery_kit_file.is_some());
        assert!(
            cube.recovery_kit_file.is_some(),
            "the badge reads it at once"
        );
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialNoVault);
        assert!(cube.creation_recovery_kit.is_none());
        assert!(!cube.is_connect_registered());
        assert!(cube.creation_backup_bypass.is_none() && !cube.backed_up);
        assert_eq!(
            creation_gate::evaluate_for_cube(&cube, None),
            creation_gate::CreationGate::Satisfied
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Pro, signed in: one seal serves Connect and the file, and the Cube
    /// records both as the upload path and the badge expect.
    #[test]
    fn a_connect_copy_then_a_file_are_both_recorded() {
        let dir = tmp_datadir("both");
        let mut home = passkey_home(&dir, Some(AccountTier::Pro));
        reach_keep(&mut home);

        let _ = kit(&mut home, CreationKitMessage::SaveToConnect);
        assert_eq!(home.creation_kit.connect, ConnectCopy::Saving);
        // Nothing else moves while it is in flight.
        let _ = kit(&mut home, CreationKitMessage::SaveFile);
        assert!(!home.creation_kit.file_busy);
        connect_saved(&mut home, connect_ok());
        assert_eq!(home.creation_kit.connect, ConnectCopy::Saved);

        let _ = kit(&mut home, CreationKitMessage::Continue);
        assert_eq!(step(&home), KitStep::Save);
        let _ = kit(&mut home, CreationKitMessage::ChooseWhereToKeep);
        assert_eq!(step(&home), KitStep::Keep);
        let _ = kit(&mut home, CreationKitMessage::SaveFile);
        file_saved(&mut home, Ok(Some("Backups".to_string())));
        let _ = kit(&mut home, CreationKitMessage::Continue);
        let _ = kit(&mut home, CreationKitMessage::Continue);

        let cube = open_cube(&mut home);
        assert_eq!(
            cube.creation_recovery_kit.as_ref().map(|k| k.cube_id),
            Some(42)
        );
        assert!(cube.recovery_kit_password_backed_up);
        assert_eq!(cube.recovery_kit_connect_holds, Some(ConnectKitHolds::Seed));
        assert!(cube.is_connect_registered());
        assert!(cube.recovery_kit_file.is_some() && cube.creation_recovery_kit_file.is_some());
        assert_eq!(
            creation_gate::evaluate_for_cube(&cube, None),
            creation_gate::CreationGate::Satisfied
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Pro, signed in, Connect skipped: the file alone finishes, and the
    /// registration the seal made is recorded so it is not made twice.
    #[test]
    fn skipping_connect_keeps_the_file_and_the_registration() {
        let dir = tmp_datadir("skip");
        let mut home = passkey_home(&dir, Some(AccountTier::Estate));
        reach_keep(&mut home);
        let _ = kit(&mut home, CreationKitMessage::SaveFile);
        file_saved(&mut home, Ok(Some("Backups".to_string())));
        let _ = kit(&mut home, CreationKitMessage::Continue);
        assert_eq!(step(&home), KitStep::Save);
        let _ = kit(&mut home, CreationKitMessage::Continue);
        let cube = open_cube(&mut home);
        assert!(cube.creation_recovery_kit.is_none());
        assert!(!cube.recovery_kit_password_backed_up);
        assert_eq!(cube.recovery_kit_connect_holds, None);
        assert!(cube.is_connect_registered());
        assert!(cube.creation_recovery_kit_file.is_some());
        assert_eq!(
            creation_gate::evaluate_for_cube(&cube, None),
            creation_gate::CreationGate::Satisfied
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// No free kit slot: the step shows the plan's limit, Connect is not
    /// tried again, and the file still saves.
    #[test]
    fn no_free_slot_shows_the_limit_and_the_file_still_saves() {
        let dir = tmp_datadir("slots");
        let mut home = passkey_home(&dir, Some(AccountTier::Pro));
        reach_keep(&mut home);
        let _ = kit(&mut home, CreationKitMessage::SaveToConnect);
        connect_saved(&mut home, Err(ConnectRefusal::SlotsFull));
        assert_eq!(home.creation_kit.connect, ConnectCopy::SlotsFull);
        let _ = kit(&mut home, CreationKitMessage::SaveToConnect);
        assert_eq!(
            home.creation_kit.connect,
            ConnectCopy::SlotsFull,
            "not retried"
        );
        let shown = inspect(&home, "no-free-slot", false);
        assert!(shown.contains("All 3 of your Connect kit slots on Bitcoin mainnet are in use."));

        let _ = kit(&mut home, CreationKitMessage::SaveFile);
        file_saved(&mut home, Ok(Some("Backups".to_string())));
        let _ = kit(&mut home, CreationKitMessage::Continue);
        assert_eq!(step(&home), KitStep::Save);
        // Kept as a file, and Connect refused: nothing else to offer.
        assert!(!inspect(&home, "saved-slots-full", false).contains("Save it another way…"));
        let _ = kit(&mut home, CreationKitMessage::Continue);
        let cube = open_cube(&mut home);
        assert!(cube.creation_recovery_kit.is_none());
        assert!(cube.creation_recovery_kit_file.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Connect failure offers Try again; a refusal is classified by status
    /// and code, not by the message.
    #[test]
    fn a_connect_failure_can_be_retried() {
        let dir = tmp_datadir("retry");
        let mut home = passkey_home(&dir, Some(AccountTier::Pro));
        reach_keep(&mut home);
        let _ = kit(&mut home, CreationKitMessage::SaveToConnect);
        connect_saved(&mut home, Err(ConnectRefusal::Unreachable));
        assert_eq!(home.creation_kit.connect, ConnectCopy::Failed);
        let shown = inspect(&home, "connect-failed", false);
        assert!(shown.contains("Couldn't reach Connect."));
        assert!(!shown.contains("another kit"), "one kit is offered");
        let _ = kit(&mut home, CreationKitMessage::SaveToConnect);
        assert_eq!(home.creation_kit.connect, ConnectCopy::Saving);

        let refusal = |status, code: &str| {
            classify_refusal(&CoincubeError::Unsuccessful(
                crate::services::http::NotSuccessResponseInfo {
                    status_code: status,
                    text: format!(
                        r#"{{"success":false,"error":{{"code":"{code}","message":"x"}}}}"#
                    ),
                },
            ))
        };
        assert_eq!(
            refusal(403, "RECOVERY_KIT_LIMIT_REACHED"),
            ConnectRefusal::SlotsFull
        );
        assert_eq!(
            refusal(403, "PLAN_PRO_REQUIRED"),
            ConnectRefusal::PlanExcludes
        );
        assert_eq!(refusal(403, "FORBIDDEN"), ConnectRefusal::Unreachable);
        assert_eq!(
            refusal(409, "RECOVERY_KIT_LIMIT_REACHED"),
            ConnectRefusal::Unreachable
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The save dialog cancelled: the step stays and nothing is recorded. A
    /// failed write shows the design's error and records nothing either.
    #[test]
    fn a_cancelled_dialog_or_failed_write_records_nothing() {
        let dir = tmp_datadir("cancel");
        let mut home = passkey_home(&dir, None);
        let _ = kit(&mut home, CreationKitMessage::Start);
        type_password(&mut home, STRONG, STRONG, true);
        for msg in drain(submit(&mut home)) {
            let _ = home.update(msg);
        }
        assert_eq!(step(&home), KitStep::File);

        let _ = kit(&mut home, CreationKitMessage::SaveFile);
        file_saved(&mut home, Ok(None));
        assert_eq!(step(&home), KitStep::File);
        assert!(!home.creation_kit.file_busy && !home.creation_kit.file_error);
        assert!(home.creation_kit_records().file_at.is_none());
        assert!(!home.creation_backup_hub().any());

        let _ = kit(&mut home, CreationKitMessage::SaveFile);
        file_saved(&mut home, Err(()));
        assert_eq!(step(&home), KitStep::File);
        assert!(home.creation_kit.file_error);
        assert!(home.creation_kit_records().file_at.is_none());
        assert!(inspect(&home, "save-err", false).contains("Choose another folder and try again."));
        let _ = kit(&mut home, CreationKitMessage::Continue);
        assert_eq!(step(&home), KitStep::File, "no file, no Continue");
        assert!(drain(kit(&mut home, CreationKitMessage::OpenCube)).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Weak and mismatched passwords never start the seal; the rule is the
    /// Settings one (12 characters and zxcvbn Strong).
    #[test]
    fn weak_or_mismatched_passwords_are_refused() {
        let dir = tmp_datadir("password");
        let mut home = passkey_home(&dir, None);
        let _ = kit(&mut home, CreationKitMessage::Start);
        for (password, confirm, ack) in [
            ("aaaaaaaaaaaa", "aaaaaaaaaaaa", true),
            ("short Pw9!", "short Pw9!", true),
            (STRONG, "maple orbit canyon lantern 28", true),
            (STRONG, STRONG, false),
        ] {
            type_password(&mut home, password, confirm, ack);
            let _ = submit(&mut home);
            assert_eq!(
                step(&home),
                KitStep::Password,
                "{password:?}/{confirm:?}/{ack}"
            );
            assert!(home.creation_kit.sealed.is_none());
        }
        type_password(&mut home, "aaaaaaaaaaaa", "aaaaaaaaaaaa", true);
        let weak = inspect(&home, "weak", false);
        assert!(weak.contains("Too weak. Make it longer or add words."));
        assert!(weak.contains("Strength: Weak"));
        type_password(&mut home, STRONG, "maple", true);
        assert!(inspect(&home, "mismatch", false).contains("Passwords don't match."));
        assert!(!password_strong_enough(&Zeroizing::new(
            "aaaaaaaaaaaa".into()
        )));
        assert!(password_strong_enough(&Zeroizing::new(STRONG.into())));

        // Cancel scrubs what was typed.
        let _ = home.update(Message::View(ViewMessage::CreationKit(
            RecoveryKitMessage::Cancel,
        )));
        assert_eq!(step(&home), KitStep::Intro);
        assert!(home.creation_kit_password.is_empty() && home.creation_kit_confirm.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A result from an abandoned creation is dropped, and the next
    /// creation gets a fresh UUID once a file was saved for the old one.
    #[test]
    fn results_from_an_abandoned_creation_are_ignored() {
        let dir = tmp_datadir("stale");
        let mut home = passkey_home(&dir, Some(AccountTier::Pro));
        reach_keep(&mut home);
        let old = home.creation_kit.generation;
        let _ = kit(&mut home, CreationKitMessage::SaveFile);
        file_saved(&mut home, Ok(Some("Backups".to_string())));
        let uuid = home.pending_cube_id;
        let _ = home.update(Message::View(ViewMessage::CancelCreationBackup));
        assert_ne!(home.pending_cube_id, uuid);
        let mut home = passkey_home(&dir, Some(AccountTier::Pro));
        home.creation_kit.generation = old;
        home.creation_kit.reset();
        let _ = kit(&mut home, CreationKitMessage::Start);
        let _ = kit(&mut home, CreationKitMessage::SetPassword);
        type_password(&mut home, STRONG, STRONG, true);
        let _ = submit(&mut home);
        let _ = kit(
            &mut home,
            CreationKitMessage::Sealed(
                old,
                Ok(Sealed {
                    kit: packed(Some(42)),
                    registration: Some((7, 42)),
                    connect_unreachable: false,
                }),
            ),
        );
        assert_eq!(step(&home), KitStep::Packing, "a stale seal is dropped");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A failed or partial write leaves no file that looks like a kit; a
    /// good one lands whole under its own name.
    #[test]
    fn the_kit_file_is_written_whole_or_not_at_all() {
        let dir = tmp_datadir("write");
        let path = dir.join("Family Cube Recovery Kit 2026-12-03.cubekit");
        let bytes = packed(None).to_file_bytes().unwrap();
        write_kit_file(&path, &bytes).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            1,
            "no temporary file left"
        );

        let missing = dir.join("gone").join("kit.cubekit");
        assert!(write_kit_file(&missing, &bytes).is_err());
        assert!(!missing.exists());
        assert_eq!(
            folder_label(Path::new("/Volumes/USB Drive/COINCUBE/kit.cubekit")),
            "USB Drive/COINCUBE"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Item 2: Connect down while sealing. The kit is sealed to the local
    /// id, the file is saved, and the Cube opens with the file record and
    /// no Connect record. "Use another kit" is never shown.
    #[test]
    fn a_failed_registration_still_saves_the_file_and_opens() {
        let dir = tmp_datadir("reg-fails");
        let mut home = passkey_home(&dir, Some(AccountTier::Pro));
        let _ = kit(&mut home, CreationKitMessage::Start);
        let _ = kit(&mut home, CreationKitMessage::SetPassword);
        type_password(&mut home, STRONG, STRONG, true);
        // Not drained: it would call a real Connect. Its result when
        // registration fails is a local seal, injected here.
        let _ = submit(&mut home);
        let generation = home.creation_kit.generation;
        let _ = kit(
            &mut home,
            CreationKitMessage::Sealed(
                generation,
                Ok(Sealed {
                    kit: packed(None),
                    registration: None,
                    connect_unreachable: true,
                }),
            ),
        );
        assert_eq!(step(&home), KitStep::File, "on to the file save");
        let shown = inspect(&home, "reg-fails", false);
        assert!(shown.contains("Couldn't reach Connect."));
        assert!(!shown.contains("another kit"));
        let _ = kit(&mut home, CreationKitMessage::SaveFile);
        file_saved(&mut home, Ok(Some("Backups".to_string())));
        let _ = kit(&mut home, CreationKitMessage::Continue);
        let cube = open_cube(&mut home);
        assert!(cube.creation_recovery_kit_file.is_some() && cube.recovery_kit_file.is_some());
        assert!(cube.creation_recovery_kit.is_none());
        assert!(!cube.recovery_kit_password_backed_up);
        assert_eq!(cube.recovery_kit_connect_holds, None);
        assert!(!cube.is_connect_registered());
        assert_eq!(
            creation_gate::evaluate_for_cube(&cube, None),
            creation_gate::CreationGate::Satisfied
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Item 3: the Intro offers no way to finish without a kit. The skip is
    /// refused, Continue writes nothing, and Cancel abandons the creation.
    #[test]
    fn the_kit_intro_offers_no_way_past_without_a_kit() {
        let dir = tmp_datadir("no-skip");
        let mut home = passkey_home(&dir, None);
        let shown = inspect(&home, "no-skip", false);
        assert!(!shown.contains("I'll do this later"));
        assert!(shown.text.iter().any(|(t, _)| t == "Cancel"));
        assert!(
            !shown.text.iter().any(|(t, _)| t == "Back"),
            "it cancels, so it says so"
        );
        let _ = home.update(Message::View(ViewMessage::CreationBackupBypassRequested));
        assert_eq!(step(&home), KitStep::Intro, "no route to the bypass");
        let _ = home.update(Message::View(ViewMessage::CreationBackupChoiceRequested));
        assert_eq!(step(&home), KitStep::Intro, "no route to the old hub");
        assert!(drain(home.update(Message::View(ViewMessage::CreationBackupContinue))).is_empty());
        assert!(drain(kit(&mut home, CreationKitMessage::OpenCube)).is_empty());
        let _ = home.update(Message::View(ViewMessage::CancelCreationBackup));
        assert!(
            matches!(home.state, State::Cubes { .. }),
            "{:?}",
            home.state
        );
        assert!(home.creation_backup_words.is_none(), "the seed is scrubbed");
        assert!(std::fs::read_dir(&dir).unwrap().all(|e| !e
            .unwrap()
            .path()
            .join("settings.json")
            .exists()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Item 4: signed out (or switched) after the seal registered the Cube,
    /// with only the file saved: Open Cube writes the Cube unregistered.
    #[test]
    fn signing_out_after_the_seal_does_not_block_a_file_only_cube() {
        for switched in [false, true] {
            let dir = tmp_datadir("signed-out-file");
            let mut home = passkey_home(&dir, Some(AccountTier::Pro));
            reach_keep(&mut home);
            if switched {
                home.connect_account.user.as_mut().unwrap().id = 8;
            } else {
                home.connect_account.user = None;
            }
            let _ = kit(&mut home, CreationKitMessage::SaveFile);
            file_saved(&mut home, Ok(Some("Backups".to_string())));
            let _ = kit(&mut home, CreationKitMessage::Continue);
            let _ = kit(&mut home, CreationKitMessage::Continue);
            let cube = open_cube(&mut home);
            assert!(home.error.is_none());
            assert!(
                !cube.is_connect_registered(),
                "the registration is not recorded"
            );
            assert!(cube.creation_recovery_kit.is_none());
            assert!(cube.creation_recovery_kit_file.is_some());
            assert_eq!(
                cube.connect_owner.as_ref().map(|o| o.user_id),
                switched.then_some(8),
                "the account signed in now, as for any Cube"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Item 4: a Connect copy saved, then signed out: the Cube is written
    /// with the Connect records and owned by the account that holds the
    /// copy, which is what Connect says.
    #[test]
    fn a_connect_copy_stays_with_its_account_after_sign_out() {
        let dir = tmp_datadir("signed-out-connect");
        let mut home = passkey_home(&dir, Some(AccountTier::Pro));
        reach_keep(&mut home);
        let _ = kit(&mut home, CreationKitMessage::SaveToConnect);
        connect_saved(&mut home, connect_ok());
        home.connect_account.user = None;
        let _ = kit(&mut home, CreationKitMessage::Continue);
        let _ = kit(&mut home, CreationKitMessage::Continue);
        let cube = open_cube(&mut home);
        assert_eq!(
            cube.creation_recovery_kit.as_ref().map(|k| k.cube_id),
            Some(42)
        );
        assert!(cube.is_connect_registered());
        assert_eq!(cube.recovery_kit_connect_holds, Some(ConnectKitHolds::Seed));
        assert_eq!(cube.connect_owner.as_ref().map(|o| o.user_id), Some(7));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Item 5: each refusal code has its own line, and the slot count is
    /// never shown as 0.
    #[test]
    fn each_refusal_code_has_its_own_line() {
        let dir = tmp_datadir("refusals");
        let mut home = passkey_home(&dir, Some(AccountTier::Pro));
        reach_keep(&mut home);
        let _ = kit(&mut home, CreationKitMessage::SaveToConnect);
        connect_saved(&mut home, Err(ConnectRefusal::PlanExcludes));
        assert_eq!(home.creation_kit.connect, ConnectCopy::PlanExcludes);
        let shown = inspect(&home, "plan-excludes", false);
        assert!(shown.contains("Your plan doesn't include this"));
        assert!(!shown.contains("slots"));
        assert_eq!(
            refusal_line(
                ConnectCopy::SlotsFull,
                AccountTier::Estate,
                ChainId::Bitcoin
            )
            .unwrap(),
            "All 10 of your Connect kit slots on Bitcoin mainnet are in use."
        );
        // A stale local tier of Free never renders "All 0".
        assert_eq!(
            refusal_line(ConnectCopy::SlotsFull, AccountTier::Free, ChainId::Bitcoin).unwrap(),
            "Your plan doesn't include this"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Item 6: the file name follows the language, with `kit_file`'s
    /// sanitising of the Cube name.
    #[test]
    fn the_kit_file_name_is_localized() {
        let date = chrono::NaiveDate::from_ymd_opt(2026, 12, 2).unwrap();
        assert_eq!(
            localized_file_name("Family Cube", date),
            kit_file::file_name("Family Cube", date)
        );
        assert_eq!(
            render_in(Language::Spanish, || localized_file_name(
                "Family/Cube",
                date
            )),
            "Family-Cube Kit de recuperación 2026-12-02.cubekit"
        );
        let dir = tmp_datadir("es-name");
        let home = passkey_home(&dir, None);
        let mut file = home;
        file.creation_kit.sealed = Some(Sealed {
            kit: packed(None),
            registration: None,
            connect_unreachable: false,
        });
        file.state = State::CreationBackup(CreationBackupStep::Kit(KitStep::File));
        let shown = render_in(Language::Spanish, || inspect(&file, "es-name", false));
        assert!(shown.contains("Family Cube Kit de recuperación "));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Item 10: a file or Connect result from a creation that was left is
    /// dropped, even once a new creation is on the same step.
    #[test]
    fn results_after_the_step_was_left_are_dropped() {
        let dir = tmp_datadir("stale-results");
        let mut home = passkey_home(&dir, Some(AccountTier::Pro));
        reach_keep(&mut home);
        let old = home.creation_kit.generation;
        let _ = kit(&mut home, CreationKitMessage::SaveToConnect);
        let _ = home.update(Message::View(ViewMessage::CancelCreationBackup));
        // A new creation on the same Home, back on Keep.
        home.passkey_mode = true;
        home.create_cube_name.value = "Family Cube".to_string();
        let _ = drain(home.passkey_registration_succeeded("cred-2".to_string(), &fake_prf(3)));
        reach_keep(&mut home);
        let _ = kit(&mut home, CreationKitMessage::SaveFile);
        let _ = kit(
            &mut home,
            CreationKitMessage::FileSaved(old, Ok(Some("Old".to_string()))),
        );
        assert!(
            home.creation_kit.file.is_none(),
            "stale file result dropped"
        );
        assert!(
            home.creation_kit.file_busy,
            "the live save is still pending"
        );
        file_saved(&mut home, Ok(None));
        let _ = kit(&mut home, CreationKitMessage::SaveToConnect);
        let _ = kit(
            &mut home,
            CreationKitMessage::ConnectSaved(old, connect_ok()),
        );
        assert_eq!(
            home.creation_kit.connect,
            ConnectCopy::Saving,
            "stale Connect result dropped"
        );
        assert!(home.creation_kit_evidence.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The step's screens as the Launcher draws them at 1024×768.
    fn inspect(home: &Home, scenario: &str, light: bool) -> capture::Inspection {
        let (appearance, theme) = if light {
            ("light", theme::Theme::light())
        } else {
            ("dark", theme::Theme::dark())
        };
        capture::inspect_filled(
            scenario,
            home.create_journey_frame(),
            (1024, 768),
            appearance,
            theme,
            (1024, 768),
        )
    }

    /// Every state of the step, English and Spanish, fits a 1024×768 window
    /// in both themes, with the design's strings.
    #[test]
    fn every_kit_screen_fits_and_reads_in_english_and_spanish() {
        let dir = tmp_datadir("views");
        let mut free = passkey_home(&dir, None);
        let mut pro = passkey_home(&dir, Some(AccountTier::Pro));

        let mut screens: Vec<(&str, Home, &[&str], &[&str])> = Vec::new();
        screens.push((
            "intro-free",
            passkey_home(&dir, None),
            &[
                "Create your Recovery Kit",
                "Choose a recovery password, then save the kit file.",
                "The kit file works without your passkey.",
            ],
            &["Crea tu Kit de recuperación", "Elige una contraseña"],
        ));
        screens.push((
            "intro-pro",
            passkey_home(&dir, Some(AccountTier::Pro)),
            &["Brings this Cube back if you lose this device.", "Continue"],
            &[
                "Recupera este Cube si pierdes este dispositivo.",
                "Continuar",
            ],
        ));
        let _ = kit(&mut pro, CreationKitMessage::Start);
        screens.push((
            "save",
            clone_flow(&pro, &dir),
            &[
                "Save your Recovery Kit",
                "Password Recovery Kit",
                "Set password…",
                "Save one kit to continue.",
            ],
            &["Guarda tu Kit de recuperación", "Definir contraseña…"],
        ));
        let _ = kit(&mut free, CreationKitMessage::Start);
        type_password(&mut free, "aaaaaaaaaaaa", "aaaaaaaaaaab", false);
        screens.push((
            "password",
            clone_flow(&free, &dir),
            &[
                "Step 1 of 2",
                "Choose a recovery password",
                "12 characters or more",
                "I've written it down",
                "Create Recovery Kit",
            ],
            &[
                "Paso 1 de 2",
                "Contraseña de recuperación",
                "Demasiado débil. Alárgala o agrega palabras.",
                "Las contraseñas no coinciden.",
            ],
        ));
        let mut packing = clone_flow(&free, &dir);
        packing.state = State::CreationBackup(CreationBackupStep::Kit(KitStep::Packing));
        screens.push((
            "packing",
            packing,
            &["Creating your Recovery Kit…", "This takes a moment."],
            &["Creando tu Kit de recuperación…"],
        ));
        reach_keep(&mut pro);
        screens.push((
            "keep",
            clone_flow(&pro, &dir),
            &[
                "Step 2 of 2",
                "Keep your Password Recovery Kit",
                "Restore by signing in.",
                "Save kit file…",
                "Save it one way to continue.",
            ],
            &[
                "Paso 2 de 2",
                "Guarda tu Kit de recuperación con contraseña",
                "Un archivo",
            ],
        ));
        let mut full = clone_flow(&pro, &dir);
        full.creation_kit.connect = ConnectCopy::SlotsFull;
        screens.push((
            "keep-slots-full",
            full,
            &["All 3 of your Connect kit slots on Bitcoin mainnet are in use."],
            &["Tus 3 espacios para kits de Connect en"],
        ));
        let mut failed = clone_flow(&pro, &dir);
        failed.creation_kit.connect = ConnectCopy::Failed;
        screens.push((
            "keep-connect-failed",
            failed,
            &["Couldn't reach Connect.", "Try again"],
            &["No se pudo conectar con Connect.", "Reintentar"],
        ));
        let mut file = clone_flow(&free, &dir);
        file.creation_kit.sealed = Some(Sealed {
            kit: packed(None),
            registration: None,
            connect_unreachable: false,
        });
        file.creation_kit.file_error = true;
        file.state = State::CreationBackup(CreationBackupStep::Kit(KitStep::File));
        screens.push((
            "file-error",
            file,
            &[
                "Save your Recovery Kit",
                "Couldn't save the file.",
                "Save kit file…",
            ],
            &["No se pudo guardar el archivo.", "Guardar archivo del kit…"],
        ));
        let mut saved = clone_flow(&free, &dir);
        saved.creation_kit.sealed = Some(Sealed {
            kit: packed(None),
            registration: None,
            connect_unreachable: false,
        });
        saved.creation_kit.file = Some(KitFileSaved {
            at: 1,
            folder: "USB Drive/COINCUBE".to_string(),
        });
        saved.state = State::CreationBackup(CreationBackupStep::Kit(KitStep::File));
        screens.push((
            "file-saved",
            saved,
            &[
                "Saved to USB Drive/COINCUBE.",
                "Save another copy…",
                "Continue",
            ],
            &["Guardado en USB Drive/COINCUBE.", "Guardar otra copia…"],
        ));
        let mut done = clone_flow(&free, &dir);
        done.creation_kit.file = Some(KitFileSaved {
            at: 1,
            folder: "x".to_string(),
        });
        done.state = State::CreationBackup(CreationBackupStep::Kit(KitStep::Done));
        screens.push((
            "done",
            done,
            &[
                "Your Recovery Kit is ready",
                "Saved as a file",
                "Open Cube",
                "Partial",
            ],
            &[
                "Tu Kit de recuperación está listo",
                "Guardado como archivo",
                "Abrir Cube",
                "Parcial",
            ],
        ));

        for (name, home, english, spanish) in &screens {
            for light in [false, true] {
                let shown = inspect(home, name, light);
                for text in *english {
                    assert!(shown.contains(text), "{}: missing {:?}", name, text);
                }
                fits(name, &shown);
                let shown = render_in(Language::Spanish, || inspect(home, name, light));
                for text in *spanish {
                    assert!(shown.contains(text), "{} (es): missing {:?}", name, text);
                }
                fits(name, &shown);
                // The step's own screen. The Launcher frame around it (its
                // step rail) is not part of this step.
                let State::CreationBackup(CreationBackupStep::Kit(step)) = &home.state else {
                    unreachable!()
                };
                let (appearance, palette) = if light {
                    ("light", theme::Theme::light())
                } else {
                    ("dark", theme::Theme::dark())
                };
                render_in(Language::Spanish, || {
                    capture::inspect_full_window(
                        name,
                        creation_kit_view(*step, home.creation_kit_view()),
                        (1024, 768),
                        appearance,
                        palette,
                    )
                })
                .assert_spanish(name);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn fits(name: &str, shown: &capture::Inspection) {
        for (value, bounds) in &shown.text {
            assert!(
                bounds.y + bounds.height <= 768.0 + 0.5,
                "{}: {:?} at {:?} is below a 768px window",
                name,
                value,
                bounds
            );
        }
    }

    /// The step's view state copied onto a fresh Home in the same state, so
    /// one flow can be drawn at several points.
    fn clone_flow(from: &Home, dir: &Path) -> Home {
        let mut home = passkey_home(dir, None);
        home.account_tier = from.account_tier;
        if from.connect_account.user.is_some() {
            home.connect_account.step = ConnectFlowStep::Dashboard;
            home.connect_account.user = from.connect_account.user.clone();
        }
        home.creation_kit_password = from.creation_kit_password.clone();
        home.creation_kit_confirm = from.creation_kit_confirm.clone();
        home.creation_kit_acknowledged = from.creation_kit_acknowledged;
        home.creation_kit.connect_plan = from.creation_kit.connect_plan;
        home.creation_kit.sealed = from.creation_kit.sealed.clone();
        home.creation_kit.file = from.creation_kit.file.clone();
        home.creation_kit.connect = from.creation_kit.connect;
        home.state = from.state.clone();
        home
    }
}
