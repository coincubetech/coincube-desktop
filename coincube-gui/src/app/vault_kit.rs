//! Vault creation's last step: "Update your Recovery Kit" (CDSK-34).
//!
//! A Cube's kit made at creation holds its master seed alone. Once the Cube
//! has a Vault, that kit no longer brings everything back, so the Vault's
//! first open after Create Vault offers to make a Full kit: the master seed
//! and the Vault descriptor, sealed together under one recovery password.
//!
//! The step is the Password Recovery Kit step Cube creation uses
//! ([`crate::home::kit_step`]) in update mode, with a full kit, hosted here
//! by the open Cube: its own Intro with "Skip for now", the skip question,
//! and the seed unlock the Settings Kit flow uses (a PIN through the shared
//! unlock throttle, or the passkey) before the seal.
//!
//! # Steps
//!
//! Free or signed out: Intro → Password → Unlock → Packing → File → Done.
//! Pro or Estate, signed in, with the Cube on Connect: Intro → Save →
//! Password → Unlock → Packing → Keep → Save → Done. Skip for now asks once,
//! then closes the step.
//!
//! # What it writes
//!
//! A saved file is recorded at once with
//! [`settings::CubeSettings::record_recovery_kit_file`] and the descriptor's
//! fingerprint, so the badge reads Full. A Connect copy is recorded as the
//! Settings upload records one ([`recovery_kit::apply_password_kit_uploaded`]):
//! the presence flag, the password drift slot and what Connect holds.
//! Skipping, cancelling or failing writes nothing, so every existing kit and
//! record stays as it was. The Vault is created before this step opens; the
//! step can neither undo nor block it.
//!
//! # Secrets
//!
//! The recovery password lives in this step's `Zeroizing` fields while it is
//! typed. Once the seed is unlocked, both move into the sealing task, which
//! drops them when the seal ends. Cancel, skip, an unlock that fails and
//! closing the step all scrub the password. Neither is stored, sent, logged
//! or put in a `Debug` output or error.

use coincube_ui::{
    component::design::{self, Tone},
    icon,
    locale::Text as CopyText,
    theme,
    widget::{Column, Container, Element, Row},
};
use iced::{
    widget::{scrollable, Id, Space},
    Alignment, Length, Task,
};
use zeroize::Zeroizing;

use crate::app::cache::{AppGeneration, Cache};
use crate::app::message::Message;
use crate::app::settings::{self, global::AccountTier, ConnectKitHolds, CubeSettings, KitBadge};
use crate::app::state::settings::recovery_kit;
use crate::app::view::{self, shared::kit_badge, RecoveryKitMessage};
use crate::app::wallet::Wallet;
use crate::chain::ChainId;
use crate::home::kit_step::{
    self, crumb, footer, localized_file_name, primary, seal, secondary, title, toned, KitFlow,
    KitFlowMessage, KitHostMessage, KitMode, KitRoute, KitStep, KitView, PackFailure, SealTo,
    Sealed, KIT_BACK_ID, KIT_PRIMARY_ID,
};
use crate::home::restore_frame;
use crate::pin_input::PinInput;
use crate::services::coincube::CoincubeClient;
use crate::services::recovery::{
    DescriptorBlob, RecoveredWalletBlob, SeedBlob, SeedBlobCube, SeedBlobMnemonic, BLOB_VERSION,
};

/// Where the user is inside "Update your Recovery Kit".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultKitStep {
    /// "Update your Recovery Kit", with Skip for now.
    Intro,
    /// "Skip updating your kit?"
    Skip,
    /// The master seed is being unlocked: the Cube PIN, or the passkey.
    Unlock,
    /// The shared kit step.
    Kit(KitStep),
}

#[derive(Debug, Clone)]
pub enum VaultKitMessage {
    /// "Update Recovery Kit" on the Intro or the skip question.
    Update,
    /// "Skip for now".
    Skip,
    /// "Skip" on the skip question: close the step, writing nothing.
    ConfirmSkip,
    /// The sheet's close control. It leaves once a copy is saved, asks the
    /// skip question from the Intro, and confirms the skip on that question.
    Close,
    /// The shared step's messages.
    Flow(KitFlowMessage),
    /// The password fields, the PIN and the unlock's answer, which share
    /// the Settings Kit flow's message type.
    Kit(RecoveryKitMessage),
    /// A button took keyboard focus.
    Focus(Id),
}

impl KitHostMessage for view::Message {
    fn flow(msg: KitFlowMessage) -> Self {
        view::Message::VaultKit(VaultKitMessage::Flow(msg))
    }

    fn password(msg: RecoveryKitMessage) -> Self {
        view::Message::VaultKit(VaultKitMessage::Kit(msg))
    }

    fn focus(id: Id) -> Self {
        view::Message::VaultKit(VaultKitMessage::Focus(id))
    }
}

fn to_app(msg: VaultKitMessage) -> Message {
    Message::View(view::Message::VaultKit(msg))
}

/// What the step reads from the open Cube on each message.
/// What the kit password is scored against (CDSK-79 D7).
fn kit_identity(ctx: &VaultKitContext<'_>) -> Vec<String> {
    crate::services::recovery::identity_inputs(ctx.cache.connect_email.as_deref(), &ctx.cube.name)
}

pub struct VaultKitContext<'a> {
    pub cache: &'a Cache,
    /// The Cube as the App holds it.
    pub cube: &'a CubeSettings,
    /// The signed-in Connect session, if any.
    pub client: Option<CoincubeClient>,
    /// The signed-in Connect account's id, if any.
    pub account: Option<u32>,
    /// The Cube's Connect id, when it is registered.
    pub server_cube_id: Option<u64>,
    pub tier: AccountTier,
}

impl VaultKitContext<'_> {
    /// Whether this update can keep a copy on Connect: Pro or Estate, signed
    /// in, and the Cube registered with Connect.
    fn connect_able(&self) -> bool {
        matches!(self.tier, AccountTier::Pro | AccountTier::Estate)
            && self.client.is_some()
            && self.account.is_some()
            && self.server_cube_id.is_some()
    }
}

/// "Update your Recovery Kit": its progress, the password while it is typed
/// and the PIN while it is entered. See the module docs.
pub struct VaultKit {
    step: VaultKitStep,
    flow: KitFlow,
    password: Zeroizing<String>,
    confirm: Zeroizing<String>,
    acknowledged: bool,
    pin: PinInput,
    pin_error: Option<String>,
    pin_attempt: Option<AppGeneration>,
    /// A passkey Cube unlocks its seed with the passkey, not a PIN.
    passkey: bool,
    /// The passkey prompt is up.
    reauth_pending: bool,
    /// The Vault's descriptor blob, built as the Settings upload builds it.
    descriptor: DescriptorBlob,
    /// Its fingerprint, as Settings and the badge compare it.
    fingerprint: String,
    /// The Cube had a kit before this step: it reads "Update". Without
    /// one, the step uses the create wording.
    had_kit: bool,
    /// The badge rule reads Not checked for this Vault: the device cannot
    /// judge the kit until Connect's status loads. The step starts from
    /// that badge, and the Intro does not say what the kit holds.
    unchecked: bool,
    had_password_kit: bool,
    connect_had_kit: bool,
    /// An older kit file is on record, so the new one replaces it.
    had_file: bool,
    /// Skip, or Done: the App drops the step.
    closed: bool,
}

// Hand-written: the password fields must never reach a `{:?}`.
impl std::fmt::Debug for VaultKit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultKit")
            .field("step", &self.step)
            .field("flow", &self.flow)
            .field("password", &"<redacted>")
            .field("confirm", &"<redacted>")
            .field("acknowledged", &self.acknowledged)
            .field("pin", &self.pin)
            .field("passkey", &self.passkey)
            .field("closed", &self.closed)
            .finish()
    }
}

impl VaultKit {
    /// The step for a Cube that has just gained `wallet`, or `None` when
    /// there is nothing to update: the wallet is not a Vault, its descriptor
    /// can't be put in a kit, the Cube has no seed to seal, or a kit already
    /// holds this Vault.
    pub fn offer(cube: &CubeSettings, wallet: &Wallet) -> Option<Self> {
        if !wallet.supports_inheritance() || wallet.is_imported() {
            return None;
        }
        let network = settings::network_to_api_string(cube.network);
        let descriptor = recovery_kit::descriptor_blob_from_wallet(wallet, &cube.id, &network)?;
        Self::for_vault(cube, descriptor)
    }

    /// The step for this Vault's `descriptor`, or `None` when the Cube has
    /// no seed to seal or a kit already holds this very descriptor.
    ///
    /// A kit is judged against this Vault's own fingerprint, not with the
    /// Launcher's `|_| true`: a kit that holds an earlier Vault's descriptor
    /// does not cover this one. The badge rule itself is unchanged.
    fn for_vault(cube: &CubeSettings, descriptor: DescriptorBlob) -> Option<Self> {
        if !cube.is_passkey_cube() && cube.master_signer_fingerprint.is_none() {
            return None;
        }
        let kit = Self::new(cube, descriptor)?;
        let facts = cube
            .device_kit_record()
            .facts(true, |digest| digest == kit.fingerprint);
        (settings::kit_badge(facts) != KitBadge::Full).then_some(kit)
    }

    fn new(cube: &CubeSettings, descriptor: DescriptorBlob) -> Option<Self> {
        let fingerprint =
            recovery_kit::wallet_blob_fingerprint(&RecoveredWalletBlob::Vault(descriptor.clone()))?;
        let record = cube.device_kit_record();
        // A Cube with no kit at all gets the create wording. A kit this
        // device cannot judge yet is still a kit.
        let presence = record.presence();
        let had_kit = presence != settings::KitPresence::Absent;
        // Connect's copy is a kit to update only if it may hold the seed. A
        // copy known to hold a descriptor alone, or nothing, is not one:
        // the Cube reads "No kit", and its buttons must not say "Update".
        // Not checked exactly when Settings says so for this Vault: the
        // kit's presence, or whether it holds this descriptor, is unknown.
        let unchecked = settings::kit_badge(record.facts(true, |digest| digest == fingerprint))
            == KitBadge::NotChecked;
        let connect_had_kit = (record.password_kit || record.creation_kit)
            && !matches!(
                record.connect,
                Some(ConnectKitHolds::Nothing | ConnectKitHolds::DescriptorOnly)
            );
        Some(Self {
            step: VaultKitStep::Intro,
            flow: KitFlow::full(),
            password: Zeroizing::new(String::new()),
            confirm: Zeroizing::new(String::new()),
            acknowledged: false,
            pin: PinInput::new(),
            pin_error: None,
            pin_attempt: None,
            passkey: cube.is_passkey_cube(),
            reauth_pending: false,
            descriptor,
            fingerprint,
            had_kit,
            unchecked,
            had_password_kit: connect_had_kit || record.file.is_some(),
            connect_had_kit,
            had_file: record.file.is_some(),
            closed: false,
        })
    }

    /// Skip or Done was pressed: the App drops the step.
    pub fn closed(&self) -> bool {
        self.closed
    }

    /// Wipe the recovery password and its confirmation.
    fn scrub(&mut self) {
        self.password = Zeroizing::new(String::new());
        self.confirm = Zeroizing::new(String::new());
        self.acknowledged = false;
        self.flow.show_password = false;
    }

    /// Wipe the PIN and drop any unlock in flight.
    fn end_unlock(&mut self) {
        if self.reauth_pending {
            crate::services::passkey::reauth::cancel();
        }
        self.reauth_pending = false;
        self.pin.clear();
        self.pin_attempt = None;
        self.pin_error = None;
    }

    fn close(&mut self) {
        self.end_unlock();
        self.scrub();
        self.closed = true;
    }

    fn mode(&self) -> KitMode {
        KitMode::Update {
            had_kit: self.had_kit,
            unchecked: self.unchecked,
            had_password_kit: self.had_password_kit,
            connect_had_kit: self.connect_had_kit,
            had_file: self.had_file,
        }
    }

    pub fn update(&mut self, msg: VaultKitMessage, ctx: &VaultKitContext<'_>) -> Task<Message> {
        if self.closed {
            return Task::none();
        }
        match msg {
            VaultKitMessage::Update
                if matches!(self.step, VaultKitStep::Intro | VaultKitStep::Skip) =>
            {
                self.flow.connect_plan = ctx.connect_able();
                self.step = VaultKitStep::Kit(self.flow.start_step());
                Task::none()
            }
            VaultKitMessage::Skip if self.step == VaultKitStep::Intro => {
                self.step = VaultKitStep::Skip;
                Task::none()
            }
            VaultKitMessage::ConfirmSkip if self.step == VaultKitStep::Skip => {
                self.close();
                Task::none()
            }
            // The header's close control is drawn on steps that do not handle
            // `Skip` or `OpenCube`, so it has a message of its own.
            VaultKitMessage::Close => {
                if self.busy() {
                    return Task::none();
                }
                if self.flow.any_saved() || self.step == VaultKitStep::Skip {
                    self.close();
                } else if self.step == VaultKitStep::Intro {
                    self.step = VaultKitStep::Skip;
                }
                Task::none()
            }
            VaultKitMessage::Flow(msg) => self.update_flow(msg, ctx),
            VaultKitMessage::Kit(msg) => self.update_kit(msg, ctx),
            VaultKitMessage::Focus(id) => iced::widget::operation::focus(id),
            _ => Task::none(),
        }
    }

    fn update_flow(&mut self, msg: KitFlowMessage, ctx: &VaultKitContext<'_>) -> Task<Message> {
        let step = match self.step {
            VaultKitStep::Kit(step) => step,
            // The shared Intro is this step's own.
            VaultKitStep::Intro => KitStep::Intro,
            _ => return Task::none(),
        };
        match self.flow.route(step, msg) {
            KitRoute::None => Task::none(),
            KitRoute::Go(KitStep::Intro) => {
                self.step = VaultKitStep::Intro;
                Task::none()
            }
            KitRoute::Go(next) => {
                self.step = VaultKitStep::Kit(next);
                Task::none()
            }
            KitRoute::Scrub(next) => {
                self.scrub();
                self.step = VaultKitStep::Kit(next);
                Task::none()
            }
            KitRoute::Start => self.update(VaultKitMessage::Update, ctx),
            KitRoute::SaveToConnect => self.save_to_connect(ctx),
            KitRoute::ConnectSaved(saved) => {
                let fingerprint = self.fingerprint.clone();
                let holds = (true, saved.has_descriptor);
                recovery_kit::update_cube_settings(ctx.cache, &ctx.cube.id, move |cube| {
                    recovery_kit::apply_password_kit_uploaded(cube, Some(fingerprint), holds)
                })
            }
            KitRoute::SaveFile => self.save_file(ctx),
            KitRoute::FileSaved(at) => {
                let fingerprint = self.fingerprint.clone();
                recovery_kit::update_cube_settings(ctx.cache, &ctx.cube.id, move |cube| {
                    cube.record_recovery_kit_file(at, Some(fingerprint))
                })
            }
            KitRoute::Finish => {
                self.close();
                Task::none()
            }
        }
    }

    fn update_kit(&mut self, msg: RecoveryKitMessage, ctx: &VaultKitContext<'_>) -> Task<Message> {
        let on_password = self.step == VaultKitStep::Kit(KitStep::Password);
        let unlocking = self.step == VaultKitStep::Unlock;
        match msg {
            RecoveryKitMessage::PasswordChanged(value) if on_password => {
                self.password = value;
                self.flow.error = None;
                Task::none()
            }
            RecoveryKitMessage::ConfirmChanged(value) if on_password => {
                self.confirm = value;
                self.flow.error = None;
                Task::none()
            }
            RecoveryKitMessage::AcknowledgeToggled(value) if on_password => {
                self.acknowledged = value;
                Task::none()
            }
            RecoveryKitMessage::Cancel if on_password || unlocking => {
                self.end_unlock();
                self.scrub();
                self.step = match self.flow.password_cancel_step() {
                    KitStep::Intro => VaultKitStep::Intro,
                    step => VaultKitStep::Kit(step),
                };
                Task::none()
            }
            RecoveryKitMessage::SubmitPassword if on_password => self.submit_kit_password(ctx),
            // The passkey prompt again, after it was cancelled or failed.
            RecoveryKitMessage::SubmitPassword
                if unlocking && self.passkey && !self.reauth_pending =>
            {
                self.begin_reauth(ctx)
            }
            RecoveryKitMessage::PinInput(crate::pin_input::Message::Submit)
                if unlocking && !self.passkey =>
            {
                self.verify_pin(ctx)
            }
            RecoveryKitMessage::PinInput(pin_msg) if unlocking && !self.passkey => {
                self.pin_error = None;
                self.pin
                    .update(pin_msg)
                    .map(|m| to_app(VaultKitMessage::Kit(RecoveryKitMessage::PinInput(m))))
            }
            RecoveryKitMessage::VerifyPin if unlocking && !self.passkey => self.verify_pin(ctx),
            RecoveryKitMessage::PinVerifiedAttempt(attempt, result) => {
                if !unlocking || self.pin_attempt != Some(attempt) {
                    return Task::none();
                }
                self.pin_attempt = None;
                self.pin.clear();
                self.handle_kit_unlock(result, ctx)
            }
            RecoveryKitMessage::PinVerified(result) => {
                if !unlocking || !self.passkey || !self.reauth_pending {
                    return Task::none();
                }
                crate::services::passkey::reauth::cancel();
                self.reauth_pending = false;
                self.handle_kit_unlock(result, ctx)
            }
            _ => Task::none(),
        }
    }

    fn submit_kit_password(&mut self, ctx: &VaultKitContext<'_>) -> Task<Message> {
        if self.flow.sealed.is_some()
            || !kit_step::password_ready(
                &self.password,
                &self.confirm,
                self.acknowledged,
                &kit_identity(ctx),
            )
        {
            return Task::none();
        }
        self.flow.error = None;
        self.step = VaultKitStep::Unlock;
        self.pin.clear();
        self.pin_error = None;
        if self.passkey {
            self.begin_reauth(ctx)
        } else {
            iced::widget::operation::focus(crate::pin_input::first_digit_id())
        }
    }

    fn handle_kit_unlock(
        &mut self,
        result: Result<Zeroizing<Vec<String>>, String>,
        ctx: &VaultKitContext<'_>,
    ) -> Task<Message> {
        match result {
            Ok(words) => self.start_seal(words, ctx),
            Err(error) => {
                self.pin_error = Some(error);
                Task::none()
            }
        }
    }

    /// The passkey prompt, the Settings Kit flow's own (I11).
    fn begin_reauth(&mut self, ctx: &VaultKitContext<'_>) -> Task<Message> {
        self.pin_error = None;
        match crate::services::passkey::reauth::begin(ctx.cube) {
            Ok(prompt) => {
                self.reauth_pending = true;
                Task::perform(prompt, |result| {
                    to_app(VaultKitMessage::Kit(RecoveryKitMessage::PinVerified(
                        result.map_err(|e| e.user_message()),
                    )))
                })
            }
            Err(e) => {
                self.pin_error = Some(e.user_message());
                Task::none()
            }
        }
    }

    /// The Cube PIN, through the Settings Kit flow's seed unlock and its
    /// throttle. A duress PIN goes where that unlock sends it.
    fn verify_pin(&mut self, ctx: &VaultKitContext<'_>) -> Task<Message> {
        if self.pin_attempt.is_some() {
            return Task::none();
        }
        if !self.pin.is_complete() {
            self.pin_error = Some("Please enter all 4 PIN digits".to_string());
            return Task::none();
        }
        let unlock = match recovery_kit::seed_unlock(ctx.cache, &ctx.cube.id, self.pin.value()) {
            Ok(unlock) => unlock,
            Err(error) => {
                self.pin_error = Some(error);
                return Task::none();
            }
        };
        let attempt = AppGeneration::next();
        self.pin_attempt = Some(attempt);
        Task::perform(unlock, move |outcome| {
            recovery_kit::seed_unlock_message(outcome, |result| {
                to_app(VaultKitMessage::Kit(
                    RecoveryKitMessage::PinVerifiedAttempt(attempt, result),
                ))
            })
        })
    }

    /// Seal the master seed and the Vault descriptor under the password.
    /// Both secrets move into the sealing task, which drops them when the
    /// seal ends.
    fn start_seal(
        &mut self,
        words: Zeroizing<Vec<String>>,
        ctx: &VaultKitContext<'_>,
    ) -> Task<Message> {
        if self.flow.sealed.is_some()
            || !kit_step::password_ready(
                &self.password,
                &self.confirm,
                self.acknowledged,
                &kit_identity(ctx),
            )
        {
            self.scrub();
            self.step = VaultKitStep::Kit(KitStep::Password);
            return Task::none();
        }
        let password = std::mem::replace(&mut self.password, Zeroizing::new(String::new()));
        self.scrub();

        // A kit Connect is to hold is sealed to the Cube's Connect id, by
        // the account signed in now. Signed out since the step started: a
        // file only.
        let registration = match (ctx.account, ctx.server_cube_id) {
            (Some(account), Some(id)) if self.flow.connect_plan && ctx.client.is_some() => {
                Some((account, id))
            }
            _ => {
                self.flow.connect_plan = false;
                None
            }
        };
        let to = match registration {
            Some((_, id)) => SealTo::Connect(id),
            None => SealTo::Local(ctx.cube.id.clone()),
        };
        let cube = SeedBlobCube {
            uuid: ctx.cube.id.clone(),
            name: ctx.cube.name.clone(),
            network: settings::network_to_api_string(ctx.cube.network),
            created_at: chrono::DateTime::<chrono::Utc>::from_timestamp(ctx.cube.created_at, 0)
                .map(|t| t.to_rfc3339())
                .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string()),
            lightning_address: ctx.cache.lightning_address.clone(),
        };
        let wallet = RecoveredWalletBlob::Vault(self.descriptor.clone());
        let generation = self.flow.generation;
        self.flow.error = None;
        self.step = VaultKitStep::Kit(KitStep::Packing);
        Task::perform(
            async move {
                let seed = SeedBlob {
                    version: BLOB_VERSION,
                    cube,
                    mnemonic: SeedBlobMnemonic {
                        phrase: words.join(" "),
                        language: "en".to_string(),
                    },
                };
                drop(words);
                let kit = seal(seed, Some(wallet), password, to, chrono::Utc::now()).await?;
                Ok::<Sealed, PackFailure>(Sealed {
                    kit,
                    registration,
                    connect_unreachable: false,
                })
            },
            move |result| {
                to_app(VaultKitMessage::Flow(KitFlowMessage::Sealed(
                    generation, result,
                )))
            },
        )
    }

    fn save_to_connect(&mut self, ctx: &VaultKitContext<'_>) -> Task<Message> {
        // Only the account the kit was sealed for may hold it.
        let client = match (ctx.client.clone(), self.flow.registration()) {
            (Some(client), Some((account, _))) if ctx.account == Some(account) => Some(client),
            _ => None,
        };
        let generation = self.flow.generation;
        match self.flow.begin_connect_copy(client) {
            Some(request) => Task::perform(request, move |result| {
                to_app(VaultKitMessage::Flow(KitFlowMessage::ConnectSaved(
                    generation, result,
                )))
            }),
            None => Task::none(),
        }
    }

    fn save_file(&mut self, ctx: &VaultKitContext<'_>) -> Task<Message> {
        let name = localized_file_name(&ctx.cube.name, chrono::Local::now().date_naive());
        let generation = self.flow.generation;
        match self.flow.begin_file_save(name) {
            Some(save) => Task::perform(save, move |result| {
                to_app(VaultKitMessage::Flow(KitFlowMessage::FileSaved(
                    generation, result,
                )))
            }),
            None => Task::none(),
        }
    }

    /// Something is in flight that must land before the step can close.
    fn busy(&self) -> bool {
        self.flow.busy()
            || self.pin_attempt.is_some()
            || self.reauth_pending
            || self.step == VaultKitStep::Kit(KitStep::Packing)
    }

    /// The step, over the open Cube's window.
    pub fn view<'a>(
        &'a self,
        cube_name: &'a str,
        email: Option<String>,
        chain: ChainId,
        tier: AccountTier,
        connect_able: bool,
        light: bool,
    ) -> Element<'a, view::Message> {
        let kit = KitView {
            password: &self.password,
            confirm: &self.confirm,
            acknowledged: self.acknowledged,
            kit: &self.flow,
            connect_able,
            passkey: self.passkey,
            cube_name,
            email,
            chain,
            tier,
            saving: false,
            mode: self.mode(),
        };
        let content = match self.step {
            VaultKitStep::Intro => self.intro(connect_able),
            VaultKitStep::Skip => self.skip(connect_able),
            VaultKitStep::Unlock => self.unlock(),
            VaultKitStep::Kit(step) => {
                kit_step::step_view(step, &kit).unwrap_or_else(|| self.intro(connect_able))
            }
        };
        // Closing asks the skip question before any copy is saved, and leaves
        // after one is.
        let close = (!self.busy()).then(|| view::Message::VaultKit(VaultKitMessage::Close));
        let close = match self.step {
            VaultKitStep::Kit(KitStep::Done) | VaultKitStep::Intro | VaultKitStep::Skip => close,
            _ if self.flow.any_saved() => close,
            // Mid-step without a saved copy: back to the Intro's Skip first.
            _ => None,
        };
        let header = restore_frame::sheet_header(
            coincube_ui::locale::copy(crate::installer::CREATE_VAULT_TITLE),
            restore_frame::network_chip(chain, light),
            restore_frame::close_plain(close),
        );
        let body = scrollable(
            Container::new(Container::new(content).width(Length::Fill).max_width(640))
                .padding([24, 28])
                .width(Length::Fill)
                .center_x(Length::Fill),
        )
        .height(Length::Fill);
        restore_frame::standalone(
            chain,
            restore_frame::sheet(header, restore_frame::region(None, body.into(), None), None),
        )
    }

    /// "Update your Recovery Kit", or for a Cube with no kit yet, the
    /// creation step's "Create your Recovery Kit".
    fn intro<'a>(&self, connect_able: bool) -> Element<'a, view::Message> {
        let (heading, lead) = if self.unchecked {
            // Whether that kit lacks this Vault is not known yet.
            (CopyText::VaultKitTitle, CopyText::VaultKitSaveBody)
        } else if self.had_kit {
            (CopyText::VaultKitTitle, CopyText::VaultKitBody)
        } else {
            (CopyText::NewCubeKitTitle, CopyText::NewCubeKitBody)
        };
        Column::new()
            .spacing(12)
            .push(crumb(self.mode(), None))
            .push(title(heading, None))
            .push(kit_step::body(lead.get()))
            .push(self.change())
            .push(Space::new().height(12))
            .push(self.intro_footer(connect_able, CopyText::VaultKitSkip, VaultKitMessage::Skip))
            .into()
    }

    /// The skip question. A Cube with no kit is told what skipping leaves
    /// it with: no kit for the Cube or the Vault.
    fn skip<'a>(&self, connect_able: bool) -> Element<'a, view::Message> {
        let (heading, lead) = if self.had_kit {
            (CopyText::VaultKitSkipTitle, CopyText::VaultKitSkipBody)
        } else {
            (CopyText::VaultKitSkip, CopyText::KitMissingWithVault)
        };
        Column::new()
            .spacing(12)
            .push(crumb(self.mode(), None))
            .push(title(heading, None))
            .push(kit_step::body(lead.get()))
            .push(Space::new().height(12))
            .push(self.intro_footer(
                connect_able,
                CopyText::VaultKitSkipConfirm,
                VaultKitMessage::ConfirmSkip,
            ))
            .into()
    }

    /// The Intro's and the skip question's footer: the way out on the left,
    /// the way in as the one primary: "Update Recovery Kit", or the creation
    /// step's own button for a Cube with no kit.
    fn intro_footer<'a>(
        &self,
        connect_able: bool,
        left: CopyText,
        on_left: VaultKitMessage,
    ) -> Element<'a, view::Message> {
        let start = if self.had_kit {
            CopyText::VaultKitUpdate
        } else if connect_able {
            CopyText::KitStepContinue
        } else {
            CopyText::ChooseAPassword
        };
        footer(
            Some(secondary(
                KIT_BACK_ID,
                left,
                Some(view::Message::VaultKit(on_left)),
            )),
            None,
            Some(primary(
                KIT_PRIMARY_ID,
                start,
                Some(view::Message::VaultKit(VaultKitMessage::Update)),
            )),
        )
    }

    /// The change the step makes: Partial (a Vault no kit holds), or No
    /// kit, to Full.
    fn change<'a>(&self) -> Element<'a, view::Message> {
        let before = self
            .mode()
            .badge_before()
            .unwrap_or(KitBadge::PartialVaultNotCovered);
        Row::new()
            .spacing(8)
            .align_y(Alignment::Center)
            .push(kit_badge::badge(before))
            .push(
                icon::arrow_right()
                    .size(14)
                    .style(theme::design::text::muted),
            )
            .push(kit_badge::badge(KitBadge::Full))
            .into()
    }

    /// The seed unlock: the Cube PIN, or the passkey prompt.
    fn unlock(&self) -> Element<'_, view::Message> {
        let cancel = secondary(
            KIT_BACK_ID,
            CopyText::Cancel,
            Some(<view::Message as KitHostMessage>::password(
                RecoveryKitMessage::Cancel,
            )),
        );
        if self.passkey {
            let mut column = Column::new().spacing(12).push(kit_step::waiting(
                crumb(self.mode(), None),
                CopyText::KitPkTitle.get(),
                CopyText::KitPkBody.get(),
            ));
            let retry = match &self.pin_error {
                Some(error) => {
                    column =
                        column.push(toned(coincube_ui::locale::notice(error.clone()), Tone::Bad));
                    Some(primary(
                        KIT_PRIMARY_ID,
                        CopyText::KitTryAgain,
                        Some(<view::Message as KitHostMessage>::password(
                            RecoveryKitMessage::SubmitPassword,
                        )),
                    ))
                }
                None => {
                    column = column.push(
                        design::caption(CopyText::KitPkWait.get())
                            .style(theme::design::text::muted),
                    );
                    None
                }
            };
            return column
                .push(Space::new().height(12))
                .push(footer(Some(cancel), None, retry))
                .into();
        }
        let mut column = Column::new()
            .spacing(12)
            .push(crumb(self.mode(), None))
            .push(title(CopyText::ConfirmYourCubePin, None))
            .push(kit_step::body(CopyText::KitPinBody.get()))
            .push(self.pin.face_view().map(|m| {
                <view::Message as KitHostMessage>::password(RecoveryKitMessage::PinInput(m))
            }));
        if let Some(error) = &self.pin_error {
            column = column.push(toned(coincube_ui::locale::notice(error.clone()), Tone::Bad));
        }
        column
            .push(Space::new().height(12))
            .push(footer(
                Some(cancel),
                None,
                Some(primary(
                    KIT_PRIMARY_ID,
                    CopyText::Unlock,
                    (self.pin.is_complete() && self.pin_attempt.is_none()).then(|| {
                        <view::Message as KitHostMessage>::password(RecoveryKitMessage::VerifyPin)
                    }),
                )),
            ))
            .into()
    }
}

#[cfg(test)]
mod tests;
