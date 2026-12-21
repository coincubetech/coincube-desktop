//! Cube creation's last step: "Create your Recovery Kit" (CDSK-33).
//!
//! The user chooses a recovery password once, the seed is sealed once
//! ([`kit_file::pack`]) and that one pack feeds both places a kit can be kept:
//! a `.cubekit` file, on every plan and with no Connect account, and, on Pro
//! and Estate while signed in, a copy on Connect.
//!
//! The step's state machine, its sealing, file and Connect tasks and its
//! screens after the Intro are shared with Vault creation's "Update your
//! Recovery Kit" in [`super::kit_step`]. This module is the Launcher's host
//! for them: where the step lives on [`Home`], the Cube registration the
//! seal makes, the Intro, and what the step writes onto the new Cube.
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
//! it. It is never sent, logged or put in an error. Only an isolated signed
//! Testnet4 QA creation may retain it in Keychain. The pack runs on
//! a blocking thread (Argon2id at 256 MiB), never on the UI thread.

use std::path::Path;

#[cfg(test)]
use coincube_ui::theme;
use coincube_ui::{
    locale::Text as CopyText,
    widget::{Column, Container, Element},
};
use iced::{
    widget::{Id, Space},
    Length, Task,
};
use zeroize::Zeroizing;

use super::kit_step::{
    self, body, crumb, footer, localized_file_name, primary, seal, secondary, title,
    KitHostMessage, KitMode, KitRoute, KitView, SealTo, KIT_CANCEL_ID, KIT_PRIMARY_ID,
};
#[cfg(test)]
use super::kit_step::{
    classify_refusal, folder_label, password_strong_enough, refusal_line, write_kit_file,
};
#[cfg(test)]
pub use super::kit_step::{ConnectCopy, ConnectCopySaved, ConnectRefusal, KitFileSaved};
pub use super::kit_step::{
    KitFlow as CreationKit, KitFlowMessage as CreationKitMessage, KitStep, PackFailure, Sealed,
};
use super::{create_journey_focus, CreationBackupStep, Home, Message, ViewMessage};
#[cfg(test)]
use crate::app::settings::KitBadge;
use crate::app::settings::{self, global::AccountTier, ConnectKitHolds, CubeSettings};
use crate::app::view::RecoveryKitMessage;
#[cfg(any(test, all(feature = "integration-tests", target_os = "macos")))]
use crate::chain::ChainId;
#[cfg(test)]
use crate::services::coincube::CoincubeError;
use crate::services::coincube::RegisterCubeRequest;
#[cfg(test)]
use crate::services::recovery::{kit_file, KitCubeId, PackedKit};
use crate::services::recovery::{SeedBlob, SeedBlobCube, SeedBlobMnemonic, BLOB_VERSION};
use crate::services::unlock::creation_gate;

/// The kit screens of Cube creation: [`kit_step::KitView`] in create mode.
pub(super) type CreationKitView<'a> = KitView<'a>;

impl KitHostMessage for ViewMessage {
    fn flow(msg: CreationKitMessage) -> Self {
        ViewMessage::CreationKitFlow(msg)
    }

    fn password(msg: RecoveryKitMessage) -> Self {
        ViewMessage::CreationKit(msg)
    }

    fn focus(id: Id) -> Self {
        create_journey_focus(id)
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

impl Home {
    /// Whether the kit flow offers Connect now: Pro or Estate, signed in.
    pub(super) fn kit_connect_able(&self) -> bool {
        matches!(self.account_tier, AccountTier::Pro | AccountTier::Estate)
            && self.connect_account.authenticated_client().is_some()
            && self.connect_account_id().is_some()
    }

    #[cfg(all(feature = "integration-tests", target_os = "macos"))]
    pub(super) fn is_initial_qa_kit(&self) -> bool {
        self.network == ChainId::Testnet4
            && self.connect_account.authenticated_client().is_none()
            && crate::qa_recovery_controls::initial_kit_filename().is_some()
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

    /// The step's own messages, through the shared state machine.
    pub(super) fn update_creation_kit_flow(&mut self, msg: CreationKitMessage) -> Task<Message> {
        let Some(step) = self.kit_step() else {
            return Task::none();
        };
        match self.creation_kit.route(step, msg) {
            KitRoute::None | KitRoute::FileSaved(_) => Task::none(),
            KitRoute::Go(next) => {
                self.set_kit_step(next);
                Task::none()
            }
            KitRoute::Scrub(next) => {
                self.scrub_creation_kit();
                self.set_kit_step(next);
                Task::none()
            }
            KitRoute::Start => {
                self.creation_kit.connect_plan = self.kit_connect_able();
                let next = self.creation_kit.start_step();
                self.set_kit_step(next);
                Task::none()
            }
            KitRoute::SaveToConnect => self.save_kit_to_connect(),
            KitRoute::ConnectSaved(saved) => {
                let account = self
                    .creation_kit
                    .registration()
                    .map(|(account, _)| account)
                    .unwrap_or_default();
                self.creation_kit_evidence = Some((account, saved.evidence));
                Task::none()
            }
            KitRoute::SaveFile => self.save_kit_file(),
            KitRoute::Finish => self.finish_creation_backup(),
        }
    }

    /// Cancel on the password step: back to where it was opened from, with
    /// the password scrubbed.
    pub(super) fn cancel_kit_password(&mut self) {
        self.scrub_creation_kit();
        self.set_kit_step(self.creation_kit.password_cancel_step());
    }

    /// "Create Recovery Kit": check the password, move it into the sealing
    /// task and seal the kit off the UI thread.
    pub(super) fn start_kit_seal(&mut self) -> Task<Message> {
        if self.kit_step() != Some(KitStep::Password) || self.creation_kit.sealed.is_some() {
            return Task::none();
        }
        // The same rule the button applies; the message has other ways in.
        if !kit_step::password_ready(
            &self.creation_kit_password,
            &self.creation_kit_confirm,
            self.creation_kit_acknowledged,
            &self.creation_kit_identity(),
        ) {
            return Task::none();
        }
        let cube_id = *self.pending_cube_id.get_or_insert_with(uuid::Uuid::new_v4);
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
        #[cfg(all(feature = "integration-tests", target_os = "macos"))]
        let qa_password = self.is_initial_qa_kit().then(|| password.clone());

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
                let to = match registration {
                    Some((_, id)) => SealTo::Connect(id),
                    None => SealTo::Local(cube_uuid),
                };
                // `seed` and `password` drop when the seal ends, whatever
                // the result.
                let kit = seal(seed, None, password, to, created_at).await?;
                #[cfg(all(feature = "integration-tests", target_os = "macos"))]
                if let Some(password) = qa_password {
                    if crate::qa_recovery_controls::retain_creation_credential(
                        cube_id,
                        crate::qa_recovery_controls::CreationCredential::RecoveryPassword,
                        password.as_bytes(),
                    ) != Some(true)
                    {
                        return Err(PackFailure::Seal);
                    }
                }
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

    fn save_kit_to_connect(&mut self) -> Task<Message> {
        // Only the account that registered the Cube may hold its copy.
        let client = match (
            self.connect_account.authenticated_client(),
            self.creation_kit.registration(),
        ) {
            (Some(client), Some((account, _))) if self.connect_account_id() == Some(account) => {
                Some(client)
            }
            _ => None,
        };
        let generation = self.creation_kit.generation;
        match self.creation_kit.begin_connect_copy(client) {
            Some(request) => Task::perform(request, move |result| {
                Message::View(ViewMessage::CreationKitFlow(
                    CreationKitMessage::ConnectSaved(generation, result),
                ))
            }),
            None => Task::none(),
        }
    }

    fn save_kit_file(&mut self) -> Task<Message> {
        let write: fn(&Path, &[u8]) -> std::io::Result<()> = kit_step::write_kit_file;
        let name = localized_file_name(
            self.create_cube_name.value.trim(),
            chrono::Local::now().date_naive(),
        );
        #[cfg(all(feature = "integration-tests", target_os = "macos"))]
        let qa_filename = self
            .is_initial_qa_kit()
            .then(crate::qa_recovery_controls::initial_kit_filename)
            .flatten();
        #[cfg(all(feature = "integration-tests", target_os = "macos"))]
        let (name, write) = match qa_filename {
            Some(filename) => (
                filename.to_owned(),
                crate::qa_recovery_controls::export_initial_kit
                    as fn(&Path, &[u8]) -> std::io::Result<()>,
            ),
            None => (name, write),
        };
        let generation = self.creation_kit.generation;
        match self.creation_kit.begin_file_save_with(name, write) {
            Some(save) => Task::perform(save, move |result| {
                Message::View(ViewMessage::CreationKitFlow(CreationKitMessage::FileSaved(
                    generation, result,
                )))
            }),
            None => Task::none(),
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

    /// What the kit password is scored against (CDSK-79 D7).
    fn creation_kit_identity(&self) -> Vec<String> {
        crate::services::recovery::identity_inputs(
            self.connect_account.session_email().as_deref(),
            self.create_cube_name.value.trim(),
        )
    }

    /// Everything the kit screens read.
    pub(super) fn creation_kit_view(&self) -> CreationKitView<'_> {
        KitView {
            password: &self.creation_kit_password,
            confirm: &self.creation_kit_confirm,
            acknowledged: self.creation_kit_acknowledged,
            kit: &self.creation_kit,
            connect_able: self.kit_connect_able(),
            passkey: self.creating_passkey_cube(),
            cube_name: self.create_cube_name.value.trim(),
            email: self.connect_account.session_email(),
            chain: self.network,
            tier: self.account_tier,
            saving: self.creating_cube,
            mode: KitMode::Create,
        }
    }
}

/// The screen for `step`.
pub(super) fn creation_kit_view<'a>(
    step: KitStep,
    view: CreationKitView<'a>,
) -> Element<'a, ViewMessage> {
    let content = kit_step::step_view(step, &view).unwrap_or_else(|| intro(&view));
    Container::new(content)
        .width(Length::Fill)
        .max_width(640)
        .into()
}

fn intro<'a>(view: &CreationKitView<'a>) -> Element<'a, ViewMessage> {
    let mut column = Column::new()
        .spacing(12)
        .push(crumb(KitMode::Create, None))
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
                Some(ViewMessage::CreationKitFlow(CreationKitMessage::Start)),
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
        assert_eq!(
            refusal(403, "PLAN_ESTATE_REQUIRED"),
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
        assert!(!password_strong_enough(
            &Zeroizing::new("aaaaaaaaaaaa".into()),
            &[]
        ));
        assert!(password_strong_enough(&Zeroizing::new(STRONG.into()), &[]));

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
