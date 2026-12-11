//! Import or restore's kit file path, up to the password: choosing the
//! `.cubekit` file and reading its plain header. A file that is not a kit, a
//! kit from a newer version and a kit for another network are refused here,
//! before any password is asked for. A kit that reads goes to the installer
//! (`UserFlow::RestoreFromRecoveryKitFile`), which asks for the password and
//! restores. No Connect session is read or used on this path.

use coincube_ui::locale::copy as localized_copy;
use coincube_ui::localized_format;
use coincube_ui::{
    component::{button, text::*},
    theme,
    widget::{action::Action as FocusableAction, Column, Container, Element, Row},
};
use iced::{advanced::widget::Id, widget::Space, Alignment, Length, Task};

use super::{create_journey_focus, restore_frame, Home, Message, State, ViewMessage};
use crate::chain::{ChainId, ChainIdExt};
use crate::installer::{
    step::recovery_kit_file_restore::{header_refusal, KitFileCubeLimit, Refusal},
    KitFileSource, UserFlow,
};
use crate::services::recovery::{KitFileError, KitFileHeader, KIT_FILE_EXTENSION};

pub(super) const CHOOSE_ID: &str = "tenshu.restore:kit-file:choose";
pub(super) const OTHER_ID: &str = "tenshu.restore:kit-file:other";
pub(super) const CANCEL_ID: &str = "tenshu.restore:kit-file:cancel";
pub(super) const SWITCH_ID: &str = "tenshu.restore:kit-file:switch";
pub(super) const CONTINUE_ID: &str = "tenshu.restore:kit-file:continue";

/// The file a pick read, or why it was not read as a kit.
pub type KitFileRead = Result<(KitFileSource, KitFileHeader), KitFileError>;

#[derive(Debug, Clone)]
pub enum KitFileMessage {
    /// Opens the path at its file step.
    Show,
    /// Opens the system file dialog.
    Choose,
    /// The dialog's answer: `None` when it was dismissed.
    Chosen(Option<KitFileRead>),
    /// Go on to the password on this network, switching to it first when
    /// the kit is for another one.
    RestoreOn(ChainId),
}

/// The kit file path's file step.
#[derive(Debug, Default)]
pub(super) struct KitFilePick {
    /// The file dialog is open or the chosen file is being read.
    choosing: bool,
    /// Why the last file chosen is not restored.
    refused: Option<Refusal>,
    /// A kit that read. It waits here only while the Launcher is on another
    /// network than the kit's.
    kit: Option<(KitFileSource, KitFileHeader)>,
}

impl Home {
    /// Whether the kit file path can open on the current network. This
    /// build's Bitcoin Blake2b Cubes come back through Connect alone.
    /// The kit file path opens where it is not closed on this network and
    /// the plan has a Cube slot left, as Import and the phrase restore. The
    /// installer's step checks the limit again from disk once the kit opens.
    ///
    /// The path cannot know which kit will be picked: a kit for a Cube
    /// Connect already lists adds no Cube. So only Cubes on this device can
    /// close it; a plan full only once Connect-only Cubes are counted leaves
    /// it open, and the step decides on the kit it opens. An unknown count
    /// leaves it open too: the step counts from disk.
    pub(super) fn can_start_kit_file_restore(&self) -> bool {
        self.kit_file_restore_reason().is_none()
            && !self
                .cube_usage(self.network)
                .0
                .is_some_and(|local| local >= self.cube_limit())
    }

    /// The ids of the Cubes Connect lists on `chain` that are not on this
    /// device, as the Launcher holds them.
    fn connect_only_ids(&self, chain: ChainId) -> Vec<String> {
        let network = crate::app::settings::network_to_api_str(chain);
        self.remote_cubes
            .iter()
            .filter(|cube| cube.network == network)
            .map(|cube| cube.uuid.clone())
            .collect()
    }

    pub(super) fn kit_file_restore_reason(&self) -> Option<&'static str> {
        self.network
            .is_blake2b()
            .then_some("Not yet on Bitcoin Blake2b in this build.")
    }

    /// The network a waiting kit is for, when the Launcher can switch to
    /// it from here: one its network menu lists, and not Bitcoin Blake2b.
    fn kit_file_switch(&self, header: &KitFileHeader) -> Option<ChainId> {
        ChainId::from_api_str(&header.network).filter(|chain| {
            *chain != self.network
                && !chain.is_blake2b()
                && (self.developer_mode || *chain == ChainId::Bitcoin)
                && self.chain_availability(*chain).is_available()
        })
    }

    pub(super) fn update_restore_kit_file(&mut self, message: KitFileMessage) -> Task<Message> {
        match message {
            KitFileMessage::Show => {
                let leaving_phrase = self.showing_local_restore();
                if self.creating_cube
                    || self.kit_file_restore_reason().is_some()
                    || !self.can_start_kit_file_restore()
                    || !(leaving_phrase
                        || matches!(self.state, State::Cubes { .. } | State::NoCube { .. }))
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
                self.restore_phone = false;
                self.restore_recover_vault = false;
                self.restore_kit_file = Some(KitFilePick::default());
                if let State::Cubes { create_cube, .. } | State::NoCube { create_cube } =
                    &mut self.state
                {
                    *create_cube = true;
                }
                self.error = None;
                reload
            }
            KitFileMessage::Choose => {
                let Some(pick) = &mut self.restore_kit_file else {
                    return Task::none();
                };
                if pick.choosing {
                    return Task::none();
                }
                pick.choosing = true;
                // Named here, where the accepted language is in scope.
                let filter = localized_copy("COINCUBE Recovery Kit").to_owned();
                Task::perform(choose_kit_file(filter), |read| {
                    Message::View(ViewMessage::RestoreKitFile(KitFileMessage::Chosen(read)))
                })
            }
            KitFileMessage::Chosen(read) => {
                let Some(pick) = &mut self.restore_kit_file else {
                    return Task::none();
                };
                pick.choosing = false;
                match read {
                    // The dialog was dismissed: the step stays as it was.
                    None => Task::none(),
                    Some(Err(error)) => {
                        pick.kit = None;
                        pick.refused = Some(header_refusal(&error));
                        Task::none()
                    }
                    Some(Ok(kit)) => {
                        pick.refused = None;
                        pick.kit = Some(kit);
                        // A kit for this network goes straight on.
                        self.restore_kit_file_on(self.network)
                    }
                }
            }
            KitFileMessage::RestoreOn(chain) => self.restore_kit_file_on(chain),
        }
    }

    /// Starts the installer on the waiting kit when `chain` is the kit's
    /// network, switching the Launcher to it first when it is another.
    fn restore_kit_file_on(&mut self, chain: ChainId) -> Task<Message> {
        let Some((kit, header)) = self
            .restore_kit_file
            .as_ref()
            .and_then(|pick| pick.kit.clone())
        else {
            return Task::none();
        };
        if self.kit_file_restore_reason().is_some() || header.network != chain.api_str() {
            // Not this kit's network: it waits, and the step says why.
            return Task::none();
        }
        let switch = if chain == self.network {
            Task::none()
        } else if self.kit_file_switch(&header) == Some(chain) {
            self.update_inner(Message::View(ViewMessage::SelectNetwork(chain)))
        } else {
            return Task::none();
        };
        if self.network != chain {
            // The switch was refused; its reason is on screen.
            return switch;
        }
        let datadir = self.datadir_path.clone();
        // The plan's limit goes with the kit. The step counts this
        // network's Cubes from disk once the kit opens, after it has seen
        // whether the kit's Cube is already here, so a count the Launcher
        // has not read yet (just switched) or that went stale does not
        // decide.
        let limit = KitFileCubeLimit {
            limit: self.cube_limit(),
            remote_ids: self.connect_only_ids(chain),
            tier: self.account_tier,
            signed_in: self.connect_account.authenticated_client().is_some(),
            user_id: self.connect_account.user.as_ref().map(|user| user.id),
        };
        // No Connect client: this restore needs none and is handed none.
        Task::batch([
            switch,
            Task::done(Message::Install(
                datadir,
                chain,
                UserFlow::RestoreFromRecoveryKitFile { kit, limit },
                None,
            )),
        ])
    }

    /// The kit file path's file step: Choose kit file, and why a chosen
    /// file is not restored.
    pub(super) fn restore_kit_file_view(&self) -> Element<ViewMessage> {
        let Some(pick) = &self.restore_kit_file else {
            return Space::new().into();
        };
        let choose = |id: &'static str, label: &'static str, primary: bool| {
            let press =
                (!pick.choosing).then_some(ViewMessage::RestoreKitFile(KitFileMessage::Choose));
            if primary {
                button::primary_action(id, None, label, create_journey_focus)
            } else {
                button::secondary_action(id, None, label, create_journey_focus)
            }
            .width(Length::Shrink)
            .on_press_maybe(press)
        };
        let column = Column::new()
            .spacing(16)
            .max_width(640)
            .push(h4_bold(localized_copy("Restore from a Recovery Kit file")));
        // The header's network menu can bring a step that is already open
        // to a network the path is closed on: it then says so, and offers
        // no file to choose and nowhere to switch.
        if let Some(why) = self.kit_file_restore_reason() {
            return column
                .push(restore_frame::note(
                    restore_frame::NoteTone::Warn,
                    localized_copy(why).to_owned(),
                    true,
                ))
                .into();
        }
        let Some((kit, header)) = &pick.kit else {
            // No kit yet, or a file that is not one.
            return column
                .push(
                    p2_regular(localized_copy(
                        "You'll need the file and its recovery password.",
                    ))
                    .style(theme::text::secondary),
                )
                .push(pick.refused.as_ref().map(|refused| {
                    restore_frame::note(
                        restore_frame::NoteTone::Bad,
                        refused.message(self.network),
                        true,
                    )
                }))
                .push(choose(CHOOSE_ID, localized_copy("Choose kit file…"), true))
                .into();
        };
        // A kit that read and is still here is for another network.
        column
            .push(restore_frame::kit_file_card(
                kit.name().to_owned(),
                Some(restore_frame::kit_file_meta(header)),
                Some(choose(OTHER_ID, localized_copy("Choose another file"), false).into()),
            ))
            .push((header.network != self.network.api_str()).then(|| {
                restore_frame::note(
                    restore_frame::NoteTone::Bad,
                    Refusal::wrong_network(&header.network, self.network),
                    true,
                )
            }))
            .into()
    }

    /// The file step's footer: Cancel, and the one way on when a kit waits.
    pub(super) fn restore_kit_file_footer(&self) -> Option<Element<ViewMessage>> {
        let pick = self.restore_kit_file.as_ref()?;
        let cancel = button::secondary_action(
            CANCEL_ID,
            None,
            localized_copy("Cancel"),
            create_journey_focus,
        )
        .width(Length::Shrink)
        .on_press(ViewMessage::ShowRestoreHub);
        let waiting = pick
            .kit
            .as_ref()
            .filter(|_| self.kit_file_restore_reason().is_none());
        let on: Option<Element<ViewMessage>> = waiting.and_then(|(_, header)| {
            if header.network == self.network.api_str() {
                // The header's network menu brought the Launcher to the
                // kit's network.
                Some(
                    button::primary_action(
                        CONTINUE_ID,
                        None,
                        localized_copy("Continue"),
                        create_journey_focus,
                    )
                    .width(Length::Shrink)
                    .on_press(ViewMessage::RestoreKitFile(KitFileMessage::RestoreOn(
                        self.network,
                    )))
                    .into(),
                )
            } else {
                self.kit_file_switch(header).map(|chain| {
                    // The primary button with a label made at run time:
                    // `button::primary_action` takes a static one.
                    FocusableAction::new(
                        Id::new(SWITCH_ID),
                        Container::new(
                            iced::widget::text(localized_format!(
                                "Switch to {}",
                                "Cambiar a {}",
                                chain.label()
                            ))
                            .font(coincube_ui::font::MEDIUM)
                            .align_y(Alignment::Center),
                        )
                        .padding(5),
                        create_journey_focus,
                    )
                    .style(theme::button::primary)
                    .on_press(ViewMessage::RestoreKitFile(KitFileMessage::RestoreOn(
                        chain,
                    )))
                    .into()
                })
            }
        });
        Some(
            Row::new()
                .align_y(Alignment::Center)
                .push(cancel)
                .push(Space::new().width(Length::Fill))
                .push(on)
                .into(),
        )
    }
}

/// Asks for a kit file and reads it. `None` when the dialog is dismissed.
/// `filter` names the dialog's file type.
async fn choose_kit_file(filter: String) -> Option<KitFileRead> {
    let handle = rfd::AsyncFileDialog::new()
        .add_filter(filter, &[KIT_FILE_EXTENSION])
        .pick_file()
        .await?;
    let path = handle.path().to_path_buf();
    // The size is checked before the file is read, and the read is off the
    // UI thread.
    Some(
        tokio::task::spawn_blocking(move || KitFileSource::read(&path))
            .await
            .unwrap_or(Err(KitFileError::NotAKitFile)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::home::tests::{home as new_home, signed_in_home};
    use crate::installer::step::recovery_kit_file_restore::tests as fixtures;
    use coincube_ui::locale::{english_leaks, render_in, Language};

    fn kit(network: ChainId, full: bool) -> (KitFileSource, KitFileHeader) {
        let kit = fixtures::kit_source(network.api_str(), full);
        let header = kit.header().unwrap();
        (kit, header)
    }

    fn at_file_step(mut home: Home) -> Home {
        home.network = ChainId::Bitcoin;
        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        let _ = home.update(Message::View(ViewMessage::RestoreKitFile(
            KitFileMessage::Show,
        )));
        assert!(home.restore_kit_file.is_some() && home.restore_hub);
        home
    }

    /// Runs a task to its messages, as the iced runtime would.
    async fn outputs(task: Task<Message>) -> Vec<Message> {
        use iced_runtime::futures::futures::StreamExt;
        let Some(stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        stream
            .filter_map(|action| async move {
                match action {
                    iced_runtime::Action::Output(message) => Some(message),
                    _ => None,
                }
            })
            .collect()
            .await
    }

    async fn chosen(home: &mut Home, read: Option<KitFileRead>) -> Vec<Message> {
        outputs(home.update(Message::View(ViewMessage::RestoreKitFile(
            KitFileMessage::Chosen(read),
        ))))
        .await
    }

    /// The installs a batch of messages starts: (network, has a Connect
    /// client, is the kit file restore).
    fn installs(messages: &[Message]) -> Vec<(ChainId, bool, bool)> {
        messages
            .iter()
            .filter_map(|message| match message {
                Message::Install(_, chain, flow, client) => Some((
                    *chain,
                    client.is_some(),
                    matches!(flow, UserFlow::RestoreFromRecoveryKitFile { .. }),
                )),
                _ => None,
            })
            .collect()
    }

    /// The step's texts in English and in Spanish, with nothing English
    /// left in the step's own body and footer. The path list beside it is
    /// the Launcher's and is not checked here.
    async fn shown(home: &Home) -> [Vec<String>; 2] {
        let english = restore_frame::rendered_labels(home.create_journey_frame()).await;
        let view = render_in(Language::Spanish, || home.create_journey_frame());
        let spanish = restore_frame::rendered_labels(view).await;
        let step = render_in(Language::Spanish, || {
            Column::new()
                .push(home.restore_kit_file_view())
                .push(home.restore_kit_file_footer())
        });
        let step = restore_frame::rendered_labels(step.into()).await;
        assert!(!step.is_empty());
        let leaks = english_leaks(
            step.iter()
                .map(String::as_str)
                // The file's own name is data, not copy.
                .filter(|text| !text.ends_with(".cubekit")),
        );
        assert!(leaks.is_empty(), "{:?}", leaks);
        [english, spanish]
    }

    fn has(labels: &[String], wanted: &str) -> bool {
        labels.iter().any(|label| label == wanted)
    }

    /// The Overview's row opens the file step, signed out, with its one
    /// primary button and Cancel back to the Overview.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_overview_row_opens_the_file_step_signed_out() {
        let mut home = new_home();
        home.network = ChainId::Bitcoin;
        home.state = State::NoCube { create_cube: false };
        assert!(!home.connect_account.is_authenticated());
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        let pressed = crate::home::launcher_catalog::tests::press_in_journey(
            &home,
            crate::home::RESTORE_START_FILE_ID,
        );
        assert!(
            matches!(
                pressed.as_slice(),
                [ViewMessage::RestoreKitFile(KitFileMessage::Show)]
            ),
            "{:?}",
            pressed
        );
        for message in pressed {
            let _ = home.update(Message::View(message));
        }
        assert!(home.restore_kit_file.is_some());

        let [english, spanish] = shown(&home).await;
        for label in [
            "Restore from a Recovery Kit file",
            "You'll need the file and its recovery password.",
            "Choose kit file…",
            "Cancel",
            "File",
            "Password",
        ] {
            assert!(has(&english, label), "{:?}: {:?}", label, english);
        }
        // No drop target is offered: the app has no file drop.
        assert!(!has(&english, "or drop it here"));
        for label in [
            "Restaurar desde un archivo del Kit de recuperación",
            "Necesitarás el archivo y su contraseña de recuperación.",
            "Elegir archivo del kit…",
            "Cancelar",
            "Archivo",
        ] {
            assert!(has(&spanish, label), "{:?}: {:?}", label, spanish);
        }

        // Choosing opens one dialog at a time.
        let pressed = crate::home::launcher_catalog::tests::press_in_journey(&home, CHOOSE_ID);
        assert!(matches!(
            pressed.as_slice(),
            [ViewMessage::RestoreKitFile(KitFileMessage::Choose)]
        ));
        home.restore_kit_file.as_mut().unwrap().choosing = true;
        assert!(
            crate::home::launcher_catalog::tests::press_in_journey(&home, CHOOSE_ID).is_empty()
        );
        // A dismissed dialog changes nothing.
        assert!(chosen(&mut home, None).await.is_empty());
        let pick = home.restore_kit_file.as_ref().unwrap();
        assert!(!pick.choosing && pick.kit.is_none() && pick.refused.is_none());

        // Cancel returns to the Overview.
        let pressed = crate::home::launcher_catalog::tests::press_in_journey(&home, CANCEL_ID);
        assert!(matches!(pressed.as_slice(), [ViewMessage::ShowRestoreHub]));
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        assert!(home.restore_kit_file.is_none() && home.restore_hub);
    }

    /// A kit for this network starts the installer's file restore at once,
    /// with no Connect client, signed in or out.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_kit_for_this_network_starts_the_restore_with_no_connect_client() {
        for (name, home) in [("signed out", new_home()), ("signed in", signed_in_home())] {
            let mut home = at_file_step(home);
            let started = chosen(&mut home, Some(Ok(kit(ChainId::Bitcoin, true)))).await;
            assert_eq!(
                installs(&started),
                [(ChainId::Bitcoin, false, true)],
                "{}",
                name
            );
            assert_eq!(home.network, ChainId::Bitcoin);
        }
    }

    /// Not a kit, and a kit from a newer version: the step says so, keeps
    /// no file and starts nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_that_cannot_be_restored_starts_nothing() {
        let cases = [
            (
                KitFileError::NotAKitFile,
                "This file isn't a COINCUBE Recovery Kit.",
                "Este archivo no es un Kit de recuperación de COINCUBE.",
            ),
            (
                KitFileError::Damaged,
                "This file isn't a COINCUBE Recovery Kit.",
                "Este archivo no es un Kit de recuperación de COINCUBE.",
            ),
            (
                KitFileError::UnsupportedVersion { found: 2 },
                "This kit was made by a newer version of COINCUBE.",
                "Este kit se creó con una versión más reciente de COINCUBE.",
            ),
        ];
        for (error, english_wanted, spanish_wanted) in cases {
            let mut home = at_file_step(new_home());
            let started = chosen(&mut home, Some(Err(error.clone()))).await;
            assert!(installs(&started).is_empty(), "{:?}", error);
            assert!(home.restore_kit_file.as_ref().unwrap().kit.is_none());
            let [english, spanish] = shown(&home).await;
            assert!(has(&english, english_wanted), "{:?}: {:?}", error, english);
            assert!(has(&english, "Choose kit file…"), "{:?}", english);
            assert!(has(&spanish, spanish_wanted), "{:?}: {:?}", error, spanish);
            // Nothing to go on with.
            for label in ["Continue", "Restore"] {
                assert!(!has(&english, label), "{:?}", english);
            }
            assert!(!english.iter().any(|l| l.starts_with("Switch to")));

            // A good kit next clears the refusal and starts the restore.
            let started = chosen(&mut home, Some(Ok(kit(ChainId::Bitcoin, false)))).await;
            assert_eq!(installs(&started), [(ChainId::Bitcoin, false, true)]);
        }
    }

    /// A kit for another network starts nothing. Where the Launcher can
    /// switch to that network, Switch does and goes on to the password.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_kit_for_another_network_waits_for_the_switch() {
        // Testnet4 is listed in developer mode only.
        let mut home = at_file_step(new_home());
        let started = chosen(&mut home, Some(Ok(kit(ChainId::Testnet4, true)))).await;
        assert!(installs(&started).is_empty());
        assert_eq!(home.network, ChainId::Bitcoin);
        let [english, spanish] = shown(&home).await;
        for label in [
            "This kit is for Testnet4, but you're restoring on Bitcoin.",
            "Family Cube Recovery Kit 2026-12-02.cubekit",
            "Choose another file",
            "Cancel",
        ] {
            assert!(has(&english, label), "{:?}: {:?}", label, english);
        }
        assert!(
            !english.iter().any(|l| l.starts_with("Switch to")),
            "no switch to a network this Launcher does not list: {:?}",
            english
        );
        assert!(has(
            &spanish,
            "Este kit es para Testnet4, pero estás restaurando en Bitcoin."
        ));
        // A stale press cannot switch either.
        let started = outputs(home.update(Message::View(ViewMessage::RestoreKitFile(
            KitFileMessage::RestoreOn(ChainId::Testnet4),
        ))))
        .await;
        assert!(installs(&started).is_empty());
        assert_eq!(home.network, ChainId::Bitcoin);

        // With the network listed, Switch is the step's one primary button.
        // The switch probes the new network's directory, so this Launcher
        // gets a real one: the fixture's is the working directory.
        let datadir = tempfile::tempdir().unwrap();
        let mut home = new_home();
        home.datadir_path = crate::dir::CoincubeDirectory::new(datadir.path().to_path_buf());
        home.developer_mode = true;
        home.refresh_displayed_networks();
        let mut home = at_file_step(home);
        let started = chosen(&mut home, Some(Ok(kit(ChainId::Testnet4, true)))).await;
        assert!(installs(&started).is_empty());
        let [english, spanish] = shown(&home).await;
        assert!(has(&english, "Switch to Testnet4"), "{:?}", english);
        assert!(has(&spanish, "Cambiar a Testnet4"), "{:?}", spanish);
        let pressed = crate::home::launcher_catalog::tests::press_in_journey(&home, SWITCH_ID);
        assert!(
            matches!(
                pressed.as_slice(),
                [ViewMessage::RestoreKitFile(KitFileMessage::RestoreOn(
                    ChainId::Testnet4
                ))]
            ),
            "{:?}",
            pressed
        );
        let started = outputs(home.update(Message::View(pressed[0].clone()))).await;
        assert_eq!(home.network, ChainId::Testnet4);
        assert_eq!(installs(&started), [(ChainId::Testnet4, false, true)]);

        // The header's network menu reaches the same place: the kit then
        // waits for Continue.
        let mut home = home_on_testnet4_with_bitcoin_kit().await;
        let [english, _] = shown(&home).await;
        assert!(has(
            &english,
            "This kit is for Bitcoin, but you're restoring on Testnet4."
        ));
        let _ = home.update(Message::View(ViewMessage::SelectNetwork(ChainId::Bitcoin)));
        assert_eq!(home.network, ChainId::Bitcoin);
        home.state = State::NoCube { create_cube: true };
        let [english, _] = shown(&home).await;
        assert!(!english.iter().any(|l| l.starts_with("This kit is for")));
        let pressed = crate::home::launcher_catalog::tests::press_in_journey(&home, CONTINUE_ID);
        let started = outputs(home.update(Message::View(pressed[0].clone()))).await;
        assert_eq!(installs(&started), [(ChainId::Bitcoin, false, true)]);
    }

    async fn home_on_testnet4_with_bitcoin_kit() -> Home {
        let mut home = new_home();
        home.developer_mode = true;
        home.refresh_displayed_networks();
        home.network = ChainId::Testnet4;
        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        let _ = home.update(Message::View(ViewMessage::RestoreKitFile(
            KitFileMessage::Show,
        )));
        let started = chosen(&mut home, Some(Ok(kit(ChainId::Bitcoin, false)))).await;
        assert!(installs(&started).is_empty());
        home
    }

    /// The path is closed on Bitcoin Blake2b: its row is greyed with the
    /// reason, and a stale press opens nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_kit_file_path_is_closed_on_bitcoin_blake2b() {
        let mut home = signed_in_home();
        crate::home::tests::enable_btcb2(&mut home);
        home.refresh_displayed_networks();
        home.network = ChainId::BitcoinBlake2b;
        home.state = State::NoCube { create_cube: false };
        let _ = home.update(Message::View(ViewMessage::ShowRestoreHub));
        assert!(home.restore_hub);
        assert!(crate::home::launcher_catalog::tests::press_in_journey(
            &home,
            crate::home::RESTORE_START_FILE_ID
        )
        .is_empty());
        let english = restore_frame::rendered_labels(home.restore_hub_view()).await;
        assert!(
            has(&english, "Not yet on Bitcoin Blake2b in this build."),
            "{:?}",
            english
        );
        let _ = home.update(Message::View(ViewMessage::RestoreKitFile(
            KitFileMessage::Show,
        )));
        assert!(home.restore_kit_file.is_none());
    }

    /// A file that is refused replaces a kit that was waiting: the step
    /// keeps no kit to go on with, by Switch, by Continue or by a late press.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_file_drops_the_kit_that_was_waiting() {
        let datadir = tempfile::tempdir().unwrap();
        let mut home = new_home();
        home.datadir_path = crate::dir::CoincubeDirectory::new(datadir.path().to_path_buf());
        home.developer_mode = true;
        home.refresh_displayed_networks();
        let mut home = at_file_step(home);
        // A Testnet4 kit waits for its switch.
        assert!(
            installs(&chosen(&mut home, Some(Ok(kit(ChainId::Testnet4, true)))).await).is_empty()
        );
        let [english, _] = shown(&home).await;
        assert!(has(&english, "Switch to Testnet4"), "{:?}", english);

        // Then another file is chosen, and it is not a kit.
        let started = chosen(&mut home, Some(Err(KitFileError::NotAKitFile))).await;
        assert!(installs(&started).is_empty());
        assert!(home.restore_kit_file.as_ref().unwrap().kit.is_none());
        let [english, _] = shown(&home).await;
        assert!(has(&english, "This file isn't a COINCUBE Recovery Kit."));
        for gone in [
            "Switch to Testnet4",
            "Continue",
            "Choose another file",
            "Family Cube Recovery Kit 2026-12-02.cubekit",
        ] {
            assert!(!has(&english, gone), "{:?}: {:?}", gone, english);
        }
        assert!(!english.iter().any(|l| l.starts_with("This kit is for")));
        assert!(
            crate::home::launcher_catalog::tests::press_in_journey(&home, SWITCH_ID).is_empty()
        );
        // A press queued before the refusal restores nothing either.
        let started = outputs(home.update(Message::View(ViewMessage::RestoreKitFile(
            KitFileMessage::RestoreOn(ChainId::Testnet4),
        ))))
        .await;
        assert!(installs(&started).is_empty());
        assert_eq!(home.network, ChainId::Bitcoin);
    }

    /// The header's network menu can take an open file step to Bitcoin
    /// Blake2b, where the path is closed: the step says so, and offers no
    /// file to choose and no way on, with or without a kit waiting.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_step_left_open_on_bitcoin_blake2b_says_the_path_is_closed() {
        for waiting in [None, Some(ChainId::Bitcoin), Some(ChainId::Testnet4)] {
            let mut home = signed_in_home();
            crate::home::tests::enable_btcb2(&mut home);
            home.developer_mode = true;
            home.refresh_displayed_networks();
            let mut home = at_file_step(home);
            if let Some(chain) = waiting {
                // Held as a kit waiting for its network is.
                home.restore_kit_file.as_mut().unwrap().kit = Some(kit(chain, true));
            }
            home.network = ChainId::BitcoinBlake2b;
            assert!(home.restore_kit_file.is_some());

            let [english, spanish] = shown(&home).await;
            assert!(
                has(&english, "Not yet on Bitcoin Blake2b in this build."),
                "{:?}: {:?}",
                waiting,
                english
            );
            assert!(
                has(
                    &spanish,
                    "Aún no disponible en Bitcoin Blake2b en esta versión."
                ),
                "{:?}: {:?}",
                waiting,
                spanish
            );
            assert!(has(&english, "Cancel"));
            for gone in ["Choose kit file…", "Choose another file", "Continue"] {
                assert!(!has(&english, gone), "{:?}: {:?}", gone, english);
            }
            assert!(!english.iter().any(|l| l.starts_with("Switch to")));
            assert!(!english.iter().any(|l| l.starts_with("This kit is for")));
            for id in [CHOOSE_ID, OTHER_ID, SWITCH_ID, CONTINUE_ID] {
                assert!(
                    crate::home::launcher_catalog::tests::press_in_journey(&home, id).is_empty(),
                    "{:?}: {} can be pressed",
                    waiting,
                    id
                );
            }
        }
    }

    /// The restore carries the plan's limit to the installer's step, which
    /// counts this network's Cubes again once the kit opens.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_kit_file_restore_carries_the_plan_limit() {
        let mut home = new_home();
        home.server_cube_limit = Some(5);
        let mut home = at_file_step(home);
        let started = chosen(&mut home, Some(Ok(kit(ChainId::Bitcoin, true)))).await;
        let limits: Vec<_> = started
            .iter()
            .filter_map(|message| match message {
                Message::Install(_, _, UserFlow::RestoreFromRecoveryKitFile { limit, .. }, _) => {
                    Some(limit.clone())
                }
                _ => None,
            })
            .collect();
        assert_eq!(limits.len(), 1, "one restore started");
        assert_eq!(limits[0].limit, 5);
        assert!(limits[0].remote_ids.is_empty());
        assert!(!limits[0].signed_in);
    }

    /// Recovery phrase from the kit file step drops the step and its waiting
    /// file, so the header's switch to Bitcoin Blake2b (which closes the
    /// phrase form back to the hub) lands on the Overview, not on the old
    /// file.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_phrase_restore_drops_the_kit_file_step_and_its_file() {
        let datadir = tempfile::tempdir().unwrap();
        let mut home = signed_in_home();
        home.datadir_path = crate::dir::CoincubeDirectory::new(datadir.path().to_path_buf());
        crate::home::tests::enable_btcb2(&mut home);
        home.developer_mode = true;
        home.refresh_displayed_networks();
        let mut home = at_file_step(home);
        let started = chosen(&mut home, Some(Ok(kit(ChainId::Testnet4, true)))).await;
        assert!(installs(&started).is_empty());
        assert!(
            home.restore_kit_file.as_ref().unwrap().kit.is_some(),
            "a kit waits"
        );

        // The path list's Recovery phrase.
        let _ = home.update(Message::View(ViewMessage::RestoreFromPhrase));
        assert!(home.showing_local_restore());
        assert!(home.restore_kit_file.is_none());

        // The header switches to Bitcoin Blake2b: the form closes to the hub.
        let _ = home.update(Message::View(ViewMessage::SelectNetwork(
            ChainId::BitcoinBlake2b,
        )));
        assert_eq!(home.network, ChainId::BitcoinBlake2b);
        assert!(!home.local_restore);
        assert!(home.restore_hub);
        assert!(home.restore_kit_file.is_none(), "the old file is not back");
    }

    fn assert_kit_file_step_layout(
        home: &Home,
        name: &str,
        appearance: &str,
        palette: theme::Theme,
        language: Language,
    ) {
        use crate::app::view::shared::landing::capture;
        const SIZE: (u32, u32) = (1024, 768);
        let (width, height) = (SIZE.0 as f32, (SIZE.1 - 100) as f32);
        let scenario = format!("kit-file-step-{}-{}-{:?}", name, appearance, language);
        let shown = capture::inspect_full_window(
            &scenario,
            render_in(language, || home.create_journey_frame()),
            SIZE,
            appearance,
            palette,
        );
        let title = if language == Language::Spanish {
            "Restaurar desde un archivo del Kit de recuperación"
        } else {
            "Restore from a Recovery Kit file"
        };
        let title = shown
            .text_bounds(title)
            .unwrap_or_else(|| panic!("{}: no title", scenario));
        assert!(title.height < 40.0, "{}: the title wraps", scenario);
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
        // The step's own body and footer show no English in
        // Spanish. The path list beside them is the Launcher's.
        if language == Language::Spanish {
            let step = render_in(language, || -> Element<ViewMessage> {
                Column::new()
                    .push(home.restore_kit_file_view())
                    .push(home.restore_kit_file_footer())
                    .into()
            });
            let step = capture::inspect_full_window(&scenario, step, SIZE, appearance, palette);
            let leaks = english_leaks(
                step.text
                    .iter()
                    .map(|(text, _)| text.as_str())
                    .filter(|text| !text.ends_with(".cubekit")),
            );
            assert!(leaks.is_empty(), "{}: {:?}", scenario, leaks);
        }
    }

    /// The file step fits the smallest window, 1024×768, in both themes and
    /// both languages, in each of its states.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_file_step_fits_the_smallest_window_in_both_themes_and_languages() {
        let listing_test_networks = || {
            let mut home = new_home();
            home.developer_mode = true;
            home.refresh_displayed_networks();
            at_file_step(home)
        };
        let mut cases: Vec<(&str, Home)> = vec![("choose", at_file_step(new_home()))];
        for (name, error) in [
            ("not-a-kit", KitFileError::NotAKitFile),
            ("newer", KitFileError::UnsupportedVersion { found: 2 }),
        ] {
            let mut home = at_file_step(new_home());
            chosen(&mut home, Some(Err(error))).await;
            cases.push((name, home));
        }
        let mut home = at_file_step(new_home());
        chosen(&mut home, Some(Ok(kit(ChainId::Testnet4, true)))).await;
        cases.push(("wrong-network", home));
        let mut home = listing_test_networks();
        chosen(&mut home, Some(Ok(kit(ChainId::Testnet4, true)))).await;
        cases.push(("wrong-network-switch", home));
        let mut home = listing_test_networks();
        home.restore_kit_file.as_mut().unwrap().kit = Some(kit(ChainId::Bitcoin, false));
        cases.push(("continue", home));
        let mut home = signed_in_home();
        crate::home::tests::enable_btcb2(&mut home);
        home.refresh_displayed_networks();
        let mut home = at_file_step(home);
        home.network = ChainId::BitcoinBlake2b;
        cases.push(("closed-on-blake2b", home));

        for (name, mut home) in cases {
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
                    assert_kit_file_step_layout(&home, name, appearance, palette, language);
                }
            }
        }
    }
}
