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
    step::recovery_kit_file_restore::{header_refusal, Refusal},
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
                if self.creating_cube
                    || self.kit_file_restore_reason().is_some()
                    || !matches!(self.state, State::Cubes { .. } | State::NoCube { .. })
                {
                    return Task::none();
                }
                self.catalog.dismiss_popovers();
                self.pending_bitcoin_import = None;
                self.restore_hub = true;
                self.restore_phone = false;
                self.restore_kit_file = Some(KitFilePick::default());
                if let State::Cubes { create_cube, .. } | State::NoCube { create_cube } =
                    &mut self.state
                {
                    *create_cube = true;
                }
                self.error = None;
                Task::none()
            }
            KitFileMessage::Choose => {
                let Some(pick) = &mut self.restore_kit_file else {
                    return Task::none();
                };
                if pick.choosing {
                    return Task::none();
                }
                pick.choosing = true;
                Task::perform(choose_kit_file(), |read| {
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
        if header.network != chain.api_str() {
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
        // No Connect client: this restore needs none and is handed none.
        Task::batch([
            switch,
            Task::done(Message::Install(
                datadir,
                chain,
                UserFlow::RestoreFromRecoveryKitFile { kit },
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
        let on: Option<Element<ViewMessage>> = pick.kit.as_ref().and_then(|(_, header)| {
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
async fn choose_kit_file() -> Option<KitFileRead> {
    let handle = rfd::AsyncFileDialog::new()
        .add_filter("COINCUBE Recovery Kit", &[KIT_FILE_EXTENSION])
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
}
