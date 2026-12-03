//! Restore from a Recovery Kit file: the password, the wait while the kit
//! opens, and what will come back. Import or restore draws the frame, the
//! path's title and the stepper around it.

use coincube_ui::locale::copy as localized_copy;
use coincube_ui::locale::Text as CopyText;
use coincube_ui::localized_format;
use coincube_ui::{
    component::{
        button,
        text::{h4_bold, p1_regular, p2_medium, p2_regular},
    },
    theme,
    widget::{Column, Element, Row},
};
use iced::widget::{Space, TextInput};
use iced::{Alignment, Length};

use crate::chain::ChainId;
use crate::home::restore_frame::{self, NoteTone};
use crate::installer::message::{Message, RecoveryKitFileRestoreMsg};
use crate::installer::step::recovery_kit_file_restore::{Phase, Refusal};
use crate::installer::RestoreDestination;
use crate::services::recovery::KitFileHeader;

pub fn restore<'a>(
    ui_instance: u64,
    file_name: &'a str,
    header: Option<&'a KitFileHeader>,
    chain: ChainId,
    phase: &'a Phase,
    password: &'a str,
) -> Element<'a, Message> {
    let id = move |part: &str| format!("tenshu.installer.kit-file.{ui_instance}.{part}");
    // Leaves for the Launcher: nothing has been written yet.
    let cancel = || -> Element<'a, Message> {
        button::secondary_action(
            id("cancel"),
            None,
            localized_copy("Cancel"),
            Message::FocusAction,
        )
        .width(Length::Shrink)
        .on_press(Message::LeaveRestore(RestoreDestination::Overview))
        .into()
    };
    let primary =
        |part: &str, label: &'static str, press: Option<Message>| -> Element<'a, Message> {
            button::primary_action(id(part), None, label, Message::FocusAction)
                .width(Length::Shrink)
                .on_press_maybe(press)
                .into()
        };
    let footer = |left: Element<'a, Message>, right: Option<Element<'a, Message>>| {
        Row::new()
            .align_y(Alignment::Center)
            .push(left)
            .push(Space::new().width(Length::Fill))
            .push(right)
    };
    let card = || -> Element<'a, Message> {
        restore_frame::kit_file_card(
            file_name.to_owned(),
            header.map(restore_frame::kit_file_meta),
            Some(
                button::secondary_action(
                    id("other"),
                    None,
                    localized_copy("Choose another file"),
                    Message::FocusAction,
                )
                .width(Length::Shrink)
                .on_press(Message::LeaveRestore(RestoreDestination::KitFile))
                .into(),
            ),
        )
    };
    let column = Column::new().spacing(16).width(Length::Fill).max_width(640);

    match phase {
        Phase::Password { failed } => {
            let submit = (!password.is_empty()).then_some(Message::RecoveryKitFileRestore(
                RecoveryKitFileRestoreMsg::SubmitPassword,
            ));
            column
                .push(card())
                .push(
                    Column::new()
                        .spacing(6)
                        .push(p2_medium(CopyText::RecoveryPassword.get()))
                        .push(
                            TextInput::new("", password)
                                .id(id("password"))
                                .on_input(|value| {
                                    // Wrapped before it enters the message
                                    // queue, so every copy wipes on drop.
                                    Message::RecoveryKitFileRestore(
                                        RecoveryKitFileRestoreMsg::PasswordEdited(
                                            zeroize::Zeroizing::new(value),
                                        ),
                                    )
                                })
                                .secure(true)
                                .on_submit_maybe(submit.clone())
                                .size(16)
                                .padding(12)
                                .width(Length::Fill),
                        ),
                )
                .push(failed.then(|| {
                    restore_frame::note(
                        NoteTone::Bad,
                        localized_copy(
                            "That password doesn't open this kit, or the file is damaged. Check the password and try again.",
                        )
                        .to_owned(),
                        true,
                    )
                }))
                .push(footer(
                    cancel(),
                    Some(primary("restore", localized_copy("Restore"), submit)),
                ))
                .into()
        }
        // Moves on by itself: no button.
        Phase::Decrypting => column
            .align_x(Alignment::Center)
            .push(Space::new().height(Length::Fixed(24.0)))
            .push(h4_bold(localized_copy("Decrypting your Recovery Kit…")))
            .push(p1_regular(localized_copy("This takes a moment.")).style(theme::text::secondary))
            .into(),
        Phase::Exists(cube) => column
            .push(restore_frame::note(
                NoteTone::Plain,
                localized_format!(
                    "\"{}\" is already on this device.",
                    "\"{}\" ya está en este dispositivo.",
                    cube.name
                ),
                false,
            ))
            .push(footer(
                cancel(),
                Some(primary(
                    "open",
                    localized_copy("Open it"),
                    Some(Message::OpenExistingCube(cube.id.clone())),
                )),
            ))
            .into(),
        Phase::Ready { seed, wallet } => {
            let column = column.push(h4_bold(localized_format!(
                "Ready to restore \"{}\"",
                "Listo para restaurar \"{}\"",
                seed.cube.name
            )));
            let column = if Phase::restores_vault(wallet.as_ref()) {
                column.push(
                    p2_regular(localized_copy("Brings back this Cube and its Vault."))
                        .style(theme::text::secondary),
                )
            } else {
                column.push(restore_frame::note(
                    NoteTone::Warn,
                    localized_copy(
                        "This kit brings back the Cube only. If it had a Vault, add its descriptor file now or restore the Vault later.",
                    )
                    .to_owned(),
                    true,
                ))
            };
            column
                .push(footer(
                    cancel(),
                    Some(primary(
                        "continue",
                        localized_copy("Continue"),
                        Some(Message::Next),
                    )),
                ))
                .into()
        }
        Phase::Refused(why) => column
            // A file that is not a kit has no card: there is no kit to show.
            .push((!matches!(why, Refusal::NotAKit)).then(card))
            .push(restore_frame::note(NoteTone::Bad, why.message(chain), true))
            .push(footer(
                cancel(),
                matches!(why, Refusal::NotAKit).then(|| {
                    primary(
                        "choose",
                        localized_copy("Choose kit file…"),
                        Some(Message::LeaveRestore(RestoreDestination::KitFile)),
                    )
                }),
            ))
            .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::home::restore_frame::rendered_labels;
    use crate::installer::step::recovery_kit_file_restore::{tests as fixtures, ExistingCube};
    use coincube_ui::locale::{english_leaks, render_in, Language};

    const CHAIN: ChainId = ChainId::Bitcoin;

    fn header(full: bool) -> KitFileHeader {
        fixtures::kit_source(CHAIN.api_str(), full)
            .header()
            .unwrap()
    }

    /// The phase's texts in English and in Spanish, with nothing English
    /// left on the Spanish screen.
    async fn shown(
        phase: &Phase,
        header: Option<&KitFileHeader>,
        password: &str,
    ) -> [Vec<String>; 2] {
        let view = |language| {
            render_in(language, || {
                restore(
                    7,
                    "Family Cube Recovery Kit.cubekit",
                    header,
                    CHAIN,
                    phase,
                    password,
                )
            })
        };
        let english = rendered_labels(view(Language::English)).await;
        let spanish = rendered_labels(view(Language::Spanish)).await;
        let leaks = english_leaks(
            spanish
                .iter()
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

    #[tokio::test(flavor = "multi_thread")]
    async fn the_password_step_shows_the_file_and_asks_for_its_password() {
        let header = header(true);
        let [english, spanish] = shown(&Phase::Password { failed: false }, Some(&header), "").await;
        for label in [
            "Family Cube Recovery Kit.cubekit",
            "Choose another file",
            "Recovery password",
            "Cancel",
            "Restore",
        ] {
            assert!(has(&english, label), "{:?}: {:?}", label, english);
        }
        assert!(
            english
                .iter()
                .any(|l| l.starts_with("Master seed and Vault descriptor · Bitcoin · ")),
            "{:?}",
            english
        );
        assert!(!english.iter().any(|l| l.contains("doesn't open")));
        for label in [
            "Elegir otro archivo",
            "Contraseña de recuperación",
            "Cancelar",
            "Restaurar",
        ] {
            assert!(has(&spanish, label), "{:?}: {:?}", label, spanish);
        }
        assert!(
            spanish
                .iter()
                .any(|l| l.starts_with("Semilla maestra y descriptor del Vault · Bitcoin · ")),
            "{:?}",
            spanish
        );

        // A partial kit's card says so.
        let partial = self::header(false);
        let [english, spanish] =
            shown(&Phase::Password { failed: false }, Some(&partial), "").await;
        assert!(english
            .iter()
            .any(|l| l.starts_with("Master seed only · Bitcoin · ")));
        assert!(spanish
            .iter()
            .any(|l| l.starts_with("Solo la semilla maestra · Bitcoin · ")));

        // The typed password is never laid out as text.
        let [english, _] = shown(
            &Phase::Password { failed: false },
            Some(&header),
            "MapleOrbit27Canyon",
        )
        .await;
        assert!(!english.iter().any(|l| l.contains("MapleOrbit")));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_wrong_password_or_damaged_file_shares_one_message() {
        let header = header(true);
        let [english, spanish] = shown(&Phase::Password { failed: true }, Some(&header), "x").await;
        assert!(has(
            &english,
            "That password doesn't open this kit, or the file is damaged."
        ));
        assert!(has(&english, "Check the password and try again."));
        assert!(has(
            &spanish,
            "Esa contraseña no abre este kit, o el archivo está dañado."
        ));
        assert!(has(&spanish, "Revisa la contraseña e inténtalo de nuevo."));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn decrypting_shows_no_button() {
        let [english, spanish] = shown(&Phase::Decrypting, None, "").await;
        assert_eq!(
            english,
            ["Decrypting your Recovery Kit…", "This takes a moment."]
        );
        assert_eq!(
            spanish,
            [
                "Descifrando tu Kit de recuperación…",
                "Esto tarda un momento."
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cube_already_here_offers_to_open_it() {
        let phase = Phase::Exists(ExistingCube {
            id: fixtures::CUBE_UUID.to_owned(),
            name: "Family Cube".to_owned(),
        });
        let [english, spanish] = shown(&phase, None, "").await;
        for label in [
            "\"Family Cube\" is already on this device.",
            "Open it",
            "Cancel",
        ] {
            assert!(has(&english, label), "{:?}: {:?}", label, english);
        }
        assert!(!has(&english, "Continue") && !has(&english, "Restore"));
        for label in ["\"Family Cube\" ya está en este dispositivo.", "Abrirlo"] {
            assert!(has(&spanish, label), "{:?}: {:?}", label, spanish);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ready_says_what_comes_back() {
        let opened = |full: bool| {
            let unpacked = crate::services::recovery::kit_file::unpack(
                &serde_json::to_vec(&fixtures::kit_json(fixtures::here(), full)).unwrap(),
                &fixtures::password(),
            )
            .unwrap();
            Phase::Ready {
                seed: unpacked.seed,
                wallet: unpacked.wallet,
            }
        };
        let [english, spanish] = shown(&opened(true), None, "").await;
        for label in [
            "Ready to restore \"Family Cube\"",
            "Brings back this Cube and its Vault.",
            "Continue",
            "Cancel",
        ] {
            assert!(has(&english, label), "{:?}: {:?}", label, english);
        }
        for label in [
            "Listo para restaurar \"Family Cube\"",
            "Recupera este Cube y su Vault.",
            "Continuar",
        ] {
            assert!(has(&spanish, label), "{:?}: {:?}", label, spanish);
        }

        let partial = opened(false);
        assert!(matches!(&partial, Phase::Ready { wallet: None, .. }));
        let [english, spanish] = shown(&partial, None, "").await;
        for label in [
            "Ready to restore \"Family Cube\"",
            "This kit brings back the Cube only.",
            "If it had a Vault, add its descriptor file now or restore the Vault later.",
            "Continue",
        ] {
            assert!(has(&english, label), "{:?}: {:?}", label, english);
        }
        assert!(!has(&english, "Brings back this Cube and its Vault."));
        for label in [
            "Este kit solo recupera el Cube.",
            "Si tenía un Vault, agrega ahora el archivo de su descriptor o restaura el Vault después.",
        ] {
            assert!(has(&spanish, label), "{:?}: {:?}", label, spanish);
        }
        // Neither screen shows the phrase or a descriptor.
        for label in english.iter().chain(&spanish) {
            assert!(!label.contains("abandon") && !label.contains("tpub"));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn each_refusal_reads_as_the_design_has_it() {
        let header = header(true);
        let cases: [(Refusal, [&str; 2], [&str; 2]); 3] = [
            (
                Refusal::NotAKit,
                [
                    "This file isn't a COINCUBE Recovery Kit.",
                    "Choose the file that ends in .cubekit.",
                ],
                [
                    "Este archivo no es un Kit de recuperación de COINCUBE.",
                    "Elige el archivo que termina en .cubekit.",
                ],
            ),
            (
                Refusal::Newer,
                [
                    "This kit was made by a newer version of COINCUBE.",
                    "Update the app, then try again.",
                ],
                [
                    "Este kit se creó con una versión más reciente de COINCUBE.",
                    "Actualiza la aplicación e inténtalo de nuevo.",
                ],
            ),
            (
                Refusal::WrongNetwork("testnet4".to_owned()),
                [
                    "This kit is for Testnet4, but you're restoring on Bitcoin.",
                    "Cancel",
                ],
                [
                    "Este kit es para Testnet4, pero estás restaurando en Bitcoin.",
                    "Cancelar",
                ],
            ),
        ];
        for (why, english_wanted, spanish_wanted) in cases {
            let phase = Phase::Refused(why);
            let [english, spanish] = shown(&phase, Some(&header), "").await;
            for label in english_wanted {
                assert!(has(&english, label), "{:?}: {:?}", label, english);
            }
            for label in spanish_wanted {
                assert!(has(&spanish, label), "{:?}: {:?}", label, spanish);
            }
            // A refusal never offers to go on.
            for label in ["Continue", "Restore", "Open it"] {
                assert!(!has(&english, label), "{:?}: {:?}", label, english);
            }
        }
    }
}
