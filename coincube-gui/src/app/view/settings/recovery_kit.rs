//! Recovery Kit views shared with Cube creation through a message mapper.
//! Authentication, password policy and removal gates remain in the state machine.

use coincube_ui::locale::copy as localized_copy;
use coincube_ui::locale::Text as CopyText;
use coincube_ui::{
    component::design::{self, ActionButton, ActionKind, Tone},
    theme,
    widget::{CheckBox, Element, TextInput},
};
use iced::widget::{progress_bar, Column, Row, Space};
use iced::{Alignment, Length};
use zeroize::Zeroizing;

use super::{general::backup_methods_present, page};
use crate::app::state::settings::recovery_kit::{PhoneKey, RecoveryKitState};
use crate::app::view::message::{
    Message, RecoveryKitMessage, RecoveryProtectionMode, SettingsMessage,
};
use crate::pin_input::PinInput;
use crate::services::coincube::RecoveryKitStatus;
use crate::services::recovery::{score_password, MIN_PASSWORD_LEN};

fn wrap(msg: RecoveryKitMessage) -> Message {
    Message::Settings(SettingsMessage::RecoveryKit(msg))
}

/// Keep the task aligned with Settings: its title and the line under it.
fn flow<'a, M: 'a>(title: &'a str, detail: &'a str) -> Column<'a, M, theme::Theme, iced::Renderer> {
    page::flow_intro(title, detail)
}

fn error_note<'a, M: 'a>(message: &'a str) -> Element<'a, M> {
    page::note(
        Tone::Bad,
        design::body(coincube_ui::locale::notice(message.to_owned()))
            .style(|t| theme::design::text::tone(t, Tone::Bad)),
        None,
    )
}

fn actions<'a, M: Clone + 'a>(
    label: &'a str,
    enabled: bool,
    message: RecoveryKitMessage,
    on: fn(RecoveryKitMessage) -> M,
) -> Element<'a, M> {
    Column::new()
        .spacing(16)
        .push(page::rule())
        .push(
            Row::new()
                .spacing(8)
                .align_y(Alignment::Center)
                .push(page::plain_button(
                    CopyText::Cancel.get(),
                    ActionKind::Secondary,
                    Some(on(RecoveryKitMessage::Cancel)),
                ))
                .push(Space::new().width(Length::Fill))
                .push(page::plain_button(
                    label,
                    ActionKind::Primary,
                    enabled.then(|| on(message)),
                )),
        )
        .into()
}

pub fn pin_entry_view<'a>(pin: &'a PinInput, error: Option<&'a str>) -> Element<'a, Message> {
    let mut content = page::flow_intro(
        CopyText::ConfirmYourCubePin.get(),
        CopyText::EnterYourCubePinToUnlockYourMasterSeed.get(),
    )
    .push(
        Column::new()
            .spacing(8)
            .push(design::label(CopyText::CubePin.get()))
            .push(
                pin.face_view()
                    .map(|m| wrap(RecoveryKitMessage::PinInput(m))),
            ),
    );
    if let Some(error) = error {
        content = content.push(error_note(error));
    }
    content
        .push(actions(
            CopyText::Unlock.get(),
            pin.is_complete(),
            RecoveryKitMessage::VerifyPin,
            wrap,
        ))
        .into()
}

/// Shared with Cube creation. Keep the exact length, strength, match and
/// acknowledgement gates, and wrap secret input at the message boundary.
pub fn password_entry_view<'a, M: Clone + 'a>(
    password: &'a Zeroizing<String>,
    confirm: &'a Zeroizing<String>,
    acknowledged: bool,
    error: Option<&'a str>,
    identity: &[String],
    on: fn(RecoveryKitMessage) -> M,
) -> Element<'a, M> {
    // Scored against the account email and Cube name (CDSK-79 D7).
    let refs: Vec<&str> = identity.iter().map(String::as_str).collect();
    let (strength, hint) = score_password(password, &refs);
    let can_submit = password.len() >= MIN_PASSWORD_LEN
        && password.as_str() == confirm.as_str()
        && strength.is_acceptable()
        && acknowledged;
    let mut fields = Column::new()
        .spacing(8)
        .width(Length::Fill)
        .push(design::label(CopyText::RecoveryPassword.get()))
        .push(
            TextInput::new(CopyText::ChooseAPassword.get(), password.as_str())
                .on_input(move |value| {
                    on(RecoveryKitMessage::PasswordChanged(Zeroizing::new(value)))
                })
                .secure(true)
                .size(14)
                .font(coincube_ui::font::REGULAR)
                .padding([10, 12])
                .width(Length::Fill)
                .style(|t, status| theme::design::control::field(t, status, 8.0, false)),
        )
        .push(
            progress_bar(0.0..=1.0, strength.fraction())
                .girth(4)
                .style(theme::progress_bar::primary),
        )
        .push(design::caption(CopyText::PasswordStrength.get().replacen(
            "{strength}",
            localized_copy(strength.label()),
            1,
        )));
    if let Some(hint) = hint {
        fields = fields.push(design::caption(coincube_ui::locale::notice(hint)));
    }
    fields = fields
        .push(Space::new().height(8))
        .push(design::label(CopyText::ConfirmRecoveryPassword.get()))
        .push(
            TextInput::new(CopyText::ReEnterPassword.get(), confirm.as_str())
                .on_input(move |value| {
                    on(RecoveryKitMessage::ConfirmChanged(Zeroizing::new(value)))
                })
                .secure(true)
                .size(14)
                .font(coincube_ui::font::REGULAR)
                .padding([10, 12])
                .width(Length::Fill)
                .style(move |t, status| {
                    theme::design::control::field(
                        t,
                        status,
                        8.0,
                        !confirm.is_empty() && password.as_str() != confirm.as_str(),
                    )
                }),
        );
    if !confirm.is_empty() && password.as_str() != confirm.as_str() {
        fields = fields.push(
            design::caption(CopyText::PasswordsDonTMatch.get())
                .style(|t| theme::design::text::tone(t, Tone::Bad)),
        );
    }
    let mut content = flow(
        CopyText::ChooseARecoveryPassword.get(),
        CopyText::ThisIsSeparateFromYourCubePinWriteIt.get(),
    )
    .push(fields)
    .push(
        CheckBox::new(acknowledged)
            .label(CopyText::IVeWrittenThisPasswordDownSomewhereICan.get())
            .on_toggle(move |value| on(RecoveryKitMessage::AcknowledgeToggled(value)))
            .text_size(14)
            .size(18)
            .spacing(10)
            .width(Length::Fill)
            .style(theme::checkbox::primary),
    );
    if let Some(error) = error {
        content = content.push(error_note(error));
    }
    content
        .push(actions(
            CopyText::BackUpRecoveryKit.get(),
            can_submit,
            RecoveryKitMessage::SubmitPassword,
            on,
        ))
        .into()
}

pub fn protection_choice_view<'a>(
    phone: &'a PhoneKey,
    error: Option<&'a str>,
    password_backed: bool,
    keychain_backed: bool,
) -> Element<'a, Message> {
    let mut content = flow(
        CopyText::ChooseHowToProtectYourRecoveryKit.get(),
        CopyText::KitProtectionOptions.get(),
    );
    if password_backed || keychain_backed {
        let mut status = Row::new().spacing(16).align_y(Alignment::Center);
        if password_backed {
            status = status.push(page::status(
                page::Status::Ok,
                CopyText::PasswordBackedUp.get(),
            ));
        }
        if keychain_backed {
            status = status.push(page::status(
                page::Status::Ok,
                CopyText::KeychainBackedUp.get(),
            ));
        }
        content = content.push(status);
    }
    let phone_ready = matches!(phone, PhoneKey::Present);
    content = content.push(page::rows([
        page::row(CopyText::RecoveryPassword.get())
            .description(CopyText::RestoreByTypingYourRecoveryPassword.get())
            .control(page::primary(
                "tenshu.kit.password",
                CopyText::UsePassword.get(),
                Some(wrap(RecoveryKitMessage::SelectProtectionMode(
                    RecoveryProtectionMode::Password,
                ))),
            ))
            .into(),
        page::row(CopyText::PhoneKeychain.get())
            .description(CopyText::KitPhoneOptionDescription.get())
            .control(page::button(
                "tenshu.kit.phone",
                CopyText::UseMyPhone.get(),
                phone_ready.then(|| {
                    wrap(RecoveryKitMessage::SelectProtectionMode(
                        RecoveryProtectionMode::Phone,
                    ))
                }),
            ))
            .into(),
        page::row(CopyText::PasswordAndPhone.get())
            .description(CopyText::BackUpBothWaysSoEitherOneRestores.get())
            .control(page::button(
                "tenshu.kit.both",
                CopyText::UseBoth.get(),
                phone_ready.then(|| {
                    wrap(RecoveryKitMessage::SelectProtectionMode(
                        RecoveryProtectionMode::Both,
                    ))
                }),
            ))
            .into(),
    ]));
    content = content.push(match phone {
        PhoneKey::Checking => {
            page::status(page::Status::Busy, CopyText::CheckingForYourPhoneKey.get())
        }
        PhoneKey::Present => page::caption(CopyText::KitPhoneKeyPresent.get()),
        PhoneKey::Absent => page::caption(CopyText::KitPhoneKeyAbsent.get()),
        PhoneKey::Error(error) => error_note(error),
    });
    if matches!(phone, PhoneKey::Absent | PhoneKey::Error(_)) {
        content = content.push(page::link(
            "tenshu.kit.recheck",
            CopyText::CheckAgain.get(),
            wrap(RecoveryKitMessage::ProvisionPhone),
        ));
    }
    if let Some(error) = error {
        content = content.push(error_note(error));
    }
    content
        .push(page::button(
            "tenshu.kit.choice.cancel",
            CopyText::Cancel.get(),
            Some(wrap(RecoveryKitMessage::Cancel)),
        ))
        .into()
}

pub fn phone_sealing_view() -> Element<'static, Message> {
    flow(
        CopyText::SealingToYourPhone.get(),
        CopyText::KitPhoneEncryptionProgress.get(),
    )
    .push(page::status(page::Status::Busy, CopyText::BackingUp.get()))
    .into()
}

pub fn phone_preparing_view() -> Element<'static, Message> {
    flow(
        CopyText::CheckYourPhoneRecoveryKey.get(),
        CopyText::PhoneKeyCheckBody.get(),
    )
    .push(page::status(
        page::Status::Busy,
        CopyText::ReadingYourPhoneRecoveryKey.get(),
    ))
    .into()
}

/// CDSK-79 D1: the owner compares the phone key's verification code with
/// COINCUBE Mobile and, for a Full-Cube key, agrees to seal the seed to it.
pub fn phone_verify_view<'a>(
    code: &'a str,
    includes_seed: bool,
    key_changed: bool,
    code_confirmed: bool,
    seed_confirmed: bool,
) -> Element<'a, Message> {
    let mut content = flow(
        CopyText::CheckYourPhoneRecoveryKey.get(),
        CopyText::PhoneKeyCheckBody.get(),
    );
    if key_changed {
        content = content.push(page::note(
            Tone::Bad,
            design::body(CopyText::PhoneKeyChangedSinceLastCheck.get())
                .style(|t| theme::design::text::tone(t, Tone::Bad)),
            None,
        ));
    }
    content = content.push(
        Column::new()
            .spacing(6)
            .push(design::label(CopyText::VerificationCode.get()))
            .push(design::title(code).font(coincube_ui::font::MONO_REGULAR)),
    );
    content = content.push(
        CheckBox::new(code_confirmed)
            .label(CopyText::TheCodeOnMyPhoneMatches.get())
            .on_toggle(|value| wrap(RecoveryKitMessage::PhoneVerifyCodeConfirmed(value)))
            .text_size(14)
            .size(18)
            .spacing(10)
            .width(Length::Fill)
            .style(theme::checkbox::primary),
    );
    if includes_seed {
        content = content
            .push(design::caption(CopyText::PhoneKeyFullCubeNotice.get()))
            .push(
                CheckBox::new(seed_confirmed)
                    .label(CopyText::IncludeMyMasterSeedPhrase.get())
                    .on_toggle(|value| wrap(RecoveryKitMessage::PhoneVerifySeedConfirmed(value)))
                    .text_size(14)
                    .size(18)
                    .spacing(10)
                    .width(Length::Fill)
                    .style(theme::checkbox::primary),
            );
    } else {
        content = content.push(design::caption(CopyText::PhoneKeyVaultOnlyNotice.get()));
    }
    let can_submit = code_confirmed && (seed_confirmed || !includes_seed);
    content
        .push(actions(
            CopyText::BackUpToThisPhone.get(),
            can_submit,
            RecoveryKitMessage::PhoneVerifySubmit,
            wrap,
        ))
        .into()
}

pub fn passkey_reauth_view() -> Element<'static, Message> {
    flow(
        CopyText::ConfirmWithTouchId.get(),
        CopyText::YourRecoveryKitCarriesThisCubeSMasterSeed.get(),
    )
    .push(page::status(
        page::Status::Busy,
        CopyText::WaitingForTouchId.get(),
    ))
    .push(page::rule())
    .push(page::button(
        "tenshu.kit.passkey.cancel",
        CopyText::Cancel.get(),
        Some(wrap(RecoveryKitMessage::Cancel)),
    ))
    .into()
}

pub fn uploading_view() -> Element<'static, Message> {
    flow(
        CopyText::EncryptingAndUploading.get(),
        CopyText::ThisTakesAMoment.get(),
    )
    .push(page::status(page::Status::Busy, CopyText::BackingUp.get()))
    .into()
}

/// The kit file is being sealed on this computer. Nothing is uploaded.
pub fn sealing_file_view() -> Element<'static, Message> {
    flow(
        CopyText::NewCubeKitBusyTitle.get(),
        CopyText::KitStepBusyBody.get(),
    )
    .push(page::status(page::Status::Busy, CopyText::BackingUp.get()))
    .into()
}

/// The sealed kit, waiting to be saved as a file. Before a save: Cancel and
/// "Save kit file…". After one: where it went, "Save another copy…" and the
/// way back. Both buttons wait while the save dialog is open.
pub fn kit_file_view(kit: &crate::home::kit_step::KitFlow) -> Element<'_, Message> {
    use crate::home::kit_step::KitFlowMessage;
    let mut content = flow(CopyText::KitSaveTitle.get(), CopyText::KitSaveBody.get());
    if let Some(saved) = &kit.file {
        content = content.push(page::status(
            page::Status::Ok,
            CopyText::KitSavedTo
                .get()
                .replacen("{folder}", &saved.folder, 1),
        ));
    }
    if kit.file_error {
        content = content.push(error_note(CopyText::KitSaveError.get()));
    }
    let idle = !kit.busy();
    let save = idle.then(|| wrap(RecoveryKitMessage::KitFile(KitFlowMessage::SaveFile)));
    let leave = idle.then(|| wrap(RecoveryKitMessage::Cancel));
    let (left, right) = if kit.file_saved() {
        (
            page::button(
                "tenshu.kit.file.save-another",
                CopyText::KitSaveAnotherCopy.get(),
                save,
            ),
            page::primary(
                "tenshu.kit.file.done",
                CopyText::BackToSettings.get(),
                leave,
            ),
        )
    } else {
        (
            page::button("tenshu.kit.file.cancel", CopyText::Cancel.get(), leave),
            page::primary("tenshu.kit.file.save", CopyText::KitSaveFile.get(), save),
        )
    };
    content
        .push(page::rule())
        .push(
            Row::new()
                .spacing(8)
                .align_y(Alignment::Center)
                .push(left)
                .push(Space::new().width(Length::Fill))
                .push(right),
        )
        .into()
}

/// Name exactly the hosted paths being removed, always password first.
pub(crate) fn confirm_remove_paths(password: bool, keychain: bool) -> Vec<&'static str> {
    let mut paths = Vec::new();
    if password {
        paths.push(CopyText::YourPasswordEncryptedRecoveryKit.get());
    }
    if keychain {
        paths.push(CopyText::TheCopySealedToYourPhoneKeychain.get());
    }
    paths
}

pub fn confirm_remove_view<'a>(password: bool, keychain: bool) -> Element<'a, Message> {
    let paths = confirm_remove_paths(password, keychain)
        .into_iter()
        .map(|path| page::row(path).into());
    flow(
        CopyText::RemoveYourRecoveryKit.get(),
        CopyText::ThisWillDeleteFromYourConnectAccount.get(),
    )
    .push(page::rows(paths))
    .push(design::body(
        CopyText::CoincubeCanTUndoThisYourCubeAndThe.get(),
    ))
    .push(page::rule())
    .push(
        Row::new()
            .spacing(8)
            .align_y(Alignment::Center)
            .push(page::button(
                "tenshu.kit.remove.cancel",
                CopyText::Cancel.get(),
                Some(wrap(RecoveryKitMessage::Cancel)),
            ))
            .push(Space::new().width(Length::Fill))
            .push(
                ActionButton::new(
                    "tenshu.kit.remove.confirm",
                    CopyText::RemoveBackup.get(),
                    ActionKind::Destructive,
                    Message::FocusAction,
                )
                .compact()
                .on_press(wrap(RecoveryKitMessage::ConfirmRemove)),
            ),
    )
    .into()
}

pub fn removing_view() -> Element<'static, Message> {
    flow(CopyText::RemovingRecoveryKitFromConnect.get(), "")
        .push(page::status(page::Status::Busy, CopyText::Removing.get()))
        .into()
}

pub fn completed_view(
    updated_at: &str,
    has_seed: bool,
    has_descriptor: bool,
) -> Element<'static, Message> {
    let subtitle = match (has_seed, has_descriptor) {
        (true, true) => CopyText::KitSeedAndDescriptorSaved.get(),
        (true, false) => CopyText::YourMasterSeedPhraseIsBackedUpAddYour.get(),
        (false, true) => CopyText::YourWalletDescriptorIsBackedUp.get(),
        (false, false) => CopyText::NothingIsCurrentlyBackedUp.get(),
    };
    flow(CopyText::RecoveryKitBackedUp.get(), subtitle)
        .push(page::status(
            if has_seed || has_descriptor {
                page::Status::Ok
            } else {
                page::Status::Off
            },
            if has_seed || has_descriptor {
                localized_copy("Backed up")
            } else {
                localized_copy("Not backed up")
            },
        ))
        .push(design::caption(
            CopyText::KitLastUpdated
                .get()
                .replacen("{date}", updated_at, 1),
        ))
        .push(page::rule())
        .push(page::primary(
            "tenshu.kit.done",
            CopyText::BackToSettings.get(),
            Some(wrap(RecoveryKitMessage::DismissCompleted)),
        ))
        .into()
}

pub fn error_view(message: &str) -> Element<'static, Message> {
    flow(CopyText::CouldnTCompleteRecoveryKitAction.get(), "")
        .push(page::note(
            Tone::Bad,
            design::body(coincube_ui::locale::notice(message.to_owned()))
                .style(|t| theme::design::text::tone(t, Tone::Bad)),
            None,
        ))
        .push(page::rule())
        .push(page::primary(
            "tenshu.kit.error.back",
            CopyText::BackToSettings.get(),
            Some(wrap(RecoveryKitMessage::Cancel)),
        ))
        .into()
}

/// Returns `Some(wizard)` when the flow is active and should take
/// over the settings page, `None` when the card should render inline.
pub fn dispatch<'a>(
    state: &'a RecoveryKitState,
    pin: &'a PinInput,
    status: Option<&'a RecoveryKitStatus>,
    identity: &[String],
) -> Option<Element<'a, Message>> {
    match state {
        RecoveryKitState::None => None,
        RecoveryKitState::PinEntry { error, .. } => Some(pin_entry_view(pin, error.as_deref())),
        RecoveryKitState::ProtectionChoice { phone, error, .. } => {
            // Surface what's already backed up so the user knows what an Update
            // will re-encrypt / add to (empty in Create mode → no pills).
            let (password_backed, keychain_backed) = backup_methods_present(status);
            Some(protection_choice_view(
                phone,
                error.as_deref(),
                password_backed,
                keychain_backed,
            ))
        }
        RecoveryKitState::PhoneSealing { .. } => Some(phone_sealing_view()),
        RecoveryKitState::PhonePreparing { .. } => Some(phone_preparing_view()),
        RecoveryKitState::PhoneVerify {
            resolved,
            key_changed,
            code_confirmed,
            seed_confirmed,
            ..
        } => Some(phone_verify_view(
            resolved.code.as_str(),
            resolved.includes_seed,
            *key_changed,
            *code_confirmed,
            *seed_confirmed,
        )),
        RecoveryKitState::PasskeyReauth { .. } => Some(passkey_reauth_view()),
        RecoveryKitState::PasswordEntry {
            password,
            confirm,
            acknowledged,
            error,
            ..
        } => Some(password_entry_view(
            password,
            confirm,
            *acknowledged,
            error.as_deref(),
            identity,
            wrap,
        )),
        RecoveryKitState::Uploading { .. } => Some(uploading_view()),
        RecoveryKitState::SealingFile { .. } => Some(sealing_file_view()),
        RecoveryKitState::KitFile { kit, .. } => Some(kit_file_view(kit)),
        RecoveryKitState::ConfirmRemove => {
            // Name exactly which backup paths the confirm will delete, from the
            // current per-method presence (master F5).
            let (password, keychain) = backup_methods_present(status);
            Some(confirm_remove_view(password, keychain))
        }
        RecoveryKitState::Removing => Some(removing_view()),
        RecoveryKitState::Completed {
            updated_at,
            now_has_seed,
            now_has_descriptor,
        } => Some(completed_view(
            updated_at,
            *now_has_seed,
            *now_has_descriptor,
        )),
        RecoveryKitState::Error { message } => Some(error_view(message)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::app::view::shared::landing::capture;

    #[test]
    fn kit_flow_fits_desktop_sizes_and_themes() {
        let pin = PinInput::new();
        let empty = Zeroizing::new(String::new());
        let sample = Zeroizing::new("SYNTHETIC recovery fixture 2026!".to_owned());
        let mismatch = Zeroizing::new("SYNTHETIC mismatch fixture".to_owned());
        let unsaved = crate::home::kit_step::KitFlow::default();
        let saved = crate::home::kit_step::KitFlow {
            file: Some(crate::home::kit_step::KitFileSaved {
                at: 1_700_000_000,
                folder: "USB Drive/COINCUBE".into(),
            }),
            file_error: true,
            ..Default::default()
        };
        for (appearance, palette) in [
            ("dark", theme::Theme::dark()),
            ("light", theme::Theme::light()),
        ] {
            for size in [(1024, 768), (1440, 900)] {
                let cases = vec![
                    ("pin", pin_entry_view(&pin, None)),
                    (
                        "pin-error",
                        pin_entry_view(&pin, Some("Incorrect PIN. Please try again.")),
                    ),
                    (
                        "password",
                        password_entry_view(&empty, &empty, false, None, &[], wrap),
                    ),
                    (
                        "password-mismatch",
                        password_entry_view(
                            &sample,
                            &mismatch,
                            true,
                            Some("Couldn't upload. Try again."),
                            &[],
                            wrap,
                        ),
                    ),
                    (
                        "password-ready",
                        password_entry_view(&sample, &sample, true, None, &[], wrap),
                    ),
                    (
                        "choice-ready",
                        protection_choice_view(&PhoneKey::Present, None, true, true),
                    ),
                    (
                        "choice-absent",
                        protection_choice_view(&PhoneKey::Absent, None, false, false),
                    ),
                    (
                        "choice-checking",
                        protection_choice_view(&PhoneKey::Checking, None, false, false),
                    ),
                    ("phone-sealing", phone_sealing_view()),
                    ("passkey", passkey_reauth_view()),
                    ("uploading", uploading_view()),
                    ("sealing-file", sealing_file_view()),
                    ("kit-file", kit_file_view(&unsaved)),
                    ("kit-file-saved", kit_file_view(&saved)),
                    ("remove-both", confirm_remove_view(true, true)),
                    ("remove-password", confirm_remove_view(true, false)),
                    ("remove-phone", confirm_remove_view(false, true)),
                    ("removing", removing_view()),
                    (
                        "complete",
                        completed_view("5 Nov 2026, 12:00 UTC", true, true),
                    ),
                    (
                        "error",
                        error_view(
                            "The connection was interrupted. Return to Settings and try again.",
                        ),
                    ),
                ];
                for (name, content) in cases {
                    let inspection = capture::inspect(
                        &format!("kit-flow-{}", name),
                        content,
                        size,
                        appearance,
                        palette,
                    );
                    assert!(
                        !inspection.text.is_empty(),
                        "{} must explain its state",
                        name
                    );
                    assert!(
                        inspection
                            .text
                            .iter()
                            .all(|(_, bounds)| bounds.y + bounds.height <= (size.1 - 100) as f32),
                        "{} must fit the minimum desktop height",
                        name
                    );
                }
            }
        }
    }

    #[test]
    fn phone_choices_stay_disabled_until_key_is_present() {
        use iced::advanced::widget::Id;
        for phone in [
            PhoneKey::Checking,
            PhoneKey::Absent,
            PhoneKey::Error("Unable to check phone key.".into()),
            PhoneKey::Present,
        ] {
            let ready = matches!(phone, PhoneKey::Present);
            let inspection = capture::inspect(
                "kit-phone-gates",
                protection_choice_view(&phone, None, true, true),
                (1024, 768),
                "dark",
                theme::Theme::dark(),
            );
            assert!(inspection.has_focus(Id::new("tenshu.kit.password")));
            for id in ["tenshu.kit.phone", "tenshu.kit.both"] {
                assert_eq!(inspection.has_focus(Id::new(id)), ready);
            }
            assert_eq!(
                inspection.has_focus(Id::new("tenshu.kit.recheck")),
                matches!(phone, PhoneKey::Absent | PhoneKey::Error(_))
            );
        }
    }

    #[test]
    fn removal_keeps_both_cancel_and_explicit_destructive_confirmation() {
        for (password, phone) in [(true, false), (false, true), (true, true)] {
            let inspection = capture::inspect(
                "kit-removal-gates",
                confirm_remove_view(password, phone),
                (1024, 768),
                "dark",
                theme::Theme::dark(),
            );
            assert_eq!(
                inspection.contains("Your password-encrypted Recovery Kit"),
                password
            );
            assert_eq!(
                inspection.contains("The copy sealed to your phone (COINCUBE Mobile)"),
                phone
            );
            assert!(inspection.contains("COINCUBE can't undo this."));
            assert!(inspection.contains("only removes the copies hosted in Connect"));
            for (id, expected) in [
                ("tenshu.kit.remove.cancel", RecoveryKitMessage::Cancel),
                (
                    "tenshu.kit.remove.confirm",
                    RecoveryKitMessage::ConfirmRemove,
                ),
            ] {
                for pointer in [false, true] {
                    let messages = capture::activate(
                        confirm_remove_view(password, phone),
                        iced::advanced::widget::Id::new(id),
                        (1024, 768),
                        pointer,
                    );
                    assert!(messages.iter().any(|message| matches!(message, Message::Settings(SettingsMessage::RecoveryKit(action)) if std::mem::discriminant(action) == std::mem::discriminant(&expected))));
                }
            }
        }
    }

    // The confirm screen must name exactly the backup paths that will be
    // deleted, in a deterministic order, for each method combination (plan
    // §PR2). Testing the pure path list is the Element-free equivalent of the
    // three-combination confirm-view snapshot.

    #[test]
    fn confirm_remove_paths_password_only() {
        assert_eq!(
            confirm_remove_paths(true, false),
            vec!["Your password-encrypted Recovery Kit"]
        );
    }

    #[test]
    fn confirm_remove_paths_keychain_only() {
        assert_eq!(
            confirm_remove_paths(false, true),
            vec!["The copy sealed to your phone (COINCUBE Mobile)"]
        );
    }

    #[test]
    fn confirm_remove_paths_both_lists_password_first() {
        assert_eq!(
            confirm_remove_paths(true, true),
            vec![
                "Your password-encrypted Recovery Kit",
                "The copy sealed to your phone (COINCUBE Mobile)",
            ]
        );
    }

    #[test]
    fn kit_file_view_buttons_join_focus_order_when_idle_and_disable_when_busy() {
        use crate::app::view::shared::landing::capture;
        use crate::home::kit_step::{KitFileSaved, KitFlow};
        use iced::advanced::widget::Id;

        for (saved, busy, ids) in [
            (
                false,
                false,
                ["tenshu.kit.file.cancel", "tenshu.kit.file.save"],
            ),
            (
                false,
                true,
                ["tenshu.kit.file.cancel", "tenshu.kit.file.save"],
            ),
            (
                true,
                false,
                ["tenshu.kit.file.save-another", "tenshu.kit.file.done"],
            ),
            (
                true,
                true,
                ["tenshu.kit.file.save-another", "tenshu.kit.file.done"],
            ),
        ] {
            let flow = KitFlow {
                file: saved.then(|| KitFileSaved {
                    at: 1,
                    folder: "USB Drive".into(),
                }),
                file_busy: busy,
                ..KitFlow::default()
            };
            let inspection = capture::inspect(
                "kit-file-focus",
                kit_file_view(&flow),
                (1024, 768),
                "dark",
                theme::Theme::dark(),
            );
            for id in ids {
                assert_eq!(
                    inspection.has_focus(Id::new(id)),
                    !busy,
                    "saved={saved} busy={busy} id={id}"
                );
            }
        }
    }
}
