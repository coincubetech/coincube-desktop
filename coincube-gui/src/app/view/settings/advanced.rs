//! Settings › Backup › Advanced: the second backup path, the recovery phrase
//! plus the Vault descriptor. The disclosure under the Recovery Kit with its
//! two rows, the recovery phrase steps (warning, Cube PIN, the words, a check
//! of three of them, done) and the Vault descriptor steps (intro, then the
//! descriptor with Copy and Save).
//!
//! Each step shows at most one accent button. Boxes are told apart by fill
//! and have no outline. Neither action reads or writes a Recovery Kit record.

use coincube_ui::locale::copy as localized_copy;
use coincube_ui::locale::Text as CopyText;
use coincube_ui::{
    component::design::{self, Tone},
    font, icon, theme,
    widget::{action::Action, CheckBox, Column, Container, Element, Row},
};
use iced::widget::text::Wrapping;
use iced::widget::Space;
use iced::{Alignment, Length};

use super::{backup, page};
use crate::app::cache::Cache;
use crate::app::state::settings::general::{BackupSeedState, WordCheck};
use crate::app::state::settings::vault_descriptor::{
    DescriptorOutcome, DescriptorStep, VaultDescriptorBackup,
};
use crate::app::view::message::{
    BackupWalletMessage, Message, SettingsMessage, VaultDescriptorMessage,
};
use crate::app::view::shared::kit_badge as kit_badge_view;
use crate::chain::{canonical_network_name, ChainId};
use crate::pin_input::PinInput;

pub const ADVANCED_ID: &str = "tenshu.settings.backup.advanced";
pub const PHRASE_SHOW_ID: &str = "tenshu.settings.backup.seed";
pub const DESCRIPTOR_SHOW_ID: &str = "tenshu.settings.backup.descriptor";

pub const PHRASE_CANCEL_ID: &str = "tenshu.settings.backup.phrase.cancel";
/// The step's way forward: "Show recovery phrase", "Unlock", "I've written
/// it down", "Done".
pub const PHRASE_NEXT_ID: &str = "tenshu.settings.backup.phrase.next";
pub const PHRASE_AGAIN_ID: &str = "tenshu.settings.backup.phrase.again";
/// The check's choices, top to bottom.
pub const PHRASE_PICK_IDS: [&str; 4] = [
    "tenshu.settings.backup.phrase.pick-1",
    "tenshu.settings.backup.phrase.pick-2",
    "tenshu.settings.backup.phrase.pick-3",
    "tenshu.settings.backup.phrase.pick-4",
];

pub const DESCRIPTOR_CANCEL_ID: &str = "tenshu.settings.backup.descriptor.cancel";
pub const DESCRIPTOR_REVEAL_ID: &str = "tenshu.settings.backup.descriptor.reveal";
pub const DESCRIPTOR_COPY_ID: &str = "tenshu.settings.backup.descriptor.copy";
pub const DESCRIPTOR_SAVE_ID: &str = "tenshu.settings.backup.descriptor.save";
pub const DESCRIPTOR_DONE_ID: &str = "tenshu.settings.backup.descriptor.done";

fn phrase(msg: BackupWalletMessage) -> Message {
    Message::Settings(SettingsMessage::BackupMasterSeed(msg))
}

fn descriptor(msg: VaultDescriptorMessage) -> Message {
    Message::Settings(SettingsMessage::VaultDescriptor(msg))
}

/// The Advanced disclosure under the Recovery Kit: closed until asked for,
/// then the intro line and the two rows.
pub fn section<'a>(cache: &Cache, open: bool) -> Element<'a, Message> {
    let chevron = if open {
        icon::down_icon()
    } else {
        icon::collapsed_icon()
    };
    let toggle = Action::new(
        ADVANCED_ID,
        Row::new()
            .spacing(6)
            .align_y(Alignment::Center)
            .push(chevron.size(12))
            .push(
                iced::widget::text(CopyText::BackupAdvanced.get())
                    .size(13)
                    .font(font::MEDIUM)
                    .wrapping(Wrapping::None),
            ),
        Message::FocusAction,
    )
    .padding([4, 0])
    .style(|t: &theme::Theme, status| {
        use iced::widget::button::Status;
        let shell = &t.colors.shell;
        iced::widget::button::Style {
            text_color: match status {
                Status::Hovered | Status::Pressed => shell.ink,
                _ => shell.muted,
            },
            ..Default::default()
        }
    })
    .on_press(SettingsMessage::ToggleBackupAdvanced.into());

    let mut column = Column::new()
        .width(Length::Fill)
        .push(Space::new().height(Length::Fixed(12.0)))
        .push(toggle);
    if !open {
        return column.into();
    }

    let phrase_row = page::row(CopyText::RecoveryPhrase.get())
        .description(CopyText::RecoveryPhraseTwelveWords.get())
        .control(page::button(
            PHRASE_SHOW_ID,
            CopyText::ShowEllipsis.get(),
            Some(phrase(BackupWalletMessage::Start)),
        ));
    let descriptor_row = page::row(CopyText::VaultDescriptor.get())
        .accessory(kit_badge_view::tip(CopyText::VaultDescriptorTip.get()))
        .description(CopyText::VaultDescriptorPublicMap.get())
        // Only a Vault made here has a descriptor to show.
        .control(if cache.has_inheritance_vault() {
            page::button(
                DESCRIPTOR_SHOW_ID,
                CopyText::ShowEllipsis.get(),
                Some(descriptor(VaultDescriptorMessage::Start)),
            )
        } else {
            page::status(page::Status::Off, CopyText::KitHintNoVaultYet.get())
        });
    column = column
        .push(Space::new().height(Length::Fixed(6.0)))
        .push(design::caption(CopyText::BackupAdvancedIntro.get()))
        .push(Space::new().height(Length::Fixed(10.0)))
        .push(page::rows([phrase_row.into(), descriptor_row.into()]));
    column.into()
}

/// A step's title, with its (i) when it has one, and the line under it.
/// Same rhythm as [`page::flow_intro`].
fn step<'a>(title: &'a str, tip: Option<&'a str>, detail: Option<&'a str>) -> Column<'a, Message> {
    let mut title_row = Row::new()
        .spacing(8)
        .align_y(Alignment::Center)
        .push(design::heading(title));
    if let Some(tip) = tip {
        title_row = title_row.push(kit_badge_view::tip(tip));
    }
    let mut head = Column::new().width(Length::Fill).spacing(6).push(title_row);
    if let Some(detail) = detail {
        head = head.push(design::body(detail).style(theme::design::text::muted));
    }
    Column::new()
        .width(Length::Fill)
        .max_width(640)
        .spacing(24)
        .push(Space::new().height(8))
        .push(head)
}

/// A filled box (panel on the page background), no outline.
fn filled(radius: f32) -> impl Fn(&theme::Theme) -> iced::widget::container::Style {
    move |t: &theme::Theme| iced::widget::container::Style {
        background: Some(iced::Background::Color(t.colors.shell.panel)),
        border: iced::Border {
            radius: radius.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// A notice: a filled row with its glyph, a title and one line.
fn note<'a>(tone: Tone, title: Option<String>, detail: String) -> Element<'a, Message> {
    let (glyph, _) = page::status_glyph(match tone {
        Tone::Bad => page::Status::Bad,
        _ => page::Status::Warn,
    });
    let mut text = Column::new().width(Length::Fill).spacing(1);
    if let Some(title) = title {
        text = text.push(
            iced::widget::text(title)
                .size(13)
                .font(font::SEMIBOLD)
                .style(theme::design::text::ink),
        );
    }
    text = text.push(page::muted(detail));
    Container::new(
        Row::new()
            .spacing(10)
            .align_y(Alignment::Start)
            .push(
                Container::new(
                    glyph
                        .size(16)
                        .style(move |t: &theme::Theme| theme::design::text::tone(t, tone)),
                )
                .padding(iced::Padding::default().top(1.0)),
            )
            .push(text),
    )
    .padding([11, 13])
    .width(Length::Fill)
    .style(filled(10.0))
    .into()
}

/// A warning or error notice from one string. A toast-shaped error keeps
/// its title and its guidance with the reference (`split_toast`); any other
/// line gives its first sentence as the title and the rest under it.
fn sentence_note<'a>(tone: Tone, text: String) -> Element<'a, Message> {
    if let (title, Some(detail)) = crate::user_error::split_toast(&text) {
        return note(tone, Some(title.to_owned()), detail.to_owned());
    }
    match text.split_once(". ") {
        Some((title, detail)) => note(tone, Some(title.to_owned()), detail.to_owned()),
        None => note(tone, None, text),
    }
}

/// The step's actions under a rule: Cancel on the left, the rest on the right.
fn foot<'a>(
    left: Option<Element<'a, Message>>,
    right: impl IntoIterator<Item = Element<'a, Message>>,
) -> Element<'a, Message> {
    let mut row = Row::new().spacing(8).align_y(Alignment::Center);
    if let Some(left) = left {
        row = row.push(left);
    }
    row = row.push(Space::new().width(Length::Fill));
    for action in right {
        row = row.push(action);
    }
    Column::new()
        .spacing(16)
        .push(page::rule())
        .push(row)
        .into()
}

fn phrase_cancel<'a>(enabled: bool) -> Element<'a, Message> {
    page::button(
        PHRASE_CANCEL_ID,
        CopyText::Cancel.get(),
        enabled.then(|| phrase(BackupWalletMessage::PreviousStep)),
    )
}

/// Before anything is unlocked: the warning and its acknowledgement.
fn warning_view<'a>(checked: bool) -> Element<'a, Message> {
    step(
        CopyText::PhraseWarningTitle.get(),
        Some(CopyText::PhraseWarningTip.get()),
        None,
    )
    .push(note(
        Tone::Warn,
        Some(CopyText::PhraseWarningTakeFunds.get().to_owned()),
        CopyText::PhraseWarningNeverAsk.get().to_owned(),
    ))
    .push(
        CheckBox::new(checked)
            .label(CopyText::PhraseWarningAcknowledge.get())
            .on_toggle(|_| phrase(BackupWalletMessage::ToggleBackupIntroCheck))
            .style(theme::checkbox::primary)
            .text_size(14)
            .size(18)
            .spacing(10)
            .width(Length::Fill),
    )
    .push(foot(
        Some(phrase_cancel(true)),
        [page::primary(
            PHRASE_NEXT_ID,
            CopyText::ShowRecoveryPhrase.get(),
            checked.then(|| phrase(BackupWalletMessage::NextStep)),
        )],
    ))
    .into()
}

/// The Cube PIN, on the Launcher's compact PIN fields.
fn pin_view<'a>(pin: &'a PinInput, error: Option<&'a str>) -> Element<'a, Message> {
    let mut content = step(
        CopyText::ConfirmYourCubePin.get(),
        None,
        Some(CopyText::PhrasePinBody.get()),
    )
    .push(
        Column::new()
            .spacing(8)
            .push(design::label(CopyText::CubePin.get()))
            .push(
                pin.face_view()
                    .map(|m| phrase(BackupWalletMessage::PinInput(m))),
            ),
    );
    if let Some(error) = error {
        content = content.push(sentence_note(
            Tone::Bad,
            coincube_ui::locale::notice(error.to_owned()),
        ));
    }
    content
        .push(foot(
            Some(phrase_cancel(true)),
            [page::primary(
                PHRASE_NEXT_ID,
                CopyText::Unlock.get(),
                pin.is_complete()
                    .then(|| phrase(BackupWalletMessage::VerifyPin)),
            )],
        ))
        .into()
}

/// The line that names the Cube's network beside its words. A BIP39 phrase
/// is identical on every chain, so the paper has to carry the network.
pub fn network_line(chain: ChainId) -> String {
    CopyText::PhraseNetwork
        .get()
        .replacen("{network}", canonical_network_name(chain), 1)
}

/// The twelve numbered words, three to a row. `failed` follows a check that
/// did not match.
fn words_view<'a>(mnemonic: &'a [String], chain: ChainId, failed: bool) -> Element<'a, Message> {
    let mut grid = Column::new().spacing(8).width(Length::Fill);
    for line in mnemonic.chunks(3).enumerate() {
        let (row_index, words) = line;
        let mut row = Row::new().spacing(8).width(Length::Fill);
        for (column, word) in words.iter().enumerate() {
            row = row.push(
                Container::new(
                    Row::new()
                        .spacing(8)
                        .align_y(Alignment::Center)
                        .push(
                            Container::new(
                                design::mono(format!("{}", row_index * 3 + column + 1))
                                    .style(theme::design::text::muted),
                            )
                            .width(20),
                        )
                        .push(design::mono(word.as_str()).font(font::MONO_MEDIUM)),
                )
                .width(Length::FillPortion(1))
                .padding([9, 10])
                .style(filled(6.0)),
            );
        }
        grid = grid.push(row);
    }
    let mut content = step(
        CopyText::WriteDownYourRecoveryPhrase.get(),
        None,
        Some(CopyText::PhraseWriteBody.get()),
    );
    if failed {
        content = content.push(sentence_note(
            Tone::Bad,
            CopyText::PhraseCheckFailed.get().to_owned(),
        ));
    }
    content
        .push(
            Row::new()
                .spacing(8)
                .align_y(Alignment::Center)
                .push(design::body(network_line(chain)).style(theme::design::text::muted))
                .push(kit_badge_view::tip(CopyText::PhraseNetworkTip.get())),
        )
        .push(grid)
        .push(foot(
            Some(phrase_cancel(true)),
            [page::primary(
                PHRASE_NEXT_ID,
                CopyText::IVeWrittenItDown.get(),
                Some(phrase(BackupWalletMessage::NextStep)),
            )],
        ))
        .into()
}

/// One question of the check: the word's number, and its choices. No pick
/// says right or wrong, so the list has no accent action.
fn check_view<'a>(check: &'a WordCheck, mnemonic: &'a [String]) -> Element<'a, Message> {
    let question = check.question();
    let choices = &check.choices[question];
    let last = choices.len().saturating_sub(1);
    let mut picks = Column::new().width(Length::Fill);
    for (index, word) in choices
        .iter()
        .filter_map(|position| mnemonic.get(position.checked_sub(1)?))
        .enumerate()
        .take(PHRASE_PICK_IDS.len())
    {
        if index > 0 {
            picks = picks.push(
                Container::new(Space::new())
                    .width(Length::Fill)
                    .height(Length::Fixed(1.0))
                    .style(|t: &theme::Theme| iced::widget::container::Style {
                        background: Some(iced::Background::Color(t.colors.shell.rule)),
                        ..Default::default()
                    }),
            );
        }
        // The hover fill follows the box's corners.
        let corners = iced::border::Radius {
            top_left: if index == 0 { 10.0 } else { 0.0 },
            top_right: if index == 0 { 10.0 } else { 0.0 },
            bottom_right: if index == last { 10.0 } else { 0.0 },
            bottom_left: if index == last { 10.0 } else { 0.0 },
        };
        picks = picks.push(
            Action::new(
                PHRASE_PICK_IDS[index],
                Container::new(
                    iced::widget::text(word.as_str())
                        .size(14)
                        .font(font::MONO_MEDIUM),
                )
                .padding([12, 14])
                .width(Length::Fill),
                Message::FocusAction,
            )
            .width(Length::Fill)
            .padding(0)
            .style(move |t: &theme::Theme, status| {
                use iced::widget::button::Status;
                let shell = &t.colors.shell;
                iced::widget::button::Style {
                    background: matches!(status, Status::Hovered | Status::Pressed)
                        .then_some(iced::Background::Color(shell.hover)),
                    text_color: shell.ink,
                    border: iced::Border {
                        radius: corners,
                        ..Default::default()
                    },
                    ..Default::default()
                }
            })
            .on_press_maybe(
                (!check.saving).then(|| phrase(BackupWalletMessage::PickWord(index as u8))),
            ),
        );
    }

    let mut content = Column::new()
        .width(Length::Fill)
        .max_width(640)
        .spacing(24)
        .push(Space::new().height(8))
        .push(
            Column::new()
                .width(Length::Fill)
                .spacing(6)
                .push(design::heading(CopyText::PhraseCheckTitle.get().replacen(
                    "{pos}",
                    &check.positions[question].to_string(),
                    1,
                )))
                .push(design::caption(
                    CopyText::PhraseCheckProgress.get().replacen(
                        "{i}",
                        &(question + 1).to_string(),
                        1,
                    ),
                )),
        );
    if let Some(error) = &check.error {
        content = content.push(sentence_note(
            Tone::Bad,
            coincube_ui::locale::notice(error.clone()),
        ));
    } else if check.retry {
        content = content.push(sentence_note(
            Tone::Bad,
            CopyText::PhraseCheckFailed.get().to_owned(),
        ));
    }
    content = content.push(Container::new(picks).max_width(360).style(filled(10.0)));
    if check.saving {
        content = content.push(page::status(page::Status::Busy, CopyText::Saving.get()));
    }
    content
        .push(foot(
            Some(phrase_cancel(!check.saving)),
            [page::button(
                PHRASE_AGAIN_ID,
                CopyText::PhraseCheckShowAgain.get(),
                (!check.saving).then(|| phrase(BackupWalletMessage::ShowWordsAgain)),
            )],
        ))
        .into()
}

fn checked_view<'a>() -> Element<'a, Message> {
    step(
        CopyText::PhraseCheckedTitle.get(),
        None,
        Some(CopyText::PhraseCheckedBody.get()),
    )
    .push(foot(
        None,
        [page::primary(
            PHRASE_NEXT_ID,
            CopyText::Done.get(),
            Some(phrase(BackupWalletMessage::Complete)),
        )],
    ))
    .into()
}

/// The recovery phrase step that takes over the Backup page, if one is open.
pub fn phrase_step<'a>(
    state: &'a BackupSeedState,
    pin: &'a PinInput,
    mnemonic: Option<&'a [String]>,
    chain: ChainId,
) -> Option<Element<'a, Message>> {
    match state {
        BackupSeedState::None => None,
        BackupSeedState::Intro(checked) => Some(warning_view(*checked)),
        BackupSeedState::PinEntry { error } => Some(pin_view(pin, error.as_deref())),
        BackupSeedState::PasskeyReauth => Some(backup::passkey_reauth_view()),
        BackupSeedState::Error(message) => Some(backup::backup_error_view(message)),
        BackupSeedState::RecoveryPhrase { failed } => {
            Some(words_view(mnemonic?, chain, failed.is_some()))
        }
        BackupSeedState::Check(check) => Some(check_view(check, mnemonic?)),
        BackupSeedState::Completed => Some(checked_view()),
    }
}

fn descriptor_close<'a>(id: &'static str, label: &'a str, accent: bool) -> Element<'a, Message> {
    let close = Some(descriptor(VaultDescriptorMessage::Close));
    if accent {
        page::primary(id, label, close)
    } else {
        page::button(id, label, close)
    }
}

fn descriptor_intro_view<'a>() -> Element<'a, Message> {
    step(
        CopyText::DescriptorBackupTitle.get(),
        None,
        Some(CopyText::DescriptorBackupBody.get()),
    )
    .push(sentence_note(
        Tone::Warn,
        CopyText::DescriptorBackupWarning.get().to_owned(),
    ))
    .push(foot(
        Some(descriptor_close(
            DESCRIPTOR_CANCEL_ID,
            CopyText::Cancel.get(),
            false,
        )),
        [page::primary(
            DESCRIPTOR_REVEAL_ID,
            CopyText::ShowDescriptor.get(),
            Some(descriptor(VaultDescriptorMessage::Show)),
        )],
    ))
    .into()
}

/// The descriptor with Copy and Save. What the last action did decides the
/// line under it and which one action is the accent one.
pub(crate) fn descriptor_view<'a>(
    text: &'a str,
    cube: &'a str,
    network: &'a str,
    outcome: &'a DescriptorOutcome,
    saving: bool,
) -> Element<'a, Message> {
    let copy = || {
        page::button(
            DESCRIPTOR_COPY_ID,
            localized_copy("Copy"),
            Some(descriptor(VaultDescriptorMessage::Copy)),
        )
    };
    let save = |label: &'a str| {
        page::primary(
            DESCRIPTOR_SAVE_ID,
            label,
            (!saving).then(|| descriptor(VaultDescriptorMessage::Save)),
        )
    };
    let cancel = || {
        Some(descriptor_close(
            DESCRIPTOR_CANCEL_ID,
            CopyText::Cancel.get(),
            false,
        ))
    };
    let done = |accent| descriptor_close(DESCRIPTOR_DONE_ID, CopyText::Done.get(), accent);
    let save_label = CopyText::SaveDescriptorFile.get();

    let (line, actions): (Option<Element<'a, Message>>, Element<'a, Message>) = match outcome {
        DescriptorOutcome::None => (None, foot(cancel(), [copy(), save(save_label)])),
        DescriptorOutcome::Copied => (
            Some(page::status(page::Status::Ok, CopyText::Copied.get())),
            foot(None, [save(save_label), done(false)]),
        ),
        DescriptorOutcome::Saved { folder } => (
            Some(page::status(
                page::Status::Ok,
                CopyText::SavedToFolder
                    .get()
                    .replacen("{folder}", folder, 1),
            )),
            foot(None, [done(true)]),
        ),
        DescriptorOutcome::SaveFailed => (
            Some(sentence_note(
                Tone::Bad,
                CopyText::DescriptorSaveFailed.get().to_owned(),
            )),
            foot(cancel(), [copy(), save(localized_copy("Try again"))]),
        ),
    };
    let meta = CopyText::DescriptorMeta
        .get()
        .replacen("{cube}", cube, 1)
        .replacen("{network}", network, 1);
    let mut content = step(
        CopyText::YourVaultDescriptor.get(),
        None,
        Some(CopyText::DescriptorKeepWithPhrase.get()),
    )
    .push(
        Column::new()
            .width(Length::Fill)
            .spacing(8)
            .push(
                Container::new(
                    design::mono(text)
                        .font(font::MONO_MEDIUM)
                        .wrapping(Wrapping::Glyph)
                        .style(theme::design::text::muted),
                )
                .padding([12, 14])
                .width(Length::Fill)
                .style(filled(8.0)),
            )
            .push(design::caption(meta)),
    );
    if let Some(line) = line {
        content = content.push(line);
    }
    content.push(actions).into()
}

/// The Vault descriptor step that takes over the Backup page, if one is open.
pub fn descriptor_step<'a>(
    state: &'a VaultDescriptorBackup,
    cache: &'a Cache,
) -> Option<Element<'a, Message>> {
    match &state.step {
        DescriptorStep::None => None,
        DescriptorStep::Intro => Some(descriptor_intro_view()),
        DescriptorStep::Shown { text, outcome, .. } => Some(descriptor_view(
            text,
            &cache.cube_name,
            canonical_network_name(cache.chain()),
            outcome,
            state.saving,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::view::nav::shell::capture_tests;
    use crate::app::view::shared::landing::capture;
    use coincube_ui::locale::{render_in, Language};

    /// Deliberately not a mnemonic: no wallet material belongs in captures.
    fn sample_words() -> Vec<String> {
        (1..=12).map(|i| format!("sample-{i:02}")).collect()
    }

    fn check(retry: bool, picks: usize, saving: bool, error: Option<&str>) -> WordCheck {
        WordCheck {
            positions: [3, 7, 11],
            choices: [vec![1, 3, 5, 8], vec![2, 4, 7, 9], vec![6, 10, 11, 12]],
            picks: vec![0; picks],
            retry,
            saving,
            error: error.map(str::to_owned),
        }
    }

    /// Every recovery phrase step, by name.
    fn phrase_states() -> Vec<(&'static str, BackupSeedState)> {
        vec![
            ("warning", BackupSeedState::Intro(false)),
            ("warning-ticked", BackupSeedState::Intro(true)),
            ("pin", BackupSeedState::PinEntry { error: None }),
            (
                "pin-wrong",
                BackupSeedState::PinEntry {
                    error: Some("Incorrect PIN. Please try again.".into()),
                },
            ),
            ("passkey", BackupSeedState::PasskeyReauth),
            ("words", BackupSeedState::RecoveryPhrase { failed: None }),
            (
                "words-failed",
                BackupSeedState::RecoveryPhrase {
                    failed: Some([3, 7, 11]),
                },
            ),
            (
                "check-1",
                BackupSeedState::Check(check(false, 0, false, None)),
            ),
            (
                "check-3",
                BackupSeedState::Check(check(false, 2, false, None)),
            ),
            (
                "check-retry",
                BackupSeedState::Check(check(true, 0, false, None)),
            ),
            (
                "check-saving",
                BackupSeedState::Check(check(false, 3, true, None)),
            ),
            (
                "check-save-failed",
                BackupSeedState::Check(check(
                    false,
                    2,
                    false,
                    Some(
                        "Couldn't record that your seed is backed up — Your seed is safe — \
                         only the reminder didn't save. Try again. (Ref: CC-CONFIG)",
                    ),
                )),
            ),
            ("done", BackupSeedState::Completed),
        ]
    }

    /// Every Vault descriptor step after the intro, by name.
    fn descriptor_outcomes() -> Vec<(&'static str, DescriptorOutcome, bool)> {
        vec![
            ("descriptor", DescriptorOutcome::None, false),
            ("descriptor-saving", DescriptorOutcome::None, true),
            ("descriptor-copied", DescriptorOutcome::Copied, false),
            (
                "descriptor-saved",
                DescriptorOutcome::Saved {
                    folder: "Documents".into(),
                },
                false,
            ),
            (
                "descriptor-save-failed",
                DescriptorOutcome::SaveFailed,
                false,
            ),
        ]
    }

    const DESCRIPTOR: &str = "wsh(or_d(pk([8a550171/48'/1'/0'/2']tpubDFnCs5ZaCqopaNhgLCiXAwbkaBdcnuMt1VFoPsRpUrpidyvzG67MYjkfxw6HnTBhHqeU3xw2ioNBVcWY3jXwGhSyppEQvtn38GsL7RH1eef/<0;1>/*),and_v(v:pkh([8a550171/48'/1'/0'/2']tpubDFnCs5ZaCqopaNhgLCiXAwbkaBdcnuMt1VFoPsRpUrpidyvzG67MYjkfxw6HnTBhHqeU3xw2ioNBVcWY3jXwGhSyppEQvtn38GsL7RH1eef/<2;3>/*),older(52596))))#jz5sm0xn";

    /// Each step, as the page shows it.
    fn steps<'a>(
        states: &'a [(&'static str, BackupSeedState)],
        outcomes: &'a [(&'static str, DescriptorOutcome, bool)],
        pin: &'a PinInput,
        words: &'a [String],
    ) -> Vec<(&'static str, Element<'a, Message>)> {
        let mut out: Vec<(&'static str, Element<'a, Message>)> = states
            .iter()
            .map(|(name, state)| {
                (
                    *name,
                    phrase_step(state, pin, Some(words), ChainId::BitcoinBlake2bTestnet4).unwrap(),
                )
            })
            .collect();
        out.push(("descriptor-intro", descriptor_intro_view()));
        for (name, outcome, saving) in outcomes {
            out.push((
                *name,
                descriptor_view(
                    DESCRIPTOR,
                    "Family savings Cube",
                    "Bitcoin BLAKE2b · Testnet4",
                    outcome,
                    *saving,
                ),
            ));
        }
        out
    }

    /// Every step fits a 1024×768 window and a larger one, in both themes.
    #[test]
    fn every_step_fits_desktop_sizes_and_themes() {
        let pin = PinInput::new();
        let words = sample_words();
        let states = phrase_states();
        let outcomes = descriptor_outcomes();
        for (appearance, palette) in capture_tests::themes() {
            for size in [(1024, 768), (1440, 900)] {
                for (name, view) in steps(&states, &outcomes, &pin, &words) {
                    let inspection = capture::inspect(
                        &format!("advanced-{}", name),
                        view,
                        size,
                        appearance,
                        palette,
                    );
                    assert!(!inspection.text.is_empty(), "{} shows nothing", name);
                    assert!(
                        inspection
                            .text
                            .iter()
                            .all(|(_, bounds)| bounds.y + bounds.height <= (size.1 - 100) as f32),
                        "{} must fit above the fold at {:?}",
                        name,
                        size
                    );
                    if name.starts_with("words") {
                        for word in &words {
                            assert!(inspection.contains(word), "{}: every word shows", name);
                        }
                        assert!(inspection.contains(
                            "Network: Bitcoin BLAKE2b · Testnet4. Write it on the same paper."
                        ));
                    }
                    if name.starts_with("descriptor-") && name != "descriptor-intro" {
                        assert!(
                            inspection.contains("jz5sm0xn"),
                            "{}: the descriptor shows",
                            name
                        );
                    }
                }
            }
        }
    }

    /// What each step says, in the design's words.
    #[test]
    fn each_step_says_what_the_design_says() {
        let pin = PinInput::new();
        let words = sample_words();
        let states = phrase_states();
        let outcomes = descriptor_outcomes();
        let expect: &[(&str, &[&str], &[&str])] = &[
            (
                "warning",
                &[
                    "Before you show your recovery phrase",
                    "Anyone who sees these 12 words can take your funds.",
                    "COINCUBE will never ask for them.",
                    "No one can see my screen.",
                    "Show recovery phrase",
                    "Cancel",
                ],
                &["sample-01"],
            ),
            (
                "pin",
                &[
                    "Confirm your Cube PIN",
                    "Enter it to show your recovery phrase.",
                    "Unlock",
                ],
                &["sample-01"],
            ),
            ("pin-wrong", &["Incorrect PIN"], &["sample-01"]),
            (
                "words",
                &["Write down your recovery phrase", "I've written it down"],
                &["That didn't match"],
            ),
            ("words-failed", &["That didn't match"], &[]),
            (
                "check-1",
                &[
                    "Which is word 3?",
                    "Check 1 of 3",
                    "Show me the words again",
                ],
                &["That didn't match"],
            ),
            ("check-3", &["Which is word 11?", "Check 3 of 3"], &[]),
            ("check-retry", &["That didn't match"], &[]),
            ("check-saving", &["Saving…"], &[]),
            (
                "check-save-failed",
                &["Couldn't record that your seed is backed up"],
                &[],
            ),
            (
                "done",
                &[
                    "Recovery phrase checked",
                    "Your words match. Keep the paper offline, somewhere safe and private.",
                    "Done",
                ],
                &["Cancel"],
            ),
            (
                "descriptor-intro",
                &[
                    "Back up your Vault descriptor",
                    "With your recovery phrase, it brings this Vault back. It can't move funds.",
                    "Show descriptor",
                ],
                &["jz5sm0xn"],
            ),
            (
                "descriptor",
                &[
                    "Your Vault descriptor",
                    "Keep it with your recovery phrase.",
                    "Family savings Cube · Vault · Bitcoin BLAKE2b · Testnet4",
                    "Copy",
                    "Save descriptor file…",
                    "Cancel",
                ],
                &["Copied", "Done"],
            ),
            (
                "descriptor-copied",
                &["Copied", "Save descriptor file…", "Done"],
                &["Cancel"],
            ),
            (
                "descriptor-saved",
                &["Saved to Documents.", "Done"],
                &["Copy", "Cancel"],
            ),
            (
                "descriptor-save-failed",
                &["Couldn't save the file", "Copy", "Try again"],
                &["Done"],
            ),
        ];
        let views = steps(&states, &outcomes, &pin, &words);
        for (name, view) in views {
            let Some((_, present, absent)) = expect.iter().find(|(n, _, _)| *n == name) else {
                continue;
            };
            let inspection = capture::inspect(
                &format!("advanced-copy-{}", name),
                view,
                (1440, 900),
                "dark",
                coincube_ui::theme::Theme::dark(),
            );
            for copy in *present {
                assert!(inspection.contains(copy), "{}: missing {:?}", name, copy);
            }
            for copy in *absent {
                assert!(
                    !inspection.contains(copy),
                    "{}: unexpected {:?}",
                    name,
                    copy
                );
            }
        }
    }

    /// Every step in Spanish, with the design's Spanish words.
    #[test]
    fn every_step_is_spanish() {
        let pin = PinInput::new();
        let words = sample_words();
        let states = phrase_states();
        let outcomes = descriptor_outcomes();
        let expect: &[(&str, &str)] = &[
            ("warning", "Antes de mostrar tu frase de recuperación"),
            ("pin", "Ingrésalo para mostrar tu frase de recuperación."),
            (
                "words",
                "Red: Bitcoin BLAKE2b · Testnet4. Anótala en el mismo papel.",
            ),
            ("words-failed", "No coincidió"),
            ("check-1", "¿Cuál es la palabra 3?"),
            ("done", "Frase de recuperación comprobada"),
            ("descriptor-intro", "Respalda el descriptor de tu Vault"),
            ("descriptor", "Guardar archivo del descriptor…"),
            ("descriptor-copied", "Copiado"),
            ("descriptor-saved", "Guardado en Documents."),
            ("descriptor-save-failed", "Reintentar"),
        ];
        let views = render_in(Language::Spanish, || {
            steps(&states, &outcomes, &pin, &words)
                .into_iter()
                .map(|(name, view)| {
                    (
                        name,
                        capture::inspect(
                            &format!("advanced-es-{}", name),
                            view,
                            (1024, 768),
                            "light",
                            coincube_ui::theme::Theme::light(),
                        ),
                    )
                })
                .collect::<Vec<_>>()
        });
        for (name, mut inspection) in views {
            // The descriptor is data, not copy; its `or`/`and` read as English.
            inspection.text.retain(|(value, _)| value != DESCRIPTOR);
            // The settings.json write error predates this page and has no
            // Spanish copy yet (reported, not written here).
            if name == "check-save-failed" {
                continue;
            }
            inspection.assert_spanish(&format!("Settings › Backup › Advanced › {}", name));
            if let Some((_, copy)) = expect.iter().find(|(n, _)| *n == name) {
                assert!(inspection.contains(copy), "{}: missing {:?}", name, copy);
            }
        }
    }

    /// Each step shows at most one accent button.
    #[test]
    fn each_step_has_at_most_one_accent_button() {
        let pin = PinInput::new();
        let words = sample_words();
        let states = phrase_states();
        let outcomes = descriptor_outcomes();
        let near = |a: iced::Color, b: iced::Color| {
            (a.r - b.r).abs() < 0.05 && (a.g - b.g).abs() < 0.05 && (a.b - b.b).abs() < 0.05
        };
        for (_, palette) in capture_tests::themes() {
            for (name, view) in steps(&states, &outcomes, &pin, &words) {
                let pixels = capture::render_pixels(view, (1100, 900), &palette, None);
                let accent = palette.colors.shell.accent;
                let drawn = pixels
                    .focus
                    .iter()
                    .filter(|(_, bounds)| {
                        let x = (bounds.x + 5.0) as u32;
                        let y = (bounds.y + bounds.height / 2.0) as u32;
                        near(pixels.at(x, y), accent)
                    })
                    .count();
                assert!(drawn <= 1, "{}: {} accent buttons", name, drawn);
                // The way forward is the accent one; the check's choices
                // are not, so no pick looks like the right one.
                let expected = match name {
                    "warning" | "pin" | "pin-wrong" | "descriptor-saving" => None, // disabled
                    "passkey" | "check-1" | "check-3" | "check-retry" | "check-saving"
                    | "check-save-failed" => Some(0),
                    _ => Some(1),
                };
                if let Some(expected) = expected {
                    assert_eq!(drawn, expected, "{}", name);
                }
            }
        }
    }
}
