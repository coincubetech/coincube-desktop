//! Master-seed backup views, shared with Cube creation through a message mapper.
//! Settings retains its page header while the focused flow replaces the rows.
//! Settings' own steps live in `advanced.rs`; Cube creation still uses the
//! intro, words and typed check here.

use coincube_ui::locale::Text as CopyText;
use coincube_ui::{
    component::design::{self, ActionKind, Tone},
    theme,
    widget::{CheckBox, Container, Element, TextInput},
};
use iced::widget::{Column, Row, Space};
use iced::{Alignment, Length};

use super::page;
use crate::app::view::message::{BackupWalletMessage, Message, SettingsMessage};
use crate::chain::{canonical_network_name, ChainId};

fn wrap(msg: BackupWalletMessage) -> Message {
    Message::Settings(SettingsMessage::BackupMasterSeed(msg))
}

/// Match Settings' type and rhythm, keeping the task readable on wide windows.
fn flow<'a, M: 'a>(title: &'a str, detail: &'a str) -> Column<'a, M, theme::Theme, iced::Renderer> {
    Column::new()
        .width(Length::Fill)
        .max_width(640)
        .spacing(24)
        .push(Space::new().height(Length::Fixed(8.0)))
        .push(
            Column::new()
                .spacing(6)
                .push(design::heading(title))
                .push(design::body(detail).style(theme::design::text::muted)),
        )
}

fn actions<'a, M: Clone + 'a>(
    back: &'a str,
    next: &'a str,
    enabled: bool,
    next_message: BackupWalletMessage,
    on: fn(BackupWalletMessage) -> M,
) -> Element<'a, M> {
    Column::new()
        .spacing(16)
        .push(page::rule())
        .push(
            Row::new()
                .spacing(8)
                .align_y(Alignment::Center)
                .push(page::plain_button(
                    back,
                    ActionKind::Secondary,
                    Some(on(BackupWalletMessage::PreviousStep)),
                ))
                .push(Space::new().width(Length::Fill))
                .push(page::plain_button(
                    next,
                    ActionKind::Primary,
                    enabled.then(|| on(next_message)),
                )),
        )
        .into()
}

fn error_note<'a, M: 'a>(message: &'a str) -> Element<'a, M> {
    page::note(
        Tone::Bad,
        design::body(coincube_ui::locale::notice(message.to_owned()))
            .style(|t| theme::design::text::tone(t, Tone::Bad)),
        None,
    )
}

/// Keep the acknowledgement explicit and preserve caller-specific notices.
pub fn intro_view<M: Clone + 'static>(
    checked: bool,
    note: Option<Element<'static, M>>,
    on: fn(BackupWalletMessage) -> M,
) -> Element<'static, M> {
    flow(
        CopyText::BackUpYourSeedPhrase.get(),
        CopyText::YouLlSee12WordsWriteThemOnPaper.get(),
    )
    .push(
        design::label(CopyText::AnyoneWhoSeesTheseWordsCanTakeYourBitcoin.get())
            .style(|t| theme::design::text::tone(t, Tone::Warn)),
    )
    .push(note)
    .push(
        CheckBox::new(checked)
            .label(CopyText::IUnderstandThatIfILoseTheseWordsAnd.get())
            .on_toggle(move |_| on(BackupWalletMessage::ToggleBackupIntroCheck))
            .style(theme::checkbox::primary)
            .text_size(14)
            .size(18)
            .spacing(10)
            .width(Length::Fill),
    )
    .push(actions(
        CopyText::Cancel.get(),
        CopyText::ShowSeedPhrase.get(),
        checked,
        BackupWalletMessage::NextStep,
        on,
    ))
    .into()
}

/// The line that names the Cube's network beside its words. A BIP39 phrase is
/// identical on every chain, so a paper backup that omits the network cannot
/// say which chain to restore it to.
pub fn network_note(chain: ChainId) -> String {
    CopyText::WriteTheNetworkWithYourWords.get().replacen(
        "{network}",
        canonical_network_name(chain),
        1,
    )
}

/// Twelve numbered words, with flexible columns and theme-aware separators.
pub fn recovery_phrase_view<'a, M: Clone + 'a>(
    mnemonic: &'a [String],
    chain: ChainId,
    on: fn(BackupWalletMessage) -> M,
) -> Element<'a, M> {
    let mut grid = Column::new()
        .spacing(0)
        .width(Length::Fill)
        .push(page::rule());
    for row in 0..3 {
        let mut words = Row::new().spacing(16).width(Length::Fill);
        for col in 0..4 {
            let index = row * 4 + col;
            let word = mnemonic.get(index).map(|s| s.as_str()).unwrap_or("???");
            words = words.push(
                Container::new(
                    Row::new()
                        .spacing(8)
                        .align_y(Alignment::Center)
                        .push(Container::new(design::caption(format!("{}", index + 1))).width(22))
                        .push(design::label(word)),
                )
                .width(Length::FillPortion(1))
                .padding([14, 0]),
            );
        }
        grid = grid.push(words).push(page::rule());
    }
    flow(
        CopyText::WriteDownYourSeedPhrase.get(),
        CopyText::WriteEachWordNextToItsNumberThenCheck.get(),
    )
    .push(design::label(network_note(chain)).style(|t| theme::design::text::tone(t, Tone::Warn)))
    .push(grid)
    .push(actions(
        CopyText::Back.get(),
        CopyText::IVeWrittenItDown.get(),
        true,
        BackupWalletMessage::NextStep,
        on,
    ))
    .into()
}

/// Three labelled, bordered fields retain the app's visible input focus style.
pub fn verification_view<'a, M: Clone + 'a>(
    word_indices: &'a [usize; 3],
    word_inputs: &'a [String; 3],
    error: Option<&'a str>,
    saving: bool,
    on: fn(BackupWalletMessage) -> M,
) -> Element<'a, M> {
    let mut content = flow(
        CopyText::ConfirmYourSeedPhrase.get(),
        CopyText::TypeTheWordForEachNumberFromYourPaper.get(),
    );
    let mut fields = Column::new().spacing(16).width(Length::Fill).max_width(360);
    for (i, &word_idx) in word_indices.iter().enumerate() {
        fields = fields.push(
            Column::new()
                .spacing(6)
                .push(design::label(CopyText::RecoveryWordNumber.get().replacen(
                    "{number}",
                    &word_idx.to_string(),
                    1,
                )))
                .push(
                    TextInput::new("", &word_inputs[i])
                        .on_input(move |input| {
                            on(BackupWalletMessage::WordInput {
                                index: word_idx as u8,
                                input,
                            })
                        })
                        .size(14)
                        .padding([10, 12])
                        .width(Length::Fill)
                        .style(|t, status| theme::design::control::field(t, status, 8.0, false)),
                ),
        );
    }
    content = content.push(fields);
    if let Some(error) = error {
        content = content.push(error_note(error));
    }
    content
        .push(actions(
            CopyText::Back.get(),
            if saving {
                CopyText::Saving.get()
            } else {
                CopyText::Verify.get()
            },
            word_inputs.iter().all(|w| !w.trim().is_empty()) && !saving,
            BackupWalletMessage::VerifyPhrase,
            on,
        ))
        .into()
}

pub fn passkey_reauth_view() -> Element<'static, Message> {
    flow(
        CopyText::UnlockYourSeedPhrase.get(),
        CopyText::ConfirmWithTouchIdToShowThisCubeS.get(),
    )
    .push(page::status(
        page::Status::Busy,
        CopyText::WaitingForTouchId.get(),
    ))
    .push(page::rule())
    .push(page::button(
        "tenshu.backup.passkey.cancel",
        CopyText::Cancel.get(),
        Some(wrap(BackupWalletMessage::PreviousStep)),
    ))
    .into()
}

pub fn backup_error_view(message: &str) -> Element<'_, Message> {
    flow(CopyText::CouldnTUnlockYourSeedPhrase.get(), "")
        .push(error_note(message))
        .push(page::rule())
        .push(page::primary(
            "tenshu.backup.error.back",
            CopyText::BackToSettings.get(),
            Some(wrap(BackupWalletMessage::PreviousStep)),
        ))
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The seed words are the same on every chain, so the paper copy must
    /// carry the network. Each chain gets its stable technical name.
    #[test]
    fn network_note_names_each_chain() {
        for chain in ChainId::ALL {
            let note = network_note(chain);
            assert!(note.contains(canonical_network_name(chain)), "{}", note);
            assert!(!note.contains("{network}"), "{}", note);
        }
        assert_ne!(
            network_note(ChainId::Bitcoin),
            network_note(ChainId::BitcoinBlake2b)
        );
    }
}
