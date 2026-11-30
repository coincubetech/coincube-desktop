//! The page every wallet shows once a payment completes.
//!
//! The receipt leads: status, amount, where the money went, the rows a user
//! might need later (fee, total, ID), then Done. A quote and the worldview
//! line frame the receipt from the right, or sit below it when the window
//! is too narrow for both. There is no artwork (Desktop V3).
//!
//! Only Done, Enter and Esc close the page. Clicking the quote or empty space
//! does nothing, so a stray click never throws the confirmation away.
//!
//! A payment that arrives on its own, while the user is anywhere in the Cube,
//! is shown as a [`PaymentResult::dialog`] instead: the same receipt, quote
//! and actions in one column on a card the owner lays over the current
//! screen, so nothing the user was doing is replaced.

use std::borrow::Cow;

use iced::advanced::layout;
use iced::keyboard::{self, key};
use iced::{Alignment, Length, Size};

use super::design::arranged::arranged;
use super::design::scope::KeyScope;
use super::quote_display::{self as qd, Quote};
use super::{button, separation};
use crate::font;
use crate::icon;
use crate::locale::{copy as localized_copy, Text as CopyText};
use crate::theme::design::{text as tone_text, Tone};
use crate::widget::{Column, Container, Element, Row, Text};

/// The quote column's width in the two-column layout.
const FRAME_WIDTH: f32 = 300.0;
/// The receipt never narrows below this to keep the quote beside it.
const RECEIPT_MIN_WIDTH: f32 = 420.0;
const COLUMN_GAP: f32 = 56.0;
const STACK_GAP: f32 = 36.0;
/// Widest the frame gets when it sits under the receipt.
const STACKED_FRAME_MAX: f32 = 460.0;
const AMOUNT_SIZE: f32 = 44.0;
const UNIT_SIZE: f32 = 20.0;
const LABEL_WIDTH: f32 = 150.0;
/// The dialog's width, and its insets around the receipt and the footer.
const DIALOG_WIDTH: f32 = 520.0;
const DIALOG_LABEL_WIDTH: f32 = 120.0;
const DIALOG_PAD_X: f32 = 32.0;

/// What became of the payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Money arrived in this wallet.
    Received,
    /// Money left and is final (or as final as the rail gets).
    Sent,
    /// Broadcast, not yet confirmed. Activity carries the confirmation.
    Confirming,
}

impl Outcome {
    fn headline(self) -> &'static str {
        match self {
            Outcome::Received => CopyText::PaymentReceived.get(),
            Outcome::Sent => CopyText::PaymentSent.get(),
            Outcome::Confirming => CopyText::SentAwaitingConfirmation.get(),
        }
    }

    fn tone(self) -> Tone {
        match self {
            Outcome::Received | Outcome::Sent => Tone::Good,
            Outcome::Confirming => Tone::Warn,
        }
    }
}

/// One line of the receipt: a muted label and its value.
#[derive(Debug, Clone)]
pub struct ReceiptRow<'a, M> {
    label: Cow<'a, str>,
    value: Cow<'a, str>,
    note: Option<Cow<'a, str>>,
    mono: bool,
    copy: Option<M>,
    copy_tip: Option<Cow<'a, str>>,
}

impl<'a, M> ReceiptRow<'a, M> {
    pub fn new(label: impl Into<Cow<'a, str>>, value: impl Into<Cow<'a, str>>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            note: None,
            mono: false,
            copy: None,
            copy_tip: None,
        }
    }

    /// An identifier: set in Plex Mono.
    pub fn mono(mut self) -> Self {
        self.mono = true;
        self
    }

    /// A caption under the value.
    pub fn note(mut self, note: impl Into<Cow<'a, str>>) -> Self {
        self.note = Some(note.into());
        self
    }

    /// A copy button after the value, sending `message`. Its tooltip reads
    /// "Copy <label>" unless [`Self::copy_tip`] names it.
    pub fn on_copy(mut self, message: M) -> Self {
        self.copy = Some(message);
        self
    }

    /// The copy button's tooltip, for a label that doesn't name what is
    /// copied (such as "To").
    pub fn copy_tip(mut self, tip: impl Into<Cow<'a, str>>) -> Self {
        self.copy_tip = Some(tip.into());
        self
    }
}

/// Build with [`payment_result`], then convert into an [`Element`].
pub struct PaymentResult<'a, M> {
    outcome: Outcome,
    headline: Option<Cow<'a, str>>,
    amount: Cow<'a, str>,
    detail: Option<Cow<'a, str>>,
    rows: Vec<ReceiptRow<'a, M>>,
    quote: &'a Quote,
    voice: Option<&'a str>,
    on_done: M,
    on_activity: Option<M>,
    reveal: Option<(&'static str, M)>,
    dialog: bool,
}

/// A finished payment. `amount` is the display string the wallet already
/// formats (number and unit, or the privacy mask).
pub fn payment_result<'a, M>(
    outcome: Outcome,
    amount: impl Into<Cow<'a, str>>,
    quote: &'a Quote,
    on_done: M,
) -> PaymentResult<'a, M> {
    PaymentResult {
        outcome,
        headline: None,
        amount: amount.into(),
        detail: None,
        rows: Vec::new(),
        quote,
        voice: None,
        on_done,
        on_activity: None,
        reveal: None,
        dialog: false,
    }
}

impl<'a, M> PaymentResult<'a, M> {
    /// Replaces the outcome's own status line (a transfer, a cancellation).
    pub fn headline(mut self, headline: impl Into<Cow<'a, str>>) -> Self {
        self.headline = Some(headline.into());
        self
    }

    /// The line under the amount: where the money went or came from.
    pub fn detail(mut self, detail: impl Into<Cow<'a, str>>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn row(mut self, row: ReceiptRow<'a, M>) -> Self {
        self.rows.push(row);
        self
    }

    pub fn rows(mut self, rows: impl IntoIterator<Item = ReceiptRow<'a, M>>) -> Self {
        self.rows.extend(rows);
        self
    }

    /// The worldview's line under the quote. `None` hides it (for example, a
    /// Vault self-transfer).
    pub fn voice(mut self, voice: Option<&'a str>) -> Self {
        self.voice = voice;
        self
    }

    /// Adds View in Activity.
    pub fn on_activity(mut self, message: M) -> Self {
        self.on_activity = Some(message);
        self
    }

    pub fn on_activity_maybe(mut self, message: Option<M>) -> Self {
        self.on_activity = message;
        self
    }

    /// A link under a masked amount that shows it (the same change as the
    /// top bar's eye, which a dialog covers).
    pub fn reveal(mut self, label: &'static str, message: M) -> Self {
        self.reveal = Some((label, message));
        self
    }

    /// Draws the result as a dialog card (receipt, quote, then a footer with
    /// the actions) for the owner to lay over the current screen, instead of
    /// a page. Enter and Esc still close it.
    pub fn dialog(mut self) -> Self {
        self.dialog = true;
        self
    }
}

/// A long identifier as its first and last eight characters, for a receipt
/// row whose copy button carries the full value.
pub fn short_id(id: &str) -> String {
    let chars: Vec<char> = id.chars().collect();
    if chars.len() <= 24 {
        return id.to_string();
    }
    let head: String = chars[..8].iter().collect();
    let tail: String = chars[chars.len() - 8..].iter().collect();
    format!("{head} … {tail}")
}

/// Splits "2,000 sats" into ("2,000", Some("sats")) so the unit can sit
/// beside the number in a smaller, muted face. Anything else stays whole.
fn split_amount(amount: &str) -> (&str, Option<&str>) {
    match amount.trim().rsplit_once(' ') {
        Some((number, unit))
            if !unit.is_empty()
                && unit.chars().all(char::is_alphabetic)
                && number.chars().any(|c| c.is_ascii_digit()) =>
        {
            (number, Some(unit))
        }
        _ => (amount.trim(), None),
    }
}

/// The figure as shown: received amounts carry "+", sent ones no sign.
/// A masked amount is never signed.
fn signed_figure(outcome: Outcome, number: &str) -> String {
    let bare = number.trim_start_matches(['+', '-', '\u{2212}']);
    let masked = !bare.chars().any(|c| c.is_ascii_digit());
    match outcome {
        Outcome::Received if !masked => format!("+{bare}"),
        _ => bare.to_string(),
    }
}

fn status_icon<'a>(outcome: Outcome) -> Text<'a> {
    match outcome {
        Outcome::Received | Outcome::Sent => icon::check_circle_icon(),
        Outcome::Confirming => icon::clock_icon(),
    }
}

fn receipt_row<'a, M: Clone + 'a>(row: ReceiptRow<'a, M>, label_width: f32) -> Element<'a, M> {
    let value: Text<'a> = if row.mono {
        super::design::mono(row.value)
    } else {
        super::design::body(row.value)
    };
    let mut value_col = Column::new().spacing(2).width(Length::Fill).push(value);
    if let Some(note) = row.note {
        value_col = value_col.push(super::design::caption(note));
    }
    let mut line = Row::new()
        .spacing(16)
        .align_y(Alignment::Center)
        .push(
            Container::new(super::design::body(row.label.clone()).style(tone_text::muted))
                .width(Length::Fixed(label_width)),
        )
        .push(value_col);
    if let Some(copy) = row.copy {
        // The square copy button Activity's detail panel uses; the owner
        // confirms the copy with a toast.
        let tip = row.copy_tip.unwrap_or_else(|| {
            Cow::Owned(crate::localized_format!("Copy {}", "Copiar {}", row.label))
        });
        line = line.push(super::design::copy_icon(tip, copy));
    }
    Container::new(line)
        .padding([if label_width < LABEL_WIDTH { 9 } else { 11 }, 0])
        .width(Length::Fill)
        .into()
}

/// Status, amount, the line under it and the receipt rows. An empty `amount`
/// leaves the figure out (several payments in different units, whose rows
/// carry their own amounts).
fn receipt_body<'a, M: Clone + 'a>(
    outcome: Outcome,
    headline: Cow<'a, str>,
    amount: &str,
    detail: Option<Cow<'a, str>>,
    rows: Vec<ReceiptRow<'a, M>>,
    reveal: Option<(&'static str, M)>,
    label_width: f32,
) -> Column<'a, M> {
    let tone = outcome.tone();
    let status = Row::new()
        .spacing(8)
        .align_y(Alignment::Center)
        .push(
            status_icon(outcome)
                .size(20)
                .style(move |t| tone_text::tone(t, tone)),
        )
        .push(
            iced::widget::text(headline)
                .size(15)
                .font(font::SEMIBOLD)
                .style(move |t| tone_text::tone(t, tone)),
        );

    let (number, unit) = split_amount(amount);
    let figure_tone = if outcome == Outcome::Received {
        Tone::Good
    } else {
        Tone::Neutral
    };
    let mut figure = Row::new().spacing(10).align_y(Alignment::End).push(
        iced::widget::text(signed_figure(outcome, number))
            .size(AMOUNT_SIZE)
            .font(font::SEMIBOLD)
            .line_height(iced::widget::text::LineHeight::Relative(1.1))
            .style(move |t| tone_text::tone(t, figure_tone)),
    );
    if let Some(unit) = unit {
        figure = figure.push(
            Container::new(
                iced::widget::text(unit.to_string())
                    .size(UNIT_SIZE)
                    .font(font::MEDIUM)
                    .style(tone_text::muted),
            )
            .padding(iced::Padding::ZERO.bottom(6)),
        );
    }

    let mut col = Column::new().width(Length::Fill).push(status);
    if !amount.trim().is_empty() {
        col = col.push(Container::new(figure).padding(iced::Padding::ZERO.top(14)));
    }
    if let Some((label, message)) = reveal {
        col = col.push(
            Container::new(
                button::link(Some(icon::eye_icon()), label)
                    .padding(0)
                    .on_press(message),
            )
            .padding(iced::Padding::ZERO.top(6)),
        );
    }
    if let Some(detail) = detail {
        col = col
            .push(Container::new(super::design::body(detail)).padding(iced::Padding::ZERO.top(12)));
    }

    if !rows.is_empty() {
        let mut list = Column::new().width(Length::Fill).push(separation());
        for row in rows {
            list = list.push(receipt_row(row, label_width)).push(separation());
        }
        col =
            col.push(
                Container::new(list).padding(
                    iced::Padding::ZERO.top(if label_width < LABEL_WIDTH { 20 } else { 24 }),
                ),
            );
    }
    col
}

/// Done, View in Activity when offered, and the key hint.
fn actions<'a, M: Clone + 'a>(on_done: M, on_activity: Option<M>) -> Row<'a, M> {
    let mut actions = Row::new().spacing(12).align_y(Alignment::Center).push(
        button::primary(None, localized_copy("Done"))
            .height(Length::Fixed(44.0))
            .width(Length::Fixed(132.0))
            .on_press(on_done),
    );
    if let Some(activity) = on_activity {
        actions = actions.push(
            button::secondary(None, localized_copy("View in Activity"))
                .height(Length::Fixed(44.0))
                .width(Length::Shrink)
                .padding([0, 20])
                .on_press(activity),
        );
    }
    actions.push(super::design::caption(localized_copy(
        "Enter or Esc closes this",
    )))
}

/// Closes the result on Esc, and on Enter unless a control inside holds
/// focus, which answers Enter itself.
fn closing_keys<'a, M: Clone + 'a>(
    content: impl Into<Element<'a, M>>,
    on_done: M,
) -> Element<'a, M> {
    KeyScope::new(
        content,
        Box::new(move |key, _modifiers, focused| match key {
            keyboard::Key::Named(key::Named::Escape) => Some(vec![on_done.clone()]),
            keyboard::Key::Named(key::Named::Enter) if focused.is_none() => {
                Some(vec![on_done.clone()])
            }
            _ => None,
        }),
    )
    .into()
}

/// The dialog form: receipt and quote scroll inside the card when the window
/// is short, and the footer with Done stays in view below them.
fn dialog_card<'a, M: Clone + 'a>(
    body: Column<'a, M>,
    side: Element<'a, M>,
    footer: Row<'a, M>,
) -> Element<'a, M> {
    let upper = iced::widget::scrollable(
        Container::new(
            body.push(
                Column::new()
                    .padding(iced::Padding::ZERO.top(20))
                    .spacing(16)
                    .push(separation())
                    .push(side),
            ),
        )
        .padding(
            iced::Padding::ZERO
                .top(28)
                .bottom(8)
                .left(DIALOG_PAD_X)
                .right(DIALOG_PAD_X),
        ),
    )
    .width(Length::Fill);
    let lower = Column::new().push(separation()).push(
        Container::new(footer).padding(
            iced::Padding::ZERO
                .top(20)
                .bottom(24)
                .left(DIALOG_PAD_X)
                .right(DIALOG_PAD_X),
        ),
    );
    let stacked = arranged(
        vec![upper.into(), lower.into()],
        Size::new(Length::Fixed(DIALOG_WIDTH), Length::Shrink),
        |children, trees, renderer, limits| {
            let max = limits.max();
            let width = DIALOG_WIDTH.min(max.width);
            let lay = |i: usize,
                       h: f32,
                       children: &mut [Element<'a, M>],
                       trees: &mut [iced::advanced::widget::Tree]| {
                let own = layout::Limits::new(Size::ZERO, Size::new(width, h))
                    .width(Length::Fixed(width));
                children[i]
                    .as_widget_mut()
                    .layout(&mut trees[i], renderer, &own)
            };
            // The footer first, so the receipt gets what is left and scrolls
            // when the window is too short for all of it.
            let lower = lay(1, f32::INFINITY, children, trees);
            let room = if max.height.is_finite() {
                (max.height - lower.size().height).max(0.0)
            } else {
                f32::INFINITY
            };
            let upper = lay(0, room, children, trees);
            let upper_h = upper.size().height;
            let height = upper_h + lower.size().height;
            layout::Node::with_children(
                Size::new(width, height),
                vec![upper, lower.move_to((0.0, upper_h))],
            )
        },
    );
    Container::new(stacked)
        .style(crate::theme::design::surface::dialog)
        .into()
}

fn frame<'a, M: 'a>(quote: &'a Quote, voice: Option<&'a str>) -> Element<'a, M> {
    let mut col = Column::new().width(Length::Fill).push(
        super::design::body(quote.localized_text())
            .size(15)
            .width(Length::Fill),
    );
    if let Some(attribution) = qd::format_attribution(quote) {
        col = col.push(
            Container::new(super::design::caption(attribution).size(13))
                .padding(iced::Padding::ZERO.top(8)),
        );
    }
    if let Some(voice) = voice {
        col = col.push(
            Column::new()
                .padding(iced::Padding::ZERO.top(16))
                .spacing(14)
                .push(separation())
                .push(
                    super::design::body(voice)
                        .font(font::ITALIC)
                        .style(tone_text::muted),
                ),
        );
    }
    col.into()
}

impl<'a, M: Clone + 'a> From<PaymentResult<'a, M>> for Element<'a, M> {
    fn from(page: PaymentResult<'a, M>) -> Self {
        let PaymentResult {
            outcome,
            headline,
            amount,
            detail,
            rows,
            quote,
            voice,
            on_done,
            on_activity,
            reveal,
            dialog,
        } = page;
        let headline = headline.unwrap_or(Cow::Borrowed(outcome.headline()));
        let footer = actions(on_done.clone(), on_activity);
        let side = frame(quote, voice);

        if dialog {
            let body = receipt_body(
                outcome,
                headline,
                &amount,
                detail,
                rows,
                reveal,
                DIALOG_LABEL_WIDTH,
            );
            return closing_keys(dialog_card(body, side, footer), on_done);
        }

        let lead: Element<'a, M> = receipt_body(
            outcome,
            headline,
            &amount,
            detail,
            rows,
            reveal,
            LABEL_WIDTH,
        )
        .push(Container::new(footer).padding(iced::Padding::ZERO.top(28)))
        .into();

        let body = arranged(
            vec![lead, side],
            Size::new(Length::Fill, Length::Shrink),
            |children, trees, renderer, limits| {
                let max = limits.max();
                let width = if max.width.is_finite() {
                    max.width
                } else {
                    RECEIPT_MIN_WIDTH + COLUMN_GAP + FRAME_WIDTH
                };
                let frame_side = FRAME_WIDTH;
                let beside = width >= RECEIPT_MIN_WIDTH + COLUMN_GAP + frame_side;
                let (lead_w, frame_w) = if beside {
                    (width - COLUMN_GAP - frame_side, frame_side)
                } else {
                    (width, width.min(STACKED_FRAME_MAX))
                };
                let lay = |i: usize,
                           w: f32,
                           children: &mut [Element<'a, M>],
                           trees: &mut [iced::advanced::widget::Tree]| {
                    let own = layout::Limits::new(Size::ZERO, Size::new(w, f32::INFINITY))
                        .width(Length::Fixed(w));
                    children[i]
                        .as_widget_mut()
                        .layout(&mut trees[i], renderer, &own)
                };
                let lead = lay(0, lead_w, children, trees);
                let side = lay(1, frame_w, children, trees);
                let (lead_h, side_h) = (lead.size().height, side.size().height);
                let (side_at, height) = if beside {
                    ((lead_w + COLUMN_GAP, 0.0), lead_h.max(side_h))
                } else {
                    ((0.0, lead_h + STACK_GAP), lead_h + STACK_GAP + side_h)
                };
                layout::Node::with_children(
                    Size::new(width, height),
                    vec![lead, side.move_to(side_at)],
                )
            },
        );

        closing_keys(
            Container::new(body)
                .max_width(1000)
                .padding(iced::Padding::ZERO.top(8).bottom(30)),
            on_done,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amount_splits_a_trailing_word_unit_only() {
        assert_eq!(split_amount("2,000 sats"), ("2,000", Some("sats")));
        assert_eq!(split_amount("+2,000 SATS"), ("+2,000", Some("SATS")));
        assert_eq!(split_amount("12.50 USDt"), ("12.50", Some("USDt")));
        assert_eq!(split_amount("0.00 012 000"), ("0.00 012 000", None));
        assert_eq!(split_amount("••••••"), ("••••••", None));
    }

    #[test]
    fn long_ids_keep_both_ends() {
        assert_eq!(short_id("abc"), "abc");
        assert_eq!(
            short_id("0123456789abcdef0123456789abcdef"),
            "01234567 … 89abcdef"
        );
    }

    #[test]
    fn only_a_visible_received_amount_is_signed() {
        assert_eq!(signed_figure(Outcome::Received, "2,000"), "+2,000");
        assert_eq!(signed_figure(Outcome::Received, "+2,000"), "+2,000");
        assert_eq!(signed_figure(Outcome::Sent, "2,000"), "2,000");
        assert_eq!(signed_figure(Outcome::Confirming, "-2,000"), "2,000");
        assert_eq!(signed_figure(Outcome::Received, "••••••"), "••••••");
    }
}
