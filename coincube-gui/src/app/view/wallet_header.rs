//! Shared wallet-header balance block.
//!
//! Renders the primary/secondary balance pair fiat-first: fiat is the
//! large number, SATS moves to the smaller secondary line. The same
//! helper drives Home wallet cards, per-wallet Overview pages, and the
//! Total Balance block, so the typography tiers Total → Card → Overview
//! stay centralised.
//!
//! Also absorbs the richer balance states Vault Overview exposes
//! (pulsing balance + progress row during sync, "+X unconfirmed" row)
//! so those don't regress when Vault Overview adopts the shared helper.

use coincube_ui::locale::copy as localized_copy;
use std::time::Duration;

use coincube_core::miniscript::bitcoin::Amount;

use coincube_ui::{
    color,
    component::{
        amount::{
            amount_figure_labelled, amount_with_size_and_unit_labelled,
            amount_with_size_colors_and_unit_labelled,
            unconfirmed_amount_with_size_and_unit_labelled, BitcoinDisplayUnit, DisplayAmount,
        },
        design::BalanceTier,
        spinner,
        text::{text, H3_SIZE, H4_SIZE, P1_SIZE, P2_SIZE},
    },
    font,
    icon::warning_icon,
    theme,
    widget::{action::Action, Column, ColumnExt, Element, Row, RowExt},
};
use iced::{
    advanced::widget::Id,
    mouse,
    widget::{mouse_area, Space},
    Alignment, Length,
};

use crate::app::settings::display::DisplayMode;
use crate::app::view::vault::fiat::FiatAmount;
use crate::services::fiat::Currency;

/// Typography tier. Jumbo drives the Overview's Total balance; Card drives
/// the Overview's wallet cards; Landing drives the main amount of the Spark
/// and Vault pages. The sizes are the design system's [`BalanceTier`].
#[derive(Clone, Copy)]
pub enum HeaderVariant {
    Jumbo,
    Card,
    /// The main amount of a wallet page: [`BalanceTier::Hero`], as the
    /// Overview's total.
    Landing,
}

impl HeaderVariant {
    /// The design-system tier whose size and line height the primary value takes.
    pub fn tier(self) -> BalanceTier {
        match self {
            HeaderVariant::Jumbo | HeaderVariant::Landing => BalanceTier::Hero,
            HeaderVariant::Card => BalanceTier::Card,
        }
    }
}

/// The primary value's text: the tier's size, line height and semibold.
fn primary_text<'a>(
    content: impl iced::widget::text::IntoFragment<'a>,
    tier: BalanceTier,
) -> coincube_ui::widget::Text<'a> {
    text(content)
        .size(tier.figure_size())
        .line_height(iced::widget::text::LineHeight::Relative(
            tier.figure_line_height(),
        ))
        .font(font::SEMIBOLD)
}

/// Balance sync / catch-up state. `Synced` and `Stale` render the amount
/// statically; `Syncing` and `Checking` pulse the secondary (SATS) number and
/// add a progress row, matching Vault Overview's existing treatment.
pub enum SyncState {
    Synced,
    Syncing {
        progress: Option<f64>,
        label: String,
    },
    Checking,
    /// The wallet cannot yet say what its balance is — its history has not
    /// loaded — so a placeholder stands in for the amount. Showing the empty
    /// database's "0" here reads as a fact, and it is not one.
    Unknown {
        progress: Option<f64>,
        label: String,
        /// The history is not loading because syncing is failing, rather than
        /// still under way.
        failing: bool,
    },
    /// The amount is the last one known; syncing has been failing since.
    Stale {
        message: String,
    },
}

/// Stands in for an amount the wallet cannot state yet.
const UNKNOWN_AMOUNT: &str = "—";

/// Unconfirmed-balance overlay ("+X unconfirmed Y fiat"). Only rendered
/// when sync is `Synced` and the amount is non-zero.
pub struct UnconfirmedBalance {
    pub amount: Amount,
    pub fiat: Option<FiatAmount>,
}

/// Focus target and focus intent for an interactive balance header.
pub type HeaderFocusIntent<M> = (Id, fn(Id) -> M);

pub struct WalletHeaderProps<M> {
    pub sats: Amount,
    pub fiat: Option<FiatAmount>,
    pub balance_masked: bool,
    pub bitcoin_unit: BitcoinDisplayUnit,
    /// The whole-coin word for the BTC unit: "BTC", or "BTCB2" on Bitcoin
    /// Blake2b (`ChainIdExt::ticker`).
    pub btc_ticker: &'static str,
    pub variant: HeaderVariant,
    pub sync: SyncState,
    pub unconfirmed: Option<UnconfirmedBalance>,
    pub pending_send_sats: u64,
    pub pending_receive_sats: u64,
    /// Global display preference. When `BitcoinNative`, the primary
    /// (large) value is bitcoin and fiat moves to the secondary line.
    pub display_mode: DisplayMode,
    /// Optional click-to-swap message. When `Some`, the primary value is
    /// wrapped in a `mouse_area` that emits this message on tap and a
    /// pointer cursor on hover; an adjacent shuffle glyph hints at the
    /// affordance. `None` for non-interactive renders (e.g. read-only
    /// embeddings, screenshot tests).
    pub on_swap: Option<M>,
    /// Landing-only focus path; legacy payment headers keep their prior layout.
    pub on_swap_focus: Option<HeaderFocusIntent<M>>,
}

impl<M> WalletHeaderProps<M> {
    /// Convenience for the common case: synced, no unconfirmed, no pending.
    pub fn new(
        sats: Amount,
        fiat: Option<FiatAmount>,
        balance_masked: bool,
        bitcoin_unit: BitcoinDisplayUnit,
        variant: HeaderVariant,
        display_mode: DisplayMode,
        on_swap: Option<M>,
    ) -> Self {
        Self {
            sats,
            fiat,
            balance_masked,
            bitcoin_unit,
            btc_ticker: "BTC",
            variant,
            sync: SyncState::Synced,
            unconfirmed: None,
            pending_send_sats: 0,
            pending_receive_sats: 0,
            display_mode,
            on_swap,
            on_swap_focus: None,
        }
    }

    /// Name the BTC unit after this chain's ticker.
    pub fn with_btc_ticker(mut self, ticker: &'static str) -> Self {
        self.btc_ticker = ticker;
        self
    }

    pub fn with_swap_focus(mut self, id: Id, focus: fn(Id) -> M) -> Self {
        self.on_swap_focus = Some((id, focus));
        self
    }
}

/// Returns the balance column (primary value, secondary value, and any
/// applicable sync / unconfirmed / pending rows). Whether the primary
/// is fiat or bitcoin is governed by `display_mode`. Callers compose
/// the wallet-title row and surrounding chrome themselves — this helper
/// only unifies the balance hierarchy.
pub fn wallet_header<'a, M: Clone + 'static>(props: WalletHeaderProps<M>) -> Column<'a, M> {
    let WalletHeaderProps {
        sats,
        fiat,
        balance_masked,
        bitcoin_unit,
        btc_ticker,
        variant,
        sync,
        unconfirmed,
        pending_send_sats,
        pending_receive_sats,
        display_mode,
        on_swap,
        on_swap_focus,
    } = props;
    let unit_text = bitcoin_unit.label_for(btc_ticker);

    let (primary, secondary) = balance_rows(
        &sync,
        sats,
        fiat.as_ref(),
        balance_masked,
        bitcoin_unit,
        unit_text,
        variant,
        display_mode,
    );

    // The figure draws in ink (`.big`, `.amt`). The click-to-swap control
    // below is a transparent button whose palette text is grey, and text
    // with no colour of its own takes the colour of the control it sits in,
    // so the ink is set on a container around the figure; the control is
    // otherwise unchanged. Text that names its own colour (the leading
    // zeros, the unit) keeps it.
    let primary: Element<'a, M> = iced::widget::container(primary)
        .style(|theme: &theme::Theme| iced::widget::container::Style {
            text_color: theme::design::text::ink(theme).color,
            ..Default::default()
        })
        .into();

    // Wrap the primary in a click-to-swap mouse_area when `on_swap` is
    // provided. Pointer cursor on hover is the only discoverability cue
    // — no adjacent glyph, per design feedback.
    let primary_row: Element<'a, M> = if let Some(swap) = on_swap {
        if let Some((id, focus)) = on_swap_focus {
            Action::new(id, primary, focus)
                .style(theme::button::transparent)
                .padding(0)
                .on_press(swap)
                .into()
        } else {
            mouse_area(primary)
                .interaction(mouse::Interaction::Pointer)
                .on_press(swap)
                .into()
        }
    } else {
        primary
    };

    let progress_row = balance_progress_row(&sync);

    let unconfirmed_row: Option<Element<'a, M>> = match (&sync, unconfirmed.as_ref()) {
        (SyncState::Synced, Some(u)) if u.amount.to_sat() != 0 && !balance_masked => Some(
            Row::<'a, M>::new()
                .spacing(10)
                .align_y(Alignment::Center)
                .push(text("+").size(H3_SIZE).style(theme::text::secondary))
                .push(unconfirmed_amount_with_size_and_unit_labelled::<M>(
                    &u.amount,
                    H3_SIZE,
                    bitcoin_unit,
                    unit_text,
                ))
                .push(
                    text("unconfirmed")
                        .size(H3_SIZE)
                        .style(theme::text::secondary),
                )
                .push_maybe(u.fiat.as_ref().map(|f| {
                    let fiat_text: Element<'a, M> =
                        f.to_text().size(H4_SIZE).color(color::GREY_3).into();
                    Row::<'a, M>::new()
                        .align_y(Alignment::Center)
                        .push(Space::new().width(Length::Fixed(10.0)))
                        .push(fiat_text)
                }))
                .wrap()
                .into(),
        ),
        _ => None,
    };

    let pending_send_row: Option<Element<'a, M>> = (!balance_masked && pending_send_sats > 0)
        .then(|| pending_row(pending_send_sats, bitcoin_unit, unit_text, "-"));
    let pending_receive_row: Option<Element<'a, M>> = (!balance_masked && pending_receive_sats > 0)
        .then(|| pending_row(pending_receive_sats, bitcoin_unit, unit_text, "+"));

    Column::<'a, M>::new()
        .spacing(4)
        .push(primary_row)
        .push(secondary)
        .push_maybe(progress_row)
        .push_maybe(unconfirmed_row)
        .push_maybe(pending_send_row)
        .push_maybe(pending_receive_row)
}

#[allow(clippy::too_many_arguments)]
fn balance_rows<'a, M: Clone + 'static>(
    sync: &SyncState,
    sats: Amount,
    fiat: Option<&FiatAmount>,
    balance_masked: bool,
    bitcoin_unit: BitcoinDisplayUnit,
    unit_text: &'static str,
    variant: HeaderVariant,
    display_mode: DisplayMode,
) -> (Element<'a, M>, Element<'a, M>) {
    let tier = variant.tier();
    let secondary_size = P1_SIZE;

    // Build fiat / bitcoin sub-elements once each, then assemble in the
    // order the display_mode requests. Falling back to bitcoin if no
    // fiat data is available keeps the header from going blank.
    let amount_unknown = matches!(sync, SyncState::Unknown { .. });
    let bitcoin_primary: Element<'a, M> = if balance_masked {
        primary_text("********", tier).into()
    } else if amount_unknown {
        primary_text(UNKNOWN_AMOUNT, tier).into()
    } else {
        // The tier's line box and weight, as the fiat figure and the mask,
        // so flipping units never changes the header's height.
        amount_figure_labelled::<M>(
            &sats,
            tier.figure_size(),
            tier.figure_line_height(),
            font::SEMIBOLD,
            bitcoin_unit,
            unit_text,
        )
        .into()
    };
    let bitcoin_secondary: Element<'a, M> = if balance_masked {
        text("********")
            .size(secondary_size)
            .style(theme::text::secondary)
            .into()
    } else {
        match sync {
            SyncState::Synced | SyncState::Stale { .. } => amount_with_size_and_unit_labelled::<M>(
                &sats,
                secondary_size,
                bitcoin_unit,
                unit_text,
            )
            .into(),
            SyncState::Unknown { .. } => text(UNKNOWN_AMOUNT)
                .size(secondary_size)
                .style(theme::text::secondary)
                .into(),
            SyncState::Syncing { .. } | SyncState::Checking => Row::<'a, M>::new()
                .push(spinner::Carousel::new(
                    Duration::from_millis(1000),
                    vec![
                        amount_with_size_and_unit_labelled::<M>(
                            &sats,
                            secondary_size,
                            bitcoin_unit,
                            unit_text,
                        ),
                        amount_with_size_colors_and_unit_labelled::<M>(
                            &sats,
                            secondary_size,
                            color::GREY_3,
                            Some(color::GREY_3),
                            bitcoin_unit,
                            unit_text,
                        ),
                    ],
                ))
                .into(),
        }
    };
    let fiat_primary: Option<Element<'a, M>> = if balance_masked {
        Some(primary_text("********", tier).into())
    } else if amount_unknown {
        Some(primary_text(UNKNOWN_AMOUNT, tier).into())
    } else {
        fiat.map(|f| fiat_amount_row::<M>(f, FiatStyle::Primary(tier)).into())
    };
    let fiat_secondary: Option<Element<'a, M>> = if balance_masked {
        Some(
            text("********")
                .size(secondary_size)
                .style(theme::text::secondary)
                .into(),
        )
    } else if amount_unknown {
        Some(
            text(UNKNOWN_AMOUNT)
                .size(secondary_size)
                .style(theme::text::secondary)
                .into(),
        )
    } else {
        fiat.map(|f| fiat_amount_row::<M>(f, FiatStyle::Secondary(secondary_size)).into())
    };

    order_balance_rows(
        display_mode,
        variant,
        bitcoin_primary,
        bitcoin_secondary,
        fiat_primary,
        fiat_secondary,
    )
}

fn order_balance_rows<'a, M: Clone + 'static>(
    display_mode: DisplayMode,
    variant: HeaderVariant,
    bitcoin_primary: Element<'a, M>,
    bitcoin_secondary: Element<'a, M>,
    fiat_primary: Option<Element<'a, M>>,
    fiat_secondary: Option<Element<'a, M>>,
) -> (Element<'a, M>, Element<'a, M>) {
    // Pick primary/secondary per display_mode. If fiat-native but no
    // fiat data is available, fall through to bitcoin-primary so the
    // header isn't blank.
    match display_mode {
        DisplayMode::FiatNative => match fiat_primary {
            Some(fp) => (fp, bitcoin_secondary),
            None => (
                bitcoin_primary,
                fiat_secondary.unwrap_or_else(|| Space::new().into()),
            ),
        },
        DisplayMode::BitcoinNative => (
            bitcoin_primary,
            fiat_secondary.unwrap_or_else(|| {
                if matches!(variant, HeaderVariant::Landing) {
                    Space::new().into()
                } else {
                    bitcoin_secondary
                }
            }),
        ),
    }
}

fn balance_progress_row<'a, M: Clone + 'static>(sync: &SyncState) -> Option<Element<'a, M>> {
    match sync {
        SyncState::Synced => None,
        SyncState::Syncing { progress, label } => {
            let line = match progress {
                Some(p) => format!("{} ({:.1}%)", label, crate::utils::syncing_percent(*p)),
                None => label.clone(),
            };
            Some(
                Row::<'a, M>::new()
                    .push(text(line).size(P2_SIZE).style(theme::text::secondary))
                    .push(spinner::typing_text_carousel(
                        "...",
                        true,
                        Duration::from_millis(2000),
                        |content| text(content).style(theme::text::secondary),
                    ))
                    .into(),
            )
        }
        SyncState::Checking => Some(
            Row::<'a, M>::new()
                .push(
                    text(localized_copy("Checking for new transactions"))
                        .size(P2_SIZE)
                        .style(theme::text::secondary),
                )
                .push(spinner::typing_text_carousel(
                    "...",
                    true,
                    Duration::from_millis(2000),
                    |content| text(content).style(theme::text::secondary),
                ))
                .into(),
        ),
        SyncState::Unknown {
            progress,
            label,
            failing: false,
        } => {
            let line = match progress {
                Some(p) => format!("{} ({:.1}%)", label, crate::utils::syncing_percent(*p)),
                None => label.clone(),
            };
            Some(
                Row::<'a, M>::new()
                    .push(text(line).size(P2_SIZE).style(theme::text::secondary))
                    .push(spinner::typing_text_carousel(
                        "...",
                        true,
                        Duration::from_millis(2000),
                        |content| text(content).style(theme::text::secondary),
                    ))
                    .into(),
            )
        }
        SyncState::Unknown {
            label,
            failing: true,
            ..
        } => Some(warning_row(label.clone())),
        SyncState::Stale { message } => Some(warning_row(message.clone())),
    }
}

/// Whether the fiat row is the Primary (the tier's semibold figure, dimmed
/// annotations) or Secondary (everything dimmed at the given size).
#[derive(Clone, Copy)]
enum FiatStyle {
    Primary(BalanceTier),
    Secondary(u32),
}

/// Render a fiat amount as a styled Row:
/// - For USD, the dollar sign is glued to the value as a prefix
///   (`$X.XX`) and styled like the value (bold + value_size in
///   Primary mode; dimmed + value_size in Secondary mode).
/// - For other currencies, the trailing currency code (e.g. " EUR",
///   " NGN") renders at `value_size` in `color::GREY_3` — same look as
///   the SATS suffix that follows the satoshi balance.
fn fiat_amount_row<'a, M: 'a>(fiat: &FiatAmount, style: FiatStyle) -> Row<'a, M> {
    let value_str = fiat.to_formatted_string();
    let value_text = match style {
        FiatStyle::Primary(tier) => primary_text(value_str, tier),
        FiatStyle::Secondary(size) => text(value_str).size(size).color(color::GREY_3),
    };
    let annotation = |content: String| match style {
        FiatStyle::Primary(tier) => text(content)
            .size(tier.figure_size())
            .line_height(iced::widget::text::LineHeight::Relative(
                tier.figure_line_height(),
            ))
            .color(color::GREY_3),
        FiatStyle::Secondary(size) => text(content).size(size).color(color::GREY_3),
    };

    let row = Row::<'a, M>::new().spacing(8).align_y(Alignment::Center);

    match fiat.currency() {
        Currency::USD => {
            let prefix = match style {
                FiatStyle::Primary(tier) => primary_text("$", tier),
                FiatStyle::Secondary(size) => text("$").size(size).color(color::GREY_3),
            };
            // Joined "$X.XX" — group prefix + value in an inner row with
            // zero spacing so the sigil sits flush against the number.
            row.push(
                Row::<'a, M>::new()
                    .spacing(0)
                    .align_y(Alignment::Center)
                    .push(prefix)
                    .push(value_text),
            )
        }
        other => row.push(value_text).push(annotation(other.to_string())),
    }
}

/// A warning icon and message, for a balance that may be wrong.
fn warning_row<'a, M: 'a>(message: String) -> Element<'a, M> {
    Row::<'a, M>::new()
        .spacing(6)
        .align_y(Alignment::Center)
        .push(warning_icon().size(P2_SIZE).style(theme::text::warning))
        .push(
            text(coincube_ui::locale::notice(message))
                .size(P2_SIZE)
                .style(theme::text::warning),
        )
        .wrap()
        .into()
}

fn pending_row<'a, M: 'a>(
    sats: u64,
    bitcoin_unit: BitcoinDisplayUnit,
    unit_text: &'static str,
    sign: &'static str,
) -> Element<'a, M> {
    Row::<'a, M>::new()
        .spacing(6)
        .align_y(Alignment::Center)
        .push(warning_icon().size(12).style(theme::text::secondary))
        .push(text(sign).size(P2_SIZE).style(theme::text::secondary))
        .push(amount_with_size_and_unit_labelled::<M>(
            &Amount::from_sat(sats),
            P2_SIZE,
            bitcoin_unit,
            unit_text,
        ))
        .push(
            text(localized_copy("pending"))
                .size(P2_SIZE)
                .style(theme::text::secondary),
        )
        .into()
}
