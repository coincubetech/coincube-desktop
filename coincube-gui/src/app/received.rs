//! The "payment received" dialog.
//!
//! A payment that arrives is shown over whatever screen is open, Send and
//! signing included, rather than replacing it: the App lays this dialog over
//! the window and the page underneath keeps everything typed or chosen on it.
//! Every wallet reports its arrivals here ([`Message::ShowReceivedCelebration`]),
//! and a payment that lands while the dialog is open joins it, so there is
//! never more than one.
//!
//! [`Message::ShowReceivedCelebration`]: crate::app::message::Message::ShowReceivedCelebration

use coincube_core::miniscript::bitcoin;
use coincube_ui::component::amount::DisplayAmount;
use coincube_ui::component::payment_result::{payment_result, short_id, Outcome, ReceiptRow};
use coincube_ui::component::quote_display::{self, Quote};
use coincube_ui::locale::copy as localized_copy;
use coincube_ui::widget::Element;

use crate::app::breez_spark::assets::format_token_display_u128;
use crate::app::cache::Cache;
use crate::app::message::{ReceivedAmount, ReceivedPayment, ReceivedWallet};
use crate::app::view;
use crate::daemon::model::Coin;

/// What a masked amount shows; the dialog never reveals what the eye hid.
const MASK: &str = "••••••";

/// The payments the dialog shows, oldest first, and its one quote.
pub struct ReceivedDialog {
    payments: Vec<ReceivedPayment>,
    quote: Quote,
}

impl ReceivedDialog {
    pub fn new(payment: ReceivedPayment) -> Self {
        let quote = quote_display::random_quote(&payment.context);
        Self {
            payments: vec![payment],
            quote,
        }
    }

    /// Adds a payment that arrived while the dialog is open. A payment
    /// already shown, reported again by another source, is not counted twice
    /// ([`ReceivedPayment::same_payment`]); when the first report had no ID
    /// and this one does, the shown payment takes it, so a later payment of
    /// the same amount with another ID is still a payment of its own.
    pub fn push(&mut self, payment: ReceivedPayment) {
        match self.payments.iter_mut().find(|p| p.same_payment(&payment)) {
            Some(shown) => {
                if shown.id.is_none() {
                    shown.id = payment.id;
                }
            }
            None => self.payments.push(payment),
        }
    }

    #[cfg(test)]
    pub fn payments(&self) -> &[ReceivedPayment] {
        &self.payments
    }

    pub fn view<'a>(&'a self, cache: &Cache) -> Element<'a, view::Message> {
        let masked = cache.balance_amounts_masked();
        let unit = cache.bitcoin_unit;
        // The Vault's coin is the Cube's chain's (BTCB2 on Bitcoin Blake2b);
        // Spark is always bitcoin.
        let vault_ticker = crate::chain::active_ticker(cache.chain());
        let show_in = |wallet: ReceivedWallet, amount: &ReceivedAmount| -> String {
            if masked {
                MASK.to_string()
            } else {
                let label = match wallet {
                    ReceivedWallet::Vault => unit.label_for(vault_ticker),
                    ReceivedWallet::Spark => unit.label(),
                };
                format_amount(amount, unit, label)
            }
        };

        let dialog = match self.payments.as_slice() {
            [one] => {
                let id_row = one.id.as_ref().map(|id| {
                    let label = id_label(one.wallet);
                    ReceiptRow::new(localized_copy(label), short_id(id))
                        .mono()
                        .on_copy(view::Message::CopyWithToast(
                            id.clone(),
                            format!("{label} copied to clipboard"),
                        ))
                });
                payment_result(
                    Outcome::Received,
                    show_in(one.wallet, &one.amount),
                    &self.quote,
                    view::Message::DismissReceivedCelebration,
                )
                .detail(localized_copy(into_wallet(one.wallet)))
                .rows(id_row)
            }
            several => {
                let count = several.len();
                // One figure only when the payments share a unit; otherwise
                // each row carries its own amount and there is no total.
                let total = total(several).map(|amount| {
                    show_in(
                        same_wallet(several).unwrap_or(ReceivedWallet::Spark),
                        &amount,
                    )
                });
                let detail = match same_wallet(several) {
                    Some(ReceivedWallet::Spark) => coincube_ui::localized_format!(
                        "Into Spark · {} payments",
                        "En Spark · {} pagos",
                        count
                    ),
                    Some(ReceivedWallet::Vault) => coincube_ui::localized_format!(
                        "Into Vault · {} payments",
                        "En Vault · {} pagos",
                        count
                    ),
                    None => coincube_ui::localized_format!(
                        "Into Spark and Vault · {} payments",
                        "En Spark y Vault · {} pagos",
                        count
                    ),
                };
                let detail = if masked {
                    format!("{detail}. {}", localized_copy("Amounts are hidden."))
                } else {
                    detail
                };
                let rows = several.iter().map(|payment| {
                    ReceiptRow::new(
                        localized_copy(wallet_name(payment.wallet)),
                        show_in(payment.wallet, &payment.amount),
                    )
                });
                payment_result(
                    Outcome::Received,
                    total.unwrap_or_default(),
                    &self.quote,
                    view::Message::DismissReceivedCelebration,
                )
                .headline(coincube_ui::localized_format!(
                    "{} payments received",
                    "{} pagos recibidos",
                    count
                ))
                .detail(detail)
                .rows(rows)
            }
        };
        // The dialog covers the top bar's eye, so it offers the eye's own
        // "show balances" change under a masked amount, when the eye would.
        let dialog = match show_balances(cache) {
            Some(change) if masked => dialog.reveal(
                localized_copy("Show amounts"),
                view::Message::ChangeDevicePreference(change),
            ),
            _ => dialog,
        };
        dialog
            .voice(coincube_ui::worldview_copy::VoiceLine::PaymentReceived.get())
            .on_activity(view::Message::ReceivedCelebrationActivity)
            .dialog()
            .into()
    }
}

/// The eye's change now, when it is the one that shows balances.
fn show_balances(cache: &Cache) -> Option<crate::app::settings::preferences::PreferenceChange> {
    use crate::app::settings::preferences::PreferenceChange;
    cache
        .balance_privacy
        .and_then(|chrome| chrome.intent())
        .filter(|change| *change == PreferenceChange::HideBalances(false))
}

fn wallet_name(wallet: ReceivedWallet) -> &'static str {
    match wallet {
        ReceivedWallet::Spark => "Spark",
        ReceivedWallet::Vault => "Vault",
    }
}

fn into_wallet(wallet: ReceivedWallet) -> &'static str {
    match wallet {
        ReceivedWallet::Spark => "Into Spark",
        ReceivedWallet::Vault => "Into Vault",
    }
}

fn id_label(wallet: ReceivedWallet) -> &'static str {
    match wallet {
        ReceivedWallet::Spark => "Payment ID",
        ReceivedWallet::Vault => "Transaction ID",
    }
}

/// Payments that just arrived in the Vault, as of a daemon poll: coins no
/// earlier poll listed (`seen`), still unconfirmed or confirmed after the
/// last poll's tip (`tip`), leaving out change and coins of a transaction
/// the Vault paid itself, one payment per transaction. The tip keeps an
/// older payment that a wider address scan only now finds from showing as
/// new.
pub fn vault_arrivals(
    seen: &std::collections::HashSet<bitcoin::OutPoint>,
    tip: i32,
    after: &[Coin],
) -> Vec<ReceivedPayment> {
    let mut arrivals: Vec<(bitcoin::Txid, u64)> = Vec::new();
    for coin in after {
        let recent = coin.block_height.is_none_or(|height| height > tip);
        if seen.contains(&coin.outpoint) || !recent || coin.is_change || coin.is_from_self {
            continue;
        }
        let txid = coin.outpoint.txid;
        let sats = coin.amount.to_sat();
        match arrivals.iter_mut().find(|(id, _)| *id == txid) {
            Some((_, total)) => *total = total.saturating_add(sats),
            None => arrivals.push((txid, sats)),
        }
    }
    arrivals
        .into_iter()
        .map(|(txid, sats)| ReceivedPayment {
            wallet: ReceivedWallet::Vault,
            amount: ReceivedAmount::Sats(sats),
            id: Some(txid.to_string()),
            context: "bitcoin-receive".to_string(),
            claim: false,
        })
        .collect()
}

fn format_amount(
    amount: &ReceivedAmount,
    unit: coincube_ui::component::amount::BitcoinDisplayUnit,
    label: &str,
) -> String {
    match amount {
        ReceivedAmount::Sats(sats) => format!(
            "{} {label}",
            bitcoin::Amount::from_sat(*sats).to_formatted_string_with_unit(unit),
        ),
        ReceivedAmount::Token {
            units,
            decimals,
            ticker,
        } => format!("{} {ticker}", format_token_display_u128(*units, *decimals)),
    }
}

fn same_wallet(payments: &[ReceivedPayment]) -> Option<ReceivedWallet> {
    let first = payments.first()?.wallet;
    payments.iter().all(|p| p.wallet == first).then_some(first)
}

/// The payments added up, when they are all in one unit.
fn total(payments: &[ReceivedPayment]) -> Option<ReceivedAmount> {
    let mut sum = payments.first()?.amount.clone();
    for payment in &payments[1..] {
        sum = match (sum, &payment.amount) {
            (ReceivedAmount::Sats(a), ReceivedAmount::Sats(b)) => {
                ReceivedAmount::Sats(a.saturating_add(*b))
            }
            (
                ReceivedAmount::Token {
                    units,
                    decimals,
                    ticker,
                },
                ReceivedAmount::Token {
                    units: more,
                    decimals: d,
                    ticker: t,
                },
            ) if decimals == *d && ticker == *t => ReceivedAmount::Token {
                units: units.saturating_add(*more),
                decimals,
                ticker,
            },
            _ => return None,
        };
    }
    Some(sum)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::state::preferences::{BalancePrivacy, BalancePrivacyChrome};
    use crate::app::view::shared::landing::capture;

    fn sats(wallet: ReceivedWallet, amount: u64, id: &str) -> ReceivedPayment {
        ReceivedPayment {
            wallet,
            amount: ReceivedAmount::Sats(amount),
            id: Some(id.to_string()),
            context: "spark-receive".to_string(),
            claim: false,
        }
    }

    fn privacy(cache: &mut Cache, privacy: Option<BalancePrivacy>) {
        cache.balance_privacy = privacy.map(|privacy| BalancePrivacyChrome {
            privacy,
            busy: false,
            interactive: privacy == BalancePrivacy::Shown,
        });
    }

    fn mounted(dialog: &ReceivedDialog, cache: &Cache) -> capture::Inspection {
        capture::inspect(
            "received-dialog",
            dialog.view(cache),
            (1024, 768),
            "dark",
            coincube_ui::theme::Theme::dark(),
        )
    }

    #[test]
    fn one_payment_shows_its_wallet_amount_and_id() {
        let mut cache = Cache::default();
        privacy(&mut cache, Some(BalancePrivacy::Shown));
        let txid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let dialog = ReceivedDialog::new(sats(ReceivedWallet::Vault, 12_345, txid));
        let shown = mounted(&dialog, &cache);
        assert!(shown.contains("Payment received"));
        // The receipt sets the unit beside the figure as its own text.
        assert!(shown.contains("+12,345"));
        assert!(shown.contains("Into Vault"));
        assert!(shown.contains("Transaction ID"));
        assert!(shown.contains("01234567 … 89abcdef"));
        assert!(shown.contains("Done"));
        assert!(shown.contains("View in Activity"));
    }

    #[test]
    fn arrival_masks_hidden_and_unresolved_amounts() {
        let mut cache = Cache::default();
        let mut dialog = ReceivedDialog::new(sats(ReceivedWallet::Spark, 87_654_321, "a"));
        for hidden in [
            None,
            Some(BalancePrivacy::Unresolved),
            Some(BalancePrivacy::Hidden),
        ] {
            privacy(&mut cache, hidden);
            let one = mounted(&dialog, &cache);
            assert!(one.contains(MASK));
            assert!(!one.contains("87,654,321"));
        }
        dialog.push(sats(ReceivedWallet::Spark, 12_000, "b"));
        privacy(&mut cache, Some(BalancePrivacy::Hidden));
        let several = mounted(&dialog, &cache);
        assert!(several.contains("2 payments received"));
        assert!(!several.contains("87,654,321"));
        assert!(!several.contains("12,000"));
        assert!(several.contains("Amounts are hidden"));
    }

    /// The dialog covers the top bar's eye, so a masked amount offers the
    /// eye's "show balances" change itself, only while the eye would.
    #[test]
    fn a_masked_amount_offers_to_show_it_when_the_eye_would() {
        let mut cache = Cache::default();
        let dialog = ReceivedDialog::new(sats(ReceivedWallet::Spark, 87_654_321, "a"));
        for (privacy, interactive, offered) in [
            (BalancePrivacy::Hidden, true, true),
            (BalancePrivacy::Unresolved, true, true),
            (BalancePrivacy::Hidden, false, false),
            (BalancePrivacy::HiddenLocally, true, false),
            (BalancePrivacy::Shown, true, false),
        ] {
            cache.balance_privacy = Some(BalancePrivacyChrome {
                privacy,
                busy: false,
                interactive,
            });
            assert_eq!(
                mounted(&dialog, &cache).contains("Show amounts"),
                offered,
                "{privacy:?}, interactive {interactive}"
            );
            assert_eq!(show_balances(&cache).is_some(), offered);
        }
    }

    #[test]
    fn later_arrivals_join_one_dialog_with_a_total() {
        let mut cache = Cache::default();
        privacy(&mut cache, Some(BalancePrivacy::Shown));
        let mut dialog = ReceivedDialog::new(sats(ReceivedWallet::Spark, 2_000, "a"));
        dialog.push(sats(ReceivedWallet::Spark, 10_500, "b"));
        dialog.push(sats(ReceivedWallet::Vault, 400_000, "c"));
        // The same payment reported twice is shown once.
        dialog.push(sats(ReceivedWallet::Vault, 400_000, "c"));
        assert_eq!(dialog.payments().len(), 3);
        let shown = mounted(&dialog, &cache);
        assert!(shown.contains("3 payments received"));
        assert!(shown.contains("+412,500"));
        assert!(shown.contains("Into Spark and Vault · 3 payments"));
    }

    /// One deposit reported by Spark Receive (with its ID) and by the swap
    /// watcher (without one) is one payment, whichever comes first; a
    /// different amount or wallet is another payment.
    #[test]
    fn one_deposit_reported_twice_is_one_payment() {
        let with_id = sats(ReceivedWallet::Spark, 28_253, "pay-1");
        let without_id = ReceivedPayment::spark_claim(28_253, None);
        let mut dialog = ReceivedDialog::new(with_id.clone());
        dialog.push(without_id.clone());
        assert_eq!(dialog.payments().len(), 1);
        let mut dialog = ReceivedDialog::new(without_id);
        dialog.push(with_id);
        assert_eq!(dialog.payments().len(), 1);
        dialog.push(ReceivedPayment::spark_claim(10_000, None));
        dialog.push(sats(ReceivedWallet::Vault, 28_253, "tx-1"));
        assert_eq!(dialog.payments().len(), 3);
    }

    /// The watcher's report without an ID, then Spark Receive's with one:
    /// the shown payment takes the ID, so a later payment of the same amount
    /// with a different ID is not swallowed by it.
    #[test]
    fn a_duplicate_with_an_id_lends_it_to_the_shown_payment() {
        let mut dialog = ReceivedDialog::new(ReceivedPayment::spark_claim(28_253, None));
        dialog.push(sats(ReceivedWallet::Spark, 28_253, "pay-a"));
        assert_eq!(dialog.payments().len(), 1);
        assert_eq!(dialog.payments()[0].id.as_deref(), Some("pay-a"));
        dialog.push(sats(ReceivedWallet::Spark, 28_253, "pay-b"));
        assert_eq!(dialog.payments().len(), 2);
    }

    /// On a Bitcoin Blake2b Cube a Vault payment is in BTCB2; Spark is
    /// always bitcoin.
    #[test]
    fn a_vault_payment_takes_the_chains_ticker() {
        let mut cache = Cache::default();
        privacy(&mut cache, Some(BalancePrivacy::Shown));
        cache.bitcoin_unit = coincube_ui::component::amount::BitcoinDisplayUnit::BTC;
        cache.fiat_chain = crate::chain::ChainId::BitcoinBlake2b;
        let vault = mounted(
            &ReceivedDialog::new(sats(ReceivedWallet::Vault, 2_000, "tx")),
            &cache,
        );
        assert!(vault.contains("BTCB2"));
        let spark = mounted(
            &ReceivedDialog::new(sats(ReceivedWallet::Spark, 2_000, "pay")),
            &cache,
        );
        assert!(!spark.contains("BTCB2"));
        assert!(spark.contains("BTC"));
    }

    /// The Vault's received amount names the worldview's ticker; Spark
    /// stays BTC in every mode.
    #[test]
    fn a_vault_payment_takes_the_worldviews_ticker() {
        use crate::app::settings::preferences::WorldviewMode::{Luke, Suitcoiner};
        let mut cache = Cache::default();
        privacy(&mut cache, Some(BalancePrivacy::Shown));
        cache.bitcoin_unit = coincube_ui::component::amount::BitcoinDisplayUnit::BTC;
        cache.fiat_chain = crate::chain::ChainId::BitcoinBlake2b;
        let shown = |wallet, mode| {
            coincube_ui::worldview_copy::render_in(mode, || {
                mounted(&ReceivedDialog::new(sats(wallet, 2_000, "tx")), &cache)
            })
        };
        let luke = shown(ReceivedWallet::Vault, Luke);
        assert!(luke.contains("XBT"), "{:?}", luke.text);
        assert!(!luke.contains("BTCB2"), "{:?}", luke.text);
        let suitcoiner = shown(ReceivedWallet::Vault, Suitcoiner);
        assert!(suitcoiner.contains("BTCB2"), "{:?}", suitcoiner.text);
        assert!(!suitcoiner.contains("XBT"), "{:?}", suitcoiner.text);
        let spark = shown(ReceivedWallet::Spark, Luke);
        assert!(spark.contains("BTC"), "{:?}", spark.text);
        assert!(!spark.contains("XBT"), "{:?}", spark.text);
    }

    #[test]
    fn payments_in_different_units_have_no_total() {
        let usdb = ReceivedPayment {
            wallet: ReceivedWallet::Spark,
            amount: ReceivedAmount::Token {
                units: 12_500_000,
                decimals: 6,
                ticker: "USDB".to_string(),
            },
            id: None,
            context: "spark-receive".to_string(),
            claim: true,
        };
        let payments = [sats(ReceivedWallet::Spark, 2_000, "a"), usdb.clone()];
        assert_eq!(total(&payments), None);
        assert_eq!(
            total(&[usdb.clone(), usdb]),
            Some(ReceivedAmount::Token {
                units: 25_000_000,
                decimals: 6,
                ticker: "USDB".to_string(),
            })
        );
    }
}
