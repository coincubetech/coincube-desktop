//! Send review's residual-exposure gate (CDSK-54).
//!
//! The daemon reports `CreateSpendWarning::ResidualExposedCoins` (CDSK-53)
//! when a spend leaves coins on a script whose keys this spend, or an earlier
//! one, reveals. It reaches the GUI as the warning's display string, which
//! [`parse`] reads back. When the user chose the coins by hand and
//! `QUANTUM_HARDENING_ENABLED` is on, the review shows the warning as a
//! banner with a checkbox, and Save stays disabled until it is ticked.
//!
//! The gate is rebuilt each time the review loads a new draft, so any change
//! to the coins or recipients clears the tick.

use std::collections::HashSet;

use coincube_core::miniscript::bitcoin::{Address, OutPoint, Psbt};

use crate::daemon::model::Coin;

/// The prefix of `CreateSpendWarning::ResidualExposedCoins`'s display string.
const PREFIX: &str = "Residual exposed coins: ";

/// The numbers `CreateSpendWarning::ResidualExposedCoins` carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResidualExposed {
    pub amount_sat: u64,
    pub coin_count: u64,
    pub script_count: u64,
}

/// Read a `ResidualExposedCoins` warning back from its display string:
/// "Residual exposed coins: {amount} sats in {coins} coin(s) on {scripts}
/// script(s) remain unspent. …".
pub fn parse(warning: &str) -> Option<ResidualExposed> {
    let words: Vec<&str> = warning.strip_prefix(PREFIX)?.split_whitespace().collect();
    match words.as_slice() {
        [amount, "sats", "in", coins, "coin(s)", "on", scripts, "script(s)", ..] => {
            Some(ResidualExposed {
                amount_sat: amount.parse().ok()?,
                coin_count: coins.parse().ok()?,
                script_count: scripts.parse().ok()?,
            })
        }
        _ => None,
    }
}

/// The banner and its confirmation.
#[derive(Debug, Clone)]
pub struct ResidualGate {
    pub warning: ResidualExposed,
    /// Unspent coins that share an address with a chosen coin and were left out.
    pub left_behind: Vec<Coin>,
    pub confirmed: bool,
}

impl ResidualGate {
    /// The gate for a review, or `None`: flag off, coins picked automatically
    /// (automatic selection never leaves a sibling behind), or no residual
    /// warning.
    pub fn for_review(
        warnings: &[String],
        psbt: &Psbt,
        coins: &[Coin],
        explicit_coin_control: bool,
    ) -> Option<Self> {
        if !crate::feature_flags::quantum_hardening_enabled() || !explicit_coin_control {
            return None;
        }
        let warning = warnings.iter().find_map(|raw| parse(raw))?;
        let spent: HashSet<OutPoint> = psbt
            .unsigned_tx
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect();
        let revealed: HashSet<&Address> = coins
            .iter()
            .filter(|coin| spent.contains(&coin.outpoint))
            .map(|coin| &coin.address)
            .collect();
        let left_behind: Vec<Coin> = coins
            .iter()
            .filter(|coin| {
                coin.spend_info.is_none()
                    && !spent.contains(&coin.outpoint)
                    && revealed.contains(&coin.address)
            })
            .cloned()
            .collect();
        // The daemon also includes prior ledger exposure on unrelated scripts.
        // This notice describes only siblings revealed by the reviewed spend;
        // the Vault settings panel accounts for the remaining ledger exposure.
        if left_behind.is_empty() {
            return None;
        }
        Some(Self {
            warning,
            left_behind,
            confirmed: false,
        })
    }

    /// Save waits for the tick.
    pub fn blocks_save(&self) -> bool {
        !self.confirmed
    }

    pub fn left_behind_outpoints(&self) -> Vec<OutPoint> {
        self.left_behind.iter().map(|coin| coin.outpoint).collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::app::state::vault::quantum_readiness::tests::{address, coin, vault};
    use coincube_core::miniscript::bitcoin::{
        absolute, transaction, Amount, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    };
    use coincube_core::spend::CreateSpendWarning;

    fn residual_warning() -> String {
        CreateSpendWarning::ResidualExposedCoins {
            amount_sat: 2_210_000,
            coin_count: 2,
            script_count: 2,
        }
        .to_string()
    }

    pub(crate) fn spending(outpoints: &[OutPoint]) -> Psbt {
        Psbt::from_unsigned_tx(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: outpoints
                .iter()
                .map(|outpoint| TxIn {
                    previous_output: *outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        })
        .unwrap()
    }

    /// Two addresses; the user chose one coin of each and left one of each.
    pub(crate) fn scenario() -> (Vec<Coin>, Psbt) {
        let wallet = vault(false);
        let (a, b, c) = (
            address(&wallet, 0),
            address(&wallet, 1),
            address(&wallet, 2),
        );
        let coins = vec![
            coin(&a, 0, 1_000_000, false),
            coin(&a, 1, 1_500_000, false),
            coin(&b, 2, 1_640_000, false),
            coin(&b, 3, 710_000, false),
            coin(&c, 4, 5_000_000, false),
            coin(&a, 5, 9_000, true),
        ];
        let psbt = spending(&[coins[0].outpoint, coins[2].outpoint]);
        (coins, psbt)
    }

    #[test]
    fn spend_residual_exposed_parses_the_daemon_warning() {
        assert_eq!(
            parse(&residual_warning()),
            Some(ResidualExposed {
                amount_sat: 2_210_000,
                coin_count: 2,
                script_count: 2,
            })
        );
        assert_eq!(
            parse(&CreateSpendWarning::ChangeAddedToFee(500).to_string()),
            None
        );
        assert_eq!(parse("Residual exposed coins: many"), None);
    }

    #[test]
    fn spend_residual_exposed_gate_lists_siblings_and_blocks_until_confirmed() {
        let _on = crate::feature_flags::test_override::quantum_hardening(true);
        let (coins, psbt) = scenario();
        let mut gate = ResidualGate::for_review(&[residual_warning()], &psbt, &coins, true)
            .expect("explicit coin control with a residual warning is gated");
        assert_eq!(gate.warning.coin_count, 2);
        assert_eq!(
            gate.left_behind_outpoints(),
            vec![coins[1].outpoint, coins[3].outpoint],
            "the unspent siblings only: not the unrelated address, not the spent coin"
        );
        assert!(gate.blocks_save());
        gate.confirmed = true;
        assert!(!gate.blocks_save());
    }

    #[test]
    fn spend_residual_exposed_banner_lists_coins_and_the_gate() {
        use crate::app::view::shared::landing::capture;
        let _on = crate::feature_flags::test_override::quantum_hardening(true);
        let (coins, psbt) = scenario();
        let gate = ResidualGate::for_review(&[residual_warning()], &psbt, &coins, true).unwrap();
        let shown = capture::inspect(
            "spend-residual-exposed",
            crate::app::view::vault::spend::residual_exposed_banner(&gate),
            (1440, 900),
            "dark",
            coincube_ui::theme::Theme::dark(),
        );
        for needle in [
            "2 coins stay on addresses this payment reveals",
            "0.01500000 BTC",
            "0.00710000 BTC",
            "Add these coins too",
            "Leave these 2 coins on revealed addresses",
        ] {
            assert!(shown.contains(needle), "{} missing", needle);
        }
        let short = coins[1].address.to_string();
        assert!(shown.contains(&format!("{}…", &short[..7])));
        assert!(!shown.contains("Keychain"));
        assert!(!shown
            .text
            .iter()
            .any(|(text, _)| text.to_lowercase().contains("quantum-proof")));
    }

    #[test]
    fn quantum_readiness_spend_residual_exposed_hidden_when_disabled_or_automatic() {
        let (coins, psbt) = scenario();
        let warnings = [residual_warning()];
        {
            let _off = crate::feature_flags::test_override::quantum_hardening(false);
            assert!(ResidualGate::for_review(&warnings, &psbt, &coins, true).is_none());
        }
        let _on = crate::feature_flags::test_override::quantum_hardening(true);
        assert!(
            ResidualGate::for_review(&warnings, &psbt, &coins, false).is_none(),
            "Automatic selection is never gated"
        );
        assert!(ResidualGate::for_review(&[], &psbt, &coins, true).is_none());
    }

    #[test]
    fn quantum_readiness_spend_residual_exposed_counts_only_listed_siblings() {
        let _on = crate::feature_flags::test_override::quantum_hardening(true);
        let (coins, psbt) = scenario();
        // The daemon also counts older ledger exposure on unrelated scripts.
        let warning = CreateSpendWarning::ResidualExposedCoins {
            amount_sat: 7_210_000,
            coin_count: 3,
            script_count: 3,
        }
        .to_string();
        let gate =
            ResidualGate::for_review(std::slice::from_ref(&warning), &psbt, &coins, true).unwrap();
        let shown = crate::app::view::shared::landing::capture::inspect(
            "residual-siblings",
            crate::app::view::vault::spend::residual_exposed_banner(&gate),
            (1440, 900),
            "dark",
            coincube_ui::theme::Theme::dark(),
        );
        assert!(shown.contains("Leave these 2 coins on revealed addresses"));
        assert!(!shown.contains("Leave these 3 coins"));
        let all_siblings = spending(
            &coins[..4]
                .iter()
                .map(|coin| coin.outpoint)
                .collect::<Vec<_>>(),
        );
        assert!(ResidualGate::for_review(&[warning], &all_siblings, &coins, true).is_none());
    }
}
