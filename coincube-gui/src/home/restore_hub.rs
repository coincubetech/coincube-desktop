//! Which ways to bring a Cube or wallet in Import or restore's Overview
//! lists, and in what order. The order turns on the Recovery Kit: a kit
//! saved to Connect leads for an account that can have one, and the kit
//! file leads everywhere else.

use crate::app::settings::global::AccountTier;

/// One row of the Overview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HubOption {
    /// Restore from Connect: a Recovery Kit saved to the Connect account.
    Connect,
    /// Restore from a Recovery Kit file and its recovery password.
    KitFile,
    /// Import Bitcoin wallet: another wallet's keys, as a new Cube's Vault.
    ImportBitcoin,
    /// Restore from a native seed Cube's 12-word recovery phrase, on this
    /// device with no account (CDSK-5).
    Phrase,
    /// Restore a native seed Cube and its Vault from the 12-word recovery
    /// phrase plus a Vault descriptor, on this device with no account (CDSK-6).
    PhraseAndDescriptor,
    /// Recover a Vault the account is a keyholder for.
    RecoverVault,
}

/// The Overview's rows: the main list, then the rows under Advanced
/// restore. Advanced restore is drawn whenever it has a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HubLayout {
    pub(crate) main: Vec<HubOption>,
    pub(crate) advanced: Vec<HubOption>,
}

/// The rows for this sign-in state and plan.
///
/// - Pro or Estate, signed in: Connect first, then the kit file.
/// - Free, signed in: the kit file. Connect follows it only while the
///   account holds a kit to restore (`connect_kits`): a Free account saves
///   none, but one made on a paid plan stays restorable.
/// - Signed out: the kit file first, then Connect, which asks to sign in.
///   The plan is not known for sure until then, so it is not read.
///
/// Import Bitcoin wallet closes the main list. Advanced restore always
/// holds the recovery phrase and phrase-plus-descriptor paths, then Recover a
/// Vault where this build and network offer it.
pub(crate) fn layout(
    signed_in: bool,
    tier: AccountTier,
    connect_kits: bool,
    recover_vault: bool,
) -> HubLayout {
    use HubOption::{Connect, ImportBitcoin, KitFile, Phrase, PhraseAndDescriptor, RecoverVault};
    let main = match (signed_in, tier) {
        (true, AccountTier::Pro | AccountTier::Estate) => vec![Connect, KitFile, ImportBitcoin],
        (true, AccountTier::Free) if connect_kits => vec![KitFile, Connect, ImportBitcoin],
        (true, AccountTier::Free) => vec![KitFile, ImportBitcoin],
        (false, _) => vec![KitFile, Connect, ImportBitcoin],
    };
    let mut advanced = vec![Phrase, PhraseAndDescriptor];
    if recover_vault {
        advanced.push(RecoverVault);
    }
    HubLayout { main, advanced }
}

#[cfg(test)]
mod tests {
    use super::HubOption::{
        Connect, ImportBitcoin, KitFile, Phrase, PhraseAndDescriptor, RecoverVault,
    };
    use super::*;

    const TIERS: [AccountTier; 3] = [AccountTier::Free, AccountTier::Pro, AccountTier::Estate];

    #[test]
    fn signed_out_leads_with_the_kit_file_whatever_plan_was_last_seen() {
        for tier in TIERS {
            for kits in [false, true] {
                assert_eq!(
                    layout(false, tier, kits, false).main,
                    [KitFile, Connect, ImportBitcoin],
                    "{:?} {}",
                    tier,
                    kits
                );
            }
        }
    }

    #[test]
    fn free_signed_in_offers_connect_second_only_while_it_holds_a_kit() {
        assert_eq!(
            layout(true, AccountTier::Free, false, false).main,
            [KitFile, ImportBitcoin]
        );
        assert_eq!(
            layout(true, AccountTier::Free, true, false).main,
            [KitFile, Connect, ImportBitcoin]
        );
    }

    #[test]
    fn pro_and_estate_signed_in_lead_with_connect_then_the_kit_file() {
        for tier in [AccountTier::Pro, AccountTier::Estate] {
            for kits in [false, true] {
                assert_eq!(
                    layout(true, tier, kits, false).main,
                    [Connect, KitFile, ImportBitcoin],
                    "{:?} {}",
                    tier,
                    kits
                );
            }
        }
    }

    #[test]
    fn the_kit_file_is_always_offered_and_import_always_closes_the_list() {
        for signed_in in [false, true] {
            for tier in TIERS {
                for kits in [false, true] {
                    let main = layout(signed_in, tier, kits, false).main;
                    assert!(main.contains(&KitFile), "{} {:?}", signed_in, tier);
                    assert_eq!(
                        main.last(),
                        Some(&ImportBitcoin),
                        "{} {:?}",
                        signed_in,
                        tier
                    );
                }
            }
        }
    }

    #[test]
    fn recover_a_vault_sits_under_advanced_restore_and_nowhere_else() {
        for signed_in in [false, true] {
            for tier in TIERS {
                let offered = layout(signed_in, tier, false, true);
                assert_eq!(
                    offered.advanced,
                    [Phrase, PhraseAndDescriptor, RecoverVault],
                    "{} {:?}",
                    signed_in,
                    tier
                );
                assert!(!offered.main.contains(&RecoverVault));
                let closed = layout(signed_in, tier, false, false);
                assert_eq!(
                    closed.advanced,
                    [Phrase, PhraseAndDescriptor],
                    "{} {:?}",
                    signed_in,
                    tier
                );
                assert!(!closed.main.contains(&RecoverVault));
            }
        }
    }

    /// The recovery phrase and phrase-plus-descriptor sit under Advanced
    /// restore for every plan and sign-in state, so Advanced restore always
    /// shows, and never in the main list.
    #[test]
    fn the_recovery_phrase_is_always_under_advanced_restore() {
        for signed_in in [false, true] {
            for tier in TIERS {
                for kits in [false, true] {
                    for vault in [false, true] {
                        let layout = layout(signed_in, tier, kits, vault);
                        assert_eq!(
                            layout.advanced.first(),
                            Some(&Phrase),
                            "{} {:?} {} {}",
                            signed_in,
                            tier,
                            kits,
                            vault
                        );
                        assert_eq!(
                            layout.advanced.get(1),
                            Some(&PhraseAndDescriptor),
                            "{} {:?} {} {}",
                            signed_in,
                            tier,
                            kits,
                            vault
                        );
                        assert!(!layout.main.contains(&Phrase));
                        assert!(!layout.main.contains(&PhraseAndDescriptor));
                    }
                }
            }
        }
    }

    /// The whole Overview per plan and sign-in state, Advanced included.
    #[test]
    fn the_overview_order_per_plan_and_sign_in_state() {
        let cases: [(bool, AccountTier, bool, &[HubOption]); 5] = [
            (
                false,
                AccountTier::Free,
                false,
                &[KitFile, Connect, ImportBitcoin],
            ),
            (true, AccountTier::Free, false, &[KitFile, ImportBitcoin]),
            (
                true,
                AccountTier::Free,
                true,
                &[KitFile, Connect, ImportBitcoin],
            ),
            (
                true,
                AccountTier::Pro,
                false,
                &[Connect, KitFile, ImportBitcoin],
            ),
            (
                true,
                AccountTier::Estate,
                false,
                &[Connect, KitFile, ImportBitcoin],
            ),
        ];
        for (signed_in, tier, kits, main) in cases {
            assert_eq!(
                layout(signed_in, tier, kits, false),
                HubLayout {
                    main: main.to_vec(),
                    advanced: vec![Phrase, PhraseAndDescriptor],
                },
                "{} {:?} {}",
                signed_in,
                tier,
                kits
            );
        }
    }
}
