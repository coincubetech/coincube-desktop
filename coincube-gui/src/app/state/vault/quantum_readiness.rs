//! Quantum Readiness state for a Vault (CDSK-82, part 1 of CDSK-54).
//!
//! Computes, from live daemon values, the rows the Quantum Readiness panel
//! shows: the Vault's script type, its receive/change hygiene, the unspent
//! balance whose public keys are already disclosed on-chain, and (when the
//! Vault has off-chain metadata) the encryption that metadata uses.
//!
//! Nothing here is built unless [`QUANTUM_HARDENING_ENABLED`] is on. The
//! panel itself (part 2) only renders this state; it computes nothing.
//!
//! The exposed amount comes from the daemon's durable exposure ledger
//! (`getquantumreadiness`, CDSK-51). While the wallet's history is not known
//! to be complete the amount is [`EXPOSED_UNKNOWN`], never zero and never a
//! partial sum.

use coincube_core::miniscript::bitcoin::{Amount, Denomination};
use coincubed::exposure::{ExposureSource, ExposureStatus};

use crate::app::wallet::Wallet;
use crate::daemon::{Daemon, DaemonError};
use crate::feature_flags::QUANTUM_HARDENING_ENABLED;

/// Shown wherever a value cannot be vouched for because history is incomplete.
pub const EXPOSED_UNKNOWN: &str = "Unknown — scan incomplete";
/// The off-chain encryption row's value.
pub const OFFCHAIN_ENCRYPTION_VALUE: &str = "Classical ECIES — PQ upgrade planned";
/// Label of the wallet's chain tip. This is the daemon's wallet tip, not a
/// record of the last block a scan reached.
pub const WALLET_TIP_LABEL: &str = "Wallet tip";

pub const SCRIPT_TYPE_LABEL: &str = "Script type";
pub const HYGIENE_LABEL: &str = "Receive/change hygiene";
pub const EXPOSED_LABEL: &str = "Exposed unspent balance";
pub const OFFCHAIN_LABEL: &str = "Off-chain encryption";

/// The Vault's output script type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptType {
    /// Keys stay behind a hash until an address is spent from.
    P2wsh,
    /// Legacy Taproot Vault: every funded output discloses a public key.
    Taproot,
}

impl ScriptType {
    pub fn label(self) -> &'static str {
        match self {
            Self::P2wsh => "P2WSH",
            Self::Taproot => "Taproot",
        }
    }
}

/// The unspent balance on scripts whose public keys are disclosed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exposure {
    /// History is complete and no unspent coin sits on a disclosed script.
    Clean,
    /// The exact amount and coin count on disclosed scripts.
    Exposed { amount_sat: u64, coin_count: u64 },
    /// History is incomplete: no amount can be vouched for.
    Unknown,
}

/// Unspent coins left on addresses whose keys a spend disclosed, by branch.
/// Taproot's at-rest exposure is a script-type property, not a hygiene one,
/// so it is not counted here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hygiene {
    Clean,
    Reused { receive: u64, change: u64 },
    Unknown,
}

/// Which off-chain metadata this Vault has. The off-chain row is shown only
/// when at least one is present.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OffChainMetadata {
    /// The Vault has Connect / Inheritance metadata.
    pub connect_inheritance: bool,
    /// The Vault has, or may have, keys from COINCUBE Mobile.
    pub coincube_mobile: bool,
}

impl OffChainMetadata {
    /// The metadata a loaded Vault records. Connect / Inheritance registration
    /// is known to the caller (the Connect session), not to the wallet.
    ///
    /// The Vault's Mobile key ids are complete only once
    /// `keychain_keys_recorded` is set; an unrecorded Vault (older Vaults,
    /// restores) may still hold Mobile keys, so it keeps the off-chain row.
    /// Only a Vault known to hold none (or an imported wallet) omits it.
    pub fn for_wallet(wallet: &Wallet, connect_inheritance: bool) -> Self {
        Self {
            connect_inheritance,
            coincube_mobile: !wallet.lacks_keychain_key(),
        }
    }

    pub fn any(self) -> bool {
        self.connect_inheritance || self.coincube_mobile
    }
}

/// One row of the panel: a label, its value and an optional explanation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessRow {
    pub label: &'static str,
    pub value: String,
    pub detail: Option<String>,
}

/// The readiness state the panel renders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuantumReadiness {
    pub script_type: ScriptType,
    pub hygiene: Hygiene,
    pub exposure: Exposure,
    /// The daemon's wallet tip height.
    pub wallet_tip: i32,
    pub offchain: OffChainMetadata,
}

impl QuantumReadiness {
    /// Build the state from live daemon values, or `None` when the
    /// quantum-hardening flag is off (the daemon is not asked anything).
    pub async fn load(
        daemon: &(dyn Daemon + Sync + Send),
        offchain: OffChainMetadata,
    ) -> Option<Result<Self, DaemonError>> {
        Self::load_gated(QUANTUM_HARDENING_ENABLED, daemon, offchain).await
    }

    async fn load_gated(
        enabled: bool,
        daemon: &(dyn Daemon + Sync + Send),
        offchain: OffChainMetadata,
    ) -> Option<Result<Self, DaemonError>> {
        if !enabled {
            return None;
        }
        Some(Self::compute(daemon, offchain).await)
    }

    async fn compute(
        daemon: &(dyn Daemon + Sync + Send),
        offchain: OffChainMetadata,
    ) -> Result<Self, DaemonError> {
        let info = daemon.get_info().await?;
        let status = daemon.quantum_readiness().await?;
        let script_type = if info.descriptors.main.is_taproot() {
            ScriptType::Taproot
        } else {
            ScriptType::P2wsh
        };
        // A rescan in progress means the ledger may still be catching up,
        // whatever it last reported.
        let incomplete = info.rescan_progress.is_some();
        let (exposure, hygiene) = match status {
            _ if incomplete => (Exposure::Unknown, Hygiene::Unknown),
            ExposureStatus::IncompleteHistory => (Exposure::Unknown, Hygiene::Unknown),
            ExposureStatus::Clean => (Exposure::Clean, Hygiene::Clean),
            ExposureStatus::Exposed {
                amount_sat,
                coin_count,
                scripts,
            } => {
                let (mut receive, mut change) = (0, 0);
                for script in scripts
                    .iter()
                    .filter(|s| s.exposure_source != ExposureSource::TaprootAtRest)
                {
                    if script.is_change {
                        change += 1;
                    } else {
                        receive += 1;
                    }
                }
                let hygiene = if receive == 0 && change == 0 {
                    Hygiene::Clean
                } else {
                    Hygiene::Reused { receive, change }
                };
                let exposure = if coin_count == 0 {
                    Exposure::Clean
                } else {
                    Exposure::Exposed {
                        amount_sat,
                        coin_count,
                    }
                };
                (exposure, hygiene)
            }
        };
        Ok(Self {
            script_type,
            hygiene,
            exposure,
            wallet_tip: info.block_height,
            offchain,
        })
    }

    /// The exposed-balance value: `0 BTC`, the exact amount, or
    /// [`EXPOSED_UNKNOWN`].
    pub fn exposed_value(&self) -> String {
        match self.exposure {
            Exposure::Clean => "0 BTC".to_string(),
            Exposure::Exposed { amount_sat, .. } => format_btc(amount_sat),
            Exposure::Unknown => EXPOSED_UNKNOWN.to_string(),
        }
    }

    /// The wallet tip as label and value.
    pub fn wallet_tip_row(&self) -> ReadinessRow {
        ReadinessRow {
            label: WALLET_TIP_LABEL,
            value: format!("Block {}", self.wallet_tip),
            detail: None,
        }
    }

    /// The panel's rows, in order. The off-chain row is omitted when the
    /// Vault has neither Connect / Inheritance nor COINCUBE Mobile metadata.
    pub fn rows(&self) -> Vec<ReadinessRow> {
        let mut rows = vec![
            ReadinessRow {
                label: SCRIPT_TYPE_LABEL,
                value: self.script_type.label().to_string(),
                detail: Some(
                    match self.script_type {
                        ScriptType::P2wsh => {
                            "Public keys stay hidden until an address is spent from."
                        }
                        ScriptType::Taproot => {
                            "Legacy Taproot Vault: every funded output shows a public key on-chain."
                        }
                    }
                    .to_string(),
                ),
            },
            ReadinessRow {
                label: HYGIENE_LABEL,
                value: match self.hygiene {
                    Hygiene::Clean => "Fresh addresses".to_string(),
                    Hygiene::Reused { receive, change } => format!(
                        "{} receive and {} change address(es) still hold funds after a spend",
                        receive, change
                    ),
                    Hygiene::Unknown => EXPOSED_UNKNOWN.to_string(),
                },
                detail: Some(
                    "Each spend uses a fresh change address and leaves no funds on a spent address."
                        .to_string(),
                ),
            },
            ReadinessRow {
                label: EXPOSED_LABEL,
                value: self.exposed_value(),
                detail: match self.exposure {
                    Exposure::Exposed { coin_count, .. } => Some(format!(
                        "{} coin(s) sit on addresses whose public keys are on-chain.",
                        coin_count
                    )),
                    Exposure::Clean => None,
                    Exposure::Unknown => Some(
                        "The wallet's history is still being scanned, so no amount is shown."
                            .to_string(),
                    ),
                },
            },
        ];
        if self.offchain.any() {
            let sources = match (
                self.offchain.connect_inheritance,
                self.offchain.coincube_mobile,
            ) {
                (true, true) => "Connect / Inheritance and COINCUBE Mobile metadata",
                (true, false) => "Connect / Inheritance metadata",
                _ => "COINCUBE Mobile metadata",
            };
            rows.push(ReadinessRow {
                label: OFFCHAIN_LABEL,
                value: OFFCHAIN_ENCRYPTION_VALUE.to_string(),
                detail: Some(format!("Applies to {}.", sources)),
            });
        }
        rows
    }
}

fn format_btc(sat: u64) -> String {
    Amount::from_sat(sat).to_string_with_denomination(Denomination::Bitcoin)
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::str::FromStr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use coincube_core::chain::ChainId;
    use coincube_core::descriptors::CoincubeDescriptor;
    use coincube_core::miniscript::bitcoin::{
        address, bip32::ChildNumber, psbt::Psbt, Address, Network, OutPoint, ScriptBuf, Txid,
    };
    use coincubed::bip329::Labels;
    use coincubed::commands::{CoinStatus, LabelItem, UpdateDerivIndexesResult};
    use coincubed::exposure::ExposedScriptInfo;

    use super::*;
    use crate::daemon::{model, DaemonBackend};
    use crate::dir::CoincubeDirectory;

    const P2WSH_DESC: &str = "wsh(or_d(pk([f5acc2fd]tpubD6NzVbkrYhZ4YgUx2ZLNt2rLYAMTdYysCRzKoLu2BeSHKvzqPaBDvf17GeBPnExUVPkuBpx4kniP964e2MxyzzazcXLptxLXModSVCVEV1T/<0;1>/*),and_v(v:pkh([8a64f2a9]tpubD6NzVbkrYhZ4WmzFjvQrp7sDa4ECUxTi9oby8K4FZkd3XCBtEdKwUiQyYJaxiJo5y42gyDWEczrFpozEjeLxMPxjf2WtkfcbpUdfvNnozWF/<0;1>/*),older(10))))#d72le4dr";
    const TAPROOT_DESC: &str = "tr([abcdef01]xpub6Eze7yAT3Y1wGrnzedCNVYDXUqa9NmHVWck5emBaTbXtURbe1NWZbK9bsz1TiVE7Cz341PMTfYgFw1KdLWdzcM1UMFTcdQfCYhhXZ2HJvTW/<0;1>/*,and_v(v:pk([abcdef01]xpub688Hn4wScQAAiYJLPg9yH27hUpfZAUnmJejRQBCiwfP5PEDzjWMNW1wChcninxr5gyavFqbbDjdV1aK5USJz8NDVjUy7FRQaaqqXHh5SbXe/<0;1>/*),older(52560)))#0mt7e93c";

    /// A daemon answering `getinfo` and `getquantumreadiness` with fixed live
    /// values, counting every call it receives.
    #[derive(Debug)]
    struct FakeDaemon {
        descriptor: &'static str,
        network: Network,
        block_height: i32,
        rescan_progress: Option<f64>,
        status: ExposureStatus,
        calls: AtomicUsize,
    }

    impl FakeDaemon {
        fn p2wsh(status: ExposureStatus) -> Self {
            Self {
                descriptor: P2WSH_DESC,
                network: Network::Testnet,
                block_height: 840_000,
                rescan_progress: None,
                status,
                calls: AtomicUsize::new(0),
            }
        }

        fn taproot(status: ExposureStatus) -> Self {
            Self {
                descriptor: TAPROOT_DESC,
                network: Network::Bitcoin,
                ..Self::p2wsh(status)
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    fn script(
        index: u32,
        is_change: bool,
        source: ExposureSource,
        amount: u64,
    ) -> ExposedScriptInfo {
        ExposedScriptInfo {
            script_pubkey: ScriptBuf::new(),
            derivation_index: index,
            is_change,
            exposure_source: source,
            first_exposed_txid: None,
            amount_sat: amount,
            coin_count: 1,
        }
    }

    #[async_trait::async_trait]
    impl Daemon for FakeDaemon {
        fn backend(&self) -> DaemonBackend {
            DaemonBackend::EmbeddedCoincubed(None)
        }
        fn config(&self) -> Option<&coincubed::config::Config> {
            None
        }
        async fn is_alive(&self, _: &CoincubeDirectory, _: Network) -> Result<(), DaemonError> {
            unreachable!()
        }
        async fn stop(&self) -> Result<(), DaemonError> {
            unreachable!()
        }
        async fn get_info(&self) -> Result<model::GetInfoResult, DaemonError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(model::GetInfoResult {
                version: "test".into(),
                network: self.network,
                chain_id: Some(ChainId::Bitcoin),
                block_height: self.block_height,
                sync: 1.0,
                descriptors: coincubed::commands::GetInfoDescriptors {
                    main: CoincubeDescriptor::from_str(self.descriptor)
                        .unwrap()
                        .into(),
                },
                imported_wallet: None,
                rescan_progress: self.rescan_progress,
                refused_reorg_depth: None,
                chain_divergence: false,
                timestamp: 1_720_000_000,
                last_poll_timestamp: None,
                history_sync: Default::default(),
                receive_index: 3,
                change_index: 1,
            })
        }
        async fn quantum_readiness(&self) -> Result<ExposureStatus, DaemonError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.status.clone())
        }
        async fn request_sync(&self) -> Result<(), DaemonError> {
            unreachable!()
        }
        async fn get_new_address(&self) -> Result<model::GetAddressResult, DaemonError> {
            unreachable!()
        }
        async fn list_revealed_addresses(
            &self,
            _: bool,
            _: bool,
            _: usize,
            _: Option<ChildNumber>,
        ) -> Result<model::ListRevealedAddressesResult, DaemonError> {
            unreachable!()
        }
        async fn update_deriv_indexes(
            &self,
            _: Option<u32>,
            _: Option<u32>,
        ) -> Result<UpdateDerivIndexesResult, DaemonError> {
            unreachable!()
        }
        async fn list_coins(
            &self,
            _: &[CoinStatus],
            _: &[OutPoint],
        ) -> Result<model::ListCoinsResult, DaemonError> {
            unreachable!()
        }
        async fn list_spend_txs(&self) -> Result<model::ListSpendResult, DaemonError> {
            unreachable!()
        }
        async fn create_spend_tx(
            &self,
            _: &[OutPoint],
            _: &HashMap<Address<address::NetworkUnchecked>, u64>,
            _: u64,
            _: Option<Address<address::NetworkUnchecked>>,
        ) -> Result<model::CreateSpendResult, DaemonError> {
            unreachable!()
        }
        async fn rbf_psbt(
            &self,
            _: &Txid,
            _: bool,
            _: Option<u64>,
        ) -> Result<model::CreateSpendResult, DaemonError> {
            unreachable!()
        }
        async fn update_spend_tx(&self, _: &Psbt) -> Result<(), DaemonError> {
            unreachable!()
        }
        async fn delete_spend_tx(&self, _: &Txid) -> Result<(), DaemonError> {
            unreachable!()
        }
        async fn broadcast_spend_tx(&self, _: &Txid) -> Result<(), DaemonError> {
            unreachable!()
        }
        async fn start_rescan(&self, _: u32) -> Result<(), DaemonError> {
            unreachable!()
        }
        async fn list_confirmed_txs(
            &self,
            _: u32,
            _: u32,
            _: u64,
        ) -> Result<model::ListTransactionsResult, DaemonError> {
            unreachable!()
        }
        async fn create_recovery(
            &self,
            _: Address<address::NetworkUnchecked>,
            _: &[OutPoint],
            _: u64,
            _: Option<u16>,
        ) -> Result<Psbt, DaemonError> {
            unreachable!()
        }
        async fn list_txs(&self, _: &[Txid]) -> Result<model::ListTransactionsResult, DaemonError> {
            unreachable!()
        }
        async fn get_labels(
            &self,
            _: &HashSet<LabelItem>,
        ) -> Result<HashMap<String, String>, DaemonError> {
            unreachable!()
        }
        async fn update_labels(
            &self,
            _: &HashMap<LabelItem, Option<String>>,
        ) -> Result<(), DaemonError> {
            unreachable!()
        }
        async fn get_labels_bip329(&self, _: u32, _: u32) -> Result<Labels, DaemonError> {
            unreachable!()
        }
    }

    async fn build(daemon: &FakeDaemon, offchain: OffChainMetadata) -> QuantumReadiness {
        QuantumReadiness::load_gated(true, daemon, offchain)
            .await
            .expect("flag on builds the state")
            .expect("fake daemon answers")
    }

    fn row<'a>(state: &'a [ReadinessRow], label: &str) -> Option<&'a ReadinessRow> {
        state.iter().find(|r| r.label == label)
    }

    fn all_copy(state: &QuantumReadiness) -> String {
        let mut rows = state.rows();
        rows.push(state.wallet_tip_row());
        rows.iter()
            .map(|r| {
                format!(
                    "{} {} {}",
                    r.label,
                    r.value,
                    r.detail.clone().unwrap_or_default()
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[tokio::test]
    async fn quantum_readiness_clean_state() {
        let daemon = FakeDaemon::p2wsh(ExposureStatus::Clean);
        let state = build(&daemon, OffChainMetadata::default()).await;
        assert_eq!(state.script_type, ScriptType::P2wsh);
        assert_eq!(state.exposure, Exposure::Clean);
        assert_eq!(state.hygiene, Hygiene::Clean);
        let rows = state.rows();
        assert_eq!(row(&rows, SCRIPT_TYPE_LABEL).unwrap().value, "P2WSH");
        assert_eq!(row(&rows, EXPOSED_LABEL).unwrap().value, "0 BTC");
        assert_eq!(row(&rows, HYGIENE_LABEL).unwrap().value, "Fresh addresses");
        // No Connect / Inheritance or COINCUBE Mobile metadata: no off-chain row.
        assert!(row(&rows, OFFCHAIN_LABEL).is_none());
        assert_eq!(rows.len(), 3);
    }

    #[tokio::test]
    async fn quantum_readiness_exposed_state_reports_exact_amount() {
        let daemon = FakeDaemon::p2wsh(ExposureStatus::Exposed {
            amount_sat: 12_345_678,
            coin_count: 3,
            scripts: vec![
                script(0, false, ExposureSource::ConfirmedSpend, 10_000_000),
                script(4, false, ExposureSource::SharedPubkey, 2_000_000),
                script(1, true, ExposureSource::ConfirmedSpend, 345_678),
            ],
        });
        let state = build(&daemon, OffChainMetadata::default()).await;
        assert_eq!(
            state.exposure,
            Exposure::Exposed {
                amount_sat: 12_345_678,
                coin_count: 3
            }
        );
        assert_eq!(
            state.hygiene,
            Hygiene::Reused {
                receive: 2,
                change: 1
            }
        );
        let rows = state.rows();
        let exposed = row(&rows, EXPOSED_LABEL).unwrap();
        assert_eq!(exposed.value, "0.12345678 BTC");
        assert!(exposed.detail.as_deref().unwrap().contains("3 coin(s)"));
        assert_eq!(
            row(&rows, HYGIENE_LABEL).unwrap().value,
            "2 receive and 1 change address(es) still hold funds after a spend"
        );
    }

    #[tokio::test]
    async fn quantum_readiness_incomplete_scan_is_unknown_not_zero_or_partial() {
        let daemon = FakeDaemon::p2wsh(ExposureStatus::IncompleteHistory);
        let state = build(&daemon, OffChainMetadata::default()).await;
        assert_eq!(state.exposure, Exposure::Unknown);
        assert_eq!(state.exposed_value(), "Unknown — scan incomplete");
        let rows = state.rows();
        let exposed = row(&rows, EXPOSED_LABEL).unwrap();
        assert_eq!(exposed.value, EXPOSED_UNKNOWN);
        assert!(!exposed.value.contains("BTC"));
        assert_eq!(row(&rows, HYGIENE_LABEL).unwrap().value, EXPOSED_UNKNOWN);

        // A rescan in progress overrides a partial sum the ledger reported.
        let mut daemon = FakeDaemon::p2wsh(ExposureStatus::Exposed {
            amount_sat: 5_000,
            coin_count: 1,
            scripts: vec![script(0, false, ExposureSource::ConfirmedSpend, 5_000)],
        });
        daemon.rescan_progress = Some(0.4);
        let state = build(&daemon, OffChainMetadata::default()).await;
        assert_eq!(state.exposed_value(), EXPOSED_UNKNOWN);
        assert!(!all_copy(&state).contains("0.00005"));
        assert!(!all_copy(&state).contains("0 BTC"));
    }

    #[tokio::test]
    async fn quantum_readiness_legacy_taproot_state() {
        let daemon = FakeDaemon::taproot(ExposureStatus::Exposed {
            amount_sat: 250_000,
            coin_count: 2,
            scripts: vec![
                script(0, false, ExposureSource::TaprootAtRest, 200_000),
                script(0, true, ExposureSource::TaprootAtRest, 50_000),
            ],
        });
        let state = build(&daemon, OffChainMetadata::default()).await;
        assert_eq!(state.script_type, ScriptType::Taproot);
        // At-rest Taproot exposure is the script type's, not address reuse.
        assert_eq!(state.hygiene, Hygiene::Clean);
        let rows = state.rows();
        let script_row = row(&rows, SCRIPT_TYPE_LABEL).unwrap();
        assert_eq!(script_row.value, "Taproot");
        assert!(script_row
            .detail
            .as_deref()
            .unwrap()
            .contains("Legacy Taproot"));
        assert_eq!(row(&rows, EXPOSED_LABEL).unwrap().value, "0.0025 BTC");
    }

    #[tokio::test]
    async fn quantum_readiness_labels_the_wallet_tip() {
        let daemon = FakeDaemon::p2wsh(ExposureStatus::Clean);
        let state = build(&daemon, OffChainMetadata::default()).await;
        let tip = state.wallet_tip_row();
        assert_eq!(tip.label, "Wallet tip");
        assert_eq!(tip.value, "Block 840000");
        let copy = all_copy(&state).to_lowercase();
        assert!(!copy.contains("last scanned"));
        assert!(!copy.contains("last-scanned"));
        assert!(!copy.contains("scanned block"));
    }

    #[tokio::test]
    async fn quantum_readiness_is_not_built_with_the_flag_off() {
        let daemon = FakeDaemon::p2wsh(ExposureStatus::Clean);
        let state = QuantumReadiness::load_gated(false, &daemon, OffChainMetadata::default()).await;
        assert!(state.is_none());
        assert_eq!(
            daemon.calls(),
            0,
            "the daemon is not asked with the flag off"
        );

        // The public entry point follows the build flag.
        let state = QuantumReadiness::load(&daemon, OffChainMetadata::default()).await;
        assert_eq!(state.is_some(), QUANTUM_HARDENING_ENABLED);
        if !QUANTUM_HARDENING_ENABLED {
            assert_eq!(daemon.calls(), 0);
        }
    }

    #[tokio::test]
    async fn quantum_readiness_unrecorded_vault_keeps_mobile_offchain_row() {
        let descriptor = || CoincubeDescriptor::from_str(P2WSH_DESC).unwrap();
        let phone =
            coincube_core::miniscript::bitcoin::bip32::Fingerprint::from_str("f5acc2fd").unwrap();

        // Unrecorded provenance (older Vaults, restores): an empty id map does
        // not mean "no Mobile keys", so the off-chain row stays.
        let unrecorded = Wallet::new(descriptor());
        assert!(!unrecorded.keychain_keys_recorded);
        let offchain = OffChainMetadata::for_wallet(&unrecorded, false);
        assert!(offchain.coincube_mobile);
        let state = build(&FakeDaemon::p2wsh(ExposureStatus::Clean), offchain).await;
        let rows = state.rows();
        let off = row(&rows, OFFCHAIN_LABEL).expect("unrecorded Vault keeps the row");
        assert!(off.detail.as_deref().unwrap().contains("COINCUBE Mobile"));

        // Recorded with a Mobile key: the row is shown.
        let with_mobile =
            Wallet::new(descriptor()).with_keychain_keys(HashMap::from([(phone, 42)]), true);
        assert!(OffChainMetadata::for_wallet(&with_mobile, false).coincube_mobile);

        // Recorded with no Mobile key and no Connect / Inheritance: omitted.
        let recorded_none = Wallet::new(descriptor()).with_keychain_keys(HashMap::new(), true);
        let offchain = OffChainMetadata::for_wallet(&recorded_none, false);
        assert!(!offchain.any());
        let state = build(&FakeDaemon::p2wsh(ExposureStatus::Clean), offchain).await;
        assert!(row(&state.rows(), OFFCHAIN_LABEL).is_none());

        // Connect / Inheritance alone still shows the row.
        assert!(OffChainMetadata::for_wallet(&recorded_none, true).any());
    }

    #[tokio::test]
    async fn quantum_readiness_offchain_row_and_copy() {
        let exposed = ExposureStatus::Exposed {
            amount_sat: 1,
            coin_count: 1,
            scripts: vec![script(2, true, ExposureSource::MempoolSpend, 1)],
        };
        for (connect_inheritance, coincube_mobile) in [(true, false), (false, true), (true, true)] {
            let offchain = OffChainMetadata {
                connect_inheritance,
                coincube_mobile,
            };
            for status in [
                ExposureStatus::Clean,
                ExposureStatus::IncompleteHistory,
                exposed.clone(),
            ] {
                for daemon in [
                    FakeDaemon::p2wsh(status.clone()),
                    FakeDaemon::taproot(status),
                ] {
                    let state = build(&daemon, offchain).await;
                    let rows = state.rows();
                    let off = row(&rows, OFFCHAIN_LABEL).expect("off-chain row shown");
                    assert_eq!(off.value, "Classical ECIES — PQ upgrade planned");
                    let detail = off.detail.as_deref().unwrap();
                    assert_eq!(detail.contains("COINCUBE Mobile"), coincube_mobile);
                    assert_eq!(
                        detail.contains("Connect / Inheritance"),
                        connect_inheritance
                    );

                    let copy = all_copy(&state);
                    assert!(!copy.contains("Keychain"), "{}", copy);
                    assert!(!copy.to_lowercase().contains("keychain"), "{}", copy);
                    assert!(!copy.to_lowercase().contains("quantum-proof"), "{}", copy);
                    assert!(!copy.to_lowercase().contains("quantum proof"), "{}", copy);
                }
            }
        }
    }
}
