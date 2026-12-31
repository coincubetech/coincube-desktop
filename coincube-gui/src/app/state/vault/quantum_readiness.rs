//! Vault › Settings › Wallet & signers › Quantum readiness (CDSK-54).
//!
//! A group of four computed rows: script type, receive and change address
//! reuse, exposed unspent balance and off-chain encryption, plus a guided
//! move to a P2WSH Vault for a legacy Taproot Vault. Every value comes from
//! the wallet descriptor, the daemon (`getquantumreadiness`, `listcoins`,
//! `getinfo`) or the Cube's Connect and COINCUBE Mobile metadata. Nothing is
//! a fixture.
//!
//! The whole group exists only when
//! [`crate::feature_flags::quantum_hardening_enabled`] is true:
//! [`QuantumReadiness::for_wallet`] returns `None` otherwise, so the settings
//! state holds nothing and the view builds nothing.
//!
//! The daemon's exposure status is fail-closed
//! ([`ExposureStatus::IncompleteHistory`] until the history is complete); the
//! panel keeps that honesty and says `Unknown — scan incomplete` rather than
//! showing a partial sum or a default `0 BTC`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use coincube_core::miniscript::bitcoin::{Address, OutPoint, ScriptBuf};
use coincube_ui::locale::copy as localized_copy;
use coincube_ui::localized_format;
use coincubed::exposure::ExposureStatus;

use crate::{
    app::{
        cache::Cache,
        error::Error,
        menu::{Menu, SettingsOption, VaultSubMenu},
        view::{self, settings::page::Status},
        wallet::Wallet,
    },
    daemon::{model::Coin, Daemon},
};

/// The off-chain encryption value until Phase 2 ships a post-quantum scheme.
pub const OFF_CHAIN_STATUS: &str = "Classical ECIES — PQ upgrade planned";
/// What a counted row says while the history scan is not complete.
pub const SCAN_INCOMPLETE: &str = "Unknown — scan incomplete";

/// The script type of the Vault's descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptKind {
    P2wsh,
    Taproot,
}

impl ScriptKind {
    pub fn of(wallet: &Wallet) -> Self {
        if wallet.main_descriptor.is_taproot() {
            Self::Taproot
        } else {
            Self::P2wsh
        }
    }
}

/// What this Vault encrypts off chain, from the Cube's Connect and
/// COINCUBE Mobile metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OffChainScope {
    /// Connect holds this Cube's Recovery Kit.
    pub recovery_kit_on_connect: bool,
    /// The Vault has an inheritance policy and recorded Connect metadata.
    pub inheritance_on_connect: bool,
    /// The Vault has a COINCUBE Mobile key, so signing requests go to the phone.
    pub mobile_signing: bool,
}

impl OffChainScope {
    pub fn of(wallet: &Wallet, cache: &Cache) -> Self {
        use crate::app::settings::ConnectKitHolds;
        Self {
            recovery_kit_on_connect: match cache.recovery_kit_connect_holds {
                Some(ConnectKitHolds::Seed | ConnectKitHolds::SeedAndDescriptor) => true,
                Some(_) => false,
                None => {
                    cache.created_with_recovery_kit
                        || (!cache.passkey_cube && cache.recovery_kit_password_backed_up)
                }
            },
            inheritance_on_connect: wallet.supports_inheritance()
                && (cache.connect_registered || cache.vault_via_connect || cache.connect_served),
            // `keychain_key_ids` is only complete once `keychain_keys_recorded`
            // is set; older and restored Vaults without that record may still
            // hold COINCUBE Mobile keys, so keep the off-chain row unless the
            // wallet is known to lack them (or is an imported wallet).
            mobile_signing: !wallet.lacks_keychain_key(),
        }
    }

    fn description(self) -> String {
        let parts: Vec<&str> = [
            (self.recovery_kit_on_connect, "your Recovery Kit"),
            (
                self.inheritance_on_connect,
                "inheritance details on Connect",
            ),
            (self.mobile_signing, "signing requests to COINCUBE Mobile"),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, part)| localized_copy(part))
        .collect();
        let Some((last, rest)) = parts.split_last() else {
            return localized_copy(
                "Used for a Recovery Kit on Connect, inheritance details and signing requests to COINCUBE Mobile.",
            )
            .to_string();
        };
        let list = if rest.is_empty() {
            last.to_string()
        } else {
            localized_format!("{} and {}", "{} y {}", rest.join(", "), last)
        };
        localized_format!("Covers {}.", "Incluye {}.", list)
    }
}

/// What the daemon reported, read together so the rows agree.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub status: ExposureStatus,
    /// Every coin of the wallet, spent ones included (address reuse counts
    /// payments, not only what is left).
    pub coins: Vec<Coin>,
    pub block_height: i32,
    /// How far an ongoing rescan or first sync got (0 to 1), if one runs.
    pub scan_progress: Option<f64>,
}

impl Snapshot {
    fn incomplete(&self) -> bool {
        matches!(self.status, ExposureStatus::IncompleteHistory) || self.scan_progress.is_some()
    }

    fn unspent(&self) -> impl Iterator<Item = &Coin> {
        self.coins.iter().filter(|coin| coin.spend_info.is_none())
    }

    /// Addresses that received more than one coin.
    fn reused_addresses(&self) -> usize {
        let mut seen: HashMap<&Address, usize> = HashMap::new();
        for coin in &self.coins {
            *seen.entry(&coin.address).or_default() += 1;
        }
        seen.values().filter(|count| **count > 1).count()
    }
}

/// Load the group's values, as the result message the settings state reads.
pub fn load(daemon: Arc<dyn Daemon + Sync + Send>) -> iced::Task<crate::app::message::Message> {
    iced::Task::perform(
        async move { fetch(daemon).await.map(Box::new) },
        crate::app::message::Message::QuantumReadiness,
    )
}

/// Read the daemon's exposure status, the wallet's coins and its tip.
pub async fn fetch(daemon: Arc<dyn Daemon + Sync + Send>) -> Result<Snapshot, Error> {
    let status = daemon.quantum_readiness().await?;
    let coins = daemon.list_coins(&[], &[]).await?.coins;
    let info = daemon.get_info().await?;
    let scan_progress = info
        .rescan_progress
        .or(info.history_sync.full_scan_progress())
        .or((info.sync < 1.0).then_some(info.sync));
    Ok(Snapshot {
        status,
        coins,
        block_height: info.block_height,
        scan_progress,
    })
}

#[derive(Debug, Clone)]
pub enum Fetch {
    Loading,
    Failed,
    Loaded(Box<Snapshot>),
}

/// The group's state, held by the Wallet & signers settings tab.
#[derive(Debug, Clone)]
pub struct QuantumReadiness {
    fetch: Fetch,
    /// A read is on its way. Values already shown stay until it lands, so
    /// a new block does not blank the rows.
    in_flight: bool,
}

impl QuantumReadiness {
    /// `None` (nothing built, nothing fetched) unless the flag is on and the
    /// wallet is a Vault.
    pub fn for_wallet(wallet: &Wallet) -> Option<Self> {
        (crate::feature_flags::quantum_hardening_enabled() && wallet.supports_inheritance())
            .then_some(Self {
                fetch: Fetch::Loading,
                in_flight: false,
            })
    }

    pub fn fetch_state(&self) -> &Fetch {
        &self.fetch
    }

    pub fn start_loading(&mut self) {
        self.in_flight = true;
        if !matches!(self.fetch, Fetch::Loaded(_)) {
            self.fetch = Fetch::Loading;
        }
    }

    pub fn apply(&mut self, result: Result<Box<Snapshot>, Error>) {
        self.in_flight = false;
        self.fetch = match result {
            Ok(snapshot) => Fetch::Loaded(snapshot),
            Err(error) => {
                tracing::warn!("Quantum readiness check failed: {}", error);
                Fetch::Failed
            }
        };
    }

    /// Whether a new block (`tip`) makes the shown values stale. A load in
    /// flight already answers for the new tip.
    pub fn stale_at(&self, tip: i32) -> bool {
        if self.in_flight {
            return false;
        }
        match &self.fetch {
            Fetch::Loading => false,
            Fetch::Failed => false,
            Fetch::Loaded(snapshot) => snapshot.block_height != tip || snapshot.incomplete(),
        }
    }

    /// The rows, statuses and actions to show, in the window's language.
    pub fn panel(&self, wallet: &Wallet, cache: &Cache) -> Panel {
        build_panel(
            ScriptKind::of(wallet),
            OffChainScope::of(wallet, cache),
            &self.fetch,
        )
    }
}

/// An action a row (or the group) offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PanelAction {
    /// Open Send with these exposed coins chosen, to a fresh address of this Vault.
    Sweep(Vec<OutPoint>),
    /// Show the Vault's coins.
    ShowInCoins,
    /// Open Vault › Settings › Node, where a rescan runs.
    OpenNodeSettings,
    /// Ask the daemon again.
    Retry,
    /// Open the Create Vault wizard (new Vaults are always P2WSH).
    CreateP2wshVault,
}

impl PanelAction {
    pub fn label(&self) -> &'static str {
        localized_copy(match self {
            Self::Sweep(_) => "Move to a fresh address…",
            Self::ShowInCoins => "Show in Coins",
            Self::OpenNodeSettings => "Open Node settings",
            Self::Retry => "Try again",
            Self::CreateP2wshVault => "Create a P2WSH Vault…",
        })
    }

    /// The single orange action of a state.
    pub fn is_primary(&self) -> bool {
        matches!(self, Self::Sweep(_) | Self::CreateP2wshVault)
    }

    pub fn message(&self) -> view::Message {
        match self {
            Self::Sweep(outpoints) => {
                view::Message::Menu(Menu::Vault(VaultSubMenu::Coins(Some(outpoints.clone()))))
            }
            Self::ShowInCoins => view::Message::Menu(Menu::Vault(VaultSubMenu::Coins(None))),
            Self::OpenNodeSettings => view::Message::Menu(Menu::Vault(VaultSubMenu::Settings(
                Some(SettingsOption::Node),
            ))),
            Self::Retry => view::Message::Settings(view::SettingsMessage::RetryQuantumReadiness),
            Self::CreateP2wshVault => view::Message::MigrateToP2wshVault,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PanelRow {
    pub label: &'static str,
    /// The script type tag beside the label.
    pub tag: Option<&'static str>,
    pub description: Option<String>,
    /// An amount, shown above the status.
    pub value: Option<String>,
    pub status: Status,
    pub status_text: String,
    pub action: Option<PanelAction>,
}

/// The Taproot lead: a three-step plan and the move to a P2WSH Vault.
#[derive(Debug, Clone, PartialEq)]
pub struct Migration {
    pub title: &'static str,
    pub detail: &'static str,
    pub steps: [(&'static str, &'static str); 3],
    pub action: PanelAction,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ErrorNotice {
    pub title: &'static str,
    pub detail: &'static str,
    pub reference: &'static str,
    pub action: PanelAction,
}

/// Everything the group shows, already in the window's language.
#[derive(Debug, Clone, PartialEq)]
pub struct Panel {
    pub title: &'static str,
    pub intro: Option<&'static str>,
    /// The first read is on its way: the view draws a skeleton instead of rows.
    pub loading: bool,
    pub migration: Option<Migration>,
    pub error: Option<ErrorNotice>,
    pub rows: Vec<PanelRow>,
    pub caption: Option<String>,
}

impl Panel {
    /// Every string the panel shows, for copy checks.
    pub fn strings(&self) -> Vec<String> {
        let mut out = vec![self.title.to_string()];
        out.extend(self.intro.map(str::to_string));
        if let Some(migration) = &self.migration {
            out.push(migration.title.into());
            out.push(migration.detail.into());
            for (title, detail) in migration.steps {
                out.push(title.into());
                out.push(detail.into());
            }
            out.push(migration.action.label().into());
        }
        if let Some(error) = &self.error {
            out.extend([error.title, error.detail, error.action.label()].map(String::from));
        }
        for row in &self.rows {
            out.push(row.label.into());
            out.extend(row.tag.map(str::to_string));
            out.extend(row.description.clone());
            out.extend(row.value.clone());
            out.push(row.status_text.clone());
            out.extend(row.action.as_ref().map(|a| a.label().to_string()));
        }
        out.extend(self.caption.clone());
        out
    }

    pub fn row(&self, label: &str) -> Option<&PanelRow> {
        self.rows
            .iter()
            .find(|row| row.label == localized_copy(label))
    }
}

/// `sats` as BTC with eight places ("0.04210000 BTC"); zero is "0 BTC".
pub fn format_btc(sats: u64) -> String {
    if sats == 0 {
        return "0 BTC".to_string();
    }
    format!("{}.{:08} BTC", sats / 100_000_000, sats % 100_000_000)
}

/// A block height with thousands grouped ("874,312"; "874.312" in Spanish).
fn format_height(height: i32) -> String {
    let separator = match coincube_ui::locale::language() {
        coincube_ui::locale::Language::English => ',',
        coincube_ui::locale::Language::Spanish => '.',
    };
    let digits = height.max(0).to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(separator);
        }
        out.push(digit);
    }
    out
}

fn plural(count: u64, one: &str, many: &str) -> String {
    let noun = localized_copy(if count == 1 { one } else { many });
    format!("{count} {noun}")
}

pub fn build_panel(script: ScriptKind, off_chain: OffChainScope, fetch: &Fetch) -> Panel {
    let taproot = script == ScriptKind::Taproot;
    let migration = taproot.then(|| Migration {
        title: localized_copy("Move to a P2WSH Vault to hide your keys"),
        detail: localized_copy(
            "This Vault uses Taproot, which puts a public key in every address. A P2WSH Vault keeps keys hidden until a coin is spent. You can use the same signing devices.",
        ),
        steps: [
            (
                localized_copy("Create the new Vault"),
                localized_copy(
                    "Start a new Cube with the same keys or new ones. P2WSH is selected for you.",
                ),
            ),
            (
                localized_copy("Send your coins to it"),
                localized_copy("From this Vault, in one payment or several."),
            ),
            (
                localized_copy("Keep this Vault for history"),
                localized_copy("Your old Cube stays in your Cubes list, read-only once it's empty."),
            ),
        ],
        action: PanelAction::CreateP2wshVault,
    });
    let intro = (!taproot).then(|| {
        localized_copy(
            "A future quantum computer would go after public keys it can see on the blockchain. This shows how much of this Vault reveals them. It lowers that exposure but can't guarantee safety.",
        )
    });
    let mut panel = Panel {
        title: localized_copy("Quantum readiness"),
        intro,
        loading: false,
        migration,
        error: None,
        rows: Vec::new(),
        caption: None,
    };

    let script_row = match script {
        ScriptKind::P2wsh => PanelRow {
            label: localized_copy("Script type"),
            tag: Some("P2WSH"),
            description: Some(
                localized_copy("Keys stay hidden behind a hash until a coin is spent.").into(),
            ),
            value: None,
            status: Status::Ok,
            status_text: localized_copy("Keys hidden until spent").into(),
            action: None,
        },
        ScriptKind::Taproot => PanelRow {
            label: localized_copy("Script type"),
            tag: Some("Taproot"),
            description: Some(
                localized_copy("Each address shows a public key, even before it's spent from.")
                    .into(),
            ),
            value: None,
            status: Status::Warn,
            status_text: localized_copy("Keys visible in every address").into(),
            action: None,
        },
    };
    let off_chain_row = (off_chain.recovery_kit_on_connect
        || off_chain.inheritance_on_connect
        || off_chain.mobile_signing)
        .then(|| PanelRow {
            label: localized_copy("Off-chain encryption"),
            tag: None,
            description: Some(off_chain.description()),
            value: None,
            status: Status::Off,
            status_text: localized_copy(OFF_CHAIN_STATUS).into(),
            action: None,
        });

    let snapshot = match fetch {
        Fetch::Loading => {
            panel.loading = true;
            return panel;
        }
        Fetch::Failed => {
            panel.error = Some(ErrorNotice {
                title: localized_copy("Couldn't check this Vault's coins"),
                detail: localized_copy(
                    "The wallet engine didn't answer. Check that your Bitcoin backend is running, then try again.",
                ),
                reference: crate::user_error::CC_DMN_RPC,
                action: PanelAction::Retry,
            });
            let not_checked = |label: &'static str| PanelRow {
                label: localized_copy(label),
                tag: None,
                description: None,
                value: None,
                status: Status::Unknown,
                status_text: localized_copy("Not checked").into(),
                action: None,
            };
            panel.rows = vec![
                script_row,
                not_checked("Receive and change addresses"),
                not_checked("Exposed unspent balance"),
            ];
            panel.rows.extend(off_chain_row);
            return panel;
        }
        Fetch::Loaded(snapshot) => snapshot,
    };

    let incomplete = snapshot.incomplete();
    let hygiene_row = if incomplete {
        PanelRow {
            label: localized_copy("Receive and change addresses"),
            tag: None,
            description: Some(localized_copy("Counted once the scan finishes.").into()),
            value: None,
            status: Status::Unknown,
            status_text: localized_copy(SCAN_INCOMPLETE).into(),
            action: None,
        }
    } else {
        match snapshot.reused_addresses() as u64 {
            0 => PanelRow {
                label: localized_copy("Receive and change addresses"),
                tag: None,
                description: Some(
                    localized_copy("Each payment and each change output gets a new address.")
                        .into(),
                ),
                value: None,
                status: Status::Ok,
                status_text: localized_copy("No reuse").into(),
                action: None,
            },
            1 => PanelRow {
                label: localized_copy("Receive and change addresses"),
                tag: None,
                description: Some(
                    localized_copy(
                        "1 address received more than one payment. New payments always get a new address.",
                    )
                    .into(),
                ),
                value: None,
                status: Status::Warn,
                status_text: localized_copy("1 address reused").into(),
                action: Some(PanelAction::ShowInCoins),
            },
            reused => PanelRow {
                label: localized_copy("Receive and change addresses"),
                tag: None,
                description: Some(localized_format!(
                    "{} addresses received more than one payment. New payments always get a new address.",
                    "{} direcciones recibieron más de un pago. Los pagos nuevos siempre usan una dirección nueva.",
                    reused
                )),
                value: None,
                status: Status::Warn,
                status_text: localized_format!(
                    "{} addresses reused",
                    "{} direcciones reutilizadas",
                    reused
                ),
                action: Some(PanelAction::ShowInCoins),
            },
        }
    };

    let exposed_row = if incomplete {
        let description = match snapshot.scan_progress {
            Some(progress) => localized_format!(
                "Wallet tip: block {} · scan progress {}%. Coins in unchecked history could still be exposed, so no total is shown yet.",
                "Punta de la cartera: bloque {} · progreso del escaneo {}%. Las monedas del historial sin revisar aún podrían estar expuestas, así que todavía no se muestra un total.",
                format_height(snapshot.block_height),
                (progress.clamp(0.0, 1.0) * 100.0).floor() as u32
            ),
            None => localized_copy(
                "This Vault's history isn't fully checked yet. Coins in the unchecked part could still be exposed, so no total is shown yet.",
            )
            .to_string(),
        };
        PanelRow {
            label: localized_copy("Exposed unspent balance"),
            tag: None,
            description: Some(description),
            value: None,
            status: Status::Unknown,
            status_text: localized_copy(SCAN_INCOMPLETE).into(),
            action: Some(PanelAction::OpenNodeSettings),
        }
    } else if taproot {
        // The daemon includes pending spends until they confirm. Summing
        // spendable coins here would prematurely hide their exposure.
        let balance = match &snapshot.status {
            ExposureStatus::Exposed { amount_sat, .. } => *amount_sat,
            _ => 0,
        };
        PanelRow {
            label: localized_copy("Exposed unspent balance"),
            tag: None,
            description: Some(
                localized_copy(
                    "The whole balance, because every Taproot address reveals its key. Moving coins inside this Vault doesn't change that.",
                )
                .into(),
            ),
            value: Some(format_btc(balance)),
            status: if balance > 0 {
                Status::Warn
            } else {
                Status::Ok
            },
            status_text: localized_copy(if balance > 0 {
                "Entire balance"
            } else {
                "None exposed"
            })
            .into(),
            action: None,
        }
    } else {
        match &snapshot.status {
            ExposureStatus::Exposed {
                amount_sat,
                coin_count,
                scripts,
            } if *coin_count > 0 => {
                let exposed: HashSet<&ScriptBuf> =
                    scripts.iter().map(|script| &script.script_pubkey).collect();
                let outpoints: Vec<OutPoint> = snapshot
                    .unspent()
                    .filter(|coin| exposed.contains(&coin.address.script_pubkey()))
                    .map(|coin| coin.outpoint)
                    .collect();
                let addresses = scripts.len() as u64;
                let description = if addresses == 1 {
                    localized_copy(
                        "On 1 address that has already been spent from, so its public keys are on the blockchain. Move them to a new address in this Vault to hide the keys again.",
                    )
                    .into()
                } else {
                    localized_format!(
                        "On {} addresses that have already been spent from, so their public keys are on the blockchain. Move them to a new address in this Vault to hide the keys again.",
                        "En {} direcciones desde las que ya se ha gastado, así que sus claves públicas están en la cadena de bloques. Muévelas a una dirección nueva de este Vault para volver a ocultar las claves.",
                        addresses
                    )
                };
                PanelRow {
                    label: localized_copy("Exposed unspent balance"),
                    tag: None,
                    description: Some(description),
                    value: Some(format_btc(*amount_sat)),
                    status: Status::Warn,
                    status_text: format!(
                        "{} · {}",
                        plural(*coin_count, "coin", "coins"),
                        plural(addresses, "address", "addresses")
                    ),
                    action: (!outpoints.is_empty()).then_some(PanelAction::Sweep(outpoints)),
                }
            }
            _ => PanelRow {
                label: localized_copy("Exposed unspent balance"),
                tag: None,
                description: Some(
                    localized_copy("Coins left on an address that has already been spent from.")
                        .into(),
                ),
                value: Some(format_btc(0)),
                status: Status::Ok,
                status_text: localized_copy("None exposed").into(),
                action: None,
            },
        }
    };

    panel.caption = Some(if incomplete {
        localized_copy("Scanning · refreshes when the scan reaches the tip").into()
    } else {
        localized_format!(
            "Checked at block {} · updates with each new block",
            "Revisado en el bloque {} · se actualiza con cada bloque nuevo",
            format_height(snapshot.block_height)
        )
    });
    panel.rows = vec![script_row, hygiene_row, exposed_row];
    panel.rows.extend(off_chain_row);
    panel
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::app::state::vault::test_support::unified;
    use coincube_core::miniscript::bitcoin::{
        bip32::{ChildNumber, Fingerprint},
        Amount, Network, Txid,
    };
    use coincubed::commands::LCSpendInfo;
    use coincubed::exposure::{ExposedScriptInfo, ExposureSource};
    use std::str::FromStr;

    pub(crate) fn vault(taproot: bool) -> Wallet {
        let fixture = if taproot {
            unified::taproot_fixture()
        } else {
            unified::fixture()
        };
        Wallet::new(fixture.descriptor).with_chain(crate::chain::ChainId::Bitcoin)
    }

    /// The wallet's receive address at `index`.
    pub(crate) fn address(wallet: &Wallet, index: u32) -> Address {
        wallet
            .main_descriptor
            .receive_descriptor()
            .derive(index)
            .expect("derivable")
            .address(Network::Bitcoin)
            .expect("has an address")
    }

    pub(crate) fn coin(address: &Address, vout: u32, sats: u64, spent: bool) -> Coin {
        Coin {
            amount: Amount::from_sat(sats),
            outpoint: OutPoint::new(Txid::from_str("ab".repeat(32).as_str()).unwrap(), vout),
            address: address.clone(),
            block_height: Some(800_000),
            derivation_index: ChildNumber::from_normal_idx(0).unwrap(),
            spend_info: spent.then(|| LCSpendInfo {
                txid: Txid::from_str("cd".repeat(32).as_str()).unwrap(),
                height: Some(800_100),
            }),
            is_immature: false,
            is_change: false,
            is_from_self: false,
        }
    }

    fn loaded(status: ExposureStatus, coins: Vec<Coin>) -> Fetch {
        Fetch::Loaded(Box::new(Snapshot {
            status,
            coins,
            block_height: 874_312,
            scan_progress: None,
        }))
    }

    fn all_off_chain() -> OffChainScope {
        OffChainScope {
            recovery_kit_on_connect: true,
            inheritance_on_connect: true,
            mobile_signing: true,
        }
    }

    /// Copy rules every state obeys: COINCUBE Mobile, never the retired
    /// Keychain name, and no claim of being quantum-proof.
    fn assert_copy_rules(panel: &Panel) {
        for string in panel.strings() {
            assert!(!string.contains("Keychain"), "retired name in {:?}", string);
            let lower = string.to_lowercase();
            assert!(
                !lower.contains("quantum-proof"),
                "claims quantum-proof: {:?}",
                string
            );
            assert!(
                !lower.contains("quantum proof"),
                "claims quantum-proof: {:?}",
                string
            );
        }
    }

    #[test]
    fn quantum_readiness_hidden_when_disabled() {
        let wallet = vault(false);
        let _off = crate::feature_flags::test_override::quantum_hardening(false);
        assert!(QuantumReadiness::for_wallet(&wallet).is_none());
        assert!(QuantumReadiness::for_wallet(&vault(true)).is_none());
        let _on = crate::feature_flags::test_override::quantum_hardening(true);
        assert!(QuantumReadiness::for_wallet(&wallet).is_some());
    }

    #[test]
    fn quantum_readiness_clean() {
        let wallet = vault(false);
        let a0 = address(&wallet, 0);
        let a1 = address(&wallet, 1);
        let panel = build_panel(
            ScriptKind::of(&wallet),
            all_off_chain(),
            &loaded(
                ExposureStatus::Clean,
                vec![coin(&a0, 0, 50_000, true), coin(&a1, 1, 70_000, false)],
            ),
        );
        assert_eq!(panel.title, "Quantum readiness");
        assert!(panel.intro.is_some());
        assert!(panel.migration.is_none() && panel.error.is_none() && !panel.loading);
        let script = panel.row("Script type").unwrap();
        assert_eq!(script.tag, Some("P2WSH"));
        assert_eq!(script.status_text, "Keys hidden until spent");
        let hygiene = panel.row("Receive and change addresses").unwrap();
        assert_eq!(
            (hygiene.status, hygiene.status_text.as_str()),
            (Status::Ok, "No reuse")
        );
        let exposed = panel.row("Exposed unspent balance").unwrap();
        assert_eq!(exposed.value.as_deref(), Some("0 BTC"));
        assert_eq!(exposed.status_text, "None exposed");
        assert_eq!(exposed.action, None);
        let off_chain = panel.row("Off-chain encryption").unwrap();
        assert_eq!(off_chain.status_text, OFF_CHAIN_STATUS);
        assert_eq!(
            off_chain.description.as_deref(),
            Some("Covers your Recovery Kit, inheritance details on Connect and signing requests to COINCUBE Mobile.")
        );
        assert_eq!(
            panel.caption.as_deref(),
            Some("Checked at block 874,312 · updates with each new block")
        );
        assert_copy_rules(&panel);
    }

    #[test]
    fn quantum_readiness_exposed() {
        let wallet = vault(false);
        let spent_from = address(&wallet, 0);
        let other = address(&wallet, 1);
        let coins = vec![
            coin(&spent_from, 0, 10_000, true),
            coin(&spent_from, 1, 4_000_000, false),
            coin(&spent_from, 2, 210_000, false),
            coin(&other, 3, 99_000, false),
        ];
        let status = ExposureStatus::Exposed {
            amount_sat: 4_210_000,
            coin_count: 2,
            scripts: vec![ExposedScriptInfo {
                script_pubkey: spent_from.script_pubkey(),
                derivation_index: 0,
                is_change: false,
                exposure_source: ExposureSource::ConfirmedSpend,
                first_exposed_txid: None,
                amount_sat: 4_210_000,
                coin_count: 2,
            }],
        };
        let panel = build_panel(
            ScriptKind::P2wsh,
            all_off_chain(),
            &loaded(status, coins.clone()),
        );
        let exposed = panel.row("Exposed unspent balance").unwrap();
        assert_eq!(exposed.value.as_deref(), Some("0.04210000 BTC"));
        assert_eq!(exposed.status, Status::Warn);
        assert_eq!(exposed.status_text, "2 coins · 1 address");
        assert!(exposed
            .description
            .as_deref()
            .unwrap()
            .starts_with("On 1 address that has already been spent from"));
        assert_eq!(
            exposed.action,
            Some(PanelAction::Sweep(vec![
                coins[1].outpoint,
                coins[2].outpoint
            ])),
            "the sweep picks exactly the unspent coins on exposed scripts"
        );
        let sweep = exposed.action.as_ref().unwrap();
        assert!(sweep.is_primary());
        assert_eq!(sweep.label(), "Move to a fresh address…");
        assert!(matches!(
            sweep.message(),
            view::Message::Menu(Menu::Vault(VaultSubMenu::Coins(Some(ref o)))) if o.len() == 2
        ));
        // Three coins were paid to one address.
        let hygiene = panel.row("Receive and change addresses").unwrap();
        assert_eq!(hygiene.status_text, "1 address reused");
        assert_eq!(hygiene.action, Some(PanelAction::ShowInCoins));
        assert_eq!(
            panel.row("Off-chain encryption").unwrap().status_text,
            OFF_CHAIN_STATUS
        );
        assert_copy_rules(&panel);
    }

    #[test]
    fn quantum_readiness_incomplete_scan() {
        let wallet = vault(false);
        let a0 = address(&wallet, 0);
        let fetch = Fetch::Loaded(Box::new(Snapshot {
            status: ExposureStatus::IncompleteHistory,
            coins: vec![coin(&a0, 0, 50_000, false)],
            block_height: 812_400,
            scan_progress: Some(0.93),
        }));
        let panel = build_panel(ScriptKind::P2wsh, all_off_chain(), &fetch);
        // Not from the scan: still accurate.
        assert_eq!(panel.row("Script type").unwrap().status, Status::Ok);
        assert_eq!(
            panel.row("Off-chain encryption").unwrap().status_text,
            OFF_CHAIN_STATUS
        );
        for label in ["Receive and change addresses", "Exposed unspent balance"] {
            let row = panel.row(label).unwrap();
            assert_eq!(row.status, Status::Unknown, "{label}");
            assert_eq!(row.status_text, SCAN_INCOMPLETE, "{label}");
            assert_eq!(row.value, None, "{label}: no partial sum, no default 0 BTC");
        }
        let exposed = panel.row("Exposed unspent balance").unwrap();
        assert!(exposed
            .description
            .as_deref()
            .unwrap()
            .contains("Wallet tip: block 812,400 · scan progress 93%"));
        assert_eq!(exposed.action, Some(PanelAction::OpenNodeSettings));
        assert!(!panel.strings().iter().any(|s| s.contains("0 BTC")));
        assert_eq!(
            panel.caption.as_deref(),
            Some("Scanning · refreshes when the scan reaches the tip")
        );
        assert_copy_rules(&panel);
    }

    #[test]
    fn quantum_readiness_legacy_taproot() {
        let wallet = vault(true);
        assert_eq!(ScriptKind::of(&wallet), ScriptKind::Taproot);
        let a0 = address(&wallet, 0);
        let a1 = address(&wallet, 1);
        let panel = build_panel(
            ScriptKind::of(&wallet),
            all_off_chain(),
            &loaded(
                ExposureStatus::Exposed {
                    amount_sat: 148_210_000,
                    coin_count: 2,
                    scripts: vec![],
                },
                vec![
                    coin(&a0, 0, 100_000_000, false),
                    coin(&a1, 1, 48_210_000, false),
                    coin(&a1, 2, 1_000, true),
                ],
            ),
        );
        let script = panel.row("Script type").unwrap();
        assert_eq!(script.tag, Some("Taproot"));
        assert_eq!(
            (script.status, script.status_text.as_str()),
            (Status::Warn, "Keys visible in every address")
        );
        let exposed = panel.row("Exposed unspent balance").unwrap();
        assert_eq!(exposed.value.as_deref(), Some("1.48210000 BTC"));
        assert_eq!(exposed.status_text, "Entire balance");
        assert_eq!(
            exposed.action, None,
            "a sweep inside a Taproot Vault fixes nothing"
        );
        assert!(panel.migration.is_some());
        assert_copy_rules(&panel);
    }

    #[test]
    fn quantum_readiness_loading_and_error_states() {
        let panel = build_panel(ScriptKind::P2wsh, OffChainScope::default(), &Fetch::Loading);
        assert!(panel.loading && panel.rows.is_empty() && panel.caption.is_none());

        let panel = build_panel(ScriptKind::P2wsh, all_off_chain(), &Fetch::Failed);
        let error = panel.error.as_ref().expect("error notice");
        assert_eq!(error.action, PanelAction::Retry);
        assert_eq!(error.reference, "CC-DMN-RPC");
        assert_eq!(panel.row("Script type").unwrap().status, Status::Ok);
        assert_eq!(
            panel.row("Off-chain encryption").unwrap().status_text,
            OFF_CHAIN_STATUS
        );
        for label in ["Receive and change addresses", "Exposed unspent balance"] {
            assert_eq!(panel.row(label).unwrap().status_text, "Not checked");
        }
        assert_copy_rules(&panel);
    }

    #[test]
    fn quantum_readiness_off_chain_scope_follows_metadata() {
        let mut cache = Cache::default();
        // Unrecorded provenance (older Vaults, restores): an empty id map does
        // not mean "no Mobile keys", so the off-chain row stays.
        let unrecorded = vault(false);
        assert!(!unrecorded.keychain_keys_recorded);
        assert_eq!(
            OffChainScope::of(&unrecorded, &cache),
            OffChainScope {
                mobile_signing: true,
                ..OffChainScope::default()
            }
        );

        // Recorded with no Mobile keys and no Connect/Recovery Kit: all false.
        let recorded_none = vault(false).with_keychain_keys(HashMap::new(), true);
        assert_eq!(
            OffChainScope::of(&recorded_none, &cache),
            OffChainScope::default()
        );

        // Recorded with a Mobile key and Connect registration: both set.
        cache.connect_registered = true;
        let with_mobile = vault(false)
            .with_keychain_keys(HashMap::from([(Fingerprint::from([1, 2, 3, 4]), 7)]), true);
        let scope = OffChainScope::of(&with_mobile, &cache);
        assert!(scope.inheritance_on_connect && scope.mobile_signing);
        assert!(!scope.recovery_kit_on_connect);
        assert_eq!(
            scope.description(),
            "Covers inheritance details on Connect and signing requests to COINCUBE Mobile."
        );
        assert!(OffChainScope::default()
            .description()
            .contains("COINCUBE Mobile"));
    }

    #[test]
    fn quantum_readiness_taproot_migration_cta_opens_p2wsh_vault_creation() {
        let panel = build_panel(
            ScriptKind::Taproot,
            OffChainScope::default(),
            &Fetch::Loading,
        );
        let migration = panel.migration.expect("a Taproot Vault gets the lead");
        assert_eq!(migration.title, "Move to a P2WSH Vault to hide your keys");
        assert_eq!(migration.action, PanelAction::CreateP2wshVault);
        assert_eq!(migration.action.label(), "Create a P2WSH Vault…");
        assert!(migration.action.is_primary());
        assert!(matches!(
            migration.action.message(),
            view::Message::MigrateToP2wshVault
        ));
        let clicked = crate::app::view::shared::landing::capture::activate(
            crate::app::view::vault::quantum_readiness::group(build_panel(
                ScriptKind::Taproot,
                OffChainScope::default(),
                &Fetch::Failed,
            )),
            iced::advanced::widget::Id::from(
                crate::app::view::vault::quantum_readiness::QUANTUM_MIGRATE_ID,
            ),
            (1440, 1200),
            true,
        );
        assert!(clicked
            .iter()
            .any(|message| matches!(message, view::Message::MigrateToP2wshVault)));
        // New Vaults are P2WSH by policy: the wizard the CTA opens cannot
        // build another Taproot Vault.
        use crate::installer::creation::validate_descriptor;
        assert!(validate_descriptor(&unified::taproot_fixture().descriptor).is_err());
        assert!(validate_descriptor(&unified::fixture().descriptor).is_ok());
        // A P2WSH Vault gets none.
        let panel = build_panel(ScriptKind::P2wsh, OffChainScope::default(), &Fetch::Loading);
        assert!(panel.migration.is_none());
    }

    #[test]
    fn quantum_readiness_formats() {
        assert_eq!(format_btc(0), "0 BTC");
        assert_eq!(format_btc(4_210_000), "0.04210000 BTC");
        assert_eq!(format_btc(148_210_000), "1.48210000 BTC");
        assert_eq!(format_height(874_312), "874,312");
        assert_eq!(format_height(999), "999");
        assert_eq!(format_height(1_000), "1,000");
    }

    #[test]
    fn quantum_readiness_omits_off_chain_without_metadata() {
        for fetch in [Fetch::Failed, loaded(ExposureStatus::Clean, vec![])] {
            let panel = build_panel(ScriptKind::P2wsh, OffChainScope::default(), &fetch);
            assert!(panel.row("Off-chain encryption").is_none());
        }
    }

    #[test]
    fn quantum_readiness_rechecks_incomplete_scan_at_same_tip() {
        let _on = crate::feature_flags::test_override::quantum_hardening(true);
        let mut state = QuantumReadiness::for_wallet(&vault(false)).unwrap();
        state.apply(Ok(Box::new(Snapshot {
            status: ExposureStatus::IncompleteHistory,
            coins: vec![],
            block_height: 874_312,
            scan_progress: Some(0.9),
        })));
        assert!(state.stale_at(874_312));
        state.start_loading();
        assert!(!state.stale_at(874_312), "only one request in flight");
    }

    #[test]
    fn quantum_readiness_active_scan_overrides_earlier_clean_status() {
        let panel = build_panel(
            ScriptKind::P2wsh,
            all_off_chain(),
            &Fetch::Loaded(Box::new(Snapshot {
                status: ExposureStatus::Clean,
                coins: vec![],
                block_height: 874_312,
                scan_progress: Some(0.2),
            })),
        );
        let balance = panel.row("Exposed unspent balance").unwrap();
        assert_eq!(balance.value, None);
        assert_eq!(balance.status_text, SCAN_INCOMPLETE);
    }

    #[test]
    fn quantum_readiness_deleted_kit_is_not_encrypted_metadata() {
        let cache = Cache {
            recovery_kit_connect_holds: Some(crate::app::settings::ConnectKitHolds::Nothing),
            ..Cache::default()
        };
        assert!(!OffChainScope::of(&vault(false), &cache).recovery_kit_on_connect);
    }

    #[test]
    fn quantum_readiness_connect_metadata_survives_sign_out() {
        let wallet = vault(false);
        let mut cache = Cache {
            connect_registered: true,
            ..Cache::default()
        };
        assert!(OffChainScope::of(&wallet, &cache).inheritance_on_connect);
        cache.connect_registered = false;
        cache.sidebar_connect_signed_in = true;
        assert!(!OffChainScope::of(&wallet, &cache).inheritance_on_connect);
    }

    #[test]
    fn quantum_readiness_kit_metadata_uses_current_presence_over_creation_history() {
        use crate::app::settings::ConnectKitHolds;
        let wallet = vault(false);
        let mut cache = Cache {
            created_with_recovery_kit: true,
            ..Cache::default()
        };
        assert!(OffChainScope::of(&wallet, &cache).recovery_kit_on_connect);
        for holds in [
            ConnectKitHolds::Nothing,
            ConnectKitHolds::DescriptorOnly,
            ConnectKitHolds::Unknown,
        ] {
            cache.recovery_kit_connect_holds = Some(holds);
            assert!(!OffChainScope::of(&wallet, &cache).recovery_kit_on_connect);
        }
        for holds in [ConnectKitHolds::Seed, ConnectKitHolds::SeedAndDescriptor] {
            cache.recovery_kit_connect_holds = Some(holds);
            assert!(OffChainScope::of(&wallet, &cache).recovery_kit_on_connect);
        }
    }

    #[test]
    fn quantum_readiness_taproot_keeps_pending_spends_exposed() {
        let wallet = vault(true);
        let mut pending = coin(&address(&wallet, 0), 0, 90_000, true);
        pending.spend_info.as_mut().unwrap().height = None;
        let panel = build_panel(
            ScriptKind::Taproot,
            all_off_chain(),
            &loaded(
                ExposureStatus::Exposed {
                    amount_sat: 90_000,
                    coin_count: 1,
                    scripts: vec![],
                },
                vec![pending],
            ),
        );
        assert_eq!(
            panel
                .row("Exposed unspent balance")
                .unwrap()
                .value
                .as_deref(),
            Some("0.00090000 BTC")
        );
    }

    #[tokio::test]
    async fn quantum_readiness_fetches_live_rpc_values() {
        use serde_json::json;
        let wallet = vault(false);
        let coins = vec![coin(&address(&wallet, 0), 0, 23_456, false)];
        let info = json!({
            "version": "test", "network": "bitcoin", "block_height": 123,
            "sync": 1.0, "descriptors": { "main": wallet.main_descriptor },
            "rescan_progress": null, "timestamp": 0, "last_poll_timestamp": 1,
            "receive_index": 1, "change_index": 0,
            "history_sync": { "full_scan_in_progress": true,
                "addresses_checked": 10, "addresses_expected": 20 }
        });
        let client = crate::utils::mock::Daemon::new(vec![
            (
                Some(json!({"method": "getquantumreadiness", "params": null})),
                Ok(json!({"status": "incomplete_history"})),
            ),
            (
                Some(json!({"method": "listcoins", "params": [[], []]})),
                Ok(json!({"coins": coins})),
            ),
            (Some(json!({"method": "getinfo", "params": null})), Ok(info)),
        ])
        .run();
        let snapshot = fetch(Arc::new(crate::daemon::client::Coincubed::new(client)))
            .await
            .unwrap();
        assert_eq!(snapshot.block_height, 123);
        assert_eq!(snapshot.coins[0].amount.to_sat(), 23_456);
        assert_eq!(snapshot.scan_progress, Some(0.5));
        assert!(snapshot.incomplete());
    }
}
