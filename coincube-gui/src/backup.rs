use chrono::{Duration, Utc};
use coincube_core::{
    descriptors::CoincubeDescriptor,
    miniscript::{
        self,
        bitcoin::{bip32::Fingerprint, Network, Txid},
    },
};
use coincubed::{
    bip329,
    commands::{CoinStatus, ListCoinsEntry},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap},
    fmt::{Debug, Display},
    sync::Arc,
};
use tokio::sync::mpsc::UnboundedSender;

use crate::{
    app::{
        settings::{Settings, WalletSettings},
        wallet::Wallet,
        Config,
    },
    chain::ChainId,
    daemon::{model::HistoryTransaction, Daemon, DaemonError},
    dir::CoincubeDirectory,
    export::{Progress, DEFAULT_LIMIT},
    utils::now,
    VERSION,
};

const CONFIG_KEY: &str = "config";
const SETTINGS_KEY: &str = "settings";
const COINCUBE_VERSION_KEY: &str = "coincube_version";

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Backup {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    pub accounts: Vec<Account>,
    pub network: Network,
    /// Exact chain identity. Legacy omission is Bitcoin-family only, never BTCB2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<ChainId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date: Option<u64>,
    /// App proprietary metadata (settings, configuration, etc..)
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub proprietary: serde_json::Map<String, serde_json::Value>,
    #[serde(default = "default_version")]
    pub version: u32,
}

fn default_version() -> u32 {
    0
}

#[derive(Debug, Clone)]
pub enum Error {
    DescriptorMissing,
    NotSingleWallet,
    Json,
    SettingsFromFile,
    Daemon(String),
    TxTimeMissing,
    ChainIdentity,
    UnsupportedWallet,
}

impl Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::UnsupportedWallet => {
                write!(f, "Use the imported wallet Recovery Kit for this account")
            }
            Error::ChainIdentity => write!(f, "Backup chain identity does not match this wallet"),
            Error::DescriptorMissing => write!(f, "Backup: descriptor missing"),
            Error::NotSingleWallet => write!(f, "Backup: Zero or several wallets"),
            Error::Json => write!(f, "Backup: json error"),
            Error::SettingsFromFile => write!(f, "Backup: fail to parse setting from file"),
            Error::Daemon(e) => write!(f, "Backup daemon error: {e}"),
            Error::TxTimeMissing => write!(f, "Backup: transaction block height missing"),
        }
    }
}

impl From<DaemonError> for Error {
    fn from(value: DaemonError) -> Self {
        Error::Daemon(value.to_string())
    }
}

impl Display for Backup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let str = serde_json::to_string(self).map_err(|_| std::fmt::Error)?;
        write!(f, "{str}")
    }
}

impl Debug for Backup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let str = serde_json::to_string_pretty(self).map_err(|_| std::fmt::Error)?;
        write!(f, "{str}")
    }
}

/// Fork backups require the chain-bound embedded daemon; a projected Network
/// from a generic external/remote backend cannot attest the fork identity.
pub(crate) fn daemon_matches_chain(daemon: &dyn Daemon, chain: ChainId) -> bool {
    if chain.is_blake2b() && !daemon.backend().is_embedded() {
        return false;
    }
    match daemon.config() {
        Some(config) => {
            config.bitcoin_config.chain == chain
                && config.bitcoin_config.network == chain.bitcoin_network()
        }
        None => !chain.is_blake2b(),
    }
}

impl Backup {
    pub fn chain_identity(&self) -> Result<ChainId, Error> {
        let chain = self.chain.unwrap_or_else(|| self.network.into());
        if chain.bitcoin_network() != self.network {
            return Err(Error::ChainIdentity);
        }
        Ok(chain)
    }

    pub fn matches_chain(&self, chain: ChainId) -> bool {
        matches!(self.chain_identity(), Ok(identity) if identity == chain)
    }

    /// Create a Backup from a descriptor
    ///
    /// # Arguments
    /// * `descriptor` - the descriptor
    /// * `network` - the network
    pub fn from_descriptor(descriptor: CoincubeDescriptor, network: Network) -> Self {
        let account = Account::new(descriptor.to_string());
        Backup {
            name: None,
            alias: None,
            accounts: vec![account],
            network,
            chain: None,
            date: None,
            proprietary: Default::default(),
            version: default_version(),
        }
    }

    /// Create a Backup from the Coincube App context
    pub async fn from_app(
        datadir: CoincubeDirectory,
        config: Arc<Config>,
        wallet: Arc<Wallet>,
        daemon: Arc<dyn Daemon + Sync + Send>,
        sender: &UnboundedSender<Progress>,
    ) -> Result<Self, Error> {
        let chain = wallet.chain;
        let network = chain.bitcoin_network();
        if !daemon_matches_chain(daemon.as_ref(), chain) {
            return Err(Error::ChainIdentity);
        }
        let mut proprietary = serde_json::Map::new();
        proprietary.insert(COINCUBE_VERSION_KEY.to_string(), VERSION.0.into());

        let name = wallet.name.clone();
        // This legacy backup format stores one Cube inheritance descriptor.
        // Imported accounts have two public branches and their own Kit format.
        let descriptor = wallet
            .inheritance_descriptor()
            .ok_or(Error::UnsupportedWallet)?
            .to_string();
        let keys = wallet.keys();

        let network_dir = datadir.network_directory(chain);
        let mut wallet_alias = wallet.alias.clone();
        if let Some(settings) =
            WalletSettings::from_file(&network_dir, |settings| wallet.id() == settings.wallet_id())
                .map_err(|_| Error::SettingsFromFile)?
        {
            // A copy: the device's own settings file keeps what it holds.
            let mut embedded = settings.clone();
            drop_refresh_token(&mut embedded);
            if let Ok(embedded) = serde_json::to_value(&embedded) {
                proprietary.insert(SETTINGS_KEY.to_string(), embedded);
            }
            wallet_alias = settings.alias;
        }

        if let Ok(config) = serde_json::to_value((*config).clone()) {
            proprietary.insert(CONFIG_KEY.to_string(), config);
        }

        let info = daemon.get_info().await?;
        if info.network != network {
            return Err(Error::ChainIdentity);
        }

        let _ = sender.send(Progress::Progress(20.0));

        let mut account = Account::new(descriptor);

        account.chain_tip = Some(ChainTip {
            block_height: info.block_height,
            block_hash: None,
        });
        account.proprietary = proprietary;
        account.name = Some(name.clone());
        account.timestamp = Some(info.timestamp as u64);
        account.change_index = Some(info.change_index);
        account.receive_index = Some(info.receive_index);
        for (fg, setting) in keys {
            account.keys.insert(fg, setting.to_backup());
        }

        const MAX_LABEL_BIP329: u32 = 100;

        let labels = {
            let mut buff = Vec::new();
            let mut start = 0;
            loop {
                let mut fetched = daemon.get_labels_bip329(start, 100).await?.into_vec();

                if fetched.len() < MAX_LABEL_BIP329 as usize {
                    buff.append(&mut fetched);
                    break;
                } else {
                    buff.append(&mut fetched);
                    start += MAX_LABEL_BIP329;
                }
            }
            bip329::Labels::new(buff)
        };

        let _ = sender.send(Progress::Progress(30.0));

        account.labels = Some(labels);
        account.transactions = get_transactions(&daemon)
            .await?
            .into_iter()
            .map(|tx| miniscript::bitcoin::consensus::encode::serialize_hex(&tx.tx))
            .collect();

        let _ = sender.send(Progress::Progress(40.0));

        account.psbts = daemon
            .list_spend_transactions(None)
            .await?
            .into_iter()
            .map(|tx| tx.psbt.to_string())
            .collect();

        let _ = sender.send(Progress::Progress(50.0));

        let statuses = [
            CoinStatus::Unconfirmed,
            CoinStatus::Confirmed,
            CoinStatus::Spending,
        ];
        account.coins = daemon
            .list_coins(&statuses, &[])
            .await?
            .coins
            .into_iter()
            .map(|c| (c.outpoint.clone().to_string(), Coin::from(c)))
            .collect();

        let _ = sender.send(Progress::Progress(60.0));

        Ok(Backup {
            name: Some(name),
            alias: wallet_alias,
            accounts: vec![account],
            network,
            chain: chain.is_blake2b().then_some(chain),
            proprietary: serde_json::Map::new(),
            date: Some(now().as_secs()),
            version: 0,
        })
    }

    fn account(&self) -> Result<&Account, Error> {
        if self.accounts.len() != 1 {
            Err(Error::NotSingleWallet)
        } else {
            Ok(self.accounts.first().expect("single account"))
        }
    }

    pub fn config(&self) -> Result<Option<Config>, Error> {
        let account = self.account()?;
        if let Some(config) = account.proprietary.get(CONFIG_KEY) {
            let config: Config = serde_json::from_value(config.clone()).map_err(|_| Error::Json)?;
            Ok(Some(config))
        } else {
            Ok(None)
        }
    }

    /// The settings this backup carries for its Vault, ready to be restored.
    ///
    /// `from_app` embeds the Vault's own [`WalletSettings`] entry; a backup
    /// that embedded a whole settings file is read as well. Either way the
    /// result never holds a Liana Connect refresh token, including when the
    /// file comes from a release that still wrote one.
    pub fn settings(&self) -> Result<Option<Settings>, Error> {
        let account = self.account()?;
        let Some(embedded) = account.proprietary.get(SETTINGS_KEY) else {
            return Ok(None);
        };
        // The entry is tried first: every field of `Settings` is optional, so
        // it would accept an entry too and come back with no wallet in it.
        let mut settings = match serde_json::from_value::<WalletSettings>(embedded.clone()) {
            Ok(wallet) => Settings {
                wallets: vec![wallet],
                ..Settings::default()
            },
            Err(_) => serde_json::from_value(embedded.clone()).map_err(|_| Error::Json)?,
        };
        settings.wallets.iter_mut().for_each(drop_refresh_token);
        Ok(Some(settings))
    }
}

/// A backup file is meant to be stored and copied freely, so it must not carry
/// a session credential. Only the legacy refresh token goes: the account email
/// and wallet id stay, as a restored retired Vault needs them to tell its user
/// where the wallet still lives ([`AuthConfig::retired_backend_notice`]).
///
/// [`AuthConfig::retired_backend_notice`]: crate::app::settings::AuthConfig::retired_backend_notice
fn drop_refresh_token(settings: &mut WalletSettings) {
    if let Some(auth) = settings.remote_backend_auth.as_mut() {
        auth.refresh_token = None;
    }
}

async fn get_transactions(
    daemon: &Arc<dyn Daemon + Sync + Send>,
) -> Result<Vec<HistoryTransaction>, Error> {
    let max = u32::MAX as u64;

    // look 2 hour forward
    // https://github.com/bitcoin/bitcoin/blob/62bd61de110b057cbfd6e31e4d0b727d93119c72/src/chain.h#L29
    let mut end = ((Utc::now() + Duration::hours(2)).timestamp()) as u32;

    // store txs in a map to avoid duplicates
    let mut map = HashMap::<Txid, HistoryTransaction>::new();
    let mut limit = max;

    loop {
        let history_txs = daemon.list_history_txs(0, end, limit).await?;
        // all txs have been fetched
        if history_txs.is_empty() {
            return Ok(Vec::new());
        }

        if history_txs.len() == limit as usize {
            let first = history_transaction_time(history_txs.first().expect("checked"))?;

            let last = history_transaction_time(history_txs.last().expect("checked"))?;

            // limit too low, all tx are in the same timestamp
            // we must increase limit and retry
            if first == last {
                limit += DEFAULT_LIMIT as u64;
                continue;
            } else {
                // add txs to map
                add_history_transactions(&mut map, history_txs);
                limit = max;
                end = first.min(last);
                continue;
            }
        } else
        /* history_txs.len() < limit */
        {
            // add txs to map
            add_history_transactions(&mut map, history_txs);
            break;
        }
    }
    let vec: Vec<_> = map.into_values().collect();
    Ok(vec)
}

fn history_transaction_time(tx: &HistoryTransaction) -> Result<u32, Error> {
    tx.time.ok_or(Error::TxTimeMissing)
}

fn add_history_transactions(
    map: &mut HashMap<Txid, HistoryTransaction>,
    history_txs: Vec<HistoryTransaction>,
) {
    for tx in history_txs {
        let txid = tx.txid;
        map.insert(txid, tx);
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Account {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub descriptor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receive_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub keys: BTreeMap<Fingerprint, Key>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<bip329::Labels>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transactions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub psbts: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub coins: BTreeMap<String, Coin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_tip: Option<ChainTip>,
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub proprietary: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct ChainTip {
    pub block_height: i32,
    pub block_hash: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Coin {
    amount: u64,
    outpoint: String,
    address: String,
    block_height: Option<i32>,
    account: u32,
    derivation_index: u32,
    is_coinbase: Option<bool>,
    is_from_self: Option<bool>,
}

impl From<ListCoinsEntry> for Coin {
    fn from(value: ListCoinsEntry) -> Self {
        Self {
            amount: value.amount.to_sat(),
            outpoint: value.outpoint.to_string(),
            address: value.address.to_string(),
            block_height: value.block_height,
            account: if value.is_change { 1 } else { 0 },
            derivation_index: value.derivation_index.into(),
            is_coinbase: if value.is_immature { Some(true) } else { None },
            is_from_self: Some(value.is_from_self),
        }
    }
}

impl Account {
    pub fn new(descriptor: String) -> Self {
        Self {
            name: None,
            descriptor,
            receive_index: None,
            change_index: None,
            timestamp: None,
            keys: BTreeMap::new(),
            labels: None,
            transactions: Vec::new(),
            psbts: Vec::new(),
            coins: BTreeMap::new(),
            proprietary: serde_json::Map::new(),
            chain_tip: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Key {
    pub key: Fingerprint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<KeyRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_type: Option<KeyType>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub proprietary: Value,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
pub enum KeyRole {
    /// Key to be used in normal spending condition
    Main,
    /// Key that will be used for recover in case loss of main key(s)
    Recovery,
    /// Key that wil inherit coins if main user disapear
    Inheritance,
    /// Key that will cosign a spend in order to enforce some policy
    Cosigning,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    /// Main user
    Internal,
    /// Heirs or friends
    External,
    /// Service the user pay for
    ThirdParty,
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn backup_chain_identity_is_explicit_and_encoding_checked() {
        for chain in [ChainId::BitcoinBlake2b, ChainId::BitcoinBlake2bTestnet4] {
            let mut backup: Backup = serde_json::from_value(serde_json::json!({
                "accounts": [], "network": chain.bitcoin_network()
            }))
            .unwrap();
            assert!(!backup.matches_chain(chain));
            assert!(backup.matches_chain(chain.bitcoin_network().into()));
            backup.chain = Some(chain);
            assert!(round_trip(&backup));
            assert!(backup.matches_chain(chain));
            assert!(!backup.matches_chain(chain.bitcoin_network().into()));
            backup.network = Network::Regtest;
            assert!(matches!(backup.chain_identity(), Err(Error::ChainIdentity)));
        }
        assert!(serde_json::from_value::<Backup>(serde_json::json!({
            "accounts": [], "network": "bitcoin", "chain": "unknown-fork"
        }))
        .is_err());
    }

    const LEGACY_DESCRIPTOR: &str = "wsh(or_d(pk([f5acc2fd]tpubD6NzVbkrYhZ4YgUx2ZLNt2rLYAMTdYysCRzKoLu2BeSHKvzqPaBDvf17GeBPnExUVPkuBpx4kniP964e2MxyzzazcXLptxLXModSVCVEV1T/<0;1>/*),and_v(v:pkh([8a64f2a9]tpubD6NzVbkrYhZ4WmzFjvQrp7sDa4ECUxTi9oby8K4FZkd3XCBtEdKwUiQyYJaxiJo5y42gyDWEczrFpozEjeLxMPxjf2WtkfcbpUdfvNnozWF/<0;1>/*),older(10))))#d72le4dr";
    const LEGACY_EMAIL: &str = "alex@example.test";
    const LEGACY_WALLET_ID: &str = "legacy-wallet";
    // Not a credential: a marker unique enough to search a whole file for.
    const LEGACY_REFRESH_TOKEN: &str = "fixture-legacy-refresh-9c1e7a";

    /// The settings entry of a Vault created on the retired Liana Connect
    /// backend, as an older release wrote it: with the session's refresh token.
    fn legacy_wallet_settings() -> serde_json::Value {
        serde_json::json!({
            "name": "Coincube-d72le4dr",
            "alias": "Family vault",
            "descriptor_checksum": "d72le4dr",
            "pinned_at": null,
            "remote_backend_auth": {
                "email": LEGACY_EMAIL,
                "wallet_id": LEGACY_WALLET_ID,
                "refresh_token": LEGACY_REFRESH_TOKEN,
            },
            "start_internal_bitcoind": null,
        })
    }

    /// Answers what `Backup::from_app` asks of a daemon, for an empty wallet.
    #[derive(Debug)]
    struct EmptyWalletDaemon;

    #[async_trait::async_trait]
    impl Daemon for EmptyWalletDaemon {
        fn backend(&self) -> crate::daemon::DaemonBackend {
            crate::daemon::DaemonBackend::EmbeddedCoincubed(None)
        }

        fn config(&self) -> Option<&coincubed::config::Config> {
            None
        }

        async fn is_alive(
            &self,
            _datadir: &CoincubeDirectory,
            _network: Network,
        ) -> Result<(), DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn stop(&self) -> Result<(), DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn get_info(&self) -> Result<crate::daemon::model::GetInfoResult, DaemonError> {
            use std::str::FromStr;

            Ok(crate::daemon::model::GetInfoResult {
                version: "test".into(),
                network: Network::Bitcoin,
                chain_id: Some(ChainId::Bitcoin),
                block_height: 100,
                sync: 1.0,
                descriptors: coincubed::commands::GetInfoDescriptors {
                    main: CoincubeDescriptor::from_str(LEGACY_DESCRIPTOR)
                        .unwrap()
                        .into(),
                },
                imported_wallet: None,
                rescan_progress: None,
                refused_reorg_depth: None,
                chain_divergence: false,
                timestamp: 1_720_000_000,
                last_poll_timestamp: None,
                history_sync: Default::default(),
                receive_index: 3,
                change_index: 1,
            })
        }

        async fn request_sync(&self) -> Result<(), DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn get_new_address(
            &self,
        ) -> Result<crate::daemon::model::GetAddressResult, DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn list_revealed_addresses(
            &self,
            _is_change: bool,
            _exclude_used: bool,
            _limit: usize,
            _start_index: Option<miniscript::bitcoin::bip32::ChildNumber>,
        ) -> Result<crate::daemon::model::ListRevealedAddressesResult, DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn update_deriv_indexes(
            &self,
            _receive: Option<u32>,
            _change: Option<u32>,
        ) -> Result<coincubed::commands::UpdateDerivIndexesResult, DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn list_coins(
            &self,
            _statuses: &[CoinStatus],
            _outpoints: &[miniscript::bitcoin::OutPoint],
        ) -> Result<crate::daemon::model::ListCoinsResult, DaemonError> {
            Ok(crate::daemon::model::ListCoinsResult { coins: Vec::new() })
        }

        async fn list_spend_txs(
            &self,
        ) -> Result<crate::daemon::model::ListSpendResult, DaemonError> {
            Ok(crate::daemon::model::ListSpendResult {
                spend_txs: Vec::new(),
            })
        }

        async fn create_spend_tx(
            &self,
            _coins_outpoints: &[miniscript::bitcoin::OutPoint],
            _destinations: &HashMap<
                miniscript::bitcoin::Address<miniscript::bitcoin::address::NetworkUnchecked>,
                u64,
            >,
            _feerate_vb: u64,
            _change_address: Option<
                miniscript::bitcoin::Address<miniscript::bitcoin::address::NetworkUnchecked>,
            >,
        ) -> Result<crate::daemon::model::CreateSpendResult, DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn rbf_psbt(
            &self,
            _txid: &Txid,
            _is_cancel: bool,
            _feerate_vb: Option<u64>,
        ) -> Result<crate::daemon::model::CreateSpendResult, DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn update_spend_tx(
            &self,
            _psbt: &miniscript::bitcoin::psbt::Psbt,
        ) -> Result<(), DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn delete_spend_tx(&self, _txid: &Txid) -> Result<(), DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn broadcast_spend_tx(&self, _txid: &Txid) -> Result<(), DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn start_rescan(&self, _t: u32) -> Result<(), DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn list_confirmed_txs(
            &self,
            _start: u32,
            _end: u32,
            _limit: u64,
        ) -> Result<crate::daemon::model::ListTransactionsResult, DaemonError> {
            Ok(crate::daemon::model::ListTransactionsResult {
                transactions: Vec::new(),
            })
        }

        async fn create_recovery(
            &self,
            _address: miniscript::bitcoin::Address<miniscript::bitcoin::address::NetworkUnchecked>,
            _coins_outpoints: &[miniscript::bitcoin::OutPoint],
            _feerate_vb: u64,
            _sequence: Option<u16>,
        ) -> Result<miniscript::bitcoin::psbt::Psbt, DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn list_txs(
            &self,
            _txid: &[Txid],
        ) -> Result<crate::daemon::model::ListTransactionsResult, DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn get_labels(
            &self,
            _labels: &std::collections::HashSet<coincubed::commands::LabelItem>,
        ) -> Result<HashMap<String, String>, DaemonError> {
            Ok(HashMap::new())
        }

        async fn update_labels(
            &self,
            _labels: &HashMap<coincubed::commands::LabelItem, Option<String>>,
        ) -> Result<(), DaemonError> {
            unreachable!("a backup does not ask this")
        }

        async fn get_labels_bip329(
            &self,
            _offset: u32,
            _limit: u32,
        ) -> Result<bip329::Labels, DaemonError> {
            Ok(bip329::Labels::new(Vec::new()))
        }
    }

    /// `load_application` builds the cache a Vault Cube opens with. It is
    /// tested here because this module has the daemon it needs. The cache
    /// must carry the Cube's Recovery Kit record, since Settings reads the
    /// kit badge from it.
    #[tokio::test]
    async fn loading_a_vault_cube_mirrors_its_recovery_kit_record_into_the_cache() {
        use crate::app::settings::{ConnectKitHolds, CubeSettings};
        use crate::loader::{load_application, LoadApplicationConfig};

        let load = |cube: CubeSettings| async move {
            let root = tempfile::tempdir().unwrap();
            let daemon: Arc<dyn Daemon + Sync + Send> = Arc::new(EmptyWalletDaemon);
            let wallet_settings: WalletSettings = serde_json::from_value(serde_json::json!({
                "name": "Coincube-d72le4dr",
                "alias": null,
                "descriptor_checksum": "d72le4dr",
                "pinned_at": null,
                "remote_backend_auth": null,
                "start_internal_bitcoind": null,
            }))
            .unwrap();
            let (_, cache, ..) = load_application(LoadApplicationConfig {
                wallet_settings,
                cube_settings: cube,
                info: daemon.get_info().await.unwrap(),
                daemon,
                datadir_path: CoincubeDirectory::new(root.path().to_path_buf()),
                network: Network::Bitcoin,
                internal_bitcoind: None,
                backup: None,
            })
            .await
            .expect("the Vault Cube loads");
            cache
        };

        let plain = CubeSettings::new("Fixture".into(), ChainId::Bitcoin);
        let cache = load(plain.clone()).await;
        assert_eq!(cache.recovery_kit_connect_holds, None);
        assert_eq!(cache.recovery_kit_file, None);
        assert!(!cache.created_with_recovery_kit);
        assert!(!cache.connect_registered && !cache.passkey_cube);

        let mut kitted = plain;
        kitted.recovery_kit_connect_holds = Some(ConnectKitHolds::Seed);
        kitted.connect_registered = true;
        kitted.record_recovery_kit_file(1_700_000_000, Some("file".into()));
        kitted.creation_recovery_kit = Some(
            crate::services::unlock::creation_gate::CreationRecoveryKit {
                at: 1_700_000_000,
                cube_id: 7,
                has_seed: true,
            },
        );
        let cache = load(kitted.clone()).await;
        assert_eq!(
            cache.recovery_kit_connect_holds,
            Some(ConnectKitHolds::Seed)
        );
        assert_eq!(cache.recovery_kit_file, kitted.recovery_kit_file);
        assert!(cache.created_with_recovery_kit && cache.connect_registered);
    }

    /// A backup exported from a device whose `settings.json` still holds a
    /// legacy Liana Connect refresh token, with that file's bytes before and
    /// after the export.
    struct LegacyExport {
        backup: Backup,
        settings_before: Vec<u8>,
        settings_after: Vec<u8>,
    }

    async fn export_legacy_vault() -> LegacyExport {
        use std::str::FromStr;

        let root = tempfile::tempdir().unwrap();
        let datadir = CoincubeDirectory::new(root.path().to_path_buf());
        let network_dir = datadir.network_directory(ChainId::Bitcoin);
        std::fs::create_dir_all(network_dir.path()).unwrap();
        let settings_path = network_dir
            .path()
            .join(crate::app::settings::SETTINGS_FILE_NAME);
        let settings_before = serde_json::to_vec_pretty(
            &serde_json::json!({ "wallets": [legacy_wallet_settings()] }),
        )
        .unwrap();
        std::fs::write(&settings_path, &settings_before).unwrap();

        let wallet = Arc::new(Wallet::new(
            CoincubeDescriptor::from_str(LEGACY_DESCRIPTOR).unwrap(),
        ));
        let (sender, _receiver) = tokio::sync::mpsc::unbounded_channel();
        let backup = Backup::from_app(
            datadir,
            Arc::new(Config::new(false)),
            wallet,
            Arc::new(EmptyWalletDaemon),
            &sender,
        )
        .await
        .expect("the legacy Vault's backup is built");

        LegacyExport {
            backup,
            settings_before,
            settings_after: std::fs::read(&settings_path).unwrap(),
        }
    }

    /// A backup file as a release that still embedded the refresh token wrote
    /// it. `settings` is the value stored under the account's settings key.
    fn older_backup_file(settings: serde_json::Value) -> String {
        serde_json::to_string_pretty(&serde_json::json!({
            "name": "Coincube-d72le4dr",
            "accounts": [{
                "name": "Coincube-d72le4dr",
                "descriptor": LEGACY_DESCRIPTOR,
                "timestamp": 1_720_000_000,
                "proprietary": { "settings": settings, "coincube_version": "1.0.0" },
            }],
            "network": "signet",
            "date": 1_720_000_000,
            "version": 0,
        }))
        .unwrap()
    }

    /// Runs the file through the installer's "import a backup" path.
    async fn import_backup_file(contents: &str) -> Backup {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("older-backup.json");
        std::fs::write(&path, contents).unwrap();
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        crate::export::from_backup(&sender, path)
            .await
            .expect("an older backup is still imported");
        drop(sender);
        while let Some(progress) = receiver.recv().await {
            if let Progress::WalletFromBackup((_, _, _, backup)) = progress {
                return backup;
            }
        }
        panic!("the import produced no wallet");
    }

    fn only_wallet(settings: &Settings) -> &WalletSettings {
        assert_eq!(settings.wallets.len(), 1, "one Vault is restored");
        &settings.wallets[0]
    }

    #[tokio::test]
    async fn a_backup_built_from_the_app_carries_no_refresh_token() {
        let export = export_legacy_vault().await;

        let embedded = export.backup.accounts[0]
            .proprietary
            .get(SETTINGS_KEY)
            .expect("the Vault's settings are embedded");
        assert_eq!(
            embedded["remote_backend_auth"]["refresh_token"],
            Value::Null
        );
        let settings = export.backup.settings().unwrap().unwrap();
        let auth = only_wallet(&settings).remote_backend_auth.as_ref().unwrap();
        assert_eq!(auth.refresh_token, None);

        // What `export::app_backup` writes to the file, and the compact form.
        for file in [
            serde_json::to_string_pretty(&export.backup).unwrap(),
            serde_json::to_string(&export.backup).unwrap(),
        ] {
            assert!(
                !file.contains(LEGACY_REFRESH_TOKEN),
                "the backup file must not carry the refresh token"
            );
        }
    }

    #[tokio::test]
    async fn a_restored_retired_vault_still_shows_its_open_in_liana_notice() {
        let export = export_legacy_vault().await;
        let file = serde_json::to_string_pretty(&export.backup).unwrap();

        let restored = import_backup_file(&file).await.settings().unwrap().unwrap();
        let auth = only_wallet(&restored)
            .remote_backend_auth
            .as_ref()
            .expect("a restored retired Vault is still known as one");

        assert_eq!(auth.email, LEGACY_EMAIL);
        assert_eq!(auth.wallet_id, LEGACY_WALLET_ID);
        let notice = auth.retired_backend_notice();
        assert!(
            notice.contains("open it in the Liana desktop app"),
            "{}",
            notice
        );
        assert!(notice.contains(LEGACY_EMAIL), "{}", notice);
    }

    #[tokio::test]
    async fn exporting_a_backup_leaves_the_live_settings_file_untouched() {
        let export = export_legacy_vault().await;

        assert_eq!(export.settings_after, export.settings_before);
        // The device keeps its token: only the copy in the backup loses it.
        assert!(String::from_utf8(export.settings_after)
            .unwrap()
            .contains(LEGACY_REFRESH_TOKEN));
    }

    #[tokio::test]
    async fn importing_an_older_backup_drops_its_refresh_token() {
        // Older releases embedded either the Vault's own settings entry or the
        // whole settings file.
        let shapes = [
            legacy_wallet_settings(),
            serde_json::json!({ "wallets": [legacy_wallet_settings()] }),
        ];
        for embedded in shapes {
            let file = older_backup_file(embedded);
            assert!(file.contains(LEGACY_REFRESH_TOKEN), "fixture has a token");

            let restored = import_backup_file(&file).await.settings().unwrap().unwrap();

            let auth = only_wallet(&restored).remote_backend_auth.as_ref().unwrap();
            assert_eq!(auth.refresh_token, None);
            assert_eq!(auth.email, LEGACY_EMAIL);
            assert_eq!(auth.wallet_id, LEGACY_WALLET_ID);

            // Write them as a restore would, and read the file that results.
            let root = tempfile::tempdir().unwrap();
            let network_dir = CoincubeDirectory::new(root.path().to_path_buf())
                .network_directory(Network::Signet);
            crate::app::settings::update_settings_file(&network_dir, |_| Some(restored))
                .await
                .unwrap();
            let written = std::fs::read_to_string(
                network_dir
                    .path()
                    .join(crate::app::settings::SETTINGS_FILE_NAME),
            )
            .unwrap();
            assert!(written.contains(LEGACY_EMAIL), "{}", written);
            assert!(
                !written.contains(LEGACY_REFRESH_TOKEN),
                "the restored settings file must not carry the refresh token"
            );
        }
    }

    fn round_trip(backup: &Backup) -> bool {
        let serialized = serde_json::to_string(backup).unwrap();
        let parsed: Backup = serde_json::from_str(&serialized).unwrap();
        *backup == parsed
    }

    #[test]
    fn backup_serde() {
        let mut backup = Backup {
            name: None,
            alias: None,
            accounts: Vec::new(),
            network: Network::Signet,
            chain: None,
            date: Some(0),
            proprietary: serde_json::Map::new(),
            version: 0,
        };
        let serialized = serde_json::to_string(&backup).unwrap();
        let expected = r#"{"accounts":[],"network":"signet","date":0,"version":0}"#;
        assert_eq!(expected, serialized);
        assert!(round_trip(&backup));

        backup.name = Some("Coincube".into());

        let serialized = serde_json::to_string(&backup).unwrap();
        let expected =
            r#"{"name":"Coincube","accounts":[],"network":"signet","date":0,"version":0}"#;
        assert_eq!(expected, serialized);
        assert!(round_trip(&backup));

        let descr_str = r#"wsh(or_d(pk([19608592/48'/1'/0'/2']tpubDEjf1AbrUjxnw8jg6Gi12CunPqnCobLP6Ktoy4Hd52pa65d6QRPg5CSkdFrqPDjJ8BAUuMEDVDRQVjtuWWksMqBeZCqyABFucN9ErQq8oVX/<0;1>/*),and_v(v:pkh([19608592/48'/1'/0'/2']tpubDEjf1AbrUjxnw8jg6Gi12CunPqnCobLP6Ktoy4Hd52pa65d6QRPg5CSkdFrqPDjJ8BAUuMEDVDRQVjtuWWksMqBeZCqyABFucN9ErQq8oVX/<2;3>/*),older(52596))))#x6u6lmej"#.to_string();

        let account = Account::new(descr_str);
        backup.accounts.push(account);

        let serialized = serde_json::to_string(&backup).unwrap();
        println!("{serialized}");
        let expected = r#"{"name":"Coincube","accounts":[{"descriptor":"wsh(or_d(pk([19608592/48'/1'/0'/2']tpubDEjf1AbrUjxnw8jg6Gi12CunPqnCobLP6Ktoy4Hd52pa65d6QRPg5CSkdFrqPDjJ8BAUuMEDVDRQVjtuWWksMqBeZCqyABFucN9ErQq8oVX/<0;1>/*),and_v(v:pkh([19608592/48'/1'/0'/2']tpubDEjf1AbrUjxnw8jg6Gi12CunPqnCobLP6Ktoy4Hd52pa65d6QRPg5CSkdFrqPDjJ8BAUuMEDVDRQVjtuWWksMqBeZCqyABFucN9ErQq8oVX/<2;3>/*),older(52596))))#x6u6lmej"}],"network":"signet","date":0,"version":0}"#;
        assert_eq!(expected, serialized);
        assert!(round_trip(&backup));

        // if there is no version, the default is 0
        let no_version = r#"{"name":"Coincube","accounts":[{"descriptor":"wsh(or_d(pk([19608592/48'/1'/0'/2']tpubDEjf1AbrUjxnw8jg6Gi12CunPqnCobLP6Ktoy4Hd52pa65d6QRPg5CSkdFrqPDjJ8BAUuMEDVDRQVjtuWWksMqBeZCqyABFucN9ErQq8oVX/<0;1>/*),and_v(v:pkh([19608592/48'/1'/0'/2']tpubDEjf1AbrUjxnw8jg6Gi12CunPqnCobLP6Ktoy4Hd52pa65d6QRPg5CSkdFrqPDjJ8BAUuMEDVDRQVjtuWWksMqBeZCqyABFucN9ErQq8oVX/<2;3>/*),older(52596))))#x6u6lmej"}],"network":"signet","date":0}"#;
        let parsed: Backup = serde_json::from_str(no_version).unwrap();
        assert_eq!(parsed.version, 0);

        // Network is mandatory for an account
        let no_network = r#"{"name":"Coincube","accounts":[{"descriptor":"wsh(or_d(pk([19608592/48'/1'/0'/2']tpubDEjf1AbrUjxnw8jg6Gi12CunPqnCobLP6Ktoy4Hd52pa65d6QRPg5CSkdFrqPDjJ8BAUuMEDVDRQVjtuWWksMqBeZCqyABFucN9ErQq8oVX/<0;1>/*),and_v(v:pkh([19608592/48'/1'/0'/2']tpubDEjf1AbrUjxnw8jg6Gi12CunPqnCobLP6Ktoy4Hd52pa65d6QRPg5CSkdFrqPDjJ8BAUuMEDVDRQVjtuWWksMqBeZCqyABFucN9ErQq8oVX/<2;3>/*),older(52596))))#x6u6lmej"}],"date":0,"version":0}"#;
        let parsed: Result<Backup, _> = serde_json::from_str(no_network);
        assert!(parsed.is_err());

        // But it's the only mandatory field,  w/ accounts array
        let minimal = r#"{"network":"signet","accounts":[]}"#;
        let _parsed: Backup = serde_json::from_str(minimal).unwrap();
    }
}
