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
            // Backups are freely copied. Keep the retired account identity for
            // its Liana notice, but never export its session credential.
            let mut backup_settings = settings.clone();
            if let Some(auth) = &mut backup_settings.remote_backend_auth {
                auth.refresh_token = None;
            }
            if let Ok(settings) = serde_json::to_value(&backup_settings) {
                proprietary.insert(SETTINGS_KEY.to_string(), settings);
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

    pub fn settings(&self) -> Result<Option<Settings>, Error> {
        let account = self.account()?;
        if let Some(settings) = account.proprietary.get(SETTINGS_KEY) {
            // from_app embeds one WalletSettings, not the outer settings file.
            // Retain support for the outer representation accepted previously.
            let mut settings: Settings = if settings.get("descriptor_checksum").is_some() {
                Settings {
                    wallets: vec![
                        serde_json::from_value(settings.clone()).map_err(|_| Error::Json)?
                    ],
                    ..Default::default()
                }
            } else {
                serde_json::from_value(settings.clone()).map_err(|_| Error::Json)?
            };
            // Older backups may contain a token. Never persist it on restore.
            for wallet in &mut settings.wallets {
                if let Some(auth) = &mut wallet.remote_backend_auth {
                    auth.refresh_token = None;
                }
            }
            Ok(Some(settings))
        } else {
            Ok(None)
        }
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

    const LEGACY_TOKEN: &str = "synthetic-legacy-refresh-token-cdsk-8";

    fn legacy_wallet_settings(wallet: &Wallet) -> WalletSettings {
        serde_json::from_value(serde_json::json!({
            "name": wallet.name,
            "alias": "Legacy Vault",
            "descriptor_checksum": wallet.descriptor_checksum,
            "remote_backend_auth": {
                "email": "legacy@example.com",
                "wallet_id": "legacy-wallet-id",
                "refresh_token": LEGACY_TOKEN
            }
        }))
        .unwrap()
    }

    fn legacy_wallet() -> Wallet {
        Wallet::new(
            "wsh(or_d(pk([19608592/48'/1'/0'/2']tpubDEjf1AbrUjxnw8jg6Gi12CunPqnCobLP6Ktoy4Hd52pa65d6QRPg5CSkdFrqPDjJ8BAUuMEDVDRQVjtuWWksMqBeZCqyABFucN9ErQq8oVX/<0;1>/*),and_v(v:pkh([19608592/48'/1'/0'/2']tpubDEjf1AbrUjxnw8jg6Gi12CunPqnCobLP6Ktoy4Hd52pa65d6QRPg5CSkdFrqPDjJ8BAUuMEDVDRQVjtuWWksMqBeZCqyABFucN9ErQq8oVX/<2;3>/*),older(52596))))#x6u6lmej"
                .parse::<CoincubeDescriptor>()
                .unwrap(),
        )
        .with_chain(Network::Signet)
    }

    fn assert_retired_notice(settings: &WalletSettings) {
        let auth = settings.remote_backend_auth.as_ref().unwrap();
        assert_eq!(auth.email, "legacy@example.com");
        assert_eq!(auth.wallet_id, "legacy-wallet-id");
        let notice = auth.retired_backend_notice();
        assert!(notice.contains("Liana desktop app"));
        assert!(notice.contains("sign in as legacy@example.com"));
        assert!(auth.refresh_token.is_none());
    }

    #[tokio::test]
    async fn from_app_omits_legacy_refresh_token_without_changing_live_settings() {
        let root = tempfile::tempdir().unwrap();
        let datadir = CoincubeDirectory::new(root.path().to_path_buf());
        let network_dir = datadir.network_directory(Network::Signet);
        network_dir.init().unwrap();
        let wallet = legacy_wallet();
        let live_settings = Settings {
            wallets: vec![legacy_wallet_settings(&wallet)],
            ..Default::default()
        };
        let settings_path = network_dir.path().join("settings.json");
        let original = serde_json::to_vec_pretty(&live_settings).unwrap();
        std::fs::write(&settings_path, &original).unwrap();

        // Only the daemon boundary is faked; export reads the real settings file.
        let daemon = crate::utils::mock::Daemon::new(vec![])
            .with_standing_response(
                "getinfo",
                serde_json::json!({
                    "version": "", "network": "signet", "block_height": 0,
                    "sync": 1.0, "descriptors": {"main": wallet.inheritance_descriptor().unwrap()},
                    "receive_index": 0, "change_index": 0, "timestamp": 0
                }),
            )
            .with_standing_response("getlabelsbip329", serde_json::json!({"labels": []}))
            .with_standing_response("listconfirmed", serde_json::json!({"transactions": []}))
            .with_standing_response("listspendtxs", serde_json::json!({"spend_txs": []}))
            .with_standing_response("listcoins", serde_json::json!({"coins": []}));
        let (sender, _receiver) = tokio::sync::mpsc::unbounded_channel();
        let backup = Backup::from_app(
            datadir,
            Arc::new(Config::new(false)),
            Arc::new(wallet),
            Arc::new(crate::daemon::client::Coincubed::new(daemon.run())),
            &sender,
        )
        .await
        .unwrap();

        assert_eq!(std::fs::read(&settings_path).unwrap(), original);
        let live = Settings::from_file(&network_dir).unwrap();
        assert_eq!(
            live.wallets[0]
                .remote_backend_auth
                .as_ref()
                .unwrap()
                .refresh_token
                .as_deref(),
            Some(LEGACY_TOKEN)
        );
        let embedded: WalletSettings =
            serde_json::from_value(backup.accounts[0].proprietary[SETTINGS_KEY].clone()).unwrap();
        assert_retired_notice(&embedded);
        let serialized = serde_json::to_string_pretty(&backup).unwrap();
        assert!(!serialized.contains(LEGACY_TOKEN));
        let restored: Backup = serde_json::from_str(&serialized).unwrap();
        assert_retired_notice(&restored.settings().unwrap().unwrap().wallets[0]);
    }

    #[tokio::test]
    async fn older_backup_settings_restore_without_legacy_refresh_token() {
        let wallet = legacy_wallet();
        // Accept both the per-wallet export and the outer Settings representation.
        for payload in [
            serde_json::to_value(Settings {
                wallets: vec![legacy_wallet_settings(&wallet)],
                ..Default::default()
            })
            .unwrap(),
            serde_json::to_value(legacy_wallet_settings(&wallet)).unwrap(),
        ] {
            let mut backup = Backup::from_descriptor(
                wallet.inheritance_descriptor().unwrap().clone(),
                Network::Signet,
            );
            backup.accounts[0]
                .proprietary
                .insert(SETTINGS_KEY.into(), payload);
            let old_file = serde_json::to_string(&backup).unwrap();
            assert!(old_file.contains(LEGACY_TOKEN));
            let imported: Backup = serde_json::from_str(&old_file).unwrap();
            let settings = imported.settings().unwrap().unwrap();
            assert_eq!(settings.wallets.len(), 1);
            assert_retired_notice(&settings.wallets[0]);

            let root = tempfile::tempdir().unwrap();
            let network_dir = CoincubeDirectory::new(root.path().to_path_buf())
                .network_directory(Network::Signet);
            network_dir.init().unwrap();
            crate::app::settings::update_settings_file(&network_dir, |_| Some(settings))
                .await
                .unwrap();
            let restored = Settings::from_file(&network_dir).unwrap();
            assert_retired_notice(&restored.wallets[0]);
            assert!(
                !std::fs::read_to_string(network_dir.path().join("settings.json"))
                    .unwrap()
                    .contains(LEGACY_TOKEN)
            );
        }
    }

    #[test]
    fn backup_settings_preserve_local_wallets_and_optional_metadata() {
        let wallet = legacy_wallet();
        let mut backup = Backup::from_descriptor(
            wallet.inheritance_descriptor().unwrap().clone(),
            Network::Signet,
        );
        assert!(backup.settings().unwrap().is_none());
        let mut settings = legacy_wallet_settings(&wallet);
        settings.remote_backend_auth = None;
        backup.accounts[0].proprietary.insert(
            SETTINGS_KEY.into(),
            serde_json::to_value(&settings).unwrap(),
        );
        let restored = backup.settings().unwrap().unwrap();
        assert_eq!(restored.wallets.len(), 1);
        assert_eq!(restored.wallets[0].alias.as_deref(), Some("Legacy Vault"));
        assert!(restored.wallets[0].remote_backend_auth.is_none());

        backup.accounts[0]
            .proprietary
            .insert(SETTINGS_KEY.into(), serde_json::json!(false));
        assert!(matches!(backup.settings(), Err(Error::Json)));
    }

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
