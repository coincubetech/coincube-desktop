//! Public-key and script exposure ledger (CDSK-51).
//!
//! A script's public keys are disclosed on chain when one of its coins is spent (the witness
//! carries them), and a Taproot output's key is disclosed as soon as the output exists. Once
//! disclosed, a key stays disclosed: a replaced (RBF) or abandoned spend may still have been
//! relayed, a reorged-out spend was still published, and a later deposit to the same script is
//! as exposed as the first one. This module turns those events into rows of an append-only
//! ledger (`exposed_scripts` and `exposed_pubkeys` in the SQLite database) and computes the
//! wallet's exposure status from it.
//!
//! The status is fail-closed: unless the ledger was fully backfilled and the wallet's chain
//! history is known to be complete, it is [`ExposureStatus::IncompleteHistory`], never a clean
//! "nothing exposed".

use crate::database::{Coin, DatabaseConnection, ExposureSnapshot};

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use miniscript::{
    bitcoin::{self, bip32, secp256k1, ScriptBuf},
    descriptor::DescriptorPublicKey,
    Descriptor, ForEachKey,
};
use serde::{Deserialize, Serialize};

/// What disclosed a script's public keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureSource {
    /// Recorded by `broadcast_spend` just before handing a spend of it to the network.
    Broadcast,
    /// The poller saw an unconfirmed spend of it.
    MempoolSpend,
    /// The poller saw a confirmed spend of it.
    ConfirmedSpend,
    /// Backfilled by the database migration from a coin already recorded as spent.
    BackfillSpent,
    /// A Taproot output: its output key is on chain while the coin is at rest.
    TaprootAtRest,
    /// Not disclosed itself, but it shares a public key with a script that was.
    SharedPubkey,
}

impl ExposureSource {
    pub const ALL: [ExposureSource; 6] = [
        Self::Broadcast,
        Self::MempoolSpend,
        Self::ConfirmedSpend,
        Self::BackfillSpent,
        Self::TaprootAtRest,
        Self::SharedPubkey,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Broadcast => "broadcast",
            Self::MempoolSpend => "mempool_spend",
            Self::ConfirmedSpend => "confirmed_spend",
            Self::BackfillSpent => "backfill_spent",
            Self::TaprootAtRest => "taproot_at_rest",
            Self::SharedPubkey => "shared_pubkey",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|source| source.as_str() == s)
    }
}

/// An exposure to record: one wallet script and the public keys disclosed with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptExposure {
    pub script_pubkey: ScriptBuf,
    pub derivation_index: bip32::ChildNumber,
    pub is_change: bool,
    /// The transaction that first disclosed it.
    pub first_exposed_txid: bitcoin::Txid,
    pub source: ExposureSource,
    /// The x-only serialisation of every public key this exposure disclosed. Empty for a
    /// Taproot output at rest, which discloses only its (unique) output key.
    pub pubkeys: Vec<[u8; 32]>,
}

/// A row of the `exposed_scripts` ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposedScript {
    pub script_pubkey: ScriptBuf,
    pub derivation_index: bip32::ChildNumber,
    pub is_change: bool,
    pub first_exposed_txid: bitcoin::Txid,
    pub source: ExposureSource,
    pub exposed_at: u32,
}

/// The scan-completeness record of the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExposureScan {
    /// When the ledger started being kept (migration or wallet creation time).
    pub ledger_started_at: u32,
    /// Whether the migration could backfill every coin the database already held.
    pub backfill_complete: bool,
    /// How many coins the backfill could not resolve to a script.
    pub backfill_unresolved: u32,
}

/// A script holding coins at risk, as reported by [`ExposureStatus::Exposed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposedScriptInfo {
    pub script_pubkey: ScriptBuf,
    pub derivation_index: u32,
    pub is_change: bool,
    pub exposure_source: ExposureSource,
    /// The transaction that first disclosed this script's keys, if one is recorded for it.
    pub first_exposed_txid: Option<bitcoin::Txid>,
    pub amount_sat: u64,
    pub coin_count: u64,
}

/// The wallet's public-key exposure, as computed from the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ExposureStatus {
    /// History is complete and no coin that is not yet confirmed spent sits on an exposed script.
    Clean,
    /// Coins (not yet confirmed spent) sit on scripts whose public keys are disclosed.
    Exposed {
        amount_sat: u64,
        coin_count: u64,
        scripts: Vec<ExposedScriptInfo>,
    },
    /// The wallet's history is not known to be complete, so no amount can be vouched for.
    IncompleteHistory,
}

/// A wallet script derived from the descriptor, with its public keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedScript {
    pub script_pubkey: ScriptBuf,
    pub pubkeys: BTreeSet<[u8; 32]>,
}

impl DerivedScript {
    pub fn is_taproot(&self) -> bool {
        self.script_pubkey.is_p2tr()
    }
}

/// Derive the script and every public key of `branch` at `index`.
pub fn derive_script(
    branch: &Descriptor<DescriptorPublicKey>,
    index: bip32::ChildNumber,
    secp: &secp256k1::Secp256k1<secp256k1::VerifyOnly>,
) -> Result<DerivedScript, String> {
    if index.is_hardened() {
        return Err(format!("hardened derivation index {}", index));
    }
    let definite = branch
        .at_derivation_index(index.into())
        .map_err(|e| format!("deriving the script at index {}: {}", index, e))?;
    let mut pubkeys = BTreeSet::new();
    let mut error = None;
    definite.for_each_key(|key| match key.derive_public_key(secp) {
        Ok(pk) => {
            pubkeys.insert(pk.inner.x_only_public_key().0.serialize());
            true
        }
        Err(e) => {
            error = Some(format!("deriving a public key at index {}: {}", index, e));
            false
        }
    });
    if let Some(error) = error {
        return Err(error);
    }
    Ok(DerivedScript {
        script_pubkey: definite.script_pubkey(),
        pubkeys,
    })
}

/// Derive the wallet script of `coin` from `descs` (`[receive, change]`).
pub fn derive_coin_script(
    descs: &[Descriptor<DescriptorPublicKey>],
    derivation_index: bip32::ChildNumber,
    is_change: bool,
    secp: &secp256k1::Secp256k1<secp256k1::VerifyOnly>,
) -> Result<DerivedScript, String> {
    let branch = descs
        .get(usize::from(is_change))
        .ok_or_else(|| "missing descriptor branch".to_string())?;
    derive_script(branch, derivation_index, secp)
}

/// The exposure a spend of `coin` by `txid` causes: the script and all of its keys.
pub fn spend_exposure(
    descs: &[Descriptor<DescriptorPublicKey>],
    coin: &Coin,
    txid: bitcoin::Txid,
    source: ExposureSource,
    secp: &secp256k1::Secp256k1<secp256k1::VerifyOnly>,
) -> Result<ScriptExposure, String> {
    let derived = derive_coin_script(descs, coin.derivation_index, coin.is_change, secp)?;
    Ok(ScriptExposure {
        script_pubkey: derived.script_pubkey,
        derivation_index: coin.derivation_index,
        is_change: coin.is_change,
        first_exposed_txid: txid,
        source,
        pubkeys: derived.pubkeys.into_iter().collect(),
    })
}

/// The exposure of a Taproot coin at rest, or `None` for any other script type. Only the
/// output key is disclosed, so no shared key is recorded.
pub fn taproot_at_rest_exposure(
    descs: &[Descriptor<DescriptorPublicKey>],
    coin: &Coin,
    secp: &secp256k1::Secp256k1<secp256k1::VerifyOnly>,
) -> Result<Option<ScriptExposure>, String> {
    let derived = derive_coin_script(descs, coin.derivation_index, coin.is_change, secp)?;
    if !derived.is_taproot() {
        return Ok(None);
    }
    Ok(Some(ScriptExposure {
        script_pubkey: derived.script_pubkey,
        derivation_index: coin.derivation_index,
        is_change: coin.is_change,
        first_exposed_txid: coin.outpoint.txid,
        source: ExposureSource::TaprootAtRest,
        pubkeys: Vec::new(),
    }))
}

/// Record `exposures` and mark every known script sharing one of the now disclosed public
/// keys as exposed too.
///
/// `extra_coins` are coins the database does not hold yet (a poll's new deposits) that must be
/// checked against the disclosed keys as well. Exposures of scripts already in the ledger are
/// dropped up front, so re-reporting an unconfirmed spend on every poll writes nothing.
pub fn record_exposures(
    db_conn: &mut Box<dyn DatabaseConnection>,
    descs: &[Descriptor<DescriptorPublicKey>],
    exposures: Vec<ScriptExposure>,
    extra_coins: &[Coin],
    secp: &secp256k1::Secp256k1<secp256k1::VerifyOnly>,
) -> Result<(), String> {
    let known_scripts: HashSet<ScriptBuf> = db_conn
        .exposed_scripts()?
        .into_iter()
        .map(|row| row.script_pubkey)
        .collect();
    let mut known_pubkeys = db_conn.exposed_pubkeys()?;
    let new: Vec<ScriptExposure> = exposures
        .into_iter()
        .filter(|exposure| {
            !known_scripts.contains(&exposure.script_pubkey)
                || exposure
                    .pubkeys
                    .iter()
                    .any(|pk| !known_pubkeys.contains_key(pk))
        })
        .collect();
    let discloses_new_keys = new.iter().any(|exposure| {
        exposure
            .pubkeys
            .iter()
            .any(|pk| !known_pubkeys.contains_key(pk))
    });
    // Fold newly disclosed keys in memory before writing anything so direct
    // disclosures and overlapping sibling-script rows commit atomically in
    // one database transaction. A write failure therefore leaves no partial
    // key rows that would prevent propagation on retry (Inline #13 / Arch #3).
    for exposure in &new {
        for pk in &exposure.pubkeys {
            known_pubkeys
                .entry(*pk)
                .or_insert(exposure.first_exposed_txid);
        }
    }
    let mut to_write = new;
    if !known_pubkeys.is_empty() {
        // Overlap propagation. A newly disclosed key can be in any script we know; otherwise only
        // the new deposits need checking against the keys disclosed before.
        let mut candidates: Vec<Coin> = extra_coins.to_vec();
        if discloses_new_keys {
            candidates.extend(db_conn.coins(&[], &[]).into_values());
        }
        if !candidates.is_empty() {
            let mut ledgered: HashSet<ScriptBuf> = known_scripts;
            ledgered.extend(
                to_write
                    .iter()
                    .map(|exposure| exposure.script_pubkey.clone()),
            );
            let mut seen = HashSet::new();
            let mut shared = Vec::new();
            for coin in candidates {
                if !seen.insert((coin.derivation_index, coin.is_change)) {
                    continue;
                }
                // A coin the descriptor cannot derive (for example a hardened index) is not one of the
                // wallet's scripts, so it cannot share their keys as far as we can tell. Skipping it keeps
                // one bad coin from refusing every broadcast and stopping the poller; the status stays
                // fail-closed because `exposure_status` refuses to compute while such a coin is unspent.
                let derived =
                    match derive_coin_script(descs, coin.derivation_index, coin.is_change, secp) {
                        Ok(derived) => derived,
                        Err(e) => {
                            log::warn!(
                                "Skipping coin {} in the shared public-key check: {}",
                                coin.outpoint,
                                e
                            );
                            continue;
                        }
                    };
                if ledgered.contains(&derived.script_pubkey) {
                    continue;
                }
                if let Some(txid) = derived
                    .pubkeys
                    .iter()
                    .find_map(|pk| known_pubkeys.get(pk).copied())
                {
                    ledgered.insert(derived.script_pubkey.clone());
                    shared.push(ScriptExposure {
                        script_pubkey: derived.script_pubkey,
                        derivation_index: coin.derivation_index,
                        is_change: coin.is_change,
                        first_exposed_txid: txid,
                        source: ExposureSource::SharedPubkey,
                        // Recorded already in `to_write` or the ledger; repeating them adds nothing.
                        pubkeys: Vec::new(),
                    });
                }
            }
            to_write.extend(shared);
        }
    }
    if !to_write.is_empty() {
        db_conn.record_exposures(&to_write)?;
    }
    Ok(())
}

fn incomplete_history_reason_from_snapshot(snapshot: &ExposureSnapshot) -> Option<String> {
    match snapshot.scan {
        None => return Some("the exposure ledger is not available".into()),
        Some(scan) if !scan.backfill_complete => {
            return Some(format!(
                "the exposure backfill could not resolve {} coin(s)",
                scan.backfill_unresolved
            ))
        }
        Some(_) => {}
    }
    if snapshot.rescan_timestamp.is_some() {
        return Some("a rescan of the wallet's history is pending".into());
    }
    if snapshot.last_poll_timestamp.is_none() {
        return Some("the wallet has not completed a sync yet".into());
    }
    if let Some(history) = &snapshot.imported_history {
        if !history.history_complete {
            return Some("the imported wallet's historical scan is incomplete".into());
        }
    }
    None
}

/// Why the history behind the ledger is not known to be complete, if it is not.
pub fn incomplete_history_reason(db_conn: &mut Box<dyn DatabaseConnection>) -> Option<String> {
    match db_conn.exposure_snapshot() {
        Ok(snapshot) => incomplete_history_reason_from_snapshot(&snapshot),
        Err(e) => Some(format!("reading the exposure ledger failed: {}", e)),
    }
}

/// Compute the wallet's exposure status from the ledger.
///
/// A coin counts as exposed while it is not confirmed spent and its script is in the ledger,
/// is a Taproot output, or shares a public key with a disclosed one. Never [`ExposureStatus::Clean`]
/// (and so never "0 BTC exposed") while [`incomplete_history_reason`] reports a gap.
pub fn exposure_status(
    db_conn: &mut Box<dyn DatabaseConnection>,
    descs: &[Descriptor<DescriptorPublicKey>],
    secp: &secp256k1::Secp256k1<secp256k1::VerifyOnly>,
) -> Result<ExposureStatus, String> {
    let snapshot = db_conn.exposure_snapshot()?;
    if let Some(reason) = incomplete_history_reason_from_snapshot(&snapshot) {
        log::debug!("Exposure status unavailable: {}", reason);
        return Ok(ExposureStatus::IncompleteHistory);
    }
    let rows: HashMap<ScriptBuf, ExposedScript> = snapshot
        .exposed_scripts
        .into_iter()
        .map(|row| (row.script_pubkey.clone(), row))
        .collect();
    let pubkeys = snapshot.exposed_pubkeys;

    let mut amount_sat: u64 = 0;
    let mut coin_count: u64 = 0;
    let mut scripts: BTreeMap<(bool, u32, ScriptBuf), ExposedScriptInfo> = BTreeMap::new();
    let mut coins: Vec<Coin> = snapshot
        .coins
        .into_values()
        .filter(|coin| coin.spend_block.is_none())
        .collect();
    coins.sort_by_key(|coin| coin.outpoint);
    let mut derived_cache: HashMap<(bip32::ChildNumber, bool), DerivedScript> = HashMap::new();
    for coin in coins {
        let key = (coin.derivation_index, coin.is_change);
        let derived = match derived_cache.get(&key) {
            Some(derived) => derived.clone(),
            None => {
                let derived =
                    derive_coin_script(descs, coin.derivation_index, coin.is_change, secp)?;
                derived_cache.insert(key, derived.clone());
                derived
            }
        };
        let (source, txid) = if let Some(row) = rows.get(&derived.script_pubkey) {
            (row.source, Some(row.first_exposed_txid))
        } else if derived.is_taproot() {
            (ExposureSource::TaprootAtRest, Some(coin.outpoint.txid))
        } else if let Some(txid) = derived.pubkeys.iter().find_map(|pk| pubkeys.get(pk)) {
            (ExposureSource::SharedPubkey, Some(*txid))
        } else {
            continue;
        };
        let amount = coin.amount.to_sat();
        amount_sat = amount_sat.saturating_add(amount);
        coin_count += 1;
        let info = scripts
            .entry((
                coin.is_change,
                u32::from(coin.derivation_index),
                derived.script_pubkey.clone(),
            ))
            .or_insert_with(|| ExposedScriptInfo {
                script_pubkey: derived.script_pubkey.clone(),
                derivation_index: coin.derivation_index.into(),
                is_change: coin.is_change,
                exposure_source: source,
                first_exposed_txid: txid,
                amount_sat: 0,
                coin_count: 0,
            });
        info.amount_sat = info.amount_sat.saturating_add(amount);
        info.coin_count += 1;
    }
    if coin_count == 0 {
        return Ok(ExposureStatus::Clean);
    }
    Ok(ExposureStatus::Exposed {
        amount_sat,
        coin_count,
        scripts: scripts.into_values().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bitcoin::BlockChainTip,
        database::{
            sqlite::{FreshDbOptions, SqliteDb},
            BlockInfo, DatabaseInterface,
        },
        testutils::tmp_dir,
    };
    use coincube_core::{chain::ChainId, descriptors::CoincubeDescriptor};
    use miniscript::bitcoin::{
        absolute, hashes::Hash, psbt::Psbt, transaction, Amount, OutPoint, Sequence, Transaction,
        TxIn, TxOut, Txid, Witness,
    };
    use std::{fs, path, str::FromStr};

    const VAULT: &str = "wsh(andor(pk([aabbccdd]tpubDEN9WSToTyy9ZQfaYqSKfmVqmq1VVLNtYfj3Vkqh67et57eJ5sTKZQBkHqSwPUsoSskJeaYnPttHe2VrkCsKA27kUaN9SDc5zhqeLzKa1rr/<0;1>/*),older(10000),pk([aabbccdd]tpubD8LYfn6njiA2inCoxwM7EuN3cuLVcaHAwLYeups13dpevd3nHLRdK9NdQksWXrhLQVxcUZRpnp5CkJ1FhE61WRAsHxDNAkvGkoQkAeWDYjV/<0;1>/*)))#dw4ulnrs";

    const RANGED: &str = "[aabbccdd]xpub68JJTXc1MWK8KLW4HGLXZBJknja7kDUJuFHnM424LbziEXsfkh1WQCiEjjHw4zLqSUm4rvhgyGkkuRowE9tCJSgt3TQB5J3SKAbZ2SdcKST";
    /// One fixed (non-ranged) key, in every script of both branches.
    const SHARED: &str = "[aabbccdd]xpub68JJTXc1MWK8PEQozKsRatrUHXKFNkD1Cb1BuQU9Xr5moCv87anqGyXLyUd4KpnDyZgo3gz4aN1r3NiaoweFW8UutBsBbgKHzaD5HkTkifK/7";

    /// A wallet over a SQLite database on a temp file, deriving its scripts
    /// from `descs`.
    struct Wallet {
        dir: path::PathBuf,
        db_path: path::PathBuf,
        db: SqliteDb,
        descs: [Descriptor<DescriptorPublicKey>; 2],
        secp: secp256k1::Secp256k1<secp256k1::VerifyOnly>,
    }

    fn vault_branches() -> [Descriptor<DescriptorPublicKey>; 2] {
        let vault = CoincubeDescriptor::from_str(VAULT).unwrap();
        [
            vault
                .receive_descriptor()
                .as_descriptor_public_key()
                .clone(),
            vault.change_descriptor().as_descriptor_public_key().clone(),
        ]
    }

    fn shared_key_branches() -> [Descriptor<DescriptorPublicKey>; 2] {
        [0, 1].map(|branch| {
            Descriptor::from_str(&format!("wsh(multi(1,{}/{}/*,{}))", RANGED, branch, SHARED))
                .unwrap()
        })
    }

    fn wallet(descs: [Descriptor<DescriptorPublicKey>; 2]) -> Wallet {
        let dir = tmp_dir();
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("coincubed.sqlite3");
        let secp = secp256k1::Secp256k1::verification_only();
        let db = SqliteDb::new(
            db_path.clone(),
            Some(FreshDbOptions::new(
                ChainId::Bitcoin,
                CoincubeDescriptor::from_str(VAULT).unwrap(),
            )),
            &secp,
        )
        .unwrap();
        let w = Wallet {
            dir,
            db_path,
            db,
            descs,
            secp,
        };
        w.conn().set_last_poll(1_700_000_000);
        w
    }

    fn paying(script: ScriptBuf, sats: u64, seed: u8) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([seed; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: script,
            }],
        }
    }

    impl Wallet {
        fn conn(&self) -> Box<dyn DatabaseConnection> {
            DatabaseInterface::connection(&self.db)
        }

        fn script(&self, index: u32, is_change: bool) -> DerivedScript {
            derive_coin_script(&self.descs, index.into(), is_change, &self.secp).unwrap()
        }

        /// A confirmed deposit to the script at `index`.
        fn deposit(&self, index: u32, is_change: bool, sats: u64, seed: u8) -> Coin {
            let tx = paying(self.script(index, is_change).script_pubkey, sats, seed);
            let coin = Coin {
                outpoint: OutPoint::new(tx.compute_txid(), 0),
                is_immature: false,
                block_info: Some(BlockInfo {
                    height: 50,
                    time: 1_690_000_000,
                }),
                amount: Amount::from_sat(sats),
                derivation_index: index.into(),
                is_change,
                spend_txid: None,
                spend_block: None,
                is_from_self: false,
            };
            let mut conn = self.conn();
            conn.new_txs(std::slice::from_ref(&tx));
            conn.new_unspent_coins(&[coin]);
            coin
        }

        /// A stored transaction spending `coins`.
        fn spending(&self, coins: &[Coin], seed: u8) -> Transaction {
            let mut tx = paying(ScriptBuf::new_op_return([seed]), 1_000, seed);
            tx.input = coins
                .iter()
                .map(|coin| TxIn {
                    previous_output: coin.outpoint,
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    ..TxIn::default()
                })
                .collect();
            self.conn().new_txs(std::slice::from_ref(&tx));
            tx
        }

        /// What the poller or `broadcast_spend` records for `tx` spending `coins`.
        fn disclose(&self, coins: &[Coin], tx: &Transaction, source: ExposureSource) {
            let exposures = coins
                .iter()
                .map(|coin| {
                    spend_exposure(&self.descs, coin, tx.compute_txid(), source, &self.secp)
                })
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            record_exposures(&mut self.conn(), &self.descs, exposures, &[], &self.secp).unwrap();
        }

        fn rows(&self) -> Vec<ExposedScript> {
            self.conn().exposed_scripts().unwrap()
        }

        fn status(&self) -> ExposureStatus {
            exposure_status(&mut self.conn(), &self.descs, &self.secp).unwrap()
        }

        fn done(self) {
            fs::remove_dir_all(self.dir).unwrap();
        }
    }

    fn exposed_amount(status: &ExposureStatus) -> Option<(u64, u64)> {
        match status {
            ExposureStatus::Exposed {
                amount_sat,
                coin_count,
                ..
            } => Some((*amount_sat, *coin_count)),
            _ => None,
        }
    }

    #[test]
    fn overlapping_pubkey_exposure() {
        let w = wallet(shared_key_branches());
        // Two scripts with nothing in common but the shared key.
        assert_ne!(
            w.script(0, false).script_pubkey,
            w.script(3, true).script_pubkey
        );
        let shared: BTreeSet<_> = w
            .script(0, false)
            .pubkeys
            .intersection(&w.script(3, true).pubkeys)
            .copied()
            .collect();
        assert_eq!(shared.len(), 1);

        let spent = w.deposit(0, false, 10_000, 1);
        let overlapping = w.deposit(3, true, 20_000, 2);
        let tx = w.spending(&[spent], 3);
        w.disclose(&[spent], &tx, ExposureSource::MempoolSpend);

        // Disclosing the first script marks the overlapping one exposed, durably.
        let rows = w.rows();
        assert_eq!(rows.len(), 2, "{:?}", rows);
        let marked = rows
            .iter()
            .find(|row| row.script_pubkey == w.script(3, true).script_pubkey)
            .expect("the overlapping script is in the ledger");
        assert_eq!(marked.source, ExposureSource::SharedPubkey);
        assert_eq!(marked.first_exposed_txid, tx.compute_txid());
        assert_eq!(marked.derivation_index, bip32::ChildNumber::from(3));
        assert!(marked.is_change);
        let pubkeys = w.conn().exposed_pubkeys().unwrap();
        assert!(shared.iter().all(|pk| pubkeys.contains_key(pk)));

        // The untouched coin on the overlapping script is at risk.
        let mut conn = w.conn();
        conn.spend_coins(&[(spent.outpoint, tx.compute_txid())]);
        conn.confirm_spend(&[(spent.outpoint, tx.compute_txid(), 60, 1_700_000_000)]);
        assert_eq!(exposed_amount(&w.status()), Some((20_000, 1)));
        match w.status() {
            ExposureStatus::Exposed { scripts, .. } => {
                assert_eq!(scripts.len(), 1);
                assert_eq!(scripts[0].exposure_source, ExposureSource::SharedPubkey);
                assert_eq!(scripts[0].coin_count, 1);
                assert_eq!(overlapping.amount.to_sat(), scripts[0].amount_sat);
            }
            other => panic!("{:?}", other),
        }

        // A later deposit to another script sharing the key: recorded when the
        // poller sees it, and exposed in the status even before that.
        let late = w.deposit(9, false, 30_000, 4);
        assert_eq!(exposed_amount(&w.status()), Some((50_000, 2)));
        record_exposures(&mut w.conn(), &w.descs, Vec::new(), &[late], &w.secp).unwrap();
        let rows = w.rows();
        assert_eq!(rows.len(), 3);
        assert!(rows
            .iter()
            .any(|row| row.script_pubkey == w.script(9, false).script_pubkey
                && row.source == ExposureSource::SharedPubkey
                && row.first_exposed_txid == tx.compute_txid()));
        w.done();
    }

    /// One coin the descriptor cannot derive (a hardened index) must not block
    /// recording a disclosure, or the overlap propagation to the coins it can
    /// derive. The status still refuses to vouch for the wallet.
    #[test]
    fn overlapping_pubkey_exposure_skips_underivable_coins() {
        let w = wallet(shared_key_branches());
        let spent = w.deposit(0, false, 10_000, 1);
        w.deposit(3, true, 20_000, 2);
        let tx = paying(w.script(5, false).script_pubkey, 7_000, 9);
        let underivable = Coin {
            outpoint: OutPoint::new(tx.compute_txid(), 0),
            is_immature: false,
            block_info: None,
            amount: Amount::from_sat(7_000),
            derivation_index: bip32::ChildNumber::from_hardened_idx(5).unwrap(),
            is_change: false,
            spend_txid: None,
            spend_block: None,
            is_from_self: false,
        };
        {
            let mut conn = w.conn();
            conn.new_txs(std::slice::from_ref(&tx));
            conn.new_unspent_coins(&[underivable]);
        }
        let spend = w.spending(&[spent], 3);
        let exposure = spend_exposure(
            &w.descs,
            &spent,
            spend.compute_txid(),
            ExposureSource::Broadcast,
            &w.secp,
        )
        .unwrap();
        // A new deposit that cannot be derived is skipped the same way.
        let mut late = underivable;
        late.outpoint.vout = 1;
        record_exposures(&mut w.conn(), &w.descs, vec![exposure], &[late], &w.secp).unwrap();

        let rows = w.rows();
        assert_eq!(rows.len(), 2, "{:?}", rows);
        assert!(rows
            .iter()
            .any(|row| row.script_pubkey == w.script(3, true).script_pubkey
                && row.source == ExposureSource::SharedPubkey));
        assert!(exposure_status(&mut w.conn(), &w.descs, &w.secp).is_err());
        w.done();
    }

    /// Ranged keys are distinct per script: disclosing one script exposes no
    /// other.
    #[test]
    fn overlapping_pubkey_exposure_ignores_disjoint_scripts() {
        let w = wallet(vault_branches());
        let spent = w.deposit(0, false, 10_000, 1);
        w.deposit(3, true, 20_000, 2);
        w.deposit(1, false, 30_000, 3);
        let tx = w.spending(&[spent], 4);
        w.disclose(&[spent], &tx, ExposureSource::ConfirmedSpend);
        assert_eq!(w.rows().len(), 1);
        let mut conn = w.conn();
        conn.spend_coins(&[(spent.outpoint, tx.compute_txid())]);
        conn.confirm_spend(&[(spent.outpoint, tx.compute_txid(), 60, 1_700_000_000)]);
        assert_eq!(w.status(), ExposureStatus::Clean);
        w.done();
    }

    #[test]
    fn exposure_persistence_rbf_replacement() {
        let w = wallet(vault_branches());
        let coin = w.deposit(0, false, 10_000, 1);
        let original = w.spending(&[coin], 2);
        w.disclose(&[coin], &original, ExposureSource::MempoolSpend);
        w.conn()
            .spend_coins(&[(coin.outpoint, original.compute_txid())]);
        let first = w.rows();
        assert_eq!(first.len(), 1);

        // The original is replaced, as the poller records it: unspent, then
        // spent by the replacement, which confirms.
        let replacement = w.spending(&[coin], 3);
        let mut conn = w.conn();
        conn.unspend_coins(&[coin.outpoint]);
        conn.spend_coins(&[(coin.outpoint, replacement.compute_txid())]);
        w.disclose(&[coin], &replacement, ExposureSource::MempoolSpend);
        conn.confirm_spend(&[(coin.outpoint, replacement.compute_txid(), 70, 1_700_000_500)]);

        // The replaced transaction's disclosure is the one on record.
        assert_eq!(w.rows(), first);
        assert_eq!(first[0].first_exposed_txid, original.compute_txid());
        // And a coin on that script is still exposed.
        w.deposit(0, false, 4_000, 4);
        assert_eq!(exposed_amount(&w.status()), Some((4_000, 1)));
        w.done();
    }

    #[test]
    fn exposure_persistence_abandoned_delete_spend() {
        let w = wallet(vault_branches());
        let coin = w.deposit(0, false, 10_000, 1);
        let tx = w.spending(&[coin], 2);
        let mut unsigned = tx.clone();
        unsigned.input[0].witness = Witness::new();
        let psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
        let mut conn = w.conn();
        conn.store_spend(&psbt);
        // Recorded before the send; the spend never made it to a block and the
        // user deleted it.
        w.disclose(&[coin], &tx, ExposureSource::Broadcast);
        conn.delete_spend(&psbt.unsigned_tx.compute_txid());
        assert!(conn.list_spend().is_empty());

        let rows = w.rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].source, ExposureSource::Broadcast);
        assert_eq!(rows[0].first_exposed_txid, tx.compute_txid());
        // The coin is unspent, but its keys were handed to the network.
        assert_eq!(exposed_amount(&w.status()), Some((10_000, 1)));
        w.done();
    }

    #[test]
    fn exposure_persistence_database_reopen() {
        let w = wallet(shared_key_branches());
        let coin = w.deposit(0, false, 10_000, 1);
        w.deposit(5, true, 20_000, 2);
        let tx = w.spending(&[coin], 3);
        w.disclose(&[coin], &tx, ExposureSource::MempoolSpend);
        let rows = w.rows();
        let pubkeys = w.conn().exposed_pubkeys().unwrap();
        let status = w.status();
        assert_eq!(rows.len(), 2);

        // A daemon restart: every handle dropped, the file opened, migrated
        // (a no-op) and checked again.
        let Wallet {
            dir,
            db_path,
            db,
            descs,
            secp,
        } = w;
        drop(db);
        let db = SqliteDb::new(db_path.clone(), None, &secp).unwrap();
        db.maybe_apply_migrations(&[]).unwrap();
        db.sanity_check(
            ChainId::Bitcoin,
            &CoincubeDescriptor::from_str(VAULT).unwrap(),
        )
        .unwrap();
        let w = Wallet {
            dir,
            db_path,
            db,
            descs,
            secp,
        };
        assert_eq!(w.rows(), rows);
        assert_eq!(w.conn().exposed_pubkeys().unwrap(), pubkeys);
        assert_eq!(w.status(), status);
        w.done();
    }

    #[test]
    fn exposure_persistence_late_redeposit() {
        let w = wallet(vault_branches());
        let coin = w.deposit(0, false, 10_000, 1);
        let tx = w.spending(&[coin], 2);
        w.disclose(&[coin], &tx, ExposureSource::ConfirmedSpend);
        let mut conn = w.conn();
        conn.spend_coins(&[(coin.outpoint, tx.compute_txid())]);
        conn.confirm_spend(&[(coin.outpoint, tx.compute_txid(), 60, 1_700_000_000)]);
        assert_eq!(w.status(), ExposureStatus::Clean);

        // Months later, someone pays the old address again.
        let late = w.deposit(0, false, 25_000, 3);
        record_exposures(&mut w.conn(), &w.descs, Vec::new(), &[late], &w.secp).unwrap();
        assert_eq!(w.rows().len(), 1, "the script's first record stands");
        match w.status() {
            ExposureStatus::Exposed {
                amount_sat,
                coin_count,
                scripts,
            } => {
                assert_eq!((amount_sat, coin_count), (25_000, 1));
                assert_eq!(scripts[0].exposure_source, ExposureSource::ConfirmedSpend);
                assert_eq!(scripts[0].first_exposed_txid, Some(tx.compute_txid()));
            }
            other => panic!("{:?}", other),
        }
        w.done();
    }

    /// Restoring the wallet rescans its history: the tip rolls back, coins the
    /// rescan does not find again go, and the status is incomplete until the
    /// rescan is done. The ledger loses nothing on the way.
    #[test]
    fn exposure_persistence_wallet_restore() {
        let w = wallet(vault_branches());
        let coin = w.deposit(0, false, 10_000, 1);
        let tx = w.spending(&[coin], 2);
        w.disclose(&[coin], &tx, ExposureSource::ConfirmedSpend);
        let mut conn = w.conn();
        conn.spend_coins(&[(coin.outpoint, tx.compute_txid())]);
        conn.confirm_spend(&[(coin.outpoint, tx.compute_txid(), 60, 1_700_000_000)]);
        let rows = w.rows();

        conn.set_rescan(1_600_000_000);
        assert_eq!(w.status(), ExposureStatus::IncompleteHistory);
        conn.rollback_tip(&BlockChainTip {
            height: 0,
            hash: miniscript::bitcoin::BlockHash::from_byte_array([0; 32]),
        });
        conn.remove_coins(&[coin.outpoint]);
        assert!(conn.coins(&[], &[]).is_empty());
        assert_eq!(w.status(), ExposureStatus::IncompleteHistory);
        assert_eq!(w.rows(), rows);

        // The rescan finds a deposit to the disclosed script.
        w.deposit(0, false, 6_000, 3);
        conn.complete_rescan();
        assert_eq!(w.rows(), rows);
        assert_eq!(exposed_amount(&w.status()), Some((6_000, 1)));
        w.done();
    }

    #[test]
    fn exposure_source_strings_round_trip() {
        for source in ExposureSource::ALL {
            assert_eq!(ExposureSource::from_db_str(source.as_str()), Some(source));
            assert_eq!(
                serde_json::to_value(source).unwrap(),
                serde_json::json!(source.as_str())
            );
        }
        assert_eq!(ExposureSource::from_db_str("other"), None);
    }

    /// PR #438 Inline #13 / Arch #3: direct disclosures and overlapping
    /// sibling-script rows must be committed in one atomic database write.
    /// A failed write must leave no partial pubkey rows so retry propagates
    /// both direct and shared-pubkey scripts.
    #[test]
    fn record_exposures_is_atomic_across_direct_and_shared_scripts() {
        let w = wallet(shared_key_branches());
        let spent = w.deposit(0, false, 10_000, 1);
        let sibling = w.deposit(3, true, 20_000, 2);
        let tx = w.spending(&[spent], 3);
        let exp = spend_exposure(
            &w.descs,
            &spent,
            tx.compute_txid(),
            ExposureSource::MempoolSpend,
            &w.secp,
        )
        .unwrap();

        // Fail when inserting the second script row (the overlapping sibling).
        rusqlite::Connection::open(&w.db_path)
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER fail_shared_row BEFORE INSERT ON exposed_scripts
                 WHEN NEW.exposure_source = 'shared_pubkey'
                 BEGIN SELECT RAISE(ABORT, 'simulated partial write'); END;",
            )
            .unwrap();

        let err = record_exposures(&mut w.conn(), &w.descs, vec![exp.clone()], &[], &w.secp);
        assert!(err.is_err());
        assert!(w.rows().is_empty(), "direct row must roll back too");
        assert!(
            w.conn().exposed_pubkeys().unwrap().is_empty(),
            "pubkey rows must roll back too"
        );

        rusqlite::Connection::open(&w.db_path)
            .unwrap()
            .execute_batch("DROP TRIGGER fail_shared_row")
            .unwrap();
        record_exposures(&mut w.conn(), &w.descs, vec![exp], &[], &w.secp).unwrap();
        let rows = w.rows();
        assert_eq!(rows.len(), 2, "{:?}", rows);
        assert!(rows
            .iter()
            .any(|row| row.script_pubkey == w.script(3, true).script_pubkey
                && row.source == ExposureSource::SharedPubkey));
        let mut conn = w.conn();
        conn.spend_coins(&[(spent.outpoint, tx.compute_txid())]);
        conn.confirm_spend(&[(spent.outpoint, tx.compute_txid(), 60, 1_700_000_000)]);
        assert_eq!(
            exposed_amount(&w.status()),
            Some((sibling.amount.to_sat(), 1))
        );
        w.done();
    }

    /// PR #438 Additional #1 / Inline #14: ledger read failures return Err
    /// instead of panicking or reporting Clean.
    #[test]
    fn exposure_status_propagates_ledger_read_error() {
        let w = wallet(vault_branches());
        rusqlite::Connection::open(&w.db_path)
            .unwrap()
            .execute_batch("DROP TABLE exposed_scripts;")
            .unwrap();
        let err = exposure_status(&mut w.conn(), &w.descs, &w.secp).unwrap_err();
        assert!(err.contains("exposed_scripts"), "{}", err);
        w.done();
    }
}
