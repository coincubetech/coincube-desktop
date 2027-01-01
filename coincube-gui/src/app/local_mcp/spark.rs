//! Read-only projection of this Cube's Spark wallet for paired AI clients.
//!
//! Only the bridge's `GetInfo` and `ListPayments` reads are used, each per
//! request and bounded in time; nothing here can send, receive or convert.
//! The projection keeps balances, a coarse sync state and coarse activity
//! rows. Identity keys, recoverable funds, amounts, times, invoices,
//! payment hashes, addresses, txids, token ids and descriptions stay on the
//! desktop.
use super::wire;
use crate::app::wallets::SparkBackend;
use coincube_spark_protocol::{GetInfoOk, PaymentSummary, SwapStatus};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Weak},
    time::Duration,
};

/// Spark runs only on Bitcoin mainnet and Regtest (`load_spark_client`
/// refuses every other network), so AI access serves it nowhere else.
pub(crate) fn chain_supported(chain: crate::chain::ChainId) -> bool {
    matches!(
        chain,
        crate::chain::ChainId::Bitcoin | crate::chain::ChainId::Regtest
    )
}

/// How long a summary waits for the wallet's first sync before it falls back
/// to the cached balance and reports `syncing`.
const SYNCED_INFO_WAIT: Duration = Duration::from_secs(3);
/// Each remaining bridge read. Together these stay well inside the 10-second
/// IPC deadline, so a slow bridge answers `unavailable` rather than timing
/// the whole call out.
const READ_WAIT: Duration = Duration::from_secs(3);
/// Extra time a source gets past its own deadline before the reader stops
/// waiting for it anyway.
const BACKSTOP: Duration = Duration::from_secs(1);

type Read<'a, T> = Pin<Box<dyn Future<Output = Option<T>> + Send + 'a>>;

/// The two Spark reads AI access may perform. Every other bridge method
/// stays out of reach of the projection. Each read gives up by itself once
/// `deadline` passes, so the bridge client forgets the request.
pub(super) trait SparkSource: Send + Sync + 'static {
    /// Balance snapshot. With `wait_for_sync` the bridge first waits for the
    /// wallet's initial sync.
    fn info(&self, wait_for_sync: bool, deadline: Duration) -> Read<'_, GetInfoOk>;
    /// Most recent payments, newest first.
    fn payments(&self, limit: u32, deadline: Duration) -> Read<'_, Vec<PaymentSummary>>;
}

struct LiveSpark(Weak<SparkBackend>);

impl SparkSource for LiveSpark {
    fn info(&self, wait_for_sync: bool, deadline: Duration) -> Read<'_, GetInfoOk> {
        Box::pin(async move {
            let backend = self.0.upgrade().filter(|b| !b.client().is_closed())?;
            backend
                .client()
                .get_info_within(wait_for_sync, deadline)
                .await
                .ok()
        })
    }
    fn payments(&self, limit: u32, deadline: Duration) -> Read<'_, Vec<PaymentSummary>> {
        Box::pin(async move {
            let backend = self.0.upgrade().filter(|b| !b.client().is_closed())?;
            backend
                .client()
                .list_payments_within(limit, deadline)
                .await
                .ok()
                .map(|list| list.payments)
        })
    }
}

/// Wait for one source read, which should stop by itself at `deadline`.
/// The backstop only keeps a source that overruns inside the IPC deadline.
async fn within<T>(deadline: Duration, read: Read<'_, T>) -> Option<T> {
    tokio::time::timeout(deadline + BACKSTOP, read)
        .await
        .ok()
        .flatten()
}

/// This Cube's loaded Spark wallet, as AI access may read it.
#[derive(Clone)]
pub(crate) struct SparkTarget {
    source: Arc<dyn SparkSource>,
    /// Identifies the loaded backend, so a reloaded Spark wallet rebuilds
    /// the runtimes that read it.
    instance: usize,
    pub(super) chain: crate::chain::ChainId,
    identity: String,
}

impl SparkTarget {
    /// The Cube's Spark wallet on a chain AI access serves it on. The
    /// identity is derived from the master-signer fingerprint and chain,
    /// which select the Spark wallet's seed and storage. A backend whose
    /// bridge has exited is not offered: it never answers again, and a
    /// reloaded wallet with the same identity serves its clients anew.
    pub(crate) fn live(
        backend: &Arc<SparkBackend>,
        chain: crate::chain::ChainId,
        fingerprint: coincube_core::miniscript::bitcoin::bip32::Fingerprint,
    ) -> Option<Self> {
        (chain_supported(chain) && !backend.client().is_closed()).then(|| Self {
            source: Arc::new(LiveSpark(Arc::downgrade(backend))),
            instance: Arc::as_ptr(backend) as usize,
            chain,
            identity: identity(chain, &fingerprint.to_string()),
        })
    }

    #[cfg(test)]
    pub(super) fn from_source(
        source: Arc<dyn SparkSource>,
        chain: crate::chain::ChainId,
        identity: &str,
    ) -> Option<Self> {
        chain_supported(chain).then(|| Self {
            instance: Arc::as_ptr(&source) as *const () as usize,
            source,
            chain,
            identity: identity.to_owned(),
        })
    }

    pub(super) fn identity(&self) -> &str {
        &self.identity
    }

    /// Whether both name the same loaded wallet instance.
    pub(super) fn same(&self, other: &Self) -> bool {
        self.instance == other.instance
            && self.chain == other.chain
            && self.identity == other.identity
    }

    /// A reader for one client, under its opaque wallet id and with that
    /// client's activity-id key.
    pub(super) fn reader(&self, wallet_id: String, activity_key: [u8; 32]) -> SparkReader {
        SparkReader {
            source: self.source.clone(),
            chain: self.chain,
            wallet_id,
            activity_key,
            read_slots: Arc::new(tokio::sync::Semaphore::new(2)),
        }
    }
}

/// Binds a pairing to one Spark wallet; it is not a secret. Anyone who knows
/// the chain can find the 32-bit fingerprint behind it by trying them all, so
/// it is stored only inside the encrypted pairing registry. The chain's data
/// directory name is hashed because it never changes; hashing anything else
/// would pause every stored Spark pairing.
fn identity(chain: crate::chain::ChainId, fingerprint: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"coincube-ai-access-spark\0");
    hasher.update(chain.dir_name().as_bytes());
    hasher.update(b"\0");
    hasher.update(fingerprint.as_bytes());
    hex::encode(&hasher.finalize()[..16])
}

/// One paired client's read-only view of the Spark wallet.
pub(super) struct SparkReader {
    source: Arc<dyn SparkSource>,
    chain: crate::chain::ChainId,
    wallet_id: String,
    /// Per-client key for opaque activity ids. It never leaves the desktop.
    activity_key: [u8; 32],
    read_slots: Arc<tokio::sync::Semaphore>,
}

impl SparkReader {
    pub(super) fn metadata(&self) -> wire::WalletMetadata {
        wire::WalletMetadata {
            network: self.chain.to_string(),
            wallet_id: self.wallet_id.clone(),
            display_name: "Spark wallet".into(),
            wallet_type: "spark".into(),
        }
    }

    async fn read_wallet(&self, request: wire::Request) -> Result<wire::Response, wire::Error> {
        if request.scope().is_some_and(|(id, _)| id != self.wallet_id) {
            return Err(wire::Error::AccessDenied);
        }
        if !request.valid() {
            return Err(wire::Error::InvalidInput);
        }
        match request {
            wire::Request::List(_) => Ok(wire::Response::List(wire::WalletList {
                wallets: vec![self.metadata()],
            })),
            wire::Request::Summary(_) => self.summary().await,
            wire::Request::History(input) => self.history(input.limit).await,
            // A spending policy, drafts and proposals are Vault concepts.
            wire::Request::Policy(_)
            | wire::Request::PrepareProposal(_)
            | wire::Request::PrepareCreation(_)
            | wire::Request::Proposal(_)
            | wire::Request::PrepareTransaction(_)
            | wire::Request::Transaction(_) => Err(wire::Error::AccessDenied),
        }
    }

    async fn summary(&self) -> Result<wire::Response, wire::Error> {
        // The synced read waits only for the wallet's first sync since it was
        // loaded. If that sync fails or outlasts its wait, the cached balance
        // (zero before any sync) is reported as `syncing`.
        let (info, sync_state) =
            match within(SYNCED_INFO_WAIT, self.source.info(true, SYNCED_INFO_WAIT)).await {
                Some(info) => (info, "synced"),
                None => (
                    within(READ_WAIT, self.source.info(false, READ_WAIT))
                        .await
                        .ok_or(wire::Error::Unavailable)?,
                    "syncing",
                ),
            };
        Ok(wire::Response::Summary(project_summary(
            &info,
            self.wallet_id.clone(),
            self.chain.to_string(),
            sync_state,
        )))
    }

    async fn history(&self, limit: u8) -> Result<wire::Response, wire::Error> {
        // History has no completeness field: never answer from a wallet that
        // has not finished its first sync.
        within(SYNCED_INFO_WAIT, self.source.info(true, SYNCED_INFO_WAIT))
            .await
            .ok_or(wire::Error::Unavailable)?;
        let limit = limit.min(50);
        let mut payments = within(READ_WAIT, self.source.payments(u32::from(limit), READ_WAIT))
            .await
            .ok_or(wire::Error::Unavailable)?;
        // The bridge already answers newest first; sorting keeps that true
        // for any source without exporting the times it sorts by.
        payments.sort_by_key(|payment| std::cmp::Reverse(payment.timestamp));
        Ok(wire::Response::History(wire::History {
            wallet_id: self.wallet_id.clone(),
            confirmed_only: false,
            transactions: payments
                .iter()
                .take(usize::from(limit))
                .map(|payment| project_payment(payment, &self.activity_key))
                .collect(),
        }))
    }
}

impl wire::Reader for SparkReader {
    fn read(
        &self,
        request: wire::Request,
    ) -> Pin<Box<dyn Future<Output = Result<wire::Response, wire::Error>> + Send + '_>> {
        Box::pin(async move {
            let _permit = self
                .read_slots
                .try_acquire()
                .map_err(|_| wire::Error::Unavailable)?;
            self.read_wallet(request).await
        })
    }
}

/// The balances a summary exports. USDB is its own asset in base units and
/// is never added to, or reported as, satoshis. `stable_balance` is not used:
/// it is not checked against the USDB token's metadata.
fn project_summary(
    info: &GetInfoOk,
    wallet_id: String,
    network: String,
    sync_state: &str,
) -> wire::Summary {
    wire::Summary {
        wallet_id,
        network,
        balances: wire::Balances::Spark {
            balance_sats: info.balance_sats,
            assets: info
                .usdb_balance
                .iter()
                .filter(|usdb| usdb.balance > 0)
                .map(|usdb| wire::AssetAmount {
                    asset: wire::Asset::Usdb,
                    base_units: usdb.balance.to_string(),
                    decimals: usdb.decimals,
                    ticker: usdb.ticker.clone(),
                })
                .collect(),
        },
        sync_state: sync_state.to_owned(),
    }
}

/// One coarse activity row. A received row carrying a BTC/USDB conversion, or
/// the sent side of one that hasn't ended, is the wallet converting its own
/// funds, so it is a self transfer whose state is the conversion's.
fn project_payment(payment: &PaymentSummary, activity_key: &[u8; 32]) -> wire::Transaction {
    let received = payment.direction.eq_ignore_ascii_case("Receive");
    let conversion =
        (payment.details.conversion.as_ref()).filter(|conversion| received || conversion.is_leg);
    let (kind, status) = match conversion {
        Some(conversion) => (
            wire::TransactionKind::SelfTransfer,
            match conversion.status {
                SwapStatus::Completed => wire::TransactionStatus::Confirmed,
                SwapStatus::Pending => wire::TransactionStatus::Pending,
                SwapStatus::Failed | SwapStatus::RefundNeeded | SwapStatus::Refunded => {
                    wire::TransactionStatus::Failed
                }
            },
        ),
        None => (
            if received {
                wire::TransactionKind::Incoming
            } else {
                wire::TransactionKind::Outgoing
            },
            payment_status(&payment.status),
        ),
    };
    wire::Transaction {
        activity_id: activity_id(activity_key, &payment.id),
        kind,
        status,
    }
}

/// The same reading of the SDK's status as the Spark Activity page.
fn payment_status(raw: &str) -> wire::TransactionStatus {
    if raw.eq_ignore_ascii_case("Completed") || raw.eq_ignore_ascii_case("Complete") {
        wire::TransactionStatus::Confirmed
    } else if raw.eq_ignore_ascii_case("Failed") {
        wire::TransactionStatus::Failed
    } else {
        wire::TransactionStatus::Pending
    }
}

/// Domain-separated from Vault activity ids, which hash a txid under the
/// same kind of per-client key.
fn activity_id(key: &[u8; 32], payment_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(b"spark\0");
    hasher.update(payment_id.as_bytes());
    hex::encode(&hasher.finalize()[..16])
}

/// One client's reads across the wallets its pairing covers, routed by the
/// opaque id each wallet has for that client.
pub(super) struct WalletsReader {
    pub(super) vault: Option<(String, Arc<dyn wire::Reader>)>,
    pub(super) spark: SparkReader,
}

impl wire::Reader for WalletsReader {
    fn read(
        &self,
        request: wire::Request,
    ) -> Pin<Box<dyn Future<Output = Result<wire::Response, wire::Error>> + Send + '_>> {
        Box::pin(async move {
            match request.scope().map(|(id, _)| id.to_owned()) {
                None if matches!(request, wire::Request::List(_)) => {
                    let mut wallets = match &self.vault {
                        // Listing only Spark while the Vault is unreadable
                        // would look like a narrower grant.
                        Some((_, vault)) => match vault.read(request).await? {
                            wire::Response::List(list) => list.wallets,
                            _ => return Err(wire::Error::Unavailable),
                        },
                        None => Vec::new(),
                    };
                    wallets.push(self.spark.metadata());
                    Ok(wire::Response::List(wire::WalletList { wallets }))
                }
                Some(id) if id == self.spark.wallet_id => self.spark.read(request).await,
                Some(id) => match &self.vault {
                    Some((vault_id, vault)) if *vault_id == id => vault.read(request).await,
                    _ => Err(wire::Error::AccessDenied),
                },
                None => Err(wire::Error::AccessDenied),
            }
        })
    }
}

/// A scripted Spark wallet for unit tests. There is no Spark Regtest
/// harness, so the bridge itself is not exercised here.
#[cfg(test)]
pub(super) mod fake {
    use super::*;
    use coincube_spark_protocol::{
        PaymentConversionSummary, PaymentDetailSummary, StableBalanceSnapshot, UsdbBalanceSnapshot,
    };
    use std::sync::Mutex;

    pub(in crate::app::local_mcp) struct FakeSpark {
        pub info: Option<GetInfoOk>,
        /// Whether a read that waits for the first sync ever completes.
        pub synced: bool,
        pub payments: Option<Vec<PaymentSummary>>,
        pub requested_limits: Mutex<Vec<u32>>,
    }

    impl FakeSpark {
        pub fn new(info: GetInfoOk, payments: Vec<PaymentSummary>) -> Arc<Self> {
            Arc::new(Self {
                info: Some(info),
                synced: true,
                payments: Some(payments),
                requested_limits: Mutex::new(Vec::new()),
            })
        }
    }

    impl SparkSource for FakeSpark {
        fn info(&self, wait_for_sync: bool, deadline: Duration) -> Read<'_, GetInfoOk> {
            Box::pin(async move {
                if wait_for_sync && !self.synced {
                    tokio::time::sleep(deadline).await;
                    return None;
                }
                self.info.clone()
            })
        }
        fn payments(&self, limit: u32, _deadline: Duration) -> Read<'_, Vec<PaymentSummary>> {
            self.requested_limits.lock().unwrap().push(limit);
            Box::pin(async move { self.payments.clone() })
        }
    }

    /// Every field AI access must never export carries a marker that the
    /// serialized responses are searched for.
    pub const MARKERS: &[&str] = &[
        "02identitymarker",
        "777000001",
        "777000002",
        "btkn1tokenmarker",
        "paymentidmarker",
        "777000003",
        "777000004",
        "777000005",
        "TICKERMARKER",
        "1777000006",
        "lightning",
        "memomarker",
        "hashmarker",
        "lnbc1invoicemarker",
        "user@marker.example",
        "txidmarker",
        "777000007",
        "777000008",
    ];

    pub fn info() -> GetInfoOk {
        GetInfoOk {
            balance_sats: 21_000,
            identity_pubkey: "02identitymarker".into(),
            stable_balance: Some(StableBalanceSnapshot {
                balance: 777_000_002,
                decimals: 6,
                ticker: "USDB".into(),
            }),
            usdb_balance: Some(UsdbBalanceSnapshot {
                token_identifier: "btkn1tokenmarker".into(),
                balance: 5_250_000,
                decimals: 6,
                ticker: "USDB".into(),
            }),
            recoverable_funds_sats: 777_000_001,
        }
    }

    pub fn payment(id: &str, direction: &str, status: &str, timestamp: u64) -> PaymentSummary {
        PaymentSummary {
            id: format!("paymentidmarker-{id}"),
            amount_sat: 777_000_003,
            fees_sat: 777_000_004,
            token_amount: Some(777_000_005),
            token_decimals: Some(6),
            token_ticker: Some("TICKERMARKER".into()),
            timestamp,
            status: status.into(),
            direction: direction.into(),
            method: "lightning".into(),
            description: Some("memomarker".into()),
            details: PaymentDetailSummary {
                payment_hash: Some("hashmarker".into()),
                invoice: Some("lnbc1invoicemarker".into()),
                lightning_address: Some("user@marker.example".into()),
                tx_id: Some("txidmarker".into()),
                conversion: None,
            },
        }
    }

    pub fn conversion(mut payment: PaymentSummary, status: SwapStatus) -> PaymentSummary {
        use coincube_spark_protocol::{AssetAmount, ConversionAmounts, WalletAsset};
        payment.details.conversion = Some(PaymentConversionSummary {
            status,
            amounts: Some(ConversionAmounts {
                from: AssetAmount {
                    asset: WalletAsset::Bitcoin,
                    amount: 777_000_007,
                },
                to: AssetAmount {
                    asset: WalletAsset::Usdb,
                    amount: 777_000_008,
                },
            }),
            is_leg: false,
        });
        payment
    }

    /// A target for any chain, bypassing the chain check that live targets
    /// apply, so tests can prove the runtime checks the chain itself.
    pub fn target_on_any_chain(
        source: Arc<dyn SparkSource>,
        chain: crate::chain::ChainId,
        identity: &str,
    ) -> SparkTarget {
        SparkTarget {
            instance: Arc::as_ptr(&source) as *const () as usize,
            source,
            chain,
            identity: identity.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::*;
    use super::*;
    use crate::chain::ChainId;
    use wire::Reader as _;

    fn reader(source: Arc<FakeSpark>, id: &str) -> SparkReader {
        SparkTarget::from_source(source, ChainId::Bitcoin, "identity")
            .unwrap()
            .reader(id.into(), super::super::new_activity_key())
    }

    fn summary_input(id: &str) -> wire::Request {
        wire::Request::Summary(wire::WalletInput {
            wallet_id: id.into(),
        })
    }

    fn history_input(id: &str, limit: u8) -> wire::Request {
        wire::Request::History(wire::HistoryInput {
            wallet_id: id.into(),
            limit,
        })
    }

    async fn history(reader: &SparkReader, limit: u8) -> wire::History {
        match reader
            .read(history_input(&reader.wallet_id, limit))
            .await
            .unwrap()
        {
            wire::Response::History(history) => history,
            _ => panic!("history"),
        }
    }

    #[test]
    fn a_conversions_open_sent_side_is_a_pending_self_transfer() {
        let key = super::super::new_activity_key();
        let mut row = conversion(payment("leg", "Send", "Completed", 1), SwapStatus::Pending);
        let funded = project_payment(&row, &key);
        assert!(matches!(funded.kind, wire::TransactionKind::Outgoing));
        row.details.conversion.as_mut().unwrap().is_leg = true;
        let leg = project_payment(&row, &key);
        assert!(matches!(leg.kind, wire::TransactionKind::SelfTransfer));
        assert!(matches!(leg.status, wire::TransactionStatus::Pending));
    }

    #[test]
    fn spark_is_served_only_on_bitcoin_and_regtest() {
        for chain in ChainId::ALL {
            let expected = matches!(chain, ChainId::Bitcoin | ChainId::Regtest);
            assert_eq!(chain_supported(chain), expected, "{:?}", chain);
            assert!(!expected || super::super::chain_supported(chain));
            let source: Arc<dyn SparkSource> = FakeSpark::new(info(), vec![]);
            assert_eq!(
                SparkTarget::from_source(source, chain, "identity").is_some(),
                expected,
                "{:?}",
                chain
            );
        }
    }

    /// A Spark wallet whose bridge has exited is no longer offered, so the
    /// next pairing refresh stops the clients that read it.
    #[test]
    fn a_closed_bridge_is_not_offered() {
        let client = Arc::new(crate::app::breez_spark::SparkClient::disconnected_for_test());
        let backend = Arc::new(SparkBackend::new(client.clone()));
        let fingerprint = coincube_core::miniscript::bitcoin::bip32::Fingerprint::from([1; 4]);
        let open = SparkTarget::live(&backend, ChainId::Bitcoin, fingerprint).unwrap();
        client.mock_close();
        assert!(SparkTarget::live(&backend, ChainId::Bitcoin, fingerprint).is_none());
        let reloaded = Arc::new(SparkBackend::new(Arc::new(
            crate::app::breez_spark::SparkClient::disconnected_for_test(),
        )));
        let reloaded = SparkTarget::live(&reloaded, ChainId::Bitcoin, fingerprint).unwrap();
        assert_eq!(reloaded.identity(), open.identity());
        assert!(!reloaded.same(&open), "a reload rebuilds its clients");
    }

    /// Stored Spark pairings name their wallet by this hash, so any change to
    /// what it covers would pause every one of them.
    #[test]
    fn spark_identity_hash_is_pinned() {
        let fingerprint =
            coincube_core::miniscript::bitcoin::bip32::Fingerprint::from([1; 4]).to_string();
        assert_eq!(fingerprint, "01010101");
        assert_eq!(
            identity(ChainId::Regtest, &fingerprint),
            "77bbefaa1c9e59d4fbbd3abea3009521"
        );
        assert_eq!(
            identity(ChainId::Bitcoin, &fingerprint),
            "828d352c7eb4a3f3c27e258a630354fc"
        );
    }

    /// USDB is its own asset in base units, with its decimals and ticker.
    /// It is never added to the sats balance, and `stable_balance` (not
    /// checked against the token) is never used.
    #[tokio::test]
    async fn summary_reports_usdb_as_a_separate_asset_never_as_sats() {
        let wire::Response::Summary(summary) = reader(FakeSpark::new(info(), vec![]), "s")
            .read(summary_input("s"))
            .await
            .unwrap()
        else {
            panic!("summary")
        };
        assert_eq!(summary.sync_state, "synced");
        assert_eq!(summary.network, "bitcoin");
        let wire::Balances::Spark {
            balance_sats,
            assets,
        } = &summary.balances
        else {
            panic!("spark balances")
        };
        assert_eq!(*balance_sats, 21_000);
        assert_eq!(assets.len(), 1);
        assert_eq!(assets[0].asset, wire::Asset::Usdb);
        assert_eq!(assets[0].base_units, "5250000");
        assert_eq!(assets[0].decimals, 6);
        assert_eq!(assets[0].ticker, "USDB");
        let json = serde_json::to_value(&summary).unwrap();
        let sats: Vec<_> = json
            .as_object()
            .unwrap()
            .iter()
            .filter(|(key, _)| key.ends_with("_sats"))
            .collect();
        assert_eq!(
            sats,
            [(&"balance_sats".to_owned(), &serde_json::Value::from(21_000))]
        );

        for usdb in [
            None,
            Some(coincube_spark_protocol::UsdbBalanceSnapshot {
                token_identifier: "btkn1tokenmarker".into(),
                balance: 0,
                decimals: 6,
                ticker: "USDB".into(),
            }),
        ] {
            let mut info = info();
            info.usdb_balance = usdb;
            let summary = project_summary(&info, "s".into(), "bitcoin".into(), "synced");
            assert!(matches!(
                summary.balances,
                wire::Balances::Spark { balance_sats: 21_000, ref assets } if assets.is_empty()
            ));
        }
    }

    #[tokio::test]
    async fn history_projects_only_coarse_kind_and_status_newest_first() {
        let payments = vec![
            payment("a", "Receive", "Completed", 10),
            payment("b", "Send", "Pending", 30),
            payment("c", "Send", "Failed", 20),
            conversion(
                payment("d", "Receive", "Completed", 50),
                SwapStatus::Completed,
            ),
            conversion(
                payment("e", "Receive", "Pending", 40),
                SwapStatus::RefundNeeded,
            ),
            conversion(payment("f", "Send", "Completed", 60), SwapStatus::Pending),
            payment("g", "Receive", "unknown", 5),
        ];
        let reader = reader(FakeSpark::new(info(), payments), "s");
        let history = history(&reader, 50).await;
        assert!(!history.confirmed_only);
        use wire::{TransactionKind as K, TransactionStatus as S};
        let rows: Vec<_> = history
            .transactions
            .iter()
            .map(|row| (row.kind, row.status))
            .collect();
        assert_eq!(
            rows,
            [
                (K::Outgoing, S::Confirmed),
                (K::SelfTransfer, S::Confirmed),
                (K::SelfTransfer, S::Failed),
                (K::Outgoing, S::Pending),
                (K::Outgoing, S::Failed),
                (K::Incoming, S::Confirmed),
                (K::Incoming, S::Pending),
            ]
        );
    }

    #[tokio::test]
    async fn history_is_capped_at_fifty_rows_and_the_requested_limit() {
        let payments: Vec<_> = (0..80)
            .map(|n| payment(&n.to_string(), "Receive", "Completed", n))
            .collect();
        let source = FakeSpark::new(info(), payments);
        let reader = reader(source.clone(), "s");
        assert_eq!(history(&reader, 50).await.transactions.len(), 50);
        assert_eq!(history(&reader, 3).await.transactions.len(), 3);
        assert_eq!(*source.requested_limits.lock().unwrap(), [50, 3]);
        assert_eq!(
            reader.read(history_input("s", 51)).await.unwrap_err(),
            wire::Error::InvalidInput
        );
    }

    /// The same payment has a different id under each client's key (a new
    /// unlock mints new keys), and the same id across reads of one session.
    #[tokio::test]
    async fn activity_ids_differ_across_clients_and_stay_stable_within_a_session() {
        let source = FakeSpark::new(info(), vec![payment("a", "Receive", "Completed", 1)]);
        let first = reader(source.clone(), "s");
        let second = reader(source.clone(), "s");
        let id = |history: wire::History| history.transactions[0].activity_id.clone();
        let a = id(history(&first, 1).await);
        assert_eq!(a, id(history(&first, 1).await), "stable within a session");
        assert_ne!(a, id(history(&second, 1).await), "distinct per client");
        assert_eq!(a.len(), 32);
        assert!(!a.contains("paymentidmarker"));
    }

    #[tokio::test]
    async fn spark_refuses_vault_only_and_other_wallets_requests() {
        let reader = reader(FakeSpark::new(info(), vec![]), "s");
        for request in [
            wire::Request::Policy(wire::WalletInput {
                wallet_id: "s".into(),
            }),
            summary_input("other"),
            history_input("other", 1),
        ] {
            assert_eq!(
                reader.read(request).await.unwrap_err(),
                wire::Error::AccessDenied
            );
        }
    }

    /// A wallet still finishing its first sync reports its cached balance as
    /// `syncing` and no history; a failing bridge reports `unavailable`.
    /// Both answer before the IPC deadline.
    #[tokio::test(start_paused = true)]
    async fn slow_or_failing_bridge_reads_answer_inside_the_ipc_deadline() {
        let syncing = Arc::new(FakeSpark {
            info: Some(info()),
            synced: false,
            payments: Some(vec![payment("a", "Receive", "Completed", 1)]),
            requested_limits: Default::default(),
        });
        let reader = reader(syncing, "s");
        let started = tokio::time::Instant::now();
        let wire::Response::Summary(summary) = reader.read(summary_input("s")).await.unwrap()
        else {
            panic!("summary")
        };
        assert_eq!(summary.sync_state, "syncing");
        assert_eq!(
            reader.read(history_input("s", 1)).await.unwrap_err(),
            wire::Error::Unavailable
        );
        assert!(started.elapsed() < Duration::from_secs(10));

        let failing = Arc::new(FakeSpark {
            info: None,
            synced: true,
            payments: None,
            requested_limits: Default::default(),
        });
        let reader = super::fake::target_on_any_chain(failing, ChainId::Regtest, "i")
            .reader("s".into(), [0; 32]);
        for request in [summary_input("s"), history_input("s", 1)] {
            assert_eq!(
                reader.read(request).await.unwrap_err(),
                wire::Error::Unavailable
            );
        }
    }

    /// A sync that fails at once still reports the balance from the last
    /// sync, as `syncing`, the same as a sync that outlasts its wait.
    #[tokio::test]
    async fn a_failed_sync_still_reports_the_last_known_balance() {
        struct SyncFails;
        impl SparkSource for SyncFails {
            fn info(&self, wait_for_sync: bool, _deadline: Duration) -> Read<'_, GetInfoOk> {
                Box::pin(async move { (!wait_for_sync).then(info) })
            }
            fn payments(&self, _limit: u32, _deadline: Duration) -> Read<'_, Vec<PaymentSummary>> {
                Box::pin(async { Some(vec![payment("a", "Receive", "Completed", 1)]) })
            }
        }
        let reader = SparkTarget::from_source(Arc::new(SyncFails), ChainId::Bitcoin, "identity")
            .unwrap()
            .reader("s".into(), [0; 32]);
        let wire::Response::Summary(summary) = reader.read(summary_input("s")).await.unwrap()
        else {
            panic!("summary")
        };
        assert_eq!(summary.sync_state, "syncing");
        assert!(matches!(
            summary.balances,
            wire::Balances::Spark {
                balance_sats: 21_000,
                ..
            }
        ));
        assert_eq!(
            reader.read(history_input("s", 1)).await.unwrap_err(),
            wire::Error::Unavailable
        );
    }

    /// Reads the bridge never answers give up through the client's own
    /// deadline, which forgets each request, so unanswered reads cannot pile
    /// up in the client while a wallet stays offline.
    #[tokio::test(start_paused = true)]
    async fn unanswered_bridge_reads_leave_no_pending_request() {
        use coincube_spark_protocol::{GetInfoParams, Method};
        let (client, mut requests) = crate::app::breez_spark::SparkClient::mock_transport();
        let client = Arc::new(client);
        let backend = Arc::new(SparkBackend::new(client.clone()));
        let fingerprint = coincube_core::miniscript::bitcoin::bip32::Fingerprint::from([1; 4]);
        let reader = SparkTarget::live(&backend, ChainId::Regtest, fingerprint)
            .unwrap()
            .reader("s".into(), [0; 32]);
        let started = tokio::time::Instant::now();
        for request in [summary_input("s"), history_input("s", 1)] {
            assert_eq!(
                reader.read(request).await.unwrap_err(),
                wire::Error::Unavailable
            );
            assert_eq!(client.pending_requests_for_test().await, 0);
        }
        assert!(started.elapsed() < Duration::from_secs(10));
        let mut sent = Vec::new();
        while let Ok(request) = requests.try_recv() {
            match request.method {
                Method::GetInfo(GetInfoParams { ensure_synced }) => sent.push(ensure_synced),
                other => panic!("unexpected bridge request {:?}", other),
            }
        }
        assert_eq!(sent, [Some(true), Some(false), Some(true)]);
    }
    /// Through the real IPC boundary: no excluded field reaches a client in
    /// any response, rows carry only three keys, and USDB never appears as
    /// sats. `PaymentSummary` has no preimage field at all.
    #[test]
    fn no_excluded_spark_field_crosses_the_ipc_boundary() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let payments = vec![
                payment("a", "Receive", "Completed", 1_777_000_006),
                conversion(
                    payment("b", "Receive", "Completed", 1_777_000_006),
                    SwapStatus::Completed,
                ),
                payment("c", "Send", "Failed", 1_777_000_006),
            ];
            let target = SparkTarget::from_source(
                FakeSpark::new(info(), payments),
                ChainId::Regtest,
                "identity",
            )
            .unwrap();
            let credential = "ab".repeat(32);
            let grant = wire::ipc::Grant::paired_wallets(
                vec!["spark-id".into()],
                [true; 3],
                credential.clone(),
                || true,
            )
            .unwrap();
            let server = wire::ipc::Server::start(
                Arc::new(WalletsReader {
                    vault: None,
                    spark: target.reader("spark-id".into(), [0; 32]),
                }),
                grant,
            )
            .unwrap();
            fn collect_keys(value: &serde_json::Value, keys: &mut Vec<String>) {
                match value {
                    serde_json::Value::Object(map) => {
                        for (key, value) in map {
                            keys.push(key.clone());
                            collect_keys(value, keys);
                        }
                    }
                    serde_json::Value::Array(items) => {
                        items.iter().for_each(|item| collect_keys(item, keys))
                    }
                    _ => {}
                }
            }
            let mut exported = String::new();
            let mut keys = Vec::new();
            for request in [
                wire::Request::List(wire::Empty {}),
                summary_input("spark-id"),
                history_input("spark-id", 50),
            ] {
                let response = wire::ipc::call(&server.socket, &credential, request)
                    .await
                    .unwrap();
                let json = serde_json::to_value(&response).unwrap();
                if let wire::Response::History(history) = &response {
                    assert_eq!(history.transactions.len(), 3);
                    let rows = serde_json::to_value(&history.transactions).unwrap();
                    for row in rows.as_array().unwrap() {
                        let mut keys: Vec<_> = row.as_object().unwrap().keys().collect();
                        keys.sort();
                        assert_eq!(keys, ["activity_id", "kind", "status"]);
                    }
                }
                if let wire::Response::List(list) = &response {
                    assert_eq!(list.wallets.len(), 1);
                    assert_eq!(list.wallets[0].wallet_type, "spark");
                    assert_eq!(list.wallets[0].display_name, "Spark wallet");
                    assert_eq!(list.wallets[0].network, "regtest");
                }
                exported.push_str(&json.to_string());
                collect_keys(&json, &mut keys);
            }
            for marker in MARKERS {
                assert!(!exported.contains(marker), "{} exported", marker);
            }
            for key in [
                "identity_pubkey",
                "recoverable",
                "token_identifier",
                "stable_balance",
                "amount",
                "fee",
                "timestamp",
                "invoice",
                "payment_hash",
                "lightning_address",
                "tx_id",
                "txid",
                "description",
                "preimage",
                "method",
                "unconfirmed_sats",
            ] {
                assert!(
                    !keys.iter().any(|exported| exported.contains(key)),
                    "{} exported",
                    key
                );
            }
            assert_eq!(
                wire::ipc::call(
                    &server.socket,
                    &credential,
                    wire::Request::Policy(wire::WalletInput {
                        wallet_id: "spark-id".into()
                    })
                )
                .await
                .unwrap_err(),
                wire::Error::AccessDenied
            );
        });
    }
}
