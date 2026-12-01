//! Closed wallet reads and bounded unsigned preparation. No signing or wallet engine.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{future::Future, pin::Pin};

pub mod capabilities;
pub mod chain;
pub use chain::Chain;
pub mod pairing;
pub use capabilities::{Capabilities, ReadCapability, ReadPermissions};
pub mod proposal;
pub mod transaction;

#[cfg(feature = "adapter")]
pub mod adapter;
#[cfg(any(unix, windows))]
pub mod ipc;

/// Empty arguments for listing the current grant's authorized wallet.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Empty {}
/// Opaque wallet identity returned by this session's authorized wallet list.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WalletInput {
    /// Client-scoped opaque identifier; never a descriptor, filesystem path or account name.
    #[schemars(length(min = 1, max = 64))]
    pub wallet_id: String,
}
/// Bounded request for the authorized wallet's recent history.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HistoryInput {
    /// Client-scoped opaque identifier obtained from the authorized wallet list.
    #[schemars(length(min = 1, max = 64))]
    pub wallet_id: String,
    /// Maximum history rows, 1 through 50.
    #[schemars(range(min = 1, max = 50))]
    pub limit: u8,
}
/// Closed read-only dispatch vocabulary accepted by the desktop IPC boundary.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", content = "input", deny_unknown_fields)]
pub enum Request {
    /// List only the wallet included in the live grant.
    List(Empty),
    /// Read balance and synchronization metadata for the granted wallet.
    Summary(WalletInput),
    /// Read a bounded list of recent activity for the granted wallet.
    History(HistoryInput),
    /// Read deterministic policy structure without exposing keys or descriptors.
    Policy(WalletInput),
    /// Prepare only a session-local topology draft; never install a wallet.
    PrepareProposal(proposal::PrepareInput),
    /// Assemble public account keys; requires a separate creation-preparation grant.
    PrepareCreation(proposal::CreationInput),
    /// Read the current preparation grant's topology draft.
    Proposal(proposal::ProposalInput),
    /// Build an unsigned transaction under separate preparation consent.
    PrepareTransaction(transaction::PrepareInput),
    /// Read only this transaction pairing's session-local draft.
    Transaction(transaction::DraftInput),
}
impl Request {
    /// Return wallet scope and its explicitly named read capability.
    ///
    /// Listing has no caller-selected wallet, but still requires a live grant.
    pub fn scope(&self) -> Option<(&str, ReadCapability)> {
        match self {
            Self::List(_) => None,
            Self::Summary(v) => Some((&v.wallet_id, ReadCapability::Balances)),
            Self::History(v) => Some((&v.wallet_id, ReadCapability::ConfirmedHistory)),
            Self::Policy(v) => Some((&v.wallet_id, ReadCapability::PolicySummary)),
            Self::PrepareProposal(_)
            | Self::PrepareCreation(_)
            | Self::Proposal(_)
            | Self::PrepareTransaction(_)
            | Self::Transaction(_) => None,
        }
    }
    /// Validate wallet-ID byte length and the 1–50 history limit at runtime.
    pub fn valid(&self) -> bool {
        self.scope()
            .is_none_or(|(id, _)| !id.is_empty() && id.len() <= 64)
            && !matches!(self, Self::History(v) if v.limit == 0 || v.limit > 50)
            && match self {
                Self::PrepareProposal(v) => v.valid(),
                Self::PrepareCreation(v) => v.valid(),
                Self::Proposal(v) => v.valid(),
                Self::PrepareTransaction(v) => v.valid(),
                Self::Transaction(v) => v.valid(),
                _ => true,
            }
    }
}
/// Minimal public metadata for a wallet explicitly included in the grant.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WalletMetadata {
    /// Exact chain identity, including the Bitcoin Blake2b fork where applicable.
    pub network: String,
    /// Opaque identity scoped to this client's authorization.
    pub wallet_id: String,
    /// Generic wallet name; user-authored labels are not exported.
    pub display_name: String,
    /// Supported wallet category: `vault` or `spark`. Spark access is read-only.
    pub wallet_type: String,
}
/// Wallets visible to this grant, rather than a catalog of installed wallets.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct WalletList {
    /// Only explicitly authorized wallets in the current session.
    pub wallets: Vec<WalletMetadata>,
}
/// Balance snapshot of one authorized wallet. Bitcoin amounts are integer
/// satoshis; any other asset is a separate amount in its own base units.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Summary {
    /// Opaque identity of the authorized wallet.
    pub wallet_id: String,
    /// Exact chain identity of the wallet.
    pub network: String,
    /// Wallet category and its balance fields.
    #[serde(flatten)]
    pub balances: Balances,
    /// Coarse state: `synced`, `syncing` or `sync_failing`. A snapshot, not
    /// a guarantee of completeness.
    pub sync_state: String,
}
/// Balance fields for one wallet category, tagged by `wallet_type`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "wallet_type", rename_all = "snake_case")]
pub enum Balances {
    /// Vault balances from the embedded wallet engine.
    Vault {
        /// Confirmed coins excluding coins already being spent.
        confirmed_sats: u64,
        /// Unconfirmed coins excluding coins already being spent.
        unconfirmed_sats: u64,
        /// Coins eligible under the existing UI coin-selection predicate.
        available_sats: u64,
    },
    /// Spark wallet balances. Spark access is read-only.
    Spark {
        /// Total Bitcoin balance in satoshis. Excludes every `assets` entry.
        balance_sats: u64,
        /// Non-Bitcoin asset balances, each in its own base units; never satoshis.
        assets: Vec<AssetAmount>,
    },
}
/// A non-Bitcoin asset balance. Never a satoshi amount.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AssetAmount {
    /// Asset identity; currently only `usdb`.
    pub asset: Asset,
    /// Integer amount in the asset's smallest unit, as a decimal string.
    /// The display amount is `base_units / 10^decimals`.
    pub base_units: String,
    /// Number of decimal places between base units and the display unit.
    pub decimals: u32,
    /// Display ticker, for example `USDB`.
    pub ticker: String,
}
/// Non-Bitcoin asset identities a wallet summary can report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Asset {
    /// The USDB stable token held by a Spark wallet.
    Usdb,
}
/// Coarse activity without amounts, times or chain-searchable metadata.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Transaction {
    /// Session-scoped activity id. It is not a chain transaction id and cannot
    /// be looked up on a block explorer. A new unlock mints a new id.
    pub activity_id: String,
    /// Coarse wallet-relative activity type; no amounts or counterparties.
    pub kind: TransactionKind,
    /// Coarse settlement state. Vault history is confirmed only.
    pub status: TransactionStatus,
}
/// Wallet-relative activity type, without the payment amount or recipient.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransactionKind {
    Incoming,
    Outgoing,
    SelfTransfer,
}
/// Coarse settlement state of a history row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransactionStatus {
    Confirmed,
    /// Spark only: not yet settled.
    Pending,
    /// Spark only: did not complete.
    Failed,
}
/// Bounded history result without amounts, addresses, scripts or labels.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct History {
    /// Opaque identity of the authorized wallet.
    pub wallet_id: String,
    /// True for Vault history, which excludes unconfirmed transactions. False
    /// for Spark history, whose rows can also be pending or failed.
    pub confirmed_only: bool,
    /// At most the requested limit of the most recent rows, newest first.
    pub transactions: Vec<Transaction>,
}
/// Deterministic signing-path structure, not proof of present spend eligibility.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PolicyPath {
    /// Required signatures for this path.
    pub threshold: usize,
    /// Policy key count, not independently verified people or devices.
    pub key_count: usize,
    /// Relative recovery delay in blocks; zero for the primary path.
    pub relative_delay_blocks: u16,
}
/// Public policy analysis without descriptors, extended keys or signing material.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Policy {
    /// Opaque identity of the authorized wallet.
    pub wallet_id: String,
    /// Whether these fields come from deterministic descriptor analysis.
    pub deterministic: bool,
    /// Script category, currently `p2tr` or `p2wsh`.
    pub script_type: String,
    /// Primary signing path without a recovery delay.
    pub primary: PolicyPath,
    /// Recovery paths and their relative block delays.
    pub recovery: Vec<PolicyPath>,
}
/// Closed result vocabulary crossing the authenticated desktop IPC boundary.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data")]
pub enum Response {
    /// Authorized-wallet metadata.
    List(WalletList),
    /// Authorized-wallet balance snapshot.
    Summary(Summary),
    /// Authorized-wallet recent history.
    History(History),
    /// Authorized-wallet deterministic policy summary.
    Policy(Policy),
    /// Session-only topology proposal, not a descriptor or created wallet.
    Proposal(proposal::Proposal),
    /// Unsigned native transaction summary, never the complete PSBT.
    Transaction(transaction::Prepared),
}
/// Sanitized boundary errors that never carry raw daemon or credential details.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Error {
    /// Missing, invalid, expired, revoked or out-of-scope authorization.
    AccessDenied,
    /// The wallet, session, transport or bounded read is unavailable.
    Unavailable,
    /// Arguments or a frame violate the closed request contract.
    InvalidInput,
    /// This session already holds a different proposal; no second draft was made.
    ProposalConflict,
    /// A successful request identity cannot be reused for different transaction input.
    TransactionConflict,
    /// The wallet cannot fund the requested recipients and fee.
    InsufficientFunds,
    /// Actual total fee exceeds the explicitly supplied ceiling.
    FeeLimitExceeded,
    /// Measured sat/vB, rounded up, exceeds the explicitly supplied rate.
    FeeRateExceeded,
}
impl Error {
    /// Return the stable machine-readable code exposed in MCP tool errors.
    pub fn code(self) -> &'static str {
        match self {
            Self::AccessDenied => "access_denied",
            Self::Unavailable => "wallet_unavailable",
            Self::InvalidInput => "invalid_input",
            Self::ProposalConflict => "proposal_conflict",
            Self::TransactionConflict => "transaction_conflict",
            Self::InsufficientFunds => "insufficient_funds",
            Self::FeeLimitExceeded => "fee_limit_exceeded",
            Self::FeeRateExceeded => "fee_rate_exceeded",
        }
    }
}
/// The desktop supplies this closed service; credentials never reach it.
/// The historical name includes reads and bounded unsigned preparation. A
/// separately authorized transaction service may reserve a change index through
/// the wallet engine; it cannot save, sign or broadcast. IPC distinguishes scopes.
pub trait Reader: Send + Sync + 'static {
    /// Handle an already-authorized typed read or session-only draft request.
    ///
    /// The IPC server checks the grant before and after this future completes;
    /// implementations return only the minimized response types above.
    fn read(
        &self,
        request: Request,
    ) -> Pin<Box<dyn Future<Output = Result<Response, Error>> + Send + '_>>;
}

#[cfg(test)]
mod wire_tests {
    use super::*;
    use serde_json::json;

    /// Vault summaries keep the exact pre-Spark field set on the wire.
    #[test]
    fn vault_summary_keeps_its_legacy_wire_shape() {
        let summary = Summary {
            wallet_id: "w".into(),
            network: "regtest".into(),
            balances: Balances::Vault {
                confirmed_sats: 1,
                unconfirmed_sats: 2,
                available_sats: 3,
            },
            sync_state: "synced".into(),
        };
        let value = serde_json::to_value(&summary).unwrap();
        assert_eq!(
            value,
            json!({"wallet_id":"w","network":"regtest","wallet_type":"vault",
                "confirmed_sats":1,"unconfirmed_sats":2,"available_sats":3,"sync_state":"synced"})
        );
        assert_eq!(serde_json::from_value::<Summary>(value).unwrap(), summary);
    }

    /// USDB travels as its own asset in base units; the satoshi field holds
    /// only Bitcoin and no asset entry carries a satoshi-named field.
    #[test]
    fn spark_summary_reports_usdb_as_a_separate_asset() {
        let summary = Summary {
            wallet_id: "s".into(),
            network: "bitcoin".into(),
            balances: Balances::Spark {
                balance_sats: 21_000,
                assets: vec![AssetAmount {
                    asset: Asset::Usdb,
                    base_units: "340282366920938463463374607431768211455".into(),
                    decimals: 6,
                    ticker: "USDB".into(),
                }],
            },
            sync_state: "syncing".into(),
        };
        let value = serde_json::to_value(&summary).unwrap();
        assert_eq!(
            value,
            json!({"wallet_id":"s","network":"bitcoin","wallet_type":"spark","balance_sats":21000,
                "assets":[{"asset":"usdb","base_units":"340282366920938463463374607431768211455",
                    "decimals":6,"ticker":"USDB"}],"sync_state":"syncing"})
        );
        for key in value["assets"][0].as_object().unwrap().keys() {
            assert!(!key.contains("sat"), "{key}");
        }
        assert_eq!(serde_json::from_value::<Summary>(value).unwrap(), summary);
    }

    /// MCP output schemas stay a single root object, and every advertised
    /// wallet type and status is a closed enum value.
    #[test]
    fn summary_and_history_schemas_are_closed_objects() {
        let summary = serde_json::to_value(schemars::schema_for!(Summary)).unwrap();
        assert_eq!(summary["type"], "object");
        let text = summary.to_string();
        for needle in [
            "\"vault\"",
            "\"spark\"",
            "balance_sats",
            "base_units",
            "confirmed_sats",
        ] {
            assert!(text.contains(needle), "{needle}: {text}");
        }
        let statuses: Vec<_> = [
            TransactionStatus::Confirmed,
            TransactionStatus::Pending,
            TransactionStatus::Failed,
        ]
        .iter()
        .map(|s| serde_json::to_value(s).unwrap())
        .collect();
        assert_eq!(
            statuses,
            [json!("confirmed"), json!("pending"), json!("failed")]
        );
        let history = serde_json::to_value(schemars::schema_for!(History)).unwrap();
        assert_eq!(history["type"], "object");
    }
}
