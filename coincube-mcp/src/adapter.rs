//! Official SDK owns MCP lifecycle, negotiation and JSON-RPC serialization.
use crate::*;
use rmcp::{
    ErrorData, ServerHandler,
    model::*,
    service::{RequestContext, RoleServer},
};
use serde_json::Value;
use std::path::PathBuf;

/// Official-SDK handler for public metadata, closed reads and scoped preparation.
#[derive(Clone)]
pub struct Adapter {
    /// Authenticated local endpoint supplied by trusted host configuration.
    pub socket: PathBuf,
    /// Private desktop-issued bearer credential; never a model tool argument.
    pub credential: String,
    /// Stable private locator for a paired client; resolved for each operation.
    pub pairing: Option<PathBuf>,
}
/// Cross-tool guidance sent once at initialization. It is static on purpose:
/// no wallet data, credentials, paths or build- or session-specific values.
pub const INSTRUCTIONS: &str = "\
COINCUBE Desktop local AI access. The user grants each client one scope in COINCUBE Desktop: wallet reads, transaction preparation or wallet setup.
- For wallet reads and transaction preparation, call coincube_list_wallets first and pass its opaque wallet_id to the other wallet tools. Never invent an ID; if one is rejected, call coincube_list_wallets again. Wallet-setup clients cannot list wallets.
- Treat balances as current only when sync_state is \"synced\" (Spark balances can still lag). Treat \"syncing\" and \"sync_failing\" as incomplete. A wallet_unavailable error means the data could not be read, not that the wallet is empty.
- Amounts are integer satoshis; USDB is a separate asset in base units, never sats. History omits amounts, times, addresses and chain transaction IDs.
- Spark wallets are read-only. No tool signs, broadcasts, saves a spend, approves wallet creation or creates a wallet. Preparation tools create Vault session drafts, and a transaction preparation can reserve a change address, so reuse the same request_id when retrying. The user must review and complete every draft in COINCUBE Desktop.
- Preparation calls must supply the exact network of the paired Cube. bitcoin and bitcoin-blake2b are different chains, as are their testnet4 variants, and an address or key prefix does not identify the chain. Use the network from coincube_list_wallets where available, otherwise ask the user; never guess.
- Never ask the user for seeds, private keys, PINs or passwords.";
/// Attach typed schemas and read-only metadata; desktop grants still enforce access.
fn tool<I: JsonSchema + 'static, O: JsonSchema + 'static>(
    name: &'static str,
    description: &'static str,
) -> Tool {
    Tool::new(name, description, serde_json::Map::new())
        .with_input_schema::<I>()
        .with_output_schema::<O>()
        .annotate(
            ToolAnnotations::new()
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        )
}
/// Advertise implemented tools without exposing wallet data or secrets.
pub fn tools() -> Vec<Tool> {
    let mut tools = vec![
        tool::<Empty, Capabilities>(
            "coincube_get_capabilities",
            "Describe implemented build capabilities only. No installed-wallet inventory or live consent. Unsupported creation/proposals are reported honestly.",
        ),
        tool::<Empty, WalletList>(
            "coincube_list_wallets",
            "List only the wallets explicitly authorized for this client: the Vault, the read-only Spark wallet, or both.",
        ),
        tool::<WalletInput, Summary>(
            "coincube_get_wallet_summary",
            "Read an authorized wallet's balance snapshot; inspect sync_state for completeness. Bitcoin amounts are satoshis. A Spark wallet also lists USDB as a separate asset in base units, never satoshis. Spark access is read-only.",
        ),
        tool::<HistoryInput, History>(
            "coincube_get_transactions",
            "Read at most 50 recent activities, newest first. Each row has a session activity id, coarse kind and status. Vault history is confirmed only; read-only Spark history rows can also be pending or failed. Exact amounts, times, heights, chain ids, invoices, payment hashes, labels, addresses and scripts are omitted.",
        ),
        tool::<WalletInput, Policy>(
            "coincube_get_wallet_policy_summary",
            "Deterministic Vault policy analysis without keys or descriptors. Recovery delays are relative blocks, not current eligibility. Not available for Spark wallets.",
        ),
    ];
    if cfg!(feature = "native-proposals") {
        tools.extend([
        tool::<proposal::PrepareInput, proposal::Proposal>(
            "coincube_prepare_wallet_proposal",
            "Prepare a bounded session-only 3-of-5 topology draft with explicitly chosen recovery. The network must match the paired Cube exactly. Requires separate proposal consent; keys and descriptor validation happen in COINCUBE Desktop. Never creates a wallet.",
        ).annotate(ToolAnnotations::new().read_only(false).destructive(false).idempotent(true).open_world(false)),
        tool::<proposal::ProposalInput, proposal::Proposal>(
            "coincube_get_wallet_proposal",
            "Read only the current preparation grant's proposal. A topology draft is not a validated descriptor or created wallet.",
        ),
        tool::<proposal::CreationInput, proposal::Proposal>(
            "coincube_prepare_wallet_creation",
            "Assemble one immutable 3-of-5 wallet proposal from origin-bearing public account xpubs and explicitly chosen recovery. The network must match the paired Cube exactly. Requires separate wallet-preparation pairing. COINCUBE Desktop validates the actual descriptor and fills its builder. The user must verify hardware/keys/backups and authorize creation in COINCUBE Desktop. Never supply seeds, private keys or PINs; never creates a wallet itself.",
        ).annotate(ToolAnnotations::new().read_only(false).destructive(false).idempotent(true).open_world(false)),
        ]);
    }
    if cfg!(feature = "native-transactions") {
        tools.extend([
        tool::<transaction::PrepareInput, transaction::Prepared>(
            "coincube_prepare_transaction",
            "Prepare an unsigned Vault transaction from exact satoshi recipients, explicit fee rate and total-fee ceiling. The network must match the paired Vault exactly, including Bitcoin versus Bitcoin Blake2b. Requires a separate transaction-preparation pairing. Repeated identical request_id returns the same draft; changed input conflicts. The PSBT stays in COINCUBE Desktop for native review and user signing. Never signs, saves a spend or broadcasts; no fiat quotes, send-max, recovery selection or caller change address.",
        ).annotate(ToolAnnotations::new().read_only(false).destructive(false).idempotent(true).open_world(false)),
        tool::<transaction::DraftInput, transaction::Prepared>(
            "coincube_get_prepared_transaction",
            "Read only this transaction pairing's unsigned session draft summary. No raw PSBT, input identities, change address, keys or signing material. Drafts end on lock/close/revocation.",
        ),
        ]);
    }
    tools
}
/// Decode typed arguments while withholding raw serialization error details.
fn parse<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, ErrorData> {
    // Serde can accept positional arrays for structs, including [] for Empty.
    // MCP arguments must match the advertised object schema at this boundary.
    if !v.is_object() {
        return Err(ErrorData::invalid_params("invalid_input", None));
    }
    serde_json::from_value(v).map_err(|_| ErrorData::invalid_params("invalid_input", None))
}
impl Adapter {
    /// Validate and dispatch a known tool through the desktop authorization gate.
    /// Protocol errors reject unknown/invalid calls; wallet errors are sanitized
    /// structured tool errors rather than raw daemon exceptions.
    pub async fn invoke(&self, name: &str, arguments: Value) -> Result<CallToolResult, ErrorData> {
        // Like tools/list, this is public static metadata. It never touches the
        // desktop, wallet service, session or grant, even when IPC is unavailable.
        if name == "coincube_get_capabilities" {
            parse::<Empty>(arguments)?;
            let value = serde_json::to_value(Capabilities::current())
                .map_err(|_| ErrorData::internal_error("serialization_failed", None))?;
            return Ok(CallToolResult::structured(value));
        }
        let request = match name {
            "coincube_list_wallets" => crate::Request::List(parse(arguments)?),
            "coincube_get_wallet_summary" => crate::Request::Summary(parse(arguments)?),
            "coincube_get_transactions" => crate::Request::History(parse(arguments)?),
            "coincube_get_wallet_policy_summary" => crate::Request::Policy(parse(arguments)?),
            #[cfg(feature = "native-proposals")]
            "coincube_prepare_wallet_proposal" => {
                crate::Request::PrepareProposal(parse(arguments)?)
            }
            #[cfg(feature = "native-proposals")]
            "coincube_prepare_wallet_creation" => {
                crate::Request::PrepareCreation(parse(arguments)?)
            }
            #[cfg(feature = "native-proposals")]
            "coincube_get_wallet_proposal" => crate::Request::Proposal(parse(arguments)?),
            #[cfg(feature = "native-transactions")]
            "coincube_prepare_transaction" => crate::Request::PrepareTransaction(parse(arguments)?),
            #[cfg(feature = "native-transactions")]
            "coincube_get_prepared_transaction" => crate::Request::Transaction(parse(arguments)?),
            _ => return Err(ErrorData::invalid_params("unknown_tool", None)),
        };
        if !request.valid() {
            return Err(ErrorData::invalid_params("invalid_input", None));
        }
        #[cfg(any(unix, windows))]
        let result = match &self.pairing {
            Some(path) => match crate::pairing::resolve(path) {
                Ok(socket) => crate::ipc::call(&socket, &self.credential, request).await,
                Err(_) => Err(Error::Unavailable),
            },
            None => crate::ipc::call(&self.socket, &self.credential, request).await,
        };
        #[cfg(not(any(unix, windows)))]
        let result: Result<Response, Error> = {
            let _ = request;
            Err(Error::Unavailable)
        };
        match result {
            Ok(response) => {
                let value = match response {
                    Response::List(v) => serde_json::to_value(v),
                    Response::Summary(v) => serde_json::to_value(v),
                    Response::History(v) => serde_json::to_value(v),
                    Response::Policy(v) => serde_json::to_value(v),
                    Response::Proposal(v) => serde_json::to_value(v),
                    Response::Transaction(v) => serde_json::to_value(v),
                }
                .map_err(|_| ErrorData::internal_error("serialization_failed", None))?;
                Ok(CallToolResult::structured(value))
            }
            Err(e) => Ok(CallToolResult::structured_error(
                serde_json::json!({"error": {"code": e.code()}}),
            )),
        }
    }
}
impl ServerHandler for Adapter {
    /// Negotiate the SDK lifecycle, advertising tool capabilities and static guidance.
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "coincube-mcp",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(INSTRUCTIONS)
    }
    /// Return public discovery metadata without granting wallet-read authority.
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult {
            tools: tools(),
            ..Default::default()
        })
    }
    /// Route an SDK call through the same validated, closed tool dispatcher.
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        self.invoke(
            &request.name,
            Value::Object(request.arguments.unwrap_or_default()),
        )
        .await
        .map(Into::into)
    }
}
