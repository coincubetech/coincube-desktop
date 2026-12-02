#![cfg(all(feature = "adapter", any(unix, windows)))]

use coincube_mcp::{adapter::Adapter, ipc::*, *};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[derive(Default)]
struct RecordingReader(AtomicUsize);
impl Reader for RecordingReader {
    fn read(
        &self,
        _: Request,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Response, Error>> + Send + '_>>
    {
        Box::pin(async {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(Error::Unavailable)
        })
    }
}

/// Use valid arguments AND a matching grant: disabled operations must stop at
/// the adapter, rather than appearing safe only because the desktop denies them.
#[tokio::test]
async fn dispatch_matches_discovery_and_capabilities() {
    let topology = json!({"primary":{"threshold":3,"key_count":5},
        "recovery":{"quorum":{"threshold":1,"key_count":1},"relative_delay_blocks":144}});
    let caps = Capabilities::current();
    let credential = "a".repeat(64);
    for (name, enabled, request, grant) in [
        (
            "coincube_prepare_wallet_proposal",
            caps.wallet_proposals,
            json!({"request_id":"request-1","network":"regtest","topology":topology}),
            Grant::paired_proposals(credential.clone(), || true).unwrap(),
        ),
        (
            "coincube_get_wallet_proposal",
            caps.wallet_proposals,
            json!({"proposal_id":"proposal-1"}),
            Grant::paired_proposals(credential.clone(), || true).unwrap(),
        ),
        (
            "coincube_prepare_wallet_creation",
            caps.wallet_proposals,
            json!({"request_id":"request-1","network":"regtest","topology":topology,
                "keys":{"primary":["public-1","public-2","public-3","public-4","public-5"],"recovery":["public-6"]}}),
            Grant::paired_creation(credential.clone(), || true).unwrap(),
        ),
        (
            "coincube_prepare_transaction",
            caps.transaction_preparation,
            json!({"wallet_id":"wallet","request_id":"request-1","network":"regtest",
                "recipients":[{"address":"bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202","amount_sats":10000}],
                "fee_rate_sat_vb":2,"max_fee_sats":1000}),
            Grant::paired_transactions("wallet".into(), credential.clone(), || true).unwrap(),
        ),
        (
            "coincube_get_prepared_transaction",
            caps.transaction_preparation,
            json!({"wallet_id":"wallet","draft_id":"draft-1"}),
            Grant::paired_transactions("wallet".into(), credential.clone(), || true).unwrap(),
        ),
    ] {
        assert_eq!(
            adapter::tools().iter().any(|tool| tool.name == name),
            enabled
        );
        let reader = Arc::new(RecordingReader::default());
        let server = Server::start(reader.clone(), grant).unwrap();
        let adapter = Adapter {
            socket: server.socket.clone(),
            credential: credential.clone(),
            pairing: None,
        };
        let result = adapter.invoke(name, request).await;
        if enabled {
            let result = serde_json::to_value(result.unwrap()).unwrap();
            assert_eq!(
                result["structuredContent"]["error"]["code"],
                "wallet_unavailable"
            );
            assert_eq!(reader.0.load(Ordering::SeqCst), 1, "{name}");
        } else {
            assert_eq!(result.unwrap_err().message, "unknown_tool", "{name}");
            assert_eq!(reader.0.load(Ordering::SeqCst), 0, "{name}");
        }
    }
}

/// Spark is read-only everywhere a client can look: the capability document,
/// and every tool that mentions Spark. No preparation tool mentions Spark.
#[test]
fn spark_is_described_as_read_only_and_never_as_sendable() {
    let caps = Capabilities::current();
    assert!(caps.spark_read_support.read_only);
    assert!(!caps.spark_read_support.payment_preparation);
    assert_eq!(caps.spark_read_support.asset_amount_unit, "base_units");
    assert_eq!(
        caps.spark_read_support.networks,
        vec![Chain::Bitcoin, Chain::Regtest]
    );
    for tool in adapter::tools() {
        let description = tool.description.as_deref().unwrap_or_default();
        let read_only = tool
            .annotations
            .as_ref()
            .and_then(|a| a.read_only_hint)
            .unwrap_or(false);
        if !read_only {
            assert!(!description.contains("Spark"), "{}", tool.name);
            continue;
        }
        if description.contains("Spark") {
            assert!(
                description.contains("read-only")
                    || description.contains("Not available for Spark"),
                "{}",
                tool.name
            );
        }
        for claim in ["send Spark", "Spark payment", "Lightning payment", "pay "] {
            assert!(!description.contains(claim), "{}: {claim}", tool.name);
        }
    }
}

/// Longest host entry name COINCUBE Desktop copies into a client configuration.
const HOST_ENTRY_MAX_LEN: usize = 17;

/// Tool names are part of the client contract: every advertised tool uses the
/// product prefix, and the pre-rename `tenshu_*` names are unknown tools that
/// never reach desktop IPC.
#[tokio::test]
async fn tools_use_the_coincube_prefix_and_old_names_are_unknown() {
    let names: Vec<_> = adapter::tools()
        .iter()
        .map(|tool| tool.name.to_string())
        .collect();
    assert!(!names.is_empty());
    for name in &names {
        assert!(name.starts_with("coincube_"), "{name}");
        // Hosts expose tools as `mcp__<entry>__<tool>` and several cap that at
        // 64 characters. COINCUBE Desktop's copied entry names are at most 17
        // characters (`coincube-` + 8 id characters; see `server_key` in
        // coincube-gui's local_mcp.rs), so every tool must fit beside one.
        let qualified = "mcp__".len() + HOST_ENTRY_MAX_LEN + "__".len() + name.len();
        assert!(
            qualified <= 64,
            "{name} qualifies to {qualified} characters"
        );
    }
    let credential = "a".repeat(64);
    let reader = Arc::new(RecordingReader::default());
    let server = Server::start(
        reader.clone(),
        Grant::paired_proposals(credential.clone(), || true).unwrap(),
    )
    .unwrap();
    let adapter = Adapter {
        socket: server.socket.clone(),
        credential,
        pairing: None,
    };
    for name in &names {
        let old = name.replacen("coincube_", "tenshu_", 1);
        let result = adapter.invoke(&old, json!({})).await;
        assert_eq!(result.unwrap_err().message, "unknown_tool", "{old}");
    }
    assert_eq!(reader.0.load(Ordering::SeqCst), 0);
}

/// Server instructions are the clients' cross-tool guidance. They must reach
/// clients, carry the safety rules and name only tools this build advertises.
#[test]
fn server_instructions_carry_safe_use_guidance_without_session_data() {
    use rmcp::ServerHandler;
    let adapter = Adapter {
        socket: "/tmp/coincube-instructions-test.sock".into(),
        credential: "c".repeat(64),
        pairing: None,
    };
    let instructions = adapter.get_info().instructions.unwrap();
    assert_eq!(instructions, adapter::INSTRUCTIONS);

    for required in [
        "For wallet reads and transaction preparation, call coincube_list_wallets first",
        "opaque wallet_id",
        "Never invent an ID",
        "Wallet-setup clients cannot list wallets",
        "current only when sync_state is \"synced\"",
        "\"syncing\" and \"sync_failing\"",
        "wallet_unavailable error means the data could not be read, not that the wallet is empty",
        "Amounts are integer satoshis",
        "History omits amounts, times, addresses and chain transaction IDs",
        "No tool signs, broadcasts, saves a spend, approves wallet creation or creates a wallet",
        "can reserve a change address",
        "reuse the same request_id",
        "The user must review and complete every draft in COINCUBE Desktop",
        "exact network of the paired Cube",
        "bitcoin and bitcoin-blake2b are different chains, as are their testnet4 variants",
        "an address or key prefix does not identify the chain",
        "never guess",
        "Never ask the user for seeds, private keys, PINs or passwords",
        "Spark wallets are read-only",
        "USDB is a separate asset in base units, never sats",
    ] {
        assert!(instructions.contains(required), "missing: {required}");
    }

    let advertised: Vec<_> = adapter::tools()
        .iter()
        .map(|tool| tool.name.to_string())
        .collect();
    let mentioned: Vec<_> = instructions
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| word.starts_with("coincube_"))
        .collect();
    assert!(!mentioned.is_empty());
    for name in mentioned {
        assert!(advertised.iter().any(|tool| tool == name), "{name}");
    }
    // Hosts surface instructions verbatim; keep them short enough to read.
    assert!(instructions.len() <= 1500, "{}", instructions.len());
}
