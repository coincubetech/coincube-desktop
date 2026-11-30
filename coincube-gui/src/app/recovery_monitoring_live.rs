//! Explicit live QA participant. No synthetic coins/tips and no product hook.
use super::*;
use crate::services::{coincube::InheritanceEnvelopeWire, inheritance};
use bitcoin::{
    bip32::Xpub,
    hashes::{sha256, Hash},
    secp256k1::{PublicKey, Secp256k1, SecretKey},
};
use coincube_core::descriptors::{CoincubeDescriptor, CoincubePolicy, PathInfo};
use iced::futures::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    convert::TryFrom,
    io::Read,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    str::FromStr,
};
use zeroize::Zeroize;

const CSV: u16 = 144;
const ACCOUNT_PATH: &str = "m/48h/1h/0h/2h";

fn stable_tip(
    before_height: i32,
    after_height: i32,
    before_hash: &bitcoin::BlockHash,
    after_hash: &bitcoin::BlockHash,
) -> bool {
    before_height == after_height && before_hash == after_hash
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    nonce: uuid::Uuid,
    directory: PathBuf,
    operation: Operation,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    Prepare {
        owner_key: String,
        heir_key: String,
    },
    SealXpub {
        recipient_pubkey: String,
        xpub: String,
        cube_id: u64,
    },
    SealDescriptor {
        descriptor: String,
        cube_uuid: String,
        cube_id: u64,
        key_id: u64,
        heir_xpub: String,
    },
    OpenDescriptor {
        envelope: InheritanceEnvelopeWire,
        cube_id: u64,
        key_id: u64,
        child_secret: String,
    },
    Report {
        descriptor: String,
        cube_uuid: String,
        cube_id: u64,
        vault_id: u64,
        owner_id: u64,
        owner_token: String,
        funding: Funding,
        funding_block_hash: bitcoin::BlockHash,
    },
}

impl Drop for Operation {
    fn drop(&mut self) {
        match self {
            Self::Report { owner_token, .. } => owner_token.zeroize(),
            Self::OpenDescriptor { child_secret, .. } => child_secret.zeroize(),
            _ => (),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Funding {
    outpoint: bitcoin::OutPoint,
    height: i32,
    value: u64,
}

fn funded_snapshot(
    info: &crate::daemon::model::GetInfoResult,
    coins: &[crate::daemon::model::Coin],
    expected: &Funding,
) -> bool {
    let owned: Vec<_> = coins
        .iter()
        .filter(|coin| coin.spend_info.is_none() && crate::daemon::model::coin_is_owned(coin))
        .collect();
    info.chain_id == Some(crate::chain::ChainId::Testnet4)
        && info.network == bitcoin::Network::Testnet4
        && info.sync == 1.0
        && info.block_height >= expected.height
        && expected.height > 0
        && info.refused_reorg_depth.is_none()
        && !info.chain_divergence
        && !info.history_sync.full_scan_in_progress
        && info.history_sync.full_scan_completed_at.is_some()
        && info.history_sync.last_failure.is_none()
        && owned.len() == 1
        && owned[0].outpoint == expected.outpoint
        && owned[0].block_height == Some(expected.height)
        && owned[0].amount.to_sat() == expected.value
}

fn stable_coins(
    before: &[crate::daemon::model::Coin],
    after: &[crate::daemon::model::Coin],
) -> bool {
    serde_json::to_value(before).unwrap() == serde_json::to_value(after).unwrap()
}

fn pinned_chain_sample(
    tip_before: bitcoin::BlockHash,
    funding: bitcoin::BlockHash,
    tip_after: bitcoin::BlockHash,
    expected_tip: bitcoin::BlockHash,
    expected_funding: bitcoin::BlockHash,
) -> bool {
    tip_before == expected_tip && tip_after == expected_tip && funding == expected_funding
}

async fn explorer_hash(
    client: &reqwest::Client,
    base: &str,
    height: i32,
) -> Result<bitcoin::BlockHash, String> {
    let mut response = client
        .get(format!("{base}/block-height/{height}"))
        .send()
        .await
        .map_err(|_| "live chain lookup unavailable")?
        .error_for_status()
        .map_err(|_| "live chain lookup refused")?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "live chain body unavailable")?
    {
        if bytes.len() + chunk.len() > 128 {
            return Err("live chain hash response exceeds bound".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    let value = std::str::from_utf8(&bytes)
        .map_err(|_| "live chain hash is not text")?
        .trim();
    bitcoin::BlockHash::from_str(value).map_err(|_| "live chain hash is malformed".into())
}

async fn funding_on_daemon_chain(
    client: &reqwest::Client,
    height: i32,
    tip: bitcoin::BlockHash,
    funding: &Funding,
    funding_hash: bitcoin::BlockHash,
) -> bool {
    // The daemon exposes its actual tip hash, not a historical-hash RPC. Bind
    // each explorer's funding-height mapping to that same canonical tip on
    // both sides of the read; neither a same-height reorg nor another chain
    // may turn the pinned funding block into a different block before POST.
    for base in [
        "https://mempool.space/testnet4/api",
        "https://blockstream.info/testnet4/api",
    ] {
        let sample = async {
            let before = explorer_hash(client, base, height).await?;
            let at_funding = explorer_hash(client, base, funding.height).await?;
            let after = explorer_hash(client, base, height).await?;
            Ok::<_, String>(pinned_chain_sample(
                before,
                at_funding,
                after,
                tip,
                funding_hash,
            ))
        }
        .await;
        if sample != Ok(true) {
            return false;
        }
    }
    true
}

fn verified_heartbeat(body: &[u8], expected: u32) -> u32 {
    let request: Value = serde_json::from_slice(body).expect("heartbeat must contain JSON");
    assert_eq!(request["network"], "bitcoin-testnet4");
    assert!(request["computedAt"].as_str().is_some());
    let observed = request["earliestRecoveryHeight"]
        .as_u64()
        .expect("heartbeat height must be an integer");
    assert_eq!(
        observed,
        u64::from(expected),
        "actual heartbeat recovery height differs from pinned funding + CSV"
    );
    u32::try_from(observed).unwrap()
}

async fn relay_heartbeat(
    listener: tokio::net::TcpListener,
    cube_id: u64,
    expected: u32,
    expected_bearer: zeroize::Zeroizing<String>,
    upstream_base: String,
) -> u32 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Only this test participant's one approved heartbeat is relayed. Capture
    // and validate the normal task's real request bytes before forwarding any
    // mutation. Never persist or print the bearer/header buffer.
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut headers = zeroize::Zeroizing::new(Vec::new());
    while !headers.ends_with(b"\r\n\r\n") {
        assert!(headers.len() < 16384, "heartbeat headers exceed bound");
        let mut byte = [0];
        socket.read_exact(&mut byte).await.unwrap();
        headers.extend_from_slice(&byte);
    }
    let header_text = std::str::from_utf8(&headers).unwrap();
    let mut lines = header_text.split("\r\n");
    let route = format!("/api/v1/connect/cubes/{cube_id}/vault/heartbeat");
    assert_eq!(lines.next().unwrap(), format!("POST {route} HTTP/1.1"));
    let mut length = None;
    let mut authorization = None;
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .expect("heartbeat header must have a value");
        if name.eq_ignore_ascii_case("content-length") {
            assert!(length.is_none(), "duplicate heartbeat length");
            length = Some(value.trim().parse::<usize>().unwrap());
        } else if name.eq_ignore_ascii_case("authorization") {
            assert!(authorization.is_none(), "duplicate heartbeat authorization");
            authorization = Some(value.trim());
        } else {
            assert!(
                !name.eq_ignore_ascii_case("transfer-encoding"),
                "heartbeat must have a bounded body"
            );
        }
    }
    let authorization = authorization.expect("heartbeat needs owner authorization");
    assert!(
        authorization == expected_bearer.as_str(),
        "heartbeat owner authorization changed"
    );
    let length = length.expect("heartbeat must have a body length");
    assert!(length <= 65536, "heartbeat body exceeds bound");
    let mut body = vec![0; length];
    socket.read_exact(&mut body).await.unwrap();
    let observed = verified_heartbeat(&body, expected);
    let response = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap()
        .post(format!("{upstream_base}{route}"))
        .header(reqwest::header::AUTHORIZATION, authorization)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    // The product caller only needs acceptance status. Do not persist or
    // expose response bodies in a fixture log on an unexpected server error.
    socket
        .write_all(
            format!("HTTP/1.1 {status} QA relay\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    socket.shutdown().await.unwrap();
    assert!((200..300).contains(&status), "live heartbeat was refused");
    observed
}

async fn report(directory: &std::path::Path, operation: &Operation) -> Value {
    let Operation::Report {
        descriptor,
        cube_uuid,
        cube_id,
        vault_id,
        owner_id,
        owner_token,
        funding,
        funding_block_hash,
    } = operation
    else {
        unreachable!()
    };
    let chain = crate::chain::ChainId::Testnet4;
    let descriptor = CoincubeDescriptor::from_str(descriptor).unwrap();
    let wallet = Arc::new(Wallet::new(descriptor.clone()).with_chain(chain));
    assert_eq!(wallet.recovery_timelock(), Some(CSV));
    let mut client =
        crate::services::coincube::CoincubeClient::with_base_url("https://api.coincube.io".into());
    client.set_token(owner_token);
    let user = client.get_user().await.unwrap();
    assert_eq!(u64::from(user.id), *owner_id);
    let plan = client.get_connect_plan().await.unwrap();
    assert!(
        plan.entitlements.recovery_alerts,
        "live owner lost Estate entitlement before reporting"
    );
    let status = client.get_vault_monitoring(*cube_id).await.unwrap();
    let daemon_root = directory.join("watch-only-daemon");
    std::fs::create_dir_all(&daemon_root).unwrap();
    std::fs::set_permissions(&daemon_root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config: coincubed::config::Config = serde_json::from_value(json!({
        "main_descriptor": descriptor.to_string(), "data_directory": daemon_root,
        "bitcoin_config": {"network": "testnet4", "poll_interval_secs": 18},
        "esplora_config": {"addr": "https://mempool.space/testnet4/api", "fallback_addr": "https://blockstream.info/testnet4/api"},
    })).unwrap();
    let chain_client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let daemon: Arc<dyn Daemon + Send + Sync> = Arc::new(EmbeddedDaemon::start(config).unwrap());
    daemon.request_sync().await.unwrap();
    let observed = tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            let before = daemon.get_info().await.unwrap();
            let before_hash = daemon.chain_tip_hash().await.unwrap();
            let coins = daemon.list_coins(&[], &[]).await.unwrap().coins;
            let info = daemon.get_info().await.unwrap();
            let tip_hash = daemon.chain_tip_hash().await.unwrap();
            let final_coins = daemon.list_coins(&[], &[]).await.unwrap().coins;
            if stable_tip(
                before.block_height,
                info.block_height,
                &before_hash,
                &tip_hash,
            ) && stable_coins(&coins, &final_coins)
                && funded_snapshot(&info, &final_coins, funding)
                && funding_on_daemon_chain(
                    &chain_client,
                    info.block_height,
                    tip_hash,
                    funding,
                    *funding_block_hash,
                )
                .await
            {
                let after = daemon.get_info().await.unwrap();
                let after_hash = daemon.chain_tip_hash().await.unwrap();
                let after_coins = daemon.list_coins(&[], &[]).await.unwrap().coins;
                if stable_tip(
                    info.block_height,
                    after.block_height,
                    &tip_hash,
                    &after_hash,
                ) && stable_coins(&final_coins, &after_coins)
                    && funded_snapshot(&after, &after_coins, funding)
                {
                    break (after, after_coins, after_hash);
                }
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    })
    .await;
    let (info, coins, tip_hash) = match observed {
        Ok(value) => value,
        Err(error) => {
            daemon.stop().await.unwrap();
            panic!("live funding snapshot not ready: {}", error)
        }
    };
    assert_eq!(info.descriptors.main, wallet.main_descriptor);
    let root = tempfile::tempdir().unwrap();
    let mut cube = settings::CubeSettings::new("QA T4 recovery".into(), chain);
    cube.id = cube_uuid.clone();
    let (mut app, _) = {
        let _guard = session::test_guard();
        shell_tests::bitcoin_app_with_settings(root.path(), cube)
    };
    app.wallet = Some(wallet);
    app.daemon = Some(daemon.clone());
    app.cache.fiat_chain = chain;
    app.cache.network = chain.bitcoin_network();
    app.cache.btcb2_server_enabled = false;
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    client.base_url = format!("http://{}", relay.local_addr().unwrap());
    let maturity = u32::try_from(funding.height)
        .unwrap()
        .checked_add(u32::from(CSV))
        .unwrap();
    let mut headers = reqwest::header::HeaderMap::new();
    let mut bearer = zeroize::Zeroizing::new(format!("Bearer {owner_token}"));
    headers.insert(
        reqwest::header::AUTHORIZATION,
        reqwest::header::HeaderValue::from_str(&bearer).unwrap(),
    );
    bearer.zeroize();
    client.client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .default_headers(headers)
        .build()
        .unwrap();
    // JoinSet aborts the owned relay/listener on every unwind or cancellation.
    let mut relays = tokio::task::JoinSet::new();
    relays.spawn(relay_heartbeat(
        relay,
        *cube_id,
        maturity,
        zeroize::Zeroizing::new(format!("Bearer {owner_token}")),
        // This endpoint is fixed by the live participant, never by stdin.
        "https://api.coincube.io".into(),
    ));
    app.panels.connect.account.install_admitted_client(client);
    app.panels.connect.account.user = Some(user);
    app.panels.connect.account.plan = Some(plan);
    app.panels.connect.account.step = state::connect::account::ConnectFlowStep::Dashboard;
    assert!(
        app.panels.connect.account.is_recovery_alerts_entitled(),
        "fresh QA owner needs actual Estate entitlement"
    );
    app.panels.connect.cube.server_cube_id = Some(*cube_id);
    let alerts = &mut app.panels.global_settings.recovery_alerts;
    alerts.loaded_once = true;
    alerts.vault_id = Some(*vault_id);
    alerts.status = Some(status);
    let before = chrono::Utc::now();
    let task = app.handle_daemon_cache(Ok(DaemonCache {
        blockheight: info.block_height,
        coins,
        ..DaemonCache::default()
    }));
    let mut stream =
        iced_runtime::task::into_stream(task).expect("live sync must publish heartbeat");
    let sent = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(action) = stream.next().await {
            if let iced_runtime::Action::Output(Message::RecoveryHeartbeatSent(result)) = action {
                return result.is_ok();
            }
        }
        false
    })
    .await;
    daemon.stop().await.unwrap();
    if !matches!(sent, Ok(true)) {
        relays.abort_all();
        while relays.join_next().await.is_some() {}
        panic!("actual live heartbeat was not accepted");
    }
    let observed_maturity = relays
        .join_next()
        .await
        .unwrap()
        .expect("heartbeat capture must finish");
    json!({"reported": true, "network": "bitcoin-testnet4", "cube_id": cube_id, "cube_uuid": cube_uuid,
           "tip": info.block_height, "tip_hash": tip_hash.to_string(), "funding_height": funding.height,
           "funding_outpoint": funding.outpoint.to_string(), "funding_value": funding.value,
           "funding_block_hash": funding_block_hash.to_string(),
           "maturity": observed_maturity, "csv": CSV,
           "started_at": before.to_rfc3339(), "finished_at": chrono::Utc::now().to_rfc3339()})
}

#[tokio::test]
#[ignore = "explicit live Testnet4 QA runner only; never part of ordinary cargo test"]
async fn participant() {
    assert_eq!(std::env::var("COINCUBE_RECOVERY_LIVE").as_deref(), Ok("1"));
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(1 << 20)
        .read_to_end(&mut raw)
        .unwrap();
    let request: Request = serde_json::from_slice(&raw).unwrap();
    assert_eq!(request.directory.canonicalize().unwrap(), request.directory);
    assert_eq!(
        std::fs::metadata(&request.directory)
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0
    );
    let result = match &request.operation {
        Operation::Prepare {
            owner_key,
            heir_key,
        } => {
            let descriptor = CoincubeDescriptor::new(
                CoincubePolicy::new_legacy(
                    PathInfo::Single(
                        coincube_core::miniscript::descriptor::DescriptorPublicKey::from_str(
                            owner_key,
                        )
                        .unwrap(),
                    ),
                    BTreeMap::from([(
                        CSV,
                        PathInfo::Single(
                            coincube_core::miniscript::descriptor::DescriptorPublicKey::from_str(
                                heir_key,
                            )
                            .unwrap(),
                        ),
                    )]),
                )
                .unwrap(),
            );
            let address = descriptor
                .receive_descriptor()
                .derive(
                    bitcoin::bip32::ChildNumber::from_normal_idx(0).unwrap(),
                    &Secp256k1::new(),
                )
                .address(bitcoin::Network::Testnet4);
            json!({"descriptor": descriptor.to_string(), "receive_address": address.to_string(), "csv": CSV,
                   "cube_encryption_path": crate::services::connect::crypto::cube_enc_key::cube_encryption_path(bitcoin::Network::Testnet4).to_string()})
        }
        Operation::SealXpub {
            recipient_pubkey,
            xpub,
            cube_id,
        } => {
            let recipient = PublicKey::from_str(recipient_pubkey).unwrap();
            let ephemeral = SecretKey::from_slice(&rand::random::<[u8; 32]>()).unwrap();
            let nonce = rand::random::<[u8; 12]>();
            let envelope = crate::services::connect::crypto::cube_enc_key::seal_to_cube_pubkey(
                &recipient,
                &ephemeral,
                &nonce,
                *cube_id,
                0,
                xpub.as_bytes(),
            )
            .unwrap();
            json!({"envelope": envelope})
        }
        Operation::SealDescriptor {
            descriptor,
            cube_uuid,
            cube_id,
            key_id,
            heir_xpub,
        } => {
            let wallet = Wallet::new(CoincubeDescriptor::from_str(descriptor).unwrap())
                .with_chain(crate::chain::ChainId::Testnet4);
            let blob = crate::app::state::settings::recovery_kit::descriptor_blob_from_wallet(
                &wallet, cube_uuid, "testnet4",
            )
            .unwrap();
            let bytes = serde_json::to_vec(&blob).unwrap();
            let envelope = inheritance::seal_to_xpub(
                &Xpub::from_str(heir_xpub).unwrap(),
                &format!("{ACCOUNT_PATH}/7000"),
                inheritance::ArtifactKind::Descriptor,
                *cube_id,
                *key_id,
                &bytes,
            )
            .unwrap();
            json!({"envelope": inheritance::envelope_to_wire(&envelope, *key_id), "plaintext_sha256": sha256::Hash::hash(&bytes).to_string()})
        }
        Operation::OpenDescriptor {
            envelope,
            cube_id,
            key_id,
            child_secret,
        } => {
            let envelope = inheritance::wire_to_envelope(envelope).unwrap();
            assert_eq!(
                envelope.artifact_kind,
                inheritance::ArtifactKind::Descriptor
            );
            let secret = zeroize::Zeroizing::new(hex::decode(child_secret).unwrap());
            let key = inheritance::ecies::keychain_shared_key(
                &SecretKey::from_slice(&secret).unwrap(),
                &PublicKey::from_slice(&envelope.ephemeral_pubkey).unwrap(),
            );
            let bytes =
                inheritance::open_with_shared_key(&key, &envelope, *cube_id, *key_id).unwrap();
            json!({"plaintext_sha256": sha256::Hash::hash(&bytes).to_string()})
        }
        Operation::Report { .. } => report(&request.directory, &request.operation).await,
    };
    let path = request
        .directory
        .join(format!("native-{}.json", request.nonce));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    serde_json::to_writer(
        &mut file,
        &json!({"nonce": request.nonce, "result": result}),
    )
    .unwrap();
    file.sync_all().unwrap();
}

#[test]
fn advancing_and_same_height_reorg_observations_cannot_form_a_report_tip() {
    let first = bitcoin::BlockHash::all_zeros();
    let next = bitcoin::BlockHash::from_byte_array([1; 32]);
    assert!(stable_tip(200005, 200005, &first, &first));
    assert!(!stable_tip(200005, 200006, &first, &next));
    assert!(!stable_tip(200005, 200005, &first, &next));
    assert!(!stable_tip(200006, 200005, &next, &first));
}

#[test]
fn live_report_requires_complete_exact_chain_and_confirmed_funding() {
    let root = tempfile::tempdir().unwrap();
    let (_, wallet) = {
        let _guard = session::test_guard();
        shell_tests::bitcoin_app(root.path())
    };
    let mut info = crate::daemon::model::GetInfoResult {
        version: "offline-guard-test".into(),
        network: bitcoin::Network::Testnet4,
        chain_id: Some(crate::chain::ChainId::Testnet4),
        block_height: 200005,
        sync: 1.0,
        descriptors: coincubed::commands::GetInfoDescriptors {
            main: wallet.main_descriptor.clone(),
        },
        imported_wallet: None,
        rescan_progress: None,
        refused_reorg_depth: None,
        chain_divergence: false,
        timestamp: 0,
        last_poll_timestamp: Some(1),
        history_sync: Default::default(),
        receive_index: 0,
        change_index: 0,
    };
    info.history_sync.full_scan_completed_at = Some(1);
    let mut coin = crate::daemon::model::Coin {
        amount: bitcoin::Amount::from_sat(10000),
        outpoint: bitcoin::OutPoint::null(),
        address: bitcoin::Address::from_str(
            "tb1qgpuzqmt7jgdk2t426e9uwfv68uyukh48nfq4qyl74rh0v8cn44rs4wnj68",
        )
        .unwrap()
        .assume_checked(),
        block_height: Some(200000),
        derivation_index: bitcoin::bip32::ChildNumber::from_normal_idx(0).unwrap(),
        is_change: false,
        spend_info: None,
        is_immature: false,
        is_from_self: false,
    };
    let expected = Funding {
        outpoint: coin.outpoint,
        height: 200000,
        value: 10000,
    };
    assert!(funded_snapshot(&info, &[coin.clone()], &expected));
    assert!(stable_coins(&[coin.clone()], &[coin.clone()]));
    let mut extra = coin.clone();
    extra.outpoint.vout = 0;
    extra.block_height = None;
    extra.is_from_self = true;
    assert!(!stable_coins(
        &[coin.clone()],
        &[coin.clone(), extra.clone()]
    ));
    assert!(!funded_snapshot(&info, &[coin.clone(), extra], &expected));
    assert!(
        !funded_snapshot(&info, &[], &expected),
        "empty-wallet fallback must never be live funding evidence"
    );
    coin.block_height = None;
    assert!(!funded_snapshot(&info, &[coin.clone()], &expected));
    coin.block_height = Some(200001);
    assert!(!funded_snapshot(&info, &[coin.clone()], &expected));
    coin.block_height = Some(200000);
    info.chain_id = Some(crate::chain::ChainId::BitcoinBlake2bTestnet4);
    assert!(
        !funded_snapshot(&info, &[coin.clone()], &expected),
        "shared testnet encoding is not chain identity"
    );
    info.chain_id = Some(crate::chain::ChainId::Testnet4);
    info.history_sync.full_scan_completed_at = None;
    assert!(
        !funded_snapshot(&info, &[coin], &expected),
        "partial history cannot supply the live report"
    );
}

#[test]
fn funding_block_binding_rejects_same_height_replacements_and_changed_tips() {
    let funding = bitcoin::BlockHash::from_byte_array([1; 32]);
    let tip = bitcoin::BlockHash::from_byte_array([2; 32]);
    let other = bitcoin::BlockHash::from_byte_array([3; 32]);
    assert!(pinned_chain_sample(tip, funding, tip, tip, funding));
    assert!(!pinned_chain_sample(tip, other, tip, tip, funding));
    assert!(!pinned_chain_sample(other, funding, tip, tip, funding));
    assert!(!pinned_chain_sample(tip, funding, other, tip, funding));
}

#[test]
fn live_report_reads_the_actual_heartbeat_height() {
    let body = serde_json::to_vec(&json!({
        "earliestRecoveryHeight": 200144, "network": "bitcoin-testnet4", "computedAt": "2026-11-30T00:00:00Z"
    })).unwrap();
    assert_eq!(verified_heartbeat(&body, 200144), 200144);
}

#[test]
#[should_panic(expected = "actual heartbeat recovery height differs")]
fn live_report_refuses_an_off_by_one_heartbeat_before_forwarding() {
    let body = serde_json::to_vec(&json!({
        "earliestRecoveryHeight": 200145, "network": "bitcoin-testnet4", "computedAt": "2026-11-30T00:00:00Z"
    })).unwrap();
    verified_heartbeat(&body, 200144);
}

#[tokio::test]
async fn heartbeat_relay_rejects_wrong_height_without_forwarding() {
    let upstream = httpmock::MockServer::start_async().await;
    let forwarded = upstream
        .mock_async(|when, then| {
            when.method(httpmock::Method::POST)
                .path("/api/v1/connect/cubes/7/vault/heartbeat");
            then.status(204);
        })
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = format!(
        "http://{}/api/v1/connect/cubes/7/vault/heartbeat",
        listener.local_addr().unwrap()
    );
    let task = tokio::spawn(relay_heartbeat(
        listener,
        7,
        200144,
        zeroize::Zeroizing::new("Bearer offline-only".into()),
        upstream.base_url(),
    ));
    let result = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(2)).build().unwrap()
        .post(local).bearer_auth("offline-only")
        .json(&json!({"earliestRecoveryHeight": 200145, "network": "bitcoin-testnet4", "computedAt": "2026-11-30T00:00:00Z"}))
        .send().await;
    assert!(result.is_err());
    assert!(task.await.unwrap_err().is_panic());
    forwarded.assert_hits_async(0).await;
}

#[tokio::test]
async fn heartbeat_relay_forwards_exact_body_and_actual_status_only_to_loopback() {
    for status in [204, 403] {
        let upstream = httpmock::MockServer::start_async().await;
        let body = json!({"earliestRecoveryHeight": 200144, "network": "bitcoin-testnet4", "computedAt": "2026-11-30T00:00:00Z"});
        let forwarded = upstream
            .mock_async(|when, then| {
                when.method(httpmock::Method::POST)
                    .path("/api/v1/connect/cubes/7/vault/heartbeat")
                    .header("authorization", "Bearer offline-only")
                    .json_body(body.clone());
                then.status(status);
            })
            .await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = format!(
            "http://{}/api/v1/connect/cubes/7/vault/heartbeat",
            listener.local_addr().unwrap()
        );
        let task = tokio::spawn(relay_heartbeat(
            listener,
            7,
            200144,
            zeroize::Zeroizing::new("Bearer offline-only".into()),
            upstream.base_url(),
        ));
        let result = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap()
            .post(local)
            .bearer_auth("offline-only")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(result.status().as_u16(), status);
        if status == 204 {
            assert_eq!(task.await.unwrap(), 200144);
        } else {
            assert!(task.await.unwrap_err().is_panic());
        }
        forwarded.assert_hits_async(1).await;
    }
}
