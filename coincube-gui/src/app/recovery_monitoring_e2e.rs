//! Native participant in tests/e2e's local cross-product monitoring scenario.
//! Compiled only into the test binary; no product hook, Keychain or real funds.
use super::*;
use iced::futures::StreamExt;
use serde::Deserialize;
use std::str::FromStr;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    api: String,
    owner_token: String,
    owner_id: u64,
    cube_id: u64,
    cube_uuid: String,
    vault_id: u64,
}

#[tokio::test]
#[ignore = "invoked by tests/e2e/run --qa-recovery-local with an isolated Connect fixture"]
async fn posts_after_sync() {
    let path = std::env::var_os("COINCUBE_RECOVERY_E2E_INPUT")
        .expect("the local pytest suite must provide its private input file");
    let fixture: Fixture = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let url = reqwest::Url::parse(&fixture.api).unwrap();
    assert_eq!(url.scheme(), "http");
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    assert!(url.username().is_empty() && url.password().is_none());
    assert!(url.query().is_none() && url.fragment().is_none() && url.path() == "/");

    let root = tempfile::tempdir().unwrap();
    let chain = crate::chain::ChainId::Testnet4;
    let mut cube = settings::CubeSettings::new("Recovery monitoring E2E".into(), chain);
    cube.id = fixture.cube_uuid;
    let (mut app, wallet) = {
        let _guard = session::test_guard();
        shell_tests::bitcoin_app_with_settings(root.path(), cube)
    };
    app.wallet = Some(Arc::new(
        Wallet::new(wallet.main_descriptor.clone()).with_chain(chain),
    ));
    app.cache.fiat_chain = chain;
    app.cache.network = chain.bitcoin_network();
    app.cache.btcb2_server_enabled = false;
    let mut client = crate::services::coincube::CoincubeClient::with_base_url(fixture.api);
    client.set_token(&fixture.owner_token);
    app.panels.connect.account.install_admitted_client(client);
    app.panels.connect.account.user = Some(
        serde_json::from_value(serde_json::json!({
            "id": fixture.owner_id, "email": "owner@recovery-e2e.invalid", "email_verified": true,
        }))
        .unwrap(),
    );
    app.panels.connect.account.plan = Some(
        serde_json::from_value(serde_json::json!({
            "plan": "estate", "status": "active", "entitlements": {"recoveryAlerts": true},
        }))
        .unwrap(),
    );
    app.panels.connect.account.step = state::connect::account::ConnectFlowStep::Dashboard;
    app.panels.connect.cube.server_cube_id = Some(fixture.cube_id);
    let alerts = &mut app.panels.global_settings.recovery_alerts;
    alerts.loaded_once = true;
    alerts.vault_id = Some(fixture.vault_id);
    alerts.status = Some(
        serde_json::from_value(serde_json::json!({
            "monitoringLevel": "full", "state": "none", "escrowedArtifacts": ["descriptor"],
        }))
        .unwrap(),
    );

    // The oldest confirmed coin, not the current tip, determines maturity:
    // 200000 + this real descriptor's ten-block recovery path = 200010.
    let coin = crate::daemon::model::Coin {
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
    // Exercise the same daemon-cache publication callback that fires the
    // heartbeat after a production sync, then await its actual HTTP result.
    let task = app.handle_daemon_cache(Ok(DaemonCache {
        blockheight: 200005,
        coins: vec![coin],
        ..DaemonCache::default()
    }));
    let mut stream = iced_runtime::task::into_stream(task).expect("sync must publish tasks");
    let result = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(action) = stream.next().await {
            if let iced_runtime::Action::Output(Message::RecoveryHeartbeatSent(result)) = action {
                return result.is_ok();
            }
        }
        false
    })
    .await
    .expect("heartbeat must finish within the local deadline");
    assert!(
        result,
        "the actual Desktop heartbeat must be accepted by Connect"
    );
}
