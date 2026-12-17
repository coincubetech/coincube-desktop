//! "Recovery phrase plus Vault descriptor", signed out (CDSK-6).
//!
//! Synthetic phrases, keys and datadirs only: no device, no real credentials,
//! no OS keychain. The full-install tests drive the real installer steps and
//! the production `install_local_wallet` through `Installer::update`, with two
//! local mock servers: an Esplora backend for the daemon check, and a Connect
//! server that records every request so the tests can prove there are none.
//! The node steps (bitcoind type, internal bitcoind, node definition) are the
//! existing, unchanged steps; these tests set the Esplora backend those steps
//! would have chosen and continue from the Cube name step.
// The session slot is process-global; tests that reach the Cube writer hold
// `session::test_guard()` for their whole body, across `.await`.
#![allow(clippy::await_holding_lock)]

use std::collections::{BTreeMap, VecDeque};
use std::str::FromStr;

use super::*;
use crate::chain::ChainId;
use crate::installer::phrase_descriptor::{DescriptorRefusal, VaultKeyReview};
use coincube_core::{
    descriptors::{CoincubeDescriptor, CoincubePolicy, PathInfo},
    miniscript::{bitcoin::bip32::DerivationPath, descriptor::DescriptorPublicKey},
    signer::MasterSigner,
};
use httpmock::prelude::*;

const DESCRIPTOR: &str = concat!(
    "wsh(andor(pk([aabbccdd]xpub68JJTXc1MWK8KLW4HGLXZBJknja7kDUJuFHnM424LbziEXsfkh1WQCiEjjHw4z",
    "LqSUm4rvhgyGkkuRowE9tCJSgt3TQB5J3SKAbZ2SdcKST/<0;1>/*),older(10000),pk([aabbccdd]xpub68JJT",
    "Xc1MWK8PEQozKsRatrUHXKFNkD1Cb1BuQU9Xr5moCv87anqGyXLyUd4KpnDyZgo3gz4aN1r3NiaoweFW8Uut",
    "BsBbgKHzaD5HkTkifK/<0;1>/*)))#3xh8xmhn"
);

const PIN: &str = "2468";
const CUBE_NAME: &str = "Family savings";
/// About a year of blocks: the synthetic Vaults' recovery timelock.
const TIMELOCK: u16 = 52560;
const MAINNET_GENESIS: &str = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

// ---------------------------------------------------------------- fixtures

/// The phrase the person types. Synthetic, fixed entropy.
fn phrase() -> coincube_core::bip39::Mnemonic {
    coincube_core::bip39::Mnemonic::from_entropy(&[7; 16]).unwrap()
}

fn signer_from(
    mnemonic: &coincube_core::bip39::Mnemonic,
    network: Network,
) -> crate::signer::Signer {
    crate::signer::Signer::new(MasterSigner::from_str(network, &mnemonic.to_string()).unwrap())
}

/// Another signer's seed: never typed into this device.
fn other_signer(seed: u8, network: Network) -> crate::signer::Signer {
    signer_from(
        &coincube_core::bip39::Mnemonic::from_entropy(&[seed; 16]).unwrap(),
        network,
    )
}

/// `[fingerprint/path]xpub/<0;1>/*` for `signer` at `path` (no leading `m/`).
fn key(signer: &crate::signer::Signer, path: &str) -> DescriptorPublicKey {
    let xpub = signer.get_extended_pubkey(&DerivationPath::from_str(&format!("m/{path}")).unwrap());
    DescriptorPublicKey::from_str(&format!(
        "[{}/{}]{}/<0;1>/*",
        signer.fingerprint(),
        path,
        xpub
    ))
    .unwrap()
}

fn vault(primary: PathInfo, recovery: PathInfo) -> CoincubeDescriptor {
    CoincubeDescriptor::new(
        CoincubePolicy::new_legacy(primary, BTreeMap::from([(TIMELOCK, recovery)])).unwrap(),
    )
}

/// A single-key Vault: the phrase's key spends, and its recovery key spends
/// alone after the timelock.
fn single_key_vault(network: Network) -> CoincubeDescriptor {
    let me = signer_from(&phrase(), network);
    vault(
        PathInfo::Single(key(&me, "48'/0'/0'/2'")),
        PathInfo::Single(key(&me, "48'/0'/1'/2'")),
    )
}

/// A 2-of-3 multisig with a timelocked recovery path. The phrase holds key A
/// and the recovery key; B and C belong to other signers.
fn two_of_three_timelock_vault() -> CoincubeDescriptor {
    let me = signer_from(&phrase(), Network::Bitcoin);
    let b = other_signer(11, Network::Bitcoin);
    let c = other_signer(12, Network::Bitcoin);
    vault(
        PathInfo::Multi(
            2,
            vec![
                key(&me, "48'/0'/0'/2'"),
                key(&b, "48'/0'/0'/2'"),
                key(&c, "48'/0'/0'/2'"),
            ],
        ),
        PathInfo::Single(key(&me, "48'/0'/1'/2'")),
    )
}

/// A 2-of-3 whose keys all belong to other signers.
fn unmatched_vault() -> CoincubeDescriptor {
    let b = other_signer(11, Network::Bitcoin);
    let c = other_signer(12, Network::Bitcoin);
    let d = other_signer(13, Network::Bitcoin);
    vault(
        PathInfo::Multi(
            2,
            vec![
                key(&b, "48'/0'/0'/2'"),
                key(&c, "48'/0'/0'/2'"),
                key(&d, "48'/0'/0'/2'"),
            ],
        ),
        PathInfo::Single(key(&b, "48'/0'/1'/2'")),
    )
}

fn address_zero(descriptor: &CoincubeDescriptor, network: Network) -> String {
    descriptor
        .receive_descriptor()
        .derive(
            coincube_core::miniscript::bitcoin::bip32::ChildNumber::from_normal_idx(0).unwrap(),
            &coincube_core::miniscript::bitcoin::secp256k1::Secp256k1::verification_only(),
        )
        .address(network)
        .to_string()
}

/// A Connect client pointed at `server`, signed in. The installer must drop it.
fn connect_client(server: &MockServer) -> crate::services::coincube::CoincubeClient {
    let mut client = crate::services::coincube::CoincubeClient::new();
    client.base_url = server.base_url();
    client.set_token("synthetic-unused-token");
    client
}

fn installer_on(
    root: &CoincubeDirectory,
    chain: ChainId,
    client: Option<crate::services::coincube::CoincubeClient>,
) -> Installer {
    Installer::try_new_for_chain(
        root.clone(),
        chain,
        UserFlow::RestoreFromPhraseAndDescriptor {
            signed_in: false,
            user_id: None,
        },
        false,
        None,
        None,
        None,
        false,
        client,
    )
    .unwrap()
    .0
}

fn installer(root: &CoincubeDirectory) -> Installer {
    let mut client = crate::services::coincube::CoincubeClient::new();
    client.set_token("synthetic-unused-token");
    installer_on(root, ChainId::Bitcoin, Some(client))
}

fn is_empty_dir(path: &std::path::Path) -> bool {
    std::fs::read_dir(path).unwrap().next().is_none()
}

async fn output<T: Send + 'static>(task: Task<T>) -> Vec<T> {
    use iced_runtime::futures::futures::StreamExt;
    match iced_runtime::task::into_stream(task) {
        Some(stream) => {
            stream
                .filter_map(|action| async move {
                    match action {
                        iced_runtime::Action::Output(value) => Some(value),
                        _ => None,
                    }
                })
                .collect()
                .await
        }
        None => Vec::new(),
    }
}

// ------------------------------------------------------------- the drive

fn enter_phrase(installer: &mut Installer) {
    for (index, word) in phrase().words().enumerate() {
        drop(installer.update(Message::MnemonicWord(index, word.to_owned())));
    }
    drop(installer.update(Message::Next));
}

fn enter_descriptor(installer: &mut Installer, text: &str) {
    drop(installer.update(Message::DefineDescriptor(
        message::DefineDescriptor::ImportDescriptor(text.to_owned()),
    )));
    drop(installer.update(Message::Next));
}

fn enter_pin(installer: &mut Installer) {
    for field in [message::PinField::Entry, message::PinField::Confirm] {
        for (index, digit) in PIN.chars().enumerate() {
            drop(
                installer.update(Message::RestorePinSetup(message::RestorePinSetupMsg::Pin(
                    field,
                    crate::pin_input::Message::DigitChanged(index, digit.to_string()),
                ))),
            );
        }
    }
    drop(installer.update(Message::Next));
}

/// An Esplora server that answers the daemon check on mainnet.
async fn esplora_server() -> MockServer {
    let server = MockServer::start_async().await;
    for (path, body) in [
        ("/block-height/0".to_string(), MAINNET_GENESIS.to_string()),
        ("/blocks/tip/hash".to_string(), MAINNET_GENESIS.to_string()),
        ("/blocks/tip/height".to_string(), "0".to_string()),
        (
            format!("/block/{MAINNET_GENESIS}/status"),
            "{\"in_best_chain\":true,\"height\":0,\"next_best\":null}".to_string(),
        ),
    ] {
        server
            .mock_async(|when, then| {
                when.method(GET).path(path);
                then.status(200).body(body);
            })
            .await;
    }
    server
}

/// What a finished restore leaves behind.
struct Restored {
    settings: WalletSettings,
    cube: crate::app::settings::CubeSettings,
    installer: Installer,
}

/// Phrase, Descriptor, PIN; then the backend the node steps would choose; then
/// Cube name, the install, Done and Open Cube; then the Cube writer the app
/// runs on exit.
async fn restore(
    root: &CoincubeDirectory,
    descriptor: &str,
    connect: &MockServer,
    esplora: &MockServer,
) -> Restored {
    let mut installer = installer_on(root, ChainId::Bitcoin, Some(connect_client(connect)));
    enter_phrase(&mut installer);
    assert_eq!(installer.current, 1, "the phrase is accepted");
    enter_descriptor(&mut installer, descriptor);
    assert_eq!(installer.current, 2, "the descriptor is accepted");
    assert_eq!(installer.steps[2].restore_stage(), Some(RestoreStage::Pin));
    enter_pin(&mut installer);
    assert_eq!(installer.current, 3, "the node steps follow PIN");

    installer.context.bitcoin_backend =
        Some(BitcoinBackend::Esplora(coincubed::config::EsploraConfig {
            addr: esplora.base_url(),
            token: None,
            fallback_addr: None,
            fallback_token: None,
            secondary_fallback_addr: None,
            secondary_fallback_token: None,
        }));
    let name_step = installer.steps.len() - 2;
    installer.current = name_step;
    installer.steps[name_step].load_context(&installer.context);
    drop(installer.update(Message::WalletAliasEdited(CUBE_NAME.into())));

    // Restore: the last Next loads Final, whose load starts the install.
    let mut queue: VecDeque<Message> = output(installer.update(Message::Next)).await.into();
    let mut exit = None;
    let mut opened = false;
    while let Some(message) = queue.pop_front() {
        match message {
            Message::Exit(settings, _) => {
                exit = Some(settings.expect("the Vault was installed"));
                break;
            }
            Message::Installed(_, Err(e)) => panic!("the install failed: {}", e),
            message => queue.extend(output(installer.update(message)).await),
        }
        if queue.is_empty() && !opened && installer.steps[installer.current].restore_done() {
            opened = true;
            queue.push_back(Message::OpenRestoredCube);
        }
    }
    assert!(opened, "the restore ended on Done");
    let settings = *exit.expect("Open Cube leaves the installer");

    let chain = installer.context.bitcoin_config.chain;
    let vault = crate::app::settings::VaultIdentity::new(
        settings.wallet_id(),
        installer.context.descriptor.as_ref(),
    );
    let cube = crate::gui::tab::find_or_create_cube(
        &root.network_directory(chain),
        Some(&vault),
        &settings.alias,
        chain,
        None,
        crate::gui::tab::installer_exit_identity(&installer),
        crate::gui::tab::installer_exit_seed(&installer).as_ref(),
    )
    .await
    .expect("the restored Cube is written");
    Restored {
        settings,
        cube,
        installer,
    }
}

/// The descriptor the install wrote, read back from its daemon config.
fn installed_descriptor(root: &CoincubeDirectory, settings: &WalletSettings) -> CoincubeDescriptor {
    let path = root
        .network_directory(ChainId::Bitcoin)
        .coincubed_data_directory(&settings.wallet_id())
        .path()
        .join("daemon.toml");
    let cfg = coincubed::config::Config::from_file(Some(path)).unwrap();
    cfg.main_descriptor
        .as_vault()
        .expect("a Vault descriptor")
        .clone()
}

// ------------------------------------------------------------ acceptance

#[tokio::test]
async fn phrase_plus_descriptor_restore_makes_no_connect_requests() {
    let _guard = crate::app::session::test_guard();
    let connect = MockServer::start_async().await;
    let recorder = connect
        .mock_async(|_when, then| {
            then.status(500);
        })
        .await;
    let esplora = esplora_server().await;
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let descriptor = two_of_three_timelock_vault();

    let restored = restore(&root, &descriptor.to_string(), &connect, &esplora).await;

    assert!(restored.installer.context.coincube_client.is_none());
    // A restored Cube, with the Vault attached and its seed fingerprint.
    assert_eq!(restored.cube.name, CUBE_NAME);
    assert_eq!(
        restored.cube.vault_wallet_id.as_ref(),
        Some(&restored.settings.wallet_id())
    );
    assert_eq!(
        restored.cube.master_signer_fingerprint,
        Some(signer_from(&phrase(), Network::Bitcoin).fingerprint())
    );
    let on_disk =
        crate::app::settings::Settings::from_file(&root.network_directory(ChainId::Bitcoin))
            .unwrap();
    assert!(on_disk.cubes.iter().any(|c| c.id == restored.cube.id));
    // An installed Vault.
    assert!(on_disk
        .wallets
        .iter()
        .any(|w| w.wallet_id() == restored.settings.wallet_id()));
    // And Connect never heard about any of it.
    assert_eq!(recorder.hits_async().await, 0, "zero Connect requests");
    // Done says so.
    let labels = crate::home::restore_frame::rendered_labels(restored.installer.view()).await;
    assert!(labels.iter().any(|l| l == "Not used"), "{:?}", labels);
}

#[tokio::test]
async fn phrase_plus_descriptor_round_trips_single_key() {
    let _guard = crate::app::session::test_guard();
    let connect = MockServer::start_async().await;
    let esplora = esplora_server().await;
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let fixture = single_key_vault(Network::Bitcoin);

    let restored = restore(&root, &fixture.to_string(), &connect, &esplora).await;

    let installed = installed_descriptor(&root, &restored.settings);
    assert_eq!(installed.to_string(), fixture.to_string());
    assert_eq!(
        address_zero(&installed, Network::Bitcoin),
        address_zero(&fixture, Network::Bitcoin)
    );
    let review = restored
        .installer
        .context
        .phrase_descriptor_review
        .as_ref()
        .unwrap();
    assert_eq!(
        review.first_address.to_string(),
        address_zero(&fixture, Network::Bitcoin)
    );
    assert!(review.keys.iter().all(|k| k.signs_here));
    assert!(review.can_sign_alone());
}

#[tokio::test]
async fn phrase_plus_descriptor_round_trips_2_of_3_timelock() {
    let _guard = crate::app::session::test_guard();
    let connect = MockServer::start_async().await;
    let esplora = esplora_server().await;
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let fixture = two_of_three_timelock_vault();

    let restored = restore(&root, &fixture.to_string(), &connect, &esplora).await;

    let installed = installed_descriptor(&root, &restored.settings);
    assert_eq!(installed.to_string(), fixture.to_string());
    assert_eq!(installed.first_timelock_value(), TIMELOCK);
    assert_eq!(
        address_zero(&installed, Network::Bitcoin),
        address_zero(&fixture, Network::Bitcoin)
    );
    let review = restored
        .installer
        .context
        .phrase_descriptor_review
        .as_ref()
        .unwrap();
    // Key A and the recovery key sign here; B and C don't.
    assert_eq!(review.keys.len(), 4);
    assert_eq!(review.keys.iter().filter(|k| k.signs_here).count(), 2);
    assert_eq!(review.primary.threshold, 2);
    assert_eq!(review.primary.held, 1);
    assert!(!review.can_sign_alone());
    assert!(review
        .device_line()
        .contains("another signer must sign too"));
}

/// The descriptor step on its own (no listener needed): every key of an
/// unmatched Vault reads "Not on this device", with the warning above them,
/// and Continue still accepts it.
#[tokio::test]
async fn unmatched_descriptor_step_never_claims_a_signature() {
    let fixture = unmatched_vault();
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let mut installer = installer(&root);
    enter_phrase(&mut installer);
    drop(installer.update(Message::DefineDescriptor(
        message::DefineDescriptor::ImportDescriptor(fixture.to_string()),
    )));
    let labels = crate::home::restore_frame::rendered_labels(installer.view()).await;
    let not_here = labels
        .iter()
        .filter(|l| l.as_str() == "Not on this device")
        .count();
    assert_eq!(
        not_here, 4,
        "every key, including the recovery key: {:?}",
        labels
    );
    assert!(!labels.iter().any(|l| l == "Signs here"));
    assert!(labels
        .iter()
        .any(|l| l == "This recovery phrase holds none of this Vault's keys."));
    assert!(!labels.iter().any(|l| l.contains("can sign on its own")));
    assert!(is_empty_dir(dir.path()));
    drop(installer.update(Message::Next));
    assert_eq!(installer.current, 2, "an unmatched Vault is still accepted");
    let review = installer.context.phrase_descriptor_review.clone().unwrap();
    assert!(!review.holds_any());
    assert!(!review.can_sign_alone());
    assert_eq!(review.primary.held, 0);
    assert!(review.recovery.iter().all(|(_, p)| p.held == 0));
    assert!(review.device_line().contains("can't sign"));
}

/// The whole restore of an unmatched Vault. Needs local listeners for the
/// Esplora daemon check and the Connect recorder.
#[tokio::test]
async fn unmatched_descriptor_lists_signers_not_on_this_device() {
    let _guard = crate::app::session::test_guard();
    let fixture = unmatched_vault();

    // It still installs.
    let connect = MockServer::start_async().await;
    let esplora = esplora_server().await;
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let restored = restore(&root, &fixture.to_string(), &connect, &esplora).await;
    let installed = installed_descriptor(&root, &restored.settings);
    assert_eq!(installed.to_string(), fixture.to_string());
    let review = restored
        .installer
        .context
        .phrase_descriptor_review
        .clone()
        .unwrap();
    assert!(!review.holds_any());
    assert!(!review.can_sign_alone());
    assert_eq!(review.signers_not_on_this_device().count(), 4);
    assert!(review
        .keys
        .iter()
        .all(|k| VaultKeyReview::badge(k) == "Not on this device"));
    assert!(review.device_line().contains("can't sign"));
    // Done repeats it, and never claims a signature.
    let labels = crate::home::restore_frame::rendered_labels(restored.installer.view()).await;
    assert!(
        labels.iter().any(|l| l == &review.device_line()),
        "{:?}",
        labels
    );
    assert!(!labels.iter().any(|l| l.contains("can sign on its own")));
}

/// The PIN step on its own (no listener needed): it runs, refuses to go on
/// without a PIN, and hands the chosen PIN and the recovered key to the
/// Cube writer.
#[test]
fn phrase_plus_descriptor_pin_step_is_required() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let mut installer = installer(&root);
    enter_phrase(&mut installer);
    enter_descriptor(
        &mut installer,
        &single_key_vault(Network::Bitcoin).to_string(),
    );
    assert_eq!(installer.current, 2);
    assert_eq!(installer.steps[2].restore_stage(), Some(RestoreStage::Pin));
    assert!(!installer.steps[2].skip(&installer.context));
    drop(installer.update(Message::Next));
    assert_eq!(installer.current, 2, "a PIN is required");
    assert!(installer.context.restore_pin.is_none());
    enter_pin(&mut installer);
    assert_eq!(installer.current, 3);
    let seed = crate::gui::tab::installer_exit_seed(&installer).unwrap();
    assert_eq!(seed.pin.as_str(), PIN);
    assert_eq!(
        seed.master_signer_fingerprint,
        signer_from(&phrase(), Network::Bitcoin).fingerprint()
    );
    assert!(
        is_empty_dir(dir.path()),
        "nothing is written before the install"
    );
}

/// The descriptor step's round trip on its own (no listener needed): what
/// reaches the install is the pasted descriptor, with the same address 0.
#[test]
fn phrase_plus_descriptor_step_keeps_descriptor_and_address_zero() {
    for fixture in [
        single_key_vault(Network::Bitcoin),
        two_of_three_timelock_vault(),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = CoincubeDirectory::new(dir.path().to_path_buf());
        let mut installer = installer(&root);
        enter_phrase(&mut installer);
        enter_descriptor(&mut installer, &fixture.to_string());
        assert_eq!(installer.current, 2);
        let accepted = installer.context.descriptor.clone().unwrap();
        assert_eq!(accepted.to_string(), fixture.to_string());
        assert_eq!(
            address_zero(&accepted, Network::Bitcoin),
            address_zero(&fixture, Network::Bitcoin)
        );
        let review = installer.context.phrase_descriptor_review.clone().unwrap();
        assert_eq!(
            review.first_address.to_string(),
            address_zero(&fixture, Network::Bitcoin)
        );
        assert!(review.holds_any());
    }
}

/// The whole restore, then the stored key. Needs local listeners for the
/// Esplora daemon check and the Connect recorder.
#[tokio::test]
async fn phrase_plus_descriptor_runs_pin_step_and_encrypts_key() {
    let _guard = crate::app::session::test_guard();
    let connect = MockServer::start_async().await;
    let esplora = esplora_server().await;
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());

    let restored = restore(
        &root,
        &single_key_vault(Network::Bitcoin).to_string(),
        &connect,
        &esplora,
    )
    .await;

    // The recovered key is on disk, encrypted under the PIN and the Cube's id.
    let fingerprint = signer_from(&phrase(), Network::Bitcoin).fingerprint();
    let folder = coincube_core::signer::MasterSigner::mnemonics_folder_for_chain(
        root.path(),
        ChainId::Bitcoin,
    );
    let files: Vec<_> = std::fs::read_dir(&folder)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .contains(&fingerprint.to_string())
        })
        .collect();
    assert!(!files.is_empty(), "the recovered key was stored");
    let words = phrase().to_string();
    for file in files {
        let bytes = std::fs::read(&file).unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(words.split(' ').next().unwrap()),
            "the phrase is not stored in the clear"
        );
        let plaintext =
            coincube_core::seed_crypt::decrypt_with(&bytes, PIN, &restored.cube.id, None)
                .expect("the PIN opens the stored key");
        assert_eq!(plaintext.as_slice(), words.as_bytes());
        assert!(
            coincube_core::seed_crypt::decrypt_with(&bytes, "1357", &restored.cube.id, None)
                .is_err(),
            "another PIN does not"
        );
    }
}

#[tokio::test]
async fn wrong_network_descriptor_refused_nothing_installed() {
    // Test-network keys on Bitcoin.
    let test_vault = single_key_vault(Network::Testnet);
    // Bitcoin keys on a test network.
    let main_vault = single_key_vault(Network::Bitcoin);
    // A chain-tagged file for Signet, restoring on Testnet4.
    let mut signet_file =
        crate::backup::Backup::from_descriptor(test_vault.clone(), Network::Signet);
    signet_file.chain = Some(ChainId::Signet);

    for (chain, text, title, named) in [
        (
            ChainId::Bitcoin,
            test_vault.to_string(),
            "This descriptor is for a test network.",
            "You're restoring on Bitcoin.",
        ),
        (
            ChainId::Testnet4,
            main_vault.to_string(),
            "This descriptor is for Bitcoin.",
            "You're restoring on Testnet4.",
        ),
        (
            ChainId::Testnet4,
            signet_file.to_string(),
            "This descriptor file is for Signet.",
            "You're restoring on Testnet4.",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = CoincubeDirectory::new(dir.path().to_path_buf());
        let mut installer = installer_on(&root, chain, None);
        enter_phrase(&mut installer);
        assert_eq!(installer.current, 1);
        enter_descriptor(&mut installer, &text);
        assert_eq!(installer.current, 1, "Continue stays locked on {:?}", chain);
        assert!(installer.context.descriptor.is_none());
        assert!(
            installer.context.restore_pin.is_none(),
            "no PIN was asked for"
        );
        let refusal =
            crate::installer::phrase_descriptor::read_vault_descriptor(&text, chain).unwrap_err();
        assert_eq!(refusal.title(), title);
        assert!(refusal.detail().contains(named), "{}", refusal.detail());
        assert!(refusal.detail().ends_with("Nothing has been installed."));
        // The step shows that same reason, and no key review.
        let labels = crate::home::restore_frame::rendered_labels(installer.view()).await;
        assert!(labels.iter().any(|l| l == title), "{:?}", labels);
        assert!(
            labels.iter().any(|l| l == &refusal.detail()),
            "{:?}",
            labels
        );
        assert!(!labels
            .iter()
            .any(|l| l == "Signs here" || l == "Not on this device"));
        assert!(
            is_empty_dir(dir.path()),
            "nothing was written on {:?}",
            chain
        );
    }

    // The same test-network keys are fine on every test network.
    for chain in [
        ChainId::Testnet,
        ChainId::Testnet4,
        ChainId::Signet,
        ChainId::Regtest,
    ] {
        assert!(
            crate::installer::phrase_descriptor::read_vault_descriptor(
                &test_vault.to_string(),
                chain
            )
            .is_ok(),
            "{:?}",
            chain
        );
    }
    assert!(crate::installer::phrase_descriptor::read_vault_descriptor(
        &main_vault.to_string(),
        ChainId::Bitcoin
    )
    .is_ok());
}

#[tokio::test]
async fn btcb2_descriptor_refused_nothing_installed() {
    let descriptor = single_key_vault(Network::Bitcoin);
    let mut file = crate::backup::Backup::from_descriptor(descriptor, Network::Bitcoin);
    file.chain = Some(ChainId::BitcoinBlake2b);

    for chain in [ChainId::Bitcoin, ChainId::Testnet4] {
        let dir = tempfile::tempdir().unwrap();
        let root = CoincubeDirectory::new(dir.path().to_path_buf());
        let mut installer = installer_on(&root, chain, None);
        enter_phrase(&mut installer);
        enter_descriptor(&mut installer, &file.to_string());
        assert_eq!(installer.current, 1, "Continue stays locked on {:?}", chain);
        assert!(installer.context.descriptor.is_none());
        let labels = crate::home::restore_frame::rendered_labels(installer.view()).await;
        assert!(
            labels
                .iter()
                .any(|l| l == "This descriptor file is for Bitcoin Blake2b."),
            "{:?}",
            labels
        );
        assert!(labels
            .iter()
            .any(|l| l
                == "This restore brings back Bitcoin Vaults only. Nothing has been installed."));
        assert!(is_empty_dir(dir.path()));
    }

    // And the path itself never opens on a Bitcoin Blake2b network.
    let dir = tempfile::tempdir().unwrap();
    assert!(Installer::try_new_for_chain(
        CoincubeDirectory::new(dir.path().to_path_buf()),
        ChainId::BitcoinBlake2b,
        UserFlow::RestoreFromPhraseAndDescriptor {
            signed_in: false,
            user_id: None,
        },
        false,
        None,
        None,
        None,
        false,
        None,
    )
    .is_err());
    assert!(is_empty_dir(dir.path()));
}

#[test]
fn unreadable_descriptor_is_refused_with_its_remedy() {
    let refusal = crate::installer::phrase_descriptor::read_vault_descriptor(
        "wsh(or_d(multi(2,[a3f1c2d8/48'/0'/0'/2']xpub6Esdu6YqH31AjeXqpQMr2JYtDoxTbbk7Ddcmto",
        ChainId::Bitcoin,
    )
    .unwrap_err();
    assert_eq!(refusal, DescriptorRefusal::Unreadable);
    assert_eq!(refusal.title(), "COINCUBE can't read this descriptor.");
    assert!(refusal.detail().contains("checksum after the #"));
}

#[test]
fn a_descriptor_file_restores_like_a_paste() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let fixture = single_key_vault(Network::Bitcoin);
    let mut installer = installer(&root);
    enter_phrase(&mut installer);
    drop(installer.update(Message::DefineDescriptor(
        message::DefineDescriptor::DescriptorFileLoaded(Ok((
            "coincube-4qv8r2ns.txt".into(),
            format!("{fixture}\n"),
        ))),
    )));
    drop(installer.update(Message::Next));
    assert_eq!(installer.current, 2);
    assert_eq!(
        installer.context.descriptor.as_ref().unwrap().to_string(),
        fixture.to_string()
    );
}

// ------------------------------------------------- wiring (earlier slice)

#[tokio::test]
async fn phrase_descriptor_views_require_words_and_offer_no_wallet_backup() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let mut installer = installer(&root);
    let labels = crate::home::restore_frame::rendered_labels(installer.view()).await;
    assert!(!labels
        .iter()
        .any(|label| label == "Skip" || label == "Import mnemonic"));

    installer.current = 1;
    drop(installer.update(Message::ImportBackup));
    let labels = crate::home::restore_frame::rendered_labels(installer.view()).await;
    assert!(labels.iter().any(|label| label == "Vault descriptor"));
    assert!(!labels.iter().any(|label| label == "Import backup"));
}

#[test]
fn phrase_descriptor_requires_phrase_before_descriptor_and_pin() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let mut installer = installer(&root);
    assert!(installer.context.coincube_client.is_none());
    assert!(!installer.context.use_coincube_connect);

    drop(installer.update(Message::Skip));
    drop(installer.update(Message::Next));
    assert_eq!(installer.current, 0, "the phrase cannot be skipped");
    assert!(installer.context.recovered_signer.is_none());

    let phrase = coincube_core::bip39::Mnemonic::from_entropy(&[0; 16]).unwrap();
    for (index, word) in phrase.words().enumerate() {
        drop(installer.update(Message::MnemonicWord(index, word.to_owned())));
    }
    drop(installer.update(Message::Next));
    assert_eq!(installer.current, 1);
    assert!(installer.context.recovered_signer.is_some());
    assert_eq!(
        installer.steps[installer.current].restore_stage(),
        Some(RestoreStage::Descriptor)
    );
    assert!(installer.context.restore_pin.is_none());
    drop(installer.update(Message::Next));
    assert_eq!(installer.current, 1, "a descriptor is required before PIN");
    assert!(installer.context.descriptor.is_none());
    assert!(is_empty_dir(dir.path()));

    // This synthetic phrase does not own these keys. Importing the public
    // descriptor must still work, and PIN must run before any node setup.
    enter_descriptor(&mut installer, DESCRIPTOR);
    assert_eq!(installer.current, 2);
    assert_eq!(
        installer.context.descriptor.as_ref().unwrap().to_string(),
        DESCRIPTOR
    );
    assert!(!installer
        .context
        .phrase_descriptor_review
        .as_ref()
        .unwrap()
        .holds_any());
    assert_eq!(installer.steps[2].restore_stage(), Some(RestoreStage::Pin));
    assert!(!installer.steps[2].skip(&installer.context));
    drop(installer.update(Message::Next));
    assert_eq!(installer.current, 2, "PIN is required");

    enter_pin(&mut installer);
    assert_eq!(installer.current, 3, "node setup follows PIN");
    assert_eq!(
        installer.context.restore_pin.as_deref().map(String::as_str),
        Some(PIN)
    );
    assert!(is_empty_dir(dir.path()));

    drop(installer.update(Message::Previous));
    assert!(installer.context.restore_pin.is_none());
}

#[test]
fn phrase_descriptor_names_the_cube_and_preserves_its_seed_identity() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let mut installer = installer(&root);
    assert!(
        installer.context.cube_id.is_none(),
        "no Cube id is minted before the phrase passes the duplicate check"
    );
    enter_phrase(&mut installer);
    installer.context.descriptor = Some(DESCRIPTOR.parse().unwrap());
    let cube_id = installer.context.cube_id.clone().unwrap();
    let mut name = WalletAlias::restore_cube();
    name.load_context(&installer.context);
    drop(name.update(
        &mut installer.hws,
        Message::WalletAliasEdited(CUBE_NAME.into()),
    ));
    assert!(name.apply(&mut installer.context));
    let identity = crate::gui::tab::installer_exit_identity(&installer).unwrap();
    assert_eq!(identity.uuid, cube_id);
    assert_eq!(identity.name, CUBE_NAME);
    assert_eq!(installer.context.wallet_alias, "Vault");
    assert_eq!(
        pending_rescan(&installer.context),
        Some(crate::app::settings::PendingRescan::DateUnknown)
    );
}

#[test]
fn phrase_descriptor_installer_accepts_all_bitcoin_networks_without_connect() {
    for network in [
        Network::Bitcoin,
        Network::Testnet,
        Network::Testnet4,
        Network::Signet,
        Network::Regtest,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (installer, _) = Installer::new(
            CoincubeDirectory::new(dir.path().to_path_buf()),
            network,
            UserFlow::RestoreFromPhraseAndDescriptor {
                signed_in: false,
                user_id: None,
            },
            false,
            None,
            None,
            None,
            false,
            None,
        )
        .unwrap();
        assert_eq!(installer.network, network);
        assert_eq!(
            installer.restore.unwrap().0.steps(),
            ["Phrase", "Descriptor", "PIN", "Done"]
        );
        assert!(is_empty_dir(dir.path()));
    }
}

#[test]
fn changing_phrase_after_going_back_refreshes_descriptor_seed_match() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let fixture = single_key_vault(Network::Bitcoin);
    let mut installer = installer(&root);

    // First enter the matching phrase and paste the descriptor.
    enter_phrase(&mut installer);
    assert_eq!(installer.current, 1);
    drop(installer.update(Message::DefineDescriptor(
        message::DefineDescriptor::ImportDescriptor(fixture.to_string()),
    )));
    drop(installer.update(Message::Next));
    assert_eq!(installer.current, 2);
    assert!(installer
        .context
        .phrase_descriptor_review
        .as_ref()
        .unwrap()
        .can_sign_alone());

    // Go back through Descriptor to Phrase and replace the phrase with an unrelated one.
    drop(installer.update(Message::Previous));
    assert_eq!(installer.current, 1);
    drop(installer.update(Message::Previous));
    assert_eq!(installer.current, 0);
    let other = coincube_core::bip39::Mnemonic::from_entropy(&[11; 16]).unwrap();
    for (index, word) in other.words().enumerate() {
        drop(installer.update(Message::MnemonicWord(index, word.to_owned())));
    }
    drop(installer.update(Message::Next));
    assert_eq!(installer.current, 1);
    drop(installer.update(Message::Next));
    assert_eq!(installer.current, 2);

    let review = installer.context.phrase_descriptor_review.as_ref().unwrap();
    assert!(
        !review.holds_any(),
        "stale match must not survive phrase edit"
    );
    assert!(!review.can_sign_alone());
    assert!(review.device_line().contains("can't sign"));
}

#[test]
fn recovery_only_phrase_does_not_claim_primary_or_no_keys() {
    let me = signer_from(&phrase(), Network::Bitcoin);
    let other = other_signer(11, Network::Bitcoin);
    let descriptor = vault(
        PathInfo::Single(key(&other, "48'/0'/0'/2'")),
        PathInfo::Single(key(&me, "48'/0'/1'/2'")),
    );
    let review = VaultKeyReview::new(&descriptor, Some(&me), Network::Bitcoin);
    assert!(review.holds_any());
    assert!(!review.can_sign_alone());
    assert_eq!(review.primary.held, 0);
    assert_eq!(review.recovery[0].1.held, 1);
    assert!(review.device_line().contains("primary spending keys"));
    assert!(review.recovery_lines()[0].contains("this device can spend alone"));
}

#[tokio::test]
async fn failed_descriptor_file_load_clears_prior_valid_descriptor_and_blocks_continue() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let fixture = single_key_vault(Network::Bitcoin);
    let mut installer = installer(&root);

    enter_phrase(&mut installer);
    assert_eq!(installer.current, 1);
    drop(installer.update(Message::DefineDescriptor(
        message::DefineDescriptor::DescriptorFileLoaded(Ok((
            "coincube-4qv8r2ns.txt".into(),
            fixture.to_string(),
        ))),
    )));
    drop(installer.update(Message::DefineDescriptor(
        message::DefineDescriptor::DescriptorFileLoaded(Err("invalid utf-8".into())),
    )));

    let labels = crate::home::restore_frame::rendered_labels(installer.view()).await;
    assert!(
        labels.iter().any(|l| l.contains("Couldn't open that file")),
        "{:?}",
        labels
    );
    assert!(
        !labels.iter().any(|l| l == "coincube-4qv8r2ns.txt"),
        "stale file card must be cleared: {:?}",
        labels
    );
    assert!(
        !labels.iter().any(|l| l == "Signs here"),
        "stale review must be cleared: {:?}",
        labels
    );

    drop(installer.update(Message::Next));
    assert_eq!(
        installer.current, 1,
        "Continue must stay locked after a failed file load"
    );
    assert!(installer.context.descriptor.is_none());
}

#[tokio::test]
async fn phrase_descriptor_spanish_step_titles_are_translated() {
    use coincube_ui::locale::{render_in, Language};

    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let mut installer = installer(&root);
    let name_step = installer.steps.len() - 2;
    installer.current = name_step;
    installer.steps[name_step].load_context(&installer.context);

    let view = render_in(Language::Spanish, || installer.view());
    let labels = crate::home::restore_frame::rendered_labels(view).await;
    assert!(
        labels.iter().any(|l| l == "Ponle nombre al Cube"),
        "{:?}",
        labels
    );
    assert!(
        !labels.iter().any(|l| l == "Name the Cube"),
        "English heading leaked: {:?}",
        labels
    );
    assert_eq!(
        render_in(Language::Spanish, || coincube_ui::locale::copy(
            "Choose descriptor file"
        )),
        "Elegir archivo de descriptor"
    );
}

// -------------------------------------------------- duplicate seed guard

fn mnemonic_entries(root: &CoincubeDirectory, chain: ChainId) -> Vec<std::path::PathBuf> {
    let folder = MasterSigner::mnemonics_folder_for_chain(root.path(), chain);
    let mut paths: Vec<_> = match std::fs::read_dir(&folder) {
        Ok(entries) => entries.flatten().map(|e| e.path()).collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => panic!("read_dir failed: {}", e),
    };
    paths.sort();
    paths
}

fn unlock_cube_with_pin(
    root: &CoincubeDirectory,
    cube: &crate::app::settings::CubeSettings,
    pin: &str,
) -> crate::services::unlock::PinOutcome {
    let loc = crate::services::unlock::CubeLocation::new(root.path(), cube);
    crate::services::unlock::unlock_blocking(&loc, pin).expect("unlock_blocking")
}

/// Blocker regression: starting from an existing Cube whose seed is stored in
/// `mnemonic-{fingerprint}.txt`, restoring the same phrase must stop, name
/// that Cube, mint no new Cube id, write no second ciphertext, and leave the
/// existing Cube's PIN opening it through both `unlock_blocking` and
/// `open_seed_by_fingerprint`.
#[tokio::test]
async fn existing_seed_only_cube_stops_phrase_restore_and_keeps_existing_pin_working() {
    let _guard = crate::app::session::test_guard();
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let existing_pin = "1357";
    let existing_name = "Existing Seed Cube";

    // Seed an existing Cube with `mnemonic-{fingerprint}.txt` sealed under its
    // own Cube id and PIN.
    let existing_signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = existing_signer.fingerprint();
    let existing_cube = crate::app::settings::CubeSettings::new(existing_name.to_owned(), chain)
        .with_master_signer(fp);
    let existing_id = existing_cube.id.clone();

    let network_dir = root.network_directory(chain);
    network_dir.init().unwrap();
    existing_signer
        .store_encrypted_seed_only_for_chain(&root, chain, existing_pin, &existing_id, None)
        .unwrap();
    let existing_seed_path = MasterSigner::mnemonics_folder_for_chain(root.path(), chain)
        .join(format!("mnemonic-{fp}.txt"));
    assert!(existing_seed_path.is_file());
    let original_bytes = std::fs::read(&existing_seed_path).unwrap();

    let cube_to_save = existing_cube.clone();
    crate::app::settings::update_settings_file(&network_dir, move |mut settings| {
        settings.cubes.push(cube_to_save);
        Some(settings)
    })
    .await
    .unwrap();

    // Baseline: the existing Cube opens cleanly before restore is attempted.
    assert!(matches!(
        unlock_cube_with_pin(&root, &existing_cube, existing_pin),
        crate::services::unlock::PinOutcome::Unlock(_)
    ));
    assert!(crate::services::unlock::open_seed_by_fingerprint(
        root.path(),
        chain,
        fp,
        existing_pin,
        &existing_id,
    )
    .is_ok());

    // Step 0: entering the same phrase stops immediately, names the Cube,
    // mints no Cube id, writes nothing, and offers "Open it".
    let mut installer = installer(&root);
    assert!(installer.context.cube_id.is_none());
    enter_phrase(&mut installer);
    assert_eq!(installer.current, 0, "must stop on the Phrase step");
    assert!(
        installer.context.cube_id.is_none(),
        "must not mint a new Cube id for an existing phrase"
    );
    assert!(installer.context.recovered_signer.is_none());

    let labels = crate::home::restore_frame::rendered_labels(installer.view()).await;
    assert!(
        labels
            .iter()
            .any(|l| l == &format!("\"{existing_name}\" is already on this device.")),
        "{:?}",
        labels
    );
    assert!(labels.iter().any(|l| l == "Open it"), "{:?}", labels);
    assert!(!labels.iter().any(|l| l == "Next"), "{:?}", labels);

    // Spanish view translates both the refusal and the action.
    let es_view =
        coincube_ui::locale::render_in(coincube_ui::locale::Language::Spanish, || installer.view());
    let es_labels = crate::home::restore_frame::rendered_labels(es_view).await;
    assert!(
        es_labels
            .iter()
            .any(|l| l == &format!("\"{existing_name}\" ya está en este dispositivo.")),
        "{:?}",
        es_labels
    );
    assert!(es_labels.iter().any(|l| l == "Abrirlo"), "{:?}", es_labels);

    // "Open it" routes back to the Launcher with the existing Cube's id.
    drop(installer.update(Message::OpenExistingCube(existing_id.clone())));
    assert_eq!(
        installer.take_restore_open_cube().as_deref(),
        Some(existing_id.as_str())
    );

    // Write boundary (simulating a late duplicate arriving between Step 0 and
    // Final): `install_local_wallet` refuses under a different Cube id, names
    // the existing Cube, and writes no second ciphertext.
    let esplora = esplora_server().await;
    let fixture = single_key_vault(Network::Bitcoin);
    let mut late_ctx = Context::new_for_chain(chain, root.clone(), None, None);
    late_ctx.cube_id = Some(uuid::Uuid::new_v4().to_string());
    late_ctx.restore_source = Some(RestoreSource::PhraseAndDescriptor);
    late_ctx.recovered_signer = Some(Arc::new(signer_from(&phrase(), Network::Bitcoin)));
    late_ctx.restore_pin = Some(zeroize::Zeroizing::new(PIN.to_owned()));
    late_ctx.descriptor = Some(fixture.clone());
    late_ctx.wallet_alias = "Vault".to_owned();
    late_ctx.bitcoin_backend = Some(BitcoinBackend::Esplora(coincubed::config::EsploraConfig {
        addr: esplora.base_url(),
        token: None,
        fallback_addr: None,
        fallback_token: None,
        secondary_fallback_addr: None,
        secondary_fallback_token: None,
    }));
    let wallet_id = WalletId::generate(&fixture);
    let err = install_local_wallet(
        late_ctx,
        wallet_id,
        Arc::new(Mutex::new(other_signer(99, Network::Bitcoin))),
    )
    .await
    .expect_err("install_local_wallet must refuse a duplicate fingerprint under another Cube id");
    assert!(
        err.to_string().contains(existing_name),
        "error should name the existing Cube: {}",
        err
    );

    // Only the original `mnemonic-{fp}.txt` exists, byte-for-byte unchanged,
    // and the existing Cube's PIN still opens it on every unlock path.
    assert_eq!(
        mnemonic_entries(&root, chain),
        vec![existing_seed_path.clone()]
    );
    assert_eq!(std::fs::read(&existing_seed_path).unwrap(), original_bytes);
    assert!(matches!(
        unlock_cube_with_pin(&root, &existing_cube, existing_pin),
        crate::services::unlock::PinOutcome::Unlock(_)
    ));
    let opened = crate::services::unlock::open_seed_by_fingerprint(
        root.path(),
        chain,
        fp,
        existing_pin,
        &existing_id,
    )
    .expect("existing Cube PIN must still open mnemonic-{fp}.txt");
    assert_eq!(
        opened.fingerprint(&coincube_core::miniscript::bitcoin::secp256k1::Secp256k1::new()),
        fp
    );
}

#[tokio::test]
async fn second_phrase_descriptor_restore_stops_and_preserves_first_cube_pin() {
    let _guard = crate::app::session::test_guard();
    let connect = MockServer::start_async().await;
    let esplora = esplora_server().await;
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let fixture = single_key_vault(Network::Bitcoin);

    let first = restore(&root, &fixture.to_string(), &connect, &esplora).await;
    let files_after_first = mnemonic_entries(&root, chain);
    assert_eq!(files_after_first.len(), 1);
    let fp = first.cube.master_signer_fingerprint.unwrap();

    // A second run of phrase+descriptor restore stops on Step 0 and names the
    // first Cube without minting a second id or writing a second file.
    let mut second = installer(&root);
    enter_phrase(&mut second);
    assert_eq!(second.current, 0);
    assert!(second.context.cube_id.is_none());
    assert!(second.context.recovered_signer.is_none());
    let labels = crate::home::restore_frame::rendered_labels(second.view()).await;
    assert!(
        labels
            .iter()
            .any(|l| l == &format!("\"{CUBE_NAME}\" is already on this device.")),
        "{:?}",
        labels
    );

    // No second ciphertext was written, and the first Cube's PIN still unlocks it.
    assert_eq!(mnemonic_entries(&root, chain), files_after_first);
    assert!(matches!(
        unlock_cube_with_pin(&root, &first.cube, PIN),
        crate::services::unlock::PinOutcome::Unlock(_)
    ));
    assert!(crate::services::unlock::open_seed_by_fingerprint(
        root.path(),
        chain,
        fp,
        PIN,
        &first.cube.id,
    )
    .is_ok());
}

#[tokio::test]
async fn orphan_mnemonic_file_without_settings_stops_restore_and_stays_openable() {
    let _guard = crate::app::session::test_guard();
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let orphan_id = uuid::Uuid::new_v4().to_string();
    let orphan_pin = "8642";

    let existing_signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = existing_signer.fingerprint();
    existing_signer
        .store_encrypted_seed_only_for_chain(&root, chain, orphan_pin, &orphan_id, None)
        .unwrap();
    let orphan_path = MasterSigner::mnemonics_folder_for_chain(root.path(), chain)
        .join(format!("mnemonic-{fp}.txt"));
    let original_bytes = std::fs::read(&orphan_path).unwrap();

    // Step 0 refuses even with no `settings.json` entry.
    let mut inst = installer(&root);
    enter_phrase(&mut inst);
    assert_eq!(inst.current, 0);
    assert!(inst.context.cube_id.is_none());
    assert!(inst.context.recovered_signer.is_none());

    // Write boundary also refuses under a different Cube id without writing.
    let esplora = esplora_server().await;
    let fixture = single_key_vault(Network::Bitcoin);
    let mut ctx = Context::new_for_chain(chain, root.clone(), None, None);
    ctx.cube_id = Some(uuid::Uuid::new_v4().to_string());
    ctx.restore_source = Some(RestoreSource::PhraseAndDescriptor);
    ctx.recovered_signer = Some(Arc::new(signer_from(&phrase(), Network::Bitcoin)));
    ctx.restore_pin = Some(zeroize::Zeroizing::new(PIN.to_owned()));
    ctx.descriptor = Some(fixture.clone());
    ctx.wallet_alias = "Vault".to_owned();
    ctx.bitcoin_backend = Some(BitcoinBackend::Esplora(coincubed::config::EsploraConfig {
        addr: esplora.base_url(),
        token: None,
        fallback_addr: None,
        fallback_token: None,
        secondary_fallback_addr: None,
        secondary_fallback_token: None,
    }));
    let err = install_local_wallet(
        ctx,
        WalletId::generate(&fixture),
        Arc::new(Mutex::new(other_signer(99, Network::Bitcoin))),
    )
    .await
    .expect_err("orphan mnemonic file sealed under another Cube id must stop install");
    assert!(
        err.to_string().contains("already on this device"),
        "{}",
        err
    );
    assert_eq!(mnemonic_entries(&root, chain), vec![orphan_path.clone()]);
    assert_eq!(std::fs::read(&orphan_path).unwrap(), original_bytes);
    assert!(crate::services::unlock::open_seed_by_fingerprint(
        root.path(),
        chain,
        fp,
        orphan_pin,
        &orphan_id,
    )
    .is_ok());
}

#[tokio::test]
async fn retry_with_same_cube_id_replaces_its_own_seed_file() {
    let _guard = crate::app::session::test_guard();
    let esplora = esplora_server().await;
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let fixture = single_key_vault(Network::Bitcoin);
    let cube_id = uuid::Uuid::new_v4().to_string();
    let signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = signer.fingerprint();

    // Simulate a prior attempt for the SAME Cube id that wrote a seed-only file
    // before failing.
    signer
        .store_encrypted_seed_only_for_chain(&root, chain, PIN, &cube_id, None)
        .unwrap();
    assert_eq!(mnemonic_entries(&root, chain).len(), 1);

    let make_ctx = || {
        let mut ctx = Context::new_for_chain(chain, root.clone(), None, None);
        ctx.cube_id = Some(cube_id.clone());
        ctx.restore_source = Some(RestoreSource::PhraseAndDescriptor);
        ctx.recovered_signer = Some(Arc::new(signer_from(&phrase(), Network::Bitcoin)));
        ctx.restore_pin = Some(zeroize::Zeroizing::new(PIN.to_owned()));
        ctx.descriptor = Some(fixture.clone());
        ctx.wallet_alias = "Vault".to_owned();
        ctx.bitcoin_backend = Some(BitcoinBackend::Esplora(coincubed::config::EsploraConfig {
            addr: esplora.base_url(),
            token: None,
            fallback_addr: None,
            fallback_token: None,
            secondary_fallback_addr: None,
            secondary_fallback_token: None,
        }));
        ctx
    };

    // Retry 1 (different target filename): replaces the seed-only file with the
    // descriptor-tagged file for the same Cube id, leaving exactly one file.
    let wallet_id_1 = WalletId {
        timestamp: Some(1_730_000_001),
        descriptor_checksum: fixture.to_string().split('#').nth(1).unwrap().to_string(),
    };
    install_local_wallet(
        make_ctx(),
        wallet_id_1.clone(),
        Arc::new(Mutex::new(other_signer(99, Network::Bitcoin))),
    )
    .await
    .expect("retry of the same Cube id must replace its prior file");

    let after_first_retry = mnemonic_entries(&root, chain);
    assert_eq!(after_first_retry.len(), 1);
    assert!(after_first_retry[0]
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .contains("1730000001"));

    // Retry 2 (exact same target filename): atomically replaces in place.
    let before_bytes = std::fs::read(&after_first_retry[0]).unwrap();
    install_local_wallet(
        make_ctx(),
        wallet_id_1,
        Arc::new(Mutex::new(other_signer(99, Network::Bitcoin))),
    )
    .await
    .expect("in-place retry of the same Cube id and filename must succeed");

    let after_second_retry = mnemonic_entries(&root, chain);
    assert_eq!(after_second_retry, after_first_retry);
    assert_ne!(
        std::fs::read(&after_second_retry[0]).unwrap(),
        before_bytes,
        "replacement writes a fresh ciphertext (new salt/nonce)"
    );
    assert!(crate::services::unlock::open_seed_by_fingerprint(
        root.path(),
        chain,
        fp,
        PIN,
        &cube_id,
    )
    .is_ok());
}

#[test]
fn unreadable_settings_and_other_chains_behave_safely() {
    // Corrupt settings.json fails closed without minting a Cube id.
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let network_dir = root.network_directory(ChainId::Bitcoin);
    network_dir.init().unwrap();
    std::fs::write(
        network_dir
            .path()
            .join(crate::app::settings::SETTINGS_FILE_NAME),
        b"{not-valid-json",
    )
    .unwrap();
    let mut inst = installer(&root);
    enter_phrase(&mut inst);
    assert_eq!(inst.current, 0);
    assert!(inst.context.cube_id.is_none());
    assert!(inst.context.recovered_signer.is_none());

    // Same phrase on another chain (Testnet4) does NOT block Bitcoin restore.
    let dir2 = tempfile::tempdir().unwrap();
    let root2 = CoincubeDirectory::new(dir2.path().to_path_buf());
    let t4_signer = signer_from(&phrase(), Network::Testnet4);
    t4_signer
        .store_encrypted_seed_only_for_chain(
            &root2,
            ChainId::Testnet4,
            "1234",
            &uuid::Uuid::new_v4().to_string(),
            None,
        )
        .unwrap();
    let mut inst2 = installer_on(&root2, ChainId::Bitcoin, None);
    enter_phrase(&mut inst2);
    assert_eq!(inst2.current, 1);
    assert!(inst2.context.cube_id.is_some());
    assert!(inst2.context.recovered_signer.is_some());
}

#[tokio::test]
async fn saved_cube_same_id_restore_keeps_existing_seed_only_file_intact() {
    let _guard = crate::app::session::test_guard();
    let esplora = esplora_server().await;
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let fixture = single_key_vault(Network::Bitcoin);
    let signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = signer.fingerprint();

    // Existing saved Cube in settings.json whose seed lives in mnemonic-{fp}.txt.
    let cube = crate::app::settings::CubeSettings::new("Saved Cube".to_owned(), chain)
        .with_master_signer(fp);
    let cube_id = cube.id.clone();
    let network_dir = root.network_directory(chain);
    network_dir.init().unwrap();
    signer
        .store_encrypted_seed_only_for_chain(&root, chain, PIN, &cube_id, None)
        .unwrap();
    let seed_only_path = MasterSigner::mnemonics_folder_for_chain(root.path(), chain)
        .join(format!("mnemonic-{fp}.txt"));
    let original_bytes = std::fs::read(&seed_only_path).unwrap();
    let saved_cube = cube.clone();
    crate::app::settings::update_settings_file(&network_dir, move |mut settings| {
        settings.cubes.push(saved_cube);
        Some(settings)
    })
    .await
    .unwrap();

    // A restore flow with `restore_source = Some(...)` targeting the SAME
    // already-saved Cube id (e.g., phone/inheritance/descriptor restore) must
    // NOT delete the saved Cube's `mnemonic-{fp}.txt`.
    let mut ctx = Context::new_for_chain(chain, root.clone(), Some(&cube), None);
    ctx.restore_source = Some(RestoreSource::PasswordKit);
    ctx.recovered_signer = Some(Arc::new(signer_from(&phrase(), Network::Bitcoin)));
    ctx.restore_pin = Some(zeroize::Zeroizing::new(PIN.to_owned()));
    ctx.descriptor = Some(fixture.clone());
    ctx.wallet_alias = "Vault".to_owned();
    ctx.bitcoin_backend = Some(BitcoinBackend::Esplora(coincubed::config::EsploraConfig {
        addr: esplora.base_url(),
        token: None,
        fallback_addr: None,
        fallback_token: None,
        secondary_fallback_addr: None,
        secondary_fallback_token: None,
    }));
    let wallet_id = WalletId::generate(&fixture);
    let wallet_settings = install_local_wallet(
        ctx,
        wallet_id,
        Arc::new(Mutex::new(other_signer(99, Network::Bitcoin))),
    )
    .await
    .expect("same-Cube-id install must succeed");

    // Pre-existing `mnemonic-{fp}.txt` survived intact, so deleting the Vault
    // later does not wipe the saved Cube's master seed.
    assert!(seed_only_path.is_file());
    assert_eq!(std::fs::read(&seed_only_path).unwrap(), original_bytes);
    crate::delete::delete_wallet(&network_dir, &wallet_settings)
        .await
        .map_err(|e| e.to_string())
        .expect("delete_wallet");
    assert!(seed_only_path.is_file());
    assert!(matches!(
        unlock_cube_with_pin(&root, &cube, PIN),
        crate::services::unlock::PinOutcome::Unlock(_)
    ));
}

#[tokio::test]
async fn late_duplicate_install_via_installer_leaves_disk_and_existing_wallet_untouched() {
    let _guard = crate::app::session::test_guard();
    let esplora = esplora_server().await;
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let fixture = single_key_vault(Network::Bitcoin);

    // Step 0 passes while the datadir is empty.
    let mut inst = installer(&root);
    enter_phrase(&mut inst);
    assert_eq!(inst.current, 1);
    enter_descriptor(&mut inst, &fixture.to_string());
    assert_eq!(inst.current, 2);
    enter_pin(&mut inst);
    inst.context.bitcoin_backend =
        Some(BitcoinBackend::Esplora(coincubed::config::EsploraConfig {
            addr: esplora.base_url(),
            token: None,
            fallback_addr: None,
            fallback_token: None,
            secondary_fallback_addr: None,
            secondary_fallback_token: None,
        }));
    let name_step = inst.steps.len() - 2;
    inst.current = name_step;
    inst.steps[name_step].load_context(&inst.context);
    drop(inst.update(Message::WalletAliasEdited(CUBE_NAME.into())));

    // Before Final runs, another window writes an orphan `mnemonic-{fp}.txt`
    // (no settings.json yet).
    let orphan_id = uuid::Uuid::new_v4().to_string();
    let orphan_pin = "9753";
    let existing_signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = existing_signer.fingerprint();
    existing_signer
        .store_encrypted_seed_only_for_chain(&root, chain, orphan_pin, &orphan_id, None)
        .unwrap();
    let orphan_path = MasterSigner::mnemonics_folder_for_chain(root.path(), chain)
        .join(format!("mnemonic-{fp}.txt"));
    let original_bytes = std::fs::read(&orphan_path).unwrap();

    // Drive the real Installer through Next -> Final -> Message::Install ->
    // Message::Installed(Err(Error::DuplicateSeed(..))) -> handle_install_failure.
    let mut queue: VecDeque<Message> = output(inst.update(Message::Next)).await.into();
    let mut saw_duplicate_error = false;
    while let Some(message) = queue.pop_front() {
        if let Message::Installed(_, Err(ref e)) = message {
            assert!(
                matches!(e, Error::DuplicateSeed(_)),
                "expected pre-write DuplicateSeed refusal, got: {:?}",
                e
            );
            saw_duplicate_error = true;
        }
        queue.extend(output(inst.update(message)).await);
    }
    assert!(saw_duplicate_error, "install must fail with DuplicateSeed");

    // Pre-write refusal must NOT trigger `delete_failed_install`, so no
    // `settings.lock` or `settings.json` was created and the orphan seed file
    // is byte-for-byte untouched.
    let network_dir = root.network_directory(chain);
    assert!(
        !network_dir.path().join("settings.lock").exists(),
        "pre-write refusal must not touch settings.lock"
    );
    assert!(
        !network_dir
            .path()
            .join(crate::app::settings::SETTINGS_FILE_NAME)
            .exists(),
        "pre-write refusal must not create settings.json"
    );
    assert_eq!(mnemonic_entries(&root, chain), vec![orphan_path.clone()]);
    assert_eq!(std::fs::read(&orphan_path).unwrap(), original_bytes);
    assert!(crate::services::unlock::open_seed_by_fingerprint(
        root.path(),
        chain,
        fp,
        orphan_pin,
        &orphan_id,
    )
    .is_ok());

    // Spanish rendering of the Final refusal has no "Unexpected:" prefix and
    // translates cleanly on the UI thread.
    let es_view =
        coincube_ui::locale::render_in(coincube_ui::locale::Language::Spanish, || inst.view());
    let es_labels = crate::home::restore_frame::rendered_labels(es_view).await;
    assert!(
        !es_labels.iter().any(|l| l.contains("Unexpected:")),
        "{:?}",
        es_labels
    );
}

#[tokio::test]
async fn foreign_connect_cube_refused_without_name_or_open_it() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let existing_signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = existing_signer.fingerprint();

    let mut foreign =
        crate::app::settings::CubeSettings::new("Secret Foreign Cube".to_owned(), chain)
            .with_master_signer(fp);
    foreign.connect_owner = Some(crate::app::settings::ConnectOwner {
        user_id: 42,
        email: "alice@example.com".to_owned(),
    });
    let network_dir = root.network_directory(chain);
    network_dir.init().unwrap();
    existing_signer
        .store_encrypted_seed_only_for_chain(&root, chain, "1111", &foreign.id, None)
        .unwrap();
    let foreign_to_save = foreign.clone();
    crate::app::settings::update_settings_file(&network_dir, move |mut settings| {
        settings.cubes.push(foreign_to_save);
        Some(settings)
    })
    .await
    .unwrap();

    // Account B (user_id 99) is signed in and enters Alice's phrase.
    let (mut inst, _) = Installer::try_new_for_chain(
        root.clone(),
        chain,
        UserFlow::RestoreFromPhraseAndDescriptor {
            signed_in: true,
            user_id: Some(99),
        },
        false,
        None,
        None,
        None,
        false,
        None,
    )
    .unwrap();
    enter_phrase(&mut inst);
    assert_eq!(inst.current, 0);
    assert!(inst.context.cube_id.is_none());
    assert!(inst.context.recovered_signer.is_none());

    let labels = crate::home::restore_frame::rendered_labels(inst.view()).await;
    assert!(
        !labels
            .iter()
            .any(|l| l.contains("Secret Foreign Cube") || l == "Open it"),
        "foreign Connect Cube name and Open it must stay hidden: {:?}",
        labels
    );
    assert!(
        labels.iter().any(|l| l.contains("another Connect account")),
        "{:?}",
        labels
    );
}

#[test]
fn same_cube_seed_file_rejects_unbound_v2_v1_and_wrong_pin() {
    let dir = tempfile::tempdir().unwrap();
    let signer = signer_from(&phrase(), Network::Bitcoin);
    let cube_id = uuid::Uuid::new_v4().to_string();
    let plaintext = signer.mnemonic().join(" ");

    // 1. Unbound legacy v2 file (`cube_id == ""`) with no matching Cube record
    // must be rejected even when the PIN matches.
    let unnamed = phrase_descriptor::DuplicateSeedRefusal::UnnamedSeed;
    let unbound_v2 = dir.path().join("unbound-v2.txt");
    let blob = coincube_core::seed_crypt::encrypt(plaintext.as_bytes(), PIN, "", None).unwrap();
    std::fs::write(&unbound_v2, blob).unwrap();
    assert!(
        verify_same_cube_seed_file(&unbound_v2, &signer, PIN, &cube_id, None, false, &unnamed)
            .is_err()
    );

    // 2. Legacy v1 file must be rejected.
    let v1_path = dir.path().join("legacy-v1.txt");
    let mut v1_bytes = coincube_core::seed_crypt::ENCRYPTED_V1_MARKER.to_vec();
    v1_bytes.extend_from_slice(&[0u8; 64]);
    std::fs::write(&v1_path, v1_bytes).unwrap();
    assert!(
        verify_same_cube_seed_file(&v1_path, &signer, PIN, &cube_id, None, false, &unnamed)
            .is_err()
    );

    // 3. Bound v2 file with wrong PIN or wrong Cube id must be rejected, and
    // right (PIN, cube_id) must be accepted.
    let bound_v2 = dir.path().join("bound-v2.txt");
    let blob =
        coincube_core::seed_crypt::encrypt(plaintext.as_bytes(), PIN, &cube_id, None).unwrap();
    std::fs::write(&bound_v2, blob).unwrap();
    assert!(verify_same_cube_seed_file(
        &bound_v2, &signer, "9999", &cube_id, None, false, &unnamed
    )
    .is_err());
    assert!(verify_same_cube_seed_file(
        &bound_v2,
        &signer,
        PIN,
        "other-cube-id",
        None,
        false,
        &unnamed
    )
    .is_err());
    assert!(
        verify_same_cube_seed_file(&bound_v2, &signer, PIN, &cube_id, None, false, &unnamed)
            .is_ok()
    );
}

#[tokio::test]
async fn editing_phrase_after_existing_cube_refusal_clears_notice_and_restores_next() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let existing_signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = existing_signer.fingerprint();
    let cube = crate::app::settings::CubeSettings::new("First Cube".to_owned(), chain)
        .with_master_signer(fp);
    let network_dir = root.network_directory(chain);
    network_dir.init().unwrap();
    existing_signer
        .store_encrypted_seed_only_for_chain(&root, chain, "1234", &cube.id, None)
        .unwrap();
    crate::app::settings::update_settings_file(&network_dir, move |mut settings| {
        settings.cubes.push(cube);
        Some(settings)
    })
    .await
    .unwrap();

    let mut inst = installer(&root);
    enter_phrase(&mut inst);
    assert_eq!(inst.current, 0);
    let labels = crate::home::restore_frame::rendered_labels(inst.view()).await;
    assert!(labels.iter().any(|l| l == "Open it"));
    assert!(!labels.iter().any(|l| l == "Next"));

    // Replacing the phrase with a different valid phrase clears the refusal
    // and lets Next advance.
    let other = coincube_core::bip39::Mnemonic::from_entropy(&[19; 16]).unwrap();
    for (index, word) in other.words().enumerate() {
        drop(inst.update(Message::MnemonicWord(index, word.to_owned())));
    }
    let labels_after = crate::home::restore_frame::rendered_labels(inst.view()).await;
    assert!(!labels_after.iter().any(|l| l == "Open it"));
    assert!(labels_after.iter().any(|l| l == "Next"));

    drop(inst.update(Message::Next));
    assert_eq!(inst.current, 1);
    assert!(inst.context.cube_id.is_some());
    assert!(inst.context.recovered_signer.is_some());
}

#[test]
fn persist_no_descriptor_install_refuses_existing_descriptor_seed_under_other_cube_id() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = signer.fingerprint();
    let existing_id = uuid::Uuid::new_v4().to_string();

    // Existing descriptor-tagged seed file for Cube A.
    signer
        .store_encrypted_for_chain(
            &root,
            chain,
            "deadbeef",
            1_730_000_000,
            "1234",
            &existing_id,
            None,
        )
        .unwrap();
    let before = mnemonic_entries(&root, chain);
    assert_eq!(before.len(), 1);

    // Seed-only restore for Cube B with the same phrase must be refused so it
    // cannot write `mnemonic-{fp}.txt` ahead of Cube A's file.
    let mut ctx = Context::new_for_chain(chain, root.clone(), None, None);
    ctx.cube_id = Some(uuid::Uuid::new_v4().to_string());
    ctx.restore_source = Some(RestoreSource::PasswordKit);
    ctx.recovered_signer = Some(Arc::new(signer_from(&phrase(), Network::Bitcoin)));
    ctx.restore_pin = Some(zeroize::Zeroizing::new(PIN.to_owned()));

    let err = persist_no_descriptor_install(&ctx)
        .expect_err("must refuse writing mnemonic-{fp}.txt over another Cube's descriptor seed");
    assert!(matches!(err, Error::DuplicateSeed(_)), "{:?}", err);
    assert_eq!(mnemonic_entries(&root, chain), before);
    assert!(crate::services::unlock::open_seed_by_fingerprint(
        root.path(),
        chain,
        fp,
        "1234",
        &existing_id,
    )
    .is_ok());
}

#[tokio::test]
async fn late_foreign_connect_cube_refused_at_final_without_name_or_open_that_cube() {
    let _guard = crate::app::session::test_guard();
    let esplora = esplora_server().await;
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let fixture = single_key_vault(Network::Bitcoin);

    // Account B (user_id 99) is signed in and passes the phrase step while the
    // datadir is empty.
    let (mut inst, _) = Installer::try_new_for_chain(
        root.clone(),
        chain,
        UserFlow::RestoreFromPhraseAndDescriptor {
            signed_in: true,
            user_id: Some(99),
        },
        false,
        None,
        None,
        None,
        false,
        None,
    )
    .unwrap();
    enter_phrase(&mut inst);
    assert_eq!(inst.current, 1);
    enter_descriptor(&mut inst, &fixture.to_string());
    assert_eq!(inst.current, 2);
    enter_pin(&mut inst);
    inst.context.bitcoin_backend =
        Some(BitcoinBackend::Esplora(coincubed::config::EsploraConfig {
            addr: esplora.base_url(),
            token: None,
            fallback_addr: None,
            fallback_token: None,
            secondary_fallback_addr: None,
            secondary_fallback_token: None,
        }));
    let name_step = inst.steps.len() - 2;
    inst.current = name_step;
    inst.steps[name_step].load_context(&inst.context);
    drop(inst.update(Message::WalletAliasEdited(CUBE_NAME.into())));

    // After the phrase step and before Final, another window writes Alice's
    // Cube (user_id 42) using the same recovery phrase.
    let existing_signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = existing_signer.fingerprint();
    let foreign_pin = "1111";
    let mut foreign =
        crate::app::settings::CubeSettings::new("Secret Foreign Cube".to_owned(), chain)
            .with_master_signer(fp);
    foreign.connect_owner = Some(crate::app::settings::ConnectOwner {
        user_id: 42,
        email: "alice@example.com".to_owned(),
    });
    let network_dir = root.network_directory(chain);
    network_dir.init().unwrap();
    existing_signer
        .store_encrypted_seed_only_for_chain(&root, chain, foreign_pin, &foreign.id, None)
        .unwrap();
    let foreign_to_save = foreign.clone();
    crate::app::settings::update_settings_file(&network_dir, move |mut settings| {
        settings.cubes.push(foreign_to_save);
        Some(settings)
    })
    .await
    .unwrap();
    let seed_path = MasterSigner::mnemonics_folder_for_chain(root.path(), chain)
        .join(format!("mnemonic-{fp}.txt"));
    let original_seed_bytes = std::fs::read(&seed_path).unwrap();
    let settings_path = network_dir
        .path()
        .join(crate::app::settings::SETTINGS_FILE_NAME);
    let original_settings_bytes = std::fs::read(&settings_path).unwrap();

    // Drive the real Installer into Final.
    let mut queue: VecDeque<Message> = output(inst.update(Message::Next)).await.into();
    let mut saw_hidden_refusal = false;
    while let Some(message) = queue.pop_front() {
        if let Message::Installed(_, Err(ref e)) = message {
            assert!(
                matches!(
                    e,
                    Error::DuplicateSeed(phrase_descriptor::DuplicateSeedRefusal::HiddenCube)
                ),
                "expected HiddenCube refusal for foreign-owned Cube, got: {:?}",
                e
            );
            saw_hidden_refusal = true;
        }
        queue.extend(output(inst.update(message)).await);
    }
    assert!(saw_hidden_refusal, "install must fail with HiddenCube");

    // Final view uses the phrase step's hidden sentence and leaks neither the
    // foreign Cube's name nor "Open that Cube".
    let labels = crate::home::restore_frame::rendered_labels(inst.view()).await;
    assert!(
        labels
            .iter()
            .any(|l| l.contains(&phrase_descriptor::existing_hidden_cube_error())),
        "{:?}",
        labels
    );
    assert!(
        !labels.iter().any(|l| l.contains("Secret Foreign Cube")
            || l.contains("Open that Cube")
            || l.contains("Unexpected:")),
        "foreign Connect Cube name and Open that Cube must stay hidden: {:?}",
        labels
    );

    // Spanish formatting on the UI thread matches the phrase step's Spanish
    // hidden sentence and omits the name and "Abre ese Cube".
    let es_msg = coincube_ui::locale::render_in(coincube_ui::locale::Language::Spanish, || {
        Error::DuplicateSeed(phrase_descriptor::DuplicateSeedRefusal::HiddenCube).to_string()
    });
    assert!(es_msg.contains("otra cuenta de Connect"), "{}", es_msg);
    assert!(
        !es_msg.contains("Secret Foreign Cube") && !es_msg.contains("Abre ese Cube"),
        "{}",
        es_msg
    );

    // Pre-write refusal leaves the foreign Cube's seed file and settings.json
    // byte-for-byte untouched and still unlockable.
    assert_eq!(mnemonic_entries(&root, chain), vec![seed_path.clone()]);
    assert_eq!(std::fs::read(&seed_path).unwrap(), original_seed_bytes);
    assert_eq!(
        std::fs::read(&settings_path).unwrap(),
        original_settings_bytes
    );
    assert!(matches!(
        unlock_cube_with_pin(&root, &foreign, foreign_pin),
        crate::services::unlock::PinOutcome::Unlock(_)
    ));
}

#[tokio::test]
async fn write_boundary_duplicate_refusal_respects_connect_account_visibility() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let existing_signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = existing_signer.fingerprint();

    let mut foreign =
        crate::app::settings::CubeSettings::new("Secret Foreign Cube".to_owned(), chain)
            .with_master_signer(fp);
    foreign.connect_owner = Some(crate::app::settings::ConnectOwner {
        user_id: 42,
        email: "alice@example.com".to_owned(),
    });
    let network_dir = root.network_directory(chain);
    network_dir.init().unwrap();
    existing_signer
        .store_encrypted_seed_only_for_chain(&root, chain, "1111", &foreign.id, None)
        .unwrap();
    let foreign_to_save = foreign.clone();
    crate::app::settings::update_settings_file(&network_dir, move |mut settings| {
        settings.cubes.push(foreign_to_save);
        Some(settings)
    })
    .await
    .unwrap();

    let make_ctx = |signed_in: bool, user_id: Option<u32>, cube_id: String| {
        let mut ctx = Context::new_for_chain(chain, root.clone(), None, None);
        ctx.cube_id = Some(cube_id);
        ctx.restore_source = Some(RestoreSource::PasswordKit);
        ctx.recovered_signer = Some(Arc::new(signer_from(&phrase(), Network::Bitcoin)));
        ctx.restore_pin = Some(zeroize::Zeroizing::new(PIN.to_owned()));
        ctx.connect_account_signed_in = signed_in;
        ctx.connect_account_user_id = user_id;
        ctx
    };

    // 1. Different signed-in user: hidden (both different Cube id and same
    // Cube id via seed-only password-kit install).
    let diff_user_ctx = make_ctx(true, Some(99), uuid::Uuid::new_v4().to_string());
    assert!(matches!(
        persist_no_descriptor_install(&diff_user_ctx),
        Err(Error::DuplicateSeed(
            phrase_descriptor::DuplicateSeedRefusal::HiddenCube
        ))
    ));
    let same_id_foreign_ctx = make_ctx(true, Some(99), foreign.id.clone());
    assert!(matches!(
        persist_no_descriptor_install(&same_id_foreign_ctx),
        Err(Error::DuplicateSeed(
            phrase_descriptor::DuplicateSeedRefusal::HiddenCube
        ))
    ));

    // 2. Signed in with profile not loaded yet (user_id == None): fail closed.
    let unknown_user_ctx = make_ctx(true, None, uuid::Uuid::new_v4().to_string());
    assert!(matches!(
        persist_no_descriptor_install(&unknown_user_ctx),
        Err(Error::DuplicateSeed(
            phrase_descriptor::DuplicateSeedRefusal::HiddenCube
        ))
    ));

    // 3. Same Connect owner: visible and named.
    let same_owner_ctx = make_ctx(true, Some(42), uuid::Uuid::new_v4().to_string());
    assert!(matches!(
        persist_no_descriptor_install(&same_owner_ctx),
        Err(Error::DuplicateSeed(
            phrase_descriptor::DuplicateSeedRefusal::NamedCube(name)
        )) if name == "Secret Foreign Cube"
    ));

    // 4. Signed out: offline Cubes stay named.
    let signed_out_ctx = make_ctx(false, None, uuid::Uuid::new_v4().to_string());
    assert!(matches!(
        persist_no_descriptor_install(&signed_out_ctx),
        Err(Error::DuplicateSeed(
            phrase_descriptor::DuplicateSeedRefusal::NamedCube(name)
        )) if name == "Secret Foreign Cube"
    ));

    // 5. Kit-file flow propagates signed_in + user_id from KitFileCubeLimit
    // into Context.
    let mut limit = crate::installer::step::recovery_kit_file_restore::tests::roomy_limit();
    limit.signed_in = true;
    limit.user_id = Some(99);
    let (kit_inst, _) = Installer::try_new_for_chain(
        root.clone(),
        chain,
        UserFlow::RestoreFromRecoveryKitFile {
            kit: crate::installer::step::recovery_kit_file_restore::KitFileSource::new(
                "kit.coincube-kit",
                Vec::new(),
            ),
            limit,
        },
        false,
        None,
        None,
        None,
        false,
        None,
    )
    .unwrap();
    assert!(kit_inst.context.connect_account_signed_in());
    assert_eq!(kit_inst.context.connect_account_user_id, Some(99));

    // 6. Phone recovery (`RecoverOwnCubeWithPhone`) propagates `user_id` into
    // Context so resuming the signed-in owner's own Cube (matching `cube_id`
    // and `connect_owner.user_id`) is permitted while a foreign owner is
    // refused with `HiddenCube`.
    let mut authed = crate::services::coincube::CoincubeClient::for_test("http://127.0.0.1:1");
    authed.set_token("synthetic-phone-token");
    let (mut same_owner_phone, _) = Installer::try_new_for_chain(
        root.clone(),
        chain,
        UserFlow::RecoverOwnCubeWithPhone {
            cube_id: 7,
            full_cube: true,
            user_id: Some(42),
        },
        false,
        None,
        None,
        None,
        false,
        Some(authed.clone()),
    )
    .unwrap();
    same_owner_phone.context.cube_id = Some(foreign.id.clone());
    same_owner_phone.context.restore_source = Some(RestoreSource::KeychainSeal);
    same_owner_phone.context.recovered_signer =
        Some(Arc::new(signer_from(&phrase(), Network::Bitcoin)));
    same_owner_phone.context.restore_pin = Some(zeroize::Zeroizing::new("1111".to_owned()));
    assert!(
        persist_no_descriptor_install(&same_owner_phone.context).is_ok(),
        "same-owner phone restore retry with matching cube_id must succeed"
    );

    let (mut foreign_owner_phone, _) = Installer::try_new_for_chain(
        root.clone(),
        chain,
        UserFlow::RecoverOwnCubeWithPhone {
            cube_id: 7,
            full_cube: true,
            user_id: Some(99),
        },
        false,
        None,
        None,
        None,
        false,
        Some(authed),
    )
    .unwrap();
    foreign_owner_phone.context.cube_id = Some(foreign.id.clone());
    foreign_owner_phone.context.restore_source = Some(RestoreSource::KeychainSeal);
    foreign_owner_phone.context.recovered_signer =
        Some(Arc::new(signer_from(&phrase(), Network::Bitcoin)));
    foreign_owner_phone.context.restore_pin = Some(zeroize::Zeroizing::new("1111".to_owned()));
    assert!(matches!(
        persist_no_descriptor_install(&foreign_owner_phone.context),
        Err(Error::DuplicateSeed(
            phrase_descriptor::DuplicateSeedRefusal::HiddenCube
        ))
    ));
}
