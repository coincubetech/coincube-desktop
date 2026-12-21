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

/// A single-key Taproot (`tr()`) Vault from the phrase. Vaults are P2WSH only,
/// so the restore must refuse it.
fn taproot_vault(network: Network) -> CoincubeDescriptor {
    let me = signer_from(&phrase(), network);
    let descriptor = CoincubeDescriptor::new(
        CoincubePolicy::new(
            PathInfo::Single(key(&me, "48'/0'/0'/2'")),
            BTreeMap::from([(TIMELOCK, PathInfo::Single(key(&me, "48'/0'/1'/2'")))]),
        )
        .unwrap(),
    );
    assert!(descriptor.is_taproot());
    assert!(descriptor.to_string().starts_with("tr("));
    descriptor
}

const TAPROOT_TITLE: &str = "This Vault uses Taproot, which COINCUBE doesn't support.";
const TAPROOT_DETAIL: &str = "Use a P2WSH Vault descriptor. Nothing has been installed.";

/// The step is locked on the Taproot refusal, shows its reason (in English
/// and Spanish) and no key review, and nothing reached the disk.
async fn assert_taproot_refused(installer: &Installer, dir: &std::path::Path) {
    use coincube_ui::locale::{render_in, Language};

    assert_eq!(installer.current, 1, "Continue stays locked");
    assert!(installer.context.descriptor.is_none());
    assert!(
        installer.context.restore_pin.is_none(),
        "no PIN was asked for"
    );
    let labels = crate::home::restore_frame::rendered_labels(installer.view()).await;
    assert!(labels.iter().any(|l| l == TAPROOT_TITLE), "{:?}", labels);
    assert!(labels.iter().any(|l| l == TAPROOT_DETAIL), "{:?}", labels);
    assert!(!labels
        .iter()
        .any(|l| l == "Signs here" || l == "Not on this device"));

    let spanish = crate::home::restore_frame::rendered_labels(render_in(Language::Spanish, || {
        installer.view()
    }))
    .await;
    assert!(
        spanish
            .iter()
            .any(|l| l == "Este Vault usa Taproot, que COINCUBE no admite."),
        "{:?}",
        spanish
    );
    assert!(
        spanish
            .iter()
            .any(|l| l == "Usa un descriptor de Vault P2WSH. No se ha instalado nada."),
        "{:?}",
        spanish
    );

    // No seed file, no Cube record, no Vault.
    assert!(is_empty_dir(dir), "nothing was written");
}

#[tokio::test]
async fn taproot_descriptor_refused_nothing_installed() {
    let taproot = taproot_vault(Network::Bitcoin).to_string();
    let refusal =
        crate::installer::phrase_descriptor::read_vault_descriptor(&taproot, ChainId::Bitcoin)
            .unwrap_err();
    assert_eq!(refusal, DescriptorRefusal::Taproot);
    assert_eq!(refusal.title(), TAPROOT_TITLE);
    assert_eq!(refusal.detail(), TAPROOT_DETAIL);

    // Refused on test networks too, not only on Bitcoin.
    assert_eq!(
        crate::installer::phrase_descriptor::read_vault_descriptor(
            &taproot_vault(Network::Testnet).to_string(),
            ChainId::Testnet4,
        ),
        Err(DescriptorRefusal::Taproot)
    );

    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let mut installer = installer(&root);
    enter_phrase(&mut installer);
    assert_eq!(installer.current, 1);
    enter_descriptor(&mut installer, &taproot);
    assert_taproot_refused(&installer, dir.path()).await;
}

#[tokio::test]
async fn taproot_descriptor_file_refused_nothing_installed() {
    let mut file =
        crate::backup::Backup::from_descriptor(taproot_vault(Network::Bitcoin), Network::Bitcoin);
    file.chain = Some(ChainId::Bitcoin);
    let file = file.to_string();
    assert_eq!(
        crate::installer::phrase_descriptor::read_vault_descriptor(&file, ChainId::Bitcoin),
        Err(DescriptorRefusal::Taproot)
    );

    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let mut installer = installer(&root);
    enter_phrase(&mut installer);
    assert_eq!(installer.current, 1);
    drop(installer.update(Message::DefineDescriptor(
        message::DefineDescriptor::DescriptorFileLoaded(
            0,
            Ok(("coincube-taproot-vault.json".into(), file)),
        ),
    )));
    drop(installer.update(Message::Next));
    assert_taproot_refused(&installer, dir.path()).await;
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
        message::DefineDescriptor::DescriptorFileLoaded(
            0,
            Ok(("coincube-4qv8r2ns.txt".into(), format!("{fixture}\n"))),
        ),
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
        message::DefineDescriptor::DescriptorFileLoaded(
            0,
            Ok(("coincube-4qv8r2ns.txt".into(), fixture.to_string())),
        ),
    )));
    drop(installer.update(Message::DefineDescriptor(
        message::DefineDescriptor::DescriptorFileLoaded(0, Err("invalid utf-8".into())),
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
    assert_eq!(files_after_first.len(), 2);
    let fp = first.cube.master_signer_fingerprint.unwrap();

    // A second run of phrase+descriptor restore stops on Step 0 and names the
    // first Cube without minting a second id or writing additional files.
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

    // No additional ciphertext was written, and the first Cube's PIN still unlocks it.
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

    // Retry 1: retains a master seed alongside the descriptor-tagged file.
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
    assert_eq!(after_first_retry.len(), 2);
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
async fn fresh_phrase_descriptor_restore_keeps_seed_after_vault_delete() {
    let _guard = crate::app::session::test_guard();
    let connect = MockServer::start_async().await;
    let esplora = esplora_server().await;
    let dir = tempfile::tempdir().unwrap();
    assert!(is_empty_dir(dir.path()));
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let fixture = single_key_vault(Network::Bitcoin);
    let expected_signer = signer_from(&phrase(), Network::Bitcoin);
    let fingerprint = expected_signer.fingerprint();
    let expected_words = expected_signer.mnemonic();

    let restored = restore(&root, &fixture.to_string(), &connect, &esplora).await;
    let cube_id = restored.cube.id.clone();
    assert_eq!(mnemonic_entries(&root, chain).len(), 2);
    assert_eq!(restored.cube.master_signer_fingerprint, Some(fingerprint));

    let network_dir = root.network_directory(chain);
    crate::delete::delete_wallet(&network_dir, &restored.settings)
        .await
        .map_err(|e| e.to_string())
        .expect("delete the restored Vault");
    // Reopen using only the saved Cube and on-disk seed, with no installer or
    // unlocked-session signer available to hide a missing seed file.
    drop(restored);
    crate::app::session::close_cube(&cube_id);

    let settings = crate::app::settings::Settings::from_file(&network_dir).unwrap();
    assert!(settings.wallets.is_empty());
    assert_eq!(mnemonic_entries(&root, chain).len(), 1);
    let seed_path = MasterSigner::mnemonics_folder_for_chain(root.path(), chain)
        .join(format!("mnemonic-{fingerprint}.txt"));
    assert!(
        seed_path.is_file(),
        "the Cube master seed survives Vault delete"
    );
    let cube = settings.cubes.iter().find(|c| c.id == cube_id).unwrap();
    assert_eq!(cube.master_signer_fingerprint, Some(fingerprint));

    match unlock_cube_with_pin(&root, cube, PIN) {
        crate::services::unlock::PinOutcome::Unlock(unlocked) => {
            assert_eq!(unlocked.words(), expected_words);
        }
        other => panic!("expected Unlock outcome with restore PIN, got {:?}", other),
    }
    let seed = crate::services::unlock::open_seed_by_fingerprint(
        root.path(),
        chain,
        fingerprint,
        PIN,
        &cube_id,
    )
    .expect("the restore PIN decrypts the surviving seed");
    assert_eq!(seed.words(), expected_words);
}

#[tokio::test]
async fn phrase_descriptor_pending_seed_files_follow_the_retry_pin() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let fixture = single_key_vault(Network::Bitcoin);
    let signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = signer.fingerprint();
    let mut first = installer(&root);
    enter_phrase(&mut first);
    enter_descriptor(&mut first, &fixture.to_string());
    enter_pin(&mut first);
    let cube_id = first.context.cube_id.clone().unwrap();
    let mut wallet_id = WalletId::generate(&fixture);
    persist_recovered_signer_with_secret_loader(&first.context, &signer, &wallet_id, chain, || {
        Ok(None)
    })
    .unwrap();
    drop(first);

    let mut retry = installer(&root);
    enter_phrase(&mut retry);
    assert_eq!(retry.current, 1, "both pending seed files permit resuming");
    assert_eq!(retry.context.cube_id.as_ref(), Some(&cube_id));
    enter_descriptor(&mut retry, &fixture.to_string());
    enter_pin(&mut retry);
    let new_pin = "1357";
    retry.context.restore_pin = Some(zeroize::Zeroizing::new(new_pin.to_owned()));
    wallet_id.timestamp = wallet_id.timestamp.map(|timestamp| timestamp + 1);
    persist_recovered_signer_with_secret_loader(&retry.context, &signer, &wallet_id, chain, || {
        Ok(None)
    })
    .unwrap();

    let pending = phrase_descriptor::read_pending_restore(&root, chain, fp)
        .unwrap()
        .unwrap();
    assert_eq!(pending.cube_id, cube_id);
    assert_eq!(pending.mnemonic_files.len(), 2);
    let files = mnemonic_entries(&root, chain);
    assert_eq!(files.len(), 2, "the superseded Vault seed was removed");
    for path in files {
        assert!(pending
            .mnemonic_files
            .contains(&path.file_name().unwrap().to_str().unwrap().to_owned()));
        let bytes = std::fs::read(path).unwrap();
        let plaintext = coincube_core::seed_crypt::decrypt_with(&bytes, new_pin, &cube_id, None)
            .expect("both seed files must use the retry PIN and original Cube id");
        assert_eq!(plaintext.as_slice(), phrase().to_string().as_bytes());
        assert!(coincube_core::seed_crypt::decrypt_with(&bytes, PIN, &cube_id, None).is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_install_after_seed_write_cleans_up_pending_master_seed_and_allows_other_restore() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let fixture = single_key_vault(Network::Bitcoin);
    let signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = signer.fingerprint();

    let mut inst = installer(&root);
    enter_phrase(&mut inst);
    enter_descriptor(&mut inst, &fixture.to_string());
    enter_pin(&mut inst);
    let wallet_id = WalletId::generate(&fixture);
    persist_recovered_signer_with_secret_loader(&inst.context, &signer, &wallet_id, chain, || {
        Ok(None)
    })
    .unwrap();
    assert_eq!(mnemonic_entries(&root, chain).len(), 2);
    assert!(phrase_descriptor::read_pending_restore(&root, chain, fp)
        .unwrap()
        .is_some());

    // Simulate a post-seed-write failure (e.g. settings write failure) handled
    // by `handle_install_failure`. Both the Vault seed and the pending master
    // seed + marker must be cleaned up so alternate restore flows are unblocked.
    tokio::task::block_in_place(|| {
        drop(inst.update(Message::Installed(
            Some(wallet_id),
            Err(Error::Unexpected(
                "simulated post-seed-write failure".into(),
            )),
        )));
    });
    assert!(
        mnemonic_entries(&root, chain).is_empty(),
        "failed fresh restore must not leave an orphan master seed on disk"
    );
    assert!(
        phrase_descriptor::read_pending_restore(&root, chain, fp)
            .unwrap()
            .is_none(),
        "failed fresh restore must clear its pending-restore marker"
    );

    // An alternate restore (e.g. PasswordKit with its own Connect Cube UUID)
    // must now succeed without hitting DuplicateSeed(UnnamedSeed).
    let mut kit_ctx = Context::new_for_chain(chain, root.clone(), None, None);
    let kit_cube_id = uuid::Uuid::new_v4().to_string();
    kit_ctx.cube_id = Some(kit_cube_id.clone());
    kit_ctx.restore_source = Some(RestoreSource::PasswordKit);
    kit_ctx.recovered_signer = Some(Arc::new(signer_from(&phrase(), Network::Bitcoin)));
    kit_ctx.restore_pin = Some(zeroize::Zeroizing::new(PIN.to_owned()));
    let kit_wallet_id = WalletId::generate(&fixture);
    persist_recovered_signer_with_secret_loader(
        &kit_ctx,
        kit_ctx.recovered_signer.as_ref().unwrap(),
        &kit_wallet_id,
        chain,
        || Ok(None),
    )
    .expect("alternate restore with a different Cube UUID must succeed after cleanup");

    // PasswordKit full restore also writes both the Vault seed and master seed,
    // so deleting the Vault preserves a decryptable Cube master seed.
    assert_eq!(mnemonic_entries(&root, chain).len(), 2);
    let network_dir = root.network_directory(chain);
    let wallet = WalletSettings {
        name: wallet_name(&fixture),
        alias: Some(CUBE_NAME.into()),
        descriptor_checksum: kit_wallet_id.descriptor_checksum.clone(),
        pinned_at: kit_wallet_id.timestamp,
        keys: Vec::new(),
        hardware_wallets: Vec::new(),
        start_internal_bitcoind: Some(false),
        pending_rescan: None,
        keychain_keys_recorded: false,
    };
    crate::delete::delete_wallet(&network_dir, &wallet)
        .await
        .map_err(|e| e.to_string())
        .expect("delete restored PasswordKit Vault");
    assert_eq!(mnemonic_entries(&root, chain).len(), 1);
    let surviving = crate::services::unlock::open_seed_by_fingerprint(
        root.path(),
        chain,
        fp,
        PIN,
        &kit_cube_id,
    )
    .expect("PasswordKit Cube master seed survives Vault delete");
    assert_eq!(
        surviving.words(),
        signer_from(&phrase(), Network::Bitcoin).mnemonic()
    );
}

#[test]
fn failed_install_cleanup_clears_orphan_marker_and_preserves_seeds_when_wallet_delete_fails() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let fixture = single_key_vault(Network::Bitcoin);
    let signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = signer.fingerprint();

    // Case A: no seed files on disk, stale pending-restore marker present.
    // Even when wallet directory cleanup fails (`wallet_cleanup_ok = false`),
    // clearing the stale marker is safe because no seed files exist.
    let mut inst_a = installer(&root);
    enter_phrase(&mut inst_a);
    let cube_id_a = inst_a.context.cube_id.clone().unwrap();
    record_pending_restore_files(
        &root,
        chain,
        &signer,
        &cube_id_a,
        &inst_a.context.restore_attempt_id,
        vec![],
    )
    .unwrap();
    assert!(mnemonic_entries(&root, chain).is_empty());
    assert!(phrase_descriptor::read_pending_restore(&root, chain, fp)
        .unwrap()
        .is_some());

    cleanup_failed_pending_restore(&inst_a.context, &signer, false);
    assert!(
        phrase_descriptor::read_pending_restore(&root, chain, fp)
            .unwrap()
            .is_none(),
        "stale pending-restore marker must be cleared when no seed files exist even if wallet cleanup failed"
    );

    // Case B: pending seed files + marker exist on disk. When wallet cleanup
    // fails, keep both seed files and marker intact for same-Cube retry; when
    // wallet cleanup succeeds, remove both seed files and clear the marker.
    let mut inst_b = installer(&root);
    enter_phrase(&mut inst_b);
    enter_descriptor(&mut inst_b, &fixture.to_string());
    enter_pin(&mut inst_b);
    let wallet_id = WalletId::generate(&fixture);
    persist_recovered_signer_with_secret_loader(
        &inst_b.context,
        &signer,
        &wallet_id,
        chain,
        || Ok(None),
    )
    .unwrap();
    assert_eq!(mnemonic_entries(&root, chain).len(), 2);
    assert!(phrase_descriptor::read_pending_restore(&root, chain, fp)
        .unwrap()
        .is_some());

    cleanup_failed_pending_restore(&inst_b.context, &signer, false);
    assert_eq!(
        mnemonic_entries(&root, chain).len(),
        2,
        "pending seed files must be preserved when wallet cleanup failed"
    );
    assert!(
        phrase_descriptor::read_pending_restore(&root, chain, fp)
            .unwrap()
            .is_some(),
        "pending-restore marker must be preserved while pending seed files remain on disk"
    );

    cleanup_failed_pending_restore(&inst_b.context, &signer, true);
    assert!(
        mnemonic_entries(&root, chain).is_empty(),
        "pending seed files must be removed when wallet cleanup succeeds"
    );
    assert!(
        phrase_descriptor::read_pending_restore(&root, chain, fp)
            .unwrap()
            .is_none(),
        "pending-restore marker must be cleared after pending seed files are removed"
    );
}

#[test]
fn staged_new_seed_file_write_never_leaves_partial_target_or_overwrites() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = signer.fingerprint();
    let folder =
        coincube_core::signer::MasterSigner::mnemonics_folder_for_chain(root.path(), chain);
    let filename = coincube_core::signer::MnemonicFileName {
        fingerprint: fp,
        descriptor_info: None,
    }
    .to_string();
    let target = folder.join(&filename);

    // Injected staging failure must leave neither the target nor any temp file.
    let err = store_new_seed_file_atomically_with_writer(
        &target,
        &signer,
        PIN,
        "cube-atomic",
        None,
        |file, _| {
            use std::io::Write;
            let _ = file.write_all(b"partial");
            Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "injected disk full",
            ))
        },
    )
    .expect_err("injected write failure must propagate");
    assert_eq!(err.kind(), std::io::ErrorKind::WriteZero);
    assert!(
        !target.exists(),
        "failed write must not publish target file"
    );
    assert!(
        mnemonic_entries(&root, chain).is_empty(),
        "failed write must clean up staged temp files"
    );

    // Normal atomic write publishes the encrypted seed and cleans up temp files.
    store_new_seed_file_atomically(&target, &signer, PIN, "cube-atomic", None).unwrap();
    let original_bytes = std::fs::read(&target).unwrap();
    assert_eq!(mnemonic_entries(&root, chain), vec![target.clone()]);

    // Existing target must never be overwritten.
    let exists_err = store_new_seed_file_atomically(&target, &signer, PIN, "cube-atomic", None)
        .expect_err("existing seed file must return AlreadyExists");
    assert_eq!(exists_err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&target).unwrap(), original_bytes);
    assert_eq!(mnemonic_entries(&root, chain), vec![target]);
}

#[test]
fn staged_new_seed_file_does_not_overwrite_target_created_during_publication() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = signer.fingerprint();
    let folder =
        coincube_core::signer::MasterSigner::mnemonics_folder_for_chain(root.path(), chain);
    let filename = coincube_core::signer::MnemonicFileName {
        fingerprint: fp,
        descriptor_info: None,
    }
    .to_string();
    let target = folder.join(&filename);
    let sentinel = b"concurrent-writer-seed";

    let err = store_new_seed_file_atomically_with_writer(
        &target,
        &signer,
        PIN,
        "cube-race",
        None,
        |file, sealed| {
            use std::io::Write;
            file.write_all(sealed)?;
            file.sync_all()?;
            // Simulate another writer creating the target after the initial
            // existence check passed and before hard-link publication.
            std::fs::write(&target, sentinel)
        },
    )
    .expect_err("target created during publication must fail with AlreadyExists");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(
        std::fs::read(&target).unwrap(),
        sentinel,
        "concurrently created target file must be preserved untouched"
    );
    let entries: Vec<_> = std::fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(
        entries,
        vec![target],
        "no staged temp files may remain after publication conflict"
    );
}

#[test]
fn failed_install_cleanup_does_not_remove_newer_attempt_for_same_cube() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let fixture = single_key_vault(Network::Bitcoin);
    let signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = signer.fingerprint();

    let mut inst_a = installer(&root);
    enter_phrase(&mut inst_a);
    let shared_cube_id = inst_a.context.cube_id.clone().unwrap();

    let mut inst_b = installer(&root);
    enter_phrase(&mut inst_b);
    inst_b.context.cube_id = Some(shared_cube_id.clone());
    enter_descriptor(&mut inst_b, &fixture.to_string());
    enter_pin(&mut inst_b);
    assert_ne!(
        inst_a.context.restore_attempt_id,
        inst_b.context.restore_attempt_id
    );

    // Case 1: Attempt B has already written its marker before any seed file exists.
    // Attempt A's delayed cleanup must leave Attempt B's marker intact.
    record_pending_restore_files(
        &root,
        chain,
        &signer,
        &shared_cube_id,
        &inst_b.context.restore_attempt_id,
        vec![],
    )
    .unwrap();
    cleanup_failed_pending_restore(&inst_a.context, &signer, true);
    let marker = phrase_descriptor::read_pending_restore(&root, chain, fp)
        .unwrap()
        .expect("Attempt A must not clear Attempt B's orphan marker");
    assert_eq!(
        marker.attempt_id.as_deref(),
        Some(inst_b.context.restore_attempt_id.as_str())
    );

    // Case 2: Attempt B persists its seed files + marker for the same Cube id.
    let wallet_id = WalletId::generate(&fixture);
    persist_recovered_signer_with_secret_loader(
        &inst_b.context,
        &signer,
        &wallet_id,
        chain,
        || Ok(None),
    )
    .unwrap();
    assert_eq!(mnemonic_entries(&root, chain).len(), 2);

    // Attempt A fails later and tries to clean up with the same cube_id and signer.
    cleanup_failed_pending_restore(&inst_a.context, &signer, true);
    assert_eq!(
        mnemonic_entries(&root, chain).len(),
        2,
        "Attempt A must not remove Attempt B's pending seed files"
    );
    let marker = phrase_descriptor::read_pending_restore(&root, chain, fp)
        .unwrap()
        .expect("Attempt A must not clear Attempt B's pending-restore marker");
    assert_eq!(
        marker.attempt_id.as_deref(),
        Some(inst_b.context.restore_attempt_id.as_str())
    );

    // Attempt B itself can still clean up its own files and marker.
    cleanup_failed_pending_restore(&inst_b.context, &signer, true);
    assert!(mnemonic_entries(&root, chain).is_empty());
    assert!(phrase_descriptor::read_pending_restore(&root, chain, fp)
        .unwrap()
        .is_none());
}

#[test]
fn pending_restore_marker_uses_v2_and_cleans_up_legacy_marker() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let network_dir = root.network_directory(chain);
    network_dir.init().unwrap();
    let signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = signer.fingerprint();

    let v2_path = phrase_descriptor::pending_restore_path(&network_dir, fp);
    let legacy_path = phrase_descriptor::legacy_pending_restore_path(&network_dir, fp);
    assert_ne!(v2_path, legacy_path);

    // Pre-existing legacy marker without attempt_id stays readable on upgrade.
    let legacy_json = serde_json::json!({
        "cube_id": "cube-legacy",
        "fingerprint": fp.to_string(),
        "master_pubkey_sha256": phrase_descriptor::master_pubkey_sha256(&signer),
        "mnemonic_files": ["seed.txt"],
    });
    std::fs::write(&legacy_path, serde_json::to_vec(&legacy_json).unwrap()).unwrap();
    let read_legacy = phrase_descriptor::read_pending_restore(&root, chain, fp)
        .unwrap()
        .expect("legacy pending-restore marker must remain readable");
    assert_eq!(read_legacy.cube_id, "cube-legacy");
    assert!(read_legacy.attempt_id.is_none());

    // Writing a new marker writes v2 and removes the legacy marker so an older
    // desktop cannot resume and delete the standalone master seed.
    let v2_record = phrase_descriptor::PendingRestoreSeed {
        cube_id: "cube-v2".to_owned(),
        attempt_id: Some("attempt-v2".to_owned()),
        fingerprint: fp.to_string(),
        master_pubkey_sha256: phrase_descriptor::master_pubkey_sha256(&signer),
        mnemonic_files: vec!["seed.txt".to_owned()],
    };
    phrase_descriptor::write_pending_restore(&root, chain, fp, &v2_record).unwrap();
    assert!(v2_path.exists(), "v2 marker must be written");
    assert!(
        !legacy_path.exists(),
        "writing v2 marker must remove legacy marker"
    );
    let read_v2 = phrase_descriptor::read_pending_restore(&root, chain, fp)
        .unwrap()
        .expect("v2 pending-restore marker must be readable");
    assert_eq!(read_v2.cube_id, "cube-v2");
    assert_eq!(read_v2.attempt_id.as_deref(), Some("attempt-v2"));

    // Clear removes both v2 and legacy paths.
    std::fs::write(&legacy_path, serde_json::to_vec(&legacy_json).unwrap()).unwrap();
    phrase_descriptor::clear_pending_restore(&root, chain, fp);
    assert!(!v2_path.exists());
    assert!(!legacy_path.exists());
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

#[tokio::test]
async fn final_committed_install_blocks_previous_and_keeps_original_pin_on_retry() {
    let _guard = crate::app::session::test_guard();
    let esplora = esplora_server().await;
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let fixture = single_key_vault(Network::Bitcoin);

    let mut inst = installer(&root);
    enter_phrase(&mut inst);
    enter_descriptor(&mut inst, &fixture.to_string());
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
    while inst.current < inst.steps.len() - 2 {
        inst.current += 1;
    }
    inst.steps[inst.current].load_context(&inst.context);
    drop(inst.update(Message::WalletAliasEdited(CUBE_NAME.into())));

    let mut queue: VecDeque<Message> = output(inst.update(Message::Next)).await.into();
    while let Some(msg) = queue.pop_front() {
        assert!(
            !matches!(msg, Message::Installed(_, Err(_))),
            "unexpected install error"
        );
        queue.extend(output(inst.update(msg)).await);
    }
    assert!(inst.steps[inst.current].restore_done());
    assert!(inst.steps[inst.current].install_committed());
    let final_idx = inst.current;

    // Simulate a Cube save failure after pressing Open Cube.
    let exit_msgs = output(inst.update(Message::OpenRestoredCube)).await;
    let ws = exit_msgs
        .iter()
        .find_map(|m| match m {
            Message::Exit(Some(ws), _) => Some((**ws).clone()),
            _ => None,
        })
        .expect("Open Cube must emit Exit with wallet settings");
    drop(inst.update(Message::CubeSaveFailed("disk temporarily full".into())));

    // Attempting to step Back after install committed must be ignored so the
    // user cannot overwrite `ctx.restore_pin` while retrying the Cube save.
    drop(inst.update(Message::Previous));
    assert_eq!(inst.current, final_idx);
    assert_eq!(
        inst.context.restore_pin.as_deref().map(String::as_str),
        Some(PIN)
    );

    // Retrying Open Cube re-emits Exit with the original PIN that unlocks the seed.
    let retry_msgs = output(inst.update(Message::OpenRestoredCube)).await;
    assert!(retry_msgs.iter().any(|m| matches!(m, Message::Exit(..))));
    let fp = signer_from(&phrase(), Network::Bitcoin).fingerprint();
    let cube_id = inst.context.cube_id.clone().unwrap();
    assert!(crate::services::unlock::open_seed_by_fingerprint(
        root.path(),
        chain,
        fp,
        PIN,
        &cube_id,
    )
    .is_ok());

    // Final::new() also offers Retry instead of Back when Cube save fails after
    // install succeeded.
    let mut plain = Final::new();
    let _ = plain.update(
        &mut HardwareWallets::new(root.clone(), Network::Bitcoin),
        Message::Installed(Some(ws.wallet_id()), Ok(Some(ws))),
    );
    let _ = plain.update(
        &mut HardwareWallets::new(root.clone(), Network::Bitcoin),
        Message::CubeSaveFailed("settings write failed".into()),
    );
    assert!(plain.install_committed());
    let labels = crate::home::restore_frame::rendered_labels(plain.view(
        &HardwareWallets::new(root.clone(), Network::Bitcoin),
        (1, 1),
    ))
    .await;
    assert!(labels.iter().any(|l| l == "Retry"), "{:?}", labels);
    let retry = output(plain.update(
        &mut HardwareWallets::new(root.clone(), Network::Bitcoin),
        Message::RetryCubeSave,
    ))
    .await;
    assert!(retry.iter().any(|m| matches!(m, Message::Exit(Some(_), _))));

    // Final::new() with a committed seed-only install (`Ok(None)`) must also
    // mark the install committed and offer Retry instead of Back on CubeSaveFailed.
    let mut seed_only = Final::new();
    let _ = seed_only.update(
        &mut HardwareWallets::new(root.clone(), Network::Bitcoin),
        Message::Installed(None, Ok(None)),
    );
    let _ = seed_only.update(
        &mut HardwareWallets::new(root.clone(), Network::Bitcoin),
        Message::CubeSaveFailed("settings write failed".into()),
    );
    assert!(seed_only.install_committed());
    let seed_only_labels = crate::home::restore_frame::rendered_labels(seed_only.view(
        &HardwareWallets::new(root.clone(), Network::Bitcoin),
        (1, 1),
    ))
    .await;
    assert!(
        seed_only_labels.iter().any(|l| l == "Retry"),
        "{:?}",
        seed_only_labels
    );
    let seed_only_reload = output(seed_only.load()).await;
    assert!(seed_only_reload
        .iter()
        .any(|m| matches!(m, Message::RetryCubeSave)));
}

#[tokio::test]
async fn interrupted_restore_after_seed_write_resumes_on_relaunch_even_with_new_pin() {
    let _guard = crate::app::session::test_guard();
    let esplora = esplora_server().await;
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let fixture = single_key_vault(Network::Bitcoin);
    let signer = signer_from(&phrase(), Network::Bitcoin);
    let fp = signer.fingerprint();

    // Attempt 1: completes `install_local_wallet` and lands on Done, then
    // drops before clicking Open Cube (no Cube saved in `settings.json`).
    let mut attempt1 = installer(&root);
    enter_phrase(&mut attempt1);
    enter_descriptor(&mut attempt1, &fixture.to_string());
    enter_pin(&mut attempt1);
    attempt1.context.bitcoin_backend =
        Some(BitcoinBackend::Esplora(coincubed::config::EsploraConfig {
            addr: esplora.base_url(),
            token: None,
            fallback_addr: None,
            fallback_token: None,
            secondary_fallback_addr: None,
            secondary_fallback_token: None,
        }));
    while attempt1.current < attempt1.steps.len() - 2 {
        attempt1.current += 1;
    }
    attempt1.steps[attempt1.current].load_context(&attempt1.context);
    drop(attempt1.update(Message::WalletAliasEdited(CUBE_NAME.into())));
    let mut queue: VecDeque<Message> = output(attempt1.update(Message::Next)).await.into();
    while let Some(msg) = queue.pop_front() {
        assert!(!matches!(msg, Message::Installed(_, Err(_))));
        queue.extend(output(attempt1.update(msg)).await);
    }
    assert!(attempt1.steps[attempt1.current].restore_done());
    let original_cube_id = attempt1.context.cube_id.clone().unwrap();
    assert_eq!(mnemonic_entries(&root, chain).len(), 2);
    let pending = phrase_descriptor::read_pending_restore(&root, chain, fp)
        .unwrap()
        .expect("pending restore marker must be persisted before Cube save");
    assert_eq!(pending.cube_id, original_cube_id);
    drop(attempt1);

    // Attempt 2 (relaunch): same phrase resumes with the original Cube id,
    // accepts a fresh PIN, replaces the prior seed file, and clears the marker
    // once the Cube record is committed.
    let mut attempt2 = installer(&root);
    enter_phrase(&mut attempt2);
    assert_eq!(
        attempt2.current, 1,
        "interrupted pending restore must resume on relaunch"
    );
    assert_eq!(
        attempt2.context.cube_id.as_deref(),
        Some(original_cube_id.as_str())
    );
    enter_descriptor(&mut attempt2, &fixture.to_string());
    let new_pin = format!("{}{}", 56, 78);
    for field in [message::PinField::Entry, message::PinField::Confirm] {
        for (i, digit) in new_pin.chars().enumerate() {
            drop(
                attempt2.update(Message::RestorePinSetup(message::RestorePinSetupMsg::Pin(
                    field,
                    crate::pin_input::Message::DigitChanged(i, digit.to_string()),
                ))),
            );
        }
    }
    drop(attempt2.update(Message::Next));
    attempt2.context.bitcoin_backend =
        Some(BitcoinBackend::Esplora(coincubed::config::EsploraConfig {
            addr: esplora.base_url(),
            token: None,
            fallback_addr: None,
            fallback_token: None,
            secondary_fallback_addr: None,
            secondary_fallback_token: None,
        }));
    while attempt2.current < attempt2.steps.len() - 2 {
        attempt2.current += 1;
    }
    attempt2.steps[attempt2.current].load_context(&attempt2.context);
    drop(attempt2.update(Message::WalletAliasEdited(CUBE_NAME.into())));
    let mut queue: VecDeque<Message> = output(attempt2.update(Message::Next)).await.into();
    let mut exit = None;
    let mut opened = false;
    while let Some(msg) = queue.pop_front() {
        match msg {
            Message::Exit(ws, _) => {
                exit = ws;
                break;
            }
            Message::Installed(_, Err(e)) => panic!("resumed install failed: {}", e),
            msg => queue.extend(output(attempt2.update(msg)).await),
        }
        if queue.is_empty() && !opened && attempt2.steps[attempt2.current].restore_done() {
            opened = true;
            queue.push_back(Message::OpenRestoredCube);
        }
    }
    let ws = exit.expect("resumed restore must exit with wallet settings");
    let vault_id = crate::app::settings::VaultIdentity::new(
        ws.wallet_id(),
        attempt2.context.descriptor.as_ref(),
    );
    let seed = crate::gui::tab::installer_exit_seed(&attempt2);
    let cube = crate::gui::tab::find_or_create_cube(
        &root.network_directory(chain),
        Some(&vault_id),
        &Some(CUBE_NAME.to_owned()),
        chain,
        None,
        crate::gui::tab::installer_exit_identity(&attempt2),
        seed.as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(cube.id, original_cube_id);
    assert_eq!(mnemonic_entries(&root, chain).len(), 2);
    assert!(
        phrase_descriptor::read_pending_restore(&root, chain, fp)
            .unwrap()
            .is_none(),
        "saving the Cube must clear the pending-restore marker"
    );
    assert!(crate::services::unlock::open_seed_by_fingerprint(
        root.path(),
        chain,
        fp,
        &new_pin,
        &cube.id,
    )
    .is_ok());

    // After the Cube is saved, a third attempt must be refused as an existing Cube.
    let mut attempt3 = installer(&root);
    enter_phrase(&mut attempt3);
    assert_eq!(attempt3.current, 0);
}

#[test]
fn concurrent_persist_recovered_signer_serializes_same_phrase_writes() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let signer = signer_from(&phrase(), Network::Bitcoin);

    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for idx in 0..2 {
        let root = root.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let mut ctx = Context::new_for_chain(chain, root, None, None);
            ctx.cube_id = Some(uuid::Uuid::new_v4().to_string());
            ctx.restore_source = Some(RestoreSource::PhraseAndDescriptor);
            ctx.restore_pin = Some(zeroize::Zeroizing::new(PIN.to_owned()));
            let local_signer = signer_from(&phrase(), Network::Bitcoin);
            let wallet_id = WalletId {
                timestamp: Some(1_730_000_100 + idx),
                descriptor_checksum: format!("chk0000{idx}"),
            };
            barrier.wait();
            persist_recovered_signer(&ctx, &local_signer, &wallet_id, chain)
        }));
    }

    let results: Vec<Result<(), Error>> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let err_count = results.iter().filter(|r| r.is_err()).count();
    assert_eq!(
        ok_count, 1,
        "exactly one concurrent restore must succeed: {results:?}"
    );
    assert_eq!(
        err_count, 1,
        "the second concurrent restore must be refused: {results:?}"
    );
    assert_eq!(
        mnemonic_entries(&root, chain).len(),
        2,
        "only the winning restore's Vault and master seed files may remain"
    );
    let _ = signer;
}

#[cfg(unix)]
#[test]
fn dangling_settings_symlink_fails_closed_as_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let network_dir = root.network_directory(chain);
    network_dir.init().unwrap();

    let missing_target = network_dir.path().join("does-not-exist.json");
    let settings_link = network_dir
        .path()
        .join(crate::app::settings::SETTINGS_FILE_NAME);
    std::os::unix::fs::symlink(&missing_target, &settings_link).unwrap();

    let fp = signer_from(&phrase(), Network::Bitcoin).fingerprint();
    assert_eq!(
        phrase_descriptor::inspect_existing_seed(&root, chain, fp),
        Err(phrase_descriptor::ExistingSeedCheckError::Unreadable)
    );

    let mut inst = installer(&root);
    enter_phrase(&mut inst);
    assert_eq!(inst.current, 0);
    assert!(inst.context.cube_id.is_none());
    assert!(inst.context.recovered_signer.is_none());

    // A dangling symlink at `mnemonics/` must also fail closed as Unreadable.
    let dir2 = tempfile::tempdir().unwrap();
    let root2 = CoincubeDirectory::new(dir2.path().to_path_buf());
    let network_dir2 = root2.network_directory(chain);
    network_dir2.init().unwrap();
    let mnemonics_link = MasterSigner::mnemonics_folder_for_chain(root2.path(), chain);
    std::os::unix::fs::symlink(
        network_dir2.path().join("missing-mnemonics-target"),
        &mnemonics_link,
    )
    .unwrap();
    assert_eq!(
        phrase_descriptor::inspect_existing_seed(&root2, chain, fp),
        Err(phrase_descriptor::ExistingSeedCheckError::Unreadable)
    );
}

#[tokio::test]
async fn whitespace_descriptor_file_shows_unreadable_and_paste_instead_restores_input() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let fixture = single_key_vault(Network::Bitcoin);
    let mut inst = installer(&root);
    enter_phrase(&mut inst);
    assert_eq!(inst.current, 1);

    drop(inst.update(Message::DefineDescriptor(
        message::DefineDescriptor::DescriptorFileLoaded(
            0,
            Ok(("empty.txt".into(), "   \n\t ".into())),
        ),
    )));
    let labels = crate::home::restore_frame::rendered_labels(inst.view()).await;
    assert!(
        labels
            .iter()
            .any(|l| l.contains("can't read this descriptor")),
        "whitespace-only file must report an unreadable refusal: {:?}",
        labels
    );
    assert!(
        labels.iter().any(|l| l == "Paste descriptor instead"),
        "selected file card must offer Paste descriptor instead: {:?}",
        labels
    );
    drop(inst.update(Message::Next));
    assert_eq!(inst.current, 1, "Continue must stay disabled");

    // Switching back to paste clears the file card and lets a pasted descriptor pass.
    drop(inst.update(Message::DefineDescriptor(
        message::DefineDescriptor::ClearDescriptorFile,
    )));
    let cleared_labels = crate::home::restore_frame::rendered_labels(inst.view()).await;
    assert!(!cleared_labels.iter().any(|l| l == "empty.txt"));
    assert!(!cleared_labels
        .iter()
        .any(|l| l.contains("can't read this descriptor")));
    enter_descriptor(&mut inst, &fixture.to_string());
    assert_eq!(inst.current, 2);
}

#[tokio::test]
async fn temporary_inventory_read_failure_allows_retry_without_editing_phrase() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let chain = ChainId::Bitcoin;
    let network_dir = root.network_directory(chain);
    network_dir.init().unwrap();
    let settings_path = network_dir
        .path()
        .join(crate::app::settings::SETTINGS_FILE_NAME);
    std::fs::write(&settings_path, b"{corrupt").unwrap();

    let mut inst = installer(&root);
    enter_phrase(&mut inst);
    assert_eq!(inst.current, 0);

    // Fix the temporary read failure and retry Next WITHOUT editing any word.
    std::fs::remove_file(&settings_path).unwrap();
    let labels = crate::home::restore_frame::rendered_labels(inst.view()).await;
    assert!(labels.iter().any(|l| l == "Next"), "{:?}", labels);
    drop(inst.update(Message::Next));
    assert_eq!(
        inst.current, 1,
        "retrying Next after clearing a temporary read error must succeed"
    );
    assert!(inst.context.cube_id.is_some());
}

#[test]
fn stale_descriptor_file_load_ignored_after_newer_paste() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let fixture = single_key_vault(Network::Bitcoin);
    let mut inst = installer(&root);
    enter_phrase(&mut inst);
    assert_eq!(inst.current, 1);

    // Request 1 starts (we drop the rfd task without running it), then the user
    // pastes a valid descriptor (request ID becomes 2).
    drop(inst.update(Message::DefineDescriptor(
        message::DefineDescriptor::ChooseDescriptorFile,
    )));
    drop(inst.update(Message::DefineDescriptor(
        message::DefineDescriptor::ImportDescriptor(fixture.to_string()),
    )));

    // Both a stale success and a stale error for request 1 must be ignored.
    drop(inst.update(Message::DefineDescriptor(
        message::DefineDescriptor::DescriptorFileLoaded(
            1,
            Ok(("late.txt".into(), "not-a-descriptor".into())),
        ),
    )));
    drop(inst.update(Message::DefineDescriptor(
        message::DefineDescriptor::DescriptorFileLoaded(1, Err("late io error".into())),
    )));

    drop(inst.update(Message::Next));
    assert_eq!(
        inst.current, 2,
        "stale file read results must not overwrite the newer pasted descriptor"
    );
    assert_eq!(
        inst.context.descriptor.as_ref().unwrap().to_string(),
        fixture.to_string()
    );
}

#[test]
fn unavailable_phrase_descriptor_nav_keeps_current_restore_open() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let (mut kit, _) = Installer::try_new_for_chain(
        root,
        ChainId::Bitcoin,
        UserFlow::RestoreFromRecoveryKit { cube_uuid: None },
        false,
        None,
        None,
        None,
        false,
        None,
    )
    .unwrap();
    // Simulate Launcher at Free Cube limit where PhraseAndDescriptor is closed.
    kit.set_restore_nav_availability(false, false);

    let blocked = kit.update(Message::LeaveRestore(
        RestoreDestination::PhraseAndDescriptor,
    ));
    assert_eq!(blocked.units(), 0);
    assert_eq!(kit.take_restore_exit(), None);

    let blocked_import = kit.update(Message::LeaveRestore(RestoreDestination::ImportBitcoin));
    assert_eq!(blocked_import.units(), 0);
    assert_eq!(kit.take_restore_exit(), None);

    // Overview remains available, and opening availability restores PhraseAndDescriptor.
    kit.set_restore_nav_availability(false, true);
    let allowed = kit.update(Message::LeaveRestore(
        RestoreDestination::PhraseAndDescriptor,
    ));
    assert!(allowed.units() > 0);
    assert_eq!(
        kit.take_restore_exit(),
        Some(RestoreDestination::PhraseAndDescriptor)
    );
}
