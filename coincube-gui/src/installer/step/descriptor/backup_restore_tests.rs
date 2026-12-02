use super::*;
use crate::{dir::CoincubeDirectory, export, installer::decrypt::decrypt_descriptor_with_pk};
use coincube_core::miniscript::bitcoin::secp256k1::Secp256k1;
use tokio::sync::mpsc::unbounded_channel;

async fn drive(installer: &mut crate::installer::Installer, message: Message) -> Vec<Message> {
    use iced_runtime::futures::futures::StreamExt;
    let mut pending = std::collections::VecDeque::from([installer.update(message)]);
    let mut exits = Vec::new();
    for _ in 0..32 {
        let Some(task) = pending.pop_front() else {
            break;
        };
        if let Some(mut stream) = iced_runtime::task::into_stream(task) {
            while let Some(action) = stream.next().await {
                if let iced_runtime::Action::Output(message) = action {
                    match message {
                        Message::Exit(..) => exits.push(message),
                        Message::Installed(_, Err(error)) => {
                            panic!("fixture install failed: {}", error)
                        }
                        message => pending.push_back(installer.update(message)),
                    }
                }
            }
        }
    }
    assert!(pending.is_empty(), "installer did not settle");
    exits
}

/// Run on CI: httpmock binds local listeners, which the agent sandbox denies.
#[tokio::test(flavor = "multi_thread")]
async fn backup_restore_installs_without_connect_requires_local_listener() {
    use crate::installer::{
        message::{DefineEsplora, DefineNode, PinField, RestorePinSetupMsg, SelectBitcoindTypeMsg},
        Installer, UserFlow, VaultStage,
    };
    use httpmock::prelude::*;
    let connect = MockServer::start_async().await;
    let requests = connect
        .mock_async(|_, then| {
            then.status(500);
        })
        .await;
    let node = MockServer::start_async().await;
    let genesis = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
    for path in ["/block-height/0", "/blocks/tip/hash"] {
        node.mock_async(|when, then| {
            when.path(path);
            then.status(200).body(genesis);
        })
        .await;
    }
    node.mock_async(|when, then| {
        when.path(format!("/block/{genesis}/status"));
        then.status(200)
            .json_body(serde_json::json!({"in_best_chain":true,"height":0,"next_best":null}));
    })
    .await;
    for with_words in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let root = CoincubeDirectory::new(temp.path().join("clean"));
        let mut client = crate::services::coincube::CoincubeClient::new();
        client.base_url = connect.base_url();
        assert!(client.token().is_none());
        let (mut installer, _) = Installer::new(
            root.clone(),
            Network::Bitcoin,
            UserFlow::AddWallet,
            false,
            None,
            None,
            None,
            false,
            Some(client),
        )
        .unwrap();
        let original = descriptor(Network::Bitcoin, true);
        let mut backup = Backup::from_descriptor(original.clone(), Network::Bitcoin);
        backup.alias = Some("Family Vault".into());
        drive(
            &mut installer,
            Message::ImportExport(ImportExportMessage::Progress(Progress::WalletFromBackup((
                original.clone(),
                Some(Network::Bitcoin),
                HashMap::new(),
                backup,
            )))),
        )
        .await;
        drive(&mut installer, Message::Next).await;
        if with_words {
            for (index, word) in signer(Network::Bitcoin, 1).mnemonic().iter().enumerate() {
                drive(
                    &mut installer,
                    Message::MnemonicWord(index, word.to_string()),
                )
                .await;
            }
            drive(&mut installer, Message::Next).await;
            assert_eq!(
                installer.steps[installer.current].restore_stage(),
                Some(crate::installer::RestoreStage::Pin)
            );
            for field in [PinField::Entry, PinField::Confirm] {
                for (index, digit) in "2468".chars().enumerate() {
                    drive(
                        &mut installer,
                        Message::RestorePinSetup(RestorePinSetupMsg::Pin(
                            field,
                            crate::pin_input::Message::DigitChanged(index, digit.to_string()),
                        )),
                    )
                    .await;
                }
            }
            drive(
                &mut installer,
                Message::RestorePinSetup(RestorePinSetupMsg::Submit),
            )
            .await;
        } else {
            drive(&mut installer, Message::Skip).await;
            assert!(installer.context.restore_pin.is_none());
        }
        assert_eq!(
            installer.steps[installer.current].vault_stage(),
            Some(VaultStage::Register)
        );
        drive(&mut installer, Message::Next).await;
        drive(
            &mut installer,
            Message::SelectBitcoindType(SelectBitcoindTypeMsg::UseExternal(true)),
        )
        .await;
        drive(
            &mut installer,
            Message::DefineNode(DefineNode::NodeTypeSelected(crate::node::NodeType::Esplora)),
        )
        .await;
        drive(
            &mut installer,
            Message::DefineNode(DefineNode::DefineEsplora(DefineEsplora::ConfigFieldEdited(
                crate::node::esplora::ConfigField::Address,
                node.base_url(),
            ))),
        )
        .await;
        drive(&mut installer, Message::Next).await;
        assert_eq!(
            installer.steps[installer.current].vault_stage(),
            Some(VaultStage::Name)
        );
        drive(&mut installer, Message::Next).await;
        assert!(installer.steps[installer.current].restore_done());
        let exits = drive(&mut installer, Message::OpenRestoredCube).await;
        assert!(matches!(exits.as_slice(), [Message::Exit(Some(_), _)]));
        let settings =
            crate::app::settings::Settings::from_file(&root.network_directory(Network::Bitcoin))
                .unwrap();
        assert_eq!(settings.wallets.len(), 1);
        assert_eq!(settings.wallets[0].alias.as_deref(), Some("Family Vault"));
        if with_words {
            let master = coincube_core::signer::MasterSigner::from_datadir_by_fingerprint(
                root.path(),
                Network::Bitcoin,
                signer(Network::Bitcoin, 1).fingerprint(),
                Some("2468"),
                "",
            )
            .unwrap();
            assert_eq!(
                master.fingerprint(&Secp256k1::new()),
                signer(Network::Bitcoin, 1).fingerprint()
            );
        }
        requests.assert_hits_async(0).await;
    }
}

fn signer(network: Network, entropy: u8) -> crate::signer::Signer {
    let mnemonic = coincube_core::bip39::Mnemonic::from_entropy(&[entropy; 16]).unwrap();
    crate::signer::Signer::new(
        coincube_core::signer::MasterSigner::from_mnemonic(network, mnemonic).unwrap(),
    )
}

fn descriptor(network: Network, multisig: bool) -> CoincubeDescriptor {
    let keys: Vec<_> = (1..=3)
        .map(|n| {
            let signer = signer(network, n);
            let coin = if network == Network::Bitcoin { 0 } else { 1 };
            let path = format!("48'/{coin}'/0'/2'");
            let xpub = signer.get_extended_pubkey(&path.parse().unwrap());
            format!("[{}/{path}]{xpub}/<0;1>/*", signer.fingerprint())
        })
        .collect();
    if multisig {
        let recovery = keys[2].replace("/<0;1>", "/<2;3>");
        format!(
            "wsh(or_d(multi(2,{}),and_v(v:pk({recovery}),older(144))))",
            keys.join(",")
        )
    } else {
        let recovery = keys[0].replace("/<0;1>", "/<2;3>");
        format!(
            "wsh(or_d(pk({}),and_v(v:pk({recovery}),older(144))))",
            keys[0]
        )
    }
    .parse()
    .unwrap()
}

#[tokio::test]
async fn register_lists_watch_only_and_local_signers_per_path() {
    let temp = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(temp.path().join("clean"));
    let mut ctx = Context::new_for_chain(Network::Bitcoin.into(), root.clone(), None, None);
    ctx.backup_file_restore = true;
    ctx.descriptor = Some(descriptor(Network::Bitcoin, true));
    let hws = HardwareWallets::new(root, Network::Bitcoin);
    let mut step = RegisterDescriptor::new_import_wallet();
    step.load_context(&ctx);
    let labels = crate::home::restore_frame::rendered_labels(step.view(&hws, (3, 8))).await;
    assert!(labels
        .iter()
        .any(|label| label == "Watch-only on this device"));
    assert_eq!(
        labels
            .iter()
            .filter(|label| label.as_str() == "Not on this device")
            .count(),
        4
    );

    ctx.recovered_signer = Some(std::sync::Arc::new(signer(Network::Bitcoin, 1)));
    step.load_context(&ctx);
    let labels = crate::home::restore_frame::rendered_labels(step.view(&hws, (3, 8))).await;
    assert_eq!(
        labels
            .iter()
            .filter(|label| label.as_str() == "On this device")
            .count(),
        1
    );
    assert_eq!(
        labels
            .iter()
            .filter(|label| label.as_str() == "Not on this device")
            .count(),
        3
    );
    assert!(labels
        .iter()
        .any(|label| label.contains("can't spend on its own")));
}

#[test]
fn capability_respects_each_path_threshold_and_its_timelock() {
    let descriptor = descriptor(Network::Bitcoin, true);
    let summary = |local: HashSet<Fingerprint>| {
        crate::installer::backup_restore::Summary::new(
            &descriptor,
            Network::Bitcoin,
            "Family Vault".into(),
            &HashMap::new(),
            &local,
        )
        .capability()
    };
    let first = signer(Network::Bitcoin, 1).fingerprint();
    let second = signer(Network::Bitcoin, 2).fingerprint();
    let recovery = signer(Network::Bitcoin, 3).fingerprint();
    assert_eq!(summary(HashSet::new()), "Watch-only on this device");
    assert!(summary(HashSet::from([first])).contains("can't spend on its own"));
    assert_eq!(
        summary(HashSet::from([first, second])),
        "This device can sign for this Vault."
    );
    assert_eq!(
        summary(HashSet::from([recovery])),
        "This device can sign a recovery path once its timelock is satisfied."
    );
}

#[test]
fn recovery_words_require_a_pin_and_the_stored_key_is_encrypted() {
    use crate::installer::{
        message::{PinField, RestorePinSetupMsg},
        step::{RecoverMnemonic, RestorePinSetupStep},
    };
    use coincube_core::signer::MasterSigner;
    let temp = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(temp.path().to_path_buf());
    let mut ctx = Context::new_for_chain(Network::Bitcoin.into(), root.clone(), None, None);
    ctx.descriptor = Some(descriptor(Network::Bitcoin, true));
    let mut hws = HardwareWallets::new(root.clone(), Network::Bitcoin);
    let mut pin = RestorePinSetupStep::new();
    assert!(pin.skip(&ctx));
    let expected = signer(Network::Bitcoin, 1);
    let mut words = RecoverMnemonic::default();
    for (index, word) in expected.mnemonic().iter().enumerate() {
        let _ = words.update(&mut hws, Message::MnemonicWord(index, word.to_string()));
    }
    assert!(words.apply(&mut ctx));
    assert!(!pin.skip(&ctx));
    assert!(!pin.apply(&mut ctx));
    for field in [PinField::Entry, PinField::Confirm] {
        for (index, digit) in "2468".chars().enumerate() {
            let _ = pin.update(
                &mut hws,
                Message::RestorePinSetup(RestorePinSetupMsg::Pin(
                    field,
                    crate::pin_input::Message::DigitChanged(index, digit.to_string()),
                )),
            );
        }
    }
    assert!(pin.apply(&mut ctx));
    let recovered = ctx.recovered_signer.as_ref().unwrap();
    recovered
        .store_encrypted_for_chain(
            &root,
            Network::Bitcoin.into(),
            "fixture",
            123,
            ctx.seed_password().unwrap().as_str(),
            "",
            None,
        )
        .unwrap();
    let file = std::fs::read_dir(MasterSigner::mnemonics_folder(
        root.path(),
        Network::Bitcoin,
    ))
    .unwrap()
    .next()
    .unwrap()
    .unwrap()
    .path();
    assert!(coincube_core::seed_crypt::is_encrypted(
        &std::fs::read(file).unwrap()
    ));
    let reopened = MasterSigner::from_datadir_by_fingerprint(
        root.path(),
        Network::Bitcoin,
        expected.fingerprint(),
        Some("2468"),
        "",
    )
    .unwrap();
    assert_eq!(
        reopened.fingerprint(&Secp256k1::new()),
        expected.fingerprint()
    );
    assert!(MasterSigner::from_datadir_by_fingerprint(
        root.path(),
        Network::Bitcoin,
        expected.fingerprint(),
        Some("0000"),
        ""
    )
    .is_err());
    ctx.recovered_signer = None;
    let summary = crate::installer::backup_restore::Summary::from_context(&ctx).unwrap();
    assert_eq!(
        summary.paths[0].keys.iter().filter(|key| key.local).count(),
        1
    );
    assert!(summary.capability().contains("can't spend on its own"));
}

async fn read_file(
    step: &mut ImportDescriptor,
    hws: &mut HardwareWallets,
    path: std::path::PathBuf,
) {
    let (sender, mut receiver) = unbounded_channel();
    export::from_backup(&sender, path).await.unwrap();
    while let Ok(progress) = receiver.try_recv() {
        if let Progress::WalletFromBackup(_) = progress {
            let _ = step.update(
                hws,
                Message::ImportExport(ImportExportMessage::Progress(progress)),
            );
        }
    }
}

#[tokio::test]
async fn json_backup_refuses_a_different_test_network_before_apply() {
    let temp = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(temp.path().join("clean"));
    let path = temp.path().join("vault.json");
    let backup = Backup::from_descriptor(descriptor(Network::Testnet4, true), Network::Testnet4);
    std::fs::write(&path, backup.to_string()).unwrap();
    let mut step = ImportDescriptor::new(Network::Signet);
    let mut hws = HardwareWallets::new(root.clone(), Network::Signet);
    read_file(&mut step, &mut hws, path).await;
    let mut ctx = Context::new_for_chain(Network::Signet.into(), root.clone(), None, None);
    assert!(
        !step.apply(&mut ctx),
        "JSON network identity must survive file parsing"
    );
    assert!(step.error.is_some());
    assert!(ctx.descriptor.is_none());
    assert!(!root.exists());
}

#[tokio::test]
async fn every_wrong_json_network_is_refused_with_a_reason_and_no_vault() {
    let networks = [
        Network::Bitcoin,
        Network::Testnet,
        Network::Testnet4,
        Network::Signet,
        Network::Regtest,
    ];
    let temp = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(temp.path().join("clean"));
    for source in networks {
        for selected in networks
            .iter()
            .copied()
            .filter(|network| *network != source)
        {
            for explicit_chain in [false, true] {
                let mut backup = Backup::from_descriptor(descriptor(source, true), source);
                backup.chain = explicit_chain.then(|| source.into());
                let path = temp.path().join("wrong.json");
                std::fs::write(&path, backup.to_string()).unwrap();
                let mut step = ImportDescriptor::new(selected).with_backup_file_entry(true);
                let mut hws = HardwareWallets::new(root.clone(), selected);
                read_file(&mut step, &mut hws, path).await;
                let mut ctx = Context::new_for_chain(selected.into(), root.clone(), None, None);
                assert!(!step.apply(&mut ctx));
                assert!(step.error.as_ref().unwrap().contains("Nothing was added"));
                assert!(ctx.descriptor.is_none());
                assert!(!root.exists());
            }
        }
    }
}

#[tokio::test]
async fn malformed_multi_wallet_and_btcb2_files_are_refused_without_installing() {
    let temp = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(temp.path().join("clean"));
    let mut backup = Backup::from_descriptor(descriptor(Network::Bitcoin, true), Network::Bitcoin);
    backup.chain = Some(crate::chain::ChainId::BitcoinBlake2b);
    let fork = backup.to_string();
    backup.chain = None;
    backup.accounts.push(backup.accounts[0].clone());
    for (contents, reason) in [
        (fork, "Bitcoin Blake2b"),
        (backup.to_string(), "more than one wallet"),
        ("unreadable".to_string(), "can't read this file"),
    ] {
        let path = temp.path().join("refused.json");
        std::fs::write(&path, contents).unwrap();
        let (sender, _receiver) = unbounded_channel();
        let error = export::from_backup(&sender, path).await.unwrap_err();
        let mut step = ImportDescriptor::new(Network::Bitcoin).with_backup_file_entry(true);
        let mut hws = HardwareWallets::new(root.clone(), Network::Bitcoin);
        let _ = step.update(
            &mut hws,
            Message::ImportExport(ImportExportMessage::Progress(Progress::Error(error))),
        );
        let mut ctx = Context::new_for_chain(Network::Bitcoin.into(), root.clone(), None, None);
        assert!(!step.apply(&mut ctx));
        assert!(ctx.descriptor.is_none());
        let error = step.error.unwrap();
        assert!(error.contains(reason), "{}", error);
        assert!(error.contains("Nothing was added"));
        assert!(!root.exists());
    }
}

#[tokio::test]
async fn encrypted_descriptor_with_wrong_key_encoding_is_refused() {
    let temp = tempfile::tempdir().unwrap();
    for (source, selected) in [
        (Network::Bitcoin, Network::Testnet4),
        (Network::Signet, Network::Bitcoin),
    ] {
        let original = descriptor(source, true);
        let (sender, _receiver) = unbounded_channel();
        let path = temp.path().join("wrong.bed");
        export::export_encrypted_descriptor(&sender, path.clone(), original.clone())
            .await
            .unwrap();
        let bytes = std::fs::read(path).unwrap();
        let key = original.spendable_keys().into_iter().next().unwrap();
        let decrypted =
            decrypt_descriptor_with_pk(&bytes, encrypted_backup::descriptor::dpk_to_pk(&key))
                .unwrap();
        let root = CoincubeDirectory::new(temp.path().join("clean"));
        let mut step = ImportDescriptor::new(selected).with_backup_file_entry(true);
        let mut hws = HardwareWallets::new(root.clone(), selected);
        let _ = step.update(&mut hws, Message::Decrypt(decrypted));
        let mut ctx = Context::new_for_chain(selected.into(), root.clone(), None, None);
        assert!(!step.apply(&mut ctx));
        assert!(step.error.as_ref().unwrap().contains("Nothing was added"));
        assert!(ctx.descriptor.is_none());
        assert!(!root.exists());
    }
}

#[test]
fn refused_backup_cannot_leave_a_previous_descriptor_ready_to_install() {
    let temp = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(temp.path().join("clean"));
    let desc = descriptor(Network::Bitcoin, true);
    let mut step = ImportDescriptor::new(Network::Bitcoin);
    let good = Backup::from_descriptor(desc.clone(), Network::Bitcoin);
    let _ = step.import_wallet_from_backup(
        desc.clone(),
        Some(Network::Bitcoin),
        HashMap::new(),
        good.clone(),
    );
    let mut fork = good;
    fork.chain = Some(crate::chain::ChainId::BitcoinBlake2b);
    let _ = step.import_wallet_from_backup(desc, Some(Network::Bitcoin), HashMap::new(), fork);
    let mut ctx = Context::new_for_chain(Network::Bitcoin.into(), root.clone(), None, None);
    assert!(!step.apply(&mut ctx));
    assert!(ctx.descriptor.is_none());
    assert!(ctx.backup.is_none());
    assert!(!root.exists());
}

#[tokio::test]
async fn json_and_encrypted_descriptor_round_trip_policy_and_first_address() {
    let secp = Secp256k1::new();
    for multisig in [false, true] {
        for network in [
            Network::Bitcoin,
            Network::Testnet,
            Network::Testnet4,
            Network::Signet,
            Network::Regtest,
        ] {
            let temp = tempfile::tempdir().unwrap();
            let root = CoincubeDirectory::new(temp.path().join("clean"));
            let original = descriptor(network, multisig);
            let backup = Backup::from_descriptor(original.clone(), network);
            let (sender, mut receiver) = unbounded_channel();
            let json = temp.path().join("vault.json");
            export::export_string(&sender, json.clone(), backup.to_string())
                .await
                .unwrap();
            let mut step = ImportDescriptor::new(network);
            let mut hws = HardwareWallets::new(root.clone(), network);
            read_file(&mut step, &mut hws, json).await;
            let mut ctx = Context::new_for_chain(network.into(), root.clone(), None, None);
            assert!(step.apply(&mut ctx));
            let restored = ctx.descriptor.unwrap();
            assert_eq!(restored, original);
            assert_eq!(
                restored
                    .receive_descriptor()
                    .derive(0.into(), &secp)
                    .address(network),
                original
                    .receive_descriptor()
                    .derive(0.into(), &secp)
                    .address(network)
            );

            let encrypted = temp.path().join("vault.bed");
            export::export_encrypted_descriptor(&sender, encrypted.clone(), original.clone())
                .await
                .unwrap();
            while receiver.try_recv().is_ok() {}
            export::from_backup(&sender, encrypted).await.unwrap();
            let Progress::EncryptedFile(bytes) = receiver.try_recv().unwrap() else {
                panic!("encrypted file expected")
            };
            let key = original.spendable_keys().into_iter().next().unwrap();
            let decrypted =
                decrypt_descriptor_with_pk(&bytes, encrypted_backup::descriptor::dpk_to_pk(&key))
                    .unwrap();
            let mut step = ImportDescriptor::new(network);
            let _ = step.update(&mut hws, Message::Decrypt(decrypted));
            let mut ctx = Context::new_for_chain(network.into(), root, None, None);
            assert!(step.apply(&mut ctx));
            let restored = ctx.descriptor.unwrap();
            assert_eq!(restored, original);
            assert_eq!(
                restored
                    .receive_descriptor()
                    .derive(0.into(), &secp)
                    .address(network),
                original
                    .receive_descriptor()
                    .derive(0.into(), &secp)
                    .address(network)
            );
        }
    }
}
