//! Entry and step-order coverage for the signed-out phrase + descriptor path.
//! Full installation and the descriptor review screen remain a follow-up.

use super::*;
use crate::chain::ChainId;

const DESCRIPTOR: &str = concat!(
    "wsh(andor(pk([aabbccdd]xpub68JJTXc1MWK8KLW4HGLXZBJknja7kDUJuFHnM424LbziEXsfkh1WQCiEjjHw4z",
    "LqSUm4rvhgyGkkuRowE9tCJSgt3TQB5J3SKAbZ2SdcKST/<0;1>/*),older(10000),pk([aabbccdd]xpub68JJT",
    "Xc1MWK8PEQozKsRatrUHXKFNkD1Cb1BuQU9Xr5moCv87anqGyXLyUd4KpnDyZgo3gz4aN1r3NiaoweFW8Uut",
    "BsBbgKHzaD5HkTkifK/<0;1>/*)))#3xh8xmhn"
);

fn installer(root: &CoincubeDirectory) -> Installer {
    let mut client = crate::services::coincube::CoincubeClient::new();
    client.set_token("synthetic-unused-token");
    Installer::new(
        root.clone(),
        Network::Bitcoin,
        UserFlow::RestoreFromPhraseAndDescriptor,
        false,
        None,
        None,
        None,
        false,
        Some(client),
    )
    .unwrap()
    .0
}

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
    assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());

    // This synthetic phrase does not own these keys. Importing the public
    // descriptor must still work, and PIN must run before any node setup.
    drop(installer.update(Message::DefineDescriptor(
        message::DefineDescriptor::ImportDescriptor(DESCRIPTOR.to_owned()),
    )));
    drop(installer.update(Message::Next));
    assert_eq!(installer.current, 2);
    assert_eq!(
        installer.context.descriptor.as_ref().unwrap().to_string(),
        DESCRIPTOR
    );
    assert_eq!(installer.steps[2].restore_stage(), Some(RestoreStage::Pin));
    assert!(!installer.steps[2].skip(&installer.context));
    drop(installer.update(Message::Next));
    assert_eq!(installer.current, 2, "PIN is required");

    for field in [message::PinField::Entry, message::PinField::Confirm] {
        for (index, digit) in "2468".chars().enumerate() {
            drop(
                installer.update(Message::RestorePinSetup(message::RestorePinSetupMsg::Pin(
                    field,
                    crate::pin_input::Message::DigitChanged(index, digit.to_string()),
                ))),
            );
        }
    }
    drop(installer.update(Message::Next));
    assert_eq!(installer.current, 3, "node setup follows PIN");
    assert_eq!(
        installer.context.restore_pin.as_deref().map(String::as_str),
        Some("2468")
    );
    assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());

    drop(installer.update(Message::Previous));
    assert!(installer.context.restore_pin.is_none());
}

#[test]
fn phrase_descriptor_names_the_cube_and_preserves_its_seed_identity() {
    let dir = tempfile::tempdir().unwrap();
    let root = CoincubeDirectory::new(dir.path().to_path_buf());
    let mut installer = installer(&root);
    installer.context.descriptor = Some(DESCRIPTOR.parse().unwrap());
    let cube_id = installer.context.cube_id.clone().unwrap();
    let mut name = WalletAlias::restore_cube();
    name.load_context(&installer.context);
    drop(name.update(
        &mut installer.hws,
        Message::WalletAliasEdited("Family savings".into()),
    ));
    assert!(name.apply(&mut installer.context));
    let identity = crate::gui::tab::installer_exit_identity(&installer).unwrap();
    assert_eq!(identity.uuid, cube_id);
    assert_eq!(identity.name, "Family savings");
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
            UserFlow::RestoreFromPhraseAndDescriptor,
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
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }
}

#[test]
fn phrase_descriptor_installer_refuses_blake2b_before_writes() {
    let dir = tempfile::tempdir().unwrap();
    let result = Installer::try_new_for_chain(
        CoincubeDirectory::new(dir.path().to_path_buf()),
        ChainId::BitcoinBlake2b,
        UserFlow::RestoreFromPhraseAndDescriptor,
        false,
        None,
        None,
        None,
        false,
        None,
    );
    assert!(result.is_err());
    assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
}
