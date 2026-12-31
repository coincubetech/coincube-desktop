pub mod editor;

use std::{
    collections::{HashMap, HashSet},
    str::FromStr,
    sync::Arc,
};

use coincube_ui::localized_format;

use coincube_core::{
    descriptors::CoincubeDescriptor,
    miniscript::bitcoin::{bip32::Fingerprint, Network},
};
use iced::{Subscription, Task};

use coincube_ui::{component::form, widget::Element};

use async_hwi::DeviceKind;

use crate::{
    app::{
        settings::KeySetting,
        state::vault::export::VaultExportModal,
        wallet::{registration_name, wallet_name},
    },
    backup::Backup,
    export::{ImportExportMessage, ImportExportType, Progress},
    hw::{HardwareWallet, HardwareWallets},
    installer::{
        decrypt::{Decrypt, DecryptModal},
        message::{self, Message},
        phrase_descriptor::{read_vault_descriptor, DescriptorRefusal, VaultKeyReview},
        step::import_descriptor::{ImportDescriptorModal, BACKUP_NETWORK_NOT_MATCH},
        step::{Context, Step},
        view, Error,
    },
};

/// The descriptor step's state on the phrase plus descriptor restore. The
/// descriptor is read and checked as soon as it arrives, against the
/// launcher's chain and the recovered phrase.
#[derive(Default)]
struct PhraseRestore {
    chain: Option<crate::chain::ChainId>,
    recovered_signer: Option<Arc<crate::signer::Signer>>,
    /// The chosen file's name, when the text came from a file.
    file_name: Option<String>,
    /// Couldn't open the chosen file.
    file_error: Option<String>,
    /// Monotonic request ID for async descriptor file reads; incremented on
    /// every new file pick, paste edit, or clear so stale results are ignored.
    file_request_id: u64,
    accepted: Option<CoincubeDescriptor>,
    refusal: Option<DescriptorRefusal>,
    review: Option<VaultKeyReview>,
}

pub struct ImportDescriptor {
    phrase_restore: bool,
    phrase: PhraseRestore,
    network: Network,
    wrong_network: bool,
    error: Option<String>,
    modal: ImportDescriptorModal,
    imported_descriptor: form::Value<String>,
    imported_backup: Option<Backup>,
    imported_aliases: Option<HashMap<Fingerprint, KeySetting>>,
}

impl ImportDescriptor {
    pub fn new(network: Network) -> Self {
        Self {
            phrase_restore: false,
            phrase: PhraseRestore::default(),
            network,
            imported_descriptor: form::Value::default(),
            wrong_network: false,
            error: None,
            modal: ImportDescriptorModal::None,
            imported_backup: None,
            imported_aliases: None,
        }
    }

    /// The descriptor step of the phrase plus descriptor restore: a paste or
    /// a descriptor file, checked on the spot. It never offers the legacy
    /// wallet backup import.
    pub fn phrase_restore(network: Network) -> Self {
        Self {
            phrase_restore: true,
            ..Self::new(network)
        }
    }

    fn phrase_chain(&self) -> crate::chain::ChainId {
        self.phrase.chain.unwrap_or_else(|| self.network.into())
    }

    /// Re-read the field against the launcher's chain and the recovered
    /// phrase. A refusal leaves nothing accepted, so Continue stays locked.
    fn review_phrase_descriptor(&mut self) {
        self.phrase.accepted = None;
        self.phrase.refusal = None;
        self.phrase.review = None;
        self.wrong_network = false;
        self.imported_descriptor.valid = true;
        if self.imported_descriptor.value.trim().is_empty() {
            if self.phrase.file_name.is_some() {
                self.imported_descriptor.valid = false;
                self.phrase.refusal = Some(DescriptorRefusal::Unreadable);
            }
            return;
        }
        let chain = self.phrase_chain();
        match read_vault_descriptor(&self.imported_descriptor.value, chain) {
            Ok(descriptor) => {
                self.phrase.review = Some(VaultKeyReview::new(
                    &descriptor,
                    self.phrase.recovered_signer.as_deref(),
                    chain.bitcoin_network(),
                ));
                self.phrase.accepted = Some(descriptor);
            }
            Err(refusal) => {
                self.imported_descriptor.valid = false;
                self.wrong_network = !matches!(
                    refusal,
                    DescriptorRefusal::Unreadable | DescriptorRefusal::Taproot
                );
                self.phrase.refusal = Some(refusal);
            }
        }
    }

    fn update_phrase_restore(&mut self, message: Message) -> Task<Message> {
        let Message::DefineDescriptor(message) = message else {
            return Task::none();
        };
        match message {
            message::DefineDescriptor::ImportDescriptor(text) => {
                self.phrase.file_request_id = self.phrase.file_request_id.wrapping_add(1);
                self.phrase.file_name = None;
                self.phrase.file_error = None;
                self.imported_descriptor.value = text;
                self.review_phrase_descriptor();
            }
            message::DefineDescriptor::ClearDescriptorFile => {
                self.phrase.file_request_id = self.phrase.file_request_id.wrapping_add(1);
                self.phrase.file_name = None;
                self.phrase.file_error = None;
                self.imported_descriptor.value.clear();
                self.review_phrase_descriptor();
            }
            message::DefineDescriptor::ChooseDescriptorFile => {
                self.phrase.file_request_id = self.phrase.file_request_id.wrapping_add(1);
                let request_id = self.phrase.file_request_id;
                let title = coincube_ui::locale::copy("Choose descriptor file").to_string();
                return Task::perform(
                    async move {
                        let handle = rfd::AsyncFileDialog::new()
                            .set_title(title)
                            .add_filter("Descriptor", &["txt", "json"])
                            .pick_file()
                            .await?;
                        let name = handle.file_name();
                        let path = handle.path().to_path_buf();
                        Some(
                            tokio::task::spawn_blocking(move || std::fs::read_to_string(path))
                                .await
                                .map_err(|e| e.to_string())
                                .and_then(|read| read.map_err(|e| e.to_string()))
                                .map(|contents| (name, contents)),
                        )
                    },
                    move |picked| {
                        Message::DefineDescriptor(match picked {
                            Some(result) => {
                                message::DefineDescriptor::DescriptorFileLoaded(request_id, result)
                            }
                            None => message::DefineDescriptor::DescriptorFileCancelled,
                        })
                    },
                );
            }
            message::DefineDescriptor::DescriptorFileLoaded(request_id, Ok((name, contents))) => {
                if request_id != self.phrase.file_request_id {
                    return Task::none();
                }
                self.phrase.file_error = None;
                self.phrase.file_name = Some(name);
                self.imported_descriptor.value = contents.trim().to_owned();
                self.review_phrase_descriptor();
            }
            message::DefineDescriptor::DescriptorFileLoaded(request_id, Err(e)) => {
                if request_id != self.phrase.file_request_id {
                    return Task::none();
                }
                tracing::warn!("Could not read the chosen descriptor file: {e}");
                self.phrase.file_name = None;
                self.imported_descriptor.value.clear();
                self.review_phrase_descriptor();
                self.phrase.file_error = Some(localized_format!(
                    "Couldn't open that file. Choose the descriptor's .txt file, for example coincube-jz5sm0xn.txt.",
                    "No se pudo abrir ese archivo. Elige el archivo .txt del descriptor, por ejemplo coincube-jz5sm0xn.txt."
                ));
            }
            _ => {}
        }
        Task::none()
    }

    /// The phrase plus descriptor restore's apply. The descriptor is accepted
    /// only when it reads cleanly for this chain, and its keys are matched
    /// against the phrase recovered on the step before. A Vault the phrase
    /// holds no keys for still installs; the review says this device can't
    /// sign for it.
    fn apply_phrase_restore(&mut self, ctx: &mut Context) -> bool {
        self.phrase.chain = Some(ctx.bitcoin_config.chain);
        self.phrase.recovered_signer = ctx.recovered_signer.clone();
        self.review_phrase_descriptor();
        let Some(descriptor) = self.phrase.accepted.clone() else {
            return false;
        };
        ctx.descriptor = Some(descriptor);
        ctx.phrase_descriptor_review = self.phrase.review.clone();
        ctx.hw_is_used = false;
        ctx.keychain_keys_recorded = false;
        true
    }

    fn import_wallet_from_backup(
        &mut self,
        descriptor: CoincubeDescriptor,
        network: Option<Network>,
        aliases: HashMap<Fingerprint, KeySetting>,
        backup: Backup,
    ) -> Task<Message> {
        if !matches!(backup.chain_identity(), Ok(chain) if !chain.is_blake2b()) {
            self.error = Some(BACKUP_NETWORK_NOT_MATCH.into());
            return Task::none();
        }
        if let Some(n) = network {
            if self.network == n {
                self.imported_backup = Some(backup);
                self.imported_descriptor.value = descriptor.to_string();
                self.imported_aliases = Some(aliases);
            } else {
                self.error = Some(BACKUP_NETWORK_NOT_MATCH.into());
            }
        } else {
            // The backup have been inferred from a bare descriptor, we check whether
            // the descriptor match any test network
            if self.network != Network::Bitcoin {
                self.imported_backup = Some(backup);
                self.imported_descriptor.value = descriptor.to_string();
                self.imported_aliases = Some(aliases);
            } else {
                self.error = Some(BACKUP_NETWORK_NOT_MATCH.into());
            }
        }
        Task::none()
    }

    fn import_decrypted_backup(&mut self, mut backup: Backup) -> Task<Message> {
        if !matches!(backup.chain_identity(), Ok(chain) if !chain.is_blake2b()) {
            self.modal = ImportDescriptorModal::None;
            self.error = Some(BACKUP_NETWORK_NOT_MATCH.into());
            return Task::none();
        }
        let descriptor = backup.accounts.first().map(|acc| acc.descriptor.clone());
        if let Some(desc) = descriptor {
            let network_matches = if self.network == Network::Bitcoin {
                backup.network == Network::Bitcoin
            } else {
                backup.network != Network::Bitcoin
            };
            if network_matches {
                // NOTE: we need to overwrite w/ correct network for testnets
                // as non Mainnet keys / descriptor are parsed as Signet
                backup.network = self.network;

                self.imported_descriptor.value = desc;
                self.imported_backup = Some(backup);
                self.imported_aliases = None;
                self.modal = ImportDescriptorModal::None;
            } else {
                self.modal = ImportDescriptorModal::None;
                self.error = Some(BACKUP_NETWORK_NOT_MATCH.into());
            }
        } else {
            self.modal = ImportDescriptorModal::None;
            self.error = Some("Backup imported but descriptor missing!".into());
        }
        Task::none()
    }

    fn check_descriptor(&mut self, network: Network) -> Option<CoincubeDescriptor> {
        if !self.imported_descriptor.value.is_empty() {
            if let Ok(desc) = CoincubeDescriptor::from_str(&self.imported_descriptor.value) {
                if network == Network::Bitcoin {
                    self.imported_descriptor.valid = desc.all_xpubs_net_is(network);
                } else {
                    self.imported_descriptor.valid = desc.all_xpubs_net_is(Network::Testnet);
                }
                if self.imported_descriptor.valid {
                    self.wrong_network = false;
                    Some(desc)
                } else {
                    self.wrong_network = true;
                    None
                }
            } else {
                self.imported_descriptor.valid = false;
                self.wrong_network = false;
                None
            }
        } else {
            self.wrong_network = false;
            self.imported_descriptor.valid = true;
            None
        }
    }
}

impl Step for ImportDescriptor {
    fn restore_stage(&self) -> Option<crate::installer::RestoreStage> {
        self.phrase_restore
            .then_some(crate::installer::RestoreStage::Descriptor)
    }

    fn subscription(&self, hws: &HardwareWallets) -> Subscription<Message> {
        self.modal.subscriptions(hws)
    }

    fn load_context(&mut self, ctx: &Context) {
        if self.phrase_restore {
            self.phrase.chain = Some(ctx.bitcoin_config.chain);
            self.phrase.recovered_signer = ctx.recovered_signer.clone();
            self.review_phrase_descriptor();
        }
    }

    fn update(&mut self, hws: &mut HardwareWallets, message: Message) -> Task<Message> {
        if self.phrase_restore {
            return self.update_phrase_restore(message);
        }
        let task = match message {
            Message::DefineDescriptor(message::DefineDescriptor::ImportDescriptor(desc)) => {
                // If user manually change the descriptor, then the imported backup
                // becomes invalid;
                if desc != self.imported_descriptor.value {
                    self.imported_backup = None;
                    self.imported_aliases = None;
                }
                self.imported_descriptor.value = desc;
                self.check_descriptor(self.network);
                None
            }
            Message::ImportBackup => {
                self.imported_backup = None;
                let modal = VaultExportModal::new(None, ImportExportType::FromBackup);
                let launch = modal.launch(false);
                self.modal = ImportDescriptorModal::Export(modal);
                Some(launch)
            }
            Message::ImportExport(ImportExportMessage::Close) => {
                self.modal = ImportDescriptorModal::None;
                None
            }
            Message::ImportExport(ImportExportMessage::Progress(Progress::WalletFromBackup(r))) => {
                let (descriptor, network, aliases, backup) = r;
                return self.import_wallet_from_backup(descriptor, network, aliases, backup);
            }
            Message::ImportExport(ImportExportMessage::Progress(Progress::EncryptedFile(
                bytes,
            ))) => {
                self.modal = ImportDescriptorModal::Decrypt(DecryptModal::new(bytes, self.network));
                None
            }
            Message::ImportExport(m) => Some(self.modal.update(Message::ImportExport(m))),
            Message::HardwareWalletUpdate => {
                if let ImportDescriptorModal::Decrypt(modal) = &mut self.modal {
                    modal.update_devices(hws)
                } else {
                    None
                }
            }
            Message::Decrypt(Decrypt::Close) => {
                if matches!(self.modal, ImportDescriptorModal::Decrypt(_)) {
                    self.modal = ImportDescriptorModal::None;
                }
                None
            }
            Message::Decrypt(Decrypt::Backup(backup)) => {
                return self.import_decrypted_backup(backup);
            }
            Message::Decrypt(msg) => Some(self.modal.update(Message::Decrypt(msg))),
            _ => None,
        };
        task.unwrap_or(Task::none())
    }

    fn apply(&mut self, ctx: &mut Context) -> bool {
        // Through the context, so the chain identity moves with the encoding.
        if let Err(e) = ctx.set_bitcoin_network(self.network) {
            self.error = Some(e);
            return false;
        }
        if self.phrase_restore {
            return self.apply_phrase_restore(ctx);
        }
        // Set to true in order to force the registration process to be shown to user.
        ctx.hw_is_used = true;
        // descriptor forms for import or creation cannot be both empty or filled.
        if let Some(desc) = self.check_descriptor(self.network) {
            ctx.existing_vault_descriptor = Some(desc.clone());
            ctx.descriptor = Some(desc);
        } else {
            return false;
        }

        if let Some(backup) = &self.imported_backup {
            ctx.backup = Some(backup.clone());
        }

        if let Some(aliases) = &self.imported_aliases {
            ctx.keys = aliases.clone();
        }
        // An imported descriptor's keys carry no Keychain provenance.
        ctx.keychain_keys_recorded = false;

        if let Some(wallet_alias) = self.imported_backup.as_ref().and_then(|b| b.alias.clone()) {
            ctx.wallet_alias = wallet_alias;
        }
        true
    }

    fn revert(&mut self, ctx: &mut Context) {
        ctx.phrase_descriptor_review = None;
        ctx.keys = HashMap::new();
        ctx.keychain_keys_recorded = false;
        ctx.backup = None;
        ctx.descriptor = None;
        ctx.existing_vault_descriptor = None;
        ctx.wallet_alias = String::new();
    }

    fn view<'a>(
        &'a self,
        _hws: &'a HardwareWallets,
        progress: (usize, usize),
    ) -> Element<'a, Message> {
        if self.phrase_restore {
            return view::phrase_restore_descriptor(
                progress,
                &self.imported_descriptor,
                self.phrase.file_name.as_deref(),
                self.phrase.file_error.as_ref(),
                self.phrase.refusal.as_ref(),
                self.phrase.review.as_ref(),
                self.error.as_ref(),
            );
        }
        let content = view::import_descriptor(
            progress,
            &self.imported_descriptor,
            self.imported_backup.is_some(),
            self.wrong_network,
            self.error.as_ref(),
        );
        self.modal.view(content)
    }
}

impl From<ImportDescriptor> for Box<dyn Step> {
    fn from(s: ImportDescriptor) -> Box<dyn Step> {
        Box::new(s)
    }
}

pub struct RegisterDescriptor {
    descriptor: Option<CoincubeDescriptor>,
    processing: bool,
    chosen_hw: Option<usize>,
    hmacs: Vec<(Fingerprint, DeviceKind, Option<[u8; 32]>)>,
    registered: HashSet<Fingerprint>,
    error: Option<Error>,
    done: bool,
    /// Whether this step is part of the descriptor creation process. This is used to detect when
    /// it's instead shown as part of the descriptor *import* process, where we can't detect
    /// whether a signing device is used, to explicit this step is not required if the user isn't
    /// using a signing device.
    created_desc: bool,
}

impl RegisterDescriptor {
    fn new(created_desc: bool) -> Self {
        Self {
            created_desc,
            descriptor: Default::default(),
            processing: Default::default(),
            chosen_hw: Default::default(),
            hmacs: Default::default(),
            registered: Default::default(),
            error: Default::default(),
            done: Default::default(),
        }
    }

    pub fn new_create_wallet() -> Self {
        Self::new(true)
    }

    pub fn new_import_wallet() -> Self {
        Self::new(false)
    }
}

impl Step for RegisterDescriptor {
    fn vault_stage(&self) -> Option<crate::installer::VaultStage> {
        Some(crate::installer::VaultStage::Register)
    }
    fn load_context(&mut self, ctx: &Context) {
        // we reset device registered set if the descriptor have changed.
        if self.descriptor != ctx.descriptor {
            self.registered = Default::default();
            self.done = false;
        }
        self.descriptor.clone_from(&ctx.descriptor);
        let mut map = HashMap::new();
        for key in ctx.keys.values().filter(|k| !k.name.is_empty()) {
            map.insert(key.master_fingerprint, key.name.clone());
        }
    }
    fn update(&mut self, hws: &mut HardwareWallets, message: Message) -> Task<Message> {
        match message {
            Message::Select(i) => {
                if let Some(HardwareWallet::Supported {
                    device,
                    fingerprint,
                    ..
                }) = hws.list.get(i)
                {
                    if !self.registered.contains(fingerprint) {
                        let descriptor = self.descriptor.as_ref().unwrap();
                        let name = wallet_name(descriptor);
                        self.chosen_hw = Some(i);
                        self.processing = true;
                        self.error = None;
                        return Task::perform(
                            register_wallet(
                                device.clone(),
                                *fingerprint,
                                name,
                                descriptor.to_string(),
                            ),
                            Message::WalletRegistered,
                        );
                    }
                }
            }
            Message::WalletRegistered(res) => {
                self.processing = false;
                self.chosen_hw = None;
                match res {
                    Ok((fingerprint, hmac)) => {
                        if let Some(hw_h) = hws
                            .list
                            .iter()
                            .find(|hw_h| hw_h.fingerprint() == Some(fingerprint))
                        {
                            self.registered.insert(fingerprint);
                            self.hmacs.push((fingerprint, *hw_h.kind(), hmac));
                        }
                    }
                    Err(e) => {
                        if !matches!(e, Error::HardwareWallet(async_hwi::Error::UserRefused)) {
                            self.error = Some(e)
                        }
                    }
                }
            }
            Message::Reload => {
                return self.load();
            }
            Message::UserActionDone(done) => {
                self.done = done;
            }
            _ => {}
        }
        Task::none()
    }
    fn skip(&self, ctx: &Context) -> bool {
        !ctx.hw_is_used
    }
    fn apply(&mut self, ctx: &mut Context) -> bool {
        for (fingerprint, kind, token) in &self.hmacs {
            ctx.hws.push((*kind, *fingerprint, *token));
        }
        true
    }
    fn subscription(&self, hws: &HardwareWallets) -> Subscription<Message> {
        hws.refresh().map(Message::HardwareWallets)
    }
    fn load(&self) -> Task<Message> {
        Task::none()
    }
    fn view<'a>(
        &'a self,
        hws: &'a HardwareWallets,
        progress: (usize, usize),
    ) -> Element<'a, Message> {
        let desc = self.descriptor.as_ref().unwrap();

        view::register_descriptor(
            progress,
            desc,
            &hws.list,
            &self.registered,
            self.error.as_ref(),
            self.processing,
            self.chosen_hw,
            self.done,
            self.created_desc,
        )
    }
}

async fn register_wallet(
    hw: std::sync::Arc<dyn async_hwi::HWI + Send + Sync>,
    fingerprint: Fingerprint,
    name: String,
    descriptor: String,
) -> Result<(Fingerprint, Option<[u8; 32]>), Error> {
    let name = registration_name(hw.device_kind(), &name, &descriptor);
    let hmac = hw
        .register_wallet(&name, &descriptor)
        .await
        .map_err(Error::from)?;
    Ok((fingerprint, hmac))
}

impl From<RegisterDescriptor> for Box<dyn Step> {
    fn from(s: RegisterDescriptor) -> Box<dyn Step> {
        Box::new(s)
    }
}

#[derive(Default)]
pub struct BackupDescriptor {
    done: bool,
    descriptor: Option<CoincubeDescriptor>,
    keys: HashMap<Fingerprint, KeySetting>,
    modal: Option<VaultExportModal>,
    error: Option<Error>,
    context: Option<Context>,
}

impl Step for BackupDescriptor {
    fn vault_stage(&self) -> Option<crate::installer::VaultStage> {
        Some(crate::installer::VaultStage::Backup)
    }
    fn subscription(&self, _hws: &HardwareWallets) -> Subscription<Message> {
        if let Some(modal) = &self.modal {
            if let Some(sub) = modal.subscription() {
                sub.map(|m| Message::ImportExport(ImportExportMessage::Progress(m)))
            } else {
                Subscription::none()
            }
        } else {
            Subscription::none()
        }
    }
    fn update(&mut self, _hws: &mut HardwareWallets, message: Message) -> Task<Message> {
        match message {
            Message::ImportExport(ImportExportMessage::Close) => {
                self.modal = None;
            }
            Message::ImportExport(m) => {
                if let Some(modal) = self.modal.as_mut() {
                    let task: Task<Message> = modal.update(m);
                    return task;
                }
            }
            Message::BackupDescriptor => {
                if let (None, Some(ctx)) = (&self.modal, self.context.as_ref()) {
                    let descriptor = ctx.descriptor.clone();
                    return Task::perform(
                        async move {
                            let descriptor = descriptor.ok_or(encrypted_backup::Error::String(
                                Box::new("Descriptor missing".to_string()),
                            ))?;
                            Ok(Box::new(descriptor))
                        },
                        Message::ExportEncryptedDescriptor,
                    );
                }
            }
            Message::ExportEncryptedDescriptor(bytes) => {
                if self.modal.is_none() {
                    let bytes = match bytes {
                        Ok(b) => b,
                        Err(e) => {
                            tracing::error!("{e:?}");
                            self.error = Some(Error::Backup(e));
                            return Task::none();
                        }
                    };
                    let modal = VaultExportModal::new(
                        None,
                        ImportExportType::ExportEncryptedDescriptor(bytes),
                    );
                    let launch = modal.launch(true);
                    self.modal = Some(modal);
                    return launch;
                }
            }
            Message::UserActionDone(done) => {
                self.done = done;
            }
            _ => {}
        }
        Task::none()
    }
    fn load_context(&mut self, ctx: &Context) {
        self.context = Some(ctx.clone());
        if self.descriptor != ctx.descriptor {
            self.descriptor.clone_from(&ctx.descriptor);
            self.done = false;
        }
        self.keys = ctx
            .keys
            .values()
            .map(|k| (k.master_fingerprint, k.clone()))
            .collect();
    }
    fn view<'a>(
        &'a self,
        _hws: &'a HardwareWallets,
        progress: (usize, usize),
    ) -> Element<'a, Message> {
        let content = view::backup_descriptor(
            progress,
            self.descriptor.as_ref().expect("Must be a descriptor"),
            &self.keys,
            self.error.as_ref(),
            self.done,
        );
        if let Some(modal) = &self.modal {
            modal.view(content)
        } else {
            content
        }
    }
}

impl From<BackupDescriptor> for Box<dyn Step> {
    fn from(s: BackupDescriptor) -> Box<dyn Step> {
        Box::new(s)
    }
}

#[cfg(test)]
mod vault_round_trip_tests {
    use super::*;
    use coincube_core::{
        bip39::Mnemonic,
        descriptors::PathInfo,
        miniscript::{bitcoin::secp256k1::Secp256k1, descriptor::DescriptorPublicKey},
        signer::MasterSigner,
    };

    use crate::services::recovery::kit_file::vault_round_trip_fixtures::{
        single_key_vault, two_of_three_timelocked_vault, PHRASE, TIMELOCK,
    };

    fn import_round_trip(original: &CoincubeDescriptor) -> CoincubeDescriptor {
        let mut step = ImportDescriptor::new(Network::Signet);
        step.imported_descriptor.value = original.to_string();

        let imported = step.check_descriptor(Network::Signet).unwrap();
        assert!(step.imported_descriptor.valid);
        assert!(!step.wrong_network);
        assert_eq!(&imported, original);
        assert_eq!(imported.to_string(), original.to_string());
        let secp = Secp256k1::verification_only();
        assert_eq!(
            imported
                .receive_descriptor()
                .derive(0.into(), &secp)
                .address(Network::Signet),
            original
                .receive_descriptor()
                .derive(0.into(), &secp)
                .address(Network::Signet),
        );
        imported
    }

    fn phrase_fingerprint() -> Fingerprint {
        let mnemonic = Mnemonic::from_str(PHRASE).unwrap();
        let signer = MasterSigner::from_mnemonic(Network::Signet, mnemonic).unwrap();
        let fingerprint = signer.fingerprint(&Secp256k1::new());
        // Independently known fingerprint of the BIP39 zero-entropy test vector.
        assert_eq!(fingerprint.to_string(), "73c5da0a");
        fingerprint
    }

    fn has_phrase_origin(key: &DescriptorPublicKey, fingerprint: Fingerprint) -> bool {
        matches!(key, DescriptorPublicKey::MultiXPub(xpub)
            if xpub.origin.as_ref().map(|origin| origin.0) == Some(fingerprint))
    }

    #[test]
    fn single_key_vault_descriptor_import_round_trips() {
        let original = single_key_vault();
        let imported = import_round_trip(&original);
        match imported.policy().primary_path() {
            PathInfo::Single(key) => assert!(has_phrase_origin(key, phrase_fingerprint())),
            other => panic!("expected a single-key primary path, got {:?}", other),
        }
    }

    #[test]
    fn two_of_three_timelocked_vault_descriptor_import_round_trips() {
        let original = two_of_three_timelocked_vault();
        let imported = import_round_trip(&original);
        match imported.policy().primary_path() {
            PathInfo::Multi(threshold, keys) => {
                assert_eq!(*threshold, 2);
                assert_eq!(keys.len(), 3);
                let fingerprint = phrase_fingerprint();
                assert_eq!(
                    keys.iter()
                        .filter(|key| has_phrase_origin(key, fingerprint))
                        .count(),
                    1
                );
            }
            other => panic!("expected a 2-of-3 primary path, got {:?}", other),
        }
        assert_eq!(imported.first_timelock_value(), TIMELOCK);
        assert_eq!(
            imported.policy().recovery_paths(),
            original.policy().recovery_paths()
        );
    }
}

#[cfg(test)]
mod backup_chain_tests {
    use super::*;
    use crate::{chain::ChainId, dir::CoincubeDirectory};

    #[tokio::test]
    async fn installer_registers_a_jade_with_the_short_name() {
        use crate::{app::wallet::Wallet, hw::test_jade::FakeJade};
        use iced::futures::StreamExt;

        let descriptor = crate::app::state::vault::test_support::unified::fixture().descriptor;
        let wallet = Wallet::new(descriptor.clone());
        let mut step = RegisterDescriptor::new_create_wallet();
        step.descriptor = Some(descriptor);
        let mut hws = HardwareWallets::new(
            CoincubeDirectory::new(std::env::temp_dir()),
            Network::Bitcoin,
        );
        let fake = FakeJade::default();
        let device = async_hwi::jade::Jade::new(fake.clone());
        let fingerprint = async_hwi::HWI::get_master_fingerprint(&device)
            .await
            .unwrap();
        hws.list.push(HardwareWallet::Supported {
            id: "jade".into(),
            device: Arc::new(device),
            kind: DeviceKind::Jade,
            fingerprint,
            version: None,
            registered: Some(false),
            alias: None,
        });
        let task = step.update(&mut hws, Message::Select(0));
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(iced_runtime::Action::Output(Message::WalletRegistered(Ok((registered, None))))) =
            stream.next().await
        else {
            panic!("expected successful Jade registration");
        };
        assert_eq!(registered, fingerprint);
        fake.assert_registration(&wallet);
        assert_eq!(step.descriptor, wallet.inheritance_descriptor().cloned());
        assert_eq!(
            wallet_name(step.descriptor.as_ref().unwrap()),
            format!("Coincube-{}", wallet.descriptor_checksum)
        );
    }

    #[test]
    fn restore_preserves_an_existing_bitcoin_taproot_vault() {
        let descriptor =
            crate::app::state::vault::test_support::unified::taproot_fixture().descriptor;
        let mut step = ImportDescriptor::new(Network::Bitcoin);
        step.imported_descriptor.value = descriptor.to_string();
        let mut ctx = Context::new_for_chain(
            ChainId::Bitcoin,
            CoincubeDirectory::new(std::env::temp_dir()),
            None,
            None,
        );
        assert!(step.apply(&mut ctx));
        assert_eq!(ctx.descriptor.as_ref(), Some(&descriptor));
        assert!(crate::installer::creation::validate_install(&ctx).is_ok());

        // The Recovery Kit path parses and commits the original descriptor too,
        // without going through the new-Vault editor or rewriting its script type.
        let blob = crate::services::recovery::DescriptorBlob {
            version: 1,
            cube: crate::services::recovery::DescriptorBlobCube {
                uuid: "taproot-restore-test".into(),
                network: "bitcoin".into(),
            },
            vault: crate::services::recovery::DescriptorBlobVault {
                name: "Existing Taproot Vault".into(),
                descriptor: descriptor.to_string(),
                change_descriptor: None,
                signers: vec![],
                birthday: Some(1_700_000_000),
            },
        };
        let mut restored = Context::new_for_chain(
            ChainId::Bitcoin,
            CoincubeDirectory::new(std::env::temp_dir()),
            None,
            None,
        );
        crate::installer::step::recovery_kit_restore::stage_restore(
            Network::Bitcoin,
            crate::installer::step::recovery_kit_restore::RestoreScope::DescriptorOnly,
            None,
            Some(&blob),
        )
        .unwrap()
        .commit(
            &mut restored,
            crate::installer::context::RestoreSource::PasswordKit,
        );
        assert_eq!(restored.descriptor.as_ref(), Some(&descriptor));
        assert_eq!(restored.restored_wallet_birthday, Some(1_700_000_000));
        assert!(crate::installer::creation::validate_install(&restored).is_ok());
    }

    #[test]
    fn direct_backup_messages_cannot_drop_fork_identity() {
        let descriptor = crate::app::state::vault::test_support::unified::fixture().descriptor;
        let root =
            std::env::temp_dir().join(format!("coincube-import-guard-{}", uuid::Uuid::new_v4()));
        let mut hws = HardwareWallets::new(CoincubeDirectory::new(root.clone()), Network::Testnet4);
        for chain in [ChainId::BitcoinBlake2b, ChainId::BitcoinBlake2bTestnet4] {
            let mut backup = Backup::from_descriptor(descriptor.clone(), chain.bitcoin_network());
            backup.chain = Some(chain);
            for progress in [false, true] {
                let mut step = ImportDescriptor::new(chain.bitcoin_network());
                let message = if progress {
                    Message::ImportExport(ImportExportMessage::Progress(
                        Progress::WalletFromBackup((
                            descriptor.clone(),
                            Some(chain.bitcoin_network()),
                            HashMap::new(),
                            backup.clone(),
                        )),
                    ))
                } else {
                    Message::Decrypt(Decrypt::Backup(backup.clone()))
                };
                let _task = step.update(&mut hws, message);
                assert!(step.imported_backup.is_none());
                assert!(step.imported_descriptor.value.is_empty());
                assert!(step.error.is_some());
            }
        }
        let mut step = ImportDescriptor::new(Network::Testnet4);
        let _task = step.update(
            &mut hws,
            Message::Decrypt(Decrypt::Backup(Backup::from_descriptor(
                descriptor,
                Network::Signet,
            ))),
        );
        assert!(step.error.is_none());
        assert_eq!(step.imported_backup.unwrap().network, Network::Testnet4);
        assert!(!root.exists());
    }
}
