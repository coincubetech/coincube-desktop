pub mod editor;

#[cfg(test)]
mod backup_restore_tests;

use std::{
    collections::{HashMap, HashSet},
    str::FromStr,
};

use coincube_core::{
    descriptors::CoincubeDescriptor,
    miniscript::bitcoin::{bip32::Fingerprint, Network},
};
use coincube_ui::locale::copy as localized_copy;
use coincube_ui::localized_format;
use iced::{Subscription, Task};

use coincube_ui::{component::form, widget::Element};

use async_hwi::DeviceKind;

use crate::{
    app::{settings::KeySetting, state::vault::export::VaultExportModal, wallet::wallet_name},
    backup::Backup,
    export::{ImportExportMessage, ImportExportType, Progress},
    hw::{HardwareWallet, HardwareWallets},
    installer::{
        decrypt::{Decrypt, DecryptModal},
        message::{self, Message},
        step::import_descriptor::{ImportDescriptorModal, BACKUP_NETWORK_NOT_MATCH},
        step::{Context, Step},
        view, Error,
    },
};

pub struct ImportDescriptor {
    backup_file_entry: bool,
    show_descriptor: bool,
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
            backup_file_entry: false,
            show_descriptor: false,
            network,
            imported_descriptor: form::Value::default(),
            wrong_network: false,
            error: None,
            modal: ImportDescriptorModal::None,
            imported_backup: None,
            imported_aliases: None,
        }
    }

    pub fn with_backup_file_entry(mut self, enabled: bool) -> Self {
        self.backup_file_entry = enabled;
        self
    }

    fn clear_import(&mut self) {
        self.imported_descriptor = form::Value::default();
        self.imported_backup = None;
        self.imported_aliases = None;
        self.wrong_network = false;
        self.error = None;
    }

    fn import_result(&self) -> Task<Message> {
        if self.backup_file_entry && self.error.is_some() {
            iced::widget::operation::focus(iced::widget::Id::new("restore-backup-file"))
        } else {
            Task::none()
        }
    }

    fn encoding_refusal(&self) -> String {
        localized_format!(
            "This descriptor's keys do not match {}. This network needs {} keys. Nothing was added. Choose the backup made on this network.",
            "Las claves de este descriptor no corresponden a {}. Esta red necesita claves {}. No se añadió nada. Elige la copia creada en esta red.",
            self.network, if self.network == Network::Bitcoin { "xpub" } else { "tpub" }
        )
    }

    fn refuse_network(&mut self, backup: &Backup) {
        self.error = Some(if !self.backup_file_entry {
            BACKUP_NETWORK_NOT_MATCH.to_string()
        } else if backup.chain.is_some_and(|chain| chain.is_blake2b()) {
            localized_copy("This is a Bitcoin Blake2b Vault. This restore brings in Bitcoin Vaults only. Nothing was added. Choose a Bitcoin backup.").to_string()
        } else {
            localized_format!(
                "This backup is for {}. You're restoring on {}. Nothing was added. Switch network in the header, or choose this network's backup.",
                "Esta copia es de {}. Estás restaurando en {}. No se añadió nada. Cambia la red en el encabezado o elige una copia de esta red.",
                backup.network, self.network
            )
        });
    }

    fn import_wallet_from_backup(
        &mut self,
        descriptor: CoincubeDescriptor,
        network: Option<Network>,
        aliases: HashMap<Fingerprint, KeySetting>,
        mut backup: Backup,
    ) -> Task<Message> {
        self.clear_import();
        self.modal = ImportDescriptorModal::None;
        if !matches!(backup.chain_identity(), Ok(chain) if !chain.is_blake2b()) {
            self.refuse_network(&backup);
            return self.import_result();
        }
        if let Some(n) = network {
            if self.network == n {
                self.imported_backup = Some(backup);
                self.imported_descriptor.value = descriptor.to_string();
                self.imported_aliases = Some(aliases);
            } else {
                self.refuse_network(&backup);
            }
        } else {
            // The backup have been inferred from a bare descriptor, we check whether
            // the descriptor match any test network
            if self.network != Network::Bitcoin {
                backup.network = self.network;
                self.imported_backup = Some(backup);
                self.imported_descriptor.value = descriptor.to_string();
                self.imported_aliases = Some(aliases);
            } else {
                self.refuse_network(&backup);
            }
        }
        self.check_descriptor(self.network);
        self.import_result()
    }

    fn import_decrypted_backup(&mut self, mut backup: Backup) -> Task<Message> {
        self.clear_import();
        if !matches!(backup.chain_identity(), Ok(chain) if !chain.is_blake2b()) {
            self.modal = ImportDescriptorModal::None;
            self.refuse_network(&backup);
            return self.import_result();
        }
        let descriptor = backup.accounts.first().map(|acc| acc.descriptor.clone());
        if let Some(desc) = descriptor {
            let network_matches = if backup.chain.is_some() {
                backup.matches_chain(self.network.into())
            } else if self.network == Network::Bitcoin {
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
                if self.backup_file_entry && backup.chain.is_none() {
                    self.error = Some(self.encoding_refusal());
                } else {
                    self.refuse_network(&backup);
                }
            }
        } else {
            self.modal = ImportDescriptorModal::None;
            self.error = Some("Backup imported but descriptor missing!".into());
        }
        self.check_descriptor(self.network);
        self.import_result()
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
                    if self.backup_file_entry {
                        self.error = Some(self.encoding_refusal());
                    }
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
    fn subscription(&self, hws: &HardwareWallets) -> Subscription<Message> {
        self.modal.subscriptions(hws)
    }

    fn update(&mut self, hws: &mut HardwareWallets, message: Message) -> Task<Message> {
        let task = match message {
            Message::DefineDescriptor(message::DefineDescriptor::ImportDescriptor(desc)) => {
                self.error = None;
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
                self.clear_import();
                let modal = VaultExportModal::new(None, ImportExportType::FromBackup);
                let launch = modal.launch(false);
                self.modal = ImportDescriptorModal::Export(modal);
                Some(launch)
            }
            Message::ImportExport(ImportExportMessage::Close) => {
                self.modal = ImportDescriptorModal::None;
                None
            }
            Message::ImportExport(ImportExportMessage::Progress(Progress::Error(error)))
                if self.backup_file_entry =>
            {
                self.clear_import();
                self.modal = ImportDescriptorModal::None;
                let reason = error.to_string();
                let copy = if reason.contains("Bitcoin Blake2b") {
                    "This is a Bitcoin Blake2b Vault. This restore brings in Bitcoin Vaults only. Nothing was added. Choose a Bitcoin backup."
                } else if reason.contains("several accounts")
                    || matches!(
                        error,
                        crate::export::Error::Backup(crate::backup::Error::NotSingleWallet)
                    )
                {
                    "This backup holds more than one wallet. Nothing was added. Export each Vault on its own from Settings > Wallet."
                } else {
                    "Coincube can't read this file. Nothing was added. Choose a wallet backup (.json) or encrypted descriptor (.bed) exported from Coincube Desktop."
                };
                self.error = Some(localized_copy(copy).to_string());
                return iced::widget::operation::focus(iced::widget::Id::new(
                    "restore-backup-file",
                ));
            }
            Message::ShowBackupDescriptor(show) if self.backup_file_entry => {
                self.show_descriptor = show;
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
        if self.error.is_some() {
            return false;
        }
        let Some(desc) = self.check_descriptor(self.network) else {
            return false;
        };
        // Through the context, so the chain identity moves with the encoding.
        if let Err(e) = ctx.set_bitcoin_network(self.network) {
            self.error = Some(e);
            return false;
        }
        // Set to true in order to force the registration process to be shown to user.
        ctx.hw_is_used = true;
        // descriptor forms for import or creation cannot be both empty or filled.
        ctx.descriptor = Some(desc);

        if let Some(backup) = &self.imported_backup {
            ctx.backup = Some(backup.clone());
        }

        if let Some(aliases) = &self.imported_aliases {
            ctx.keys = aliases.clone();
        }
        // An imported descriptor's keys carry no Keychain provenance.
        ctx.keychain_keys_recorded = false;

        if let Some(wallet_alias) = self
            .imported_backup
            .as_ref()
            .and_then(|b| b.alias.clone().or_else(|| b.name.clone()))
        {
            ctx.wallet_alias = wallet_alias;
        }
        true
    }

    fn revert(&self, ctx: &mut Context) {
        ctx.keys = HashMap::new();
        ctx.keychain_keys_recorded = false;
        ctx.backup = None;
        ctx.descriptor = None;
        ctx.wallet_alias = String::new();
    }

    fn view<'a>(
        &'a self,
        _hws: &'a HardwareWallets,
        progress: (usize, usize),
    ) -> Element<'a, Message> {
        if self.backup_file_entry {
            return self.modal.view(view::backup_file(
                progress,
                &self.imported_descriptor,
                self.imported_backup.as_ref(),
                self.network,
                self.show_descriptor,
                self.error.as_deref(),
            ));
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
    signing_summary: Option<crate::installer::backup_restore::Summary>,
    show_registration: bool,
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
            signing_summary: None,
            show_registration: false,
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
        self.signing_summary = ctx
            .backup_file_restore
            .then(|| crate::installer::backup_restore::Summary::from_context(ctx))
            .flatten();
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
            Message::ShowHardwareRegistration(show) => self.show_registration = show,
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

        if let Some(summary) = &self.signing_summary {
            use coincube_ui::{
                component::{button, card},
                widget::Column,
            };
            let mut content = Column::new().spacing(16).push(summary.signers_view()).push(
                button::secondary(
                    None,
                    localized_copy("Register on a connected device (optional)"),
                )
                .on_press(Message::ShowHardwareRegistration(!self.show_registration)),
            );
            if self.show_registration {
                if let Some(error) = &self.error {
                    content = content.push(card::error(
                        localized_copy("Failed to register descriptor"),
                        error.to_string(),
                    ));
                }
                for (index, hw) in hws.list.iter().enumerate() {
                    content = content.push(view::hw_list_view(
                        index,
                        hw,
                        self.chosen_hw == Some(index),
                        self.processing,
                        hw.fingerprint()
                            .is_some_and(|fingerprint| self.registered.contains(&fingerprint)),
                        Some(desc),
                        false,
                        None,
                        false,
                    ));
                }
            }
            view::layout(
                progress,
                localized_copy("Who can sign"),
                content.push(button::primary(None, localized_copy("Next")).on_press(Message::Next)),
                true,
                Some(Message::Previous),
            )
        } else {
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
}

async fn register_wallet(
    hw: std::sync::Arc<dyn async_hwi::HWI + Send + Sync>,
    fingerprint: Fingerprint,
    name: String,
    descriptor: String,
) -> Result<(Fingerprint, Option<[u8; 32]>), Error> {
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
mod backup_chain_tests {
    use super::*;
    use crate::{chain::ChainId, dir::CoincubeDirectory};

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
