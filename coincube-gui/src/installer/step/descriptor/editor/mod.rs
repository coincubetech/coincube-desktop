pub mod border_wallet_wizard;
pub mod key;
pub mod template;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use coincube_core::miniscript::bitcoin::bip32::ChildNumber;
use coincube_core::{
    descriptors::{CoincubeDescriptor, CoincubePolicy, PathInfo},
    miniscript::{
        bitcoin::{bip32::Fingerprint, Network},
        descriptor::DescriptorPublicKey,
    },
};
use iced::{Subscription, Task};

use coincube_ui::{
    component::form,
    widget::{modal::Modal, Element},
};

use crate::{
    app::settings::KeySetting,
    hw::HardwareWallets,
    installer::{
        context::DescriptorTemplate,
        descriptor::{Key, Path, PathKind, PathSequence, PathWarning},
        message::{self, Message},
        step::{Context, Step},
        view,
    },
    signer::Signer,
};

use key::{new_multixkey_from_xpub, EditKeyAlias, PathData, SelectKeySource};

pub trait DescriptorEditModal {
    fn processing(&self) -> bool {
        false
    }
    fn update(&mut self, _hws: &mut HardwareWallets, _message: Message) -> Task<Message> {
        Task::none()
    }
    fn view<'a>(&'a self, _hws: &'a HardwareWallets) -> Element<'a, Message>;
    fn subscription(&self, _hws: &HardwareWallets) -> Subscription<Message> {
        Subscription::none()
    }
}

pub struct DefineDescriptor {
    network: Network,
    /// The chain the Vault is being created on, from the installer context.
    /// Only read to decide whether the replay-capability notice applies
    /// (Bitcoin Blake2b); `network` stays the encoding for key work.
    chain: crate::chain::ChainId,

    modal: Option<Box<dyn DescriptorEditModal>>,
    signer: Arc<Mutex<Signer>>,

    keys: HashMap<Fingerprint, Key>,
    paths: Vec<Path>,
    accounts: HashMap<Fingerprint, ChildNumber>,
    descriptor_template: DescriptorTemplate,

    /// Cube UUID for fetching Keychain keys from the API.
    /// Present when the Vault installer was launched from inside a Cube.
    cube_id: Option<String>,
    /// Authenticated coincube-api client for fetching Keychain keys.
    coincube_client: Option<crate::services::coincube::CoincubeClient>,
    /// This Cube's Connect-blinding encryption key, for opening the xpub
    /// envelopes Connect serves in place of plaintext keys (PR D3).
    cube_encryption_key:
        Option<std::sync::Arc<crate::services::connect::crypto::CubeEncryptionKey>>,

    error: Option<String>,
}

/// Whether two keys come from the same signer or derive the same signing keys.
/// A pasted xpub's origin, depth, parent fingerprint and child number are only
/// claims, so the public key and chain code decide, as in `creation.rs`.
fn is_same_key(a: &Key, b: &Key) -> bool {
    let same_account = match (&a.key, &b.key) {
        (DescriptorPublicKey::XPub(a), DescriptorPublicKey::XPub(b)) => {
            (a.xkey.public_key, a.xkey.chain_code) == (b.xkey.public_key, b.xkey.chain_code)
        }
        (a, b) => a == b,
    };
    a.fingerprint == b.fingerprint || same_account
}

impl DefineDescriptor {
    // Formerly took a `developer_mode` flag that gated the
    // "Generate hot key" button in the old Other-options list. The
    // card-grid redesign promotes that flow to a first-class "Cube
    // Key" card, so the gate is gone.
    pub fn new(network: Network, signer: Arc<Mutex<Signer>>) -> Self {
        Self {
            network,
            chain: crate::chain::ChainId::from(network),
            modal: None,

            signer,
            error: None,
            keys: HashMap::new(),
            descriptor_template: DescriptorTemplate::default(),
            paths: Vec::new(),
            accounts: Default::default(),
            cube_id: None,
            coincube_client: None,
            cube_encryption_key: None,
        }
    }

    fn check_for_warning(&mut self) {
        let mut all_sequence = HashSet::new();
        let mut duplicate_sequences = HashSet::new();
        for path in &mut self.paths {
            if all_sequence.contains(&path.sequence.as_u16()) {
                duplicate_sequences.insert(path.sequence.as_u16());
            } else {
                all_sequence.insert(path.sequence.as_u16());
            }
        }
        for path in &mut self.paths {
            if duplicate_sequences.contains(&path.sequence.as_u16()) {
                path.warning = Some(PathWarning::DuplicateSequence);
            } else if path
                .keys
                .iter()
                .flatten() // can ignore None
                .any(|key| !path.kind().can_choose_key_source_kind(&key.source.kind()))
            {
                path.warning = Some(PathWarning::KeySourceKindDisallowed);
            } else if self.chain.is_blake2b()
                && path.keys.iter().all(|key| key.is_some())
                && !path.has_replay_capable_key()
            {
                // Advice, not a refusal: the path is complete and valid, but
                // every spend through it would be replayable onto Bitcoin.
                // Only once every slot is filled, so a half-built path is not
                // nagged about keys it has not chosen yet.
                path.warning = Some(PathWarning::NoReplayCapableSigner);
            } else {
                path.warning = None;
            }
        }
    }

    fn valid(&self) -> bool {
        self.paths.len() >= 2 && self.paths.iter().all(Path::valid)
    }

    fn check_setup(&mut self) {
        self.check_for_warning();
    }

    fn load_template(&mut self, template: DescriptorTemplate) {
        if self.descriptor_template != template || self.paths.is_empty() {
            match template {
                DescriptorTemplate::SimpleInheritance => {
                    self.paths = vec![Path::new_primary_path(), Path::new_recovery_path()];
                }
                DescriptorTemplate::MultisigSecurity => {
                    self.paths = vec![
                        Path::new_primary_path().with_n_keys(2).with_threshold(2),
                        Path::new_recovery_path().with_n_keys(3).with_threshold(2),
                    ];
                }
                DescriptorTemplate::Custom => {
                    self.paths = vec![Path::new_primary_path(), Path::new_recovery_path()];
                }
                DescriptorTemplate::TwoOfThreeInheritance => {
                    self.paths = vec![
                        Path::new_primary_path().with_n_keys(3).with_threshold(2),
                        Path::new_recovery_path(), // inheritance: 1 key, seq 52_596 (~1y)
                    ];
                }
                DescriptorTemplate::TwoOfThreeTwoHeirInheritance => {
                    self.paths = vec![
                        Path::new_primary_path().with_n_keys(3).with_threshold(2),
                        // inheritance: 2-of-3 multisig, seq 52_596 (~1y)
                        Path::new_recovery_path().with_n_keys(3).with_threshold(2),
                    ];
                }
                DescriptorTemplate::MultisigInheritanceRecovery => {
                    // Second recovery must have a distinct sequence from the
                    // inheritance path (apply() keys recovery paths by sequence).
                    let mut second_recovery = Path::new_recovery_path();
                    second_recovery.sequence = PathSequence::Recovery(65_000); // ~1.24y
                    self.paths = vec![
                        Path::new_primary_path().with_n_keys(3).with_threshold(2),
                        // inheritance: 2-of-3 multisig, seq 52_596 (~1y)
                        Path::new_recovery_path().with_n_keys(3).with_threshold(2),
                        second_recovery,
                    ];
                }
                DescriptorTemplate::ExpandingMultisigInheritanceRecovery => {
                    let mut second_recovery = Path::new_recovery_path();
                    second_recovery.sequence = PathSequence::Recovery(65_000); // ~1.24y
                    self.paths = vec![
                        Path::new_primary_path().with_n_keys(3).with_threshold(2),
                        // inheritance: 2-of-6 multisig — the 3 primary keys are
                        // reused (mirrored) alongside 3 inheritance keys, so any
                        // two of the six can recover. seq 52_596 (~1y).
                        Path::new_recovery_path().with_n_keys(6).with_threshold(2),
                        second_recovery,
                    ];
                }
            }
        }
        self.descriptor_template = template;
    }

    fn keys(&self) -> HashMap<Fingerprint, (Vec<(usize, usize)>, Key)> {
        let mut keys: HashMap<Fingerprint, (Vec<(usize, usize)>, Key)> = self
            .keys
            .clone()
            .into_iter()
            .map(|(fg, key)| (fg, (vec![], key)))
            .collect();
        for (i, path) in self.paths.iter().enumerate() {
            for (j, key) in path.keys.iter().enumerate() {
                if let Some(k) = key {
                    let fg = k.fingerprint;
                    if !keys.contains_key(&fg) {
                        tracing::error!("DefineDesctriptor::keys() key {} missing", fg);
                    } else {
                        let entry = keys.get_mut(&fg).expect("checked");
                        entry.0.push((i, j));
                    }
                }
            }
        }
        keys
    }

    fn path_keys(&self, paths: Vec<usize>) -> Vec<Fingerprint> {
        let mut out = vec![];
        for path in paths {
            let mut fgs: Vec<_> = self.paths[path]
                .keys
                .iter()
                .filter_map(|k| k.as_ref().map(|k| k.fingerprint))
                .collect();
            out.append(&mut fgs);
        }
        out
    }

    fn apply_existing_key(&mut self, coordinates: Vec<(usize, usize)>, fingerprint: Fingerprint) {
        if let Some(existing_key) = self.keys.get(&fingerprint) {
            if !self.keys.contains_key(&fingerprint) {
                tracing::error!("Key {fingerprint} does not exists");
                return;
            }
            for coordinate in coordinates {
                if !self.paths[coordinate.0]
                    .keys
                    .contains(&Some(existing_key.clone()))
                {
                    self.paths[coordinate.0].keys[coordinate.1] = Some(existing_key.clone());
                } else {
                    tracing::error!("Key {fingerprint} already in path {}", coordinate.0);
                }
            }
            self.check_setup();
        } else {
            tracing::error!("Key with fingerprint {fingerprint} does not exists");
        }
        self.modal = None;
    }

    /// Whether placing `selected` at `coordinates` would use a key twice in a
    /// template that needs every key to differ. The key already at
    /// `coordinates` does not count: it is being replaced.
    fn reuses_a_key(&self, coordinates: &[(usize, usize)], selected: &key::SelectedKey) -> bool {
        if !self.descriptor_template.requires_distinct_keys() {
            return false;
        }
        let candidate = match selected {
            key::SelectedKey::None => return false,
            key::SelectedKey::Existing(fingerprint) => match self.keys.get(fingerprint) {
                Some(key) => key,
                None => return false,
            },
            key::SelectedKey::New(key) => key.as_ref(),
        };
        self.paths.iter().enumerate().any(|(i, path)| {
            path.keys.iter().enumerate().any(|(j, placed)| {
                !coordinates.contains(&(i, j))
                    && placed
                        .as_ref()
                        .is_some_and(|placed| is_same_key(placed, candidate))
            })
        })
    }

    /// Whether two slots hold the same key.
    fn has_repeated_key(&self) -> bool {
        let keys: Vec<&Key> = self
            .paths
            .iter()
            .flat_map(|path| path.keys.iter().flatten())
            .collect();
        keys.iter()
            .enumerate()
            .any(|(i, key)| keys[..i].iter().any(|other| is_same_key(other, key)))
    }

    fn apply_selected_key(
        &mut self,
        hws: &mut HardwareWallets,
        coordinates: Vec<(usize, usize)>,
        key: key::SelectedKey,
    ) {
        if self.reuses_a_key(&coordinates, &key) {
            // The picker disables the rows of placed keys, but the Border
            // Wallet wizard and a pasted xpub hand over a key of their own.
            // Go back to the picker for this slot, which says why.
            let modal = self
                .edit_key_modal(coordinates)
                .with_error(key::ALREADY_USED_IN_VAULT);
            self.modal = Some(Box::new(modal));
            return;
        }
        match key {
            key::SelectedKey::Existing(fingerprint) => {
                self.apply_existing_key(coordinates, fingerprint);
            }
            key::SelectedKey::New(key) => {
                if let Some(acc) = key.account {
                    self.accounts.insert(key.fingerprint, acc);
                }
                if self.keys.contains_key(&key.fingerprint) {
                    tracing::error!("Key {} already exists", key.fingerprint);
                }
                self.keys.insert(key.fingerprint, *key.clone());
                hws.aliases.insert(key.fingerprint, key.name.clone());
                for coordinate in coordinates {
                    if !self.paths[coordinate.0].keys.contains(&Some(*key.clone())) {
                        self.paths[coordinate.0].keys[coordinate.1] = Some(*key.clone());
                    } else {
                        tracing::error!("Key {} already in path {}", key.fingerprint, coordinate.0);
                    }
                }
                self.check_setup();
                self.modal = None;
            }
            key::SelectedKey::None => {
                self.modal = None;
            }
        }
    }

    fn apply_key_alias(&mut self, hws: &mut HardwareWallets, fg: Fingerprint, alias: String) {
        if let Some(key) = self.keys.get_mut(&fg) {
            key.name = alias.clone();
        }
        hws.aliases.insert(fg, alias.clone());
        // FIXME: this is a bad hack, we should not store duplicates of keys in paths,
        // source of truth should be self.keys
        for p in &mut self.paths {
            #[allow(clippy::manual_flatten)]
            for k in &mut p.keys {
                if let Some(key) = k {
                    if key.fingerprint == fg {
                        key.name = alias.clone();
                    }
                }
            }
        }
        self.modal = None;
    }

    fn update_path(&mut self, i: usize, msg: message::DefinePath) -> Task<Message> {
        match msg {
            message::DefinePath::SequenceEdited(seq) => {
                self.modal = None;
                if let Some(Path {
                    sequence: PathSequence::Recovery(s),
                    ..
                }) = self.paths.get_mut(i)
                {
                    *s = seq;
                }
                self.check_for_warning();
            }
            message::DefinePath::ThresholdEdited(t) => {
                self.modal = None;
                if let Some(path) = self.paths.get_mut(i) {
                    path.threshold = t;
                }
            }
            message::DefinePath::EditSequence => {
                if let Some(path) = self.paths.get(i) {
                    self.modal = Some(Box::new(EditSequenceModal::new(i, path.sequence)));
                }
            }
            message::DefinePath::EditThreshold => {
                if let Some(path) = self.paths.get(i) {
                    self.modal = Some(Box::new(EditThresholdModal::new(
                        i,
                        (path.threshold, path.keys.len()),
                    )));
                }
            }

            message::DefinePath::AddKey => {
                if let Some(path) = self.paths.get_mut(i) {
                    path.keys.push(None);
                    path.threshold += 1;
                    self.check_for_warning();
                }
            }
            message::DefinePath::Key(j, msg) => {
                return self.update_path_key(i, j, msg);
            }
        }
        Task::none()
    }

    fn update_path_key(&mut self, i: usize, j: usize, msg: message::DefineKey) -> Task<Message> {
        match msg {
            message::DefineKey::Clipboard(key) => {
                return Task::perform(async move { key }, Message::Clipboard);
            }

            message::DefineKey::EditAlias => {
                let coordinates = vec![(i, j)];
                let path_kind = self.paths[i].sequence.into();
                if let Some(path) = self.paths.get(i) {
                    if let Some(Some(key)) = path.keys.get(j) {
                        let fg = key.fingerprint;
                        let alias = key.name.clone();
                        let modal =
                            EditKeyAlias::new(self.keys(), fg, alias, path_kind, coordinates);
                        self.modal = Some(Box::new(modal));
                        return Task::none();
                    }
                }
                log::error!("DefineDescriptor.update(): DefineKey::EditAlias => key is None.");
                return Task::none();
            }
            message::DefineKey::Edit => {
                let coordinates = vec![(i, j)];
                let modal = self.edit_key_modal(coordinates);
                self.modal = Some(Box::new(modal));
            }
            message::DefineKey::Delete => {
                if let Some(path) = self.paths.get_mut(i) {
                    path.keys.remove(j);
                    if path.threshold > path.keys.len() {
                        path.threshold -= 1;
                    }
                }
                // Only delete non-primary paths.
                if i > 0 // we could alternatively check `path_kind != PathKind::Primary`
                && self
                    .paths
                    .get(i)
                    .map(|path| path.keys.is_empty())
                    .unwrap_or(false)
                {
                    self.paths.remove(i);
                }
                self.check_setup();
            }
        }
        Task::none()
    }

    fn collect_path_keys(
        &self,
        path: &Path,
        ctx: &mut Context,
        hw_is_used: &mut bool,
        key_derivation_index: &mut HashMap<Fingerprint, usize>,
    ) -> Vec<DescriptorPublicKey> {
        let mut keys: Vec<DescriptorPublicKey> = Vec::new();
        for path_key in path.keys.iter().clone() {
            let fingerprint = path_key
                .as_ref()
                .expect("Must be present at this step")
                .fingerprint;
            let key = self
                .keys
                .get(&fingerprint)
                .expect("Must be present at this step");
            if let DescriptorPublicKey::XPub(xpub) = &key.key {
                if let Some((master_fingerprint, _)) = xpub.origin {
                    ctx.keys.insert(
                        master_fingerprint,
                        KeySetting {
                            master_fingerprint,
                            name: key.name.clone(),
                            is_border_wallet: matches!(
                                key.source,
                                crate::installer::descriptor::KeySource::BorderWallet { .. }
                            ),
                            grid_seed_source: key.source.grid_seed_source(),
                            replay_protected: None,
                            keychain_key_id: key.source.keychain_key_id(),
                        },
                    );
                    if key.source.device_kind().is_some() {
                        *hw_is_used = true;
                    }
                }
                let derivation_index = key_derivation_index.get(&fingerprint).unwrap_or(&0);
                keys.push(DescriptorPublicKey::MultiXPub(new_multixkey_from_xpub(
                    xpub.clone(),
                    *derivation_index,
                )));
                key_derivation_index.insert(fingerprint, derivation_index + 1);
            }
        }
        keys
    }

    fn collect_recovery_paths(
        &self,
        ctx: &mut Context,
        hw_is_used: &mut bool,
        key_derivation_index: &mut HashMap<Fingerprint, usize>,
    ) -> BTreeMap<u16, PathInfo> {
        let mut recovery_paths = BTreeMap::new();

        for path in &self.paths[1..] {
            let recovery_keys = self.collect_path_keys(path, ctx, hw_is_used, key_derivation_index);

            let recovery_keys = if recovery_keys.len() == 1 {
                PathInfo::Single(recovery_keys[0].clone())
            } else {
                PathInfo::Multi(path.threshold, recovery_keys)
            };

            recovery_paths.insert(path.sequence.as_u16(), recovery_keys);
        }
        recovery_paths
    }

    fn collect_connect_vault_metadata(&self, ctx: &mut Context) {
        // Harvest keychain-sourced keys across all paths into backend-vault
        // member payloads. Dedup by fingerprint — a key reused across
        // paths still only produces one `ConnectVaultMember` row. We rely
        // on the first occurrence's path_kind (primary > recovery) as a
        // tiebreaker for the logged role hint.
        use crate::installer::context::ConnectVaultMemberPayload;
        use crate::installer::descriptor::{KeySource, KeychainKeyOwner, PathKind};
        let mut seen_fingerprints: std::collections::HashSet<Fingerprint> =
            std::collections::HashSet::new();
        for path in self.paths.iter() {
            let path_kind = path.sequence.path_kind();
            for maybe_key in path.keys.iter() {
                let Some(editor_key_ref) = maybe_key.as_ref() else {
                    continue;
                };
                let fingerprint = editor_key_ref.fingerprint;
                if !seen_fingerprints.insert(fingerprint) {
                    continue;
                }
                let Some(key) = self.keys.get(&fingerprint) else {
                    continue;
                };
                let KeySource::KeychainKey { owner, key_id, .. } = &key.source else {
                    // HW, xpub, master-signer, token, and border-wallet
                    // keys have no backend row — they stay local-only per
                    // the 2026-04-18 plan direction. Logged at `debug!`:
                    // this is an informational "skipped as expected"
                    // message, not actionable, and we'd rather keep
                    // per-wallet identifiers out of info-level telemetry.
                    tracing::debug!(
                        "Skipping non-keychain key {} for backend vault (source kind = {:?}); \
                         backend ConnectVault will be local-key-free for this signer",
                        fingerprint,
                        key.source.kind()
                    );
                    continue;
                };
                let contact_id = match owner {
                    KeychainKeyOwner::SelfUser { .. } => None,
                    KeychainKeyOwner::Contact { contact_id, .. } => Some(*contact_id),
                };
                ctx.connect_vault_members.push(ConnectVaultMemberPayload {
                    fingerprint,
                    key_id: *key_id,
                    contact_id,
                    path_kind,
                });
            }
        }

        // Approximate timelock from the longest Recovery path's sequence
        // (blocks). Skip SafetyNet (u16::MAX) — it's not a real timelock.
        let longest_recovery_blocks = self
            .paths
            .iter()
            .filter(|p| p.sequence.path_kind() == PathKind::Recovery)
            .map(|p| p.sequence.as_u16() as u32)
            .max();
        ctx.connect_vault_timelock_days = longest_recovery_blocks.map(|blocks| {
            // Bitcoin averages ~144 blocks/day. Round up so the server
            // timelock never expires before the on-chain timelock.
            let days = blocks.div_ceil(144);
            days.max(1) as i32
        });
    }

    fn reopen_key_modal(&mut self, coordinates: Vec<(usize, usize)>) {
        // Every coordinate in the Vec belongs to the same path,
        // by construction of the picker call sites.
        if let Some((path_idx, _)) = coordinates.first() {
            if self.paths.get(*path_idx).is_some() {
                let modal = self.edit_key_modal(coordinates);
                self.modal = Some(Box::new(modal));
            }
        }
    }

    fn edit_key_modal(&self, coordinates: Vec<(usize, usize)>) -> SelectKeySource {
        let keys = self.path_keys(coordinates.iter().map(|c| c.0).collect());
        let actual_path = PathData { coordinates, keys };
        let keys = self.keys();
        SelectKeySource::new_for_chain(
            self.chain,
            actual_path,
            keys,
            self.accounts.clone(),
            self.signer.clone(),
            self.cube_id.clone(),
            self.coincube_client.clone(),
            self.cube_encryption_key.clone(),
        )
        .with_distinct_keys(self.descriptor_template.requires_distinct_keys())
    }
}

impl Step for DefineDescriptor {
    fn vault_stage(&self) -> Option<crate::installer::VaultStage> {
        Some(crate::installer::VaultStage::Keys)
    }
    fn load_context(&mut self, ctx: &Context) {
        self.chain = ctx.bitcoin_config.chain;
        self.network = ctx.bitcoin_config.network;
        #[cfg(feature = "mcp-proposals")]
        if let Some(proposal) = &ctx.mcp_proposal {
            if self.paths.is_empty() {
                let topology = proposal.topology();
                let mut recovery = Path::new_recovery_path()
                    .with_n_keys(usize::from(topology.recovery.quorum.key_count))
                    .with_threshold(usize::from(topology.recovery.quorum.threshold));
                recovery.sequence = PathSequence::Recovery(topology.recovery.relative_delay_blocks);
                self.paths = vec![
                    Path::new_primary_path().with_n_keys(5).with_threshold(3),
                    recovery,
                ];
                self.descriptor_template = DescriptorTemplate::Custom;
                match proposal.creation_keys() {
                    Ok(Some(keys)) => {
                        self.paths[0].keys = keys.primary.iter().cloned().map(Some).collect();
                        self.paths[1].keys = keys.recovery.iter().cloned().map(Some).collect();
                        for key in keys.primary.into_iter().chain(keys.recovery) {
                            self.keys.insert(key.fingerprint, key);
                        }
                        self.check_setup();
                    }
                    Ok(None) => {},
                    Err(_) => self.error = Some("Wallet preparation expired or its public keys are invalid. Prepare a fresh proposal.".into()),
                }
            }
        } else {
            self.load_template(ctx.descriptor_template);
        }
        #[cfg(not(feature = "mcp-proposals"))]
        self.load_template(ctx.descriptor_template);
        self.cube_id = ctx.cube_id.clone();
        self.coincube_client = ctx.coincube_client.clone();
        self.cube_encryption_key = ctx.cube_encryption_key.clone();
    }
    // form value is set as valid each time it is edited.
    // Verification of the values is happening when the user click on Next button.
    fn update(&mut self, hws: &mut HardwareWallets, message: Message) -> Task<Message> {
        self.error = None;
        match message {
            Message::Close => {
                self.modal = None;
            }
            Message::DefineDescriptor(message::DefineDescriptor::ChangeTemplate(template)) => {
                self.descriptor_template = template;
            }
            Message::DefineDescriptor(message::DefineDescriptor::AddRecoveryPath) => {
                self.paths.push(Path::new_recovery_path());
            }
            Message::DefineDescriptor(message::DefineDescriptor::OpenBorderWalletWizard(
                coordinates,
            )) => {
                let modal = border_wallet_wizard::BorderWalletWizard::new(
                    self.network,
                    coordinates,
                    self.signer.clone(),
                    false, // Default: use master-derived grid phrase
                );
                self.modal = Some(Box::new(modal));
            }
            Message::DefineDescriptor(message::DefineDescriptor::KeysEdited(coordinates, key)) => {
                self.apply_selected_key(hws, coordinates, key);
            }
            Message::DefineDescriptor(message::DefineDescriptor::KeysEdit(_, coordinates)) => {
                let modal = self.edit_key_modal(coordinates);
                self.modal = Some(Box::new(modal));
            }
            Message::DefineDescriptor(message::DefineDescriptor::ReopenKeyModal(coordinates)) => {
                self.reopen_key_modal(coordinates);
            }
            Message::DefineDescriptor(message::DefineDescriptor::AliasEdited(fg, alias)) => {
                self.apply_key_alias(hws, fg, alias);
            }
            Message::DefineDescriptor(message::DefineDescriptor::Reset) => {
                hws.aliases.clear();
                self.keys.clear();
                self.paths.clear();
                self.load_template(self.descriptor_template);
                self.modal = None;
            }
            Message::DefineDescriptor(message::DefineDescriptor::Path(i, msg)) => {
                return self.update_path(i, msg);
            }
            Message::EditKeyAlias(msg) => match msg.clone() {
                key::EditKeyAliasMessage::Alias(_)
                | key::EditKeyAliasMessage::Save
                | key::EditKeyAliasMessage::Replace => {
                    if let Some(modal) = &mut self.modal {
                        return modal.update(hws, Message::EditKeyAlias(msg));
                    }
                }
                key::EditKeyAliasMessage::DoReplace { coordinates, .. } => {
                    let modal = self.edit_key_modal(coordinates);
                    self.modal = Some(Box::new(modal));
                }
                key::EditKeyAliasMessage::Close => self.modal = None,
            },
            _ => {
                if let Some(modal) = &mut self.modal {
                    return modal.update(hws, message);
                }
            }
        }
        Task::none()
    }

    fn subscription(&self, hws: &HardwareWallets) -> Subscription<Message> {
        if let Some(modal) = &self.modal {
            modal.subscription(hws)
        } else {
            Subscription::none()
        }
    }

    fn apply(&mut self, ctx: &mut Context) -> bool {
        if ctx.bitcoin_config.chain != self.chain {
            self.error = Some("Descriptor chain or type is unsupported".to_string());
            return false;
        }
        if self
            .paths
            .iter()
            .flat_map(|path| path.keys.iter())
            .flatten()
            .any(|key| !key.source.available_for_creation(self.chain))
        {
            self.error =
                Some("This key source is not available for Bitcoin Blake2b yet".to_string());
            return false;
        }
        // Last check behind the refusal in `apply_selected_key`.
        if self.descriptor_template.requires_distinct_keys() && self.has_repeated_key() {
            self.error = Some(key::ALREADY_USED_IN_VAULT.to_string());
            return false;
        }
        if self.paths.len() < 2 {
            return false;
        }

        // Through the context, so the chain identity moves with the encoding.
        if let Err(e) = ctx.set_bitcoin_network(self.network) {
            self.error = Some(e);
            return false;
        }
        ctx.keys = HashMap::new();
        // Every key below comes with its source, so a key recorded without a
        // Keychain id is known not to be one.
        ctx.keychain_keys_recorded = true;
        // Reset backend-vault payloads — `apply()` runs every time the
        // user re-confirms the descriptor, including after going back
        // and editing, so we can't append incrementally.
        ctx.connect_vault_members = Vec::new();
        ctx.connect_vault_timelock_days = None;
        let mut hw_is_used = false;
        let mut key_derivation_index = HashMap::<Fingerprint, usize>::new();
        let spending_keys = self.collect_path_keys(
            &self.paths[0],
            ctx,
            &mut hw_is_used,
            &mut key_derivation_index,
        );

        let recovery_paths =
            self.collect_recovery_paths(ctx, &mut hw_is_used, &mut key_derivation_index);

        if spending_keys.is_empty() {
            return false;
        }

        self.collect_connect_vault_metadata(ctx);

        let spending_keys = if spending_keys.len() == 1 {
            PathInfo::Single(spending_keys[0].clone())
        } else {
            PathInfo::Multi(self.paths[0].threshold, spending_keys)
        };

        // Generate P2WSH for new Vaults. Restore parses the original descriptor separately.
        let policy = match CoincubePolicy::new_legacy(spending_keys, recovery_paths) {
            Ok(policy) => policy,
            Err(e) => {
                self.error = Some(e.to_string());
                return false;
            }
        };

        let descriptor = CoincubeDescriptor::new(policy);
        if let Err(error) = crate::installer::creation::validate_descriptor(&descriptor) {
            self.error = Some(format!("Can't create this Vault: {error}"));
            return false;
        }
        ctx.descriptor = Some(descriptor);
        ctx.existing_vault_descriptor = None;
        ctx.hw_is_used = hw_is_used;
        true
    }

    fn view<'a>(
        &'a self,
        hws: &'a HardwareWallets,
        progress: (usize, usize),
    ) -> Element<'a, Message> {
        let content = match self.descriptor_template {
            DescriptorTemplate::SimpleInheritance => {
                view::editor::template::inheritance::inheritance_template(
                    progress,
                    &self.paths[0],
                    &self.paths[1],
                    self.valid(),
                )
            }
            DescriptorTemplate::MultisigSecurity => {
                view::editor::template::multisig_security_wallet::multisig_security_template(
                    progress,
                    &self.paths[0],
                    &self.paths[1],
                    self.valid(),
                )
            }
            // Bespoke mirroring editor: primary keys are reused in the 2-of-6
            // inheritance path (paths[1]), plus a single backup (paths[2]).
            DescriptorTemplate::ExpandingMultisigInheritanceRecovery => {
                view::editor::template::multisig_security_wallet::expanding_multisig_inheritance_template(
                    progress,
                    &self.paths[0],
                    &self.paths[1],
                    &self.paths[2],
                    self.valid(),
                )
            }
            DescriptorTemplate::TwoOfThreeInheritance => {
                view::editor::template::inheritance::two_of_three_inheritance_template(
                    progress,
                    &self.paths[0],
                    &self.paths[1],
                    self.valid(),
                )
            }
            DescriptorTemplate::TwoOfThreeTwoHeirInheritance => {
                view::editor::template::inheritance::two_of_three_two_heir_inheritance_template(
                    progress,
                    &self.paths[0],
                    &self.paths[1],
                    self.valid(),
                )
            }
            DescriptorTemplate::MultisigInheritanceRecovery => {
                view::editor::template::multisig_security_wallet::multisig_inheritance_recovery_template(
                    progress,
                    &self.paths[0],
                    &self.paths[1],
                    &self.paths[2],
                    self.valid(),
                )
            }
            DescriptorTemplate::Custom => {
                view::editor::template::custom::custom_template(
                    progress,
                    &self.paths[0],
                    &mut self.paths[1..]
                        .iter()
                        .enumerate()
                        .filter(|(_, p)| p.kind() == PathKind::Recovery),
                    self.paths[1..]
                        .iter()
                        .enumerate()
                        .find(|(_, p)| p.kind() == PathKind::SafetyNet),
                    self.paths[1..].len(),
                    self.valid(),
                )
            }
        };
        if let Some(modal) = &self.modal {
            // The step sits in the Create Vault frame's scrolled column, whose
            // bounds are smaller than the Border Wallet sheet: lay the modal
            // out against the window so its footer is never clipped.
            Modal::new(content, modal.view(hws))
                .cover_window()
                .on_blur(if modal.processing() {
                    None
                } else {
                    Some(Message::Close)
                })
                .into()
        } else {
            content
        }
    }
}

impl From<DefineDescriptor> for Box<dyn Step> {
    fn from(s: DefineDescriptor) -> Box<dyn Step> {
        Box::new(s)
    }
}

pub struct EditSequenceModal {
    path_index: usize,
    sequence: form::Value<String>,
}

impl EditSequenceModal {
    pub fn new(path_index: usize, path_sequence: PathSequence) -> Self {
        Self {
            path_index,
            sequence: form::Value {
                value: path_sequence.as_u16().to_string(),
                warning: None,
                valid: true,
            },
        }
    }
}

impl DescriptorEditModal for EditSequenceModal {
    fn processing(&self) -> bool {
        false
    }

    fn update(&mut self, _hws: &mut HardwareWallets, message: Message) -> Task<Message> {
        if let Message::DefineDescriptor(message::DefineDescriptor::ThresholdSequenceModal(msg)) =
            message
        {
            match msg {
                message::ThresholdSequenceModal::SequenceEdited(seq) => {
                    if let Ok(s) = u16::from_str(&seq) {
                        self.sequence.valid = s != 0
                    } else {
                        self.sequence.valid = false;
                    }
                    self.sequence.value = seq;
                }
                message::ThresholdSequenceModal::Confirm if self.sequence.valid => {
                    if let Ok(sequence) = u16::from_str(&self.sequence.value) {
                        let path_index = self.path_index;
                        return Task::perform(
                            async move { (path_index, sequence) },
                            |(path_index, sequence)| {
                                message::DefineDescriptor::Path(
                                    path_index,
                                    message::DefinePath::SequenceEdited(sequence),
                                )
                            },
                        )
                        .map(Message::DefineDescriptor);
                    }
                }
                _ => {}
            }
        }
        Task::none()
    }

    fn view(&self, _hws: &HardwareWallets) -> Element<Message> {
        view::editor::edit_sequence_modal(&self.sequence)
    }
}

pub struct EditThresholdModal {
    threshold: (usize, usize),
    path_index: usize,
}

impl EditThresholdModal {
    pub fn new(path_index: usize, threshold: (usize, usize)) -> Self {
        Self {
            threshold,
            path_index,
        }
    }
}

impl DescriptorEditModal for EditThresholdModal {
    fn processing(&self) -> bool {
        false
    }

    fn update(&mut self, _hws: &mut HardwareWallets, message: Message) -> Task<Message> {
        if let Message::DefineDescriptor(message::DefineDescriptor::ThresholdSequenceModal(msg)) =
            message
        {
            match msg {
                message::ThresholdSequenceModal::ThresholdEdited(threshold) => {
                    if threshold <= self.threshold.1 {
                        self.threshold.0 = threshold;
                    }
                }
                message::ThresholdSequenceModal::Confirm => {
                    let path_index = self.path_index;
                    let threshold = self.threshold.0;
                    return Task::perform(
                        async move { (path_index, threshold) },
                        |(path_index, threshold)| {
                            message::DefineDescriptor::Path(
                                path_index,
                                message::DefinePath::ThresholdEdited(threshold),
                            )
                        },
                    )
                    .map(Message::DefineDescriptor);
                }
                _ => {}
            }
        }
        Task::none()
    }

    fn view(&self, _hws: &HardwareWallets) -> Element<Message> {
        view::editor::edit_threshold_modal(self.threshold)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced::futures::StreamExt;
    use iced_runtime::{task::into_stream, Action};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use crate::installer::step::descriptor::editor::key::{SelectKeySource, SelectedKey};
    use crate::{dir::CoincubeDirectory, installer::descriptor::KeySource};

    /// The Border Wallet pattern sheet, opened from the real editor and drawn
    /// inside the Create Vault frame, keeps all 16 grid columns and its
    /// Continue inside the minimum window once the pattern is complete. The
    /// editor's modal must cover the window: against the step's own bounds
    /// the sheet is squeezed and the last columns collapse to nothing.
    #[test]
    fn border_wallet_pattern_sheet_fits_the_create_vault_frame() {
        use border_wallet_wizard::BorderWalletWizardMessage as Bw;
        use iced::advanced::widget::{operation, operation::focusable, Id, Operation};
        use iced::{Rectangle, Size};
        use iced_runtime::user_interface::{Cache, UserInterface};

        #[derive(Default)]
        struct Probe {
            next: Option<Rectangle>,
            column_16: Vec<Rectangle>,
        }
        impl Operation for Probe {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
            fn text(&mut self, _: Option<&Id>, bounds: Rectangle, value: &str) {
                if value == "16" {
                    self.column_16.push(bounds);
                }
            }
            fn focusable(
                &mut self,
                id: Option<&Id>,
                bounds: Rectangle,
                _: &mut dyn focusable::Focusable,
            ) {
                if id == Some(&Id::new("border-wallet.pattern.next")) {
                    self.next = Some(bounds);
                }
            }
        }

        let network = coincube_core::miniscript::bitcoin::Network::Regtest;
        let dir = CoincubeDirectory::new(PathBuf::new());
        let signer = Arc::new(Mutex::new(Signer::generate(network).unwrap()));
        let mut step = DefineDescriptor::new(network, signer);
        step.load_template(DescriptorTemplate::SimpleInheritance);
        let mut hws = HardwareWallets::new(dir, network);
        let mut send = |step: &mut DefineDescriptor, message: Message| {
            let _ = step.update(&mut hws, message);
        };
        send(
            &mut step,
            Message::DefineDescriptor(message::DefineDescriptor::OpenBorderWalletWizard(vec![(
                0, 0,
            )])),
        );
        send(&mut step, Message::BorderWalletWizard(Bw::Next));
        // A public BIP39 test vector, never a user's recovery phrase.
        let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        for (index, word) in words.split(' ').enumerate() {
            send(
                &mut step,
                Message::BorderWalletWizard(Bw::PhraseWordEdited(index, word.to_string())),
            );
        }
        send(&mut step, Message::BorderWalletWizard(Bw::Next));
        for col in 0..coincube_core::border_wallet::PATTERN_LENGTH as u8 {
            send(
                &mut step,
                Message::BorderWalletWizard(Bw::ToggleCellSelection(0, col)),
            );
        }

        for bytes in coincube_ui::font::load() {
            iced::advanced::graphics::text::font_system()
                .write()
                .unwrap()
                .load_font(bytes);
        }
        let mut renderer = iced::futures::executor::block_on(
            <iced::Renderer as iced::advanced::renderer::Headless>::new(
                coincube_ui::font::REGULAR,
                iced::Pixels(14.0),
                Some("tiny-skia"),
            ),
        )
        .unwrap();
        let window = Size::new(1024.0, 768.0);
        let _framed =
            crate::installer::view::FramedGuard::enter(crate::installer::CREATE_VAULT_TITLE);
        // As the Create Vault frame draws a step: inside its scrolled column.
        let element: Element<'_, Message> = iced::widget::scrollable(
            coincube_ui::widget::Container::new(step.view(&hws, (0, 0))).padding([40, 24]),
        )
        .into();
        let mut ui = UserInterface::build(element, window, Cache::new(), &mut renderer);
        let mut probe = Probe::default();
        ui.operate(&renderer, &mut operation::black_box(&mut probe));
        let next = probe.next.expect("the pattern step's Continue is enabled");
        assert!(
            next.x >= 0.0
                && next.y >= 0.0
                && next.x + next.width <= window.width
                && next.y + next.height <= window.height,
            "Continue at {:?} is outside the {:?} window",
            next,
            window
        );
        // "16" is both the last column's header (46 px) and row 16's label.
        assert!(
            probe.column_16.iter().any(|bounds| bounds.width == 46.0),
            "column 16 is squeezed: {:?}",
            probe.column_16
        );
    }

    #[test]
    fn fork_descriptor_opens_border_wallet_wizard() {
        for chain in [
            crate::chain::ChainId::BitcoinBlake2b,
            crate::chain::ChainId::BitcoinBlake2bTestnet4,
        ] {
            let dir = CoincubeDirectory::new(PathBuf::new());
            let signer = Arc::new(Mutex::new(
                Signer::generate(chain.bitcoin_network()).unwrap(),
            ));
            let ctx = Context::new_for_chain(chain, dir.clone(), None, None);
            let mut step = DefineDescriptor::new(chain.bitcoin_network(), signer);
            step.load_context(&ctx);
            let mut hws = HardwareWallets::new(dir, chain.bitcoin_network());
            let task = step.update(
                &mut hws,
                Message::DefineDescriptor(message::DefineDescriptor::OpenBorderWalletWizard(vec![
                    (0, 0),
                ])),
            );
            // HW-1 Amendment A: the Border Wallet wizard opens on Bitcoin
            // Blake2b as it does on Bitcoin.
            assert!(into_stream(task).is_none());
            assert!(step.error.is_none());
            assert!(step.modal.is_some());
        }
    }

    const TWO_HEIR: DescriptorTemplate = DescriptorTemplate::TwoOfThreeTwoHeirInheritance;

    /// A freshly generated, synthetic test key.
    fn synthetic_key(source: KeySource, name: &str) -> Key {
        use coincube_core::miniscript::bitcoin::bip32::DerivationPath;
        let signer = Signer::generate(Network::Signet).unwrap();
        let path = DerivationPath::from_str("m/48'/1'/0'/2'").unwrap();
        Key {
            source,
            name: name.to_string(),
            fingerprint: signer.fingerprint(),
            key: DescriptorPublicKey::from_str(&format!(
                "[{}/48'/1'/0'/2']{}",
                signer.fingerprint(),
                signer.get_extended_pubkey(&path)
            ))
            .unwrap(),
            account: None,
        }
    }

    fn signet_context(template: DescriptorTemplate) -> Context {
        let mut ctx = Context::new(
            Network::Signet,
            CoincubeDirectory::new(PathBuf::new()),
            None,
            None,
        );
        ctx.descriptor_template = template;
        ctx
    }

    async fn editor_with(ctx: &Context) -> Sandbox<DefineDescriptor> {
        let sandbox = Sandbox::new(DefineDescriptor::new(
            Network::Signet,
            Arc::new(Mutex::new(Signer::generate(Network::Signet).unwrap())),
        ));
        sandbox.load(ctx).await;
        sandbox
    }

    /// Places `key` the way the key picker and the Border Wallet wizard do.
    async fn place(sandbox: &Sandbox<DefineDescriptor>, slot: (usize, usize), key: &Key) {
        sandbox
            .update(Message::DefineDescriptor(
                message::DefineDescriptor::KeysEdited(
                    vec![slot],
                    SelectedKey::New(Box::new(key.clone())),
                ),
            ))
            .await;
    }

    async fn open_picker(
        sandbox: &Sandbox<DefineDescriptor>,
        kind: PathKind,
        slot: (usize, usize),
    ) {
        sandbox
            .update(Message::DefineDescriptor(
                message::DefineDescriptor::KeysEdit(kind, vec![slot]),
            ))
            .await;
        sandbox.check(|step| assert!(step.modal.is_some()));
    }

    /// Fills the six slots, primary keys first, and returns their keys.
    async fn place_six_keys(sandbox: &Sandbox<DefineDescriptor>) -> Vec<Key> {
        let mut keys = Vec::new();
        for slot in [(0, 0), (0, 1), (0, 2), (1, 0), (1, 1), (1, 2)] {
            let key = synthetic_key(KeySource::Manual, &format!("Key {}-{}", slot.0, slot.1));
            place(sandbox, slot, &key).await;
            keys.push(key);
        }
        keys
    }

    #[tokio::test]
    async fn two_of_three_two_heir_inheritance_sets_both_paths() {
        let sandbox = editor_with(&signet_context(TWO_HEIR)).await;
        sandbox.check(|step| {
            assert_eq!(step.paths.len(), 2);
            let primary = &step.paths[0];
            assert_eq!(primary.sequence, PathSequence::Primary);
            assert_eq!((primary.threshold, primary.keys.len()), (2, 3));
            let inheritance = &step.paths[1];
            assert_eq!(inheritance.sequence, PathSequence::Recovery(52_596));
            assert_eq!((inheritance.threshold, inheritance.keys.len()), (2, 3));
            assert!(!step.valid(), "no key is chosen yet");
        });
        // The delay stays editable, like the other templates'.
        sandbox
            .update(Message::DefineDescriptor(message::DefineDescriptor::Path(
                1,
                message::DefinePath::SequenceEdited(26_298),
            )))
            .await;
        sandbox.check(|step| {
            assert_eq!(step.paths[1].sequence, PathSequence::Recovery(26_298));
        });
    }

    #[tokio::test]
    async fn two_of_three_two_heir_inheritance_refuses_a_reused_key() {
        let border = KeySource::BorderWallet {
            grid_seed_source: crate::app::settings::GridSeedSource::Independent,
        };
        let refused = Some("Already used in this Vault".to_string());
        for source in every_key_source() {
            let sandbox = editor_with(&signet_context(TWO_HEIR)).await;
            let reused = synthetic_key(source.clone(), "Reused");
            place(&sandbox, (0, 0), &reused).await;

            // The picker disables the row of a key used on the other path.
            sandbox.check(|step| {
                assert_eq!(
                    step.edit_key_modal(vec![(1, 0)])
                        .key_unavailable_reason(reused.fingerprint, &source),
                    refused,
                    "{source:?}"
                );
            });

            // Choosing it anyway places nothing.
            open_picker(&sandbox, PathKind::Recovery, (1, 0)).await;
            sandbox
                .update(SelectKeySource::route(
                    key::SelectKeySourceMessage::SelectKey(reused.fingerprint),
                ))
                .await;
            sandbox.check(|step| assert!(step.paths[1].keys[0].is_none(), "{:?}", source));

            // Neither does a selection that never went through its rows, in
            // either order of the paths.
            sandbox
                .update(Message::DefineDescriptor(
                    message::DefineDescriptor::KeysEdited(
                        vec![(1, 0)],
                        SelectedKey::Existing(reused.fingerprint),
                    ),
                ))
                .await;
            sandbox.check(|step| assert!(step.paths[1].keys[0].is_none(), "{:?}", source));
            let heir = synthetic_key(source.clone(), "Heir");
            place(&sandbox, (1, 0), &heir).await;
            place(&sandbox, (0, 1), &heir).await;
            sandbox.check(|step| assert!(step.paths[0].keys[1].is_none(), "{:?}", source));
        }

        // The Border Wallet wizard and a pasted xpub hand over a new key: the
        // same one again is refused under another name, source or origin
        // fingerprint. The refusal returns to the picker and changes nothing.
        let sandbox = editor_with(&signet_context(TWO_HEIR)).await;
        let first = synthetic_key(KeySource::Manual, "First");
        place(&sandbox, (0, 0), &first).await;
        let mut renamed = first.clone();
        renamed.name = "Border Wallet".to_string();
        renamed.source = border;
        let mut other_origin = renamed.clone();
        other_origin.fingerprint = Fingerprint::from_str("8a550171").unwrap();
        other_origin.key = DescriptorPublicKey::from_str(
            &first
                .key
                .to_string()
                .replace(&first.fingerprint.to_string(), "8a550171"),
        )
        .unwrap();
        // Everything in the xpub but the public key and chain code can be
        // rewritten without changing the keys derived from it.
        let mut other_metadata = other_origin.clone();
        let DescriptorPublicKey::XPub(xpub) = &mut other_metadata.key else {
            panic!("an xpub");
        };
        xpub.xkey.parent_fingerprint = Fingerprint::from_str("0badc0de").unwrap();
        xpub.xkey.depth += 1;
        xpub.xkey.child_number = ChildNumber::from_normal_idx(7).unwrap();
        // As pasted: the rewritten xpub still parses.
        other_metadata.key =
            DescriptorPublicKey::from_str(&other_metadata.key.to_string()).unwrap();
        for again in [renamed, other_origin, other_metadata.clone()] {
            for slot in [(1, 0), (0, 1)] {
                place(&sandbox, slot, &again).await;
                sandbox.check(|step| {
                    assert!(step.paths[slot.0].keys[slot.1].is_none(), "{:?}", slot);
                    assert_eq!(step.keys.len(), 1);
                    assert_eq!(step.keys[&first.fingerprint], first);
                    assert!(step.modal.is_some(), "the picker says why");
                });
            }
        }

        // The key already in a slot may be set there again.
        place(&sandbox, (0, 0), &first).await;
        sandbox.check(|step| {
            assert_eq!(step.paths[0].keys[0].as_ref(), Some(&first));
            assert!(step.modal.is_none());
        });

        // Six distinct keys apply; a repeat that got into the editor's state
        // some other way does not.
        let mut ctx = signet_context(TWO_HEIR);
        let sandbox = editor_with(&ctx).await;
        let keys = place_six_keys(&sandbox).await;
        sandbox.check(|step| {
            assert!(step.valid());
            assert!(step.apply(&mut ctx), "{:?}", step.error);
            step.paths[1].keys[2] = Some(keys[0].clone());
            ctx.descriptor = None;
            assert!(!step.apply(&mut ctx));
            assert_eq!(step.error, refused);
            assert!(ctx.descriptor.is_none());

            // Nor does the same signing key under rewritten xpub metadata.
            step.paths[0].keys[0] = Some(first.clone());
            step.paths[1].keys[2] = Some(other_metadata.clone());
            for key in [&first, &other_metadata] {
                step.keys.insert(key.fingerprint, key.clone());
            }
            assert!(!step.apply(&mut ctx));
            assert_eq!(step.error, refused);
            assert!(ctx.descriptor.is_none());
        });
    }

    /// Only the 2-of-3 with 2-of-3 inheritance template refuses every reuse:
    /// the others still take a hardware, xpub or Border Wallet key twice.
    #[tokio::test]
    async fn other_templates_still_take_a_key_on_two_paths() {
        for template in [
            DescriptorTemplate::SimpleInheritance,
            DescriptorTemplate::Custom,
            DescriptorTemplate::MultisigSecurity,
            DescriptorTemplate::TwoOfThreeInheritance,
            DescriptorTemplate::MultisigInheritanceRecovery,
            DescriptorTemplate::ExpandingMultisigInheritanceRecovery,
        ] {
            let sandbox = editor_with(&signet_context(template)).await;
            let key = synthetic_key(KeySource::Manual, "Shared");
            place(&sandbox, (0, 0), &key).await;
            sandbox.check(|step| {
                assert_eq!(
                    step.edit_key_modal(vec![(1, 0)])
                        .key_unavailable_reason(key.fingerprint, &key.source),
                    None,
                    "{template:?}"
                );
            });
            sandbox
                .update(Message::DefineDescriptor(
                    message::DefineDescriptor::KeysEdited(
                        vec![(1, 0)],
                        SelectedKey::Existing(key.fingerprint),
                    ),
                ))
                .await;
            sandbox.check(|step| {
                assert_eq!(step.paths[1].keys[0].as_ref(), Some(&key), "{template:?}");
            });
        }
    }

    #[tokio::test]
    async fn two_of_three_two_heir_inheritance_takes_mobile_keys() {
        use crate::installer::descriptor::KeychainKeyOwner;
        use crate::services::coincube::CubeKeyRaw;
        let mut ctx = signet_context(TWO_HEIR);
        let sandbox = editor_with(&ctx).await;
        for j in 0..3 {
            let key = synthetic_key(KeySource::Manual, &format!("Primary {j}"));
            place(&sandbox, (0, j), &key).await;
        }

        // Three invited keyholders, each with the Mobile key they shared.
        let mut members = Vec::new();
        for j in 0..3u64 {
            let (key_id, owner_id, contact_id) = (70 + j, 80 + j, 90 + j);
            let shared = synthetic_key(KeySource::Manual, "");
            let DescriptorPublicKey::XPub(xpub) = &shared.key else {
                panic!("an xpub");
            };
            open_picker(&sandbox, PathKind::Recovery, (1, j as usize)).await;
            sandbox
                .update(SelectKeySource::route(
                    key::SelectKeySourceMessage::SelectKeychainKey(key::ResolvedCubeKey {
                        raw: CubeKeyRaw {
                            xpub_envelope: None,
                            id: key_id,
                            name: format!("Heir {j}"),
                            xpub: xpub.xkey.to_string(),
                            fingerprint: shared.fingerprint.to_string(),
                            derivation_path: "m/48'/1'/0'/2'".to_string(),
                            network: "signet".to_string(),
                            status: "active".to_string(),
                            primary_owner_id: owner_id,
                            keychain_id: Some(1),
                            curve: "secp256k1".to_string(),
                            taproot: true,
                            cube_id: 1,
                            created_at: "2026-07-20T00:00:00Z".to_string(),
                            updated_at: "2026-07-20T00:00:00Z".to_string(),
                            owner_user_id: owner_id,
                            owner_email: format!("heir{j}@example.com"),
                            is_own_key: false,
                            used_by_vault: false,
                            recovery_role: String::new(),
                            btcb2_signing: None,
                        },
                        owner: KeychainKeyOwner::Contact {
                            primary_owner_id: owner_id,
                            contact_id,
                            contact_email: format!("heir{j}@example.com"),
                            contact_display_name: None,
                        },
                    }),
                ))
                .await;
            sandbox
                .update(SelectKeySource::route(key::SelectKeySourceMessage::Next))
                .await;
            sandbox.check(|step| assert!(step.modal.is_none(), "heir {} is placed", j));
            members.push((
                shared.fingerprint,
                key_id,
                Some(contact_id),
                PathKind::Recovery,
            ));
        }

        sandbox.check(|step| {
            assert!(step.valid());
            assert!(step.apply(&mut ctx), "{:?}", step.error);
            assert_eq!(
                ctx.connect_vault_members
                    .iter()
                    .map(|m| (m.fingerprint, m.key_id, m.contact_id, m.path_kind))
                    .collect::<Vec<_>>(),
                members
            );
        });
    }

    #[tokio::test]
    async fn two_of_three_two_heir_inheritance_builds_a_p2wsh_descriptor() {
        let mut ctx = signet_context(TWO_HEIR);
        let sandbox = editor_with(&ctx).await;
        let keys = place_six_keys(&sandbox).await;
        sandbox.check(|step| assert!(step.apply(&mut ctx), "{:?}", step.error));

        let descriptor = ctx.descriptor.as_ref().expect("a descriptor");
        assert!(descriptor.to_string().starts_with("wsh("), "{}", descriptor);
        let fingerprints = |keys: &[Key]| {
            keys.iter()
                .map(|key| key.fingerprint)
                .collect::<HashSet<_>>()
        };
        let signers = |path: &PathInfo| {
            let (threshold, origins) = path.thresh_origins();
            (threshold, origins.into_keys().collect::<HashSet<_>>())
        };
        let policy = descriptor.policy();
        assert_eq!(
            signers(policy.primary_path()),
            (2, fingerprints(&keys[..3]))
        );
        let recovery = policy.recovery_paths();
        assert_eq!(recovery.keys().copied().collect::<Vec<_>>(), vec![52_596]);
        assert_eq!(signers(&recovery[&52_596]), (2, fingerprints(&keys[3..])));
    }

    /// Every key source the creation gate knows, one of each.
    fn every_key_source() -> Vec<KeySource> {
        use crate::app::settings::GridSeedSource;
        vec![
            KeySource::MasterSigner,
            KeySource::Manual,
            KeySource::Device(async_hwi::DeviceKind::Ledger, None),
            KeySource::Device(async_hwi::DeviceKind::Specter, None),
            KeySource::KeychainKey {
                owner: crate::installer::descriptor::KeychainKeyOwner::SelfUser {
                    primary_owner_id: 1,
                },
                key_id: 1,
                name: "phone".to_string(),
                btcb2_signing: Some(crate::services::coincube::Btcb2Signing::CanSign),
            },
            KeySource::BorderWallet {
                grid_seed_source: GridSeedSource::Independent,
            },
        ]
    }

    /// HW-1 and its Amendment A (Robert, 2026-10-06) opened hardware devices
    /// and Border Wallet keys on both Bitcoin Blake2b chains; Keychain keys
    /// attached to the Cube follow when their phone can sign (see
    /// `creation_gate_admits_a_mobile_key_on_bitcoin_blake2b_only_when_it_can_sign`).
    /// Every source is available on every chain.
    #[test]
    fn creation_gate_on_bitcoin_blake2b_allows_every_key_source() {
        use crate::chain::ChainId;
        for chain in [
            ChainId::BitcoinBlake2b,
            ChainId::BitcoinBlake2bTestnet4,
            ChainId::Bitcoin,
            ChainId::Testnet,
            ChainId::Testnet4,
            ChainId::Signet,
            ChainId::Regtest,
        ] {
            for source in every_key_source() {
                assert!(
                    source.available_for_creation(chain),
                    "{:?} {:?}",
                    chain,
                    source
                );
            }
        }
    }

    /// HW-1: a Bitcoin Blake2b descriptor with a hardware device key on its
    /// primary path applies, and records that a device is used so the
    /// registration step runs. The same descriptor with a Keychain key or a
    /// Border Wallet key in the device's place applies too.
    #[test]
    fn fork_descriptor_applies_with_device_keychain_and_border_wallet_keys() {
        use coincube_core::miniscript::bitcoin::bip32::DerivationPath;
        for chain in [
            crate::chain::ChainId::BitcoinBlake2b,
            crate::chain::ChainId::BitcoinBlake2bTestnet4,
        ] {
            let network = chain.bitcoin_network();
            let coin = if network == Network::Bitcoin { 0 } else { 1 };
            let key_from = |signer: &Signer, source: KeySource, name: &str| {
                let path = DerivationPath::from_str(&format!("m/48'/{coin}'/0'/2'")).unwrap();
                Key {
                    source,
                    name: name.to_string(),
                    fingerprint: signer.fingerprint(),
                    key: DescriptorPublicKey::from_str(&format!(
                        "[{}/48'/{coin}'/0'/2']{}",
                        signer.fingerprint(),
                        signer.get_extended_pubkey(&path)
                    ))
                    .unwrap(),
                    account: None,
                }
            };
            let device_signer = Signer::generate(network).unwrap();
            let backup_signer = Signer::generate(network).unwrap();
            let device = key_from(
                &device_signer,
                KeySource::Device(async_hwi::DeviceKind::Ledger, None),
                "Ledger",
            );
            let backup = key_from(&backup_signer, KeySource::Manual, "Backup");

            let dir = CoincubeDirectory::new(PathBuf::new());
            let mut ctx = Context::new_for_chain(chain, dir, None, None);
            let mut step = DefineDescriptor::new(
                network,
                Arc::new(Mutex::new(Signer::generate(network).unwrap())),
            );
            step.load_context(&ctx);
            step.keys.insert(device.fingerprint, device.clone());
            step.keys.insert(backup.fingerprint, backup.clone());
            step.paths[0].keys = vec![Some(device.clone())];
            step.paths[0].threshold = 1;
            step.paths[1].keys = vec![Some(backup.clone())];
            step.paths[1].threshold = 1;
            assert!(step.apply(&mut ctx), "{chain:?}: {:?}", step.error);
            assert!(step.error.is_none());
            assert!(ctx.descriptor.is_some());
            assert!(
                ctx.hw_is_used,
                "{:?}: the registration step must run",
                chain
            );
            assert_eq!(ctx.bitcoin_config.chain, chain);

            // A Keychain key attached to the Cube in the device's place
            // applies too, and becomes a Connect Vault member so Keychain
            // can find the Vault it signs for.
            let mut ctx =
                Context::new_for_chain(chain, CoincubeDirectory::new(PathBuf::new()), None, None);
            let mut phone = device.clone();
            phone.source = KeySource::KeychainKey {
                owner: crate::installer::descriptor::KeychainKeyOwner::SelfUser {
                    primary_owner_id: 1,
                },
                key_id: 1,
                name: "phone".to_string(),
                btcb2_signing: Some(crate::services::coincube::Btcb2Signing::CanSign),
            };
            step.keys.insert(phone.fingerprint, phone.clone());
            step.paths[0].keys = vec![Some(phone)];
            assert!(step.apply(&mut ctx), "{chain:?}: {:?}", step.error);
            assert!(ctx.descriptor.is_some());
            assert_eq!(ctx.bitcoin_config.chain, chain);
            assert_eq!(
                ctx.keys[&device_signer.fingerprint()].keychain_key_id,
                Some(1)
            );
            assert_eq!(
                ctx.connect_vault_members
                    .iter()
                    .map(|member| (member.fingerprint, member.key_id, member.contact_id))
                    .collect::<Vec<_>>(),
                vec![(device_signer.fingerprint(), 1, None)]
            );
            assert!(!ctx.hw_is_used);

            // Master decision 12: a Mobile key whose phone Connect did not
            // resolve as `can_sign` is refused at apply too, whatever got it
            // into the editor's state.
            use crate::services::coincube::Btcb2Signing;
            for refused in [
                Some(Btcb2Signing::CannotSign),
                Some(Btcb2Signing::Unavailable),
                Some(Btcb2Signing::Unknown),
                Some(Btcb2Signing::Unrecognised("future".to_string())),
                None,
            ] {
                let mut ctx = Context::new_for_chain(
                    chain,
                    CoincubeDirectory::new(PathBuf::new()),
                    None,
                    None,
                );
                let mut phone = device.clone();
                phone.source = KeySource::KeychainKey {
                    owner: crate::installer::descriptor::KeychainKeyOwner::SelfUser {
                        primary_owner_id: 1,
                    },
                    key_id: 1,
                    name: "phone".to_string(),
                    btcb2_signing: refused.clone(),
                };
                step.error = None;
                step.keys.insert(phone.fingerprint, phone.clone());
                step.paths[0].keys = vec![Some(phone)];
                assert!(!step.apply(&mut ctx), "{:?} {:?}", chain, refused);
                assert_eq!(
                    step.error.as_deref(),
                    Some("This key source is not available for Bitcoin Blake2b yet"),
                    "{chain:?} {refused:?}"
                );
                assert!(ctx.descriptor.is_none(), "{:?} {:?}", chain, refused);
                assert!(ctx.connect_vault_members.is_empty());
            }
            step.error = None;

            // Amendment A: a Border Wallet key in the device's place applies.
            let mut ctx =
                Context::new_for_chain(chain, CoincubeDirectory::new(PathBuf::new()), None, None);
            let mut border = device.clone();
            border.source = KeySource::BorderWallet {
                grid_seed_source: crate::app::settings::GridSeedSource::Independent,
            };
            step.keys.insert(border.fingerprint, border.clone());
            step.paths[0].keys = vec![Some(border)];
            assert!(step.apply(&mut ctx), "{chain:?}: {:?}", step.error);
            assert!(ctx.descriptor.is_some());
            assert!(ctx.keys[&device_signer.fingerprint()].is_border_wallet);
            assert!(!ctx.hw_is_used);
        }
    }

    /// A Vault built in the editor records which of its keys came from the
    /// Keychain, on every path, and marks that record complete.
    #[test]
    fn apply_records_keychain_provenance_per_key() {
        use coincube_core::miniscript::bitcoin::bip32::DerivationPath;
        let network = Network::Signet;
        let key_from = |signer: &Signer, source: KeySource, name: &str| {
            let path = DerivationPath::from_str("m/48'/1'/0'/2'").unwrap();
            let xpub = signer.get_extended_pubkey(&path);
            Key {
                source,
                name: name.to_string(),
                fingerprint: signer.fingerprint(),
                key: DescriptorPublicKey::from_str(&format!(
                    "[{}/48'/1'/0'/2']{}",
                    signer.fingerprint(),
                    xpub
                ))
                .unwrap(),
                account: None,
            }
        };
        let phone = Signer::generate(network).unwrap();
        let backup = Signer::generate(network).unwrap();
        let phone_key = key_from(
            &phone,
            KeySource::KeychainKey {
                owner: crate::installer::descriptor::KeychainKeyOwner::SelfUser {
                    primary_owner_id: 1,
                },
                key_id: 42,
                name: "My iPhone".to_string(),
                btcb2_signing: None,
            },
            "My iPhone",
        );
        let backup_key = key_from(&backup, KeySource::Manual, "Backup");

        let dir = CoincubeDirectory::new(PathBuf::new());
        let mut ctx = Context::new(network, dir, None, None);
        let mut step = DefineDescriptor::new(
            network,
            Arc::new(Mutex::new(Signer::generate(network).unwrap())),
        );
        step.load_context(&ctx);
        step.keys.insert(phone_key.fingerprint, phone_key.clone());
        step.keys.insert(backup_key.fingerprint, backup_key.clone());
        step.paths[0].keys = vec![Some(phone_key.clone())];
        step.paths[0].threshold = 1;
        step.paths[1].keys = vec![Some(backup_key.clone())];
        step.paths[1].threshold = 1;
        assert!(step.apply(&mut ctx), "{:?}", step.error);

        assert!(ctx.keychain_keys_recorded);
        assert_eq!(ctx.keys[&phone.fingerprint()].keychain_key_id, Some(42));
        assert_eq!(ctx.keys[&backup.fingerprint()].keychain_key_id, None);
    }

    pub struct Sandbox<S: Step> {
        step: Arc<Mutex<S>>,
    }

    impl<S: Step + 'static> Sandbox<S> {
        pub fn new(step: S) -> Self {
            Self {
                step: Arc::new(Mutex::new(step)),
            }
        }

        pub fn check<F: FnOnce(&mut S)>(&self, check: F) {
            let mut step = self.step.lock().unwrap();
            check(&mut step)
        }

        pub async fn update(&self, message: Message) {
            let mut hws = HardwareWallets::new(
                CoincubeDirectory::new(PathBuf::from_str("/").unwrap()),
                Network::Bitcoin,
            );
            let cmd = self.step.lock().unwrap().update(&mut hws, message);
            if let Some(mut stream) = into_stream(cmd) {
                while let Some(action) = stream.next().await {
                    if let Action::Output(msg) = action {
                        let _cmd = self.step.lock().unwrap().update(&mut hws, msg);
                    }
                }
            }
        }
        pub async fn load(&self, ctx: &Context) {
            self.step.lock().unwrap().load_context(ctx);
        }
    }

    #[tokio::test]
    async fn test_define_descriptor_use_masterkey() {
        let mut ctx = Context::new(
            Network::Signet,
            CoincubeDirectory::new(PathBuf::from_str("/").unwrap()),
            None,
            None,
        );
        let sandbox: Sandbox<DefineDescriptor> = Sandbox::new(DefineDescriptor::new(
            Network::Signet,
            Arc::new(Mutex::new(Signer::generate(Network::Signet).unwrap())),
        ));
        sandbox.load(&ctx).await;

        // Edit primary key
        sandbox
            .update(Message::DefineDescriptor(message::DefineDescriptor::Path(
                0,
                message::DefinePath::Key(0, message::DefineKey::Edit),
            )))
            .await;
        sandbox.check(|step| assert!(step.modal.is_some()));
        sandbox
            .update(SelectKeySource::route(
                key::SelectKeySourceMessage::SelectGenerateMasterKey,
            ))
            .await;
        sandbox
            .update(SelectKeySource::route(key::SelectKeySourceMessage::Alias(
                "master_signer_key".to_string(),
            )))
            .await;
        sandbox
            .update(SelectKeySource::route(key::SelectKeySourceMessage::Next))
            .await;
        sandbox.check(|step| assert!(step.modal.is_none()));

        // Edit sequence
        sandbox
            .update(Message::DefineDescriptor(message::DefineDescriptor::Path(
                1,
                message::DefinePath::SequenceEdited(1000),
            )))
            .await;

        // Edit recovery key
        sandbox
            .update(Message::DefineDescriptor(message::DefineDescriptor::Path(
                1,
                message::DefinePath::Key(0, message::DefineKey::Edit),
            )))
            .await;
        sandbox.check(|step| assert!(step.modal.is_some()));
        sandbox
            .update(SelectKeySource::route(
                key::SelectKeySourceMessage::SelectEnterXpub,
            ))
            .await;
        sandbox
            .update(SelectKeySource::route(
                key::SelectKeySourceMessage::Xpub("[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK".to_string())
            ))
            .await;
        sandbox
            .update(SelectKeySource::route(key::SelectKeySourceMessage::Alias(
                "External recovery key".to_string(),
            )))
            .await;
        sandbox
            .update(SelectKeySource::route(key::SelectKeySourceMessage::Next))
            .await;
        sandbox.check(|step| {
            assert!(step.modal.is_none());
            assert!((step).apply(&mut ctx));
            assert!(ctx
                .descriptor
                .as_ref()
                .unwrap()
                .to_string()
                .contains(&step.signer.lock().unwrap().fingerprint().to_string()));
        });
    }

    #[tokio::test]
    async fn test_define_descriptor_stores_if_hw_is_used() {
        let mut ctx = Context::new(
            Network::Testnet,
            CoincubeDirectory::new(PathBuf::from_str("/").unwrap()),
            None,
            None,
        );
        let sandbox: Sandbox<DefineDescriptor> = Sandbox::new(DefineDescriptor::new(
            Network::Testnet,
            Arc::new(Mutex::new(Signer::generate(Network::Testnet).unwrap())),
        ));
        sandbox.load(&ctx).await;

        let key = DescriptorPublicKey::from_str("[4df3f0e3/84'/0'/0']tpubDDRs9DnRUiJc4hq92PSJKhfzQBgHJUrDo7T2i48smsDfLsQcm3Vh7JhuGqJv8zozVkNFin8YPgpmn2NWNmpRaE3GW2pSxbmAzYf2juy7LeW").unwrap();
        let specter_key = Key {
            name: "My Specter key".to_string(),
            fingerprint: key.master_fingerprint(),
            key,
            source: KeySource::Device(async_hwi::DeviceKind::Specter, None),
            account: None,
        };

        // Use Specter device for primary key
        sandbox
            .update(Message::DefineDescriptor(
                message::DefineDescriptor::KeysEdited(
                    vec![(0, 0)],
                    SelectedKey::New(Box::new(specter_key.clone())),
                ),
            ))
            .await;

        // Edit recovery key
        sandbox
            .update(Message::DefineDescriptor(message::DefineDescriptor::Path(
                1,
                message::DefinePath::Key(0, message::DefineKey::Edit),
            )))
            .await;
        sandbox.check(|step| assert!(step.modal.is_some()));
        sandbox
            .update(SelectKeySource::route(
                key::SelectKeySourceMessage::SelectEnterXpub,
            ))
            .await;
        sandbox
            .update(SelectKeySource::route(
                key::SelectKeySourceMessage::Xpub("[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK".to_string())
            ))
            .await;
        sandbox
            .update(SelectKeySource::route(key::SelectKeySourceMessage::Alias(
                "External recovery key".to_string(),
            )))
            .await;
        sandbox
            .update(SelectKeySource::route(key::SelectKeySourceMessage::Next))
            .await;
        sandbox.check(|step| {
            assert!(step.modal.is_none());
            assert!((step).apply(&mut ctx));
            assert!(ctx.hw_is_used);
        });

        // Now edit primary key to use master signer instead of Specter device
        sandbox
            .update(Message::DefineDescriptor(message::DefineDescriptor::Path(
                0,
                message::DefinePath::Key(0, message::DefineKey::Edit),
            )))
            .await;
        sandbox.check(|step| assert!(step.modal.is_some()));
        sandbox
            .update(SelectKeySource::route(
                key::SelectKeySourceMessage::SelectGenerateMasterKey,
            ))
            .await;
        sandbox
            .update(SelectKeySource::route(key::SelectKeySourceMessage::Alias(
                "master signer key".to_string(),
            )))
            .await;
        sandbox
            .update(SelectKeySource::route(key::SelectKeySourceMessage::Next))
            .await;
        sandbox.check(|step| {
            assert!(step.modal.is_none());
            assert!((step).apply(&mut ctx));
            assert!(!ctx.hw_is_used);
        });

        // Now edit the recovery key to use Specter device
        sandbox
            .update(Message::DefineDescriptor(
                message::DefineDescriptor::KeysEdited(
                    vec![(1, 0)],
                    SelectedKey::New(Box::new(specter_key.clone())),
                ),
            ))
            .await;
        sandbox.check(|step| {
            assert!((step).apply(&mut ctx));
            assert!(ctx.hw_is_used);
        });
    }

    #[tokio::test]
    async fn test_define_descriptor_creates_p2wsh() {
        let mut ctx = Context::new(
            Network::Signet,
            CoincubeDirectory::new(PathBuf::from_str("/").unwrap()),
            None,
            None,
        );
        let sandbox: Sandbox<DefineDescriptor> = Sandbox::new(DefineDescriptor::new(
            Network::Signet,
            Arc::new(Mutex::new(Signer::generate(Network::Signet).unwrap())),
        ));
        sandbox.load(&ctx).await;

        // Primary key: generated master key.
        sandbox
            .update(Message::DefineDescriptor(message::DefineDescriptor::Path(
                0,
                message::DefinePath::Key(0, message::DefineKey::Edit),
            )))
            .await;
        sandbox
            .update(SelectKeySource::route(
                key::SelectKeySourceMessage::SelectGenerateMasterKey,
            ))
            .await;
        sandbox
            .update(SelectKeySource::route(key::SelectKeySourceMessage::Alias(
                "master_signer_key".to_string(),
            )))
            .await;
        sandbox
            .update(SelectKeySource::route(key::SelectKeySourceMessage::Next))
            .await;

        // Recovery path: timelock sequence + external xpub.
        sandbox
            .update(Message::DefineDescriptor(message::DefineDescriptor::Path(
                1,
                message::DefinePath::SequenceEdited(1000),
            )))
            .await;
        sandbox
            .update(Message::DefineDescriptor(message::DefineDescriptor::Path(
                1,
                message::DefinePath::Key(0, message::DefineKey::Edit),
            )))
            .await;
        sandbox
            .update(SelectKeySource::route(
                key::SelectKeySourceMessage::SelectEnterXpub,
            ))
            .await;
        sandbox
            .update(SelectKeySource::route(
                key::SelectKeySourceMessage::Xpub("[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK".to_string())
            ))
            .await;
        sandbox
            .update(SelectKeySource::route(key::SelectKeySourceMessage::Alias(
                "External recovery key".to_string(),
            )))
            .await;
        sandbox
            .update(SelectKeySource::route(key::SelectKeySourceMessage::Next))
            .await;

        sandbox.check(|step| {
            assert!(step.modal.is_none());
            assert!((step).apply(&mut ctx));
            let desc = ctx.descriptor.as_ref().unwrap().to_string();
            assert!(
                desc.starts_with("wsh("),
                "new Vaults must use a P2WSH descriptor, got: {}",
                desc
            );
            assert!(crate::installer::creation::validate_install(&ctx).is_ok());
        });
    }

    #[test]
    fn editor_cannot_reuse_import_provenance_for_a_new_vault_on_any_chain() {
        use coincube_core::miniscript::bitcoin::bip32::DerivationPath;

        for chain in crate::chain::ChainId::ALL {
            let network = chain.bitcoin_network();
            let mut ctx =
                Context::new_for_chain(chain, CoincubeDirectory::new(PathBuf::new()), None, None);
            // Stale provenance from an abandoned import, and a seed-only kit
            // restore that brought a signer but no Vault.
            ctx.existing_vault_descriptor =
                Some(crate::app::state::vault::test_support::unified::taproot_fixture().descriptor);
            ctx.restore_source = Some(crate::installer::context::RestoreSource::PasswordKit);
            let mut step = DefineDescriptor::new(
                network,
                Arc::new(Mutex::new(Signer::generate(network).unwrap())),
            );
            step.load_context(&ctx);
            for index in 0..2 {
                let signer = Signer::generate(network).unwrap();
                let path = DerivationPath::from_str("m/48'/0'/0'/2'").unwrap();
                let key = Key {
                    source: KeySource::Manual,
                    name: format!("Key {index}"),
                    fingerprint: signer.fingerprint(),
                    key: format!(
                        "[{}/48'/0'/0'/2']{}",
                        signer.fingerprint(),
                        signer.get_extended_pubkey(&path)
                    )
                    .parse()
                    .unwrap(),
                    account: None,
                };
                step.keys.insert(key.fingerprint, key.clone());
                step.paths[index].keys = vec![Some(key)];
                step.paths[index].threshold = 1;
            }
            assert!(step.apply(&mut ctx), "{chain:?}: {:?}", step.error);
            assert!(ctx.existing_vault_descriptor.is_none());
            // The Cube was still rebuilt from that kit; the editor must not
            // erase the record the Home card and backup state read.
            assert_eq!(
                ctx.restore_source,
                Some(crate::installer::context::RestoreSource::PasswordKit)
            );
            assert!(ctx
                .descriptor
                .as_ref()
                .unwrap()
                .to_string()
                .starts_with("wsh("));
            assert!(crate::installer::creation::validate_install(&ctx).is_ok());

            // The editor's output is a new Vault: neither leftover exempts a
            // tr(...) descriptor at finalization.
            ctx.descriptor =
                Some(crate::app::state::vault::test_support::unified::taproot_fixture().descriptor);
            assert!(
                crate::installer::creation::validate_install(&ctx).is_err(),
                "{:?}",
                chain
            );
        }
    }

    /// Bitcoin Blake2b Vault creation warns — without refusing — when a
    /// complete path has no signer that can make replay-protected
    /// signatures (`#276` I3, desktop plan PR 6). Devices stay selectable and
    /// the path stays valid; on a Bitcoin-family chain nothing is added.
    #[tokio::test]
    async fn blake2b_creation_notices_paths_without_a_replay_capable_signer() {
        use crate::installer::descriptor::{Path, PathWarning};

        let device_key = DescriptorPublicKey::from_str("[4df3f0e3/84'/0'/0']tpubDDRs9DnRUiJc4hq92PSJKhfzQBgHJUrDo7T2i48smsDfLsQcm3Vh7JhuGqJv8zozVkNFin8YPgpmn2NWNmpRaE3GW2pSxbmAzYf2juy7LeW").unwrap();
        let device = Key {
            name: "Specter".to_string(),
            fingerprint: device_key.master_fingerprint(),
            key: device_key,
            source: KeySource::Device(async_hwi::DeviceKind::Specter, None),
            account: None,
        };
        let manual_key = DescriptorPublicKey::from_str("[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK").unwrap();
        let manual = Key {
            name: "Pasted".to_string(),
            fingerprint: manual_key.master_fingerprint(),
            key: manual_key,
            source: KeySource::Manual,
            account: None,
        };
        let hot = Key {
            name: "Cube key".to_string(),
            fingerprint: manual.fingerprint,
            key: manual.key.clone(),
            source: KeySource::MasterSigner,
            account: None,
        };

        let mut ctx = Context::new(
            Network::Bitcoin,
            CoincubeDirectory::new(PathBuf::from_str("/").unwrap()),
            None,
            None,
        );
        ctx.bitcoin_config.chain = crate::chain::ChainId::BitcoinBlake2b;
        let sandbox: Sandbox<DefineDescriptor> = Sandbox::new(DefineDescriptor::new(
            Network::Bitcoin,
            Arc::new(Mutex::new(Signer::generate(Network::Bitcoin).unwrap())),
        ));
        sandbox.load(&ctx).await;

        sandbox.check(|step| {
            assert_eq!(step.chain, crate::chain::ChainId::BitcoinBlake2b);
            let mut primary = Path::new_primary_path();
            primary.keys = vec![Some(device.clone())];
            let mut recovery = Path::new_recovery_path();
            recovery.keys = vec![Some(manual.clone())];
            step.paths = vec![primary, recovery];
            step.check_for_warning();
            for path in &step.paths {
                assert_eq!(path.warning, Some(PathWarning::NoReplayCapableSigner));
                assert!(path.valid(), "the notice never blocks the path");
            }
            assert!(step.valid());
            assert!(!PathWarning::NoReplayCapableSigner.blocks());
            assert!(PathWarning::NoReplayCapableSigner
                .message()
                .contains("replayed onto Bitcoin unless the coins were split first"));

            // A half-built path is not nagged about keys it has not chosen.
            step.paths[0].keys.push(None);
            step.check_for_warning();
            assert_eq!(step.paths[0].warning, None);
            step.paths[0].keys.pop();

            // The Cube key on the primary path clears its notice; the
            // recovery path keeps its own.
            step.paths[0].keys = vec![Some(hot.clone()), Some(device.clone())];
            step.check_for_warning();
            assert_eq!(step.paths[0].warning, None);
            assert_eq!(
                step.paths[1].warning,
                Some(PathWarning::NoReplayCapableSigner)
            );

            // A Border Wallet key can sign protected on its own, so a path
            // holding only one gets no notice (HW-1 Amendment A).
            let border = Key {
                source: KeySource::BorderWallet {
                    grid_seed_source: crate::app::settings::GridSeedSource::Independent,
                },
                ..device.clone()
            };
            step.paths[0].keys = vec![Some(border)];
            step.check_for_warning();
            assert_eq!(step.paths[0].warning, None);

            // A Mobile key counts for the advice only when Connect resolved
            // its phone as `can_sign` (master I5: never replay evidence, only
            // path selection). Any other answer, or none, keeps the notice.
            use crate::services::coincube::Btcb2Signing;
            let phone = |btcb2_signing: Option<Btcb2Signing>| Key {
                source: KeySource::KeychainKey {
                    owner: crate::installer::descriptor::KeychainKeyOwner::SelfUser {
                        primary_owner_id: 1,
                    },
                    key_id: 1,
                    name: "phone".to_string(),
                    btcb2_signing,
                },
                ..device.clone()
            };
            step.paths[0].keys = vec![Some(phone(Some(Btcb2Signing::CanSign)))];
            step.check_for_warning();
            assert_eq!(step.paths[0].warning, None);
            for not_resolved in [
                Some(Btcb2Signing::CannotSign),
                Some(Btcb2Signing::Unavailable),
                Some(Btcb2Signing::Unknown),
                Some(Btcb2Signing::Unrecognised("future".to_string())),
                None,
            ] {
                step.paths[0].keys = vec![Some(phone(not_resolved.clone()))];
                step.check_for_warning();
                assert_eq!(
                    step.paths[0].warning,
                    Some(PathWarning::NoReplayCapableSigner),
                    "{not_resolved:?}"
                );
            }
            step.paths[0].keys = vec![Some(hot.clone()), Some(device.clone())];
            step.check_for_warning();

            // Blocking warnings still win over the notice.
            step.paths[1].sequence = crate::installer::descriptor::PathSequence::Recovery(10);
            step.paths.push({
                let mut duplicate = Path::new_recovery_path();
                duplicate.sequence = crate::installer::descriptor::PathSequence::Recovery(10);
                duplicate.keys = vec![Some(manual.clone())];
                duplicate
            });
            step.check_for_warning();
            assert_eq!(step.paths[1].warning, Some(PathWarning::DuplicateSequence));
            assert!(!step.paths[1].valid());
            step.paths.pop();

            // Bitcoin family: no notice, whatever the keys.
            step.chain = crate::chain::ChainId::Bitcoin;
            step.paths[0].keys = vec![Some(device.clone())];
            step.check_for_warning();
            assert!(step.paths.iter().all(|p| p.warning.is_none()));
        });
    }

    #[test]
    fn replay_capable_key_sources_are_the_in_process_ones() {
        use crate::app::settings::GridSeedSource;
        assert!(KeySource::MasterSigner.replay_capable());
        assert!(KeySource::BorderWallet {
            grid_seed_source: GridSeedSource::Independent
        }
        .replay_capable());
        assert!(!KeySource::Device(async_hwi::DeviceKind::Specter, None).replay_capable());
        assert!(!KeySource::Manual.replay_capable());
        use crate::services::coincube::Btcb2Signing;
        let phone = |btcb2_signing: Option<Btcb2Signing>| KeySource::KeychainKey {
            owner: crate::installer::descriptor::KeychainKeyOwner::SelfUser {
                primary_owner_id: 1,
            },
            key_id: 1,
            name: "phone".to_string(),
            btcb2_signing,
        };
        // A Mobile key counts only through Connect's resolved answer.
        assert!(phone(Some(Btcb2Signing::CanSign)).replay_capable());
        for other in [
            Some(Btcb2Signing::CannotSign),
            Some(Btcb2Signing::Unavailable),
            Some(Btcb2Signing::Unknown),
            Some(Btcb2Signing::Unrecognised("can-sign".to_string())),
            None,
        ] {
            assert!(!phone(other.clone()).replay_capable(), "{:?}", other);
        }
    }

    /// Master decision 12: on Bitcoin Blake2b the creation gate admits a
    /// Mobile key only when Connect resolved its phone as `can_sign`; on the
    /// Bitcoin family it admits every Mobile key, as before, whatever the
    /// recorded value.
    #[test]
    fn creation_gate_admits_a_mobile_key_on_bitcoin_blake2b_only_when_it_can_sign() {
        use crate::chain::ChainId;
        use crate::services::coincube::Btcb2Signing;
        let phone = |btcb2_signing: Option<Btcb2Signing>| KeySource::KeychainKey {
            owner: crate::installer::descriptor::KeychainKeyOwner::SelfUser {
                primary_owner_id: 1,
            },
            key_id: 1,
            name: "phone".to_string(),
            btcb2_signing,
        };
        let values = [
            Some(Btcb2Signing::CanSign),
            Some(Btcb2Signing::CannotSign),
            Some(Btcb2Signing::Unavailable),
            Some(Btcb2Signing::Unknown),
            Some(Btcb2Signing::Unrecognised("future".to_string())),
            None,
        ];
        for chain in ChainId::ALL {
            for value in &values {
                let admitted = phone(value.clone()).available_for_creation(chain);
                let expected = !chain.is_blake2b() || *value == Some(Btcb2Signing::CanSign);
                assert_eq!(admitted, expected, "{chain:?} {value:?}");
            }
        }
    }
}
