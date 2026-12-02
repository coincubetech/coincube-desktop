//! Public policy and local signer availability for a native Vault restore.
use std::{
    collections::{HashMap, HashSet},
    str::FromStr,
};

use coincube_core::{
    descriptors::{CoincubeDescriptor, PathInfo},
    miniscript::bitcoin::{bip32::Fingerprint, secp256k1::Secp256k1, Network},
    signer::{MasterSigner, MnemonicFileName},
};
use coincube_ui::{
    component::text::p2_regular, locale::copy as localized_copy, localized_format, theme, widget::*,
};

use super::{context::Context, message::Message};
use crate::app::settings::KeySetting;

pub(super) struct SignerStatus {
    pub fingerprint: Fingerprint,
    pub name: String,
    pub local: bool,
}

pub(super) struct SigningPath {
    pub timelock: Option<u16>,
    pub threshold: usize,
    pub keys: Vec<SignerStatus>,
}

impl SigningPath {
    fn local_count(&self) -> usize {
        self.keys.iter().filter(|key| key.local).count()
    }

    pub fn label(&self) -> String {
        if let Some(blocks) = self.timelock {
            let duration = super::view::editor::format_sequence_duration(blocks, true)
                .into_iter()
                .filter(|(value, _)| *value > 0)
                .map(|(value, unit)| format!("{value}{unit}"))
                .collect::<Vec<_>>()
                .join(" ");
            localized_format!(
                "Recovery · after about {} ({} blocks) · {} of {}",
                "Recuperación · después de unos {} ({} bloques) · {} de {}",
                duration,
                blocks,
                self.threshold,
                self.keys.len()
            )
        } else {
            localized_format!(
                "Spending · {} of {}",
                "Gasto · {} de {}",
                self.threshold,
                self.keys.len()
            )
        }
    }
}

pub(super) struct Summary {
    pub name: String,
    pub network: Network,
    pub first_address: String,
    pub paths: Vec<SigningPath>,
}

impl Summary {
    pub fn new(
        descriptor: &CoincubeDescriptor,
        network: Network,
        name: String,
        aliases: &HashMap<Fingerprint, KeySetting>,
        local: &HashSet<Fingerprint>,
    ) -> Self {
        let policy = descriptor.policy();
        let paths = std::iter::once((None, policy.primary_path()))
            .chain(
                policy
                    .recovery_paths()
                    .iter()
                    .map(|(blocks, path)| (Some(*blocks), path)),
            )
            .map(|(timelock, path)| {
                let (threshold, keys) = match path {
                    PathInfo::Single(key) => (1, std::slice::from_ref(key)),
                    PathInfo::Multi(threshold, keys) => (*threshold, keys.as_slice()),
                };
                let keys = keys
                    .iter()
                    .enumerate()
                    .map(|(index, key)| {
                        let fingerprint = key.master_fingerprint();
                        let name = aliases
                            .get(&fingerprint)
                            .filter(|key| !key.name.is_empty())
                            .map(|key| key.name.clone())
                            .unwrap_or_else(|| localized_format!("Key {}", "Clave {}", index + 1));
                        SignerStatus {
                            fingerprint,
                            name,
                            local: local.contains(&fingerprint),
                        }
                    })
                    .collect();
                SigningPath {
                    timelock,
                    threshold,
                    keys,
                }
            })
            .collect();
        Self {
            name,
            network,
            first_address: descriptor
                .receive_descriptor()
                .derive(0.into(), &Secp256k1::verification_only())
                .address(network)
                .to_string(),
            paths,
        }
    }

    pub fn from_context(ctx: &Context) -> Option<Self> {
        let descriptor = ctx.descriptor.as_ref()?;
        let mut local = HashSet::new();
        // Only local seed files count. Backup aliases, hardware registration
        // and Connect membership do not establish local key availability.
        let folder = MasterSigner::mnemonics_folder_for_chain(
            ctx.coincube_directory.path(),
            ctx.bitcoin_config.chain,
        );
        if let Ok(files) = std::fs::read_dir(folder) {
            for entry in files.flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_file()) {
                    if let Some(name) = entry.file_name().to_str() {
                        if let Ok(name) = MnemonicFileName::from_str(name) {
                            local.insert(name.fingerprint);
                        }
                    }
                }
            }
        }
        if let Some(signer) = &ctx.recovered_signer {
            local.insert(signer.fingerprint());
        }
        Some(Self::new(
            descriptor,
            ctx.network,
            ctx.wallet_alias.clone(),
            &ctx.keys,
            &local,
        ))
    }

    pub fn capability(&self) -> String {
        if self.paths.iter().all(|path| path.local_count() == 0) {
            return localized_copy("Watch-only on this device").to_string();
        }
        if self
            .paths
            .iter()
            .any(|path| path.timelock.is_none() && path.local_count() >= path.threshold)
        {
            return localized_copy("This device can sign for this Vault.").to_string();
        }
        if self
            .paths
            .iter()
            .any(|path| path.timelock.is_some() && path.local_count() >= path.threshold)
        {
            return localized_copy(
                "This device can sign a recovery path once its timelock is satisfied.",
            )
            .to_string();
        }
        let primary = &self.paths[0];
        localized_format!(
            "{} of {} signers on this device. This device can't spend on its own.",
            "{} de {} firmantes en este dispositivo. Este dispositivo no puede gastar por sí solo.",
            primary.local_count(),
            primary.keys.len()
        )
    }

    pub fn policy_view(&self) -> Element<'static, Message> {
        let mut content = Column::new()
            .spacing(10)
            .push(p2_regular(localized_format!(
                "Vault: {}",
                "Vault: {}",
                self.name
            )))
            .push(p2_regular(localized_format!(
                "Network: {}",
                "Red: {}",
                self.network
            )));
        for path in &self.paths {
            content = content.push(p2_regular(path.label()));
        }
        content
            .push(p2_regular(localized_copy(
                "First receive address (index 0)",
            )))
            .push(p2_regular(self.first_address.clone()))
            .push(
                p2_regular(localized_copy(
                    "Compare it with an address you've received to before.",
                ))
                .style(theme::text::secondary),
            )
            .into()
    }

    pub fn signers_view(&self) -> Element<'static, Message> {
        let mut content = Column::new()
            .spacing(12)
            .push(p2_regular(self.name.clone()))
            .push(p2_regular(self.capability()));
        for path in &self.paths {
            content = content.push(p2_regular(path.label()));
            for key in &path.keys {
                content = content.push(
                    Row::new()
                        .spacing(12)
                        .push(
                            Column::new()
                                .width(iced::Length::Fill)
                                .push(p2_regular(key.name.clone()))
                                .push(
                                    p2_regular(key.fingerprint.to_string())
                                        .style(theme::text::secondary),
                                ),
                        )
                        .push(p2_regular(localized_copy(if key.local {
                            "On this device"
                        } else {
                            "Not on this device"
                        }))),
                );
            }
        }
        content.push(p2_regular(localized_copy("A signer that's not on this device can still sign once you connect it or import its signature.")).style(theme::text::secondary)).into()
    }
}
