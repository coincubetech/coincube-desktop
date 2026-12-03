//! Whether a Cube's Recovery Kit is Full or Partial, and the record of a kit
//! saved as a file.
//!
//! [`kit_badge`] is the one rule. The Launcher feeds it from `settings.json`
//! alone ([`CubeSettings::recovery_kit_facts`]); Settings › Backup feeds it
//! from Connect's status and the live Vault descriptor when it has them. Both
//! read the answer through [`KitBadge`], so they use the same words, and
//! both read this device's own record through [`DeviceKitRecord`], so they
//! judge it the same way.
//!
//! Nothing here needs, stores or sees a kit password.

use coincube_ui::locale::Text as CopyText;
use serde::{Deserialize, Serialize};

use super::CubeSettings;

/// The kit file last saved from this device.
///
/// Not a secret: when the file was saved and which Vault descriptor it held.
/// It records an act, like the Connect fields beside it. The file itself can
/// be lost or deleted without this device knowing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryKitFileRecord {
    /// Unix seconds when the file was saved.
    pub saved_at: i64,
    /// SHA-256 (hex) of the wallet descriptor part the file held, `None` for
    /// a seed-only file. The same digest as
    /// [`CubeSettings::recovery_kit_last_backed_up_descriptor_fingerprint`],
    /// so Settings compares it with the live Vault the same way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor_fingerprint: Option<String>,
    /// [`CubeSettings::vault_fingerprint`] when the file was saved. The
    /// Launcher has no live descriptor, so this is how it sees that the Vault
    /// was replaced after the file was saved. `None` for a seed-only file, an
    /// imported Bitcoin wallet, and a Vault whose fingerprint was not known
    /// yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_fingerprint: Option<String>,
}

impl RecoveryKitFileRecord {
    /// Whether the file held a wallet descriptor that still belongs to the
    /// Vault identified by `current_vault_fingerprint`. Only two known,
    /// different fingerprints say it does not: an unknown one on either side
    /// is no evidence of a change.
    pub fn holds_descriptor_for(&self, current_vault_fingerprint: Option<&str>) -> bool {
        self.descriptor_fingerprint.is_some()
            && match (self.vault_fingerprint.as_deref(), current_vault_fingerprint) {
                (Some(saved), Some(current)) => saved == current,
                _ => true,
            }
    }
}

/// What the copies on Connect hold, as Connect last reported it or as this
/// device last learned it. The password kit and the phone copy are judged
/// together, and a copy "holds the Vault" only when its seed and a wallet
/// descriptor are in the same copy.
///
/// It says that a descriptor is held, never which one: Connect's status
/// carries no digest of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectKitHolds {
    /// No copy on Connect.
    Nothing,
    /// A wallet descriptor and no seed in any copy. Nothing there restores
    /// the Cube, so it is not a kit.
    DescriptorOnly,
    /// A copy holds the seed, and none holds a descriptor beside it.
    Seed,
    /// A copy holds the seed and a wallet descriptor.
    SeedAndDescriptor,
    /// This device changed what Connect holds and could not confirm what is
    /// left: a removal that failed part way, or a phone seal whose contents
    /// it cannot name. Also what any value this build does not know reads
    /// as, so a `settings.json` written by a newer build still loads.
    #[serde(other)]
    Unknown,
}

impl ConnectKitHolds {
    /// From whether any copy exists, whether one holds the seed, and whether
    /// one holds the seed and a descriptor together.
    pub fn from_copies(any_copy: bool, seed: bool, seed_and_descriptor: bool) -> Self {
        if seed_and_descriptor {
            Self::SeedAndDescriptor
        } else if seed {
            Self::Seed
        } else if any_copy {
            Self::DescriptorOnly
        } else {
            Self::Nothing
        }
    }
}

/// What the badge rule reads. Plain facts, so the rule can be tested without
/// a Cube.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KitFacts {
    /// The Cube is on this device. A Cube that is only on Connect is not
    /// checked.
    pub on_this_device: bool,
    /// Whether a kit exists: on Connect, sealed to the phone, or saved as a
    /// file. A kit holds the seed; a descriptor alone is not one.
    pub kit: KitPresence,
    /// The Cube holds a Vault or an imported Bitcoin wallet.
    pub has_vault: bool,
    /// Whether a kit holds the Vault's current descriptor.
    pub coverage: KitCoverage,
    /// A copy holds a wallet descriptor and no copy holds the seed. That is
    /// not a kit. It only chooses the No kit line: the descriptor would not
    /// be lost with this device.
    pub descriptor_without_seed: bool,
}

/// Whether the Cube has a kit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitPresence {
    Present,
    Absent,
    /// A copy may exist, or may hold no seed, and this device cannot tell
    /// until Connect's status loads.
    Unknown,
}

/// Whether any kit holds the Vault's current descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitCoverage {
    /// At least one kit does.
    Covered,
    /// No kit holds a descriptor.
    NotCovered,
    /// A kit holds a descriptor, and the Vault has changed since it was
    /// saved.
    Changed,
    /// Connect holds a kit, and this device has never learned what is in it:
    /// it was made on another device or restored here, and Connect's status
    /// has not loaded since.
    Unknown,
}

/// A Cube's Recovery Kit state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KitBadge {
    /// A kit holds the master seed and the current Vault descriptor.
    Full,
    /// A kit, and no Vault yet. Nothing is missing.
    PartialNoVault,
    /// A kit, and a Vault that no kit holds.
    PartialVaultNotCovered,
    /// A kit that held the Vault, and a Vault that changed afterwards.
    PartialVaultChanged,
    /// No kit.
    NoKit,
    /// A Connect Cube that is not on this device, or a Cube here whose kit
    /// this device cannot judge until Connect's status loads
    /// ([`KitPresence::Unknown`], [`KitCoverage::Unknown`]).
    NotChecked,
}

/// How a badge is tinted. `Warn` is the only amber one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitTone {
    Good,
    Neutral,
    Warn,
    Bad,
    Muted,
}

/// The one action Settings › Backup offers for a badge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitAction {
    Create,
    Update,
}

/// The badge rule.
pub fn kit_badge(facts: KitFacts) -> KitBadge {
    if !facts.on_this_device {
        return KitBadge::NotChecked;
    }
    match facts.kit {
        KitPresence::Absent => KitBadge::NoKit,
        KitPresence::Unknown => KitBadge::NotChecked,
        KitPresence::Present if !facts.has_vault => KitBadge::PartialNoVault,
        KitPresence::Present => match facts.coverage {
            KitCoverage::Covered => KitBadge::Full,
            KitCoverage::NotCovered => KitBadge::PartialVaultNotCovered,
            KitCoverage::Changed => KitBadge::PartialVaultChanged,
            KitCoverage::Unknown => KitBadge::NotChecked,
        },
    }
}

/// Whether the Cube asks for attention about its backup: the sidebar's
/// "No Recovery Kit" and the Launcher's resting-Cube mark. Only a Cube with
/// no kit whose recovery phrase was never confirmed (`backed_up`, set by
/// Cube creation) does; any other badge, Not checked included, already
/// says what it knows on its own.
pub fn backup_needs_attention(badge: KitBadge, backed_up: bool) -> bool {
    badge == KitBadge::NoKit && !backed_up
}

/// What this device has recorded about a Cube's kits: `settings.json` for
/// the Launcher, its mirror in the app cache for Settings.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeviceKitRecord<'a> {
    /// The password kit's presence flag
    /// ([`CubeSettings::recovery_kit_password_backed_up`]).
    pub password_kit: bool,
    /// Creating the Cube uploaded a kit that held the seed
    /// ([`CubeSettings::creation_recovery_kit`]).
    pub creation_kit: bool,
    /// The Cube unlocks with a passkey. Its older kits carried no seed.
    pub passkey_cube: bool,
    /// The Cube is registered with Connect
    /// ([`CubeSettings::is_connect_registered`]), so Connect can hold a kit
    /// for it that this device has no sign of.
    pub connect_registered: bool,
    /// The descriptor digest this device last saved to the password kit.
    pub password_descriptor: Option<&'a str>,
    /// The descriptor digest this device last sealed to the phone.
    pub phone_descriptor: Option<&'a str>,
    /// [`CubeSettings::recovery_kit_connect_holds`]: `None` until this build
    /// has learned what Connect holds.
    pub connect: Option<ConnectKitHolds>,
    /// The kit file last saved from this device.
    pub file: Option<&'a RecoveryKitFileRecord>,
    /// The Vault's fingerprint now, when known, for the file's own check.
    pub vault_fingerprint: Option<&'a str>,
}

impl DeviceKitRecord<'_> {
    /// The password slot, when the password kit is known to hold the seed
    /// beside it. A passkey Cube's older kit held a descriptor and no seed,
    /// so its slot alone proves nothing.
    fn seeded_password_descriptor(&self) -> Option<&str> {
        self.password_descriptor.filter(|_| !self.passkey_cube)
    }

    /// Whether Connect holds a kit, a copy with the seed in it.
    ///
    /// Once this build has learned what Connect holds, that is the whole
    /// answer: old flags and digests do not bring back a kit that was
    /// removed, and a descriptor with no seed is not a kit. Before that,
    /// this device's own signs stand in. A kit uploaded when the Cube was
    /// created held the seed, and so does a password kit, except a passkey
    /// Cube's older one. A phone copy holds the seed or not by its tier,
    /// which is not recorded here, so a phone digest alone is unknown.
    ///
    /// With no sign at all, a Cube registered with Connect is unknown too: a
    /// kit made on another device, or a seed-only phone copy, leaves no
    /// trace here. A Cube that never registered has no kit, since Connect
    /// cannot hold one for it.
    fn connect_presence(&self) -> KitPresence {
        match self.connect {
            Some(ConnectKitHolds::Nothing | ConnectKitHolds::DescriptorOnly) => KitPresence::Absent,
            Some(ConnectKitHolds::Seed | ConnectKitHolds::SeedAndDescriptor) => {
                KitPresence::Present
            }
            Some(ConnectKitHolds::Unknown) => KitPresence::Unknown,
            None => {
                let password = self.password_kit || self.password_descriptor.is_some();
                if self.creation_kit || (password && !self.passkey_cube) {
                    KitPresence::Present
                } else if password || self.phone_descriptor.is_some() || self.connect_registered {
                    KitPresence::Unknown
                } else {
                    KitPresence::Absent
                }
            }
        }
    }

    /// Whether this device knows of a kit: a kit file, or a copy on Connect
    /// that holds the seed.
    pub fn presence(&self) -> KitPresence {
        if self.file.is_some() {
            KitPresence::Present
        } else {
            self.connect_presence()
        }
    }

    /// See [`KitFacts::descriptor_without_seed`].
    pub fn descriptor_without_seed(&self) -> bool {
        self.file.is_none() && self.connect == Some(ConnectKitHolds::DescriptorOnly)
    }

    /// Whether a kit holds the Vault's current descriptor, as far as this
    /// device can tell. `is_current` says whether a saved descriptor digest
    /// still matches the Vault: the Launcher has no live Vault and passes
    /// `|_| true`, Settings passes its drift check.
    ///
    /// A kit file is judged on its own. For Connect, what this build has
    /// learned it holds comes first; a digest this device saved can only
    /// take that away, by having drifted. With nothing learned yet, a seeded
    /// password digest decides, and anything else on Connect is unknown.
    pub fn coverage(&self, is_current: impl Fn(&str) -> bool) -> KitCoverage {
        let file_digest = self
            .file
            .and_then(|file| file.descriptor_fingerprint.as_deref());
        let file_covers = self.file.is_some_and(|file| {
            file.holds_descriptor_for(self.vault_fingerprint)
                && file_digest.is_some_and(&is_current)
        });
        if file_covers {
            return KitCoverage::Covered;
        }
        // A file that held a descriptor and does not cover the Vault now.
        let mut changed = file_digest.is_some();
        let saved = [self.password_descriptor, self.phone_descriptor];
        let any_saved = saved.iter().flatten().next().is_some();
        let any_current = saved.iter().flatten().any(|digest| is_current(digest));
        let connect = match self.connect {
            Some(
                ConnectKitHolds::Nothing | ConnectKitHolds::DescriptorOnly | ConnectKitHolds::Seed,
            ) => KitCoverage::NotCovered,
            Some(ConnectKitHolds::Unknown) => KitCoverage::Unknown,
            Some(ConnectKitHolds::SeedAndDescriptor) if any_saved && !any_current => {
                KitCoverage::Changed
            }
            Some(ConnectKitHolds::SeedAndDescriptor) => KitCoverage::Covered,
            None => match (self.seeded_password_descriptor(), self.connect_presence()) {
                (Some(digest), _) if is_current(digest) => KitCoverage::Covered,
                (_, KitPresence::Absent) => KitCoverage::NotCovered,
                // The password digest drifted, and no other copy on Connect
                // is recorded here.
                (Some(_), KitPresence::Present) if self.phone_descriptor.is_none() => {
                    KitCoverage::Changed
                }
                _ => KitCoverage::Unknown,
            },
        };
        changed |= connect == KitCoverage::Changed;
        match connect {
            KitCoverage::Covered | KitCoverage::Unknown => connect,
            _ if changed => KitCoverage::Changed,
            other => other,
        }
    }

    /// The badge facts this record gives for a Cube that holds a Vault or
    /// not, with `is_current` as in [`Self::coverage`].
    pub fn facts(&self, has_vault: bool, is_current: impl Fn(&str) -> bool) -> KitFacts {
        KitFacts {
            on_this_device: true,
            kit: self.presence(),
            has_vault,
            coverage: self.coverage(is_current),
            descriptor_without_seed: self.descriptor_without_seed(),
        }
    }
}

impl KitFacts {
    /// The one line under the Recovery Kit label in Settings › Backup.
    pub fn settings_line(&self) -> Option<&'static str> {
        kit_badge(*self).settings_line(self.has_vault && !self.descriptor_without_seed)
    }
}

impl KitBadge {
    /// The badge for a Connect Cube that is not on this device.
    pub fn remote() -> Self {
        kit_badge(KitFacts {
            on_this_device: false,
            kit: KitPresence::Unknown,
            has_vault: false,
            coverage: KitCoverage::Unknown,
            descriptor_without_seed: false,
        })
    }

    pub fn tone(self) -> KitTone {
        match self {
            Self::Full => KitTone::Good,
            Self::PartialNoVault => KitTone::Neutral,
            Self::PartialVaultNotCovered | Self::PartialVaultChanged => KitTone::Warn,
            Self::NoKit => KitTone::Bad,
            Self::NotChecked => KitTone::Muted,
        }
    }

    /// The badge word, in the accepted language.
    pub fn label(self) -> &'static str {
        match self {
            Self::Full => CopyText::KitBadgeFull,
            Self::PartialNoVault | Self::PartialVaultNotCovered | Self::PartialVaultChanged => {
                CopyText::KitBadgePartial
            }
            Self::NoKit => CopyText::KitBadgeNone,
            Self::NotChecked => CopyText::KitBadgeNotChecked,
        }
        .get()
    }

    /// The Launcher's line under the Cube's name. `imported_bitcoin` names
    /// the imported wallet in place of the Vault.
    pub fn launcher_hint(self, imported_bitcoin: bool) -> Option<&'static str> {
        Some(
            match self {
                Self::PartialNoVault => CopyText::KitHintNoVaultYet,
                Self::PartialVaultNotCovered | Self::PartialVaultChanged if imported_bitcoin => {
                    CopyText::KitHintImportedNotInKit
                }
                Self::PartialVaultNotCovered | Self::PartialVaultChanged => {
                    CopyText::KitHintVaultNotInKit
                }
                Self::NotChecked => CopyText::KitHintOpenToCheck,
                Self::Full | Self::NoKit => return None,
            }
            .get(),
        )
    }

    /// The one line under the Recovery Kit label in Settings › Backup.
    /// `descriptor_needed` only chooses between the two No kit lines: the
    /// Cube has a Vault, and no copy holds its descriptor.
    pub fn settings_line(self, descriptor_needed: bool) -> Option<&'static str> {
        Some(
            match self {
                Self::Full => CopyText::KitIncludesSeedAndDescriptor,
                Self::PartialNoVault => CopyText::KitSeedOnlyNoVault,
                Self::PartialVaultNotCovered => CopyText::KitVaultNotIncluded,
                Self::PartialVaultChanged => CopyText::KitVaultChanged,
                Self::NoKit if descriptor_needed => CopyText::KitMissingWithVault,
                Self::NoKit => CopyText::KitMissing,
                Self::NotChecked => return None,
            }
            .get(),
        )
    }

    /// Create when there is no kit, Update when a Vault is not covered, and
    /// nothing otherwise.
    pub fn settings_action(self) -> Option<KitAction> {
        match self {
            Self::NoKit => Some(KitAction::Create),
            Self::PartialVaultNotCovered | Self::PartialVaultChanged => Some(KitAction::Update),
            Self::Full | Self::PartialNoVault | Self::NotChecked => None,
        }
    }
}

impl KitAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Create => CopyText::CreateRecoveryKit,
            Self::Update => CopyText::UpdateRecoveryKit,
        }
        .get()
    }
}

impl CubeSettings {
    /// Record that a kit file was saved from this device at `saved_at` (unix
    /// seconds). `descriptor_fingerprint` is the digest of the wallet
    /// descriptor part the file held, `None` for a seed-only file. Replaces
    /// any earlier record: only the last file saved is remembered.
    pub fn record_recovery_kit_file(
        &mut self,
        saved_at: i64,
        descriptor_fingerprint: Option<String>,
    ) {
        let vault_fingerprint = descriptor_fingerprint
            .as_ref()
            .and(self.vault_fingerprint.clone());
        self.recovery_kit_file = Some(RecoveryKitFileRecord {
            saved_at,
            descriptor_fingerprint,
            vault_fingerprint,
        });
    }

    /// Forget the saved kit file. Returns whether there was a record.
    pub fn clear_recovery_kit_file(&mut self) -> bool {
        self.recovery_kit_file.take().is_some()
    }

    /// Whether this device knows of a kit for this Cube: one on Connect, one
    /// uploaded when the Cube was created, or one saved as a file. A copy it
    /// cannot judge yet does not count.
    pub fn has_any_recovery_kit(&self) -> bool {
        self.device_kit_record().presence() == KitPresence::Present
    }

    /// What this device has recorded about this Cube's kits.
    pub fn device_kit_record(&self) -> DeviceKitRecord<'_> {
        DeviceKitRecord {
            password_kit: self.recovery_kit_password_backed_up,
            creation_kit: self
                .creation_recovery_kit
                .as_ref()
                .is_some_and(|kit| kit.has_seed),
            passkey_cube: self.is_passkey_cube(),
            connect_registered: self.is_connect_registered(),
            password_descriptor: self
                .recovery_kit_last_backed_up_descriptor_fingerprint
                .as_deref(),
            phone_descriptor: self
                .recovery_kit_last_backed_up_keychain_descriptor_fingerprint
                .as_deref(),
            connect: self.recovery_kit_connect_holds,
            file: self.recovery_kit_file.as_ref(),
            vault_fingerprint: self.vault_fingerprint.as_deref(),
        }
    }

    /// The badge facts as `settings.json` alone knows them, for the Launcher.
    ///
    /// Coverage is the best local signal, not a live check
    /// ([`DeviceKitRecord::coverage`]). The Launcher cannot see a descriptor
    /// that changed after a Connect or phone copy was saved; for a kit file
    /// it sees a replaced Vault once the Cube has been opened. Settings
    /// checks every copy against the live Vault.
    pub fn recovery_kit_facts(&self) -> KitFacts {
        self.device_kit_record().facts(self.holds_vault(), |_| true)
    }

    /// This Cube's badge from `settings.json` alone.
    pub fn recovery_kit_badge(&self) -> KitBadge {
        kit_badge(self.recovery_kit_facts())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::settings::{VaultIdentity, WalletId};
    use coincube_core::miniscript::bitcoin::Network;
    use ConnectKitHolds as Holds;

    fn local(has_kit: bool, has_vault: bool, coverage: KitCoverage) -> KitFacts {
        KitFacts {
            on_this_device: true,
            kit: if has_kit {
                KitPresence::Present
            } else {
                KitPresence::Absent
            },
            has_vault,
            coverage,
            descriptor_without_seed: false,
        }
    }

    fn cube() -> CubeSettings {
        CubeSettings::new("Cube".to_string(), Network::Bitcoin)
    }

    fn with_vault(fingerprint: &str) -> CubeSettings {
        cube().with_vault(VaultIdentity {
            wallet_id: WalletId::new("vault".to_string(), Some(1)),
            fingerprint: Some(fingerprint.to_string()),
        })
    }

    #[test]
    fn only_no_kit_and_no_confirmed_phrase_needs_attention() {
        assert!(backup_needs_attention(KitBadge::NoKit, false));
        assert!(!backup_needs_attention(KitBadge::NoKit, true));
        for badge in [
            KitBadge::Full,
            KitBadge::PartialNoVault,
            KitBadge::PartialVaultNotCovered,
            KitBadge::PartialVaultChanged,
            KitBadge::NotChecked,
        ] {
            for backed_up in [false, true] {
                assert!(!backup_needs_attention(badge, backed_up), "{:?}", badge);
            }
        }
    }

    // The rule, one test per case.

    #[test]
    fn no_kit_reads_no_kit() {
        let facts = local(false, false, KitCoverage::NotCovered);
        let badge = kit_badge(facts);
        assert_eq!(badge, KitBadge::NoKit);
        assert_eq!(badge.tone(), KitTone::Bad);
        assert_eq!(badge.label(), "No kit");
        assert_eq!(
            facts.settings_line(),
            Some("If you lose this device, you'd need your recovery phrase to get this Cube back.")
        );
        assert_eq!(badge.settings_action(), Some(KitAction::Create));
        assert_eq!(badge.launcher_hint(false), None);
    }

    #[test]
    fn no_kit_with_a_vault_names_the_descriptor() {
        let facts = local(false, true, KitCoverage::NotCovered);
        let badge = kit_badge(facts);
        assert_eq!(badge, KitBadge::NoKit);
        assert_eq!(
            facts.settings_line(),
            Some(
                "If you lose this device, you'd need your recovery phrase and Vault descriptor \
                 to get this Cube back."
            )
        );
        assert_eq!(badge.settings_action(), Some(KitAction::Create));
        // A covering kit cannot exist without a kit.
        assert_eq!(
            kit_badge(local(false, true, KitCoverage::Covered)),
            KitBadge::NoKit
        );
    }

    #[test]
    fn seed_only_kit_and_no_vault_is_a_neutral_partial() {
        let facts = local(true, false, KitCoverage::NotCovered);
        let badge = kit_badge(facts);
        assert_eq!(badge, KitBadge::PartialNoVault);
        assert_eq!(badge.tone(), KitTone::Neutral);
        assert_eq!(badge.label(), "Partial");
        assert_eq!(
            facts.settings_line(),
            Some("Master seed only. No Vault yet.")
        );
        assert_eq!(badge.launcher_hint(false), Some("No Vault yet"));
        assert_eq!(badge.settings_action(), None);
    }

    #[test]
    fn vault_added_after_a_seed_only_kit_is_a_warning_partial() {
        let facts = local(true, true, KitCoverage::NotCovered);
        let badge = kit_badge(facts);
        assert_eq!(badge, KitBadge::PartialVaultNotCovered);
        assert_eq!(badge.tone(), KitTone::Warn);
        assert_eq!(badge.label(), "Partial");
        assert_eq!(
            facts.settings_line(),
            Some("Doesn't include this Cube's Vault yet.")
        );
        assert_eq!(badge.launcher_hint(false), Some("Vault not in kit"));
        assert_eq!(badge.settings_action(), Some(KitAction::Update));
    }

    #[test]
    fn full_kit_reads_full() {
        let facts = local(true, true, KitCoverage::Covered);
        let badge = kit_badge(facts);
        assert_eq!(badge, KitBadge::Full);
        assert_eq!(badge.tone(), KitTone::Good);
        assert_eq!(badge.label(), "Full");
        assert_eq!(
            facts.settings_line(),
            Some("Master seed and Vault descriptor")
        );
        assert_eq!(badge.launcher_hint(false), None);
        assert_eq!(badge.settings_action(), None);
    }

    #[test]
    fn descriptor_changed_after_a_full_kit_is_a_warning_partial() {
        // The rule: a kit held the Vault, and the Vault changed.
        let facts = local(true, true, KitCoverage::Changed);
        let badge = kit_badge(facts);
        assert_eq!(badge, KitBadge::PartialVaultChanged);
        assert_eq!(badge.tone(), KitTone::Warn);
        assert_eq!(badge.label(), "Partial");
        // Settings says what happened; the Launcher keeps its short hint.
        assert_eq!(
            facts.settings_line(),
            Some("This Cube's Vault changed after the kit was saved.")
        );
        assert_eq!(badge.launcher_hint(false), Some("Vault not in kit"));
        assert_eq!(badge.settings_action(), Some(KitAction::Update));
        // With no Vault left, nothing has changed that matters.
        assert_eq!(
            kit_badge(local(true, false, KitCoverage::Changed)),
            KitBadge::PartialNoVault
        );

        // From settings: the file was saved for Vault aaaaaaaa, and the Cube
        // now holds Vault bbbbbbbb.
        let mut cube = with_vault("aaaaaaaa");
        cube.record_recovery_kit_file(1_700_000_000, Some("blob-a".to_string()));
        assert_eq!(cube.recovery_kit_badge(), KitBadge::Full);
        cube.vault_fingerprint = Some("bbbbbbbb".to_string());
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialVaultChanged);
    }

    #[test]
    fn a_kit_that_exists_only_as_a_file_counts() {
        // No Connect field is set: the Cube was never registered.
        let mut cube = cube();
        assert!(!cube.has_recovery_kit());
        assert_eq!(cube.recovery_kit_badge(), KitBadge::NoKit);

        cube.record_recovery_kit_file(1_700_000_000, None);
        assert!(!cube.has_recovery_kit(), "the Connect answer is unchanged");
        assert!(cube.has_any_recovery_kit());
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialNoVault);

        // A Vault added after the seed-only file is not covered by it, and
        // with nothing on Connect there is nothing left to check.
        let mut cube = with_vault("aaaaaaaa");
        cube.record_recovery_kit_file(1_700_000_000, None);
        assert_eq!(cube.recovery_kit_connect_holds, None);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialVaultNotCovered);

        // A file holding the Vault's descriptor makes it Full.
        cube.record_recovery_kit_file(1_700_000_100, Some("blob-a".to_string()));
        assert_eq!(cube.recovery_kit_badge(), KitBadge::Full);

        // The file counts whatever Connect holds or has lost.
        for holds in [Holds::Nothing, Holds::DescriptorOnly, Holds::Unknown] {
            cube.recovery_kit_connect_holds = Some(holds);
            assert_eq!(cube.recovery_kit_badge(), KitBadge::Full, "{:?}", holds);
        }
    }

    #[test]
    fn a_remote_cube_is_not_checked() {
        let badge = KitBadge::remote();
        assert_eq!(badge, KitBadge::NotChecked);
        assert_eq!(badge.tone(), KitTone::Muted);
        assert_eq!(badge.label(), "Not checked");
        assert_eq!(badge.launcher_hint(false), Some("Open the Cube to check"));
        assert_eq!(badge.settings_line(false), None);
        assert_eq!(badge.settings_action(), None);
        // Whatever else is claimed about it.
        assert_eq!(
            kit_badge(KitFacts {
                on_this_device: false,
                ..local(true, true, KitCoverage::Covered)
            }),
            KitBadge::NotChecked
        );
    }

    #[test]
    fn unknown_coverage_is_not_checked_only_where_coverage_matters() {
        let badge = kit_badge(local(true, true, KitCoverage::Unknown));
        assert_eq!(badge, KitBadge::NotChecked);
        assert_eq!(badge.tone(), KitTone::Muted);
        assert_eq!(badge.launcher_hint(false), Some("Open the Cube to check"));
        assert_eq!(badge.settings_action(), None);
        // With no Vault there is nothing to cover, and with no kit nothing
        // to check.
        assert_eq!(
            kit_badge(local(true, false, KitCoverage::Unknown)),
            KitBadge::PartialNoVault
        );
        assert_eq!(
            kit_badge(local(false, true, KitCoverage::Unknown)),
            KitBadge::NoKit
        );
    }

    #[test]
    fn an_unknown_kit_is_not_checked_with_or_without_a_vault() {
        for has_vault in [false, true] {
            let facts = KitFacts {
                kit: KitPresence::Unknown,
                ..local(false, has_vault, KitCoverage::Unknown)
            };
            let badge = kit_badge(facts);
            assert_eq!(badge, KitBadge::NotChecked);
            assert_eq!(facts.settings_line(), None);
            assert_eq!(badge.settings_action(), None);
        }
    }

    #[test]
    fn a_descriptor_with_no_seed_is_no_kit() {
        // A Vault-only phone key, or an older passkey kit: the descriptor is
        // held and nothing restores the Cube.
        let facts = KitFacts {
            descriptor_without_seed: true,
            ..local(false, true, KitCoverage::NotCovered)
        };
        let badge = kit_badge(facts);
        assert_eq!(badge, KitBadge::NoKit);
        assert_eq!(badge.tone(), KitTone::Bad);
        // The phrase-only line: the descriptor would not be lost.
        assert_eq!(
            facts.settings_line(),
            Some("If you lose this device, you'd need your recovery phrase to get this Cube back.")
        );
        assert_eq!(badge.settings_action(), Some(KitAction::Create));
        assert_eq!(badge.launcher_hint(false), None);

        // From settings, once Connect has said so. Whatever this device
        // saved before does not make it a kit.
        let mut cube = with_vault("aaaaaaaa");
        cube.recovery_kit_password_backed_up = true;
        cube.recovery_kit_last_backed_up_keychain_descriptor_fingerprint = Some("blob".to_string());
        cube.recovery_kit_connect_holds = Some(Holds::DescriptorOnly);
        let facts = cube.recovery_kit_facts();
        assert_eq!(facts.kit, KitPresence::Absent);
        assert!(facts.descriptor_without_seed);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::NoKit);
        assert!(!cube.has_any_recovery_kit());
    }

    #[test]
    fn an_imported_wallet_the_kit_does_not_cover_is_named_in_the_hint() {
        for badge in [
            KitBadge::PartialVaultNotCovered,
            KitBadge::PartialVaultChanged,
        ] {
            assert_eq!(
                badge.launcher_hint(true),
                Some("Imported wallet not in kit")
            );
        }
        // Only an uncovered Partial has an imported wording.
        assert_eq!(KitBadge::Full.launcher_hint(true), None);
        assert_eq!(KitBadge::NoKit.launcher_hint(true), None);
        assert_eq!(
            KitBadge::PartialNoVault.launcher_hint(true),
            Some("No Vault yet")
        );
    }

    #[test]
    fn the_badge_words_are_spanish_on_a_spanish_screen() {
        use coincube_ui::locale::{render_in, Language};
        render_in(Language::Spanish, || {
            assert_eq!(KitBadge::Full.label(), "Completo");
            assert_eq!(KitBadge::PartialNoVault.label(), "Parcial");
            assert_eq!(KitBadge::PartialVaultNotCovered.label(), "Parcial");
            assert_eq!(KitBadge::PartialVaultChanged.label(), "Parcial");
            assert_eq!(KitBadge::NoKit.label(), "Sin kit");
            assert_eq!(KitBadge::NotChecked.label(), "Sin comprobar");
            assert_eq!(
                KitBadge::PartialVaultNotCovered.launcher_hint(false),
                Some("El Vault no está en el kit")
            );
            assert_eq!(
                KitBadge::PartialVaultChanged.launcher_hint(false),
                Some("El Vault no está en el kit")
            );
            assert_eq!(
                KitBadge::PartialVaultNotCovered.launcher_hint(true),
                Some("La cartera importada no está en el kit")
            );
            assert_eq!(
                KitBadge::PartialNoVault.launcher_hint(false),
                Some("Aún no hay Vault")
            );
            assert_eq!(
                KitBadge::NotChecked.launcher_hint(false),
                Some("Abre el Cube para comprobar")
            );
            assert_eq!(
                KitBadge::Full.settings_line(true),
                Some("Semilla maestra y descriptor del Vault")
            );
            assert_eq!(
                KitBadge::PartialNoVault.settings_line(false),
                Some("Solo la semilla maestra. Aún no hay Vault.")
            );
            assert_eq!(
                KitBadge::PartialVaultNotCovered.settings_line(true),
                Some("Aún no incluye el Vault de este Cube.")
            );
            assert_eq!(
                KitBadge::PartialVaultChanged.settings_line(true),
                Some("El Vault de este Cube cambió después de guardar el kit.")
            );
            assert_eq!(
                KitBadge::NoKit.settings_line(false),
                Some(
                    "Si pierdes este dispositivo, necesitarías tu frase de recuperación para \
                     recuperar este Cube."
                )
            );
            assert_eq!(
                KitBadge::NoKit.settings_line(true),
                Some(
                    "Si pierdes este dispositivo, necesitarías tu frase de recuperación y el \
                     descriptor del Vault para recuperar este Cube."
                )
            );
            assert_eq!(KitAction::Create.label(), "Crear Kit de recuperación…");
            assert_eq!(KitAction::Update.label(), "Actualizar Kit de recuperación…");
        });
        assert_eq!(KitAction::Create.label(), "Create Recovery Kit…");
        assert_eq!(KitAction::Update.label(), "Update Recovery Kit…");
    }

    // The record.

    #[test]
    fn settings_written_before_the_record_read_it_as_absent() {
        let mut value = serde_json::to_value(cube()).unwrap();
        let object = value.as_object_mut().unwrap();
        assert!(
            !object.contains_key("recovery_kit_file"),
            "an unset record writes nothing, so old files round-trip unchanged"
        );
        object.remove("recovery_kit_file");
        let read: CubeSettings = serde_json::from_value(value).unwrap();
        assert_eq!(read.recovery_kit_file, None);
        assert_eq!(read.recovery_kit_badge(), KitBadge::NoKit);
    }

    #[test]
    fn the_record_is_set_replaced_cleared_and_round_trips() {
        let mut cube = with_vault("aaaaaaaa");
        assert!(!cube.clear_recovery_kit_file(), "nothing to clear yet");

        // A seed-only file records no Vault.
        cube.record_recovery_kit_file(10, None);
        assert_eq!(
            cube.recovery_kit_file,
            Some(RecoveryKitFileRecord {
                saved_at: 10,
                descriptor_fingerprint: None,
                vault_fingerprint: None,
            })
        );

        // The next file replaces it and remembers which Vault it held.
        cube.record_recovery_kit_file(20, Some("blob-a".to_string()));
        let record = RecoveryKitFileRecord {
            saved_at: 20,
            descriptor_fingerprint: Some("blob-a".to_string()),
            vault_fingerprint: Some("aaaaaaaa".to_string()),
        };
        assert_eq!(cube.recovery_kit_file, Some(record.clone()));

        let json = serde_json::to_string(&cube).unwrap();
        let read: CubeSettings = serde_json::from_str(&json).unwrap();
        assert_eq!(read.recovery_kit_file, Some(record));
        assert_eq!(read.recovery_kit_badge(), KitBadge::Full);

        assert!(cube.clear_recovery_kit_file());
        assert_eq!(cube.recovery_kit_file, None);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::NoKit);
    }

    #[test]
    fn an_unknown_vault_fingerprint_is_not_evidence_of_a_change() {
        let record = RecoveryKitFileRecord {
            saved_at: 1,
            descriptor_fingerprint: Some("blob".to_string()),
            vault_fingerprint: None,
        };
        assert!(record.holds_descriptor_for(Some("aaaaaaaa")));
        assert!(record.holds_descriptor_for(None));
        let known = RecoveryKitFileRecord {
            vault_fingerprint: Some("aaaaaaaa".to_string()),
            ..record.clone()
        };
        assert!(known.holds_descriptor_for(None));
        assert!(known.holds_descriptor_for(Some("aaaaaaaa")));
        assert!(!known.holds_descriptor_for(Some("bbbbbbbb")));
        let seed_only = RecoveryKitFileRecord {
            descriptor_fingerprint: None,
            ..record
        };
        assert!(!seed_only.holds_descriptor_for(Some("aaaaaaaa")));
    }

    #[test]
    fn what_connect_holds_round_trips_and_old_files_read_it_as_absent() {
        let value = serde_json::to_value(cube()).unwrap();
        assert!(
            !value
                .as_object()
                .unwrap()
                .contains_key("recovery_kit_connect_holds"),
            "an unset record writes nothing, so old files round-trip unchanged"
        );
        let read: CubeSettings = serde_json::from_value(value).unwrap();
        assert_eq!(read.recovery_kit_connect_holds, None);
        for holds in [
            Holds::Nothing,
            Holds::DescriptorOnly,
            Holds::Seed,
            Holds::SeedAndDescriptor,
            Holds::Unknown,
        ] {
            let mut cube = cube();
            cube.recovery_kit_connect_holds = Some(holds);
            let json = serde_json::to_string(&cube).unwrap();
            let read: CubeSettings = serde_json::from_str(&json).unwrap();
            assert_eq!(read.recovery_kit_connect_holds, Some(holds));
        }
        assert_eq!(
            serde_json::to_string(&Holds::SeedAndDescriptor).unwrap(),
            "\"seed_and_descriptor\""
        );
    }

    #[test]
    fn what_connect_holds_is_named_from_its_copies() {
        assert_eq!(Holds::from_copies(false, false, false), Holds::Nothing);
        assert_eq!(
            Holds::from_copies(true, false, false),
            Holds::DescriptorOnly
        );
        assert_eq!(Holds::from_copies(true, true, false), Holds::Seed);
        assert_eq!(
            Holds::from_copies(true, true, true),
            Holds::SeedAndDescriptor
        );
    }

    #[test]
    fn a_value_this_build_does_not_know_reads_as_unknown_and_loads() {
        // A newer build wrote a value this one has no name for.
        let mut saved = with_vault("aaaaaaaa");
        saved.recovery_kit_password_backed_up = true;
        saved.recovery_kit_last_backed_up_descriptor_fingerprint = Some("blob".to_string());
        saved.recovery_kit_connect_holds = Some(Holds::Seed);
        let settings = crate::app::settings::Settings {
            cubes: vec![saved.clone(), cube()],
            ..Default::default()
        };
        let mut file = serde_json::to_value(&settings).unwrap();
        file["cubes"][0]["recovery_kit_connect_holds"] =
            serde_json::json!("seed_and_two_descriptors");

        // The whole file still loads, so the network's Cube list does too.
        let read: crate::app::settings::Settings = serde_json::from_value(file).unwrap();
        assert_eq!(read.cubes.len(), 2);
        let unknown = &read.cubes[0];
        assert_eq!(unknown.recovery_kit_connect_holds, Some(Holds::Unknown));
        assert_eq!(unknown.recovery_kit_badge(), KitBadge::NotChecked);

        // Writing it back changes that one value and nothing else.
        let rewritten: crate::app::settings::Settings =
            serde_json::from_str(&serde_json::to_string(&read).unwrap()).unwrap();
        let mut expected = serde_json::to_value(&saved).unwrap();
        expected["recovery_kit_connect_holds"] = serde_json::json!("unknown");
        assert_eq!(serde_json::to_value(&rewritten.cubes[0]).unwrap(), expected);
        assert_eq!(
            serde_json::to_value(&rewritten.cubes[1]).unwrap(),
            serde_json::to_value(&settings.cubes[1]).unwrap()
        );
        // The value's own name still reads as itself.
        assert_eq!(
            serde_json::from_str::<Holds>("\"unknown\"").unwrap(),
            Holds::Unknown
        );
    }

    // A Cube with no sign of a kit on this device.

    #[test]
    fn a_new_unregistered_cube_with_no_kit_reads_no_kit_and_offers_create() {
        // Never registered: Connect cannot hold a kit for it.
        for cube in [cube(), with_vault("aaaaaaaa")] {
            assert!(!cube.is_connect_registered());
            assert_eq!(cube.recovery_kit_connect_holds, None);
            assert_eq!(cube.recovery_kit_facts().kit, KitPresence::Absent);
            let badge = cube.recovery_kit_badge();
            assert_eq!(badge, KitBadge::NoKit);
            assert_eq!(badge.settings_action(), Some(KitAction::Create));
        }
    }

    #[test]
    fn a_registered_cube_never_reconciled_with_no_local_sign_is_not_checked() {
        // A seed-only phone copy, or a kit made on another device, leaves
        // no flag and no digest here. Connect may hold it.
        let ways: [fn(&mut CubeSettings); 2] = [
            |cube| cube.remote_synced = true,
            |cube| cube.connect_registered = true,
        ];
        for registered in ways {
            for mut cube in [cube(), with_vault("aaaaaaaa")] {
                registered(&mut cube);
                assert!(cube.is_connect_registered());
                assert!(!cube.has_recovery_kit());
                assert_eq!(cube.recovery_kit_facts().kit, KitPresence::Unknown);
                let badge = cube.recovery_kit_badge();
                assert_eq!(badge, KitBadge::NotChecked);
                assert_eq!(badge.launcher_hint(false), Some("Open the Cube to check"));
                assert_eq!(badge.settings_action(), None);
                assert!(!cube.has_any_recovery_kit());

                // Once Connect has answered, its answer stands.
                cube.recovery_kit_connect_holds = Some(Holds::Nothing);
                assert_eq!(cube.recovery_kit_badge(), KitBadge::NoKit);
                cube.recovery_kit_connect_holds = Some(Holds::Seed);
                assert_ne!(cube.recovery_kit_badge(), KitBadge::NoKit);
            }
        }
        // A kit file is a local sign, registered or not.
        let mut filed = cube();
        filed.remote_synced = true;
        filed.record_recovery_kit_file(1_700_000_000, None);
        assert_eq!(filed.recovery_kit_badge(), KitBadge::PartialNoVault);
    }

    // Cubes backed up by an older build, before Connect has been asked.

    #[test]
    fn connect_kits_from_older_builds_read_the_same_or_better() {
        // A password kit with a descriptor, before the presence flag existed.
        let mut cube = with_vault("aaaaaaaa");
        cube.recovery_kit_last_backed_up_descriptor_fingerprint = Some("blob".to_string());
        assert_eq!(cube.recovery_kit_connect_holds, None);
        assert_eq!(cube.recovery_kit_facts().coverage, KitCoverage::Covered);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::Full);

        // A seed-only kit on a Cube with no Vault.
        let mut cube = self::cube();
        cube.recovery_kit_password_backed_up = true;
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialNoVault);
    }

    #[test]
    fn a_copy_whose_seed_is_not_known_is_not_checked() {
        // A phone copy alone: its tier decides whether the seed is in it,
        // and the tier is not recorded on this device.
        let mut phone = with_vault("aaaaaaaa");
        phone.recovery_kit_last_backed_up_keychain_descriptor_fingerprint =
            Some("blob".to_string());
        assert_eq!(phone.recovery_kit_facts().kit, KitPresence::Unknown);
        assert_eq!(phone.recovery_kit_badge(), KitBadge::NotChecked);
        assert!(!phone.has_any_recovery_kit());

        // A passkey Cube's password kit: the older ones held no seed.
        let passkey = |record: DeviceKitRecord<'static>| DeviceKitRecord {
            passkey_cube: true,
            ..record
        };
        let slot = DeviceKitRecord {
            password_descriptor: Some("blob"),
            ..Default::default()
        };
        assert_eq!(slot.presence(), KitPresence::Present);
        assert_eq!(slot.coverage(|_| true), KitCoverage::Covered);
        assert_eq!(passkey(slot).presence(), KitPresence::Unknown);
        assert_eq!(passkey(slot).coverage(|_| true), KitCoverage::Unknown);
        let flag = DeviceKitRecord {
            password_kit: true,
            ..Default::default()
        };
        assert_eq!(passkey(flag).presence(), KitPresence::Unknown);
        // Its creation kit did hold the seed.
        let created = DeviceKitRecord {
            creation_kit: true,
            ..Default::default()
        };
        assert_eq!(passkey(created).presence(), KitPresence::Present);
    }

    // What Connect holds, when no copy saved from this device says.

    /// A Cube with a Vault whose only sign of a kit is the presence flag: a
    /// kit made on another device, or restored here.
    fn kit_made_elsewhere() -> CubeSettings {
        let mut cube = with_vault("aaaaaaaa");
        cube.recovery_kit_password_backed_up = true;
        cube
    }

    #[test]
    fn a_connect_kit_never_reconciled_is_not_checked() {
        let cube = kit_made_elsewhere();
        assert_eq!(cube.recovery_kit_connect_holds, None);
        assert_eq!(cube.recovery_kit_facts().coverage, KitCoverage::Unknown);
        let badge = cube.recovery_kit_badge();
        assert_eq!(badge, KitBadge::NotChecked);
        assert_eq!(badge.launcher_hint(false), Some("Open the Cube to check"));
    }

    #[test]
    fn a_connect_kit_reconciled_true_is_full() {
        let mut cube = kit_made_elsewhere();
        cube.recovery_kit_connect_holds = Some(Holds::SeedAndDescriptor);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::Full);
        // The answer alone is a sign of a kit: a phone copy made elsewhere
        // sets no presence flag.
        let mut phone_only = with_vault("aaaaaaaa");
        phone_only.recovery_kit_connect_holds = Some(Holds::SeedAndDescriptor);
        assert_eq!(phone_only.recovery_kit_badge(), KitBadge::Full);
        let mut phone_seed = self::cube();
        phone_seed.recovery_kit_connect_holds = Some(Holds::Seed);
        assert_eq!(phone_seed.recovery_kit_badge(), KitBadge::PartialNoVault);
    }

    #[test]
    fn a_connect_kit_reconciled_false_with_a_vault_is_a_warning_partial() {
        let mut cube = kit_made_elsewhere();
        cube.recovery_kit_connect_holds = Some(Holds::Seed);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialVaultNotCovered);
        // Connect's answer outranks a digest this device saved earlier: the
        // descriptor was removed from another device.
        cube.recovery_kit_last_backed_up_descriptor_fingerprint = Some("blob".to_string());
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialVaultNotCovered);
        // A kit file that holds the Vault still covers it.
        cube.record_recovery_kit_file(1_700_000_000, Some("blob".to_string()));
        assert_eq!(cube.recovery_kit_badge(), KitBadge::Full);
    }

    #[test]
    fn a_kit_connect_says_is_gone_is_not_kept_alive_by_old_digests() {
        // This device saved to the password kit and to the phone. Both were
        // removed from another device, and the status load said so.
        let mut cube = with_vault("aaaaaaaa");
        cube.recovery_kit_last_backed_up_descriptor_fingerprint = Some("blob".to_string());
        cube.recovery_kit_last_backed_up_keychain_descriptor_fingerprint = Some("blob".to_string());
        assert_eq!(cube.recovery_kit_badge(), KitBadge::Full);
        cube.recovery_kit_password_backed_up = false;
        cube.recovery_kit_connect_holds = Some(Holds::Nothing);
        assert_eq!(cube.recovery_kit_facts().kit, KitPresence::Absent);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::NoKit);
        assert!(!cube.has_any_recovery_kit());
        // Nor by a presence flag that outlived it.
        cube.recovery_kit_password_backed_up = true;
        assert_eq!(cube.recovery_kit_badge(), KitBadge::NoKit);
        // A kit file is a kit of its own.
        cube.record_recovery_kit_file(1_700_000_000, None);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialVaultNotCovered);
    }

    #[test]
    fn a_removal_this_device_could_not_confirm_is_not_checked() {
        for mut cube in [cube(), with_vault("aaaaaaaa")] {
            cube.recovery_kit_connect_holds = Some(Holds::Unknown);
            assert_eq!(cube.recovery_kit_facts().kit, KitPresence::Unknown);
            assert_eq!(cube.recovery_kit_badge(), KitBadge::NotChecked);
        }
    }

    #[test]
    fn a_file_kit_is_never_unknown() {
        // A Cube that never registered has nothing on Connect to check.
        let mut cube = with_vault("aaaaaaaa");
        cube.record_recovery_kit_file(1_700_000_000, None);
        assert_eq!(cube.recovery_kit_connect_holds, None);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialVaultNotCovered);
    }

    #[test]
    fn a_live_drift_outranks_a_reconciled_true() {
        let record = DeviceKitRecord {
            password_kit: true,
            password_descriptor: Some("saved"),
            connect: Some(Holds::SeedAndDescriptor),
            ..Default::default()
        };
        // The Launcher has no live Vault to compare with.
        assert_eq!(record.coverage(|_| true), KitCoverage::Covered);
        // Settings does, and its verdict wins.
        assert_eq!(record.coverage(|_| false), KitCoverage::Changed);
        // One current copy is enough.
        let both = DeviceKitRecord {
            phone_descriptor: Some("current"),
            ..record
        };
        assert_eq!(
            both.coverage(|digest| digest == "current"),
            KitCoverage::Covered
        );
        // Before Connect has answered, a drifted password digest is a
        // change, unless a phone copy might still hold the Vault.
        let unreconciled = DeviceKitRecord {
            connect: None,
            ..record
        };
        assert_eq!(unreconciled.coverage(|_| false), KitCoverage::Changed);
        let with_phone = DeviceKitRecord {
            phone_descriptor: Some("current"),
            ..unreconciled
        };
        assert_eq!(
            with_phone.coverage(|digest| digest == "current"),
            KitCoverage::Unknown
        );
    }

    #[test]
    fn a_file_whose_descriptor_drifted_reads_changed() {
        let file = RecoveryKitFileRecord {
            saved_at: 1,
            descriptor_fingerprint: Some("saved".to_string()),
            vault_fingerprint: None,
        };
        let record = DeviceKitRecord {
            file: Some(&file),
            ..Default::default()
        };
        assert_eq!(record.coverage(|_| true), KitCoverage::Covered);
        assert_eq!(record.coverage(|_| false), KitCoverage::Changed);
        // A seed-only kit on Connect does not make up for it.
        let with_connect = DeviceKitRecord {
            connect: Some(Holds::Seed),
            ..record
        };
        assert_eq!(with_connect.coverage(|_| false), KitCoverage::Changed);
        // A Connect copy that holds the Vault does.
        let covered = DeviceKitRecord {
            connect: Some(Holds::SeedAndDescriptor),
            ..record
        };
        assert_eq!(covered.coverage(|_| false), KitCoverage::Covered);
    }

    // The kit uploaded when the Cube was created.

    fn creation_kit(has_seed: bool) -> crate::services::unlock::creation_gate::CreationRecoveryKit {
        crate::services::unlock::creation_gate::CreationRecoveryKit {
            at: 1_700_000_000,
            cube_id: 7,
            has_seed,
        }
    }

    #[test]
    fn a_kit_uploaded_at_creation_counts_before_the_first_status_load() {
        // Creation records the kit and sets no presence flag.
        let mut cube = cube();
        cube.creation_recovery_kit = Some(creation_kit(true));
        assert!(!cube.recovery_kit_password_backed_up);
        assert!(!cube.has_recovery_kit(), "the Connect answer is unchanged");
        assert!(cube.has_any_recovery_kit());
        // Seed-only at creation, and no Vault yet: a neutral Partial.
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialNoVault);

        // A record of a kit that held no seed is not a kit.
        let mut seedless = self::cube();
        seedless.creation_recovery_kit = Some(creation_kit(false));
        assert_eq!(seedless.recovery_kit_badge(), KitBadge::NoKit);

        // A Vault added before Connect was ever asked: not checked.
        let mut with_a_vault = with_vault("aaaaaaaa");
        with_a_vault.creation_recovery_kit = Some(creation_kit(true));
        assert_eq!(with_a_vault.recovery_kit_badge(), KitBadge::NotChecked);
    }

    #[test]
    fn a_creation_kit_stops_counting_once_connect_has_answered() {
        let mut cube = cube();
        cube.creation_recovery_kit = Some(creation_kit(true));
        // Reconciled, and the kit is still there.
        cube.recovery_kit_password_backed_up = true;
        cube.recovery_kit_connect_holds = Some(Holds::Seed);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialNoVault);
        // Removed later: the creation record must not keep it alive.
        cube.recovery_kit_password_backed_up = false;
        cube.recovery_kit_connect_holds = Some(Holds::Nothing);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::NoKit);
    }
}
