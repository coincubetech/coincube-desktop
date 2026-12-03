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

/// What the badge rule reads. Plain facts, so the rule can be tested without
/// a Cube.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KitFacts {
    /// The Cube is on this device. A Cube that is only on Connect is not
    /// checked.
    pub on_this_device: bool,
    /// Any kit exists: on Connect, sealed to the phone, or saved as a file.
    pub has_kit: bool,
    /// The Cube holds a Vault or an imported Bitcoin wallet.
    pub has_vault: bool,
    /// Whether a kit holds the Vault's current descriptor.
    pub coverage: KitCoverage,
}

/// Whether any kit holds the Vault's current descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitCoverage {
    /// At least one kit does.
    Covered,
    /// No kit does.
    NotCovered,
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
    /// A kit, and a Vault that no kit covers.
    PartialVaultNotCovered,
    /// No kit.
    NoKit,
    /// A Connect Cube that is not on this device, or a Cube here whose
    /// Vault may or may not be in its Connect kit ([`KitCoverage::Unknown`]).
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
        KitBadge::NotChecked
    } else if !facts.has_kit {
        KitBadge::NoKit
    } else if !facts.has_vault {
        KitBadge::PartialNoVault
    } else {
        match facts.coverage {
            KitCoverage::Covered => KitBadge::Full,
            KitCoverage::NotCovered => KitBadge::PartialVaultNotCovered,
            KitCoverage::Unknown => KitBadge::NotChecked,
        }
    }
}

/// What this device has recorded about a Cube's kits: `settings.json` for
/// the Launcher, its mirror in the app cache for Settings.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeviceKitRecord<'a> {
    /// Connect is known to hold a kit: the password kit's presence flag, or
    /// a kit uploaded when the Cube was created that Connect's status has
    /// not been checked against yet.
    pub connect_kit: bool,
    /// The descriptor digest this device last saved to the password kit.
    pub password_descriptor: Option<&'a str>,
    /// The descriptor digest this device last sealed to the phone.
    pub phone_descriptor: Option<&'a str>,
    /// [`CubeSettings::recovery_kit_connect_holds_descriptor`].
    pub connect_holds_descriptor: Option<bool>,
    /// The kit file last saved from this device.
    pub file: Option<&'a RecoveryKitFileRecord>,
    /// The Vault's fingerprint now, when known, for the file's own check.
    pub vault_fingerprint: Option<&'a str>,
}

impl DeviceKitRecord<'_> {
    /// Whether this device knows of any kit.
    pub fn has_kit(&self) -> bool {
        self.connect_kit
            || self.password_descriptor.is_some()
            || self.phone_descriptor.is_some()
            || self.connect_holds_descriptor == Some(true)
            || self.file.is_some()
    }

    /// Whether a kit holds the Vault's current descriptor, as far as this
    /// device can tell. `is_current` says whether a saved descriptor digest
    /// still matches the Vault: the Launcher has no live Vault and passes
    /// `|_| true`, Settings passes its drift check.
    ///
    /// In order: a kit file that holds the descriptor covers it. Connect's
    /// own answer, once reconciled, is next: `false` is not covered, `true`
    /// is covered unless every digest this device saved has since drifted.
    /// With no answer yet, a digest this device saved decides; with none of
    /// those either, a kit on Connect is [`KitCoverage::Unknown`].
    pub fn coverage(&self, is_current: impl Fn(&str) -> bool) -> KitCoverage {
        let file_covers = self.file.is_some_and(|file| {
            file.holds_descriptor_for(self.vault_fingerprint)
                && file
                    .descriptor_fingerprint
                    .as_deref()
                    .is_some_and(&is_current)
        });
        if file_covers {
            return KitCoverage::Covered;
        }
        let saved = [self.password_descriptor, self.phone_descriptor];
        let any_saved = saved.iter().flatten().next().is_some();
        let any_current = saved.iter().flatten().any(|digest| is_current(digest));
        let covered = match self.connect_holds_descriptor {
            Some(false) => false,
            Some(true) => !any_saved || any_current,
            None if any_saved => any_current,
            None if self.connect_kit => return KitCoverage::Unknown,
            None => false,
        };
        if covered {
            KitCoverage::Covered
        } else {
            KitCoverage::NotCovered
        }
    }
}

impl KitBadge {
    /// The badge for a Connect Cube that is not on this device.
    pub fn remote() -> Self {
        kit_badge(KitFacts {
            on_this_device: false,
            has_kit: false,
            has_vault: false,
            coverage: KitCoverage::NotCovered,
        })
    }

    pub fn tone(self) -> KitTone {
        match self {
            Self::Full => KitTone::Good,
            Self::PartialNoVault => KitTone::Neutral,
            Self::PartialVaultNotCovered => KitTone::Warn,
            Self::NoKit => KitTone::Bad,
            Self::NotChecked => KitTone::Muted,
        }
    }

    /// The badge word, in the accepted language.
    pub fn label(self) -> &'static str {
        match self {
            Self::Full => CopyText::KitBadgeFull,
            Self::PartialNoVault | Self::PartialVaultNotCovered => CopyText::KitBadgePartial,
            Self::NoKit => CopyText::KitBadgeNone,
            Self::NotChecked => CopyText::KitBadgeNotChecked,
        }
        .get()
    }

    /// The Launcher's line under the Cube's name. `imported_bitcoin` keeps
    /// the wording an imported wallet's uncovered kit has always had.
    pub fn launcher_hint(self, imported_bitcoin: bool) -> Option<&'static str> {
        match self {
            Self::PartialNoVault => Some(CopyText::KitHintNoVaultYet.get()),
            Self::PartialVaultNotCovered if imported_bitcoin => {
                Some("Needs updating for imported wallet")
            }
            Self::PartialVaultNotCovered => Some(CopyText::KitHintVaultNotInKit.get()),
            Self::NotChecked => Some(CopyText::KitHintOpenToCheck.get()),
            Self::Full | Self::NoKit => None,
        }
    }

    /// The one line under the Recovery Kit label in Settings › Backup.
    /// `has_vault` only chooses between the two No kit lines.
    pub fn settings_line(self, has_vault: bool) -> Option<&'static str> {
        Some(
            match self {
                Self::Full => CopyText::KitIncludesSeedAndDescriptor,
                Self::PartialNoVault => CopyText::KitSeedOnlyNoVault,
                Self::PartialVaultNotCovered => CopyText::KitVaultNotIncluded,
                Self::NoKit if has_vault => CopyText::KitMissingWithVault,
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
            Self::PartialVaultNotCovered => Some(KitAction::Update),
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

    /// Whether this device knows of any kit for this Cube: one on Connect,
    /// one uploaded when the Cube was created, or one saved as a file.
    pub fn has_any_recovery_kit(&self) -> bool {
        self.device_kit_record().has_kit()
    }

    /// Whether the kit uploaded when this Cube was created still stands for
    /// a kit on Connect. Creation records it in
    /// [`Self::creation_recovery_kit`] and sets no presence flag, so until
    /// Connect's status has been reconciled once
    /// ([`Self::recovery_kit_connect_holds_descriptor`] is `None`) that
    /// record is the only sign of the kit. After that the reconciled flag
    /// speaks, so a kit removed later is not counted forever.
    fn has_unreconciled_creation_kit(&self) -> bool {
        self.recovery_kit_connect_holds_descriptor.is_none()
            && self
                .creation_recovery_kit
                .as_ref()
                .is_some_and(|kit| kit.has_seed)
    }

    /// What this device has recorded about this Cube's kits.
    pub fn device_kit_record(&self) -> DeviceKitRecord<'_> {
        DeviceKitRecord {
            connect_kit: self.recovery_kit_password_backed_up
                || self.has_unreconciled_creation_kit(),
            password_descriptor: self
                .recovery_kit_last_backed_up_descriptor_fingerprint
                .as_deref(),
            phone_descriptor: self
                .recovery_kit_last_backed_up_keychain_descriptor_fingerprint
                .as_deref(),
            connect_holds_descriptor: self.recovery_kit_connect_holds_descriptor,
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
        let record = self.device_kit_record();
        KitFacts {
            on_this_device: true,
            has_kit: record.has_kit(),
            has_vault: self.holds_vault(),
            coverage: record.coverage(|_| true),
        }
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

    fn local(has_kit: bool, has_vault: bool, kit_covers_vault: bool) -> KitFacts {
        KitFacts {
            on_this_device: true,
            has_kit,
            has_vault,
            coverage: if kit_covers_vault {
                KitCoverage::Covered
            } else {
                KitCoverage::NotCovered
            },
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

    // The rule, one test per case.

    #[test]
    fn no_kit_reads_no_kit() {
        let badge = kit_badge(local(false, false, false));
        assert_eq!(badge, KitBadge::NoKit);
        assert_eq!(badge.tone(), KitTone::Bad);
        assert_eq!(badge.label(), "No kit");
        assert_eq!(
            badge.settings_line(false),
            Some("If you lose this device, you'd need your recovery phrase to get this Cube back.")
        );
        assert_eq!(badge.settings_action(), Some(KitAction::Create));
        assert_eq!(badge.launcher_hint(false), None);
    }

    #[test]
    fn no_kit_with_a_vault_names_the_descriptor() {
        let badge = kit_badge(local(false, true, false));
        assert_eq!(badge, KitBadge::NoKit);
        assert_eq!(
            badge.settings_line(true),
            Some(
                "If you lose this device, you'd need your recovery phrase and Vault descriptor \
                 to get this Cube back."
            )
        );
        assert_eq!(badge.settings_action(), Some(KitAction::Create));
        // A covering kit cannot exist without a kit.
        assert_eq!(kit_badge(local(false, true, true)), KitBadge::NoKit);
    }

    #[test]
    fn seed_only_kit_and_no_vault_is_a_neutral_partial() {
        let badge = kit_badge(local(true, false, false));
        assert_eq!(badge, KitBadge::PartialNoVault);
        assert_eq!(badge.tone(), KitTone::Neutral);
        assert_eq!(badge.label(), "Partial");
        assert_eq!(
            badge.settings_line(false),
            Some("Master seed only. No Vault yet.")
        );
        assert_eq!(badge.launcher_hint(false), Some("No Vault yet"));
        assert_eq!(badge.settings_action(), None);
    }

    #[test]
    fn vault_added_after_a_seed_only_kit_is_a_warning_partial() {
        let badge = kit_badge(local(true, true, false));
        assert_eq!(badge, KitBadge::PartialVaultNotCovered);
        assert_eq!(badge.tone(), KitTone::Warn);
        assert_eq!(badge.label(), "Partial");
        assert_eq!(
            badge.settings_line(true),
            Some("Doesn't include this Cube's Vault yet.")
        );
        assert_eq!(badge.launcher_hint(false), Some("Vault not in kit"));
        assert_eq!(badge.settings_action(), Some(KitAction::Update));
    }

    #[test]
    fn full_kit_reads_full() {
        let badge = kit_badge(local(true, true, true));
        assert_eq!(badge, KitBadge::Full);
        assert_eq!(badge.tone(), KitTone::Good);
        assert_eq!(badge.label(), "Full");
        assert_eq!(
            badge.settings_line(true),
            Some("Master seed and Vault descriptor")
        );
        assert_eq!(badge.launcher_hint(false), None);
        assert_eq!(badge.settings_action(), None);
    }

    #[test]
    fn descriptor_changed_after_a_full_kit_is_a_warning_partial() {
        // The rule sees a changed descriptor as "no kit covers the Vault".
        assert_eq!(
            kit_badge(local(true, true, false)),
            KitBadge::PartialVaultNotCovered
        );
        // From settings: the file was saved for Vault aaaaaaaa, and the Cube
        // now holds Vault bbbbbbbb.
        let mut cube = with_vault("aaaaaaaa");
        cube.record_recovery_kit_file(1_700_000_000, Some("blob-a".to_string()));
        assert_eq!(cube.recovery_kit_badge(), KitBadge::Full);
        cube.vault_fingerprint = Some("bbbbbbbb".to_string());
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialVaultNotCovered);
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

        // A Vault added after the seed-only file is not covered by it.
        let mut cube = with_vault("aaaaaaaa");
        cube.record_recovery_kit_file(1_700_000_000, None);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialVaultNotCovered);

        // A file holding the Vault's descriptor makes it Full.
        cube.record_recovery_kit_file(1_700_000_100, Some("blob-a".to_string()));
        assert_eq!(cube.recovery_kit_badge(), KitBadge::Full);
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
                has_kit: true,
                has_vault: true,
                coverage: KitCoverage::Covered,
            }),
            KitBadge::NotChecked
        );
    }

    #[test]
    fn unknown_coverage_is_not_checked_only_where_coverage_matters() {
        let unknown = |has_kit, has_vault| {
            kit_badge(KitFacts {
                on_this_device: true,
                has_kit,
                has_vault,
                coverage: KitCoverage::Unknown,
            })
        };
        let badge = unknown(true, true);
        assert_eq!(badge, KitBadge::NotChecked);
        assert_eq!(badge.tone(), KitTone::Muted);
        assert_eq!(badge.launcher_hint(false), Some("Open the Cube to check"));
        assert_eq!(badge.settings_action(), None);
        // With no Vault there is nothing to cover, and with no kit nothing
        // to check.
        assert_eq!(unknown(true, false), KitBadge::PartialNoVault);
        assert_eq!(unknown(false, true), KitBadge::NoKit);
    }

    #[test]
    fn an_imported_wallet_the_kit_does_not_cover_keeps_its_hint() {
        let badge = kit_badge(local(true, true, false));
        assert_eq!(
            badge.launcher_hint(true),
            Some("Needs updating for imported wallet")
        );
        // Only the uncovered Partial has an imported wording.
        assert_eq!(KitBadge::Full.launcher_hint(true), None);
        assert_eq!(KitBadge::NoKit.launcher_hint(true), None);
    }

    #[test]
    fn the_badge_words_are_spanish_on_a_spanish_screen() {
        use coincube_ui::locale::{render_in, Language};
        render_in(Language::Spanish, || {
            assert_eq!(KitBadge::Full.label(), "Completo");
            assert_eq!(KitBadge::PartialNoVault.label(), "Parcial");
            assert_eq!(KitBadge::PartialVaultNotCovered.label(), "Parcial");
            assert_eq!(KitBadge::NoKit.label(), "Sin kit");
            assert_eq!(KitBadge::NotChecked.label(), "Sin comprobar");
            assert_eq!(
                KitBadge::PartialVaultNotCovered.launcher_hint(false),
                Some("El Vault no está en el kit")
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

    // Cubes backed up by an older build.

    #[test]
    fn connect_kits_from_older_builds_read_the_same_or_better() {
        // A password kit with a descriptor, before the presence flag existed.
        let mut cube = with_vault("aaaaaaaa");
        cube.recovery_kit_last_backed_up_descriptor_fingerprint = Some("blob".to_string());
        assert_eq!(cube.recovery_kit_badge(), KitBadge::Full);

        // A phone copy alone.
        let mut cube = with_vault("aaaaaaaa");
        cube.recovery_kit_last_backed_up_keychain_descriptor_fingerprint = Some("blob".to_string());
        assert_eq!(cube.recovery_kit_badge(), KitBadge::Full);

        // A seed-only kit on a Cube with no Vault.
        let mut cube = self::cube();
        cube.recovery_kit_password_backed_up = true;
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialNoVault);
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
        assert_eq!(cube.recovery_kit_connect_holds_descriptor, None);
        assert_eq!(cube.recovery_kit_facts().coverage, KitCoverage::Unknown);
        let badge = cube.recovery_kit_badge();
        assert_eq!(badge, KitBadge::NotChecked);
        assert_eq!(badge.launcher_hint(false), Some("Open the Cube to check"));
        // Neither a false warning nor a false Full.
        assert_ne!(badge, KitBadge::PartialVaultNotCovered);
        assert_ne!(badge, KitBadge::Full);
    }

    #[test]
    fn a_connect_kit_reconciled_true_is_full() {
        let mut cube = kit_made_elsewhere();
        cube.recovery_kit_connect_holds_descriptor = Some(true);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::Full);
        // The answer alone is a sign of a kit: a phone copy made elsewhere
        // sets no presence flag.
        let mut phone_only = with_vault("aaaaaaaa");
        phone_only.recovery_kit_connect_holds_descriptor = Some(true);
        assert_eq!(phone_only.recovery_kit_badge(), KitBadge::Full);
    }

    #[test]
    fn a_connect_kit_reconciled_false_with_a_vault_is_a_warning_partial() {
        let mut cube = kit_made_elsewhere();
        cube.recovery_kit_connect_holds_descriptor = Some(false);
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
    fn an_older_builds_fingerprint_slot_still_reads_full_unreconciled() {
        for phone in [false, true] {
            let mut cube = with_vault("aaaaaaaa");
            if phone {
                cube.recovery_kit_last_backed_up_keychain_descriptor_fingerprint =
                    Some("blob".to_string());
            } else {
                cube.recovery_kit_last_backed_up_descriptor_fingerprint = Some("blob".to_string());
            }
            assert_eq!(cube.recovery_kit_connect_holds_descriptor, None);
            assert_eq!(cube.recovery_kit_facts().coverage, KitCoverage::Covered);
            assert_eq!(cube.recovery_kit_badge(), KitBadge::Full);
        }
    }

    #[test]
    fn a_file_kit_is_never_unknown() {
        // A Cube that never registered has nothing on Connect to check.
        let mut cube = with_vault("aaaaaaaa");
        cube.record_recovery_kit_file(1_700_000_000, None);
        assert_eq!(cube.recovery_kit_connect_holds_descriptor, None);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialVaultNotCovered);
    }

    #[test]
    fn a_live_drift_outranks_a_reconciled_true() {
        let record = DeviceKitRecord {
            connect_kit: true,
            password_descriptor: Some("saved"),
            connect_holds_descriptor: Some(true),
            ..Default::default()
        };
        // The Launcher has no live Vault to compare with.
        assert_eq!(record.coverage(|_| true), KitCoverage::Covered);
        // Settings does, and its verdict wins.
        assert_eq!(record.coverage(|_| false), KitCoverage::NotCovered);
        // One current copy is enough.
        let both = DeviceKitRecord {
            phone_descriptor: Some("current"),
            ..record
        };
        assert_eq!(
            both.coverage(|digest| digest == "current"),
            KitCoverage::Covered
        );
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
        // Reconciled, and the kit is still there: the flag carries it.
        cube.recovery_kit_password_backed_up = true;
        cube.recovery_kit_connect_holds_descriptor = Some(false);
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialNoVault);
        // Removed later: the creation record must not keep it alive.
        cube.recovery_kit_password_backed_up = false;
        assert_eq!(cube.recovery_kit_badge(), KitBadge::NoKit);
    }

    #[test]
    fn settings_written_before_the_reconciled_fact_read_it_as_absent() {
        let mut value = serde_json::to_value(cube()).unwrap();
        let object = value.as_object_mut().unwrap();
        assert!(
            !object.contains_key("recovery_kit_connect_holds_descriptor"),
            "an unset fact writes nothing, so old files round-trip unchanged"
        );
        let read: CubeSettings = serde_json::from_value(value).unwrap();
        assert_eq!(read.recovery_kit_connect_holds_descriptor, None);
        for answer in [true, false] {
            let mut cube = cube();
            cube.recovery_kit_connect_holds_descriptor = Some(answer);
            let json = serde_json::to_string(&cube).unwrap();
            let read: CubeSettings = serde_json::from_str(&json).unwrap();
            assert_eq!(read.recovery_kit_connect_holds_descriptor, Some(answer));
        }
    }
}
