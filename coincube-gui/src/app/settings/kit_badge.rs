//! Whether a Cube's Recovery Kit is Full or Partial, and the record of a kit
//! saved as a file.
//!
//! [`kit_badge`] is the one rule. The Launcher feeds it from `settings.json`
//! alone ([`CubeSettings::recovery_kit_facts`]); Settings › Backup feeds it
//! from Connect's status and the live Vault descriptor when it has them. Both
//! read the answer through [`KitBadge`], so they use the same words.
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
    /// At least one kit holds the Vault's current descriptor.
    pub kit_covers_vault: bool,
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
    /// A Connect Cube that is not on this device.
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
    } else if facts.kit_covers_vault {
        KitBadge::Full
    } else {
        KitBadge::PartialVaultNotCovered
    }
}

impl KitBadge {
    /// The badge for a Connect Cube that is not on this device.
    pub fn remote() -> Self {
        kit_badge(KitFacts {
            on_this_device: false,
            has_kit: false,
            has_vault: false,
            kit_covers_vault: false,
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

    /// Whether this device knows of any kit for this Cube: one on Connect
    /// ([`Self::has_recovery_kit`]) or one saved as a file.
    pub fn has_any_recovery_kit(&self) -> bool {
        self.has_recovery_kit() || self.recovery_kit_file.is_some()
    }

    /// The badge facts as `settings.json` alone knows them, for the Launcher
    /// and for Settings while Connect has not answered.
    ///
    /// "Covers" is the best local signal, not a live check. A Connect or
    /// phone copy counts when this device saved a wallet descriptor to it. A
    /// file counts when it held a wallet descriptor and the Vault has the
    /// fingerprint it had then. A descriptor that changed since is seen for
    /// the file only, and only once the Cube has been opened; Settings checks
    /// every copy against the live Vault.
    pub fn recovery_kit_facts(&self) -> KitFacts {
        let connect_covers = self
            .recovery_kit_last_backed_up_descriptor_fingerprint
            .is_some()
            || self
                .recovery_kit_last_backed_up_keychain_descriptor_fingerprint
                .is_some();
        let file_covers = self
            .recovery_kit_file
            .as_ref()
            .is_some_and(|file| file.holds_descriptor_for(self.vault_fingerprint.as_deref()));
        KitFacts {
            on_this_device: true,
            has_kit: self.has_any_recovery_kit(),
            has_vault: self.holds_vault(),
            kit_covers_vault: connect_covers || file_covers,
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
            kit_covers_vault,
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
                kit_covers_vault: true,
            }),
            KitBadge::NotChecked
        );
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

        // The same kit after a Vault was added: never "No kit".
        let mut cube = with_vault("aaaaaaaa");
        cube.recovery_kit_password_backed_up = true;
        assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialVaultNotCovered);
    }
}
