use coincube_core::miniscript::bitcoin::Network;
use coincube_ui::locale::{render_in, Language};

use super::*;
use crate::app::settings::{VaultIdentity, WalletId};
use crate::app::view::shared::landing::capture;
use crate::home::kit_step::{ConnectCopy, ConnectCopySaved, ConnectRefusal, KitFileSaved};
use crate::services::recovery::{
    kit_file, DescriptorBlobCube, DescriptorBlobSigner, DescriptorBlobVault, PackedKit,
};
use crate::services::unlock::creation_gate;

const STRONG: &str = "maple orbit canyon lantern 27";
const SEED_ONLY_AT: i64 = 1_700_000_000;

/// A Cube with a Vault and the seed-only kit file its creation saved: the
/// warning Partial (a Vault no kit holds).
fn cube_with_new_vault() -> CubeSettings {
    let mut cube =
        CubeSettings::new("Family Cube".to_string(), Network::Bitcoin).with_vault(VaultIdentity {
            wallet_id: WalletId::new("vault".to_string(), Some(1)),
            fingerprint: Some("0a1b2c3d".to_string()),
        });
    cube.record_recovery_kit_file(SEED_ONLY_AT, None);
    cube
}

fn descriptor_for(cube: &CubeSettings) -> DescriptorBlob {
    DescriptorBlob {
        version: BLOB_VERSION,
        cube: DescriptorBlobCube {
            uuid: cube.id.clone(),
            network: settings::network_to_api_string(cube.network),
        },
        vault: DescriptorBlobVault {
            name: "Family Vault".to_string(),
            descriptor: "wsh(sortedmulti(2,[7c3a91e2/48'/0'/0'/2']xpubA/<0;1>/*,[d1f04b77/48'/0'/0'/2']xpubB/<0;1>/*))#q8x3k2lm".to_string(),
            change_descriptor: None,
            signers: vec![DescriptorBlobSigner {
                name: "Laptop".to_string(),
                fingerprint: "7c3a91e2".to_string(),
                xpub: String::new(),
            }],
            birthday: Some(871_000),
        },
    }
}

fn words() -> Zeroizing<Vec<String>> {
    Zeroizing::new(
        coincube_core::signer::MasterSigner::generate(Network::Bitcoin)
            .unwrap()
            .words()
            .iter()
            .map(|w| w.to_string())
            .collect(),
    )
}

/// The open Cube: its data directory with `settings.json`, and its
/// session.
struct Harness {
    _root: tempfile::TempDir,
    cache: Cache,
    cube: CubeSettings,
    client: Option<CoincubeClient>,
    account: Option<u32>,
    server_cube_id: Option<u64>,
    tier: AccountTier,
}

impl Harness {
    /// Free and signed out.
    fn free(cube: CubeSettings) -> Self {
        let root = tempfile::tempdir().unwrap();
        let cache = Cache {
            datadir_path: crate::dir::CoincubeDirectory::new(root.path().to_path_buf()),
            ..Cache::default()
        };
        assert_eq!(cache.chain(), cube.network);
        let dir = cache.datadir_path.network_directory(cache.chain());
        std::fs::create_dir_all(dir.path()).unwrap();
        let saved = settings::Settings {
            cubes: vec![cube.clone()],
            ..Default::default()
        };
        std::fs::write(
            dir.path().join(settings::SETTINGS_FILE_NAME),
            serde_json::to_vec(&saved).unwrap(),
        )
        .unwrap();
        Self {
            _root: root,
            cache,
            cube,
            client: None,
            account: None,
            server_cube_id: None,
            tier: AccountTier::Free,
        }
    }

    /// Pro, signed in as account 7, the Cube on Connect as id 42.
    fn pro(cube: CubeSettings) -> Self {
        Self {
            client: Some(CoincubeClient::new()),
            account: Some(7),
            server_cube_id: Some(42),
            tier: AccountTier::Pro,
            ..Self::free(cube)
        }
    }

    fn ctx(&self) -> VaultKitContext<'_> {
        VaultKitContext {
            cache: &self.cache,
            cube: &self.cube,
            client: self.client.clone(),
            account: self.account,
            server_cube_id: self.server_cube_id,
            tier: self.tier,
        }
    }

    fn kit(&self) -> VaultKit {
        VaultKit::new(&self.cube, descriptor_for(&self.cube)).unwrap()
    }

    fn send(&self, kit: &mut VaultKit, msg: VaultKitMessage) -> Task<Message> {
        kit.update(msg, &self.ctx())
    }

    fn flow(&self, kit: &mut VaultKit, msg: KitFlowMessage) -> Task<Message> {
        self.send(kit, VaultKitMessage::Flow(msg))
    }

    fn rk(&self, kit: &mut VaultKit, msg: RecoveryKitMessage) -> Task<Message> {
        self.send(kit, VaultKitMessage::Kit(msg))
    }

    fn type_password(&self, kit: &mut VaultKit, password: &str, confirm: &str, ack: bool) {
        drop(self.rk(
            kit,
            RecoveryKitMessage::PasswordChanged(Zeroizing::new(password.to_string())),
        ));
        drop(self.rk(
            kit,
            RecoveryKitMessage::ConfirmChanged(Zeroizing::new(confirm.to_string())),
        ));
        drop(self.rk(kit, RecoveryKitMessage::AcknowledgeToggled(ack)));
    }

    /// From the Intro through the password to the seed unlock.
    fn reach_unlock(&self, kit: &mut VaultKit) {
        drop(self.send(kit, VaultKitMessage::Update));
        if kit.step == VaultKitStep::Kit(KitStep::Save) {
            drop(self.flow(kit, KitFlowMessage::SetPassword));
        }
        assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Password));
        self.type_password(kit, STRONG, STRONG, true);
        drop(self.rk(kit, RecoveryKitMessage::SubmitPassword));
        assert_eq!(kit.step, VaultKitStep::Unlock);
    }

    /// The PIN unlock answers with the seed: the seal starts, and its task
    /// is returned.
    fn unlocked(&self, kit: &mut VaultKit) -> Task<Message> {
        let attempt = AppGeneration::next();
        kit.pin_attempt = Some(attempt);
        let task = self.rk(
            kit,
            RecoveryKitMessage::PinVerifiedAttempt(attempt, Ok(words())),
        );
        assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Packing));
        assert!(
            kit.password.is_empty() && kit.confirm.is_empty(),
            "the seal took the password"
        );
        task
    }

    /// Unlocked, with the seal's result injected.
    fn sealed(&self, kit: &mut VaultKit, sealed: Sealed) {
        drop(self.unlocked(kit));
        let generation = kit.flow.generation;
        drop(self.flow(kit, KitFlowMessage::Sealed(generation, Ok(sealed))));
    }

    fn file_saved(&self, kit: &mut VaultKit, result: Result<Option<String>, ()>) -> Vec<Message> {
        let generation = kit.flow.generation;
        drain(self.flow(kit, KitFlowMessage::FileSaved(generation, result)))
    }

    fn connect_saved(
        &self,
        kit: &mut VaultKit,
        result: Result<ConnectCopySaved, ConnectRefusal>,
    ) -> Vec<Message> {
        let generation = kit.flow.generation;
        drain(self.flow(kit, KitFlowMessage::ConnectSaved(generation, result)))
    }

    /// The Cube as `settings.json` now has it.
    fn saved(&self) -> CubeSettings {
        let dir = self
            .cache
            .datadir_path
            .network_directory(self.cache.chain());
        settings::Settings::from_file(&dir)
            .unwrap()
            .cubes
            .into_iter()
            .find(|cube| cube.id == self.cube.id)
            .expect("the Cube is still saved")
    }

    fn settings_bytes(&self) -> Vec<u8> {
        let dir = self
            .cache
            .datadir_path
            .network_directory(self.cache.chain());
        std::fs::read(dir.path().join(settings::SETTINGS_FILE_NAME)).unwrap()
    }
}

/// Run a task to completion and collect what it emitted.
fn drain(task: Task<Message>) -> Vec<Message> {
    use iced_runtime::futures::futures::StreamExt;
    let Some(stream) = iced_runtime::task::into_stream(task) else {
        return Vec::new();
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        stream
            .filter_map(|action| async move {
                match action {
                    iced_runtime::Action::Output(msg) => Some(msg),
                    _ => None,
                }
            })
            .collect::<Vec<_>>()
            .await
    })
}

/// A real seal for `cube`, with or without the Vault descriptor, for the
/// tests that inject it.
fn packed(cube: &CubeSettings, connect_id: Option<u64>, full: bool) -> PackedKit {
    let seed = SeedBlob {
        version: BLOB_VERSION,
        cube: SeedBlobCube {
            uuid: cube.id.clone(),
            name: cube.name.clone(),
            network: settings::network_to_api_string(cube.network),
            created_at: chrono::Utc::now().to_rfc3339(),
            lightning_address: None,
        },
        mnemonic: SeedBlobMnemonic {
            phrase: words().join(" "),
            language: "en".to_string(),
        },
    };
    let id = match connect_id {
        Some(id) => crate::services::recovery::KitCubeId::Connect(id),
        None => crate::services::recovery::KitCubeId::Local(&cube.id),
    };
    let wallet = full.then(|| RecoveredWalletBlob::Vault(descriptor_for(cube)));
    kit_file::pack(
        &seed,
        wallet.as_ref(),
        &Zeroizing::new(STRONG.to_string()),
        id,
        chrono::Utc::now(),
    )
    .unwrap()
}

/// A full kit sealed for Connect id 42 by account 7, shared by the Connect
/// tests (each Cube's id differs, so it is sealed per Cube).
fn connect_sealed(cube: &CubeSettings) -> Sealed {
    Sealed {
        kit: packed(cube, Some(42), true),
        registration: Some((7, 42)),
        connect_unreachable: false,
    }
}

fn connect_ok(has_descriptor: bool) -> Result<ConnectCopySaved, ConnectRefusal> {
    Ok(ConnectCopySaved {
        evidence: creation_gate::CreationRecoveryKit {
            at: SEED_ONLY_AT + 10,
            cube_id: 42,
            has_seed: true,
        },
        has_descriptor,
    })
}

fn is_saved(messages: &[Message]) -> bool {
    matches!(messages, [Message::SettingsSaved])
}

/// Free and signed out: the password, the PIN unlock, the real seal of the
/// seed and the Vault descriptor, the file. Both parts open under the one
/// password, and the badge reads Full at once.
#[test]
fn an_update_saved_as_a_file_reads_full() {
    let h = Harness::free(cube_with_new_vault());
    assert_eq!(
        h.cube.recovery_kit_badge(),
        KitBadge::PartialVaultNotCovered
    );
    let mut kit = h.kit();
    h.reach_unlock(&mut kit);
    for msg in drain(h.unlocked(&mut kit)) {
        let Message::View(view::Message::VaultKit(msg)) = msg else {
            panic!("unexpected {:?}", msg);
        };
        drop(h.send(&mut kit, msg));
    }
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::File));
    let sealed = kit.flow.sealed.as_ref().expect("sealed");
    assert!(sealed.registration.is_none(), "no Connect call signed out");
    assert_eq!(
        sealed.kit.header().cube_id,
        h.cube.id,
        "sealed to the local id"
    );
    assert!(sealed.kit.header().includes_wallet_descriptor);

    // Both encrypted parts open under the one password.
    let bytes = sealed.kit.to_file_bytes().unwrap();
    let opened = kit_file::unpack(&bytes, &Zeroizing::new(STRONG.to_string())).unwrap();
    assert_eq!(opened.seed.cube.uuid, h.cube.id);
    assert_eq!(opened.seed.mnemonic.phrase.split(' ').count(), 12);
    match opened.wallet {
        Some(RecoveredWalletBlob::Vault(blob)) => {
            assert_eq!(
                blob.vault.descriptor,
                descriptor_for(&h.cube).vault.descriptor
            )
        }
        other => panic!("expected the Vault descriptor, got {:?}", other.is_some()),
    }
    assert!(kit_file::unpack(&bytes, &Zeroizing::new("another password 99".into())).is_err());

    // Nothing is recorded before the file is saved.
    drop(h.flow(&mut kit, KitFlowMessage::Continue));
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::File));
    drop(h.flow(&mut kit, KitFlowMessage::SaveFile));
    assert!(kit.flow.file_busy);
    assert!(is_saved(
        &h.file_saved(&mut kit, Ok(Some("USB Drive/COINCUBE".into())))
    ));

    let saved = h.saved();
    let file = saved
        .recovery_kit_file
        .as_ref()
        .expect("the file is recorded");
    assert_eq!(
        file.descriptor_fingerprint.as_deref(),
        Some(kit.fingerprint.as_str())
    );
    assert_eq!(
        file.descriptor_fingerprint,
        recovery_kit::descriptor_blob_fingerprint(&descriptor_for(&h.cube)),
        "the digest Settings compares with the live Vault"
    );
    assert_eq!(file.vault_fingerprint.as_deref(), Some("0a1b2c3d"));
    assert_eq!(saved.recovery_kit_badge(), KitBadge::Full, "Full at once");
    assert!(!saved.recovery_kit_password_backed_up, "no Connect record");

    let shown = inspect(&kit, &h, "file-saved", false);
    assert!(shown.contains("You can delete your old kit file now. It doesn't include the Vault."));
    drop(h.flow(&mut kit, KitFlowMessage::Continue));
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Done));
    drop(h.flow(&mut kit, KitFlowMessage::OpenCube));
    assert!(kit.closed());
}

/// Pro, signed in: one seal serves Connect and the file. The Connect copy
/// is recorded as the Settings upload records one, then the file.
#[test]
fn a_connect_copy_then_a_file_are_both_recorded() {
    let h = Harness::pro(cube_with_new_vault());
    let mut kit = h.kit();
    drop(h.send(&mut kit, VaultKitMessage::Update));
    assert_eq!(
        kit.step,
        VaultKitStep::Kit(KitStep::Save),
        "Pro leads with Save"
    );
    h.reach_unlock(&mut kit);
    let sealed = connect_sealed(&h.cube);
    let parts = sealed.kit.connect_parts().unwrap();
    assert!(
        parts.encrypted_wallet_descriptor().is_some() && !parts.encrypted_cube_seed().is_empty()
    );
    h.sealed(&mut kit, sealed);
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Keep));

    drop(h.flow(&mut kit, KitFlowMessage::SaveToConnect));
    assert_eq!(kit.flow.connect, ConnectCopy::Saving);
    // Nothing else moves while it is in flight.
    drop(h.flow(&mut kit, KitFlowMessage::SaveFile));
    assert!(!kit.flow.file_busy);
    assert!(is_saved(&h.connect_saved(&mut kit, connect_ok(true))));
    let saved = h.saved();
    assert!(saved.recovery_kit_password_backed_up);
    assert_eq!(
        saved.recovery_kit_connect_holds,
        Some(ConnectKitHolds::SeedAndDescriptor)
    );
    assert_eq!(
        saved
            .recovery_kit_last_backed_up_descriptor_fingerprint
            .as_deref(),
        Some(kit.fingerprint.as_str())
    );

    drop(h.flow(&mut kit, KitFlowMessage::Continue));
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Save));
    drop(h.flow(&mut kit, KitFlowMessage::ChooseWhereToKeep));
    drop(h.flow(&mut kit, KitFlowMessage::SaveFile));
    assert!(is_saved(
        &h.file_saved(&mut kit, Ok(Some("Backups".into())))
    ));
    drop(h.flow(&mut kit, KitFlowMessage::Continue));
    drop(h.flow(&mut kit, KitFlowMessage::Continue));
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Done));
    let saved = h.saved();
    assert_eq!(
        saved
            .recovery_kit_file
            .as_ref()
            .and_then(|f| f.descriptor_fingerprint.as_deref()),
        Some(kit.fingerprint.as_str())
    );
    assert_eq!(saved.recovery_kit_badge(), KitBadge::Full);
}

/// Skipped: nothing is written, the Vault is untouched, and the Cube stays
/// the warning Partial until Settings updates its kit.
#[test]
fn skipping_writes_nothing_and_the_cube_stays_partial() {
    let h = Harness::pro(cube_with_new_vault());
    let before = h.settings_bytes();
    let mut kit = h.kit();
    drop(h.send(&mut kit, VaultKitMessage::Skip));
    assert_eq!(kit.step, VaultKitStep::Skip, "skip asks once");
    let shown = inspect(&kit, &h, "skip", false);
    assert!(shown.contains("Skip updating your kit?"));
    assert!(shown.contains("Update Recovery Kit"));
    drop(h.send(&mut kit, VaultKitMessage::ConfirmSkip));
    assert!(kit.closed());
    assert_eq!(h.settings_bytes(), before, "records unchanged");

    // The header's close control: from the Intro it asks the skip question,
    // and on that question it leaves, writing nothing.
    let mut kit = h.kit();
    drop(h.send(&mut kit, VaultKitMessage::Close));
    assert_eq!(kit.step, VaultKitStep::Skip, "close asks once");
    assert!(!kit.closed());
    drop(h.send(&mut kit, VaultKitMessage::Close));
    assert!(kit.closed(), "close on the skip question leaves");
    assert_eq!(h.settings_bytes(), before, "records unchanged");
    let saved = h.saved();
    assert_eq!(saved.recovery_kit_badge(), KitBadge::PartialVaultNotCovered);
    assert_eq!(saved.recovery_kit_badge().tone(), settings::KitTone::Warn);
    assert!(saved.holds_vault(), "the Vault stays");

    // Skipping mid-flow is the same: the password is scrubbed, nothing is
    // written.
    let mut kit = h.kit();
    drop(h.send(&mut kit, VaultKitMessage::Update));
    drop(h.flow(&mut kit, KitFlowMessage::SetPassword));
    h.type_password(&mut kit, STRONG, STRONG, true);
    drop(h.rk(&mut kit, RecoveryKitMessage::Cancel));
    assert!(kit.password.is_empty() && kit.confirm.is_empty());
    drop(h.flow(&mut kit, KitFlowMessage::Back));
    assert_eq!(kit.step, VaultKitStep::Intro);
    drop(h.send(&mut kit, VaultKitMessage::Skip));
    drop(h.send(&mut kit, VaultKitMessage::ConfirmSkip));
    assert!(kit.closed());
    assert_eq!(h.settings_bytes(), before);
}

/// Connect held an older, seed-only copy: the update replaces it with the
/// seed and the Vault descriptor in one upsert, and the badge reads Full. A
/// seed-only kit is never sent over it.
#[test]
fn a_connect_copy_replaces_an_older_seed_only_copy() {
    let mut cube = cube_with_new_vault();
    cube.recovery_kit_file = None;
    cube.recovery_kit_password_backed_up = true;
    cube.recovery_kit_connect_holds = Some(ConnectKitHolds::Seed);
    assert_eq!(cube.recovery_kit_badge(), KitBadge::PartialVaultNotCovered);
    let h = Harness::pro(cube);
    let mut kit = h.kit();
    assert!(kit.connect_had_kit && kit.had_password_kit);
    drop(h.send(&mut kit, VaultKitMessage::Update));
    let shown = inspect(&kit, &h, "save-update", false);
    assert!(shown.contains("Each kit you update will include your Vault."));
    assert!(
        shown.contains("Update"),
        "the kit it already has leads with Update"
    );
    h.reach_unlock(&mut kit);

    // A seed-only seal is refused: nothing is sent over the copy.
    let mut seed_only = connect_sealed(&h.cube);
    seed_only.kit = packed(&h.cube, Some(42), false);
    let mut guard = KitFlow::full();
    guard.sealed = Some(seed_only);
    assert!(guard.begin_connect_copy(h.client.clone()).is_none());
    assert_eq!(guard.connect, ConnectCopy::NotSaved);
    assert!(guard.begin_file_save("kit.cubekit".into()).is_none());

    h.sealed(&mut kit, connect_sealed(&h.cube));
    assert!(inspect(&kit, &h, "keep-update", false).contains("Update"));
    drop(h.flow(&mut kit, KitFlowMessage::SaveToConnect));
    // Accepted without the Vault: not this update.
    assert!(h
        .connect_saved(&mut kit, Err(ConnectRefusal::Unreachable))
        .is_empty());
    assert_eq!(kit.flow.connect, ConnectCopy::Failed);
    assert_eq!(
        h.saved().recovery_kit_connect_holds,
        Some(ConnectKitHolds::Seed)
    );
    drop(h.flow(&mut kit, KitFlowMessage::SaveToConnect));
    assert!(is_saved(&h.connect_saved(&mut kit, connect_ok(true))));
    let saved = h.saved();
    assert_eq!(
        saved.recovery_kit_connect_holds,
        Some(ConnectKitHolds::SeedAndDescriptor)
    );
    assert_eq!(saved.recovery_kit_badge(), KitBadge::Full);
}

/// No free kit slot: the plan's limit shows, Connect isn't tried again,
/// nothing is recorded for Connect, and the file still saves.
#[test]
fn no_free_slot_still_saves_the_file() {
    let h = Harness::pro(cube_with_new_vault());
    let mut kit = h.kit();
    h.reach_unlock(&mut kit);
    h.sealed(&mut kit, connect_sealed(&h.cube));
    drop(h.flow(&mut kit, KitFlowMessage::SaveToConnect));
    let before = h.settings_bytes();
    assert!(h
        .connect_saved(&mut kit, Err(ConnectRefusal::SlotsFull))
        .is_empty());
    assert_eq!(kit.flow.connect, ConnectCopy::SlotsFull);
    assert_eq!(h.settings_bytes(), before);
    drop(h.flow(&mut kit, KitFlowMessage::SaveToConnect));
    assert_eq!(kit.flow.connect, ConnectCopy::SlotsFull, "not retried");
    assert!(inspect(&kit, &h, "slots", false)
        .contains("All 3 of your Connect kit slots on Bitcoin mainnet are in use."));
    drop(h.flow(&mut kit, KitFlowMessage::SaveFile));
    assert!(is_saved(
        &h.file_saved(&mut kit, Ok(Some("Backups".into())))
    ));
    let saved = h.saved();
    assert_eq!(saved.recovery_kit_badge(), KitBadge::Full);
    assert!(!saved.recovery_kit_password_backed_up);

    // The header's close control leaves from Keep once a copy is saved: the
    // record is already written, and the step is not Done.
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Keep));
    let recorded = h.settings_bytes();
    drop(h.send(&mut kit, VaultKitMessage::Close));
    assert!(kit.closed(), "close leaves once a copy is saved");
    assert_eq!(h.settings_bytes(), recorded, "closing writes nothing more");
}

/// The save dialog cancelled, or the write failed: nothing is recorded, and
/// the failure shows the design's line.
#[test]
fn a_cancelled_dialog_or_failed_write_records_nothing() {
    let h = Harness::free(cube_with_new_vault());
    let before = h.settings_bytes();
    let mut kit = h.kit();
    h.reach_unlock(&mut kit);
    h.sealed(
        &mut kit,
        Sealed {
            kit: packed(&h.cube, None, true),
            registration: None,
            connect_unreachable: false,
        },
    );
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::File));
    drop(h.flow(&mut kit, KitFlowMessage::SaveFile));
    assert!(h.file_saved(&mut kit, Ok(None)).is_empty());
    assert!(!kit.flow.file_busy && !kit.flow.file_error);
    assert_eq!(h.settings_bytes(), before);

    drop(h.flow(&mut kit, KitFlowMessage::SaveFile));
    assert!(h.file_saved(&mut kit, Err(())).is_empty());
    assert!(kit.flow.file_error);
    assert_eq!(h.settings_bytes(), before);
    assert!(inspect(&kit, &h, "save-err", false).contains("Choose another folder and try again."));
    drop(h.flow(&mut kit, KitFlowMessage::Continue));
    assert_eq!(
        kit.step,
        VaultKitStep::Kit(KitStep::File),
        "no file, no Continue"
    );
    assert_eq!(
        h.saved().recovery_kit_badge(),
        KitBadge::PartialVaultNotCovered
    );
}

/// Weak and mismatched passwords never reach the seed unlock; the rule is
/// the Settings one.
#[test]
fn weak_or_mismatched_passwords_never_unlock_the_seed() {
    let h = Harness::free(cube_with_new_vault());
    let mut kit = h.kit();
    drop(h.send(&mut kit, VaultKitMessage::Update));
    for (password, confirm, ack) in [
        ("aaaaaaaaaaaa", "aaaaaaaaaaaa", true),
        ("short Pw9!", "short Pw9!", true),
        (STRONG, "maple orbit canyon lantern 28", true),
        (STRONG, STRONG, false),
    ] {
        h.type_password(&mut kit, password, confirm, ack);
        drop(h.rk(&mut kit, RecoveryKitMessage::SubmitPassword));
        assert_eq!(
            kit.step,
            VaultKitStep::Kit(KitStep::Password),
            "{password:?}/{confirm:?}/{ack}"
        );
    }
    h.type_password(&mut kit, "aaaaaaaaaaaa", "aaaaaaaaaaaa", true);
    let weak = inspect(&kit, &h, "weak", false);
    assert!(weak.contains("Too weak. Make it longer or add words."));
    assert!(weak.contains("Enter a recovery password"));
    assert!(weak.contains("Use your current recovery password or a new one."));
    h.type_password(&mut kit, STRONG, "maple", true);
    assert!(inspect(&kit, &h, "mismatch", false).contains("Passwords don't match."));
    drop(h.rk(&mut kit, RecoveryKitMessage::Cancel));
    assert_eq!(kit.step, VaultKitStep::Intro);
    assert!(kit.password.is_empty() && kit.confirm.is_empty() && !kit.acknowledged);
}

/// A wrong PIN stays on the unlock with its line; a stale answer is
/// dropped; Cancel scrubs the password and the PIN.
#[test]
fn a_wrong_pin_or_a_cancel_never_seals() {
    let h = Harness::free(cube_with_new_vault());
    let mut kit = h.kit();
    h.reach_unlock(&mut kit);
    let attempt = AppGeneration::next();
    kit.pin_attempt = Some(attempt);
    drop(h.rk(
        &mut kit,
        RecoveryKitMessage::PinVerifiedAttempt(
            attempt,
            Err("Incorrect PIN. Please try again.".into()),
        ),
    ));
    assert_eq!(kit.step, VaultKitStep::Unlock);
    assert_eq!(
        kit.pin_error.as_deref(),
        Some("Incorrect PIN. Please try again.")
    );
    assert!(!kit.password.is_empty(), "the password waits for the seal");
    drop(h.rk(
        &mut kit,
        RecoveryKitMessage::PinVerifiedAttempt(AppGeneration::next(), Ok(words())),
    ));
    assert_eq!(kit.step, VaultKitStep::Unlock, "a stale answer is dropped");
    assert!(kit.flow.sealed.is_none());
    drop(h.rk(&mut kit, RecoveryKitMessage::Cancel));
    assert_eq!(kit.step, VaultKitStep::Intro);
    assert!(kit.password.is_empty() && kit.pin.value().is_empty());
    let shown = format!("{:?}", kit);
    assert!(!shown.contains(STRONG));
}

/// The step's screens as the open Cube draws them at 1024×768.
fn inspect(kit: &VaultKit, h: &Harness, scenario: &str, light: bool) -> capture::Inspection {
    let (appearance, theme) = if light {
        ("light", theme::Theme::light())
    } else {
        ("dark", theme::Theme::dark())
    };
    let connect_able = h.ctx().connect_able();
    capture::inspect_full_window(
        scenario,
        kit.view(
            &h.cube.name,
            None,
            h.cube.network,
            h.tier,
            connect_able,
            light,
        ),
        (1024, 768),
        appearance,
        theme,
    )
}

fn fits(name: &str, shown: &capture::Inspection) {
    for (value, bounds) in &shown.text {
        assert!(
            bounds.y + bounds.height <= 768.0 + 0.5,
            "{}: {:?} at {:?} is below a 768px window",
            name,
            value,
            bounds
        );
    }
}

/// A screen to draw: its name, its Cube, the step, and strings it shows in
/// English and in Spanish.
type Screen<'a> = (&'a str, &'a Harness, VaultKit, &'a [&'a str], &'a [&'a str]);

/// Every state of the step, English and Spanish, fits a 1024×768 window in
/// both themes, with the design's strings.
#[test]
fn every_update_screen_fits_and_reads_in_english_and_spanish() {
    let free = Harness::free(cube_with_new_vault());
    let pro = Harness::pro(cube_with_new_vault());
    let mut screens: Vec<Screen> = Vec::new();

    screens.push((
        "intro",
        &free,
        free.kit(),
        &[
            "New Vault · Recovery Kit",
            "Update your Recovery Kit",
            "Your new Vault isn't in your Recovery Kit yet.",
            "Skip for now",
            "Update Recovery Kit",
            "Partial",
            "Full",
        ],
        &[
            "Nuevo Vault · Kit de recuperación",
            "Actualiza tu Kit de recuperación",
            "Omitir por ahora",
            "Actualizar Kit de recuperación",
        ],
    ));
    let mut skip = free.kit();
    skip.step = VaultKitStep::Skip;
    screens.push((
        "skip",
        &free,
        skip,
        &[
            "Skip updating your kit?",
            "Your kit won't bring back this Vault. You can update it later in Settings › Backup.",
            "Skip",
        ],
        &["¿Omitir la actualización del kit?", "Omitir"],
    ));
    let mut save = pro.kit();
    drop(pro.send(&mut save, VaultKitMessage::Update));
    screens.push((
        "save",
        &pro,
        save,
        &[
            "Update your Recovery Kit",
            "Each kit you update will include your Vault.",
            "Master seed and Vault descriptor · Bitcoin mainnet",
            "Update at least one kit to continue.",
        ],
        &[
            "Cada kit que actualices incluirá tu Vault.",
            "Actualiza al menos un kit para continuar.",
        ],
    ));
    let mut password = free.kit();
    drop(free.send(&mut password, VaultKitMessage::Update));
    free.type_password(&mut password, "aaaaaaaaaaaa", "aaaaaaaaaaab", false);
    screens.push((
        "password",
        &free,
        password,
        &[
            "Step 1 of 2",
            "Enter a recovery password",
            "Use your current recovery password or a new one.",
            "Update Recovery Kit",
        ],
        &["Ingresa una contraseña de recuperación", "Paso 1 de 2"],
    ));
    let mut unlock = free.kit();
    free.reach_unlock(&mut unlock);
    screens.push((
        "unlock-pin",
        &free,
        unlock,
        &[
            "Confirm your Cube PIN",
            "Your PIN unlocks this Cube's master seed for the kit.",
            "Unlock",
            "Cancel",
        ],
        &["Confirma el PIN de tu Cube", "Desbloquear"],
    ));
    let mut passkey = free.kit();
    passkey.passkey = true;
    passkey.step = VaultKitStep::Unlock;
    passkey.pin_error = Some(crate::services::passkey::PasskeyError::Cancelled.user_message());
    screens.push((
        "unlock-passkey",
        &free,
        passkey,
        &["Confirm with your passkey", "Try again"],
        &["Confirma con tu llave de acceso", "Reintentar"],
    ));
    let mut packing = free.kit();
    packing.step = VaultKitStep::Kit(KitStep::Packing);
    screens.push((
        "packing",
        &free,
        packing,
        &["Updating your Recovery Kit…", "This takes a moment."],
        &["Actualizando tu Kit de recuperación…"],
    ));
    let mut keep = pro.kit();
    keep.flow.connect_plan = true;
    keep.flow.sealed = Some(connect_sealed(&pro.cube));
    keep.step = VaultKitStep::Kit(KitStep::Keep);
    keep.flow.file = Some(KitFileSaved {
        at: 1,
        folder: "USB Drive/COINCUBE".into(),
    });
    keep.flow.connect = ConnectCopy::SlotsFull;
    screens.push((
        "keep",
        &pro,
        keep,
        &[
            "Step 2 of 2",
            "Keep your Password Recovery Kit",
            "Master seed and Vault descriptor",
            "All 3 of your Connect kit slots on Bitcoin mainnet are in use.",
            "You can delete your old kit file now. It doesn't include the Vault.",
        ],
        &[
            "Semilla maestra y descriptor del Vault",
            "Ya puedes eliminar tu archivo del kit anterior. No incluye el Vault.",
        ],
    ));
    let mut file = free.kit();
    file.flow.sealed = Some(Sealed {
        kit: packed(&free.cube, None, true),
        registration: None,
        connect_unreachable: false,
    });
    file.flow.file = Some(KitFileSaved {
        at: 1,
        folder: "USB Drive/COINCUBE".into(),
    });
    file.step = VaultKitStep::Kit(KitStep::File);
    screens.push((
        "file-saved",
        &free,
        file,
        &[
            "Save your Recovery Kit",
            "Saved to USB Drive/COINCUBE.",
            "You can delete your old kit file now. It doesn't include the Vault.",
            "Full",
        ],
        &["Guardado en USB Drive/COINCUBE.", "Completo"],
    ));
    let mut done = free.kit();
    done.flow.file = Some(KitFileSaved {
        at: 1,
        folder: "x".into(),
    });
    done.step = VaultKitStep::Kit(KitStep::Done);
    screens.push((
        "done",
        &free,
        done,
        &[
            "Your Recovery Kit is up to date",
            "Master seed and Vault descriptor",
            "Saved as a file",
            "Done",
            "Full",
        ],
        &["Tu Kit de recuperación está al día", "Listo", "Completo"],
    ));

    check_screens(&screens);
}

/// Each screen shows its strings in English and in Spanish, in both themes,
/// fits 1024×768, and shows no English on the Spanish screen.
fn check_screens(screens: &[Screen]) {
    for (name, h, kit, english, spanish) in screens {
        for light in [false, true] {
            let shown = inspect(kit, h, name, light);
            for text in *english {
                assert!(shown.contains(text), "{}: missing {:?}", name, text);
            }
            fits(name, &shown);
            let shown = render_in(Language::Spanish, || inspect(kit, h, name, light));
            for text in *spanish {
                assert!(shown.contains(text), "{} (es): missing {:?}", name, text);
            }
            fits(name, &shown);
            shown.assert_spanish(name);
        }
    }
}

fn signer_fingerprint() -> coincube_core::miniscript::bitcoin::bip32::Fingerprint {
    coincube_core::miniscript::bitcoin::bip32::Fingerprint::from([1, 2, 3, 4])
}

/// A Cube with a Vault and no kit anywhere: its badge is No kit.
fn cube_with_no_kit() -> CubeSettings {
    let mut cube = cube_with_new_vault();
    cube.recovery_kit_file = None;
    assert_eq!(cube.recovery_kit_badge(), KitBadge::NoKit);
    cube
}

/// Item 1: the old-file note is said only when an older kit file is on
/// record, not for a Cube whose only kit is on Connect or that had none.
#[test]
fn the_old_file_note_needs_an_older_file() {
    let mut connect_only = cube_with_new_vault();
    connect_only.recovery_kit_file = None;
    connect_only.recovery_kit_password_backed_up = true;
    connect_only.recovery_kit_connect_holds = Some(ConnectKitHolds::Seed);
    let note = "You can delete your old kit file now. It doesn't include the Vault.";
    for (cube, shown) in [
        (cube_with_new_vault(), true),
        (connect_only, false),
        (cube_with_no_kit(), false),
    ] {
        let h = Harness::free(cube);
        let mut kit = h.kit();
        assert_eq!(kit.had_file, shown);
        kit.flow.sealed = Some(Sealed {
            kit: packed(&h.cube, None, true),
            registration: None,
            connect_unreachable: false,
        });
        kit.flow.file = Some(KitFileSaved {
            at: 1,
            folder: "Backups".into(),
        });
        kit.step = VaultKitStep::Kit(KitStep::File);
        for light in [false, true] {
            assert_eq!(inspect(&kit, &h, "old-file", light).contains(note), shown);
            assert_eq!(
                render_in(Language::Spanish, || inspect(&kit, &h, "old-file", light))
                    .contains("Ya puedes eliminar tu archivo del kit anterior."),
                shown
            );
        }
        kit.step = VaultKitStep::Kit(KitStep::Keep);
        assert_eq!(
            inspect(&kit, &h, "old-file-keep", false).contains(note),
            shown
        );
    }
}

/// Item 2: a Cube with no kit is offered the step with the create
/// wording, a No kit to Full change, and a skip question true for it.
#[test]
fn a_cube_with_no_kit_reads_create_not_update() {
    let free = Harness::free(cube_with_no_kit());
    let pro = Harness::pro(cube_with_no_kit());
    assert!(!free.kit().had_kit);
    let mut screens: Vec<Screen> = Vec::new();
    screens.push((
        "no-kit-intro",
        &free,
        free.kit(),
        &[
            "New Vault · Recovery Kit",
            "Create your Recovery Kit",
            "Brings this Cube back if you lose this device.",
            "No kit",
            "Full",
            "Skip for now",
            "Choose a password",
        ],
        &[
            "Crea tu Kit de recuperación",
            "Recupera este Cube si pierdes este dispositivo.",
            "Sin kit",
            "Elige una contraseña",
        ],
    ));
    let mut skip = free.kit();
    skip.step = VaultKitStep::Skip;
    screens.push((
        "no-kit-skip",
        &free,
        skip,
        &[
            "Skip for now",
            "If you lose this device, you'd need your recovery phrase and Vault descriptor to get this Cube back.",
            "Skip",
        ],
        &["Omitir por ahora", "Si pierdes este dispositivo"],
    ));
    let mut save = pro.kit();
    drop(pro.send(&mut save, VaultKitMessage::Update));
    assert_eq!(save.step, VaultKitStep::Kit(KitStep::Save));
    screens.push((
        "no-kit-save",
        &pro,
        save,
        &[
            "Save your Recovery Kit",
            "COINCUBE can't open your kits.",
            "Set password…",
            "No kit",
            "Save one kit to continue.",
        ],
        &[
            "Guarda tu Kit de recuperación",
            "Definir contraseña…",
            "Sin kit",
        ],
    ));
    let mut password = free.kit();
    drop(free.send(&mut password, VaultKitMessage::Update));
    screens.push((
        "no-kit-password",
        &free,
        password,
        &["Choose a recovery password", "Create Recovery Kit"],
        &[
            "Elige una contraseña de recuperación",
            "Crear Kit de recuperación",
        ],
    ));
    let mut done = free.kit();
    done.flow.file = Some(KitFileSaved {
        at: 1,
        folder: "x".into(),
    });
    done.step = VaultKitStep::Kit(KitStep::Done);
    screens.push((
        "no-kit-done",
        &free,
        done,
        &[
            "Your Recovery Kit is ready",
            "Master seed and Vault descriptor",
            "Done",
            "Full",
        ],
        &["Tu Kit de recuperación está listo", "Listo"],
    ));
    for (name, h, kit, _, _) in &screens {
        let shown = inspect(kit, h, name, false);
        for wrong in [
            "Update your Recovery Kit",
            "Your new Vault isn't in your Recovery Kit yet.",
            "Your kit won't bring back this Vault.",
            "Skip updating your kit?",
            "Partial",
            "Update Recovery Kit",
        ] {
            assert!(!shown.contains(wrong), "{}: shows {:?}", name, wrong);
        }
    }
    check_screens(&screens);
}

/// Item 5: the offer judges the kits against this Vault's own fingerprint.
/// A Full kit of an earlier Vault reads Full in the Launcher, yet does not
/// cover the new Vault, so the step is offered; a kit that holds this very
/// descriptor turns it away.
#[test]
fn the_offer_tells_an_old_vault_from_the_new_one() {
    let mut old_vault = cube_with_new_vault();
    old_vault.master_signer_fingerprint = Some(signer_fingerprint());
    old_vault.recovery_kit_file = None;
    old_vault.recovery_kit_password_backed_up = true;
    old_vault.recovery_kit_connect_holds = Some(ConnectKitHolds::SeedAndDescriptor);
    old_vault.recovery_kit_last_backed_up_descriptor_fingerprint =
        Some("an-earlier-vault".to_string());
    assert_eq!(
        old_vault.recovery_kit_badge(),
        KitBadge::Full,
        "the badge rule is unchanged"
    );
    let offered = VaultKit::for_vault(&old_vault, descriptor_for(&old_vault)).expect("offered");
    assert!(offered.had_kit);

    let mut covered = old_vault.clone();
    covered.recovery_kit_last_backed_up_descriptor_fingerprint = Some(offered.fingerprint.clone());
    assert!(VaultKit::for_vault(&covered, descriptor_for(&covered)).is_none());

    let mut file_covered = cube_with_new_vault();
    file_covered.master_signer_fingerprint = Some(signer_fingerprint());
    // Each Cube's descriptor blob names its own id, so its own digest.
    let own = VaultKit::new(&file_covered, descriptor_for(&file_covered))
        .unwrap()
        .fingerprint;
    file_covered.record_recovery_kit_file(SEED_ONLY_AT, Some(own));
    assert!(VaultKit::for_vault(&file_covered, descriptor_for(&file_covered)).is_none());
    let mut old_file = file_covered.clone();
    old_file.record_recovery_kit_file(SEED_ONLY_AT, Some("an-earlier-vault".to_string()));
    assert!(VaultKit::for_vault(&old_file, descriptor_for(&old_file)).is_some());

    let mut seed_only = cube_with_new_vault();
    seed_only.master_signer_fingerprint = Some(signer_fingerprint());
    assert!(VaultKit::for_vault(&seed_only, descriptor_for(&seed_only)).is_some());
    // No seed to seal: nothing to offer.
    assert!(VaultKit::for_vault(
        &cube_with_new_vault(),
        descriptor_for(&cube_with_new_vault())
    )
    .is_none());
}

/// Item 6: the PIN's missing-digits line is shown in the reader's language.
#[test]
fn the_missing_pin_digits_line_is_localized() {
    let h = Harness::free(cube_with_new_vault());
    let mut kit = h.kit();
    h.reach_unlock(&mut kit);
    drop(h.rk(&mut kit, RecoveryKitMessage::VerifyPin));
    assert!(kit.pin_attempt.is_none(), "no attempt with a short PIN");
    assert!(inspect(&kit, &h, "pin-short", false).contains("Please enter all 4 PIN digits"));
    let shown = render_in(Language::Spanish, || inspect(&kit, &h, "pin-short", false));
    assert!(shown.contains("Ingresa los 4 dígitos del PIN"));
    shown.assert_spanish("pin-short");
}

/// Item 7: Connect accepting the upsert without the Vault descriptor is a
/// failure, recorded nowhere; a reply with both parts is a saved copy. The
/// request carries both parts.
#[test]
fn a_connect_reply_without_the_descriptor_is_a_failure() {
    use httpmock::{Method as MockMethod, MockServer};
    for keeps_descriptor in [false, true] {
        let server = MockServer::start();
        let put = server.mock(|when, then| {
            when.method(MockMethod::PUT)
                .path("/api/v1/connect/cubes/42/recovery-kit")
                .body_contains("encryptedCubeSeed")
                .body_contains("encryptedWalletDescriptor");
            then.status(200)
                .header("content-type", "application/json")
                .json_body(serde_json::json!({
                    "success": true,
                    "data": {
                        "id": 5,
                        "cubeId": 42,
                        "encryptedCubeSeed": "CIPHER_S",
                        "encryptedWalletDescriptor": if keeps_descriptor { "CIPHER_D" } else { "" },
                        "encryptionScheme": "aes-256-gcm",
                        "createdAt": "2026-12-03T00:00:00Z",
                        "updatedAt": "2026-12-03T00:01:00Z"
                    }
                }));
        });
        let mut h = Harness::pro(cube_with_new_vault());
        h.client = Some(CoincubeClient::for_test(server.base_url()));
        let before = h.settings_bytes();
        let mut kit = h.kit();
        h.reach_unlock(&mut kit);
        h.sealed(&mut kit, connect_sealed(&h.cube));
        let replies = drain(h.flow(&mut kit, KitFlowMessage::SaveToConnect));
        put.assert();
        let [Message::View(view::Message::VaultKit(reply))] = replies.as_slice() else {
            panic!("expected one reply, got {:?}", replies);
        };
        let recorded = drain(h.send(&mut kit, reply.clone()));
        if keeps_descriptor {
            assert_eq!(kit.flow.connect, ConnectCopy::Saved);
            assert!(is_saved(&recorded));
            assert_eq!(
                h.saved().recovery_kit_connect_holds,
                Some(ConnectKitHolds::SeedAndDescriptor)
            );
        } else {
            assert_eq!(kit.flow.connect, ConnectCopy::Failed);
            assert!(recorded.is_empty());
            assert_eq!(h.settings_bytes(), before, "nothing recorded");
        }
    }
}

/// A Connect copy known to hold only a descriptor is not a kit: the Cube
/// reads "No kit", so no button says "Update", whatever the password kit's
/// presence flag says.
#[test]
fn a_descriptor_only_connect_copy_is_not_a_kit_to_update() {
    let mut cube = cube_with_no_kit();
    cube.recovery_kit_password_backed_up = true;
    cube.recovery_kit_connect_holds = Some(ConnectKitHolds::DescriptorOnly);
    assert_eq!(cube.recovery_kit_badge(), KitBadge::NoKit);
    let h = Harness::pro(cube);
    let mut kit = h.kit();
    assert!(!kit.had_kit && !kit.unchecked);
    assert!(!kit.connect_had_kit && !kit.had_password_kit);
    let intro = inspect(&kit, &h, "descriptor-only-intro", false);
    assert!(intro.contains("Create your Recovery Kit"));
    assert!(intro.contains("No kit"));
    drop(h.send(&mut kit, VaultKitMessage::Update));
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Save));
    let save = inspect(&kit, &h, "descriptor-only-save", false);
    assert!(save.contains("Set password…"));
    h.reach_unlock(&mut kit);
    h.sealed(&mut kit, connect_sealed(&h.cube));
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Keep));
    let keep = inspect(&kit, &h, "descriptor-only-keep", false);
    for (name, shown) in [("intro", &intro), ("save", &save), ("keep", &keep)] {
        assert!(!shown.contains("Update"), "{}: says Update", name);
    }
}

/// A kit this device has not checked yet starts from "Not checked", as
/// Settings shows it, not from Partial, and the Intro does not say what that
/// kit holds.
#[test]
fn an_unchecked_kit_starts_from_not_checked() {
    let mut cube = cube_with_no_kit();
    cube.recovery_kit_password_backed_up = true;
    cube.recovery_kit_connect_holds = Some(ConnectKitHolds::Unknown);
    assert_eq!(cube.recovery_kit_badge(), KitBadge::NotChecked);
    let h = Harness::pro(cube);
    let mut kit = h.kit();
    assert!(kit.had_kit && kit.unchecked);
    let intro = inspect(&kit, &h, "unchecked-intro", false);
    assert!(intro.contains("Update your Recovery Kit"));
    assert!(intro.contains("Each kit you update will include your Vault."));
    assert!(intro.contains("Not checked"));
    assert!(intro.contains("Full"));
    assert!(!intro.contains("Partial"));
    assert!(!intro.contains("Your new Vault isn't in your Recovery Kit yet."));
    drop(h.send(&mut kit, VaultKitMessage::Update));
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Save));
    let save = inspect(&kit, &h, "unchecked-save", false);
    assert!(save.contains("Not checked"));
    assert!(!save.contains("Partial"));

    // A kit file is on record, but what Connect holds is unknown: Settings
    // says Not checked for this too, and so does the step.
    let mut cube = cube_with_new_vault();
    cube.recovery_kit_connect_holds = Some(ConnectKitHolds::Unknown);
    assert_eq!(cube.recovery_kit_badge(), KitBadge::NotChecked);
    let h = Harness::pro(cube);
    let kit = h.kit();
    assert!(kit.had_kit && kit.unchecked);
    let intro = inspect(&kit, &h, "unchecked-file-intro", false);
    assert!(intro.contains("Not checked"));
    assert!(!intro.contains("Partial"));

    // A kit this device can judge is unchanged: Partial, with its own line.
    let h = Harness::pro(cube_with_new_vault());
    let kit = h.kit();
    assert!(kit.had_kit && !kit.unchecked);
    let intro = inspect(&kit, &h, "checked-intro", false);
    assert!(intro.contains("Partial"));
    assert!(intro.contains("Your new Vault isn't in your Recovery Kit yet."));
    assert!(!intro.contains("Not checked"));
}

/// The header's close control does nothing mid-step while no copy is saved,
/// and nothing while a PIN attempt, a passkey prompt or the seal is in
/// flight: the step stays where it is and writes nothing.
#[test]
fn close_does_nothing_mid_step_or_while_busy() {
    let h = Harness::pro(cube_with_new_vault());
    let before = h.settings_bytes();

    // Mid-step, nothing saved: Save, the password, the unlock.
    let mut kit = h.kit();
    drop(h.send(&mut kit, VaultKitMessage::Update));
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Save));
    drop(h.send(&mut kit, VaultKitMessage::Close));
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Save));
    assert!(!kit.closed());
    h.reach_unlock(&mut kit);
    drop(h.send(&mut kit, VaultKitMessage::Close));
    assert_eq!(kit.step, VaultKitStep::Unlock);
    assert!(!kit.closed());

    // A PIN attempt in flight.
    kit.pin_attempt = Some(AppGeneration::next());
    assert!(kit.busy());
    drop(h.send(&mut kit, VaultKitMessage::Close));
    assert_eq!(kit.step, VaultKitStep::Unlock);
    assert!(!kit.closed() && kit.pin_attempt.is_some());

    // The seal in flight.
    drop(h.unlocked(&mut kit));
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Packing));
    assert!(kit.busy());
    drop(h.send(&mut kit, VaultKitMessage::Close));
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Packing));
    assert!(!kit.closed());

    // Busy on the Intro and on the skip question, where Close otherwise
    // acts: a passkey prompt that is still up.
    for step in [VaultKitStep::Intro, VaultKitStep::Skip] {
        let mut kit = h.kit();
        kit.step = step;
        kit.reauth_pending = true;
        drop(h.send(&mut kit, VaultKitMessage::Close));
        assert_eq!(kit.step, step);
        assert!(!kit.closed());
        // Leave no prompt for the drop to cancel.
        kit.reauth_pending = false;
    }
    assert_eq!(h.settings_bytes(), before, "records unchanged");

    // A copy is saved and another save is in flight: Close would leave
    // once a copy is saved, but not while the Connect save is undecided.
    let mut kit = h.kit();
    h.reach_unlock(&mut kit);
    h.sealed(&mut kit, connect_sealed(&h.cube));
    drop(h.flow(&mut kit, KitFlowMessage::SaveFile));
    assert!(is_saved(
        &h.file_saved(&mut kit, Ok(Some("Backups".into())))
    ));
    drop(h.flow(&mut kit, KitFlowMessage::SaveToConnect));
    assert_eq!(kit.flow.connect, ConnectCopy::Saving);
    assert!(kit.flow.any_saved() && kit.busy());
    drop(h.send(&mut kit, VaultKitMessage::Close));
    assert!(!kit.closed(), "close waits for the save in flight");
    assert_eq!(kit.step, VaultKitStep::Kit(KitStep::Keep));
    // Once Connect answers, it leaves.
    drop(h.connect_saved(&mut kit, Err(ConnectRefusal::Unreachable)));
    assert!(!kit.busy());
    drop(h.send(&mut kit, VaultKitMessage::Close));
    assert!(kit.closed());
}
