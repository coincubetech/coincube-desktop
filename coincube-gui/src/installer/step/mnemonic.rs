use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use coincube_core::{bip39, signer::MasterSigner};
use iced::Task;
use zeroize::{Zeroize, Zeroizing};

use coincube_ui::widget::Element;

use crate::{
    app::settings,
    hw::HardwareWallets,
    installer::{
        context::Context,
        message::Message,
        phrase_descriptor::{
            existing_hidden_cube_error, existing_seed_unnamed_error,
            existing_seed_unreadable_error, inspect_existing_seed, resumable_pending_restore,
        },
        step::{recovery_kit_file_restore::ExistingCube, Step},
        view,
    },
    signer::Signer,
};

pub struct BackupMnemonic {
    signer: Arc<Mutex<Signer>>,
}

impl BackupMnemonic {
    pub fn new(signer: Arc<Mutex<Signer>>) -> Self {
        Self { signer }
    }
}

impl From<BackupMnemonic> for Box<dyn Step> {
    fn from(s: BackupMnemonic) -> Box<dyn Step> {
        Box::new(s)
    }
}

/// A reminder only. Vault creation reuses the open Cube's master seed, which
/// was created with the Cube; backing it up is the Cube's own reminder.
impl Step for BackupMnemonic {
    fn vault_stage(&self) -> Option<crate::installer::VaultStage> {
        Some(crate::installer::VaultStage::Backup)
    }
    fn skip(&self, ctx: &Context) -> bool {
        if let Some(descriptor) = &ctx.descriptor {
            !descriptor
                .to_string()
                .contains(&self.signer.lock().unwrap().fingerprint().to_string())
        } else {
            false
        }
    }
    fn view<'a>(
        &'a self,
        _hws: &'a HardwareWallets,
        progress: (usize, usize),
    ) -> Element<'a, Message> {
        view::backup_mnemonic(progress)
    }
}

pub struct RecoverMnemonic {
    language: bip39::Language,
    words: [(String, bool); 12],
    current: usize,
    suggestions: Vec<String>,
    error: Option<String>,
    can_retry_error: bool,
    existing_cube: Option<ExistingCube>,
    signed_in: bool,
    user_id: Option<u32>,
    skip: bool,
    recover: bool,
    required: bool,
}

impl Default for RecoverMnemonic {
    fn default() -> Self {
        Self {
            language: bip39::Language::English,
            words: Default::default(),
            current: 0,
            suggestions: Vec::new(),
            error: None,
            can_retry_error: false,
            existing_cube: None,
            signed_in: false,
            user_id: None,
            skip: false,
            recover: false,
            required: false,
        }
    }
}

impl RecoverMnemonic {
    pub fn required(signed_in: bool, user_id: Option<u32>) -> Self {
        let mut step = Self::default();
        step.signed_in = signed_in;
        step.user_id = user_id;
        step.recover = true;
        step.required = true;
        step
    }

    fn clear_phrase(&mut self) {
        for (word, valid) in &mut self.words {
            word.zeroize();
            *valid = false;
        }
        self.suggestions.zeroize();
        self.current = 0;
    }
}

impl Drop for RecoverMnemonic {
    fn drop(&mut self) {
        self.clear_phrase();
    }
}

impl From<RecoverMnemonic> for Box<dyn Step> {
    fn from(s: RecoverMnemonic) -> Box<dyn Step> {
        Box::new(s)
    }
}

impl Step for RecoverMnemonic {
    fn restore_stage(&self) -> Option<crate::installer::RestoreStage> {
        self.required
            .then_some(crate::installer::RestoreStage::Phrase)
    }

    fn update(&mut self, _hws: &mut HardwareWallets, message: Message) -> Task<Message> {
        match message {
            Message::MnemonicWord(index, value) => {
                self.suggestions.zeroize();
                if self.required {
                    self.error = None;
                    self.can_retry_error = false;
                    self.existing_cube = None;
                }
                if let Some((word, valid)) = self.words.get_mut(index) {
                    if value.len() >= 3 {
                        let suggestions = self.language.words_by_prefix(&value);
                        if suggestions.contains(&value.as_ref()) {
                            *valid = true;
                            self.suggestions = Vec::new();
                        } else {
                            self.suggestions = suggestions.iter().map(|s| s.to_string()).collect();
                            *valid = false;
                        }
                    } else {
                        self.suggestions = Vec::new();
                        *valid = false;
                    }
                    self.current = index;
                    word.zeroize();
                    *word = value;
                }
            }
            Message::ImportMnemonic(recover) if !self.required => {
                if !recover {
                    self.clear_phrase();
                }
                self.recover = recover;
            }
            Message::Skip if !self.required => {
                self.clear_phrase();
                self.skip = true;
                return Task::perform(async {}, |_| Message::Next);
            }
            _ => {}
        }
        Task::none()
    }

    fn apply(&mut self, ctx: &mut Context) -> bool {
        if self.required {
            self.error = None;
            self.can_retry_error = false;
            self.existing_cube = None;
        }
        if self.required && self.words.iter().any(|(_, valid)| !valid) {
            self.error = Some(coincube_ui::locale::copy("Enter all 12 words.").to_owned());
            return false;
        }
        if self.skip {
            // If the user click previous, we dont want the skip to be set to true.
            self.skip = false;
            return true;
        }

        let phrase = Zeroizing::new(
            self.words
                .iter()
                .filter_map(|(s, valid)| if *valid { Some(s.as_str()) } else { None })
                .collect::<Vec<_>>()
                .join(" "),
        );

        let seed = match MasterSigner::from_str(ctx.bitcoin_config.network, &phrase) {
            Ok(seed) => seed,
            Err(e) => {
                self.error = Some(e.to_string());
                return false;
            }
        };

        let signer = Signer::new(seed);
        let fingerprint = signer.fingerprint();

        if self.required {
            match inspect_existing_seed(
                &ctx.coincube_directory,
                ctx.bitcoin_config.chain,
                fingerprint,
            ) {
                Ok(None) => {
                    if ctx.cube_id.is_none() {
                        ctx.cube_id = Some(uuid::Uuid::new_v4().to_string());
                    }
                }
                Ok(Some(found)) => {
                    if found.cube.is_none() {
                        match resumable_pending_restore(
                            &ctx.coincube_directory,
                            ctx.bitcoin_config.chain,
                            &signer,
                            &found,
                        ) {
                            Ok(Some(record)) => {
                                ctx.cube_id = Some(record.cube_id);
                            }
                            Ok(None) => {
                                ctx.recovered_signer = None;
                                ctx.cube_id = None;
                                self.error = Some(existing_seed_unnamed_error());
                                return false;
                            }
                            Err(_) => {
                                ctx.recovered_signer = None;
                                ctx.cube_id = None;
                                self.can_retry_error = true;
                                self.error = Some(existing_seed_unreadable_error());
                                return false;
                            }
                        }
                    } else if let Some(cube) = found.cube {
                        ctx.recovered_signer = None;
                        ctx.cube_id = None;
                        if settings::cube_hidden_from_account(
                            found.connect_owner.as_ref(),
                            self.signed_in,
                            self.user_id,
                        ) {
                            self.error = Some(existing_hidden_cube_error());
                        } else {
                            self.existing_cube = Some(cube);
                        }
                        return false;
                    }
                }
                Err(_) => {
                    ctx.recovered_signer = None;
                    ctx.cube_id = None;
                    self.can_retry_error = true;
                    self.error = Some(existing_seed_unreadable_error());
                    return false;
                }
            }
        }

        if let Some(descriptor) = &ctx.descriptor {
            let info = descriptor.policy();
            let mut descriptor_keys = HashSet::new();
            for fingerprint in info.primary_path().thresh_origins().1.keys() {
                descriptor_keys.insert(*fingerprint);
            }
            for path in info.recovery_paths().values() {
                for fingerprint in path.thresh_origins().1.keys() {
                    descriptor_keys.insert(*fingerprint);
                }
            }
            if !descriptor_keys.contains(&fingerprint) {
                self.error =
                    Some("The descriptor does not use a key derived from this seed".to_string());
                return false;
            }
        }

        ctx.recovered_signer = Some(Arc::new(signer));
        self.clear_phrase();
        true
    }

    fn revert(&mut self, ctx: &mut Context) {
        self.clear_phrase();
        if self.required {
            ctx.recovered_signer = None;
            ctx.restore_pin = None;
            ctx.cube_id = None;
        }
    }

    fn clear_sensitive(&mut self) {
        self.clear_phrase();
    }

    fn stop(&mut self) {
        self.clear_phrase();
    }

    fn view<'a>(
        &'a self,
        _hws: &'a HardwareWallets,
        progress: (usize, usize),
    ) -> Element<'a, Message> {
        if self.required {
            return view::required_recovery_phrase(
                progress,
                &self.words,
                self.current,
                &self.suggestions,
                self.error.as_ref(),
                self.can_retry_error,
                self.existing_cube.as_ref(),
            );
        }
        view::recover_mnemonic(
            progress,
            &self.words,
            self.current,
            &self.suggestions,
            self.recover,
            self.error.as_ref(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{chain::ChainId, dir::CoincubeDirectory};

    // Keep a handle to the real recovery step while the installer owns it as
    // a trait object, so lifecycle checks can inspect the words after exit.
    struct SharedRecovery(Arc<Mutex<RecoverMnemonic>>);

    impl Step for SharedRecovery {
        fn clear_sensitive(&mut self) {
            self.0.lock().unwrap().clear_sensitive();
        }

        fn view<'a>(
            &'a self,
            _hws: &'a HardwareWallets,
            _progress: (usize, usize),
        ) -> Element<'a, Message> {
            iced::widget::text("").into()
        }
    }

    fn staged_phrase() -> RecoverMnemonic {
        let mut step = RecoverMnemonic::required(false, None);
        for (slot, word) in step
            .words
            .iter_mut()
            .zip(bip39::Mnemonic::from_entropy(&[7; 16]).unwrap().words())
        {
            *slot = (word.to_owned(), true);
        }
        step.suggestions.push("synthetic suggestion".to_owned());
        step
    }

    fn assert_phrase_cleared(step: &RecoverMnemonic) {
        assert!(step
            .words
            .iter()
            .all(|(word, valid)| word.is_empty() && !valid));
        assert!(step.suggestions.is_empty());
        assert_eq!(step.current, 0);
    }

    #[test]
    fn recover_mnemonic_clears_words_when_installer_finishes_or_closes() {
        for finish in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (mut installer, _) = crate::installer::Installer::new(
                CoincubeDirectory::new(dir.path().to_path_buf()),
                coincube_core::miniscript::bitcoin::Network::Bitcoin,
                crate::installer::UserFlow::RestoreFromPhraseAndDescriptor {
                    signed_in: false,
                    user_id: None,
                },
                false,
                None,
                None,
                None,
                false,
                None,
            )
            .unwrap();
            let phrase = Arc::new(Mutex::new(staged_phrase()));
            installer.steps[0] = Box::new(SharedRecovery(phrase.clone()));
            installer.current = installer.steps.len() - 1;
            if finish {
                drop(installer.update(Message::Installed(None, Ok(None))));
            } else {
                installer.stop();
            }
            let step = phrase.lock().unwrap();
            assert_phrase_cleared(&step);
        }
    }

    #[test]
    fn recover_mnemonic_clears_words_on_revert() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Context::new_for_chain(
            ChainId::Bitcoin,
            CoincubeDirectory::new(dir.path().to_path_buf()),
            None,
            None,
        );
        // Directly reverting staged words (even before `apply`) clears them.
        let mut staged = staged_phrase();
        staged.revert(&mut ctx);
        assert_phrase_cleared(&staged);

        // Applying also clears words immediately, and reverting clears Context.
        let mut step = staged_phrase();
        assert!(step.apply(&mut ctx));
        assert_phrase_cleared(&step);
        assert!(ctx.recovered_signer.is_some());
        step.revert(&mut ctx);

        assert_phrase_cleared(&step);
        assert!(ctx.recovered_signer.is_none());
        assert!(ctx.restore_pin.is_none());
        assert!(ctx.cube_id.is_none());
    }

    #[test]
    fn recover_mnemonic_clears_words_on_stop() {
        let mut step = staged_phrase();
        step.stop();
        assert_phrase_cleared(&step);
    }

    #[test]
    fn recover_mnemonic_clears_words_on_optional_skip_or_toggle_off() {
        let dir = tempfile::tempdir().unwrap();
        let mut hws = HardwareWallets::new(
            CoincubeDirectory::new(dir.path().to_path_buf()),
            coincube_core::miniscript::bitcoin::Network::Bitcoin,
        );
        for msg in [Message::Skip, Message::ImportMnemonic(false)] {
            let mut step = staged_phrase();
            step.required = false;
            drop(step.update(&mut hws, msg));
            assert_phrase_cleared(&step);
        }
    }
}
