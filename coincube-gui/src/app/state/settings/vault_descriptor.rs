//! Settings › Cube › Backup & protection › Advanced › Vault descriptor: an intro with its
//! warning, then the descriptor with Copy and "Save descriptor file…".
//!
//! With the recovery phrase, the descriptor is the second backup path. It
//! is public data but private: it is shown, copied and saved on request and
//! never logged, and no message carries it. Nothing here reads or writes a
//! Recovery Kit record, so the kit's badge does not move.
//!
//! Lives on the `SettingsState` wrapper, like the Recovery Kit, because the
//! App holds the Vault this needs (`App::route_vault_descriptor`).

use std::path::Path;

use coincube_core::descriptors::CoincubeDescriptor;
use iced::Task;

use crate::app::message::Message;
use crate::app::state::vault::export::VaultExportModal;
use crate::app::view;
use crate::app::view::VaultDescriptorMessage;
use crate::app::wallet::Wallet;
use crate::export::{self, ImportExportType};

/// What the last action on the descriptor screen did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DescriptorOutcome {
    #[default]
    None,
    Copied,
    /// Saved as a file in this folder.
    Saved {
        folder: String,
    },
    SaveFailed,
}

#[derive(Clone, PartialEq, Default)]
pub enum DescriptorStep {
    /// Not in the flow.
    #[default]
    None,
    /// What the descriptor is, and the warning about who may see it.
    Intro,
    /// The descriptor is on screen.
    Shown {
        descriptor: Box<CoincubeDescriptor>,
        /// The descriptor as shown and copied.
        text: String,
        outcome: DescriptorOutcome,
    },
}

// The descriptor is private: keep it out of any `{:?}`.
impl std::fmt::Debug for DescriptorStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => write!(f, "None"),
            Self::Intro => write!(f, "Intro"),
            Self::Shown { outcome, .. } => f
                .debug_struct("Shown")
                .field("descriptor", &"<redacted>")
                .field("outcome", outcome)
                .finish(),
        }
    }
}

#[derive(Debug, Default)]
pub struct VaultDescriptorBackup {
    pub step: DescriptorStep,
    /// The save whose file dialog is open or whose file is being written,
    /// by number. Only its result is taken, like the PIN attempt number.
    pub saving: Option<u64>,
    /// The number the next save gets. Kept across `close`, so a save from a
    /// closed screen never matches one asked for since.
    next_save: u64,
}

impl VaultDescriptorBackup {
    pub fn is_active(&self) -> bool {
        self.step != DescriptorStep::None
    }

    pub fn is_saving(&self) -> bool {
        self.saving.is_some()
    }

    /// Cancel, Done, or leaving the page: drop the descriptor.
    pub fn close(&mut self) {
        *self = Self {
            next_save: self.next_save,
            ..Self::default()
        };
    }
}

fn message(msg: VaultDescriptorMessage) -> Message {
    Message::View(view::Message::Settings(
        view::SettingsMessage::VaultDescriptor(msg),
    ))
}

/// `wallet` is the Cube's loaded Vault, if any. Only a Vault's own
/// descriptor is shown; a Cube without one has nothing to start.
pub fn update(
    state: &mut VaultDescriptorBackup,
    msg: VaultDescriptorMessage,
    wallet: Option<&Wallet>,
) -> Task<Message> {
    let descriptor = wallet.and_then(Wallet::inheritance_descriptor);
    match msg {
        VaultDescriptorMessage::Start => {
            if descriptor.is_some() {
                state.close();
                state.step = DescriptorStep::Intro;
            }
            Task::none()
        }
        VaultDescriptorMessage::Show => {
            show_descriptor(state, descriptor);
            Task::none()
        }
        VaultDescriptorMessage::Copy => {
            let DescriptorStep::Shown { text, outcome, .. } = &mut state.step else {
                return Task::none();
            };
            *outcome = DescriptorOutcome::Copied;
            iced::clipboard::write(text.clone())
        }
        VaultDescriptorMessage::Save => {
            let DescriptorStep::Shown { descriptor, .. } = &state.step else {
                return Task::none();
            };
            if state.is_saving() {
                return Task::none();
            }
            let number = state.next_save;
            state.next_save += 1;
            state.saving = Some(number);
            Task::perform(save(descriptor.as_ref().clone()), move |result| {
                message(VaultDescriptorMessage::Saved(number, result))
            })
        }
        VaultDescriptorMessage::Saved(number, result) => {
            // A result from a save no longer on screen is dropped: it must
            // not show "Saved" on a new screen or end a save in flight.
            if state.saving != Some(number) {
                return Task::none();
            }
            state.saving = None;
            if let DescriptorStep::Shown { outcome, .. } = &mut state.step {
                match result {
                    Ok(Some(folder)) => *outcome = DescriptorOutcome::Saved { folder },
                    // The file dialog was dismissed: nothing changed.
                    Ok(None) => {}
                    Err(()) => *outcome = DescriptorOutcome::SaveFailed,
                }
            }
            Task::none()
        }
        VaultDescriptorMessage::Close => {
            state.close();
            Task::none()
        }
    }
}

fn show_descriptor(state: &mut VaultDescriptorBackup, descriptor: Option<&CoincubeDescriptor>) {
    if state.step == DescriptorStep::Intro {
        match descriptor {
            Some(descriptor) => {
                state.step = DescriptorStep::Shown {
                    text: descriptor.to_string(),
                    descriptor: Box::new(descriptor.clone()),
                    outcome: DescriptorOutcome::None,
                };
            }
            // The Vault went away under the intro.
            None => state.close(),
        }
    }
}

/// The name Vault Settings' own descriptor export gives the file, so both
/// ways out name it alike.
fn file_name(descriptor: &CoincubeDescriptor) -> String {
    VaultExportModal::new(None, ImportExportType::Descriptor(descriptor.clone())).default_filename()
}

/// Ask where to save, then write the file. `Ok(None)` when the dialog is
/// dismissed.
async fn save(descriptor: CoincubeDescriptor) -> Result<Option<String>, ()> {
    let Some(path) = export::get_path(file_name(&descriptor), true).await else {
        return Ok(None);
    };
    write_file(&path, descriptor).await.map(Some)
}

/// Write the descriptor to `path` with the existing descriptor export, and
/// name the folder it went to.
async fn write_file(path: &Path, descriptor: CoincubeDescriptor) -> Result<String, ()> {
    // The export reports progress to a modal; there is none here.
    let (sender, _progress) = tokio::sync::mpsc::unbounded_channel();
    match export::export_descriptor(&sender, path.to_path_buf(), descriptor).await {
        Ok(()) => Ok(folder_name(path)),
        Err(error) => {
            // The error names the I/O failure, never the descriptor.
            tracing::warn!("The Vault descriptor file was not saved: {}", error);
            Err(())
        }
    }
}

/// The folder a saved file went to, as the saved line names it.
fn folder_name(path: &Path) -> String {
    let Some(folder) = path.parent() else {
        return String::new();
    };
    folder
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| folder.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    const DESCRIPTOR: &str = "wsh(or_d(pk([8a550171/48'/1'/0'/2']tpubDFnCs5ZaCqopaNhgLCiXAwbkaBdcnuMt1VFoPsRpUrpidyvzG67MYjkfxw6HnTBhHqeU3xw2ioNBVcWY3jXwGhSyppEQvtn38GsL7RH1eef/<0;1>/*),and_v(v:pkh([8a550171/48'/1'/0'/2']tpubDFnCs5ZaCqopaNhgLCiXAwbkaBdcnuMt1VFoPsRpUrpidyvzG67MYjkfxw6HnTBhHqeU3xw2ioNBVcWY3jXwGhSyppEQvtn38GsL7RH1eef/<2;3>/*),older(52596))))#jz5sm0xn";

    fn vault() -> Wallet {
        Wallet::new(CoincubeDescriptor::from_str(DESCRIPTOR).unwrap())
    }

    fn shown(state: &VaultDescriptorBackup) -> (&str, &DescriptorOutcome) {
        match &state.step {
            DescriptorStep::Shown { text, outcome, .. } => (text, outcome),
            other => panic!("the descriptor is not shown: {:?}", other),
        }
    }

    fn open(wallet: &Wallet) -> VaultDescriptorBackup {
        let mut state = VaultDescriptorBackup::default();
        let _ = update(&mut state, VaultDescriptorMessage::Start, Some(wallet));
        let _ = update(&mut state, VaultDescriptorMessage::Show, Some(wallet));
        state
    }

    #[test]
    fn a_cube_with_no_vault_cannot_start() {
        let mut state = VaultDescriptorBackup::default();
        for msg in [
            VaultDescriptorMessage::Start,
            VaultDescriptorMessage::Show,
            VaultDescriptorMessage::Copy,
            VaultDescriptorMessage::Save,
        ] {
            assert_eq!(update(&mut state, msg, None).units(), 0);
            assert!(!state.is_active());
        }
    }

    #[test]
    fn the_intro_comes_before_the_descriptor() {
        let wallet = vault();
        let mut state = VaultDescriptorBackup::default();

        let _ = update(&mut state, VaultDescriptorMessage::Start, Some(&wallet));
        assert_eq!(state.step, DescriptorStep::Intro);
        // Nothing to copy or save until it is shown.
        for msg in [VaultDescriptorMessage::Copy, VaultDescriptorMessage::Save] {
            assert_eq!(update(&mut state, msg, Some(&wallet)).units(), 0);
            assert_eq!(state.step, DescriptorStep::Intro);
        }

        let _ = update(&mut state, VaultDescriptorMessage::Show, Some(&wallet));
        assert_eq!(shown(&state), (DESCRIPTOR, &DescriptorOutcome::None));
    }

    #[test]
    fn cancel_closes_each_step_and_drops_the_descriptor() {
        let wallet = vault();
        // From the intro.
        let mut state = VaultDescriptorBackup::default();
        let _ = update(&mut state, VaultDescriptorMessage::Start, Some(&wallet));
        let _ = update(&mut state, VaultDescriptorMessage::Close, Some(&wallet));
        assert_eq!(state.step, DescriptorStep::None);
        // From the descriptor, with a save in flight.
        let mut state = open(&wallet);
        state.saving = Some(0);
        let _ = update(&mut state, VaultDescriptorMessage::Close, Some(&wallet));
        assert_eq!(state.step, DescriptorStep::None);
        assert!(!state.is_saving());
        // The save's late result does not reopen it.
        let _ = update(
            &mut state,
            VaultDescriptorMessage::Saved(0, Ok(Some("Backups".into()))),
            Some(&wallet),
        );
        assert!(!state.is_active());
    }

    #[test]
    fn show_closes_when_the_vault_went_away() {
        let wallet = vault();
        let mut state = VaultDescriptorBackup::default();
        let _ = update(&mut state, VaultDescriptorMessage::Start, Some(&wallet));
        let _ = update(&mut state, VaultDescriptorMessage::Show, None);
        assert!(!state.is_active());
    }

    #[test]
    fn copy_marks_copied_and_writes_the_clipboard() {
        let wallet = vault();
        let mut state = open(&wallet);
        let task = update(&mut state, VaultDescriptorMessage::Copy, Some(&wallet));
        assert_eq!(task.units(), 1);
        assert_eq!(shown(&state).1, &DescriptorOutcome::Copied);
    }

    #[test]
    fn save_results_set_the_saved_line_or_the_error() {
        let wallet = vault();
        let mut state = open(&wallet);

        // One dialog at a time.
        assert_eq!(
            update(&mut state, VaultDescriptorMessage::Save, Some(&wallet)).units(),
            1
        );
        assert!(state.is_saving());
        assert_eq!(
            update(&mut state, VaultDescriptorMessage::Save, Some(&wallet)).units(),
            0
        );

        // Dismissing the dialog changes nothing.
        let _ = update(
            &mut state,
            VaultDescriptorMessage::Saved(0, Ok(None)),
            Some(&wallet),
        );
        assert!(!state.is_saving());
        assert_eq!(shown(&state).1, &DescriptorOutcome::None);

        let _ = update(&mut state, VaultDescriptorMessage::Save, Some(&wallet));
        assert_eq!(state.saving, Some(1));
        let _ = update(
            &mut state,
            VaultDescriptorMessage::Saved(1, Err(())),
            Some(&wallet),
        );
        assert_eq!(shown(&state).1, &DescriptorOutcome::SaveFailed);

        let _ = update(&mut state, VaultDescriptorMessage::Save, Some(&wallet));
        let _ = update(
            &mut state,
            VaultDescriptorMessage::Saved(2, Ok(Some("Backups".into()))),
            Some(&wallet),
        );
        assert_eq!(
            shown(&state).1,
            &DescriptorOutcome::Saved {
                folder: "Backups".into()
            }
        );
    }

    /// A save asked for on a screen that has since closed: its result does
    /// not show "Saved" on the new screen, and does not end the save the new
    /// screen has in flight.
    #[test]
    fn a_stale_save_result_is_dropped() {
        let wallet = vault();
        let mut state = open(&wallet);
        let _ = update(&mut state, VaultDescriptorMessage::Save, Some(&wallet));
        assert_eq!(state.saving, Some(0));
        let _ = update(&mut state, VaultDescriptorMessage::Close, Some(&wallet));

        // Reopened, with its own save in flight.
        let _ = update(&mut state, VaultDescriptorMessage::Start, Some(&wallet));
        let _ = update(&mut state, VaultDescriptorMessage::Show, Some(&wallet));
        let _ = update(&mut state, VaultDescriptorMessage::Save, Some(&wallet));
        assert_eq!(state.saving, Some(1));

        let _ = update(
            &mut state,
            VaultDescriptorMessage::Saved(0, Ok(Some("Old".into()))),
            Some(&wallet),
        );
        assert_eq!(state.saving, Some(1), "the new save is still in flight");
        assert_eq!(shown(&state).1, &DescriptorOutcome::None);
        // Save stays disabled until its own result comes back.
        assert_eq!(
            update(&mut state, VaultDescriptorMessage::Save, Some(&wallet)).units(),
            0
        );
        let _ = update(
            &mut state,
            VaultDescriptorMessage::Saved(1, Ok(Some("Backups".into()))),
            Some(&wallet),
        );
        assert!(!state.is_saving());
        assert_eq!(
            shown(&state).1,
            &DescriptorOutcome::Saved {
                folder: "Backups".into()
            }
        );
    }

    #[tokio::test]
    async fn the_file_holds_the_descriptor_and_is_named_like_the_vault_export() {
        let descriptor = CoincubeDescriptor::from_str(DESCRIPTOR).unwrap();
        assert_eq!(file_name(&descriptor), "coincube-jz5sm0xn.txt");

        let root = tempfile::tempdir().unwrap();
        let folder = root.path().join("Backups");
        let path = folder.join(file_name(&descriptor));
        assert_eq!(
            write_file(&path, descriptor.clone()).await,
            Ok("Backups".to_string())
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), DESCRIPTOR);

        // A folder that cannot be written: its parent is a file.
        let blocked = path.join("inside").join("descriptor.txt");
        assert_eq!(write_file(&blocked, descriptor).await, Err(()));
    }

    #[test]
    fn the_descriptor_stays_out_of_debug_output() {
        let wallet = vault();
        let state = open(&wallet);
        let debug = format!("{:?}", state);
        assert!(debug.contains("<redacted>"), "{}", debug);
        assert!(
            !debug.contains("tpub") && !debug.contains("jz5sm0xn"),
            "{}",
            debug
        );
        // No message carries it either.
        for msg in [
            VaultDescriptorMessage::Start,
            VaultDescriptorMessage::Show,
            VaultDescriptorMessage::Copy,
            VaultDescriptorMessage::Save,
            VaultDescriptorMessage::Saved(0, Ok(Some("Backups".into()))),
            VaultDescriptorMessage::Close,
        ] {
            assert!(!format!("{:?}", msg).contains("tpub"));
        }
    }
}
