//! PIN-setup step for full Recovery Kit restore and fresh BTCB2 Cube creation.
//!
//! # Why this step exists
//!
//! Fresh-install Cubes always persist their master mnemonic in the
//! AES-encrypted, password-protected layout (see `MasterSigner::
//! store_encrypted`). The Cube signer and Spark then decrypt the
//! blob via the user's PIN at Cube-open time. Before this step
//! existed, the restore flow wrote the restored mnemonic **unencrypted**,
//! so nothing could later decrypt it under a PIN to resolve the Cube
//! signer and Spark backend the Loader hands to the app.
//!
//! Inserting this step between `RecoveryKitRestoreStep` and the
//! node-setup steps gives the user an explicit PIN-creation pad and
//! lets `install_local_wallet` store the mnemonic in the same shape a
//! fresh-install Cube uses. Downstream, the tab-level `CubeSaved`
//! handler can resolve the Cube signer and load Spark against that blob before handing
//! off to the Loader.
//!
//! # Scope note
//!
//! This step runs when a recovered seed needs a new PIN.
//! `RestoreVaultFromRecoveryKit` restores only a descriptor into an existing
//! Cube and skips this prompt, preserving its existing unlock credentials.

use iced::{advanced::widget::Id, Task};

use coincube_ui::widget::*;

use crate::{
    hw::HardwareWallets,
    installer::{
        context::Context,
        message::{Message, PinField, RestorePinSetupMsg},
        step::Step,
        view,
    },
    pin_input::PinInput,
};

pub struct RestorePinSetupStep {
    entry: PinInput,
    confirm: PinInput,
    entry_focus: Id,
    confirm_focus: Id,
    /// Validation error displayed under the confirm pad — currently
    /// only "PINs do not match", but typed so it's easy to surface
    /// future validations (e.g. "PIN too weak").
    error: Option<&'static str>,
}

impl Default for RestorePinSetupStep {
    fn default() -> Self {
        Self::new()
    }
}

impl RestorePinSetupStep {
    pub fn new() -> Self {
        Self {
            entry: PinInput::new(),
            confirm: PinInput::new(),
            entry_focus: Id::unique(),
            confirm_focus: Id::unique(),
            error: None,
        }
    }

    /// Both pads full *and* matching — the only shape that unlocks the
    /// Next button and a viable `apply()`.
    fn is_ready(&self) -> bool {
        self.entry.is_complete()
            && self.confirm.is_complete()
            && self.entry.value() == self.confirm.value()
    }
}

impl Step for RestorePinSetupStep {
    fn restore_stage(&self) -> Option<crate::installer::RestoreStage> {
        Some(crate::installer::RestoreStage::Pin)
    }

    fn skip(&self, ctx: &Context) -> bool {
        // New recovered seeds need a PIN. Descriptor-only restores into an
        // existing Cube retain its existing credentials.
        ctx.recovered_signer.is_none()
    }

    fn update(&mut self, _hws: &mut HardwareWallets, message: Message) -> Task<Message> {
        let Message::RestorePinSetup(RestorePinSetupMsg::Pin(field, message)) = message else {
            return Task::none();
        };
        self.error = None;
        let input = match field {
            PinField::Entry => &mut self.entry,
            PinField::Confirm => &mut self.confirm,
        };
        input
            .update(message)
            .map(move |message| Message::RestorePinSetup(RestorePinSetupMsg::Pin(field, message)))
    }

    fn view<'a>(
        &'a self,
        _hws: &'a HardwareWallets,
        progress: (usize, usize),
    ) -> Element<'a, Message> {
        view::restore_pin_setup(
            progress,
            self.entry.view_with_focus(self.entry_focus.clone()),
            self.confirm.view_with_focus(self.confirm_focus.clone()),
            self.error,
            self.is_ready(),
        )
    }

    fn apply(&mut self, ctx: &mut Context) -> bool {
        if !self.is_ready() {
            self.error = (self.entry.is_complete() && self.confirm.is_complete())
                .then_some("PINs do not match.");
            return false;
        }
        // Store the PIN in the Context so `install_local_wallet` can
        // use it as the encryption password for the restored mnemonic
        // and the tab-level `CubeSaved` handler can mint
        // `CubeSettings.security_pin_hash`.
        ctx.restore_pin = Some(self.entry.value());
        true
    }

    fn revert(&mut self, ctx: &mut Context) {
        // Keep Context in a consistent state if the user navigates
        // back past this step — otherwise a later step might still
        // see a stale PIN from a prior pass of the wizard.
        ctx.restore_pin = None;
    }
}

impl From<RestorePinSetupStep> for Box<dyn Step> {
    fn from(s: RestorePinSetupStep) -> Box<dyn Step> {
        Box::new(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{app::view::shared::landing::capture, chain::ChainId, dir::CoincubeDirectory};

    #[test]
    fn confirmation_enter_emits_one_stage_scoped_submit() {
        let chain = ChainId::Testnet4;
        let dir =
            CoincubeDirectory::new(std::env::temp_dir().join(uuid::Uuid::new_v4().to_string()));
        let hws = HardwareWallets::new(dir, chain.bitcoin_network());
        let step = RestorePinSetupStep::new();
        let messages = capture::activate(
            step.view(&hws, (3, 4)),
            step.confirm_focus.clone(),
            (1280, 860),
            false,
        );
        assert!(matches!(
            messages.as_slice(),
            [Message::RestorePinSetup(RestorePinSetupMsg::Submit)]
        ));
        assert!(step.entry.hidden && step.confirm.hidden);
    }
}
