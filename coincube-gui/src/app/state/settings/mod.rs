pub mod about;
pub mod connections;
pub mod general;
mod install_stats;
pub mod keychain_backfill;
pub mod local_signing;
pub mod recovery_alerts;
pub mod recovery_kit;
pub mod vault_descriptor;

use std::sync::Arc;

use iced::Task;

use coincube_ui::widget::Element;

use about::AboutSettingsState;
use connections::ConnectionsSettingsState;
use general::{GeneralSettingsState, SettingsSection};
use install_stats::InstallStatsState;

use crate::{
    app::{
        cache::Cache,
        menu::Menu,
        message::Message,
        settings::fiat::PriceSetting,
        state::State,
        view::{self},
        wallet::Wallet,
    },
    daemon::Daemon,
};

pub struct SettingsState {
    setting: Option<Box<dyn State>>,
    cube_id: String,
    current_price_setting: PriceSetting,
    current_unit_setting: crate::app::settings::unit::UnitSetting,
    /// Cube Recovery Kit wizard + cached status. Lives on the outer
    /// wrapper rather than `GeneralSettingsState` so `App::update` can
    /// reach it without downcasting through `Box<dyn State>`. The
    /// Recovery-Kit card is rendered inside the General section's
    /// view, which reads this field through a parameter.
    pub recovery_kit: recovery_kit::RecoveryKit,
    /// Vault Recovery Alerts card (Estate Notifications — PR 2). Held here
    /// for the same reason as `recovery_kit`: the App-level handler injects
    /// the authenticated client, cube id, wallet, and keyholders.
    pub recovery_alerts: recovery_alerts::RecoveryAlerts,
    /// Backup › Advanced › Vault descriptor. Held here for the same reason
    /// as `recovery_kit`: the App-level handler supplies the Vault.
    pub vault_descriptor: vault_descriptor::VaultDescriptorBackup,
}

impl SettingsState {
    #[cfg(test)]
    pub(crate) fn reviewer_show_seed_phrase_for_test(
        &mut self,
        datadir: &crate::dir::CoincubeDirectory,
    ) {
        let mut recovery = GeneralSettingsState::new(
            self.cube_id.clone(),
            SettingsSection::Recovery,
            self.current_price_setting.clone(),
            self.current_unit_setting.clone(),
            datadir,
        );
        recovery.backup_state = general::BackupSeedState::RecoveryPhrase { failed: None };
        recovery.backup_mnemonic = Some(zeroize::Zeroizing::new(vec!["synthetic".into(); 12]));
        self.setting = Some(recovery.into());
    }

    #[cfg(test)]
    pub(crate) fn set_backup_state_for_tests(
        &mut self,
        datadir: &crate::dir::CoincubeDirectory,
        backup_state: general::BackupSeedState,
    ) {
        let mut recovery = GeneralSettingsState::new(
            self.cube_id.clone(),
            SettingsSection::Recovery,
            self.current_price_setting.clone(),
            self.current_unit_setting.clone(),
            datadir,
        );
        recovery.backup_state = backup_state;
        self.setting = Some(recovery.into());
    }

    /// Load the active Cube's preferences from its authenticated chain directory.
    pub fn from_directory(cube_id: String, directory: &crate::dir::NetworkDirectory) -> Self {
        let (price, unit) = crate::app::settings::Settings::from_file(directory)
            .ok()
            .and_then(|s| s.cubes.into_iter().find(|c| c.id == cube_id))
            .map(|c| (c.fiat_price.unwrap_or_default(), c.unit_setting))
            .unwrap_or_default();
        Self::new(cube_id, price, unit)
    }

    pub fn new(
        cube_id: String,
        price_setting: PriceSetting,
        unit_setting: crate::app::settings::unit::UnitSetting,
    ) -> Self {
        Self {
            setting: None,
            cube_id,
            current_price_setting: price_setting,
            current_unit_setting: unit_setting,
            recovery_kit: recovery_kit::RecoveryKit::new(),
            recovery_alerts: recovery_alerts::RecoveryAlerts::new(),
            vault_descriptor: vault_descriptor::VaultDescriptorBackup::default(),
        }
    }
}

impl SettingsState {
    /// The Display & appearance (or another general) section, when open.
    pub fn general(&self) -> Option<&GeneralSettingsState> {
        self.setting
            .as_ref()
            .and_then(|s| s.as_any())
            .and_then(|a| a.downcast_ref::<GeneralSettingsState>())
    }

    pub(crate) fn active_own_screen_flow(
        &self,
    ) -> Option<crate::gui::settings_sheet::OwnScreenFlow> {
        use crate::gui::settings_sheet::OwnScreenFlow;
        if !matches!(self.recovery_kit.flow, recovery_kit::RecoveryKitState::None) {
            Some(OwnScreenFlow::RecoveryKit)
        } else if self.vault_descriptor.is_active() {
            Some(OwnScreenFlow::VaultDescriptor)
        } else if self
            .general()
            .is_some_and(|g| g.backup_state != general::BackupSeedState::None)
        {
            Some(OwnScreenFlow::RecoveryPhrase)
        } else {
            None
        }
    }

    pub(crate) fn own_screen_view<'a>(
        &'a self,
        cache: &'a Cache,
    ) -> Option<Element<'a, view::Message>> {
        if let Some(kit) = view::settings::recovery_kit::dispatch(
            &self.recovery_kit.flow,
            &self.recovery_kit.pin,
            self.recovery_kit.status.as_ref(),
            &crate::services::recovery::identity_inputs(
                cache.connect_email.as_deref(),
                &cache.cube_name,
            ),
        ) {
            return Some(kit);
        }
        if let Some(desc) = view::settings::advanced::descriptor_step(&self.vault_descriptor, cache)
        {
            return Some(desc);
        }
        self.general().and_then(|g| {
            view::settings::advanced::phrase_step(
                &g.backup_state,
                &g.backup_pin,
                g.backup_mnemonic.as_deref().map(Vec::as_slice),
                cache.chain(),
            )
        })
    }

    pub(crate) fn own_screen_escape_intent(&self) -> Option<view::Message> {
        use recovery_kit::RecoveryKitState;
        match &self.recovery_kit.flow {
            RecoveryKitState::None => {}
            RecoveryKitState::Completed { .. } => {
                return Some(view::Message::Settings(view::SettingsMessage::RecoveryKit(
                    view::RecoveryKitMessage::DismissCompleted,
                )));
            }
            RecoveryKitState::PinEntry { .. }
            | RecoveryKitState::PasskeyReauth { .. }
            | RecoveryKitState::ProtectionChoice { .. }
            | RecoveryKitState::PhonePreparing { .. }
            | RecoveryKitState::PhoneVerify { .. }
            | RecoveryKitState::PasswordEntry { .. }
            | RecoveryKitState::ConfirmRemove
            | RecoveryKitState::Error { .. } => {
                return Some(view::Message::Settings(view::SettingsMessage::RecoveryKit(
                    view::RecoveryKitMessage::Cancel,
                )));
            }
            // The sealed kit waits to be saved; while the save dialog is
            // open its answer decides what is recorded.
            RecoveryKitState::KitFile { kit, .. } => {
                return (!kit.busy()).then(|| {
                    view::Message::Settings(view::SettingsMessage::RecoveryKit(
                        view::RecoveryKitMessage::Cancel,
                    ))
                });
            }
            RecoveryKitState::Uploading { .. }
            | RecoveryKitState::SealingFile { .. }
            | RecoveryKitState::PhoneSealing { .. }
            | RecoveryKitState::Removing => {
                return None;
            }
        }
        if self.vault_descriptor.is_active() {
            return Some(view::Message::Settings(
                view::SettingsMessage::VaultDescriptor(view::VaultDescriptorMessage::Close),
            ));
        }
        if let Some(g) = self.general() {
            match g.backup_state {
                general::BackupSeedState::None => {}
                general::BackupSeedState::Completed => {
                    return Some(view::Message::Settings(
                        view::SettingsMessage::BackupMasterSeed(
                            view::BackupWalletMessage::Complete,
                        ),
                    ));
                }
                _ => {
                    return Some(view::Message::Settings(
                        view::SettingsMessage::BackupMasterSeed(
                            view::BackupWalletMessage::PreviousStep,
                        ),
                    ));
                }
            }
        }
        None
    }

    pub(crate) fn cancel_own_screen_flow(&mut self) {
        self.interrupt();
        if matches!(
            self.recovery_kit.flow,
            recovery_kit::RecoveryKitState::PasskeyReauth { .. }
        ) {
            crate::services::passkey::reauth::cancel();
        }
        let kit_file_busy = matches!(
            &self.recovery_kit.flow,
            recovery_kit::RecoveryKitState::KitFile { kit, .. } if kit.busy()
        );
        if !kit_file_busy
            && !matches!(
                self.recovery_kit.flow,
                recovery_kit::RecoveryKitState::None
                    | recovery_kit::RecoveryKitState::Uploading { .. }
                    | recovery_kit::RecoveryKitState::PhoneSealing { .. }
                    | recovery_kit::RecoveryKitState::Removing
            )
        {
            self.recovery_kit.reset_flow();
        }
    }

    /// Leaving Display & appearance for another section saves a Cube name
    /// that was typed but not yet submitted, as leaving the field does.
    pub(crate) fn save_pending_name(&self, cache: &Cache) -> Task<Message> {
        match self
            .general()
            .and_then(|g| g.pending_cube_name(&cache.cube_name))
        {
            Some(name) => Task::done(Message::View(view::Message::Settings(
                view::SettingsMessage::CubeNameSubmitted(name),
            ))),
            None => Task::none(),
        }
    }

    fn reload_saved_display_settings(&mut self, cache: &Cache) {
        let chain = if cache.fiat_chain.is_blake2b() {
            cache.fiat_chain
        } else {
            cache.network.into()
        };
        let network_dir = cache.datadir_path.network_directory(chain);
        if let Ok(settings) = crate::app::settings::Settings::from_file(&network_dir) {
            if let Some(cube) = settings.cubes.iter().find(|c| c.id == self.cube_id) {
                self.current_unit_setting = cube.unit_setting.clone();
                if let Some(price_setting) = cube.fiat_price.clone() {
                    self.current_price_setting = price_setting;
                }
            }
        }
    }

    fn switch_section(
        &mut self,
        daemon: Option<Arc<dyn Daemon + Sync + Send>>,
        cache: &Cache,
        message: Message,
    ) -> Task<Message> {
        match &message {
            Message::View(view::Message::Settings(view::SettingsMessage::GeneralSection))
                if self
                    .general()
                    .is_some_and(|g| g.section() == SettingsSection::General) =>
            {
                Task::none()
            }
            Message::View(view::Message::Settings(view::SettingsMessage::GeneralSection)) => {
                self.setting = Some(
                    GeneralSettingsState::new(
                        self.cube_id.clone(),
                        SettingsSection::General,
                        self.current_price_setting.clone(),
                        self.current_unit_setting.clone(),
                        &cache.datadir_path,
                    )
                    .into(),
                );
                self.setting
                    .as_mut()
                    .map(|s| s.reload(daemon, None))
                    .unwrap_or_else(Task::none)
            }
            Message::View(view::Message::Settings(view::SettingsMessage::PaymentChecksSection)) => {
                self.setting = Some(
                    GeneralSettingsState::new(
                        self.cube_id.clone(),
                        SettingsSection::PaymentChecks,
                        self.current_price_setting.clone(),
                        self.current_unit_setting.clone(),
                        &cache.datadir_path,
                    )
                    .into(),
                );
                Task::none()
            }
            Message::View(view::Message::Settings(view::SettingsMessage::DataExportsSection)) => {
                self.setting = Some(
                    GeneralSettingsState::new(
                        self.cube_id.clone(),
                        SettingsSection::DataExports,
                        self.current_price_setting.clone(),
                        self.current_unit_setting.clone(),
                        &cache.datadir_path,
                    )
                    .into(),
                );
                Task::none()
            }
            Message::View(view::Message::Settings(view::SettingsMessage::RecoverySection)) => {
                // Same content state, Recovery face — it hosts the local backup
                // flow plus the Recovery-Kit and Vault-Alerts cards.
                self.vault_descriptor.close();
                self.setting = Some(
                    GeneralSettingsState::new(
                        self.cube_id.clone(),
                        SettingsSection::Recovery,
                        self.current_price_setting.clone(),
                        self.current_unit_setting.clone(),
                        &cache.datadir_path,
                    )
                    .into(),
                );
                let reload_task = self
                    .setting
                    .as_mut()
                    .map(|s| s.reload(daemon, None))
                    .unwrap_or_else(Task::none);
                // Kick the Recovery-Kit status fetch so the card has a fresh
                // copy by the time the user looks at it. The handler is
                // App-level (it needs the authenticated client); we just drop a
                // message onto the queue.
                let load_status = Task::done(Message::View(view::Message::Settings(
                    view::SettingsMessage::RecoveryKit(view::RecoveryKitMessage::LoadStatus),
                )));
                // Same pattern for the Recovery Alerts card — kick its status
                // fetch so the three-tier selector reflects the server.
                let load_alerts = Task::done(Message::View(view::Message::Settings(
                    view::SettingsMessage::RecoveryAlerts(view::RecoveryAlertsMessage::LoadStatus),
                )));
                Task::batch([reload_task, load_status, load_alerts])
            }
            Message::View(view::Message::Settings(view::SettingsMessage::AboutSection)) => {
                self.setting = Some(AboutSettingsState::default().into());
                self.setting
                    .as_mut()
                    .map(|s| s.reload(daemon, None))
                    .unwrap_or_else(Task::none)
            }
            Message::View(view::Message::Settings(view::SettingsMessage::ConnectionsSection)) => {
                // Re-opening the tab keeps the last Re-register result.
                if !self.setting.as_ref().is_some_and(|s| {
                    s.as_any()
                        .is_some_and(|a| a.is::<ConnectionsSettingsState>())
                }) {
                    self.setting = Some(ConnectionsSettingsState::default().into());
                }
                Task::none()
            }
            Message::View(view::Message::Settings(view::SettingsMessage::InstallStatsSection)) => {
                self.setting = Some(InstallStatsState::default().into());
                self.setting
                    .as_mut()
                    .map(|s| s.reload(daemon, None))
                    .unwrap_or_else(Task::none)
            }
            Message::SettingsSaved => {
                self.reload_saved_display_settings(cache);
                self.setting
                    .as_mut()
                    .map(|s| s.update(daemon, cache, message))
                    .unwrap_or_else(Task::none)
            }
            _ => self
                .setting
                .as_mut()
                .map(|s| s.update(daemon, cache, message))
                .unwrap_or_else(Task::none),
        }
    }
}

impl State for SettingsState {
    fn update(
        &mut self,
        daemon: Option<Arc<dyn Daemon + Sync + Send>>,
        cache: &Cache,
        message: Message,
    ) -> Task<Message> {
        if let Message::View(view::Message::Settings(
            view::SettingsMessage::GeneralSection
            | view::SettingsMessage::PaymentChecksSection
            | view::SettingsMessage::DataExportsSection
            | view::SettingsMessage::RecoverySection
            | view::SettingsMessage::AboutSection
            | view::SettingsMessage::ConnectionsSection
            | view::SettingsMessage::InstallStatsSection
            | view::SettingsMessage::BackupMasterSeed(view::BackupWalletMessage::Start),
        )) = &message
        {
            self.recovery_kit.clear_connect_recheck();
        }
        if let Message::View(view::Message::Settings(
            view::SettingsMessage::PaymentChecksSection
            | view::SettingsMessage::DataExportsSection
            | view::SettingsMessage::RecoverySection
            | view::SettingsMessage::AboutSection
            | view::SettingsMessage::ConnectionsSection
            | view::SettingsMessage::InstallStatsSection,
        )) = &message
        {
            let save = self.save_pending_name(cache);
            let switch = self.switch_section(daemon, cache, message);
            return Task::batch([save, switch]);
        }
        self.switch_section(daemon, cache, message)
    }

    fn subscription(&self) -> iced::Subscription<Message> {
        if let Some(setting) = &self.setting {
            setting.subscription()
        } else {
            iced::Subscription::none()
        }
    }

    fn view<'a>(&'a self, menu: &'a Menu, cache: &'a Cache) -> Element<'a, view::Message> {
        use iced::widget::Column;
        let on_recovery_section = matches!(
            menu,
            Menu::Cube(crate::app::menu::CubeSubMenu::Settings(
                crate::app::menu::CubeSettingsOption::Recovery
            ))
        );
        // Recovery-Kit wizard takes over Backup & protection when active
        // (and never hijacks unrelated Cube sections like Display & appearance).
        if on_recovery_section
            && !matches!(self.recovery_kit.flow, recovery_kit::RecoveryKitState::None)
        {
            if let Some(wizard) = crate::app::view::settings::recovery_kit::dispatch(
                &self.recovery_kit.flow,
                &self.recovery_kit.pin,
                self.recovery_kit.status.as_ref(),
                &crate::services::recovery::identity_inputs(
                    cache.connect_email.as_deref(),
                    &cache.cube_name,
                ),
            ) {
                return crate::app::view::dashboard(
                    menu,
                    cache,
                    Column::new().spacing(20).push(wizard),
                );
            }
        }
        // So does the Vault descriptor, opened from Advanced on Backup.
        if on_recovery_section {
            if let Some(step) =
                crate::app::view::settings::advanced::descriptor_step(&self.vault_descriptor, cache)
            {
                return crate::app::view::dashboard(
                    menu,
                    cache,
                    Column::new().spacing(20).push(step),
                );
            }
        }
        if let Some(setting) = &self.setting {
            // Reach into the concrete `GeneralSettingsState` (when
            // that's the active section) so its view can receive the
            // Recovery-Kit status cached on this wrapper. The rest of
            // the sections don't need it and go through the plain
            // `State::view` path.
            if let Some(general) = setting
                .as_any()
                .and_then(|a| a.downcast_ref::<GeneralSettingsState>())
            {
                return general.view_with_recovery_kit(
                    menu,
                    cache,
                    &self.recovery_kit,
                    &self.recovery_alerts,
                );
            }
            setting.view(menu, cache)
        } else {
            // No setting installed yet — the tertiary rail's click would
            // normally auto-dispatch the matching section. Render the
            // dashboard frame only so the rails stay visible while we
            // (effectively) wait a frame for that dispatch.
            crate::app::view::dashboard(menu, cache, iced::widget::Space::new())
        }
    }

    fn reload(
        &mut self,
        _daemon: Option<Arc<dyn Daemon + Sync + Send>>,
        _wallet: Option<Arc<Wallet>>,
    ) -> Task<Message> {
        self.setting = None;
        self.vault_descriptor.close();
        self.recovery_kit.clear_connect_recheck();
        Task::none()
    }

    /// Leaving the page closes the recovery phrase and Vault descriptor
    /// steps and drops any pending Connect slot recheck: none stay active
    /// behind another page.
    fn interrupt(&mut self) {
        if let Some(setting) = &mut self.setting {
            setting.interrupt();
        }
        self.vault_descriptor.close();
        self.recovery_kit.clear_connect_recheck();
    }
}

impl From<SettingsState> for Box<dyn State> {
    fn from(s: SettingsState) -> Box<dyn State> {
        Box::new(s)
    }
}

#[cfg(test)]
mod btcb2_price_settings_tests {
    use super::*;
    use crate::{
        app::settings::{self, CubeSettings},
        chain::ChainId,
        dir::CoincubeDirectory,
        services::fiat::{currency::Currency, PriceSource},
    };

    #[test]
    fn app_settings_saved_refreshes_the_current_panel_before_returning_its_task() {
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let root = tempfile::tempdir().unwrap();
        let (mut app, _) = crate::app::shell_tests::bitcoin_app(root.path());
        app.panels.current = Menu::Cube(crate::app::menu::CubeSubMenu::Settings(
            crate::app::menu::CubeSettingsOption::General,
        ));
        let mut cube = app.cube_settings.clone();
        cube.unit_setting.display_unit = settings::unit::BitcoinDisplayUnit::BTC;
        cube.fiat_price = Some(PriceSetting {
            currency: Currency::EUR,
            ..Default::default()
        });
        let directory = app.cache.datadir_path.network_directory(ChainId::Bitcoin);
        std::fs::create_dir_all(directory.path()).unwrap();
        std::fs::write(
            directory.path().join(settings::SETTINGS_FILE_NAME),
            serde_json::to_vec(&settings::Settings {
                cubes: vec![cube],
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
        app.panels.global_settings.current_unit_setting.display_unit =
            settings::unit::BitcoinDisplayUnit::Sats;
        app.panels.global_settings.current_price_setting.currency = Currency::USD;
        let task = app.update(Message::SettingsSaved);
        // These are panel-owned preferences, not the App cache. No task has
        // been polled: forwarding must already have refreshed them.
        assert_eq!(
            app.panels.global_settings.current_unit_setting.display_unit,
            settings::unit::BitcoinDisplayUnit::BTC
        );
        assert_eq!(
            app.panels.global_settings.current_price_setting.currency,
            Currency::EUR
        );
        drop(task);
    }

    #[tokio::test]
    async fn reopening_and_save_refresh_load_only_the_cubes_chain_preferences() {
        let path =
            std::env::temp_dir().join(format!("coincube-price-reopen-{}", uuid::Uuid::new_v4()));
        let root = CoincubeDirectory::new(path.clone());
        for (chain, currency) in [
            (ChainId::Bitcoin, Currency::USD),
            (ChainId::BitcoinBlake2b, Currency::EUR),
        ] {
            let mut cube = CubeSettings::new_with_raw_id("same-id".into(), "Fixture".into(), chain);
            cube.fiat_price = Some(PriceSetting {
                currency,
                source: PriceSource::Coincube,
                is_enabled: true,
            });
            settings::update_settings_file(&root.network_directory(chain), move |mut s| {
                s.cubes.push(cube);
                Some(s)
            })
            .await
            .unwrap();
        }
        let mut panel = SettingsState::from_directory(
            "same-id".into(),
            &root.network_directory(ChainId::BitcoinBlake2b),
        );
        assert_eq!(panel.current_price_setting.currency, Currency::EUR);
        panel.current_price_setting.currency = Currency::USD;
        let cache = Cache {
            datadir_path: root.clone(),
            fiat_chain: ChainId::BitcoinBlake2b,
            ..Default::default()
        };
        let _ = panel.update(None, &cache, Message::SettingsSaved);
        assert_eq!(panel.current_price_setting.currency, Currency::EUR);
        let bitcoin = SettingsState::from_directory(
            "same-id".into(),
            &root.network_directory(ChainId::Bitcoin),
        );
        assert_eq!(bitcoin.current_price_setting.currency, Currency::USD);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[cfg(test)]
mod connect_recheck_invalidation_tests {
    use super::*;
    use crate::{
        app::state::settings::recovery_kit::{ConnectCopyControl, RecoveryKitState, SeedSource},
        app::view::{
            BackupWalletMessage, RecoveryKitMessage, RecoveryKitMode, SettingsMessage,
            VaultDescriptorMessage,
        },
        gui::settings_sheet::OwnScreenFlow,
        services::coincube::{CoincubeClient, RecoveryKitStatus},
    };

    const MAINNET: &str = "mainnet";

    fn no_kit_status() -> RecoveryKitStatus {
        RecoveryKitStatus {
            has_recovery_kit: false,
            has_encrypted_seed: false,
            has_encrypted_wallet_descriptor: false,
            encryption_scheme: String::new(),
            created_at: None,
            updated_at: None,
            owner_self: None,
            min_envelope_version: None,
        }
    }

    fn arm_connect_recheck(rk: &mut recovery_kit::RecoveryKit, cache: &Cache) -> u64 {
        rk.status = Some(no_kit_status());
        rk.plan_kit_limit = Some(3);
        let _ = recovery_kit::update(
            rk,
            RecoveryKitMessage::ConnectCubesLoaded(
                Ok(vec![]),
                rk.connect_cubes_generation_for_tests(),
            ),
            cache,
            "fixture-cube",
            SeedSource::Mnemonic,
            Some(CoincubeClient::new()),
            Some(7),
            None,
        );
        let _ = recovery_kit::update(
            rk,
            RecoveryKitMessage::StartConnectCopy(RecoveryKitMode::Create),
            cache,
            "fixture-cube",
            SeedSource::Mnemonic,
            Some(CoincubeClient::new()),
            Some(7),
            None,
        );
        assert_eq!(
            rk.connect_copy_control(MAINNET),
            ConnectCopyControl::Checking,
            "recheck should be in flight"
        );
        rk.connect_cubes_generation_for_tests()
    }

    #[test]
    fn interrupt_section_switch_and_recovery_phrase_drop_pending_connect_recheck() {
        let root = tempfile::tempdir().unwrap();
        let cache = Cache {
            datadir_path: crate::dir::CoincubeDirectory::new(root.path().to_path_buf()),
            ..Default::default()
        };

        // 1. Leaving Backup & protection (interrupt) drops the pending recheck.
        let mut state = SettingsState::new(
            "fixture-cube".into(),
            PriceSetting::default(),
            crate::app::settings::unit::UnitSetting::default(),
        );
        let generation = arm_connect_recheck(&mut state.recovery_kit, &cache);
        state.interrupt();
        let _ = recovery_kit::update(
            &mut state.recovery_kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), generation),
            &cache,
            "fixture-cube",
            SeedSource::Mnemonic,
            Some(CoincubeClient::new()),
            Some(7),
            None,
        );
        assert!(matches!(state.recovery_kit.flow, RecoveryKitState::None));
        assert_eq!(
            state.recovery_kit.connect_copy_control(MAINNET),
            ConnectCopyControl::Offer
        );

        // 2. Switching to another Settings section drops the pending recheck.
        let generation = arm_connect_recheck(&mut state.recovery_kit, &cache);
        let _ = state.update(
            None,
            &cache,
            Message::View(view::Message::Settings(SettingsMessage::GeneralSection)),
        );
        let _ = recovery_kit::update(
            &mut state.recovery_kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), generation),
            &cache,
            "fixture-cube",
            SeedSource::Mnemonic,
            Some(CoincubeClient::new()),
            Some(7),
            None,
        );
        assert!(matches!(state.recovery_kit.flow, RecoveryKitState::None));

        // 3. Starting the Recovery Phrase flow drops the pending recheck.
        let _ = state.update(
            None,
            &cache,
            Message::View(view::Message::Settings(SettingsMessage::RecoverySection)),
        );
        let generation = arm_connect_recheck(&mut state.recovery_kit, &cache);
        let _ = state.update(
            None,
            &cache,
            Message::View(view::Message::Settings(SettingsMessage::BackupMasterSeed(
                BackupWalletMessage::Start,
            ))),
        );
        assert_eq!(
            state.active_own_screen_flow(),
            Some(OwnScreenFlow::RecoveryPhrase)
        );
        let _ = recovery_kit::update(
            &mut state.recovery_kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), generation),
            &cache,
            "fixture-cube",
            SeedSource::Mnemonic,
            Some(CoincubeClient::new()),
            Some(7),
            None,
        );
        assert!(matches!(state.recovery_kit.flow, RecoveryKitState::None));
        assert_eq!(
            state.active_own_screen_flow(),
            Some(OwnScreenFlow::RecoveryPhrase)
        );
    }

    #[test]
    fn vault_descriptor_start_and_active_own_screen_guard_drop_pending_connect_recheck() {
        use crate::services::coincube::{ConnectPlan, PlanEntitlements, PlanStatus, PlanTier};
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let root = tempfile::tempdir().unwrap();
        let (mut app, _) = crate::app::shell_tests::bitcoin_app(root.path());
        // Load a Pro plan so `route_recovery_kit` syncs a non-zero kit limit
        // and `ConnectCubesLoaded(Ok(vec![]))` would open the wizard if
        // `connect_recheck` were still armed.
        app.panels.connect.account.plan = Some(ConnectPlan {
            plan: PlanTier::Pro,
            status: PlanStatus::Active,
            renewal_at: None,
            entitlements: PlanEntitlements {
                recovery_kit_limit: Some(3),
                ..PlanEntitlements::default()
            },
            billing_cycle: None,
            plan_provenance: None,
            pending_plan: None,
            pending_plan_at: None,
            pending_billing_cycle: None,
            payment_method: None,
            auto_renew: None,
            next_charge_at: None,
            next_charge_amount: None,
            grace_ends_at: None,
        });
        assert_eq!(app.panels.connect.account.connect_kit_limit(), Some(3));

        // 1. Starting VaultDescriptor drops an in-flight connect recheck.
        let generation =
            arm_connect_recheck(&mut app.panels.global_settings.recovery_kit, &app.cache);
        let _ = app.update(Message::View(view::Message::Settings(
            SettingsMessage::VaultDescriptor(VaultDescriptorMessage::Start),
        )));
        let _ = app.update(Message::View(view::Message::Settings(
            SettingsMessage::RecoveryKit(RecoveryKitMessage::ConnectCubesLoaded(
                Ok(vec![]),
                generation,
            )),
        )));
        assert!(matches!(
            app.panels.global_settings.recovery_kit.flow,
            RecoveryKitState::None
        ));
        assert_eq!(
            app.panels
                .global_settings
                .recovery_kit
                .connect_copy_control(MAINNET),
            ConnectCopyControl::Offer
        );

        // 2. Defense-in-depth in route_recovery_kit: even if a recheck was
        // still set while another own-screen flow is active, ConnectCubesLoaded
        // refreshes the cached Cubes without hijacking the active flow.
        let generation =
            arm_connect_recheck(&mut app.panels.global_settings.recovery_kit, &app.cache);
        app.panels.global_settings.vault_descriptor.step = vault_descriptor::DescriptorStep::Intro;
        assert_eq!(
            app.panels.global_settings.active_own_screen_flow(),
            Some(OwnScreenFlow::VaultDescriptor)
        );
        let _ = app.update(Message::View(view::Message::Settings(
            SettingsMessage::RecoveryKit(RecoveryKitMessage::ConnectCubesLoaded(
                Ok(vec![]),
                generation,
            )),
        )));
        assert!(matches!(
            app.panels.global_settings.recovery_kit.flow,
            RecoveryKitState::None
        ));
        assert_eq!(
            app.panels.global_settings.active_own_screen_flow(),
            Some(OwnScreenFlow::VaultDescriptor)
        );
    }

    #[test]
    fn failed_plan_fetch_retries_from_backup_load_status_and_save_to_connect() {
        use crate::app::view::ConnectAccountMessage;
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let root = tempfile::tempdir().unwrap();
        let (mut app, _) = crate::app::shell_tests::bitcoin_app(root.path());
        app.panels.connect.account.client.set_token("test-token");
        app.panels.connect.account.step =
            crate::app::state::connect::account::ConnectFlowStep::Dashboard;
        app.panels.connect.account.user = Some(crate::services::coincube::User {
            id: 1,
            email: "alice@example.invalid".into(),
            email_verified: Some(true),
            display_name: None,
        });
        app.panels.connect.cube.server_cube_id = Some(7);
        app.panels.global_settings.recovery_kit.status = Some(no_kit_status());
        let list_gen = app
            .panels
            .global_settings
            .recovery_kit
            .connect_cubes_generation_for_tests();
        let _ = recovery_kit::update(
            &mut app.panels.global_settings.recovery_kit,
            RecoveryKitMessage::ConnectCubesLoaded(Ok(vec![]), list_gen),
            &app.cache,
            "fixture-cube",
            SeedSource::Mnemonic,
            Some(CoincubeClient::new()),
            Some(7),
            None,
        );

        // Drive an initial failed plan reload through the account panel.
        let gen = app.panels.connect.account.session_generation();
        let _ = app.panels.connect.account.plan_fetch_task();
        let _ = app.update(Message::View(view::Message::ConnectAccount(
            ConnectAccountMessage::PlanReloaded(None, gen, u64::MAX),
        )));
        assert!(app.panels.connect.account.plan_fetch_failed());
        assert!(app.panels.global_settings.recovery_kit.plan_fetch_failed);
        assert_eq!(
            app.panels
                .global_settings
                .recovery_kit
                .connect_copy_control(MAINNET),
            ConnectCopyControl::Offer
        );

        // StartConnectCopy retries the failed plan request and clears the flag.
        let task = app.update(Message::View(view::Message::Settings(
            SettingsMessage::RecoveryKit(RecoveryKitMessage::StartConnectCopy(
                RecoveryKitMode::Create,
            )),
        )));
        assert!(app
            .panels
            .global_settings
            .recovery_kit
            .has_pending_connect_recheck());
        assert_eq!(task.units(), 2, "list_cubes and plan retry tasks spawned");
        assert!(!app.panels.connect.account.plan_fetch_failed());
        assert!(!app.panels.global_settings.recovery_kit.plan_fetch_failed);

        // Fail again and confirm LoadStatus also triggers a plan retry.
        app.panels
            .global_settings
            .recovery_kit
            .clear_connect_recheck();
        let _ = app.update(Message::View(view::Message::ConnectAccount(
            ConnectAccountMessage::PlanReloaded(None, gen, u64::MAX),
        )));
        assert!(app.panels.connect.account.plan_fetch_failed());
        let task = app.update(Message::View(view::Message::Settings(
            SettingsMessage::RecoveryKit(RecoveryKitMessage::LoadStatus),
        )));
        assert!(task.units() >= 1, "LoadStatus retries failed plan fetch");
        assert!(!app.panels.connect.account.plan_fetch_failed());
        assert!(!app.panels.global_settings.recovery_kit.plan_fetch_failed);
    }
}
