//! App-owned recovery context, consent and off-page result routing.
use super::*;

impl App {
    pub(super) fn route_recovery_kit(&mut self, msg: view::RecoveryKitMessage) -> Task<Message> {
        let seed_source = if self.cube_settings.is_passkey_cube() {
            crate::app::state::settings::recovery_kit::SeedSource::Passkey
        } else {
            crate::app::state::settings::recovery_kit::SeedSource::Mnemonic
        };
        let client = self.authenticated_coincube_client();
        let server_cube_id = self.panels.connect.cube.server_cube_id;
        let wallet = self
            .wallet
            .clone()
            .filter(|wallet| wallet.supports_inheritance());
        let local_cube_id = self.cube_settings.id.clone();
        let imported = self
            .cube_settings
            .bitcoin_import
            .as_deref()
            .and_then(|import| {
                let attachment = import.active_attachment()?;
                let daemon = self.panels.imported_bitcoin.as_ref()?.backup_daemon()?;
                Some(
                    crate::app::state::settings::recovery_kit::ImportedBackupSource {
                        import_operation_id: import.operation_id,
                        imported_claim_source: self.cube_settings.imported_claim_source.clone(),
                        signer_metadata: Some(
                            crate::services::recovery::imported::encrypted_signer_metadata(
                                &self.datadir.network_directory(self.cube_settings.network),
                                &attachment.wallet_id,
                            )
                            .ok()?,
                        ),
                        descriptor: attachment.descriptor.clone(),
                        name: self.cube_settings.name.clone(),
                        birthday: attachment.birthday,
                        initial_lookahead: attachment.initial_lookahead,
                        chain: self.cube_settings.network,
                        daemon,
                    },
                )
            });
        // The Connect copy's slot check reads the plan as it is now.
        self.panels.global_settings.recovery_kit.plan_kit_limit =
            self.panels.connect.account.connect_kit_limit();
        self.panels.global_settings.recovery_kit.plan_fetch_failed =
            self.panels.connect.account.plan_fetch_failed();
        let is_load_status = matches!(msg, view::RecoveryKitMessage::LoadStatus);
        let is_start_connect = matches!(msg, view::RecoveryKitMessage::StartConnectCopy(_));
        let plan_failed_before = self.panels.connect.account.is_authenticated()
            && self.panels.connect.account.plan_fetch_failed();
        // A delayed `list_cubes()` answer must never open the Recovery Kit
        // wizard over another active own-screen flow (such as Recovery Phrase
        // or Vault Descriptor); drop any pending recheck while letting the
        // answer still refresh the row's cached Cubes.
        if matches!(msg, view::RecoveryKitMessage::ConnectCubesLoaded(..))
            && self
                .panels
                .global_settings
                .active_own_screen_flow()
                .is_some()
        {
            self.panels
                .global_settings
                .recovery_kit
                .clear_connect_recheck();
        }
        let task = crate::app::state::settings::recovery_kit::update_with_imported(
            &mut self.panels.global_settings.recovery_kit,
            msg,
            &self.cache,
            &local_cube_id,
            seed_source,
            client,
            server_cube_id,
            wallet,
            imported,
        );
        if plan_failed_before
            && (is_load_status
                || (is_start_connect
                    && self
                        .panels
                        .global_settings
                        .recovery_kit
                        .has_pending_connect_recheck()))
        {
            let plan_retry = self.panels.connect.account.plan_fetch_task();
            self.panels.global_settings.recovery_kit.plan_fetch_failed =
                self.panels.connect.account.plan_fetch_failed();
            return Task::batch([task, plan_retry]);
        }
        task
    }

    /// Backup › Advanced › Vault descriptor. Reads the loaded Vault and
    /// touches no Recovery Kit record.
    pub(super) fn route_vault_descriptor(
        &mut self,
        msg: view::VaultDescriptorMessage,
    ) -> Task<Message> {
        if matches!(msg, view::VaultDescriptorMessage::Start) {
            self.panels
                .global_settings
                .recovery_kit
                .clear_connect_recheck();
        }
        crate::app::state::settings::vault_descriptor::update(
            &mut self.panels.global_settings.vault_descriptor,
            msg,
            self.wallet.as_deref(),
        )
    }

    pub(super) fn route_recovery_alerts(
        &mut self,
        msg: view::RecoveryAlertsMessage,
    ) -> Task<Message> {
        let client = self.authenticated_coincube_client();
        let server_cube_id = self.panels.connect.cube.server_cube_id;
        let wallet = self.wallet.clone();
        let entitled = self.panels.connect.account.is_recovery_alerts_entitled();
        let escrow_entitled = self.panels.connect.account.is_inheritance_escrow_entitled();
        let session_generation = self.panels.connect.account.session_generation();
        let local_cube_id = self.cube_settings.id.clone();
        // A *successful, current-session* status load is the only message
        // that reveals an eligible Vault for the one-time prompt; a
        // *successful user change* means the owner has engaged with the
        // alerts decision, so the prompt must never re-fire for this Cube
        // (else turning alerts off would immediately re-nudge — the
        // residual nudge is the banner, not the modal). Classify before
        // `msg` is moved into `update`.
        //
        // Gate the load on `Ok` + a matching generation: a failed load
        // leaves the monitoring state unknown (or resets it to no-vault),
        // and `update` drops a stale-generation load without hydrating
        // anything (see its guard), so neither reveals a fresh eligible
        // state to prompt off.
        let is_status_load = matches!(
            msg,
            view::RecoveryAlertsMessage::StatusLoaded(Ok(_), gen)
                if gen == session_generation
        );
        // Only an *accepted* change counts as engagement. `update` drops
        // a `ChangeResult` whose captured generation no longer matches the
        // active session (see its stale-result guard), so gate on the same
        // match here — otherwise a stale success that never touched state
        // would still permanently mark the prompt answered.
        let is_ok_change = matches!(
            msg,
            view::RecoveryAlertsMessage::ChangeResult(Ok(_), gen, _)
                if gen == session_generation
        );
        let task = crate::app::state::settings::recovery_alerts::update(
            &mut self.panels.global_settings.recovery_alerts,
            msg,
            client,
            server_cube_id,
            wallet,
            entitled,
            escrow_entitled,
            session_generation,
            &self.cache,
            &local_cube_id,
        );
        // The owner engaged with the alerts decision via the card → mark
        // the prompt answered (durably) so the modal never fires for this
        // Cube again.
        let engaged = if is_ok_change && !self.cube_settings.recovery_alerts_prompt_answered {
            self.cube_settings.recovery_alerts_prompt_answered = true;
            self.persist_recovery_alerts_answered()
        } else {
            Task::none()
        };
        // Existing-Vault trigger (PR 3): a just-resolved `StatusLoaded`
        // may have revealed an eligible (keyholders, monitoring off,
        // unanswered) Vault. Offer the one-time consent prompt now.
        let prompt = if is_status_load {
            self.maybe_show_recovery_alerts_prompt()
        } else {
            Task::none()
        };
        Task::batch([task, engaged, prompt])
    }
}

impl App {
    /// Show the one-time recovery-alerts consent prompt (PR 3) when this device
    /// holds the Vault and that Vault has keyholders, a Connect session, and no
    /// monitoring yet — and the prompt hasn't already been answered for this
    /// Cube. A walletless instance (`App::new_without_wallet`) can still have a
    /// Connect cube with keyholders, so gate on the local wallet or it would
    /// consent on behalf of a Vault it doesn't hold. Idempotent within a
    /// session (the overlay flag guards re-entry); the durable answer lives in
    /// `CubeSettings::recovery_alerts_prompt_answered`.
    ///
    /// Only ever called off the back of a monitoring-status load, because that
    /// load is what resolves the recipient list this gates on. Calling it any
    /// earlier reads an empty list and silently declines to prompt — which is
    /// exactly how the prompt used to be unreachable in every build.
    ///
    /// The returned task clears keyboard focus when the prompt opens: the
    /// content beneath it stays mounted (so it keeps its scroll offsets and
    /// other widget state), and a control focused before the prompt appeared
    /// must not go on taking Enter or Space behind it.
    pub(super) fn maybe_show_recovery_alerts_prompt(&mut self) -> Task<Message> {
        if should_show_recovery_alerts_prompt(
            self.show_recovery_alerts_prompt,
            self.cube_settings.recovery_alerts_prompt_answered,
            self.panels.connect.account.is_authenticated(),
            self.panels.connect.cube.server_cube_id.is_some(),
            self.panels.connect.account.is_recovery_alerts_entitled(),
            !self
                .panels
                .global_settings
                .recovery_alerts
                .recipients
                .notified
                .is_empty(),
            self.panels.global_settings.recovery_alerts.alerts_on(),
            self.wallet
                .as_ref()
                .is_some_and(|wallet| wallet.supports_inheritance()),
        ) {
            self.show_recovery_alerts_prompt = true;
            return iced_runtime::task::widget(
                iced::advanced::widget::operation::focusable::unfocus(),
            );
        }
        Task::none()
    }

    /// Persist this Cube's "answered the consent prompt" flag to the settings
    /// file (PR 3). The in-memory `cube_settings` copy is set by the caller; this
    /// just makes it durable so the prompt never re-fires across restarts.
    pub(super) fn persist_recovery_alerts_answered(&self) -> Task<Message> {
        let network_dir = self
            .cache
            .datadir_path
            .network_directory(self.cache.chain());
        let cube_id = self.cube_settings.id.clone();
        Task::perform(
            async move {
                settings::update_settings_file(&network_dir, |mut s| {
                    if let Some(cube) = s.cubes.iter_mut().find(|c| c.id == cube_id) {
                        cube.recovery_alerts_prompt_answered = true;
                    }
                    Some(s)
                })
                .await
                .map_err(|e| {
                    crate::user_error::UserError::logged(
                        "Couldn't save that preference",
                        "Try again. If it keeps failing, contact support and quote the reference below.",
                        crate::user_error::CC_CONFIG,
                        true,
                        e,
                    )
                    .toast()
                })
            },
            |res: Result<(), String>| match res {
                Ok(()) => Message::SettingsSaved,
                Err(e) => Message::View(view::Message::ShowError(e)),
            },
        )
    }
    pub(super) fn handle_recovery_alerts_consent(&mut self, accept: bool) -> Task<Message> {
        // Answer the one-time consent prompt (PR 3). Dismiss the overlay
        // either way.
        self.show_recovery_alerts_prompt = false;
        if !accept {
            // Decline: record durably and move on — never re-prompt.
            self.cube_settings.recovery_alerts_prompt_answered = true;
            return self.persist_recovery_alerts_answered();
        }
        // Accept: turn alerts on now (cube-scoped POST). Route the result
        // through the settings card's `ChangeResult`, which reflects
        // alerts-on on the card AND — on `Ok` — marks + persists the prompt
        // answered (the shared `is_ok_change` handler below). So the answer
        // is recorded only after the enable actually succeeds: a
        // post-dispatch API failure surfaces there and leaves the prompt
        // un-answered, so it re-fires later. `enable_alerts` is idempotent,
        // so a redundant accept is safe.
        //
        // If the Connect session dropped while the overlay was up (token
        // expiry / account switch) there's nothing to dispatch: leave the
        // prompt un-answered (it re-fires once Connect is back) and surface
        // a visible error rather than failing silently.
        let gen = self.panels.connect.account.session_generation();
        match (
            self.authenticated_coincube_client(),
            self.panels.connect.cube.server_cube_id,
        ) {
            (Some(client), Some(cube_id)) => Task::perform(
                async move {
                    crate::services::inheritance::enable_alerts(&client, cube_id)
                        .await
                        .map_err(|e| e.to_string())
                },
                move |res| {
                    Message::View(view::Message::Settings(
                        view::SettingsMessage::RecoveryAlerts(
                            view::RecoveryAlertsMessage::ChangeResult(res, gen, None),
                        ),
                    ))
                },
            ),
            _ => Task::done(Message::View(view::Message::ShowError(
                "Couldn't reach your Connect account — recovery alerts weren't turned \
                     on. We'll ask again."
                    .to_string(),
            ))),
        }
    }
}

/// Vault creation's "Update your Recovery Kit" (CDSK-34).
impl App {
    /// Offer "Update your Recovery Kit" over the Vault this Cube has just
    /// gained, when a kit doesn't hold it yet. Called once, on the Vault's
    /// first open after Create Vault. The Vault is already created and
    /// running; the step only adds to the Cube's kits.
    pub fn open_vault_kit_update(&mut self) {
        if self.vault_kit.is_some() {
            return;
        }
        let Some(wallet) = self.wallet.as_deref() else {
            return;
        };
        self.vault_kit = vault_kit::VaultKit::offer(&self.cube_settings, wallet).map(Box::new);
    }

    fn vault_kit_tier(&self) -> settings::global::AccountTier {
        use settings::global::GlobalSettings;
        GlobalSettings::load_account_tier(&GlobalSettings::path(&self.cache.datadir_path))
    }

    pub(super) fn route_vault_kit(&mut self, msg: vault_kit::VaultKitMessage) -> Task<Message> {
        let client = self.authenticated_coincube_client();
        let account = client
            .as_ref()
            .and(self.panels.connect.account.user.as_ref())
            .map(|user| user.id);
        let server_cube_id = self.panels.connect.cube.server_cube_id;
        let tier = self.vault_kit_tier();
        let Some(kit) = self.vault_kit.as_mut() else {
            return Task::none();
        };
        let task = kit.update(
            msg,
            &vault_kit::VaultKitContext {
                cache: &self.cache,
                cube: &self.cube_settings,
                client,
                account,
                server_cube_id,
                tier,
            },
        );
        if kit.closed() {
            // Skipped or done: back to the Vault. Whatever was saved is
            // already recorded; a skip wrote nothing.
            self.vault_kit = None;
        }
        task
    }

    pub(super) fn vault_kit_view(&self) -> Option<Element<'_, view::Message>> {
        let kit = self.vault_kit.as_deref()?;
        let connect_able = matches!(
            self.vault_kit_tier(),
            settings::global::AccountTier::Pro | settings::global::AccountTier::Estate
        ) && self.authenticated_coincube_client().is_some()
            && self.panels.connect.cube.server_cube_id.is_some();
        Some(kit.view(
            &self.cube_settings.name,
            self.cache.connect_email.clone(),
            self.cube_settings.network,
            self.vault_kit_tier(),
            connect_able,
            matches!(
                self.cache.theme_mode,
                coincube_ui::theme::palette::ThemeMode::Light
            ),
        ))
    }
}
