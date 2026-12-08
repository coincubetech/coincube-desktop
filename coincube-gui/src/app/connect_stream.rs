//! Connect stream health, panel routing and device registration renewal.
use super::*;

impl App {
    /// Register the current Connect device and bring its signing stream online.
    pub(super) fn ensure_connect_ready(&mut self) -> Task<Message> {
        if let Some(retry) = self.retry_opening_session_save() {
            return retry;
        }
        // On such a Cube every step below runs on its own session: the
        // access token is its client's, never the one `connect.json` holds
        // now (I3). `None` on every other Cube.
        let pinned_tokens = self.pinned_tokens();
        if self.cache.connect_served && pinned_tokens.is_none() {
            return Task::none();
        }
        // A retry once the session is saved keeps the retry state shown:
        // the bootstrap's own failures answer with a notice, not a message
        // this App could clear a "starting" state on. It reads ready once
        // the stream is up.
        // The user is signed in to Connect but the signing stream
        // isn't ready. Run the same device-registration + stream
        // bootstrap the in-app login flow does, sourcing tokens
        // from `connect.json`. The async block decides the next
        // message itself so we can give accurate feedback: some
        // networks (e.g. testnet4) have no `grpc_url` in their
        // ServiceConfig, meaning Connect/Keychain relay signing is
        // unavailable there no matter how often the user retries —
        // we say so and point them at local Wi-Fi pairing instead.
        let chain = self.cache.chain();
        let base_url = self.connect_base_url();
        let datadir = self.cache.datadir_path.clone();
        let expected_email = self.expected_stream_registration_email();
        let shared_auth = if self.connect_email == expected_email {
            self.connect_auth.clone()
        } else {
            None
        };
        let cube_uuid = if self.cube_settings.id.is_empty() {
            None
        } else {
            Some(self.cube_settings.id.clone())
        };
        // The device/stream bootstrap below populates grpc_url /
        // tokens / device_id but NOT the cube's server-side id. When
        // that id is the missing Keychain prerequisite, register it
        // here too — otherwise "Sign with Connect" can never resolve
        // it. A live panel session registers through its authenticated
        // client; a restored connect.json (or remote) session whose
        // panel hasn't reached Dashboard has no panel client, so the
        // panel path would no-op — register directly from the restored
        // tokens (the same source the device bootstrap uses) and feed
        // the result back through the normal `CubeRegistered` path so
        // `current_cube_server_id` still populates.
        // Only an entry this host issued (`Account::api_base_url`) gives a
        // token, device id or cursor here: a session another host issued is
        // never presented to this one.
        let issuer = crate::services::connect::client::cache::issuing_api(
            &base_url,
            &crate::services::coincube_api_base_url(),
        );
        let cube_registration = if self.cache.current_cube_server_id.is_some() {
            Task::none()
        } else if self.panels.connect.account.is_authenticated() {
            self.panels.connect.ensure_cube_registered()
        } else if let Some(generation) = self.panels.connect.cube.begin_external_registration() {
            let datadir = datadir.clone();
            let net_str = settings::network_to_api_string(chain);
            let cube_name = self.cube_settings.name.clone();
            // Report this Cube's Vault presence so other devices can
            // evaluate the duress vault gate (PLAN-duress-vault-gate
            // PR 3). Monotonic upgrade-only: report `true` only when
            // this device holds the Vault, else omit (never clobber a
            // `true` reported by another device). Captured before the
            // async move.
            let cube_has_vault = self.cube_settings.vault_wallet_id.is_some().then_some(true);
            // Same for this device's Spark Stable Balance decision:
            // `None` is omitted, so it never clobbers another device's.
            let cube_spark_stable_balance = self.cube_settings.spark_stable_balance;
            // A Cube regenerated before it ever registered keeps its mark.
            let cube_mark_variation =
                crate::services::coincube::RegisterCubeRequest::mark_variation_for(
                    self.cube_settings.mark_variation,
                );
            let cube_mark_style = crate::services::coincube::RegisterCubeRequest::mark_style_for(
                self.cube_settings.mark_style,
            );
            let cube_uuid = cube_uuid.clone();
            let registration_email = expected_email.clone();
            let registration_base_url = base_url.clone();
            let registration_pin = pinned_tokens
                .as_ref()
                .map(|tokens| tokens.access_token.clone());
            let registration_issuer = issuer.clone();
            Task::perform(
                async move {
                    use crate::services::coincube::{CoincubeClient, RegisterCubeRequest};
                    use crate::services::connect::client::cache::Account;
                    let uuid = cube_uuid.ok_or_else(|| "no cube uuid".to_string())?;
                    let email = registration_email.ok_or_else(|| {
                        "EnsureConnectReady: no active Connect email to register the cube"
                            .to_string()
                    })?;
                    let access_token = match registration_pin {
                        Some(pinned) => pinned,
                        None => {
                            Account::from_cache(&datadir.network_directory(chain), &email)
                                .ok()
                                .flatten()
                                .filter(|account| account.issued_by(registration_issuer.as_deref()))
                                .ok_or_else(|| {
                                    "EnsureConnectReady: no cached Connect session to \
                                 register the cube"
                                        .to_string()
                                })?
                                .tokens
                                .access_token
                        }
                    };
                    let mut client = CoincubeClient::with_base_url(registration_base_url);
                    client.set_token(&access_token);
                    client
                        .register_cube(RegisterCubeRequest {
                            uuid,
                            name: cube_name,
                            network: net_str,
                            has_vault: cube_has_vault,
                            spark_stable_balance: cube_spark_stable_balance,
                            mark_variation: cube_mark_variation,
                            mark_style: cube_mark_style,
                        }) // upgrade-only Option<bool>
                        .await
                        .map_err(|e| {
                            crate::app::state::connect::cube::CubeRegistrationError::from(&e)
                        })
                },
                move |r| {
                    Message::View(view::Message::ConnectCube(
                        view::ConnectCubeMessage::CubeRegistered {
                            generation,
                            result: r,
                        },
                    ))
                },
            )
        } else {
            // A registration is already in flight — claimed either by
            // this branch on an earlier press or by the panel. Skip the
            // duplicate; the bootstrap below still runs, which is the
            // part a second press is actually asking for.
            Task::none()
        };
        let carry_unsaved_id = pinned_tokens.is_some();
        let bootstrap = Task::perform(
            async move {
                use crate::services::connect::client::cache::Account;
                use crate::services::connect::grpc::bootstrap::ensure_device_registered_best_effort;

                let info_toast = |msg: &str| {
                    Message::View(view::Message::ShowToast(log::Level::Info, msg.to_string()))
                };

                let network_dir = datadir.network_directory(chain);
                let Some(expected_email) = expected_email else {
                    tracing::warn!(
                        "EnsureConnectReady: no active Connect email to match connect.json"
                    );
                    return info_toast(
                        "Couldn't find a Connect session. Sign in to Connect, or pair \
                         a phone over Wi-Fi to sign locally.",
                    );
                };
                // A Connect-served Cube's tokens are its own, whatever
                // `connect.json` holds now; every other Cube reads the file.
                let (email, cached_tokens) = match pinned_tokens {
                    Some(pinned) => (expected_email, pinned),
                    None => {
                        let Some(account) = Account::from_cache(&network_dir, &expected_email)
                            .ok()
                            .flatten()
                            .filter(|account| account.issued_by(issuer.as_deref()))
                        else {
                            tracing::warn!(
                                "EnsureConnectReady: no cached Connect account for active email"
                            );
                            return info_toast(
                                "Couldn't find this Connect session. Sign in to Connect, or \
                                 pair a phone over Wi-Fi to sign locally.",
                            );
                        };
                        (account.email, account.tokens)
                    }
                };
                let pinned = carry_unsaved_id;
                let tokens_arc =
                    connect_registration_auth(shared_auth, cached_tokens, &network_dir, &email)
                        .await;

                let Some(grpc_url) =
                    crate::services::connect::client::resolve_connect_grpc_url_for(&base_url).await
                else {
                    // No gRPC endpoint for this network — Connect
                    // relay signing can't work here. Don't pretend
                    // a retry will help.
                    tracing::info!("EnsureConnectReady: no Connect gRPC URL available for {chain}");
                    return info_toast(
                        "Mobile signing over Connect isn't available on this network. \
                         Pair a phone over Wi-Fi to sign locally instead.",
                    );
                };

                // Same helper as every other registration path — see
                // the note on the in-app login path above.
                let device_name = crate::utils::device::signer_device_label(chain);
                // An id that could not be saved (the shared file moved on)
                // still serves a Connect-served Cube pinned to its session;
                // every other Cube needs it saved, as before.
                // A cached device id is reused only from an entry the same host
                // issued (`issuer` above).
                let Some(registered) = ensure_device_registered_best_effort(
                    &grpc_url,
                    tokens_arc.clone(),
                    &network_dir,
                    &email,
                    device_name,
                    env!("CARGO_PKG_VERSION").to_string(),
                    std::env::consts::OS.to_string(),
                    issuer.as_deref(),
                )
                .await
                .filter(|registered| registered.persisted || pinned) else {
                    return info_toast(
                        "Couldn't register this device with Connect. Try again, or pair a \
                         phone over Wi-Fi to sign locally.",
                    );
                };

                // gRPC is available and the device is registered —
                // bring the stream up so the cache fields populate,
                // then the user can retry Sign via Keychain.
                Message::TriggerConnectStreamReady {
                    chain,
                    datadir,
                    tokens: tokens_arc,
                    email,
                    cube_uuid,
                    device_id: (!registered.persisted).then_some(registered.device_id),
                }
            },
            |m| m,
        );
        Task::batch([cube_registration, bootstrap])
    }

    fn retry_opening_session_save(&mut self) -> Option<Task<Message>> {
        // A Bitcoin Blake2b Cube still on the session it was opened with
        // brings its pipeline up from that session. Until that session is
        // saved, this is the retry: save it again (`save_served_session`).
        if self.runs_on_opening_session() {
            match &self.served_session {
                ServedSession::Saved { .. } => {}
                ServedSession::Saving => return Some(Task::none()),
                ServedSession::NotSaved | ServedSession::Failed => {
                    self.served_session = ServedSession::NotSaved;
                    let save = self.save_served_session();
                    // A local Cube that cannot save a whole session (no
                    // matching saved sign-in) takes the Bitcoin path below,
                    // which uses the session in `connect.json` or says none
                    // was found, instead of doing nothing.
                    if self.cache.connect_served || self.served_session == ServedSession::Saving {
                        return Some(save);
                    }
                }
            }
        }
        None
    }

    fn expected_stream_registration_email(&self) -> Option<String> {
        match &self.served_session {
            ServedSession::Saved { email, .. } if self.cache.connect_served => Some(email.clone()),
            _ => self
                .connect_email
                .clone()
                .or_else(|| self.cache.connect_email.clone()),
        }
    }

    /// Top-level handler for `Message::ConnectStream`. PR A logs and
    /// persists the latest event seq; PR B's session-routing logic is
    /// folded in here when the per-modal dispatch lands.
    pub(super) fn handle_connect_stream(
        &mut self,
        event: crate::services::connect::grpc::ConnectStreamMessage,
    ) -> Task<Message> {
        use crate::services::connect::grpc::ConnectStreamMessage as M;
        match event {
            M::Connected => {
                log::info!("[CONNECT GRPC] Stream connected");
                self.connect_renewal = Renewal::default();
                self.set_connect_status(ConnectionStatus::Connected)
            }
            M::Disconnected(reason) => {
                log::warn!("[CONNECT GRPC] Stream disconnected: {}", reason);
                // The stream reports a failure before announcing its retry;
                // keep that failure until a connection succeeds. A drop from
                // a live stream reads as Reconnecting…, the first attempt
                // as Connecting….
                match self.cache.connect_stream_status {
                    ConnectionStatus::Connected => {
                        self.set_connect_status(ConnectionStatus::Reconnecting)
                    }
                    ConnectionStatus::Inactive => {
                        self.set_connect_status(ConnectionStatus::Connecting)
                    }
                    _ => Task::none(),
                }
            }
            M::Trouble(trouble) => {
                use crate::services::connect::grpc::trouble::Trouble;
                // A renewal in progress or one that needs the user outranks
                // the stream's own trouble.
                if matches!(
                    self.cache.connect_stream_status,
                    ConnectionStatus::Renewing | ConnectionStatus::RenewFailed
                ) {
                    return Task::none();
                }
                self.set_connect_status(match trouble {
                    Trouble::Offline => ConnectionStatus::Offline,
                    Trouble::Unreachable => ConnectionStatus::Reconnecting,
                })
            }
            M::Refused(refusal) => {
                use crate::services::connect::grpc::trouble::Refusal;
                match refusal {
                    // Connect has no record of this id: renew it (C1).
                    Refusal::DeviceUnknown => self.renew_connect_device(false),
                    // Removed from the account: never renewed (C3). Signing
                    // out drops the stream.
                    Refusal::DeviceRevoked => {
                        log::warn!("[CONNECT] This computer was removed from the Connect account");
                        match self.stream_session_end_identity() {
                            StreamSessionEnd::Known(identity) => {
                                self.end_removed_computer_session(identity)
                            }
                            StreamSessionEnd::Wait(task) => task,
                            StreamSessionEnd::Superseded => Task::none(),
                        }
                    }
                    // A server without reasons: renewing could undo a
                    // removal, so the user decides (Try again).
                    Refusal::Unexplained => self.set_connect_status(ConnectionStatus::RenewFailed),
                }
            }
            // A Connect-served Bitcoin Blake2b Cube cannot take another
            // session while open (I3), so an ended one ends its Connect
            // services for good instead of retrying for ever.
            M::SessionEnded(err) if self.cache.connect_served => self.end_served_session(err),
            // Elsewhere an ended session is handled like an in-stream error:
            // the stream retries with backoff and reads the shared token
            // again on each attempt.
            M::Error(err) | M::SessionEnded(err) => {
                log::warn!("[CONNECT GRPC] Stream error: {}", err);
                if matches!(
                    self.cache.connect_stream_status,
                    ConnectionStatus::Renewing | ConnectionStatus::RenewFailed
                ) {
                    return Task::none();
                }
                self.set_connect_status(ConnectionStatus::Reconnecting)
            }
            M::SessionEvent(session_event) => self.handle_connect_session_event(session_event),
            M::DuressActivated { unlock_at, source } => {
                self.handle_connect_duress_activated(unlock_at, source)
            }
            M::DuressCleared => self.handle_connect_duress_cleared(),
            M::DuressDisabled { account_id } => {
                // Issue 2: duress disabled account-wide on another device. Disarm
                // THIS device locally (clear Cube PIN hashes + local state +
                // queue) — no UI lock, no wipe. `reconcile_duress_disarm` only
                // touches a matching Connect enrollment, so a sovereign local
                // enrollment (or an unrelated account) is left untouched. Refresh
                // the Duress panel afterwards if the user is sitting in it.
                log::info!("[CONNECT GRPC] Duress disabled remotely");
                let datadir = self.datadir.clone();
                let gen = self.panels.connect.account.session_generation();
                // Taken as the event arrives: an enrollment that changes
                // after this, while the reconcile waits for the operation
                // lock, is newer than the disable it reports.
                let seen = crate::services::duress::enrollment_revision(datadir.path());
                Task::perform(
                    async move { reconcile_duress_disarm(datadir, account_id, seen).await },
                    move |res| {
                        Message::View(view::Message::ConnectAccount(
                            view::ConnectAccountMessage::Duress(
                                view::DuressMessage::DisarmComplete(res, gen),
                            ),
                        ))
                    },
                )
            }
        }
    }

    fn handle_connect_session_event(
        &self,
        session_event: crate::services::connect::grpc::connect_v1::SessionEvent,
    ) -> Task<Message> {
        log::info!(
            "[CONNECT GRPC] SessionEvent seq={} type={:?} session={}",
            session_event.event_seq,
            session_event.event_type,
            session_event.session_id,
        );
        // Persist the latest seq so a restart resumes from the
        // right cursor. Best-effort — log and continue on error.
        let seq = session_event.event_seq;
        let persist_task = if let Some(email) = self.connect_email.clone() {
            let network_dir = self.datadir.network_directory(self.cache.chain());
            // The cursor is this stream's host's: an entry another host
            // issued keeps its own.
            let issuer = crate::services::connect::client::cache::issuing_api(
                &self.connect_base_url(),
                &crate::services::coincube_api_base_url(),
            );
            // This Cube's own cursor: another Cube of the account resumes
            // from its own.
            let cube_id = self.cube_settings.id.clone();
            Task::perform(
                async move {
                    if let Err(e) =
                        crate::services::connect::client::cache::set_last_seen_event_seq_for_email(
                            &network_dir,
                            &email,
                            seq,
                            issuer.as_deref(),
                            Some(cube_id.as_str()),
                        )
                        .await
                    {
                        log::warn!(
                            "[CONNECT GRPC] Failed to persist last_seen_event_seq={}: {}",
                            seq,
                            e,
                        );
                    }
                },
                |_| Message::CacheUpdated,
            )
        } else {
            Task::none()
        };
        // Fan the event out via Message::KeychainSign(StreamEvent).
        // It travels through the standard update path and is
        // delegated to the active PSBT modal (if any) by
        // `PsbtState`'s catchall arm — modals that don't
        // recognise the session_id are no-ops.
        let dispatch_task = Task::done(Message::KeychainSign(
            crate::app::state::vault::keychain_sign::KeychainSignMessage::StreamEvent(
                session_event,
            ),
        ));
        Task::batch([persist_task, dispatch_task])
    }

    fn handle_connect_duress_activated(
        &self,
        unlock_at: Option<chrono::DateTime<chrono::Utc>>,
        source: String,
    ) -> Task<Message> {
        // Phase 7b: remote duress activation. Persist active state to
        // DuressLocalState (at the data-dir root) WITHOUT wiping —
        // remote activation can be accidental, so local Cube data is
        // left intact. The UI lock is sequenced AFTER the persist (it's
        // the task's completion message, not a parallel batch) so the
        // cryptic screen never appears before `active` is durable; if
        // the app exits right after seeing the lock, the relaunch
        // reconcile still routes back into duress.
        log::warn!(
            "[CONNECT GRPC] Duress activated remotely (source={})",
            source
        );
        let root = self.datadir.path().to_path_buf();
        let activating_account = self.duress_activating_account();
        let origin = self.duress_lock_origin();
        // Taken as the event arrives, here on the thread the stream delivers
        // to: the task below may run after one started for a later event.
        crate::services::duress::remote_lock_arrived(&root);
        Task::perform(
            async move {
                // load() already maps a missing file to Ok(default); a
                // real parse/IO error must NOT be papered over with a
                // default that save() then writes back, clobbering valid
                // state (enrolled / account_id / encrypted code). Skip
                // the persist on a real read error — the UI still locks
                // below, and the DuressLockRemote backstop / session-check
                // re-sync handle durability.
                //
                // Only the state-file lock: like a duress-PIN activation, a
                // remote lock never waits on another duress operation (an
                // enrollment holds that for seconds), since the lock screen
                // follows this write. Operations re-read the file at each
                // step, so they keep `active`.
                let _file = crate::services::duress::lock_state_file();
                let mut st = match crate::services::duress::DuressLocalState::load(&root) {
                    Ok(st) => st,
                    Err(e) => {
                        log::warn!(
                            "[CONNECT GRPC] reading duress state failed; \
                             not overwriting: {e}"
                        );
                        // Exception to the lock-on-read-error rule: a Decoy
                        // Session admitted in this process keeps its cover.
                        // The file that would say so is the one that failed
                        // to load, so the in-memory record decides, and no
                        // `DuressLockRemote` is raised over the Decoy Cube.
                        return crate::services::duress::admitted_decoy_cube_id(&root).is_none();
                    }
                };
                // Stealth Decoy Session: never blow decoy cover on a remote
                // `DuressActivated` echo (including this desktop's own silent
                // activation POST). Update `unlock_at` quietly if present, do
                // NOT set `remote_lock = true`, and suppress `DuressLockRemote`.
                if st.decoy_session_active {
                    if unlock_at.is_some() {
                        st.unlock_at = unlock_at;
                        for attempt in 1..=3 {
                            match st.save(&root) {
                                Ok(()) => break,
                                Err(e) => log::warn!(
                                    "[CONNECT GRPC] persist decoy unlock_at \
                                     attempt {attempt}/3 failed: {e}"
                                ),
                            }
                        }
                    }
                    return false;
                }
                if crate::services::duress::admitted_decoy_cube_id(&root).is_some() {
                    // Admission survived a failed state save. An echo must not overwrite it.
                    return false;
                }
                st.active = true;
                st.unlock_at = unlock_at;
                // The locked screen then trusts only this account's saved
                // sessions to confirm the clear (decision 26).
                st.record_remote_lock_account(activating_account, origin);
                // Retry: a failed persist would let a relaunch reconcile
                // (which keys off st.active) drop back to the normal Home
                // flow with Cube data intact while the server is still in
                // duress. The DuressLockRemote handler re-persists as a
                // final backstop tied to the UI lock.
                for attempt in 1..=3 {
                    match st.save(&root) {
                        Ok(()) => break,
                        Err(e) => log::warn!(
                            "[CONNECT GRPC] persist remote duress state \
                             attempt {attempt}/3 failed: {e}"
                        ),
                    }
                }
                true
            },
            |should_lock| {
                if should_lock {
                    Message::View(view::Message::DuressLockRemote)
                } else {
                    Message::CacheUpdated
                }
            },
        )
    }

    /// The Connect user id of the account this App's stream runs on: the
    /// panel's signed-in user when it is the stream's account, else the saved
    /// keyring sign-in when that is the stream's account (the panel's user is
    /// not loaded yet while a restored session's stream already runs), else
    /// none. The keyring sign-in was issued by the configured API, so a
    /// Connect-served Cube on another host never takes its user id: that id
    /// names an account on a different server.
    pub(crate) fn duress_activating_account(&self) -> Option<String> {
        let email = self.connect_email.as_deref()?;
        if let Some(user) = self.panels.connect.account.user.as_ref() {
            if user.email == email {
                return Some(user.id.to_string());
            }
        }
        if self
            .duress_lock_origin()
            .is_some_and(|origin| origin.api_base_url != crate::services::coincube_api_base_url())
        {
            return None;
        }
        let saved = crate::app::state::connect::account::load_session_from_keyring()?;
        (saved.email() == email).then(|| saved.user_id().to_string())
    }

    /// Where this App's stream account lives, for a remote lock it raises
    /// (see [`crate::services::duress::DuressLocalState::locked_by_origin`]):
    /// on a Bitcoin Blake2b Cube, its chain folder, which alone holds its
    /// session, and the Connect API its session came from (a Connect-served
    /// Cube's endpoint, a local Cube's panel client). On a Bitcoin Cube none,
    /// and the locked screen keeps using the configured API and the launch
    /// network's folder.
    pub(crate) fn duress_lock_origin(&self) -> Option<crate::services::duress::LockOrigin> {
        let chain = self.cache.chain();
        if !chain.is_blake2b() {
            return None;
        }
        let api_base_url = if self.cache.connect_served {
            self.cache.connect_api_base_url()?
        } else {
            self.connect_base_url()
        };
        Some(crate::services::duress::LockOrigin {
            api_base_url,
            chain,
        })
    }

    fn handle_connect_duress_cleared(&self) -> Task<Message> {
        log::info!("[CONNECT GRPC] Duress cleared remotely");
        let root = self.datadir.path().to_path_buf();
        // As for the remote lock: this clear's place among the locks and
        // clears the stream delivered.
        let order = crate::services::duress::lock_event_arrived();
        Task::perform(
            async move {
                // As above: skip on a real read error so a transient
                // failure can't clobber valid state with a default. The
                // cryptic screen's own server poll re-syncs the cleared
                // state on the next check.
                //
                // Only the state-file lock, as for the remote lock, so a
                // clear does not wait out a duress operation.
                let _file = crate::services::duress::lock_state_file();
                // A later activation supersedes this clear, even if the
                // activation worker has not yet persisted its lock.
                if !crate::services::duress::remote_clear_is_current(&root, order) {
                    log::info!(
                        "[CONNECT GRPC] remote duress clear skipped because a newer lock arrived"
                    );
                    return;
                }
                let mut st = match crate::services::duress::DuressLocalState::load(&root) {
                    Ok(st) => st,
                    Err(e) => {
                        log::warn!(
                            "[CONNECT GRPC] reading duress state failed; \
                             not overwriting: {e}"
                        );
                        return;
                    }
                };
                if (st.decoy_session_active
                    || crate::services::duress::admitted_decoy_cube_id(&root).is_some())
                    && (st.wipe_pending
                        || crate::services::duress::journal::WipeJournal::new(&root).is_pending())
                {
                    return;
                }
                st.clear_lock();
                if let Err(e) = st.save(&root) {
                    log::warn!("[CONNECT GRPC] Failed to clear remote duress state: {e}");
                }
            },
            |_| Message::CacheUpdated,
        )
    }

    /// The stream session a computer removal ends when the panel holds none:
    /// at start-up only the stream's tokens name it. A refresh holds their
    /// lock while it saves, so a busy lock is waited on: the wait reads the
    /// tokens and answers with its own message, which only that removal
    /// handles (`handle_device_revocation_read`). A refusal arriving while a
    /// removal waits for the same stream handle is left to that wait; one for
    /// a newer stream drops the older wait and ends the newer session.
    fn stream_session_end_identity(&mut self) -> StreamSessionEnd {
        if let Some(waiting) = &self.deferred_device_revocation {
            if self.waits_for_current_stream(waiting) {
                return StreamSessionEnd::Superseded;
            }
            log::info!("[CONNECT] A newer session replaced one whose removal was waiting");
            self.deferred_device_revocation = None;
        }
        if self.panel_names_ending_session() {
            return StreamSessionEnd::Known(None);
        }
        let Some(auth) = self.connect_auth.clone() else {
            return StreamSessionEnd::Known(None);
        };
        if let Ok(tokens) = auth.try_read() {
            return StreamSessionEnd::Known(Some(stream_tokens_identity(&tokens)));
        }
        let id = NEXT_DEVICE_REVOCATION_WAIT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let captured = Arc::new(std::sync::Mutex::new(None));
        let account = &self.panels.connect.account;
        self.deferred_device_revocation = Some(DeferredDeviceRevocation {
            id,
            auth: auth.clone(),
            auth_epoch: account.auth_epoch(),
            tokens: captured.clone(),
        });
        StreamSessionEnd::Wait(Task::perform(
            async move {
                let identity = stream_tokens_identity(&*auth.read().await);
                *captured
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(identity);
                Message::ConnectDeviceRevocationRead(id)
            },
            |message| message,
        ))
    }

    /// A waiting computer removal's tokens were read. It ends its session
    /// when this App is still on that stream handle and the panel either holds
    /// no tokens yet or names the same session (for example after a cold-start
    /// `RefreshSession` or `SessionLoaded`); a newer sign-in is kept.
    pub(super) fn handle_device_revocation_read(&mut self, id: u64) -> Task<Message> {
        let Some(waiting) = self
            .deferred_device_revocation
            .take_if(|waiting| waiting.id == id)
        else {
            return Task::none();
        };
        let Some(captured) = waiting
            .tokens
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        else {
            return Task::none();
        };
        match self.revocation_identity_for_current_session(&waiting, captured) {
            Some(identity) => self.end_removed_computer_session(Some(identity)),
            None => {
                log::info!("[CONNECT] A newer session replaced the removed one; keeping it");
                Task::none()
            }
        }
    }

    fn panel_names_ending_session(&self) -> bool {
        has_session_tokens(&self.panels.connect.account.ending_session_tokens())
    }

    fn waits_for_current_stream(&self, waiting: &DeferredDeviceRevocation) -> bool {
        self.panels.connect.account.auth_epoch() == waiting.auth_epoch
            && self
                .connect_auth
                .as_ref()
                .is_some_and(|auth| Arc::ptr_eq(auth, &waiting.auth))
    }

    /// Returns the ending stream identity if `waiting` still refers to this
    /// App's active session, or `None` if a newer session replaced it.
    fn revocation_identity_for_current_session(
        &self,
        waiting: &DeferredDeviceRevocation,
        captured: SessionEndTokens,
    ) -> Option<SessionEndTokens> {
        if !self.waits_for_current_stream(waiting) {
            return None;
        }
        let panel_tokens = self.panels.connect.account.ending_session_tokens();
        if !has_session_tokens(&panel_tokens) || session_tokens_match(&panel_tokens, &captured) {
            return Some(captured);
        }
        // Only a same-session in-app refresh mutates `waiting.auth` in place,
        // so a panel that already adopted the rotated tokens still matches it.
        waiting
            .auth
            .try_read()
            .ok()
            .map(|tokens| stream_tokens_identity(&tokens))
            .filter(|current| session_tokens_match(&panel_tokens, current))
    }

    /// Ends the session of a computer removed from the Connect account.
    /// `stream_identity` names it when the panel holds no session.
    fn end_removed_computer_session(
        &mut self,
        stream_identity: Option<SessionEndTokens>,
    ) -> Task<Message> {
        if let Some((access_token, refresh_token)) = stream_identity.clone() {
            self.panels
                .connect
                .account
                .retain_stream_session_end_tokens(access_token, refresh_token);
        }
        // Its signer devices are revoked too, in every chain folder: discard
        // their ids so the next sign-in registers afresh and none is
        // replayed. Read the account before the teardown below clears it.
        let scrub_target = self.connect_cache_scrub_target(
            crate::app::state::connect::ConnectSessionEndMode::SessionEnded,
        );
        if let (None, Some(target)) = (&stream_identity, &scrub_target) {
            self.panels
                .connect
                .account
                .retain_stream_session_end_tokens(
                    target.ending_access_token.clone(),
                    target.ending_refresh_token.clone(),
                );
        }
        self.record_connect_token_scrub(scrub_target);
        let discard = self.discard_connect_device_ids();
        // The stream is parked for good after this refusal and waits for the
        // App to drop it. The sign-out below does that only when the panel
        // was signed in; at start-up the stream runs from the saved session
        // before the panel has authenticated, and on a removed computer it
        // never will. So drop it here.
        self.clear_connect_session_state();
        Task::batch([
            discard,
            Task::done(Message::ConnectSignedOutBy(SignedOutBy::ComputerRemoved)),
            Task::done(Message::View(view::Message::ConnectAccount(
                view::ConnectAccountMessage::SessionRevokedLogOut,
            ))),
        ])
    }

    /// Capture the current Connect session's `(email, issuer, chains)` BEFORE
    /// `clear_connect_session_state` or panel `clear_session` drops them.
    /// Connect-served Cubes are strictly scoped to `[self.cache.chain()]` and
    /// their own `issuing_api(...)` (invariant I3 — never touching
    /// `bitcoin/connect.json` or another host's entry).
    pub(super) fn connect_cache_scrub_target(
        &self,
        mode: crate::app::state::connect::ConnectSessionEndMode,
    ) -> Option<ConnectCacheScrubTarget> {
        let (mut ending_access_token, mut ending_refresh_token) =
            self.panels.connect.account.ending_session_tokens();
        // At start-up the stream runs on the saved session before the panel
        // authenticates; that stream session is then the one ending.
        if ending_access_token.is_none() && ending_refresh_token.is_none() {
            if let Some(tokens) = self
                .connect_auth
                .as_ref()
                .and_then(|auth| auth.try_read().ok())
            {
                ending_access_token = Some(tokens.access_token.clone()).filter(|t| !t.is_empty());
                ending_refresh_token = Some(tokens.refresh_token.clone()).filter(|t| !t.is_empty());
            }
        }
        let email = self
            .connect_email
            .clone()
            .or_else(|| self.cache.connect_email.clone())
            .or_else(|| self.panels.connect.account.session_email())?;
        let issuer = if self.cache.connect_served {
            crate::services::connect::client::cache::issuing_api(
                &self.connect_base_url(),
                &crate::services::coincube_api_base_url(),
            )
        } else {
            None
        };
        let chains = if self.cache.connect_served {
            vec![self.cache.chain()]
        } else {
            crate::chain::ChainId::ALL.to_vec()
        };
        Some(ConnectCacheScrubTarget {
            datadir: self.cache.datadir_path.clone(),
            email,
            chains,
            issuer,
            mode,
            ending_access_token,
            ending_refresh_token,
        })
    }

    /// Discard the signer device ids AND scrub the stored tokens for the
    /// signed-in account, in every chain folder; on a Connect-served Cube, in
    /// its own chain folder only, since the same email elsewhere may be an
    /// account on another Connect host and the Cube never writes another
    /// chain's state (I3). Captured now, before the sign-out that follows a
    /// removal clears in-memory state.
    fn discard_connect_device_ids(&self) -> Task<Message> {
        use crate::services::connect::client::cache::{
            discard_device_id_in_chain_folders, DeviceIdDiscard,
        };
        let Some(target) = self.connect_cache_scrub_target(
            crate::app::state::connect::ConnectSessionEndMode::SessionEnded,
        ) else {
            return Task::none();
        };
        Task::perform(
            async move {
                for (chain, outcome) in discard_device_id_in_chain_folders(
                    &target.datadir,
                    &target.email,
                    target.chains.iter().copied(),
                )
                .await
                {
                    match outcome {
                        DeviceIdDiscard::Discarded => {
                            log::info!("[CONNECT] Discarded the revoked device id for {chain}")
                        }
                        DeviceIdDiscard::Kept => log::warn!(
                            "[CONNECT] The revoked device id for {chain} is still stored; \
                             it will be refused again when a Cube on that chain opens"
                        ),
                    }
                }
                target.clear_tokens().await;
            },
            |()| Message::ConnectDeviceIdsDiscarded,
        )
    }

    /// The Connect control, its panel and renewal; everything else routes on.
    pub(super) fn update_connect_chrome(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::View(view::Message::Settings(
                view::SettingsMessage::ReregisterConnectDevice,
            )) => self.renew_connect_device(true),
            Message::View(view::Message::Settings(
                view::SettingsMessage::ConnectDeviceReregistered(result),
            )) => self.settle_connect_renewal(result),
            Message::ConnectLightTick => {
                self.cache.connect_light_dim = !self.cache.connect_light_dim;
                Task::none()
            }
            Message::ConnectRenewalRetry => {
                if self.cache.connect_stream_status == ConnectionStatus::Renewing {
                    self.renew_connect_device(false)
                } else {
                    Task::none()
                }
            }
            Message::ConnectDeviceIdsDiscarded => Task::none(),
            Message::ConnectSignedOutBy(reason) => {
                self.cache.connect_signed_out_by = Some(reason);
                self.cache.connect_panel_open = false;
                Task::none()
            }
            Message::View(view::Message::ToggleConnectPanel) => {
                self.cache.connect_panel_open = !self.cache.connect_panel_open;
                self.cache.cube_switcher_open = false;
                self.cache.cube_lock_confirmation = false;
                if self.cache.connect_panel_open {
                    iced::widget::operation::focus(view::nav::shell::connect_panel_first_focus(
                        &self.cache,
                    ))
                } else {
                    iced::widget::operation::focus(view::nav::shell::CONNECTION_ID)
                }
            }
            Message::View(view::Message::CloseConnectPanel) => {
                if !self.cache.connect_panel_open {
                    return Task::none();
                }
                self.cache.connect_panel_open = false;
                iced::widget::operation::focus(view::nav::shell::CONNECTION_ID)
            }
            Message::View(view::Message::DismissConnectSignOut) => {
                self.cache.connect_signed_out_by = None;
                self.cache.connect_panel_open = false;
                iced::widget::operation::focus(view::nav::shell::CONNECTION_ID)
            }
            message => self.route(message),
        }
    }

    /// Sets the live-updates status and tells an open Keychain signing modal.
    pub(super) fn set_connect_status(&mut self, status: ConnectionStatus) -> Task<Message> {
        if self.cache.connect_stream_status == status {
            return Task::none();
        }
        self.cache.connect_stream_status = status;
        stream_health_dispatch(status)
    }

    /// Registers this computer again (C1). Automatic attempts stop after
    /// [`RENEWAL_ATTEMPTS`]; Try again (`manual`) always makes one more.
    pub(super) fn renew_connect_device(&mut self, manual: bool) -> Task<Message> {
        if self.connect_renewal.in_flight {
            return Task::none();
        }
        if manual {
            self.connect_renewal.attempts = RENEWAL_ATTEMPTS - 1;
        } else if self.connect_renewal.attempts >= RENEWAL_ATTEMPTS {
            return self.set_connect_status(ConnectionStatus::RenewFailed);
        }
        let Some(task) = crate::app::state::settings::connections::renewal_task(&self.cache) else {
            log::warn!("[CONNECT] Can't renew this computer's registration: Connect isn't set up");
            return self.set_connect_status(ConnectionStatus::RenewFailed);
        };
        self.connect_renewal.attempts += 1;
        self.connect_renewal.in_flight = true;
        log::info!(
            "[CONNECT] Renewing this computer's registration (attempt {}{})",
            self.connect_renewal.attempts,
            if manual { ", Try again" } else { "" }
        );
        Task::batch([self.set_connect_status(ConnectionStatus::Renewing), task])
    }

    /// A renewal settled. Success swaps the id into the stream; a failure
    /// retries after [`RENEWAL_RETRY`] until the attempts run out.
    pub(super) fn settle_connect_renewal(
        &mut self,
        result: Result<view::ReregisteredDevice, String>,
    ) -> Task<Message> {
        self.connect_renewal.in_flight = false;
        match result {
            Ok(registered) => {
                // Logged for support instead of shown (C6).
                log::info!(
                    "[CONNECT] Renewed this computer's registration: {} -> {}",
                    registered.replaces,
                    registered.device_id
                );
                self.adopt_reregistered_device(&registered)
                    .unwrap_or_else(Task::none)
            }
            Err(e) => {
                log::warn!(
                    "[CONNECT] Renewing this computer's registration failed: {}",
                    e
                );
                if self.connect_renewal.attempts >= RENEWAL_ATTEMPTS {
                    self.set_connect_status(ConnectionStatus::RenewFailed)
                } else {
                    Task::perform(tokio::time::sleep(RENEWAL_RETRY), |_| {
                        Message::ConnectRenewalRetry
                    })
                }
            }
        }
    }

    /// A successful renewal hands back the device id. Swap it into the stream
    /// config: the subscription is keyed on `device_id`, so a stream stopped
    /// by a refusal (or one still using the stale id) is replaced by one that
    /// says hello with the new id.
    /// The swap only applies to the stream the request was started from: a
    /// result landing after sign-out (which clears the stream config), for
    /// another account, or after a newer sign-in already moved the stream to
    /// a different id is ignored, so it can't bring the device card back or
    /// replace a newer registration.
    /// An unchanged id restarts the stream too (through the subscription's
    /// restart count): the running one may be sleeping on a refusal
    /// re-check for minutes after Connect accepted the registration.
    pub(super) fn adopt_reregistered_device(
        &mut self,
        registered: &view::ReregisteredDevice,
    ) -> Option<Task<Message>> {
        if self.connect_email.as_deref() != Some(registered.email.as_str()) {
            return None;
        }
        let cfg = self.connect_stream_config.as_mut()?;
        if cfg.device_id != registered.replaces {
            return None;
        }
        if cfg.device_id == registered.device_id {
            self.connect_stream_restart = self.connect_stream_restart.wrapping_add(1);
        } else {
            cfg.device_id = registered.device_id.clone();
            self.cache.connect_device_id = Some(registered.device_id.clone());
        }
        // The new subscription reports Connected or a refusal; until then
        // the light keeps pulsing amber.
        Some(self.set_connect_status(ConnectionStatus::Renewing))
    }
}

impl App {
    /// The Connect API this Cube's signer pipeline talks to: the base URL of
    /// the Cube's own client. On a Bitcoin Cube that is the panel's client,
    /// built on the app's configured API. A Bitcoin Blake2b Cube that was
    /// opened with a session uses the endpoint that session was admitted on.
    pub(super) fn connect_base_url(&self) -> String {
        self.fork_connect_client
            .as_ref()
            .map(|client| client.base_url.clone())
            .unwrap_or_else(|| self.panels.connect.account.client.base_url.clone())
    }

    pub(super) fn connect_stream_ready(
        &mut self,
        cfg: Option<(
            crate::services::connect::grpc::stream::ConnectStreamConfig,
            String,
        )>,
    ) -> Task<Message> {
        match cfg {
            Some((cfg, email)) => return self.install_ready_connect_stream(cfg, email),
            None => {
                tracing::debug!("Connect stream not started: missing grpc_url or device_id",);
                // A Connect-served Cube whose session is saved says so,
                // with a retry, rather than leaving the signer list waiting.
                if self.runs_on_opening_session()
                    && matches!(self.served_session, ServedSession::Saved { .. })
                    && self.connect_stream_config.is_none()
                {
                    return self.set_signer_pipeline_start(cache::SignerPipelineStart::Failed);
                }
            }
        }
        Task::none()
    }

    fn install_ready_connect_stream(
        &mut self,
        mut cfg: crate::services::connect::grpc::stream::ConnectStreamConfig,
        email: String,
    ) -> Task<Message> {
        if self.connect_email.as_deref() != Some(email.as_str())
            || !self
                .connect_auth
                .as_ref()
                .is_some_and(|auth| Arc::ptr_eq(auth, &cfg.tokens))
        {
            return Task::none();
        }
        let current = match cfg.tokens.try_read() {
            Ok(current) => current,
            Err(_) => {
                let tokens = cfg.tokens.clone();
                let retry_cfg = cfg.clone();
                return Task::perform(
                    async move {
                        drop(tokens.read().await);
                        Message::ConnectStreamReady(Some((retry_cfg, email)))
                    },
                    |message| message,
                );
            }
        };
        let network_dir = self
            .cache
            .datadir_path
            .network_directory(self.cache.chain());
        if self.cache.connect_served {
            // Pinned to the Cube's own session (I3). The shared file
            // may hold a newer token for this account; its entry still
            // gives the device id and the event cursor, which belong
            // to the account and this computer, not to a token, but
            // only while the entry is this Cube's host's: another
            // host issued neither.
            let pinned = self.is_pinned_session(&cfg.base_url, &current.access_token, &email);
            drop(current);
            if !pinned {
                return Task::none();
            }
            let issuer = crate::services::connect::client::cache::issuing_api(
                &cfg.base_url,
                &crate::services::coincube_api_base_url(),
            );
            let entry =
                crate::services::connect::client::cache::Account::from_cache(&network_dir, &email)
                    .ok()
                    .flatten()
                    .filter(|entry| entry.issued_by(issuer.as_deref()));
            // About may have completed re-registration while the
            // async vault lookup ran: a saved id wins. Otherwise the
            // id registration returned without saving it stays.
            if let Some(saved) = entry
                .as_ref()
                .and_then(|entry| entry.device_id.clone())
                .filter(|id| !id.trim().is_empty())
            {
                cfg.device_id = saved;
            }
            if cfg.device_id.trim().is_empty() {
                return self.set_signer_pipeline_start(cache::SignerPipelineStart::Failed);
            }
            cfg.last_seen_seq = cfg.last_seen_seq.max(
                entry
                    .map(|entry| entry.event_seq_for(Some(&self.cube_settings.id)))
                    .unwrap_or(0),
            );
        } else {
            let cached_account =
                crate::services::connect::client::cache::ConnectCache::from_file(&network_dir)
                    .ok()
                    .and_then(|cache| cache.active_account().cloned())
                    .filter(|account| {
                        account.email == email
                            && account.tokens.access_token == current.access_token
                            && account.tokens.refresh_token == current.refresh_token
                    });
            drop(current);
            let Some(account) = cached_account else {
                return Task::none();
            };
            let Some(device_id) = account.device_id.clone().filter(|id| !id.trim().is_empty())
            else {
                return Task::none();
            };
            // About may have completed re-registration while the
            // async vault lookup ran. Install its current id, not
            // the one captured before that await.
            cfg.device_id = device_id;
            cfg.last_seen_seq = cfg
                .last_seen_seq
                .max(account.event_seq_for(Some(&self.cube_settings.id)));
        }
        tracing::info!(
            "Connect stream ready (device_id={}, last_seen_seq={})",
            cfg.device_id,
            cfg.last_seen_seq,
        );
        // Mirror into Cache so deep panels (the open
        // PSBT modal in particular) can spin up a
        // GrpcSessionClient on demand.
        self.cache.connect_grpc_url = Some(cfg.grpc_url.clone());
        self.cache.connect_base_url = Some(cfg.base_url.clone());
        self.cache.connect_tokens = Some(cfg.tokens.clone());
        self.cache.connect_device_id = Some(cfg.device_id.clone());
        self.cache.connect_email = Some(email);
        self.connect_stream_config = Some(cfg);
        // Subscription will mount on the next render
        // tick — show `Connecting` until the first
        // `ConnectStreamMessage::Connected` lands.
        self.cache.connect_stream_status = ConnectionStatus::Connecting;
        // The rail's details are known now: if the Vault's member
        // rows were reconciled before they arrived, this is the
        // trigger that seals each key's role to its phone.
        let seal = self.seal_key_roles_task();
        Task::batch([
            self.set_signer_pipeline_start(cache::SignerPipelineStart::Idle),
            seal,
        ])
    }

    /// Moves a Connect-served Cube's signer pipeline start-up along and tells
    /// the current panel, so an open signer list follows it at once (it reads
    /// the state on the next message it gets). Nothing is sent when the state
    /// does not change, so on every other Cube this stays silent.
    fn set_signer_pipeline_start(&mut self, start: cache::SignerPipelineStart) -> Task<Message> {
        if self.cache.signer_pipeline_start == start {
            return Task::none();
        }
        self.cache.signer_pipeline_start = start;
        stream_health_dispatch(self.cache.connect_stream_status)
    }

    pub(super) fn trigger_connect_stream_ready(
        &mut self,
        chain: crate::chain::ChainId,
        datadir: CoincubeDirectory,
        tokens: Arc<
            tokio::sync::RwLock<crate::services::connect::client::auth::AccessTokenResponse>,
        >,
        email: String,
        cube_uuid: Option<String>,
        device_id: Option<String>,
    ) -> Task<Message> {
        if self.in_app_refresh_commit.is_some() {
            self.deferred_connect_stream_triggers
                .push(Message::TriggerConnectStreamReady {
                    chain,
                    datadir,
                    tokens,
                    email,
                    cube_uuid,
                    device_id,
                });
            return Task::none();
        }
        let current = match tokens.try_read() {
            Ok(current) => current,
            Err(_) => {
                let wait_tokens = tokens.clone();
                let retry_tokens = tokens.clone();
                return Task::perform(
                    async move {
                        drop(wait_tokens.read().await);
                        Message::TriggerConnectStreamReady {
                            chain,
                            datadir,
                            tokens: retry_tokens,
                            email,
                            cube_uuid,
                            device_id,
                        }
                    },
                    |message| message,
                );
            }
        };
        // A Connect-served Cube takes only its own session, whatever the
        // shared `connect.json` holds now (I3); every other Cube only the
        // session the file holds.
        let owns_session = if self.cache.connect_served {
            self.is_pinned_session(&self.connect_base_url(), &current.access_token, &email)
        } else {
            let network_dir = datadir.network_directory(chain);
            crate::services::connect::client::cache::ConnectCache::from_file(&network_dir)
                .ok()
                .and_then(|cache| cache.active_account().cloned())
                .is_some_and(|account| {
                    account.email == email
                        && account.tokens.access_token == current.access_token
                        && account.tokens.refresh_token == current.refresh_token
                })
        };
        drop(current);
        if !owns_session {
            return Task::none();
        }
        self.connect_auth = Some(tokens.clone());
        self.connect_email = Some(email.clone());
        self.cache.connect_tokens = Some(tokens.clone());
        self.cache.connect_email = Some(email.clone());
        self.cache.has_connect_session = true;
        connect_stream_ready_task(
            chain,
            self.connect_base_url(),
            datadir,
            tokens,
            email,
            cube_uuid,
            device_id.filter(|_| self.cache.connect_served),
        )
    }

    /// Whether this Bitcoin Blake2b Cube brings its signer pipeline up from
    /// the session it was opened with, saving it at open: always when it is
    /// Connect-served, and for a local Cube while it still holds that
    /// session (`fork_connect_client`, PR 5). Only a Connect-served Cube is
    /// also pinned to it; a local one then runs the Bitcoin path, and once
    /// that session ends its panel signs in as a Bitcoin Cube's does.
    fn runs_on_opening_session(&self) -> bool {
        self.cache.chain().is_blake2b()
            && (self.cache.connect_served || self.fork_connect_client.is_some())
    }

    /// The session a Connect-served Bitcoin Blake2b Cube's signer pipeline
    /// is pinned to (I3): the Cube's own client, for the account its session
    /// was saved for at open. `None` on every other Cube, and before the
    /// session is saved.
    fn pinned_connect_session(&self) -> Option<crate::app::connect_session::ConnectSession> {
        if !self.cache.connect_served {
            return None;
        }
        let ServedSession::Saved { email, .. } = &self.served_session else {
            return None;
        };
        Some(crate::app::connect_session::ConnectSession {
            client: self.fork_connect_client.clone()?,
            account: email.clone(),
        })
    }

    /// Whether a pipeline entry's endpoint, bearer and account are the
    /// session this Cube is pinned to, compared by the one comparison every
    /// Connect session check uses (`connect_session::same_session`). False
    /// whenever nothing is pinned.
    pub(super) fn is_pinned_session(
        &self,
        base_url: &str,
        access_token: &str,
        email: &str,
    ) -> bool {
        let Some(pinned) = self.pinned_connect_session() else {
            return false;
        };
        let mut client = pinned.client.clone();
        client.base_url = base_url.to_string();
        client.set_token(access_token);
        crate::app::connect_session::same_session(
            &pinned,
            &crate::app::connect_session::ConnectSession {
                client,
                account: email.to_string(),
            },
        )
    }

    /// The tokens a Connect-served Cube's pipeline runs on: its client's
    /// access token and the refresh token saved with it at open. `None` on
    /// every other Cube, and before the session is saved.
    fn pinned_tokens(&self) -> Option<crate::services::connect::client::auth::AccessTokenResponse> {
        let pinned = self.pinned_connect_session()?;
        let ServedSession::Saved { refresh_token, .. } = &self.served_session else {
            return None;
        };
        let access_token = pinned.client.token().filter(|t| !t.trim().is_empty())?;
        Some(
            crate::services::connect::client::auth::AccessTokenResponse {
                access_token: access_token.to_string(),
                refresh_token: refresh_token.clone(),
                expires_at: chrono::Utc::now().timestamp() + 30 * 24 * 60 * 60,
            },
        )
    }

    /// Save a Connect-served Bitcoin Blake2b Cube's session to its chain
    /// folder, once its admitted panel has reached its dashboard and the
    /// account email is known (Desktop plan PR 3). A Bitcoin Cube gets its
    /// `connect.json` from an in-Cube sign-in; this Cube has none, and its
    /// admitted panel must not be sent the login messages (it answers an
    /// accepted commit by revoking its client, which closes the Cube). So the
    /// App writes the session with the guarded writer a keyring restore uses
    /// and then runs the login completion itself. Does nothing on any other
    /// Cube, or once the session is saving or saved.
    pub(super) fn save_served_session(&mut self) -> Task<Message> {
        if !self.runs_on_opening_session() || self.served_session != ServedSession::NotSaved {
            return Task::none();
        }
        let Some(client) = self.fork_connect_client.as_ref() else {
            return Task::none();
        };
        let account = &self.panels.connect.account;
        let Some(token) = client.token().filter(|t| !t.trim().is_empty()) else {
            return Task::none();
        };
        let Some(email) = account
            .user
            .as_ref()
            .map(|user| user.email.clone())
            .filter(|email| !email.is_empty())
        else {
            return Task::none();
        };
        // The panel must still hold the Cube's own client: a panel that lost
        // it is being torn down, and nothing is written for it.
        if !account.is_authenticated()
            || account.client.token() != Some(token)
            || account.client.base_url != client.base_url
        {
            return Task::none();
        }
        let saved_refresh = account.saved_refresh_token_for(token);
        // A local Cube is not pinned and later Cubes of the account restore
        // this file, so it writes only a whole session, as a Bitcoin sign-in
        // commit does. Without the saved sign-in's refresh token it writes
        // nothing and signs in through the Bitcoin path once its opening
        // session ends.
        if !self.cache.connect_served && saved_refresh.is_none() {
            return Task::none();
        }
        let tokens = crate::services::connect::client::auth::AccessTokenResponse {
            access_token: token.to_string(),
            // The saved sign-in's refresh token only when it is this same
            // session. A Connect-served Cube never refreshes, and the gRPC
            // interceptor and the stream send the access token only, so an
            // empty one is never sent anywhere.
            refresh_token: saved_refresh.unwrap_or_default(),
            expires_at: chrono::Utc::now().timestamp() + 30 * 24 * 60 * 60,
        };
        let epoch = account.auth_epoch();
        // The App's own data directory: the save never depends on a cache
        // field being bound to it.
        let network_dir = self.datadir.network_directory(self.cache.chain());
        // Capture the scrub epoch synchronously BEFORE spawning the async save
        // so deliberate sign-out or a matching session-end aborts this write.
        // Unrelated teardown cancels only this Cube's save via `cancelled`.
        let scrub_epoch =
            crate::services::connect::client::cache::current_token_scrub_epoch(&network_dir);
        let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.served_session_save_cancel = Some(cancelled.clone());
        // The entry records the host that issued this session, so its token,
        // device id and cursor are only ever used with that host.
        let issuer = crate::services::connect::client::cache::issuing_api(
            &client.base_url,
            &crate::services::coincube_api_base_url(),
        );
        self.served_session = ServedSession::Saving;
        let starting = self.set_signer_pipeline_start(cache::SignerPipelineStart::Starting);
        let save = Task::perform(
            async move {
                use crate::services::connect::client::cache::{
                    persist_served_tokens_with_session_guard, ConnectCache, ConnectCacheError,
                };
                let saved = async {
                    if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                        return Err(ConnectCacheError::Unexpected(
                            "Connect Cube session ended before cache write started".into(),
                        ));
                    }
                    if crate::services::connect::client::cache::current_token_scrub_epoch(
                        &network_dir,
                    ) != scrub_epoch
                    {
                        return Err(ConnectCacheError::Unexpected(
                            "Connect session was signed out or scrubbed before cache write started"
                                .into(),
                        ));
                    }
                    tokio::fs::create_dir_all(network_dir.path())
                        .await
                        .map_err(|e| ConnectCacheError::WritingFile(e.to_string()))?;
                    // A fresh snapshot: the guard refuses only a change made
                    // between this read and the locked write, or a file it
                    // cannot parse. It replaces a different token already
                    // stored for the account and makes the account active,
                    // without clearing a live re-registration claim or its
                    // device id (a new login would), unless that entry was
                    // issued by another host.
                    let snapshot = match ConnectCache::from_file(&network_dir) {
                        Ok(snapshot) => snapshot,
                        Err(ConnectCacheError::NotFound) => ConnectCache::default(),
                        Err(e) => return Err(e),
                    };
                    persist_served_tokens_with_session_guard(
                        &network_dir,
                        &email,
                        &tokens,
                        &snapshot,
                        issuer.as_deref(),
                        scrub_epoch,
                        &cancelled,
                    )
                    .await
                }
                .await;
                if let Err(e) = &saved {
                    tracing::warn!("Couldn't save this Cube's Connect session: {e}");
                }
                Message::ConnectServedSessionSaved {
                    email,
                    tokens,
                    epoch,
                    saved: saved.is_ok(),
                }
            },
            |message| message,
        );
        Task::batch([starting, save])
    }

    /// The save started by [`Self::save_served_session`] settled. Saved, the
    /// Cube runs the login completion a Bitcoin Cube runs after its in-Cube
    /// sign-in: it registers the signer device and brings the stream up.
    /// Refused, the signer list says Mobile signing could not start and
    /// offers to try again; the Cube is otherwise unaffected.
    pub(super) fn connect_served_session_saved(
        &mut self,
        email: String,
        tokens: crate::services::connect::client::auth::AccessTokenResponse,
        epoch: u64,
        saved: bool,
    ) -> Task<Message> {
        // A teardown since the write started leaves nothing to continue.
        if self.served_session != ServedSession::Saving
            || self.fork_connect_client.as_ref().and_then(|c| c.token())
                != Some(tokens.access_token.as_str())
        {
            return Task::none();
        }
        if !saved {
            self.served_session_save_cancel = None;
            self.served_session = ServedSession::Failed;
            return self.set_signer_pipeline_start(cache::SignerPipelineStart::Failed);
        }
        self.served_session_save_cancel = None;
        self.served_session = ServedSession::Saved {
            email: email.clone(),
            refresh_token: tokens.refresh_token.clone(),
        };
        self.connect_login_completed(tokens.access_token, tokens.refresh_token, email, epoch)
    }

    /// A Connect-served Cube's session ended on the server. Its backend is
    /// bound to that session (I3), so it is not retried: the fork teardown
    /// runs, and the Cube asks to be reopened. A Cube promoted to its managed
    /// node loses its Connect services only and keeps its node. Pending
    /// signing requests are cancelled first, best effort: the ended session
    /// may refuse the cancel too, and the server lets them expire.
    fn end_served_session(&mut self, reason: String) -> Task<Message> {
        log::warn!("[CONNECT GRPC] This Cube's Connect session ended: {reason}");
        let scrub_target = self.connect_cache_scrub_target(
            crate::app::state::connect::ConnectSessionEndMode::SessionEnded,
        );
        self.record_connect_token_scrub(scrub_target.clone());
        let scrub = scrub_target
            .map(ConnectCacheScrubTarget::into_task)
            .unwrap_or_else(Task::none);
        let cancel = match (self.daemon.clone(), self.panels.current_mut()) {
            (daemon, Some(panel)) => panel.update(
                daemon,
                &self.cache,
                Message::View(view::Message::Spend(
                    view::SpendTxMessage::CancelKeychainSign,
                )),
            ),
            _ => Task::none(),
        };
        if self.requires_connect() {
            self.invalidate_fork_session(
                crate::app::state::connect::ConnectSessionEndMode::SessionEnded,
            );
        } else {
            // It keeps the reopen notice (`revoke_local_connect_services`).
            self.revoke_local_connect_services(
                crate::app::state::connect::ConnectSessionEndMode::SessionEnded,
            );
        }
        Task::batch([cancel, scrub])
    }
}

type SessionEndTokens = (Option<String>, Option<String>);

fn stream_tokens_identity(
    tokens: &crate::services::connect::client::auth::AccessTokenResponse,
) -> SessionEndTokens {
    (
        Some(tokens.access_token.clone()).filter(|t| !t.is_empty()),
        Some(tokens.refresh_token.clone()).filter(|t| !t.is_empty()),
    )
}

fn has_session_tokens(tokens: &SessionEndTokens) -> bool {
    tokens.0.is_some() || tokens.1.is_some()
}

fn session_tokens_match(a: &SessionEndTokens, b: &SessionEndTokens) -> bool {
    let access_matches =
        a.0.as_deref()
            .zip(b.0.as_deref())
            .is_some_and(|(lhs, rhs)| !lhs.is_empty() && lhs == rhs);
    let refresh_matches =
        a.1.as_deref()
            .zip(b.1.as_deref())
            .is_some_and(|(lhs, rhs)| !lhs.is_empty() && lhs == rhs);
    access_matches || refresh_matches
}

enum StreamSessionEnd {
    /// The stream's ending tokens, or `None` when the panel names the session.
    Known(Option<SessionEndTokens>),
    Wait(Task<Message>),
    Superseded,
}

static NEXT_DEVICE_REVOCATION_WAIT: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// A computer removal waiting for the stream's token lock, with the session
/// it arrived for and the tokens its wait read.
pub(super) struct DeferredDeviceRevocation {
    id: u64,
    auth: Arc<tokio::sync::RwLock<crate::services::connect::client::auth::AccessTokenResponse>>,
    auth_epoch: u64,
    tokens: Arc<std::sync::Mutex<Option<SessionEndTokens>>>,
}

#[derive(Clone)]
pub(super) struct ConnectCacheScrubTarget {
    pub(super) datadir: crate::dir::CoincubeDirectory,
    pub(super) email: String,
    pub(super) chains: Vec<crate::chain::ChainId>,
    pub(super) issuer: Option<String>,
    pub(super) mode: crate::app::state::connect::ConnectSessionEndMode,
    pub(super) ending_access_token: Option<String>,
    pub(super) ending_refresh_token: Option<String>,
}

impl ConnectCacheScrubTarget {
    async fn clear_tokens(self) {
        match self.mode {
            crate::app::state::connect::ConnectSessionEndMode::DeliberateSignOut => {
                crate::services::connect::client::cache::clear_tokens_in_chain_folders(
                    &self.datadir,
                    &self.email,
                    self.chains,
                    self.issuer.as_deref(),
                )
                .await;
            }
            crate::app::state::connect::ConnectSessionEndMode::SessionEnded => {
                crate::services::connect::client::cache::clear_tokens_in_chain_folders_for_session_end(
                    &self.datadir,
                    Some(&self.email),
                    self.chains,
                    self.issuer.as_deref(),
                    self.ending_access_token.as_deref(),
                    self.ending_refresh_token.as_deref(),
                )
                .await;
            }
            crate::app::state::connect::ConnectSessionEndMode::PreserveSavedSession => {}
        }
    }

    pub(super) fn bump_epoch(&self) {
        // Session-end must compare under the cache lock before invalidating
        // pending writes. Only deliberate sign-out invalidates them eagerly.
        if self.mode == crate::app::state::connect::ConnectSessionEndMode::DeliberateSignOut {
            crate::services::connect::client::cache::bump_token_scrub_epoch_for_chains(
                &self.datadir,
                self.chains.iter().copied(),
            );
        }
    }

    pub(super) fn into_task(self) -> Task<Message> {
        self.into_discard_task()
    }

    pub(crate) fn into_discard_task<M: Send + 'static>(self) -> Task<M> {
        Task::future(self.clear_tokens()).discard()
    }
}

#[cfg(test)]
mod chain_scope_tests {
    use crate::app::settings::network_to_api_string;
    use crate::chain::ChainId;
    use crate::dir::CoincubeDirectory;

    /// The signer pipeline resolves its Connect folder and the network name
    /// it sends from the Cube's `ChainId`. On every chain that pre-dates the
    /// fork that is exactly what the `bitcoin::Network` it used to carry
    /// gave, so existing installs keep their folder, their `connect.json`
    /// and their registration.
    #[test]
    fn a_bitcoin_family_cube_keeps_its_connect_folder_and_network_name() {
        let root = CoincubeDirectory::new(std::path::PathBuf::from("/coincube"));
        for chain in ChainId::ALL.iter().copied().filter(|c| !c.is_blake2b()) {
            let network = chain.bitcoin_network();
            assert_eq!(
                root.network_directory(chain).path(),
                root.network_directory(network).path(),
                "{chain:?}"
            );
            assert_eq!(
                network_to_api_string(chain),
                network_to_api_string(network),
                "{chain:?}"
            );
        }
    }

    /// A `bitcoin::Network` cannot tell Bitcoin Blake2b from Bitcoin: carried
    /// through the pipeline it would point a Bitcoin Blake2b Cube at the
    /// Bitcoin folder and register it as `mainnet`.
    #[test]
    fn a_bitcoin_blake2b_cube_gets_its_own_connect_folder_and_network_name() {
        let root = CoincubeDirectory::new(std::path::PathBuf::from("/coincube"));
        for (chain, dir, name) in [
            (
                ChainId::BitcoinBlake2b,
                "bitcoin-blake2b",
                "bitcoin-blake2b",
            ),
            (
                ChainId::BitcoinBlake2bTestnet4,
                "bitcoin-blake2b-testnet4",
                "bitcoin-blake2b-testnet4",
            ),
        ] {
            assert_eq!(
                root.network_directory(chain).path(),
                root.path().join(dir),
                "{chain:?}"
            );
            assert_eq!(network_to_api_string(chain), name, "{chain:?}");

            let lossy = chain.bitcoin_network();
            assert_ne!(
                root.network_directory(lossy).path(),
                root.network_directory(chain).path()
            );
            assert_ne!(network_to_api_string(lossy), name);
        }
    }

    /// A tripwire for three files, not a proof: the pipeline's own files must
    /// not go back to the lossy network. It matches the accessor written on
    /// one line, so a reformatted or aliased read slips past it, and it does
    /// not cover `app/mod.rs` or `gui/tab.rs`, which have legitimate uses of
    /// the lossy network (the duress check in `gui/tab.rs` among them, left
    /// on it deliberately so a Bitcoin sign-in keeps confirming a clear).
    /// `a_fork_cube_snapshots_the_connect_cache_of_its_own_chain_folder` in
    /// `app/mod.rs` covers a call site there.
    #[test]
    fn the_signer_pipeline_never_reads_the_lossy_cache_network() {
        for (file, source) in [
            ("app/connect_stream.rs", include_str!("connect_stream.rs")),
            ("app/connect_auth.rs", include_str!("connect_auth.rs")),
            (
                "app/state/settings/connections.rs",
                include_str!("state/settings/connections.rs"),
            ),
        ] {
            // Built at run time so this test's own text is not a match.
            let lossy = ["cache", "network"].join(".");
            for (number, line) in source.lines().enumerate() {
                assert!(
                    !line.contains(&lossy),
                    "{file}:{} reads the lossy network: {}",
                    number + 1,
                    line.trim()
                );
            }
        }
    }
}

#[cfg(test)]
mod remote_duress_tests {
    use crate::services::coincube::User;
    use crate::services::duress::clear_check::tests::{crate_dir_entries, write_lock, TempRoot};
    use crate::services::duress::DuressLocalState;

    fn signed_in_app(root: &TempRoot) -> super::App {
        let mut app = crate::app::shell_tests::bitcoin_app_with_id(&root.0, "remote-duress");
        app.connect_email = Some("b@example.com".into());
        app.panels.connect.account.user = Some(User {
            id: 7,
            email: "b@example.com".into(),
            email_verified: Some(true),
            display_name: None,
        });
        app
    }

    fn run(task: iced::Task<super::Message>) {
        use iced::futures::StreamExt;
        if let Some(stream) = iced_runtime::task::into_stream(task) {
            drop(iced::futures::executor::block_on(
                stream.collect::<Vec<_>>(),
            ));
        }
    }

    fn persist_remote_lock(app: &super::App) {
        run(app.handle_connect_duress_activated(None, "remote".into()));
    }

    /// Account 3 enrolled duress on this computer and is not locked.
    fn enrolled_as_3(root: &TempRoot) {
        write_lock(&root.0, Some("3"));
        let mut state = DuressLocalState::load(&root.0).unwrap();
        state.active = false;
        state.enrolled = true;
        state.save(&root.0).unwrap();
    }

    /// A remote lock does not wait for another duress operation, such as an
    /// enrollment arming Cubes for seconds: the lock screen follows its write.
    #[test]
    fn a_remote_lock_is_persisted_while_a_duress_operation_runs() {
        let root = TempRoot::new("remote-lock-during-operation");
        let app = signed_in_app(&root);
        let operation =
            iced::futures::executor::block_on(crate::services::duress::lock_operation());
        let task = app.handle_connect_duress_activated(None, "remote".into());
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            run(task);
            let _ = done.send(());
        });
        assert!(
            finished
                .recv_timeout(std::time::Duration::from_secs(10))
                .is_ok(),
            "the remote lock waited for the duress operation"
        );
        assert!(DuressLocalState::load(&root.0).unwrap().active);
        drop(operation);
    }

    #[test]
    fn a_remote_lock_records_the_account_whose_stream_delivered_it() {
        let before = crate_dir_entries();
        let root = TempRoot::new("remote-lock-account");
        let app = signed_in_app(&root);
        persist_remote_lock(&app);
        let state = DuressLocalState::load(&root.0).unwrap();
        assert!(state.active);
        assert_eq!(state.locked_by_account_id.as_deref(), Some("7"));
        assert_eq!(
            state.account_id, None,
            "the enrolment's identity is untouched"
        );
        assert_eq!(state.lock_account(), Some("7"));
        drop(app);
        assert_eq!(crate_dir_entries(), before);
    }

    #[test]
    fn a_remote_lock_by_another_account_leaves_the_enrolment_on_its_own_account() {
        let root = TempRoot::new("remote-lock-enrolled");
        enrolled_as_3(&root);
        let app = signed_in_app(&root);
        persist_remote_lock(&app);
        let state = DuressLocalState::load(&root.0).unwrap();
        assert!(state.active);
        assert_eq!(state.account_id.as_deref(), Some("3"));
        assert_eq!(state.locked_by_account_id.as_deref(), Some("7"));
        assert_eq!(state.lock_account(), Some("7"));

        // The remote-disable reconcile still acts on the enrolling account,
        // and not on the account that raised the lock.
        let disarm = |account: &str| {
            iced::futures::executor::block_on(crate::app::reconcile_duress_disarm(
                root.dir(),
                account.to_string(),
                crate::services::duress::enrollment_revision(&root.0),
            ))
            .unwrap()
        };
        assert!(!disarm("7"));
        assert_eq!(
            DuressLocalState::load(&root.0)
                .unwrap()
                .account_id
                .as_deref(),
            Some("3")
        );
        assert!(disarm("3"));
    }

    #[test]
    fn a_panel_user_that_is_not_the_streams_account_is_not_recorded() {
        let root = TempRoot::new("remote-lock-mismatch");
        let mut app = signed_in_app(&root);
        app.connect_email = Some("someone-else@example.com".into());
        persist_remote_lock(&app);
        let state = DuressLocalState::load(&root.0).unwrap();
        assert!(state.active);
        assert_eq!(state.locked_by_account_id, None);
        assert_eq!(state.lock_account(), None);
    }

    #[test]
    fn before_the_panel_loads_its_user_the_keyring_names_the_streams_account() {
        let save = |id: u32, email: &str| {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "requires_2fa": false, "token": "synthetic", "refresh_token": "synthetic-refresh",
                "user": {"id": id, "email": email},
            }))
            .unwrap();
            crate::app::state::connect::write_connect_secret(
                crate::app::state::connect::CONNECT_KEYRING_USER,
                &bytes,
            )
            .unwrap();
        };
        let root = TempRoot::new("remote-lock-keyring");
        let mut app = signed_in_app(&root);
        app.panels.connect.account.user = None;
        save(5, "someone-else@example.com");
        assert_eq!(app.duress_activating_account(), None);
        save(7, "b@example.com");
        assert_eq!(app.duress_activating_account().as_deref(), Some("7"));
        persist_remote_lock(&app);
        crate::app::state::connect::delete_connect_secret(
            crate::app::state::connect::CONNECT_KEYRING_USER,
        );
        let state = DuressLocalState::load(&root.0).unwrap();
        assert_eq!(state.locked_by_account_id.as_deref(), Some("7"));
    }

    #[test]
    fn a_remote_clear_forgets_the_account_that_raised_the_lock() {
        let root = TempRoot::new("remote-lock-cleared");
        enrolled_as_3(&root);
        let app = signed_in_app(&root);
        persist_remote_lock(&app);
        run(app.handle_connect_duress_cleared());
        let state = DuressLocalState::load(&root.0).unwrap();
        assert!(!state.active);
        assert_eq!(state.locked_by_account_id, None);
        assert_eq!(state.account_id.as_deref(), Some("3"));
    }

    /// Runs `task` on its own thread; true when it finishes within `wait`.
    fn finishes_within(
        task: iced::Task<super::Message>,
        wait: std::time::Duration,
    ) -> (bool, std::thread::JoinHandle<()>) {
        let (done, finished) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            run(task);
            let _ = done.send(());
        });
        (finished.recv_timeout(wait).is_ok(), thread)
    }

    /// A remote clear does not wait for another duress operation either.
    #[test]
    fn a_remote_clear_is_persisted_while_a_duress_operation_runs() {
        let root = TempRoot::new("remote-clear-during-operation");
        enrolled_as_3(&root);
        let app = signed_in_app(&root);
        persist_remote_lock(&app);
        let operation =
            iced::futures::executor::block_on(crate::services::duress::lock_operation());
        let (finished, _) = finishes_within(
            app.handle_connect_duress_cleared(),
            std::time::Duration::from_secs(10),
        );
        assert!(finished, "the remote clear waited for the duress operation");
        assert!(!DuressLocalState::load(&root.0).unwrap().active);
        drop(operation);
    }

    /// A clear and then a lock, while an enrollment holds the operation
    /// lock: they reach the file in that order, so the device stays locked.
    /// A clear queued behind the operation would land last and unlock it.
    #[test]
    fn a_remote_lock_after_a_remote_clear_stays_locked_during_a_duress_operation() {
        let root = TempRoot::new("remote-clear-then-lock");
        enrolled_as_3(&root);
        let app = signed_in_app(&root);
        persist_remote_lock(&app);
        let operation =
            iced::futures::executor::block_on(crate::services::duress::lock_operation());
        let (finished, clear) = finishes_within(
            app.handle_connect_duress_cleared(),
            std::time::Duration::from_secs(10),
        );
        assert!(finished, "the remote clear waited for the duress operation");
        assert!(!DuressLocalState::load(&root.0).unwrap().active);
        persist_remote_lock(&app);
        drop(operation);
        clear.join().unwrap();
        assert!(DuressLocalState::load(&root.0).unwrap().active);
    }

    /// A clear arrives and then a lock, and the lock's task writes first.
    /// The clear is the older of the two, so its late write must not unlock
    /// the device: the lock would be gone from the file, and a relaunch
    /// would open the app under a lock the server still holds.
    #[test]
    fn a_remote_clear_written_after_a_newer_remote_lock_leaves_it_locked() {
        let root = TempRoot::new("remote-clear-after-newer-lock");
        enrolled_as_3(&root);
        let app = signed_in_app(&root);
        // Arrival order: the clear, then the lock.
        let clear = app.handle_connect_duress_cleared();
        let lock = app.handle_connect_duress_activated(None, "remote".into());
        // Write order: the lock, then the clear.
        run(lock);
        assert!(DuressLocalState::load(&root.0).unwrap().active);
        run(clear);
        let state = DuressLocalState::load(&root.0).unwrap();
        assert!(state.active, "the older clear undid the newer lock");
        assert_eq!(state.locked_by_account_id.as_deref(), Some("7"));
    }

    #[test]
    fn an_arrived_activation_blocks_a_stale_clear_before_the_worker_runs() {
        let root = TempRoot::new("clear-before-activation-worker");
        let app = signed_in_app(&root);
        DuressLocalState {
            enrolled: true,
            active: true,
            decoy_session_active: true,
            decoy_cube_id: Some("decoy".into()),
            ..Default::default()
        }
        .save(&root.0)
        .unwrap();
        let clear = app.handle_connect_duress_cleared();
        let activation = app.handle_connect_duress_activated(None, "remote".into());
        run(clear);
        assert!(
            DuressLocalState::load(&root.0)
                .unwrap()
                .decoy_session_active
        );
        run(activation);
        assert!(
            DuressLocalState::load(&root.0)
                .unwrap()
                .decoy_session_active
        );
    }

    /// Only a clear yields. A lock is written whenever its task runs, even
    /// after a clear that arrived later: that errs toward locked, and the
    /// lock screen's check of the server lifts it.
    #[test]
    fn a_remote_lock_is_written_even_after_a_clear_that_arrived_later() {
        let root = TempRoot::new("remote-lock-after-newer-clear");
        enrolled_as_3(&root);
        let app = signed_in_app(&root);
        let lock = app.handle_connect_duress_activated(None, "remote".into());
        let clear = app.handle_connect_duress_cleared();
        run(clear);
        assert!(!DuressLocalState::load(&root.0).unwrap().active);
        run(lock);
        assert!(DuressLocalState::load(&root.0).unwrap().active);
    }

    #[test]
    fn echo_preserves_memory_only_admission_and_stale_disk_state() {
        let root = TempRoot::new("memory-only-decoy-echo");
        enrolled_as_3(&root);
        let app = signed_in_app(&root);
        crate::services::duress::note_decoy_session_admitted(&root.0, "decoy");
        run(app.handle_connect_duress_activated(Some(chrono::Utc::now()), "desktop".into()));
        assert!(!DuressLocalState::load(&root.0).unwrap().remote_lock);
        assert_eq!(
            crate::services::duress::admitted_decoy_cube_id(&root.0).as_deref(),
            Some("decoy")
        );
        crate::services::duress::note_decoy_session_ended(&root.0);
    }

    #[test]
    fn remote_clear_waits_for_both_selective_scrub_markers() {
        use crate::services::duress::journal::WipeJournal;
        let root = TempRoot::new("remote-clear-selective-scrub");
        let app = signed_in_app(&root);
        let journal = WipeJournal::new(&root.0);
        for (state_pending, journal_pending) in [(true, false), (false, true)] {
            DuressLocalState {
                active: true,
                decoy_session_active: true,
                decoy_cube_id: Some("decoy".to_owned()),
                scrub_real_vaults_on_decoy: true,
                wipe_pending: state_pending,
                ..Default::default()
            }
            .save(&root.0)
            .unwrap();
            if journal_pending {
                journal.mark_pending_activation("3").unwrap();
            }
            run(app.handle_connect_duress_cleared());
            assert!(
                DuressLocalState::load(&root.0)
                    .unwrap()
                    .decoy_session_active
            );
        }
    }

    #[test]
    fn remote_duress_activated_during_decoy_session_suppresses_loud_lock_and_updates_unlock_at() {
        let root = TempRoot::new("remote-duress-during-decoy-session");
        enrolled_as_3(&root);
        let mut st = DuressLocalState::load(&root.0).unwrap();
        st.active = true;
        st.decoy_session_active = true;
        st.decoy_cube_id = Some("decoy-cube-echo".into());
        st.remote_lock = false;
        st.unlock_at = None;
        st.save(&root.0).unwrap();

        let app = signed_in_app(&root);
        let unlock_at = Some(chrono::Utc::now() + chrono::Duration::hours(24));
        let task = app.handle_connect_duress_activated(unlock_at, "desktop".into());
        let messages: Vec<super::Message> = {
            use iced::futures::StreamExt;
            let mut out = Vec::new();
            if let Some(mut stream) = iced_runtime::task::into_stream(task) {
                iced::futures::executor::block_on(async {
                    while let Some(action) = stream.next().await {
                        if let iced_runtime::Action::Output(msg) = action {
                            out.push(msg);
                        }
                    }
                });
            }
            out
        };

        // Must NOT emit `DuressLockRemote` (which would blow decoy cover into
        // `State::DuressActive`); emits neutral `Message::CacheUpdated` instead.
        assert!(
            !messages.iter().any(|m| matches!(
                m,
                crate::app::Message::View(crate::app::view::Message::DuressLockRemote)
            )),
            "DuressActivated echo during Decoy Session must NEVER emit DuressLockRemote"
        );
        let after = DuressLocalState::load(&root.0).unwrap();
        assert!(after.active);
        assert!(after.decoy_session_active);
        assert!(!after.remote_lock);
        assert!(after.unlock_at.is_some());
    }

    /// During a Stealth Decoy Session, a remote `DuressActivated` echo must
    /// still record its arrival order before dispatch so an older
    /// `DuressCleared` whose task runs later cannot drop `active` and
    /// `decoy_session_active` and expose Real Cubes — whether or not the echo
    /// carried `unlock_at`.
    #[test]
    fn a_remote_clear_written_after_a_newer_decoy_lock_echo_preserves_decoy_session() {
        for (suffix, unlock_at) in [
            (
                "with-unlock-at",
                Some(chrono::Utc::now() + chrono::Duration::hours(24)),
            ),
            ("without-unlock-at", None),
        ] {
            let root = TempRoot::new(&format!("decoy-clear-after-newer-lock-{suffix}"));
            enrolled_as_3(&root);
            let mut st = DuressLocalState::load(&root.0).unwrap();
            st.active = true;
            st.decoy_session_active = true;
            st.decoy_cube_id = Some("decoy-cube-order".into());
            st.remote_lock = false;
            st.unlock_at = None;
            st.save(&root.0).unwrap();

            let app = signed_in_app(&root);
            // Arrival order: the older clear, then the newer activation echo.
            let clear = app.handle_connect_duress_cleared();
            let lock = app.handle_connect_duress_activated(unlock_at, "desktop".into());
            // Write order: the decoy echo runs first, then the stale clear.
            run(lock);
            run(clear);

            let state = DuressLocalState::load(&root.0).unwrap();
            assert!(
                state.active,
                "stale clear undid active decoy duress ({})",
                suffix
            );
            assert!(
                state.decoy_session_active,
                "stale clear dropped decoy_session_active ({})",
                suffix
            );
            assert!(!state.remote_lock);
            assert_eq!(state.unlock_at, unlock_at);
        }
    }

    /// A `DuressCleared` that arrived *after* a decoy-session `DuressActivated`
    /// echo is newer and must still clear the decoy lock when its task runs.
    #[test]
    fn a_newer_remote_clear_after_a_decoy_lock_echo_still_clears_decoy_session() {
        let root = TempRoot::new("decoy-newer-clear-after-lock");
        enrolled_as_3(&root);
        let mut st = DuressLocalState::load(&root.0).unwrap();
        st.active = true;
        st.decoy_session_active = true;
        st.decoy_cube_id = Some("decoy-cube-order".into());
        st.remote_lock = false;
        st.save(&root.0).unwrap();

        let app = signed_in_app(&root);
        let unlock_at = Some(chrono::Utc::now() + chrono::Duration::hours(24));
        // Arrival order: activation echo, then newer clear.
        let lock = app.handle_connect_duress_activated(unlock_at, "desktop".into());
        let clear = app.handle_connect_duress_cleared();
        run(lock);
        run(clear);

        let state = DuressLocalState::load(&root.0).unwrap();
        assert!(!state.active);
        assert!(!state.decoy_session_active);
        assert_eq!(state.unlock_at, None);
    }
}
