//! Installer step: restore a Cube from its Connect-hosted Recovery Kit.
//!
//! Mounts into three entry points:
//!   * W13 — full restore from scratch (fresh install, no local state).
//!     The step populates `ctx.recovered_signer` + `ctx.descriptor`
//!     from the decrypted blobs. Runs inside
//!     `UserFlow::RestoreFromRecoveryKit`.
//!   * W14 — after the user enters a mnemonic in `AddWallet`, offer to
//!     fetch the wallet descriptor from Connect instead of (or in
//!     addition to) importing from a file. Only the descriptor
//!     half is applied; the seed half is ignored because the user
//!     just retyped their mnemonic.
//!   * W15 — running-app "Restore Vault from Connect". Same shape as
//!     W14 but without an accompanying mnemonic entry — the
//!     current Cube already has its seed on disk; we just need
//!     the descriptor.
//!
//! The step is a single Iced `Step` with an internal state machine
//! (`Phase`). It reuses the reusable restore helpers in
//! `services::recovery::restore` so the crypto + API sequencing is
//! audited in one place.

use crate::installer::context::RestoreSource;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use coincube_core::{
    descriptors::CoincubeDescriptor, miniscript::bitcoin::Network, signer::MasterSigner,
};
use coincube_ui::{component::form, widget::Element};
use iced::Task;
use zeroize::Zeroizing;

use crate::{
    app::settings,
    chain::ChainId,
    dir::NetworkDirectory,
    hw::HardwareWallets,
    installer::{
        context::Context,
        message::{Message, RecoveryKitRestoreMsg},
        step::{
            recovery_kit_file_restore::{existing_cube_for_seed, seed_fingerprint, ExistingCube},
            Step,
        },
        view,
    },
    services::{
        coincube::{
            CoincubeClient, CoincubeError, CubeResponse, OtpRequest, OtpVerifyRequest,
            RecoveryKitStatus,
        },
        recovery::{
            restore::{fetch_and_decrypt_wallet_kit, RecoveredKit, RestoreError},
            DescriptorBlob, RecoveredWalletBlob, SeedBlob,
        },
    },
    signer::Signer,
};

/// Scope controls which halves the step tries to apply to `Context`
/// and determines the user-visible copy. A mode mismatch with the
/// server-side kit surfaces as `RestoreError::HalfMissing` at decrypt
/// time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreScope {
    /// W13 — full installer restore: populate both `recovered_signer`
    /// and `descriptor` from the kit.
    Full,
    /// W14 / W15 — descriptor-only: populate `descriptor` only, ignore
    /// any seed half on the server (the user already has a seed).
    DescriptorOnly,
}

#[derive(Debug)]
pub enum Phase {
    /// Collect email + send OTP (reuses the shape of CoincubeConnectStep).
    Email,
    /// OTP sent; user types the 6-digit code.
    OtpEntry,
    /// Fetching the cube list to let the user pick.
    LoadingCubes,
    /// Show cubes; selection is confirmed before opening its password form.
    CubePicker {
        cubes: Vec<RestoreCubeCandidate>,
        selected: Option<u64>,
    },
    /// Selected; prompting for the recovery password.
    PasswordEntry {
        selected: RestoreCubeCandidate,
        /// Attempts since last server fetch. Drives the client-side
        /// backoff hint (plan §2.8).
        attempts: u8,
    },
    /// Fetch + decrypt in flight.
    Decrypting { selected: RestoreCubeCandidate },
    /// Decrypted cleanly; waiting for the user to click Next to
    /// advance the installer flow. `apply` pulls these out into
    /// `Context`.
    Ready {
        selected: RestoreCubeCandidate,
        seed: Option<SeedBlob>,
        descriptor: Option<RecoveredWalletBlob>,
    },
    /// A full restore's Cube is already on this device: it has the kit's
    /// Cube id, or it was made from the kit's master seed. Nothing is
    /// restored; the user opens that Cube instead, when the Launcher lists
    /// it for this account.
    Exists {
        selected: RestoreCubeCandidate,
        cube: CubeHere,
    },
    /// Terminal error state. User can either retry (back to Email) or
    /// Skip to proceed without restoration.
    Error { message: String },
}

/// The Cube already on this device that stops a full restore.
#[derive(Debug, Clone)]
pub enum CubeHere {
    /// One the Launcher lists for the account restoring: offered to open.
    Listed(ExistingCube),
    /// One another Connect account owns, which the Launcher hides from this
    /// one: still refused, but neither its name nor Open it is shown.
    Hidden,
}

/// What we remember about each cube the user can pick from. Carries
/// `status` so we can disable entries that don't have the half we're
/// trying to restore.
#[derive(Debug, Clone)]
pub struct RestoreCubeCandidate {
    pub id: u64,
    pub uuid: String,
    pub name: String,
    pub network: String,
    pub status: KitStatusProbe,
}

/// Outcome of probing one Cube's Recovery Kit status. A failed probe is
/// its own state so it can never be mistaken for "no kit".
#[derive(Debug, Clone)]
pub enum KitStatusProbe {
    /// Probe answered (NotFound is an empty status: no kit).
    Loaded(RecoveryKitStatus),
    /// Probe failed with anything other than NotFound.
    Failed { error: String },
    /// A retry for this Cube is in flight; keeps the last error visible.
    Retrying { last_error: String },
}

impl KitStatusProbe {
    pub fn loaded(&self) -> Option<&RecoveryKitStatus> {
        match self {
            Self::Loaded(s) => Some(s),
            _ => None,
        }
    }
}

fn empty_kit_status() -> RecoveryKitStatus {
    RecoveryKitStatus {
        min_envelope_version: None,
        has_recovery_kit: false,
        has_encrypted_seed: false,
        has_encrypted_wallet_descriptor: false,
        encryption_scheme: String::new(),
        created_at: None,
        updated_at: None,
        owner_self: None,
    }
}

/// Map one status call to a probe result. Only NotFound means "no kit";
/// every other error is a probe failure, never shown as "no kit".
fn probe_from_result(res: Result<RecoveryKitStatus, CoincubeError>) -> KitStatusProbe {
    match res {
        Ok(s) => KitStatusProbe::Loaded(s),
        Err(CoincubeError::NotFound) => KitStatusProbe::Loaded(empty_kit_status()),
        Err(e) => KitStatusProbe::Failed {
            // Only app-authored copy keys or a numeric status reach the row.
            // The UI resolves the key in the window's language.
            error: match e {
                CoincubeError::Unsuccessful(info) => format!("HTTP {}", info.status_code),
                CoincubeError::RateLimited { retry_after } => {
                    format!(
                        "Wait {} seconds before trying again.",
                        retry_after.as_secs()
                    )
                }
                CoincubeError::Network(err) if err.is_timeout() => "The request timed out.".into(),
                CoincubeError::Network(err) if !err.is_decode() => {
                    "Can't reach COINCUBE | Connect".into()
                }
                _ => "Unexpected response from COINCUBE | Connect".into(),
            },
        },
    }
}

/// Result of a single-row retry: NotFound is an empty status, other
/// errors carry their text.
fn retry_probe(res: Result<RecoveryKitStatus, CoincubeError>) -> Result<RecoveryKitStatus, String> {
    match probe_from_result(res) {
        KitStatusProbe::Loaded(s) => Ok(s),
        KitStatusProbe::Failed { error } => Err(error),
        KitStatusProbe::Retrying { last_error } => Err(last_error),
    }
}

/// Re-probe exactly one Cube for a row retry.
async fn retry_cube_probe<F, Fut>(id: u64, probe: F) -> Result<RecoveryKitStatus, String>
where
    F: FnOnce(u64) -> Fut,
    Fut: std::future::Future<Output = Result<RecoveryKitStatus, CoincubeError>>,
{
    retry_probe(probe(id).await)
}

/// Why the Cube list could not be shown.
///
/// Carries data, not copy: it is built inside `Task::perform`, off the UI
/// thread, where the presentation language is not set. [`Self::message`]
/// is called from `update`, which runs in the window's language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CubeLoadError {
    /// Resolving the account or listing the Cubes failed.
    Request(String),
    /// Every Cube's Recovery Kit status check failed.
    AllStatusChecksFailed {
        cube_count: usize,
        first_error: String,
    },
}

impl CubeLoadError {
    /// The error phase's message, in the current presentation language.
    pub fn message(&self) -> String {
        match self {
            Self::Request(e) => coincube_ui::localized_format!(
                "Couldn't load cubes: {}",
                "No se pudieron cargar los Cubes: {}",
                e
            ),
            Self::AllStatusChecksFailed {
                cube_count,
                first_error,
            } => coincube_ui::localized_format!(
                "Couldn't load Recovery Kit status for any of your {} Cubes: {}",
                "No se pudo cargar el estado del Kit de recuperación de ninguno de tus {} Cubes: {}",
                cube_count,
                coincube_ui::locale::notice(first_error.clone())
            ),
        }
    }
}

/// Probe each Cube in order (sequentially). One failure does not abort
/// the list; a lone failed row can be retried. When multiple probes all fail, return
/// the Cube count and the first error.
async fn probe_cubes<F, Fut>(
    cubes: Vec<CubeResponse>,
    mut probe: F,
) -> Result<Vec<RestoreCubeCandidate>, CubeLoadError>
where
    F: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = Result<RecoveryKitStatus, CoincubeError>>,
{
    let mut out = Vec::with_capacity(cubes.len());
    for cube in cubes {
        let status = probe_from_result(probe(cube.id).await);
        out.push(RestoreCubeCandidate {
            id: cube.id,
            uuid: cube.uuid,
            name: cube.name,
            network: cube.network,
            status,
        });
    }
    if out.len() > 1
        && out
            .iter()
            .all(|c| matches!(c.status, KitStatusProbe::Failed { .. }))
    {
        let first_error = match &out[0].status {
            KitStatusProbe::Failed { error } => error.clone(),
            _ => unreachable!("all candidates failed"),
        };
        return Err(CubeLoadError::AllStatusChecksFailed {
            cube_count: out.len(),
            first_error,
        });
    }
    Ok(out)
}

/// The step itself — self-contained with its own internal state.
static NEXT_RESTORE_UI_INSTANCE: AtomicU64 = AtomicU64::new(1);

pub struct RecoveryKitRestoreStep {
    ui_instance: u64,
    scope: RestoreScope,
    /// Network filter applied to the cube picker. The user can only
    /// restore into the same network they're installing for.
    network_filter: String,
    /// When set (W13 launched from a home "Your Cubes" row), the cube
    /// list is filtered to just this uuid so `phase_after_cubes_loaded`
    /// shows the matching Cube already selected for confirmation.
    preselect_uuid: Option<String>,
    /// This network's Cubes on disk, from `Context`, for telling whether a
    /// full restore's Cube is already here once its kit opens.
    cubes_here: Option<(NetworkDirectory, ChainId)>,
    /// The Connect account this restore runs as, once known: from the
    /// in-step sign-in, or resolved for an inherited session. Decides which
    /// Cubes here it may be shown, as the Launcher decides.
    account_id: Option<u32>,
    client: CoincubeClient,
    phase: Phase,
    #[cfg(all(feature = "integration-tests", target_os = "macos"))]
    qa_connect_kit_sha256: Option<String>,
    /// Bumped every time a Cube list is loaded or the flow restarts. A
    /// row retry carries the value it started under, so a reply that
    /// lands after the list was reloaded (or the user left the picker
    /// and came back) is dropped instead of overwriting a fresh row.
    picker_load: u64,
    /// Where the last error was raised, for Import or restore's stepper.
    error_stage: crate::installer::RestoreStage,
    // Transient UI inputs held outside Phase so typing during an
    // async transition (unlikely but possible) doesn't crash.
    email: form::Value<String>,
    otp: form::Value<String>,
    password: Zeroizing<String>,
    /// `true` when the user hit Skip; `apply` returns `true` without
    /// touching `Context`. Cleared on re-entry (e.g. going Back).
    skipped: bool,
    processing: bool,
    error: Option<String>,
    /// JWT bearer token captured on successful OTP verify. Stays
    /// valid for the session, so wrapping it in `Zeroizing` is the
    /// difference between key material lingering on the heap after
    /// this step drops versus being scrubbed on drop.
    jwt: Option<Zeroizing<String>>,
}

impl RecoveryKitRestoreStep {
    pub fn new(
        scope: RestoreScope,
        network_filter: String,
        preselect_uuid: Option<String>,
    ) -> Self {
        Self {
            ui_instance: NEXT_RESTORE_UI_INSTANCE.fetch_add(1, Ordering::Relaxed),
            scope,
            network_filter,
            preselect_uuid,
            cubes_here: None,
            account_id: None,
            client: CoincubeClient::new(),
            phase: Phase::Email,
            #[cfg(all(feature = "integration-tests", target_os = "macos"))]
            qa_connect_kit_sha256: None,
            picker_load: 0,
            error_stage: crate::installer::RestoreStage::SignIn,
            email: form::Value {
                valid: false,
                ..form::Value::default()
            },
            otp: form::Value::default(),
            password: Zeroizing::new(String::new()),
            skipped: false,
            processing: false,
            error: None,
            jwt: None,
        }
    }

    /// Observable scope — the parent installer uses this to decide
    /// whether to let the user skip (W14/W15 allow skip; W13 does not,
    /// since the whole point of W13 is the restore).
    pub fn scope(&self) -> RestoreScope {
        self.scope
    }

    /// The current phase's stage; an error stays on the stage that raised it.
    fn stage(&self) -> crate::installer::RestoreStage {
        use crate::installer::RestoreStage;
        match &self.phase {
            Phase::Email | Phase::OtpEntry => RestoreStage::SignIn,
            Phase::LoadingCubes | Phase::CubePicker { .. } => RestoreStage::Cube,
            Phase::PasswordEntry { .. }
            | Phase::Decrypting { .. }
            | Phase::Ready { .. }
            | Phase::Exists { .. } => RestoreStage::Password,
            Phase::Error { .. } => self.error_stage,
        }
    }

    fn set_phase(&mut self, phase: Phase) {
        if matches!(phase, Phase::Error { .. }) {
            self.error_stage = self.stage();
        }
        self.phase = phase;
        #[cfg(all(feature = "integration-tests", target_os = "macos"))]
        {
            self.qa_connect_kit_sha256 = None;
        }
        self.error = None;
    }

    fn send_otp_task(&self) -> Task<Message> {
        let client = self.client.clone();
        let email = self.email.value.clone();
        self.processing_task(Task::perform(
            async move {
                client
                    .login_send_otp(OtpRequest { email })
                    .await
                    .map_err(|e| e.to_string())
            },
            |res| Message::RecoveryKitRestore(RecoveryKitRestoreMsg::OtpSent(res)),
        ))
    }

    fn processing_task(&self, task: Task<Message>) -> Task<Message> {
        task
    }

    fn verify_otp_task(&self) -> Task<Message> {
        let client = self.client.clone();
        let email = self.email.value.clone();
        let otp = self.otp.value.clone();
        Task::perform(
            async move {
                client
                    .login_verify_otp(OtpVerifyRequest { email, otp })
                    .await
                    .map(|r| (Zeroizing::new(r.token), r.user.id))
                    .map_err(|e| e.to_string())
            },
            |res| Message::RecoveryKitRestore(RecoveryKitRestoreMsg::OtpVerified(res)),
        )
    }

    fn list_cubes_task(&self) -> Task<Message> {
        let client = self.client.clone();
        let network = self.network_filter.clone();
        let preselect_uuid = self.preselect_uuid.clone();
        let entered_email = self.email.value.clone();
        Task::perform(
            async move {
                // A Home-launched restore inherits a verified Connect token
                // and skips this step's email form. Resolve that token's
                // account before showing a picker that asks the user to
                // confirm the account and network.
                let (account_email, account_id) = account_email_for_picker(&client, entered_email)
                    .await
                    .map_err(CubeLoadError::Request)?;
                let all = client
                    .list_cubes()
                    .await
                    .map_err(|e| CubeLoadError::Request(e.to_string()))?;
                // Filter to cubes on the requested network. We don't
                // filter by `has_recovery_kit` at list time because the
                // kit status lives on a separate endpoint — fetch each
                // Cube's status in turn (sequentially, one request at a
                // time).
                //
                // When a specific cube was preselected (home restore
                // row), narrow to just that uuid so the loaded list has
                // a single entry and `phase_after_cubes_loaded`
                // shows that Cube selected in the picker.
                let matches: Vec<CubeResponse> = all
                    .into_iter()
                    .filter(|c| {
                        cube_passes_filter(&c.network, &c.uuid, &network, preselect_uuid.as_deref())
                    })
                    .collect();
                // Only NotFound means "no kit" (a disabled row). Any other
                // error is a probe failure and must not be shown as "no
                // kit"; it becomes its own retryable row, and the list
                // errors out only when every probe failed.
                let out = probe_cubes(matches, |id| client.get_recovery_kit_status(id)).await?;
                Ok((out, account_email, account_id))
            },
            |res: Result<(Vec<RestoreCubeCandidate>, String, Option<u32>), CubeLoadError>| {
                Message::RecoveryKitRestore(RecoveryKitRestoreMsg::CubesLoaded(res))
            },
        )
    }

    fn decrypt_task(&self, cube_id: u64) -> Task<Message> {
        let client = self.client.clone();
        let password = Zeroizing::new(self.password.to_string());
        Task::perform(
            async move {
                // Pass the typed `RestoreError` through unchanged so
                // the handler (see `DecryptResult` arm in `update`)
                // can branch on `BadPasswordOrCorrupt` vs. terminal
                // variants like `RateLimited` / `Api` / `NotFound` /
                // `BlobParse`. Stringifying here would collapse them
                // into an untyped bag and force the wrong UX.
                fetch_and_decrypt_wallet_kit(&client, cube_id, &password).await
            },
            |res| Message::RecoveryKitRestore(RecoveryKitRestoreMsg::DecryptResult(res)),
        )
    }

    fn edit_otp(&mut self, value: Zeroizing<String>) -> Task<Message> {
        // Trim-and-store at the form level. The message-level
        // Zeroizing wrapper protected the in-flight copies;
        // the step state holds only the trimmed value briefly
        // until auto-submit or clear-on-verify.
        self.otp.value = value.trim().to_string();
        self.otp.valid = self.otp.value.len() == 6;
        // Auto-submit when 6 digits — matches
        // CoincubeConnectStep UX.
        if self.otp.valid && !self.processing {
            self.processing = true;
            self.verify_otp_task()
        } else {
            Task::none()
        }
    }

    fn select_cube(&mut self, id: u64) -> Task<Message> {
        let scope = self.scope;
        if let Phase::CubePicker { cubes, selected } = &mut self.phase {
            // Re-check availability in state even when a stale view
            // sends a selection for a disabled row.
            if cubes
                .iter()
                .any(|c| c.id == id && has_required_half(scope, c))
            {
                *selected = Some(id);
            }
        }
        Task::none()
    }

    fn retry_cube_status(&mut self, id: u64) -> Task<Message> {
        let Phase::CubePicker { cubes, .. } = &mut self.phase else {
            return Task::none();
        };
        let Some(c) = cubes.iter_mut().find(|c| c.id == id) else {
            return Task::none();
        };
        // Ignored unless failed: a second press while in flight is a no-op.
        let KitStatusProbe::Failed { error } = &c.status else {
            return Task::none();
        };
        c.status = KitStatusProbe::Retrying {
            last_error: error.clone(),
        };
        let client = self.client.clone();
        let load = self.picker_load;
        Task::perform(
            async move { retry_cube_probe(id, |id| client.get_recovery_kit_status(id)).await },
            move |result| {
                Message::RecoveryKitRestore(RecoveryKitRestoreMsg::CubeStatusRetried {
                    load,
                    cube_id: id,
                    result,
                })
            },
        )
    }

    /// Called whenever the installer makes this step current again. A row
    /// retry started before the user left the step had its reply routed
    /// to another step and dropped, so the row would sit on "Checking…"
    /// with Retry disabled. Put such rows back to `Failed` with their last
    /// error, and bump `picker_load` so a reply for the abandoned retry
    /// that still arrives later cannot land on a newer retry of the row.
    fn abandon_row_retries(&mut self) {
        let Phase::CubePicker { cubes, .. } = &mut self.phase else {
            return;
        };
        let mut abandoned = false;
        for c in cubes.iter_mut() {
            if let KitStatusProbe::Retrying { last_error } = &mut c.status {
                c.status = KitStatusProbe::Failed {
                    error: std::mem::take(last_error),
                };
                abandoned = true;
            }
        }
        if abandoned {
            self.picker_load += 1;
        }
    }

    fn cube_status_retried(&mut self, load: u64, id: u64, res: Result<RecoveryKitStatus, String>) {
        // A reply for an earlier list (reloaded, or the user left the
        // picker and came back) is stale even if the same Cube is
        // retrying again now.
        if load != self.picker_load {
            return;
        }
        let Phase::CubePicker { cubes, .. } = &mut self.phase else {
            return;
        };
        // Drop replies for a Cube that isn't awaiting a retry.
        if let Some(c) = cubes
            .iter_mut()
            .find(|c| c.id == id && matches!(c.status, KitStatusProbe::Retrying { .. }))
        {
            c.status = match res {
                Ok(s) => KitStatusProbe::Loaded(s),
                Err(error) => KitStatusProbe::Failed { error },
            };
            if cubes.len() == 1 {
                let phase = phase_after_cubes_loaded(self.scope, std::mem::take(cubes));
                self.set_phase(phase);
            }
        }
    }

    fn confirm_cube(&mut self) -> Task<Message> {
        if let Phase::CubePicker { cubes, selected } = &self.phase {
            if let Some(c) = selected.and_then(|id| {
                cubes
                    .iter()
                    .find(|c| c.id == id && has_required_half(self.scope, c))
                    .cloned()
            }) {
                self.set_phase(Phase::PasswordEntry {
                    selected: c,
                    attempts: 0,
                });
            }
        }
        Task::none()
    }

    fn submit_password(&mut self) -> Task<Message> {
        if self.processing || self.password.is_empty() {
            return Task::none();
        }
        // Do NOT enforce `MIN_PASSWORD_LEN` here. That floor
        // belongs on the backup side — it's about picking a
        // strong password. On restore the user enters what
        // they chose at backup time, which may pre-date this
        // client's minimum (or come from another client with
        // different rules). A hardcoded gate here silently
        // blocks a correct password from ever reaching the
        // AES-GCM tag check, which is the only authoritative
        // validator of "is this the right password".
        // A nonempty input is still required before decrypting.
        let Phase::PasswordEntry { selected, attempts } = &self.phase else {
            return Task::none();
        };
        let cube_id = selected.id;
        let selected = selected.clone();
        let _ = attempts; // reserved for future backoff UI
        self.processing = true;
        self.set_phase(Phase::Decrypting { selected });
        self.decrypt_task(cube_id)
    }

    /// The Cube on this device that a full restore of `seed` would
    /// duplicate. A descriptor-only restore goes into a Cube that is here on
    /// purpose, so it never matches. `Err` is the error to show when this
    /// device's Cubes could not be read: restoring over a Cube this could not
    /// see is what the check stops. A Cube another Connect account owns is
    /// found all the same, but hidden from this one, as the Launcher hides it.
    /// The Cube an earlier restore of this same kit left unfinished is not a
    /// duplicate: restoring it again finishes it
    /// ([`Self::unfinished_restore_of_kit`]).
    fn cube_already_here(
        &self,
        network_dir: &NetworkDirectory,
        chain: ChainId,
        seed: Option<&SeedBlob>,
        wallet: Option<&RecoveredWalletBlob>,
    ) -> Result<Option<CubeHere>, String> {
        let (RestoreScope::Full, Some(seed)) = (self.scope, seed) else {
            return Ok(None);
        };
        let found = existing_cube_for_seed(network_dir, chain, seed).map_err(|_| {
            "Couldn't read the Cubes on this device. Nothing was restored.".to_string()
        })?;
        let Some((cube, owner)) = found else {
            return Ok(None);
        };
        // Signed in: this restore runs under a Connect session. An account
        // not known yet hides every Cube with an owner (fail closed).
        if settings::cube_hidden_from_account(owner.as_ref(), true, self.account_id) {
            return Ok(Some(CubeHere::Hidden));
        }
        if Self::unfinished_restore_of_kit(network_dir, chain, &cube.id, seed, wallet) {
            return Ok(None);
        }
        Ok(Some(CubeHere::Listed(cube)))
    }

    /// Whether `cube_id` is the Cube an earlier restore of this same
    /// imported-wallet kit left unfinished. That restore installs the kit's
    /// wallet, then writes the kit's signer metadata and wallet name, then
    /// records the kit as restored (`bitcoin_import::restore_from_kit`).
    /// Stopped in between, a restart completes the wallet
    /// (`bitcoin_import::resume`), but only the kit carries the metadata, so
    /// the restore has to run again. The installer then takes this Cube back
    /// rather than add one (`find_or_create_cube_for_imported_restore`, whose
    /// conditions these are). Once a restore has recorded this kit, its Cube
    /// is a duplicate again; so is one whose record cannot be read.
    fn unfinished_restore_of_kit(
        network_dir: &NetworkDirectory,
        chain: ChainId,
        cube_id: &str,
        seed: &SeedBlob,
        wallet: Option<&RecoveredWalletBlob>,
    ) -> bool {
        let Some(RecoveredWalletBlob::Imported(kit)) = wallet else {
            return false;
        };
        if cube_id != kit.cube.uuid {
            return false;
        }
        let (Ok(expected), Some(recorded), Ok(saved)) = (
            settings::ImportedWalletAttachment::new(
                kit.wallet.descriptor.clone(),
                chain,
                kit.wallet.birthday,
                kit.wallet.initial_lookahead,
            ),
            crate::services::recovery::imported_descriptor_blob_fingerprint(kit),
            settings::Settings::from_file(network_dir),
        ) else {
            return false;
        };
        saved.cubes.iter().any(|cube| {
            cube.id == cube_id
                && cube.network == chain
                && cube.vault_wallet_id.is_none()
                && cube.master_signer_fingerprint.is_some()
                && cube.master_signer_fingerprint == seed_fingerprint(chain, seed)
                && cube
                    .bitcoin_import
                    .as_ref()
                    .is_some_and(|intent| intent.active_attachment() == Some(&expected))
                && cube
                    .recovery_kit_last_backed_up_descriptor_fingerprint
                    .as_deref()
                    != Some(recorded.as_str())
        })
    }

    fn handle_decrypt_result(&mut self, res: Result<RecoveredKit, RestoreError>) -> Task<Message> {
        self.processing = false;
        let Phase::Decrypting { selected } = &self.phase else {
            // Message arrived after the user navigated away —
            // drop it.
            return Task::none();
        };
        let selected = selected.clone();
        match res {
            Ok(RecoveredKit {
                seed,
                wallet: descriptor,
                #[cfg(all(feature = "integration-tests", target_os = "macos"))]
                qa_connect_kit_sha256,
            }) => {
                // Validate we actually got the half we need.
                let missing_half = match self.scope {
                    RestoreScope::Full => seed.is_none(),
                    RestoreScope::DescriptorOnly => descriptor.is_none(),
                };
                if missing_half {
                    self.set_phase(Phase::Error {
                        message: "This Cube's Recovery Kit doesn't include the data needed \
                             for this restore."
                            .to_string(),
                    });
                    return Task::none();
                }
                // Cross-check the decrypted blob(s) against the
                // cube the user picked: the blob carries its
                // own `cube.uuid` + `cube.network` in plaintext,
                // and either mismatching those would mean we're
                // about to restore data belonging to a different
                // Cube/network. AES-GCM authentication already
                // ruled out tampering of *our* blob, but a
                // backend routing bug (wrong kit served for a
                // cube id) could still ship us the wrong payload;
                // the defensive identity check costs ~nothing.
                if let Err(msg) = validate_wallet_blobs_match_selected(
                    seed.as_ref(),
                    descriptor.as_ref(),
                    &selected,
                ) {
                    self.set_phase(Phase::Error { message: msg });
                    return Task::none();
                }
                // A Cube already on this device is opened, not restored a
                // second time: the kit file restore's rule.
                if let Some((network_dir, chain)) = &self.cubes_here {
                    match self.cube_already_here(
                        network_dir,
                        *chain,
                        seed.as_ref(),
                        descriptor.as_ref(),
                    ) {
                        Ok(Some(cube)) => {
                            self.set_phase(Phase::Exists { selected, cube });
                            return Task::none();
                        }
                        Ok(None) => {}
                        Err(message) => {
                            self.set_phase(Phase::Error { message });
                            return Task::none();
                        }
                    }
                }
                self.set_phase(Phase::Ready {
                    selected,
                    seed,
                    descriptor,
                });
                #[cfg(all(feature = "integration-tests", target_os = "macos"))]
                {
                    self.qa_connect_kit_sha256 = qa_connect_kit_sha256;
                }
                // Let the user review the matched Cube and network
                // before the installer's Next action applies the kit.
                Task::none()
            }
            Err(e) => {
                if is_retryable_on_password_screen(&e) {
                    self.set_phase(Phase::PasswordEntry {
                        selected,
                        attempts: 1, // TODO wire backoff counter
                    });
                    self.error = Some(e.to_string());
                } else {
                    // Approach C (Phase 7): a 423 from the download is a
                    // terminal, plausibly-deniable cue — not a password
                    // retry. DURESS_LOCKED acknowledges the activation
                    // landed; TRUSTED_DEVICE_DELAY shows the wait time.
                    let message = match &e {
                        RestoreError::TrustedDeviceDelay {
                            available_at: Some(at),
                        } => coincube_ui::localized_format!(
                            "Recovery kit download is delayed on new devices. \
                             Available at {}.",
                            "La descarga del Kit de recuperación se retrasa en \
                             dispositivos nuevos. Disponible el {}.",
                            {
                                let local = at.with_timezone(&chrono::Local);
                                local
                                    .format(&coincube_ui::locale::date_pattern(
                                        "%b %d, %Y %H:%M %Z",
                                        &local,
                                    ))
                                    .to_string()
                            }
                        ),
                        // DURESS_LOCKED and a timeless delay use the
                        // typed Display message.
                        _ => e.to_string(),
                    };
                    self.set_phase(Phase::Error { message });
                }
                Task::none()
            }
        }
    }
}

/// Classify a decrypt error for UI routing. Returns `true` iff the
/// error is one the user can fix by retyping the password — i.e.,
/// `BadPasswordOrCorrupt`, the only variant where keeping the user
/// on the `PasswordEntry` screen with an inline banner is the right
/// UX. Every other variant (`RateLimited`, `Api`, `NotFound`,
/// `BlobParse`, `HalfMissing`) is terminal for this attempt and
/// routes to `Phase::Error`, because retyping the password won't
/// help.
fn is_retryable_on_password_screen(e: &RestoreError) -> bool {
    matches!(e, RestoreError::BadPasswordOrCorrupt)
}

/// After decrypting a kit, verify that any blobs we got back are
/// actually for the cube the user picked. The blob plaintexts carry
/// their own `cube.uuid` + `cube.network` identifiers — if either
/// disagrees with `selected`, something upstream is misrouted
/// (wrong kit served for a cube id, cross-device mix-up) and we
/// should refuse to apply the payload.
///
/// Returns `Ok(())` when every present blob matches, `Err(message)`
/// with a user-visible string otherwise.
fn validate_blobs_match_selected(
    seed: Option<&SeedBlob>,
    descriptor: Option<&DescriptorBlob>,
    selected: &RestoreCubeCandidate,
) -> Result<(), String> {
    let mismatch_msg = || {
        "This Recovery Kit contains data for a different Cube or network. \
         Sign out and retry — or contact support if the problem persists."
            .to_string()
    };
    if let Some(s) = seed {
        if s.cube.uuid != selected.uuid || s.cube.network != selected.network {
            return Err(mismatch_msg());
        }
    }
    if let Some(d) = descriptor {
        if d.cube.uuid != selected.uuid || d.cube.network != selected.network {
            return Err(mismatch_msg());
        }
    }
    Ok(())
}

fn validate_wallet_blobs_match_selected(
    seed: Option<&SeedBlob>,
    wallet: Option<&RecoveredWalletBlob>,
    selected: &RestoreCubeCandidate,
) -> Result<(), String> {
    match wallet {
        Some(RecoveredWalletBlob::Vault(descriptor)) => {
            validate_blobs_match_selected(seed, Some(descriptor), selected)
        }
        Some(RecoveredWalletBlob::Imported(imported)) => {
            validate_blobs_match_selected(seed, None, selected)?;
            if imported.cube.uuid != selected.uuid || imported.cube.network != selected.network {
                return Err("This Recovery Kit contains an imported wallet for a different Cube or network.".into());
            }
            Ok(())
        }
        None => validate_blobs_match_selected(seed, None, selected),
    }
}

/// The installer-context material derived from a decrypted kit: the parsed
/// descriptor (any scope) and, for `Full`, the seed signer. Shared by the owner
/// Recovery-Kit restore and the heir inheritance restore (`InheritanceRestoreStep`)
/// so the descriptor-parse + seed-derive path is audited in one place.
pub(crate) struct StagedRestore {
    pub descriptor: Option<CoincubeDescriptor>,
    pub signer: Option<Signer>,
    /// The restored Vault's creation time, when the kit recorded one. Kits
    /// written before `DescriptorBlobVault::birthday` existed have none, and
    /// the restore then asks the user how far back to scan instead of guessing.
    pub birthday: Option<u32>,
}

impl StagedRestore {
    /// Commit a staged restore into the installer context.
    ///
    /// Shared by all three restore steps — Recovery Kit, owner-keychain and
    /// inheritance — because all three install a descriptor that **already has
    /// on-chain history**, and every one of them therefore owes the new
    /// watchonly wallet a rescan. Two of them used to commit the descriptor and
    /// the signer by hand and record nothing about the rescan, so the Vault came
    /// up unable to see its own past. Putting the whole commit here is what
    /// stops a fourth path repeating that.
    ///
    /// Deliberately not the *whole* of any step's `apply`: the Recovery Kit and
    /// inheritance steps also carry a Cube identity out of their payload, which
    /// is theirs alone. This covers only what all three share.
    pub(crate) fn commit(self, ctx: &mut Context, source: RestoreSource) {
        // The rescan fields are **assigned**, not merely set when present, so a
        // commit that stages no descriptor clears them instead of leaving
        // whatever an earlier pass wrote. Half-assigning was the inconsistency:
        // `restored_wallet_birthday` was already unconditional while
        // `restore_source` was not, so a re-apply staging nothing could end up
        // with a source and no date — reading as `DateUnknown` for a Vault that
        // had a date, or as a rescan owed by a Vault that owes none.
        //
        // Tracked off the descriptor because the descriptor is precisely what
        // carries the history: the seed half does not, and a descriptor-only
        // restore has no seed at all. Each step names itself, so a reader of
        // `restore_source` never has to guess which restore produced it.
        let restored_descriptor = self.descriptor.is_some();
        // Provenance follows *either* half. A seed-only kit — a Cube that had no
        // Vault when it was backed up — restores a signer and no descriptor, and
        // it came out of a Recovery Kit just as much as a Vault restore did.
        // Keying provenance on the descriptor alone left those Cubes reporting
        // "no recovery kit" on the Home card about the very kit they were
        // rebuilt from.
        let restored_anything = restored_descriptor || self.signer.is_some();

        if let Some(d) = self.descriptor {
            // A restored Vault already exists: the P2WSH-only creation guard
            // must leave its descriptor, Taproot included, exactly as it was.
            ctx.existing_vault_descriptor = Some(d.clone());
            ctx.descriptor = Some(d);
        }
        ctx.restore_source = restored_anything.then_some(source);
        // The rescan, by contrast, follows the descriptor and only the
        // descriptor: that is what carries on-chain history. A seed-only restore
        // has no Vault and no wallet to scan, so it must not acquire a birthday
        // — nor, via `pending_rescan`, an undated rescan for a Vault that does
        // not exist.
        ctx.restored_wallet_birthday = if restored_descriptor {
            self.birthday
        } else {
            None
        };

        if let Some(s) = self.signer {
            ctx.recovered_signer = Some(Arc::new(s));
        }
    }

    /// Undo what [`Self::commit`] writes that follows the descriptor.
    ///
    /// Every restore step's `revert` already drops `ctx.descriptor`, because a
    /// stale one leaks into a later decision. The rescan metadata is set from
    /// the same descriptor and has to go with it — otherwise a user who backs
    /// out of a restore and completes a *fresh* install carries a rescan that
    /// Vault does not owe, banner and all, and an inherited birthday could
    /// start a multi-hour scan of a chain the new wallet has no history on.
    pub(crate) fn revert_commit(ctx: &mut Context) {
        ctx.descriptor = None;
        ctx.existing_vault_descriptor = None;
        ctx.restored_imported_wallet = None;
        ctx.restore_source = None;
        ctx.restored_wallet_birthday = None;
    }
}

/// Convert decrypted kit halves into [`StagedRestore`], applying the scope's
/// all-or-nothing discipline (Full needs the seed; DescriptorOnly ignores any
/// seed half). Returns a user-visible error string on descriptor-parse or
/// signer-derive failure; the caller surfaces it and leaves its context
/// untouched. Pure (no context mutation) so it's unit-testable in isolation and
/// reusable across both restore sources.
pub(crate) fn stage_restore(
    network: Network,
    scope: RestoreScope,
    seed: Option<&SeedBlob>,
    descriptor: Option<&DescriptorBlob>,
) -> Result<StagedRestore, String> {
    // Keep the blob before `descriptor` is shadowed by the parsed value; the
    // birthday lives on the blob, not on the parsed descriptor.
    let descriptor_blob = descriptor;

    // Parse the descriptor into an owned value first; an error here aborts
    // before we touch any seed, so a partial result is never committed.
    let descriptor = match descriptor {
        Some(desc_blob) => Some(
            desc_blob
                .vault
                .descriptor
                .parse::<CoincubeDescriptor>()
                .map_err(|e| {
                    coincube_ui::localized_format!(
                        "Recovery Kit descriptor failed to parse: {}. Kit may be from a newer \
                         client version.",
                        "No se pudo leer el descriptor del Kit de recuperación: {}. Es posible \
                         que el kit venga de una versión más reciente de la aplicación.",
                        e
                    )
                })?,
        ),
        None => None,
    };

    // Derive the seed signer (Full only). DescriptorOnly ignores any seed half.
    let signer = if matches!(scope, RestoreScope::Full) {
        let seed_blob = seed.ok_or_else(|| "Seed blob missing from decrypted kit.".to_string())?;
        let master = MasterSigner::from_str(network, &seed_blob.mnemonic.phrase).map_err(|e| {
            coincube_ui::localized_format!(
                "Restored mnemonic failed to derive a signer: {}",
                "No se pudo obtener un firmante de la frase restaurada: {}",
                e
            )
        })?;
        Some(Signer::new(master))
    } else {
        None
    };

    let birthday = descriptor_blob.and_then(|b| b.vault.birthday);

    Ok(StagedRestore {
        descriptor,
        signer,
        birthday,
    })
}

/// Commit a decrypted password Recovery Kit into the installer context.
///
/// The one seam every password-kit restore goes through, whether the kit
/// came from Connect ([`RecoveryKitRestoreStep`]) or from a kit file
/// (`RecoveryKitFileRestoreStep`), so staging, the commit and the Cube's
/// identity are decided in one place. All-or-nothing: on `Err` the context
/// is untouched and the message is the user-visible reason.
pub(crate) fn apply_password_kit(
    ctx: &mut Context,
    scope: RestoreScope,
    seed: Option<&SeedBlob>,
    wallet: Option<&RecoveredWalletBlob>,
) -> Result<(), String> {
    // Stage 1+2 — parse the descriptor and derive the seed signer (Full
    // only) into locals via the shared [`stage_restore`] seam. Any failure
    // returns before `ctx` is touched, so a partial result never survives
    // into a later step.
    let (vault_blob, imported_blob) = match wallet {
        Some(RecoveredWalletBlob::Vault(vault)) => (Some(vault), None),
        Some(RecoveredWalletBlob::Imported(imported)) => (None, Some(imported.clone())),
        None => (None, None),
    };
    if let Some(imported) = &imported_blob {
        imported.validate(ctx.bitcoin_config.chain)?;
        // Imported keys remain external. A descriptor-only restore must
        // attach to the same already-open Cube named by the Kit.
        if imported.wallet.descriptor.chain() != ctx.bitcoin_config.chain
            || (matches!(scope, RestoreScope::DescriptorOnly)
                && ctx.cube_id.as_deref() != Some(imported.cube.uuid.as_str()))
        {
            return Err(
                "This imported wallet Recovery Kit belongs to a different Cube or chain.".into(),
            );
        }
    }
    let staged = stage_restore(ctx.bitcoin_config.network, scope, seed, vault_blob)?;

    // Stage 3 — commit both results atomically. We only reach here after
    // every fallible step above succeeded, so `ctx` transitions from
    // "nothing applied" to "fully applied" in one go. `Arc::new` happens
    // here rather than at staging so we don't allocate the refcounted handle
    // for a signer that ultimately gets dropped on the error path.
    staged.commit(ctx, RestoreSource::PasswordKit);
    ctx.restored_imported_wallet = imported_blob;
    if let Some(imported) = &ctx.restored_imported_wallet {
        ctx.descriptor = None;
        ctx.existing_vault_descriptor = None;
        ctx.restore_source = Some(RestoreSource::PasswordKit);
        ctx.restored_wallet_birthday = Some(imported.wallet.birthday);
        ctx.wallet_alias = imported.wallet.name.clone();
    }

    // Carry the *original* Cube identity (UUID + name) out of the
    // decrypted kit so the post-install `find_or_create_cube` re-mints
    // the same Cube instead of a fresh one. Reusing the UUID makes the
    // Connect `register_cube` call (idempotent on UUID) reactivate the
    // deleted Cube rather than create a duplicate — without this, a
    // Recovery-Kit restore spawned a brand-new Cube and left the
    // original still listed as recoverable, so the flow could be
    // repeated indefinitely.
    //
    // Full scope only: `DescriptorOnly` (W14/W15) restores into a Cube
    // that already exists on disk with its own identity, so we must not
    // overwrite `cube_id`/`cube_name` there.
    if matches!(scope, RestoreScope::Full) {
        if let Some(seed) = seed {
            ctx.cube_id = Some(seed.cube.uuid.clone());
            ctx.cube_name = Some(seed.cube.name.clone());
        }
    }
    Ok(())
}

/// Undo [`apply_password_kit`], so a user who steps back can redo the
/// restore cleanly.
pub(crate) fn revert_password_kit(ctx: &mut Context, scope: RestoreScope) {
    if matches!(scope, RestoreScope::Full) {
        ctx.recovered_signer = None;
        // Drop the original Cube identity stamped by the apply (Full scope
        // only, matching where it is set) so a subsequent forward pass
        // doesn't re-mint the restored Cube from stale values.
        ctx.cube_id = None;
        ctx.cube_name = None;
    }
    // Always clear the descriptor and the rescan metadata set from it —
    // if the user navigates back from a later step through this one,
    // keeping either would leak into a subsequent decision.
    StagedRestore::revert_commit(ctx);
}

/// Filter applied to the server cube list before status probing:
/// keep cubes on the network we're installing for, and — when a
/// specific cube was preselected from a home "Your Cubes" row — only
/// the row with that uuid. Both conditions must hold; a preselected
/// uuid that lives on a different network is still excluded, so the
/// caller never probes or displays a cross-network cube.
/// Extracted as a pure fn so the network×preselect matrix is
/// unit-testable without standing up the async task.
fn cube_passes_filter(
    cube_network: &str,
    cube_uuid: &str,
    network: &str,
    preselect_uuid: Option<&str>,
) -> bool {
    cube_network == network && preselect_uuid.is_none_or(|uuid| cube_uuid == uuid)
}

/// Use the verified in-step email, or resolve the account represented by an
/// inherited Home token before showing the picker. The account's ID comes
/// with a resolved account; the in-step sign-in already gave it.
async fn account_email_for_picker(
    client: &CoincubeClient,
    entered_email: String,
) -> Result<(String, Option<u32>), String> {
    if !entered_email.is_empty() {
        return Ok((entered_email, None));
    }
    let user = client
        .get_user()
        .await
        .map_err(|e| format!("Couldn't identify Connect account: {e}"))?;
    let email = user.email.trim();
    if !email_address::EmailAddress::is_valid(email) {
        return Err("Connect account has no valid email to confirm.".into());
    }
    Ok((email.to_string(), Some(user.id)))
}

/// Does `c` carry the specific encrypted half this restore flow
/// needs? `has_recovery_kit` alone isn't enough — a cube can have
/// a seed-only kit (mnemonic cube without a Vault when the backup
/// was made) or a descriptor-only kit (passkey cube, or the
/// descriptor half uploaded first). Routing a Full restore to a
/// descriptor-only kit, or a DescriptorOnly restore to a seed-only
/// kit, would decrypt successfully and then hit the post-decrypt
/// `missing_half` guard — making the user enter their password
/// only to be told the kit can't satisfy this flow. Gating at
/// selection time catches it up front.
fn has_required_half(scope: RestoreScope, c: &RestoreCubeCandidate) -> bool {
    let Some(status) = c.status.loaded() else {
        return false;
    };
    status.has_recovery_kit
        && match scope {
            RestoreScope::Full => status.has_encrypted_seed,
            RestoreScope::DescriptorOnly => status.has_encrypted_wallet_descriptor,
        }
}

/// Transition function called after `list_cubes` + per-cube status
/// probes resolve. Extracted as a pure function over the Phase enum
/// so the picker vs error decision is unit-testable
/// without standing up the whole installer step.
///
/// Branches:
/// - Exactly one cube with the required half → show it selected in the picker
///   so the account, network and kit availability are visible before Next
/// - Exactly one cube **without** the required half → `Phase::Error`
///   with a specific message naming the missing half; the picker's
///   disabled-row affordance doesn't help when there's only one row
/// - Zero or 2+ cubes → `Phase::CubePicker` (the picker view already
///   handles the empty-list and mixed-kit cases cleanly, and the
///   picker's per-row availability label narrates scope mismatches)
fn phase_after_cubes_loaded(scope: RestoreScope, cubes: Vec<RestoreCubeCandidate>) -> Phase {
    // A lone failed probe stays in the picker with its row retry.
    if cubes.len() == 1 && cubes[0].status.loaded().is_some() {
        // Can't `into_iter().next().unwrap()` inside the `if` guard
        // without moving; handle with `match` on length-1 form.
        let c = cubes.into_iter().next().expect("len == 1");
        if has_required_half(scope, &c) {
            Phase::CubePicker {
                selected: Some(c.id),
                cubes: vec![c],
            }
        } else {
            let message = match scope {
                RestoreScope::Full => coincube_ui::localized_format!(
                    "\"{}\" doesn't have a Master Seed Phrase backed up on Connect — the kit \
                     was backed up without the seed half (passkey Cubes can't include it), \
                     and Full restore needs it. Finish the backup from a device where the \
                     Cube is already installed, then return here to restore.",
                    "\"{}\" no tiene una frase de recuperación maestra guardada en Connect: \
                     el kit se guardó sin la frase (los Cubes con llave de acceso no pueden \
                     incluirla) y la restauración completa la necesita. Termina la copia \
                     desde un dispositivo donde el Cube ya esté instalado y vuelve aquí \
                     para restaurarlo.",
                    c.name,
                ),
                RestoreScope::DescriptorOnly => coincube_ui::localized_format!(
                    "\"{}\" doesn't have a Wallet Descriptor backed up on Connect — the kit \
                     was backed up seed-only (the Cube had no Vault at backup time). Finish \
                     the backup from a device where the Cube is already installed, then \
                     return here to restore.",
                    "\"{}\" no tiene un descriptor de cartera guardado en Connect: el kit \
                     se guardó solo con la frase (el Cube no tenía Vault cuando se hizo la \
                     copia). Termina la copia desde un dispositivo donde el Cube ya esté \
                     instalado y vuelve aquí para restaurarlo.",
                    c.name,
                ),
            };
            Phase::Error { message }
        }
    } else {
        Phase::CubePicker {
            cubes,
            selected: None,
        }
    }
}

impl From<RecoveryKitRestoreStep> for Box<dyn Step> {
    fn from(s: RecoveryKitRestoreStep) -> Box<dyn Step> {
        Box::new(s)
    }
}

impl Step for RecoveryKitRestoreStep {
    #[cfg(all(feature = "integration-tests", target_os = "macos"))]
    fn qa_kit_restore(&self) -> Option<crate::qa_recovery_controls::KitRestore> {
        use crate::chain::ChainId;
        if self.scope != RestoreScope::Full
            || self.network_filter != ChainId::BitcoinBlake2bTestnet4.api_str()
        {
            return None;
        }
        let (selected, input, connect_kit_sha256) = match &self.phase {
            Phase::PasswordEntry {
                selected,
                attempts: 0,
            } if !self.processing => (
                selected,
                Some((
                    format!(
                        "tenshu.installer.restore.{}.password-input",
                        self.ui_instance
                    ),
                    self.password.is_empty(),
                )),
                None,
            ),
            Phase::Ready {
                selected,
                seed: Some(_),
                descriptor: Some(RecoveredWalletBlob::Vault(_)),
            } => (selected, None, Some(self.qa_connect_kit_sha256.clone()?)),
            _ => return None,
        };
        if selected.network != self.network_filter {
            return None;
        }
        crate::qa_recovery_controls::KitRestore::new(
            self.ui_instance,
            &selected.uuid,
            None,
            connect_kit_sha256,
            input,
        )
        .map(|kit| {
            kit.with_continue(format!(
                "tenshu.installer.restore.{}.ready-next",
                self.ui_instance
            ))
        })
    }

    fn restore_stage(&self) -> Option<crate::installer::RestoreStage> {
        Some(self.stage())
    }

    fn restore_session(&self) -> Option<CoincubeClient> {
        // Inherited or signed in here, `client` carries the token `jwt` holds.
        self.jwt.as_ref().map(|_| self.client.clone())
    }

    /// Pick up an already-authenticated Connect session from
    /// `Context` the first time this step becomes active.
    ///
    /// Today the Recovery-Kit restore flow is typically launched from
    /// a home row whose "remote cubes" list only exists because
    /// the user already signed into Connect. That session lives on
    /// the home's `ConnectAccountPanel` and gets forwarded into
    /// the installer as `ctx.coincube_client`. Without this hook the
    /// step would start at `Phase::Email` and ask the user to retype
    /// their email + OTP for the same account — the "two sign-ins"
    /// bug reported in the app.
    ///
    /// Guards:
    ///   * Only triggers on the *initial* `Phase::Email` and when we
    ///     haven't captured our own JWT yet (i.e. the user hasn't
    ///     already completed the in-step auth form). That means a
    ///     late `load_context` — e.g. after the user hit
    ///     `RetryFromStart`, which re-enters `Phase::Email` on
    ///     purpose — won't silently teleport them back into
    ///     `LoadingCubes` with whatever stale client `ctx` still
    ///     carries.
    ///   * Requires `client.token().is_some()` because an
    ///     unauthenticated `CoincubeClient` is useless for
    ///     `list_cubes` and would just surface as a 401 further down.
    fn load_context(&mut self, ctx: &Context) {
        self.abandon_row_retries();
        let chain = ctx.bitcoin_config.chain;
        self.cubes_here = Some((ctx.coincube_directory.network_directory(chain), chain));
        if !matches!(self.phase, Phase::Email) || self.jwt.is_some() {
            return;
        }
        let Some(client) = &ctx.coincube_client else {
            return;
        };
        let Some(token) = client.token() else {
            return;
        };
        // Clone the client (not just the token) so we inherit whatever
        // base URL / HTTP plumbing the home has already configured.
        // Stash the JWT in `Zeroizing` so it gets scrubbed from the
        // heap when the step drops — matches the handling of tokens
        // captured via the in-step OTP path.
        self.client = client.clone();
        self.jwt = Some(Zeroizing::new(token.to_string()));
        self.set_phase(Phase::LoadingCubes);
    }

    /// Kick off the cube-list fetch as soon as we've been promoted
    /// into `Phase::LoadingCubes` by `load_context`. Without this the
    /// UI would sit on a loading spinner indefinitely — the step
    /// machine otherwise relies on user-driven messages to fire tasks
    /// (OTP submit etc.), which this pre-authed path skips entirely.
    fn load(&self) -> Task<Message> {
        if matches!(self.phase, Phase::LoadingCubes) {
            self.list_cubes_task()
        } else {
            Task::none()
        }
    }

    fn update(&mut self, _hws: &mut HardwareWallets, message: Message) -> Task<Message> {
        let Message::RecoveryKitRestore(msg) = message else {
            return Task::none();
        };
        match msg {
            RecoveryKitRestoreMsg::EmailEdited(value) => {
                self.email.value = value;
                self.email.valid = !self.email.value.is_empty() && self.email.value.contains('@');
                Task::none()
            }
            RecoveryKitRestoreMsg::RequestOtp => {
                if !self.email.valid || self.processing {
                    return Task::none();
                }
                self.processing = true;
                self.send_otp_task()
            }
            RecoveryKitRestoreMsg::OtpSent(res) => {
                self.processing = false;
                match res {
                    Ok(()) => {
                        self.otp = form::Value::default();
                        self.set_phase(Phase::OtpEntry);
                    }
                    Err(e) => self.error = Some(e),
                }
                Task::none()
            }
            RecoveryKitRestoreMsg::OtpEdited(value) => self.edit_otp(value),
            RecoveryKitRestoreMsg::OtpVerified(res) => {
                self.processing = false;
                match res {
                    Ok((token, account_id)) => {
                        // `token` is `Zeroizing<String>` — deref to
                        // `&str` for `set_token`, then stash the
                        // Zeroizing wrapper so the JWT heap bytes are
                        // wiped when the step drops or re-auths.
                        self.client.set_token(token.as_str());
                        self.jwt = Some(token);
                        self.account_id = Some(account_id);
                        self.set_phase(Phase::LoadingCubes);
                        self.list_cubes_task()
                    }
                    Err(e) => {
                        self.otp.valid = false;
                        self.error = Some(e);
                        Task::none()
                    }
                }
            }
            RecoveryKitRestoreMsg::CubesLoaded(res) => {
                // Any row retry still in flight belongs to the old list.
                self.picker_load += 1;
                match res {
                    Ok((cubes, account_email, account_id)) => {
                        self.email.value = account_email;
                        if account_id.is_some() {
                            self.account_id = account_id;
                        }
                        self.email.valid = true;
                        self.set_phase(phase_after_cubes_loaded(self.scope, cubes));
                    }
                    // Formatted here, on the UI thread, so it follows the
                    // window's language; the task only returns data.
                    Err(e) => self.set_phase(Phase::Error {
                        message: e.message(),
                    }),
                }
                Task::none()
            }
            RecoveryKitRestoreMsg::SelectCube(id) => self.select_cube(id),
            RecoveryKitRestoreMsg::RetryCubeStatus(id) => self.retry_cube_status(id),
            RecoveryKitRestoreMsg::CubeStatusRetried {
                load,
                cube_id,
                result,
            } => {
                self.cube_status_retried(load, cube_id, result);
                Task::none()
            }
            RecoveryKitRestoreMsg::ConfirmCube => self.confirm_cube(),
            RecoveryKitRestoreMsg::PasswordEdited(v) => {
                // Move the `Zeroizing<String>` wrapper straight into
                // state; the old `self.password` is dropped here
                // (its heap zeroes via Zeroizing's Drop).
                self.password = v;
                Task::none()
            }
            RecoveryKitRestoreMsg::SubmitPassword => self.submit_password(),
            RecoveryKitRestoreMsg::DecryptResult(res) => self.handle_decrypt_result(res),
            RecoveryKitRestoreMsg::RetryFromStart => {
                // Full reset: drop JWT, clear transient inputs, back to
                // email entry.
                self.client = CoincubeClient::new();
                self.picker_load += 1;
                self.jwt = None;
                self.account_id = None;
                self.email.value.clear();
                self.email.valid = false;
                self.otp = form::Value::default();
                self.password = Zeroizing::new(String::new());
                self.skipped = false;
                self.set_phase(Phase::Email);
                Task::none()
            }
            RecoveryKitRestoreMsg::Skip => {
                // Only makes sense for DescriptorOnly (W14/W15); the
                // full-restore W13 step should hide this in the view.
                if matches!(self.scope, RestoreScope::DescriptorOnly) {
                    self.skipped = true;
                    Task::done(Message::Next)
                } else {
                    Task::none()
                }
            }
        }
    }

    fn apply(&mut self, ctx: &mut Context) -> bool {
        // Skip path: the user opted out (W14/W15 only). Leave `ctx`
        // alone and let the installer proceed.
        if self.skipped {
            self.skipped = false;
            return true;
        }
        // Must have a `Ready` phase to apply. Otherwise the user is
        // trying to advance before the decrypt resolved — keep them
        // where they are.
        let Phase::Ready {
            selected,
            seed,
            descriptor,
        } = &self.phase
        else {
            return false;
        };

        // Asked again at Next: another window may have restored or created
        // this Cube since its kit opened.
        let chain = ctx.bitcoin_config.chain;
        match self.cube_already_here(
            &ctx.coincube_directory.network_directory(chain),
            chain,
            seed.as_ref(),
            descriptor.as_ref(),
        ) {
            Ok(None) => {}
            Ok(Some(cube)) => {
                let selected = selected.clone();
                self.set_phase(Phase::Exists { selected, cube });
                return false;
            }
            Err(message) => {
                self.set_phase(Phase::Error { message });
                return false;
            }
        }

        if let Err(message) =
            apply_password_kit(ctx, self.scope, seed.as_ref(), descriptor.as_ref())
        {
            self.set_phase(Phase::Error { message });
            return false;
        }

        // Thread the JWT we captured during the OTP step into the
        // context so the downstream `CoincubeConnectStep` can skip
        // re-authentication. Without this, the user has to type their
        // email + OTP a second time — same account, same session —
        // which is both confusing and a soft footgun (users can
        // accidentally auth as a different account and register the
        // restored Cube under the wrong Connect user).
        //
        // JWT is only present when we went through the successful
        // `Phase::Ready` path above; the `skipped` branch short-circuits
        // before reaching here so we never push a stale/empty JWT.
        ctx.connect_account_signed_in = true;
        ctx.connect_account_user_id = self.account_id;
        if let Some(jwt) = &self.jwt {
            // `self.jwt: Option<Zeroizing<String>>` — cloning preserves
            // the wrapper so `Context` carries the scrub-on-drop
            // guarantee all the way to the Esplora-config copy.
            ctx.connect_jwt = Some(jwt.clone());
            ctx.use_coincube_connect = true;
        }

        true
    }

    fn revert(&mut self, ctx: &mut Context) {
        // Back-out: drop anything this step wrote to context so the
        // user can re-do the restore cleanly.
        revert_password_kit(ctx, self.scope);
        // Also drop the Connect auth bits we pushed in `apply`.
        // `CoincubeConnectStep` skips itself when `connect_jwt` is
        // `Some`, so failing to clear here would "teleport" the user
        // past the auth step on a subsequent forward pass with a stale
        // token. Clearing is harmless when this step never populated
        // them (idempotent).
        ctx.connect_jwt = None;
        ctx.use_coincube_connect = false;
        ctx.connect_account_signed_in = false;
        ctx.connect_account_user_id = None;
    }

    fn view<'a>(
        &'a self,
        _hws: &'a HardwareWallets,
        progress: (usize, usize),
    ) -> Element<'a, Message> {
        view::recovery_kit_restore(
            progress,
            self.ui_instance,
            self.scope,
            &self.network_filter,
            &self.phase,
            &self.email,
            &self.otp,
            self.password.as_str(),
            self.processing,
            self.error.as_deref(),
        )
    }
}

// Public re-exports for the view module — `Phase` and
// `RestoreCubeCandidate` are consumed there when rendering.
pub use self::Phase as RestorePhase;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A server-side Bitcoin Blake2b Cube never passes a Bitcoin-family
    /// network filter, and vice versa: the Connect strings differ on purpose
    /// (`ChainId::api_str`), so a restore flow installing for mainnet can
    /// neither list nor select the BTCB2 twin — its identity is not
    /// collapsed to "mainnet" at this boundary. (BTCB2 plan PR 2.)
    #[test]
    fn a_blake2b_server_cube_never_passes_a_bitcoin_family_filter() {
        use crate::chain::ChainId;
        for (server, installing) in [
            (ChainId::BitcoinBlake2b, ChainId::Bitcoin),
            (ChainId::Bitcoin, ChainId::BitcoinBlake2b),
            (ChainId::BitcoinBlake2bTestnet4, ChainId::Testnet4),
            (ChainId::Testnet4, ChainId::BitcoinBlake2bTestnet4),
        ] {
            assert!(
                !cube_passes_filter(server.api_str(), "u", installing.api_str(), None),
                "{:?} passed a {:?} filter",
                server,
                installing
            );
            assert!(
                !cube_passes_filter(server.api_str(), "u", installing.api_str(), Some("u")),
                "{:?} passed a preselected {:?} filter",
                server,
                installing
            );
        }
        // Same chain still matches, so the filter is not simply broken.
        assert!(cube_passes_filter(
            "bitcoin-blake2b",
            "u",
            "bitcoin-blake2b",
            Some("u")
        ));
        assert!(cube_passes_filter("mainnet", "u", "mainnet", None));
    }

    #[cfg(all(feature = "integration-tests", target_os = "macos"))]
    #[test]
    fn protected_connect_observation_requires_blake2b_testnet_and_a_fresh_password_step() {
        let network = "bitcoin-blake2b-testnet4";
        let mut selected = candidate("QA only", true);
        selected.network = network.into();
        selected.uuid = "b1fd5341-e361-40de-afa4-c107404a388b".into();
        let mut step = RecoveryKitRestoreStep::new(RestoreScope::Full, network.into(), None);
        assert!(step.qa_kit_restore().is_none());
        step.phase = Phase::PasswordEntry {
            selected: selected.clone(),
            attempts: 0,
        };
        let received = serde_json::to_value(step.qa_kit_restore().unwrap()).unwrap();
        assert_eq!(received["password_empty"], true);
        assert!(received["file_sha256"].is_null());
        assert!(received.get("input").is_none());

        step.phase = Phase::PasswordEntry {
            selected: selected.clone(),
            attempts: 1,
        };
        assert!(step.qa_kit_restore().is_none());
        step.phase = Phase::PasswordEntry {
            selected,
            attempts: 0,
        };
        step.network_filter = "bitcoin-blake2b".into();
        assert!(step.qa_kit_restore().is_none());
    }

    fn candidate(name: &str, has_kit: bool) -> RestoreCubeCandidate {
        RestoreCubeCandidate {
            id: 1,
            uuid: "uuid".to_string(),
            name: name.to_string(),
            network: "mainnet".to_string(),
            status: KitStatusProbe::Loaded(RecoveryKitStatus {
                min_envelope_version: None,
                has_recovery_kit: has_kit,
                has_encrypted_seed: has_kit,
                has_encrypted_wallet_descriptor: has_kit,
                encryption_scheme: "aes-256-gcm".to_string(),
                created_at: None,
                updated_at: None,
                owner_self: None,
            }),
        }
    }

    fn cube_response(id: u64, name: &str) -> CubeResponse {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "uuid": format!("uuid-{id}"),
            "name": name,
            "network": "mainnet",
            "status": "active",
        }))
        .expect("cube response")
    }

    fn kit_ok() -> RecoveryKitStatus {
        match candidate("x", true).status {
            KitStatusProbe::Loaded(s) => s,
            _ => unreachable!(),
        }
    }

    fn http_503() -> CoincubeError {
        crate::services::http::NotSuccessResponseInfo {
            status_code: 503,
            text: String::new(),
        }
        .into()
    }

    fn three_cubes() -> Vec<CubeResponse> {
        vec![
            cube_response(1, "Daily"),
            cube_response(2, "Family"),
            cube_response(3, "Travel"),
        ]
    }

    fn picker_step(
        cubes: Vec<RestoreCubeCandidate>,
        selected: Option<u64>,
    ) -> RecoveryKitRestoreStep {
        let mut step = RecoveryKitRestoreStep::new(RestoreScope::Full, "mainnet".into(), None);
        step.phase = Phase::CubePicker { cubes, selected };
        step
    }

    fn picker_cubes(step: &RecoveryKitRestoreStep) -> &Vec<RestoreCubeCandidate> {
        match &step.phase {
            Phase::CubePicker { cubes, .. } => cubes,
            other => panic!("expected CubePicker, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn middle_cube_status_failure_keeps_every_cube_listed() {
        let out = probe_cubes(three_cubes(), |id| async move {
            if id == 2 {
                Err(http_503())
            } else {
                Ok(kit_ok())
            }
        })
        .await
        .expect("picker, not error");
        assert_eq!(out.iter().map(|c| c.id).collect::<Vec<_>>(), vec![1, 2, 3]);
        assert!(matches!(out[0].status, KitStatusProbe::Loaded(_)));
        assert!(matches!(
            &out[1].status,
            KitStatusProbe::Failed { error } if error.contains("HTTP 503")
        ));
        assert!(matches!(out[2].status, KitStatusProbe::Loaded(_)));
    }

    #[tokio::test]
    async fn middle_cube_not_found_stays_a_no_kit_row() {
        let out = probe_cubes(three_cubes(), |id| async move {
            if id == 2 {
                Err(CoincubeError::NotFound)
            } else {
                Ok(kit_ok())
            }
        })
        .await
        .expect("picker");
        match &out[1].status {
            KitStatusProbe::Loaded(s) => assert!(!s.has_recovery_kit),
            other => panic!("expected Loaded, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn all_cube_status_failures_report_count_and_first_error() {
        let err = probe_cubes(three_cubes(), |id| async move {
            Err(if id == 1 {
                http_503()
            } else {
                CoincubeError::Api("unexpected".into())
            })
        })
        .await
        .expect_err("all failed");
        // The task hands back data only; the copy is chosen on the UI thread.
        assert_eq!(
            err,
            CubeLoadError::AllStatusChecksFailed {
                cube_count: 3,
                first_error: "HTTP 503".into(),
            }
        );
        let english = err.message();
        assert!(english.contains("any of your 3 Cubes"), "{}", english);
        assert!(english.contains("HTTP 503"), "{}", english);

        // From the error phase, Retry goes back to the start of sign-in.
        let mut step = picker_step(Vec::new(), None);
        step.phase = Phase::LoadingCubes;
        let mut hws = HardwareWallets::new(
            crate::dir::CoincubeDirectory::new("/synthetic/recovery-all-failed".into()),
            Network::Bitcoin,
        );
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::CubesLoaded(Err(err))),
        );
        assert!(
            matches!(&step.phase, Phase::Error { message } if *message == english),
            "{:?}",
            step.phase
        );
        assert_eq!(
            step.restore_stage(),
            Some(crate::installer::RestoreStage::Cube)
        );
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::RetryFromStart),
        );
        assert!(matches!(step.phase, Phase::Email));
    }

    /// The Bugbot finding: the all-failed message used to be formatted
    /// inside the task, where the language is not set, so a Spanish window
    /// showed it in English. `update` runs in the window's language.
    #[test]
    fn all_failed_message_follows_the_window_language() {
        use coincube_ui::locale::{render_in, Language};
        let err = CubeLoadError::AllStatusChecksFailed {
            cube_count: 3,
            first_error: "The request timed out.".into(),
        };
        let mut hws = HardwareWallets::new(
            crate::dir::CoincubeDirectory::new("/synthetic/recovery-language".into()),
            Network::Bitcoin,
        );
        let expected = "No se pudo cargar el estado del Kit de recuperación de ninguno de tus 3 Cubes: Se agotó el tiempo de espera de la solicitud.";
        let mut step = picker_step(Vec::new(), None);
        step.phase = Phase::LoadingCubes;
        render_in(Language::Spanish, || {
            let _ = step.update(
                &mut hws,
                Message::RecoveryKitRestore(RecoveryKitRestoreMsg::CubesLoaded(Err(err))),
            );
        });
        assert!(
            matches!(&step.phase, Phase::Error { message } if message == expected),
            "{:?}",
            step.phase
        );
    }

    #[tokio::test]
    async fn single_cube_status_failure_can_retry_in_the_picker() {
        let cubes = probe_cubes(vec![cube_response(1, "Only")], |_| async {
            Err(http_503())
        })
        .await
        .expect("single failed row");
        let server = httpmock::MockServer::start();
        let status = server.mock(|when, then| {
            when.method(httpmock::Method::GET).path(status_path(1));
            then.status(200).json_body(kit_status_body());
        });
        let mut step = mock_step(&server);
        step.set_phase(phase_after_cubes_loaded(RestoreScope::Full, cubes));
        assert!(matches!(
            &step.phase,
            Phase::CubePicker { selected: None, .. }
        ));
        let task = step.retry_cube_status(1);
        apply_task(&mut step, task).await;
        status.assert_hits(1);
        assert!(matches!(
            &step.phase,
            Phase::CubePicker {
                selected: Some(1),
                ..
            }
        ));
        let _ = step.confirm_cube();
        assert!(matches!(&step.phase, Phase::PasswordEntry { .. }));
    }

    #[test]
    fn lone_cube_retry_explains_a_missing_kit() {
        let mut cube = candidate("Only", false);
        cube.status = KitStatusProbe::Failed {
            error: "HTTP 503".into(),
        };
        let mut step = picker_step(vec![cube], None);
        let _ = step.retry_cube_status(1);
        step.cube_status_retried(step.picker_load, 1, Ok(empty_kit_status()));
        assert!(
            matches!(&step.phase, Phase::Error { message } if message.contains("Only") && message.contains("Master Seed Phrase"))
        );
    }

    #[test]
    fn failed_cube_row_cannot_be_selected() {
        let mut failed = candidate("Family", true);
        failed.id = 2;
        failed.status = KitStatusProbe::Failed {
            error: "HTTP 503".into(),
        };
        let mut step = picker_step(vec![candidate("Daily", true), failed], None);
        let _ = step.select_cube(2);
        assert!(matches!(
            step.phase,
            Phase::CubePicker { selected: None, .. }
        ));
    }

    #[test]
    fn retry_success_changes_only_that_row_and_keeps_selection() {
        let mut failed = candidate("Family", true);
        failed.id = 2;
        failed.status = KitStatusProbe::Failed {
            error: "HTTP 503".into(),
        };
        let mut step = picker_step(vec![candidate("Daily", true), failed], Some(1));
        assert!(iced_runtime::task::into_stream(step.retry_cube_status(2)).is_some());
        assert!(matches!(
            picker_cubes(&step)[1].status,
            KitStatusProbe::Retrying { .. }
        ));
        // A second press while in flight starts no second task.
        assert!(iced_runtime::task::into_stream(step.retry_cube_status(2)).is_none());
        // Retrying a Loaded row, or an unknown Cube, starts nothing either.
        assert!(iced_runtime::task::into_stream(step.retry_cube_status(1)).is_none());
        assert!(iced_runtime::task::into_stream(step.retry_cube_status(9)).is_none());
        step.cube_status_retried(step.picker_load, 2, Ok(kit_ok()));
        let cubes = picker_cubes(&step);
        assert!(matches!(cubes[0].status, KitStatusProbe::Loaded(_)));
        assert!(matches!(cubes[1].status, KitStatusProbe::Loaded(_)));
        assert!(matches!(
            step.phase,
            Phase::CubePicker {
                selected: Some(1),
                ..
            }
        ));
    }

    /// Three Cubes, the middle one failed; retrying it calls the mock
    /// client for Cube 2 only and leaves the other rows and the
    /// selection alone.
    #[tokio::test]
    async fn retrying_the_failed_row_probes_only_that_cube() {
        let calls = std::cell::RefCell::new(Vec::new());
        let cubes = probe_cubes(three_cubes(), |id| {
            calls.borrow_mut().push(id);
            async move {
                if id == 2 {
                    Err(http_503())
                } else {
                    Ok(kit_ok())
                }
            }
        })
        .await
        .expect("picker");
        assert_eq!(*calls.borrow(), vec![1, 2, 3]);
        calls.borrow_mut().clear();

        let mut step = picker_step(cubes, Some(1));
        let _ = step.retry_cube_status(2);
        let res = retry_cube_probe(2, |id| {
            calls.borrow_mut().push(id);
            async { Ok(kit_ok()) }
        })
        .await;
        step.cube_status_retried(step.picker_load, 2, res);

        assert_eq!(*calls.borrow(), vec![2]);
        let cubes = picker_cubes(&step);
        assert_eq!(
            cubes.iter().map(|c| c.id).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert!(cubes
            .iter()
            .all(|c| matches!(c.status, KitStatusProbe::Loaded(_))));
        assert!(matches!(
            step.phase,
            Phase::CubePicker {
                selected: Some(1),
                ..
            }
        ));
    }

    #[test]
    fn retry_failing_again_shows_the_new_error() {
        let mut failed = candidate("Family", true);
        failed.id = 2;
        failed.status = KitStatusProbe::Failed {
            error: "HTTP 503".into(),
        };
        let mut step = picker_step(vec![candidate("Daily", true), failed], None);
        let _ = step.retry_cube_status(2);
        step.cube_status_retried(step.picker_load, 2, Err("HTTP 500".into()));
        assert!(matches!(
            &picker_cubes(&step)[1].status,
            KitStatusProbe::Failed { error } if error == "HTTP 500"
        ));
    }

    #[test]
    fn retry_result_without_a_pending_retry_is_dropped() {
        let mut step = picker_step(vec![candidate("Daily", true)], None);
        step.cube_status_retried(step.picker_load, 1, Err("late".into()));
        assert!(matches!(
            picker_cubes(&step)[0].status,
            KitStatusProbe::Loaded(_)
        ));
        step.phase = Phase::Email;
        step.cube_status_retried(step.picker_load, 1, Ok(kit_ok()));
        assert!(matches!(step.phase, Phase::Email));
    }

    #[test]
    fn retry_result_after_leaving_picker_is_dropped() {
        let mut failed = candidate("Family", true);
        failed.status = KitStatusProbe::Failed {
            error: "HTTP 503".into(),
        };
        let mut step = picker_step(vec![failed], None);
        let load = step.picker_load;
        assert!(iced_runtime::task::into_stream(step.retry_cube_status(1)).is_some());
        step.set_phase(Phase::Email);
        step.cube_status_retried(load, 1, Ok(kit_ok()));
        assert!(matches!(step.phase, Phase::Email));
    }

    /// The user leaves the picker with a retry in flight, signs in again
    /// and retries the same Cube on the fresh list. The first reply must
    /// not land on the new row; only the new retry's reply does.
    #[test]
    fn retry_result_from_an_earlier_list_is_dropped_after_reload() {
        let mut hws = HardwareWallets::new(
            crate::dir::CoincubeDirectory::new("/synthetic/recovery-reload".into()),
            Network::Bitcoin,
        );
        let failed = |error: &str| {
            let mut c = candidate("Family", true);
            c.id = 2;
            c.status = KitStatusProbe::Failed {
                error: error.into(),
            };
            c
        };
        let mut step = picker_step(vec![candidate("Daily", true), failed("HTTP 503")], None);
        let first_load = step.picker_load;
        let _ = step.retry_cube_status(2);

        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::RetryFromStart),
        );
        step.phase = Phase::LoadingCubes;
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::CubesLoaded(Ok((
                vec![candidate("Daily", true), failed("HTTP 502")],
                "session@example.com".into(),
                Some(7),
            )))),
        );
        assert_ne!(step.picker_load, first_load);
        let _ = step.retry_cube_status(2);

        // The old reply (from the old client and list) arrives first.
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::CubeStatusRetried {
                load: first_load,
                cube_id: 2,
                result: Ok(kit_ok()),
            }),
        );
        assert!(matches!(
            &picker_cubes(&step)[1].status,
            KitStatusProbe::Retrying { last_error } if last_error == "HTTP 502"
        ));

        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::CubeStatusRetried {
                load: step.picker_load,
                cube_id: 2,
                result: Err("HTTP 500".into()),
            }),
        );
        assert!(matches!(
            &picker_cubes(&step)[1].status,
            KitStatusProbe::Failed { error } if error == "HTTP 500"
        ));
    }

    /// Add-wallet flow: a row fails, the user presses Retry, then
    /// Previous before the reply arrives (the reply goes to the other
    /// step and is dropped), then Next. The installer calls
    /// `load_context` and `load` on re-entry; the row must be retryable
    /// again, the abandoned retry's late reply must be dropped, and the
    /// new retry's reply must land.
    #[test]
    fn retry_abandoned_by_leaving_the_step_is_retryable_on_return() {
        let mut hws = HardwareWallets::new(
            crate::dir::CoincubeDirectory::new("/synthetic/recovery-leave".into()),
            Network::Bitcoin,
        );
        let mut failed = candidate("Family", true);
        failed.id = 2;
        failed.status = KitStatusProbe::Failed {
            error: "HTTP 503".into(),
        };
        let mut step =
            RecoveryKitRestoreStep::new(RestoreScope::DescriptorOnly, "mainnet".into(), None);
        step.phase = Phase::CubePicker {
            cubes: vec![candidate("Daily", true), failed],
            selected: Some(1),
        };
        let abandoned_load = step.picker_load;
        assert!(iced_runtime::task::into_stream(step.retry_cube_status(2)).is_some());
        assert!(matches!(
            picker_cubes(&step)[1].status,
            KitStatusProbe::Retrying { .. }
        ));

        // Previous, then Next: the installer re-enters the step.
        let ctx = Context::new(
            Network::Bitcoin,
            crate::dir::CoincubeDirectory::new("/synthetic/recovery-leave".into()),
            None,
            None,
        );
        step.load_context(&ctx);
        assert!(iced_runtime::task::into_stream(step.load()).is_none());
        assert!(matches!(
            &picker_cubes(&step)[1].status,
            KitStatusProbe::Failed { error } if error == "HTTP 503"
        ));
        assert!(matches!(
            step.phase,
            Phase::CubePicker {
                selected: Some(1),
                ..
            }
        ));

        // Retry is live again.
        assert!(iced_runtime::task::into_stream(step.retry_cube_status(2)).is_some());

        // The abandoned retry's reply turns up late: dropped.
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::CubeStatusRetried {
                load: abandoned_load,
                cube_id: 2,
                result: Ok(kit_ok()),
            }),
        );
        assert!(matches!(
            picker_cubes(&step)[1].status,
            KitStatusProbe::Retrying { .. }
        ));

        // The new retry's reply lands.
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::CubeStatusRetried {
                load: step.picker_load,
                cube_id: 2,
                result: Err("HTTP 500".into()),
            }),
        );
        assert!(matches!(
            &picker_cubes(&step)[1].status,
            KitStatusProbe::Failed { error } if error == "HTTP 500"
        ));
    }

    /// Re-entering the step without a retry in flight changes nothing.
    #[test]
    fn reentering_the_step_leaves_settled_rows_and_load_alone() {
        let mut failed = candidate("Family", true);
        failed.id = 2;
        failed.status = KitStatusProbe::Failed {
            error: "HTTP 503".into(),
        };
        let mut step = picker_step(vec![candidate("Daily", true), failed], Some(1));
        let load = step.picker_load;
        let ctx = Context::new(
            Network::Bitcoin,
            crate::dir::CoincubeDirectory::new("/synthetic/recovery-reenter".into()),
            None,
            None,
        );
        step.load_context(&ctx);
        assert_eq!(step.picker_load, load);
        assert!(matches!(
            &picker_cubes(&step)[1].status,
            KitStatusProbe::Failed { error } if error == "HTTP 503"
        ));
        assert!(matches!(
            picker_cubes(&step)[0].status,
            KitStatusProbe::Loaded(_)
        ));
    }

    /// A stale `SelectCube` for a failed or retrying row (keyboard, or a
    /// view built before the row failed) never selects it, and `Next`
    /// cannot confirm a selection that points at one.
    #[test]
    fn failed_or_retrying_row_cannot_be_selected_or_confirmed() {
        let mut failed = candidate("Family", true);
        failed.id = 2;
        failed.status = KitStatusProbe::Failed {
            error: "HTTP 503".into(),
        };
        let mut step = picker_step(vec![candidate("Daily", true), failed], Some(1));
        let _ = step.select_cube(2);
        assert!(matches!(
            step.phase,
            Phase::CubePicker {
                selected: Some(1),
                ..
            }
        ));
        let _ = step.retry_cube_status(2);
        let _ = step.select_cube(2);
        assert!(matches!(
            step.phase,
            Phase::CubePicker {
                selected: Some(1),
                ..
            }
        ));

        // Even a selection forced onto the failed row cannot advance.
        if let Phase::CubePicker { selected, .. } = &mut step.phase {
            *selected = Some(2);
        }
        let _ = step.confirm_cube();
        assert!(matches!(step.phase, Phase::CubePicker { .. }));
    }

    #[test]
    fn rate_limit_keeps_the_retry_delay_in_the_window_language() {
        use coincube_ui::locale::{notice, render_in, Language};
        let detail = retry_probe(Err(CoincubeError::RateLimited {
            retry_after: std::time::Duration::from_secs(75),
        }))
        .unwrap_err();
        assert_eq!(detail, "Wait 75 seconds before trying again.");
        assert_eq!(
            render_in(Language::Spanish, || notice(detail)),
            "Espera 75 segundos antes de volver a intentarlo."
        );
    }

    #[test]
    fn retry_not_found_maps_to_no_kit() {
        let res = retry_probe(Err(CoincubeError::NotFound)).expect("loaded");
        assert!(!res.has_recovery_kit);
        assert_eq!(
            retry_probe(Err(http_503())).err(),
            Some("HTTP 503".to_string())
        );
    }

    // --- Mock HTTP client: the real `CoincubeClient` and Iced tasks
    // against an `httpmock` server. These bind a loopback listener. ---

    /// Run a task to completion and collect the messages it emits.
    async fn run_task(task: Task<Message>) -> Vec<Message> {
        use iced::futures::StreamExt;
        let mut out = Vec::new();
        if let Some(mut stream) = iced_runtime::task::into_stream(task) {
            while let Some(action) = stream.next().await {
                if let iced_runtime::Action::Output(message) = action {
                    out.push(message);
                }
            }
        }
        out
    }

    fn apply_messages(step: &mut RecoveryKitRestoreStep, messages: Vec<Message>) {
        let mut hws = HardwareWallets::new(
            crate::dir::CoincubeDirectory::new("/synthetic/recovery-probe".into()),
            Network::Bitcoin,
        );
        for message in messages {
            let _ = step.update(&mut hws, message);
        }
    }

    async fn apply_task(step: &mut RecoveryKitRestoreStep, task: Task<Message>) {
        let messages = run_task(task).await;
        apply_messages(step, messages);
    }

    fn three_cubes_body() -> serde_json::Value {
        serde_json::json!({
            "success": true,
            "data": [
                {"id": 1, "uuid": "uuid-1", "name": "Daily", "network": "mainnet", "status": "active"},
                {"id": 2, "uuid": "uuid-2", "name": "Family", "network": "mainnet", "status": "active"},
                {"id": 3, "uuid": "uuid-3", "name": "Travel", "network": "mainnet", "status": "active"},
            ],
        })
    }

    fn kit_status_body() -> serde_json::Value {
        serde_json::json!({
            "success": true,
            "data": {
                "hasRecoveryKit": true,
                "hasEncryptedSeed": true,
                "hasEncryptedWalletDescriptor": true,
                "encryptionScheme": "aes-256-gcm",
            },
        })
    }

    fn status_path(id: u64) -> String {
        format!("/api/v1/connect/cubes/{}/recovery-kit/status", id)
    }

    /// A picker step pointed at `server`, with the email already known
    /// so the list task does not ask `/api/v1/user`.
    fn mock_step(server: &httpmock::MockServer) -> RecoveryKitRestoreStep {
        let mut step = picker_step(Vec::new(), None);
        step.client = CoincubeClient::for_test(server.base_url());
        step.email.value = "session@example.com".into();
        step.phase = Phase::LoadingCubes;
        step
    }

    /// Acceptance: three Cubes, the middle one's status call fails. The
    /// picker lists all three, the middle row is its own failure, and its
    /// Retry calls Connect for that Cube only, keeping the selection.
    #[tokio::test]
    async fn mock_client_middle_failure_keeps_picker_and_retries_only_failed_cube() {
        use httpmock::{Method, MockServer};

        let server = MockServer::start();
        let list = server.mock(|when, then| {
            when.method(Method::GET).path("/api/v1/connect/cubes");
            then.status(200).json_body(three_cubes_body());
        });
        let first = server.mock(|when, then| {
            when.method(Method::GET).path(status_path(1));
            then.status(200).json_body(kit_status_body());
        });
        let mut middle = server.mock(|when, then| {
            when.method(Method::GET).path(status_path(2));
            then.status(503);
        });
        let last = server.mock(|when, then| {
            when.method(Method::GET).path(status_path(3));
            then.status(200).json_body(kit_status_body());
        });
        let mut step = mock_step(&server);
        let task = step.list_cubes_task();
        apply_task(&mut step, task).await;
        assert_eq!(
            picker_cubes(&step).iter().map(|c| c.id).collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert!(
            matches!(&picker_cubes(&step)[1].status, KitStatusProbe::Failed { error } if error == "HTTP 503"),
            "{:?}",
            picker_cubes(&step)[1].status
        );
        assert!(has_required_half(
            RestoreScope::Full,
            &picker_cubes(&step)[0]
        ));
        assert!(!has_required_half(
            RestoreScope::Full,
            &picker_cubes(&step)[1]
        ));
        assert!(has_required_half(
            RestoreScope::Full,
            &picker_cubes(&step)[2]
        ));
        let _ = step.select_cube(1);
        middle.assert_hits(1);
        middle.delete();
        let retry = server.mock(|when, then| {
            when.method(Method::GET).path(status_path(2));
            then.status(200).json_body(kit_status_body());
        });
        let task = step.retry_cube_status(2);
        assert!(iced_runtime::task::into_stream(step.retry_cube_status(2)).is_none());
        apply_task(&mut step, task).await;
        assert!(matches!(
            step.phase,
            Phase::CubePicker {
                selected: Some(1),
                ..
            }
        ));
        assert!(picker_cubes(&step)
            .iter()
            .all(|c| has_required_half(RestoreScope::Full, c)));
        list.assert_hits(1);
        first.assert_hits(1);
        last.assert_hits(1);
        retry.assert_hits(1);
    }

    /// Acceptance: every status call fails, so the picker shows the
    /// error phase with the Cube count and the first error, in the
    /// window's language; Retry from there returns to sign-in.
    #[tokio::test]
    async fn mock_client_all_three_fail_enters_error_phase() {
        use coincube_ui::locale::{render_in, Language};
        use httpmock::{Method, MockServer};

        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(Method::GET).path("/api/v1/connect/cubes");
            then.status(200).json_body(three_cubes_body());
        });
        let failures: Vec<_> = (1..=3)
            .map(|id| {
                server.mock(|when, then| {
                    when.method(Method::GET).path(status_path(id));
                    then.status(if id == 1 { 503 } else { 500 });
                })
            })
            .collect();

        for language in [Language::English, Language::Spanish] {
            let mut step = mock_step(&server);
            let messages = run_task(step.list_cubes_task()).await;
            render_in(language, || apply_messages(&mut step, messages));
            let Phase::Error { message } = &step.phase else {
                panic!("expected error, got {:?}", step.phase);
            };
            let expected = match language {
                Language::English => "Couldn't load Recovery Kit status for any of your 3 Cubes: HTTP 503",
                Language::Spanish => "No se pudo cargar el estado del Kit de recuperación de ninguno de tus 3 Cubes: HTTP 503",
            };
            assert_eq!(message, expected);
            apply_messages(
                &mut step,
                vec![Message::RecoveryKitRestore(
                    RecoveryKitRestoreMsg::RetryFromStart,
                )],
            );
            assert!(matches!(step.phase, Phase::Email));
        }
        for failure in failures {
            failure.assert_hits(2);
        }
    }

    /// Ported from the closed PR #165: the retry task talks to Connect
    /// for the failed Cube only.
    #[tokio::test]
    async fn retry_calls_only_the_failed_cube_with_mock_client() {
        use httpmock::{Method, MockServer};

        let server = MockServer::start();
        let first_cube = server.mock(|when, then| {
            when.method(Method::GET).path(status_path(1));
            then.status(500);
        });
        let third_cube = server.mock(|when, then| {
            when.method(Method::GET).path(status_path(3));
            then.status(500);
        });
        let retried_cube = server.mock(|when, then| {
            when.method(Method::GET).path(status_path(2));
            then.status(200).json_body(kit_status_body());
        });
        let cubes = probe_cubes(three_cubes(), |id| async move {
            if id == 2 {
                Err(http_503())
            } else {
                Ok(kit_ok())
            }
        })
        .await
        .unwrap();
        let mut step = picker_step(cubes, Some(1));
        step.client = CoincubeClient::for_test(server.base_url());
        let task = step.retry_cube_status(2);
        apply_task(&mut step, task).await;
        retried_cube.assert_hits(1);
        first_cube.assert_hits(0);
        third_cube.assert_hits(0);
        assert!(
            picker_cubes(&step)[1]
                .status
                .loaded()
                .unwrap()
                .has_encrypted_seed
        );
        assert!(matches!(
            step.phase,
            Phase::CubePicker {
                selected: Some(1),
                ..
            }
        ));
    }

    /// A 401 or 403 on one Cube is that row's failure, not a failure of
    /// the whole list, and not "no kit".
    #[tokio::test]
    async fn mock_client_401_or_403_on_one_cube_fails_only_that_row() {
        use httpmock::{Method, MockServer};

        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(Method::GET).path("/api/v1/connect/cubes");
            then.status(200).json_body(three_cubes_body());
        });
        server.mock(|when, then| {
            when.method(Method::GET).path(status_path(1));
            then.status(401);
        });
        server.mock(|when, then| {
            when.method(Method::GET).path(status_path(2));
            then.status(200).json_body(kit_status_body());
        });
        server.mock(|when, then| {
            when.method(Method::GET).path(status_path(3));
            then.status(403).json_body(serde_json::json!({
                "success": false,
                "error": {"code": "FORBIDDEN", "message": "You don't have access to this Cube"},
            }));
        });
        let mut step = mock_step(&server);
        let task = step.list_cubes_task();
        apply_task(&mut step, task).await;
        let cubes = picker_cubes(&step);
        assert_eq!(cubes.iter().map(|c| c.id).collect::<Vec<_>>(), [1, 2, 3]);
        assert!(
            matches!(&cubes[0].status, KitStatusProbe::Failed { error } if error == "HTTP 401"),
            "{:?}",
            cubes[0].status
        );
        assert!(has_required_half(RestoreScope::Full, &cubes[1]));
        assert!(
            matches!(&cubes[2].status, KitStatusProbe::Failed { error } if error == "HTTP 403"),
            "{:?}",
            cubes[2].status
        );
    }

    /// Even a long structured server message cannot expand the row or leak details.
    #[tokio::test]
    async fn mock_client_row_error_never_shows_raw_body_or_url() {
        use httpmock::{Method, MockServer};

        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(Method::GET).path("/api/v1/connect/cubes");
            then.status(200).json_body(three_cubes_body());
        });
        server.mock(|when, then| {
            when.method(Method::GET).path(status_path(1));
            then.status(200).json_body(kit_status_body());
        });
        server.mock(|when, then| {
            when.method(Method::GET).path(status_path(2));
            then.status(502).body(
                "upstream http://user:hunter2@10.0.0.5/status Authorization: Bearer eyJsecret",
            );
        });
        server.mock(|when, then| {
            when.method(Method::GET).path(status_path(3));
            then.status(500).json_body(serde_json::json!({
                "success": false,
                "error": {"code": "INTERNAL", "message": "Recovery Kit service unavailable\n".repeat(200)},
            }));
        });
        let mut step = mock_step(&server);
        let task = step.list_cubes_task();
        apply_task(&mut step, task).await;
        let cubes = picker_cubes(&step);
        let errors: Vec<&str> = cubes
            .iter()
            .filter_map(|c| match &c.status {
                KitStatusProbe::Failed { error } => Some(error.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(errors, ["HTTP 502", "HTTP 500"]);
        for error in errors {
            for leaked in ["hunter2", "Bearer", "eyJ", "http://", "recovery-kit/status"] {
                assert!(!error.contains(leaked), "{} leaked into {}", leaked, error);
            }
        }
    }

    /// Fine-grained variant of `candidate` that lets tests control
    /// each half independently — needed to exercise the scope-aware
    /// gating where `has_recovery_kit` is true but only one half is
    /// present.
    fn candidate_halves(name: &str, has_seed: bool, has_descriptor: bool) -> RestoreCubeCandidate {
        RestoreCubeCandidate {
            id: 1,
            uuid: "uuid".to_string(),
            name: name.to_string(),
            network: "mainnet".to_string(),
            status: KitStatusProbe::Loaded(RecoveryKitStatus {
                min_envelope_version: None,
                has_recovery_kit: has_seed || has_descriptor,
                has_encrypted_seed: has_seed,
                has_encrypted_wallet_descriptor: has_descriptor,
                encryption_scheme: "aes-256-gcm".to_string(),
                created_at: None,
                updated_at: None,
                owner_self: None,
            }),
        }
    }

    #[tokio::test]
    async fn inherited_connect_session_resolves_account_email() {
        use httpmock::{Method, MockServer};

        let server = MockServer::start();
        let user = server.mock(|when, then| {
            when.method(Method::GET).path("/api/v1/user");
            then.status(200)
                .header("content-type", "application/json")
                .body(r#"{"id":7,"email":"session@example.com","emailVerified":true}"#);
        });
        let mut client = CoincubeClient::for_test(server.base_url());
        client.set_token("synthetic-token");

        assert_eq!(
            account_email_for_picker(&client, String::new()).await,
            Ok(("session@example.com".to_string(), Some(7)))
        );
        user.assert_hits(1);
    }

    #[tokio::test]
    async fn entered_email_does_not_request_account_again() {
        use httpmock::{Method, MockServer};

        let server = MockServer::start();
        let user = server.mock(|when, then| {
            when.method(Method::GET).path("/api/v1/user");
            then.status(500);
        });
        let client = CoincubeClient::for_test(server.base_url());

        assert_eq!(
            account_email_for_picker(&client, "entered@example.com".into()).await,
            Ok(("entered@example.com".to_string(), None))
        );
        user.assert_hits(0);
    }

    #[tokio::test]
    async fn inherited_session_with_invalid_account_email_stops_before_picker() {
        use httpmock::{Method, MockServer};

        let server = MockServer::start();
        let user = server.mock(|when, then| {
            when.method(Method::GET).path("/api/v1/user");
            then.status(200)
                .header("content-type", "application/json")
                .body(r#"{"id":7,"email":" ","emailVerified":true}"#);
        });
        let client = CoincubeClient::for_test(server.base_url());

        assert!(account_email_for_picker(&client, String::new())
            .await
            .is_err());
        user.assert_hits(1);
    }

    #[test]
    fn loaded_cubes_bind_resolved_account_to_picker() {
        let mut step = RecoveryKitRestoreStep::new(RestoreScope::Full, "mainnet".into(), None);
        step.phase = Phase::LoadingCubes;
        let mut hws = HardwareWallets::new(
            crate::dir::CoincubeDirectory::new("/synthetic/recovery-account".into()),
            Network::Bitcoin,
        );

        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::CubesLoaded(Ok((
                vec![candidate("My Cube", true)],
                "session@example.com".into(),
                Some(7),
            )))),
        );
        assert_eq!(step.email.value, "session@example.com");
        assert_eq!(step.account_id, Some(7));
        assert!(matches!(
            step.phase,
            Phase::CubePicker {
                selected: Some(1),
                ..
            }
        ));
    }

    /// Import or restore's stepper keeps an error on the stage that raised
    /// it: a failed Cube list is not a Password error.
    #[test]
    fn an_error_keeps_the_stage_that_raised_it() {
        use crate::installer::RestoreStage;
        let mut step = RecoveryKitRestoreStep::new(RestoreScope::Full, "mainnet".into(), None);
        assert_eq!(step.restore_stage(), Some(RestoreStage::SignIn));
        step.phase = Phase::LoadingCubes;
        let mut hws = HardwareWallets::new(
            crate::dir::CoincubeDirectory::new("/synthetic/recovery-stage".into()),
            Network::Bitcoin,
        );
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::CubesLoaded(Err(
                CubeLoadError::Request("synthetic outage".into()),
            ))),
        );
        assert!(matches!(step.phase, Phase::Error { .. }));
        assert_eq!(step.restore_stage(), Some(RestoreStage::Cube));
        // A lone Cube whose kit lacks the seed also fails at Cube.
        step.phase = Phase::LoadingCubes;
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::CubesLoaded(Ok((
                vec![candidate("No seed", false)],
                "session@example.com".into(),
                Some(7),
            )))),
        );
        assert!(matches!(step.phase, Phase::Error { .. }));
        assert_eq!(step.restore_stage(), Some(RestoreStage::Cube));
    }

    // --- `cube_passes_filter`: the network × preselect matrix that
    // `list_cubes_task` uses to narrow the server cube list. ---

    #[test]
    fn filter_keeps_matching_cube_on_network_when_preselected() {
        // Preselected uuid on the requested network → kept.
        assert!(cube_passes_filter(
            "mainnet",
            "cube-a",
            "mainnet",
            Some("cube-a")
        ));
    }

    #[test]
    fn filter_drops_mismatched_uuid_when_preselected() {
        // Right network, wrong uuid → excluded so only the clicked cube
        // survives to the picker.
        assert!(!cube_passes_filter(
            "mainnet",
            "cube-b",
            "mainnet",
            Some("cube-a")
        ));
    }

    #[test]
    fn filter_drops_preselected_uuid_on_wrong_network() {
        // Matching uuid but a different network → still excluded; we
        // never restore into a network we're not installing for.
        assert!(!cube_passes_filter(
            "testnet",
            "cube-a",
            "mainnet",
            Some("cube-a")
        ));
    }

    #[test]
    fn filter_without_preselect_keeps_all_on_network() {
        // No preselection (W14/W15, or a home launch without a uuid):
        // network is the only gate.
        assert!(cube_passes_filter("mainnet", "cube-a", "mainnet", None));
        assert!(cube_passes_filter("mainnet", "cube-b", "mainnet", None));
    }

    #[test]
    fn filter_without_preselect_drops_off_network() {
        assert!(!cube_passes_filter("testnet", "cube-a", "mainnet", None));
    }

    #[test]
    fn home_preselection_still_waits_for_picker_confirmation() {
        let mut other = candidate("Other", true);
        other.uuid = "other-uuid".into();
        let survivors: Vec<RestoreCubeCandidate> = vec![candidate("Preselected", true), other]
            .into_iter()
            .filter(|c| cube_passes_filter(&c.network, &c.uuid, "mainnet", Some("uuid")))
            .collect();
        assert_eq!(survivors.len(), 1);
        let phase = phase_after_cubes_loaded(RestoreScope::Full, survivors);
        assert!(
            matches!(phase, Phase::CubePicker { cubes, selected: Some(1) } if cubes.len() == 1 && cubes[0].name == "Preselected")
        );
    }

    // Regression tests for the single-cube-skips-kit-check bug. Before
    // this fix, a single cube without a kit would land the user on
    // the password screen, which would then 404 at decrypt time —
    // a worse UX than a direct "no kit yet" message up front.

    #[test]
    fn single_cube_with_kit_waits_for_picker_confirmation() {
        let phase = phase_after_cubes_loaded(RestoreScope::Full, vec![candidate("My Cube", true)]);
        match phase {
            Phase::CubePicker { cubes, selected } => {
                assert_eq!(cubes[0].name, "My Cube");
                assert_eq!(selected, Some(cubes[0].id));
            }
            other => panic!("expected CubePicker, got {:?}", other),
        }
    }

    #[test]
    fn single_cube_without_kit_surfaces_error_not_password_screen() {
        let phase = phase_after_cubes_loaded(RestoreScope::Full, vec![candidate("My Cube", false)]);
        match phase {
            Phase::Error { message } => {
                assert!(
                    message.contains("My Cube"),
                    "error message should name the cube, got: {}",
                    message
                );
                assert!(
                    message.contains("doesn't have"),
                    "error message should explain the cause, got: {}",
                    message
                );
            }
            other => panic!("expected Error, got {:?}", other),
        }
    }

    // Regression tests for the scope-aware half-gating: a kit that
    // exists but lacks the required half must NOT advance to the
    // password screen. Without this gate, a Full-scope restore
    // against a descriptor-only kit (or DescriptorOnly against a
    // seed-only kit) would silently decrypt, land on `Ready`, and
    // only then hit the post-decrypt `missing_half` error — making
    // the user re-enter their password for nothing.

    #[test]
    fn full_scope_on_descriptor_only_kit_routes_to_error() {
        // Kit has descriptor but not seed; Full restore needs seed.
        let phase = phase_after_cubes_loaded(
            RestoreScope::Full,
            vec![candidate_halves("Passkey Cube", false, true)],
        );
        match phase {
            Phase::Error { message } => {
                assert!(message.contains("Passkey Cube"));
                assert!(
                    message.contains("Master Seed"),
                    "error should name the missing half (seed): {}",
                    message
                );
            }
            other => panic!("expected Error, got {:?}", other),
        }
    }

    #[test]
    fn descriptor_only_scope_on_seed_only_kit_routes_to_error() {
        // Kit has seed but no descriptor; DescriptorOnly needs descriptor.
        let phase = phase_after_cubes_loaded(
            RestoreScope::DescriptorOnly,
            vec![candidate_halves("No-Vault Cube", true, false)],
        );
        match phase {
            Phase::Error { message } => {
                assert!(message.contains("No-Vault Cube"));
                assert!(
                    message.contains("Wallet Descriptor"),
                    "error should name the missing half (descriptor): {}",
                    message
                );
            }
            other => panic!("expected Error, got {:?}", other),
        }
    }

    #[test]
    fn has_required_half_matches_scope() {
        let seed_only = candidate_halves("s", true, false);
        let desc_only = candidate_halves("d", false, true);
        let both = candidate_halves("b", true, true);
        let none = candidate_halves("n", false, false);

        assert!(has_required_half(RestoreScope::Full, &seed_only));
        assert!(!has_required_half(RestoreScope::Full, &desc_only));
        assert!(has_required_half(RestoreScope::Full, &both));
        assert!(!has_required_half(RestoreScope::Full, &none));

        assert!(!has_required_half(RestoreScope::DescriptorOnly, &seed_only));
        assert!(has_required_half(RestoreScope::DescriptorOnly, &desc_only));
        assert!(has_required_half(RestoreScope::DescriptorOnly, &both));
        assert!(!has_required_half(RestoreScope::DescriptorOnly, &none));
    }

    // Regression tests for the decrypt-error branching: the
    // handler must route `BadPasswordOrCorrupt` back to the
    // password screen (retryable) but every other variant to
    // `Phase::Error` (terminal for this attempt). Before this
    // fix the handler stringified all errors and treated them
    // uniformly as "keep the user on PasswordEntry", which made
    // rate limits / NotFound / BlobParse read as wrong-password
    // errors that retyping couldn't fix.

    #[test]
    fn bad_password_is_retryable_on_password_screen() {
        assert!(is_retryable_on_password_screen(
            &RestoreError::BadPasswordOrCorrupt
        ));
    }

    #[test]
    fn rate_limited_is_not_retryable_on_password_screen() {
        assert!(!is_retryable_on_password_screen(
            &RestoreError::RateLimited {
                retry_after: std::time::Duration::from_secs(30)
            }
        ));
    }

    #[test]
    fn not_found_is_not_retryable_on_password_screen() {
        assert!(!is_retryable_on_password_screen(&RestoreError::NotFound));
    }

    #[test]
    fn api_error_is_not_retryable_on_password_screen() {
        assert!(!is_retryable_on_password_screen(&RestoreError::Api(
            "5xx".to_string()
        )));
    }

    #[test]
    fn blob_parse_is_not_retryable_on_password_screen() {
        assert!(!is_retryable_on_password_screen(&RestoreError::BlobParse(
            "future version".to_string()
        )));
    }

    #[test]
    fn half_missing_is_not_retryable_on_password_screen() {
        // HalfMissing gets its own dedicated pre-check elsewhere
        // (the `missing_half` guard) so it shouldn't normally reach
        // this branch; pinning the non-retryable classification
        // here guards against a future refactor that collapses the
        // two sites.
        assert!(!is_retryable_on_password_screen(&RestoreError::HalfMissing));
    }

    // Regression tests for the cube-identity cross-check performed
    // after decrypt. The blob plaintext carries `cube.uuid` +
    // `cube.network`; if those disagree with the cube the user
    // picked, we refuse to restore — this catches backend
    // misrouting and any future class of "wrong kit served for
    // this cube id" bugs before on-disk state gets corrupted.

    fn seed_blob_for(uuid: &str, network: &str) -> crate::services::recovery::SeedBlob {
        use crate::services::recovery::{
            plaintext::BLOB_VERSION, SeedBlob, SeedBlobCube, SeedBlobMnemonic,
        };
        SeedBlob {
            version: BLOB_VERSION,
            cube: SeedBlobCube {
                uuid: uuid.to_string(),
                name: "name".to_string(),
                network: network.to_string(),
                created_at: "2026-04-23T00:00:00Z".to_string(),
                lightning_address: None,
            },
            mnemonic: SeedBlobMnemonic {
                phrase: "word ".repeat(12).trim().to_string(),
                language: "en".to_string(),
            },
        }
    }

    fn descriptor_blob_for(uuid: &str, network: &str) -> crate::services::recovery::DescriptorBlob {
        use crate::services::recovery::{
            plaintext::BLOB_VERSION, DescriptorBlob, DescriptorBlobCube, DescriptorBlobVault,
        };
        DescriptorBlob {
            version: BLOB_VERSION,
            cube: DescriptorBlobCube {
                uuid: uuid.to_string(),
                network: network.to_string(),
            },
            vault: DescriptorBlobVault {
                name: "v".into(),
                descriptor: "d".into(),
                change_descriptor: None,
                signers: vec![],
                birthday: None,
            },
        }
    }

    #[test]
    fn validate_passes_when_both_blobs_match_selected() {
        let sel = candidate("My Cube", true);
        let s = seed_blob_for(&sel.uuid, &sel.network);
        let d = descriptor_blob_for(&sel.uuid, &sel.network);
        assert!(validate_blobs_match_selected(Some(&s), Some(&d), &sel).is_ok());
    }

    #[test]
    fn validate_passes_when_only_one_blob_present_and_matches() {
        let sel = candidate("My Cube", true);
        let d = descriptor_blob_for(&sel.uuid, &sel.network);
        assert!(validate_blobs_match_selected(None, Some(&d), &sel).is_ok());
    }

    #[test]
    fn validate_rejects_seed_blob_with_wrong_uuid() {
        let sel = candidate("My Cube", true);
        let s = seed_blob_for("some-other-uuid", &sel.network);
        let err = validate_blobs_match_selected(Some(&s), None, &sel)
            .expect_err("expected mismatch error");
        assert!(err.contains("different Cube"), "got: {}", err);
    }

    #[test]
    fn validate_rejects_descriptor_blob_with_wrong_network() {
        let sel = candidate("My Cube", true);
        // selected is "mainnet"; blob is on testnet — legitimate
        // cross-cube mixup we must refuse (e.g. the cube-picker
        // filter failed upstream, or backend misrouted).
        let d = descriptor_blob_for(&sel.uuid, "testnet");
        assert!(validate_blobs_match_selected(None, Some(&d), &sel).is_err());
    }

    #[test]
    fn validate_rejects_when_either_blob_mismatches() {
        let sel = candidate("My Cube", true);
        // Seed matches but descriptor doesn't — still a reject.
        let s = seed_blob_for(&sel.uuid, &sel.network);
        let d = descriptor_blob_for("different-uuid", &sel.network);
        assert!(validate_blobs_match_selected(Some(&s), Some(&d), &sel).is_err());
    }

    #[test]
    fn validate_passes_when_both_blobs_absent() {
        // Trivial case — no blobs to mismatch against.
        let sel = candidate("My Cube", true);
        assert!(validate_blobs_match_selected(None, None, &sel).is_ok());
    }

    #[test]
    fn multiple_cubes_route_to_picker_regardless_of_kit_status() {
        // The picker view itself disables no-kit rows; we hand the
        // whole list through so the user can see context (e.g.
        // "that one's the one without a kit").
        let phase = phase_after_cubes_loaded(
            RestoreScope::Full,
            vec![candidate("Alice", true), candidate("Bob", false)],
        );
        match phase {
            Phase::CubePicker { cubes, selected } => {
                assert_eq!(cubes.len(), 2);
                assert!(selected.is_none());
            }
            other => panic!("expected CubePicker, got {:?}", other),
        }
    }

    #[test]
    fn picker_requires_available_selection_then_explicit_confirmation() {
        let mut available = candidate("Available", true);
        available.id = 7;
        let mut unavailable = candidate("No Kit", false);
        unavailable.id = 8;
        let mut step = RecoveryKitRestoreStep::new(RestoreScope::Full, "mainnet".into(), None);
        step.phase = Phase::CubePicker {
            cubes: vec![available, unavailable],
            selected: None,
        };
        let mut hws = HardwareWallets::new(
            crate::dir::CoincubeDirectory::new("/synthetic/recovery-picker".into()),
            Network::Bitcoin,
        );

        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::ConfirmCube),
        );
        assert!(matches!(
            &step.phase,
            Phase::CubePicker { selected: None, .. }
        ));
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::SelectCube(8)),
        );
        assert!(matches!(
            &step.phase,
            Phase::CubePicker { selected: None, .. }
        ));
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::SelectCube(7)),
        );
        assert!(matches!(
            &step.phase,
            Phase::CubePicker {
                selected: Some(7),
                ..
            }
        ));
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::ConfirmCube),
        );
        assert!(matches!(&step.phase, Phase::PasswordEntry { selected, .. } if selected.id == 7));
    }

    #[test]
    fn successful_decrypt_waits_on_ready_without_advancing() {
        let selected = candidate("Recovered Cube", true);
        let seed = seed_blob_for(&selected.uuid, &selected.network);
        let mut step = RecoveryKitRestoreStep::new(RestoreScope::Full, "mainnet".into(), None);
        step.phase = Phase::Decrypting {
            selected: selected.clone(),
        };
        let mut hws = HardwareWallets::new(
            crate::dir::CoincubeDirectory::new("/synthetic/recovery-ready".into()),
            Network::Bitcoin,
        );

        let task = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::DecryptResult(Ok(RecoveredKit {
                seed: Some(seed),
                wallet: None,
                #[cfg(all(feature = "integration-tests", target_os = "macos"))]
                qa_connect_kit_sha256: None,
            }))),
        );
        assert!(iced_runtime::task::into_stream(task).is_none());
        assert!(
            matches!(&step.phase, Phase::Ready { selected: ready, .. } if ready.uuid == selected.uuid)
        );
    }

    /// Regression: a full restore of a Cube already on this device (by its
    /// ID, or made from its seed under another ID) put a second Cube from
    /// one seed here. It now stops at "already on this device" with Open it,
    /// once the kit opens and again at Next, and writes nothing to the
    /// context. A kit of another seed restores as before, and a
    /// descriptor-only restore, which goes into a Cube already here, is
    /// never stopped.
    #[tokio::test]
    async fn a_full_restore_of_a_cube_already_here_opens_it_instead() {
        use crate::app::settings;
        use crate::dir::CoincubeDirectory;

        let root =
            std::env::temp_dir().join(format!("kit-restore-exists-{}", uuid::Uuid::new_v4()));
        let datadir = CoincubeDirectory::new(root.clone());
        let network_dir = datadir.network_directory(ChainId::Bitcoin);
        network_dir.init().unwrap();
        let fingerprint =
            Signer::new(MasterSigner::from_str(Network::Bitcoin, VALID_MNEMONIC).unwrap())
                .fingerprint();
        // The same seed, restored earlier under a new ID (a phrase restore).
        let here = settings::CubeSettings::new_with_raw_id(
            "restored-by-phrase".to_string(),
            "Grace 1 cube restored".to_string(),
            ChainId::Bitcoin,
        )
        .with_master_signer(fingerprint);
        settings::update_settings_file(&network_dir, |mut settings| {
            settings.cubes.push(here.clone());
            Some(settings)
        })
        .await
        .unwrap();

        let mut selected = candidate("Grace cube 1", true);
        selected.uuid = "connect-cube".into();
        let mut seed = seed_blob_with(VALID_MNEMONIC);
        seed.cube.uuid = selected.uuid.clone();
        seed.cube.network = selected.network.clone();
        let kit = |seed: &SeedBlob| {
            Ok(RecoveredKit {
                seed: Some(seed.clone()),
                wallet: None,
                #[cfg(all(feature = "integration-tests", target_os = "macos"))]
                qa_connect_kit_sha256: None,
            })
        };
        let is_here = |phase: &Phase| {
            matches!(
                phase,
                Phase::Exists { cube: CubeHere::Listed(cube), .. }
                    if cube.id == "restored-by-phrase" && cube.name == "Grace 1 cube restored"
            )
        };
        let mut ctx = Context::new_for_chain(ChainId::Bitcoin, datadir.clone(), None, None);

        // Once the kit opens.
        let mut step = RecoveryKitRestoreStep::new(RestoreScope::Full, "mainnet".into(), None);
        step.load_context(&ctx);
        step.phase = Phase::Decrypting {
            selected: selected.clone(),
        };
        let _ = step.handle_decrypt_result(kit(&seed));
        assert!(is_here(&step.phase), "{:?}", step.phase);
        assert_eq!(
            step.restore_stage(),
            Some(crate::installer::RestoreStage::Password)
        );

        // At Next, for a Cube that arrived after the kit opened.
        step.phase = Phase::Ready {
            selected: selected.clone(),
            seed: Some(seed.clone()),
            descriptor: None,
        };
        assert!(!step.apply(&mut ctx));
        assert!(is_here(&step.phase), "{:?}", step.phase);
        assert!(ctx.recovered_signer.is_none());
        assert!(ctx.cube_id.is_none() && ctx.cube_name.is_none());

        // The kit's own Cube ID here stops it too, whatever its seed.
        let mut by_id = seed_blob_with(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        );
        by_id.cube.uuid = "restored-by-phrase".into();
        by_id.cube.network = selected.network.clone();
        assert!(matches!(
            step.cube_already_here(&network_dir, ChainId::Bitcoin, Some(&by_id), None),
            Ok(Some(CubeHere::Listed(cube))) if cube.id == "restored-by-phrase"
        ));

        // A kit of another seed and Cube restores as before.
        let mut other = seed_blob_with(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        );
        other.cube.uuid = selected.uuid.clone();
        other.cube.network = selected.network.clone();
        step.phase = Phase::Decrypting {
            selected: selected.clone(),
        };
        let _ = step.handle_decrypt_result(kit(&other));
        assert!(
            matches!(step.phase, Phase::Ready { .. }),
            "{:?}",
            step.phase
        );
        assert!(step.apply(&mut ctx));
        assert_eq!(ctx.cube_id.as_deref(), Some("connect-cube"));

        // A descriptor-only restore goes into a Cube here on purpose.
        let descriptor_only =
            RecoveryKitRestoreStep::new(RestoreScope::DescriptorOnly, "mainnet".into(), None);
        assert!(matches!(
            descriptor_only.cube_already_here(&network_dir, ChainId::Bitcoin, Some(&seed), None),
            Ok(None)
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    /// The Cube here from the kit's seed belongs to another Connect account,
    /// which the Launcher hides from this one: the restore is still refused,
    /// at the kit and at Next, but as hidden, with neither its name nor its
    /// ID. The account's own Cube, or one with no owner, is listed. Until
    /// the account is known, an owned Cube stays hidden.
    #[tokio::test]
    async fn a_cube_here_another_account_owns_stays_hidden() {
        use crate::dir::CoincubeDirectory;

        let root =
            std::env::temp_dir().join(format!("kit-restore-hidden-{}", uuid::Uuid::new_v4()));
        let datadir = CoincubeDirectory::new(root.clone());
        let network_dir = datadir.network_directory(ChainId::Bitcoin);
        network_dir.init().unwrap();
        let fingerprint =
            Signer::new(MasterSigner::from_str(Network::Bitcoin, VALID_MNEMONIC).unwrap())
                .fingerprint();
        let owned_by = |user_id: Option<u32>| {
            let mut cube = settings::CubeSettings::new_with_raw_id(
                "their-cube".to_string(),
                "Their Cube".to_string(),
                ChainId::Bitcoin,
            )
            .with_master_signer(fingerprint);
            cube.connect_owner = user_id.map(|user_id| settings::ConnectOwner {
                user_id,
                email: "owner@example.com".to_string(),
            });
            cube
        };
        let write = |cube: settings::CubeSettings| {
            let network_dir = network_dir.clone();
            async move {
                settings::update_settings_file(&network_dir, |mut file| {
                    file.cubes = vec![cube.clone()];
                    Some(file)
                })
                .await
                .unwrap();
            }
        };

        let mut selected = candidate("My Cube", true);
        selected.uuid = "connect-cube".into();
        let mut seed = seed_blob_with(VALID_MNEMONIC);
        seed.cube.uuid = selected.uuid.clone();
        seed.cube.network = selected.network.clone();
        let mut ctx = Context::new_for_chain(ChainId::Bitcoin, datadir.clone(), None, None);
        let mut step = RecoveryKitRestoreStep::new(RestoreScope::Full, "mainnet".into(), None);
        step.load_context(&ctx);
        let mut hws = HardwareWallets::new(datadir.clone(), Network::Bitcoin);
        // Signed in here as account 7.
        step.phase = Phase::OtpEntry;
        let _ = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::OtpVerified(Ok((
                Zeroizing::new("synthetic-token".to_string()),
                7,
            )))),
        );
        assert_eq!(step.account_id, Some(7));

        write(owned_by(Some(99))).await;
        step.phase = Phase::Decrypting {
            selected: selected.clone(),
        };
        let _ = step.handle_decrypt_result(Ok(RecoveredKit {
            seed: Some(seed.clone()),
            wallet: None,
            #[cfg(all(feature = "integration-tests", target_os = "macos"))]
            qa_connect_kit_sha256: None,
        }));
        assert!(
            matches!(
                step.phase,
                Phase::Exists {
                    cube: CubeHere::Hidden,
                    ..
                }
            ),
            "{:?}",
            step.phase
        );
        step.phase = Phase::Ready {
            selected: selected.clone(),
            seed: Some(seed.clone()),
            descriptor: None,
        };
        assert!(!step.apply(&mut ctx));
        assert!(matches!(
            step.phase,
            Phase::Exists {
                cube: CubeHere::Hidden,
                ..
            }
        ));
        assert!(ctx.recovered_signer.is_none() && ctx.cube_id.is_none());

        let here = |step: &RecoveryKitRestoreStep| {
            step.cube_already_here(&network_dir, ChainId::Bitcoin, Some(&seed), None)
        };
        for owner in [Some(7), None] {
            write(owned_by(owner)).await;
            assert!(
                matches!(here(&step), Ok(Some(CubeHere::Listed(cube))) if cube.id == "their-cube"),
                "owner {:?}",
                owner
            );
        }

        write(owned_by(Some(7))).await;
        step.account_id = None;
        assert!(matches!(here(&step), Ok(Some(CubeHere::Hidden))));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn empty_password_message_does_not_start_decrypt() {
        let mut step = RecoveryKitRestoreStep::new(RestoreScope::Full, "mainnet".into(), None);
        step.phase = Phase::PasswordEntry {
            selected: candidate("Recovered Cube", true),
            attempts: 0,
        };
        let mut hws = HardwareWallets::new(
            crate::dir::CoincubeDirectory::new("/synthetic/recovery-empty-password".into()),
            Network::Bitcoin,
        );

        let task = step.update(
            &mut hws,
            Message::RecoveryKitRestore(RecoveryKitRestoreMsg::SubmitPassword),
        );
        assert!(iced_runtime::task::into_stream(task).is_none());
        assert!(matches!(step.phase, Phase::PasswordEntry { .. }));
        assert!(!step.processing);
    }

    #[test]
    fn zero_cubes_route_to_picker_which_renders_empty_state() {
        // Empty picker is the right surface — the picker view
        // renders "No Cubes found on this Connect account..." which
        // is more actionable than a generic error.
        let phase = phase_after_cubes_loaded(RestoreScope::Full, vec![]);
        match phase {
            Phase::CubePicker { cubes, .. } => assert!(cubes.is_empty()),
            other => panic!("expected CubePicker, got {:?}", other),
        }
    }

    // ── stage_restore: the shared DecryptedKit → installer-context seam ──
    // Reused by both the owner CRK restore (apply, above) and the heir
    // inheritance restore. These pin the scope discipline + error mapping
    // without standing up a full installer Context.

    /// A SeedBlob carrying a specific (valid) BIP39 phrase.
    fn seed_blob_with(phrase: &str) -> SeedBlob {
        use crate::services::recovery::{SeedBlobCube, SeedBlobMnemonic};
        SeedBlob {
            version: crate::services::recovery::plaintext::BLOB_VERSION,
            cube: SeedBlobCube {
                uuid: "uuid".to_string(),
                name: "n".to_string(),
                network: "bitcoin".to_string(),
                created_at: "2026-04-23T00:00:00Z".to_string(),
                lightning_address: None,
            },
            mnemonic: SeedBlobMnemonic {
                phrase: phrase.to_string(),
                language: "en".to_string(),
            },
        }
    }

    const VALID_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn stage_restore_descriptor_only_with_nothing_is_empty() {
        let staged =
            stage_restore(Network::Bitcoin, RestoreScope::DescriptorOnly, None, None).unwrap();
        assert!(staged.descriptor.is_none());
        assert!(staged.signer.is_none());
    }

    #[test]
    fn stage_restore_full_without_seed_errors() {
        // `StagedRestore` holds a `Signer` (no `Debug`), so match instead of
        // `unwrap_err`.
        let Err(err) = stage_restore(Network::Bitcoin, RestoreScope::Full, None, None) else {
            panic!("expected an error");
        };
        assert!(err.contains("Seed blob missing"), "got: {}", err);
    }

    #[test]
    fn stage_restore_unparseable_descriptor_errors() {
        // `descriptor_blob_for` uses the placeholder descriptor "d", which is
        // not a valid CoincubeDescriptor → parse failure.
        let d = descriptor_blob_for("uuid", "bitcoin");
        let Err(err) = stage_restore(
            Network::Bitcoin,
            RestoreScope::DescriptorOnly,
            None,
            Some(&d),
        ) else {
            panic!("expected an error");
        };
        assert!(err.contains("descriptor failed to parse"), "got: {}", err);
    }

    #[test]
    fn stage_restore_full_derives_signer_from_valid_mnemonic() {
        let seed = seed_blob_with(VALID_MNEMONIC);
        let staged =
            stage_restore(Network::Bitcoin, RestoreScope::Full, Some(&seed), None).unwrap();
        assert!(staged.signer.is_some(), "Full scope must derive a signer");
        assert!(staged.descriptor.is_none());
    }

    #[test]
    fn stage_restore_descriptor_only_ignores_present_seed() {
        let seed = seed_blob_with(VALID_MNEMONIC);
        let staged = stage_restore(
            Network::Bitcoin,
            RestoreScope::DescriptorOnly,
            Some(&seed),
            None,
        )
        .unwrap();
        assert!(
            staged.signer.is_none(),
            "DescriptorOnly must ignore the seed half"
        );
    }

    pub(crate) fn imported_blob_for_restore(
        uuid: &str,
    ) -> crate::services::recovery::ImportedDescriptorBlob {
        use coincube_core::{
            miniscript::bitcoin::{
                bip32::{DerivationPath, Xpriv, Xpub},
                secp256k1::Secp256k1,
            },
            wallet_descriptor::ImportedWalletDescriptor,
        };
        use std::str::FromStr;
        let secp = Secp256k1::new();
        let root = Xpriv::new_master(Network::Bitcoin, &[55; 32]).unwrap();
        let path = DerivationPath::from_str("m/84'/0'/0'").unwrap();
        let account = root.derive_priv(&secp, &path).unwrap();
        let key = format!(
            "[{}/84'/0'/0']{}",
            root.fingerprint(&secp),
            Xpub::from_priv(&secp, &account)
        );
        let descriptor = ImportedWalletDescriptor::parse(
            &format!("wpkh({key}/0/*)"),
            Some(&format!("wpkh({key}/1/*)")),
            crate::chain::ChainId::Bitcoin,
        )
        .unwrap();
        crate::services::recovery::ImportedDescriptorBlob::new(
            uuid.into(),
            crate::chain::ChainId::Bitcoin,
            crate::services::recovery::ImportedDescriptorBlobWallet {
                name: "Existing Bitcoin".into(),
                descriptor,
                birthday: 0,
                initial_lookahead: 200,
                receive_index: 37,
                change_index: 19,
            },
        )
        .unwrap()
    }

    #[test]
    fn imported_full_restore_stages_original_wallet_and_separate_cube_seed() {
        let blob = imported_blob_for_restore("restored-cube");
        let mut seed = seed_blob_with(VALID_MNEMONIC);
        seed.cube.uuid = blob.cube.uuid.clone();
        seed.cube.network = "mainnet".into();
        let mut selected = candidate("Recovered Cube", true);
        selected.uuid = blob.cube.uuid.clone();
        selected.network = "mainnet".into();
        let wallet = RecoveredWalletBlob::Imported(blob.clone());
        validate_wallet_blobs_match_selected(Some(&seed), Some(&wallet), &selected).unwrap();
        let mut step = RecoveryKitRestoreStep::new(RestoreScope::Full, "mainnet".into(), None);
        step.phase = Phase::Ready {
            selected,
            seed: Some(seed),
            descriptor: Some(wallet),
        };
        let mut ctx = Context::new(
            Network::Bitcoin,
            crate::dir::CoincubeDirectory::new(
                std::env::temp_dir().join("imported-restore-context-only"),
            ),
            None,
            None,
        );
        assert!(step.apply(&mut ctx));
        assert_eq!(ctx.cube_id.as_deref(), Some("restored-cube"));
        assert!(ctx.recovered_signer.is_some());
        assert!(ctx.descriptor.is_none());
        let restored = ctx.restored_imported_wallet.as_ref().unwrap();
        assert_eq!(restored.wallet.descriptor, blob.wallet.descriptor);
        assert_eq!(
            (restored.wallet.receive_index, restored.wallet.change_index),
            (37, 19)
        );
        assert_eq!(ctx.restore_source, Some(RestoreSource::PasswordKit));
        step.revert(&mut ctx);
        assert!(ctx.restored_imported_wallet.is_none());
        assert!(ctx.recovered_signer.is_none());
    }

    /// Regression: a restore of an imported-wallet kit that stopped after its
    /// wallet was installed, but before the kit's signer metadata and wallet
    /// name were written, could not run again. Its Cube is here, so the
    /// duplicate check stopped it at "already on this device", and only the
    /// kit carries that metadata. The same kit now goes through to finish
    /// that Cube, once it opens and at Next. A restore that recorded the kit
    /// stays a duplicate, as does a kit without the wallet.
    #[tokio::test]
    async fn an_unfinished_restore_of_the_same_kit_finishes_its_cube() {
        use crate::app::settings;
        use crate::dir::CoincubeDirectory;

        let root =
            std::env::temp_dir().join(format!("kit-restore-unfinished-{}", uuid::Uuid::new_v4()));
        let datadir = CoincubeDirectory::new(root.clone());
        let network_dir = datadir.network_directory(ChainId::Bitcoin);
        network_dir.init().unwrap();
        let blob = imported_blob_for_restore("restored-cube");
        let wallet = settings::ImportedWalletAttachment::new(
            blob.wallet.descriptor.clone(),
            ChainId::Bitcoin,
            blob.wallet.birthday,
            blob.wallet.initial_lookahead,
        )
        .unwrap();
        // What the stopped restore left: the kit's Cube from its seed, with
        // the kit's wallet installed (a restart completed it) and the kit
        // not recorded.
        let mut cube = settings::CubeSettings::new_with_raw_id(
            blob.cube.uuid.clone(),
            "Recovered Cube".to_string(),
            ChainId::Bitcoin,
        )
        .with_master_signer(
            Signer::new(MasterSigner::from_str(Network::Bitcoin, VALID_MNEMONIC).unwrap())
                .fingerprint(),
        );
        cube.bitcoin_import = Some(Box::new(settings::BitcoinImport {
            operation_id: uuid::Uuid::new_v4(),
            stage: settings::BitcoinImportStage::Ready { wallet },
            last_error: None,
        }));
        settings::update_settings_file(&network_dir, |mut saved| {
            saved.cubes.push(cube);
            Some(saved)
        })
        .await
        .unwrap();

        let mut selected = candidate("Recovered Cube", true);
        selected.uuid = blob.cube.uuid.clone();
        selected.network = "mainnet".into();
        let mut seed = seed_blob_with(VALID_MNEMONIC);
        seed.cube.uuid = blob.cube.uuid.clone();
        seed.cube.network = "mainnet".into();
        let ctx = Context::new_for_chain(ChainId::Bitcoin, datadir.clone(), None, None);
        let opened = |wallet: Option<RecoveredWalletBlob>| {
            let mut step = RecoveryKitRestoreStep::new(RestoreScope::Full, "mainnet".into(), None);
            step.load_context(&ctx);
            step.phase = Phase::Decrypting {
                selected: selected.clone(),
            };
            let _ = step.handle_decrypt_result(Ok(RecoveredKit {
                seed: Some(seed.clone()),
                wallet,
                #[cfg(all(feature = "integration-tests", target_os = "macos"))]
                qa_connect_kit_sha256: None,
            }));
            step
        };
        let kit = Some(RecoveredWalletBlob::Imported(blob.clone()));
        let duplicate = |step: &RecoveryKitRestoreStep| {
            matches!(
                step.phase,
                Phase::Exists {
                    cube: CubeHere::Listed(_),
                    ..
                }
            )
        };

        // The same kit goes through, and Next stages it for this Cube.
        let mut step = opened(kit.clone());
        assert!(
            matches!(step.phase, Phase::Ready { .. }),
            "{:?}",
            step.phase
        );
        let mut next = Context::new_for_chain(ChainId::Bitcoin, datadir.clone(), None, None);
        assert!(step.apply(&mut next), "{:?}", step.phase);
        assert_eq!(next.cube_id.as_deref(), Some("restored-cube"));
        assert!(next.restored_imported_wallet.is_some());

        // Without the wallet, the kit has nothing to finish.
        let step = opened(None);
        assert!(duplicate(&step), "{:?}", step.phase);

        // A restore that recorded this kit is complete.
        let recorded = crate::services::recovery::imported_descriptor_blob_fingerprint(&blob);
        assert!(recorded.is_some());
        settings::update_settings_file(&network_dir, |mut saved| {
            saved.cubes[0].recovery_kit_last_backed_up_descriptor_fingerprint = recorded;
            Some(saved)
        })
        .await
        .unwrap();
        let step = opened(kit);
        assert!(duplicate(&step), "{:?}", step.phase);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn imported_descriptor_restore_requires_exact_existing_cube_and_ignores_seed() {
        let blob = imported_blob_for_restore("existing-cube");
        let mut selected = candidate("Existing Cube", true);
        selected.uuid = blob.cube.uuid.clone();
        selected.network = "mainnet".into();
        let mut ctx = Context::new(
            Network::Bitcoin,
            crate::dir::CoincubeDirectory::new(
                std::env::temp_dir().join("imported-restore-context-only"),
            ),
            None,
            None,
        );
        ctx.cube_id = Some("wrong-cube".into());
        let mut step =
            RecoveryKitRestoreStep::new(RestoreScope::DescriptorOnly, "mainnet".into(), None);
        step.phase = Phase::Ready {
            selected: selected.clone(),
            seed: Some(seed_blob_with(VALID_MNEMONIC)),
            descriptor: Some(RecoveredWalletBlob::Imported(blob.clone())),
        };
        assert!(!step.apply(&mut ctx));
        assert!(ctx.restored_imported_wallet.is_none());
        assert!(ctx.recovered_signer.is_none());
        ctx.cube_id = Some("existing-cube".into());
        step.phase = Phase::Ready {
            selected,
            seed: Some(seed_blob_with(VALID_MNEMONIC)),
            descriptor: Some(RecoveredWalletBlob::Imported(blob)),
        };
        assert!(step.apply(&mut ctx));
        assert!(ctx.recovered_signer.is_none());
        assert!(ctx.descriptor.is_none());
        assert!(ctx.restored_imported_wallet.is_some());
        assert_eq!(ctx.cube_id.as_deref(), Some("existing-cube"));
    }
}
