//! Duress activation orchestrator (Phase 3, Task 3.2).
//!
//! This is the heart of the feature. The ordering invariant is sacred:
//!
//!   1. Validate the duress PIN (done by the caller, fast + local).
//!   2. Write the wipe journal marker (fast, local, durable).
//!   3. Enqueue the `PendingActivation` (fast, local, durable) — the source of
//!      truth that the POST will eventually fire.
//!   4. **In parallel:** kick off the activation `POST` as a fire-and-forget
//!      background task **AND** begin the atomic wipe. The wipe is *never*
//!      gated on any network condition.
//!   5. After the wipe completes, transition to the cryptic screen.
//!
//! An attacker who controls the network must not be able to keep Cube data on
//! disk by stalling the POST. With this ordering the wipe starts the instant
//! the queue commit returns, and the queue's durability guarantees the POST
//! eventually lands (immediately if it succeeds, else via the Phase 4 drain
//! loop). Both the POST and the wipe may finish in either order; every code
//! path handles both orderings.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use tokio::sync::mpsc::UnboundedSender;

use super::cipher::DeviceKey;
use super::drain::DuressDrainer;
use super::journal::WipeJournal;
use super::queue::DuressQueue;
use super::shred::{crypto_shred_real_cubes, KeystoreShredder};
use super::wipe::CubeWiper;
use super::{DuressEvent, DuressLocalState, PendingActivation};

/// Whether a failed activation POST should be retried by the drain loop or
/// abandoned. The wipe has already happened, so a terminal error just means
/// "we did our best" — drop the entry rather than retry forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerError {
    /// Transient (network down, 429, 5xx) — keep the entry, retry later.
    Retriable,
    /// Permanent (4xx other than 429: bad request, already cleared, etc.) —
    /// log and drop the entry.
    Terminal,
}

/// The network side of activation, abstracted so the orchestrator can be tested
/// without a live HTTP stack and so the wipe ordering can be exercised against
/// a slow/failing/hanging server.
#[async_trait]
pub trait DuressTrigger: Send + Sync + 'static {
    /// Fire the unauthenticated `trigger-with-code` POST. `Ok(())` on success.
    async fn trigger(&self, account_id: &str, duress_code: &str) -> Result<(), TriggerError>;
}

#[async_trait]
impl DuressTrigger for crate::services::coincube::CoincubeClient {
    async fn trigger(&self, account_id: &str, duress_code: &str) -> Result<(), TriggerError> {
        use crate::services::coincube::CoincubeError;
        match self
            .trigger_duress_silent_or_fallback(account_id, duress_code)
            .await
        {
            Ok(()) => Ok(()),
            // Network, 429, 5xx, and malformed/non-ok 200 envelopes (e.g. a
            // Wi-Fi captive portal intercepting the request with HTML) are all
            // retriable so the drainer never drops a pending lock prematurely.
            Err(CoincubeError::Network(_))
            | Err(CoincubeError::RateLimited { .. })
            | Err(CoincubeError::Parse(_))
            | Err(CoincubeError::Api(_)) => Err(TriggerError::Retriable),
            Err(CoincubeError::Unsuccessful(info))
                if matches!(info.status_code, 300..=399 | 404 | 405 | 408 | 429)
                    || info.status_code >= 500 =>
            {
                Err(TriggerError::Retriable)
            }
            // Definitive client rejections from the fallback route (400, 401,
            // 403, 409, 410, 422, etc.) — stop retrying.
            Err(_) => Err(TriggerError::Terminal),
        }
    }
}

/// How many times the wipe-journal marker write is retried on a transient IO
/// error. The marker is the durability anchor that lets the launch-time
/// reconcile finish an interrupted wipe, so a dropped write removes the
/// crash-recovery safety net — worth a few retries. The write is idempotent (it
/// re-creates the same marker), so retrying can never corrupt it.
const JOURNAL_RETRIES: u32 = 3;

/// How many times the durable enqueue is retried on a transient IO error. The
/// queue entry is the only thing that drives the server-side lock, so a dropped
/// commit means the account is never locked — worth a few retries. enqueue is
/// atomic and idempotent per account, so retrying can never duplicate.
const ENQUEUE_RETRIES: u32 = 3;

/// How many times the atomic wipe is retried on a transient lock/IO error
/// before giving up for this session. CubeWiper never clears the journal on a
/// failed pass, so even if every attempt fails the launch-time reconcile
/// finishes the wipe on next launch.
const WIPE_RETRIES: u32 = 3;

#[derive(Debug)]
pub enum DuressError {
    /// No duress code is present in local state — this desktop never enrolled
    /// or registered a code, so it cannot activate.
    NotEnrolledLocally,
    /// The stored code envelope could not be decrypted with the device key.
    Decrypt(String),
    /// A durable write (journal / queue / state) failed.
    Io(std::io::Error),
}

impl std::fmt::Display for DuressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DuressError::NotEnrolledLocally => write!(f, "duress not enrolled on this device"),
            DuressError::Decrypt(e) => write!(f, "duress code decrypt failed: {e}"),
            DuressError::Io(e) => write!(f, "duress durable write failed: {e}"),
        }
    }
}

impl std::error::Error for DuressError {}

/// Owns the durable stores and drives activation. Constructed by the app with
/// the real Cube data roots; constructed by tests with temp dirs and a mock
/// [`DuressTrigger`].
pub struct DuressOrchestrator {
    pub local_state: DuressLocalState,
    data_dir: PathBuf,
    journal: WipeJournal,
    queue: DuressQueue,
    wipe: CubeWiper,
    /// Device key for decrypting the queued duress code before the POST. `None`
    /// when the key is unreadable — construction stays infallible so the wipe
    /// (the trust anchor) always runs; only the server POST is skipped.
    cipher: Option<DeviceKey>,
    client: Arc<dyn DuressTrigger>,
    event_tx: Option<UnboundedSender<DuressEvent>>,
    /// Optional instant crypto-shredder invoked right before file wiping so
    /// real Cubes' v3 seeds become unrecoverable immediately. Defaults to
    /// `None` in [`Self::new`] so unit tests never touch the host OS keychain;
    /// production builds attach [`OsKeystoreShredder`](super::shred::OsKeystoreShredder)
    /// via [`Self::with_shredder`].
    shredder: Option<Arc<dyn KeystoreShredder>>,
}

impl DuressOrchestrator {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        local_state: DuressLocalState,
        data_dir: PathBuf,
        journal: WipeJournal,
        queue: DuressQueue,
        wipe: CubeWiper,
        cipher: Option<DeviceKey>,
        client: Arc<dyn DuressTrigger>,
        event_tx: Option<UnboundedSender<DuressEvent>>,
    ) -> Self {
        Self {
            local_state,
            data_dir,
            journal,
            queue,
            wipe,
            cipher,
            client,
            event_tx,
            shredder: None,
        }
    }

    /// Configures an instant crypto-shredder to run immediately before file
    /// wiping during activation.
    pub fn with_shredder(mut self, shredder: Arc<dyn KeystoreShredder>) -> Self {
        self.shredder = Some(shredder);
        self
    }

    /// Activates duress: durably records intent, kicks off the server POST in
    /// the background (Connect enrollments only), wipes Cube data in parallel,
    /// persists `active = true`, and emits [`DuressEvent::Activated`].
    ///
    /// **This is the single production trust anchor for local duress
    /// activation** — the GUI's PIN-entry path delegates here (see
    /// `gui/tab.rs`). Do NOT re-introduce an inline copy of this sequence:
    /// drift between two copies of a security-critical path is exactly what this
    /// consolidation removed.
    ///
    /// `account_id` is the enrolled Connect account, threaded explicitly from
    /// the PIN-entry success path (`None` for sovereign / no-Connect
    /// enrollment). It is cross-checked against the locally-persisted enrollment
    /// id, and the device falls back to the persisted id if the threaded value
    /// is missing, so the server-side lock is never silently skipped.
    ///
    /// The ordering is sacred: journal → enqueue → spawn POST → wipe. The wipe
    /// is the anchor and runs **regardless** of whether the journal write,
    /// enqueue, or POST succeed — never gated on any network condition. Showing
    /// a normal app with Cube data after a duress trigger would be far worse
    /// than a missed server signal, so only a wipe that fails every retry is
    /// surfaced as an error (the journal is retained so the launch-time
    /// reconcile finishes it); the caller locks into the cryptic screen either
    /// way.
    pub async fn activate(&mut self, account_id: Option<String>) -> Result<(), DuressError> {
        self.activate_with_journal_retention(account_id, false)
            .await
    }

    /// Like [`Self::activate`], with explicit control over whether
    /// [`WIPE_JOURNAL_FILE`](super::journal::WIPE_JOURNAL_FILE) must be kept
    /// pending after the wipe succeeds.
    ///
    /// Pass `keep_journal = true` when a stopping daemon or Tor subprocess
    /// timed out and may still flush files after this wipe pass completes; the
    /// wipe still destroys every quiescent target immediately, while retaining
    /// [`WIPE_JOURNAL_FILE`](super::journal::WIPE_JOURNAL_FILE) guarantees the
    /// next launch performs a clean sweep before unlocking. The journal is also
    /// retained if persisting `active = true` fails.
    pub async fn activate_with_journal_retention(
        &mut self,
        account_id: Option<String>,
        keep_journal: bool,
    ) -> Result<(), DuressError> {
        // Prefer the explicitly-threaded account id; fall back to the enrolled
        // id in local state so a failed read at PIN-entry time can't silently
        // drop the server lock. Warn (don't fail) if the two ever diverge — they
        // shouldn't, there is one Connect account per desktop.
        let enrolled = self.local_state.account_id.clone();
        if let (Some(passed), Some(enrolled)) = (account_id.as_ref(), enrolled.as_ref()) {
            if passed != enrolled {
                // Don't log the raw account ids — keep identifiers out of
                // warn-level logs (which surface in support bundles); the values
                // live in `DURESS_STATE_FILE` if ever needed for debugging. This is
                // a should-never-happen divergence (one Connect account per
                // desktop); we proceed with the explicitly-threaded value.
                log::warn!(
                    "duress: activation account id differs from the enrolled id; \
                     using the threaded value"
                );
            }
        }
        let account_id = account_id.or(enrolled);
        self.mark_activation_pending(account_id.as_deref());

        // 2 + 3. Connect tiers only — a Some account AND a stored code. Durably
        //    enqueue the *encrypted* code (never plaintext) BEFORE the wipe, then
        //    drive the POST from the background drainer IN PARALLEL with the
        //    wipe. The drainer fires immediately and KEEPS retrying with backoff
        //    until it lands, so a coerced account is locked even if the first
        //    attempt is offline and the user never leaves the cryptic screen. The
        //    wipe never waits on any of this. Sovereign devices skip straight to
        //    the wipe with no server signal.
        //
        //    The enqueue stores the already-encrypted code, so it needs NO device
        //    key — the durable queue entry (the only thing that drives the
        //    server-side lock) is committed even when the key is missing or
        //    transiently unreadable. Only the in-session drainer needs the key to
        //    decrypt in-flight; without it, the launch-time drainer fires the
        //    POST on a later launch once the key is readable again.
        //
        //    `sent_to` is the account that POST is addressed to, for the
        //    lock recorded in step 5: none when there is no code to send.
        let sent_to = account_id
            .clone()
            .filter(|_| self.local_state.duress_code.is_some());
        self.enqueue_connect_activation(account_id.as_ref());

        let state_saved = self.persist_active_lock(sent_to.as_deref());
        self.shred_real_cube_secrets();
        let wipe_result = self.wipe_with_retries(!keep_journal && state_saved);

        // 6. Transition UI to the cryptic activation screen.
        if let Some(tx) = &self.event_tx {
            let _ = tx.send(DuressEvent::Activated);
        }

        wipe_result
    }

    fn mark_activation_pending(&self, account_id: Option<&str>) {
        // 1. Journal marker FIRST. Fast, local, durable. The recorded account id
        //    lets the launch-time reconcile finish an interrupted wipe, so it's
        //    the crash-recovery anchor — retry it on a transient error. A total
        //    failure is logged distinctly but never fatal: the wipe (step 4)
        //    still runs (showing Cube data after a duress trigger is worse than a
        //    non-recoverable partial wipe), but operators must know that an
        //    interrupted wipe will NOT be auto-completed on next launch.
        let mut journaled = false;
        for attempt in 1..=JOURNAL_RETRIES {
            match self
                .journal
                .mark_pending_activation(account_id.unwrap_or(""))
            {
                Ok(()) => {
                    journaled = true;
                    break;
                }
                Err(e) => log::error!(
                    "duress: wipe-journal write attempt {attempt}/{JOURNAL_RETRIES} failed: {e}"
                ),
            }
        }
        if !journaled {
            log::error!(
                "duress: wipe journal could not be persisted; the wipe will still run, but an \
                 interrupted wipe will NOT be auto-completed on next launch"
            );
        }
    }

    fn persist_active_lock(&mut self, sent_to: Option<&str>) -> bool {
        // 4. Persist active state BEFORE wiping (the file survives the wipe, so
        //    even a crash or power-pull mid-wipe leaves the device locked into
        //    the cryptic screen on relaunch). Logged-not-fatal: the journal
        //    also guards an interrupted wipe and `complete_pending_wipe` re-arms
        //    `active = true` on launch.
        //
        //    Only the state-file lock, so another writer's load and save
        //    cannot straddle this one: a wipe never waits on another duress
        //    operation.
        //
        //    The state is read again here, under that lock. `local_state` was
        //    read before activation started, and an enrollment, a disarm or a
        //    device registration may have saved since; writing the older copy
        //    back would undo theirs. If the read fails, the copy in hand is
        //    saved instead: the device must come back locked whatever else is
        //    lost.
        //
        //    What was read again may name another enrolling account, or
        //    none, and so may a later save. The server-side lock is on the
        //    account the activation above was sent to, so the lock records
        //    that account and stays judged by it.
        let _file = super::lock_state_file();
        match DuressLocalState::load(&self.data_dir) {
            Ok(current) => self.local_state = current,
            Err(e) => log::error!(
                "duress: re-reading duress state before persisting the lock failed; \
                 saving the copy read before the wipe: {e}"
            ),
        }
        self.local_state.active = true;
        self.local_state.wipe_pending = true;
        // A loud lock replaces any recorded Decoy Session: launch routes a
        // decoy session before the lock, so leaving the flag set would reopen
        // Decoy Home, skip the lock screen and leave the wipe unfinished.
        self.local_state.decoy_session_active = false;
        self.local_state.record_local_lock(sent_to);
        self.local_state.last_activation_attempt = Some(Utc::now());
        match self.local_state.save(&self.data_dir) {
            Ok(()) => true,
            Err(e) => {
                log::error!("duress: failed to persist active state: {e}");
                false
            }
        }
    }

    fn shred_real_cube_secrets(&self) {
        // 4.5. Instant crypto-shred (Layer 1): delete OS keystore device secrets
        //      for all real Cubes right BEFORE file deletion starts so v3 seeds
        //      become cryptographically unrecoverable immediately, even if power
        //      is pulled mid-wipe. Best-effort: log failures and never block
        //      file wiping if the OS keychain is locked. Strictly preserves
        //      `decoy_cube_id`.
        if let Some(shredder) = &self.shredder {
            let (report, discovery_incomplete) = crypto_shred_real_cubes(
                &self.data_dir,
                self.local_state.decoy_cube_id.as_deref(),
                &self.local_state.armed_cube_ids,
                shredder.as_ref(),
            );
            if discovery_incomplete {
                log::warn!(
                    "duress: cube discovery for crypto-shred was incomplete; shredded {} cube(s)",
                    report.shredded_cube_ids.len()
                );
            }
            if !report.all_succeeded() {
                for (_, err) in &report.failed_cube_ids {
                    log::error!(
                        "duress: crypto-shred failed for a cube (proceeding with file wipe): {err}"
                    );
                }
            }
        }
    }

    fn wipe_with_retries(&mut self, clear_journal: bool) -> Result<(), DuressError> {
        // 5. Wipe (anchor) — runs IN PARALLEL with the POST above; starts
        //    immediately and is never gated on any network condition. Retry so a
        //    transient lock/IO error doesn't leave Cube seeds or PIN material on
        //    disk. Keep `WIPE_JOURNAL_FILE` and `wipe_pending` pending if the
        //    caller requested retention (e.g. a sibling daemon was still
        //    stopping) OR if saving `active = true` failed.
        let mut wiped = false;
        let mut last_err = None;
        for attempt in 1..=WIPE_RETRIES {
            match self.wipe.execute_with_journal_policy(clear_journal) {
                Ok(()) => {
                    wiped = true;
                    break;
                }
                Err(e) => {
                    log::error!("duress: wipe attempt {attempt}/{WIPE_RETRIES} failed: {e}");
                    last_err = Some(e);
                }
            }
        }
        if wiped && clear_journal {
            self.clear_wipe_pending();
        }

        match (wiped, last_err) {
            (true, _) => Ok(()),
            (false, Some(e)) => Err(DuressError::Io(e)),
            // Unreachable: WIPE_RETRIES >= 1, so a non-wipe leaves an error.
            (false, None) => Ok(()),
        }
    }

    fn clear_wipe_pending(&mut self) {
        let _file = super::lock_state_file();
        match DuressLocalState::load(&self.data_dir) {
            Ok(mut current) => {
                if current.wipe_pending {
                    current.wipe_pending = false;
                    if let Err(e) = current.save(&self.data_dir) {
                        log::error!("duress: failed to clear wipe_pending after wipe: {e}");
                    } else {
                        self.local_state = current;
                    }
                }
            }
            Err(e) => {
                log::error!("duress: re-reading duress state to clear wipe_pending failed: {e}");
            }
        }
    }

    fn enqueue_connect_activation(&self, account_id: Option<&String>) {
        if let (Some(acct), Some(encrypted)) = (account_id, self.local_state.duress_code.clone()) {
            let pending = PendingActivation {
                account_id: acct.clone(),
                duress_code: encrypted,
                enqueued_at: Utc::now(),
                attempts: 0,
            };
            let mut enqueued = false;
            for attempt in 1..=ENQUEUE_RETRIES {
                match self.queue.enqueue(pending.clone()) {
                    Ok(()) => {
                        enqueued = true;
                        break;
                    }
                    Err(e) => log::error!(
                        "duress: enqueue activation attempt {attempt}/{ENQUEUE_RETRIES} failed: {e}"
                    ),
                }
            }
            if !enqueued {
                log::error!("duress: activation not durably queued; server-side lock may not fire");
            }
            // Fire-and-forget background POST driver — only when the device key
            // is available to decrypt the queued code in-flight. It retries with
            // backoff until the queue drains and is never awaited here. With no
            // key, the durable entry above waits for the launch-time drainer.
            match self.cipher.clone() {
                Some(cipher) => {
                    let drainer =
                        DuressDrainer::new(self.queue.clone(), cipher, self.client.clone());
                    // Guard the spawn: in some executor contexts there is no
                    // current Tokio runtime, and a bare `tokio::spawn` would
                    // PANIC — unwinding `activate` before the wipe (step 4)
                    // runs. No runtime → skip the in-session drain; the durable
                    // queue entry is already committed, so the launch-time
                    // drainer fires the POST on next start.
                    match tokio::runtime::Handle::try_current() {
                        Ok(handle) => {
                            handle.spawn(async move { drainer.run_until_empty().await });
                        }
                        Err(_) => log::warn!(
                            "duress: no Tokio runtime to start the activation drainer now; \
                             server POST left for the launch-time drainer"
                        ),
                    }
                }
                None => log::warn!(
                    "duress: device key unavailable at activation; server POST left for the \
                     launch-time drainer to fire once the key is readable"
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::sync::Notify;

    /// Mock trigger that records calls and can be configured to succeed, fail,
    /// or hang past any reasonable timeout.
    struct MockTrigger {
        calls: Arc<Mutex<Vec<String>>>,
        notify: Arc<Notify>,
        behavior: Behavior,
    }

    #[derive(Clone, Copy)]
    enum Behavior {
        Ok,
        Err,
        Hang,
    }

    #[async_trait]
    impl DuressTrigger for MockTrigger {
        async fn trigger(&self, account_id: &str, _code: &str) -> Result<(), TriggerError> {
            self.calls.lock().unwrap().push(account_id.to_string());
            self.notify.notify_one();
            match self.behavior {
                Behavior::Ok => Ok(()),
                Behavior::Err => Err(TriggerError::Retriable),
                Behavior::Hang => {
                    // Sleep effectively forever so a caller that (wrongly)
                    // awaited the POST would hang with it.
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    Ok(())
                }
            }
        }
    }

    struct Harness {
        dir: PathBuf,
        orch: DuressOrchestrator,
        calls: Arc<Mutex<Vec<String>>>,
        notify: Arc<Notify>,
        rx: tokio::sync::mpsc::UnboundedReceiver<DuressEvent>,
    }

    static TEST_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn build(behavior: Behavior) -> Harness {
        let seq = TEST_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-orch-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Seed Cube data to be wiped.
        let cube_root = dir.join("bitcoin").join("data");
        std::fs::create_dir_all(cube_root.join("cube_a")).unwrap();
        std::fs::write(cube_root.join("cube_a").join("wallet.db"), b"SECRET").unwrap();

        let cipher = DeviceKey::from_bytes([3u8; 32]);
        let encrypted = cipher.encrypt("raw-duress-code").unwrap();
        let state = DuressLocalState {
            enrolled: true,
            duress_code: Some(encrypted),
            ..Default::default()
        };
        state.save(&dir).unwrap();

        let journal = WipeJournal::new(&dir);
        let queue = DuressQueue::new(&dir);
        let wipe = CubeWiper::new(vec![cube_root], journal.clone());

        let calls = Arc::new(Mutex::new(Vec::new()));
        let notify = Arc::new(Notify::new());
        let client = Arc::new(MockTrigger {
            calls: calls.clone(),
            notify: notify.clone(),
            behavior,
        });
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();

        let orch = DuressOrchestrator::new(
            state,
            dir.clone(),
            journal,
            queue,
            wipe,
            Some(cipher),
            client,
            Some(tx),
        );
        Harness {
            dir,
            orch,
            calls,
            notify,
            rx,
        }
    }

    #[tokio::test]
    async fn activate_wipes_and_emits_event() {
        let mut h = build(Behavior::Ok);
        h.orch.activate(Some("acct_1".to_string())).await.unwrap();

        // Cube data gone.
        assert!(!h.dir.join("bitcoin").join("data").exists());
        // Active state persisted.
        let reloaded = DuressLocalState::load(&h.dir).unwrap();
        assert!(reloaded.active);
        // Activated event emitted.
        assert_eq!(h.rx.recv().await, Some(DuressEvent::Activated));
        // Background drainer fired the POST and drained the queue.
        h.notify.notified().await;
        // Give the spawned dequeue a moment to land.
        for _ in 0..50 {
            if h.orch_queue_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(h.calls.lock().unwrap().as_slice(), &["acct_1".to_string()]);
        let _ = std::fs::remove_dir_all(&h.dir);
    }

    #[tokio::test]
    async fn a_recorded_remote_lock_account_does_not_redirect_the_activation_post() {
        let mut h = build(Behavior::Ok);
        h.orch.local_state.account_id = Some("acct_enrolled".to_string());
        h.orch
            .local_state
            .record_remote_lock_account(Some("acct_other".to_string()), None);
        // On disk too, as in the app, where the orchestrator's state is the
        // file's: activation reads the file again before it saves.
        h.orch.local_state.save(&h.dir).unwrap();
        h.orch.activate(None).await.unwrap();
        h.notify.notified().await;
        assert_eq!(
            h.calls.lock().unwrap().as_slice(),
            &["acct_enrolled".to_string()]
        );
        // A local lock is judged by the account its activation was sent
        // to, the enrolment's, whatever a remote one left.
        let state = DuressLocalState::load(&h.dir).unwrap();
        assert!(state.active);
        assert_eq!(state.lock_account(), Some("acct_enrolled"));
        let _ = std::fs::remove_dir_all(&h.dir);
    }

    /// A device registration (or an enrollment, or a disarm) that saves
    /// while the wipe runs is kept: activation adds the lock to the state on
    /// disk and does not write back the copy it read before the wipe.
    #[tokio::test]
    async fn activate_keeps_a_change_saved_after_its_state_was_read() {
        let mut h = build(Behavior::Ok);
        // Saved by another writer after the orchestrator was built.
        let mut concurrent = DuressLocalState::load(&h.dir).unwrap();
        concurrent.account_id = Some("acct_registered".to_string());
        concurrent.duress_code = Some("enc:registered".to_string());
        concurrent.save(&h.dir).unwrap();
        assert_eq!(h.orch.local_state.account_id, None);

        h.orch.activate(None).await.unwrap();

        let state = DuressLocalState::load(&h.dir).unwrap();
        assert!(state.active);
        assert!(state.last_activation_attempt.is_some());
        assert!(state.enrolled);
        assert_eq!(state.account_id.as_deref(), Some("acct_registered"));
        assert_eq!(state.duress_code.as_deref(), Some("enc:registered"));
        let _ = std::fs::remove_dir_all(&h.dir);
    }

    /// An enrollment for another account that saves while the wipe runs is
    /// kept, and the lock is still judged by the account the activation was
    /// sent to: that account holds the server-side lock, and the other
    /// would answer "not active" and lift this one.
    #[tokio::test]
    async fn activate_keeps_its_lock_judged_by_the_account_it_was_sent_to() {
        let mut h = build(Behavior::Ok);
        h.orch.local_state.account_id = Some("acct_1".to_string());
        h.orch.local_state.save(&h.dir).unwrap();
        // Saved by another writer after the orchestrator read its state.
        let mut concurrent = DuressLocalState::load(&h.dir).unwrap();
        concurrent.account_id = Some("acct_other".to_string());
        concurrent.save(&h.dir).unwrap();

        h.orch.activate(Some("acct_1".to_string())).await.unwrap();
        h.notify.notified().await;

        assert_eq!(h.calls.lock().unwrap().as_slice(), &["acct_1".to_string()]);
        let state = DuressLocalState::load(&h.dir).unwrap();
        assert!(state.active && !state.remote_lock);
        assert_eq!(state.account_id.as_deref(), Some("acct_other"));
        assert_eq!(state.lock_account(), Some("acct_1"));
        let _ = std::fs::remove_dir_all(&h.dir);
    }

    /// With no code to send, nothing goes to the server, so no account is
    /// recorded for the lock and the enrollment on file judges it, as
    /// before.
    #[tokio::test]
    async fn activate_records_no_lock_account_when_nothing_was_sent() {
        let mut h = build(Behavior::Ok);
        h.orch.local_state.account_id = Some("acct_1".to_string());
        h.orch.local_state.duress_code = None;
        h.orch.local_state.save(&h.dir).unwrap();

        h.orch.activate(Some("acct_1".to_string())).await.unwrap();

        assert!(h.calls.lock().unwrap().is_empty());
        let state = DuressLocalState::load(&h.dir).unwrap();
        assert!(state.active);
        assert_eq!(state.locked_by_account_id, None);
        assert_eq!(state.lock_account(), Some("acct_1"));
        let _ = std::fs::remove_dir_all(&h.dir);
    }

    /// If the state cannot be read again, the lock is still persisted, from
    /// the copy read before the wipe.
    #[tokio::test]
    async fn activate_persists_the_lock_when_the_state_cannot_be_read_again() {
        let mut h = build(Behavior::Ok);
        std::fs::write(h.dir.join(super::super::DURESS_STATE_FILE), b"not json").unwrap();

        h.orch.activate(None).await.unwrap();

        let state = DuressLocalState::load(&h.dir).unwrap();
        assert!(state.active);
        assert!(state.enrolled, "the copy read before the wipe was saved");
        let _ = std::fs::remove_dir_all(&h.dir);
    }

    #[tokio::test]
    async fn activate_with_post_error_retains_queue_entry() {
        let mut h = build(Behavior::Err);
        h.orch.activate(Some("acct_2".to_string())).await.unwrap();
        assert!(
            !h.dir.join("bitcoin").join("data").exists(),
            "wipe still ran"
        );
        // Wait for the POST to be attempted and fail.
        h.notify.notified().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Entry retained for the drain loop.
        assert!(!h.orch_queue_empty());
        let _ = std::fs::remove_dir_all(&h.dir);
    }

    #[tokio::test(start_paused = true)]
    async fn activate_does_not_wait_on_hung_post() {
        let mut h = build(Behavior::Hang);
        // activate() must return promptly even though the POST hangs forever —
        // the wipe is not gated on the network.
        h.orch.activate(Some("acct_3".to_string())).await.unwrap();
        assert!(!h.dir.join("bitcoin").join("data").exists());
        let state = DuressLocalState::load(&h.dir).unwrap();
        assert!(state.active);
        assert!(
            !state.wipe_pending,
            "clean wipe must clear wipe_pending in DuressLocalState"
        );
        let _ = std::fs::remove_dir_all(&h.dir);
    }

    #[tokio::test]
    async fn activate_without_code_still_wipes() {
        // A duress signal MUST wipe even with no server code to POST — the local
        // wipe is the trust anchor; an absent code just means no server signal
        // fires. (Contrast the old behaviour, which bailed without wiping.)
        let mut h = build(Behavior::Ok);
        h.orch.local_state.duress_code = None;
        h.orch.activate(Some("acct_x".to_string())).await.unwrap();
        assert!(
            !h.dir.join("bitcoin").join("data").exists(),
            "wipe still ran without a code"
        );
        // Nothing enqueued (no code → no POST), journal cleared after the wipe.
        assert!(
            h.orch_queue_empty(),
            "no server POST enqueued without a code"
        );
        assert!(!h.orch.journal.is_pending());
        let _ = std::fs::remove_dir_all(&h.dir);
    }

    #[tokio::test]
    async fn activate_enqueues_even_without_device_key() {
        // Regression: a missing/transiently-unreadable device key must NOT drop
        // the durable server-lock entry. The encrypted code is already in local
        // state, so the queue commit needs no cipher; the launch-time drainer
        // fires the POST once the key is readable again.
        let mut h = build(Behavior::Ok);
        h.orch.cipher = None;
        h.orch.activate(Some("acct_k".to_string())).await.unwrap();
        assert!(
            !h.dir.join("bitcoin").join("data").exists(),
            "wipe still ran"
        );
        // Durable entry committed despite the absent key.
        assert!(
            !h.orch_queue_empty(),
            "server lock queued without a device key"
        );
        // No in-session drainer could be spawned (no key to decrypt), so the
        // POST was not attempted now — it waits for the launch-time drainer.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            h.calls.lock().unwrap().is_empty(),
            "no POST without the device key"
        );
        let _ = std::fs::remove_dir_all(&h.dir);
    }

    #[tokio::test]
    async fn activate_sovereign_wipes_without_server_post() {
        // Sovereign (no account id): wipe locally with no enqueue and no POST.
        let mut h = build(Behavior::Ok);
        h.orch.activate(None).await.unwrap();
        assert!(!h.dir.join("bitcoin").join("data").exists());
        let state = DuressLocalState::load(&h.dir).unwrap();
        assert!(state.active);
        assert!(
            !state.wipe_pending,
            "clean wipe must clear wipe_pending in DuressLocalState"
        );
        assert_eq!(h.rx.recv().await, Some(DuressEvent::Activated));
        assert!(
            h.orch_queue_empty(),
            "sovereign never enqueues a server POST"
        );
        // The trigger was never spawned/called.
        assert!(h.calls.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&h.dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn activate_persists_active_lock_even_when_wipe_fails() {
        use std::os::unix::fs::PermissionsExt;

        let mut h = build(Behavior::Ok);
        let blocked_dir = h.dir.join("blocked");
        let blocked_file = blocked_dir.join("locked.db");
        std::fs::create_dir_all(&blocked_dir).unwrap();
        std::fs::write(&blocked_file, b"LOCKED").unwrap();
        std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        h.orch.wipe = CubeWiper::new(vec![blocked_file], h.orch.journal.clone());

        let res = h.orch.activate(Some("acct_fail".to_string())).await;
        let _ = std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o700));
        assert!(res.is_err(), "blocked wipe target returns an error");

        let state = DuressLocalState::load(&h.dir).unwrap();
        assert!(
            state.active,
            "active = true must be persisted before/despite a failed wipe"
        );
        assert_eq!(state.lock_account(), Some("acct_fail"));
        assert!(h.orch.journal.is_pending(), "journal remains pending");
        let _ = std::fs::remove_dir_all(&h.dir);
    }

    #[tokio::test]
    async fn activate_with_journal_retention_wipes_targets_while_keeping_journal_pending() {
        let mut h = build(Behavior::Ok);
        h.orch
            .activate_with_journal_retention(Some("acct_slow_daemon".to_string()), true)
            .await
            .unwrap();

        assert!(
            !h.dir.join("bitcoin").join("data").exists(),
            "quiescent targets must still be obliterated immediately"
        );
        let state = DuressLocalState::load(&h.dir).unwrap();
        assert!(state.active, "active = true must be persisted");
        assert!(
            state.wipe_pending,
            "wipe_pending must stay true when keep_journal = true"
        );
        assert!(
            h.orch.journal.is_pending(),
            "journal must stay pending when keep_journal = true (e.g. slow-stopping sibling daemon)"
        );
        assert_eq!(
            h.orch.journal.pending_account_id().as_deref(),
            Some("acct_slow_daemon")
        );
        let _ = std::fs::remove_dir_all(&h.dir);
    }

    #[tokio::test]
    async fn activate_with_shredder_shreds_real_cubes_before_wipe_preserves_decoy_and_survives_shred_error(
    ) {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct RecordingShredder {
            wallet_db: PathBuf,
            settings_path: PathBuf,
            shredded: Mutex<Vec<String>>,
            all_calls_preceded_wipe: AtomicBool,
            fail_cube_id: String,
        }

        impl KeystoreShredder for RecordingShredder {
            fn delete_device_secret(&self, cube_id: &str) -> Result<(), String> {
                // Both Cube data and settings.json must STILL exist when
                // crypto-shred runs — proving shredding happens BEFORE wipe.
                if !self.wallet_db.exists() || !self.settings_path.exists() {
                    self.all_calls_preceded_wipe.store(false, Ordering::SeqCst);
                }
                self.shredded.lock().unwrap().push(cube_id.to_string());
                if cube_id == self.fail_cube_id {
                    Err("simulated locked keychain".to_string())
                } else {
                    Ok(())
                }
            }
        }

        let mut h = build(Behavior::Ok);
        let settings_path = h.dir.join("bitcoin").join("settings.json");
        std::fs::write(
            &settings_path,
            serde_json::to_vec(&serde_json::json!({
                "cubes": [
                    { "id": "real-cube-1", "name": "Real 1" },
                    { "id": "decoy-cube", "name": "Decoy" },
                    { "id": "real-cube-err", "name": "Real Err" }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        // Include an extra armed cube ID not in settings.json and designate decoy_cube_id.
        h.orch.local_state.decoy_cube_id = Some("decoy-cube".to_string());
        h.orch.local_state.armed_cube_ids = vec!["armed-only-cube".to_string()];
        h.orch.local_state.save(&h.dir).unwrap();

        // Wipe both data/ and settings.json so we prove shredding ran before either was wiped.
        h.orch.wipe = CubeWiper::new(
            vec![h.dir.join("bitcoin").join("data"), settings_path.clone()],
            h.orch.journal.clone(),
        );

        let wallet_db = h
            .dir
            .join("bitcoin")
            .join("data")
            .join("cube_a")
            .join("wallet.db");
        let shredder = Arc::new(RecordingShredder {
            wallet_db: wallet_db.clone(),
            settings_path: settings_path.clone(),
            shredded: Mutex::new(Vec::new()),
            all_calls_preceded_wipe: AtomicBool::new(true),
            fail_cube_id: "real-cube-err".to_string(),
        });
        h.orch = h.orch.with_shredder(shredder.clone());

        // Activation must succeed (file wipe completes) despite shredder error on real-cube-err.
        h.orch
            .activate_with_journal_retention(Some("acct_shred".to_string()), false)
            .await
            .unwrap();

        assert!(
            shredder.all_calls_preceded_wipe.load(Ordering::SeqCst),
            "crypto-shred must run BEFORE file wiping starts"
        );
        let called = shredder.shredded.lock().unwrap().clone();
        assert_eq!(
            called,
            vec!["real-cube-1", "real-cube-err", "armed-only-cube"],
            "all real cubes (discovered + armed) must be shredded in order"
        );
        assert!(
            !called.iter().any(|id| id == "decoy-cube"),
            "decoy_cube_id must NEVER be shredded"
        );
        assert!(
            !wallet_db.exists(),
            "file wipe must still complete after shred error"
        );
        assert!(
            !settings_path.exists(),
            "settings.json must be wiped after shred"
        );
        assert!(!h.orch.journal.is_pending());

        let _ = std::fs::remove_dir_all(&h.dir);
    }

    impl Harness {
        fn orch_queue_empty(&self) -> bool {
            DuressQueue::new(&self.dir).is_empty().unwrap()
        }
    }
}
