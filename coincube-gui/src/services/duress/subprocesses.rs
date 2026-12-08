//! Cross-process tracking and bounded reaping of Cube-writing subprocesses
//! (`coincube-spark-bridge` and managed `tor`) across crash/restart boundaries.
//!
//! When local duress activates, an earlier process (or a dropped handle whose
//! bounded reap timed out) may have left a Spark bridge or managed Tor child
//! running and still flushing files under `<root>/spark/` or `<root>/tor/`.
//! Recording active subprocess PIDs outside the wiped trees in
//! `<root>/.runtime-subprocesses.json` lets `activate_local_duress` and
//! `complete_pending_wipe` verify identity against the OS executable name
//! (preventing PID-reuse accidents), terminate any still-live Cube writer, and
//! keep [`WIPE_JOURNAL_FILE`](super::journal::WIPE_JOURNAL_FILE) /
//! `wipe_pending` armed until every tracked writer has actually exited.

use serde::{Deserialize, Serialize};
use std::convert::TryFrom;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Filename of the tracked subprocess registry at the Coincube data-directory
/// root (outside all wiped Cube directories).
pub const TRACKED_SUBPROCESSES_FILE: &str = ".runtime-subprocesses.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrackedSubprocessKind {
    SparkBridge,
    ManagedTor,
    #[cfg(test)]
    TestChild {
        exe_hint: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedSubprocess {
    pub pid: u32,
    #[serde(flatten)]
    pub kind: TrackedSubprocessKind,
}

static TRACKER_FILE_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
static WITHHELD_TERMINATION_ROOTS: std::sync::OnceLock<Mutex<Vec<PathBuf>>> =
    std::sync::OnceLock::new();

#[cfg(test)]
fn withheld_termination_roots() -> &'static Mutex<Vec<PathBuf>> {
    WITHHELD_TERMINATION_ROOTS.get_or_init(|| Mutex::new(Vec::new()))
}

#[cfg(test)]
pub(crate) struct WithholdTrackedTerminationGuard(PathBuf);

#[cfg(test)]
impl WithholdTrackedTerminationGuard {
    /// While held for `root`, `terminate_and_reap_tracked_subprocesses(root, _)`
    /// inspects liveness without sending termination signals, simulating a
    /// subprocess that outlives the reap timeout so tests can verify journal
    /// retention and late-write cleanup deterministically.
    pub(crate) fn enter(root: &Path) -> Self {
        let key = crate::chain::normalized_path(root);
        withheld_termination_roots()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(key.clone());
        Self(key)
    }
}

#[cfg(test)]
impl Drop for WithholdTrackedTerminationGuard {
    fn drop(&mut self) {
        let mut active = withheld_termination_roots()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = active.iter().position(|p| p == &self.0) {
            active.swap_remove(pos);
        }
    }
}

#[cfg(test)]
fn is_termination_withheld(root: &Path) -> bool {
    let key = crate::chain::normalized_path(root);
    withheld_termination_roots()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|p| p == &key)
}

#[cfg(not(test))]
fn is_termination_withheld(_root: &Path) -> bool {
    false
}

pub fn tracker_path(root: &Path) -> PathBuf {
    root.join(TRACKED_SUBPROCESSES_FILE)
}

fn load_entries_locked(root: &Path) -> io::Result<Option<Vec<TrackedSubprocess>>> {
    super::migrate_legacy_root_files(root);
    match std::fs::read(tracker_path(root)) {
        Ok(bytes) => {
            let entries: Vec<TrackedSubprocess> = serde_json::from_slice(&bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(Some(entries))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn save_entries_locked(root: &Path, entries: &[TrackedSubprocess]) -> io::Result<()> {
    super::migrate_legacy_root_files(root);
    let path = tracker_path(root);
    if entries.is_empty() {
        match std::fs::remove_file(&path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    let json = serde_json::to_vec_pretty(entries)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    super::write_bytes_atomic(&path, &json)
}

/// Records a spawned Cube-writing subprocess PID for `root`. Best-effort on
/// I/O error (logs a warning rather than failing normal wallet startup).
pub fn record_tracked_subprocess(root: &Path, pid: u32, kind: TrackedSubprocessKind) {
    if pid == 0 {
        return;
    }
    let _guard = TRACKER_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut entries = match load_entries_locked(root) {
        Ok(Some(list)) => list,
        Ok(None) => Vec::new(),
        Err(e) => {
            log::warn!(
                "duress: failed reading {} while recording pid {pid}: {e}",
                TRACKED_SUBPROCESSES_FILE
            );
            Vec::new()
        }
    };
    let entry = TrackedSubprocess { pid, kind };
    if !entries.contains(&entry) {
        entries.push(entry);
        if let Err(e) = save_entries_locked(root, &entries) {
            log::warn!(
                "duress: failed writing {} for pid {pid}: {e}",
                TRACKED_SUBPROCESSES_FILE
            );
        }
    }
}

/// Removes a confirmed-exited subprocess PID from `root`'s tracker file.
/// Callers must only invoke this AFTER confirming the child process exited.
pub fn remove_tracked_subprocess(root: &Path, pid: u32) {
    if pid == 0 {
        return;
    }
    let _guard = TRACKER_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut entries = match load_entries_locked(root) {
        Ok(Some(list)) => list,
        Ok(None) => return,
        Err(e) => {
            log::warn!(
                "duress: failed reading {} while removing pid {pid}: {e}",
                TRACKED_SUBPROCESSES_FILE
            );
            return;
        }
    };
    let before = entries.len();
    entries.retain(|entry| entry.pid != pid);
    if entries.len() != before {
        if let Err(e) = save_entries_locked(root, &entries) {
            log::warn!(
                "duress: failed updating {} after removing pid {pid}: {e}",
                TRACKED_SUBPROCESSES_FILE
            );
        }
    }
}

/// Inspects `<root>/.runtime-subprocesses.json`, terminates and reaps any
/// still-live subprocess whose OS executable matches its recorded kind up to
/// `timeout`, and prunes dead or PID-reused entries.
///
/// Returns `true` ONLY when no tracked subprocesses remain alive and the
/// tracker file is cleanly absent/empty. Returns `false` (fail-closed) when:
/// - reading or parsing `<root>/.runtime-subprocesses.json` fails with a
///   non-`NotFound` error,
/// - any matching tracked subprocess is still alive after `timeout`, or
/// - updating the tracker file fails while entries were still live.
pub fn terminate_and_reap_tracked_subprocesses(root: &Path, timeout: Duration) -> bool {
    let _guard = TRACKER_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let entries = match load_entries_locked(root) {
        Ok(None) => return true,
        Ok(Some(list)) => list,
        Err(e) => {
            log::warn!(
                "duress: failed reading {}; treating tracked subprocesses as potentially live: {e}",
                TRACKED_SUBPROCESSES_FILE
            );
            return false;
        }
    };
    if entries.is_empty() {
        let _ = save_entries_locked(root, &[]);
        return true;
    }

    let withhold = is_termination_withheld(root) || timeout.is_zero();
    let mut remaining = Vec::new();
    let deadline = Instant::now() + timeout;

    for entry in entries {
        match inspect_process(entry.pid, &entry.kind) {
            ProcessState::Dead | ProcessState::Mismatched => {
                // Already exited or PID reused by an unrelated executable —
                // never signal it; prune the stale entry.
            }
            ProcessState::AliveMatching => {
                if withhold {
                    remaining.push(entry);
                    continue;
                }
                let budget = deadline.saturating_duration_since(Instant::now());
                if !terminate_and_wait(entry.pid, &entry.kind, budget) {
                    remaining.push(entry);
                }
            }
            ProcessState::Unknown => {
                // Could not verify process state or executable identity: fail
                // closed without sending signals to an unverified PID.
                remaining.push(entry);
            }
        }
    }

    if let Err(e) = save_entries_locked(root, &remaining) {
        log::warn!(
            "duress: failed persisting updated {}: {e}",
            TRACKED_SUBPROCESSES_FILE
        );
        return false;
    }
    remaining.is_empty()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessState {
    Dead,
    AliveMatching,
    Mismatched,
    Unknown,
}

fn exe_name_matches_kind(exe_name: &str, kind: &TrackedSubprocessKind) -> bool {
    let trimmed = exe_name
        .trim()
        .strip_suffix(" (deleted)")
        .unwrap_or(exe_name.trim());
    let base = Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    match kind {
        TrackedSubprocessKind::SparkBridge => {
            stem == "coincube-spark-bridge" || stem.starts_with("coincube-spark-bridge")
        }
        TrackedSubprocessKind::ManagedTor => stem == "tor",
        #[cfg(test)]
        TrackedSubprocessKind::TestChild { exe_hint } => {
            let expected = exe_hint.to_ascii_lowercase();
            let expected_stem = expected.strip_suffix(".exe").unwrap_or(&expected);
            stem == expected_stem
        }
    }
}

#[cfg(unix)]
fn try_reap_own_child(pid: u32) -> bool {
    let Ok(pid_t) = libc::pid_t::try_from(pid) else {
        return false;
    };
    let mut status: libc::c_int = 0;
    // SAFETY: `waitpid` with `WNOHANG` does not block and returns `pid_t` only
    // when `pid` is a child of the current process that has already exited.
    let res = unsafe { libc::waitpid(pid_t, &mut status, libc::WNOHANG) };
    res == pid_t
}

#[cfg(unix)]
fn unix_pid_alive(pid: u32) -> Result<bool, io::Error> {
    if try_reap_own_child(pid) {
        return Ok(false);
    }
    let Ok(pid_t) = libc::pid_t::try_from(pid) else {
        return Ok(false);
    };
    // SAFETY: `kill(pid, 0)` performs existence/permission check without
    // sending any signal.
    if unsafe { libc::kill(pid_t, 0) } == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ESRCH) => Ok(false),
        Some(libc::EPERM) => Ok(true),
        _ => Err(err),
    }
}

#[cfg(target_os = "macos")]
fn inspect_process(pid: u32, kind: &TrackedSubprocessKind) -> ProcessState {
    extern "C" {
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }
    match unix_pid_alive(pid) {
        Ok(false) => return ProcessState::Dead,
        Err(_) => return ProcessState::Unknown,
        Ok(true) => {}
    }
    let Ok(pid_i32) = libc::c_int::try_from(pid) else {
        return ProcessState::Dead;
    };
    // `PROC_PIDPATHINFO_MAXSIZE` on macOS is 4096 (`4 * MAXPATHLEN`).
    let mut buf = [0u8; 4096];
    // SAFETY: `buf` is valid writable memory of length `buf.len()`.
    let len = unsafe { proc_pidpath(pid_i32, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if len <= 0 {
        // Re-check liveness in case the process exited between `kill(0)` and `proc_pidpath`.
        return match unix_pid_alive(pid) {
            Ok(false) => ProcessState::Dead,
            _ => ProcessState::Unknown,
        };
    }
    let path_str = String::from_utf8_lossy(&buf[..len as usize]);
    if exe_name_matches_kind(&path_str, kind) {
        ProcessState::AliveMatching
    } else {
        ProcessState::Mismatched
    }
}

#[cfg(target_os = "linux")]
fn inspect_process(pid: u32, kind: &TrackedSubprocessKind) -> ProcessState {
    match unix_pid_alive(pid) {
        Ok(false) => return ProcessState::Dead,
        Err(_) => return ProcessState::Unknown,
        Ok(true) => {}
    }
    // A zombie process (`State: Z`) has already exited and cannot write files.
    if let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("State:") {
                if rest.trim_start().starts_with('Z') {
                    return ProcessState::Dead;
                }
                break;
            }
        }
    }
    let exe_match = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| exe_name_matches_kind(&p.to_string_lossy(), kind));
    let comm_match = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|c| exe_name_matches_kind(&c, kind));
    match (exe_match, comm_match) {
        (Some(true), _) | (_, Some(true)) => ProcessState::AliveMatching,
        (Some(false), _) | (_, Some(false)) => ProcessState::Mismatched,
        (None, None) => match unix_pid_alive(pid) {
            Ok(false) => ProcessState::Dead,
            _ => ProcessState::Unknown,
        },
    }
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn inspect_process(pid: u32, _kind: &TrackedSubprocessKind) -> ProcessState {
    match unix_pid_alive(pid) {
        Ok(false) => ProcessState::Dead,
        _ => ProcessState::Unknown,
    }
}

#[cfg(unix)]
fn terminate_and_wait(pid: u32, kind: &TrackedSubprocessKind, timeout: Duration) -> bool {
    let Ok(pid_t) = libc::pid_t::try_from(pid) else {
        return true;
    };
    let start = Instant::now();
    let soft_deadline = start + timeout / 2;
    let hard_deadline = start + timeout;

    // SAFETY: Caller already verified `pid` matches `kind` via OS executable path.
    let _ = unsafe { libc::kill(pid_t, libc::SIGTERM) };
    while Instant::now() < soft_deadline {
        if matches!(
            inspect_process(pid, kind),
            ProcessState::Dead | ProcessState::Mismatched
        ) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if matches!(
        inspect_process(pid, kind),
        ProcessState::Dead | ProcessState::Mismatched
    ) {
        return true;
    }

    // Escalate to SIGKILL if still alive and still matching `kind`.
    if inspect_process(pid, kind) == ProcessState::AliveMatching {
        // SAFETY: Re-verified `pid` still matches `kind` right before `SIGKILL`.
        let _ = unsafe { libc::kill(pid_t, libc::SIGKILL) };
    }
    while Instant::now() < hard_deadline {
        if matches!(
            inspect_process(pid, kind),
            ProcessState::Dead | ProcessState::Mismatched
        ) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    matches!(
        inspect_process(pid, kind),
        ProcessState::Dead | ProcessState::Mismatched
    )
}

#[cfg(windows)]
fn inspect_process(pid: u32, kind: &TrackedSubprocessKind) -> ProcessState {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject, PROCESS_NAME_FORMAT,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };

    let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    // SAFETY: `OpenProcess` with read/sync flags is safe for any PID.
    let handle = match unsafe { OpenProcess(access, false, pid) } {
        Ok(h) => h,
        Err(err) if err.code().0 as u32 == 0x8007_0057 => return ProcessState::Dead,
        Err(_) => return ProcessState::Unknown,
    };
    // SAFETY: `handle` is a valid process handle.
    let wait_status = unsafe { WaitForSingleObject(handle, 0) };
    if wait_status == WAIT_OBJECT_0 {
        let _ = unsafe { CloseHandle(handle) };
        return ProcessState::Dead;
    }
    if wait_status != WAIT_TIMEOUT {
        let _ = unsafe { CloseHandle(handle) };
        return ProcessState::Unknown;
    }
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` is valid writable UTF-16 storage of length `len`.
    let queried = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    };
    let _ = unsafe { CloseHandle(handle) };
    if queried.is_err() {
        return ProcessState::Unknown;
    }
    let path_str = String::from_utf16_lossy(&buf[..len as usize]);
    if exe_name_matches_kind(&path_str, kind) {
        ProcessState::AliveMatching
    } else {
        ProcessState::Mismatched
    }
}

#[cfg(windows)]
fn terminate_and_wait(pid: u32, kind: &TrackedSubprocessKind, timeout: Duration) -> bool {
    use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{
        OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    match inspect_process(pid, kind) {
        ProcessState::AliveMatching => {}
        ProcessState::Dead | ProcessState::Mismatched => return true,
        // A transient `Unknown` can resolve on a second look; only a process
        // still unknown or still matching is kept for a later pass.
        ProcessState::Unknown => match inspect_process(pid, kind) {
            ProcessState::Dead | ProcessState::Mismatched => return true,
            ProcessState::AliveMatching | ProcessState::Unknown => return false,
        },
    }
    // SAFETY: Caller verified executable identity matches `kind`.
    let handle = match unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, pid) } {
        Ok(h) => h,
        Err(err) if err.code().0 as u32 == 0x8007_0057 => return true,
        Err(_) => return false,
    };
    let _ = unsafe { TerminateProcess(handle, 1) };
    let wait_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
    let status = unsafe { WaitForSingleObject(handle, wait_ms) };
    let _ = unsafe { CloseHandle(handle) };
    status == WAIT_OBJECT_0
        || matches!(
            inspect_process(pid, kind),
            ProcessState::Dead | ProcessState::Mismatched
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-subproc-{}-{}-{}",
            tag,
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn exe_name_matching_covers_spark_tor_and_windows_suffix() {
        assert!(exe_name_matches_kind(
            "/opt/coincube/coincube-spark-bridge",
            &TrackedSubprocessKind::SparkBridge
        ));
        assert!(exe_name_matches_kind(
            "coincube-spark-bridge.exe",
            &TrackedSubprocessKind::SparkBridge
        ));
        assert!(exe_name_matches_kind(
            "/usr/local/bin/tor",
            &TrackedSubprocessKind::ManagedTor
        ));
        assert!(exe_name_matches_kind(
            "tor.exe",
            &TrackedSubprocessKind::ManagedTor
        ));
        assert!(!exe_name_matches_kind(
            "/bin/sleep",
            &TrackedSubprocessKind::ManagedTor
        ));
    }

    #[cfg(unix)]
    #[test]
    fn terminate_and_reap_kills_matching_orphan_and_prunes_mismatched_pid() {
        let root = temp_root("kill-and-prune");

        // 1. Live matching child (`sleep 30`).
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let child_pid = child.id();

        // 2. Record both the matching child AND our own PID under a mismatched
        //    kind (`ManagedTor`): PID reuse protection must prune our own PID
        //    without ever signaling the test process!
        record_tracked_subprocess(
            &root,
            child_pid,
            TrackedSubprocessKind::TestChild {
                exe_hint: "sleep".to_string(),
            },
        );
        record_tracked_subprocess(&root, std::process::id(), TrackedSubprocessKind::ManagedTor);

        // With termination withheld, `terminate_and_reap_tracked_subprocesses`
        // must keep the live matching child tracked and return `false`.
        {
            let _withhold = WithholdTrackedTerminationGuard::enter(&root);
            assert!(
                !terminate_and_reap_tracked_subprocesses(&root, Duration::from_millis(500)),
                "must return false while matching tracked child is still alive"
            );
            assert!(tracker_path(&root).exists());
        }

        // Once termination is allowed, the matching child is terminated and
        // reaped, the mismatched entry is pruned, and the tracker file is removed.
        assert!(
            terminate_and_reap_tracked_subprocesses(&root, Duration::from_secs(2)),
            "must terminate matching child and return true"
        );
        assert!(
            !tracker_path(&root).exists(),
            "tracker file must be removed once all entries are reaped/pruned"
        );
        // Ensure child is fully reaped in case `waitpid` already reaped it.
        let _ = child.try_wait();
        assert!(
            matches!(
                inspect_process(
                    child_pid,
                    &TrackedSubprocessKind::TestChild {
                        exe_hint: "sleep".to_string(),
                    }
                ),
                ProcessState::Dead
            ),
            "tracked child must be dead after terminate_and_reap"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupt_tracker_file_fails_closed() {
        let root = temp_root("corrupt-tracker");
        std::fs::write(tracker_path(&root), b"{not-valid-json").unwrap();
        assert!(
            !terminate_and_reap_tracked_subprocesses(&root, Duration::from_millis(50)),
            "corrupt tracker file must fail closed"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
