//! Live public layout of the Recovery Kit entry points in a fresh QA profile.
//! No input values, rendered text, clipboard, or screenshot data is read.

use coincube_core::miniscript::bitcoin::hashes::{sha256, Hash};
use coincube_ui::widget::Element;
use iced::advanced::widget::{operation, Id, Operation};
use iced::{Rectangle, Task, Vector};
use serde::Serialize;
use std::collections::BTreeMap;
use std::convert::TryFrom;
use std::ffi::{CStr, CString};
#[cfg(test)]
use std::fs;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

static SESSION: OnceLock<Session> = OnceLock::new();

struct Session {
    profile: PathBuf,
    profile_directory: File,
    case_directory: File,
    connect_service: String,
    buy_sell_service: String,
    title: String,
    boot_id: uuid::Uuid,
    activation_requested: AtomicBool,
    reopen_in_progress: AtomicBool,
}

impl Session {
    fn new(profile: &Path, root: &Path, profile_directory: File, case_directory: File) -> Self {
        let scope = sha256::Hash::hash(root.as_os_str().as_bytes());
        let profile_scope = sha256::Hash::hash(profile.as_os_str().as_bytes()).to_string();
        Self {
            profile: profile.to_owned(),
            profile_directory,
            case_directory,
            connect_service: format!("io.coincube.desktop.qa.connect.{scope}"),
            buy_sell_service: format!("io.coincube.desktop.qa.buysell.{scope}"),
            title: format!("COINCUBE QA Recovery {}", &profile_scope[..16]),
            boot_id: uuid::Uuid::new_v4(),
            activation_requested: AtomicBool::new(false),
            reopen_in_progress: AtomicBool::new(false),
        }
    }
}
static SEQUENCE: AtomicU64 = AtomicU64::new(0);
static LAYOUT_GENERATION: AtomicU64 = AtomicU64::new(0);
const DIRECTORY_FLAGS: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY;
// SAFETY: the literal has exactly one nul terminator.
const RECEIPT_NAME: &CStr =
    unsafe { CStr::from_bytes_with_nul_unchecked(b"qa-public-recovery-controls.json\0") };

pub(crate) fn layout_generation() -> u64 {
    LAYOUT_GENERATION.load(Ordering::Relaxed)
}

pub(crate) fn invalidate_layout() {
    if active() {
        LAYOUT_GENERATION.fetch_add(1, Ordering::Relaxed);
    }
}

fn open_at(
    directory: &File,
    name: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> io::Result<File> {
    // SAFETY: the directory and nul-terminated name are live for this call.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            libc::c_int::from(mode),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat succeeded and supplied a new, owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open_directory(path: &Path) -> io::Result<File> {
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut directory = File::open("/")?;
    for component in components {
        let Component::Normal(name) = component else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let name = CString::new(name.as_bytes()).map_err(io::Error::other)?;
        directory = open_at(&directory, &name, DIRECTORY_FLAGS, 0)?;
    }
    Ok(directory)
}

fn private_directory(directory: &File) -> bool {
    // SAFETY: geteuid has no preconditions and borrows no data.
    let owner = unsafe { libc::geteuid() };
    directory.metadata().is_ok_and(|metadata| {
        metadata.is_dir()
            && metadata.uid() == owner
            && metadata.permissions().mode() & 0o777 == 0o700
    })
}

fn directory_is_empty(directory: &File) -> io::Result<bool> {
    let dot = CStr::from_bytes_with_nul(b".\0").expect("one terminated path component");
    let file = open_at(directory, dot, DIRECTORY_FLAGS, 0)?;
    // SAFETY: file is a live, independently opened directory. On success the
    // directory stream takes ownership of its descriptor.
    let stream = unsafe { libc::fdopendir(file.as_raw_fd()) };
    if stream.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _ = file.into_raw_fd();
    // SAFETY: stream is live, and each entry is inspected before reading the
    // next one. Darwin exposes the calling thread's errno through __error.
    let result = unsafe {
        let errno = libc::__error();
        loop {
            *errno = 0;
            let entry = libc::readdir(stream);
            if entry.is_null() {
                break if *errno == 0 {
                    Ok(true)
                } else {
                    Err(io::Error::last_os_error())
                };
            }
            let name = CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes();
            if name != b"." && name != b".." {
                break Ok(false);
            }
        }
    };
    // SAFETY: stream is still live and exclusively owned here.
    if unsafe { libc::closedir(stream) } < 0 {
        return Err(io::Error::last_os_error());
    }
    result
}

fn unlink_at(directory: &File, name: &CStr) -> io::Result<()> {
    // SAFETY: the directory and nul-terminated name are live for this call.
    if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_receipt(directory: &File, receipt: &impl Serialize) -> io::Result<()> {
    write_receipt_at(directory, RECEIPT_NAME, receipt)
}

fn write_receipt_at(directory: &File, target: &CStr, receipt: &impl Serialize) -> io::Result<()> {
    let name = CString::new(format!(".qa-recovery-receipt-{}", uuid::Uuid::new_v4()))
        .map_err(io::Error::other)?;
    let mut file = open_at(
        directory,
        &name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?;
    let result = (|| {
        serde_json::to_writer(&mut file, receipt)?;
        file.flush()?;
        let dir = directory.as_raw_fd();
        // SAFETY: both names and the directory descriptor remain live.
        if unsafe { libc::renameat(dir, name.as_ptr(), dir, target.as_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = unlink_at(directory, &name);
    }
    result
}

#[cfg(test)]
static TEST_RECORDED_CONNECT_ISSUERS: std::sync::Mutex<Vec<(String, String)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) fn take_recorded_connect_issuers_for(token: &str) -> Vec<String> {
    let mut recorded = TEST_RECORDED_CONNECT_ISSUERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut matched = Vec::new();
    recorded.retain(|(url, recorded_token)| {
        if recorded_token == token {
            matched.push(url.clone());
            false
        } else {
            true
        }
    });
    matched
}

/// Record the issuing HTTPS origin only at an actual auth response, using
/// the response URL after network routing. The receipt identifies the token
/// without containing either bearer or refresh credential.
pub(crate) fn record_connect_issuer(response_url: &reqwest::Url, access_token: &str) {
    #[cfg(test)]
    {
        TEST_RECORDED_CONNECT_ISSUERS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push((response_url.as_str().to_string(), access_token.to_string()));
    }
    let Some(session) = SESSION.get() else {
        return;
    };
    record_connect_issuer_at(
        &session.profile,
        &session.profile_directory,
        response_url,
        access_token,
    );
}

pub(crate) fn record_connect_issuer_at(
    profile: &Path,
    profile_directory: &File,
    response_url: &reqwest::Url,
    access_token: &str,
) {
    if profile.file_name().and_then(|name| name.to_str()) != Some("restored") {
        return;
    }
    let chain = profile
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str());
    let Some(chain @ ("testnet4" | "bitcoin-blake2b-testnet4")) = chain else {
        return;
    };
    let origin = response_url.origin().ascii_serialization();
    if origin != "https://api.coincube.io" || access_token.is_empty() {
        return;
    }
    let token_sha256 = sha256::Hash::hash(access_token.as_bytes()).to_string();
    let name = CString::new(format!("qa-connect-issuer-{token_sha256}.json"))
        .expect("SHA-256 hex cannot contain a NUL");
    let receipt = serde_json::json!({
        "version": 1,
        "chain": chain,
        "origin": origin,
        "token_sha256": token_sha256,
    });
    if let Err(error) = write_receipt_at(profile_directory, &name, &receipt) {
        tracing::warn!(%error, "Unable to record the QA Connect credential issuer");
    }
}

/// Publish the proof for the *active persisted* token only. Authentication
/// responses may complete out of order or lose the guarded cache commit.
pub(crate) fn publish_active_connect_issuer(network_directory: &Path, access_token: Option<&str>) {
    let Some(session) = SESSION.get() else {
        return;
    };
    if session.profile.file_name().and_then(|name| name.to_str()) != Some("restored")
        || network_directory.parent() != Some(session.profile.as_path())
    {
        return;
    }
    let Some(chain @ ("testnet4" | "bitcoin-blake2b-testnet4")) =
        network_directory.file_name().and_then(|name| name.to_str())
    else {
        return;
    };
    if session
        .profile
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        != Some(chain)
    {
        return;
    }
    publish_committed_connect_issuer(&session.profile_directory, chain, access_token);
}

pub(crate) fn publish_committed_connect_issuer(
    directory: &File,
    chain: &str,
    access_token: Option<&str>,
) {
    use std::io::Read;

    let current = CStr::from_bytes_with_nul(b"qa-connect-issuer-current.json\0")
        .expect("the receipt name is NUL terminated");
    let invalidate = || {
        if let Err(error) = unlink_at(directory, current) {
            if error.kind() != io::ErrorKind::NotFound {
                tracing::warn!(%error, "Unable to invalidate the QA Connect credential issuer");
            }
        }
    };
    let Some(token) = access_token.filter(|token| !token.is_empty()) else {
        invalidate();
        return;
    };
    let token_sha256 = sha256::Hash::hash(token.as_bytes()).to_string();
    let name = CString::new(format!("qa-connect-issuer-{token_sha256}.json"))
        .expect("SHA-256 hex cannot contain a NUL");
    let read_proof = || -> io::Result<serde_json::Value> {
        let file = open_at(directory, &name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
        let metadata = file.metadata()?;
        // SAFETY: geteuid takes no arguments and borrows no data.
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.nlink() != 1
            || metadata.mode() & 0o777 != 0o600
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut bytes = Vec::new();
        file.take(1025).read_to_end(&mut bytes)?;
        if bytes.len() > 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(serde_json::from_slice(&bytes)?)
    };
    let expected = serde_json::json!({
        "version": 1,
        "chain": chain,
        "origin": "https://api.coincube.io",
        "token_sha256": token_sha256,
    });
    if matches!(read_proof(), Ok(issued) if issued == expected) {
        if let Err(error) = write_receipt_at(directory, current, &expected) {
            tracing::warn!(%error, "Unable to publish the active QA Connect credential issuer");
            invalidate();
        }
    } else {
        invalidate();
    }
}

const ROOT_WIDGET: &str = "qa.recovery.public_layout";
pub(crate) const INTERVAL: std::time::Duration = std::time::Duration::from_millis(400);

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Unavailable,
    ColdcardAdvisory,
    BitboxAdvisory,
    Launcher,
    ChooseTestnet,
    NetworkMenu,
    Preferences,
    RestoreHub,
    RestoreKitFile,
    RestoreConnectSignIn,
    RestoreConnectSignedIn,
    RestoreConnectKit,
    RestoreKitPassword,
    RestoreKitOpened,
    RestorePinSetup,
    RestoreSpendExport,
    CreateForm,
    CreateBackupChoice,
    CreateKitIntro,
    CreateKitPassword,
    CreateKitFile,
    CreateKitDone,
}

impl Stage {
    fn selectors(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Unavailable
            | Self::RestoreConnectSignIn
            | Self::RestoreConnectKit
            | Self::RestoreKitPassword
            | Self::RestoreKitOpened
            | Self::RestorePinSetup
            | Self::RestoreSpendExport => &[],
            Self::RestoreConnectSignedIn => &[(
                crate::gui::settings_sheet::CLOSE_ID,
                "restore_connect_close",
            )],
            Self::ColdcardAdvisory | Self::BitboxAdvisory => &[(
                "tenshu.launcher.advisory.acknowledge",
                "acknowledge_advisory",
            )],
            Self::Launcher => &[
                ("tenshu.launcher.catalog:control:create", "create_cube"),
                ("tenshu.launcher.catalog:control:import", "open_restore"),
            ],
            Self::ChooseTestnet => &[
                (
                    "tenshu.launcher.catalog:control:settings",
                    "open_preferences",
                ),
                (
                    "tenshu.launcher.catalog:control:network",
                    "open_network_menu",
                ),
            ],
            Self::NetworkMenu => &[
                ("tenshu.launcher.network.Testnet4", "select_testnet4"),
                (
                    "tenshu.launcher.network.BitcoinBlake2bTestnet4",
                    "select_blake2b_testnet4",
                ),
            ],
            Self::Preferences => &[
                (crate::gui::settings_sheet::CLOSE_ID, "close_preferences"),
                (
                    const { crate::gui::settings_sheet::Section::Developer.action_id() },
                    "developer_section",
                ),
                ("tenshu.preferences.developer-mode", "developer_mode"),
                ("tenshu.preferences.bitcoin-blake2b-beta", "blake2b_beta"),
            ],
            Self::RestoreKitFile => &[(
                crate::home::QA_RESTORE_KIT_FILE_CHOOSE_ID,
                "choose_kit_file",
            )],
            Self::RestoreHub => &[
                ("tenshu.restore:start:kit-file", "restore_kit_file"),
                ("tenshu.restore:start:kit", "restore_kit_connect"),
                ("tenshu.restore:advanced", "advanced_restore"),
            ],
            Self::CreateForm => &[
                ("tenshu.create:close", "close_create"),
                ("tenshu.create:import-or-restore", "restore_instead"),
                ("tenshu.create:cube-submit", "submit_create"),
                (crate::home::CREATE_NAME_ID, "create_name"),
                (crate::home::CREATE_PIN_ENTRY_IDS[0], "create_pin_0"),
                (crate::home::CREATE_PIN_ENTRY_IDS[1], "create_pin_1"),
                (crate::home::CREATE_PIN_ENTRY_IDS[2], "create_pin_2"),
                (crate::home::CREATE_PIN_ENTRY_IDS[3], "create_pin_3"),
                (
                    crate::home::CREATE_PIN_CONFIRM_IDS[0],
                    "create_pin_confirm_0",
                ),
                (
                    crate::home::CREATE_PIN_CONFIRM_IDS[1],
                    "create_pin_confirm_1",
                ),
                (
                    crate::home::CREATE_PIN_CONFIRM_IDS[2],
                    "create_pin_confirm_2",
                ),
                (
                    crate::home::CREATE_PIN_CONFIRM_IDS[3],
                    "create_pin_confirm_3",
                ),
            ],
            Self::CreateKitIntro | Self::CreateKitDone => {
                &[(crate::home::kit_step::KIT_PRIMARY_ID, "create_kit_continue")]
            }
            Self::CreateKitPassword => &[
                (
                    crate::home::kit_step::KIT_PASSWORD_ID,
                    "create_kit_password",
                ),
                (crate::home::kit_step::KIT_CONFIRM_ID, "create_kit_confirm"),
                (crate::home::kit_step::KIT_PRIMARY_ID, "create_kit_continue"),
            ],
            Self::CreateKitFile => &[
                (crate::home::kit_step::KIT_FILE_ID, "create_kit_save"),
                (crate::home::kit_step::KIT_PRIMARY_ID, "create_kit_continue"),
            ],
            Self::CreateBackupChoice => &[("tenshu.create:backup-kit", "back_up_recovery_kit")],
        }
    }
}

/// Opt-in is accepted before the app can open a default wallet directory.
/// A caller may observe only a new owner-only profile using the Testnet4 launch argument.
pub fn bootstrap(args: &[String]) -> Result<(), &'static str> {
    let qa_only = option_env!("COINCUBE_QA_PUBLIC_CONTROL_BUILD") == Some("1");
    let opted_in = std::env::var("COINCUBE_QA_PUBLIC_CONTROLS").as_deref() == Ok("1");
    if !qa_only && !opted_in {
        return Ok(());
    }
    if !qa_only || !opted_in {
        return Err("QA public controls require their dedicated build and isolated session");
    }
    let [_, datadir, profile, chain] = args else {
        return Err("QA public controls require a new private Testnet4 profile");
    };
    if datadir != "--datadir" || chain != "--testnet4" {
        return Err("QA public controls require a new private Testnet4 profile");
    }
    let path = Path::new(profile);
    const INVALID: &str = "QA public controls require a new private Testnet4 profile";
    let root = path.parent().ok_or(INVALID)?;
    if path.canonicalize().ok().as_deref() != Some(path) {
        return Err(INVALID);
    }
    let root_directory = open_directory(root).map_err(|_| INVALID)?;
    let name = CString::new(path.file_name().ok_or(INVALID)?.as_bytes()).map_err(|_| INVALID)?;
    let profile_directory =
        open_at(&root_directory, &name, DIRECTORY_FLAGS, 0).map_err(|_| INVALID)?;
    if !private_directory(&root_directory)
        || !private_directory(&profile_directory)
        || !directory_is_empty(&profile_directory).is_ok_and(|empty| empty)
    {
        return Err(INVALID);
    }
    // Both QA profiles under the same run root can use its own Connect
    // session. Normal development and release sessions are outside this scope.
    SESSION
        .set(Session::new(path, root, profile_directory, root_directory))
        .map_err(|_| "QA public controls are already bound")
}

/// Use the dialog's returned path to authorize a new file in the retained
/// restored case only. A misdirected or replacement save cannot write a PSBT.
pub(crate) fn export_restored_spend(path: &Path, psbt: &[u8]) -> Option<io::Result<()>> {
    let session = SESSION.get()?;
    Some((|| {
        if session.profile.file_name().and_then(|name| name.to_str()) != Some("restored") {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let root = session
            .profile
            .parent()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        write_restored_spend(&session.case_directory, root, path, psbt)
    })())
}

fn write_restored_spend(directory: &File, root: &Path, path: &Path, psbt: &[u8]) -> io::Result<()> {
    let filename = CStr::from_bytes_with_nul(b"gui-signed.psbt\0").expect("static export name");
    write_case_artifact(directory, root, path, filename, psbt)
}

const INITIAL_KIT_NAME: &str = "gui-initial.cubekit";

pub(crate) fn initial_kit_filename() -> Option<&'static str> {
    let session = SESSION.get()?;
    (session.profile.file_name()?.to_str()? == "original"
        && session.profile.parent()?.file_name()?.to_str()? == "testnet4")
        .then_some(INITIAL_KIT_NAME)
}

pub(crate) fn export_initial_kit(path: &Path, bytes: &[u8]) -> io::Result<()> {
    initial_kit_filename().ok_or(io::ErrorKind::PermissionDenied)?;
    let session = SESSION.get().ok_or(io::ErrorKind::PermissionDenied)?;
    let root = session
        .profile
        .parent()
        .ok_or(io::ErrorKind::PermissionDenied)?;
    let filename = CString::new(INITIAL_KIT_NAME).expect("static kit name");
    write_case_artifact(&session.case_directory, root, path, &filename, bytes)
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum CreationCredential {
    Pin,
    RecoveryPassword,
}

pub(crate) fn retain_creation_credential(
    cube: uuid::Uuid,
    role: CreationCredential,
    secret: &[u8],
) -> Option<bool> {
    use crate::services::unlock::device_secret::integration;
    initial_kit_filename()?;
    let session = SESSION.get()?;
    let root = session.profile.parent()?;
    let role = match role {
        CreationCredential::Pin if secret.len() == 4 && secret.iter().all(u8::is_ascii_digit) => {
            "pin"
        }
        CreationCredential::RecoveryPassword if !secret.is_empty() => "recovery-password",
        _ => return Some(false),
    };
    let account = sha256::Hash::hash(
        format!("coincube-qa-original-v1:{}:{cube}:{role}", root.display()).as_bytes(),
    );
    let account = account.to_string();
    Some(
        integration::add(&account, secret).is_ok()
            && integration::verify(&account).is_ok()
            && integration::load(&account)
                .ok()
                .flatten()
                .is_some_and(|stored| stored.as_slice() == secret),
    )
}

fn write_case_artifact(
    directory: &File,
    root: &Path,
    path: &Path,
    filename: &CStr,
    bytes: &[u8],
) -> io::Result<()> {
    let visible_name = std::ffi::OsStr::from_bytes(filename.to_bytes());
    if path != root.join(visible_name) || !private_directory(directory) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let visible = open_directory(root)?.metadata()?;
    let retained = directory.metadata()?;
    if (visible.dev(), visible.ino()) != (retained.dev(), retained.ino()) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    publish_case_artifact(directory, filename, |file| file.write_all(bytes))
}

fn publish_case_artifact(
    directory: &File,
    filename: &CStr,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let staging = CString::new(format!(".qa-recovery-export-{}", uuid::Uuid::new_v4()))
        .map_err(io::Error::other)?;
    let mut file = open_at(
        directory,
        &staging,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?;
    let result = (|| {
        write(&mut file)?;
        file.sync_all()?;
        let dir = directory.as_raw_fd();
        // SAFETY: the names and retained directory descriptor are live.
        // RENAME_EXCL publishes a complete file without replacing a target.
        if unsafe {
            libc::renameatx_np(
                dir,
                staging.as_ptr(),
                dir,
                filename.as_ptr(),
                libc::RENAME_EXCL,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = unlink_at(directory, &staging);
    }
    result
}

pub(crate) fn active() -> bool {
    SESSION.get().is_some()
}

pub(crate) fn title() -> Option<&'static str> {
    SESSION.get().map(|session| session.title.as_str())
}

#[cfg(not(test))]
pub(crate) fn connect_service() -> Option<&'static str> {
    SESSION
        .get()
        .map(|session| session.connect_service.as_str())
}

#[cfg(not(test))]
pub(crate) fn buy_sell_service() -> Option<&'static str> {
    SESSION
        .get()
        .map(|session| session.buy_sell_service.as_str())
}

pub(crate) fn view<'a, M: 'a>(content: Element<'a, M>) -> Element<'a, M> {
    iced::widget::container(content)
        .id(Id::new(ROOT_WIDGET))
        .width(iced::Length::Fill)
        .height(iced::Length::Fill)
        .into()
}

#[derive(Clone, Copy, Debug, Serialize)]
struct Bounds {
    x: f32,
    y: f32,
    width: f32,
    height: f32,
}

impl From<Rectangle> for Bounds {
    fn from(value: Rectangle) -> Self {
        Self {
            x: value.x,
            y: value.y,
            width: value.width,
            height: value.height,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct Control {
    bounds: Bounds,
    focused: bool,
}

/// Public proof of the selected full kit. Neither credentials nor the raw AX tree
/// are collected. The widget id is only used by the native layout operation.
#[derive(Clone, Debug, Serialize)]
pub struct KitRestore {
    instance: u64,
    cube_sha256: String,
    file_sha256: Option<String>,
    connect_kit_sha256: Option<String>,
    password_empty: Option<bool>,
    #[serde(skip)]
    input: Option<Id>,
    #[serde(skip)]
    continue_button: Option<Id>,
}

fn is_canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|uuid| uuid.to_string() == value)
}

fn is_canonical_connect_id(value: &str) -> bool {
    value
        .parse::<u64>()
        .ok()
        .filter(|&id| id > 0)
        .is_some_and(|id| id.to_string() == value)
}

impl KitRestore {
    pub(crate) fn new(
        instance: u64,
        cube: &str,
        file_sha256: Option<String>,
        connect_kit_sha256: Option<String>,
        input: Option<(String, bool)>,
    ) -> Option<Self> {
        let allow_connect_id =
            file_sha256.is_some() && connect_kit_sha256.is_none() && input.is_some();
        if !(is_canonical_uuid(cube) || (allow_connect_id && is_canonical_connect_id(cube))) {
            return None;
        }
        let (input, password_empty) = match input {
            Some((id, empty)) => (Some(Id::from(id)), Some(empty)),
            None => (None, None),
        };
        Some(Self {
            instance,
            cube_sha256: sha256::Hash::hash(cube.as_bytes()).to_string(),
            file_sha256,
            connect_kit_sha256,
            password_empty,
            input,
            continue_button: None,
        })
    }

    pub(crate) fn with_continue(mut self, id: String) -> Self {
        if self.input.is_none() {
            self.continue_button = Some(Id::from(id));
        }
        self
    }

    pub(crate) fn stage(&self) -> Stage {
        if self.input.is_some() {
            Stage::RestoreKitPassword
        } else {
            Stage::RestoreKitOpened
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct SpendExport {
    cube_sha256: String,
    unsigned_txid: String,
    #[serde(skip)]
    button: Id,
}

impl SpendExport {
    pub(crate) fn new(cube: &str, unsigned_txid: String, button: Id) -> Option<Self> {
        let session = SESSION.get()?;
        if session.profile.file_name()?.to_str()? != "restored" {
            return None;
        }
        if !is_canonical_uuid(cube) {
            return None;
        }
        Some(Self {
            cube_sha256: sha256::Hash::hash(cube.as_bytes()).to_string(),
            unsigned_txid,
            button,
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Layout {
    stage: Stage,
    #[serde(skip)]
    captured_unix_ms: u64,
    scale: f32,
    bounds: Option<Bounds>,
    advisory_viewport: Option<Bounds>,
    controls: BTreeMap<&'static str, Control>,
    developer_mode: Option<bool>,
    blake2b_beta: Option<bool>,
    chain: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kit_restore: Option<KitRestore>,
    #[serde(skip_serializing_if = "Option::is_none")]
    restore_pin_cube_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spend_export: Option<SpendExport>,
    ambiguous: bool,
}

struct Collect {
    layout: Layout,
    offset: Vector,
    clip: Option<Rectangle>,
    next_scroll: Option<(Vector, Option<Rectangle>)>,
}

impl Collect {
    fn new(
        stage: Stage,
        scale: f32,
        preferences: Option<(bool, bool)>,
        chain: Option<&'static str>,
    ) -> Self {
        Self {
            layout: Layout {
                stage,
                captured_unix_ms: 0,
                scale,
                bounds: None,
                advisory_viewport: None,
                controls: BTreeMap::new(),
                developer_mode: preferences.map(|value| value.0),
                blake2b_beta: preferences.map(|value| value.1),
                chain,
                kit_restore: None,
                restore_pin_cube_sha256: None,
                spend_export: None,
                ambiguous: false,
            },
            offset: Vector::ZERO,
            clip: None,
            next_scroll: None,
        }
    }
}

impl Operation<Layout> for Collect {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<Layout>)) {
        let prior = (self.offset, self.clip);
        if let Some((offset, clip)) = self.next_scroll.take() {
            self.offset = offset;
            self.clip = clip;
        }
        operate(self);
        (self.offset, self.clip) = prior;
    }

    fn container(&mut self, id: Option<&Id>, bounds: Rectangle) {
        if id == Some(&Id::new(ROOT_WIDGET)) {
            self.layout.ambiguous |= self.layout.bounds.replace(bounds.into()).is_some();
            self.clip = Some(bounds);
        }
        let role = match self.layout.stage {
            Stage::CreateForm if id == Some(&Id::new(crate::home::CREATE_PIN_MODE_ID)) => {
                "create_pin_mode"
            }
            Stage::CreateKitPassword if id == Some(&Id::new(crate::home::kit_step::KIT_ACK_ID)) => {
                "create_kit_ack"
            }
            _ => return,
        };
        let full_bounds = bounds + self.offset;
        if self.clip.and_then(|clip| clip.intersection(&full_bounds)) == Some(full_bounds) {
            let control = Control {
                bounds: full_bounds.into(),
                focused: false,
            };
            self.layout.ambiguous |= self.layout.controls.insert(role, control).is_some();
        }
    }

    fn scrollable(
        &mut self,
        id: Option<&Id>,
        bounds: Rectangle,
        _: Rectangle,
        translation: Vector,
        _: &mut dyn operation::Scrollable,
    ) {
        let visible = self
            .clip
            .and_then(|clip| clip.intersection(&(bounds + self.offset)));
        if matches!(
            self.layout.stage,
            Stage::ColdcardAdvisory | Stage::BitboxAdvisory
        ) && id == Some(&Id::new("tenshu.launcher.advisory.scroll"))
        {
            self.layout.advisory_viewport = visible.map(Into::into);
        }
        self.next_scroll = Some((self.offset - translation, visible));
    }

    fn focusable(
        &mut self,
        id: Option<&Id>,
        bounds: Rectangle,
        state: &mut dyn operation::Focusable,
    ) {
        let protected_role = self.layout.kit_restore.as_ref().and_then(|kit| match id {
            Some(id) if kit.input.as_ref() == Some(id) => Some("restore_kit_password"),
            Some(id) if kit.continue_button.as_ref() == Some(id) => Some("restore_kit_continue"),
            _ => None,
        });
        let protected_role = protected_role.or_else(|| {
            self.layout
                .spend_export
                .as_ref()
                .filter(|spend| id == Some(&spend.button))
                .map(|_| "restore_spend_export")
        });
        let role = if let Some(role) = protected_role {
            role
        } else {
            let Some((_, role)) = self
                .layout
                .stage
                .selectors()
                .iter()
                .find(|(selector, _)| id == Some(&Id::new(selector)))
            else {
                return;
            };
            *role
        };
        let full_bounds = bounds + self.offset;
        let Some(visible) = self.clip.and_then(|clip| clip.intersection(&full_bounds)) else {
            return;
        };
        if protected_role.is_some() && visible != full_bounds {
            return;
        }
        let control = Control {
            bounds: visible.into(),
            focused: state.is_focused(),
        };
        self.layout.ambiguous |= self.layout.controls.insert(role, control).is_some();
    }

    fn finish(&self) -> operation::Outcome<Layout> {
        let Ok(captured_unix_ms) = unix_ms() else {
            return operation::Outcome::None;
        };
        let mut layout = self.layout.clone();
        layout.captured_unix_ms = captured_unix_ms;
        if layout.ambiguous || layout.bounds.is_none() {
            layout.controls.clear();
        }
        operation::Outcome::Some(layout)
    }
}

pub(crate) fn collect(
    stage: Stage,
    scale: f32,
    preferences: Option<(bool, bool)>,
    chain: Option<&'static str>,
    kit_restore: Option<KitRestore>,
    restore_pin_cube: Option<&str>,
    spend_export: Option<SpendExport>,
) -> Task<Layout> {
    let mut operation = Collect::new(stage, scale, preferences, chain);
    operation.layout.kit_restore = kit_restore;
    operation.layout.restore_pin_cube_sha256 = restore_pin_cube
        .filter(|cube| is_canonical_uuid(cube))
        .map(|cube| sha256::Hash::hash(cube.as_bytes()).to_string());
    operation.layout.spend_export = spend_export;
    iced_runtime::task::widget(operation)
}

fn has_public_activation_surface(layout: &Layout) -> bool {
    let Some(window) = &layout.bounds else {
        return false;
    };
    let valid_window = window.width.is_finite()
        && window.height.is_finite()
        && window.width > 0.0
        && window.height > 0.0;
    let scrollable_advisory = matches!(
        layout.stage,
        Stage::ColdcardAdvisory | Stage::BitboxAdvisory
    ) && layout.advisory_viewport.as_ref().is_some_and(|viewport| {
        viewport.width > 0.0
            && viewport.height > 0.0
            && viewport.x >= window.x
            && viewport.y >= window.y
            && viewport.x + viewport.width <= window.x + window.width
            && viewport.y + viewport.height <= window.y + window.height
    });
    !layout.ambiguous && valid_window && (!layout.controls.is_empty() || scrollable_advisory)
}

fn fresh_bound_activation_requested(directory: &File, request: &CStr) -> bool {
    let Ok(info) = open_at(directory, request, libc::O_RDONLY | libc::O_NONBLOCK, 0)
        .and_then(|file| file.metadata())
    else {
        return false;
    };
    // SAFETY: geteuid does not borrow data.
    let owner = unsafe { libc::geteuid() };
    info.is_file()
        && info.uid() == owner
        && info.permissions().mode() & 0o777 == 0o600
        && info.nlink() == 1
        && info.len() == 0
        && info.modified().is_ok_and(|mtime| {
            mtime
                .elapsed()
                .is_ok_and(|age| age <= std::time::Duration::from_secs(2))
        })
}

fn matches_bundle_executable(actual: &Path, expected: &Path) -> bool {
    actual.canonicalize().is_ok_and(|path| path == expected)
}

/// A normal LaunchServices reopen can activate an already-running app when
/// an in-process cooperative request cannot. Only this private QA bundle may
/// be reopened, and the control driver independently verifies foreground.
fn reopen_bound_app(session: &'static Session) {
    let Some(bundle) = session
        .profile
        .parent()
        .map(|root| root.join("COINCUBE QA Controls.app"))
    else {
        return;
    };
    let expected_executable = bundle.join("Contents/MacOS/qa-coincube-controls");
    let Ok(request) = CString::new(format!("qa-recovery-focus-{}", session.boot_id)) else {
        return;
    };
    if !std::env::current_exe()
        .is_ok_and(|path| matches_bundle_executable(&path, &expected_executable))
        || !fresh_bound_activation_requested(&session.profile_directory, &request)
        || session.reopen_in_progress.swap(true, Ordering::Relaxed)
    {
        return;
    }
    if unlink_at(&session.profile_directory, &request).is_err()
        || std::thread::Builder::new()
            .name("qa-launchservices-reopen".into())
            .spawn(move || {
                let _ = Command::new("/usr/bin/open")
                    .arg("-a")
                    .arg(bundle)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                session.reopen_in_progress.store(false, Ordering::Relaxed);
            })
            .is_err()
    {
        session.reopen_in_progress.store(false, Ordering::Relaxed);
    }
}

/// Request activation after the fixture's first visible layout has rendered.
fn request_initial_activation(session: &'static Session, layout: &Layout) {
    use objc2::runtime::AnyObject;
    use objc2::{class, msg_send, sel, MainThreadMarker};

    if !has_public_activation_surface(layout) || MainThreadMarker::new().is_none() {
        return;
    }
    let at_startup = !session.activation_requested.swap(true, Ordering::Relaxed);
    if !at_startup {
        reopen_bound_app(session);
        return;
    }
    if crate::app::settings::system_accessibility::owns_foreground() {
        return;
    }
    // SAFETY: AppKit is accessed on the main thread. The shared application
    // belongs to this already-admitted QA process. Activation is a request,
    // and neither this call nor its return value authorizes input.
    unsafe {
        let app: *mut AnyObject = msg_send![class!(NSApplication), sharedApplication];
        if app.is_null() {
            return;
        }
        let modern: bool = msg_send![app, respondsToSelector: sel!(activate)];
        if modern {
            let (): () = msg_send![app, activate];
        } else {
            let (): () = msg_send![app, activateIgnoringOtherApps: false];
        }
    }
}

fn unix_ms() -> io::Result<u64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    u64::try_from(now.as_millis()).map_err(io::Error::other)
}

pub(crate) fn publish(layout: Layout) -> std::io::Result<()> {
    #[derive(Serialize)]
    struct Receipt {
        version: u8,
        pid: u32,
        sequence: u64,
        boot_id: uuid::Uuid,
        written_unix_ms: u64,
        captured_unix_ms: u64,
        owns_foreground: bool,
        layout: Layout,
    }

    let Some(session) = SESSION.get() else {
        return Ok(());
    };
    request_initial_activation(session, &layout);
    let owns_foreground = crate::app::settings::system_accessibility::owns_foreground();
    let written_unix_ms = unix_ms()?;
    let receipt = Receipt {
        version: 1,
        pid: std::process::id(),
        sequence: SEQUENCE.fetch_add(1, Ordering::Relaxed),
        boot_id: session.boot_id,
        written_unix_ms,
        captured_unix_ms: layout.captured_unix_ms,
        owns_foreground,
        layout,
    };
    write_receipt(&session.profile_directory, &receipt)
}

#[cfg(test)]
pub(crate) async fn mapped_roles<M>(stage: Stage, element: Element<'_, M>) -> Vec<&'static str> {
    use iced::advanced::{layout, renderer::Headless, widget::Tree, Layout as WidgetLayout};
    let mut element = view(element);
    let renderer = <iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        iced::Pixels(14.0),
        Some("tiny-skia"),
    )
    .await
    .expect("software renderer");
    let mut tree = Tree::new(element.as_widget());
    let node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1024.0, 768.0)),
    );
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut collect = operation::map(Collect::new(stage, 1.0, None, None), move |layout| {
        sender.send(layout).expect("layout receiver");
    });
    element
        .as_widget_mut()
        .operate(&mut tree, WidgetLayout::new(&node), &renderer, &mut collect);
    assert!(matches!(collect.finish(), operation::Outcome::Some(())));
    receiver
        .try_recv()
        .expect("mapped live layout")
        .controls
        .into_keys()
        .collect()
}

#[cfg(test)]
#[test]
fn connect_service_cannot_collide_with_a_personal_or_other_run_session() {
    let first_root = Path::new("/private/tmp/example-qa-run-one");
    let second_root = Path::new("/private/tmp/example-qa-run-two");
    let directory = tempfile::tempdir().unwrap();
    let opened = File::open(directory.path()).unwrap();
    let original = Session::new(
        &first_root.join("original"),
        first_root,
        opened.try_clone().unwrap(),
        opened.try_clone().unwrap(),
    );
    let restored = Session::new(
        &first_root.join("restore"),
        first_root,
        opened.try_clone().unwrap(),
        opened.try_clone().unwrap(),
    );
    let unrelated = Session::new(
        &second_root.join("original"),
        second_root,
        opened.try_clone().unwrap(),
        opened,
    );
    assert_eq!(original.connect_service, restored.connect_service);
    assert_eq!(original.buy_sell_service, restored.buy_sell_service);
    assert_ne!(original.buy_sell_service, unrelated.buy_sell_service);
    assert_ne!(original.buy_sell_service, original.connect_service);
    assert!(original
        .buy_sell_service
        .starts_with("io.coincube.desktop.qa.buysell."));
    assert_ne!(original.connect_service, unrelated.connect_service);
    assert!(original
        .connect_service
        .starts_with("io.coincube.desktop.qa.connect."));
}

#[cfg(test)]
#[test]
fn a_clipped_advisory_can_request_activation_before_its_button_is_visible() {
    let surface = Bounds {
        x: 0.0,
        y: 0.0,
        width: 480.0,
        height: 320.0,
    };
    let mut layout = Collect::new(Stage::BitboxAdvisory, 1.0, None, None).layout;
    layout.bounds = Some(surface.clone());
    assert!(!has_public_activation_surface(&layout));

    layout.advisory_viewport = Some(surface);
    assert!(layout.controls.is_empty());
    assert!(has_public_activation_surface(&layout));

    layout.ambiguous = true;
    assert!(!has_public_activation_surface(&layout));
    layout.ambiguous = false;
    layout.stage = Stage::Unavailable;
    assert!(!has_public_activation_surface(&layout));
}

#[cfg(test)]
#[test]
fn binding_activation_requires_a_private_file_for_this_boot() {
    use std::os::unix::fs::{symlink, OpenOptionsExt};

    let directory = tempfile::tempdir().unwrap();
    let opened = File::open(directory.path()).unwrap();
    let session = Session::new(
        directory.path(),
        directory.path(),
        opened.try_clone().unwrap(),
        opened,
    );
    let name = format!("qa-recovery-focus-{}", session.boot_id);
    let request = directory.path().join(&name);
    let relative = CString::new(name).unwrap();
    let other = directory.path().join("other-request");
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&other)
        .unwrap();
    assert!(!fresh_bound_activation_requested(
        &session.profile_directory,
        &relative
    ));

    symlink(&other, &request).unwrap();
    assert!(!fresh_bound_activation_requested(
        &session.profile_directory,
        &relative
    ));
    fs::remove_file(&request).unwrap();

    fs::rename(&other, &request).unwrap();
    assert!(fresh_bound_activation_requested(
        &session.profile_directory,
        &relative
    ));
    fs::set_permissions(&request, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!fresh_bound_activation_requested(
        &session.profile_directory,
        &relative
    ));
}

#[cfg(test)]
#[test]
fn admission_checks_the_retained_directory_for_entries() {
    let root = tempfile::tempdir().unwrap();
    let profile = root.path().join("profile");
    fs::create_dir(&profile).unwrap();
    let directory = File::open(&profile).unwrap();
    assert!(directory_is_empty(&directory).unwrap());

    fs::write(profile.join("prior-fixture"), "test data").unwrap();
    fs::rename(&profile, root.path().join("retained")).unwrap();
    fs::create_dir(&profile).unwrap();

    assert!(!directory_is_empty(&directory).unwrap());
    assert!(directory_is_empty(&File::open(&profile).unwrap()).unwrap());
}

#[cfg(test)]
#[test]
fn receipt_stays_in_the_admitted_directory_after_a_path_replacement() {
    let root = tempfile::tempdir().unwrap();
    let profile = root.path().join("profile");
    let retained = root.path().join("retained");
    let other = root.path().join("other");
    fs::create_dir(&profile).unwrap();
    fs::create_dir(&other).unwrap();
    let directory = File::open(&profile).unwrap();
    let other_receipt = other.join("qa-public-recovery-controls.json");
    fs::write(&other_receipt, "unrelated content").unwrap();
    fs::rename(&profile, &retained).unwrap();
    std::os::unix::fs::symlink(&other, &profile).unwrap();

    write_receipt(&directory, &serde_json::json!({"sequence": 13})).unwrap();
    assert_eq!(
        fs::read_to_string(other_receipt).unwrap(),
        "unrelated content"
    );
    assert_eq!(
        fs::read_to_string(retained.join("qa-public-recovery-controls.json")).unwrap(),
        r#"{"sequence":13}"#
    );
}

#[cfg(test)]
#[test]
fn reopen_allows_a_path_alias_for_the_exact_executable_only() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let expected = root.join("expected");
    let unrelated = root.join("unrelated");
    let alias = root.join("alias");
    fs::write(&expected, "fixture executable").unwrap();
    fs::write(&unrelated, "other executable").unwrap();
    std::os::unix::fs::symlink(&expected, &alias).unwrap();
    assert!(matches_bundle_executable(&alias, &expected));
    assert!(!matches_bundle_executable(&unrelated, &expected));
}

#[cfg(test)]
#[test]
fn protected_issuer_pointer_changes_only_for_the_committed_token() {
    let root = tempfile::tempdir().unwrap();
    let directory = File::open(root.path()).unwrap();
    let active = root.path().join("qa-connect-issuer-current.json");
    let issue = |token: &str, chain: &str| {
        let token_sha256 = sha256::Hash::hash(token.as_bytes()).to_string();
        let name = CString::new(format!("qa-connect-issuer-{token_sha256}.json")).unwrap();
        let receipt = serde_json::json!({
            "version": 1,
            "chain": chain,
            "origin": "https://api.coincube.io",
            "token_sha256": token_sha256,
        });
        write_receipt_at(&directory, &name, &receipt).unwrap();
        receipt
    };
    let read_active =
        || serde_json::from_slice::<serde_json::Value>(&fs::read(&active).unwrap()).unwrap();

    let first = issue("public-test-token-one", "testnet4");
    assert!(!active.exists());
    publish_committed_connect_issuer(&directory, "testnet4", Some("public-test-token-one"));
    assert_eq!(read_active(), first);

    let next = issue("public-test-token-two", "testnet4");
    assert_eq!(read_active(), first);
    publish_committed_connect_issuer(&directory, "testnet4", Some("public-test-token-one"));
    assert_eq!(read_active(), first);
    publish_committed_connect_issuer(&directory, "testnet4", Some("public-test-token-two"));
    assert_eq!(read_active(), next);

    publish_committed_connect_issuer(
        &directory,
        "bitcoin-blake2b-testnet4",
        Some("public-test-token-two"),
    );
    assert!(!active.exists());
}

#[cfg(test)]
#[test]
fn protected_spend_writer_refuses_a_wrong_or_replaced_save_directory() {
    let workspace = tempfile::tempdir().unwrap();
    let workspace = workspace.path().canonicalize().unwrap();
    let root = workspace.join("approved");
    let other = workspace.join("different");
    for path in [&root, &other] {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let directory = File::open(&root).unwrap();
    let rejected = other.join("gui-signed.psbt");
    assert!(write_restored_spend(&directory, &root, &rejected, b"private fixture").is_err());
    assert!(!rejected.exists());

    let target = root.join("gui-signed.psbt");
    write_restored_spend(&directory, &root, &target, b"private fixture").unwrap();
    assert_eq!(target.metadata().unwrap().mode() & 0o777, 0o600);
    assert!(write_restored_spend(&directory, &root, &target, b"replacement").is_err());
    assert_eq!(fs::read(&target).unwrap(), b"private fixture");

    fs::rename(&root, workspace.join("retained")).unwrap();
    fs::rename(&other, &root).unwrap();
    assert!(write_restored_spend(&directory, &root, &target, b"replacement").is_err());
    assert!(!target.exists());
}

#[cfg(test)]
#[test]
fn protected_case_artifact_can_retry_after_a_partial_write() {
    let root = tempfile::tempdir().unwrap();
    let directory = File::open(root.path()).unwrap();
    let filename = CString::new(INITIAL_KIT_NAME).unwrap();
    let path = root.path().join(INITIAL_KIT_NAME);

    let failure = publish_case_artifact(&directory, &filename, |file| {
        file.write_all(b"partial fixture")?;
        Err(io::Error::other("simulated write failure"))
    });

    assert!(failure.is_err());
    assert!(!path.exists());
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);

    publish_case_artifact(&directory, &filename, |file| {
        file.write_all(b"complete fixture")
    })
    .unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"complete fixture");
    assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
}

#[cfg(test)]
#[test]
fn kit_restore_allows_decimal_connect_id_only_for_file_password_stage() {
    let uuid = "0e2b7d0a-3f5c-4a67-9d1e-2b6c8f4a1d33";
    let file_hash = Some("a".repeat(64));
    let input = Some(("password-input".to_string(), true));

    // File password step accepts canonical UUID and canonical positive decimal Connect id.
    let from_connect = KitRestore::new(1, "42", file_hash.clone(), None, input.clone()).unwrap();
    assert_eq!(
        from_connect.cube_sha256,
        sha256::Hash::hash(b"42").to_string()
    );
    assert!(KitRestore::new(1, uuid, file_hash.clone(), None, input.clone()).is_some());
    for invalid in ["", "0", "042", "+42", "-1", "42 ", "not-a-uuid"] {
        assert!(
            KitRestore::new(1, invalid, file_hash.clone(), None, input.clone()).is_none(),
            "unexpectedly accepted {:?}",
            invalid
        );
    }

    // Opened file step (input = None) and Connect restore (file_sha256 = None or connect_kit_sha256 = Some) require a canonical UUID.
    assert!(KitRestore::new(1, "42", file_hash.clone(), None, None).is_none());
    assert!(KitRestore::new(
        1,
        "42",
        file_hash.clone(),
        Some("b".repeat(64)),
        input.clone()
    )
    .is_none());
    assert!(KitRestore::new(1, uuid, file_hash, None, None).is_some());
    assert!(KitRestore::new(1, "42", None, None, input).is_none());
    assert!(KitRestore::new(1, "42", None, Some("b".repeat(64)), None).is_none());
    assert!(KitRestore::new(1, uuid, None, Some("b".repeat(64)), None).is_some());
}
