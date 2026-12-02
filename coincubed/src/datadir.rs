use std::io;
#[cfg(unix)]
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// File inside the datadir that publishes the live RPC socket path.
///
/// The socket itself stays in a private per-daemon temp directory so the path
/// fits `sun_path`. Its directory name is random and written here at startup,
/// so a client does not have to guess a hash of the datadir and another user
/// cannot squat a predictable name in `/tmp`.
pub const RPC_SOCKET_RECORD: &str = "rpc.socket";

#[cfg(unix)]
const MAX_SUN_PATH: usize = 104;

/// Verify that the peer on a connected Unix domain socket has the expected UID.
///
/// Uses `SO_PEERCRED` on Linux and `getpeereid` on macOS/BSD. Fails closed with
/// `PermissionDenied` on Unix platforms without peer-credential support.
#[cfg(unix)]
pub(crate) fn verify_peer_uid(
    stream: &std::os::unix::net::UnixStream,
    expected_uid: libc::uid_t,
) -> io::Result<()> {
    let actual = peer_uid(stream)?;
    if actual != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unix socket peer uid mismatch",
        ));
    }
    Ok(())
}

/// Verify that the peer on a connected Unix domain socket has our effective UID.
#[cfg(unix)]
pub fn verify_peer_euid(stream: &std::os::unix::net::UnixStream) -> io::Result<()> {
    // SAFETY: POSIX geteuid has no arguments or memory ownership.
    verify_peer_uid(stream, unsafe { libc::geteuid() })
}

#[cfg(unix)]
fn peer_uid(stream: &std::os::unix::net::UnixStream) -> io::Result<libc::uid_t> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut libc::ucred as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if len as usize != std::mem::size_of::<libc::ucred>() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unexpected SO_PEERCRED length",
            ));
        }
        Ok(cred.uid)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        use std::os::unix::io::AsRawFd;
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        let _ = stream;
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unix peer credential verification is unsupported on this platform",
        ))
    }
}

pub struct DataDirectory(PathBuf);

/// Exclusive ownership of this data directory for one daemon process.
///
/// The socket name is random, so binding it does not collide when a second
/// `coincubed` is pointed at the same directory. The lock is what refuses
/// that second process. Drop releases it.
#[derive(Debug)]
pub struct DaemonLock {
    _file: Option<std::fs::File>,
}

impl DataDirectory {
    pub fn new(p: PathBuf) -> Self {
        DataDirectory(p)
    }
}

impl DataDirectory {
    pub fn exists(&self) -> bool {
        self.0.as_path().exists()
    }
    pub fn init(&self) -> Result<(), std::io::Error> {
        #[cfg(unix)]
        return {
            use std::fs::DirBuilder;
            use std::os::unix::fs::DirBuilderExt;

            let mut builder = DirBuilder::new();
            builder.mode(0o700).recursive(true).create(self.path())
        };

        // TODO: permissions on Windows..
        #[cfg(not(unix))]
        return std::fs::create_dir_all(self.path());
    }
    pub fn path(&self) -> &Path {
        self.0.as_path()
    }
    pub fn sqlite_db_file_path(&self) -> PathBuf {
        let mut dir = self.0.clone();
        dir.push("coincubed.sqlite3");
        dir
    }
    pub fn coincubed_watchonly_wallet_path(&self) -> PathBuf {
        let mut dir = self.0.clone();
        dir.push("coincubed_watchonly_wallet");
        dir
    }

    /// Socket path a client should dial, if a live peer-UID-verified daemon
    /// published `rpc.socket` inside this data directory.
    ///
    /// Returns `None` when `rpc.socket` is missing, is a symlink, points to a
    /// stale/unreachable socket, or fails peer-UID verification. Never falls
    /// back to a predictable path in `/tmp`.
    pub fn coincubed_rpc_socket_path(&self) -> Option<PathBuf> {
        let path = self.published_rpc_socket_path()?;
        if unix_socket_is_listening(&path) {
            Some(path)
        } else {
            None
        }
    }

    /// Take the datadir lock, or fail if another daemon already holds it.
    pub fn try_lock(&self) -> io::Result<DaemonLock> {
        std::fs::create_dir_all(self.path())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;
            let path = self.path().join("daemon.lock");
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path)?;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "another coincubed is already using this data directory",
                    ));
                }
                return Err(err);
            }
            Ok(DaemonLock { _file: Some(file) })
        }
        #[cfg(not(unix))]
        Ok(DaemonLock { _file: None })
    }

    /// Drop the published record when it still names `socket_path`, remove
    /// the socket file, and clean up the empty per-daemon `cc-<hex>` parent
    /// directory. A newer daemon that already replaced the record is left alone.
    pub fn retire_published_socket(&self, socket_path: &Path) {
        if self.published_rpc_socket_path().as_deref() == Some(socket_path) {
            let _ = std::fs::remove_file(self.path().join(RPC_SOCKET_RECORD));
        }
        let _ = std::fs::remove_file(socket_path);
        if socket_path.file_name().and_then(|n| n.to_str()) == Some("r.sock") {
            if let Some(parent) = socket_path.parent() {
                if parent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("cc-"))
                {
                    let _ = std::fs::remove_dir(parent);
                }
            }
        }
    }

    /// Bind address for a newly started RPC server, recorded for clients.
    pub fn publish_rpc_socket(&self) -> io::Result<PathBuf> {
        #[cfg(not(unix))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "RPC Unix socket is only supported on Unix",
            ))
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

            let xdg_runtime = std::env::var_os("XDG_RUNTIME_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from);
            let base = socket_base_dir(xdg_runtime.as_deref(), &std::env::temp_dir());

            let mut dir = None;
            for _ in 0..16 {
                let candidate = base.join(format!("cc-{}", random_hex(12)?));
                match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
                    Ok(()) => {
                        dir = Some(candidate);
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e),
                }
            }
            let dir = dir.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "could not create unique RPC socket directory",
                )
            })?;
            let path = dir.join("r.sock");

            let write_record = || -> io::Result<()> {
                if let Some(parent) = self.path().parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::create_dir_all(self.path())?;
                let record = self.path().join(RPC_SOCKET_RECORD);
                let tmp = self.path().join(format!("{RPC_SOCKET_RECORD}.tmp"));
                let _ = std::fs::remove_file(&tmp);
                let mut file = std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&tmp)?;
                let write_res = (|| -> io::Result<()> {
                    file.write_all(path.to_string_lossy().as_bytes())?;
                    file.write_all(b"\n")?;
                    file.sync_all()?;
                    Ok(())
                })();
                drop(file);
                if let Err(e) = write_res {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                if let Err(e) = std::fs::rename(&tmp, &record) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                Ok(())
            };

            if let Err(e) = write_record() {
                let _ = std::fs::remove_dir(&dir);
                return Err(e);
            }
            Ok(path)
        }
    }

    fn published_rpc_socket_path(&self) -> Option<PathBuf> {
        let record = self.path().join(RPC_SOCKET_RECORD);
        let meta = std::fs::symlink_metadata(&record).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
        let text = std::fs::read_to_string(&record).ok()?;
        let path = PathBuf::from(text.trim());
        if path.as_os_str().is_empty() {
            None
        } else {
            Some(path)
        }
    }
}

#[cfg(unix)]
fn socket_path_fits_sun_path(base: &Path) -> bool {
    // 3 ("cc-") + 24 hex chars + "/r.sock"
    let sample = base.join("cc-000000000000000000000000").join("r.sock");
    sample.as_os_str().as_encoded_bytes().len() < MAX_SUN_PATH
}

#[cfg(unix)]
fn is_private_runtime_dir(dir: &Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    // SAFETY: POSIX geteuid has no arguments or memory ownership.
    let euid = unsafe { libc::geteuid() };
    meta.uid() == euid && (meta.permissions().mode() & 0o777) == 0o700
}

#[cfg(unix)]
fn socket_base_dir(xdg_runtime_dir: Option<&Path>, temp_dir: &Path) -> PathBuf {
    if let Some(xdg) = xdg_runtime_dir {
        if is_private_runtime_dir(xdg) && socket_path_fits_sun_path(xdg) {
            return xdg.to_path_buf();
        }
    }
    if socket_path_fits_sun_path(temp_dir) {
        return temp_dir.to_path_buf();
    }
    PathBuf::from("/tmp")
}

#[cfg(unix)]
fn random_hex(nbytes: usize) -> io::Result<String> {
    let mut bytes = vec![0u8; nbytes];
    let mut urandom = std::fs::File::open("/dev/urandom")?;
    urandom.read_exact(&mut bytes)?;
    Ok(hex_encode(&bytes))
}

fn unix_socket_is_listening(path: &Path) -> bool {
    #[cfg(unix)]
    {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(stream) => verify_peer_euid(&stream).is_ok(),
            Err(_) => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

#[cfg(unix)]
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cc-datadir-{}-{}",
            std::process::id(),
            random_hex(8).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_second_lock_is_refused_until_the_first_drops() {
        let dir = scratch();
        let data = DataDirectory::new(dir.clone());
        let first = data.try_lock().unwrap();
        let second = data.try_lock().unwrap_err();
        assert_eq!(second.kind(), io::ErrorKind::AlreadyExists);
        drop(first);
        assert!(data.try_lock().is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_stale_and_symlink_socket_records_return_none_and_live_one_is_dialed() {
        let dir = scratch();
        let data = DataDirectory::new(dir.clone());
        data.init().unwrap();

        // No rpc.socket record yet.
        assert_eq!(data.coincubed_rpc_socket_path(), None);

        // Stale record pointing to missing socket.
        let missing = dir.join("not-listening.sock");
        std::fs::write(
            dir.join(RPC_SOCKET_RECORD),
            format!("{}\n", missing.display()),
        )
        .unwrap();
        assert_eq!(data.coincubed_rpc_socket_path(), None);

        // Live published socket.
        let sock = data.publish_rpc_socket().unwrap();
        let listener = UnixListener::bind(&sock).unwrap();
        assert_eq!(
            data.coincubed_rpc_socket_path().as_deref(),
            Some(sock.as_path())
        );

        // Symlinked rpc.socket must be rejected.
        let real_record = dir.join("real.socket");
        std::fs::rename(dir.join(RPC_SOCKET_RECORD), &real_record).unwrap();
        std::os::unix::fs::symlink(&real_record, dir.join(RPC_SOCKET_RECORD)).unwrap();
        assert_eq!(data.coincubed_rpc_socket_path(), None);
        std::fs::remove_file(dir.join(RPC_SOCKET_RECORD)).unwrap();
        std::fs::rename(&real_record, dir.join(RPC_SOCKET_RECORD)).unwrap();

        // After stopping the listener, returns None instead of any legacy fallback.
        drop(listener);
        let _ = std::fs::remove_file(&sock);
        assert_eq!(data.coincubed_rpc_socket_path(), None);

        // Retiring a non-matching path leaves the record intact.
        data.retire_published_socket(&missing);
        assert!(dir.join(RPC_SOCKET_RECORD).exists());

        // Retiring the published socket removes both rpc.socket and the per-daemon dir.
        let parent = sock.parent().unwrap().to_path_buf();
        data.retire_published_socket(&sock);
        assert!(!dir.join(RPC_SOCKET_RECORD).exists());
        assert!(!parent.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn publish_rpc_socket_creates_private_dir_short_sock_and_private_record() {
        let dir = scratch();
        let data = DataDirectory::new(dir.clone());
        data.init().unwrap();

        let sock = data.publish_rpc_socket().unwrap();
        assert!(
            sock.as_os_str().as_encoded_bytes().len() < MAX_SUN_PATH,
            "socket path too long: {}",
            sock.display()
        );
        assert_eq!(sock.file_name().and_then(|n| n.to_str()), Some("r.sock"));

        let parent = sock.parent().unwrap();
        let parent_name = parent.file_name().and_then(|n| n.to_str()).unwrap();
        assert!(
            parent_name.starts_with("cc-"),
            "unexpected dir: {}",
            parent_name
        );
        assert_eq!(parent_name.len(), 3 + 24);
        let parent_mode = std::fs::symlink_metadata(parent)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(parent_mode, 0o700);

        let record = dir.join(RPC_SOCKET_RECORD);
        let record_mode = std::fs::symlink_metadata(&record)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(record_mode, 0o600);
        assert_eq!(
            std::fs::read_to_string(&record).unwrap().trim(),
            sock.to_string_lossy()
        );

        let listener = UnixListener::bind(&sock).unwrap();
        drop(listener);
        data.retire_published_socket(&sock);
        assert!(!sock.exists());
        assert!(!parent.exists());
        assert!(!record.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_peer_uid_accepts_matching_uid_and_rejects_mismatch() {
        let dir = scratch();
        let data = DataDirectory::new(dir.clone());
        data.init().unwrap();
        let sock = data.publish_rpc_socket().unwrap();
        let _listener = UnixListener::bind(&sock).unwrap();
        let stream = UnixStream::connect(&sock).unwrap();

        assert!(verify_peer_euid(&stream).is_ok());
        // SAFETY: POSIX geteuid has no arguments or memory ownership.
        let mismatched = unsafe { libc::geteuid() }.wrapping_add(1);
        let err = verify_peer_uid(&stream, mismatched).expect_err("mismatched UID must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        drop(stream);
        data.retire_published_socket(&sock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn socket_base_dir_prefers_private_xdg_runtime_and_falls_back_for_long_or_wide_dirs() {
        let base = PathBuf::from("/tmp").join(format!("cc-xdg-{}", random_hex(4).unwrap()));
        std::fs::create_dir(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(socket_base_dir(Some(&base), Path::new("/tmp")), base);

        // Wide permissions on XDG_RUNTIME_DIR must be rejected.
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            socket_base_dir(Some(&base), Path::new("/tmp")),
            PathBuf::from("/tmp")
        );

        // Overlong temp_dir falls back to /tmp so sun_path stays < 104 bytes.
        let long_temp = PathBuf::from(format!("/tmp/{}", "a".repeat(80)));
        assert_eq!(socket_base_dir(None, &long_temp), PathBuf::from("/tmp"));

        let _ = std::fs::remove_dir(&base);
    }

    #[test]
    fn a_running_daemon_holds_the_datadir_lock() {
        let ms = crate::testutils::DummyCoincube::new(
            crate::testutils::DummyBitcoind::new(),
            crate::testutils::DummyDatabase::new(),
        );
        let data = DataDirectory::new(ms.tmp_dir.join("d").join("bitcoin"));
        let err = data.try_lock().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        ms.shutdown();
    }
}
