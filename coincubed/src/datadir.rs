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
    ///
    /// Prefer [`Self::coincubed_rpc_socket_path_checked`] when callers need to
    /// distinguish an absent/stale daemon (`Ok(None)`) from a security
    /// validation failure (`Err(PermissionDenied)`).
    pub fn coincubed_rpc_socket_path(&self) -> Option<PathBuf> {
        self.coincubed_rpc_socket_path_checked().ok().flatten()
    }

    /// Socket path a client should dial, distinguishing an absent/stale daemon
    /// (`Ok(None)`) from a security validation failure (`Err(PermissionDenied)`),
    /// such as a symlinked `rpc.socket`, a symlinked socket target, or a
    /// listening peer owned by another UID.
    pub fn coincubed_rpc_socket_path_checked(&self) -> io::Result<Option<PathBuf>> {
        let Some(path) = self.published_rpc_socket_path_checked()? else {
            return Ok(None);
        };
        if unix_socket_is_listening_checked(&path)? {
            Ok(Some(path))
        } else {
            Ok(None)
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
            let xdg_runtime = std::env::var_os("XDG_RUNTIME_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from);
            let bases = socket_base_dirs(xdg_runtime.as_deref(), &std::env::temp_dir());
            self.publish_rpc_socket_in_bases(&bases)
        }
    }

    #[cfg(unix)]
    fn create_rpc_socket_directory(bases: &[PathBuf]) -> io::Result<PathBuf> {
        use std::os::unix::fs::DirBuilderExt;

        let mut dir = None;
        let mut last_err = None;
        'bases: for base in bases {
            if !base.is_absolute() || base.to_str().is_none() || !socket_path_fits_sun_path(base) {
                continue;
            }
            for _ in 0..16 {
                let candidate = base.join(format!("cc-{}", random_hex(12)?));
                match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
                    Ok(()) => {
                        dir = Some(candidate);
                        break 'bases;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        break;
                    }
                }
            }
        }
        dir.ok_or_else(|| {
            last_err.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "could not create unique RPC socket directory",
                )
            })
        })
    }

    #[cfg(unix)]
    fn publish_rpc_socket_in_bases(&self, bases: &[PathBuf]) -> io::Result<PathBuf> {
        use std::os::unix::fs::OpenOptionsExt;

        let dir = Self::create_rpc_socket_directory(bases)?;
        let path = dir.join("r.sock");
        let path_str = match path.to_str() {
            Some(s) => s,
            None => {
                let _ = std::fs::remove_dir(&dir);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "RPC socket path is not valid UTF-8",
                ));
            }
        };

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
                file.write_all(path_str.as_bytes())?;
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

    fn published_rpc_socket_path(&self) -> Option<PathBuf> {
        self.published_rpc_socket_path_checked().ok().flatten()
    }

    fn published_rpc_socket_path_checked(&self) -> io::Result<Option<PathBuf>> {
        let record = self.path().join(RPC_SOCKET_RECORD);
        let meta = match std::fs::symlink_metadata(&record) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "rpc.socket must be a regular non-symlink file",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: POSIX geteuid has no arguments or memory ownership.
            if meta.uid() != unsafe { libc::geteuid() } {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "rpc.socket is not owned by the current user",
                ));
            }
        }
        let text = std::fs::read_to_string(&record)?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(trimmed)))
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
fn socket_base_dirs(xdg_runtime_dir: Option<&Path>, temp_dir: &Path) -> Vec<PathBuf> {
    let mut bases = Vec::with_capacity(3);
    if let Some(xdg) = xdg_runtime_dir {
        if xdg.is_absolute()
            && xdg.to_str().is_some()
            && is_private_runtime_dir(xdg)
            && socket_path_fits_sun_path(xdg)
        {
            bases.push(xdg.to_path_buf());
        }
    }
    if temp_dir.is_absolute() && temp_dir.to_str().is_some() && socket_path_fits_sun_path(temp_dir)
    {
        let candidate = temp_dir.to_path_buf();
        if !bases.contains(&candidate) {
            bases.push(candidate);
        }
    }
    let fallback = PathBuf::from("/tmp");
    if !bases.contains(&fallback) {
        bases.push(fallback);
    }
    bases
}

#[cfg(unix)]
fn random_hex(nbytes: usize) -> io::Result<String> {
    let mut bytes = vec![0u8; nbytes];
    let mut urandom = std::fs::File::open("/dev/urandom")?;
    urandom.read_exact(&mut bytes)?;
    Ok(hex_encode(&bytes))
}

fn unix_socket_is_listening_checked(path: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "RPC socket path must not be a symlink",
            ));
        }
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(stream) => {
                verify_peer_euid(&stream)?;
                Ok(true)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(false)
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

        // Symlinked rpc.socket must be rejected with PermissionDenied (not Ok(None)).
        let real_record = dir.join("real.socket");
        std::fs::rename(dir.join(RPC_SOCKET_RECORD), &real_record).unwrap();
        std::os::unix::fs::symlink(&real_record, dir.join(RPC_SOCKET_RECORD)).unwrap();
        assert_eq!(data.coincubed_rpc_socket_path(), None);
        let sym_err = data
            .coincubed_rpc_socket_path_checked()
            .expect_err("symlinked rpc.socket must return PermissionDenied");
        assert_eq!(sym_err.kind(), io::ErrorKind::PermissionDenied);
        std::fs::remove_file(dir.join(RPC_SOCKET_RECORD)).unwrap();
        std::fs::rename(&real_record, dir.join(RPC_SOCKET_RECORD)).unwrap();

        // Symlinked socket target must also return PermissionDenied.
        let sock_link = dir.join("sock-link.sock");
        std::os::unix::fs::symlink(&sock, &sock_link).unwrap();
        std::fs::write(
            dir.join(RPC_SOCKET_RECORD),
            format!("{}\n", sock_link.display()),
        )
        .unwrap();
        let target_err = data
            .coincubed_rpc_socket_path_checked()
            .expect_err("symlinked socket target must return PermissionDenied");
        assert_eq!(target_err.kind(), io::ErrorKind::PermissionDenied);
        let _ = std::fs::remove_file(&sock_link);
        std::fs::write(dir.join(RPC_SOCKET_RECORD), format!("{}\n", sock.display())).unwrap();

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
    fn socket_base_dirs_prefers_private_abs_utf8_xdg_and_rejects_relative_or_non_utf8() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let base = PathBuf::from("/tmp").join(format!("cc-xdg-{}", random_hex(4).unwrap()));
        std::fs::create_dir(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(
            socket_base_dirs(Some(&base), Path::new("/tmp")),
            vec![base.clone(), PathBuf::from("/tmp")]
        );

        // Wide permissions on XDG_RUNTIME_DIR must be rejected.
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            socket_base_dirs(Some(&base), Path::new("/tmp")),
            vec![PathBuf::from("/tmp")]
        );

        // Overlong temp_dir falls back to /tmp so sun_path stays < 104 bytes.
        let long_temp = PathBuf::from(format!("/tmp/{}", "a".repeat(80)));
        assert_eq!(
            socket_base_dirs(None, &long_temp),
            vec![PathBuf::from("/tmp")]
        );

        // Relative XDG_RUNTIME_DIR and relative temp_dir must be skipped even
        // when short and private.
        let rel_name = format!("cc-rel-{}", random_hex(4).unwrap());
        let rel_path = PathBuf::from(&rel_name);
        let cwd_rel = std::env::current_dir().unwrap().join(&rel_name);
        let created_rel = std::fs::create_dir(&cwd_rel).is_ok();
        if created_rel {
            let _ = std::fs::set_permissions(&cwd_rel, std::fs::Permissions::from_mode(0o700));
        }
        assert_eq!(
            socket_base_dirs(Some(&rel_path), &rel_path),
            vec![PathBuf::from("/tmp")]
        );
        if created_rel {
            let _ = std::fs::remove_dir(&cwd_rel);
        }

        // Non-UTF-8 XDG_RUNTIME_DIR and temp_dir must be skipped without lossy
        // path corruption.
        let non_utf8 = Path::new(OsStr::from_bytes(b"/tmp/cc-nonutf8-\xff"));
        assert_eq!(
            socket_base_dirs(Some(non_utf8), non_utf8),
            vec![PathBuf::from("/tmp")]
        );

        let _ = std::fs::remove_dir(&base);
    }

    #[test]
    fn publish_rpc_socket_falls_back_when_preferred_base_dir_is_unwritable() {
        let dir = scratch();
        let data = DataDirectory::new(dir.clone());
        data.init().unwrap();

        let ro_base = PathBuf::from("/tmp").join(format!("cc-ro-{}", random_hex(4).unwrap()));
        let rw_base = PathBuf::from("/tmp").join(format!("cc-rw-{}", random_hex(4).unwrap()));
        std::fs::create_dir(&ro_base).unwrap();
        std::fs::create_dir(&rw_base).unwrap();
        std::fs::set_permissions(&ro_base, std::fs::Permissions::from_mode(0o500)).unwrap();
        std::fs::set_permissions(&rw_base, std::fs::Permissions::from_mode(0o700)).unwrap();

        let sock = data
            .publish_rpc_socket_in_bases(&[ro_base.clone(), rw_base.clone()])
            .expect("unwritable preferred base must fall back to writable next base");
        assert!(
            sock.starts_with(&rw_base),
            "expected socket under writable fallback {}, got {}",
            rw_base.display(),
            sock.display()
        );

        data.retire_published_socket(&sock);
        let _ = std::fs::set_permissions(&ro_base, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir(&ro_base);
        let _ = std::fs::remove_dir(&rw_base);
        let _ = std::fs::remove_dir_all(&dir);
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
