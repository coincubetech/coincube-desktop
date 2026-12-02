//! Opening an HTTPS URL in the user's browser or an existing local directory
//! in the platform file manager.
//!
//! A thin wrapper over `open::that_detached` that exists for two reasons:
//! 1. On Linux we may have cleared the Wayland variables to put ourselves on
//!    XWayland (see [`crate::linux_backend`]), and a child process inherits
//!    that. A browser that is not already running would then start under
//!    XWayland as well — blurry on a scaled display, and not our call to make.
//!    Hand the variables back to the child so it picks its own backend.
//! 2. `open_url` strictly validates `https://` URLs before delegating to the OS
//!    launcher so arbitrary URI schemes, local paths, UNC paths, or
//!    control/quote characters can never reach the platform handler.

use std::{ffi::OsStr, io, path::Path};

/// Validates that `url` is a well-formed `https://` URL with a host and no raw
/// control characters, whitespace, or unencoded double quotes.
fn validate_https_url(url: &str) -> io::Result<reqwest::Url> {
    if url.is_empty()
        || url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '"')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "URL contains forbidden control, whitespace, or quote characters",
        ));
    }

    let parsed = reqwest::Url::parse(url)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid URL: {}", e)))?;

    if parsed.scheme() != "https" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to open non-https URL scheme '{}'",
                parsed.scheme()
            ),
        ));
    }

    if parsed.host().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to open https URL without a host",
        ));
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to open https URL with embedded userinfo",
        ));
    }

    Ok(parsed)
}

/// Validates and canonicalizes an existing local directory path before opening
/// it in the platform file manager.
fn validate_directory(path: &Path) -> io::Result<std::path::PathBuf> {
    if !path.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target path is not an existing directory",
        ));
    }
    let canonical = std::fs::canonicalize(path)?;
    if !canonical.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "canonical target path is not a directory",
        ));
    }
    Ok(canonical)
}

/// Opens an `https://` URL in the user's browser, detached from this process.
pub fn open_url(url: &str) -> io::Result<()> {
    let parsed = validate_https_url(url)?;
    open_target_detached(OsStr::new(parsed.as_str()))
}

/// Opens an existing local directory in the platform file manager, detached
/// from this process.
pub fn open_directory(path: &Path) -> io::Result<()> {
    let canonical = validate_directory(path)?;
    open_target_detached(canonical.as_os_str())
}

fn open_target_detached(target: &OsStr) -> io::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        open::that_detached(target)
    }

    #[cfg(target_os = "linux")]
    {
        let wayland_env = crate::linux_backend::wayland_env_for_children();
        if wayland_env.is_empty() {
            // Nothing to restore — the child would inherit the environment
            // `open` expects anyway, so let it do the whole job.
            return open::that_detached(target);
        }

        let mut last_err = None;
        for mut command in open::commands(target) {
            command.envs(wayland_env.iter().map(|(name, value)| (*name, value)));
            match spawn_detached(&mut command) {
                Ok(()) => return Ok(()),
                Err(e) => last_err = Some(e),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "no URL launcher available")
        }))
    }
}

/// `open::that_detached`'s own double-fork, reimplemented because `open` only
/// applies it to commands it builds and spawns itself, with no seam for adding
/// environment first.
#[cfg(target_os = "linux")]
fn spawn_detached(command: &mut std::process::Command) -> io::Result<()> {
    use std::{os::unix::process::CommandExt, process::Stdio};

    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // SAFETY: `fork`, `_exit` and `setsid` are all async-signal-safe, which is
    // what `pre_exec` requires of this closure. The sequence is the one `open`
    // uses: fork so the browser is reparented away from us, and `setsid` so it
    // outlives the app and does not receive our terminal's signals.
    unsafe {
        command.pre_exec(|| {
            match libc::fork() {
                -1 => return Err(io::Error::last_os_error()),
                0 => (),
                _ => libc::_exit(0),
            }

            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }

            Ok(())
        });
    }

    // The intermediate child `_exit`s the moment it has forked, so this reaps
    // immediately rather than waiting on the browser.
    command.spawn()?.wait().map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_https_url_accepts_valid_https_urls_and_fragments() {
        let cases = [
            "https://coincube.io",
            "https://coincube.io/support?topic=vault",
            "https://guardrail.branta.pro/verify#k-dest-1=bc1qexampleaddress1234567890",
            "https://mempool.space/tx/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ];
        for url in cases {
            let parsed = validate_https_url(url).unwrap_or_else(|e| {
                panic!("expected valid https URL '{}' to pass, got {:?}", url, e)
            });
            assert_eq!(parsed.scheme(), "https");
            assert!(parsed.host().is_some());
        }
    }

    #[test]
    fn validate_https_url_rejects_non_https_schemes_paths_and_injection_chars() {
        let rejected = [
            "",
            "http://coincube.io",
            "http://127.0.0.1:8080/",
            "file:///etc/passwd",
            "file://localhost/tmp",
            "javascript:alert(1)",
            "ms-msdt:/id PCWDiagnostic",
            r"\\attacker\share\payload.exe",
            "/Users/someone/Library/Application Support/Coincube/logs",
            r"C:\Windows\System32\calc.exe",
            "https://",
            "https://example.com/a\"&calc.exe",
            "\"https://example.com\"",
            "https://example.com/path\nhttps://evil.example",
            "https://example.com/path\r\nfoo",
            "https://example.com/path\0null",
            "https://example.com/path\tbar",
            "https://example.com/has space",
            " https://example.com",
            "https://example.com ",
            "https://user@coincube.io/support",
            "https://user:@coincube.io/support",
            "https://:x@coincube.io/support",
        ];
        for bad in rejected {
            let err =
                open_url(bad).expect_err(&format!("expected '{}' to be rejected by open_url", bad));
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "expected InvalidInput for '{}', got {:?}",
                bad,
                err
            );
        }
    }

    #[test]
    fn validate_directory_accepts_existing_dir_and_rejects_files_and_missing_paths() {
        let dir = tempfile::tempdir().unwrap();
        let canonical = validate_directory(dir.path()).unwrap();
        assert!(canonical.is_dir());

        let file = dir.path().join("not_a_dir.txt");
        std::fs::write(&file, b"hi").unwrap();
        assert_eq!(
            open_directory(&file).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let missing = dir.path().join("missing");
        assert_eq!(
            open_directory(&missing).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
