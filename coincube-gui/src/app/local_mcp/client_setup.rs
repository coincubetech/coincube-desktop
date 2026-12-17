//! One-step setup for known local MCP clients: a Claude Desktop `.mcpb`
//! bundle and a Claude Code registration command, both per pairing.
//!
//! COINCUBE Desktop never writes the pairing credential to disk: the bundle's
//! manifest references a `${user_config}` placeholder that Claude Desktop
//! collects in a sensitive field, and the Claude Code command exists only as a
//! copied string that the user runs themselves (Claude Code then stores it in
//! its own configuration). Nothing here logs the credential.

#[cfg(any(target_os = "macos", windows, test))]
use std::io::Write as _;
use std::path::Path;
#[cfg(any(target_os = "macos", windows, test))]
use std::path::PathBuf;

#[cfg(any(target_os = "macos", windows, test))]
/// The bundle icon at the 512×512 size Claude Desktop recommends, from the
/// iconset the macOS app bundle uses.
const ICON: &[u8] =
    include_bytes!("../../../../coincube-ui/static/logos/macos-iconset/icon_512x512.png");

#[cfg(any(target_os = "macos", windows, test))]
/// The manifest's placeholder through which Claude Desktop substitutes the
/// value the user pastes into its sensitive pairing-credential field. Keeping
/// the placeholder instead of the credential is the point: Claude persists
/// the installed manifest in plain text, so the credential must never be in it.
const CREDENTIAL_PLACEHOLDER: &str = "${user_config.pairing_credential}";

#[cfg(any(target_os = "macos", windows, test))]
/// An MCPB 0.3 manifest (<https://github.com/modelcontextprotocol/mcpb>) for
/// one pairing. The server is `binary` with the absolute path of the
/// installed adapter as both entry point and command, so the extension always
/// runs the signed adapter that was installed with this desktop and matches it
/// after updates; there is no bundled copy to go stale.
///
/// On Windows the base command drops the `.exe` suffix and a
/// `platform_overrides.win32` entry carries the exact installed path, the
/// pattern the spec's own cross-platform example uses; this avoids depending
/// on whether a host auto-appends `.exe` for binary servers.
pub(crate) fn manifest(key: &str, adapter: &Path, locator: &Path) -> serde_json::Value {
    let installed = adapter.to_string_lossy().into_owned();
    #[cfg(windows)]
    let command = installed
        .strip_suffix(".exe")
        .map(str::to_owned)
        .unwrap_or_else(|| installed.clone());
    #[cfg(not(windows))]
    let command = installed.clone();
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut mcp_config = serde_json::json!({
        "command": command,
        "args": [],
        "env": {
            "COINCUBE_MCP_PAIRING": locator.to_string_lossy(),
            "COINCUBE_MCP_CREDENTIAL": CREDENTIAL_PLACEHOLDER,
        },
    });
    #[cfg(windows)]
    {
        mcp_config["platform_overrides"] = serde_json::json!({ "win32": { "command": installed } });
    }
    let suffix = key.strip_prefix("coincube-").unwrap_or(key);
    serde_json::json!({
        "manifest_version": "0.3",
        "name": key,
        // The suffix distinguishes several pairings in Claude's extension
        // list; the user's client label stays in COINCUBE Desktop.
        "display_name": format!("COINCUBE {suffix}"),
        "version": env!("CARGO_PKG_VERSION"),
        "description": "Connects this Cube's wallets to Claude through the COINCUBE MCP adapter, with exactly the access paired in COINCUBE Desktop.",
        "author": { "name": "COINCUBE" },
        "homepage": "https://coincube.io",
        "icon": "icon.png",
        "compatibility": { "platforms": ["darwin", "win32"] },
        "server": {
            "type": "binary",
            "entry_point": installed,
            "mcp_config": mcp_config,
        },
        "user_config": {
            "pairing_credential": {
                "type": "string",
                "title": "COINCUBE pairing credential",
                "description": "COINCUBE Desktop copied it to your clipboard when it created this extension. Paste it here; never paste it into a chat.",
                "sensitive": true,
                "required": true,
            }
        },
    })
}

#[cfg(any(target_os = "macos", windows, test))]
/// A `.mcpb` bundle: a stored (uncompressed) zip holding only the manifest
/// and the icon. It carries no credential; the file is safe to leave behind.
pub(crate) fn bundle(manifest: &serde_json::Value) -> Option<Vec<u8>> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut cursor);
        let options =
            zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zip.start_file("manifest.json", options).ok()?;
        zip.write_all(&serde_json::to_vec_pretty(manifest).ok()?)
            .ok()?;
        zip.start_file("icon.png", options).ok()?;
        zip.write_all(ICON).ok()?;
        zip.finish().ok()?;
    }
    Some(cursor.into_inner())
}

#[cfg(any(target_os = "macos", windows, test))]
/// Write a bundle under a fresh private temporary directory and return its
/// path. Claude Desktop registers the `.mcpb` extension, so opening the file
/// hands the extension to it. A fresh directory per bundle keeps the file name
/// stable (`<server key>.mcpb`) without reusing a world-readable location.
pub(crate) fn write_bundle(key: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("coincube-mcpb-{}", uuid::Uuid::new_v4().simple()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir(&dir)?;
    let path = dir.join(format!("{key}.mcpb"));
    std::fs::write(&path, bytes)?;
    Ok(path)
}

#[cfg(any(target_os = "macos", windows))]
/// Hand a written bundle to the system handler. This blocks until the
/// launcher answers, so callers run it off the UI thread. In tests the open
/// is recorded, not performed, so the suite never launches Claude Desktop.
pub(crate) fn open_bundle(path: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    return test_open::attempt(path);
    // `/usr/bin/open` exits non-zero when no app claims `.mcpb`, so waiting
    // for it tells an installed Claude Desktop from a missing one.
    #[cfg(all(not(test), target_os = "macos"))]
    return open::that(path);
    // Windows only confirms the hand-off to its launcher, not that an app
    // took the file, so the success status there stays neutral.
    #[cfg(all(not(test), windows))]
    return open::that_detached(path);
}

/// The one-line Claude Code registration command for one pairing, copied
/// (never displayed): the user runs it in a shell themselves. The credential
/// is one of its arguments, which is why the command is copied rather than
/// shown and the status text warns about shell history.
pub(crate) fn claude_code_command(
    key: &str,
    adapter: &Path,
    locator: &Path,
    credential: &str,
) -> String {
    #[cfg(windows)]
    let quote = powershell_quote;
    #[cfg(not(windows))]
    let quote = posix_quote;
    command_with(quote, key, adapter, locator, credential)
}

/// `claude mcp add` with every value in its own quoted argument and no JSON:
/// Windows PowerShell 5.1 and npm's `claude.cmd` shim strip the embedded
/// double quotes an `add-json` argument needs. Each variable uses the
/// `--env=NAME=value` form because `-e <value>` is variadic and would take
/// the server name and command as further variables; the other way to end
/// it, `--`, is PowerShell's own end-of-parameters token when PowerShell
/// runs npm's `claude.ps1` shim. The name and command follow as plain
/// positionals.
fn command_with(
    quote: fn(&str) -> String,
    key: &str,
    adapter: &Path,
    locator: &Path,
    credential: &str,
) -> String {
    let pairing = quote(&format!(
        "--env=COINCUBE_MCP_PAIRING={}",
        locator.to_string_lossy()
    ));
    let credential = quote(&format!("--env=COINCUBE_MCP_CREDENTIAL={credential}"));
    let command = quote(&adapter.to_string_lossy());
    format!("claude mcp add --scope user {pairing} {credential} {key} {command}")
}

#[cfg(any(not(windows), test))]
/// POSIX single-quoting: every `'` ends the quote, adds an escaped quote and
/// reopens (`'\''`). Paths and credentials with quotes survive intact.
fn posix_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(any(windows, test))]
/// The characters PowerShell accepts as a single quote: ASCII `'` and the
/// typographic U+2018 to U+201B. Any of them ends a single-quoted string.
const POWERSHELL_SINGLE_QUOTES: [char; 5] = ['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'];

#[cfg(any(windows, test))]
/// PowerShell single-quoting: every character PowerShell reads as a single
/// quote is doubled, which PowerShell reads back as that one character.
fn powershell_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for c in value.chars() {
        if POWERSHELL_SINGLE_QUOTES.contains(&c) {
            quoted.push(c);
        }
        quoted.push(c);
    }
    quoted.push('\'');
    quoted
}

#[cfg(all(test, any(target_os = "macos", windows)))]
pub(crate) mod test_open {
    //! Records bundle opens instead of performing them; tests inject a
    //! failure to exercise the error status without touching the clipboard.
    use std::sync::Mutex;

    static OUTCOME: Mutex<Option<Result<(), String>>> = Mutex::new(None);
    static OPENED: Mutex<Vec<std::path::PathBuf>> = Mutex::new(Vec::new());

    pub(crate) fn attempt(path: &std::path::Path) -> std::io::Result<()> {
        OPENED.lock().expect("opened").push(path.to_path_buf());
        match OUTCOME.lock().expect("outcome").take() {
            None | Some(Ok(())) => Ok(()),
            Some(Err(message)) => Err(std::io::Error::other(message)),
        }
    }

    pub(crate) fn fail_next() {
        *OUTCOME.lock().expect("outcome") = Some(Err("synthetic open failure".into()));
    }

    pub(crate) fn opened() -> Vec<std::path::PathBuf> {
        OPENED.lock().expect("opened").clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CREDENTIAL: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn fixture() -> (String, PathBuf, PathBuf) {
        #[cfg(not(windows))]
        let paths = (
            "/Applications/COINCUBE.app/Contents/MacOS/coincube-mcp",
            "/private/datadir/regtest/mcp-pairings/cube/client.endpoint",
        );
        // An installed Windows adapter, so the manifest's `.exe` handling runs.
        #[cfg(windows)]
        let paths = (
            r"C:\Program Files\COINCUBE\coincube-mcp.exe",
            r"C:\Users\Dan\AppData\Roaming\Coincube\regtest\mcp-pairings\cube\client.endpoint",
        );
        (
            "coincube-0f3a9c21".to_owned(),
            PathBuf::from(paths.0),
            PathBuf::from(paths.1),
        )
    }

    #[test]
    fn manifest_has_every_required_mcpb_field() {
        let (key, adapter, locator) = fixture();
        let manifest = manifest(&key, &adapter, &locator);
        assert_eq!(manifest["manifest_version"], "0.3");
        assert_eq!(manifest["name"], key);
        assert!(key.len() <= 17, "the manifest name is the host entry name");
        assert_eq!(manifest["display_name"], "COINCUBE 0f3a9c21");
        let version = manifest["version"].as_str().unwrap();
        assert!(
            version.split('.').count() == 3
                && version
                    .split('.')
                    .all(|part| part.bytes().all(|b| b.is_ascii_digit()) && !part.is_empty()),
            "semver: {}",
            version
        );
        assert!(manifest["description"]
            .as_str()
            .is_some_and(|d| !d.is_empty()));
        assert_eq!(manifest["author"]["name"], "COINCUBE");
        assert_eq!(manifest["homepage"], "https://coincube.io");
        assert_eq!(
            manifest["compatibility"]["platforms"],
            serde_json::json!(["darwin", "win32"])
        );
        let server = &manifest["server"];
        assert_eq!(server["type"], "binary");
        assert_eq!(server["entry_point"], adapter.to_string_lossy().as_ref());
        let config = &server["mcp_config"];
        assert_eq!(config["args"], serde_json::json!([]));
        assert_eq!(
            config["env"]["COINCUBE_MCP_PAIRING"],
            locator.to_string_lossy().as_ref()
        );
        assert_eq!(
            config["env"]["COINCUBE_MCP_CREDENTIAL"],
            CREDENTIAL_PLACEHOLDER
        );
        let credential = &manifest["user_config"]["pairing_credential"];
        assert_eq!(credential["type"], "string");
        assert_eq!(credential["sensitive"], true);
        assert_eq!(credential["required"], true);
        assert!(
            credential.get("default").is_none(),
            "no default may prefill the credential"
        );
        #[cfg(not(windows))]
        assert_eq!(
            config["command"],
            adapter.to_string_lossy().as_ref(),
            "no suffix handling off Windows"
        );
        #[cfg(windows)]
        {
            assert_eq!(
                config["command"], r"C:\Program Files\COINCUBE\coincube-mcp",
                "the base command drops .exe"
            );
            assert_eq!(
                config["platform_overrides"]["win32"]["command"],
                adapter.to_string_lossy().as_ref()
            );
        }
    }

    #[test]
    fn bundle_round_trips_and_never_carries_a_credential() {
        let (key, adapter, locator) = fixture();
        let manifest = manifest(&key, &adapter, &locator);
        let text = serde_json::to_string(&manifest).unwrap();
        assert!(
            !text.contains(CREDENTIAL),
            "the manifest references a placeholder, never the credential"
        );
        let bytes = bundle(&manifest).expect("bundle");
        assert!(
            !bytes
                .windows(CREDENTIAL.len())
                .any(|window| window == CREDENTIAL.as_bytes()),
            "the bundle bytes must not contain the credential"
        );
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&bytes)).unwrap();
        let mut names: Vec<String> = (0..archive.len())
            .map(|index| archive.by_index(index).unwrap().name().to_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["icon.png", "manifest.json"]);
        use std::io::Read as _;
        let mut body = String::new();
        archive
            .by_name("manifest.json")
            .unwrap()
            .read_to_string(&mut body)
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed, manifest);
        let mut icon = Vec::new();
        archive
            .by_name("icon.png")
            .unwrap()
            .read_to_end(&mut icon)
            .unwrap();
        assert_eq!(icon, ICON);
    }

    #[test]
    fn written_bundle_lands_in_a_private_directory() {
        let (key, _, _) = fixture();
        let bytes = bundle(&manifest(
            &key,
            Path::new("/x/coincube-mcp"),
            Path::new("/y"),
        ))
        .unwrap();
        let path = write_bundle(&key, &bytes).unwrap();
        assert_eq!(path.file_name().unwrap(), "coincube-0f3a9c21.mcpb");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "the bundle directory is private");
        }
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// Split a command the way a POSIX shell would for the quoting
    /// [posix_quote] produces: single-quoted runs, backslash escapes outside
    /// them, and unquoted spaces between words.
    fn posix_words(command: &str) -> Vec<String> {
        let mut words = Vec::new();
        let mut word = String::new();
        let mut chars = command.chars();
        while let Some(c) = chars.next() {
            match c {
                '\'' => {
                    for c in chars.by_ref() {
                        if c == '\'' {
                            break;
                        }
                        word.push(c);
                    }
                }
                '\\' => word.extend(chars.next()),
                ' ' => words.push(std::mem::take(&mut word)),
                c => word.push(c),
            }
        }
        words.push(word);
        words
    }

    /// Split a command the way PowerShell reads verbatim strings: any of
    /// its single-quote characters opens or closes one, and inside one a
    /// doubled quote character stands for the second of the pair.
    fn powershell_words(command: &str) -> Vec<String> {
        let mut words = Vec::new();
        let mut word = String::new();
        let mut chars = command.chars().peekable();
        while let Some(c) = chars.next() {
            if POWERSHELL_SINGLE_QUOTES.contains(&c) {
                read_powershell_quoted_word(&mut chars, &mut word);
            } else if c == ' ' {
                words.push(std::mem::take(&mut word));
            } else {
                word.push(c);
            }
        }
        words.push(word);
        words
    }

    fn read_powershell_quoted_word(
        chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
        word: &mut String,
    ) {
        while let Some(c) = chars.next() {
            if POWERSHELL_SINGLE_QUOTES.contains(&c) {
                match chars.peek() {
                    Some(next) if POWERSHELL_SINGLE_QUOTES.contains(next) => {
                        word.push(chars.next().unwrap());
                        continue;
                    }
                    _ => break,
                }
            }
            word.push(c);
        }
    }

    /// Paths with every quote character either shell treats specially, a
    /// space and an `=`, so a command that survives them survives any path.
    fn awkward_paths() -> (PathBuf, PathBuf) {
        (
            PathBuf::from("/Users/o'brien/Dan’s ‘x‚y‛ apps/COINCUBE/coincube-mcp"),
            PathBuf::from("/Users/o'brien/data=dir/Dan’s/client.endpoint"),
        )
    }

    fn expected_words(key: &str, adapter: &Path, locator: &Path) -> Vec<String> {
        [
            "claude",
            "mcp",
            "add",
            "--scope",
            "user",
            &format!("--env=COINCUBE_MCP_PAIRING={}", locator.to_string_lossy()),
            &format!("--env=COINCUBE_MCP_CREDENTIAL={CREDENTIAL}"),
            key,
            &adapter.to_string_lossy(),
        ]
        .map(str::to_owned)
        .to_vec()
    }

    #[test]
    fn posix_quoting_round_trips_quotes() {
        for raw in [
            "/Applications/COINCUBE.app/Contents/MacOS/coincube-mcp",
            "/Users/o'brien/COINCUBE/coincube-mcp",
            "it's ‘quoted’",
        ] {
            assert_eq!(posix_words(&posix_quote(raw)), [raw]);
        }
    }

    #[test]
    fn powershell_quoting_doubles_every_single_quote_character() {
        assert_eq!(powershell_quote("plain"), "'plain'");
        assert_eq!(powershell_quote("a'b"), "'a''b'");
        assert_eq!(
            powershell_quote("\u{2018}\u{2019}\u{201A}\u{201B}"),
            "'\u{2018}\u{2018}\u{2019}\u{2019}\u{201A}\u{201A}\u{201B}\u{201B}'"
        );
        for raw in [
            "C:\\Users\\Dan’s PC\\coincube-mcp.exe",
            "o'brien ‘x‚y‛",
            "\u{2019}",
        ] {
            assert_eq!(powershell_words(&powershell_quote(raw)), [raw]);
        }
        assert_ne!(
            powershell_words(&format!("'{}'", "Dan’s PC")),
            ["Dan’s PC"],
            "an undoubled typographic quote ends PowerShell's string early"
        );
    }

    #[test]
    fn command_parses_back_to_the_server_config_in_both_shells() {
        let (key, plain_adapter, plain_locator) = fixture();
        let (adapter, locator) = awkward_paths();
        for (adapter, locator) in [(&plain_adapter, &plain_locator), (&adapter, &locator)] {
            let expected = expected_words(&key, adapter, locator);
            let posix = command_with(posix_quote, &key, adapter, locator, CREDENTIAL);
            assert_eq!(posix_words(&posix), expected);
            let powershell = command_with(powershell_quote, &key, adapter, locator, CREDENTIAL);
            assert_eq!(powershell_words(&powershell), expected);
            for command in [posix, powershell] {
                assert!(
                    !command.contains('"') && !command.contains('{'),
                    "no JSON and no double quotes"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn posix_command_survives_a_real_shell() {
        let (key, _, _) = fixture();
        let (adapter, locator) = awkward_paths();
        let command = command_with(posix_quote, &key, &adapter, &locator, CREDENTIAL);
        let arguments = command.strip_prefix("claude ").expect("command shape");
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("printf '%s\\0' claude {arguments}"))
            .output()
            .expect("sh runs");
        assert!(output.status.success());
        let words: Vec<String> = String::from_utf8(output.stdout)
            .unwrap()
            .split_terminator('\0')
            .map(str::to_owned)
            .collect();
        assert_eq!(words, expected_words(&key, &adapter, &locator));
    }

    #[test]
    fn claude_code_command_is_quoted_for_this_platform() {
        let (key, adapter, locator) = fixture();
        let command = claude_code_command(&key, &adapter, &locator, CREDENTIAL);
        #[cfg(not(windows))]
        let (expected, words) = (
            command_with(posix_quote, &key, &adapter, &locator, CREDENTIAL),
            posix_words(&command),
        );
        #[cfg(windows)]
        let (expected, words) = (
            command_with(powershell_quote, &key, &adapter, &locator, CREDENTIAL),
            powershell_words(&command),
        );
        assert_eq!(command, expected);
        assert_eq!(words, expected_words(&key, &adapter, &locator));
        #[cfg(windows)]
        assert!(words.last().unwrap().ends_with("coincube-mcp.exe"));
    }
    /// The credential may only ever travel in the copied Claude Code command;
    /// the manifest and bundle stay clean of it.
    #[test]
    fn credential_appears_only_in_the_copied_command() {
        let (key, adapter, locator) = fixture();
        let manifest = manifest(&key, &adapter, &locator);
        let bytes = bundle(&manifest).unwrap();
        let command = claude_code_command(&key, &adapter, &locator, CREDENTIAL);
        assert!(!serde_json::to_string(&manifest)
            .unwrap()
            .contains(CREDENTIAL));
        assert!(!bytes
            .windows(CREDENTIAL.len())
            .any(|window| window == CREDENTIAL.as_bytes()));
        assert!(command.contains(CREDENTIAL));
    }
}
