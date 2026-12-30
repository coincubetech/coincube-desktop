//! Spark SDK configuration.
//!
//! The Breez API key is found at **run time**, so a release binary carries
//! no key and two builds of the same commit can match byte for byte. The
//! first non-empty value of these wins (see [`resolve_api_key`]):
//!
//! 1. `BREEZ_API_KEY` in the process environment.
//! 2. The cached copy of the key the Connect API serves.
//! 3. The Connect API, asked only when nothing is cached.
//! 4. A [`API_KEY_FILE_NAME`] file beside the executable, or in
//!    `Contents/Resources` when the executable sits in a macOS bundle's
//!    `Contents/MacOS` (see [`api_key_file_candidates`]).
//! 5. `BREEZ_API_KEY` at compile time (`option_env!`, which `build.rs`
//!    also feeds from `.env`). This is transitional: no release or
//!    nightly package is compiled with a key any more, but a self-built
//!    binary with the key in its build environment still works. Debug
//!    and test builds fall back further, to `DUMMY_BREEZ_API_KEY`, as they
//!    always have.
//!
//! [`super::api_key`] gathers these at each Spark start.
//!
//! A release build that finds none of these gets an empty key, and
//! [`crate::app::breez_spark::SparkClient::connect`] reports Spark as not
//! configured instead of starting the bridge.

use std::io::Read;
use std::path::{Path, PathBuf};

use coincube_core::miniscript::bitcoin;
use coincube_spark_protocol::Network as ProtocolNetwork;

/// Name of the file, shipped beside the executable, that holds the Breez API
/// key. Its whole content is the key; surrounding whitespace is ignored.
pub const API_KEY_FILE_NAME: &str = "breez-api-key";

/// Environment variable checked first, at run time and at compile time.
pub(super) const API_KEY_ENV: &str = "BREEZ_API_KEY";

/// The placeholder debug and test builds have always fallen back to.
#[cfg(debug_assertions)]
const DEBUG_PLACEHOLDER_API_KEY: &str = "DUMMY_BREEZ_API_KEY";

/// A key file larger than this is not a key; it is ignored.
const MAX_API_KEY_FILE_BYTES: u64 = 4096;

/// Where the API key in a [`SparkConfig`] came from. Logged, never the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiKeySource {
    Environment,
    Cache,
    Server,
    File,
    CompileTime,
}

impl std::fmt::Display for ApiKeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Environment => "the BREEZ_API_KEY environment variable",
            Self::Cache => "the cached Connect API answer",
            Self::Server => "the Connect API",
            Self::File => "the breez-api-key file",
            Self::CompileTime => "the compile-time BREEZ_API_KEY",
        })
    }
}

/// Resolved Spark configuration for a cube.
///
/// The gui builds one of these at cube load time from the API key and the
/// cube's network / storage dir, then hands it to
/// [`crate::app::breez_spark::SparkClient::connect`] to drive the bridge
/// subprocess handshake.
#[derive(Debug, Clone)]
pub struct SparkConfig {
    pub api_key: String,
    pub network: ProtocolNetwork,
    pub storage_dir: std::path::PathBuf,
}

impl SparkConfig {
    /// Build a Spark config for the given bitcoin network. `api_key` is what
    /// [`super::api_key::resolve`] found; without one it stays empty, which
    /// the client reports as Spark not being configured.
    ///
    /// Returns `Err` for networks Spark doesn't support (testnet/signet)
    /// so callers can fall back to a disconnected placeholder.
    pub fn for_network(
        network: bitcoin::Network,
        storage_dir: std::path::PathBuf,
        api_key: Option<String>,
    ) -> Result<Self, SparkConfigError> {
        let protocol_network = match network {
            bitcoin::Network::Bitcoin => ProtocolNetwork::Mainnet,
            bitcoin::Network::Regtest => ProtocolNetwork::Regtest,
            other => return Err(SparkConfigError::UnsupportedNetwork(other)),
        };

        Ok(Self {
            api_key: api_key.unwrap_or_default(),
            network: protocol_network,
            storage_dir,
        })
    }
}

/// The places the API key can come from, as gathered for one Spark start.
#[derive(Debug, Default, Clone, Copy)]
pub struct ApiKeyInputs<'a> {
    pub environment: Option<&'a str>,
    pub cache: Option<&'a str>,
    pub server: Option<&'a str>,
    pub file: Option<&'a str>,
    pub compile_time: Option<&'a str>,
}

/// Picks the API key, in the order the module documentation gives. Each value
/// is trimmed, and an empty or all-whitespace value counts as absent, because
/// an exported-but-empty variable (`BREEZ_API_KEY=` in `.env`, or a CI
/// variable that expanded to nothing) must not hide the next source.
///
/// Pure, so the precedence is testable without touching the process
/// environment, the filesystem or the network.
pub fn resolve_api_key(inputs: ApiKeyInputs<'_>) -> Option<(String, ApiKeySource)> {
    [
        (inputs.environment, ApiKeySource::Environment),
        (inputs.cache, ApiKeySource::Cache),
        (inputs.server, ApiKeySource::Server),
        (inputs.file, ApiKeySource::File),
        (inputs.compile_time, ApiKeySource::CompileTime),
    ]
    .iter()
    .find_map(|&(value, source)| {
        let value = value?.trim();
        (!value.is_empty()).then(|| (value.to_string(), source))
    })
}

/// Where the key file may sit for an executable at `exe`, in lookup order:
/// beside it, then — when it is a macOS bundle's `Contents/MacOS/<exe>` — in
/// that bundle's `Contents/Resources`, the place a bundle keeps data files.
pub fn api_key_file_candidates(exe: &Path) -> Vec<PathBuf> {
    let Some(dir) = exe.parent() else {
        return Vec::new();
    };
    let mut candidates = vec![dir.join(API_KEY_FILE_NAME)];
    if dir.file_name().is_some_and(|name| name == "MacOS") {
        if let Some(contents) = dir.parent() {
            if contents.file_name().is_some_and(|name| name == "Contents") {
                candidates.push(contents.join("Resources").join(API_KEY_FILE_NAME));
            }
        }
    }
    candidates
}

/// The compile-time fallback. Release builds use `option_env!` too, so a
/// build with no key (the reproducible Linux release) still compiles.
pub(super) fn compile_time_api_key() -> Option<&'static str> {
    let baked = option_env!("BREEZ_API_KEY").filter(|value| !value.trim().is_empty());
    #[cfg(debug_assertions)]
    {
        baked.or(Some(DEBUG_PLACEHOLDER_API_KEY))
    }
    #[cfg(not(debug_assertions))]
    {
        baked
    }
}

/// Reads the first non-empty key file among `candidates`.
fn read_first_api_key_file(candidates: &[PathBuf]) -> Option<String> {
    candidates.iter().find_map(|path| read_api_key_file(path))
}

/// Reads the first non-empty key file that exists beside the running executable
/// (or in `Contents/Resources` for a macOS bundle).
pub(super) fn api_key_from_file() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    read_first_api_key_file(&api_key_file_candidates(&exe))
}

fn read_api_key_file(path: &Path) -> Option<String> {
    // Only a regular file: opening a FIFO of that name would block the loader.
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => {
            tracing::warn!("ignoring {}: not a regular file", path.display());
            return None;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!("cannot read {}: {}", path.display(), e);
            return None;
        }
    }
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) => {
            tracing::warn!("cannot open {}: {}", path.display(), e);
            return None;
        }
    };
    let mut bytes = Vec::new();
    if let Err(e) = file
        .take(MAX_API_KEY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
    {
        tracing::warn!("cannot read {}: {}", path.display(), e);
        return None;
    }
    if bytes.len() as u64 > MAX_API_KEY_FILE_BYTES {
        tracing::warn!(
            "ignoring {}: larger than {} bytes",
            path.display(),
            MAX_API_KEY_FILE_BYTES
        );
        return None;
    }
    let content = match String::from_utf8(bytes) {
        Ok(content) => content,
        Err(_) => {
            tracing::warn!("ignoring {}: not UTF-8 text", path.display());
            return None;
        }
    };
    // A byte-order mark (Windows editors add one) is not whitespace to trim().
    let trimmed = content.strip_prefix('\u{feff}').unwrap_or(&content).trim();
    if trimmed.is_empty() {
        tracing::warn!("ignoring {}: file is empty", path.display());
        return None;
    }
    Some(trimmed.to_string())
}

#[derive(Debug, Clone)]
pub enum SparkConfigError {
    UnsupportedNetwork(bitcoin::Network),
}

impl std::fmt::Display for SparkConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedNetwork(n) => {
                write!(f, "Spark wallet is not supported on {} network", n)
            }
        }
    }
}

impl std::error::Error for SparkConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn for_network_maps_bitcoin_and_regtest_to_protocol_networks() {
        let mainnet_dir = std::path::PathBuf::from("/tmp/spark-mainnet");
        let mainnet = SparkConfig::for_network(
            bitcoin::Network::Bitcoin,
            mainnet_dir.clone(),
            Some("key".to_string()),
        )
        .unwrap();
        assert_eq!(mainnet.api_key, "key");
        assert!(matches!(mainnet.network, ProtocolNetwork::Mainnet));
        assert_eq!(mainnet.storage_dir, mainnet_dir);

        let regtest_dir = std::path::PathBuf::from("/tmp/spark-regtest");
        let regtest =
            SparkConfig::for_network(bitcoin::Network::Regtest, regtest_dir.clone(), None).unwrap();
        // The client refuses an empty key as "not configured".
        assert!(regtest.api_key.is_empty());
        assert!(matches!(regtest.network, ProtocolNetwork::Regtest));
        assert_eq!(regtest.storage_dir, regtest_dir);
    }

    #[test]
    fn for_network_rejects_testnet_and_signet() {
        for network in [bitcoin::Network::Testnet, bitcoin::Network::Signet] {
            let err =
                SparkConfig::for_network(network, std::path::PathBuf::from("/tmp/spark"), None)
                    .unwrap_err();
            assert!(matches!(err, SparkConfigError::UnsupportedNetwork(n) if n == network));
            assert_eq!(
                err.to_string(),
                format!("Spark wallet is not supported on {} network", network)
            );
        }
    }

    /// Fills the sources in lookup order.
    fn inputs(values: [Option<&str>; 5]) -> ApiKeyInputs<'_> {
        let [environment, cache, server, file, compile_time] = values;
        ApiKeyInputs {
            environment,
            cache,
            server,
            file,
            compile_time,
        }
    }

    const KEYS: [(&str, ApiKeySource); 5] = [
        ("env-key", ApiKeySource::Environment),
        ("cached-key", ApiKeySource::Cache),
        ("served-key", ApiKeySource::Server),
        ("file-key", ApiKeySource::File),
        ("baked-key", ApiKeySource::CompileTime),
    ];

    #[test]
    fn first_source_with_a_key_wins() {
        // Absent, exported-but-empty (`BREEZ_API_KEY=`), and blank values must
        // all let the next source through.
        for absent in [None, Some(""), Some("  \n")] {
            for first in 0..=KEYS.len() {
                let mut values = KEYS.map(|(key, _)| Some(key));
                values[..first].fill(absent);
                let expected = KEYS
                    .get(first)
                    .map(|&(key, source)| (key.to_string(), source));
                assert_eq!(resolve_api_key(inputs(values)), expected);
            }
        }
    }

    #[test]
    fn values_are_trimmed() {
        // A key file usually ends in a newline.
        assert_eq!(
            resolve_api_key(inputs([None, None, None, Some(" file-key\n"), None])),
            Some(("file-key".to_string(), ApiKeySource::File))
        );
    }

    #[test]
    fn debug_builds_keep_the_placeholder_fallback() {
        // Many documented test commands rely on this; a release build has no
        // placeholder and reports Spark as not configured instead.
        #[cfg(debug_assertions)]
        assert!(compile_time_api_key().is_some_and(|key| !key.trim().is_empty()));
        #[cfg(debug_assertions)]
        if option_env!("BREEZ_API_KEY").is_none_or(|key| key.trim().is_empty()) {
            assert_eq!(compile_time_api_key(), Some("DUMMY_BREEZ_API_KEY"));
        }
    }

    #[test]
    fn key_file_sits_beside_the_executable() {
        assert_eq!(
            api_key_file_candidates(Path::new("/opt/coincube-desktop-1.2.0/coincube")),
            vec![PathBuf::from("/opt/coincube-desktop-1.2.0/breez-api-key")]
        );
    }

    #[test]
    fn macos_bundle_also_looks_in_resources() {
        assert_eq!(
            api_key_file_candidates(Path::new(
                "/Applications/COINCUBE.app/Contents/MacOS/Coincube"
            )),
            vec![
                PathBuf::from("/Applications/COINCUBE.app/Contents/MacOS/breez-api-key"),
                PathBuf::from("/Applications/COINCUBE.app/Contents/Resources/breez-api-key"),
            ]
        );
        // A directory merely called MacOS, outside a bundle, gets no extra path.
        assert_eq!(
            api_key_file_candidates(Path::new("/home/u/MacOS/coincube")).len(),
            1
        );
    }

    #[test]
    fn key_file_is_read_whole_and_oversized_files_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join(API_KEY_FILE_NAME);
        std::fs::write(&good, "file-key\n").unwrap();
        assert_eq!(read_api_key_file(&good).as_deref(), Some("file-key"));

        let missing = dir.path().join("absent");
        assert_eq!(read_api_key_file(&missing), None);

        let empty = dir.path().join("empty");
        std::fs::write(&empty, "").unwrap();
        assert_eq!(read_api_key_file(&empty), None);

        let blank = dir.path().join("blank");
        std::fs::write(&blank, "  \r\n\t").unwrap();
        assert_eq!(read_api_key_file(&blank), None);

        let bom_only = dir.path().join("bom-only");
        std::fs::write(&bom_only, "\u{feff} \n").unwrap();
        assert_eq!(read_api_key_file(&bom_only), None);

        let big = dir.path().join("big");
        std::fs::write(&big, "k".repeat(MAX_API_KEY_FILE_BYTES as usize + 1)).unwrap();
        assert_eq!(read_api_key_file(&big), None);

        let bom = dir.path().join("bom");
        std::fs::write(&bom, "\u{feff}file-key\r\n").unwrap();
        assert_eq!(read_api_key_file(&bom).as_deref(), Some("file-key"));

        let binary = dir.path().join("binary");
        std::fs::write(&binary, [0xff, 0xfe, 0x00]).unwrap();
        assert_eq!(read_api_key_file(&binary), None);

        // A directory of that name is not a key file.
        assert_eq!(read_api_key_file(dir.path()), None);
    }

    #[test]
    fn blank_first_key_file_falls_through_to_macos_resources() {
        let dir = tempfile::tempdir().unwrap();
        let contents = dir.path().join("COINCUBE.app").join("Contents");
        let macos_dir = contents.join("MacOS");
        let resources_dir = contents.join("Resources");
        std::fs::create_dir_all(&macos_dir).unwrap();
        std::fs::create_dir_all(&resources_dir).unwrap();

        let exe = macos_dir.join("Coincube");
        let macos_key = macos_dir.join(API_KEY_FILE_NAME);
        let resources_key = resources_dir.join(API_KEY_FILE_NAME);
        std::fs::write(&resources_key, "resources-key\n").unwrap();

        // Empty, whitespace-only, and BOM-only files beside the executable must
        // not hide Contents/Resources/breez-api-key.
        for blank in ["", "  \n\t", "\u{feff}\r\n"] {
            std::fs::write(&macos_key, blank).unwrap();
            assert_eq!(
                read_first_api_key_file(&api_key_file_candidates(&exe)).as_deref(),
                Some("resources-key")
            );
        }

        // A non-empty file beside the executable still takes precedence.
        std::fs::write(&macos_key, "macos-key\n").unwrap();
        assert_eq!(
            read_first_api_key_file(&api_key_file_candidates(&exe)).as_deref(),
            Some("macos-key")
        );
    }
}
