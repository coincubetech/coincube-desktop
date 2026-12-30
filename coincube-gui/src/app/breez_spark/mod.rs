//! Spark wallet backend — gui-side surface.
//!
//! The actual [`breez-sdk-spark`] integration runs in a sibling binary
//! (`coincube-spark-bridge`) because the Spark SDK and `coincubed` can't be
//! linked into the same process (incompatible `rusqlite` / `libsqlite3-sys`
//! dep graphs). See [`coincube-spark-bridge/Cargo.toml`] for the
//! accompanying standalone workspace.
//!
//! Public API:
//! - [`config::SparkConfig`]: what the bridge needs to start, and the order
//!   the Breez API key's sources are tried in.
//! - [`api_key`]: gathers those sources at each start, fetching the key from
//!   the Connect API and caching it.
//! - [`assets::SparkAsset`]: placeholder asset registry — BTC and
//!   Lightning only for now.
//! - [`client::SparkClient`]: cloneable subprocess handle, async
//!   methods for `get_info` / `list_payments` / `shutdown`.
//! - [`load_spark_client`]: convenience loader that resolves the cube's
//!   Spark [`MasterSigner`] from a [`SeedSource`] — the encrypted seed
//!   file, or a signer the caller already holds — builds a
//!   [`SparkConfig`], and hands the mnemonic to the bridge.

pub mod api_key;
pub mod assets;
pub mod client;
pub mod config;
pub mod startup;

pub use assets::SparkAsset;
pub use client::{SparkClient, SparkClientError, SparkClientEvent};
pub use config::{SparkConfig, SparkConfigError};
pub use startup::{SparkOutcome, SparkStartup, SparkUnavailable};

use std::path::Path;
use std::sync::Arc;

use coincube_core::miniscript::bitcoin::{bip32::Fingerprint, Network};
use zeroize::Zeroizing;

use crate::app::seed_source::SeedSource;

/// Load the Spark backend for a cube, taking its master seed from `seed`.
///
/// Takes a [`SeedSource`], as [`crate::app::cube_signer::CubeSigner::resolve`]
/// does — a passkey Cube has no seed file, so the source
/// has to be explicit rather than "fingerprint plus PIN". The Spark SDK needs
/// the raw mnemonic on `connect`, so this function:
/// 1. resolves the [`coincube_core::signer::MasterSigner`] from `seed`;
/// 2. extracts its mnemonic;
/// 3. passes the mnemonic to the bridge subprocess via stdin;
/// 4. drops the mnemonic string (zeroized) as soon as the bridge
///    confirms init success.
///
/// Returns [`SparkLoadError::NetworkNotSupported`] for non-mainnet/regtest
/// networks so the caller can skip Spark setup without hard-failing.
pub async fn load_spark_client(
    datadir: &Path,
    network: Network,
    seed: SeedSource<'_>,
    cube_id: &str,
) -> Result<Arc<SparkClient>, SparkLoadError> {
    // Only mainnet and regtest are supported — reject unsupported
    // networks early rather than waiting for the bridge handshake
    // to error out.
    match network {
        Network::Bitcoin | Network::Regtest => {}
        _ => return Err(SparkLoadError::NetworkNotSupported(network)),
    }

    let spark_signer_fingerprint = seed.fingerprint();

    // `resolve` prefers the signer the unlock already decrypted — same
    // reasoning as `CubeSigner::resolve`. Spark runs immediately after it, so
    // without that a single unlock paid three full Argon2id derivations
    // instead of one.
    let signer = seed
        .resolve(datadir, network, cube_id)
        .map_err(|e| match e {
            coincube_core::signer::SignerError::MnemonicStorage(io_err)
                if io_err.kind() == std::io::ErrorKind::NotFound =>
            {
                SparkLoadError::SignerNotFound(spark_signer_fingerprint)
            }
            _ => SparkLoadError::SignerError(e.to_string()),
        })?;

    // Before the mnemonic is extracted: a first start may wait for the API.
    let Some((api_key, _)) = api_key::resolve(datadir).await else {
        return Err(SparkLoadError::NoApiKey);
    };

    // Extract the mnemonic as a Zeroizing<String> so the buffer is
    // scrubbed after the bridge has accepted it.
    let mnemonic: Zeroizing<String> = signer.mnemonic_str();

    // Namespace the Spark SDK storage by fingerprint so multiple cubes
    // on the same install each get their own database. Without this,
    // two cubes sharing a datadir would read each other's wallet state.
    let storage_dir = datadir
        .join("spark")
        .join(spark_signer_fingerprint.to_string());
    if let Err(e) = std::fs::create_dir_all(&storage_dir) {
        return Err(SparkLoadError::Config(format!(
            "failed to create Spark storage dir {}: {}",
            storage_dir.display(),
            e
        )));
    }

    let config = SparkConfig::for_network(network, storage_dir, Some(api_key))
        .map_err(|e| SparkLoadError::Config(e.to_string()))?;

    let client = SparkClient::connect(config, mnemonic.as_str())
        .await
        .map_err(SparkLoadError::from)?;

    // `mnemonic` Zeroizing<String> is dropped here; the bridge has its
    // own copy for the session lifetime.
    Ok(Arc::new(client))
}

/// Error type for [`load_spark_client`].
#[derive(Debug, Clone)]
pub enum SparkLoadError {
    NetworkNotSupported(Network),
    SignerNotFound(Fingerprint),
    SignerError(String),
    NoApiKey,
    Config(String),
    Client(SparkClientError),
}

impl std::fmt::Display for SparkLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NetworkNotSupported(n) => {
                write!(f, "Spark wallet is not supported on {} network", n)
            }
            Self::SignerNotFound(fp) => {
                write!(f, "Spark wallet signer not found for fingerprint: {}", fp)
            }
            Self::SignerError(msg) => write!(f, "Spark signer error: {}", msg),
            Self::NoApiKey => write!(
                f,
                "no Breez API key: the COINCUBE API did not serve one, and none is set or \
                 stored on this computer"
            ),
            Self::Config(msg) => write!(f, "Spark config error: {}", msg),
            Self::Client(err) => write!(f, "Spark client error: {}", err),
        }
    }
}

impl std::error::Error for SparkLoadError {}

impl From<&SparkLoadError> for SparkUnavailable {
    fn from(error: &SparkLoadError) -> Self {
        match error {
            SparkLoadError::NetworkNotSupported(_) => Self::UnsupportedNetwork,
            SparkLoadError::SignerNotFound(_) => Self::NoSigner,
            SparkLoadError::NoApiKey => Self::NoApiKey,
            SparkLoadError::SignerError(_)
            | SparkLoadError::Config(_)
            | SparkLoadError::Client(_) => Self::StartFailed,
        }
    }
}

impl From<SparkClientError> for SparkLoadError {
    fn from(value: SparkClientError) -> Self {
        Self::Client(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use coincube_spark_protocol::ErrorKind;

    #[test]
    fn each_load_error_gives_its_reason() {
        let fingerprint = Fingerprint::from([0xaa, 0xbb, 0xcc, 0xdd]);
        for (error, reason) in [
            (
                SparkLoadError::NetworkNotSupported(Network::Signet),
                SparkUnavailable::UnsupportedNetwork,
            ),
            (
                SparkLoadError::SignerNotFound(fingerprint),
                SparkUnavailable::NoSigner,
            ),
            (SparkLoadError::NoApiKey, SparkUnavailable::NoApiKey),
            (
                SparkLoadError::SignerError("locked".into()),
                SparkUnavailable::StartFailed,
            ),
            (
                SparkLoadError::Config("disk full".into()),
                SparkUnavailable::StartFailed,
            ),
            (
                SparkLoadError::Client(SparkClientError::BridgeUnavailable("gone".into())),
                SparkUnavailable::StartFailed,
            ),
        ] {
            assert_eq!(SparkUnavailable::from(&error), reason, "{}", error);
        }
    }

    #[tokio::test]
    async fn load_spark_client_rejects_unsupported_networks_before_loading_signer() {
        let fingerprint = Fingerprint::from([0xaa, 0xbb, 0xcc, 0xdd]);
        let datadir = std::path::Path::new("/this/path/should/not/be/read");

        for network in [Network::Testnet, Network::Signet] {
            let err = load_spark_client(
                datadir,
                network,
                SeedSource::encrypted_file(fingerprint, "pin"),
                "cube-a",
            )
            .await
            .unwrap_err();
            assert!(matches!(
                err,
                SparkLoadError::NetworkNotSupported(n) if n == network
            ));
        }
    }

    #[test]
    fn load_errors_keep_actionable_context_in_display_strings() {
        let fingerprint = Fingerprint::from([0xaa, 0xbb, 0xcc, 0xdd]);

        assert_eq!(
            SparkLoadError::NetworkNotSupported(Network::Testnet).to_string(),
            "Spark wallet is not supported on testnet network"
        );
        assert_eq!(
            SparkLoadError::SignerNotFound(fingerprint).to_string(),
            "Spark wallet signer not found for fingerprint: aabbccdd"
        );
        assert_eq!(
            SparkLoadError::SignerError("bad pin".to_string()).to_string(),
            "Spark signer error: bad pin"
        );
        assert_eq!(
            SparkLoadError::Config("missing key".to_string()).to_string(),
            "Spark config error: missing key"
        );

        let client = SparkClientError::BridgeError {
            kind: ErrorKind::BadRequest,
            message: "invalid handle".to_string(),
        };
        assert_eq!(
            SparkLoadError::from(client).to_string(),
            "Spark client error: Spark bridge error (bad request): invalid handle"
        );
    }
}
