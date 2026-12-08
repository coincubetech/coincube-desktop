//! Opt-in public BTCB2 wallet authority. Never used for split/claim observations.
//! The explorer is trusted for current chain data; a pinned post-fork checkpoint
//! prevents ordinary Bitcoin endpoints from being mistaken for BTCB2.
use coincube_core::{chain::ChainId, miniscript::bitcoin::BlockHash};
use coincubed::connect::{AdmissionError, TrustedChainAnchor};
use serde::Deserialize;
use std::{
    str::FromStr,
    time::{Duration, SystemTime},
};

pub(super) const BASE: &str = coincubed::connect::BTCB2_PUBLIC_ESPLORA;
const CHECKPOINT_HEIGHT: u32 = 961640;
// First extended-header BTCB2 block. Compared against Connect and mempool.guide.
const CHECKPOINT_HASH: &str = "0000000000000050c1e5f69672f459293be14f46e5a494e7a8c8541396f18eeb";
const LIMIT: usize = 65536;

#[derive(Deserialize)]
struct Block {
    id: BlockHash,
    height: u32,
    mediantime: u32,
}

async fn get(client: &reqwest::Client, base: &str, path: &str) -> Result<Vec<u8>, AdmissionError> {
    let mut response = client
        .get(format!("{base}/{path}"))
        .send()
        .await
        .map_err(|_| AdmissionError::Unavailable)?;
    if response.status() != 200 {
        return Err(AdmissionError::Unavailable);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| AdmissionError::Unavailable)?
    {
        if chunk.len() > LIMIT.saturating_sub(body.len()) {
            return Err(AdmissionError::InvalidBackend);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn hash(
    client: &reqwest::Client,
    base: &str,
    path: &str,
) -> Result<BlockHash, AdmissionError> {
    let bytes = get(client, base, path).await?;
    let value = std::str::from_utf8(&bytes).map_err(|_| AdmissionError::InvalidBackend)?;
    BlockHash::from_str(value.trim()).map_err(|_| AdmissionError::InvalidBackend)
}

pub(super) async fn anchor_at(base: &str) -> Result<TrustedChainAnchor, AdmissionError> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("COINCUBE-Desktop")
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|_| AdmissionError::Unavailable)?;
    tokio::time::timeout(Duration::from_secs(20), async {
        let checkpoint = hash(&client, base, &format!("block-height/{CHECKPOINT_HEIGHT}")).await?;
        if checkpoint.to_string() != CHECKPOINT_HASH {
            return Err(AdmissionError::WrongChain);
        }
        let observed_at = SystemTime::now();
        let tip = hash(&client, base, "blocks/tip/hash").await?;
        let block: Block =
            serde_json::from_slice(&get(&client, base, &format!("block/{tip}")).await?)
                .map_err(|_| AdmissionError::InvalidBackend)?;
        if block.id != tip || block.height < CHECKPOINT_HEIGHT {
            return Err(AdmissionError::WrongChain);
        }
        let header_hex = get(&client, base, &format!("block/{tip}/header")).await?;
        let header_hex =
            std::str::from_utf8(&header_hex).map_err(|_| AdmissionError::InvalidBackend)?;
        let header: Vec<u8> =
            coincube_core::miniscript::bitcoin::hex::FromHex::from_hex(header_hex.trim())
                .map_err(|_| AdmissionError::InvalidBackend)?;
        coincube_core::btcb2_block::verify_extended_header(&header, tip, block.height)
            .map_err(|_| AdmissionError::HashMismatch)?;
        // Bracket the observation and bind the JSON tip to the active chain.
        if hash(&client, base, &format!("block-height/{}", block.height)).await? != tip
            || hash(&client, base, "blocks/tip/hash").await? != tip
        {
            return Err(AdmissionError::ChangedDuringOperation);
        }
        Ok(TrustedChainAnchor {
            chain: ChainId::BitcoinBlake2b,
            height: block.height,
            hash: tip,
            median_time_past: block.mediantime,
            observed_at,
        })
    })
    .await
    .map_err(|_| AdmissionError::Unavailable)?
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use coincube_core::miniscript::bitcoin::hex::DisplayHex;
    use httpmock::prelude::*;

    pub(crate) fn fixture(server: &MockServer, prefix: &str) {
        let hash = "000000000000000065508ea018e19120795fb5af170a89853ad3b477343fd252";
        let header =
            &include_bytes!("../../../../coincube-core/tests/data/btcb2_block_979904.raw")[..164];
        for (path, body) in [
            (
                format!("block-height/{CHECKPOINT_HEIGHT}"),
                CHECKPOINT_HASH.to_owned(),
            ),
            ("blocks/tip/hash".into(), hash.into()),
            ("block-height/979904".into(), hash.into()),
            (
                format!("block/{hash}"),
                serde_json::json!({"id":hash,"height":979904,"mediantime":1700000000}).to_string(),
            ),
            (format!("block/{hash}/header"), header.to_lower_hex_string()),
        ] {
            server.mock(|when, then| {
                when.method(GET)
                    .path(format!("{prefix}/{path}"))
                    .matches(|request| {
                        request.headers.as_ref().is_none_or(|headers| {
                            headers.iter().all(|(name, _)| {
                                !matches!(
                                    name.to_ascii_lowercase().as_str(),
                                    "authorization" | "x-device-fingerprint" | "x-device-name"
                                )
                            })
                        })
                    });
                then.status(200).body(body);
            });
        }
    }

    #[tokio::test]
    async fn rejects_header_tampering_and_reorg_during_public_observation() {
        for tamper_header in [true, false] {
            let server = MockServer::start();
            let path = if tamper_header {
                "/block/000000000000000065508ea018e19120795fb5af170a89853ad3b477343fd252/header"
            } else {
                "/block-height/979904"
            };
            server.mock(|when, then| {
                when.path(path);
                then.status(200)
                    .body("00".repeat(if tamper_header { 164 } else { 32 }));
            });
            fixture(&server, "");
            let error = anchor_at(&server.base_url()).await.unwrap_err();
            assert_eq!(
                error,
                if tamper_header {
                    AdmissionError::HashMismatch
                } else {
                    AdmissionError::ChangedDuringOperation
                }
            );
        }
    }

    #[tokio::test]
    async fn public_anchor_checks_checkpoint_extended_header_and_active_tip_without_credentials() {
        let server = MockServer::start();
        fixture(&server, "");
        let anchor = anchor_at(&server.base_url()).await.unwrap();
        assert_eq!(anchor.chain, ChainId::BitcoinBlake2b);
        assert_eq!(anchor.height, 979904);
    }

    #[tokio::test]
    async fn refuses_bitcoin_or_other_checkpoint_before_fetching_tip() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.path(format!("/block-height/{CHECKPOINT_HEIGHT}"));
            then.status(200).body("00".repeat(32));
        });
        let tip = server.mock(|when, then| {
            when.path("/blocks/tip/hash");
            then.status(200).body(CHECKPOINT_HASH);
        });
        assert_eq!(
            anchor_at(&server.base_url()).await,
            Err(AdmissionError::WrongChain)
        );
        tip.assert_hits(0);
    }

    #[tokio::test]
    async fn refuses_redirects_instead_of_following_them() {
        let server = MockServer::start();
        let redirected = server.mock(|when, then| {
            when.path("/redirected");
            then.status(200).body(CHECKPOINT_HASH);
        });
        server.mock(|when, then| {
            when.path(format!("/block-height/{CHECKPOINT_HEIGHT}"));
            then.status(302)
                .header("Location", format!("{}/redirected", server.base_url()));
        });
        assert_eq!(
            anchor_at(&server.base_url()).await,
            Err(AdmissionError::Unavailable)
        );
        redirected.assert_hits(0);
    }
}
