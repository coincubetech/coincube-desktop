//! Ephemeral authenticated Connect authority. Never serialized into daemon configuration.
use crate::config::EsploraConfig;
use coincube_core::chain::ChainId;
use miniscript::bitcoin::BlockHash;
use std::{
    fmt,
    sync::Arc,
    time::{Duration, SystemTime},
};

/// Fresh chain evidence from Connect or the explicitly supported public BTCB2 wallet source.
/// Connect verifies a post-fork RPC header; the public source checks its pinned
/// post-fork checkpoint and an extended tip header. Both are trusted-service
/// observations, not SPV/consensus verification or split/claim spend permission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedChainAnchor {
    pub chain: ChainId,
    pub height: u32,
    pub hash: BlockHash,
    /// Informational RPC metadata; never Claim/expiry authorization by itself.
    pub median_time_past: u32,
    pub observed_at: SystemTime,
}

/// Implementations must bind their trusted source to the requested chain.
/// They may cache successful responses for at most MAX_ANCHOR_AGE, never errors.
/// Calls occur at operation boundaries, not per transaction within a BDK scan.
pub trait ConnectAnchorAuthority: Send + Sync {
    fn fresh_anchor(&self) -> Result<TrustedChainAnchor, AdmissionError>;
}

pub const BTCB2_PUBLIC_ESPLORA: &str = "https://mempool.guide/api";

pub const MAX_ANCHOR_AGE: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionError {
    MissingAuth,
    IndexerBehind,
    Throttled,
    Aborted,
    Unavailable,
    WrongChain,
    Stale,
    HashMismatch,
    ChangedDuringOperation,
    InvalidBackend,
}
impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Connect chain admission refused: {:?}", self)
    }
}
impl std::error::Error for AdmissionError {}

/// An immutable wallet provider chain and its chain-verification authority.
/// Replacing credentials/provider requires constructing and admitting a new context.
pub struct ConnectBackend {
    chain: ChainId,
    endpoint: String,
    public_fallback: Option<String>,
    authority: Arc<dyn ConnectAnchorAuthority>,
}
impl fmt::Debug for ConnectBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectBackend")
            .field("chain", &self.chain)
            .finish_non_exhaustive()
    }
}
impl ConnectBackend {
    pub fn new(
        chain: ChainId,
        endpoint: String,
        bearer_token: String,
        authority: Arc<dyn ConnectAnchorAuthority>,
    ) -> Result<Self, AdmissionError> {
        if !chain.is_blake2b() {
            return Err(AdmissionError::WrongChain);
        }
        if bearer_token.trim().is_empty() {
            return Err(AdmissionError::MissingAuth);
        }
        if endpoint.trim().is_empty() {
            return Err(AdmissionError::InvalidBackend);
        }
        Ok(Self {
            chain,
            endpoint,
            public_fallback: None,
            authority,
        })
    }
    /// Enable only the pinned public mainnet provider; never a Bitcoin/testnet fallback.
    pub fn with_btcb2_public_fallback(mut self) -> Self {
        if self.chain == ChainId::BitcoinBlake2b {
            self.public_fallback = Some(BTCB2_PUBLIC_ESPLORA.to_owned());
        }
        self
    }
    #[cfg(test)]
    pub(crate) fn with_test_fallback(mut self, endpoint: String) -> Self {
        self.public_fallback = Some(endpoint);
        self
    }
    pub(crate) fn config(&self) -> EsploraConfig {
        EsploraConfig {
            addr: self.endpoint.clone(),
            // The authority owns authenticated anchor access. Proxy reads and
            // transaction submission must not link wallet activity to an account.
            token: None,
            fallback_addr: self.public_fallback.clone(),
            fallback_token: None,
            secondary_fallback_addr: None,
            secondary_fallback_token: None,
        }
    }
    pub(crate) fn matches_selection(&self, config: &EsploraConfig) -> bool {
        config.addr == self.endpoint
            && config.fallback_addr.is_none()
            && config.secondary_fallback_addr.is_none()
    }
    pub(crate) fn chain(&self) -> ChainId {
        self.chain
    }
    pub(crate) fn validate(
        &self,
        hash_at: impl FnMut(u32) -> Result<BlockHash, AdmissionError>,
    ) -> Result<TrustedChainAnchor, AdmissionError> {
        self.validate_at(SystemTime::now(), hash_at)
    }
    fn validate_at(
        &self,
        now: SystemTime,
        mut hash_at: impl FnMut(u32) -> Result<BlockHash, AdmissionError>,
    ) -> Result<TrustedChainAnchor, AdmissionError> {
        let anchor = self.authority.fresh_anchor()?;
        if anchor.chain != self.chain {
            return Err(AdmissionError::WrongChain);
        }
        let age = now
            .duration_since(anchor.observed_at)
            .map_err(|_| AdmissionError::Stale)?;
        if age > MAX_ANCHOR_AGE {
            return Err(AdmissionError::Stale);
        }
        if hash_at(anchor.height)? != anchor.hash {
            return Err(AdmissionError::HashMismatch);
        }
        Ok(anchor)
    }
    pub(crate) fn revalidate(
        &self,
        before: &TrustedChainAnchor,
        hash_at: impl FnMut(u32) -> Result<BlockHash, AdmissionError>,
    ) -> Result<(), AdmissionError> {
        self.revalidate_at(before, SystemTime::now(), hash_at)
    }
    fn revalidate_at(
        &self,
        before: &TrustedChainAnchor,
        now: SystemTime,
        mut hash_at: impl FnMut(u32) -> Result<BlockHash, AdmissionError>,
    ) -> Result<(), AdmissionError> {
        let after = self.validate_at(now, &mut hash_at)?;
        if after.height < before.height {
            return Err(AdmissionError::ChangedDuringOperation);
        }
        if after.height == before.height {
            if after.hash != before.hash {
                return Err(AdmissionError::ChangedDuringOperation);
            }
        } else if hash_at(before.height)? != before.hash {
            return Err(AdmissionError::ChangedDuringOperation);
        }
        // The after observation must be fresh; the before observation may be old
        // after a long scan. Growth is safe only while the old anchor remains.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use miniscript::bitcoin::hashes::Hash;
    use std::sync::Mutex;
    struct Authority(Mutex<TrustedChainAnchor>);
    impl ConnectAnchorAuthority for Authority {
        fn fresh_anchor(&self) -> Result<TrustedChainAnchor, AdmissionError> {
            Ok(self.0.lock().unwrap().clone())
        }
    }
    fn fixture() -> (ConnectBackend, Arc<Authority>, BlockHash) {
        let hash = BlockHash::from_byte_array([7; 32]);
        let source = Arc::new(Authority(Mutex::new(TrustedChainAnchor {
            chain: ChainId::BitcoinBlake2b,
            height: 900_000,
            hash,
            median_time_past: 1_000,
            observed_at: SystemTime::now(),
        })));
        let backend = ConnectBackend::new(
            ChainId::BitcoinBlake2b,
            "https://fixture.invalid".into(),
            "synthetic-jwt".into(),
            source.clone(),
        )
        .unwrap();
        (backend, source, hash)
    }
    #[test]
    fn long_operation_accepts_refreshed_growth_but_not_reorg_rollback_or_stale_authority() {
        let (backend, source, old_hash) = fixture();
        let start = SystemTime::now();
        source.0.lock().unwrap().observed_at = start;
        let before = backend.validate_at(start, |_| Ok(old_hash)).unwrap();
        let end = start + Duration::from_secs(180);
        let new_hash = BlockHash::from_byte_array([9; 32]);
        {
            let mut anchor = source.0.lock().unwrap();
            anchor.height += 1;
            anchor.hash = new_hash;
            anchor.observed_at = end;
        }
        assert!(backend
            .revalidate_at(&before, end, |height| Ok(if height == before.height {
                old_hash
            } else {
                new_hash
            }))
            .is_ok());
        assert_eq!(
            backend.revalidate_at(&before, end, |_| Ok(new_hash)),
            Err(AdmissionError::ChangedDuringOperation)
        );
        source.0.lock().unwrap().height = before.height - 1;
        assert_eq!(
            backend.revalidate_at(&before, end, |_| Ok(new_hash)),
            Err(AdmissionError::ChangedDuringOperation)
        );
        source.0.lock().unwrap().height = before.height + 1;
        source.0.lock().unwrap().observed_at = start;
        assert_eq!(
            backend.revalidate_at(&before, end, |_| Ok(new_hash)),
            Err(AdmissionError::Stale)
        );
        source.0.lock().unwrap().chain = ChainId::BitcoinBlake2bTestnet4;
        assert_eq!(
            backend.revalidate_at(&before, end, |_| Ok(new_hash)),
            Err(AdmissionError::WrongChain)
        );
    }

    #[test]
    fn admission_refuses_wrong_chain_stale_future_lag_and_hash() {
        let (backend, source, hash) = fixture();
        assert!(backend.validate(|_| Ok(hash)).is_ok());
        assert_eq!(
            backend.validate(|_| Err(AdmissionError::Unavailable)),
            Err(AdmissionError::Unavailable)
        );
        assert_eq!(
            backend.validate(|_| Ok(BlockHash::from_byte_array([8; 32]))),
            Err(AdmissionError::HashMismatch)
        );
        source.0.lock().unwrap().chain = ChainId::Bitcoin;
        assert_eq!(
            backend.validate(|_| panic!("wrong chain must not call provider")),
            Err(AdmissionError::WrongChain)
        );
        source.0.lock().unwrap().chain = ChainId::BitcoinBlake2b;
        source.0.lock().unwrap().observed_at =
            SystemTime::now() - MAX_ANCHOR_AGE - Duration::from_secs(1);
        assert_eq!(
            backend.validate(|_| panic!("stale authority must not call provider")),
            Err(AdmissionError::Stale)
        );
        source.0.lock().unwrap().observed_at = SystemTime::now() + Duration::from_secs(60);
        assert_eq!(backend.validate(|_| Ok(hash)), Err(AdmissionError::Stale));
    }
    #[test]
    fn changed_anchor_discards_result_and_never_reuses_provider_trust() {
        let (backend, source, hash) = fixture();
        let before = backend.validate(|_| Ok(hash)).unwrap();
        source.0.lock().unwrap().hash = BlockHash::from_byte_array([9; 32]);
        assert_eq!(
            backend.revalidate(&before, |_| Ok(hash)),
            Err(AdmissionError::HashMismatch)
        );
        let new_hash = source.0.lock().unwrap().hash;
        assert_eq!(
            backend.revalidate(&before, |_| Ok(new_hash)),
            Err(AdmissionError::ChangedDuringOperation)
        );
        let current = backend.validate(|_| Ok(new_hash)).unwrap();
        assert!(backend.revalidate(&current, |_| Ok(new_hash)).is_ok());
    }
    #[test]
    fn public_fallback_is_mainnet_only_and_never_contains_tokens() {
        let (backend, source, _) = fixture();
        let config = backend.with_btcb2_public_fallback().config();
        assert_eq!(config.fallback_addr.as_deref(), Some(BTCB2_PUBLIC_ESPLORA));
        assert!(config.token.is_none() && config.fallback_token.is_none());
        let testnet = ConnectBackend::new(
            ChainId::BitcoinBlake2bTestnet4,
            "https://fixture.invalid/testnet4".into(),
            "test-token".into(),
            source,
        )
        .unwrap();
        assert!(testnet
            .with_btcb2_public_fallback()
            .config()
            .fallback_addr
            .is_none());
    }

    #[test]
    fn runtime_auth_is_required_and_redacted() {
        let (backend, source, _) = fixture();
        assert!(!format!("{:?}", backend).contains("synthetic-jwt"));
        assert_eq!(
            ConnectBackend::new(
                ChainId::BitcoinBlake2b,
                "fixture".into(),
                String::new(),
                source
            )
            .unwrap_err(),
            AdmissionError::MissingAuth
        );
        let config = backend.config();
        assert!(config.fallback_addr.is_none() && config.secondary_fallback_addr.is_none());
    }
}
