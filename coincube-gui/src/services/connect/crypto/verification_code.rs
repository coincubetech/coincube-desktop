//! Short verification codes a person compares between this computer and
//! their phone (CDSK-79 findings D1 and D2).
//!
//! ## Why
//!
//! Some public keys reach this computer, or the phone, only through Connect:
//!
//! - D1: the phone's `owner-self` recovery key, whose xpub this computer
//!   seals the master seed and Vault descriptor to;
//! - D2: this computer's one-off recovery transport key, which the phone
//!   wraps the escrow key to during heir recovery or owner restore.
//!
//! Connect relays these keys and does not pin them, so a compromised Connect
//! could swap in a key of its own. A code derived from the key, shown on both
//! screens, lets the person catch that. The code authenticates nothing by
//! itself. It works only if the person compares it, so the UI must ask
//! them to.
//!
//! ## Construction (byte-exact; COINCUBE Mobile computes the same)
//!
//! ```text
//! h    = SHA-256( utf8(domain) || 0x00 || input )
//! v    = u64_be(h[0..8]) >> 4                       // top 60 bits
//! code = 12 Crockford base32 chars of v, 5 bits each, most significant
//!        first, alphabet 0123456789ABCDEFGHJKMNPQRSTVWXYZ, shown XXXX-XXXX-XXXX
//! ```
//!
//! | Purpose | Domain | Input |
//! |---|---|---|
//! | D1 | `coincube-verify-owner-self-key-v1` | 78-byte BIP32 serialization of the account xpub |
//! | D2 | `coincube-verify-recovery-transport-v1` | 33-byte compressed SEC1 public key |
//!
//! Sixty bits means an attacker who wants a key of its own to show the same
//! code must search about 2^60 keys, which is far out of reach during a
//! recovery and expensive even offline for the long-lived D1 key. The
//! domains keep a code for one purpose from ever matching a code for
//! the other.

use coincube_core::miniscript::bitcoin::bip32::Xpub;
use sha2::Digest;

/// Domain for the phone's `owner-self` recovery key (D1).
pub const OWNER_SELF_KEY_DOMAIN: &str = "coincube-verify-owner-self-key-v1";
/// Domain for this computer's per-recovery transport key (D2).
pub const RECOVERY_TRANSPORT_DOMAIN: &str = "coincube-verify-recovery-transport-v1";

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CHARS: usize = 12;

/// A 12-character verification code, displayed as `XXXX-XXXX-XXXX`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationCode(String);

impl VerificationCode {
    /// The grouped form, `XXXX-XXXX-XXXX`, for display.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for VerificationCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn code_for(domain: &str, input: &[u8]) -> VerificationCode {
    let mut hasher = sha2::Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update([0u8]);
    hasher.update(input);
    let digest = hasher.finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    let value = u64::from_be_bytes(first) >> 4;
    let mut out = String::with_capacity(CHARS + 2);
    for i in 0..CHARS {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        let shift = 5 * (CHARS - 1 - i);
        let index = ((value >> shift) & 0x1f) as usize;
        out.push(ALPHABET[index] as char);
    }
    VerificationCode(out)
}

/// The code for the phone's `owner-self` recovery key (D1).
pub fn owner_self_key_code(xpub: &Xpub) -> VerificationCode {
    code_for(OWNER_SELF_KEY_DOMAIN, &xpub.encode())
}

/// The code for this computer's per-recovery transport public key (D2).
/// `pubkey` is the 33-byte compressed SEC1 encoding.
pub fn recovery_transport_code(pubkey: &[u8; 33]) -> VerificationCode {
    code_for(RECOVERY_TRANSPORT_DOMAIN, pubkey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::TryInto;
    use std::str::FromStr;

    // Synthetic vectors shared with COINCUBE Mobile. The xpub is the
    // cube-xpub-envelope KAT xpub (`cube_enc_key.rs`), from the all-`abandon`
    // test mnemonic; the two pubkeys are that KAT's P and E.
    const KAT_XPUB: &str = "tpubDFH9dgzveyD8zTbPUFuLrGmCydNvxehyNdUXKJAQN8x4aZ4j6UZqGfnqFrD4NqyaTVGKbvEW54tsvPTK2UoSbCC1PJY8iCNiwTL3RWZEheQ";
    const KAT_XPUB_78: &str = "043587cf04bac14839800000021d4fbebdd967e1af714c0997d38fcf670b5ce9d301c0440bbcc3b6a20eb7721c03568ea1f36051916ed1b690c39e12a8e70603b280bd30ce5f281f2918a55363aa";
    const KAT_P: &str = "0217af5fa4d4b084db9cde6a882ebc99a8e18532371fa1cf267ab66878d103d33b";
    const KAT_E: &str = "032c0b7cf95324a07d05398b240174dc0c2be444d96b159aa6c7f7b1e668680991";

    fn pk(hex_str: &str) -> [u8; 33] {
        hex::decode(hex_str).unwrap().try_into().unwrap()
    }

    #[test]
    fn owner_self_code_matches_the_shared_vector() {
        let xpub = Xpub::from_str(KAT_XPUB).unwrap();
        assert_eq!(hex::encode(xpub.encode()), KAT_XPUB_78);
        assert_eq!(owner_self_key_code(&xpub).as_str(), "QFSK-3KXM-TF1D");
    }

    #[test]
    fn recovery_transport_codes_match_the_shared_vectors() {
        assert_eq!(
            recovery_transport_code(&pk(KAT_P)).as_str(),
            "8X0F-VN96-GP3R"
        );
        assert_eq!(
            recovery_transport_code(&pk(KAT_E)).as_str(),
            "JWPD-EV4H-PDSZ"
        );
    }

    #[test]
    fn domains_separate_the_same_input() {
        let input = pk(KAT_P);
        assert_ne!(
            code_for(OWNER_SELF_KEY_DOMAIN, &input),
            code_for(RECOVERY_TRANSPORT_DOMAIN, &input)
        );
    }

    #[test]
    fn a_code_is_three_groups_of_four_from_the_crockford_alphabet() {
        let code = recovery_transport_code(&pk(KAT_E));
        let groups: Vec<&str> = code.as_str().split('-').collect();
        assert_eq!(groups.len(), 3);
        for g in groups {
            assert_eq!(g.len(), 4);
            assert!(g.bytes().all(|b| ALPHABET.contains(&b)));
        }
    }
}
