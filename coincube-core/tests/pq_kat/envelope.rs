//! Test-only reference encoder and strict reader for the Option B envelope
//! candidate in `docs/SPEC-pq-envelope-v2.md`. Section numbers below refer to
//! that document.
//!
//! Nothing here is linked into the library: it exists to produce and check
//! `docs/testdata/pq_envelope_v2_kat.json`. Classic McEliece comes from the
//! test-only code in `mceliece.rs`: sealing takes the encapsulation as an
//! input so a vector can fix its randomness, and opening decapsulates with
//! the recipient's secret key.

use std::convert::{TryFrom, TryInto};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use hkdf::hmac::{Hmac, Mac};
use hkdf::Hkdf;
use miniscript::bitcoin::secp256k1::{self, ecdsa, Message, PublicKey, Scalar, SecretKey};
use sha2::{Digest, Sha256, Sha512};

use super::mceliece::MCELIECE_8192128;
use super::slh;

pub const SCHEME_BINDING: u32 = 0x0002_0001;
pub const SCHEME_SIGNING: u32 = 0x0002_0002;
pub const SCHEME_CUSTODY: u32 = 0x0002_0003;

pub const NETWORK_LEN: usize = 66;
pub const KEM_PUBLIC_KEY_LEN: usize = 1_357_824;
pub const KEM_CIPHERTEXT_LEN: usize = 208;
pub const MAX_PLAINTEXT_LEN: usize = 1_048_576;
pub const MAX_CIPHERTEXT_LEN: usize = MAX_PLAINTEXT_LEN + TAG_LEN;
pub const MAX_BLOB_LEN: usize = 2_097_152;
pub const RAIL_M_LEN: usize = 32 + 4 + 12;
pub const CUSTODY_M_LEN: usize = 2 + KEM_CIPHERTEXT_LEN + 33 + 12;
const TAG_LEN: usize = 16;
const MAX_CAPABILITY_AGE: u64 = 300;

pub type Hash = [u8; 64];

/// Why a reader refused its input. `QH_*` names come from section 7.2; the
/// others are labels of this harness for cases the spec leaves unnamed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Invalid, unknown or mismatched `scheme_id`, or mixed legacy/v2 fields.
    SchemeInvalid,
    /// Truncated, over-long, non-canonical or out-of-range encoding.
    Malformed,
    /// Role/purpose combination not permitted for the suite (section 2.2).
    PurposeInvalid,
    /// The single external authentication failure of section 5.2.
    AuthFailed,
    /// Authentic message whose sequence was already accepted.
    Replay,
    EnrollmentRequired,
    CapabilityInvalid,
    CapabilityMismatch,
    /// A v2 write while a flag or the rollout gate is off (section 7.2).
    Disabled,
    /// An older revision than the highest one already accepted (section 8).
    Rollback,
    /// A revision or manifest that does not extend the accepted chain.
    ChainInvalid,
    /// A recovery request that is expired, reused or already consumed.
    RequestInvalid,
    /// A rotation that does not move one subject to a later epoch.
    RotationInvalid,
    /// Regenerated key material that differs from the pinned binding.
    KeyMismatch,
    /// A v1 or plaintext write to an association with a v2 format floor.
    DowngradeRefused,
}

impl Reject {
    pub fn code(self) -> &'static str {
        match self {
            Reject::SchemeInvalid => "QH_SCHEME_INVALID",
            Reject::Malformed => "MALFORMED",
            Reject::PurposeInvalid => "PURPOSE_INVALID",
            Reject::AuthFailed => "AUTH_FAILED",
            Reject::Replay => "REPLAY",
            Reject::EnrollmentRequired => "QH_ENROLLMENT_REQUIRED",
            Reject::CapabilityInvalid => "QH_CAPABILITY_INVALID",
            Reject::CapabilityMismatch => "QH_CAPABILITY_MISMATCH",
            Reject::Disabled => "QH_DISABLED",
            Reject::Rollback => "ROLLBACK",
            Reject::ChainInvalid => "CHAIN_INVALID",
            Reject::RequestInvalid => "RECOVERY_REQUEST_INVALID",
            Reject::RotationInvalid => "ROTATION_INVALID",
            Reject::KeyMismatch => "KEY_MISMATCH",
            Reject::DowngradeRefused => "DOWNGRADE_REFUSED",
        }
    }
}

// --- Section 2.1 primitives -------------------------------------------------

/// `LP(x) = u32(len(x)) || x`.
pub fn lp(x: &[u8]) -> Vec<u8> {
    let len = u32::try_from(x.len()).expect("vector inputs fit u32");
    [&len.to_be_bytes()[..], x].concat()
}

/// `L(s)`: the ASCII label followed by one zero byte.
pub fn label(s: &str) -> Vec<u8> {
    [s.as_bytes(), &[0]].concat()
}

/// `H(x) = SHA-512(x)` over the concatenated parts.
pub fn h(parts: &[&[u8]]) -> Hash {
    let mut hasher = Sha512::new();
    parts.iter().for_each(|part| hasher.update(part));
    hasher.finalize().into()
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Hash {
    Hkdf::<Sha512>::extract(Some(salt), ikm).0.into()
}

pub fn hkdf_expand(prk: &Hash, info: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    Hkdf::<Sha512>::from_prk(prk)
        .expect("a 64-byte PRK is valid")
        .expand(info, &mut out)
        .expect("requested length is within HKDF limits");
    out
}

pub fn hmac_sha512(key: &[u8], msg: &[u8]) -> Hash {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// ID strings: ASCII `0x21..=0x7e`, 1..=128 bytes.
pub fn is_id(bytes: &[u8]) -> bool {
    (1..=128).contains(&bytes.len()) && bytes.iter().all(|b| (0x21..=0x7e).contains(b))
}

/// Section 2.2 network value `N`.
pub fn network(code: u16, genesis: &[u8; 32], signet_challenge_hash: &[u8; 32]) -> Vec<u8> {
    [&code.to_be_bytes()[..], genesis, signet_challenge_hash].concat()
}

fn network_code_assigned(code: u16) -> bool {
    matches!(code, 0x0001..=0x0005 | 0x0101 | 0x0102)
}

pub struct Reader<'a> {
    pub buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Reject> {
        if n > self.buf.len() {
            return Err(Reject::Malformed);
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    pub fn array<const LEN: usize>(&mut self) -> Result<[u8; LEN], Reject> {
        Ok(self.take(LEN)?.try_into().expect("take returned LEN bytes"))
    }

    fn u8(&mut self) -> Result<u8, Reject> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, Reject> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32, Reject> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64, Reject> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// An `LP` field whose length must fit what is left of the blob.
    pub fn lp(&mut self) -> Result<&'a [u8], Reject> {
        let len = usize::try_from(self.u32()?).map_err(|_| Reject::Malformed)?;
        self.take(len)
    }

    pub fn network(&mut self) -> Result<Vec<u8>, Reject> {
        let bytes = self.take(NETWORK_LEN)?;
        if !network_code_assigned(u16::from_be_bytes([bytes[0], bytes[1]])) {
            return Err(Reject::Malformed);
        }
        Ok(bytes.to_vec())
    }

    pub fn finish(self) -> Result<(), Reject> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Reject::Malformed)
        }
    }
}

pub fn slh_verify(pk: &[u8; slh::PUBLIC_KEY_LEN], parts: &[&[u8]], sig: &[u8]) -> bool {
    slh::verify(pk, &parts.concat(), sig)
}

// --- Section 3.1 binding ----------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub network: Vec<u8>,
    pub cube_id: u64,
    pub subject_id: Vec<u8>,
    pub role: u8,
    pub key_epoch: u32,
    pub derivation_profile: u16,
    pub slh_public_key: [u8; slh::PUBLIC_KEY_LEN],
    pub secp_public_key: Vec<u8>,
    pub kem_profile: u16,
    pub kem_public_key_length: u32,
    pub kem_public_key_hash: Hash,
}

impl Binding {
    /// The record `B`.
    pub fn encode(&self) -> Vec<u8> {
        [
            b"CPQB",
            &SCHEME_BINDING.to_be_bytes()[..],
            &self.network,
            &self.cube_id.to_be_bytes(),
            &lp(&self.subject_id),
            &[self.role],
            &self.key_epoch.to_be_bytes(),
            &self.derivation_profile.to_be_bytes(),
            &self.slh_public_key,
            &lp(&self.secp_public_key),
            &self.kem_profile.to_be_bytes(),
            &self.kem_public_key_length.to_be_bytes(),
            &self.kem_public_key_hash,
        ]
        .concat()
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, Reject> {
        let mut r = Reader { buf: bytes };
        if r.take(4)? != b"CPQB" {
            return Err(Reject::Malformed);
        }
        if r.u32()? != SCHEME_BINDING {
            return Err(Reject::SchemeInvalid);
        }
        let binding = Binding {
            network: r.network()?,
            cube_id: r.u64()?,
            subject_id: r.lp()?.to_vec(),
            role: r.u8()?,
            key_epoch: r.u32()?,
            derivation_profile: r.u16()?,
            slh_public_key: r.array()?,
            secp_public_key: r.lp()?.to_vec(),
            kem_profile: r.u16()?,
            kem_public_key_length: r.u32()?,
            kem_public_key_hash: r.array()?,
        };
        r.finish()?;
        let fields_ok = binding.cube_id > 0
            && is_id(&binding.subject_id)
            && (1..=4).contains(&binding.role)
            && binding.key_epoch > 0
            && (1..=2).contains(&binding.derivation_profile);
        let kem_ok = match binding.kem_profile {
            // Rail-only device binding: every hybrid field is empty.
            0 => {
                binding.role == 4
                    && binding.secp_public_key.is_empty()
                    && binding.kem_public_key_length == 0
                    && binding.kem_public_key_hash == [0; 64]
            }
            1 => {
                PublicKey::from_slice(&binding.secp_public_key).is_ok()
                    && binding.secp_public_key.len() == 33
                    && binding.kem_public_key_length as usize == KEM_PUBLIC_KEY_LEN
            }
            _ => false,
        };
        if fields_ok && kem_ok {
            Ok(binding)
        } else {
            Err(Reject::Malformed)
        }
    }
}

pub fn binding_id(b: &[u8]) -> Hash {
    h(&[&label("coincube-pq-binding-id-v2"), b])
}

pub fn kem_public_key_hash(kem_public_key: &[u8]) -> Hash {
    h(&[&label("coincube-pq-kem-public-v2"), kem_public_key])
}

pub fn sign_binding_slh(keys: &slh::KeyPair, b: &[u8]) -> Vec<u8> {
    keys.sign(&[&label("coincube-pq-binding-v2")[..], b].concat())
}

fn binding_ec_digest(b: &[u8]) -> Message {
    let digest: [u8; 32] =
        Sha256::digest([&label("coincube-pq-binding-ec-v2")[..], b].concat()).into();
    Message::from_digest(digest)
}

/// RFC 6979 ECDSA, 64-byte `r || s`, low-s.
pub fn sign_binding_ec(secret_key: &[u8; 32], b: &[u8]) -> [u8; 64] {
    let sk = SecretKey::from_slice(secret_key).expect("vector scalar is valid");
    secp256k1::Secp256k1::new()
        .sign_ecdsa(&binding_ec_digest(b), &sk)
        .serialize_compact()
}

pub fn bundle(b: &[u8], slh_sig: &[u8], ec_sig: &[u8], kem_public_key: &[u8]) -> Vec<u8> {
    [&lp(b)[..], slh_sig, &lp(ec_sig), &lp(kem_public_key)].concat()
}

/// Parses and verifies a complete bundle. This proves control of the keys in
/// it, not who the peer is: callers still pin `binding_id` (section 3.1).
pub fn verify_bundle(bytes: &[u8]) -> Result<(Binding, Hash), Reject> {
    if bytes.len() > MAX_BLOB_LEN {
        return Err(Reject::Malformed);
    }
    let mut r = Reader { buf: bytes };
    let b = r.lp()?;
    let slh_sig = r.take(slh::SIGNATURE_LEN)?;
    let ec_sig = r.lp()?;
    let kem_public_key = r.lp()?;
    r.finish()?;
    let binding = Binding::parse(b)?;
    if binding.kem_profile == 0 {
        if !ec_sig.is_empty() || !kem_public_key.is_empty() {
            return Err(Reject::Malformed);
        }
    } else {
        if ec_sig.len() != 64 || kem_public_key.len() != KEM_PUBLIC_KEY_LEN {
            return Err(Reject::Malformed);
        }
        let pk = PublicKey::from_slice(&binding.secp_public_key).map_err(|_| Reject::Malformed)?;
        let sig = ecdsa::Signature::from_compact(ec_sig).map_err(|_| Reject::Malformed)?;
        let mut normalized = sig;
        normalized.normalize_s();
        let ec_ok = normalized == sig
            && secp256k1::Secp256k1::new()
                .verify_ecdsa(&binding_ec_digest(b), &sig, &pk)
                .is_ok();
        if !ec_ok || kem_public_key_hash(kem_public_key) != binding.kem_public_key_hash {
            return Err(Reject::AuthFailed);
        }
    }
    if !slh_verify(
        &binding.slh_public_key,
        &[&label("coincube-pq-binding-v2"), b],
        slh_sig,
    ) {
        return Err(Reject::AuthFailed);
    }
    Ok((binding, binding_id(b)))
}

// --- Section 3.2 capability records -----------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capability {
    pub network: Vec<u8>,
    pub cube_id: u64,
    pub self_binding_id: Hash,
    pub peer_binding_id: Hash,
    pub initiator_challenge: [u8; 32],
    pub responder_challenge: [u8; 32],
    pub capability_sequence: u64,
    pub expires_at: u64,
    pub write_enabled: u8,
    pub read_scheme_ids: Vec<u32>,
    pub write_scheme_ids: Vec<u32>,
    pub required_signing_scheme: u32,
    pub required_custody_scheme: u32,
    pub psk_id: [u8; 32],
    pub psk_epoch: u32,
}

fn scheme_list(ids: &[u32]) -> Vec<u8> {
    let count = u16::try_from(ids.len()).expect("vector lists are short");
    let mut out = count.to_be_bytes().to_vec();
    ids.iter()
        .for_each(|id| out.extend_from_slice(&id.to_be_bytes()));
    out
}

fn read_scheme_list(r: &mut Reader<'_>) -> Result<Vec<u32>, Reject> {
    let count = r.u16()?;
    if count > 16 {
        return Err(Reject::Malformed);
    }
    let ids = (0..count).map(|_| r.u32()).collect::<Result<Vec<_>, _>>()?;
    let encryption_suites = ids
        .iter()
        .all(|id| matches!(*id, SCHEME_SIGNING | SCHEME_CUSTODY));
    if encryption_suites && ids.windows(2).all(|pair| pair[0] < pair[1]) {
        Ok(ids)
    } else {
        Err(Reject::Malformed)
    }
}

impl Capability {
    /// The record `C`.
    pub fn encode(&self) -> Vec<u8> {
        [
            b"CPQC",
            &SCHEME_BINDING.to_be_bytes()[..],
            &self.network,
            &self.cube_id.to_be_bytes(),
            &self.self_binding_id,
            &self.peer_binding_id,
            &self.initiator_challenge,
            &self.responder_challenge,
            &self.capability_sequence.to_be_bytes(),
            &self.expires_at.to_be_bytes(),
            &[self.write_enabled],
            &scheme_list(&self.read_scheme_ids),
            &scheme_list(&self.write_scheme_ids),
            &self.required_signing_scheme.to_be_bytes(),
            &self.required_custody_scheme.to_be_bytes(),
            &self.psk_id,
            &self.psk_epoch.to_be_bytes(),
        ]
        .concat()
    }

    fn parse(c: &[u8]) -> Result<Self, Reject> {
        let mut r = Reader { buf: c };
        if r.take(4)? != b"CPQC" {
            return Err(Reject::Malformed);
        }
        if r.u32()? != SCHEME_BINDING {
            return Err(Reject::SchemeInvalid);
        }
        let capability = Capability {
            network: r.network()?,
            cube_id: r.u64()?,
            self_binding_id: r.array()?,
            peer_binding_id: r.array()?,
            initiator_challenge: r.array()?,
            responder_challenge: r.array()?,
            capability_sequence: r.u64()?,
            expires_at: r.u64()?,
            write_enabled: r.u8()?,
            read_scheme_ids: read_scheme_list(&mut r)?,
            write_scheme_ids: read_scheme_list(&mut r)?,
            required_signing_scheme: r.u32()?,
            required_custody_scheme: r.u32()?,
            psk_id: r.array()?,
            psk_epoch: r.u32()?,
        };
        r.finish()?;
        let write_gate_ok = match capability.write_enabled {
            0 => capability.write_scheme_ids.is_empty(),
            1 => true,
            _ => false,
        };
        let required_ok = matches!(capability.required_signing_scheme, 0 | SCHEME_SIGNING)
            && matches!(capability.required_custody_scheme, 0 | SCHEME_CUSTODY);
        if capability.cube_id > 0
            && capability.capability_sequence > 0
            && write_gate_ok
            && required_ok
        {
            Ok(capability)
        } else {
            Err(Reject::Malformed)
        }
    }
}

/// `CS = C || SLH.Sign(...)`.
pub fn sign_capability(keys: &slh::KeyPair, c: &[u8]) -> Vec<u8> {
    keys.sign(&[&label("coincube-pq-capability-v2")[..], c].concat())
}

pub fn negotiation_transcript(cs_initiator: &[u8], cs_responder: &[u8]) -> Hash {
    h(&[
        &label("coincube-pq-negotiation-v2"),
        &lp(cs_initiator),
        &lp(cs_responder),
    ])
}

/// What a verifier already holds when it checks a live negotiation.
#[derive(Clone, Debug)]
pub struct NegotiationContext {
    pub now: u64,
    pub network: Vec<u8>,
    pub cube_id: u64,
    pub initiator_binding_id: Hash,
    pub responder_binding_id: Hash,
    pub initiator_slh_public_key: [u8; slh::PUBLIC_KEY_LEN],
    pub responder_slh_public_key: [u8; slh::PUBLIC_KEY_LEN],
    pub initiator_challenge: [u8; 32],
    pub responder_challenge: [u8; 32],
    /// Highest capability sequence already accepted from each binding.
    pub initiator_last_sequence: u64,
    pub responder_last_sequence: u64,
    /// Validates a stored receipt for a historical read or restore: expiry
    /// and sequence are not live claims then, and the result never permits a
    /// new write (section 3.2).
    pub historical: bool,
}

fn split_signed(cs: &[u8]) -> Result<(&[u8], &[u8]), Reject> {
    if cs.is_empty() {
        return Err(Reject::EnrollmentRequired);
    }
    if cs.len() > MAX_BLOB_LEN || cs.len() <= slh::SIGNATURE_LEN {
        return Err(Reject::Malformed);
    }
    Ok(cs.split_at(cs.len() - slh::SIGNATURE_LEN))
}

/// Verifies both signed capability records of a live negotiation and returns
/// `T`. Check order: presence, encoding, agreement between the records,
/// mutual suite support, pinned identities and challenges, freshness and
/// sequence, then both SLH signatures.
pub fn verify_negotiation(
    cs_initiator: &[u8],
    cs_responder: &[u8],
    ctx: &NegotiationContext,
) -> Result<Hash, Reject> {
    let (c_i, sig_i) = split_signed(cs_initiator)?;
    let (c_r, sig_r) = split_signed(cs_responder)?;
    let i = Capability::parse(c_i)?;
    let r = Capability::parse(c_r)?;

    let agree = i.network == r.network
        && i.cube_id == r.cube_id
        && i.self_binding_id == r.peer_binding_id
        && i.peer_binding_id == r.self_binding_id
        && i.initiator_challenge == r.initiator_challenge
        && i.responder_challenge == r.responder_challenge
        && i.required_signing_scheme == r.required_signing_scheme
        && i.required_custody_scheme == r.required_custody_scheme
        && i.psk_id == r.psk_id
        && i.psk_epoch == r.psk_epoch;
    let both = |ids: fn(&Capability) -> &Vec<u32>, scheme: u32| {
        ids(&i).contains(&scheme) && ids(&r).contains(&scheme)
    };
    let signing_ok = if i.required_signing_scheme == 0 {
        // Zero PSK fields are reserved for custody-only negotiations.
        i.psk_id == [0; 32] && i.psk_epoch == 0
    } else {
        both(|c| &c.read_scheme_ids, SCHEME_SIGNING)
            && both(|c| &c.write_scheme_ids, SCHEME_SIGNING)
            && i.psk_id != [0; 32]
            && i.psk_epoch > 0
    };
    // The initiator is the custody writer and the responder its recipient.
    let custody_ok = i.required_custody_scheme == 0
        || (i.write_scheme_ids.contains(&SCHEME_CUSTODY)
            && r.read_scheme_ids.contains(&SCHEME_CUSTODY)
            && i.write_enabled == 1
            && r.write_enabled == 1);
    if !(agree && signing_ok && custody_ok) {
        return Err(Reject::CapabilityMismatch);
    }

    let pinned = i.network == ctx.network
        && i.cube_id == ctx.cube_id
        && i.self_binding_id == ctx.initiator_binding_id
        && r.self_binding_id == ctx.responder_binding_id
        && i.initiator_challenge == ctx.initiator_challenge
        && i.responder_challenge == ctx.responder_challenge;
    let live = |c: &Capability, last: u64| {
        ctx.now <= c.expires_at
            && c.expires_at - ctx.now <= MAX_CAPABILITY_AGE
            && c.capability_sequence > last
    };
    let fresh = ctx.historical
        || (live(&i, ctx.initiator_last_sequence) && live(&r, ctx.responder_last_sequence));
    let capability_label = label("coincube-pq-capability-v2");
    let signed = pinned
        && fresh
        && slh_verify(
            &ctx.initiator_slh_public_key,
            &[&capability_label, c_i],
            sig_i,
        )
        && slh_verify(
            &ctx.responder_slh_public_key,
            &[&capability_label, c_r],
            sig_r,
        );
    if !signed {
        return Err(Reject::CapabilityInvalid);
    }
    Ok(negotiation_transcript(cs_initiator, cs_responder))
}

// --- Section 4 pairwise PSK -------------------------------------------------

pub struct PairSecrets {
    pub p: Vec<u8>,
    pub pair_prk: Hash,
    pub psk: [u8; 32],
    pub confirm_desktop: Hash,
    pub confirm_signer: Hash,
}

pub fn derive_pair(
    network: &[u8],
    cube_id: u64,
    desktop_binding_id: &Hash,
    signer_binding_id: &Hash,
    psk_id: &[u8; 32],
    psk_epoch: u32,
    bootstrap_secret: &[u8; 32],
) -> PairSecrets {
    let p = [
        &label("coincube-pq-pair-v2")[..],
        network,
        &cube_id.to_be_bytes(),
        desktop_binding_id,
        signer_binding_id,
        psk_id,
        &psk_epoch.to_be_bytes(),
    ]
    .concat();
    let pair_prk = hkdf_extract(&h(&[&p]), bootstrap_secret);
    let info = [&label("coincube-pq-pair-secret-v2")[..], &p].concat();
    let psk: [u8; 32] = hkdf_expand(&pair_prk, &info, 32)
        .try_into()
        .expect("expanded 32 bytes");
    let confirm = |name: &str| hmac_sha512(&psk, &[&label(name)[..], &p].concat());
    PairSecrets {
        confirm_desktop: confirm("coincube-pq-confirm-desktop-v2"),
        confirm_signer: confirm("coincube-pq-confirm-signer-v2"),
        p,
        pair_prk,
        psk,
    }
}

// --- Section 5.1 common header ----------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub scheme_id: u32,
    pub network: Vec<u8>,
    pub cube_id: u64,
    pub purpose: u8,
    pub sender_subject_id: Vec<u8>,
    pub recipient_subject_id: Vec<u8>,
    pub sender_binding_id: Hash,
    pub recipient_binding_id: Hash,
    pub recipient_key_epoch: u32,
    pub object_id: [u8; 16],
    pub revision: u64,
    pub previous_envelope_hash: Hash,
    pub request_id: Vec<u8>,
    pub message_sequence: u64,
    pub t: Hash,
}

impl Header {
    /// The header `E`.
    pub fn encode(&self) -> Vec<u8> {
        [
            b"CPQ2",
            &self.scheme_id.to_be_bytes()[..],
            &self.network,
            &self.cube_id.to_be_bytes(),
            &[self.purpose],
            &lp(&self.sender_subject_id),
            &lp(&self.recipient_subject_id),
            &self.sender_binding_id,
            &self.recipient_binding_id,
            &self.recipient_key_epoch.to_be_bytes(),
            &self.object_id,
            &self.revision.to_be_bytes(),
            &self.previous_envelope_hash,
            &lp(&self.request_id),
            &self.message_sequence.to_be_bytes(),
            &self.t,
        ]
        .concat()
    }

    pub fn parse(r: &mut Reader<'_>) -> Result<Self, Reject> {
        if r.take(4)? != b"CPQ2" {
            return Err(Reject::Malformed);
        }
        let scheme_id = r.u32()?;
        if !matches!(scheme_id, SCHEME_SIGNING | SCHEME_CUSTODY) {
            return Err(Reject::SchemeInvalid);
        }
        let header = Header {
            scheme_id,
            network: r.network()?,
            cube_id: r.u64()?,
            purpose: r.u8()?,
            sender_subject_id: r.lp()?.to_vec(),
            recipient_subject_id: r.lp()?.to_vec(),
            sender_binding_id: r.array()?,
            recipient_binding_id: r.array()?,
            recipient_key_epoch: r.u32()?,
            object_id: r.array()?,
            revision: r.u64()?,
            previous_envelope_hash: r.array()?,
            request_id: r.lp()?.to_vec(),
            message_sequence: r.u64()?,
            t: r.array()?,
        };
        let purpose_ok = match scheme_id {
            SCHEME_SIGNING => (0x10..=0x12).contains(&header.purpose),
            _ => (0x01..=0x04).contains(&header.purpose),
        };
        if !purpose_ok {
            return Err(Reject::PurposeInvalid);
        }
        let first_revision = header.revision == 1 && header.previous_envelope_hash == [0; 64];
        // Rail messages and recovery returns name a request and a positive
        // sequence; durable custody objects carry neither.
        let request_ok = if scheme_id == SCHEME_SIGNING || header.purpose == 0x04 {
            is_id(&header.request_id) && header.message_sequence > 0
        } else {
            header.request_id.is_empty() && header.message_sequence == 0
        };
        let revision_ok = if scheme_id == SCHEME_SIGNING {
            first_revision
        } else {
            first_revision || (header.revision > 1 && header.previous_envelope_hash != [0; 64])
        };
        if header.cube_id > 0
            && is_id(&header.sender_subject_id)
            && is_id(&header.recipient_subject_id)
            && header.recipient_key_epoch > 0
            && header.object_id != [0; 16]
            && request_ok
            && revision_ok
        {
            Ok(header)
        } else {
            Err(Reject::Malformed)
        }
    }
}

fn ct_len(plaintext_len: usize) -> [u8; 4] {
    u32::try_from(plaintext_len + TAG_LEN)
        .expect("vector plaintext fits u32")
        .to_be_bytes()
}

pub fn aes_seal(key: &[u8], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    assert!(plaintext.len() <= MAX_PLAINTEXT_LEN);
    Aes256Gcm::new_from_slice(key)
        .expect("32-byte key")
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("sealing a bounded plaintext cannot fail")
}

pub fn aes_open(key: &[u8], nonce: &[u8], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>, Reject> {
    Aes256Gcm::new_from_slice(key)
        .expect("32-byte key")
        .decrypt(nonce.into(), Payload { msg: ct, aad })
        .map_err(|_| Reject::AuthFailed)
}

/// Every intermediate value of one sealed envelope.
pub struct Sealed {
    pub e: Vec<u8>,
    pub m: Vec<u8>,
    pub key: Vec<u8>,
    pub aad: Vec<u8>,
    pub ct: Vec<u8>,
    pub unsigned_blob: Vec<u8>,
    pub slh_sig: Vec<u8>,
}

impl Sealed {
    pub fn blob(&self) -> Vec<u8> {
        [&self.unsigned_blob[..], &self.slh_sig].concat()
    }
}

fn sign_envelope(sender: &slh::KeyPair, unsigned_blob: &[u8]) -> Vec<u8> {
    sender.sign(&[&label("coincube-pq-envelope-sign-v2")[..], unsigned_blob].concat())
}

fn finish_seal(
    header: &Header,
    m: Vec<u8>,
    key: Vec<u8>,
    aad_label: &str,
    nonce: &[u8; 12],
    plaintext: &[u8],
    sender: &slh::KeyPair,
) -> Sealed {
    let e = header.encode();
    let len = ct_len(plaintext.len());
    let aad = [&label(aad_label)[..], &e, &m, &len].concat();
    let ct = aes_seal(&key, nonce, plaintext, &aad);
    let unsigned_blob = [&e[..], &m, &len, &ct].concat();
    let slh_sig = sign_envelope(sender, &unsigned_blob);
    Sealed {
        e,
        m,
        key,
        aad,
        ct,
        unsigned_blob,
        slh_sig,
    }
}

// --- Section 5.2 signing rail -----------------------------------------------

fn rail_key(e: &[u8], m: &[u8], t: &Hash, psk: &[u8; 32]) -> Vec<u8> {
    let prk = hkdf_extract(&h(&[&label("coincube-pq-rail-salt-v2"), t]), psk);
    let info = [&label("coincube-pq-rail-key-v2")[..], &h(&[e, &m[..36]])].concat();
    hkdf_expand(&prk, &info, 32)
}

pub fn rail_seal(
    header: &Header,
    psk_id: &[u8; 32],
    psk_epoch: u32,
    psk: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    sender: &slh::KeyPair,
) -> Sealed {
    let m = [&psk_id[..], &psk_epoch.to_be_bytes(), nonce].concat();
    let key = rail_key(&header.encode(), &m, &header.t, psk);
    finish_seal(
        header,
        m,
        key,
        "coincube-pq-rail-aad-v2",
        nonce,
        plaintext,
        sender,
    )
}

// --- Section 6 custody ------------------------------------------------------

pub struct CustodyKeys {
    pub d: Vec<u8>,
    pub root: Hash,
    pub delta: [u8; 32],
    pub secp_candidate_index: u32,
    pub secp_secret_key: [u8; 32],
    pub secp_public_key: [u8; 33],
    pub slh_seeds: [u8; 96],
}

/// Section 6.1 seed-derived custody material. `delta` is the input of
/// `McEliece.SeededKeyGen`, which the caller runs (`mceliece.rs`).
pub fn derive_custody(
    seed: &[u8; 64],
    network: &[u8],
    cube_id: u64,
    subject_id: &[u8],
    role: u8,
    key_epoch: u32,
) -> CustodyKeys {
    let d = [
        network,
        &cube_id.to_be_bytes(),
        &lp(subject_id),
        &[role],
        &key_epoch.to_be_bytes(),
        &1u16.to_be_bytes(),
    ]
    .concat();
    let root = hkdf_extract(&h(&[&label("coincube-pq-custody-root-v2")]), seed);
    let expand = |name: &str, suffix: &[u8], len: usize| {
        hkdf_expand(&root, &[&label(name)[..], &d, suffix].concat(), len)
    };
    let (secp_candidate_index, secret) = (0..=u32::MAX)
        .find_map(|i| {
            let candidate = expand("coincube-pq-secp-keygen-v2", &i.to_be_bytes(), 32);
            // `from_slice` accepts exactly the scalars in `[1, order - 1]`.
            SecretKey::from_slice(&candidate).ok().map(|sk| (i, sk))
        })
        .expect("a valid scalar exists below 2^32 candidates");
    CustodyKeys {
        delta: expand("coincube-pq-mceliece-keygen-v2", &[], 32)
            .try_into()
            .expect("expanded 32 bytes"),
        slh_seeds: expand("coincube-pq-slh-keygen-v2", &[], 96)
            .try_into()
            .expect("expanded 96 bytes"),
        secp_candidate_index,
        secp_secret_key: secret.secret_bytes(),
        secp_public_key: secret.public_key(&secp256k1::Secp256k1::new()).serialize(),
        d,
        root,
    }
}

/// The compressed SEC1 public key of a valid secret scalar.
pub fn secp_public_key(secret_key: &[u8; 32]) -> [u8; 33] {
    SecretKey::from_slice(secret_key)
        .expect("vector scalar is valid")
        .public_key(&secp256k1::Secp256k1::new())
        .serialize()
}

/// `compressed_SEC1(scalar * point)`: the raw point, not a hashed ECDH output.
fn raw_ecdh(point: &PublicKey, scalar: &SecretKey) -> [u8; 33] {
    point
        .mul_tweak(&secp256k1::Secp256k1::new(), &Scalar::from(*scalar))
        .expect("a valid scalar never maps a valid point to infinity")
        .serialize()
}

fn custody_key(e: &[u8], m: &[u8], ss_pq: &[u8; 32], ss_ec: &[u8; 33]) -> (Hash, Hash, Vec<u8>) {
    let salt = h(&[&label("coincube-pq-custody-salt-v2"), e, m]);
    let prk = hkdf_extract(&salt, &[lp(ss_pq), lp(ss_ec)].concat());
    let info = [&label("coincube-pq-custody-key-v2")[..], &h(&[e, m])].concat();
    let key = hkdf_expand(&prk, &info, 32);
    (salt, prk, key)
}

pub struct CustodySealed {
    pub ephemeral_public_key: [u8; 33],
    pub ss_ec: [u8; 33],
    pub salt: Hash,
    pub prk: Hash,
    pub sealed: Sealed,
}

/// Section 6.2 seal with the KEM encapsulation supplied by the caller.
#[allow(clippy::too_many_arguments)]
pub fn custody_seal(
    header: &Header,
    kem_ct: &[u8; KEM_CIPHERTEXT_LEN],
    ss_pq: &[u8; 32],
    ephemeral_scalar: &[u8; 32],
    recipient_secp_public_key: &[u8; 33],
    nonce: &[u8; 12],
    plaintext: &[u8],
    sender: &slh::KeyPair,
) -> CustodySealed {
    let e_scalar = SecretKey::from_slice(ephemeral_scalar).expect("vector scalar is valid");
    let recipient = PublicKey::from_slice(recipient_secp_public_key).expect("vector point");
    let ephemeral_public_key = e_scalar
        .public_key(&secp256k1::Secp256k1::new())
        .serialize();
    let ss_ec = raw_ecdh(&recipient, &e_scalar);
    let m = [
        &1u16.to_be_bytes()[..],
        kem_ct,
        &ephemeral_public_key,
        nonce,
    ]
    .concat();
    let (salt, prk, key) = custody_key(&header.encode(), &m, ss_pq, &ss_ec);
    CustodySealed {
        ephemeral_public_key,
        ss_ec,
        salt,
        prk,
        sealed: finish_seal(
            header,
            m,
            key,
            "coincube-pq-custody-aad-v2",
            nonce,
            plaintext,
            sender,
        ),
    }
}

// --- Opening ----------------------------------------------------------------

/// Suite-specific secrets the recipient holds.
#[derive(Clone, Debug)]
pub enum OpenSecrets {
    Rail {
        psk_id: [u8; 32],
        psk_epoch: u32,
        psk: [u8; 32],
    },
    Custody {
        secp_secret_key: [u8; 32],
        /// The recipient's canonical `mceliece8192128` secret key.
        kem_secret_key: Vec<u8>,
    },
}

/// The pinned state a recipient checks an incoming envelope against.
#[derive(Clone, Debug)]
pub struct OpenContext {
    /// Scheme named by the outer wrapper (protobuf enum or REST `scheme_id`).
    pub outer_scheme_id: u32,
    pub network: Vec<u8>,
    pub cube_id: u64,
    /// The one purpose the caller expects at this point of its flow (a
    /// request PSBT, a response, a descriptor, ...). An authentic envelope of
    /// any other purpose is a substitution and fails authentication.
    pub purpose: u8,
    pub sender_subject_id: Vec<u8>,
    pub sender_binding_id: Hash,
    pub sender_role: u8,
    pub sender_slh_public_key: [u8; slh::PUBLIC_KEY_LEN],
    pub recipient_subject_id: Vec<u8>,
    pub recipient_binding_id: Hash,
    pub recipient_role: u8,
    pub recipient_key_epoch: u32,
    pub t: Hash,
    /// Expected request ID; empty for durable custody objects.
    pub request_id: Vec<u8>,
    /// Highest message sequence already accepted on this direction.
    pub last_sequence: u64,
    /// Highest revision of this durable object already accepted, with the
    /// SHA-512 of that complete blob; `None` before the first one.
    pub accepted: Option<(u64, Hash)>,
    /// An explicitly historical read: an older revision may be opened, and
    /// the result is never authority to replace the current one.
    pub historical: bool,
    pub secrets: OpenSecrets,
}

fn roles_permitted(scheme_id: u32, purpose: u8, sender_role: u8, recipient_role: u8) -> bool {
    match (scheme_id, purpose) {
        (SCHEME_SIGNING, _) => sender_role == 4 && recipient_role == 4,
        (_, 0x01) => recipient_role == 3 && matches!(sender_role, 1 | 4),
        (_, 0x02 | 0x03) => matches!(recipient_role, 1 | 2) && sender_role == 1,
        (_, 0x04) => recipient_role == 4 && matches!(sender_role, 1 | 2),
        _ => false,
    }
}

/// Opens a complete v2 blob. Check order: size bound and encoding, outer and
/// inner scheme agreement, role/purpose, pinned context, sender signature,
/// replay, revision chain, then key derivation and AES-GCM. Everything from
/// the pinned context through the tag reports the same `AuthFailed`, except
/// the replay and chain classes, which only an authentic blob can reach.
pub fn open(blob: &[u8], ctx: &OpenContext) -> Result<Vec<u8>, Reject> {
    if blob.len() > MAX_BLOB_LEN {
        return Err(Reject::Malformed);
    }
    let mut r = Reader { buf: blob };
    let header = Header::parse(&mut r)?;
    if header.scheme_id != ctx.outer_scheme_id {
        return Err(Reject::SchemeInvalid);
    }
    let m_len = match header.scheme_id {
        SCHEME_SIGNING => RAIL_M_LEN,
        _ => CUSTODY_M_LEN,
    };
    let m = r.take(m_len)?;
    let declared = usize::try_from(r.u32()?).map_err(|_| Reject::Malformed)?;
    if !(TAG_LEN..=MAX_CIPHERTEXT_LEN).contains(&declared) {
        return Err(Reject::Malformed);
    }
    let ct = r.take(declared)?;
    let slh_sig = r.take(slh::SIGNATURE_LEN)?;
    r.finish()?;
    if header.scheme_id == SCHEME_CUSTODY && m[..2] != 1u16.to_be_bytes() {
        return Err(Reject::Malformed);
    }
    if !roles_permitted(
        header.scheme_id,
        header.purpose,
        ctx.sender_role,
        ctx.recipient_role,
    ) {
        return Err(Reject::PurposeInvalid);
    }

    let pinned = header.network == ctx.network
        && header.cube_id == ctx.cube_id
        && header.purpose == ctx.purpose
        && header.sender_subject_id == ctx.sender_subject_id
        && header.recipient_subject_id == ctx.recipient_subject_id
        && header.sender_binding_id == ctx.sender_binding_id
        && header.recipient_binding_id == ctx.recipient_binding_id
        && header.recipient_key_epoch == ctx.recipient_key_epoch
        && header.request_id == ctx.request_id
        && header.t == ctx.t;
    let unsigned_blob = &blob[..blob.len() - slh::SIGNATURE_LEN];
    let authentic = pinned
        && slh_verify(
            &ctx.sender_slh_public_key,
            &[&label("coincube-pq-envelope-sign-v2"), unsigned_blob],
            slh_sig,
        );
    if !authentic {
        return Err(Reject::AuthFailed);
    }
    if header.message_sequence != 0 && header.message_sequence <= ctx.last_sequence {
        return Err(Reject::Replay);
    }
    if let Some((accepted_revision, accepted_hash)) = &ctx.accepted {
        if header.revision < *accepted_revision {
            if !ctx.historical {
                return Err(Reject::Rollback);
            }
        } else if header.revision == *accepted_revision {
            // Re-reading, or idempotently re-committing, the accepted blob.
            if h(&[blob]) != *accepted_hash {
                return Err(Reject::ChainInvalid);
            }
        } else if header.revision != accepted_revision + 1
            || header.previous_envelope_hash != *accepted_hash
        {
            return Err(Reject::ChainInvalid);
        }
    }

    let e = &blob[..blob.len() - slh::SIGNATURE_LEN - declared - 4 - m_len];
    let nonce = &m[m_len - 12..];
    let (key, aad_label) = match (&ctx.secrets, header.scheme_id) {
        (
            OpenSecrets::Rail {
                psk_id,
                psk_epoch,
                psk,
            },
            SCHEME_SIGNING,
        ) => {
            if m[..32] != psk_id[..] || m[32..36] != psk_epoch.to_be_bytes() {
                return Err(Reject::AuthFailed);
            }
            (rail_key(e, m, &header.t, psk), "coincube-pq-rail-aad-v2")
        }
        (
            OpenSecrets::Custody {
                secp_secret_key,
                kem_secret_key,
            },
            SCHEME_CUSTODY,
        ) => {
            let sk = SecretKey::from_slice(secp_secret_key).map_err(|_| Reject::AuthFailed)?;
            let ephemeral = PublicKey::from_slice(&m[2 + KEM_CIPHERTEXT_LEN..m_len - 12])
                .map_err(|_| Reject::AuthFailed)?;
            if kem_secret_key.len() != MCELIECE_8192128.secret_key_len() {
                return Err(Reject::AuthFailed);
            }
            // Implicit rejection stays intact: a ciphertext that does not
            // decode yields an unrelated secret, and the tag check fails.
            let ss_pq = MCELIECE_8192128.decaps(kem_secret_key, &m[2..2 + KEM_CIPHERTEXT_LEN]);
            let (_, _, key) = custody_key(e, m, &ss_pq, &raw_ecdh(&ephemeral, &sk));
            (key, "coincube-pq-custody-aad-v2")
        }
        _ => return Err(Reject::AuthFailed),
    };
    let aad = [&label(aad_label)[..], e, m, &ct_len(declared - TAG_LEN)].concat();
    aes_open(&key, nonce, ct, &aad)
}

// --- Section 2.1 REST shape -------------------------------------------------

/// JSON object members in document order, keeping duplicate keys visible.
struct Members(Vec<(String, serde_json::Value)>);

impl<'de> serde::Deserialize<'de> for Members {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Members;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Members, A::Error> {
                let mut members = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    members.push(entry);
                }
                Ok(Members(members))
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

pub fn lower_hex(text: &str) -> Result<Vec<u8>, Reject> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Reject::Malformed),
    };
    if !text.len().is_multiple_of(2) {
        return Err(Reject::Malformed);
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| Ok(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

/// Parses the candidate REST v2 shape and returns `(scheme_id, blob)`.
pub fn parse_rest_v2(json: &str) -> Result<(u32, Vec<u8>), Reject> {
    let Members(members) = serde_json::from_str(json).map_err(|_| Reject::Malformed)?;
    let mut scheme = None;
    let mut envelope = None;
    let mut other_fields = false;
    for (key, value) in &members {
        let slot = match key.as_str() {
            "scheme_id" => &mut scheme,
            "envelope_v2" => &mut envelope,
            _ => {
                other_fields = true;
                continue;
            }
        };
        let text = value.as_str().ok_or(Reject::Malformed)?;
        if slot.replace(text).is_some() {
            return Err(Reject::Malformed);
        }
    }
    let (scheme, envelope) = scheme.zip(envelope).ok_or(Reject::Malformed)?;
    let scheme_bytes: [u8; 4] = lower_hex(scheme)?
        .try_into()
        .map_err(|_| Reject::Malformed)?;
    let scheme_id = u32::from_be_bytes(scheme_bytes);
    let blob = lower_hex(envelope)?;
    // Legacy envelope fields beside v2 fields are a mixed-scheme error.
    if other_fields || !matches!(scheme_id, SCHEME_SIGNING | SCHEME_CUSTODY) {
        return Err(Reject::SchemeInvalid);
    }
    if blob.len() < 8 || blob.len() > MAX_BLOB_LEN {
        return Err(Reject::Malformed);
    }
    if blob[4..8] != scheme_bytes {
        return Err(Reject::SchemeInvalid);
    }
    Ok((scheme_id, blob))
}
