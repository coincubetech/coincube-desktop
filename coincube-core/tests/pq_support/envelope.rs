//! Reference model of the CDSK-52 Option B candidate (docs/SPEC-pq-envelope-v2.md)
//! used to produce and check the CDSK-78 synthetic fixtures.
//!
//! Test/benchmark code only: never linked into the `coincube-core` library.
//! Classic McEliece is represented by injected KEM outputs (`kem_ct`, `ss_pq`)
//! because no pinned implementation is available to this repository yet; every
//! other primitive (SLH-DSA, HKDF-SHA-512, HMAC-SHA-512, AES-256-GCM,
//! secp256k1) is real.

use super::codec::{h, hkdf_expand, hkdf_extract, hmac_sha512, label, lp, Reader};
use super::slh_dsa;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use miniscript::bitcoin::secp256k1::{ecdsa, Message, PublicKey, Scalar, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};
use std::convert::TryInto;

pub const SCHEME_INVALID: u32 = 0x0000_0000;
pub const SCHEME_BINDING: u32 = 0x0002_0001;
pub const SCHEME_SIGNING_PSK: u32 = 0x0002_0002;
pub const SCHEME_CUSTODY: u32 = 0x0002_0003;

pub const MAX_PLAINTEXT: usize = 1_048_576;
pub const MAX_CIPHERTEXT: usize = 1_048_592;
pub const MAX_BLOB: usize = 2_097_152;
pub const TAG: usize = 16;
pub const SIG: usize = slh_dsa::SIGNATURE_BYTES;

/// mceliece8192128 (KEM profile 0001) sizes from the candidate, section 3.1.
pub const KEM1_PUBLIC_KEY: usize = 1_357_824;
pub const KEM1_CIPHERTEXT: usize = 208;
pub const KEM1_SHARED_SECRET: usize = 32;

pub const ROLE_OWNER: u8 = 0x01;
pub const ROLE_HEIR: u8 = 0x02;
pub const ROLE_XPUB_RECIPIENT: u8 = 0x03;
pub const ROLE_DEVICE: u8 = 0x04;

pub const PURPOSE_XPUB: u8 = 0x01;
pub const PURPOSE_DESCRIPTOR: u8 = 0x02;
pub const PURPOSE_SEED: u8 = 0x03;
pub const PURPOSE_RECOVERY_RETURN: u8 = 0x04;
pub const PURPOSE_SIGNING_PSBT: u8 = 0x10;
pub const PURPOSE_SIGNED_PSBT: u8 = 0x11;
pub const PURPOSE_SIGNING_DESCRIPTOR: u8 = 0x12;

const KNOWN_NETWORK_CODES: [u16; 7] = [0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0101, 0x0102];

/// Fail-closed outcome classes for negative vectors. These are the fixture's
/// error classes; the spec's external error remains one generic failure for
/// every `AUTH_FAILED` cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    SizeLimit,
    Malformed,
    SchemeInvalid,
    NetworkMismatch,
    RolePurposeInvalid,
    HeaderInvalid,
    BindingMismatch,
    CapabilityInvalid,
    CapabilityMismatch,
    Replay,
    AuthFailed,
}

impl Reject {
    pub fn code(self) -> &'static str {
        match self {
            Reject::SizeLimit => "SIZE_LIMIT",
            Reject::Malformed => "MALFORMED",
            Reject::SchemeInvalid => "SCHEME_INVALID",
            Reject::NetworkMismatch => "NETWORK_MISMATCH",
            Reject::RolePurposeInvalid => "ROLE_PURPOSE_INVALID",
            Reject::HeaderInvalid => "HEADER_INVALID",
            Reject::BindingMismatch => "BINDING_MISMATCH",
            Reject::CapabilityInvalid => "CAPABILITY_INVALID",
            Reject::CapabilityMismatch => "CAPABILITY_MISMATCH",
            Reject::Replay => "REPLAY",
            Reject::AuthFailed => "AUTH_FAILED",
        }
    }
}

type R<T> = Result<T, Reject>;

fn need<T>(v: Option<T>) -> R<T> {
    v.ok_or(Reject::Malformed)
}

/// `N = u16(network_code) || genesis[32] || signet_challenge_hash[32]`.
pub fn network(code: u16, genesis: &[u8; 32], challenge_hash: &[u8; 32]) -> [u8; 66] {
    let mut n = [0u8; 66];
    n[..2].copy_from_slice(&code.to_be_bytes());
    n[2..34].copy_from_slice(genesis);
    n[34..].copy_from_slice(challenge_hash);
    n
}

fn check_network(n: &[u8; 66], trusted: &[u8; 66]) -> R<()> {
    let code = u16::from_be_bytes([n[0], n[1]]);
    if !KNOWN_NETWORK_CODES.contains(&code) || n != trusted {
        return Err(Reject::NetworkMismatch);
    }
    Ok(())
}

/// ID strings: ASCII 0x21..0x7e, 1..128 bytes (empty only where allowed).
pub fn valid_id(id: &[u8], allow_empty: bool) -> bool {
    if id.is_empty() {
        return allow_empty;
    }
    id.len() <= 128 && id.iter().all(|b| (0x21..=0x7e).contains(b))
}

// ---------------------------------------------------------------------------
// Section 3.1: binding record
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub n: [u8; 66],
    pub cube_id: u64,
    pub subject: Vec<u8>,
    pub role: u8,
    pub key_epoch: u32,
    pub derivation_profile: u16,
    pub slh_pk: [u8; 64],
    pub secp_pk: Vec<u8>,
    pub kem_profile: u16,
    pub kem_pk_len: u32,
    pub kem_pk_hash: [u8; 64],
}

pub fn kem_public_hash(kem_pk: &[u8]) -> [u8; 64] {
    h(&[&label("coincube-pq-kem-public-v2"), kem_pk])
}

impl Binding {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"CPQB");
        b.extend_from_slice(&SCHEME_BINDING.to_be_bytes());
        b.extend_from_slice(&self.n);
        b.extend_from_slice(&self.cube_id.to_be_bytes());
        lp(&mut b, &self.subject);
        b.push(self.role);
        b.extend_from_slice(&self.key_epoch.to_be_bytes());
        b.extend_from_slice(&self.derivation_profile.to_be_bytes());
        b.extend_from_slice(&self.slh_pk);
        lp(&mut b, &self.secp_pk);
        b.extend_from_slice(&self.kem_profile.to_be_bytes());
        b.extend_from_slice(&self.kem_pk_len.to_be_bytes());
        b.extend_from_slice(&self.kem_pk_hash);
        b
    }

    /// Parse and validate B against the trusted network.
    pub fn parse(bytes: &[u8], trusted_n: &[u8; 66]) -> R<Binding> {
        let mut r = Reader::new(bytes);
        if need(r.take(4))? != b"CPQB" {
            return Err(Reject::Malformed);
        }
        if need(r.u32())? != SCHEME_BINDING {
            return Err(Reject::SchemeInvalid);
        }
        let n = need(r.array::<66>())?;
        check_network(&n, trusted_n)?;
        let b = Binding {
            n,
            cube_id: need(r.u64())?,
            subject: need(r.lp())?.to_vec(),
            role: need(r.u8())?,
            key_epoch: need(r.u32())?,
            derivation_profile: need(r.u16())?,
            slh_pk: need(r.array::<64>())?,
            secp_pk: need(r.lp())?.to_vec(),
            kem_profile: need(r.u16())?,
            kem_pk_len: need(r.u32())?,
            kem_pk_hash: need(r.array::<64>())?,
        };
        if r.remaining() != 0
            || b.cube_id == 0
            || !valid_id(&b.subject, false)
            || !(ROLE_OWNER..=ROLE_DEVICE).contains(&b.role)
            || b.key_epoch == 0
            || !(b.derivation_profile == 1 || b.derivation_profile == 2)
        {
            return Err(Reject::Malformed);
        }
        match b.kem_profile {
            0 => {
                if b.kem_pk_len != 0
                    || b.kem_pk_hash != [0u8; 64]
                    || !b.secp_pk.is_empty()
                    || b.role != ROLE_DEVICE
                {
                    return Err(Reject::Malformed);
                }
            }
            1 => {
                if b.kem_pk_len as usize != KEM1_PUBLIC_KEY || b.secp_pk.len() != 33 {
                    return Err(Reject::Malformed);
                }
                PublicKey::from_slice(&b.secp_pk).map_err(|_| Reject::Malformed)?;
            }
            _ => return Err(Reject::Malformed),
        }
        Ok(b)
    }
}

pub fn binding_id(b: &[u8]) -> [u8; 64] {
    h(&[&label("coincube-pq-binding-id-v2"), b])
}

pub fn binding_slh_message(b: &[u8]) -> Vec<u8> {
    [label("coincube-pq-binding-v2").as_slice(), b].concat()
}

pub fn binding_ec_digest(b: &[u8]) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(label("coincube-pq-binding-ec-v2"));
    d.update(b);
    d.finalize().into()
}

pub fn ecdsa_sign(sk: &SecretKey, digest: [u8; 32]) -> [u8; 64] {
    let secp = Secp256k1::signing_only();
    secp.sign_ecdsa(&Message::from_digest(digest), sk)
        .serialize_compact()
}

pub fn bundle(b: &[u8], slh_sig: &[u8], ec_sig: &[u8], kem_pk: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    lp(&mut out, b);
    out.extend_from_slice(slh_sig);
    lp(&mut out, ec_sig);
    lp(&mut out, kem_pk);
    out
}

/// Verify a complete binding bundle. Returns the binding and its ID.
pub fn verify_bundle(bundle: &[u8], trusted_n: &[u8; 66]) -> R<(Binding, [u8; 64])> {
    if bundle.len() > MAX_BLOB {
        return Err(Reject::SizeLimit);
    }
    let mut r = Reader::new(bundle);
    let b_bytes = need(r.lp())?;
    let binding = Binding::parse(b_bytes, trusted_n)?;
    let slh_sig = need(r.take(SIG))?;
    let ec_sig = need(r.lp())?;
    let kem_pk = need(r.lp())?;
    if r.remaining() != 0 {
        return Err(Reject::Malformed);
    }
    let ec_expected = if binding.secp_pk.is_empty() { 0 } else { 64 };
    if ec_sig.len() != ec_expected || kem_pk.len() != binding.kem_pk_len as usize {
        return Err(Reject::Malformed);
    }
    if binding.kem_profile == 1 && kem_public_hash(kem_pk) != binding.kem_pk_hash {
        return Err(Reject::BindingMismatch);
    }
    if !slh_dsa::verify(&binding_slh_message(b_bytes), slh_sig, &binding.slh_pk) {
        return Err(Reject::AuthFailed);
    }
    if !binding.secp_pk.is_empty() {
        let secp = Secp256k1::verification_only();
        let pk = PublicKey::from_slice(&binding.secp_pk).map_err(|_| Reject::Malformed)?;
        let sig = ecdsa::Signature::from_compact(ec_sig).map_err(|_| Reject::AuthFailed)?;
        let mut normalized = sig;
        normalized.normalize_s();
        if normalized != sig {
            return Err(Reject::AuthFailed);
        }
        secp.verify_ecdsa(&Message::from_digest(binding_ec_digest(b_bytes)), &sig, &pk)
            .map_err(|_| Reject::AuthFailed)?;
    }
    Ok((binding, binding_id(b_bytes)))
}

// ---------------------------------------------------------------------------
// Section 3.2: capability records and transcript T
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capability {
    pub n: [u8; 66],
    pub cube_id: u64,
    pub self_binding_id: [u8; 64],
    pub peer_binding_id: [u8; 64],
    pub initiator_challenge: [u8; 32],
    pub responder_challenge: [u8; 32],
    pub sequence: u64,
    pub expires_at: u64,
    pub write_enabled: u8,
    pub read: Vec<u32>,
    pub write: Vec<u32>,
    pub required_signing: u32,
    pub required_custody: u32,
    pub psk_id: [u8; 32],
    pub psk_epoch: u32,
}

fn valid_suite_list(list: &[u32]) -> bool {
    list.len() <= 16
        && list.windows(2).all(|w| w[0] < w[1])
        && list
            .iter()
            .all(|s| *s == SCHEME_SIGNING_PSK || *s == SCHEME_CUSTODY)
}

impl Capability {
    pub fn encode(&self) -> Vec<u8> {
        let mut c = Vec::new();
        c.extend_from_slice(b"CPQC");
        c.extend_from_slice(&SCHEME_BINDING.to_be_bytes());
        c.extend_from_slice(&self.n);
        c.extend_from_slice(&self.cube_id.to_be_bytes());
        c.extend_from_slice(&self.self_binding_id);
        c.extend_from_slice(&self.peer_binding_id);
        c.extend_from_slice(&self.initiator_challenge);
        c.extend_from_slice(&self.responder_challenge);
        c.extend_from_slice(&self.sequence.to_be_bytes());
        c.extend_from_slice(&self.expires_at.to_be_bytes());
        c.push(self.write_enabled);
        c.extend_from_slice(&(self.read.len() as u16).to_be_bytes());
        for s in &self.read {
            c.extend_from_slice(&s.to_be_bytes());
        }
        c.extend_from_slice(&(self.write.len() as u16).to_be_bytes());
        for s in &self.write {
            c.extend_from_slice(&s.to_be_bytes());
        }
        c.extend_from_slice(&self.required_signing.to_be_bytes());
        c.extend_from_slice(&self.required_custody.to_be_bytes());
        c.extend_from_slice(&self.psk_id);
        c.extend_from_slice(&self.psk_epoch.to_be_bytes());
        c
    }

    fn parse(r: &mut Reader, trusted_n: &[u8; 66]) -> R<Capability> {
        if need(r.take(4))? != b"CPQC" {
            return Err(Reject::Malformed);
        }
        if need(r.u32())? != SCHEME_BINDING {
            return Err(Reject::SchemeInvalid);
        }
        let n = need(r.array::<66>())?;
        check_network(&n, trusted_n)?;
        let cube_id = need(r.u64())?;
        let self_binding_id = need(r.array::<64>())?;
        let peer_binding_id = need(r.array::<64>())?;
        let initiator_challenge = need(r.array::<32>())?;
        let responder_challenge = need(r.array::<32>())?;
        let sequence = need(r.u64())?;
        let expires_at = need(r.u64())?;
        let write_enabled = need(r.u8())?;
        let list = |r: &mut Reader| -> R<Vec<u32>> {
            let count = need(r.u16())? as usize;
            if count > 16 {
                return Err(Reject::Malformed);
            }
            (0..count).map(|_| need(r.u32())).collect()
        };
        let read = list(r)?;
        let write = list(r)?;
        let c = Capability {
            n,
            cube_id,
            self_binding_id,
            peer_binding_id,
            initiator_challenge,
            responder_challenge,
            sequence,
            expires_at,
            write_enabled,
            read,
            write,
            required_signing: need(r.u32())?,
            required_custody: need(r.u32())?,
            psk_id: need(r.array::<32>())?,
            psk_epoch: need(r.u32())?,
        };
        let signing_named = c.required_signing != 0
            || c.read.contains(&SCHEME_SIGNING_PSK)
            || c.write.contains(&SCHEME_SIGNING_PSK);
        let psk_zero = c.psk_id == [0u8; 32] && c.psk_epoch == 0;
        let psk_valid = c.psk_id != [0u8; 32] && c.psk_epoch > 0;
        if c.write_enabled > 1
            || (c.write_enabled == 0 && !c.write.is_empty())
            || !valid_suite_list(&c.read)
            || !valid_suite_list(&c.write)
            || c.sequence == 0
            || c.cube_id == 0
            || !(c.required_signing == 0 || c.required_signing == SCHEME_SIGNING_PSK)
            || !(c.required_custody == 0 || c.required_custody == SCHEME_CUSTODY)
            || (signing_named && !psk_valid)
            || (!signing_named && !psk_zero)
        {
            return Err(Reject::Malformed);
        }
        Ok(c)
    }
}

pub fn capability_slh_message(c: &[u8]) -> Vec<u8> {
    [label("coincube-pq-capability-v2").as_slice(), c].concat()
}

/// `CS = C || SLH.Sign(...)`.
pub fn signed_capability(c: &[u8], sig: &[u8]) -> Vec<u8> {
    [c, sig].concat()
}

pub fn transcript(cs_initiator: &[u8], cs_responder: &[u8]) -> [u8; 64] {
    let mut buf = label("coincube-pq-negotiation-v2");
    lp(&mut buf, cs_initiator);
    lp(&mut buf, cs_responder);
    h(&[&buf])
}

/// What the verifier already knows about one capability record.
pub struct CapabilityExpectation {
    pub trusted_n: [u8; 66],
    pub cube_id: u64,
    pub self_binding_id: [u8; 64],
    pub peer_binding_id: [u8; 64],
    pub slh_pk: [u8; 64],
    pub initiator_challenge: [u8; 32],
    pub responder_challenge: [u8; 32],
    pub now: u64,
    pub last_accepted_sequence: u64,
}

pub fn verify_capability(cs: &[u8], exp: &CapabilityExpectation) -> R<Capability> {
    if cs.len() > MAX_BLOB {
        return Err(Reject::SizeLimit);
    }
    let mut r = Reader::new(cs);
    let c = Capability::parse(&mut r, &exp.trusted_n)?;
    let c_len = r.pos();
    let sig = need(r.take(SIG))?;
    if r.remaining() != 0 {
        return Err(Reject::Malformed);
    }
    if c.cube_id != exp.cube_id
        || c.self_binding_id != exp.self_binding_id
        || c.peer_binding_id != exp.peer_binding_id
        || c.initiator_challenge != exp.initiator_challenge
        || c.responder_challenge != exp.responder_challenge
        || !(exp.now <= c.expires_at && c.expires_at <= exp.now + 300)
    {
        return Err(Reject::CapabilityInvalid);
    }
    if c.sequence <= exp.last_accepted_sequence {
        return Err(Reject::Replay);
    }
    if !slh_dsa::verify(&capability_slh_message(&cs[..c_len]), sig, &exp.slh_pk) {
        return Err(Reject::AuthFailed);
    }
    Ok(c)
}

/// Mutual agreement for a signing negotiation (section 3.2): both records
/// must name the same required schemes and PSK, and both must read and write
/// `00020002`. Returns T.
pub fn negotiate_signing(
    cs_i: &[u8],
    exp_i: &CapabilityExpectation,
    cs_r: &[u8],
    exp_r: &CapabilityExpectation,
) -> R<[u8; 64]> {
    let ci = verify_capability(cs_i, exp_i)?;
    let cr = verify_capability(cs_r, exp_r)?;
    let both = |c: &Capability| {
        c.write_enabled == 1
            && c.read.contains(&SCHEME_SIGNING_PSK)
            && c.write.contains(&SCHEME_SIGNING_PSK)
    };
    if ci.required_signing != cr.required_signing
        || ci.required_custody != cr.required_custody
        || ci.required_signing != SCHEME_SIGNING_PSK
        || ci.psk_id != cr.psk_id
        || ci.psk_epoch != cr.psk_epoch
        || ci.self_binding_id != cr.peer_binding_id
        || ci.peer_binding_id != cr.self_binding_id
        || !both(&ci)
        || !both(&cr)
    {
        return Err(Reject::CapabilityMismatch);
    }
    Ok(transcript(cs_i, cs_r))
}

// ---------------------------------------------------------------------------
// Section 4: pairwise PSK
// ---------------------------------------------------------------------------

pub fn pair_context(
    n: &[u8; 66],
    cube_id: u64,
    desktop_binding_id: &[u8; 64],
    signer_binding_id: &[u8; 64],
    psk_id: &[u8; 32],
    psk_epoch: u32,
) -> Vec<u8> {
    let mut p = label("coincube-pq-pair-v2");
    p.extend_from_slice(n);
    p.extend_from_slice(&cube_id.to_be_bytes());
    p.extend_from_slice(desktop_binding_id);
    p.extend_from_slice(signer_binding_id);
    p.extend_from_slice(psk_id);
    p.extend_from_slice(&psk_epoch.to_be_bytes());
    p
}

pub struct PskDerivation {
    pub pair_prk: [u8; 64],
    pub psk: [u8; 32],
    pub confirm_desktop: [u8; 64],
    pub confirm_signer: [u8; 64],
}

pub fn derive_psk(bootstrap_secret: &[u8; 32], p: &[u8]) -> PskDerivation {
    let pair_prk = hkdf_extract(&h(&[p]), bootstrap_secret);
    let info = [label("coincube-pq-pair-secret-v2").as_slice(), p].concat();
    let psk: [u8; 32] = hkdf_expand(&pair_prk, &info, 32).try_into().unwrap();
    let confirm_desktop = hmac_sha512(
        &psk,
        &[label("coincube-pq-confirm-desktop-v2").as_slice(), p].concat(),
    );
    let confirm_signer = hmac_sha512(
        &psk,
        &[label("coincube-pq-confirm-signer-v2").as_slice(), p].concat(),
    );
    PskDerivation {
        pair_prk,
        psk,
        confirm_desktop,
        confirm_signer,
    }
}

// ---------------------------------------------------------------------------
// Section 5.1: common header E
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub scheme_id: u32,
    pub n: [u8; 66],
    pub cube_id: u64,
    pub purpose: u8,
    pub sender_subject: Vec<u8>,
    pub recipient_subject: Vec<u8>,
    pub sender_binding_id: [u8; 64],
    pub recipient_binding_id: [u8; 64],
    pub recipient_key_epoch: u32,
    pub object_id: [u8; 16],
    pub revision: u64,
    pub previous_hash: [u8; 64],
    pub request_id: Vec<u8>,
    pub message_sequence: u64,
    pub t: [u8; 64],
}

impl Header {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Vec::new();
        e.extend_from_slice(b"CPQ2");
        e.extend_from_slice(&self.scheme_id.to_be_bytes());
        e.extend_from_slice(&self.n);
        e.extend_from_slice(&self.cube_id.to_be_bytes());
        e.push(self.purpose);
        lp(&mut e, &self.sender_subject);
        lp(&mut e, &self.recipient_subject);
        e.extend_from_slice(&self.sender_binding_id);
        e.extend_from_slice(&self.recipient_binding_id);
        e.extend_from_slice(&self.recipient_key_epoch.to_be_bytes());
        e.extend_from_slice(&self.object_id);
        e.extend_from_slice(&self.revision.to_be_bytes());
        e.extend_from_slice(&self.previous_hash);
        lp(&mut e, &self.request_id);
        e.extend_from_slice(&self.message_sequence.to_be_bytes());
        e.extend_from_slice(&self.t);
        e
    }

    fn parse(r: &mut Reader, outer_scheme_id: Option<u32>) -> R<Header> {
        if need(r.take(4))? != b"CPQ2" {
            return Err(Reject::Malformed);
        }
        let scheme_id = need(r.u32())?;
        if outer_scheme_id.is_some_and(|o| o != scheme_id)
            || !(scheme_id == SCHEME_SIGNING_PSK || scheme_id == SCHEME_CUSTODY)
        {
            return Err(Reject::SchemeInvalid);
        }
        let hdr = Header {
            scheme_id,
            n: need(r.array::<66>())?,
            cube_id: need(r.u64())?,
            purpose: need(r.u8())?,
            sender_subject: need(r.lp())?.to_vec(),
            recipient_subject: need(r.lp())?.to_vec(),
            sender_binding_id: need(r.array::<64>())?,
            recipient_binding_id: need(r.array::<64>())?,
            recipient_key_epoch: need(r.u32())?,
            object_id: need(r.array::<16>())?,
            revision: need(r.u64())?,
            previous_hash: need(r.array::<64>())?,
            request_id: need(r.lp())?.to_vec(),
            message_sequence: need(r.u64())?,
            t: need(r.array::<64>())?,
        };
        if !valid_id(&hdr.sender_subject, false)
            || !valid_id(&hdr.recipient_subject, false)
            || !valid_id(&hdr.request_id, true)
        {
            return Err(Reject::Malformed);
        }
        Ok(hdr)
    }

    /// Suite/purpose and per-purpose request, sequence and revision rules.
    fn check_rules(&self) -> R<()> {
        let rail = self.scheme_id == SCHEME_SIGNING_PSK;
        let purpose_ok = if rail {
            (PURPOSE_SIGNING_PSBT..=PURPOSE_SIGNING_DESCRIPTOR).contains(&self.purpose)
        } else {
            (PURPOSE_XPUB..=PURPOSE_RECOVERY_RETURN).contains(&self.purpose)
        };
        if !purpose_ok {
            return Err(Reject::RolePurposeInvalid);
        }
        let zero_prev = self.previous_hash == [0u8; 64];
        let sequenced = rail || self.purpose == PURPOSE_RECOVERY_RETURN;
        let ok = self.cube_id != 0
            && self.object_id != [0u8; 16]
            && self.recipient_key_epoch > 0
            && self.revision >= 1
            && (self.revision == 1) == zero_prev
            && (!rail || self.revision == 1)
            && if sequenced {
                !self.request_id.is_empty() && self.message_sequence >= 1
            } else {
                self.request_id.is_empty() && self.message_sequence == 0
            };
        if ok {
            Ok(())
        } else {
            Err(Reject::HeaderInvalid)
        }
    }
}

/// Recipient role permitted for each custody purpose (section 2.2), and the
/// writer roles permitted for it.
fn custody_roles_ok(purpose: u8, sender_role: u8, recipient_role: u8) -> bool {
    match purpose {
        PURPOSE_XPUB => {
            recipient_role == ROLE_XPUB_RECIPIENT
                && (sender_role == ROLE_OWNER || sender_role == ROLE_DEVICE)
        }
        PURPOSE_DESCRIPTOR | PURPOSE_SEED => {
            (recipient_role == ROLE_OWNER || recipient_role == ROLE_HEIR)
                && sender_role == ROLE_OWNER
        }
        PURPOSE_RECOVERY_RETURN => {
            recipient_role == ROLE_DEVICE && (sender_role == ROLE_OWNER || sender_role == ROLE_HEIR)
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Sections 5.2 and 6.2: sealing
// ---------------------------------------------------------------------------

/// Every intermediate value of a seal, so fixtures can pin each step.
pub struct SealTrace {
    pub e: Vec<u8>,
    pub m: Vec<u8>,
    pub ct_len: [u8; 4],
    pub salt: [u8; 64],
    pub prk: [u8; 64],
    pub key: [u8; 32],
    pub aad: Vec<u8>,
    pub ct: Vec<u8>,
    pub unsigned_blob: Vec<u8>,
    pub signature: Vec<u8>,
    pub blob: Vec<u8>,
    /// Custody only: compressed raw ECDH point.
    pub ss_ec: Option<[u8; 33]>,
}

pub fn envelope_slh_message(unsigned_blob: &[u8]) -> Vec<u8> {
    [
        label("coincube-pq-envelope-sign-v2").as_slice(),
        unsigned_blob,
    ]
    .concat()
}

fn aes_seal(key: &[u8; 32], nonce: &[u8; 12], pt: &[u8], aad: &[u8]) -> Vec<u8> {
    Aes256Gcm::new_from_slice(key)
        .expect("32-byte key")
        .encrypt(Nonce::from_slice(nonce), Payload { msg: pt, aad })
        .expect("AES-GCM seal")
}

fn aes_open(key: &[u8; 32], nonce: &[u8; 12], ct: &[u8], aad: &[u8]) -> R<Vec<u8>> {
    Aes256Gcm::new_from_slice(key)
        .expect("32-byte key")
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| Reject::AuthFailed)
}

#[derive(Clone)]
pub struct RailKey {
    pub psk_id: [u8; 32],
    pub psk_epoch: u32,
    pub psk: [u8; 32],
}

fn rail_key(t: &[u8; 64], psk: &[u8; 32], e: &[u8], m: &[u8]) -> ([u8; 64], [u8; 64], [u8; 32]) {
    let salt = h(&[&label("coincube-pq-rail-salt-v2"), t]);
    let prk = hkdf_extract(&salt, psk);
    let info = [
        label("coincube-pq-rail-key-v2").as_slice(),
        &h(&[e, &m[..36]]),
    ]
    .concat();
    let key = hkdf_expand(&prk, &info, 32).try_into().unwrap();
    (salt, prk, key)
}

/// Produces the SLH-DSA signature over the labelled unsigned blob. Real
/// callers pass `slh_dsa::sign_deterministic`; fixture checks may substitute
/// a verified stored signature.
pub type Signer<'a> = &'a dyn Fn(&[u8]) -> Vec<u8>;

pub fn slh_signer(sk: &[u8; 128]) -> impl Fn(&[u8]) -> Vec<u8> + '_ {
    move |msg| slh_dsa::sign_deterministic(msg, sk)
}

#[allow(clippy::too_many_arguments)]
fn finish(
    e: Vec<u8>,
    m: Vec<u8>,
    pt_len: usize,
    aad_label: &str,
    salt: [u8; 64],
    prk: [u8; 64],
    key: [u8; 32],
    nonce: &[u8; 12],
    pt: &[u8],
    sign: Signer,
    ss_ec: Option<[u8; 33]>,
) -> SealTrace {
    let ct_len = ((pt_len + TAG) as u32).to_be_bytes();
    let aad = [label(aad_label).as_slice(), &e, &m, &ct_len].concat();
    let ct = aes_seal(&key, nonce, pt, &aad);
    let unsigned_blob = [e.as_slice(), &m, &ct_len, &ct].concat();
    let signature = sign(&envelope_slh_message(&unsigned_blob));
    let blob = [unsigned_blob.as_slice(), &signature].concat();
    SealTrace {
        e,
        m,
        ct_len,
        salt,
        prk,
        key,
        aad,
        ct,
        unsigned_blob,
        signature,
        blob,
        ss_ec,
    }
}

pub fn rail_seal(
    hdr: &Header,
    key: &RailKey,
    nonce: &[u8; 12],
    pt: &[u8],
    sign: Signer,
) -> SealTrace {
    assert_eq!(hdr.scheme_id, SCHEME_SIGNING_PSK);
    assert!(pt.len() <= MAX_PLAINTEXT);
    let e = hdr.encode();
    let mut m = key.psk_id.to_vec();
    m.extend_from_slice(&key.psk_epoch.to_be_bytes());
    m.extend_from_slice(nonce);
    let (salt, prk, k) = rail_key(&hdr.t, &key.psk, &e, &m);
    finish(
        e,
        m,
        pt.len(),
        "coincube-pq-rail-aad-v2",
        salt,
        prk,
        k,
        nonce,
        pt,
        sign,
        None,
    )
}

/// Inputs that are fresh randomness in production. Fixtures inject them.
pub struct CustodyInputs {
    pub kem_ct: [u8; KEM1_CIPHERTEXT],
    pub ss_pq: [u8; KEM1_SHARED_SECRET],
    pub ephemeral_sk: SecretKey,
    pub nonce: [u8; 12],
}

/// Raw compressed point `scalar * point`, not hashed ECDH.
pub fn raw_ecdh(sk: &SecretKey, pk: &PublicKey) -> [u8; 33] {
    let secp = Secp256k1::verification_only();
    pk.mul_tweak(&secp, &Scalar::from(*sk))
        .expect("valid scalar times valid point")
        .serialize()
}

fn custody_key(
    e: &[u8],
    m: &[u8],
    ss_pq: &[u8],
    ss_ec: &[u8; 33],
) -> ([u8; 64], [u8; 64], [u8; 32]) {
    let salt = h(&[&label("coincube-pq-custody-salt-v2"), e, m]);
    let mut ikm = Vec::with_capacity(73);
    lp(&mut ikm, ss_pq);
    lp(&mut ikm, ss_ec);
    let prk = hkdf_extract(&salt, &ikm);
    let info = [label("coincube-pq-custody-key-v2").as_slice(), &h(&[e, m])].concat();
    let key = hkdf_expand(&prk, &info, 32).try_into().unwrap();
    (salt, prk, key)
}

pub fn custody_seal(
    hdr: &Header,
    recipient_secp_pk: &PublicKey,
    inputs: &CustodyInputs,
    pt: &[u8],
    sign: Signer,
) -> SealTrace {
    assert_eq!(hdr.scheme_id, SCHEME_CUSTODY);
    assert!(pt.len() <= MAX_PLAINTEXT);
    let secp = Secp256k1::signing_only();
    let e = hdr.encode();
    let eph_pk = PublicKey::from_secret_key(&secp, &inputs.ephemeral_sk);
    let ss_ec = raw_ecdh(&inputs.ephemeral_sk, recipient_secp_pk);
    let mut m = 1u16.to_be_bytes().to_vec();
    m.extend_from_slice(&inputs.kem_ct);
    m.extend_from_slice(&eph_pk.serialize());
    m.extend_from_slice(&inputs.nonce);
    let (salt, prk, k) = custody_key(&e, &m, &inputs.ss_pq, &ss_ec);
    finish(
        e,
        m,
        pt.len(),
        "coincube-pq-custody-aad-v2",
        salt,
        prk,
        k,
        &inputs.nonce,
        pt,
        sign,
        Some(ss_ec),
    )
}

// ---------------------------------------------------------------------------
// Opening (fail-closed verifier)
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct Pin {
    pub subject: Vec<u8>,
    pub binding_id: [u8; 64],
    pub role: u8,
    pub key_epoch: u32,
    pub slh_pk: [u8; 64],
}

/// Recipient-side KEM decapsulation. A stand-in until a pinned Classic
/// McEliece implementation exists; it must model implicit rejection (any
/// other ciphertext yields an unrelated secret, never an error).
pub type KemDecaps<'a> = &'a dyn Fn(&[u8; KEM1_CIPHERTEXT]) -> [u8; KEM1_SHARED_SECRET];

pub struct CustodyOpenKeys<'a> {
    pub secp_sk: SecretKey,
    pub decaps: KemDecaps<'a>,
}

pub struct OpenContext<'a> {
    pub trusted_n: [u8; 66],
    pub cube_id: u64,
    pub outer_scheme_id: Option<u32>,
    pub sender: Pin,
    pub recipient: Pin,
    pub expected_t: [u8; 64],
    /// Highest accepted sequence for this direction (0 = none yet).
    pub last_sequence: u64,
    pub rail_key: Option<RailKey>,
    pub custody: Option<CustodyOpenKeys<'a>>,
}

pub struct Opened {
    pub header: Header,
    pub plaintext: Vec<u8>,
}

pub fn open(blob: &[u8], ctx: &OpenContext) -> R<Opened> {
    if blob.len() > MAX_BLOB {
        return Err(Reject::SizeLimit);
    }
    let mut r = Reader::new(blob);
    let hdr = Header::parse(&mut r, ctx.outer_scheme_id)?;
    let e_len = r.pos();
    check_network(&hdr.n, &ctx.trusted_n)?;
    hdr.check_rules()?;

    let rail = hdr.scheme_id == SCHEME_SIGNING_PSK;
    let m_start = r.pos();
    let (nonce, rail_m, custody_m) = if rail {
        let psk_id = need(r.array::<32>())?;
        let psk_epoch = need(r.u32())?;
        (need(r.array::<12>())?, Some((psk_id, psk_epoch)), None)
    } else {
        if need(r.u16())? != 1 {
            return Err(Reject::Malformed);
        }
        let kem_ct = need(r.array::<KEM1_CIPHERTEXT>())?;
        let eph = PublicKey::from_slice(need(r.take(33))?).map_err(|_| Reject::Malformed)?;
        (need(r.array::<12>())?, None, Some((kem_ct, eph)))
    };
    let m_end = r.pos();
    let ct_len = need(r.u32())? as usize;
    if ct_len > MAX_CIPHERTEXT {
        return Err(Reject::SizeLimit);
    }
    if ct_len < TAG || r.remaining() != ct_len + SIG {
        return Err(Reject::Malformed);
    }
    let ct = need(r.take(ct_len))?;
    let unsigned_len = r.pos();
    let sig = need(r.take(SIG))?;

    // Pinned identities, roles and transcript.
    let roles_ok = if rail {
        ctx.sender.role == ROLE_DEVICE && ctx.recipient.role == ROLE_DEVICE
    } else {
        custody_roles_ok(hdr.purpose, ctx.sender.role, ctx.recipient.role)
    };
    if !roles_ok {
        return Err(Reject::RolePurposeInvalid);
    }
    if hdr.cube_id != ctx.cube_id
        || hdr.sender_subject != ctx.sender.subject
        || hdr.recipient_subject != ctx.recipient.subject
        || hdr.sender_binding_id != ctx.sender.binding_id
        || hdr.recipient_binding_id != ctx.recipient.binding_id
        || hdr.recipient_key_epoch != ctx.recipient.key_epoch
        || hdr.t != ctx.expected_t
    {
        return Err(Reject::BindingMismatch);
    }
    let sequenced = rail || hdr.purpose == PURPOSE_RECOVERY_RETURN;
    if sequenced && hdr.message_sequence <= ctx.last_sequence {
        return Err(Reject::Replay);
    }

    let unsigned = &blob[..unsigned_len];
    if !slh_dsa::verify(&envelope_slh_message(unsigned), sig, &ctx.sender.slh_pk) {
        return Err(Reject::AuthFailed);
    }

    let e = &blob[..e_len];
    let m = &blob[m_start..m_end];
    let aad_label;
    let key = if let Some((psk_id, psk_epoch)) = rail_m {
        aad_label = "coincube-pq-rail-aad-v2";
        let rk = ctx.rail_key.as_ref().ok_or(Reject::AuthFailed)?;
        if rk.psk_id != psk_id || rk.psk_epoch != psk_epoch {
            return Err(Reject::AuthFailed);
        }
        rail_key(&hdr.t, &rk.psk, e, m).2
    } else {
        aad_label = "coincube-pq-custody-aad-v2";
        let (kem_ct, eph) = custody_m.expect("custody M parsed");
        let keys = ctx.custody.as_ref().ok_or(Reject::AuthFailed)?;
        let ss_ec = raw_ecdh(&keys.secp_sk, &eph);
        let ss_pq = (keys.decaps)(&kem_ct);
        custody_key(e, m, &ss_pq, &ss_ec).2
    };
    let aad = [
        label(aad_label).as_slice(),
        e,
        m,
        &(ct_len as u32).to_be_bytes(),
    ]
    .concat();
    let plaintext = aes_open(&key, &nonce, ct, &aad)?;
    Ok(Opened {
        header: hdr,
        plaintext,
    })
}

// ---------------------------------------------------------------------------
// Section 6.1: deterministic custody derivation
// ---------------------------------------------------------------------------

pub fn custody_context(
    n: &[u8; 66],
    cube_id: u64,
    subject: &[u8],
    role: u8,
    key_epoch: u32,
) -> Vec<u8> {
    let mut d = n.to_vec();
    d.extend_from_slice(&cube_id.to_be_bytes());
    lp(&mut d, subject);
    d.push(role);
    d.extend_from_slice(&key_epoch.to_be_bytes());
    d.extend_from_slice(&1u16.to_be_bytes());
    d
}

pub struct CustodyDerivation {
    pub root: [u8; 64],
    pub mceliece_delta: [u8; 32],
    pub secp_index: u32,
    pub secp_candidate_0: [u8; 32],
    pub secp_sk: SecretKey,
    pub secp_pk: [u8; 33],
    pub slh_seeds: [u8; 96],
}

pub fn derive_custody(seed: &[u8; 64], d: &[u8]) -> CustodyDerivation {
    let root = hkdf_extract(&h(&[&label("coincube-pq-custody-root-v2")]), seed);
    let delta = hkdf_expand(
        &root,
        &[label("coincube-pq-mceliece-keygen-v2").as_slice(), d].concat(),
        32,
    );
    let candidate = |i: u32| -> [u8; 32] {
        let info = [
            label("coincube-pq-secp-keygen-v2").as_slice(),
            d,
            &i.to_be_bytes(),
        ]
        .concat();
        hkdf_expand(&root, &info, 32).try_into().unwrap()
    };
    let secp_candidate_0 = candidate(0);
    let mut i = 0u32;
    let secp_sk = loop {
        // SecretKey::from_slice accepts exactly [1, n - 1]; no reduction.
        if let Ok(sk) = SecretKey::from_slice(&candidate(i)) {
            break sk;
        }
        i = i.checked_add(1).expect("2^32 consecutive invalid scalars");
    };
    let secp = Secp256k1::signing_only();
    let slh = hkdf_expand(
        &root,
        &[label("coincube-pq-slh-keygen-v2").as_slice(), d].concat(),
        96,
    );
    CustodyDerivation {
        root,
        mceliece_delta: delta.try_into().unwrap(),
        secp_index: i,
        secp_candidate_0,
        secp_sk,
        secp_pk: PublicKey::from_secret_key(&secp, &secp_sk).serialize(),
        slh_seeds: slh.try_into().unwrap(),
    }
}

pub fn secret_key(bytes: &[u8]) -> SecretKey {
    SecretKey::from_slice(bytes).expect("valid synthetic scalar")
}

pub fn public_key(bytes: &[u8]) -> PublicKey {
    PublicKey::from_slice(bytes).expect("valid synthetic point")
}
