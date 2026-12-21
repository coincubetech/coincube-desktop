//! Builds `docs/testdata/pq_envelope_v2_kat.json` from fixed synthetic inputs.
//!
//! Every "random" value below (seeds, nonces, challenges, identifiers, the
//! ephemeral scalars, the encapsulation seeds) is a repeated or counting byte
//! so the document is reproducible. None of it is, or was derived from, real
//! key material.

use std::collections::BTreeMap;
use std::convert::TryInto;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::envelope::{self as env, Capability, Hash, Header};
use super::keccak::Shake;
use super::lifecycle::{self, Manifest, RecoveryRequest};
use super::mceliece::{self, MCELIECE_8192128};
use super::slh;

pub const CUBE_ID: u64 = 42;
const NOW: u64 = 1_800_000_000;
/// When the historical restore happens: ten years after the negotiations.
const RESTORE_NOW: u64 = NOW + 315_360_000;
const REQUEST_ID: &[u8] = b"req-qa-0001";
const RECOVERY_REQUEST_ID: &[u8] = b"recover-qa-0001";

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        write!(out, "{b:02x}").expect("writing to a String cannot fail");
        out
    })
}

fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// `McEliece.SeededKeyGen(delta)` for `mceliece8192128`, computed once per
/// delta for the whole test binary: every test needs the same few key pairs.
pub fn kem_keypair(delta: &[u8; 32]) -> Arc<mceliece::KeyPair> {
    static CACHE: Mutex<BTreeMap<[u8; 32], Arc<mceliece::KeyPair>>> = Mutex::new(BTreeMap::new());
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    cache
        .entry(*delta)
        .or_insert_with(|| Arc::new(MCELIECE_8192128.seeded_keygen(delta)))
        .clone()
}

/// The encapsulation randomness of a vector: `SHAKE256(encaps_seed)`, read
/// in the order the specification's `FixedWeight` asks for random bits.
pub fn encapsulate(public_key: &[u8], encaps_seed: &[u8; 32]) -> mceliece::Encapsulation {
    let mut stream = Shake::shake256();
    stream.absorb(encaps_seed);
    MCELIECE_8192128.encaps(public_key, &mut |out| stream.squeeze(out))
}

fn synthetic_network() -> Vec<u8> {
    // Regtest code with a fake genesis: must never pass a real network check.
    env::network(0x0005, &[0xaa; 32], &[0; 32])
}

/// The secp256k1 and Classic McEliece halves of a hybrid-capable binding.
struct Hybrid {
    secp_secret_key: [u8; 32],
    secp_public_key: [u8; 33],
    delta: [u8; 32],
    kem: Arc<mceliece::KeyPair>,
}

struct Party {
    name: &'static str,
    subject_id: &'static [u8],
    keys: slh::KeyPair,
    binding: env::Binding,
    b: Vec<u8>,
    binding_id: Hash,
    slh_sig: Vec<u8>,
    ec_sig: Vec<u8>,
    hybrid: Option<Hybrid>,
    extra: Value,
}

impl Party {
    fn new(
        name: &'static str,
        subject_id: &'static [u8],
        role: u8,
        key_epoch: u32,
        derivation_profile: u16,
        seeds: [[u8; 32]; 3],
        hybrid: Option<Hybrid>,
    ) -> Self {
        let keys = slh::KeyPair::from_seeds(&seeds[0], &seeds[1], &seeds[2]);
        let binding = env::Binding {
            network: synthetic_network(),
            cube_id: CUBE_ID,
            subject_id: subject_id.to_vec(),
            role,
            key_epoch,
            derivation_profile,
            slh_public_key: keys.public(),
            secp_public_key: hybrid
                .as_ref()
                .map_or(Vec::new(), |h| h.secp_public_key.to_vec()),
            kem_profile: u16::from(hybrid.is_some()),
            kem_public_key_length: hybrid.as_ref().map_or(0, |h| h.kem.public_key.len() as u32),
            kem_public_key_hash: hybrid
                .as_ref()
                .map_or([0; 64], |h| env::kem_public_key_hash(&h.kem.public_key)),
        };
        let b = binding.encode();
        let mut extra = json!({
            "slh": {
                "sk_seed": hex(&seeds[0]),
                "sk_prf": hex(&seeds[1]),
                "pk_seed": hex(&seeds[2]),
                "public_key": hex(&keys.public()),
            },
        });
        if let Some(h) = &hybrid {
            merge(
                &mut extra,
                &json!({
                    "secp": {
                        "secret_key": hex(&h.secp_secret_key),
                        "public_key": hex(&h.secp_public_key),
                    },
                    "kem": {
                        "parameter_set": MCELIECE_8192128.name,
                        "delta": hex(&h.delta),
                        "keygen_attempts": h.kem.attempts,
                        "accepted_delta": hex(&h.kem.secret_key[..32]),
                        "public_key_len": h.kem.public_key.len(),
                        "public_key_sha256": sha256(&h.kem.public_key),
                        "public_key_hash": hex(&binding.kem_public_key_hash),
                        "secret_key_len": h.kem.secret_key.len(),
                        "secret_key_sha256": sha256(&h.kem.secret_key),
                    },
                }),
            );
        }
        Party {
            name,
            subject_id,
            binding_id: env::binding_id(&b),
            slh_sig: env::sign_binding_slh(&keys, &b),
            ec_sig: hybrid.as_ref().map_or(Vec::new(), |h| {
                env::sign_binding_ec(&h.secp_secret_key, &b).to_vec()
            }),
            extra,
            hybrid,
            keys,
            binding,
            b,
        }
    }

    /// A custody party whose hybrid keys and SLH seeds all come from `seed`
    /// through the section 6.1 derivation (profile `0001`).
    fn seed_derived(
        name: &'static str,
        subject_id: &'static [u8],
        role: u8,
        key_epoch: u32,
        seed: &[u8; 64],
    ) -> Self {
        let custody = env::derive_custody(
            seed,
            &synthetic_network(),
            CUBE_ID,
            subject_id,
            role,
            key_epoch,
        );
        let slh_seed = |k: usize| -> [u8; 32] {
            custody.slh_seeds[32 * k..32 * (k + 1)]
                .try_into()
                .expect("32 bytes")
        };
        let hybrid = Hybrid {
            secp_secret_key: custody.secp_secret_key,
            secp_public_key: custody.secp_public_key,
            delta: custody.delta,
            kem: kem_keypair(&custody.delta),
        };
        let mut party = Party::new(
            name,
            subject_id,
            role,
            key_epoch,
            1,
            [slh_seed(0), slh_seed(1), slh_seed(2)],
            Some(hybrid),
        );
        merge(
            &mut party.extra,
            &json!({
                "custody_derivation": {
                    "seed": hex(seed),
                    "d": hex(&custody.d),
                    "root": hex(&custody.root),
                    "delta": hex(&custody.delta),
                    "secp_candidate_index": custody.secp_candidate_index,
                    "secp_secret_key": hex(&custody.secp_secret_key),
                    "secp_public_key": hex(&custody.secp_public_key),
                    "slh_seeds": hex(&custody.slh_seeds),
                },
            }),
        );
        party
    }

    fn kem_public_key(&self) -> &[u8] {
        self.hybrid.as_ref().map_or(&[], |h| &h.kem.public_key)
    }

    fn bundle(&self) -> Vec<u8> {
        env::bundle(&self.b, &self.slh_sig, &self.ec_sig, self.kem_public_key())
    }

    fn json(&self) -> Value {
        let bundle = self.bundle();
        let mut out = json!({
            "subject_id": String::from_utf8_lossy(self.subject_id),
            "role": self.binding.role,
            "key_epoch": self.binding.key_epoch,
            "derivation_profile": self.binding.derivation_profile,
            "kem_profile": self.binding.kem_profile,
            "binding": {
                "b": hex(&self.b),
                "binding_id": hex(&self.binding_id),
                "slh_sig": hex(&self.slh_sig),
                "ec_sig": hex(&self.ec_sig),
                "bundle_len": bundle.len(),
                "bundle_sha512": hex(&env::h(&[&bundle])),
            },
        });
        merge(&mut out, &self.extra);
        out
    }
}

fn merge(into: &mut Value, from: &Value) {
    let target = into.as_object_mut().expect("object");
    for (key, value) in from.as_object().expect("object") {
        target.insert(key.clone(), value.clone());
    }
}

struct Negotiation {
    t: Hash,
    json: Value,
    /// Byte offsets inside `C`, for the negative vectors.
    offsets: CapabilityOffsets,
}

struct CapabilityOffsets {
    expires_at: usize,
    write_enabled: usize,
    read_list: usize,
    required_signing: usize,
    c_len: usize,
}

#[allow(clippy::too_many_arguments)]
fn negotiate(
    initiator: &Party,
    responder: &Party,
    challenges: [[u8; 32]; 2],
    sequences: [u64; 2],
    schemes: &[u32],
    required: [u32; 2],
    psk_id: [u8; 32],
    psk_epoch: u32,
) -> Negotiation {
    let record = |me: &Party, peer: &Party, sequence: u64| {
        let c = Capability {
            network: synthetic_network(),
            cube_id: CUBE_ID,
            self_binding_id: me.binding_id,
            peer_binding_id: peer.binding_id,
            initiator_challenge: challenges[0],
            responder_challenge: challenges[1],
            capability_sequence: sequence,
            expires_at: NOW + 300,
            write_enabled: 1,
            read_scheme_ids: schemes.to_vec(),
            write_scheme_ids: schemes.to_vec(),
            required_signing_scheme: required[0],
            required_custody_scheme: required[1],
            psk_id,
            psk_epoch,
        }
        .encode();
        let sig = env::sign_capability(&me.keys, &c);
        (c, sig)
    };
    let (c_i, sig_i) = record(initiator, responder, sequences[0]);
    let (c_r, sig_r) = record(responder, initiator, sequences[1]);
    let t = env::negotiation_transcript(&[&c_i[..], &sig_i].concat(), &[&c_r[..], &sig_r].concat());
    // "CPQC" || scheme || N || cube || two binding IDs || two challenges.
    let sequence = 4 + 4 + env::NETWORK_LEN + 8 + 64 + 64 + 32 + 32;
    let read_list = sequence + 8 + 8 + 1;
    let offsets = CapabilityOffsets {
        expires_at: sequence + 8,
        write_enabled: sequence + 16,
        read_list,
        required_signing: read_list + 2 * (2 + 4 * schemes.len()),
        c_len: c_i.len(),
    };
    Negotiation {
        t,
        offsets,
        json: json!({
            "initiator": initiator.name,
            "responder": responder.name,
            "now": NOW,
            "initiator_challenge": hex(&challenges[0]),
            "responder_challenge": hex(&challenges[1]),
            "initiator_c": hex(&c_i),
            "initiator_slh_sig": hex(&sig_i),
            "responder_c": hex(&c_r),
            "responder_slh_sig": hex(&sig_r),
            "t": hex(&t),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn header(
    scheme_id: u32,
    purpose: u8,
    sender: &Party,
    recipient: &Party,
    object_id: [u8; 16],
    request_id: &[u8],
    message_sequence: u64,
    t: Hash,
) -> Header {
    Header {
        scheme_id,
        network: synthetic_network(),
        cube_id: CUBE_ID,
        purpose,
        sender_subject_id: sender.subject_id.to_vec(),
        recipient_subject_id: recipient.subject_id.to_vec(),
        sender_binding_id: sender.binding_id,
        recipient_binding_id: recipient.binding_id,
        recipient_key_epoch: recipient.binding.key_epoch,
        object_id,
        revision: 1,
        previous_envelope_hash: [0; 64],
        request_id: request_id.to_vec(),
        message_sequence,
        t,
    }
}

fn envelope_json(
    sender: &Party,
    recipient: &Party,
    negotiation: &str,
    header: &Header,
    nonce: &[u8; 12],
    plaintext: &[u8],
    sealed: &env::Sealed,
) -> Value {
    let blob = sealed.blob();
    json!({
        "sender": sender.name,
        "recipient": recipient.name,
        "negotiation": negotiation,
        "scheme_id": hex(&header.scheme_id.to_be_bytes()),
        "purpose": hex(&[header.purpose]),
        "object_id": hex(&header.object_id),
        "revision": header.revision,
        "previous_envelope_hash": hex(&header.previous_envelope_hash),
        "request_id": String::from_utf8_lossy(&header.request_id),
        "message_sequence": header.message_sequence,
        "nonce": hex(nonce),
        "plaintext": hex(plaintext),
        "e": hex(&sealed.e),
        "m": hex(&sealed.m),
        "key": hex(&sealed.key),
        "aad": hex(&sealed.aad),
        "ct": hex(&sealed.ct),
        "unsigned_blob": hex(&sealed.unsigned_blob),
        "slh_sig": hex(&sealed.slh_sig),
        "blob_len": blob.len(),
        "blob_sha512": hex(&env::h(&[&blob])),
    })
}

/// Offsets of header fields inside `E`, for the negative vectors.
struct HeaderOffsets {
    purpose: usize,
    sender_lp: usize,
    recipient_binding_id: usize,
    object_id: usize,
    revision: usize,
    request_lp: usize,
    sequence: usize,
    t: usize,
    e_len: usize,
}

fn header_offsets(header: &Header) -> HeaderOffsets {
    let purpose = 4 + 4 + env::NETWORK_LEN + 8;
    let sender_lp = purpose + 1;
    let sender_binding_id =
        sender_lp + 4 + header.sender_subject_id.len() + 4 + header.recipient_subject_id.len();
    let object_id = sender_binding_id + 64 + 64 + 4;
    let request_lp = object_id + 16 + 8 + 64;
    let sequence = request_lp + 4 + header.request_id.len();
    HeaderOffsets {
        purpose,
        sender_lp,
        recipient_binding_id: sender_binding_id + 64,
        object_id,
        revision: object_id + 16,
        request_lp,
        sequence,
        t: sequence + 8,
        e_len: sequence + 8 + 64,
    }
}

fn splice(offset: usize, delete: usize, insert: &[u8]) -> Value {
    json!({ "offset": offset, "delete": delete, "insert": hex(insert) })
}

fn negative(
    name: &str,
    target: &str,
    splices: Vec<Value>,
    context: Value,
    expected: env::Reject,
) -> Value {
    json!({
        "name": name,
        "target": target,
        "splices": splices,
        "context": context,
        "expected": expected.code(),
    })
}

fn envelope_negatives(
    target: &str,
    header: &Header,
    m_len: usize,
    blob_len: usize,
    wrong_scheme: u32,
) -> Vec<Value> {
    use env::Reject::*;
    let o = header_offsets(header);
    let ct_len_at = o.e_len + m_len;
    // Another purpose the suite assigns: a descriptor where a PSBT is
    // sealed and a request PSBT otherwise; a descriptor where an xpub is
    // sealed and an xpub otherwise.
    let other_purpose = match header.purpose {
        0x10 => 0x12,
        0x11 | 0x12 => 0x10,
        0x01 => 0x02,
        _ => 0x01,
    };
    let n = |name: &str, splices: Vec<Value>, expected| {
        negative(
            &format!("{target}_{name}"),
            target,
            splices,
            json!({}),
            expected,
        )
    };
    vec![
        n("bad_magic", vec![splice(0, 4, b"CPQ1")], Malformed),
        n(
            "scheme_invalid_zero",
            vec![splice(4, 4, &[0; 4])],
            SchemeInvalid,
        ),
        n(
            "scheme_binding_only",
            vec![splice(4, 4, &env::SCHEME_BINDING.to_be_bytes())],
            SchemeInvalid,
        ),
        n(
            "scheme_unassigned_suite",
            vec![splice(4, 4, &[0, 2, 0, 4])],
            SchemeInvalid,
        ),
        n(
            "scheme_future_version",
            vec![splice(4, 4, &[0, 3, 0, 2])],
            SchemeInvalid,
        ),
        n(
            "scheme_legacy_alias",
            vec![splice(4, 4, &[0, 1, 0, 2])],
            SchemeInvalid,
        ),
        negative(
            &format!("{target}_outer_inner_scheme_disagree"),
            target,
            vec![],
            json!({ "outer_scheme_id": hex(&wrong_scheme.to_be_bytes()) }),
            SchemeInvalid,
        ),
        n(
            "purpose_of_other_suite",
            vec![splice(4, 4, &wrong_scheme.to_be_bytes())],
            PurposeInvalid,
        ),
        n(
            "purpose_unassigned",
            vec![splice(o.purpose, 1, &[0x7f])],
            PurposeInvalid,
        ),
        // The intact, authentic envelope, read by a caller that expects
        // another purpose of the same suite (section 5.2: PSBT/descriptor
        // substitution fails authentication).
        negative(
            &format!("{target}_expected_purpose_other"),
            target,
            vec![],
            json!({ "purpose": hex(&[other_purpose]) }),
            AuthFailed,
        ),
        n(
            "network_code_unassigned",
            vec![splice(8, 2, &[0x00, 0x06])],
            Malformed,
        ),
        n(
            "network_other_chain",
            vec![splice(8, 2, &[0x00, 0x01])],
            AuthFailed,
        ),
        n(
            "cube_id_zero",
            vec![splice(8 + env::NETWORK_LEN, 8, &[0; 8])],
            Malformed,
        ),
        n(
            "cube_id_other",
            vec![splice(8 + env::NETWORK_LEN + 7, 1, &[43])],
            AuthFailed,
        ),
        n(
            "sender_id_empty",
            vec![splice(
                o.sender_lp,
                4 + header.sender_subject_id.len(),
                &[0; 4],
            )],
            Malformed,
        ),
        n(
            "sender_id_non_printable",
            vec![splice(o.sender_lp + 4, 1, b" ")],
            Malformed,
        ),
        n(
            "sender_id_case_changed",
            vec![splice(
                o.sender_lp + 4,
                1,
                &[header.sender_subject_id[0] ^ 0x20],
            )],
            AuthFailed,
        ),
        n(
            "lp_length_overflow",
            vec![splice(o.sender_lp, 4, &[0xff; 4])],
            Malformed,
        ),
        n(
            "recipient_binding_substituted",
            vec![splice(
                o.recipient_binding_id,
                1,
                &[header.recipient_binding_id[0] ^ 1],
            )],
            AuthFailed,
        ),
        n(
            "recipient_epoch_zero",
            vec![splice(o.object_id - 4, 4, &[0; 4])],
            Malformed,
        ),
        n(
            "recipient_epoch_other",
            vec![splice(o.object_id - 1, 1, &[2])],
            AuthFailed,
        ),
        n(
            "object_id_zero",
            vec![splice(o.object_id, 16, &[0; 16])],
            Malformed,
        ),
        n(
            "revision_zero",
            vec![splice(o.revision, 8, &[0; 8])],
            Malformed,
        ),
        n(
            "first_revision_with_previous_hash",
            vec![splice(o.revision + 8, 1, &[1])],
            Malformed,
        ),
        n(
            "negotiation_transcript_other",
            vec![splice(o.t, 1, &[header.t[0] ^ 1])],
            AuthFailed,
        ),
        n(
            "ct_len_too_small",
            vec![splice(ct_len_at, 4, &[0, 0, 0, 15])],
            Malformed,
        ),
        n(
            "ct_len_over_bound",
            vec![splice(ct_len_at, 4, &[0x00, 0x10, 0x00, 0x11])],
            Malformed,
        ),
        n(
            "ct_len_disagrees",
            vec![splice(ct_len_at + 3, 1, &[0xff])],
            Malformed,
        ),
        n("truncated", vec![splice(blob_len - 1, 1, &[])], Malformed),
        n("trailing_byte", vec![splice(blob_len, 0, &[0])], Malformed),
        n("empty", vec![splice(0, blob_len, &[])], Malformed),
        n(
            "nonce_bit_flipped",
            vec![splice(ct_len_at - 1, 1, &[0xff])],
            AuthFailed,
        ),
        n(
            "ciphertext_bit_flipped",
            vec![splice(ct_len_at + 4, 1, &[0xff])],
            AuthFailed,
        ),
        n(
            "tag_bit_flipped",
            vec![splice(blob_len - slh::SIGNATURE_LEN - 1, 1, &[0xff])],
            AuthFailed,
        ),
        n(
            "signature_first_byte_flipped",
            vec![splice(blob_len - slh::SIGNATURE_LEN, 1, &[0xff])],
            AuthFailed,
        ),
        n(
            "signature_last_byte_flipped",
            vec![splice(blob_len - 1, 1, &[0xff])],
            AuthFailed,
        ),
    ]
}

fn negotiation_negatives(target: &str, neg: &Negotiation, signing: bool) -> Vec<Value> {
    use env::Reject::*;
    let o = &neg.offsets;
    let on = |record: &str, name: &str, splices: Vec<Value>, expected| {
        negative(
            &format!("{target}_{record}_{name}"),
            target,
            splices,
            json!({ "record": record }),
            expected,
        )
    };
    let with = |name: &str, context: Value, expected| {
        negative(
            &format!("{target}_{name}"),
            target,
            vec![],
            context,
            expected,
        )
    };
    let mut out = vec![
        with(
            "responder_absent",
            json!({ "absent": "responder" }),
            EnrollmentRequired,
        ),
        with(
            "initiator_absent",
            json!({ "absent": "initiator" }),
            EnrollmentRequired,
        ),
        with("expired", json!({ "now": NOW + 301 }), CapabilityInvalid),
        with(
            "expiry_beyond_window",
            json!({ "now": NOW - 1 }),
            CapabilityInvalid,
        ),
        with(
            "initiator_sequence_replayed",
            json!({ "initiator_last_sequence": 9 }),
            CapabilityInvalid,
        ),
        with(
            "responder_sequence_replayed",
            json!({ "responder_last_sequence": 9 }),
            CapabilityInvalid,
        ),
        with(
            "wrong_initiator_challenge",
            json!({ "initiator_challenge": hex(&[0xee; 32]) }),
            CapabilityInvalid,
        ),
        with(
            "wrong_cube",
            json!({ "cube_id": CUBE_ID + 1 }),
            CapabilityInvalid,
        ),
        with(
            "responder_binding_not_pinned",
            json!({ "responder_binding_id": hex(&[0xee; 64]) }),
            CapabilityInvalid,
        ),
        on(
            "responder",
            "forged_signature",
            vec![splice(o.c_len, 1, &[0xff])],
            CapabilityInvalid,
        ),
        on(
            "initiator",
            "extended_expiry_unsigned",
            vec![splice(o.expires_at + 7, 1, &[0xff])],
            CapabilityInvalid,
        ),
        on(
            "initiator",
            "bad_magic",
            vec![splice(0, 4, b"CPQX")],
            Malformed,
        ),
        on(
            "initiator",
            "truncated_to_signature_length",
            vec![splice(0, o.c_len, &[])],
            Malformed,
        ),
        on(
            "responder",
            "write_enabled_two",
            vec![splice(o.write_enabled, 1, &[2])],
            Malformed,
        ),
        on(
            "responder",
            "write_disabled_with_write_list",
            vec![splice(o.write_enabled, 1, &[0])],
            Malformed,
        ),
        on(
            "responder",
            "read_count_over_16",
            vec![splice(o.read_list, 2, &[0, 17])],
            Malformed,
        ),
        on(
            "responder",
            "read_list_unassigned_suite",
            vec![splice(o.read_list + 2, 4, &[0, 2, 0, 9])],
            Malformed,
        ),
        on(
            "responder",
            "read_list_binding_suite",
            vec![splice(
                o.read_list + 2,
                4,
                &env::SCHEME_BINDING.to_be_bytes(),
            )],
            Malformed,
        ),
        on(
            "responder",
            "read_list_duplicate",
            vec![
                splice(o.read_list, 2, &[0, 2]),
                splice(o.read_list + 2, 0, &neg_scheme(signing)),
            ],
            Malformed,
        ),
        on(
            "responder",
            "required_scheme_disagrees",
            vec![splice(o.required_signing, 8, &[0; 8])],
            CapabilityMismatch,
        ),
        on(
            "responder",
            "peer_binding_disagrees",
            vec![splice(8 + env::NETWORK_LEN + 8 + 64, 1, &[0xff])],
            CapabilityMismatch,
        ),
        on(
            "responder",
            "no_read_support",
            vec![splice(o.read_list, 6, &[0, 0])],
            CapabilityMismatch,
        ),
    ];
    if signing {
        out.push(on(
            "responder",
            "psk_epoch_disagrees",
            vec![splice(o.c_len - 1, 1, &[2])],
            CapabilityMismatch,
        ));
    } else {
        out.push(on(
            "responder",
            "recipient_write_gate_off",
            vec![
                splice(o.write_enabled, 1, &[0]),
                splice(o.read_list + 6, 6, &[0, 0]),
            ],
            CapabilityMismatch,
        ));
    }
    out
}

fn neg_scheme(signing: bool) -> [u8; 4] {
    if signing {
        env::SCHEME_SIGNING.to_be_bytes()
    } else {
        env::SCHEME_CUSTODY.to_be_bytes()
    }
}

fn bundle_negatives(party: &Party) -> Vec<Value> {
    use env::Reject::*;
    let target = format!("binding.{}", party.name);
    let b_len = party.b.len();
    let sig_at = 4 + b_len;
    let ec_lp_at = sig_at + slh::SIGNATURE_LEN;
    let n = |name: &str, splices: Vec<Value>, expected| {
        negative(
            &format!("binding_{}_{name}", party.name),
            &target,
            splices,
            json!({}),
            expected,
        )
    };
    let mut out = vec![
        n("bad_magic", vec![splice(4, 4, b"CPQ2")], Malformed),
        n(
            "envelope_scheme_in_binding",
            vec![splice(8, 4, &env::SCHEME_SIGNING.to_be_bytes())],
            SchemeInvalid,
        ),
        n(
            "role_unassigned",
            vec![splice(
                4 + 8 + env::NETWORK_LEN + 8 + 4 + party.subject_id.len(),
                1,
                &[5],
            )],
            Malformed,
        ),
        n(
            "key_epoch_zero",
            vec![splice(
                4 + 8 + env::NETWORK_LEN + 8 + 4 + party.subject_id.len() + 1,
                4,
                &[0; 4],
            )],
            Malformed,
        ),
        n(
            "slh_public_key_substituted",
            vec![splice(
                4 + 8 + env::NETWORK_LEN + 8 + 4 + party.subject_id.len() + 7,
                1,
                &[0xff],
            )],
            AuthFailed,
        ),
        n(
            "slh_signature_flipped",
            vec![splice(sig_at, 1, &[0xff])],
            AuthFailed,
        ),
        n(
            "trailing_byte_in_b",
            vec![
                splice(0, 4, &(b_len as u32 + 1).to_be_bytes()),
                splice(sig_at, 0, &[0]),
            ],
            Malformed,
        ),
        n("truncated", vec![splice(ec_lp_at, 8, &[])], Malformed),
    ];
    if party.binding.kem_profile == 0 {
        out.extend([
            n(
                "trailing_byte",
                vec![splice(ec_lp_at + 8, 0, &[0])],
                Malformed,
            ),
            n(
                "rail_only_with_ec_signature",
                vec![splice(
                    ec_lp_at,
                    4,
                    &[&[0, 0, 0, 64][..], &[1; 64]].concat(),
                )],
                Malformed,
            ),
            n(
                "rail_only_with_kem_key",
                vec![splice(ec_lp_at + 4, 4, &[0, 0, 0, 1, 0])],
                Malformed,
            ),
            n(
                "rail_only_claims_kem_profile",
                vec![splice(sig_at - 64 - 4 - 1, 1, &[1])],
                Malformed,
            ),
            n(
                "kem_profile_unassigned",
                vec![splice(sig_at - 64 - 4 - 1, 1, &[2])],
                Malformed,
            ),
        ]);
    } else {
        out.extend([
            n(
                "ec_signature_flipped",
                vec![splice(ec_lp_at + 4, 1, &[party.ec_sig[0] ^ 1])],
                AuthFailed,
            ),
            n(
                "ec_signature_missing",
                vec![splice(ec_lp_at, 68, &[0; 4])],
                Malformed,
            ),
            n(
                "kem_public_key_substituted",
                vec![splice(
                    ec_lp_at + 4 + 64 + 4,
                    1,
                    &[party.kem_public_key()[0] ^ 1],
                )],
                AuthFailed,
            ),
            n(
                "kem_public_key_short",
                vec![splice(ec_lp_at + 4 + 64, 5, &[0x00, 0x14, 0xb7, 0xff])],
                Malformed,
            ),
            n(
                "custody_role_without_kem",
                vec![splice(sig_at - 64 - 4 - 1, 1, &[0])],
                Malformed,
            ),
        ]);
    }
    out
}

fn rest_cases() -> Value {
    use env::Reject::*;
    let case = |name: &str, body: &str, expected: &str| json!({ "name": name, "json": body, "expected": expected });
    // A short inner prefix is enough for the shape rules: magic || scheme_id.
    json!([
        case(
            "canonical_signing",
            r#"{"scheme_id":"00020002","envelope_v2":"4350513200020002"}"#,
            "OK"
        ),
        case(
            "member_order_and_whitespace_irrelevant",
            "{ \"envelope_v2\" : \"4350513200020003\",\n \"scheme_id\" : \"00020003\" }",
            "OK"
        ),
        case(
            "uppercase_hex",
            r#"{"scheme_id":"00020002","envelope_v2":"4350513200020002AA"}"#,
            Malformed.code()
        ),
        case(
            "odd_length_hex",
            r#"{"scheme_id":"00020002","envelope_v2":"43505132000200020"}"#,
            Malformed.code()
        ),
        case(
            "literal_ellipsis",
            r#"{"scheme_id":"00020003","envelope_v2":"…"}"#,
            Malformed.code()
        ),
        case(
            "scheme_id_short",
            r#"{"scheme_id":"020002","envelope_v2":"4350513200020002"}"#,
            Malformed.code()
        ),
        case(
            "scheme_id_as_number",
            r#"{"scheme_id":20002,"envelope_v2":"4350513200020002"}"#,
            Malformed.code()
        ),
        case(
            "duplicate_scheme_id",
            r#"{"scheme_id":"00020002","scheme_id":"00020002","envelope_v2":"4350513200020002"}"#,
            Malformed.code()
        ),
        case(
            "duplicate_envelope",
            r#"{"scheme_id":"00020002","envelope_v2":"4350513200020002","envelope_v2":"4350513200020002"}"#,
            Malformed.code()
        ),
        case(
            "missing_envelope",
            r#"{"scheme_id":"00020002"}"#,
            Malformed.code()
        ),
        case(
            "empty_envelope",
            r#"{"scheme_id":"00020002","envelope_v2":""}"#,
            Malformed.code()
        ),
        case(
            "legacy_fields_alongside_v2",
            r#"{"scheme_id":"00020002","envelope_v2":"4350513200020002","ciphertext":"00"}"#,
            SchemeInvalid.code()
        ),
        case(
            "plaintext_alongside_v2",
            r#"{"scheme_id":"00020002","envelope_v2":"4350513200020002","psbt":"cHNidP8="}"#,
            SchemeInvalid.code()
        ),
        case(
            "outer_inner_disagree",
            r#"{"scheme_id":"00020003","envelope_v2":"4350513200020002"}"#,
            SchemeInvalid.code()
        ),
        case(
            "invalid_zero_scheme",
            r#"{"scheme_id":"00000000","envelope_v2":"4350513200000000"}"#,
            SchemeInvalid.code()
        ),
        case(
            "binding_scheme_as_envelope",
            r#"{"scheme_id":"00020001","envelope_v2":"4350513200020001"}"#,
            SchemeInvalid.code()
        ),
        case(
            "unassigned_suite",
            r#"{"scheme_id":"00020004","envelope_v2":"4350513200020004"}"#,
            SchemeInvalid.code()
        ),
    ])
}

/// The section 5.3 framing-only example. Its fingerprints are not bindings.
pub fn framing_example_header() -> Header {
    Header {
        scheme_id: env::SCHEME_SIGNING,
        network: synthetic_network(),
        cube_id: CUBE_ID,
        purpose: 0x10,
        sender_subject_id: b"desktop-qa".to_vec(),
        recipient_subject_id: b"signer-qa".to_vec(),
        sender_binding_id: [0x22; 64],
        recipient_binding_id: [0x33; 64],
        recipient_key_epoch: 1,
        object_id: [0x11; 16],
        revision: 1,
        previous_envelope_hash: [0; 64],
        request_id: REQUEST_ID.to_vec(),
        message_sequence: 1,
        t: [0x44; 64],
    }
}

/// A sealed custody envelope with everything the vector file records.
struct CustodyEnvelope {
    json: Value,
    header: Header,
    blob: Vec<u8>,
}

/// Seals a custody envelope with a real `mceliece8192128` encapsulation to
/// the recipient's seeded key, using the fixed encapsulation seed.
#[allow(clippy::too_many_arguments)]
fn seal_custody(
    sender: &Party,
    recipient: &Party,
    negotiation: &str,
    header: Header,
    encaps_seed: &[u8; 32],
    ephemeral_scalar: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> CustodyEnvelope {
    let hybrid = recipient
        .hybrid
        .as_ref()
        .expect("a custody recipient is hybrid-capable");
    let encapsulation = encapsulate(&hybrid.kem.public_key, encaps_seed);
    let kem_ct: [u8; env::KEM_CIPHERTEXT_LEN] = encapsulation.ciphertext[..]
        .try_into()
        .expect("mceliece8192128 ciphertext length");
    let sealed = env::custody_seal(
        &header,
        &kem_ct,
        &encapsulation.shared_secret,
        ephemeral_scalar,
        &hybrid.secp_public_key,
        nonce,
        plaintext,
        &sender.keys,
    );
    let mut json = envelope_json(
        sender,
        recipient,
        negotiation,
        &header,
        nonce,
        plaintext,
        &sealed.sealed,
    );
    merge(
        &mut json,
        &json!({
            "kem": {
                "encaps_seed": hex(encaps_seed),
                "error_vector": hex(&encapsulation.error),
                "ciphertext": hex(&kem_ct),
                "shared_secret": hex(&encapsulation.shared_secret),
            },
            "ephemeral_scalar": hex(ephemeral_scalar),
            "ephemeral_public_key": hex(&sealed.ephemeral_public_key),
            "ss_ec": hex(&sealed.ss_ec),
            "salt": hex(&sealed.salt),
            "prk": hex(&sealed.prk),
        }),
    );
    CustodyEnvelope {
        json,
        header,
        blob: sealed.sealed.blob(),
    }
}

/// Negative cases every custody envelope shares beyond `envelope_negatives`.
fn custody_negatives(
    target: &str,
    envelope: &CustodyEnvelope,
    wrong_delta: &[u8; 32],
) -> Vec<Value> {
    use env::Reject::*;
    let o = header_offsets(&envelope.header);
    let kem_ct_at = o.e_len + 2;
    let n = |name: &str, splices: Vec<Value>, context: Value, expected| {
        negative(
            &format!("{target}_{name}"),
            target,
            splices,
            context,
            expected,
        )
    };
    vec![
        n(
            "m_version_unknown",
            vec![splice(o.e_len + 1, 1, &[2])],
            json!({}),
            Malformed,
        ),
        n(
            "wrong_kem_secret_key",
            vec![],
            json!({ "kem_delta": hex(wrong_delta) }),
            AuthFailed,
        ),
        n(
            "kem_only_no_ec",
            vec![],
            json!({ "secp_secret_key": hex(&[0x01; 32]) }),
            AuthFailed,
        ),
        n(
            "kem_ciphertext_flipped",
            vec![splice(kem_ct_at, 1, &[envelope.blob[kem_ct_at] ^ 1])],
            json!({}),
            AuthFailed,
        ),
        n(
            "ephemeral_key_flipped",
            vec![splice(
                kem_ct_at + env::KEM_CIPHERTEXT_LEN + 1,
                1,
                &[envelope.blob[kem_ct_at + env::KEM_CIPHERTEXT_LEN + 1] ^ 1],
            )],
            json!({}),
            AuthFailed,
        ),
    ]
}

fn flag_cases() -> Value {
    use env::Reject::*;
    let flags = |desktop: bool, account: Option<bool>, api: bool, mobile: bool, rollout: bool| {
        json!({
            "desktop_build": desktop,
            "account_feature": account,
            "api_deployment": api,
            "mobile_build": mobile,
            "rollout_approved": rollout,
        })
    };
    let off = flags(false, None, false, false, false);
    let on = flags(true, Some(true), true, true, true);
    let case = |name: &str, flags: &Value, v2_floor: bool, operation: &str, expected: &str| {
        json!({
            "name": name,
            "flags": flags,
            "v2_floor": v2_floor,
            "operation": operation,
            "expected": expected,
        })
    };
    let disabled = Disabled.code();
    json!([
        case(
            "defaults_legacy_write_unchanged",
            &off,
            false,
            "legacy_write",
            "OK"
        ),
        case("defaults_no_enrollment", &off, false, "enroll", disabled),
        case(
            "defaults_no_capability_advertisement",
            &off,
            false,
            "advertise_capability",
            disabled
        ),
        case(
            "all_flags_on_and_rollout_approved",
            &on,
            false,
            "create_session",
            "OK"
        ),
        case(
            "all_flags_on_without_rollout_approval",
            &flags(true, Some(true), true, true, false),
            false,
            "create_session",
            disabled
        ),
        case(
            "account_feature_absent",
            &flags(true, None, true, true, true),
            false,
            "custody_upload",
            disabled
        ),
        case(
            "account_feature_false",
            &flags(true, Some(false), true, true, true),
            false,
            "enroll",
            disabled
        ),
        case(
            "mobile_build_off",
            &flags(true, Some(true), true, false, true),
            false,
            "submit_signature",
            disabled
        ),
        case(
            "api_off_after_psbt_creation_refuses_signature",
            &flags(true, Some(true), false, true, true),
            true,
            "submit_signature",
            disabled
        ),
        case(
            "api_off_after_psbt_creation_keeps_session_read",
            &flags(true, Some(true), false, true, true),
            true,
            "read",
            "OK"
        ),
        case(
            "api_off_after_psbt_creation_allows_cancel",
            &flags(true, Some(true), false, true, true),
            true,
            "cancel_session",
            "OK"
        ),
        case(
            "api_off_retry_as_clear_or_ecies_refused",
            &flags(true, Some(true), false, true, true),
            true,
            "legacy_write",
            DowngradeRefused.code()
        ),
        case(
            "rolled_back_build_keeps_custody_read",
            &off,
            true,
            "read",
            "OK"
        ),
        case(
            "rolled_back_build_keeps_historical_read",
            &off,
            true,
            "historical_read",
            "OK"
        ),
        case(
            "rolled_back_build_blocks_reseal",
            &off,
            true,
            "reseal",
            disabled
        ),
        case(
            "rolled_back_build_blocks_key_return",
            &off,
            true,
            "key_return",
            disabled
        ),
        case(
            "rolled_back_build_never_lowers_floor",
            &off,
            true,
            "legacy_write",
            DowngradeRefused.code()
        ),
        case(
            "flags_back_on_floor_still_holds",
            &on,
            true,
            "legacy_write",
            DowngradeRefused.code()
        ),
    ])
}

/// Builds the whole document. Twenty-three SLH-DSA signatures and four
/// `mceliece8192128` key generations make this slow in an unoptimized build.
pub fn build() -> Value {
    use env::Reject::*;
    let network = synthetic_network();
    let custody_seed: [u8; 64] = (0u8..64).collect::<Vec<_>>().try_into().expect("64 bytes");
    let recipient_subject: &[u8] = b"cube-xpub-qa";

    let desktop = Party::new(
        "desktop",
        b"desktop-qa",
        4,
        1,
        2,
        [[0x01; 32], [0x02; 32], [0x03; 32]],
        None,
    );
    let signer = Party::new(
        "signer",
        b"signer-qa",
        4,
        1,
        2,
        [[0x11; 32], [0x12; 32], [0x13; 32]],
        None,
    );
    let recipient = Party::seed_derived("xpub_recipient", recipient_subject, 3, 1, &custody_seed);
    let recipient_epoch2 = Party::seed_derived(
        "xpub_recipient_epoch2",
        recipient_subject,
        3,
        2,
        &custody_seed,
    );
    let owner = Party::seed_derived("owner", b"owner-qa", 1, 1, &custody_seed);
    // A hybrid-capable return device: profile 0002, independent "random" keys.
    let return_delta = [0x31u8; 32];
    let return_secp_secret_key = [0x32u8; 32];
    let return_device = Party::new(
        "return_device",
        b"return-device-qa",
        4,
        1,
        2,
        [[0x21; 32], [0x22; 32], [0x23; 32]],
        Some(Hybrid {
            secp_secret_key: return_secp_secret_key,
            secp_public_key: env::secp_public_key(&return_secp_secret_key),
            delta: return_delta,
            kem: kem_keypair(&return_delta),
        }),
    );
    let owner_delta = owner.hybrid.as_ref().expect("owner is hybrid").delta;

    let psk_id = [0x77u8; 32];
    let bootstrap_secret = [0x88u8; 32];
    let rail = negotiate(
        &desktop,
        &signer,
        [[0x55; 32], [0x66; 32]],
        [1, 1],
        &[env::SCHEME_SIGNING],
        [env::SCHEME_SIGNING, 0],
        psk_id,
        1,
    );
    let custody_only = |writer: &Party, reader: &Party, challenge: u8, sequences: [u64; 2]| {
        negotiate(
            writer,
            reader,
            [[challenge; 32], [challenge + 1; 32]],
            sequences,
            &[env::SCHEME_CUSTODY],
            [0, env::SCHEME_CUSTODY],
            [0; 32],
            0,
        )
    };
    let custody_negotiation = custody_only(&signer, &recipient, 0xa5, [2, 1]);
    let custody_epoch2_negotiation = custody_only(&signer, &recipient_epoch2, 0xa7, [3, 1]);
    let recovery_negotiation = custody_only(&owner, &return_device, 0xa9, [1, 1]);
    let pair = env::derive_pair(
        &network,
        CUBE_ID,
        &desktop.binding_id,
        &signer.binding_id,
        &psk_id,
        1,
        &bootstrap_secret,
    );

    // Purpose 10 carries a raw PSBT. This is the magic plus filler: enough to
    // exercise the envelope, deliberately not a parseable transaction.
    let rail_plaintext = [&[0x70, 0x73, 0x62, 0x74, 0xff][..], b"synthetic-not-a-psbt"].concat();
    let rail_nonce = [0x99u8; 12];
    let rail_header = header(
        env::SCHEME_SIGNING,
        0x10,
        &desktop,
        &signer,
        [0x11; 16],
        REQUEST_ID,
        1,
        rail.t,
    );
    let rail_sealed = env::rail_seal(
        &rail_header,
        &psk_id,
        1,
        &pair.psk,
        &rail_nonce,
        &rail_plaintext,
        &desktop.keys,
    );
    let rail_blob = rail_sealed.blob();

    // The durable xpub object: revision 1 to the epoch 1 key, then, after the
    // recipient rotates, revision 2 re-sealed to the epoch 2 key.
    let custody_plaintext = b"synthetic-xpub-placeholder-not-a-key";
    let xpub_object_id = [0x12u8; 16];
    let custody = seal_custody(
        &signer,
        &recipient,
        "custody",
        header(
            env::SCHEME_CUSTODY,
            0x01,
            &signer,
            &recipient,
            xpub_object_id,
            b"",
            0,
            custody_negotiation.t,
        ),
        &[0xe1; 32],
        &[0x0e; 32],
        &[0x9a; 12],
        custody_plaintext,
    );
    let custody_rev2 = seal_custody(
        &signer,
        &recipient_epoch2,
        "custody_epoch2",
        Header {
            revision: 2,
            previous_envelope_hash: env::h(&[&custody.blob]),
            ..header(
                env::SCHEME_CUSTODY,
                0x01,
                &signer,
                &recipient_epoch2,
                xpub_object_id,
                b"",
                0,
                custody_epoch2_negotiation.t,
            )
        },
        &[0xe2; 32],
        &[0x0f; 32],
        &[0x9b; 12],
        custody_plaintext,
    );

    // Recovery: a synthetic artifact, the signed request for its key, and the
    // purpose 04 return of that key to the hybrid return device.
    let artifact_key = [0x4bu8; 32];
    let artifact_nonce = [0x9cu8; 12];
    let artifact_payload = b"synthetic-seed-artifact-not-a-seed";
    let artifact_blob = [
        &artifact_nonce[..],
        &env::aes_seal(&artifact_key, &artifact_nonce, artifact_payload, &[]),
    ]
    .concat();
    let recovery_request = RecoveryRequest {
        network: network.clone(),
        cube_id: CUBE_ID,
        request_id: RECOVERY_REQUEST_ID.to_vec(),
        artifact_blob_hash: env::h(&[&artifact_blob]),
        requester_binding_id: desktop.binding_id,
        return_binding_id: return_device.binding_id,
        expires_at: NOW + 300,
        challenge: [0xc1; 32],
    };
    let r = recovery_request.encode();
    let r_sig = lifecycle::sign_record(&desktop.keys, &r);
    let recovery_return = seal_custody(
        &owner,
        &return_device,
        "recovery",
        header(
            env::SCHEME_CUSTODY,
            0x04,
            &owner,
            &return_device,
            [0x14; 16],
            RECOVERY_REQUEST_ID,
            1,
            recovery_negotiation.t,
        ),
        &[0xe3; 32],
        &[0x10; 32],
        &[0x9d; 12],
        &artifact_key,
    );

    // The owner's manifest chain over both revisions of the xpub object.
    let signed_manifest = |blob: &[u8], previous: Option<&[u8]>| {
        let record = Manifest::for_blob(blob, owner.binding_id, previous).encode();
        let signature = lifecycle::sign_record(&owner.keys, &record);
        (record, signature)
    };
    let (manifest1, manifest1_sig) = signed_manifest(&custody.blob, None);
    let manifest1_complete = [&manifest1[..], &manifest1_sig].concat();
    let (manifest2, manifest2_sig) = signed_manifest(&custody_rev2.blob, Some(&manifest1_complete));
    let manifest_json = |blob: &str, previous: Option<&str>, record: &[u8], sig: &[u8]| {
        json!({
            "blob": blob,
            "previous": previous,
            "record": hex(record),
            "slh_sig": hex(sig),
            "manifest_sha512": hex(&env::h(&[record, sig])),
        })
    };

    // Rotation of the xpub recipient from epoch 1 to epoch 2.
    let rotation_message = lifecycle::rotation_message(
        &network,
        CUBE_ID,
        &recipient.binding_id,
        &recipient_epoch2.binding_id,
        1,
    );
    let rotation_old_sig = lifecycle::sign_record(&recipient.keys, &rotation_message);
    let rotation_new_sig = lifecycle::sign_record(&recipient_epoch2.keys, &rotation_message);

    let mut negatives = envelope_negatives(
        "rail_request",
        &rail_header,
        env::RAIL_M_LEN,
        rail_blob.len(),
        env::SCHEME_CUSTODY,
    );
    let rail_offsets = header_offsets(&rail_header);
    negatives.extend([
        negative(
            "rail_request_request_id_empty",
            "rail_request",
            vec![splice(
                rail_offsets.request_lp,
                4 + REQUEST_ID.len(),
                &[0; 4],
            )],
            json!({}),
            Malformed,
        ),
        negative(
            "rail_request_sequence_zero",
            "rail_request",
            vec![splice(rail_offsets.sequence, 8, &[0; 8])],
            json!({}),
            Malformed,
        ),
        negative(
            "rail_request_revision_two",
            "rail_request",
            vec![splice(rail_offsets.revision + 7, 1, &[2])],
            json!({}),
            Malformed,
        ),
        negative(
            "rail_request_other_session",
            "rail_request",
            vec![],
            json!({ "request_id": "req-qa-0002" }),
            AuthFailed,
        ),
        negative(
            "rail_request_psk_id_other",
            "rail_request",
            vec![splice(rail_offsets.e_len, 1, &[0x78])],
            json!({}),
            AuthFailed,
        ),
        negative(
            "rail_request_wrong_psk",
            "rail_request",
            vec![],
            json!({ "psk": hex(&[0x42; 32]) }),
            AuthFailed,
        ),
        negative(
            "rail_request_psk_epoch_rotated",
            "rail_request",
            vec![],
            json!({ "psk_epoch": 2 }),
            AuthFailed,
        ),
        negative(
            "rail_request_sender_key_not_pinned",
            "rail_request",
            vec![],
            json!({ "sender_slh_public_key": hex(&signer.keys.public()) }),
            AuthFailed,
        ),
        negative(
            "rail_request_replayed_sequence",
            "rail_request",
            vec![],
            json!({ "last_sequence": 1 }),
            Replay,
        ),
        negative(
            "rail_request_recipient_not_device_role",
            "rail_request",
            vec![],
            json!({ "recipient_role": 3 }),
            PurposeInvalid,
        ),
    ]);

    negatives.extend(envelope_negatives(
        "custody_xpub",
        &custody.header,
        env::CUSTODY_M_LEN,
        custody.blob.len(),
        env::SCHEME_SIGNING,
    ));
    let custody_offsets = header_offsets(&custody.header);
    negatives.extend([
        negative(
            "custody_xpub_request_id_present",
            "custody_xpub",
            vec![splice(custody_offsets.request_lp, 4, &[0, 0, 0, 1, b'r'])],
            json!({}),
            Malformed,
        ),
        negative(
            "custody_xpub_sequence_nonzero",
            "custody_xpub",
            vec![splice(custody_offsets.sequence + 7, 1, &[1])],
            json!({}),
            Malformed,
        ),
        negative(
            "custody_xpub_recipient_role_owner",
            "custody_xpub",
            vec![],
            json!({ "recipient_role": 1 }),
            PurposeInvalid,
        ),
        negative(
            "custody_xpub_sender_role_heir",
            "custody_xpub",
            vec![],
            json!({ "sender_role": 2 }),
            PurposeInvalid,
        ),
        // Rollback and chain state of the durable object (sections 5.1, 8).
        negative(
            "custody_xpub_rollback_after_rev2_accepted",
            "custody_xpub",
            vec![],
            json!({ "accepted": { "revision": 2, "blob": "custody_xpub_rev2" } }),
            Rollback,
        ),
        negative(
            "custody_xpub_fork_at_accepted_revision",
            "custody_xpub",
            vec![],
            json!({ "accepted": { "revision": 1, "blob": "recovery_return" } }),
            ChainInvalid,
        ),
        negative(
            "custody_xpub_rev2_previous_hash_not_accepted_blob",
            "custody_xpub_rev2",
            vec![],
            json!({ "accepted": { "revision": 1, "blob": "recovery_return" } }),
            ChainInvalid,
        ),
        negative(
            "custody_xpub_rev2_opened_as_epoch1_recipient",
            "custody_xpub_rev2",
            vec![],
            json!({ "recipient": "xpub_recipient" }),
            AuthFailed,
        ),
        negative(
            "custody_xpub_opened_as_epoch2_recipient",
            "custody_xpub",
            vec![],
            json!({ "recipient": "xpub_recipient_epoch2" }),
            AuthFailed,
        ),
        negative(
            "custody_xpub_rev2_previous_hash_flipped",
            "custody_xpub_rev2",
            vec![splice(
                custody_offsets.revision + 8,
                1,
                &[custody_rev2.header.previous_envelope_hash[0] ^ 1],
            )],
            json!({ "accepted": { "revision": 1, "blob": "custody_xpub" } }),
            AuthFailed,
        ),
    ]);
    negatives.extend(custody_negatives("custody_xpub", &custody, &owner_delta));

    negatives.extend(envelope_negatives(
        "recovery_return",
        &recovery_return.header,
        env::CUSTODY_M_LEN,
        recovery_return.blob.len(),
        env::SCHEME_SIGNING,
    ));
    let return_offsets = header_offsets(&recovery_return.header);
    negatives.extend([
        negative(
            "recovery_return_request_id_empty",
            "recovery_return",
            vec![splice(
                return_offsets.request_lp,
                4 + RECOVERY_REQUEST_ID.len(),
                &[0; 4],
            )],
            json!({}),
            Malformed,
        ),
        negative(
            "recovery_return_sequence_zero",
            "recovery_return",
            vec![splice(return_offsets.sequence, 8, &[0; 8])],
            json!({}),
            Malformed,
        ),
        negative(
            "recovery_return_for_other_request",
            "recovery_return",
            vec![],
            json!({ "request_id": "recover-qa-0002" }),
            AuthFailed,
        ),
        negative(
            "recovery_return_replayed_sequence",
            "recovery_return",
            vec![],
            json!({ "last_sequence": 1 }),
            Replay,
        ),
        negative(
            "recovery_return_writer_is_device_role",
            "recovery_return",
            vec![],
            json!({ "sender_role": 4 }),
            PurposeInvalid,
        ),
        negative(
            "recovery_return_to_custody_role",
            "recovery_return",
            vec![],
            json!({ "recipient_role": 3 }),
            PurposeInvalid,
        ),
    ]);
    negatives.extend(custody_negatives(
        "recovery_return",
        &recovery_return,
        &owner_delta,
    ));

    // Recovery-request record (section 6.2).
    let r_request_lp = env::label("coincube-pq-recover-request-v2").len() + env::NETWORK_LEN + 8;
    let r_expires_at = r_request_lp + 4 + RECOVERY_REQUEST_ID.len() + 3 * 64;
    let on_request = |name: &str, splices: Vec<Value>, context: Value, expected| {
        negative(
            &format!("recovery_request_{name}"),
            "recovery.request",
            splices,
            context,
            expected,
        )
    };
    negatives.extend([
        on_request("bad_label", vec![splice(0, 1, b"x")], json!({}), Malformed),
        on_request(
            "truncated_to_signature_length",
            vec![splice(0, r.len(), &[])],
            json!({}),
            Malformed,
        ),
        on_request(
            "request_id_empty",
            vec![splice(r_request_lp, 4 + RECOVERY_REQUEST_ID.len(), &[0; 4])],
            json!({}),
            Malformed,
        ),
        on_request(
            "forged_signature",
            vec![splice(r.len(), 1, &[r_sig[0] ^ 1])],
            json!({}),
            AuthFailed,
        ),
        on_request(
            "extended_expiry_unsigned",
            vec![splice(r_expires_at + 7, 1, &[0xff])],
            json!({}),
            AuthFailed,
        ),
        on_request(
            "for_a_different_artifact",
            vec![],
            json!({ "artifact_blob_hash": hex(&[0xee; 64]) }),
            AuthFailed,
        ),
        on_request(
            "requester_not_pinned",
            vec![],
            json!({ "requester": "signer" }),
            AuthFailed,
        ),
        on_request(
            "return_binding_not_hybrid",
            vec![],
            json!({ "return": "signer" }),
            PurposeInvalid,
        ),
        on_request(
            "return_binding_not_a_device",
            vec![],
            json!({ "return": "owner" }),
            PurposeInvalid,
        ),
        on_request(
            "expired",
            vec![],
            json!({ "now": NOW + 301 }),
            RequestInvalid,
        ),
        on_request(
            "expiry_beyond_window",
            vec![],
            json!({ "now": NOW - 1 }),
            RequestInvalid,
        ),
        on_request(
            "request_id_reused_for_another_record",
            vec![],
            json!({ "persisted": hex(&[0xee; 64]) }),
            RequestInvalid,
        ),
        on_request(
            "already_consumed",
            vec![],
            json!({ "consumed": true }),
            RequestInvalid,
        ),
    ]);

    // Manifest chain (section 8).
    let m_revision = env::label("coincube-pq-manifest-v2").len() + env::NETWORK_LEN + 8 + 16;
    let m_blob_hash = m_revision + 8 + 64;
    let on_manifest = |which: &str, name: &str, splices: Vec<Value>, context: Value, expected| {
        negative(
            &format!("manifest_{which}_{name}"),
            &format!("manifest.{which}"),
            splices,
            context,
            expected,
        )
    };
    negatives.extend([
        on_manifest(
            "custody_xpub",
            "bad_label",
            vec![splice(0, 1, b"x")],
            json!({}),
            Malformed,
        ),
        on_manifest(
            "custody_xpub",
            "revision_zero",
            vec![splice(m_revision, 8, &[0; 8])],
            json!({}),
            Malformed,
        ),
        on_manifest(
            "custody_xpub",
            "first_revision_with_previous_hash",
            vec![splice(m_revision + 8, 1, &[1])],
            json!({}),
            Malformed,
        ),
        on_manifest(
            "custody_xpub",
            "signature_missing",
            vec![splice(manifest1.len(), slh::SIGNATURE_LEN, &[])],
            json!({}),
            Malformed,
        ),
        on_manifest(
            "custody_xpub",
            "signed_by_enrolling_phone",
            vec![],
            json!({ "owner": "signer" }),
            PurposeInvalid,
        ),
        on_manifest(
            "custody_xpub",
            "owner_not_pinned",
            vec![],
            json!({ "owner_binding_id": hex(&[0xee; 64]) }),
            AuthFailed,
        ),
        on_manifest(
            "custody_xpub",
            "describes_another_blob",
            vec![],
            json!({ "blob": "recovery_return" }),
            AuthFailed,
        ),
        on_manifest(
            "custody_xpub",
            "blob_hash_flipped",
            vec![splice(m_blob_hash, 1, &[manifest1[m_blob_hash] ^ 1])],
            json!({}),
            AuthFailed,
        ),
        on_manifest(
            "custody_xpub",
            "signature_flipped",
            vec![splice(manifest1.len(), 1, &[manifest1_sig[0] ^ 1])],
            json!({}),
            AuthFailed,
        ),
        on_manifest(
            "custody_xpub",
            "first_revision_given_a_previous_manifest",
            vec![],
            json!({ "previous": "custody_xpub_rev2" }),
            ChainInvalid,
        ),
        on_manifest(
            "custody_xpub",
            "server_replays_old_chain_against_checkpoint",
            vec![],
            json!({ "checkpoint_revision": 2 }),
            Rollback,
        ),
        on_manifest(
            "custody_xpub_rev2",
            "previous_manifest_missing",
            vec![],
            json!({ "previous": null }),
            ChainInvalid,
        ),
        on_manifest(
            "custody_xpub_rev2",
            "previous_manifest_substituted",
            vec![],
            json!({ "previous": "custody_xpub_rev2" }),
            ChainInvalid,
        ),
        on_manifest(
            "custody_xpub_rev2",
            "paired_with_revision_1_blob",
            vec![],
            json!({ "blob": "custody_xpub" }),
            AuthFailed,
        ),
    ]);

    // Rotation transition (section 8).
    let rot_cube = env::label("coincube-pq-rotate-v2").len() + env::NETWORK_LEN;
    let rot_old_id = rot_cube + 8;
    let rot_sequence = rot_old_id + 2 * 64;
    let rot_len = rotation_message.len();
    let on_rotation = |name: &str, splices: Vec<Value>, context: Value, expected| {
        negative(
            &format!("rotation_{name}"),
            "rotation",
            splices,
            context,
            expected,
        )
    };
    negatives.extend([
        on_rotation("bad_label", vec![splice(0, 1, b"x")], json!({}), Malformed),
        on_rotation(
            "sequence_zero",
            vec![splice(rot_sequence, 8, &[0; 8])],
            json!({}),
            Malformed,
        ),
        on_rotation(
            "new_key_signature_missing",
            vec![splice(
                rot_len + slh::SIGNATURE_LEN,
                slh::SIGNATURE_LEN,
                &[],
            )],
            json!({}),
            Malformed,
        ),
        on_rotation(
            "new_binding_is_same_epoch",
            vec![],
            json!({ "new": "xpub_recipient" }),
            RotationInvalid,
        ),
        on_rotation(
            "new_binding_is_another_subject",
            vec![],
            json!({ "new": "owner" }),
            RotationInvalid,
        ),
        on_rotation(
            "epoch_moves_backwards",
            vec![],
            json!({ "old": "xpub_recipient_epoch2", "new": "xpub_recipient" }),
            RotationInvalid,
        ),
        on_rotation(
            "old_binding_id_substituted",
            vec![splice(rot_old_id, 1, &[recipient.binding_id[0] ^ 1])],
            json!({}),
            AuthFailed,
        ),
        on_rotation(
            "other_cube",
            vec![],
            json!({ "cube_id": CUBE_ID + 1 }),
            AuthFailed,
        ),
        on_rotation(
            "old_key_signature_flipped",
            vec![splice(rot_len, 1, &[rotation_old_sig[0] ^ 1])],
            json!({}),
            AuthFailed,
        ),
        on_rotation(
            "new_key_signature_flipped",
            vec![splice(
                rot_len + slh::SIGNATURE_LEN,
                1,
                &[rotation_new_sig[0] ^ 1],
            )],
            json!({}),
            AuthFailed,
        ),
        on_rotation(
            "old_key_signs_both_slots",
            vec![splice(
                rot_len + slh::SIGNATURE_LEN,
                slh::SIGNATURE_LEN,
                &rotation_old_sig,
            )],
            json!({}),
            AuthFailed,
        ),
        on_rotation(
            "sequence_replayed",
            vec![],
            json!({ "last_rotation_sequence": 1 }),
            Replay,
        ),
    ]);

    // Restore from the seed and the persisted derivation context (6.1).
    let on_restore = |name: &str, context: Value| {
        negative(
            &format!("restore_{name}"),
            "restore.xpub_recipient",
            vec![],
            context,
            KeyMismatch,
        )
    };
    negatives.extend([
        on_restore(
            "wrong_seed_or_passphrase",
            json!({ "seed": hex(&[0x5a; 64]) }),
        ),
        on_restore("wrong_key_epoch", json!({ "key_epoch": 2 })),
        on_restore("wrong_subject", json!({ "subject_id": "cube-xpub-other" })),
        on_restore("wrong_role", json!({ "role": 2 })),
        on_restore("wrong_cube", json!({ "cube_id": CUBE_ID + 1 })),
    ]);

    negatives.extend(negotiation_negatives("negotiation.rail", &rail, true));
    negatives.extend(negotiation_negatives(
        "negotiation.custody",
        &custody_negotiation,
        false,
    ));
    negatives.push(negative(
        "negotiation.custody_stored_receipt_is_not_live_at_restore_time",
        "negotiation.custody",
        vec![],
        json!({ "now": RESTORE_NOW }),
        CapabilityInvalid,
    ));
    negatives.extend(bundle_negatives(&desktop));
    negatives.extend(bundle_negatives(&recipient));

    let framing = framing_example_header().encode();
    let rail_ctx = env::OpenContext {
        outer_scheme_id: env::SCHEME_SIGNING,
        network: synthetic_network(),
        cube_id: CUBE_ID,
        purpose: rail_header.purpose,
        sender_subject_id: desktop.subject_id.to_vec(),
        sender_binding_id: desktop.binding_id,
        sender_role: desktop.binding.role,
        sender_slh_public_key: desktop.keys.public(),
        recipient_subject_id: signer.subject_id.to_vec(),
        recipient_binding_id: signer.binding_id,
        recipient_role: signer.binding.role,
        recipient_key_epoch: signer.binding.key_epoch,
        t: rail.t,
        request_id: REQUEST_ID.to_vec(),
        last_sequence: 0,
        accepted: None,
        historical: false,
        secrets: env::OpenSecrets::Rail {
            psk_id,
            psk_epoch: 1,
            psk: pair.psk,
        },
    };
    let rail_ctx_hash = lifecycle::rail_context_digest(&rail_ctx);
    let state_rail = |cached: bool| {
        json!({
            "last_sequence": 1,
            "cached_blob_sha512": cached.then(|| hex(&env::h(&[&rail_blob]))),
            "cached_context_sha512": cached.then(|| hex(&rail_ctx_hash)),
            "cached_result": cached.then(|| hex(&rail_plaintext)),
        })
    };
    let state_custody = |envelope: &CustodyEnvelope| {
        json!({
            "revision": envelope.header.revision,
            "blob_sha512": hex(&env::h(&[&envelope.blob])),
        })
    };
    json!({
        "description": "Synthetic known-answer vectors for the Desktop Option B post-quantum envelope v2 candidate (CDSK-78). Design verification only: no production key, wallet, network or user data. Not an approved format.",
        "spec": "docs/SPEC-pq-envelope-v2.md",
        "verify_with": "cargo test -p coincube-core --features pq-kat pq_kat",
        "conventions": {
            "encoding": "Byte strings are lowercase hex. Integers are JSON numbers. Subject and request IDs are ASCII text.",
            "slh_dsa": "Pure SLH-DSA-SHA2-256s (FIPS 205), empty context, deterministic (addrnd = PK.seed). Device keys come from slh_keygen_internal(sk_seed, sk_prf, pk_seed).",
            "mceliece": "Classic McEliece mceliece8192128, specification of 2022-10-23 (ciphertext = syndrome, 208 bytes). (public_key, secret_key) = SeededKeyGen(kem.delta) with the specification's own retry sequence: kem.keygen_attempts counts the seeds tried and kem.accepted_delta is the seed stored in the secret key. Keys are too large to store: the file gives their lengths and SHA-256, and public_key_hash is the binding's H(L(\"coincube-pq-kem-public-v2\") || public_key). A custody envelope's kem.error_vector is FixedWeight() reading random bytes from SHAKE256(kem.encaps_seed) (256 bytes per attempt, 16-bit little-endian values masked to 13 bits); ciphertext = Encode(error_vector, public_key) and shared_secret = SHAKE256(0x01 || error_vector || ciphertext, 32). An implementation that cannot seed its encapsulation can start from error_vector.",
            "bundle": "bundle = LP(b) || slh_sig || LP(ec_sig) || LP(kem_public_key); only its length and SHA-512 are stored.",
            "blob": "blob = unsigned_blob || slh_sig; only its length and SHA-512 are stored. Signed capability record CS = c || slh_sig.",
            "lifecycle_records": "recovery request = r || slh_sig, with slh_sig = SLH.Sign(requester, r). manifest = record || slh_sig, with slh_sig = SLH.Sign(owner, record). rotation = message || old_slh_sig || new_slh_sig, both over the message; the spec fixes the message, this concatenation is a fixture framing. Each record starts with its own label, so nothing is prepended before signing.",
            "negative": "Each negative case names a target, applies its splices in order (at offset, delete N bytes, then insert), overrides the named verifier context fields, and must be rejected. An envelope's context starts as the pinned state that opens it, including its own purpose as the one the caller expects; context.purpose makes the caller expect another one. Splices are never re-signed. Targets: an envelope blob by name; binding.<party> (the bundle); negotiation.<name> (the record chosen by context.record); recovery.request, manifest.<name> and rotation (the complete signed record); restore.<party> (regenerating that party's keys from context instead of its recorded derivation inputs).",
            "expected": "expected is the class reported by the reference reader, whose check order is: size and encoding, scheme agreement, role/purpose, pinned context (network, cube, the purpose the caller expects, subjects, bindings, recipient epoch, request ID, T), SLH signature, replay, revision chain, AES-GCM (envelopes); presence, encoding, agreement, mutual support, pins, freshness, signatures (negotiations); encoding, roles, pinned context, signature, then state (lifecycle records). Another implementation must reject every case; its class may differ where it orders checks differently. QH_* names are from spec section 7.2, the rest are harness labels. Externally, AUTH_FAILED cases must stay indistinguishable.",
            "state": "accepted = { revision, blob } is the highest revision of a durable object a reader has persisted, named by envelope. A higher revision must be accepted.revision + 1 and carry H(accepted blob) as previous_envelope_hash (else CHAIN_INVALID); the accepted blob itself may be read or committed again; a lower revision is ROLLBACK unless the read is explicitly historical.",
        },
        "known_gaps": [
            "Classic McEliece keygen/encaps/decaps are cross-checked against pinned PQClean/PQClean (0586a824fc0d49df0b6b6e9179d8d15d06d0974f, SUPERCOP-20221025) nistkat-sha256 count=0 digests in pq_kat_mceliece_matches_pqclean_nistkat_digests (mceliece348864f, mceliece6960119f, mceliece8192128). Production code must still use a vetted constant-time implementation rather than the variable-time test harness.",
            "SLH-DSA keys, deterministic signatures, framing, HKDF-SHA-512, secp256k1 ECDH, AES-256-GCM, McEliece FixedWeight/session-key derivation and cross-language SEAL/OPEN of all four positive envelopes are independently verified by contrib/pq_kat/verify_interop.py (Python 3 stdlib + OpenSSL 3.5+/4.1 SLH-DSA-SHA2-256s).",
            "API (Go) and Mobile (Dart/FFI) implementations still have to run these vectors before freezing wire bytes across all three repositories.",
            "The seed recovery artifact format is outside the spec; lifecycle.recovery.artifact is a declared synthetic stand-in. The rotation and recovery-request transport framing, the persisted state layout and the non-QH_* error names are harness choices, not proposals.",
            "Multi-recipient atomic upload, lost or compromised old keys (re-enrollment), PSK rotation and remote PSK bootstrap are unresolved in the spec and have no vectors.",
        ],
        "inputs": {
            "network": hex(&network),
            "cube_id": CUBE_ID,
        },
        "parties": {
            "desktop": desktop.json(),
            "signer": signer.json(),
            "xpub_recipient": recipient.json(),
            "xpub_recipient_epoch2": recipient_epoch2.json(),
            "owner": owner.json(),
            "return_device": return_device.json(),
        },
        "negotiation": {
            "rail": rail.json,
            "custody": custody_negotiation.json,
            "custody_epoch2": custody_epoch2_negotiation.json,
            "recovery": recovery_negotiation.json,
        },
        "psk": {
            "desktop": "desktop",
            "signer": "signer",
            "psk_id": hex(&psk_id),
            "psk_epoch": 1,
            "bootstrap_secret": hex(&bootstrap_secret),
            "p": hex(&pair.p),
            "pair_prk": hex(&pair.pair_prk),
            "psk": hex(&pair.psk),
            "confirm_desktop": hex(&pair.confirm_desktop),
            "confirm_signer": hex(&pair.confirm_signer),
        },
        "envelopes": ["rail_request", "custody_xpub", "custody_xpub_rev2", "recovery_return"],
        "rail_request": envelope_json(&desktop, &signer, "rail", &rail_header, &rail_nonce, &rail_plaintext, &rail_sealed),
        "custody_xpub": custody.json,
        "custody_xpub_rev2": custody_rev2.json,
        "recovery_return": recovery_return.json,
        "lifecycle": {
            "recovery": {
                "note": "Section 6.2. The desktop asks for the key of one exact artifact; the owner verifies the signed request and returns the 32-byte key in recovery_return (purpose 04) to the hybrid return device, which checks that the key opens the artifact and consumes the request.",
                "artifact": {
                    "note": "Synthetic stand-in, not a format: blob = nonce || AES-256-GCM(key, nonce, payload, empty AAD).",
                    "key": hex(&artifact_key),
                    "nonce": hex(&artifact_nonce),
                    "payload": hex(artifact_payload),
                    "blob": hex(&artifact_blob),
                    "blob_hash": hex(&recovery_request.artifact_blob_hash),
                },
                "request": {
                    "requester": "desktop",
                    "return": "return_device",
                    "writer": "owner",
                    "now": NOW,
                    "request_id": String::from_utf8_lossy(RECOVERY_REQUEST_ID),
                    "expires_at": recovery_request.expires_at,
                    "challenge": hex(&recovery_request.challenge),
                    "r": hex(&r),
                    "r_sha512": hex(&env::h(&[&r])),
                    "slh_sig": hex(&r_sig),
                },
                "return_envelope": "recovery_return",
            },
            "manifests": {
                "note": "Section 8. The owner signs one manifest per revision of the xpub object; each later manifest carries H(previous complete manifest).",
                "owner": "owner",
                "custody_xpub": manifest_json("custody_xpub", None, &manifest1, &manifest1_sig),
                "custody_xpub_rev2": manifest_json("custody_xpub_rev2", Some("custody_xpub"), &manifest2, &manifest2_sig),
            },
            "rotation": {
                "note": "Section 8. The xpub recipient moves from key epoch 1 to 2: both SLH keys sign the transition, the new bundle verifies on its own, and custody_xpub_rev2 is the re-seal to the epoch 2 key.",
                "old": "xpub_recipient",
                "new": "xpub_recipient_epoch2",
                "rotation_sequence": 1,
                "message": hex(&rotation_message),
                "old_slh_sig": hex(&rotation_old_sig),
                "new_slh_sig": hex(&rotation_new_sig),
            },
            "restart": {
                "note": "Sections 5.1 and 8. Each scenario runs its steps in order against one persisted state. A restart step gives the exact state that must have been persisted; the reader continues from that snapshot alone. Cached rail hits must match both H(blob) and the digest of every caller-validated OpenContext field (cached_context_sha512); a wrong purpose or request_id fails AUTH_FAILED even when the blob hash matches. A lose_cache step continues from the given state without the cached result: the sequence floor still holds, so the retransmission is a replay.",
                "rail": [
                    { "op": "receive", "blob": "rail_request", "expected": "FRESH" },
                    { "op": "receive", "blob": "rail_request", "context": { "purpose": hex(&[0x12]) }, "expected": AuthFailed.code() },
                    { "op": "receive", "blob": "rail_request", "context": { "request_id": "req-qa-other" }, "expected": AuthFailed.code() },
                    { "op": "receive", "blob": "rail_request", "expected": "CACHED" },
                    { "op": "restart", "state": state_rail(true) },
                    { "op": "receive", "blob": "rail_request", "context": { "purpose": hex(&[0x12]) }, "expected": AuthFailed.code() },
                    { "op": "receive", "blob": "rail_request", "context": { "request_id": "req-qa-other" }, "expected": AuthFailed.code() },
                    { "op": "receive", "blob": "rail_request", "expected": "CACHED" },
                    { "op": "lose_cache", "state": state_rail(false) },
                    { "op": "receive", "blob": "rail_request", "expected": Replay.code() },
                ],
                "custody": [
                    { "op": "commit", "blob": "custody_xpub", "expected": "COMMITTED" },
                    { "op": "restart", "state": state_custody(&custody) },
                    { "op": "commit", "blob": "custody_xpub", "expected": "ALREADY_COMMITTED" },
                    { "op": "commit", "blob": "custody_xpub_rev2", "expected": "COMMITTED" },
                    { "op": "restart", "state": state_custody(&custody_rev2) },
                    { "op": "commit", "blob": "custody_xpub_rev2", "expected": "ALREADY_COMMITTED" },
                    { "op": "commit", "blob": "custody_xpub", "expected": Rollback.code() },
                    { "op": "historical_read", "blob": "custody_xpub", "expected": "OK" },
                ],
            },
            "flag_rollback": {
                "note": "Sections 7.1 and 7.2. Reads of accepted v2 data survive every flag; v2 writes need every flag and the rollout approval; a persisted v2 floor refuses legacy writes whatever the flags. account_feature null means absent, null or malformed.",
                "cases": flag_cases(),
            },
            "historical_restore": {
                "note": "Sections 3.2, 6.1 and 8. Ten years later, with only the seed and the public recovery backup: regenerate the epoch 1 keys from custody_derivation and require them to equal the pinned binding, validate the stored capability records as a historical receipt (the same records must fail as a live negotiation), verify the manifest chain, and open revision 1 as an explicitly historical read while revision 2 stays canonical.",
                "now": RESTORE_NOW,
                "party": "xpub_recipient",
                "negotiation": "custody",
                "envelope": "custody_xpub",
                "manifest": "custody_xpub",
                "accepted": { "revision": 2, "blob": "custody_xpub_rev2" },
                "plaintext": hex(custody_plaintext),
            },
        },
        "framing_example": {
            "note": "Spec section 5.3: framing only, fingerprints are not bindings.",
            "e": hex(&framing),
            "e_len": framing.len(),
            "m_len": env::RAIL_M_LEN,
            "ct_len_prefix_for_3_byte_plaintext": "00000013",
            "blob_len_for_3_byte_plaintext": framing.len() + env::RAIL_M_LEN + 4 + 3 + 16 + slh::SIGNATURE_LEN,
        },
        "rest": {
            "note": "Shape rules of the candidate REST v2 object. A real body carries the complete blob; these cases use magic || scheme_id as the inner prefix.",
            "cases": rest_cases(),
        },
        "negative": negatives,
    })
}
