//! Builds `docs/testdata/pq_envelope_v2_kat.json` from fixed synthetic inputs.
//!
//! Every "random" value below (seeds, nonces, challenges, identifiers, the
//! ephemeral scalar) is a repeated or counting byte so the document is
//! reproducible. None of it is, or was derived from, real key material.

use std::convert::TryInto;
use std::fmt::Write as _;

use serde_json::{json, Value};

use super::envelope::{self as env, Capability, Hash, Header};
use super::slh;

pub const CUBE_ID: u64 = 42;
const NOW: u64 = 1_800_000_000;
const REQUEST_ID: &[u8] = b"req-qa-0001";

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        write!(out, "{b:02x}").expect("writing to a String cannot fail");
        out
    })
}

/// The declared stand-in for a `mceliece8192128` public key: byte `i` is
/// `i mod 251`. It has the right length and is **not** a McEliece key.
pub fn kem_stand_in_public_key() -> Vec<u8> {
    (0..env::KEM_PUBLIC_KEY_LEN)
        .map(|i| (i % 251) as u8)
        .collect()
}

fn synthetic_network() -> Vec<u8> {
    // Regtest code with a fake genesis: must never pass a real network check.
    env::network(0x0005, &[0xaa; 32], &[0; 32])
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
    extra: Value,
}

impl Party {
    fn new(
        name: &'static str,
        subject_id: &'static [u8],
        role: u8,
        seeds: [[u8; 32]; 3],
        custody: Option<&env::CustodyKeys>,
    ) -> Self {
        let keys = slh::KeyPair::from_seeds(&seeds[0], &seeds[1], &seeds[2]);
        let binding = env::Binding {
            network: synthetic_network(),
            cube_id: CUBE_ID,
            subject_id: subject_id.to_vec(),
            role,
            key_epoch: 1,
            derivation_profile: if custody.is_some() { 1 } else { 2 },
            slh_public_key: keys.public(),
            secp_public_key: custody.map_or(Vec::new(), |c| c.secp_public_key.to_vec()),
            kem_profile: u16::from(custody.is_some()),
            kem_public_key_length: custody.map_or(0, |_| env::KEM_PUBLIC_KEY_LEN as u32),
            kem_public_key_hash: custody.map_or([0; 64], |_| {
                env::kem_public_key_hash(&kem_stand_in_public_key())
            }),
        };
        let b = binding.encode();
        Party {
            name,
            subject_id,
            binding_id: env::binding_id(&b),
            slh_sig: env::sign_binding_slh(&keys, &b),
            ec_sig: custody.map_or(Vec::new(), |c| {
                env::sign_binding_ec(&c.secp_secret_key, &b).to_vec()
            }),
            extra: json!({
                "slh": {
                    "sk_seed": hex(&seeds[0]),
                    "sk_prf": hex(&seeds[1]),
                    "pk_seed": hex(&seeds[2]),
                    "public_key": hex(&keys.public()),
                },
            }),
            keys,
            binding,
            b,
        }
    }

    fn json(&self) -> Value {
        let kem_public_key = if self.binding.kem_profile == 0 {
            Vec::new()
        } else {
            kem_stand_in_public_key()
        };
        let bundle = env::bundle(&self.b, &self.slh_sig, &self.ec_sig, &kem_public_key);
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
                vec![splice(ec_lp_at + 4 + 64 + 4, 1, &[0xff])],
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

/// Builds the whole document. Nine SLH-DSA signatures make this slow in an
/// unoptimized build.
pub fn build() -> Value {
    let network = synthetic_network();
    let custody_seed: [u8; 64] = (0u8..64).collect::<Vec<_>>().try_into().expect("64 bytes");
    let recipient_subject: &[u8] = b"cube-xpub-qa";
    let custody = env::derive_custody(&custody_seed, &network, CUBE_ID, recipient_subject, 3, 1);
    let custody_slh_seeds = |k: usize| -> [u8; 32] {
        custody.slh_seeds[32 * k..32 * (k + 1)]
            .try_into()
            .expect("32 bytes")
    };

    let desktop = Party::new(
        "desktop",
        b"desktop-qa",
        4,
        [[0x01; 32], [0x02; 32], [0x03; 32]],
        None,
    );
    let signer = Party::new(
        "signer",
        b"signer-qa",
        4,
        [[0x11; 32], [0x12; 32], [0x13; 32]],
        None,
    );
    let mut recipient = Party::new(
        "xpub_recipient",
        recipient_subject,
        3,
        [
            custody_slh_seeds(0),
            custody_slh_seeds(1),
            custody_slh_seeds(2),
        ],
        Some(&custody),
    );
    let kem_ct = [0xc7u8; env::KEM_CIPHERTEXT_LEN];
    let ss_pq = [0x5au8; 32];
    merge(
        &mut recipient.extra,
        &json!({
            "custody_derivation": {
                "seed": hex(&custody_seed),
                "d": hex(&custody.d),
                "root": hex(&custody.root),
                "delta": hex(&custody.delta),
                "secp_candidate_index": custody.secp_candidate_index,
                "secp_secret_key": hex(&custody.secp_secret_key),
                "secp_public_key": hex(&custody.secp_public_key),
                "slh_seeds": hex(&custody.slh_seeds),
            },
            "kem_stand_in": {
                "note": "NOT Classic McEliece output. public_key byte i = i mod 251; ciphertext and shared_secret are constants. Replace with McEliece.SeededKeyGen(delta) and a real encapsulation once a pinned mceliece8192128 implementation is available.",
                "public_key_len": env::KEM_PUBLIC_KEY_LEN,
                "public_key_hash": hex(&recipient.binding.kem_public_key_hash),
                "ciphertext": hex(&kem_ct),
                "shared_secret": hex(&ss_pq),
            },
        }),
    );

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
    let custody_negotiation = negotiate(
        &signer,
        &recipient,
        [[0xa5; 32], [0xa6; 32]],
        [2, 1],
        &[env::SCHEME_CUSTODY],
        [0, env::SCHEME_CUSTODY],
        [0; 32],
        0,
    );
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

    let custody_plaintext = b"synthetic-xpub-placeholder-not-a-key";
    let custody_nonce = [0x9au8; 12];
    let ephemeral_scalar = [0x0eu8; 32];
    let custody_header = header(
        env::SCHEME_CUSTODY,
        0x01,
        &signer,
        &recipient,
        [0x12; 16],
        b"",
        0,
        custody_negotiation.t,
    );
    let custody_sealed = env::custody_seal(
        &custody_header,
        &kem_ct,
        &ss_pq,
        &ephemeral_scalar,
        &custody.secp_public_key,
        &custody_nonce,
        custody_plaintext,
        &signer.keys,
    );
    let mut custody_json = envelope_json(
        &signer,
        &recipient,
        "custody",
        &custody_header,
        &custody_nonce,
        custody_plaintext,
        &custody_sealed.sealed,
    );
    merge(
        &mut custody_json,
        &json!({
            "ephemeral_scalar": hex(&ephemeral_scalar),
            "ephemeral_public_key": hex(&custody_sealed.ephemeral_public_key),
            "ss_ec": hex(&custody_sealed.ss_ec),
            "salt": hex(&custody_sealed.salt),
            "prk": hex(&custody_sealed.prk),
        }),
    );

    let rail_blob_len = rail_sealed.blob().len();
    let custody_blob_len = custody_sealed.sealed.blob().len();
    let mut negatives = envelope_negatives(
        "rail_request",
        &rail_header,
        env::RAIL_M_LEN,
        rail_blob_len,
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
            env::Reject::Malformed,
        ),
        negative(
            "rail_request_sequence_zero",
            "rail_request",
            vec![splice(rail_offsets.sequence, 8, &[0; 8])],
            json!({}),
            env::Reject::Malformed,
        ),
        negative(
            "rail_request_revision_two",
            "rail_request",
            vec![splice(rail_offsets.revision + 7, 1, &[2])],
            json!({}),
            env::Reject::Malformed,
        ),
        negative(
            "rail_request_other_session",
            "rail_request",
            vec![],
            json!({ "request_id": "req-qa-0002" }),
            env::Reject::AuthFailed,
        ),
        negative(
            "rail_request_psk_id_other",
            "rail_request",
            vec![splice(rail_offsets.e_len, 1, &[0x78])],
            json!({}),
            env::Reject::AuthFailed,
        ),
        negative(
            "rail_request_wrong_psk",
            "rail_request",
            vec![],
            json!({ "psk": hex(&[0x42; 32]) }),
            env::Reject::AuthFailed,
        ),
        negative(
            "rail_request_psk_epoch_rotated",
            "rail_request",
            vec![],
            json!({ "psk_epoch": 2 }),
            env::Reject::AuthFailed,
        ),
        negative(
            "rail_request_sender_key_not_pinned",
            "rail_request",
            vec![],
            json!({ "sender_slh_public_key": hex(&signer.keys.public()) }),
            env::Reject::AuthFailed,
        ),
        negative(
            "rail_request_replayed_sequence",
            "rail_request",
            vec![],
            json!({ "last_sequence": 1 }),
            env::Reject::Replay,
        ),
        negative(
            "rail_request_recipient_not_device_role",
            "rail_request",
            vec![],
            json!({ "recipient_role": 3 }),
            env::Reject::PurposeInvalid,
        ),
    ]);
    negatives.extend(envelope_negatives(
        "custody_xpub",
        &custody_header,
        env::CUSTODY_M_LEN,
        custody_blob_len,
        env::SCHEME_SIGNING,
    ));
    let custody_offsets = header_offsets(&custody_header);
    negatives.extend([
        negative(
            "custody_xpub_request_id_present",
            "custody_xpub",
            vec![splice(custody_offsets.request_lp, 4, &[0, 0, 0, 1, b'r'])],
            json!({}),
            env::Reject::Malformed,
        ),
        negative(
            "custody_xpub_sequence_nonzero",
            "custody_xpub",
            vec![splice(custody_offsets.sequence + 7, 1, &[1])],
            json!({}),
            env::Reject::Malformed,
        ),
        negative(
            "custody_xpub_m_version_unknown",
            "custody_xpub",
            vec![splice(custody_offsets.e_len + 1, 1, &[2])],
            json!({}),
            env::Reject::Malformed,
        ),
        negative(
            "custody_xpub_recipient_role_owner",
            "custody_xpub",
            vec![],
            json!({ "recipient_role": 1 }),
            env::Reject::PurposeInvalid,
        ),
        negative(
            "custody_xpub_sender_role_heir",
            "custody_xpub",
            vec![],
            json!({ "sender_role": 2 }),
            env::Reject::PurposeInvalid,
        ),
        negative(
            "custody_xpub_wrong_kem_secret",
            "custody_xpub",
            vec![],
            json!({ "ss_pq": hex(&[0x5b; 32]) }),
            env::Reject::AuthFailed,
        ),
        negative(
            "custody_xpub_kem_only_no_ec",
            "custody_xpub",
            vec![],
            json!({ "secp_secret_key": hex(&[0x01; 32]) }),
            env::Reject::AuthFailed,
        ),
        negative(
            "custody_xpub_kem_ciphertext_flipped",
            "custody_xpub",
            vec![splice(custody_offsets.e_len + 2, 1, &[0xc6])],
            json!({}),
            env::Reject::AuthFailed,
        ),
        negative(
            "custody_xpub_ephemeral_key_flipped",
            "custody_xpub",
            vec![splice(
                custody_offsets.e_len + 2 + env::KEM_CIPHERTEXT_LEN + 1,
                1,
                &[0xff],
            )],
            json!({}),
            env::Reject::AuthFailed,
        ),
    ]);
    negatives.extend(negotiation_negatives("negotiation.rail", &rail, true));
    negatives.extend(negotiation_negatives(
        "negotiation.custody",
        &custody_negotiation,
        false,
    ));
    negatives.extend(bundle_negatives(&desktop));
    negatives.extend(bundle_negatives(&recipient));

    let framing = framing_example_header().encode();
    json!({
        "description": "Synthetic known-answer vectors for the Desktop Option B post-quantum envelope v2 candidate (CDSK-78). Design verification only: no production key, wallet, network or user data. Not an approved format.",
        "spec": "docs/SPEC-pq-envelope-v2.md",
        "verify_with": "cargo test -p coincube-core --features pq-kat pq_kat",
        "conventions": {
            "encoding": "Byte strings are lowercase hex. Integers are JSON numbers. Subject and request IDs are ASCII text.",
            "slh_dsa": "Pure SLH-DSA-SHA2-256s (FIPS 205), empty context, deterministic (addrnd = PK.seed). Device keys come from slh_keygen_internal(sk_seed, sk_prf, pk_seed).",
            "bundle": "bundle = LP(b) || slh_sig || LP(ec_sig) || LP(kem_public_key); only its length and SHA-512 are stored.",
            "blob": "blob = unsigned_blob || slh_sig; only its length and SHA-512 are stored. Signed capability record CS = c || slh_sig.",
            "negative": "Each negative case names a target (an envelope blob, a binding bundle or a negotiation record chosen by context.record), applies its splices in order (at offset, delete N bytes, then insert), overrides the named verifier context fields, and must be rejected. Splices are never re-signed.",
            "expected": "expected is the class reported by the reference reader, whose check order is: size and encoding, scheme agreement, role/purpose, pinned context, SLH signature, replay, AES-GCM (envelopes); presence, encoding, agreement, mutual support, pins, freshness, signatures (negotiations). Another implementation must reject every case; its class may differ where it orders checks differently. QH_* names are from spec section 7.2, the rest are harness labels. Externally, AUTH_FAILED cases must stay indistinguishable.",
        },
        "known_gaps": [
            "Classic McEliece is not computed. mceliece8192128 seeded key generation from delta, encapsulation and decapsulation use the declared stand-ins under parties.xpub_recipient.kem_stand_in, so custody_xpub fixes every byte around the KEM but is not a McEliece known answer.",
            "SLH-DSA values come from the test-only implementation in coincube-core/tests/pq_kat/slh.rs, which reproduces the SPHINCS+ reference sphincs-sha2-256s-simple KAT digest. They have not been cross-checked by a second implementation of these exact messages.",
            "Recovery-request, manifest and rotation records (spec sections 6.2 and 8) and stateful restart, rollback and historical-restore behavior are not covered.",
        ],
        "inputs": {
            "network": hex(&network),
            "cube_id": CUBE_ID,
        },
        "parties": {
            "desktop": desktop.json(),
            "signer": signer.json(),
            "xpub_recipient": recipient.json(),
        },
        "negotiation": {
            "rail": rail.json,
            "custody": custody_negotiation.json,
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
        "rail_request": envelope_json(&desktop, &signer, "rail", &rail_header, &rail_nonce, &rail_plaintext, &rail_sealed),
        "custody_xpub": custody_json,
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
