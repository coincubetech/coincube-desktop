//! Opt-in known-answer tests for the proposed Option B post-quantum envelope
//! (`docs/SPEC-pq-envelope-v2.md`, CDSK-78).
//!
//! ```text
//! cargo test -p coincube-core --features pq-kat pq_kat
//! cargo test -p coincube-core --features pq-kat --release pq_kat -- --include-ignored
//! ```
//!
//! The first command checks `docs/testdata/pq_envelope_v2_kat.json` as a
//! consumer would: it verifies every positive vector and requires every
//! negative vector to be rejected. The second also rebuilds the whole file
//! from the fixed synthetic inputs and replays the SPHINCS+ reference KAT;
//! both sign repeatedly, so they are ignored in the default (debug) run.
//! To rewrite the file after a deliberate change to the candidate, run
//! `cargo test -p coincube-core --features pq-kat --release
//! regenerate_pq_envelope_kat_file -- --ignored` and review the diff.
//!
//! All cryptography under `tests/pq_kat/` is test-only reference code. It is
//! not built without the `pq-kat` feature and never linked into the library.
#![cfg(feature = "pq-kat")]

#[path = "pq_kat/envelope.rs"]
mod envelope;
#[path = "pq_kat/slh.rs"]
mod slh;
#[path = "pq_kat/vectors.rs"]
mod vectors;

use aes_gcm::aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes_gcm::aes::Aes256;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::convert::TryInto;
use std::fmt::Write as _;

use envelope::{NegotiationContext, OpenContext, OpenSecrets, Reject};
use vectors::hex;

const KAT_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../docs/testdata/pq_envelope_v2_kat.json"
);

fn load() -> Value {
    let text = std::fs::read_to_string(KAT_PATH).expect("read the checked-in KAT file");
    serde_json::from_str(&text).expect("KAT file is JSON")
}

fn at<'a>(doc: &'a Value, pointer: &str) -> &'a Value {
    doc.pointer(pointer)
        .unwrap_or_else(|| panic!("KAT file has no {}", pointer))
}

fn text<'a>(doc: &'a Value, pointer: &str) -> &'a str {
    at(doc, pointer)
        .as_str()
        .unwrap_or_else(|| panic!("{} is not a string", pointer))
}

fn number(doc: &Value, pointer: &str) -> u64 {
    at(doc, pointer)
        .as_u64()
        .unwrap_or_else(|| panic!("{} is not an unsigned integer", pointer))
}

fn unhex(value: &str) -> Vec<u8> {
    envelope::lower_hex(value).expect("KAT hex is lowercase and even-length")
}

fn bytes(doc: &Value, pointer: &str) -> Vec<u8> {
    unhex(text(doc, pointer))
}

fn array<const N: usize>(doc: &Value, pointer: &str) -> [u8; N] {
    bytes(doc, pointer)
        .try_into()
        .unwrap_or_else(|_| panic!("{} is not {} bytes", pointer, N))
}

/// The complete binding bundle of a party, rebuilt from its stored parts.
fn party_bundle(doc: &Value, party: &str) -> Vec<u8> {
    let kem_public_key = if number(doc, &format!("/parties/{party}/kem_profile")) == 0 {
        Vec::new()
    } else {
        vectors::kem_stand_in_public_key()
    };
    envelope::bundle(
        &bytes(doc, &format!("/parties/{party}/binding/b")),
        &bytes(doc, &format!("/parties/{party}/binding/slh_sig")),
        &bytes(doc, &format!("/parties/{party}/binding/ec_sig")),
        &kem_public_key,
    )
}

/// Both signed capability records and the verifier state for a negotiation.
fn negotiation_inputs(doc: &Value, name: &str) -> (Vec<u8>, Vec<u8>, NegotiationContext) {
    let base = format!("/negotiation/{name}");
    let signed = |who: &str| {
        [
            bytes(doc, &format!("{base}/{who}_c")),
            bytes(doc, &format!("{base}/{who}_slh_sig")),
        ]
        .concat()
    };
    let party = |who: &str| format!("/parties/{}", text(doc, &format!("{base}/{who}")));
    let ctx = NegotiationContext {
        now: number(doc, &format!("{base}/now")),
        network: bytes(doc, "/inputs/network"),
        cube_id: number(doc, "/inputs/cube_id"),
        initiator_binding_id: array(doc, &format!("{}/binding/binding_id", party("initiator"))),
        responder_binding_id: array(doc, &format!("{}/binding/binding_id", party("responder"))),
        initiator_slh_public_key: array(doc, &format!("{}/slh/public_key", party("initiator"))),
        responder_slh_public_key: array(doc, &format!("{}/slh/public_key", party("responder"))),
        initiator_challenge: array(doc, &format!("{base}/initiator_challenge")),
        responder_challenge: array(doc, &format!("{base}/responder_challenge")),
        initiator_last_sequence: 0,
        responder_last_sequence: 0,
    };
    (signed("initiator"), signed("responder"), ctx)
}

/// A complete envelope blob and the recipient state that opens it.
fn open_inputs(doc: &Value, name: &str) -> (Vec<u8>, OpenContext) {
    let base = format!("/{name}");
    let blob = [
        bytes(doc, &format!("{base}/unsigned_blob")),
        bytes(doc, &format!("{base}/slh_sig")),
    ]
    .concat();
    let sender = format!("/parties/{}", text(doc, &format!("{base}/sender")));
    let recipient = format!("/parties/{}", text(doc, &format!("{base}/recipient")));
    let outer_scheme_id = u32::from_be_bytes(array(doc, &format!("{base}/scheme_id")));
    let secrets = if outer_scheme_id == envelope::SCHEME_SIGNING {
        OpenSecrets::Rail {
            psk_id: array(doc, "/psk/psk_id"),
            psk_epoch: number(doc, "/psk/psk_epoch") as u32,
            psk: array(doc, "/psk/psk"),
        }
    } else {
        OpenSecrets::Custody {
            secp_secret_key: array(
                doc,
                &format!("{recipient}/custody_derivation/secp_secret_key"),
            ),
            kem_ct: bytes(doc, &format!("{recipient}/kem_stand_in/ciphertext")),
            ss_pq: array(doc, &format!("{recipient}/kem_stand_in/shared_secret")),
        }
    };
    let negotiation = text(doc, &format!("{base}/negotiation"));
    let ctx = OpenContext {
        outer_scheme_id,
        network: bytes(doc, "/inputs/network"),
        cube_id: number(doc, "/inputs/cube_id"),
        sender_subject_id: text(doc, &format!("{sender}/subject_id")).into(),
        sender_binding_id: array(doc, &format!("{sender}/binding/binding_id")),
        sender_role: number(doc, &format!("{sender}/role")) as u8,
        sender_slh_public_key: array(doc, &format!("{sender}/slh/public_key")),
        recipient_subject_id: text(doc, &format!("{recipient}/subject_id")).into(),
        recipient_binding_id: array(doc, &format!("{recipient}/binding/binding_id")),
        recipient_role: number(doc, &format!("{recipient}/role")) as u8,
        recipient_key_epoch: number(doc, &format!("{recipient}/key_epoch")) as u32,
        t: array(doc, &format!("/negotiation/{negotiation}/t")),
        request_id: text(doc, &format!("{base}/request_id")).into(),
        last_sequence: 0,
        secrets,
    };
    (blob, ctx)
}

fn apply_splices(target: &mut Vec<u8>, case: &Value) {
    for splice in at(case, "/splices").as_array().expect("splices array") {
        let offset = number(splice, "/offset") as usize;
        let delete = number(splice, "/delete") as usize;
        target.splice(offset..offset + delete, bytes(splice, "/insert"));
    }
}

/// Context overrides of a negative case, without the `record` selector.
fn overrides(case: &Value) -> impl Iterator<Item = (&str, &Value)> {
    at(case, "/context")
        .as_object()
        .expect("context object")
        .iter()
        .filter(|(key, _)| *key != "record")
        .map(|(key, value)| (key.as_str(), value))
}

fn value_bytes<const N: usize>(value: &Value) -> [u8; N] {
    unhex(value.as_str().expect("hex override"))
        .try_into()
        .expect("override length")
}

fn value_u64(value: &Value) -> u64 {
    value.as_u64().expect("numeric override")
}

fn run_envelope_negative(doc: &Value, case: &Value) -> Result<(), Reject> {
    let (mut blob, mut ctx) = open_inputs(doc, text(case, "/target"));
    apply_splices(&mut blob, case);
    for (key, value) in overrides(case) {
        match (key, &mut ctx.secrets) {
            ("outer_scheme_id", _) => ctx.outer_scheme_id = u32::from_be_bytes(value_bytes(value)),
            ("last_sequence", _) => ctx.last_sequence = value_u64(value),
            ("sender_role", _) => ctx.sender_role = value_u64(value) as u8,
            ("recipient_role", _) => ctx.recipient_role = value_u64(value) as u8,
            ("request_id", _) => ctx.request_id = value.as_str().expect("text").into(),
            ("sender_slh_public_key", _) => ctx.sender_slh_public_key = value_bytes(value),
            ("psk", OpenSecrets::Rail { psk, .. }) => *psk = value_bytes(value),
            ("psk_epoch", OpenSecrets::Rail { psk_epoch, .. }) => {
                *psk_epoch = value_u64(value) as u32
            }
            ("ss_pq", OpenSecrets::Custody { ss_pq, .. }) => *ss_pq = value_bytes(value),
            (
                "secp_secret_key",
                OpenSecrets::Custody {
                    secp_secret_key, ..
                },
            ) => *secp_secret_key = value_bytes(value),
            _ => panic!("unknown envelope context override {}", key),
        }
    }
    envelope::open(&blob, &ctx).map(drop)
}

fn run_negotiation_negative(doc: &Value, case: &Value, name: &str) -> Result<(), Reject> {
    let (mut initiator, mut responder, mut ctx) = negotiation_inputs(doc, name);
    match case.pointer("/context/record").and_then(Value::as_str) {
        Some("initiator") => apply_splices(&mut initiator, case),
        Some("responder") => apply_splices(&mut responder, case),
        other => assert!(
            other.is_none() && at(case, "/splices").as_array().expect("array").is_empty(),
            "negotiation splices need context.record"
        ),
    }
    for (key, value) in overrides(case) {
        match key {
            "absent" if value == "initiator" => initiator.clear(),
            "absent" if value == "responder" => responder.clear(),
            "now" => ctx.now = value_u64(value),
            "cube_id" => ctx.cube_id = value_u64(value),
            "initiator_last_sequence" => ctx.initiator_last_sequence = value_u64(value),
            "responder_last_sequence" => ctx.responder_last_sequence = value_u64(value),
            "initiator_challenge" => ctx.initiator_challenge = value_bytes(value),
            "responder_binding_id" => ctx.responder_binding_id = value_bytes(value),
            _ => panic!("unknown negotiation context override {}", key),
        }
    }
    envelope::verify_negotiation(&initiator, &responder, &ctx).map(drop)
}

fn run_negative(doc: &Value, case: &Value) -> Result<(), Reject> {
    let target = text(case, "/target");
    if let Some(name) = target.strip_prefix("negotiation.") {
        run_negotiation_negative(doc, case, name)
    } else if let Some(party) = target.strip_prefix("binding.") {
        assert_eq!(overrides(case).count(), 0, "bundles take no context");
        let mut bundle = party_bundle(doc, party);
        apply_splices(&mut bundle, case);
        envelope::verify_bundle(&bundle).map(drop)
    } else {
        run_envelope_negative(doc, case)
    }
}

/// The first JSON pointer at which two documents differ.
fn first_difference(a: &Value, b: &Value, path: &str) -> Option<String> {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            x.keys()
                .chain(y.keys())
                .find_map(|key| match (x.get(key), y.get(key)) {
                    (Some(p), Some(q)) => first_difference(p, q, &format!("{path}/{key}")),
                    _ => Some(format!("{path}/{key} (present on one side only)")),
                })
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => x
            .iter()
            .zip(y)
            .enumerate()
            .find_map(|(i, (p, q))| first_difference(p, q, &format!("{path}/{i}"))),
        _ if a == b => None,
        _ => Some(path.to_string()),
    }
}

#[test]
fn pq_kat_positive_vectors_verify() {
    let doc = load();
    let network = bytes(&doc, "/inputs/network");
    let cube_id = number(&doc, "/inputs/cube_id");

    for party in ["desktop", "signer", "xpub_recipient"] {
        let base = format!("/parties/{party}");
        let keys = slh::KeyPair::from_seeds(
            &array(&doc, &format!("{base}/slh/sk_seed")),
            &array(&doc, &format!("{base}/slh/sk_prf")),
            &array(&doc, &format!("{base}/slh/pk_seed")),
        );
        assert_eq!(
            hex(&keys.public()),
            text(&doc, &format!("{base}/slh/public_key"))
        );

        let bundle = party_bundle(&doc, party);
        assert_eq!(
            bundle.len() as u64,
            number(&doc, &format!("{base}/binding/bundle_len"))
        );
        assert_eq!(
            hex(&envelope::h(&[&bundle])),
            text(&doc, &format!("{base}/binding/bundle_sha512"))
        );
        let (binding, binding_id) = envelope::verify_bundle(&bundle).expect("bundle verifies");
        assert_eq!(
            hex(&binding_id),
            text(&doc, &format!("{base}/binding/binding_id"))
        );
        assert_eq!(binding.network, network);
        assert_eq!(binding.cube_id, cube_id);
        assert_eq!(
            binding.subject_id,
            text(&doc, &format!("{base}/subject_id")).as_bytes()
        );
        assert_eq!(
            u64::from(binding.role),
            number(&doc, &format!("{base}/role"))
        );
        assert_eq!(binding.slh_public_key, keys.public());
    }

    // Seed-derived custody keys (section 6.1), except the McEliece key pair.
    let base = "/parties/xpub_recipient";
    let custody = envelope::derive_custody(
        &array(&doc, &format!("{base}/custody_derivation/seed")),
        &network,
        cube_id,
        text(&doc, &format!("{base}/subject_id")).as_bytes(),
        number(&doc, &format!("{base}/role")) as u8,
        number(&doc, &format!("{base}/key_epoch")) as u32,
    );
    let derived = |field: &str| text(&doc, &format!("{base}/custody_derivation/{field}"));
    assert_eq!(hex(&custody.d), derived("d"));
    assert_eq!(hex(&custody.root), derived("root"));
    assert_eq!(hex(&custody.delta), derived("delta"));
    assert_eq!(hex(&custody.secp_secret_key), derived("secp_secret_key"));
    assert_eq!(hex(&custody.secp_public_key), derived("secp_public_key"));
    assert_eq!(hex(&custody.slh_seeds), derived("slh_seeds"));
    assert_eq!(
        hex(&custody.slh_seeds),
        ["sk_seed", "sk_prf", "pk_seed"]
            .iter()
            .map(|seed| text(&doc, &format!("{base}/slh/{seed}")))
            .collect::<String>()
    );

    for name in ["rail", "custody"] {
        let (initiator, responder, ctx) = negotiation_inputs(&doc, name);
        let t = envelope::verify_negotiation(&initiator, &responder, &ctx)
            .expect("negotiation verifies");
        assert_eq!(hex(&t), text(&doc, &format!("/negotiation/{name}/t")));
    }

    let pair = envelope::derive_pair(
        &network,
        cube_id,
        &array(&doc, "/parties/desktop/binding/binding_id"),
        &array(&doc, "/parties/signer/binding/binding_id"),
        &array(&doc, "/psk/psk_id"),
        number(&doc, "/psk/psk_epoch") as u32,
        &array(&doc, "/psk/bootstrap_secret"),
    );
    assert_eq!(hex(&pair.p), text(&doc, "/psk/p"));
    assert_eq!(hex(&pair.pair_prk), text(&doc, "/psk/pair_prk"));
    assert_eq!(hex(&pair.psk), text(&doc, "/psk/psk"));
    assert_eq!(
        hex(&pair.confirm_desktop),
        text(&doc, "/psk/confirm_desktop")
    );
    assert_eq!(hex(&pair.confirm_signer), text(&doc, "/psk/confirm_signer"));

    for name in ["rail_request", "custody_xpub"] {
        let (blob, ctx) = open_inputs(&doc, name);
        assert_eq!(
            blob.len() as u64,
            number(&doc, &format!("/{name}/blob_len"))
        );
        assert_eq!(
            hex(&envelope::h(&[&blob])),
            text(&doc, &format!("/{name}/blob_sha512"))
        );
        let plaintext = envelope::open(&blob, &ctx).expect("envelope opens");
        assert_eq!(hex(&plaintext), text(&doc, &format!("/{name}/plaintext")));

        // The REST wrapper carries the same bytes as lowercase hex.
        let body = serde_json::json!({
            "scheme_id": text(&doc, &format!("/{name}/scheme_id")),
            "envelope_v2": hex(&blob),
        });
        assert_eq!(
            envelope::parse_rest_v2(&body.to_string()),
            Ok((ctx.outer_scheme_id, blob))
        );
    }
}

#[test]
fn pq_kat_negative_vectors_are_rejected() {
    let doc = load();
    let cases = at(&doc, "/negative").as_array().expect("negative array");
    assert!(cases.len() >= 100, "only {} negative vectors", cases.len());
    let mut names = std::collections::BTreeSet::new();
    for case in cases {
        let name = text(case, "/name");
        assert!(names.insert(name), "duplicate negative vector {}", name);
        let outcome = run_negative(&doc, case).map_err(Reject::code);
        assert_eq!(
            outcome,
            Err(text(case, "/expected")),
            "negative vector {name}"
        );
    }
}

#[test]
fn pq_kat_rest_shape_cases() {
    let doc = load();
    for case in at(&doc, "/rest/cases").as_array().expect("cases array") {
        let outcome = match envelope::parse_rest_v2(text(case, "/json")) {
            Ok(_) => "OK",
            Err(reject) => reject.code(),
        };
        assert_eq!(
            outcome,
            text(case, "/expected"),
            "REST case {}",
            text(case, "/name")
        );
    }
}

/// The lengths and prefixes spec section 5.3 states for its framing example.
#[test]
fn pq_kat_framing_example_matches_spec_section_5_3() {
    let e = vectors::framing_example_header().encode();
    assert_eq!(e.len(), 417);
    assert!(hex(&e).starts_with("43505132000200020005"));
    assert_eq!(envelope::RAIL_M_LEN, 48);
    assert_eq!(slh::PUBLIC_KEY_LEN, 64);
    assert_eq!(slh::SECRET_KEY_LEN, 128);
    assert_eq!(slh::SIGNATURE_LEN, 29_792);
    assert_eq!(
        e.len() + envelope::RAIL_M_LEN + 4 + 3 + 16 + slh::SIGNATURE_LEN,
        30_280
    );

    let doc = load();
    assert_eq!(hex(&e), text(&doc, "/framing_example/e"));
    assert_eq!(
        number(&doc, "/framing_example/blob_len_for_3_byte_plaintext"),
        30_280
    );
}

/// Rebuilds the whole file from the fixed synthetic inputs, including every
/// deterministic SLH-DSA signature, and compares it with the checked-in copy.
#[test]
#[ignore = "9 SLH-DSA signatures; run with --release -- --include-ignored"]
fn pq_kat_file_reproduces_from_synthetic_inputs() {
    if let Some(pointer) = first_difference(&vectors::build(), &load(), "") {
        panic!(
            "{} differs from the regenerated vectors at {}",
            KAT_PATH, pointer
        );
    }
}

/// Rewrites the checked-in file. Its name deliberately lacks the `pq_kat`
/// filter so the verification commands can never overwrite what they check.
#[test]
#[ignore = "rewrites docs/testdata/pq_envelope_v2_kat.json"]
fn regenerate_pq_envelope_kat_file() {
    let mut text = serde_json::to_string_pretty(&vectors::build()).expect("serialize");
    text.push('\n');
    std::fs::write(KAT_PATH, text).expect("write the KAT file");
}

/// The AES-256 CTR_DRBG the NIST/SPHINCS+ KAT generator uses.
struct KatDrbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl KatDrbg {
    fn new(entropy: &[u8; 48]) -> Self {
        let mut drbg = KatDrbg {
            key: [0; 32],
            v: [0; 16],
        };
        drbg.update(Some(entropy));
        drbg
    }

    fn block(&mut self) -> [u8; 16] {
        self.v = (u128::from_be_bytes(self.v).wrapping_add(1)).to_be_bytes();
        let mut block = GenericArray::from(self.v);
        Aes256::new(&GenericArray::from(self.key)).encrypt_block(&mut block);
        block.into()
    }

    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let mut temp = [0u8; 48];
        for chunk in temp.chunks_mut(16) {
            chunk.copy_from_slice(&self.block());
        }
        if let Some(provided) = provided {
            temp.iter_mut().zip(provided).for_each(|(t, p)| *t ^= p);
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
    }

    fn fill(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(16) {
            let block = self.block();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        self.update(None);
    }
}

/// Reproduces the SPHINCS+ reference `PQCgenKAT_sign` response for
/// `sphincs-sha2-256s-simple` (10 counts) and checks its published SHA-256.
/// The same digest is pinned by the RustCrypto `slh-dsa` 0.1.0 test
/// `test_kat_sha2_256s`. It covers key generation and randomized signing of
/// the test-only implementation the vectors rely on.
#[test]
#[ignore = "about 10 signatures; run with --release -- --ignored"]
fn pq_kat_slh_matches_sphincs_reference_digest() {
    const COUNTS: usize = 10;
    let mut resp = String::from("# SPHINCS+\n\n");
    let mut entropy = [0u8; 48];
    entropy
        .iter_mut()
        .enumerate()
        .for_each(|(i, b)| *b = i as u8);
    let mut outer = KatDrbg::new(&entropy);
    let mut cases = Vec::new();
    for i in 0..COUNTS {
        let mut seed = [0u8; 48];
        outer.fill(&mut seed);
        let mut msg = vec![0u8; 33 * (i + 1)];
        outer.fill(&mut msg);
        cases.push((seed, msg));
    }
    for (i, (seed, msg)) in cases.iter().enumerate() {
        let mut drbg = KatDrbg::new(seed);
        let mut seeds = [0u8; 3 * slh::N];
        drbg.fill(&mut seeds);
        let part = |k: usize| -> [u8; slh::N] {
            seeds[k * slh::N..(k + 1) * slh::N]
                .try_into()
                .expect("32 bytes")
        };
        let keys = slh::KeyPair::from_seeds(&part(0), &part(1), &part(2));
        let mut opt_rand = [0u8; slh::N];
        drbg.fill(&mut opt_rand);
        let sig = keys.sign_internal(&[msg], Some(&opt_rand));
        assert!(slh::verify_internal(&keys.public(), &[msg], &sig));

        let upper = |bytes: &[u8]| hex(bytes).to_uppercase();
        writeln!(resp, "count = {i}").unwrap();
        writeln!(resp, "seed = {}", upper(seed)).unwrap();
        writeln!(resp, "mlen = {}", msg.len()).unwrap();
        writeln!(resp, "msg = {}", upper(msg)).unwrap();
        writeln!(resp, "pk = {}", upper(&keys.public())).unwrap();
        writeln!(resp, "sk = {}", upper(&keys.secret)).unwrap();
        writeln!(resp, "smlen = {}", sig.len() + msg.len()).unwrap();
        writeln!(resp, "sm = {}{}\n", upper(&sig), upper(msg)).unwrap();
    }
    assert_eq!(
        hex(&Sha256::digest(resp.as_bytes())),
        "f935d6af17fa16f290421c5112c4c2cee445ba7c332a74fe3d88a7a219c2176b"
    );
}
