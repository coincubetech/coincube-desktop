//! Opt-in known-answer tests for the proposed Option B post-quantum envelope
//! (`docs/SPEC-pq-envelope-v2.md`, CDSK-78).
//!
//! ```text
//! cargo test -p coincube-core --features pq-kat pq_kat
//! cargo test -p coincube-core --features pq-kat --release pq_kat -- --include-ignored
//! ```
//!
//! The first command checks `docs/testdata/pq_envelope_v2_kat.json` as a
//! consumer would: it regenerates each `mceliece8192128` key pair from its
//! delta, verifies every positive and lifecycle vector and requires every
//! negative vector to be rejected. The second also rebuilds the whole file
//! from the fixed synthetic inputs and replays the SPHINCS+ and FrodoKEM
//! reference KATs; those sign or multiply large matrices repeatedly, so they
//! are ignored in the default (debug) run.
//! To rewrite the file after a deliberate change to the candidate, run
//! `cargo test -p coincube-core --features pq-kat --release
//! regenerate_pq_envelope_kat_file -- --ignored` and review the diff.
//!
//! All cryptography under `tests/pq_kat/` is test-only reference code. It is
//! not built without the `pq-kat` feature and never linked into the library.
#![cfg(feature = "pq-kat")]

#[path = "pq_kat/envelope.rs"]
mod envelope;
#[path = "pq_kat/frodo.rs"]
mod frodo;
#[path = "pq_kat/keccak.rs"]
mod keccak;
#[path = "pq_kat/lifecycle.rs"]
mod lifecycle;
#[path = "pq_kat/mceliece.rs"]
mod mceliece;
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
use std::sync::Arc;

use envelope::{Binding, Hash, NegotiationContext, OpenContext, OpenSecrets, Reject};
use lifecycle::{
    Committed, CustodyStore, Flags, ManifestContext, Operation, RailReceiver, Received,
    RecoveryContext, RotationContext,
};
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

fn party_pointer(party: &str) -> String {
    format!("/parties/{party}")
}

/// The seeded `mceliece8192128` key pair of a hybrid-capable party.
fn party_kem(doc: &Value, party: &str) -> Arc<mceliece::KeyPair> {
    vectors::kem_keypair(&array(doc, &format!("/parties/{party}/kem/delta")))
}

/// The complete binding bundle of a party, rebuilt from its stored parts and,
/// for a hybrid party, the public key regenerated from its delta.
fn party_bundle(doc: &Value, party: &str) -> Vec<u8> {
    let base = party_pointer(party);
    let kem_public_key = if number(doc, &format!("{base}/kem_profile")) == 0 {
        Vec::new()
    } else {
        party_kem(doc, party).public_key.clone()
    };
    envelope::bundle(
        &bytes(doc, &format!("{base}/binding/b")),
        &bytes(doc, &format!("{base}/binding/slh_sig")),
        &bytes(doc, &format!("{base}/binding/ec_sig")),
        &kem_public_key,
    )
}

/// The pinned binding record of a party and its ID.
fn pinned_binding(doc: &Value, party: &str) -> (Binding, Hash) {
    let b = bytes(doc, &format!("/parties/{party}/binding/b"));
    (
        Binding::parse(&b).expect("recorded binding parses"),
        envelope::binding_id(&b),
    )
}

fn party_slh_public_key(doc: &Value, party: &str) -> [u8; slh::PUBLIC_KEY_LEN] {
    array(doc, &format!("/parties/{party}/slh/public_key"))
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
    let party = |who: &str| text(doc, &format!("{base}/{who}"));
    let ctx = NegotiationContext {
        now: number(doc, &format!("{base}/now")),
        network: bytes(doc, "/inputs/network"),
        cube_id: number(doc, "/inputs/cube_id"),
        initiator_binding_id: pinned_binding(doc, party("initiator")).1,
        responder_binding_id: pinned_binding(doc, party("responder")).1,
        initiator_slh_public_key: party_slh_public_key(doc, party("initiator")),
        responder_slh_public_key: party_slh_public_key(doc, party("responder")),
        initiator_challenge: array(doc, &format!("{base}/initiator_challenge")),
        responder_challenge: array(doc, &format!("{base}/responder_challenge")),
        initiator_last_sequence: 0,
        responder_last_sequence: 0,
        historical: false,
    };
    (signed("initiator"), signed("responder"), ctx)
}

/// A complete envelope blob by name.
fn envelope_blob(doc: &Value, name: &str) -> Vec<u8> {
    [
        bytes(doc, &format!("/{name}/unsigned_blob")),
        bytes(doc, &format!("/{name}/slh_sig")),
    ]
    .concat()
}

/// A persisted `accepted = { revision, blob }` state.
fn accepted_state(doc: &Value, state: &Value) -> (u64, Hash) {
    (
        number(state, "/revision"),
        envelope::h(&[&envelope_blob(doc, text(state, "/blob"))]),
    )
}

/// A complete envelope blob and the recipient state that opens it. The
/// recipient is the envelope's own unless `recipient` names another party.
fn open_inputs(doc: &Value, name: &str, recipient: Option<&str>) -> (Vec<u8>, OpenContext) {
    let base = format!("/{name}");
    let sender = text(doc, &format!("{base}/sender"));
    let recipient = recipient.unwrap_or_else(|| text(doc, &format!("{base}/recipient")));
    let outer_scheme_id = u32::from_be_bytes(array(doc, &format!("{base}/scheme_id")));
    let secrets = if outer_scheme_id == envelope::SCHEME_SIGNING {
        OpenSecrets::Rail {
            psk_id: array(doc, "/psk/psk_id"),
            psk_epoch: number(doc, "/psk/psk_epoch") as u32,
            psk: array(doc, "/psk/psk"),
        }
    } else {
        OpenSecrets::Custody {
            secp_secret_key: array(doc, &format!("/parties/{recipient}/secp/secret_key")),
            kem_secret_key: party_kem(doc, recipient).secret_key.clone(),
        }
    };
    let negotiation = text(doc, &format!("{base}/negotiation"));
    let party_number = |party: &str, field: &str| number(doc, &format!("/parties/{party}/{field}"));
    let ctx = OpenContext {
        outer_scheme_id,
        network: bytes(doc, "/inputs/network"),
        cube_id: number(doc, "/inputs/cube_id"),
        purpose: u8::from_be_bytes(array(doc, &format!("{base}/purpose"))),
        sender_subject_id: text(doc, &format!("/parties/{sender}/subject_id")).into(),
        sender_binding_id: pinned_binding(doc, sender).1,
        sender_role: party_number(sender, "role") as u8,
        sender_slh_public_key: party_slh_public_key(doc, sender),
        recipient_subject_id: text(doc, &format!("/parties/{recipient}/subject_id")).into(),
        recipient_binding_id: pinned_binding(doc, recipient).1,
        recipient_role: party_number(recipient, "role") as u8,
        recipient_key_epoch: party_number(recipient, "key_epoch") as u32,
        t: array(doc, &format!("/negotiation/{negotiation}/t")),
        request_id: text(doc, &format!("{base}/request_id")).into(),
        last_sequence: 0,
        accepted: None,
        historical: false,
        secrets,
    };
    (envelope_blob(doc, name), ctx)
}

/// The signed recovery request and the return writer's state.
fn recovery_inputs(doc: &Value) -> (Vec<u8>, RecoveryContext) {
    let base = "/lifecycle/recovery/request";
    let record = [
        bytes(doc, &format!("{base}/r")),
        bytes(doc, &format!("{base}/slh_sig")),
    ]
    .concat();
    let ctx = recovery_context(
        doc,
        text(doc, &format!("{base}/requester")),
        text(doc, &format!("{base}/return")),
    );
    (record, ctx)
}

fn recovery_context(doc: &Value, requester: &str, return_party: &str) -> RecoveryContext {
    let role = |party: &str| number(doc, &format!("/parties/{party}/role")) as u8;
    RecoveryContext {
        now: number(doc, "/lifecycle/recovery/request/now"),
        network: bytes(doc, "/inputs/network"),
        cube_id: number(doc, "/inputs/cube_id"),
        requester_binding_id: pinned_binding(doc, requester).1,
        requester_role: role(requester),
        requester_slh_public_key: party_slh_public_key(doc, requester),
        return_binding_id: pinned_binding(doc, return_party).1,
        return_role: role(return_party),
        return_kem_profile: number(doc, &format!("/parties/{return_party}/kem_profile")) as u16,
        artifact_blob_hash: array(doc, "/lifecycle/recovery/artifact/blob_hash"),
        persisted: None,
        consumed: false,
    }
}

/// A complete signed manifest by name.
fn manifest_bytes(doc: &Value, name: &str) -> Vec<u8> {
    [
        bytes(doc, &format!("/lifecycle/manifests/{name}/record")),
        bytes(doc, &format!("/lifecycle/manifests/{name}/slh_sig")),
    ]
    .concat()
}

fn manifest_inputs(doc: &Value, name: &str) -> (Vec<u8>, ManifestContext) {
    let base = format!("/lifecycle/manifests/{name}");
    let owner = text(doc, "/lifecycle/manifests/owner");
    let ctx = ManifestContext {
        network: bytes(doc, "/inputs/network"),
        cube_id: number(doc, "/inputs/cube_id"),
        owner_binding_id: pinned_binding(doc, owner).1,
        owner_role: number(doc, &format!("/parties/{owner}/role")) as u8,
        owner_slh_public_key: party_slh_public_key(doc, owner),
        blob: envelope_blob(doc, text(doc, &format!("{base}/blob"))),
        previous_manifest: at(doc, &format!("{base}/previous"))
            .as_str()
            .map(|previous| manifest_bytes(doc, previous)),
        checkpoint_revision: 0,
    };
    (manifest_bytes(doc, name), ctx)
}

/// The signed rotation record, the new party and the peer's pinned state.
fn rotation_inputs(doc: &Value) -> (Vec<u8>, String, RotationContext) {
    let base = "/lifecycle/rotation";
    let record = [
        bytes(doc, &format!("{base}/message")),
        bytes(doc, &format!("{base}/old_slh_sig")),
        bytes(doc, &format!("{base}/new_slh_sig")),
    ]
    .concat();
    let (old_binding, old_binding_id) = pinned_binding(doc, text(doc, &format!("{base}/old")));
    let ctx = RotationContext {
        network: bytes(doc, "/inputs/network"),
        cube_id: number(doc, "/inputs/cube_id"),
        old_binding,
        old_binding_id,
        last_rotation_sequence: 0,
    };
    (record, text(doc, &format!("{base}/new")).to_string(), ctx)
}

/// Regenerates a seed-derived party's keys (section 6.1) and requires them
/// to equal its pinned binding. `context` overrides the recorded derivation
/// inputs, as a restore with the wrong seed, Cube, subject, role or epoch.
fn restore_keys(doc: &Value, party: &str, context: Option<&Value>) -> Result<(), Reject> {
    let base = party_pointer(party);
    let given = |key: &str| context.and_then(|context| context.get(key));
    let seed: [u8; 64] = given("seed").map_or_else(
        || array(doc, &format!("{base}/custody_derivation/seed")),
        value_bytes,
    );
    let field =
        |key: &str| given(key).map_or_else(|| number(doc, &format!("{base}/{key}")), value_u64);
    let subject_id = given("subject_id").map_or_else(
        || text(doc, &format!("{base}/subject_id")),
        |value| value.as_str().expect("text override"),
    );
    let cube_id = given("cube_id").map_or_else(|| number(doc, "/inputs/cube_id"), value_u64);
    let custody = envelope::derive_custody(
        &seed,
        &bytes(doc, "/inputs/network"),
        cube_id,
        subject_id.as_bytes(),
        field("role") as u8,
        field("key_epoch") as u32,
    );
    let (pinned, _) = pinned_binding(doc, party);
    // The secp key is the cheap half: a wrong context is refused before any
    // McEliece key generation.
    if pinned.secp_public_key != custody.secp_public_key {
        return Err(Reject::KeyMismatch);
    }
    let seeds = |k: usize| -> [u8; slh::N] {
        custody.slh_seeds[k * slh::N..(k + 1) * slh::N]
            .try_into()
            .expect("32 bytes")
    };
    let keys = slh::KeyPair::from_seeds(&seeds(0), &seeds(1), &seeds(2));
    let kem = vectors::kem_keypair(&custody.delta);
    lifecycle::check_regenerated_keys(
        &pinned,
        &keys.public(),
        &custody.secp_public_key,
        &kem.public_key,
    )
}

fn apply_splices(target: &mut Vec<u8>, case: &Value) {
    for splice in at(case, "/splices").as_array().expect("splices array") {
        let offset = number(splice, "/offset") as usize;
        let delete = number(splice, "/delete") as usize;
        target.splice(offset..offset + delete, bytes(splice, "/insert"));
    }
}

/// Context overrides of a negative case, without the selectors that choose
/// what is verified rather than how.
fn overrides<'a>(
    case: &'a Value,
    selectors: &'a [&str],
) -> impl Iterator<Item = (&'a str, &'a Value)> {
    at(case, "/context")
        .as_object()
        .expect("context object")
        .iter()
        .filter(move |(key, _)| !selectors.contains(&key.as_str()))
        .map(|(key, value)| (key.as_str(), value))
}

fn selector<'a>(case: &'a Value, key: &str) -> Option<&'a str> {
    case.pointer(&format!("/context/{key}"))
        .and_then(Value::as_str)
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
    let (mut blob, mut ctx) = open_inputs(doc, text(case, "/target"), selector(case, "recipient"));
    apply_splices(&mut blob, case);
    for (key, value) in overrides(case, &["recipient"]) {
        match (key, &mut ctx.secrets) {
            ("outer_scheme_id", _) => ctx.outer_scheme_id = u32::from_be_bytes(value_bytes(value)),
            ("purpose", _) => ctx.purpose = u8::from_be_bytes(value_bytes(value)),
            ("last_sequence", _) => ctx.last_sequence = value_u64(value),
            ("sender_role", _) => ctx.sender_role = value_u64(value) as u8,
            ("recipient_role", _) => ctx.recipient_role = value_u64(value) as u8,
            ("request_id", _) => ctx.request_id = value.as_str().expect("text").into(),
            ("sender_slh_public_key", _) => ctx.sender_slh_public_key = value_bytes(value),
            ("accepted", _) => ctx.accepted = Some(accepted_state(doc, value)),
            ("psk", OpenSecrets::Rail { psk, .. }) => *psk = value_bytes(value),
            ("psk_epoch", OpenSecrets::Rail { psk_epoch, .. }) => {
                *psk_epoch = value_u64(value) as u32
            }
            ("kem_delta", OpenSecrets::Custody { kem_secret_key, .. }) => {
                *kem_secret_key = vectors::kem_keypair(&value_bytes(value)).secret_key.clone()
            }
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
    match selector(case, "record") {
        Some("initiator") => apply_splices(&mut initiator, case),
        Some("responder") => apply_splices(&mut responder, case),
        other => assert!(
            other.is_none() && at(case, "/splices").as_array().expect("array").is_empty(),
            "negotiation splices need context.record"
        ),
    }
    for (key, value) in overrides(case, &["record"]) {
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

fn run_recovery_negative(doc: &Value, case: &Value) -> Result<(), Reject> {
    let (mut record, _) = recovery_inputs(doc);
    apply_splices(&mut record, case);
    let base = "/lifecycle/recovery/request";
    let mut ctx = recovery_context(
        doc,
        selector(case, "requester").unwrap_or_else(|| text(doc, &format!("{base}/requester"))),
        selector(case, "return").unwrap_or_else(|| text(doc, &format!("{base}/return"))),
    );
    for (key, value) in overrides(case, &["requester", "return"]) {
        match key {
            "now" => ctx.now = value_u64(value),
            "artifact_blob_hash" => ctx.artifact_blob_hash = value_bytes(value),
            "persisted" => ctx.persisted = Some(value_bytes(value)),
            "consumed" => ctx.consumed = value.as_bool().expect("boolean override"),
            _ => panic!("unknown recovery context override {}", key),
        }
    }
    lifecycle::verify_recovery_request(&record, &ctx).map(drop)
}

fn run_manifest_negative(doc: &Value, case: &Value, name: &str) -> Result<(), Reject> {
    let (mut manifest, mut ctx) = manifest_inputs(doc, name);
    apply_splices(&mut manifest, case);
    for (key, value) in overrides(case, &[]) {
        match key {
            "owner" => {
                let owner = value.as_str().expect("party override");
                ctx.owner_role = number(doc, &format!("/parties/{owner}/role")) as u8;
                ctx.owner_binding_id = pinned_binding(doc, owner).1;
                ctx.owner_slh_public_key = party_slh_public_key(doc, owner);
            }
            "owner_binding_id" => ctx.owner_binding_id = value_bytes(value),
            "blob" => ctx.blob = envelope_blob(doc, value.as_str().expect("envelope override")),
            "previous" => {
                ctx.previous_manifest = value.as_str().map(|previous| manifest_bytes(doc, previous))
            }
            "checkpoint_revision" => ctx.checkpoint_revision = value_u64(value),
            _ => panic!("unknown manifest context override {}", key),
        }
    }
    lifecycle::verify_manifest(&manifest, &ctx).map(drop)
}

fn run_rotation_negative(doc: &Value, case: &Value) -> Result<(), Reject> {
    let (mut record, mut new_party, mut ctx) = rotation_inputs(doc);
    apply_splices(&mut record, case);
    for (key, value) in overrides(case, &[]) {
        match key {
            "new" => new_party = value.as_str().expect("party override").to_string(),
            "old" => {
                // The record still names the recorded old binding ID.
                ctx.old_binding = pinned_binding(doc, value.as_str().expect("party override")).0
            }
            "cube_id" => ctx.cube_id = value_u64(value),
            "last_rotation_sequence" => ctx.last_rotation_sequence = value_u64(value),
            _ => panic!("unknown rotation context override {}", key),
        }
    }
    lifecycle::verify_rotation(&record, &party_bundle(doc, &new_party), &ctx).map(drop)
}

fn run_negative(doc: &Value, case: &Value) -> Result<(), Reject> {
    let target = text(case, "/target");
    if let Some(name) = target.strip_prefix("negotiation.") {
        run_negotiation_negative(doc, case, name)
    } else if let Some(party) = target.strip_prefix("binding.") {
        assert_eq!(overrides(case, &[]).count(), 0, "bundles take no context");
        let mut bundle = party_bundle(doc, party);
        apply_splices(&mut bundle, case);
        envelope::verify_bundle(&bundle).map(drop)
    } else if let Some(name) = target.strip_prefix("manifest.") {
        run_manifest_negative(doc, case, name)
    } else if let Some(party) = target.strip_prefix("restore.") {
        restore_keys(doc, party, Some(at(case, "/context")))
    } else if target == "recovery.request" {
        run_recovery_negative(doc, case)
    } else if target == "rotation" {
        run_rotation_negative(doc, case)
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

fn names<'a>(doc: &'a Value, pointer: &str) -> Vec<&'a str> {
    at(doc, pointer)
        .as_array()
        .expect("array of names")
        .iter()
        .map(|name| name.as_str().expect("name"))
        .collect()
}

#[test]
fn pq_kat_positive_vectors_verify() {
    let doc = load();
    let network = bytes(&doc, "/inputs/network");
    let cube_id = number(&doc, "/inputs/cube_id");

    let parties = at(&doc, "/parties").as_object().expect("parties object");
    assert_eq!(parties.len(), 6);
    for (party, recorded) in parties {
        let base = party_pointer(party);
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
        assert_eq!(
            u64::from(binding.key_epoch),
            number(&doc, &format!("{base}/key_epoch"))
        );
        assert_eq!(binding.slh_public_key, keys.public());

        // Seeded Classic McEliece key generation (section 6.1).
        if binding.kem_profile == 1 {
            let kem = party_kem(&doc, party);
            let field = |name: &str| text(&doc, &format!("{base}/kem/{name}"));
            let count = |name: &str| number(&doc, &format!("{base}/kem/{name}"));
            assert_eq!(field("parameter_set"), mceliece::MCELIECE_8192128.name);
            assert_eq!(count("keygen_attempts"), u64::from(kem.attempts));
            assert_eq!(field("accepted_delta"), hex(&kem.secret_key[..32]));
            assert_eq!(count("public_key_len"), kem.public_key.len() as u64);
            assert_eq!(kem.public_key.len(), envelope::KEM_PUBLIC_KEY_LEN);
            assert_eq!(
                field("public_key_sha256"),
                hex(&Sha256::digest(&kem.public_key))
            );
            assert_eq!(
                field("public_key_hash"),
                hex(&envelope::kem_public_key_hash(&kem.public_key))
            );
            assert_eq!(count("secret_key_len"), 14_120);
            assert_eq!(kem.secret_key.len(), 14_120);
            assert_eq!(
                field("secret_key_sha256"),
                hex(&Sha256::digest(&kem.secret_key))
            );
            assert_eq!(
                hex(&envelope::secp_public_key(&array(
                    &doc,
                    &format!("{base}/secp/secret_key")
                ))),
                text(&doc, &format!("{base}/secp/public_key"))
            );
            assert_eq!(
                hex(&binding.secp_public_key),
                text(&doc, &format!("{base}/secp/public_key"))
            );
        }

        // Seed-derived custody material (section 6.1).
        if recorded.get("custody_derivation").is_none() {
            assert_eq!(binding.derivation_profile, 2, "{party}");
            continue;
        }
        assert_eq!(binding.derivation_profile, 1, "{party}");
        let custody = envelope::derive_custody(
            &array(&doc, &format!("{base}/custody_derivation/seed")),
            &network,
            cube_id,
            &binding.subject_id,
            binding.role,
            binding.key_epoch,
        );
        let derived = |field: &str| text(&doc, &format!("{base}/custody_derivation/{field}"));
        assert_eq!(hex(&custody.d), derived("d"));
        assert_eq!(hex(&custody.root), derived("root"));
        assert_eq!(hex(&custody.delta), derived("delta"));
        assert_eq!(derived("delta"), text(&doc, &format!("{base}/kem/delta")));
        assert_eq!(
            u64::from(custody.secp_candidate_index),
            number(
                &doc,
                &format!("{base}/custody_derivation/secp_candidate_index")
            )
        );
        assert_eq!(hex(&custody.secp_secret_key), derived("secp_secret_key"));
        assert_eq!(
            derived("secp_secret_key"),
            text(&doc, &format!("{base}/secp/secret_key"))
        );
        assert_eq!(hex(&custody.secp_public_key), derived("secp_public_key"));
        assert_eq!(hex(&custody.slh_seeds), derived("slh_seeds"));
        assert_eq!(
            hex(&custody.slh_seeds),
            ["sk_seed", "sk_prf", "pk_seed"]
                .iter()
                .map(|seed| text(&doc, &format!("{base}/slh/{seed}")))
                .collect::<String>()
        );
        assert_eq!(restore_keys(&doc, party, None), Ok(()), "{party}");
    }
    // Different epochs, roles and subjects derive different keys.
    let deltas: std::collections::BTreeSet<&str> = parties
        .keys()
        .filter_map(|party| doc.pointer(&format!("/parties/{party}/kem/delta")))
        .map(|delta| delta.as_str().expect("hex"))
        .collect();
    assert_eq!(deltas.len(), 4);

    let negotiations = at(&doc, "/negotiation").as_object().expect("object");
    assert_eq!(negotiations.len(), 4);
    for name in negotiations.keys() {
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

    let envelopes = names(&doc, "/envelopes");
    assert_eq!(envelopes.len(), 4);
    for name in envelopes {
        let (blob, ctx) = open_inputs(&doc, name, None);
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

        // The Classic McEliece encapsulation inside a custody envelope: the
        // seeded FixedWeight, Encode, the session key and decapsulation.
        if ctx.outer_scheme_id != envelope::SCHEME_CUSTODY {
            continue;
        }
        let params = &mceliece::MCELIECE_8192128;
        let kem = party_kem(&doc, text(&doc, &format!("/{name}/recipient")));
        let recorded = |field: &str| bytes(&doc, &format!("/{name}/kem/{field}"));
        let seeded = vectors::encapsulate(
            &kem.public_key,
            &array(&doc, &format!("/{name}/kem/encaps_seed")),
        );
        assert_eq!(seeded.error, recorded("error_vector"), "{name}");
        assert_eq!(seeded.ciphertext, recorded("ciphertext"), "{name}");
        assert_eq!(seeded.shared_secret[..], recorded("shared_secret")[..]);
        let from_error = params.encaps_with_error(&kem.public_key, recorded("error_vector"));
        assert_eq!(from_error.ciphertext, seeded.ciphertext, "{name}");
        assert_eq!(from_error.shared_secret, seeded.shared_secret, "{name}");
        assert_eq!(
            params.decaps(&kem.secret_key, &seeded.ciphertext),
            seeded.shared_secret,
            "{name}"
        );
        let m = bytes(&doc, &format!("/{name}/m"));
        assert_eq!(
            m[2..2 + envelope::KEM_CIPHERTEXT_LEN],
            seeded.ciphertext[..],
            "{name}"
        );
    }
}

fn rail_state(receiver: &RailReceiver) -> Value {
    serde_json::json!({
        "last_sequence": receiver.last_sequence,
        "cached_blob_sha512": receiver.cache.as_ref().map(|(hash, _, _)| hex(hash)),
        "cached_context_sha512": receiver.cache.as_ref().map(|(_, ctx, _)| hex(ctx)),
        "cached_result": receiver.cache.as_ref().map(|(_, _, result)| hex(result)),
    })
}

fn rail_receiver(state: &Value) -> RailReceiver {
    let field = |name: &str| state.get(name).and_then(Value::as_str).map(unhex);
    let cache = match (
        field("cached_blob_sha512"),
        field("cached_context_sha512"),
        field("cached_result"),
    ) {
        (Some(hash), Some(ctx), Some(result)) => Some((
            hash.try_into().expect("64-byte hash"),
            ctx.try_into().expect("64-byte context hash"),
            result,
        )),
        (None, None, None) => None,
        _ => panic!("incomplete persisted rail cache state: {}", state),
    };
    RailReceiver {
        last_sequence: number(state, "/last_sequence"),
        cache,
    }
}

fn custody_state(store: &CustodyStore) -> Value {
    let (revision, hash) = store.accepted.expect("a committed revision");
    serde_json::json!({ "revision": revision, "blob_sha512": hex(&hash) })
}

/// Recovery request and return, manifests, rotation, restart, flag rollback
/// and historical restore (spec sections 5.1, 6.2, 7 and 8).
#[test]
fn pq_kat_lifecycle_vectors_verify() {
    let doc = load();

    // Recovery: the writer verifies the request, the return device opens the
    // reply for that request and checks the key against the exact artifact.
    let (record, recovery_ctx) = recovery_inputs(&doc);
    let request =
        lifecycle::verify_recovery_request(&record, &recovery_ctx).expect("request verifies");
    let base = "/lifecycle/recovery";
    assert_eq!(
        hex(&envelope::h(&[&bytes(&doc, &format!("{base}/request/r"))])),
        text(&doc, &format!("{base}/request/r_sha512"))
    );
    assert_eq!(
        request.request_id,
        text(&doc, &format!("{base}/request/request_id")).as_bytes()
    );
    assert_eq!(
        request.expires_at,
        number(&doc, &format!("{base}/request/expires_at"))
    );
    let artifact = bytes(&doc, &format!("{base}/artifact/blob"));
    assert_eq!(envelope::h(&[&artifact]), request.artifact_blob_hash);
    let return_name = text(&doc, &format!("{base}/return_envelope"));
    let (return_blob, return_ctx) = open_inputs(&doc, return_name, None);
    assert_eq!(return_ctx.request_id, request.request_id);
    assert_eq!(return_ctx.recipient_binding_id, request.return_binding_id);
    assert_eq!(
        return_ctx.sender_binding_id,
        pinned_binding(&doc, text(&doc, &format!("{base}/request/writer"))).1
    );
    let returned_key = envelope::open(&return_blob, &return_ctx).expect("return opens");
    assert_eq!(returned_key.len(), 32);
    assert_eq!(
        envelope::aes_open(&returned_key, &artifact[..12], &artifact[12..], &[]),
        Ok(bytes(&doc, &format!("{base}/artifact/payload")))
    );
    // Once answered, the same request is refused.
    let consumed = RecoveryContext {
        persisted: Some(envelope::h(&[&bytes(&doc, &format!("{base}/request/r"))])),
        consumed: true,
        ..recovery_ctx.clone()
    };
    assert_eq!(
        lifecycle::verify_recovery_request(&record, &consumed),
        Err(Reject::RequestInvalid)
    );

    // Manifest chain over both revisions of the durable object.
    for (name, revision) in [("custody_xpub", 1), ("custody_xpub_rev2", 2)] {
        let (manifest, ctx) = manifest_inputs(&doc, name);
        let parsed = lifecycle::verify_manifest(&manifest, &ctx).expect("manifest verifies");
        assert_eq!(parsed.revision, revision, "{name}");
        assert_eq!(parsed.blob_hash, envelope::h(&[&ctx.blob]), "{name}");
        assert_eq!(
            hex(&envelope::h(&[&manifest])),
            text(
                &doc,
                &format!("/lifecycle/manifests/{name}/manifest_sha512")
            )
        );
    }

    // Rotation: both keys sign, the new bundle verifies, the epoch advances,
    // and the re-sealed revision names the new binding.
    let (rotation, new_party, rotation_ctx) = rotation_inputs(&doc);
    let (new_binding, new_binding_id) =
        lifecycle::verify_rotation(&rotation, &party_bundle(&doc, &new_party), &rotation_ctx)
            .expect("rotation verifies");
    assert_eq!(new_binding_id, pinned_binding(&doc, &new_party).1);
    assert_eq!(
        new_binding.key_epoch,
        rotation_ctx.old_binding.key_epoch + 1
    );
    let (_, resealed_ctx) = open_inputs(&doc, "custody_xpub_rev2", None);
    assert_eq!(resealed_ctx.recipient_binding_id, new_binding_id);
    assert_eq!(
        text(&doc, "/custody_xpub/plaintext"),
        text(&doc, "/custody_xpub_rev2/plaintext")
    );

    // Restart: the rail receiver and the custody store continue from the
    // persisted snapshot alone.
    let mut receiver = RailReceiver::default();
    for step in at(&doc, "/lifecycle/restart/rail")
        .as_array()
        .expect("steps")
    {
        match text(step, "/op") {
            "receive" => {
                let name = text(step, "/blob");
                let (blob, mut ctx) = open_inputs(&doc, name, None);
                if let Some(overrides) = step.get("context").and_then(Value::as_object) {
                    for (key, value) in overrides {
                        match key.as_str() {
                            "purpose" => ctx.purpose = u8::from_be_bytes(value_bytes(value)),
                            "request_id" => ctx.request_id = value.as_str().expect("text").into(),
                            other => panic!("unknown rail context override {}", other),
                        }
                    }
                }
                let outcome = match receiver.receive(&blob, &ctx) {
                    Ok(Received::Fresh(plaintext)) => {
                        assert_eq!(hex(&plaintext), text(&doc, &format!("/{name}/plaintext")));
                        "FRESH"
                    }
                    Ok(Received::Cached(plaintext)) => {
                        assert_eq!(hex(&plaintext), text(&doc, &format!("/{name}/plaintext")));
                        "CACHED"
                    }
                    Err(reject) => reject.code(),
                };
                assert_eq!(outcome, text(step, "/expected"), "rail step {step}");
            }
            "restart" => {
                assert_eq!(&rail_state(&receiver), at(step, "/state"));
                receiver = rail_receiver(at(step, "/state"));
            }
            "lose_cache" => receiver = rail_receiver(at(step, "/state")),
            other => panic!("unknown rail step {}", other),
        }
    }
    let mut store = CustodyStore::default();
    for step in at(&doc, "/lifecycle/restart/custody")
        .as_array()
        .expect("steps")
    {
        match text(step, "/op") {
            "commit" => {
                let (blob, ctx) = open_inputs(&doc, text(step, "/blob"), None);
                let outcome = match store.commit(&blob, &ctx) {
                    Ok(Committed::New) => "COMMITTED",
                    Ok(Committed::Already) => "ALREADY_COMMITTED",
                    Err(reject) => reject.code(),
                };
                assert_eq!(outcome, text(step, "/expected"), "custody step {step}");
            }
            "restart" => {
                assert_eq!(&custody_state(&store), at(step, "/state"));
                store = CustodyStore {
                    accepted: Some((
                        number(step, "/state/revision"),
                        array(step, "/state/blob_sha512"),
                    )),
                };
            }
            "historical_read" => {
                let (blob, ctx) = open_inputs(&doc, text(step, "/blob"), None);
                let ctx = OpenContext {
                    accepted: store.accepted,
                    historical: true,
                    ..ctx
                };
                let outcome = envelope::open(&blob, &ctx).map_or_else(Reject::code, |_| "OK");
                assert_eq!(outcome, text(step, "/expected"), "custody step {step}");
            }
            other => panic!("unknown custody step {}", other),
        }
    }

    // Flag rollback: reads survive, writes stop, the floor never drops.
    let cases = at(&doc, "/lifecycle/flag_rollback/cases")
        .as_array()
        .expect("cases");
    assert!(cases.len() >= 15);
    for case in cases {
        let flag = |name: &str| at(case, &format!("/flags/{name}")).as_bool();
        let flags = Flags {
            desktop_build: flag("desktop_build").expect("boolean"),
            account_feature: flag("account_feature"),
            api_deployment: flag("api_deployment").expect("boolean"),
            mobile_build: flag("mobile_build").expect("boolean"),
            rollout_approved: flag("rollout_approved").expect("boolean"),
        };
        let operation = Operation::parse(text(case, "/operation")).expect("known operation");
        let v2_floor = at(case, "/v2_floor").as_bool().expect("boolean");
        let outcome =
            lifecycle::gate(operation, flags, v2_floor).map_or_else(Reject::code, |_| "OK");
        assert_eq!(
            outcome,
            text(case, "/expected"),
            "flag case {}",
            text(case, "/name")
        );
    }

    // Historical restore from the seed and the public recovery backup.
    let base = "/lifecycle/historical_restore";
    let party = text(&doc, &format!("{base}/party"));
    assert_eq!(restore_keys(&doc, party, None), Ok(()));
    let negotiation = text(&doc, &format!("{base}/negotiation"));
    let (initiator, responder, live) = negotiation_inputs(&doc, negotiation);
    let at_restore = NegotiationContext {
        now: number(&doc, &format!("{base}/now")),
        ..live
    };
    assert_eq!(
        envelope::verify_negotiation(&initiator, &responder, &at_restore),
        Err(Reject::CapabilityInvalid),
        "a stored receipt is not a live negotiation"
    );
    let receipt = NegotiationContext {
        historical: true,
        ..at_restore
    };
    let t = envelope::verify_negotiation(&initiator, &responder, &receipt)
        .expect("stored receipt verifies");
    let (manifest, manifest_ctx) = manifest_inputs(&doc, text(&doc, &format!("{base}/manifest")));
    let manifest = lifecycle::verify_manifest(&manifest, &manifest_ctx).expect("manifest verifies");
    assert_eq!(manifest.t, t);
    let name = text(&doc, &format!("{base}/envelope"));
    let (blob, ctx) = open_inputs(&doc, name, None);
    assert_eq!(ctx.t, t);
    let ctx = OpenContext {
        accepted: Some(accepted_state(&doc, at(&doc, &format!("{base}/accepted")))),
        ..ctx
    };
    assert_eq!(envelope::open(&blob, &ctx), Err(Reject::Rollback));
    let historical = OpenContext {
        historical: true,
        ..ctx
    };
    assert_eq!(
        envelope::open(&blob, &historical).map(|plaintext| hex(&plaintext)),
        Ok(text(&doc, &format!("{base}/plaintext")).to_string())
    );
}

#[test]
fn pq_kat_negative_vectors_are_rejected() {
    let doc = load();
    let cases = at(&doc, "/negative").as_array().expect("negative array");
    assert!(cases.len() >= 250, "only {} negative vectors", cases.len());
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
    // Every envelope is refused, intact, by a caller expecting another
    // purpose (section 5.2), and that refusal is an authentication failure.
    for target in ["rail_request", "custody_xpub", "recovery_return"] {
        let name = format!("{target}_expected_purpose_other");
        let case = cases
            .iter()
            .find(|case| text(case, "/name") == name)
            .unwrap_or_else(|| panic!("no negative vector {}", name));
        assert_eq!(at(case, "/splices").as_array().map(Vec::len), Some(0));
        assert_ne!(
            text(case, "/context/purpose"),
            text(&doc, &format!("/{target}/purpose"))
        );
        assert_eq!(text(case, "/expected"), Reject::AuthFailed.code());
    }
    // Every lifecycle record and state rule has negative coverage.
    for prefix in [
        "recovery_request_",
        "recovery_return_",
        "manifest_",
        "rotation_",
        "restore_",
        "custody_xpub_rollback_",
    ] {
        assert!(
            names.iter().any(|name| name.starts_with(prefix)),
            "no negative vector for {}",
            prefix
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
#[ignore = "23 SLH-DSA signatures; run with --release -- --include-ignored"]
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

fn counting_entropy() -> [u8; 48] {
    let mut entropy = [0u8; 48];
    entropy
        .iter_mut()
        .enumerate()
        .for_each(|(i, b)| *b = i as u8);
    entropy
}

/// FIPS 202 answers for the empty message pin the test-only sponge.
#[test]
fn pq_kat_shake_matches_fips_202() {
    assert_eq!(
        hex(&keccak::shake128(&[], 32)),
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
    );
    assert_eq!(
        hex(&keccak::shake256(&[], 32)),
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
    );
    // A multi-block squeeze equals the concatenation of two shorter ones.
    let mut shake = keccak::Shake::shake256();
    shake.absorb(&[0xa3; 200]);
    let mut split = [0u8; 300];
    let (head, tail) = split.split_at_mut(137);
    shake.squeeze(head);
    shake.squeeze(tail);
    assert_eq!(split[..], keccak::shake256(&[&[0xa3; 200]], 300)[..]);
}

/// Replays the NIST `PQCkemKAT_19888_shake.rsp` response of FrodoKEM-640-SHAKE
/// (100 counts) and checks its SHA-256. The digest is the one the Cloudflare
/// `circl` v1.6.3 test `kem/frodo/kat_test.go` pins for the Microsoft
/// PQCrypto-LWEKE reference file. FrodoKEM-1344 runs the same code with other
/// constants, so this is the published answer that anchors the fallback
/// benchmark.
#[test]
#[ignore = "300 FrodoKEM-640 operations; run with --release -- --include-ignored"]
fn pq_kat_frodo640_matches_nist_digest() {
    let params = &frodo::FRODO_640_SHAKE;
    let mut resp = format!("# {}\n\n", params.name);
    let mut outer = KatDrbg::new(&counting_entropy());
    for count in 0..100 {
        let mut seed = [0u8; 48];
        outer.fill(&mut seed);
        let mut drbg = KatDrbg::new(&seed);
        let mut keygen_seed = vec![0u8; params.keygen_seed_len()];
        drbg.fill(&mut keygen_seed);
        let (pk, sk) = params.keygen(&keygen_seed);
        let mut mu = vec![0u8; params.encaps_seed_len()];
        drbg.fill(&mut mu);
        let (ct, ss) = params.encaps(&pk, &mu);
        assert_eq!(params.decaps(&sk, &ct), ss);

        let upper = |bytes: &[u8]| hex(bytes).to_uppercase();
        writeln!(resp, "count = {count}").unwrap();
        writeln!(resp, "seed = {}", upper(&seed)).unwrap();
        writeln!(resp, "pk = {}", upper(&pk)).unwrap();
        writeln!(resp, "sk = {}", upper(&sk)).unwrap();
        writeln!(resp, "ct = {}", upper(&ct)).unwrap();
        writeln!(resp, "ss = {}\n", upper(&ss)).unwrap();
    }
    assert_eq!(
        hex(&Sha256::digest(resp.as_bytes())),
        "604a10cfc871dfaed9cb5b057c644ab03b16852cea7f39bc7f9831513b5b1cfa"
    );
}

/// FrodoKEM-1344 has no published answer available offline. Check what can be
/// checked: the specified sizes, a round trip and implicit rejection.
#[test]
#[ignore = "FrodoKEM-1344 matrix work; run with --release -- --include-ignored"]
fn pq_kat_frodo1344_round_trips_at_specified_sizes() {
    for params in [&frodo::FRODO_1344_SHAKE, &frodo::FRODO_1344_AES] {
        assert_eq!(params.public_key_len(), 21_520, "{}", params.name);
        assert_eq!(params.secret_key_len(), 43_088, "{}", params.name);
        assert_eq!(params.ciphertext_len(), 21_632, "{}", params.name);
        assert_eq!(params.shared_secret_len(), 32, "{}", params.name);
        let (pk, sk) = params.keygen(&vec![0x31; params.keygen_seed_len()]);
        assert_eq!((pk.len(), sk.len()), (21_520, 43_088));
        let (mut ct, ss) = params.encaps(&pk, &vec![0x32; params.encaps_seed_len()]);
        assert_eq!(ct.len(), 21_632);
        assert_eq!(params.decaps(&sk, &ct), ss, "{}", params.name);
        ct[0] ^= 0x80;
        assert_ne!(params.decaps(&sk, &ct), ss, "{}", params.name);
    }
}

/// Self-consistency of the test-only Classic McEliece code for each
/// benchmarked parameter set: specified sizes, seeded key generation being a
/// function of delta, a round trip, and implicit rejection.
#[test]
#[ignore = "three McEliece key generations; run with --release -- --include-ignored"]
fn pq_kat_mceliece_round_trips_at_specified_sizes() {
    let sets = [
        (&mceliece::MCELIECE_348864F, 261_120, 6_492, 96),
        (&mceliece::MCELIECE_6960119F, 1_047_319, 13_948, 194),
        (&mceliece::MCELIECE_8192128, 1_357_824, 14_120, 208),
    ];
    for (params, public_len, secret_len, ciphertext_len) in sets {
        assert_eq!(params.public_key_len(), public_len, "{}", params.name);
        assert_eq!(params.secret_key_len(), secret_len, "{}", params.name);
        assert_eq!(params.ciphertext_len(), ciphertext_len, "{}", params.name);
        let keys = params.seeded_keygen(&[0x21; 32]);
        assert_eq!(keys.public_key.len(), public_len);
        assert_eq!(keys.secret_key.len(), secret_len);
        let mut stream = keccak::Shake::shake256();
        stream.absorb(b"pq_kat round trip");
        let sealed = params.encaps(&keys.public_key, &mut |out| stream.squeeze(out));
        assert_eq!(sealed.ciphertext.len(), ciphertext_len);
        assert_eq!(
            params.decaps(&keys.secret_key, &sealed.ciphertext),
            sealed.shared_secret,
            "{}",
            params.name
        );
        let mut tampered = sealed.ciphertext.clone();
        tampered[0] ^= 1;
        let rejected = params.decaps(&keys.secret_key, &tampered);
        assert_ne!(rejected, sealed.shared_secret, "{}", params.name);
        assert_eq!(rejected, params.decaps(&keys.secret_key, &tampered));
        println!("{}: accepted after {} seed(s)", params.name, keys.attempts);
    }
}

/// Reproduces count = 0 of the pinned PQClean/PQClean (`0586a824fc0d49df0b6b6e9179d8d15d06d0974f`,
/// `SUPERCOP-20221025`) `nistkat-sha256` digests for all three benchmarked Classic McEliece
/// parameter sets (`test/crypto_kem/nistkat.c`, uppercase hex, newline-terminated fields).
#[test]
#[ignore = "three McEliece NIST KAT generations; run with --release -- --include-ignored"]
fn pq_kat_mceliece_matches_pqclean_nistkat_digests() {
    let cases = [
        (
            &mceliece::MCELIECE_348864F,
            "9b17b21becc1d3acf9df0a6d87875790259c075abeb50f97ea254c8d29395a41",
        ),
        (
            &mceliece::MCELIECE_6960119F,
            "9a586a40d1af4819efb3f7343a05c260bd27d7e5d450945fee0ace5593761c3b",
        ),
        (
            &mceliece::MCELIECE_8192128,
            "cbe9b802465df7a7b3a59a08d3bd3ea603b6277532c15f89418b8d0d6508ee24",
        ),
    ];
    for (params, expected_sha256) in cases {
        let mut outer = KatDrbg::new(&counting_entropy());
        let mut seed = [0u8; 48];
        outer.fill(&mut seed);
        let mut drbg = KatDrbg::new(&seed);
        let mut delta = [0u8; 32];
        drbg.fill(&mut delta);
        let keys = params.seeded_keygen(&delta);
        let sealed = params.encaps(&keys.public_key, &mut |out| drbg.fill(out));
        assert_eq!(
            params.decaps(&keys.secret_key, &sealed.ciphertext),
            sealed.shared_secret,
            "{}",
            params.name
        );

        let upper = |b: &[u8]| hex(b).to_uppercase();
        let mut rsp = String::new();
        writeln!(rsp, "count = 0").unwrap();
        writeln!(rsp, "seed = {}", upper(&seed)).unwrap();
        writeln!(rsp, "pk = {}", upper(&keys.public_key)).unwrap();
        writeln!(rsp, "sk = {}", upper(&keys.secret_key)).unwrap();
        writeln!(rsp, "ct = {}", upper(&sealed.ciphertext)).unwrap();
        writeln!(rsp, "ss = {}", upper(&sealed.shared_secret)).unwrap();
        assert_eq!(
            hex(&Sha256::digest(rsp.as_bytes())),
            expected_sha256,
            "{} PQClean nistkat-sha256 mismatch (attempts={})",
            params.name,
            keys.attempts
        );
    }
}
