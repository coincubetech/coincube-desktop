//! Builds the `docs/testdata/pq_envelope_v2_kat.json` fixture and runs its
//! negative vectors. Used by the `pq_kat` test and the `pq_kat_gen` example.

use super::codec::{from_hex, h, label, synthetic, to_hex};
use super::envelope::*;
use super::slh_dsa;
use miniscript::bitcoin::secp256k1::{PublicKey, SecretKey};
use serde_json::{json, Value};
use std::convert::TryInto;

pub const FIXTURE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../docs/testdata/pq_envelope_v2_kat.json"
);
pub const SCHEMA: &str = "coincube-pq-envelope-v2-kat/1";

pub const CUBE_ID: u64 = 42;
pub const NOW: u64 = 1_800_000_000;
pub const DESKTOP: &str = "desktop-qa";
pub const SIGNER: &str = "signer-qa";
pub const OWNER: &str = "owner-qa";
pub const REQUEST_ID: &str = "req-qa-0001";

/// How signatures are obtained while building the fixture.
pub enum Signatures<'a> {
    /// Compute every SLH-DSA signature (deterministic mode). Slow in debug.
    Fresh,
    /// Reuse the fixture's signatures, after verifying each one against the
    /// regenerated key and message. Everything else is recomputed.
    VerifiedFrom(&'a Value),
}

impl Signatures<'_> {
    fn sign(&self, name: &str, msg: &[u8], sk: &[u8; 128], pk: &[u8; 64]) -> Vec<u8> {
        match self {
            Signatures::Fresh => slh_dsa::sign_deterministic(msg, sk),
            Signatures::VerifiedFrom(fx) => {
                let sig = fixture_signature(fx, name);
                assert!(
                    slh_dsa::verify(msg, &sig, pk),
                    "fixture signature {} does not verify over the regenerated message",
                    name
                );
                sig
            }
        }
    }
}

fn hexv(fx: &Value, ptr: &str) -> Vec<u8> {
    let s = fx
        .pointer(ptr)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("fixture field {} missing", ptr));
    from_hex(s).unwrap_or_else(|e| panic!("fixture field {}: {}", ptr, e))
}

fn fixture_signature(fx: &Value, name: &str) -> Vec<u8> {
    match name {
        "binding/desktop-qa" => hexv(fx, "/bindings/desktop-qa/slh_signature"),
        "binding/signer-qa" => hexv(fx, "/bindings/signer-qa/slh_signature"),
        "binding/owner-qa" => hexv(fx, "/bindings/owner-qa/slh_signature"),
        "capability/initiator" => hexv(fx, "/capabilities/initiator/slh_signature"),
        "capability/responder" => hexv(fx, "/capabilities/responder/slh_signature"),
        "envelope/rail" | "envelope/custody" => {
            let ptr = if name == "envelope/rail" {
                "/rail_envelope/blob"
            } else {
                "/custody_envelope/blob"
            };
            let blob = hexv(fx, ptr);
            blob[blob.len() - slh_dsa::SIGNATURE_BYTES..].to_vec()
        }
        _ => panic!("unknown signature {}", name),
    }
}

/// Every regenerated object needed to run vectors, plus the JSON fixture.
pub struct Built {
    pub json: Value,
    pub n: [u8; 66],
    pub pins: Vec<(String, Pin)>,
    pub bundles: Vec<(String, Vec<u8>)>,
    pub cs_initiator: Vec<u8>,
    pub cs_responder: Vec<u8>,
    pub cap_exp_initiator: CapabilityExpectation,
    pub cap_exp_responder: CapabilityExpectation,
    pub t: [u8; 64],
    pub rail_key: RailKey,
    pub rail_blob: Vec<u8>,
    pub custody_blob: Vec<u8>,
    pub owner_secp_sk: SecretKey,
    pub kem_ct: [u8; KEM1_CIPHERTEXT],
    pub ss_pq: [u8; KEM1_SHARED_SECRET],
}

impl Built {
    pub fn pin(&self, subject: &str) -> Pin {
        self.pins
            .iter()
            .find(|(s, _)| s == subject)
            .expect("pin")
            .1
            .clone()
    }
    pub fn bundle(&self, subject: &str) -> &[u8] {
        &self
            .bundles
            .iter()
            .find(|(s, _)| s == subject)
            .expect("bundle")
            .1
    }
}

pub fn kem_decaps_stand_in(
    expected_ct: [u8; KEM1_CIPHERTEXT],
    ss: [u8; KEM1_SHARED_SECRET],
) -> impl Fn(&[u8; KEM1_CIPHERTEXT]) -> [u8; KEM1_SHARED_SECRET] {
    move |ct| {
        if *ct == expected_ct {
            ss
        } else {
            // Implicit rejection model: unrelated pseudo-random secret.
            h(&[&label("coincube-pq-kat-implicit-reject"), ct])[..32]
                .try_into()
                .unwrap()
        }
    }
}

fn synthetic_psbt(owner_pk: &[u8; 33]) -> Vec<u8> {
    use miniscript::bitcoin::{
        absolute, hashes::Hash, transaction, Amount, CompressedPublicKey, OutPoint, Psbt,
        ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    };
    let txid = Txid::from_byte_array(synthetic("rail/psbt-prevout-txid", 32).try_into().unwrap());
    let pk = CompressedPublicKey::from_slice(owner_pk).expect("compressed key");
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid, vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence(0xffff_fffd),
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash()),
        }],
    };
    Psbt::from_unsigned_tx(tx).expect("unsigned tx").serialize()
}

fn synthetic_descriptor(owner_pk: &[u8; 33]) -> String {
    use std::str::FromStr;
    let d = miniscript::Descriptor::<miniscript::bitcoin::PublicKey>::from_str(&format!(
        "wpkh({})",
        to_hex(owner_pk)
    ))
    .expect("synthetic descriptor");
    d.to_string()
}

struct DeviceKey {
    seeds: [u8; 96],
    pk: [u8; 64],
    sk: [u8; 128],
}

fn device_key(subject: &str) -> DeviceKey {
    let seeds: [u8; 96] = synthetic(&format!("key/{}/slh-seeds", subject), 96)
        .try_into()
        .unwrap();
    let (pk, sk) = slh_dsa::keygen_from_seeds(&seeds);
    DeviceKey { seeds, pk, sk }
}

fn arr<const L: usize>(name: &str) -> [u8; L] {
    synthetic(name, L).try_into().unwrap()
}

pub fn build(sigs: &Signatures) -> Built {
    let genesis = [0xaau8; 32];
    let challenge = [0u8; 32];
    let n = network(0x0005, &genesis, &challenge);

    // Keys ------------------------------------------------------------------
    let desktop = device_key(DESKTOP);
    let signer = device_key(SIGNER);

    let seed: [u8; 64] = arr("custody/bip39-seed/owner-qa");
    let d = custody_context(&n, CUBE_ID, OWNER.as_bytes(), ROLE_OWNER, 1);
    let cd = derive_custody(&seed, &d);
    let (owner_pk, owner_sk) = slh_dsa::keygen_from_seeds(&cd.slh_seeds);

    // Bindings --------------------------------------------------------------
    let rail_binding = |subject: &str, k: &DeviceKey| Binding {
        n,
        cube_id: CUBE_ID,
        subject: subject.as_bytes().to_vec(),
        role: ROLE_DEVICE,
        key_epoch: 1,
        derivation_profile: 2,
        slh_pk: k.pk,
        secp_pk: Vec::new(),
        kem_profile: 0,
        kem_pk_len: 0,
        kem_pk_hash: [0u8; 64],
    };
    let kem_pk_name = "kem-public-key-stand-in/owner-qa";
    let kem_pk = synthetic(kem_pk_name, KEM1_PUBLIC_KEY);
    let owner_binding = Binding {
        n,
        cube_id: CUBE_ID,
        subject: OWNER.as_bytes().to_vec(),
        role: ROLE_OWNER,
        key_epoch: 1,
        derivation_profile: 1,
        slh_pk: owner_pk,
        secp_pk: cd.secp_pk.to_vec(),
        kem_profile: 1,
        kem_pk_len: KEM1_PUBLIC_KEY as u32,
        kem_pk_hash: kem_public_hash(&kem_pk),
    };

    let mut pins = Vec::new();
    let mut bundles = Vec::new();
    let mut bindings_json = serde_json::Map::new();
    let mut ids = std::collections::BTreeMap::new();
    for (subject, b, sk, ec) in [
        (DESKTOP, rail_binding(DESKTOP, &desktop), &desktop.sk, None),
        (SIGNER, rail_binding(SIGNER, &signer), &signer.sk, None),
        (OWNER, owner_binding, &owner_sk, Some(&cd.secp_sk)),
    ] {
        let b_bytes = b.encode();
        let id = binding_id(&b_bytes);
        let slh_sig = sigs.sign(
            &format!("binding/{}", subject),
            &binding_slh_message(&b_bytes),
            sk,
            &b.slh_pk,
        );
        let ec_sig = ec
            .map(|k| ecdsa_sign(k, binding_ec_digest(&b_bytes)).to_vec())
            .unwrap_or_default();
        let kem = if b.kem_profile == 1 {
            kem_pk.as_slice()
        } else {
            &[]
        };
        let bun = bundle(&b_bytes, &slh_sig, &ec_sig, kem);
        let mut j = json!({
            "subject": subject,
            "role": format!("{:02x}", b.role),
            "key_epoch": b.key_epoch,
            "derivation_profile": format!("{:04x}", b.derivation_profile),
            "kem_profile": format!("{:04x}", b.kem_profile),
            "B": to_hex(&b_bytes),
            "B_length": b_bytes.len(),
            "binding_id": to_hex(&id),
            "slh_message_label": "coincube-pq-binding-v2",
            "slh_signature": to_hex(&slh_sig),
            "ec_digest": to_hex(&binding_ec_digest(&b_bytes)),
            "ec_signature": to_hex(&ec_sig),
            "bundle_length": bun.len(),
            "bundle_sha512": to_hex(&h(&[&bun])),
        });
        if b.kem_profile == 1 {
            j["kem_public_key_stand_in"] = json!({
                "synthetic_name": kem_pk_name,
                "length": kem_pk.len(),
                "sha512": to_hex(&h(&[&kem_pk])),
                "kem_pk_hash": to_hex(&b.kem_pk_hash),
                "note": "Synthetic bytes of the mceliece8192128 public-key length. NOT a McEliece key: the bundle omits them from this file; rebuild with the synthetic rule.",
            });
        } else {
            j["bundle"] = json!(to_hex(&bun));
        }
        bindings_json.insert(subject.to_string(), j);
        ids.insert(subject, id);
        pins.push((
            subject.to_string(),
            Pin {
                subject: subject.as_bytes().to_vec(),
                binding_id: id,
                role: b.role,
                key_epoch: b.key_epoch,
                slh_pk: b.slh_pk,
            },
        ));
        bundles.push((subject.to_string(), bun));
    }
    let desktop_id = ids[DESKTOP];
    let signer_id = ids[SIGNER];
    let owner_id = ids[OWNER];

    // PSK -------------------------------------------------------------------
    let bootstrap: [u8; 32] = arr("psk/bootstrap-secret");
    let psk_id: [u8; 32] = arr("psk/id");
    let p = pair_context(&n, CUBE_ID, &desktop_id, &signer_id, &psk_id, 1);
    let psk = derive_psk(&bootstrap, &p);
    let rail_key = RailKey {
        psk_id,
        psk_epoch: 1,
        psk: psk.psk,
    };

    // Capabilities ----------------------------------------------------------
    let ichal: [u8; 32] = arr("capability/initiator-challenge");
    let rchal: [u8; 32] = arr("capability/responder-challenge");
    let cap = |self_id: [u8; 64], peer_id: [u8; 64]| Capability {
        n,
        cube_id: CUBE_ID,
        self_binding_id: self_id,
        peer_binding_id: peer_id,
        initiator_challenge: ichal,
        responder_challenge: rchal,
        sequence: 1,
        expires_at: NOW + 300,
        write_enabled: 1,
        read: vec![SCHEME_SIGNING_PSK],
        write: vec![SCHEME_SIGNING_PSK],
        required_signing: SCHEME_SIGNING_PSK,
        required_custody: 0,
        psk_id,
        psk_epoch: 1,
    };
    let c_i = cap(desktop_id, signer_id).encode();
    let c_r = cap(signer_id, desktop_id).encode();
    let sig_i = sigs.sign(
        "capability/initiator",
        &capability_slh_message(&c_i),
        &desktop.sk,
        &desktop.pk,
    );
    let sig_r = sigs.sign(
        "capability/responder",
        &capability_slh_message(&c_r),
        &signer.sk,
        &signer.pk,
    );
    let cs_i = signed_capability(&c_i, &sig_i);
    let cs_r = signed_capability(&c_r, &sig_r);
    let t = transcript(&cs_i, &cs_r);
    let exp = |self_id, peer_id, pk| CapabilityExpectation {
        trusted_n: n,
        cube_id: CUBE_ID,
        self_binding_id: self_id,
        peer_binding_id: peer_id,
        slh_pk: pk,
        initiator_challenge: ichal,
        responder_challenge: rchal,
        now: NOW,
        last_accepted_sequence: 0,
    };
    let cap_exp_initiator = exp(desktop_id, signer_id, desktop.pk);
    let cap_exp_responder = exp(signer_id, desktop_id, signer.pk);

    // Rail envelope (desktop -> signer, purpose 10) -------------------------
    let rail_hdr = Header {
        scheme_id: SCHEME_SIGNING_PSK,
        n,
        cube_id: CUBE_ID,
        purpose: PURPOSE_SIGNING_PSBT,
        sender_subject: DESKTOP.as_bytes().to_vec(),
        recipient_subject: SIGNER.as_bytes().to_vec(),
        sender_binding_id: desktop_id,
        recipient_binding_id: signer_id,
        recipient_key_epoch: 1,
        object_id: [0x11; 16],
        revision: 1,
        previous_hash: [0u8; 64],
        request_id: REQUEST_ID.as_bytes().to_vec(),
        message_sequence: 1,
        t,
    };
    let rail_nonce: [u8; 12] = arr("rail/nonce");
    let psbt = synthetic_psbt(&cd.secp_pk);
    let rail_sign = |msg: &[u8]| sigs.sign("envelope/rail", msg, &desktop.sk, &desktop.pk);
    let rail = rail_seal(&rail_hdr, &rail_key, &rail_nonce, &psbt, &rail_sign);

    // Custody envelope (owner -> owner, purpose 02 descriptor) --------------
    let custody_hdr = Header {
        scheme_id: SCHEME_CUSTODY,
        n,
        cube_id: CUBE_ID,
        purpose: PURPOSE_DESCRIPTOR,
        sender_subject: OWNER.as_bytes().to_vec(),
        recipient_subject: OWNER.as_bytes().to_vec(),
        sender_binding_id: owner_id,
        recipient_binding_id: owner_id,
        recipient_key_epoch: 1,
        object_id: [0x55; 16],
        revision: 1,
        previous_hash: [0u8; 64],
        request_id: Vec::new(),
        message_sequence: 0,
        t: [0u8; 64],
    };
    let kem_ct: [u8; KEM1_CIPHERTEXT] = arr("custody/kem-ciphertext-stand-in");
    let ss_pq: [u8; KEM1_SHARED_SECRET] = arr("custody/kem-shared-secret-stand-in");
    let eph_sk = secret_key(&synthetic("custody/ephemeral-scalar", 32));
    let inputs = CustodyInputs {
        kem_ct,
        ss_pq,
        ephemeral_sk: eph_sk,
        nonce: arr("custody/nonce"),
    };
    let descriptor = synthetic_descriptor(&cd.secp_pk);
    let owner_secp_pub = public_key(&cd.secp_pk);
    let custody_sign = |msg: &[u8]| sigs.sign("envelope/custody", msg, &owner_sk, &owner_pk);
    let custody = custody_seal(
        &custody_hdr,
        &owner_secp_pub,
        &inputs,
        descriptor.as_bytes(),
        &custody_sign,
    );
    let eph_pub = PublicKey::from_secret_key(
        &miniscript::bitcoin::secp256k1::Secp256k1::signing_only(),
        &eph_sk,
    );

    // Framing example of section 5.3 ----------------------------------------
    let framing_hdr = Header {
        sender_binding_id: [0x22; 64],
        recipient_binding_id: [0x33; 64],
        t: [0x44; 64],
        ..rail_hdr.clone()
    };
    let framing_e = framing_hdr.encode();
    let framing_blob_len = framing_e.len() + 48 + 4 + 3 + TAG + slh_dsa::SIGNATURE_BYTES;

    let negatives = negative_vectors(&rail_hdr, rail.blob.len(), &custody_hdr, &cs_i, &bundles);

    let json = json!({
        "schema": SCHEMA,
        "title": "Synthetic known-answer vectors for the CDSK-52 Option B post-quantum envelope v2 candidate",
        "task": "CDSK-78",
        "spec": "docs/SPEC-pq-envelope-v2.md (CDSK-52, merged at dea95d9b1)",
        "status": "SYNTHETIC. Not production data, not approved cryptography. Independent cryptographic review remains a rollout gate.",
        "regenerate": "cargo run -p coincube-core --features pq-kat --release --example pq_kat_gen",
        "verify": "cargo test -p coincube-core --features pq-kat --test pq_kat pq_kat",
        "encoding": "All byte strings are lowercase hex. Integers in records are big-endian as in spec section 2.1.",
        "synthetic_input_rule": "synthetic(name, len) = first len bytes of SHA-512(L(\"coincube-pq-kat-synthetic-v2\") || L(name) || u32(i)) for i = 0, 1, ...; L(s) = ASCII s || 0x00.",
        "primitives": {
            "slh_dsa": "SLH-DSA-SHA2-256s, FIPS 205 pure mode, empty context, deterministic (addrnd = PK.seed). Keygen = slh_keygen_internal(SK.seed, SK.prf, PK.seed) from a 96-byte seed split in that order.",
            "hash": "H = SHA-512",
            "kdf": "HKDF (RFC 5869) with HMAC-SHA-512",
            "aead": "AES-256-GCM, 12-byte nonce, 16-byte tag appended",
            "ecdsa": "secp256k1 ECDSA, RFC 6979 HMAC-SHA-256 nonces, low-s, 64-byte r||s",
            "ecdh": "raw compressed SEC1 point e*P (not hashed ECDH)",
            "kem": "Classic McEliece mceliece8192128 is NOT exercised: no pinned implementation is available. kem_ct/ss_pq are synthetic stand-ins with the profile-0001 lengths, and decapsulation is modelled as a lookup with implicit rejection.",
        },
        "coverage_gaps": [
            "Seeded Classic McEliece key generation from mceliece_delta (spec 6.1) is not computed; a pinned, audited implementation exposing the 2022-10-23 seeded keygen is required.",
            "Real McEliece encapsulation/decapsulation and implicit rejection are modelled, not executed.",
            "Owner-self custody has no peer negotiation, and spec 5.1 does not define T for it; this fixture uses 64 zero bytes. Needs a spec decision before freeze.",
            "Protobuf field-5 / REST v2 DTO framing (mixed legacy fields, duplicate JSON keys, uppercase hex) belong to the API/proto layer and are not covered here.",
            "Cross-language open/seal beyond this Rust model and the OpenSSL SLH-DSA cross-check, restart/rotation/rollback/historical-restore state machines, and recovery-return (purpose 04) are not covered.",
        ],
        "network": {
            "code": "0005",
            "genesis": to_hex(&genesis),
            "signet_challenge_hash": to_hex(&challenge),
            "N": to_hex(&n),
            "note": "Fake regtest genesis (aa x 32); must not pass a real network check.",
        },
        "cube_id": CUBE_ID,
        "now": NOW,
        "keys": {
            DESKTOP: { "role": "04", "derivation_profile": "0002", "slh_seeds_synthetic_name": format!("key/{}/slh-seeds", DESKTOP), "slh_seeds": to_hex(&desktop.seeds), "slh_public_key": to_hex(&desktop.pk), "slh_secret_key": to_hex(&desktop.sk) },
            SIGNER: { "role": "04", "derivation_profile": "0002", "slh_seeds_synthetic_name": format!("key/{}/slh-seeds", SIGNER), "slh_seeds": to_hex(&signer.seeds), "slh_public_key": to_hex(&signer.pk), "slh_secret_key": to_hex(&signer.sk) },
            OWNER: { "role": "01", "derivation_profile": "0001", "slh_seeds": to_hex(&cd.slh_seeds), "slh_public_key": to_hex(&owner_pk), "slh_secret_key": to_hex(&owner_sk) },
        },
        "custody_derivation": {
            "subject": OWNER,
            "role": "01",
            "key_epoch": 1,
            "seed_synthetic_name": "custody/bip39-seed/owner-qa",
            "seed": to_hex(&seed),
            "D": to_hex(&d),
            "root": to_hex(&cd.root),
            "mceliece_delta": to_hex(&cd.mceliece_delta),
            "mceliece_seeded_keygen": "NOT COMPUTED (see coverage_gaps)",
            "secp_candidate_0": to_hex(&cd.secp_candidate_0),
            "secp_accepted_index": cd.secp_index,
            "secp_secret_key": to_hex(&cd.secp_sk.secret_bytes()),
            "secp_public_key": to_hex(&cd.secp_pk),
            "slh_seeds": to_hex(&cd.slh_seeds),
            "slh_public_key": to_hex(&owner_pk),
        },
        "bindings": Value::Object(bindings_json),
        "psk": {
            "bootstrap_secret": to_hex(&bootstrap),
            "psk_id": to_hex(&psk_id),
            "psk_epoch": 1,
            "P": to_hex(&p),
            "pair_prk": to_hex(&psk.pair_prk),
            "psk": to_hex(&psk.psk),
            "confirm_desktop": to_hex(&psk.confirm_desktop),
            "confirm_signer": to_hex(&psk.confirm_signer),
        },
        "capabilities": {
            "initiator": { "subject": DESKTOP, "C": to_hex(&c_i), "slh_signature": to_hex(&sig_i) },
            "responder": { "subject": SIGNER, "C": to_hex(&c_r), "slh_signature": to_hex(&sig_r) },
            "initiator_challenge": to_hex(&ichal),
            "responder_challenge": to_hex(&rchal),
            "expires_at": NOW + 300,
            "T": to_hex(&t),
        },
        "rail_envelope": {
            "scheme_id": "00020002",
            "purpose": "10",
            "sender": DESKTOP,
            "recipient": SIGNER,
            "request_id": REQUEST_ID,
            "message_sequence": 1,
            "object_id": to_hex(&rail_hdr.object_id),
            "nonce": to_hex(&rail_nonce),
            "plaintext": to_hex(&psbt),
            "plaintext_note": "Raw binary PSBT (magic 70736274ff), synthetic unsigned transaction.",
            "E": to_hex(&rail.e),
            "E_length": rail.e.len(),
            "M": to_hex(&rail.m),
            "ct_len": to_hex(&rail.ct_len),
            "salt": to_hex(&rail.salt),
            "prk": to_hex(&rail.prk),
            "K": to_hex(&rail.key),
            "AAD": to_hex(&rail.aad),
            "ct": to_hex(&rail.ct),
            "unsigned_blob_sha512": to_hex(&h(&[&rail.unsigned_blob])),
            "blob_length": rail.blob.len(),
            "blob_sha512": to_hex(&h(&[&rail.blob])),
            "blob": to_hex(&rail.blob),
        },
        "custody_envelope": {
            "scheme_id": "00020003",
            "purpose": "02",
            "sender": OWNER,
            "recipient": OWNER,
            "object_id": to_hex(&custody_hdr.object_id),
            "T": to_hex(&custody_hdr.t),
            "kem_ciphertext_stand_in": to_hex(&kem_ct),
            "kem_shared_secret_stand_in": to_hex(&ss_pq),
            "ephemeral_secret_key": to_hex(&eph_sk.secret_bytes()),
            "ephemeral_public_key": to_hex(&eph_pub.serialize()),
            "ss_ec": to_hex(&custody.ss_ec.expect("custody ss_ec")),
            "nonce": to_hex(&inputs.nonce),
            "plaintext": to_hex(descriptor.as_bytes()),
            "plaintext_utf8": descriptor,
            "E": to_hex(&custody.e),
            "E_length": custody.e.len(),
            "M": to_hex(&custody.m),
            "M_length": custody.m.len(),
            "ct_len": to_hex(&custody.ct_len),
            "salt": to_hex(&custody.salt),
            "prk": to_hex(&custody.prk),
            "K": to_hex(&custody.key),
            "AAD": to_hex(&custody.aad),
            "ct": to_hex(&custody.ct),
            "unsigned_blob_sha512": to_hex(&h(&[&custody.unsigned_blob])),
            "blob_length": custody.blob.len(),
            "blob_sha512": to_hex(&h(&[&custody.blob])),
            "blob": to_hex(&custody.blob),
        },
        "framing_example_5_3": {
            "note": "Spec 5.3 placeholder framing (binding IDs 22/33, T 44); lengths only, no cryptographic claim.",
            "E": to_hex(&framing_e),
            "E_length": framing_e.len(),
            "E_prefix": to_hex(&framing_e[..10]),
            "M_length": 48,
            "ct_len_for_3_byte_plaintext": "00000013",
            "blob_length_for_3_byte_plaintext": framing_blob_len,
        },
        "negative": negatives,
    });

    Built {
        json,
        n,
        pins,
        bundles,
        cs_initiator: cs_i,
        cs_responder: cs_r,
        cap_exp_initiator,
        cap_exp_responder,
        t,
        rail_key,
        rail_blob: rail.blob,
        custody_blob: custody.blob,
        owner_secp_sk: cd.secp_sk,
        kem_ct,
        ss_pq,
    }
}

// ---------------------------------------------------------------------------
// Negative vectors
// ---------------------------------------------------------------------------

/// Byte offsets of header fields, derived from the encoding of `hdr`.
struct Offsets {
    scheme: usize,
    network: usize,
    cube: usize,
    purpose: usize,
    recipient_epoch: usize,
    revision: usize,
    sequence: usize,
    t: usize,
    m: usize,
}

fn offsets(hdr: &Header) -> Offsets {
    let purpose = 4 + 4 + 66 + 8;
    let after_subjects =
        purpose + 1 + 4 + hdr.sender_subject.len() + 4 + hdr.recipient_subject.len();
    let recipient_epoch = after_subjects + 64 + 64;
    let revision = recipient_epoch + 4 + 16;
    let sequence = revision + 8 + 64 + 4 + hdr.request_id.len();
    let t = sequence + 8;
    Offsets {
        scheme: 4,
        network: 8,
        cube: 74,
        purpose,
        recipient_epoch,
        revision,
        sequence,
        t,
        m: t + 64,
    }
}

fn replace(offset: usize, hex: &str) -> Value {
    json!({"op": "replace", "offset": offset, "hex": hex})
}
fn xor(offset: usize, hex: &str) -> Value {
    json!({"op": "xor", "offset": offset, "hex": hex})
}

fn negative_vectors(
    rail_hdr: &Header,
    rail_len: usize,
    custody_hdr: &Header,
    cs_i: &[u8],
    bundles: &[(String, Vec<u8>)],
) -> Value {
    let ro = offsets(rail_hdr);
    let co = offsets(custody_hdr);
    let ct_len_off = ro.m + 48;
    let ct_len_now = u32::from_be_bytes(
        // ct_len = remaining - signature, computed from the blob length.
        ((rail_len - ct_len_off - 4 - slh_dsa::SIGNATURE_BYTES) as u32).to_be_bytes(),
    );
    let none = json!({});
    let v = |name: &str, target: &str, muts: Vec<Value>, ctx: Value, expect: Reject, spec: &str| json!({"name": name, "target": target, "mutations": muts, "context": ctx, "expect": expect.code(), "spec": spec});
    let desktop_bundle = &bundles.iter().find(|(s, _)| s == DESKTOP).unwrap().1;
    let owner_bundle = &bundles.iter().find(|(s, _)| s == OWNER).unwrap().1;
    // Desktop bundle: LP(B) prefix of 4 bytes, then B.
    let b_scheme = 4 + 4;
    let desktop_b_len = desktop_bundle.len() - 4 - slh_dsa::SIGNATURE_BYTES - 4 - 4;
    let b_kem_profile = 4 + desktop_b_len - 64 - 4 - 2;
    let b_epoch = 4 + 4 + 4 + 66 + 8 + 4 + DESKTOP.len() + 1;
    let owner_kem_pk_first = owner_bundle.len() - KEM1_PUBLIC_KEY;
    let owner_ec_first = owner_kem_pk_first - 4 - 64;
    // Capability C: write_enabled offset.
    let cap_write_enabled = 4 + 4 + 66 + 8 + 64 + 64 + 32 + 32 + 8 + 8;
    let cap_ichal = 4 + 4 + 66 + 8 + 64 + 64;

    let rail = "rail_envelope";
    let cust = "custody_envelope";
    let list = vec![
        v(
            "rail_scheme_invalid_zero",
            rail,
            vec![replace(ro.scheme, "00000000")],
            none.clone(),
            Reject::SchemeInvalid,
            "2.1 INVALID always rejects",
        ),
        v(
            "rail_scheme_unassigned_v2_suite",
            rail,
            vec![replace(ro.scheme, "00020004")],
            none.clone(),
            Reject::SchemeInvalid,
            "2.1 unassigned values rejected",
        ),
        v(
            "rail_scheme_binding_suite_as_envelope",
            rail,
            vec![replace(ro.scheme, "00020001")],
            none.clone(),
            Reject::SchemeInvalid,
            "2.1 binding suite is key-binding only",
        ),
        v(
            "rail_scheme_future_registry_version",
            rail,
            vec![replace(ro.scheme, "00030002")],
            none.clone(),
            Reject::SchemeInvalid,
            "2.1 future versions rejected",
        ),
        v(
            "rail_outer_inner_scheme_disagree",
            rail,
            vec![],
            json!({"outer_scheme_id": "00020003"}),
            Reject::SchemeInvalid,
            "2.1 outer/inner ID disagreement",
        ),
        v(
            "rail_bad_magic",
            rail,
            vec![replace(0, "43505133")],
            none.clone(),
            Reject::Malformed,
            "5.1 magic",
        ),
        v(
            "rail_network_code_mainnet",
            rail,
            vec![replace(ro.network, "0001")],
            none.clone(),
            Reject::NetworkMismatch,
            "2.2 N from trusted local config",
        ),
        v(
            "rail_network_code_unassigned",
            rail,
            vec![replace(ro.network, "0006")],
            none.clone(),
            Reject::NetworkMismatch,
            "2.2 unassigned codes fail closed",
        ),
        v(
            "rail_network_genesis_changed",
            rail,
            vec![xor(ro.network + 2, "01")],
            none.clone(),
            Reject::NetworkMismatch,
            "2.2 N identical everywhere",
        ),
        v(
            "rail_custody_purpose_on_signing_suite",
            rail,
            vec![replace(ro.purpose, "01")],
            none.clone(),
            Reject::RolePurposeInvalid,
            "2.2 SIGNING_PSK_V2 accepts 10..12 only",
        ),
        v(
            "rail_sequence_zero",
            rail,
            vec![replace(ro.sequence, "0000000000000000")],
            none.clone(),
            Reject::HeaderInvalid,
            "5.1 rail sequences start at 1",
        ),
        v(
            "rail_revision_two",
            rail,
            vec![replace(ro.revision, "0000000000000002")],
            none.clone(),
            Reject::HeaderInvalid,
            "5.1 rail messages use revision 1",
        ),
        v(
            "rail_truncated_one_byte",
            rail,
            vec![json!({"op": "truncate", "length": rail_len - 1})],
            none.clone(),
            Reject::Malformed,
            "5.1 truncation",
        ),
        v(
            "rail_trailing_byte",
            rail,
            vec![json!({"op": "append", "hex": "00"})],
            none.clone(),
            Reject::Malformed,
            "5.1 trailing bytes",
        ),
        v(
            "rail_ct_len_mismatch",
            rail,
            vec![replace(
                ct_len_off,
                &to_hex(&(ct_len_now + 1).to_be_bytes()),
            )],
            none.clone(),
            Reject::Malformed,
            "5.1 LP/ct_len must fit the blob",
        ),
        v(
            "rail_oversize_blob",
            rail,
            vec![json!({"op": "pad_to", "length": MAX_BLOB + 1, "hex": "00"})],
            none.clone(),
            Reject::SizeLimit,
            "5.1 blob at most 2,097,152 bytes",
        ),
        v(
            "rail_recipient_epoch_changed",
            rail,
            vec![replace(ro.recipient_epoch, "00000002")],
            none.clone(),
            Reject::BindingMismatch,
            "5.1 recipient epoch equals pinned binding",
        ),
        v(
            "rail_transcript_substituted",
            rail,
            vec![xor(ro.t, "01")],
            none.clone(),
            Reject::BindingMismatch,
            "3.2/5.2 T binds the negotiation",
        ),
        v(
            "rail_cube_changed",
            rail,
            vec![replace(ro.cube, "000000000000002b")],
            none.clone(),
            Reject::BindingMismatch,
            "5.1 Cube matches pinned records",
        ),
        v(
            "rail_wrong_sender_pin",
            rail,
            vec![],
            json!({"sender_pin": SIGNER}),
            Reject::BindingMismatch,
            "5.1 sender must match pinned record",
        ),
        v(
            "rail_replayed_sequence",
            rail,
            vec![],
            json!({"last_sequence": 1}),
            Reject::Replay,
            "5.1 duplicate sequences rejected",
        ),
        v(
            "rail_signature_byte_flipped",
            rail,
            vec![xor(rail_len - 1, "01")],
            none.clone(),
            Reject::AuthFailed,
            "5.2 SLH signature verified before plaintext",
        ),
        v(
            "rail_ciphertext_byte_flipped",
            rail,
            vec![xor(ct_len_off + 4, "80")],
            none.clone(),
            Reject::AuthFailed,
            "5.2 signature covers ciphertext",
        ),
        v(
            "rail_wrong_psk",
            rail,
            vec![],
            json!({"psk_synthetic_name": "psk/wrong-psk"}),
            Reject::AuthFailed,
            "5.2 wrong PSK is a generic auth failure (AEAD)",
        ),
        v(
            "rail_wrong_psk_epoch",
            rail,
            vec![],
            json!({"psk_epoch": 2}),
            Reject::AuthFailed,
            "5.2 PSK epoch bound in M",
        ),
        v(
            "custody_signing_purpose_on_custody_suite",
            cust,
            vec![replace(co.purpose, "10")],
            none.clone(),
            Reject::RolePurposeInvalid,
            "2.2 CUSTODY accepts 01..04 only",
        ),
        v(
            "custody_nonzero_sequence",
            cust,
            vec![replace(co.sequence, "0000000000000001")],
            none.clone(),
            Reject::HeaderInvalid,
            "5.1 custody 01..03 use sequence 0",
        ),
        v(
            "custody_relabelled_as_rail_suite",
            cust,
            vec![replace(co.scheme, "00020002")],
            none.clone(),
            Reject::RolePurposeInvalid,
            "2.1 suite selects the whole construction",
        ),
        v(
            "custody_kem_profile_unknown",
            cust,
            vec![replace(co.m, "0002")],
            none.clone(),
            Reject::Malformed,
            "6.2 M starts u16(1)",
        ),
        v(
            "custody_invalid_ephemeral_point",
            cust,
            vec![replace(co.m + 2 + KEM1_CIPHERTEXT, "05")],
            none.clone(),
            Reject::Malformed,
            "6.2 ephemeral key is compressed SEC1",
        ),
        v(
            "custody_wrong_recipient_role",
            cust,
            vec![],
            json!({"recipient_role": "03"}),
            Reject::RolePurposeInvalid,
            "2.2 descriptor recipients are role 01/02",
        ),
        v(
            "custody_wrong_recipient_secp_key",
            cust,
            vec![],
            json!({"secp_secret_synthetic_name": "custody/wrong-secp-scalar"}),
            Reject::AuthFailed,
            "6.2 both hybrid inputs mandatory",
        ),
        v(
            "custody_kem_secret_mismatch",
            cust,
            vec![],
            json!({"kem_implicit_reject": true}),
            Reject::AuthFailed,
            "6.2 no EC-only retry after KEM failure",
        ),
        v(
            "custody_kem_ciphertext_flipped",
            cust,
            vec![xor(co.m + 2, "01")],
            none.clone(),
            Reject::AuthFailed,
            "6.2 signature covers kem_ct",
        ),
        v(
            "binding_trailing_byte",
            "binding_bundle:desktop-qa",
            vec![json!({"op": "append", "hex": "00"})],
            none.clone(),
            Reject::Malformed,
            "3.1 trailing bytes fail",
        ),
        v(
            "binding_scheme_changed",
            "binding_bundle:desktop-qa",
            vec![replace(b_scheme, "00020002")],
            none.clone(),
            Reject::SchemeInvalid,
            "2.1 binding records use 00020001 only",
        ),
        v(
            "binding_rail_profile_claims_kem",
            "binding_bundle:desktop-qa",
            vec![replace(b_kem_profile, "0001")],
            none.clone(),
            Reject::Malformed,
            "3.1 profile 0001 with missing fields is malformed",
        ),
        v(
            "binding_zero_epoch",
            "binding_bundle:desktop-qa",
            vec![replace(b_epoch, "00000000")],
            none.clone(),
            Reject::Malformed,
            "3.1 key_epoch is positive",
        ),
        v(
            "binding_slh_signature_flipped",
            "binding_bundle:desktop-qa",
            vec![xor(4 + desktop_b_len + 7, "01")],
            none.clone(),
            Reject::AuthFailed,
            "3.1 SLH signature over B",
        ),
        v(
            "binding_kem_public_key_substituted",
            "binding_bundle:owner-qa",
            vec![xor(owner_kem_pk_first + 1000, "01")],
            none.clone(),
            Reject::BindingMismatch,
            "3.1 verify KEM length/hash before encapsulation",
        ),
        v(
            "binding_ec_signature_flipped",
            "binding_bundle:owner-qa",
            vec![xor(owner_ec_first + 40, "01")],
            none.clone(),
            Reject::AuthFailed,
            "3.1 verify both signatures",
        ),
        v(
            "capability_expired",
            "capability:initiator",
            vec![],
            json!({"now": NOW + 301}),
            Reject::CapabilityInvalid,
            "3.2 now <= expires_at",
        ),
        v(
            "capability_expiry_too_far",
            "capability:initiator",
            vec![],
            json!({"now": NOW - 1}),
            Reject::CapabilityInvalid,
            "3.2 expires_at <= now + 300",
        ),
        v(
            "capability_wrong_challenge",
            "capability:initiator",
            vec![xor(cap_ichal, "01")],
            none.clone(),
            Reject::CapabilityInvalid,
            "3.2 challenges agree",
        ),
        v(
            "capability_replayed_sequence",
            "capability:initiator",
            vec![],
            json!({"last_accepted_sequence": 1}),
            Reject::Replay,
            "3.2 sequences strictly increase",
        ),
        v(
            "capability_forged_signature",
            "capability:initiator",
            vec![xor(cs_i.len() - 1, "01")],
            none.clone(),
            Reject::AuthFailed,
            "3.2 SLH-verify against pinned binding",
        ),
        v(
            "capability_write_enabled_two",
            "capability:initiator",
            vec![replace(cap_write_enabled, "02")],
            none.clone(),
            Reject::Malformed,
            "3.2 write_enabled is 0 or 1",
        ),
        v(
            "capability_absent",
            "capability:initiator",
            vec![json!({"op": "truncate", "length": 0})],
            none.clone(),
            Reject::Malformed,
            "7.2 absent capability is not an offer",
        ),
        v(
            "capability_responder_not_mutual",
            "capability:initiator",
            vec![],
            json!({"swap_responder_for_initiator": true}),
            Reject::CapabilityMismatch,
            "3.2 records must agree on pair identities",
        ),
    ];
    Value::Array(list)
}

pub fn apply_mutations(mut bytes: Vec<u8>, muts: &[Value]) -> Vec<u8> {
    for m in muts {
        let op = m["op"].as_str().expect("op");
        let hex = m
            .get("hex")
            .and_then(Value::as_str)
            .map(|s| from_hex(s).expect("mutation hex"));
        match op {
            "replace" => {
                let off = m["offset"].as_u64().unwrap() as usize;
                let hx = hex.unwrap();
                bytes[off..off + hx.len()].copy_from_slice(&hx);
            }
            "xor" => {
                let off = m["offset"].as_u64().unwrap() as usize;
                for (i, b) in hex.unwrap().iter().enumerate() {
                    bytes[off + i] ^= b;
                }
            }
            "truncate" => bytes.truncate(m["length"].as_u64().unwrap() as usize),
            "append" => bytes.extend_from_slice(&hex.unwrap()),
            "pad_to" => {
                let len = m["length"].as_u64().unwrap() as usize;
                bytes.resize(len, hex.unwrap()[0]);
            }
            other => panic!("unknown mutation op {}", other),
        }
    }
    bytes
}

fn parse_u32_hex(s: &str) -> u32 {
    u32::from_str_radix(s, 16).expect("u32 hex")
}

/// Run one negative (or, with no mutations/overrides, positive) vector.
pub fn run_vector(b: &Built, case: &Value) -> Result<(), Reject> {
    let target = case["target"].as_str().expect("target");
    let muts = case["mutations"].as_array().expect("mutations");
    let ctx = &case["context"];
    match target {
        "rail_envelope" | "custody_envelope" => {
            let rail = target == "rail_envelope";
            let blob = apply_mutations(
                if rail {
                    b.rail_blob.clone()
                } else {
                    b.custody_blob.clone()
                },
                muts,
            );
            let (sender, recipient) = if rail {
                (DESKTOP, SIGNER)
            } else {
                (OWNER, OWNER)
            };
            let sender_pin = ctx
                .get("sender_pin")
                .and_then(Value::as_str)
                .unwrap_or(sender);
            let mut recipient_pin = b.pin(recipient);
            if let Some(role) = ctx.get("recipient_role").and_then(Value::as_str) {
                recipient_pin.role = u8::from_str_radix(role, 16).unwrap();
            }
            let mut rail_key = b.rail_key.clone();
            if let Some(name) = ctx.get("psk_synthetic_name").and_then(Value::as_str) {
                rail_key.psk = synthetic(name, 32).try_into().unwrap();
            }
            if let Some(epoch) = ctx.get("psk_epoch").and_then(Value::as_u64) {
                rail_key.psk_epoch = epoch as u32;
            }
            let secp_sk = match ctx
                .get("secp_secret_synthetic_name")
                .and_then(Value::as_str)
            {
                Some(name) => secret_key(&synthetic(name, 32)),
                None => b.owner_secp_sk,
            };
            let real = kem_decaps_stand_in(b.kem_ct, b.ss_pq);
            let reject_all = kem_decaps_stand_in([0u8; KEM1_CIPHERTEXT], [0u8; KEM1_SHARED_SECRET]);
            let decaps: KemDecaps =
                if ctx.get("kem_implicit_reject").and_then(Value::as_bool) == Some(true) {
                    &reject_all
                } else {
                    &real
                };
            let oc = OpenContext {
                trusted_n: b.n,
                cube_id: CUBE_ID,
                outer_scheme_id: ctx
                    .get("outer_scheme_id")
                    .and_then(Value::as_str)
                    .map(parse_u32_hex),
                sender: b.pin(sender_pin),
                recipient: recipient_pin,
                expected_t: if rail { b.t } else { [0u8; 64] },
                last_sequence: ctx
                    .get("last_sequence")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                rail_key: Some(rail_key),
                custody: Some(CustodyOpenKeys { secp_sk, decaps }),
            };
            open(&blob, &oc).map(|_| ())
        }
        t if t.starts_with("binding_bundle:") => {
            let subject = &t["binding_bundle:".len()..];
            let bundle = apply_mutations(b.bundle(subject).to_vec(), muts);
            let (_, id) = verify_bundle(&bundle, &b.n)?;
            if id != b.pin(subject).binding_id {
                return Err(Reject::BindingMismatch);
            }
            Ok(())
        }
        "capability:initiator" => {
            let cs_i = apply_mutations(b.cs_initiator.clone(), muts);
            let mut exp_i = clone_exp(&b.cap_exp_initiator);
            if let Some(now) = ctx.get("now").and_then(Value::as_u64) {
                exp_i.now = now;
            }
            if let Some(seq) = ctx.get("last_accepted_sequence").and_then(Value::as_u64) {
                exp_i.last_accepted_sequence = seq;
            }
            let swap = ctx
                .get("swap_responder_for_initiator")
                .and_then(Value::as_bool)
                == Some(true);
            let (cs_r, exp_r) = if swap {
                (b.cs_initiator.clone(), clone_exp(&b.cap_exp_initiator))
            } else {
                (b.cs_responder.clone(), clone_exp(&b.cap_exp_responder))
            };
            negotiate_signing(&cs_i, &exp_i, &cs_r, &exp_r).map(|t| assert_eq!(t, b.t))
        }
        other => panic!("unknown target {}", other),
    }
}

fn clone_exp(e: &CapabilityExpectation) -> CapabilityExpectation {
    CapabilityExpectation {
        trusted_n: e.trusted_n,
        cube_id: e.cube_id,
        self_binding_id: e.self_binding_id,
        peer_binding_id: e.peer_binding_id,
        slh_pk: e.slh_pk,
        initiator_challenge: e.initiator_challenge,
        responder_challenge: e.responder_challenge,
        now: e.now,
        last_accepted_sequence: e.last_accepted_sequence,
    }
}
