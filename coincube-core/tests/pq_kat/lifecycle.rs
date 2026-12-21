//! Test-only reference encoders and readers for the lifecycle records and
//! state rules of `docs/SPEC-pq-envelope-v2.md` that sit around the two
//! envelopes: the recovery-request record (section 6.2), the public manifest
//! and the rotation transition (section 8), the default-off write gate
//! (section 7), and the persisted receiver state that makes restart,
//! rollback and historical restore checkable (sections 5.1, 7.1 and 8).
//!
//! The spec fixes the record bytes and states the rules in prose. Where it
//! leaves a framing or an error name open, the choice made here is written in
//! the vector file's `conventions` and is a harness label, not a proposal.

use super::envelope::{self as env, h, label, lp, Binding, Hash, Header, Reader, Reject};
use super::slh;

const MAX_REQUEST_AGE: u64 = 300;

fn take_label(r: &mut Reader<'_>, name: &str) -> Result<(), Reject> {
    let expected = label(name);
    if r.take(expected.len())? == expected {
        Ok(())
    } else {
        Err(Reject::Malformed)
    }
}

/// Splits `record || signature...` where every signature has fixed length.
fn split_signatures(bytes: &[u8], signatures: usize) -> Result<(&[u8], &[u8]), Reject> {
    let signed = signatures * slh::SIGNATURE_LEN;
    if bytes.len() > env::MAX_BLOB_LEN || bytes.len() <= signed {
        return Err(Reject::Malformed);
    }
    Ok(bytes.split_at(bytes.len() - signed))
}

// --- Section 6.2 recovery request -------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryRequest {
    pub network: Vec<u8>,
    pub cube_id: u64,
    pub request_id: Vec<u8>,
    pub artifact_blob_hash: Hash,
    pub requester_binding_id: Hash,
    pub return_binding_id: Hash,
    pub expires_at: u64,
    pub challenge: [u8; 32],
}

const RECOVERY_LABEL: &str = "coincube-pq-recover-request-v2";

impl RecoveryRequest {
    /// The record `R`.
    pub fn encode(&self) -> Vec<u8> {
        [
            &label(RECOVERY_LABEL)[..],
            &self.network,
            &self.cube_id.to_be_bytes(),
            &lp(&self.request_id),
            &self.artifact_blob_hash,
            &self.requester_binding_id,
            &self.return_binding_id,
            &self.expires_at.to_be_bytes(),
            &self.challenge,
        ]
        .concat()
    }

    fn parse(bytes: &[u8]) -> Result<Self, Reject> {
        let mut r = Reader { buf: bytes };
        take_label(&mut r, RECOVERY_LABEL)?;
        let request = RecoveryRequest {
            network: r.network()?,
            cube_id: r.u64()?,
            request_id: r.lp()?.to_vec(),
            artifact_blob_hash: r.array()?,
            requester_binding_id: r.array()?,
            return_binding_id: r.array()?,
            expires_at: r.u64()?,
            challenge: r.array()?,
        };
        r.finish()?;
        if request.cube_id > 0 && env::is_id(&request.request_id) {
            Ok(request)
        } else {
            Err(Reject::Malformed)
        }
    }
}

/// `request_record = R || SLH.Sign(requester_slh_sk, R)`: R carries its own
/// label, so the signed message is R itself.
pub fn sign_record(keys: &slh::KeyPair, record: &[u8]) -> Vec<u8> {
    keys.sign(record)
}

/// What the return writer holds when a recovery request arrives.
#[derive(Clone, Debug)]
pub struct RecoveryContext {
    pub now: u64,
    pub network: Vec<u8>,
    pub cube_id: u64,
    pub requester_binding_id: Hash,
    pub requester_role: u8,
    pub requester_slh_public_key: [u8; slh::PUBLIC_KEY_LEN],
    pub return_binding_id: Hash,
    pub return_role: u8,
    pub return_kem_profile: u16,
    /// Hash of the exact artifact the writer is authorized to release.
    pub artifact_blob_hash: Hash,
    /// `H(R)` already persisted for this request ID, if it was seen before.
    pub persisted: Option<Hash>,
    /// The request was already answered once.
    pub consumed: bool,
}

/// Verifies a signed recovery request. Check order: size and encoding,
/// requester and return roles, pinned context, signature, then the request
/// state (expiry, reuse of the ID with another record, single use).
pub fn verify_recovery_request(
    record: &[u8],
    ctx: &RecoveryContext,
) -> Result<RecoveryRequest, Reject> {
    let (r, signature) = split_signatures(record, 1)?;
    let request = RecoveryRequest::parse(r)?;
    // Both bindings are device bindings and the return key is hybrid.
    if ctx.requester_role != 4 || ctx.return_role != 4 || ctx.return_kem_profile != 1 {
        return Err(Reject::PurposeInvalid);
    }
    let pinned = request.network == ctx.network
        && request.cube_id == ctx.cube_id
        && request.requester_binding_id == ctx.requester_binding_id
        && request.return_binding_id == ctx.return_binding_id
        && request.artifact_blob_hash == ctx.artifact_blob_hash;
    if !(pinned && env::slh_verify(&ctx.requester_slh_public_key, &[r], signature)) {
        return Err(Reject::AuthFailed);
    }
    let live = ctx.now <= request.expires_at && request.expires_at - ctx.now <= MAX_REQUEST_AGE;
    let same_record = ctx.persisted.is_none_or(|seen| seen == h(&[r]));
    if live && same_record && !ctx.consumed {
        Ok(request)
    } else {
        Err(Reject::RequestInvalid)
    }
}

// --- Section 8 manifest -----------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub network: Vec<u8>,
    pub cube_id: u64,
    pub object_id: [u8; 16],
    pub revision: u64,
    pub previous_manifest_hash: Hash,
    pub blob_hash: Hash,
    pub owner_binding_id: Hash,
    pub sender_binding_id: Hash,
    pub recipient_binding_id: Hash,
    pub recipient_key_epoch: u32,
    pub required_scheme_id: u32,
    pub t: Hash,
}

const MANIFEST_LABEL: &str = "coincube-pq-manifest-v2";

impl Manifest {
    /// The manifest of a complete blob, chained to `previous` (a complete
    /// manifest, signature included) when there is one.
    pub fn for_blob(blob: &[u8], owner_binding_id: Hash, previous: Option<&[u8]>) -> Self {
        let header = Header::parse(&mut Reader { buf: blob }).expect("vector blob parses");
        Manifest {
            network: header.network,
            cube_id: header.cube_id,
            object_id: header.object_id,
            revision: header.revision,
            previous_manifest_hash: previous.map_or([0; 64], |manifest| h(&[manifest])),
            blob_hash: h(&[blob]),
            owner_binding_id,
            sender_binding_id: header.sender_binding_id,
            recipient_binding_id: header.recipient_binding_id,
            recipient_key_epoch: header.recipient_key_epoch,
            required_scheme_id: header.scheme_id,
            t: header.t,
        }
    }

    /// `manifest_record`.
    pub fn encode(&self) -> Vec<u8> {
        [
            &label(MANIFEST_LABEL)[..],
            &self.network,
            &self.cube_id.to_be_bytes(),
            &self.object_id,
            &self.revision.to_be_bytes(),
            &self.previous_manifest_hash,
            &self.blob_hash,
            &self.owner_binding_id,
            &self.sender_binding_id,
            &self.recipient_binding_id,
            &self.recipient_key_epoch.to_be_bytes(),
            &self.required_scheme_id.to_be_bytes(),
            &self.t,
        ]
        .concat()
    }

    fn parse(bytes: &[u8]) -> Result<Self, Reject> {
        let mut r = Reader { buf: bytes };
        take_label(&mut r, MANIFEST_LABEL)?;
        let manifest = Manifest {
            network: r.network()?,
            cube_id: r.u64()?,
            object_id: r.array()?,
            revision: r.u64()?,
            previous_manifest_hash: r.array()?,
            blob_hash: r.array()?,
            owner_binding_id: r.array()?,
            sender_binding_id: r.array()?,
            recipient_binding_id: r.array()?,
            recipient_key_epoch: r.u32()?,
            required_scheme_id: r.u32()?,
            t: r.array()?,
        };
        r.finish()?;
        let first = manifest.revision == 1;
        if manifest.cube_id > 0
            && manifest.object_id != [0; 16]
            && manifest.revision > 0
            && manifest.recipient_key_epoch > 0
            && first == (manifest.previous_manifest_hash == [0; 64])
        {
            Ok(manifest)
        } else {
            Err(Reject::Malformed)
        }
    }
}

/// What a reader holds when it checks a manifest against a blob.
#[derive(Clone, Debug)]
pub struct ManifestContext {
    pub network: Vec<u8>,
    pub cube_id: u64,
    pub owner_binding_id: Hash,
    pub owner_role: u8,
    pub owner_slh_public_key: [u8; slh::PUBLIC_KEY_LEN],
    /// The complete blob the manifest must describe.
    pub blob: Vec<u8>,
    /// The complete previous manifest of the retained chain, if any.
    pub previous_manifest: Option<Vec<u8>>,
    /// Highest revision recorded by a trusted local checkpoint; 0 when all
    /// local state was lost, in which case freshness cannot be shown.
    pub checkpoint_revision: u64,
}

/// Verifies a signed manifest. Check order: size and encoding, owner role,
/// pinned context and agreement with the blob, owner signature, chain to the
/// previous manifest, then the rollback checkpoint.
pub fn verify_manifest(manifest: &[u8], ctx: &ManifestContext) -> Result<Manifest, Reject> {
    let (record, signature) = split_signatures(manifest, 1)?;
    let parsed = Manifest::parse(record)?;
    if ctx.owner_role != 1 {
        return Err(Reject::PurposeInvalid);
    }
    let describes_blob = Header::parse(&mut Reader { buf: &ctx.blob }).is_ok_and(|_| {
        parsed
            == Manifest {
                previous_manifest_hash: parsed.previous_manifest_hash,
                ..Manifest::for_blob(&ctx.blob, ctx.owner_binding_id, None)
            }
    });
    let pinned = parsed.network == ctx.network && parsed.cube_id == ctx.cube_id && describes_blob;
    if !(pinned && env::slh_verify(&ctx.owner_slh_public_key, &[record], signature)) {
        return Err(Reject::AuthFailed);
    }
    let chained = match &ctx.previous_manifest {
        None => parsed.revision == 1,
        Some(previous) => {
            let previous_record =
                split_signatures(previous, 1).and_then(|(record, _)| Manifest::parse(record));
            previous_record
                .is_ok_and(|p| p.object_id == parsed.object_id && p.revision + 1 == parsed.revision)
                && parsed.previous_manifest_hash == h(&[previous])
        }
    };
    if !chained {
        return Err(Reject::ChainInvalid);
    }
    if parsed.revision < ctx.checkpoint_revision {
        return Err(Reject::Rollback);
    }
    Ok(parsed)
}

// --- Section 8 rotation -----------------------------------------------------

const ROTATION_LABEL: &str = "coincube-pq-rotate-v2";

/// The transition message both the old and the new SLH key sign.
pub fn rotation_message(
    network: &[u8],
    cube_id: u64,
    old_binding_id: &Hash,
    new_binding_id: &Hash,
    rotation_sequence: u64,
) -> Vec<u8> {
    [
        &label(ROTATION_LABEL)[..],
        network,
        &cube_id.to_be_bytes(),
        old_binding_id,
        new_binding_id,
        &rotation_sequence.to_be_bytes(),
    ]
    .concat()
}

/// What a peer holds when a pinned binding announces its replacement.
#[derive(Clone, Debug)]
pub struct RotationContext {
    pub network: Vec<u8>,
    pub cube_id: u64,
    /// The currently pinned binding and its ID.
    pub old_binding: Binding,
    pub old_binding_id: Hash,
    /// Highest rotation sequence already accepted for this subject and role.
    pub last_rotation_sequence: u64,
}

/// Verifies `message || old_sig || new_sig` and the complete new bundle.
/// Check order: size and encoding, the new bundle on its own, same subject
/// moving to a later epoch, pinned context, both signatures, then replay.
/// Returns the new binding and its ID; the caller advances its pin only then.
pub fn verify_rotation(
    record: &[u8],
    new_bundle: &[u8],
    ctx: &RotationContext,
) -> Result<(Binding, Hash), Reject> {
    let (message, signatures) = split_signatures(record, 2)?;
    let (old_sig, new_sig) = signatures.split_at(slh::SIGNATURE_LEN);
    let mut r = Reader { buf: message };
    take_label(&mut r, ROTATION_LABEL)?;
    let network = r.network()?;
    let cube_id = r.u64()?;
    let old_binding_id: Hash = r.array()?;
    let new_binding_id: Hash = r.array()?;
    let rotation_sequence = r.u64()?;
    r.finish()?;
    if cube_id == 0 || rotation_sequence == 0 {
        return Err(Reject::Malformed);
    }
    let (new_binding, actual_new_id) = env::verify_bundle(new_bundle)?;
    let old = &ctx.old_binding;
    let same_subject = new_binding.network == old.network
        && new_binding.cube_id == old.cube_id
        && new_binding.subject_id == old.subject_id
        && new_binding.role == old.role
        && new_binding.kem_profile == old.kem_profile;
    if !(same_subject && new_binding.key_epoch > old.key_epoch) {
        return Err(Reject::RotationInvalid);
    }
    let pinned = network == ctx.network
        && cube_id == ctx.cube_id
        && old_binding_id == ctx.old_binding_id
        && new_binding_id == actual_new_id;
    let signed = pinned
        && env::slh_verify(&old.slh_public_key, &[message], old_sig)
        && env::slh_verify(&new_binding.slh_public_key, &[message], new_sig);
    if !signed {
        return Err(Reject::AuthFailed);
    }
    if rotation_sequence <= ctx.last_rotation_sequence {
        return Err(Reject::Replay);
    }
    Ok((new_binding, actual_new_id))
}

// --- Section 6.1 restore ----------------------------------------------------

/// Regenerated key material must equal the pinned binding, or restore fails
/// closed: a wrong seed, passphrase, subject or epoch never overwrites it.
pub fn check_regenerated_keys(
    pinned: &Binding,
    slh_public_key: &[u8; slh::PUBLIC_KEY_LEN],
    secp_public_key: &[u8],
    kem_public_key: &[u8],
) -> Result<(), Reject> {
    if pinned.slh_public_key == *slh_public_key
        && pinned.secp_public_key == secp_public_key
        && pinned.kem_public_key_length as usize == kem_public_key.len()
        && pinned.kem_public_key_hash == env::kem_public_key_hash(kem_public_key)
    {
        Ok(())
    } else {
        Err(Reject::KeyMismatch)
    }
}

// --- Section 7 default-off gate ---------------------------------------------

/// Every switch of section 7.1 plus the rollout approval of section 7.1's
/// second paragraph, which no flag satisfies.
#[derive(Clone, Copy, Debug)]
pub struct Flags {
    pub desktop_build: bool,
    /// The authenticated account feature; absent, null or malformed is `None`.
    pub account_feature: Option<bool>,
    pub api_deployment: bool,
    pub mobile_build: bool,
    pub rollout_approved: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// Authorized read of an accepted v2 artifact or session.
    Read,
    HistoricalRead,
    CancelSession,
    Enroll,
    AdvertiseCapability,
    CreateSession,
    SubmitSignature,
    CustodyUpload,
    Reseal,
    KeyReturn,
    /// A v1 (ECIES) or plaintext write.
    LegacyWrite,
}

impl Operation {
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "read" => Operation::Read,
            "historical_read" => Operation::HistoricalRead,
            "cancel_session" => Operation::CancelSession,
            "enroll" => Operation::Enroll,
            "advertise_capability" => Operation::AdvertiseCapability,
            "create_session" => Operation::CreateSession,
            "submit_signature" => Operation::SubmitSignature,
            "custody_upload" => Operation::CustodyUpload,
            "reseal" => Operation::Reseal,
            "key_return" => Operation::KeyReturn,
            "legacy_write" => Operation::LegacyWrite,
            _ => return None,
        })
    }
}

/// Whether an operation may proceed. Reads survive every flag; v2 writes
/// need every flag and the rollout approval; a legacy write is refused once
/// the association or artifact has a persisted v2 floor, whatever the flags.
pub fn gate(operation: Operation, flags: Flags, v2_floor: bool) -> Result<(), Reject> {
    match operation {
        Operation::Read | Operation::HistoricalRead | Operation::CancelSession => Ok(()),
        Operation::LegacyWrite if v2_floor => Err(Reject::DowngradeRefused),
        Operation::LegacyWrite => Ok(()),
        _ => {
            let enabled = flags.desktop_build
                && flags.account_feature == Some(true)
                && flags.api_deployment
                && flags.mobile_build
                && flags.rollout_approved;
            if enabled {
                Ok(())
            } else {
                Err(Reject::Disabled)
            }
        }
    }
}

// --- Sections 5.1 and 8 persisted receiver state ----------------------------

fn blob_header(blob: &[u8]) -> Result<Header, Reject> {
    Header::parse(&mut Reader { buf: blob })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Received {
    /// Verified and decrypted now.
    Fresh(Vec<u8>),
    /// An exact retransmission: the prior result, with no second decrypt.
    Cached(Vec<u8>),
}

/// Digest of every caller-validated `OpenContext` field that must match
/// before a cached rail result can be returned on exact retransmission.
pub fn rail_context_digest(ctx: &env::OpenContext) -> Hash {
    let mut parts: Vec<u8> = Vec::new();
    parts.extend_from_slice(&env::label("coincube-pq-rail-cache-ctx-v2"));
    parts.extend_from_slice(&ctx.outer_scheme_id.to_be_bytes());
    parts.extend_from_slice(&env::lp(&ctx.network));
    parts.extend_from_slice(&ctx.cube_id.to_be_bytes());
    parts.push(ctx.purpose);
    parts.extend_from_slice(&env::lp(&ctx.sender_subject_id));
    parts.extend_from_slice(&ctx.sender_binding_id);
    parts.push(ctx.sender_role);
    parts.extend_from_slice(&ctx.sender_slh_public_key);
    parts.extend_from_slice(&env::lp(&ctx.recipient_subject_id));
    parts.extend_from_slice(&ctx.recipient_binding_id);
    parts.push(ctx.recipient_role);
    parts.extend_from_slice(&ctx.recipient_key_epoch.to_be_bytes());
    parts.extend_from_slice(&ctx.t);
    parts.extend_from_slice(&env::lp(&ctx.request_id));
    match &ctx.secrets {
        env::OpenSecrets::Rail {
            psk_id,
            psk_epoch,
            psk,
        } => {
            parts.push(1);
            parts.extend_from_slice(psk_id);
            parts.extend_from_slice(&psk_epoch.to_be_bytes());
            parts.extend_from_slice(psk);
        }
        env::OpenSecrets::Custody {
            secp_secret_key,
            kem_secret_key,
        } => {
            parts.push(2);
            parts.extend_from_slice(secp_secret_key);
            parts.extend_from_slice(&env::lp(kem_secret_key));
        }
    }
    h(&[&parts])
}

/// One direction of a signing rail as its receiver persists it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RailReceiver {
    /// Highest accepted message sequence. Never reset by a restart.
    pub last_sequence: u64,
    /// `(H(blob), H(context), result)` of the last accepted message.
    pub cache: Option<(Hash, Hash, Vec<u8>)>,
}

impl RailReceiver {
    pub fn receive(&mut self, blob: &[u8], ctx: &env::OpenContext) -> Result<Received, Reject> {
        let blob_hash = h(&[blob]);
        let ctx_hash = rail_context_digest(ctx);
        if let Some((cached_hash, cached_ctx, plaintext)) = &self.cache {
            if *cached_hash == blob_hash {
                if *cached_ctx != ctx_hash {
                    return Err(Reject::AuthFailed);
                }
                return Ok(Received::Cached(plaintext.clone()));
            }
        }
        let ctx = env::OpenContext {
            last_sequence: self.last_sequence,
            ..ctx.clone()
        };
        let plaintext = env::open(blob, &ctx)?;
        self.last_sequence = blob_header(blob)?.message_sequence;
        self.cache = Some((blob_hash, ctx_hash, plaintext.clone()));
        Ok(Received::Fresh(plaintext))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Committed {
    New,
    /// The idempotent retry of an interrupted commit.
    Already,
}

/// The canonical revision of one durable custody object as a reader
/// persists it: compare-and-swap on the accepted revision and blob hash.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyStore {
    pub accepted: Option<(u64, Hash)>,
}

impl CustodyStore {
    pub fn commit(&mut self, blob: &[u8], ctx: &env::OpenContext) -> Result<Committed, Reject> {
        let ctx = env::OpenContext {
            accepted: self.accepted,
            historical: false,
            ..ctx.clone()
        };
        env::open(blob, &ctx)?;
        let entry = (blob_header(blob)?.revision, h(&[blob]));
        if self.accepted == Some(entry) {
            Ok(Committed::Already)
        } else {
            self.accepted = Some(entry);
            Ok(Committed::New)
        }
    }
}
