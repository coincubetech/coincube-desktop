# Desktop Option B: post-quantum envelope v2 candidate

Status: **proposal for independent cryptographic and peer-owner review**.
Task: [CDSK-52](https://linear.app/tirith-technology/issue/CDSK-52).
This document allocates candidate bytes, not production registry entries. Its
MUSTs describe the proposed contract. Approval of this draft does not authorize
production writes, a format migration, or a claim that Bitcoin signatures are
post-quantum safe. Only synthetic material may be used for design verification.

Option B uses no structured-lattice primitive: SLH-DSA-SHA2-256s binds peer keys,
a pairwise 256-bit PSK protects the signing rail, and Classic McEliece plus
secp256k1 protects durable custody artifacts. Both hybrid inputs are mandatory.
The root derivation, hybrid combiner, remote bootstrap and parameter choices
below are proposals requiring independent cryptographic review, not approved
custom cryptography. No cryptographic implementation changes in CDSK-52.

## 1. Scope, existing behavior and review entry points

The current [Connect protobuf](../grpc/connect.proto) has
`PAYLOAD_SCHEME_UNSPECIFIED = 0`, `PAYLOAD_SCHEME_PLAINTEXT = 1` and
`PAYLOAD_SCHEME_ECIES_V1 = 2`; `PayloadEnvelope` has fields 1 through 4.
[transport.rs](../coincube-gui/src/services/connect/crypto/transport.rs) uses
secp256k1 ECIES and request-id AAD. It generates independent device transport
keys. [key_role.rs](../coincube-gui/src/services/connect/crypto/key_role.rs)
explicitly documents that relayed transport keys are not pinned. V2 must not
inherit an assumption that a server-supplied public key authenticates a peer.

Custody here means encrypted xpubs, descriptors, inheritance seed artifacts and
recovery-key return envelopes. It does not change spending keys, Bitcoin script,
PSBT semantics, biometric/duress gates, release authorization or server access
control. Seed artifacts remain subject to the existing explicit recovery policy;
the signing rail carries only PSBTs, signed PSBTs and signing descriptors.

Review entry points:

- [Byte-exact candidate](#2-byte-exact-candidate): registry, bindings, transcripts,
  deterministic custody derivation and both envelope constructions.
- [Default-off peer contract](#7-default-off-flags-and-wire-contract): flag
  placement, read/write gates and absent/unauthenticated/mismatched cases.
- [Independent review checklist](#10-independent-review-checklist): open decisions
  and evidence required before any production writer can be enabled.

## 2. Byte-exact candidate

### 2.1 Encoding rules and registry

`||` concatenates bytes. `u8`, `u16`, `u32`, `u64` are unsigned, fixed-width,
big-endian integers; no native-endian encodings or varints inside a v2 blob.
`LP(x) = u32(len(x)) || x`, counting bytes. `L(s)` is the ASCII spelling of `s`
followed by exactly one zero byte. `H(x) = SHA-512(x)` (64 bytes).
HKDF below means RFC 5869 with HMAC-SHA-512; Extract and Expand are distinct
operations. AES means AES-256-GCM, 12-byte nonce, 16-byte appended tag, no padding.
All strings explicitly described as IDs are ASCII bytes `0x21..0x7e`, 1..128
bytes, compared byte-for-byte, with no case folding. Empty IDs are permitted only
where specified. Numeric Cube/key row IDs use canonical positive decimal ASCII
when an ID string is required (no sign or leading zero). Cube IDs elsewhere are
positive `u64`. A request ID is a nonempty ID string, never a server substitute.

The proposed `scheme_id` is **one u32**, with high 16 bits the registry version
and low 16 bits the suite. Values select an entire construction, including
encoding, KDF, labels, parameter set and signature mode. They are not strength
scores; never negotiate by taking the largest integer.

| Hex bytes | Symbol | Permitted purpose |
| --- | --- | --- |
| `00 00 00 00` | INVALID | Always reject; never means legacy |
| `00 02 00 01` | BINDING_SLH_SHA2_256S_V2 | Key-binding records only |
| `00 02 00 02` | SIGNING_PSK_V2 | Pairwise signing payloads only |
| `00 02 00 03` | CUSTODY_MCELIECE8192128_SECP256K1_V2 | Durable custody and recovery return only |

All other values are unassigned and rejected, including unknown v2 suites and
future versions. Legacy ECIES strings/enums retain their existing meaning and
parser; no numeric v1 alias is invented. Any approved change to these candidate
bytes after interoperability fixtures are frozen needs a fresh suite allocation.
Reserved values cannot silently acquire a different algorithm under one ID.

Candidate protobuf addition: `PAYLOAD_SCHEME_PSK_V2 = 3` and
`bytes envelope_v2 = 5` in `PayloadEnvelope`. Existing field numbers and enum
values never change. For a v2 payload, fields 2/3/4 (`ephemeral_pubkey`, `nonce`,
`ciphertext`) MUST be empty; field 5 contains the complete blob from section 5.
Field 1 remains the request's target device ID; on a returned signature it remains
empty, while the authenticated header names the actual desktop recipient.
An empty field 5, mixed legacy/v2 fields, or an unknown payload enum is an error.
For example, request field 10 selecting enum 3 encodes as `50 03` in protobuf;
field 5's bytes tag is `2a`, followed by the protobuf length and the blob.
These additions require API-owner reservation checks; they are not edits to
`grpc/connect.proto` in this task.

Candidate REST v2 shape is exactly `{"scheme_id":"00020003","envelope_v2":"…"}`:
`scheme_id` is eight lowercase hexadecimal characters encoding the u32, and
`envelope_v2` is lowercase hex of the complete binary blob. The ellipsis is
notation, never literal wire data. Reject duplicate keys, odd/uppercase hex,
legacy envelope fields alongside v2 fields, and an outer/inner ID disagreement.
JSON order/whitespace is irrelevant; cryptography always covers binary bytes.
For protobuf, bytes fields are raw binary, never hex. API endpoint/response
field placement still requires section 10 approval.

### 2.2 Network, roles and purposes

Every binding, derivation, capability and envelope contains the identical
66-byte network value:

```text
N = u16(network_code) || genesis[32] || signet_challenge_hash[32]
```

Candidate codes: `0001` Bitcoin mainnet, `0002` testnet3, `0003` testnet4,
`0004` signet, `0005` regtest, `0101` Bitcoin Blake2b mainnet, `0102` Bitcoin
Blake2b regtest. Unassigned codes fail closed. `genesis` is the displayed
64-character genesis block hash decoded left-to-right, without byte reversal.
The challenge hash is SHA-256 of the raw signet challenge script for signet,
and 32 zero bytes otherwise. Both come from trusted local chain configuration,
never a peer hint. Different custom signets are distinct; regtest deployments
with identical N must also use distinct authenticated Cube/pair identities.

Key roles are `01` owner-self custody, `02` heir custody, `03` Cube xpub
recipient, `04` device signing rail. These describe cryptographic use, not the
Vault's primary/recovery/safety-net spending role. Keys are separate for every
N, Cube, subject, role and epoch; none is a Bitcoin signing child, descriptor
key, LAN TLS identity, passkey, or v1 ECIES transport key.

Envelope purposes are `01` xpub, `02` descriptor, `03` seed recovery artifact,
`04` recovery-key return, `10` signing PSBT, `11` signed PSBT, `12` signing
descriptor (hex byte values). SIGNING_PSK_V2 accepts only `10..12` and device
role `04` on both ends. CUSTODY accepts only `01..04`; recipient roles are `03`
for xpub, `01` or `02` for descriptor/seed, and `04` for a recovery-key return.
The latter requires a separately enrolled hybrid-capable return key, not the
old ECIES transport key. Owner-self/descriptor/seed writers use role `01`;
xpub writers may use the enrolling device's role `04`; recovery-key return
writers use role `01` or `02`. An invalid role/purpose combination is rejected
before decrypting. Each binding's subject must also be authorized for that Cube
and operation under the existing app policy; role bytes grant no permission.

## 3. SLH-DSA key binding and authenticated capability transcript

### 3.1 Binding record and trust anchor

Use **pure SLH-DSA-SHA2-256s**, FIPS 205, with an empty FIPS context and no
external prehash mode. Public key: 64 bytes; secret key: 128 bytes; signature:
29,792 bytes. Sign the complete labeled message below. Candidate deterministic
signing uses FIPS 205's deterministic option (`addrnd = PK.seed`); changing to a
randomized policy requires review and new reproducibility fixtures.

```text
B = "CPQB"                              # 43 50 51 42
 || u32(0x00020001) || N || u64(cube_id)
 || LP(subject_id) || u8(role) || u32(key_epoch)
 || u16(derivation_profile)
 || slh_public_key[64] || LP(secp_public_key)
 || u16(kem_profile) || u32(kem_public_key_length) || kem_public_key_hash[64]

binding_id = H(L("coincube-pq-binding-id-v2") || B)
slh_sig = SLH.Sign(slh_sk, L("coincube-pq-binding-v2") || B)
ec_sig  = ECDSA.Sign(secp_sk, SHA256(L("coincube-pq-binding-ec-v2") || B))
bundle  = LP(B) || slh_sig[29792] || LP(ec_sig) || LP(kem_public_key)
```

`key_epoch` is positive, monotonic and never reused for a subject/role.
Derivation profiles: `0001` seed-derived custody (section 6.1); `0002` random
device key material. secp keys are compressed SEC1, exactly 33 bytes, a valid
non-infinity secp256k1 point. ECDSA signatures use RFC 6979 HMAC-SHA-256,
64-byte `r || s` unsigned big-endian scalars, low-s only, no DER or recovery byte.
Verify both signatures against B when a secp key is present. That proves control
of those two private keys, not the identity of a previously unknown person.

KEM profile `0001` is Classic McEliece `mceliece8192128` (not `8192128f`): public
key 1,357,824 bytes, secret key 14,120 bytes, encapsulation ciphertext 208 bytes,
shared secret 32 bytes. Its binding carries the exact public key length and
`H(L("coincube-pq-kem-public-v2") || kem_public_key)`. Verify length/hash against
the separately supplied public bytes before encapsulation. Never reconstruct
a McEliece key from a Bitcoin xpub.

Rail-only device bindings may use KEM profile `0000`, public length 0, hash
`00` repeated 64, empty `secp_public_key`, empty `ec_sig` and empty KEM public
key; those bindings cannot receive custody. Hybrid-capable return-device
bindings use role `04`, profile `0002` and the complete hybrid key fields.
Custody roles `01..03` require KEM profile `0001` and the secp key. Profile `0000`
with any nonempty associated field, or profile `0001` with a missing field,
is malformed. A full binding has exactly one SLH signature; trailing bytes
and noncanonical encodings fail.

Self-signing B does **not** bootstrap trust. Pin the peer's `binding_id` through
an independently authenticated pairing/enrollment ceremony, including recipient
and Cube identity, network and role. A QR may carry the complete fingerprint
and enrollment transcript; it must not carry the wallet seed. A classical
server login, TLS connection, old secp signature, or server `ResolveSigners`
response alone is insufficient for a new post-quantum trust claim. Existing
v1 associations need explicit enrollment, not automatic promotion. Verify
private-KEM possession with an authenticated encapsulation/key-confirmation
challenge before accepting a custody recipient; its final ceremony is a review
gate. A changed binding requires approved rotation (section 8), never TOFU again.

### 3.2 Capability records

Raw `capabilities` strings are discovery hints, not authenticated negotiation.
Candidate hint strings are exactly `pq-binding-slh-sha2-256s-v2`,
`payload-psk-v2` and `custody-mceliece8192128-secp256k1-v2`. Hints never permit
sealing. Each end must exchange and SLH-verify the following record against
its already pinned binding:

```text
C = "CPQC" || u32(0x00020001) || N || u64(cube_id)
 || self_binding_id[64] || peer_binding_id[64]
 || initiator_challenge[32] || responder_challenge[32]
 || u64(capability_sequence) || u64(expires_at)
 || u8(write_enabled)
 || u16(read_count)  || read_scheme_ids[read_count * 4]
 || u16(write_count) || write_scheme_ids[write_count * 4]
 || u32(required_signing_scheme) || u32(required_custody_scheme)
 || psk_id[32] || u32(psk_epoch)
CS = C || SLH.Sign(self_slh_sk, L("coincube-pq-capability-v2") || C)
T = H(L("coincube-pq-negotiation-v2") || LP(CS_initiator) || LP(CS_responder))
```

Counts are at most 16; lists are strictly increasing, unique registry IDs for
encryption suites only. A zero required scheme means this enrollment has no v2
requirement for that purpose, not permission to downgrade an established v2
association. `write_enabled` is exactly 0 or 1; 0 requires an empty write list.
Use zeros for PSK ID/epoch only on custody-only negotiations. For signing, both
records must name the same enrolled nonzero PSK ID and positive PSK epoch.
`expires_at` is Unix seconds; live acceptance requires
`now <= expires_at <= now + 300` using the verifier's local clock. Both
challenges are fresh CSPRNG bytes, with
their initiator/responder ordering fixed in both records. Sequence numbers are
positive and strictly increase per binding; persist accepted maxima. An
untrusted server timestamp cannot extend freshness.

Both records must agree on N, Cube, pair identities, challenges and required
schemes. Signing requires mutual read/write support for `00020002`; custody
requires the writer's write and recipient's read support for `00020003`, and
both write-enabled gates for enrollment/confirmation. No implicit suite choice
or lower-suite retry exists. Persist both signed records and T in the public
enrollment/session manifest so historical readers/restores can validate the
accepted negotiation without pretending an expired capability permits a new
write. Each signer has its own pair and T; all envelopes within one signing
session nevertheless use enum 3 and the same signing-suite ID.

## 4. Pairwise 256-bit PSK enrollment and signing keys

Create an independent PSK for every desktop-device/signer-device pair, N and
Cube. It is never account-wide, shared across signers, a PIN/password, an xpub
hash, a wallet seed, or a classical ECDH result. It is not uploaded to Connect.
The proposed local bootstrap uses 32 independent CSPRNG bytes transferred over
an authenticated out-of-band pairing channel, with the pinned fingerprints of
both bindings. A QR containing that secret is sensitive, single-use and must
never be logged, screenshotted into task evidence, or relayed through the API.

**Remote PSK bootstrap is unresolved.** Do not send the PSK or bootstrap secret
over the existing ECIES rail or a TLS-only/API-mediated channel and call it
post-quantum protected. Remote enrollment/writes remain blocked until an
independently reviewed channel supplies high-entropy confidential bootstrap
material and authenticated peer identities. A short human comparison code can
authenticate an approved protocol; it cannot supply 256 bits of PSK entropy.
An alternative KEM/bootstrap protocol needs a separate reviewed allocation if
it changes these bytes. No automatic classical fallback is proposed.

Candidate local derivation and mutual confirmation:

```text
P = L("coincube-pq-pair-v2") || N || u64(cube_id)
 || desktop_binding_id[64] || signer_binding_id[64]
 || psk_id[32] || u32(psk_epoch)
pair_prk = HKDF-Extract(salt = H(P), IKM = bootstrap_secret[32])
PSK = HKDF-Expand(pair_prk, info = L("coincube-pq-pair-secret-v2") || P, L = 32)
confirm_desktop = HMAC-SHA512(PSK, L("coincube-pq-confirm-desktop-v2") || P)
confirm_signer  = HMAC-SHA512(PSK, L("coincube-pq-confirm-signer-v2") || P)
```

`psk_id` is a fresh nonzero random 32-byte public identifier; `psk_epoch` begins
at 1 and increases on replacement. Require both constant-time confirmations
before committing enrollment; wipe bootstrap material afterwards. Bind the
confirmation exchange to the pinned enrollment ceremony; unauthenticated MACs
alone do not establish identities. Store PSKs in OS-backed secret storage,
with account/device/Cube/network scoping and explicit revocation. Device loss,
reinstall or logout must not silently re-enroll or regenerate a pair from
public metadata. Existing v1 transport keys remain separate.

## 5. Common header and signing-rail envelope

### 5.1 Header, payload and size bounds

All v2 ciphertexts start with this exact header; no implicit/default fields:

```text
E = "CPQ2" || u32(scheme_id) || N || u64(cube_id) || u8(purpose)
 || LP(sender_subject_id) || LP(recipient_subject_id)
 || sender_binding_id[64] || recipient_binding_id[64]
 || u32(recipient_key_epoch)
 || object_id[16] || u64(revision) || previous_envelope_hash[64]
 || LP(request_id) || u64(message_sequence) || T[64]
```

Magic is `43 50 51 32`; suite `00020002` therefore starts
`43 50 51 32 00 02 00 02`. Subject IDs and binding IDs must match the pinned
sender/recipient records, with their authorized roles and N/Cube. Object IDs
are nonzero random 16-byte values, treated as raw bytes (no UUID byte swapping).
Revision starts at 1; initial previous hash is 64 zero bytes. Later revisions
use `H(complete_previous_blob)`, including its signature. Recipient epoch must
equal the recipient binding's epoch, never a server-selected default.

Rail request IDs are the session's original client-generated ID. Custody
purposes `01..03` require an empty request ID and message sequence 0; recovery
return `04` requires its original decrypt-request ID and a positive sequence.
Rail sequences start at 1, increase persistently per PSK epoch and direction,
and never wrap/reset on restart. The receiver rejects duplicate/conflicting
sequences; an exact cached retransmission may return the prior result without
decrypting/signing again. Each new rail message has a fresh sequence/object ID,
revision 1 and zero previous hash; retry sends the cached bytes. Recovery-return
sequences increase per sender/recipient binding pair and recipient epoch and
obey the same replay rule. Durable custody re-seals keep the stable object ID
and advance its revision. Never re-encrypt with a reused complete header.

Plaintext is at most 1,048,576 bytes, ciphertext at most 1,048,592 bytes, and
each complete binary blob/bundle at most 2,097,152 bytes. Enforce all bounds
and exact suite lengths before allocation, key generation or decrypt. LP lengths
must fit the containing blob; reject overflow, truncation and trailing bytes.
Transport body limits must accommodate hex expansion plus JSON/protobuf framing
without unbounded allocations; the API owner must approve them. These are v2
candidate limits, not a change to v1 accepted payload sizes.

### 5.2 PAYLOAD_SCHEME_PSK_V2

```text
M = psk_id[32] || u32(psk_epoch) || nonce[12]
ct_len = u32(plaintext_length + 16)
prk = HKDF-Extract(salt = H(L("coincube-pq-rail-salt-v2") || T), IKM = PSK[32])
K = HKDF-Expand(prk,
      info = L("coincube-pq-rail-key-v2") || H(E || M[0:36]), L = 32)
AAD = L("coincube-pq-rail-aad-v2") || E || M || ct_len
ct = AES.Seal(K, nonce, plaintext, AAD)
unsigned_blob = E || M || ct_len || ct
blob = unsigned_blob
    || SLH.Sign(sender_slh_sk, L("coincube-pq-envelope-sign-v2") || unsigned_blob)
```

`M[0:36]` means the PSK ID plus its u32 epoch, excluding the nonce. Nonce is
fresh CSPRNG output for every new seal; per-message K also separates request,
sender, recipient, sequence, purpose and network. Cap each PSK epoch at
2^20 new messages in either direction, then rotate. Do not use wall-clock time
as a nonce/counter. The signature is exactly 29,792 bytes at the end, never an
LP field. Verify its pinned sender identity before returning any plaintext.

One request PSBT envelope per selected signer pair, and a separate purpose `12`
descriptor envelope where needed. Responses use purpose `11`, reverse sender
and recipient, and bind the same request ID. Cross-direction, PSBT/descriptor,
different target or different session substitution fails authentication.
Purposes `10`/`11` carry the raw binary PSBT serialization (magic `70736274ff`),
never base64 text; purpose `12` carries the exact UTF-8 checksummed descriptor.
The app validates the decrypted descriptor/PSBT, network, intended signer,
transaction outputs, fees and policy before presenting WYSIWYS or merging a
partial signature. Authentication does not make a PSBT safe to sign.

Enum 3 sessions MUST leave `SigningSession.psbt`, create-request `psbt` and
signature `signed_psbt` empty, carry only v2 envelopes, and have exactly one
expected envelope of each required purpose per target. No mixed-scheme signer
set, plaintext TxSummary, server PSBT parsing, or plaintext copy in telemetry.
Reject a missing creator binding/PSK, unexpected target, mixed fields, scheme
mismatch, or any pre-decryption `descriptor_id` header mismatch against a known
local Vault before biometric approval/decryption. Because `descriptor_id` hashes
the decrypted descriptor bytes (`grpc/connect.proto`), verify that the decrypted
purpose-12 descriptor matches `descriptor_id` and the expected Vault descriptor
after decryption and before approval or signing. Apply existing duress and
authorization refusals before any secret-dependent work.
Externally return one generic authentication failure for a wrong PSK, bad
signature, wrong binding or bad GCM tag; do not expose a decryption oracle.

### 5.3 Synthetic framing example

For a framing-only fixture, use `cube_id=42`, sender `desktop-qa`, recipient
`signer-qa`, request `req-qa-0001`, all epochs/revision/sequence 1, purpose `10`,
object ID `11` repeated 16, sender/recipient binding IDs `22`/`33` each repeated
64, previous hash all zero and T `44` repeated 64 (all hex byte notation).
Use network code `0005`, a **fake** genesis of `aa` repeated 32 and a zero
challenge hash. This N is synthetic and must not pass a real network check.
The header E is 417 bytes and starts `43505132000200020005`; M is 48 bytes.
For a three-byte plaintext the ciphertext length prefix is `00000013`, and
the complete signing blob is 30,280 bytes including the signature. This checks
framing only; the repeated fingerprints are not valid bindings and no real
signature/ciphertext is asserted. CDSK-78 supplies cryptographic known answers.

## 6. Deterministic Classic McEliece + secp256k1 custody

### 6.1 Deterministic recipient keys

Candidate KEM is the non-`f` `mceliece8192128` parameter set and the seeded
key-generation algorithm in the Classic McEliece specification dated
2022-10-23. Its initial delta is exactly 32 bytes; run the specification's
deterministic expansion, rejection and retry sequence unchanged. Do not replace
it with a library RNG seeded by an unspecified DRBG, add an external retry
counter, or serialize a platform-specific secret-key structure. The output
must be the specification's canonical public/secret byte arrays. Pinning and
auditing an implementation that exposes this exact operation is still a gate;
this draft does not certify a library or provide a completed KAT.

For custody roles, let `seed` be the owner's/recipient's own 64-byte BIP39 seed
(with its exact normalized passphrase), never an account xprv or public xpub:

```text
D = N || u64(cube_id) || LP(subject_id) || u8(role) || u32(key_epoch) || u16(1)
root = HKDF-Extract(salt = H(L("coincube-pq-custody-root-v2")), IKM = seed)
delta = HKDF-Expand(root, L("coincube-pq-mceliece-keygen-v2") || D, 32)
(kem_pk, kem_sk) = McEliece.SeededKeyGen(delta)
candidate_i = HKDF-Expand(root,
    L("coincube-pq-secp-keygen-v2") || D || u32(i), 32)
slh_seeds = HKDF-Expand(root, L("coincube-pq-slh-keygen-v2") || D, 96)
```

Starting at i=0, interpret candidate_i as a 256-bit big-endian integer and
accept the first value in `[1, secp256k1_order - 1]`; no modulo reduction.
Failure through `i = 2^32-1` aborts. Its compressed public key is the custody
secp key. Split slh_seeds into 32-byte `SK.seed || SK.prf || PK.seed` and use
FIPS 205's internal key-generation operation with those three seeds.
Device profile `0002` instead obtains independent random delta, valid secp
scalar and the three SLH seeds from the OS CSPRNG; it is not mnemonic-restorable.
Rail-only devices need only the SLH material. Neither profile reuses v1 keys.

The same seed and D must reproduce both custody keys and binding bytes on all
platforms. The new derivation is deliberately not BIP32 `/7000` or an existing
encryption-child path. Different N/roles/epochs/subjects must yield different
keys. Persist D, the derivation profile and pinned public bindings in the
authenticated recovery manifest; restoring the mnemonic without the right
passphrase, Cube identity, subject and epoch is insufficient. Secret cache
loss may regenerate custody keys, but a public-key/hash mismatch fails closed;
never overwrite a historical epoch on regeneration. A new epoch derived from
the same seed is not recovery from a compromised seed.

### 6.2 Hybrid seal and open

Resolve and authenticate the recipient's complete hybrid binding and public
KEM bytes before sealing. KEM encapsulation and EC ephemeral scalar/nonce are
fresh randomized operations; **only recipient key generation is deterministic**.
Both secrets enter a single length-framed KDF in the fixed KEM-then-EC order:

```text
(kem_ct[208], ss_pq[32]) = McEliece.Encaps(recipient_kem_pk; fresh_OS_randomness)
e = fresh uniform valid secp256k1 scalar
ephemeral_pubkey[33] = compressed_SEC1(e * G)
ss_ec[33] = compressed_SEC1(e * recipient_secp_public_key)
M = u16(1) || kem_ct[208] || ephemeral_pubkey[33] || nonce[12]
ct_len = u32(plaintext_length + 16)
salt = H(L("coincube-pq-custody-salt-v2") || E || M)
prk = HKDF-Extract(salt, IKM = LP(ss_pq) || LP(ss_ec))
K = HKDF-Expand(prk,
      info = L("coincube-pq-custody-key-v2") || H(E || M), L = 32)
AAD = L("coincube-pq-custody-aad-v2") || E || M || ct_len
ct = AES.Seal(K, nonce, plaintext, AAD)
unsigned_blob = E || M || ct_len || ct
blob = unsigned_blob
    || SLH.Sign(sender_slh_sk, L("coincube-pq-envelope-sign-v2") || unsigned_blob)
```

EC shared secret is the **raw compressed point**, not libsecp256k1's default
hashed ECDH. On open, validate E/M and pinned bindings, verify the SLH signature,
derive `ss_ec = compressed_SEC1(recipient_secp_sk * ephemeral_pubkey)`, and
decapsulate `ss_pq` using the exact bound McEliece key. McEliece implicit rejection
must remain intact. Any failure yields the same external authentication error;
there is no EC-only, KEM-only, all-zero-secret or alternate-parameter retry.
Erase e, shared secrets, PRKs and unwrapped K promptly. The proposed combiner's
security if either primitive fails needs specialist analysis; concatenation
alone is not a proof of hybrid security or of a uniform 256-bit security level.

Xpub plaintext is its exact ASCII serialization; descriptor plaintext is the
exact UTF-8 checksummed descriptor, validated after decrypt. A seed artifact is
the existing versioned recovery payload's bytes, never raw text automatically
transferred by this proposal. A recovery-key return carries exactly the 32-byte
artifact AES key, encrypted to the enrolled hybrid return key with purpose `04`
and its decrypt-request ID. The candidate authenticated operation record is:

```text
R = L("coincube-pq-recover-request-v2") || N || u64(cube_id) || LP(request_id)
 || artifact_blob_hash[64] || requester_binding_id[64] || return_binding_id[64]
 || u64(expires_at) || challenge[32]
request_record = R || SLH.Sign(requester_slh_sk, R)
```

The requester/return bindings are pinned role `04` bindings, and the return
binding must be hybrid-capable. Challenge is fresh CSPRNG output; apply the
same live expiry bound as capabilities. The return writer verifies the request
signature, current authorization and exact artifact hash before deriving K.
Both ends persist the unique request ID to R mapping; reuse with a different
artifact or return key fails. The reply's authenticated E names that request
ID, the approved return binding and the authorized return writer. On receipt,
match the pending R and verify the returned K opens that exact artifact before
accepting it; consume the request once. Transport allocation and retention of
this signed record require API-owner review. Never return K in clear or
wrap it under old ECIES after a v2 artifact request; an old desktop cannot
recover a v2 artifact. Owner policy, user consent and recovery authorization
still govern when this operation may occur.

## 7. Default-off flags and wire contract

### 7.1 Placement and independent read/write gates

| Owner | Exact flag(s) | Candidate behavior |
| --- | --- | --- |
| Desktop | `COINCUBE_ENABLE_QUANTUM_HARDENING`; Rust `feature_flags::QUANTUM_HARDENING_ENABLED` | Existing build-time flag defaults false. Off emits no v2 registration, capability, enrollment, PSK, ciphertext or migration write. On is only QA eligibility. |
| Connect API | deployment `QUANTUM_HARDENING_ENABLED`; authenticated feature response `quantum_hardening_enabled` | Deployment unset/false forces false. Proposed account-level feature field defaults false on absent/null/malformed values. Eligibility never derives from an anonymous preview, client flag or public plan document. |
| COINCUBE Mobile | `COINCUBE_ENABLE_QUANTUM_HARDENING`; `plan_feature_info.dart::quantumHardeningEnabled` | Proposed build default false and parsed account-feature default false. Both must be true before enrollment, capability advertisement, PSK use or v2 writes. |

The API/Mobile names and placement here are the proposed peer contract, not a
claim that those repositories have been inspected or implemented in CDSK-52.
Proposed API surface: `quantum_hardening_enabled` on the authenticated account
feature response consumed by Desktop and Mobile, with the deployment switch
as a server-side ceiling. API owner must confirm its actual feature DTO,
authorization layer, caches, schema/proto casing and every route before freeze.
Do not infer this security gate solely from a paid plan or UI visibility.

Production writes additionally require approval of this spec, CDSK-78 evidence,
CDSK-79 evidence, independent cryptographic approval and the separately tracked
owner rollout issues. All remain blocked until those gates are satisfied.
Setting any/all flags true does not satisfy them. Proposed API enforcement
covers device/binding registration, bootstrap/confirmation, create session,
submit signature, xpub enrollment/re-upload, escrow upload/re-seal and recovery
return writes, not just discovery. Existing v1 writes retain their existing
floor and permission rules for associations that have never opted into v2.

Read support is a separate persisted format obligation. Before flags can be
rolled back, an implementation capable of v2 must retain authenticated reading
of previously accepted v2 artifacts/sessions using retained keys and manifests,
even when new writes/advertisements are disabled. Read does not authorize a new
signature, key-return response, re-seal or session creation; those are writes.
API off may return already stored opaque v2 data to authorized readers, but
must reject any new v2 mutation. A client without a v2 reader reports
`update required` and preserves the blob; it never tries the legacy parser.
The current code acquires no new reader or writer from this document.

### 7.2 Traceable negotiation and failure cases

Evaluate app/account flags and policy first, then discovery, authenticated
bindings/PSK, fresh section 3.2 negotiation, and finally envelope creation.
The following are candidate semantic errors; API transport status mapping
requires owner review. None authorizes a downgrade.

| Observed case | Proposed write behavior | Read/legacy consequence |
| --- | --- | --- |
| All defaults; no previously opted-in association | Emit no v2 fields or hints; use existing v1 rules | Existing v1 UX/wire behavior unchanged |
| Local build off, account feature absent/false/malformed, API deployment off, or Mobile getter false | `QH_DISABLED`; no v2 write or enrollment | Retain accepted v2 reads; never lower a persisted v2 floor |
| Flag/capability supplied only by unauthenticated invite preview, cache from another account or raw hint string | `QH_CAPABILITY_UNAUTHENTICATED`; ignore as authorization | No v2 trust transition; retain v1 only for an association never enrolled in v2 |
| Selected peer has no capability, binding or PSK | `QH_ENROLLMENT_REQUIRED`; no session/envelope created | An explicitly v2 operation stops; no retry as ECIES/plaintext |
| Valid bundle signature but unpinned identity, substituted key or missing KEM possession confirmation | `QH_PEER_UNVERIFIED`; require approved enrollment | Do not replace existing pins or accept server-selected recipients |
| Signed capability expired/replayed or wrong challenge, account, Cube, N, role or binding | `QH_CAPABILITY_INVALID`; no write | Previously stored ciphertext uses its recorded historical receipt, not this live claim |
| Different suite/parameter/PSK epoch, required scheme disagreement, no mutual support, or one signer only v1 | `QH_CAPABILITY_MISMATCH`; no mixed session or partial creation | Sender must resolve enrollment/update; no automatic fallback |
| Authenticated mutual support, flags on, approved rollout, correct pins/PSK and fresh T | Create only the exact negotiated v2 suite | Persist T, enrollment and minimum accepted format before upload/ack |
| Incoming unknown scheme/version, outer/inner disagreement, legacy fields plus v2, or v2 data plus plaintext | Reject with `QH_SCHEME_INVALID` before secret work | Preserve data for a future reader; no trial decryption as v1 |
| API flag flips off after PSBT creation but before signature submission | Refuse new signature submission; retain encrypted session for read/cancel | A retry cannot submit clear `signed_psbt` or an ECIES wrapper |
| Flag off after custody upload | Authorized read remains possible; re-seal/key-return is blocked | Do not delete ciphertext or key epochs as a kill-switch side effect |

Absence is not an offer of a weaker suite. Before enrollment, users can still
initiate an existing v1 workflow under its existing policy. An operation
requested as v2, a v2-required association, or an enrolled peer losing its
advertisement always fails closed instead. Minimum formats are persisted per
peer/Cube/N and per artifact; server capability stripping or a relayed old
snapshot cannot reset them. A read of an archived v1 revision is explicitly
historical, not authority to replace the current v2 revision.

## 8. Phased re-seal, rotation and historical ciphertext

1. **Review and inventory.** Keep defaults off. Inventory recipient roles,
   xpub/descriptor disclosures, existing artifact revisions, key epochs,
   devices and backups. No background decrypt/re-encrypt job in this phase.
2. **Reader and enrollment preparation.** Ship reviewed readers before enabling
   writers; enroll/pin keys, prove custody-key possession, establish pairwise
   PSKs and back up public recovery manifests. Confirm all required peers can
   read and recover. Enforce policy locally and on every API mutation path.
3. **Synthetic opt-in.** CDSK-78 reproduces bytes across implementations and
   benchmarks hardware/limits; CDSK-79 verifies disclosure paths. Exercise
   failed enrollment, flag rollback, interrupted uploads and actual recovery.
   No production v2 writes until independent cryptographic approval and owner
   rollout gates explicitly allow them.
4. **Explicit per-artifact re-seal.** An authorized unlocked client decrypts v1,
   validates its payload and pins, and creates a fresh hybrid ciphertext for
   each approved recipient. No server plaintext migration. A provisional v2
   copy is not canonical until recipient key confirmation/recovery verification
   and compare-and-swap against the old revision/blob hash succeed. Commit the
   signed manifest, new revision and format floor atomically; retry interrupted
   work idempotently without losing the old recoverable copy.
5. **Retire old write formats.** After verified coverage, reject v1 writes for
   migrated associations/artifacts. No ongoing dual-write of equivalent secrets
   under v1: a retained ECIES copy retains its weaker confidentiality. Retain
   legacy readers only for explicitly historical data and approved recovery.

The candidate public manifest is this exact record, followed by the owner's
fixed-length SLH signature over the complete record (pure mode, empty context):

```text
manifest_record = L("coincube-pq-manifest-v2") || N || u64(cube_id)
 || object_id[16] || u64(revision) || previous_manifest_hash[64] || H(blob)[64]
 || owner_binding_id[64] || sender_binding_id[64] || recipient_binding_id[64]
 || u32(recipient_key_epoch) || u32(required_scheme_id) || T[64]
manifest = manifest_record || SLH.Sign(owner_slh_sk, manifest_record)
```

The owner binding is the pinned, authorized role `01` binding for that Cube;
verify every manifest field against the blob and retained binding records.
An enrolling phone can sign its xpub ciphertext but cannot replace the owner's
manifest signature. Hash a complete previous manifest, signature included;
revision 1 uses a zero previous hash. The first v2 copy starts a new v2 object
at revision 1; its migration receipt must retain the legacy row/version used
for compare-and-swap, rather than invent a canonical v1 binary encoding.
Recovery backups retain bindings, capability records,
derivation contexts and the manifest chain. Track the highest accepted revision
locally; restoring a backup needs a trusted checkpoint or independent comparison
to detect a server replay of an older valid chain. Signatures alone do not
provide freshness when all local state is lost. The multi-recipient atomic
upload/checkpoint API is an unresolved owner decision and production gate.

Rotate PSKs by authenticated re-enrollment with fresh bootstrap entropy and a
new PSK ID/epoch, not by hashing the old PSK. Drain or explicitly cancel sessions
bound to the old epoch. Keep old PSKs only for a bounded pending-session/archive
policy; deleting them intentionally makes those ciphertexts unreadable. Never
try all PSKs until one decrypts or send an old partial under a new epoch.

Rotate custody keys with a new binding/epoch and fresh re-seals of **every**
retained ciphertext needing confidentiality under the replacement key, including
xpub, descriptor, seed and recovery-return copies where retained. For normal
rotation, old and new SLH keys sign a transition message
`L("coincube-pq-rotate-v2") || N || u64(cube_id) || old_binding_id[64] ||
new_binding_id[64] || u64(rotation_sequence)`; both signatures and pinned
authorization must verify before advancing the local epoch. Lost/compromised
old keys require the separately authorized recovery/re-enrollment ceremony;
an old-key signature alone cannot repair compromise. Seed compromise requires
new independent root entropy, plus the applicable wallet recovery/key policy.

Changing a pointer or public key does not rotate historical ciphertext. Keep
old decryption epochs until all retained copies/backups are re-sealed and
recovery-tested, or explicitly mark archives as requiring the old epoch. Remove
old keys only after an authorized retention decision acknowledges loss of old
readability. Account for offline recipients, exported backups, API snapshots,
local caches and revoked devices; server deletion cannot erase an adversary's
previous copy. Re-seal cannot retroactively protect harvested v1 ciphertext,
an already exposed xpub/descriptor, or data already opened by a compromised
endpoint. Deterministic derivation enables recovery, not forward secrecy.

## 9. Verification ownership and rollout gates

[CDSK-78](https://linear.app/tirith-technology/issue/CDSK-78) owns opt-in
known-answer vectors and hardware benchmarks, including the fallback comparison.
Its synthetic fixtures must cover exact B/C/T/E bytes, seeded McEliece output,
SLH key/signature mode, PSK confirmations and both full envelopes. Include
cross-language open/seal, network/role/epoch changes, absent and forged
capabilities, mixed plaintext, wrong lengths, unknown IDs, replay, restart,
rotation, rollback and historical restore. Benchmark key generation/retries,
~1.36 MB public-key distribution, ~30 KB signatures, RAM, key caches, body limits
and slowest supported Mobile hardware. Compare a reviewed fallback only as an
explicit design alternative; never negotiate it silently at runtime. CDSK-52
does not claim those vectors, benchmarks or cryptographic proofs have passed.

[CDSK-79](https://linear.app/tirith-technology/issue/CDSK-79) owns the Desktop
xpub/descriptor disclosure audit and tracks API/Mobile owner evidence. Audit
registration, enrollment, PSBT and descriptor envelopes, summaries, errors,
logs/telemetry, persisted caches, exports and recovery return paths. Encrypting
the rail does not prevent prior disclosure, traffic analysis or endpoint access.

Desktop, Connect API and Mobile rollout issues remain blocked on **all three**
CDSK-52/CDSK-78/CDSK-79 work items and independent cryptographic approval before
production writes. Independent exact-head document review and cryptographic
approval are different gates; neither author self-review nor a green Markdown
check supplies the latter. Implementation and format migrations belong in
separately tracked owner issues after contract freeze.

Algorithm references for reviewer pinning: [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205),
[Classic McEliece specification, 2022-10-23](https://classic.mceliece.org/mceliece-spec-20221023.pdf),
[RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) and
[RFC 6979](https://www.rfc-editor.org/rfc/rfc6979). External documents were not
re-fetched in this offline draft. Review must pin source/implementation hashes,
check algorithm revisions and reproduce CDSK-78 fixtures before approving bytes.

## 10. Independent review checklist

Every unchecked choice below is a **proposal requiring independent
cryptographic review**, with API/Mobile/UX owner approval where applicable.
Record reviewer identity, exact document commit, disposition and evidence in the
draft PR; unchecked items block contract freeze/production writes, not this draft.

- [ ] **Remote PSK bootstrap:** choose and threat-model a remotely usable
  authenticated confidential channel resistant to harvest-now/decrypt-later;
  pin identity verification, entropy, confirmation, retransmit, cancellation,
  revocation, lost-device and re-pairing procedures. Local QR is only a proposal.
- [ ] **PSK derivation/storage:** approve P/HKDF/MAC framing, per-pair entropy,
  direction separation, persistent sequences, epoch/message limits and secret
  storage/backup/retention. Show API cannot learn or substitute the PSK.
- [ ] **Custody derivation:** approve BIP39 input/passphrase and D persistence,
  role/network/subject separation, scalar rejection and SLH seed order; pin the
  exact seeded McEliece implementation/retry algorithm. Review side channels,
  secret caching/zeroization, restore and seed-compromise recovery.
- [ ] **Parameter sets and combiner:** approve non-f `mceliece8192128`, SLH-DSA-
  SHA2-256s pure/deterministic mode, AES-GCM, HKDF-SHA-512 and mandatory hybrid
  inputs. Verify sizes, primitive encodings, failure handling, effective security
  claims, resource bounds and the benchmark/fallback comparison in CDSK-78.
- [ ] **Key/capability authenticity:** approve OOB trust anchors, dual binding
  signatures, KEM proof of possession, fresh challenges, sequence/clock handling,
  T persistence, cross-account isolation, rotation and restoration checkpoints.
  Review bootstrap trust separately from a bundle's self-signature.
- [ ] **Registry and API placement:** API owner confirms enum 3, free field 5,
  REST v2 DTO/endpoint allocation, authenticated `quantum_hardening_enabled`
  placement and default handling, server deployment ceiling, authorization,
  body/stream limits and propagation of complete bindings/manifests to peers.
- [ ] **Read/write gating:** Desktop, API and Mobile owners trace every row of
  section 7.2 with default-off builds/configs, missing/null/wrong-account flags,
  unsigned/mismatched capabilities and a mid-session flag flip. Prove reads
  survive rollback, every mutation is gated, and plaintext/ECIES retries stop.
- [ ] **Migration and historical keys:** approve per-recipient verified re-seal,
  atomic revision/manifest/floor updates, interrupted-operation recovery,
  multi-recipient consistency, revocation, old-key retention, backup re-seal and
  explicit limits on protection of already harvested ciphertext.
- [ ] **Release evidence:** link accepted CDSK-78 vectors/benchmarks, CDSK-79
  disclosure audit/API/Mobile evidence and independent cryptographic approval
  from each separately tracked rollout issue before enabling production writes.
- [ ] **Draft PR:** service links the [candidate](#2-byte-exact-candidate) and
  [this checklist](#10-independent-review-checklist), records the startup receipt
  below, and obtains independent exact-head review. No approval is asserted here.

## 11. Startup receipt and draft PR handoff

Agent: Codex; role: implementer; run: r630; task: CDSK-52; local draft date:
2026-12-12. Read the supplied read-only COINCUBE workspace AGENTS.md, then
company-brain MEMORY.md, USER.md, AGENTS.md, PROJECTS.md and
projects/coincube-desktop/PROJECT.md, then repository AGENTS.md. Context snapshots
supplied by dispatch: workspace `e04c13b215aa92298c1208921b5d67faea4000aa`, brain
`af8ff9ca040a3135ecf9e089d90f8f7f11bef534`.

Read Agent Ops AGENTS.md, README.md, companies/coincube.json, contracts/task.md,
docs/task-routing.md, workflows/delivery.md, workflows/pr-review-repair.md and
workflows/batched-ci.md from the supplied reviewed-main snapshot
**`4010ff4e6a75ff6861ea4b2f8d82ce5f3a24bd6d`**. Dispatch supplies the snapshot's
provenance and the Dec 11 GitHub verification; this offline run does not claim
another remote freshness check. The verification-before-completion skill was
read and applied. Only this Markdown document is in the writable task scope.

Assigned branch: `agent/cdsk-52-draft-the-desktop-option-b-post-quantum-r630`.
Starting HEAD/base: `0135fcb2ba3d4ada576bd3add31192a62310a440`. Assigned integration
and draft PR target: `feature/quantum-hardening`, with that same supplied base.
Primary is `master` per repository/company context; local master ref observed
as `1ba448a0621e1c7e1ab8ad2e92ac942f086cfb12` (not the older scoping receipt's
`9efc08acc2655c5529ab558cbb44e3927912ff13`). No remote default-branch freshness
claim: the isolated checkout has no origin/HEAD or remote-tracking refs.
Integration owner remains **Arandur (mac-studio)** per the task's
[#309 record](https://linear.app/tirith-technology/review/feature-quantum-hardening-23451f803e9e).
The service records the final committed head and current PR base at publication.

Service PR-body handoff (replace `<head>` with the delivered commit; do not
publish the placeholder): link CDSK-52 and
`docs/SPEC-pq-envelope-v2.md#2-byte-exact-candidate` plus
`docs/SPEC-pq-envelope-v2.md#10-independent-review-checklist` at `<head>` in
`coincubetech/coincube-desktop`; copy this startup receipt with policy SHA and
base/head/target/owner into the existing issue/PR record. Keep the component PR
draft into `feature/quantum-hardening`. The service owns push, PR creation and
independent exact-head review; this run performs none of those operations.
Component hosted CI is not scheduled by the batching policy, not passed.
