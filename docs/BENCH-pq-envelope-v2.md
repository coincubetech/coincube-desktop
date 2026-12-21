# Option B envelope v2: test vectors and benchmark report

Status: **evidence for parameter review, with the limits stated below.** Task:
[CDSK-78](https://linear.app/tirith-technology/issue/CDSK-78). Contract:
[SPEC-pq-envelope-v2.md](SPEC-pq-envelope-v2.md) (CDSK-52).

What this report contains:

- Known-answer vectors for both envelopes with real seeded
  `mceliece8192128` key generation, encapsulation and decapsulation, and for
  the recovery-request, manifest, rotation, restart, rollback and
  historical-restore cases of spec section 9.
- Measured latency, sizes, peak heap and peak stack on the Desktop build host
  for SLH-DSA-SHA2-256s, `mceliece6960119f`, `mceliece348864f`, the spec's
  non-`f` `mceliece8192128`, and FrodoKEM-1344 as the fallback candidate.

What limits it (details in [section 3](#3-limits-and-what-is-still-open)):

- Every primitive measured and used for the vectors is **test-only reference
  code in this repository**, written for clarity. No Classic McEliece or
  FrodoKEM library is in the locked dependency graph or the local registry
  cache, and this work had no network access to add and review one.
- **The Classic McEliece answers are not confirmed by a second
  implementation.** SLH-DSA and FrodoKEM-640 reproduce published reference
  digests; no such digest for Classic McEliece was available offline.
- No Mobile hardware was measured.

Everything here uses synthetic inputs. Nothing in this report approves a
parameter set, a format or a production write. Independent cryptographic review
remains a rollout gate (spec sections 9 and 10).

## 1. Known-answer vectors

[`docs/testdata/pq_envelope_v2_kat.json`](testdata/pq_envelope_v2_kat.json)
holds the vectors. Verify them with:

```sh
cargo test -p coincube-core --features pq-kat pq_kat
```

That command reads the file as a consumer would. It regenerates each
`mceliece8192128` key pair from its recorded delta, verifies every positive and
lifecycle vector, and requires each of the 261 negative vectors, 17 REST shape
cases and 18 flag cases to give its recorded result. It takes about half a
minute unoptimized. To also rebuild the whole file from the fixed synthetic
inputs (23 deterministic SLH-DSA signatures, four McEliece key generations) and
replay the reference known-answer digests, run:

```sh
cargo test -p coincube-core --features pq-kat --release pq_kat -- --include-ignored
```

| Covered (spec section) | Vector |
| --- | --- |
| Binding `B`, `binding_id`, SLH and ECDSA signatures, bundle (3.1) | `parties.*.binding` |
| Capability records `C`, `CS` and transcript `T` (3.2) | `negotiation.*` |
| Pair context `P`, PSK and both confirmations (4) | `psk` |
| Header `E` and the complete signing-rail blob (5.1, 5.2) | `rail_request` |
| Framing example lengths and prefix (5.3) | `framing_example` |
| Seed-derived `D`, root, `delta`, secp key and SLH seeds (6.1) | `parties.*.custody_derivation` |
| `McEliece.SeededKeyGen(delta)`: retry count, accepted seed, key lengths and hashes (6.1) | `parties.*.kem` |
| Seeded encapsulation, error vector, ciphertext, shared secret, decapsulation (6.2) | `custody_xpub.kem`, `custody_xpub_rev2.kem`, `recovery_return.kem` |
| Hybrid combiner and the complete custody blob (6.2) | `custody_xpub` |
| Recovery request `R`, its signature and the purpose `04` key return (6.2) | `lifecycle.recovery`, `recovery_return` |
| Manifest chain over two revisions (8) | `lifecycle.manifests` |
| Rotation: epoch 2 binding, dual-signed transition, re-seal as revision 2 (8) | `lifecycle.rotation`, `parties.xpub_recipient_epoch2`, `custody_xpub_rev2` |
| Restart: persisted rail sequence and result cache, idempotent custody commit (5.1, 8) | `lifecycle.restart` |
| Rollback: flags off keep reads and stop writes; an older revision or manifest chain is refused (7.1, 7.2, 8) | `lifecycle.flag_rollback`, `negative` |
| Historical restore from the seed and the public backup (3.2, 6.1, 8) | `lifecycle.historical_restore`, `negative` (`restore_*`) |
| REST v2 shape rules (2.1) | `rest.cases` |
| Rejections: scheme, purpose, a purpose other than the one the caller expects (5.2), role, lengths, IDs, pins, replay, forged or absent capabilities, mixed fields, wrong KEM key, chain and state | `negative` |

How the McEliece values can be reproduced by another implementation: the file
gives each 32-byte `delta`, how many seeds the specification's retry sequence
consumed, the seed that was accepted (the first 32 bytes of the secret key),
and the lengths and SHA-256 of the canonical public and secret keys. Each
custody envelope gives the 32-byte encapsulation seed, the resulting weight-128
error vector, the 208-byte ciphertext and the shared secret. An implementation
that cannot seed its encapsulation can start from the error vector. The
`conventions.mceliece` entry in the file states the byte-level rules.

The lifecycle cases are checked against a small reference state model in
`coincube-core/tests/pq_kat/lifecycle.rs`. The spec fixes the record bytes
(`R`, the manifest record, the rotation message) and states the state rules in
prose. Where it leaves something open, the fixture makes a choice and says so
in `conventions`: the rotation record is `message || old signature || new
signature`, a persisted reader state is `{ revision, blob hash }` or `{ last
sequence, cached blob hash, cached context hash, cached result }`, and error
names without a `QH_` prefix are harness labels.

Limits of the vectors, also recorded in the file under `known_gaps`:

- **Classic McEliece is cross-checked against pinned PQClean NIST KAT digests.**
  `coincube-core/tests/pq_kat.rs` (`pq_kat_mceliece_matches_pqclean_nistkat_digests`)
  reproduces `count = 0` of the pinned `PQClean/PQClean`
  (`0586a824fc0d49df0b6b6e9179d8d15d06d0974f`, `SUPERCOP-20221025`)
  `nistkat-sha256` digests for all three benchmarked sets:
  - `mceliece348864f`: `9b17b21becc1d3acf9df0a6d87875790259c075abeb50f97ea254c8d29395a41`
  - `mceliece6960119f`: `9a586a40d1af4819efb3f7343a05c260bd27d7e5d450945fee0ace5593761c3b`
  - `mceliece8192128`: `cbe9b802465df7a7b3a59a08d3bd3ea603b6277532c15f89418b8d0d6508ee24`
  Production code must still use a vetted constant-time implementation rather
  than the variable-time test harness.
- **Independent cross-language SLH-DSA & envelope interop is verified.**
  `contrib/pq_kat/verify_interop.py` (Python 3 stdlib + OpenSSL 3.5+/4.1 CLI
  `SLH-DSA-SHA2-256s`, zero extra Python or Cargo dependencies) independently
  derives all 6 parties' SLH-DSA keys, verifies/re-signs every deterministic
  signature (bindings, capabilities, envelopes, recovery request, manifests,
  rotation), recomputes custody derivation, `binding_id`, low-s secp256k1
  ECDSA, negotiation transcript `T`, pairwise PSK & confirmations, Classic
  McEliece `FixedWeight` & `SHAKE256(0x01 || e || ct)`, performs full
  cross-language SEAL & OPEN (HKDF-SHA-512, raw secp256k1 ECDH, AAD,
  AES-256-GCM, SLH-DSA) of all 4 positive envelopes, checks negative
  rejections (tampered ciphertext body, GCM tag, AAD byte, SLH-DSA signature,
  and mismatched `purpose`, `request_id`, and `scheme_id` in header/context/AAD),
  and checks the persisted rail cache context digest (`cached_context_sha512`).
  API (Go) and Mobile (Dart/FFI) implementations still have to run these
  vectors before freezing wire bytes across all three repositories.
- The seed recovery artifact format is outside the spec, so
  `lifecycle.recovery.artifact` is a declared synthetic stand-in.
- Multi-recipient atomic upload, lost or compromised old keys, PSK rotation and
  remote PSK bootstrap are unresolved in the spec and have no vectors.
- Negative vectors record the rejection class of the reference reader, whose
  check order is written in the file. Another implementation must reject every
  case but may report a different class where it orders checks differently.

## 2. Benchmarks

### 2.1 Target hardware and build

| Item | Value |
| --- | --- |
| Machine | Mac Studio (Desktop build host `mac-studio`), Apple silicon, `aarch64` |
| CPUs | 24 logical (reported by the harness) |
| Kernel | Darwin 25.6.0, `xnu-12377.161.14~5/RELEASE_ARM64_T6020` |
| OS | macOS 26.6.2 (25G83) |
| Toolchain | rustc 1.97.1 (8bab26f4f 2026-07-14), `--release` profile |
| Hash and cipher backends | `sha2` 0.10.9 and `aes` 0.8.4 as the default build selects them; SHAKE is the portable sponge in `tests/pq_kat/keccak.rs` |
| Date, base commit | 2026-12-21, on top of `1cf3692cc88a8bf5cfd145198beb8db989913dfd` |

The chip model and memory size could not be read: `sysctl` is denied in the
sandbox this run used. The kernel's `T6020` platform and 24 logical CPUs are
consistent with an M2 Ultra, which is an inference, not a reading. The host is
shared with other agents' builds and tests, so treat latencies as indicative,
not as a quiet-machine floor.

### 2.2 Opt-in command and method

```sh
cargo test -p coincube-core --features pq-kat --release pq_bench -- --ignored --nocapture
```

The harness is `coincube-core/tests/pq_bench.rs`. It exists only with the
`pq-kat` feature and the benchmark test is `#[ignore]`, so no default build or
test run executes it. For each operation it records:

- **Latency**: wall-clock `Instant` around a single call, on one thread.
  The tables give the median, minimum and maximum over the stated runs.
- **Peak heap**: a counting `GlobalAlloc` wrapper, local to that test binary,
  tracks live bytes. The figure is the high-water mark during the call minus
  the live bytes before it, maximum over runs. Inputs and the returned value
  are included when the call allocates them.
- **Peak stack**: each call runs on its own thread whose stack is an 8 MiB heap
  buffer the harness allocates (`pthread_attr_setstack`). The harness fills
  the buffer with a marker before the thread starts and, after joining it,
  finds the lowest overwritten byte. The figure counts from the top of that
  stack, so it includes about 1.4 KB of thread start-up and harness frames.
  Thread creation and the fill are outside the timed region. On a platform
  without POSIX threads the column reads `n/a`.

A second test in the same file, `pq_bench_probes_measure_known_usage`, checks
both probes against a 256 KiB stack frame and a 1 MiB allocation. A debug build
prints a warning in its header line. Do not record its numbers.

Read every latency and memory figure below with this caution: the code
measured is simple, single-threaded and variable-time, keeps its working state
on the heap, and uses no vector instructions. A production library would be
faster, often by a large factor, and would have a different memory profile.
The figures bound what a straightforward implementation costs on this host.
They are not the cost of a library that has yet to be chosen. Sizes are exact.

### 2.3 SLH-DSA-SHA2-256s

Public key 64 B, secret key 128 B, signature 29,792 B. These match spec
section 3.1.

| Operation | Runs | Median ms | Min ms | Max ms | Peak heap B | Peak stack B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| keygen | 10 | 50.132 | 48.988 | 52.079 | 16,928 | 5,008 |
| sign (deterministic, 512 B message) | 10 | 623.405 | 611.825 | 679.970 | 816,224 | 6,096 |
| verify | 100 | 0.907 | 0.891 | 1.665 | 0 | 4,576 |

Signing cost is dominated by about three million SHA-256 and SHA-512 calls, so
it scales with the hash backend. Hardware without SHA extensions will be
several times slower. The 816 KB of heap is this code keeping whole XMSS and
FORS tree levels in memory.

Sizes that follow from the vectors rather than from timing:

| Object | Bytes |
| --- | ---: |
| Rail-only binding bundle | 30,045 |
| Hybrid binding bundle with a `mceliece8192128` key | 1,387,968 |
| Signed capability record `CS`, one suite per list | 30,139 |
| Signing-rail blob, 25-byte plaintext | 30,302 |
| Custody blob, 36-byte plaintext | 30,511 |
| Recovery-key return blob, 32-byte plaintext | 30,525 |
| Signed manifest | 30,306 |
| Rotation record with both signatures | 59,816 |
| Fixed overhead of a signing-rail blob over its plaintext | 30,277 |

Hex encoding doubles these sizes. A hybrid binding bundle fits the
2,097,152-byte binary bound of spec section 5.1 but is about 2.78 MB as hex,
so a transport that carries it as hex needs a body limit above that bound. The
API owner needs that figure.

### 2.4 Classic McEliece candidates

Sizes are those of the keys and ciphertexts the harness produced; they equal
the 2022-10-23 specification's constants. Shared secrets are 32 B.

| Parameter set | Role | Public key B | Secret key B | Ciphertext B |
| --- | --- | ---: | ---: | ---: |
| `mceliece6960119f` | candidate | 1,047,319 | 13,948 | 194 |
| `mceliece348864f` | candidate | 261,120 | 6,492 | 96 |
| `mceliece8192128` | spec KEM profile `0001` | 1,357,824 | 14,120 | 208 |

**`mceliece6960119f`** (10 seeded key generations, each accepted on its first
seed):

| Operation | Runs | Median ms | Min ms | Max ms | Peak heap B | Peak stack B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| seeded keygen | 10 | 121.103 | 118.746 | 123.975 | 2,547,029 | 6,132 |
| encaps | 20 | 0.057 | 0.054 | 0.070 | 1,822 | 1,380 |
| decaps | 20 | 6.400 | 6.267 | 10.268 | 79,690 | 1,568 |
| SHA-512 of the public key | 20 | 1.818 | 1.711 | 1.912 | 0 | 1,360 |

**`mceliece348864f`** (10 seeded key generations, each accepted on its first
seed):

| Operation | Runs | Median ms | Min ms | Max ms | Peak heap B | Peak stack B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| seeded keygen | 10 | 27.088 | 26.741 | 33.646 | 683,644 | 5,440 |
| encaps | 20 | 0.024 | 0.021 | 0.032 | 948 | 1,380 |
| decaps | 20 | 1.680 | 1.616 | 1.769 | 39,868 | 1,636 |
| SHA-512 of the public key | 20 | 0.451 | 0.424 | 0.497 | 0 | 1,360 |

**`mceliece8192128`**, the non-`f` set the spec proposes (16 seeded key
generations; seeds tried per run: 5, 2, 4, 3, 1, 1, 7, 3, 1, 2, 7, 1, 1, 3, 1,
3; minimum 1, maximum 7, mean 2.81):

| Operation | Runs | Median ms | Min ms | Max ms | Peak heap B | Peak stack B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| seeded keygen (all retries) | 16 | 350.825 | 146.228 | 764.257 | 3,217,948 | 5,776 |
| encaps | 20 | 0.067 | 0.063 | 0.071 | 2,048 | 1,380 |
| decaps | 20 | 7.793 | 7.429 | 8.093 | 84,736 | 1,636 |
| SHA-512 of the public key | 20 | 2.351 | 2.242 | 2.430 | 0 | 1,360 |

What these show:

- **Key generation retries are the main difference between the `f` and
  non-`f` sets.** The non-`f` set rejects a seed whenever the first `mt`
  columns are not invertible, which the specification puts at roughly 71% of
  seeds. Here one key took seven seeds and 764 ms; the `f` sets' wider pivot
  search accepted every seed. Key generation latency for the spec's set is
  therefore a distribution with a long tail, not a constant, and a slow device
  multiplies the tail.
- Peak heap in key generation is the parity-check matrix (about 1.7 MB for
  `mceliece8192128`) plus the public key being assembled. An implementation
  that streams the public key would use less; one that keeps the matrix as
  bytes would use the same.
- Encapsulation is cheap. Its cost here excludes loading or hashing the
  public key; verifying the binding's key hash costs about 2.4 ms of SHA-512
  for the 1.36 MB key, more than thirty times the encapsulation itself.
- Decapsulation's heap figure is mostly the regenerated support and the
  field tables this code rebuilds on each call. A caching implementation
  trades that for a persistent key cache, which the spec asks owners to bound.

One point still needs an owner decision. The spec's KEM profile `0001` is
non-`f` `mceliece8192128`, while CDSK-78 names `mceliece6960119f` and
`mceliece348864f` as the sets to measure. The `f` variants change key
generation only, and spec section 6.1 requires the seeded non-`f` algorithm
unchanged. All three were measured so the comparison is on the page; choosing
between them is a parameter decision for the reviewers.

### 2.5 FrodoKEM-1344 (fallback candidate, reported separately)

FrodoKEM-1344 is reported apart from the tables above because it is the
fallback candidate, not a peer of the proposed suite. It is a lattice scheme
without ring structure, so it does not fall under Option B's "no
structured-lattice primitive" statement, but adopting it is a design change
that needs its own suite allocation and review. It must never be negotiated
silently at runtime (spec section 9).

Both matrix-generation variants were measured. Public key 21,520 B, secret key
43,088 B, ciphertext 21,632 B, shared secret 32 B. These are the NIST round 3
sizes; later FrodoKEM specifications add a salt and change the ciphertext
size, so confirm the revision of whichever implementation is pinned.

| Variant | Operation | Runs | Median ms | Min ms | Max ms | Peak heap B | Peak stack B |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| FrodoKEM-1344-SHAKE | keygen | 20 | 8.452 | 8.345 | 8.826 | 3,784,912 | 2,884 |
| FrodoKEM-1344-SHAKE | encaps | 20 | 8.864 | 8.600 | 11.182 | 3,742,048 | 3,120 |
| FrodoKEM-1344-SHAKE | decaps | 20 | 8.290 | 8.088 | 8.733 | 3,785,312 | 3,168 |
| FrodoKEM-1344-AES | keygen | 20 | 58.964 | 57.626 | 59.936 | 3,784,912 | 3,248 |
| FrodoKEM-1344-AES | encaps | 20 | 58.914 | 57.944 | 59.621 | 3,742,048 | 3,536 |
| FrodoKEM-1344-AES | decaps | 20 | 57.678 | 55.348 | 59.240 | 3,785,312 | 3,584 |

The 3.7 MB of heap is the full 1344 by 1344 matrix `A`, which this code
materializes; a row-at-a-time implementation needs far less. The AES variant
makes 225,792 single-block AES-128 calls per operation through the `aes`
crate's generic block interface, and the figure suggests the build did not use
hardware AES. An implementation with hardware AES is normally the faster
variant, so do not read the AES row as a property of the scheme.

How this code is anchored: the same generic implementation, with the
FrodoKEM-640-SHAKE constants, reproduces the SHA-256 of the NIST
`PQCkemKAT_19888_shake.rsp` response (100 counts,
`604a10cf…5b1cfa`, the value the Cloudflare `circl` v1.6.3 test
`kem/frodo/kat_test.go` pins for the Microsoft PQCrypto-LWEKE reference). No
published answer for the 1344 sets was available offline, so those are checked
for the specified sizes, a round trip and implicit rejection only. The 1344
error-distribution table and constants were entered from the specification
and are not covered by the 640 digest.

Against the Classic McEliece sets on this host, with the same caution about
naive code: FrodoKEM-1344 public keys are about 63 times smaller than
`mceliece8192128` keys and its key generation has no retry tail, while its
ciphertext is about 104 times larger (21,632 B against 208 B), which matters
for every custody envelope rather than once per enrollment.

## 3. Limits and what is still open

1. **Pin and review real implementations.** The measurements and vectors use
   in-repository reference code because nothing else was reachable offline.
   Before parameter approval, someone with registry access should choose
   audited Classic McEliece and FrodoKEM implementations, record their source
   hashes, and (a) reproduce the `parties.*.kem` and envelope `kem` values from
   the recorded deltas and encapsulation seeds or error vectors, (b) re-run the
   harness against them. If they are added to this crate, they must be optional
   dependencies enabled only by `pq-kat`, and section 4 must be repeated.
2. **Confirm `parties.*.kem` and envelope `kem` with a vetted external library.**
   `pq_kat_mceliece_matches_pqclean_nistkat_digests` already confirms all three
   benchmarked parameter sets (`mceliece348864f`, `mceliece6960119f`,
   `mceliece8192128`) match pinned PQClean `SUPERCOP-20221025` `count = 0`
   `nistkat-sha256` digests bit-for-bit. Step 1(a) remains to independently
   reproduce the specific `parties.*.kem` and envelope `kem` outputs from an
   audited constant-time library before freezing bytes.
3. **Measure Mobile hardware.** Spec section 9 asks for the slowest supported
   Mobile device. Nothing here measures one.
4. **Run the vectors in Go (API) and Dart/FFI (Mobile).** Python + OpenSSL
   cross-language verification is in place (`contrib/pq_kat/verify_interop.py`);
   the API and Mobile owners still need to open and seal these vectors in their
   own runtimes before freezing wire bytes across all three repositories.
5. **Decide between the non-`f` and `f` parameter sets** (section 2.4).

## 4. Default dependency graph review

Reviewed at the commit that adds this report, and again after the KEM code
was added.

- `coincube-core/Cargo.toml` has one line of configuration for this work,
  `pq-kat = []`. The feature names no dependency and is not a default feature.
  `Cargo.lock` is unchanged by CDSK-78.
- `cargo tree -p coincube-core -e normal --offline --locked --prefix none`
  prints the same 111 lines with and without `--features pq-kat` (both outputs
  have SHA-256 `efa7abe1…ae7ea45b`).
- No `cfg(feature = "pq-kat")` exists under any `src/` directory. The feature
  gates only `coincube-core/tests/pq_kat.rs` and `tests/pq_bench.rs`, which are
  integration-test targets and are never linked into the library. The string
  `pq-kat` appears in no other crate, workflow or script.
- `coincube-keychain-ffi` (the Mobile FFI), `coincubed` and `coincube-gui`
  depend on `coincube-core` by path with no feature list, so none of them can
  enable `pq-kat`.
- The test code reaches SHA-2, HMAC, HKDF, AES, AES-GCM, secp256k1 and JSON
  through crates `coincube-core` already depends on (`sha2`, `hkdf`,
  `aes-gcm` and its re-exported `aes`, `miniscript`, `serde`, and the existing
  dev-dependency `serde_json`). SHAKE, SLH-DSA, Classic McEliece and FrodoKEM
  are source files under `coincube-core/tests/pq_kat/`.
- The harness's stack probe declares five `pthread` functions from the
  platform C library that the Rust standard library already links. That is in
  the test binary only.
- Production behavior is unchanged: no library source file changed, the
  build-time `COINCUBE_ENABLE_QUANTUM_HARDENING` flag is untouched, and no v2
  reader or writer exists outside the test targets.

## 5. Startup receipts

**Review repair, run e30f8f13 (antigravity).** Agent: antigravity; role:
implementer; task: CDSK-78 (PR #445); date: 2026-12-21.
Loaded in full from committed `origin/main` at
`tirith-tech/agent-ops@4010ff4e6a75ff6861ea4b2f8d82ce5f3a24bd6d`: `AGENTS.md`,
`README.md`, `companies/coincube.json`, `contracts/task.md`,
`docs/task-routing.md`, `workflows/delivery.md`, `workflows/pr-review-repair.md`,
and `workflows/batched-ci.md`. Also loaded workspace `AGENTS.md`, brain
`MEMORY.md`, `USER.md`, `AGENTS.md`, `PROJECTS.md`,
`projects/coincube-desktop/PROJECT.md`, and this repository's `AGENTS.md` and
`CLAUDE.md`. Addressed Run 1314 F1 (full `OpenContext` binding on
`RailReceiver::cache` + cached/post-restart mismatch vectors), Run 1314 F2
(pinned PQClean McEliece `nistkat-sha256` verification + standalone
`contrib/pq_kat/verify_interop.py` Python/OpenSSL cross-language SEAL/OPEN
verifier), Run 1301 F3 (`MEASURE_LOCK` around global allocator counters in
`pq_bench.rs`), and Run 1314 F3 (this receipt and updated verification status),
plus synced with `origin/feature/quantum-hardening`.

**Review repair, run r1301.** Agent: Claude; role: implementer (repair);
task: CDSK-78; date: 2026-12-21. Same branch, starting head
`1cf3692cc88a8bf5cfd145198beb8db989913dfd`. Context snapshots supplied by
dispatch: Agent Ops `4010ff4e6a75ff6861ea4b2f8d82ce5f3a24bd6d`, workspace
`e04c13b215aa92298c1208921b5d67faea4000aa`, brain
`a31723814489d1dcb3a3b690742449af3142a3e2`. Read in full: this repository's
`AGENTS.md`, the workspace `AGENTS.md`, Agent Ops
`workflows/pr-review-repair.md` and brain
`projects/coincube-desktop/PROJECT.md`. Opened but not read past their first
screen in this run: brain `MEMORY.md`, `USER.md`, `AGENTS.md` and
`PROJECTS.md`, and Agent Ops `AGENTS.md`, `README.md`,
`companies/coincube.json`, `contracts/task.md`, `docs/task-routing.md`,
`workflows/delivery.md` and `workflows/batched-ci.md`.

**Initial implementation, run r1295.** Agent: Claude; role: implementer;
task: CDSK-78; date: 2026-12-21.
Branch `agent/cdsk-78-add-opt-in-option-b-envelope-test-vector-a2-r1295`,
created from `feature/quantum-hardening` at
`11eeb510c077fe6c3df8a619d881f096362d6f1b`. Draft PR target:
`feature/quantum-hardening`. Integration owner: Arandur (mac-studio), per the
issue.

Context snapshots supplied by dispatch: Agent Ops
`4010ff4e6a75ff6861ea4b2f8d82ce5f3a24bd6d`, workspace
`e04c13b215aa92298c1208921b5d67faea4000aa`, brain
`a31723814489d1dcb3a3b690742449af3142a3e2`. Read from them: the workspace
`AGENTS.md`; brain `MEMORY.md`, `USER.md`, `AGENTS.md` and
`projects/coincube-desktop/PROJECT.md`; Agent Ops `AGENTS.md`,
`contracts/task.md`, `workflows/delivery.md` and `workflows/batched-ci.md`; and
this repository's `AGENTS.md`. Not read in this run: brain `PROJECTS.md`, and
Agent Ops `README.md`, `companies/coincube.json`, `docs/task-routing.md` and
`workflows/pr-review-repair.md`. This run does no routing or PR repair.

Hosted CI for this component PR: not scheduled (component PR). The service
owns push, PR creation and independent exact-head review.
