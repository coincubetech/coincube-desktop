# Post-quantum envelope v2: known-answer vectors and benchmark report

Status: **synthetic evidence for parameter review**. Task:
[CDSK-78](https://linear.app/tirith-technology/issue/CDSK-78). Fixture contract:
[SPEC-pq-envelope-v2.md](SPEC-pq-envelope-v2.md) (CDSK-52, merged at `dea95d9b1`).

This report informs parameter approval. It is not a cryptographic proof, it
does not approve a library, and it does not enable anything: production writes
stay blocked until independent cryptographic review and the owner rollout gates
in spec section 9. All keys, seeds, PSKs and plaintexts are synthetic.

## 1. What is checked in

| Path | Purpose |
| --- | --- |
| [`docs/testdata/pq_envelope_v2_kat.json`](testdata/pq_envelope_v2_kat.json) | Positive and negative vectors (schema `coincube-pq-envelope-v2-kat/1`) |
| `coincube-core/tests/pq_kat.rs` | Opt-in test target that verifies the fixture |
| `coincube-core/tests/pq_support/` | Test-only model of the candidate: FIPS 205 SLH-DSA-SHA2-256s, the B/C/T/P/E/M encodings, both seal/open paths and a fail-closed verifier |
| `coincube-core/tests/pq_support/{mceliece,frodo}.rs` | Test-only KEM benchmark oracles: Classic McEliece (348864f, 6960119f, 8192128) and FrodoKEM-1344-SHAKE (section 5) |
| `coincube-core/examples/pq_kat_gen.rs` | Regenerates the fixture, or re-signs every vector and compares (`--check`) |
| `coincube-core/examples/pq_bench.rs` | Benchmark harness that produced section 4 |
| `contrib/pq_kat/openssl_slh_crosscheck.sh` | Cross-checks every SLH-DSA key and signature in the fixture against OpenSSL 3.5+ |

The fixture contains:

- **Positive vectors:** the synthetic network N, SLH key generation from seeds
  for three subjects, the seed-derived custody context D (root PRK, McEliece
  delta, secp256k1 candidate/accepted scalar, SLH seeds), two rail-only device
  bindings and one custody binding (B, binding ID, SLH and ECDSA signatures),
  signed capability records for initiator and responder plus T, the pairwise
  PSK derivation (P, PRK, PSK and both confirmations), and one complete envelope
  per suite: `SIGNING_PSK_V2` (desktop to signer, purpose `10`, raw PSBT) and
  `CUSTODY_MCELIECE8192128_SECP256K1_V2` (owner-self, purpose `02`, checksummed
  descriptor). Every intermediate value is pinned: E, M, ct_len, salt, PRK, K,
  AAD, ct, signature and the full blob.
- **The section 5.3 framing example:** E is 417 bytes and starts
  `43505132000200020005`, M is 48 bytes, and the blob is 30,280 bytes.
- **49 negative vectors.** Each is a language-neutral mutation (`replace`,
  `xor`, `truncate`, `append`, `pad_to` at explicit offsets) or a
  verifier-context override applied to a positive object, with the expected
  fail-closed class and spec reference. They cover unknown/INVALID/future/
  binding-suite scheme IDs, outer/inner scheme disagreement, bad magic,
  network code and genesis changes, purpose/suite and role/purpose violations,
  sequence/revision rules, truncation, trailing bytes, ct_len mismatch, the
  2 MiB bound, recipient epoch/T/Cube/sender substitution, replay, flipped
  signatures and ciphertexts, wrong PSK or PSK epoch, a wrong recipient EC key,
  a mismatched KEM secret, a substituted KEM public key, malformed bindings, and
  expired, too-far, replayed, forged, malformed, absent or non-mutual capability
  records. All eleven error classes are exercised.

Every input is reproducible by name. `synthetic(name, len)` is the first `len`
bytes of `SHA-512(L("coincube-pq-kat-synthetic-v2") || L(name) || u32(i))`,
for i = 0, 1, …

### Coverage gaps (also recorded in the fixture)

1. **No Classic McEliece output in the fixture.** No pinned, reviewed Classic
   McEliece or FrodoKEM implementation is available to this repository. The
   crates.io registry was unreachable and the host has no liboqs. Section 5
   measures test-only oracles. Their outputs are not checked against the NIST
   KAT files, so they are not pinned as vectors. The
   fixture pins `mceliece_delta`, but not the seeded key generation from it. The
   custody envelope injects synthetic `kem_ct`/`ss_pq` stand-ins with the
   profile-0001 lengths. Decapsulation is modelled as a lookup with implicit
   rejection. The custody binding commits to the hash of a synthetic
   1,357,824-byte stand-in. That stand-in is not a McEliece key, so it is
   omitted from the file and rebuilt from its synthetic name.
2. **T for owner-self custody is undefined.** The spec has no peer negotiation
   for owner-self custody, and section 5.1 still requires T. The fixture uses 64
   zero bytes. The spec owner must decide this before the contract is frozen.
3. **Out of scope here:** protobuf field-5 and REST v2 DTO framing (mixed legacy
   fields, duplicate keys, uppercase hex), recovery-return purpose `04`, and the
   restart, rotation, rollback and historical-restore state machines. Seal/open
   in a second language is also not covered: the only independent
   implementation used is OpenSSL, for SLH-DSA.

## 2. Opt-in commands

Everything is behind the non-default `coincube-core` feature `pq-kat`. Without
the feature, the test and both examples are skipped by Cargo's
`required-features`.

```sh
# Verify the vectors and the KEM oracles' round trips (debug build; about 20 s
# of test time on the host below).
# Either form works; without --features pq-kat the target is skipped (0 tests).
cargo test -p coincube-core --features pq-kat pq_kat
cargo test -p coincube-core --features pq-kat --test pq_kat pq_kat

# Re-sign every vector from scratch and compare with the committed file
cargo run -p coincube-core --features pq-kat --release --example pq_kat_gen -- --check

# Regenerate the file (deterministic: an unchanged tree reproduces it byte for byte)
cargo run -p coincube-core --features pq-kat --release --example pq_kat_gen

# Independent SLH-DSA cross-check (OpenSSL >= 3.5)
contrib/pq_kat/openssl_slh_crosscheck.sh /opt/homebrew/opt/openssl@3.5/bin/openssl

# Benchmarks: SLH-DSA, envelope, Classic McEliece and FrodoKEM-1344 (always use
# --release; a debug build reports itself as not representative). Stack probing
# spawns one child process per binary-search step and takes several minutes;
# add --no-stack for latency and heap only.
cargo run -p coincube-core --features pq-kat --release --example pq_bench -- --iterations 20
```

The test target rebuilds the whole fixture from its synthetic inputs and
requires exact JSON equality. Stored SLH-DSA signatures are reused only after
each one verifies over the regenerated message. One signature is re-signed in
the test itself. `pq_kat_gen --check` re-signs all seven.

## 3. Measurement method

- **Hardware identity:** `uname`, `sw_vers`, `getconf PAGESIZE`, `uptime` and
  an allowlist of `system_profiler SPHardwareDataType` fields (model, chip,
  cores, memory). Serial numbers and UUIDs are never copied. On Linux the
  harness reads `/proc/cpuinfo` and `nproc` instead.
- **Latency:** one warm-up, then N timed runs of each operation on one thread
  with `std::time::Instant`. The report gives median, min and max. Inputs come
  from the fixture, and outputs pass through `black_box`.
- **Peak heap:** a counting `#[global_allocator]` wraps the system allocator.
  Before each run the peak is reset to the current live total. The report gives
  the largest increase over the baseline across runs, in bytes.
- **Peak stack:** each probe runs as a child process. It spawns a thread with a
  fixed 2 MiB stack, consumes L recursion frames of at least 1 KiB, then runs
  the operation once. Overflow hits the guard page and aborts the child.
  Binary search finds the largest L that still succeeds. Usage is computed as
  `(L_noop − L_op) × bytes_per_level`, where `bytes_per_level` comes from a
  calibration op that touches a 256 KiB stack array. Resolution is one level
  (about 1.1 KiB). The calibration op recovering 262,144 bytes shows that the
  probe really detects overflow.
- **Sizes:** exact encoded lengths of the fixture objects. The KEM rows are the
  lengths the oracles actually produce. `pq_bench` and the
  `pq_kat_kem_oracle_sizes_match_parameter_sets` test assert that they equal
  the parameter-set constants.
- **KEM operations:** key generation runs from a fixed synthetic seed. The
  harness reports how many seeded attempts that seed needs, and every timed
  keygen repeats all of them. Encaps uses a fixed synthetic error vector or
  `mu`. Decaps opens one fixed ciphertext. Each timed encaps and decaps asserts
  that the shared secret round-trips. The key pair and ciphertext are built
  once, during the warm-up, outside the measured runs and the stack probes.

## 4. Results

### 4.1 Target hardware

| Field | Value |
| --- | --- |
| OS | Darwin 25.6.0 |
| Arch | arm64 |
| Model Name | Mac Studio |
| Model Identifier | Mac14,14 |
| Chip | Apple M2 Ultra |
| Total Number of Cores | 24 (16 Performance and 8 Efficiency) |
| Memory | 64 GB |
| macOS | 26.6.2 |
| Page size | 16384 |
| Load at start (uptime) | load averages: 32.76 35.13 36.56 |
| rustc | rustc 1.97.1 (8bab26f4f 2026-07-14) |
| Profile | release |

All tables in sections 4 and 5 come from one run of the command in section 2
(2026-12-18). The host is the shared agent Mac Studio, and other agents' builds
were running during the run (load average ≈ 33–37 on 24 cores). Maxima and medians are
inflated. **Min is the best estimate of uncontended cost.** Repeat the run on
an idle machine and on the slowest supported Mobile device before treating
these numbers as final.

Iterations: 20 per operation after one warm-up, single thread. Stack
calibration: the no-op tolerates 1,908 ballast levels, and the 256 KiB array
gives 1,110.8 bytes per level.

### 4.2 SLH-DSA-SHA2-256s and envelope operations (measured)

| Operation | Median | Min | Max | Peak heap (bytes) | Peak stack (bytes) |
| --- | --- | --- | --- | --- | --- |
| `slh_keygen`: keygen_internal from 96-byte seed | 53.79 ms | 52.32 ms | 62.15 ms | 1072 | 4443 (±1111) |
| `slh_sign`: deterministic sign (binding record) | 755.62 ms | 648.79 ms | 2303.75 ms | 31551 | 6665 (±1111) |
| `slh_verify`: verify (binding record) | 880.8 µs | 855.0 µs | 1.15 ms | 1695 | 4443 (±1111) |
| `rail_seal`: SIGNING_PSK_V2 seal incl. SLH sign (PSBT) | 709.10 ms | 637.95 ms | 1921.85 ms | 61998 | 8886 (±1111) |
| `rail_open`: SIGNING_PSK_V2 open incl. SLH verify | 875.8 µs | 863.8 µs | 908.1 µs | 2351 | 7775 (±1111) |
| `custody_seal_ex_kem`: CUSTODY seal excl. McEliece encaps, incl. ECDH + SLH sign | 653.21 ms | 639.41 ms | 1123.55 ms | 63108 | 9997 (±1111) |
| `custody_open_ex_kem`: CUSTODY open excl. McEliece decaps, incl. ECDH + SLH verify | 919.8 µs | 908.1 µs | 1.97 ms | 2515 | 7775 (±1111) |
| `stack_calibration_256k`: harness self-check | 8.0 µs | 7.7 µs | 8.4 µs | 0 | 262144 (±1111) |

**Reference implementation, same host, earlier run under similar load
(2026-12-17):** OpenSSL 3.5.9
`openssl speed -seconds 5 -signature-algorithms SLH-DSA-SHA2-256s` reported
keygen 26.9 ms, sign 344.6 ms and verify 0.445 ms. The harness's
straightforward FIPS 205 transcription is therefore about 2x slower than an
optimized library. A production integration would pin a reviewed library;
the harness code is a test oracle, not a candidate.

Observations for review:

- Signing dominates every write. One rail message costs at least one SLH sign
  per signer pair per direction, about 0.35–0.7 s on this desktop. Verify is
  under 1 ms.
- Signing needs very little memory: below 64 KB of heap (mostly the 29,792-byte
  signature and the blob) and about 10 KB of stack. On this measure there is
  no RAM or stack obstacle to the Mobile FFI. Latency on slow phones is the
  open question.

### 4.3 Encoded sizes (exact, from the fixture)

| Object | Bytes |
| --- | --- |
| SLH-DSA-SHA2-256s public key | 64 |
| SLH-DSA-SHA2-256s secret key | 128 |
| SLH-DSA-SHA2-256s signature | 29,792 |
| Rail binding bundle (desktop-qa, KEM profile 0000) | 30,045 |
| Custody binding bundle (owner-qa, mceliece8192128 key length) | 1,387,964 |
| Signed capability record CS | 30,139 |
| Rail envelope blob (synthetic PSBT) | 30,370 |
| Custody envelope blob (synthetic descriptor) | 30,551 |

The custody bundle fits the 2,097,152-byte binary bound. Its REST v2 lowercase
hex form, however, is 2,775,928 characters before JSON framing. The API owner's
body limits (spec 5.1) must allow for that, or custody bindings must not travel
as hex.

## 5. KEM parameter sets

**Measured with test-only oracles, not with a candidate library.** No pinned,
reviewed Classic McEliece or FrodoKEM implementation can be linked offline
(no crates.io access, no liboqs, and OpenSSL ships neither). The harness
therefore measures two portable transcriptions written for it, both
dev-only and behind `pq-kat`:

- `tests/pq_support/mceliece.rs` follows the round-4 Classic McEliece
  reference structure: seeded keygen from `SHAKE256(64 || delta)`, the Goppa
  polynomial as a minimal polynomial in `GF(2^m)[y]/F(y)`, field ordering by
  sorting, masked (reference-style) Gaussian elimination with
  semi-systematic `mu = 32`/`nu = 64` pivoting for the `f` sets, Benes control
  bits, fixed-weight encapsulation, and Berlekamp-Massey decoding with
  implicit rejection. Field arithmetic is a plain bit loop, not bitsliced.
- `tests/pq_support/frodo.rs` follows FrodoKEM-1344-SHAKE: row-wise
  SHAKE128 `A`, CDF sampling, `B = AS + E`, and the FO re-encryption check
  with implicit rejection.

Their lengths equal the parameter-set constants. The opt-in tests
`pq_kat_mceliece348864f_oracle_round_trips`,
`pq_kat_mceliece6960119f_oracle_round_trips` and
`pq_kat_frodo1344_oracle_round_trips` check correct decapsulation and
implicit rejection. **The oracles are not checked against the NIST or
FrodoKEM KAT files**, which are unavailable offline. Bitstream details may
differ from the reference code: the Benes control-bit layout is the harness's
own, and Frodo packing is plain big-endian. The figures therefore show the
cost class of portable, unoptimized code on this host. They are not a vendor
benchmark. Optimized implementations (bitsliced McEliece decoding, AVX2/NEON
FrodoKEM) are typically much faster, decaps especially. Repeat these rows with
the pinned library once one is approved.

### 5.1 Classic McEliece candidates

| Parameter set | Public key | Secret key | Ciphertext | Shared secret | Keygen attempts (fixed seed) |
| --- | --- | --- | --- | --- | --- |
| mceliece6960119f | 1,047,319 | 13,948 | 194 | 32 | 1 |
| mceliece348864f | 261,120 | 6,492 | 96 | 32 | 1 |
| mceliece8192128 (CDSK-52 KEM profile 0001, for comparison) | 1,357,824 | 14,120 | 208 | 32 | 4 |

| Operation | Median | Min | Max | Peak heap (bytes) | Peak stack (bytes) |
| --- | --- | --- | --- | --- | --- |
| `mceliece6960119f_keygen` | 142.16 ms | 119.86 ms | 640.25 ms | 2,575,248 | 4443 (±1111) |
| `mceliece6960119f_encaps` | 375.3 µs | 370.4 µs | 398.5 µs | 3,324 | 2222 (±1111) |
| `mceliece6960119f_decaps` | 143.10 ms | 141.72 ms | 149.69 ms | 66,250 | 3332 (±1111) |
| `mceliece348864f_keygen` | 22.61 ms | 21.99 ms | 23.10 ms | 688,616 | 4443 (±1111) |
| `mceliece348864f_encaps` | 110.0 µs | 106.6 µs | 120.1 µs | 1,720 | 2222 (±1111) |
| `mceliece348864f_decaps` | 37.42 ms | 35.93 ms | 38.04 ms | 33,152 | 3332 (±1111) |
| `mceliece8192128_keygen` (4 seeded attempts per run) | 594.19 ms | 590.86 ms | 780.77 ms | 3,246,168 | 4443 (±1111) |
| `mceliece8192128_encaps` | 504.7 µs | 492.6 µs | 850.8 µs | 3,328 | 3332 (±1111) |
| `mceliece8192128_decaps` | 183.26 ms | 178.60 ms | 448.91 ms | 66,304 | 3332 (±1111) |

Observations for review:

- Peak heap is dominated by key generation's parity-check matrix and the public
  key: about 2.6 MB for 6960119f, 0.7 MB for 348864f and 3.2 MB for
  8192128. Every key-generation buffer is on the heap. Peak stack stays under
  5 KB for every KEM operation, so stack is no obstacle on Mobile. Heap needs
  a few MB for keygen.
- Keygen time depends on the seed. The non-`f` set needs a systematic
  matrix: three of the fixed seed's four attempts failed, and each timed run
  repeats them. The `f` sets succeeded on the first attempt.
- Decaps cost here is the unoptimized syndrome/root evaluation (O(n·t)
  field multiplications). Bitsliced implementations cut it by orders of
  magnitude. Do not read the decaps rows as a bound for a production library.

The `f` sets use the semi-systematic key generation of the Classic McEliece
specification. Their key bytes differ from the non-`f` set of the same size.
The spec's deterministic recipient derivation (section 6.1) names the non-`f`
`mceliece8192128`. Choosing `mceliece6960119f` or `mceliece348864f` would
therefore change KEM profile 0001's sizes and keygen. Under spec section 2.1
that needs a fresh suite allocation, not a silent swap. With a 1,047,319-byte
key, a 6960119f custody bundle would be about 1.08 MB. With a 261,120-byte key,
a 348864f bundle would be about 0.29 MB, and its REST hex form would fit under
2 MiB.

### 5.2 Fallback candidate (reported separately)

| Parameter set | Public key | Secret key | Ciphertext | Shared secret |
| --- | --- | --- | --- | --- |
| FrodoKEM-1344 (SHAKE) | 21,520 | 43,088 | 21,632 | 32 |

| Operation | Median | Min | Max | Peak heap (bytes) | Peak stack (bytes) |
| --- | --- | --- | --- | --- | --- |
| `frodokem1344_keygen` | 5.87 ms | 5.70 ms | 6.04 ms | 150,736 | 2222 (±1111) |
| `frodokem1344_encaps` | 6.10 ms | 5.78 ms | 17.26 ms | 151,168 | 2222 (±1111) |
| `frodokem1344_decaps` | 5.74 ms | 5.47 ms | 12.32 ms | 194,432 | 3332 (±1111) |

FrodoKEM-1344 is an explicit design alternative only (spec section 9). The
runtime never negotiates it. Its ciphertext would add about 21 KB to every
custody envelope, against 208 bytes for McEliece. Its public key is about 63x
smaller than mceliece8192128's. On this oracle every operation takes a few
milliseconds and under 200 KB of heap. It has no seeded-keygen retry loop.

### 5.3 Replacing the oracles

Pinning a KEM library still needs a reviewed decision: an audited Rust crate
or vendored reference code. The library should expose seeded key generation for
the deterministic custody profile. Add it as a dev-dependency under `pq-kat`.
Check it against the official KAT files, point `run_kem_op` in `pq_bench` at
it, rerun this section, and replace the stand-ins in `kat.rs` with real
McEliece vectors.

## 6. Dependency graph review (production and Mobile FFI)

`pq-kat` gates only test and example targets. It enables no library code and
no dependency. The only manifest additions are the dev-dependencies
`hmac = "0.12"` (already resolved through `hkdf`) and `sha3 = "0.10"` (already
in the workspace lockfile). `Cargo.lock` adds just those two edges to
`coincube-core`'s list. Dev-dependencies never enter the `normal`/`build`
graph that the library and `coincube-keychain-ffi` link. The library source
(`coincube-core/src`) is unchanged.

Commands:

```sh
cargo tree -p coincube-core -e normal,build --prefix none --offline --locked | sort -u
cargo tree -p coincube-core --features pq-kat -e normal,build --prefix none --offline --locked | sort -u
cargo tree -p coincube-keychain-ffi -e normal,build --prefix none --offline --locked | sort -u
```

Each output was diffed against the same command on the base commit's
`coincube-core/Cargo.toml` and `Cargo.lock`. All three are **identical** (78
crates for `coincube-core`, 79 for `coincube-keychain-ffi`). On 2026-12-18,
after `sha3` was added, the three commands still return 78, 78 and 79 crates.
`sha3` appears in none of them, and the `pq-kat` output equals the default
output. No workspace manifest enables `pq-kat`. Default-off behavior and
production write paths are unchanged.

## 7. Startup receipt

Agent: Claude (Opus 5.5), implementer, CDSK-78, 2026-12-17. Branch
`agent/cdsk-78-add-opt-in-option-b-envelope-test-vector`, based on
`feature/quantum-hardening` at `dea95d9b1`. The draft PR targets
`feature/quantum-hardening`, with integration owner Arandur (mac-studio). Agent
Ops snapshot `4010ff4e6a75ff6861ea4b2f8d82ce5f3a24bd6d`. Company-brain snapshot
`63c3187f73dae5ccaa30ece6eed51b144fb7185b`. Workspace snapshot
`e04c13b215aa92298c1208921b5d67faea4000aa`. The service records the final head
and PR at publication.
