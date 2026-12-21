# Option B envelope v2: test vectors and benchmark report

Status: **incomplete evidence for parameter approval.** Task:
[CDSK-78](https://linear.app/tirith-technology/issue/CDSK-78). Contract:
[SPEC-pq-envelope-v2.md](SPEC-pq-envelope-v2.md) (CDSK-52).

What this report contains:

- Measured: SLH-DSA-SHA2-256s latency, sizes, peak heap and peak stack on the
  Desktop build host.
- **Not measured: `mceliece6960119f`, `mceliece348864f` and FrodoKEM-1344.**
  Their rows hold specification sizes only. No implementation of either KEM is
  in the locked dependency graph or the local registry cache, and the run that
  produced this report had no network access to add one. See
  [What is missing](#3-what-is-missing).
- Not measured: any Mobile hardware.

Everything here uses synthetic inputs. Nothing in this report approves a
parameter set, a format or a production write. Independent cryptographic review
remains a rollout gate (spec sections 9 and 10).

## 1. Known-answer vectors

[`docs/testdata/pq_envelope_v2_kat.json`](testdata/pq_envelope_v2_kat.json)
holds the vectors. Verify them with:

```sh
cargo test -p coincube-core --features pq-kat pq_kat
```

That command reads the file as a consumer would. It verifies every positive
vector and requires each of the 162 negative vectors and 17 REST shape cases to
give its recorded result. To also rebuild the whole file from the fixed
synthetic inputs (nine deterministic SLH-DSA signatures) and replay the
SPHINCS+ reference known-answer digest, run:

```sh
cargo test -p coincube-core --features pq-kat --release pq_kat -- --include-ignored
```

| Covered (spec section) | Vector |
| --- | --- |
| Binding `B`, `binding_id`, SLH and ECDSA signatures, bundle (3.1) | `parties.*.binding` |
| Capability records `C`, `CS` and transcript `T` (3.2) | `negotiation.rail`, `negotiation.custody` |
| Pair context `P`, PSK and both confirmations (4) | `psk` |
| Header `E` and the complete signing-rail blob (5.1, 5.2) | `rail_request` |
| Framing example lengths and prefix (5.3) | `framing_example` |
| Seed-derived `D`, root, `delta`, secp key and SLH seeds (6.1) | `parties.xpub_recipient.custody_derivation` |
| Hybrid combiner and the complete custody blob (6.2) | `custody_xpub` |
| REST v2 shape rules (2.1) | `rest.cases` |
| Rejections: scheme, purpose, role, lengths, IDs, pins, replay, forged or absent capabilities, mixed fields | `negative` |

Limits of the vectors, also recorded in the file under `known_gaps`:

- **Classic McEliece is not computed.** The custody vector uses a declared
  stand-in public key (byte `i` = `i mod 251`), ciphertext and shared secret.
  It fixes every byte around the KEM. It is not a McEliece known answer, and
  `McEliece.SeededKeyGen(delta)` has no vector yet.
- SLH-DSA values come from the test-only implementation in
  `coincube-core/tests/pq_kat/slh.rs`. That code reproduces the SPHINCS+
  reference `sphincs-sha2-256s-simple` response digest
  (`f935d6af…2176b`, the value the RustCrypto `slh-dsa` 0.1.0 test
  `test_kat_sha2_256s` pins). No second implementation has checked the
  envelope messages themselves.
- Recovery-request, manifest and rotation records (spec 6.2 and 8), and the
  stateful restart, rollback and historical-restore cases of spec section 9,
  have no vectors.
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
| Hash backend | `sha2` 0.10.9 with runtime CPU feature detection |
| Date, base commit | 2026-12-21, `11eeb510c077fe6c3df8a619d881f096362d6f1b` |

The chip model and memory size could not be read: `sysctl` is denied in the
sandbox this run used. The host is shared with other agents' builds and tests,
so treat latencies as indicative, not as a quiet-machine floor.

### 2.2 Opt-in command and method

```sh
cargo test -p coincube-core --features pq-kat --release pq_bench -- --ignored --nocapture
```

The harness is `coincube-core/tests/pq_bench.rs`. It exists only with the
`pq-kat` feature and its one test is `#[ignore]`, so no default build or test
run executes it. For each operation it records:

- **Latency**: wall-clock `Instant` around a single call, on one thread.
  The table gives the median, minimum and maximum over the stated runs.
- **Peak heap**: a counting `GlobalAlloc` wrapper, local to that test binary,
  tracks live bytes. The figure is the high-water mark during the call minus
  the live bytes before it, maximum over runs. Inputs and the returned value
  are included when the call allocates them.
- **Peak stack**: the call runs on a dedicated 32 MiB thread. The harness
  fills 8 MiB below its own frame with a marker byte, runs the call, then
  finds the lowest overwritten byte. The figure counts from the measuring
  frame, includes a 4,096-byte unpainted gap, and so has a floor of 4,096.

A debug build prints a warning in its header line. Do not record its numbers.

### 2.3 SLH-DSA-SHA2-256s (measured)

Public key 64 B, secret key 128 B, signature 29,792 B. These match spec
section 3.1.

| Operation | Runs | Median ms | Min ms | Max ms | Peak heap B | Peak stack B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| keygen | 10 | 50.839 | 50.074 | 52.048 | 16,928 | 4,623 |
| sign (deterministic, 512 B message) | 10 | 643.679 | 623.346 | 754.700 | 816,224 | 5,911 |
| verify | 100 | 0.898 | 0.832 | 1.090 | 0 | 4,407 |

Read these with two cautions:

- The implementation measured is the test-only reference code, single
  threaded and written for clarity. A production library would likely be
  faster and would have a different memory profile: this code keeps whole
  XMSS and FORS tree levels on the heap, which is where the 816 KB comes from.
  The figures bound what a simple implementation costs on this host. They are
  not the cost of a library that has yet to be chosen.
- Signing cost is dominated by about three million SHA-256 and SHA-512 calls,
  so it scales with the hash backend. Hardware without SHA extensions will be
  several times slower.

Sizes that follow from the vectors rather than from timing:

| Object | Bytes |
| --- | ---: |
| Rail-only binding bundle | 30,045 |
| Hybrid binding bundle with a `mceliece8192128` key | 1,387,968 |
| Signed capability record `CS`, one suite per list | 30,139 |
| Signing-rail blob, 25-byte plaintext | 30,302 |
| Custody blob, 36-byte plaintext | 30,511 |
| Fixed overhead of a signing-rail blob over its plaintext | 30,277 |

Hex encoding doubles these sizes. A hybrid binding bundle fits the
2,097,152-byte binary bound of spec section 5.1 but is about 2.78 MB as hex,
so a transport that carries it as hex needs a body limit above that bound. The
API owner needs that figure.

### 2.4 KEM candidates (not measured)

Sizes are the constants of each parameter set's specification. No latency, heap
or stack figure exists for any row.

| Parameter set | Role | Public key B | Secret key B | Ciphertext B | Latency, heap, stack |
| --- | --- | ---: | ---: | ---: | --- |
| `mceliece6960119f` | candidate | 1,047,319 | 13,948 | 194 | not measured |
| `mceliece348864f` | candidate | 261,120 | 6,492 | 96 | not measured |
| `mceliece8192128` | spec KEM profile `0001` | 1,357,824 | 14,120 | 208 | not measured |

Classic McEliece sizes are from the 2022-10-23 specification the spec cites.
Confirm them against whichever implementation is pinned.

### 2.5 FrodoKEM-1344 (fallback candidate, not measured)

FrodoKEM-1344 is reported apart from the rows above because it is the fallback
candidate, not a peer of the proposed suite. It is a lattice scheme without
ring structure, so it does not fall under Option B's "no structured-lattice
primitive" statement, but adopting it is a design change that needs its own
suite allocation and review. It must never be negotiated silently at runtime
(spec section 9).

| Parameter set | Public key B | Secret key B | Ciphertext B | Latency, heap, stack |
| --- | ---: | ---: | ---: | --- |
| FrodoKEM-1344 | 21,520 | 43,088 | 21,632 | not measured |

These are the NIST round 3 sizes. Later FrodoKEM specifications add a salt and
change the ciphertext size, so confirm the figures against the pinned
implementation and revision.

## 3. What is missing

To finish the benchmark criterion of CDSK-78, someone with registry access
needs to:

1. Choose and pin an implementation of Classic McEliece (`mceliece6960119f`,
   `mceliece348864f` and, for the vectors, seeded `mceliece8192128` key
   generation) and of FrodoKEM-1344. This run could not evaluate any candidate
   crate's API, licence or audit status.
2. Add them as **optional** dependencies enabled only by `pq-kat`, update
   `Cargo.lock`, and add key generation, encapsulation and decapsulation rows
   to `pq_bench.rs` using the existing `measure` helper.
3. Replace the KEM stand-ins in the vectors with real seeded key generation and
   encapsulation, and regenerate the file.
4. Re-run the dependency review in section 4, which will then have something
   to exclude.
5. Run the harness on the slowest supported Mobile hardware (spec section 9).

One point needs an owner decision before step 1. The spec's KEM profile `0001`
is non-`f` `mceliece8192128`, while CDSK-78 asks for `mceliece6960119f` and
`mceliece348864f`. The `f` variants change key generation only, and spec
section 6.1 requires the seeded non-`f` algorithm unchanged. Benchmarks of the
`f` sets therefore do not measure the key generation the spec currently
proposes.

## 4. Default dependency graph review

Reviewed at the commit that adds this report.

- `coincube-core/Cargo.toml` gains one line of configuration, `pq-kat = []`.
  The feature names no dependency and is not a default feature. `Cargo.lock` is
  unchanged.
- `cargo tree -p coincube-core -e normal --offline --locked --prefix none`
  prints the same 111 lines with and without `--features pq-kat` (the two
  outputs have the same SHA-256).
- No `cfg(feature = "pq-kat")` exists under any `src/` directory. The feature
  gates only `coincube-core/tests/pq_kat.rs` and `tests/pq_bench.rs`, which are
  integration-test targets and are never linked into the library.
- `coincube-keychain-ffi` (the Mobile FFI), `coincubed` and `coincube-gui`
  depend on `coincube-core` by path with no feature list, so none of them can
  enable `pq-kat`.
- The test code reaches SHA-2, HMAC, HKDF, AES-GCM, secp256k1 and JSON through
  crates `coincube-core` already depends on (`sha2`, `hkdf`, `aes-gcm`,
  `miniscript`, `serde`, and the existing dev-dependency `serde_json`).
- Production behavior is unchanged: no library source file changed, the
  build-time `COINCUBE_ENABLE_QUANTUM_HARDENING` flag is untouched, and no v2
  reader or writer exists outside the test targets.

## 5. Startup receipt

Agent: Claude; role: implementer; run: r1295; task: CDSK-78; date: 2026-12-21.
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
