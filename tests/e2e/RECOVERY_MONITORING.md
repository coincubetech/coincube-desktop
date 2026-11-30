# Recovery monitoring across Desktop and Connect

Run the repeatable local scenario from this Desktop checkout:

```sh
tests/e2e/run --qa-recovery-local \
  --qa-api-checkout /absolute/path/to/coincube-api \
  --qa-recovery-run-dir /private/tmp/recovery-monitoring-run
```

Both checkouts must contain the companion E2E changes. The existing launcher
bootstraps its pinned Python environment and builds the participants from those
checkouts. Rust uses the repository toolchain; Go uses the version in go.mod.
Use a private, dedicated run directory (mode 700). Build provenance, binary
hashes and JUnit results are saved in a unique `invocations/run-*` subdirectory
for each invocation, including failed builds. JUnit properties link the private
per-case Desktop/API logs in that invocation’s `cases/case-*` subdirectories. Each rerun
adds a fresh invocation without overwriting earlier attempts or depending
on pytest's temporary-directory retention. Dirty-source results are provisional. Retain these
files until review; they contain disposable local bearer tokens.

The test creates a Testnet4 Cube and Vault through real authenticated HTTP
routes, enables monitoring and uploads opaque per-heir envelopes. A test-only
native Desktop participant consumes a synthetic daemon sync snapshot and sends
the actual heartbeat task. Its process exits before the monitoring sweep.
The isolated Connect test process runs production routes, middleware, Esplora
admission, recovery sweep, email rendering, discovery and envelope release.
Its external HTTP transport is fenced to loopback and captured mail; it cannot
send email or contact public chain services. Test fixture controls are compiled
only into Go's test binary, never the API server.

Distinct chain tips prove that already-mature mainnet, legacy Testnet3 and B2
cannot advance a Testnet4 Vault. Four cases cover current, blank, mainnet and
legacy-testnet stored report hints after the owner goes offline. Assertions
cover the Desktop wire identity, coin-relative maturity, unchanged owner report
timestamps, approaching/available transitions, rendered notification recipients,
notification deduplication, heir discovery, per-heir ciphertext isolation,
anonymous/outsider denial and the duress release guard.

This is native/HTTP integration coverage with synthetic chain data and captured
mail. It does not prove public Testnet4 synchronization, email delivery, recovery
decryption, transaction signing or broadcast. The existing native recovery and
phone-signing suites remain separate acceptance gates. A live Testnet4 monitoring
scenario is a separate follow-up; local fixture controls must never be pointed
at a deployed Connect service.
