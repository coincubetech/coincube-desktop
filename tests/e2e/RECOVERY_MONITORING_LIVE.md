# Live ordinary Testnet4 recovery monitoring

This separate, opt-in scenario uses production Connect and real public Testnet4.
It creates fresh QA owner/heir Gmail aliases, a new Cube/Vault, an accepted heir
invite and a software QA keychain/key. It does not use an existing wallet or phone.
The owner must actually have recoveryAlerts, collaborativeInvitations and
inheritanceEscrow before fixture creation or funding. Alerts alone are insufficient
for the heir invite and escrow routes. Missing capabilities block; the runner
never changes billing or plans.

```sh
tests/e2e/run --qa-recovery-live \
  --qa-recovery-live-config /private/qa/live-monitoring.json \
  --qa-recovery-live-run-dir /private/qa/recovery-monitoring \
  --qa-deadline 90
```

Start from `recovery-monitoring-live.example.json`, saved privately with mode600.
Use a new private mode700 run directory. The launcher requires clean committed
successor Desktop source, archives/hashes the exact native test participant and
uses the existing pinned Python environment. Before account access every invocation
runs an offline Python/native descriptor/envelope canary with public vectors.
Resume verifies the original archive's source, private path and hash and reuses
it without rebuilding or replacing it. Never fund
those canary addresses or use them as QA roots. The existing signed native helper
build/sign/Keychain canaries must work on this Mac. Every new root is generated
locally and retained in the helper's Data Protection Keychain `provision_backup`
records under distinct owner/heir run/profile identities, with CAS and exact readback.
The heir phase reads only the heir record; it never needs the owner's root. No seed
is written to a fixture file or transmitted to Connect. Account sessions, public
wallet data and all evidence remain in private run storage; never commit them.

First invocation requests signup OTPs for both fresh aliases and reports BLOCKED.
Read the codes from the explicitly authorized mailbox and create the private
`signup_codes` file, using the run ID from `checkpoint.json`:

```json
{"version":1,"run_id":"the-private-run-uuid","codes":{"owner":"actual-code","heir":"actual-code"}}
```

Repeat the same command. The actual signup endpoints verify those codes and the
runner verifies two distinct API user IDs. No login bypass or fixed code is used.
An explicit `401 OTP_INVALID` preserves the existing unverified account and
checkpoints a resend through `/auth/resend-otp`. Repeat the command to request
that resend once, then replace the rejected code in the same private file.
Unknown verification/resend outcomes retain their pending intent and block;
they do not trigger another signup or automatic resend.
Uncertain remote mutations stop rather than recreate accounts/keys/Cubes. Inspect
the exact pending operation and actual API state before any explicit reconciliation.

The native participant builds a real owner/heir Vault descriptor with a fixed
144-block QA recovery path and genuine production ECIES envelopes. It uses a
fresh watch-only embedded daemon, fixed public ordinary-Testnet4 Esplora backends,
the actual owner/plan/monitoring responses and the normal App sync heartbeat task.
Before reporting, its sync must finish and contain exactly the independently
confirmed, owned/unspent funding output at the expected height and amount.
This excludes the empty-wallet `tip + CSV` fallback. The existing bounded faucet
claim is checkpointed once; propagation, confirmation, real maturity and the
natural deployed sweep may require later invocations. No synthetic tips, forced
sweeps, database changes or shortened product release rules are used.

The owner report has a ten-minute parent process budget so its Connect reads,
daemon startup, bounded full scan, heartbeat and shutdown can finish. An actual
timeout still preserves an uncertain outcome and blocks automatic owner restart.

Once the actual owner process exits, the target is frozen. Resume never restarts
that process or posts another heartbeat. Successful process-exit evidence and
the nonce-bound private native reply are retained before explorer/audit reads.
An interruption can recover that durable success proof using the original
verified binary archive without owner authentication, plan checks or the owner
root. Public explorer reads need no owner session, but deployed audit reads
still require an authorized owner Connect session and may refresh it. Missing
audit authorization blocks observation; it is never treated as passed evidence.
Resume does not restart the native owner or post a new heartbeat. Missing
success proof blocks rather than restarting the owner. The report, frozen audit set and original exit time
are published in one checkpoint write; retries preserve that shutdown time.
The runner verifies public funding and
native tip identity, premature heir denial, distinct already-mature wrong-chain
tips, a completely paginated unchanged heartbeat audit set, natural available
state, recipient-scoped exact ciphertext and native ECIES descriptor decryption.
Stored heartbeat height/timestamps are absent from current GET APIs: evidence is
the real native computation plus the unchanged audit set, not direct timestamp
inspection. GUI interaction, physical-phone ECDH and spending/broadcast remain
separate acceptance gates.

Mailbox verification is a **manual Gmail original-export step**. After an actual
available alert reaches the exact heir alias, search that alias and the unique
Cube label, open that message, choose Show original / Download original, and save
it privately at `mail_original`. Record the actually observed Gmail URL privately:

```json
{"version":1,"run_id":"the-private-run-uuid","source":"gmail_browser_original_export","url":"https://mail.google.com/mail/u/0/#actual-message"}
```

The test parses the real original's exact recipient, unique available subject,
message ID, date after owner shutdown and rendered available-keyholder wording,
then retains its hash and provenance. An audit count, OTP, invite, reminder,
descriptor-access notice or fabricated receipt is not delivery evidence. This is
explicit manual mailbox verification, not an automated inbox-polling claim.

`--qa-recovery-live-through accounts|fixture|funding|report|observe|mailbox` can
stop at a named setup checkpoint. Deferred stages are skipped, never passed.
BLOCKED waits make the suite exit2 through the existing pytest harness and keep
the exact same fixture. A completed run requires all six stages passed. Retain
funded daemon data, protected keys, session state, original mail and signed
helpers. There is no automatic fixture retirement, deletion or cleanup grant.
