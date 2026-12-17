# Desktop Recovery Kit GUI suite — draft, blocked

This is a separate pre-broadcast suite for Bitcoin Testnet4 and Bitcoin Blake2b
Testnet4. The pinned recovery prerequisite is present on Desktop master.
The reviewed startup path uses the `coincube-desktop` origin and an
authenticated connection to the original CUA parent. The current parent
refuses startup with `GUI_RECOVERY_SIGNATURE_UNAVAILABLE` when the runtime
cannot verify Apple's system signing probe. A passing probe leaves the actual
QA bundle's signature checks in place. Until live stage dispatch and the
fixture Keychain isolator are connected, preflight reports
`GUI_RECOVERY_AX_MAPPINGS_UNAVAILABLE`. Offline self-tests do not establish
GUI acceptance.

The product MCP interface does not provide this full GUI lifecycle. The full
runner still requires the authenticated CUA session. The Mac2 host preflight
below can exercise the public navigation independently of that session.

## Trusted-host Mac2 preflight

Use the signed Desktop QA application built with `integration-tests` and
`COINCUBE_QA_PUBLIC_CONTROL_BUILD=1`. Use an isolated Appium 3 installation
with Mac2 4.6.1 and Xcode. Run the command on the signed build host with access
to Apple's trust service, using a new path inside a private directory.

```sh
tests/e2e/run --qa-gui-mac2-preflight \
  --bundle /private/qa/GUIRecovery.app \
  --appium /opt/homebrew/bin/appium \
  --appium-home /private/qa/appium \
  --run-root /private/qa/new-run
```

The command verifies the Developer ID signature, launches a fresh profile for
each chain, opens and closes the Create Cube form, and checks the visible
Recovery Kit entry from the running Desktop app. It disables Appium screenshots and screen recordings and sends only
public navigation inputs. If Desktop replaces a receipt while the driver is
reading it, the driver polls for a fresh one. After a stale observation it can
activate the exact bound window and wait for a new native receipt before
sending more input.
Its result covers public Restore from File and Restore from Connect entry.
The live restore, funding, Pixel signing, broadcast and txid checks still
require `--qa-flow` and a complete protected session.

## Intended invocation and gates

Copy `gui.example.json` into protected local storage, pin the exact reviewed
source and use a new private run directory. The prototype build places its
signed QA bundle and its private `build.json` receipt under
`tests/e2e/.local/gui-app` in the selected checkout. The coordinator requires
that fixed path and checks signed-byte identity. Live stages additionally need
a reviewed source-bound build. A matching local receipt supplies a revision
claim, while codesign establishes the binary signature:

```sh
tests/e2e/run --qa-gui-recovery --qa-gui-config /private/gui.json --qa-gui-run-dir /private/gui-run
```

The aggregate `--qa-flow` entry point accepts the two GUI flags, the existing
strict Android `--qa-config` and `--qa-run-dir`, and a private
`--qa-recovered-nodes` file with `--qa-confirm`. Use separate non-nested run
directories. The nodes file maps each chain name (`testnet4` and
`bitcoin-blake2b-testnet4`) to an explicit loopback RPC `url` and absolute
`cookie_file` path. Each node must pass its post-fork checkpoint and independent
readback checks.

Aggregate signing requires the authenticated Desktop session to attest the
same Cube, Vault and Pixel route at creation and export. It verifies the
restored Master signature and exact funded self-transfer before opening a
Connect session. It then requires the existing secure USB approval flow and
an exact two-signature result before broadcasting. The mobile stage attempts
both dispatches before waiting for either public observer. A failed Desktop case or a
missing route stops before mobile signing. An eligible recovered actor records
`https://api.coincube.io` as the explicit `api_base_url` when it saves the Connect
credential. A missing or null issuer leaves the origin ambiguous and blocks both
handoff consumers before an authenticated HTTP request. The CUA launcher's optional `recovered` object
selects the aggregate command with `mobile_config`, `mobile_directory`,
`nodes_config` and `confirm: true`. Live aggregate acceptance still requires
the reviewed protected Desktop actor to produce the handoff evidence. Direct `--qa-fresh` still selects the independent
mobile suite and creates a separate Cube and spend.

The aggregate runner checks the installed isolated V3 APK and identifies the
wired Pixel before starting Desktop. Each new Cube must report that device
in its Connect route at creation. The handoff checks both restored routes
against the same admission before either dispatch. Saved-transaction readback
can run with the phone disconnected.

If the process exits during chain verification, use `--qa-recovered-readback`
with the original GUI flags, mobile flags and node file. It only verifies
saved dispatches, so it can complete txid lookups after the Pixel has been
disconnected. Each successful observation is retained. The command succeeds
only when both dispatches have been verified. It never sends another
transaction.

The hardcoded prerequisite is deliberately conservative: a squash/replacement
merge requires a reviewed prerequisite update. Missing dependencies, drivers,
network access or recognized funding remain BLOCKED, never PASS.

## Required real worker implementation

The session-only launcher accepts a private configuration and the exact
clean Desktop checkout that contains the runner. The parent supplies a 32-byte
authentication key on inherited file descriptor 3 and opens an unnamed local
stream on descriptor 4. The CUA runtime can pass these descriptors directly to
its child without opening a listener. Both sides verify bounded, sequenced HMAC
frames and the original wall and monotonic deadlines. The Python worker refuses
live acceptance even if an authenticated peer sends a success response.
A failure closes the session and retains pending intent for reconciliation.
The standalone runner reports `GUI_RECOVERY_CUA_UNAVAILABLE` without the
inherited descriptors. The launcher cannot import a prior run or call an
external driver command from configuration.

Completing the live worker requires these actual-execution steps:

* Bind a fresh coordinator challenge to one live CUA session, exact source
  revision and a signed, independently verified executable/build receipt. Verify
  executable bytes, signature, kernel PID/start time and isolated profile path;
  the current coordinator's process-field checks alone do not establish kernel
  provenance. Never select a pre-existing personal app or unknown PIN/seed window.
* Launch only owned empty original and initially absent restore profiles. Save
  new disposable credentials in a fixture-scoped macOS Data Protection Keychain
  namespace; never return PINs, seeds or plaintext recovery material. Disable
  sensitive logging and secret screenshots. Public observation digests must come
  from actual fresh UI observations, not arbitrary supplied JSON.
* Perform every requested GUI action through CUA, returning the exact fresh
  nonce, scope, session and request digest. A pending action is durable before
  execution; interruption quarantines the run. No automatic replay or guessed
  reconciliation is supported yet. Preserve the full journal and profiles.
* Create a Cube/Vault with Master hot signer with Developer Mode ON. Record exact
  Cube UUID, root fingerprint, full public descriptor and chain privately.
  Verify OFF hides testnet creation and OFF/ON preserve derivation, restoring ON
  without bypassing product gates. This is a contract, not an existing GUI parity
  result.
* Export the genuine full encrypted product Recovery Kit, including encrypted
  seed and descriptor; phrase-only backups are insufficient. Exit the original
  process before restore. Both ciphertext fields are retained, bounded and
  hashed; successful real GUI restoration must establish their usability.

### Original secret-store exclusion

Production `services/unlock/device_secret/mod.rs` uses service
`io.coincube.desktop.device-secret.v1` and **Cube UUID as the account**. It falls
back to the Tenshu-era `io.coincube.tenshu.device-secret.v1` when the current
service has no entry, so an isolator must prove that record absent too. The
profile only scopes a lock file. A fresh datadir/PID does not exclude the original
Keychain factor used by the recovery loader.

Before any funding, a future reviewed isolator must quarantine only the newly
created fixture's original record after verified full-kit export and process
exit. Require fixture ownership and exact service/account binding, independently
read back original-record absence and prove all unrelated records unchanged.
Retain the quarantine material securely for recovery. The private isolation proof
binds fresh scope/nonce, original process, full-kit hash and identity hash; the
coordinator rejects profile-only isolation, stale/cross-Cube proofs or funded
fixtures. **No record is deleted or quarantined by this draft.** If a safe,
fixture-scoped isolation capability cannot be established, remain BLOCKED.

Continue through real GUI restore with a distinct new PIN and exact identity,
normal restart/unlock, wrong-PIN refusal without fixture damage and correct-PIN
Cube/Vault opening. The original process/cache must remain excluded. Then obtain
funds only through an approved facility on the exact chain and observe the wallet
recognize them. Ordinary Bitcoin Testnet4 UTXOs are not Blake2b Testnet4 funds.

Use the recovered hot signer in the GUI to sign a self-transfer and export its
PSBT through the native save dialog, stopping before broadcast. Retain funded
roots, both profiles, credentials, full encrypted kits, journals and public
artifacts. There is no destructive cleanup or automatic uncertain-run resume.

## Independent verification and evidence limits

`gui_verify.py` checks canonical PSBT maps, exact funding parent/outpoint, full
public descriptor-derived input/change scripts, signer origin/path, bounded fee,
canonical low-S DER signatures and public-key ECDSA with OpenSSL. Bitcoin uses
BIP143 `0x01`; Blake2b uses the independent test-framework Unified `0x21` digest
and must fail ordinary BIP143 verification. This public-artifact check does not
establish GUI provenance, wallet recognition or absence of cached secrets.

Run offline checks with `tests/e2e/run --self-test`. Injected test workers require
an explicit internal offline mode and produce `offline_passed` outcomes and
`offline_selftest` acceptance. Synthetic fixtures are not funded wallets and
never satisfy a live CLI run. Prior #1174 receipts describe earlier evidence;
they are neither imported nor counted as a fresh two-chain GUI acceptance run.

### Current CUA capability boundary

The real CUA runtime has passed a public-probe test with a private inherited
child pipe. The scoped password action accepts a credential buffer only after
the signed restored profile, focused field, expected Cube and chain match.
For Bitcoin Testnet4 it can open the native picker from the file-restore
screen, select the case's owner-only `gui-full.cubekit`, and compare the
selected file's hash and the loaded Cube before typing the password. Seed-only
kits do not provide the full-kit observation. The driver clears its buffer after typing and requires the app to show that the
selected Cube's full kit opened. The observation exposes no AX contents or
credential bytes. For Blake2b, the native restore reports a SHA-256 digest of
the encrypted seed and descriptor exactly as downloaded, in that order with a
NUL delimiter. The strict runner compares the digest to the ciphertext pair
captured during the original backup.

The protected password action accepts only the disposable credential provider
for that chain's case directory. It uses the existing source-pinned, team-signed
native companion and macOS Data Protection Keychain. Credentials and the
session capability travel over bounded anonymous pipes. Signed host validation
completed on both chains. This host's protected CUA runtime denied signature
verification, access to the signed helper's Keychain operation and a probe of
a private Unix socket. The current provider's capability lives in the running
session. Funding requires a recoverable locator and a supported way to invoke
the signed companion from the protected GUI session.

Desktop Continue must reach the PIN screen for the same proven Cube. The
export action is scoped to the saved one-input self-transfer selected in the
restored Vault. It checks the native Save dialog and returns a digest of the
private exported file for the strict coordinator to recheck. The authenticated
session still needs credential transport, fixture creation and isolation,
PIN and installer completion, and the live sign/export orchestration before
it can accept a run.
The protected export reply can carry a digest of the app's production issuer
receipt. Both handoff consumers check that receipt against the current bearer
and chain before making authenticated requests.

The verifier intentionally accepts only a one-input, one-output self-transfer
sweep: fund exactly one recognized fixture coin, choose the GUI self-transfer
mode and sweep the available value minus the bounded fee to one descriptor-derived
change output. This is not a general recipient-send or two-output verifier. Read-only parsing of the prior public exported PSBTs confirmed one input and one
output on each chain (Bitcoin output 999585 sats; Blake2b output 999738 sats).
This shape check is historical evidence only, not a new GUI pass or full verifier
compatibility claim. A future real worker must inspect the actual exported map
shape and stop if it differs; do not silently remove outputs or regenerate it.
