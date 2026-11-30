# Mobile QA51 adapter

The existing strict runner supports the legacy tab UI and the V3 UI at Mobile
`470cd9f284a21c59f64e3293d50abb249022149f` (QA51). The installed build chooses
selectors; it does not prove identity or readiness. Original source-pinned
installation, device/process/account checks, no-restart policy, passive
delivery, correlated refresh, one PIN attempt and cryptographic verification
remain mandatory. Missing or ambiguous accessibility refuses the run.

V3 Home is its actual enabled More button without a Back/auth/modal surface.
More → Account verifies the configured email; the receipt names the process
captured before that check and still present after it. A resumed run past
the strict request boundary does not navigate to re-prove the Cube: it reuses
only the pinned proof that the strict request was bound to. Setup completion
accepts V3 Home by the same contract as entry. Advanced's positively observed
`Test network Cubes` switch can be enabled once if off, but this is only
visibility. Network proof waits for the new run's Cube: one unique owned API
name matching ID, UUID, account, active status and Testnet4, plus the visible
current caption and the same name's `, Testnet4` artwork semantics. Neighbour
labels alone are insufficient. Owned and shared inventories both participate
in collision checks. Names outside canonical printable ASCII (or over Mobile's
64-character display limit) refuse rather than guessing how cleaned/truncated
names identify a Cube. Native-generated QA names fit this subset. The bounded Previous/Next Cube controls do not
select an arbitrary personal Cube as the run's identity. Funding and request
creation require the Cube proof; funding refreshes it before any sponsor step.

Create uses that Cube's Add your key → Create key, after a read-only fresh
capacity check of the QA plan and exact network keychain list (no legacy
recovery receipt is involved). The creation record and its key-ID baseline
are saved in one checkpoint. V3 generates the name; the
runner never renames an existing key. A complete pre-creation key-ID snapshot,
one durable dispatch and exactly one new active Cube-bound Testnet4 BIP48 row
establish the identity. Extra concurrent rows, stale IDs, changed process or
origin refuse. Creation PIN input additionally requires the actual zero/six
digit count and creation purpose; every digit is charged to the same durable
attempt. An uncertain creation is reconciled through the API, never replayed.
Existing account/device-owned protected onboarding credentials are required;
this adapter does not guess or replace an unowned master.

Cube enrollment blinds the public key. The existing native Provision helper
therefore accepts an explicit `fresh_cube_v3` enrollment record for this path.
The record binds run, Cube, target row/origin, baseline IDs and a digest of the
caller-observed phone/config context. These are caller-supplied ceremony
facts, not a native phone observation. The native checkpoint persists the full
record and rejects changes, retrofitting a legacy target or switching back to
legacy. It requires the exact `get_cube_keys` member and sealed-only source,
then uses the production resolver's existing real-ID/enrol-time-ID semantics.
The server AAD hint is not authority. No new crypto or plaintext fallback is
introduced. The default legacy wrapper still requires real-ID resealing and
independent exported-public-key equality. Public descriptor equality and the
eventual independently checked signature/transaction remain required.

After passive delivery, the existing Incoming transaction sheet is dismissed
with Not now. V3's source-backed current-Cube Review button (the approval
face's only route to `/signing`) is selected as one enabled Button control,
never from the flattened label set, which a merged node can fill with both
`Review` and the alert text. The "This Cube needs your approval" alert only
turns the Cube to that face: it is tapped at most once, recorded first, and
Review must then appear on the same Home, process and Cube. A durably recorded
single Back returns the candidate review to Pending Requests without
approving/rejecting. Only then is the exact run note selected. Each tap checks
the original discovery deadline after its control lookup, immediately before
dispatch. This is ordinary queue correlation, not a restart/recovery allowance.
Lost results, missing Back, wrong process/Cube/note, or replay refuse.

The V3 review must show Testnet4 and bind each destination to its own amount
inside one output row (one accessibility node per output); the fee must sit
in its own Network fee row. A proven change output shows its address only
under Details, so Details is opened and that address is joined to its amount
solely by the source-defined position "Output N" (intent outputs are in
transaction order). Swapped amounts, an address in another row, or a missing
change address refuse. Formatting normalization preserves every address
character and numeric digit/unit.

The QA define intentionally keeps Mobile's existing full-screen approval PIN
and `QaSigningPinRefreshProbe` (`signing_request_screen.dart:640–642,793–800`).
The original session-bound empty-entry markers and correlated refresh gates are
unchanged. The production V3 PIN sheet is not substituted or certified by this
adapter. Screenshot protection stays enabled; no raw UI tree, PIN or screenshots
are logged by these changes. Source/synthetic checks do not claim a live pass.

Fresh V3 capacity is read from the authenticated `/keychains` list wrapper and
Connect plan, bound to the QA owner and intended Testnet4 network. It does not
require a previous QA signer or recovery label. A sole positively empty
networkless signup row is supported, matching Mobile's enrollment resolver;
otherwise a missing Testnet4 keychain refuses rather than creating or guessing
one. The selected keychain ID is checkpointed atomically with the fresh key
baseline and must match the resulting API key. Cleanup cannot run after that
baseline is recorded.

Review checks pair each destination and amount within its minimal AX output
row, and require a separate Network fee row. Hidden change addresses may join
only the matching source-defined one-based Output position in Details.
Conflicting observations, duplicate positions, cross-process frames and swapped
amounts refuse. Public V3 navigation uses enabled Buttons only; selector failures
carry a fixed public phase code, never arbitrary labels or UI content. Back
transition waits observe the acknowledged destination without replaying a tap.

V3 setup completion is recorded only after its account observation and every
configured capacity/funding preflight return successfully. Strict request
resume reuses that immutable run/config/process-bound completion proof, not the
mutable latest stage status. Historical checkpoints without this proof refuse;
a passed status from deferred setup is insufficient and is never upgraded into
completion evidence. Recoverable current observations can change the latest
stage outcome without erasing the original positive proof.
