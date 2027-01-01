# Spark Wallet

The Spark wallet is COINCUBE's backend for everyday Lightning UX: BOLT11, LNURL-pay, and incoming Lightning Address invoices. It sits beside the Vault in each Cube. (The former Liquid wallet has been removed; see [WALLETS.md](./WALLETS.md).)

## Networks

Spark ships **mainnet only**. The bridge pins upstream `breez-sdk-spark` tag 0.32.0 (`coincube-spark-bridge/Cargo.toml`). That SDK does not publish a regtest flow, and COINCUBE uses real mainnet sats in small amounts for end-to-end testing.

## Architecture

The Spark SDK's dependency graph (`rusqlite`, `tokio_with_wasm`, `frost_secp256k1_tr`, Spark tree primitives) is incompatible with the gui's at the `links = "sqlite3"` level: `coincubed` links its own rusqlite 0.38 fork. (This conflict was first with the since-removed Breez Liquid SDK.) Instead of forking and patching the two to coexist in a single binary, COINCUBE runs Spark in a sibling process and talks to it over a minimal JSON-RPC protocol.

```text
┌──────────────┐         stdin/stdout           ┌──────────────────────┐
│ coincube-gui │ ◄──────── JSON-RPC ──────────► │ coincube-spark-bridge │
│   (iced UI)  │                                │  (breez-sdk-spark)    │
└──────────────┘                                └──────────────────────┘
       │                                                    │
       │ links: coincubed (rusqlite 0.38 fork)              │ links: spark-sdk
       │                                                    │
       ▼                                                    ▼
┌──────────────┐                                   ┌──────────────────┐
│ Vault engine │                                   │    Spark SDK     │
└──────────────┘                                   └──────────────────┘
```

### Components

- **`coincube-spark-protocol`** — shared crate defining the wire types (`Method`, `Response`, `Event`, `OkPayload`, error envelope). Both the gui and bridge link this crate. Adding a new RPC means adding a variant here first.
- **`coincube-spark-bridge`** — standalone binary (own Cargo workspace, excluded from the main workspace via `[workspace.exclude]`). Owns the `breez_sdk_spark::BreezSdk` handle, exposes handlers for every protocol method, and forwards `SdkEvent` frames as `Event::*` messages on an async broadcast channel.
- **`coincube-gui/src/app/breez_spark/`** — gui-side subprocess client. `SparkClient` spawns the bridge binary, frames JSON-RPC requests/responses over line-delimited JSON on stdio, and surfaces an iced `Subscription` over the bridge's event stream.
- **`coincube-gui/src/app/wallets/spark.rs`** — `SparkBackend` wrapper that exposes the panel-facing read/write surface (`get_info`, `list_payments`, `prepare_send`, `send_payment`, `receive_bolt11`, `receive_onchain`, `list_unclaimed_deposits`, `claim_deposit`, `get_user_settings`, `set_stable_balance`, …). Panels never talk to `SparkClient` directly.
- **`coincube-gui/src/app/state/spark/`** and **`coincube-gui/src/app/view/spark/`** — panel state machines and renderers for Overview, Send, Receive, Transactions, and Settings.

### Bridge lifecycle

- The gui spawns the bridge lazily when the cube has a `master_signer_fingerprint` set (a single MasterSigner shared by all wallets). If the spawn fails (binary missing, handshake error) the `WalletRegistry` holds `spark = None`, and all Spark panels render an "unavailable" stub.
- The bridge binary is located via the `COINCUBE_SPARK_BRIDGE_PATH` env var, or falls back to `coincube-spark-bridge` sitting alongside the main `coincube` binary in the same directory, or — in a development checkout only — to `coincube-spark-bridge/target/{debug,release}/`. See [Packaging](#packaging) for what that means for released builds.
- On Windows the bridge is a console-subsystem binary and the GUI is a windows-subsystem binary. `SparkClient` passes `CREATE_NO_WINDOW` (`0x08000000`) at spawn so opening a Cube does not allocate a console. Stdin, stdout, and stderr stay piped, and `kill_on_drop` still ends the child when the client is dropped. The bridge holds the session mnemonic, so it must not be started with `node::detach_spawned_process`: that helper also sets `DETACHED_PROCESS` (and `setsid` on Unix) so a managed bitcoind or Tor outlives the app.
- Shutdown is cooperative: the gui sends a `Shutdown` method on app exit; the bridge drops its SDK handle and closes stdio.

### Packaging

The bridge is a second binary, and a release artifact that does not contain it has a Spark wallet that cannot start — every panel renders the "not configured" stub, on a cube that is perfectly fine. Every build shipped between 2026-04-15 and 2026-08-06 was in exactly that state, because `cargo build --package coincube-gui` cannot build a crate the root workspace excludes, and the third resolution step above makes any developer checkout look healthy.

So, for each platform, CI builds the bridge under the same `minimal` profile as the gui and ships it **in the same directory as the app executable, under its own name**:

| Platform | Location |
|---|---|
| macOS | `COINCUBE.app/Contents/MacOS/coincube-spark-bridge`, placed before `rcodesign sign` so the signature seals it |
| Windows | the MSI's `bin` directory, next to `coincube.exe` |
| Linux | inside `coincube-desktop-<version>-<target>.tar.gz`, next to `coincube` |

The [Breez API key](#breez-api-key) file ships the same way, and is just as easy to lose:

| Platform | Location |
|---|---|
| macOS | `COINCUBE.app/Contents/Resources/breez-api-key`, placed before `rcodesign sign` so the signature seals it. Not `Contents/MacOS/`: that is a nested-code location, where a data file gets its signature in extended attributes that copying and archiving can drop (Apple TN2206) |
| Windows | the MSI's `bin` directory, next to `coincube.exe` (`main.wxs` component `breezApiKey`) |
| Linux | inside the tarball, next to `coincube` |

Release and nightly packages both ship it. Each package is checked by `contrib/check_release_key_file.py`: the file is present and holds the key, the key is not the `DUMMY_BREEZ_API_KEY` placeholder, and no other file in the package contains it (`Verify Breez key file is bundled (macOS)`, the Windows `Write Breez API key file` and `Verify Spark bridge is in the MSI` steps, and the Linux `Package Linux archive` step, in both `releases.yml` and `nightly.yml`).

Two consequences worth knowing before editing a workflow or a `.wxs`:

- **The filename is load-bearing and the directory is load-bearing.** `resolve_bridge_path()` joins the literal `coincube-spark-bridge` (`.exe` on Windows) onto `current_exe().parent()`. The macOS main binary is renamed to `Coincube` in the bundle; the bridge must *not* be renamed to match, and must not be moved to `Contents/Resources/` or `Contents/Frameworks/`.
- **Nothing else in the pipeline notices when it goes missing.** `codesign`, notarization and `spctl` all pass on a bundle with no bridge in it. The only thing standing between that regression and a user is the explicit contents assertion in each workflow (`Verify Spark bridge is bundled…`, `Verify Spark bridge is in the MSI`, and the `tar tzf` check on Linux). Each of them also runs the packaged bridge through a `shutdown` round trip, which needs no API key, no mnemonic and no network.

The bridge carries no entitlements of its own: `rcodesign` signs it as nested code, and the entitlements XML applies to the main executable only. Nothing it does needs one — `BREEZ_API_KEY` reaches the bridge in the JSON-RPC `Init` message, not the environment.

### Breez API key

The gui looks the Breez API key up **at run time**, at each Spark start, and passes it to the bridge in `Init`. `breez_spark/api_key.rs` gathers the sources and `resolve_api_key` in `breez_spark/config.rs` picks between them. The first non-empty value wins:

1. `BREEZ_API_KEY` in the gui's process environment.
2. The cached copy of the key the Connect API served, in `spark-api-key.json` at the data-folder root, whatever its age.
3. The Connect API, `GET {COINCUBE_API_URL}/api/v1/config/spark`, when nothing is cached. The start waits at most 5 seconds for it; a refresh of a cached key (below) never holds a start up.
4. A file named `breez-api-key` beside the gui executable, or, when the executable is a macOS bundle's `Contents/MacOS/Coincube`, in `Contents/Resources/breez-api-key`. Its whole content is the key; surrounding whitespace is ignored.
5. `BREEZ_API_KEY` at **compile time** (`option_env!`, fed from the build environment or `.env`). This is transitional: every release and nightly package (Linux, macOS and Windows) is built without a key and ships the file, but a binary someone builds with the key in its build environment still works. Debug and test builds fall back further, to `DUMMY_BREEZ_API_KEY`, so `cargo test` and the documented test commands work without a key.

**Refresh.** When the cached key is a day old, a Spark start uses it and fetches the current one in the background for the next start. A failed refresh holds the next one off for an hour. With nothing cached there is no such pause: every start asks. A cache entry from a different `COINCUBE_API_URL` is ignored. To change the key without a release, change it on the server: installs that can reach it pick the new key up within a day or two of use. One with its own `BREEZ_API_KEY` in its environment never does, and one that cannot reach the server keeps its cached or shipped key.

**What the request reveals.** Spark is provisioned with every mainnet Cube, so nearly every install makes this request, with or without a Connect account. It tells the API that an IP address started Spark, and nothing else: it carries no session, device or user-agent header, and goes out on its own connection. Only a non-empty `BREEZ_API_KEY` in the environment stops it; a `breez-api-key` file does not. A duress decoy Cube shares the cache and sends the same request as any other Cube, so keep the cache out of `spark/` and out of the duress scrub's lists.

An empty value counts as unset at every step. A release build that finds no key never starts the bridge.

**What the user sees.** When Spark does not start, the load's reason (`SparkUnavailable` in `breez_spark/startup.rs`) reaches the panels through `Cache::spark_unavailable`. With no key from any source, every Spark panel says the app couldn't get its setup from COINCUBE, and to check the connection or try again later. The other reasons (no signer, a network Spark does not run on, a bridge that failed to start) keep the "not configured" text; the log has the details.

The point of the file is that a release binary contains no key, so two builds of the same commit can match. **A package that is missing the file ships a Spark wallet that cannot start until it has reached the Connect API once** — much the same failure class as the missing-bridge regression above, and just as invisible to codesign, notarization and the bridge's own `shutdown` check, which needs no key. Any package that relies on the file therefore needs an explicit assertion that the file is present and non-empty, and that no packaged binary contains the key.

### Seed handoff (Phase 3 compromise)

The gui decrypts the `MasterSigner` mnemonic on PIN entry and hands it to the bridge as part of the `Init` request. Seed stays in memory for the session lifetime inside the bridge process. The architectural win is that the mnemonic lives in a separate address space from the gui's MasterSigner on Unix, but on a single-user desktop a local attacker who can read one process's memory can usually read the other too.

A cleaner alternative — Breez Spark's `ExternalSigner` trait, which lets the SDK call back into the gui for every signing operation — exists as of spark-sdk 0.13.1. We're not using it yet because 11 of the 20 trait methods are Spark-specific (FROST round-2/aggregate, Shamir secret splitting, Spark tree node derivation) that `MasterSigner` can't answer today without pulling `spark_wallet` / `frost_secp256k1_tr` directly into the gui crate — exactly the dep-graph collision the subprocess architecture exists to avoid. Migrating to `ExternalSigner` is tracked as a deferred follow-up; see the integration plan at `/.claude/plans/crystalline-booping-wadler.md` §"Deferred follow-up: external signer migration".

## Setting up a Spark wallet

1. **Create a cube** the usual way.
2. **The Spark wallet is provisioned automatically.** Spark and the Cube's other seed-derived features share a single MasterSigner (`CubeSettings::master_signer_fingerprint`). New cubes set this at creation time; existing cubes are migrated on first unlock (legacy field names are mapped via serde aliases). No separate "Spark signer" setup step is needed.
3. **The Breez API key** is fetched from the Connect API on the first Spark start, so there is nothing to set up. To use another key, set `BREEZ_API_KEY` in the environment (or `.env` in a debug build). See [Breez API key](#breez-api-key) for the lookup order. The key is passed to the bridge in its `Init` message.
4. **Restart the cube.** The first launch spawns the bridge subprocess, runs `init`, and unlocks the Spark wallet for the session.

When you open the cube, the sidebar shows **Spark**. Spark hosts Overview, Send, Receive, Transactions, and Settings panels.

## Features

### Lightning (BOLT11 + LNURL-pay)

- **Receive**: amountless or fixed-amount BOLT11 invoices with a user-supplied description. QR code is rendered once per invoice to avoid re-encoding on every frame.
- **Send**: pastes a BOLT11 invoice, BIP21 URI, or Lightning Address into the Send panel. The bridge classifies the input via `parse_input` and routes to either `prepare_send` (BOLT11 / BIP21 / on-chain address) or `prepare_lnurl_pay` (LNURL / Lightning Address). Prepare responses are held in a bridge-side pending map keyed by an opaque UUID handle, so the gui never has to round-trip complex SDK types over JSON; the handle is consumed on `send_payment`.
- **Pending-prepare TTL**: prepared sends expire after 5 minutes if not consumed. A background task in the bridge sweeps both pending maps every 60 seconds to cap memory growth.

### On-chain (deposit address + claim lifecycle)

Spark uses a deposit-address model: the user sends BTC to a static address, the bridge notices incoming transactions, and the funds become spendable once the SDK's `claim_deposit` call succeeds.

- The Receive panel shows a "Pending deposits" card below the main body, listing every unclaimed deposit the SDK is aware of.
- Each row renders one of four actions: **Claim** (mature), **Claiming…** (in-flight), **Waiting for confirmation** (immature), or **Retry** + error hint (previous claim failed).
- A **Claim** that the SDK defers (0.28.0+) leaves a neutral "Not claimed yet" note on that deposit's row naming why. Each deferred deposit retains its own note until it is retried, claimed, or leaves the pending list. See Troubleshooting.
- The list refreshes automatically on `Event::DepositsChanged` events from the bridge (emitted for `SdkEvent::UnclaimedDeposits`, `ClaimedDeposits`, and `NewDeposits`), so the card appears the moment the SDK observes an incoming deposit without manual refresh.

### Receive from another network (SideShift)

Spark → Receive → **From another network** deposits a supported stablecoin and receives bitcoin. The flow is `coincube-gui/src/app/state/spark/sideshift_receive.rs` (it began as a copy of the removed Liquid wallet's receive flow; three differences are load-bearing):

- SideShift has no Lightning rail. The shift settles to the Spark wallet's **static** on-chain deposit address (`receive_onchain(new_address = false)`), which is reusable and therefore safe for a variable amount. Bitcoin shows up after confirmation, not when SideShift reports `Settled`. The rate is variable; there is no fixed-rate quote step.
- The user deposits the other asset and receives BTC. Copy must not say they receive the deposited coin.
- A refund address is collected **before** Generate, and it has to be an address on the **origin** network. `validate_refund_address` (`coincube-gui/src/services/sideshift/types.rs`) is a shape check, not a checksum: an empty address, an unrecognized shape, or an address that detects as a different network (a Bitcoin address pasted for a Tron deposit is the usual case) is refused. Generate stays disabled until that check passes (`can_generate`). A refund sent to the wrong network is not recoverable from this app.

Arrival is matched on SideShift's settle txid, not on an amount:

- Unclaimed deposits are compared with `txid`. A match is still pending; Home is asked to auto-claim it.
- Claimed payments are scanned newest-first, at most 5 pages of 100. A match is a `deposit` whose status is `Completed` and whose `details.tx_id` equals the settle hash (ASCII case-insensitive). The shown amount is that payment's sats, after the network fee.
- Home's watcher treats an empty unclaimed list as "claimed" and skips a swap it is not already tracking. That misses an SDK background claim while another transfer is tracked, and it waits forever if a restored shift is registered after the deposit was already claimed. The receive flow therefore watches the settle tx itself (`awaiting_claim`) and, for a shift restored from `PendingSparkShift`, does not register the arrival until it knows the bitcoin is still unclaimed (`arrival_unconfirmed`). Unknown, or a lookup that failed, is not guessed. While the phase is still Active, a 30-second timer retries that restored lookup and, once it has resolved, an arrival that is still waiting on the claim. The two timers do not run together.

The offered deposit assets are the stablecoin list in `deposit_options`. Ether, BNB, SOL, and TRX are intentionally absent.

### Lightning Address routing (Phase 5)

`@coincube.io` Lightning Addresses are fulfilled by Spark (`WalletRegistry::route_lightning_address`). A Cube without a running Spark bridge has no route.

Because Spark SDK 0.13.1's `ReceivePaymentMethod::Bolt11Invoice` only accepts a plain `description` (not a `description_hash`), the coincube-api sends the raw LNURL metadata preimage in each invoice-request event. Spark mints the invoice with that preimage as its `d` tag — the payer's wallet recomputes `SHA256(description)` and compares it against the `descriptionHash` the callback advertised. They match by construction because the API produces both from the same source.

NIP-57 zap requests frequently exceed BOLT11's 639-byte description cap. Liquid used to take those (it commits via `description_hash` directly); with Liquid removed there is no fallback for them.

### Stable Balance / auto-convert (Phase 6, S2b)

**Spark → Settings → Balances & conversion** has one switch, **Auto-convert received bitcoin**. While it is on, the bridge swaps each incoming bitcoin payment to USDB (`btkn1xgrvjwey5ngcagvap2dzzvsy4uk8ua9x69k82dwvt5e7ef9drm9qztux87` on mainnet) through Flashnet Orchestra, so new receipts hold their dollar value. Turning it off stops converting *new* bitcoin and leaves the USDB already held as USDB. The switch is disabled while the bridge is unreachable (the Connections tab shows its state).

Since S2b the conversion is the **bridge's own** (`coincube-spark-bridge/src/auto_convert.rs`), not the SDK's Stable Balance, which `sdk_adapter::mainnet_config` leaves unconfigured (`stable_balance_config` is `None`) and the bridge never activates. The SDK feature would convert the existing bitcoin balance on activation and queue the whole USDB balance back to bitcoin on deactivation; ours does neither. In outline:

- every successful incoming bitcoin payment adds its sats to a pending total as the SDK reports it (`AutoConvert::note_receive`);
- one worker (`convert_pending`) converts the pending sats, bounded by the bitcoin balance, once they reach the provider's minimum (about $0.80), as a self-transfer to the wallet's own Spark address with a conversion attached;
- after a manual swap out of USDB (`Method::Swap`) receives are held (`AutoConvertState::held_after_swap`) so the swap isn't immediately undone;
- the switch, the breaker, the pending sats and the hold persist per Cube in `coincube-auto-convert.json` in the Cube's Spark storage directory. A Cube without that file adopts the "on" it had under SDK Stable Balance (`legacy_stable_balance_label`, read-only).

The wire methods are `get_auto_convert` / `set_auto_convert` and the `AutoConvertStateChanged` event. The older `get_user_settings` / `set_stable_balance` remain as aliases for a gui built before S2b: `stable_balance_active` now means auto-convert is on (`user_settings_ok`). The gui still saves the switch through `set_stable_balance`, so the per-Cube preference record keeps working. The label "USDB" never surfaces as the feature's name; the Overview shows USDB as its own balance row.

Four things the switch does *not* control, and how the app handles them:

- **Spending USDB.** The bridge attaches a USDB→BTC conversion to a sats send whenever the bitcoin balance falls short of `amount + fee` and USDB is held (`prepare_with_usdb_fallback` in `server.rs`), so the whole unified balance is spendable to any Bitcoin / Lightning / Spark destination whether auto-convert is on or off. A send funded that way goes through Orchestra and carries a token leg (`has_token_leg`, no idempotency key); the Amount field says so once the entered amount exceeds the bitcoin balance. If Orchestra refuses the conversion, the bridge answers with a `bad_request` naming the bitcoin balance that is still sendable and the provider's reason, rather than the SDK's raw JSON.
- **Conversions go through Orchestra (why the SDK must stay ≥ 0.30.0).** SDK releases before 0.30.0 converted through Flashnet's old AMM API (`api.flashnet.xyz`), which was shut off for everyone in December 2026. Every swap, auto-convert and USDB-funded send on 0.28.1 fails for that reason. Upstream moved conversions to Flashnet's Orchestra API (`orchestration.flashnet.xyz`) in breez/spark-sdk#1479. The SDK no longer picks among pools, so the pool-selection failures of September 2026 can't recur. What the change means for the bridge:
  - **Bitcoin → USDB is always a target, never an exact input.** The SDK sizes the sats again when it sends. Up to 0.28.1 the bridge raised the prepared amount to the estimate's output to make the send spend exactly the quoted sats. Since 0.30.0 that asks for the output as a minimum and spends *more* than quoted, so the prepare is sent as returned. A swap is prepared again right before it is sent and its target shrunk if it now costs more than the reviewed sats (`re_prepared` in `swap.rs`).
  - **A payment funded from USDB is re-sized too.** The SDK converts whatever USDB the payment costs when it is sent. Right before sending, the bridge prices the reviewed USDB again and refuses if it now buys less bitcoin than reviewed, beyond the slippage cap (`reviewed_price_holds` in `swap.rs`). If what would be left is under the provider's minimum, the SDK converts that remainder as well.
  - **Residual risk:** in both cases the SDK prices the target once more in the moment after that, and tag 0.32.0 has no limit on what it then spends beyond the wallet's balance. Upstream `bc599918` binds the send to the prepared input; it is on `main` but in no tag yet. Take it with the next tag.
  - **A slow conversion is not a failure.** After 60 seconds the SDK answers `Conversion pending` and settles or refunds it in the background. Auto-convert doesn't count that toward the breaker; the Swap screen shows the swap as not confirmed, and Activity shows it as converting until it is delivered or refunded. A payment that needed the conversion was not made, and trying again could convert twice. So while a conversion out of USDB is open, the bridge refuses every other send funded from USDB, whichever screen it comes from (`usdb_send_refusal` in `server.rs`), and the screens say to check Activity instead of offering a retry (`CONVERSION_STILL_SETTLING`). Payments the bitcoin balance covers still go out. After a slow swap out of USDB, auto-convert holds receives until it is switched off and on.
  - **A refund can look like a payment.** Orchestra refunds bitcoin with a plain transfer that the SDK tags only later. So auto-convert holds new receives while any conversion is open (at most 24 hours, as long as the SDK follows one), then reads each again and drops those that were a conversion's (`checked_receives` in `auto_convert.rs`, which also lists the two narrow cases it can miss). Settings doesn't show this wait.
  - **Amounts.** USDB is delivered in whole cents, and the fee has a floor of about one cent, so small conversions cost proportionally more.
- **Where the decision lives.** The bridge's state file sits with the SDK's local store, not with the seed, so a Cube recovered on another machine starts with auto-convert off while possibly holding USDB. The app records the user's decision in `CubeSettings::spark_stable_balance` and reconciles it against the bridge after the session's first `Synced`; with no recorded decision and USDB held, a banner points the user at the switch. The decision is also mirrored to the Cube's Connect record (`sparkStableBalance` on `POST/PUT /connect/cubes`, echoed on every `CubeResponse`; same tri-state, absent-means-unchanged contract as `hasVault`): every local write is pushed, the registration request carries it, and a device with no decision adopts the server's when its registration answers — so a recovered Cube on a signed-in device picks the setting back up without the prompt.
- **Repeated failures (the breaker).** A conversion can fail before anything is sent (the provider is unreachable, or the price moved) or after, in which case Orchestra refunds it. The bridge counts failures with no success in between (`FailureTracker`), and after `STABLE_BALANCE_PAUSE_THRESHOLD` (3) turns auto-convert off, marks the breaker `Paused` with the last reason, and emits `AutoConvertStateChanged` plus the legacy `StableBalancePaused`. Settings shows the pause and its reason; the gui records the decision as "off" so the next launch doesn't re-arm it. The SDK's own `StableBalanceConversionFailed` event (0.28.0) only concerns SDK Stable Balance, which the bridge never configures, so it is only logged.

## Troubleshooting

- **"Spark bridge unavailable" in every Spark panel** — the bridge subprocess either failed to spawn (binary not found at `COINCUBE_SPARK_BRIDGE_PATH` or next to `coincube`) or crashed during handshake. Check stderr from `coincube-spark-bridge` for the root cause. In a checkout, the usual cause is having run bare `cargo build` instead of `make build`; in an installed build, it means the artifact shipped without the bridge — check the app directory for it (see [Packaging](#packaging)).
- **A console window opens with the Cube on Windows** — the bridge was spawned without `CREATE_NO_WINDOW`. A current build sets that flag in `SparkClient` (`coincube-gui/src/app/breez_spark/client.rs`). Closing the console kills the bridge, and the Spark panels then show unavailable. Hiding the window by detaching the process would also leave the mnemonic-holding child running after the GUI exits.
- **Auto-convert switched itself off** — the breaker tripped after three failed conversions in a row (see above). **Spark → Settings** shows the last reason. Turn it back on once conversions work again. If the reason names `api.flashnet.xyz` or an HTTP 403, the app predates SDK 0.30.0 and needs an update.
- **"Not claimed yet" under Pending deposits** — since SDK 0.28.0 a claim can be *deferred*: an early claim would cost more than the fee ceiling (`NetworkRecommended` + 5 sat/vB), no early claim is offered at the deposit's depth yet, or the claim provider declined. Nothing failed: `claim_deposit` answers Ok with `ClaimDepositOk::deferred` naming the reason, the card shows it as a note rather than an error, and the SDK claims the deposit on its own (early as confirmations accrue, or at maturity). Home's auto-claim treats a deferral like a failure in its log and leaves its indicator pending.
- **A SideShift receive stays on "Arriving in Spark" after the settle tx is claimed** — the page finishes when a completed deposit payment's `tx_id` matches SideShift's settle hash, or when that hash is still in the unclaimed list. Matching on amount, or treating "the unclaimed list is empty" as claimed, leaves the flow waiting. A restored shift that cannot see the hash yet stays unconfirmed and looks again; it does not register the arrival with Home. See [Receive from another network](#receive-from-another-network-sideshift).
- **"sats … waiting to be recovered on-chain" under Spark → Settings → Connections** — the SDK (0.28.0+) reports funds that left the Spark balance and wait for an on-chain `recover_funds` (`GetInfoOk::recoverable_funds_sats`; the bridge also logs a warning on the SDK's `RecoverableFunds` event). COINCUBE Desktop has no recovery flow yet, so it only shows the figure.
- **"insufficient funds" on a send well under the shown balance** — the balance on the Send and Home cards is bitcoin *plus* USDB valued at the BTC/USD price. The `connected — identity …, balance N sats` line at bridge startup is bitcoin only. The bridge should cover the gap from USDB automatically; if it didn't, check whether `get_info` reports the USDB token balance.
- **Incoming Lightning Address payments don't arrive** — the bridge is down for this cube (check the bridge-status card in **Spark → Settings**), the API hasn't been updated to send the `description` field over SSE yet, or the payer is sending a NIP-57 zap (description exceeds 639 bytes, which Spark can't commit to).
- **Lost Spark balance after restarting the cube** — `storage_dir` may have moved between restarts. The SDK stores its local database there; pointing at a different directory on the next launch looks like an empty wallet until the SDK re-syncs. Ensure the `datadir` passed to `load_spark_client` is stable per cube.

## Testing

- **Mainnet-only**: per user direction, Spark development and testing happen on mainnet with small amounts. There is no regtest harness for Spark.
- **Unit tests**: the bridge is its own workspace, so a bare `cargo test` at the root does not reach it. Run `make test`, or `cargo test --manifest-path coincube-spark-bridge/Cargo.toml`. CI does this in the `bridge_tests` job.
- **Smoke test**: `coincube-spark-bridge --smoke-test` (Phase 2 test harness) connects to Spark mainnet, runs `init` + `get_info` + `list_payments`, and prints the balance/pubkey. It reads `BREEZ_API_KEY`, `COINCUBE_SPARK_MNEMONIC` and `COINCUBE_SPARK_STORAGE_DIR` from the environment — the one place the bridge reads the API key from the environment rather than the `Init` message — and it transacts against mainnet, so it is a local tool, not a CI check.
- **Liveness check**: `echo '{"type":"request","id":1,"method":"shutdown"}' | coincube-spark-bridge` prints a `shutdown` response and exits 0. No key, no mnemonic, no network — this is what the release workflows run against the packaged binary.
- **End-to-end journey**: create a cube → load Spark → receive sats via `@coincube.io` (should land on Spark) → send a BOLT11 payment → turn auto-convert on and off → verify everything in Transactions.

## References

- Breez Spark SDK rustdoc: <https://breez.github.io/spark-sdk/breez_sdk_spark/>
- Stable Balance guide: <https://sdk-doc-spark.breez.technology/guide/stable_balance.html>
- External signer guide (deferred follow-up): <https://sdk-doc-spark.breez.technology/guide/external_signer.html>
- Integration plan: `/.claude/plans/crystalline-booping-wadler.md`
- Wallet abstraction engineering note: [WALLETS.md](./WALLETS.md)
