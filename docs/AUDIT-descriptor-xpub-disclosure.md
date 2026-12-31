# Audit: Desktop descriptor and xpub disclosure (Option B rollout)

Status: **draft audit for owner and independent review.** Task:
[CDSK-79](https://linear.app/tirith-technology/issue/CDSK-79). This document
supports the Option B rollout gates in
[SPEC-pq-envelope-v2 §9](SPEC-pq-envelope-v2.md#9-verification-ownership-and-rollout-gates).
It does not approve any cryptography or enable production writes, and it changes
no code. Owner review, specialist sign-off and independent cryptographic approval
are **open** unless a row below links evidence.

Each statement is marked:

- **Verified**: read in code at the baseline below, with a file/test reference.
  This is static reading. A test named here was not run for this audit unless a
  row says so.
- **Open**: not established. It needs a run, a production fact, or owner evidence.

Examples use synthetic placeholders such as `tpub…SYNTHETIC` and
`wsh(…SYNTHETIC…)`. No production key, descriptor or user data was read.

## 0. Baseline

| Repository | Ref | Commit |
|---|---|---|
| `coincubetech/coincube-desktop` | `feature/quantum-hardening` | `dea95d9b1569b1cd7aa0a04b78316f545e86015f` |
| `coincubetech/coincube-api` | `main` | `16b2e485fe53b4257aba4fb039e5c7fcd2ebcee3` (2026-12-17) |
| `coincubetech/coincube-mobile` | `main` | `f8271d59a411127a4a70e328e2492939ede9cc51` (2026-12-17) |

Desktop paths are relative to `coincube-gui/src/` unless they start with a
crate name. API and Mobile references are prefixed `api:` and `mobile:`. They
come from a read-only pass at the commits above, which this audit uses to frame
the owner evidence requests (§6, §7). They are not owner evidence.

## 1. Threat classes

| ID | Adversary | Example |
|---|---|---|
| T1 | Passive server data | DB snapshot, backup, WAL, log or audit row at Connect |
| T2 | Active or compromised Connect | Server that substitutes keys or rewrites responses |
| T3 | Peer device | A cosigner's or heir's phone receiving Vault data it needs |
| T4 | Local endpoint | Files, clipboard, logs and backups on the user's computer |
| T5 | Future quantum adversary | Harvest-now-decrypt-later of stored secp256k1 ECIES ciphertext, and recovery of private keys from disclosed public keys |
| T6 | Third-party chain provider | mempool.space and blockstream.info as Esplora fallbacks |

Why an xpub matters: an account xpub derives every receive and change public key
for that key, past and future. A Vault descriptor holds every member's xpub, so
it reveals the whole Vault's addresses, balances, policy and timelocks. Under T5
it reveals every unspent public key, and it reveals the recipient public key of
any ECIES envelope sealed to an xpub-derived key (§4.3).

## 2. Findings summary

Severity is the auditor's proposal for owner triage, under the stated threat
class. No finding has been fixed or accepted.

| # | Sev | Class | Finding | Where |
|---|---|---|---|---|
| D1 | **High** | T2 | Owner-phone recovery seals the descriptor and, for the Full-Cube tier, the **master seed** to a recipient xpub and tier that the server supplies. Nothing anchors that xpub locally: a legacy plaintext column is accepted, and the server holds the Cube encryption pubkey, so it can mint a valid xpub envelope for any xpub. | §3.4 |
| D2 | **High** | T2 | Heir recovery and owner-phone restore relay the Desktop's transport pubkey to the phone through Connect, unpinned. The phone wraps the escrow key `K` to whatever curve point arrives (`mobile: inheritance_recovery_service.dart:163-175`). A server that swaps the key gets `K` and opens the stored descriptor and seed envelopes it already holds. | §3.3, §3.4 |
| D3 | Medium | T2 | Every xpub-blinding, sealed key-role, and signing-rail recipient key is relayed by Connect and not pinned: the Cube encryption pubkey (seen by Mobile), phone transport keys (seen by Desktop) and the Desktop transport key (seen by Mobile). An active server can read xpubs, sealed spending roles, the full descriptor, PSBTs and signed PSBTs. This is documented as accepted in `key_role.rs`. Option B §3 is the intended remedy. | §3.1, §3.2 |
| D4 | Medium | T1/T2 | On mainnet, Connect is the primary Esplora backend and receives every scripthash lookup with the user's JWT. Connect can therefore link the Vault's address set to the account at sync time, whatever xpub blinding does at rest. Not a public-key disclosure (scripthashes hash the script). | §3.7 |
| D5 | Medium | T1 | Server-side residue: plaintext `keys.x_pub` is still served while `XPUB_ENVELOPE_ONLY` is false (the default; production value unknown). `blind_xpubs` skips soft-deleted rows. A plaintext personal key can be attached to a Cube. Legacy plaintext signing sessions keep KEK-decryptable PSBTs. Backups and WAL keep the pre-blinding plaintext. | §6 |
| D6 | Medium | T5 | All stored secp256k1 ECIES ciphertext (xpub envelopes, escrow and owner-self descriptor and seed envelopes, signing-rail envelopes if retained) is harvest-now-decrypt-later exposed. Escrow recipient keys are a public child of a keyholder xpub, and that xpub is disclosed to cosigners, the Recovery Kit and legacy server rows. | §4.3 |
| D7 | Low | T1 | The Recovery Kit password floor is a zxcvbn *estimate* (score ≥ 3, ≥ 10^8 estimated guesses) plus 12 characters. It is not a measured entropy guarantee. `user_inputs` is always empty, so the email and Cube name are not penalised. The server cannot verify that an uploaded "encrypted" descriptor is ciphertext. | §3.5 |
| D8 | Low | T1/T4 | Metadata stays in plaintext by design: master fingerprints, derivation paths, `descriptor_id` (4 bytes of SHA-256 of the descriptor) and the Vault fingerprint. These let Connect link sessions and confirm a guessed descriptor. | §3.2 |
| D9 | Low | T4 | Local plaintext by design: `daemon.toml` `main_descriptor`, `coincubed` SQLite (`wallets` descriptors and `spend_transactions.psbt`), imported-wallet descriptors in settings, plaintext descriptor export, copy to clipboard (no clear), PSBT files with BIP32 derivations, app backup with the descriptor and PSBTs, and the LAN pairing store with phone xpubs. | §3.6, §3.8 |
| I1 | Info | n/a | Dead code: `get_recovery_descriptor` / `fetch_recovery_descriptor` (plaintext descriptor release under a server KEK) have no Desktop caller. The API dropped the escrow columns (`api:` migration 018). | §3.3 |

Strongest positive results (verified): Desktop never sends a plaintext descriptor
or a plaintext PSBT to Connect. The signing rail fails closed in both directions
with no plaintext fallback. Heir escrow restricts keyholder xpubs to members of
the local Vault descriptor (blocking external xpubs, though not keyholder-row
swaps within the descriptor; §3.3). Normal-path Desktop logging does not print
descriptors, xpubs, or PSBTs; two conditional Taproot PSBT error-log paths in
`coincube-core` and two error `Display` impls in `coincubed` can format
descriptors on failure (§3.8).

## 3. Data-flow map

### 3.1 Connect blinding (xpub envelopes)

**Flow.** Desktop derives the Cube encryption key at `m/7000'/coin'/0'` from the
master seed and registers only the 33-byte public half
(`services/connect/crypto/cube_enc_key.rs:1-60`, `services/coincube/client.rs:817`
`put_cube_encryption_pubkey`). Mobile seals each Cube-attached key's xpub to that
pubkey (`mobile:` `connect_envelope.dart:103-119`). Connect stores
`key_xpub_envelopes`. Desktop opens them in memory through the single resolver,
`resolve_key_xpub` (`services/connect/crypto/key_resolve.rs:280-305`).

**Desktop disclosure.** Desktop never posts an xpub to Connect. The client has no
key-create endpoint (endpoint list in `services/coincube/client.rs`). It reads
`GET /cubes/{id}/keys` and vault member summaries, and those carry `xpub` (legacy
plaintext) and/or `xpubEnvelope` (`services/coincube/mod.rs:1878-1897`,
`:2660-2677`).

**Verified.**

- AAD = label ‖ `0x03` ‖ `cube_id` ‖ `key_id`. Retargeting to another Cube
  fails authentication for both envelope bindings. A row-bound envelope also
  fails authentication on a different key row. Enrolment envelopes bind
  `key_id = 0`, however, so the resolver can open one on another row in the
  same Cube if the xpub passes that row's post-open validation (§3.1 Limits).
  `cube_enc_key.rs` tests cover Cube and key ID binding
  (`retargeting_the_cube_id_breaks_the_tag`, `retargeting_the_key_id_breaks_the_tag`),
  domain separation (`an_xpub_envelope_cannot_be_opened_as_a_descriptor_or_seed`)
  and the `kat_*` pins shared with `api:crypto/ecies_test.go`
  `TestSealMatchesSpecKAT`. `key_resolve.rs` tests cover the enrolment fallback
  (`a_fresh_enrol_envelope_opens_on_a_real_row`,
  `a_fresh_enrol_envelope_is_still_bound_to_its_cube`).
- After opening, the xpub's network and its depth against the declared path are
  checked (`key_resolve.rs` tests `wrong_network_is_rejected`,
  `depth_must_match_the_declared_derivation_path`).
- The private scalar is zeroized and is not printed by `Debug`
  (`debug_never_prints_the_secret`).

**Limits.**

- `resolve_key_xpub` still **accepts a legacy plaintext column** when no envelope
  is present (`key_resolve.rs:294-298`, test `accepts_a_legacy_plaintext_row`).
  A server that strips the envelope can therefore serve any xpub.
- Envelopes sealed at enrolment use `key_id = 0` (`ENROL_TIME_KEY_ID`), so they
  are bound only to the Cube until they are re-sealed (`key_resolve.rs:307-345`).
- The Cube pubkey is served by Connect and Mobile trusts it on first use
  (`mobile:` `cube_encryption_key_store.dart:39-48`), which is D3.
- Blinding hides xpubs from T1 only. A T2 server can substitute the pubkey and
  re-seal, invisibly to both apps.

**Open.** Whether the dual-write window is closed in production (`XPUB_ENVELOPE_ONLY`, §6).

### 3.2 Signing transport

**Connect rail (gRPC).**

- Desktop prunes the PSBT's BIP32 derivations to the active spending path. It then
  seals the PSBT **and the full descriptor** to each target phone's transport key,
  with AAD = `"coincube-connect-transport-v1\0"` ‖ `request_id`
  (`app/state/vault/keychain_sign.rs:1129-1253`, `:2507-2524`;
  `services/connect/crypto/transport.rs:1-60`).
- Wire fields (`grpc/connect.proto:127-211`): `SigningSession` declares
  `payload_scheme` (`17`), per-target `psbt_envelopes` (`18`),
  `descriptor_envelopes` (`20`), `creator_transport_pubkey` (`19`),
  `descriptor_id` (`5`), and legacy `psbt` (`6`, empty on `ECIES_V1`);
  `SubmittedSignature` declares `signature_envelope` (`5`) and legacy
  `signed_psbt` (`2`, empty on `ECIES_V1`).
- In the clear it sends only `descriptor_id`, `vault_id`, `key_fingerprint` and
  `key_id` (plus `creator_transport_pubkey`).

**Verified fail-closed.**

- Desktop refuses to start a session when either side lacks a transport key
  (`keychain_sign.rs:1089-1114`).
- Desktop always sends `PAYLOAD_SCHEME_ECIES_V1` with an empty `psbt`
  (`keychain_sign.rs:1219-1226`).
- Desktop rejects a signature with no envelope (`keychain_sign.rs:1668-1686`).
- Mobile refuses any other scheme and any non-empty plaintext `psbt`
  (`mobile:` `signing_payload_validation.dart:28-56`).
- The API rejects non-ECIES creates and plaintext submits (`api:`
  `session_server.go:128-132`, `:470-502`).
- Transport tests: `an_envelope_cannot_be_replayed_into_another_session`,
  `a_rail_payload_cannot_be_opened_under_another_domain_label`, and
  `the_sidecar_is_owner_only` (`services/connect/crypto/transport.rs`), plus
  `the_signature_envelope_round_trips_through_the_desktop_transport_key`
  (`app/state/vault/keychain_sign.rs:3618`).

**Disclosure boundaries.**

- Each target phone (T3) receives the full descriptor, with every member's xpub,
  for every session. Mobile keeps it in memory only (`mobile:`
  `signing_bloc.dart:940`).
- Transport keys are relayed and not pinned (D3). The Desktop transport key is a
  device secret persisted at mode 0600 beside `connect.json`, not derived from
  the seed (`transport.rs:295-329`, mode `0o600` at `:320`).
- `descriptor_id` is 32 bits, so Connect can link sessions and test a guessed
  descriptor (D8).

**Sealed key roles (Connect REST).** Desktop also seals each Vault member's
spending role (`primary`, `recovery`, or `safety net`, fixed 16-byte plaintext)
to that phone's relayed transport pubkey under domain label
`"coincube-connect-key-role-v1\0"` and uploads the 77-byte blobs via
`put_vault_sealed_roles` (`services/connect/crypto/key_role.rs:1-60`,
`services/coincube/vault_reconcile.rs:377-425`, `services/coincube/client.rs:1408`).
No descriptor or xpub leaves Desktop here, but the recipient transport key is
relayed unpinned through Connect (D3), so an active server can read the role.

**LAN rail.** It uses the same envelopes inside TLS with a pinned certificate.
The phone's transport key and the descriptor SHA-256 are bound at QR pairing
(`phone_signer/mod.rs:330-370`, `phone_signer/pairing_store.rs:162-170`;
`mobile:` `lan_signer_binding.dart:240-266`). There is no Connect in the path.
Verified by reading. Pairing-ceremony review is out of scope.

**Open.**

- No test pins the descriptor-envelope count per target on Desktop. The API and
  Mobile enforce one per target.
- A runtime capture of a real session, to confirm no plaintext descriptor bytes
  are sent.

### 3.3 Inheritance escrow

**Flow.**

- The owner's Desktop seals the descriptor (always) and the seed (Full-Cube tier)
  to each keyholder's public child `…/7000` of the keyholder's account xpub
  (`services/inheritance/ecies.rs:316-334`, `services/inheritance/owner.rs:150-200`).
- It uploads ciphertext to `PUT …/vault/escrow`.
- Monitoring is switched on with `descriptor: None`
  (`owner.rs:175-183`, `:212-219`; test `set_request_omits_descriptor_for_heartbeat`
  in `services/coincube/mod.rs:4727`).

**Verified.**

- **Keyholder xpubs are checked for local-descriptor membership (not per-row
  identity).** `keyholders_from_vault` checks that each resolved xpub appears in
  `trusted_descriptor_xpubs`, the set of all xpubs in the local Vault descriptor
  (`services/inheritance/escrow.rs:174-216`, test
  `keyholders_rejects_unverified_server_substituted_xpub`). That blocks a server
  from substituting an xpub outside the descriptor, **but it does not bind a
  keyholder row to that specific keyholder's own xpub**. A T2 Connect server can
  substitute another keyholder's or non-keyholder cosigner's valid descriptor
  xpub into keyholder A's row, causing A's envelope to be sealed to B's key
  (unreadable by A and disclosing A's escrow payload to another Vault member).
- The seed plaintext is dropped before the upload awaits (`owner.rs:158-161`).
- AAD binds the kind, the Cube and the keyholder key id (`ecies.rs` tests
  `tampered_*_in_aad_fails_tag`).
- No production Desktop path sends `VaultMonitoringLevel::Full` with a descriptor.
  The DTO and variant remain only for wire compatibility and tests
  (`services/coincube/mod.rs:4164-4172`).

**Release side (D2).**

1. The heir's Desktop mints a fresh transport keypair.
2. Connect relays a `DecryptRequestedEvent` carrying that pubkey to the heir's
   phone.
3. The phone derives `K` and wraps it to that pubkey
   (`services/inheritance/heir.rs:157-220`;
   `mobile:` `inheritance_recovery_service.dart:163-175`).
4. The phone checks only that the key is a curve point and that the derivation
   is local.

Connect already stores the envelopes, so a server that substitutes its own key
for step 2 receives `K` and opens the descriptor and seed. The release gates
(sweep or recovery state, duress) limit *when* this can happen, not *whether*.

**Dead code (I1).** `services/recovery/keyholder.rs` `fetch_recovery_descriptor`
has no caller (grep at baseline). The plaintext-under-KEK escrow columns were
dropped by `api:` migration 018.

### 3.4 Owner-phone ("protect with my phone") recovery

**Flow.** The phone mints an `owner-self` key and registers it as a recovery
recipient with a tier. Desktop:

1. finds the recipient row (`services/inheritance/owner_self.rs:140-143`);
2. reads `recipient.tier` to decide whether to include the seed
   (`app/state/settings/recovery_kit.rs:2084`);
3. resolves the recipient xpub through `resolve_key_xpub`;
4. seals and uploads (`owner_self.rs:164-260`).

**D1 (verified by reading).**

- No local anchor exists for the owner-self xpub. It is not a Vault signer, so
  unlike §3.3 there is no descriptor membership check.
- `resolve_key_xpub` accepts a plaintext xpub when the envelope is absent.
- The Cube encryption pubkey is public at Connect (`api:` `cube/types/types.go:130-141`),
  so Connect can also seal a valid xpub envelope for an xpub of its choosing.
- The tier that selects seed inclusion is server-reported.

A T2 server can therefore serve `tier = full_cube` with its own xpub and receive
`seal(master mnemonic + descriptor)` to a key it controls. The guard
`is_owner_self()` (`owner_self.rs:177-179`) checks the server's role label only.

Tests cover the honest cases (`blinded_recipient_resolves_through_the_cube_key_and_seals_to_the_decrypted_xpub`,
`blinded_recipient_with_wrong_cube_key_is_unreadable`). No test models a
substituted owner-self key, because no defence exists to test.

**Restore** (`services/recovery/owner_keychain.rs`) uses the same relayed-`K`
mechanism as §3.3, so D2 applies.

**Open (design decision, not a code fix proposed here).** What should anchor the
owner-self key: a fingerprint or safety-number comparison with the phone, a
signature by a pinned phone identity, or the Option B binding records in
SPEC-pq-envelope-v2 §3.

### 3.5 Recovery Kit envelope and plaintext handling

**Flow.**

- Two blobs: `SeedBlob` (mnemonic plus Cube metadata) and `DescriptorBlob`
  (descriptor, change descriptor, signer names, fingerprints and xpubs, birthday)
  (`services/recovery/plaintext.rs:1-215`).
- Each blob is serialised to JSON and encrypted with Argon2id + AES-256-GCM v2
  (`services/recovery/envelope.rs`): header `0x02 ‖ kdf ‖ m u32 ‖ t ‖ p`; AAD =
  header ‖ `cube_id`; written with `KdfParams::SEED` (m = 256 MiB, t = 3, p = 4)
  (`app/state/settings/recovery_kit.rs:2621`, `:2638`).
- The result is uploaded as `encryptedCubeSeed` / `encryptedWalletDescriptor` and/or
  written to a `.cubekit` file holding the same two parts (`services/recovery/kit_file.rs:1-60`).

**Verified.**

- Manual `Debug` impls redact the mnemonic, descriptor, xpubs and names
  (`plaintext.rs:24-40`, `:150-215`).
- Decrypt caps memory at the seed cost (`envelope.rs` `derive_key`).
- Tests: `envelope.rs` (`known_answer_pins_wire_format`, `flipped_header_byte_rejected_by_aad`,
  `wrong_password_maps_to_bad_or_corrupt`) and `kit_file.rs`
  (`nothing_a_kit_protects_is_shown_or_written_in_the_clear`,
  `a_wallet_part_from_another_cube_is_refused`).
- The server stores the strings opaquely. GET is owner-only and gated by duress
  and trusted device (`api:` `handlers/recovery_kit.go:61-123`).

**Password gate (observed).** `submit` requires all of:

- length ≥ `MIN_PASSWORD_LEN` (12);
- `zxcvbn` score ≥ 3 (`PasswordStrength::is_acceptable`, `services/recovery/password.rs:63-65`);
- matching confirmation;
- an acknowledgement checkbox (`app/view/settings/recovery_kit.rs:106-110`).

The state layer re-checks length and score (`app/state/settings/recovery_kit.rs:1580-1590`).
The Home kit step applies the same gate (`home/kit_step.rs:641`). Restore
deliberately does not apply the length floor (`installer/step/recovery_kit_restore.rs:606`).

**Entropy assumptions (D7).** The code gives no numeric entropy guarantee.

- zxcvbn score 3 means zxcvbn *estimates* at least 10^8 guesses (about 26.6
  bits). It is a pattern-model estimate. A password outside zxcvbn's dictionaries
  but guessable to a targeted attacker can score high.
- All callers pass `user_inputs = &[]` (`recovery_kit.rs:1587`, view `:106`,
  `kit_step.rs:641`, `:1205`), so the user's email and Cube name are not penalised,
  contrary to the module docs' guidance.
- The module doc says the floor is `Fair`; the code says `Strong`. The code governs.

Illustrative cost, assumptions only: an attacker evaluating `R` Argon2id
(256 MiB, t = 3, p = 4) guesses per second needs about `10^8 / R` seconds to
exhaust a password at the floor. At an assumed `R = 1,000/s` that is about 28
hours. Real `R` depends on hardware and is **open**: CDSK-78 benchmarks could
measure it.

Under T5 the envelope is symmetric (AES-256 + Argon2id), so Grover-style speedups
do not change the picture materially. The weak link is password guessability,
not Shor.

**Other limits.**

- Older v1 kits (m = 19 MiB, t = 2, p = 1) still decrypt. No Desktop path finds
  and re-seals them (grep for `ENVELOPE_VERSION` callers). Whether production
  holds v1 kits is **open** (API evidence).
- The `DescriptorBlob` strings are not `Zeroize`.
- The server stores the uploaded strings opaquely and cannot tell ciphertext
  from plaintext on upload (API validation status tracked in §6).

### 3.6 PSBT, hardware and file export

**Verified** (all user-initiated, local, T4):

- PSBT file export writes the full PSBT, binary or base64, including the BIP32
  derivations for the policy's keys (`services/psbt_file.rs`). The phone rail
  prunes derivations, but the file path does not.
- The plaintext descriptor export requires a review step
  (`app/state/vault/settings/mod.rs:243-257`).
- The "encrypted descriptor" export is the inherited Liana encrypted backup,
  decryptable by any holder of one of the descriptor's public keys. The code
  checks that the unspendable key and the BIP341 NUMS key cannot open it
  (`export.rs:658-700`).
- The app backup export includes the descriptor, labels, transactions and PSBTs
  (`backup.rs:392-418`).
- Settings › Vault descriptor can copy and save the descriptor. The clipboard is
  not cleared (`app/state/settings/vault_descriptor.rs`).
- Hardware wallets receive the descriptor or policy at registration and at
  signing, as inherited from Liana. Expected; no change.

**Open.** Whether exports should warn that a file containing PSBTs or the
descriptor hands an xpub-equivalent to whoever reads it. That is a UX decision.

### 3.7 Chain sync

**Verified.**

- For a Connect-backed install, `connect_esplora_config` makes
  `…/api/v1/esplora/bitcoin/mainnet` the **primary** backend on mainnet, with
  the JWT attached. mempool.space and blockstream.info are unauthenticated
  fallbacks (`installer/mod.rs:296-420`).
- Testnets use the public providers first and Connect last.
- The daemon syncs and scans derived scripts through `bdk_esplora::EsploraExt`
  (`coincubed/src/bitcoin/esplora/client.rs:857`, `:910`), issuing
  `/scripthash/{sha256(script)}/txs` lookups (exercised in unit tests at
  `coincubed/src/bitcoin/esplora/client.rs:2223`, `:2339`).

Connect and fallback providers therefore see the Vault's script set, linked to
the account (Connect) or to the IP (all providers). This is D4. It is unaffected
by xpub blinding or Option B.

**Open.** Retention and logging of proxied paths at Connect (§6).

### 3.8 Logging, telemetry and local at-rest

**Verified.**

- No crash reporter or analytics dependency was found in `coincube-gui` or
  `coincubed`.
- **Conditional Taproot error-log disclosure:** both Taproot PSBT update paths
  in `coincube-core/src/descriptors/mod.rs:813` (`update_psbt_in`) and `:830`
  (`update_change_psbt_out`) call
  `log::error!("BUG! Please report this! Error when adding key origins for desc: {}. Descriptor: {}.", e, desc);`
  when `update_with_descriptor_unchecked` fails, formatting the full derived
  Taproot descriptor (public keys and origins) into error logs.
- **Descriptor formatting in daemon error strings:**
  `coincubed/src/database/sqlite/mod.rs:119`
  (`SqliteDbError::DescriptorMismatch(desc)`) and `coincubed/src/config.rs:545`
  (`ConfigError::UnexpectedDescriptor(desc)`) embed descriptors in their
  `Display` output; any caller logging those errors emits descriptor text.
- Outside those conditional error paths, a case-insensitive grep of
  `tracing`/`log` macros in `coincube-gui`, `coincubed`, and `coincube-core`
  found no call that formats a descriptor, an xpub, or PSBT bytes.
- The daemon RPC trace logs the method and id only (`coincubed/src/jsonrpc/server/unix.rs:131`).
- Signing-rail error paths log error values rather than sealed payloads (e.g.
  `keychain_sign.rs:1179-1184`).
- The Local MCP pairing store keeps a SHA-256 of the descriptor, not the
  descriptor (`app/local_mcp/pairings.rs:482-486`).

Local files (T4, by design):

- `daemon.toml` holds `main_descriptor` in plaintext (`coincubed/src/config.rs:395`).
- `coincubed` SQLite database (`coincubed/src/database/sqlite/schema.rs:48-60`,
  `:155-160`): `wallets` stores plaintext `main_descriptor`,
  `imported_receive_descriptor`, and `imported_change_descriptor`;
  `spend_transactions` stores full binary `psbt` blobs.
- Imported-wallet settings (`app/settings/bitcoin_import.rs:33-35`,
  `app/settings/mod.rs:879-882`) persist `ImportedWalletAttachment.descriptor`
  in plaintext inside the settings file (mode 0600).
- Settings files are written at mode 0600 (`app/settings/mod.rs:104`, `:404`).
- `paired-phones.json` holds phone xpubs (`phone_signer/pairing_store.rs:578`).
- The transport key sidecar is mode 0600 (`transport.rs:320`).

**Open.**

- A static grep cannot rule out `{:?}` of a struct that embeds a descriptor.
  Capture a debug-level log of one synthetic Vault create → sign → escrow →
  Recovery Kit run and grep for the synthetic xpub prefix.
- Error bodies from Connect (`NotSuccessResponseInfo.text`) are logged by
  callers. Confirm the API never echoes key material in an error. `api:` says it
  does not.

## 4. Option B relevance

### 4.1 Which disclosures Option B changes

Option B (SPEC-pq-envelope-v2) changes the *cipher* of durable custody
envelopes, the signing rail and key binding. Mapping:

| Finding | Option B effect |
|---|---|
| D1, D2, D3 | `SPEC-pq-envelope-v2.md` already defines explicit roles for all four keys in §2.2 (L116–130), §3.1 (L173–178), and §6.2 (L461–473): `01` owner-self custody, `02` heir custody, `03` Cube xpub recipient, and `04` device signing rail / hybrid return-device binding. D1–D3 are addressed only once the out-of-band enrollment/pinning ceremonies (§3.1, §10) and implementations enforce pinned bindings for every role and bind heir keyholder rows to specific keyholder identities. |
| D4, D8, D9 | Unaffected. Traffic and local disclosures. |
| D5 | Unaffected. Server residue must be purged regardless, and re-seal cannot protect data already harvested (SPEC §8). |
| D6 | Addressed going forward for re-sealed artifacts. **Not** for ciphertext already harvested. |
| D7 | Unaffected. Symmetric, password-bound. |

### 4.2 Disclosure inventory for SPEC §8 step 1

| Artifact | Contains | Holder | Cipher today |
|---|---|---|---|
| `key_xpub_envelopes` | one xpub | Connect | ECIES secp256k1 to the Cube key |
| `keys.x_pub` (legacy) | one xpub | Connect, plus backups | none |
| Escrow / owner-self envelopes | descriptor, ± seed | Connect | ECIES to keyholder `…/7000` |
| Signing-rail envelopes | PSBT, descriptor | Connect (KEK-wrapped at rest) | ECIES to device transport key |
| Sealed key-role blobs (`key_role.rs`) | Vault spending role (16 B) | Connect | ECIES to phone transport key |
| Legacy plaintext sessions | PSBT, TxSummary | Connect | server KEK |
| Recovery Kit | descriptor, seed | Connect, user file | Argon2id + AES-GCM |
| `daemon.toml`, SQLite DB, imported settings, backups, exports | descriptor, PSBTs | user computer | none |
| Cosigner phones (per session, memory) | descriptor | peers | n/a |

### 4.3 The escrow quantum chain (D6)

1. An escrow recipient key is `xpub/7000`, a public child of the keyholder's account xpub.
2. That xpub is in the descriptor, and the descriptor goes to every cosigner phone per session (§3.2) and into the Recovery Kit.
3. That xpub was also in `keys.x_pub` before blinding, and still is in backups (D5).
4. A T5 adversary holding the stored escrow ciphertext and that xpub recovers the
   `…/7000` scalar, then `K`, then the seed.

Re-sealing under Option B must cover every escrow and owner-self copy, and
retention must assume that v1 copies harvested before re-seal stay exposed.

## 5. Recommendations (for owner decision; no code changed)

1. **D1**: Before production writes and independent of Option B, anchor the
   owner-self recipient. At minimum:
   - refuse a plaintext xpub for the owner-self row;
   - stop deriving seed inclusion from the server's tier alone;
   - require an out-of-band fingerprint comparison or pinned phone identity.
2. **D2**: Bind the heir/owner-restore wrap key to something the phone can verify
   (Option B binding, or a Desktop identity pinned at pairing).
3. **D3 & heir-row binding**: Ensure the `SPEC-pq-envelope-v2` §3.1/§10
   enrollment and pinning ceremonies (and Desktop/API/Mobile implementations)
   enforce pinned bindings across all four already-defined roles (`01`
   owner-self, `02` heir, `03` Cube xpub recipient, `04` signing rail and hybrid
   return key) and bind each heir-escrow keyholder row to its specific keyholder
   identity rather than any xpub in the Vault descriptor.
4. **D5**: Treat `XPUB_ENVELOPE_ONLY=true`, an `Unscoped` re-run of `blind_xpubs`,
   the attach-path check, a legacy-session purge and backup rotation as
   prerequisites for claiming xpubs are blinded at Connect.
5. **D4**: Record whether Connect-primary Esplora is the intended mainnet privacy
   posture, and what Connect logs or retains for proxied paths.
6. **D7**: Pass the user's email and Cube name to zxcvbn. Re-seal v1 kits on next
   unlock. Fix the module doc.
7. **Logging hygiene & dead code**: Remove raw descriptor formatting from the
   two Taproot `log::error!` calls in `coincube-core/src/descriptors/mod.rs:813`,
   `:830` and redact/fingerprint descriptors in `SqliteDbError::DescriptorMismatch`
   and `ConfigError::UnexpectedDescriptor`. Retire the dead
   `get_recovery_descriptor` client (I1) once the API endpoint is gone.

## 6. Connect API evidence ([CAPI-6](https://linear.app/tirith-technology/issue/CAPI-6))

The API owner should supply this evidence in CAPI-6. The "Auditor reading" column
is the read-only pass at `16b2e485`. It is not owner evidence.

| # | Evidence requested | Auditor reading (unconfirmed) | Status |
|---|---|---|---|
| A1 | `crypto/ecies.go`: confirm seal-only with no server private key, the KAT parity with Desktop and Mobile, and that the only production caller is `blind_xpubs` | Seal-only; KATs `TestSealMatchesSpecKAT`, `TestECIESAADMatchesSpec`; one caller `cmd/internal/blindxpubs/blindxpubs.go:158` | **Open** |
| A2 | `cmd/blind_xpubs`: production run log or coverage, the soft-deleted rows, personal keys, and whether `-drop-column` has run | `db.Model(&models.Key{})` without `Unscoped` (observed in read-only pass at `16b2e485`: `blindxpubs.go:91`, `:98`, `:178`, `:194`, `:259`, `:300`; owner confirmation open), so soft-deleted rows are skipped and "CLEAN" can mislead. Personal keys are skipped | **Open** |
| A3 | `models.Key.XPub` storage: the production value of `XPUB_ENVELOPE_ONLY`, the attach path (`attach.go`) check, column-drop plan, backup/WAL retention and rotation | Defaults to false (observed in read-only pass at `16b2e485`: `config/config.go:418`, `xpubenvelope/envelope.go:130-135`; owner confirmation open); attach path has no xpub check | **Open** |
| A4 | Logs and audit: confirm no xpub, descriptor, PSBT or envelope bytes in app logs, audit rows, Esplora proxy access logs or error bodies; state retention | No body-dump middleware; fingerprints logged on claim; audit redacts derivation | **Open** (Esplora proxy logs not covered) |
| A5 | Legacy PLAINTEXT signing sessions: count, retention and a purge plan | No purge code found; `sessionToProto` still decrypts and serves | **Open** |
| A6 | Pinning: whether any API path signs or attests the Cube encryption pubkey, transport pubkeys or the heir decrypt-request key | None found | **Open** |
| A7 | Recovery Kit: count of v1 (19 MiB) kits still stored | Not examined | **Open** |

## 7. COINCUBE Mobile evidence ([CMOB-4](https://linear.app/tirith-technology/issue/CMOB-4))

| # | Evidence requested | Auditor reading (unconfirmed) | Status |
|---|---|---|---|
| M1 | `ecies_v1.dart`: KAT parity with Desktop/API, raw-point (not hashed) ECDH, zeroization | Matches the SPEC-ecies-v1 construction; KATs in `test/services/crypto/connect_envelope_test.dart` | **Open** |
| M2 | `connect_envelope.dart`: refusal of PLAINTEXT and UNSPECIFIED; pinning or verification of the Cube encryption pubkey and `creator_transport_pubkey` | Refuses non-ECIES (`signing_payload_validation.dart:28-56`). Cube pubkey trusted on first use and replaceable (`cube_encryption_key_store.dart:39-48`); `creator_transport_pubkey` unpinned and not in AAD | **Open** |
| M3 | `inheritance_ecies.dart`: authentication of `desktop_transport_pubkey` before wrapping `K` | Only a curve-point check (`inheritance_recovery_service.dart:163-175`). Corresponds to D2 | **Open** |
| M4 | Plaintext personal-key enrolment and attach-then-reseal behaviour | Personal keys send a plaintext xpub (`add_signer_key_bloc.dart:944-955`) | **Open** |
| M5 | Logs and clipboard: release stripping, `SignerKeyDerivation.toString()` hazard, xpub clipboard without expiry | `appLog` is a no-op in release; no third-party telemetry | **Open** |

## 8. Review status and sign-off

| Gate | Status |
|---|---|
| Independent exact-head review of this document | **Open** |
| API owner evidence (§6) | **Open**: requested in CAPI-6 |
| Mobile owner evidence (§7) | **Open**: requested in CMOB-4 |
| Specialist and cryptographic sign-off before production writes | **Open** |
| Disposition of D1 to D9 | **Open** |

## 9. Startup receipt

- Agent: Claude Code (Opus 5.5). Role: auditor, in Robert's session, outside
  Arandur as the issue directs. Date: 2026-12-18.
- Agent Ops `main` at **`4010ff4e6a75ff6861ea4b2f8d82ce5f3a24bd6d`**, fetched
  from GitHub this session. Read `AGENTS.md`, `README.md`, `contracts/task.md`,
  `docs/task-routing.md`, `workflows/delivery.md`, `workflows/batched-ci.md` and
  the opening of `workflows/pr-review-repair.md`.
- `companies/coincube.json` was read as part of the batch above.
- company-brain `main` at `a31723814489d1dcb3a3b690742449af3142a3e2`: `AGENTS.md`,
  `MEMORY.md` and `projects/coincube-desktop/PROJECT.md`.
- The `coincubetech/AGENTS.md` workspace file was not available in this session.
- Base: `feature/quantum-hardening` at `dea95d9b1569b1cd7aa0a04b78316f545e86015f`.
  Primary is `master` at `1c9188cfed9ea847d69b1276122452171c85f35c`.
- Integration owner: Arandur (mac-studio), per the CDSK-79 record.
- Branch: `claude/loving-euler-otqctp`.

Review-repair pass (2026-12-18):
- Agent: Antigravity (Gemini 4 Neon). Role: review repair implementer (PR #438).
- Loaded workspace `AGENTS.md`, `company-brain/{MEMORY,USER,AGENTS,PROJECTS}.md`,
  `company-brain/projects/coincube-desktop/PROJECT.md`, and `coincube-desktop`
  `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md`.
- Verified Agent Ops `main` at **`4010ff4e6a75ff6861ea4b2f8d82ce5f3a24bd6d`**
  (fetched from `tirith-tech/agent-ops`). Read `AGENTS.md`, `README.md`,
  `companies/coincube.json`, `contracts/task.md`, `docs/task-routing.md`,
  `workflows/delivery.md`, `workflows/pr-review-repair.md`, and
  `workflows/batched-ci.md`.
- Target PR: `#438` (`claude/loving-euler-otqctp` -> `feature/quantum-hardening`,
  base `dea95d9b1569b1cd7aa0a04b78316f545e86015f`; integration owner Arandur).
