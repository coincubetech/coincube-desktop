# CDSK-6 validation and handoff

Issue: https://linear.app/tirith-technology/issue/CDSK-6/let-a-signed-out-user-restore-a-native-vault-from-its-local-backup

## Scope and startup receipt

- Assigned branch: `agent/cdsk-6-let-a-signed-out-user-restore-a-native-v-a2`.
- Assigned PR target: `feature/recovery-kits-desktop`; no retargeting, pushing,
  PR creation, or remote/configuration changes performed.
- Starting head: `0a5789f056730724736e42dc835adee29a57a7fd`.
- Local `master`: `1ba448a0621e1c7e1ab8ad2e92ac942f086cfb12`. The current remote
  primary and integration ownership could not be verified in this offline run.
- Read workspace instructions at the supplied snapshot
  `00de9913077fbeea043449e18fac18424fb221bf`, repository instructions, and
  COINCUBE brain `MEMORY.md`, `USER.md`, `AGENTS.md`, `PROJECTS.md`, and
  `projects/coincube-desktop/PROJECT.md` at supplied snapshot
  `87e7e10ff604d62539b2c46c220597bbd69a1298`.
- The required `tirith-tech/agent-ops` checkout was unavailable. Its current
  reviewed policy SHA and committed policies could not be loaded or recorded
  in the external issue. This was reported before implementation. No policy
  load or independent final-head acceptance is claimed.
- Applied Rust, test-driven-development, systematic-debugging, and
  verification-before-completion skills. No company-brain changes are needed.

## Design decisions

The backup entry is available on every Bitcoin network and closed on BTCB2.
The launcher entry scopes the file-first presentation, policy and signer
summaries, and refusal copy. Signed-out AddWallet omits both Connect steps;
the launcher restore adds conditional PIN setup after recovery words.
Existing-Cube imports retain their unlock credential and presentation.

No “Also in file” claim is displayed: the installer-to-launcher metadata
handoff is not proven by these tests. The existing backup format, encryption,
key storage, and metadata import code remain in use.

## Verification

Validation results and exact sandbox exclusions are recorded below before
the implementation commit. Listener-dependent installation tests remain CI
work; skipped or unavailable checks are not passing evidence.

Toolchain: pinned Rust 1.97.1, macOS, worktree-local Cargo target directory.
Build environment: `COINCUBE_ENABLE_PASSKEY=1`,
`COINCUBE_PASSKEY_RP_ID=localhost`, and a dummy `BREEZ_API_KEY`.
`PATH` selects `/opt/homebrew/opt/rustup/bin` before Homebrew.
All Cargo commands use cached dependencies with `--offline`.

- `cargo fmt --check`: passed on the final Rust source.
- `cargo clippy --offline --all-targets -- -D warnings`: passed on the final
  Rust source (1m 36s).
- `git diff --check`: passed.

The first full installer run reported 287 passing tests, four existing ignored
render captures, and nine environment-blocked tests: eight listener/port
allocation failures (`Operation not permitted`) and one keychain failure
(`OSStatus -25291`). These are not counted as product failures or passes.
The keychain test now follows the existing macOS conditional-ignore pattern;
its seed persistence/reopening coverage and the new recovery PIN test still run.

Earlier focused runs demonstrated the missing launcher entry, Connect/PIN
step routing, stale accepted descriptors after refusal, test-network mismatch,
and missing signer status before implementation. Later runs corrected fixture
setup (native policy shape and nonempty account derivation paths required by
the existing encrypted-backup exporter) and caught an initially incomplete
step rail before file selection. No encryption or backup-format changes were
made to accommodate fixtures.

An isolated diagnostic run of
`target/debug/deps/coincube_gui-db7e24f673e2679c --exact installer::create_vault_frame_tests::every_installer_step_names_a_test_network --nocapture`
passed (1 test), confirming the existing rendering test completes independently.

The first launcher run reported 488 passing tests and 16 existing ignored
keychain/render tests. Nine nested launcher HTTP fixtures also encountered
listener permission errors; they are included in the final CI-only exclusions.

Initial build-only invocation
`cargo test --offline -p coincube-gui --lib installer:: --no-run` lacked the
build-time `BREEZ_API_KEY` and was stopped after that compiler error. Later
commands supplied the dummy build environment above. `cargo fmt` was run to
format the implementation before the final formatting check.

Focused red/green commands were
`cargo test --offline -p coincube-gui --lib backup_restore -- --nocapture`
and
`cargo test --offline -p coincube-gui --lib backup_restore -- --skip backup_restore_installs_without_connect_requires_local_listener`.
Their regression coverage is included again in the final module runs below.

## Final module results

### installer

test result: ok. 287 passed; 0 failed; 5 ignored; 0 measured; 4958 filtered out; finished in 592.10s

```sh
cargo test --offline -p coincube-gui --lib installer:: -- --skip a_claim_install_writes_a_seed_the_minted_cube_can_open --skip a_claim_interrupted_after_the_seed_write_can_be_retried_after_a_restart --skip a_claim_is_refused_when_the_source_cube_has_no_pin_in_this_session --skip a_claim_target_reuses_the_descriptor_and_takes_its_own_cube_identity --skip a_duplicate_member_response_counts_as_attached --skip a_fork_installer_is_never_handed_the_callers_signer_or_spark_clients --skip a_partial_create_response_only_attaches_the_missing_rows --skip a_passkey_source_cube_can_create_its_copy --skip an_install_interrupted_between_the_wallet_and_the_cube_stays_retryable --skip atomic_create_rejection --skip atomic_i2_names_the_key_from_the_error_body --skip atomic_w9_names_the_key_from_the_error_body --skip backing_out_of_a_claim_returns_to_the_source_cube_not_to_home --skip backing_out_of_an_owned_copy_returns_to_the_pane --skip backup_restore_installs_without_connect_requires_local_listener --skip cancelling_a_claim_from_a_legacy_liana_connect_source_returns_to_the_launcher --skip cancelling_a_claim_restores_the_vault_the_source_cube_points_at --skip completing_copy_setup_returns_to_the_source_without_a_claim_handoff --skip entered_email_does_not_request_account_again --skip every_exit_from_a_claim_releases_the_parked_source_handle --skip fallback_conflict_responses_are_not_retried --skip fallback_i2_409_recovery_recipient_rolls_back_vault_and_surfaces_key_id --skip fallback_transient_member_failure_is_retried_before_giving_up --skip fallback_w9_409_rolls_back_vault_and_surfaces_key_id --skip feature_refusals_precede_anchor_requests_and_all_fork_filesystem_writes --skip fork_install_server --skip happy_path_creates_vault_and_members_in_one_call --skip inherited_connect_session_resolves_account_email --skip inherited_session_with_invalid_account_email_stops_before_picker --skip installer::connect_activation_tests:: --skip installer::step::node::bitcoind::tests::blake2b_installer_config_and_cookie_stay_in_the_fork_family --skip installer::step::node::bitcoind::tests::installer_node_resources_written --skip installer::step::node::bitcoind::tests::installer_port_allocation_follows_the_shared_policy --skip installer::step::node::bitcoind::tests::installer_refuses_the_blake2b_provider_on_a_bitcoin_chain --skip installer::step::node::bitcoind::tests::reconfirmation_rewrites_the_config_for_the_new_flavor --skip installer::step::node::bitcoind::tests::resource_validation_failure_returns_to_the_picker --skip not_applicable_when_members_empty --skip server_that_ignores_members_falls_back_to_the_fan_out --skip the_claim_flow_never_asks_for_a_pin_a_descriptor_or_the_mnemonic_again --skip the_fork_chain_refuses_every_flow_but_creation_claim_and_cube_restore --skip the_real_install_writes_a_target_the_exit_seams_credential_opens
```

### home

test result: ok. 488 passed; 0 failed; 16 ignored; 0 measured; 4746 filtered out; finished in 137.71s

```sh
cargo test --offline -p coincube-gui --lib home:: -- --skip home::launcher_activity::tests::the_node_client_ignores_proxies --skip home::remote_catalog::tests::a_superseded_listing_writes_no_mark --skip home::remote_catalog::tests::failed_list_request_preserves_the_previous_catalog --skip home::remote_catalog::tests::fetch_filters_all_local_chains_and_keeps_phone_only_and_failed_probe_rows --skip home::remote_catalog::tests::listing_adopts_connects_mark_style --skip home::remote_catalog::tests::listing_adopts_connects_mark_variation --skip home::remote_catalog::tests::listing_records_each_listed_local_cube_as_registered --skip home::remote_catalog::tests::listing_without_a_mark_variation_keeps_the_local_one --skip home::remote_catalog::tests::signed_out_fetch_supersedes_a_real_inflight_response --skip catch_up_registration_sends_the_cubes_mark_number --skip catch_up_registration_sends_the_cubes_mark_style
```

### export

test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 5232 filtered out; finished in 9.39s

```sh
cargo test --offline -p coincube-gui --lib export::
```

### backup

test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 5246 filtered out; finished in 0.67s

```sh
cargo test --offline -p coincube-gui --lib backup::
```

### locale

test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 199 filtered out; finished in 0.04s

```sh
cargo test --offline -p coincube-ui --lib locale::
```

## CI-only listener tests

These 51 tests were excluded from the final local runs because the sandbox forbids listener binding. They remain enabled in the normal CI test suite.

The new `backup_restore_installs_without_connect_requires_local_listener` test drives both watch-only and recovery-word restores through installation with a recording Connect server. It compiled but was not run here; zero-request end-to-end acceptance is pending CI.

- `home::chain_identity_open_tests::catch_up_registration_sends_the_cubes_mark_number`
- `home::chain_identity_open_tests::catch_up_registration_sends_the_cubes_mark_style`
- `home::launcher_activity::tests::the_node_client_ignores_proxies`
- `home::remote_catalog::tests::a_superseded_listing_writes_no_mark`
- `home::remote_catalog::tests::failed_list_request_preserves_the_previous_catalog`
- `home::remote_catalog::tests::fetch_filters_all_local_chains_and_keeps_phone_only_and_failed_probe_rows`
- `home::remote_catalog::tests::listing_adopts_connects_mark_style`
- `home::remote_catalog::tests::listing_adopts_connects_mark_variation`
- `home::remote_catalog::tests::listing_records_each_listed_local_cube_as_registered`
- `home::remote_catalog::tests::listing_without_a_mark_variation_keeps_the_local_one`
- `home::remote_catalog::tests::signed_out_fetch_supersedes_a_real_inflight_response`
- `installer::claim_target_tests::a_claim_install_writes_a_seed_the_minted_cube_can_open`
- `installer::claim_target_tests::a_claim_interrupted_after_the_seed_write_can_be_retried_after_a_restart`
- `installer::claim_target_tests::a_claim_is_refused_when_the_source_cube_has_no_pin_in_this_session`
- `installer::claim_target_tests::a_claim_target_reuses_the_descriptor_and_takes_its_own_cube_identity`
- `installer::claim_target_tests::a_fork_installer_is_never_handed_the_callers_signer_or_spark_clients`
- `installer::claim_target_tests::a_passkey_source_cube_can_create_its_copy`
- `installer::claim_target_tests::an_install_interrupted_between_the_wallet_and_the_cube_stays_retryable`
- `installer::claim_target_tests::backing_out_of_a_claim_returns_to_the_source_cube_not_to_home`
- `installer::claim_target_tests::backing_out_of_an_owned_copy_returns_to_the_pane`
- `installer::claim_target_tests::cancelling_a_claim_from_a_legacy_liana_connect_source_returns_to_the_launcher`
- `installer::claim_target_tests::cancelling_a_claim_restores_the_vault_the_source_cube_points_at`
- `installer::claim_target_tests::completing_copy_setup_returns_to_the_source_without_a_claim_handoff`
- `installer::claim_target_tests::every_exit_from_a_claim_releases_the_parked_source_handle`
- `installer::claim_target_tests::the_claim_flow_never_asks_for_a_pin_a_descriptor_or_the_mnemonic_again`
- `installer::claim_target_tests::the_fork_chain_refuses_every_flow_but_creation_claim_and_cube_restore`
- `installer::claim_target_tests::the_real_install_writes_a_target_the_exit_seams_credential_opens`
- `installer::connect_activation_tests::activation_anchor_timestamp_is_generated_for_each_request`
- `installer::connect_activation_tests::actual_fork_install_pin_unlock_and_authenticated_reopen_are_chain_bound`
- `installer::connect_activation_tests::feature_refusals_precede_anchor_requests_and_all_fork_filesystem_writes`
- `installer::connect_vault::tests::a_duplicate_member_response_counts_as_attached`
- `installer::connect_vault::tests::a_partial_create_response_only_attaches_the_missing_rows`
- `installer::connect_vault::tests::atomic_i2_names_the_key_from_the_error_body`
- `installer::connect_vault::tests::atomic_w9_names_the_key_from_the_error_body`
- `installer::connect_vault::tests::fallback_conflict_responses_are_not_retried`
- `installer::connect_vault::tests::fallback_i2_409_recovery_recipient_rolls_back_vault_and_surfaces_key_id`
- `installer::connect_vault::tests::fallback_transient_member_failure_is_retried_before_giving_up`
- `installer::connect_vault::tests::fallback_w9_409_rolls_back_vault_and_surfaces_key_id`
- `installer::connect_vault::tests::happy_path_creates_vault_and_members_in_one_call`
- `installer::connect_vault::tests::not_applicable_when_members_empty`
- `installer::connect_vault::tests::server_that_ignores_members_falls_back_to_the_fan_out`
- `installer::step::descriptor::backup_restore_tests::backup_restore_installs_without_connect_requires_local_listener`
- `installer::step::node::bitcoind::tests::blake2b_installer_config_and_cookie_stay_in_the_fork_family`
- `installer::step::node::bitcoind::tests::installer_node_resources_written`
- `installer::step::node::bitcoind::tests::installer_port_allocation_follows_the_shared_policy`
- `installer::step::node::bitcoind::tests::installer_refuses_the_blake2b_provider_on_a_bitcoin_chain`
- `installer::step::node::bitcoind::tests::reconfirmation_rewrites_the_config_for_the_new_flavor`
- `installer::step::node::bitcoind::tests::resource_validation_failure_returns_to_the_picker`
- `installer::step::recovery_kit_restore::tests::entered_email_does_not_request_account_again`
- `installer::step::recovery_kit_restore::tests::inherited_connect_session_resolves_account_email`
- `installer::step::recovery_kit_restore::tests::inherited_session_with_invalid_account_email_stops_before_picker`

## Ignored platform/render tests

The normal test harness also reported these existing captures and keychain-dependent cases. The seed-only restore keychain case now carries the documented macOS ignore; run it with `--ignored` on the signed macOS test runner.

- `app::view::global_home::tests::overview_worldview_hero_capture`, writes PNG frames; needs a GPU adapter
- `app::view::global_home::tests::page_head_capture_overview`, writes PNG frames; needs a GPU adapter
- `app::view::global_home::tests::transfer_route_cards_capture`, writes PNGs; set TRANSFER_CAPTURE_DIR
- `home::launcher_capture::launcher_capture`, writes PNG frames; needs a GPU adapter
- `home::launcher_capture::launcher_capture_bar`, writes PNG frames; needs a GPU adapter
- `home::launcher_capture::launcher_capture_create_form`, writes PNG frames; needs a GPU adapter
- `home::launcher_capture::launcher_capture_dock_and_restore`, writes PNG frames; needs a GPU adapter
- `home::launcher_capture::launcher_capture_empty_modes`, writes PNG frames; needs a GPU adapter
- `home::launcher_capture::launcher_capture_ghosts`, writes PNG frames; needs a GPU adapter
- `home::launcher_capture::launcher_capture_opening`, writes PNG frames; needs a GPU adapter
- `home::launcher_capture::launcher_capture_sizes`, writes PNG frames; needs a GPU adapter
- `home::launcher_chrome::top_bar_tests::top_bar_capture_launcher`, writes PNG frames; needs a GPU adapter
- `home::tests::create_journey_capture_1024`, writes PNG frames; needs a headless renderer
- `home::tests::creating_a_cube_walks_the_backup_step_and_the_cube_opens`, needs a code-signed binary (data-protection keychain returns -34018 unsigned)
- `home::tests::creating_a_testnet4_cube_walks_the_backup_step_and_reopens`, needs the signed macOS test runner for the data-protection keychain
- `home::tests::the_bypass_path_completes_and_records_the_bypass`, needs a code-signed binary (data-protection keychain returns -34018 unsigned)
- `installer::create_vault_frame_tests::create_vault_capture`, writes PNG frames; needs a GPU adapter
- `installer::create_vault_frame_tests::w3_installer_capture`, writes PNG frames
- `installer::cube_signer_tests::a_seed_only_restored_cube_can_create_its_vault_in_the_first_pin_session`, requires the OS keychain and a signed macOS test runner; unavailable in the agent sandbox
- `installer::restore_frame_tests::create_steps_capture`, writes PNG frames; needs a GPU adapter
- `installer::restore_frame_tests::restore_paths_capture`
