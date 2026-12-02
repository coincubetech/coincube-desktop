# COINCUBE keyring patch

Source: crates.io keyring 3.3.0 (the release previously locked by this workspace).
Upstream: https://github.com/hwchen/keyring-rs
Registry checksum: 5fa83d1ca02db069b5fbe94b23b584d588e989218310c9c15015bb5571ef1a94
The upstream MIT and Apache-2.0 licenses are retained.

Only `src/secret_service.rs` is modified: new items and updates use
`application/octet-stream` for the byte-oriented `set_secret` API. Upstream
3.3.0 (and the checked 3.6.3 release) labels these arbitrary bytes `text/plain`,
which providers enforcing UTF-8 reject. `set_password` delegates to that byte API
and also receives the binary MIME type; its stored UTF-8 bytes are unchanged.
No identifiers, stored bytes, lookup rules, or platform backends change.

Regression: the GUI's Linux test
`linux_binary_secrets_use_binary_content_type_on_create_and_update` writes
non-UTF-8 bytes through the real device-secret backend and checks both the
round-trip bytes and the MIME type returned by Secret Service, for creation
and overwrite. It runs with the existing isolated Linux keyring CI fixture.

Remove this patch only after the selected upstream release correctly labels
both new secrets and updates; retain the regression test when upgrading.
