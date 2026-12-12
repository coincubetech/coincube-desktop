# Branta 4.8.0 provenance and compatibility adjustment

Upstream: https://github.com/BrantaOps/branta-rust
Reviewed commit: 661f5935d4b5b7bc55ae58b646a2c3b37b9f594e (tag v4.8.0)
Tree: 2ae4cc52eee8cc2abe9a36e791d4608e20dc4573
Published crate checksum: 07b08e1f66ffec790e1aa572491548ec420a055f832e807eb03c3870cea613e5.

The vendored files are the published 4.8.0 crate's CHANGELOG.md, LICENSE, README.md,
examples/, src/ and tests/fixtures/. Every one is byte-identical to that crate except
`src/v2/client.rs` (see "Source patch" below); SHA-256 hashes are
recorded in UPSTREAM_SHA256.json and enforced by coincube-gui's `vendor_integrity`
test, which also fails on any unpinned file anywhere in vendor/branta (other than
this file, UPSTREAM_SHA256.json, Cargo.toml, and a transient Cargo.lock or target/
from running the SDK's own suite). The fixtures are used by the SDK’s unit tests. The integration test sources,
Cargo.lock and CI files are excluded. Do not format or edit these source files
with wallet changes.

The only upstream manifest change is:

```diff
-reqwest = { version = "0.13.4", default-features = false, features = ["json", "rustls"] }
+reqwest = { version = "0.12.18", default-features = false, features = ["json", "rustls-tls"] }
```

Upstream reqwest 0.13 selects rustls-platform-verifier, which requires Apple's
security-framework-sys >=2.12. The version originally conflicted with the Liquid SDK’s iOS build dependencies.
The adapter continues to reuse the wallet’s reqwest 0.12.18 and existing TLS and proxy configuration. The 4.8.0 client only uses
reqwest APIs that exist in 0.12. Other SDK dependency requirements are unchanged.
The GUI dependency is pinned to this local version =4.8.0. This is an adapted
vendored official SDK, not an unmodified crates.io dependency.

Remove this manifest adjustment when an upstream client/TLS configuration option
or wallet dependency resolution permits the unmodified release. SDK examples are
reference only: do not run them (they use live services).

The `rustls-tls` feature resolves the dependency conflict but does not choose the
runtime TLS backend. The GUI enables reqwest `default-tls` (native-tls) and `system-proxy`, so
reqwest’s default backend is native-tls. The SDK lookup client
(`reqwest::Client::builder()` with the SDK timeout and a no-redirect policy) and the wrapper's
logo client therefore use the OS TLS stack and trust store, including OS-added private roots, and honour environment
and system proxy settings. Pinning them to rustls with webpki roots would need
`use_rustls_tls()` on each client; for the lookup client that is a vendor change.

## Source patch: `src/v2/client.rs`

This is the only source file Tenshu changes. Upstream's lookup client follows redirects
and reads unbounded response bodies, so a redirect target could receive the
encrypted lookup token. 4.8.0 keeps its HTTP client private, so this cannot be
configured from outside the crate. The patch:

- builds the client with `reqwest::redirect::Policy::none()`, so a 3xx falls through
  the existing non-success branch as `BrantaError::Incomplete`;
- reads lookup bodies chunk by chunk up to `MAX_LOOKUP_RESPONSE_BYTES` (256 KiB),
  rejecting a larger declared `Content-Length` before reading; an oversized body is
  `BrantaError::Incomplete`;
- adds four offline tests (redirect not followed, oversized declared body rejected,
  oversized chunked body without Content-Length rejected, body exactly at the cap
  accepted), each marked "Tenshu patch test".

`post_payment` and `is_api_key_valid` are untouched; Tenshu never calls them.
UPSTREAM_SHA256.json records both the upstream and patched hashes. The response
cap preserves the SDK's empty-body and JSON handling.

To upgrade the SDK, re-apply this patch to the new `client.rs` and re-review it, or
drop it if upstream adds equivalent configuration. Offering it upstream is a
tracked follow-up. Logos keep their own independent no-redirect, same-origin,
response-size and image-decode limits in the wrapper.

## Testing limits

4.8.0 makes its HTTP client trait, AES helpers and secret generator crate-private,
so Tenshu can no longer run the real `BrantaService` over a fake client. The
wrapper's tests cover the status mapping through its own `LookupBackend` seam and
run the real `verify` only on paths that finish before any request: conflicting
on-chain addresses (`tampered`), and plain or unbindable destinations (`unknown`).
Decrypt-and-bind behavior relies on upstream's own unit suite (`src/v2/service.rs`,
`src/v2/client.rs`), which runs offline against local mock servers:
`cargo test --manifest-path vendor/branta/Cargo.toml --lib`. CI runs it in the
`branta_vendor_tests` job, seeded with the root Cargo.lock so shared dependencies
use the reviewed versions. Delete the `vendor/branta/Cargo.lock` a local run
creates (it is not vendored), or point `CARGO_TARGET_DIR` elsewhere to avoid a
`vendor/branta/target/`; both are ignored by git and by `vendor_integrity`.
