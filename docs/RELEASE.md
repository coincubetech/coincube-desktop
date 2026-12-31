This document describes how a COINCUBE Desktop release is built and published, and the checks the
person cutting it has to make by hand.

## How a release is built

Releases are built and published by [`.github/workflows/releases.yml`](../.github/workflows/releases.yml).
There is no local release script: every published asset comes out of that workflow.

- Set the version in `coincube-gui/Cargo.toml`. The workflow refuses a tag that is not `v`
  followed by that version (for instance `v1.1.2`).
- Push the tag. GitHub runs the copy of `releases.yml` **in the tagged commit**, and it builds that
  commit, which need not be on `master`: v1.1.2 was tagged on a branch off `master`
  (`codex/qa-windows-stable-112`) that carries the version bump and its own copy of the workflow.
- The workflow builds the Linux tarball, the two macOS disk images (each holding a codesigned,
  notarized `COINCUBE.app`; the disk images themselves are not signed), and the Windows MSI
  (Authenticode-signed; see [Windows signing acceptance](#windows-signing-acceptance) for the two
  approvals it waits for).
- It then writes `SHA256SUMS-<version>.txt` over every asset, signs it with the release key
  (public half in [`docs/security/coincube-release-public.asc`](security/coincube-release-public.asc)),
  creates a draft GitHub release, downloads the draft again to check the signature and the asset
  list, publishes it, and checks the published release the same way.
- `master`'s copy publishes as soon as the draft verifies, and marks the release as latest. It
  does not wait for the manual checks below and does not mark a release candidate (`-rc.N`) as a
  pre-release. The copy on the branch v1.1.2 was tagged on kept candidates as draft pre-releases
  until the checks passed; it too published stable tags at once.
- Under `master`'s copy, the last pause before publication is the second Windows approval (MSI
  signing): publication waits for it. Wait until the Linux and both macOS `release-*` artifacts are
  uploaded (the Intel macOS leg is the slowest, over an hour on v1.1.2), check them, and install the
  `windows-unsigned-msi` artifact to check its contents, before approving it. The signed MSI and
  its publisher can only be checked after that approval, when nothing but cancelling the run stops
  publication. Rejecting an approval fails the run, and tags cannot be moved or deleted, so a
  failed check costs that version number.
- The workflow writes placeholder release notes ("Installers for Windows, macOS and Linux"). Write
  the real notes yourself, in the annotated tag and in the GitHub release body.

Users check a release with [`docs/security/VERIFY.md`](security/VERIFY.md). Releases are **not
reproducible yet**: no rebuild of a tag has been shown to produce the published bytes (see
[`USAGE.md`](USAGE.md#verifying-a-release-and-reproducible-builds)). Do not describe a release as
reproducible until a rebuild of it has been shown to match.

Before the release becomes public, also update the documentation that names the latest version or
the supported signing devices, and run the checks below.

## Artifact contents check

Before publishing, confirm each artifact contains **all three** binaries: the GUI,
`coincube-spark-bridge` and `coincube-mcp`. The release workflow checks these contents on every
platform and fails the job if a binary is missing (Linux tarball checks, the macOS bundle contents
step, and the Windows staged-file and MSI checks). This hand check before the second Windows
approval is a second look, not the only check, because signing, notarization and `spctl` do not
notice a missing `coincube-spark-bridge` — a bundle without it signs and notarizes cleanly, and
just has a Spark wallet that never starts. See [`SPARK_WALLET.md`](./SPARK_WALLET.md#packaging).

```
# macOS — inside the mounted DMG
ls "/Volumes/COINCUBE/COINCUBE.app/Contents/MacOS/"        # Coincube + coincube-spark-bridge + coincube-mcp
ls "/Volumes/COINCUBE/COINCUBE.app/Contents/Resources/breez-api-key"
codesign --verify --strict "/Volumes/COINCUBE/COINCUBE.app/Contents/MacOS/coincube-spark-bridge"

# Linux
tar tzf coincube-desktop-<version>-<target>.tar.gz         # coincube + coincube-spark-bridge + coincube-mcp + breez-api-key

# Windows — after installing
dir "C:\Program Files\COINCUBE\bin"                      # coincube.exe + coincube-spark-bridge.exe + coincube-mcp.exe + breez-api-key
```

Every package also carries `breez-api-key` (macOS: in `Contents/Resources`; Windows: beside
`coincube.exe`). Its binaries contain no Breez key. At run time they prefer the key the Connect API
serves and fall back to that file, so a package without it has a Spark wallet that reports
"not configured" until it has reached the API once. The release jobs check that
the file is present and holds the key and that no other file contains it
(`contrib/check_release_key_file.py`). The Linux binaries are built by
`contrib/release/linux/build.sh` and packaged by `contrib/release/linux/package.sh`; the manual
**Linux reproducibility check** workflow (`.github/workflows/reproducibility.yml`) builds the same
way twice and reports what still differs.

Then check the bridge runs, which needs no API key, mnemonic or network:

```
echo '{"type":"request","id":1,"method":"shutdown"}' | ./coincube-spark-bridge
# {"type":"response","id":1,"ok":{"kind":"shutdown","data":{}}}
```

Finally, open the Spark tab once on a machine **with no repository checkout**. A machine that has
one satisfies the gui's development fallback path and will report success regardless of what the
artifact contains.

## Windows signing acceptance

Follow [`WINDOWS_CODE_SIGNING.md`](WINDOWS_CODE_SIGNING.md) for Azure onboarding,
GitHub environment protection, OIDC and identity-validation renewal. No client
secret is required. Configuration and signing failures must block Windows output,
not produce an unsigned fallback.

A release is built only by pushing its tag. Starting the Releases workflow by hand (Run
workflow) is refused at once by its first job, before anything is built or any approval is
asked for. On a tag push, a preflight job also checks that `BREEZ_API_KEY` is non-empty and
not the debug placeholder before any build starts or any Windows signing approval is
requested. To retry a release, re-run the original tag-push run. "Re-run failed jobs" works for
a failed Windows job only while that run's Windows intermediate artifacts last (7 days); "Re-run
all jobs" rebuilds everything, asks for both Windows approvals again, and GitHub allows it for
30 days after the run started. After that, cut a new version: tags cannot be moved or re-pushed.

Before approving a tagged Windows build, review its exact source SHA and tag.
The release environment gates two jobs per tag (executable signing, then MSI
signing), so expect two approval prompts for the same run; approve both within
seven days of the build, before its intermediate artifacts expire. Unsigned executables
are built without token access, signed and verified, packaged by
`cargo wix --no-build`, then the MSI is signed, verified, extracted and checked
again before companion execution and upload. The complete tagged-release bundle
waits for this verification job; do not bypass its existing completeness gate to
publish a partial release.

Activation still requires an actual signed build and a clean Windows VM install:
download through a browser, verify the MSI and installed executable publisher is
**COINCUBE TECHNOLOGY LLC**, then launch the app and test Spark and local MCP.
Keep the run URL, source SHA, MSI hash and VM results. A valid signature may still
show a SmartScreen reputation warning; "Unknown publisher" is a failure, not an
expected reputation warning. Historical unsigned assets are not activation proof.

## Bitcoin Blake2b Mobile keys check

Applies to every tagged build that leaves the team, release candidates and tester builds included.
Owner: whoever cuts the release.

Before publishing, check whether the build lets a user add a Mobile key to a new Bitcoin Blake2b
Vault: in a Bitcoin Blake2b Cube, open Create Vault and look at the Mobile keys card in the key
picker. If the card is disabled, this check passes and nothing else is needed.

If the card is enabled, do not publish until a COINCUBE Mobile build made by its release recipe (the
Android release workflow, or `make ios`) has signed a Bitcoin Blake2b spend requested by this
Desktop build, and the result verified as replay protected. A build that ships the card before
phones can sign lets a user create a Vault around a key that cannot sign yet. Nothing in CI or in
a feature flag enforces this; this check is the only gate.
