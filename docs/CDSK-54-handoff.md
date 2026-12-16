# CDSK-54 delivery record

Issue: [CDSK-54](https://linear.app/tirith-technology/issue/CDSK-54/add-feature-flagged-quantum-readiness).
Agent: Codex; role: implementer; run: r798.

## Startup receipt

Read the supplied workspace AGENTS.md and COINCUBE company-brain MEMORY.md,
USER.md, AGENTS.md, PROJECTS.md and projects/coincube-desktop/PROJECT.md, then
the repository AGENTS.md. Context revisions supplied by dispatch: workspace
`e04c13b215aa92298c1208921b5d67faea4000aa`, company-brain
`99e0a84e4eae8610aae8c404bf358462c692e76f`.

Read Agent Ops AGENTS.md, README.md, companies/coincube.json, contracts/task.md,
docs/task-routing.md, workflows/delivery.md, workflows/pr-review-repair.md and
workflows/batched-ci.md from the supplied reviewed-main snapshot at
**`4010ff4e6a75ff6861ea4b2f8d82ce5f3a24bd6d`**. Snapshot provenance is supplied
by dispatch; no additional remote freshness check is claimed. Applied the
Rust, test-driven development, systematic debugging and verification skills.

Starting base: `dea95d9b1569b1cd7aa0a04b78316f545e86015f`.
Assigned branch: `agent/cdsk-54-add-feature-flagged-quantum-readiness-va-a2-r798`.
Assigned integration and draft PR target: **`feature/quantum-hardening`**.
Integration owner: **linear-dispatch (Arandur, mac-studio)**, as recorded in the
existing quantum-hardening integration receipt. Primary is `master` per the
repository/company context; local master is
`1ba448a0621e1c7e1ab8ad2e92ac942f086cfb12`. This isolated checkout has no remote
tracking refs or origin/HEAD. The supplied target takes precedence.

Reused the earlier partial implementation at
`081adaae301304808427c3772d615c9e3c8c6c43` as a descendant cherry-pick, then
reviewed it against the supplied design and added regression coverage.

The service owns publication and independent final review. Copy this receipt,
the final committed head and validation results into the existing issue/PR;
keep the component PR draft against `feature/quantum-hardening`. Component
hosted CI is not scheduled under the batching policy, not passed. This worker
does not push, create PRs, merge, deploy or modify company context.

## Design decisions

Quantum readiness is a group within Wallet & signers. There is no new tab.
The approved design's metadata rule takes precedence over the issue's general
four-row wording: the off-chain encryption row is omitted without relevant
Connect/Inheritance or COINCUBE Mobile metadata.

The daemon reports the wallet tip and scan progress; it does not promise a
last-scanned block for every backend. The UI must label the wallet tip as such
instead of presenting it as the scan cursor. Incomplete history never supplies
a zero or partial exposed total.

The daemon's residual warning can include older exposure on unrelated scripts.
The review notice describes and counts the unselected siblings of the reviewed
inputs, matching its copy and its "Add these coins too" action. Adding every
sibling removes this notice; other ledger exposure remains in Vault settings.

Regression tests were written before the repairs. The first cold offline GUI
build exceeded ninety minutes; repairs proceeded while that compiler was still
running instead of waiting indefinitely for its first red result. This is an
unattended-run adaptation of the test-first workflow, not a claim that a test
passed before it ran.
