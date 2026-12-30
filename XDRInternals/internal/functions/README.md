# Internal functions

Keep a command's unique decisions in its public script. Before introducing a helper, search the existing commands and helpers for the same operation. Prefer an existing compatible implementation. Compare inputs, wire requests, output, failure behavior, state and actual consumers before extending or consolidating. Keep service paths, projection and cache relationships with the feature. Shared infrastructure accepts them as data.

See the [ownership specification](../../../docs/plans/architecture-recovery.md) and the [initial review queue](../../../docs/plans/helper-ownership-audit.md).

## Updating the inventory

Run `pwsh -NoProfile -File ./build/Test-HelperOwnership.ps1 -Report` from the repository root. Review repeated routes, call sequences and parameter sets as leads. Check dynamic calls and worker registrations manually. Run with `-Base` and `-Head` using full Git commit IDs to compare a change against its target.

In [HelperOwnership.json](../../../tests/helpers/HelperOwnership.json), list each private function once under its relative file. Mark the file as `feature` or `infrastructure`. Use `shared` for multiple public roots, `single` keyed by public owner for one, and `hold` for legacy unknowns. Resolve a hold in a separate reviewed change before removal. Remove obsolete entries as part of moving code. Never refresh exceptions to make a build pass.

For each affected private function update `decisions` under its name. Supply `action`, `owner`, `alternative`, `contract` and `test`. The action must be retain, reuse, extend, consolidate, inline or remove. Describe the closest alternative and the tested difference. A changed single-owner helper also requires `reason`, `retireBy` and `digest`. For retirement involving dynamic dispatch record `dispatchProof`. The digest covers the function body including braces with LF line endings, encoded in UTF-8 and hashed with SHA-256. The graph exposes it as `Digest`.

Have an independent reviewer check actual contracts and exception retirement. Keep the signed-off change confined to its approved scope. No number of files establishes correct ownership.
