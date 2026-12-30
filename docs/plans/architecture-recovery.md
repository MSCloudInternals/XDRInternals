# PowerShell architecture recovery

**Implementation specification · 30 December 2026**
Applies to main `715bf633` and held [PR #333](https://github.com/MSCloudInternals/XDRInternals/pull/333) at `6fccda4`. The first delivery is limited to tests, CI and guidance. Keep the runtime draft on hold. Each merge and release requires separate approval.

## Required sequence

1. After approval, land the architecture checks first, with no changes to shipped PowerShell.
2. Rework #333 as the first proof. Retain exactly two shared preview operations, a pinned summary read and a pure MDE request builder. Keep decisions unique to one cmdlet in that cmdlet.
3. Retire the three known transport exceptions separately. Review the [109 flagged helpers](helper-ownership-audit.md) in their own feature areas. Protect worker entry points and resist mass inlining.

**Stop conditions** — do not resume routine migration if the tests accept the original #333 placement, the new preview design needs an exception, an affected consumer is unexplained, or connection and output parity cannot be demonstrated. Design approval does not authorize a merge.

## What we are protecting

Keep features understandable from their public commands. Keep the connection and cache behaviors already verified. Resume the migration only after the first corrected family demonstrates the design and the checks can reject the old implementation. Avoid a module-wide rewrite.

The earlier migration established useful behavior, including pinned requests, isolated results and invalidation after uncertain writes. Its instructions also required justifying each extraction. The file limit was easier to verify than the justification. A passing build let a generic transport file acquire endpoint selection, payload policy and output shaping. The 33-file test in `tests/general/ArchitectureGuardrails.Tests.ps1` counts files regardless of what they contain. #333 added five internal functions without adding an internal file. All five are reachable from more than one public command, so a caller-count gate alone would also pass it.

The immediate process failure was treating reuse and placement as one decision and treating behavioral parity as proof of both. I found three earlier examples in shared transport. The history shows when they arrived. It does not establish that the cap caused every placement.

| Main location in `PortalTransport.ps1` | Direct consumers | What belongs with the feature |
| --- | --- | --- |
| `Invoke-XdrPaginatedPortalRequest` at line 494, #284, before the cap | Eight Vulnerability Management getters | TVM paging rules and vulnerability ID handling |
| `Get-XdrEndpointFeatureConfiguration` at line 1241, moved in #287 with the cap | Advanced Features and Live Response getters, plus the Advanced Features setter | Endpoint route selection |
| `Get-XdrPostureCatalog` at line 1269, #298 | Initiative and Metric getters | Exposure Management page interpretation and highlights |

These are confirmed placement problems in the inspected file. The broader [audit](helper-ownership-audit.md) counts potential review cases across the module. It cannot classify their design quality by call count.

## Decide where code belongs before editing

| Owner | Responsibility | Boundary |
| --- | --- | --- |
| Public command in `functions/` | Parameter binding, pipeline selection, confirmation, feature choices, unique routes and payloads, public output and error policy | Start here. A readable block that occurs once may stay here. Keep one script-scope definition per public file. |
| Private feature file in `internal/functions/` | A named operation shared by real callers that must agree on behavior | Name the shared resource and the duplicate behavior eliminated. Keep independent modes and policy in their commands. Group cohesive functions, avoid a file per function. |
| Shared portal lifecycle | Pinned routing, renewal, status and outcome handling, origin checks, generic dispatch and controlled record emission | Accept path, payload, callback or key as data. No service selector, feature path, property mapping, concrete feature key, or product-specific diagnostics. |
| Cache | Key construction, lifetime, slot ownership, invalidation, revocation, cloning | Callers identify affected views. The store does not decide which resources share a view. |
| Shared selection or conversion | A stable data transformation used by separate callers | Keep it free of network access, global connection changes and product routing. Do not create a general utility bucket. |

These are ownership boundaries. They do not require a new directory hierarchy or a separate abstraction at each step. The existing loader dot-sources private scripts before public scripts. Preserve that loader, script scope and manifest. Avoid import-time work, path-order dependencies, global registration, ambient handoffs and extra public parameters.

### Extraction decision

1. Name two actual public consumers and the exact repeated operation that would otherwise drift. Trace through wrappers. A path through setup code, a second alias, a test, a hypothetical caller or two unrelated branches of a switch does not establish reuse.
2. Try the smallest existing owner first. Can the public command keep the behavior, another command safely reuse that public operation, or an existing helper take ordinary data without learning feature policy? Compare against a short command-local block. Keep a private function only if the alternative loses a concrete invariant or repeats meaningful logic.
3. A single public consumer needs a written reason. Examples include two independent call sites needing identical serialization, an isolated worker entry point, resource disposal, or a substantial protocol or algorithm with an independently tested failure boundary. Show why command-local scope is inadequate and name the test. File length, cleaner-looking wrappers and test mocking alone do not suffice.
4. Check placement independently. A shared operation for eight TVM commands still belongs to TVM if it interprets vulnerability IDs. A helper for two commands can still be too broad if most branches have one owner.
5. Apply the same test to new functions, moved code, expanded helpers and renamed wrappers. If an existing function becomes single-use, revisit its rationale. Make the decision before implementation and have a reviewer challenge it against the final diff.

**Required evidence for a change** — name the behavior, public callers and call sites, duplication or invariant, simplest alternative, owning file, failure case, test and rollback. Put the technical rationale where maintainers can find it. Keep operational review details private.

## Binding consolidation and change rules

This specification applies to every remaining recovery slice. Stop at the first unmet exit condition. The implementation author may tighten a test. Changing the sequence, omitting a check, broadening an exception, changing public behavior or weakening the policy needs an explicit amendment accepted by the maintainer before dependent work. Record the reason, alternatives, affected contracts and replacement evidence. Keep the previous test until the replacement proves the same property. An unavailable check stays open.

### Scope and evidence

Screen the entire module on every run. Include the 199 public commands, 191 private helpers reached from several commands, 103 reached from one and six unresolved at this base. These are observations, never quotas. Preserve the [original audit](helper-ownership-audit.md). Maintain one test-only ownership ledger in `tests/helpers/HelperOwnership.json`. Each private symbol must occur exactly once under its file and layer. The initial multiple-caller group means provisionally retained, the single-caller group is deferred under its current public owner, and an unresolved symbol is on hold. None of these labels certifies contract review.

For each new, changed, moved or retired helper, and whenever it loses a caller, inspect the existing implementation and public commands **before editing**. Search by operation, wire route, parameter names, response shape, callback and failure handling. Trace declarations, aliases, forwarding, runspaces, script blocks, caller-supplied commands and named registrations. A string, test or alias alone proves nothing. Identify the closest existing alternative by name and location, or list the searches that found none. Compare smaller shared operations when the whole contracts differ.

| Compare | Required evidence from both implementations |
| --- | --- |
| Inputs | Parameter sets, pipeline binding, selectors, defaults, explicit false and missing values |
| Requests | Method, origin, path, body, headers, connection scope, confirmation and request order |
| Results | Cardinality, empty pipeline versus null, nested types, order, filtering and streaming |
| Failure | Error identity and category, terminating behavior, cancellation, partial results, retries and uncertain writes |
| State | Cache key, scope, lifetime, force, edit isolation, denial, side effects, disposal and worker isolation |
| Ownership | Actual callers, independent reasons to change, safe dependency direction and the smallest cohesive owner |

Record the following decision per behavior. Multiple symbols can share evidence when they implement the same behavior. An unresolved caller, missing comparison or unproven invariant blocks a destructive change.

| Decision | Mandatory condition |
| --- | --- |
| Retain | An existing boundary still owns a distinct contract. Show why its closest alternative does not fit. |
| Reuse | An existing implementation already satisfies the contract. Redirect callers without adding a wrapper. |
| Extend | A compatible addition serves a current caller and keeps all prior defaults. Test both the old and new contracts. |
| Consolidate | Equivalent implementations can share one owner. Characterize every caller first, then migrate and verify before retiring duplicates. |
| Inline | The logic has one owner and no independent boundary. Rule out dynamic and packaged callers first. |
| Remove | Prove there is no remaining dependency, including workers, packaging and external entry points. Preserve useful tests. |

For a new shared extraction, use **Consolidate** and name the repeated sites. For a necessary new isolated boundary use **Retain** with a reviewed exception. Never introduce speculative switches, a service router or a universal options object to make different contracts look alike.

### Enforced checks and review responsibilities

1. The offline suite checks complete private coverage, exact symbol locations, callable roots, held definitions, dependency direction for shared infrastructure, and the three locked transport exceptions. Each placement exception carries a symbol, file, owner, reason, retirement milestone and normalized source digest. A new branch inside it breaks the lock. A stale entry fails. A new single-owner exception requires the same accountability and a regression test. Never refresh the baseline automatically.
2. Resolve the common ancestor of the event base and head. Compare that ancestor to the contribution head with each revision’s own ledger. Parse both trees without executing them. Test the combined checkout separately. It reports changed symbols, direct caller locations, public roots, unresolved dispatch and structural overlap. It requires a changed decision record for affected private helpers. Record the disposition, owner, closest alternative, contract comparison and test in the ledger. A hold cannot be removed or inlined. Resolve its consumers in a separate reviewed change before retirement. A ledger entry cannot waive a placement violation.
3. Report repeated literal routes, similar call sequences and signatures across public and private code. Screen all symbols now. Review the touched family immediately, then prioritize the remaining clusters after the pilot by risk, repetition and independent consumers. Review multi-consumer functions even if no structural match was found. Do not use textual similarity to drive edits. Track outstanding work by subsystem until every helper has a reviewed disposition or an owned hold.
4. A separate reviewer must verify actual equivalence, dynamic dispatch, branch-level ownership, the closest candidate and the negative tests. The maintainer must approve changes to the guard, exceptions and specification. Missing review blocks merge even when CI passes. Repository protection settings remain a separate administrative decision. Keep the review technical and record the exact revision.
5. For the pilot, compare the public getter against the pinned summary, the two MDE constructions against the fresh request builder, and the existing write adapter against bound dispatch. Prove the new form reuses the adapter and preserves its failure semantics. Reject new wrappers that only pass through arguments. No runtime change can accompany the guardrails change.

### Reproducible checks

Run from the repository root with PowerShell 7. Run the focused tests in separate processes with Pester 5.7.1 and 6.2.0. Use the PR event commits for a hosted comparison. Keep offline source checks independent of Git.

```powershell
pwsh -NoProfile -File ./build/Test-HelperOwnership.ps1 -Report
pwsh -NoProfile -File ./build/Test-HelperOwnership.ps1 -Base (git rev-parse origin/main) -Head (git rev-parse HEAD)
pwsh -NoProfile -File ./build/Test-CmdletDocumentationSync.ps1
pwsh -NoProfile -File ./build/vsts-validate.ps1
node --test tests/browser/*.test.js tests/build/ReportMapping.Tests.js
npm test --prefix mcp
npm run test:installed --prefix mcp
git diff --check origin/main...HEAD
```

The checks-only change exits when the positive and negative fixtures pass, the actual historical draft fails specifically for both misplaced functions, the combined tree passes, the shipped scripts are unchanged and independent review confirms scope. Require green hosted CI and explicit approval before merge. Step 2 depends on step 1 landing.

## Prevention before migration

### First delivery on main

Add the policy beside the internal contributor guidance and implement the tests outside the shipped module. Reuse the PowerShell parser and the test-only index in `tests/helpers/Xdr.PortalFunctionIndex.ps1`. Its present recursive name map can include nested definitions and overwrite duplicates. Build a separate top-level view from the parsed trees and leave existing transitive transport tests at least as strict. No new production registry or dependency.

- **Check ownership using executable syntax.** Inspect string literals and expandable strings, splats, switch arms and command calls in generic infrastructure, beginning with `PortalTransport.ps1` and `Cache.ps1`. Reject service paths, feature cache keys and calls back into feature commands. Detect direct and literal module-qualified calls. Check feature-to-infrastructure dependencies in one direction. Inspect new generic files too. Give file, function, line, caller and violated rule in every failure. Scope the neutral HTTP dispatch exceptions to the precise existing functions, never a directory. Distinguish a generic URL validator from a concrete endpoint.
- **Enforce no new debt.** Start from the three known main violations below. Track the precise offending construct, function, file and allowed occurrence, with an explanation and removal step. An extra branch inside an existing exception must fail. Fail stale exceptions and duplicate definitions. No file-wide exclusions or automatic baseline regeneration. Retire each exception in its owning change. Keep historical totals as diagnostics.
- **Review reuse separately.** Produce a before/after report of private functions added, expanded, moved or losing consumers, along with direct caller locations, transitive public roots, non-call references and unresolved dispatch. Flag thin public forwarding and one-use service branches for human review. Require at least two distinct public roots by default. A new single-consumer or unresolved helper requires an explicit reviewed exception with owner, reason and executable proof. Include literal `AddCommand` targets, `-FunctionNames` providers, worker registration arrays and declared aliases. Trace workers from the commands that actually start them. Prove each known edge with a worker test. Recalculate the static counts after resolving dynamic edges. Track untouched legacy exceptions by exact symbol and caller, never a fixed number. Require fresh justification when they change. Never infer that zero visible callers authorizes removal.
- **Keep the checks reproducible.** Run deterministic source checks in the normal Pester suite even from a ZIP or a shallow checkout. For PR deltas, obtain the exact base and head from the PR event, fetch the base object read-only if necessary and parse source without executing base code. Fetch history for the comparison job. A missing comparison base in CI must produce an explicit failure, not a zero-change report. Allow local reviewers to specify a base. Do not require access to GitHub for ordinary offline tests.
- **Require human sign-off on responsibility.** Static inspection cannot decide semantic reuse or catch every computed path. A reviewer checks the command and feature boundaries, examines each changed exception and identifies the duplicated behavior by branch. For exceptions, require a reviewer independent of the author. A green suite does not override a missing decision.

### How to review a proposed change

Before writing code, the author sketches the public entry points and the smallest shared operation. A reviewer checks each branch and records a decision to keep it local, share it within the feature, place it in infrastructure, or defer it with a reason. At review time compare that sketch with the actual call graph and the diff. Treat a change to the exception list as a design change. Require a named owner and a removal milestone or recheck trigger for every exception.

For example, two setters share the MDE payload and cache relationship. Only the configuration setter writes MDA. A proposed three-service helper fails the branch review even if the helper has two real callers. A new switch on a generic helper that chooses a product route fails placement even if it saves lines. A worker invoked by name needs a verified registration and a test that starts the worker before changing its scope.

### Prove the replacement rule before retiring the file cap

| Probe | Required result |
| --- | --- |
| Main with only the three exact historical exceptions | Pass, with all three placement exceptions visible |
| Current #333 source under the proposed rule | Fail on both preview helpers, even with 33 files and two consumers each |
| New endpoint literal in an already excepted function, a renamed helper, or an interpolated URI | Fail and identify the location |
| New one-use wrapper with two aliases or a test posing as a second caller | Require justification or return logic to the caller |
| Named worker, dynamic target, or public wrapper chain | Resolve known cases with proof. Surface unknowns for review without deleting code. |
| Comment, help example, neutral path parameter, generic callback, or legitimate shared feature in a 34th script | Pass when functional boundaries are satisfied |
| Duplicate top-level symbol, stale exception, direct HTTP bypass, or widened dispatch exception | Fail |
| Remove a duplicated branch and its exception | Pass without an unrelated file move |

A disposable PowerShell parser probe on the two snapshots found literal evidence in exactly the three historical functions on main and those three plus the two preview functions on the draft. It checked known routes, keys and diagnostic strings. That focused probe establishes useful fixtures only. Keep both historical results as controls alongside the permanent negative fixtures.

Replace the numeric assertion only in the same reviewed change that proves the replacement. Keep the existing one-public-function, manifest, output, direct HTTP and worker guardrails. Update the previous 33-file guidance in the project instructions and quality checklist at adoption so later work does not silently reintroduce the old incentive. Keep a file-count trend for visibility only.

## Applying the rules to #333

The target is a single, cohesive `internal/functions/PreviewFeatures.ps1` for the shared preview behavior. The public commands still own their decisions.

| Owner | Decision |
| --- | --- |
| `Get-XdrConfigurationPreviewFeatures` | Keep binding, help, output and Force semantics. Delegate the one ordered read. Accept a thin command here because the exact same operation is used by pinned setter readback. |
| Private `Get-XdrPreviewFeatureSummary` | Own the four GETs, ordered projection, summary key and MDE-specific denial relationship. Use the shared reader. The getter starts a normal read. The setter supplies the original snapshot, permitting legitimate renewal on the same connection. |
| `Get-XdrEndpointConfigurationPreviewFeature` | Own the single raw read through the existing shared reader. No summary fetch or additional representation. |
| `Set-XdrConfigurationPreviewFeatures` | Own selection, prompts, order, XDR+MDI and Cloud Apps paths and bodies, partial-failure policy, and whether readback is appropriate. Keep false distinct from unbound. |
| `Set-XdrEndpointAdvancedFeatures` | Own mixed pipeline selection, existing preview display, confirmation, success and stop rules. Other settings retain their renewal semantics. |
| Private `New-XdrMdePreviewFeatureRequest` | Both setters need the same MDE POST. Build a fresh hashtable containing only `Path`, `Method`, serialized `Body` and `InvalidateCacheKeys`. No I/O, mutable shared state, connection, confirmation or service selector. |
| Shared infrastructure | Preserve the existing write adapter. Keep a single bound dispatch for origin, connection and outcome checks, denial rules and exact-scope revocation. Accept caller-supplied data. Do not branch on service, payload field, public command name or concrete cache key. |

Remove `Invoke-XdrPreviewFeatureUpdate`. The configuration setter constructs the XDR+MDI and MDA arguments locally. For MDE both setters call the same builder. The advanced command renders the pinned base URL plus the relative path, POST and body for WhatIf. On approval, each setter splats the same request into `Invoke-XdrBoundPortalWrite` with the pinned connection. No preview-specific executor, mode flag on the transport, or request class.

The MDE builder uses `/apiproxy/mtp/settings/SavePreviewExperienceSetting?context=MdatpContext`, boolean `IsOptIn` and the keys `GetXdrConfigurationPreviewFeatures` and `GetXdrEndpointConfigurationPreviewFeature`. Keep `POST` uppercase to preserve the current display. XDR+MDI uses `MtpContext` and MDA uses `previewFeaturesEnabled`. Both invalidate only the summary. Verify that changing one returned splat or its keys cannot affect the next. If the analyzer flags the pure constructor, first verify its behavior and use only a justified function-local exception consistent with `New-XdrCacheEntry`.

Keep `Initialize-XdrSettingsConnection` and `Get-XdrPortalDenialStatus` neutral. The bound writer checks the original connection around a single dispatch through `Invoke-XdrPortalWriteRequest`. It handles scoped revocation and reports through caller-supplied `-ErrorWriter` (the public `PSCmdlet`) and `-ErrorContext`, preserving error identity, category, inner exception and guidance. Both setters consume the same internal outcomes, `Updated`, `Rejected` and `Unconfirmed`. No outcome strings leak into public output. An uncertain outcome stops subsequent work even under SilentlyContinue. Keep transport failures distinct from classified rejections. Never replace an uncertain outcome with a cleanup error.

The configuration setter reads back only after one or more successful approved writes with no failures, or for a no-argument query outside WhatIf. Pass a copy of the original snapshot that permits same-connection XSRF renewal before re-pinning for the reads. Keep the stricter preview token check out of unrelated settings. The advanced setter stops subsequent pipeline work on uncertainty. Stop on routing or connection drift, preserve a replacement connection, and verify the original cache scope independently.

### Why the summary is shared

The getter and the configuration setter both need the same ordered read. The setter additionally needs to carry the original connection across confirmation, a write and readback. A second public call cannot currently accept that snapshot. A before-and-after assertion protects the output but can detect a change too late to prevent requests.

The offline comparison exercised the two call paths in separate disposable imports with all HTTP replaced by recording stubs. Starting on synthetic routing A, the test pinned A, asserted it, and requested forced readback. A PowerShell default-parameter script block for `Invoke-XdrPortalRead:Verbose` changed the synthetic routing headers to B during binding. Both paths used that same hook. This intentionally exercises reentrancy and makes no claim about how often it occurs.

| Path | Stable control | Change during binding |
| --- | --- | --- |
| Public getter with assertions on either side | 4 reads to A | 4 reads to B before the final assertion stopped output |
| Private summary with the original snapshot | 4 reads to A | Connection error before any read |

The public-call result reproduced on main and the held draft. The four reads to B occurred only in the experimental public-call alternative. The draft setter already uses the pinned path. Preserve the control and failure cases as permanent offline tests. Check both the read count and cache publication for B. A future design that removes the helper must prove equivalent protection without an extra public parameter, ambient state or duplicated read logic.

### Acceptance cases for the preview pilot

| Case | Observable requirement |
| --- | --- |
| Cold, warm and forced reads | Four summary GETs in XDR+MDI, MDE, MDA, MDC order. One raw MDE GET. Thirty-minute independent representations. Zero warm requests. Fresh results preserve types, order and counts. Mutating a nested value cannot change a subsequent read. |
| Success through either setter | One approved POST per requested setting. Both MDE views become stale immediately, before the next write or output. The subsequent summary and raw access cost four plus one GETs. Other services evict only the summary. Preserve target, verb, case-sensitive field names, boolean false and mixed pipeline selection. |
| Preview, decline, query | No write, eviction or readback for WhatIf or an entirely declined request. Confirm that preview rendering describes the actual request. Preserve the no-argument fresh summary and the no-argument WhatIf case. |
| Partial and definite failures | Keep earlier invalidations. No success summary on any failure. Preserve unaffected entries and ordinary ErrorAction behavior. Test first and second failures, independent continuation, Stop and SilentlyContinue. |
| Unconfirmed outcome | Redirect, interruption, timeout or truncation invalidates affected views in the original scope. Preserve `XdrPortalWriteOutcomeUnconfirmed`, the underlying exception and guidance. Never retry, read back, or submit later records after uncertainty. Include timeout plus authentication rotation. |
| Denial and drift | A current 401 clears the affected connection. MDE 403 through either view revokes both. Other service denials leave raw MDE alone. A late denial cannot clear a replacement. Probe before renewal, during confirmation, after dispatch and before readback, including a replacement with the same tenant ID. |
| Other settings | Test DeviceDiscovery with same-session XSRF renewal and preview token drift separately. Confirm no request to the wrong tenant or origin. Preserve advanced display and alias behavior. Verify the service-specific key and scope under immediate downstream rereads. |

The previous draft's green results are comparison evidence only. The revised candidate must earn its own results.

## Delivery order and stop conditions

| Step | Scope | Evidence required to proceed |
| --- | --- | --- |
| 0 · Freeze | Keep #333 a draft. Work from the current main commit. Preserve the tested draft as a reference for intentional differences. Pause further cache migrations. | Record scope approval and recheck the baseline. |
| 1 · Checks first | Tests, CI integration and contributor guidance only. Land the placement and reuse checks, fixtures and removal of the numeric gate together. | Old main passes with named debt. Old #333 fails for the right reasons. Positive and negative fixtures run in CI. No shipped module change. |
| 2 · Preview pilot | Update the existing draft on the new base. Keep behavior and regression tests. Correct the old preview plan's placement and ceiling instructions. | A reviewer traces both setter paths, identifies the unique versus shared behavior, verifies the exceptions did not grow, and verifies the preview cases above and verification below. Obtain explicit merge approval. |
| 3 · Exposure | Move `Get-XdrPostureCatalog` to Exposure Management. Initiative and Metric share the page and highlights rules. | Preserve page size, first snapshot, ID and count checks, highlights, empty results, filter behavior and no partial publication. Remove its exception. |
| 4 · TVM | Keep one pagination implementation for all eight direct TVM callers. Put TVM semantics with TVM. Keep general page-count validation neutral. | Exercise all callers, strict vulnerability IDs, caps, short and duplicate pages, progress and warnings. Preserve the old private command name and `MaxPages` preference key used indirectly by Exposure recommendations. Keep the exact `$BuildUri` dispatch check when changing its file in `WritePortalTransportMigration.Tests.ps1`. Remove the TVM exception. |
| 5 · Endpoint by 5B-9 | Move `Get-XdrEndpointFeatureConfiguration` with its two real routes into the Endpoint settings family. Existing consumers include the two raw getters and the advanced setter. The display is indirect. | Preserve fresh pre-write reads and both GET contracts. Check mixed pipeline rows, false, no-op and renewal. Remove the Endpoint exception. Verify zero remaining service-specific exceptions in transport. |
| 6 · Infrastructure review | Review `Copy-XdrCachedValue` for cache ownership, `Write-XdrPortalRecord` for guarded emission, `Select-XdrByNamePattern` for selection, and parser and settings helpers for neutral contracts. | Move a responsibility only when ownership improves. Keep revocation and generation checks together with output. No catch-all utilities file, forced split or new framework. |
| 7 · Remaining inventory | Resolve the [helper audit](helper-ownership-audit.md) by subsystem. Complete the structural overlap review across public and private code. Review the six unresolved references first, then the 31 direct cases and the 61 indirect cases. Verify the 11 worker functions with their owners. Check multi-consumer helpers for misplaced branches as each family comes up. | Every item receives a disposition and proof, or an explicit hold with owner. Respect open #281 and #289 and issues #235 and #79. Leave unrelated timeline and authentication changes for their owners. |

Steps 3–5 are separate, reversible changes. Avoid simultaneous edits to shared files. Do not move unrelated code just to create space. A tests-only change must not require any service access. Code movement and behavior fixes belong in separate reviews unless the change is inseparable from the held preview correction.

**Restart gate.** Resume functional Wave 5B work with critical assets only after the prevention checks and corrected pilot have landed, the Exposure and TVM changes have passed, and outstanding inventory decisions for the next family have owners. The Endpoint exception may remain only until the Endpoint settings slice and must be removed by then. Unrelated deferred cases need explicit tracking and must not expand. Re-inventory the current tree and open work first. Subsequent families remain subject to the same design review, including configuration exclusions, RBAC, Identity, Endpoint, reports and timelines. No blanket authority to execute them.

## Verification and rollback

For every code change compare the current merge base with the exact candidate. Keep a table of expected deltas and a separate comparison to the last tested draft when preserving a fix absent from main. Recheck the combined tree after a base sync. Never carry a runtime result across a changed implementation without rerunning the affected paths.

1. Verify the diff and public signatures, parameter sets, aliases, help and generated mappings. Parse changed scripts on supported runtimes. Check BOMs, fresh manifest imports, 199 exported functions and the same 201 exported commands on these snapshots. Check build and packaged imports for every moved script. Check file-specific tooling such as the Reports mapping in `build/Sync-CmdletDocumentation.ps1` before moving definitions. No new analyzer diagnostics.
2. Run focused Pester 5 and 6 in fresh processes and the complete Linux suite. Retain existing direct and transitive HTTP guard tests. Run documentation sync, browser mapping checks, MCP tests and installed smoke. Investigate order-dependent failures against both revisions. Reproduce any failure specific to a combined run in isolated processes too.
3. For HTTP, paging or JSON changes, exercise the real Desktop 5.1 HTTP stack against localhost on Windows with clean base and candidate checkouts. Record test-only simulations separately. Run other platform checks where affected.
4. For affected reads, compare the approved lab serially on each revision with independent sign-ins and verified tenant and operator. Compare values, multiplicities, order, nested types, PowerShell type names, pipeline shape, request counts, warm hits, force and caller edits. Repeat varying reads on each side before attributing service variation. Keep only aggregate evidence. No live writes without separate scenario authorization and a restoration plan.
5. Require an independent architecture and behavior review, a verified final head, green hosted checks and a plain-language decision record. Document gaps and unresolved review findings before requesting a merge. Release remains separate.

**If a gate fails**, hold the PR, reproduce on both sides and isolate the smallest cause. Revert only the offending change on its branch while preserving tests. For a merged regression use a reviewed revert of the affected slice in reverse dependency order. Do not restore stale cache behavior, loosen dispatch checks, undo other work or re-enable publishing as a shortcut. If a simple revert would restore a known defect, prepare a focused corrective patch and keep the next migration on hold. Re-run the same verification before resuming.
