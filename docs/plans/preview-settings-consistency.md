# Preview settings consistency and the remaining connection migration

## Decision and scope

Start with the complete preview settings family on `715bf633`. The unit of change is a setting and every path that reads or changes it. A command prefix is insufficient to discover those paths. Keep two different public representations and one cache implementation. No new public parameters, exposed functions, module dependencies, cache stores, or endpoint decisions in generic transport.

Five offline scenarios fail on the starting revision. A configuration write leaves the endpoint view stale. An endpoint write leaves the summary stale. A successful first write can remain hidden after a later failure under `-ErrorAction Stop`. Previewing with `-WhatIf` forces four unnecessary GETs on the next summary read. Editing nested fields in a raw result changes the cache.

## Resource and caller inventory

| Setting | Readers | Writers | Invalidate on change |
| --- | --- | --- | --- |
| XDR and Identity, MtpContext | Configuration summary | Configuration setter, EnableXdrAndMdi | Summary |
| Endpoint, MdatpContext | Configuration summary, raw endpoint getter, advanced features display | Configuration setter, EnableMde and endpoint setter, PreviewFeatures | Summary and raw endpoint |
| Cloud Apps | Configuration summary | Configuration setter, EnableMda | Summary |
| Defender for Cloud | Configuration summary | None in this family | No write path |

The summary key is `GetXdrConfigurationPreviewFeatures`. The raw key is `GetXdrEndpointConfigurationPreviewFeature`. Both live for 30 minutes. `Get-XdrEndpointAdvancedFeatures` consumes the raw getter and has no separate preview cache. A user requesting the raw object must not pay for the other three services. A cold summary must still call all four in order and only publish a complete ordered dictionary.

## Outcome contract

| Event | Expected behavior |
| --- | --- |
| Warm read | Same values, field types, ordering and PowerShell type names with zero additional data requests. Caller edits stay local. |
| Forced read | Evict and fetch the requested representation. A failed refresh cannot publish a partial value. |
| Preview or declined confirmation | No write, cache eviction or forced readback. Preserve the existing no-argument configuration query separately. |
| Confirmed write | Invalidate affected keys in the captured scope before output, readback or the next write. A later error cannot undo this invalidation. |
| Definite non-auth rejection | Preserve valid entries for the rejected operation. Respect the command's ordinary error preferences. |
| Timeout, interruption or redirect classified as unconfirmed | Preserve `XdrPortalWriteOutcomeUnconfirmed`, invalidate the affected views and stop. Never retry the mutation automatically. |
| Unauthorized or forbidden | Respect the existing session and denial rules. A late response must never clear a replacement tenant. |
| Connection replacement or routing drift | Stop subsequent dispatch and readback even under SilentlyContinue. Invalidate confirmed or uncertain outcomes only in their original scope. |


## Implementation agreement with Neon

Keep the existing public commands and move the four ordered reads into a private summary function beside the existing endpoint helpers in `PortalTransport.ps1`. The getter and setter readback use the same function. Migrate the raw getter to `Invoke-XdrPortalRead` using its existing key, error context and public error writer. Do not place service names in the generic read, write or cache engines.

Capture the connection and validate all routing before renewal. Recheck after renewal, before confirmation, at dispatch and before reporting success. Pin the session, routing headers, origin, generation, cache selector and renewed XSRF value. For readback use a copy of the original snapshot that allows same-connection XSRF renewal. Stop on authentication changes. Never apply a late denial to a replacement connection.

Use one private preview operation for the three POSTs. It supplies paths, bodies and affected keys to an endpoint-independent `Invoke-XdrBoundPortalWrite` beside the bound reader. The helper owns the dispatch checks and revocation. Preserve the order XDR and Identity, Endpoint, Cloud Apps. Keep the boolean JSON fields and existing confirmation prompts. Send once through `Invoke-XdrPortalWriteRequest`. Use its existing outcome classification, including its error ID and inner exception. Revoke the affected entries with `-ExactTenant -Revoke` in the captured scope immediately on success or uncertain delivery. Keep ordinary rejection errors contextual and respect ErrorAction. Continue independent operations after a definite rejection when ErrorAction permits. Stop on an unconfirmed write. Preserve the advanced setter's mixed pipeline selection and unrelated settings.

Return a fresh summary for a no-argument query or when at least one approved write succeeded and none failed. Never read back after a failure, a preview or an entirely declined set of changes. A cancelled prompt cannot invalidate an existing result. Verify that first-write success remains visible when a later operation fails.
## Acceptance and rollout

1. Run the regression tests against the exact baseline before editing product code. Record failures by scenario. Test each setter independently, both orders of access, explicit false, mixed pipeline records, partial success, cancellation, auth denial, late responses and an immediate downstream reread. Assert request counts, POST targets and JSON types. Keep mocks below the write adapter for uncertain outcomes.
2. Run focused tests under Pester 5 and 6, full Linux validation, documentation sync, analyzer comparison, manifest and public surface checks, and MCP unit and installed smoke tests. Keep the internal file count at or below 33. Verify Windows PowerShell 5.1 with loopback HTTP for relevant transport or JSON changes.
3. Independently review exact diffs. Compare read-only live output against the same base and tenant on the final revision, including cold, warm, force, nested edits and the indirect display. Record partial or unavailable coverage explicitly. Use synthetic writes by default. Live changes require separate scenario authorization, a reversible lab setting and verification of restoration. Never infer live mutation safety from a read test.
4. Keep product changes and regression tests in one reversible family change. Recheck hosted CI and paired reads after any runtime change. Verify updated bases before merge. Roll back the family together if parity fails, leaving unrelated settings and existing connection safeguards intact. Treat release as a separate decision.

## Subsequent slices

Before each slice, inventory readers, writer aliases, derived displays, key dimensions, TTLs, filters, paging, error policy and tests from the current tree. Record exceptions explicitly. Keep a single family under review at a time where cache keys or shared files overlap.

| Order | Boundary | Proof required before moving on |
| --- | --- | --- |
| 5B-5 | Critical asset classification, schema and New/Set/Remove | Separate schema lifetime from the rule catalog. Keep filters local, guard per-rule asset requests and cover the metadata write after creation. |
| 5B-6 | Attack disruption, OAuth exclusions and remaining configuration reads | Split by resource. Preserve scope selectors, raw envelopes, singleton and empty cases, and writer invalidation for each exclusion type. Account separately for incident notifications. |
| 5B-7 | Unified RBAC | Validate role definition to assignment pipelines, dependent invalidations, permission and workload catalogs, workspace status variants and uncached scope queries. |
| 5B-8 | Identity | Separate inventories from detail and settings. Prove continuation, typed identities and lifecycle invalidation for each writer. |
| 5B-9 | Endpoint | Reconcile outstanding settings and inventories, including mixed advanced feature updates. Keep timelines in 5D. |
| 5C–5E | Reports, hunting and multi-tenant queries, then exports and exceptions | Keep operator and target scopes distinct. Check resume metadata and cancellation. Explicitly classify bootstrap, independent services and direct REST. |
| 6 | Compatibility retirement | Reconcile every path before removing legacy routing or projections. Add regression guards against duplicate cache logic and unsupported direct calls. |

Revisit the order when evidence shows a stronger dependency. Extract another shared abstraction only when a second real use demonstrates the same contract.
