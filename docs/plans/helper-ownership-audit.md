# Helper ownership audit

Snapshot of [main at 715bf633](https://github.com/MSCloudInternals/XDRInternals/tree/715bf6332d708c63de8f104f2d1f04eba9286033), compared with [the reviewed draft at 6fccda4](https://github.com/MSCloudInternals/XDRInternals/tree/6fccda44f05f71079b0d29a6c51cd07de7d142e7). Use this as a review queue. Require evidence for any removal and recalculate on the implementation base. See the [recovery plan](architecture-recovery.md).

## What was measured

| Revision | Public functions | Internal functions | Multiple public roots | One public root | No static public root |
| --- | ---: | ---: | ---: | ---: | ---: |
| Main | 199 | 300 | 191 | 92 | 17 |
| Draft | 199 | 305 | 196 | 92 | 17 |

**After tracing named workers**, both revisions have 103 helpers with one known public entry point and six with no confirmed production caller. The multi-command totals stay at 191 and 196. The 109 entries below consist of 31 direct cases, 61 indirect cases, 11 reached through a worker and six unresolved. A single entry point can be a valid design, especially for workers or protocols with independent failure handling.

I checked exact quoted helper names in module scripts against the 109 entries. All 12 matches belong to the Endpoint Timeline worker registration. Eleven add a path from the exporter. The HTTP client already has that same public caller. The named Cloud Apps and Identity worker lists introduce no additional paths to these 109 helpers. A computed name could still escape this check.

The draft adds five private functions, all in `PortalTransport.ps1`. Two own preview details. All five reach two or more public commands in the static graph. This is a counterexample to relying on a consumer count alone.

To reproduce the screening pass, export each Git tree separately. Parse the public and internal function scripts with the PowerShell parser. Reject parse errors and duplicate top-level names. Use script-scope function definitions only. Start at public filenames matching the function name. Resolve literal CommandAst names and declared aliases case-insensitively. Walk each root's calls recursively, including script blocks, tracking visited functions per root. Count direct callers separately. Exclude self-recursion from the direct caller list. Compare to the manifest and inspect the module loader and worker registration separately.

A root is a public entry point with a possible path through the code. Static reachability includes calls inside branches that may never run together. It misses computed targets and some worker registrations. Comments, incidental string matches, Pester mocks, test calls and aliases do not establish separate production consumers. Skip counting setup-only dependencies as independent reasons to extract logic. Recompute when reviewing a changed base.

## Direct review queue

These 31 helpers are called directly from their sole statically reachable public entry point on both revisions. Two also have an internal caller. Locations below are relative to `XDRInternals/internal/functions/` on main. Each recommendation is provisional until its tests and all invocation paths are checked.

| Function and location | Public entry point | Decision to test |
| --- | --- | --- |
| `Resolve-XdrAzureDataExplorerDiscoveredConnection`<br>AzureDataExplorer.ps1:101 | `Set-XdrAzureDataExplorerConnection` | Keep pending proof of discovery and selection parity. Test ambiguous and empty discovery results. |
| `Resolve-XdrAzureDataExplorerUris`<br>AzureDataExplorer.ps1:14 | `Set-XdrAzureDataExplorerConnection` | Compare local URI resolution with existing discovery paths. Preserve origin validation. |
| `Compress-XdrFileToGzip`<br>AzureDataExplorer.ps1:1096 | `Export-XdrAzureDataExplorer` | Keep stream disposal and compression together. Verify truncated files and cleanup on cancellation. |
| `Initialize-XdrAzureDataExplorerTable`<br>AzureDataExplorer.ps1:860 | `Export-XdrAzureDataExplorer` | Keep one table setup operation. Characterize existing and new tables and repeated initialization. |
| `Test-XdrAzureDataExplorerIngestionConfigurationRefreshDue`<br>AzureDataExplorer.ps1:1077 | `Export-XdrAzureDataExplorer` | Consider localizing the refresh predicate. Check missing, zero and elapsed intervals. |
| `Submit-XdrAzureDataExplorerQueuedIngestionBatch`<br>AzureDataExplorer.ps1:1205 | `Export-XdrAzureDataExplorer` | Keep queue submission isolated. Verify batch acknowledgement and no replay. |
| `Send-XdrAzureDataExplorerBlobUpload`<br>AzureDataExplorer.ps1:1130 | `Export-XdrAzureDataExplorer` | Keep the specialized upload boundary and its dispatch tests. Never broaden the approved transport allowlist. |
| `Get-XdrAzureDataExplorerIngestionRuntimeConfiguration`<br>AzureDataExplorer.ps1:1016 | `Export-XdrAzureDataExplorer` | Check whether runtime settings and refresh have the same lifetime before combining them. |
| `Get-XdrCloudAppsActivityThreatScore`<br>CloudApps.ps1:453 | `Get-XdrCloudAppsActivityTimeline` | Review with timeline enrichment. Keep batch failure and score association semantics intact. |
| `Get-XdrCloudAppsObjectValue`<br>CloudAppsTimeline.ps1:1 | `Get-XdrCloudAppsActivityTimeline` | Keep one accessor for both ID lookups while the two operations must agree on object and dictionary inputs. |
| `ConvertFrom-XdrDetectionSourceId`<br>ConvertFrom-XdrDetectionSourceId.ps1:1 | `Get-XdrIncident` | Keep a single conversion policy for the incident projections. Test unknown and combined sources. |
| `New-XdrEndpointTimelineHttpClient`<br>EndpointTimeline.ps1:684 | `Export-XdrEndpointDeviceTimeline` | Protect the HTTP client shared by the exporter and named worker. Defer to timeline owners. |
| `New-XdrEndpointTimelineChunkPlan`<br>EndpointTimeline.ps1:340 | `Export-XdrEndpointDeviceTimeline` | Protect planning and resume invariants. Defer to timeline owners. |
| `Get-XdrTvmProductPageSet`<br>Get-XdrTvmProductPageSet.ps1:1 | `Get-XdrVulnerabilityManagementProducts` | Keep the same page validation for count, fetch and verification. Test incomplete results and limits. |
| `Get-XdrIdentityIdentityCount`<br>IdentityCommon.ps1:119 | `Get-XdrIdentityIdentity` | Review with Identity paging. Compare direct count handling against its filter, shape and error contracts. |
| `Get-XdrAlertSearch`<br>IncidentAlertSearch.ps1:1 | `Move-XdrAlertToIncident` | Compare with a local alert lookup in the move command. Update the direct transport fixture if changed. |
| `Invoke-XdrBrowserAuthentication`<br>Invoke-XdrBrowserAuthentication.ps1:1093 | `Connect-XdrByBrowser` | Review in a dedicated authentication change only. Separate public binding from protocol lifecycle. Require offline protocol and platform fixtures before any move. |
| `Invoke-XdrCredentialAuthentication`<br>Invoke-XdrCredentialAuthentication.ps1:712 | `Connect-XdrByCredential` | Review in a dedicated authentication change only. Separate public binding from protocol lifecycle. Require offline protocol and platform fixtures before any move. |
| `Invoke-XdrPasskeyAuthentication`<br>Invoke-XdrPasskeyAuthentication.ps1:442 | `Connect-XdrBySoftwarePasskey` | Review in a dedicated authentication change only. Separate public binding from protocol lifecycle. Require offline protocol and platform fixtures before any move. |
| `Invoke-XdrPhoneSignInAuthentication`<br>Invoke-XdrPhoneSignInAuthentication.ps1:746 | `Connect-XdrByPhoneSignIn` | Review in a dedicated authentication change only. Separate public binding from protocol lifecycle. Require offline protocol and platform fixtures before any move. |
| `Invoke-XdrSsoAuthentication`<br>Invoke-XdrSsoAuthentication.ps1:264 | `Connect-XdrBySSO` | Review in a dedicated authentication change only. Separate public binding from protocol lifecycle. Require offline protocol and platform fixtures before any move. |
| `Invoke-XdrTemporaryAccessPassAuthentication`<br>Invoke-XdrTemporaryAccessPassAuthentication.ps1:1 | `Connect-XdrByTemporaryAccessPass` | Review in a dedicated authentication change only. Separate public binding from protocol lifecycle. Require offline protocol and platform fixtures before any move. |
| `Get-XdrKustainerInlinePrefix`<br>Kustainer.ps1:247 | `Export-XdrKustainer` | Keep one exact prefix for both byte estimation and serialization. A one-line duplicate can skew batch limits. |
| `Send-XdrKustainerInlineIngestion`<br>Kustainer.ps1:254 | `Export-XdrKustainer` | Keep receipt validation with submission. Test request limits and ambiguous responses. |
| `Get-XdrKustainerTableProfile`<br>Kustainer.ps1:294 | `Export-XdrKustainer` | Review the Cloud Apps mapping with export profile owners. Verify source profile immutability. |
| `Initialize-XdrKustainerTable`<br>Kustainer.ps1:340 | `Export-XdrKustainer` | Retain setup as a unit until existing-table and mapping reconciliation have independent coverage. |
| `Get-XdrParsedErrorDetail`<br>PortalTransport.ps1:1184 | `Invoke-XdrEndpointDeviceAction` | Nine call sites in one command. Keep one parser. Review ownership alongside error handling. |
| `Get-XdrReportQueryOverrideKey`<br>Reports.ps1:189 | `Get-XdrReport` | Compare direct filtering with this helper. Preserve fixed operation and tenant fields. |
| `Test-XdrReportRequestBody`<br>Reports.ps1:223 | `Get-XdrReport` | Keep the same validation for both input paths. Test invalid nested values and explicit null. |
| `Resolve-XdrTenantIdFromUsername`<br>Resolve-XdrTenantIdFromUsername.ps1:1 | `Connect-XdrByTemporaryAccessPass` | Review separately with authentication owners. Check caller and discovery contracts before localizing. |
| `Send-XdrSentinelBatch`<br>Sentinel.ps1:1 | `Export-XdrToSentinel` | Keep batching and retry boundaries together. Test partial acceptance and cancellation. |

## The 61 indirect cases

Review each within its owning workflow. Where several stages support a single protocol or worker, require a reason for each stage to have module scope. Keep a record of the behavior it separates, the alternative considered and its test. Break up this queue by subsystem. Evaluate each proposed move independently.

### AzureDataExplorer.ps1 (7)

- `Get-XdrAzureDataExplorerIngestionConfiguration`
- `Get-XdrAzureDataExplorerMapping`
- `Get-XdrAzureDataExplorerTableSchema`
- `Invoke-XdrAzureDataExplorerManagementCommand`
- `Select-XdrAzureDataExplorerDiscoveredValue`
- `Send-XdrAzureDataExplorerQueuedIngestion`
- `Test-XdrAzureDataExplorerNotFound`

### Invoke-XdrBrowserAuthentication.ps1 (15)

- `Get-XdrBrowserDefaultProfilePath`
- `Get-XdrBrowserInteractiveStartUrl`
- `Get-XdrBrowserLaunchArgumentList`
- `Get-XdrBrowserNamedProfilePath`
- `Get-XdrBrowserPrivateModeArgument`
- `Get-XdrBrowserProfileDirectoryName`
- `Initialize-XdrBrowserProfile`
- `New-XdrBrowserProcessRedirectConfiguration`
- `Read-XdrBrowserJsonConfigurationFile`
- `Remove-XdrBrowserProcessRedirectFiles`
- `Resolve-XdrBrowserProfileConfiguration`
- `Set-XdrBrowserJsonConfigurationValue`
- `Start-XdrBrowserProcess`
- `Test-XdrBrowserProcessOutputSuppression`
- `Write-XdrBrowserJsonConfigurationFile`

### Invoke-XdrCredentialAuthentication.ps1 (3)

- `Get-XdrHtmlFormPost`
- `Get-XdrTotpCode`
- `Select-XdrMfaMethod`

### Invoke-XdrPasskeyAuthentication.ps1 (9)

- `ConvertFrom-XdrIeeeToDer`
- `ConvertFrom-XdrUuidToBase64Url`
- `ConvertTo-XdrPEMPrivateKey`
- `Get-XdrKeyVaultAccessToken`
- `Invoke-XdrPasskeyLoginRequest`
- `Lock-XdrPasskeyCounter`
- `New-XdrPasskeyAuthenticatorData`
- `New-XdrPasskeySignature`
- `Read-XdrPasskeyAssertionResponse`

### Invoke-XdrPhoneSignInAuthentication.ps1 (16)

- `Complete-XdrPhoneSignInAuthentication`
- `Get-XdrPhoneSignInBrowserHeaderSet`
- `Get-XdrPhoneSignInDisplayNumber`
- `Get-XdrPhoneSignInFlowToken`
- `Get-XdrPhoneSignInInputFieldMap`
- `Get-XdrPhoneSignInQueryValue`
- `Get-XdrPhoneSignInRemoteNgcState`
- `Invoke-XdrPhoneSignInFidoBootstrap`
- `Invoke-XdrPhoneSignInGetCredentialType`
- `Invoke-XdrPhoneSignInPollSession`
- `Invoke-XdrPhoneSignInSasAuthentication`
- `Invoke-XdrPhoneSignInStartRemoteNgcChallenge`
- `Invoke-XdrPhoneSignInSubmitApprovedSession`
- `Test-XdrPhoneSignInApproved`
- `Test-XdrPhoneSignInNativeBridgeFlow`
- `Test-XdrPhoneSignInSasReady`

### Invoke-XdrSsoAuthentication.ps1 (8)

- `Get-XdrSsoDefaultProfilePath`
- `Get-XdrSsoLaunchArgumentList`
- `Get-XdrSsoTenantList`
- `Get-XdrSsoXsrfToken`
- `Initialize-XdrSsoProfile`
- `New-XdrSsoCookieWebSession`
- `Resolve-XdrSsoTenantSelection`
- `Start-XdrSsoBrowserProcess`

### Kustainer.ps1 (1)

- `Get-XdrKustainerMetadataRow`

### Sentinel.ps1 (2)

- `Get-XdrSentinelPayloadError`
- `Test-XdrSentinelRecordDepth`

## No visible static path

At `Export-XdrEndpointDeviceTimeline.ps1` lines 771–810, the exporter registers functions through InitialSessionState and uses AddCommand by name. Following the chunk function reaches all 11 otherwise unrooted Endpoint Timeline functions. The worker also uses the already counted HTTP client. Protect these with a real worker invocation, and coordinate with #281 and #289 before editing.

- `Get-XdrEndpointTimelineJsonTimestampUtc` (line 1)
- `Write-XdrCanonicalJsonElement` (line 51)
- `Get-XdrEndpointTimelineCanonicalJson` (line 105)
- `Test-XdrEndpointTimelineIsOneCyberEvent` (line 143)
- `Get-XdrJsonStringProperty` (line 169)
- `Test-XdrEndpointTimelineCompatibleReconciliation` (line 193)
- `Find-XdrEndpointTimelineBipartiteMatch` (line 261)
- `New-XdrEndpointTimelineRequestUri` (line 391)
- `Resolve-XdrEndpointTimelinePrevUri` (line 475)
- `Invoke-XdrEndpointTimelinePageFetch` (line 720)
- `Invoke-XdrEndpointTimelineChunk` (line 934)

The remaining six had only a definition in the module text search. Check build, MCP, tests, historical references, dynamic invocations and caller-owned scripts before proposing a deletion. Some have direct tests, including the table and typed-record helpers. Preserve useful behavior tests at a public boundary before retiring a test-only helper. An unresolved case stays on hold.

- `ConvertTo-XdrAzureDataExplorerTypedRecord` (AzureDataExplorerTableProfiles.ps1:724)
- `Get-XdrBrowserPreferredWebSocketUrl` (Invoke-XdrBrowserAuthentication.ps1:808)
- `Get-XdrPhoneSignInJsonResponseObject` (Invoke-XdrPhoneSignInAuthentication.ps1:1)
- `Test-XdrAzureDataExplorerMapping` (AzureDataExplorer.ps1:835)
- `Test-XdrAzureDataExplorerTable` (AzureDataExplorer.ps1:718)
- `Test-XdrPhoneSignInRemoteNgcChallengeSent` (Invoke-XdrPhoneSignInAuthentication.ps1:201)

## Worked comparison on main

The route `/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true` occurs in three places. Initial disposition from source inspection is **retain** the different operations. Verify the contracts in isolation before changing any of them.

| Caller | Existing behavior that a replacement must preserve |
| --- | --- |
| `Connect-XdrAuthArtifacts.ps1` line 165 | Uses the candidate session before connection setup completes. Requires a tenant ID and reports verification failure as a terminating error. |
| `IsolationAllowRules.ps1` line 23 | Uses a bound settings read, verifies the original tenant and returns a validated organization GUID for rule ownership. |
| `Get-XdrTenantContext.ps1` line 32 | Returns the context object, checks conflicting tenant IDs and supports a 30-minute cache and forced refresh. |

Reusing the public getter for all three would introduce cache and connection preconditions into setup. Sharing only the path would leave those differences intact, but there is no evidence yet that a path constructor for one literal would repay the extra indirection. Preserve the shared HTTP implementation and test the three different contracts before revisiting this decision.

The two MDE setters are a stronger candidate for consolidation. Both construct the same boolean POST and must invalidate the same two views. Compare the exact payload and the displayed request before extraction. Keep confirmation and the decision to read back in each caller.

### Candidate for shared read handling

Compare `Get-XdrVulnerabilityManagementCertificates.ps1` lines 195–260 with `Get-XdrVulnerabilityManagementExtensions.ps1` lines 172–237 on main. Both check cache eligibility, distinguish a simple count from paged results, emit total information and publish complete collections. Both already call `Invoke-XdrPaginatedPortalRequest`. Assess reuse of `Invoke-XdrPortalRead` before adding any new pagination or cache abstraction. Keep certificate-only modes, route construction, labels and public error context in their commands.

The TVM owner must compare `-Top` versus full retrieval, warm count output, forced refresh, missing values, incomplete pages, late failures, 30-minute TTL and caller isolation. Start with `TvmExposurePagination.Tests.ps1`. Record this decision in the TVM slice. A change to cache behavior requires a separate review from relocating the existing pager.

## Completion evidence

For each reviewed item, record the actual consumers and call sites, owning responsibility, chosen disposition, concrete rationale, test or worker evidence and revision in the change record. Close a group only when all items have a decision or an explicit owner and remaining blocker. Review multi-consumer helpers for misplaced logic separately. The five additions in the draft demonstrate why that check matters.
