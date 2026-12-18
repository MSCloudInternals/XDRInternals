# Defender portal reporting

`Get-XdrReportDefinition` discovers report operations offline. `Get-XdrReport` makes a cataloged read through the current Defender portal session. `Get-XdrEndpointDeviceControlReport` retrieves Device Control summary, policies, and freshness.

```powershell
Get-XdrReportDefinition | Select-Object Name, Family, Availability, Source
Get-XdrReportDefinition -Family Email -Name '*.Summary'
Get-XdrReport -Name 'DeviceHealth.healthStatus'
Get-XdrReport -Name 'VulnerableDevices.severityLevel' -FromDate (Get-Date).AddDays(-7)
Get-XdrReport -Name 'AttackSurfaceReduction.AsrDetections' -Top 100 -All
Get-XdrReport -Name 'WebContentFiltering.CategoryLookup' -Body @{ Url = 'https://www.microsoft.com' }
Get-XdrReport -Name 'Cloud.CoverageByPlan' -Top 100
Get-XdrReport -Name 'WebThreat.urls' -Parameters @{ id = '<id-from-WebThreat.allDomains>' }
```

Definitions include the historical request template, provenance, availability, and reason. `HistoricalRead` identifies a cataloged reporting read. `RequiresTarget` identifies drilldowns that need an identifier from the parent report. `Unavailable` identifies the four historical on-demand Defender for Identity downloads. The named command refuses those actions before sign-in or filesystem access. XDRay also withholds replay for those download routes. The separate Identity validation and password posture metadata reads do not fetch report files.

Date-based operations default to 30 days ending at the latest half-hour boundary. Relative reports use `LookbackInDays`. The dedicated Device Control summary defaults to 180 days. Report identifiers, source discriminators, and the authenticated tenant remain bound to the selected operation. `Parameters` accepts the supported scalar overrides, and `Body` accepts the selected read template with its report-specific shape and fixed fields intact.

The module preserves report envelopes and top-level array cardinality, including empty and singleton arrays. `-All` follows up to 100 verified GET pages for same-path OData links carrying the exact next numeric offset and preserving fixed query fields, or Device Control continuation headers. Use an explicit subsequent read for Data Insights watermark operations. Failed or incomplete responses are excluded from cache. Cache keys include the authenticated session, effective requesting scope, URI, body, method, and paging mode with a 30-minute lifetime. `-Force` bypasses the selected key.

ASR detection responses can include an unsupported relative continuation marker. The first-page exception accepts an unencoded relative marker with no dot segments or surrounding whitespace. On a fully shaped, counted first page that fills the requested page size, the default read clears the marker, reports that more rows exist, and leaves the page uncached. `-All` refuses that marker before a subsequent request. For a complete bounded result, narrow the date range or choose a supported page size large enough for the count, then verify the returned row count.

ASR rule configuration reads all visible rule states by default. Use `Parameters` to select rules by GUID. Supply multiple GUIDs as a single comma-separated string. The command trims spaces around each GUID.

```powershell
Get-XdrReport -Name 'AttackSurfaceReductionConfiguration.configurationstates'
Get-XdrReport -Name 'AttackSurfaceReductionConfiguration.configurationstates' -Parameters @{
    asrRuleIds = '56a863a9-875e-4185-98a7-b882c64b5ce5,9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'
}
```

## Historical and current evidence

The original [PR #143](https://github.com/MSCloudInternals/XDRInternals/pull/143) contains 183 catalog operations across 18 families and 128 method/path pairs. These operations include data reads, schemas, report definitions, availability checks, and query helpers. The historical sweep had 180 successful and six unavailable cases across 183 catalog operations and three dedicated Device Control modes. The unavailable cases were the four Identity files whose availability checks returned `NoResults` and two Web Threat drilldowns without an eligible domain result.

The reporting source is Nathan McNulty’s [substantive commit](https://github.com/MSCloudInternals/XDRInternals/commit/4a0392c5b2209475c953e6600052dfff32482c9b). This successor preserves the current main connection refresh and documentation workflow.

| Family | Operations | Surface |
|---|---:|---|
| UnifiedSecurity | 18 | Unified security summary, trends, coverage, incidents, email, disruption |
| Hunting | 3 | Query quota, resource usage, user history |
| DeviceHealth | 3 | Device health, platform, version |
| AntivirusHealth | 5 | Signature, engine, platform, scan, mode |
| VulnerableDevices | 4 | Severity, exploit availability, age, operating system |
| MonthlySecurity | 4 | Monthly summary providers |
| WebThreat | 5 | Summary, health, domains, URLs, exposed machines |
| WebContentFiltering | 5 | Categories, domains, machines, URL-category lookup |
| Firewall | 31 | Inbound/outbound/app blocks, rankings, hunting queries |
| DeviceControl | 5 | Summary, policies, freshness, event detail, hunting query |
| AttackSurfaceReduction | 3 | Detections, trend, top files |
| AttackSurfaceReductionConfiguration | 2 | Machine and rule configuration states |
| Email | 29 | Threat protection, ZAP, Safe Links, malware, spoofing, compromised users, latency, mailflow, submissions, downloadable-report and schedule lists |
| CloudApps | 3 | Exported-report metadata/list and discovery snapshot list |
| Identity | 14 | Password posture definitions/lists and four legacy report validations/exports |
| Cloud | 44 | Catalogs/definitions/schema, alerts, coverage, compliance, remediation, CVEs, recommendations, asset/workload counts, secure score tables and workload/category trends, CSPM aggregations |
| AttackSimulation | 4 | Repeat offenders, training completion/efficacy, user coverage |
| EndpointLicense | 1 | Endpoint SKU usage |

### Coverage boundaries

- Cloud report queries preserve their separate dashboard, item, schema, and metric routes. The original Cloud results used the approved connection's default scope. Native subscription and environment selectors require separate evidence.
- The Defender Mailflow status summary and the Exchange admin center have different surfaces. Microsoft documents the Exchange mail flow move. External administration is outside this module’s reporting transport. [Email security reports](https://learn.microsoft.com/en-us/defender-office-365/reports-email-security)
- The existing report and schedule lists are reporting reads. Creating or scheduling jobs, deleting jobs, and downloading a generated job file require separate contracts. Microsoft documents Identity report download as on-demand generation. [Defender for Identity report management](https://learn.microsoft.com/en-us/defender-for-identity/reports)
- Microsoft documents product and read permissions for Unified security summary and an entitled service for the Defender Experts XDR report. A missing link in either lab leaves that surface unverified. [Unified security summary](https://learn.microsoft.com/en-us/defender-xdr/security-summary-report) · [Defender Experts reporting](https://learn.microsoft.com/en-us/defender-xdr/defender-experts/defender-experts-mdr-reports)

## Current native coverage

Fresh native Defender context checks matched each approved operator and tenant for ShareMyLabs and Lab2. The observations below record report requests triggered by normal navigation. HTTP 200 on a document, report definition or scalar envelope does not establish a populated report.

| Family | ShareMyLabs and Lab2 native disposition |
|---|---|
| UnifiedSecurity | Microsoft documents **General > Unified security summary** and the 90- and 30-day views. A visible matching control or report request was unconfirmed in the bounded lab passes. |
| Hunting | Query quota, resource usage and history remain historical reads. Firewall query helpers use a different route. |
| DeviceHealth | The Endpoints navigation category was visible. Machine health platform/version contract was unconfirmed in the bounded passes. |
| AntivirusHealth | Historical antivirus health report operations. No current report-specific collection was confirmed. |
| VulnerableDevices | Historical severity, exploit, age and OS views. No current report-specific collection was confirmed. |
| MonthlySecurity | Historical provider operations. No current report-specific collection was confirmed. |
| WebThreat | Summary GET returned HTTP 200 with an object of counters. Health GET returned HTTP 200 with an empty data array and a lookback query. The two URL/machine drilldowns still require a verified target from the domain list. |
| WebContentFiltering | ShareMyLabs TopParentCategories GET returned HTTP 200 with five category entries. Distinct `lookBackInDays` and `includeActivityChange` query forms were observed. Other drilldowns remain historical. |
| Firewall | ShareMyLabs inbound block summary GET returned HTTP 200 and 30 series items. Its hunting helper returned HTTP 200 with shape unverified. Other directions and rankings remain historical. |
| DeviceControl | The Device control label was visible. Current summary, policy and freshness response shapes were unconfirmed. |
| AttackSurfaceReduction | Both normal Detections tabs loaded. ShareMyLabs detection GET returned HTTP 200, 81 rows with declared count 81 and an empty terminal link. ShareMyLabs trend GET returned 26 rows. Lab2 detection and trend arrays were empty in the gap pass. Top-files remains historical. Configuration uses a separate route. |
| AttackSurfaceReductionConfiguration | ShareMyLabs GET returned HTTP 200 with totals and per-rule arrays. Lab2 returned HTTP 204 with no body in a bounded pass. Both default and `asrRuleIds` variants were observed. |
| Email | Direct Spoof detections and Top malware definition GETs returned HTTP 200 in both labs with data-source metadata. The ShareMyLabs Top malware summary POST included explicit date and category fields and returned an empty results array. Threat protection status, Submissions and Compromised users were visited through the supported UI. A document or definition response establishes only that surface. |
| CloudApps | The historical custom-report/export metadata and discovery snapshot routes remain cataloged. Current existing files, targets and row data were unconfirmed. |
| Identity | The Identities navigation category was visible. No approved existing populated file was available. On-demand generation and scheduling were excluded, and passwords-exposed content was left unopened. Historical availability validation and password posture metadata remain separate reads. |
| Cloud | The Cloud security category was visible. Dashboard, item, schema and metric responses for specific environment/subscription selections were unconfirmed. Historical qualification used the default connection scope. The successor adds no environment or horizontal-scope replay. |
| AttackSimulation | Both documented report pages loaded HTTP 200 with Training efficacy, User coverage, Training completion, and Repeat offenders cards. Chart transport and row data were unconfirmed in the bounded pass. |
| EndpointLicense | Historical Endpoint SKU usage read. Current data and eligibility were unconfirmed. |

### Web Content Filtering query verification

In a verified ShareMyLabs browser session, direct 30-day Top Parent Categories GETs with the flag omitted, set to `false`, and set to `true` each returned HTTP 200 and five entries. The returned rows differed across the sampled forms. The cmdlet sends the requested form and returns the service payload.

Direct CategoryReports, DomainReports, and MachineList GETs with omitted and explicitly empty `rbacGroupIds` returned matching populated arrays on each route. Single and comma-separated selections using existing device groups returned HTTP 200 and empty arrays in the sampled scope. A nonnumeric selector returned HTTP 500 on all three routes. These calls verified empty filtered results in that scope.

### Other visible and documented surfaces

- **Email list and job surfaces**. Manage schedules returned HTTP 200 and an empty list in both labs. Reports for download showed an empty list in ShareMyLabs. The Lab2 page rendered, with no verified list response shape. No existing eligible file was available for validation.
- **Mail flow**. The direct Defender Mailflow status summary document returned HTTP 200 in both labs, with no populated data verified. Microsoft separately documents that Exchange mail flow reports moved to the Exchange admin center. That external link was outside the inventory. [Microsoft Learn email reporting](https://learn.microsoft.com/en-us/defender-office-365/reports-email-security)
- **Spoof and date behavior**. Definition metadata establishes the report controls, not populated events. Microsoft documents UTC filters and a three- to four-day data lag, so recent empty or unverified results alone do not establish unavailability. [Microsoft Learn email reporting](https://learn.microsoft.com/en-us/defender-office-365/reports-email-security)
- **General and Defender Experts**. Unified security summary requires product access and report read permissions. Defender Experts XDR is a service-specific report. Neither lab established an actionable Experts report or its entitlement. Absence of a control gives no evidence of retirement. [Unified security summary](https://learn.microsoft.com/en-us/defender-xdr/security-summary-report) · [Defender Experts reports](https://learn.microsoft.com/en-us/defender-xdr/defender-experts/defender-experts-mdr-reports)

[Microsoft Learn documents the ASR report and its Detections tab](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-report) and [the Attack Simulation reporting views](https://learn.microsoft.com/en-us/defender-office-365/attack-simulation-training-insights).

The catalog exposes 183 definitions and 179 executable reads. Historical testing covered 186 cases, including repeated coverage through the three dedicated Device Control modes. The native observations above are a bounded recheck of the displayed surfaces.

## Validation

```powershell
./tests/pester.ps1 -Include @('EndpointReports.Tests.ps1', 'Sync-CmdletDocumentation.Tests.ps1')
```

```bash
node --test tests/browser/*.test.js tests/build/ReportMapping.Tests.js
```

The optional `tests/Invoke-XdrReportValidation.ps1` requires an approved software-passkey binding, expected principal and tenant, and exact report names. It emits success or failure and structural metadata. Cache behavior is covered by mocked transport tests that count actual request invocations. Regenerate Chromium and Firefox mappings with `./build/Sync-CmdletDocumentation.ps1`.
