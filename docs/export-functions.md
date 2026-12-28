# Export functions

XDRInternals can export pipeline data to hosted Azure Data Explorer, a local Kusto emulator (Kustainer), or a Microsoft Sentinel custom table. The two Kusto exporters support typed source routing and raw-table mode, but their ingestion transports have different performance and reliability characteristics.

## Choose a Kusto target

| Consideration | Azure Data Explorer queued | Kustainer inline |
| --- | --- | --- |
| Use | Hosted ingestion and tracking | Local development and tests |
| Submission | Blob upload followed by queued ingestion | Synchronous Kusto inline-management command |
| Authentication | Azure Data Explorer bearer token | The local emulator accepts unauthenticated requests |
| Request size | Service and blob limits | Serialized UTF-8 body bound by MaxBatchSizeMB |
| Failure handling | Hosted operation tracking and wait support | Each batch needs a successful extent receipt |

Both exporters route events to typed tables or keep the complete event in an `Event:dynamic` column. Their transports and bootstrap behavior are separate. The local exporter validates the current schema and mapping before it writes, creates confirmed-missing objects, and leaves incompatible existing objects in place.

## Microsoft Sentinel export

`Export-XdrToSentinel` sends PowerShell objects to a Log Analytics custom table through the HTTP Data Collector API. It is independent of the Kusto table profiles used by the Azure Data Explorer and Kustainer exporters.

Configure the workspace and export pipeline data:

```powershell
Set-XdrSentinelConnection `
    -WorkspaceId '12345678-abcd-1234-abcd-123456789012' `
    -SharedKey $sharedKey

Get-XdrAlert |
    Export-XdrToSentinel `
        -LogType XdrAlerts `
        -TimestampField CreationTime
```

The destination table is named `<LogType>_CL`. `-BatchSize` controls the number of records in each request and defaults to 500; lower it for unusually wide records because the current exporter doesn't separately roll over batches by serialized byte size. `-PassThru` returns the original input objects to the pipeline.

The exporter currently uses the legacy workspace-ID/shared-key HTTP Data Collector transport. `Set-XdrSentinelConnection -DceEndpoint` stores a Data Collection Endpoint for other module workflows but doesn't change `Export-XdrToSentinel` transport behavior. Moving this exporter to the Logs Ingestion API and DCR/DCE model is separate future work.

## Azure Data Explorer export

Export XDR data directly to Azure Data Explorer for long-term investigation and custom analytics. The cmdlet supports two modes: typed source routing, which automatically creates well-structured tables, and manual table mode for custom schemas.

### Authentication

`Export-XdrAzureDataExplorer` requires a separate Azure Data Explorer token. This is independent of the XDR portal session. The token is acquired automatically using the following priority:

| Method | When available |
| --- | --- |
| Explicit token | `-AccessToken` on `Set-XdrAzureDataExplorerConnection` |
| ESTS CLI bridge | `Connect-XdrByCredential`, `Connect-XdrByBrowser`, `Connect-XdrBySoftwarePasskey`, `Connect-XdrByPhoneSignIn`, or `Connect-XdrByTemporaryAccessPass` |
| Az.Accounts | `Connect-AzAccount` is active |
| Azure CLI | An `az login` session exists |
| Managed identity | Running on Azure with IMDS |

> [!IMPORTANT]
> `Connect-XdrBySSO` and `Set-XdrConnection` with raw `sccauth` and XSRF tokens do not capture ESTS cookies. When using these methods, ensure you have an active `Connect-AzAccount` or `az login` session, use managed identity, or provide an explicit `-AccessToken`.

### Discover clusters and databases

If the authenticated Azure context can access the target resources, discover cluster and database details directly:

```powershell
Get-XdrAzureDataExplorerCluster
Get-XdrAzureDataExplorerCluster -IncludeDatabases

Set-XdrAzureDataExplorerConnection `
    -ClusterName 'nm-test-cluster' `
    -DatabaseName 'Investigations' `
    -NonInteractive

Set-XdrAzureDataExplorerConnection `
    -ClusterUri 'https://mycluster.westeurope.kusto.windows.net' `
    -Database 'Investigations' `
    -AccessToken $token
```

### Typed source routing

Use `-Source` to route events into purpose-built typed tables with promoted columns:

```powershell
Set-XdrAzureDataExplorerConnection `
    -ClusterUri 'https://mycluster.westeurope.kusto.windows.net' `
    -Database 'Investigations'

Get-XdrEndpointDeviceTimeline -DeviceId $deviceId -LastNDays 7 |
    Export-XdrAzureDataExplorer -Source DeviceTimeline -WaitForIngestion -Verbose

Get-XdrIdentityUserTimeline -Upn 'user@contoso.com' -LastNDays 7 |
    Export-XdrAzureDataExplorer -Source IdentityTimeline -Verbose

Get-XdrCloudAppsActivityTimeline -LastNDays 1 |
    Export-XdrAzureDataExplorer -Source CloudAppsActivityTimeline -Verbose

Get-XdrAlert | Export-XdrAzureDataExplorer -Source Alert
Get-XdrIncident | Export-XdrAzureDataExplorer -Source Incident
Get-XdrEndpointDevice | Export-XdrAzureDataExplorer -Source Device
```

Typed tables created automatically:

| Source | Tables |
| --- | --- |
| DeviceTimeline | `XDRDeviceTimelineProcessEvents`, `XDRDeviceTimelineFileEvents`, `XDRDeviceTimelineNetworkEvents`, `XDRDeviceTimelineRegistryEvents`, `XDRDeviceTimelineLogonEvents`, `XDRDeviceTimelineAlertEvents`, `XDRDeviceTimelineOtherEvents` |
| IdentityTimeline | `XDRIdentityTimelineCloudAppEvents`, `XDRIdentityTimelineSignInEvents`, `XDRIdentityTimelineAlerts` |
| CloudAppsActivityTimeline | `XDRCloudAppsActivityTimeline` |
| Alert | `XDRAlerts` |
| Incident | `XDRIncidents` |
| Device | `XDRDevices` |
| AdvancedHunting | `XDRAdvancedHuntingResults` |

Every typed table includes an `Event` dynamic column containing the complete original event, so fields that aren't promoted remain available.

With `-Source IdentityTimeline`, unmatched records go to `XDRIdentityTimelineOtherEvents` by default. Use `-TableName` to choose a different raw fallback. Azure Data Explorer exports now reject any typed XDR table name as a fallback so raw and typed rows cannot share an ingestion mapping.

### Manual table mode

For custom schemas or ad-hoc exports, specify a table name directly:

```powershell
Get-XdrEndpointDeviceTimeline -DeviceId $deviceId -LastNDays 7 |
    Export-XdrAzureDataExplorer -TableName DeviceTimeline

Get-XdrEndpointDeviceTimeline -DeviceId $deviceId -LastNDays 7 |
    Export-XdrAzureDataExplorer -TableName DeviceTimeline -WaitForIngestion -Verbose

Get-XdrAzureDataExplorerIngestionStatus `
    -TableName DeviceTimeline `
    -OperationId $operationId `
    -Details
```

### Operational notes

- Queued ingestion is asynchronous and data may take several minutes to become queryable.
- Batches already submitted to queued ingestion cannot be rolled back if a later batch or pipeline stage fails.
- Pipeline cancellation closes local writers and removes unsubmitted staging files unless `-KeepTempFiles` is used.
- Payload files are gzip-compressed before upload unless `-DisableCompression` is specified.
- Long-running exports refresh the queued-ingestion storage configuration before its SAS expires.
- Prefer `-TrackIngestion` only when operation IDs are needed for troubleshooting.

## Kusto emulator (Kustainer) export

`Export-XdrKustainer` targets the local Kusto emulator without changing the hosted Azure Data Explorer export path. Start Kustainer with its HTTP port bound to loopback, following the [Microsoft installation guide](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-install):

```bash
docker run -e ACCEPT_EULA=Y -m 4G -d -p 127.0.0.1:8080:8080 -t mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest
```

Kustainer does not authenticate callers. Keep the local port bound to `127.0.0.1` before exporting telemetry. Remote access requires a deliberately secured network or an access-controlled proxy; TLS alone does not authenticate callers. A localhost client URL does not restrict the server listener. Use a current Docker Engine and verify that the published `HostIp` is `127.0.0.1`; see [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/) for platform and routing limits.

The client accepts literal loopback HTTP or HTTPS endpoints. It rejects remote origins, credentials embedded in URLs, proxy environment routes, and redirects. Use a loopback-bound authenticated tunnel if you work from another host. Kustainer uses the management endpoint for inline ingestion. Microsoft lists streaming and managed ingestion as unsupported in the emulator. [Kusto emulator limitations](https://learn.microsoft.com/en-us/azure/data-explorer/kusto-emulator-overview)

The emulator mapping for `XDRCloudAppsActivityTimeline` converts the source's Unix-millisecond `timestamp` to UTC `datetime` in `Date`. Hosted Azure Data Explorer uses its existing `date` mapping. `Timestamp` retains that original numeric source value for fidelity, and `Event` retains the complete activity object.

The default emulator database is commonly named `NetDefaultDB`. Confirm the databases before exporting:

```powershell
$body = @{ csl = '.show databases' } | ConvertTo-Json
Invoke-RestMethod -Method Post -ContentType 'application/json' -Body $body `
    -Uri 'http://localhost:8080/v1/rest/mgmt'
```

Configure Kustainer and export a device timeline into typed tables:

```powershell
Set-XdrKustainer -ClusterUri 'http://localhost:8080' -Database 'NetDefaultDB'

Get-XdrEndpointDeviceTimeline -DeviceId $deviceId |
    Export-XdrKustainer -Source DeviceTimeline -Verbose
```

For an ad-hoc raw table with one `Event:dynamic` column, replace `-Source DeviceTimeline` with `-TableName DeviceTimeline`.

With `-Source IdentityTimeline`, events without a typed profile retain their full record in the `Event` column of `XDRIdentityTimelineOtherEvents`. Use `-TableName` to choose a different fallback. An unmatched event without a fallback stops the export.

### Inline request sizing

The default maximum is 100 MiB. `MaxBatchSizeMB` accepts fractional values from 0.0625 through 256 MiB and applies to the serialized UTF-8 request, including framing and JSON escaping. This is a client limit. A single record that cannot fit is rejected before its batch is sent.

A failed or ambiguous inline response stops the export. Current and earlier confirmed counts are reported where available. Check the affected table before resending because a lost response can follow a committed extent. Use `-KeepTempFiles` when local staged data is needed for deliberate recovery.

### Querying Kustainer

Query the configured emulator with PowerShell-native results:

```powershell
Invoke-XdrKustainerQuery `
    -Query 'XDRCloudAppsActivityTimeline | summarize Events=count() by AppName'

Invoke-XdrKustainerQuery -Query '.show tables'
```

Regular queries raise an error before returning rows when Kusto reports a partial failure or cancellation, including truncated results. Use `-Raw` to retain the complete Kusto REST response envelope for a successful query. `-ClusterUri` and `-Database` can also be supplied directly without first calling `Set-XdrKustainer`.

### Local deployment boundaries

A local HTTPS proxy can protect the transport. The proxy needs its own access controls. Ingestion from a server-mounted file is a separate Kusto operation and requires a mount configured by the operator. [Install and configure the Kusto emulator](https://learn.microsoft.com/en-us/azure/data-explorer/kusto-emulator-install)


## Endpoint device timeline NDJSON export

`Export-XdrEndpointDeviceTimeline` exports large Defender for Endpoint device timelines (up to 180 days) to newline-delimited JSON (`.ndjson`) with bounded memory, resumable chunk manifests, and atomic publication:

```powershell
$from = [datetime]::Parse('2026-12-01T00:00:00Z')
$to   = [datetime]::Parse('2026-12-08T00:00:00Z')

Export-XdrEndpointDeviceTimeline `
    -DeviceId $deviceId `
    -FromDate $from `
    -ToDate $to `
    -Path '.\device-timeline-7d.ndjson'
```

- **Resumable & atomic:** Completed time windows are written as SHA-256 verified `.ndjson` parts under `<Path>.parts` and tracked in `<Path>.manifest.json`. Re-running with the same explicit UTC bounds resumes completed windows; unowned `.parts` directories and `.partial` sidecars are preserved and rejected (a standalone `<Path>.manifest.json` with no `.parts` or `.partial` sidecars is replaced when `-Force` is specified). `-Force` keeps any existing destination intact until the validated replacement is published and re-verifies destination authorization right before the final move.
- **Exact-tick tied-timestamp recovery:** Whenever the Defender `Prev` cursor steps strictly past a page's oldest timestamp (`T_tail - 1 tick`), the worker performs a `[T_tail, T_tail]` 100-nanosecond point-query to reconcile the full multiset at `T_tail` and recover cut-off events with bounded `O(tied events + pages)` memory per worker, failing closed if more than 1,000 events occur at a single 100-nanosecond tick or if the probe cannot reconcile emitted events.
- **Server-side filters & tuning:** Supports `-MachineDnsName` (exact match), `-LastNDays`, `-IncludeSentinelEvents`, `-SkipIdentityEvents`, `-SkipMdiOnlyEvents`, `-MarkedEventsOnly`, `-EventsGroups`, `-DataTypes`, `-SourceProviders`, `-DoNotUseCache`, `-ForceUseCache`, `-PageSize`, `-ChunkHours`, and `-ThrottleLimit`.
- **PowerShell version:** Requires PowerShell 7.1 or later at runtime; `Import-Module` remains compatible with Windows PowerShell 5.1.
