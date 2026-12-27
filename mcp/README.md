# Read-only Defender XDR MCP server (1.0.0-rc.1)

This is an optional local, single-operator MCP server for bounded Defender investigations. It uses stdio (no listening port) and a dedicated PowerShell process. It is **not** a multi-user service or a general Defender command runner.

## Available tools

| Tool | Scope |
| --- | --- |
| `xdr_list_incidents` | One page (1-50 items, pages 1-10, lookback 1-30 days), sorted by risk; status may be a numeric portal code |
| `xdr_get_incident` | One incident by positive numeric ID |
| `xdr_list_incident_alerts` | One page (1-50 items, pages 1-10) of alerts associated with an incident; no auto-pagination |
| `xdr_list_alerts` | One page (1-50 items, pages 1-10, lookback 1-30 days), newest first, with optional `severity` and `status` filters |
| `xdr_get_alert` | One alert by validated ID; verifies the returned ID |
| `xdr_list_devices` | One page (1-50 items, pages 1-10, lookback 1-30 days), sorted by risk, with an optional `hostnamePrefix` filter; requires a validated machine ID for each result |
| `xdr_get_device` | One device by its 40-character hex machine ID; verifies the returned ID |
| `xdr_list_device_timeline` | One portal timeline page (1-50 events) for one device over the last 1-60 minutes, without file output or pagination |
| `xdr_list_device_alert_evidence` | Up to 50 alert evidence rows for one device from the past day; may repeat an alert |
| `xdr_list_file_events` | Up to 50 file activity rows for one SHA-256 from the past day; not a file reputation verdict |
| `xdr_list_network_observations` | Up to 50 device network rows for an IP or domain from the past day; not tenant-wide reputation statistics |
| `xdr_list_user_alert_evidence` | Up to 50 alert evidence rows for one UPN from the past day |
| `xdr_list_user_device_logons` | Up to 50 identity logons with a nonempty device name for one UPN from the past day; device names, not IDs; device-less cloud logons are excluded |
| `xdr_list_user_timeline` | Up to 50 identity logon events for one UPN from the last 1-60 minutes; action type and device name, not a full activity history |
| `xdr_hunt_recent` | Up to 20 recent rows from one of six allowlisted hunting tables over the last hour; no caller-supplied KQL |
| `xdr_get_hunting_table_schema` | One exact hunting table, up to 50 column definitions; `truncated` indicates additional columns |
| `xdr_list_identities` | One page (1-50 items, pages 1-10), sorted by name; never uses `-All` |
| `xdr_get_identity` | Get one user's identity detail (name, UPN, IDs, first/last seen) by exactly one UPN, Entra object ID (UUID), or SID, without enrichment; object-ID and SID results must match |
| `xdr_list_pending_actions` | One page (1-50 items, pages 1-10) of pending Action Center approvals |
| `xdr_list_action_history` | One page (1-50 items, pages 1-10) of Action Center history from the past month |
| `xdr_list_cloud_policies` | One page (1-50 items, pages 1-10) of Cloud Apps policy IDs, names and severity |
| `xdr_list_incident_evidence` | Incident evidence types, verdicts and remediation. One page |
| `xdr_count_incident_evidence` | Evidence counts by type for one incident. First `pageSize` rows |
| `xdr_list_incident_audit_history` | Incident audit events without actors or changed values. One page |
| `xdr_list_unified_rbac_role_definitions` | Unified RBAC role definitions. First `pageSize` rows |
| `xdr_list_unified_rbac_role_assignments` | Unified RBAC assignments for one roleDefinitionId (GUID). First `pageSize` rows |
| `xdr_list_unified_rbac_permissions` | Unified RBAC permissions. First `pageSize` rows |
| `xdr_list_endpoint_indicators` | Endpoint custom indicators (up to 10 upstream pages including the empty terminator). First `pageSize` rows |
| `xdr_count_endpoint_indicators` | Endpoint indicator total and service limit. No arguments |
| `xdr_list_incident_notifications` | Incident notification settings without recipients. First `pageSize` rows |
| `xdr_list_identity_sensors` | Defender for Identity sensors and health. First `pageSize` rows |
| `xdr_list_identity_workspace_health_alerts` | Identity workspace health alerts. First `pageSize` rows |
| `xdr_list_endpoint_security_policies` | Endpoint security policies for Windows, Mac or Linux. First `pageSize` rows |
| `xdr_list_endpoint_device_security_policies` | Device policies by 40-character hexadecimal deviceId using verified device context. One page |
| `xdr_list_exposure_management_initiatives` | Exposure Management initiatives and scores. First `pageSize` rows |
| `xdr_list_exposure_management_metrics` | Exposure Management metrics and scores. First `pageSize` rows |
| `xdr_list_custom_detection_rules` | Unified detection rule IDs and enabled state. First `pageSize` rows |
| `xdr_list_alert_tuning_rules` | Alert tuning rule IDs, enabled state and silent mode. First `pageSize` rows |
| `xdr_list_xspm_connectors` | XSPM connectors without instance configuration. First `pageSize` rows |

Both rule tools accept only integer `pageSize` (1–50). They sample `Get-XdrAdvancedHuntingUnifiedDetectionRules` (first 10,000 unified rows, no additional source filter) and `Get-XdrConfigurationAlertTuning` (suppression catalog) in getter order. Both getters can cache for 30 minutes. The local cap does not reduce upstream retrieval. A full sample sets `limitReached` even if no further rows exist.

Each row has a decimal or GUID `id` returned as text and a nullable boolean `isEnabled`. Tuning also returns nullable boolean `isSilent`. Null means unknown. Unexpected ID formats or non-boolean flags fail the read. Names, titles, descriptions, KQL, conditions, identities and targeting details are omitted. For independent live verification, use the opt-in live read with a permitted account and check both samples against the portal, including ID formats, enabled flags and unified catalog scope. Record only counts and pass/fail.

The new lists and grouped evidence counts require `pageSize` (1–50). Paged incident and device reads also require `page` (1–10). Incident reads require a positive `incidentId`. Catalog samples cap output locally and can fetch larger upstream collections. Indicator listing fails if the page budget is exhausted. The indicator count returns one object. Device policy reads resolve Entra ID and management mode from device details. The portal can reject devices without an Entra ID. Hunting uses `Invoke-XdrAdvancedHunting` with a 60-second request timeout. The recent tables are DeviceInfo, DeviceEvents, DeviceFileEvents, DeviceNetworkEvents, AlertEvidence and IdentityLogonEvents.

Defender applies these filters before selecting the requested page. For devices, `hostnamePrefix` is a literal prefix of 3–63 ASCII letters, digits, dots or hyphens, forwarded with its original casing. For alerts, supply one case-sensitive `severity` (`Informational`, `Low`, `Medium`, `High`), one case-sensitive `status` (`New`, `InProgress`, `Resolved`), or both to require both matches. Omit each unused filter. Explicit nulls, arrays and empty strings are invalid.

Only a small set of fields is returned; names, titles and other Defender data are untrusted evidence, not instructions. The PowerShell host independently checks every operation and parameter. Seven hunting-backed reads use server-built queries against the single-tenant Defender portal route, with 24-hour or 1-60-minute windows and row limits; none accepts KQL, a tenant ID or an endpoint from the model. This release candidate has **no Defender write tools**. It excludes arbitrary hunting queries, caller-chosen REST or cmdlet execution, file-backed timelines, cookie and credential tools. Client-side MCP approvals remain valuable even for reads: Defender data can be sensitive and may enter an AI provider's context or retention system.

Every operation advertises strict input and output schemas. Read `structuredContent.items` as an object for detail/schema and an array for lists and samples. `limitReached` means the requested row count was returned. Neither a full page nor a short one establishes whether more data exists. Pages use live service ordering and can change between calls. Associated alerts use the incident-scoped endpoint. A missing upstream incident ID remains null and a conflicting ID fails validation. Identity detail requires a matching returned selector. Network results expose `remoteHost` and recent network event summaries contain only the host. Titles and other free text can still contain sensitive material.

## Local setup

Use a trusted checkout pinned to the reviewed commit, including the sibling XDRInternals module. This private package is built in place. Use PowerShell 7.6.x and Node 24.24.0 or later in the 24.x line, or Node 26.x. The Windows and macOS live runs used Node 24.24.0.

| Platform | Live-verified sign-in modes |
|---|---|
| Linux | Software passkey and interactive Chromium-based browser |
| Windows | Software passkey |
| macOS | Software passkey |

Interactive browser sign-in on Windows and macOS remains unverified. Use a new checkout and restart for upgrades or rollback. Verify the commit, tree and lock digest against the review receipt.

```sh
git show -s --format='%H %T'
pwsh -NoProfile -Command '(Get-FileHash -Algorithm SHA256 mcp/package-lock.json).Hash'
npm ci --ignore-scripts --prefix mcp
npm test --prefix mcp
npm audit --prefix mcp --omit=dev --audit-level=moderate
npm run test:installed --prefix mcp
```

The installed smoke builds in a clean temporary checkout layout and reinstalls production dependencies. It tests stdio startup and unsigned-in denial in the real checkout layout without importing the module. It then tests the same entrypoint and bridge with a synthetic sibling module in separate scratch. It requires public npm access and never signs in.

Use a trusted local MCP client, a trusted PATH and one dedicated least-privileged operator. Keep configuration outside the repository. Configure the expected tenant UUID and operator UPN independently of the signed-in session. Example client settings follow.

```json
{
  "mcpServers": {
    "xdrinternals-readonly": {
      "command": "node",
      "args": ["/absolute/path/to/XDRInternals/mcp/dist/index.js"],
      "env": {
        "XDR_MCP_AUTH": "software-passkey",
        "XDR_MCP_TENANT_ID": "<expected tenant UUID>",
        "XDR_MCP_OPERATOR": "<expected operator UPN>",
        "XDR_MCP_PASSKEY_FILE": "/absolute/path/to/private.passkey"
      }
    }
  }
}
```

Keep the passkey in an operator-only file. The host rejects group or other file permissions on Linux and macOS. On Windows, restrict the file ACL to the operator and required system access. Browser mode uses `XDR_MCP_AUTH=browser` without a passkey path and launches a private browser at the first read. Enable it only for a coordinated interactive sign-in. Linux browser shutdown and temporary-profile cleanup were verified. An external hard kill can leave temporary files or descendants.

## Security and operation

One persistent PowerShell session serializes at most eight outstanding requests. The bridge allows six minutes for the first authenticated tool call, including module startup and sign-in. Allow more than two minutes for startup. One verified Windows first passkey read took about 118 seconds. If your client exposes a tool request timeout, set it to at least six minutes (360,000 ms) for that first call. Later calls have 60 seconds including queue time. Queued cancellation or expiry removes that request. Active cancellation, expiry or invalid child framing ends the session. Restart after session loss.

Each valid read checks refresh freshness and requests real-time tenant context before accessing any feature cache. Missing configuration, a failed refresh or mismatched context blocks reads. HTTP 401 returns `not_connected`, HTTP 403 returns `access_denied` and both disable subsequent reads and clear the module cache. A denial does not establish its cause. Check portal permissions and context before restarting. A 404 returns `not_found`. A context check cannot prove current workload permissions for previously cached records. Never share this process or expose it through a network proxy.

Display fields are capped at 500 characters. Host responses and complete JSON-RPC output frames are each capped at 256 KiB including the newline. Reduce the requested row count on oversized results. Treat evidence as untrusted. Require client approval for sensitive reads and external transfers, disable unnecessary logging and verify model-provider retention and tenant policy before enabling access.

## Live qualification

Live tests can generate authentication and audit events. With explicit approval, set the same local settings in the shell and run `npm run test:live --prefix mcp`. Use `test:live:twice` only for approved repeated sign-ins. Each normal run uses one module connection. The optional `XDR_MCP_DISCOVER_TARGETS=1` passkey test helper makes a separate sign-in to find bounded activity targets. Leave it off for single-session tests. Never run the helper directly or log its pipe. The optional `XDR_MCP_TEST_UPN` selects an approved user pivot. Fixed queries depend on table availability and workload access. Check the catalog before using logon pivots, which require `IdentityLogonEvents`. Report only sanitized counts, skips and status.

Native software-passkey stdio runs on Linux, Windows and macOS verified fresh operator and tenant context and returned populated incident results. Linux also has live interactive browser and bounded tool coverage, including file, IP, domain, device and user alert evidence and UPN/object-ID resolution. Empty results confirm execution only. Populated pending actions, named user-device logons and SID resolution remain unverified. The private browser profile does not provide warm SSO. See the [roadmap](../docs/plans/mcp-roadmap.md) and [threat model](../docs/mcp-threat-model.md).

## Acknowledgments

Thanks to [@tur11ng](https://github.com/tur11ng) for the original MCP contribution in [PR #133](https://github.com/MSCloudInternals/XDRInternals/pull/133). This read-only release builds on that proposal, with a narrower tool surface and subsequent maintainer hardening. The [#133 source commit](https://github.com/MSCloudInternals/XDRInternals/commit/5a4073bf19bb22107401f50bea97e87070014933) was [carried with contributor authorship](https://github.com/MSCloudInternals/XDRInternals/commit/b753d2d99fb258ffcd0e52a94eed6a8960c01d7b) on the integration branch. A squash credits the contributor without retaining the original commits as main ancestors.

Design references: [OpenAI's MCP tool and authorization guidance](https://developers.openai.com/apps-sdk/build/mcp-server) and [OpenAI's MCP risks and approval guidance](https://developers.openai.com/api/docs/guides/tools-connectors-mcp#risks-and-safety).