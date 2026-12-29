![](./images/xdrinternals-banner.jpg "XDRInternals")

# XDRInternals

Welcome to XDRInternals, the unofficial PowerShell module to interact with the Microsoft Defender XDR portal. For a short introduction on how to install the module and authenticate to the portal, please watch the video below :)

https://github.com/user-attachments/assets/e5ccd2fa-4af1-4b0f-b1ff-8870cb077a79

## Description

XDRInternals is a PowerShell module that provides direct access to the Microsoft Defender XDR portal APIs. It enables automation and scripting capabilities for managing and querying XDR resources including endpoints, identities, configurations, and advanced hunting queries.

## Disclaimer

This is an unofficial, community-driven project and is not affiliated with, endorsed by, or supported by Microsoft. This module interacts with undocumented APIs that may change without notice.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

USE AT YOUR OWN RISK. The authors and contributors are not responsible for any issues, data loss, or security implications that may arise from using this module.

## Key Features

### Caching Functionality

Many cmdlets in this module implement intelligent caching to improve performance and reduce API calls:

- Cached data is stored in memory with configurable Time-To-Live (TTL) values
- Default cache duration varies by cmdlet (typically 10-30 minutes)
- Use the `-Force` parameter on supported cmdlets to bypass cache and retrieve fresh data
- Cache keys are automatically generated based on query parameters to ensure accurate results

Example:
```powershell
# First call retrieves from API and caches the result
Get-XdrTenantContext

# Second call uses cached data (if within TTL)

# Force fresh retrieval
Get-XdrTenantContext -Force
```

See the [Defender portal reporting guide](docs/reporting.md) for report discovery, execution, and scope.

See the [export guide](docs/export-functions.md) for hosted Azure Data Explorer, the local Kusto emulator, and Microsoft Sentinel.

## Available Cmdlets

| Cmdlet | Description |
| --- | --- |
| Add-XdrIdentityDetectionExclusion                               | Adds detection-specific Defender for Identity IP host, subnet, domain, user, or computer exclusions. |
| Add-XdrIdentityGlobalExclusion                                  | Adds a global Defender for Identity IP host, subnet, domain, user, or computer exclusion. |
| Connect-XdrByBrowser                                            | Authenticates to Microsoft Defender XDR using an interactive browser sign-in. |
| Connect-XdrByCredential                                         | Authenticates to Microsoft Defender XDR using username, password, and optional TOTP MFA. |
| Connect-XdrByEstsCookie                                         | Establishes an authenticated session to the Microsoft Defender XDR portal. |
| Connect-XdrByPhoneSignIn                                        | Authenticates to Microsoft Defender XDR using Microsoft Authenticator phone sign-in. |
| Connect-XdrBySoftwarePasskey                                    | Authenticates to Microsoft Defender XDR using a software passkey. |
| Connect-XdrBySSO                                                | Authenticates to Microsoft Defender XDR using browser-based single sign-on. |
| Connect-XdrByTemporaryAccessPass                                | Authenticates to Microsoft Defender XDR using a Temporary Access Pass (TAP). |
| Connect-XdrEndpointDeviceLiveResponse                           | Opens a Live Response session to an endpoint device in Microsoft Defender XDR. |
| ConvertTo-XdrEncodedAdvancedHuntingQuery                        | Encodes an Advanced Hunting query for use in Microsoft Defender XDR. |
| Disconnect-XdrEndpointDeviceLiveResponse                        | Closes an active Live Response session in Microsoft Defender XDR. |
| Export-XdrActionsCenterHistory                                  | Exports Microsoft Defender XDR Action Center history to CSV. |
| Export-XdrAzureDataExplorer                                     | Exports pipeline data to Azure Data Explorer using queued ingestion. |
| Export-XdrCloudAppsActivityTimeline                             | Exports Microsoft Defender for Cloud Apps activity timeline data to NDJSON. |
| Export-XdrEndpointDeviceTimeline                                | Exports a Microsoft Defender XDR device timeline to NDJSON. |
| Export-XdrIdentityUserTimeline                                  | Exports a Microsoft Defender for Identity user timeline to NDJSON. |
| Export-XdrKustainer                                             | Exports pipeline data to a local Kusto emulator (Kustainer). |
| Export-XdrToSentinel                                            | Exports XDR data to a Microsoft Sentinel (Log Analytics) custom table. |
| Get-XdrActionsCenterHistory                                     | Retrieves historical actions from the Microsoft Defender XDR Action Center. |
| Get-XdrActionsCenterPending                                     | Retrieves pending actions from the Microsoft Defender XDR Action Center. |
| Get-XdrAdvancedHuntingDetectionRule                             | Retrieves one Advanced Hunting custom detection rule with its query and last run details. |
| Get-XdrAdvancedHuntingFunction                                  | Retrieves Advanced Hunting functions from Microsoft Defender XDR. |
| Get-XdrAdvancedHuntingTableSchema                               | Retrieves the Advanced Hunting table schema from Microsoft Defender XDR. |
| Get-XdrAdvancedHuntingUnifiedDetectionRules                     | Retrieves the Unified Detection Rules from Advanced Hunting. |
| Get-XdrAdvancedHuntingUserHistory                               | Retrieves Advanced Hunting user history from Microsoft Defender XDR. |
| Get-XdrAlert                                                    | Retrieves alerts from Microsoft Defender XDR. |
| Get-XdrAzureDataExplorerCluster                                 | Discovers accessible Azure Data Explorer clusters and databases. |
| Get-XdrAzureDataExplorerIngestionStatus                         | Gets the status of queued Azure Data Explorer ingestion operations. |
| Get-XdrCloudAppsActivityTimeline                                | Retrieves Microsoft Defender for Cloud Apps activity timeline data. |
| Get-XdrCloudAppsApp                                             | Retrieves app-focused Microsoft Defender for Cloud Apps data. |
| Get-XdrCloudAppsConfiguration                                   | Retrieves grouped Microsoft Defender for Cloud Apps configuration data. |
| Get-XdrCloudAppsDiscovery                                       | Retrieves Cloud Discovery data from Microsoft Defender for Cloud Apps. |
| Get-XdrCloudAppsGeneralSetting                                  | Retrieves general settings from Microsoft Defender for Cloud Apps (Cloud Apps). |
| Get-XdrCloudAppsGovernance                                      | Retrieves governance data from Microsoft Defender for Cloud Apps and App Governance. |
| Get-XdrCloudAppsPolicy                                          | Retrieves policies from Microsoft Defender for Cloud Apps. |
| Get-XdrConfigurationAccount                                     | Retrieves Microsoft Defender XDR Account settings. |
| Get-XdrConfigurationAdvancedFeatures                            | Retrieves advanced feature settings for the Microsoft Defender XDR service. |
| Get-XdrConfigurationAlertServiceSetting                         | Retrieves alert service settings from Microsoft Defender XDR. |
| Get-XdrConfigurationAlertTuning                                 | Retrieves alert tuning configuration from Microsoft Defender XDR. |
| Get-XdrConfigurationAssetRuleManagement                         | Retrieves asset rule management configuration from Microsoft Defender XDR. |
| Get-XdrConfigurationAttackDisruptionDeviceState                 | Retrieves the Defender XDR automated device containment setting. |
| Get-XdrConfigurationAttackDisruptionExclusion                   | Retrieves device and user exclusions from Microsoft Defender XDR automated attack disruption. |
| Get-XdrConfigurationCriticalAssetManagementClassification       | Retrieves critical asset management classification rules from Microsoft Defender XDR. |
| Get-XdrConfigurationCriticalAssetManagementClassificationSchema | Retrieves the schema for Critical Asset Management rules from Microsoft Defender XDR. |
| Get-XdrConfigurationIncidentNotification                        | Retrieves incident email notification rules from Microsoft Defender XDR. |
| Get-XdrConfigurationOAuthAppExclusion                           | Retrieves Microsoft Defender XDR automated response exclusions for OAuth apps. |
| Get-XdrConfigurationPreviewFeatures                             | Retrieves the configuration for Defender XDR Preview features. |
| Get-XdrConfigurationServiceAccountClassification                | Retrieves service account classification rules from Microsoft Defender XDR. |
| Get-XdrConfigurationUnifiedRBACPermission                       | Retrieves Unified RBAC permissions from Microsoft Defender XDR. |
| Get-XdrConfigurationUnifiedRBACPermittedScope                   | Retrieves permitted Unified RBAC scopes from Microsoft Defender XDR. |
| Get-XdrConfigurationUnifiedRBACRoleAssignment                   | Retrieves Unified RBAC role assignments for a role definition from Microsoft Defender XDR. |
| Get-XdrConfigurationUnifiedRBACRoleDefinition                   | Retrieves Unified RBAC role definitions from Microsoft Defender XDR. |
| Get-XdrConfigurationUnifiedRBACWorkload                         | Retrieves Unified RBAC workload configuration from Microsoft Defender XDR. |
| Get-XdrConfigurationUnifiedRBACWorkspace                        | Retrieves Unified RBAC workspaces from Microsoft Defender XDR. |
| Get-XdrConnectionStatus                                         | Reports local Defender portal connection and browser profile status. |
| Get-XdrDatalakeDatabase                                         | Retrieves databases from Microsoft Defender XDR datalake. |
| Get-XdrDatalakeTableSchema                                      | Retrieves database entities schema from Microsoft Defender XDR datalake. |
| Get-XdrEndpointAdvancedFeatures                                 | Retrieves comprehensive advanced features configuration for Microsoft Defender for Endpoint. |
| Get-XdrEndpointConfigurationAdvancedFeatures                    | Retrieves the advanced features configuration settings for Microsoft Defender for Endpoint. |
| Get-XdrEndpointConfigurationAttackDisruptionExclusion           | Retrieves device exclusions from automated attack disruption. |
| Get-XdrEndpointConfigurationAuthenticatedTelemetry              | Retrieves the Authenticated Telemetry status for Microsoft Defender for Endpoint. |
| Get-XdrEndpointConfigurationCustomCollectionModel               | Retrieves the available custom data collection platforms and tables for Defender for Endpoint. |
| Get-XdrEndpointConfigurationCustomCollectionRule                | Retrieves custom collection rules for Microsoft Defender for Endpoint. |
| Get-XdrEndpointConfigurationIntuneConnection                    | Retrieves the Intune connection status for Microsoft Defender for Endpoint. |
| Get-XdrEndpointConfigurationIsolationAllowRule                  | Retrieves Defender for Endpoint device isolation allow rules. |
| Get-XdrEndpointConfigurationLiveResponse                        | Retrieves the Live Response configuration settings for Microsoft Defender for Endpoint. |
| Get-XdrEndpointConfigurationPreviewFeature                      | Retrieves the preview features configuration for Microsoft Defender for Endpoint. |
| Get-XdrEndpointConfigurationPurviewSharing                      | Retrieves the Purview alert sharing configuration for Microsoft Defender for Endpoint. |
| Get-XdrEndpointDevice                                           | Retrieves endpoint devices from Microsoft Defender XDR. |
| Get-XdrEndpointDeviceActionResult                               | Gets device action results and download URIs from Microsoft Defender XDR. |
| Get-XdrEndpointDeviceControlReport                              | Retrieves Microsoft Defender for Endpoint Device Control report data. |
| Get-XdrEndpointDeviceLiveResponseLibrary                        | Retrieves the Live Response library files from Microsoft Defender XDR. |
| Get-XdrEndpointDeviceLiveResponseLibraryFile                    | Downloads a file from the Live Response library. |
| Get-XdrEndpointDeviceModel                                      | Retrieves all device models from Microsoft Defender for Endpoint. |
| Get-XdrEndpointDeviceOsVersionFriendlyName                      | Retrieves all OS version friendly names from Microsoft Defender for Endpoint. |
| Get-XdrEndpointDeviceRbacGroup                                  | Retrieves device groups for Defender for Endpoint. |
| Get-XdrEndpointDeviceRbacGroupScope                             | Retrieves all RBAC groups from Microsoft Defender for Endpoint. |
| Get-XdrEndpointDeviceSecurityPolicy                             | Lists endpoint security policy assignments for a Microsoft Defender device. |
| Get-XdrEndpointDeviceTag                                        | Retrieves all device tags from Microsoft Defender for Endpoint. |
| Get-XdrEndpointDeviceTimeline                                   | Retrieves the timeline of events for a specific device from Microsoft Defender XDR. |
| Get-XdrEndpointDeviceTotals                                     | Retrieves the device totals from Microsoft Defender XDR. |
| Get-XdrEndpointDeviceVendor                                     | Retrieves all device vendors from Microsoft Defender for Endpoint. |
| Get-XdrEndpointDeviceWindowsReleaseVersion                      | Retrieves all Windows release versions from Microsoft Defender for Endpoint. |
| Get-XdrEndpointIndicator                                        | Retrieves custom threat indicators or the internal indicator count and limit. |
| Get-XdrEndpointLicenseReport                                    | Retrieves license usage report for Microsoft Defender for Endpoint. |
| Get-XdrEndpointOnboardingActivator                              | Lists Defender for Endpoint Windows onboarding activator metadata. |
| Get-XdrEndpointOnboardingStatus                                 | Retrieves Defender for Endpoint onboarding status. |
| Get-XdrEndpointSecurityPolicy                                   | Lists endpoint security policies for a platform in Microsoft Defender XDR. |
| Get-XdrEndpointWebContentFilteringPolicy                        | Retrieves Defender for Endpoint web content filtering policies. |
| Get-XdrExposureManagementInitiative                             | Retrieves Exposure Management initiatives or a single initiative. |
| Get-XdrExposureManagementMetric                                 | Retrieves Exposure Management metrics. |
| Get-XdrExposureManagementRecommendations                        | Retrieves recommendations from Exposure Management. |
| Get-XdrIdentityAlertThreshold                                   | Retrieves alert threshold configuration for Microsoft Defender for Identity. |
| Get-XdrIdentityConfigurationDirectoryServiceAccount             | Retrieves directory service accounts for Microsoft Defender for Identity. |
| Get-XdrIdentityConfigurationRemediationActionAccount            | Retrieves the remediation action account configuration for Microsoft Defender for Identity. |
| Get-XdrIdentityDetectionExclusion                               | Retrieves Defender for Identity detections or their excluded entities. |
| Get-XdrIdentityDomainControllerCoverage                         | Retrieves domain controller coverage from Microsoft Defender for Identity. |
| Get-XdrIdentityExclusionEntity                                  | Lists users or computers available to the Defender for Identity exclusion picker. |
| Get-XdrIdentityGlobalExclusion                                  | Retrieves Defender for Identity global excluded entities. |
| Get-XdrIdentityIdentity                                         | Retrieves identities from Microsoft Defender for Identity. |
| Get-XdrIdentityOnboardingStatus                                 | Retrieves the onboarding status of Microsoft Defender for Identity. |
| Get-XdrIdentitySensor                                           | Retrieves Microsoft Defender for Identity sensors. |
| Get-XdrIdentityServiceAccount                                   | Retrieves service accounts from Microsoft Defender for Identity. |
| Get-XdrIdentityStatistic                                        | Retrieves aggregated identity statistics from Microsoft Defender for Identity. |
| Get-XdrIdentityUser                                             | Retrieves detailed user identity information from Microsoft Defender for Identity. |
| Get-XdrIdentityUserTimeline                                     | Retrieves the timeline of events for a specific user from Microsoft Defender for Identity. |
| Get-XdrIdentityWorkspaceHealthAlert                             | Retrieves Microsoft Defender for Identity workspace health alerts. |
| Get-XdrIncident                                                 | Retrieves incidents from Microsoft Defender XDR. |
| Get-XdrIncidentAssociatedAlert                                  | Retrieves alerts associated with a specific incident from Microsoft Defender XDR. |
| Get-XdrIncidentAuditHistory                                     | Retrieves audit history for a Microsoft Defender XDR incident. |
| Get-XdrIncidentCase                                             | Retrieves incident cases from Case Management in Microsoft Defender. |
| Get-XdrIncidentEvidence                                         | Retrieves evidence for a Microsoft Defender XDR incident. |
| Get-XdrMtoTenantList                                            | Retrieves the list of accessible tenants from Microsoft Defender XDR. |
| Get-XdrReport                                                   | Retrieves Microsoft Defender portal report data. |
| Get-XdrReportDefinition                                         | Lists Microsoft Defender portal report definitions and their availability. |
| Get-XdrSentinelConfigurationSetting                             | Retrieves a Microsoft Sentinel workspace service setting. |
| Get-XdrStreamingApiConfiguration                                | Retrieves Streaming API configuration from Microsoft Defender XDR. |
| Get-XdrSuppressionRule                                          | Retrieves alert suppression rules from Microsoft Defender XDR. |
| Get-XdrTenantContext                                            | Retrieves the tenant context information from Microsoft Defender XDR. |
| Get-XdrTenantWorkloadStatus                                     | Retrieves and evaluates the workload status from Microsoft Defender XDR tenant context. |
| Get-XdrThreatAnalyticsOutbreaks                                 | Retrieves threat analytics outbreaks from Microsoft Defender XDR. |
| Get-XdrVulnerabilityManagementAdvisories                        | Retrieves security advisories from Vulnerability Management. |
| Get-XdrVulnerabilityManagementAffectedDevice                    | Retrieves assets affected by a vulnerability from Vulnerability Management. |
| Get-XdrVulnerabilityManagementBaseline                          | Retrieves security baseline assessment data from Microsoft Defender XDR. |
| Get-XdrVulnerabilityManagementCertificates                      | Retrieves certificates from Vulnerability Management. |
| Get-XdrVulnerabilityManagementChangeEvents                      | Retrieves change events from Vulnerability Management. |
| Get-XdrVulnerabilityManagementDashboard                         | Retrieves Microsoft Defender Vulnerability Management dashboard analytics data. |
| Get-XdrVulnerabilityManagementDeviceExposure                    | Retrieves vulnerabilities affecting a specific device from Vulnerability Management. |
| Get-XdrVulnerabilityManagementExtensions                        | Retrieves browser extensions from Vulnerability Management. |
| Get-XdrVulnerabilityManagementProducts                          | Retrieves products from Vulnerability Management. |
| Get-XdrVulnerabilityManagementRemediationTasks                  | Retrieves remediation tasks from Vulnerability Management. |
| Get-XdrVulnerabilityManagementVulnerabilities                   | Retrieves vulnerabilities from Vulnerability Management. |
| Get-XdrXspmAttackPath                                           | Retrieves attack path data from Microsoft Defender XDR XSPM. |
| Get-XdrXspmChokePoint                                           | Retrieves choke point data from Microsoft Defender XDR XSPM. |
| Get-XdrXspmConnector                                            | Retrieves the Defender unified connector catalog. |
| Get-XdrXspmTopEntryPoint                                        | Retrieves top entry points from Microsoft Defender XDR XSPM attack paths. |
| Get-XdrXspmTopTarget                                            | Retrieves top targets from Microsoft Defender XDR XSPM attack paths. |
| Invoke-XdrAdvancedHunting                                       | Runs an Advanced Hunting query in the connected Microsoft Defender XDR tenant. |
| Invoke-XdrAzureDataExplorerQuery                                | Executes a KQL query or management command against an Azure Data Explorer cluster. |
| Invoke-XdrEndpointDeviceAction                                  | Invokes response actions on an endpoint device in Microsoft Defender XDR. |
| Invoke-XdrEndpointDeviceLiveResponseCommand                     | Sends a command to an active Live Response session in Microsoft Defender XDR. |
| Invoke-XdrEndpointDevicePolicySync                              | Forces a policy sync on an endpoint device in Microsoft Defender XDR. |
| Invoke-XdrHuntingQueryValidation                                | Validates an Advanced Hunting query for custom detection rules in Microsoft Defender XDR. |
| Invoke-XdrKustainerQuery                                        | Executes a KQL query or management command against Kustainer. |
| Invoke-XdrMtoAdvancedHunting                                    | Executes an Advanced Hunting query across multiple tenants in MTO (Multi-Tenant Organization). |
| Invoke-XdrRestMethod                                            | Invokes a REST API call to Microsoft Defender XDR with authenticated session. |
| Invoke-XdrXspmHuntingQuery                                      | Executes a hunting query against the Microsoft Defender XDR XSPM attack surface API. |
| Merge-XdrIncident                                               | Merges multiple incidents into a single incident in Microsoft Defender XDR. |
| Move-XdrAlertToIncident                                         | Moves alerts to a specific incident or creates a new one. |
| New-XdrAdvancedHuntingFunction                                  | Creates a new Advanced Hunting function in Microsoft Defender XDR. |
| New-XdrConfigurationAttackDisruptionDeviceTagExclusion          | Creates a Microsoft Defender XDR automatic attack disruption device-tag exclusion. |
| New-XdrConfigurationAttackDisruptionIpExclusion                 | Creates an IP exclusion for Microsoft Defender XDR automatic attack disruption. |
| New-XdrConfigurationAttackDisruptionUserExclusion               | Adds a specific user exclusion to Microsoft Defender XDR automatic attack disruption. |
| New-XdrConfigurationCriticalAssetManagementClassification       | Creates a new Critical Asset Management classification rule in Microsoft Defender XDR. |
| New-XdrConfigurationOAuthAppExclusion                           | Creates an automated response exclusion for a Microsoft OAuth app. |
| New-XdrConfigurationUnifiedRBACRoleAssignment                   | Creates a Unified RBAC role assignment in Microsoft Defender XDR. |
| New-XdrConfigurationUnifiedRBACRoleDefinition                   | Creates a Unified RBAC role definition in Microsoft Defender XDR. |
| New-XdrEndpointConfigurationCustomCollectionRule                | Creates a new custom collection rule for Microsoft Defender for Endpoint from a YAML file. |
| New-XdrEndpointConfigurationIsolationAllowRule                  | Creates one Defender for Endpoint device isolation allow rule. |
| New-XdrEndpointDeviceLiveResponseLibraryFile                    | Uploads a script file to the Live Response library. |
| New-XdrEndpointDeviceRbacGroup                                  | Creates a device group in Defender for Endpoint used for RBAC and policies. |
| New-XdrIdentityConfigurationRemediationActionAccount            | Registers a new remediation action account for Microsoft Defender for Identity. |
| Remove-XdrAdvancedHuntingFunction                               | Removes an Advanced Hunting function from Microsoft Defender XDR. |
| Remove-XdrConfigurationAttackDisruptionDeviceTagExclusion       | Removes a Microsoft Defender XDR automatic attack disruption device-tag exclusion. |
| Remove-XdrConfigurationAttackDisruptionIpExclusion              | Removes one Microsoft Defender XDR automatic attack disruption IP exclusion. |
| Remove-XdrConfigurationAttackDisruptionUserExclusion            | Removes a specific Microsoft Defender XDR automatic attack disruption user exclusion. |
| Remove-XdrConfigurationCriticalAssetManagementClassification    | Removes a Critical Asset Management classification rule from Microsoft Defender XDR. |
| Remove-XdrConfigurationOAuthAppExclusion                        | Removes a Microsoft Defender XDR OAuth app exclusion. |
| Remove-XdrConfigurationUnifiedRBACRoleAssignment                | Removes a Unified RBAC role assignment in Microsoft Defender XDR. |
| Remove-XdrConfigurationUnifiedRBACRoleDefinition                | Removes a Unified RBAC role definition in Microsoft Defender XDR. |
| Remove-XdrEndpointConfigurationIsolationAllowRule               | Removes one Defender for Endpoint device isolation allow rule. |
| Remove-XdrEndpointDeviceLiveResponseLibraryFile                 | Deletes a file from the Live Response library. |
| Remove-XdrEndpointDeviceRbacGroup                               | Removes a Defender for Endpoint device group. |
| Remove-XdrIdentityConfigurationRemediationActionAccount         | Removes a remediation action account from Microsoft Defender for Identity. |
| Remove-XdrIdentityDetectionExclusion                            | Removes detection-specific Defender for Identity IP host, subnet, domain, user, or computer exclusions. |
| Remove-XdrIdentityGlobalExclusion                               | Removes a global Defender for Identity IP host, subnet, domain, user, or computer exclusion. |
| Set-XdrAdvancedHuntingFunction                                  | Updates an existing Advanced Hunting function in Microsoft Defender XDR. |
| Set-XdrAzureDataExplorerConnection                              | Configures Azure Data Explorer connection settings for export cmdlets. |
| Set-XdrCloudAppsDiscoveredApp                                   | Updates a discovered app note in Microsoft Defender for Cloud Apps. |
| Set-XdrConfigurationAttackDisruptionDeviceTagExclusion          | Updates a Microsoft Defender XDR automatic attack disruption device-tag exclusion. |
| Set-XdrConfigurationCriticalAssetManagementClassification       | Updates critical asset management classification rule metadata in Microsoft Defender XDR. |
| Set-XdrConfigurationPreviewFeatures                             | Sets the configuration for Defender XDR Preview features. |
| Set-XdrConfigurationUnifiedRBACRoleAssignment                   | Updates a Unified RBAC role assignment in Microsoft Defender XDR. |
| Set-XdrConfigurationUnifiedRBACRoleDefinition                   | Updates a Unified RBAC role definition in Microsoft Defender XDR. |
| Set-XdrConnectionSettings                                       | Creates XDR connection settings using authentication cookies. |
| Set-XdrEndpointAdvancedFeatures                                 | Configures advanced features settings for Microsoft Defender for Endpoint. |
| Set-XdrEndpointConfigurationCustomCollectionRule                | Updates an existing custom collection rule for Microsoft Defender for Endpoint. |
| Set-XdrEndpointConfigurationIsolationAllowRule                  | Updates a Defender for Endpoint isolation allow rule. |
| Set-XdrEndpointDeviceAssetValue                                 | Sets the asset value on endpoint devices in Microsoft Defender XDR. |
| Set-XdrEndpointDeviceCriticalityLevel                           | Sets the criticality level on endpoint devices in Microsoft Defender XDR. |
| Set-XdrEndpointDeviceExclusionState                             | Sets the exclusion state on endpoint devices in Microsoft Defender XDR. |
| Set-XdrEndpointDeviceRbacGroup                                  | Updates Defender for Endpoint device groups. |
| Set-XdrEndpointDeviceTag                                        | Sets, adds, or removes user-defined tags on endpoint devices in Microsoft Defender XDR. |
| Set-XdrIdentityConfigurationRemediationActionAccount            | Configures the remediation action account type for Microsoft Defender for Identity. |
| Set-XdrKustainer                                                | Configures the local Kusto emulator connection used by Export-XdrKustainer. |
| Set-XdrSentinelConnection                                       | Configures the Sentinel (Log Analytics) workspace connection for data export. |
| Stop-XdrEndpointDeviceAction                                    | Cancels a pending device action in Microsoft Defender XDR. |
| Update-XdrConnectionSettings                                    | Updates XDR connection session cookies and authentication tokens. |

## Installation

### From the PowerShell Gallery

```powershell
# Install the module from the PowerShell Gallery
Install-Module XDRInternals

# Import the module
Import-Module XDRInternals
```

### From GitHub

```powershell
# Clone the repository
git clone https://github.com/MSCloudInternals/XDRInternals.git

# Import the module
Import-Module .\XDRInternals\XDRInternals.psd1
```

## Usage

For a local, investigation-only MCP integration, see [the read-only MCP server](mcp/README.md). It is optional and does not expose Defender actions or accept credentials as tool inputs.

### Connect to Microsoft Defender XDR

```powershell
# Connect to Microsoft Defender XDR using ESTSAUTH cookie
Connect-XdrByEstsCookie
```

```powershell
# Connect to Microsoft Defender XDR using an interactive browser sign-in
# Uses a dedicated secondary browser profile by default
# Useful for passkey/FIDO2 or Temporary Access Pass flows
Connect-XdrByBrowser -Username 'admin@contoso.com'
```

`Connect-XdrByBrowser` uses Chromium-compatible browser automation and cookie capture. On macOS, Microsoft Edge, Google Chrome, Brave, and Chromium are the supported browsers today. Safari is not currently supported by this flow.

On macOS and Linux, `Connect-XdrByBrowser` is still an interactive flow. Complete any prompts until Defender XDR finishes loading so the cmdlet can capture the final session cookies.

```powershell
# Connect to Microsoft Defender XDR using Windows/browser single sign-on
Connect-XdrBySSO
```

`Connect-XdrBySSO` is still a Windows-first flow, but it can also reuse existing Chromium browser session state on macOS and Linux when a supported browser profile already has the required sign-in state.

`Connect-XdrBySSO -Visible` is useful for validating or troubleshooting the flow because it lets you confirm the browser reached Defender XDR before the cmdlet captures the session cookies.

```powershell
# Connect to Microsoft Defender XDR using a Temporary Access Pass
$tap = ConvertTo-SecureString '+&YZuead' -AsPlainText -Force
Connect-XdrByTemporaryAccessPass -Username 'admin@contoso.com' -TemporaryAccessPass $tap -TenantId '8612f621-73ca-4c12-973c-0da732bc44c2'
```

```powershell
# Connect to Microsoft Defender XDR using Microsoft Authenticator phone sign-in
Connect-XdrByPhoneSignIn -Username 'admin@contoso.com'
```

Phone sign-in starts the Defender portal flow directly and shows the number returned by Entra ID when the service exposes it through the resume URL. Some tenants or accounts currently land in a `login.microsoft.com` passkey/native-bridge interstitial instead of inline `PhoneAppNotification`; in that case the cmdlet fails fast and `Connect-XdrByBrowser` remains the supported fallback.

Or alternatively:

```powershell
# Configure connection settings with SCC auth (XSRF token is obtained automatically)
Set-XdrConnectionSettings -SccAuth $sccauth
```

### Examples

```powershell
# Get tenant context
Get-XdrTenantContext

# Retrieve incidents
Get-XdrIncident -Status Active

# Get alerts associated with an incident
Get-XdrIncidentAssociatedAlert -IncidentId 12345

# Retrieve endpoint devices
Get-XdrEndpointDevice -PageSize 50

# Get all identities with automatic pagination
Get-XdrIdentityIdentity -All

# Get custom collection rules
Get-XdrEndpointConfigurationCustomCollectionRule

# Export custom collection rules to YAML
Get-XdrEndpointConfigurationCustomCollectionRule -Output YAML | Out-File "rules.yaml"

# Create a new custom collection rule from YAML
New-XdrEndpointConfigurationCustomCollectionRule -FilePath "C:\Rules\FileMonitoring.yaml"

# Update an existing rule from YAML
Set-XdrEndpointConfigurationCustomCollectionRule -FilePath "C:\Rules\UpdatedRule.yaml" -RuleId "guid"

# Update a rule using PSObject
$rule = Get-XdrEndpointConfigurationCustomCollectionRule | Where-Object { $_.ruleName -eq "My Rule" }
$rule.isEnabled = $false
Set-XdrEndpointConfigurationCustomCollectionRule -InputObject $rule

# Move alerts to an existing incident
Move-XdrAlertToIncident -AlertIds "alert1", "alert2" -TargetIncidentId 12345

# Move alerts to a new incident
Move-XdrAlertToIncident -AlertIds "alert1"

# Get attack paths from XSPM
Get-XdrXspmAttackPath -Top 50

# Retrieve all attack paths with automatic pagination
Get-XdrXspmAttackPath -All

# Get choke points (critical nodes in multiple attack paths)
Get-XdrXspmChokePoint

# Get top entry points and targets
Get-XdrXspmTopEntryPoint
Get-XdrXspmTopTarget

# Execute custom XSPM hunting queries
Invoke-XdrXspmHuntingQuery -Query "AttackPathsV2 | where RiskLevel == 'High'" -ScenarioName "CustomQuery"
```

#### Exclusion and isolation settings

The default collection reads emit one object per group, in the order shown below.
Each group carries an unmodified `Payload`, including successful empty arrays.
If a selected read fails, the command emits no groups.

| Command and mode | Group fields | Payload |
| --- | --- | --- |
| `Get-XdrEndpointConfigurationAttackDisruptionExclusion` | `Area` = `Device`, `Scope` = `IP`, `DeviceTag`, or `DefaultDeviceTag` | Native response with `Exclusions` or `DefaultIdentifiers` |
| `Get-XdrEndpointConfigurationIsolationAllowRule` | `OsPlatform` = `Windows` or `MacOs` | Rules array |
| `Get-XdrIdentityGlobalExclusion` | `Scope` = `Global`, `ExclusionType` = `User`, `Computer`, `DomainName`, or `Subnet` | Excluded entities array |
| `Get-XdrIdentityDetectionExclusion -DetectionName <name>` | `Scope` = `Detection`, `DetectionName`, `ExclusionType` in catalog order | Excluded entities array for each advertised type |

```powershell
Get-XdrEndpointConfigurationAttackDisruptionExclusion
Get-XdrEndpointConfigurationIsolationAllowRule
Get-XdrIdentityGlobalExclusion

# Browse the detection catalog without reading excluded entities
$catalog = @(Get-XdrIdentityDetectionExclusion)
$subnetDetections = @(Get-XdrIdentityDetectionExclusion -ExclusionType Subnet)

# Read all advertised exclusion types for one exact catalog name
if ($subnetDetections.Count -gt 0) {
    Get-XdrIdentityDetectionExclusion -DetectionName $subnetDetections[0].SecurityAlertTypeName
}
```

The no-argument identity detection command emits individual catalog entries with
`SecurityAlertTypeName` and `ExclusionTypes`. `-ListDetections` explicitly selects
the same mode, and either form accepts `-ExclusionType` to filter the catalog.
A detection that advertises no types returns zero groups when selected by name
alone. A name missing from the catalog or an explicit unsupported type produces
an error.

Explicit `-Type` returns the native device response directly. Explicit
`-OsPlatform`, global `-ExclusionType`, and detection `-DetectionName` together with
`-ExclusionType` emit individual records. An empty result emits nothing. Wrap the
command in `@(...)` if you need an array even when there are zero or one records.

```powershell
$deviceTags = Get-XdrEndpointConfigurationAttackDisruptionExclusion -Type DeviceTag
$windowsRules = Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows
$globalSubnets = Get-XdrIdentityGlobalExclusion -ExclusionType Subnet
if ($subnetDetections.Count -gt 0) {
    $detectionSubnets = Get-XdrIdentityDetectionExclusion -DetectionName $subnetDetections[0].SecurityAlertTypeName -ExclusionType Subnet
}
```

#### Cloud Apps

```powershell
# Get recent Cloud Apps activity with admin-friendly output
Get-XdrCloudAppsActivityTimeline -LastNDays 1

# Push harder for time-sensitive incident response while preserving completeness checks
Get-XdrCloudAppsActivityTimeline -LastNDays 7 -Aggressive -ExportPath ".\cloud-apps-activity.ndjson" -ExportFormat Ndjson

# Export a large, resumable activity timeline without retaining it in memory
Export-XdrCloudAppsActivityTimeline `
    -FromDate (Get-Date).ToUniversalTime().AddDays(-90) `
    -ToDate (Get-Date).ToUniversalTime() `
    -Path ".\cloud-apps-activity-90d.ndjson"

# Explore grouped app and discovery surfaces
Get-XdrCloudAppsApp -Type Discovered -Limit 50
Get-XdrCloudAppsDiscovery -ListStreams
Get-XdrCloudAppsConfiguration -Type DiscoveryStream

# Review governance and policy data
Get-XdrCloudAppsGovernance
Get-XdrCloudAppsPolicy -Type OAuth -Metadata
Get-XdrCloudAppsPolicy -All -Name '*Security*'
```

`Get-XdrCloudAppsPolicy -Name` searches one page by default (20 policies).
With `-All`, the command starts at `-Skip` and follows `hasNext` using `-Limit`
as the page size. It caches the complete list separately before matching names.
Use `-Force` to refresh it. Missing or repeated IDs, invalid paging responses,
or more than 500 requests cause an error without returning partial results.

`Export-XdrCloudAppsActivityTimeline` writes six-hour recent or archived parts with up to
eight concurrent workers. It uses timestamp-keyset pagination because the activity APIs
cap pages at 250 records. Dense recent timestamps are further paginated by creation time;
dense archived timestamps use bounded, stable-ID-validated offset sweeps because the
archived API does not expose creation time as a filter. The exporter checks byte counts,
line counts and SHA-256 hashes for each completed part and the merged output.
It retries incomplete or missing windows. Preserve mismatched files and choose a new
path. Publication uses an atomic rename. With `-Force`, an existing final export
remains available until its replacement is complete. Reuse the exact UTC bounds and filters to resume.
Choose a new path for older draft manifests or unrecognized sidecars. Keep the
destination private to one export and one tenant throughout collection and resume.

The Cloud Apps count API is used as a consistency signal, but it is not an exact snapshot
of the activity list. A shortfall restarts the affected window once with a fresh request
context. Persistent count differences are recorded in the result and manifest as
`CountDelta`, while the exporter preserves the complete unique payload returned by the
list API. Exact repeated payloads are suppressed at pagination boundaries. Normal keyset
pagination retains records that reuse identifiers but differ in content; archived dense
timestamp recovery requires stable activity IDs to verify convergence.

#### Azure Data Explorer export

Export XDR data directly to Azure Data Explorer for long-term investigation and custom analytics. The cmdlet supports two modes: **typed source routing** (recommended) which automatically creates well-structured tables, and **manual table** mode for custom schemas.

##### Authentication

`Export-XdrAzureDataExplorer` requires a separate Azure Data Explorer token -- this is independent of your XDR portal session. The token is acquired automatically using the following priority:

| Method | When available |
| --- | --- |
| Explicit token | `-AccessToken` on `Set-XdrAzureDataExplorerConnection` |
| ESTS CLI bridge | `Connect-XdrByCredential`, `Connect-XdrByBrowser`, `Connect-XdrBySoftwarePasskey`, `Connect-XdrByPhoneSignIn`, or `Connect-XdrByTemporaryAccessPass` (captures ESTS cookies) |
| Az.Accounts | `Connect-AzAccount` is active |
| Azure CLI | `az login` session exists |
| Managed identity | Running on Azure with IMDS |

> **Important:** `Connect-XdrBySSO` and `Set-XdrConnection` (with raw sccauth/xsrf tokens) do **not** capture ESTS cookies, so the module cannot self-bridge Azure tokens from that session alone. When using these methods, ensure you have an active `Connect-AzAccount` or `az login` session, use managed identity, or provide an explicit `-AccessToken`.

##### Discover clusters and databases

If your authenticated Azure context can access the target ADX resources, you can discover cluster and database details directly:

```powershell
# Enumerate all visible ADX clusters
Get-XdrAzureDataExplorerCluster

# Include databases to find a ready-to-use connection target
Get-XdrAzureDataExplorerCluster -IncludeDatabases

# In automation, fail instead of prompting if the discovery result is ambiguous
Set-XdrAzureDataExplorerConnection -ClusterName 'nm-test-cluster' -DatabaseName 'Investigations' -NonInteractive

# Use -AccessToken only when you are configuring an explicit cluster/database connection
Set-XdrAzureDataExplorerConnection -ClusterUri 'https://mycluster.westeurope.kusto.windows.net' -Database 'Investigations' -AccessToken $token
```

##### Typed source routing

Use `-Source` to automatically route events into purpose-built typed tables with promoted columns:

```powershell
# Configure the target ADX cluster once per session
Set-XdrAzureDataExplorerConnection `
    -ClusterUri 'https://mycluster.westeurope.kusto.windows.net' `
    -Database 'Investigations'

# Device timeline
Get-XdrEndpointDeviceTimeline -DeviceId $deviceId -LastNDays 7 |
    Export-XdrAzureDataExplorer -Source DeviceTimeline -WaitForIngestion -Verbose

# Identity timeline
Get-XdrIdentityUserTimeline -Upn 'user@contoso.com' -LastNDays 7 |
    Export-XdrAzureDataExplorer -Source IdentityTimeline -Verbose

# Cloud Apps activity timeline
Get-XdrCloudAppsActivityTimeline -LastNDays 1 |
    Export-XdrAzureDataExplorer -Source CloudAppsActivityTimeline -Verbose

# Standalone sources
Get-XdrAlert | Export-XdrAzureDataExplorer -Source Alert
Get-XdrIncident | Export-XdrAzureDataExplorer -Source Incident
Get-XdrEndpointDevice | Export-XdrAzureDataExplorer -Source Device
```

Typed tables created automatically:

| Source | Tables |
| --- | --- |
| DeviceTimeline | `XDRDeviceTimelineProcessEvents`, `XDRDeviceTimelineFileEvents`, `XDRDeviceTimelineNetworkEvents`, `XDRDeviceTimelineRegistryEvents`, `XDRDeviceTimelineLogonEvents`, `XDRDeviceTimelineAlertEvents`, `XDRDeviceTimelineOtherEvents` |
| IdentityTimeline | `XDRIdentityTimelineCloudAppEvents`, `XDRIdentityTimelineSignInEvents`, `XDRIdentityTimelineAlerts`, `XDRIdentityTimelineOtherEvents` |
| CloudAppsActivityTimeline | `XDRCloudAppsActivityTimeline` |
| Alert | `XDRAlerts` |
| Incident | `XDRIncidents` |
| Device | `XDRDevices` |
| AdvancedHunting | `XDRAdvancedHuntingResults` |

Identity timeline events with `SourceTable` values `MDI` or `SentinelAnomaly`, and other identity events without dedicated profiles, go to `XDRIdentityTimelineOtherEvents`. Its `Event` column retains the original record. Supply `-Source IdentityTimeline -TableName <table>` to choose a different fallback destination.

Every typed table includes an `Event` dynamic column containing the complete original event, so no data is lost even when specific columns aren't promoted.

##### Manual table mode

For custom schemas or ad-hoc exports, specify a table name directly:

```powershell
Get-XdrEndpointDeviceTimeline -DeviceId $deviceId -LastNDays 7 |
    Export-XdrAzureDataExplorer -TableName 'DeviceTimeline'

# Track ingestion and wait for completion
Get-XdrEndpointDeviceTimeline -DeviceId $deviceId -LastNDays 7 |
    Export-XdrAzureDataExplorer -TableName 'DeviceTimeline' -WaitForIngestion -Verbose

# Check status of a tracked operation
Get-XdrAzureDataExplorerIngestionStatus -TableName 'DeviceTimeline' -OperationId 'op-id' -Details
```

##### Notes

- Uses queued ingestion -- uploads are asynchronous and data may take a few minutes to become queryable.
- Batches already submitted to queued ingestion cannot be rolled back if a later batch or pipeline stage fails.
- Pipeline cancellation closes local writers and removes unsubmitted staging files unless `-KeepTempFiles` is used.
- Payload files are gzip-compressed before upload unless `-DisableCompression` is specified.
- Long-running exports automatically refresh the queued-ingestion storage configuration before SAS expiry.
- Prefer `-TrackIngestion` only when you need operation IDs for troubleshooting.
#### Live Response

```powershell
# Open an interactive Live Response shell
Connect-XdrEndpointDeviceLiveResponse -DeviceId $deviceId

# Create one or more non-interactive sessions for automation
$sessions = Get-XdrEndpointDevice -MachineSearchPrefix sml |
	Select-Object -First 2 |
	Connect-XdrEndpointDeviceLiveResponse -NonInteractive

# Run a command and get PowerShell-native row output for common table responses
$sessions |
	Invoke-XdrEndpointDeviceLiveResponseCommand -Command 'processes' -ExpandTableOutput |
	Select-Object DeviceName, Name, Pid, MemoryKB

# Keep the original API wrapper object instead of expanding table rows
$sessions[0] |
	Invoke-XdrEndpointDeviceLiveResponseCommand -Command 'drivers -name cdd.dll' -RawCommandResult

# Disconnect sessions through the pipeline
$sessions | Disconnect-XdrEndpointDeviceLiveResponse
```

Notes:

- `Connect-XdrEndpointDeviceLiveResponse -NonInteractive` accepts pipeline input from `Get-XdrEndpointDevice` and supports `-NoStatusTable` when connecting to multiple devices.
- `Invoke-XdrEndpointDeviceLiveResponseCommand` expands common table outputs such as `processes`, `services`, `drivers`, `connections`, `dir`, and `persistence` into typed row objects by default. Use `-RawCommandResult` to keep the original API response shape, or `-IncludeCommandResult` together with `-ExpandTableOutput` to emit both forms.
- `Disconnect-XdrEndpointDeviceLiveResponse` accepts session objects or raw session IDs from the pipeline.
## Contributing

Include generated cmdlet documentation in the same PR as its source changes. Repair it with one command:

```powershell
./build/Sync-CmdletDocumentation.ps1
```

Use PowerShell Core **7.6.x** (`pwsh`) for generation and verification. The canonical CI environment is the `ubuntu-24.04` hosted image with its preinstalled PowerShell; verification enforces the supported major/minor version and reports the actual patch, OS, and runner image version. Validation has exercised hosted PowerShell 7.6.6 and local Windows PowerShell Core 7.6.9. Image and patch updates are observable rather than frozen; they must continue to pass byte-for-byte output verification. CI installs no generation runtime.

Commit the README cmdlet table, manifest `FunctionsToExport`, and both browser `CmdletApiMapping.json` copies together with the feature. The generator preserves surrounding prose and manifest metadata/version. Both mapping copies are persisted inputs; reconcile intentional differences between them before generation. Do not delete them to regenerate: retained mappings for surviving cmdlets may contain information that cannot be inferred from source.

After committing generated outputs, run `./build/Test-CmdletDocumentationSync.ps1`. It runs actual generation in a temporary directory and compares all four files without changing the working tree. It rejects dirty, missing, or untracked outputs. `-WhatIf` previews generator actions; it is not verification. The required `validate` job verifies every PR, including internal catalog and generated-only changes. A passing check proves a generation fixed point; mapping semantics still need review.

## License

See LICENSE file for details.
