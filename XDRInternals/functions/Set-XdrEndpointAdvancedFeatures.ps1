function Set-XdrEndpointAdvancedFeatures {
    <#
    .SYNOPSIS
        Configures advanced features settings for Microsoft Defender for Endpoint.

    .DESCRIPTION
        Sets advanced features configuration for Microsoft Defender for Endpoint.
        This function updates various advanced features across different configuration endpoints.

    .PARAMETER EnableEDRInBlockMode
        Enable EDR in block mode.

    .PARAMETER EnableMicrosoftDefenderAntivirusInAuditMode
        Enable Microsoft Defender Antivirus in audit mode.

    .PARAMETER DeviceDiscovery
        Enable device discovery.

    .PARAMETER HidePotentialDuplicateDeviceRecords
        Hide potential duplicate device records.

    .PARAMETER AllowOrBlockFile
        Enable allow or block file feature.

    .PARAMETER SkypeForBusinessIntegration
        Enable Skype for Business integration.

    .PARAMETER ShowUserDetails
        Show user details.

    .PARAMETER MicrosoftDefenderForIdentityIntegration
        Enable Microsoft Defender for Identity integration.

    .PARAMETER AutomaticallyResolveAlerts
        Automatically resolve alerts.

    .PARAMETER MicrosoftDefenderForCloudApps
        Enable Microsoft Defender for Cloud Apps integration.

    .PARAMETER AzureInformationProtection
        Enable Azure Information Protection integration.

    .PARAMETER TamperProtection
        Enable tamper protection.

    .PARAMETER CustomNetworkIndicators
        Enable custom network indicators.

    .PARAMETER WebContentFiltering
        Enable web content filtering.

    .PARAMETER MicrosoftEndpointDLP
        Enable Microsoft Endpoint DLP.

    .PARAMETER DownloadQuarantinedFiles
        Enable download of quarantined files.

    .PARAMETER RestrictCorrelationToWithinScopedDeviceGroups
        Restrict correlation to within scoped device groups.

    .PARAMETER ExcludeDevices
        Enable exclude devices feature.

    .PARAMETER ActiveIncidentResponse
        Enable Active Incident Response (DART).

    .PARAMETER AggregatedReporting
        Enable aggregated reporting.

    .PARAMETER AllowRestrictedSecurityOperationsDuringOnboarding
        Allows security operations to be restricted when creating Windows onboarding packages.
        Changing this setting does not modify already deployed packages.

    .PARAMETER LowFidelityEnrichmentEnabled
        Low fidelity enrichment enabled.

    .PARAMETER IsolationExclusionRules
        Enable isolation exclusion rules.

    .PARAMETER DefaultToStreamlinedConnectivityWhenOnboardingDevicesInDefenderPortal
        Default to streamlined connectivity when onboarding devices.

    .PARAMETER ApplyStreamlinedConnectivitySettingsToDevicesManagedByIntuneAndDefenderForCloud
        Apply streamlined connectivity settings to devices managed by Intune and Defender for Cloud.

    .PARAMETER PreviewFeatures
        Enable preview features.

    .PARAMETER PurviewSharing
        Enable Purview alert sharing.

    .PARAMETER MicrosoftIntuneConnection
        Enable Microsoft Intune connection to share onboarding information and threat levels.

    .PARAMETER AuthenticatedTelemetry
        Enable authenticated telemetry to prevent spoofing telemetry into your dashboard.

    .PARAMETER LiveResponse
        Enable Live Response.

    .PARAMETER LiveResponseForServers
        Enable Live Response for servers.

    .PARAMETER LiveResponseUnsignedScriptExecution
        Enable unsigned script execution in Live Response.

    .PARAMETER WhatIf
        Shows what would happen if the command runs. The command is not run.

    .PARAMETER Confirm
        Prompts for confirmation before making changes.

    .EXAMPLE
        Set-XdrEndpointAdvancedFeatures -EnableEDRInBlockMode $true
        Enables EDR in block mode.

    .EXAMPLE
        Set-XdrEndpointAdvancedFeatures -PreviewFeatures $true -WhatIf
        Shows what would happen when enabling preview features without actually making the change.

    .EXAMPLE
        Set-XdrEndpointAdvancedFeatures -LiveResponse $true -LiveResponseForServers $true
        Enables Live Response for both workstations and servers.

    .EXAMPLE
        Set-XdrEndpointAdvancedFeatures -MicrosoftIntuneConnection $true
        Enables the Microsoft Intune connection.

    .EXAMPLE
        Set-XdrEndpointAdvancedFeatures -AuthenticatedTelemetry $true
        Enables authenticated telemetry.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '')]
    [CmdletBinding(SupportsShouldProcess)]
    param (
        # Advanced Features parameters
        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$EnableEDRInBlockMode,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$EnableMicrosoftDefenderAntivirusInAuditMode,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$DeviceDiscovery,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$HidePotentialDuplicateDeviceRecords,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$AllowOrBlockFile,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$SkypeForBusinessIntegration,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$ShowUserDetails,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$MicrosoftDefenderForIdentityIntegration,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$AutomaticallyResolveAlerts,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$MicrosoftDefenderForCloudApps,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$AzureInformationProtection,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$TamperProtection,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$CustomNetworkIndicators,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$WebContentFiltering,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$MicrosoftEndpointDLP,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$DownloadQuarantinedFiles,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$RestrictCorrelationToWithinScopedDeviceGroups,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$ExcludeDevices,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$ActiveIncidentResponse,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$AggregatedReporting,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$LowFidelityEnrichmentEnabled,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$IsolationExclusionRules,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$DefaultToStreamlinedConnectivityWhenOnboardingDevicesInDefenderPortal,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$ApplyStreamlinedConnectivitySettingsToDevicesManagedByIntuneAndDefenderForCloud,

        # Preview Features parameters
        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$PreviewFeatures,

        # Purview Sharing parameter
        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$PurviewSharing,

        # Intune Connection parameter
        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$MicrosoftIntuneConnection,

        # Authenticated Telemetry parameter
        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$AuthenticatedTelemetry,

        # Live Response parameters
        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$LiveResponse,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$LiveResponseForServers,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$LiveResponseUnsignedScriptExecution,

        [Parameter(ValueFromPipelineByPropertyName)]
        [bool]$AllowRestrictedSecurityOperationsDuringOnboarding
    )

    begin {
        $explicitParameters = [System.Collections.Generic.HashSet[string]]::new(
            [string[]]$PSBoundParameters.get_Keys(), [StringComparer]::OrdinalIgnoreCase
        )
        Update-XdrConnectionSettings
        $settingsSession = $script:session
        $settingsHeaders = $script:headers
        $settingsTenant = if ($settingsHeaders) { $settingsHeaders['x-tid'] }
        $settingsTenantHeader = if ($settingsHeaders) { $settingsHeaders['tenant-id'] }
        $checkSettingsConnection = {
            $currentTenant = if ($script:headers) { $script:headers['x-tid'] }
            $currentTenantHeader = if ($script:headers) { $script:headers['tenant-id'] }
            if (-not [object]::ReferenceEquals($settingsSession, $script:session) -or
                -not [object]::ReferenceEquals($settingsHeaders, $script:headers) -or
                $settingsTenant -ne $currentTenant -or $settingsTenantHeader -ne $currentTenantHeader) {
                throw 'The XDR connection changed. Start a new invocation on the intended connection.'
            }
        }
    }

    process {
        # Bound parameter keys from previous pipeline records can persist even after their values reset.
        $activeParameters = [System.Collections.Generic.HashSet[string]]::new($explicitParameters, [StringComparer]::OrdinalIgnoreCase)
        if ($null -ne $_) {
            $recordProperties = $_.PSObject.Properties
            foreach ($key in $PSBoundParameters.get_Keys()) {
                if ($recordProperties[$key]) {
                    $null = $activeParameters.Add($key)
                }
            }
        }

        # Determine which settings need to be updated based on provided parameters
        $advancedFeaturesParams = @(
            'EnableEDRInBlockMode', 'EnableMicrosoftDefenderAntivirusInAuditMode', 'DeviceDiscovery',
            'HidePotentialDuplicateDeviceRecords', 'AllowOrBlockFile', 'SkypeForBusinessIntegration',
            'ShowUserDetails', 'MicrosoftDefenderForIdentityIntegration', 'AutomaticallyResolveAlerts',
            'MicrosoftDefenderForCloudApps', 'AzureInformationProtection', 'TamperProtection',
            'CustomNetworkIndicators', 'WebContentFiltering', 'MicrosoftEndpointDLP',
            'DownloadQuarantinedFiles', 'RestrictCorrelationToWithinScopedDeviceGroups', 'ExcludeDevices',
            'ActiveIncidentResponse', 'AggregatedReporting', 'AllowRestrictedSecurityOperationsDuringOnboarding',
            'LowFidelityEnrichmentEnabled', 'IsolationExclusionRules',
            'DefaultToStreamlinedConnectivityWhenOnboardingDevicesInDefenderPortal',
            'ApplyStreamlinedConnectivitySettingsToDevicesManagedByIntuneAndDefenderForCloud'
        )

        $liveResponseParams = @('LiveResponse', 'LiveResponseForServers', 'LiveResponseUnsignedScriptExecution')
        $previewFeaturesParams = @('PreviewFeatures')
        $purviewSharingParams = @('PurviewSharing')
        $intuneConnectionParams = @('MicrosoftIntuneConnection')
        $authenticatedTelemetryParams = @('AuthenticatedTelemetry')

        # Check if any advanced features parameters were provided
        $hasAdvancedFeatures = $advancedFeaturesParams | Where-Object { $activeParameters.Contains($_) }
        $hasLiveResponse = $liveResponseParams | Where-Object { $activeParameters.Contains($_) }
        $hasPreviewFeatures = $previewFeaturesParams | Where-Object { $activeParameters.Contains($_) }
        $hasPurviewSharing = $purviewSharingParams | Where-Object { $activeParameters.Contains($_) }
        $hasIntuneConnection = $intuneConnectionParams | Where-Object { $activeParameters.Contains($_) }
        $hasAuthenticatedTelemetry = $authenticatedTelemetryParams | Where-Object { $activeParameters.Contains($_) }

        # Update Advanced Features
        if ($hasAdvancedFeatures -and ($WhatIfPreference -or $PSCmdlet.ShouldProcess("Advanced Features Configuration", "Update"))) {
            Write-Verbose "Updating Advanced Features configuration"

            # Get current configuration
            & $checkSettingsConnection
            $currentConfig = Get-XdrEndpointFeatureConfiguration -Area AdvancedFeatures
            if ($null -eq $currentConfig) {
                throw 'Defender did not return Advanced Features settings.'
            }

            # Update only the properties that were specified
            if ($activeParameters.Contains('EnableEDRInBlockMode')) {
                $currentConfig.EnableWdavPassiveModeRemediation = $EnableEDRInBlockMode
            }
            if ($activeParameters.Contains('EnableMicrosoftDefenderAntivirusInAuditMode')) {
                $currentConfig.EnableWdavAuditMode = $EnableMicrosoftDefenderAntivirusInAuditMode
            }
            if ($activeParameters.Contains('DeviceDiscovery')) {
                $currentConfig.MagellanOptOut = -not $DeviceDiscovery
            }
            if ($activeParameters.Contains('HidePotentialDuplicateDeviceRecords')) {
                $currentConfig.HidePotentialDuplications = $HidePotentialDuplicateDeviceRecords
            }
            if ($activeParameters.Contains('AllowOrBlockFile')) {
                $currentConfig.BlockListEnabled = $AllowOrBlockFile
            }
            if ($activeParameters.Contains('SkypeForBusinessIntegration')) {
                $currentConfig.SkypeIntegrationEnabled = $SkypeForBusinessIntegration
            }
            if ($activeParameters.Contains('ShowUserDetails')) {
                $currentConfig.ShowUserAadProfile = $ShowUserDetails
            }
            if ($activeParameters.Contains('MicrosoftDefenderForIdentityIntegration')) {
                $currentConfig.AatpIntegrationEnabled = $MicrosoftDefenderForIdentityIntegration
            }
            if ($activeParameters.Contains('AutomaticallyResolveAlerts')) {
                $currentConfig.AutoResolveInvestigatedAlerts = $AutomaticallyResolveAlerts
            }
            if ($activeParameters.Contains('MicrosoftDefenderForCloudApps')) {
                $currentConfig.EnableMcasIntegration = $MicrosoftDefenderForCloudApps
            }
            if ($activeParameters.Contains('AzureInformationProtection')) {
                $currentConfig.EnableAipIntegration = $AzureInformationProtection
            }
            if ($activeParameters.Contains('TamperProtection')) {
                $currentConfig.EnableWdavAntiTampering = $TamperProtection
            }
            if ($activeParameters.Contains('CustomNetworkIndicators')) {
                $currentConfig.AllowWdavNetworkBlock = $CustomNetworkIndicators
            }
            if ($activeParameters.Contains('WebContentFiltering')) {
                $currentConfig.WebCategoriesEnabled = $WebContentFiltering
            }
            if ($activeParameters.Contains('MicrosoftEndpointDLP')) {
                $currentConfig.EnableEndpointDlp = $MicrosoftEndpointDLP
            }
            if ($activeParameters.Contains('DownloadQuarantinedFiles')) {
                $currentConfig.EnableQuarantinedFileDownload = $DownloadQuarantinedFiles
            }
            if ($activeParameters.Contains('RestrictCorrelationToWithinScopedDeviceGroups')) {
                $currentConfig.IsolateIncidentsWithDifferentDeviceGroups = $RestrictCorrelationToWithinScopedDeviceGroups
            }
            if ($activeParameters.Contains('ExcludeDevices')) {
                $currentConfig.EnableExcludedDevices = $ExcludeDevices
            }
            if ($activeParameters.Contains('ActiveIncidentResponse')) {
                $currentConfig.DartDataCollection = $ActiveIncidentResponse
            }
            if ($activeParameters.Contains('AggregatedReporting')) {
                $currentConfig.EnableAggregatedReporting = $AggregatedReporting
            }
            if ($activeParameters.Contains('AllowRestrictedSecurityOperationsDuringOnboarding')) {
                if ($currentConfig.EnableHVAOnboardingOptions -isnot [bool]) {
                    throw 'Defender did not return a configurable restricted onboarding setting for this tenant.'
                }
                $currentConfig.EnableHVAOnboardingOptions = $AllowRestrictedSecurityOperationsDuringOnboarding
            }
            if ($activeParameters.Contains('LowFidelityEnrichmentEnabled')) {
                $currentConfig.LowFidelityEnrichmentEnabled = $LowFidelityEnrichmentEnabled
            }
            if ($activeParameters.Contains('IsolationExclusionRules')) {
                $currentConfig.IsolationExclusionOptIn = $IsolationExclusionRules
            }
            if ($activeParameters.Contains('DefaultToStreamlinedConnectivityWhenOnboardingDevicesInDefenderPortal')) {
                $currentConfig.UseSimplifiedConnectivity = $DefaultToStreamlinedConnectivityWhenOnboardingDevicesInDefenderPortal
            }
            if ($activeParameters.Contains('ApplyStreamlinedConnectivitySettingsToDevicesManagedByIntuneAndDefenderForCloud')) {
                $currentConfig.UseSimplifiedConnectivityViaApi = $ApplyStreamlinedConnectivitySettingsToDevicesManagedByIntuneAndDefenderForCloud
            }

            $uri = "https://security.microsoft.com/apiproxy/mtp/settings/SaveAdvancedFeaturesSetting"
            $method = "POST"
            $body = $currentConfig | ConvertTo-Json -Depth 10

            if ($WhatIfPreference) {
                Write-Host "`nAdvanced Features Update:" -ForegroundColor Cyan
                Write-Host "URI: $uri" -ForegroundColor Yellow
                Write-Host "Method: $method" -ForegroundColor Yellow
                Write-Host "Body:" -ForegroundColor Yellow
                Write-Host $body -ForegroundColor Gray
            }
            if ($WhatIfPreference) {
                $null = $PSCmdlet.ShouldProcess("Advanced Features Configuration", "Update")
            } else {
                try {
                    & $checkSettingsConnection
                    $null = Invoke-XdrPortalWriteRequest -Uri $uri -Method $method -Body $body -WebSession $settingsSession -Headers $settingsHeaders
                    Clear-XdrCache -CacheKey 'GetXdrEndpointConfigurationAdvancedFeatures' -TenantId $settingsTenant
                    Write-Host "Advanced Features configuration updated successfully"
                } catch {
                    Write-Error "Failed to update Advanced Features configuration: $_"
                }
            }
        }

        # Update Live Response
        if ($hasLiveResponse -and ($WhatIfPreference -or $PSCmdlet.ShouldProcess("Live Response Configuration", "Update"))) {
            Write-Verbose "Updating Live Response configuration"

            # Get current configuration
            & $checkSettingsConnection
            $currentConfig = Get-XdrEndpointFeatureConfiguration -Area LiveResponse
            if ($null -eq $currentConfig) {
                throw 'Defender did not return Live Response settings.'
            }

            # Update only the properties that were specified
            if ($activeParameters.Contains('LiveResponse')) {
                $currentConfig.AutomatedIrLiveResponse = $LiveResponse
            }
            if ($activeParameters.Contains('LiveResponseForServers')) {
                $currentConfig.LiveResponseForServers = $LiveResponseForServers
            }
            if ($activeParameters.Contains('LiveResponseUnsignedScriptExecution')) {
                $currentConfig.AutomatedIrUnsignedScripts = $LiveResponseUnsignedScriptExecution
            }

            $uri = "https://security.microsoft.com/apiproxy/mtp/liveResponseApi/update_properties?useV2Api=true&useV3Api=true"
            $method = "PATCH"
            $currentConfig = @{"properties" = $currentConfig }
            $body = $currentConfig | ConvertTo-Json -Depth 10

            if ($WhatIfPreference) {
                Write-Host "`nLive Response Update:" -ForegroundColor Cyan
                Write-Host "URI: $uri" -ForegroundColor Yellow
                Write-Host "Method: $method" -ForegroundColor Yellow
                Write-Host "Body:" -ForegroundColor Yellow
                Write-Host $body -ForegroundColor Gray
            }
            if ($WhatIfPreference) {
                $null = $PSCmdlet.ShouldProcess("Live Response Configuration", "Update")
            } else {
                try {
                    & $checkSettingsConnection
                    $null = Invoke-XdrPortalWriteRequest -Uri $uri -Method $method -Body $body -WebSession $settingsSession -Headers $settingsHeaders
                    Clear-XdrCache -CacheKey 'GetXdrEndpointConfigurationLiveResponse' -TenantId $settingsTenant
                    Write-Host "Live Response configuration updated successfully"
                } catch {
                    Write-Error "Failed to update Live Response configuration: $_"
                }
            }
        }

        # Update Preview Features
        if ($hasPreviewFeatures) {
            Write-Verbose "Updating Preview Features configuration"

            $uri = "https://security.microsoft.com/apiproxy/mtp/settings/SavePreviewExperienceSetting?context=MdatpContext"
            $method = "POST"
            $body = @{"IsOptIn" = $PreviewFeatures } | ConvertTo-Json -Depth 10

            if ($WhatIfPreference) {
                Write-Host "`nPreview Features Update:" -ForegroundColor Cyan
                Write-Host "URI: $uri" -ForegroundColor Yellow
                Write-Host "Method: $method" -ForegroundColor Yellow
                Write-Host "Body:" -ForegroundColor Yellow
                Write-Host $body -ForegroundColor Gray
            }
            if ($PSCmdlet.ShouldProcess("Preview Features Configuration", "Update")) {
                try {
                    & $checkSettingsConnection
                    $null = Invoke-XdrPortalWriteRequest -Uri $uri -Method $method -Body $body -WebSession $settingsSession -Headers $settingsHeaders
                    Write-Host "Preview Features configuration updated successfully"
                } catch {
                    Write-Error "Failed to update Preview Features configuration: $_"
                }
            }
        }

        # Update Purview Sharing
        if ($hasPurviewSharing) {
            Write-Verbose "Updating Purview Sharing configuration"

            $uri = "https://security.microsoft.com/apiproxy/mtp/wdatpInternalApi/compliance/alertSharing/status/"
            $method = "POST"
            $body = $PurviewSharing.ToString().ToLower()

            if ($PSCmdlet.ShouldProcess("Purview Sharing Configuration", "Update")) {
                if ($WhatIfPreference) {
                    Write-Host "`nPurview Sharing Update:" -ForegroundColor Cyan
                    Write-Host "URI: $uri" -ForegroundColor Yellow
                    Write-Host "Method: $method" -ForegroundColor Yellow
                    Write-Host "Body:" -ForegroundColor Yellow
                    Write-Host $body -ForegroundColor Gray
                } else {
                    try {
                        & $checkSettingsConnection
                        $null = Invoke-XdrPortalWriteRequest -Uri $uri -Method $method -Body $body -WebSession $settingsSession -Headers $settingsHeaders
                        Write-Host "Purview Sharing configuration updated successfully"
                    } catch {
                        Write-Error "Failed to update Purview Sharing configuration: $_"
                    }
                }
            }
        }

        # Update Microsoft Intune Connection
        if ($hasIntuneConnection) {
            Write-Verbose "Updating Microsoft Intune Connection configuration"
            # Determine URI based on whether enabling or disabling the Intune connection
            if ($MicrosoftIntuneConnection -eq $true) {
                $uri = "https://security.microsoft.com/apiproxy/mtp/responseApiPortal/onboarding/intune/provision"
            } else {
                $uri = "https://security.microsoft.com/apiproxy/mtp/responseApiPortal/onboarding/intune/deprovision"
            }
            $method = "POST"
            $body = @{
                "timeout" = 60000
            }

            if ($PSCmdlet.ShouldProcess("Microsoft Intune Connection Configuration", "Update")) {
                if ($WhatIfPreference) {
                    Write-Host "`nMicrosoft Intune Connection Update:" -ForegroundColor Cyan
                    Write-Host "URI: $uri" -ForegroundColor Yellow
                    Write-Host "Method: $method" -ForegroundColor Yellow
                    Write-Host "Body:" -ForegroundColor Yellow
                    Write-Host $body -ForegroundColor Gray
                } else {
                    try {
                        & $checkSettingsConnection
                        $null = Invoke-XdrPortalWriteRequest -Uri $uri -Method $method -Body ($body | ConvertTo-Json -Depth 10) -WebSession $settingsSession -Headers $settingsHeaders
                        Write-Host "Microsoft Intune Connection configuration updated successfully"
                    } catch {
                        Write-Error "Failed to update Microsoft Intune Connection configuration: $_"
                    }
                }
            }
        }

        # Update Authenticated Telemetry
        if ($hasAuthenticatedTelemetry) {
            Write-Verbose "Updating Authenticated Telemetry configuration"
            $uri = "https://security.microsoft.com/apiproxy/mtp/responseApiPortal/senseauth/allownonauthsense"
            $method = "POST"
            # Convert boolean to string (false = allow non-authenticated, true = disallow non-authenticated)
            $body = @{
                "allowNonAuthenticatedSense" = $AuthenticatedTelemetry.ToString().ToLower()
            }
            if ($PSCmdlet.ShouldProcess("Authenticated Telemetry Configuration", "Update")) {
                if ($WhatIfPreference) {
                    Write-Host "`nAuthenticated Telemetry Update:" -ForegroundColor Cyan
                    Write-Host "URI: $uri" -ForegroundColor Yellow
                    Write-Host "Method: $method" -ForegroundColor Yellow
                    Write-Host "Body:" -ForegroundColor Yellow
                    Write-Host $body -ForegroundColor Gray
                } else {
                    try {
                        & $checkSettingsConnection
                        $null = Invoke-XdrPortalWriteRequest -Uri $uri -Method $method -Body ($body | ConvertTo-Json -Depth 10) -WebSession $settingsSession -Headers $settingsHeaders
                        Write-Host "Authenticated Telemetry configuration updated successfully"
                    } catch {
                        Write-Error "Failed to update Authenticated Telemetry configuration: $_"
                    }
                }
            }
        }
    }

    end {
    }
}
