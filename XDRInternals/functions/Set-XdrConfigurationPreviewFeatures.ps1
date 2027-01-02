function Set-XdrConfigurationPreviewFeatures {
    <#
    .SYNOPSIS
        Sets the configuration for Defender XDR Preview features.

    .DESCRIPTION
        Sets the configuration for Defender XDR Preview features.
        Returns a fresh summary when called without settings or after successful updates.
        If the outcome of a write is uncertain, verify the settings in the original tenant
        before retrying. Remaining updates and automatic readback are skipped.

    .PARAMETER EnableXdrAndMdi
        Boolean to enable or disable preview features for Microsoft Defender XDR + Microsoft Defender for Identity.

    .PARAMETER EnableMde
        Boolean to enable or disable preview features for Microsoft Defender for Endpoint.

    .PARAMETER EnableMda
        Boolean to enable or disable preview features for Microsoft Defender for Cloud Apps.

    .PARAMETER Confirm
        Prompts for confirmation before changing each setting.

    .PARAMETER WhatIf
        Shows the requested changes without writing or refreshing the cached settings.

    .EXAMPLE
        Set-XdrConfigurationPreviewFeatures
        Retrieves a fresh Preview summary without changing settings.

    .EXAMPLE
        Set-XdrConfigurationPreviewFeatures -EnableXdrAndMdi $true
        Enables preview features for Microsoft Defender XDR + Microsoft Defender for Identity.

    .EXAMPLE
        Set-XdrConfigurationPreviewFeatures -EnableMde $false
        Disables preview features for Microsoft Defender for Endpoint.

    .EXAMPLE
        Set-XdrConfigurationPreviewFeatures -EnableMda $true
        Enables preview features for Microsoft Defender for Cloud Apps.

    .EXAMPLE
        Set-XdrConfigurationPreviewFeatures -EnableXdrAndMdi $true -WhatIf
        Shows what would happen if preview features were enabled for XDR and MDI.

    .OUTPUTS
        System.Collections.Specialized.OrderedDictionary
        Returns the API response.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '')]
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param (
        [Parameter()]
        [bool]$EnableXdrAndMdi,

        [Parameter()]
        [bool]$EnableMde,

        [Parameter()]
        [bool]$EnableMda
    )

    begin {
        $connection = Initialize-XdrSettingsConnection
    }

    process {
        $targets = [ordered]@{
            EnableXdrAndMdi = 'Microsoft Defender XDR + Microsoft Defender for Identity'
            EnableMde       = 'Microsoft Defender for Endpoint'
            EnableMda       = 'Microsoft Defender for Cloud Apps'
        }
        $requested = $false
        $updated = $false
        $failed = $false
        foreach ($name in $targets.Keys) {
            if (-not $PSBoundParameters.ContainsKey($name)) { continue }
            $requested = $true
            $target = $targets[$name]
            $enabled = $PSBoundParameters[$name]
            $action = if ($enabled) { 'Enable' } else { 'Disable' }
            Assert-XdrPortalConnection $connection
            if (-not $PSCmdlet.ShouldProcess($target, "$action preview features")) { continue }

            Write-Verbose "Setting preview features for $target"
            $request = switch ($name) {
                'EnableMde' { New-XdrMdePreviewFeatureRequest -Enabled $enabled }
                'EnableXdrAndMdi' {
                    @{
                        Path = '/apiproxy/mtp/settings/SavePreviewExperienceSetting?context=MtpContext'
                        Method = 'POST'
                        Body = @{ IsOptIn = $enabled } | ConvertTo-Json
                        InvalidateCacheKeys = @('GetXdrConfigurationPreviewFeatures')
                    }
                }
                'EnableMda' {
                    @{
                        Path = '/apiproxy/mcas/cas/api/v1/preview_features/update/'
                        Method = 'POST'
                        Body = @{ previewFeaturesEnabled = $enabled } | ConvertTo-Json
                        InvalidateCacheKeys = @('GetXdrConfigurationPreviewFeatures')
                    }
                }
            }
            $outcome = Invoke-XdrBoundPortalWrite -Connection $connection @request `
                -ErrorWriter $PSCmdlet -ErrorContext "Failed to update preview features for $target"
            if ($outcome -eq 'Unconfirmed') { return }
            if ($outcome -eq 'Rejected') { $failed = $true } else { $updated = $true }
        }

        if (($updated -and -not $failed) -or (-not $requested -and -not $WhatIfPreference)) {
            Assert-XdrPortalConnection $connection
            # The shared reader may renew XSRF on the same connection before the first GET.
            $readConnection = $connection.PSObject.Copy()
            $readConnection.RequireXsrf = $false
            Get-XdrPreviewFeatureSummary -Connection $readConnection -Force
        }
    }
}
