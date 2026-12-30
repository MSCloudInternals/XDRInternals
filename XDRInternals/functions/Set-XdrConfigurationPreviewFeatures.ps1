function Set-XdrConfigurationPreviewFeatures {
    <#
    .SYNOPSIS
        Sets the configuration for Defender XDR Preview features.

    .DESCRIPTION
        Sets the configuration for Defender XDR Preview features.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER EnableXdrAndMdi
        Boolean to enable or disable preview features for Microsoft Defender XDR + Microsoft Defender for Identity.

    .PARAMETER EnableMde
        Boolean to enable or disable preview features for Microsoft Defender for Endpoint.

    .PARAMETER EnableMda
        Boolean to enable or disable preview features for Microsoft Defender for Cloud Apps.

    .PARAMETER Confirm
    Prompts for confirmation before creating each rule.

    .PARAMETER WhatIf
    Shows what would happen if the cmdlet runs. The cmdlet is not run.

    .EXAMPLE
        Set-XdrConfigurationPreviewFeatures
        Sets the configuration for Defender XDR Preview features.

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
            EnableXdrAndMdi = @('XDR+MDI', 'Microsoft Defender XDR + Microsoft Defender for Identity')
            EnableMde       = @('MDE', 'Microsoft Defender for Endpoint')
            EnableMda       = @('MDA', 'Microsoft Defender for Cloud Apps')
        }
        $requested = $false
        $updated = $false
        $failed = $false
        foreach ($name in $targets.Keys) {
            if (-not $PSBoundParameters.ContainsKey($name)) { continue }
            $requested = $true
            $service, $target = $targets[$name]
            $enabled = $PSBoundParameters[$name]
            $action = if ($enabled) { 'Enable' } else { 'Disable' }
            Assert-XdrPortalConnection $connection
            if ($PSCmdlet.ShouldProcess($target, "$action preview features")) {
                Write-Verbose "Setting preview features for $target"
                $outcome = Invoke-XdrPreviewFeatureUpdate -Connection $connection -Service $service -Enabled $enabled `
                    -Cmdlet $PSCmdlet -ErrorContext "Failed to update preview features for $target"
                if ($outcome -eq 'Unconfirmed') { return }
                if ($outcome -eq 'Rejected') { $failed = $true } else { $updated = $true }
            }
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
