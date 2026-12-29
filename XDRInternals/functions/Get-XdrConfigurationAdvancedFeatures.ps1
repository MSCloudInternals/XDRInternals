function Get-XdrConfigurationAdvancedFeatures {
    <#
    .SYNOPSIS
        Retrieves advanced feature settings for the Microsoft Defender XDR service.

    .DESCRIPTION
        Reads the settings shown under Microsoft Defender XDR > Advanced features
        in the Defender portal. Returns one object with the original JSON keys and values,
        including additional fields returned by the service. The response must contain
        at least one recognized setting. Recognized values can be Boolean or null.
        Explicit null values and omitted keys are preserved. Settings are cached per
        tenant for 30 minutes.

    .PARAMETER Force
        Refreshes the advanced feature settings cache for the active tenant.

    .EXAMPLE
        Get-XdrConfigurationAdvancedFeatures

    .EXAMPLE
        (Get-XdrConfigurationAdvancedFeatures -Force).SurfaceAlertDesc

    .OUTPUTS
        PSCustomObject
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Advanced features is the portal setting name')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter()]
        [switch]$Force
    )

    Invoke-XdrPortalRead -CacheKey GetXdrConfigurationAdvancedFeatures -TTLMinutes 30 -Force:$Force -EvictOnForce -SingleObject -Fetch {
        param($connection)
        $settings = Get-XdrPortalSettingsObject -Connection $connection -SettingName 'advanced features' `
            -Path '/apiproxy/mtp/settings/mtpAdvancedFeaturesSetting'
        if ($null -eq $settings) {
            throw 'Expected a Defender XDR advanced features settings object.'
        }
        $knownSettings = 'RedirectAlertsToAttackStory', 'IsEnhancedTelemetryEnabled',
            'ExcludeSentinelAlertsFromXDRCorrelation', 'SurfaceAlertDesc', 'UseCasesOverIncidents'
        $hasKnownSetting = $false
        foreach ($property in $settings.PSObject.Properties) {
            $key = $property.Name
            $value = $property.Value
            if (($key -eq 'error' -and $null -ne $value) -or ($key -eq 'success' -and $value -is [bool] -and -not $value)) {
                throw 'The Defender XDR advanced features response reported a failure.'
            }
            if ($knownSettings.Contains($key)) {
                if ($null -ne $value -and $value -isnot [bool]) {
                    throw 'The Defender XDR advanced features response contained a setting that was neither Boolean nor null.'
                }
                $hasKnownSetting = $true
            }
        }
        if (-not $hasKnownSetting) {
            throw 'The Defender XDR advanced features response contained no recognized settings.'
        }
        return $settings
    }
}
