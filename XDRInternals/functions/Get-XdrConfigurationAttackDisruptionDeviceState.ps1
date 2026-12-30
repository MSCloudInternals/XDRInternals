function Get-XdrConfigurationAttackDisruptionDeviceState {
    <#
    .SYNOPSIS
        Retrieves the Defender XDR automated device containment setting.

    .DESCRIPTION
        Reads the tenant setting loaded by Microsoft Defender XDR > Automated response >
        Devices. Returns the native settings object with the Boolean
        IsAutomatedIrContainDeviceEnabled property. Verified settings are cached per
        tenant for 30 minutes.

    .PARAMETER Force
        Refreshes the device containment settings cache for the active tenant.

    .EXAMPLE
        Get-XdrConfigurationAttackDisruptionDeviceState

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter()]
        [switch]$Force
    )

    Invoke-XdrPortalRead -CacheKey GetXdrConfigurationDeviceContainment -TTLMinutes 30 -Force:$Force -EvictOnForce -SingleObject -Fetch {
        param($connection)
        $settings = Get-XdrPortalSettingsObject -Connection $connection -SettingName 'device containment' `
            -Path '/apiproxy/mtp/exclusionsApi/exclusions/device-containment'
        if ($null -eq $settings -or $settings.PSObject.Properties.Name -cnotcontains 'IsAutomatedIrContainDeviceEnabled' -or
            $settings.IsAutomatedIrContainDeviceEnabled -isnot [bool]) {
            throw 'Expected a Defender XDR device containment settings object with a Boolean IsAutomatedIrContainDeviceEnabled property.'
        }

        foreach ($property in $settings.PSObject.Properties) {
            $key = $property.Name
            $value = $property.Value
            if (($key -eq 'error' -and $null -ne $value) -or
                ($key -eq 'success' -and (($value -is [bool] -and -not $value) -or
                    ($value -is [string] -and $value -eq 'false')))) {
                throw 'The Defender XDR device containment response reported a failure.'
            }
        }
        return $settings
    }
}
