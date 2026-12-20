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

    Update-XdrConnectionSettings
    $connection = Get-XdrPortalConnectionSnapshot
    $tenantId = $connection.TenantId
    if ($null -eq $connection.Session -or [string]::IsNullOrWhiteSpace($tenantId) -or $tenantId -ne $connection.TenantHeader) {
        throw 'An active Defender portal connection with matching tenant headers is required.'
    }

    $cacheKey = 'GetXdrConfigurationDeviceContainment'
    if ($Force) {
        Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
    } else {
        $cached = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
        if ($cached.NotValidAfter -gt (Get-Date)) {
            Assert-XdrPortalConnection -Connection $connection
            return $cached.Value
        }
    }

    $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/device-containment'
    $settings = Get-XdrPortalSettingsObject -Uri $uri -Connection $connection -SettingName 'device containment'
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

    Assert-XdrPortalConnection -Connection $connection
    Set-XdrCache -CacheKey $cacheKey -Value $settings -TTLMinutes 30 -TenantId $tenantId
    return $settings
}
