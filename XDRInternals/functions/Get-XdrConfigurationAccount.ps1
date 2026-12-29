function Get-XdrConfigurationAccount {
    <#
    .SYNOPSIS
        Retrieves Microsoft Defender XDR Account settings.

    .DESCRIPTION
        Reads Microsoft Defender XDR > Account in the Defender portal. Returns one
        object with the original JSON key casing, order, and values, including any
        additional fields. Explicit null values and omitted keys are preserved.
        Verified settings are cached per tenant for 30 minutes.

    .PARAMETER Force
        Refreshes the Account settings cache for the active tenant.

    .EXAMPLE
        Get-XdrConfigurationAccount

    .EXAMPLE
        (Get-XdrConfigurationAccount -Force).GeoRegion

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter()]
        [switch]$Force
    )

    Invoke-XdrPortalRead -CacheKey GetXdrConfigurationAccount -TTLMinutes 30 -Force:$Force -EvictOnForce -SingleObject -Fetch {
        param($connection)
        $settings = Get-XdrPortalSettingsObject -Connection $connection -SettingName 'Account settings' `
            -Path '/apiproxy/mtp/settings/GetUserSettings'
        if ($null -eq $settings) {
            throw 'Expected a Defender XDR Account settings object.'
        }
        $knownSettings = 'GeoRegion', 'RetentionPolicy', 'MinEndpoints', 'MaxEndpoints',
            'CommunicationsAndMedia', 'FinancialServices', 'ManufacturingAndResources',
            'PublicSector', 'RetailConsumerProductsAndService'
        $hasKnownSetting = $false
        foreach ($property in $settings.PSObject.Properties) {
            $key = $property.Name
            $value = $property.Value
            if (($key -eq 'error' -and $null -ne $value) -or ($key -eq 'success' -and $value -is [bool] -and -not $value)) {
                throw 'The Defender XDR Account settings response reported a failure.'
            }
            if ($knownSettings.Contains($key)) {
                $hasKnownSetting = $true
            }
        }
        if (-not $hasKnownSetting) {
            throw 'The Defender XDR Account settings response contained no recognized settings.'
        }
        return $settings
    }
}
