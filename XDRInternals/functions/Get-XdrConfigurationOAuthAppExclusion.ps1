function Get-XdrConfigurationOAuthAppExclusion {
    <#
    .SYNOPSIS
        Retrieves Microsoft Defender XDR automated response exclusions for OAuth apps.

    .DESCRIPTION
        Reads Microsoft Defender XDR > Automated response > OAuth apps in the
        Defender portal. Returns the native response object with ExclusionType
        and Exclusions. A successful response is cached per tenant for 30
        minutes, including when Exclusions is an empty array.

    .PARAMETER Force
        Refreshes the OAuth app exclusions cache for the active tenant.

    .EXAMPLE
        Get-XdrConfigurationOAuthAppExclusion

    .EXAMPLE
        (Get-XdrConfigurationOAuthAppExclusion -Force)['Exclusions']

    .OUTPUTS
        System.Management.Automation.OrderedHashtable
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.OrderedHashtable])]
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

    $cacheKey = 'GetXdrConfigurationOAuthAppExclusion'
    if ($Force) {
        Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
    } else {
        $cached = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
        if ($cached.NotValidAfter -gt (Get-Date)) {
            Assert-XdrPortalConnection -Connection $connection
            return $cached.Value
        }
    }

    $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/OAuthApplication/specific-exclusion'
    $exclusion = Read-XdrPortalSettingsObject -Uri $uri -Connection $connection -SettingName 'OAuth app exclusions'
    # Accept the observed bare envelope. Extra keys could signal a failure or continuation.
    if ($null -eq $exclusion -or $exclusion.get_Count() -ne 2 -or
        $null -eq $exclusion['ExclusionType'] -or $exclusion['Exclusions'] -isnot [array]) {
        throw 'Expected a complete Defender XDR OAuth app exclusions object with ExclusionType and an Exclusions array.'
    }

    Assert-XdrPortalConnection -Connection $connection
    Set-XdrCache -CacheKey $cacheKey -Value $exclusion -TTLMinutes 30 -TenantId $tenantId
    return $exclusion
}
