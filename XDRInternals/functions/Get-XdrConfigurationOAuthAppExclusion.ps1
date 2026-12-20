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
        (Get-XdrConfigurationOAuthAppExclusion -Force).Exclusions

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter()]
        [switch]$Force
    )

    $connection = Initialize-XdrCollectionReadConnection
    $tenantId = $connection.TenantId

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
    Assert-XdrPortalConnection -Connection $connection
    $exclusion = Get-XdrPortalSettingsObject -Uri $uri -Connection $connection -SettingName 'OAuth app exclusions' -RejectPartialResponse
    if ('ExclusionType' -cnotin $exclusion.PSObject.Properties.Name -or $exclusion.ExclusionType -isnot [string] -or
        -not [string]::Equals($exclusion.ExclusionType, 'OAuthApplication', [StringComparison]::Ordinal) -or
        'Exclusions' -cnotin $exclusion.PSObject.Properties.Name -or $exclusion.Exclusions -isnot [array]) {
        throw "Expected a complete Defender XDR OAuth app exclusions object with ExclusionType 'OAuthApplication' and an Exclusions array."
    }
    Assert-XdrAttackDisruptionExclusionComplete -Payload $exclusion -SettingName 'OAuth app' -CollectionCount $exclusion.Exclusions.Length

    Assert-XdrPortalConnection -Connection $connection
    Set-XdrCache -CacheKey $cacheKey -Value $exclusion -TTLMinutes 30 -TenantId $tenantId
    return $exclusion
}
