function Get-XdrEndpointSecurityPolicy {
    <#
    .SYNOPSIS
        Lists endpoint security policies for a platform in Microsoft Defender XDR.

    .DESCRIPTION
        Returns individual Intune policy records from the Defender inventory.
        Complete results are cached per tenant and platform for 30 minutes.
        If the portal indicates more data, the first page is returned with a warning.

    .PARAMETER Platform
        Platform family to query. Use Mac for macOS.

    .PARAMETER Name
        Matches name against one or more case-insensitive wildcard patterns after caching.

    .PARAMETER Force
        Clears the cached inventory for this platform before reading the portal.

    .EXAMPLE
        Get-XdrEndpointSecurityPolicy -Platform Windows -Name '*Security*'

    .EXAMPLE
        Get-XdrEndpointSecurityPolicy -Platform Windows

    .EXAMPLE
        Get-XdrEndpointSecurityPolicy -Platform Mac -Force

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory)]
        [ValidateSet('Windows', 'Mac', 'Linux')]
        [string]$Platform,

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    $connection = Initialize-XdrCollectionReadConnection
    $Platform = $Platform.Substring(0, 1).ToUpperInvariant() + $Platform.Substring(1).ToLowerInvariant()
    $cache = @{
        CacheKey = "XdrEndpointSecurityPolicy_$Platform"
        TenantId = $connection.TenantId
        ExactTenant = $true
    }
    Assert-XdrPortalConnection -Connection $connection
    if ($Force) {
        Clear-XdrCache @cache
    } else {
        $cached = Get-XdrCache @cache -ErrorAction SilentlyContinue
        if ($cached.NotValidAfter -gt (Get-Date)) {
            Assert-XdrPortalConnection -Connection $connection
            if ($Name) { return Select-XdrByNamePattern -Records $cached.Value.policiesDetails -Name $Name }
            return $cached.Value.policiesDetails
        }
    }

    $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/unifiedExperience/mde/configurationManagement/mem/securityPolicies"
    $body = @{ platform = $Platform } | ConvertTo-Json -Compress
    Assert-XdrPortalConnection -Connection $connection
    $response = Invoke-XdrPortalRequest -Uri $uri -Method Post -Body $body -ContentType 'application/json' -WebSession $connection.Session -Headers $connection.Headers.Clone() -ErrorAction Stop
    Assert-XdrPortalConnection -Connection $connection
    if ($response.policiesDetails -isnot [System.Collections.IList]) {
        throw 'Expected a policiesDetails collection from the endpoint security policy inventory.'
    }

    $links = $response.nextLinks
    if (($links.dcV2NextLink -and $links.dcV2NextLink -ne 'EndOfData') -or
        ($links.intentNextLink -and $links.intentNextLink -ne 'EndOfData')) {
        Write-Warning 'The portal indicated additional endpoint security policies. Only the first page is available.'
    } else {
        Set-XdrCache @cache -Value $response -TTLMinutes 30
    }
    Assert-XdrPortalConnection -Connection $connection
    if ($Name) { return Select-XdrByNamePattern -Records $response.policiesDetails -Name $Name }
    return $response.policiesDetails
}
