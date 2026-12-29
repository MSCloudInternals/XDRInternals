function Get-XdrAdvancedHuntingUnifiedDetectionRules {
    <#
    .SYNOPSIS
        Retrieves the Unified Detection Rules from Advanced Hunting.

    .DESCRIPTION
        Requests the first page of up to 10,000 Unified Detection Rules from Advanced Hunting.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .PARAMETER Name
        Matches Name values using case-insensitive wildcard patterns after caching.
        Records matching multiple patterns are returned once in catalog order.

    .EXAMPLE
        Get-XdrAdvancedHuntingUnifiedDetectionRules -Name '*Security*', 'Admin?'

    .EXAMPLE
        Get-XdrAdvancedHuntingUnifiedDetectionRules
        Retrieves the Unified Detection Rules from Advanced Hunting.

    .EXAMPLE
        Get-XdrAdvancedHuntingUnifiedDetectionRules -Force
        Forces a fresh retrieval, bypassing the cache.

    .OUTPUTS
        Object
        Returns the API response.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Returns all rules, so is plural by design')]
    [CmdletBinding()]
    param (
        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    Invoke-XdrPortalRead -Path '/apiproxy/hunting/huntingService/rules/unified?pageIndex=1&pageSize=10000&sortOrder=Ascending&isUnifiedRulesListEnabled=true' -AllowLegacyRouting `
        -CacheKey GetXdrAdvancedHuntingUnifiedDetectionRules -TTLMinutes 30 -Force:$Force -EvictOnForce `
        -FilterName $Name -NameProperty Name
}
