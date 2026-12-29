function Get-XdrConfigurationAlertTuning {
    <#
    .SYNOPSIS
        Retrieves alert tuning configuration from Microsoft Defender XDR.

    .DESCRIPTION
        Gets the alert suppression rules configuration from the Microsoft Defender XDR portal,
        including alert tuning rules and their conditions.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .PARAMETER Name
        Matches RuleTitle against one or more case-insensitive wildcard patterns.

    .EXAMPLE
        Get-XdrConfigurationAlertTuning
        Retrieves the alert tuning configuration using cached data if available.

    .EXAMPLE
        Get-XdrConfigurationAlertTuning -Force
        Forces a fresh retrieval of the alert tuning configuration, bypassing the cache.

    .OUTPUTS
        Object
        Returns the alert suppression rules configuration.
    #>
    [CmdletBinding()]
    param (
        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    Invoke-XdrPortalRead -Path '/apiproxy/mtp/suppressionRulesService/suppressionRules' -AllowLegacyRouting `
        -CacheKey XdrConfigurationAlertTuning -TTLMinutes 30 -Force:$Force -EvictOnForce `
        -FilterName $Name -NameProperty RuleTitle -EvictKeys XdrSuppressionRule `
        -ErrorContext 'Failed to retrieve alert tuning configuration' -NonTerminatingError
}
