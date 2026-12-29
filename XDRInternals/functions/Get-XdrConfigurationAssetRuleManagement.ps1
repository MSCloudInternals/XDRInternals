function Get-XdrConfigurationAssetRuleManagement {
    <#
    .SYNOPSIS
        Retrieves asset rule management configuration from Microsoft Defender XDR.

    .DESCRIPTION
        Gets the asset rule management configuration from the Microsoft Defender XDR portal,
        including device tagging rules, conditions, and actions.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .PARAMETER Name
        Matches ruleName against one or more case-insensitive wildcard patterns.

    .EXAMPLE
        Get-XdrConfigurationAssetRuleManagement
        Retrieves the asset rule management configuration using cached data if available.

    .EXAMPLE
        Get-XdrConfigurationAssetRuleManagement -Force
        Forces a fresh retrieval of the asset rule management configuration, bypassing the cache.

    .OUTPUTS
        Array
        Returns the rules array containing asset rule management configuration.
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

    # Historically only a fresh retrieval wrapped wildcard errors in the cmdlet's error context.
    $readState = @{ Fresh = $false }
    $context = 'Failed to retrieve asset rule management configuration'
    try {
        Invoke-XdrPortalRead -Path '/apiproxy/mtp/ndr/rulesengine/rules' -AllowLegacyRouting `
            -CacheKey XdrAssetRuleManagementConfiguration -TTLMinutes 30 -Force:$Force -EvictOnForce `
            -FilterName $Name -NameProperty ruleName -ErrorContext $context -NonTerminatingError -Transform {
                param($response)
                $readState.Fresh = $true
                return ,$response.rules
            }
    } catch [System.Management.Automation.WildcardPatternException] {
        if (-not $readState.Fresh) { throw }
        Write-Error "${context}: $_"
    }
}
