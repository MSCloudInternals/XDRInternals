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

    $readState = @{ Fresh = $false }
    $options = @{
        Path = '/apiproxy/mtp/ndr/rulesengine/rules'
        CacheKey = 'XdrAssetRuleManagementConfiguration'
        TTLMinutes = 30
        Force = $Force
        EvictOnForce = $true
        AllowLegacyRouting = $true
        ErrorContext = 'Failed to retrieve asset rule management configuration'
        NonTerminatingError = $true
        Transform = {
            param($response)
            $readState.Fresh = $true
            return ,$response.rules
        }
    }
    if (-not $Name) {
        Invoke-XdrPortalRead @options
        return
    }

    # Stream matches so a later invalid wildcard cannot discard earlier results.
    try {
        Invoke-XdrPortalRead @options | ForEach-Object {
            Select-XdrByNamePattern -Records $_ -Name $Name -Property ruleName
        }
    } catch [System.Management.Automation.WildcardPatternException] {
        # Only a fresh retrieval historically wrapped wildcard errors.
        if (-not $readState.Fresh) { throw }
        Write-Error "$($options.ErrorContext): $_"
    }
}
