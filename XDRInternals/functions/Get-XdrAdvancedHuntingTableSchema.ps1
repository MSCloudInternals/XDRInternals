function Get-XdrAdvancedHuntingTableSchema {
    <#
    .SYNOPSIS
        Retrieves the Advanced Hunting table schema from Microsoft Defender XDR.

    .DESCRIPTION
        Gets the schema for Advanced Hunting tables from the Microsoft Defender XDR portal.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Get-XdrAdvancedHuntingTableSchema
        Retrieves the Advanced Hunting table schema using cached data if available.

    .EXAMPLE
        Get-XdrAdvancedHuntingTableSchema -Force
        Forces a fresh retrieval of the Advanced Hunting table schema, bypassing the cache.

    .OUTPUTS
        Object
        Returns the Advanced Hunting table schema from the hunting service.
    #>
    [CmdletBinding()]
    param (
        [Parameter()]
        [switch]$Force
    )

    Invoke-XdrPortalRead -Path '/apiproxy/hunting/huntingService/schema' -AllowLegacyRouting `
        -CacheKey XdrAdvancedHuntingTableSchema -TTLMinutes 30 -Force:$Force -EvictOnForce `
        -ErrorContext 'Failed to retrieve Advanced Hunting table schema' -NonTerminatingError -FlatChildren -Transform {
            param($raw)
            $rows = @($raw | Select-Object -ExpandProperty Tables -ErrorAction Stop)
            return ,$rows
        }
}
