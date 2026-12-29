function Get-XdrStreamingApiConfiguration {
    <#
    .SYNOPSIS
        Retrieves Streaming API configuration from Microsoft Defender XDR.

    .DESCRIPTION
        Gets the Streaming API data export settings from the Microsoft Defender XDR portal,
        including workspace properties and log streaming configuration.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Get-XdrStreamingApiConfiguration
        Retrieves the Streaming API configuration using cached data if available.

    .EXAMPLE
        Get-XdrStreamingApiConfiguration -Force
        Forces a fresh retrieval of the Streaming API configuration, bypassing the cache.

    .OUTPUTS
        Array
        Returns the value property containing streaming API export settings.
    #>
    [CmdletBinding()]
    param (
        [Parameter()]
        [switch]$Force
    )

    Invoke-XdrPortalRead -Path '/apiproxy/mtp/wdatpApi/dataexportsettings' -AllowLegacyRouting `
        -CacheKey XdrStreamingApiConfiguration -TTLMinutes 30 -Force:$Force -EvictOnForce `
        -ErrorContext 'Failed to retrieve Streaming API configuration' -NonTerminatingError -Transform { param($raw) return ,$raw.value }
}
