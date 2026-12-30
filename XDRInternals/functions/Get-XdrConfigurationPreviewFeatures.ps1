function Get-XdrConfigurationPreviewFeatures {
    <#
    .SYNOPSIS
        Retrieves the configuration for Defender XDR Preview features.

    .DESCRIPTION
        Retrieves the configuration for Defender XDR Preview features.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Get-XdrConfigurationPreviewFeatures
        Retrieves the configuration for Defender XDR Preview features.

    .EXAMPLE
        Get-XdrConfigurationPreviewFeatures -Force
        Forces a fresh retrieval, bypassing the cache.

    .OUTPUTS
        System.Collections.Specialized.OrderedDictionary
        Returns the API response.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '')]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    [CmdletBinding()]
    param (
        [Parameter()]
        [switch]$Force
    )

    Get-XdrPreviewFeatureSummary -Force:$Force
}
