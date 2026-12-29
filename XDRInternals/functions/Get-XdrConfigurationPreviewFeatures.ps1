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

    Invoke-XdrPortalRead -CacheKey GetXdrConfigurationPreviewFeatures -TTLMinutes 30 -Force:$Force `
        -EvictOnForce -AllowLegacyRouting -SingleObject -Fetch {
        param($connection)

        # Publish the ordered summary only after all four reads use the same connection.
        $paths = [ordered]@{
            'XDR+MDI' = '/apiproxy/mtp/settings/GetPreviewExperienceSetting?context=MtpContext'
            MDE       = '/apiproxy/mtp/settings/GetPreviewExperienceSetting?context=MdatpContext'
            MDA       = '/apiproxy/mcas/cas/api/v1/preview_features/get/'
            MDC       = '/apiproxy/mdc/management/optin'
        }
        $result = [ordered]@{}
        foreach ($service in $paths.Keys) {
            Write-Verbose "Retrieving preview feature settings for $service"
            $uri = $connection.BaseUrl + $paths[$service]
            $response = Invoke-XdrBoundPortalRead -Connection $connection -Uri $uri
            $property = if ($service -eq 'MDA') { 'previewFeaturesEnabled' } else { 'IsOptIn' }
            $value = $response.$property
            $result[$service] = if ($value -eq $true) { 'Enabled' } elseif ($value -eq $false) { 'Disabled' } else { 'Unknown' }
        }
        return $result
    }
}
