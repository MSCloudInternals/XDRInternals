function Get-XdrEndpointLicenseReport {
    <#
    .SYNOPSIS
        Retrieves license usage report for Microsoft Defender for Endpoint.

    .DESCRIPTION
        Retrieves license usage report for Microsoft Defender for Endpoint.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Get-XdrEndpointLicenseReport
        Retrieves license usage report for Microsoft Defender for Endpoint.

    .EXAMPLE
        Get-XdrEndpointLicenseReport -Force
        Forces a fresh retrieval, bypassing the cache.

    .OUTPUTS
        Object
        Returns the API response.
    #>
    [CmdletBinding()]
    param (
        [Parameter()]
        [switch]$Force
    )

    Invoke-XdrPortalRead -Path '/apiproxy/mtp/k8sMachineApi/ine/machineapiservice/machines/skuReport' -AllowLegacyRouting `
        -CacheKey GetXdrEndpointLicenseReport -TTLMinutes 30 -Force:$Force -EvictOnForce `
        -ErrorContext 'Failed to retrieve endpoint license report' -NonTerminatingError -Transform {
            param($raw)
            if ($null -eq $raw.PSObject.Properties['sums']) { throw "The response is missing the sums field." }
            return ,$raw.sums
        }
}
