function Get-XdrEndpointConfigurationAuthenticatedTelemetry {
    <#
    .SYNOPSIS
        Retrieves the Authenticated Telemetry status for Microsoft Defender for Endpoint.

    .DESCRIPTION
        Gets the Authenticated Telemetry status for Microsoft Defender for Endpoint.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Get-XdrEndpointConfigurationAuthenticatedTelemetry
        Retrieves the Authenticated Telemetry status for Microsoft Defender for Endpoint.

    .EXAMPLE
        Get-XdrEndpointConfigurationAuthenticatedTelemetry -Force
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

    Invoke-XdrPortalRead -Path '/apiproxy/mtp/responseApiPortal/senseauth/allownonauthsense' -AllowLegacyRouting `
        -CacheKey GetXdrEndpointConfigurationAuthenticatedTelemetry -TTLMinutes 30 -Force:$Force `
        -ErrorContext 'Failed to retrieve authenticated telemetry configuration' -NonTerminatingError
}
