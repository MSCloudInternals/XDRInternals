function Get-XdrTenantContext {
    <#
    .SYNOPSIS
        Retrieves the tenant context information from Microsoft Defender XDR.

    .DESCRIPTION
        Gets the tenant context information from the Microsoft Defender XDR portal,
        including tenant settings and configuration details.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Get-XdrTenantContext
        Retrieves the tenant context using cached data if available.

    .EXAMPLE
        Get-XdrTenantContext -Force
        Forces a fresh retrieval of the tenant context, bypassing the cache.

    .OUTPUTS
        Object
        Returns the tenant context configuration object.
    #>
    [CmdletBinding()]
    param (
        [Parameter()]
        [switch]$Force
    )

    Invoke-XdrPortalRead -Path '/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true' -AllowLegacyRouting `
        -CacheKey XdrTenantContext -TTLMinutes 30 -Force:$Force -EvictOnForce `
        -ErrorContext 'Failed to retrieve XDR Tenant Context' -Transform {
            param($raw, $connection)
            if ($raw.AuthInfo.TenantId -and $connection.CacheTenantId -and $raw.AuthInfo.TenantId -ne $connection.CacheTenantId) {
                throw 'TenantContext conflicts with the active connection.'
            }
            $raw
        }
}
