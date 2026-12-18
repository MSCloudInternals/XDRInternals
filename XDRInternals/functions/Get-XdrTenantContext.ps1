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

    begin {
        Update-XdrConnectionSettings
        $connection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope
        $cacheScope = @{ TenantId = $connection.CacheTenantId; ExactTenant = $true }
        $requestHeaders = if ($null -ne $connection.Headers) { @{} + $connection.Headers }
    }
    process {
        Assert-XdrPortalConnection -Connection $connection
        try {
            $currentCacheValue = Get-XdrCache -CacheKey "XdrTenantContext" @cacheScope -ErrorAction SilentlyContinue
        } catch {
            $currentCacheValue = $null
        }
        if (-not $Force -and $currentCacheValue.NotValidAfter -gt (Get-Date)) {
            Write-Verbose "Using cached XDR Tenant Context"
            Assert-XdrPortalConnection -Connection $connection
            return $currentCacheValue.Value
        } elseif ($Force) {
            Write-Verbose "Force parameter specified, bypassing cache"
            Assert-XdrPortalConnection -Connection $connection
            Clear-XdrCache -CacheKey "XdrTenantContext" @cacheScope
        } else {
            Write-Verbose "XDR Tenant Context cache is missing or expired"
        }
        Write-Verbose "Retrieving XDR Tenant Context"
        try {
            Assert-XdrPortalConnection -Connection $connection
            $XdrTenantContext = Invoke-RestMethod -Uri "https://security.microsoft.com/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true" -ContentType "application/json" -WebSession $connection.Session -Headers $requestHeaders
            Assert-XdrPortalConnection -Connection $connection
            Set-XdrCache -CacheKey "XdrTenantContext" @cacheScope -Value $XdrTenantContext -TTLMinutes 30
            Assert-XdrPortalConnection -Connection $connection
            return $XdrTenantContext
        } catch {
            throw "Failed to retrieve XDR Tenant Context: $($_.Exception.Message)"
        }
    }
    
    end {
    }
}
