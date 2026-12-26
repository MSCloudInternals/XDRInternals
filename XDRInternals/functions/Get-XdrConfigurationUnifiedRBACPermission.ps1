function Get-XdrConfigurationUnifiedRBACPermission {
    <#
    .SYNOPSIS
        Retrieves Unified RBAC permissions from Microsoft Defender XDR.

    .DESCRIPTION
        Reads permissions from the Defender portal and caches results per tenant
        for 30 minutes. Returns individual entries from a value array or the native response.

    .PARAMETER Force
        Bypasses the cache and retrieves fresh data from the portal.

    .EXAMPLE
        Get-XdrConfigurationUnifiedRBACPermission

    .EXAMPLE
        Get-XdrConfigurationUnifiedRBACPermission -Force

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter()]
        [switch]$Force
    )

    begin {
        Update-XdrConnectionSettings
        $connection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope
    }

    process {
        $cacheKey = "XdrUnifiedRBACPermission"
        $tenantId = $connection.CacheTenantId
        $cached = $null
        if ($Force) {
            Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ExactTenant
        } else {
            $cached = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ExactTenant -ErrorAction SilentlyContinue
        }

        if ($cached.NotValidAfter -gt (Get-Date)) {
            Assert-XdrPortalConnection -Connection $connection
            $response = $cached.Value
        } else {
            $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/permissions"
            $response = Invoke-XdrPortalRequest -Uri $uri -Method Get -ContentType 'application/json' -WebSession $connection.Session -Headers $connection.Headers.Clone() -ErrorAction Stop
            Assert-XdrPortalConnection -Connection $connection
            if ($null -ne $response) {
                Set-XdrCache -CacheKey $cacheKey -Value $response -TTLMinutes 30 -TenantId $tenantId -ExactTenant
            }
        }

        if ($response -isnot [array] -and $response.value -is [array]) {
            return $response.value
        }
        return $response
    }
}
