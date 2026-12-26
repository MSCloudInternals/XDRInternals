function Get-XdrConfigurationUnifiedRBACRoleDefinition {
    <#
    .SYNOPSIS
        Retrieves Unified RBAC role definitions from Microsoft Defender XDR.

    .DESCRIPTION
        Reads role definitions from the Defender portal and caches results per tenant
        for 30 minutes. Returns individual entries from a value array or the native response.

    .PARAMETER Raw
        Returns the full response including isPartial. Partial results trigger a warning and are never cached.

    .PARAMETER Force
        Bypasses the cache and retrieves fresh data from the portal.

    .EXAMPLE
        Get-XdrConfigurationUnifiedRBACRoleDefinition

    .EXAMPLE
        Get-XdrConfigurationUnifiedRBACRoleDefinition -Force -Raw

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter()]
        [switch]$Raw,

        [Parameter()]
        [switch]$Force
    )

    begin {
        Update-XdrConnectionSettings
        $connection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope
    }

    process {
        $cacheKey = "XdrUnifiedRBACRoleDefinition"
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
            $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/roleDefinitions"
            $response = Invoke-XdrPortalRequest -Uri $uri -Method Get -ContentType 'application/json' -WebSession $connection.Session -Headers $connection.Headers.Clone() -ErrorAction Stop
            Assert-XdrPortalConnection -Connection $connection
            if ($null -ne $response -and -not $response.isPartial) {
                Set-XdrCache -CacheKey $cacheKey -Value $response -TTLMinutes 30 -TenantId $tenantId -ExactTenant
            }
        }

        if ($response.isPartial) {
            Write-Warning 'The portal returned a partial list of Unified RBAC role definitions.'
        }
        if ($Raw) {
            return $response
        }

        if ($response -isnot [array] -and $response.value -is [array]) {
            return $response.value
        }
        return $response
    }
}
