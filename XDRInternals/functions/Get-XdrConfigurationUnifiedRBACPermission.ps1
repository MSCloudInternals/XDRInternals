function Get-XdrConfigurationUnifiedRBACPermission {
    <#
    .SYNOPSIS
        Retrieves Unified RBAC permissions from Microsoft Defender XDR.

    .DESCRIPTION
        Reads permissions from the Defender portal and caches results per tenant
        for 30 minutes. Returns individual entries from a value array or the native response.
        Partial responses trigger a warning and are never cached.

    .PARAMETER Force
        Bypasses the cache and retrieves fresh data from the portal.

    .PARAMETER Name
        Matches permission values using case-insensitive wildcard patterns after caching.
        Records matching multiple patterns are returned once in catalog order.

    .EXAMPLE
        Get-XdrConfigurationUnifiedRBACPermission -Name '*Security*', 'Admin?'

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
        [switch]$Force,

        [Parameter()]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection
    }

    process {
        $cacheKey = "XdrUnifiedRBACPermission"
        $tenantId = $connection.TenantId
        $cached = $null
        if ($Force) {
            Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
        } else {
            $cached = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
        }

        if ($cached.NotValidAfter -gt (Get-Date)) {
            Assert-XdrPortalConnection -Connection $connection
            $response = $cached.Value
        } else {
            $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/permissions"
            $response = Invoke-XdrPortalRequest -Uri $uri -Method Get -ContentType 'application/json' -WebSession $connection.Session -Headers $connection.Headers.Clone() -ErrorAction Stop
            Assert-XdrPortalConnection -Connection $connection
            if ($response -isnot [System.Collections.IList] -and $response.isPartial -eq $true) {
                Write-Warning 'The portal returned a partial list of Unified RBAC permissions.'
            } elseif ($null -ne $response) {
                Set-XdrCache -CacheKey $cacheKey -Value $response -TTLMinutes 30 -TenantId $tenantId
            }
        }

        if ($response -isnot [System.Collections.IList] -and $response.value -is [System.Collections.IList]) {
            $response = $response.value
        }
        if ($Name) { return Select-XdrByNamePattern -Records $response -Name $Name -Property permission }
        return $response
    }
}
