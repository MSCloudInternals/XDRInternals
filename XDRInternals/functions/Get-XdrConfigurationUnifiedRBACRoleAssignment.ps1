function Get-XdrConfigurationUnifiedRBACRoleAssignment {
    <#
    .SYNOPSIS
        Retrieves Unified RBAC role assignments for a role definition from Microsoft Defender XDR.

    .DESCRIPTION
        Reads role assignments for a role definition from the Defender portal and caches results per tenant
        for 30 minutes. Returns individual entries from a value array or the native response.

    .PARAMETER RoleDefinitionId
        The role definition UUID. Accepts an ID or a role definition with an Id property.

    .PARAMETER Force
        Bypasses the cache and retrieves fresh data from the portal.

    .EXAMPLE
        Get-XdrConfigurationUnifiedRBACRoleDefinition | Get-XdrConfigurationUnifiedRBACRoleAssignment

    .EXAMPLE
        Get-XdrConfigurationUnifiedRBACRoleAssignment -RoleDefinitionId 11111111-2222-3333-4444-555555555555 -Force

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [Alias('Id')]
        [ValidatePattern('^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z')]
        [string]$RoleDefinitionId,

        [Parameter()]
        [switch]$Force
    )

    begin {
        Update-XdrConnectionSettings
        $connection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope
    }

    process {
        $cacheKey = "XdrUnifiedRBACRoleAssignment-$RoleDefinitionId"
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
            $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/roleDefinitions/$RoleDefinitionId/roleAssignments"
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
