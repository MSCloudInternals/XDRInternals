function Get-XdrConfigurationUnifiedRBACRoleAssignment {
    <#
    .SYNOPSIS
        Retrieves Unified RBAC role assignments for a role definition from Microsoft Defender XDR.

    .DESCRIPTION
        Reads role assignments for a role definition from the Defender portal and caches results per tenant
        for 30 minutes. Returns individual entries from a value array or the native response.
        Partial responses trigger a warning and are never cached.

    .PARAMETER RoleDefinitionId
        The role definition UUID. Accepts an ID or a role definition with an Id property.

    .PARAMETER Force
        Bypasses the cache and retrieves fresh data from the portal.

    .PARAMETER Name
        Matches displayName values using case-insensitive wildcard patterns after caching.
        Records matching multiple patterns are returned once in catalog order.

    .EXAMPLE
        Get-XdrConfigurationUnifiedRBACRoleDefinition | Get-XdrConfigurationUnifiedRBACRoleAssignment -Name '*Security*', 'Admin?'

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
        $cacheKey = "XdrUnifiedRBACRoleAssignment-$RoleDefinitionId"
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
            $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/roleDefinitions/$RoleDefinitionId/roleAssignments"
            $response = Invoke-XdrPortalRequest -Uri $uri -Method Get -ContentType 'application/json' -WebSession $connection.Session -Headers $connection.Headers.Clone() -ErrorAction Stop
            Assert-XdrPortalConnection -Connection $connection
            if ($response -isnot [System.Collections.IList] -and $response.isPartial -eq $true) {
                Write-Warning 'The portal returned a partial list of Unified RBAC role assignments.'
            } elseif ($null -ne $response) {
                Set-XdrCache -CacheKey $cacheKey -Value $response -TTLMinutes 30 -TenantId $tenantId
            }
        }

        if ($response -isnot [System.Collections.IList] -and $response.value -is [System.Collections.IList]) {
            $response = $response.value
        }
        if ($Name) { return Select-XdrByNamePattern -Records $response -Name $Name -Property displayName }
        return $response
    }
}
