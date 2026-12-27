function Get-XdrConfigurationUnifiedRBACWorkspace {
    <#
    .SYNOPSIS
        Retrieves Unified RBAC workspaces from Microsoft Defender XDR.

    .DESCRIPTION
        Lists workspaces from the portal's workspace ID map. Each sync status option has a separate 30-minute tenant cache.

    .PARAMETER IncludeWorkspaceSyncStatus
        Requests workspace synchronization status without checking enablement eligibility.

    .PARAMETER Name
        Matches workspace names against one or more wildcard patterns after caching.

    .PARAMETER Force
        Refreshes the selected workspace cache.

    .EXAMPLE
        Get-XdrConfigurationUnifiedRBACWorkspace -Name 'Prod*' -IncludeWorkspaceSyncStatus
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [switch]$IncludeWorkspaceSyncStatus,

        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name,

        [switch]$Force
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection
    }

    process {
        $cache = @{
            CacheKey = "XdrUnifiedRBACWorkspace-$($IncludeWorkspaceSyncStatus.IsPresent)"
            TenantId = $connection.TenantId
            ExactTenant = $true
        }
        $cached = $null
        if ($Force) {
            Clear-XdrCache @cache
        } else {
            $cached = Get-XdrCache @cache -ErrorAction SilentlyContinue
        }
        if ($cached.NotValidAfter -gt (Get-Date)) {
            Assert-XdrPortalConnection -Connection $connection
            $response = $cached.Value
        } else {
            $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/workspaces"
            if ($IncludeWorkspaceSyncStatus) {
                $uri += '?includeCanWorkspaceBeEnabled=false&includeWorkspaceSyncStatus=true'
            }
            $response = Invoke-XdrPortalRequest -Uri $uri -Method Get -ContentType 'application/json' -WebSession $connection.Session -Headers $connection.Headers.Clone() -ErrorAction Stop
            Assert-XdrPortalConnection -Connection $connection
            if ($null -ne $response) {
                Set-XdrCache @cache -Value $response -TTLMinutes 30
            }
        }

        $records = $response
        if ($response -isnot [System.Collections.IList]) {
            $records = $response.workspaces
            if ($records -is [System.Collections.IDictionary]) {
                $records = $records.Values
            } elseif ($records -isnot [System.Collections.IList]) {
                $records = @(foreach ($entry in $records.PSObject.Properties) { $entry.Value })
            }
        }
        if ($Name) { return Select-XdrByNamePattern -Records $records -Name $Name -Property workspaceName }
        return $records
    }
}
