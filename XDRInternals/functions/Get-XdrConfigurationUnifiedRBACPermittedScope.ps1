function Get-XdrConfigurationUnifiedRBACPermittedScope {
    <#
    .SYNOPSIS
        Retrieves permitted Unified RBAC scopes from Microsoft Defender XDR.

    .DESCRIPTION
        Queries current permissions and returns individual scope records. Use Raw to inspect each scope type's hasAllAndFuture flag.

    .PARAMETER Workloads
        Workload identifiers. Defaults to an empty list for an unrestricted query.

    .PARAMETER DataCollectionIds
        Data collection identifiers. Defaults to an empty list.

    .PARAMETER IncludeFutureDataSources
        Includes future data sources by default. Specify -IncludeFutureDataSources:$false to exclude them.

    .PARAMETER RequireOnlyReadPermission
        Requests scopes requiring only read permission. Defaults to false.

    .PARAMETER Raw
        Returns the complete scopeTypeToScopes response envelope.

    .PARAMETER Name
        Matches scope display names against one or more wildcard patterns.

    .EXAMPLE
        Get-XdrConfigurationUnifiedRBACPermittedScope -Name 'Prod*'
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType([pscustomobject])]
    param (
        [string[]]$Workloads = @(),

        [string[]]$DataCollectionIds = @(),

        [switch]$IncludeFutureDataSources,

        [switch]$RequireOnlyReadPermission,

        [Parameter(ParameterSetName = 'Raw')]
        [switch]$Raw,

        [Parameter(ParameterSetName = 'List')]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection
    }

    process {
        $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/scoping/permittedScopesV2"
        $body = ConvertTo-Json -InputObject @{
            workloads = @($Workloads)
            dataCollectionIds = @($DataCollectionIds)
            includeFutureDataSources = (-not $PSBoundParameters.ContainsKey("IncludeFutureDataSources") -or $IncludeFutureDataSources)
            requireOnlyReadPermission = [bool]$RequireOnlyReadPermission
        } -Compress
        $response = Invoke-XdrPortalRequest -Uri $uri -Method Post -ContentType 'application/json' -Body $body -WebSession $connection.Session -Headers $connection.Headers.Clone() -ErrorAction Stop
        Assert-XdrPortalConnection -Connection $connection
        if ($Raw) { return $response }

        $groups = $response.scopeTypeToScopes
        if ($groups -is [System.Collections.IDictionary]) {
            $groups = $groups.Values
        } else {
            $groups = @(foreach ($entry in $groups.PSObject.Properties) { $entry.Value })
        }
        foreach ($group in $groups) {
            if ($group.scopes -isnot [System.Collections.IList]) { continue }
            if ($Name) {
                Select-XdrByNamePattern -Records $group.scopes -Name $Name -Property displayName
            } else {
                $group.scopes
            }
        }
    }
}
