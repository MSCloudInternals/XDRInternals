function Get-XdrXspmTopEntryPoint {
    <#
    .SYNOPSIS
        Retrieves top entry points from Microsoft Defender XDR XSPM attack paths.

    .DESCRIPTION
        Gets the top entry points from active and new attack paths in the XSPM (Extended Security Posture Management) API.
        Entry points are the initial access points that attackers could use to begin an attack path.
        Results are summarized by entry point ID and ordered by the number of attack paths using each entry point.
        Returns the top 10 entry points by default.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Top
        The maximum number of top entry points to return. Default is 10.
        Ignored when -All is specified.

    .PARAMETER Skip
        Skips this many ranked results. Ignored when -All is specified.

    .PARAMETER All
        Returns all ranked results across pages.

    .PARAMETER Raw
        Returns the query envelope with the selected rows in data and their count.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Get-XdrXspmTopEntryPoint
        Retrieves the top 10 entry points from active and new attack paths.

    .EXAMPLE
        Get-XdrXspmTopEntryPoint -Force
        Retrieves the top entry points, bypassing the cache.

    .OUTPUTS
        Array or query envelope with -Raw
        Returns an array of entry point objects containing EntryPointId, EntryPointName, and AttackPathsCount.
    #>
    [OutputType([System.Object[]])]
    [CmdletBinding()]
    param (
        [Parameter()]
        [ValidateRange(0, 2147483647)]
        [int]$Top = 10,

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [ValidateRange(0, 2147483647)]
        [int]$Skip = 0,

        [Parameter()]
        [switch]$All,

        [Parameter()]
        [switch]$Raw
    )

    process {
        # Define the top entry points query
        $query = @"
AttackPathsV2
| where Status in ('Active', 'New')
| summarize AttackPathsCount=count(), EntryPointName=take_any(tostring(EntryPoint.Name)) by EntryPointId=tostring(EntryPoint.Id)
| order by AttackPathsCount desc, EntryPointId asc
"@

        $result = Invoke-XdrXspmHuntingQuery -Query $query -ScenarioName "AttackPathOverview_get_attack_paths_top_entry_points" -Top $Top -Skip $Skip -All:$All -Force:$Force
        if ($Raw) { return $result }
        return $result.data
    }
}
