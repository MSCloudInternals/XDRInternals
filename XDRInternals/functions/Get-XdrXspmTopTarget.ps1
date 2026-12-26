function Get-XdrXspmTopTarget {
    <#
    .SYNOPSIS
        Retrieves top targets from Microsoft Defender XDR XSPM attack paths.

    .DESCRIPTION
        Gets the top targets from active and new attack paths in the XSPM (Extended Security Posture Management) API.
        Targets are the critical assets that attackers are attempting to compromise through attack paths.
        Results are summarized by target ID and ordered by the number of attack paths targeting each asset.
        Returns the top 10 targets by default.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Top
        The maximum number of top targets to return. Default is 10.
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
        Get-XdrXspmTopTarget
        Retrieves the top 10 targets from active and new attack paths.

    .EXAMPLE
        Get-XdrXspmTopTarget -Top 10
        Retrieves the top 10 targets from active and new attack paths.

    .EXAMPLE
        Get-XdrXspmTopTarget -Force
        Retrieves the top targets, bypassing the cache.

    .OUTPUTS
        Array or query envelope with -Raw
        Returns an array of target objects containing TargetId, TargetName, and count (number of attack paths).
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
        # Define the top targets query
        $query = @"
AttackPathsV2
| where Status in ('Active', 'New')
| summarize AttackPathsCount=count(), TargetName=take_any(tostring(Target.Name)) by TargetId=tostring(Target.Id)
| order by AttackPathsCount desc, TargetId asc
"@

        $result = Invoke-XdrXspmHuntingQuery -Query $query -ScenarioName "AttackPathOverview_get_attack_paths_top_targets" -Top $Top -Skip $Skip -All:$All -Force:$Force
        if ($Raw) { return $result }
        return $result.data
    }
}
