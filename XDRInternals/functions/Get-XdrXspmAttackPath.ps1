function Get-XdrXspmAttackPath {
    <#
    .SYNOPSIS
        Retrieves attack path data from Microsoft Defender XDR XSPM.

    .DESCRIPTION
        Gets attack path information from the XSPM (Extended Security Posture Management) attack surface API.
        Attack paths represent potential routes attackers could take to compromise critical assets.
        Supports pagination and can retrieve all available attack paths when using the -All parameter.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Top
        The maximum number of attack paths to return from the query. Zero (default) uses the native page boundary.
        Ignored when -All is specified.

    .PARAMETER Skip
        The number of attack paths to skip for pagination. Default is 0.
        Ignored when -All is specified.

    .PARAMETER All
        When specified, retrieves all available attack paths by handling pagination automatically.

    .PARAMETER Raw
        Returns the query envelope with the selected rows in data and their count.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Get-XdrXspmAttackPath
        Retrieves the first page of attack paths.

    .EXAMPLE
        Get-XdrXspmAttackPath -Top 50
        Retrieves the first 50 attack paths.

    .EXAMPLE
        Get-XdrXspmAttackPath -Top 100 -Skip 100
        Retrieves attack paths 101-200 (pagination).

    .EXAMPLE
        Get-XdrXspmAttackPath -All
        Retrieves all available attack paths by automatically handling pagination.

    .EXAMPLE
        Get-XdrXspmAttackPath -All -Force
        Retrieves all attack paths, bypassing the cache.

    .OUTPUTS
        Array or query envelope with -Raw
        Returns an array of attack path objects containing entry points, targets, paths, risk scores, and status information.
    #>
    [OutputType([System.Object[]])]
    [CmdletBinding()]
    param (
        [Parameter()]
        [ValidateRange(0, 2147483647)]
        [int]$Top = 0,

        [Parameter()]
        [ValidateRange(0, 2147483647)]
        [int]$Skip = 0,

        [Parameter()]
        [switch]$All,

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $query = "AttackPathsV2"
        $result = Invoke-XdrXspmHuntingQuery -Query $query -ScenarioName "AttackPathOverview_get_has_attack_paths" -Top $Top -Skip $Skip -All:$All -Force:$Force
        if ($Raw) { return $result }
        return $result.data
    }
}
