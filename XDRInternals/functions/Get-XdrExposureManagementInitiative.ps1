function Get-XdrExposureManagementInitiative {
    <#
    .SYNOPSIS
        Retrieves Exposure Management initiatives or a single initiative.

    .DESCRIPTION
        Returns all matching initiatives across pages, or the detail object for one ID.

    .PARAMETER InitiativeId
        Returns details for the specified initiative.

    .PARAMETER DaysAgo
        Limits the lookback period in days.

    .PARAMETER InitiativeTypes
        Filters by initiative types such as XSPM and TA.

    .PARAMETER CalculationId
        Requests a particular calculation snapshot.

    .PARAMETER Highlights
        Defaults to $false for the full catalog. Specify -Highlights for the portal highlights selection.

    .PARAMETER Name
        Matches name against one or more case-insensitive wildcard patterns after caching.

    .PARAMETER Force
        Bypasses the 30-minute tenant cache and refreshes the result.

    .EXAMPLE
        Get-XdrExposureManagementInitiative -Name '*Ransomware*' | Get-XdrExposureManagementMetric

    .EXAMPLE
        Get-XdrExposureManagementInitiative -DaysAgo 90 -InitiativeTypes XSPM,TA

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory, ParameterSetName = 'Detail')]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ $_ -notin '.', '..' -and $_.Trim().Length -gt 0 })]
        [string]$InitiativeId,

        [Parameter(ParameterSetName = 'List')]
        [ValidateRange(0, 2147483647)]
        [int]$DaysAgo,

        [Parameter(ParameterSetName = 'List')]
        [ValidateNotNullOrEmpty()]
        [string[]]$InitiativeTypes,

        [Parameter(ParameterSetName = 'List')]
        [ValidateNotNullOrEmpty()]
        [string]$CalculationId,

        [Parameter(ParameterSetName = 'List')]
        [switch]$Highlights,

        [switch]$Force,

        [Parameter(ParameterSetName = 'List')]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    $path = '/apiproxy/mtp/posture/oversight/initiatives'
    if ($InitiativeId) {
        $path += '/' + [uri]::EscapeDataString($InitiativeId)
    } else {
        $path += '?highlights=' + $Highlights.IsPresent.ToString().ToLowerInvariant()
        if ($PSBoundParameters.ContainsKey('DaysAgo')) { $path += "&daysAgo=$DaysAgo" }
        for ($i = 0; $i -lt $InitiativeTypes.Count; $i++) {
            $path += "&initiativeTypes[$i]=" + [uri]::EscapeDataString($InitiativeTypes[$i])
        }
        if ($CalculationId) { $path += '&calculationId=' + [uri]::EscapeDataString($CalculationId) }
    }

    $uri = "$(Get-XdrPortalBaseUrl)$path"
    $read = @{
        CacheKey = 'XdrExposureManagementInitiative'
        Variant = Get-XdrRequestCacheFingerprint -Method Get -Uri $uri
        TTLMinutes = 30
        Force = $Force
    }
    if ($InitiativeId) {
        Invoke-XdrPortalRead @read -Path $path -SingleObject -Transform {
            param($result)
            if ($result.id -ne $InitiativeId -or $result.id -isnot [string]) {
                throw 'Unexpected initiative detail response.'
            }
            $result
        }
    } else {
        Invoke-XdrPortalRead @read -FilterName $Name -Fetch {
            param($conn)
            return ,@(Get-XdrPostureCatalog -Connection $conn -Uri $uri -Highlights:$Highlights)
        }
    }
}
