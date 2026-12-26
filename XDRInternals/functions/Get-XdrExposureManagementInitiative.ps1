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

    begin {
        $connection = Initialize-XdrCollectionReadConnection
    }

    process {
        Assert-XdrPortalConnection -Connection $connection
        $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/posture/oversight/initiatives"
        if ($InitiativeId) {
            $uri += '/' + [uri]::EscapeDataString($InitiativeId)
        } else {
            $uri += '?highlights=' + $Highlights.IsPresent.ToString().ToLowerInvariant()
            if ($PSBoundParameters.ContainsKey('DaysAgo')) { $uri += "&daysAgo=$DaysAgo" }
            for ($i = 0; $i -lt $InitiativeTypes.Count; $i++) {
                $uri += "&initiativeTypes[$i]=" + [uri]::EscapeDataString($InitiativeTypes[$i])
            }
            if ($CalculationId) { $uri += '&calculationId=' + [uri]::EscapeDataString($CalculationId) }
        }
        $cache = @{
            CacheKey = "XdrExposureManagementInitiative_$uri"
            TenantId = $connection.TenantId
            ExactTenant = $true
        }
        if (-not $Force) {
            $entry = Get-XdrCache @cache -ErrorAction SilentlyContinue
            if ($entry.NotValidAfter -gt (Get-Date)) {
                Assert-XdrPortalConnection -Connection $connection
                if ($Name) { return Select-XdrByNamePattern -Records $entry.Value -Name $Name }
                return $entry.Value
            }
        }

        if ($InitiativeId) {
            $result = Invoke-XdrPortalRequest -Uri $uri -Method Get -ContentType 'application/json' -Headers $connection.Headers.Clone() -WebSession $connection.Session
            if ($result.id -ne $InitiativeId -or $result.id -isnot [string]) {
                throw 'Unexpected initiative detail response.'
            }
        } else {
            $result = @(Get-XdrPostureCatalog -Connection $connection -Uri $uri -Highlights:$Highlights)
        }
        Assert-XdrPortalConnection -Connection $connection
        Set-XdrCache @cache -Value $result -TTLMinutes 30
        if ($Name) { return Select-XdrByNamePattern -Records $result -Name $Name }
        return $result
    }
}
