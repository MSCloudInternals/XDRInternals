function Get-XdrExposureManagementMetric {
    <#
    .SYNOPSIS
        Retrieves Exposure Management metrics.

    .DESCRIPTION
        Returns metrics across pages, optionally filtered by initiative ID.

    .PARAMETER InitiativeId
        Matches catalog records against the initiative's metricIds. Accepts InitiativeId
        or Id from pipeline objects. Shared metrics are emitted once per initiative.

    .PARAMETER Highlights
        Defaults to $false for the full catalog. Specify -Highlights for the portal highlights selection.

    .PARAMETER FullData
        Requests full metric data by default. Specify -FullData $false for reduced data.

    .PARAMETER Name
        Matches name against one or more case-insensitive wildcard patterns after caching.

    .PARAMETER Force
        Bypasses the 30-minute tenant cache and refreshes the result.

    .EXAMPLE
        Get-XdrExposureManagementMetric -Name '*risk*','*security*'

    .EXAMPLE
        Get-XdrExposureManagementMetric -Highlights

    .EXAMPLE
        Get-XdrExposureManagementInitiative | Select-Object -First 1 | Get-XdrExposureManagementMetric

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter(ValueFromPipelineByPropertyName)]
        [Alias('Id')]
        [ValidateNotNullOrEmpty()]
        [string]$InitiativeId,

        [switch]$Highlights,

        [bool]$FullData = $true,

        [switch]$Force,

        [Parameter()]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection

        # The portal can ignore initiativeId. Cache only the shared catalog.
        $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/posture/oversight/metrics"
        $uri += '?highlights=' + $Highlights.IsPresent.ToString().ToLowerInvariant()
        $uri += '&fullData=' + $FullData.ToString().ToLowerInvariant()
        $cache = @{
            CacheKey = "XdrExposureManagementMetric_$uri"
            TenantId = $connection.TenantId
            ExactTenant = $true
        }
        $catalog = $null
        if (-not $Force) {
            $entry = Get-XdrCache @cache -ErrorAction SilentlyContinue
            if ($entry.NotValidAfter -gt (Get-Date)) { $catalog = $entry.Value }
        }
    }

    process {
        Assert-XdrPortalConnection -Connection $connection
        if ($InitiativeId) {
            $metricIds = $null
            if ($MyInvocation.ExpectingInput) { $metricIds = $_.metricIds }
            if ($Force -or $null -eq $metricIds) {
                $initiative = Get-XdrExposureManagementInitiative -InitiativeId $InitiativeId -Force:$Force
                Assert-XdrPortalConnection -Connection $connection
                $metricIds = $initiative.metricIds
            }
            if ($null -eq $metricIds) { throw 'Initiative response is missing metricIds.' }
            if ($metricIds.Count -eq 0) { return }
        }

        if ($null -eq $catalog) {
            $catalog = @(Get-XdrPostureCatalog -Connection $connection -Uri $uri -Highlights:$Highlights)
            Assert-XdrPortalConnection -Connection $connection
            Set-XdrCache @cache -Value $catalog -TTLMinutes 30
        }
        $metrics = $catalog
        if ($Name) { $metrics = @(Select-XdrByNamePattern -Records $catalog -Name $Name) }
        foreach ($metric in $metrics) {
            if (-not $InitiativeId -or ($metric.id -and $metricIds -contains $metric.id) -or
                ($metric.metricId -and $metricIds -contains $metric.metricId)) {
                $metric
            }
        }
    }
}
