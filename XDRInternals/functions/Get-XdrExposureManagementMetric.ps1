function Get-XdrExposureManagementMetric {
    <#
    .SYNOPSIS
        Retrieves Exposure Management metrics.

    .DESCRIPTION
        Returns metrics across pages, optionally filtered by initiative ID.

    .PARAMETER InitiativeId
        Filters by initiative. Accepts InitiativeId or Id from pipeline objects.

    .PARAMETER Highlights
        Returns only the portal highlights selection.

    .PARAMETER FullData
        Requests full metric data by default. Specify -FullData $false for reduced data.

    .PARAMETER Force
        Bypasses the 30-minute tenant cache and refreshes the result.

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

        [switch]$Force
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection
    }

    process {
        Assert-XdrPortalConnection -Connection $connection
        $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/posture/oversight/metrics"
        $uri += '?highlights=' + $Highlights.IsPresent.ToString().ToLowerInvariant()
        $uri += '&fullData=' + $FullData.ToString().ToLowerInvariant()
        if ($InitiativeId) { $uri += '&initiativeId=' + [uri]::EscapeDataString($InitiativeId) }
        $cache = @{
            CacheKey = "XdrExposureManagementMetric_$uri"
            TenantId = $connection.TenantId
            ExactTenant = $true
        }
        if (-not $Force) {
            $entry = Get-XdrCache @cache -ErrorAction SilentlyContinue
            if ($entry.NotValidAfter -gt (Get-Date)) {
                Assert-XdrPortalConnection -Connection $connection
                return $entry.Value
            }
        }

        $result = @(Get-XdrPostureCatalog -Connection $connection -Uri $uri -Highlights:$Highlights)
        Assert-XdrPortalConnection -Connection $connection
        Set-XdrCache @cache -Value $result -TTLMinutes 30
        foreach ($metric in $result) { $metric }
    }
}
