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
        $connection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope -ValidateRouting

        # Empty piped membership skips the catalog read, but still requires a valid connection.
        if (-not $connection.Session -or [string]::IsNullOrWhiteSpace($connection.TenantId) -or
            $connection.TenantId -ne $connection.TenantHeader) {
            throw 'An active Defender portal connection with matching tenant headers is required.'
        }

        # The portal can ignore initiativeId. Cache only the shared catalog.
        $uri = "$($connection.BaseUrl)/apiproxy/mtp/posture/oversight/metrics"
        $uri += '?highlights=' + $Highlights.IsPresent.ToString().ToLowerInvariant()
        $uri += '&fullData=' + $FullData.ToString().ToLowerInvariant()
        $read = @{
            Connection = $connection
            CacheKey = 'XdrExposureManagementMetric'
            Variant = Get-XdrRequestCacheFingerprint -Method Get -Uri $uri
            TTLMinutes = 30
            Force = $Force
            FilterName = $Name
            Fetch = {
                param($conn)
                return ,@(Get-XdrPostureCatalog -Connection $conn -Uri $uri -Highlights:$Highlights)
            }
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

        Invoke-XdrPortalRead @read | Where-Object {
            -not $InitiativeId -or ($_.id -and $metricIds -contains $_.id) -or
                ($_.metricId -and $metricIds -contains $_.metricId)
        }
        # A forced pipeline refreshes each detail but only one shared catalog.
        $read.Force = $false
    }
}
