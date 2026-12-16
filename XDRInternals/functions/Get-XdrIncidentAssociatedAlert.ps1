function Get-XdrIncidentAssociatedAlert {
    <#
    .SYNOPSIS
        Retrieves alerts associated with a specific incident from Microsoft Defender XDR.

    .DESCRIPTION
        Gets all alerts associated with a specific incident ID from Microsoft Defender XDR.
        By default, this cmdlet automatically handles pagination and caches the result.
        With -PageIndex and -PageSize, it retrieves exactly one page without using the all-pages cache.

    .PARAMETER IncidentId
        The ID of the incident to retrieve associated alerts for.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .PARAMETER PageIndex
        Retrieves exactly one 1-based page (1-10) instead of all pages. Defaults to 1 when
        only PageSize is supplied.

    .PARAMETER PageSize
        Number of associated alerts requested on a single page (1-50). Supplying this
        parameter enables single-page mode even if PageIndex is omitted.

    .EXAMPLE
        Get-XdrIncidentAssociatedAlert -IncidentId 2824
        Retrieves all alerts associated with incident 2824.

    .EXAMPLE
        Get-XdrIncidentAssociatedAlert -IncidentId 2824 -PageIndex 2 -PageSize 25
        Retrieves only the second page of up to 25 associated alerts.

    .OUTPUTS
        Object[]
        Returns an array of alert objects associated with the incident.
    #>
    [OutputType([object[]])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [int]$IncidentId,

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [ValidateRange(1, 10)]
        [int]$PageIndex = 1,

        [Parameter()]
        [ValidateRange(1, 50)]
        [int]$PageSize = 30
    )

    begin {
        Update-XdrConnectionSettings

        function Get-AssociatedAlertPageProblem($Response, [int]$RequestedPageSize) {
            if ($null -eq $Response -or $Response -is [array] -or $Response -isnot [pscustomobject] -or
                $Response.items -isnot [array]) {
                return 'Expected a response object with an items array.'
            }
            if ($Response.success -is [bool] -and -not $Response.success) {
                return 'The service reported failure.'
            }
            if ($Response.items.Count -gt $RequestedPageSize) {
                return 'The response contained more alerts than requested.'
            }
            foreach ($item in $Response.items) {
                if ($null -eq $item) {
                    return 'An associated alert row was missing.'
                }
                if ($item.PSObject.BaseObject.GetType() -ne [System.Management.Automation.PSCustomObject]) {
                    return 'An associated alert row was invalid.'
                }
            }
        }
    }

    process {
        if ($PSBoundParameters.ContainsKey('PageIndex') -or $PSBoundParameters.ContainsKey('PageSize')) {
            $Uri = "https://security.microsoft.com/apiproxy/mtp/incidents/$IncidentId/AssociatedAlerts?incidentId=$IncidentId"
            $body = @{
                LookBackInDays = 180
                PageSize       = $PageSize
                PageIndex      = $PageIndex
                SortByField    = 'FirstEventTime'
                SortOrder      = 0
                GroupType      = 'GroupHash'
            } | ConvertTo-Json
            try {
                $result = Invoke-RestMethod -Uri $Uri -Method Post -ContentType 'application/json' -Body $body -WebSession $script:session -Headers $script:headers -ErrorAction Stop
                $problem = Get-AssociatedAlertPageProblem $result $PageSize
                if ($problem) { throw $problem }
                return @($result.items)
            } catch {
                throw [System.InvalidOperationException]::new("Failed to retrieve associated alerts for incident ${IncidentId}.", $_.Exception)
            }
        }

        $cacheKey = "XdrIncidentAssociatedAlert_Verified_$IncidentId"
        $currentCacheValue = Get-XdrCache -CacheKey $cacheKey -ErrorAction SilentlyContinue

        if (-not $Force -and $currentCacheValue.NotValidAfter -gt (Get-Date) -and
            $currentCacheValue.Value -is [array] -and $null -notin $currentCacheValue.Value) {
            Write-Verbose "Using cached XDR Incident Associated Alerts for IncidentId $IncidentId"
            return $currentCacheValue.Value
        }

        if ($Force) {
            Write-Verbose "Force parameter specified, bypassing cache"
        } else {
            Write-Verbose "Cache is missing or expired for IncidentId $IncidentId"
        }

        $allAlerts = [System.Collections.Generic.List[object]]::new()
        $currentPageIndex = 1
        $completePageSize = 30
        $totalPages = 0

        $Uri = "https://security.microsoft.com/apiproxy/mtp/incidents/$IncidentId/AssociatedAlerts?incidentId=$IncidentId"

        do {
            Write-Verbose "Retrieving associated alerts for incident $IncidentId (Page: $currentPageIndex)"

            $body = @{
                LookBackInDays = 180
                PageSize       = $completePageSize
                PageIndex      = $currentPageIndex
                SortByField    = "FirstEventTime"
                SortOrder      = 0
                GroupType      = "GroupHash"
            } | ConvertTo-Json

            try {
                $result = Invoke-RestMethod -Uri $Uri -Method Post -ContentType "application/json" -Body $body -WebSession $script:session -Headers $script:headers -ErrorAction Stop
            } catch {
                throw [System.InvalidOperationException]::new("Failed to retrieve associated alerts for incident $IncidentId on page $currentPageIndex.", $_.Exception)
            }

            $problem = Get-AssociatedAlertPageProblem $result $completePageSize
            if ($problem) {
                throw "Invalid associated alerts response for incident $IncidentId on page ${currentPageIndex}. $problem"
            }

            $pageCount = $result.totalPagesAvailable
            [int]$reportedPages = 0
            if (($pageCount -isnot [ValueType] -and $pageCount -isnot [string]) -or
                -not [int]::TryParse([string]$pageCount, [ref]$reportedPages) -or $reportedPages -lt 0) {
                throw "Invalid associated alerts response for incident $IncidentId on page $currentPageIndex. Expected an items array and a nonnegative integer scalar page count."
            }

            if ($reportedPages -eq 0 -and $result.items.Count -gt 0) {
                throw "Invalid associated alerts response for incident $IncidentId on page $currentPageIndex. The response contained alerts but reported zero pages."
            }

            if ($result.items.Count -eq 0 -and ($currentPageIndex -gt 1 -or $reportedPages -gt 1)) {
                throw "Associated alerts pagination returned an unexpected empty page for incident $IncidentId on page $currentPageIndex."
            }

            # A decrease could stop the read before reaching pages the service already advertised.
            if ($reportedPages -lt $totalPages) {
                throw "Associated alerts pagination changed for incident $IncidentId on page $currentPageIndex. The page count decreased from $totalPages to $reportedPages."
            }

            $totalPages = $reportedPages
            if ($result.items.Count -gt 0) {
                Write-Verbose "Retrieved $($result.items.Count) alert(s) on page $currentPageIndex"
                $allAlerts.AddRange($result.items)
            }
            $currentPageIndex++
        } while ($currentPageIndex -le $totalPages)

        $finalResult = $allAlerts.ToArray()
        
        Set-XdrCache -CacheKey $cacheKey -Value $finalResult -TTLMinutes 10
        
        return $finalResult
    }

    end {
    }
}
