function Get-XdrTvmProductPageSet {
    <#
    .SYNOPSIS
        Retrieves and verifies a paged TVM product inventory before it can be cached.
    .DESCRIPTION
        Reads inventory pages until the requested limit or the reported total has been
        reached. A failed or prematurely empty page terminates the operation.
    .PARAMETER BaseUri
        TVM inventory endpoint selected by the calling cmdlet.
    .PARAMETER Headers
        Session headers for the TVM request.
    .PARAMETER MaxResults
        Maximum number of items requested. Zero selects the whole inventory.
    .PARAMETER DisplayName
        Name of the inventory used in progress and error output.
    .PARAMETER ValidateBoundedRead
        Checks reported totals and row overlap for a bounded read before cache invalidation.
    .PARAMETER CountOnly
        Returns only the validated count from the first page.
    .EXAMPLE
        Get-XdrTvmProductPageSet -BaseUri $productsUri -Headers $tvmHeaders -DisplayName 'products'
        Retrieves the complete products result and its reported count.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [string]$BaseUri,
        [hashtable]$Headers,
        [int]$MaxResults = 0,
        [string]$DisplayName = "items",
        [switch]$ValidateBoundedRead,
        [switch]$CountOnly
    )

    function ConvertTo-ComparableProductValue {
        param($Value, [int]$RemainingDepth = 100)

        if ($RemainingDepth -lt 0) { throw 'Product payload exceeds the comparison depth.' }
        if ($Value -is [System.Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject]) {
            $dictionary = $Value -is [System.Collections.IDictionary]
            [string[]]$names = if ($dictionary) { @($Value.psbase.Keys) } else { @($Value.PSObject.Properties.Name) }
            if ($null -ne $names) { [Array]::Sort($names, [StringComparer]::Ordinal) }
            $ordered = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
            foreach ($name in $names) {
                $memberValue = if ($dictionary) { ,$Value[$name] } else { ,$Value.PSObject.Properties[$name].Value }
                $ordered.Add($name, (ConvertTo-ComparableProductValue $memberValue ($RemainingDepth - 1)))
            }
            return $ordered
        }
        if ($Value -is [array]) {
            $items = [object[]]::new($Value.Length)
            for ($index = 0; $index -lt $Value.Length; $index++) {
                $items[$index] = ConvertTo-ComparableProductValue $Value[$index] ($RemainingDepth - 1)
            }
            return ,$items
        }
        if ($Value -is [System.Management.Automation.PSObject]) { return $Value.PSObject.BaseObject }
        return $Value
    }

    $allResults = [System.Collections.Generic.List[object]]::new()
    $pageIndex = 1
    $totalResults = 0
    $maxPages = 1000  # Safety limit
    $productPages = [System.Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal)
    $productMultiplicity = [System.Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal)
    $pageProductCounts = [System.Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal)
    $hasProductOverlap = $false
    $productComparisonUnavailable = $false
    $hasInconsistentTotal = $false
    $pageSizeQuery = if (-not $CountOnly -and $MaxResults -eq 0) { '&pageSize=100' } else { '' }

    do {
        $uri = "$BaseUri`?pageIndex=$pageIndex$pageSizeQuery"
        Write-Verbose "Fetching page $pageIndex"

        try {
            $response = Invoke-XdrPortalRequest -Uri $uri -Method Get -ContentType "application/json" -WebSession $script:session -Headers $Headers -ErrorAction Stop
        } catch {
            throw [System.InvalidOperationException]::new("Failed to retrieve $DisplayName (page $pageIndex).", $_.Exception)
        }

        if ($null -eq $response -or $response -is [array] -or
            ($response.success -is [bool] -and -not $response.success) -or
            (-not $CountOnly -and $response.results -isnot [array])) {
            throw "Invalid inventory response for $DisplayName (page $pageIndex)."
        }

        $countValue = $response.numOfResults
        if ($pageIndex -eq 1 -or (($ValidateBoundedRead -or $targetCount -eq $totalResults) -and $null -ne $countValue)) {
            [long]$reportedCount = 0
            $validCount = ($countValue -is [int] -or $countValue -is [long] -or $countValue -is [string]) -and
                [long]::TryParse([string]$countValue, [Globalization.NumberStyles]::None, [cultureinfo]::InvariantCulture, [ref]$reportedCount)
            if ($pageIndex -gt 1) {
                $hasInconsistentTotal = $hasInconsistentTotal -or -not $validCount -or $reportedCount -ne $totalResults
            } elseif (-not $validCount) {
                throw "Invalid total count for $DisplayName."
            } else {
                if ($CountOnly) {
                    if ($response.results -is [array] -and $response.results.Count -gt $reportedCount) {
                        throw "The $DisplayName response contained more rows than the reported total allows."
                    }
                    return @{ TotalCount = $reportedCount }
                }
                $totalResults = $reportedCount
                $targetCount = if ($MaxResults -gt 0 -and $MaxResults -lt $totalResults) { $MaxResults } else { $totalResults }
                Write-Information "Total $DisplayName available: $totalResults$(if ($MaxResults -gt 0 -and $MaxResults -lt $totalResults) { " (retrieving top $MaxResults)" })" -InformationAction Continue
            }
        }

        if (($pageIndex -eq 1 -or $ValidateBoundedRead -or $targetCount -eq $totalResults) -and
            -not $hasInconsistentTotal -and $response.results.Count -gt ($totalResults - $allResults.Count)) {
            throw "The $DisplayName response on page $pageIndex contained more rows than the reported total allows."
        }

        # Full reads need multiplicities even when a retry completes on one page.
        $compareRows = -not $productComparisonUnavailable -and
            ($targetCount -eq $totalResults -or
            ($ValidateBoundedRead -and ($pageIndex -gt 1 -or $response.results.Count -lt $targetCount)))
        if ($compareRows) { $pageProductCounts.Clear() }

        if ($response.results.Count -gt 0) {
            foreach ($item in $response.results) {
                if ($null -eq $item) {
                    throw "A product row was missing from the $DisplayName response on page $pageIndex."
                }
                if ($item -isnot [System.Management.Automation.PSCustomObject] -and $item -isnot [System.Collections.IDictionary]) {
                    throw "A product row was invalid in the $DisplayName response on page $pageIndex."
                }
                if ($compareRows) {
                    try {
                        $comparable = ConvertTo-ComparableProductValue $item
                        $key = ConvertTo-Json -InputObject $comparable -Depth 100 -Compress -WarningAction Stop -ErrorAction Stop
                        if (-not $productPages.ContainsKey($key)) {
                            $productPages.Add($key, $pageIndex)
                        } elseif ($productPages[$key] -ne $pageIndex) {
                            $hasProductOverlap = $true
                        }
                        [int]$countOnPage = 0
                        $null = $pageProductCounts.TryGetValue($key, [ref]$countOnPage)
                        $countOnPage++
                        $pageProductCounts[$key] = $countOnPage
                        if (-not $productMultiplicity.ContainsKey($key) -or $countOnPage -gt $productMultiplicity[$key]) {
                            $productMultiplicity[$key] = $countOnPage
                        }
                    } catch {
                        $productComparisonUnavailable = $true
                        $compareRows = $false
                    }
                }
                if ($MaxResults -eq 0 -or $allResults.Count -lt $MaxResults) {
                    $allResults.Add($item)
                }
            }
        }

        # Progress bar for large result sets
        if ($targetCount -gt 25) {
            $percentComplete = [math]::Min(100, [math]::Round(($allResults.Count / $targetCount) * 100))
            Write-Progress -Activity "Retrieving $DisplayName" -Status "$($allResults.Count) of $targetCount" -PercentComplete $percentComplete
        }

        $pageIndex++
    } while ($allResults.Count -lt $targetCount -and $response.results.Count -gt 0 -and $pageIndex -le $maxPages)

    if ($targetCount -gt 25) {
        Write-Progress -Activity "Retrieving $DisplayName" -Completed
    }

    if ($allResults.Count -ne $targetCount) {
        throw "Incomplete $DisplayName inventory: received $($allResults.Count) of $targetCount requested results."
    }
    return @{
        Results    = $allResults.ToArray()
        TotalCount = $totalResults
        ProductMultiplicity = $productMultiplicity
        HasProductOverlap = $hasProductOverlap
        ProductComparisonUnavailable = $productComparisonUnavailable
        HasInconsistentTotal = $hasInconsistentTotal
    }
}

function Get-XdrPostureCatalog {
    <#
    .SYNOPSIS
        Reads the paged Exposure Management oversight results or one highlights selection.
    .EXAMPLE
        Get-XdrPostureCatalog -Connection $connection -Uri $uri
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]$Connection,
        [Parameter(Mandatory)][string]$Uri,
        [switch]$Highlights
    )

    $rows = [System.Collections.Generic.List[object]]::new()
    $ids = [System.Collections.Generic.HashSet[string]]::new()
    $headers = $Connection.Headers.Clone()
    for ($page = 1; $page -le 1000; $page++) {
        $pageUri = $Uri
        if (-not $Highlights) {
            $pageUri += "&pagination.pageNumber=$page&pagination.numberOfPageRecords=100"
        }
        Assert-XdrPortalConnection -Connection $Connection
        $response = Invoke-XdrPortalRequest -Uri $pageUri -Method Get -ContentType 'application/json' -WebSession $Connection.Session -Headers $headers
        Assert-XdrPortalConnection -Connection $Connection
        $count = Get-XdrPortalPageCount -Response $response -CountProperty recordsCount -DisplayName 'Exposure Management' -PageIndex $page
        if ($page -eq 1) {
            $total = $count
            if ($response.calculationId -and $Uri -notmatch '[?&]calculationId=') {
                $Uri += '&calculationId=' + [uri]::EscapeDataString($response.calculationId)
            }
        }
        # Windows PowerShell can unwrap a single result into a record.
        $results = $response.results
        if ($results -isnot [System.Collections.IList] -and
            $results -isnot [System.Collections.IDictionary] -and
            $results.PSObject.BaseObject -isnot [System.Management.Automation.PSCustomObject]) {
            throw "Invalid Exposure Management results on page $page."
        }
        $pageRows = [object[]]$results
        if ($count -ne $total -or $rows.Count + $pageRows.Length -gt $total) {
            throw "Invalid Exposure Management page $page or inconsistent record count."
        }
        foreach ($row in $pageRows) {
            $id = $row.id
            if ($null -eq $id -and $Uri -match '/oversight/metrics\?') { $id = $row.metricId }
            if ($id -isnot [string] -or [string]::IsNullOrWhiteSpace($id) -or -not $ids.Add($id)) {
                throw "Missing or repeated Exposure Management ID on page $page."
            }
            $rows.Add($row)
        }
        # Highlights may report the full catalog count alongside a small selection.
        if ($Highlights -or $rows.Count -eq $total) { return $rows.ToArray() }
        if ($pageRows.Length -eq 0) { break }
    }
    throw 'Incomplete Exposure Management catalog.'
}
