function Get-XdrTvmInventoryPageSet {
    <#
    .SYNOPSIS
        Retrieves and verifies a paged TVM inventory before it can be cached.
    .DESCRIPTION
        Reads inventory pages until the requested limit or the reported total has been
        reached. A failed or prematurely empty page terminates the operation.
    .PARAMETER BaseUri
        TVM inventory endpoint selected by the calling cmdlet.
    .PARAMETER Headers
        Session headers for the TVM request.
    .PARAMETER FilterString
        Encoded query parameters appended after the page index.
    .PARAMETER MaxResults
        Maximum number of items requested. Zero selects the whole inventory.
    .PARAMETER DisplayName
        Name of the inventory used in progress and error output.
    .PARAMETER CountOnly
        Returns only the validated count from the first page.
    .PARAMETER WarnLargeInventory
        Emits the vulnerability inventory warning for requests exceeding 10,000 rows.
    .PARAMETER TrackProductOverlap
        Tracks exact payloads and their first page for a complete products read.
    .PARAMETER TrackProductOverlap
        Records exact cross-page payload overlap for a full products inventory read.
    .EXAMPLE
        Get-XdrTvmInventoryPageSet -BaseUri $productsUri -Headers $tvmHeaders -DisplayName 'products'
        Retrieves the complete products result and its reported count.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [string]$BaseUri,
        [hashtable]$Headers,
        [string]$FilterString = "",
        [int]$MaxResults = 0,
        [string]$DisplayName = "items",
        [switch]$CountOnly,
        [switch]$WarnLargeInventory,
        [switch]$TrackProductOverlap
    )

    $allResults = [System.Collections.Generic.List[object]]::new()
    $pageIndex = 1
    $totalResults = 0
    $maxPages = 1000  # Safety limit
    $productKeys = [System.Collections.Generic.List[string]]::new()
    $productPages = [System.Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal)
    $productMultiplicity = [System.Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal)
    $pageProductCounts = [System.Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal)
    $hasProductOverlap = $false
    $productComparisonUnavailable = $false

    do {
        $uri = "$BaseUri`?pageIndex=$pageIndex$FilterString"
        Write-Verbose "Fetching page $pageIndex"

        try {
            $response = Invoke-RestMethod -Uri $uri -Method Get -ContentType "application/json" -WebSession $script:session -Headers $Headers -ErrorAction Stop
        } catch {
            throw [System.InvalidOperationException]::new("Failed to retrieve $DisplayName (page $pageIndex).", $_.Exception)
        }

        if ($null -eq $response -or (-not $CountOnly -and $response.results -isnot [array])) {
            throw "Missing results array for $DisplayName (page $pageIndex)."
        }

        if ($pageIndex -eq 1) {
            [long]$reportedCount = 0
            $countValue = $response.numOfResults
            if (($countValue -isnot [int] -and $countValue -isnot [long] -and $countValue -isnot [string]) -or
                -not [long]::TryParse([string]$countValue, [Globalization.NumberStyles]::None, [cultureinfo]::InvariantCulture, [ref]$reportedCount)) {
                throw "Invalid total count for $DisplayName."
            }
            if ($CountOnly) { return @{ TotalCount = $reportedCount } }
            $totalResults = $reportedCount
            $metadata = $response.meta
            $targetCount = if ($MaxResults -gt 0 -and $MaxResults -lt $totalResults) { $MaxResults } else { $totalResults }
            Write-Information "Total $DisplayName available: $totalResults$(if ($MaxResults -gt 0 -and $MaxResults -lt $totalResults) { " (retrieving top $MaxResults)" })" -InformationAction Continue

            # Warn if dataset is very large
            if ($WarnLargeInventory -and $targetCount -gt 10000) {
                Write-Warning "This will retrieve $targetCount $DisplayName which may take several minutes."
            }
        }

        if ($response.results) {
            $pageProductCounts.Clear()
            foreach ($item in $response.results) {
                if ($TrackProductOverlap -and -not $productComparisonUnavailable -and $targetCount -eq $totalResults) {
                    try {
                        $key = ConvertTo-Json -InputObject $item -Depth 100 -Compress -WarningAction Stop -ErrorAction Stop
                        if (-not $productPages.ContainsKey($key)) {
                            $productPages.Add($key, $pageIndex)
                            $productKeys.Add($key)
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
                    }
                }
                $allResults.Add($item)
                if ($MaxResults -gt 0 -and $allResults.Count -ge $MaxResults) { break }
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
        Metadata   = $metadata
        ProductKeys = $productKeys
        ProductPages = $productPages
        ProductMultiplicity = $productMultiplicity
        HasProductOverlap = $hasProductOverlap
        ProductComparisonUnavailable = $productComparisonUnavailable
    }
}
