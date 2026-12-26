function Invoke-XdrXspmHuntingQuery {
    <#
    .SYNOPSIS
        Executes a hunting query against the Microsoft Defender XDR XSPM attack surface API.

    .DESCRIPTION
        Executes a custom hunting query against the XSPM (Extended Security Posture Management) attack surface API.
        Uses the XSPM Attack Surface Graph engine (for example, AttackPathsV2 and ChokePoints).
        General Advanced Hunting tables require a separate Advanced Hunting query.
        Returns one native page by default. Positive limits and offsets are applied locally
        while following server continuation tokens. With Skip alone, returns the remainder
        of the first page containing an unskipped row. A local slice ending mid-page
        clears skipToken. When the service reports more rows without a cursor, default
        reads and Skip-only reads with remaining rows return the available page with
        a warning, including on cache hits. Narrow the query to retrieve other rows.
        If a missing cursor prevents reaching the requested offset, satisfying Top,
        or retrieving all rows with All, the query fails without caching partial results.
        Queries requiring more than 1,000 pages fail without caching partial results.
        This function is designed to be used as a base for more specific attack surface queries.

    .PARAMETER Query
        The hunting query string to execute. Should follow XSPM query syntax.

    .PARAMETER Top
        The maximum number of records to return. Zero (default) uses the native page boundary.

    .PARAMETER Skip
        The number of records to skip for pagination. Default is 0.

    .PARAMETER All
        Retrieves every page, ignoring Top and Skip.

    .PARAMETER ScenarioName
        The scenario name to include in the request header (x-ms-scenario-name).
        This might be used for telemetry or logging purposes on the server side. Be careful out there.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Invoke-XdrXspmHuntingQuery -Query "AttackPathsV2 | take 10" -ScenarioName "CustomAnalysis"
        Executes a query to retrieve 10 attack paths.

    .EXAMPLE
        Invoke-XdrXspmHuntingQuery -Query "AttackPathsV2" -Top 50 -Skip 100 -ScenarioName "CustomAnalysis"
        Executes a query with pagination, skipping the first 100 records and returning up to 50.

    .EXAMPLE
        Invoke-XdrXspmHuntingQuery -Query "AttackPathsV2 | where RiskLevel == 'High'" -Force -ScenarioName "CustomAnalysis"
        Executes a filtered query, bypassing the cache.

    .EXAMPLE
        Invoke-XdrXspmHuntingQuery -Query "AttackPathsV2" -ScenarioName "CustomAnalysis"
        Executes a query with a custom scenario name in the request header.

    .OUTPUTS
        Object
        Returns the query results including totalRecords, count, skipToken, and data array.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Query,

        [Parameter()]
        [ValidateRange(0, 2147483647)]
        [int]$Top = 0,

        [Parameter()]
        [ValidateRange(0, 2147483647)]
        [int]$Skip = 0,

        [Parameter(Mandatory)]
        [string]$ScenarioName,

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [switch]$All
    )

    begin {
        Update-XdrConnectionSettings
    }

    process {
        if ($All) {
            $Top = 0
            $Skip = 0
        }
        $cacheKeySuffix = "$($Query.GetHashCode())-$Top-$Skip-$All"
        $cacheKey = "XdrXspmHuntingQuery-$cacheKeySuffix"

        # A cached page must carry the same warning without changing its native envelope.
        $warnIfPartial = {
            param($Envelope)
            if (-not $All -and $Top -eq 0 -and [string]::IsNullOrWhiteSpace($Envelope.skipToken)) {
                $available = [long]$Skip + $Envelope.data.Length
                if ($available -lt $Envelope.totalRecords) {
                    Write-Warning "XSPM returned $available of $($Envelope.totalRecords) total records without a continuation token. Narrow the query to retrieve the remaining records."
                }
            }
        }

        try {
            $currentCacheValue = Get-XdrCache -CacheKey $cacheKey -ErrorAction SilentlyContinue
        } catch {
            Write-Verbose "Cache retrieval failed: $_"
        }
        if (-not $Force -and $currentCacheValue.NotValidAfter -gt (Get-Date)) {
            Write-Verbose "Using cached XSPM hunting query results"
            & $warnIfPartial $currentCacheValue.Value
            return $currentCacheValue.Value
        } elseif ($Force) {
            Write-Verbose "Force parameter specified, bypassing cache"
            Clear-XdrCache -CacheKey $cacheKey
        } else {
            Write-Verbose "XSPM hunting query cache is missing or expired"
        }

        # Build the request body
        $body = @{
            query      = $Query
            apiVersion = "v2"
        }

        $Uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/xspmatlas/attacksurface/query"
        Write-Verbose "Executing XSPM hunting query (Top: $Top, Skip: $Skip)"

        # Get tenant context for x-tid header
        $XdrTenantId = Get-XdrCache -CacheKey "XdrTenantId" -ErrorAction SilentlyContinue
        $tenantId = $XdrTenantId.Value

        # Build custom headers
        $customHeaders = $script:headers.Clone()
        if ($tenantId) {
            $customHeaders['x-tid'] = $tenantId
        }
        $customHeaders['x-ms-scenario-name'] = $ScenarioName
        Write-Verbose "Added x-ms-scenario-name header: $ScenarioName"

        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $rows = [System.Collections.Generic.List[object]]::new()
        $maxPages = 1000
        $received = 0L
        $remainingSkip = $Skip
        $result = $null
        do {
            $page = Invoke-XdrPortalRequest -Uri $Uri -Method Post -ContentType "application/json" -Body ($body | ConvertTo-Json -Depth 10) -WebSession $script:session -Headers ($customHeaders.Clone()) -ErrorAction Stop
            if ($null -eq $page -or $page -is [array] -or $page.data -isnot [array]) {
                throw 'Invalid XSPM response. Expected a data array.'
            }
            if (($page.totalRecords -isnot [int] -and $page.totalRecords -isnot [long]) -or $page.totalRecords -lt 0) {
                throw 'Invalid XSPM response. Expected a non-negative integer totalRecords.'
            }
            $token = $page.skipToken
            if ($null -ne $token -and $token -isnot [string]) {
                throw 'Invalid XSPM continuation token.'
            }
            if ($token -and -not $seen.Add($token)) {
                throw 'XSPM returned a repeated continuation token.'
            }
            if ($null -eq $result) {
                $result = $page
            }

            # Account for the entire native page before returning it or slicing locally.
            $received += $page.data.Length
            $hasCursor = -not [string]::IsNullOrWhiteSpace($token)
            $needsMore = $All -or ($Top -gt 0 -and $received -lt ([long]$Skip + $Top)) -or
                ($Skip -gt 0 -and $received -le $Skip)
            if (-not $hasCursor -and $needsMore -and $received -lt $result.totalRecords) {
                throw 'XSPM reported more rows but returned no continuation token. Narrow the query.'
            }
            if (-not $All -and $Top -eq 0 -and $Skip -eq 0) { break }

            $start = [Math]::Min($remainingSkip, $page.data.Length)
            $remainingSkip -= $start
            for ($i = $start; $i -lt $page.data.Length; $i++) {
                $rows.Add($page.data[$i])
                if ($Top -gt 0 -and $rows.Count -eq $Top) { break }
            }

            # A server cursor points past the whole page, never into a local slice.
            if ($Top -gt 0 -and $rows.Count -eq $Top) {
                if ($i + 1 -lt $page.data.Length) { $token = $null }
                break
            }
            if (-not $All -and $Top -eq 0 -and $rows.Count -gt 0) { break }
            if (-not $hasCursor) { break }
            if ($seen.Count -ge $maxPages) {
                throw "XSPM exceeded the limit of $maxPages pages. Narrow the query."
            }
            $body.options = @{ skipToken = $token }
        } while ($true)

        if ($All -or $Top -gt 0 -or $Skip -gt 0) {
            $result = [pscustomobject]$result
            $result | Add-Member -NotePropertyMembers @{
                data = $rows.ToArray()
                count = $rows.Count
                skipToken = $token
            } -Force
        }
        & $warnIfPartial $result
        Set-XdrCache -CacheKey $cacheKey -Value $result -TTLMinutes 30
        return $result
    }
}
