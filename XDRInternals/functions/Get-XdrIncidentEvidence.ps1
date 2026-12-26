function Get-XdrIncidentEvidence {
    <#
    .SYNOPSIS
        Retrieves evidence for a Microsoft Defender XDR incident.

    .DESCRIPTION
        Reads all pages and caches complete results for ten minutes. Supplying either
        paging parameter selects one page and bypasses the cache.

    .PARAMETER IncidentId
        Positive incident ID, accepted directly or by property name.

    .PARAMETER CountOnly
        Returns counts grouped by evidence type. Cannot be combined with paging.

    .PARAMETER PageIndex
        One-based page number. Defaults to 1.

    .PARAMETER PageSize
        Rows per page. Defaults to 30.

    .PARAMETER Force
        Refreshes the cached result. Using PageIndex or PageSize automatically bypasses the cache.

    .EXAMPLE
        Get-XdrIncidentEvidence -IncidentId 42

    .EXAMPLE
        Get-XdrIncident | Get-XdrIncidentEvidence -CountOnly

    .OUTPUTS
        Object[]
    #>
    [OutputType([object[]])]
    [CmdletBinding(DefaultParameterSetName = 'List')]
    param (
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateRange(1, 2147483647)]
        [int]$IncidentId,

        [Parameter(Mandatory, ParameterSetName = 'Count')]
        [switch]$CountOnly,

        [Parameter(ParameterSetName = 'List')]
        [ValidateRange(1, 2147483647)]
        [int]$PageIndex = 1,

        [Parameter(ParameterSetName = 'List')]
        [ValidateRange(1, 2147483647)]
        [int]$PageSize = 30,

        [Parameter()]
        [switch]$Force
    )

    begin {
        Update-XdrConnectionSettings
        $maxPages = 1000
        $singlePage = $PSBoundParameters.ContainsKey('PageIndex') -or $PSBoundParameters.ContainsKey('PageSize')
    }

    process {
        $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/useServiceBaseUrl/ine/evidenceapiservice/evidence/incident/$IncidentId"
        if ($CountOnly) { $uri += '/count' }
        $cacheKey = "XdrIncidentEvidence_${IncidentId}_$CountOnly"
        if (-not $singlePage -and -not $Force) {
            $cached = Get-XdrCache -CacheKey $cacheKey -ErrorAction SilentlyContinue
            if ($cached.NotValidAfter -gt (Get-Date) -and $cached.Value -is [array]) {
                Write-Verbose "Using cached evidence for incident $IncidentId"
                return $cached.Value
            }
        }

        $rows = [System.Collections.Generic.List[object]]::new()
        $previousPage = $null
        $page = $PageIndex
        do {
            Write-Verbose "Retrieving evidence for incident $IncidentId on page $page"
            $body = if ($CountOnly) { '{}' } else {
                @{ pageIndex = $page; pageSize = $PageSize } | ConvertTo-Json -Compress
            }
            $response = Invoke-XdrPortalRequest -Uri $uri -Method Post -Body $body -ContentType 'application/json' `
                -Headers $script:headers.Clone() -WebSession $script:session -RawResponse -ErrorAction Stop

            # Nest the array to preserve empty arrays, singleton rows and null elements on Windows PowerShell.
            $items = (ConvertFrom-Json -InputObject ('{"rows":' + $response.Content + '}') -ErrorAction Stop).rows
            if ($items -isnot [array] -or (-not $CountOnly -and $items.Length -gt $PageSize)) {
                throw "Invalid evidence response on page $page. Expected an array of the requested size or smaller."
            }
            foreach ($row in $items) {
                if ($row -isnot [System.Management.Automation.PSCustomObject] -or -not $row.PSObject.Properties.Name) {
                    throw "Invalid evidence row on page $page."
                }
                if ($CountOnly -and ($null -eq $row.PSObject.Properties['Count'] -or
                    $row.Type -isnot [string] -or [string]::IsNullOrWhiteSpace($row.Type) -or
                    ($row.Count -isnot [int] -and $row.Count -isnot [long]) -or $row.Count -lt 0)) {
                    throw 'Invalid evidence count. Expected a type and a nonnegative integer count.'
                }
                $rows.Add($row)
            }
            if ($singlePage -or $CountOnly -or $items.Length -lt $PageSize) { break }
            if ($response.Content -ceq $previousPage) {
                throw 'The service repeated a full evidence page.'
            }
            if ($page -ge $maxPages) {
                throw "Incident evidence reached the $maxPages-page limit before a short page was returned."
            }
            $previousPage = $response.Content
            $page++
        } while ($true)

        $result = $rows.ToArray()
        if (-not $singlePage) {
            Set-XdrCache -CacheKey $cacheKey -Value $result -TTLMinutes 10
        }
        return $result
    }
}
