function Get-XdrIncidentAuditHistory {
    <#
    .SYNOPSIS
        Retrieves audit history for a Microsoft Defender XDR incident.

    .DESCRIPTION
        Reads all pages and caches complete results for ten minutes. Supplying either
        paging parameter selects one page and bypasses the cache.

    .PARAMETER IncidentId
        Positive incident ID, accepted directly or by property name.

    .PARAMETER AuditType
        Optional numeric audit type discriminator.

    .PARAMETER ContentTypes
        One or more content types to include.

    .PARAMETER IncidentSourceAudits
        Optional source audit filter.

    .PARAMETER PageIndex
        One-based page number. Defaults to 1.

    .PARAMETER PageSize
        Rows per page. Defaults to 30.

    .PARAMETER Force
        Refreshes the cached result. Using PageIndex or PageSize automatically bypasses the cache.

    .EXAMPLE
        Get-XdrIncidentAuditHistory -IncidentId 42

    .EXAMPLE
        Get-XdrIncident | Get-XdrIncidentAuditHistory -PageIndex 2 -PageSize 10

    .OUTPUTS
        Object[]
    #>
    [OutputType([object[]])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateRange(1, 2147483647)]
        [int]$IncidentId,

        [Parameter()]
        [int]$AuditType,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string[]]$ContentTypes,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$IncidentSourceAudits,

        [Parameter()]
        [ValidateRange(1, 2147483647)]
        [int]$PageIndex = 1,

        [Parameter()]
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
        $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/auditHistory/AuditHistory?entityType=IncidentEntity&id=$IncidentId"
        if ($PSBoundParameters.ContainsKey('AuditType')) { $uri += "&auditType=$AuditType" }
        foreach ($type in $ContentTypes) {
            $uri += '&contentTypes[]=' + [uri]::EscapeDataString($type)
        }
        if ($IncidentSourceAudits) {
            $uri += '&incidentSourceAudits=' + [uri]::EscapeDataString($IncidentSourceAudits)
        }
        $cacheKey = "XdrIncidentAuditHistory_$uri"
        if (-not $singlePage -and -not $Force) {
            $cached = Get-XdrCache -CacheKey $cacheKey -ErrorAction SilentlyContinue
            if ($cached.NotValidAfter -gt (Get-Date) -and $cached.Value -is [array]) {
                Write-Verbose "Using cached audit history for incident $IncidentId"
                return $cached.Value
            }
        }

        $rows = [System.Collections.Generic.List[object]]::new()
        $previousPage = $null
        $page = $PageIndex
        do {
            Write-Verbose "Retrieving audit history for incident $IncidentId on page $page"
            $pageUri = "$uri&pageIndex=$page&pageSize=$PageSize"
            $response = Invoke-XdrPortalRequest -Uri $pageUri -Method Get `
                -Headers $script:headers.Clone() -WebSession $script:session -RawResponse -ErrorAction Stop

            # Nest the array to preserve empty arrays, singleton rows and null elements on Windows PowerShell.
            $items = (ConvertFrom-Json -InputObject ('{"rows":' + $response.Content + '}') -ErrorAction Stop).rows
            if ($items -isnot [array] -or ($items.Length -gt $PageSize)) {
                throw "Invalid audit history response on page $page. Expected an array of the requested size or smaller."
            }
            foreach ($row in $items) {
                if ($row -isnot [System.Management.Automation.PSCustomObject] -or -not $row.PSObject.Properties.Name) {
                    throw "Invalid audit history row on page $page."
                }
                $rows.Add($row)
            }
            if ($singlePage -or $items.Length -lt $PageSize) { break }
            if ($response.Content -ceq $previousPage) {
                throw 'The service repeated a full audit history page.'
            }
            if ($page -ge $maxPages) {
                throw "Incident audit history reached the $maxPages-page limit before a short page was returned."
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
