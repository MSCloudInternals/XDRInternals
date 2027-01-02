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
    for ($page = 1; $page -le 1000; $page++) {
        $pageUri = $Uri
        if (-not $Highlights) {
            $pageUri += "&pagination.pageNumber=$page&pagination.numberOfPageRecords=100"
        }
        $response = Invoke-XdrBoundPortalRead -Connection $Connection -Uri $pageUri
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
