function Get-XdrEndpointIndicator {
    <#
    .SYNOPSIS
        Retrieves custom threat indicators or the internal indicator count and limit.

    .DESCRIPTION
        Reads zero-based pages until the portal returns an empty array. Only complete
        results are cached for 30 minutes per tenant and query. CountOnly reads the
        separate internal count endpoint and does not enumerate indicators.

    .PARAMETER Type
        Filters indicators by portal type (files, ip, url or certificate).
        Omit Type to include indicators such as domains that have no dedicated filter.

    .PARAMETER CountOnly
        Returns the internal count object with total and limit.

    .PARAMETER MaxPages
        Maximum list requests including the final empty page. Defaults to 1000.

    .PARAMETER Force
        Bypasses the cache for this query.

    .EXAMPLE
        Get-XdrEndpointIndicator

    .EXAMPLE
        Get-XdrEndpointIndicator -Type url -Force

    .EXAMPLE
        Get-XdrEndpointIndicator -CountOnly

    .OUTPUTS
        System.Management.Automation.PSCustomObject
        Individual indicators or one internal count object.
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType([pscustomobject])]
    param (
        [Parameter(ParameterSetName = 'List')]
        [ValidateSet('files', 'ip', 'url', 'certificate')]
        [string]$Type,

        [Parameter(Mandatory, ParameterSetName = 'Count')]
        [switch]$CountOnly,

        [Parameter(ParameterSetName = 'List')]
        [ValidateRange(1, 1000)]
        [int]$MaxPages = 1000,

        [switch]$Force
    )

    $connection = Initialize-XdrCollectionReadConnection
    $tenantId = $connection.TenantId
    $filter = if ($Type) { $Type.ToLowerInvariant() }
    $cacheKey = if ($CountOnly) { 'GetXdrEndpointIndicatorCount' } else { "GetXdrEndpointIndicatorList$filter" }
    if ($Force) {
        Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
    } else {
        $cached = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
        if ($cached.NotValidAfter -gt (Get-Date)) {
            Assert-XdrPortalConnection -Connection $connection
            return $cached.Value
        }
    }

    $request = @{
        Method = 'Get'
        ContentType = 'application/json'
        WebSession = $connection.Session
        Headers = $connection.Headers.Clone()
        ErrorAction = 'Stop'
    }
    Assert-XdrPortalConnection -Connection $connection
    if ($CountOnly) {
        $requestUri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/papin/api/cloud/public/internal/indicators/count"
        $result = Invoke-XdrPortalRequest -Uri $requestUri @request
        foreach ($field in 'total', 'limit') {
            if (($result.$field -isnot [int] -and $result.$field -isnot [long]) -or $result.$field -lt 0) {
                throw "Invalid indicator count response. Expected a nonnegative integer for $field."
            }
        }
    } else {
        $baseUri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/responseApiPortal/ti/indicators"
        $query = if ($filter) { "type=$filter&" }
        $rows = [System.Collections.Generic.List[object]]::new()
        $seen = [System.Collections.Generic.HashSet[long]]::new()
        for ($page = 0; $page -lt $MaxPages; $page++) {
            Assert-XdrPortalConnection -Connection $connection
            $requestUri = "${baseUri}?${query}PageIndex=$page"
            $response = Invoke-XdrPortalRequest -Uri $requestUri -RawResponse @request
            # Nest the array to preserve empty and singleton pages on Windows PowerShell.
            $items = (ConvertFrom-Json -InputObject ('{"items":' + $response.Content + '}') -ErrorAction Stop).items
            if ($items -isnot [System.Collections.IList]) {
                throw "Invalid indicator page $page. Expected an array."
            }
            if ($items.Count -eq 0) { break }
            # Concurrent inserts can shift rows across page boundaries.
            $previousCount = $seen.Count
            foreach ($item in $items) {
                if ($item.IndicatorId -isnot [int] -and $item.IndicatorId -isnot [long]) {
                    throw "Invalid IndicatorId on page $page."
                }
                if ($seen.Add($item.IndicatorId)) {
                    $rows.Add($item)
                }
            }
            if ($seen.Count -eq $previousCount) {
                throw "Indicator page $page contained no new IndicatorIds. Pagination stopped."
            }
        }
        if ($page -ge $MaxPages) {
            throw "Reached MaxPages ($MaxPages) before receiving an empty indicator page."
        }
        $result = $rows.ToArray()
    }

    Assert-XdrPortalConnection -Connection $connection
    Set-XdrCache -CacheKey $cacheKey -Value $result -TTLMinutes 30 -TenantId $tenantId
    return $result
}
