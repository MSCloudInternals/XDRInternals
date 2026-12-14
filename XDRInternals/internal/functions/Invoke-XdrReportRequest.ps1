function Invoke-XdrReportRequest {
    <#
    .SYNOPSIS
        Retrieves and caches data from a Defender report endpoint.

    .DESCRIPTION
        Sends a report read request with the current Defender portal session.
        Separates cached responses by URI, HTTP method, and JSON request body.

    .PARAMETER Uri
        Defender portal API URI to retrieve.

    .PARAMETER Method
        HTTP method for the observed read operation, either Get or Post.

    .PARAMETER Body
        JSON request body for a read-only Post operation.

    .PARAMETER Force
        Bypasses the cached response.

    .PARAMETER All
        Retrieves additional OData pages, preserving each page's response envelope.

    .EXAMPLE
        Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/mdepdevicecontrol/m365/devicecontrolservice/Policies'
        Retrieves Device Control report policy names.

    .OUTPUTS
        Object
        Returns each report envelope or top-level array. An ASR first page may
        have its unsupported continuation marker cleared and is then uncached.
    #>
    [CmdletBinding()]
    [OutputType([object], [array])]
    param (
        [Parameter(Mandatory)]
        [uri]$Uri,

        [Parameter()]
        [ValidateSet('Get', 'Post')]
        [string]$Method = 'Get',

        [Parameter()]
        [string]$Body,

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [switch]$All
    )

    if ($Uri.Scheme -ne 'https' -or $Uri.Host -ne 'security.microsoft.com' -or $Uri.Port -ne 443 -or
        -not ($Uri.AbsolutePath.StartsWith('/apiproxy/') -or $Uri.AbsolutePath -match '^/api/(Report(V2)?/GetReport(Definition|SummaryData|DetailData)/?|historicalsearch/GetList|reportschedule/GetList)$') -or $Uri.UserInfo) {
        throw 'Report requests must target the Defender portal API.'
    }
    $requestHeaders = @{}
    foreach ($key in $script:headers.Keys) { $requestHeaders[$key] = $script:headers[$key] }
    $requestHeaders.Remove('Continuation-Token')
    if ($Uri.AbsolutePath.StartsWith('/apiproxy/mtp/tvm/')) {
        $requestHeaders['api-version'] = if ($Uri.AbsolutePath.Contains('/asrconfiguration/')) { '2.0' } else { '1.0' }
    }
    if ($Uri.AbsolutePath.StartsWith('/apiproxy/mtp/webThreatProtection/')) { $requestHeaders['X-ServiceType'] = 'MATP' }
    $cacheIdentity = [ordered]@{
        Authentication = if ($script:session) { $script:session.Cookies.GetCookies('https://security.microsoft.com')['sccauth'].Value } else { $null }
        Headers = [ordered]@{}
        Method = $Method
        Uri = $Uri.AbsoluteUri
        Body = $Body
        All = [bool]$All
    }
    foreach ($key in ($requestHeaders.Keys | Sort-Object)) {
        if ($key -ne 'X-XSRF-TOKEN') { $cacheIdentity.Headers[$key.ToLowerInvariant()] = $requestHeaders[$key] }
    }
    $hashAlgorithm = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $hashAlgorithm.ComputeHash([System.Text.Encoding]::UTF8.GetBytes(($cacheIdentity | ConvertTo-Json -Depth 10 -Compress)))
        $cacheKey = 'XdrReport:v2:' + [System.BitConverter]::ToString($hashBytes).Replace('-', '')
    } finally {
        $hashAlgorithm.Dispose()
    }
    $cached = $null
    try {
        $cached = Get-XdrCache -CacheKey $cacheKey -ErrorAction SilentlyContinue
    } catch {
        Write-Verbose 'Report cache is unavailable.'
    }
    if (-not $Force -and $cached.NotValidAfter -gt (Get-Date)) {
        foreach ($page in $cached.Value) { if ($page -is [array]) { ,$page } else { $page } }
        return
    }
    if ($Force) {
        Clear-XdrCache -CacheKey $cacheKey
    }
    $request = @{
        Uri                = $Uri.AbsoluteUri
        Method             = $Method
        ContentType        = 'application/json'
        WebSession         = $script:session
        Headers            = $requestHeaders
        ErrorAction        = 'Stop'
        TimeoutSec         = 120
        MaximumRedirection = 0
    }
    if ($Body) {
        $request.Body = $Body
    }
    if ($Uri.AbsolutePath.StartsWith('/apiproxy/di/Search/')) {
        $request.ContentType = 'multipart/form-data'
    }
    $pages = [System.Collections.Generic.List[object]]::new()
    $visited = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $baseQuery = [System.Web.HttpUtility]::ParseQueryString($Uri.Query)
    $baseKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $continuation = $null
    $counted = $null
    $observedRows = 0L
    $firstPageHasCount = $false
    $initialOffset = 0L
    $isAsrDetectionReport = $Method -eq 'Get' -and
        $Uri.AbsolutePath -ceq '/apiproxy/mdepasrdetections/m365/reporting/asrinsights/AsrDetections'
    $isDeviceControl = $Method -eq 'Get' -and
        $Uri.AbsolutePath -cmatch '^/apiproxy/mdepdevicecontrol/m365/devicecontrolservice/(?:SummaryStatistics|Policies|CookMark|EventDetails|AhQuery)$'
    foreach ($key in $baseQuery.AllKeys) {
        if ($null -eq $key -or $baseQuery.GetValues($key).Length -ne 1 -or -not $baseKeys.Add($key)) {
            throw 'Invalid or duplicate initial report query field.'
        }
        if ($key -imatch '\A\$(?:skip|skiptoken)\z') {
            $offset = $baseQuery[$key]
            if (-not [string]::Equals($key, '$skip', [StringComparison]::Ordinal) -or
                $offset -cnotmatch '\A(?:0|[1-9][0-9]{0,18})\z' -or
                -not [long]::TryParse($offset, [ref]$initialOffset) -or $initialOffset -gt [int]::MaxValue) {
                throw 'Invalid initial report page offset.'
            }
        }
    }

    do {
        if ($pages.Count -ge 100) { throw 'The report exceeded the 100-page continuation limit.' }
        $pageIdentity = $request.Uri + '|' + $request.Headers['Continuation-Token']
        if (-not $visited.Add($pageIdentity)) { throw 'The report API returned a repeated continuation link.' }
        $httpStatus = $null
        $responseHeaders = $null
        $result = Invoke-RestMethod @request -StatusCodeVariable httpStatus -ResponseHeadersVariable responseHeaders
        $nextLink = $null
        $nextContext = $null
        if ($null -eq $result -and $httpStatus -ne 204) { throw 'The report API returned no response body.' }
        if (($responseHeaders -and ($responseHeaders['Content-Type'] -join ';') -match '(?:text/html|application/xhtml\+xml)') -or
            ($result -is [string] -and $result -match '\A[\s\uFEFF]*<')) {
            throw 'The report API returned markup instead of report data.'
        }

        if ($result -isnot [array] -and ($result -is [pscustomobject] -or $result -is [System.Collections.IDictionary])) {
            $fields = if ($result -is [System.Collections.IDictionary]) { @($result.psbase.Keys) } else { @($result.PSObject.Properties.Name) }
            foreach ($field in @('error', 'errors', 'errorCode', 'exception')) {
                if ($field -in $fields -and $null -ne $result.$field) { throw 'The report API returned an error envelope.' }
            }
            if (($result.success -is [bool] -and -not $result.success) -or
                ($result.status -is [string] -and $result.status -in @('Failed', 'Error'))) {
                throw 'The report API returned a failed envelope.'
            }
            $nextLink = $result.'@odata.nextLink'
            if ($isAsrDetectionReport -and
                $nextLink -is [string] -and $nextLink.Length -eq 0 -and '@odata.count' -in $fields) {
                $nextLink = $null
            }
            if ($null -ne $nextLink -and ($nextLink -isnot [string] -or [string]::IsNullOrWhiteSpace($nextLink) -or
                -not [string]::Equals($nextLink, $nextLink.Trim(), [StringComparison]::Ordinal))) {
                throw 'The report API returned an invalid continuation link.'
            }
            if ('morePagesAvailable' -in $fields -and $result.morePagesAvailable -isnot [bool]) {
                throw 'The report API returned an invalid continuation flag.'
            }
            if ($result.morePagesAvailable) {
                $nextContext = $result.pagingContext
                if ($nextContext -isnot [string] -or [string]::IsNullOrWhiteSpace($nextContext) -or
                    $nextContext.Length -gt 4096 -or $nextContext -match '[\p{Cc}]') {
                    throw 'The report API indicated more pages but returned no continuation token.'
                }
            }
            $hasCount = '@odata.count' -in $fields
            $isOData = $hasCount -or '@odata.nextLink' -in $fields -or '@odata.context' -in $fields -or $continuation -eq 'odata'
            if ($isOData -and ($result.value -isnot [array] -or ($nextLink -and $result.value.Length -eq 0))) {
                throw 'The report API returned invalid OData page contents or no page progress.'
            }
            if ($isOData) { $observedRows += $result.value.Length }
            if ($pages.Count -eq 0) { $firstPageHasCount = $hasCount }
            if ($firstPageHasCount -ne $hasCount) { throw 'The report API changed the counted collection response shape.' }
            if ($hasCount) {
                $total = $result.'@odata.count'
                if (($total -isnot [int] -and $total -isnot [long]) -or $total -lt 0 -or
                    $result.value -isnot [array] -or ($null -ne $counted -and $counted -ne $total)) {
                    throw 'The report API returned an invalid counted collection.'
                }
                $counted = [long]$total
                $remaining = [Math]::Max(0, $counted - $initialOffset) - $observedRows
                if ($remaining -lt 0 -or ($remaining -eq 0 -and ($nextLink -or $nextContext)) -or
                    ($remaining -gt 0 -and -not $nextLink -and -not $nextContext)) {
                    throw 'The report API returned an incomplete counted collection.'
                }
            }
            $hasDevicePage = $isDeviceControl -and
                ('currentPage' -in $fields -or 'pagingContext' -in $fields -or 'morePagesAvailable' -in $fields)
            if (($hasDevicePage -or $nextContext -or $continuation -eq 'device-control') -and
                ($result.currentPage -isnot [array] -or ($nextContext -and $result.currentPage.Length -eq 0))) {
                throw 'The report API returned invalid Device Control page contents or no page progress.'
            }
        } elseif ($continuation -or $null -ne $counted) {
            throw 'The report API changed the continuation response shape.'
        }
        if ($nextLink -and $nextContext) { throw 'The report API returned conflicting continuation forms.' }

        if ($nextContext) {
            if (-not $isDeviceControl -or $continuation -eq 'odata') {
                throw 'The report operation does not support continuation tokens.'
            }
            $request.Headers['Continuation-Token'] = $nextContext
            $continuation = 'device-control'
        }
        if ($nextLink) {
            $nextUri = $null
            $resolved = [uri]::TryCreate([uri]$request.Uri, $nextLink, [ref]$nextUri)
            $requestedTop = 0
            # ASR can supply an opaque relative marker in place of a same-path continuation.
            # Return only the proven first page. The marker is never returned, followed, or cached.
            if ($isAsrDetectionReport -and -not $All -and $pages.Count -eq 0 -and $initialOffset -eq 0 -and
                $null -ne $counted -and $counted -gt $observedRows -and $baseKeys.Contains('$top') -and
                $baseQuery['$top'] -cmatch '\A[1-9][0-9]{0,4}\z' -and
                [int]::TryParse($baseQuery['$top'], [ref]$requestedTop) -and $requestedTop -le 10000 -and
                $observedRows -eq [Math]::Min([long]$requestedTop, $counted) -and
                $nextLink -cmatch '\A[^/\\:?#\p{Cc}][^\\:?#\p{Cc}]{0,4095}\z' -and
                $nextLink -cnotmatch '%|//|(?:\A|/)\.{1,2}(?:/|\z)' -and
                $resolved -and $nextUri.Scheme -eq 'https' -and $nextUri.Host -ceq $Uri.Host -and
                $nextUri.Port -eq 443 -and -not $nextUri.UserInfo -and -not $nextUri.Query -and -not $nextUri.Fragment -and
                -not [string]::Equals($nextUri.AbsolutePath, $Uri.AbsolutePath, [StringComparison]::OrdinalIgnoreCase)) {
                $result.'@odata.nextLink' = $null
                Write-Warning 'The ASR detection report returned only the requested first page. The service continuation is unsupported and this page was not cached.'
                return $result
            }
            if ($Method -ne 'Get' -or $continuation -eq 'device-control' -or
                -not $resolved -or
                $nextUri.Scheme -ne 'https' -or $nextUri.Host -ne $Uri.Host -or $nextUri.Port -ne 443 -or
                -not [string]::Equals($nextUri.AbsolutePath, $Uri.AbsolutePath, [StringComparison]::Ordinal) -or
                $nextUri.UserInfo -or $nextUri.Fragment) {
                throw 'The report API returned an unsafe continuation link.'
            }
            $nextQuery = [System.Web.HttpUtility]::ParseQueryString($nextUri.Query)
            $nextKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($key in $nextQuery.AllKeys) {
                if ($null -eq $key -or $nextQuery.GetValues($key).Length -ne 1 -or -not $nextKeys.Add($key)) {
                    throw 'The report continuation contains an invalid or duplicate query field.'
                }
                if (-not [string]::Equals($key, '$skip', [StringComparison]::Ordinal) -and
                    (-not $baseKeys.Contains($key) -or
                        -not [string]::Equals($nextQuery[$key], $baseQuery[$key], [StringComparison]::Ordinal))) {
                    throw 'The report continuation changed a bound query field.'
                }
            }
            foreach ($key in $baseKeys) {
                if (-not $nextKeys.Contains($key)) { throw 'The report continuation removed a bound query field.' }
            }
            $nextOffset = 0L
            if (-not $nextKeys.Contains('$skip') -or $nextQuery['$skip'] -cnotmatch '\A(?:0|[1-9][0-9]{0,18})\z' -or
                -not [long]::TryParse($nextQuery['$skip'], [ref]$nextOffset) -or
                $nextOffset -ne ($initialOffset + $observedRows)) {
                throw 'The report continuation does not identify the exact next numeric offset.'
            }
            $request.Uri = $nextUri.AbsoluteUri
            $continuation = 'odata'
        }

        $pages.Add($result)
    } while ($All -and ($nextLink -or $nextContext))

    $verifiedPages = $pages.ToArray()
    Set-XdrCache -CacheKey $cacheKey -Value $verifiedPages -TTLMinutes 30
    foreach ($page in $verifiedPages) { if ($page -is [array]) { ,$page } else { $page } }
}
