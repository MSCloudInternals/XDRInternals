function Invoke-XdrPortalRequest {
    <#
    .SYNOPSIS
        Sends one HTTP request in the current runspace without redirects or retries.

    .DESCRIPTION
        Returns the parsed response by default. Use RawResponse to inspect the HTTP
        status, headers, and content. SkipHttpErrorCheck requires RawResponse.
        Restores the caller's session limits and header dictionary.

    .PARAMETER Uri
        The endpoint to request.

    .PARAMETER Method
        The HTTP method to send.

    .PARAMETER Body
        The request body passed to the native web cmdlet, such as JSON text or a byte array.

    .PARAMETER ContentType
        The request media type. Defaults to application/json when Body is supplied.

    .PARAMETER WebSession
        The web session used for cookies and session headers.

    .PARAMETER Headers
        Additional headers for this request.

    .PARAMETER TimeoutSeconds
        The connection timeout and, on PowerShell 7.4 or newer, the operation timeout.

    .PARAMETER RawResponse
        Returns the native Invoke-WebRequest response with its status, headers, and content.

    .PARAMETER SkipHttpErrorCheck
        Returns HTTP error responses for inspection. Requires RawResponse.

    .PARAMETER CheckWriteStatus
        Checks the write status before reporting an HTTP error. Redirect response
        bodies are discarded before an error record is created.

    .EXAMPLE
        Invoke-XdrPortalRequest -Uri $uri -Method Get -WebSession $session -Headers $headers

    .EXAMPLE
        Invoke-XdrPortalRequest -Uri $uri -Method Get -RawResponse -SkipHttpErrorCheck
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [uri]$Uri,

        [Parameter(Mandatory)]
        [ValidateSet('Get', 'Post', 'Put', 'Patch', 'Delete')]
        [string]$Method,

        [object]$Body,

        [string]$ContentType = 'application/json',

        [Microsoft.PowerShell.Commands.WebRequestSession]$WebSession,

        [System.Collections.IDictionary]$Headers,

        [ValidateRange(1, [int]::MaxValue)]
        [int]$TimeoutSeconds,

        [switch]$RawResponse,

        [switch]$SkipHttpErrorCheck,

        [switch]$CheckWriteStatus
    )

    if ($CheckWriteStatus -and $RawResponse) {
        throw 'CheckWriteStatus requires a parsed response.'
    }
    if ($SkipHttpErrorCheck -and -not $RawResponse) {
        throw 'SkipHttpErrorCheck requires RawResponse.'
    }

    $modernWebCmdlets = $PSVersionTable.PSVersion.Major -ge 6
    if (-not $modernWebCmdlets -and ($SkipHttpErrorCheck -or $CheckWriteStatus)) {
        # Native Windows PowerShell web cmdlets can record a redirect response body
        # before the caller can handle it. Capture the response directly instead.
        $legacyContentType = if ($PSBoundParameters.ContainsKey('Body') -or $PSBoundParameters.ContainsKey('ContentType')) {
            $ContentType
        }
        $response = Invoke-XdrRedirectCapturingWebRequest -Uri $Uri -Method $Method -Session $WebSession -Body $Body `
            -Headers $Headers -ContentType $legacyContentType -AllowHttpErrorResponse -LegacyPortalRequest `
            -DiscardRedirectContent:$CheckWriteStatus -TimeoutSeconds $TimeoutSeconds
        if ($RawResponse) { return $response }

        $status = $response.StatusCode
        if ($status -ge 300) {
            $exception = [InvalidOperationException]::new("Response status code does not indicate success: $status.")
            $exception.Data['XdrHttpStatusCode'] = $status
            if ($status -ge 400) { $exception.Data['XdrHttpHeaders'] = $response.Headers }
            $record = [System.Management.Automation.ErrorRecord]::new(
                $exception, 'WebCmdletWebResponseException', 'InvalidOperation', $Uri
            )
            if ($status -ge 400 -and $response.Content) {
                $record.ErrorDetails = [System.Management.Automation.ErrorDetails]::new($response.Content)
            }
            $PSCmdlet.ThrowTerminatingError($record)
        }
        $content = $response.Content
        if ($content -match '^\s*[\[{]') {
            $content = ConvertFrom-Json -InputObject $content -ErrorAction Stop
        } elseif ($content -match '^\s*<') {
            try { $content = [xml]$content } catch { $Error.Remove($_) }
        }
        $PSCmdlet.WriteObject($content, $false)
        return
    }

    $request = @{
        Uri = $Uri
        Method = $Method
        MaximumRedirection = 0
        ErrorAction = 'Stop'
        Verbose = $false
        Debug = $false
    }
    if ($modernWebCmdlets) {
        $request.MaximumRetryCount = 0
    } else {
        $request.UseBasicParsing = $true
    }
    if ($null -ne $WebSession) { $request.WebSession = $WebSession }
    if ($null -ne $Headers) { $request.Headers = $Headers }
    if ($PSBoundParameters.ContainsKey('Body')) { $request.Body = $Body }
    if ($request.ContainsKey('Body') -or $PSBoundParameters.ContainsKey('ContentType')) {
        $request.ContentType = $ContentType
    }
    if ($PSBoundParameters.ContainsKey('TimeoutSeconds')) {
        $request.TimeoutSec = $TimeoutSeconds
        if ($PSVersionTable.PSVersion -ge [version]'7.4') {
            $request.OperationTimeoutSeconds = $TimeoutSeconds
        }
    }

    if ($CheckWriteStatus) {
        # Suppress the native redirect diagnostic before it can reach any error collection.
        $request.SkipHttpErrorCheck = $true
        $request.ErrorAction = 'Ignore'
        $request.StatusCodeVariable = 'writeStatus'
        $request.ResponseHeadersVariable = 'writeHeaders'
    }

    $previousRedirectLimit = $WebSession.MaximumRedirection
    if ($modernWebCmdlets) { $previousRetryLimit = $WebSession.MaximumRetryCount }
    $originalHeaders = $WebSession.Headers
    try {
        if ($null -ne $WebSession) {
            # Zero in the splat alone does not override session retry settings.
            if ($modernWebCmdlets) { $WebSession.MaximumRetryCount = 0 }
            # Both web cmdlets merge per-request headers into the supplied session.
            $WebSession.Headers = [System.Collections.Generic.Dictionary[string, string]]::new(
                $originalHeaders, $originalHeaders.get_Comparer()
            )
        }
        if ($RawResponse) {
            if ($SkipHttpErrorCheck) {
                # PowerShell writes a nonterminating diagnostic when redirects are
                # blocked, even when the original HTTP response is returned.
                $request.ErrorAction = 'Ignore'
            }
            if ($modernWebCmdlets) { $request.SkipHttpErrorCheck = [bool]$SkipHttpErrorCheck }
            Invoke-WebRequest @request
        } elseif (-not $CheckWriteStatus) {
            Invoke-RestMethod @request
        } else {
            $writeStatus = $null
            $writeHeaders = $null
            $results = @(Invoke-RestMethod @request)
            if ($writeStatus -ge 300) {
                $response = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]$writeStatus)
                $message = "Response status code does not indicate success: $writeStatus ($($response.ReasonPhrase))."
                $exception = [Microsoft.PowerShell.Commands.HttpResponseException]::new($message, $response)
                $record = [System.Management.Automation.ErrorRecord]::new(
                    $exception, 'WebCmdletWebResponseException', 'InvalidOperation', $Uri
                )
                if ($writeStatus -ge 400) {
                    if ($writeHeaders) {
                        foreach ($header in $writeHeaders.GetEnumerator()) {
                            if (-not $response.Headers.TryAddWithoutValidation($header.Key, [string[]]$header.Value)) {
                                $null = $response.Content.Headers.TryAddWithoutValidation($header.Key, [string[]]$header.Value)
                            }
                        }
                    }
                    if ($results.Count) {
                        $result = if ($results.Count -eq 1) { ,$results[0] } else { ,$results }
                        $detail = if ($null -eq $result -or $result -is [string]) {
                            $result
                        } elseif ($result -is [xml]) {
                            $result.OuterXml
                        } else {
                            ConvertTo-Json -InputObject $result -Depth 100
                        }
                        if ($detail) {
                            $record.ErrorDetails = [System.Management.Automation.ErrorDetails]::new($detail)
                        }
                    }
                }
                $PSCmdlet.ThrowTerminatingError($record)
            }
            foreach ($item in $results) { $PSCmdlet.WriteObject($item, $false) }
        }
    } finally {
        if ($null -ne $WebSession) {
            $WebSession.MaximumRedirection = $previousRedirectLimit
            if ($modernWebCmdlets) { $WebSession.MaximumRetryCount = $previousRetryLimit }
            $WebSession.Headers = $originalHeaders
        }
    }
}

function Invoke-XdrRedirectCapturingWebRequest {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][string]$Method,
        [Microsoft.PowerShell.Commands.WebRequestSession]$Session,
        $Body,
        $Headers,
        [string]$ContentType,
        [int]$MaximumRedirection = 0,
        [switch]$AllowHttpErrorResponse,
        [switch]$LegacyPortalRequest,
        [switch]$DiscardRedirectContent,
        [int]$TimeoutSeconds
    )

    $supportsSkipHttpError = (Get-Command Invoke-WebRequest -ErrorAction Stop).Parameters.ContainsKey('SkipHttpErrorCheck')
    if ($LegacyPortalRequest -or -not $supportsSkipHttpError) {
        $legacyResponse = $null
        try {
            $legacyRequest = [Net.HttpWebRequest]::Create($Uri)
            $legacyRequest.Method = $Method.ToUpperInvariant()
            if ($TimeoutSeconds -gt 0) {
                $timeoutMilliseconds = [int][math]::Min([long]$TimeoutSeconds * 1000, [int]::MaxValue)
                $legacyRequest.Timeout = $timeoutMilliseconds
                $legacyRequest.ReadWriteTimeout = $timeoutMilliseconds
            }
            $legacyRequest.AllowAutoRedirect = $MaximumRedirection -gt 0
            if ($MaximumRedirection -gt 0) {
                $legacyRequest.MaximumAutomaticRedirections = $MaximumRedirection
            }
            $legacyRequest.AutomaticDecompression = [Net.DecompressionMethods]'GZip, Deflate'
            $requestHeaders = @{}
            if ($Session) {
                $legacyRequest.CookieContainer = $Session.Cookies
                $legacyRequest.UserAgent = $Session.UserAgent
                foreach ($name in $Session.Headers.Keys) { $requestHeaders[$name] = $Session.Headers[$name] }
            }
            if ($Headers) {
                foreach ($name in $Headers.Keys) { $requestHeaders[$name] = $Headers[$name] }
            }
            foreach ($name in $requestHeaders.Keys) {
                $value = $requestHeaders[$name] -join ', '
                switch ($name) {
                    'Accept' { $legacyRequest.Accept = $value }
                    'Content-Type' { $legacyRequest.ContentType = $value }
                    'Host' { $legacyRequest.Host = $value }
                    'Referer' { $legacyRequest.Referer = $value }
                    'User-Agent' { $legacyRequest.UserAgent = $value }
                    default { $legacyRequest.Headers[$name] = $value }
                }
            }
            if ($ContentType) { $legacyRequest.ContentType = $ContentType }
            if ($null -ne $Body) {
                if ($Body -is [System.Collections.IDictionary]) {
                    $Body = ConvertTo-XdrFormUrlEncodedBody -Data $Body
                }
                if (-not $legacyRequest.ContentType -and $Method -eq 'POST') {
                    $legacyRequest.ContentType = 'application/x-www-form-urlencoded'
                }
                [byte[]]$bytes = if ($Body -is [byte[]]) { $Body } else { [Text.Encoding]::UTF8.GetBytes([string]$Body) }
                $legacyRequest.ContentLength = $bytes.Length
                if ($bytes.Length -gt 0) {
                    if ($LegacyPortalRequest) {
                        # .NET Framework requires matching request-stream and response modes.
                        $pendingStream = $legacyRequest.GetRequestStreamAsync()
                        if ([Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]@($pendingStream), $legacyRequest.Timeout) -lt 0) {
                            $legacyRequest.Abort()
                            throw [TimeoutException]::new('Timed out opening the Defender request stream.')
                        }
                        $requestStream = $pendingStream.GetAwaiter().GetResult()
                    } else {
                        $requestStream = $legacyRequest.GetRequestStream()
                    }
                    try { $requestStream.Write($bytes, 0, $bytes.Length) }
                    finally { $requestStream.Dispose() }
                }
            }

            if ($LegacyPortalRequest) {
                # Inspect a faulted task without throwing the HTTP error into PowerShell's error collections.
                $pendingResponse = $legacyRequest.GetResponseAsync()
                if ([Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]@($pendingResponse), $legacyRequest.Timeout) -lt 0) {
                    $legacyRequest.Abort()
                    throw [TimeoutException]::new('Timed out waiting for the Defender response.')
                }
                if ($pendingResponse.IsFaulted) {
                    $webException = $pendingResponse.Exception.InnerException
                    if ($webException -isnot [Net.WebException] -or -not $webException.Response) { throw $webException }
                    $legacyResponse = $webException.Response
                } else {
                    $legacyResponse = $pendingResponse.GetAwaiter().GetResult()
                }
            } else {
                try {
                    $legacyResponse = $legacyRequest.GetResponse()
                } catch [Net.WebException] {
                    $webException = $_.Exception
                    while ($null -ne $webException -and $webException -isnot [Net.WebException]) { $webException = $webException.InnerException }
                    $legacyResponse = $webException.Response
                    $Error.Remove($_)
                }
            }
            if ($legacyResponse) {
                $status = [int]$legacyResponse.StatusCode
                if (($status -ge 200 -and $status -lt 400) -or ($AllowHttpErrorResponse -and $status -ge 400 -and $status -lt 600)) {
                    if ($DiscardRedirectContent -and $status -ge 300 -and $status -lt 400) {
                        return [pscustomobject]@{ StatusCode = $status }
                    }
                    $responseHeaders = @{}
                    foreach ($name in $legacyResponse.Headers.AllKeys) {
                        $responseHeaders[$name] = $legacyResponse.Headers.GetValues($name)
                    }
                    $encoding = [Text.Encoding]::UTF8
                    if ($legacyResponse.CharacterSet) {
                        try { $encoding = [Text.Encoding]::GetEncoding($legacyResponse.CharacterSet) }
                        catch { $Error.Remove($_) }
                    }
                    $response = [pscustomobject]@{
                        StatusCode   = $status
                        Headers      = $responseHeaders
                        Content      = ''
                        BaseResponse = [pscustomobject]@{ ResponseUri = $legacyResponse.ResponseUri }
                    }
                    $stream = $legacyResponse.GetResponseStream()
                    if ($stream) {
                        $buffer = [IO.MemoryStream]::new()
                        try {
                            $stream.CopyTo($buffer)
                            if ($LegacyPortalRequest -and $legacyResponse.ContentLength -gt $buffer.Length) {
                                throw [IO.IOException]::new('The Defender response ended before its declared content length.')
                            }
                            $buffer.Position = 0
                            $reader = [IO.StreamReader]::new($buffer, $encoding, $true, 1024, $true)
                            try { $response.Content = $reader.ReadToEnd() }
                            finally { $reader.Dispose() }
                            if ($PSVersionTable.PSEdition -eq 'Desktop' -and $status -ge 200 -and $status -lt 300 -and
                                $legacyResponse.ContentType -like 'text/html*') {
                                # Preserve the input fields supplied by Invoke-WebRequest on successful HTML pages.
                                $buffer.Position = 0
                                $html = [Microsoft.PowerShell.Commands.BasicHtmlWebResponseObject]::new($legacyResponse, $buffer)
                                $response | Add-Member -NotePropertyName InputFields -NotePropertyValue $html.InputFields
                            }
                        } finally {
                            $buffer.Dispose()
                            $stream.Dispose()
                        }
                    }
                    return $response
                }
            }
        } catch {
            if ($LegacyPortalRequest) { throw }
            $Error.Remove($_)
        } finally {
            if ($legacyResponse) { $legacyResponse.Close() }
        }
        if ($LegacyPortalRequest) { throw 'The Defender web request failed.' }
        throw 'Authentication web request failed.'
    }

    $request = @{
        Uri                = $Uri
        Method             = $Method
        UseBasicParsing    = $true
        MaximumRedirection = $MaximumRedirection
        Verbose            = $false
        Debug              = $false
        ErrorAction        = 'SilentlyContinue'
    }
    $request.SkipHttpErrorCheck = $true
    if ($null -ne $Session) { $request.WebSession = $Session }
    if ($null -ne $Body) { $request.Body = $Body }
    if ($null -ne $Headers) { $request.Headers = $Headers }
    if ($ContentType) { $request.ContentType = $ContentType }

    $transportErrors = @()
    try {
        $responses = @(Invoke-WebRequest @request -ErrorVariable transportErrors)
        if ($responses.Count -eq 1 -and $null -ne $responses[0]) {
            $response = $responses[0]
            $responseStatus = [int]$response.StatusCode
            foreach ($record in $transportErrors) {
                if ($record.FullyQualifiedErrorId -cne 'MaximumRedirectExceeded,Microsoft.PowerShell.Commands.InvokeWebRequestCommand' -or
                    $responseStatus -lt 300 -or $responseStatus -ge 400) {
                    throw 'Unexpected authentication transport error.'
                }
            }
            if ($null -eq $response.StatusCode -or ($responseStatus -ge 200 -and $responseStatus -lt 400) -or
                ($AllowHttpErrorResponse -and $responseStatus -ge 400 -and $responseStatus -lt 600)) {
                return $response
            }
        }
    } catch {
        $transportErrors += $_
    } finally {
        foreach ($record in $transportErrors) { $Error.Remove($record) }
    }

    throw 'Authentication web request failed.'
}

function Get-XdrPortalPageCount {
    <#
    .SYNOPSIS
        Validates and reads the total count from a portal response.
    .PARAMETER Response
        The parsed portal response.
    .PARAMETER CountProperty
        The property containing the total count.
    .PARAMETER DisplayName
        The inventory name used in diagnostics.
    .PARAMETER PageIndex
        The page number used in diagnostics.
    .PARAMETER AllowMissing
        Treats an omitted total as zero when the response has an empty results field.
    .PARAMETER ResultsProperty
        Name of the results field required when accepting an omitted total.
    .EXAMPLE
        Get-XdrPortalPageCount -Response $response -CountProperty numOfResults -DisplayName 'vulnerabilities' -PageIndex 1
    #>
    [OutputType([long])]
    param (
        $Response,
        [string]$CountProperty,
        [string]$DisplayName,
        [long]$PageIndex,
        [switch]$AllowMissing,
        [string]$ResultsProperty = 'results'
    )

    $baseResponse = $Response
    if ($Response -is [psobject]) { $baseResponse = $Response.PSObject.BaseObject }
    $isDictionary = $baseResponse -is [System.Collections.IDictionary]
    $success = $Response.success
    if ((-not $isDictionary -and $baseResponse -isnot [System.Management.Automation.PSCustomObject]) -or
        ($success -is [bool] -and -not $success) -or
        ($success -is [string] -and $success -eq 'false')) {
        throw "Invalid inventory response for $DisplayName (page $PageIndex)."
    }

    foreach ($field in 'error', 'errors') {
        $failureDetail = $Response.$field
        $baseDetail = $failureDetail
        if ($failureDetail -is [psobject]) { $baseDetail = $failureDetail.PSObject.BaseObject }
        if ($null -eq $baseDetail -or
            ($baseDetail -is [string] -and [string]::IsNullOrWhiteSpace($baseDetail)) -or
            ($baseDetail -is [array] -and $baseDetail.Length -eq 0) -or
            ($baseDetail -is [System.Collections.IDictionary] -and $baseDetail.get_Count() -eq 0) -or
            ($baseDetail -is [System.Management.Automation.PSCustomObject] -and
                $null -eq ($failureDetail.PSObject.Properties | Select-Object -First 1))) {
            continue
        }

        throw "Invalid inventory response for $DisplayName (page $PageIndex). The portal reported an error."
    }

    $count = $Response.$CountProperty
    if (($count -is [int] -or $count -is [long]) -and $count -ge 0) {
        return [long]$count
    }
    if ($null -eq $count -and $AllowMissing) {
        $hasResults = if ($isDictionary) {
            $baseResponse.get_Keys() -contains $ResultsProperty
        } else {
            $null -ne $Response.PSObject.Properties[$ResultsProperty]
        }
        if ($hasResults) { return 0L }
        throw "Invalid inventory response for $DisplayName (page $PageIndex)."
    }

    [long]$total = 0
    if ($count -isnot [string] -or
        -not [long]::TryParse([string]$count, [Globalization.NumberStyles]::None, [cultureinfo]::InvariantCulture, [ref]$total)) {
        throw "Invalid total count for $DisplayName (page $PageIndex)."
    }
    $total
}

function Invoke-XdrPaginatedPortalRequest {
    <#
    .SYNOPSIS
        Collects a bounded, page-indexed Defender portal inventory.

    .DESCRIPTION
        Resolves each relative request path against the configured Defender portal,
        retaining the first page's total and metadata. Returns a single object with
        Results, TotalCount, Metadata, and Complete properties.

    .PARAMETER BuildUri
        Script block that receives the page index and returns a portal-relative
        path beginning with a slash, including the endpoint's query parameters.

    .PARAMETER DisplayName
        Inventory name used for information, progress, and diagnostics.

    .PARAMETER Headers
        Per-request headers passed to the portal transport.

    .PARAMETER WebSession
        Authenticated portal session passed to the portal transport.

    .PARAMETER ResultsProperty
        Name of the property containing the page rows.

    .PARAMETER CountProperty
        Name of the property containing the inventory total.

    .PARAMETER MetaProperty
        Name of the property containing the first page's metadata.

    .PARAMETER MaxResults
        Maximum number of rows to return. Zero requests the entire inventory.

    .PARAMETER PageSize
        Requested page size used as the progress threshold in default mode.
        Zero uses the default threshold of 25.

    .PARAMETER MaxPages
        Maximum number of page requests, including the first page.

    .PARAMETER StartPageIndex
        Index of the initial request. Defaults to one.

    .PARAMETER StrictValidation
        Requires a consistent total, an array of rows with unique vulnerability
        IDs, and a nonempty page until the target is reached.

    .PARAMETER AlwaysShowTop
        Includes the requested row target in the information message whenever
        MaxResults is positive, including when the total is below MaxResults.

    .EXAMPLE
        Invoke-XdrPaginatedPortalRequest -BuildUri { param($page) "/inventory?pageIndex=$page&pageSize=25" } -DisplayName 'inventory' -WebSession $session -Headers $headers -PageSize 25 -MaxResults 40
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory)]
        [scriptblock]$BuildUri,

        [Parameter(Mandatory)]
        [string]$DisplayName,

        [System.Collections.IDictionary]$Headers,
        [Microsoft.PowerShell.Commands.WebRequestSession]$WebSession,
        [string]$ResultsProperty = 'results',
        [string]$CountProperty = 'numOfResults',
        [string]$MetaProperty = 'meta',

        [ValidateRange(0, [int]::MaxValue)]
        [int]$MaxResults,

        [ValidateRange(0, [int]::MaxValue)]
        [int]$PageSize,

        [ValidateRange(1, [int]::MaxValue)]
        [int]$MaxPages = 1000,

        [ValidateRange(0, [int]::MaxValue)]
        [int]$StartPageIndex = 1,

        [switch]$StrictValidation,
        [switch]$AlwaysShowTop
    )

    $allResults = [System.Collections.Generic.List[object]]::new()
    $ids = $null
    if ($StrictValidation) { $ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase) }
    $totalResults = 0L
    $targetCount = 0L
    $metadata = $null
    $showProgress = $false
    $progressThreshold = if ($PageSize -gt 0 -and -not $StrictValidation) { $PageSize } else { 25 }
    $activity = "Retrieving $DisplayName"

    try {
        $baseUrl = Get-XdrPortalBaseUrl
        for ($page = 0; $page -lt $MaxPages; $page++) {
            $pageIndex = [long]$StartPageIndex + $page
            $path = & $BuildUri $pageIndex
            try {
                if ($StrictValidation) {
                    Write-Verbose "Fetching page $pageIndex"
                } else {
                    Write-Verbose "Fetching $DisplayName page $pageIndex"
                }
                $response = Invoke-XdrPortalRequest -Uri "$baseUrl$path" -Method Get -ContentType 'application/json' -WebSession $WebSession -Headers $Headers
            } catch {
                if ($StrictValidation) {
                    throw [InvalidOperationException]::new("Failed to retrieve $DisplayName (page $pageIndex).", $_.Exception)
                }
                throw
            }

            $pageRows = $response.$ResultsProperty
            $baseResults = $pageRows
            if ($pageRows -is [psobject]) { $baseResults = $pageRows.PSObject.BaseObject }
            $validSingleton = $baseResults -is [System.Management.Automation.PSCustomObject] -or $baseResults -is [System.Collections.IDictionary]
            if (-not $StrictValidation -and $null -ne $pageRows -and -not $validSingleton -and
                ($pageRows -is [string] -or $pageRows -isnot [System.Collections.IEnumerable])) {
                throw "Invalid results for $DisplayName (page $pageIndex). Expected inventory records."
            }

            $rows = [object[]]$pageRows
            $pageCount = $rows.Length
            $reportedCount = Get-XdrPortalPageCount -Response $response -CountProperty $CountProperty -ResultsProperty $ResultsProperty -DisplayName $DisplayName -PageIndex $pageIndex -AllowMissing:(-not $StrictValidation -and $pageCount -eq 0)
            if ($StrictValidation -and $pageRows -isnot [array]) {
                throw "Missing results array for $DisplayName (page $pageIndex)."
            }

            if ($page -eq 0) {
                $totalResults = $reportedCount
                $metadata = $response.$MetaProperty
                $targetCount = if ($MaxResults -gt 0) { [Math]::Min([long]$MaxResults, $totalResults) } else { $totalResults }
                $showProgress = $targetCount -gt $progressThreshold
                if ($StrictValidation) {
                    Write-Information "Total $DisplayName available: $totalResults$(if ($targetCount -lt $totalResults) { " (retrieving top $targetCount)" })" -InformationAction Continue
                } else {
                    Write-Information "Total $DisplayName`: $totalResults$(if ($targetCount -lt $totalResults -or ($AlwaysShowTop -and $MaxResults -gt 0)) { " (fetching $targetCount)" })" -InformationAction Continue
                }
            } elseif ($reportedCount -ne $totalResults -and ($StrictValidation -or $null -ne $response.$CountProperty)) {
                throw "The total for $DisplayName changed from $totalResults to $reportedCount on page $pageIndex."
            }

            if ($pageCount -gt ($totalResults - $allResults.Count)) {
                throw "The response for $DisplayName exceeded the reported total on page $pageIndex."
            }
            if ($StrictValidation -and $pageCount -eq 0 -and $allResults.Count -lt $targetCount) {
                throw "Incomplete inventory for $DisplayName. Page $pageIndex was empty after receiving $($allResults.Count) of $targetCount requested rows."
            }

            $rowLimit = if ($StrictValidation) { $targetCount } elseif ($MaxResults -gt 0) { $MaxResults } else { [long]::MaxValue }
            foreach ($item in $rows) {
                $baseItem = $item
                if ($item -is [psobject]) { $baseItem = $item.PSObject.BaseObject }
                $validRecord = $baseItem -is [System.Management.Automation.PSCustomObject] -or $baseItem -is [System.Collections.IDictionary]
                if ($StrictValidation) {
                    $id = $item.id
                    if (-not $validRecord -or $id -isnot [string] -or [string]::IsNullOrWhiteSpace($id)) {
                        throw "A vulnerability row on page $pageIndex did not contain a valid ID."
                    }
                    if (-not $ids.Add($id)) {
                        throw "The response for $DisplayName repeated a vulnerability ID on page $pageIndex."
                    }
                } elseif (-not $validRecord) {
                    throw "Invalid results for $DisplayName (page $pageIndex). Expected inventory records."
                }
                if ($allResults.Count -lt $rowLimit) {
                    $allResults.Add($item)
                }
            }

            if ($showProgress) {
                $percentComplete = [Math]::Min(100, [Math]::Round(($allResults.Count / $targetCount) * 100))
                Write-Progress -Activity $activity -Status "$($allResults.Count) of $targetCount" -PercentComplete $percentComplete
            }
            if ($allResults.Count -ge $targetCount -or $pageCount -eq 0) {
                break
            }
        }
    } catch {
        $showProgress = $false
        Write-Progress -Activity $activity -Completed
        if ($StrictValidation) { throw }
        throw "Failed to retrieve $DisplayName`: $_"
    } finally {
        if ($showProgress) { Write-Progress -Activity $activity -Completed }
    }

    if ($allResults.Count -lt $targetCount) {
        if ($pageCount -eq 0) {
            Write-Warning "The portal returned an empty page for $DisplayName (page $pageIndex) after receiving $($allResults.Count) of $targetCount requested rows."
        } else {
            Write-Warning "The TVM API read reached the $MaxPages-page limit and returned $($allResults.Count) of $targetCount requested $DisplayName."
        }
    }

    [PSCustomObject]@{
        Results    = $allResults.ToArray()
        TotalCount = $totalResults
        Metadata   = $metadata
        Complete   = $allResults.Count -eq $totalResults
    }
}

function Invoke-XdrPortalWriteRequest {
    <#
    .SYNOPSIS
        Sends a single Defender portal write request.

    .DESCRIPTION
        Reports ambiguous outcomes with guidance to check the original tenant.

    .PARAMETER Uri
        The original Defender portal endpoint.

    .PARAMETER Method
        The HTTP method for the confirmed mutation.

    .PARAMETER Body
        The request body prepared by the caller, such as JSON text or a multipart byte array.

    .PARAMETER ContentType
        The request media type. Defaults to application/json when a body is supplied.

    .PARAMETER WebSession
        The current authenticated portal session.

    .PARAMETER Headers
        Headers for the authenticated portal request.

    .PARAMETER TimeoutSeconds
        Optional timeout for the connection and response operation.

    .EXAMPLE
        Invoke-XdrPortalWriteRequest -Uri $uri -Method Post -Body $body -WebSession $session -Headers $headers
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [uri]$Uri,

        [Parameter(Mandatory)]
        [ValidateSet('Post', 'Put', 'Patch', 'Delete')]
        [string]$Method,

        [object]$Body,

        [string]$ContentType = 'application/json',

        [Microsoft.PowerShell.Commands.WebRequestSession]$WebSession,

        [System.Collections.IDictionary]$Headers,

        [ValidateRange(1, [int]::MaxValue)]
        [int]$TimeoutSeconds
    )

    try {
        Invoke-XdrPortalRequest @PSBoundParameters -CheckWriteStatus
    } catch {
        $exception = $_.Exception
        $transportException = $exception
        while ($transportException -is [System.Management.Automation.MethodInvocationException] -and $transportException.InnerException) {
            $transportException = $transportException.InnerException
        }
        $status = [int]$(if ($null -ne $transportException.StatusCode) { $transportException.StatusCode } else { $transportException.Response.StatusCode })
        if ($transportException.Data.Contains('XdrHttpStatusCode')) { $status = [int]$transportException.Data['XdrHttpStatusCode'] }
        if ($status -ge 300 -and $status -lt 400) {
            $reason = "Defender returned HTTP $status."
        } elseif ($status -ne 0) {
            throw
        } elseif ($transportException -is [TimeoutException] -or
            ($transportException -is [Net.WebException] -and $transportException.Status -eq [Net.WebExceptionStatus]::Timeout) -or
            ($transportException -is [OperationCanceledException] -and $transportException.InnerException -is [TimeoutException])) {
            $reason = 'The Defender request timed out.'
        } elseif ($transportException -is [System.IO.IOException] -or
            ($transportException -is [Net.WebException] -and $transportException.Status -in 'ConnectionClosed', 'ReceiveFailure', 'KeepAliveFailure') -or
            $transportException.HttpRequestError -in 'ResponseEnded', 'InvalidResponse', 'HttpProtocolError', 'ConfigurationLimitExceeded' -or
            ([string]$transportException.HttpRequestError -in '', 'Unknown' -and
                $transportException.GetType().FullName -eq 'System.Net.Http.HttpRequestException' -and $transportException.InnerException -is [System.IO.IOException])) {
            $reason = 'The Defender response was interrupted or could not be read.'
        } else {
            throw
        }

        $failure = [InvalidOperationException]::new(
            "$reason The write outcome is unconfirmed. Verify the current state in the original tenant before retrying.",
            $exception
        )
        $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new(
            $failure, 'XdrPortalWriteOutcomeUnconfirmed', 'InvalidResult', $null
        ))
    }
}

function Get-XdrPortalSettingsObject {
    <#
    .SYNOPSIS
        Reads a Defender portal settings object with strict JSON validation.

    .DESCRIPTION
        Reads the original HTTP response and validates its JSON content.
        Emits the parsed settings object when the response has an object at its root.

    .PARAMETER Uri
        The settings endpoint.
    .PARAMETER Connection
        The active portal connection snapshot.
    .PARAMETER SettingName
        The settings name used in caller-facing errors.

    .PARAMETER RejectPartialResponse
        Rejects HTTP 200 responses that advertise continuation or a content range.

    .EXAMPLE
        Get-XdrPortalSettingsObject -Uri $uri -Connection $connection -SettingName 'Account settings'
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$Uri,

        [Parameter(Mandatory)]
        [pscustomobject]$Connection,

        [Parameter(Mandatory)]
        [string]$SettingName,

        [Parameter()]
        [switch]$RejectPartialResponse
    )

    try {
        $response = Invoke-XdrPortalRequest -Uri $Uri -Method Get -WebSession $Connection.Session -Headers $Connection.Headers -RawResponse -SkipHttpErrorCheck
    } catch {
        throw "The Defender XDR $SettingName request failed."
    }
    if ($null -eq $response) {
        throw "The Defender XDR $SettingName request failed."
    }
    if ($response.StatusCode -ne 200) {
        throw "The Defender XDR $SettingName request returned HTTP $([int]$response.StatusCode)."
    }

    if ($RejectPartialResponse -and $null -ne $response.Headers) {
        $partialResponse = [bool]($response.Headers.get_Keys() -match '^(content-range|x-ms-continuation(?:token|-token)?|continuation(?:token|-token)?|x-ms-next-page)$')
        if (-not $partialResponse -and $response.Headers.ContainsKey('Link')) {
            # Match complete link values and parameters so quoted titles and URI commas stay intact.
            $links = '(?:^|,)[ \t]*<[^>]*>((?:[^",]|"(?:\\.|[^"\\])*")*)'
            $parameters = ';[ \t]*([^=; \t]+)[ \t]*=[ \t]*(?:"((?:\\.|[^"\\])*)"|([^; \t]+))'
            foreach ($header in $response.Headers['Link']) {
                foreach ($link in [regex]::Matches($header, $links)) {
                    foreach ($parameter in [regex]::Matches($link.Groups[1].Value, $parameters)) {
                        if ($parameter.Groups[1].Value -eq 'rel') {
                            $relation = if ($parameter.Groups[2].Success) {
                                $parameter.Groups[2].Value -replace '\\(.)', '$1'
                            } else {
                                $parameter.Groups[3].Value
                            }
                            if (($relation -split '[ \t]+') -contains 'next') {
                                $partialResponse = $true
                            }
                        }
                    }
                }
            }
        }
        if ($partialResponse) {
            throw "The Defender XDR $SettingName response advertised partial results."
        }
    }

    # Validate before ConvertFrom-Json can collapse duplicate property names.
    $document = $null
    try {
        $optionsType = 'System.Text.Json.JsonDocumentOptions' -as [type]
        if ($optionsType -and $optionsType.GetProperty('AllowDuplicateProperties') -and
            (Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {
            $options = [System.Text.Json.JsonDocumentOptions]::new()
            $options.AllowDuplicateProperties = $false
            $document = [System.Text.Json.JsonDocument]::Parse([string]$response.Content, $options)
            $isObject = $document.RootElement.ValueKind -eq [System.Text.Json.JsonValueKind]::Object
            if (-not $isObject) { return }
            $settings = ConvertFrom-Json -InputObject $response.Content -NoEnumerate -DateKind String -ErrorAction Stop
        } else {
            # Desktop deserializers can discard duplicate keys and coerce date strings.
            # Consume contiguous JSON tokens only. Unescape only validated JSON strings.
            $json = [string]$response.Content
            $stringToken = '"(?>[^"\\\x00-\x1f]+|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"'
            $numberToken = '-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?'
            # A zero-length match at \z distinguishes clean EOF from a failed match.
            $token = [regex]"\G[ \t\r\n]*($stringToken|$numberToken|[{}\[\],:]|true|false|null|\z)[ \t\r\n]*"
            $cursor = @{ Match = $token.Match($json) }

            function Read-SettingsValue {
                param([int]$Depth)

                $value = $cursor.Match.Groups[1].Value
                $cursor.Match = $cursor.Match.NextMatch()
                if ($value -eq '{' -or $value -eq '[') {
                    if ($Depth -ge 64) { throw 'JSON nesting limit exceeded.' }
                    $object = $value -eq '{'
                    if ($object) {
                        $end = '}'
                        $record = [pscustomobject]@{}
                    } else {
                        $end = ']'
                        $items = [System.Collections.Generic.List[object]]::new()
                    }
                    if ($cursor.Match.Groups[1].Value -ne $end) {
                        do {
                            if ($object) {
                                $key = $cursor.Match.Groups[1].Value
                                if (-not $key.StartsWith('"')) { throw 'Expected a property name.' }
                                $key = [regex]::Unescape($key.Substring(1, $key.Length - 2))
                                if ($null -ne $record.PSObject.Properties[$key]) { throw 'Duplicate property.' }
                                $cursor.Match = $cursor.Match.NextMatch()
                                if ($cursor.Match.Groups[1].Value -ne ':') { throw 'Expected a colon.' }
                                $cursor.Match = $cursor.Match.NextMatch()
                            }
                            $child = Read-SettingsValue -Depth ($Depth + 1)
                            if ($object) {
                                $record.PSObject.Properties.Add([System.Management.Automation.PSNoteProperty]::new($key, $child))
                            } else {
                                $items.Add($child)
                            }
                            if ($cursor.Match.Groups[1].Value -eq $end) { break }
                            if ($cursor.Match.Groups[1].Value -ne ',') { throw 'Expected a comma.' }
                            $cursor.Match = $cursor.Match.NextMatch()
                        } while ($true)
                    }
                    $cursor.Match = $cursor.Match.NextMatch()
                    if ($object) { return $record }
                    return ,$items.ToArray()
                }
                if ($value.StartsWith('"')) { return [regex]::Unescape($value.Substring(1, $value.Length - 2)) }
                if ($value -eq 'null') { return $null }
                if ($value -eq 'true') { return $true }
                if ($value -eq 'false') { return $false }
                if ($value -notmatch '^[-0-9]') { throw 'Expected a JSON value.' }
                if ($value -notmatch '[.eE]') {
                    # An overflowing integer must never be rounded to a floating-point value.
                    return [long]::Parse($value, [cultureinfo]::InvariantCulture)
                }
                $number = [double]::Parse($value, [cultureinfo]::InvariantCulture)
                if ([double]::IsInfinity($number)) { throw 'JSON number out of range.' }
                return $number
            }

            $isObject = $cursor.Match.Groups[1].Value -eq '{'
            $settings = Read-SettingsValue -Depth 0
            if (-not $cursor.Match.Success -or $cursor.Match.Length -ne 0) { throw 'Unexpected trailing content.' }
            if (-not $isObject) { return }
        }
    } catch {
        throw "The Defender XDR $SettingName response contained invalid JSON."
    } finally {
        if ($null -ne $document) {
            $document.Dispose()
        }
    }
    if ($settings -is [pscustomobject]) {
        return $settings
    }
}

function Get-XdrRequestContextSnapshot {
    <#
    .SYNOPSIS
        Captures the current XDR web request context for worker runspaces.

    .DESCRIPTION
        Extracts the current base URL, request headers, and relevant cookies from the
        active XDR session so background runspaces can recreate authenticated web requests.

    .EXAMPLE
        $context = Get-XdrRequestContextSnapshot
        Captures the current XDR request context for reuse by parallel workers.

    .OUTPUTS
        PSCustomObject
        Returns an object with BaseUrl, CookieData, HeadersData, and UserAgent properties.
    #>
    [CmdletBinding()]
    param ()

    if ($null -eq $ExecutionContext.SessionState.PSVariable.GetValue('script:session')) {
        throw 'No active XDR web session is available. Authenticate first.'
    }

    if ($null -eq $ExecutionContext.SessionState.PSVariable.GetValue('script:headers')) {
        throw 'No active XDR request headers are available. Authenticate first.'
    }

    $baseUrl = Get-XdrPortalBaseUrl

    $cookieUri = [System.Uri]$baseUrl
    $cookieData = @(
        foreach ($cookie in $script:session.Cookies.GetCookies($cookieUri)) {
            [PSCustomObject]@{
                Name   = $cookie.Name
                Value  = $cookie.Value
                Domain = $cookie.Domain
                Path   = $cookie.Path
            }
        }
    )

    $headersData = @{}
    foreach ($key in $script:headers.Keys) {
        $headersData[$key] = $script:headers[$key]
    }

    [PSCustomObject]@{
        BaseUrl     = $baseUrl
        CookieData  = $cookieData
        HeadersData = $headersData
        UserAgent   = [string]$script:session.UserAgent
    }
}

function Get-XdrPortalBaseUrl {
    <#
    .SYNOPSIS
        Gets the configured Defender portal base URL.

    .DESCRIPTION
        Removes trailing slashes from the configured URL. Defaults to the public
        Defender portal when no base URL is configured.

    .EXAMPLE
        $baseUrl = Get-XdrPortalBaseUrl

    .OUTPUTS
        System.String
    #>
    $baseUrl = $ExecutionContext.SessionState.PSVariable.GetValue('script:XdrBaseUrl')
    if ($baseUrl) {
        return "$baseUrl".TrimEnd('/')
    }

    'https://security.microsoft.com'
}

function Get-XdrPortalConnectionSnapshot {
    <#
    .SYNOPSIS
        Captures the active Defender portal connection for a pending write.

    .DESCRIPTION
        Keeps the session and header references and copies the tenant selectors
        so a caller can detect a replaced connection or an in-place tenant change.

    .PARAMETER IncludeCacheScope
        Captures the effective read cache tenant and the active cache selector.
        A connection without a known tenant uses the unscoped cache key.

    .EXAMPLE
        $connection = Get-XdrPortalConnectionSnapshot
    #>
    param ([switch]$IncludeCacheScope)

    # Keep the original request objects and the values of the mutable tenant headers.
    $properties = [ordered]@{
        Session      = $script:session
        Headers      = $script:headers
        TenantId     = if ($script:headers) { $script:headers['x-tid'] } else { $null }
        TenantHeader = if ($script:headers) { $script:headers['tenant-id'] } else { $null }
    }

    if ($IncludeCacheScope) {
        $selector = try { (Get-XdrCache -CacheKey 'XdrTenantId' -ErrorAction Stop).Value } catch { $null }
        $properties.CacheTenantId = if ($properties.TenantId) {
            $properties.TenantId
        } elseif ($properties.TenantHeader) {
            $properties.TenantHeader
        } else {
            $selector
        }
        $properties.CacheTenantSelector = $selector
    }
    return [pscustomobject]$properties
}

function Assert-XdrPortalConnection {
    <#
    .SYNOPSIS
        Verifies that a pending write still belongs to the active connection.

    .DESCRIPTION
        Compares the original session, headers, and tenant selectors with the
        current connection. Throws if the connection changed after preparation.

    .PARAMETER Connection
        The original snapshot from Get-XdrPortalConnectionSnapshot. If it includes a cache
        selector, the selector must also still match.

    .EXAMPLE
        Assert-XdrPortalConnection -Connection $connection
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [pscustomobject]$Connection
    )

    $includeCacheScope = $null -ne $Connection.PSObject.Properties['CacheTenantSelector']
    $current = Get-XdrPortalConnectionSnapshot -IncludeCacheScope:$includeCacheScope
    if (-not [object]::ReferenceEquals($Connection.Session, $current.Session) -or
        -not [object]::ReferenceEquals($Connection.Headers, $current.Headers) -or
        $Connection.TenantId -ne $current.TenantId -or $Connection.TenantHeader -ne $current.TenantHeader -or
        ($includeCacheScope -and -not [string]::Equals($Connection.CacheTenantSelector, $current.CacheTenantSelector, [StringComparison]::OrdinalIgnoreCase))) {
        throw 'The XDR connection changed. Start a new invocation on the intended connection.'
    }
}

function Initialize-XdrCollectionReadConnection {
    <#
    .SYNOPSIS
        Refreshes the active Defender connection for a collection read.
    .DESCRIPTION
        Rejects inconsistent tenant selectors before the refresh can use a
        cached tenant. Returns the original connection after confirming that
        the refresh did not replace it or change its tenant.
    .EXAMPLE
        $connection = Initialize-XdrCollectionReadConnection
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param ()

    $connection = Get-XdrPortalConnectionSnapshot
    $tenantId = $connection.TenantId
    if ($null -eq $connection.Session -or [string]::IsNullOrWhiteSpace($tenantId) -or
        -not [string]::Equals($tenantId, $connection.TenantHeader, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'An active Defender portal connection with matching tenant headers is required.'
    }

    $cachedTenantId = (Get-XdrCache -CacheKey XdrTenantId -ErrorAction SilentlyContinue).Value
    if ($cachedTenantId -and -not [string]::Equals($tenantId, $cachedTenantId, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The cached XDR tenant selector conflicts with the active connection. Reconnect to the intended tenant.'
    }

    Assert-XdrPortalConnection -Connection $connection
    Update-XdrConnectionSettings -ErrorAction Stop
    Assert-XdrPortalConnection -Connection $connection
    $connection
}

function Get-XdrDefaultUserAgent {
    <#
    .SYNOPSIS
        Returns the default browser-compatible User-Agent string used by non-browser auth flows.

    .DESCRIPTION
        Returns the shared Windows Edge-style User-Agent string used by the non-browser
        authentication helpers when the caller does not explicitly override -UserAgent.
        This avoids the native PowerShell User-Agent, which can be blocked by Conditional Access.

    .OUTPUTS
        String. The default User-Agent value.

    .EXAMPLE
        Get-XdrDefaultUserAgent

        Returns the default browser-compatible User-Agent string.
    #>
    [OutputType([string])]
    [CmdletBinding()]
    param()

    # The native WebRequestSession default advertises PowerShell/<version>, which can be blocked by Conditional Access.
    # Use a browser-compatible Windows Edge UA for the non-browser auth flows unless the caller explicitly overrides it.
    return 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0'
}

function Get-XdrParsedErrorDetail {
    <#
    .SYNOPSIS
        Parses structured error details from an ErrorRecord.

    .DESCRIPTION
        Attempts to parse JSON content from ErrorDetails.Message first, then
        falls back to Exception.Message. Handles non-standard numeric literals
        returned by some services (Infinity, -Infinity, NaN).

    .PARAMETER ErrorRecord
        The ErrorRecord to parse.

    .EXAMPLE
        try {
            Invoke-RestMethod -Uri "https://example.test/api" -ErrorAction Stop
        } catch {
            $detail = Get-XdrParsedErrorDetail -ErrorRecord $_
        }
        Parses structured JSON error details from a caught error when available.

    .OUTPUTS
        Object
        Returns a deserialized object when parsing succeeds, otherwise $null.
    #>
    [OutputType([object])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.ErrorRecord]$ErrorRecord
    )

    $message = $null
    if ($ErrorRecord -and $ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) {
        $message = "$($ErrorRecord.ErrorDetails.Message)"
    } elseif ($ErrorRecord -and $ErrorRecord.Exception -and $ErrorRecord.Exception.Message) {
        $message = "$($ErrorRecord.Exception.Message)"
    }

    if ([string]::IsNullOrWhiteSpace($message)) {
        return $null
    }

    try {
        return ($message | ConvertFrom-Json -ErrorAction Stop)
    } catch {
        $sanitized = $message -replace '(:\s*)Infinity(?=[,}\]])', '$1null'
        $sanitized = $sanitized -replace '(:\s*)-Infinity(?=[,}\]])', '$1null'
        $sanitized = $sanitized -replace '(:\s*)NaN(?=[,}\]])', '$1null'
        try {
            return ($sanitized | ConvertFrom-Json -ErrorAction Stop)
        } catch {
            return $null
        }
    }
}

function Get-XdrEndpointFeatureConfiguration {
    <#
    .SYNOPSIS
        Reads current Endpoint feature settings directly from Defender.

    .DESCRIPTION
        Reads Advanced Features or Live Response settings without updating the module cache.

    .PARAMETER Area
        The group of Endpoint settings to retrieve.

    .EXAMPLE
        Get-XdrEndpointFeatureConfiguration -Area AdvancedFeatures
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [ValidateSet('AdvancedFeatures', 'LiveResponse')]
        [string]$Area
    )

    $uri = switch ($Area) {
        'AdvancedFeatures' { '/apiproxy/mtp/settings/GetAdvancedFeaturesSetting' }
        'LiveResponse' { '/apiproxy/mtp/liveResponseApi/get_properties?useV2Api=true&useV3Api=true' }
    }
    Invoke-XdrPortalRequest -Uri "$(Get-XdrPortalBaseUrl)$uri" -Method Get -ContentType 'application/json' -WebSession $script:session -Headers $script:headers -ErrorAction Stop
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

function Select-XdrByNamePattern {
    <#
    .SYNOPSIS
        Selects catalog records matching any friendly name pattern in catalog order.
    .PARAMETER Records
        Catalog records to filter after caching.
    .PARAMETER Name
        Case-insensitive PowerShell wildcard patterns.
    .PARAMETER Property
        Portal field containing the friendly name.
    .EXAMPLE
        Select-XdrByNamePattern -Records $roles -Name 'Security*' -Property displayName
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [object[]]$Records,
        [string[]]$Name,
        [string]$Property = 'name'
    )

    foreach ($record in $Records) {
        $value = $record.$Property
        if ($null -eq $value) { continue }
        foreach ($pattern in $Name) {
            if ($value -like $pattern) {
                $record
                break
            }
        }
    }
}
