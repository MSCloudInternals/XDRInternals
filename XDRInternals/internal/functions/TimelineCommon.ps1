function New-XdrTimelineHttpClient {
    <#
    .SYNOPSIS
        Creates a reusable streaming HttpClient configured with session cookies and automatic decompression.

    .DESCRIPTION
        Builds a System.Net.Http.HttpClient with an infinite client-level timeout so every request
        enforces its own linked CancellationTokenSource deadline. Optionally accepts a custom
        HttpMessageHandler for deterministic in-memory testing.

    .PARAMETER CookieData
        Cookie descriptors (Name, Value, Path, Domain) to seed into the CookieContainer.

    .PARAMETER MessageHandler
        Optional HttpMessageHandler to wrap instead of creating a default HttpClientHandler.

    .EXAMPLE
        $client = New-XdrTimelineHttpClient -CookieData $cookieData
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory HTTP client instance.')]
    [OutputType([System.Net.Http.HttpClient])]
    [CmdletBinding()]
    param (
        [Parameter()]
        [object[]]$CookieData,

        [Parameter()]
        [System.Net.Http.HttpMessageHandler]$MessageHandler
    )

    if ($null -ne $MessageHandler) {
        $client = [System.Net.Http.HttpClient]::new($MessageHandler, $false)
        $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
        return $client
    }

    $cookieContainer = [System.Net.CookieContainer]::new()
    foreach ($cookieInfo in @($CookieData)) {
        if ($null -eq $cookieInfo) { continue }
        $cookie = [System.Net.Cookie]::new(
            [string]$cookieInfo.Name,
            [string]$cookieInfo.Value,
            [string]$cookieInfo.Path,
            [string]$cookieInfo.Domain
        )
        $cookieContainer.Add($cookie)
    }

    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.CookieContainer = $cookieContainer
    $handler.UseCookies = $true
    $handler.AllowAutoRedirect = $false
    $handler.AutomaticDecompression = [System.Net.DecompressionMethods]::All

    $client = [System.Net.Http.HttpClient]::new($handler, $true)
    $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
    return $client
}

function Wait-XdrTimelineDelay {
    <#
    .SYNOPSIS
        Sleeps for the requested duration while honoring an optional CancellationToken.

    .DESCRIPTION
        Uses CancellationToken.WaitHandle.WaitOne when cancellation is enabled so retries abort
        immediately on timeout or authentication cancellation.

    .PARAMETER Seconds
        Duration to wait in seconds.

    .PARAMETER CancellationToken
        Optional CancellationToken that interrupts the wait immediately when signaled.

    .PARAMETER StatusMap
        Optional worker progress map used to publish and clear the scheduled wait.

    .PARAMETER ChunkIndex
        Worker index in StatusMap.

    .EXAMPLE
        Wait-XdrTimelineDelay -Seconds 2 -CancellationToken $token
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [double]$Seconds,

        [System.Collections.Concurrent.ConcurrentDictionary[int, object]]$StatusMap,

        [int]$ChunkIndex,

        [System.Threading.CancellationToken]$CancellationToken = [System.Threading.CancellationToken]::None
    )

    $previous = $null
    if ($null -ne $StatusMap) {
        [void]$StatusMap.TryGetValue($ChunkIndex, [ref]$previous)
        $now = [datetime]::UtcNow
        $StatusMap[$ChunkIndex] = [PSCustomObject]@{
            Events          = [long]$previous.Events
            UpdatedUtc      = $now
            WaitingUntilUtc = $now.AddSeconds($Seconds)
        }
    }
    try {
        if ($Seconds -le 0) {
            $CancellationToken.ThrowIfCancellationRequested()
            return
        }

        if ($CancellationToken.CanBeCanceled) {
            $signaled = $CancellationToken.WaitHandle.WaitOne([timespan]::FromSeconds($Seconds))
            if ($signaled) {
                $CancellationToken.ThrowIfCancellationRequested()
            }
            return
        }

        Start-Sleep -Milliseconds ([int][math]::Ceiling($Seconds * 1000))
    } finally {
        if ($null -ne $StatusMap) {
            $StatusMap[$ChunkIndex] = [PSCustomObject]@{
                Events     = [long]$previous.Events
                UpdatedUtc = [datetime]::UtcNow
            }
        }
    }
}

function Test-XdrTimelineRecentWorkerProgress {
    <#
    .SYNOPSIS
        Tests whether a worker recently progressed or has a scheduled retry.

    .PARAMETER Status
        Snapshots of active worker status.

    .PARAMETER UtcNow
        UTC time at which to evaluate the snapshots.

    .PARAMETER RecentProgressSeconds
        Grace period after a progress update or a scheduled retry.

    .EXAMPLE
        Test-XdrTimelineRecentWorkerProgress -Status $statusMap.Values -UtcNow ([datetime]::UtcNow) -RecentProgressSeconds 30
    #>
    [OutputType([bool])]
    [CmdletBinding()]
    param (
        [object[]]$Status,

        [datetime]$UtcNow,

        [int]$RecentProgressSeconds
    )

    foreach ($worker in $Status) {
        if ($null -ne $worker -and (
            ($UtcNow - $worker.UpdatedUtc).TotalSeconds -lt $RecentProgressSeconds -or
            ($null -ne $worker.WaitingUntilUtc -and $UtcNow -lt $worker.WaitingUntilUtc.AddSeconds($RecentProgressSeconds))
        )) {
            return $true
        }
    }
    return $false
}

function Invoke-XdrTimelineJsonPost {
    <#
    .SYNOPSIS
        Streams a JSON POST response directly into System.Text.Json.JsonDocument with retry and cancellation support.

    .DESCRIPTION
        Sends an application/json POST request using HttpCompletionOption.ResponseHeadersRead and parses
        the response stream asynchronously via JsonDocument.ParseAsync under a per-request linked
        CancellationTokenSource. Classifies Authentication (401/403), TransientHttp (408/429/5xx),
        Transport, PermanentHttp, Protocol, PartialResponse, and Cancelled failures deterministically.

    .PARAMETER Uri
        Target endpoint URI.

    .PARAMETER HttpClient
        Shared HttpClient instance.

    .PARAMETER Headers
        Additional HTTP request headers.

    .PARAMETER RequestBodyJson
        Serialized UTF-8 JSON request body.

    .PARAMETER ChunkIndex
        Chunk index included in structured error messages.

    .PARAMETER TimelineName
        Human-readable timeline name included in error messages.

    .PARAMETER MaxRetries
        Maximum number of attempts for transient transport and HTTP errors.

    .PARAMETER RetryDelaySeconds
        Base delay in seconds for exponential backoff.

    .PARAMETER MaxBackoffSeconds
        Upper bound in seconds for exponential backoff (before Retry-After clamping).

    .PARAMETER RequestTimeoutSeconds
        Per-request timeout in seconds covering both headers and response body parsing.

    .PARAMETER MaxRetryAfterSeconds
        Maximum Retry-After delay in seconds.

    .PARAMETER MaxJsonDepth
        Maximum JSON nesting depth enforced during parsing.

    .PARAMETER StatusMap
        Optional worker progress map used to publish scheduled backoff.

    .PARAMETER CancellationToken
        Optional outer cancellation token (for overall operation timeout or auth abort).

    .PARAMETER SuppressResponseDetails
        Keeps response parser and transport details out of diagnostics.

    .EXAMPLE
        $page = Invoke-XdrTimelineJsonPost -Uri $uri -HttpClient $client -Headers $headers -RequestBodyJson $body -ChunkIndex 0
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$Uri,

        [Parameter(Mandatory)]
        [System.Net.Http.HttpClient]$HttpClient,

        [Parameter(Mandatory)]
        [hashtable]$Headers,

        [Parameter(Mandatory)]
        [string]$RequestBodyJson,

        [Parameter(Mandatory)]
        [int]$ChunkIndex,

        [string]$TimelineName = 'timeline',

        [int]$MaxRetries = 5,

        [double]$RetryDelaySeconds = 1.0,

        [double]$MaxBackoffSeconds = 30.0,

        [int]$RequestTimeoutSeconds = 120,

        [int]$MaxRetryAfterSeconds = 300,

        [int]$MaxJsonDepth = 100,

        [System.Collections.Concurrent.ConcurrentDictionary[int, object]]$StatusMap,

        [System.Threading.CancellationToken]$CancellationToken = [System.Threading.CancellationToken]::None,

        [switch]$SuppressResponseDetails
    )

    $retryCount = 0
    $jsonOptions = [System.Text.Json.JsonDocumentOptions]::new()
    $jsonOptions.MaxDepth = $MaxJsonDepth
    $jsonOptions.AllowTrailingCommas = $false
    $jsonOptions.CommentHandling = [System.Text.Json.JsonCommentHandling]::Disallow

    for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
        if ($CancellationToken.IsCancellationRequested) {
            throw [System.InvalidOperationException]::new("Cancelled|$retryCount|Chunk $ChunkIndex $TimelineName request cancelled.")
        }

        $jsonDoc = $null
        $httpRequest = $null
        $httpResponse = $null
        $responseStream = $null
        $linkedCts = $null
        try {
            $httpRequest = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, $Uri)
            $httpRequest.Content = [System.Net.Http.StringContent]::new(
                $RequestBodyJson,
                [System.Text.UTF8Encoding]::new($false),
                'application/json'
            )
            $null = $httpRequest.Headers.TryAddWithoutValidation('Accept', 'application/json')
            foreach ($kv in $Headers.GetEnumerator()) {
                $key = [string]$kv.Key
                if ([string]::IsNullOrWhiteSpace($key) -or $key.Equals('Content-Type', [System.StringComparison]::OrdinalIgnoreCase)) {
                    continue
                }
                $null = $httpRequest.Headers.TryAddWithoutValidation($key, [string]$kv.Value)
            }

            $linkedCts = [System.Threading.CancellationTokenSource]::CreateLinkedTokenSource($CancellationToken)
            $linkedCts.CancelAfter([timespan]::FromSeconds($RequestTimeoutSeconds))

            $httpResponse = $HttpClient.SendAsync(
                $httpRequest,
                [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead,
                $linkedCts.Token
            ).GetAwaiter().GetResult()

            $statusCode = [int]$httpResponse.StatusCode
            if ($statusCode -ne 200) {
                if ($statusCode -in @(401, 403)) {
                    throw [System.InvalidOperationException]::new("Authentication|$retryCount|Chunk $ChunkIndex $TimelineName authentication failed (HTTP $statusCode).")
                }

                $isTransientHttp = ($statusCode -in @(408, 429)) -or ($statusCode -ge 500 -and $statusCode -le 599)
                if ($isTransientHttp) {
                    if ($attempt -eq $MaxRetries) {
                        throw [System.InvalidOperationException]::new("TransientHttp|$retryCount|Chunk $ChunkIndex $TimelineName request failed after $attempt attempt(s) (HTTP $statusCode).")
                    }
                    $retryCount++
                    $delaySeconds = $null
                    if ($statusCode -eq 429 -and $httpResponse.Headers -and $httpResponse.Headers.RetryAfter) {
                        $retryAfter = $httpResponse.Headers.RetryAfter
                        if ($null -ne $retryAfter.Delta) {
                            $delaySeconds = [math]::Ceiling($retryAfter.Delta.TotalSeconds)
                        } elseif ($null -ne $retryAfter.Date) {
                            $delaySeconds = [math]::Ceiling(($retryAfter.Date.UtcDateTime - [datetime]::UtcNow).TotalSeconds)
                        }
                        if ($null -ne $delaySeconds) {
                            $delaySeconds = [math]::Max(0, [math]::Min($MaxRetryAfterSeconds, $delaySeconds))
                        }
                    }
                    if ($null -eq $delaySeconds) {
                        $delaySeconds = [math]::Max(
                            0,
                            [math]::Min($MaxBackoffSeconds, $RetryDelaySeconds * [math]::Pow(2, $attempt - 1) + (Get-Random -Minimum 0 -Maximum 3))
                        )
                    }
                    Wait-XdrTimelineDelay -Seconds $delaySeconds -CancellationToken $CancellationToken -StatusMap $StatusMap -ChunkIndex $ChunkIndex
                    continue
                }

                if ($statusCode -ge 200 -and $statusCode -le 299) {
                    throw [System.InvalidOperationException]::new("Protocol|$retryCount|Chunk $ChunkIndex received unexpected HTTP status $statusCode from the $TimelineName API.")
                }
                throw [System.InvalidOperationException]::new("PermanentHttp|$retryCount|Chunk $ChunkIndex $TimelineName request failed permanently (HTTP $statusCode).")
            }

            if ($SuppressResponseDetails -and $httpResponse.Content.Headers.ContentType.MediaType -eq 'text/html') {
                throw [System.InvalidOperationException]::new("PartialResponse|$retryCount|Chunk $ChunkIndex received an HTML portal error page.")
            }
            $responseStream = $httpResponse.Content.ReadAsStreamAsync($linkedCts.Token).GetAwaiter().GetResult()
            $jsonDoc = [System.Text.Json.JsonDocument]::ParseAsync(
                $responseStream,
                $jsonOptions,
                $linkedCts.Token
            ).GetAwaiter().GetResult()

            return [PSCustomObject]@{
                Document   = $jsonDoc
                RetryCount = $retryCount
            }
        } catch {
            if ($null -ne $jsonDoc) {
                $jsonDoc.Dispose()
                $jsonDoc = $null
            }
            $ex = $_.Exception
            if ($ex -is [System.InvalidOperationException] -and $ex.Message -match '^(Authentication|TransientHttp|PermanentHttp|Protocol|PartialResponse|Transport|Cancelled)\|') {
                throw
            }
            if ($CancellationToken.IsCancellationRequested) {
                throw [System.InvalidOperationException]::new("Cancelled|$retryCount|Chunk $ChunkIndex $TimelineName request cancelled.")
            }

            $jsonEx = $null
            $cursor = $ex
            while ($null -ne $cursor) {
                if ($cursor -is [System.Text.Json.JsonException]) {
                    $jsonEx = $cursor
                    break
                }
                $cursor = $cursor.InnerException
            }
            if ($null -ne $jsonEx) {
                if ($SuppressResponseDetails) {
                    if ($jsonEx.Message -like '*depth*') {
                        throw [System.InvalidOperationException]::new("Protocol|$retryCount|Chunk $ChunkIndex $TimelineName response exceeded maximum JSON depth ($MaxJsonDepth).")
                    }
                    if ($jsonEx.Message -match "^'[<v]' is an invalid start") {
                        throw [System.InvalidOperationException]::new("PartialResponse|$retryCount|Chunk $ChunkIndex received an HTML portal error page.")
                    }
                    throw [System.InvalidOperationException]::new("PartialResponse|$retryCount|Chunk $ChunkIndex $TimelineName response contained invalid JSON.")
                }
                if ($jsonEx.Message -like '*depth*') {
                    throw [System.InvalidOperationException]::new("Protocol|$retryCount|Chunk $ChunkIndex $TimelineName response exceeded maximum JSON depth ($MaxJsonDepth): $($jsonEx.Message)")
                }
                throw [System.InvalidOperationException]::new("PartialResponse|$retryCount|Chunk $ChunkIndex $TimelineName response contained invalid JSON: $($jsonEx.Message)")
            }

            if ($attempt -eq $MaxRetries) {
                $details = if ($SuppressResponseDetails) { '.' } else { ": $($ex.Message)" }
                throw [System.InvalidOperationException]::new("Transport|$retryCount|Chunk $ChunkIndex $TimelineName transport failed after $attempt attempt(s)$details")
            }
            $retryCount++
            $delaySeconds = [math]::Max(
                0,
                [math]::Min($MaxBackoffSeconds, $RetryDelaySeconds * [math]::Pow(2, $attempt - 1) + (Get-Random -Minimum 0 -Maximum 3))
            )
            try {
                Wait-XdrTimelineDelay -Seconds $delaySeconds -CancellationToken $CancellationToken -StatusMap $StatusMap -ChunkIndex $ChunkIndex
            } catch {
                if ($CancellationToken.IsCancellationRequested) {
                    throw [System.InvalidOperationException]::new("Cancelled|$retryCount|Chunk $ChunkIndex $TimelineName request cancelled.")
                }
                throw
            }
        } finally {
            if ($null -ne $responseStream) { $responseStream.Dispose() }
            if ($null -ne $httpResponse) { $httpResponse.Dispose() }
            if ($null -ne $httpRequest) { $httpRequest.Dispose() }
            if ($null -ne $linkedCts) { $linkedCts.Dispose() }
        }
    }
}

function Write-XdrTimelineCanonicalJsonElement {
    <#
    .SYNOPSIS
        Writes a JsonElement with ordinally sorted object keys to a Utf8JsonWriter.

    .DESCRIPTION
        Deterministically serializes nested JSON objects and arrays so equivalent JSON payloads
        with different property orders produce identical UTF-8 byte sequences. Supports excluding
        or overriding root-level properties for stable deduplication keys.

    .PARAMETER Element
        The JsonElement to serialize.

    .PARAMETER Writer
        The target Utf8JsonWriter.

    .PARAMETER ExcludeRootProperties
        Optional set of root property names (case-sensitive ordinal) to omit.

    .PARAMETER OverrideRootStringProperties
        Optional hashtable of root property names to normalized string values.

    .EXAMPLE
        Write-XdrTimelineCanonicalJsonElement -Element $element -Writer $writer
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement]$Element,

        [Parameter(Mandatory)]
        [System.Text.Json.Utf8JsonWriter]$Writer,

        [Parameter()]
        [System.Collections.Generic.HashSet[string]]$ExcludeRootProperties,

        [Parameter()]
        [System.Collections.Generic.Dictionary[string, string]]$OverrideRootStringProperties
    )

    switch ($Element.ValueKind) {
        ([System.Text.Json.JsonValueKind]::Object) {
            $Writer.WriteStartObject()
            $propList = [System.Collections.Generic.List[System.Text.Json.JsonProperty]]::new()
            foreach ($p in $Element.EnumerateObject()) {
                if ($null -ne $ExcludeRootProperties -and $ExcludeRootProperties.Contains($p.Name)) {
                    continue
                }
                $propList.Add($p)
            }
            $count = $propList.Count
            if ($count -gt 1) {
                $names = [string[]]::new($count)
                $props = $propList.ToArray()
                for ($i = 0; $i -lt $count; $i++) {
                    $names[$i] = $props[$i].Name
                }
                [System.Array]::Sort($names, $props, [System.StringComparer]::Ordinal)
                foreach ($p in $props) {
                    $Writer.WritePropertyName($p.Name)
                    if ($null -ne $OverrideRootStringProperties -and $OverrideRootStringProperties.ContainsKey($p.Name)) {
                        $Writer.WriteStringValue([string]$OverrideRootStringProperties[$p.Name])
                    } else {
                        Write-XdrTimelineCanonicalJsonElement -Element $p.Value -Writer $Writer
                    }
                }
            } elseif ($count -eq 1) {
                $p = $propList[0]
                $Writer.WritePropertyName($p.Name)
                if ($null -ne $OverrideRootStringProperties -and $OverrideRootStringProperties.ContainsKey($p.Name)) {
                    $Writer.WriteStringValue([string]$OverrideRootStringProperties[$p.Name])
                } else {
                    Write-XdrTimelineCanonicalJsonElement -Element $p.Value -Writer $Writer
                }
            }
            $Writer.WriteEndObject()
        }
        ([System.Text.Json.JsonValueKind]::Array) {
            $Writer.WriteStartArray()
            foreach ($item in $Element.EnumerateArray()) {
                Write-XdrTimelineCanonicalJsonElement -Element $item -Writer $Writer
            }
            $Writer.WriteEndArray()
        }
        default {
            $Element.WriteTo($Writer)
        }
    }
}

function Get-XdrTimelineCanonicalJsonHash {
    <#
    .SYNOPSIS
        Computes an uppercase hexadecimal SHA-256 digest of a canonicalized JsonElement.

    .DESCRIPTION
        Serializes the JsonElement with ordinally sorted keys into a reusable MemoryStream and
        hashes the exact UTF-8 byte span without allocating UTF-16 strings or PowerShell objects.

    .PARAMETER Element
        The JsonElement to hash.

    .PARAMETER ExcludeRootProperties
        Optional set of root property names to omit from the canonical representation.

    .PARAMETER OverrideRootStringProperties
        Optional hashtable of root property names to normalized string values.

    .PARAMETER BufferStream
        Optional reusable MemoryStream to avoid per-event buffer allocations.

    .EXAMPLE
        $hash = Get-XdrTimelineCanonicalJsonHash -Element $eventElement -BufferStream $ms
    #>
    [OutputType([string])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement]$Element,

        [Parameter()]
        [System.Collections.Generic.HashSet[string]]$ExcludeRootProperties,

        [Parameter()]
        [System.Collections.Generic.Dictionary[string, string]]$OverrideRootStringProperties,

        [Parameter()]
        [System.IO.MemoryStream]$BufferStream
    )

    $ownsStream = $null -eq $BufferStream
    $ms = if ($ownsStream) { [System.IO.MemoryStream]::new() } else { $BufferStream }
    try {
        $ms.SetLength(0)
        $opts = [System.Text.Json.JsonWriterOptions]::new()
        $opts.Indented = $false
        $opts.Encoder = [System.Text.Encodings.Web.JavaScriptEncoder]::UnsafeRelaxedJsonEscaping
        $writer = [System.Text.Json.Utf8JsonWriter]::new($ms, $opts)
        try {
            Write-XdrTimelineCanonicalJsonElement `
                -Element $Element `
                -Writer $writer `
                -ExcludeRootProperties $ExcludeRootProperties `
                -OverrideRootStringProperties $OverrideRootStringProperties
            $writer.Flush()
        } finally {
            $writer.Dispose()
        }

        $hasHashDataStream = $ExecutionContext.SessionState.PSVariable.GetValue('script:XdrTimelineHasSha256HashDataStream')
        if ($null -eq $hasHashDataStream) {
            $hasHashDataStream = $null -ne [System.Security.Cryptography.SHA256].GetMethod('HashData', [type[]]@([System.IO.Stream]))
            $script:XdrTimelineHasSha256HashDataStream = $hasHashDataStream
        }
        $hasToHexString = $ExecutionContext.SessionState.PSVariable.GetValue('script:XdrTimelineHasConvertToHexString')
        if ($null -eq $hasToHexString) {
            $hasToHexString = $null -ne [Convert].GetMethod('ToHexString', [type[]]@([byte[]]))
            $script:XdrTimelineHasConvertToHexString = $hasToHexString
        }

        $ms.Position = 0
        $hashBytes = if ($hasHashDataStream) {
            [System.Security.Cryptography.SHA256]::HashData($ms)
        } else {
            $hasher = [System.Security.Cryptography.SHA256]::Create()
            try {
                $hasher.ComputeHash($ms)
            } finally {
                $hasher.Dispose()
            }
        }
        if ($hasToHexString) {
            return [Convert]::ToHexString($hashBytes)
        }
        return [BitConverter]::ToString($hashBytes).Replace('-', '')
    } finally {
        if ($ownsStream) {
            $ms.Dispose()
        }
    }
}

function Write-XdrTimelineJsonElementLine {
    <#
    .SYNOPSIS
        Serializes a JsonElement as one compact UTF-8 NDJSON line into a byte buffer or target stream.

    .DESCRIPTION
        Writes compact UTF-8 JSON (preserving original property order, optionally overriding a single
        root string property such as normalizing an offsetless UTC Timestamp) followed by a newline
        byte (0x0A).

    .PARAMETER Element
        The JsonElement to serialize.

    .PARAMETER DestinationStream
        Target stream (for example an in-flight SHA-256 CryptoStream) receiving the UTF-8 line bytes.

    .PARAMETER OverrideRootPropertyName
        Optional root property name to replace with OverrideRootPropertyValue.

    .PARAMETER OverrideRootPropertyValue
        Replacement string value for OverrideRootPropertyName.

    .PARAMETER BufferStream
        Optional reusable MemoryStream used as the staging buffer.

    .EXAMPLE
        $bytes = Write-XdrTimelineJsonElementLine -Element $el -DestinationStream $cryptoStream
    #>
    [OutputType([int])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement]$Element,

        [Parameter(Mandatory)]
        [System.IO.Stream]$DestinationStream,

        [Parameter()]
        [string]$OverrideRootPropertyName,

        [Parameter()]
        [string]$OverrideRootPropertyValue,

        [Parameter()]
        [System.IO.MemoryStream]$BufferStream
    )

    $ownsStream = $null -eq $BufferStream
    $ms = if ($ownsStream) { [System.IO.MemoryStream]::new() } else { $BufferStream }
    try {
        $ms.SetLength(0)
        $opts = [System.Text.Json.JsonWriterOptions]::new()
        $opts.Indented = $false
        $opts.Encoder = [System.Text.Encodings.Web.JavaScriptEncoder]::UnsafeRelaxedJsonEscaping
        $writer = [System.Text.Json.Utf8JsonWriter]::new($ms, $opts)
        try {
            if (-not [string]::IsNullOrEmpty($OverrideRootPropertyName) -and
                $Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) {
                $writer.WriteStartObject()
                foreach ($p in $Element.EnumerateObject()) {
                    $writer.WritePropertyName($p.Name)
                    if ($p.Name -ceq $OverrideRootPropertyName) {
                        $writer.WriteStringValue($OverrideRootPropertyValue)
                    } else {
                        $p.Value.WriteTo($writer)
                    }
                }
                $writer.WriteEndObject()
            } else {
                $Element.WriteTo($writer)
            }
            $writer.Flush()
        } finally {
            $writer.Dispose()
        }

        $ms.WriteByte([byte]10)
        $length = [int]$ms.Length
        $DestinationStream.Write($ms.GetBuffer(), 0, $length)
        return $length
    } finally {
        if ($ownsStream) {
            $ms.Dispose()
        }
    }
}

function Open-XdrTimelinePrivatePartialFile {
    <#
    .SYNOPSIS
        Creates an exclusive private partial chunk file wrapped in an in-flight SHA-256 CryptoStream.

    .DESCRIPTION
        Removes any pre-existing partial file at PartialPath, creates a fresh FileStream with
        owner-only 0600 permissions on Unix, and wraps it with a SHA-256 CryptoStream so chunk
        bytes are hashed in a single write pass.

    .PARAMETER PartialPath
        Full filesystem path of the temporary partial file.

    .PARAMETER RequireExclusive
        Creates the file only if absent and preserves any existing entry.

    .EXAMPLE
        $writerContext = Open-XdrTimelinePrivatePartialFile -PartialPath $partialPath
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$PartialPath,

        [Alias('Exclusive')]
        [switch]$RequireExclusive
    )

    if (-not $RequireExclusive -and (Test-Path -LiteralPath $PartialPath)) {
        [System.IO.File]::Delete($PartialPath)
    }

    $fileStream = $null
    $hasher = $null
    $cryptoStream = $null
    $stagingPath = $null
    try {
        $hasUnixCreateMode = $ExecutionContext.SessionState.PSVariable.GetValue('script:XdrTimelineHasUnixCreateMode')
        if ($null -eq $hasUnixCreateMode) {
            $hasUnixCreateMode = $null -ne ('System.IO.UnixFileMode' -as [type]) -and
                $null -ne ('System.IO.FileStreamOptions' -as [type]) -and
                $null -ne ([System.IO.FileStreamOptions].GetProperty('UnixCreateMode'))
            $script:XdrTimelineHasUnixCreateMode = $hasUnixCreateMode
        }
        if (-not $IsWindows -and $hasUnixCreateMode) {
            $options = [System.IO.FileStreamOptions]::new()
            $options.Mode = [System.IO.FileMode]::CreateNew
            $options.Access = [System.IO.FileAccess]::Write
            $options.Share = [System.IO.FileShare]::None
            $options.BufferSize = 1MB
            $options.Options = [System.IO.FileOptions]::SequentialScan
            $options.UnixCreateMode = [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite
            $fileStream = [System.IO.FileStream]::new($PartialPath, $options)
        } else {
            $filePath = $PartialPath
            $fileMode = [System.IO.FileMode]::CreateNew
            if (-not $IsWindows) {
                # Older .NET runtimes cannot request Unix permissions during file creation.
                $template = Join-Path ([System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($PartialPath))) '.xdr-private-XXXXXXXXXX'
                $mktemp = $ExecutionContext.SessionState.PSVariable.GetValue('script:XdrTimelineMktempCommand')
                if ($null -eq $mktemp) {
                    $mktemp = Get-Command mktemp -CommandType Application -TotalCount 1 -ErrorAction Stop
                    $script:XdrTimelineMktempCommand = $mktemp
                }
                $stagingPath = & $mktemp $template 2>$null
                if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrEmpty($stagingPath)) {
                    throw 'Could not create a private timeline partial file.'
                }
                $filePath = $stagingPath
                $fileMode = [System.IO.FileMode]::Open
            }
            $fileStream = [System.IO.FileStream]::new(
                $filePath,
                $fileMode,
                [System.IO.FileAccess]::Write,
                [System.IO.FileShare]::None,
                1MB,
                [System.IO.FileOptions]::SequentialScan
            )
            if ($null -ne $stagingPath) {
                [System.IO.File]::Move($stagingPath, $PartialPath)
                $stagingPath = $null
            }
        }

        $hasher = [System.Security.Cryptography.SHA256]::Create()
        $cryptoStream = [System.Security.Cryptography.CryptoStream]::new(
            $fileStream,
            $hasher,
            [System.Security.Cryptography.CryptoStreamMode]::Write,
            $true
        )

        return [PSCustomObject]@{
            FileStream   = $fileStream
            Hasher       = $hasher
            CryptoStream = $cryptoStream
            BytesWritten = 0L
        }
    } catch {
        if ($null -ne $cryptoStream) { $cryptoStream.Dispose() }
        if ($null -ne $hasher) { $hasher.Dispose() }
        if ($null -ne $fileStream) { $fileStream.Dispose() }
        throw
    } finally {
        if (-not [string]::IsNullOrEmpty($stagingPath)) {
            [System.IO.File]::Delete($stagingPath)
        }
    }
}

function Close-XdrTimelinePrivatePartialFile {
    <#
    .SYNOPSIS
        Finalizes an in-flight SHA-256 partial file writer and returns its byte length and digest.

    .DESCRIPTION
        Flushes the final SHA-256 block, disposes all streams safely, and returns the exact
        FileBytes and lowercase hexadecimal FileSha256 when Finalize is specified.

    .PARAMETER WriterContext
        The context returned by Open-XdrTimelinePrivatePartialFile.

    .PARAMETER Finalize
        When specified, flushes the final hash block and returns the finalized FileBytes and FileSha256.

    .PARAMETER FlushToDisk
        Flushes finalized bytes through to the filesystem before closing the file.

    .EXAMPLE
        $fileInfo = Close-XdrTimelinePrivatePartialFile -WriterContext $ctx -Finalize
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [PSCustomObject]$WriterContext,

        [Parameter()]
        [switch]$Finalize,

        [switch]$FlushToDisk
    )

    $fileBytes = 0L
    $fileSha256 = $null
    try {
        if ($Finalize) {
            if ($null -ne $WriterContext.CryptoStream) {
                $WriterContext.CryptoStream.FlushFinalBlock()
            }
            if ($null -ne $WriterContext.FileStream) {
                $WriterContext.FileStream.Flush([bool]$FlushToDisk)
                $fileBytes = [long]$WriterContext.FileStream.Length
            }
            if ($null -ne $WriterContext.Hasher) {
                $hasToHexString = $ExecutionContext.SessionState.PSVariable.GetValue('script:XdrTimelineHasConvertToHexString')
                if ($null -eq $hasToHexString) {
                    $hasToHexString = $null -ne [Convert].GetMethod('ToHexString', [type[]]@([byte[]]))
                    $script:XdrTimelineHasConvertToHexString = $hasToHexString
                }
                $fileSha256 = if ($hasToHexString) {
                    [Convert]::ToHexString($WriterContext.Hasher.Hash).ToLowerInvariant()
                } else {
                    [BitConverter]::ToString($WriterContext.Hasher.Hash).Replace('-', '').ToLowerInvariant()
                }
            }
        }
    } finally {
        if ($null -ne $WriterContext.CryptoStream) {
            $WriterContext.CryptoStream.Dispose()
            $WriterContext.CryptoStream = $null
        }
        if ($null -ne $WriterContext.FileStream) {
            $WriterContext.FileStream.Dispose()
            $WriterContext.FileStream = $null
        }
        if ($null -ne $WriterContext.Hasher) {
            $WriterContext.Hasher.Dispose()
            $WriterContext.Hasher = $null
        }
    }

    if ($Finalize) {
        return [PSCustomObject]@{
            FileBytes  = $fileBytes
            FileSha256 = $fileSha256
        }
    }
}

function New-XdrTimelineRunspacePool {
    <#
    .SYNOPSIS
        Creates a RunspacePool preloaded with the specified internal helper functions.

    .DESCRIPTION
        Constructs an InitialSessionState seeded with SessionStateFunctionEntry definitions so
        parallel timeline workers can invoke modular helper functions directly without serializing
        function bodies through the Function drive.

    .PARAMETER ThrottleLimit
        Maximum concurrent runspaces in the pool.

    .PARAMETER FunctionNames
        Names of loaded module functions to inject into each runspace.

    .EXAMPLE
        $pool = New-XdrTimelineRunspacePool -ThrottleLimit 8 -FunctionNames @('Invoke-XdrTimelineJsonPost')
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory RunspacePool instance.')]
    [OutputType([System.Management.Automation.Runspaces.RunspacePool])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [ValidateRange(1, 64)]
        [int]$ThrottleLimit,

        [Parameter(Mandatory)]
        [string[]]$FunctionNames
    )

    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    foreach ($fnName in $FunctionNames) {
        $cmd = Get-Command -Name $fnName -CommandType Function -ErrorAction Stop
        $entry = [System.Management.Automation.Runspaces.SessionStateFunctionEntry]::new($cmd.Name, $cmd.Definition)
        $iss.Commands.Add($entry)
    }

    return [runspacefactory]::CreateRunspacePool(1, $ThrottleLimit, $iss, $Host)
}

function Test-XdrTimelineRegularSidecar {
    <#
    .SYNOPSIS
        Tests whether a timeline sidecar path exists as a regular non-linked file.

    .DESCRIPTION
        Inspects the directory entry itself (including dangling symlinks) via File.GetAttributes.
        Returns $false when absent, $true when a regular file exists, and throws if the path is
        a directory, reparse point, or Unix special file.

    .PARAMETER FilePath
        Filesystem path to inspect.

    .EXAMPLE
        $exists = Test-XdrTimelineRegularSidecar -FilePath $manifestPath
    #>
    [OutputType([bool])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    try {
        $attributes = [System.IO.File]::GetAttributes($FilePath)
    } catch [System.IO.FileNotFoundException] {
        return $false
    } catch [System.IO.DirectoryNotFoundException] {
        return $false
    }

    if ($attributes -band ([System.IO.FileAttributes]::Directory -bor [System.IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing linked or non-file sidecar '$FilePath'. Choose another Path."
    }

    if (-not $IsWindows) {
        # File.GetAttributes reports Unix FIFOs and sockets as Normal. POSIX test -f
        # checks the mode of the directory entry without opening the file.
        $testFileType = $ExecutionContext.SessionState.PSVariable.GetValue('script:XdrTimelineTestCommand')
        if ($null -eq $testFileType) {
            $testFileType = Get-Command test -CommandType Application -TotalCount 1 -ErrorAction Stop
            $script:XdrTimelineTestCommand = $testFileType
        }
        $PSNativeCommandUseErrorActionPreference = $false
        & $testFileType -f $FilePath
        if ($LASTEXITCODE -ne 0) {
            throw "Refusing linked or non-file sidecar '$FilePath'. Choose another Path."
        }
    }

    return $true
}

function Write-XdrTimelineManifestAtomic {
    <#
    .SYNOPSIS
        Atomically writes an export manifest JSON file into the destination directory.

    .DESCRIPTION
        Updates Manifest.UpdatedUtc, serializes the manifest, writes it exclusively to a random
        temporary file in the target directory, and commits it by atomic rename.

    .PARAMETER Manifest
        Ordered dictionary or hashtable representing the manifest.

    .PARAMETER ManifestPath
        Final path of the manifest JSON file.

    .EXAMPLE
        Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Manifest,

        [Parameter(Mandatory)]
        [string]$ManifestPath
    )

    $Manifest.UpdatedUtc = [datetime]::UtcNow.ToString('o')
    $bytes = [System.Text.Encoding]::UTF8.GetBytes(($Manifest | ConvertTo-Json -Depth 20 -ErrorAction Stop))
    $directory = Split-Path -Parent $ManifestPath
    $temporary = Join-Path $directory ([System.IO.Path]::GetRandomFileName())
    $stream = [System.IO.File]::Open($temporary, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush()
        } finally {
            $stream.Dispose()
        }
        [System.IO.File]::Move($temporary, $ManifestPath, $true)
    } catch {
        try { [System.IO.File]::Delete($temporary) } catch { Write-Verbose "Could not clean up temporary manifest '$temporary': $_" }
        throw
    }
}

function Test-XdrTimelineMergedNdjsonFile {
    <#
    .SYNOPSIS
        Verifies a merged or single-part NDJSON file against exact per-part byte, line, and SHA-256 metadata.

    .DESCRIPTION
        Performs one bounded sequential read over FilePath to verify total byte length, trailing
        newline termination per part, exact event line counts, per-part SHA-256 digests, and the
        whole-file SHA-256 digest.

    .PARAMETER FilePath
        Path to the NDJSON file to verify.

    .PARAMETER Plan
        Ordered list of chunk metadata objects containing FileBytes, EventCount, and FileSha256.

    .PARAMETER Summary
        Summary object containing whole-file FileBytes, EventCount, and FileSha256.

    .EXAMPLE
        $ok = Test-XdrTimelineMergedNdjsonFile -FilePath $outputPath -Plan $manifest.Chunks -Summary $manifest.Summary
    #>
    [OutputType([bool])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$FilePath,

        [Parameter(Mandatory)]
        [object[]]$Plan,

        [Parameter(Mandatory)]
        $Summary
    )

    $stream = [System.IO.File]::OpenRead($FilePath)
    $whole = $null
    $segment = $null
    try {
        if ($stream.Length -ne [long]$Summary.FileBytes) {
            return $false
        }
        $hasToHexString = $ExecutionContext.SessionState.PSVariable.GetValue('script:XdrTimelineHasConvertToHexString')
        if ($null -eq $hasToHexString) {
            $hasToHexString = $null -ne [Convert].GetMethod('ToHexString', [type[]]@([byte[]]))
            $script:XdrTimelineHasConvertToHexString = $hasToHexString
        }
        # A single segment covers the whole stream once the byte checks pass.
        if ($Plan.Count -gt 1) {
            $whole = [System.Security.Cryptography.IncrementalHash]::CreateHash([System.Security.Cryptography.HashAlgorithmName]::SHA256)
        }
        $segment = [System.Security.Cryptography.IncrementalHash]::CreateHash([System.Security.Cryptography.HashAlgorithmName]::SHA256)
        $buffer = [byte[]]::new(1MB)
        $events = 0L
        foreach ($part in $Plan) {
            $lines = 0L
            $remaining = [long]$part.FileBytes
            while ($remaining -gt 0) {
                $read = $stream.Read($buffer, 0, [int][math]::Min($remaining, [long]$buffer.Length))
                if ($read -eq 0) { return $false }
                if ($null -ne $whole) { $whole.AppendData($buffer, 0, $read) }
                $segment.AppendData($buffer, 0, $read)
                $offset = 0
                while ($offset -lt $read) {
                    $lf = [Array]::IndexOf($buffer, [byte]10, $offset, ($read - $offset))
                    if ($lf -lt 0) { break }
                    $lines++
                    $offset = $lf + 1
                }
                $remaining -= $read
                if ($remaining -eq 0 -and $buffer[$read - 1] -ne 10) { return $false }
            }
            $events += $lines
            $segmentBytes = $segment.GetHashAndReset()
            $segmentHex = if ($hasToHexString) {
                [Convert]::ToHexString($segmentBytes).ToLowerInvariant()
            } else {
                [BitConverter]::ToString($segmentBytes).Replace('-', '').ToLowerInvariant()
            }
            if ($lines -ne [long]$part.EventCount -or $segmentHex -ne ([string]$part.FileSha256).ToLowerInvariant()) {
                return $false
            }
        }

        $wholeHex = $segmentHex
        if ($null -ne $whole) {
            $wholeBytes = $whole.GetHashAndReset()
            $wholeHex = if ($hasToHexString) {
                [Convert]::ToHexString($wholeBytes).ToLowerInvariant()
            } else {
                [BitConverter]::ToString($wholeBytes).Replace('-', '').ToLowerInvariant()
            }
        }
        return $stream.Position -eq $stream.Length -and
            $events -eq [long]$Summary.EventCount -and
            $wholeHex -eq ([string]$Summary.FileSha256).ToLowerInvariant()
    } finally {
        if ($null -ne $segment) { $segment.Dispose() }
        if ($null -ne $whole) { $whole.Dispose() }
        $stream.Dispose()
    }
}

function Assert-XdrTimelinePublicationDestination {
    <#
    .SYNOPSIS
        Verifies whether an existing destination file matches an authorized replacement fingerprint.

    .DESCRIPTION
        Returns $false when OutputPath does not exist. When OutputPath exists as a regular file,
        verifies that Manifest.ReplaceExisting is true and that OutputPath's current byte length
        and SHA-256 digest match Manifest.Replacement; otherwise throws without modifying anything.

    .PARAMETER OutputPath
        Final destination file path.

    .PARAMETER Manifest
        Current export manifest dictionary.

    .EXAMPLE
        $replaceDestination = Assert-XdrTimelinePublicationDestination -OutputPath $outputPath -Manifest $manifest
    #>
    [OutputType([bool])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$OutputPath,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Manifest
    )

    if (-not (Test-XdrTimelineRegularSidecar -FilePath $OutputPath)) {
        return $false
    }

    $replacement = $Manifest.Replacement
    $authorized = $Manifest.ReplaceExisting -is [bool] -and $Manifest.ReplaceExisting -and $null -ne $replacement -and
        $null -ne $replacement.FileBytes -and
        -not [string]::IsNullOrWhiteSpace([string]$replacement.FileSha256)
    if ($authorized) {
        $authorized = (Get-Item -LiteralPath $OutputPath -ErrorAction Stop).Length -eq [long]$replacement.FileBytes -and
            (Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -eq ([string]$replacement.FileSha256).ToLowerInvariant()
    }
    if (-not $authorized) {
        throw 'The destination does not match an authorized replacement. It was not overwritten. Use -Force to start a new replacement or choose another Path.'
    }

    return $true
}

function Test-XdrTimelinePartsDirectory {
    <#
    .SYNOPSIS
        Validates that a parts directory is a real directory containing only regular files from the validated plan.

    .DESCRIPTION
        Refuses reparse points, subdirectories, or unrecognized entries inside PartsPath. Optionally
        verifies the content of completed parts before authorizing deletion. Returns the full paths
        of validated entries.

    .PARAMETER PartsPath
        Path to the parts directory.

    .PARAMETER Plan
        Validated chunk plan entries containing FileName (and optional Status/FileBytes/FileSha256/EventCount).

    .PARAMETER VerifyCompletedParts
        When specified, verifies completed part files against their recorded byte length, line count,
        and SHA-256 digest and rejects .partial files for completed chunks.

    .EXAMPLE
        $files = @(Test-XdrTimelinePartsDirectory -PartsPath $partsPath -Plan $plan)
    #>
    [OutputType([string])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$PartsPath,

        [Parameter(Mandatory)]
        [object[]]$Plan,

        [Parameter()]
        [switch]$VerifyCompletedParts
    )

    $unsafeMessage = "Cannot verify ownership of parts directory '$PartsPath'. Preserve it and choose another Path."
    $directory = Get-Item -LiteralPath $PartsPath -Force -ErrorAction Stop
    if (-not $directory.PSIsContainer -or ($directory.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw $unsafeMessage
    }

    $allowed = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    foreach ($chunk in $Plan) {
        $allowed.Add([string]$chunk.FileName, $chunk)
        $isCompleted = $VerifyCompletedParts -and $chunk.Status -eq 'Completed'
        if (-not $isCompleted) {
            $allowed.Add("$($chunk.FileName).partial", $chunk)
        }
    }

    foreach ($entry in $directory.GetFileSystemInfos()) {
        try {
            $regular = Test-XdrTimelineRegularSidecar -FilePath $entry.FullName
        } catch {
            throw $unsafeMessage
        }
        if (-not $allowed.ContainsKey($entry.Name) -or -not $regular) {
            throw $unsafeMessage
        }
        if ($VerifyCompletedParts) {
            $chunk = $allowed[$entry.Name]
            if ($chunk.Status -eq 'Completed' -and
                -not (Test-XdrTimelineMergedNdjsonFile -FilePath $entry.FullName -Plan @($chunk) -Summary $chunk)) {
                throw $unsafeMessage
            }
        }
        $entry.FullName
    }
}

function Remove-XdrTimelinePartsDirectory {
    <#
    .SYNOPSIS
        Safely deletes only validated planned part files and then removes the empty parts directory.

    .DESCRIPTION
        Never performs a blind recursive directory removal. First validates every entry via
        Test-XdrTimelinePartsDirectory, unlinks each validated regular file, and removes the empty
        directory non-recursively.

    .PARAMETER PartsPath
        Path to the parts directory.

    .PARAMETER Plan
        Validated chunk plan entries.

    .PARAMETER VerifyCompletedParts
        When specified, verifies completed parts before removing them.

    .EXAMPLE
        Remove-XdrTimelinePartsDirectory -PartsPath $partsPath -Plan $plan
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Internal cleanup helper for validated export-owned temporary part directories.')]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$PartsPath,

        [Parameter(Mandatory)]
        [object[]]$Plan,

        [Parameter()]
        [switch]$VerifyCompletedParts
    )

    $files = @(Test-XdrTimelinePartsDirectory -PartsPath $PartsPath -Plan $Plan -VerifyCompletedParts:$VerifyCompletedParts)
    foreach ($file in $files) {
        [System.IO.File]::Delete($file)
    }
    [System.IO.Directory]::Delete($PartsPath, $false)
}

function Read-XdrTimelineVerifiedChunk {
    <#
    .SYNOPSIS
        Reads and SHA-256 verifies one NDJSON chunk file in a single open FileStream pass.

    .DESCRIPTION
        Opens FilePath once with FileShare.Read, streams all bytes through an in-flight SHA-256
        CryptoStream while parsing each NDJSON line, and verifies both the exact EventCount and
        SHA-256 digest before returning the parsed objects. Prevents TOCTOU replacement and
        early-consumer integrity bypasses.

    .PARAMETER FilePath
        Path to the verified chunk NDJSON file.

    .PARAMETER ExpectedSha256
        Expected lowercase hexadecimal SHA-256 digest.

    .PARAMETER ExpectedEventCount
        Expected number of NDJSON lines in the chunk.

    .PARAMETER AsHashtable
        When specified, parses each JSON line with ConvertFrom-Json -AsHashtable.

    .PARAMETER MaxDepth
        Maximum JSON nesting depth for ConvertFrom-Json.

    .EXAMPLE
        $events = Read-XdrTimelineVerifiedChunk -FilePath $part.FilePath -ExpectedSha256 $part.FileSha256 -ExpectedEventCount $part.EventCount
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$FilePath,

        [Parameter(Mandatory)]
        [string]$ExpectedSha256,

        [Parameter(Mandatory)]
        [long]$ExpectedEventCount,

        [Parameter()]
        [switch]$AsHashtable,

        [Parameter()]
        [int]$MaxDepth = 100
    )

    $items = [System.Collections.Generic.List[object]]::new()
    $stream = $null
    $hasher = $null
    $cryptoStream = $null
    $reader = $null
    try {
        $stream = [System.IO.FileStream]::new(
            $FilePath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read,
            1MB,
            [System.IO.FileOptions]::SequentialScan
        )
        $hasher = [System.Security.Cryptography.SHA256]::Create()
        $cryptoStream = [System.Security.Cryptography.CryptoStream]::new(
            $stream,
            $hasher,
            [System.Security.Cryptography.CryptoStreamMode]::Read,
            $true
        )
        $reader = [System.IO.StreamReader]::new($cryptoStream, [System.Text.Encoding]::UTF8, $false, 1MB, $true)

        while ($null -ne ($line = $reader.ReadLine())) {
            if ([string]::IsNullOrWhiteSpace($line)) {
                continue
            }
            $parsed = if ($AsHashtable) {
                ConvertFrom-Json -InputObject $line -AsHashtable -Depth $MaxDepth -ErrorAction Stop
            } else {
                ConvertFrom-Json -InputObject $line -Depth $MaxDepth -ErrorAction Stop
            }
            $items.Add($parsed)
        }

        # Drain any trailing bytes so CryptoStream finalizes the full file digest.
        $drainBuffer = [byte[]]::new(4096)
        while ($cryptoStream.Read($drainBuffer, 0, $drainBuffer.Length) -gt 0) { }

        $actualSha256 = [Convert]::ToHexString($hasher.Hash).ToLowerInvariant()
        if ($actualSha256 -ne $ExpectedSha256.ToLowerInvariant()) {
            throw "Timeline chunk '$FilePath' failed SHA-256 integrity verification."
        }
        if ($items.Count -ne $ExpectedEventCount) {
            throw "Timeline chunk '$FilePath' event count mismatch (expected $ExpectedEventCount, read $($items.Count))."
        }

        return [PSCustomObject]@{
            Events     = $items
            EventCount = [long]$items.Count
            FileSha256 = $actualSha256
        }
    } finally {
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $cryptoStream) { $cryptoStream.Dispose() }
        if ($null -ne $hasher) { $hasher.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Merge-XdrTimelineNdjsonPart {
    <#
    .SYNOPSIS
        Concatenates validated timeline NDJSON part files.

    .DESCRIPTION
        Copies part files into one destination without parsing JSON. Each part hash is
        verified while it is copied, and the final SHA-256 hash is calculated in the same pass.

    .PARAMETER Part
        Ordered part metadata containing FilePath, FileSha256, and EventCount.

    .PARAMETER DestinationPath
        Path to create. The destination must not already exist.

    .PARAMETER WriterContext
        Optional private writer for a destination already created exclusively by the caller.

    .EXAMPLE
        Merge-XdrTimelineNdjsonPart -Part $parts -DestinationPath $partialPath
        Creates and hashes the combined NDJSON file.
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object[]]$Part,

        [Parameter(Mandatory)]
        [string]$DestinationPath,

        [Parameter()]
        [PSCustomObject]$WriterContext
    )

    if (-not $WriterContext -and (Test-Path -LiteralPath $DestinationPath)) {
        throw "DestinationPath '$DestinationPath' already exists."
    }

    $ownsWriter = $null -eq $WriterContext
    $totalEvents = 0L
    try {
        if ($ownsWriter) {
            $WriterContext = Open-XdrTimelinePrivatePartialFile -PartialPath $DestinationPath -RequireExclusive
        }

        foreach ($partItem in $Part) {
            $source = $null
            $partHasher = $null
            $hashingSource = $null
            try {
                $source = [System.IO.FileStream]::new(
                    [string]$partItem.FilePath,
                    [System.IO.FileMode]::Open,
                    [System.IO.FileAccess]::Read,
                    [System.IO.FileShare]::Read,
                    1MB,
                    [System.IO.FileOptions]::SequentialScan
                )
                $partHasher = [System.Security.Cryptography.SHA256]::Create()
                $hashingSource = [System.Security.Cryptography.CryptoStream]::new(
                    $source,
                    $partHasher,
                    [System.Security.Cryptography.CryptoStreamMode]::Read,
                    $true
                )
                $hashingSource.CopyTo($WriterContext.CryptoStream, 1MB)
                $actualPartHash = [Convert]::ToHexString($partHasher.Hash).ToLowerInvariant()
            }
            finally {
                if ($hashingSource) { $hashingSource.Dispose() }
                if ($source) { $source.Dispose() }
                if ($partHasher) { $partHasher.Dispose() }
            }

            if ($actualPartHash -ne [string]$partItem.FileSha256) {
                throw "Timeline part '$($partItem.FilePath)' failed SHA-256 validation."
            }

            $totalEvents += [long]$partItem.EventCount
        }

        $fileInfo = Close-XdrTimelinePrivatePartialFile -WriterContext $WriterContext -Finalize -FlushToDisk:$ownsWriter

        return [PSCustomObject]@{
            FilePath    = $DestinationPath
            FileSha256 = $fileInfo.FileSha256
            FileBytes   = $fileInfo.FileBytes
            EventCount = $totalEvents
        }
    }
    finally {
        if ($ownsWriter -and $WriterContext) { Close-XdrTimelinePrivatePartialFile -WriterContext $WriterContext }
    }
}
