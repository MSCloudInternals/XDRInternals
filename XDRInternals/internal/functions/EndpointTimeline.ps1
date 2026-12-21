function Get-XdrEndpointTimelineEventTimestampUtc {
    <#
    .SYNOPSIS
        Parses an endpoint device timeline event timestamp into UTC.
    #>
    [OutputType([Nullable[datetime]])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        $EventItem
    )

    $rawValue = if ($null -ne $EventItem.PSObject.Properties['ActionTimeIsoString'] -and $EventItem.ActionTimeIsoString) {
        $EventItem.ActionTimeIsoString
    } elseif ($null -ne $EventItem.PSObject.Properties['ActionTime'] -and $EventItem.ActionTime) {
        $EventItem.ActionTime
    } else {
        $null
    }

    if ($null -eq $rawValue) {
        return $null
    }

    if ($rawValue -is [datetime]) {
        return ([datetime]$rawValue).ToUniversalTime()
    }
    if ($rawValue -is [datetimeoffset]) {
        return ([datetimeoffset]$rawValue).UtcDateTime
    }

    $parsed = [datetimeoffset]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    if ([datetimeoffset]::TryParse([string]$rawValue, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        return $parsed.UtcDateTime
    }

    return $null
}

function ConvertTo-XdrEndpointTimelineCanonicalObject {
    <#
    .SYNOPSIS
        Normalizes an event value into deterministic key-sorted form for canonical JSON comparison.
    #>
    [CmdletBinding()]
    param (
        $Value
    )

    if ($null -eq $Value) {
        return $null
    }
    if ($Value -is [datetime]) {
        return ([datetime]$Value).ToUniversalTime().ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [datetimeoffset]) {
        return ([datetimeoffset]$Value).UtcDateTime.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [string] -or $Value -is [ValueType]) {
        return $Value
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $ordered = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        $keys = [System.Collections.Generic.List[string]]::new()
        foreach ($key in $Value.Keys) {
            $keys.Add([string]$key)
        }
        $keys.Sort([System.StringComparer]::Ordinal)
        foreach ($key in $keys) {
            $ordered.Add($key, (ConvertTo-XdrEndpointTimelineCanonicalObject -Value $Value[$key]))
        }
        return $ordered
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $ordered = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        $propNames = [System.Collections.Generic.List[string]]::new()
        foreach ($prop in $Value.PSObject.Properties) {
            $propNames.Add($prop.Name)
        }
        $propNames.Sort([System.StringComparer]::Ordinal)
        foreach ($propName in $propNames) {
            $ordered.Add($propName, (ConvertTo-XdrEndpointTimelineCanonicalObject -Value $Value.PSObject.Properties[$propName].Value))
        }
        return $ordered
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $Value) {
            $list.Add((ConvertTo-XdrEndpointTimelineCanonicalObject -Value $item))
        }
        return ,$list.ToArray()
    }

    return [string]$Value
}

function Get-XdrEndpointTimelineCanonicalJson {
    <#
    .SYNOPSIS
        Produces a deterministic compressed JSON fingerprint for a single timeline event.
    #>
    [OutputType([string])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        $EventItem
    )

    $normalized = ConvertTo-XdrEndpointTimelineCanonicalObject -Value $EventItem
    return ($normalized | ConvertTo-Json -Depth 100 -Compress)
}

function New-XdrEndpointTimelineChunks {
    <#
    .SYNOPSIS
        Divides a half-open UTC interval into deterministic newest-first export chunks.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure in-memory interval planner with no side effects.')]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [datetime]$FromDateUtc,

        [Parameter(Mandatory)]
        [datetime]$ToDateUtc,

        [Parameter(Mandatory)]
        [ValidateRange(1, 24)]
        [int]$ChunkHours
    )

    $rangeStart = $FromDateUtc.ToUniversalTime()
    $rangeEnd = $ToDateUtc.ToUniversalTime()
    if ($rangeStart -ge $rangeEnd) {
        throw 'FromDate must be before ToDate.'
    }

    $chunks = [System.Collections.Generic.List[object]]::new()
    $currentEnd = $rangeEnd
    $index = 0

    while ($currentEnd -gt $rangeStart) {
        $currentStart = $currentEnd.AddHours(-$ChunkHours)
        if ($currentStart -lt $rangeStart) {
            $currentStart = $rangeStart
        }

        $fileName = 'chunk_{0:D4}_{1:yyyyMMddTHHmmssfffffffZ}_{2:yyyyMMddTHHmmssfffffffZ}.ndjson' -f $index, $currentStart, $currentEnd
        $chunks.Add([PSCustomObject]@{
            Index         = $index
            FromDate      = $currentStart
            ToDate        = $currentEnd
            DurationTicks = ($currentEnd - $currentStart).Ticks
            FileName      = $fileName
            Attempt       = 0
        })
        $index++
        $currentEnd = $currentStart
    }

    return $chunks.ToArray()
}

function New-XdrEndpointTimelineRequestUri {
    <#
    .SYNOPSIS
        Builds a Defender for Endpoint device timeline API request URI.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure URI builder with no side effects.')]
    [OutputType([string])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$BaseUrl,

        [Parameter(Mandatory)]
        [string]$DeviceId,

        [Parameter(Mandatory)]
        [datetime]$FromDateUtc,

        [Parameter(Mandatory)]
        [datetime]$ToDateUtc,

        [Parameter(Mandatory)]
        [ValidateRange(1, 1000)]
        [int]$PageSize,

        [System.Collections.IDictionary]$Options = @{},

        [switch]$ExactTickPrecision
    )

    $dateFormat = if ($ExactTickPrecision) { 'yyyy-MM-ddTHH:mm:ss.fffffffZ' } else { 'yyyy-MM-ddTHH:mm:ss.fffZ' }
    $fromString = $FromDateUtc.ToUniversalTime().ToString($dateFormat, [System.Globalization.CultureInfo]::InvariantCulture)
    $toString = $ToDateUtc.ToUniversalTime().ToString($dateFormat, [System.Globalization.CultureInfo]::InvariantCulture)

    $generateIdentity = if ($Options.Contains('GenerateIdentityEvents')) { [bool]$Options['GenerateIdentityEvents'] } else { $true }
    $includeIdentity = if ($Options.Contains('IncludeIdentityEvents')) { [bool]$Options['IncludeIdentityEvents'] } else { $true }
    $supportMdiOnly = if ($Options.Contains('SupportMdiOnlyEvents')) { [bool]$Options['SupportMdiOnlyEvents'] } else { $true }
    $doNotUseCache = if ($Options.Contains('DoNotUseCache')) { [bool]$Options['DoNotUseCache'] } else { $false }
    $forceUseCache = if ($Options.Contains('ForceUseCache')) { [bool]$Options['ForceUseCache'] } else { $false }
    $includeSentinel = if ($Options.Contains('IncludeSentinelEvents')) { [bool]$Options['IncludeSentinelEvents'] } else { $false }

    $queryParams = [System.Collections.Generic.List[string]]::new()

    if ($Options.Contains('MachineDnsName') -and -not [string]::IsNullOrWhiteSpace([string]$Options['MachineDnsName'])) {
        $queryParams.Add("machineDnsName=$([System.Uri]::EscapeDataString([string]$Options['MachineDnsName']))")
    }
    if ($Options.Contains('SenseClientVersion') -and -not [string]::IsNullOrWhiteSpace([string]$Options['SenseClientVersion'])) {
        $queryParams.Add("SenseClientVersion=$([System.Uri]::EscapeDataString([string]$Options['SenseClientVersion']))")
    }
    if ($Options.Contains('MarkedEventsOnly') -and [bool]$Options['MarkedEventsOnly']) {
        $queryParams.Add('markedEventsOnly=true')
    }

    $queryParams.Add("generateIdentityEvents=$($generateIdentity.ToString().ToLowerInvariant())")
    $queryParams.Add("includeIdentityEvents=$($includeIdentity.ToString().ToLowerInvariant())")
    $queryParams.Add("supportMdiOnlyEvents=$($supportMdiOnly.ToString().ToLowerInvariant())")
    $queryParams.Add("fromDate=$([System.Uri]::EscapeDataString($fromString))")
    $queryParams.Add("toDate=$([System.Uri]::EscapeDataString($toString))")
    $queryParams.Add("correlationId=$([guid]::NewGuid())")
    $queryParams.Add("doNotUseCache=$($doNotUseCache.ToString().ToLowerInvariant())")
    $queryParams.Add("forceUseCache=$($forceUseCache.ToString().ToLowerInvariant())")
    $queryParams.Add("pageSize=$PageSize")
    $queryParams.Add("includeSentinelEvents=$($includeSentinel.ToString().ToLowerInvariant())")

    if ($Options.Contains('EventsGroups') -and $Options['EventsGroups']) {
        foreach ($group in @($Options['EventsGroups'])) {
            $queryParams.Add("eventsGroups=$([System.Uri]::EscapeDataString([string]$group))")
        }
    }
    if ($Options.Contains('DataTypes') -and $Options['DataTypes']) {
        foreach ($dataType in @($Options['DataTypes'])) {
            $queryParams.Add("dataTypes=$([System.Uri]::EscapeDataString([string]$dataType))")
        }
    }
    if ($Options.Contains('SourceProviders') -and $Options['SourceProviders']) {
        foreach ($provider in @($Options['SourceProviders'])) {
            $queryParams.Add("sourceProviders=$([System.Uri]::EscapeDataString([string]$provider))")
        }
    }

    $normalizedBase = $BaseUrl.TrimEnd('/')
    return "$normalizedBase/apiproxy/mtp/mdeTimelineExperience/machines/$DeviceId/events/?$($queryParams -join '&')"
}

function Resolve-XdrEndpointTimelinePrevUri {
    <#
    .SYNOPSIS
        Validates a Defender timeline Prev continuation reference and resolves it against the portal base URL.
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$BaseUrl,

        [Parameter(Mandatory)]
        [string]$DeviceId,

        [Parameter(Mandatory)]
        [string]$PrevReference,

        [Parameter(Mandatory)]
        [datetime]$ServiceFromDateUtc,

        [Parameter(Mandatory)]
        [datetime]$ServiceToDateUtc,

        [Parameter(Mandatory)]
        [datetime]$CurrentRequestToUtc,

        [Parameter(Mandatory)]
        [int]$ExpectedPageSize,

        [Parameter(Mandatory)]
        [bool]$ExpectedIncludeSentinelEvents
    )

    if ([string]::IsNullOrWhiteSpace($PrevReference) -or
        -not $PrevReference.StartsWith('/', [System.StringComparison]::Ordinal) -or
        $PrevReference.StartsWith('//', [System.StringComparison]::Ordinal) -or
        $PrevReference.Contains('#') -or
        $PrevReference.Contains('\')) {
        throw 'Endpoint timeline returned an invalid pagination URI.'
    }

    $querySeparator = $PrevReference.IndexOf('?')
    if ($querySeparator -lt 0) {
        throw 'Endpoint timeline returned a pagination URI without query parameters.'
    }

    $prevPath = $PrevReference.Substring(0, $querySeparator).TrimEnd('/')
    $prevQuery = $PrevReference.Substring($querySeparator + 1)
    $expectedPath = "/machines/$DeviceId/events"
    if (-not $prevPath.Equals($expectedPath, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Endpoint timeline pagination URI targeted an unexpected device or path.'
    }
    if ([string]::IsNullOrWhiteSpace($prevQuery) -or $prevQuery -match '%(?![0-9A-Fa-f]{2})') {
        throw 'Endpoint timeline pagination URI contained a malformed query string.'
    }

    $singleKeys = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('fromDate', 'toDate', 'pageSize', 'includeSentinelEvents', 'IsScrollingForward', 'ReportIdForScrolling'),
        [System.StringComparer]::OrdinalIgnoreCase
    )
    $queryValues = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($part in ($prevQuery -split '&')) {
        if ($part -notmatch '^(?<Key>[A-Za-z][A-Za-z0-9._-]*)=(?<Val>.*)$') {
            throw 'Endpoint timeline pagination URI contained an invalid query parameter.'
        }
        $key = $Matches['Key']
        $rawVal = $Matches['Val']
        if ([string]::IsNullOrEmpty($rawVal)) {
            throw "Endpoint timeline pagination URI contained an empty value for '$key'."
        }
        try {
            $decodedVal = [System.Uri]::UnescapeDataString($rawVal)
        } catch {
            throw "Endpoint timeline pagination URI failed to decode '$key'."
        }
        if ($singleKeys.Contains($key)) {
            if ($queryValues.ContainsKey($key)) {
                throw "Endpoint timeline pagination URI contained duplicate '$key' parameters."
            }
            $queryValues[$key] = $decodedVal
        }
    }

    if (-not $queryValues.ContainsKey('fromDate') -or -not $queryValues.ContainsKey('toDate')) {
        throw 'Endpoint timeline pagination URI is missing required date bounds.'
    }

    if ($queryValues.ContainsKey('IsScrollingForward') -and
        -not $queryValues['IsScrollingForward'].Equals('false', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Endpoint timeline pagination URI changed scroll direction.'
    }
    if ($queryValues.ContainsKey('pageSize') -and
        $queryValues['pageSize'] -ne [string]$ExpectedPageSize) {
        throw 'Endpoint timeline pagination URI changed pageSize.'
    }
    if ($queryValues.ContainsKey('includeSentinelEvents') -and
        -not $queryValues['includeSentinelEvents'].Equals($ExpectedIncludeSentinelEvents.ToString().ToLowerInvariant(), [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Endpoint timeline pagination URI changed includeSentinelEvents.'
    }
    if ($queryValues.ContainsKey('ReportIdForScrolling') -and [string]::IsNullOrWhiteSpace($queryValues['ReportIdForScrolling'])) {
        throw 'Endpoint timeline pagination URI contained a blank ReportIdForScrolling.'
    }

    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    $parsedFrom = [datetimeoffset]::MinValue
    $parsedTo = [datetimeoffset]::MinValue
    if (-not [datetimeoffset]::TryParse($queryValues['fromDate'], [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsedFrom) -or
        -not [datetimeoffset]::TryParse($queryValues['toDate'], [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsedTo)) {
        throw 'Endpoint timeline pagination URI contained unparseable dates.'
    }

    $contFromUtc = $parsedFrom.UtcDateTime
    $contToUtc = $parsedTo.UtcDateTime
    if ($contFromUtc -ne $ServiceFromDateUtc) {
        throw 'Endpoint timeline pagination URI changed fromDate.'
    }
    if ($contToUtc -ge $ServiceToDateUtc -or $contToUtc -gt $CurrentRequestToUtc -or $contToUtc -lt $ServiceFromDateUtc) {
        throw 'Endpoint timeline pagination URI returned an out-of-window toDate.'
    }

    $normalizedBase = $BaseUrl.TrimEnd('/')
    return [PSCustomObject]@{
        Uri         = "$normalizedBase/apiproxy/mtp/mdeTimelineExperience$PrevReference"
        FromDateUtc = $contFromUtc
        ToDateUtc   = $contToUtc
    }
}

function Invoke-XdrEndpointTimelinePageFetch {
    <#
    .SYNOPSIS
        Fetches a single endpoint timeline page with bounded retries and failure classification.
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$Uri,

        [Parameter(Mandatory)]
        [Microsoft.PowerShell.Commands.WebRequestSession]$WebSession,

        [Parameter(Mandatory)]
        [hashtable]$Headers,

        [Parameter(Mandatory)]
        [int]$ChunkIndex,

        [int]$MaxRetries = 5,

        [int]$RequestTimeoutSeconds = 120,

        [int]$PartialResponseAttempts = 2
    )

    $retryCount = 0
    $failureClass = 'Protocol'

    for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
        try {
            $response = Invoke-RestMethod -Uri $Uri -ContentType 'application/json' -WebSession $WebSession -Headers $Headers -TimeoutSec $RequestTimeoutSeconds -ErrorAction Stop
            if ($null -eq $response -or $null -eq $response.PSObject.Properties['Items']) {
                $failureClass = 'Protocol'
                throw [System.InvalidOperationException]::new("Chunk $ChunkIndex received an invalid endpoint timeline page.")
            }

            $partialReasons = @($response.PartialResponseReasons | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
            if ($partialReasons.Count -gt 0) {
                if ($attempt -ge $PartialResponseAttempts -or $attempt -eq $MaxRetries) {
                    $failureClass = 'PartialResponse'
                    throw [System.InvalidOperationException]::new("Chunk $ChunkIndex received a partial API response after $attempt attempt(s).")
                }
                $retryCount++
                $delaySeconds = [math]::Min(30, [math]::Pow(2, $attempt - 1) + (Get-Random -Minimum 0 -Maximum 3))
                Start-Sleep -Seconds $delaySeconds
                continue
            }

            return [PSCustomObject]@{
                Response   = $response
                RetryCount = $retryCount
            }
        } catch {
            if ($failureClass -eq 'PartialResponse') {
                throw [System.InvalidOperationException]::new("PartialResponse|$($_.Exception.Message)", $_.Exception)
            }

            $statusCode = $null
            if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
                $statusCode = [int]$_.Exception.Response.StatusCode
            } elseif ($_.Exception.PSObject.Properties['StatusCode'] -and $null -ne $_.Exception.StatusCode) {
                $statusCode = [int]$_.Exception.StatusCode
            }

            $isMalformedJson = $false
            $cursor = $_.Exception
            while ($null -ne $cursor) {
                if ($cursor -is [System.Text.Json.JsonException] -or
                    $cursor.GetType().FullName -in @(
                        'Newtonsoft.Json.JsonReaderException',
                        'Newtonsoft.Json.JsonSerializationException'
                    )) {
                    $isMalformedJson = $true
                    break
                }
                $cursor = $cursor.InnerException
            }
            if ($isMalformedJson) {
                throw [System.InvalidOperationException]::new("Protocol|Chunk $ChunkIndex received malformed JSON from the endpoint timeline API.", $_.Exception)
            }

            $isTransportFailure = $false
            if ($null -eq $statusCode) {
                $cursor = $_.Exception
                while ($null -ne $cursor) {
                    if ($cursor -is [System.Net.Http.HttpRequestException] -or
                        $cursor -is [System.Net.WebException] -or
                        $cursor -is [System.Net.Sockets.SocketException] -or
                        $cursor -is [System.Threading.Tasks.TaskCanceledException] -or
                        $cursor -is [System.TimeoutException]) {
                        $isTransportFailure = $true
                        break
                    }
                    $cursor = $cursor.InnerException
                }
            }

            $isTransientHttp = ($statusCode -in @(408, 429)) -or ($null -ne $statusCode -and $statusCode -ge 500 -and $statusCode -le 599)
            $isTransient = $isTransientHttp -or $isTransportFailure

            if (-not $isTransient -or $attempt -eq $MaxRetries) {
                $resolvedClass = if ($statusCode -in @(401, 403)) {
                    'Authentication'
                } elseif ($isTransportFailure) {
                    'Transport'
                } elseif ($isTransient) {
                    'TransientHttp'
                } elseif ($null -eq $statusCode) {
                    'Protocol'
                } else {
                    'PermanentHttp'
                }

                $msg = switch ($resolvedClass) {
                    'Authentication' { "Chunk $ChunkIndex endpoint timeline authentication failed (HTTP $statusCode)." }
                    'PermanentHttp' { "Chunk $ChunkIndex endpoint timeline request failed permanently (HTTP $statusCode)." }
                    'TransientHttp' { "Chunk $ChunkIndex endpoint timeline request failed after $attempt attempt(s) (HTTP $statusCode)." }
                    'Transport' { "Chunk $ChunkIndex endpoint timeline transport failed after $attempt attempt(s)." }
                    default { "Chunk $ChunkIndex endpoint timeline request failed with a protocol error." }
                }
                throw [System.InvalidOperationException]::new("$resolvedClass|$msg", $_.Exception)
            }

            $retryCount++
            $delaySeconds = $null
            if ($statusCode -eq 429 -and $_.Exception.Response -and $_.Exception.Response.Headers -and $_.Exception.Response.Headers.RetryAfter) {
                $retryAfter = $_.Exception.Response.Headers.RetryAfter
                if ($null -ne $retryAfter.Delta) {
                    $delaySeconds = [math]::Ceiling($retryAfter.Delta.TotalSeconds)
                } elseif ($null -ne $retryAfter.Date) {
                    $delaySeconds = [math]::Ceiling(($retryAfter.Date.UtcDateTime - [datetime]::UtcNow).TotalSeconds)
                }
            }
            if ($null -eq $delaySeconds) {
                $delaySeconds = [math]::Pow(2, $attempt - 1) + (Get-Random -Minimum 0 -Maximum 3)
            }
            $delaySeconds = [math]::Max(0, [math]::Min(30, $delaySeconds))
            Start-Sleep -Seconds $delaySeconds
        }
    }
}

function Invoke-XdrEndpointTimelineChunk {
    <#
    .SYNOPSIS
        Downloads one bounded endpoint timeline interval to an atomic NDJSON part with exact-tick boundary recovery.
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        $Chunk,

        [Parameter(Mandatory)]
        [hashtable]$SharedParameters,

        $StatusMap
    )

    $chunkIndex = [int]$Chunk.Index
    $chunkFromDate = ([datetime]$Chunk.FromDate).ToUniversalTime()
    $chunkToDate = ([datetime]$Chunk.ToDate).ToUniversalTime()
    $filePath = Join-Path ([string]$SharedParameters['PartsPath']) ([string]$Chunk.FileName)
    $partialPath = "$filePath.partial"
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

    $fileStream = $null
    $fileHasher = $null
    $hashingStream = $null
    $writer = $null

    $eventCount = 0L
    $pageCount = 0
    $boundaryProbeCount = 0
    $recoveredBoundaryEventCount = 0L
    $retryCount = 0
    $missingTimestampCount = 0L
    $boundaryTimestampCount = 0L
    $failureClass = 'Protocol'
    $requestUri = $null

    try {
        if (Test-Path -LiteralPath $partialPath) {
            Remove-Item -LiteralPath $partialPath -Force
        }

        $webSession = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
        foreach ($cookieInfo in @($SharedParameters['CookieData'])) {
            $cookie = [System.Net.Cookie]::new(
                [string]$cookieInfo.Name,
                [string]$cookieInfo.Value,
                [string]$cookieInfo.Path,
                [string]$cookieInfo.Domain
            )
            $webSession.Cookies.Add($cookie)
        }

        $headersData = @{}
        foreach ($kv in $SharedParameters['HeadersData'].GetEnumerator()) {
            $headersData[[string]$kv.Key] = [string]$kv.Value
        }

        # Outward millisecond envelope for initial request; filter emitted rows strictly to [chunkFromDate, chunkToDate).
        $serviceFromDate = $chunkFromDate.AddTicks(-($chunkFromDate.Ticks % [timespan]::TicksPerMillisecond))
        $serviceToDate = $chunkToDate
        $toRemainder = $chunkToDate.Ticks % [timespan]::TicksPerMillisecond
        if ($toRemainder -ne 0) {
            $serviceToDate = $chunkToDate.AddTicks([timespan]::TicksPerMillisecond - $toRemainder)
        }

        $baseUrl = [string]$SharedParameters['BaseUrl']
        $deviceId = [string]$SharedParameters['DeviceId']
        $pageSize = [int]$SharedParameters['PageSize']
        $maxRetries = [int]$SharedParameters['MaxRetries']
        $requestTimeoutSeconds = [int]$SharedParameters['RequestTimeoutSeconds']
        $maxPagesPerChunk = [int]$SharedParameters['MaxPagesPerChunk']
        $requestOptions = if ($SharedParameters.Contains('RequestOptions') -and $SharedParameters['RequestOptions']) {
            $SharedParameters['RequestOptions']
        } else {
            @{}
        }
        $includeSentinel = if ($requestOptions.Contains('IncludeSentinelEvents')) { [bool]$requestOptions['IncludeSentinelEvents'] } else { $false }

        $requestUri = New-XdrEndpointTimelineRequestUri `
            -BaseUrl $baseUrl `
            -DeviceId $deviceId `
            -FromDateUtc $serviceFromDate `
            -ToDateUtc $serviceToDate `
            -PageSize $pageSize `
            -Options $requestOptions

        $seenUris = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        $currentRequestToUtc = $serviceToDate

        $fileStream = [System.IO.FileStream]::new(
            $partialPath,
            [System.IO.FileMode]::CreateNew,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::None,
            1MB,
            [System.IO.FileOptions]::SequentialScan
        )
        $fileHasher = [System.Security.Cryptography.SHA256]::Create()
        $hashingStream = [System.Security.Cryptography.CryptoStream]::new(
            $fileStream,
            $fileHasher,
            [System.Security.Cryptography.CryptoStreamMode]::Write,
            $true
        )
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        $writer = [System.IO.StreamWriter]::new($hashingStream, $utf8NoBom, 1MB, $true)
        $writer.NewLine = "`n"

        # O(events at ONE 100ns timestamp) accumulator for exact-tick boundary recovery (#235).
        $trackedTailTimestampUtc = $null
        $trackedTailEvents = [System.Collections.Generic.List[object]]::new()

        while ($requestUri) {
            if (-not $seenUris.Add($requestUri)) {
                $failureClass = 'Protocol'
                throw "Chunk $chunkIndex encountered a repeated pagination URI."
            }
            if ($pageCount -ge $maxPagesPerChunk) {
                $failureClass = 'Protocol'
                throw "Chunk $chunkIndex exceeded the internal page limit of $maxPagesPerChunk."
            }

            $fetchResult = Invoke-XdrEndpointTimelinePageFetch `
                -Uri $requestUri `
                -WebSession $webSession `
                -Headers $headersData `
                -ChunkIndex $chunkIndex `
                -MaxRetries $maxRetries `
                -RequestTimeoutSeconds $requestTimeoutSeconds

            $retryCount += [int]$fetchResult.RetryCount
            $response = $fetchResult.Response
            $pageCount++

            $pageMinTimestampUtc = $null
            $pageItems = @($response.Items)
            foreach ($eventItem in $pageItems) {
                $utcTimestamp = Get-XdrEndpointTimelineEventTimestampUtc -EventItem $eventItem
                if ($null -eq $utcTimestamp) {
                    $missingTimestampCount++
                    $failureClass = 'Protocol'
                    throw "Chunk $chunkIndex received an event without a parseable timestamp."
                }
                if ($utcTimestamp -lt $serviceFromDate -or $utcTimestamp -gt $serviceToDate) {
                    $failureClass = 'Protocol'
                    throw "Chunk $chunkIndex received an event outside its requested interval: $($utcTimestamp.ToString('o'))."
                }

                if ($null -eq $pageMinTimestampUtc -or $utcTimestamp -lt $pageMinTimestampUtc) {
                    $pageMinTimestampUtc = $utcTimestamp
                }

                if ($utcTimestamp -eq $chunkFromDate -or $utcTimestamp -eq $chunkToDate) {
                    $boundaryTimestampCount++
                }
                if ($utcTimestamp -lt $chunkFromDate -or $utcTimestamp -ge $chunkToDate) {
                    continue
                }

                if ($null -eq $trackedTailTimestampUtc -or $utcTimestamp -lt $trackedTailTimestampUtc) {
                    $trackedTailTimestampUtc = $utcTimestamp
                    $trackedTailEvents.Clear()
                    $trackedTailEvents.Add($eventItem)
                } elseif ($utcTimestamp -eq $trackedTailTimestampUtc) {
                    $trackedTailEvents.Add($eventItem)
                }

                $writer.WriteLine(($eventItem | ConvertTo-Json -Depth 100 -Compress))
                $eventCount++
            }

            if ($null -ne $StatusMap) {
                $StatusMap[$chunkIndex] = [PSCustomObject]@{
                    Pages      = $pageCount
                    Events     = $eventCount
                    Bytes      = $fileStream.Position
                    UpdatedUtc = [datetime]::UtcNow
                }
            }

            if ([string]::IsNullOrWhiteSpace([string]$response.Prev)) {
                $requestUri = $null
                $response = $null
                continue
            }

            $prevInfo = Resolve-XdrEndpointTimelinePrevUri `
                -BaseUrl $baseUrl `
                -DeviceId $deviceId `
                -PrevReference ([string]$response.Prev) `
                -ServiceFromDateUtc $serviceFromDate `
                -ServiceToDateUtc $serviceToDate `
                -CurrentRequestToUtc $currentRequestToUtc `
                -ExpectedPageSize $pageSize `
                -ExpectedIncludeSentinelEvents $includeSentinel

            $response = $null

            # #235: If Defender's Prev cursor stepped strictly past the page's oldest in-range timestamp
            # (typically to T_tail - 1 tick), perform a single O(1)-memory exact-tick [T_tail, T_tail]
            # point-query to recover any unreturned events sharing that exact 100ns timestamp.
            if ($null -ne $trackedTailTimestampUtc -and
                $trackedTailEvents.Count -gt 0 -and
                $prevInfo.ToDateUtc -lt $trackedTailTimestampUtc) {

                $probeUri = New-XdrEndpointTimelineRequestUri `
                    -BaseUrl $baseUrl `
                    -DeviceId $deviceId `
                    -FromDateUtc $trackedTailTimestampUtc `
                    -ToDateUtc $trackedTailTimestampUtc `
                    -PageSize 1000 `
                    -Options $requestOptions `
                    -ExactTickPrecision

                $probeFetch = Invoke-XdrEndpointTimelinePageFetch `
                    -Uri $probeUri `
                    -WebSession $webSession `
                    -Headers $headersData `
                    -ChunkIndex $chunkIndex `
                    -MaxRetries $maxRetries `
                    -RequestTimeoutSeconds $requestTimeoutSeconds

                $retryCount += [int]$probeFetch.RetryCount
                $boundaryProbeCount++
                $probeResponse = $probeFetch.Response

                if (-not [string]::IsNullOrWhiteSpace([string]$probeResponse.Prev)) {
                    $failureClass = 'BoundaryOverflow'
                    throw "Chunk $chunkIndex exceeded 1000 events at exact timestamp $($trackedTailTimestampUtc.ToString('o')); completeness cannot be verified."
                }

                $probeExactItems = [System.Collections.Generic.List[object]]::new()
                foreach ($probeItem in @($probeResponse.Items)) {
                    $probeTs = Get-XdrEndpointTimelineEventTimestampUtc -EventItem $probeItem
                    if ($null -ne $probeTs -and $probeTs -eq $trackedTailTimestampUtc) {
                        $probeExactItems.Add($probeItem)
                    }
                }

                if ($probeExactItems.Count -gt $trackedTailEvents.Count) {
                    $seenBag = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
                    $seenStableBag = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
                    foreach ($seenItem in $trackedTailEvents) {
                        $seenKey = Get-XdrEndpointTimelineCanonicalJson -EventItem $seenItem
                        if ($seenBag.ContainsKey($seenKey)) {
                            $seenBag[$seenKey] = $seenBag[$seenKey] + 1
                        } else {
                            $seenBag[$seenKey] = 1
                        }
                    }

                    $unmatchedProbeItems = [System.Collections.Generic.List[object]]::new()
                    foreach ($probeItem in $probeExactItems) {
                        $probeKey = Get-XdrEndpointTimelineCanonicalJson -EventItem $probeItem
                        if ($seenBag.ContainsKey($probeKey) -and $seenBag[$probeKey] -gt 0) {
                            $seenBag[$probeKey] = $seenBag[$probeKey] - 1
                            continue
                        }
                        $unmatchedProbeItems.Add($probeItem)
                    }

                    # If Defender collapsed adjacent page rows into MergedItemsReportIds differently
                    # between the full page and the single-tick probe, match remaining seen items by
                    # canonical payload excluding page-dependent merge arrays.
                    $remainingSeenCount = 0
                    foreach ($remainingCount in $seenBag.Values) { $remainingSeenCount += $remainingCount }
                    if ($remainingSeenCount -gt 0 -and $unmatchedProbeItems.Count -gt 0) {
                        foreach ($seenItem in $trackedTailEvents) {
                            $seenKey = Get-XdrEndpointTimelineCanonicalJson -EventItem $seenItem
                            if (-not ($seenBag.ContainsKey($seenKey) -and $seenBag[$seenKey] -gt 0)) { continue }
                            $seenBag[$seenKey] = $seenBag[$seenKey] - 1
                            $stableCopy = ConvertTo-XdrEndpointTimelineCanonicalObject -Value $seenItem
                            if ($stableCopy -is [System.Collections.IDictionary]) {
                                $stableCopy.Remove('MergedItemsReportIds')
                                $stableCopy.Remove('MergedItemsReportIdsToTimes')
                            }
                            $stableKey = ($stableCopy | ConvertTo-Json -Depth 100 -Compress)
                            if ($seenStableBag.ContainsKey($stableKey)) {
                                $seenStableBag[$stableKey] = $seenStableBag[$stableKey] + 1
                            } else {
                                $seenStableBag[$stableKey] = 1
                            }
                        }
                    }

                    foreach ($probeItem in $unmatchedProbeItems) {
                        if ($seenStableBag.Count -gt 0) {
                            $stableProbe = ConvertTo-XdrEndpointTimelineCanonicalObject -Value $probeItem
                            if ($stableProbe -is [System.Collections.IDictionary]) {
                                $stableProbe.Remove('MergedItemsReportIds')
                                $stableProbe.Remove('MergedItemsReportIdsToTimes')
                            }
                            $stableProbeKey = ($stableProbe | ConvertTo-Json -Depth 100 -Compress)
                            if ($seenStableBag.ContainsKey($stableProbeKey) -and $seenStableBag[$stableProbeKey] -gt 0) {
                                $seenStableBag[$stableProbeKey] = $seenStableBag[$stableProbeKey] - 1
                                continue
                            }
                        }

                        $writer.WriteLine(($probeItem | ConvertTo-Json -Depth 100 -Compress))
                        $eventCount++
                        $recoveredBoundaryEventCount++
                    }
                }

                $trackedTailEvents.Clear()
                $trackedTailTimestampUtc = $null
                $probeResponse = $null
            }

            $requestUri = $prevInfo.Uri
            $currentRequestToUtc = $prevInfo.ToDateUtc
        }

        $writer.Flush()
        $writer.Dispose()
        $writer = $null
        $hashingStream.FlushFinalBlock()
        $hashingStream.Dispose()
        $hashingStream = $null
        $fileStream.Flush($true)
        $fileStream.Dispose()
        $fileStream = $null

        $fileSha256 = [System.BitConverter]::ToString($fileHasher.Hash).Replace('-', '').ToLowerInvariant()
        $fileHasher.Dispose()
        $fileHasher = $null

        if (Test-Path -LiteralPath $filePath) {
            Remove-Item -LiteralPath $filePath -Force
        }
        [System.IO.File]::Move($partialPath, $filePath)
        $stopwatch.Stop()

        return [PSCustomObject]@{
            Success                 = $true
            ChunkIndex              = $chunkIndex
            FromDate                = $chunkFromDate
            ToDate                  = $chunkToDate
            FilePath                = $filePath
            FileSha256              = $fileSha256
            FileBytes               = (Get-Item -LiteralPath $filePath).Length
            EventCount              = $eventCount
            PageCount               = $pageCount
            BoundaryProbeCount      = $boundaryProbeCount
            RecoveredBoundaryEvents = $recoveredBoundaryEventCount
            RetryCount              = $retryCount
            MissingTimestampCount   = $missingTimestampCount
            BoundaryTimestampCount  = $boundaryTimestampCount
            ElapsedSeconds          = [math]::Round($stopwatch.Elapsed.TotalSeconds, 3)
            Error                   = $null
            FailureClass            = $null
        }
    } catch {
        $rawError = if ($_.Exception -and -not [string]::IsNullOrWhiteSpace($_.Exception.Message)) {
            $_.Exception.Message
        } else {
            "Chunk $chunkIndex endpoint timeline worker failed."
        }

        if ($rawError -match '^(Authentication|PermanentHttp|TransientHttp|Transport|PartialResponse|Protocol|BoundaryOverflow)\|(?<Detail>.+)$') {
            $failureClass = $Matches[1]
            $rawError = $Matches['Detail']
        }

        if (-not [string]::IsNullOrWhiteSpace($requestUri)) {
            $rawError = $rawError.Replace($requestUri, '[request URI redacted]')
        }
        $rawError = [regex]::Replace($rawError, '(?i)(ReportIdForScrolling=)[^&\s"''<>]+', '$1[redacted]')

        $stopwatch.Stop()
        return [PSCustomObject]@{
            Success                 = $false
            ChunkIndex              = $chunkIndex
            FromDate                = $chunkFromDate
            ToDate                  = $chunkToDate
            FilePath                = $filePath
            FileSha256              = $null
            FileBytes               = 0L
            EventCount              = $eventCount
            PageCount               = $pageCount
            BoundaryProbeCount      = $boundaryProbeCount
            RecoveredBoundaryEvents = $recoveredBoundaryEventCount
            RetryCount              = $retryCount
            MissingTimestampCount   = $missingTimestampCount
            BoundaryTimestampCount  = $boundaryTimestampCount
            ElapsedSeconds          = [math]::Round($stopwatch.Elapsed.TotalSeconds, 3)
            Error                   = $rawError
            FailureClass            = $failureClass
        }
    } finally {
        if ($writer) { $writer.Dispose() }
        if ($hashingStream) { $hashingStream.Dispose() }
        if ($fileHasher) { $fileHasher.Dispose() }
        if ($fileStream) { $fileStream.Dispose() }
        if (Test-Path -LiteralPath $partialPath) {
            Remove-Item -LiteralPath $partialPath -Force -ErrorAction SilentlyContinue
        }
        if ($null -ne $StatusMap) {
            $removed = $null
            [void]$StatusMap.TryRemove($chunkIndex, [ref]$removed)
        }
    }
}
