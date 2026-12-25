function Get-XdrIdentityTimelineCeilingUnixSecond {
    <#
    .SYNOPSIS
        Converts a DateTime into its ceiling UTC Unix timestamp in seconds.

    .DESCRIPTION
        Rounds subsecond timestamps upward to the next whole Unix second so exclusive API bounds
        encompass the exact half-open logical interval.

    .PARAMETER Value
        The DateTime value to convert.

    .EXAMPLE
        $toUnix = Get-XdrIdentityTimelineCeilingUnixSecond -Value $chunkToDate
    #>
    [OutputType([long])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [datetime]$Value
    )

    $utc = $Value.ToUniversalTime()
    $offset = [datetimeoffset]::new($utc)
    $seconds = $offset.ToUnixTimeSeconds()
    if (($utc.Ticks % [timespan]::TicksPerSecond) -ne 0) {
        $seconds++
    }
    return [long]$seconds
}

function ConvertTo-XdrIdentityTimelineTimestampInfo {
    <#
    .SYNOPSIS
        Extracts and validates the UTC Timestamp from an identity timeline JsonElement.

    .DESCRIPTION
        Parses the Timestamp property of a Defender for Identity timeline event into UTC and
        reports whether the wire string omitted a timezone offset so output serialization can
        normalize it to explicit UTC ('Z').

    .PARAMETER Element
        The JsonElement representing a single timeline event object.

    .EXAMPLE
        $tsInfo = ConvertTo-XdrIdentityTimelineTimestampInfo -Element $eventElement
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement]$Element
    )

    if ($Element.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
        return $null
    }

    $tsProp = [System.Text.Json.JsonElement]::new()
    if (-not $Element.TryGetProperty('Timestamp', [ref]$tsProp) -or
        $tsProp.ValueKind -ne [System.Text.Json.JsonValueKind]::String) {
        return $null
    }

    $rawText = $tsProp.GetString()
    if ([string]::IsNullOrWhiteSpace($rawText)) {
        return $null
    }

    $parsed = [datetimeoffset]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    if (-not [datetimeoffset]::TryParse($rawText, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        return $null
    }

    $utc = $parsed.UtcDateTime
    $lacksOffset = $rawText.Trim() -notmatch '(?i)(Z|[+-]\d{2}:?\d{2})$'
    $normalizedUtcString = if ($lacksOffset) {
        $utc.ToString('yyyy-MM-ddTHH:mm:ss.FFFFFFFZ', [System.Globalization.CultureInfo]::InvariantCulture)
    } else {
        $null
    }

    return [PSCustomObject]@{
        UtcDateTime         = $utc
        UnixSecond          = [datetimeoffset]::new($utc).ToUnixTimeSeconds()
        LacksOffset         = $lacksOffset
        NormalizedUtcString = $normalizedUtcString
    }
}

function Get-XdrIdentityTimelineStableKey {
    <#
    .SYNOPSIS
        Computes a deterministic deduplication key for an identity timeline JsonElement.

    .DESCRIPTION
        Excludes request-volatile fields (Id, RowNumber, Description) and normalizes Timestamp to
        canonical UTC ISO-8601 so distinct events sharing EventId/Timestamp stay separate while
        volatile duplicate representations collapse cleanly.

    .PARAMETER Element
        The JsonElement representing a single identity timeline event.

    .PARAMETER TimestampUtc
        Parsed UTC DateTime for the event.

    .PARAMETER VolatileProperties
        HashSet of volatile root property names to exclude.

    .PARAMETER BufferStream
        Optional reusable MemoryStream to avoid per-event buffer allocations.

    .EXAMPLE
        $key = Get-XdrIdentityTimelineStableKey -Element $el -TimestampUtc $ts -VolatileProperties $volatileSet -BufferStream $ms
    #>
    [OutputType([string])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement]$Element,

        [Parameter(Mandatory)]
        [datetime]$TimestampUtc,

        [Parameter(Mandatory)]
        [System.Collections.Generic.HashSet[string]]$VolatileProperties,

        [Parameter()]
        [System.IO.MemoryStream]$BufferStream
    )

    $isoTimestamp = $TimestampUtc.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
    $overrides = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    $overrides.Add('Timestamp', $isoTimestamp)
    $payloadHash = Get-XdrTimelineCanonicalJsonHash `
        -Element $Element `
        -ExcludeRootProperties $VolatileProperties `
        -OverrideRootStringProperties $overrides `
        -BufferStream $BufferStream

    $idPrefix = 'NoEventId'
    $eventIdProp = [System.Text.Json.JsonElement]::new()
    if ($Element.TryGetProperty('EventId', [ref]$eventIdProp)) {
        $eventIdText = switch ($eventIdProp.ValueKind) {
            ([System.Text.Json.JsonValueKind]::String) { $eventIdProp.GetString() }
            ([System.Text.Json.JsonValueKind]::Number) { $eventIdProp.GetRawText() }
            default { $null }
        }
        if (-not [string]::IsNullOrWhiteSpace($eventIdText)) {
            $idPrefix = "EventId:$eventIdText"
        }
    }

    return "$isoTimestamp|$idPrefix|Payload:$payloadHash"
}

function Resolve-XdrIdentityTimelineUser {
    <#
    .SYNOPSIS
        Resolves an identity user selector into Defender for Identity timeline identifiers.

    .DESCRIPTION
        Handles InputObject, AadId, Upn, Sid, and RadiusUserId selectors once and returns the
        resolved user object, normalized API identifier dictionary, and display name.

    .PARAMETER SelectorName
        Selector kind: InputObject, AadId, Upn, Sid, or RadiusUserId.

    .PARAMETER SelectorValue
        Selector value supplied by the caller.

    .PARAMETER IncludeUpnHint
        Appends the UPN troubleshooting hint when resolution by Upn fails.

    .EXAMPLE
        $resolved = Resolve-XdrIdentityTimelineUser -SelectorName 'Upn' -SelectorValue 'user@contoso.com'
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [ValidateSet('InputObject', 'AadId', 'Upn', 'Sid', 'RadiusUserId')]
        [string]$SelectorName,

        [Parameter(Mandatory)]
        $SelectorValue,

        [Parameter()]
        [switch]$IncludeUpnHint
    )

    $resolvedUser = $null
    $userIdentifiers = $null
    $fallbackDisplayName = $null

    if ($SelectorName -eq 'InputObject') {
        $resolvedUser = $SelectorValue
        try {
            $userIdentifiers = ConvertTo-XdrIdentityUserIdentifiers -ResolvedUser $resolvedUser -ErrorAction Stop
        } catch {
            $err = [System.Management.Automation.ErrorRecord]::new(
                [System.ArgumentException]::new("InputObject does not contain usable identity identifiers: $($_.Exception.Message)"),
                'InvalidInputObject',
                [System.Management.Automation.ErrorCategory]::InvalidArgument,
                $SelectorValue
            )
            $PSCmdlet.ThrowTerminatingError($err)
        }
        if ($null -ne $resolvedUser.ids -and -not [string]::IsNullOrWhiteSpace([string]$resolvedUser.ids.upn)) {
            $fallbackDisplayName = [string]$resolvedUser.ids.upn
        } elseif ($null -ne $resolvedUser.ids -and -not [string]::IsNullOrWhiteSpace([string]$resolvedUser.ids.aad)) {
            $fallbackDisplayName = [string]$resolvedUser.ids.aad
        }
    } else {
        $label = switch ($SelectorName) {
            'AadId' { 'AAD ID' }
            'Upn' { 'UPN' }
            'Sid' { 'SID' }
            'RadiusUserId' { 'Radius User ID' }
        }
        try {
            $resolveParams = @{ ErrorAction = 'Stop' }
            $resolveParams[$SelectorName] = [string]$SelectorValue
            $resolvedUser = Get-XdrIdentityUser @resolveParams | Select-Object -First 1
        } catch {
            $fqid = [string]$_.FullyQualifiedErrorId
            $isNotFound = $fqid -like 'XdrIdentityUserNotFound*' -or $fqid -like '*XdrIdentityUserNotFound*'
            if ($IncludeUpnHint) {
                $hint = if ($SelectorName -eq 'Upn') {
                    ' If the Defender user URL contains aad or sid values, retry with -AadId or -Sid; sending an unresolved UPN directly can return an empty timeline.'
                } else { '' }
                throw "Failed to resolve identity by $SelectorName '$SelectorValue': $($_.Exception.Message)$hint"
            }
            if ($isNotFound) {
                $PSCmdlet.ThrowTerminatingError(
                    [System.Management.Automation.ErrorRecord]::new(
                        [System.ArgumentException]::new("Could not resolve user with ${label}: $SelectorValue"),
                        'UserNotFound',
                        [System.Management.Automation.ErrorCategory]::ObjectNotFound,
                        $SelectorValue
                    )
                )
            }
            $PSCmdlet.ThrowTerminatingError(
                [System.Management.Automation.ErrorRecord]::new(
                    [System.InvalidOperationException]::new("Failed to resolve user with $label '$SelectorValue': $($_.Exception.Message)"),
                    'UserResolveFailed',
                    [System.Management.Automation.ErrorCategory]::InvalidOperation,
                    $SelectorValue
                )
            )
        }

        if ($null -eq $resolvedUser) {
            if ($IncludeUpnHint) {
                throw "Could not resolve identity by $SelectorName '$SelectorValue'."
            }
            $PSCmdlet.ThrowTerminatingError(
                [System.Management.Automation.ErrorRecord]::new(
                    [System.ArgumentException]::new("Could not resolve user with ${label}: $SelectorValue"),
                    'UserNotFound',
                    [System.Management.Automation.ErrorCategory]::ObjectNotFound,
                    $SelectorValue
                )
            )
        }

        $userIdentifiers = ConvertTo-XdrIdentityUserIdentifiers -ResolvedUser $resolvedUser
        $fallbackDisplayName = [string]$SelectorValue
    }

    if ($null -eq $userIdentifiers -or $userIdentifiers.Count -eq 0) {
        throw 'The resolved identity did not contain identifiers usable by the timeline API.'
    }

    $displayName = if (-not [string]::IsNullOrWhiteSpace([string]$resolvedUser.displayName)) {
        [string]$resolvedUser.displayName
    } elseif (-not [string]::IsNullOrWhiteSpace($fallbackDisplayName)) {
        $fallbackDisplayName
    } else {
        'UnknownUser'
    }

    return [PSCustomObject]@{
        ResolvedUser    = $resolvedUser
        UserIdentifiers = $userIdentifiers
        DisplayName     = $displayName
    }
}

function Get-XdrIdentityTimelineWorkerFunctionName {
    <#
    .SYNOPSIS
        Returns the ordered list of helper function names required inside identity timeline worker runspaces.

    .EXAMPLE
        $names = @(Get-XdrIdentityTimelineWorkerFunctionName)
    #>
    [OutputType([string])]
    [CmdletBinding()]
    param ()

    $names = @(
        'New-XdrTimelineHttpClient',
        'Wait-XdrTimelineDelay',
        'Invoke-XdrTimelineJsonPost',
        'Write-XdrTimelineCanonicalJsonElement',
        'Get-XdrTimelineCanonicalJsonHash',
        'Write-XdrTimelineJsonElementLine',
        'Open-XdrTimelinePrivatePartialFile',
        'Close-XdrTimelinePrivatePartialFile',
        'Test-XdrTimelineRegularSidecar',
        'Get-XdrIdentityTimelineCeilingUnixSecond',
        'ConvertTo-XdrIdentityTimelineTimestampInfo',
        'Get-XdrIdentityTimelineStableKey',
        'Invoke-XdrIdentityTimelineChunk'
    )
    foreach ($name in $names) {
        $name
    }
}

function Invoke-XdrIdentityTimelineChunk {
    <#
    .SYNOPSIS
        Downloads, validates, and streams one bounded Defender for Identity timeline chunk to NDJSON.

    .DESCRIPTION
        Streams pages through HttpClient + System.Text.Json.JsonDocument directly into an owner-only
        partial NDJSON file wrapped in an in-flight SHA-256 CryptoStream. Enforces exclusive API
        bounds, descending timestamp ordering, exact tied-second boundary replay verification, and
        optional page-size widening + 1,000-row density probing for Get-XdrIdentityUserTimeline.

    .PARAMETER Chunk
        Chunk descriptor containing Index, FromDate, ToDate, and FileName.

    .PARAMETER SharedParameters
        Shared run configuration (BaseUrl, UserIdentifiers, PageSize, MaxRetries, RetryDelaySeconds,
        RequestTimeoutSeconds, PartsPath, CookieData, HeadersData, optional HttpClient,
        optional CancellationToken, optional EventType, optional StrictErrorsObject,
        optional AllowPageSizeWideningAndProbe).

    .PARAMETER StatusMap
        Thread-safe ConcurrentDictionary updated with live per-chunk progress.

    .EXAMPLE
        $result = Invoke-XdrIdentityTimelineChunk -Chunk $chunk -SharedParameters $shared -StatusMap $statusMap
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        $Chunk,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$SharedParameters,

        [Parameter(Mandatory)]
        [System.Collections.Concurrent.ConcurrentDictionary[int, object]]$StatusMap
    )

    $chunkIndex = [int]$Chunk.Index
    $chunkFromDate = ([datetime]$Chunk.FromDate).ToUniversalTime()
    $chunkToDate = ([datetime]$Chunk.ToDate).ToUniversalTime()
    $filePath = Join-Path ([string]$SharedParameters.PartsPath) ([string]$Chunk.FileName)
    $partialPath = "$filePath.partial"
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

    $eventCount = 0L
    $pageCount = 0
    $retryCount = 0
    $rewindCount = 0
    $missingTimestampCount = 0L
    $boundaryTimestampCount = 0L
    $duplicateRepresentationCount = 0L
    $failureClass = 'Protocol'
    $lastCommittedTimestamp = $null

    $strictErrorsObject = if ($SharedParameters.Contains('StrictErrorsObject')) { [bool]$SharedParameters.StrictErrorsObject } else { $true }
    $allowWideningAndProbe = if ($SharedParameters.Contains('AllowPageSizeWideningAndProbe')) { [bool]$SharedParameters.AllowPageSizeWideningAndProbe } else { $false }
    $basePageSize = [int]$SharedParameters.PageSize
    $maxRetries = [int]$SharedParameters.MaxRetries
    $retryDelaySeconds = if ($SharedParameters.Contains('RetryDelaySeconds') -and $null -ne $SharedParameters.RetryDelaySeconds) { [double]$SharedParameters.RetryDelaySeconds } else { 1.0 }
    $maxBackoffSeconds = if ($SharedParameters.Contains('MaxBackoffSeconds') -and $null -ne $SharedParameters.MaxBackoffSeconds) { [double]$SharedParameters.MaxBackoffSeconds } else { 30.0 }
    $requestTimeoutSeconds = [int]$SharedParameters.RequestTimeoutSeconds
    $cancellationToken = if ($SharedParameters.Contains('CancellationToken') -and $null -ne $SharedParameters.CancellationToken) {
        [System.Threading.CancellationToken]$SharedParameters.CancellationToken
    } else {
        [System.Threading.CancellationToken]::None
    }
    $eventTypeFilter = if ($SharedParameters.Contains('EventType') -and $null -ne $SharedParameters.EventType -and @($SharedParameters.EventType).Count -gt 0) {
        @($SharedParameters.EventType)
    } else {
        $null
    }

    $volatileProperties = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($name in @('Id', 'RowNumber', 'Description')) { [void]$volatileProperties.Add($name) }

    $ownsClient = -not ($SharedParameters.Contains('HttpClient') -and $null -ne $SharedParameters.HttpClient)
    $httpClient = if ($ownsClient) {
        $customHandler = if ($SharedParameters.Contains('MessageHandler')) { $SharedParameters.MessageHandler } else { $null }
        New-XdrTimelineHttpClient -CookieData $SharedParameters.CookieData -MessageHandler $customHandler
    } else {
        [System.Net.Http.HttpClient]$SharedParameters.HttpClient
    }

    $writerContext = $null
    $createdPartial = $false
    $partialOwnershipLost = $false
    $entryAtRisk = $null
    $finalized = $null
    $published = $false
    $errorText = $null
    $ownershipError = "Chunk $chunkIndex encountered a part ownership collision. Preserve the parts directory and choose another Path."
    $keyBuffer = [System.IO.MemoryStream]::new(4096)
    $lineBuffer = [System.IO.MemoryStream]::new(8192)
    try {
        $entryAtRisk = $partialPath
        $writerContext = Open-XdrTimelinePrivatePartialFile -PartialPath $partialPath -RequireExclusive
        $createdPartial = $true
        $entryAtRisk = $null
        $requestFromUnix = (Get-XdrIdentityTimelineCeilingUnixSecond -Value $chunkFromDate) - 1L
        $requestToUnix = Get-XdrIdentityTimelineCeilingUnixSecond -Value $chunkToDate
        $uri = "$($SharedParameters.BaseUrl)/apiproxy/mdi/identity/userapiservice/timeline/mtp"

        $observedBoundaryKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        $requestPageSize = $basePageSize
        $probeSecond = $null
        $pendingPageRecords = $null

        while ($true) {
            $requestCount = if ($null -ne $probeSecond) { 1 } else { $requestPageSize }
            $requestSkip = if ($null -ne $probeSecond) { $requestPageSize } else { 0 }

            $filters = @{
                Timeframe = @{
                    between = @($requestFromUnix, $requestToUnix)
                }
            }
            if ($null -ne $eventTypeFilter) {
                $filters['Type'] = @{
                    Eq = @($eventTypeFilter)
                }
            }
            $requestBody = @{
                count           = $requestCount
                skip            = $requestSkip
                userIdentifiers = $SharedParameters.UserIdentifiers
                filters         = $filters
            }
            $requestBodyJson = $requestBody | ConvertTo-Json -Depth 20 -Compress

            $fetchResult = $null
            try {
                $fetchResult = Invoke-XdrTimelineJsonPost `
                    -Uri $uri `
                    -HttpClient $httpClient `
                    -Headers $SharedParameters.HeadersData `
                    -RequestBodyJson $requestBodyJson `
                    -ChunkIndex $chunkIndex `
                    -TimelineName 'identity timeline' `
                    -MaxRetries $maxRetries `
                    -RetryDelaySeconds $retryDelaySeconds `
                    -MaxBackoffSeconds $maxBackoffSeconds `
                    -RequestTimeoutSeconds $requestTimeoutSeconds `
                    -MaxJsonDepth 100 `
                    -StatusMap $StatusMap `
                    -CancellationToken $cancellationToken
            } catch {
                $msg = $_.Exception.Message
                if ($msg -match '^(Authentication|TransientHttp|PermanentHttp|Protocol|PartialResponse|Transport|Cancelled)\|(\d+)\|(.*)$') {
                    $failureClass = $Matches[1]
                    $retryCount += [int]$Matches[2]
                    throw $Matches[3]
                }
                throw
            }

            $retryCount += [int]$fetchResult.RetryCount
            $jsonDoc = $fetchResult.Document
            try {
                $root = $jsonDoc.RootElement
                if ($root.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
                    $failureClass = 'PartialResponse'
                    throw "Chunk $chunkIndex received a non-object identity timeline response."
                }

                $envelope = [System.Collections.Generic.Dictionary[string, System.Text.Json.JsonElement]]::new([System.StringComparer]::Ordinal)
                foreach ($property in $root.EnumerateObject()) {
                    if (-not $envelope.TryAdd($property.Name, $property.Value)) {
                        $failureClass = 'PartialResponse'
                        throw "Chunk $chunkIndex received a timeline response with a duplicate envelope property."
                    }
                }
                foreach ($requiredProperty in 'count', 'data', 'errors') {
                    if (-not $envelope.ContainsKey($requiredProperty)) {
                        $failureClass = 'PartialResponse'
                        throw "Chunk $chunkIndex received a timeline response without '$requiredProperty'."
                    }
                }
                $countEl = $envelope['count']
                $dataEl = $envelope['data']
                $errorsEl = $envelope['errors']

                # Validate errors field according to strictness contract.
                if ($strictErrorsObject) {
                    if ($errorsEl.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
                        $failureClass = 'PartialResponse'
                        throw "Chunk $chunkIndex received malformed or nonempty service errors."
                    }
                    $hasAnyErrorProp = $false
                    foreach ($ep in $errorsEl.EnumerateObject()) {
                        $null = $ep
                        $hasAnyErrorProp = $true
                        break
                    }
                    if ($hasAnyErrorProp) {
                        $failureClass = 'PartialResponse'
                        throw "Chunk $chunkIndex received malformed or nonempty service errors."
                    }
                } else {
                    $hasErrors = switch ($errorsEl.ValueKind) {
                        ([System.Text.Json.JsonValueKind]::Null) { $false }
                        ([System.Text.Json.JsonValueKind]::String) { -not [string]::IsNullOrWhiteSpace($errorsEl.GetString()) }
                        ([System.Text.Json.JsonValueKind]::Array) { $errorsEl.GetArrayLength() -gt 0 }
                        ([System.Text.Json.JsonValueKind]::Object) {
                            $anyProp = $false
                            foreach ($ep in $errorsEl.EnumerateObject()) { $null = $ep; $anyProp = $true; break }
                            $anyProp
                        }
                        default { $true }
                    }
                    if ($hasErrors) {
                        $failureClass = 'PartialResponse'
                        throw "Chunk $chunkIndex received malformed or nonempty service errors."
                    }
                }

                # Validate count and data array strictly (no floats, booleans, or strings).
                [long]$reportedCount = 0L
                if ($countEl.ValueKind -ne [System.Text.Json.JsonValueKind]::Number -or
                    -not $countEl.TryGetInt64([ref]$reportedCount) -or
                    $dataEl.ValueKind -ne [System.Text.Json.JsonValueKind]::Array) {
                    $failureClass = 'PartialResponse'
                    throw "Chunk $chunkIndex requires an integer count and a data array."
                }

                $rawDataLength = $dataEl.GetArrayLength()
                if ($reportedCount -ne $rawDataLength) {
                    $failureClass = 'PartialResponse'
                    throw "Chunk $chunkIndex received count=$reportedCount but data contained $rawDataLength event(s)."
                }
                if ($rawDataLength -gt $requestCount) {
                    $failureClass = 'PartialResponse'
                    throw "Chunk $chunkIndex received $rawDataLength events for a requested page size of $requestCount."
                }

                $pageCount++
                $requestFromDate = [datetimeoffset]::FromUnixTimeSeconds($requestFromUnix).UtcDateTime
                $requestToDate = [datetimeoffset]::FromUnixTimeSeconds($requestToUnix).UtcDateTime
                $previousTimestamp = $null
                $pageRows = [System.Collections.Generic.List[object]]::new($rawDataLength)
                $pageKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                $pageNewestTimestamp = $null
                $pageOldestTimestamp = $null
                $pageNewestUnixSecond = $null
                $pageOldestUnixSecond = $null

                foreach ($eventEl in $dataEl.EnumerateArray()) {
                    $tsInfo = ConvertTo-XdrIdentityTimelineTimestampInfo -Element $eventEl
                    if ($null -eq $tsInfo) {
                        $missingTimestampCount++
                        throw "Chunk $chunkIndex received an event without a parseable Timestamp."
                    }
                    $timestamp = $tsInfo.UtcDateTime
                    # The portal may echo its exact lower bound. Accept that echo only
                    # as padding below the logical interval; retain every raw paging check.
                    if ($timestamp -lt $requestFromDate -or $timestamp -ge $requestToDate -or
                        ($timestamp -eq $requestFromDate -and $timestamp -ge $chunkFromDate)) {
                        throw "Chunk $chunkIndex received an event outside the API's exclusive interval: $($timestamp.ToString('o'))."
                    }
                    if ($null -ne $previousTimestamp -and $timestamp -gt $previousTimestamp) {
                        throw "Chunk $chunkIndex received events outside descending timestamp order."
                    }
                    $previousTimestamp = $timestamp
                    $timestampUnixSecond = $tsInfo.UnixSecond
                    if ($null -eq $pageNewestTimestamp) {
                        $pageNewestTimestamp = $timestamp
                        $pageNewestUnixSecond = $timestampUnixSecond
                    }
                    $pageOldestTimestamp = $timestamp
                    $pageOldestUnixSecond = $timestampUnixSecond
                    if ($timestamp -eq $chunkFromDate -or $timestamp -eq $chunkToDate) {
                        $boundaryTimestampCount++
                    }

                    $eventKey = Get-XdrIdentityTimelineStableKey `
                        -Element $eventEl `
                        -TimestampUtc $timestamp `
                        -VolatileProperties $volatileProperties `
                        -BufferStream $keyBuffer
                    if (-not $pageKeys.Add($eventKey)) {
                        $duplicateRepresentationCount++
                        continue
                    }

                    $pageRows.Add([PSCustomObject]@{
                        Element             = $eventEl
                        Timestamp           = $timestamp
                        UnixSecond          = $timestampUnixSecond
                        Key                 = $eventKey
                        LacksOffset         = $tsInfo.LacksOffset
                        NormalizedUtcString = $tsInfo.NormalizedUtcString
                    })
                }

                # Handle 1,000-row density probe response (Get-XdrIdentityUserTimeline path).
                if ($null -ne $probeSecond) {
                    if ($null -ne $pageNewestUnixSecond -and $pageNewestUnixSecond -gt $probeSecond) {
                        throw "Chunk $chunkIndex : Timeline order changed while checking the tied timestamp second."
                    }
                    $probeBelowWindow = $null -ne $pageOldestTimestamp -and $pageOldestTimestamp -lt $chunkFromDate
                    if ($null -ne $pageNewestUnixSecond -and $pageNewestUnixSecond -eq $probeSecond -and -not $probeBelowWindow) {
                        $failureClass = 'UnpageableBoundary'
                        throw "Chunk $chunkIndex : UnpageableBoundary - more than 1000 rows occupy one API timestamp second."
                    }

                    foreach ($pendingRec in $pendingPageRecords) {
                        if ($null -ne $lastCommittedTimestamp -and $pendingRec.Timestamp -gt $lastCommittedTimestamp) {
                            throw "Chunk $chunkIndex received overlapping keyset pages outside descending timestamp order."
                        }
                        $lastCommittedTimestamp = $pendingRec.Timestamp
                        if ($pendingRec.Timestamp -lt $chunkFromDate -or $pendingRec.Timestamp -ge $chunkToDate) {
                            continue
                        }
                        $writerContext.CryptoStream.Write($pendingRec.LineBytes, 0, $pendingRec.LineBytes.Length)
                        $writerContext.BytesWritten += $pendingRec.LineBytes.Length
                        $eventCount++
                    }
                    $writerContext.FileStream.Flush()

                    $StatusMap[$chunkIndex] = [PSCustomObject]@{
                        Pages      = $pageCount
                        Events     = $eventCount
                        Bytes      = $writerContext.BytesWritten
                        Rewinds    = $rewindCount
                        UpdatedUtc = [datetime]::UtcNow
                    }

                    if ($rawDataLength -eq 0 -or $probeBelowWindow) {
                        break
                    }

                    $requestToUnix = $probeSecond
                    $probeSecond = $null
                    $pendingPageRecords = $null
                    $observedBoundaryKeys.Clear()
                    foreach ($row in $pageRows) {
                        if ($row.Timestamp -ge $chunkFromDate -and $row.Timestamp -lt $chunkToDate) {
                            [void]$observedBoundaryKeys.Add($row.Key)
                        }
                    }
                    $requestPageSize = $basePageSize
                    $rewindCount++
                    continue
                }

                $pageIsFull = $rawDataLength -eq $requestCount
                $reachedLowerBound = $allowWideningAndProbe -and $null -ne $pageOldestTimestamp -and $pageOldestTimestamp -lt $chunkFromDate
                $willWiden = $allowWideningAndProbe -and $pageIsFull -and -not $reachedLowerBound -and
                    $pageNewestUnixSecond -eq $pageOldestUnixSecond -and $requestPageSize -lt 1000

                if ($willWiden) {
                    foreach ($row in $pageRows) {
                        if ($row.Timestamp -ge $chunkFromDate -and $row.Timestamp -lt $chunkToDate) {
                            [void]$observedBoundaryKeys.Add($row.Key)
                        }
                    }
                    $requestPageSize = [math]::Min(1000, 2 * $requestPageSize)
                    continue
                }

                if (-not $allowWideningAndProbe -and $pageIsFull -and $pageNewestUnixSecond -eq $pageOldestUnixSecond) {
                    $failureClass = 'UnpageableBoundary'
                    throw "Chunk $chunkIndex cannot prove completeness because one API timestamp second filled a complete $basePageSize-row page at $($pageOldestTimestamp.ToString('o'))."
                }

                # A replay must include every logical event already observed at the withheld second.
                if (-not $observedBoundaryKeys.IsSubsetOf($pageKeys)) {
                    $failureClass = 'PartialResponse'
                    throw "Chunk $chunkIndex : Timeline replay lost rows already observed at its boundary."
                }
                $observedBoundaryKeys.Clear()

                if ($allowWideningAndProbe -and $pageIsFull -and -not $reachedLowerBound -and $pageNewestUnixSecond -eq $pageOldestUnixSecond) {
                    # At PageSize=1000 filled by one second, buffer serialized lines and issue count=1, skip=1000 probe.
                    $pendingPageRecords = [System.Collections.Generic.List[object]]::new($pageRows.Count)
                    foreach ($row in $pageRows) {
                        $tempMem = [System.IO.MemoryStream]::new()
                        try {
                            $overrideName = if ($row.LacksOffset) { 'Timestamp' } else { $null }
                            $null = Write-XdrTimelineJsonElementLine `
                                -Element $row.Element `
                                -DestinationStream $tempMem `
                                -OverrideRootPropertyName $overrideName `
                                -OverrideRootPropertyValue $row.NormalizedUtcString `
                                -BufferStream $lineBuffer
                            $pendingPageRecords.Add([PSCustomObject]@{
                                Timestamp = $row.Timestamp
                                LineBytes = $tempMem.ToArray()
                            })
                        } finally {
                            $tempMem.Dispose()
                        }
                    }
                    $probeSecond = $pageOldestUnixSecond
                    continue
                }

                foreach ($row in $pageRows) {
                    if ($pageIsFull -and -not $reachedLowerBound -and $row.UnixSecond -eq $pageOldestUnixSecond) {
                        if ($row.Timestamp -ge $chunkFromDate -and $row.Timestamp -lt $chunkToDate) {
                            [void]$observedBoundaryKeys.Add($row.Key)
                        }
                        continue
                    }
                    if ($null -ne $lastCommittedTimestamp -and $row.Timestamp -gt $lastCommittedTimestamp) {
                        throw "Chunk $chunkIndex received overlapping keyset pages outside descending timestamp order."
                    }
                    $lastCommittedTimestamp = $row.Timestamp
                    if ($row.Timestamp -lt $chunkFromDate -or $row.Timestamp -ge $chunkToDate) {
                        continue
                    }

                    $overrideName = if ($row.LacksOffset) { 'Timestamp' } else { $null }
                    $written = Write-XdrTimelineJsonElementLine `
                        -Element $row.Element `
                        -DestinationStream $writerContext.CryptoStream `
                        -OverrideRootPropertyName $overrideName `
                        -OverrideRootPropertyValue $row.NormalizedUtcString `
                        -BufferStream $lineBuffer
                    $writerContext.BytesWritten += $written
                    $eventCount++
                }
                $writerContext.FileStream.Flush()

                $StatusMap[$chunkIndex] = [PSCustomObject]@{
                    Pages      = $pageCount
                    Events     = $eventCount
                    Bytes      = $writerContext.BytesWritten
                    Rewinds    = $rewindCount
                    UpdatedUtc = [datetime]::UtcNow
                }

                if (-not $pageIsFull -or $reachedLowerBound) {
                    break
                }

                $nextRequestToUnix = $pageOldestUnixSecond + 1L
                if ($nextRequestToUnix -ge $requestToUnix) {
                    $failureClass = 'UnpageableBoundary'
                    throw "Chunk $chunkIndex cannot advance beyond timestamp $($pageOldestTimestamp.ToString('o'))."
                }
                $requestToUnix = $nextRequestToUnix
                $requestPageSize = $basePageSize
                $rewindCount++
            } finally {
                if ($null -ne $jsonDoc) {
                    $jsonDoc.Dispose()
                }
            }
        }

        $finalized = Close-XdrTimelinePrivatePartialFile -WriterContext $writerContext -Finalize
        $writerContext = $null
        $partialOwnershipLost = $true
        $partialOwned = (Test-XdrTimelineRegularSidecar -FilePath $partialPath) -and
            ([System.IO.FileInfo]::new($partialPath).Length -eq $finalized.FileBytes) -and
            ((Get-FileHash -LiteralPath $partialPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -eq $finalized.FileSha256)
        if (-not $partialOwned) {
            throw $ownershipError
        }
        $partialOwnershipLost = $false
        $entryAtRisk = $filePath
        [System.IO.File]::Move($partialPath, $filePath, $false)
        $createdPartial = $false
        $published = $true
    } catch {
        if ($entryAtRisk) {
            $cause = $_.Exception.GetBaseException()
            # A conflicting entry can disappear before it can be inspected.
            # Preserve the collision reported by POSIX or Win32 in that case.
            $alreadyExists = $cause -is [System.IO.IOException] -and ($cause.HResult -band 0xffff) -in @(17, 80, 183)
            try { $occupied = Test-XdrTimelineRegularSidecar -FilePath $entryAtRisk }
            catch { $occupied = $true }
            if ($alreadyExists -or $occupied) { $failureClass = 'OwnershipCollision' }
        }
        $errorText = $_.Exception.Message
    } finally {
        try {
            if ($createdPartial -and -not $partialOwnershipLost) {
                try {
                    if ($null -ne $writerContext) {
                        $finalized = Close-XdrTimelinePrivatePartialFile -WriterContext $writerContext -Finalize
                        $writerContext = $null
                    }
                    $partialOwned = (Test-XdrTimelineRegularSidecar -FilePath $partialPath) -and
                        ([System.IO.FileInfo]::new($partialPath).Length -eq $finalized.FileBytes) -and
                        ((Get-FileHash -LiteralPath $partialPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -eq $finalized.FileSha256)
                    if ($partialOwned) {
                        [System.IO.File]::Delete($partialPath)
                    } else {
                        $partialOwnershipLost = $true
                    }
                } catch {
                    $partialOwnershipLost = $true
                }
            } elseif ($null -ne $writerContext) {
                Close-XdrTimelinePrivatePartialFile -WriterContext $writerContext
                $writerContext = $null
            }
        } finally {
            if ($null -ne $keyBuffer) { $keyBuffer.Dispose() }
            if ($null -ne $lineBuffer) { $lineBuffer.Dispose() }
            if ($ownsClient -and $null -ne $httpClient) { $httpClient.Dispose() }
            [void]$StatusMap.TryRemove($chunkIndex, [ref]$null)
            $stopwatch.Stop()
        }
    }

    if ($partialOwnershipLost) { $failureClass = 'OwnershipCollision' }
    if ($failureClass -eq 'OwnershipCollision') { $errorText = $ownershipError }
    return [PSCustomObject]@{
        Success                      = $published
        ChunkIndex                   = $chunkIndex
        FromDate                     = $chunkFromDate
        ToDate                       = $chunkToDate
        FilePath                     = $filePath
        FileSha256                   = if ($published) { $finalized.FileSha256 } else { $null }
        FileBytes                    = if ($published) { $finalized.FileBytes } else { 0L }
        EventCount                   = $eventCount
        PageCount                    = $pageCount
        RetryCount                   = $retryCount
        RewindCount                  = $rewindCount
        MissingTimestampCount        = $missingTimestampCount
        BoundaryTimestampCount       = $boundaryTimestampCount
        DuplicateRepresentationCount = $duplicateRepresentationCount
        ElapsedSeconds               = [math]::Round($stopwatch.Elapsed.TotalSeconds, 3)
        Error                        = if ($published) { $null } else { $errorText }
        FailureClass                 = if ($published) { $null } else { $failureClass }
    }
}

function New-XdrIdentityTimelineExportWorker {
    <#
    .SYNOPSIS
        Creates the identity timeline chunk worker scriptblock backed by Invoke-XdrIdentityTimelineChunk.

    .DESCRIPTION
        Returns a lightweight scriptblock delegating to Invoke-XdrIdentityTimelineChunk so both
        Export-XdrIdentityUserTimeline and Get-XdrIdentityUserTimeline share one streaming worker
        engine while preserving testability of the coordinator.

    .EXAMPLE
        $worker = New-XdrIdentityTimelineExportWorker
    #>
    [OutputType([scriptblock])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Private factory that only returns a worker scriptblock.')]
    [CmdletBinding()]
    param ()

    return {
        param($chunk, $sharedParameters, $statusMap)
        Invoke-XdrIdentityTimelineChunk -Chunk $chunk -SharedParameters $sharedParameters -StatusMap $statusMap
    }
}
