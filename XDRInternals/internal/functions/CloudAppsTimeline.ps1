function Read-XdrCloudAppsActivityPartFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.IO.FileInfo]$File,

        [Parameter()]
        [switch]$AllowPartial
    )

    $lineNumber = 0
    try {
        foreach ($line in [System.IO.File]::ReadLines($File.FullName)) {
            $lineNumber++
            if ([string]::IsNullOrWhiteSpace($line)) { continue }

            ConvertFrom-Json -InputObject $line -AsHashtable -Depth 100 -ErrorAction Stop
        }
    }
    catch {
        if ($AllowPartial) {
            Write-Warning "Skipping unreadable Cloud Apps activity part '$($File.Name)' at line $lineNumber`: $($_.Exception.Message)"
            return
        }

        throw
    }
}

function Get-XdrCloudAppsObjectValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$InputObject,

        [Parameter(Mandatory)]
        [string[]]$Name
    )

    foreach ($currentName in $Name) {
        if ($InputObject -is [System.Collections.IDictionary]) {
            if ($InputObject.Contains($currentName)) {
                return $InputObject[$currentName]
            }

            foreach ($key in $InputObject.psbase.Keys) {
                if ([string]$key -ceq $currentName) {
                    return $InputObject[$key]
                }
            }

            foreach ($key in $InputObject.psbase.Keys) {
                if ([string]$key -ieq $currentName) {
                    return $InputObject[$key]
                }
            }
        }
        elseif ($InputObject.PSObject.Properties[$currentName]) {
            return $InputObject.$currentName
        }
    }

    return $null
}

function Get-XdrCloudAppsActivityEventTime {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Activity
    )

    foreach ($name in @('timestamp', 'date')) {
        $value = Get-XdrCloudAppsObjectValue -InputObject $Activity -Name $name
        if ($null -eq $value) { continue }
        if ($value -is [datetime] -or $value -is [datetimeoffset]) { $value = $value.ToString('o') }
        $number = 0L
        if ([long]::TryParse([string]$value, [ref]$number)) {
            try {
                if ([math]::Abs($number) -gt 9999999999L) {
                    return [datetimeoffset]::FromUnixTimeMilliseconds($number).UtcDateTime
                }
                return [datetimeoffset]::FromUnixTimeSeconds($number).UtcDateTime
            }
            catch { continue }
        }
        $parsed = [datetimeoffset]::MinValue
        $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
        if ([datetimeoffset]::TryParse([string]$value, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
            return $parsed.UtcDateTime
        }
    }

    return $null
}


function Get-XdrCloudAppsActivityStableKey {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement]$Element,

        [System.IO.MemoryStream]$BufferStream
    )

    Get-XdrTimelineCanonicalJsonHash -Element $Element -BufferStream $BufferStream
}

function Test-XdrCloudAppsTimelineReplayLoss {
    [CmdletBinding()]
    [OutputType([bool])]
    param($Result)

    return $Result.FailureClass -eq 'UnpageableBoundary' -and
        $Result.Error -like '*lost previously observed activities during pagination replay*'
}

function Test-XdrCloudAppsTimelinePartialOwnership {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string]$FilePath,

        [Parameter(Mandatory)]
        [PSCustomObject]$Finalized
    )

    if (-not (Test-XdrTimelineRegularSidecar -FilePath $FilePath)) { return $false }
    if ([IO.FileInfo]::new($FilePath).Length -ne $Finalized.FileBytes) { return $false }
    return (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256 -ErrorAction Stop).Hash -eq $Finalized.FileSha256
}

function Get-XdrCloudAppsTimelineWorkerFunctionName {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    'Wait-XdrTimelineDelay'
    'Invoke-XdrTimelineJsonPost'
    'Write-XdrTimelineJsonElementLine'
    'Write-XdrTimelineCanonicalJsonElement'
    'Get-XdrTimelineCanonicalJsonHash'
    'Test-XdrCloudAppsTimelineReplayLoss'
    'Open-XdrTimelinePrivatePartialFile'
    'Close-XdrTimelinePrivatePartialFile'
    'Test-XdrTimelineRegularSidecar'
    'Test-XdrCloudAppsTimelinePartialOwnership'
    'Get-XdrCloudAppsActivityStableKey'
    'Invoke-XdrCloudAppsTimelineChunk'
}

function Invoke-XdrCloudAppsTimelineChunk {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        $Chunk,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$SharedParameters,

        [Parameter(Mandatory)]
        [System.Collections.Concurrent.ConcurrentDictionary[int, object]]$StatusMap,

        [Parameter()]
        [System.Threading.CancellationToken]$CancellationToken = [System.Threading.CancellationToken]::None
    )
    $chunkIndex = [int]$chunk.Index
    $chunkFromDate = ([datetime]$chunk.FromDate).ToUniversalTime()
    $chunkToDate = ([datetime]$chunk.ToDate).ToUniversalTime()
    $filePath = Join-Path $sharedParameters.PartsPath ([string]$chunk.FileName)
    $partialPath = "$filePath.partial"
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    $eventCount = 0L
    $pageCount = 0
    $rewindCount = 0
    $missingTimestampCount = 0L
    $boundaryTimestampCount = 0L
    $duplicateRepresentationCount = 0L
    $expectedEventCount = 0L
    $countIsLowerBound = $false
    $state = @{
        RetryCount  = 0
        FailureClass = 'Protocol'
    }

    $documents = @{}
    $writerContext = $null
    $createdPartial = $false
    $partialOwnershipLost = $false
    $entryAtRisk = $null
    $finalized = $null
    $published = $false
    $errorText = $null
    $ownershipError = "Chunk $chunkIndex encountered a part ownership collision. Preserve the parts directory and choose another Path."
    $buffer = $null
    $resolvedCancellationToken = if ($PSBoundParameters.ContainsKey('CancellationToken')) {
        $CancellationToken
    }
    elseif ($null -ne $sharedParameters.CancellationTokenSource) {
        $sharedParameters.CancellationTokenSource.Token
    }
    elseif ($sharedParameters.Contains('CancellationToken') -and $null -ne $sharedParameters.CancellationToken) {
        [System.Threading.CancellationToken]$sharedParameters.CancellationToken
    }
    else {
        [System.Threading.CancellationToken]::None
    }
    $cancellationToken = $resolvedCancellationToken

    $getJsonValue = {
        param([System.Text.Json.JsonElement]$Element, [string]$Name)

        $value = [System.Text.Json.JsonElement]::new()
        if ($Element.TryGetProperty($Name, [ref]$value)) { return $value }
        foreach ($property in $Element.EnumerateObject()) {
            if ($property.Name -ieq $Name) { return $property.Value }
        }
        return $value
    }

    $getCeilingUnixMillisecond = {
        param([datetime]$Value)

        $utc = $Value.ToUniversalTime()
        $offset = [datetimeoffset]::new($utc)
        $milliseconds = $offset.ToUnixTimeMilliseconds()
        if (($utc.Ticks % [timespan]::TicksPerMillisecond) -ne 0) { $milliseconds++ }
        return [long]$milliseconds
    }

    $parseTimeValue = {
        param($Value)

        if ($Value -is [System.Text.Json.JsonElement]) {
            switch ($Value.ValueKind) {
                String { $Value = $Value.GetString() }
                Number { $Value = $Value.GetRawText() }
                Null { return $null }
                Undefined { return $null }
                default {
                    $state.FailureClass = 'PartialResponse'
                    throw "Chunk $chunkIndex received an invalid timestamp."
                }
            }
        }
        if ($Value -is [datetime] -or $Value -is [datetimeoffset]) { $Value = $Value.ToString('o') }
        if ($null -ne $Value -and -not [string]::IsNullOrWhiteSpace([string]$Value)) {
            $numericTimestamp = 0L
            if ([long]::TryParse([string]$Value, [ref]$numericTimestamp)) {
                try {
                    if ([math]::Abs($numericTimestamp) -gt 9999999999L) {
                        return [datetimeoffset]::FromUnixTimeMilliseconds($numericTimestamp)
                    }
                    return [datetimeoffset]::FromUnixTimeSeconds($numericTimestamp)
                }
                catch { return $null }
            }
            $parsed = [datetimeoffset]::MinValue
            $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
            if ([datetimeoffset]::TryParse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
                return $parsed
            }
        }
        return $null
    }

    $parseTimestamp = {
        param($Activity)

        $timestamp = & $parseTimeValue (& $getJsonValue $Activity 'timestamp')
        if ($null -ne $timestamp) { return $timestamp }
        return & $parseTimeValue (& $getJsonValue $Activity 'date')
    }

    $registerDenseActivity = {
        param($Activity, [string]$PayloadKey)

        $activityId = $null
        foreach ($idName in @('_id', 'id', 'recordId')) {
            $candidateId = & $getJsonValue $activity $idName
            if ($candidateId.ValueKind -in @('String', 'Number') -and -not [string]::IsNullOrWhiteSpace([string]$candidateId)) {
                $activityId = [string]$candidateId
                break
            }
        }
        if ($null -eq $activityId) {
            $state.FailureClass = 'UnpageableBoundary'
            throw "Chunk $chunkIndex received an archived dense timestamp activity without a stable identifier."
        }

        if ($densePayloadKeyById.ContainsKey($activityId) -and
            [string]$densePayloadKeyById[$activityId] -ne [string]$PayloadKey) {
            $state.FailureClass = 'UnpageableBoundary'
            throw "Chunk $chunkIndex received different archived dense-timestamp payloads for one stable activity identifier."
        }
        $densePayloadKeyById[$activityId] = $PayloadKey

        return $activityId
    }

    $invokeRequest = {
        param([string]$Uri, [hashtable]$Body)

        $slot = if ($Body.ContainsKey('sortField')) { $Body.sortField } else { 'count' }
        if ($documents.ContainsKey($slot)) {
            $documents[$slot].Dispose()
            $documents.Remove($slot)
        }
        $state.FailureClass = 'Protocol'
        try {
            $reply = Invoke-XdrTimelineJsonPost -Uri $Uri -HttpClient $sharedParameters.HttpClient `
                -Headers $sharedParameters.HeadersData -RequestBodyJson (ConvertTo-Json -InputObject $Body -Depth 20 -Compress -WarningAction Stop) `
                -ChunkIndex $chunkIndex -TimelineName 'Cloud Apps' -MaxRetries $sharedParameters.MaxRetries `
                -RetryDelaySeconds $sharedParameters.RetryDelaySeconds -MaxBackoffSeconds 300 `
                -RequestTimeoutSeconds $sharedParameters.RequestTimeoutSeconds -StatusMap $statusMap -CancellationToken $cancellationToken -SuppressResponseDetails
        }
        catch {
            if ($_.Exception.Message -match '^(Authentication|TransientHttp|PermanentHttp|Protocol|PartialResponse|Transport|Cancelled)\|(\d+)\|') {
                $state.FailureClass = $Matches[1]
                $state.RetryCount += [int]$Matches[2]
                if ($state.FailureClass -eq 'Authentication') {
                    if ($null -ne $sharedParameters.AuthenticationErrors) { $sharedParameters.AuthenticationErrors.Enqueue($_.Exception.Message) }
                    if ($null -ne $sharedParameters.CancellationTokenSource) { $sharedParameters.CancellationTokenSource.Cancel() }
                }
            }
            throw
        }
        $documents[$slot] = $reply.Document
        $state.RetryCount += $reply.RetryCount
        $root = $reply.Document.RootElement
        $state.FailureClass = 'PartialResponse'
        if ($root.ValueKind -ne 'Object') {
            throw "Chunk $chunkIndex received a non-object response."
        }
        $properties = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($property in $root.EnumerateObject()) {
            if (-not $properties.Add($property.Name)) {
                throw "Chunk $chunkIndex received a duplicate envelope property."
            }
            if ($property.Name -in @('error', 'errors')) {
                $detail = $property.Value
                $empty = switch ($detail.ValueKind) {
                    Null { $true }
                    False { $true }
                    String { $detail.GetString().Length -eq 0 }
                    Array { $detail.GetArrayLength() -eq 0 }
                    Object { -not $detail.EnumerateObject().MoveNext() }
                    default { $false }
                }
                if (-not $empty) { throw "Chunk $chunkIndex received service errors." }
            }
        }
        if ($slot -eq 'count') {
            $total = & $getJsonValue $root 'total'
            $lowerBound = & $getJsonValue $root 'moreThanTotal'
            $count = 0L
            if ($total.ValueKind -ne 'Number' -or -not $total.TryGetInt64([ref]$count) -or $count -lt 0 -or
                $lowerBound.ValueKind -notin @('True', 'False')) {
                throw "Chunk $chunkIndex received an incomplete count response."
            }
            $state.FailureClass = 'Protocol'
            return [ValueTuple[long,bool]]::new($count, $lowerBound.GetBoolean())
        }
        $data = & $getJsonValue $root 'data'
        $next = & $getJsonValue $root 'hasNext'
        if ($slot -eq 'date' -and $properties.Count -eq 0 -and $expectedEventCount -eq 0 -and -not $countIsLowerBound) {
            $state.FailureClass = 'Protocol'
            return [PSCustomObject]@{ Data = @(); HasNext = $false }
        }
        if ($data.ValueKind -ne 'Array' -or $next.ValueKind -notin @('True', 'False') -or
            ($next.ValueKind -eq 'True' -and $data.GetArrayLength() -eq 0)) {
            throw "Chunk $chunkIndex received invalid activity data or list continuation metadata."
        }
        $state.FailureClass = 'Protocol'
        return [PSCustomObject]@{ Data = @($data.EnumerateArray()); HasNext = $next.GetBoolean() }
    }

    try {
        $buffer = [IO.MemoryStream]::new()
        $requestFromMilliseconds = & $getCeilingUnixMillisecond $chunkFromDate
        $requestToMilliseconds = (& $getCeilingUnixMillisecond $chunkToDate) - 1L
        if ($requestFromMilliseconds -gt $requestToMilliseconds) {
            throw "Chunk $chunkIndex does not contain a complete API timestamp millisecond."
        }

        $activityPath = if ([bool]$chunk.Archived) { 'archived_activities' } else { 'activities' }
        $activityUri = "$($sharedParameters.BaseUrl)/apiproxy/mcas/cas/api/v1/$activityPath/"
        $countUri = "$($sharedParameters.BaseUrl)/apiproxy/mcas/cas/api/v1/$activityPath/count/"
        $newFilter = {
            param([long]$EndMilliseconds)

            $filters = $sharedParameters.Filters.Clone()
            if ([bool]$chunk.Archived) {
                $filters.date = @{ range = @(@{ start = $requestFromMilliseconds; end = $EndMilliseconds }) }
            }
            else {
                $filters.date = @{ gte = $requestFromMilliseconds; lte = $EndMilliseconds }
            }
            return $filters
        }

        $countResponse = & $invokeRequest $countUri @{ filters = (& $newFilter $requestToMilliseconds) }
        $expectedEventCount = $countResponse.Item1
        $countIsLowerBound = $countResponse.Item2

        $entryAtRisk = $partialPath
        $writerContext = Open-XdrTimelinePrivatePartialFile -PartialPath $partialPath -RequireExclusive
        $createdPartial = $true
        $entryAtRisk = $null
        $partStream = $writerContext.FileStream
        $seenKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

        # Count parity cannot prove an inclusive replay retained a known
        # payload. Include both dense triggers and creation-time rewinds.
        $withheldKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        while ($true) {
            if ($pageCount -ge [int]$sharedParameters.MaxPagesPerChunk) {
                throw "Chunk $chunkIndex exceeded the page safety limit."
            }

            $requestBody = @{
                distributedId     = [guid]::NewGuid().ToString()
                filters           = & $newFilter $requestToMilliseconds
                limit             = [int]$sharedParameters.PageSize
                performAsyncTotal = $true
                skip              = 0
                sortDirection     = 'desc'
                sortField         = 'date'
            }
            $response = & $invokeRequest $activityUri $requestBody
            $responseData = $response.Data
            if ($responseData.Count -gt [int]$sharedParameters.PageSize) {
                throw "Chunk $chunkIndex received more rows than its requested page size."
            }

            $pageCount++
            $previousTimestamp = $null
            $pageRows = [System.Collections.Generic.List[ValueTuple[long,string,byte[]]]]::new()
            $pageNewestMilliseconds = $null
            $pageOldestMilliseconds = $null
            foreach ($activity in $responseData) {
                if ($activity.ValueKind -ne 'Object') {
                    $state.FailureClass = 'PartialResponse'
                    throw "Chunk $chunkIndex received a null activity record or a non-object row."
                }
                $timestamp = & $parseTimestamp $activity
                if ($null -eq $timestamp) {
                    $missingTimestampCount++
                    throw "Chunk $chunkIndex received an activity without a parseable timestamp."
                }
                if ($timestamp.UtcDateTime -lt $chunkFromDate -or $timestamp.UtcDateTime -ge $chunkToDate) {
                    throw "Chunk $chunkIndex received an activity outside its logical interval."
                }
                if ($timestamp.ToUnixTimeMilliseconds() -lt $requestFromMilliseconds -or
                    $timestamp.ToUnixTimeMilliseconds() -gt $requestToMilliseconds) {
                    throw "Chunk $chunkIndex received an activity outside its requested API interval."
                }
                if ($null -ne $previousTimestamp -and $timestamp.ToUnixTimeMilliseconds() -gt $previousTimestamp) {
                    throw "Chunk $chunkIndex received activities outside descending timestamp order."
                }
                $previousTimestamp = $timestamp.ToUnixTimeMilliseconds()
                if ($null -eq $pageNewestMilliseconds) { $pageNewestMilliseconds = $timestamp.ToUnixTimeMilliseconds() }
                $pageOldestMilliseconds = $timestamp.ToUnixTimeMilliseconds()
                if ($timestamp.UtcDateTime -eq $chunkFromDate -or $timestamp.UtcDateTime -eq $chunkToDate) {
                    $boundaryTimestampCount++
                }
                $null = Write-XdrTimelineJsonElementLine -Element $activity -DestinationStream ([IO.Stream]::Null) -BufferStream $buffer
                $payload = $buffer.ToArray()
                $pageRows.Add([ValueTuple[long,string,byte[]]]::new($timestamp.ToUnixTimeMilliseconds(), (Get-XdrCloudAppsActivityStableKey -Element $activity -BufferStream $buffer), $payload))
            }

            $pageIsFull = $responseData.Count -eq [int]$sharedParameters.PageSize
            $hasNext = $response.HasNext
            $pageHasMore = $hasNext -eq $true -or ($pageIsFull -and
                -not ($sharedParameters.PageSize -eq 1 -and $hasNext -is [bool] -and -not $hasNext))
            if ($pageHasMore -and $pageNewestMilliseconds -eq $pageOldestMilliseconds) {
                foreach ($row in $pageRows) { $null = $withheldKeys.Add($row.Item2) }
                $denseTimestampMilliseconds = [long]$pageOldestMilliseconds
                $rewindCount++

                if ([bool]$chunk.Archived) {
                    $denseFilters = $sharedParameters.Filters.Clone()
                    $denseFilters.date = @{ range = @(@{ start = $denseTimestampMilliseconds; end = $denseTimestampMilliseconds }) }
                    $denseCountResponse = & $invokeRequest $countUri @{ filters = $denseFilters }
                    $denseExpectedCount = $denseCountResponse.Item1
                    $denseCountIsLowerBound = $denseCountResponse.Item2

                    $denseSeenIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                    $densePayloadKeyById = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
                    # Validate the triggering page too. Only the sweeps
                    # count towards convergence and emit archived rows.
                    for ($i = 0; $i -lt $pageRows.Count; $i++) {
                        $null = & $registerDenseActivity $responseData[$i] $pageRows[$i].Item2
                    }
                    $denseDirectionConverged = @{ desc = $false; asc = $false }
                    $denseCountSatisfied = $false
                    for ($denseSweep = 0; $denseSweep -lt 6; $denseSweep++) {
                        $denseSweepDirection = if ($denseSweep % 2 -eq 0) { 'desc' } else { 'asc' }
                        $denseCountBeforeSweep = $denseSeenIds.Count
                        $denseSkip = 0
                        while ($true) {
                            if ($pageCount -ge [int]$sharedParameters.MaxPagesPerChunk) {
                                throw "Chunk $chunkIndex exceeded the page safety limit."
                            }
                            $secondaryResponse = & $invokeRequest $activityUri @{
                                distributedId     = [guid]::NewGuid().ToString()
                                filters           = $denseFilters
                                limit             = [int]$sharedParameters.PageSize
                                performAsyncTotal = $true
                                skip              = $denseSkip
                                sortDirection     = $denseSweepDirection
                                sortField         = 'created'
                            }
                            $secondaryData = $secondaryResponse.Data
                            if ($secondaryData -isnot [array] -or $secondaryData.Count -eq 0) {
                                $state.FailureClass = 'PartialResponse'
                                throw "Chunk $chunkIndex received an incomplete archived dense timestamp response."
                            }
                            if ($secondaryData.Count -gt [int]$sharedParameters.PageSize) {
                                throw "Chunk $chunkIndex received more rows than its requested page size."
                            }

                            $pageCount++
                            $secondaryPreviousMilliseconds = $null
                            foreach ($activity in $secondaryData) {
                                if ($activity.ValueKind -ne 'Object') {
                                    $state.FailureClass = 'PartialResponse'
                                    throw "Chunk $chunkIndex received a null activity record or a non-object row."
                                }
                                $timestamp = & $parseTimestamp $activity
                                if ($null -eq $timestamp) {
                                    $missingTimestampCount++
                                    throw "Chunk $chunkIndex received an activity without a parseable timestamp."
                                }
                                if ($timestamp.ToUnixTimeMilliseconds() -ne $denseTimestampMilliseconds) {
                                    throw "Chunk $chunkIndex received an activity outside its dense timestamp interval."
                                }
                                $created = & $parseTimeValue (& $getJsonValue $activity 'created')
                                if ($null -eq $created) {
                                    $state.FailureClass = 'UnpageableBoundary'
                                    throw "Chunk $chunkIndex received an archived dense timestamp activity without a parseable created value."
                                }
                                $outOfOrder = $null -ne $secondaryPreviousMilliseconds -and (
                                    ($denseSweepDirection -eq 'desc' -and $created.ToUnixTimeMilliseconds() -gt $secondaryPreviousMilliseconds) -or
                                    ($denseSweepDirection -eq 'asc' -and $created.ToUnixTimeMilliseconds() -lt $secondaryPreviousMilliseconds)
                                )
                                if ($outOfOrder) {
                                    throw "Chunk $chunkIndex received activities outside $denseSweepDirection created order."
                                }
                                $secondaryPreviousMilliseconds = $created.ToUnixTimeMilliseconds()

                                $null = Write-XdrTimelineJsonElementLine -Element $activity -DestinationStream ([IO.Stream]::Null) -BufferStream $buffer
                                $payload = $buffer.ToArray()
                                $payloadKey = Get-XdrCloudAppsActivityStableKey -Element $activity -BufferStream $buffer
                                $activityId = & $registerDenseActivity $activity $payloadKey
                                if ($denseSeenIds.Add($activityId)) {
                                    $null = $seenKeys.Add($payloadKey)
                                    $writerContext.CryptoStream.Write($payload, 0, $payload.Length)
                                    $eventCount++
                                }
                            }
                            $partStream.Flush()
                            $statusMap[$chunkIndex] = [PSCustomObject]@{
                                Pages = $pageCount; Events = $eventCount; Bytes = $partStream.Position
                                Rewinds = $rewindCount; UpdatedUtc = [datetime]::UtcNow
                            }

                            $secondaryPageIsFull = $secondaryData.Count -eq [int]$sharedParameters.PageSize
                            $secondaryHasNext = $secondaryResponse.HasNext
                            if ($secondaryHasNext -ne $true -and -not $secondaryPageIsFull) { break }
                            if ($secondaryHasNext -eq $false) { break }
                            $denseSkip += $secondaryData.Count
                        }
                        if ($denseSeenIds.Count -eq $denseCountBeforeSweep) {
                            $denseDirectionConverged[$denseSweepDirection] = $true
                        }
                        if (-not $denseCountIsLowerBound -and $denseSeenIds.Count -ge $denseExpectedCount) {
                            $denseCountSatisfied = $true
                            break
                        }
                        if ($denseDirectionConverged.desc -and $denseDirectionConverged.asc) { break }
                    }
                    if (-not $denseCountSatisfied -and (-not $denseDirectionConverged.desc -or -not $denseDirectionConverged.asc)) {
                        $state.FailureClass = 'PartialResponse'
                        throw "Chunk $chunkIndex could not converge archived dense timestamp pagination after six alternating sweeps; retrieved $($denseSeenIds.Count) stable activities and the count snapshot reported $denseExpectedCount."
                    }

                    $requestToMilliseconds = $denseTimestampMilliseconds - 1L
                    if ($requestToMilliseconds -lt $requestFromMilliseconds) { break }
                    continue
                }

                $createdCursorMilliseconds = $null
                $callerCreated = $sharedParameters.Filters.created
                $createdFilter = @{}
                $canRefineCreated = $null -eq $callerCreated -or $callerCreated -is [System.Collections.IDictionary] -or
                    $callerCreated -is [System.Management.Automation.PSCustomObject]
                if ($callerCreated -is [System.Collections.IDictionary]) {
                    foreach ($key in $callerCreated.psbase.Keys) { $createdFilter[$key] = $callerCreated[$key] }
                }
                elseif ($callerCreated -is [System.Management.Automation.PSCustomObject]) {
                    foreach ($property in $callerCreated.PSObject.Properties) { $createdFilter[$property.Name] = $property.Value }
                }
                $createdBounds = @{}
                foreach ($operator in @('gte', 'gt', 'lte', 'lt')) {
                    if (-not $createdFilter.ContainsKey($operator)) { continue }
                    $bound = & $parseTimeValue $createdFilter[$operator]
                    if ($null -eq $bound) {
                        $state.FailureClass = 'Protocol'
                        throw "Chunk $chunkIndex cannot parse the caller-supplied created bound '$operator'."
                    }
                    $createdBounds[$operator] = $bound.ToUnixTimeMilliseconds()
                }

                while ($true) {
                    if ($pageCount -ge [int]$sharedParameters.MaxPagesPerChunk) {
                        throw "Chunk $chunkIndex exceeded the page safety limit."
                    }

                    $secondaryFilters = $sharedParameters.Filters.Clone()
                    $secondaryFilters.date = @{ gte = $denseTimestampMilliseconds; lte = $denseTimestampMilliseconds }
                    $effectiveUpperBound = $createdBounds.lte
                    if ($null -ne $createdCursorMilliseconds) {
                        if (-not $canRefineCreated) {
                            $state.FailureClass = 'UnpageableBoundary'
                            throw "Chunk $chunkIndex cannot refine the caller-supplied created filter for dense timestamp pagination."
                        }
                        $effectiveUpperBound = if ($null -ne $createdBounds.lte) {
                            [math]::Min($createdBounds.lte, $createdCursorMilliseconds)
                        }
                        else { $createdCursorMilliseconds }
                        $createdFilter.lte = $effectiveUpperBound
                        $secondaryFilters.created = $createdFilter
                    }

                    $secondaryResponse = & $invokeRequest $activityUri @{
                        distributedId     = [guid]::NewGuid().ToString()
                        filters           = $secondaryFilters
                        limit             = [int]$sharedParameters.PageSize
                        performAsyncTotal = $true
                        skip              = 0
                        sortDirection     = 'desc'
                        sortField         = 'created'
                    }
                    $secondaryData = $secondaryResponse.Data
                    if ($secondaryData -isnot [array] -or $secondaryData.Count -eq 0) {
                        $state.FailureClass = 'PartialResponse'
                        throw "Chunk $chunkIndex received an incomplete dense timestamp response."
                    }
                    if ($secondaryData.Count -gt [int]$sharedParameters.PageSize) {
                        throw "Chunk $chunkIndex received more rows than its requested page size."
                    }

                    $pageCount++
                    $secondaryPreviousMilliseconds = $null
                    $secondaryNewestMilliseconds = $null
                    $secondaryOldestMilliseconds = $null
                    $secondaryRows = [System.Collections.Generic.List[ValueTuple[long,string,byte[]]]]::new()
                    foreach ($activity in $secondaryData) {
                        if ($activity.ValueKind -ne 'Object') {
                            $state.FailureClass = 'PartialResponse'
                            throw "Chunk $chunkIndex received a null activity record or a non-object row."
                        }
                        $timestamp = & $parseTimestamp $activity
                        if ($null -eq $timestamp) {
                            $missingTimestampCount++
                            throw "Chunk $chunkIndex received an activity without a parseable timestamp."
                        }
                        if ($timestamp.ToUnixTimeMilliseconds() -ne $denseTimestampMilliseconds) {
                            throw "Chunk $chunkIndex received an activity outside its dense timestamp interval."
                        }
                        $created = & $parseTimeValue (& $getJsonValue $activity 'created')
                        if ($null -eq $created) {
                            $state.FailureClass = 'UnpageableBoundary'
                            throw "Chunk $chunkIndex received a dense timestamp activity without a parseable created value."
                        }
                        $createdMilliseconds = $created.ToUnixTimeMilliseconds()
                        if (($null -ne $createdBounds.gte -and $createdMilliseconds -lt $createdBounds.gte) -or
                            ($null -ne $createdBounds.gt -and $createdMilliseconds -le $createdBounds.gt) -or
                            ($null -ne $effectiveUpperBound -and $createdMilliseconds -gt $effectiveUpperBound) -or
                            ($null -ne $createdBounds.lt -and $createdMilliseconds -ge $createdBounds.lt)) {
                            $state.FailureClass = 'Protocol'
                            throw "Chunk $chunkIndex received a dense timestamp activity outside its effective created bounds."
                        }
                        if ($null -ne $secondaryPreviousMilliseconds -and $createdMilliseconds -gt $secondaryPreviousMilliseconds) {
                            throw "Chunk $chunkIndex received activities outside descending created order."
                        }
                        $secondaryPreviousMilliseconds = $createdMilliseconds
                        if ($null -eq $secondaryNewestMilliseconds) { $secondaryNewestMilliseconds = $createdMilliseconds }
                        $secondaryOldestMilliseconds = $createdMilliseconds
                        $null = Write-XdrTimelineJsonElementLine -Element $activity -DestinationStream ([IO.Stream]::Null) -BufferStream $buffer
                        $payload = $buffer.ToArray()
                        $secondaryRows.Add([ValueTuple[long,string,byte[]]]::new($createdMilliseconds, (Get-XdrCloudAppsActivityStableKey -Element $activity -BufferStream $buffer), $payload))
                    }

                    $secondaryPageIsFull = $secondaryData.Count -eq [int]$sharedParameters.PageSize
                    $secondaryHasNext = $secondaryResponse.HasNext
                    $secondaryPageHasMore = $secondaryHasNext -eq $true -or ($secondaryPageIsFull -and
                        -not ($sharedParameters.PageSize -eq 1 -and $secondaryHasNext -is [bool] -and -not $secondaryHasNext))
                    if ($secondaryPageHasMore -and $secondaryNewestMilliseconds -eq $secondaryOldestMilliseconds) {
                        $state.FailureClass = 'UnpageableBoundary'
                        throw "Chunk $chunkIndex cannot prove completeness because one created timestamp millisecond filled a complete $([int]$sharedParameters.PageSize)-row page."
                    }

                    foreach ($row in $secondaryRows) {
                        if ($secondaryPageHasMore -and $row.Item1 -eq $secondaryOldestMilliseconds) {
                            $null = $withheldKeys.Add($row.Item2)
                            continue
                        }
                        if ($seenKeys.Add([string]$row.Item2)) {
                            $writerContext.CryptoStream.Write($row.Item3, 0, $row.Item3.Length)
                            $eventCount++
                        }
                        else {
                            $duplicateRepresentationCount++
                        }
                    }
                    $partStream.Flush()
                    $statusMap[$chunkIndex] = [PSCustomObject]@{
                        Pages = $pageCount; Events = $eventCount; Bytes = $partStream.Position
                        Rewinds = $rewindCount; UpdatedUtc = [datetime]::UtcNow
                    }

                    if (-not $secondaryPageHasMore) { break }
                    if ($null -ne $createdCursorMilliseconds -and $secondaryOldestMilliseconds -ge $createdCursorMilliseconds) {
                        $state.FailureClass = 'UnpageableBoundary'
                        throw "Chunk $chunkIndex cannot advance beyond its oldest created timestamp."
                    }
                    $createdCursorMilliseconds = [long]$secondaryOldestMilliseconds
                    $rewindCount++
                }

                $requestToMilliseconds = $denseTimestampMilliseconds - 1L
                if ($requestToMilliseconds -lt $requestFromMilliseconds) { break }
                continue
            }

            foreach ($row in $pageRows) {
                if ($pageHasMore -and $row.Item1 -eq $pageOldestMilliseconds) {
                    $null = $withheldKeys.Add($row.Item2)
                    continue
                }
                if ($seenKeys.Add([string]$row.Item2)) {
                    $writerContext.CryptoStream.Write($row.Item3, 0, $row.Item3.Length)
                    $eventCount++
                }
                else {
                    $duplicateRepresentationCount++
                }
            }
            $partStream.Flush()

            $statusMap[$chunkIndex] = [PSCustomObject]@{
                Pages      = $pageCount
                Events     = $eventCount
                Bytes      = $partStream.Position
                Rewinds    = $rewindCount
                UpdatedUtc = [datetime]::UtcNow
            }

            if (-not $pageHasMore) { break }
            if ($pageOldestMilliseconds -ge $requestToMilliseconds) {
                $state.FailureClass = 'UnpageableBoundary'
                throw "Chunk $chunkIndex cannot advance beyond its oldest activity timestamp."
            }
            $requestToMilliseconds = $pageOldestMilliseconds
            $rewindCount++
        }
        if (-not $withheldKeys.IsSubsetOf($seenKeys)) {
            $state.FailureClass = 'UnpageableBoundary'
            throw "Chunk $chunkIndex lost previously observed activities during pagination replay."
        }
        $countDelta = $eventCount - $expectedEventCount
        $countMismatchRestartLimit = if ($sharedParameters.Contains('MaxCountMismatchRestarts')) {
            [int]$sharedParameters.MaxCountMismatchRestarts
        }
        else { 2 }
        if ($countDelta -lt 0 -and [int]$chunk.Attempt -lt $countMismatchRestartLimit) {
            $state.FailureClass = 'PartialResponse'
            throw "Chunk $chunkIndex retrieved $eventCount activities but the count snapshot reported $expectedEventCount."
        }

        $finalized = Close-XdrTimelinePrivatePartialFile -WriterContext $writerContext -Finalize
        $partialOwnershipLost = $true
        if (-not (Test-XdrCloudAppsTimelinePartialOwnership -FilePath $partialPath -Finalized $finalized)) {
            throw $ownershipError
        }
        $partialOwnershipLost = $false
        $entryAtRisk = $filePath
        [System.IO.File]::Move($partialPath, $filePath, $false)
        $createdPartial = $false
        $published = $true
    }
    catch {
        if ($entryAtRisk) {
            $cause = $_.Exception.GetBaseException()
            # A conflicting entry can disappear before it can be inspected.
            # Preserve the collision reported by POSIX or Win32 in that case.
            $alreadyExists = $cause -is [System.IO.IOException] -and ($cause.HResult -band 0xffff) -in @(17, 80, 183)
            try { $occupied = Test-XdrTimelineRegularSidecar -FilePath $entryAtRisk }
            catch { $occupied = $true }
            if ($alreadyExists -or $occupied) { $state.FailureClass = 'OwnershipCollision' }
        }
        $errorText = $_.Exception.Message
        if ($errorText -match '^(?:Authentication|TransientHttp|PermanentHttp|Protocol|PartialResponse|Transport|Cancelled)\|\d+\|(.*)$') {
            $errorText = $Matches[1]
        }
        if ([string]::IsNullOrWhiteSpace($errorText)) { $errorText = $_.Exception.GetType().FullName }
        elseif ($errorText -match '<html|<!doctype|var __ADALLOM_CONSTS') { $errorText = 'The service returned an HTML portal error page.' }
        elseif ($errorText.Length -gt 1000) { $errorText = $errorText.Substring(0, 1000) + '...' }
    }
    finally {
        try {
            if ($createdPartial -and -not $partialOwnershipLost) {
                try {
                    if (-not $finalized) {
                        $finalized = Close-XdrTimelinePrivatePartialFile -WriterContext $writerContext -Finalize
                    }
                    if (Test-XdrCloudAppsTimelinePartialOwnership -FilePath $partialPath -Finalized $finalized) {
                        [System.IO.File]::Delete($partialPath)
                    }
                    else { $partialOwnershipLost = $true }
                }
                catch { $partialOwnershipLost = $true }
            }
        }
        finally {
            foreach ($document in $documents.Values) { $document.Dispose() }
            if ($buffer) { $buffer.Dispose() }
            [void]$statusMap.TryRemove($chunkIndex, [ref]$null)
            $stopwatch.Stop()
        }
    }

    if ($partialOwnershipLost) { $state.FailureClass = 'OwnershipCollision' }
    if ($state.FailureClass -eq 'OwnershipCollision') { $errorText = $ownershipError }
    return [PSCustomObject]@{
        Success                = $published
        ChunkIndex             = $chunkIndex
        FromDate               = $chunkFromDate
        ToDate                 = $chunkToDate
        Archived               = [bool]$chunk.Archived
        FilePath               = $filePath
        FileSha256             = if ($published) { $finalized.FileSha256 } else { $null }
        FileBytes              = if ($published) { $finalized.FileBytes } else { 0L }
        EventCount             = $eventCount
        ExpectedEventCount     = $expectedEventCount
        CountIsLowerBound      = $countIsLowerBound
        CountDelta             = $eventCount - $expectedEventCount
        PageCount              = $pageCount
        RetryCount             = [int]$state.RetryCount
        RewindCount            = $rewindCount
        MissingTimestampCount  = $missingTimestampCount
        BoundaryTimestampCount = $boundaryTimestampCount
        DuplicateRepresentationCount = $duplicateRepresentationCount
        ElapsedSeconds         = [math]::Round($stopwatch.Elapsed.TotalSeconds, 3)
        Error                  = $errorText
        FailureClass           = if ($published) { $null } else { [string]$state.FailureClass }
    }
}

function New-XdrCloudAppsActivityTimelineExportWorker {
    <#
    .SYNOPSIS
        Creates the Cloud Apps activity timeline export worker.

    .DESCRIPTION
        Returns a scriptblock that downloads one bounded recent or archived activity
        interval, validates it against the count API, uses endpoint-specific keyset and
        dense-timestamp pagination, and writes UTF-8 NDJSON without retaining the complete
        interval in memory.

    .EXAMPLE
        $worker = New-XdrCloudAppsActivityTimelineExportWorker
        Creates the worker used by Export-XdrCloudAppsActivityTimeline.
    #>
    [OutputType([scriptblock])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Private factory that only returns a worker scriptblock.')]
    [CmdletBinding()]
    param ()

    return {
        param($chunk, $sharedParameters, $statusMap)

        Invoke-XdrCloudAppsTimelineChunk -Chunk $chunk -SharedParameters $sharedParameters -StatusMap $statusMap
    }
}
