function Get-XdrCloudAppsActivityTimeline {
    <#
    .SYNOPSIS
        Retrieves Microsoft Defender for Cloud Apps activity timeline data.

    .DESCRIPTION
        Retrieves Cloud Apps activity events with reliable chunking, retry handling,
        recent/archived API routing, export support, and typed admin-friendly output.
        Bounded requests require PowerShell 7.1 or later and emit verified events
        in newest-first chunks using the Export-XdrCloudAppsActivityTimeline worker.

    .PARAMETER Metadata
        Returns filter metadata for the recent activities API.

    .PARAMETER ArchivedMetadata
        Returns filter metadata for the archived activities API.

    .PARAMETER Raw
        Returns raw API metadata or response data when supported.

    .PARAMETER CountOnly
        Returns activity count snapshots without retrieving full activity records.
        The Cloud Apps count API is a diagnostic consistency signal and may not
        exactly match a concurrently changing activity-list query.

    .PARAMETER FromDate
        Start of the timeline range.

    .PARAMETER ToDate
        End of the timeline range.

    .PARAMETER LastNDays
        Retrieves activity from the last specified number of days.

    .PARAMETER PageSize
        Number of activities to request per page.

    .PARAMETER Filters
        Cloud Apps activity filters to include in the query body. For bounded
        requests, the date filter is managed by this command and cannot be supplied.
        The created filter cannot be used when the range includes archived activity.

    .PARAMETER IncludeThreatScores
        Adds threat score data for recent activities when available.

    .PARAMETER ThrottleLimit
        Maximum number of chunks to retrieve concurrently.

    .PARAMETER ChunkHours
        Maximum hours represented by each activity chunk.

    .PARAMETER Aggressive
        Uses higher concurrency and smaller chunks for incident response investigations.

    .PARAMETER TimeoutSeconds
        Maximum total runtime for chunk retrieval.

    .PARAMETER MaxRetries
        Maximum retry attempts for each page request.

    .PARAMETER RetryDelaySeconds
        Base delay used for retry backoff.

    .PARAMETER RequestTimeoutSeconds
        Timeout for each individual HTTP request.

    .PARAMETER TempPath
        Directory used for temporary chunk files. OutputPath is an alias.
        Relative paths use the active PowerShell FileSystem location.

    .PARAMETER KeepTempFiles
        Keeps temporary chunk files after the command completes.

    .PARAMETER ExportPath
        Writes retrieved activity events to a JSON or NDJSON file.
        Relative paths use the active PowerShell FileSystem location.

    .PARAMETER ExportFormat
        Export file format. Json preserves the existing array output; Ndjson
        streams one event per line and is preferred for large incident response exports.

    .PARAMETER PassThru
        Returns activity events after writing ExportPath.

    .PARAMETER Compress
        Writes compressed JSON when ExportPath is used.

    .PARAMETER AllowPartial
        Returns completed chunks instead of terminating when one or more chunks fail.

    .PARAMETER Force
        Bypasses cache-backed metadata requests.

    .EXAMPLE
        Get-XdrCloudAppsActivityTimeline -LastNDays 1

        Retrieves the last day of Cloud Apps activity.

    .EXAMPLE
        Get-XdrCloudAppsActivityTimeline -LastNDays 7 -Aggressive -ExportPath .\cloud-apps-activity.json

        Retrieves seven days of activity using aggressive incident response settings and exports to JSON.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Cloud Apps is the product name')]
    [OutputType([PSCustomObject])]
    [CmdletBinding(DefaultParameterSetName = 'Default')]
    param(
        [Parameter(ParameterSetName = 'Metadata', Mandatory)]
        [switch]$Metadata,

        [Parameter(ParameterSetName = 'ArchivedMetadata', Mandatory)]
        [switch]$ArchivedMetadata,

        [Parameter(ParameterSetName = 'Metadata')]
        [Parameter(ParameterSetName = 'ArchivedMetadata')]
        [switch]$Raw,

        [Parameter(ParameterSetName = 'CountOnly', Mandatory)]
        [switch]$CountOnly,

        [Parameter(ParameterSetName = 'Default')]
        [Parameter(ParameterSetName = 'CountOnly')]
        [datetime]$FromDate,

        [Parameter(ParameterSetName = 'Default')]
        [Parameter(ParameterSetName = 'CountOnly')]
        [datetime]$ToDate,

        [Parameter(ParameterSetName = 'Default')]
        [Parameter(ParameterSetName = 'CountOnly')]
        [ValidateRange(1, 180)]
        [int]$LastNDays,

        [Parameter(ParameterSetName = 'Default')]
        [ValidateRange(1, 250)]
        [int]$PageSize = 250,

        [Parameter(ParameterSetName = 'Default')]
        [Parameter(ParameterSetName = 'CountOnly')]
        [hashtable]$Filters = @{},

        [Parameter(ParameterSetName = 'Default')]
        [switch]$IncludeThreatScores,

        [Parameter(ParameterSetName = 'Default')]
        [ValidateRange(1, 64)]
        [int]$ThrottleLimit = 8,

        [Parameter(ParameterSetName = 'Default')]
        [ValidateRange(1, 168)]
        [int]$ChunkHours = 6,

        [Parameter(ParameterSetName = 'Default')]
        [switch]$Aggressive,

        [Parameter(ParameterSetName = 'Default')]
        [ValidateRange(60, 86400)]
        [int]$TimeoutSeconds = 3600,

        [Parameter(ParameterSetName = 'Default')]
        [Parameter(ParameterSetName = 'CountOnly')]
        [ValidateRange(1, 20)]
        [int]$MaxRetries = 5,

        [Parameter(ParameterSetName = 'Default')]
        [Parameter(ParameterSetName = 'CountOnly')]
        [ValidateRange(1, 300)]
        [int]$RetryDelaySeconds = 5,

        [Parameter(ParameterSetName = 'Default')]
        [ValidateRange(10, 300)]
        [int]$RequestTimeoutSeconds = 60,

        [Parameter(ParameterSetName = 'Default')]
        [Alias('OutputPath')]
        [string]$TempPath,

        [Parameter(ParameterSetName = 'Default')]
        [switch]$KeepTempFiles,

        [Parameter(ParameterSetName = 'Default')]
        [string]$ExportPath,

        [Parameter(ParameterSetName = 'Default')]
        [ValidateSet('Json', 'Ndjson')]
        [string]$ExportFormat = 'Json',

        [Parameter(ParameterSetName = 'Default')]
        [switch]$PassThru,

        [Parameter(ParameterSetName = 'Default')]
        [switch]$Compress,

        [Parameter(ParameterSetName = 'Default')]
        [switch]$AllowPartial,

        [Parameter()]
        [switch]$Force
    )

    begin {
        # Match the count and list request envelope before any state is touched.
        if ($PSBoundParameters.ContainsKey('Filters')) {
            try {
                $null = ConvertTo-Json -InputObject @{ filters = $Filters } -Depth 20 -Compress -WarningAction Stop -ErrorAction Stop
            }
            catch { throw 'Cloud Apps filters cannot be serialized losslessly at the request depth of 20.' }
        }
        Update-XdrConnectionSettings
        $regularApiPath = '/mcas/cas/api/v1/activities/'
        $archivedApiPath = '/mcas/cas/api/v1/archived_activities/'
        $maxDaysTotal = 180
        $regularBoundaryUtc = [datetime]::UtcNow.AddDays(-30)
        $xdrBaseUrl = Get-XdrPortalBaseUrl
    }

    process {
        if ($Metadata -or $ArchivedMetadata) {
            $apiType = if ($ArchivedMetadata) { 'archived_activities' } else { 'activities' }
            $activityMetadata = Invoke-XdrCloudAppsRequest -Path "/mcas/cas/api/v1/$apiType/metadata/?allowDeprecationFields=true" -TypeName 'XdrCloudAppsActivityMetadata' -CacheKey "XdrCloudApps-$apiType-Metadata" -TTLMinutes 15 -Raw:$Raw -Force:$Force
            if ($Raw) {
                return $activityMetadata
            }

            return $activityMetadata.filters | ForEach-Object {
                [PSCustomObject]@{
                    PSTypeName = 'XdrCloudAppsActivityMetadata'
                    Name       = $_.name
                    Operators  = ($_.operators.id -join ', ')
                    InputType  = $_.inputType.type
                    Deprecated = $_.deprecated
                }
            }
        }

        if ($PSBoundParameters.ContainsKey('LastNDays')) {
            $ToDate = [datetime]::UtcNow
            $FromDate = $ToDate.AddDays(-$LastNDays)
        }

        if ($PSBoundParameters.ContainsKey('FromDate')) { $FromDate = $FromDate.ToUniversalTime() }
        if ($PSBoundParameters.ContainsKey('ToDate')) { $ToDate = $ToDate.ToUniversalTime() }

        if ($FromDate -and -not $ToDate) {
            $ToDate = [datetime]::UtcNow
        }
        elseif ($ToDate -and -not $FromDate) {
            throw 'FromDate is required when ToDate is specified.'
        }

        if ($FromDate -and $ToDate) {
            if ($FromDate -ge $ToDate) { throw 'FromDate must be before ToDate.' }
            if ($FromDate -gt [datetime]::UtcNow) { throw 'FromDate cannot be in the future.' }
            if ($ToDate -gt [datetime]::UtcNow) {
                Write-Warning 'ToDate is in the future; adjusting to the current UTC time.'
                $ToDate = [datetime]::UtcNow
            }
            $rangeDays = ($ToDate - $FromDate).TotalDays
            if ($rangeDays -gt $maxDaysTotal) {
                throw "Date range cannot exceed $maxDaysTotal days. Requested range: $([math]::Round($rangeDays, 1)) days."
            }
            if (@($Filters.psbase.Keys | Where-Object { [string]$_ -ieq 'date' }).Count -gt 0) {
                throw 'Filters cannot contain date for a bounded request because the command manages the date filter.'
            }
            if ($FromDate -lt $regularBoundaryUtc -and @($Filters.psbase.Keys | Where-Object { [string]$_ -ieq 'created' }).Count -gt 0) {
                throw 'Filters cannot contain created when the request includes archived activity because the archived API does not support that filter.'
            }
        }

        if ($Aggressive) {
            if (-not $PSBoundParameters.ContainsKey('ThrottleLimit')) { $ThrottleLimit = 32 }
            if (-not $PSBoundParameters.ContainsKey('ChunkHours')) { $ChunkHours = 2 }
            if (-not $PSBoundParameters.ContainsKey('MaxRetries')) { $MaxRetries = 8 }
            if (-not $PSBoundParameters.ContainsKey('RequestTimeoutSeconds')) { $RequestTimeoutSeconds = 45 }
        }

        $newDateFilter = {
            param([datetime]$Start, [datetime]$End, [bool]$UseArchived, [hashtable]$BaseFilters)

            # Count the same [Start, End) milliseconds as the list worker.
            $epochStart = [datetimeoffset]::new($Start).ToUnixTimeMilliseconds()
            if ($Start.Ticks % [timespan]::TicksPerMillisecond) { $epochStart++ }
            $epochEnd = [datetimeoffset]::new($End.AddTicks(-1)).ToUnixTimeMilliseconds()
            $queryFilters = $BaseFilters.Clone()
            if ($UseArchived) {
                $queryFilters.date = @{ range = @( @{ start = $epochStart; end = $epochEnd } ) }
            }
            else {
                $queryFilters.date = @{ gte = $epochStart; lte = $epochEnd }
            }
            $queryFilters
        }

        if ($CountOnly) {
            if (-not $FromDate) {
                $body = @{ filters = $Filters }
                return Invoke-XdrCloudAppsRequest -Path "${regularApiPath}count/" -Method Post -Body $body -Raw -Force:$Force
            }

            $countResults = @()
            $segments = [System.Collections.Generic.List[hashtable]]::new()
            if ($FromDate -lt $regularBoundaryUtc) {
                $archiveEnd = if ($ToDate -lt $regularBoundaryUtc) { $ToDate } else { $regularBoundaryUtc }
                $segments.Add(@{ FromDate = $FromDate; ToDate = $archiveEnd; Archived = $true })
            }
            if ($ToDate -gt $regularBoundaryUtc) {
                $recentStart = if ($FromDate -gt $regularBoundaryUtc) { $FromDate } else { $regularBoundaryUtc }
                $segments.Add(@{ FromDate = $recentStart; ToDate = $ToDate; Archived = $false })
            }

            foreach ($segment in $segments) {
                $segmentFilters = & $newDateFilter $segment.FromDate $segment.ToDate $segment.Archived $Filters
                $path = if ($segment.Archived) { "${archivedApiPath}count/" } else { "${regularApiPath}count/" }
                $countResults += Invoke-XdrCloudAppsRequest -Path $path -Method Post -Body @{ filters = $segmentFilters } -Raw -Force:$Force
            }
            return $countResults
        }

        if (-not $FromDate) {
            $body = @{
                distributedId     = [guid]::NewGuid().ToString()
                filters           = $Filters
                limit             = $PageSize
                performAsyncTotal = $true
                skip              = 0
                sortDirection     = 'desc'
                sortField         = 'date'
            }
            $result = Invoke-XdrCloudAppsRequest -Path $regularApiPath -Method Post -Body $body -TypeName 'XdrCloudAppsActivity' -Raw:$Raw -Force:$Force
            if ($Raw) { return $result }
            return $result | Add-XdrCloudAppsTypeName -TypeName 'XdrCloudAppsActivity'
        }

        if ($PSVersionTable.PSVersion -lt [version]'7.1') {
            throw 'Bounded Cloud Apps activity retrieval requires PowerShell 7.1 or later.'
        }

        $resolveFileSystemPath = {
            param([string]$Value, [string]$ParameterName)

            $provider = $drive = $null
            $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Value, [ref]$provider, [ref]$drive)
            if ($provider.Name -ne 'FileSystem') { throw "$ParameterName must use the FileSystem provider." }
            return $resolved
        }
        if ($TempPath) { $TempPath = & $resolveFileSystemPath $TempPath 'TempPath' }
        if ($ExportPath) { $ExportPath = & $resolveFileSystemPath $ExportPath 'ExportPath' }

        $baseTempPath = if ($TempPath) { $TempPath } else { Join-Path ([IO.Path]::GetTempPath()) 'XdrCloudAppsTimeline' }
        $runTempPath = Join-Path $baseTempPath ([guid]::NewGuid().ToString('N'))
        $dateChunks = [Collections.Generic.List[hashtable]]::new()
        $addChunks = {
            param([datetime]$SegmentStart, [datetime]$SegmentEnd, [bool]$Archived)

            $hours = $ChunkHours
            $segmentHours = ($SegmentEnd - $SegmentStart).TotalHours
            if (-not $explicitChunkHours -and $segmentHours -le 24 -and -not $Aggressive) {
                $hours = [math]::Max(1, [math]::Ceiling($segmentHours / 8))
            }
            for ($end = $SegmentEnd; $end -gt $SegmentStart; $end = $start) {
                $start = $end.AddHours(-$hours)
                if ($start -lt $SegmentStart) { $start = $SegmentStart }
                $dateChunks.Add(@{
                    Index = $dateChunks.Count; FromDate = $start; ToDate = $end; Archived = $Archived
                    FileName = 'chunk_{0:D4}.ndjson' -f $dateChunks.Count
                    Attempt = 0
                })
            }
        }
        $explicitChunkHours = $PSBoundParameters.ContainsKey('ChunkHours')
        if ($ToDate -gt $regularBoundaryUtc) {
            $recentStart = if ($FromDate -gt $regularBoundaryUtc) { $FromDate } else { $regularBoundaryUtc }
            & $addChunks $recentStart $ToDate $false
        }
        if ($FromDate -lt $regularBoundaryUtc) {
            $archiveEnd = if ($ToDate -lt $regularBoundaryUtc) { $ToDate } else { $regularBoundaryUtc }
            & $addChunks $FromDate $archiveEnd $true
        }

        $readEvents = {
            param($Part)
            try {
                if (-not (Test-XdrTimelineRegularSidecar -FilePath $Part.FilePath)) { throw 'Activity part is missing.' }
                Read-XdrTimelineVerifiedChunk -FilePath $Part.FilePath -ExpectedSha256 $Part.FileSha256 -ExpectedEventCount $Part.EventCount -AsHashtable
            }
            catch {
                if (-not $AllowPartial) { throw }
                Write-Warning "Skipping unreadable Cloud Apps activity chunk $($Part.ChunkIndex)."
            }
        }
        $addThreatScores = {
            param($Part, $Events)

            if (-not $IncludeThreatScores -or $Part.Archived) { return }
            for ($offset = 0; $offset -lt $Events.Count; $offset += 500) {
                $batch = $Events.GetRange($offset, [math]::Min(500, $Events.Count - $offset))
                $ids = @(foreach ($activity in $batch) { Get-XdrCloudAppsObjectValue -InputObject $activity -Name '_id' })
                if ($ids.Count -eq 0) { continue }
                try {
                    $scores = Get-XdrCloudAppsActivityThreatScore -RecordIds $ids -StartDate $Part.FromDate -EndDate $Part.ToDate
                    $scoreMap = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
                    foreach ($score in $scores.data) {
                        if ($score.recordId) { $scoreMap[[string]$score.recordId] = $score }
                    }
                    foreach ($activity in $batch) {
                        $id = Get-XdrCloudAppsObjectValue -InputObject $activity -Name '_id'
                        if ($id -and $scoreMap.ContainsKey($id)) { $activity['ThreatScore'] = $scoreMap[$id] }
                    }
                }
                catch { Write-Warning 'Failed to enrich Cloud Apps activity threat scores.' }
            }
        }

        $active = [Collections.Generic.Dictionary[int,object]]::new()
        $parts = [Collections.Generic.List[object]]::new()
        $acceptedEvents = [Collections.Generic.List[object]]::new()
        $statusMap = [Collections.Concurrent.ConcurrentDictionary[int,object]]::new()
        $authenticationErrors = [Collections.Concurrent.ConcurrentQueue[string]]::new()
        $cancellation = $httpClient = $pool = $stage = $stagePath = $textWriter = $null
        $stopwatch = [Diagnostics.Stopwatch]::StartNew()
        $eventCount = 0L
        $failedChunks = 0
        $next = 0
        $rawNdjson = $ExportPath -and $ExportFormat -eq 'Ndjson' -and -not $IncludeThreatScores -and -not $PassThru

        try {
            $null = [IO.Directory]::CreateDirectory($runTempPath)
            $cancellation = [Threading.CancellationTokenSource]::new([timespan]::FromSeconds($TimeoutSeconds))
            $cookies = @(foreach ($cookie in $script:session.Cookies.GetCookies([uri]$xdrBaseUrl)) {
                @{ Name = $cookie.Name; Value = $cookie.Value; Domain = $cookie.Domain; Path = $cookie.Path }
            })
            $httpClient = New-XdrTimelineHttpClient -CookieData $cookies
            $requestHeaders = @{}
            foreach ($name in $script:headers.Keys) { $requestHeaders[$name] = $script:headers[$name] }
            $shared = @{
                BaseUrl = $xdrBaseUrl; Filters = $Filters; PageSize = $PageSize; MaxRetries = $MaxRetries
                RetryDelaySeconds = $RetryDelaySeconds; RequestTimeoutSeconds = $RequestTimeoutSeconds
                MaxPagesPerChunk = 10000; MaxCountMismatchRestarts = 1; MaxReplayRestarts = 2; PartsPath = $runTempPath
                HeadersData = $requestHeaders; HttpClient = $httpClient; CancellationTokenSource = $cancellation
                AuthenticationErrors = $authenticationErrors
            }
            $pool = New-XdrTimelineRunspacePool -ThrottleLimit $ThrottleLimit -FunctionNames @(Get-XdrCloudAppsTimelineWorkerFunctionName)
            $pool.Open()
            $worker = (New-XdrCloudAppsActivityTimelineExportWorker).ToString()
            $executeChunk = {
                param($Chunk, $SharedParameters, $StatusMap, $WorkerText)

                $invokeWorker = [scriptblock]::Create($WorkerText)
                do {
                    $result = & $invokeWorker -Chunk $Chunk -SharedParameters $SharedParameters -StatusMap $StatusMap
                    $replayLoss = Test-XdrCloudAppsTimelineReplayLoss -Result $result
                    $retryLimit = if ($replayLoss) { $SharedParameters.MaxReplayRestarts } else { $SharedParameters.MaxCountMismatchRestarts }
                    if ($result.Success -or $SharedParameters.CancellationTokenSource.IsCancellationRequested -or
                        (-not $replayLoss -and $result.FailureClass -notin @('PartialResponse', 'TransientHttp', 'Transport', 'Protocol')) -or
                        $Chunk.Attempt -ge $retryLimit) {
                        return $result
                    }
                    if ($replayLoss) {
                        Wait-XdrTimelineDelay -Seconds 2 -CancellationToken $SharedParameters.CancellationTokenSource.Token `
                            -StatusMap $StatusMap -ChunkIndex $Chunk.Index
                    }
                    $Chunk.Attempt++
                } while ($true)
            }

            $assertRetrievalActive = {
                $authenticationError = $null
                if ($authenticationErrors.TryPeek([ref]$authenticationError)) {
                    if ($cancellation -and -not $cancellation.IsCancellationRequested) { $cancellation.Cancel() }
                    if ($httpClient) { $httpClient.CancelPendingRequests() }
                    throw ($authenticationError -replace '^Authentication\|\d+\|', '')
                }
                if ($cancellation.IsCancellationRequested) {
                    if ($httpClient) { $httpClient.CancelPendingRequests() }
                    throw "Cloud Apps activity retrieval exceeded TimeoutSeconds ($TimeoutSeconds)."
                }
            }

            if ($ExportPath) {
                $parent = [IO.Path]::GetDirectoryName($ExportPath)
                $null = [IO.Directory]::CreateDirectory($parent)
                $replacement = @{ ReplaceExisting = $false; Replacement = $null }
                if (Test-XdrTimelineRegularSidecar -FilePath $ExportPath) {
                    $replacement.ReplaceExisting = $true
                    $replacement.Replacement = @{
                        FileBytes = [IO.FileInfo]::new($ExportPath).Length
                        FileSha256 = (Get-FileHash -LiteralPath $ExportPath -Algorithm SHA256 -ErrorAction Stop).Hash
                    }
                }
                $stagePath = Join-Path $parent ('.' + [guid]::NewGuid().ToString('N') + '.partial')
                if (-not $PassThru) {
                    $stage = Open-XdrTimelinePrivatePartialFile -PartialPath $stagePath -RequireExclusive
                    if (-not $rawNdjson) {
                        $textWriter = [IO.StreamWriter]::new($stage.CryptoStream, [Text.UTF8Encoding]::new($false), 65536, $true)
                        $textWriter.NewLine = "`n"
                        if ($ExportFormat -eq 'Json') { $textWriter.Write('[') }
                    }
                }
            }
            $serialization = @{ WroteEvent = $false }
            $writeExportEvents = {
                param($Events)

                foreach ($activity in $Events) {
                    $compact = $ExportFormat -eq 'Ndjson' -or $Compress
                    $json = ConvertTo-Json -InputObject $activity -Depth 100 -Compress:$compact -WarningAction Stop -ErrorAction Stop
                    if ($ExportFormat -eq 'Ndjson') {
                        $textWriter.WriteLine($json)
                    }
                    else {
                        if ($serialization.WroteEvent) { $textWriter.Write(',') }
                        if (-not $Compress) { $textWriter.WriteLine() }
                        $textWriter.Write($json)
                    }
                    $serialization.WroteEvent = $true
                }
            }
            if ($IncludeThreatScores -and $FromDate -lt $regularBoundaryUtc) {
                Write-Warning 'Threat scores are only requested for recent Cloud Apps activities.'
            }

            $lastProgress = [datetime]::UtcNow
            for ($index = 0; $index -lt $dateChunks.Count; $index++) {
                & $assertRetrievalActive
                while ($next -lt $dateChunks.Count -and $active.Count -lt $ThrottleLimit) {
                    $pipeline = [powershell]::Create()
                    try {
                        $pipeline.RunspacePool = $pool
                        $null = $pipeline.AddScript($executeChunk.ToString()).AddArgument($dateChunks[$next]).
                            AddArgument($shared).AddArgument($statusMap).AddArgument($worker)
                        $active.Add($next, @{ Pipeline = $pipeline; Handle = $pipeline.BeginInvoke() })
                        $next++
                    }
                    catch { $pipeline.Dispose(); throw }
                }

                $job = $active[$index]
                while (-not $job.Handle.IsCompleted) {
                    & $assertRetrievalActive
                    $now = [datetime]::UtcNow
                    if (Test-XdrTimelineRecentWorkerProgress -Status @($statusMap.Values) -UtcNow $now -RecentProgressSeconds 180) {
                        $lastProgress = $now
                    }
                    if (($now - $lastProgress).TotalSeconds -gt 180) { throw 'Cloud Apps activity workers stalled.' }
                    Start-Sleep -Milliseconds 100
                }

                try { $part = @($job.Pipeline.EndInvoke($job.Handle))[-1] }
                catch {
                    & $assertRetrievalActive
                    if (-not $AllowPartial) { throw }
                    $part = @{ Success = $false; Error = 'The worker did not return a result.' }
                }
                finally { $job.Pipeline.Dispose(); $null = $active.Remove($index) }
                & $assertRetrievalActive
                $lastProgress = [datetime]::UtcNow
                if (-not $part.Success) {
                    $failedChunks++
                    if (-not $AllowPartial) { throw "Cloud Apps activity chunk $index failed. $($part.Error)" }
                    Write-Warning "Skipping failed Cloud Apps activity chunk $index. $($part.Error)"
                    continue
                }

                if ($rawNdjson) {
                    $valid = $false
                    try {
                        $valid = (Test-XdrTimelineRegularSidecar -FilePath $part.FilePath) -and
                            (Test-XdrTimelineMergedNdjsonFile -FilePath $part.FilePath -Plan @($part) -Summary $part)
                    }
                    catch {
                        if (-not $AllowPartial) { throw }
                    }
                    if (-not $valid) {
                        $failedChunks++
                        if (-not $AllowPartial) { throw "Cloud Apps activity chunk $index failed integrity verification." }
                        Write-Warning "Skipping unreadable Cloud Apps activity chunk $index."
                        continue
                    }
                    $eventCount += $part.EventCount
                    $parts.Add($part)
                    continue
                }

                $verified = & $readEvents $part
                if ($null -eq $verified) { $failedChunks++; continue }
                $eventCount += $part.EventCount
                & $addThreatScores $part $verified.Events
                if (-not $ExportPath) {
                    foreach ($activity in $verified.Events) {
                        $activity.PSObject.TypeNames.Insert(0, 'XdrCloudAppsActivity')
                        $PSCmdlet.WriteObject($activity)
                    }
                    continue
                }

                if ($PassThru) {
                    $acceptedEvents.AddRange($verified.Events)
                }
                else {
                    & $writeExportEvents $verified.Events
                }
            }

            if ($ExportPath) {
                if ($PassThru) {
                    $stage = Open-XdrTimelinePrivatePartialFile -PartialPath $stagePath -RequireExclusive
                    $textWriter = [IO.StreamWriter]::new($stage.CryptoStream, [Text.UTF8Encoding]::new($false), 65536, $true)
                    $textWriter.NewLine = "`n"
                    if ($ExportFormat -eq 'Json') { $textWriter.Write('[') }
                    & $writeExportEvents $acceptedEvents
                }
                if ($rawNdjson -and $parts.Count -gt 0) {
                    $fileInfo = Merge-XdrTimelineNdjsonPart -Part $parts.ToArray() -DestinationPath $stagePath -WriterContext $stage
                }
                else {
                    if ($textWriter) {
                        if ($ExportFormat -eq 'Json') {
                            if ($serialization.WroteEvent -and -not $Compress) { $textWriter.WriteLine() }
                            $textWriter.Write(']')
                        }
                        $textWriter.Dispose()
                        $textWriter = $null
                    }
                    $fileInfo = Close-XdrTimelinePrivatePartialFile -WriterContext $stage -Finalize
                }

                $replaceDestination = Assert-XdrTimelinePublicationDestination -OutputPath $ExportPath -Manifest $replacement
                if (-not (Test-XdrTimelineRegularSidecar -FilePath $stagePath) -or
                    [IO.FileInfo]::new($stagePath).Length -ne $fileInfo.FileBytes -or
                    (Get-FileHash -LiteralPath $stagePath -Algorithm SHA256 -ErrorAction Stop).Hash -ne $fileInfo.FileSha256) {
                    throw 'The staged Cloud Apps activity export failed integrity verification.'
                }
                [IO.File]::Move($stagePath, $ExportPath, $replaceDestination)
                $stagePath = $null
                if ($PassThru) {
                    foreach ($activity in $acceptedEvents) {
                        $activity.PSObject.TypeNames.Insert(0, 'XdrCloudAppsActivity')
                        $PSCmdlet.WriteObject($activity)
                    }
                }
                else {
                    [PSCustomObject]@{
                        PSTypeName = 'XdrCloudAppsActivityTimelineExport'
                        ExportPath = $ExportPath; ExportFormat = $ExportFormat; TotalEvents = $eventCount
                        TotalChunks = $dateChunks.Count; FailedChunks = $failedChunks
                        WallClockSeconds = [math]::Round($stopwatch.Elapsed.TotalSeconds, 2)
                        FromDate = $FromDate; ToDate = $ToDate
                    }
                }
            }
        }
        finally {
            if ($cancellation) { $cancellation.Cancel() }
            if ($httpClient) { $httpClient.CancelPendingRequests() }
            foreach ($job in $active.Values) {
                try { $job.Pipeline.Stop() }
                catch { Write-Verbose 'A Cloud Apps worker stopped during cancellation.' }
                finally { $job.Pipeline.Dispose() }
            }
            if ($pool) { $pool.Dispose() }
            if ($httpClient) { $httpClient.Dispose() }
            if ($cancellation) { $cancellation.Dispose() }
            try {
                if ($textWriter) { $textWriter.Dispose() }
                if ($stage) { Close-XdrTimelinePrivatePartialFile -WriterContext $stage }
            }
            finally {
                if ($stage -and $stagePath) { [IO.File]::Delete($stagePath) }
                if (-not $KeepTempFiles -and [IO.Directory]::Exists($runTempPath)) {
                    [IO.Directory]::Delete($runTempPath, $true)
                    if (-not $TempPath) {
                        try { [IO.Directory]::Delete($baseTempPath, $false) }
                        catch [IO.IOException], [IO.DirectoryNotFoundException], [UnauthorizedAccessException] { Write-Verbose 'Temporary root is in use by another retrieval.' }
                    }
                }
                elseif ($KeepTempFiles -and [IO.Directory]::Exists($runTempPath)) {
                    Write-Information "Temporary Cloud Apps timeline files preserved in: $runTempPath" -InformationAction Continue
                }
            }
        }
    }
}
