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

            if ((Get-Command ConvertFrom-Json -ErrorAction Stop).Parameters.ContainsKey('AsHashtable')) {
                $line | ConvertFrom-Json -AsHashtable -ErrorAction Stop
            }
            else {
                Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
                $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
                $serializer.MaxJsonLength = [int]::MaxValue
                $serializer.DeserializeObject($line)
            }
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
        [object]$Activity,

        [Parameter(Mandatory)]
        [System.Security.Cryptography.SHA256]$Sha256
    )

    $stableJson = $Activity | ConvertTo-Json -Depth 20 -Compress
    return [System.BitConverter]::ToString($Sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($stableJson))).Replace('-', '')
}

function Get-XdrCloudAppsActivityTimeline {
    <#
    .SYNOPSIS
        Retrieves Microsoft Defender for Cloud Apps activity timeline data.

    .DESCRIPTION
        Retrieves Cloud Apps activity events with reliable chunking, retry handling,
        recent/archived API routing, export support, and typed admin-friendly output.
        Bounded requests reuse the same endpoint-specific pagination worker as
        Export-XdrCloudAppsActivityTimeline.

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

    .PARAMETER OutputPath
        Directory used for temporary chunk files.

    .PARAMETER KeepTempFiles
        Keeps temporary chunk files after the command completes.

    .PARAMETER ExportPath
        Writes retrieved activity events to a JSON file.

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
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseUsingScopeModifierInNewRunspaces', '', Justification = 'Parallel runspace values are passed explicitly or through using scope')]
    [OutputType([PSCustomObject[]])]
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
        [string]$OutputPath,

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
        $xdrBaseUrl = 'https://security.microsoft.com'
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

        $baseTempPath = if ($OutputPath) { $OutputPath } else { Join-Path ([System.IO.Path]::GetTempPath()) 'XdrCloudAppsTimeline' }
        if (-not (Test-Path -LiteralPath $baseTempPath)) {
            New-Item -Path $baseTempPath -ItemType Directory -Force | Out-Null
        }
        $runTempPath = Join-Path $baseTempPath ([guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -Path $runTempPath -ItemType Directory -Force | Out-Null

        $dateChunks = [System.Collections.Generic.List[hashtable]]::new()
        $addChunks = {
            param([datetime]$SegmentStart, [datetime]$SegmentEnd, [bool]$Archived)
            $totalHours = ($SegmentEnd - $SegmentStart).TotalHours
            $effectiveChunkHours = $ChunkHours
            if (-not $PSBoundParameters.ContainsKey('ChunkHours') -and $totalHours -le 24) {
                $effectiveChunkHours = [math]::Max(1, [math]::Ceiling($totalHours / 8))
            }
            $cursor = $SegmentStart
            while ($cursor -lt $SegmentEnd) {
                $chunkEnd = $cursor.AddHours($effectiveChunkHours)
                if ($chunkEnd -gt $SegmentEnd) { $chunkEnd = $SegmentEnd }
                $dateChunks.Add(@{
                    FromDate = $cursor
                    ToDate   = $chunkEnd
                    Archived = $Archived
                    Index    = $dateChunks.Count
                    DurationTicks = ($chunkEnd - $cursor).Ticks
                    FileName = ('chunk_{0:D4}_{1}_{2:yyyyMMddTHHmmssfffZ}_{3:yyyyMMddTHHmmssfffZ}.ndjson' -f $dateChunks.Count, $(if ($Archived) { 'archived' } else { 'recent' }), $cursor, $chunkEnd)
                    Attempt  = 0
                })
                $cursor = $chunkEnd
            }
        }

        if ($FromDate -lt $regularBoundaryUtc) {
            $archiveEnd = if ($ToDate -lt $regularBoundaryUtc) { $ToDate } else { $regularBoundaryUtc }
            & $addChunks $FromDate $archiveEnd $true
        }
        if ($ToDate -gt $regularBoundaryUtc) {
            $recentStart = if ($FromDate -gt $regularBoundaryUtc) { $FromDate } else { $regularBoundaryUtc }
            & $addChunks $recentStart $ToDate $false
        }

        Write-Information "Split activity range into $($dateChunks.Count) chunk(s); throttle=$ThrottleLimit; aggressive=$($Aggressive.IsPresent)" -InformationAction Continue

        $cookieData = @()
        foreach ($cookie in $script:session.Cookies.GetCookies([Uri]$xdrBaseUrl)) {
            $cookieData += @{ Name = $cookie.Name; Value = $cookie.Value; Domain = $cookie.Domain; Path = $cookie.Path }
        }
        $headersData = @{}
        foreach ($key in $script:headers.Keys) { $headersData[$key] = $script:headers[$key] }

        $baseParams = @{
            BaseUrl               = $xdrBaseUrl
            Filters               = $Filters
            PageSize              = $PageSize
            MaxRetries            = $MaxRetries
            RetryDelaySeconds     = $RetryDelaySeconds
            RequestTimeoutSeconds = $RequestTimeoutSeconds
            MaxPagesPerChunk      = 10000
            MaxCountMismatchRestarts = 1
            PartsPath             = $runTempPath
            CookieData            = $cookieData
            HeadersData           = $headersData
        }

        $workerScriptText = (New-XdrCloudAppsActivityTimelineExportWorker).ToString()
        $statusMap = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
        $chunkScript = {
            param($Chunk, $Params, $StatusMap, $WorkerText)

            $worker = [scriptblock]::Create($WorkerText)
            do {
                $result = & $worker -chunk $Chunk -sharedParameters $Params -statusMap $StatusMap
                if ($result.Success -or
                    [string]$result.FailureClass -notin @('PartialResponse', 'TransientHttp', 'Transport', 'Protocol') -or
                    [int]$Chunk.Attempt -ge [int]$Params.MaxCountMismatchRestarts) {
                    break
                }
                $Chunk.Attempt = [int]$Chunk.Attempt + 1
            } while ($true)

            return $result
        }

        $operationStart = [System.Diagnostics.Stopwatch]::StartNew()
        $results = @()
        try {
            if ($PSVersionTable.PSVersion.Major -ge 7) {
                $parallelJob = Start-ThreadJob -ScriptBlock {
                    param($Chunks, $Throttle, $Params, $StatusMap, $WorkerText, $WrapperText)
                    $Chunks | ForEach-Object -Parallel {
                        & ([scriptblock]::Create($using:WrapperText)) -Chunk $_ -Params $using:Params -StatusMap $using:StatusMap -WorkerText $using:WorkerText
                    } -ThrottleLimit $Throttle
                } -ArgumentList $dateChunks.ToArray(), $ThrottleLimit, $baseParams, $statusMap, $workerScriptText, $chunkScript.ToString()

                $lastProgress = [System.Diagnostics.Stopwatch]::StartNew()
                $lastCompleted = 0
                while ($parallelJob.State -in @('NotStarted', 'Running')) {
                    if ($operationStart.Elapsed.TotalSeconds -gt $TimeoutSeconds) {
                        Stop-Job -Job $parallelJob -ErrorAction SilentlyContinue
                        throw "Activity timeline timed out after $TimeoutSeconds seconds."
                    }
                    $completedFiles = @(Get-ChildItem -Path $runTempPath -Filter 'chunk_*.ndjson' -ErrorAction SilentlyContinue).Count
                    $recentProgress = @($statusMap.Values | Where-Object { ([datetime]::UtcNow - $_.UpdatedUtc).TotalSeconds -lt 60 }).Count -gt 0
                    if ($completedFiles -gt $lastCompleted -or $recentProgress) {
                        $lastCompleted = $completedFiles
                        $lastProgress.Restart()
                    }
                    elseif ($lastProgress.Elapsed.TotalSeconds -gt 180 -and $completedFiles -lt $dateChunks.Count) {
                        Stop-Job -Job $parallelJob -ErrorAction SilentlyContinue
                        throw 'Activity timeline stalled with no chunk or page progress for 180 seconds.'
                    }
                    $percent = [math]::Min(99, [math]::Round(($completedFiles / [math]::Max(1, $dateChunks.Count)) * 100))
                    Write-Progress -Activity 'Retrieving Cloud Apps Activity Timeline' -Status "Downloaded $completedFiles of $($dateChunks.Count) chunks" -PercentComplete $percent
                    Start-Sleep -Milliseconds 300
                }
                $results = Receive-Job -Job $parallelJob -Wait
                Remove-Job -Job $parallelJob -Force
            }
            else {
                foreach ($chunk in $dateChunks) {
                    $results += & $chunkScript -Chunk $chunk -Params $baseParams -StatusMap $statusMap -WorkerText $workerScriptText
                }
            }

            Write-Progress -Activity 'Retrieving Cloud Apps Activity Timeline' -Completed
            $failures = @($results | Where-Object { -not $_.Success })
            if ($failures.Count -gt 0 -and -not $AllowPartial) {
                $failureDetails = $failures | Sort-Object ChunkIndex | ForEach-Object {
                    "chunk $($_.ChunkIndex): $($_.Error)"
                }
                throw "Failed to retrieve Cloud Apps activity chunks: $($failureDetails -join '; '). Re-run with -AllowPartial to return completed chunks."
            }
            elseif ($failures.Count -gt 0) {
                $failureDetails = $failures | Sort-Object ChunkIndex | ForEach-Object {
                    "chunk $($_.ChunkIndex): $($_.Error)"
                }
                Write-Warning "Returning partial timeline data; failed chunks: $($failureDetails -join '; ')"
            }

            $fromUtc = $FromDate.ToUniversalTime()
            $toUtc = $ToDate.ToUniversalTime()
            $partFiles = @(
                $results |
                    Where-Object { $_.Success -and $_.FilePath -and (Test-Path -LiteralPath $_.FilePath) } |
                    ForEach-Object { Get-Item -LiteralPath $_.FilePath } |
                    Sort-Object Name
            )

            if ($ExportPath -and $ExportFormat -eq 'Ndjson' -and -not $PassThru -and -not $IncludeThreatScores) {
                $parent = Split-Path -Path $ExportPath -Parent
                if ($parent -and -not (Test-Path $parent)) { New-Item -Path $parent -ItemType Directory -Force | Out-Null }

                $seenExportKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                $exportSha256 = [System.Security.Cryptography.SHA256]::Create()
                $exportCount = 0
                $writer = [System.IO.StreamWriter]::new($ExportPath, $false, [System.Text.Encoding]::UTF8)
                try {
                    foreach ($file in @($partFiles | Sort-Object Name -Descending)) {
                        foreach ($activity in @(Read-XdrCloudAppsActivityPartFile -File $file -AllowPartial:$AllowPartial)) {
                            $eventUtc = Get-XdrCloudAppsActivityEventTime -Activity $activity

                            if ($null -eq $eventUtc -or $eventUtc -lt $fromUtc -or $eventUtc -ge $toUtc) {
                                continue
                            }

                            $stableKey = Get-XdrCloudAppsActivityStableKey -Activity $activity -Sha256 $exportSha256

                            if ($seenExportKeys.Add($stableKey)) {
                                $writer.WriteLine(($activity | ConvertTo-Json -Depth 20 -Compress))
                                $exportCount++
                            }
                        }
                    }
                }
                finally {
                    $writer.Dispose()
                    $exportSha256.Dispose()
                }

                $operationStart.Stop()
                return [PSCustomObject]@{
                    PSTypeName       = 'XdrCloudAppsActivityTimelineExport'
                    ExportPath       = $ExportPath
                    ExportFormat     = 'Ndjson'
                    TotalEvents      = $exportCount
                    TotalChunks      = $dateChunks.Count
                    FailedChunks     = @($failures).Count
                    WallClockSeconds = [math]::Round($operationStart.Elapsed.TotalSeconds, 2)
                    FromDate         = $FromDate
                    ToDate           = $ToDate
                }
            }

            $eventRows = [System.Collections.Generic.List[object]]::new()
            $seenKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            $sha256 = [System.Security.Cryptography.SHA256]::Create()
            foreach ($file in $partFiles) {
                foreach ($activity in @(Read-XdrCloudAppsActivityPartFile -File $file -AllowPartial:$AllowPartial)) {
                    $eventUtc = Get-XdrCloudAppsActivityEventTime -Activity $activity

                    if ($null -eq $eventUtc -or $eventUtc -lt $fromUtc -or $eventUtc -ge $toUtc) {
                        continue
                    }

                    $stableKey = Get-XdrCloudAppsActivityStableKey -Activity $activity -Sha256 $sha256

                    if ($seenKeys.Add($stableKey)) {
                        $activity.PSObject.TypeNames.Insert(0, 'XdrCloudAppsActivity')
                        $eventRows.Add([PSCustomObject]@{
                            Event        = $activity
                            TimestampKey = $eventUtc.ToString('o')
                            StableKey    = $stableKey
                        })
                    }
                }
            }
            $sha256.Dispose()

            $sortedEvents = $eventRows |
                Sort-Object -Property @{ Expression = 'TimestampKey'; Descending = $true }, @{ Expression = 'StableKey'; Descending = $false } |
                ForEach-Object { $_.Event }

            if ($IncludeThreatScores -and $sortedEvents.Count -gt 0) {
                if ($FromDate -lt $regularBoundaryUtc) {
                    Write-Warning 'Threat scores are only requested for recent Cloud Apps activities; archived events will not have scores.'
                }
                $recordIds = @($sortedEvents | ForEach-Object { Get-XdrCloudAppsObjectValue -InputObject $_ -Name '_id' } | Where-Object { $_ })
                for ($i = 0; $i -lt $recordIds.Count; $i += 500) {
                    $batchEnd = [math]::Min($i + 499, $recordIds.Count - 1)
                    $batchIds = $recordIds[$i..$batchEnd]
                    try {
                        $scores = Get-XdrCloudAppsActivityThreatScore -RecordIds $batchIds -StartDate $FromDate -EndDate $ToDate
                        $scoreMap = @{}
                        foreach ($score in @($scores.data)) {
                            if ($score.recordId) { $scoreMap[$score.recordId] = $score }
                        }
                        foreach ($activity in $sortedEvents) {
                            $activityId = Get-XdrCloudAppsObjectValue -InputObject $activity -Name '_id'
                            if ($activityId -and $scoreMap.ContainsKey($activityId)) {
                                if ($activity -is [System.Collections.IDictionary]) {
                                    $activity['ThreatScore'] = $scoreMap[$activityId]
                                }
                                else {
                                    $activity | Add-Member -NotePropertyName ThreatScore -NotePropertyValue $scoreMap[$activityId] -Force
                                }
                            }
                        }
                    }
                    catch {
                        Write-Warning "Failed to enrich Cloud Apps activity threat scores: $($_.Exception.Message)"
                    }
                }
            }

            $operationStart.Stop()
            $successCount = @($results | Where-Object { $_.Success }).Count
            $eventCount = @($sortedEvents).Count
            Write-Information "Retrieved $eventCount Cloud Apps activities from $successCount chunk(s) in $([math]::Round($operationStart.Elapsed.TotalSeconds, 1)) seconds." -InformationAction Continue

            if ($ExportPath) {
                $parent = Split-Path -Path $ExportPath -Parent
                if ($parent -and -not (Test-Path $parent)) { New-Item -Path $parent -ItemType Directory -Force | Out-Null }
                if ($ExportFormat -eq 'Ndjson') {
                    $writer = [System.IO.StreamWriter]::new($ExportPath, $false, [System.Text.Encoding]::UTF8)
                    try {
                        foreach ($activity in $sortedEvents) {
                            $writer.WriteLine(($activity | ConvertTo-Json -Depth 20 -Compress))
                        }
                    }
                    finally {
                        $writer.Dispose()
                    }
                }
                elseif ($Compress) {
                    $sortedEvents | ConvertTo-Json -Depth 20 -Compress | Set-Content -Path $ExportPath -Encoding UTF8
                }
                else {
                    $sortedEvents | ConvertTo-Json -Depth 20 | Set-Content -Path $ExportPath -Encoding UTF8
                }
                if (-not $PassThru) {
                    return [PSCustomObject]@{
                        PSTypeName       = 'XdrCloudAppsActivityTimelineExport'
                        ExportPath       = $ExportPath
                        ExportFormat     = $ExportFormat
                        TotalEvents      = $eventCount
                        TotalChunks      = $dateChunks.Count
                        FailedChunks     = @($failures).Count
                        WallClockSeconds = [math]::Round($operationStart.Elapsed.TotalSeconds, 2)
                        FromDate         = $FromDate
                        ToDate           = $ToDate
                    }
                }
            }

            return $sortedEvents
        }
        finally {
            Get-ChildItem -Path $runTempPath -Filter 'progress_*.txt' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
            if (-not $KeepTempFiles -and (Test-Path $runTempPath)) {
                Remove-Item -Path $runTempPath -Recurse -Force -ErrorAction SilentlyContinue
            }
            elseif ($KeepTempFiles) {
                Write-Information "Temporary Cloud Apps timeline files preserved in: $runTempPath" -InformationAction Continue
            }
        }
    }
}
