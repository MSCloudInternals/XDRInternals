function Export-XdrEndpointDeviceTimeline {
    <#
    .SYNOPSIS
        Exports a Microsoft Defender XDR device timeline to NDJSON.

    .DESCRIPTION
        Exports a bounded device timeline through the Defender XDR portal timeline API.
        The requested UTC range is divided into fixed newest-first intervals and downloaded
        in parallel background runspaces. Each completed interval is written as an atomic
        UTF-8 NDJSON part with in-flight SHA-256 verification and recorded in a resumable
        manifest.

        To prevent silent event loss when a page ends partway through a tied 100-nanosecond
        timestamp, the worker performs a bounded exact-tick boundary check whenever the
        service continuation steps past the page tail timestamp, recovering cut-off events
        in O(1) memory with exact payload multiplicity.

        The final file is assembled without parsing or reserializing completed parts. A
        failed run preserves validated parts for the next identical invocation and never
        overwrites an existing destination until the replacement is verified.

    .PARAMETER DeviceId
        The 40-character Defender for Endpoint device identifier. Accepts pipeline input
        and aliases MachineId and SenseMachineId.

    .PARAMETER MachineDnsName
        The DNS name of the machine. Resolves the device identifier automatically and passes
        machineDnsName to the timeline API.

    .PARAMETER FromDate
        Inclusive beginning of the export range. Converted to UTC. Defaults to 1 hour ago
        when neither FromDate nor LastNDays is specified.

    .PARAMETER ToDate
        Exclusive end of the export range. Converted to UTC. Defaults to the current UTC time.
        A maximum range of 180 days is supported.

    .PARAMETER LastNDays
        Specifies the number of days to look back from the current UTC time. Overrides
        FromDate and ToDate. For deterministic resumable runs, prefer explicit FromDate
        and ToDate values.

    .PARAMETER Path
        Destination NDJSON file. The path must end in .ndjson.

    .PARAMETER IncludeSentinelEvents
        Includes Microsoft Sentinel events in the exported timeline.

    .PARAMETER SkipIdentityEvents
        Skip generating and including identity events. By default, identity events are included.

    .PARAMETER SkipMdiOnlyEvents
        Skip MDI-only events. By default, MDI-only events are supported.

    .PARAMETER MarkedEventsOnly
        Only export events that have been marked in the timeline.

    .PARAMETER EventsGroups
        Filter exported events server-side by one or more event group categories.

    .PARAMETER DataTypes
        Filter exported events server-side by data type (Events, Techniques).

    .PARAMETER SourceProviders
        Filter exported events server-side by source provider (MDE, MDI).

    .PARAMETER DoNotUseCache
        Bypass the Defender API cache when retrieving timeline data.

    .PARAMETER ForceUseCache
        Force using the Defender API cache when retrieving timeline data.

    .PARAMETER PageSize
        Number of events requested per page (1-1000). Defaults to 1000.

    .PARAMETER ChunkHours
        Size of each parallel time window in hours (1-24). Defaults to 4.

    .PARAMETER ThrottleLimit
        Maximum number of concurrent interval workers (1-16). Defaults to 4.

    .PARAMETER Force
        Replaces an existing export and discards incompatible resumable state at Path. The
        existing destination remains intact until the validated replacement is published.
        To resume an interrupted replacement, omit Force and repeat the same request.

    .EXAMPLE
        Export-XdrEndpointDeviceTimeline -DeviceId $deviceId -FromDate (Get-Date).AddDays(-7) -ToDate (Get-Date) -Path '.\timeline-7d.ndjson'
        Exports a 7-day device timeline to NDJSON and returns a summary object.

    .EXAMPLE
        Export-XdrEndpointDeviceTimeline -DeviceId $deviceId -LastNDays 30 -Path '.\timeline-30d.ndjson' -IncludeSentinelEvents
        Exports the last 30 days of device timeline events including Sentinel events.

    .EXAMPLE
        Export-XdrEndpointDeviceTimeline -MachineDnsName 'workstation01.contoso.com' -FromDate $from -ToDate $to -Path '.\ws01.ndjson' -EventsGroups Processes,Network
        Resolves the device by DNS name and exports only Process and Network event groups.

    .OUTPUTS
        PSCustomObject
        Returns output path, manifest path, event/page/boundary-recovery counts, file size,
        SHA-256 hash, elapsed time, and resume metadata.
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding(DefaultParameterSetName = 'ByDeviceId')]
    param (
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName, ParameterSetName = 'ByDeviceId')]
        [Alias('MachineId', 'SenseMachineId')]
        [ValidateLength(40, 40)]
        [ValidatePattern('^[0-9a-fA-F]{40}$')]
        [string]$DeviceId,

        [Parameter(Mandatory, ParameterSetName = 'ByMachineDnsName')]
        [ValidateNotNullOrEmpty()]
        [string]$MachineDnsName,

        [Parameter()]
        [datetime]$FromDate = ((Get-Date).AddHours(-1)),

        [Parameter()]
        [datetime]$ToDate = (Get-Date),

        [Parameter()]
        [ValidateRange(1, 180)]
        [int]$LastNDays,

        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter()]
        [switch]$IncludeSentinelEvents,

        [Parameter()]
        [switch]$SkipIdentityEvents,

        [Parameter()]
        [switch]$SkipMdiOnlyEvents,

        [Parameter()]
        [switch]$MarkedEventsOnly,

        [Parameter()]
        [ValidateSet('AlertsRelatedEvents', 'AntiVirus', 'AppGuard', 'AppControl', 'ExploitGuard', 'Files', 'Firewall', 'Network', 'Processes', 'Registry', 'ResponseActions', 'ScheduledTask', 'SmartScreen', 'Other', 'UserActivity')]
        [string[]]$EventsGroups,

        [Parameter()]
        [ValidateSet('Events', 'Techniques')]
        [string[]]$DataTypes,

        [Parameter()]
        [ValidateSet('MDE', 'MDI')]
        [string[]]$SourceProviders,

        [Parameter()]
        [switch]$DoNotUseCache,

        [Parameter()]
        [switch]$ForceUseCache,

        [Parameter()]
        [ValidateRange(1, 1000)]
        [int]$PageSize = 1000,

        [Parameter()]
        [ValidateRange(1, 24)]
        [int]$ChunkHours = 4,

        [Parameter()]
        [ValidateRange(1, 16)]
        [int]$ThrottleLimit = 4,

        [Parameter()]
        [switch]$Force
    )

    begin {
        if ($PSVersionTable.PSVersion.Major -lt 7) {
            throw 'Export-XdrEndpointDeviceTimeline requires PowerShell 7 or later.'
        }
        if ($DoNotUseCache -and $ForceUseCache) {
            throw 'DoNotUseCache and ForceUseCache cannot both be specified.'
        }
        Update-XdrConnectionSettings
    }

    process {
        $operationStopwatch = [System.Diagnostics.Stopwatch]::StartNew()

        if ($PSBoundParameters.ContainsKey('LastNDays')) {
            $rangeEnd = [datetime]::UtcNow
            $rangeStart = $rangeEnd.AddDays(-$LastNDays)
        } else {
            $rangeStart = $FromDate.ToUniversalTime()
            $rangeEnd = $ToDate.ToUniversalTime()
        }

        if ($rangeStart -ge $rangeEnd) {
            throw 'FromDate must be before ToDate.'
        }
        if (($rangeEnd - $rangeStart).TotalDays -gt 180) {
            throw 'The time range between FromDate and ToDate cannot exceed 180 days.'
        }

        $resolvedDeviceId = $DeviceId
        if ($PSCmdlet.ParameterSetName -eq 'ByMachineDnsName') {
            Write-Verbose "Looking up device by DNS name: $MachineDnsName"
            $deviceLookup = Get-XdrEndpointDevice -MachineSearchPrefix $MachineDnsName | Select-Object -First 1
            if (-not $deviceLookup -or [string]::IsNullOrWhiteSpace([string]$deviceLookup.MachineId)) {
                throw "Could not resolve device with DNS name '$MachineDnsName'."
            }
            $resolvedDeviceId = [string]$deviceLookup.MachineId
        }

        $outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        if ([System.IO.Path]::GetExtension($outputPath) -ine '.ndjson') {
            throw "Path '$Path' must use the .ndjson extension."
        }
        if (Test-Path -LiteralPath $outputPath -PathType Container) {
            throw "Path '$Path' resolves to a directory."
        }

        $outputDirectory = Split-Path -Parent $outputPath
        if ($outputDirectory -and -not (Test-Path -LiteralPath $outputDirectory)) {
            New-Item -Path $outputDirectory -ItemType Directory -Force -ErrorAction Stop | Out-Null
        }

        $manifestPath = "$outputPath.manifest.json"
        $manifestPartialPath = "$manifestPath.partial"
        $partsPath = "$outputPath.parts"
        $outputPartialPath = "$outputPath.partial"
        $replaceExistingOutput = $Force.IsPresent -and (Test-Path -LiteralPath $outputPath -PathType Leaf)

        $writeManifest = {
            param($ManifestObj, $TargetPath, $TempPath)

            $ManifestObj.UpdatedUtc = [datetime]::UtcNow.ToString('o')
            $manifestJson = $ManifestObj | ConvertTo-Json -Depth 16
            [System.IO.File]::WriteAllText($TempPath, $manifestJson, [System.Text.UTF8Encoding]::new($false))
            [System.IO.File]::Move($TempPath, $TargetPath, $true)
        }

        $normalizedEventsGroups = if ($EventsGroups) { @($EventsGroups | Sort-Object -Unique) } else { @() }
        $normalizedDataTypes = if ($DataTypes) { @($DataTypes | Sort-Object -Unique) } else { @() }
        $normalizedSourceProviders = if ($SourceProviders) { @($SourceProviders | Sort-Object -Unique) } else { @() }

        $requestOptions = [ordered]@{
            GenerateIdentityEvents = -not $SkipIdentityEvents.IsPresent
            IncludeIdentityEvents  = -not $SkipIdentityEvents.IsPresent
            SupportMdiOnlyEvents   = -not $SkipMdiOnlyEvents.IsPresent
            IncludeSentinelEvents  = $IncludeSentinelEvents.IsPresent
            MarkedEventsOnly       = $MarkedEventsOnly.IsPresent
            DoNotUseCache          = $DoNotUseCache.IsPresent
            ForceUseCache          = $ForceUseCache.IsPresent
            MachineDnsName         = if ($PSCmdlet.ParameterSetName -eq 'ByMachineDnsName') { $MachineDnsName } else { $null }
            EventsGroups           = $normalizedEventsGroups
            DataTypes              = $normalizedDataTypes
            SourceProviders        = $normalizedSourceProviders
        }

        $filterFingerprintBytes = [System.Text.Encoding]::UTF8.GetBytes(($requestOptions | ConvertTo-Json -Depth 10 -Compress))
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $filterFingerprint = [System.BitConverter]::ToString($sha.ComputeHash($filterFingerprintBytes)).Replace('-', '').ToLowerInvariant()
        } finally {
            $sha.Dispose()
        }

        $requestTimeoutSeconds = 120
        $maxRetries = 5
        $maxChunkRestarts = 2
        $maxPagesPerChunk = 10000
        $baseUrl = Get-XdrPortalBaseUrl
        $manifest = $null
        $resumedChunkCount = 0

        if ($Force) {
            foreach ($staleFile in @($manifestPath, $manifestPartialPath, $outputPartialPath)) {
                if (Test-Path -LiteralPath $staleFile) {
                    Remove-Item -LiteralPath $staleFile -Force -ErrorAction Stop
                }
            }
            if (Test-Path -LiteralPath $partsPath) {
                Remove-Item -LiteralPath $partsPath -Recurse -Force -ErrorAction Stop
            }
        } elseif (Test-Path -LiteralPath $manifestPath) {
            try {
                $manifest = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -AsHashtable -Depth 16 -ErrorAction Stop
            } catch {
                throw "Manifest '$manifestPath' could not be read. Use -Force to start a new export. $($_.Exception.Message)"
            }

            $compatible =
                [int]$manifest.SchemaVersion -eq 2 -and
                [string]$manifest.DeviceId -eq $resolvedDeviceId -and
                ([datetime]$manifest.FromDateUtc).ToUniversalTime().Ticks -eq $rangeStart.Ticks -and
                ([datetime]$manifest.ToDateUtc).ToUniversalTime().Ticks -eq $rangeEnd.Ticks -and
                [string]$manifest.FilterFingerprint -eq $filterFingerprint -and
                [int]$manifest.ChunkHours -eq $ChunkHours -and
                [int]$manifest.PageSize -eq $PageSize

            if (-not $compatible) {
                throw "Manifest '$manifestPath' does not match this request. Use -Force to discard it or choose another Path."
            }
        }

        if (-not $Force -and (Test-Path -LiteralPath $outputPath -PathType Leaf)) {
            if (-not $manifest) {
                throw "Path '$outputPath' already exists. Use -Force to replace it."
            }

            $summary = $manifest.Summary
            $hasPublishMetadata =
                [string]$manifest.State -eq 'Finalizing' -and
                $summary -and
                $null -ne $summary.FileBytes -and
                -not [string]::IsNullOrWhiteSpace([string]$summary.FileSha256)

            $publishedFile = Get-Item -LiteralPath $outputPath -ErrorAction Stop
            $publishedFileIsValid = $hasPublishMetadata -and $publishedFile.Length -eq [long]$summary.FileBytes
            if ($publishedFileIsValid) {
                $publishedHash = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash.ToLowerInvariant()
                $publishedFileIsValid = $publishedHash -eq [string]$summary.FileSha256
            }

            if (-not $publishedFileIsValid) {
                $replacement = $manifest.Replacement
                $priorOutputIsValid =
                    [string]$manifest.State -in @('InProgress', 'Failed', 'Finalizing') -and
                    $replacement -and
                    $null -ne $replacement.FileBytes -and
                    -not [string]::IsNullOrWhiteSpace([string]$replacement.FileSha256) -and
                    $publishedFile.Length -eq [long]$replacement.FileBytes
                if ($priorOutputIsValid) {
                    $priorOutputIsValid = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash.ToLowerInvariant() -eq [string]$replacement.FileSha256
                }
                if (-not $priorOutputIsValid) {
                    throw "Path '$outputPath' already exists and does not match an authorized replacement or a published Finalizing export. Use -Force to replace it."
                }
                $replaceExistingOutput = $true
            } else {
                $partsRetained = $false
                if (Test-Path -LiteralPath $partsPath) {
                    try {
                        Remove-Item -LiteralPath $partsPath -Recurse -Force -ErrorAction Stop
                    } catch {
                        $partsRetained = $true
                        Write-Warning "The published export was recovered, but temporary part files could not be removed from '$partsPath': $($_.Exception.Message)"
                    }
                }
                $operationStopwatch.Stop()
                $manifest.State = 'Complete'
                $manifest.Summary.PartsRetained = $partsRetained
                $manifest.Summary.CompletedUtc = [datetime]::UtcNow.ToString('o')
                & $writeManifest $manifest $manifestPath $manifestPartialPath

                Write-Information "Recovered the completed endpoint timeline export at '$outputPath'." -InformationAction Continue
                return [PSCustomObject]@{
                    OutputPath              = $outputPath
                    ManifestPath            = $manifestPath
                    TotalEvents             = [long]$summary.EventCount
                    TotalPages              = [long]$summary.PageCount
                    BoundaryProbes          = [long]$summary.BoundaryProbeCount
                    RecoveredBoundaryEvents = [long]$summary.RecoveredBoundaryEvents
                    TotalRetries            = [long]$summary.RetryCount
                    TotalChunkRestarts      = [long]$summary.ChunkRestartCount
                    TotalChunks             = @($manifest.Chunks).Count
                    ResumedChunks           = [long]$summary.ResumedChunkCount
                    FileBytes               = [long]$summary.FileBytes
                    FileSha256              = [string]$summary.FileSha256
                    MissingTimestampCount   = [long]$summary.MissingTimestampCount
                    BoundaryTimestampCount  = [long]$summary.BoundaryTimestampCount
                    MergeSeconds            = [double]$summary.MergeSeconds
                    ElapsedSeconds          = [double]$summary.ElapsedSeconds
                    TemporaryPartsRetained  = $partsRetained
                }
            }
        }

        if (Test-Path -LiteralPath $manifestPartialPath) {
            Remove-Item -LiteralPath $manifestPartialPath -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $outputPartialPath) {
            Remove-Item -LiteralPath $outputPartialPath -Force -ErrorAction SilentlyContinue
        }

        if (-not $manifest) {
            $plannedChunks = @(New-XdrEndpointTimelineChunks -FromDateUtc $rangeStart -ToDateUtc $rangeEnd -ChunkHours $ChunkHours)
            $manifestChunks = @(
                foreach ($plannedChunk in $plannedChunks) {
                    [ordered]@{
                        Index                   = $plannedChunk.Index
                        FromDateUtc             = $plannedChunk.FromDate.ToString('o')
                        ToDateUtc               = $plannedChunk.ToDate.ToString('o')
                        DurationTicks           = $plannedChunk.DurationTicks
                        FileName                = $plannedChunk.FileName
                        Status                  = 'Pending'
                        EventCount              = 0L
                        PageCount               = 0
                        BoundaryProbeCount      = 0
                        RecoveredBoundaryEvents = 0L
                        RetryCount              = 0
                        AttemptCount            = 0
                        FileBytes               = 0L
                        FileSha256              = $null
                        MissingTimestampCount   = 0L
                        BoundaryTimestampCount  = 0L
                        ElapsedSeconds          = 0.0
                        Error                   = $null
                    }
                }
            )

            $replacementMetadata = if ($replaceExistingOutput) {
                [ordered]@{
                    FileBytes  = (Get-Item -LiteralPath $outputPath -ErrorAction Stop).Length
                    FileSha256 = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                }
            } else {
                $null
            }

            $manifest = [ordered]@{
                SchemaVersion         = 2
                State                 = 'InProgress'
                DeviceId              = $resolvedDeviceId
                FromDateUtc           = $rangeStart.ToString('o')
                ToDateUtc             = $rangeEnd.ToString('o')
                IncludeSentinelEvents = $IncludeSentinelEvents.IsPresent
                FilterFingerprint     = $filterFingerprint
                RequestOptions        = $requestOptions
                ChunkHours            = $ChunkHours
                PageSize              = $PageSize
                Replacement           = $replacementMetadata
                Ordering              = 'NewestTimeWindowFirst;ApiEventOrderPreserved'
                CreatedUtc            = [datetime]::UtcNow.ToString('o')
                UpdatedUtc            = [datetime]::UtcNow.ToString('o')
                Chunks                = $manifestChunks
                Summary               = $null
            }
        }

        New-Item -Path $partsPath -ItemType Directory -Force -ErrorAction Stop | Out-Null

        foreach ($manifestChunk in @($manifest.Chunks)) {
            if ([string]$manifestChunk.Status -eq 'Completed') {
                $partPath = Join-Path $partsPath ([string]$manifestChunk.FileName)
                $partIsValid = Test-Path -LiteralPath $partPath -PathType Leaf
                if ($partIsValid) {
                    $partItem = Get-Item -LiteralPath $partPath
                    $partIsValid = $partItem.Length -eq [long]$manifestChunk.FileBytes
                }
                if ($partIsValid) {
                    $actualHash = (Get-FileHash -LiteralPath $partPath -Algorithm SHA256).Hash.ToLowerInvariant()
                    $partIsValid = $actualHash -eq [string]$manifestChunk.FileSha256
                }

                if ($partIsValid) {
                    $resumedChunkCount++
                } else {
                    if (Test-Path -LiteralPath $partPath) {
                        Remove-Item -LiteralPath $partPath -Force -ErrorAction SilentlyContinue
                    }
                    $manifestChunk.Status = 'Pending'
                    $manifestChunk.EventCount = 0L
                    $manifestChunk.PageCount = 0
                    $manifestChunk.BoundaryProbeCount = 0
                    $manifestChunk.RecoveredBoundaryEvents = 0L
                    $manifestChunk.RetryCount = 0
                    $manifestChunk.AttemptCount = 0
                    $manifestChunk.FileBytes = 0L
                    $manifestChunk.FileSha256 = $null
                    $manifestChunk.MissingTimestampCount = 0L
                    $manifestChunk.BoundaryTimestampCount = 0L
                    $manifestChunk.ElapsedSeconds = 0.0
                    $manifestChunk.Error = 'Previously completed part failed resume validation and was scheduled again.'
                }
            } elseif ([string]$manifestChunk.Status -eq 'Failed') {
                $manifestChunk.Status = 'Pending'
                $manifestChunk.EventCount = 0L
                $manifestChunk.PageCount = 0
                $manifestChunk.BoundaryProbeCount = 0
                $manifestChunk.RecoveredBoundaryEvents = 0L
                $manifestChunk.RetryCount = 0
                $manifestChunk.AttemptCount = 0
                $manifestChunk.FileBytes = 0L
                $manifestChunk.FileSha256 = $null
                $manifestChunk.MissingTimestampCount = 0L
                $manifestChunk.BoundaryTimestampCount = 0L
                $manifestChunk.ElapsedSeconds = 0.0
                $manifestChunk.Error = $null
            }
        }

        $manifest.State = 'InProgress'
        & $writeManifest $manifest $manifestPath $manifestPartialPath

        $cookieData = @(
            foreach ($cookie in $script:session.Cookies.GetCookies([uri]$baseUrl)) {
                [PSCustomObject]@{
                    Name   = $cookie.Name
                    Value  = $cookie.Value
                    Domain = $cookie.Domain
                    Path   = $cookie.Path
                }
            }
        )
        $headersData = @{}
        foreach ($headerName in $script:headers.Keys) {
            $headersData[$headerName] = $script:headers[$headerName]
        }

        $sharedParameters = @{
            BaseUrl               = $baseUrl
            DeviceId              = $resolvedDeviceId
            RequestOptions        = $requestOptions
            PageSize              = $PageSize
            MaxRetries            = $maxRetries
            RequestTimeoutSeconds = $requestTimeoutSeconds
            MaxPagesPerChunk      = $maxPagesPerChunk
            PartsPath             = $partsPath
            CookieData            = $cookieData
            HeadersData           = $headersData
        }

        $pendingChunks = @(
            foreach ($manifestChunk in @($manifest.Chunks | Where-Object { [string]$_['Status'] -eq 'Pending' } | Sort-Object { [int]$_['Index'] })) {
                [PSCustomObject]@{
                    Index         = [int]$manifestChunk.Index
                    FromDate      = [datetime]$manifestChunk.FromDateUtc
                    ToDate        = [datetime]$manifestChunk.ToDateUtc
                    DurationTicks = [long]$manifestChunk.DurationTicks
                    FileName      = [string]$manifestChunk.FileName
                    Attempt       = [int]$manifestChunk.AttemptCount
                }
            }
        )

        $totalChunkCount = @($manifest.Chunks).Count
        $initialCompletedCount = @($manifest.Chunks | Where-Object { [string]$_['Status'] -eq 'Completed' }).Count
        $initialCompletedEvents = [long](($manifest.Chunks | Where-Object { [string]$_['Status'] -eq 'Completed' } | ForEach-Object { [long]$_.EventCount } | Measure-Object -Sum).Sum)

        Write-Information "Endpoint timeline export: $totalChunkCount window(s) (${ChunkHours}h each), $resumedChunkCount resumed, throttle=$ThrottleLimit, pageSize=$PageSize, output='$outputPath'." -InformationAction Continue

        # Register EndpointTimeline helpers via InitialSessionState (zero Function-drive stringification).
        $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
        $workerHelpers = @(
            'Get-XdrEndpointTimelineEventTimestampUtc',
            'ConvertTo-XdrEndpointTimelineCanonicalObject',
            'Get-XdrEndpointTimelineCanonicalJson',
            'New-XdrEndpointTimelineRequestUri',
            'Resolve-XdrEndpointTimelinePrevUri',
            'Invoke-XdrEndpointTimelinePageFetch',
            'Invoke-XdrEndpointTimelineChunk'
        )
        foreach ($helperName in $workerHelpers) {
            $cmd = Get-Command -Name $helperName -CommandType Function -ErrorAction Stop | Select-Object -First 1
            $entry = [System.Management.Automation.Runspaces.SessionStateFunctionEntry]::new($cmd.Name, $cmd.Definition)
            $iss.Commands.Add($entry)
        }

        $statusMap = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
        $chunkQueue = [System.Collections.Generic.Queue[object]]::new()
        foreach ($pendingChunk in $pendingChunks) {
            $chunkQueue.Enqueue($pendingChunk)
        }

        $runspacePool = [runspacefactory]::CreateRunspacePool(1, $ThrottleLimit, $iss, $Host)
        $activeJobs = [System.Collections.Generic.List[object]]::new()
        $completedDuringRunCount = 0
        $completedDuringRunEvents = 0L
        $failureResults = [System.Collections.Generic.List[object]]::new()
        $stopScheduling = $false
        $lastProgressUpdate = [datetime]::MinValue

        $startChunkJob = {
            param($ChunkToRun)

            $ps = [powershell]::Create()
            $ps.RunspacePool = $runspacePool
            [void]$ps.AddCommand('Invoke-XdrEndpointTimelineChunk')
            [void]$ps.AddParameter('Chunk', $ChunkToRun)
            [void]$ps.AddParameter('SharedParameters', $sharedParameters)
            [void]$ps.AddParameter('StatusMap', $statusMap)
            return [PSCustomObject]@{
                PowerShell = $ps
                Handle     = $ps.BeginInvoke()
                Chunk      = $ChunkToRun
            }
        }

        try {
            $runspacePool.Open()
            while ($chunkQueue.Count -gt 0 -and $activeJobs.Count -lt $ThrottleLimit) {
                $activeJobs.Add((& $startChunkJob $chunkQueue.Dequeue()))
            }

            while ($activeJobs.Count -gt 0) {
                $completedJobs = @($activeJobs | Where-Object { $_.Handle.IsCompleted })
                foreach ($job in $completedJobs) {
                    try {
                        $jobOutput = @($job.PowerShell.EndInvoke($job.Handle))
                        $result = $jobOutput | Select-Object -Last 1
                        if (-not $result) {
                            throw "Chunk $($job.Chunk.Index) returned no result."
                        }
                    } catch {
                        $result = [PSCustomObject]@{
                            Success                 = $false
                            ChunkIndex              = [int]$job.Chunk.Index
                            EventCount              = 0L
                            PageCount               = 0
                            BoundaryProbeCount      = 0
                            RecoveredBoundaryEvents = 0L
                            FileBytes               = 0L
                            FileSha256              = $null
                            MissingTimestampCount   = 0L
                            BoundaryTimestampCount  = 0L
                            ElapsedSeconds          = 0.0
                            RetryCount              = 0
                            Error                   = "Chunk $($job.Chunk.Index) worker failed before returning a structured result."
                            FailureClass            = 'WorkerFailure'
                        }
                    } finally {
                        $job.PowerShell.Dispose()
                        [void]$activeJobs.Remove($job)
                    }

                    $manifestChunk = @($manifest.Chunks | Where-Object { [int]$_['Index'] -eq [int]$result.ChunkIndex })[0]
                    $manifestChunk.RetryCount = [int]$manifestChunk.RetryCount + [int]$result.RetryCount
                    $manifestChunk.AttemptCount = [int]$job.Chunk.Attempt
                    $manifestChunk.ElapsedSeconds = [double]$manifestChunk.ElapsedSeconds + [double]$result.ElapsedSeconds

                    if ($result.Success) {
                        $manifestChunk.Status = 'Completed'
                        $manifestChunk.EventCount = [long]$result.EventCount
                        $manifestChunk.PageCount = [int]$result.PageCount
                        $manifestChunk.BoundaryProbeCount = [int]$result.BoundaryProbeCount
                        $manifestChunk.RecoveredBoundaryEvents = [long]$result.RecoveredBoundaryEvents
                        $manifestChunk.FileBytes = [long]$result.FileBytes
                        $manifestChunk.FileSha256 = $result.FileSha256
                        $manifestChunk.MissingTimestampCount = [long]$result.MissingTimestampCount
                        $manifestChunk.BoundaryTimestampCount = [long]$result.BoundaryTimestampCount
                        $manifestChunk.Error = $null
                        $completedDuringRunCount++
                        $completedDuringRunEvents += [long]$result.EventCount
                    } elseif ([string]$result.FailureClass -in @('PartialResponse', 'TransientHttp', 'Transport') -and [int]$job.Chunk.Attempt -lt $maxChunkRestarts) {
                        $nextAttempt = [int]$job.Chunk.Attempt + 1
                        $manifestChunk.Status = 'Pending'
                        $manifestChunk.AttemptCount = $nextAttempt
                        $manifestChunk.EventCount = 0L
                        $manifestChunk.PageCount = 0
                        $manifestChunk.BoundaryProbeCount = 0
                        $manifestChunk.RecoveredBoundaryEvents = 0L
                        $manifestChunk.FileBytes = 0L
                        $manifestChunk.FileSha256 = $null
                        $manifestChunk.MissingTimestampCount = 0L
                        $manifestChunk.BoundaryTimestampCount = 0L
                        $manifestChunk.Error = $result.Error
                        $chunkQueue.Enqueue([PSCustomObject]@{
                            Index         = [int]$manifestChunk.Index
                            FromDate      = [datetime]$manifestChunk.FromDateUtc
                            ToDate        = [datetime]$manifestChunk.ToDateUtc
                            DurationTicks = [long]$manifestChunk.DurationTicks
                            FileName      = [string]$manifestChunk.FileName
                            Attempt       = $nextAttempt
                        })
                        Write-Information "Restarting endpoint timeline window $($manifestChunk.Index) (attempt $($nextAttempt + 1)/$($maxChunkRestarts + 1)) after $($result.FailureClass)." -InformationAction Continue
                    } else {
                        $manifestChunk.Status = 'Failed'
                        $manifestChunk.EventCount = [long]$result.EventCount
                        $manifestChunk.PageCount = [int]$result.PageCount
                        $manifestChunk.BoundaryProbeCount = [int]$result.BoundaryProbeCount
                        $manifestChunk.RecoveredBoundaryEvents = [long]$result.RecoveredBoundaryEvents
                        $manifestChunk.FileBytes = [long]$result.FileBytes
                        $manifestChunk.FileSha256 = $result.FileSha256
                        $manifestChunk.MissingTimestampCount = [long]$result.MissingTimestampCount
                        $manifestChunk.BoundaryTimestampCount = [long]$result.BoundaryTimestampCount
                        $manifestChunk.Error = $result.Error
                        $failureResults.Add($result)
                        $stopScheduling = $true
                    }

                    & $writeManifest $manifest $manifestPath $manifestPartialPath

                    if (-not $stopScheduling -and $chunkQueue.Count -gt 0) {
                        $activeJobs.Add((& $startChunkJob $chunkQueue.Dequeue()))
                    }
                }

                $nowUtc = [datetime]::UtcNow
                if (($nowUtc - $lastProgressUpdate).TotalMilliseconds -ge 500) {
                    $doneCount = $initialCompletedCount + $completedDuringRunCount
                    $activeEvents = 0L
                    foreach ($st in $statusMap.Values) {
                        $activeEvents += [long]$st.Events
                    }
                    $totalVisibleEvents = $initialCompletedEvents + $completedDuringRunEvents + $activeEvents
                    $pct = [int][math]::Min(99, [math]::Floor(($doneCount / [math]::Max(1, $totalChunkCount)) * 100))
                    Write-Progress -Activity 'Exporting Endpoint Device Timeline' -Status "$doneCount/$totalChunkCount windows completed ($totalVisibleEvents events)" -PercentComplete $pct -Id 1
                    $lastProgressUpdate = $nowUtc
                }

                if ($completedJobs.Count -eq 0 -and $activeJobs.Count -gt 0) {
                    Start-Sleep -Milliseconds 100
                }
            }
        } finally {
            Write-Progress -Activity 'Exporting Endpoint Device Timeline' -Completed -Id 1
            foreach ($remainingJob in @($activeJobs)) {
                try { $remainingJob.PowerShell.Stop() } catch { $null = $_ }
                try { $remainingJob.PowerShell.Dispose() } catch { $null = $_ }
            }
            if ($runspacePool) {
                try { $runspacePool.Close() } catch { $null = $_ }
                try { $runspacePool.Dispose() } catch { $null = $_ }
            }
        }

        if ($failureResults.Count -gt 0) {
            $manifest.State = 'Failed'
            & $writeManifest $manifest $manifestPath $manifestPartialPath
            $firstFailure = $failureResults[0]
            throw "Endpoint timeline export failed ($($failureResults.Count) window(s) failed). First error: $($firstFailure.Error) Re-run the same command to resume completed windows."
        }

        # Assemble validated NDJSON parts in newest-first window order using shared Merge-XdrTimelineNdjsonPart.
        $mergeStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $orderedParts = @(
            foreach ($manifestChunk in @($manifest.Chunks | Sort-Object { [int]$_['Index'] })) {
                [PSCustomObject]@{
                    FilePath   = Join-Path $partsPath ([string]$manifestChunk.FileName)
                    FileSha256 = [string]$manifestChunk.FileSha256
                    EventCount = [long]$manifestChunk.EventCount
                }
            }
        )

        $merged = Merge-XdrTimelineNdjsonPart -Part $orderedParts -DestinationPath $outputPartialPath
        $mergeStopwatch.Stop()
        $operationStopwatch.Stop()

        $totalPages = [long](($manifest.Chunks | ForEach-Object { [long]$_.PageCount } | Measure-Object -Sum).Sum)
        $totalBoundaryProbes = [long](($manifest.Chunks | ForEach-Object { [long]$_.BoundaryProbeCount } | Measure-Object -Sum).Sum)
        $totalRecoveredBoundary = [long](($manifest.Chunks | ForEach-Object { [long]$_.RecoveredBoundaryEvents } | Measure-Object -Sum).Sum)
        $totalRetries = [long](($manifest.Chunks | ForEach-Object { [long]$_.RetryCount } | Measure-Object -Sum).Sum)
        $totalChunkRestarts = [long](($manifest.Chunks | ForEach-Object { [long]$_.AttemptCount } | Measure-Object -Sum).Sum)
        $totalMissingTimestamps = [long](($manifest.Chunks | ForEach-Object { [long]$_.MissingTimestampCount } | Measure-Object -Sum).Sum)
        $totalBoundaryTimestamps = [long](($manifest.Chunks | ForEach-Object { [long]$_.BoundaryTimestampCount } | Measure-Object -Sum).Sum)

        $manifest.State = 'Finalizing'
        $manifest.Summary = [ordered]@{
            EventCount              = [long]$merged.EventCount
            PageCount               = $totalPages
            BoundaryProbeCount      = $totalBoundaryProbes
            RecoveredBoundaryEvents = $totalRecoveredBoundary
            RetryCount              = $totalRetries
            ChunkRestartCount       = $totalChunkRestarts
            ResumedChunkCount       = $resumedChunkCount
            FileBytes               = [long]$merged.FileBytes
            FileSha256              = [string]$merged.FileSha256
            MissingTimestampCount   = $totalMissingTimestamps
            BoundaryTimestampCount  = $totalBoundaryTimestamps
            MergeSeconds            = [math]::Round($mergeStopwatch.Elapsed.TotalSeconds, 3)
            ElapsedSeconds          = [math]::Round($operationStopwatch.Elapsed.TotalSeconds, 3)
            PartsRetained           = $true
            CompletedUtc            = $null
        }
        & $writeManifest $manifest $manifestPath $manifestPartialPath

        # Atomic publish (preserves existing output until verified merge succeeds).
        [System.IO.File]::Move($outputPartialPath, $outputPath, $true)

        $partsRetained = $false
        if (Test-Path -LiteralPath $partsPath) {
            try {
                Remove-Item -LiteralPath $partsPath -Recurse -Force -ErrorAction Stop
            } catch {
                $partsRetained = $true
                Write-Warning "Export published at '$outputPath', but temporary part files could not be removed from '$partsPath': $($_.Exception.Message)"
            }
        }

        $manifest.State = 'Complete'
        $manifest.Summary.PartsRetained = $partsRetained
        $manifest.Summary.CompletedUtc = [datetime]::UtcNow.ToString('o')
        & $writeManifest $manifest $manifestPath $manifestPartialPath

        return [PSCustomObject]@{
            OutputPath              = $outputPath
            ManifestPath            = $manifestPath
            TotalEvents             = [long]$merged.EventCount
            TotalPages              = $totalPages
            BoundaryProbes          = $totalBoundaryProbes
            RecoveredBoundaryEvents = $totalRecoveredBoundary
            TotalRetries            = $totalRetries
            TotalChunkRestarts      = $totalChunkRestarts
            TotalChunks             = $totalChunkCount
            ResumedChunks           = $resumedChunkCount
            FileBytes               = [long]$merged.FileBytes
            FileSha256              = [string]$merged.FileSha256
            MissingTimestampCount   = $totalMissingTimestamps
            BoundaryTimestampCount  = $totalBoundaryTimestamps
            MergeSeconds            = [math]::Round($mergeStopwatch.Elapsed.TotalSeconds, 3)
            ElapsedSeconds          = [math]::Round($operationStopwatch.Elapsed.TotalSeconds, 3)
            TemporaryPartsRetained  = $partsRetained
        }
    }
}
