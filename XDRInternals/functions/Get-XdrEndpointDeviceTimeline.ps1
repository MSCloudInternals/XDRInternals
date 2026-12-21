function Get-XdrEndpointDeviceTimeline {
    <#
    .SYNOPSIS
        Retrieves the timeline of events for a specific device from Microsoft Defender XDR.

    .DESCRIPTION
        Gets the timeline of security events for a device from the Microsoft Defender XDR portal with options to filter by date range and other parameters.
        Streams bounded-memory parallel chunks using the shared HttpClient endpoint timeline engine with exact-tick boundary recovery (#235) and supports up to 180 days.
        Requires PowerShell 7.1 or later at runtime.

    .PARAMETER DeviceId
        The unique identifier of the device. Accepts pipeline input and can also be specified as MachineId or SenseMachineId. Use this parameter set when identifying the device by ID.

    .PARAMETER MachineDnsName
        The exact DNS name of the machine. Use this parameter set when identifying the device by DNS name.

    .PARAMETER MarkedEventsOnly
        Only return events that have been marked in the timeline.

    .PARAMETER SenseClientVersion
        Optional. The version of the Sense client.

    .PARAMETER SkipIdentityEvents
        Skip generating and including identity events. By default, identity events are included.

    .PARAMETER SkipMdiOnlyEvents
        Skip MDI-only events. By default, MDI-only events are supported.

    .PARAMETER FromDate
        The start date for the timeline. Defaults to 1 hour before current time.

    .PARAMETER ToDate
        The end date for the timeline. Defaults to current time.

    .PARAMETER LastNDays
        Specifies the number of days to look back. Overrides FromDate and ToDate if specified.

    .PARAMETER DoNotUseCache
        Bypass the API cache when retrieving timeline data.

    .PARAMETER ForceUseCache
        Force using the API cache when retrieving timeline data.

    .PARAMETER PageSize
        The number of events to return per page. Defaults to 1000 for optimal performance.

    .PARAMETER IncludeSentinelEvents
        Include Sentinel events in the timeline results.

    .PARAMETER EventType
        Filter events by type using wildcards (checks ActionType, then Type, then EventType). Examples: 'Process*', 'Network*', 'File*'.

    .PARAMETER EventsGroups
        Filter events by group category. Accepts one or more of the following values:
        AlertsRelatedEvents, AntiVirus, AppGuard, AppControl, ExploitGuard, Files, Firewall,
        Network, Processes, Registry, ResponseActions, ScheduledTask, SmartScreen, Other, UserActivity.
        Multiple values can be specified to include multiple event groups.

    .PARAMETER DataTypes
        Filter events by data type. Accepts one or more of the following values: Events, Techniques.
        Multiple values can be specified to include multiple data types.

    .PARAMETER SourceProviders
        Filter events by source provider. Accepts one or more of the following values: MDE, MDI.
        Multiple values can be specified to include multiple source providers.

    .PARAMETER ThrottleLimit
        The maximum number of concurrent requests. Defaults to 4.

    .PARAMETER TimeoutSeconds
        Maximum time in seconds to wait for all requests to complete. Defaults to 3600 (1 hour).

    .PARAMETER MaxRetries
        Maximum number of retry attempts for failed API requests. Defaults to 5.

    .PARAMETER RetryDelaySeconds
        Maximum backoff delay in seconds between retry attempts. Defaults to 30.

    .PARAMETER ChunkHours
        The size of each time chunk in hours for parallel processing. Defaults to 4 hours.

    .PARAMETER TempPath
        Optional. The directory path used to store temporary NDJSON chunk files during retrieval. Defaults to a cross-platform temp folder. Also accepts the OutputPath alias for backward compatibility.

    .PARAMETER KeepTempFiles
        If specified, keeps the temporary NDJSON chunk files after streaming or exporting.

    .PARAMETER AllowPartial
        Returns or exports completed chunks when one or more chunks fail, time out, or cannot be read.
        By default, the cmdlet fails rather than returning incomplete timeline data.

    .PARAMETER ExportPath
        Optional. Stream results directly to a JSON array file at the specified path and return a summary object.

    .EXAMPLE
        Get-XdrEndpointDeviceTimeline -DeviceId "2bec169acc9def3ebd0bf8cdcbd9d16eb37e50e2"
        Retrieves the last hour of timeline events for the specified device.

    .EXAMPLE
        Get-XdrEndpointDeviceTimeline -MachineDnsName "computer.contoso.com"
        Retrieves the last hour of timeline events using the exact machine DNS name.

    .EXAMPLE
        Get-XdrEndpointDeviceTimeline -DeviceId "2bec169acc9def3ebd0bf8cdcbd9d16eb37e50e2" -FromDate (Get-Date).AddDays(-7) -ToDate (Get-Date)
        Retrieves timeline events for the last 7 days using parallel requests.

    .EXAMPLE
        Get-XdrEndpointDeviceTimeline -DeviceId "2bec169acc9def3ebd0bf8cdcbd9d16eb37e50e2" -LastNDays 90 -ThrottleLimit 4
        Retrieves 90 days of timeline events with 4 concurrent requests.

    .EXAMPLE
        Get-XdrEndpointDeviceTimeline -DeviceId "2bec169acc9def3ebd0bf8cdcbd9d16eb37e50e2" -EventType "Process*"
        Streams timeline events filtered to process-related events only.

    .EXAMPLE
        Get-XdrEndpointDeviceTimeline -DeviceId "2bec169acc9def3ebd0bf8cdcbd9d16eb37e50e2" -LastNDays 7 -ExportPath "C:\Reports\timeline.json"
        Retrieves 7 days of timeline events and streams them directly to a JSON array file.

    .EXAMPLE
        "2bec169acc9def3ebd0bf8cdcbd9d16eb37e50e2" | Get-XdrEndpointDeviceTimeline
        Retrieves timeline events using pipeline input.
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
        [int]$LastNDays,

        [Parameter()]
        [ValidateRange(1, 1000)]
        [int]$PageSize = 1000,

        [Parameter()]
        [switch]$MarkedEventsOnly,

        [Parameter()]
        [string]$SenseClientVersion,

        [Parameter()]
        [switch]$SkipIdentityEvents,

        [Parameter()]
        [switch]$SkipMdiOnlyEvents,

        [Parameter()]
        [switch]$DoNotUseCache,

        [Parameter()]
        [switch]$ForceUseCache,

        [Parameter()]
        [switch]$IncludeSentinelEvents,

        [Parameter()]
        [string]$EventType,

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
        [ValidateRange(1, 20)]
        [int]$ThrottleLimit = 4,

        [Parameter()]
        [ValidateRange(60, 86400)]
        [int]$TimeoutSeconds = 3600,

        [Parameter()]
        [ValidateRange(1, 50)]
        [int]$MaxRetries = 5,

        [Parameter()]
        [ValidateRange(1, 300)]
        [int]$RetryDelaySeconds = 30,

        [Parameter()]
        [ValidateRange(1, 24)]
        [int]$ChunkHours = 4,

        [Parameter()]
        [Alias('OutputPath')]
        [string]$TempPath,

        [Parameter()]
        [switch]$KeepTempFiles,

        [Parameter()]
        [switch]$AllowPartial,

        [Parameter()]
        [string]$ExportPath
    )

    begin {
        if ($PSVersionTable.PSVersion -lt [version]'7.1') {
            throw 'Get-XdrEndpointDeviceTimeline requires PowerShell 7.1 or later.'
        }

        Update-XdrConnectionSettings
    }

    process {
        if ($DoNotUseCache -and $ForceUseCache) {
            throw 'DoNotUseCache and ForceUseCache cannot both be specified. Use DoNotUseCache to bypass the cache, or ForceUseCache to force using cached data.'
        }

        $effectiveFromDate = $FromDate
        $effectiveToDate = $ToDate
        if ($PSBoundParameters.ContainsKey('LastNDays')) {
            if ($LastNDays -le 0) {
                throw 'LastNDays must be greater than 0.'
            }
            $effectiveToDate = Get-Date
            $effectiveFromDate = $effectiveToDate.AddDays(-$LastNDays)
        }

        $rangeStart = $effectiveFromDate.ToUniversalTime()
        $rangeEnd = $effectiveToDate.ToUniversalTime()
        if ($rangeStart -ge $rangeEnd) {
            throw 'FromDate must be before ToDate.'
        }
        if (($rangeEnd - $rangeStart).TotalDays -gt 180) {
            throw 'The time range between FromDate and ToDate cannot exceed 180 days.'
        }

        $baseTempPath = if (-not [string]::IsNullOrWhiteSpace($TempPath)) {
            $tempProvider = $null
            $resolvedTemp = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TempPath, [ref]$tempProvider, [ref]$null)
            if (-not $tempProvider -or $tempProvider.Name -ne 'FileSystem') {
                throw "TempPath '$TempPath' must target the FileSystem provider."
            }
            $resolvedTemp
        } else {
            Join-Path ([System.IO.Path]::GetTempPath()) 'XdrTimeline'
        }

        $exportDestination = $null
        if ($PSBoundParameters.ContainsKey('ExportPath')) {
            if ([string]::IsNullOrWhiteSpace($ExportPath)) {
                throw 'ExportPath cannot be empty.'
            }
            $exportProvider = $null
            $resolvedExport = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ExportPath, [ref]$exportProvider, [ref]$null)
            if (-not $exportProvider -or $exportProvider.Name -ne 'FileSystem') {
                throw "ExportPath '$ExportPath' must target the FileSystem provider."
            }
            $exportDestination = [System.IO.Path]::GetFullPath($resolvedExport)
        }

        $resolvedDeviceId = $DeviceId
        $folderLabel = $DeviceId
        if ($PSCmdlet.ParameterSetName -eq 'ByMachineDnsName') {
            $resolvedInfo = Resolve-XdrEndpointTimelineDeviceId -MachineDnsName $MachineDnsName
            $resolvedDeviceId = $resolvedInfo.DeviceId
            $folderLabel = $resolvedInfo.ComputerDnsName
        }

        $safeFolderName = $folderLabel -replace '[\\/:*?"<>|]', '_'
        if ([string]::IsNullOrWhiteSpace($safeFolderName)) {
            $safeFolderName = $resolvedDeviceId
        }
        $runId = [guid]::NewGuid().ToString('N').Substring(0, 8)
        $runTempPath = Join-Path (Join-Path $baseTempPath $safeFolderName) $runId

        $baseUrl = Get-XdrPortalBaseUrl
        $normalizedEventsGroups = @(if ($EventsGroups) { $EventsGroups | Sort-Object -Unique })
        $normalizedDataTypes = @(if ($DataTypes) { $DataTypes | Sort-Object -Unique })
        $normalizedSourceProviders = @(if ($SourceProviders) { $SourceProviders | Sort-Object -Unique })

        $requestOptions = [ordered]@{
            GenerateIdentityEvents = (-not $SkipIdentityEvents.IsPresent)
            IncludeIdentityEvents  = (-not $SkipIdentityEvents.IsPresent)
            SupportMdiOnlyEvents   = (-not $SkipMdiOnlyEvents.IsPresent)
            DoNotUseCache          = $DoNotUseCache.IsPresent
            ForceUseCache          = $ForceUseCache.IsPresent
            IncludeSentinelEvents  = $IncludeSentinelEvents.IsPresent
            MarkedEventsOnly       = $MarkedEventsOnly.IsPresent
            MachineDnsName         = if ($PSCmdlet.ParameterSetName -eq 'ByMachineDnsName') { $MachineDnsName } else { $null }
            SenseClientVersion     = if (-not [string]::IsNullOrWhiteSpace($SenseClientVersion)) { $SenseClientVersion } else { $null }
            EventsGroups           = $normalizedEventsGroups
            DataTypes              = $normalizedDataTypes
            SourceProviders        = $normalizedSourceProviders
        }

        $plannedChunks = @(New-XdrEndpointTimelineChunkPlan -FromDateUtc $rangeStart -ToDateUtc $rangeEnd -ChunkHours $ChunkHours)
        $totalChunkCount = $plannedChunks.Count
        $overallStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $deadlineUtc = [datetime]::UtcNow.AddSeconds($TimeoutSeconds)

        $cookieData = @(
            if ($script:session -and $script:session.Cookies) {
                foreach ($cookie in $script:session.Cookies.GetCookies([uri]$baseUrl)) {
                    [PSCustomObject]@{
                        Name   = $cookie.Name
                        Value  = $cookie.Value
                        Domain = $cookie.Domain
                        Path   = $cookie.Path
                    }
                }
            }
        )
        $headersData = @{}
        if ($script:headers) {
            foreach ($headerName in $script:headers.Keys) {
                $headersData[$headerName] = $script:headers[$headerName]
            }
        }

        $sharedHttpClient = $null
        $runspacePool = $null
        $activeJobs = [System.Collections.Generic.List[object]]::new()
        $completedByIndex = @{}
        $failureMessages = [System.Collections.Generic.List[string]]::new()
        $maxChunkRestarts = 3
        $maxPagesPerChunk = 10000
        $filterByEventType = $PSBoundParameters.ContainsKey('EventType')
        $createdRunTempPath = $false

        try {
            if (-not (Test-Path -LiteralPath $runTempPath)) {
                $null = [System.IO.Directory]::CreateDirectory($runTempPath)
                $createdRunTempPath = $true
            }
            Write-Verbose "Temporary chunk files will be stored in: $runTempPath"

            try {
                $sharedHttpClient = New-XdrEndpointTimelineHttpClient -CookieData $cookieData
            } catch {
                throw 'Failed to construct endpoint timeline authentication session.'
            }

            $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
            $workerHelpers = @(
                'Get-XdrEndpointTimelineJsonTimestampUtc',
                'Write-XdrCanonicalJsonElement',
                'Get-XdrEndpointTimelineCanonicalJson',
                'Test-XdrEndpointTimelineIsOneCyberEvent',
                'Get-XdrJsonStringProperty',
                'Test-XdrEndpointTimelineCompatibleReconciliation',
                'Find-XdrEndpointTimelineBipartiteMatch',
                'New-XdrEndpointTimelineRequestUri',
                'Resolve-XdrEndpointTimelinePrevUri',
                'New-XdrEndpointTimelineHttpClient',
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
            $deferredPartialQueue = [System.Collections.Generic.Queue[object]]::new()
            foreach ($plannedChunk in $plannedChunks) {
                $chunkQueue.Enqueue([PSCustomObject]@{
                    Index         = $plannedChunk.Index
                    FromDate      = $plannedChunk.FromDate
                    ToDate        = $plannedChunk.ToDate
                    DurationTicks = $plannedChunk.DurationTicks
                    FileName      = $plannedChunk.FileName
                    Attempt       = 0
                })
            }

            $runspacePool = [runspacefactory]::CreateRunspacePool(1, $ThrottleLimit, $iss, $Host)
            $runspacePool.Open()

            $startChunkJob = {
                param($ChunkToRun)

                $remainingSec = [int][math]::Ceiling(($deadlineUtc - [datetime]::UtcNow).TotalSeconds)
                $perReqTimeout = [math]::Max(1, [math]::Min(120, $remainingSec))
                $jobShared = @{
                    BaseUrl               = $baseUrl
                    DeviceId              = $resolvedDeviceId
                    RequestOptions        = $requestOptions
                    PageSize              = $PageSize
                    MaxRetries            = $MaxRetries
                    RequestTimeoutSeconds = $perReqTimeout
                    MaxPagesPerChunk      = $maxPagesPerChunk
                    MaxRetryAfterSeconds  = $RetryDelaySeconds
                    MaxBackoffSeconds     = $RetryDelaySeconds
                    PartsPath             = $runTempPath
                    CookieData            = $cookieData
                    HeadersData           = $headersData
                    HttpClient            = $sharedHttpClient
                }

                $ps = [powershell]::Create()
                $ps.RunspacePool = $runspacePool
                [void]$ps.AddCommand('Invoke-XdrEndpointTimelineChunk')
                [void]$ps.AddParameter('Chunk', $ChunkToRun)
                [void]$ps.AddParameter('SharedParameters', $jobShared)
                [void]$ps.AddParameter('StatusMap', $statusMap)
                return [PSCustomObject]@{
                    PowerShell = $ps
                    Handle     = $ps.BeginInvoke()
                    Chunk      = $ChunkToRun
                }
            }

            $stopScheduling = $false
            $abortWorkers = $false
            $timedOut = $false
            $lastProgressUpdate = [datetime]::MinValue

            while ($chunkQueue.Count -gt 0 -and $activeJobs.Count -lt $ThrottleLimit) {
                if ([datetime]::UtcNow -ge $deadlineUtc) {
                    $timedOut = $true
                    $stopScheduling = $true
                    break
                }
                $activeJobs.Add((& $startChunkJob $chunkQueue.Dequeue()))
            }

            while ($activeJobs.Count -gt 0 -or (-not $stopScheduling -and ($chunkQueue.Count -gt 0 -or $deferredPartialQueue.Count -gt 0))) {
                if ([datetime]::UtcNow -ge $deadlineUtc) {
                    $timedOut = $true
                    $stopScheduling = $true
                    $abortWorkers = $true
                    break
                }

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
                            ElapsedSeconds          = 0.0
                            RetryCount              = 0
                            Error                   = "Chunk $($job.Chunk.Index) worker failed before returning a structured result."
                            FailureClass            = 'WorkerFailure'
                        }
                    } finally {
                        $job.PowerShell.Dispose()
                        [void]$activeJobs.Remove($job)
                    }

                    $idx = [int]$result.ChunkIndex
                    $plannedForChunk = $plannedChunks[$idx]
                    if ($result.Success) {
                        $completedByIndex[$idx] = $result
                    } elseif ([string]$result.FailureClass -in @('PartialResponse', 'TransientHttp', 'Transport') -and
                              [int]$job.Chunk.Attempt -lt $maxChunkRestarts -and
                              -not $stopScheduling) {
                        $nextAttempt = [int]$job.Chunk.Attempt + 1
                        $retryItem = [PSCustomObject]@{
                            Index         = $plannedForChunk.Index
                            FromDate      = $plannedForChunk.FromDate
                            ToDate        = $plannedForChunk.ToDate
                            DurationTicks = $plannedForChunk.DurationTicks
                            FileName      = $plannedForChunk.FileName
                            Attempt       = $nextAttempt
                        }
                        if ([string]$result.FailureClass -eq 'PartialResponse') {
                            $deferredPartialQueue.Enqueue($retryItem)
                        } else {
                            $chunkQueue.Enqueue($retryItem)
                        }
                    } else {
                        $failureMessages.Add("chunk ${idx}: $($result.Error)")
                        if (-not $AllowPartial -or [string]$result.FailureClass -eq 'Authentication') {
                            $stopScheduling = $true
                            if ([string]$result.FailureClass -eq 'Authentication') {
                                $abortWorkers = $true
                            }
                        }
                    }

                    if ($abortWorkers) {
                        break
                    }
                    if (-not $stopScheduling -and $chunkQueue.Count -gt 0 -and $activeJobs.Count -lt $ThrottleLimit) {
                        $activeJobs.Add((& $startChunkJob $chunkQueue.Dequeue()))
                    }
                }

                if ($abortWorkers) {
                    break
                }

                if (-not $stopScheduling -and $chunkQueue.Count -eq 0 -and $activeJobs.Count -eq 0 -and $deferredPartialQueue.Count -gt 0) {
                    $deferredChunk = $deferredPartialQueue.Dequeue()
                    $remainingSec = [int][math]::Floor(($deadlineUtc - [datetime]::UtcNow).TotalSeconds)
                    if ($remainingSec -le 0) {
                        $timedOut = $true
                        $stopScheduling = $true
                        break
                    }
                    $cooldownSeconds = [math]::Min([math]::Min(8, $RetryDelaySeconds), 2 * [int]$deferredChunk.Attempt)
                    $cooldownSeconds = [math]::Min($cooldownSeconds, $remainingSec)
                    if ($cooldownSeconds -gt 0) {
                        Start-Sleep -Seconds $cooldownSeconds
                    }
                    if ([datetime]::UtcNow -ge $deadlineUtc) {
                        $timedOut = $true
                        $stopScheduling = $true
                        break
                    }
                    $activeJobs.Add((& $startChunkJob $deferredChunk))
                }

                $nowUtc = [datetime]::UtcNow
                if (($nowUtc - $lastProgressUpdate).TotalMilliseconds -ge 500) {
                    $doneCount = $completedByIndex.Count
                    $activeEvents = 0L
                    foreach ($st in $statusMap.Values) {
                        $activeEvents += [long]$st.Events
                    }
                    $doneEvents = 0L
                    foreach ($cRes in $completedByIndex.Values) {
                        $doneEvents += [long]$cRes.EventCount
                    }
                    $pct = [int][math]::Min(99, [math]::Floor(($doneCount / [math]::Max(1, $totalChunkCount)) * 100))
                    Write-Progress -Activity 'Retrieving Device Timeline' -Status "$doneCount/$totalChunkCount chunks completed ($($doneEvents + $activeEvents) events)" -PercentComplete $pct -Id 1
                    $lastProgressUpdate = $nowUtc
                }

                if ($completedJobs.Count -eq 0 -and $activeJobs.Count -gt 0) {
                    Start-Sleep -Milliseconds 100
                }
            }

            foreach ($remainingJob in @($activeJobs)) {
                try { $remainingJob.PowerShell.Stop() } catch { $null = $_ }
                try { $remainingJob.PowerShell.Dispose() } catch { $null = $_ }
            }
            $activeJobs.Clear()

            if ($timedOut) {
                foreach ($plannedChunk in $plannedChunks) {
                    if (-not $completedByIndex.ContainsKey($plannedChunk.Index)) {
                        $failureMessages.Add("chunk $($plannedChunk.Index): timed out after $TimeoutSeconds second(s).")
                    }
                }
            }

            Write-Progress -Activity 'Retrieving Device Timeline' -Completed -Id 1

            if ($failureMessages.Count -gt 0) {
                $joinedErrors = $failureMessages -join '; '
                if (-not $AllowPartial) {
                    throw "Failed to retrieve device timeline chunks: $joinedErrors. Re-run with -AllowPartial to return completed chunks."
                }
                Write-Warning "Some device timeline chunks failed and were skipped because -AllowPartial was specified: $joinedErrors"
            }

            $orderedCompleted = @(
                for ($i = 0; $i -lt $totalChunkCount; $i++) {
                    if ($completedByIndex.ContainsKey($i)) {
                        $completedByIndex[$i]
                    }
                }
            )

            $totalBytes = 0L
            $totalProbes = 0L
            $totalRecovered = 0L
            foreach ($chunkRes in $orderedCompleted) {
                $totalBytes += [long]$chunkRes.FileBytes
                $totalProbes += [long]$chunkRes.BoundaryProbeCount
                $totalRecovered += [long]$chunkRes.RecoveredBoundaryEvents
            }

            $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
            $verifyChunkFile = {
                param($ChunkResult)

                $partPath = [string]$ChunkResult.FilePath
                if (-not (Test-Path -LiteralPath $partPath -PathType Leaf)) {
                    throw "Chunk file '$partPath' does not exist."
                }
                $partItem = Get-Item -LiteralPath $partPath -ErrorAction Stop
                if ($partItem.Length -ne [long]$ChunkResult.FileBytes) {
                    throw 'The completed chunk file changed length.'
                }
                $actualHash = (Get-FileHash -LiteralPath $partPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                if (-not $actualHash.Equals([string]$ChunkResult.FileSha256, [System.StringComparison]::OrdinalIgnoreCase)) {
                    throw 'The completed chunk file failed SHA-256 integrity validation.'
                }
                return $partPath
            }

            if ($null -ne $exportDestination) {
                $stagingPath = Join-Path $runTempPath ([System.IO.Path]::GetRandomFileName())
                $stage = $null
                $ownsStage = $false
                $exportedEventCount = 0L

                try {
                    $openMode = [System.IO.FileMode]::CreateNew
                    if ($IsWindows) {
                        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
                        try {
                            $rights = [System.Security.AccessControl.FileSystemRights]::FullControl
                            $security = [System.Security.AccessControl.FileSecurity]::new()
                            $security.SetAccessRuleProtection($true, $false)
                            $security.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($identity.User, $rights, 'Allow'))
                            $stage = [System.IO.FileSystemAclExtensions]::Create([System.IO.FileInfo]::new($stagingPath), $openMode, $rights,
                                [System.IO.FileShare]::None, 65536, [System.IO.FileOptions]::SequentialScan, $security)
                        } finally {
                            $identity.Dispose()
                        }
                    } elseif ('System.IO.UnixFileMode' -as [type]) {
                        $fileOpts = [System.IO.FileStreamOptions]::new()
                        $fileOpts.Mode = $openMode
                        $fileOpts.Access = [System.IO.FileAccess]::Write
                        $fileOpts.Share = [System.IO.FileShare]::None
                        $fileOpts.BufferSize = 65536
                        $fileOpts.UnixCreateMode = [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite
                        $stage = [System.IO.FileStream]::new($stagingPath, $fileOpts)
                    } else {
                        $stagingPath = [System.IO.Path]::GetTempFileName()
                        $ownsStage = $true
                        $stage = [System.IO.File]::Open($stagingPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                    }
                    $ownsStage = $true

                    $utf8Bom = [System.Text.Encoding]::UTF8.GetPreamble()
                    $stage.Write($utf8Bom, 0, $utf8Bom.Length)
                    $stage.WriteByte(0x5B) # '['

                    $isFirstEvent = $true
                    $chunkPos = 0
                    foreach ($chunkRes in $orderedCompleted) {
                        $chunkPos++
                        $stageStartPos = $stage.Position
                        $stageWriteFailed = $false
                        $chunkReadFailed = $false
                        $chunkReadError = $null
                        $chunkEmitted = 0L
                        $chunkFirstState = $isFirstEvent
                        $reader = $null

                        try {
                            $partPath = & $verifyChunkFile $chunkRes
                            $reader = [System.IO.StreamReader]::new($partPath, $utf8NoBom, $true, 65536)
                            while ($null -ne ($line = $reader.ReadLine())) {
                                if ([string]::IsNullOrWhiteSpace($line)) {
                                    continue
                                }
                                if ($filterByEventType) {
                                    $lineDoc = [System.Text.Json.JsonDocument]::Parse($line)
                                    try {
                                        if (-not (Test-XdrEndpointTimelineEventTypeMatch -Element $lineDoc.RootElement -Pattern $EventType)) {
                                            continue
                                        }
                                    } finally {
                                        $lineDoc.Dispose()
                                    }
                                }
                                $lineBytes = $utf8NoBom.GetBytes($line)
                                try {
                                    if (-not $isFirstEvent) {
                                        $stage.WriteByte(0x2C) # ','
                                    }
                                    $stage.Write($lineBytes, 0, $lineBytes.Length)
                                } catch {
                                    $stageWriteFailed = $true
                                    throw
                                }
                                $isFirstEvent = $false
                                $chunkEmitted++
                            }
                            $reader.Dispose()
                            $reader = $null
                        } catch {
                            if ($reader) {
                                try { $reader.Dispose() } catch { $null = $_ }
                                $reader = $null
                            }
                            if ($stageWriteFailed) {
                                throw
                            }
                            $chunkReadFailed = $true
                            $chunkReadError = $_.Exception.Message
                        }

                        if ($chunkReadFailed) {
                            $isFirstEvent = $chunkFirstState
                            if ($stage.Position -ne $stageStartPos) {
                                $stage.SetLength($stageStartPos)
                                $null = $stage.Seek($stageStartPos, [System.IO.SeekOrigin]::Begin)
                            }
                            if (-not $AllowPartial) {
                                throw "Device timeline chunk $($chunkRes.ChunkIndex) file could not be read: $chunkReadError. Re-run with -AllowPartial to skip unreadable completed chunks."
                            }
                            Write-Warning "Skipping unreadable device timeline chunk $($chunkRes.ChunkIndex) file: $chunkReadError"
                            continue
                        }

                        $exportedEventCount += $chunkEmitted
                        $pct = [int][math]::Round(($chunkPos / [math]::Max(1, $orderedCompleted.Count)) * 100)
                        Write-Progress -Activity 'Processing Results' -Status "Merged chunk $chunkPos of $($orderedCompleted.Count) to export" -PercentComplete $pct -Id 2
                    }

                    $stage.WriteByte(0x5D) # ']'
                    $stage.Flush()
                    $stage.Dispose()
                    $stage = $null

                    $exportParent = Split-Path -Parent $exportDestination
                    if ($exportParent -and -not (Test-Path -LiteralPath $exportParent)) {
                        $null = [System.IO.Directory]::CreateDirectory($exportParent)
                    }

                    $stagedRead = [System.IO.File]::OpenRead($stagingPath)
                    try {
                        $destStream = [System.IO.File]::Open($exportDestination, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
                        try {
                            $stagedRead.CopyTo($destStream)
                        } finally {
                            $destStream.Dispose()
                        }
                    } finally {
                        $stagedRead.Dispose()
                    }
                } finally {
                    if ($stage) { $stage.Dispose() }
                    if ($ownsStage -and (Test-Path -LiteralPath $stagingPath)) {
                        [System.IO.File]::Delete($stagingPath)
                    }
                }

                Write-Progress -Activity 'Processing Results' -Completed -Id 2
                $overallStopwatch.Stop()
                $wallSeconds = [math]::Round($overallStopwatch.Elapsed.TotalSeconds, 2)
                $effectiveRate = if ($overallStopwatch.Elapsed.TotalSeconds -gt 0) {
                    [math]::Round($exportedEventCount / $overallStopwatch.Elapsed.TotalSeconds, 2)
                } else {
                    0.0
                }

                Write-Information "Exported $exportedEventCount events to: $ExportPath" -InformationAction Continue
                return [PSCustomObject]@{
                    ExportPath              = $ExportPath
                    TotalEvents             = $exportedEventCount
                    TotalChunks             = $orderedCompleted.Count
                    TotalSizeMB             = [math]::Round($totalBytes / 1MB, 2)
                    WallClockSeconds        = $wallSeconds
                    EffectiveRate           = $effectiveRate
                    BoundaryProbes          = $totalProbes
                    RecoveredBoundaryEvents = $totalRecovered
                }
            }

            # Pipeline streaming output (newest-first chunk order, API event order preserved, O(1) memory for filtered streams).
            $scannedEvents = 0L
            $emittedEvents = 0L
            $chunkPos = 0

            foreach ($chunkRes in $orderedCompleted) {
                $chunkPos++
                $reader = $null
                try {
                    $partPath = & $verifyChunkFile $chunkRes
                    $reader = [System.IO.StreamReader]::new($partPath, $utf8NoBom, $true, 65536)
                    while ($null -ne ($line = $reader.ReadLine())) {
                        if ([string]::IsNullOrWhiteSpace($line)) {
                            continue
                        }
                        $scannedEvents++
                        if ($filterByEventType) {
                            $lineDoc = [System.Text.Json.JsonDocument]::Parse($line)
                            try {
                                if (-not (Test-XdrEndpointTimelineEventTypeMatch -Element $lineDoc.RootElement -Pattern $EventType)) {
                                    continue
                                }
                            } finally {
                                $lineDoc.Dispose()
                            }
                        }
                        $emittedEvents++
                        $line | ConvertFrom-Json -Depth 100
                    }
                    $reader.Dispose()
                    $reader = $null
                } catch {
                    if ($reader) {
                        try { $reader.Dispose() } catch { $null = $_ }
                        $reader = $null
                    }
                    if (-not $AllowPartial) {
                        throw "Device timeline chunk $($chunkRes.ChunkIndex) file could not be read: $($_.Exception.Message). Re-run with -AllowPartial to skip unreadable completed chunks."
                    }
                    Write-Warning "Skipping unreadable device timeline chunk $($chunkRes.ChunkIndex) file: $($_.Exception.Message)"
                    continue
                }

                $pct = [int][math]::Round(($chunkPos / [math]::Max(1, $orderedCompleted.Count)) * 100)
                Write-Progress -Activity 'Processing Results' -Status "Streamed chunk $chunkPos of $($orderedCompleted.Count)" -PercentComplete $pct -Id 2
            }

            Write-Progress -Activity 'Processing Results' -Completed -Id 2
            $overallStopwatch.Stop()
            Write-Information "Total events: $scannedEvents (chunks: $($orderedCompleted.Count), boundary probes: $totalProbes, recovered: $totalRecovered, elapsed: $([math]::Round($overallStopwatch.Elapsed.TotalSeconds, 2))s)" -InformationAction Continue
            if ($filterByEventType -and $scannedEvents -gt 0) {
                Write-Information "Filtered from $scannedEvents to $emittedEvents events matching '$EventType'" -InformationAction Continue
            }
        } finally {
            Write-Progress -Activity 'Retrieving Device Timeline' -Completed -Id 1
            Write-Progress -Activity 'Processing Results' -Completed -Id 2
            foreach ($remainingJob in @($activeJobs)) {
                try { $remainingJob.PowerShell.Stop() } catch { $null = $_ }
                try { $remainingJob.PowerShell.Dispose() } catch { $null = $_ }
            }
            if ($runspacePool) {
                try { $runspacePool.Close() } catch { $null = $_ }
                try { $runspacePool.Dispose() } catch { $null = $_ }
            }
            if ($sharedHttpClient) {
                try { $sharedHttpClient.Dispose() } catch { $null = $_ }
            }
            if ($createdRunTempPath -and -not $KeepTempFiles -and (Test-Path -LiteralPath $runTempPath)) {
                Remove-Item -LiteralPath $runTempPath -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    end {
    }
}
