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
        with exact payload multiplicity and bounded O(tied events + pages) memory per worker.

        The final file is assembled without parsing or reserializing completed parts. A
        failed run preserves validated parts for the next identical invocation and never
        overwrites an existing destination until the replacement is verified.

    .PARAMETER DeviceId
        The 40-character Defender for Endpoint device identifier. Accepts pipeline input
        and aliases MachineId and SenseMachineId.

    .PARAMETER MachineDnsName
        The exact DNS name of the machine. Resolves the device identifier via exact match
        and passes machineDnsName to the timeline API.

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
        Destination NDJSON file on the FileSystem provider. The path must end in .ndjson.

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
        Replaces an existing export and discards incompatible owned resumable state at Path.
        The existing destination remains intact until the validated replacement is published.
        To resume an interrupted replacement, omit Force and repeat the same request.

    .EXAMPLE
        $from = [datetime]::Parse('2026-12-01T00:00:00Z')
        $to   = [datetime]::Parse('2026-12-08T00:00:00Z')
        Export-XdrEndpointDeviceTimeline -DeviceId $deviceId -FromDate $from -ToDate $to -Path '.\timeline-7d.ndjson'
        Exports a deterministic 7-day device timeline to NDJSON and returns a summary object.

    .EXAMPLE
        Export-XdrEndpointDeviceTimeline -DeviceId $deviceId -LastNDays 30 -Path '.\timeline-30d.ndjson' -IncludeSentinelEvents
        Exports the last 30 days of device timeline events including Sentinel events.

    .EXAMPLE
        Export-XdrEndpointDeviceTimeline -MachineDnsName 'workstation01.contoso.com' -FromDate $from -ToDate $to -Path '.\ws01.ndjson' -EventsGroups Processes,Network
        Resolves the device by exact DNS name and exports only Process and Network event groups.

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
        if ($PSVersionTable.PSVersion -lt [version]'7.1') {
            throw 'Export-XdrEndpointDeviceTimeline requires PowerShell 7.1 or later.'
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
            $resolvedDeviceId = (Resolve-XdrEndpointTimelineDeviceId -MachineDnsName $MachineDnsName).DeviceId
        }

        $pathProvider = $null
        $pathDrive = $null
        $outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$pathProvider, [ref]$pathDrive)
        if ($null -eq $pathProvider -or $pathProvider.Name -ne 'FileSystem') {
            throw "Path '$Path' must resolve to the FileSystem provider."
        }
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

        $baseUrl = Get-XdrPortalBaseUrl
        $tenantId = if ($script:headers -and $script:headers['x-tid']) {
            [string]$script:headers['x-tid']
        } elseif ($script:headers -and $script:headers['tenant-id']) {
            [string]$script:headers['tenant-id']
        } else {
            ''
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

        $contextPayload = [ordered]@{
            BaseUrl  = $baseUrl.ToLowerInvariant()
            TenantId = $tenantId.ToLowerInvariant()
        }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $filterBytes = [System.Text.Encoding]::UTF8.GetBytes(($requestOptions | ConvertTo-Json -Depth 10 -Compress))
            $filterFingerprint = [System.BitConverter]::ToString($sha.ComputeHash($filterBytes)).Replace('-', '').ToLowerInvariant()
            $contextBytes = [System.Text.Encoding]::UTF8.GetBytes(($contextPayload | ConvertTo-Json -Depth 4 -Compress))
            $contextFingerprint = [System.BitConverter]::ToString($sha.ComputeHash($contextBytes)).Replace('-', '').ToLowerInvariant()
        } finally {
            $sha.Dispose()
        }

        $requestTimeoutSeconds = 120
        $maxRetries = 5
        $maxChunkRestarts = 3
        $maxPagesPerChunk = 10000
        $manifest = $null
        $resumedChunkCount = 0
        $existingOutputAtStart = Test-XdrTimelineRegularSidecar -FilePath $outputPath

        # Ownership checks matching Export-XdrIdentityUserTimeline: never delete unowned sidecars or parts directories.
        $partsExist = Test-Path -LiteralPath $partsPath -ErrorAction Stop
        $unsafeParts = "Cannot verify ownership of parts directory '$partsPath'. Preserve it and choose another Path."
        $hasManifest = Test-XdrTimelineRegularSidecar -FilePath $manifestPath
        if ($partsExist -and -not $hasManifest) { throw $unsafeParts }
        if (Test-XdrTimelineRegularSidecar -FilePath $manifestPartialPath) {
            throw "Cannot verify ownership of sidecar '$manifestPartialPath'. Preserve it and choose another Path."
        }
        $hasPartial = Test-XdrTimelineRegularSidecar -FilePath $outputPartialPath

        if ((-not $Force -or $partsExist -or $hasPartial) -and $hasManifest) {
            try {
                $manifest = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop |
                    ConvertFrom-Json -AsHashtable -Depth 20 -NoEnumerate -ErrorAction Stop
                if ($manifest -isnot [System.Collections.IDictionary]) {
                    throw 'The manifest must contain a JSON object.'
                }
            } catch {
                if ($partsExist) { throw $unsafeParts }
                throw "Manifest '$manifestPath' could not be read. Use -Force to start a new export. $($_.Exception.Message)"
            }
        } elseif (-not $Force -and $existingOutputAtStart) {
            throw "Path '$outputPath' already exists without resumable state. Use -Force to replace it."
        }

        $plannedChunks = @(New-XdrEndpointTimelineChunkPlan -FromDateUtc $rangeStart -ToDateUtc $rangeEnd -ChunkHours $ChunkHours)

        # Regenerate and validate the complete deterministic chunk plan before touching any part file.
        if ($manifest) {
            $planToValidate = $plannedChunks
            if ($Force) {
                try {
                    $oldStart = ([datetime]$manifest.FromDateUtc).ToUniversalTime()
                    $oldEnd = ([datetime]$manifest.ToDateUtc).ToUniversalTime()
                    $oldChunkHours = [int]$manifest.ChunkHours
                    if ([int]$manifest.SchemaVersion -ne 2 -or $oldChunkHours -lt 1 -or $oldChunkHours -gt 24 -or
                        [string]$manifest.DeviceId -notmatch '^[0-9a-fA-F]{40}$' -or
                        $oldStart -ge $oldEnd -or ($oldEnd - $oldStart).TotalDays -gt 180) {
                        throw $unsafeParts
                    }
                    $planToValidate = @(New-XdrEndpointTimelineChunkPlan -FromDateUtc $oldStart -ToDateUtc $oldEnd -ChunkHours $oldChunkHours)
                } catch {
                    throw $unsafeParts
                }
            } else {
                $compatible =
                    [int]$manifest.SchemaVersion -eq 2 -and
                    [string]$manifest.DeviceId -eq $resolvedDeviceId -and
                    ([datetime]$manifest.FromDateUtc).ToUniversalTime().Ticks -eq $rangeStart.Ticks -and
                    ([datetime]$manifest.ToDateUtc).ToUniversalTime().Ticks -eq $rangeEnd.Ticks -and
                    [string]$manifest.FilterFingerprint -eq $filterFingerprint -and
                    [string]$manifest.ContextFingerprint -eq $contextFingerprint -and
                    [int]$manifest.ChunkHours -eq $ChunkHours -and
                    [int]$manifest.PageSize -eq $PageSize

                if (-not $compatible) {
                    throw "Manifest '$manifestPath' does not match this request. Use -Force to discard it or choose another Path."
                }
            }

            $invalidPlan = "Manifest '$manifestPath' does not match the deterministic chunk plan. Preserve existing files and choose another Path."
            if ($manifest.Chunks -isnot [array] -or $manifest.Chunks.Count -ne $planToValidate.Count) {
                throw $invalidPlan
            }
            foreach ($expectedChunk in $planToValidate) {
                $mChunk = $manifest.Chunks[$expectedChunk.Index]
                try {
                    $indexIsInteger = ($mChunk.Index -is [int] -or $mChunk.Index -is [long])
                    $durationIsInteger = ($mChunk.DurationTicks -is [int] -or $mChunk.DurationTicks -is [long])
                    $matchesPlan = $mChunk -is [System.Collections.IDictionary] -and
                        $indexIsInteger -and $mChunk.Index -eq $expectedChunk.Index -and
                        ([datetime]$mChunk.FromDateUtc).ToUniversalTime().Ticks -eq $expectedChunk.FromDate.Ticks -and
                        ([datetime]$mChunk.ToDateUtc).ToUniversalTime().Ticks -eq $expectedChunk.ToDate.Ticks -and
                        $durationIsInteger -and $mChunk.DurationTicks -eq $expectedChunk.DurationTicks -and
                        $mChunk.FileName -is [string] -and
                        [string]::Equals($mChunk.FileName, $expectedChunk.FileName, [System.StringComparison]::Ordinal)
                } catch {
                    throw $invalidPlan
                }
                if (-not $matchesPlan) { throw $invalidPlan }
            }
        }

        if ($hasPartial) {
            $summary = if ($manifest) { $manifest.Summary } else { $null }
            if (-not $manifest -or $manifest.State -isnot [string] -or $manifest.State -ne 'Publishing' -or
                $summary -isnot [System.Collections.IDictionary] -or $null -eq $summary.FileBytes -or
                $summary.FileSha256 -isnot [string] -or $summary.FileSha256 -notmatch '^[0-9a-f]{64}$' -or
                -not (Test-XdrTimelineMergedNdjsonFile -FilePath $outputPartialPath -Plan $manifest.Chunks -Summary $summary)) {
                throw "Cannot verify ownership of sidecar '$outputPartialPath'. Preserve it and choose another Path."
            }
        }

        if ($partsExist) {
            if ($manifest.State -notin @('Failed', 'InProgress', 'Publishing', 'Complete') -or
                ($manifest.State -eq 'Complete' -and $manifest.Summary.PartsRetained -ne $true)) {
                throw $unsafeParts
            }
            if ($Force) {
                Remove-XdrTimelinePartsDirectory -PartsPath $partsPath -Plan $planToValidate
                $partsExist = $false
            } else {
                $null = @(Test-XdrTimelinePartsDirectory -PartsPath $partsPath -Plan $planToValidate)
            }
        }

        if ($Force) {
            if ($hasPartial) { [System.IO.File]::Delete($outputPartialPath) }
            $manifest = $null
        }

        # Recover from Publishing or return idempotently for an already Complete matching export.
        if ($manifest -and [string]$manifest.State -in @('Publishing', 'Complete')) {
            $summary = $manifest.Summary
            $expectedBytes = [long]$summary.FileBytes
            $expectedHash = [string]$summary.FileSha256
            $validOutput = (Test-XdrTimelineRegularSidecar -FilePath $outputPath) -and
                (Test-XdrTimelineMergedNdjsonFile -FilePath $outputPath -Plan $manifest.Chunks -Summary $summary)

            if ($hasPartial) {
                if ($validOutput) {
                    [System.IO.File]::Delete($outputPartialPath)
                } else {
                    $replaceDestination = Assert-XdrTimelinePublicationDestination -OutputPath $outputPath -Manifest $manifest
                    if (-not (Test-XdrTimelineRegularSidecar -FilePath $outputPartialPath) -or
                        -not (Test-XdrTimelineMergedNdjsonFile -FilePath $outputPartialPath -Plan $manifest.Chunks -Summary $summary)) {
                        throw 'The export partial failed completed chunk validation before publication.'
                    }
                    [System.IO.File]::Move($outputPartialPath, $outputPath, $replaceDestination)
                    if (-not (Test-XdrTimelineRegularSidecar -FilePath $outputPath) -or
                        -not (Test-XdrTimelineMergedNdjsonFile -FilePath $outputPath -Plan $manifest.Chunks -Summary $summary)) {
                        throw 'The export failed validation after publication. Completed parts were preserved.'
                    }
                    $validOutput = $true
                }
            }

            if ($validOutput) {
                $partsRetained = $false
                if ($partsExist) {
                    try { Remove-XdrTimelinePartsDirectory -PartsPath $partsPath -Plan $manifest.Chunks -VerifyCompletedParts }
                    catch { $partsRetained = $true }
                }
                $manifest.State = 'Complete'
                $manifest.Summary.PartsRetained = $partsRetained
                Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath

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
                    ResumedChunks           = @($manifest.Chunks).Count
                    FileBytes               = $expectedBytes
                    FileSha256              = $expectedHash
                    MissingTimestampCount   = [long]$summary.MissingTimestampCount
                    BoundaryTimestampCount  = [long]$summary.BoundaryTimestampCount
                    MergeSeconds            = [double]$summary.MergeSeconds
                    ElapsedSeconds          = [double]$summary.ElapsedSeconds
                    TemporaryPartsRetained  = $partsRetained
                }
            }
        }

        if (-not $Force -and $existingOutputAtStart -and $manifest) {
            $null = Assert-XdrTimelinePublicationDestination -OutputPath $outputPath -Manifest $manifest
        }

        if (-not $manifest) {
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
                        DeferredSerialRetry     = $false
                        FileBytes               = 0L
                        FileSha256              = $null
                        MissingTimestampCount   = 0L
                        BoundaryTimestampCount  = 0L
                        ElapsedSeconds          = 0.0
                        Error                   = $null
                    }
                }
            )

            $replaceExistingOutput = $Force.IsPresent -and $existingOutputAtStart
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
                ContextFingerprint    = $contextFingerprint
                RequestOptions        = $requestOptions
                ChunkHours            = $ChunkHours
                PageSize              = $PageSize
                ReplaceExisting       = $replaceExistingOutput
                Replacement           = $replacementMetadata
                Ordering              = 'NewestTimeWindowFirst;ApiEventOrderPreserved'
                CreatedUtc            = [datetime]::UtcNow.ToString('o')
                UpdatedUtc            = [datetime]::UtcNow.ToString('o')
                Chunks                = $manifestChunks
                Summary               = $null
            }
        }

        if (-not $partsExist) {
            $null = [System.IO.Directory]::CreateDirectory($partsPath)
        }

        # Validate completed parts using ONLY trusted planner filenames.
        foreach ($plannedChunk in $plannedChunks) {
            $manifestChunk = $manifest.Chunks[$plannedChunk.Index]
            $partPath = Join-Path $partsPath $plannedChunk.FileName

            if ([string]$manifestChunk.Status -eq 'Completed') {
                $partIsValid = Test-XdrTimelineRegularSidecar -FilePath $partPath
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
                    if (Test-Path -LiteralPath $partPath -PathType Leaf) {
                        [System.IO.File]::Delete($partPath)
                    }
                    $manifestChunk.Status = 'Pending'
                    $manifestChunk.EventCount = 0L
                    $manifestChunk.PageCount = 0
                    $manifestChunk.BoundaryProbeCount = 0
                    $manifestChunk.RecoveredBoundaryEvents = 0L
                    $manifestChunk.RetryCount = 0
                    $manifestChunk.AttemptCount = 0
                    $manifestChunk.DeferredSerialRetry = $false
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
                $manifestChunk.DeferredSerialRetry = $false
                $manifestChunk.FileBytes = 0L
                $manifestChunk.FileSha256 = $null
                $manifestChunk.MissingTimestampCount = 0L
                $manifestChunk.BoundaryTimestampCount = 0L
                $manifestChunk.ElapsedSeconds = 0.0
                $manifestChunk.Error = $null
            }
        }

        $manifest.State = 'InProgress'
        Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath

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

        $sharedHttpClient = $null
        $exportCts = $null
        $runspacePool = $null
        $activeJobs = [System.Collections.Generic.List[object]]::new()
        $completedDuringRunCount = 0
        $completedDuringRunEvents = 0L
        $failureResults = [System.Collections.Generic.List[object]]::new()
        $stopScheduling = $false
        $abortWorkers = $false
        $lastProgressUpdate = [datetime]::MinValue

        try {
            $exportCts = [System.Threading.CancellationTokenSource]::new()
            try {
                $sharedHttpClient = New-XdrTimelineHttpClient -CookieData $cookieData
            } catch {
                throw 'Failed to construct endpoint timeline authentication session.'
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
                HttpClient            = $sharedHttpClient
                CancellationToken     = $exportCts.Token
            }

            $pendingChunks = @(
                foreach ($plannedChunk in $plannedChunks) {
                    $mChunk = $manifest.Chunks[$plannedChunk.Index]
                    if ([string]$mChunk.Status -eq 'Pending') {
                        $isDeferred = ($mChunk -is [System.Collections.IDictionary] -and $mChunk.Contains('DeferredSerialRetry') -and ($mChunk['DeferredSerialRetry'] -is [bool]) -and $mChunk['DeferredSerialRetry'])
                        [PSCustomObject]@{
                            Index               = $plannedChunk.Index
                            FromDate            = $plannedChunk.FromDate
                            ToDate              = $plannedChunk.ToDate
                            DurationTicks       = $plannedChunk.DurationTicks
                            FileName            = $plannedChunk.FileName
                            Attempt             = [int]$mChunk.AttemptCount
                            DeferredSerialRetry = $isDeferred
                        }
                    }
                }
            )

            $totalChunkCount = $plannedChunks.Count
            $initialCompletedCount = @($manifest.Chunks | Where-Object { [string]$_['Status'] -eq 'Completed' }).Count
            $initialCompletedEvents = [long](($manifest.Chunks | Where-Object { [string]$_['Status'] -eq 'Completed' } | ForEach-Object { [long]$_.EventCount } | Measure-Object -Sum).Sum)

            Write-Information "Endpoint timeline export: $totalChunkCount window(s) (${ChunkHours}h each), $resumedChunkCount resumed, throttle=$ThrottleLimit, pageSize=$PageSize, output='$outputPath'." -InformationAction Continue

            $statusMap = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
            $chunkQueue = [System.Collections.Generic.Queue[object]]::new()
            $deferredPartialQueue = [System.Collections.Generic.Queue[object]]::new()
            foreach ($pendingChunk in $pendingChunks) {
                if ($pendingChunk.DeferredSerialRetry) {
                    $deferredPartialQueue.Enqueue($pendingChunk)
                } else {
                    $chunkQueue.Enqueue($pendingChunk)
                }
            }

            $runspacePool = New-XdrTimelineRunspacePool -ThrottleLimit $ThrottleLimit -FunctionNames (Get-XdrEndpointTimelineWorkerFunctionName)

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

            $runspacePool.Open()
            while ($chunkQueue.Count -gt 0 -and $activeJobs.Count -lt $ThrottleLimit) {
                $activeJobs.Add((& $startChunkJob $chunkQueue.Dequeue()))
            }

            while ($activeJobs.Count -gt 0 -or (-not $stopScheduling -and ($chunkQueue.Count -gt 0 -or $deferredPartialQueue.Count -gt 0))) {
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

                    $manifestChunk = $manifest.Chunks[[int]$result.ChunkIndex]
                    $plannedForChunk = $plannedChunks[[int]$result.ChunkIndex]
                    $manifestChunk.RetryCount = [int]$manifestChunk.RetryCount + [int]$result.RetryCount
                    $manifestChunk.AttemptCount = [int]$job.Chunk.Attempt
                    $manifestChunk.ElapsedSeconds = [double]$manifestChunk.ElapsedSeconds + [double]$result.ElapsedSeconds

                    if ($result.Success) {
                        $manifestChunk.Status = 'Completed'
                        $manifestChunk.DeferredSerialRetry = $false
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
                    } elseif ([string]$result.FailureClass -in @('PartialResponse', 'TransientHttp', 'Transport') -and [int]$job.Chunk.Attempt -lt $maxChunkRestarts -and -not $stopScheduling) {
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
                        $retryItem = [PSCustomObject]@{
                            Index         = $plannedForChunk.Index
                            FromDate      = $plannedForChunk.FromDate
                            ToDate        = $plannedForChunk.ToDate
                            DurationTicks = $plannedForChunk.DurationTicks
                            FileName      = $plannedForChunk.FileName
                            Attempt       = $nextAttempt
                        }
                        if ([string]$result.FailureClass -eq 'PartialResponse') {
                            $manifestChunk.DeferredSerialRetry = $true
                            $deferredPartialQueue.Enqueue($retryItem)
                            Write-Information "Deferring endpoint timeline window $($plannedForChunk.Index) for serial retry (attempt $($nextAttempt + 1)/$($maxChunkRestarts + 1)) after PartialResponse." -InformationAction Continue
                        } else {
                            $manifestChunk.DeferredSerialRetry = $false
                            $chunkQueue.Enqueue($retryItem)
                            Write-Information "Restarting endpoint timeline window $($plannedForChunk.Index) (attempt $($nextAttempt + 1)/$($maxChunkRestarts + 1)) after $($result.FailureClass)." -InformationAction Continue
                        }
                    } else {
                        $manifestChunk.Status = 'Failed'
                        $manifestChunk.DeferredSerialRetry = $false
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
                        if ([string]$result.FailureClass -eq 'Authentication') {
                            $abortWorkers = $true
                            $exportCts.Cancel()
                            if ($sharedHttpClient) { try { $sharedHttpClient.CancelPendingRequests() } catch { $null = $_ } }
                        }
                    }

                    Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath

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
                    $cooldownSeconds = [math]::Min(8, 2 * [int]$deferredChunk.Attempt)
                    if ($cooldownSeconds -gt 0) {
                        Wait-XdrTimelineDelay -Seconds $cooldownSeconds -CancellationToken $exportCts.Token
                    }
                    $activeJobs.Add((& $startChunkJob $deferredChunk))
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
            if ($exportCts) {
                try { $exportCts.Cancel() } catch { $null = $_ }
            }
            if ($sharedHttpClient) {
                try { $sharedHttpClient.CancelPendingRequests() } catch { $null = $_ }
            }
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
            if ($exportCts) {
                try { $exportCts.Dispose() } catch { $null = $_ }
            }
        }

        if ($failureResults.Count -gt 0) {
            $manifest.State = 'Failed'
            Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath
            $firstFailure = $failureResults[0]
            throw "Endpoint timeline export failed ($($failureResults.Count) window(s) failed). First error: $($firstFailure.Error) Re-run the same command to resume completed windows."
        }

        # Assemble validated NDJSON parts using trusted planner filenames and shared Merge-XdrTimelineNdjsonPart.
        $null = @(Test-XdrTimelinePartsDirectory -PartsPath $partsPath -Plan $manifest.Chunks -VerifyCompletedParts)
        $orderedParts = @(
            foreach ($plannedChunk in $plannedChunks) {
                $manifestChunk = $manifest.Chunks[$plannedChunk.Index]
                [PSCustomObject]@{
                    FilePath   = Join-Path $partsPath $plannedChunk.FileName
                    FileSha256 = [string]$manifestChunk.FileSha256
                    EventCount = [long]$manifestChunk.EventCount
                }
            }
        )

        $totalPartBytes = [long](($manifest.Chunks | ForEach-Object { [long]$_.FileBytes } | Measure-Object -Sum).Sum)
        $requiredMergeBytes = $totalPartBytes + [long][math]::Max([long]64MB, [long][math]::Ceiling($totalPartBytes * 0.05))
        $outputDrive = [System.IO.DriveInfo]::new($outputDirectory)
        if ($outputDrive.AvailableFreeSpace -lt $requiredMergeBytes) {
            $manifest.State = 'Failed'
            $manifest.Summary = [ordered]@{ Error = 'Insufficient disk space to finalize the endpoint timeline export.' }
            Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath
            throw "Finalizing the endpoint timeline export requires at least $([math]::Round($requiredMergeBytes / 1GB, 2)) GiB free. Completed parts were preserved for resume."
        }

        $mergeStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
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

        $manifest.State = 'Publishing'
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
            CompletedUtc            = [datetime]::UtcNow.ToString('o')
        }
        Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath

        # Recheck destination authorization and verify merged NDJSON before and after publication.
        $replaceDestination = Assert-XdrTimelinePublicationDestination -OutputPath $outputPath -Manifest $manifest
        if (-not (Test-XdrTimelineRegularSidecar -FilePath $outputPartialPath) -or
            -not (Test-XdrTimelineMergedNdjsonFile -FilePath $outputPartialPath -Plan $manifest.Chunks -Summary $manifest.Summary)) {
            throw 'The export partial failed completed chunk validation before publication.'
        }
        [System.IO.File]::Move($outputPartialPath, $outputPath, $replaceDestination)
        if (-not (Test-XdrTimelineRegularSidecar -FilePath $outputPath) -or
            -not (Test-XdrTimelineMergedNdjsonFile -FilePath $outputPath -Plan $manifest.Chunks -Summary $manifest.Summary)) {
            throw 'The export failed validation after publication. Completed parts were preserved.'
        }

        $partsRetained = $false
        try {
            Remove-XdrTimelinePartsDirectory -PartsPath $partsPath -Plan $manifest.Chunks -VerifyCompletedParts
        } catch {
            $partsRetained = $true
            Write-Warning "Export published at '$outputPath', but temporary part files could not be removed from '$partsPath': $($_.Exception.Message)"
        }

        $manifest.State = 'Complete'
        $manifest.Summary.PartsRetained = $partsRetained
        Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath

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
