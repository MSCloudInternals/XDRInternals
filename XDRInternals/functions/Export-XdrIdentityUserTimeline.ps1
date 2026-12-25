function Export-XdrIdentityUserTimeline {
    <#
    .SYNOPSIS
        Exports a Microsoft Defender for Identity user timeline to NDJSON.

    .DESCRIPTION
        Exports a bounded identity timeline through the Defender XDR portal API. The
        requested range is divided into fixed, newest-first intervals and written to
        resumable, hash-validated NDJSON parts using a shared streaming HttpClient. The
        final path is published only after every interval succeeds and the complete byte
        stream is independently verified.

        This cmdlet is intended for large incident-response collections. Use
        Get-XdrIdentityUserTimeline for smaller in-memory retrieval.

    .PARAMETER AadId
        The Entra object ID of the user.

    .PARAMETER Upn
        The user principal name of the user.

    .PARAMETER Sid
        The security identifier of the user.

    .PARAMETER RadiusUserId
        The Defender for Identity RADIUS user identifier.

    .PARAMETER FromDate
        Inclusive beginning of the export range. The value is converted to UTC.

    .PARAMETER ToDate
        Exclusive end of the export range. The value is converted to UTC.

    .PARAMETER Path
        Destination NDJSON file. The path must end in .ndjson.

    .PARAMETER Force
        Starts a replacement export when Path or incompatible resumable state exists.
        An existing final file remains available until the replacement is complete.
        To resume an interrupted replacement, omit Force. The destination must still match
        the prior file fingerprint recorded when the replacement was authorized.

    .EXAMPLE
        Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $from -ToDate $to -Path '.\identity.ndjson'
        Exports the requested identity timeline and returns a compact summary.
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding(DefaultParameterSetName = 'ByUpn')]
    param (
        [Parameter(Mandatory, ParameterSetName = 'ByAadId')]
        [Alias('aad', 'ObjectId')]
        [string]$AadId,

        [Parameter(Mandatory, ParameterSetName = 'ByUpn')]
        [Alias('UserPrincipalName', 'Email')]
        [string]$Upn,

        [Parameter(Mandatory, ParameterSetName = 'BySid')]
        [string]$Sid,

        [Parameter(Mandatory, ParameterSetName = 'ByRadiusUserId')]
        [string]$RadiusUserId,

        [Parameter(Mandatory)]
        [datetime]$FromDate,

        [Parameter(Mandatory)]
        [datetime]$ToDate,

        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter()]
        [switch]$Force
    )

    begin {
        if ($PSVersionTable.PSVersion -lt [version]'7.1') {
            throw 'Export-XdrIdentityUserTimeline requires PowerShell 7.1 or later.'
        }
        Update-XdrConnectionSettings
    }

    process {
        $operationStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $rangeStart = $FromDate.ToUniversalTime()
        $rangeEnd = $ToDate.ToUniversalTime()
        if ($rangeStart -ge $rangeEnd) {
            throw 'FromDate must be before ToDate.'
        }
        if (($rangeEnd - $rangeStart).TotalDays -gt 180) {
            throw 'The time range between FromDate and ToDate cannot exceed 180 days.'
        }

        $selectorName = $PSCmdlet.ParameterSetName.Substring(2)
        $selectorValue = switch ($selectorName) {
            'AadId' { $AadId }
            'Upn' { $Upn }
            'Sid' { $Sid }
            'RadiusUserId' { $RadiusUserId }
        }
        $resolvedIdentity = Resolve-XdrIdentityTimelineUser -SelectorName $selectorName -SelectorValue $selectorValue -IncludeUpnHint
        $userIdentifiers = $resolvedIdentity.UserIdentifiers

        $canonicalize = {
            param($Value)

            if ($Value -is [System.Collections.IDictionary]) {
                $ordered = [ordered]@{}
                foreach ($key in @($Value.Keys | Sort-Object)) {
                    $ordered[[string]$key] = & $canonicalize $Value[$key]
                }
                return $ordered
            }
            if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
                $items = [System.Collections.Generic.List[object]]::new()
                foreach ($item in $Value) {
                    $items.Add((& $canonicalize $item))
                }
                return ,$items.ToArray()
            }
            return $Value
        }
        $canonicalIdentifiers = & $canonicalize $userIdentifiers
        $identityJson = $canonicalIdentifiers | ConvertTo-Json -Depth 20 -Compress
        $identityFingerprint = [Convert]::ToHexString(
            [System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($identityJson))
        ).ToLowerInvariant()

        $provider = $null
        $drive = $null
        $outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
        if ($provider.Name -ne 'FileSystem') {
            throw "Path '$Path' must use the FileSystem provider."
        }
        if ([System.IO.Path]::GetExtension($outputPath) -ine '.ndjson') {
            throw "Path '$Path' must use the .ndjson extension."
        }
        if (Test-Path -LiteralPath $outputPath -PathType Container) {
            throw "Path '$Path' resolves to a directory."
        }
        $outputDirectory = Split-Path -Parent $outputPath
        if (-not (Test-Path -LiteralPath $outputDirectory)) {
            New-Item -Path $outputDirectory -ItemType Directory -Force -ErrorAction Stop | Out-Null
        }

        $manifestPath = "$outputPath.manifest.json"
        $manifestPartialPath = "$manifestPath.partial"
        $partsPath = "$outputPath.parts"
        $outputPartialPath = "$outputPath.partial"

        $chunkHours = 12
        $pageSize = 1000
        $paginationStrategy = 'TimestampKeysetV4'
        $throttleLimit = 8
        $requestTimeoutSeconds = 120
        $maxRetries = 5
        $maxChunkRestarts = 2
        $baseUrl = Get-XdrPortalBaseUrl
        $manifest = $null
        $resumedChunkCount = 0
        $existingOutputAtStart = Test-XdrTimelineRegularSidecar -FilePath $outputPath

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

        $newChunkPlan = {
            param([datetime]$Start, [datetime]$End)

            $planned = [System.Collections.Generic.List[object]]::new()
            $chunkEnd = $End
            $index = 0
            while ($chunkEnd -gt $Start) {
                $chunkStart = $chunkEnd.AddHours(-$chunkHours)
                if ($chunkStart -lt $Start) { $chunkStart = $Start }
                $planned.Add([PSCustomObject]@{
                    Index         = $index
                    FromDate      = $chunkStart
                    ToDate        = $chunkEnd
                    DurationTicks = ($chunkEnd - $chunkStart).Ticks
                    Attempt       = 0
                    FileName      = ('chunk_{0:D4}_{1:yyyyMMddTHHmmssfffZ}_{2:yyyyMMddTHHmmssfffZ}.ndjson' -f $index, $chunkStart, $chunkEnd)
                })
                $index++
                $chunkEnd = $chunkStart
            }
            return ,$planned
        }
        $chunks = & $newChunkPlan $rangeStart $rangeEnd

        foreach ($item in $manifest.Chunks) {
            if ($item -is [System.Collections.IDictionary] -and
                $item.OwnershipCollision -is [bool] -and $item.OwnershipCollision) { throw $unsafeParts }
        }

        # A replacement can target a different range. Validate ownership against
        # the previous export's own plan before discarding any of its state.
        if ($manifest) {
            $plan = $chunks
            if ($Force) {
                $oldStart = ([datetime]$manifest.FromDateUtc).ToUniversalTime()
                $oldEnd = ([datetime]$manifest.ToDateUtc).ToUniversalTime()
                if ($manifest.SchemaVersion -ne 2 -or $manifest.ChunkHours -ne $chunkHours -or
                    $manifest.IdentityFingerprint -notmatch '^[0-9a-f]{64}$' -or
                    $oldStart -ge $oldEnd -or ($oldEnd - $oldStart).TotalDays -gt 180) {
                    throw $unsafeParts
                }
                $plan = & $newChunkPlan $oldStart $oldEnd
            } elseif (-not (
                [int]$manifest.SchemaVersion -eq 2 -and
                [int]$manifest.CanonicalizationVersion -eq 2 -and
                [string]$manifest.IdentityFingerprint -eq $identityFingerprint -and
                ([datetime]$manifest.FromDateUtc).ToUniversalTime().Ticks -eq $rangeStart.Ticks -and
                ([datetime]$manifest.ToDateUtc).ToUniversalTime().Ticks -eq $rangeEnd.Ticks -and
                [int]$manifest.ChunkHours -eq $chunkHours -and
                [int]$manifest.PageSize -eq $pageSize -and
                $manifest.PaginationStrategy -is [string] -and $manifest.PaginationStrategy -ceq $paginationStrategy
            )) {
                throw "Manifest '$manifestPath' does not match this request. Use -Force to discard it or choose another Path."
            }
            $invalidPlan = "Manifest '$manifestPath' does not match the requested chunk plan. Preserve the existing files and choose another Path."
            if ($manifest.Chunks -isnot [array] -or $manifest.Chunks.Count -ne $plan.Count) {
                throw $invalidPlan
            }
            foreach ($plannedChunk in $plan) {
                $manifestChunk = $manifest.Chunks[$plannedChunk.Index]
                try {
                    $matchesPlan = $manifestChunk -is [System.Collections.IDictionary] -and
                        $manifestChunk.Index -is [long] -and $manifestChunk.Index -eq $plannedChunk.Index -and
                        ([datetime]$manifestChunk.FromDateUtc).ToUniversalTime().Ticks -eq $plannedChunk.FromDate.Ticks -and
                        ([datetime]$manifestChunk.ToDateUtc).ToUniversalTime().Ticks -eq $plannedChunk.ToDate.Ticks -and
                        $manifestChunk.DurationTicks -is [long] -and $manifestChunk.DurationTicks -eq $plannedChunk.DurationTicks -and
                        $manifestChunk.FileName -is [string] -and
                        [string]::Equals($manifestChunk.FileName, $plannedChunk.FileName, [StringComparison]::Ordinal) -and
                        (-not $manifestChunk.Contains('OwnershipCollision') -or $manifestChunk.OwnershipCollision -is [bool])
                } catch {
                    throw $invalidPlan
                }
                if (-not $matchesPlan) { throw $invalidPlan }
            }
        }

        $publicationState = $manifest -and $manifest.State -in @('Publishing', 'Complete')
        if ($publicationState) {
            $summary = $manifest.Summary
            $chunkBytes = 0L
            $chunkEvents = 0L
            foreach ($chunk in $manifest.Chunks) {
                if ($chunk.Status -ne 'Completed' -or $chunk.FileBytes -isnot [long] -or $chunk.FileBytes -lt 0 -or
                    $chunk.EventCount -isnot [long] -or $chunk.EventCount -lt 0 -or
                    $chunk.FileSha256 -isnot [string] -or $chunk.FileSha256 -notmatch '^[0-9a-f]{64}$') {
                    throw 'Publication manifest contains invalid completed chunk metadata.'
                }
                $chunkBytes += $chunk.FileBytes
                $chunkEvents += $chunk.EventCount
            }
            if ($summary -isnot [System.Collections.IDictionary] -or $summary.FileBytes -isnot [long] -or
                $summary.EventCount -isnot [long] -or $summary.FileBytes -ne $chunkBytes -or $summary.EventCount -ne $chunkEvents -or
                $summary.FileSha256 -isnot [string] -or $summary.FileSha256 -notmatch '^[0-9a-f]{64}$') {
                throw 'Publication manifest summary does not match the completed chunks.'
            }
        }

        if ($hasPartial) {
            if (-not $manifest) { throw "No manifest owns sidecar '$outputPartialPath'. Choose another Path." }
            if ($manifest.State -ne 'Publishing' -or
                -not (Test-XdrTimelineMergedNdjsonFile -FilePath $outputPartialPath -Plan $manifest.Chunks -Summary $manifest.Summary)) {
                throw "Cannot verify ownership of sidecar '$outputPartialPath'. Preserve it and choose another Path."
            }
        }

        if ($partsExist) {
            if ($manifest.State -notin @('Failed', 'InProgress', 'Publishing', 'Complete') -or
                ($manifest.State -eq 'Complete' -and $manifest.Summary.PartsRetained -ne $true)) {
                throw $unsafeParts
            }
            if ($Force) {
                Remove-XdrTimelinePartsDirectory -PartsPath $partsPath -Plan $manifest.Chunks -VerifyCompletedParts
                $partsExist = $false
            } else {
                $null = @(Test-XdrTimelinePartsDirectory -PartsPath $partsPath -Plan $manifest.Chunks -VerifyCompletedParts:$publicationState)
            }
        }
        if ($Force) {
            if ($hasPartial) { [System.IO.File]::Delete($outputPartialPath) }
            $manifest = $null
        }

        if ($manifest -and $publicationState) {
            $expectedBytes = [long]$manifest.Summary.FileBytes
            $expectedHash = [string]$manifest.Summary.FileSha256
            $validOutput = (Test-XdrTimelineRegularSidecar -FilePath $outputPath) -and
                (Test-XdrTimelineMergedNdjsonFile -FilePath $outputPath -Plan $manifest.Chunks -Summary $manifest.Summary)

            if ($hasPartial) {
                if ($validOutput) {
                    [System.IO.File]::Delete($outputPartialPath)
                } else {
                    $replaceDestination = Assert-XdrTimelinePublicationDestination -OutputPath $outputPath -Manifest $manifest
                    if (-not (Test-XdrTimelineRegularSidecar -FilePath $outputPartialPath) -or
                        -not (Test-XdrTimelineMergedNdjsonFile -FilePath $outputPartialPath -Plan $manifest.Chunks -Summary $manifest.Summary)) {
                        throw 'The recovery partial failed completed chunk validation before publication.'
                    }
                    [System.IO.File]::Move($outputPartialPath, $outputPath, $replaceDestination)
                    if (-not (Test-XdrTimelineRegularSidecar -FilePath $outputPath) -or
                        -not (Test-XdrTimelineMergedNdjsonFile -FilePath $outputPath -Plan $manifest.Chunks -Summary $manifest.Summary)) {
                        throw 'The recovered export failed validation after publication. Completed parts were preserved.'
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
                    OutputPath                   = $outputPath
                    ManifestPath                 = $manifestPath
                    TotalEvents                  = [long]$manifest.Summary.EventCount
                    TotalPages                   = [long]$manifest.Summary.PageCount
                    TotalRetries                 = [long]$manifest.Summary.RetryCount
                    TotalChunkRestarts           = [long]$manifest.Summary.ChunkRestartCount
                    TotalPaginationRewinds       = [long]$manifest.Summary.PaginationRewindCount
                    TotalChunks                  = @($manifest.Chunks).Count
                    ResumedChunks                = @($manifest.Chunks).Count
                    FileBytes                    = $expectedBytes
                    FileSha256                   = $expectedHash
                    MissingTimestampCount        = [long]$manifest.Summary.MissingTimestampCount
                    BoundaryTimestampCount       = [long]$manifest.Summary.BoundaryTimestampCount
                    DuplicateRepresentationCount = [long]$manifest.Summary.DuplicateRepresentationCount
                    MergeSeconds                 = [double]$manifest.Summary.MergeSeconds
                    ElapsedSeconds               = [double]$manifest.Summary.ElapsedSeconds
                    TemporaryPartsRetained       = $partsRetained
                }
            }
            if ([string]$manifest.State -eq 'Complete') {
                throw "Completed export '$outputPath' failed validation. Use -Force to replace it."
            }
            $null = Assert-XdrTimelinePublicationDestination -OutputPath $outputPath -Manifest $manifest
            $manifest.State = 'InProgress'
        }

        if ($manifest) {
            $null = Assert-XdrTimelinePublicationDestination -OutputPath $outputPath -Manifest $manifest
        }

        if (-not $manifest) {
            $manifestChunks = @(
                foreach ($plannedChunk in $chunks) {
                    [ordered]@{
                        Index                        = $plannedChunk.Index
                        FromDateUtc                  = $plannedChunk.FromDate.ToString('o')
                        ToDateUtc                    = $plannedChunk.ToDate.ToString('o')
                        DurationTicks                = $plannedChunk.DurationTicks
                        FileName                     = $plannedChunk.FileName
                        Status                       = 'Pending'
                        EventCount                   = 0L
                        PageCount                    = 0
                        RetryCount                   = 0
                        RewindCount                  = 0
                        AttemptCount                 = 0
                        FileBytes                    = 0L
                        FileSha256                   = $null
                        MissingTimestampCount        = 0L
                        BoundaryTimestampCount       = 0L
                        ElapsedSeconds               = 0.0
                        Error                        = $null
                        DuplicateRepresentationCount = 0L
                    }
                }
            )
            $manifest = [ordered]@{
                SchemaVersion           = 2
                CanonicalizationVersion = 2
                State                   = 'InProgress'
                IdentityFingerprint     = $identityFingerprint
                IdentitySelector        = $selectorName
                FromDateUtc             = $rangeStart.ToString('o')
                ToDateUtc               = $rangeEnd.ToString('o')
                ChunkHours              = $chunkHours
                PageSize                = $pageSize
                PaginationStrategy      = $paginationStrategy
                Ordering                = 'NewestTimeWindowFirst;ApiTimestampDescending'
                ReplaceExisting         = ($Force.IsPresent -and $existingOutputAtStart)
                Replacement             = if ($Force.IsPresent -and $existingOutputAtStart) {
                    [ordered]@{
                        FileBytes  = (Get-Item -LiteralPath $outputPath -ErrorAction Stop).Length
                        FileSha256 = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                    }
                } else { $null }
                CreatedUtc              = [datetime]::UtcNow.ToString('o')
                UpdatedUtc              = [datetime]::UtcNow.ToString('o')
                Chunks                  = $manifestChunks
                Summary                 = $null
            }
        }

        if (-not $partsExist) {
            New-Item -Path $partsPath -ItemType Directory -ErrorAction Stop | Out-Null
        }
        foreach ($plannedChunk in $chunks) {
            $manifestChunk = $manifest.Chunks[$plannedChunk.Index]
            if ([string]$manifestChunk.Status -eq 'Completed') {
                $partPath = Join-Path $partsPath $plannedChunk.FileName
                $validPart = Test-XdrTimelineRegularSidecar -FilePath $partPath
                if ($validPart) { $validPart = (Get-Item -LiteralPath $partPath).Length -eq [long]$manifestChunk.FileBytes }
                if ($validPart) {
                    $validPart = (Get-FileHash -LiteralPath $partPath -Algorithm SHA256).Hash.ToLowerInvariant() -eq [string]$manifestChunk.FileSha256
                }
                if ($validPart) {
                    $resumedChunkCount++
                    continue
                }
                if (Test-Path -LiteralPath $partPath) { throw $unsafeParts }
            }

            $manifestChunk.Status = 'Pending'
            $manifestChunk.EventCount = 0L
            $manifestChunk.PageCount = 0
            $manifestChunk.RetryCount = 0
            $manifestChunk.RewindCount = 0
            $manifestChunk.AttemptCount = 0
            $manifestChunk.FileBytes = 0L
            $manifestChunk.FileSha256 = $null
            $manifestChunk.MissingTimestampCount = 0L
            $manifestChunk.BoundaryTimestampCount = 0L
            $manifestChunk.ElapsedSeconds = 0.0
            $manifestChunk.Error = $null
            $manifestChunk.DuplicateRepresentationCount = 0L
        }
        $manifest.State = 'InProgress'
        Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath

        $cookieData = @(
            foreach ($cookie in $script:session.Cookies.GetCookies([uri]$baseUrl)) {
                [PSCustomObject]@{ Name = $cookie.Name; Value = $cookie.Value; Domain = $cookie.Domain; Path = $cookie.Path }
            }
        )
        $identityHeaders = Get-XdrIdentityHeaders
        $headersData = @{}
        foreach ($headerName in $identityHeaders.Keys) { $headersData[$headerName] = $identityHeaders[$headerName] }

        $sharedHttpClient = New-XdrTimelineHttpClient -CookieData $cookieData
        $runCts = [System.Threading.CancellationTokenSource]::new()
        $sharedParameters = @{
            BaseUrl                       = $baseUrl
            UserIdentifiers               = $userIdentifiers
            PageSize                      = $pageSize
            MaxRetries                    = $maxRetries
            RetryDelaySeconds             = 1.0
            MaxBackoffSeconds             = 300.0
            RequestTimeoutSeconds         = $requestTimeoutSeconds
            PartsPath                     = $partsPath
            CookieData                    = $cookieData
            HeadersData                   = $headersData
            HttpClient                    = $sharedHttpClient
            CancellationToken             = $runCts.Token
            StrictErrorsObject            = $true
            AllowPageSizeWideningAndProbe = $false
        }
        $pendingChunks = @(
            foreach ($plannedChunk in $chunks) {
                $manifestChunk = $manifest.Chunks[$plannedChunk.Index]
                if ($manifestChunk.Status -eq 'Pending') {
                    $plannedChunk.Attempt = [int]$manifestChunk.AttemptCount
                    $plannedChunk
                }
            }
        )

        $totalChunkCount = @($manifest.Chunks).Count
        $totalDurationTicks = [long](($manifest.Chunks | ForEach-Object { [long]$_.DurationTicks } | Measure-Object -Sum).Sum)
        $initialCompletedTicks = [long](($manifest.Chunks | Where-Object Status -eq 'Completed' | ForEach-Object { [long]$_.DurationTicks } | Measure-Object -Sum).Sum)
        Write-Information "Identity timeline export: $totalChunkCount $chunkHours-hour window(s), $resumedChunkCount resumed, throttle=$throttleLimit, output='$outputPath'." -InformationAction Continue

        $workerScriptText = (New-XdrIdentityTimelineExportWorker).ToString()
        $statusMap = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
        $chunkQueue = [System.Collections.Generic.Queue[object]]::new()
        foreach ($pendingChunk in $pendingChunks) { $chunkQueue.Enqueue($pendingChunk) }
        $runspacePool = New-XdrTimelineRunspacePool -ThrottleLimit $throttleLimit -FunctionNames @(Get-XdrIdentityTimelineWorkerFunctionName)
        $activeJobs = [System.Collections.Generic.List[object]]::new()
        $failureResults = [System.Collections.Generic.List[object]]::new()
        $completedDuringRunTicks = 0L
        $lastProgressUpdate = [datetime]::MinValue
        $lastHeartbeat = [datetime]::UtcNow
        $stopScheduling = $false
        $capturedError = $null

        $startChunkJob = {
            param($Chunk)
            $powerShell = [powershell]::Create()
            $powerShell.RunspacePool = $runspacePool
            [void]$powerShell.AddScript($workerScriptText)
            [void]$powerShell.AddParameter('chunk', $Chunk)
            [void]$powerShell.AddParameter('sharedParameters', $sharedParameters)
            [void]$powerShell.AddParameter('statusMap', $statusMap)
            [PSCustomObject]@{ PowerShell = $powerShell; Handle = $powerShell.BeginInvoke(); Chunk = $Chunk }
        }

        try {
            $runspacePool.Open()
            while ($chunkQueue.Count -gt 0 -and $activeJobs.Count -lt $throttleLimit) {
                $activeJobs.Add((& $startChunkJob $chunkQueue.Dequeue()))
            }
            while ($activeJobs.Count -gt 0) {
                $completedJobs = @($activeJobs | Where-Object { $_.Handle.IsCompleted })
                foreach ($job in $completedJobs) {
                    try {
                        $jobOutput = @($job.PowerShell.EndInvoke($job.Handle))
                        $result = $jobOutput | Select-Object -Last 1
                        if (-not $result) { throw "Chunk $($job.Chunk.Index) returned no result." }
                    } catch {
                        $result = [PSCustomObject]@{
                            Success                      = $false
                            ChunkIndex                   = [int]$job.Chunk.Index
                            EventCount                   = 0L
                            PageCount                    = 0
                            RetryCount                   = 0
                            RewindCount                  = 0
                            FileBytes                    = 0L
                            FileSha256                   = $null
                            MissingTimestampCount        = 0L
                            BoundaryTimestampCount       = 0L
                            ElapsedSeconds               = 0.0
                            DuplicateRepresentationCount = 0L
                            Error                        = $_.ToString()
                            FailureClass                 = 'WorkerFailure'
                        }
                    } finally {
                        $job.PowerShell.Dispose()
                        [void]$activeJobs.Remove($job)
                    }

                    $manifestChunk = $manifest.Chunks[$job.Chunk.Index]
                    $manifestChunk.RetryCount = [int]$manifestChunk.RetryCount + [int]$result.RetryCount
                    $manifestChunk.RewindCount = [int]$manifestChunk.RewindCount + [int]$result.RewindCount
                    $manifestChunk.DuplicateRepresentationCount = [long]$manifestChunk.DuplicateRepresentationCount + [long]$result.DuplicateRepresentationCount
                    $manifestChunk.AttemptCount = [int]$job.Chunk.Attempt
                    $manifestChunk.ElapsedSeconds = [double]$manifestChunk.ElapsedSeconds + [double]$result.ElapsedSeconds

                    if ($result.Success) {
                        $manifestChunk.Status = 'Completed'
                        $manifestChunk.EventCount = [long]$result.EventCount
                        $manifestChunk.PageCount = [int]$result.PageCount
                        $manifestChunk.FileBytes = [long]$result.FileBytes
                        $manifestChunk.FileSha256 = [string]$result.FileSha256
                        $manifestChunk.MissingTimestampCount = [long]$result.MissingTimestampCount
                        $manifestChunk.BoundaryTimestampCount = [long]$result.BoundaryTimestampCount
                        $manifestChunk.Error = $null
                        $completedDuringRunTicks += [long]$manifestChunk.DurationTicks
                    } elseif (-not $stopScheduling -and
                        [string]$result.FailureClass -in @('PartialResponse', 'TransientHttp', 'Transport', 'Protocol') -and
                        [int]$job.Chunk.Attempt -lt $maxChunkRestarts) {
                        $nextAttempt = [int]$job.Chunk.Attempt + 1
                        $manifestChunk.Status = 'Pending'
                        $manifestChunk.AttemptCount = $nextAttempt
                        $manifestChunk.EventCount = 0L
                        $manifestChunk.PageCount = 0
                        $manifestChunk.FileBytes = 0L
                        $manifestChunk.FileSha256 = $null
                        $manifestChunk.MissingTimestampCount = 0L
                        $manifestChunk.BoundaryTimestampCount = 0L
                        $manifestChunk.Error = $result.Error
                        $manifestChunk.DuplicateRepresentationCount = 0L
                        $job.Chunk.Attempt = $nextAttempt
                        $chunkQueue.Enqueue($job.Chunk)
                        Write-Information "Restarting identity timeline window $($manifestChunk.Index) with a fresh request context after $($result.FailureClass)." -InformationAction Continue
                    } else {
                        $manifestChunk.Status = 'Failed'
                        $manifestChunk.Error = $result.Error
                        if ($result.FailureClass -eq 'OwnershipCollision') { $manifestChunk.OwnershipCollision = $true }
                        $failureResults.Add($result)
                        $stopScheduling = $true
                        if ([string]$result.FailureClass -eq 'Authentication' -and -not $runCts.IsCancellationRequested) {
                            $runCts.Cancel()
                            $sharedHttpClient.CancelPendingRequests()
                        }
                    }
                    Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath

                    while (-not $stopScheduling -and $chunkQueue.Count -gt 0 -and $activeJobs.Count -lt $throttleLimit) {
                        $activeJobs.Add((& $startChunkJob $chunkQueue.Dequeue()))
                    }
                }

                $now = [datetime]::UtcNow
                if (($now - $lastProgressUpdate).TotalSeconds -ge 2) {
                    $completedTicks = $initialCompletedTicks + $completedDuringRunTicks
                    $percent = if ($totalDurationTicks -gt 0) { [math]::Min(100, [math]::Round(100 * $completedTicks / $totalDurationTicks, 1)) } else { 100 }
                    $completedCount = @($manifest.Chunks | Where-Object Status -eq 'Completed').Count
                    $activeEvents = [long](($statusMap.Values | ForEach-Object { [long]$_.Events } | Measure-Object -Sum).Sum)
                    Write-Progress -Activity 'Exporting XDR identity user timeline' -Status "Completed $completedCount/$totalChunkCount windows; active events $activeEvents" -PercentComplete $percent
                    $lastProgressUpdate = $now
                }
                if (($now - $lastHeartbeat).TotalSeconds -ge 30) {
                    $completedCount = @($manifest.Chunks | Where-Object Status -eq 'Completed').Count
                    Write-Information "Identity timeline heartbeat: windows $completedCount/$totalChunkCount; active $($activeJobs.Count); queued $($chunkQueue.Count); elapsed $($operationStopwatch.Elapsed.ToString('c'))." -InformationAction Continue
                    $lastHeartbeat = $now
                }
                if ($completedJobs.Count -eq 0) { Start-Sleep -Milliseconds 100 }
            }
        } catch {
            $capturedError = $_
        } finally {
            if (-not $runCts.IsCancellationRequested) {
                $runCts.Cancel()
            }
            $sharedHttpClient.CancelPendingRequests()
            foreach ($job in @($activeJobs)) {
                try { $job.PowerShell.Stop() } catch { Write-Verbose "Could not stop chunk $($job.Chunk.Index): $_" }
                $job.PowerShell.Dispose()
            }
            $activeJobs.Clear()
            $runspacePool.Close()
            $runspacePool.Dispose()
            $runCts.Dispose()
            $sharedHttpClient.Dispose()
            Write-Progress -Activity 'Exporting XDR identity user timeline' -Completed
        }

        if ($capturedError) {
            $manifest.State = 'Failed'
            $manifest.Summary = [ordered]@{ Error = $capturedError.ToString() }
            Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath
            throw $capturedError
        }
        if ($failureResults.Count -gt 0 -or $chunkQueue.Count -gt 0) {
            $manifest.State = 'Failed'
            $manifest.Summary = [ordered]@{
                FailedChunkCount = $failureResults.Count
                Errors           = @($failureResults | ForEach-Object { "chunk $($_.ChunkIndex): $($_.Error)" })
            }
            Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath
            throw "Identity timeline export failed. Completed parts were preserved for resume. $($manifest.Summary.Errors -join '; ')"
        }
        if (@($manifest.Chunks | Where-Object Status -ne 'Completed').Count -gt 0) {
            throw 'Identity timeline export has incomplete windows; the final file was not published.'
        }

        $orderedParts = @(
            foreach ($plannedChunk in $chunks) {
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
            $manifest.Summary = [ordered]@{ Error = 'Insufficient disk space to finalize the identity timeline export.' }
            Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath
            throw "Finalizing the identity timeline requires at least $([math]::Round($requiredMergeBytes / 1GB, 2)) GiB free. Completed parts were preserved for resume."
        }

        $mergeStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $mergeResult = Merge-XdrTimelineNdjsonPart -Part $orderedParts -DestinationPath $outputPartialPath
        $mergeStopwatch.Stop()

        $totalPages = [long](($manifest.Chunks | ForEach-Object { [long]$_.PageCount } | Measure-Object -Sum).Sum)
        $totalRetries = [long](($manifest.Chunks | ForEach-Object { [long]$_.RetryCount } | Measure-Object -Sum).Sum)
        $totalRewinds = [long](($manifest.Chunks | ForEach-Object { [long]$_.RewindCount } | Measure-Object -Sum).Sum)
        $totalRestarts = [long](($manifest.Chunks | ForEach-Object { [long]$_.AttemptCount } | Measure-Object -Sum).Sum)
        $missingTimestampCount = [long](($manifest.Chunks | ForEach-Object { [long]$_.MissingTimestampCount } | Measure-Object -Sum).Sum)
        $boundaryTimestampCount = [long](($manifest.Chunks | ForEach-Object { [long]$_.BoundaryTimestampCount } | Measure-Object -Sum).Sum)
        $duplicateRepresentationCount = [long](($manifest.Chunks | ForEach-Object { [long]$_.DuplicateRepresentationCount } | Measure-Object -Sum).Sum)
        $operationStopwatch.Stop()
        $manifest.State = 'Publishing'
        $manifest.Summary = [ordered]@{
            OutputPath                   = $outputPath
            EventCount                   = [long]$mergeResult.EventCount
            PageCount                    = $totalPages
            RetryCount                   = $totalRetries
            ChunkRestartCount            = $totalRestarts
            PaginationRewindCount        = $totalRewinds
            FileBytes                    = [long]$mergeResult.FileBytes
            FileSha256                   = [string]$mergeResult.FileSha256
            MissingTimestampCount        = $missingTimestampCount
            BoundaryTimestampCount       = $boundaryTimestampCount
            DuplicateRepresentationCount = $duplicateRepresentationCount
            ResumedChunkCount            = $resumedChunkCount
            PartsRetained                = $true
            MergeSeconds                 = [math]::Round($mergeStopwatch.Elapsed.TotalSeconds, 3)
            ElapsedSeconds               = [math]::Round($operationStopwatch.Elapsed.TotalSeconds, 3)
            CompletedUtc                 = [datetime]::UtcNow.ToString('o')
        }
        Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath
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
        try { Remove-XdrTimelinePartsDirectory -PartsPath $partsPath -Plan $manifest.Chunks -VerifyCompletedParts }
        catch {
            $partsRetained = $true
            Write-Warning "The export completed, but temporary parts could not be removed from '$partsPath': $($_.Exception.Message)"
        }
        $manifest.State = 'Complete'
        $manifest.Summary.PartsRetained = $partsRetained
        Write-XdrTimelineManifestAtomic -Manifest $manifest -ManifestPath $manifestPath

        Write-Information "Identity timeline export complete: $($mergeResult.EventCount) events, $totalChunkCount windows, $([math]::Round($mergeResult.FileBytes / 1MB, 2)) MiB." -InformationAction Continue
        [PSCustomObject]@{
            OutputPath                   = $outputPath
            ManifestPath                 = $manifestPath
            TotalEvents                  = [long]$mergeResult.EventCount
            TotalPages                   = $totalPages
            TotalRetries                 = $totalRetries
            TotalChunkRestarts           = $totalRestarts
            TotalPaginationRewinds       = $totalRewinds
            TotalChunks                  = $totalChunkCount
            ResumedChunks                = $resumedChunkCount
            FileBytes                    = [long]$mergeResult.FileBytes
            FileSha256                   = [string]$mergeResult.FileSha256
            MissingTimestampCount        = $missingTimestampCount
            BoundaryTimestampCount       = $boundaryTimestampCount
            DuplicateRepresentationCount = $duplicateRepresentationCount
            MergeSeconds                 = [math]::Round($mergeStopwatch.Elapsed.TotalSeconds, 3)
            ElapsedSeconds               = [math]::Round($operationStopwatch.Elapsed.TotalSeconds, 3)
            TemporaryPartsRetained       = $partsRetained
        }
    }
}
