function Export-XdrCloudAppsActivityTimeline {
    <#
    .SYNOPSIS
        Exports Microsoft Defender for Cloud Apps activity timeline data to NDJSON.

    .DESCRIPTION
        Exports a bounded Cloud Apps activity timeline through the Defender XDR portal
        APIs. The range is divided into fixed, newest-first recent and archived intervals
        and written to resumable, hash-validated NDJSON parts. Each interval is checked
        against the matching count API. The final path is published only after every
        interval succeeds and the complete byte stream is independently verified.

        This cmdlet is intended for large incident-response collections. Use
        Get-XdrCloudAppsActivityTimeline for smaller in-memory retrieval.

    .PARAMETER FromDate
        Inclusive beginning of the export range. The value is converted to UTC.

    .PARAMETER ToDate
        Exclusive end of the export range. The value is converted to UTC.

    .PARAMETER Path
        Destination NDJSON file. The path must end in .ndjson.

    .PARAMETER Filters
        Additional Cloud Apps activity filters. The date filter is managed by the
        exporter and cannot be supplied here. The archived activity API does not
        support the created filter, so created cannot be used when the range includes
        archived activity.

    .PARAMETER Force
        Starts a replacement export. Unrecognized sidecars require a different path.
        An existing final file remains available until the replacement is complete.

    .EXAMPLE
        Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $to -Path '.\cloud-apps.ndjson'
        Exports the requested Cloud Apps activity timeline and returns a compact summary.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Cloud Apps is the product name')]
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [datetime]$FromDate,

        [Parameter(Mandatory)]
        [datetime]$ToDate,

        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter()]
        [hashtable]$Filters = @{},

        [Parameter()]
        [switch]$Force
    )

    begin {
        if ($PSVersionTable.PSVersion.Major -lt 7) {
            throw 'Export-XdrCloudAppsActivityTimeline requires PowerShell 7 or later.'
        }
        # Match the count and list request envelope before any state is touched.
        if ($PSBoundParameters.ContainsKey('Filters')) {
            try {
                $null = ConvertTo-Json -InputObject @{ filters = $Filters } -Depth 20 -Compress -WarningAction Stop -ErrorAction Stop
            }
            catch { throw 'Cloud Apps filters cannot be serialized losslessly at the request depth of 20.' }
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
        if (@($Filters.psbase.Keys | Where-Object { [string]$_ -ieq 'date' }).Count -gt 0) {
            throw 'Filters cannot contain date because the exporter manages the bounded date filter.'
        }

        $canonicalize = {
            param($Value)

            if ($Value -is [System.Collections.IDictionary]) {
                # A filter named "keys" shadows the adapted Keys property.
                # Sort and store names ordinally, including distinct case variants.
                $ordered = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
                $keys = [System.Collections.Generic.List[string]]::new()
                foreach ($key in $Value.psbase.Keys) {
                    if ($key -isnot [string]) { throw 'Cloud Apps filter keys must be strings.' }
                    $keys.Add($key)
                }
                $keys.Sort([StringComparer]::Ordinal)
                foreach ($key in $keys) {
                    $ordered.Add($key, (& $canonicalize $Value[$key]))
                }
                return $ordered
            }
            if ($Value -is [System.Management.Automation.PSCustomObject]) {
                $ordered = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
                foreach ($property in @($Value.PSObject.Properties | Sort-Object Name)) {
                    $ordered[$property.Name] = & $canonicalize $property.Value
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
        $filterJson = (& $canonicalize $Filters) | ConvertTo-Json -Depth 100 -Compress -WarningAction Stop -ErrorAction Stop
        $filterFingerprint = [Convert]::ToHexString(
            [System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($filterJson))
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
        # Check the directory entry itself, including dangling links. Only a
        # committed Publishing manifest can establish ownership of an output partial.
        $testSidecar = {
            param([string]$FilePath)

            try { $attributes = [IO.File]::GetAttributes($FilePath) }
            catch [IO.FileNotFoundException] { return $false }
            if ($attributes -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)) {
                throw "Refusing linked or non-file sidecar '$FilePath'. Choose another Path."
            }
            return $true
        }
        $writeManifest = {
            param($Manifest)

            $Manifest.UpdatedUtc = [datetime]::UtcNow.ToString('o')
            $bytes = [Text.Encoding]::UTF8.GetBytes(($Manifest | ConvertTo-Json -Depth 20 -ErrorAction Stop))
            # Create exclusively in the destination directory and commit by rename.
            $temporary = Join-Path $outputDirectory ([IO.Path]::GetRandomFileName())
            $stream = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try {
                try { $stream.Write($bytes, 0, $bytes.Length) }
                finally { $stream.Dispose() }
                [IO.File]::Move($temporary, $manifestPath, $true)
            }
            catch {
                [IO.File]::Delete($temporary)
                throw
            }
        }

        $chunkHours = 6
        $pageSize = 250
        $paginationStrategy = 'TimestampKeysetDenseFallbackV5'
        $throttleLimit = 8
        $requestTimeoutSeconds = 120
        $maxRetries = 5
        $retryDelaySeconds = 1
        $maxChunkRestarts = 1
        $maxPagesPerChunk = 10000
        $baseUrl = 'https://security.microsoft.com'
        $archiveBoundary = [datetime]::UtcNow.AddDays(-30)
        if ($rangeStart -lt $archiveBoundary -and @($Filters.psbase.Keys | Where-Object { [string]$_ -ieq 'created' }).Count -gt 0) {
            throw 'Filters cannot contain created when the export includes archived activity because the archived API does not support that filter.'
        }
        $manifest = $null
        $loadedManifest = $false
        $resumedChunkCount = 0
        $existingOutputAtStart = & $testSidecar $outputPath
        $partsExist = Test-Path -LiteralPath $partsPath -ErrorAction Stop
        $unsafeParts = "Cannot verify ownership of parts directory '$partsPath'. Preserve it and choose another Path."
        $hasManifest = & $testSidecar $manifestPath
        if ($partsExist -and -not $hasManifest) { throw $unsafeParts }
        if (& $testSidecar $manifestPartialPath) {
            throw "Cannot verify ownership of sidecar '$manifestPartialPath'. Preserve it and choose another Path."
        }
        $hasPartial = & $testSidecar $outputPartialPath
        if ($hasManifest) {
            try {
                $manifest = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop |
                    ConvertFrom-Json -AsHashtable -Depth 20 -NoEnumerate -ErrorAction Stop
                if ($manifest -isnot [System.Collections.IDictionary]) {
                    throw 'The manifest must contain a JSON object.'
                }
            }
            catch {
                if ($partsExist) { throw $unsafeParts }
                throw "Manifest '$manifestPath' could not be read. Preserve it and choose another Path. $($_.Exception.Message)"
            }
        }
        elseif (-not $Force -and $existingOutputAtStart) {
            throw "Path '$outputPath' already exists without resumable state. Use -Force to replace it."
        }

        # Resuming can split pending windows and append new indices. Validate
        # contiguous coverage in publication order, not by regenerating today's plan.
        if ($hasManifest) {
            if ($manifest.SchemaVersion -isnot [long] -or $manifest.PaginationStrategy -isnot [string] -or
                $manifest.ChunkHours -isnot [long] -or $manifest.PageSize -isnot [long] -or
                $manifest.FilterFingerprint -isnot [string] -or $manifest.State -isnot [string] -or
                $manifest.FromDateUtc -isnot [datetime] -or $manifest.ToDateUtc -isnot [datetime] -or
                $manifest.ReplaceExisting -isnot [bool] -or
                $manifest.SchemaVersion -ne 2 -or $manifest.PaginationStrategy -cne $paginationStrategy -or
                $manifest.ChunkHours -ne $chunkHours -or $manifest.PageSize -ne $pageSize -or
                $manifest.FilterFingerprint -notmatch '^[0-9a-f]{64}$' -or
                (-not $Force -and ($manifest.FilterFingerprint -ne $filterFingerprint -or
                    ([datetime]$manifest.FromDateUtc).ToUniversalTime() -ne $rangeStart -or
                    ([datetime]$manifest.ToDateUtc).ToUniversalTime() -ne $rangeEnd))) {
                throw "Manifest '$manifestPath' does not match this request. Preserve it and choose another Path."
            }
            $invalidPlan = "Invalid Cloud Apps chunk plan in '$manifestPath'. Preserve it and choose another Path."
            $cursor = ([datetime]$manifest.ToDateUtc).ToUniversalTime()
            $start = ([datetime]$manifest.FromDateUtc).ToUniversalTime()
            if ($manifest.Chunks -isnot [array] -or !$manifest.Chunks.Count -or
                $cursor -le $start -or ($cursor - $start).TotalDays -gt 180 -or
                $manifest.State -notin @('Failed', 'InProgress', 'Publishing', 'Complete')) { throw $invalidPlan }
            if ($manifest.ReplaceExisting -and (
                $manifest.Replacement -isnot [System.Collections.IDictionary] -or
                $manifest.Replacement.FileBytes -isnot [long] -or $manifest.Replacement.FileBytes -lt 0 -or
                $manifest.Replacement.FileSha256 -isnot [string] -or $manifest.Replacement.FileSha256 -notmatch '^[0-9a-f]{64}$')) {
                throw $invalidPlan
            }
            $terminal = $manifest.State -in @('Publishing', 'Complete')
            $plannedEvents = 0L
            $plannedBytes = 0L
            $indices = [Collections.Generic.HashSet[int]]::new()
            foreach ($item in $manifest.Chunks) {
                if ($item -isnot [System.Collections.IDictionary] -or $item.Status -isnot [string] -or
                    $item.Status -notin @('Completed', 'Pending', 'Failed') -or
                    $item.FromDateUtc -isnot [datetime] -or $item.ToDateUtc -isnot [datetime] -or
                    $item.DurationTicks -isnot [long] -or ($terminal -and $item.Status -ne 'Completed')) {
                    throw $invalidPlan
                }
                if ($item.Status -eq 'Completed') {
                    if ($item.EventCount -isnot [long] -or $item.EventCount -lt 0 -or
                        $item.FileBytes -isnot [long] -or $item.FileBytes -lt 0 -or
                        $item.FileSha256 -isnot [string] -or $item.FileSha256 -notmatch '^[0-9a-f]{64}$') {
                        throw $invalidPlan
                    }
                    $plannedEvents += $item.EventCount
                    $plannedBytes += $item.FileBytes
                }
                $from = ([datetime]$item.FromDateUtc).ToUniversalTime()
                $to = ([datetime]$item.ToDateUtc).ToUniversalTime()
                $route = if ($item.Archived) { 'archived' } else { 'recent' }
                $name = 'chunk_{0:D4}_{1}_{2:yyyyMMddTHHmmssfffZ}_{3:yyyyMMddTHHmmssfffZ}.ndjson' -f $item.Index, $route, $from, $to
                if ($item.Index -isnot [long] -or $item.Index -lt 0 -or $item.Index -ge $manifest.Chunks.Count -or
                    -not $indices.Add($item.Index) -or $item.Archived -isnot [bool] -or
                    $from -ge $to -or $to -ne $cursor -or ($to - $from).TotalHours -gt $chunkHours -or
                    $item.DurationTicks -ne ($to - $from).Ticks -or $item.FileName -isnot [string] -or
                    -not [string]::Equals($item.FileName, $name, [StringComparison]::Ordinal)) { throw $invalidPlan }
                $cursor = $from
            }
            if ($cursor -ne $start) { throw $invalidPlan }
            if ($terminal) {
                $summary = $manifest.Summary
                if ($summary -isnot [System.Collections.IDictionary] -or $summary.PartsRetained -isnot [bool] -or
                    $summary.EventCount -isnot [long] -or $summary.EventCount -ne $plannedEvents -or
                    $summary.FileBytes -isnot [long] -or $summary.FileBytes -ne $plannedBytes -or
                    $summary.FileSha256 -isnot [string] -or $summary.FileSha256 -notmatch '^[0-9a-f]{64}$') {
                    throw $invalidPlan
                }
            }
            $loadedManifest = -not $Force
        }

        # A whole-file digest alone cannot tie a recovered file to this
        # generation's ordered parts. Check both in one bounded read.
        $testMergedFile = {
            param([string]$FilePath, $Plan = $manifest.Chunks, $Summary = $manifest.Summary)

            $stream = [IO.File]::OpenRead($FilePath)
            $whole = $segment = $null
            try {
                if ($stream.Length -ne $Summary.FileBytes) { return $false }
                $whole = [Security.Cryptography.IncrementalHash]::CreateHash('SHA256')
                $segment = [Security.Cryptography.IncrementalHash]::CreateHash('SHA256')
                $buffer = [byte[]]::new(1MB)
                $events = 0L
                foreach ($part in $Plan) {
                    $lines = 0L
                    $remaining = [long]$part.FileBytes
                    while ($remaining -gt 0) {
                        $read = $stream.Read($buffer, 0, [int][math]::Min($remaining, [long]$buffer.Length))
                        if ($read -eq 0) { return $false }
                        $whole.AppendData($buffer, 0, $read)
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
                    if ($lines -ne $part.EventCount -or
                        [Convert]::ToHexString($segment.GetHashAndReset()) -ne $part.FileSha256) { return $false }
                }
                return $stream.Position -eq $stream.Length -and $events -eq $Summary.EventCount -and
                    [Convert]::ToHexString($whole.GetHashAndReset()) -eq $Summary.FileSha256
            }
            finally {
                if ($segment) { $segment.Dispose() }
                if ($whole) { $whole.Dispose() }
                $stream.Dispose()
            }
        }
        $assertPartial = {
            if (-not $manifest -or $manifest.State -ne 'Publishing' -or
                -not (& $testSidecar $outputPartialPath) -or
                -not (& $testMergedFile $outputPartialPath)) {
                throw "Cannot verify ownership of sidecar '$outputPartialPath'. Preserve it and choose another Path."
            }
        }
        if ($hasPartial) { & $assertPartial }

        # Never recursively remove this directory. Only regular files named by
        # the validated plan may be touched, including interrupted worker writes.
        $checkParts = {
            param($Plan)

            $directory = Get-Item -LiteralPath $partsPath -Force -ErrorAction Stop
            if (-not $directory.PSIsContainer -or $directory.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw $unsafeParts
            }
            $allowed = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
            foreach ($chunk in $Plan) {
                $allowed.Add($chunk.FileName, $chunk)
                if ($chunk.Status -ne 'Completed') { $allowed.Add("$($chunk.FileName).partial", $chunk) }
            }
            foreach ($entry in $directory.GetFileSystemInfos()) {
                if (-not $allowed.ContainsKey($entry.Name) -or $entry.Attributes -band
                    ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)) {
                    throw $unsafeParts
                }
                # A completed part can already be gone after publication. If it
                # remains, its name alone does not authorize replacing or deleting it.
                $chunk = $allowed[$entry.Name]
                if ($chunk.Status -eq 'Completed' -and -not (& $testMergedFile $entry.FullName @($chunk) $chunk)) {
                    throw $unsafeParts
                }
                $entry.FullName
            }
        }
        $removeParts = {
            param($Plan)

            $files = @(& $checkParts $Plan)
            foreach ($file in $files) { [IO.File]::Delete($file) }
            [IO.Directory]::Delete($partsPath, $false)
        }
        if ($partsExist) {
            if ($manifest.State -notin @('Failed', 'InProgress', 'Publishing', 'Complete') -or
                ($manifest.State -eq 'Complete' -and $manifest.Summary.PartsRetained -ne $true)) {
                throw $unsafeParts
            }
            if ($Force) {
                & $removeParts $manifest.Chunks
                $partsExist = $false
            }
            else { $null = & $checkParts $manifest.Chunks }
        }
        if ($Force) {
            if ($hasPartial) { [IO.File]::Delete($outputPartialPath) }
            $manifest = $null
        }

        # Both publication paths must independently recheck overwrite permission and identity.
        $assertPublicationDestination = {
            if (-not (& $testSidecar $outputPath)) { return $false }
            $replacement = $manifest.Replacement
            $authorized = $manifest.ReplaceExisting -is [bool] -and $manifest.ReplaceExisting -and $replacement -and
                $null -ne $replacement.FileBytes -and
                -not [string]::IsNullOrWhiteSpace([string]$replacement.FileSha256)
            if ($authorized) {
                $authorized = (Get-Item -LiteralPath $outputPath -ErrorAction Stop).Length -eq [long]$replacement.FileBytes -and
                    (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256 -ErrorAction Stop).Hash -eq [string]$replacement.FileSha256
            }
            if (-not $authorized) {
                throw 'The destination does not match an authorized replacement. It was not overwritten. Use -Force to start a new replacement or choose another Path.'
            }
            return $true
        }

        if ($manifest -and [string]$manifest.State -in @('Publishing', 'Complete')) {
            $expectedBytes = [long]$manifest.Summary.FileBytes
            $expectedHash = [string]$manifest.Summary.FileSha256
            $validOutput = $false
            if (Test-Path -LiteralPath $outputPath -PathType Leaf) {
                $validOutput = & $testMergedFile $outputPath
            }
            if ($hasPartial) {
                if ($validOutput) {
                    [IO.File]::Delete($outputPartialPath)
                }
                else {
                    & $assertPartial
                    $replaceDestination = & $assertPublicationDestination
                    [IO.File]::Move($outputPartialPath, $outputPath, $replaceDestination)
                    if (-not (& $testMergedFile $outputPath)) { throw "Published export '$outputPath' failed validation." }
                    $validOutput = $true
                }
            }

            if ($validOutput) {
                $partsRetained = $false
                if ($partsExist) {
                    try { & $removeParts $manifest.Chunks }
                    catch { $partsRetained = $true }
                }
                $manifest.State = 'Complete'
                $manifest.Summary.PartsRetained = $partsRetained
                & $writeManifest $manifest
                return [PSCustomObject]@{
                    OutputPath = $outputPath; ManifestPath = $manifestPath
                    TotalEvents = [long]$manifest.Summary.EventCount; TotalPages = [long]$manifest.Summary.PageCount
                    TotalRetries = [long]$manifest.Summary.RetryCount; TotalChunkRestarts = [long]$manifest.Summary.ChunkRestartCount
                    TotalPaginationRewinds = [long]$manifest.Summary.PaginationRewindCount
                    TotalChunks = @($manifest.Chunks).Count; ResumedChunks = @($manifest.Chunks).Count
                    ArchivedChunks = @($manifest.Chunks | Where-Object Archived).Count
                    CountLowerBoundChunks = [long]$manifest.Summary.CountLowerBoundChunkCount
                    CountUnderreportedChunks = [long]$manifest.Summary.CountUnderreportedChunkCount
                    CountOverreportedChunks = [long]$manifest.Summary.CountOverreportedChunkCount
                    CountDelta = [long]$manifest.Summary.CountDelta
                    FileBytes = $expectedBytes; FileSha256 = $expectedHash
                    MissingTimestampCount = [long]$manifest.Summary.MissingTimestampCount
                    BoundaryTimestampCount = [long]$manifest.Summary.BoundaryTimestampCount
                    DuplicateRepresentationCount = [long]$manifest.Summary.DuplicateRepresentationCount
                    MergeSeconds = [double]$manifest.Summary.MergeSeconds
                    ElapsedSeconds = [double]$manifest.Summary.ElapsedSeconds
                    TemporaryPartsRetained = $partsRetained
                }
            }
            if ([string]$manifest.State -eq 'Complete') {
                throw "Completed export '$outputPath' failed validation. Use -Force to replace it."
            }
            throw "Publishing export '$outputPath' failed validation. Preserve the existing files and choose another Path."
        }

        if ($manifest) { $null = & $assertPublicationDestination }

        if (-not $manifest) {
            $chunks = [System.Collections.Generic.List[object]]::new()
            $addChunks = {
                param([datetime]$SegmentStart, [datetime]$SegmentEnd, [bool]$Archived)

                $chunkEnd = $SegmentEnd
                while ($chunkEnd -gt $SegmentStart) {
                    $chunkStart = $chunkEnd.AddHours(-$chunkHours)
                    if ($chunkStart -lt $SegmentStart) { $chunkStart = $SegmentStart }
                    $index = $chunks.Count
                    $chunks.Add([PSCustomObject]@{
                            Index = $index; FromDate = $chunkStart; ToDate = $chunkEnd; Archived = $Archived
                            DurationTicks = ($chunkEnd - $chunkStart).Ticks
                            FileName = ('chunk_{0:D4}_{1}_{2:yyyyMMddTHHmmssfffZ}_{3:yyyyMMddTHHmmssfffZ}.ndjson' -f $index, $(if ($Archived) { 'archived' } else { 'recent' }), $chunkStart, $chunkEnd)
                        })
                    $chunkEnd = $chunkStart
                }
            }

            if ($rangeEnd -gt $archiveBoundary) {
                $recentStart = if ($rangeStart -gt $archiveBoundary) { $rangeStart } else { $archiveBoundary }
                & $addChunks $recentStart $rangeEnd $false
            }
            if ($rangeStart -lt $archiveBoundary) {
                $archivedEnd = if ($rangeEnd -lt $archiveBoundary) { $rangeEnd } else { $archiveBoundary }
                & $addChunks $rangeStart $archivedEnd $true
            }

            $manifestChunks = @(
                foreach ($plannedChunk in $chunks) {
                    [ordered]@{
                        Index = $plannedChunk.Index; FromDateUtc = $plannedChunk.FromDate.ToString('o')
                        ToDateUtc = $plannedChunk.ToDate.ToString('o'); Archived = $plannedChunk.Archived
                        DurationTicks = $plannedChunk.DurationTicks; FileName = $plannedChunk.FileName
                        Status = 'Pending'; EventCount = 0L; ExpectedEventCount = 0L; CountIsLowerBound = $false
                        CountDelta = 0L
                        PageCount = 0; RetryCount = 0; RewindCount = 0; AttemptCount = 0
                        FileBytes = 0L; FileSha256 = $null; MissingTimestampCount = 0L
                        BoundaryTimestampCount = 0L; DuplicateRepresentationCount = 0L
                        ElapsedSeconds = 0.0; Error = $null
                    }
                }
            )
            $manifest = [ordered]@{
                SchemaVersion = 2; State = 'InProgress'; FilterFingerprint = $filterFingerprint
                FromDateUtc = $rangeStart.ToString('o'); ToDateUtc = $rangeEnd.ToString('o')
                ArchiveBoundaryUtc = $archiveBoundary.ToString('o'); ChunkHours = $chunkHours
                PageSize = $pageSize; PaginationStrategy = $paginationStrategy
                Ordering = 'NewestTimeWindowFirst;ApiTimestampDescending'; ReplaceExisting = ($Force.IsPresent -and $existingOutputAtStart)
                Replacement = if ($Force.IsPresent -and $existingOutputAtStart) {
                    [ordered]@{
                        FileBytes = (Get-Item -LiteralPath $outputPath -ErrorAction Stop).Length
                        FileSha256 = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                    }
                } else { $null }
                CreatedUtc = [datetime]::UtcNow.ToString('o'); UpdatedUtc = [datetime]::UtcNow.ToString('o')
                Chunks = $manifestChunks; Summary = $null
            }
        }

        New-Item -Path $partsPath -ItemType Directory -Force -ErrorAction Stop | Out-Null
        foreach ($manifestChunk in @($manifest.Chunks)) {
            if ([string]$manifestChunk.Status -eq 'Completed') {
                $partPath = Join-Path $partsPath ([string]$manifestChunk.FileName)
                $validPart = Test-Path -LiteralPath $partPath -PathType Leaf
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

            $manifestChunk.Status = 'Pending'; $manifestChunk.EventCount = 0L; $manifestChunk.ExpectedEventCount = 0L
            $manifestChunk.CountIsLowerBound = $false; $manifestChunk.CountDelta = 0L
            $manifestChunk.PageCount = 0; $manifestChunk.RetryCount = 0
            $manifestChunk.RewindCount = 0; $manifestChunk.AttemptCount = 0; $manifestChunk.FileBytes = 0L
            $manifestChunk.FileSha256 = $null; $manifestChunk.MissingTimestampCount = 0L
            $manifestChunk.BoundaryTimestampCount = 0L; $manifestChunk.DuplicateRepresentationCount = 0L
            $manifestChunk.ElapsedSeconds = 0.0; $manifestChunk.Error = $null
        }

        if ($loadedManifest) {
            $resumeChunks = [System.Collections.Generic.List[object]]::new()
            $nextResumeChunkIndex = 1 + [int](($manifest.Chunks | ForEach-Object { [int]$_.Index } | Measure-Object -Maximum).Maximum)
            foreach ($pendingChunk in @($manifest.Chunks)) {
                if ([string]$pendingChunk.Status -eq 'Completed') {
                    $resumeChunks.Add($pendingChunk)
                    continue
                }
                # Discard only this verified pending worker's orphaned writes
                # before replanning changes its filename.
                $pendingPath = Join-Path $partsPath $pendingChunk.FileName
                [IO.File]::Delete("$pendingPath.partial")
                [IO.File]::Delete($pendingPath)
                $pendingStart = ([datetime]$pendingChunk.FromDateUtc).ToUniversalTime()
                $pendingEnd = ([datetime]$pendingChunk.ToDateUtc).ToUniversalTime()
                $segments = @()
                if ($pendingEnd -gt $archiveBoundary) {
                    $recentStart = if ($pendingStart -gt $archiveBoundary) { $pendingStart } else { $archiveBoundary }
                    $segments += [PSCustomObject]@{ FromDate = $recentStart; ToDate = $pendingEnd; Archived = $false }
                }
                if ($pendingStart -lt $archiveBoundary) {
                    $archivedEnd = if ($pendingEnd -lt $archiveBoundary) { $pendingEnd } else { $archiveBoundary }
                    $segments += [PSCustomObject]@{ FromDate = $pendingStart; ToDate = $archivedEnd; Archived = $true }
                }

                $segmentNumber = 0
                foreach ($segment in $segments) {
                    if ($segment.FromDate -ge $segment.ToDate) { continue }
                    $segmentIndex = if ($segmentNumber -eq 0) {
                        [int]$pendingChunk.Index
                    }
                    else {
                        $assignedIndex = $nextResumeChunkIndex
                        $nextResumeChunkIndex++
                        $assignedIndex
                    }
                    $routeName = if ([bool]$segment.Archived) { 'archived' } else { 'recent' }
                    $resumeChunks.Add([PSCustomObject][ordered]@{
                            Index = $segmentIndex; FromDateUtc = $segment.FromDate.ToString('o'); ToDateUtc = $segment.ToDate.ToString('o')
                            Archived = [bool]$segment.Archived; DurationTicks = ($segment.ToDate - $segment.FromDate).Ticks
                            FileName = ('chunk_{0:D4}_{1}_{2:yyyyMMddTHHmmssfffZ}_{3:yyyyMMddTHHmmssfffZ}.ndjson' -f $segmentIndex, $routeName, $segment.FromDate, $segment.ToDate)
                            Status = 'Pending'; EventCount = 0L; ExpectedEventCount = 0L
                            CountIsLowerBound = $false; CountDelta = 0L; PageCount = 0; RetryCount = 0
                            RewindCount = 0; AttemptCount = 0; FileBytes = 0L; FileSha256 = $null
                            MissingTimestampCount = 0L; BoundaryTimestampCount = 0L
                            DuplicateRepresentationCount = 0L; ElapsedSeconds = 0.0; Error = $null
                        })
                    $segmentNumber++
                }
            }

            $resumeChunkArray = [object[]]::new($resumeChunks.Count)
            $resumeChunks.CopyTo($resumeChunkArray)
            $manifest.Chunks = $resumeChunkArray
            $manifest.ArchiveBoundaryUtc = $archiveBoundary.ToString('o')
        }
        $manifest.State = 'InProgress'
        & $writeManifest $manifest

        $cookieData = @(
            foreach ($cookie in $script:session.Cookies.GetCookies([uri]$baseUrl)) {
                [PSCustomObject]@{ Name = $cookie.Name; Value = $cookie.Value; Domain = $cookie.Domain; Path = $cookie.Path }
            }
        )
        $headersData = @{}
        foreach ($headerName in $script:headers.Keys) { $headersData[$headerName] = $script:headers[$headerName] }
        $sharedParameters = @{
            BaseUrl = $baseUrl; Filters = $Filters; PageSize = $pageSize; MaxRetries = $maxRetries
            RequestTimeoutSeconds = $requestTimeoutSeconds; MaxPagesPerChunk = $maxPagesPerChunk
            RetryDelaySeconds = $retryDelaySeconds
            MaxCountMismatchRestarts = $maxChunkRestarts
            PartsPath = $partsPath; CookieData = $cookieData; HeadersData = $headersData
        }
        $pendingChunks = @(
            foreach ($manifestChunk in @($manifest.Chunks | Where-Object Status -eq 'Pending')) {
                [PSCustomObject]@{
                    Index = [int]$manifestChunk.Index; FromDate = [datetime]$manifestChunk.FromDateUtc
                    ToDate = [datetime]$manifestChunk.ToDateUtc; Archived = [bool]$manifestChunk.Archived
                    DurationTicks = [long]$manifestChunk.DurationTicks; FileName = [string]$manifestChunk.FileName
                    Attempt = [int]$manifestChunk.AttemptCount
                }
            }
        )

        $totalChunkCount = @($manifest.Chunks).Count
        $totalDurationTicks = [long](($manifest.Chunks | ForEach-Object { [long]$_.DurationTicks } | Measure-Object -Sum).Sum)
        $initialCompletedTicks = [long](($manifest.Chunks | Where-Object Status -eq 'Completed' | ForEach-Object { [long]$_.DurationTicks } | Measure-Object -Sum).Sum)
        Write-Information "Cloud Apps activity timeline export: $totalChunkCount $chunkHours-hour window(s), $resumedChunkCount resumed, throttle=$throttleLimit, output='$outputPath'." -InformationAction Continue

        $workerScriptText = (New-XdrCloudAppsActivityTimelineExportWorker).ToString()
        $statusMap = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
        $chunkQueue = [System.Collections.Generic.Queue[object]]::new()
        foreach ($pendingChunk in $pendingChunks) { $chunkQueue.Enqueue($pendingChunk) }
        $runspacePool = [runspacefactory]::CreateRunspacePool(1, $throttleLimit)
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
                    }
                    catch {
                        $result = [PSCustomObject]@{
                            Success = $false; ChunkIndex = [int]$job.Chunk.Index; EventCount = 0L
                            ExpectedEventCount = 0L; CountIsLowerBound = $false; CountDelta = 0L; PageCount = 0
                            RetryCount = 0; RewindCount = 0; FileBytes = 0L; FileSha256 = $null
                            MissingTimestampCount = 0L; BoundaryTimestampCount = 0L; ElapsedSeconds = 0.0
                            DuplicateRepresentationCount = 0L
                            Error = $_.Exception.Message; FailureClass = 'WorkerFailure'
                        }
                    }
                    finally {
                        $job.PowerShell.Dispose()
                        [void]$activeJobs.Remove($job)
                    }

                    $manifestChunk = @($manifest.Chunks | Where-Object { [int]$_.Index -eq [int]$result.ChunkIndex })[0]
                    $manifestChunk.RetryCount = [int]$manifestChunk.RetryCount + [int]$result.RetryCount
                    $manifestChunk.RewindCount = [int]$manifestChunk.RewindCount + [int]$result.RewindCount
                    $manifestChunk.DuplicateRepresentationCount = [long]$manifestChunk.DuplicateRepresentationCount + [long]$result.DuplicateRepresentationCount
                    $manifestChunk.AttemptCount = [int]$job.Chunk.Attempt
                    $manifestChunk.ElapsedSeconds = [double]$manifestChunk.ElapsedSeconds + [double]$result.ElapsedSeconds

                    if ($result.Success) {
                        $manifestChunk.Status = 'Completed'; $manifestChunk.EventCount = [long]$result.EventCount
                        $manifestChunk.ExpectedEventCount = [long]$result.ExpectedEventCount
                        $manifestChunk.CountIsLowerBound = [bool]$result.CountIsLowerBound
                        $manifestChunk.CountDelta = [long]$result.CountDelta
                        $manifestChunk.PageCount = [int]$result.PageCount; $manifestChunk.FileBytes = [long]$result.FileBytes
                        $manifestChunk.FileSha256 = [string]$result.FileSha256
                        $manifestChunk.MissingTimestampCount = [long]$result.MissingTimestampCount
                        $manifestChunk.BoundaryTimestampCount = [long]$result.BoundaryTimestampCount
                        $manifestChunk.Error = $null
                        $completedDuringRunTicks += [long]$manifestChunk.DurationTicks
                    }
                    elseif ([string]$result.FailureClass -in @('PartialResponse', 'TransientHttp', 'Transport', 'Protocol') -and
                        [int]$job.Chunk.Attempt -lt $maxChunkRestarts) {
                        $nextAttempt = [int]$job.Chunk.Attempt + 1
                        $manifestChunk.Status = 'Pending'; $manifestChunk.AttemptCount = $nextAttempt
                        $manifestChunk.EventCount = 0L; $manifestChunk.ExpectedEventCount = 0L
                        $manifestChunk.CountIsLowerBound = $false; $manifestChunk.CountDelta = 0L
                        $manifestChunk.PageCount = 0
                        $manifestChunk.FileBytes = 0L; $manifestChunk.FileSha256 = $null
                        $manifestChunk.MissingTimestampCount = 0L; $manifestChunk.BoundaryTimestampCount = 0L
                        $manifestChunk.DuplicateRepresentationCount = 0L
                        $manifestChunk.Error = $result.Error
                        $chunkQueue.Enqueue([PSCustomObject]@{
                                Index = [int]$manifestChunk.Index; FromDate = [datetime]$manifestChunk.FromDateUtc
                                ToDate = [datetime]$manifestChunk.ToDateUtc; Archived = [bool]$manifestChunk.Archived
                                DurationTicks = [long]$manifestChunk.DurationTicks; FileName = [string]$manifestChunk.FileName
                                Attempt = $nextAttempt
                            })
                        Write-Information "Restarting Cloud Apps activity window $($manifestChunk.Index) with a fresh request context after $($result.FailureClass)." -InformationAction Continue
                    }
                    else {
                        $manifestChunk.Status = 'Failed'; $manifestChunk.Error = $result.Error
                        $failureResults.Add($result); $stopScheduling = $true
                    }
                    & $writeManifest $manifest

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
                    Write-Progress -Activity 'Exporting XDR Cloud Apps activity timeline' -Status "Completed $completedCount/$totalChunkCount windows; active events $activeEvents" -PercentComplete $percent
                    $lastProgressUpdate = $now
                }
                if (($now - $lastHeartbeat).TotalSeconds -ge 30) {
                    $completedCount = @($manifest.Chunks | Where-Object Status -eq 'Completed').Count
                    Write-Information "Cloud Apps activity timeline heartbeat: windows $completedCount/$totalChunkCount; active $($activeJobs.Count); queued $($chunkQueue.Count); elapsed $($operationStopwatch.Elapsed.ToString('c'))." -InformationAction Continue
                    $lastHeartbeat = $now
                }
                if ($completedJobs.Count -eq 0) { Start-Sleep -Milliseconds 200 }
            }
        }
        catch { $capturedError = $_ }
        finally {
            foreach ($job in @($activeJobs)) {
                try { $job.PowerShell.Stop() } catch { Write-Verbose "Could not stop chunk $($job.Chunk.Index): $_" }
                $job.PowerShell.Dispose()
            }
            $activeJobs.Clear(); $runspacePool.Close(); $runspacePool.Dispose()
            Write-Progress -Activity 'Exporting XDR Cloud Apps activity timeline' -Completed
        }

        if ($capturedError) {
            $manifest.State = 'Failed'; $manifest.Summary = [ordered]@{ Error = $capturedError.Exception.Message }
            & $writeManifest $manifest
            throw $capturedError
        }
        if ($failureResults.Count -gt 0 -or $chunkQueue.Count -gt 0) {
            $manifest.State = 'Failed'
            $manifest.Summary = [ordered]@{
                FailedChunkCount = $failureResults.Count
                Errors = @($failureResults | ForEach-Object { "chunk $($_.ChunkIndex): $($_.Error)" })
            }
            & $writeManifest $manifest
            throw "Cloud Apps activity timeline export failed. Completed parts were preserved for resume. $($manifest.Summary.Errors -join '; ')"
        }
        if (@($manifest.Chunks | Where-Object Status -ne 'Completed').Count -gt 0) {
            throw 'Cloud Apps activity timeline export has incomplete windows; the final file was not published.'
        }

        $orderedParts = @(
            foreach ($manifestChunk in @($manifest.Chunks)) {
                [PSCustomObject]@{
                    FilePath = Join-Path $partsPath ([string]$manifestChunk.FileName)
                    FileSha256 = [string]$manifestChunk.FileSha256; EventCount = [long]$manifestChunk.EventCount
                }
            }
        )
        $totalPartBytes = [long](($manifest.Chunks | ForEach-Object { [long]$_.FileBytes } | Measure-Object -Sum).Sum)
        $requiredMergeBytes = $totalPartBytes + [long][math]::Max([long]64MB, [long][math]::Ceiling($totalPartBytes * 0.05))
        $outputDrive = [System.IO.DriveInfo]::new([System.IO.Path]::GetPathRoot($outputPath))
        if ($outputDrive.AvailableFreeSpace -lt $requiredMergeBytes) {
            $manifest.State = 'Failed'; $manifest.Summary = [ordered]@{ Error = 'Insufficient disk space to finalize the Cloud Apps activity timeline export.' }
            & $writeManifest $manifest
            throw "Finalizing the Cloud Apps activity timeline requires at least $([math]::Round($requiredMergeBytes / 1GB, 2)) GiB free. Completed parts were preserved for resume."
        }

        # The merger creates the file exclusively. Never unlink a late arrival.
        $mergeStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $mergeResult = Merge-XdrTimelineNdjsonPart -Part $orderedParts -DestinationPath $outputPartialPath
        $mergeStopwatch.Stop()

        $totalEvents = [long]$mergeResult.EventCount
        $totalPages = [long](($manifest.Chunks | ForEach-Object { [long]$_.PageCount } | Measure-Object -Sum).Sum)
        $totalRetries = [long](($manifest.Chunks | ForEach-Object { [long]$_.RetryCount } | Measure-Object -Sum).Sum)
        $totalRewinds = [long](($manifest.Chunks | ForEach-Object { [long]$_.RewindCount } | Measure-Object -Sum).Sum)
        $totalRestarts = [long](($manifest.Chunks | ForEach-Object { [long]$_.AttemptCount } | Measure-Object -Sum).Sum)
        $missingTimestampCount = [long](($manifest.Chunks | ForEach-Object { [long]$_.MissingTimestampCount } | Measure-Object -Sum).Sum)
        $boundaryTimestampCount = [long](($manifest.Chunks | ForEach-Object { [long]$_.BoundaryTimestampCount } | Measure-Object -Sum).Sum)
        $duplicateRepresentationCount = [long](($manifest.Chunks | ForEach-Object { [long]$_.DuplicateRepresentationCount } | Measure-Object -Sum).Sum)
        $countLowerBoundChunkCount = @($manifest.Chunks | Where-Object CountIsLowerBound).Count
        $countUnderreportedChunkCount = @($manifest.Chunks | Where-Object { [long]$_.CountDelta -gt 0 }).Count
        $countOverreportedChunkCount = @($manifest.Chunks | Where-Object { [long]$_.CountDelta -lt 0 }).Count
        $countDelta = [long](($manifest.Chunks | ForEach-Object { [long]$_.CountDelta } | Measure-Object -Sum).Sum)
        $operationStopwatch.Stop()
        $manifest.State = 'Publishing'
        $manifest.Summary = [ordered]@{
            OutputPath = $outputPath; EventCount = $totalEvents; PageCount = $totalPages
            RetryCount = $totalRetries; ChunkRestartCount = $totalRestarts; PaginationRewindCount = $totalRewinds
            FileBytes = $mergeResult.FileBytes; FileSha256 = $mergeResult.FileSha256
            MissingTimestampCount = $missingTimestampCount; BoundaryTimestampCount = $boundaryTimestampCount
            DuplicateRepresentationCount = $duplicateRepresentationCount
            CountLowerBoundChunkCount = $countLowerBoundChunkCount; ResumedChunkCount = $resumedChunkCount
            CountUnderreportedChunkCount = $countUnderreportedChunkCount; CountDelta = $countDelta
            CountOverreportedChunkCount = $countOverreportedChunkCount
            PartsRetained = $true; MergeSeconds = [math]::Round($mergeStopwatch.Elapsed.TotalSeconds, 3)
            ElapsedSeconds = [math]::Round($operationStopwatch.Elapsed.TotalSeconds, 3)
            CompletedUtc = [datetime]::UtcNow.ToString('o')
        }
        & $writeManifest $manifest
        & $assertPartial
        $replaceDestination = & $assertPublicationDestination
        [System.IO.File]::Move($outputPartialPath, $outputPath, $replaceDestination)
        if (-not (& $testMergedFile $outputPath)) { throw "Published export '$outputPath' failed validation." }

        $partsRetained = $false
        try { & $removeParts $manifest.Chunks }
        catch {
            $partsRetained = $true
            Write-Warning "The export completed, but temporary parts could not be removed from '$partsPath': $($_.Exception.Message)"
        }
        $manifest.State = 'Complete'; $manifest.Summary.PartsRetained = $partsRetained
        & $writeManifest $manifest

        Write-Information "Cloud Apps activity timeline export complete: $totalEvents events, $totalChunkCount windows, $([math]::Round($manifest.Summary.FileBytes / 1MB, 2)) MiB." -InformationAction Continue
        [PSCustomObject]@{
            OutputPath = $outputPath; ManifestPath = $manifestPath; TotalEvents = $totalEvents
            TotalPages = $totalPages; TotalRetries = $totalRetries; TotalChunkRestarts = $totalRestarts
            TotalPaginationRewinds = $totalRewinds; TotalChunks = $totalChunkCount; ResumedChunks = $resumedChunkCount
            ArchivedChunks = @($manifest.Chunks | Where-Object Archived).Count
            CountLowerBoundChunks = $countLowerBoundChunkCount; CountUnderreportedChunks = $countUnderreportedChunkCount
            CountOverreportedChunks = $countOverreportedChunkCount; CountDelta = $countDelta
            FileBytes = [long]$manifest.Summary.FileBytes
            FileSha256 = $mergeResult.FileSha256; MissingTimestampCount = $missingTimestampCount
            BoundaryTimestampCount = $boundaryTimestampCount; DuplicateRepresentationCount = $duplicateRepresentationCount
            MergeSeconds = [math]::Round($mergeStopwatch.Elapsed.TotalSeconds, 3)
            ElapsedSeconds = [math]::Round($operationStopwatch.Elapsed.TotalSeconds, 3)
            TemporaryPartsRetained = $partsRetained
        }
    }
}
