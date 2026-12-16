function Get-XdrEndpointDeviceTimeline {
    <#
    .SYNOPSIS
        Retrieves the timeline of events for a specific device from Microsoft Defender XDR.

    .DESCRIPTION
        Gets the timeline of security events for a device from the Microsoft Defender XDR portal with options to filter by date range and other parameters.
        Uses parallel chunked requests (1-hour intervals) to improve performance and support longer date ranges up to 180 days.

    .PARAMETER DeviceId
        The unique identifier of the device. Accepts pipeline input and can also be specified as MachineId. Use this parameter set when identifying the device by ID.

    .PARAMETER MachineDnsName
        The DNS name of the machine. Use this parameter set when identifying the device by DNS name.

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
        The number of events to request per page. Defaults to 1000. Defender timeline continuations with rounded timestamps trigger a separate boundary check.

    .PARAMETER IncludeSentinelEvents
        Include Sentinel events in the timeline results.

    .PARAMETER EventType
        Filter events by type. Supports wildcards. Examples: 'Process*', 'Network*', 'File*'.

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
        The maximum number of concurrent requests. Defaults to 10.

    .PARAMETER TimeoutSeconds
        Maximum time in seconds to wait for all requests to complete. Defaults to 3600 (1 hour).

    .PARAMETER MaxRetries
        Maximum number of retry attempts for failed API requests. Defaults to 10.

    .PARAMETER RetryDelaySeconds
        Base delay in seconds between retry attempts (uses exponential backoff). Defaults to 30.

    .PARAMETER ChunkHours
        The size of each time chunk in hours for parallel processing. Defaults to 4 hours.
        For time windows of 40 hours or less, chunk size is automatically calculated as totalHours/10.
        Larger chunks reduce overhead but may increase individual request times.

    .PARAMETER OutputPath
        Optional. The path to store temporary JSON files. Defaults to a temp folder.

    .PARAMETER KeepTempFiles
        If specified, keeps the temporary JSON files after merging.

    .PARAMETER AllowPartial
        Returns completed chunks when one or more chunks fail or the request times out.
        By default, the cmdlet fails rather than returning incomplete timeline data. This includes a paginated boundary that cannot be verified.

    .PARAMETER ExportPath
        Optional. Export one device timeline to a JSON file. Specify a separate path for each device when exporting multiple devices.

    .EXAMPLE
        Get-XdrEndpointDeviceTimeline -DeviceId "2bec169acc9def3ebd0bf8cdcbd9d16eb37e50e2"
        Retrieves the last hour of timeline events for the specified device.

    .EXAMPLE
        Get-XdrEndpointDeviceTimeline -MachineDnsName "computer.contoso.com"
        Retrieves the last hour of timeline events using the machine DNS name.

    .EXAMPLE
        Get-XdrEndpointDeviceTimeline -DeviceId "2bec169acc9def3ebd0bf8cdcbd9d16eb37e50e2" -FromDate (Get-Date).AddDays(-7) -ToDate (Get-Date)
        Retrieves timeline events for the last 7 days using parallel requests.

    .EXAMPLE
        Get-XdrEndpointDeviceTimeline -DeviceId "2bec169acc9def3ebd0bf8cdcbd9d16eb37e50e2" -LastNDays 90 -ThrottleLimit 5
        Retrieves 90 days of timeline events with 5 concurrent requests.

    .EXAMPLE
        Get-XdrEndpointDeviceTimeline -DeviceId "2bec169acc9def3ebd0bf8cdcbd9d16eb37e50e2" -EventType "Process*"
        Retrieves timeline events filtered to process-related events only.

    .EXAMPLE
        Get-XdrEndpointDeviceTimeline -DeviceId "2bec169acc9def3ebd0bf8cdcbd9d16eb37e50e2" -LastNDays 7 -ExportPath "C:\Reports\timeline.json"
        Retrieves 7 days of timeline events and exports directly to a JSON file.

    .EXAMPLE
        "2bec169acc9def3ebd0bf8cdcbd9d16eb37e50e2" | Get-XdrEndpointDeviceTimeline
        Retrieves timeline events using pipeline input.
    #>
    [OutputType([System.Object[]])]
    # Suppress false positive: $chunks and $throttle ARE declared via param() in Start-ThreadJob scriptblock
    # and passed via -ArgumentList, but PSScriptAnalyzer incorrectly flags them as needing $using: scope
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseUsingScopeModifierInNewRunspaces', '')]
    [CmdletBinding(DefaultParameterSetName = 'ByDeviceId')]
    param (
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName, ParameterSetName = 'ByDeviceId')]
        [Alias('MachineId', 'SenseMachineId')]
        [ValidateLength(40,40)]
        [ValidatePattern('^[0-9a-fA-F]{40}$')]
        [string]$DeviceId,

        [Parameter(Mandatory, ParameterSetName = 'ByMachineDnsName')]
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
        [int]$ThrottleLimit = 10,

        [Parameter()]
        [ValidateRange(60, 86400)]
        [int]$TimeoutSeconds = 3600,

        [Parameter()]
        [ValidateRange(1, 50)]
        [int]$MaxRetries = 10,

        [Parameter()]
        [ValidateRange(1, 300)]
        [int]$RetryDelaySeconds = 30,

        [Parameter()]
        [ValidateRange(1, 24)]
        [int]$ChunkHours = 4,

        [Parameter()]
        [string]$OutputPath,

        [Parameter()]
        [switch]$KeepTempFiles,

        [Parameter()]
        [switch]$AllowPartial,

        [Parameter()]
        [string]$ExportPath
    )

    begin {
        $deferPipelineExport = $MyInvocation.ExpectingInput -and $PSBoundParameters.ContainsKey('ExportPath')
        $exportParameters = $null
        $exportConnection = $null
        if (-not $deferPipelineExport) {
            Update-XdrConnectionSettings
        }

        # Module-level base URL for consistency
        $script:XdrBaseUrl = "https://security.microsoft.com"
    }

    process {
        if ($deferPipelineExport) {
            if ($null -ne $exportParameters) {
                throw 'ExportPath accepts one device per invocation. Use a separate export path for each device.'
            }
            $exportConnection = Get-XdrPortalConnectionSnapshot
            $exportParameters = @{}
            foreach ($parameter in $PSBoundParameters.GetEnumerator()) {
                $exportParameters[$parameter.Key] = $parameter.Value
            }
            return
        }

        if ($PSBoundParameters.ContainsKey('LastNDays')) {
            $ToDate = Get-Date
            $FromDate = $ToDate.AddDays(-$LastNDays)
        }

        # Validate time range (180 days max)
        if (($ToDate - $FromDate).TotalDays -gt 180) {
            throw "The time range between FromDate and ToDate cannot exceed 180 days."
        }

        # Validate cache parameters are not both specified
        if ($DoNotUseCache -and $ForceUseCache) {
            throw "DoNotUseCache and ForceUseCache cannot both be specified. Use DoNotUseCache to bypass the cache, or ForceUseCache to force using cached data."
        }

        # Determine the device identifier with proper error handling
        $deviceLookup = $null
        if ($PSCmdlet.ParameterSetName -eq 'ByDeviceId') {
            $deviceIdentifier = $DeviceId
            # Note: Get-XdrEndpointDevice only supports MachineSearchPrefix (name prefix search),
            # not lookup by MachineId, so we skip device lookup when using -DeviceId
        } else {
            Write-Verbose "Looking up device by DNS name: $MachineDnsName"
            $matchingDevices = [Collections.Generic.List[object]]::new()
            $devicePageSize = 25
            $devicePageLimit = 1000
            $seenDevicePages = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            for ($devicePageIndex = 1; $devicePageIndex -le $devicePageLimit; $devicePageIndex++) {
                $devicePage = @(Get-XdrEndpointDevice -MachineSearchPrefix $MachineDnsName -PageIndex $devicePageIndex -PageSize $devicePageSize -ErrorAction Stop | ForEach-Object {
                    if ($_.PSObject.Properties['machines']) { $_.machines } else { $_ }
                })
                if ($devicePage.Count -ge $devicePageSize) {
                    $pageKey = ($devicePage | ForEach-Object {
                        "$($_.SenseMachineId)|$($_.MachineId)|$($_.ComputerDnsName)"
                    } | Sort-Object -CaseSensitive) -join [Environment]::NewLine
                    if (-not $seenDevicePages.Add($pageKey)) {
                        throw "DNS lookup for '$MachineDnsName' received a repeated device page. Specify DeviceId to select the device directly."
                    }
                }
                foreach ($device in $devicePage) {
                    if ([string]::Equals($device.ComputerDnsName, $MachineDnsName, [StringComparison]::OrdinalIgnoreCase)) {
                        $matchingDevices.Add($device)
                    }
                }
                if ($matchingDevices.Count -gt 1 -or $devicePage.Count -lt $devicePageSize) { break }
                if ($devicePageIndex -eq $devicePageLimit) {
                    throw "DNS lookup for '$MachineDnsName' reached the device page limit. Specify DeviceId to select the device directly."
                }
            }
            if ($matchingDevices.Count -ne 1) {
                throw "Expected one exact DNS match for '$MachineDnsName'. Found $($matchingDevices.Count). Specify DeviceId to select the device directly."
            }
            $deviceLookup = $matchingDevices[0]
            $deviceIdentifier = if ($deviceLookup.SenseMachineId) { $deviceLookup.SenseMachineId } else { $deviceLookup.MachineId }
            if ($deviceIdentifier -isnot [string] -or $deviceIdentifier -notmatch '^[0-9a-fA-F]{40}$') {
                throw "Device lookup for '$MachineDnsName' returned an invalid device ID."
            }
            Write-Verbose "Resolved '$MachineDnsName' to device ID: $deviceIdentifier"
        }

        # Get the ComputerDnsName for folder naming
        # Reuse $deviceLookup from DNS name resolution if available, otherwise use DeviceId as folder name
        # (Get-XdrEndpointDevice doesn't support lookup by MachineId)
        $computerDnsName = if ($deviceLookup) {
            ($deviceLookup | Select-Object -First 1).ComputerDnsName
        } else {
            $deviceIdentifier
        }
        # Sanitize folder name - ensure we have a valid value
        if ([string]::IsNullOrWhiteSpace($computerDnsName)) {
            $computerDnsName = $deviceIdentifier
        }
        # Remove invalid path characters (covers Windows and Unix)
        $safeFolderName = $computerDnsName -replace '[\\/:*?"<>|]', '_'

        # Set up output directory using cross-platform temp path
        $baseTempPath = if ($OutputPath) {
            $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
        } else {
            Join-Path ([System.IO.Path]::GetTempPath()) 'XdrTimeline'
        }
        $deviceTempPath = Join-Path $baseTempPath $safeFolderName
        $runId = [guid]::NewGuid().ToString('N').Substring(0, 8)
        $runTempPath = Join-Path $deviceTempPath $runId

        # Create temporary directory for chunk files
        if (-not (Test-Path $runTempPath)) {
            New-Item -Path $runTempPath -ItemType Directory -Force | Out-Null
        }
        Write-Verbose "Temporary files will be stored in: $runTempPath"

        # Build the base query parameters (without date range)
        # Convert switch parameters to boolean values for serialization
        $matchesEventType = {
            param($EventItem, $Pattern)
            foreach ($field in 'ActionType', 'Type', 'EventType') {
                $name = $EventItem.$field
                if ($name) { return $name -like $Pattern }
            }
            return $false
        }
        $readTimelinePage = {
            param($Uri, $webSession, $headerInfo, $maxRetries, $baseDelay, $chunkIndex)

            $attempt = 0
            do {
                try {
                    $attempt++
                    $response = Invoke-RestMethod -Uri $Uri -ContentType "application/json" -WebSession $webSession -Headers $headerInfo -ErrorAction Stop
                    break
                } catch {
                    if ($attempt -ge $maxRetries) { throw }
                    $statusCode = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode }
                    $delay = if ($statusCode -in 429, 403) {
                        [Math]::Min($baseDelay * [Math]::Pow(2, $attempt - 1) + (Get-Random -Minimum 1 -Maximum 10), 300)
                    } else {
                        Get-Random -Minimum 5 -Maximum 15
                    }
                    Start-Sleep -Seconds $delay
                }
            } while ($attempt -lt $maxRetries)

            if ($null -eq $response -or $response -is [array] -or $response.Items -isnot [array] -or $null -in $response.Items) {
                throw "Chunk $chunkIndex : Invalid endpoint timeline page."
            }
            if ($null -ne $response.Prev -and $response.Prev -isnot [string]) {
                throw "Chunk $chunkIndex : Invalid endpoint timeline continuation."
            }
            if (@($response.PartialResponseReasons | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }).Count -gt 0) {
                throw "Chunk $chunkIndex : Endpoint timeline returned a partial response."
            }
            foreach ($item in $response.Items) {
                if ($item -isnot [System.Management.Automation.PSCustomObject] -and $item -isnot [System.Collections.IDictionary]) {
                    throw "Chunk $chunkIndex : Invalid endpoint timeline event row."
                }
            }
            return $response
        }
        $getTimelineEventTime = {
            param($Item)
            if ($Item.ActionTimeIsoString -is [datetime] -or $Item.ActionTimeIsoString -is [datetimeoffset]) {
                return ([datetimeoffset]$Item.ActionTimeIsoString).ToUniversalTime()
            }
            [datetimeoffset]$time = [datetimeoffset]::MinValue
            if (-not [datetimeoffset]::TryParse([string]$Item.ActionTimeIsoString, [cultureinfo]::InvariantCulture,
                    [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$time)) {
                throw 'The endpoint timeline event is missing a valid paging timestamp.'
            }
            return $time.ToUniversalTime()
        }
        $getTimelineEventIdentity = {
            param($Item, [datetimeoffset]$Time)
            if ([string]::IsNullOrWhiteSpace([string]$Item.ReportId)) {
                throw 'The endpoint timeline event is missing a report ID used for boundary recovery.'
            }
            return "$($Time.UtcDateTime.Ticks)|$($Item.ReportId)|$($Item.SourceProvider)|$($Item.ActionType)"
        }
        $getTimelinePayloadDigest = {
            param($Item)
            $json = ConvertTo-Json -InputObject $Item -Depth 100 -Compress -WarningAction Stop
            $hash = [Security.Cryptography.SHA256]::Create()
            try {
                return [Convert]::ToBase64String($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($json)))
            } finally {
                $hash.Dispose()
            }
        }
        $trackTimelineBoundary = {
            param($Response, $State, $GetTime, $GetIdentity, $GetDigest, $ChunkIndex)
            if ($response.Prev) { $State.Paging = $true }
            if (-not $State.Paging) { return }
            if ($response.Prev -match "(?:[?&])ReportIdForScrolling=") {
                $match = [regex]::Match($response.Prev, "(?i)(?:[?&])toDate=([^&#]+)")
                [datetimeoffset]$cutoff = [datetimeoffset]::MinValue
                if (-not $match.Success -or -not [datetimeoffset]::TryParse([uri]::UnescapeDataString($match.Groups[1].Value),
                        [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$cutoff)) {
                    throw "Chunk $chunkIndex : Invalid endpoint timeline continuation timestamp."
                }
                $null = $State.Cutoffs.Add($cutoff.ToUniversalTime())
            }
            foreach ($row in $response.Items) {
                try {
                    $key = & $GetIdentity $row (& $GetTime $row)
                    $digest = & $GetDigest $row
                } catch {
                    $State.UnverifiedEvent = $true
                    continue
                }
                if (-not $State.Native.ContainsKey($key)) {
                    $State.Native.Add($key, [Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal))
                }
                [int]$count = 0
                $null = $State.Native[$key].TryGetValue($digest, [ref]$count)
                $State.Native[$key][$digest] = $count + 1
            }
            if ($State.Cutoffs.Count -and $State.UnverifiedEvent) {
                throw "Chunk $ChunkIndex : A paginated endpoint timeline event could not be identified for boundary recovery."
            }
        }
        $recoverTimelineBoundaries = {
            param($State, $InitialUri, $ReadPage, $GetTime, $GetIdentity, $GetDigest, $Session, $Headers,
                $MaxRetries, $BaseDelay, $ChunkIndex, [datetimeoffset]$ChunkFrom, [datetimeoffset]$ChunkTo,
                [datetimeoffset]$RequestFrom, [datetimeoffset]$RequestTo)

            $published = [Collections.Generic.Dictionary[string, object]]::new($State.Native, [StringComparer]::Ordinal)
            foreach ($cutoff in $State.Cutoffs | Sort-Object -Descending) {
                # A one-second request also omitted records near the rounded cutoff.
                # An overlapping two-minute request recovered them in the same tenant.
                if ($cutoff -lt $ChunkFrom.AddSeconds(-1) -or $cutoff -gt $ChunkTo.AddSeconds(1)) {
                    throw "Chunk $ChunkIndex : Defender returned a boundary outside the chunk's date range."
                }
                $windowFrom = $cutoff.AddMinutes(-1)
                if ($windowFrom -lt $RequestFrom) { $windowFrom = $RequestFrom }
                $windowTo = $cutoff.AddMinutes(1)
                if ($windowTo -gt $RequestTo) { $windowTo = $RequestTo }
                $from = [uri]::EscapeDataString($windowFrom.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
                $to = [uri]::EscapeDataString($windowTo.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
                $boundaryUri = $InitialUri -replace '([?&]fromDate=)[^&]+', ('${1}' + $from) -replace
                    '([?&]toDate=)[^&]+', ('${1}' + $to) -replace '([?&]pageSize=)[0-9]+', '${1}1000'
                $replay = & $ReadPage $boundaryUri $Session $Headers $MaxRetries $BaseDelay $ChunkIndex
                if (-not [string]::IsNullOrWhiteSpace($replay.Prev)) {
                    throw "Chunk $ChunkIndex : Defender paginated the boundary recovery window. Its completeness could not be verified."
                }
                $earliest = $cutoff.AddSeconds(-1)
                if ($earliest -lt $ChunkFrom) { $earliest = $ChunkFrom }
                $latest = $cutoff.AddSeconds(1)
                if ($latest -gt $ChunkTo) { $latest = $ChunkTo }
                $windowRows = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
                foreach ($row in $replay.Items) {
                    $time = & $GetTime $row
                    if ($time -lt $earliest -or $time -ge $latest) { continue }
                    $key = & $GetIdentity $row $time
                    if (-not $windowRows.ContainsKey($key)) { $windowRows.Add($key, [Collections.Generic.List[object]]::new()) }
                    $windowRows[$key].Add($row)
                }
                foreach ($key in $State.Native.Keys) {
                    $ticks = [long]$key.Substring(0, $key.IndexOf('|'))
                    if ($ticks -lt $earliest.UtcDateTime.Ticks -or $ticks -ge $latest.UtcDateTime.Ticks) { continue }
                    $observedCount = 0
                    foreach ($count in $State.Native[$key].Values) { $observedCount += $count }
                    if (-not $windowRows.ContainsKey($key) -or $windowRows[$key].Count -lt $observedCount) {
                        throw "Chunk $ChunkIndex : Defender boundary recovery did not return events seen in the original pages."
                    }
                }
                foreach ($key in $windowRows.Keys) {
                    $remaining = [Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal)
                    $publishedCount = 0
                    if ($published.ContainsKey($key)) {
                        foreach ($pair in $published[$key].GetEnumerator()) {
                            $remaining.Add($pair.Key, $pair.Value)
                            $publishedCount += $pair.Value
                        }
                    }
                    $rows = $windowRows[$key]
                    if ($rows.Count -le $publishedCount) { continue }
                    $unmatched = [Collections.Generic.List[object]]::new()
                    foreach ($row in $rows) {
                        $digest = & $GetDigest $row
                        if ($remaining.ContainsKey($digest) -and $remaining[$digest] -gt 0) {
                            $remaining[$digest]--
                        } else {
                            $unmatched.Add([pscustomobject]@{ Row = $row; Digest = $digest })
                        }
                    }
                    if ($unmatched.Count -ne ($rows.Count - $publishedCount)) {
                        throw "Chunk $ChunkIndex : Defender returned ambiguous payloads for a shared timeline event identity."
                    }
                    if (-not $published.ContainsKey($key)) {
                        $published.Add($key, [Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal))
                    } elseif ([object]::ReferenceEquals($published[$key], $State.Native[$key])) {
                        $published[$key] = [Collections.Generic.Dictionary[string, int]]::new($published[$key], [StringComparer]::Ordinal)
                    }
                    foreach ($recoveredEvent in $unmatched) {
                        [int]$count = 0
                        $null = $published[$key].TryGetValue($recoveredEvent.Digest, [ref]$count)
                        $published[$key][$recoveredEvent.Digest] = $count + 1
                        $recoveredEvent.Row
                    }
                }
            }
        }
        $baseQueryParams = @{
            TimelineFrom = $FromDate
            TimelineTo = $ToDate
            ReadTimelinePage = $readTimelinePage.ToString()
            GetTimelineEventTime = $getTimelineEventTime.ToString()
            GetTimelineEventIdentity = $getTimelineEventIdentity.ToString()
            GetTimelinePayloadDigest = $getTimelinePayloadDigest.ToString()
            TrackTimelineBoundary = $trackTimelineBoundary.ToString()
            RecoverTimelineBoundaries = $recoverTimelineBoundaries.ToString()
            ExportEventType = $EventType
            ExportMatcher = if ($PSBoundParameters.ContainsKey('ExportPath') -and $PSBoundParameters.ContainsKey('EventType')) {
                $matchesEventType.ToString()
            }
            GenerateIdentityEvents = -not $SkipIdentityEvents.IsPresent
            IncludeIdentityEvents  = -not $SkipIdentityEvents.IsPresent
            SupportMdiOnlyEvents   = -not $SkipMdiOnlyEvents.IsPresent
            DoNotUseCache          = $DoNotUseCache.IsPresent
            ForceUseCache          = $ForceUseCache.IsPresent
            PageSize               = $PageSize
            IncludeSentinelEvents  = $IncludeSentinelEvents.IsPresent
            MarkedEventsOnly       = $MarkedEventsOnly.IsPresent
            SenseClientVersion     = $SenseClientVersion
            MachineDnsName         = if ($PSBoundParameters.ContainsKey('MachineDnsName')) { $MachineDnsName } else { $null }
            EventsGroups           = if ($PSBoundParameters.ContainsKey('EventsGroups')) { $EventsGroups } else { $null }
            DataTypes              = if ($PSBoundParameters.ContainsKey('DataTypes')) { $DataTypes } else { $null }
            SourceProviders        = if ($PSBoundParameters.ContainsKey('SourceProviders')) { $SourceProviders } else { $null }
            MaxRetries             = $MaxRetries
            RetryDelaySeconds      = $RetryDelaySeconds
        }

        # Generate date chunks using configurable chunk size
        $dateChunks = [System.Collections.Generic.List[hashtable]]::new()
        $totalDays = ($ToDate - $FromDate).TotalDays
        $totalHours = $totalDays * 24

        # For small time windows (≤40 hours), dynamically calculate chunk size unless explicitly specified
        if (-not $PSBoundParameters.ContainsKey('ChunkHours') -and $totalHours -le 40) {
            $ChunkHours = [math]::Max(1, [math]::Ceiling($totalHours / 10))
            Write-Verbose "Auto-calculated ChunkHours=$ChunkHours for $([math]::Round($totalHours, 1)) hour time window"
        }

        # Use configurable chunk size (default 4 hours, or auto-calculated for small windows)
        $currentDate = $FromDate
        $chunkIndex = 0
        while ($currentDate -lt $ToDate) {
            $chunkEnd = $currentDate.AddHours($ChunkHours)
            if ($chunkEnd -gt $ToDate) {
                $chunkEnd = $ToDate
            }
            $DifferenceInSeconds = ($chunkEnd - $currentDate).TotalSeconds
            Write-Debug "Chunk difference in seconds: $DifferenceInSeconds"
            if ($DifferenceInSeconds -lt 1) {
                # Prevent infinite loop in case of unexpected date calculation
                Write-Debug "Chunk difference is less than 1 second; stopping chunk generation to avoid infinite loop."
                break
            }
            $dateChunks.Add(@{
                    FromDate = $currentDate
                    ToDate   = $chunkEnd
                    Index    = $chunkIndex
                })
            Write-Debug "$($dateChunks[$chunkIndex].FromDate.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')) to $($dateChunks[$chunkIndex].ToDate.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))"
            $chunkIndex++
            $currentDate = $chunkEnd
        }
        Write-Information "Split $([math]::Round($totalHours, 1)) hours into $($dateChunks.Count) chunks ($ChunkHours hour$(if($ChunkHours -gt 1){'s'}) each)" -InformationAction Continue

        # Store session cookies as a serializable format for parallel execution
        $cookieContainer = $script:session.Cookies
        $cookies = $cookieContainer.GetCookies([Uri]$script:XdrBaseUrl)
        $cookieData = @()
        foreach ($cookie in $cookies) {
            $cookieData += @{
                Name   = $cookie.Name
                Value  = $cookie.Value
                Domain = $cookie.Domain
                Path   = $cookie.Path
            }
        }
        $headersData = @{}
        foreach ($key in $script:headers.Keys) {
            $headersData[$key] = $script:headers[$key]
        }

        try {
            Write-Verbose "Starting parallel retrieval of $($dateChunks.Count) chunk(s) with throttle limit of $ThrottleLimit"

            # Initialize progress tracking
            $progressParams = @{
                Activity        = "Retrieving Device Timeline"
                Status          = "Processing chunks..."
                PercentComplete = 0
                Id              = 1
            }
            Write-Progress @progressParams

            $operationStartTime = [System.Diagnostics.Stopwatch]::StartNew()
            $timedOut = $false

            # Process chunks in parallel using ForEach-Object -Parallel (PowerShell 7+)
            # NOTE: The chunk processing logic is duplicated between PS7 (-Parallel below) and PS5 (scriptblock
            # in the else branch). This is necessary because PS7's -Parallel runs in isolated runspaces that
            # cannot access external scriptblocks via $using:. Any changes to the chunk processing logic must
            # be made in BOTH locations.
            if ($PSVersionTable.PSVersion.Major -ge 7) {
                # Run parallel processing as a job so we can poll for progress
                $totalChunks = $dateChunks.Count
                $parallelJob = Start-ThreadJob -ScriptBlock {
                    param($chunks, $throttle, $deviceId, $baseParams, $tempPath, $cookieInfo, $headerInfo, $baseUrl)
                    $chunks | ForEach-Object -ThrottleLimit $throttle -Parallel {
                        $chunk = $_
                        $deviceId = $using:deviceId
                        $baseParams = $using:baseParams
                        $tempPath = $using:tempPath
                        $cookieInfo = $using:cookieInfo
                        $headerInfo = $using:headerInfo
                        $baseUrl = $using:baseUrl
                        $chunkFromDate = $chunk.FromDate
                        $chunkToDate = $chunk.ToDate
                        $chunkIndex = $chunk.Index

                        # Recreate web session with cookies
                        $webSession = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                        foreach ($c in $cookieInfo) {
                            $cookie = [System.Net.Cookie]::new($c.Name, $c.Value, $c.Path, $c.Domain)
                            $webSession.Cookies.Add($cookie)
                        }

                        # Build query parameters for this chunk
                        $correlationId = [guid]::NewGuid().ToString()
                        $queryParams = @(
                            "generateIdentityEvents=$($baseParams.GenerateIdentityEvents.ToString().ToLower())"
                            "includeIdentityEvents=$($baseParams.IncludeIdentityEvents.ToString().ToLower())"
                            "supportMdiOnlyEvents=$($baseParams.SupportMdiOnlyEvents.ToString().ToLower())"
                            "fromDate=$([System.Uri]::EscapeDataString($chunkFromDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')))"
                            "toDate=$([System.Uri]::EscapeDataString($chunkToDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')))"
                            "correlationId=$correlationId"
                            "doNotUseCache=$($baseParams.DoNotUseCache.ToString().ToLower())"
                            "forceUseCache=$($baseParams.ForceUseCache.ToString().ToLower())"
                            "pageSize=$($baseParams.PageSize)"
                            "includeSentinelEvents=$($baseParams.IncludeSentinelEvents.ToString().ToLower())"
                        )

                        if ($baseParams.MachineDnsName) {
                            $queryParams = @("machineDnsName=$([System.Uri]::EscapeDataString($baseParams.MachineDnsName))") + $queryParams
                        }

                        if ($baseParams.SenseClientVersion) {
                            $queryParams = @("SenseClientVersion=$([System.Uri]::EscapeDataString($baseParams.SenseClientVersion))") + $queryParams
                        }

                        if ($baseParams.MarkedEventsOnly) {
                            $queryParams = @("markedEventsOnly=true") + $queryParams
                        }

                        if ($baseParams.EventsGroups -and $baseParams.EventsGroups.Count -gt 0) {
                            $eventsGroupsParams = $baseParams.EventsGroups | ForEach-Object { "eventsGroups=$_" }
                            $queryParams = $queryParams + $eventsGroupsParams
                        }

                        if ($baseParams.DataTypes -and $baseParams.DataTypes.Count -gt 0) {
                            $dataTypesParams = $baseParams.DataTypes | ForEach-Object { "dataTypes=$_" }
                            $queryParams = $queryParams + $dataTypesParams
                        }

                        if ($baseParams.SourceProviders -and $baseParams.SourceProviders.Count -gt 0) {
                            $sourceProvidersParams = $baseParams.SourceProviders | ForEach-Object { "sourceProviders=$_" }
                            $queryParams = $queryParams + $sourceProvidersParams
                        }

                        $Uri = "$baseUrl/apiproxy/mtp/mdeTimelineExperience/machines/$deviceId/events/?$($queryParams -join '&')"
                        $seenPageUris = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                        $initialUri = $Uri
                        $readPage = [scriptblock]::Create($baseParams.ReadTimelinePage)
                        $getTime = [scriptblock]::Create($baseParams.GetTimelineEventTime)
                        $getIdentity = [scriptblock]::Create($baseParams.GetTimelineEventIdentity)
                        $getDigest = [scriptblock]::Create($baseParams.GetTimelinePayloadDigest)
                        $trackBoundary = [scriptblock]::Create($baseParams.TrackTimelineBoundary)
                        $recoverBoundaries = [scriptblock]::Create($baseParams.RecoverTimelineBoundaries)
                        $boundaryState = @{
                            Cutoffs = [Collections.Generic.HashSet[datetimeoffset]]::new()
                            Native = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
                            Paging = $false
                            UnverifiedEvent = $false
                        }
                        $exportMatcher = if ($baseParams.ExportMatcher) { [scriptblock]::Create($baseParams.ExportMatcher) }
                        $maxRetries = $baseParams.MaxRetries
                        $baseDelay = $baseParams.RetryDelaySeconds

                        # Prepare file path for streaming writes
                        $fileName = "chunk_{0:D4}_{1:yyyyMMdd_HHmmss}_{2:yyyyMMdd_HHmmss}.json" -f $chunkIndex, $chunkFromDate, $chunkToDate
                        $filePath = Join-Path $tempPath $fileName

                        try {
                            # Start timing this chunk
                            $chunkStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
                            $pagesRetrieved = 0
                            $eventCount = 0
                            $recoveredEventCount = 0

                            # Use StreamWriter to write events directly to file - avoids memory accumulation
                            $streamWriter = [System.IO.StreamWriter]::new($filePath, $false, [System.Text.Encoding]::UTF8)
                            $streamWriter.Write('{"ChunkIndex":' + $chunkIndex + ',"FromDate":"' + $chunkFromDate.ToString('o') + '","ToDate":"' + $chunkToDate.ToString('o') + '","Events":[')
                            $isFirstEvent = $true

                            do {
                                $response = & $readPage $Uri $webSession $headerInfo $maxRetries $baseDelay $chunkIndex
                                $pagesRetrieved++

                                & $trackBoundary $response $boundaryState $getTime $getIdentity $getDigest $chunkIndex
                                # Stream events directly to file instead of accumulating in memory
                                $nextUri = $null
                                if ($response) {
                                    if ($response.Items.Count -gt 0) {
                                        foreach ($item in $response.Items) {
                                            if ($exportMatcher -and -not (& $exportMatcher $item $baseParams.ExportEventType)) { continue }
                                            if (-not $isFirstEvent) { $streamWriter.Write(',') }
                                            $streamWriter.Write(($item | ConvertTo-Json -Depth 20 -Compress))
                                            $isFirstEvent = $false
                                            $eventCount++
                                        }
                                    }
                                    # Capture next page URL before clearing response
                                    if (-not [string]::IsNullOrWhiteSpace($response.Prev)) {
                                        $nextUri = "$baseUrl/apiproxy/mtp/mdeTimelineExperience$($response.Prev)"
                                    }
                                    # Clear response to free memory immediately
                                    $response = $null
                                }

                                if (-not $nextUri) {
                                    break
                                } else {
                                    if (-not $seenPageUris.Add($Uri) -or $seenPageUris.Contains($nextUri)) {
                                        throw "Chunk $chunkIndex : Endpoint timeline continuation repeated."
                                    }
                                    $Uri = $nextUri
                                    # Small delay between pagination requests
                                    Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 1500)
                                }
                            } while ($true)

                            if ($boundaryState.Cutoffs.Count -gt 0) {
                                $boundaryArguments = @($boundaryState, $initialUri, $readPage, $getTime, $getIdentity, $getDigest, $webSession,
                                    $headerInfo, $maxRetries, $baseDelay, $chunkIndex, $chunkFromDate, $chunkToDate, $baseParams.TimelineFrom, $baseParams.TimelineTo)
                                & $recoverBoundaries @boundaryArguments | ForEach-Object {
                                    if ($exportMatcher -and -not (& $exportMatcher $_ $baseParams.ExportEventType)) { return }
                                    if (-not $isFirstEvent) { $streamWriter.Write(',') }
                                    $streamWriter.Write(($_ | ConvertTo-Json -Depth 20 -Compress))
                                    $isFirstEvent = $false
                                    $eventCount++
                                    $recoveredEventCount++
                                }
                            }

                            # Complete the JSON structure
                            $streamWriter.Write('],"EventCount":' + $eventCount + '}')
                            $streamWriter.Close()
                            $streamWriter.Dispose()
                            $streamWriter = $null

                            # Stop timing
                            $chunkStopwatch.Stop()
                            $elapsedSeconds = $chunkStopwatch.Elapsed.TotalSeconds
                            $fileLength = (Get-Item -LiteralPath $filePath -ErrorAction Stop).Length
                            $fileSizeKB = [math]::Round($fileLength / 1KB, 2)

                            @{
                                ChunkIndex     = $chunkIndex
                                FilePath       = $filePath
                                EventCount     = $eventCount
                                FromDate       = $chunkFromDate
                                ToDate         = $chunkToDate
                                Success        = $true
                                ElapsedSeconds = [math]::Round($elapsedSeconds, 2)
                                PagesRetrieved = $pagesRetrieved
                                RecoveredEventCount = $recoveredEventCount
                                FileSizeKB     = $fileSizeKB
                                FileLength     = $fileLength
                            }
                        } catch {
                            $chunkError = $_.ToString()
                            if ($streamWriter) {
                                try { $streamWriter.Close(); $streamWriter.Dispose() } catch {
                                    # Log disposal error but don't override the original error
                                    Write-Warning "Failed to dispose stream writer for chunk $chunkIndex`: $_"
                                }
                            }
                            if ($chunkStopwatch) { $chunkStopwatch.Stop() }
                            @{
                                ChunkIndex     = $chunkIndex
                                Success        = $false
                                Error          = $chunkError
                                FromDate       = $chunkFromDate
                                ToDate         = $chunkToDate
                                ElapsedSeconds = if ($chunkStopwatch) { [math]::Round($chunkStopwatch.Elapsed.TotalSeconds, 2) } else { 0 }
                            }
                        }
                    }
                } -ArgumentList $dateChunks, $ThrottleLimit, $deviceIdentifier, $baseQueryParams, $runTempPath, $cookieData, $headersData, $script:XdrBaseUrl

                # Poll for progress by counting completed chunk files
                $lastCompletedCount = 0
                $completedChunks = @{}

                # Wait for job to start or complete (covers NotStarted, Running states)
                while ($parallelJob.State -in @('NotStarted', 'Running')) {
                    # Check timeout
                    if ($operationStartTime.Elapsed.TotalSeconds -gt $TimeoutSeconds) {
                        Write-Warning "Operation timed out after $TimeoutSeconds seconds. Stopping job..."
                        $timedOut = $true
                        Stop-Job -Job $parallelJob
                        break
                    }

                    # Count completed chunk files for progress
                    $chunkFiles = Get-ChildItem -Path $runTempPath -Filter "chunk_*.json" -ErrorAction SilentlyContinue
                    $completedFiles = $chunkFiles.Count

                    # Report newly completed chunks
                    if ($completedFiles -gt $lastCompletedCount) {
                        foreach ($file in $chunkFiles) {
                            if (-not $completedChunks.ContainsKey($file.Name)) {
                                $completedChunks[$file.Name] = $true
                                $sizeKB = [math]::Round($file.Length / 1KB, 1)
                                Write-Verbose "  Downloaded chunk $($completedChunks.Count)/${totalChunks}: $($file.BaseName) ($sizeKB KB)"
                            }
                        }
                        $lastCompletedCount = $completedFiles
                    }

                    $percentComplete = [math]::Min(99, [math]::Round(($completedFiles / [math]::Max(1, $totalChunks)) * 100))
                    Write-Progress -Activity "Retrieving Device Timeline" -Status "Downloaded $completedFiles of $totalChunks chunks" -PercentComplete $percentComplete -Id 1

                    Start-Sleep -Milliseconds 250
                }

                # Handle job terminal states (Failed, Stopped, Blocked, etc.)
                $jobState = $parallelJob.State
                if ($jobState -eq 'Failed') {
                    $jobError = $parallelJob.ChildJobs | ForEach-Object { $_.JobStateInfo.Reason } | Where-Object { $_ }
                    Write-Warning "Parallel job failed: $($jobError -join '; ')"
                } elseif ($jobState -eq 'Stopped') {
                    Write-Warning "Parallel job was stopped (likely due to timeout or cancellation)"
                } elseif ($jobState -eq 'Blocked') {
                    Write-Warning "Parallel job is blocked - this may indicate a resource contention issue"
                    Stop-Job -Job $parallelJob -ErrorAction SilentlyContinue
                } elseif ($jobState -notin @('Completed', 'Running', 'NotStarted')) {
                    Write-Warning "Parallel job ended in unexpected state: $jobState"
                }

                # Final check for any chunks completed after loop exit
                $chunkFiles = Get-ChildItem -Path $runTempPath -Filter "chunk_*.json" -ErrorAction SilentlyContinue
                foreach ($file in $chunkFiles) {
                    if (-not $completedChunks.ContainsKey($file.Name)) {
                        $completedChunks[$file.Name] = $true
                        $sizeKB = [math]::Round($file.Length / 1KB, 1)
                        Write-Verbose "  Downloaded chunk $($completedChunks.Count)/${totalChunks}: $($file.BaseName) ($sizeKB KB)"
                    }
                }

                # Collect results from job and clean up
                $results = @(Receive-Job -Job $parallelJob -Wait)
                Remove-Job -Job $parallelJob -Force

                # Force garbage collection after parallel job completes to reclaim thread memory
                [System.GC]::Collect()
                [System.GC]::WaitForPendingFinalizers()
            } else {
                # Fallback for PowerShell 5.1 using runspace pool
                # NOTE: The chunk processing logic is duplicated between PS7 (ForEach-Object -Parallel above)
                # and PS5 (scriptblock below). This is necessary because PS7's -Parallel runs in isolated
                # runspaces that cannot access external scriptblocks via $using:. Any changes to the chunk
                # processing logic must be made in BOTH locations.
                $runspacePool = [runspacefactory]::CreateRunspacePool(1, $ThrottleLimit)
                $runspacePool.Open()

                # Define chunk processing scriptblock for PS5 runspace pool
                $chunkProcessingScript = {
                    param($chunk, $deviceId, $baseParams, $tempPath, $cookieInfo, $headerInfo, $baseUrl)

                    $chunkFromDate = $chunk.FromDate
                    $chunkToDate = $chunk.ToDate
                    $chunkIndex = $chunk.Index

                    # Recreate web session with cookies
                    $webSession = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    foreach ($c in $cookieInfo) {
                        $cookie = [System.Net.Cookie]::new($c.Name, $c.Value, $c.Path, $c.Domain)
                        $webSession.Cookies.Add($cookie)
                    }

                    # Build query parameters for this chunk
                    $correlationId = [guid]::NewGuid().ToString()
                    $queryParams = @(
                        "generateIdentityEvents=$($baseParams.GenerateIdentityEvents.ToString().ToLower())"
                        "includeIdentityEvents=$($baseParams.IncludeIdentityEvents.ToString().ToLower())"
                        "supportMdiOnlyEvents=$($baseParams.SupportMdiOnlyEvents.ToString().ToLower())"
                        "fromDate=$([System.Uri]::EscapeDataString($chunkFromDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')))"
                        "toDate=$([System.Uri]::EscapeDataString($chunkToDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')))"
                        "correlationId=$correlationId"
                        "doNotUseCache=$($baseParams.DoNotUseCache.ToString().ToLower())"
                        "forceUseCache=$($baseParams.ForceUseCache.ToString().ToLower())"
                        "pageSize=$($baseParams.PageSize)"
                        "includeSentinelEvents=$($baseParams.IncludeSentinelEvents.ToString().ToLower())"
                    )

                    if ($baseParams.MachineDnsName) {
                        $queryParams = @("machineDnsName=$([System.Uri]::EscapeDataString($baseParams.MachineDnsName))") + $queryParams
                    }

                    if ($baseParams.SenseClientVersion) {
                        $queryParams = @("SenseClientVersion=$([System.Uri]::EscapeDataString($baseParams.SenseClientVersion))") + $queryParams
                    }

                    if ($baseParams.MarkedEventsOnly) {
                        $queryParams = @("markedEventsOnly=true") + $queryParams
                    }

                    if ($baseParams.EventsGroups -and $baseParams.EventsGroups.Count -gt 0) {
                        $eventsGroupsParams = $baseParams.EventsGroups | ForEach-Object { "eventsGroups=$_" }
                        $queryParams = $queryParams + $eventsGroupsParams
                    }

                    if ($baseParams.DataTypes -and $baseParams.DataTypes.Count -gt 0) {
                        $dataTypesParams = $baseParams.DataTypes | ForEach-Object { "dataTypes=$_" }
                        $queryParams = $queryParams + $dataTypesParams
                    }

                    if ($baseParams.SourceProviders -and $baseParams.SourceProviders.Count -gt 0) {
                        $sourceProvidersParams = $baseParams.SourceProviders | ForEach-Object { "sourceProviders=$_" }
                        $queryParams = $queryParams + $sourceProvidersParams
                    }

                    $Uri = "$baseUrl/apiproxy/mtp/mdeTimelineExperience/machines/$deviceId/events/?$($queryParams -join '&')"
                    $seenPageUris = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                    $initialUri = $Uri
                    $readPage = [scriptblock]::Create($baseParams.ReadTimelinePage)
                    $getTime = [scriptblock]::Create($baseParams.GetTimelineEventTime)
                    $getIdentity = [scriptblock]::Create($baseParams.GetTimelineEventIdentity)
                    $getDigest = [scriptblock]::Create($baseParams.GetTimelinePayloadDigest)
                    $trackBoundary = [scriptblock]::Create($baseParams.TrackTimelineBoundary)
                    $recoverBoundaries = [scriptblock]::Create($baseParams.RecoverTimelineBoundaries)
                    $boundaryState = @{
                        Cutoffs = [Collections.Generic.HashSet[datetimeoffset]]::new()
                        Native = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
                        Paging = $false
                        UnverifiedEvent = $false
                    }
                    $exportMatcher = if ($baseParams.ExportMatcher) { [scriptblock]::Create($baseParams.ExportMatcher) }
                    $maxRetries = $baseParams.MaxRetries
                    $baseDelay = $baseParams.RetryDelaySeconds

                    # Prepare file path for streaming writes
                    $fileName = "chunk_{0:D4}_{1:yyyyMMdd_HHmmss}_{2:yyyyMMdd_HHmmss}.json" -f $chunkIndex, $chunkFromDate, $chunkToDate
                    $filePath = Join-Path $tempPath $fileName

                    try {
                        # Start timing this chunk
                        $chunkStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
                        $pagesRetrieved = 0
                        $eventCount = 0
                        $recoveredEventCount = 0

                        # Use StreamWriter to write events directly to file - avoids memory accumulation
                        $streamWriter = [System.IO.StreamWriter]::new($filePath, $false, [System.Text.Encoding]::UTF8)
                        $streamWriter.Write('{"ChunkIndex":' + $chunkIndex + ',"FromDate":"' + $chunkFromDate.ToString('o') + '","ToDate":"' + $chunkToDate.ToString('o') + '","Events":[')
                        $isFirstEvent = $true

                        do {
                            $response = & $readPage $Uri $webSession $headerInfo $maxRetries $baseDelay $chunkIndex
                            $pagesRetrieved++

                            & $trackBoundary $response $boundaryState $getTime $getIdentity $getDigest $chunkIndex
                            # Stream events directly to file instead of accumulating in memory
                            $nextUri = $null
                            if ($response) {
                                if ($response.Items.Count -gt 0) {
                                    foreach ($item in $response.Items) {
                                        if ($exportMatcher -and -not (& $exportMatcher $item $baseParams.ExportEventType)) { continue }
                                        if (-not $isFirstEvent) { $streamWriter.Write(',') }
                                        $streamWriter.Write(($item | ConvertTo-Json -Depth 20 -Compress))
                                        $isFirstEvent = $false
                                        $eventCount++
                                    }
                                }
                                # Capture next page URL before clearing response
                                if (-not [string]::IsNullOrWhiteSpace($response.Prev)) {
                                    $nextUri = "$baseUrl/apiproxy/mtp/mdeTimelineExperience$($response.Prev)"
                                }
                                # Clear response to free memory immediately
                                $response = $null
                            }

                            if (-not $nextUri) {
                                break
                            } else {
                                if (-not $seenPageUris.Add($Uri) -or $seenPageUris.Contains($nextUri)) {
                                    throw "Chunk $chunkIndex : Endpoint timeline continuation repeated."
                                }
                                $Uri = $nextUri
                                # Small delay between pagination requests
                                Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 1500)
                            }
                        } while ($true)

                        if ($boundaryState.Cutoffs.Count -gt 0) {
                            $boundaryArguments = @($boundaryState, $initialUri, $readPage, $getTime, $getIdentity, $getDigest, $webSession,
                                $headerInfo, $maxRetries, $baseDelay, $chunkIndex, $chunkFromDate, $chunkToDate, $baseParams.TimelineFrom, $baseParams.TimelineTo)
                            & $recoverBoundaries @boundaryArguments | ForEach-Object {
                                if ($exportMatcher -and -not (& $exportMatcher $_ $baseParams.ExportEventType)) { return }
                                if (-not $isFirstEvent) { $streamWriter.Write(',') }
                                $streamWriter.Write(($_ | ConvertTo-Json -Depth 20 -Compress))
                                $isFirstEvent = $false
                                $eventCount++
                                $recoveredEventCount++
                            }
                        }

                        # Complete the JSON structure
                        $streamWriter.Write('],"EventCount":' + $eventCount + '}')
                        $streamWriter.Close()
                        $streamWriter.Dispose()
                        $streamWriter = $null

                        # Stop timing
                        $chunkStopwatch.Stop()
                        $elapsedSeconds = $chunkStopwatch.Elapsed.TotalSeconds
                        $fileLength = (Get-Item -LiteralPath $filePath -ErrorAction Stop).Length
                        $fileSizeKB = [math]::Round($fileLength / 1KB, 2)

                        @{
                            ChunkIndex     = $chunkIndex
                            FilePath       = $filePath
                            EventCount     = $eventCount
                            FromDate       = $chunkFromDate
                            ToDate         = $chunkToDate
                            Success        = $true
                            ElapsedSeconds = [math]::Round($elapsedSeconds, 2)
                            PagesRetrieved = $pagesRetrieved
                            RecoveredEventCount = $recoveredEventCount
                            FileSizeKB     = $fileSizeKB
                            FileLength     = $fileLength
                        }
                    } catch {
                        $chunkError = $_.ToString()
                        if ($streamWriter) {
                            try { $streamWriter.Close(); $streamWriter.Dispose() } catch {
                                # Log disposal error but don't override the original error
                                Write-Warning "Failed to dispose stream writer for chunk $chunkIndex`: $_"
                            }
                        }
                        if ($chunkStopwatch) { $chunkStopwatch.Stop() }
                        @{
                            ChunkIndex     = $chunkIndex
                            Success        = $false
                            Error          = $chunkError
                            FromDate       = $chunkFromDate
                            ToDate         = $chunkToDate
                            ElapsedSeconds = if ($chunkStopwatch) { [math]::Round($chunkStopwatch.Elapsed.TotalSeconds, 2) } else { 0 }
                        }
                    }
                }

                # Use a queued approach to avoid creating all invocations upfront
                # This prevents memory/handle exhaustion for large date ranges (e.g., 180 days = 4320 chunks)
                $chunkQueue = [System.Collections.Generic.Queue[object]]::new($dateChunks)
                $activeJobs = [System.Collections.Generic.List[object]]::new()
                $results = @()
                $totalJobs = $dateChunks.Count
                $lastCompletedCount = 0
                $completedChunks = @{}

                # Helper function to create and start a job for a chunk
                $createJob = {
                    param($chunk)
                    $powershell = [powershell]::Create()
                    $powershell.RunspacePool = $runspacePool
                    [void]$powershell.AddScript($chunkProcessingScript)
                    [void]$powershell.AddParameter('chunk', $chunk)
                    [void]$powershell.AddParameter('deviceId', $deviceIdentifier)
                    [void]$powershell.AddParameter('baseParams', $baseQueryParams)
                    [void]$powershell.AddParameter('tempPath', $runTempPath)
                    [void]$powershell.AddParameter('cookieInfo', $cookieData)
                    [void]$powershell.AddParameter('headerInfo', $headersData)
                    [void]$powershell.AddParameter('baseUrl', $script:XdrBaseUrl)

                    @{
                        PowerShell = $powershell
                        Handle     = $powershell.BeginInvoke()
                        Chunk      = $chunk
                    }
                }

                # Seed the initial batch of jobs up to ThrottleLimit
                while ($chunkQueue.Count -gt 0 -and $activeJobs.Count -lt $ThrottleLimit) {
                    $chunk = $chunkQueue.Dequeue()
                    $job = & $createJob $chunk
                    $activeJobs.Add($job)
                }

                # Process jobs: collect completed ones and queue new ones
                while ($activeJobs.Count -gt 0) {
                    # Check timeout
                    if ($operationStartTime.Elapsed.TotalSeconds -gt $TimeoutSeconds) {
                        Write-Warning "Operation timed out after $TimeoutSeconds seconds. Cancelling remaining jobs..."
                        $timedOut = $true
                        foreach ($job in $activeJobs) {
                            $job.PowerShell.Stop()
                            $results += @{
                                ChunkIndex = $job.Chunk.Index
                                Success    = $false
                                Error      = "Job was cancelled due to timeout"
                            }
                            $job.PowerShell.Dispose()
                        }
                        $activeJobs.Clear()
                        break
                    }

                    # Check for completed jobs
                    $completedJobs = $activeJobs | Where-Object { $_.Handle.IsCompleted }
                    foreach ($job in $completedJobs) {
                        try {
                            $result = $job.PowerShell.EndInvoke($job.Handle)
                            $results += $result
                        } catch {
                            Write-Warning "Chunk $($job.Chunk.Index) failed: $_"
                            $results += @{
                                ChunkIndex = $job.Chunk.Index
                                Success    = $false
                                Error      = $_.ToString()
                            }
                        } finally {
                            $job.PowerShell.Dispose()
                        }
                        $activeJobs.Remove($job) | Out-Null

                        # Queue next chunk if available
                        if ($chunkQueue.Count -gt 0) {
                            $nextChunk = $chunkQueue.Dequeue()
                            $newJob = & $createJob $nextChunk
                            $activeJobs.Add($newJob)
                        }
                    }

                    # Update progress by counting completed chunk files
                    $chunkFiles = Get-ChildItem -Path $runTempPath -Filter "chunk_*.json" -ErrorAction SilentlyContinue
                    $completedFiles = $chunkFiles.Count

                    # Report newly completed chunks
                    if ($completedFiles -gt $lastCompletedCount) {
                        foreach ($file in $chunkFiles) {
                            if (-not $completedChunks.ContainsKey($file.Name)) {
                                $completedChunks[$file.Name] = $true
                                $sizeKB = [math]::Round($file.Length / 1KB, 1)
                                Write-Verbose "  Downloaded chunk $($completedChunks.Count)/${totalJobs}: $($file.BaseName) ($sizeKB KB)"
                            }
                        }
                        $lastCompletedCount = $completedFiles
                    }

                    $percentComplete = [math]::Min(99, [math]::Round(($completedFiles / [math]::Max(1, $totalJobs)) * 100))
                    Write-Progress -Activity "Retrieving Device Timeline" -Status "Downloaded $completedFiles of $totalJobs chunks (Active: $($activeJobs.Count), Queued: $($chunkQueue.Count))" -PercentComplete $percentComplete -Id 1

                    Start-Sleep -Milliseconds 250
                }

                $runspacePool.Close()
                $runspacePool.Dispose()

                # Force garbage collection after runspace pool completes to reclaim thread memory
                [System.GC]::Collect()
                [System.GC]::WaitForPendingFinalizers()
            }

            # Complete progress
            Write-Progress -Activity "Retrieving Device Timeline" -Completed -Id 1

            # Check for timeout in PS7
            if ($PSVersionTable.PSVersion.Major -ge 7 -and $operationStartTime.Elapsed.TotalSeconds -gt $TimeoutSeconds) {
                Write-Warning "Operation took longer than expected timeout of $TimeoutSeconds seconds."
            }

            # Check for failures
            $reportedChunks = [Collections.Generic.HashSet[int]]::new()
            foreach ($result in $results) { $null = $reportedChunks.Add($result.ChunkIndex) }
            $missingChunks = @($dateChunks | Where-Object { -not $reportedChunks.Contains($_.Index) })
            if ($missingChunks.Count -gt 0 -and -not $timedOut) {
                if (-not $AllowPartial) { throw "Device timeline retrieval has $($missingChunks.Count) missing chunk results." }
                Write-Warning "Returning partial device timeline data with $($missingChunks.Count) missing chunks."
            }
            $failures = $results | Where-Object { -not $_.Success }
            if ($failures) {
                $failureDetails = $failures | Sort-Object ChunkIndex | ForEach-Object {
                    "chunk $($_.ChunkIndex): $($_.Error)"
                }
                if (-not $AllowPartial) {
                    throw "Failed to retrieve device timeline chunks: $($failureDetails -join '; '). Re-run with -AllowPartial to return completed chunks."
                }

                Write-Warning "Returning partial device timeline data; failed chunks: $($failureDetails -join '; ')"
            }

            if ($timedOut -and -not $AllowPartial) {
                throw "Device timeline retrieval timed out after $TimeoutSeconds seconds before all chunks completed. Re-run with a larger -TimeoutSeconds value or use -AllowPartial to return completed chunks."
            }
            elseif ($timedOut) {
                Write-Warning "Returning partial device timeline data because retrieval timed out after $TimeoutSeconds seconds."
            }

            # Output timing information for each chunk
            Write-Information "`n=== Chunk Download Statistics ===" -InformationAction Continue
            $totalElapsed = 0
            $totalEvents = 0
            $totalSizeKB = 0
            $maxElapsed = 0
            foreach ($result in ($results | Sort-Object ChunkIndex)) {
                $dateRange = "{0:yyyy-MM-dd HH:mm} to {1:yyyy-MM-dd HH:mm}" -f $result.FromDate, $result.ToDate
                if ($result.Success) {
                    $totalElapsed += $result.ElapsedSeconds
                    $totalEvents += $result.EventCount
                    $totalSizeKB += $result.FileSizeKB
                    if ($result.ElapsedSeconds -gt $maxElapsed) { $maxElapsed = $result.ElapsedSeconds }
                    $eventsPerSec = if ($result.ElapsedSeconds -gt 0) { [math]::Round($result.EventCount / $result.ElapsedSeconds, 1) } else { 0 }
                    Write-Verbose "Chunk $($result.ChunkIndex): $dateRange | Events: $($result.EventCount) | Pages: $($result.PagesRetrieved) | Recovered events: $($result.RecoveredEventCount) | Size: $($result.FileSizeKB) KB | Time: $($result.ElapsedSeconds)s | Rate: $eventsPerSec events/sec"
                } else {
                    Write-Warning "Chunk $($result.ChunkIndex): $dateRange | FAILED after $($result.ElapsedSeconds)s - $($result.Error)"
                }
            }
            $wallClockSeconds = $operationStartTime.Elapsed.TotalSeconds
            $overallEventsPerSec = if ($wallClockSeconds -gt 0) { [math]::Round($totalEvents / $wallClockSeconds, 1) } else { 0 }
            Write-Information "=== Summary ===" -InformationAction Continue
            Write-Information "Total chunks: $($results.Count) | Total events: $totalEvents | Total size: $([math]::Round($totalSizeKB / 1024, 2)) MB" -InformationAction Continue
            Write-Information "Cumulative download time: $([math]::Round($totalElapsed, 2))s | Wall-clock time: $([math]::Round($wallClockSeconds, 2))s | Effective rate: $overallEventsPerSec events/sec" -InformationAction Continue

            # Merge all JSON files with progress - using memory-efficient streaming
            Write-Progress -Activity "Processing Results" -Status "Merging chunk files..." -PercentComplete 0 -Id 2
            Write-Verbose "Merging results from $($results.Count) chunk(s)..."

            $resultByFilePath = @{}
            $jsonFiles = @(foreach ($result in $results) {
                if (-not $result.Success) { continue }
                if (-not $result.FilePath -or -not (Test-Path -LiteralPath $result.FilePath -PathType Leaf)) {
                    if (-not $AllowPartial) { throw "Completed chunk $($result.ChunkIndex) has no output file." }
                    Write-Warning "Skipping missing output file for chunk $($result.ChunkIndex)."
                    continue
                }
                $chunkFile = Get-Item -LiteralPath $result.FilePath -ErrorAction Stop
                $resultByFilePath[$chunkFile.FullName] = $result
                $chunkFile
            })
            $jsonFiles = @($jsonFiles | Sort-Object Name)

            # If ExportPath is specified, use pure file-based merge (most memory efficient)
            if ($PSBoundParameters.ContainsKey('ExportPath')) {
                Write-Verbose "Exporting to file using streaming merge (memory-efficient)..."
                # Keep the same filesystem path resolution as the original StreamWriter.
                $destination = [IO.Path]::GetFullPath($ExportPath)
                $exportDir = Split-Path -Parent $ExportPath
                if ($exportDir -and -not (Test-Path -LiteralPath $exportDir)) {
                    New-Item -Path $exportDir -ItemType Directory -Force | Out-Null
                }
                $stagingPath = Join-Path $runTempPath ([IO.Path]::GetRandomFileName())
                $openMode = [IO.FileMode]::CreateNew
                $stage = $null
                $ownsStage = $false
                $exportedEventCount = 0
                try {
                    if ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows) {
                        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
                        try {
                            $rights = [Security.AccessControl.FileSystemRights]::FullControl
                            $security = [Security.AccessControl.FileSecurity]::new()
                            $security.SetAccessRuleProtection($true, $false)
                            $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity.User, $rights, 'Allow'))
                            if ($PSVersionTable.PSEdition -eq 'Desktop') {
                                $stage = [IO.FileStream]::new($stagingPath, $openMode, $rights, [IO.FileShare]::None, 4096, [IO.FileOptions]::None, $security)
                            } else {
                                $stage = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($stagingPath), $openMode, $rights,
                                    [IO.FileShare]::None, 4096, [IO.FileOptions]::None, $security)
                            }
                        } finally {
                            $identity.Dispose()
                        }
                    } elseif ('System.IO.UnixFileMode' -as [type]) {
                        $options = [IO.FileStreamOptions]::new()
                        $options.Mode = $openMode
                        $options.Access = [IO.FileAccess]::Write
                        $options.UnixCreateMode = [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite
                        $stage = [IO.FileStream]::new($stagingPath, $options)
                    } else {
                        # Older Unix .NET uses mkstemps, which creates the empty file with mode 0600.
                        $stagingPath = [IO.Path]::GetTempFileName()
                        $ownsStage = $true
                        $stage = [IO.File]::Open($stagingPath, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::None)
                    }
                    $ownsStage = $true
                    $utf8Bom = [Text.Encoding]::UTF8.GetPreamble()
                    $stage.Write($utf8Bom, 0, $utf8Bom.Length)
                    $stage.WriteByte(0x5B)
                    $eventsTokenBytes = [Text.Encoding]::ASCII.GetBytes('"Events":[')
                    $headerBuffer = [byte[]]::new(512)
                    $trailerBuffer = [byte[]]::new(128)
                    $copyBuffer = [byte[]]::new(65536)
                    $readExact = {
                        param([IO.Stream]$Stream, [byte[]]$Buffer, [int]$Count)
                        $totalRead = 0
                        while ($totalRead -lt $Count) {
                            $bytesRead = $Stream.Read($Buffer, $totalRead, $Count - $totalRead)
                            if ($bytesRead -le 0) {
                                throw 'The completed chunk file changed length while being read.'
                            }
                            $totalRead += $bytesRead
                        }
                    }
                    $isFirstEvent = $true
                    $fileIndex = 0
                    $totalFiles = $jsonFiles.Count

                    foreach ($file in $jsonFiles) {
                        $fileIndex++
                        $percentComplete = [math]::Round(($fileIndex / [math]::Max(1, $totalFiles)) * 100)
                        Write-Progress -Activity "Processing Results" -Status "Merging file $fileIndex of $totalFiles to export" -PercentComplete $percentComplete -Id 2

                        $stageStartPosition = $stage.Position
                        $stageWriteFailed = $false
                        $chunkReadFailed = $false
                        $chunkReadError = $null
                        $chunkCopied = $false
                        $chunkCount = [long]0
                        $chunkStream = $null
                        try {
                            $completedChunk = $resultByFilePath[$file.FullName]
                            if ($null -eq $completedChunk.FileLength -or $null -eq $completedChunk.EventCount) {
                                throw 'The completed chunk metadata is incomplete.'
                            }
                            $expectedLength = [long]$completedChunk.FileLength
                            $chunkCount = [long]$completedChunk.EventCount
                            if ($expectedLength -lt 0 -or $chunkCount -lt 0) {
                                throw 'The completed chunk metadata is invalid.'
                            }

                            $chunkStream = [IO.File]::OpenRead($file.FullName)
                            if ($chunkStream.Length -ne $expectedLength) {
                                throw 'The completed chunk file changed length.'
                            }

                            # Chunks use a fixed UTF-8 envelope. Validate bounded header/trailer bytes and stream event bytes directly.
                            $headerReadLength = [int][Math]::Min([long]$headerBuffer.Length, $expectedLength)
                            & $readExact $chunkStream $headerBuffer $headerReadLength

                            $headerStart = if ($headerReadLength -ge 3 -and $headerBuffer[0] -eq 0xEF -and $headerBuffer[1] -eq 0xBB -and $headerBuffer[2] -eq 0xBF) { 3 } else { 0 }
                            $tokenOffset = -1
                            $maxTokenOffset = $headerReadLength - $eventsTokenBytes.Length
                            for ($i = $headerStart; $i -le $maxTokenOffset; $i++) {
                                $matched = $true
                                for ($j = 0; $j -lt $eventsTokenBytes.Length; $j++) {
                                    if ($headerBuffer[$i + $j] -ne $eventsTokenBytes[$j]) {
                                        $matched = $false
                                        break
                                    }
                                }
                                if ($matched) {
                                    $tokenOffset = $i
                                    break
                                }
                            }
                            if ($tokenOffset -lt 0 -or $headerStart -ge $headerReadLength -or $headerBuffer[$headerStart] -ne 0x7B -or
                                ($tokenOffset -ne ($headerStart + 1) -and $headerBuffer[$tokenOffset - 1] -ne 0x2C)) {
                                throw 'The chunk file does not contain a complete Events payload.'
                            }
                            $eventsStart = [long]($tokenOffset + $eventsTokenBytes.Length)

                            $trailerReadLength = [int][Math]::Min([long]$trailerBuffer.Length, $expectedLength)
                            $trailerWindowStart = $expectedLength - [long]$trailerReadLength
                            $null = $chunkStream.Seek($trailerWindowStart, [IO.SeekOrigin]::Begin)
                            & $readExact $chunkStream $trailerBuffer $trailerReadLength

                            $trailerEnd = $trailerReadLength
                            while ($trailerEnd -gt 0 -and ($trailerBuffer[$trailerEnd - 1] -eq 0x20 -or
                                    $trailerBuffer[$trailerEnd - 1] -eq 0x09 -or
                                    $trailerBuffer[$trailerEnd - 1] -eq 0x0A -or
                                    $trailerBuffer[$trailerEnd - 1] -eq 0x0D -or
                                    $trailerBuffer[$trailerEnd - 1] -eq 0x0B -or
                                    $trailerBuffer[$trailerEnd - 1] -eq 0x0C)) {
                                $trailerEnd--
                            }
                            $expectedTrailerBytes = [Text.Encoding]::ASCII.GetBytes(('],"EventCount":' + $chunkCount.ToString([Globalization.CultureInfo]::InvariantCulture) + '}'))
                            $trailerOffset = $trailerEnd - $expectedTrailerBytes.Length
                            $trailerMatched = ($trailerOffset -ge 0)
                            if ($trailerMatched) {
                                for ($j = 0; $j -lt $expectedTrailerBytes.Length; $j++) {
                                    if ($trailerBuffer[$trailerOffset + $j] -ne $expectedTrailerBytes[$j]) {
                                        $trailerMatched = $false
                                        break
                                    }
                                }
                            }
                            $eventsEnd = $trailerWindowStart + [long]$trailerOffset
                            if (-not $trailerMatched -or $eventsEnd -lt $eventsStart) {
                                throw 'The chunk file does not contain a complete Events payload.'
                            }

                            $payloadLength = $eventsEnd - $eventsStart
                            if (($payloadLength -eq ([long]0)) -ne ($chunkCount -eq ([long]0))) {
                                throw 'The chunk file event count does not match its payload.'
                            }

                            if ($payloadLength -gt ([long]0)) {
                                $null = $chunkStream.Seek($eventsStart, [IO.SeekOrigin]::Begin)
                                $wroteSeparator = $false
                                $remaining = $payloadLength
                                while ($remaining -gt ([long]0)) {
                                    $toRead = [int][Math]::Min([long]$copyBuffer.Length, $remaining)
                                    $bytesRead = $chunkStream.Read($copyBuffer, 0, $toRead)
                                    if ($bytesRead -le 0) {
                                        throw 'The completed chunk file changed length while being read.'
                                    }
                                    try {
                                        if (-not $isFirstEvent -and -not $wroteSeparator) {
                                            $stage.WriteByte(0x2C)
                                            $wroteSeparator = $true
                                        }
                                        $stage.Write($copyBuffer, 0, $bytesRead)
                                    } catch {
                                        $stageWriteFailed = $true
                                        throw
                                    }
                                    $remaining -= [long]$bytesRead
                                }
                                if ($chunkStream.Position -ne $eventsEnd) {
                                    throw 'The completed chunk file changed length while being read.'
                                }
                                $chunkCopied = $true
                            }
                            if ($chunkStream.Length -ne $expectedLength) {
                                throw 'The completed chunk file changed length while being read.'
                            }
                            $chunkStream.Dispose()
                            $chunkStream = $null
                        }
                        catch {
                            if ($chunkStream) {
                                try { $chunkStream.Dispose() } catch { $null = $_ }
                                $chunkStream = $null
                            }
                            if ($stageWriteFailed) {
                                throw
                            }
                            $chunkReadFailed = $true
                            $chunkReadError = $_.Exception.Message
                        }

                        if ($chunkReadFailed) {
                            if ($stage.Position -ne $stageStartPosition) {
                                $stage.SetLength($stageStartPosition)
                                $null = $stage.Seek($stageStartPosition, [IO.SeekOrigin]::Begin)
                            }
                            if (-not $AllowPartial) {
                                throw "Device timeline chunk file '$($file.Name)' could not be read: $chunkReadError. Re-run with -AllowPartial to skip unreadable completed chunks."
                            }

                            Write-Warning "Skipping unreadable device timeline chunk file '$($file.Name)': $chunkReadError"
                            continue
                        }

                        if ($chunkCopied) {
                            $isFirstEvent = $false
                            $exportedEventCount += $chunkCount
                        }

                        # GC periodically
                        if ($fileIndex % 50 -eq 0) {
                            [System.GC]::Collect()
                        }
                    }
                    $stage.WriteByte(0x5D)
                    $stage.Flush()
                    $stage.Dispose()
                    $stage = $null
                    # Open the destination only after assembling a valid export. Write through any existing
                    # link and preserve the permissions and ownership of an existing destination file.
                    $stagedExport = [IO.File]::OpenRead($stagingPath)
                    try {
                        $destinationStream = [IO.File]::Open($destination, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::Read)
                        try {
                            $stagedExport.CopyTo($destinationStream)
                        } finally {
                            $destinationStream.Dispose()
                        }
                    } finally {
                        $stagedExport.Dispose()
                    }
                } finally {
                    if ($stage) { $stage.Dispose() }
                    if ($ownsStage) { [IO.File]::Delete($stagingPath) }
                }
                Write-Progress -Activity "Processing Results" -Completed -Id 2
                Write-Information "Exported $exportedEventCount events to: $ExportPath" -InformationAction Continue

                # Clean up temp files unless KeepTempFiles is specified
                if (-not $KeepTempFiles) {
                    Write-Verbose "Cleaning up temporary files..."
                    Remove-Item -Path $runTempPath -Recurse -Force -ErrorAction SilentlyContinue
                } else {
                    Write-Verbose "Temporary files kept at: $runTempPath"
                }

                [System.GC]::Collect()

                # Return summary info instead of all events when exporting
                return [PSCustomObject]@{
                    ExportPath       = $ExportPath
                    TotalEvents      = $exportedEventCount
                    TotalChunks      = $results.Count
                    TotalSizeMB      = [math]::Round($totalSizeKB / 1024, 2)
                    WallClockSeconds = [math]::Round($wallClockSeconds, 2)
                    EffectiveRate    = $overallEventsPerSec
                }
            }

            # For in-memory return, load events but with aggressive memory management
            $filterByEventType = $PSBoundParameters.ContainsKey('EventType')
            if ($filterByEventType) {
                $allEvents = [System.Collections.Generic.List[object]]::new()
            } else {
                $allEvents = [System.Collections.Generic.List[object]]::new([math]::Max(10000, $totalEvents))
            }
            $loadedEventCount = 0

            $fileIndex = 0
            $totalFiles = $jsonFiles.Count
            foreach ($file in $jsonFiles) {
                $fileIndex++
                $percentComplete = [math]::Round(($fileIndex / [math]::Max(1, $totalFiles)) * 100)
                Write-Progress -Activity "Processing Results" -Status "Merging file $fileIndex of $totalFiles" -PercentComplete $percentComplete -Id 2

                # Read and process file, then clear to free memory
                try {
                    $rawContent = Get-Content -Path $file.FullName -Raw -ErrorAction Stop
                    $chunkData = $rawContent | ConvertFrom-Json -ErrorAction Stop
                    $rawContent = $null  # Free the raw string memory
                }
                catch {
                    if (-not $AllowPartial) {
                        throw "Device timeline chunk file '$($file.Name)' could not be read: $($_.Exception.Message). Re-run with -AllowPartial to skip unreadable completed chunks."
                    }

                    Write-Warning "Skipping unreadable device timeline chunk file '$($file.Name)': $($_.Exception.Message)"
                    continue
                }

                if ($chunkData.Events) {
                    if ($filterByEventType) {
                        foreach ($eventItem in $chunkData.Events) {
                            $loadedEventCount++
                            if (& $matchesEventType $eventItem $EventType) {
                                $allEvents.Add($eventItem)
                            }
                        }
                        $eventItem = $null
                    } else {
                        $allEvents.AddRange($chunkData.Events)
                        $loadedEventCount = $allEvents.Count
                    }
                }
                $chunkData = $null  # Free parsed object memory

                # Force garbage collection every 100 files to prevent memory buildup
                if ($fileIndex % 100 -eq 0) {
                    [System.GC]::Collect()
                    [System.GC]::WaitForPendingFinalizers()
                }
            }
            Write-Progress -Activity "Processing Results" -Completed -Id 2

            Write-Verbose "Total events retrieved: $loadedEventCount"

            if ($filterByEventType -and $loadedEventCount -gt 0) {
                Write-Verbose "Filtering events by type: $EventType"
                Write-Information "Filtered from $loadedEventCount to $($allEvents.Count) events matching '$EventType'" -InformationAction Continue
            }

            # Clean up temp files unless KeepTempFiles is specified
            if (-not $KeepTempFiles) {
                Write-Verbose "Cleaning up temporary files..."
                Remove-Item -Path $runTempPath -Recurse -Force -ErrorAction SilentlyContinue
            } else {
                Write-Verbose "Temporary files kept at: $runTempPath"
            }

            # Sort events in-place by timestamp (if available) to avoid creating a copy
            if ($allEvents.Count -gt 0 -and $allEvents[0].PSObject.Properties['Timestamp']) {
                Write-Verbose "Sorting $($allEvents.Count) events by timestamp..."
                # Use Sort() method for in-place sorting (more memory efficient than Sort-Object)
                $allEvents.Sort([System.Comparison[object]] {
                        param($a, $b)
                        # Sort descending (newest first)
                        [datetime]::Compare($b.Timestamp, $a.Timestamp)
                    })
            }

            # Return results and clean up
            $result = $allEvents.ToArray()
            $allEvents.Clear()
            $allEvents = $null
            [System.GC]::Collect()

            return $result
        } catch {
            Write-Progress -Activity "Retrieving Device Timeline" -Completed -Id 1
            Write-Progress -Activity "Processing Results" -Completed -Id 2
            if (-not $KeepTempFiles -and (Test-Path -LiteralPath $runTempPath)) {
                Remove-Item -LiteralPath $runTempPath -Recurse -Force -ErrorAction SilentlyContinue
            }
            throw
        }
    }

    end {
        if ($null -ne $exportParameters) {
            Assert-XdrPortalConnection -Connection $exportConnection
            Get-XdrEndpointDeviceTimeline @exportParameters
        }
    }

}
