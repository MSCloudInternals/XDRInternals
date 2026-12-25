function Get-XdrIdentityUserTimeline {
    <#
    .SYNOPSIS
        Retrieves the timeline of events for a specific user from Microsoft Defender for Identity.

    .DESCRIPTION
        Gets the timeline of security events for a user from Microsoft Defender for Identity with
        options to filter by date range, event types, and Sentinel UEBA anomalies.

        Uses the shared streaming HttpClient + System.Text.Json chunk engine to download verified
        NDJSON parts in parallel (newest-first) and stream verified events to the pipeline.
        Memory is proportional to the largest chunk plus any Sentinel anomalies. Merged results
        are bounded to the requested half-open [FromDate, ToDate) UTC interval.

    .PARAMETER AadId
        The Entra (Azure AD) object ID of the user.

    .PARAMETER Upn
        The User Principal Name of the user.

    .PARAMETER Sid
        The Security Identifier (SID) of the user.

    .PARAMETER RadiusUserId
        The RADIUS user ID in format "User_{tenantId}_{userId}".

    .PARAMETER InputObject
        A user object from Get-XdrIdentityUser containing resolved identifiers.
        Accepts pipeline input.

    .PARAMETER FromDate
        The start date for the timeline. Defaults to 1 day before current UTC time.

    .PARAMETER ToDate
        The end date for the timeline. Defaults to current UTC time.

    .PARAMETER LastNDays
        Specifies the number of days to look back from current UTC time.
        Cannot be used with FromDate or ToDate parameters.
        Maximum is 180 days.

    .PARAMETER EventType
        Filter events by type. Available types are retrieved dynamically from the FilterOptions API.
        Use -ListEventTypes to see available options.

    .PARAMETER ListEventTypes
        Lists available event types for filtering for the specified user and time range.
        Returns pipeline objects with EventType, Scope, and User properties.
        The Defender FilterOptions endpoint is user-scoped. Omitting a user selector may return an empty result.

    .PARAMETER PageSize
        The initial number of events to request per page. Defaults to 1000. A full page in one
        timestamp second is replayed with a larger page, up to 1000, to verify completeness.

    .PARAMETER IncludeSentinelEvents
        Include Microsoft Sentinel UEBA anomaly events in the timeline results.
        Requires the user to have an armId (Sentinel entity ID) which is auto-detected from
        the resolved user identifiers.

    .PARAMETER ThrottleLimit
        The maximum number of concurrent chunk requests. Defaults to 32.

    .PARAMETER TimeoutSeconds
        Maximum time in seconds to wait for all requests to complete. Defaults to 3600 (1 hour).

    .PARAMETER MaxRetries
        Maximum number of retry attempts for failed API requests. Defaults to 3.

    .PARAMETER RetryDelaySeconds
        Base delay in seconds between retry attempts (uses exponential backoff). Defaults to 5.

    .PARAMETER ChunkSizeHours
        Maximum size of each time chunk in hours (1-168). Defaults to 72 hours.
        By default, adaptive chunking may reduce this value based on the requested range
        to improve throughput and avoid oversized identity timeline windows.

    .PARAMETER DisableAdaptiveChunking
        Disables adaptive chunk sizing and forces fixed-size chunks based on ChunkSizeHours.

    .PARAMETER RequestTimeoutSeconds
        Timeout in seconds for individual HTTP requests (10-120). Defaults to 30.
        If a single API call takes longer than this, it will timeout and retry.

    .PARAMETER TempPath
        Optional. The directory to store temporary NDJSON chunk files. Defaults to a temp folder.
        Accepts the OutputPath alias for backwards compatibility.

    .PARAMETER KeepTempFiles
        If specified, keeps the temporary chunk files after streaming completes.

    .PARAMETER ExportPath
        Optional. Export results directly to a JSON file at the specified path.

    .EXAMPLE
        Get-XdrIdentityUserTimeline -Upn "user@domain.com"

        Retrieves the last day of timeline events for the specified user.

    .EXAMPLE
        Get-XdrIdentityUserTimeline -AadId "a2307c5a-76df-4513-b575-0537842c1d8b" -LastNDays 7

        Retrieves 7 days of timeline events.

    .EXAMPLE
        Get-XdrIdentityUser -Upn "user@domain.com" | Get-XdrIdentityUserTimeline -LastNDays 30

        Retrieves user identity and pipes to timeline cmdlet for 30 days of events.

    .EXAMPLE
        Get-XdrIdentityUserTimeline -Upn "user@domain.com" -LastNDays 7 -IncludeSentinelEvents

        Retrieves timeline events including Sentinel UEBA anomalies.

    .EXAMPLE
        Get-XdrIdentityUserTimeline -Upn "user@domain.com" -LastNDays 7 -ListEventTypes

        Lists available event types for filtering for the specified user and time range.

    .EXAMPLE
        Get-XdrIdentityUserTimeline -LastNDays 7 -ListEventTypes

        Requests event types without a user selector. The endpoint may return an empty result.

    .EXAMPLE
        Get-XdrIdentityUserTimeline -Upn "user@domain.com" -LastNDays 7 -ListEventTypes | Select-Object -ExpandProperty EventType

        Returns only event type names for automation or downstream filtering.

    .EXAMPLE
        Get-XdrIdentityUserTimeline -Upn "user@domain.com" -LastNDays 90 -ExportPath "C:\Reports\user_timeline.json"

        Retrieves 90 days of timeline events and exports to JSON file.

    .OUTPUTS
        PSCustomObject
        Streams XdrIdentityUserTimelineEvent objects (or EventType descriptors when -ListEventTypes is specified).

    .NOTES
        The identity timeline API uses Unix timestamps in seconds (not milliseconds).
        Requires PowerShell 7.1 or later at runtime.
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding(DefaultParameterSetName = 'ListEventTypesDateRange')]
    param (
        [Parameter(Mandatory, ParameterSetName = 'ByAadIdDateRange')]
        [Parameter(Mandatory, ParameterSetName = 'ByAadIdLastNDays')]
        [Alias('aad', 'ObjectId')]
        [string]$AadId,

        [Parameter(Mandatory, ParameterSetName = 'ByUpnDateRange')]
        [Parameter(Mandatory, ParameterSetName = 'ByUpnLastNDays')]
        [Alias('UserPrincipalName', 'Email')]
        [string]$Upn,

        [Parameter(Mandatory, ParameterSetName = 'BySidDateRange')]
        [Parameter(Mandatory, ParameterSetName = 'BySidLastNDays')]
        [string]$Sid,

        [Parameter(Mandatory, ParameterSetName = 'ByRadiusUserIdDateRange')]
        [Parameter(Mandatory, ParameterSetName = 'ByRadiusUserIdLastNDays')]
        [string]$RadiusUserId,

        [Parameter(Mandatory, ValueFromPipeline, ParameterSetName = 'ByInputObjectDateRange')]
        [Parameter(Mandatory, ValueFromPipeline, ParameterSetName = 'ByInputObjectLastNDays')]
        [PSObject]$InputObject,

        [Parameter(ParameterSetName = 'ByAadIdDateRange')]
        [Parameter(ParameterSetName = 'ByUpnDateRange')]
        [Parameter(ParameterSetName = 'BySidDateRange')]
        [Parameter(ParameterSetName = 'ByRadiusUserIdDateRange')]
        [Parameter(ParameterSetName = 'ByInputObjectDateRange')]
        [Parameter(ParameterSetName = 'ListEventTypesDateRange')]
        [datetime]$FromDate = ([datetime]::UtcNow.AddDays(-1)),

        [Parameter(ParameterSetName = 'ByAadIdDateRange')]
        [Parameter(ParameterSetName = 'ByUpnDateRange')]
        [Parameter(ParameterSetName = 'BySidDateRange')]
        [Parameter(ParameterSetName = 'ByRadiusUserIdDateRange')]
        [Parameter(ParameterSetName = 'ByInputObjectDateRange')]
        [Parameter(ParameterSetName = 'ListEventTypesDateRange')]
        [datetime]$ToDate = ([datetime]::UtcNow),

        [Parameter(Mandatory, ParameterSetName = 'ByAadIdLastNDays')]
        [Parameter(Mandatory, ParameterSetName = 'ByUpnLastNDays')]
        [Parameter(Mandatory, ParameterSetName = 'BySidLastNDays')]
        [Parameter(Mandatory, ParameterSetName = 'ByRadiusUserIdLastNDays')]
        [Parameter(Mandatory, ParameterSetName = 'ByInputObjectLastNDays')]
        [Parameter(Mandatory, ParameterSetName = 'ListEventTypesLastNDays')]
        [ValidateRange(1, 180)]
        [int]$LastNDays,

        [Parameter()]
        [string[]]$EventType,

        [Parameter(ParameterSetName = 'ByAadIdDateRange')]
        [Parameter(ParameterSetName = 'ByAadIdLastNDays')]
        [Parameter(ParameterSetName = 'ByUpnDateRange')]
        [Parameter(ParameterSetName = 'ByUpnLastNDays')]
        [Parameter(ParameterSetName = 'BySidDateRange')]
        [Parameter(ParameterSetName = 'BySidLastNDays')]
        [Parameter(ParameterSetName = 'ByRadiusUserIdDateRange')]
        [Parameter(ParameterSetName = 'ByRadiusUserIdLastNDays')]
        [Parameter(ParameterSetName = 'ByInputObjectDateRange')]
        [Parameter(ParameterSetName = 'ByInputObjectLastNDays')]
        [Parameter(Mandatory, ParameterSetName = 'ListEventTypesDateRange')]
        [Parameter(Mandatory, ParameterSetName = 'ListEventTypesLastNDays')]
        [switch]$ListEventTypes,

        [Parameter()]
        [ValidateRange(1, 1000)]
        [int]$PageSize = 1000,

        [Parameter()]
        [switch]$IncludeSentinelEvents,

        [Parameter()]
        [ValidateRange(1, 64)]
        [int]$ThrottleLimit = 32,

        [Parameter()]
        [ValidateRange(60, 86400)]
        [int]$TimeoutSeconds = 3600,

        [Parameter()]
        [ValidateRange(1, 50)]
        [int]$MaxRetries = 3,

        [Parameter()]
        [ValidateRange(1, 300)]
        [int]$RetryDelaySeconds = 5,

        [Parameter()]
        [ValidateRange(1, 168)]
        [int]$ChunkSizeHours = 72,

        [Parameter()]
        [switch]$DisableAdaptiveChunking,

        [Parameter()]
        [ValidateRange(10, 120)]
        [int]$RequestTimeoutSeconds = 30,

        [Parameter()]
        [Alias('OutputPath')]
        [string]$TempPath,

        [Parameter()]
        [switch]$KeepTempFiles,

        [Parameter()]
        [string]$ExportPath
    )

    begin {
        if ($PSVersionTable.PSVersion -lt [version]'7.1') {
            throw 'Get-XdrIdentityUserTimeline requires PowerShell 7.1 or later.'
        }
        $resolvedExportPath = $null
        if (-not [string]::IsNullOrWhiteSpace($ExportPath)) {
            $provider = $null
            $drive = $null
            $resolvedExportPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ExportPath, [ref]$provider, [ref]$drive)
            if ($provider.Name -ne 'FileSystem' -or [System.IO.Directory]::Exists($resolvedExportPath) -or
                -not [System.IO.Directory]::Exists([System.IO.Path]::GetDirectoryName($resolvedExportPath))) {
                throw 'ExportPath must designate a file in an existing filesystem directory.'
            }
        }
        $baseTempPath = Join-Path ([System.IO.Path]::GetTempPath()) 'XdrIdentityTimeline'
        if (-not [string]::IsNullOrWhiteSpace($TempPath)) {
            $provider = $null
            $drive = $null
            $baseTempPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TempPath, [ref]$provider, [ref]$drive)
            if ($provider.Name -ne 'FileSystem' -or -not [System.IO.Directory]::Exists($baseTempPath)) {
                throw 'TempPath must designate an existing filesystem directory.'
            }
        }
        Update-XdrConnectionSettings

        $UnixEpoch = [datetime]'1970-01-01T00:00:00Z'
        $StallTimeoutSeconds = 120
        $RecentProgressSeconds = 30
        $mdiHeaders = Get-XdrIdentityHeaders
        $xdrBaseUrl = Get-XdrPortalBaseUrl
    }

    process {
        # Compute date range in UTC to prevent DST drift on 180-day spans.
        if ($PSCmdlet.ParameterSetName -like '*LastNDays') {
            $rangeEnd = [datetime]::UtcNow
            $rangeStart = $rangeEnd.AddDays(-$LastNDays)
        } else {
            $rangeEnd = $ToDate.ToUniversalTime()
            $rangeStart = $FromDate.ToUniversalTime()
        }

        if ($rangeStart -ge $rangeEnd) {
            $PSCmdlet.ThrowTerminatingError(
                [System.Management.Automation.ErrorRecord]::new(
                    [System.ArgumentException]::new('FromDate must be before ToDate.'),
                    'InvalidTimeRange',
                    [System.Management.Automation.ErrorCategory]::InvalidArgument,
                    $null
                )
            )
        }

        if (($rangeEnd - $rangeStart).TotalDays -gt 180) {
            $PSCmdlet.ThrowTerminatingError(
                [System.Management.Automation.ErrorRecord]::new(
                    [System.ArgumentException]::new('The time range between FromDate and ToDate cannot exceed 180 days.'),
                    'TimeRangeExceeded',
                    [System.Management.Automation.ErrorCategory]::InvalidArgument,
                    $null
                )
            )
        }

        $paramSetName = $PSCmdlet.ParameterSetName
        $isGlobalListEventTypes = $paramSetName -like 'ListEventTypes*'
        $resolvedUser = $null
        $userIdentifiers = $null
        $userDisplayName = 'AllUsers'

        if (-not $isGlobalListEventTypes) {
            $selectorName = if ($paramSetName -like 'ByInputObject*') {
                'InputObject'
            } elseif ($paramSetName -like 'ByAadId*') {
                'AadId'
            } elseif ($paramSetName -like 'ByUpn*') {
                'Upn'
            } elseif ($paramSetName -like 'BySid*') {
                'Sid'
            } elseif ($paramSetName -like 'ByRadiusUserId*') {
                'RadiusUserId'
            } else {
                $PSCmdlet.ThrowTerminatingError(
                    [System.Management.Automation.ErrorRecord]::new(
                        [System.InvalidOperationException]::new("Unrecognized parameter set: $paramSetName"),
                        'InvalidParameterSet',
                        [System.Management.Automation.ErrorCategory]::InvalidOperation,
                        $paramSetName
                    )
                )
            }
            $selectorValue = switch ($selectorName) {
                'InputObject' { $InputObject }
                'AadId' { $AadId }
                'Upn' { $Upn }
                'Sid' { $Sid }
                'RadiusUserId' { $RadiusUserId }
            }
            $resolvedIdentity = Resolve-XdrIdentityTimelineUser -SelectorName $selectorName -SelectorValue $selectorValue
            $resolvedUser = $resolvedIdentity.ResolvedUser
            $userIdentifiers = $resolvedIdentity.UserIdentifiers
            $userDisplayName = $resolvedIdentity.DisplayName
        }

        if ($ListEventTypes) {
            $filterOptionsUri = "$xdrBaseUrl/apiproxy/mdi/identity/userapiservice/timeline/FilterOptions/mtp"
            $fromUnix = [long][math]::Floor(($rangeStart - $UnixEpoch).TotalSeconds)
            $toUnix = [long][math]::Floor(($rangeEnd - $UnixEpoch).TotalSeconds)

            $filterBody = @{
                filterNames        = @('Type')
                filters            = @{
                    Timeframe = @{
                        between = @($fromUnix, $toUnix)
                    }
                }
                hasMultipleFilters = $false
                userIdentifiers    = if ($null -ne $userIdentifiers -and $userIdentifiers.Count -gt 0) { $userIdentifiers } else { @{} }
            }

            # Keep terminating transport errors out of the caller's pipeline and ErrorVariable.
            $filterRequest = {
                try {
                    $response = Invoke-XdrPortalRequest `
                        -Uri $filterOptionsUri `
                        -Method Post `
                        -Body ($filterBody | ConvertTo-Json -Depth 10) `
                        -WebSession $script:session `
                        -Headers $mdiHeaders `
                        -ErrorAction Stop
                    @{ Succeeded = $true; Response = $response }
                } catch {
                    @{ Succeeded = $false }
                }
            }.InvokeReturnAsIs()

            if ($filterRequest.Succeeded) {
                $filterResponse = $filterRequest.Response
                $scopeLabel = if ($isGlobalListEventTypes) { 'Global' } else { 'User' }
                if ($isGlobalListEventTypes) {
                    Write-Information 'Available global event types for the selected time range:' -InformationAction Continue
                } else {
                    Write-Information "Available event types for user '$userDisplayName':" -InformationAction Continue
                }

                $eventTypeResults = @()
                if ($null -ne $filterResponse.data -and $filterResponse.data.Count -gt 0) {
                    $eventTypeResults = @(
                        $filterResponse.data |
                            Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_.Type) } |
                            ForEach-Object {
                                [PSCustomObject]@{
                                    EventType = [string]$_.Type
                                    Scope     = $scopeLabel
                                    User      = if ($isGlobalListEventTypes) { $null } else { $userDisplayName }
                                }
                            } |
                            Sort-Object EventType -Unique
                    )
                }

                if ($eventTypeResults.Count -eq 0) {
                    if ($isGlobalListEventTypes) {
                        Write-Information 'No event types found for this time range.' -InformationAction Continue
                    } else {
                        Write-Information 'No event types found for this user and time range.' -InformationAction Continue
                    }
                    return
                }

                foreach ($item in $eventTypeResults) {
                    $item
                }
                return
            } else {
                Write-Error -Exception ([System.InvalidOperationException]::new('Failed to retrieve identity timeline filter options.')) `
                    -ErrorId 'XdrIdentityTimelineFilterOptionsFailed' -Category ConnectionError
                return
            }
        }

        $safeFolderName = ($userDisplayName -replace '[\\/:*?"<>|\x00-\x1F]', '_').Trim().TrimEnd('.')
        if ([string]::IsNullOrEmpty($safeFolderName) -or $safeFolderName -eq '.' -or $safeFolderName -eq '..') {
            $safeFolderName = 'user'
        }
        if ($safeFolderName.Length -gt 80) {
            $safeFolderName = $safeFolderName.Substring(0, 80).TrimEnd('.', ' ')
            if ([string]::IsNullOrEmpty($safeFolderName)) { $safeFolderName = 'user' }
        }
        $userTempPath = Join-Path $baseTempPath $safeFolderName
        $runId = [guid]::NewGuid().ToString('N').Substring(0, 8)
        $runTempPath = Join-Path $userTempPath $runId
        $exportPartial = $null
        $exportContext = $null
        $exportWriter = $null
        $collectionStarted = $false
        try {
            New-Item -Path $runTempPath -ItemType Directory -Force -ErrorAction Stop | Out-Null
            Write-Verbose "Temporary files will be stored in: $runTempPath"

            # Plan disjoint half-open [FromDate, ToDate) chunks ordered newest-first.
            $totalTimespan = $rangeEnd - $rangeStart
            $totalDays = $totalTimespan.TotalDays
            $configuredChunkHours = [int]$ChunkSizeHours
            $chunkHours = $configuredChunkHours
            $adaptiveChunkingApplied = $false
            if (-not $DisableAdaptiveChunking) {
                $rangeMaxChunkHours = if ($totalDays -le 30) { 72 } else { 48 }
                $adaptiveChunkHours = [int][math]::Min($configuredChunkHours, $rangeMaxChunkHours)
                if ($adaptiveChunkHours -lt $chunkHours) {
                    $chunkHours = $adaptiveChunkHours
                    $adaptiveChunkingApplied = $true
                }
            }

            $dateChunks = [System.Collections.Generic.List[object]]::new()
            $cursorEnd = $rangeEnd
            $chunkIndex = 0
            while ($cursorEnd -gt $rangeStart) {
                $cursorStart = $cursorEnd.AddHours(-$chunkHours)
                if ($cursorStart -lt $rangeStart) { $cursorStart = $rangeStart }
                $dateChunks.Add([PSCustomObject]@{
                    Index    = $chunkIndex
                    FromDate = $cursorStart
                    ToDate   = $cursorEnd
                    Attempt  = 0
                    FileName = ('chunk_{0:D4}_{1:yyyyMMddTHHmmssfffZ}_{2:yyyyMMddTHHmmssfffZ}.ndjson' -f $chunkIndex, $cursorStart, $cursorEnd)
                })
                $chunkIndex++
                $cursorEnd = $cursorStart
            }

            $chunkModeLabel = if ($adaptiveChunkingApplied) { 'adaptive' } else { 'fixed' }
            Write-Information "Split $([math]::Round($totalDays, 1)) days into $($dateChunks.Count) chunks ($chunkHours hours each, $chunkModeLabel)" -InformationAction Continue

            $cookieData = @(
                foreach ($cookie in $script:session.Cookies.GetCookies([uri]$xdrBaseUrl)) {
                    [PSCustomObject]@{
                        Name   = $cookie.Name
                        Value  = $cookie.Value
                        Domain = $cookie.Domain
                        Path   = $cookie.Path
                    }
                }
            )
            $headersData = @{}
            foreach ($key in $mdiHeaders.Keys) {
                $headersData[$key] = $mdiHeaders[$key]
            }

            $effectiveThrottle = [math]::Min($ThrottleLimit, [math]::Max(1, $dateChunks.Count))
            $maxChunkRestarts = if ($MaxRetries -gt 1) { 1 } else { 0 }
            $operationStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
            $sharedHttpClient = $null
            $runCts = $null
            $runspacePool = $null
            $activeJobs = [System.Collections.Generic.List[object]]::new()
            $downloadError = $null
            try {
                $sharedHttpClient = New-XdrTimelineHttpClient -CookieData $cookieData
                $runCts = [System.Threading.CancellationTokenSource]::new()
                $runCts.CancelAfter([timespan]::FromSeconds($TimeoutSeconds))

                $sharedParameters = @{
                    BaseUrl                       = $xdrBaseUrl
                    UserIdentifiers               = $userIdentifiers
                    PageSize                      = $PageSize
                    MaxRetries                    = $MaxRetries
                    RetryDelaySeconds             = [double]$RetryDelaySeconds
                    MaxBackoffSeconds             = 300.0
                    RequestTimeoutSeconds         = $RequestTimeoutSeconds
                    PartsPath                     = $runTempPath
                    CookieData                    = $cookieData
                    HeadersData                   = $headersData
                    HttpClient                    = $sharedHttpClient
                    CancellationToken             = $runCts.Token
                    EventType                     = if ($PSBoundParameters.ContainsKey('EventType')) { $EventType } else { $null }
                    StrictErrorsObject            = $false
                    AllowPageSizeWideningAndProbe = $true
                }

                $workerScriptText = (New-XdrIdentityTimelineExportWorker).ToString()
                $statusMap = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
                $chunkQueue = [System.Collections.Generic.Queue[object]]::new()
                foreach ($plannedChunk in $dateChunks) { $chunkQueue.Enqueue($plannedChunk) }
                $runspacePool = New-XdrTimelineRunspacePool -ThrottleLimit $effectiveThrottle -FunctionNames @(Get-XdrIdentityTimelineWorkerFunctionName)
                $completedByIndex = @{}
                $failureResults = [System.Collections.Generic.List[object]]::new()
                $stopScheduling = $false
                $timedOut = $false
                $stalled = $false
                $totalChunks = $dateChunks.Count

                $startChunkJob = {
                    param($ChunkToRun)
                    $ps = [powershell]::Create()
                    $ps.RunspacePool = $runspacePool
                    [void]$ps.AddScript($workerScriptText)
                    [void]$ps.AddParameter('chunk', $ChunkToRun)
                    [void]$ps.AddParameter('sharedParameters', $sharedParameters)
                    [void]$ps.AddParameter('statusMap', $statusMap)
                    [PSCustomObject]@{ PowerShell = $ps; Handle = $ps.BeginInvoke(); Chunk = $ChunkToRun }
                }

                Write-Progress -Activity "Retrieving User Timeline for $userDisplayName" -Status 'Processing chunks...' -PercentComplete 0 -Id 1
                $runspacePool.Open()
                $collectionStarted = $true
                $lastProgressStopwatch = [System.Diagnostics.Stopwatch]::StartNew()

                while ($chunkQueue.Count -gt 0 -and $activeJobs.Count -lt $effectiveThrottle) {
                    $activeJobs.Add((& $startChunkJob $chunkQueue.Dequeue()))
                }

                while ($activeJobs.Count -gt 0) {
                    if ($runCts.IsCancellationRequested) {
                        if (-not $stopScheduling) {
                            $timedOut = $true
                            Write-Warning "Operation timed out after $TimeoutSeconds seconds. Stopping active requests..."
                        }
                        break
                    }

                    $completedJobs = @($activeJobs | Where-Object { $_.Handle.IsCompleted })
                    foreach ($job in $completedJobs) {
                        try {
                            $jobOutput = @($job.PowerShell.EndInvoke($job.Handle))
                            $result = $jobOutput | Select-Object -Last 1
                            if (-not $result) { throw "Chunk $($job.Chunk.Index) returned no result." }
                        } catch {
                            $result = [PSCustomObject]@{
                                Success        = $false
                                ChunkIndex     = [int]$job.Chunk.Index
                                EventCount     = 0L
                                PageCount      = 0
                                FileBytes      = 0L
                                FileSha256     = $null
                                ElapsedSeconds = 0.0
                                Error          = $_.Exception.Message
                                FailureClass   = 'WorkerFailure'
                            }
                        } finally {
                            $job.PowerShell.Dispose()
                            [void]$activeJobs.Remove($job)
                        }

                        if ($result.Success) {
                            $completedByIndex[[int]$result.ChunkIndex] = $result
                            $lastProgressStopwatch.Restart()
                        } elseif (-not $stopScheduling -and
                            [string]$result.FailureClass -in @('PartialResponse', 'TransientHttp', 'Transport') -and
                            [int]$job.Chunk.Attempt -lt $maxChunkRestarts) {
                            $job.Chunk.Attempt = [int]$job.Chunk.Attempt + 1
                            $chunkQueue.Enqueue($job.Chunk)
                            $lastProgressStopwatch.Restart()
                        } else {
                            $failureResults.Add($result)
                            $stopScheduling = $true
                            if ([string]$result.FailureClass -eq 'Authentication' -and -not $runCts.IsCancellationRequested) {
                                $runCts.Cancel()
                                $sharedHttpClient.CancelPendingRequests()
                            }
                        }

                        while (-not $stopScheduling -and $chunkQueue.Count -gt 0 -and $activeJobs.Count -lt $effectiveThrottle) {
                            $activeJobs.Add((& $startChunkJob $chunkQueue.Dequeue()))
                        }
                    }

                    if (Test-XdrTimelineRecentWorkerProgress -Status $statusMap.Values -UtcNow ([datetime]::UtcNow) -RecentProgressSeconds $RecentProgressSeconds) {
                        $lastProgressStopwatch.Restart()
                    } elseif (-not $stopScheduling -and $lastProgressStopwatch.Elapsed.TotalSeconds -gt $StallTimeoutSeconds -and $completedByIndex.Count -lt $totalChunks) {
                        $stalled = $true
                        $stopScheduling = $true
                        if (-not $runCts.IsCancellationRequested) { $runCts.Cancel() }
                        $sharedHttpClient.CancelPendingRequests()
                        Write-Warning "No progress for $StallTimeoutSeconds seconds. Stopping active requests..."
                        break
                    }

                    $percent = [math]::Min(99, [math]::Round(($completedByIndex.Count / [math]::Max(1, $totalChunks)) * 100))
                    Write-Progress -Activity "Retrieving User Timeline for $userDisplayName" -Status "Downloaded $($completedByIndex.Count) of $totalChunks chunks" -PercentComplete $percent -Id 1

                    if ($completedJobs.Count -eq 0) {
                        Start-Sleep -Milliseconds 100
                    }
                }
            } catch {
                $downloadError = $_
            } finally {
                if ($null -ne $runCts -and -not $runCts.IsCancellationRequested) { $runCts.Cancel() }
                if ($null -ne $sharedHttpClient) { $sharedHttpClient.CancelPendingRequests() }
                foreach ($job in @($activeJobs)) {
                    try { $job.PowerShell.Stop() } catch { Write-Verbose "Could not stop chunk $($job.Chunk.Index): $_" }
                    $job.PowerShell.Dispose()
                }
                $activeJobs.Clear()
                if ($null -ne $runspacePool) {
                    $runspacePool.Dispose()
                }
                if ($null -ne $runCts) { $runCts.Dispose() }
                if ($null -ne $sharedHttpClient) { $sharedHttpClient.Dispose() }
                Write-Progress -Activity "Retrieving User Timeline for $userDisplayName" -Completed -Id 1
            }

            $readyToEmit = $false
            $sentinelCursor = 0
            $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
            $orderedParts = @()
            $sortedSentinel = @()

            try {
                if ($null -ne $downloadError) {
                    throw $downloadError.Exception
                }
                if ($timedOut) {
                    throw "Identity timeline retrieval timed out after $TimeoutSeconds seconds."
                }
                if ($stalled) {
                    throw "Identity timeline retrieval stalled with no progress for $StallTimeoutSeconds seconds."
                }
                if ($failureResults.Count -gt 0) {
                    Write-Warning "Some chunks failed to retrieve: $($failureResults.Count) failures"
                    foreach ($fail in $failureResults) {
                        Write-Warning "  Chunk $($fail.ChunkIndex): $($fail.Error)"
                    }
                    throw "Identity timeline retrieval failed for $($failureResults.Count) chunk(s)."
                }
                if ($completedByIndex.Count -ne $totalChunks) {
                    throw 'Identity timeline retrieval ended before all planned chunks completed.'
                }

                $orderedParts = @(
                    for ($i = 0; $i -lt $totalChunks; $i++) {
                        $completedByIndex[$i]
                    }
                )

                # Optional Sentinel UEBA anomalies (small list; merged by descending timestamp).
                $sentinelEvents = [System.Collections.Generic.List[object]]::new()
                $sentinelKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                if ($IncludeSentinelEvents -and $null -ne $resolvedUser.ids -and $resolvedUser.ids.armId) {
                    Write-Verbose 'Fetching Sentinel UEBA anomaly events...'
                    $armId = [string]$resolvedUser.ids.armId
                    if ($armId -match '/subscriptions/([^/]+)/resourceGroups/([^/]+)/providers/Microsoft.OperationalInsights/workspaces/([^/]+)/providers/Microsoft.SecurityInsights/entities/([^/]+)') {
                        $sentinelUri = "$xdrBaseUrl/apiproxy/arm/subscriptions/$($Matches[1])/resourceGroups/$($Matches[2])/providers/Microsoft.OperationalInsights/workspaces/$($Matches[3])/providers/Microsoft.SecurityInsights/entities/$($Matches[4])/gettimeline?api-version=2022-10-01-preview"
                        $sentinelBody = @{
                            kinds          = @('Anomaly')
                            startTime      = $rangeStart.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                            endTime        = $rangeEnd.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                            numberOfBucket = 6
                        }
                        try {
                            $sentinelJsonOptions = [System.Text.Json.JsonDocumentOptions]::new()
                            $sentinelJsonOptions.MaxDepth = 100
                            $volatileProperties = [System.Collections.Generic.HashSet[string]]::new(
                                [string[]]@('Id', 'RowNumber', 'Description'),
                                [System.StringComparer]::Ordinal
                            )
                            $sentinelResponse = Invoke-XdrPortalRequest `
                                -Uri $sentinelUri `
                                -Method Post `
                                -Body ($sentinelBody | ConvertTo-Json -Depth 10) `
                                -WebSession $script:session `
                                -Headers $mdiHeaders `
                                -ErrorAction Stop
                            if ($sentinelResponse.value -and $sentinelResponse.value.Count -gt 0) {
                                foreach ($anomaly in $sentinelResponse.value) {
                                    $tsRaw = $null
                                    foreach ($field in 'Timestamp', 'ActionTimeIsoString', 'TimeGenerated') {
                                        if ($anomaly.PSObject.Properties[$field] -and -not [string]::IsNullOrWhiteSpace([string]$anomaly.$field)) {
                                            $tsRaw = $anomaly.$field
                                            break
                                        }
                                    }
                                    $parsedTs = [datetimeoffset]::MinValue
                                    $tsUtc = if ($tsRaw -is [datetime]) {
                                        if ($tsRaw.Kind -eq [DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($tsRaw, [DateTimeKind]::Utc) } else { $tsRaw.ToUniversalTime() }
                                    } elseif ($tsRaw -is [datetimeoffset]) {
                                        $tsRaw.UtcDateTime
                                    } elseif ($null -ne $tsRaw -and [datetimeoffset]::TryParse([string]$tsRaw, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsedTs)) {
                                        $parsedTs.UtcDateTime
                                    } else {
                                        $null
                                    }
                                    if ($null -eq $tsUtc -or $tsUtc -lt $rangeStart -or $tsUtc -ge $rangeEnd) {
                                        continue
                                    }
                                    $anomalyJson = [System.Text.Json.JsonDocument]::Parse(
                                        (ConvertTo-Json -InputObject $anomaly -Depth 100 -Compress -ErrorAction Stop -WarningAction Stop),
                                        $sentinelJsonOptions
                                    )
                                    try {
                                        $anomalyKey = Get-XdrIdentityTimelineStableKey -Element $anomalyJson.RootElement `
                                            -TimestampUtc $tsUtc -VolatileProperties $volatileProperties
                                    } finally {
                                        $anomalyJson.Dispose()
                                    }
                                    if (-not $sentinelKeys.Add($anomalyKey)) { continue }
                                    $anomaly.PSObject.TypeNames.Insert(0, 'XdrIdentityUserTimelineEvent')
                                    $anomaly | Add-Member -NotePropertyName 'SourceTable' -NotePropertyValue 'SentinelAnomaly' -Force
                                    $sentinelEvents.Add([PSCustomObject]@{ Event = $anomaly; TimestampUtc = $tsUtc })
                                }
                            }
                        } catch {
                            Write-Warning "Failed to retrieve Sentinel events: $($_.Exception.Message)"
                            Write-Verbose "Full error: $($_.Exception.ToString())"
                        }
                    } else {
                        Write-Verbose "Could not parse armId for Sentinel API call: $armId"
                    }
                } elseif ($IncludeSentinelEvents) {
                    Write-Verbose 'User does not have an armId (Sentinel entity ID). Sentinel events cannot be retrieved.'
                }

                $sortedSentinel = @($sentinelEvents | Sort-Object TimestampUtc -Descending -Stable)
                $totalEvents = [long](($orderedParts | ForEach-Object { [long]$_.EventCount } | Measure-Object -Sum).Sum) + $sortedSentinel.Count
                $totalBytes = [long](($orderedParts | ForEach-Object { [long]$_.FileBytes } | Measure-Object -Sum).Sum)
                $totalElapsed = [double](($orderedParts | ForEach-Object { [double]$_.ElapsedSeconds } | Measure-Object -Sum).Sum)
                $operationStopwatch.Stop()
                $wallClockSeconds = $operationStopwatch.Elapsed.TotalSeconds
                $totalSizeMB = [math]::Round($totalBytes / 1MB, 1)
                $effectiveRate = if ($wallClockSeconds -gt 0) { [math]::Round($totalEvents / $wallClockSeconds, 1) } else { 0 }

                Write-Information '=== Summary ===' -InformationAction Continue
                Write-Information "Total chunks: $totalChunks | Total events: $totalEvents | Total size: $totalSizeMB MB" -InformationAction Continue
                Write-Information "Cumulative download time: $([math]::Round($totalElapsed, 2))s | Wall-clock time: $([math]::Round($wallClockSeconds, 2))s | Effective rate: $effectiveRate events/sec" -InformationAction Continue

                $readyToEmit = $true
            } catch {
                $readyToEmit = $false
                Write-Verbose "Full error: $($_.Exception.ToString())"
                Write-Error -Exception $_.Exception -Message "Failed to retrieve user timeline: $($_.Exception.Message)"
            }

            if ($readyToEmit) {
                if ($null -ne $resolvedExportPath) {
                    $exportPartial = Join-Path ([System.IO.Path]::GetDirectoryName($resolvedExportPath)) "$([guid]::NewGuid()).partial"
                    $exportContext = Open-XdrTimelinePrivatePartialFile -PartialPath $exportPartial
                    $exportWriter = [System.IO.StreamWriter]::new($exportContext.CryptoStream, [System.Text.UTF8Encoding]::new($false), 64KB, $true)
                    $exportWriter.Write('[')
                }
                $separator = ''
                & {
                    foreach ($part in $orderedParts) {
                        $verifiedChunk = Read-XdrTimelineVerifiedChunk `
                            -FilePath ([string]$part.FilePath) `
                            -ExpectedSha256 ([string]$part.FileSha256) `
                            -ExpectedEventCount ([long]$part.EventCount) `
                            -MaxDepth 100

                        foreach ($timelineEvent in $verifiedChunk.Events) {
                            $timelineEvent.PSObject.TypeNames.Insert(0, 'XdrIdentityUserTimelineEvent')
                            $sourceTableProperty = $timelineEvent.PSObject.Properties['SourceTable']
                            if ($null -eq $sourceTableProperty -or $null -eq $sourceTableProperty.Value -or
                                ($sourceTableProperty.Value -is [string] -and $sourceTableProperty.Value.Length -eq 0)) {
                                $timelineEvent | Add-Member -NotePropertyName 'SourceTable' -NotePropertyValue 'MDI' -Force
                            }

                            if ($sentinelCursor -lt $sortedSentinel.Count) {
                                $tsVal = $timelineEvent.Timestamp
                                $parsedVal = [datetimeoffset]::MinValue
                                $evUtc = if ($tsVal -is [datetime]) {
                                    if ($tsVal.Kind -eq [DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($tsVal, [DateTimeKind]::Utc) } else { $tsVal.ToUniversalTime() }
                                } elseif ($tsVal -is [datetimeoffset]) {
                                    $tsVal.UtcDateTime
                                } elseif ([datetimeoffset]::TryParse([string]$tsVal, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsedVal)) {
                                    $parsedVal.UtcDateTime
                                } else {
                                    [datetime]::MinValue
                                }
                                while ($sentinelCursor -lt $sortedSentinel.Count -and $sortedSentinel[$sentinelCursor].TimestampUtc -ge $evUtc) {
                                    $sortedSentinel[$sentinelCursor].Event
                                    $sentinelCursor++
                                }
                            }

                            $timelineEvent
                        }
                    }

                    while ($sentinelCursor -lt $sortedSentinel.Count) {
                        $sortedSentinel[$sentinelCursor].Event
                        $sentinelCursor++
                    }
                } | ForEach-Object {
                    if ($null -ne $exportWriter) {
                        $eventJson = ConvertTo-Json -InputObject $_ -Depth 100 -Compress -ErrorAction Stop -WarningAction Stop
                        $exportWriter.Write($separator)
                        $exportWriter.Write($eventJson)
                        $separator = ','
                    }
                    $_
                }

                if ($null -ne $exportWriter) {
                    $exportWriter.Write(']')
                    $exportWriter.Dispose()
                    $exportWriter = $null
                    $exportDigest = Close-XdrTimelinePrivatePartialFile -WriterContext $exportContext -Finalize
                    $exportContext = $null
                    if (-not (Test-XdrTimelineRegularSidecar -FilePath $exportPartial)) {
                        throw 'The timeline JSON partial disappeared before publication.'
                    }
                    $exportReadStream = [System.IO.File]::OpenRead($exportPartial)
                    try {
                        if ($exportReadStream.Length -ne $exportDigest.FileBytes -or
                            (Get-FileHash -InputStream $exportReadStream -Algorithm SHA256 -ErrorAction Stop).Hash -ne $exportDigest.FileSha256) {
                            throw 'The timeline JSON partial failed integrity verification before publication.'
                        }
                    } finally {
                        $exportReadStream.Dispose()
                    }
                    [System.IO.File]::Move($exportPartial, $resolvedExportPath, $true)
                    Write-Information "Exported $totalEvents events to $resolvedExportPath" -InformationAction Continue
                }
            }
        } finally {
            try {
                if ($null -ne $exportWriter) { $exportWriter.Dispose() }
            } finally {
                try {
                    if ($null -ne $exportContext) { Close-XdrTimelinePrivatePartialFile -WriterContext $exportContext }
                    if ($null -ne $exportPartial) {
                        try { [System.IO.File]::Delete($exportPartial) }
                        catch [System.IO.IOException], [System.UnauthorizedAccessException] { Write-Verbose $_.Exception.Message }
                    }
                } finally {
                    if ($KeepTempFiles -and $collectionStarted) {
                        Write-Information "Temporary files preserved in: $runTempPath" -InformationAction Continue
                    } else {
                        Remove-Item -LiteralPath $runTempPath -Recurse -Force -ErrorAction SilentlyContinue
                        try { [System.IO.Directory]::Delete($userTempPath, $false) }
                        catch [System.IO.IOException], [System.IO.DirectoryNotFoundException], [System.UnauthorizedAccessException] { Write-Verbose $_.Exception.Message }
                        if ([string]::IsNullOrWhiteSpace($TempPath)) {
                            try { [System.IO.Directory]::Delete($baseTempPath, $false) }
                            catch [System.IO.IOException], [System.IO.DirectoryNotFoundException], [System.UnauthorizedAccessException] { Write-Verbose $_.Exception.Message }
                        }
                    }
                }
            }
        }
    }
}
