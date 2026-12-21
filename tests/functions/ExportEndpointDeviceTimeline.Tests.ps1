$helperPath = Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1'
. $helperPath

Describe 'Export-XdrEndpointDeviceTimeline' -Tag 'Functions', 'Endpoint', 'Timeline' {
    BeforeAll {
        $script:module = Get-Module -Name XDRInternals
        if (-not $script:module) {
            $script:module = Import-Module (Join-Path $PSScriptRoot '..\..\XDRInternals\XDRInternals.psd1') -PassThru -Force
        }
        $script:validDeviceId = '0123456789abcdef0123456789abcdef01234567'
    }

    Context 'Exact-tick boundary recovery and protocol hardening (real loopback HTTP)' {
        BeforeAll {
            function Start-TimelineLoopbackServer {
                param(
                    [Parameter(Mandatory)]
                    [scriptblock]$Handler
                )

                $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
                $listener.Start()
                $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
                $listener.Stop()

                $httpListener = [System.Net.HttpListener]::new()
                $prefix = "http://127.0.0.1:$port/"
                $httpListener.Prefixes.Add($prefix)
                $httpListener.Start()

                $requests = [System.Collections.Concurrent.ConcurrentQueue[pscustomobject]]::new()
                $ps = [powershell]::Create()
                [void]$ps.AddScript({
                    param($Listener, $HandlerText, $RequestsQueue)
                    $handlerBlock = [scriptblock]::Create($HandlerText)
                    while ($Listener.IsListening) {
                        try {
                            $ctx = $Listener.GetContext()
                        } catch {
                            break
                        }
                        try {
                            $req = $ctx.Request
                            $RequestsQueue.Enqueue([PSCustomObject]@{
                                RawUrl  = $req.RawUrl
                                Path    = $req.Url.AbsolutePath
                                Query   = $req.Url.Query
                                Headers = $req.Headers
                            })
                            $result = & $handlerBlock $req
                            $statusCode = if ($result.StatusCode) { [int]$result.StatusCode } else { 200 }
                            $bodyText = if ($null -ne $result.Body) { [string]$result.Body } else { '{}' }
                            $ctx.Response.StatusCode = $statusCode
                            $ctx.Response.ContentType = if ($result.ContentType) { [string]$result.ContentType } else { 'application/json; charset=utf-8' }
                            if ($result.Headers) {
                                foreach ($h in $result.Headers.GetEnumerator()) {
                                    $ctx.Response.Headers[[string]$h.Key] = [string]$h.Value
                                }
                            }
                            $bytes = [System.Text.Encoding]::UTF8.GetBytes($bodyText)
                            $ctx.Response.ContentLength64 = $bytes.Length
                            $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
                        } catch {
                            try {
                                $ctx.Response.StatusCode = 500
                            } catch { $null = $_ }
                        } finally {
                            try { $ctx.Response.Close() } catch { $null = $_ }
                        }
                    }
                })
                [void]$ps.AddParameter('Listener', $httpListener)
                [void]$ps.AddParameter('HandlerText', $Handler.ToString())
                [void]$ps.AddParameter('RequestsQueue', $requests)
                $handle = $ps.BeginInvoke()

                return [PSCustomObject]@{
                    BaseUrl      = "http://127.0.0.1:$port"
                    HttpListener = $httpListener
                    PowerShell   = $ps
                    Handle       = $handle
                    Requests     = $requests
                }
            }

            function Stop-TimelineLoopbackServer {
                param($Server)
                if (-not $Server) { return }
                try { $Server.HttpListener.Stop() } catch { $null = $_ }
                try { $Server.HttpListener.Close() } catch { $null = $_ }
                try { $Server.PowerShell.Stop() } catch { $null = $_ }
                try { $Server.PowerShell.Dispose() } catch { $null = $_ }
            }
        }

        BeforeEach {
            $script:testDir = Join-Path ([System.IO.Path]::GetTempPath()) ("xdr-export-tl-" + [guid]::NewGuid().ToString('N'))
            New-Item -Path $script:testDir -ItemType Directory -Force | Out-Null

            $script:savedBaseUrl = & $script:module { $script:XdrBaseUrl }
            $script:savedSession = & $script:module { $script:session }
            $script:savedHeaders = & $script:module { $script:headers }

            Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        }

        AfterEach {
            & $script:module {
                param($b, $s, $h)
                $script:XdrBaseUrl = $b
                $script:session = $s
                $script:headers = $h
            } $script:savedBaseUrl $script:savedSession $script:savedHeaders

            if ($script:testDir -and (Test-Path -LiteralPath $script:testDir)) {
                Remove-Item -LiteralPath $script:testDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }

        It 'recovers tied-timestamp cut-off events, identical duplicates, missing ReportIds, and differing payloads at the same ReportId' {
            $tTie = '2026-12-20T12:30:00.1234567Z'
            $tOlder = '2026-12-20T12:10:00.0000000Z'
            $tPrevTo = '2026-12-20T12:30:00.1234566Z'

            $server = Start-TimelineLoopbackServer -Handler {
                param($req)
                $q = $req.Url.Query
                if ($q -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z&toDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                    # Exact-tick boundary probe returns all 5 events at T_tie:
                    # 1 already seen on page 1, 1 identical duplicate, 1 missing ReportId, 2 differing payloads sharing ReportId 100
                    $items = @(
                        @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 100; Payload = 'A' }
                        @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 100; Payload = 'A' }
                        @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 100; Payload = 'B' }
                        @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'FileCreated'; Payload = 'NoReportId-1' }
                        @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'FileCreated'; Payload = 'NoReportId-2' }
                    )
                    return @{ StatusCode = 200; Body = (@{ Items = $items; Prev = $null } | ConvertTo-Json -Depth 10 -Compress) }
                }

                if ($q -match 'ReportIdForScrolling=') {
                    $items = @(
                        @{ ActionTimeIsoString = '2026-12-20T12:10:00.0000000Z'; ActionType = 'NetworkConnection'; ReportId = 99 }
                    )
                    return @{ StatusCode = 200; Body = (@{ Items = $items; Prev = $null } | ConvertTo-Json -Depth 10 -Compress) }
                }

                # Page 1 returns 2 of the 5 tied events (1st Payload=A + NoReportId-1), and Prev jumps to T_tie - 1 tick
                $items = @(
                    @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 100; Payload = 'A' }
                    @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'FileCreated'; Payload = 'NoReportId-1' }
                )
                $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?generateIdentityEvents=true&includeIdentityEvents=true&supportMdiOnlyEvents=true&fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&doNotUseCache=false&forceUseCache=false&pageSize=2&includeSentinelEvents=true&IsScrollingForward=False&ReportIdForScrolling=r1&extraSentinelParam=ok'
                return @{ StatusCode = 200; Body = (@{ Items = $items; Prev = $prev } | ConvertTo-Json -Depth 10 -Compress) }
            }

            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $outPath = Join-Path $script:testDir 'tied.ndjson'
                $from = [datetime]::Parse('2026-12-20T12:00:00.000Z').ToUniversalTime()
                $to = [datetime]::Parse('2026-12-20T13:00:00.000Z').ToUniversalTime()

                $summary = Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -PageSize 2 -ChunkHours 4 -ThrottleLimit 1 -IncludeSentinelEvents -Path $outPath

                $summary.TotalEvents | Should -Be 6
                $summary.TotalPages | Should -Be 2
                $summary.BoundaryProbes | Should -Be 1
                $summary.RecoveredBoundaryEvents | Should -Be 3
                $summary.TemporaryPartsRetained | Should -BeFalse

                $rows = @(Get-Content -LiteralPath $outPath | ForEach-Object { $_ | ConvertFrom-Json })
                $rows.Count | Should -Be 6
                @($rows | Where-Object { $_.ReportId -eq 100 -and $_.Payload -eq 'A' }).Count | Should -Be 2
                @($rows | Where-Object { $_.ReportId -eq 100 -and $_.Payload -eq 'B' }).Count | Should -Be 1
                @($rows | Where-Object { $_.Payload -eq 'NoReportId-1' }).Count | Should -Be 1
                @($rows | Where-Object { $_.Payload -eq 'NoReportId-2' }).Count | Should -Be 1
                @($rows | Where-Object { $_.ReportId -eq 99 }).Count | Should -Be 1
            } finally {
                Stop-TimelineLoopbackServer -Server $server
            }
        }

        It 'fails closed with BoundaryOverflow when a single 100ns tick exceeds 1000 events' {
            $server = Start-TimelineLoopbackServer -Handler {
                param($req)
                $q = $req.Url.Query
                if ($q -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z&toDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                    # Overflow: even the [T, T] pageSize=1000 probe has a Prev link
                    return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X' }); Prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:30:00.1234567Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=1000&IsScrollingForward=False&ReportIdForScrolling=overflow' } | ConvertTo-Json -Depth 10 -Compress) }
                }
                $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X' }); Prev = $prev } | ConvertTo-Json -Depth 10 -Compress) }
            }

            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $outPath = Join-Path $script:testDir 'overflow.ndjson'
                $from = [datetime]::Parse('2026-12-20T12:00:00.000Z').ToUniversalTime()
                $to = [datetime]::Parse('2026-12-20T13:00:00.000Z').ToUniversalTime()

                { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -PageSize 2 -ChunkHours 4 -ThrottleLimit 1 -Path $outPath } | Should -Throw '*exceeded 1000 events at exact timestamp*completeness cannot be verified*'
                Test-Path -LiteralPath $outPath | Should -BeFalse
            } finally {
                Stop-TimelineLoopbackServer -Server $server
            }
        }

        It 'resumes completed chunks and preserves prior output on failed -Force replacement' {
            $state = [hashtable]::Synchronized(@{ FailSecondChunk = $true })
            $server = Start-TimelineLoopbackServer -Handler {
                param($req)
                $q = $req.Url.Query
                if ($q -match 'fromDate=2026-12-20T08%3A00%3A00\.000Z') {
                    return @{ StatusCode = 403; Body = '{"error":"forbidden"}' }
                }
                $items = @(
                    @{ ActionTimeIsoString = '2026-12-20T14:00:00.0000000Z'; ActionType = 'ProcessCreated'; ReportId = 1 }
                )
                return @{ StatusCode = 200; Body = (@{ Items = $items; Prev = $null } | ConvertTo-Json -Depth 10 -Compress) }
            }

            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $outPath = Join-Path $script:testDir 'resume.ndjson'
                [System.IO.File]::WriteAllText($outPath, "{`"Prior`":true}`n", [System.Text.UTF8Encoding]::new($false))

                $from = [datetime]::Parse('2026-12-20T08:00:00.000Z').ToUniversalTime()
                $to = [datetime]::Parse('2026-12-20T16:00:00.000Z').ToUniversalTime()

                # First run with -Force fails chunk 1 (403), must preserve prior output file!
                { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -ChunkHours 4 -ThrottleLimit 1 -Force -Path $outPath } | Should -Throw '*authentication failed*'
                (Get-Content -LiteralPath $outPath -Raw) | Should -Be "{`"Prior`":true}`n"
            } finally {
                Stop-TimelineLoopbackServer -Server $server
            }

            # Now start a healthy server and resume WITHOUT -Force (chunk 0 already completed!)
            $server2 = Start-TimelineLoopbackServer -Handler {
                param($req)
                $items = @(
                    @{ ActionTimeIsoString = '2026-12-20T10:00:00.0000000Z'; ActionType = 'FileCreated'; ReportId = 2 }
                )
                return @{ StatusCode = 200; Body = (@{ Items = $items; Prev = $null } | ConvertTo-Json -Depth 10 -Compress) }
            }

            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                } $server2.BaseUrl

                $summary = Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -ChunkHours 4 -ThrottleLimit 1 -Path $outPath
                $summary.ResumedChunks | Should -Be 1
                $summary.TotalChunks | Should -Be 2
                $summary.TotalEvents | Should -Be 2
                $rows = @(Get-Content -LiteralPath $outPath | ForEach-Object { $_ | ConvertFrom-Json })
                $rows.Count | Should -Be 2
                $rows[0].ReportId | Should -Be 1
                $rows[1].ReportId | Should -Be 2
            } finally {
                Stop-TimelineLoopbackServer -Server $server2
            }
        }

        It 'forwards server-side filters (EventsGroups, DataTypes, SourceProviders, SkipIdentityEvents, MarkedEventsOnly, DoNotUseCache) and rejects mismatched resume filters' {
            $server = Start-TimelineLoopbackServer -Handler {
                param($req)
                return @{ StatusCode = 200; Body = (@{ Items = @(); Prev = $null } | ConvertTo-Json -Compress) }
            }

            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $outPath = Join-Path $script:testDir 'filtered.ndjson'
                $from = [datetime]::Parse('2026-12-20T12:00:00.000Z').ToUniversalTime()
                $to = [datetime]::Parse('2026-12-20T13:00:00.000Z').ToUniversalTime()

                $summary = Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to `
                    -EventsGroups Processes, Network -DataTypes Events -SourceProviders MDE `
                    -SkipIdentityEvents -SkipMdiOnlyEvents -MarkedEventsOnly -DoNotUseCache -Path $outPath

                $summary.TotalEvents | Should -Be 0
                $recorded = $null
                [void]$server.Requests.TryDequeue([ref]$recorded)
                $recorded.Query | Should -Match 'markedEventsOnly=true'
                $recorded.Query | Should -Match 'generateIdentityEvents=false'
                $recorded.Query | Should -Match 'includeIdentityEvents=false'
                $recorded.Query | Should -Match 'supportMdiOnlyEvents=false'
                $recorded.Query | Should -Match 'doNotUseCache=true'
                $recorded.Query | Should -Match 'eventsGroups=Network'
                $recorded.Query | Should -Match 'eventsGroups=Processes'
                $recorded.Query | Should -Match 'dataTypes=Events'
                $recorded.Query | Should -Match 'sourceProviders=MDE'

                # Changing filter without -Force must reject incompatible manifest
                { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -EventsGroups Files -Path $outPath } | Should -Throw '*does not match this request*'
            } finally {
                Stop-TimelineLoopbackServer -Server $server
            }
        }
    }

    Context 'Prev URI validation and parameter validation' {
        It 'rejects unsafe Prev URI references while allowing extra benign query parameters' {
            $base = 'https://security.microsoft.com'
            $dev = $script:validDeviceId
            $from = [datetime]::Parse('2026-12-20T12:00:00.000Z').ToUniversalTime()
            $to = [datetime]::Parse('2026-12-20T16:00:00.000Z').ToUniversalTime()

            InModuleScope XDRInternals -Parameters @{ base = $base; dev = $dev; from = $from; to = $to } {
                $badRefs = @(
                    'https://evil.example/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z'
                    '//evil.example/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z'
                    '/machines/ffffffffffffffffffffffffffffffffffffffff/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z'
                    '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z#frag'
                    '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z&IsScrollingForward=True'
                    '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T11:00:00.000Z&toDate=2026-12-20T13:00:00.000Z'
                    '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T17:00:00.000Z'
                )
                foreach ($bad in $badRefs) {
                    { Resolve-XdrEndpointTimelinePrevUri -BaseUrl $base -DeviceId $dev -PrevReference $bad -ServiceFromDateUtc $from -ServiceToDateUtc $to -CurrentRequestToUtc $to -ExpectedPageSize 1000 -ExpectedIncludeSentinelEvents $false } | Should -Throw
                }

                $good = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T15:00:00.0000000Z&pageSize=1000&includeSentinelEvents=true&IsScrollingForward=False&ReportIdForScrolling=abc&sentinelCursor=xyz'
                $resolved = Resolve-XdrEndpointTimelinePrevUri -BaseUrl $base -DeviceId $dev -PrevReference $good -ServiceFromDateUtc $from -ServiceToDateUtc $to -CurrentRequestToUtc $to -ExpectedPageSize 1000 -ExpectedIncludeSentinelEvents $true
                $resolved.Uri | Should -Be "$base/apiproxy/mtp/mdeTimelineExperience$good"
                $resolved.ToDateUtc | Should -Be ([datetime]::Parse('2026-12-20T15:00:00.0000000Z').ToUniversalTime())
            }
        }

        It 'rejects invalid extensions, inverted dates, >180 day ranges, and conflicting cache flags' {
            Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals

            $from = [datetime]::Parse('2026-12-20T12:00:00.000Z').ToUniversalTime()
            $to = [datetime]::Parse('2026-12-20T13:00:00.000Z').ToUniversalTime()

            { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $to -ToDate $from -Path '/tmp/out.ndjson' } | Should -Throw '*FromDate must be before ToDate*'
            { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from.AddDays(-181) -ToDate $from -Path '/tmp/out.ndjson' } | Should -Throw '*180 days*'
            { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -Path '/tmp/out.json' } | Should -Throw '*.ndjson*'
            { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -DoNotUseCache -ForceUseCache -Path '/tmp/out.ndjson' } | Should -Throw '*cannot both be specified*'
        }
    }
}
