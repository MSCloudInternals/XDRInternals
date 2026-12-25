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

    Context 'Exact-tick boundary recovery, protocol hardening, and filesystem safety (real loopback HTTP)' {
        BeforeAll {
            function Open-TimelineLoopbackServer {
                param(
                    [Parameter(Mandatory)]
                    [scriptblock]$Handler
                )

                $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
                $listener.Start()
                $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
                $listener.Stop()

                $httpListener = [System.Net.HttpListener]::new()
                $httpListener.Prefixes.Add("http://127.0.0.1:$port/")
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
                            if ($result.Gzip) {
                                $ms = [System.IO.MemoryStream]::new()
                                $gz = [System.IO.Compression.GZipStream]::new($ms, [System.IO.Compression.CompressionLevel]::Fastest, $true)
                                $gz.Write($bytes, 0, $bytes.Length)
                                $gz.Dispose()
                                $bytes = $ms.ToArray()
                                $ms.Dispose()
                                $ctx.Response.Headers['Content-Encoding'] = 'gzip'
                            }
                            $ctx.Response.ContentLength64 = $bytes.Length
                            if ($result.BodyDelaySeconds) {
                                $ctx.Response.OutputStream.Write($bytes, 0, 1)
                                $ctx.Response.OutputStream.Flush()
                                Start-Sleep -Seconds $result.BodyDelaySeconds
                                $ctx.Response.OutputStream.Write($bytes, 1, $bytes.Length - 1)
                            } else {
                                $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
                            }
                        } catch {
                            try { $ctx.Response.StatusCode = 500 } catch { $null = $_ }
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

            function Close-TimelineLoopbackServer {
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

        It 'applies the request timeout while streaming a response body' {
            $server = Open-TimelineLoopbackServer -Handler {
                @{ Body = '{"Items":[],"Prev":null}'; BodyDelaySeconds = 5 }
            }
            try {
                InModuleScope XDRInternals -Parameters @{ FetchUri = $server.BaseUrl } {
                    param($FetchUri)

                    $client = New-XdrTimelineHttpClient
                    try {
                        {
                            Invoke-XdrEndpointTimelinePageFetch -Uri $FetchUri -HttpClient $client -Headers @{} `
                                -ChunkIndex 0 -MaxRetries 1 -RequestTimeoutSeconds 1
                        } | Should -Throw '*Transport|0|Chunk 0 endpoint timeline transport failed after 1 attempt(s).*'
                    } finally {
                        $client.Dispose()
                    }
                }
            } finally {
                Close-TimelineLoopbackServer -Server $server
            }
        }

        It 'recovers tied-timestamp cut-off events, identical duplicates, missing ReportIds, and differing payloads at the same ReportId' {
            $server = Open-TimelineLoopbackServer -Handler {
                param($req)
                $q = $req.Url.Query
                if ($q -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z&toDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                    $items = @(
                        @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 100; Payload = 'A'; MergedItemsReportIds = @() }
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

                # Page 1 returns 2 of 5 tied events (1st Payload=A with page-merged neighbor 501 + NoReportId-1)
                $items = @(
                    @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 100; Payload = 'A'; MergedItemsReportIds = @(501) }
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
                Close-TimelineLoopbackServer -Server $server
            }
        }

        It 'reconciles order-independent merge sets, exact-first reassignment, OneCyber ephemeral ReportIds, and gzip-compressed pages' {
            # Verify both probe orders for M4 bipartite matching: seen [1],[2] vs probe [1,2],[1,3] (and reversed)
            # AND exact-first reassignment: seen [10,20],[10] vs probe [10,20],[20]
            # AND live Defender OneCyber ephemeral ReportId/MergedItemsReportIds behavior (1 seen + 1 cut-off at same tick)
            foreach ($reverseOrder in @($false, $true)) {
                $server = Open-TimelineLoopbackServer -Handler {
                    param($req)
                    $q = $req.Url.Query
                    $rev = $req.Headers['x-reverse-probe'] -eq 'true'
                    if ($q -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z&toDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                        $p1 = @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 200; Payload = 'Same'; MergedItemsReportIds = @(1, 2) }
                        $p2 = @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 200; Payload = 'Same'; MergedItemsReportIds = @(1, 3) }
                        $p2a = @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 201; Payload = 'Reassign'; MergedItemsReportIds = @(10, 20) }
                        $p2b = @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 201; Payload = 'Reassign'; MergedItemsReportIds = @(20) }
                        # Same OneCyber payload as page 1, fresh ephemeral ReportId, MergedItemsReportIds, & CyberActionType
                        $p3 = @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 900000001; MergedItemsReportIds = @(900000001); IsCyberData = $true; CyberActionType = @{ TypeName = 'ProbeVariant' }; Machine = @{ MachineId = 'm1' }; Description = 'Exact cyber summary' }
                        # Second distinct OneCyber event cut off at the exact same tick
                        $p3b = @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 900000002; MergedItemsReportIds = @(900000002); IsCyberData = $true; Machine = @{ MachineId = 'm1' }; Description = 'Cut-off cyber event' }
                        $p4 = @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'FileCreated'; ReportId = 400; Payload = 'RecoveredCutOff' }
                        $items = if ($rev) { @($p2, $p1, $p2b, $p2a, $p3b, $p3, $p4) } else { @($p1, $p2, $p2a, $p2b, $p3, $p3b, $p4) }
                        return @{ StatusCode = 200; Body = (@{ Items = $items; Prev = $null } | ConvertTo-Json -Depth 10 -Compress) }
                    }
                    if ($q -match 'ReportIdForScrolling=') {
                        return @{ StatusCode = 200; Body = (@{ Items = @(); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                    }
                    $items = @(
                        @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 200; Payload = 'Same'; MergedItemsReportIds = @(1) }
                        @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 200; Payload = 'Same'; MergedItemsReportIds = @(2) }
                        @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 201; Payload = 'Reassign'; MergedItemsReportIds = @(10, 20) }
                        @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 201; Payload = 'Reassign'; MergedItemsReportIds = @(10) }
                        @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 800000001; MergedItemsReportIds = @(800000001); IsCyberData = $true; CyberActionType = @{ TypeName = 'PageVariant' }; Machine = @{ MachineId = 'm1' }; Description = 'Exact cyber summary' }
                    )
                    $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=5&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                    return @{ StatusCode = 200; Gzip = $true; Body = (@{ Items = $items; Prev = $prev } | ConvertTo-Json -Depth 10 -Compress) }
                }

                try {
                    & $script:module {
                        param($u, $revFlag)
                        $script:XdrBaseUrl = $u
                        $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                        $script:headers = @{ 'x-tid' = 'tenant-1'; 'x-reverse-probe' = $revFlag }
                    } $server.BaseUrl ($reverseOrder.ToString().ToLowerInvariant())

                    $outPath = Join-Path $script:testDir "bipartite-$reverseOrder.ndjson"
                    $from = [datetime]::Parse('2026-12-20T12:00:00.000Z').ToUniversalTime()
                    $to = [datetime]::Parse('2026-12-20T13:00:00.000Z').ToUniversalTime()

                    $summary = Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -PageSize 5 -ChunkHours 4 -ThrottleLimit 1 -Path $outPath
                    $summary.TotalEvents | Should -Be 7
                    $summary.RecoveredBoundaryEvents | Should -Be 2
                    $rows = @(Get-Content -LiteralPath $outPath | ForEach-Object { $_ | ConvertFrom-Json })
                    @($rows | Where-Object { $_.ReportId -eq 400 }).Count | Should -Be 1
                    @($rows | Where-Object { $_.ActionType -eq 'OneCyber' -and $_.Description -eq 'Cut-off cyber event' }).Count | Should -Be 1
                } finally {
                    Close-TimelineLoopbackServer -Server $server
                }
            }

            # Also verify live Defender strict-subset OneCyber omission combined with full-graph MDE merge reassignment
            # (page: MDE [1,2],[1] + OneCyber A,B; probe: MDE [1,2],[2] + OneCyber A)
            $subsetServer = Open-TimelineLoopbackServer -Handler {
                param($req)
                $q = $req.Url.Query
                if ($q -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z&toDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                    return @{ StatusCode = 200; Body = (@{ Items = @(
                        @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 201; Payload = 'Reassign'; MergedItemsReportIds = @(1, 2) }
                        @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 201; Payload = 'Reassign'; MergedItemsReportIds = @(2) }
                        @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 9001; MergedItemsReportIds = @(9001); IsCyberData = $true; Machine = @{ MachineId = 'm1' }; Description = 'Cyber-1' }
                    ); Prev = $null } | ConvertTo-Json -Depth 10 -Compress) }
                }
                if ($q -match 'ReportIdForScrolling=') {
                    return @{ StatusCode = 200; Body = (@{ Items = @(); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                }
                $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=4&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                return @{ StatusCode = 200; Body = (@{ Items = @(
                    @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 201; Payload = 'Reassign'; MergedItemsReportIds = @(1, 2) }
                    @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 201; Payload = 'Reassign'; MergedItemsReportIds = @(1) }
                    @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 8001; MergedItemsReportIds = @(8001); IsCyberData = $true; Machine = @{ MachineId = 'm1' }; Description = 'Cyber-1' }
                    @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 8002; MergedItemsReportIds = @(8002); IsCyberData = $true; Machine = @{ MachineId = 'm1' }; Description = 'Cyber-2' }
                ); Prev = $prev } | ConvertTo-Json -Depth 10 -Compress) }
            }
            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $subsetServer.BaseUrl
                $subOut = Join-Path $script:testDir 'onecyber-subset.ndjson'
                $from = [datetime]::Parse('2026-12-20T12:00:00.000Z').ToUniversalTime()
                $to = [datetime]::Parse('2026-12-20T13:00:00.000Z').ToUniversalTime()
                $subSummary = Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -PageSize 4 -ChunkHours 4 -ThrottleLimit 1 -Path $subOut
                $subSummary.TotalEvents | Should -Be 4
                $subSummary.RecoveredBoundaryEvents | Should -Be 0
            } finally {
                Close-TimelineLoopbackServer -Server $subsetServer
            }
        }

        It 'fails closed on inconsistent exact-tick probe multisets, malformed probe rows, disjoint merge IDs, out-of-order rows, and continuation replays' {
            $cases = @(
                @{
                    Name    = 'equal-count inconsistent probe (A,A vs A,B)'
                    Pattern = '*could not reconcile*'
                    Handler = {
                        param($req)
                        if ($req.Url.Query -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                            return @{ StatusCode = 200; Body = (@{ Items = @(
                                @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; Payload = 'A' }
                                @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; Payload = 'B' }
                            ); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                        }
                        $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                        return @{ StatusCode = 200; Body = (@{ Items = @(
                            @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; Payload = 'A' }
                            @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; Payload = 'A' }
                        ); Prev = $prev } | ConvertTo-Json -Depth 5 -Compress) }
                    }
                }
                @{
                    Name    = 'malformed timestamp inside exact-tick probe'
                    Pattern = '*boundary probe received an event without a parseable timestamp*'
                    Handler = {
                        param($req)
                        if ($req.Url.Query -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                            return @{ StatusCode = 200; Body = (@{ Items = @(
                                @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; Payload = 'A' }
                                @{ ActionTimeIsoString = 'not-a-date'; ActionType = 'X' }
                            ); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                        }
                        $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                        return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; Payload = 'A' }); Prev = $prev } | ConvertTo-Json -Depth 5 -Compress) }
                    }
                }
                @{
                    Name    = 'disjoint MergedItemsReportIds are not conflated'
                    Pattern = '*could not reconcile*'
                    Handler = {
                        param($req)
                        if ($req.Url.Query -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                            return @{ StatusCode = 200; Body = (@{ Items = @(
                                @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; ReportId = 100; MergedItemsReportIds = @(901, 902) }
                            ); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                        }
                        $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                        return @{ StatusCode = 200; Body = (@{ Items = @(
                            @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; ReportId = 100; MergedItemsReportIds = @(501, 502) }
                        ); Prev = $prev } | ConvertTo-Json -Depth 5 -Compress) }
                    }
                }
                @{
                    Name    = 'continuation page replaying row above currentRequestToUtc'
                    Pattern = '*outside its active request bounds*'
                    Handler = {
                        param($req)
                        if ($req.Url.Query -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                            return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; ReportId = 1 }); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                        }
                        if ($req.Url.Query -match 'ReportIdForScrolling=') {
                            # Replays T_tie even though Prev.toDate was T_tie - 1 tick
                            return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; ReportId = 1 }); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                        }
                        $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                        return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; ReportId = 1 }); Prev = $prev } | ConvertTo-Json -Depth 5 -Compress) }
                    }
                }
                @{
                    Name    = 'probe returning >1000 events without Prev triggers BoundaryOverflow'
                    Pattern = '*exceeded 1000 events at exact timestamp*completeness cannot be verified*'
                    Handler = {
                        param($req)
                        if ($req.Url.Query -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                            $many = [System.Collections.Generic.List[object]]::new(1001)
                            for ($i = 0; $i -lt 1001; $i++) {
                                $many.Add(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; ReportId = $i })
                            }
                            return @{ StatusCode = 200; Body = (@{ Items = $many.ToArray(); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                        }
                        $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                        return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; ReportId = 0 }); Prev = $prev } | ConvertTo-Json -Depth 5 -Compress) }
                    }
                }
                @{
                    Name    = 'out-of-order event cannot reset tail accumulator or bypass overflow detection'
                    Pattern = '*received out-of-order events*'
                    Handler = {
                        param($req)
                        if ($req.Url.Query -match 'ReportIdForScrolling=') {
                            return @{ StatusCode = 200; Body = (@{ Items = @(
                                @{ ActionTimeIsoString = '2026-12-20T12:20:00.0000000Z'; ActionType = 'X'; ReportId = 2 }
                                @{ ActionTimeIsoString = '2026-12-20T12:30:00.0000000Z'; ActionType = 'X'; ReportId = 3 }
                            ); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                        }
                        $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.0000000Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                        return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-12-20T12:30:00.0000000Z'; ActionType = 'X'; ReportId = 1 }); Prev = $prev } | ConvertTo-Json -Depth 5 -Compress) }
                    }
                }
                @{
                    Name    = 'non-OneCyber event with differing summary fields still fails closed'
                    Pattern = '*could not reconcile*'
                    Handler = {
                        param($req)
                        if ($req.Url.Query -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                            return @{ StatusCode = 200; Body = (@{ Items = @(
                                @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 300; IsCyberData = $false; Description = 'Changed' }
                            ); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                        }
                        $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                        return @{ StatusCode = 200; Body = (@{ Items = @(
                            @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 300; IsCyberData = $false; Description = 'Original' }
                        ); Prev = $prev } | ConvertTo-Json -Depth 5 -Compress) }
                    }
                }
                @{
                    Name    = 'non-OneCyber ActionType with IsCyberData=true and differing payload fails closed'
                    Pattern = '*could not reconcile*'
                    Handler = {
                        param($req)
                        if ($req.Url.Query -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                            return @{ StatusCode = 200; Body = (@{ Items = @(
                                @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 300; IsCyberData = $true; Description = 'Changed' }
                            ); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                        }
                        $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                        return @{ StatusCode = 200; Body = (@{ Items = @(
                            @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 300; IsCyberData = $true; Description = 'Original' }
                        ); Prev = $prev } | ConvertTo-Json -Depth 5 -Compress) }
                    }
                }
                @{
                    Name    = 'OneCyber with string IsCyberData="true" fails closed'
                    Pattern = '*could not reconcile*'
                    Handler = {
                        param($req)
                        if ($req.Url.Query -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                            return @{ StatusCode = 200; Body = (@{ Items = @(
                                @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 300; IsCyberData = 'true'; Description = 'Changed' }
                            ); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                        }
                        $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                        return @{ StatusCode = 200; Body = (@{ Items = @(
                            @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 300; IsCyberData = 'true'; Description = 'Original' }
                        ); Prev = $prev } | ConvertTo-Json -Depth 5 -Compress) }
                    }
                }
                @{
                    Name    = 'OneCyber with differing Description fails closed even when ReportId matches'
                    Pattern = '*could not reconcile*'
                    Handler = {
                        param($req)
                        if ($req.Url.Query -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                            return @{ StatusCode = 200; Body = (@{ Items = @(
                                @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 300; IsCyberData = $true; Machine = @{ MachineId = 'm1' }; Description = 'Changed' }
                            ); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                        }
                        $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                        return @{ StatusCode = 200; Body = (@{ Items = @(
                            @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 300; IsCyberData = $true; Machine = @{ MachineId = 'm1' }; Description = 'Original' }
                        ); Prev = $prev } | ConvertTo-Json -Depth 5 -Compress) }
                    }
                }
                @{
                    Name    = 'OneCyber with differing Machine.MachineId fails closed'
                    Pattern = '*could not reconcile*'
                    Handler = {
                        param($req)
                        if ($req.Url.Query -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                            return @{ StatusCode = 200; Body = (@{ Items = @(
                                @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 300; IsCyberData = $true; Machine = @{ MachineId = 'm2' }; Description = 'Changed' }
                            ); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                        }
                        $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                        return @{ StatusCode = 200; Body = (@{ Items = @(
                            @{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 300; IsCyberData = $true; Machine = @{ MachineId = 'm1' }; Description = 'Original' }
                        ); Prev = $prev } | ConvertTo-Json -Depth 5 -Compress) }
                    }
                }
                @{
                    Name    = 'non-array PartialResponseReasons is rejected'
                    Pattern = '*invalid PartialResponseReasons*'
                    Handler = {
                        return @{ StatusCode = 200; Body = '{"Items":[],"PartialResponseReasons":"Timeout"}' }
                    }
                }
                @{
                    Name    = 'non-string Prev continuation object is rejected'
                    Pattern = '*non-string Prev*'
                    Handler = {
                        return @{ StatusCode = 200; Body = '{"Items":[],"Prev":{"next":"cursor"}}' }
                    }
                }
                @{
                    Name    = 'exact-tick probe with array Prev is rejected'
                    Pattern = '*non-string Prev*'
                    Handler = {
                        param($req)
                        if ($req.Url.Query -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                            return @{ StatusCode = 200; Body = '{"Items":[{"ActionTimeIsoString":"2026-12-20T12:30:00.1234567Z","ActionType":"X","ReportId":1}],"Prev":["cursor"]}' }
                        }
                        $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                        return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; ReportId = 1 }); Prev = $prev } | ConvertTo-Json -Depth 5 -Compress) }
                    }
                }
                @{
                    Name    = 'HTTP 206 Partial Content response is rejected'
                    Pattern = '*unexpected HTTP status 206*'
                    Handler = {
                        return @{ StatusCode = 206; Headers = @{ 'Content-Range' = 'bytes 0-10/20' }; Body = '{"Items":[],"Prev":null}' }
                    }
                }
                @{
                    Name    = 'combined page + recovered OneCyber-subset probe exceeding 1000 events triggers BoundaryOverflow'
                    Pattern = '*exceeded 1000 events at exact timestamp*completeness cannot be verified*'
                    Handler = {
                        param($req)
                        if ($req.Url.Query -match 'fromDate=2026-12-20T12%3A30%3A00\.1234567Z') {
                            $probeItems = [System.Collections.Generic.List[object]]::new(1000)
                            for ($i = 0; $i -lt 998; $i++) {
                                $probeItems.Add(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; ReportId = $i })
                            }
                            $probeItems.Add(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 9001; MergedItemsReportIds = @(9001); IsCyberData = $true; Machine = @{ MachineId = 'm1' }; Description = 'Cyber-1' })
                            $probeItems.Add(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; ReportId = 99999 })
                            return @{ StatusCode = 200; Body = (@{ Items = $probeItems.ToArray(); Prev = $null } | ConvertTo-Json -Depth 6 -Compress) }
                        }
                        $pageItems = [System.Collections.Generic.List[object]]::new(1000)
                        for ($i = 0; $i -lt 998; $i++) {
                            $pageItems.Add(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'X'; ReportId = $i })
                        }
                        $pageItems.Add(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 8001; MergedItemsReportIds = @(8001); IsCyberData = $true; Machine = @{ MachineId = 'm1' }; Description = 'Cyber-1' })
                        $pageItems.Add(@{ ActionTimeIsoString = '2026-12-20T12:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 8002; MergedItemsReportIds = @(8002); IsCyberData = $true; Machine = @{ MachineId = 'm1' }; Description = 'Cyber-2' })
                        $prev = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T12:30:00.1234566Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                        return @{ StatusCode = 200; Body = (@{ Items = $pageItems.ToArray(); Prev = $prev } | ConvertTo-Json -Depth 6 -Compress) }
                    }
                }
                @{
                    Name    = 'non-array Items payload is rejected'
                    Pattern = '*invalid endpoint timeline page*'
                    Handler = {
                        return @{ StatusCode = 200; Body = '{"Items":{"ActionTimeIsoString":"2026-12-20T12:30:00.000Z"},"Prev":null}' }
                    }
                }
            )

            $from = [datetime]::Parse('2026-12-20T12:00:00.000Z').ToUniversalTime()
            $to = [datetime]::Parse('2026-12-20T13:00:00.000Z').ToUniversalTime()
            $idx = 0
            foreach ($case in $cases) {
                $idx++
                $server = Open-TimelineLoopbackServer -Handler $case.Handler
                try {
                    & $script:module {
                        param($u)
                        $script:XdrBaseUrl = $u
                        $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                        $script:headers = @{ 'x-tid' = 'tenant-1' }
                    } $server.BaseUrl

                    $outPath = Join-Path $script:testDir "case-$idx.ndjson"
                    { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -PageSize 2 -ChunkHours 4 -ThrottleLimit 1 -Path $outPath } | Should -Throw $case.Pattern
                    Test-Path -LiteralPath $outPath | Should -BeFalse
                } finally {
                    Close-TimelineLoopbackServer -Server $server
                }
            }
        }

        It 'refuses unowned parts directories, manifest path traversal, and unauthorized late-created destinations' {
            $from = [datetime]::Parse('2026-12-20T12:00:00.000Z').ToUniversalTime()
            $to = [datetime]::Parse('2026-12-20T13:00:00.000Z').ToUniversalTime()

            & $script:module {
                $script:XdrBaseUrl = 'http://127.0.0.1:1'
                $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $script:headers = @{ 'x-tid' = 'tenant-1' }
            }

            # B1: unowned .parts directory with unrelated file must NEVER be deleted (even with -Force)
            $out1 = Join-Path $script:testDir 'unowned.ndjson'
            $parts1 = "$out1.parts"
            New-Item -Path $parts1 -ItemType Directory -Force | Out-Null
            $precious = Join-Path $parts1 'important.txt'
            Set-Content -LiteralPath $precious -Value 'keep me'
            { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -Path $out1 } | Should -Throw '*Cannot verify ownership of parts directory*'
            { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -Force -Path $out1 } | Should -Throw '*Cannot verify ownership of parts directory*'
            Test-Path -LiteralPath $precious | Should -BeTrue

            # B2: tampered manifest with ../outside.ndjson must be rejected without touching outside file (both resume and -Force with .parts)
            $out2 = Join-Path $script:testDir 'tampered.ndjson'
            $outside = Join-Path $script:testDir 'outside.ndjson'
            Set-Content -LiteralPath $outside -Value 'do not touch'
            New-Item -Path "$out2.parts" -ItemType Directory -Force | Out-Null
            $tamperedManifest = [ordered]@{
                SchemaVersion = 2; State = 'InProgress'; DeviceId = $script:validDeviceId
                FromDateUtc = $from.ToString('o'); ToDateUtc = $to.ToString('o')
                IncludeSentinelEvents = $false; FilterFingerprint = 'x'; ContextFingerprint = 'x'
                ChunkHours = 4; PageSize = 1000
                Chunks = @([ordered]@{ Index = 0; FromDateUtc = $from.ToString('o'); ToDateUtc = $to.ToString('o'); DurationTicks = ($to - $from).Ticks; FileName = '../outside.ndjson'; Status = 'Completed'; FileBytes = 1; FileSha256 = ('0' * 64) })
            }
            Set-Content -LiteralPath "$out2.manifest.json" -Value ($tamperedManifest | ConvertTo-Json -Depth 10)
            { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -Force -Path $out2 } | Should -Throw '*does not match the deterministic chunk plan*'
            Test-Path -LiteralPath $outside | Should -BeTrue

            # Fractional chunk Index in manifest must be rejected even with -Force when .parts exists
            $out2b = Join-Path $script:testDir 'fractional.ndjson'
            New-Item -Path "$out2b.parts" -ItemType Directory -Force | Out-Null
            $planFileName = "chunk_0000_$($from.ToString('yyyyMMddTHHmmssfffffffZ'))_$($to.ToString('yyyyMMddTHHmmssfffffffZ')).ndjson"
            $fracManifest = [ordered]@{
                SchemaVersion = 2; State = 'InProgress'; DeviceId = $script:validDeviceId
                FromDateUtc = $from.ToString('o'); ToDateUtc = $to.ToString('o')
                IncludeSentinelEvents = $false; FilterFingerprint = 'x'; ContextFingerprint = 'x'
                ChunkHours = 4; PageSize = 1000
                Chunks = @([ordered]@{ Index = 0.25; FromDateUtc = $from.ToString('o'); ToDateUtc = $to.ToString('o'); DurationTicks = ($to - $from).Ticks; FileName = $planFileName; Status = 'Pending'; FileBytes = 0; FileSha256 = $null })
            }
            Set-Content -LiteralPath "$out2b.manifest.json" -Value ($fracManifest | ConvertTo-Json -Depth 10)
            { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -Force -Path $out2b } | Should -Throw '*does not match the deterministic chunk plan*'

            # B3: late-created destination while download is running must NOT be overwritten
            $out3 = Join-Path $script:testDir 'race.ndjson'
            $raceOutPath = $out3
            $server = Open-TimelineLoopbackServer -Handler {
                param($req)
                # Create the destination file mid-download
                if (-not [System.IO.File]::Exists($req.Headers['x-race-target'])) {
                    [System.IO.File]::WriteAllText($req.Headers['x-race-target'], "precious-late-file`n")
                }
                return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-12-20T12:15:00.0000000Z'; ActionType = 'ProcessCreated'; ReportId = 1 }); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
            }
            try {
                & $script:module {
                    param($u, $t)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1'; 'x-race-target' = $t }
                } $server.BaseUrl $raceOutPath

                { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -ChunkHours 4 -ThrottleLimit 1 -Path $out3 } | Should -Throw '*does not match an authorized replacement*not overwritten*'
                (Get-Content -LiteralPath $out3 -Raw) | Should -Be "precious-late-file`n"
            } finally {
                Close-TimelineLoopbackServer -Server $server
            }
        }

        It 'resumes completed chunks, preserves prior output on failed -Force replacement, and handles idempotent Complete recovery' {
            $server = Open-TimelineLoopbackServer -Handler {
                param($req)
                if ($req.Url.Query -match 'fromDate=2026-12-20T08%3A00%3A00\.000Z') {
                    return @{ StatusCode = 403; Body = '{"error":"forbidden"}' }
                }
                $items = @(@{ ActionTimeIsoString = '2026-12-20T14:00:00.0000000Z'; ActionType = 'ProcessCreated'; ReportId = 1 })
                return @{ StatusCode = 200; Body = (@{ Items = $items; Prev = $null } | ConvertTo-Json -Depth 10 -Compress) }
            }

            $outPath = Join-Path $script:testDir 'resume.ndjson'
            [System.IO.File]::WriteAllText($outPath, "{`"Prior`":true}`n", [System.Text.UTF8Encoding]::new($false))
            $from = [datetime]::Parse('2026-12-20T08:00:00.000Z').ToUniversalTime()
            $to = [datetime]::Parse('2026-12-20T16:00:00.000Z').ToUniversalTime()

            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -ChunkHours 4 -ThrottleLimit 1 -Force -Path $outPath } | Should -Throw '*authentication failed*'
                (Get-Content -LiteralPath $outPath -Raw) | Should -Be "{`"Prior`":true}`n"
            } finally {
                Close-TimelineLoopbackServer -Server $server
            }

            $server2 = Open-TimelineLoopbackServer -Handler {
                $items = @(@{ ActionTimeIsoString = '2026-12-20T10:00:00.0000000Z'; ActionType = 'FileCreated'; ReportId = 2 })
                return @{ StatusCode = 200; Body = (@{ Items = $items; Prev = $null } | ConvertTo-Json -Depth 10 -Compress) }
            }

            try {
                # Switching base URL (different context) must reject resume unless -Force
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                } $server2.BaseUrl

                { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -ChunkHours 4 -ThrottleLimit 1 -Path $outPath } | Should -Throw '*does not match this request*'

                # Now restore the original context fingerprint in manifest to exercise resume on localhost port 2
                $mObj = Get-Content -LiteralPath "$outPath.manifest.json" -Raw | ConvertFrom-Json -AsHashtable
                $ctxJson = ([ordered]@{ BaseUrl = $server2.BaseUrl.ToLowerInvariant(); TenantId = 'tenant-1' } | ConvertTo-Json -Depth 4 -Compress)
                $sha = [System.Security.Cryptography.SHA256]::Create()
                try { $mObj.ContextFingerprint = [System.BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($ctxJson))).Replace('-', '').ToLowerInvariant() }
                finally { $sha.Dispose() }
                Set-Content -LiteralPath "$outPath.manifest.json" -Value ($mObj | ConvertTo-Json -Depth 20)

                $summary = Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -ChunkHours 4 -ThrottleLimit 1 -Path $outPath
                $summary.ResumedChunks | Should -Be 1
                $summary.TotalChunks | Should -Be 2
                $summary.TotalEvents | Should -Be 2

                # Idempotent re-run on already Complete export returns summary without hitting network
                $second = Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -ChunkHours 4 -ThrottleLimit 1 -Path $outPath
                $second.TotalEvents | Should -Be 2
                $second.FileSha256 | Should -Be $summary.FileSha256
            } finally {
                Close-TimelineLoopbackServer -Server $server2
            }
        }

        It 'preserves deferred serial retry scheduling across resume when ThrottleLimit > 1' {
            $from = [datetime]::Parse('2026-12-20T08:00:00.000Z').ToUniversalTime()
            $to = [datetime]::Parse('2026-12-20T16:00:00.000Z').ToUniversalTime()
            $outPath = Join-Path $script:testDir 'deferred-resume.ndjson'

            $server = Open-TimelineLoopbackServer -Handler {
                param($req)
                if ($req.Headers['x-fail-init'] -eq 'true') {
                    return @{ StatusCode = 403; Body = '{"error":"init"}' }
                }
                $nowMs = [datetimeoffset]::UtcNow.ToUnixTimeMilliseconds()
                $stampFile = $req.Headers['x-concurrency-stamp']
                if ($stampFile) {
                    $line = "$nowMs|$($req.Url.Query)`n"
                    [System.IO.File]::AppendAllText($stampFile, $line)
                }
                Start-Sleep -Milliseconds 350
                if ($req.Url.Query -match 'fromDate=2026-12-20T08%3A00%3A00\.000Z') {
                    return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-12-20T10:00:00.0000000Z'; ActionType = 'FileCreated'; ReportId = 2 }); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                }
                return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-12-20T14:00:00.0000000Z'; ActionType = 'ProcessCreated'; ReportId = 1 }); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
            }

            try {
                $stampPath = Join-Path $script:testDir 'stamps.txt'
                & $script:module {
                    param($u, $sPath)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1'; 'x-concurrency-stamp' = $sPath; 'x-fail-init' = 'true' }
                } $server.BaseUrl $stampPath

                # Initialize genuine manifest, then mark both chunks as interrupted DeferredSerialRetry = $true
                { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -ChunkHours 4 -ThrottleLimit 2 -Path $outPath } | Should -Throw '*authentication failed*'
                $mObj = Get-Content -LiteralPath "$outPath.manifest.json" -Raw | ConvertFrom-Json -AsHashtable
                foreach ($c in $mObj.Chunks) {
                    $c.Status = 'Pending'
                    $c.AttemptCount = 1
                    $c.DeferredSerialRetry = $true
                }
                Set-Content -LiteralPath "$outPath.manifest.json" -Value ($mObj | ConvertTo-Json -Depth 20)

                & $script:module { $script:headers.Remove('x-fail-init') }

                $summary = Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -ChunkHours 4 -ThrottleLimit 2 -Path $outPath
                $summary.TotalEvents | Should -Be 2

                # Both resumed chunks must run serially with the two-second cooldown before the second request.
                $stamps = @(Get-Content -LiteralPath $stampPath | ForEach-Object { [long](($_ -split '\|')[0]) })
                $stamps.Count | Should -Be 2
                ($stamps[1] - $stamps[0]) | Should -BeGreaterOrEqual 2000
            } finally {
                Close-TimelineLoopbackServer -Server $server
            }
        }

        It 'forwards server-side filters and rejects mismatched resume filters' {
            $server = Open-TimelineLoopbackServer -Handler {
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

                { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -EventsGroups Files -Path $outPath } | Should -Throw '*does not match this request*'
            } finally {
                Close-TimelineLoopbackServer -Server $server
            }
        }

        It 'reuses TimelineCommon helpers, checks DriveInfo free space, rejects FIFO sidecars, and catches tampered outputs' {
            $fnText = (Get-Command -Name Export-XdrEndpointDeviceTimeline -CommandType Function).ScriptBlock.ToString()
            $fnText | Should -Not -Match '\$testSidecar\s*='
            $fnText | Should -Not -Match '\$writeManifest\s*='
            $fnText | Should -Not -Match '\$checkParts\s*='
            $fnText | Should -Not -Match '\$removeParts\s*='
            $fnText | Should -Not -Match '\$assertPublicationDestination\s*='
            $fnText | Should -Match 'Test-XdrTimelineRegularSidecar'
            $fnText | Should -Match 'Write-XdrTimelineManifestAtomic'
            $fnText | Should -Match 'Test-XdrTimelinePartsDirectory'
            $fnText | Should -Match 'Remove-XdrTimelinePartsDirectory'
            $fnText | Should -Match 'Assert-XdrTimelinePublicationDestination'
            $fnText | Should -Match 'Test-XdrTimelineMergedNdjsonFile'
            $fnText | Should -Match '\[System\.IO\.DriveInfo\]::new\(\$outputDirectory\)'
            $fnText | Should -Match 'Wait-XdrTimelineDelay -Seconds \$cooldownSeconds -CancellationToken \$exportCts\.Token'

            & $script:module {
                $script:XdrBaseUrl = 'https://security.microsoft.com'
                $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $script:headers = @{ 'x-tid' = 'tenant-1' }
            }

            $from = [datetime]::Parse('2026-12-20T12:00:00.000Z').ToUniversalTime()
            $to = [datetime]::Parse('2026-12-20T13:00:00.000Z').ToUniversalTime()

            if (-not $IsWindows) {
                $fifoOut = Join-Path $script:testDir 'fifo-test.ndjson'
                $fifoManifest = "$fifoOut.manifest.json"
                $mkfifo = Get-Command mkfifo -CommandType Application -TotalCount 1 -ErrorAction Stop
                & $mkfifo $fifoManifest
                $LASTEXITCODE | Should -Be 0
                try {
                    { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -Path $fifoOut } |
                        Should -Throw '*Refusing linked or non-file sidecar*'
                } finally {
                    Remove-Item -LiteralPath $fifoManifest -Force -ErrorAction SilentlyContinue
                }
            }

            # Tampered Complete output (same byte length, flipped character) must fail merged NDJSON verification.
            $server = Open-TimelineLoopbackServer -Handler {
                return @{ StatusCode = 200; Body = '{"Items":[{"ActionTimeIsoString":"2026-12-20T12:30:00.0000000Z","ActionType":"ProcessCreated","ReportId":"r1"}],"Prev":null}' }
            }
            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $outPath = Join-Path $script:testDir 'tamper-check.ndjson'
                $summary = Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -Path $outPath 6>$null
                $summary.TotalEvents | Should -Be 1

                $bytes = [System.IO.File]::ReadAllBytes($outPath)
                # Flip 'r1' -> 'r2' keeping identical length.
                $text = [System.Text.Encoding]::UTF8.GetString($bytes).Replace('"r1"', '"r2"')
                [System.IO.File]::WriteAllBytes($outPath, [System.Text.Encoding]::UTF8.GetBytes($text))

                { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -Path $outPath } |
                    Should -Throw '*does not match an authorized replacement*'
            } finally {
                Close-TimelineLoopbackServer -Server $server
            }
        }
    }

    Context 'Prev URI validation, DNS matching, cookie sanitization, and parameter validation' {
        It 'rejects unsafe Prev URI references and filter drift while allowing benign extension parameters' {
            $base = 'https://security.microsoft.com'
            $dev = $script:validDeviceId
            $from = [datetime]::Parse('2026-12-20T12:00:00.000Z').ToUniversalTime()
            $to = [datetime]::Parse('2026-12-20T16:00:00.000Z').ToUniversalTime()
            $opts = @{
                GenerateIdentityEvents = $false
                IncludeIdentityEvents  = $true
                SupportMdiOnlyEvents   = $true
                DoNotUseCache          = $true
                ForceUseCache          = $false
                IncludeSentinelEvents  = $true
                MarkedEventsOnly       = $true
                MachineDnsName         = 'host01.contoso.com'
                EventsGroups           = @('Processes')
                SourceProviders        = @('MDE')
            }

            InModuleScope XDRInternals -Parameters @{ base = $base; dev = $dev; from = $from; to = $to; opts = $opts } {
                $badRefs = @(
                    'https://evil.example/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z&pageSize=1000&includeSentinelEvents=true&IsScrollingForward=False'
                    '//evil.example/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z&pageSize=1000&includeSentinelEvents=true&IsScrollingForward=False'
                    '/machines/ffffffffffffffffffffffffffffffffffffffff/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z&pageSize=1000&includeSentinelEvents=true&IsScrollingForward=False'
                    '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z&pageSize=1000&includeSentinelEvents=true&IsScrollingForward=False'
                    '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z&pageSize=1000&includeSentinelEvents=true&IsScrollingForward=True'
                    '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z'
                    '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z&pageSize=1000&includeSentinelEvents=true&IsScrollingForward=False&includeIdentityEvents=false&includeIdentityEvents=true&generateIdentityEvents=false&doNotUseCache=true&markedEventsOnly=true&machineDnsName=host01.contoso.com&eventsGroups=Processes&sourceProviders=MDE'
                    '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z&pageSize=1000&includeSentinelEvents=true&IsScrollingForward=False&generateIdentityEvents=false&doNotUseCache=true&markedEventsOnly=false&machineDnsName=host01.contoso.com&eventsGroups=Processes&sourceProviders=MDE'
                    '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z&pageSize=1000&includeSentinelEvents=true&IsScrollingForward=False&doNotUseCache=true&markedEventsOnly=true&machineDnsName=host01.contoso.com&eventsGroups=Processes&sourceProviders=MDE'
                    '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z&pageSize=1000&includeSentinelEvents=true&IsScrollingForward=False&generateIdentityEvents=false&markedEventsOnly=true&machineDnsName=host01.contoso.com&eventsGroups=Processes&sourceProviders=MDE'
                    '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z&pageSize=1000&includeSentinelEvents=true&IsScrollingForward=False&generateIdentityEvents=false&doNotUseCache=true&markedEventsOnly=true&eventsGroups=Processes&sourceProviders=MDE'
                    '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T13:00:00.000Z&pageSize=1000&includeSentinelEvents=true&IsScrollingForward=False&generateIdentityEvents=false&doNotUseCache=true&markedEventsOnly=true&machineDnsName=host01.contoso.com&eventsGroups=Processes&sourceProviders=MDI'
                )
                foreach ($bad in $badRefs) {
                    { Resolve-XdrEndpointTimelinePrevUri -BaseUrl $base -DeviceId $dev -PrevReference $bad -ServiceFromDateUtc $from -ServiceToDateUtc $to -CurrentRequestToUtc $to -ExpectedPageSize 1000 -ExpectedOptions $opts } | Should -Throw
                }

                $good = '/machines/0123456789abcdef0123456789abcdef01234567/events?fromDate=2026-12-20T12:00:00.000Z&toDate=2026-12-20T15:00:00.0000000Z&pageSize=1000&includeSentinelEvents=true&IsScrollingForward=False&generateIdentityEvents=false&doNotUseCache=true&markedEventsOnly=true&machineDnsName=host01.contoso.com&eventsGroups=Processes&sourceProviders=MDE&ReportIdForScrolling=abc&sentinelCursor=xyz'
                $resolved = Resolve-XdrEndpointTimelinePrevUri -BaseUrl $base -DeviceId $dev -PrevReference $good -ServiceFromDateUtc $from -ServiceToDateUtc $to -CurrentRequestToUtc $to -ExpectedPageSize 1000 -ExpectedOptions $opts
                $resolved.Uri | Should -Be "$base/apiproxy/mtp/mdeTimelineExperience$good"
                $resolved.ToDateUtc | Should -Be ([datetime]::Parse('2026-12-20T15:00:00.0000000Z').ToUniversalTime())
            }
        }

        It 'sanitizes invalid cookie construction errors without leaking cookie values' {
            InModuleScope XDRInternals {
                $tmpParts = Join-Path ([System.IO.Path]::GetTempPath()) ("xdr-cookie-san-" + [guid]::NewGuid().ToString('N'))
                New-Item -Path $tmpParts -ItemType Directory -Force | Out-Null
                try {
                    $chunk = [PSCustomObject]@{
                        Index    = 0
                        FromDate = [datetime]::Parse('2026-12-20T12:00:00Z').ToUniversalTime()
                        ToDate   = [datetime]::Parse('2026-12-20T13:00:00Z').ToUniversalTime()
                        FileName = 'chunk_0000.ndjson'
                    }
                    $shared = @{
                        BaseUrl               = 'https://security.microsoft.com'
                        DeviceId              = '0123456789abcdef0123456789abcdef01234567'
                        RequestOptions        = @{}
                        PageSize              = 1000
                        MaxRetries            = 1
                        RequestTimeoutSeconds = 30
                        MaxPagesPerChunk      = 10
                        PartsPath             = $tmpParts
                        CookieData            = @([PSCustomObject]@{ Name = 'sccauth'; Value = 'fake;CANARY_SECRET_COOKIE'; Path = '/'; Domain = 'security.microsoft.com' })
                        HeadersData           = @{}
                    }
                    $res = Invoke-XdrEndpointTimelineChunk -Chunk $chunk -SharedParameters $shared -StatusMap $null
                    $res.Success | Should -BeFalse
                    $res.FailureClass | Should -Be 'Authentication'
                    $res.Error | Should -Not -Match 'CANARY_SECRET_COOKIE'
                } finally {
                    Remove-Item -LiteralPath $tmpParts -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }

        It 'requires exact MachineDnsName match and rejects prefix-only, ambiguous, truncated, or failing lookups' {
            Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
            Mock Get-XdrEndpointDevice {
                @(
                    [PSCustomObject]@{ ComputerDnsName = 'host010.contoso.com'; MachineId = '1111111111111111111111111111111111111111' }
                )
            } -ModuleName XDRInternals

            $from = [datetime]::Parse('2026-12-20T12:00:00.000Z').ToUniversalTime()
            $to = [datetime]::Parse('2026-12-20T13:00:00.000Z').ToUniversalTime()
            { Export-XdrEndpointDeviceTimeline -MachineDnsName 'host01.contoso.com' -FromDate $from -ToDate $to -Path '/tmp/dns.ndjson' } | Should -Throw '*exact DNS name*'

            Mock Get-XdrEndpointDevice {
                @(
                    [PSCustomObject]@{ ComputerDnsName = 'host01.contoso.com'; MachineId = '1111111111111111111111111111111111111111' }
                    [PSCustomObject]@{ ComputerDnsName = 'HOST01.CONTOSO.COM'; MachineId = '2222222222222222222222222222222222222222' }
                )
            } -ModuleName XDRInternals
            { Export-XdrEndpointDeviceTimeline -MachineDnsName 'host01.contoso.com' -FromDate $from -ToDate $to -Path '/tmp/dns.ndjson' } | Should -Throw '*Multiple devices matched*'

            Mock Get-XdrEndpointDevice {
                Write-Error 'Inventory lookup failed'
            } -ModuleName XDRInternals
            { Export-XdrEndpointDeviceTimeline -MachineDnsName 'host01.contoso.com' -FromDate $from -ToDate $to -Path '/tmp/dns.ndjson' } | Should -Throw '*Inventory lookup failed*'

            Mock Get-XdrEndpointDevice {
                1..100 | ForEach-Object { [PSCustomObject]@{ ComputerDnsName = "host01-$_.contoso.com"; MachineId = '1111111111111111111111111111111111111111' } }
            } -ModuleName XDRInternals
            { Export-XdrEndpointDeviceTimeline -MachineDnsName 'host01.contoso.com' -FromDate $from -ToDate $to -Path '/tmp/dns.ndjson' } | Should -Throw '*pagination safety limit*'
        }

        It 'rejects non-FileSystem providers, invalid extensions, inverted dates, >180 day ranges, and conflicting cache flags' {
            Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals

            $from = [datetime]::Parse('2026-12-20T12:00:00.000Z').ToUniversalTime()
            $to = [datetime]::Parse('2026-12-20T13:00:00.000Z').ToUniversalTime()

            { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $to -ToDate $from -Path '/tmp/out.ndjson' } | Should -Throw '*FromDate must be before ToDate*'
            { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from.AddDays(-181) -ToDate $from -Path '/tmp/out.ndjson' } | Should -Throw '*180 days*'
            { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -Path '/tmp/out.json' } | Should -Throw '*.ndjson*'
            { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -Path 'env:demo.ndjson' } | Should -Throw '*FileSystem provider*'
            { Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -DoNotUseCache -ForceUseCache -Path '/tmp/out.ndjson' } | Should -Throw '*cannot both be specified*'
        }
    }
}
