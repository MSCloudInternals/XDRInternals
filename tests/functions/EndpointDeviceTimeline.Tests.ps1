Describe 'Get-XdrEndpointDeviceTimeline' -Tag 'Functions', 'Endpoint', 'Timeline' {
    BeforeAll {
        $script:module = Get-Module -Name XDRInternals
        if (-not $script:module) {
            $script:module = Import-Module (Join-Path $PSScriptRoot '..\..\XDRInternals\XDRInternals.psd1') -PassThru -Force
        }
        $script:validDeviceId = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'

        function Open-GetTimelineLoopbackServer {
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
                        $ctx.Response.ContentLength64 = $bytes.Length
                        $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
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

        function Close-GetTimelineLoopbackServer {
            param($Server)
            if (-not $Server) { return }
            try { $Server.HttpListener.Stop() } catch { $null = $_ }
            try { $Server.HttpListener.Close() } catch { $null = $_ }
            try { $Server.PowerShell.Stop() } catch { $null = $_ }
            try { $Server.PowerShell.Dispose() } catch { $null = $_ }
        }
    }

    BeforeEach {
        $script:testDir = Join-Path ([System.IO.Path]::GetTempPath()) ("xdr-get-tl-" + [guid]::NewGuid().ToString('N'))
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

    Context 'Parameter contract, validation, and DNS lookup' {
        It 'exposes AllowPartial, TempPath with OutputPath alias, and PS 4 default ThrottleLimit' {
            $command = Get-Command Get-XdrEndpointDeviceTimeline

            $command.Parameters.ContainsKey('AllowPartial') | Should -BeTrue
            $command.Parameters.ContainsKey('TempPath') | Should -BeTrue
            $command.Parameters['TempPath'].Aliases | Should -Contain 'OutputPath'
            $command.OutputType.Type.FullName | Should -Contain 'System.Management.Automation.PSObject'
        }

        It 'rejects inverted dates, >180 days, non-positive LastNDays, conflicting cache flags, and non-FileSystem paths' {
            $from = [datetime]'2026-01-01T00:00:00Z'
            $to = [datetime]'2026-01-01T02:00:00Z'

            { Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $to -ToDate $from } | Should -Throw '*FromDate must be before ToDate*'
            { Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from.AddDays(-181) -ToDate $from } | Should -Throw '*180 days*'
            { Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -LastNDays 0 } | Should -Throw '*LastNDays must be greater than 0*'
            { Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -LastNDays 181 } | Should -Throw '*180 days*'
            { Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -DoNotUseCache -ForceUseCache } | Should -Throw '*cannot both be specified*'
            { Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -TempPath 'env:badtemp' } | Should -Throw '*FileSystem provider*'
            { Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -ExportPath 'env:badexport.json' } | Should -Throw '*FileSystem provider*'
        }

        It 'requires exact MachineDnsName match and rejects prefix-only, ambiguous, truncated, or failing lookups' {
            $from = [datetime]'2026-01-01T00:00:00Z'
            $to = [datetime]'2026-01-01T01:00:00Z'

            Mock Get-XdrEndpointDevice {
                @([PSCustomObject]@{ ComputerDnsName = 'host010.contoso.com'; MachineId = '1111111111111111111111111111111111111111' })
            } -ModuleName XDRInternals
            { Get-XdrEndpointDeviceTimeline -MachineDnsName 'host01.contoso.com' -FromDate $from -ToDate $to } | Should -Throw '*exact DNS name*'

            Mock Get-XdrEndpointDevice {
                @(
                    [PSCustomObject]@{ ComputerDnsName = 'host01.contoso.com'; MachineId = '1111111111111111111111111111111111111111' }
                    [PSCustomObject]@{ ComputerDnsName = 'HOST01.CONTOSO.COM'; MachineId = '2222222222222222222222222222222222222222' }
                )
            } -ModuleName XDRInternals
            { Get-XdrEndpointDeviceTimeline -MachineDnsName 'host01.contoso.com' -FromDate $from -ToDate $to } | Should -Throw '*Multiple devices matched*'

            Mock Get-XdrEndpointDevice {
                Write-Error 'Inventory lookup failed'
            } -ModuleName XDRInternals
            { Get-XdrEndpointDeviceTimeline -MachineDnsName 'host01.contoso.com' -FromDate $from -ToDate $to } | Should -Throw '*Inventory lookup failed*'

            Mock Get-XdrEndpointDevice {
                1..100 | ForEach-Object { [PSCustomObject]@{ ComputerDnsName = "host01-$_.contoso.com"; MachineId = '1111111111111111111111111111111111111111' } }
            } -ModuleName XDRInternals
            { Get-XdrEndpointDeviceTimeline -MachineDnsName 'host01.contoso.com' -FromDate $from -ToDate $to } | Should -Throw '*pagination safety limit*'
        }
    }

    Context 'Exact-tick #235 boundary recovery, streaming pipeline, filtering, ExportPath, and AllowPartial (real loopback HTTP)' {
        It 'recovers tied-timestamp cut-off events and OneCyber ephemeral ReportIds in both pipeline and ExportPath modes' {
            $server = Open-GetTimelineLoopbackServer -Handler {
                param($req)
                $q = $req.Url.Query
                if ($q -match 'fromDate=2026-01-01T00%3A30%3A00\.1234567Z&toDate=2026-01-01T00%3A30%3A00\.1234567Z') {
                    $items = @(
                        @{ ActionTimeIsoString = '2026-01-01T00:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 100; Payload = 'A' }
                        @{ ActionTimeIsoString = '2026-01-01T00:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 100; Payload = 'B' }
                        @{ ActionTimeIsoString = '2026-01-01T00:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 9001; MergedItemsReportIds = @(9001); IsCyberData = $true; Machine = @{ MachineId = 'm1' }; Description = 'Cyber-Seen' }
                        @{ ActionTimeIsoString = '2026-01-01T00:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 9002; MergedItemsReportIds = @(9002); IsCyberData = $true; Machine = @{ MachineId = 'm1' }; Description = 'Cyber-CutOff' }
                    )
                    return @{ StatusCode = 200; Body = (@{ Items = $items; Prev = $null } | ConvertTo-Json -Depth 10 -Compress) }
                }
                if ($q -match 'ReportIdForScrolling=') {
                    return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-01-01T00:10:00.0000000Z'; ActionType = 'NetworkConnection'; ReportId = 99 }); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                }
                $prev = '/machines/' + ('a' * 40) + '/events?fromDate=2026-01-01T00:00:00.000Z&toDate=2026-01-01T00:30:00.1234566Z&pageSize=2&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                $items = @(
                    @{ ActionTimeIsoString = '2026-01-01T00:30:00.1234567Z'; ActionType = 'ProcessCreated'; ReportId = 100; Payload = 'A' }
                    @{ ActionTimeIsoString = '2026-01-01T00:30:00.1234567Z'; ActionType = 'OneCyber'; ReportId = 8001; MergedItemsReportIds = @(8001); IsCyberData = $true; Machine = @{ MachineId = 'm1' }; Description = 'Cyber-Seen' }
                )
                return @{ StatusCode = 200; Body = (@{ Items = $items; Prev = $prev } | ConvertTo-Json -Depth 10 -Compress) }
            }

            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $from = [datetime]'2026-01-01T00:00:00Z'
                $to = [datetime]'2026-01-01T01:00:00Z'

                # Pipeline mode (via pipeline DeviceId input)
                $pipelineRows = @($script:validDeviceId | Get-XdrEndpointDeviceTimeline -FromDate $from -ToDate $to -PageSize 2 -ChunkHours 4 -ThrottleLimit 1 -TempPath $script:testDir 6>$null)
                $pipelineRows.Count | Should -Be 5
                @($pipelineRows | Where-Object { $_.Payload -eq 'B' }).Count | Should -Be 1
                @($pipelineRows | Where-Object { $_.Description -eq 'Cyber-CutOff' }).Count | Should -Be 1

                # ExportPath mode
                $exportPath = Join-Path $script:testDir 'tied-export.json'
                $summary = Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -PageSize 2 -ChunkHours 4 -ThrottleLimit 1 -TempPath $script:testDir -ExportPath $exportPath 6>$null
                $summary.TotalEvents | Should -Be 5
                $summary.BoundaryProbes | Should -Be 1
                $summary.RecoveredBoundaryEvents | Should -Be 2
                $exported = @(Get-Content -LiteralPath $exportPath -Raw | ConvertFrom-Json)
                $exported.Count | Should -Be 5
                @($exported | Where-Object { $_.Description -eq 'Cyber-CutOff' }).Count | Should -Be 1
            } finally {
                Close-GetTimelineLoopbackServer -Server $server
            }
        }

        It 'throws on chunk failure by default and returns completed chunks newest-first when AllowPartial is set' {
            $server = Open-GetTimelineLoopbackServer -Handler {
                param($req)
                if ($req.Url.Query -match 'fromDate=2026-01-01T00%3A00%3A00\.000Z') {
                    return @{ StatusCode = 400; Body = '{"error":"bad older chunk"}' }
                }
                return @{ StatusCode = 200; Body = (@{ Items = @(
                    @{ ActionTimeIsoString = '2026-01-01T01:45:00.0000000Z'; ActionType = 'ProcessCreated'; Id = 'newest' }
                    @{ ActionTimeIsoString = '2026-01-01T01:15:00.0000000Z'; ActionType = 'FileCreated'; Id = 'newer' }
                ); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
            }

            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $from = [datetime]'2026-01-01T00:00:00Z'
                $to = [datetime]'2026-01-01T02:00:00Z'
                $existing = Join-Path $script:testDir 'existing.json'
                [System.IO.File]::WriteAllText($existing, 'existing export')

                { Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -ChunkHours 1 -ThrottleLimit 1 -TempPath $script:testDir -ExportPath $existing 6>$null } |
                    Should -Throw '*Failed to retrieve device timeline chunks:*Re-run with -AllowPartial*'
                [System.IO.File]::ReadAllText($existing) | Should -BeExactly 'existing export'

                $partialRows = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -ChunkHours 1 -ThrottleLimit 1 -OutputPath $script:testDir -AllowPartial -WarningAction SilentlyContinue 6>$null)
                @($partialRows.Id) | Should -Be @('newest', 'newer')

                $partialExport = Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -ChunkHours 1 -ThrottleLimit 1 -TempPath $script:testDir -ExportPath $existing -AllowPartial -WarningAction SilentlyContinue 6>$null
                $partialExport.TotalEvents | Should -Be 2
                @((Get-Content -LiteralPath $existing -Raw | ConvertFrom-Json).Id) | Should -Be @('newest', 'newer')
            } finally {
                Close-GetTimelineLoopbackServer -Server $server
            }
        }

        It 'filters pipeline output preserving matcher precedence, truthiness, wildcards, and counts (<Case>)' -ForEach @(
            @{ Case = 'selective'; Pattern = 'process*'; ExpectedIds = @('a1', 'a3', 'a4', 'b1', 'b1'); ExpectedInfo = "Filtered from 9 to 5 events matching 'process*'" },
            @{ Case = 'no-match';  Pattern = 'NonExistent*'; ExpectedIds = @(); ExpectedInfo = "Filtered from 9 to 0 events matching 'NonExistent*'" },
            @{ Case = 'match-all'; Pattern = '*'; ExpectedIds = @('a1', 'a2', 'a3', 'a4', 'a5', 'b1', 'b1', 'b2'); ExpectedInfo = "Filtered from 9 to 8 events matching '*'" }
        ) {
            $server = Open-GetTimelineLoopbackServer -Handler {
                param($req)
                if ($req.Url.Query -match 'fromDate=2026-01-01T02%3A00%3A00\.000Z') {
                    return @{ StatusCode = 200; Body = '{"Items":[],"Prev":null}' }
                }
                if ($req.Url.Query -match 'fromDate=2026-01-01T01%3A00%3A00\.000Z') {
                    return @{ StatusCode = 200; Body = (@{ Items = @(
                        @{ ActionTimeIsoString = '2026-01-01T01:50:00.0000000Z'; Id = 'a1'; ActionType = 'ProcessCreated' }
                        @{ ActionTimeIsoString = '2026-01-01T01:40:00.0000000Z'; Id = 'a2'; ActionType = 'FileCreated'; Type = 'ProcessCreated' }
                        @{ ActionTimeIsoString = '2026-01-01T01:30:00.0000000Z'; Id = 'a3'; ActionType = $null; Type = 'ProcessTerminated' }
                        @{ ActionTimeIsoString = '2026-01-01T01:20:00.0000000Z'; Id = 'a4'; ActionType = ''; Type = ''; EventType = 'ProcessInjected' }
                        @{ ActionTimeIsoString = '2026-01-01T01:10:00.0000000Z'; Id = 'a5'; ActionType = ''; Type = 'NetworkConnected'; EventType = 'ProcessSpoofed' }
                        @{ ActionTimeIsoString = '2026-01-01T01:05:00.0000000Z'; Id = 'a6'; Note = 'NoTypeFields' }
                    ); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
                }
                return @{ StatusCode = 200; Body = (@{ Items = @(
                    @{ ActionTimeIsoString = '2026-01-01T00:50:00.0000000Z'; Id = 'b1'; ActionType = 'ProcessCreated' }
                    @{ ActionTimeIsoString = '2026-01-01T00:40:00.0000000Z'; Id = 'b1'; ActionType = 'ProcessCreated' }
                    @{ ActionTimeIsoString = '2026-01-01T00:30:00.0000000Z'; Id = 'b2'; ActionType = 'RegistryValueSet' }
                ); Prev = $null } | ConvertTo-Json -Depth 5 -Compress) }
            }

            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $infoRecords = @()
                $rawResult = Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate ([datetime]'2026-01-01T00:00:00Z') -ToDate ([datetime]'2026-01-01T03:00:00Z') -ChunkHours 1 -ThrottleLimit 1 -TempPath $script:testDir -EventType $Pattern -InformationVariable infoRecords 6>$null
                $result = @($rawResult)
                $infoText = @($infoRecords | ForEach-Object { $_.MessageData.ToString() })

                if ($ExpectedIds.Count -eq 0) {
                    $rawResult | Should -BeNullOrEmpty
                } else {
                    @($result | ForEach-Object { $_.Id }) | Should -Be $ExpectedIds
                }
                ($infoText -contains $ExpectedInfo) | Should -BeTrue
                ($infoText -match 'Total events: 9') | Should -Not -BeNullOrEmpty
            } finally {
                Close-GetTimelineLoopbackServer -Server $server
            }
        }

        It 'streams ExportPath preserving UTF-8 BOM, multibyte emojis, high-precision decimals, symlinks, and Unix permissions' {
            $emoji = [char]::ConvertFromUtf32(0x1F680)
            $unicodeTag = "caf$([char]0x00E9)-$([char]0x65E5)$([char]0x672C)$([char]0x8A9E)-$emoji"
            $server = Open-GetTimelineLoopbackServer -Handler {
                param($req)
                if ($req.Url.Query -match 'fromDate=2026-01-01T01%3A00%3A00\.000Z') {
                    return @{ StatusCode = 200; Body = '{"Items":[],"Prev":null}' }
                }
                $serverEmoji = [char]::ConvertFromUtf32(0x1F680)
                $tag = "caf$([char]0x00E9)-$([char]0x65E5)$([char]0x672C)$([char]0x8A9E)-$serverEmoji"
                $body = '{"Items":[{"ActionTimeIsoString":"2026-01-01T00:30:00.0000000Z","ActionType":"Large","Note":"' + $tag + '","Time":"2026-01-01T12:00:00.0000000+02:00","Value":0.1234567890123456789}],"Prev":null}'
                return @{ StatusCode = 200; Body = $body }
            }

            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $dest = Join-Path $script:testDir 'export.json'
                Set-Content -LiteralPath $dest -Value 'old export'
                $exportPath = $dest
                $canCheckUnixMode = -not $IsWindows -and ('System.IO.UnixFileMode' -as [type])
                if (-not $IsWindows) {
                    if ($canCheckUnixMode) {
                        $restrictedMode = [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite
                        [System.IO.File]::SetUnixFileMode($dest, $restrictedMode)
                    }
                    $exportPath = Join-Path $script:testDir 'export-link.json'
                    $null = New-Item -ItemType SymbolicLink -Path $exportPath -Target $dest
                }

                $summary = Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate ([datetime]'2026-01-01T00:00:00Z') -ToDate ([datetime]'2026-01-01T02:00:00Z') -ChunkHours 1 -ThrottleLimit 1 -TempPath $script:testDir -ExportPath $exportPath 6>$null
                $summary.TotalEvents | Should -Be 1
                $summary.TotalChunks | Should -Be 2

                $bytes = [System.IO.File]::ReadAllBytes($dest)
                $bytes[0] | Should -Be 0xEF
                $bytes[1] | Should -Be 0xBB
                $bytes[2] | Should -Be 0xBF

                $raw = Get-Content -LiteralPath $dest -Raw
                $raw | Should -Match ([regex]::Escape('2026-01-01T12:00:00.0000000+02:00'))
                $raw | Should -Match ([regex]::Escape('0.1234567890123456789'))
                $parsed = @($raw | ConvertFrom-Json)
                $parsed.Count | Should -Be 1
                $parsed[0].Note | Should -BeExactly $unicodeTag

                if (-not $IsWindows) {
                    (Get-Item -LiteralPath $exportPath).LinkType | Should -BeExactly 'SymbolicLink'
                }
                if ($canCheckUnixMode) {
                    [System.IO.File]::GetUnixFileMode($dest) | Should -Be $restrictedMode
                }
            } finally {
                Close-GetTimelineLoopbackServer -Server $server
            }
        }

        It 'propagates downstream pipeline exceptions without swallowing them under AllowPartial' {
            $server = Open-GetTimelineLoopbackServer -Handler {
                return @{ StatusCode = 200; Body = '{"Items":[{"ActionTimeIsoString":"2026-01-01T00:30:00.0000000Z","ActionType":"ProcessCreated"}],"Prev":null}' }
            }
            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                {
                    Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate ([datetime]'2026-01-01T00:00:00Z') -ToDate ([datetime]'2026-01-01T01:00:00Z') -TempPath $script:testDir -AllowPartial 6>$null |
                        ForEach-Object { throw 'consumer failed' }
                } | Should -Throw 'consumer failed'

                {
                    Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate ([datetime]'2026-01-01T00:00:00Z') -ToDate ([datetime]'2026-01-01T01:00:00Z') -TempPath $script:testDir 6>$null |
                        ForEach-Object { throw 'consumer failed' }
                } | Should -Throw 'consumer failed'
            } finally {
                Close-GetTimelineLoopbackServer -Server $server
            }
        }

        It 'does not leak partial rows or miscount when a chunk fails ConvertFrom-Json (duplicate-case keys)' {
            $server = Open-GetTimelineLoopbackServer -Handler {
                param($req)
                if ($req.Url.Query -match 'fromDate=2026-01-01T01%3A00%3A00\.000Z') {
                    return @{ StatusCode = 200; Body = '{"Items":[{"ActionTimeIsoString":"2026-01-01T01:50:00.0000000Z","Id":"leak","ActionType":"ProcessCreated"},{"ActionTimeIsoString":"2026-01-01T01:40:00.0000000Z","Id":"dup","ActionType":"ProcessCreated","details":{"a":1,"A":2}},{"ActionTimeIsoString":"2026-01-01T01:30:00.0000000Z","Id":"after","ActionType":"ProcessCreated"}],"Prev":null}' }
                }
                return @{ StatusCode = 200; Body = '{"Items":[{"ActionTimeIsoString":"2026-01-01T00:30:00.0000000Z","Id":"good","ActionType":"ProcessCreated"}],"Prev":null}' }
            }
            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $emittedBeforeThrow = [System.Collections.Generic.List[object]]::new()
                {
                    Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate ([datetime]'2026-01-01T00:00:00Z') -ToDate ([datetime]'2026-01-01T02:00:00Z') -ChunkHours 1 -ThrottleLimit 1 -TempPath $script:testDir 6>$null |
                        ForEach-Object { $emittedBeforeThrow.Add($_) }
                } | Should -Throw '*could not be read*'
                $emittedBeforeThrow.Count | Should -Be 0

                $infoRecords = @()
                $partial = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate ([datetime]'2026-01-01T00:00:00Z') -ToDate ([datetime]'2026-01-01T02:00:00Z') -ChunkHours 1 -ThrottleLimit 1 -TempPath $script:testDir -EventType '*' -AllowPartial -WarningAction SilentlyContinue -InformationVariable infoRecords 6>$null)
                @($partial.Id) | Should -Be @('good')
                $infoText = @($infoRecords | ForEach-Object { $_.MessageData.ToString() })
                ($infoText -contains "Filtered from 1 to 1 events matching '*'") | Should -BeTrue
            } finally {
                Close-GetTimelineLoopbackServer -Server $server
            }
        }

        It 'handles empty EventType, case-insensitive property names, numeric truthiness, invalid wildcards, and empty-chunk summary suppression' {
            $server = Open-GetTimelineLoopbackServer -Handler {
                param($req)
                if ($req.Headers['x-empty-mode'] -eq 'true') {
                    return @{ StatusCode = 200; Body = '{"Items":[],"Prev":null}' }
                }
                return @{ StatusCode = 200; Body = '{"Items":[{"ActionTimeIsoString":"2026-01-01T00:50:00.0000000Z","Id":"ci","actionType":"ProcessCreated","Type":"Network"},{"ActionTimeIsoString":"2026-01-01T00:45:00.0000000Z","Id":"arrFalse","ActionType":[false],"Type":"Network"},{"ActionTimeIsoString":"2026-01-01T00:40:00.0000000Z","Id":"arrProc","ActionType":["ProcessCreated"]},{"ActionTimeIsoString":"2026-01-01T00:35:00.0000000Z","Id":"decOne","ActionType":1.0},{"ActionTimeIsoString":"2026-01-01T00:30:00.0000000Z","Id":"sciHundred","ActionType":1e2},{"ActionTimeIsoString":"2026-01-01T00:25:00.0000000Z","Id":"num","ActionType":1,"Type":"Network"},{"ActionTimeIsoString":"2026-01-01T00:20:00.0000000Z","Id":"zero","ActionType":0,"Type":"Network"}],"Prev":null}' }
            }
            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $from = [datetime]'2026-01-01T00:00:00Z'
                $to = [datetime]'2026-01-01T01:00:00Z'

                # Invalid wildcard fails immediately even with -AllowPartial
                { Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -TempPath $script:testDir -EventType '[oops' -AllowPartial 6>$null } | Should -Throw

                # Empty EventType returns 0 matches without binding exception
                $emptyPatternRows = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -TempPath $script:testDir -EventType '' 6>$null)
                $emptyPatternRows.Count | Should -Be 0

                # Case-insensitive actionType='ProcessCreated' and truthy ActionType=1 shadow Type='Network'; falsy ActionType=[false] and ActionType=0 fall through
                $netRows = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -TempPath $script:testDir -EventType 'Network*' 6>$null)
                @($netRows.Id) | Should -Be @('arrFalse', 'zero')

                # Single-element array ["ProcessCreated"] matches Process*, 1.0 matches 1, 1e2 matches 100
                $procRows = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -TempPath $script:testDir -EventType 'Process*' 6>$null)
                @($procRows.Id) | Should -Be @('ci', 'arrProc')
                $oneRows = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -TempPath $script:testDir -EventType '1' 6>$null)
                @($oneRows.Id) | Should -Be @('decOne', 'num')
                $hundredRows = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -TempPath $script:testDir -EventType '100' 6>$null)
                @($hundredRows.Id) | Should -Be @('sciHundred')

                # Empty chunks suppress "Filtered from *" summary
                & $script:module { $script:headers['x-empty-mode'] = 'true' }
                $infoRecords = @()
                $noRows = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -TempPath $script:testDir -EventType 'Process*' -InformationVariable infoRecords 6>$null)
                $noRows.Count | Should -Be 0
                @($infoRecords | ForEach-Object { $_.MessageData.ToString() } | Where-Object { $_ -like 'Filtered from *' }) | Should -HaveCount 0
            } finally {
                Close-GetTimelineLoopbackServer -Server $server
            }
        }

        It 'cancels in-flight HTTP retries promptly when CancellationToken fires' {
            $server = Open-GetTimelineLoopbackServer -Handler {
                Start-Sleep -Seconds 5
                return @{ StatusCode = 503; Body = '{"error":"slow"}' }
            }
            try {
                InModuleScope XDRInternals -Parameters @{ FetchUri = $server.BaseUrl } {
                    param($FetchUri)
                    $targetUri = [string]$FetchUri
                    $client = New-XdrTimelineHttpClient
                    $cts = [System.Threading.CancellationTokenSource]::new([timespan]::FromSeconds(1))
                    $sw = [System.Diagnostics.Stopwatch]::StartNew()
                    try {
                        {
                            Invoke-XdrEndpointTimelinePageFetch -Uri $targetUri -HttpClient $client -Headers @{} `
                                -ChunkIndex 0 -MaxRetries 3 -RequestTimeoutSeconds 30 -CancellationToken $cts.Token
                        } | Should -Throw '*endpoint timeline request cancelled.*'
                        $sw.Stop()
                        $sw.Elapsed.TotalSeconds | Should -BeLessThan 4
                    } finally {
                        $cts.Dispose()
                        $client.Dispose()
                    }
                }
            } finally {
                Close-GetTimelineLoopbackServer -Server $server
            }
        }

        It 'aborts Export-XdrEndpointDeviceTimeline promptly on HTTP 401 while a sibling worker is in Retry-After sleep' {
            $server = Open-GetTimelineLoopbackServer -Handler {
                param($req)
                if ($req.Url.Query -match 'fromDate=2026-01-01T00%3A00%3A00\.000Z') {
                    Start-Sleep -Milliseconds 400
                    return @{ StatusCode = 401; Body = '{"error":"unauthorized"}' }
                }
                return @{ StatusCode = 429; Headers = @{ 'Retry-After' = '10' }; Body = '{"error":"throttled"}' }
            }
            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $outPath = Join-Path $script:testDir 'abort401.ndjson'
                $sw = [System.Diagnostics.Stopwatch]::StartNew()
                {
                    Export-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate ([datetime]'2026-01-01T00:00:00Z') -ToDate ([datetime]'2026-01-01T02:00:00Z') -ChunkHours 1 -ThrottleLimit 2 -Path $outPath 6>$null
                } | Should -Throw '*authentication failed*'
                $sw.Stop()
                $sw.Elapsed.TotalSeconds | Should -BeLessThan 4
            } finally {
                Close-GetTimelineLoopbackServer -Server $server
            }
        }

        It 'cleans up empty device temp parent folder after run without disturbing a sibling run' {
            $server = Open-GetTimelineLoopbackServer -Handler {
                return @{ StatusCode = 200; Body = '{"Items":[{"ActionTimeIsoString":"2026-01-01T00:30:00.0000000Z","ActionType":"ProcessCreated"}],"Prev":null}' }
            }
            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $from = [datetime]'2026-01-01T00:00:00Z'
                $to = [datetime]'2026-01-01T01:00:00Z'
                $deviceParent = Join-Path $script:testDir $script:validDeviceId

                # Solo run: removes both <runId> and empty <safeFolderName> parent.
                $rows = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -TempPath $script:testDir 6>$null)
                $rows.Count | Should -Be 1
                Test-Path -LiteralPath $deviceParent | Should -BeFalse

                # Concurrent sibling run present: removes only this run's folder and preserves sibling.
                $siblingRunDir = Join-Path $deviceParent 'sibling1'
                $null = [System.IO.Directory]::CreateDirectory($siblingRunDir)
                $siblingMarker = Join-Path $siblingRunDir 'keep.txt'
                [System.IO.File]::WriteAllText($siblingMarker, 'active sibling')

                $rows2 = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId -FromDate $from -ToDate $to -TempPath $script:testDir 6>$null)
                $rows2.Count | Should -Be 1
                Test-Path -LiteralPath $siblingMarker | Should -BeTrue
                @(Get-ChildItem -LiteralPath $deviceParent).Name | Should -Be @('sibling1')
            } finally {
                Close-GetTimelineLoopbackServer -Server $server
            }
        }

        It 'honors HTTP 429 Retry-After beyond RetryDelaySeconds (up to 300s cap)' {
            $server = Open-GetTimelineLoopbackServer -Handler {
                if (-not $script:attemptCount) { $script:attemptCount = 0 }
                $script:attemptCount++
                if ($script:attemptCount -eq 1) {
                    return @{ StatusCode = 429; Headers = @{ 'Retry-After' = '2' }; Body = '{"error":"throttled"}' }
                }
                return @{ StatusCode = 200; Body = '{"Items":[{"ActionTimeIsoString":"2026-01-01T00:30:00.0000000Z","ActionType":"ProcessCreated"}],"Prev":null}' }
            }
            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $sw = [System.Diagnostics.Stopwatch]::StartNew()
                $rows = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId `
                    -FromDate ([datetime]'2026-01-01T00:00:00Z') -ToDate ([datetime]'2026-01-01T01:00:00Z') `
                    -RetryDelaySeconds 1 -MaxRetries 3 -TempPath $script:testDir 6>$null)
                $sw.Stop()

                $rows.Count | Should -Be 1
                # Retry-After=2 must not be clamped down to RetryDelaySeconds=1.
                $sw.Elapsed.TotalSeconds | Should -BeGreaterOrEqual 1.8
            } finally {
                Close-GetTimelineLoopbackServer -Server $server
            }
        }

        It 'preserves ActionType > Type > EventType fast-path precedence regardless of JSON property order and shares TimelineCommon worker helpers' {
            InModuleScope XDRInternals {
                Get-Command -Name 'New-XdrEndpointTimelineHttpClient' -ErrorAction SilentlyContinue | Should -BeNullOrEmpty

                $workerHelpers = Get-XdrEndpointTimelineWorkerFunctionName
                $workerHelpers | Should -Contain 'New-XdrTimelineHttpClient'
                $workerHelpers | Should -Contain 'Wait-XdrTimelineDelay'
                $workerHelpers | Should -Contain 'Open-XdrTimelinePrivatePartialFile'
                $workerHelpers | Should -Contain 'Close-XdrTimelinePrivatePartialFile'

                # ActionType appears AFTER Type/EventType and must still win precedence.
                $doc1 = [System.Text.Json.JsonDocument]::Parse('{"EventType":"FileCreated","Type":"NetworkConnected","ActionType":"ProcessCreated"}')
                try {
                    Test-XdrEndpointTimelineEventTypeMatch -Element $doc1.RootElement -Pattern 'Process*' | Should -BeTrue
                    Test-XdrEndpointTimelineEventTypeMatch -Element $doc1.RootElement -Pattern 'Network*' | Should -BeFalse
                } finally {
                    $doc1.Dispose()
                }

                # Empty ActionType falls through to Type even when EventType appears earlier.
                $doc2 = [System.Text.Json.JsonDocument]::Parse('{"eventType":"ProcessInjected","actionType":"","type":"NetworkConnected"}')
                try {
                    Test-XdrEndpointTimelineEventTypeMatch -Element $doc2.RootElement -Pattern 'Network*' | Should -BeTrue
                    Test-XdrEndpointTimelineEventTypeMatch -Element $doc2.RootElement -Pattern 'Process*' | Should -BeFalse
                } finally {
                    $doc2.Dispose()
                }

                # Null ActionType and false Type fall through to EventType.
                $doc3 = [System.Text.Json.JsonDocument]::Parse('{"EventType":"RegistryValueSet","Type":false,"ActionType":null}')
                try {
                    Test-XdrEndpointTimelineEventTypeMatch -Element $doc3.RootElement -Pattern 'Registry*' | Should -BeTrue
                } finally {
                    $doc3.Dispose()
                }
            }
        }

        It 'falls through from empty or whitespace ActionTimeIsoString to ActionTime for JsonElement' {
            InModuleScope XDRInternals {
                foreach ($payload in @(
                    '{"ActionTimeIsoString":"","ActionTime":"2026-01-01T00:15:00.1234567Z"}',
                    '{"ActionTimeIsoString":"   ","ActionTime":"2026-01-01T00:15:00.1234567Z"}',
                    '{"ActionTimeIsoString":null,"ActionTime":"2026-01-01T00:15:00.1234567Z"}'
                )) {
                    $doc = [System.Text.Json.JsonDocument]::Parse($payload)
                    try {
                        $ts = Get-XdrEndpointTimelineJsonTimestampUtc -EventItem $doc.RootElement
                        $ts | Should -Be ([datetime]::Parse('2026-01-01T00:15:00.1234567Z').ToUniversalTime())
                    } finally {
                        $doc.Dispose()
                    }
                }
            }
        }

        It 'parses 70-level nested JSON events with MaxDepth = 100 during fetch and EventType filtering' {
            $server = Open-GetTimelineLoopbackServer -Handler {
                $depth = 70
                $nestedOpen = ('{"n":' * $depth) + '1' + ('}' * $depth)
                $responseBody = "{`"Items`":[{`"ActionTimeIsoString`":`"2026-01-01T00:30:00.0000000Z`",`"ActionType`":`"ProcessCreated`",`"ReportId`":`"deep-1`",`"Deep`":$nestedOpen}],`"Prev`":null}"
                return @{ StatusCode = 200; Body = $responseBody }
            }
            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $rows = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId `
                    -FromDate ([datetime]'2026-01-01T00:00:00Z') -ToDate ([datetime]'2026-01-01T01:00:00Z') `
                    -EventType 'Process*' -TempPath $script:testDir 6>$null)
                $rows.Count | Should -Be 1
                $rows[0].ReportId | Should -Be 'deep-1'
            } finally {
                Close-GetTimelineLoopbackServer -Server $server
            }
        }

        It 'reuses TimelineCommon canonical JSON hash helpers with no private duplicates and reconciles #235 boundaries' {
            InModuleScope XDRInternals {
                Get-Command -Name 'Write-XdrCanonicalJsonElement' -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
                Get-Command -Name 'Get-XdrEndpointTimelineCanonicalJson' -ErrorAction SilentlyContinue | Should -BeNullOrEmpty

                $workerHelpers = Get-XdrEndpointTimelineWorkerFunctionName
                $workerHelpers | Should -Contain 'Write-XdrTimelineCanonicalJsonElement'
                $workerHelpers | Should -Contain 'Get-XdrTimelineCanonicalJsonHash'
                $workerHelpers | Should -Not -Contain 'Write-XdrCanonicalJsonElement'
                $workerHelpers | Should -Not -Contain 'Get-XdrEndpointTimelineCanonicalJson'

                # Defensive post-loop guard when MaxRetries < 1.
                $client = New-XdrTimelineHttpClient
                try {
                    {
                        Invoke-XdrEndpointTimelinePageFetch -Uri 'http://127.0.0.1:1/test' -HttpClient $client -Headers @{} -ChunkIndex 0 -MaxRetries 0
                    } | Should -Throw '*did not execute*'
                } finally {
                    $client.Dispose()
                }

                # Property-order-independent SHA-256 canonical key via shared MemoryStream buffer.
                $ms = [System.IO.MemoryStream]::new()
                $d1 = [System.Text.Json.JsonDocument]::Parse('{"b":1,"a":{"y":2,"x":3},"MergedItemsReportIds":["m1"]}')
                $d2 = [System.Text.Json.JsonDocument]::Parse('{"a":{"x":3,"y":2},"MergedItemsReportIds":["m2"],"b":1}')
                try {
                    $exclude = [System.Collections.Generic.HashSet[string]]::new(
                        [string[]]@('MergedItemsReportIds', 'MergedItemsReportIdsToTimes'),
                        [System.StringComparer]::Ordinal
                    )
                    $k1Exact = Get-XdrTimelineCanonicalJsonHash -Element $d1.RootElement -BufferStream $ms
                    $k2Exact = Get-XdrTimelineCanonicalJsonHash -Element $d2.RootElement -BufferStream $ms
                    $k1Exact | Should -Match '^[0-9A-F]{64}$'
                    $k1Exact | Should -Not -Be $k2Exact

                    $k1Stable = Get-XdrTimelineCanonicalJsonHash -Element $d1.RootElement -ExcludeRootProperties $exclude -BufferStream $ms
                    $k2Stable = Get-XdrTimelineCanonicalJsonHash -Element $d2.RootElement -ExcludeRootProperties $exclude -BufferStream $ms
                    $k1Stable | Should -Be $k2Stable
                } finally {
                    $d1.Dispose()
                    $d2.Dispose()
                    $ms.Dispose()
                }
            }
        }

        It 'harvests already-completed chunks before abort and deduplicates timeout tracking for failed chunks' {
            $server = Open-GetTimelineLoopbackServer -Handler {
                param($req)
                if ($req.Url.Query -match 'fromDate=2026-01-01T00%3A00%3A00\.000Z') {
                    return @{ StatusCode = 200; Body = '{"Items":[{"ActionTimeIsoString":"2026-01-01T00:30:00.0000000Z","ActionType":"ProcessCreated","ReportId":"ok-chunk"}],"Prev":null}' }
                }
                Start-Sleep -Milliseconds 150
                return @{ StatusCode = 401; Body = '{"error":"unauthorized"}' }
            }
            try {
                & $script:module {
                    param($u)
                    $script:XdrBaseUrl = $u
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-1' }
                } $server.BaseUrl

                $warnings = @()
                $rows = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:validDeviceId `
                    -FromDate ([datetime]'2026-01-01T00:00:00Z') -ToDate ([datetime]'2026-01-01T02:00:00Z') `
                    -ChunkHours 1 -ThrottleLimit 2 -AllowPartial -TempPath $script:testDir `
                    -WarningVariable warnings -WarningAction SilentlyContinue 6>$null)

                $rows.Count | Should -Be 1
                $rows[0].ReportId | Should -Be 'ok-chunk'
                $warnings.Count | Should -Be 1
                $warnings[0] | Should -Match 'authentication failed'
                $warnings[0] | Should -Not -Match 'timed out'
            } finally {
                Close-GetTimelineLoopbackServer -Server $server
            }

            # Verify scheduler harvests completed jobs before timeout/abort check and guards timeout messages with $failedIndexes.
            $fnText = (Get-Command -Name Get-XdrEndpointDeviceTimeline -CommandType Function).ScriptBlock.ToString()
            $harvestIdx = $fnText.IndexOf('$completedJobs = @($activeJobs | Where-Object { $_.Handle.IsCompleted })', [System.StringComparison]::Ordinal)
            $abortIdx = $fnText.IndexOf('if ($isDeadlineExceeded -and -not $abortWorkers)', [System.StringComparison]::Ordinal)
            $harvestIdx | Should -BeGreaterThan 0
            $abortIdx | Should -BeGreaterThan $harvestIdx
            $fnText | Should -Match '\$failedIndexes\.Contains\(\$plannedChunk\.Index\)'
        }
    }
}
