Describe 'Endpoint device timeline page failure propagation (real loopback HTTP)' -Tag 'Functions', 'Endpoint', 'Timeline' {
    BeforeAll {
        $script:module = Get-Module -Name XDRInternals
        if (-not $script:module) {
            $script:module = Import-Module (Join-Path $PSScriptRoot '..\..\XDRInternals\XDRInternals.psd1') -PassThru -Force
        }
        $script:validDeviceId = 'a' * 40

        function Open-PageFailureLoopbackServer {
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

            $state = [System.Collections.Concurrent.ConcurrentDictionary[string, int]]::new()
            $ps = [powershell]::Create()
            [void]$ps.AddScript({
                param($Listener, $HandlerText, $StateMap)
                $handlerBlock = [scriptblock]::Create($HandlerText)
                while ($Listener.IsListening) {
                    try {
                        $ctx = $Listener.GetContext()
                    } catch {
                        break
                    }
                    try {
                        $result = & $handlerBlock $ctx.Request $StateMap
                        $statusCode = if ($result.StatusCode) { [int]$result.StatusCode } else { 200 }
                        $bodyText = if ($null -ne $result.Body) { [string]$result.Body } else { '' }
                        $ctx.Response.StatusCode = $statusCode
                        $ctx.Response.ContentType = if ($result.ContentType) { [string]$result.ContentType } else { 'application/json; charset=utf-8' }
                        if ($result.Headers) {
                            foreach ($h in $result.Headers.GetEnumerator()) {
                                $ctx.Response.Headers[[string]$h.Key] = [string]$h.Value
                            }
                        }
                        $bytes = [System.Text.Encoding]::UTF8.GetBytes($bodyText)
                        $ctx.Response.ContentLength64 = $bytes.Length
                        if ($bytes.Length -gt 0) {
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
            [void]$ps.AddParameter('StateMap', $state)
            $handle = $ps.BeginInvoke()

            return [PSCustomObject]@{
                BaseUrl      = "http://127.0.0.1:$port"
                HttpListener = $httpListener
                PowerShell   = $ps
                Handle       = $handle
            }
        }

        function Close-PageFailureLoopbackServer {
            param($Server)
            if (-not $Server) { return }
            try { $Server.HttpListener.Stop() } catch { $null = $_ }
            try { $Server.HttpListener.Close() } catch { $null = $_ }
            try { $Server.PowerShell.Stop() } catch { $null = $_ }
            try { $Server.PowerShell.Dispose() } catch { $null = $_ }
        }
    }

    BeforeEach {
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
    }

    It 'Get-XdrEndpointDeviceTimeline handles <Scenario>' -ForEach @(
        foreach ($scenario in 'null', '429', 'empty', 'partial', 'recovered', 'late429', 'repeat', 'exportAll', 'exportFiltered', 'pipelineFiltered') {
            @{ Scenario = $scenario }
        }
    ) {
        $devId = $script:validDeviceId
        $handler = switch ($Scenario) {
            { $_ -in 'exportAll', 'exportFiltered', 'pipelineFiltered' } {
                {
                    $body = '{"Items":[{"ActionTimeIsoString":"2026-01-01T00:30:00.0000000Z","ActionType":"First"},{"ActionTimeIsoString":"2026-01-01T00:20:00.0000000Z","Type":"Second","Time":"2026-01-01T12:00:00.0000000+02:00","Value":0.1234567890123456789}],"Prev":null}'
                    return @{ StatusCode = 200; Body = $body }
                }
            }
            'null' {
                { return @{ StatusCode = 200; Body = 'null' } }
            }
            '429' {
                { return @{ StatusCode = 429; Headers = @{ 'Retry-After' = '0' }; Body = '{"error":"rate limited"}' } }
            }
            'recovered' {
                {
                    param($req, $state)
                    $null = $req
                    $n = $state.AddOrUpdate('hits', 1, [Func[string, int, int]] { param($k, $v) $null = $k; $v + 1 })
                    if ($n -eq 1) {
                        return @{ StatusCode = 429; Headers = @{ 'Retry-After' = '0' }; Body = '{"error":"rate limited"}' }
                    }
                    return @{ StatusCode = 200; Body = '{"Items":[],"Prev":null}' }
                }
            }
            'late429' {
                {
                    param($req, $state)
                    $null = $state
                    if ($req.Url.Query -match 'ReportIdForScrolling=r1') {
                        return @{ StatusCode = 429; Headers = @{ 'Retry-After' = '0' }; Body = '{"error":"late 429"}' }
                    }
                    $prev = '/machines/' + ('a' * 40) + '/events?fromDate=2026-01-01T00:00:00.000Z&toDate=2026-01-01T00:30:00.0000000Z&pageSize=1000&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=r1'
                    return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-01-01T00:30:00.0000000Z'; ActionType = 'First' }); Prev = $prev } | ConvertTo-Json -Depth 5 -Compress) }
                }
            }
            'repeat' {
                {
                    $prev = '/machines/' + ('a' * 40) + '/events?fromDate=2026-01-01T00:00:00.000Z&toDate=2026-01-01T00:30:00.0000000Z&pageSize=1000&includeSentinelEvents=false&IsScrollingForward=False&ReportIdForScrolling=loop'
                    return @{ StatusCode = 200; Body = (@{ Items = @(@{ ActionTimeIsoString = '2026-01-01T00:30:00.0000000Z'; ActionType = 'First' }); Prev = $prev } | ConvertTo-Json -Depth 5 -Compress) }
                }
            }
            'empty' {
                { return @{ StatusCode = 200; Body = '{"Items":[],"Prev":null}' } }
            }
            'partial' {
                { return @{ StatusCode = 200; Body = '{"Items":[],"PartialResponseReasons":["fixture"],"Prev":null}' } }
            }
        }

        $server = Open-PageFailureLoopbackServer -Handler $handler
        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("xdr-get-pf-" + [guid]::NewGuid().ToString('N'))
        New-Item -Path $tempDir -ItemType Directory -Force | Out-Null

        try {
            & $script:module {
                param($u)
                $script:XdrBaseUrl = $u
                $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $script:headers = @{ 'x-tid' = 'tenant-1' }
            } $server.BaseUrl

            $arguments = @{
                DeviceId          = $devId
                FromDate          = [datetime]'2026-01-01T00:00:00Z'
                ToDate            = [datetime]'2026-01-01T01:00:00Z'
                OutputPath        = $tempDir
                MaxRetries        = if ($Scenario -in 'recovered', 'late429') { 2 } else { 1 }
                RetryDelaySeconds = 1
                ThrottleLimit     = 1
                ErrorAction       = 'Stop'
            }

            if ($Scenario -in 'exportAll', 'exportFiltered', 'late429', 'repeat') {
                $arguments.ExportPath = Join-Path $tempDir 'worker-export.json'
                if ($Scenario -ne 'exportAll') {
                    Set-Content -LiteralPath $arguments.ExportPath -Value 'existing destination'
                }
                if ($Scenario -eq 'exportFiltered') {
                    $arguments.EventType = 'Sec*'
                }
            } elseif ($Scenario -eq 'pipelineFiltered') {
                $arguments.TempPath = Join-Path $tempDir 'pipeline-filtered-temp'
                $arguments.Remove('OutputPath')
                $arguments.EventType = 'Sec*'
                $arguments.KeepTempFiles = $true
            }

            if ($Scenario -in 'exportAll', 'exportFiltered') {
                $summary = Get-XdrEndpointDeviceTimeline @arguments 6>$null
                $rows = @(Get-Content -LiteralPath $arguments.ExportPath -Raw | ConvertFrom-Json)
                $expected = if ($Scenario -eq 'exportAll') { @('First', 'Second') } else { @('Second') }
                $summary.TotalEvents | Should -Be $expected.Count
                $summary.TotalChunks | Should -Be 1
                @($rows | ForEach-Object { if ($_.ActionType) { $_.ActionType } else { $_.Type } }) | Should -Be $expected
                $raw = Get-Content -LiteralPath $arguments.ExportPath -Raw
                $raw | Should -Match ([regex]::Escape('2026-01-01T12:00:00.0000000+02:00'))
                $raw | Should -Match ([regex]::Escape('0.1234567890123456789'))
            } elseif ($Scenario -eq 'pipelineFiltered') {
                $rows = @(Get-XdrEndpointDeviceTimeline @arguments 6>$null)
                $rows | Should -HaveCount 1
                $rows[0].Type | Should -BeExactly 'Second'
                $tempChunks = @(Get-ChildItem -LiteralPath $arguments.TempPath -Filter '*.ndjson' -File -Recurse)
                $tempChunks | Should -HaveCount 1
                $rawLines = @(Get-Content -LiteralPath $tempChunks[0].FullName | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                $rawLines | Should -HaveCount 2
            } elseif ($Scenario -in 'late429', 'repeat') {
                { Get-XdrEndpointDeviceTimeline @arguments 6>$null } | Should -Throw '*timeline*'
                (Get-Content -LiteralPath $arguments.ExportPath -Raw) | Should -Match '^existing destination'
            } elseif ($Scenario -in 'empty', 'recovered') {
                @(Get-XdrEndpointDeviceTimeline @arguments 6>$null) | Should -HaveCount 0
            } else {
                { Get-XdrEndpointDeviceTimeline @arguments 6>$null } | Should -Throw '*timeline*'
            }
        } finally {
            Close-PageFailureLoopbackServer -Server $server
            if (Test-Path -LiteralPath $tempDir) {
                Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}
