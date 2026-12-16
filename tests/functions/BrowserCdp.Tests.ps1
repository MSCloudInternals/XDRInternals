Describe 'Browser DevTools deadlines' {
    BeforeAll {
        function Start-CdpFixture($Mode) {
            $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
            $listener.Start()
            $stop = [Threading.ManualResetEventSlim]::new()
            $server = [powershell]::Create()
            $serve = {
                param($Listener, $Stop, $Mode)
                $client = $Listener.AcceptTcpClient()
                try {
                    $stream = $client.GetStream()
                    $stream.ReadTimeout = 3000
                    $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::ASCII)
                    $null = $reader.ReadLine()
                    $key = $null
                    while ($line = $reader.ReadLine()) {
                        if ($line -match '^Sec-WebSocket-Key:\s*(.*)$') { $key = $Matches[1] }
                    }
                    if ($Mode -eq 'handshake') {
                        $null = $Stop.Wait(6000)
                        return
                    }
                    if ($Mode -eq 'http') {
                        $header = "HTTP/1.1 200 OK`r`nContent-Type: application/json`r`nContent-Length: 200`r`nConnection: close`r`n`r`n"
                        $bytes = [Text.Encoding]::ASCII.GetBytes($header)
                        $stream.Write($bytes, 0, $bytes.Length)
                        for ($i = 0; $i -lt 50 -and -not $Stop.IsSet; $i++) {
                            $stream.WriteByte(32)
                            $null = $Stop.Wait(120)
                        }
                        return
                    }

                    $magic = [Text.Encoding]::ASCII.GetBytes($key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
                    $accept = [Convert]::ToBase64String([Security.Cryptography.SHA1]::HashData($magic))
                    $header = "HTTP/1.1 101 Switching Protocols`r`nUpgrade: websocket`r`nConnection: Upgrade`r`nSec-WebSocket-Accept: $accept`r`n`r`n"
                    $bytes = [Text.Encoding]::ASCII.GetBytes($header)
                    $stream.Write($bytes, 0, $bytes.Length)
                    $options = [Net.WebSockets.WebSocketCreationOptions]::new()
                    $options.IsServer = $true
                    $socket = [Net.WebSockets.WebSocket]::CreateFromStream($stream, $options)
                    $cancel = [Threading.CancellationTokenSource]::new(6500)
                    try {
                        $bytes = [byte[]]::new(4096)
                        $frame = $socket.ReceiveAsync([ArraySegment[byte]]::new($bytes), $cancel.Token).GetAwaiter().GetResult()
                        $request = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($bytes, 0, $frame.Count))
                        if ($Mode -eq 'silent' -or $Mode -eq 'close') {
                            $null = $Stop.Wait(6000)
                            return $request.method
                        }
                        if ($Mode -eq 'success') {
                            # Split inside the multibyte letter to exercise decoding of the assembled message.
                            $prefix = '{"id":' + $request.id + ',"result":{"label":"caf'
                            $first = [byte[]]([Text.Encoding]::UTF8.GetBytes($prefix) + 0xc3)
                            $second = [byte[]](@(0xa9) + [Text.Encoding]::UTF8.GetBytes('"}}'))
                            $null = $socket.SendAsync([ArraySegment[byte]]::new($first), [Net.WebSockets.WebSocketMessageType]::Text, $false, $cancel.Token).GetAwaiter().GetResult()
                            $null = $socket.SendAsync([ArraySegment[byte]]::new($second), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cancel.Token).GetAwaiter().GetResult()
                            return $request.method
                        }

                        $event = if ($Mode -eq 'fragment') { ' ' } else { '{"id":0,"method":"Target.syntheticEvent"}' }
                        $bytes = [Text.Encoding]::UTF8.GetBytes($event)
                        for ($i = 0; $i -lt 50 -and -not $Stop.IsSet; $i++) {
                            $null = $socket.SendAsync([ArraySegment[byte]]::new($bytes), [Net.WebSockets.WebSocketMessageType]::Text, ($Mode -ne 'fragment'), $cancel.Token).GetAwaiter().GetResult()
                            $null = $Stop.Wait(120)
                        }
                    } finally {
                        $socket.Dispose()
                        $cancel.Dispose()
                    }
                } catch {
                    if ($_.Exception.GetBaseException() -isnot [IO.IOException] -and
                        $_.Exception.GetBaseException() -isnot [Net.Sockets.SocketException] -and
                        $_.Exception.GetBaseException() -isnot [Net.WebSockets.WebSocketException]) {
                        throw
                    }
                } finally {
                    $client.Dispose()
                }
            }
            $operation = $server.AddScript($serve).AddArgument($listener).AddArgument($stop).AddArgument($Mode).BeginInvoke()
            [pscustomobject]@{
                Port = $listener.LocalEndpoint.Port; Listener = $listener; Server = $server
                Operation = $operation; Stop = $stop
            }
        }

        function Close-CdpFixture($Fixture) {
            $Fixture.Stop.Set()
            $Fixture.Listener.Stop()
            try {
                if ($Fixture.Operation.AsyncWaitHandle.WaitOne(5000)) {
                    $Fixture.Server.EndInvoke($Fixture.Operation)
                } else {
                    $Fixture.Server.Stop()
                    throw 'The loopback DevTools fixture failed to exit.'
                }
            } finally {
                $Fixture.Server.Dispose()
                $Fixture.Stop.Dispose()
            }
        }
    }

    It 'bounds a <Mode> WebSocket with a single deadline' -ForEach @(
        @{ Mode = 'handshake' }
        @{ Mode = 'silent' }
        @{ Mode = 'events' }
        @{ Mode = 'fragment' }
    ) {
        $fixture = Start-CdpFixture $Mode
        try {
            & (Get-Module XDRInternals) {
                param($Port)
                $clock = [Diagnostics.Stopwatch]::StartNew()
                $deadline = [Diagnostics.Stopwatch]::GetTimestamp() + [long]([Diagnostics.Stopwatch]::Frequency * 0.8)
                { Invoke-XdrBrowserCdpCommand -WebSocketUrl "ws://127.0.0.1:$Port/" -Method 'Browser.getVersion' -DeadlineTimestamp $deadline } |
                    Should -Throw -ExceptionType ([TimeoutException]) -ExpectedMessage '*Browser.getVersion*timed out*'
                $clock.Elapsed.TotalSeconds | Should -BeLessThan 3
            } $fixture.Port
        } finally {
            $null = Close-CdpFixture $fixture
        }
    }

    It 'returns one result from a matching fragmented UTF-8 response' {
        $fixture = Start-CdpFixture success
        try {
            $result = @(& (Get-Module XDRInternals) {
                param($Port)
                Invoke-XdrBrowserCdpCommand -WebSocketUrl "ws://127.0.0.1:$Port/" -Method 'Browser.getVersion'
            } $fixture.Port)
            $result | Should -HaveCount 1
            $result[0].label | Should -BeExactly 'café'
        } finally {
            (Close-CdpFixture $fixture) | Should -Be 'Browser.getVersion'
        }
    }

    It 'bounds a DevTools HTTP discovery response that continuously sends bytes' {
        $fixture = Start-CdpFixture http
        try {
            & (Get-Module XDRInternals) {
                param($Port)
                $clock = [Diagnostics.Stopwatch]::StartNew()
                $deadline = [Diagnostics.Stopwatch]::GetTimestamp() + [long]([Diagnostics.Stopwatch]::Frequency * 0.8)
                { Get-XdrBrowserCdpVersion -Port $Port -DeadlineTimestamp $deadline } |
                    Should -Throw '*Timed out waiting for the browser DevTools endpoint*'
                $clock.Elapsed.TotalSeconds | Should -BeLessThan 3
            } $fixture.Port
        } finally {
            $null = Close-CdpFixture $fixture
        }
    }

    It 'uses the cleanup grace period and terminates only the owned process' {
        $fixture = Start-CdpFixture close
        $workers = [System.Collections.Generic.List[Diagnostics.Process]]::new()
        try {
            foreach ($unused in 1..2) {
                $info = [Diagnostics.ProcessStartInfo]::new((Get-Process -Id $PID).Path)
                $info.UseShellExecute = $false
                foreach ($argument in '-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 20') {
                    $info.ArgumentList.Add($argument)
                }
                $workers.Add([Diagnostics.Process]::Start($info))
            }
            $clock = [Diagnostics.Stopwatch]::StartNew()
            & (Get-Module XDRInternals) {
                param($Process, $Port)
                Stop-XdrBrowserProcess -Process $Process -BrowserWebSocketUrl "ws://127.0.0.1:$Port/" -CloseTimeoutMilliseconds 800
            } $workers[0] $fixture.Port
            $clock.Elapsed.TotalSeconds | Should -BeLessThan 3
            $workers[0].HasExited | Should -BeTrue
            $workers[1].HasExited | Should -BeFalse
        } finally {
            foreach ($worker in $workers) {
                if (-not $worker.HasExited) { $worker.Kill() }
                $null = $worker.WaitForExit(1000)
                $worker.Dispose()
            }
            (Close-CdpFixture $fixture) | Should -Be 'Browser.close'
        }
    }
}

Describe 'Browser authentication deadline propagation' {
    InModuleScope XDRInternals {
        BeforeEach {
            Mock Resolve-XdrBrowserPath { [pscustomobject]@{ Name = 'fixture'; Path = 'fixture' } }
            Mock Get-XdrBrowserFreeTcpPort { 9222 }
            Mock Resolve-XdrBrowserProfileConfiguration { @{ ProfilePath = 'fixture'; UsePrivateSession = $false } }
            Mock Initialize-XdrSsoProfile {}
            Mock Start-Sleep {}
            Mock Stop-XdrBrowserProcess {}
            Mock Remove-XdrBrowserProcessRedirectFiles {}
            Mock Start-XdrBrowserProcess {
                $process = [pscustomobject]@{ HasExited = $false }
                $process | Add-Member ScriptMethod Refresh {}
                $process
            }
            Mock Start-XdrSsoBrowserProcess {
                $process = [pscustomobject]@{ HasExited = $false }
                $process | Add-Member ScriptMethod Refresh {}
                $process
            }
            Mock Get-XdrSsoTenantList { @() }
        }

        It 'shares the browser-phase budget through startup and polling (<Mode>)' -ForEach @(
            @{ Mode = 'Browser' }
            @{ Mode = 'SSO' }
        ) {
            $deadlines = [System.Collections.Generic.List[long]]::new()
            Mock Get-XdrBrowserCdpVersion {
                $deadlines.Add($DeadlineTimestamp)
                @{ webSocketDebuggerUrl = 'ws://fixture/browser' }
            }
            Mock Get-XdrBrowserPreferredTargetContext {
                $deadlines.Add($DeadlineTimestamp)
                @{ WebSocketUrl = 'ws://fixture/page' }
            }
            Mock Get-XdrBrowserCookieJar {
                $deadlines.Add($DeadlineTimestamp)
                [pscustomobject]@{ name = 'sccauth'; domain = 'security.microsoft.com'; value = 'fixture-scc' }
                [pscustomobject]@{ name = 'XSRF-TOKEN'; domain = 'security.microsoft.com'; value = 'fixture-xsrf' }
            }

            $result = if ($Mode -eq 'Browser') {
                Invoke-XdrBrowserAuthentication -TimeoutSeconds 30
            } else {
                Invoke-XdrSsoAuthentication -TimeoutSeconds 30 -SkipTenantSelection -ProfilePath 'fixture'
            }
            $result.SccAuthCookieValue | Should -Be 'fixture-scc'
            $result.XsrfToken | Should -Be 'fixture-xsrf'
            $deadlines.Count | Should -Be 3
            ($deadlines | Select-Object -Unique) | Should -Be $deadlines[0]
            (Get-XdrBrowserRemainingMilliseconds $deadlines[0]) | Should -BeGreaterThan 0
            Should -Invoke Stop-XdrBrowserProcess -Exactly -Times 1 -ParameterFilter {
                $BrowserWebSocketUrl -eq 'ws://fixture/browser'
            }
        }

        It 'preserves the ESTS fallback if a later cookie poll times out (<Mode>)' -ForEach @(
            @{ Mode = 'Browser' }
            @{ Mode = 'SSO' }
        ) {
            $state = @{ Calls = 0 }
            Mock Get-XdrBrowserCdpVersion { @{ webSocketDebuggerUrl = 'ws://fixture/browser' } }
            Mock Get-XdrBrowserPreferredTargetContext { @{ WebSocketUrl = 'ws://fixture/page' } }
            Mock Get-XdrBrowserCookieJar {
                $state.Calls++
                if ($state.Calls -eq 1) {
                    return [pscustomobject]@{ name = 'ESTSAUTH'; domain = 'login.microsoftonline.com'; value = 'fixture-ests' }
                }
                throw [TimeoutException]::new('Fixture timeout')
            }
            Mock Get-XdrBrowserRemainingMilliseconds {
                if ($state.Calls -lt 2) { return 100 }
                0
            }

            $result = if ($Mode -eq 'Browser') {
                Invoke-XdrBrowserAuthentication -TimeoutSeconds 30
            } else {
                Invoke-XdrSsoAuthentication -TimeoutSeconds 30 -SkipTenantSelection -ProfilePath 'fixture'
            }
            $result.EstsAuthCookieValue | Should -Be 'fixture-ests'
            $state.Calls | Should -Be 2
            Should -Invoke Stop-XdrBrowserProcess -Exactly -Times 1
        }
    }
}
