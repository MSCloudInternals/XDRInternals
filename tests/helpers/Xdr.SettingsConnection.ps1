# Use the real snapshot and routing checks with an isolated session for each example.
function Initialize-XdrSettingsFixture {
    Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
    & (Get-Module XDRInternals) {
        $variables = $ExecutionContext.SessionState.PSVariable
        $saved = foreach ($name in 'session', 'headers', 'XdrBaseUrl', 'XdrConnection', 'XdrRetainedBrowserProfilePath', 'XdrCacheStore', 'XdrCacheRevocations') {
            $path = "script:$name"
            @{ Path = $path; Exists = $null -ne $variables.Get($path); Value = $variables.GetValue($path) }
            $variables.Set($path, $null)
        }
        $script:XdrCacheStore = @{}
        $script:XdrCacheRevocations = @{}
        $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
        $script:headers = @{
            'x-tid' = 'tenant-a'
            'tenant-id' = 'tenant-a'
            'X-XSRF-TOKEN' = 'RequestFixtureMarker'
        }
        @{ Saved = $saved; Session = $script:session; Headers = $script:headers }
    }
}

function Restore-XdrSettingsFixture {
    param($Fixture)
    & (Get-Module XDRInternals) {
        param($Saved)
        $variables = $ExecutionContext.SessionState.PSVariable
        foreach ($item in $Saved) {
            if ($item.Exists) { $variables.Set($item.Path, $item.Value) }
            else { $variables.Remove($item.Path) }
        }
    } $Fixture.Saved
}

# Exercise the native reader, then follow a redirect to a second origin on the same session.
function Assert-XdrSettingsRedirectIsolation {
    param(
        [Parameter(Mandatory)]$WebSession,
        [Parameter(Mandatory)][string]$Status,
        [Parameter(Mandatory)][string]$ResponseBody,
        [string]$RecoveryBody,
        [Parameter(Mandatory)][scriptblock]$ReadSettings
    )

    $source = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $destination = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $server = $null
    try {
        $source.Start()
        $destination.Start()
        $sourceUri = "http://127.0.0.1:$($source.LocalEndpoint.Port)"
        $destinationUri = "http://127.0.0.1:$($destination.LocalEndpoint.Port)"
        $WebSession.Headers['X-Original'] = 'original'
        $WebSession.Headers['Comparer'] = 'custom'
        $originalHeaders = $WebSession.Headers
        $cookies = $WebSession.Cookies
        $cookies.Add([uri]$sourceUri, [Net.Cookie]::new('fixture', 'original'))
        $WebSession.MaximumRedirection = 4

        $exchanges = @(
            @{ Listener = $source; Status = $Status; Body = $ResponseBody; Location = "$destinationUri/reader-redirect" }
            if ($RecoveryBody) {
                @{ Listener = $source; Status = '200 OK'; Body = $RecoveryBody; Location = '' }
            }
            @{ Listener = $source; Status = '302 Found'; Body = ''; Location = "$destinationUri/landing" }
            @{ Listener = $destination; Status = '200 OK'; Body = ''; Location = '' }
        )
        $server = Start-ThreadJob -ScriptBlock {
            foreach ($exchange in $using:exchanges) {
                $client = $exchange.Listener.AcceptTcpClientAsync().WaitAsync([TimeSpan]::FromSeconds(10)).GetAwaiter().GetResult()
                try {
                    $client.ReceiveTimeout = 4000
                    $stream = $client.GetStream()
                    $reader = [IO.StreamReader]::new($stream)
                    $requestLine = $reader.ReadLine()
                    $headers = @{}
                    while ($line = $reader.ReadLine()) {
                        $name, $value = $line -split ':', 2
                        $headers[$name] = $value.Trim()
                    }
                    $headers['Request-Line'] = $requestLine
                    $headers
                    $packet = "HTTP/1.1 $($exchange.Status)`r`nLocation: $($exchange.Location)`r`nContent-Type: application/json`r`nContent-Length: $($exchange.Body.Length)`r`nConnection: close`r`n`r`n$($exchange.Body)"
                    $stream.Write([Text.Encoding]::ASCII.GetBytes($packet))
                } finally {
                    $client.Dispose()
                }
            }
        }

        $nativeTransport = & (Get-Module XDRInternals) { (Get-Command Invoke-XdrPortalRequest).ScriptBlock }
        Mock Invoke-XdrPortalRequest {
            & $nativeTransport -Uri "$sourceUri/reader" -Method $Method -WebSession $WebSession -Headers $Headers -RawResponse:$RawResponse -SkipHttpErrorCheck:$SkipHttpErrorCheck -TimeoutSeconds 3
        } -ModuleName XDRInternals

        & $ReadSettings

        # Follow a refresh-like redirect with the same session and no request headers.
        $null = Invoke-WebRequest -Uri "$sourceUri/refresh" -WebSession $WebSession -OperationTimeoutSeconds 3
        $requests = @(Receive-Job -Job $server -Wait -ErrorAction Stop)
        $readCount = if ($RecoveryBody) { 2 } else { 1 }
        $requests.Count | Should -Be ($readCount + 2)
        foreach ($request in $requests[0..($readCount - 1)]) {
            $request['Request-Line'] | Should -BeLike 'GET /reader HTTP/*'
            $request['Content-Length'] | Should -BeNullOrEmpty
            $request['x-tid'] | Should -BeExactly 'tenant-a'
            $request['tenant-id'] | Should -BeExactly 'tenant-a'
            $request['X-XSRF-TOKEN'] | Should -BeExactly 'RequestFixtureMarker'
        }
        $requests[-2]['Request-Line'] | Should -BeLike 'GET /refresh HTTP/*'
        $requests[-1]['Request-Line'] | Should -BeLike 'GET /landing HTTP/*'
        foreach ($request in $requests[-2..-1]) {
            $request.ContainsKey('x-tid') | Should -BeFalse
            $request.ContainsKey('tenant-id') | Should -BeFalse
            $request.ContainsKey('X-XSRF-TOKEN') | Should -BeFalse
        }
        foreach ($request in $requests) {
            $request['X-Original'] | Should -BeExactly 'original'
            $request['Comparer'] | Should -BeExactly 'custom'
            $request['Cookie'] | Should -BeExactly 'fixture=original'
        }
        [object]::ReferenceEquals($WebSession.Headers, $originalHeaders) | Should -BeTrue
        [object]::ReferenceEquals($WebSession.Cookies, $cookies) | Should -BeTrue
        $WebSession.MaximumRedirection | Should -Be 4
    } finally {
        $source.Stop()
        $destination.Stop()
        if ($server) { Remove-Job -Job $server -Force }
    }
}
