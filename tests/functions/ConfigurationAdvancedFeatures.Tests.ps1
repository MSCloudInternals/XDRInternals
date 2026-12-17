Describe 'Get-XdrConfigurationAdvancedFeatures' -Tag 'Functions' {
    BeforeAll {
        $uri = 'https://security.microsoft.com/apiproxy/mtp/settings/mtpAdvancedFeaturesSetting'
        $json = '{"RedirectAlertsToAttackStory":false,"IsEnhancedTelemetryEnabled":true,"ExcludeSentinelAlertsFromXDRCorrelation":false,"SurfaceAlertDesc":true,"UseCasesOverIncidents":false,"Future":{"Flag":true,"flag":false,"Date":"2026-01-01T00:00:00Z"}}'
        $nativeTransport = & (Get-Module XDRInternals) { (Get-Command Invoke-XdrIsolatedHttpRequest).ScriptBlock }
    }

    It 'accepts a single recognized false value and preserves unknown keys and omissions' {
        $partial = '{"Count":0,"SurfaceAlertDesc":false,"surfaceAlertDesc":"future","Keys":null}'
        Mock Invoke-XdrIsolatedHttpRequest { @{ StatusCode = 200; Settings = (ConvertFrom-Json -InputObject $partial -AsHashtable -NoEnumerate -DateKind String) } } -ModuleName XDRInternals
        ConvertTo-Json -InputObject (Get-XdrConfigurationAdvancedFeatures) -Compress | Should -BeExactly $partial
        ConvertTo-Json -InputObject (Get-XdrConfigurationAdvancedFeatures) -Compress | Should -BeExactly $partial
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'preserves the <Label> nullable settings shape on cold, warm, and forced reads' -ForEach @(
        @{ Label = 'ShareMyLabs'; BooleanCount = 2; NullCount = 3; Content = '{"RedirectAlertsToAttackStory":null,"IsEnhancedTelemetryEnabled":false,"ExcludeSentinelAlertsFromXDRCorrelation":null,"SurfaceAlertDesc":true,"UseCasesOverIncidents":null}' }
        @{ Label = 'LAB2'; BooleanCount = 1; NullCount = 4; Content = '{"RedirectAlertsToAttackStory":null,"IsEnhancedTelemetryEnabled":null,"ExcludeSentinelAlertsFromXDRCorrelation":null,"SurfaceAlertDesc":false,"UseCasesOverIncidents":null}' }
        @{ Label = 'all-null subset'; BooleanCount = 0; NullCount = 1; Content = '{"SurfaceAlertDesc":null}' }
    ) {
        Mock Invoke-XdrIsolatedHttpRequest { @{ StatusCode = 200; Settings = (ConvertFrom-Json -InputObject $Content -AsHashtable -NoEnumerate -DateKind String) } } -ModuleName XDRInternals

        foreach ($read in 'cold', 'warm', 'forced') {
            $settings = Get-XdrConfigurationAdvancedFeatures -Force:($read -eq 'forced')
            @($settings.get_Values() | Where-Object { $_ -is [bool] }).Count | Should -Be $BooleanCount
            @($settings.get_Values() | Where-Object { $null -eq $_ }).Count | Should -Be $NullCount
            ConvertTo-Json -InputObject $settings -Compress | Should -BeExactly $Content
        }
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    BeforeEach {
        $originalCache = & (Get-Module XDRInternals) {
            $original = $script:XdrCacheStore
            $script:XdrCacheStore = @{}
            $original
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot {
            $connection
        } -ModuleName XDRInternals
        $connection = [pscustomobject]@{
            TenantId = 'tenant-a'
            TenantHeader = 'tenant-a'
            Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            Headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a'; 'X-XSRF-TOKEN' = 'RequestFixtureMarker' }
        }
    }

    AfterEach {
        & (Get-Module XDRInternals) { $script:XdrCacheStore = $originalCache }
    }

    It 'sends the exact bodyless GET and emits one native object on cold and warm reads' {
        Mock Invoke-XdrIsolatedHttpRequest { @{ StatusCode = 200; Settings = (ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -DateKind String) } } -ModuleName XDRInternals

        foreach ($read in 1..2) {
            $results = @(Get-XdrConfigurationAdvancedFeatures)
            $results.Count | Should -Be 1
            $results[0] | Should -BeOfType ([System.Management.Automation.OrderedHashtable])
            ConvertTo-Json -InputObject $results[0] -Depth 5 -Compress | Should -BeExactly $json
        }

        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Request.Uri -ceq $uri -and $Request.Method -ceq 'Get' -and -not $Request.ContainsKey('Body') -and
            [object]::ReferenceEquals($Request.WebSession, $connection.Session) -and
            [object]::ReferenceEquals($Request.Headers, $connection.Headers)
        }
    }

    It 'scopes Force to the active tenant and retries after an unsuccessful refresh' {
        $response = @{ StatusCode = 200; Settings = (ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -DateKind String) }
        Mock Invoke-XdrIsolatedHttpRequest { $response } -ModuleName XDRInternals
        $tenantA = $connection
        $null = Get-XdrConfigurationAdvancedFeatures

        $connection = [pscustomobject]@{
            TenantId = 'tenant-b'
            TenantHeader = 'tenant-b'
            Session = $tenantA.Session
            Headers = @{ 'x-tid' = 'tenant-b'; 'tenant-id' = 'tenant-b' }
        }
        $response.Settings = ConvertFrom-Json -AsHashtable -DateKind String -InputObject ($json.Replace('"SurfaceAlertDesc":true', '"SurfaceAlertDesc":false'))
        (Get-XdrConfigurationAdvancedFeatures).SurfaceAlertDesc | Should -BeFalse
        $response.StatusCode = 403
        { Get-XdrConfigurationAdvancedFeatures -Force } | Should -Throw '*HTTP 403*'
        $response.StatusCode = 200
        $response.Settings = ConvertFrom-Json -InputObject $json -AsHashtable -DateKind String
        $response.InvalidJson = $false
        (Get-XdrConfigurationAdvancedFeatures).SurfaceAlertDesc | Should -BeTrue
        $response.Settings = ConvertFrom-Json -AsHashtable -DateKind String -InputObject ($json.Replace('"SurfaceAlertDesc":true', '"SurfaceAlertDesc":false'))
        (Get-XdrConfigurationAdvancedFeatures -Force).SurfaceAlertDesc | Should -BeFalse
        (Get-XdrConfigurationAdvancedFeatures).SurfaceAlertDesc | Should -BeFalse

        $connection = $tenantA
        (Get-XdrConfigurationAdvancedFeatures).SurfaceAlertDesc | Should -BeTrue
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 5
    }

    It 'rejects <Label> before caching and keeps body and header values out of the error' -ForEach @(
        @{ Label = 'a bodyless response'; Content = ''; Expected = '*invalid JSON*' }
        @{ Label = 'HTML'; Content = '<html>ResponseFixtureMarker</html>'; Expected = '*invalid JSON*' }
        @{ Label = 'truncated JSON'; Content = '{"a":"ResponseFixtureMarker"'; Expected = '*invalid JSON*' }
        @{ Label = 'an array'; Content = '[{"a":"ResponseFixtureMarker"}]'; Expected = '*settings object*' }
        @{ Label = 'null'; Content = 'null'; Expected = '*settings object*' }
        @{ Label = 'an error object'; Content = '{"error":{"message":"ResponseFixtureMarker"}}'; Expected = '*reported a failure*' }
        @{ Label = 'unknown keys only'; Content = '{"Future":false}'; Expected = '*no recognized settings*' }
        @{ Label = 'an incorrectly cased key'; Content = '{"surfaceAlertDesc":false}'; Expected = '*no recognized settings*' }
        @{ Label = 'a key with an invisible extra character'; Content = '{"SurfaceAlert\u200bDesc":false}'; Expected = '*no recognized settings*' }
        @{ Label = 'an error mixed with settings'; Extra = ',"error":{"message":"ResponseFixtureMarker"}'; Expected = '*reported a failure*' }
        @{ Label = 'explicit failure mixed with settings'; Extra = ',"Success":false,"message":"ResponseFixtureMarker"'; Expected = '*reported a failure*' }
        @{ Label = 'a string setting mixed with valid Booleans'; Replacement = '"ResponseFixtureMarker"'; Expected = '*neither Boolean nor null*' }
        @{ Label = 'an object setting mixed with valid Booleans'; Replacement = '{"message":"ResponseFixtureMarker"}'; Expected = '*neither Boolean nor null*' }
        @{ Label = 'a numeric setting mixed with valid Booleans'; Replacement = '0'; Expected = '*neither Boolean nor null*' }
    ) {
        $body = if ($Extra) {
            $json.Substring(0, $json.Length - 1) + $Extra + '}'
        } elseif ($Replacement) {
            $json.Replace('"SurfaceAlertDesc":true', '"SurfaceAlertDesc":' + $Replacement)
        } else {
            $Content
        }
        $response = @{ StatusCode = 200; InvalidJson = $Expected -eq '*invalid JSON*' }
        if (-not $response.InvalidJson) {
            $response.Settings = ConvertFrom-Json -InputObject $body -AsHashtable -NoEnumerate -DateKind String
        }
        Mock Invoke-XdrIsolatedHttpRequest { $response } -ModuleName XDRInternals

        $errorsBefore = @($global:Error)
        $emitted = [System.Collections.Generic.List[object]]::new()
        { Get-XdrConfigurationAdvancedFeatures | ForEach-Object { $emitted.Add($_) } } | Should -Throw $Expected
        $emitted.Count | Should -Be 0
        $newErrors = @($global:Error | Where-Object { $_ -notin $errorsBefore })
        [System.Management.Automation.PSSerializer]::Serialize($newErrors, 12) |
            Should -Not -Match '(Request|Response)FixtureMarker'

        $response.Settings = ConvertFrom-Json -InputObject $json -AsHashtable -DateKind String
        $response.InvalidJson = $false
        (Get-XdrConfigurationAdvancedFeatures).SurfaceAlertDesc | Should -BeTrue
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'rejects a tenant change during the request' {
        Mock Invoke-XdrIsolatedHttpRequest {
            $connection.Headers['x-tid'] = 'tenant-b'
            @{ StatusCode = 200; Settings = (ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -DateKind String) }
        } -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot {
            [pscustomobject]@{
                Session = $connection.Session
                Headers = $connection.Headers
                TenantId = $connection.Headers['x-tid']
                TenantHeader = $connection.Headers['tenant-id']
            }
        } -ModuleName XDRInternals

        { Get-XdrConfigurationAdvancedFeatures } | Should -Throw '*connection changed*'
        { Get-XdrConfigurationAdvancedFeatures } | Should -Throw '*matching tenant headers*'
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1
        $cache = & (Get-Module XDRInternals) { Get-XdrCache -CacheKey GetXdrConfigurationAdvancedFeatures -TenantId tenant-a }
        $cache | Should -BeNullOrEmpty
    }

    It 'keeps native request headers out of a later cross-origin redirect after HTTP <Status>' -ForEach @(
        @{ Status = '200 OK' }
        @{ Status = '302 Found' }
        @{ Status = '403 Forbidden' }
    ) {
        $source = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $destination = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $server = $null
        try {
            $source.Start()
            $destination.Start()
            $sourceUri = "http://127.0.0.1:$($source.LocalEndpoint.Port)"
            $destinationUri = "http://127.0.0.1:$($destination.LocalEndpoint.Port)"
            $webSession = $connection.Session
            $webSession.Headers['X-Original'] = 'original'
            $webSession.Headers['Comparer'] = 'custom'
            $originalHeaders = $webSession.Headers
            $cookies = $webSession.Cookies
            $cookies.Add([uri]$sourceUri, [Net.Cookie]::new('fixture', 'original'))
            $webSession.MaximumRedirection = 4

            $server = Start-ThreadJob -ArgumentList $source, $destination, $destinationUri, $Status, $json -ScriptBlock {
                param($Origin, $Target, $TargetUri, $ReaderStatus, $SettingsBody)
                $exchanges = @(
                    @{ Listener = $Origin; Status = $ReaderStatus; Body = $SettingsBody; Location = "$TargetUri/reader-redirect" }
                    @{ Listener = $Origin; Status = '302 Found'; Body = ''; Location = "$TargetUri/landing" }
                    @{ Listener = $Target; Status = '200 OK'; Body = ''; Location = '' }
                )
                foreach ($exchange in $exchanges) {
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

            Mock Invoke-XdrIsolatedHttpRequest {
                $Request.Uri = "$sourceUri/reader"
                $Request.ConnectionTimeoutSeconds = 3
                $Request.OperationTimeoutSeconds = 3
                & $nativeTransport -Request $Request -Send $Send
            } -ModuleName XDRInternals

            if ($Status -eq '200 OK') {
                (Get-XdrConfigurationAdvancedFeatures).SurfaceAlertDesc | Should -BeTrue
            } else {
                { Get-XdrConfigurationAdvancedFeatures } | Should -Throw "*HTTP $($Status.Split(' ')[0])*"
            }

            # Follow a refresh-like redirect with the same session and no request headers.
            $null = Invoke-WebRequest -Uri "$sourceUri/refresh" -WebSession $webSession -OperationTimeoutSeconds 3
            $requests = @(Receive-Job -Job $server -Wait -ErrorAction Stop)
            $requests.Count | Should -Be 3
            $requests[0]['Request-Line'] | Should -BeLike 'GET /reader HTTP/*'
            $requests[0]['x-tid'] | Should -BeExactly 'tenant-a'
            $requests[0]['tenant-id'] | Should -BeExactly 'tenant-a'
            $requests[0]['X-XSRF-TOKEN'] | Should -BeExactly 'RequestFixtureMarker'
            $requests[2]['Request-Line'] | Should -BeLike 'GET /landing HTTP/*'
            foreach ($request in $requests[1..2]) {
                $request.ContainsKey('x-tid') | Should -BeFalse
                $request.ContainsKey('tenant-id') | Should -BeFalse
                $request.ContainsKey('X-XSRF-TOKEN') | Should -BeFalse
            }
            foreach ($request in $requests) {
                $request['X-Original'] | Should -BeExactly 'original'
                $request['Comparer'] | Should -BeExactly 'custom'
                $request['Cookie'] | Should -BeExactly 'fixture=original'
            }
            [object]::ReferenceEquals($webSession.Headers, $originalHeaders) | Should -BeTrue
            [object]::ReferenceEquals($webSession.Cookies, $cookies) | Should -BeTrue
            $webSession.MaximumRedirection | Should -Be 4
        } finally {
            $source.Stop()
            $destination.Stop()
            if ($server) { Remove-Job -Job $server -Force }
        }
    }
}
