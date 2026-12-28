Describe 'Get-XdrEndpointOnboardingActivator' -Tag 'Functions', 'Endpoint' {
    BeforeAll {
        $script:activatorWebRequest = Get-Command Invoke-WebRequest -CommandType Cmdlet
        $script:activatorRedirect = InModuleScope XDRInternals { Get-Command Invoke-XdrRedirectCapturingWebRequest -CommandType Function }
    }

    BeforeEach {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
        $originalState = InModuleScope XDRInternals {
            $state = @{
                XdrCacheStore = $script:XdrCacheStore
                session = $script:session
                headers = $script:headers
                XdrRetainedBrowserProfilePath = $script:XdrRetainedBrowserProfilePath
                Existing = @('XdrCacheStore', 'session', 'headers', 'XdrRetainedBrowserProfilePath' |
                    Where-Object { Test-Path "Variable:script:$_" })
            }
            $script:XdrCacheStore = @{}
            $script:session = $null
            $script:headers = @{}
            $state
        }
        Set-XdrConnectionSettings -SccAuth fixture -Xsrf ActivatorFixtureRequestMarker -TenantId tenant-a
    }

    AfterEach {
        InModuleScope XDRInternals -Parameters @{ OriginalState = $originalState } {
            $script:XdrCacheStore = $OriginalState.XdrCacheStore
            $script:session = $OriginalState.session
            $script:headers = $OriginalState.headers
            $script:XdrRetainedBrowserProfilePath = $OriginalState.XdrRetainedBrowserProfilePath
            foreach ($name in 'XdrCacheStore', 'session', 'headers', 'XdrRetainedBrowserProfilePath') {
                if ($name -notin $OriginalState.Existing) {
                    Remove-Item "Variable:script:$name"
                }
            }
        }
        $connectionHttp.Unexpected | Should -BeFalse
    }

    It 'preserves a bare <Count>-item HTTP array and warms the cache' -ForEach @(
        @{ Count = 0; Json = '[]' }
        @{ Count = 1; Json = '[{"Name":"first","Timestamp":"2026-01-01T00:00:00Z","Extra":{"Flag":true}}]' }
        @{ Count = 2; Json = '[{"Name":"second"},{"Name":"first"}]' }
    ) {
        Mock Invoke-XdrPortalRequest {
            @{ StatusCode = 200; Content = $Json }
        } -ModuleName XDRInternals

        $fresh = @(Get-XdrEndpointOnboardingActivator)
        $warm = @(Get-XdrEndpointOnboardingActivator)
        foreach ($result in @($fresh, $warm)) {
            $result.Count | Should -Be $Count
            foreach ($item in $result) { $item | Should -BeOfType ([pscustomobject]) }
            ConvertTo-Json -InputObject $result -Depth 5 -Compress | Should -BeExactly $Json
        }
        InModuleScope XDRInternals -Parameters @{ ExpectedCount = $Count } {
            $cached = Get-XdrCache -CacheKey GetXdrEndpointOnboardingActivatorList -TenantId tenant-a
            ($cached.Value -is [object[]]) | Should -BeTrue
            $cached.Value.Count | Should -Be $ExpectedCount
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Method -eq 'Get' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/packages/DownloadOnboardingWindowsActivator/List' -and
            $Headers['x-tid'] -eq 'tenant-a' -and $null -ne $WebSession
        }
    }

    It 'emits individual rows compatible with script block and property filters' {
        Mock Invoke-XdrPortalRequest {
            @{ StatusCode = 200; Content = '[{"Name":"first"},{"Name":"second"}]' }
        } -ModuleName XDRInternals

        $names = @(foreach ($row in (Get-XdrEndpointOnboardingActivator)) { $row.Name })
        ($names -join ',') | Should -BeExactly 'first,second'
        $byIndex = @(Get-XdrEndpointOnboardingActivator | Where-Object { $_.Name -eq 'second' })
        $byProperty = @(Get-XdrEndpointOnboardingActivator | Where-Object Name -eq 'second')
        foreach ($match in @($byIndex, $byProperty)) {
            $match.Count | Should -Be 1
            $match[0].Name | Should -BeExactly 'second'
        }
    }

    It 'keeps both lists and tenants isolated through a failed forced refresh and retry' {
        Mock Invoke-XdrPortalRequest {
            if (([string]$Uri).EndsWith('/ListHidden')) {
                return @{ StatusCode = 200; Content = '[]' }
            }
            @{ StatusCode = 200; Content = '[{"Tenant":"' + $Headers['x-tid'] + '"}]' }
        } -ModuleName XDRInternals

        (@(Get-XdrEndpointOnboardingActivator)[0]).Tenant | Should -Be 'tenant-a'
        @(Get-XdrEndpointOnboardingActivator -Hidden).Count | Should -Be 0
        Invoke-XdrOfflineSetup -DataMock Invoke-XdrPortalRequest {
            Set-XdrConnectionSettings -SccAuth fixture -Xsrf ActivatorFixtureRequestMarker -TenantId tenant-b
        }
        (@(Get-XdrEndpointOnboardingActivator)[0]).Tenant | Should -Be 'tenant-b'
        @(Get-XdrEndpointOnboardingActivator -Hidden).Count | Should -Be 0

        Mock Invoke-XdrPortalRequest { @{ StatusCode = 200; Content = '[{"Tenant":"partial"},null]' } } -ModuleName XDRInternals -ParameterFilter {
            $Headers['x-tid'] -eq 'tenant-b' -and ([string]$Uri).EndsWith('/List')
        }
        $emitted = [System.Collections.Generic.List[object]]::new()
        { Get-XdrEndpointOnboardingActivator -Force | ForEach-Object { $emitted.Add($_) } } | Should -Throw '*Expected an array*'
        $emitted.Count | Should -Be 0
        @(Get-XdrEndpointOnboardingActivator -Hidden).Count | Should -Be 0
        { Get-XdrEndpointOnboardingActivator } | Should -Throw '*Expected an array*'

        Mock Invoke-XdrPortalRequest { @{ StatusCode = 200; Content = '[{"Tenant":"tenant-b-recovered"}]' } } -ModuleName XDRInternals -ParameterFilter {
            $Headers['x-tid'] -eq 'tenant-b' -and ([string]$Uri).EndsWith('/List')
        }
        (@(Get-XdrEndpointOnboardingActivator)[0]).Tenant | Should -Be 'tenant-b-recovered'
        (@(Get-XdrEndpointOnboardingActivator)[0]).Tenant | Should -Be 'tenant-b-recovered'

        Invoke-XdrOfflineSetup -DataMock Invoke-XdrPortalRequest {
            Set-XdrConnectionSettings -SccAuth fixture -Xsrf ActivatorFixtureRequestMarker -TenantId tenant-a
        }
        (@(Get-XdrEndpointOnboardingActivator)[0]).Tenant | Should -Be 'tenant-a'
        @(Get-XdrEndpointOnboardingActivator -Hidden).Count | Should -Be 0
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 7
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
            $Method -eq 'Get' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/packages/DownloadOnboardingWindowsActivator/ListHidden'
        }
    }

    It 'rejects <Label> without caching it' -ForEach @(
        @{ Label = 'an object wrapper'; Json = '{"value":[]}' }
        @{ Label = 'a single object'; Json = '{"Name":"first"}' }
        @{ Label = 'a JSON string'; Json = '"[]"' }
        @{ Label = 'null'; Json = 'null' }
        @{ Label = 'an empty body'; Json = '' }
        @{ Label = 'an HTML response'; Json = '<html>fixture</html>' }
        @{ Label = 'an invalid JSON response'; Json = '[{"Name":' }
        @{ Label = 'an unclosed array'; Json = '[{"Id":1}' }
        @{ Label = 'an unclosed array after a comma'; Json = '[{"Id":1},' }
        @{ Label = 'an incomplete final object'; Json = '[{"Id":1},{"Id":2' }
        @{ Label = 'a trailing comma'; Json = '[{"Id":1},]' }
        @{ Label = 'duplicate JSON keys'; Json = '[{"Id":1,"Id":2}]' }
        @{ Label = 'a nested array entry'; Json = '[[]]' }
        @{ Label = 'a primitive entry'; Json = '[1]' }
    ) {
        Mock Invoke-XdrPortalRequest { @{ StatusCode = 200; Content = $Json } } -ModuleName XDRInternals
        $emitted = [System.Collections.Generic.List[object]]::new()
        { Get-XdrEndpointOnboardingActivator -Hidden | ForEach-Object { $emitted.Add($_) } } | Should -Throw '*Windows onboarding activator*'
        $emitted.Count | Should -Be 0
        Mock Invoke-XdrPortalRequest { @{ StatusCode = 200; Content = '[{"Id":3}]' } } -ModuleName XDRInternals
        (Get-XdrEndpointOnboardingActivator -Hidden).Id | Should -Be 3
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'rejects an HTTP error even if the response body matches the list shape' {
        Mock Invoke-XdrPortalRequest { @{ StatusCode = 403; Content = '[]' } } -ModuleName XDRInternals
        { Get-XdrEndpointOnboardingActivator } | Should -Throw '*HTTP 403*'
        Mock Invoke-XdrPortalRequest { @{ StatusCode = 200; Content = '[]' } } -ModuleName XDRInternals
        @(Get-XdrEndpointOnboardingActivator).Count | Should -Be 0
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'refuses to use a warm cache when the active tenant headers disagree' {
        Mock Invoke-XdrPortalRequest { @{ StatusCode = 200; Content = '[]' } } -ModuleName XDRInternals
        $null = Get-XdrEndpointOnboardingActivator
        InModuleScope XDRInternals { $script:headers['tenant-id'] = 'tenant-b' }
        { Get-XdrEndpointOnboardingActivator } | Should -Throw '*matching tenant headers*'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'rejects a replaced connection on the <Path> path without emitting a row' -ForEach @(
        @{ Path = 'warm' }
        @{ Path = 'cold' }
    ) {
        Mock Invoke-XdrPortalRequest { @{ StatusCode = 200; Content = '[{"Id":1}]' } } -ModuleName XDRInternals
        if ($Path -eq 'warm') {
            Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
            $null = Get-XdrEndpointOnboardingActivator
            Mock Get-XdrCache {
                & (Get-Module XDRInternals) { $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new() }
                @{ NotValidAfter = (Get-Date).AddMinutes(5); Value = @(@{ Id = 1 }) }
            } -ModuleName XDRInternals -ParameterFilter { $CacheKey -eq 'GetXdrEndpointOnboardingActivatorList' }
        } else {
            Mock Invoke-XdrPortalRequest {
                & (Get-Module XDRInternals) { $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new() }
                @{ StatusCode = 200; Content = '[{"Id":1}]' }
            } -ModuleName XDRInternals
        }
        $emitted = [System.Collections.Generic.List[object]]::new()
        { Get-XdrEndpointOnboardingActivator | ForEach-Object { $emitted.Add($_) } } | Should -Throw '*connection changed*'
        $emitted.Count | Should -Be 0
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        if ($Path -eq 'cold') {
            InModuleScope XDRInternals {
                Get-XdrCache -CacheKey GetXdrEndpointOnboardingActivatorList -TenantId tenant-a | Should -BeNullOrEmpty
            }
        }
    }

    It 'uses real loopback HTTP for <Label> and restores the session redirect limit' -ForEach @(
        @{ Label = 'an empty array'; Status = '200 OK'; Json = '[]'; Count = 0 }
        @{ Label = 'a singleton array with an ISO string'; Status = '200 OK'; Json = '[{"Id":2,"Timestamp":"2026-01-01T00:00:00Z"}]'; Count = 1 }
        @{ Label = 'a multi-item array'; Status = '200 OK'; Json = '[{"Id":2},{"Id":1}]'; Count = 2 }
        @{ Label = 'a redirect'; Status = '302 Found'; Json = '[{"Id":"ActivatorFixtureResponseMarker"}]'; Failure = '*HTTP 302*' }
        @{ Label = 'forbidden'; Status = '403 Forbidden'; Json = '[{"Id":"ActivatorFixtureResponseMarker"}]'; Failure = '*HTTP 403*' }
        @{ Label = 'a server error'; Status = '500 Internal Server Error'; Json = '[{"Id":"ActivatorFixtureResponseMarker"}]'; Failure = '*HTTP 500*' }
        @{ Label = 'a truncated array'; Status = '200 OK'; Json = '[{"Id":"ActivatorFixtureResponseMarker"}'; Failure = '*invalid JSON*' }
        @{ Label = 'a trailing comma'; Status = '200 OK'; Json = '[{"Id":"ActivatorFixtureResponseMarker"},]'; Failure = '*invalid JSON*' }
        @{ Label = 'an invalid token'; Status = '200 OK'; Json = '[{"ActivatorFixtureResponseMarker":#}]'; Failure = '*invalid JSON*' }
        @{ Label = 'a refusal'; Status = 'Refuse'; Json = ''; Failure = '*request failed*' }
        @{ Label = 'a timeout'; Status = 'Timeout'; Json = ''; Failure = '*request failed*' }
    ) {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $job = $null
        try {
            $loopback = 'http://127.0.0.1:' + $listener.LocalEndpoint.Port
            if ($Status -eq 'Refuse') {
                $listener.Stop()
            } elseif ($Status -ne 'Timeout') {
                $job = Start-ThreadJob -ArgumentList $listener, $Status, $Json -ScriptBlock {
                    param($server, $statusLine, $content)
                    $client = $server.AcceptTcpClientAsync().WaitAsync([TimeSpan]::FromSeconds(8)).GetAwaiter().GetResult()
                    try {
                        $client.ReceiveTimeout = 4000
                        $stream = $client.GetStream()
                        $reader = [IO.StreamReader]::new($stream)
                        if ($reader.ReadLine() -cnotmatch '^GET / HTTP/1\.[01]$') {
                            throw 'The native request did not use GET.'
                        }
                        $sawMarker = $false
                        do {
                            $line = $reader.ReadLine()
                            if ($line -match '(?i)^x-xsrf-token:\s*ActivatorFixtureRequestMarker$') { $sawMarker = $true }
                        } while ($line)
                        if (-not $sawMarker) { throw 'The native request omitted the synthetic header.' }
                        $packet = [Text.Encoding]::ASCII.GetBytes(
                            "HTTP/1.1 $statusLine`r`nLocation: /unexpected`r`nContent-Type: application/json`r`nContent-Length: $($content.Length)`r`nConnection: close`r`n`r`n$content"
                        )
                        $stream.Write($packet, 0, $packet.Length)
                    } finally {
                        $client.Dispose()
                    }
                }
            }

            # Only the GET to this test's listener can reach the native transport.
            $localGet = {
                $Method -eq 'Get' -and ([uri]$Uri).AbsoluteUri -ceq "$loopback/" -and
                    $null -ne $Headers -and $Headers['X-XSRF-TOKEN'] -ceq 'ActivatorFixtureRequestMarker' -and
                    ($MaximumRedirection -eq 0 -or ($null -eq $MaximumRedirection -and $PesterBoundParameters.LegacyPortalRequest))
            }
            Mock Invoke-WebRequest -ModuleName XDRInternals -ParameterFilter $localGet -MockWith {
                & $script:activatorWebRequest @PesterBoundParameters
            }
            Mock Invoke-XdrRedirectCapturingWebRequest -ModuleName XDRInternals -ParameterFilter $localGet -MockWith {
                & $script:activatorRedirect @PesterBoundParameters
            }

            InModuleScope XDRInternals -Parameters @{ LoopbackUri = $loopback } {
                $script:session.MaximumRedirection = 4
                $script:activatorTestTransport = @{ Uri = $LoopbackUri; Calls = 0; Request = (Get-Item Function:Invoke-XdrPortalRequest).ScriptBlock }
                function script:Invoke-XdrPortalRequest {
                    param($Uri, $Method, $WebSession, $Headers, [switch]$RawResponse, [switch]$SkipHttpErrorCheck)
                    $script:activatorTestTransport.Calls++
                    $PSBoundParameters.Uri = $script:activatorTestTransport.Uri
                    & $script:activatorTestTransport.Request @PSBoundParameters -TimeoutSeconds 2
                }
            }
            if ($Failure) {
                $prior = @($global:Error)
                $caught = $null
                $emitted = [System.Collections.Generic.List[object]]::new()
                try {
                    Get-XdrEndpointOnboardingActivator -ErrorVariable requestErrors | ForEach-Object { $emitted.Add($_) }
                } catch {
                    $caught = $_
                }
                $newErrors = @($global:Error | Where-Object { $_ -notin $prior })
                $messages = @($newErrors) + @($requestErrors) + @($caught) | ForEach-Object {
                    $_.Exception.Message
                    $_.ErrorDetails.Message
                }
                ($messages -join "`n") | Should -Not -Match 'ActivatorFixture(?:Request|Response)Marker'
                $caught.Exception.Message | Should -BeLike $Failure
                $emitted.Count | Should -Be 0
                InModuleScope XDRInternals {
                    Get-XdrCache -CacheKey GetXdrEndpointOnboardingActivatorList -TenantId tenant-a | Should -BeNullOrEmpty
                }
            } else {
                $result = @(Get-XdrEndpointOnboardingActivator)
                $result.Count | Should -Be $Count
                foreach ($item in $result) { $item | Should -BeOfType ([pscustomobject]) }
                ConvertTo-Json -InputObject $result -Compress | Should -BeExactly $Json
                @(Get-XdrEndpointOnboardingActivator).Count | Should -Be $Count
            }
            InModuleScope XDRInternals {
                $script:activatorTestTransport.Calls | Should -Be 1
                $script:session.MaximumRedirection | Should -Be 4
            }
            if ($null -ne $job) {
                $listener.Pending() | Should -BeFalse
                $null = Receive-Job -Job $job -Wait -ErrorAction Stop
            }
        } finally {
            InModuleScope XDRInternals {
                if (Test-Path variable:script:activatorTestTransport) {
                    Set-Item Function:Invoke-XdrPortalRequest $script:activatorTestTransport.Request
                    Remove-Item Variable:script:activatorTestTransport
                }
            }
            $listener.Stop()
            if ($null -ne $job) { Remove-Job -Job $job -Force }
        }
    }
}
