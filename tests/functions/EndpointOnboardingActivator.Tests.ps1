Describe 'Get-XdrEndpointOnboardingActivator' -Tag 'Functions', 'Endpoint' {
    BeforeEach {
        InModuleScope XDRInternals {
            $script:XdrCacheStore = @{}
            $script:session = $null
            $script:headers = @{}
        }
        Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -TenantId tenant-a
    }

    It 'preserves a bare <Count>-item HTTP array and warms the cache' -ForEach @(
        @{ Count = 0; Json = '[]' }
        @{ Count = 1; Json = '[{"Name":"first","name":"lower","Timestamp":"2026-01-01T00:00:00Z","Extra":{"Flag":true}}]' }
        @{ Count = 2; Json = '[{"Name":"second"},{"Name":"first"}]' }
    ) {
        Mock Invoke-WebRequest {
            @{ StatusCode = 200; Content = $Json }
        } -ModuleName XDRInternals

        $fresh = Get-XdrEndpointOnboardingActivator
        $warm = Get-XdrEndpointOnboardingActivator
        foreach ($result in @($fresh, $warm)) {
            ($result -is [object[]]) | Should -BeTrue
            $result.Count | Should -Be $Count
            ConvertTo-Json -InputObject $result -Depth 5 -Compress | Should -BeExactly $Json
        }
        [object]::ReferenceEquals($fresh, $warm) | Should -BeTrue
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Method -eq 'Get' -and
            $Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/packages/DownloadOnboardingWindowsActivator/List' -and
            $Headers['x-tid'] -eq 'tenant-a' -and $null -ne $WebSession -and
            $MaximumRedirection -eq 0 -and $SkipHttpErrorCheck -and $null -eq $Body
        }
    }

    It 'keeps both lists and tenants isolated through a failed forced refresh and retry' {
        Mock Invoke-WebRequest {
            if (([string]$Uri).EndsWith('/ListHidden')) {
                return @{ StatusCode = 200; Content = '[]' }
            }
            @{ StatusCode = 200; Content = '[{"Tenant":"' + $Headers['x-tid'] + '"}]' }
        } -ModuleName XDRInternals

        (Get-XdrEndpointOnboardingActivator)[0].Tenant | Should -Be 'tenant-a'
        (Get-XdrEndpointOnboardingActivator -Hidden).Count | Should -Be 0
        Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -TenantId tenant-b
        (Get-XdrEndpointOnboardingActivator)[0].Tenant | Should -Be 'tenant-b'
        (Get-XdrEndpointOnboardingActivator -Hidden).Count | Should -Be 0

        Mock Invoke-WebRequest { @{ StatusCode = 200; Content = '[{"Tenant":"partial"},null]' } } -ModuleName XDRInternals -ParameterFilter {
            $Headers['x-tid'] -eq 'tenant-b' -and ([string]$Uri).EndsWith('/List')
        }
        $emitted = [System.Collections.Generic.List[object]]::new()
        { Get-XdrEndpointOnboardingActivator -Force | ForEach-Object { $emitted.Add($_) } } | Should -Throw '*Expected an array*'
        $emitted.Count | Should -Be 0
        (Get-XdrEndpointOnboardingActivator -Hidden).Count | Should -Be 0
        { Get-XdrEndpointOnboardingActivator } | Should -Throw '*Expected an array*'

        Mock Invoke-WebRequest { @{ StatusCode = 200; Content = '[{"Tenant":"tenant-b-recovered"}]' } } -ModuleName XDRInternals -ParameterFilter {
            $Headers['x-tid'] -eq 'tenant-b' -and ([string]$Uri).EndsWith('/List')
        }
        (Get-XdrEndpointOnboardingActivator)[0].Tenant | Should -Be 'tenant-b-recovered'
        (Get-XdrEndpointOnboardingActivator)[0].Tenant | Should -Be 'tenant-b-recovered'

        Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -TenantId tenant-a
        (Get-XdrEndpointOnboardingActivator)[0].Tenant | Should -Be 'tenant-a'
        (Get-XdrEndpointOnboardingActivator -Hidden).Count | Should -Be 0
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 7
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
            $Method -eq 'Get' -and
            $Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/packages/DownloadOnboardingWindowsActivator/ListHidden'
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
        @{ Label = 'a nested array entry'; Json = '[[]]' }
        @{ Label = 'a primitive entry'; Json = '[1]' }
    ) {
        Mock Invoke-WebRequest { @{ StatusCode = 200; Content = $Json } } -ModuleName XDRInternals
        { Get-XdrEndpointOnboardingActivator -Hidden } | Should -Throw '*Windows onboarding activator*'
        Mock Invoke-WebRequest { @{ StatusCode = 200; Content = '[]' } } -ModuleName XDRInternals
        (Get-XdrEndpointOnboardingActivator -Hidden).Count | Should -Be 0
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'rejects an HTTP error even if the response body matches the list shape' {
        Mock Invoke-WebRequest { @{ StatusCode = 403; Content = '[]' } } -ModuleName XDRInternals
        { Get-XdrEndpointOnboardingActivator } | Should -Throw '*HTTP 403*'
        Mock Invoke-WebRequest { @{ StatusCode = 200; Content = '[]' } } -ModuleName XDRInternals
        (Get-XdrEndpointOnboardingActivator).Count | Should -Be 0
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'refuses to use a warm cache when the active tenant headers disagree' {
        Mock Invoke-WebRequest { @{ StatusCode = 200; Content = '[]' } } -ModuleName XDRInternals
        $null = Get-XdrEndpointOnboardingActivator
        InModuleScope XDRInternals { $script:headers['tenant-id'] = 'tenant-b' }
        { Get-XdrEndpointOnboardingActivator } | Should -Throw '*matching tenant headers*'
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'uses real loopback HTTP for <Label> and restores the session redirect limit' -ForEach @(
        @{ Label = 'an empty array'; Status = '200 OK'; Json = '[]'; Count = 0 }
        @{ Label = 'a singleton array'; Status = '200 OK'; Json = '[{"Id":2}]'; Count = 1 }
        @{ Label = 'a multi-item array'; Status = '200 OK'; Json = '[{"Id":2},{"Id":1}]'; Count = 2 }
        @{ Label = 'a redirect'; Status = '302 Found'; Json = '[]'; Count = 0 }
    ) {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $job = $null
        try {
            $loopback = 'http://127.0.0.1:' + $listener.LocalEndpoint.Port
            $job = Start-ThreadJob -ArgumentList $listener, $Status, $Json -ScriptBlock {
                param($server, $statusLine, $content)
                $client = $server.AcceptTcpClientAsync().WaitAsync([TimeSpan]::FromSeconds(8)).GetAwaiter().GetResult()
                try {
                    $client.ReceiveTimeout = 4000
                    $stream = $client.GetStream()
                    $reader = [IO.StreamReader]::new($stream)
                    do { $line = $reader.ReadLine() } while ($line)
                    $packet = [Text.Encoding]::ASCII.GetBytes(
                        "HTTP/1.1 $statusLine`r`nLocation: /unexpected`r`nContent-Type: application/json`r`nContent-Length: $($content.Length)`r`nConnection: close`r`n`r`n$content"
                    )
                    $stream.Write($packet, 0, $packet.Length)
                } finally {
                    $client.Dispose()
                }
            }

            InModuleScope XDRInternals { $script:session.MaximumRedirection = 4 }
            Mock Invoke-WebRequest {
                Microsoft.PowerShell.Utility\Invoke-WebRequest -Uri $loopback -Method $Method -WebSession $WebSession `
                    -MaximumRedirection $MaximumRedirection -SkipHttpErrorCheck:$SkipHttpErrorCheck -TimeoutSec 5 -ErrorAction Stop
            } -ModuleName XDRInternals
            if ($Status -eq '302 Found') {
                { Get-XdrEndpointOnboardingActivator } | Should -Throw '*Windows onboarding activator list request failed*'
            } else {
                $result = Get-XdrEndpointOnboardingActivator
                ($result -is [object[]]) | Should -BeTrue
                $result.Count | Should -Be $Count
                ConvertTo-Json -InputObject $result -Compress | Should -BeExactly $Json
                (Get-XdrEndpointOnboardingActivator).Count | Should -Be $Count
            }
            Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 1
            $listener.Pending() | Should -BeFalse
            InModuleScope XDRInternals { $script:session.MaximumRedirection | Should -Be 4 }
            $null = Receive-Job -Job $job -Wait -ErrorAction Stop
        } finally {
            $listener.Stop()
            if ($null -ne $job) { Remove-Job -Job $job -Force }
        }
    }
}
