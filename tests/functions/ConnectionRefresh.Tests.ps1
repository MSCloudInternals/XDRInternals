Describe 'XDR portal XSRF refresh' {
    BeforeAll {
        $script:refreshTestModule = Get-Module XDRInternals
        $script:refreshTestRestUri = 'https://security.microsoft.com/apiproxy/mtp/huntingService/schema'

        function Assert-RequestCount {
            param([int]$Refresh, [int]$Data)
            Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times $Refresh
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times $Data
        }

        function Invoke-XsrfCacheExpiry {
            & $script:refreshTestModule {
                $entry = Get-XdrCache -CacheKey XsrfToken
                $entry.NotValidAfter = (Get-Date).AddMinutes(-1)
                $entry.NotValidAfter
            }
        }
    }

    BeforeEach {
        $fixture = @{ UnexpectedHttp = $false }
        $fixture.PriorState = & $script:refreshTestModule {
            $variables = $ExecutionContext.SessionState.PSVariable
            foreach ($name in 'session', 'headers', 'XdrCacheStore', 'XdrBaseUrl', 'XdrRetainedBrowserProfilePath') {
                $path = "script:$name"
                $item = $variables.Get($path)
                @{ Path = $path; Exists = $null -ne $item; Value = $item.Value }
                $variables.Set($path, $null)
            }
            $script:XdrCacheStore = @{}
        }

        # A refresh can catch and translate transport errors. Check the guard again in teardown.
        $denyHttp = { $fixture.UnexpectedHttp = $true; throw 'Unexpected fixture HTTP request' }
        Mock Invoke-WebRequest -ModuleName XDRInternals -MockWith $denyHttp
        Mock Invoke-RestMethod -ModuleName XDRInternals -MockWith $denyHttp
        Mock Invoke-XdrRedirectCapturingWebRequest -ModuleName XDRInternals -MockWith $denyHttp

        Mock Invoke-WebRequest -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and $ErrorAction -eq 'Stop' -and
                [string]$Uri -ceq 'https://security.microsoft.com/?tid=fixture-route' -and
                $null -ne $WebSession -and $WebSession.Headers.ContainsKey('X-Fixture-Outcome')
        } -MockWith {
            switch ($WebSession.Headers['X-Fixture-Outcome']) {
                'Unchanged' {}
                'Rotate' {
                    $WebSession.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'fixture%2Brotated', '/', 'security.microsoft.com'))
                }
                'Failed' { throw 'Mock portal bootstrap failed' }
                'Missing' {
                    $cookie = $WebSession.Cookies.GetCookies([uri]'https://security.microsoft.com/')['XSRF-TOKEN']
                    if ($cookie) { $cookie.Expired = $true }
                }
                'Blank' {
                    $WebSession.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', '%20', '/', 'security.microsoft.com'))
                }
                'LineBreak' {
                    $WebSession.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'fixture%0D%0Ainvalid', '/', 'security.microsoft.com'))
                }
                default { & $denyHttp }
            }
            [pscustomobject]@{ StatusCode = 200 }
        }
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and [string]$Uri -ceq $script:refreshTestRestUri
        } -MockWith {
            @{
                RotatedToken  = $Headers['X-XSRF-TOKEN'] -ceq 'fixture+rotated'
                TenantRouting = $Headers['x-tid'] -ceq 'fixture-route' -and $Headers['tenant-id'] -ceq 'fixture-route'
                CustomHeader  = $Headers['X-Caller-Header'] -ceq 'fixture-custom'
                ExplicitMap   = $Headers.Count -eq 2 -and $Headers['X-XSRF-TOKEN'] -ceq 'fixture-override' -and
                    $Headers['X-Request-Header'] -ceq 'fixture-override'
                ActiveSession = $WebSession.Cookies.GetCookies([uri]'https://security.microsoft.com/')['sccauth'].Value -ceq 'fixture-auth'
                OverrideSession = $WebSession.Headers.ContainsKey('X-Fixture-Override')
            }
        }

        # Match at dispatch, before a subsequent refresh can mutate the header dictionary.
        $schema = @{ Tables = @('fixture-read'); Token = 'fixture-original' }
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and [string]$Uri -ceq 'https://security.microsoft.com/apiproxy/hunting/huntingService/schema' -and
                $null -ne $Headers -and $null -ne $WebSession -and
                $Headers['x-tid'] -ceq 'fixture-route' -and $Headers['tenant-id'] -ceq 'fixture-route' -and
                $Headers['X-XSRF-TOKEN'] -ceq $schema.Token -and
                $WebSession.Cookies.GetCookies('https://security.microsoft.com/')['sccauth'].Value -ceq 'fixture-auth'
        } -MockWith {
            [pscustomobject]@{ Tables = $schema.Tables }
        }

        Set-XdrConnectionSettings -SccAuth 'fixture-auth' -Xsrf 'fixture-original' -TenantId 'fixture-route' 6>$null
        Assert-RequestCount -Refresh 0 -Data 0
        & $script:refreshTestModule {
            $script:headers['X-Caller-Header'] = 'fixture-custom'
            $script:session.Headers['X-Fixture-Outcome'] = 'Unchanged'
        }
    }

    AfterEach {
        & $script:refreshTestModule {
            param($State)
            $variables = $ExecutionContext.SessionState.PSVariable
            foreach ($entry in $State) {
                if ($entry.Exists) { $variables.Set($entry.Path, $entry.Value) }
                else { $variables.Remove($entry.Path) }
            }
        } $fixture.PriorState
        $fixture.UnexpectedHttp | Should -BeFalse
    }

    It 'sends the rotated token and retained headers on the first request and preserves the cached read' {
        Get-XdrAdvancedHuntingTableSchema | Should -Be 'fixture-read'
        $null = Invoke-XsrfCacheExpiry
        & $script:refreshTestModule { $script:session.Headers['X-Fixture-Outcome'] = 'Rotate' }

        $request = & $script:refreshTestModule { param($Uri) Invoke-XdrRestMethod -Uri $Uri } $script:refreshTestRestUri

        $request.RotatedToken | Should -BeTrue
        $request.TenantRouting | Should -BeTrue
        $request.CustomHeader | Should -BeTrue
        $request.ActiveSession | Should -BeTrue
        (& $script:refreshTestModule { (Get-XdrCache -CacheKey XsrfToken).Value -ceq 'fixture+rotated' }) | Should -BeTrue
        Get-XdrAdvancedHuntingTableSchema | Should -Be 'fixture-read'
        Assert-RequestCount -Refresh 1 -Data 2
    }

    It 'renews freshness for an unchanged token and skips the next bootstrap' {
        $null = Invoke-XsrfCacheExpiry
        & $script:refreshTestModule { param($Uri) Invoke-XdrRestMethod -Uri $Uri } $script:refreshTestRestUri | Out-Null

        (& $script:refreshTestModule { (Get-XdrCache -CacheKey XsrfToken).NotValidAfter -gt (Get-Date) }) | Should -BeTrue
        (& $script:refreshTestModule { (Get-XdrCache -CacheKey XsrfToken).Value -ceq 'fixture-original' }) | Should -BeTrue
        & $script:refreshTestModule { param($Uri) Invoke-XdrRestMethod -Uri $Uri } $script:refreshTestRestUri | Out-Null
        Assert-RequestCount -Refresh 1 -Data 2
    }

    It 'honors explicit request overrides (Headers=<UseHeaders>, WebSession=<UseWebSession>)' -TestCases @(
        @{ UseHeaders = $true; UseWebSession = $false }
        @{ UseHeaders = $false; UseWebSession = $true }
        @{ UseHeaders = $true; UseWebSession = $true }
    ) {
        param($UseHeaders, $UseWebSession)
        $null = Invoke-XsrfCacheExpiry

        $request = & $script:refreshTestModule {
            param($Uri, $UseHeaders, $UseWebSession)
            $script:session.Headers['X-Fixture-Outcome'] = 'Rotate'
            $parameters = @{ Uri = $Uri }
            if ($UseHeaders) {
                $parameters.Headers = @{ 'X-XSRF-TOKEN' = 'fixture-override'; 'X-Request-Header' = 'fixture-override' }
            }
            if ($UseWebSession) {
                $parameters.WebSession = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $parameters.WebSession.Headers['X-Fixture-Override'] = 'true'
            }
            Invoke-XdrRestMethod @parameters
        } $script:refreshTestRestUri $UseHeaders $UseWebSession

        $request.ExplicitMap | Should -Be $UseHeaders
        $request.OverrideSession | Should -Be $UseWebSession
        $request.ActiveSession | Should -Be (-not $UseWebSession)
        if (-not $UseHeaders) {
            $request.RotatedToken | Should -BeTrue
            $request.TenantRouting | Should -BeTrue
            $request.CustomHeader | Should -BeTrue
        }
        Assert-RequestCount -Refresh 1 -Data 1
    }

    It 'retries without renewing freshness after a <Outcome> bootstrap' -TestCases @(
        @{ Outcome = 'Failed' }
        @{ Outcome = 'Missing' }
        @{ Outcome = 'Blank' }
        @{ Outcome = 'LineBreak' }
    ) {
        param($Outcome)
        $expiry = Invoke-XsrfCacheExpiry
        & $script:refreshTestModule {
            param($Outcome)
            $script:session.Headers['X-Fixture-Outcome'] = $Outcome
            { Update-XdrConnectionSettings } | Should -Throw '*XDR portal session refresh*'
        } $Outcome

        (& $script:refreshTestModule { (Get-XdrCache -CacheKey XsrfToken).NotValidAfter }) | Should -Be $expiry
        (& $script:refreshTestModule { (Get-XdrCache -CacheKey XsrfToken).Value -ceq 'fixture-original' }) | Should -BeTrue
        (& $script:refreshTestModule { $script:headers.ContainsKey('X-XSRF-TOKEN') }) | Should -BeFalse
        { & $script:refreshTestModule { Update-XdrConnectionSettings } } | Should -Throw '*XDR portal session refresh*'
        Assert-RequestCount -Refresh 2 -Data 0
    }

    It 'reads the matching tenant schema (expired=<Expired>, warm=<Warm>, Force=<Force>)' -ForEach @(
        @{ Expired = $false; Warm = $false; Force = $false; Reads = 1 }
        @{ Expired = $false; Warm = $false; Force = $true;  Reads = 1 }
        @{ Expired = $false; Warm = $true;  Force = $false; Reads = 0 }
        @{ Expired = $false; Warm = $true;  Force = $true;  Reads = 1 }
        @{ Expired = $true;  Warm = $false; Force = $false; Reads = 1 }
        @{ Expired = $true;  Warm = $false; Force = $true;  Reads = 1 }
        @{ Expired = $true;  Warm = $true;  Force = $false; Reads = 0 }
        @{ Expired = $true;  Warm = $true;  Force = $true;  Reads = 1 }
    ) {
        (& $script:refreshTestModule { (Get-XdrCache -CacheKey XdrTenantId).Value }) | Should -BeExactly 'fixture-route'
        if ($Warm) {
            $schema.Tables = @([pscustomobject]@{ Name = 'first' }, [pscustomobject]@{ Name = 'second' })
            $saved = @(Get-XdrAdvancedHuntingTableSchema)
            $saved.Count | Should -Be 2
            ($saved.Name -join ',') | Should -BeExactly 'first,second'
        }
        $primeReads = [int]$Warm
        Assert-RequestCount -Refresh 0 -Data $primeReads

        if ($Expired) {
            $null = Invoke-XsrfCacheExpiry
            & $script:refreshTestModule { $script:session.Headers['X-Fixture-Outcome'] = 'Rotate' }
            $schema.Token = 'fixture+rotated'
        }
        $schema.Tables = @([pscustomobject]@{ Name = 'new-first' }, [pscustomobject]@{ Name = 'new-second' })
        $result = @(
            if ($Force) { Get-XdrAdvancedHuntingTableSchema -Force }
            else { Get-XdrAdvancedHuntingTableSchema }
        )

        $expected = if ($Reads) { 'new-first,new-second' } else { 'first,second' }
        $result.Count | Should -Be 2
        ($result.Name -join ',') | Should -BeExactly $expected
        $token = & $script:refreshTestModule { Get-XdrCache -CacheKey XsrfToken -TenantId fixture-route }
        $token.Value | Should -BeExactly $schema.Token
        $token.NotValidAfter | Should -BeGreaterThan (Get-Date)
        $activeHeaders = & $script:refreshTestModule { $script:headers }
        $activeHeaders['x-tid'] | Should -BeExactly 'fixture-route'
        $activeHeaders['tenant-id'] | Should -BeExactly 'fixture-route'
        $activeHeaders['X-XSRF-TOKEN'] | Should -BeExactly $schema.Token
        Assert-RequestCount -Refresh ([int]$Expired) -Data ($primeReads + $Reads)

        # A forced replacement must leave the caller's previously returned rows usable.
        if ($Warm -and $Force) {
            ($saved.Name -join ',') | Should -BeExactly 'first,second'
            $saved[0].Name = 'caller-edit'
            $saved[0].Name | Should -BeExactly 'caller-edit'
        }
        $again = @(Get-XdrAdvancedHuntingTableSchema)
        $again.Count | Should -Be 2
        ($again.Name -join ',') | Should -BeExactly $expected
        Assert-RequestCount -Refresh ([int]$Expired) -Data ($primeReads + $Reads)
    }
}
