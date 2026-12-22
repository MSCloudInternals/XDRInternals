Describe 'XDR portal XSRF refresh' {
    BeforeAll {
        $script:refreshTestModule = Get-Module XDRInternals
        $script:refreshTestPriorState = & $script:refreshTestModule {
            @{ Session = $script:session; Headers = $script:headers; Cache = $script:XdrCacheStore }
        }
        $script:refreshTestSchemaUri = 'https://security.microsoft.com/apiproxy/mtp/huntingService/schema'

        function Invoke-XsrfCacheExpiry {
            & $script:refreshTestModule {
                $entry = Get-XdrCache -CacheKey XsrfToken
                $entry.NotValidAfter = (Get-Date).AddMinutes(-1)
                $entry.NotValidAfter
            }
        }
    }

    BeforeEach {
        & $script:refreshTestModule { $script:XdrCacheStore = @{} }
        Set-XdrConnectionSettings -SccAuth 'fixture-auth' -Xsrf 'fixture-original' -TenantId 'fixture-route' 6>$null
        & $script:refreshTestModule {
            $script:headers['X-Caller-Header'] = 'fixture-custom'
            $script:session.Headers['X-Fixture-Outcome'] = 'Unchanged'
        }

        Mock Invoke-WebRequest -ModuleName XDRInternals {
            switch ($WebSession.Headers['X-Fixture-Outcome']) {
                'Rotate' {
                    $WebSession.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'fixture%2Brotated', '/', 'security.microsoft.com'))
                }
                'Failed' { Write-Error 'Mock portal bootstrap failed' }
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
            }
            [pscustomobject]@{ StatusCode = 200 }
        }
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            @{
                Tables        = @('fixture-read')
                RotatedToken  = $Headers['X-XSRF-TOKEN'] -ceq 'fixture+rotated'
                TenantRouting = $Headers['x-tid'] -ceq 'fixture-route' -and $Headers['tenant-id'] -ceq 'fixture-route'
                CustomHeader  = $Headers['X-Caller-Header'] -ceq 'fixture-custom'
                ExplicitMap   = $Headers.Count -eq 2 -and $Headers['X-XSRF-TOKEN'] -ceq 'fixture-override' -and
                    $Headers['X-Request-Header'] -ceq 'fixture-override'
                ActiveSession = $WebSession.Cookies.GetCookies([uri]'https://security.microsoft.com/')['sccauth'].Value -ceq 'fixture-auth'
                OverrideSession = $WebSession.Headers.ContainsKey('X-Fixture-Override')
            }
        }
    }

    AfterAll {
        & $script:refreshTestModule {
            param($State)
            $script:session = $State.Session
            $script:headers = $State.Headers
            $script:XdrCacheStore = $State.Cache
        } $script:refreshTestPriorState
    }

    It 'sends the rotated token and retained headers on the first request and preserves the cached read' {
        Get-XdrAdvancedHuntingTableSchema | Should -Be 'fixture-read'
        $null = Invoke-XsrfCacheExpiry
        & $script:refreshTestModule { $script:session.Headers['X-Fixture-Outcome'] = 'Rotate' }

        $request = & $script:refreshTestModule { param($Uri) Invoke-XdrRestMethod -Uri $Uri } $script:refreshTestSchemaUri

        $request.RotatedToken | Should -BeTrue
        $request.TenantRouting | Should -BeTrue
        $request.CustomHeader | Should -BeTrue
        $request.ActiveSession | Should -BeTrue
        (& $script:refreshTestModule { (Get-XdrCache -CacheKey XsrfToken).Value -ceq 'fixture+rotated' }) | Should -BeTrue
        Get-XdrAdvancedHuntingTableSchema | Should -Be 'fixture-read'
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'renews freshness for an unchanged token and skips the next bootstrap' {
        $null = Invoke-XsrfCacheExpiry
        & $script:refreshTestModule { param($Uri) Invoke-XdrRestMethod -Uri $Uri } $script:refreshTestSchemaUri | Out-Null

        (& $script:refreshTestModule { (Get-XdrCache -CacheKey XsrfToken).NotValidAfter -gt (Get-Date) }) | Should -BeTrue
        (& $script:refreshTestModule { (Get-XdrCache -CacheKey XsrfToken).Value -ceq 'fixture-original' }) | Should -BeTrue
        & $script:refreshTestModule { param($Uri) Invoke-XdrRestMethod -Uri $Uri } $script:refreshTestSchemaUri | Out-Null
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 1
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
        } $script:refreshTestSchemaUri $UseHeaders $UseWebSession

        $request.ExplicitMap | Should -Be $UseHeaders
        $request.OverrideSession | Should -Be $UseWebSession
        $request.ActiveSession | Should -Be (-not $UseWebSession)
        if (-not $UseHeaders) {
            $request.RotatedToken | Should -BeTrue
            $request.TenantRouting | Should -BeTrue
            $request.CustomHeader | Should -BeTrue
        }
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 1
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
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 2
    }
}
