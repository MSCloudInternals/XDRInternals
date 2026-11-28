Describe 'XDR portal XSRF refresh' {
    BeforeAll {
        $module = Get-Module XDRInternals
        $priorState = & $module {
            @{ Session = $script:session; Headers = $script:headers; Cache = $script:XdrCacheStore }
        }
        $schemaUri = 'https://security.microsoft.com/apiproxy/mtp/huntingService/schema'

        function Expire-XsrfCache {
            & $module {
                $entry = Get-XdrCache -CacheKey XsrfToken
                $entry.NotValidAfter = (Get-Date).AddMinutes(-1)
                $entry.NotValidAfter
            }
        }
    }

    BeforeEach {
        & $module { $script:XdrCacheStore = @{} }
        Set-XdrConnectionSettings -SccAuth 'fixture-auth' -Xsrf 'fixture-original' -TenantId 'fixture-route' 6>$null
        & $module {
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
        & $module {
            param($State)
            $script:session = $State.Session
            $script:headers = $State.Headers
            $script:XdrCacheStore = $State.Cache
        } $priorState
    }

    It 'sends the rotated token and retained headers on the first request and preserves the cached read' {
        Get-XdrAdvancedHuntingTableSchema | Should -Be 'fixture-read'
        $null = Expire-XsrfCache
        & $module { $script:session.Headers['X-Fixture-Outcome'] = 'Rotate' }

        $request = & $module { param($Uri) Invoke-XdrRestMethod -Uri $Uri } $schemaUri

        $request.RotatedToken | Should -BeTrue
        $request.TenantRouting | Should -BeTrue
        $request.CustomHeader | Should -BeTrue
        $request.ActiveSession | Should -BeTrue
        (& $module { (Get-XdrCache -CacheKey XsrfToken).Value -ceq 'fixture+rotated' }) | Should -BeTrue
        Get-XdrAdvancedHuntingTableSchema | Should -Be 'fixture-read'
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'renews freshness for an unchanged token and skips the next bootstrap' {
        $null = Expire-XsrfCache
        & $module { param($Uri) Invoke-XdrRestMethod -Uri $Uri } $schemaUri | Out-Null

        (& $module { (Get-XdrCache -CacheKey XsrfToken).NotValidAfter -gt (Get-Date) }) | Should -BeTrue
        (& $module { (Get-XdrCache -CacheKey XsrfToken).Value -ceq 'fixture-original' }) | Should -BeTrue
        & $module { param($Uri) Invoke-XdrRestMethod -Uri $Uri } $schemaUri | Out-Null
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'honors explicit request overrides (Headers=<UseHeaders>, WebSession=<UseWebSession>)' -TestCases @(
        @{ UseHeaders = $true; UseWebSession = $false }
        @{ UseHeaders = $false; UseWebSession = $true }
        @{ UseHeaders = $true; UseWebSession = $true }
    ) {
        param($UseHeaders, $UseWebSession)
        $null = Expire-XsrfCache

        $request = & $module {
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
        } $schemaUri $UseHeaders $UseWebSession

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
        $expiry = Expire-XsrfCache
        & $module {
            param($Outcome)
            $script:session.Headers['X-Fixture-Outcome'] = $Outcome
            Update-XdrConnectionSettings
        } $Outcome

        (& $module { (Get-XdrCache -CacheKey XsrfToken).NotValidAfter }) | Should -Be $expiry
        (& $module { (Get-XdrCache -CacheKey XsrfToken).Value -ceq 'fixture-original' }) | Should -BeTrue
        (& $module { $script:headers['X-XSRF-TOKEN'] -ceq 'fixture-original' }) | Should -BeTrue
        & $module { Update-XdrConnectionSettings }
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 2
    }
}
