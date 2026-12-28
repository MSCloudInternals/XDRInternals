Describe 'Identity resolve-only lookup' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrIdentityHeaders { @{} } -ModuleName XDRInternals
        Mock Get-XdrCache { throw 'Resolve-only must not use the enriched cache' } -ModuleName XDRInternals
        Mock Set-XdrCache { throw 'Resolve-only must not cache incomplete user data' } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            if ($Uri -notlike '*/user/resolve') { throw 'Unexpected enrichment API call' }
            [pscustomobject]@{ results = [pscustomobject]@{ displayName = 'Analyst'; ids = [pscustomobject]@{ aad = 'object-id' } }; errors = @(); workloads = @() }
        } -ModuleName XDRInternals
    }

    It 'resolves a <Parameter> with one API call and no enrichment' -TestCases @(
        @{ Parameter = 'Upn'; Identifier = 'analyst@example.test'; Field = 'upn' }
        @{ Parameter = 'AadId'; Identifier = '12345678-1234-1234-1234-123456789abc'; Field = 'aad' }
        @{ Parameter = 'Sid'; Identifier = 'S-1-5-21-111-222-333-1001'; Field = 'sid' }
    ) {
        param($Parameter, $Identifier, $Field)
        $arguments = @{ $Parameter = $Identifier }
        $user = Get-XdrIdentityUser @arguments -ResolveOnly

        $user.displayName | Should -Be 'Analyst'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Uri -like '*/user/resolve' -and ($Body | ConvertFrom-Json).userIdentifiers.$Field -eq $Identifier
        }
        Should -Invoke Get-XdrCache -ModuleName XDRInternals -Times 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }
}

Describe 'Identity resolve-only with a portal connection' {
    InModuleScope XDRInternals {
        It 'sends a copied set of identity headers with <Freshness> authentication' -ForEach @(
            @{ Freshness = 'fresh'; ExpectedToken = 'first+fixture'; ExpectedCalls = 'resolve' }
            @{ Freshness = 'expired'; ExpectedToken = 'next+fixture'; ExpectedCalls = 'refresh,resolve' }
        ) {
            $stateNames = 'session', 'headers', 'XdrCacheStore', 'XdrBaseUrl', 'XdrRetainedBrowserProfilePath'
            $variables = $ExecutionContext.SessionState.PSVariable
            $saved = foreach ($name in $stateNames) {
                $path = "script:$name"
                $item = $variables.Get($path)
                @{ Path = $path; Exists = $null -ne $item; Value = $item.Value }
            }
            $blocked = [Collections.Generic.List[string]]::new()
            Mock Invoke-RestMethod { $blocked.Add('REST'); throw 'Unexpected REST request.' }
            Mock Invoke-WebRequest { $blocked.Add('web'); throw 'Unexpected web request.' }
            Mock Invoke-XdrRedirectCapturingWebRequest { $blocked.Add('adapter'); throw 'Unexpected adapter request.' }
            try {
                $script:session = $script:headers = $script:XdrRetainedBrowserProfilePath = $null
                $script:XdrCacheStore = @{}
                $script:XdrBaseUrl = 'https://security.microsoft.com'
                Set-XdrConnectionSettings -SccAuth fixture -Xsrf 'first%2Bfixture' -TenantId tenant-a 6>$null
                $originalSession = $script:session
                $sessionHeaders = $originalSession.Headers
                $sessionHeaders['X-Fixture'] = 'session'
                $originalSession.MaximumRedirection = 4
                $supportsRetry = $PSVersionTable.PSVersion.Major -ge 6
                if ($supportsRetry) { $originalSession.MaximumRetryCount = 2 }
                $connectionHeaders = $script:headers
                $connectionHeaders['X-Fixture'] = 'connection'
                $calls = [Collections.Generic.List[string]]::new()
                if ($Freshness -eq 'expired') {
                    (Get-XdrCache -CacheKey XsrfToken -TenantId tenant-a).NotValidAfter = (Get-Date).AddMinutes(-1)
                    Mock Invoke-WebRequest {
                        $calls.Add('refresh')
                        $WebSession.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'next%2Bfixture', '/', $Uri.Host))
                        [pscustomobject]@{ StatusCode = 200 }
                    } -ParameterFilter {
                        $Method -eq 'Get' -and $Uri.AbsoluteUri -ceq 'https://security.microsoft.com/?tid=tenant-a' -and
                        [object]::ReferenceEquals($WebSession, $originalSession) -and
                        $MaximumRedirection -eq 0 -and (-not $supportsRetry -or $MaximumRetryCount -eq 0)
                    }
                }
                $sent = @{}
                Mock Invoke-RestMethod {
                    $calls.Add('resolve')
                    $sent.Copied = -not [object]::ReferenceEquals($Headers, $connectionHeaders)
                    $sent.Headers = $Headers.Clone()
                    $sent.Body = $Body | ConvertFrom-Json
                    $sent.SessionHeaders = $WebSession.Headers
                    # Simulate the native cmdlet merging headers and setting the request limit.
                    foreach ($key in $Headers.Keys) { $WebSession.Headers[$key] = $Headers[$key] }
                    $WebSession.MaximumRedirection = $MaximumRedirection
                    $Headers['X-Fixture'] = 'request only'
                    [pscustomobject]@{ results = [pscustomobject]@{ displayName = 'Analyst' }; errors = @(); workloads = @() }
                } -ParameterFilter {
                    $Method -eq 'Post' -and $ContentType -eq 'application/json' -and
                    $Uri.AbsoluteUri -ceq 'https://security.microsoft.com/apiproxy/mdi/identity/userapiservice/user/resolve' -and
                    [object]::ReferenceEquals($WebSession, $originalSession) -and
                    $MaximumRedirection -eq 0 -and
                    (-not $supportsRetry -or ($MaximumRetryCount -eq 0 -and $WebSession.MaximumRetryCount -eq 0))
                }

                $users = @(Get-XdrIdentityUser -Upn 'analyst@example.test' -ResolveOnly)

                ($calls -join ',') | Should -BeExactly $ExpectedCalls
                $sent.Body.userIdentifiers.upn | Should -BeExactly 'analyst@example.test'
                $users | Should -HaveCount 1
                $users[0].displayName | Should -BeExactly 'Analyst'
                $users[0].PSObject.Properties.Name | Where-Object { $_ -in 'accounts', 'activityPeriod', 'devicesCount', 'managerInfo' } |
                    Should -BeNullOrEmpty
                ($script:XdrCacheStore.Keys | Sort-Object) | Should -BeExactly @('tenant-a_XsrfToken', 'XdrTenantId')
                (Get-XdrCache -CacheKey XdrTenantId).Value | Should -BeExactly 'tenant-a'
                $tokenEntry = Get-XdrCache -CacheKey XsrfToken -TenantId tenant-a
                $tokenEntry.Value | Should -BeExactly $ExpectedToken
                $tokenEntry.NotValidAfter | Should -BeGreaterThan (Get-Date)

                $baseHeaders = @{
                    'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a'; 'X-XSRF-TOKEN' = $ExpectedToken; 'X-Fixture' = 'connection'
                }
                $expectedHeaders = $baseHeaders + @{
                    'accept-language' = 'en-us'; 'm-package' = 'identities'; 'm-type' = 'Page'
                    'm-name' = 'UserPageRouteResolver[identities]'; 'm-componentName' = 'UserPageRouteResolver'
                    'x-clientpage' = 'user@msec-identities'
                }
                $sent.Copied | Should -BeTrue
                $sent.Headers.Count | Should -Be $expectedHeaders.Count
                foreach ($key in $expectedHeaders.Keys) { $sent.Headers[$key] | Should -BeExactly $expectedHeaders[$key] }
                [object]::ReferenceEquals($script:headers, $connectionHeaders) | Should -BeTrue
                $connectionHeaders.Count | Should -Be $baseHeaders.Count
                foreach ($key in $baseHeaders.Keys) { $connectionHeaders[$key] | Should -BeExactly $baseHeaders[$key] }
                [object]::ReferenceEquals($script:session, $originalSession) | Should -BeTrue
                [object]::ReferenceEquals($sent.SessionHeaders, $sessionHeaders) | Should -BeFalse
                [object]::ReferenceEquals($script:session.Headers, $sessionHeaders) | Should -BeTrue
                $sessionHeaders.Count | Should -Be 1
                $sessionHeaders['X-Fixture'] | Should -BeExactly 'session'
                $script:session.MaximumRedirection | Should -Be 4
                if ($supportsRetry) { $script:session.MaximumRetryCount | Should -Be 2 }
                $cookies = $script:session.Cookies.GetCookies([uri]$script:XdrBaseUrl)
                $cookies['sccauth'].Value | Should -BeExactly 'fixture'
                [Net.WebUtility]::UrlDecode($cookies['XSRF-TOKEN'].Value) | Should -BeExactly $ExpectedToken
            } finally {
                foreach ($entry in $saved) {
                    if ($entry.Exists) { $variables.Set($entry.Path, $entry.Value) }
                    else { $variables.Remove($entry.Path) }
                }
                $blocked | Should -BeNullOrEmpty
            }
        }
    }
}
