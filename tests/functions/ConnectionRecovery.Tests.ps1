Describe 'XDR portal connection recovery' {
    BeforeAll {
        $script:recoveryTestModule = Get-Module XDRInternals
        $script:recoveryTestPortal = [uri]'https://security.microsoft.com/'
        $script:recoveryTestSchemaUri = 'https://security.microsoft.com/apiproxy/hunting/huntingService/schema'
        $script:recoveryTestTenantLookup = {
            ($null -eq $Method -or $Method -eq 'Get') -and $ErrorAction -eq 'Stop' -and
                [string]$Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true'
        }
        $script:recoveryTestLogin = {
            $Method -eq 'Get' -and [string]$Uri -ceq 'https://login.microsoftonline.com/error'
        }
    }

    BeforeEach {
        $fixture = @{ UnexpectedHttp = $false }
        $fixture.PriorState = & $script:recoveryTestModule {
            $variables = $ExecutionContext.SessionState.PSVariable
            foreach ($name in 'session', 'headers', 'XdrCacheStore', 'XdrBaseUrl', 'XdrRetainedBrowserProfilePath') {
                $path = "script:$name"
                $item = $variables.Get($path)
                @{ Path = $path; Exists = $null -ne $item; Value = $item.Value }
                $variables.Set($path, $null)
            }
            $script:XdrCacheStore = @{}
        }

        $denyHttp = { $fixture.UnexpectedHttp = $true; throw 'Unexpected fixture HTTP request' }
        Mock Invoke-WebRequest -ModuleName XDRInternals -MockWith $denyHttp
        Mock Invoke-RestMethod -ModuleName XDRInternals -MockWith $denyHttp
        Mock Invoke-XdrRedirectCapturingWebRequest -ModuleName XDRInternals -MockWith $denyHttp
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and [string]$Uri -ceq $script:recoveryTestSchemaUri -and
                $null -ne $Headers -and $null -ne $WebSession -and
                $Headers['x-tid'] -cin 'fixture-a', 'fixture-b' -and $Headers['tenant-id'] -ceq $Headers['x-tid']
        } -MockWith {
            $account = $WebSession.Cookies.GetCookies('https://security.microsoft.com/')['sccauth'].Value
            if ($account -notin 'account-a', 'account-b') { throw 'Fixture session rejected' }
            [pscustomobject]@{ Tables = @($account) }
        }
        Set-XdrConnectionSettings -SccAuth account-a -Xsrf token-a -TenantId fixture-a 6>$null
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
        $original = & $script:recoveryTestModule { $script:session }
        $script:recoveryTestOriginalHeaders = & $script:recoveryTestModule { $script:headers }
        $original.Headers['X-Fixture'] = 'original'
        Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-a'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        $script:recoveryTestOriginalCache = & $script:recoveryTestModule { Get-XdrCache -CacheKey XdrAdvancedHuntingTableSchema }
        $script:recoveryTestOriginalTenant = & $script:recoveryTestModule { Get-XdrCache -CacheKey XdrTenantId }
        $script:recoveryTestOriginalXsrf = & $script:recoveryTestModule { Get-XdrCache -CacheKey XsrfToken }
    }

    AfterEach {
        & $script:recoveryTestModule {
            param($State)
            $variables = $ExecutionContext.SessionState.PSVariable
            foreach ($entry in $State) {
                if ($entry.Exists) { $variables.Set($entry.Path, $entry.Value) }
                else { $variables.Remove($entry.Path) }
            }
        } $fixture.PriorState
        $fixture.UnexpectedHttp | Should -BeFalse
    }

    Context 'When replacement is rejected' {
        AfterEach {
            [object]::ReferenceEquals((& $script:recoveryTestModule { $script:session }), $original) | Should -BeTrue
            [object]::ReferenceEquals((& $script:recoveryTestModule { $script:headers }), $script:recoveryTestOriginalHeaders) | Should -BeTrue
            $original.Cookies.GetCookies($script:recoveryTestPortal)['sccauth'].Value | Should -Be 'account-a'
            $original.Cookies.GetCookies($script:recoveryTestPortal)['xsrf-token'].Value | Should -Be 'token-a'
            $original.Headers['X-Fixture'] | Should -Be 'original'
            $script:recoveryTestOriginalHeaders['x-tid'] | Should -Be 'fixture-a'
            $script:recoveryTestOriginalHeaders['tenant-id'] | Should -Be 'fixture-a'
            $script:recoveryTestOriginalHeaders['X-XSRF-TOKEN'] | Should -Be 'token-a'
            [object]::ReferenceEquals((& $script:recoveryTestModule { Get-XdrCache -CacheKey XdrAdvancedHuntingTableSchema }), $script:recoveryTestOriginalCache) |
                Should -BeTrue
            [object]::ReferenceEquals((& $script:recoveryTestModule { Get-XdrCache -CacheKey XdrTenantId }), $script:recoveryTestOriginalTenant) |
                Should -BeTrue
            [object]::ReferenceEquals((& $script:recoveryTestModule { Get-XdrCache -CacheKey XsrfToken }), $script:recoveryTestOriginalXsrf) |
                Should -BeTrue
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-a'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                [string]$Uri -ceq $script:recoveryTestSchemaUri
            }
            Get-XdrAdvancedHuntingTableSchema -Force -ErrorAction Stop | Should -Be 'account-a'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
                [string]$Uri -ceq $script:recoveryTestSchemaUri -and
                    [object]::ReferenceEquals($WebSession, $original) -and
                    $Headers['x-tid'] -eq 'fixture-a' -and $Headers['tenant-id'] -eq 'fixture-a'
            }
        }

        It 'keeps the original connection when independent XSRF bootstrap fails' {
            Mock Invoke-WebRequest -ModuleName XDRInternals -ParameterFilter {
                $Method -eq 'Get' -and [string]$Uri -ceq 'https://security.microsoft.com/?tid=fixture-b'
            } -MockWith { @{ StatusCode = 200 } }

            { Set-XdrConnectionSettings -SccAuth rejected -TenantId fixture-b -ErrorAction Stop } |
                Should -Throw '*Failed to obtain XSRF-TOKEN*'
            Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 1
        }

        It 'rejects a successful tenant lookup with <Case>' -ForEach @(
            @{ Case = 'missing AuthInfo'; Response = @{} }
            @{ Case = 'missing TenantId'; Response = @{ AuthInfo = @{} } }
            @{ Case = 'an empty TenantId'; Response = @{ AuthInfo = @{ TenantId = '' } } }
            @{ Case = 'a whitespace TenantId'; Response = @{ AuthInfo = @{ TenantId = '  ' } } }
        ) {
            Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter $script:recoveryTestTenantLookup -MockWith {
                $Headers['X-XSRF-TOKEN'] | Should -Be 'token-b'
                $Response
            }

            { Set-XdrConnectionSettings -SccAuth account-b -Xsrf token-b -ErrorAction Stop } |
                Should -Throw '*TenantContext did not return a tenant ID*'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter $script:recoveryTestTenantLookup
        }

        It 'keeps the original cache routing when an explicit-tenant ESTS sign-in is rejected' {
            Mock Invoke-WebRequest -ModuleName XDRInternals -ParameterFilter $script:recoveryTestLogin -MockWith { @{ StatusCode = 200 } }
            Mock Invoke-WebRequest -ModuleName XDRInternals -ParameterFilter {
                [string]$Uri -ceq 'https://security.microsoft.com/?tid=fixture-b' -and $Method -eq 'Get'
            } -MockWith {
                @{ Content = '{"sErrorCode":"50058"}' }
            }

            { Connect-XdrByEstsCookie -EstsAuthCookieValue fixture-ests -TenantId fixture-b -ErrorAction Stop } |
                Should -Throw '*Session information is not sufficient for single-sign-on*'
            Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter $script:recoveryTestLogin
            Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                [string]$Uri -ceq 'https://security.microsoft.com/?tid=fixture-b' -and $Method -eq 'Get'
            }
        }

        It 'isolates setup mutations when the candidate reuses the active session' {
            Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter $script:recoveryTestTenantLookup -MockWith {
                $WebSession.Cookies.Add([Net.Cookie]::new('sccauth', 'rejected', '/', 'security.microsoft.com'))
                $WebSession.Headers['X-Fixture'] = 'rejected'
                throw 'Fixture tenant lookup rejected'
            }
            { Set-XdrConnectionSettings -WebSession $original -ErrorAction Stop } |
                Should -Throw '*Fixture tenant lookup rejected*'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter $script:recoveryTestTenantLookup
        }
    }

    It 'publishes an independent candidate only after setup succeeds' {
        $candidate = New-Object Microsoft.PowerShell.Commands.WebRequestSession
        $candidate.Cookies.Add([Net.Cookie]::new('sccauth', 'account-b', '/', 'security.microsoft.com'))
        $candidate.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'token-b', '/', 'security.microsoft.com'))
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter $script:recoveryTestTenantLookup -MockWith {
            [object]::ReferenceEquals((& $script:recoveryTestModule { $script:session }), $original) | Should -BeTrue
            [object]::ReferenceEquals((& $script:recoveryTestModule { $script:headers }), $script:recoveryTestOriginalHeaders) | Should -BeTrue
            [object]::ReferenceEquals($WebSession, $candidate) | Should -BeTrue
            $Headers['X-XSRF-TOKEN'] | Should -Be 'token-b'
            @{ AuthInfo = @{ TenantId = 'fixture-b' } }
        }
        $null = Set-XdrConnectionSettings -WebSession $candidate -ErrorAction Stop
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter $script:recoveryTestTenantLookup
        [object]::ReferenceEquals((& $script:recoveryTestModule { $script:session }), $candidate) | Should -BeTrue
        (& $script:recoveryTestModule { $script:headers['tenant-id'] }) | Should -Be 'fixture-b'
        Get-XdrAdvancedHuntingTableSchema -Force -ErrorAction Stop | Should -Be 'account-b'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3
    }

    Context 'When reading cached schema after connection changes' {
        It 'fetches the new account schema on the first ordinary read after a same-tenant switch' {
            $null = Set-XdrConnectionSettings -SccAuth account-b -Xsrf token-b -TenantId fixture-a
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-b'
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-b'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
        }

        It 'invalidates prior reads only after an explicit-tenant ESTS switch succeeds' {
            Mock Invoke-WebRequest -ModuleName XDRInternals -ParameterFilter $script:recoveryTestLogin -MockWith { @{ StatusCode = 200 } }
            Mock Invoke-WebRequest -ModuleName XDRInternals -ParameterFilter {
                [string]$Uri -ceq 'https://security.microsoft.com/?tid=fixture-a' -and $Method -eq 'Get'
            } -MockWith {
                @{
                    InputFields = @('code', 'id_token', 'state', 'session_state', 'correlation_id') |
                        ForEach-Object { @{ name = $_; type = 'hidden'; value = "fixture-$_" } }
                }
            }
            # This adapter can send the form directly via HttpWebRequest on Desktop.
            Mock Invoke-XdrRedirectCapturingWebRequest -ModuleName XDRInternals -ParameterFilter {
                [string]$Uri -ceq 'https://security.microsoft.com/?tid=fixture-a' -and $Method -eq 'Post'
            } -MockWith {
                $Session.Cookies.Add([Net.Cookie]::new('sccauth', 'account-b', '/', 'security.microsoft.com'))
                $Session.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'token-b', '/', 'security.microsoft.com'))
                @{ StatusCode = 200 }
            }
            Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter $script:recoveryTestTenantLookup -MockWith {
                [object]::ReferenceEquals((& $script:recoveryTestModule { $script:session }), $original) | Should -BeTrue
                [object]::ReferenceEquals((& $script:recoveryTestModule { Get-XdrCache -CacheKey XdrTenantId }), $script:recoveryTestOriginalTenant) |
                    Should -BeTrue
                [object]::ReferenceEquals((& $script:recoveryTestModule { Get-XdrCache -CacheKey XdrAdvancedHuntingTableSchema }), $script:recoveryTestOriginalCache) |
                    Should -BeTrue
                $Headers['X-XSRF-TOKEN'] | Should -Be 'token-b'
                @{ AuthInfo = @{ TenantId = 'fixture-a' } }
            }

            $null = Connect-XdrByEstsCookie -EstsAuthCookieValue fixture-ests -TenantId fixture-a -ErrorAction Stop
            Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 2
            Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter $script:recoveryTestLogin
            Should -Invoke Invoke-XdrRedirectCapturingWebRequest -ModuleName XDRInternals -Exactly -Times 1
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter $script:recoveryTestTenantLookup
            (& $script:recoveryTestModule { Get-XdrCache -CacheKey XdrAdvancedHuntingTableSchema }) | Should -BeNullOrEmpty
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-b'
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-b'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
                [string]$Uri -ceq $script:recoveryTestSchemaUri -and $Headers['tenant-id'] -eq 'fixture-a'
            }
        }

        It 'reuses the schema cache across same-account XSRF refresh and web session reset' {
            Mock Invoke-WebRequest -ModuleName XDRInternals -ParameterFilter {
                $Method -eq 'Get' -and [string]$Uri -ceq 'https://security.microsoft.com/?tid=fixture-a'
            } -MockWith {
                $WebSession.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'refreshed', '/', 'security.microsoft.com'))
                [pscustomobject]@{ StatusCode = 200 }
            }
            & $script:recoveryTestModule { Clear-XdrCache -CacheKey XsrfToken }
            Update-XdrConnectionSettings
            (& $script:recoveryTestModule { (Get-XdrCache -CacheKey XsrfToken).Value }) | Should -Be 'refreshed'
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-a'

            Set-XdrConnectionSettings -ResetWebSession
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-a'
            Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times 1
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        }

        It 'keeps tenant partitions separate when the same account changes tenants' {
            Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter {
                $Method -eq 'Get' -and [string]$Uri -ceq $script:recoveryTestSchemaUri -and
                    $null -ne $Headers -and $null -ne $WebSession -and
                    $Headers['x-tid'] -ceq 'fixture-b' -and $Headers['tenant-id'] -ceq 'fixture-b' -and
                    $WebSession.Cookies.GetCookies('https://security.microsoft.com/')['sccauth'].Value -ceq 'account-a'
            } -MockWith {
                [pscustomobject]@{ Tables = @('destination-schema') }
            }

            $null = Set-XdrConnectionSettings -SccAuth account-a -Xsrf token-a -TenantId fixture-b
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'destination-schema'

            $null = Set-XdrConnectionSettings -SccAuth account-a -Xsrf token-a -TenantId fixture-a
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-a'
            $null = Set-XdrConnectionSettings -SccAuth account-a -Xsrf token-a -TenantId fixture-b
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'destination-schema'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
        }
    }
}
