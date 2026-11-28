Describe 'XDR portal connection recovery' {
    BeforeAll {
        Import-Module "$PSScriptRoot/../../XDRInternals/XDRInternals.psm1" -Force
        $module = Get-Module XDRInternals
        $portal = [uri]'https://security.microsoft.com/'
    }

    BeforeEach {
        & $module { $script:XdrCacheStore = @{} }
        Mock Invoke-WebRequest -ModuleName XDRInternals {}
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -notlike '*/huntingService/schema') {
                throw 'Unexpected fixture request'
            }
            $account = $WebSession.Cookies.GetCookies('https://security.microsoft.com/')['sccauth'].Value
            if ($account -notin 'account-a', 'account-b') { throw 'Fixture session rejected' }
            @{ Tables = @($account) }
        }
        $null = Set-XdrConnectionSettings -SccAuth account-a -Xsrf token-a -TenantId fixture-a
        $original = & $module { $script:session }
        $originalHeaders = & $module { $script:headers }
        $original.Headers['X-Fixture'] = 'original'
        Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-a'
        $originalCache = & $module { Get-XdrCache -CacheKey XdrAdvancedHuntingTableSchema }
        $originalTenant = & $module { Get-XdrCache -CacheKey XdrTenantId }
        $originalXsrf = & $module { Get-XdrCache -CacheKey XsrfToken }
    }

    Context 'When replacement is rejected' {
        AfterEach {
            [object]::ReferenceEquals((& $module { $script:session }), $original) | Should -BeTrue
            [object]::ReferenceEquals((& $module { $script:headers }), $originalHeaders) | Should -BeTrue
            $original.Cookies.GetCookies($portal)['sccauth'].Value | Should -Be 'account-a'
            $original.Cookies.GetCookies($portal)['xsrf-token'].Value | Should -Be 'token-a'
            $original.Headers['X-Fixture'] | Should -Be 'original'
            $originalHeaders['x-tid'] | Should -Be 'fixture-a'
            $originalHeaders['tenant-id'] | Should -Be 'fixture-a'
            $originalHeaders['X-XSRF-TOKEN'] | Should -Be 'token-a'
            [object]::ReferenceEquals((& $module { Get-XdrCache -CacheKey XdrAdvancedHuntingTableSchema }), $originalCache) |
                Should -BeTrue
            [object]::ReferenceEquals((& $module { Get-XdrCache -CacheKey XdrTenantId }), $originalTenant) |
                Should -BeTrue
            [object]::ReferenceEquals((& $module { Get-XdrCache -CacheKey XsrfToken }), $originalXsrf) |
                Should -BeTrue
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-a'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                $Uri -like '*/huntingService/schema'
            }
            Get-XdrAdvancedHuntingTableSchema -Force -ErrorAction Stop | Should -Be 'account-a'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
                $Uri -like '*/huntingService/schema' -and
                    [object]::ReferenceEquals($WebSession, $original) -and
                    $Headers['x-tid'] -eq 'fixture-a' -and $Headers['tenant-id'] -eq 'fixture-a'
            }
        }

        It 'keeps the original connection when independent XSRF bootstrap fails' {
            { Set-XdrConnectionSettings -SccAuth rejected -TenantId fixture-b -ErrorAction Stop } |
                Should -Throw '*Failed to obtain XSRF-TOKEN*'
        }

        It 'rejects a successful tenant lookup with <Case>' -ForEach @(
            @{ Case = 'missing AuthInfo'; Response = @{} }
            @{ Case = 'missing TenantId'; Response = @{ AuthInfo = @{} } }
            @{ Case = 'an empty TenantId'; Response = @{ AuthInfo = @{ TenantId = '' } } }
            @{ Case = 'a whitespace TenantId'; Response = @{ AuthInfo = @{ TenantId = '  ' } } }
        ) {
            Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter {
                $Uri -like '*/TenantContext?*'
            } -MockWith { $Response }

            { Set-XdrConnectionSettings -SccAuth account-b -Xsrf token-b -ErrorAction Stop } |
                Should -Throw '*TenantContext did not return a tenant ID*'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                $Uri -like '*/TenantContext?*' -and $Headers['X-XSRF-TOKEN'] -eq 'token-b'
            }
        }

        It 'isolates setup mutations when the candidate reuses the active session' {
            Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter {
                $Uri -like '*/TenantContext?*'
            } -MockWith {
                $WebSession.Cookies.Add([Net.Cookie]::new('sccauth', 'rejected', '/', 'security.microsoft.com'))
                $WebSession.Headers['X-Fixture'] = 'rejected'
                Write-Error 'Fixture tenant lookup rejected'
            }
            { Set-XdrConnectionSettings -WebSession $original -ErrorAction Stop } |
                Should -Throw '*Fixture tenant lookup rejected*'
        }
    }

    It 'publishes an independent candidate only after setup succeeds' {
        $candidate = New-Object Microsoft.PowerShell.Commands.WebRequestSession
        $candidate.Cookies.Add([Net.Cookie]::new('sccauth', 'account-b', '/', 'security.microsoft.com'))
        $candidate.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'token-b', '/', 'security.microsoft.com'))
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter {
            $Uri -like '*/TenantContext?*'
        } -MockWith {
            [object]::ReferenceEquals((& $module { $script:session }), $original) | Should -BeTrue
            [object]::ReferenceEquals((& $module { $script:headers }), $originalHeaders) | Should -BeTrue
            [object]::ReferenceEquals($WebSession, $candidate) | Should -BeTrue
            $Headers['X-XSRF-TOKEN'] | Should -Be 'token-b'
            @{ AuthInfo = @{ TenantId = 'fixture-b' } }
        }
        $null = Set-XdrConnectionSettings -WebSession $candidate -ErrorAction Stop
        [object]::ReferenceEquals((& $module { $script:session }), $candidate) | Should -BeTrue
        (& $module { $script:headers['tenant-id'] }) | Should -Be 'fixture-b'
        Get-XdrAdvancedHuntingTableSchema -Force -ErrorAction Stop | Should -Be 'account-b'
    }

    Context 'When reading cached schema after connection changes' {
        It 'fetches the new account schema on the first ordinary read after a same-tenant switch' {
            $null = Set-XdrConnectionSettings -SccAuth account-b -Xsrf token-b -TenantId fixture-a
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-b'
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-b'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
        }

        It 'reuses the schema cache across same-account XSRF refresh and web session reset' {
            Mock Invoke-WebRequest -ModuleName XDRInternals {
                $WebSession.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'refreshed', '/', 'security.microsoft.com'))
            }
            & $module { Clear-XdrCache -CacheKey XsrfToken }
            Update-XdrConnectionSettings
            (& $module { (Get-XdrCache -CacheKey XsrfToken).Value }) | Should -Be 'refreshed'
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-a'

            # Complete the reset before testing the cache again. Tenant discovery is
            # needed on builds that replace the routing headers during XSRF refresh.
            Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter {
                $Uri -like '*/TenantContext?*'
            } -MockWith {
                @{ AuthInfo = @{ TenantId = 'fixture-a' } }
            }
            Set-XdrConnectionSettings -ResetWebSession
            Get-XdrAdvancedHuntingTableSchema | Should -Be 'account-a'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                $Uri -like '*/huntingService/schema'
            }
        }

        It 'keeps tenant partitions separate when the same account changes tenants' {
            Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter {
                $Uri -like '*/huntingService/schema' -and $Headers['tenant-id'] -eq 'fixture-b'
            } -MockWith {
                @{ Tables = @('destination-schema') }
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
