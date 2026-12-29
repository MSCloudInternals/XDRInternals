BeforeAll {
    $script:startCacheTest = {
        $fixture = @{ UnexpectedHttp = $false; Token = 'xsrf'; Tenant = 'tenant-a' }
        $denyHttp = { $fixture.UnexpectedHttp = $true; throw 'Unexpected fixture HTTP request' }
        Mock Invoke-WebRequest -ModuleName XDRInternals -MockWith $denyHttp
        Mock Invoke-RestMethod -ModuleName XDRInternals -MockWith $denyHttp
        Mock Invoke-XdrRedirectCapturingWebRequest -ModuleName XDRInternals -MockWith $denyHttp

        $moduleVars = (Get-Module XDRInternals).SessionState.PSVariable
        $fixture.Prior = foreach ($name in 'session', 'headers', 'XdrCacheStore', 'XdrBaseUrl', 'XdrRetainedBrowserProfilePath', 'XdrConnection') {
            $path = "script:$name"
            @{ Path = $path; Exists = $null -ne $moduleVars.Get($path); Value = $moduleVars.GetValue($path) }
            $moduleVars.Set($path, $null)
        }
        $moduleVars.Set('script:XdrCacheStore', @{})
        $moduleVars.Set('script:headers', @{})
    }

    $script:restoreCacheTest = {
        foreach ($entry in $fixture.Prior) {
            if ($entry.Exists) { $moduleVars.Set($entry.Path, $entry.Value) }
            else { $moduleVars.Remove($entry.Path) }
        }
        foreach ($entry in $fixture.Prior) {
            ($null -ne $moduleVars.Get($entry.Path)) | Should -Be $entry.Exists
            [object]::ReferenceEquals($moduleVars.GetValue($entry.Path), $entry.Value) | Should -BeTrue
        }
        # A caught transport error must still fail the test.
        $fixture.UnexpectedHttp | Should -BeFalse
    }

    $script:contextUri = 'https://security.microsoft.com/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true'
    $script:contextRead = {
        if ($Method -ne 'Get' -or [string]$Uri -cne $script:contextUri -or $ErrorAction -ne 'Stop' -or
            $MaximumRedirection -ne 0 -or $null -eq $Headers) {
            return $false
        }
        if ($null -eq $WebSession) { return $fixture.Bootstrap -and $Headers.Count -eq 0 }
        $Headers['x-tid'] -ceq $fixture.Tenant -and $Headers['tenant-id'] -ceq $fixture.Tenant -and
            $Headers['X-XSRF-TOKEN'] -ceq $fixture.Token -and
            $WebSession.Cookies.GetCookies('https://security.microsoft.com/')['sccauth'].Value -ceq 'fixture'
    }
}

Describe 'Set-XdrCache behavior' -Tag 'Functions', 'Cache' {
    BeforeEach { . $script:startCacheTest }
    AfterEach { . $script:restoreCacheTest }

    It 'skips caching null values' {
        InModuleScope XDRInternals {
            Set-XdrCache -CacheKey 'NullValue' -Value $null -TTLMinutes 5 -TenantId 'test-tenant'

            Get-XdrCache -CacheKey 'NullValue' -TenantId 'test-tenant' | Should -BeNullOrEmpty
        }
    }

    It 'caches empty arrays because they are valid results' {
        InModuleScope XDRInternals {
            Set-XdrCache -CacheKey 'EmptyArray' -Value @() -TTLMinutes 5 -TenantId 'test-tenant'
            $cacheEntry = Get-XdrCache -CacheKey 'EmptyArray' -TenantId 'test-tenant'

            @($cacheEntry.Value) | Should -HaveCount 0
        }
    }

    It 'caches zero values because they are valid results' {
        InModuleScope XDRInternals {
            Set-XdrCache -CacheKey 'ZeroValue' -Value 0 -TTLMinutes 5 -TenantId 'test-tenant'
            $cacheEntry = Get-XdrCache -CacheKey 'ZeroValue' -TenantId 'test-tenant'

            $cacheEntry.Value | Should -Be 0
        }
    }
}

Describe 'Get-XdrTenantContext caching' -Tag 'Functions', 'Cache' {
    BeforeEach {
        . $script:startCacheTest
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter $script:contextRead -MockWith {
            [pscustomobject]@{ Tenant = $Headers['tenant-id'] }
        }
    }
    AfterEach { . $script:restoreCacheTest }

    It 'reuses context without a selected tenant and ignores that entry after selection' {
        $fixture.Bootstrap = $true
        $null = Get-XdrTenantContext
        $null = Get-XdrTenantContext
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1

        $fixture.Bootstrap = $false
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-a'
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-a'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'reuses each tenant partition when switching and forces a refresh of only the selected tenant' {
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-a'
        $fixture.Tenant = 'tenant-b'
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-b
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-b'
        (Get-XdrTenantContext -Force).Tenant | Should -Be 'tenant-b'
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-b'
        $fixture.Tenant = 'tenant-a'
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-a'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Headers['tenant-id'] -eq 'tenant-a' }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter { $Headers['tenant-id'] -eq 'tenant-b' }
    }

    It 'preserves tenant B context when <origin> changes tenants during a read' -ForEach @(
        @{ origin = 'a connected session'; bootstrap = $false }
        @{ origin = 'an unscoped bootstrap session'; bootstrap = $true }
    ) {
        $fixture.Bootstrap = $bootstrap
        if (-not $bootstrap) {
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        }
        InModuleScope XDRInternals {
            Set-XdrCache -CacheKey XdrTenantContext -TenantId tenant-b -Value @{ Tenant = 'original-b' } -TTLMinutes 5
        }

        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter $script:contextRead -MockWith {
            if ($bootstrap) {
                InModuleScope XDRInternals {
                    Set-XdrCache -CacheKey XdrTenantId -Value 'tenant-b' -TTLMinutes 5
                }
            } else {
                $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-b
            }
            [pscustomobject]@{ Tenant = 'response-from-original-connection' }
        }

        { Get-XdrTenantContext -Force -ErrorAction Stop } | Should -Throw '*XDR connection changed*'
        (Get-XdrTenantContext -ErrorAction Stop).Tenant | Should -BeExactly 'original-b'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'refreshes an expired context without forcing the read' {
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        InModuleScope XDRInternals {
            Set-XdrCache -CacheKey XdrTenantContext -Value @{ Tenant = 'expired' } -TTLMinutes -1
        }
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-a'
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-a'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'retries after a failed refresh and caches the recovered result' {
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-a'
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter $script:contextRead -MockWith { throw 'fixture transport failed' }
        { Get-XdrTenantContext -Force } | Should -Throw '*fixture transport failed*'
        InModuleScope XDRInternals {
            Get-XdrCache -CacheKey XdrTenantContext -TenantId tenant-a | Should -BeNullOrEmpty
        }

        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter $script:contextRead -MockWith {
            [pscustomobject]@{ Tenant = 'recovered' }
        }
        (Get-XdrTenantContext).Tenant | Should -Be 'recovered'
        (Get-XdrTenantContext).Tenant | Should -Be 'recovered'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3
    }
}

Describe 'TenantContext with portal discovery and refresh' -Tag 'Functions', 'Cache' {
    BeforeAll {
        function Assert-ContextRequestCount {
            param([int]$Data, [int]$Refresh = 0, [int]$Setup = 1)
            Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times $Refresh
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times ($Setup + $Data)
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times $Data -ParameterFilter { $Method -eq 'Get' -and $Headers['x-tid'] }
        }

        function Invoke-ContextTokenExpiry {
            InModuleScope XDRInternals { (Get-XdrCache -CacheKey XsrfToken).NotValidAfter = (Get-Date).AddMinutes(-1) }
            $fixture.Token = 'renewed+token'
        }
    }

    BeforeEach {
        . $script:startCacheTest
        # Discovery uses the same URL as data, but has no tenant headers.
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and [string]$Uri -ceq $script:contextUri -and $ErrorAction -eq 'Stop' -and
                $null -ne $WebSession -and $null -ne $Headers -and $Headers.Count -eq 1 -and
                $Headers['X-XSRF-TOKEN'] -ceq 'xsrf' -and
                $WebSession.Cookies.GetCookies('https://security.microsoft.com/')['sccauth'].Value -ceq 'fixture'
        } -MockWith {
            [pscustomobject]@{ AuthInfo = @{ TenantId = $fixture.Tenant } }
        }
        Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf 6>$null
        Assert-ContextRequestCount -Data 0
        InModuleScope XDRInternals { (Get-XdrCache -CacheKey XdrTenantId).Value | Should -BeExactly 'tenant-a' }

        Mock Invoke-WebRequest -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and [string]$Uri -ceq 'https://security.microsoft.com/?tid=tenant-a' -and
                $ErrorAction -eq 'Stop' -and $MaximumRedirection -eq 0 -and $null -ne $WebSession -and
                $fixture.Token -ceq 'renewed+token' -and
                $WebSession.Cookies.GetCookies('https://security.microsoft.com/')['sccauth'].Value -ceq 'fixture'
        } -MockWith {
            $WebSession.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'renewed%2Btoken', '/', 'security.microsoft.com'))
            [pscustomobject]@{ StatusCode = 200 }
        }
        $fixture.Version = 1
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter $script:contextRead -MockWith {
            if ($fixture.Fail) { throw 'fixture context unavailable' }
            [pscustomobject]@{ AuthInfo = @{ TenantId = $Headers['tenant-id'] }; Version = $fixture.Version }
        }
    }
    AfterEach { . $script:restoreCacheTest }

    It 'reads matching context (expired=<Expired>, warm=<Warm>, Force=<Force>)' -ForEach @(
        foreach ($expired in $false, $true) {
            @{ Expired = $expired; Warm = $false; Force = $false; Reads = 1 }
            @{ Expired = $expired; Warm = $false; Force = $true;  Reads = 1 }
            @{ Expired = $expired; Warm = $true;  Force = $false; Reads = 0 }
            @{ Expired = $expired; Warm = $true;  Force = $true;  Reads = 1 }
        }
    ) {
        if ($Warm) { (Get-XdrTenantContext).Version | Should -Be 1 }
        Assert-ContextRequestCount -Data ([int]$Warm)
        if ($Expired) { Invoke-ContextTokenExpiry }
        $fixture.Version = 2
        $result = @(Get-XdrTenantContext -Force:$Force)
        $result | Should -HaveCount 1
        $result[0].AuthInfo.TenantId | Should -BeExactly 'tenant-a'
        $result[0].Version | Should -Be (1 + $Reads)
        $token = InModuleScope XDRInternals { Get-XdrCache -CacheKey XsrfToken -TenantId tenant-a }
        $token.Value | Should -BeExactly $fixture.Token
        $token.NotValidAfter | Should -BeGreaterThan (Get-Date)
        $moduleVars.GetValue('script:headers')['X-XSRF-TOKEN'] | Should -BeExactly $fixture.Token
        Assert-ContextRequestCount -Data ([int]$Warm + $Reads) -Refresh ([int]$Expired)

        $fixture.Version = 3
        (Get-XdrTenantContext).Version | Should -Be $result[0].Version
        Assert-ContextRequestCount -Data ([int]$Warm + $Reads) -Refresh ([int]$Expired)
    }

    It 'keeps A warm across discovery of B, a forced B replacement and rediscovery of A' {
        $saved = Get-XdrTenantContext
        $saved.AuthInfo.TenantId | Should -BeExactly 'tenant-a'
        Assert-ContextRequestCount -Data 1

        $fixture.Tenant = 'tenant-b'
        Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf 6>$null
        Assert-ContextRequestCount -Setup 2 -Data 1
        (Get-XdrTenantContext).AuthInfo.TenantId | Should -BeExactly 'tenant-b'
        Assert-ContextRequestCount -Setup 2 -Data 2
        $fixture.Version = 2
        (Get-XdrTenantContext -Force).Version | Should -Be 2
        Assert-ContextRequestCount -Setup 2 -Data 3
        (Get-XdrTenantContext).Version | Should -Be 2
        Assert-ContextRequestCount -Setup 2 -Data 3

        $fixture.Tenant = 'tenant-a'
        Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf 6>$null
        Assert-ContextRequestCount -Setup 3 -Data 3
        $returned = Get-XdrTenantContext
        $returned.AuthInfo.TenantId | Should -BeExactly 'tenant-a'
        $returned.Version | Should -Be 1
        $saved.Version | Should -Be 1
        Assert-ContextRequestCount -Setup 3 -Data 3
    }

    It 'evicts on a forced data failure after renewal and retries once (<Mode>)' -ForEach @(
        @{ Mode = 'default'; Options = @{} }
        @{ Mode = 'Continue'; Options = @{ ErrorAction = 'Continue' } }
        @{ Mode = 'SilentlyContinue'; Options = @{ ErrorAction = 'SilentlyContinue' } }
        @{ Mode = 'Stop'; Options = @{ ErrorAction = 'Stop' } }
    ) {
        (Get-XdrTenantContext).Version | Should -Be 1
        Assert-ContextRequestCount -Data 1
        Invoke-ContextTokenExpiry
        $fixture.Fail = $true
        $emitted = [Collections.Generic.List[object]]::new()
        { Get-XdrTenantContext -Force @Options | ForEach-Object { $emitted.Add($_) } } |
            Should -Throw '*Failed to retrieve XDR Tenant Context*fixture context unavailable*'
        $emitted | Should -HaveCount 0
        Assert-ContextRequestCount -Refresh 1 -Data 2
        InModuleScope XDRInternals { Get-XdrCache -CacheKey XdrTenantContext -TenantId tenant-a | Should -BeNullOrEmpty }

        $fixture.Fail = $false
        $fixture.Version = 2
        (Get-XdrTenantContext).Version | Should -Be 2
        Assert-ContextRequestCount -Refresh 1 -Data 3
        (Get-XdrTenantContext).Version | Should -Be 2
        Assert-ContextRequestCount -Refresh 1 -Data 3
    }
}
