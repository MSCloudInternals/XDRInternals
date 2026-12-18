$helperPath = Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1'
. $helperPath

Describe 'Set-XdrCache behavior' -Tag 'Functions', 'Cache' {
    BeforeEach {
        InModuleScope XDRInternals {
            $script:XdrCacheStore = @{}
        }
    }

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
        InModuleScope XDRInternals {
            $script:XdrCacheStore = @{}
            $script:session = $null
            $script:headers = @{}
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{ Tenant = $Headers['tenant-id'] }
        }
    }

    It 'reuses context without a selected tenant and ignores that entry after selection' {
        $null = Get-XdrTenantContext
        $null = Get-XdrTenantContext
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1

        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-a'
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-a'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'reuses each tenant partition when switching and forces a refresh of only the selected tenant' {
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-a'
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-b
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-b'
        (Get-XdrTenantContext -Force).Tenant | Should -Be 'tenant-b'
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-b'
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        (Get-XdrTenantContext).Tenant | Should -Be 'tenant-a'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Headers['tenant-id'] -eq 'tenant-a' }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter { $Headers['tenant-id'] -eq 'tenant-b' }
    }

    It 'preserves tenant B context when <origin> changes tenants during a read' -ForEach @(
        @{ origin = 'a connected session'; bootstrap = $false }
        @{ origin = 'an unscoped bootstrap session'; bootstrap = $true }
    ) {
        if (-not $bootstrap) {
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        }
        InModuleScope XDRInternals {
            Set-XdrCache -CacheKey XdrTenantContext -TenantId tenant-b -Value @{ Tenant = 'original-b' } -TTLMinutes 5
        }

        Mock Invoke-RestMethod -ModuleName XDRInternals {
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
        Mock Invoke-RestMethod -ModuleName XDRInternals { throw 'fixture transport failed' }
        { Get-XdrTenantContext -Force } | Should -Throw '*fixture transport failed*'
        InModuleScope XDRInternals {
            Get-XdrCache -CacheKey XdrTenantContext -TenantId tenant-a | Should -BeNullOrEmpty
        }

        Mock Invoke-RestMethod -ModuleName XDRInternals { [pscustomobject]@{ Tenant = 'recovered' } }
        (Get-XdrTenantContext).Tenant | Should -Be 'recovered'
        (Get-XdrTenantContext).Tenant | Should -Be 'recovered'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3
    }
}
