$helperPath = Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1'
. $helperPath

Describe 'Additional Endpoint service settings' -Tag 'Functions', 'Endpoint' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
    }

    It 'retrieves web content filtering policies' {
        Mock Invoke-RestMethod {
            @([pscustomobject]@{ PolicyName = 'policy'; BlockedCategoryIds = @(1); AuditCategoryIds = @(2) })
        } -ModuleName XDRInternals

        $policies = @(Get-XdrEndpointWebContentFilteringPolicy -Force)

        $policies.Count | Should -Be 1
        $policies[0].BlockedCategoryIds | Should -Contain 1
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $Method -eq 'Get' -and $Uri -eq 'https://security.microsoft.com/apiproxy/mtp/userRequests/webcategory/policies'
        }
    }

    It 'retrieves onboarding status without changing field names' {
        Mock Invoke-RestMethod {
            [pscustomobject]@{ MachineOnboarded = $true; RanTestAlert = $false; StatusHasChanged = $false }
        } -ModuleName XDRInternals

        $status = Get-XdrEndpointOnboardingStatus -Force

        $status.MachineOnboarded | Should -BeTrue
        $status.RanTestAlert | Should -BeFalse
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $Method -eq 'Get' -and $Uri -eq 'https://security.microsoft.com/apiproxy/mtp/settings/EndpointOnboardingStatus'
        }
    }
}

Describe 'Endpoint isolation allow rules' -Tag 'Functions', 'Endpoint' {
    BeforeEach {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
        InModuleScope XDRInternals {
            $script:XdrCacheStore = @{}
            $script:session = $null
            $script:headers = @{}
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
    }

    AfterEach { $connectionHttp.Unexpected | Should -BeFalse }

    It 'uses the canonical <Platform> query and caches a successful empty array' -ForEach @(
        @{ Platform = 'Windows'; InputPlatform = 'windows' }
        @{ Platform = 'MacOs'; InputPlatform = 'macos' }
    ) {
        Mock Invoke-RestMethod { ,@() } -ModuleName XDRInternals

        $fresh = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform $InputPlatform)
        $cached = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform $Platform)

        $fresh.Count | Should -Be 0
        $cached.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Method -eq 'Get' -and
            $Uri -ceq "https://security.microsoft.com/apiproxy/mtp/customizationApi/?customizationType=IsolationAllowRules&osPlatform=$Platform"
        }
    }

    It 'caches singleton arrays separately by tenant and platform and refreshes only the forced entry' {
        Mock Invoke-RestMethod {
            ,@([pscustomobject]@{ Tenant = $Headers['tenant-id']; Platform = ([uri]$Uri).Query.Split('=')[-1] })
        } -ModuleName XDRInternals

        $windows = Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows
        $mac = Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform MacOs
        $windows | Should -BeOfType ([pscustomobject])
        $windows.Platform | Should -Be 'Windows'
        $mac.Platform | Should -Be 'MacOs'

        Invoke-XdrOfflineSetup -DataMock Invoke-RestMethod {
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-b
        }
        (Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows).Tenant | Should -Be 'tenant-b'
        $null = Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Force
        $null = Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows

        Invoke-XdrOfflineSetup -DataMock Invoke-RestMethod {
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        }
        (Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows).Tenant | Should -Be 'tenant-a'
        $null = Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform MacOs
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 4
    }

    It 'streams every item in a populated collection' {
        Mock Invoke-RestMethod { ,@([pscustomobject]@{ Id = 1 }, [pscustomobject]@{ Id = 2 }) } -ModuleName XDRInternals

        $rules = Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows

        $rules.Count | Should -Be 2
        $rules.Id | Should -Be @(1, 2)
    }

    It 'emits both platforms in order with native arrays, including a cached empty array' {
        Mock Invoke-RestMethod { ,@() } -ModuleName XDRInternals
        Mock Invoke-RestMethod { ,@([pscustomobject]@{ Id = 'mac-rule' }) } -ModuleName XDRInternals -ParameterFilter { $Uri -like '*osPlatform=MacOs' }

        $null = Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows
        $groups = @(Get-XdrEndpointConfigurationIsolationAllowRule)
        ($groups.OsPlatform -join ',') | Should -BeExactly 'Windows,MacOs'
        ($groups[0].Payload -is [array]) | Should -BeTrue
        $groups[0].Payload.Count | Should -Be 0
        ($groups[1].Payload -is [array]) | Should -BeTrue
        $groups[1].Payload[0].Id | Should -BeExactly 'mac-rule'
        $groups[1].Payload[0].PSObject.Properties.Name | Should -Not -Contain 'OsPlatform'
        $explicit = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform MacOs)
        $explicit.Count | Should -Be 1
        [object]::ReferenceEquals($groups[1].Payload[0], $explicit[0]) | Should -BeTrue
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'emits neither group after a later platform fails' {
        Mock Invoke-RestMethod { ,@() } -ModuleName XDRInternals
        Mock Invoke-RestMethod { throw 'Synthetic MacOs failure' } -ModuleName XDRInternals -ParameterFilter { $Uri -like '*osPlatform=MacOs' }
        $observed = [System.Collections.Generic.List[object]]::new()
        { Get-XdrEndpointConfigurationIsolationAllowRule -Force | ForEach-Object { $observed.Add($_) } } |
            Should -Throw '*Synthetic MacOs failure*'
        $observed.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'rejects unsupported platforms before preparing a connection' {
        Mock Invoke-RestMethod { throw 'Unexpected request' } -ModuleName XDRInternals

        { Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Linux } | Should -Throw
        { Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform '' } | Should -Throw
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'distinguishes malformed or missing responses and request errors from an empty array' {
        Mock Invoke-RestMethod { [pscustomobject]@{ Message = 'Unexpected payload' } } -ModuleName XDRInternals
        { Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform MacOs -ErrorAction Stop } |
            Should -Throw '*Expected an array of isolation allow rules*'

        Mock Invoke-RestMethod { $null } -ModuleName XDRInternals
        { Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform MacOs -ErrorAction Stop } |
            Should -Throw '*Expected an array of isolation allow rules*'

        Mock Invoke-RestMethod { throw 'fixture request failed' } -ModuleName XDRInternals
        { Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform MacOs -ErrorAction Stop } |
            Should -Throw '*fixture request failed*'

        Mock Invoke-RestMethod { ,@() } -ModuleName XDRInternals
        $recovered = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform MacOs)
        $recovered.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 4
    }
}

Describe 'Collection getter tenant preflight' -Tag 'Functions', 'Endpoint' {
    BeforeEach {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
        InModuleScope XDRInternals { $script:XdrCacheStore = @{} }
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-b
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Invoke-RestMethod { throw 'Unexpected transport' } -ModuleName XDRInternals
    }

    AfterEach { $connectionHttp.Unexpected | Should -BeFalse }

    It 'rejects a stale cached selector in <Temperature> reads before refresh or data retrieval' -ForEach @(
        @{ Temperature = 'warm'; KeepToken = $true }
        @{ Temperature = 'cold'; KeepToken = $false }
    ) {
        InModuleScope XDRInternals -Parameters @{ KeepToken = $KeepToken } {
            Set-XdrCache -CacheKey XdrTenantId -Value tenant-a -TTLMinutes 30
            if ($KeepToken) {
                Set-XdrCache -CacheKey XsrfToken -TenantId tenant-a -Value fixture -TTLMinutes 30
            } else {
                Clear-XdrCache -TenantId tenant-b -CacheKey XsrfToken
            }
        }
        foreach ($command in @(
            'Get-XdrEndpointConfigurationAttackDisruptionExclusion'
            'Get-XdrEndpointConfigurationIsolationAllowRule'
            'Get-XdrIdentityGlobalExclusion'
            'Get-XdrIdentityDetectionExclusion'
        )) {
            { & $command } | Should -Throw '*cached XDR tenant selector conflicts*'
        }
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'allows a missing cached selector when the active headers agree' {
        InModuleScope XDRInternals { Clear-XdrCache -CacheKey XdrTenantId }
        Mock Invoke-RestMethod { ,@() } -ModuleName XDRInternals
        @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows).Count | Should -Be 0
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Headers['tenant-id'] -eq 'tenant-b'
        }
    }

    It 'rejects a refresh that changes the connected tenant' {
        Mock Update-XdrConnectionSettings {
            InModuleScope XDRInternals { $script:headers['tenant-id'] = 'tenant-a' }
        } -ModuleName XDRInternals
        { Get-XdrEndpointConfigurationIsolationAllowRule } | Should -Throw '*connection changed*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }
}
