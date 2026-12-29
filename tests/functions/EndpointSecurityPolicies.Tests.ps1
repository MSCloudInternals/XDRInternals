. (Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1')

Describe 'Endpoint security policies' -Tag 'Functions', 'Endpoint' {
    BeforeEach {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
        InModuleScope XDRInternals {
            $script:XdrCacheStore = @{}
            $script:session = $null
            $script:headers = @{}
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        Mock Get-XdrPortalBaseUrl { 'https://security.microsoft.us' } -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest { throw 'Unexpected request' } -ModuleName XDRInternals
        $script:machine = 'a' * 40
        $script:aad = '11111111-1111-1111-1111-111111111111'
    }

    AfterEach { $connectionHttp.Unexpected | Should -BeFalse }

    It 'posts canonical <_> and unwraps a Windows PowerShell ArrayList' -ForEach 'Windows','Mac','Linux' {
        $platform = $_
        Mock Invoke-XdrPortalRequest {
            $Headers['probe'] = 1
            @{
                policiesDetails = [Collections.ArrayList]@(@{ id = 1; scopeTags = @(1,2) }, @{ id = 2 })
                nextLinks = @{ dcV2NextLink = 'EndOfData'; intentNextLink = 'EndOfData' }
            }
        } -ModuleName XDRInternals -ParameterFilter {
            $Uri.AbsoluteUri -ceq 'https://security.microsoft.us/apiproxy/mtp/unifiedExperience/mde/configurationManagement/mem/securityPolicies' -and
            $Method -eq 'Post' -and $WebSession -and $ContentType -eq 'application/json' -and
            $Body -ceq ('{"platform":"' + $platform + '"}')
        }
        $rows = @(Get-XdrEndpointSecurityPolicy -Platform $platform.ToLowerInvariant())
        $rows.Count | Should -Be 2
        $rows[0].scopeTags.Count | Should -Be 2
        @(Get-XdrEndpointSecurityPolicy -Platform $platform).Count | Should -Be 2
        @(Get-XdrEndpointSecurityPolicy -Platform $platform -Force).Count | Should -Be 2
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 2 -Exactly
        InModuleScope XDRInternals { $script:headers.ContainsKey('probe') | Should -BeFalse }
    }

    It 'isolates empty inventory by tenant and platform' {
        Mock Invoke-XdrPortalRequest { @{ policiesDetails = @() } } -ModuleName XDRInternals
        foreach ($platform in 'Mac','Mac','Linux') {
            @(Get-XdrEndpointSecurityPolicy -Platform $platform).Count | Should -Be 0
        }
        Invoke-XdrOfflineSetup -DataMock Invoke-XdrPortalRequest {
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-b
        }
        @(Get-XdrEndpointSecurityPolicy -Platform Mac).Count | Should -Be 0
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 3 -Exactly
    }

    It 'warns and never caches an incomplete inventory' {
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest {
            @{ policiesDetails = @(@{id = 42}); nextLinks = @{ intentNextLink = 'more' } }
        } -ModuleName XDRInternals
        1..2 | ForEach-Object {
            (Get-XdrEndpointSecurityPolicy -Platform Windows -WarningVariable warningText -WarningAction SilentlyContinue).id | Should -Be 42
            $warningText | Should -Match 'first page'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter { $CacheKey -like '*SecurityPolicy*' }
    }

    It 'binds <_>, Entra ID and management mode, including multiple pipeline items' -ForEach 'DeviceId','MachineId','Id','SenseMachineId' {
        Mock Invoke-XdrPortalRequest {
            $Headers['probe'] = 1
            @{ StatusCode = 200; Content = '{"policies":[{"policyId":"one"}]}' }
        } -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and $RawResponse -and $SkipHttpErrorCheck -and $WebSession -and
            $Uri.AbsoluteUri -ceq "https://security.microsoft.us/apiproxy/mtp/unifiedExperience/mde/configurationManagement/mem/device/$machine/policies?isManagedByMde=true&page=1&pageSize=25&aadDeviceId=$aad"
        }
        $device = [pscustomobject]@{ $_ = $machine; AadDeviceId = $aad; IsManagedByMdatp = $true }
        $rows = @($device,$device,$device | Get-XdrEndpointDeviceSecurityPolicy)
        $rows.policyId -join ',' | Should -Be 'one,one,one'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly
        InModuleScope XDRInternals { $script:headers.ContainsKey('probe') | Should -BeFalse }
    }

    It 'caches HTTP 204 separately by device, page, size, Entra ID, management flag and tenant' {
        Mock Invoke-XdrPortalRequest { @{ StatusCode = 204 } } -ModuleName XDRInternals
        foreach ($params in @(@{},@{},@{Force=$true},@{Page=2},@{PageSize=10},@{AadDeviceId=$aad},@{IsManagedByMde=$true})) {
            @(Get-XdrEndpointDeviceSecurityPolicy -MachineId $machine @params).Count | Should -Be 0
        }
        @(Get-XdrEndpointDeviceSecurityPolicy -Id ('b' * 40)).Count | Should -Be 0
        Invoke-XdrOfflineSetup -DataMock Invoke-XdrPortalRequest {
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-b
        }
        @(Get-XdrEndpointDeviceSecurityPolicy -Id $machine).Count | Should -Be 0
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 8 -Exactly
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Uri.Query -ceq '?isManagedByMde=false&page=2&pageSize=25'
        }
    }

    It 'continues after 422 without caching the rejected device or losing the next device' {
        Mock Invoke-XdrPortalRequest {
            if ($Uri.Query -notmatch 'aadDeviceId') { return @{ StatusCode = 422 } }
            @{ StatusCode = 200; Content = '{"policies":[{"policyId":1},{"policyId":2}]}' }
        } -ModuleName XDRInternals
        $missing = [pscustomobject]@{ MachineId = $machine; AadDeviceId = $null }
        $valid = [pscustomobject]@{ MachineId = 'b' * 40; AadDeviceId = $aad }
        $rows = @($missing,$valid,$missing | Get-XdrEndpointDeviceSecurityPolicy -ErrorAction SilentlyContinue -ErrorVariable problems)
        $rows.policyId -join ',' | Should -Be '1,2'
        @($problems | Where-Object { "$_" -match '422' }).Count | Should -Be 2
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 3 -Exactly
    }

    It 'rejects malformed collections and transport errors without caching' {
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest { @{ policiesDetails = 'bad'; StatusCode = 200; Content = '{"policies":{}}' } } -ModuleName XDRInternals
        { Get-XdrEndpointSecurityPolicy -Platform Linux } | Should -Throw '*policiesDetails*'
        { Get-XdrEndpointDeviceSecurityPolicy -Id $machine } | Should -Throw '*policies collection*'
        Mock Invoke-XdrPortalRequest { @{ StatusCode = 403 } } -ModuleName XDRInternals
        { Get-XdrEndpointDeviceSecurityPolicy -Id $machine } | Should -Throw '*403*'
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter { $CacheKey -like '*SecurityPolicy*' }
    }

    It 'rejects invalid inputs before any request' {
        { Get-XdrEndpointSecurityPolicy -Platform Android } | Should -Throw
        { Get-XdrEndpointDeviceSecurityPolicy -Id '../bad' } | Should -Throw
        { Get-XdrEndpointDeviceSecurityPolicy -Id $machine -Page 0 } | Should -Throw
        { Get-XdrEndpointDeviceSecurityPolicy -Id $machine -PageSize 0 } | Should -Throw
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'refreshes an expired inventory and preserves the new policy' {
        Mock Invoke-XdrPortalRequest { @{ policiesDetails = @(@{ id = 17 }) } } -ModuleName XDRInternals
        $null = Get-XdrEndpointSecurityPolicy -Platform Linux
        InModuleScope XDRInternals {
            (Get-XdrCache -CacheKey XdrEndpointSecurityPolicy_Linux -TenantId tenant-a).NotValidAfter = (Get-Date).ToUniversalTime().AddDays(-1)
        }
        (Get-XdrEndpointSecurityPolicy -Platform Linux).id | Should -Be 17
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 2 -Exactly
    }

    It 'discards a response if the connection changes during the request' {
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest {
            InModuleScope XDRInternals { $script:session = $null }
            @{ policiesDetails = @(@{ id = 17 }) }
        } -ModuleName XDRInternals
        { Get-XdrEndpointSecurityPolicy -Platform Mac } | Should -Throw
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }
}
