Describe 'Get-XdrConfigurationAttackDisruptionDeviceState' -Tag 'Functions', 'Endpoint' {
    BeforeEach {
        $originalCache = & (Get-Module XDRInternals) {
            $original = $script:XdrCacheStore
            $script:XdrCacheStore = @{}
            $original
        }
        $connection = [pscustomobject]@{
            TenantId = 'tenant-a'
            TenantHeader = 'tenant-a'
            Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            Headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a' }
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot { $connection.PSObject.Copy() } -ModuleName XDRInternals
    }

    AfterEach {
        & (Get-Module XDRInternals) { $script:XdrCacheStore = $originalCache }
    }

    It 'returns the native object for <Json> on an exact bodyless GET' -ForEach @(
        @{ Json = '{"IsAutomatedIrContainDeviceEnabled":true}' }
        @{ Json = '{"IsAutomatedIrContainDeviceEnabled":false,"FutureSetting":null,"error":null,"success":true}' }
    ) {
        Mock Invoke-XdrIsolatedHttpRequest {
            @{ StatusCode = 200; Settings = (ConvertFrom-Json -InputObject $Json -AsHashtable) }
        } -ModuleName XDRInternals

        foreach ($force in $false, $false, $true) {
            $result = @(Get-XdrConfigurationAttackDisruptionDeviceState -Force:$force)
            $result.Count | Should -Be 1
            $result[0] | Should -BeOfType ([System.Management.Automation.OrderedHashtable])
            ConvertTo-Json -InputObject $result[0] -Compress | Should -BeExactly $Json
        }
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 2
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
            $Request.Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/device-containment' -and
            $Request.Method -ceq 'Get' -and -not $Request.ContainsKey('Body') -and
            [object]::ReferenceEquals($Request.WebSession, $connection.Session) -and
            [object]::ReferenceEquals($Request.Headers, $connection.Headers)
        }
    }

    It 'rejects a malformed or unrelated response <Json>' -ForEach @(
        @{ Json = '[]' }
        @{ Json = '{"ExclusionType":"IP","Exclusions":[]}' }
        @{ Json = '{"IsAutomatedIrContainDeviceEnabled":"false"}' }
        @{ Json = '{"IsAutomatedIrContainDeviceEnabled":null}' }
        @{ Json = '{"isAutomatedIrContainDeviceEnabled":false}' }
    ) {
        Mock Invoke-XdrIsolatedHttpRequest {
            @{ StatusCode = 200; Settings = (ConvertFrom-Json -InputObject $Json -AsHashtable -NoEnumerate) }
        } -ModuleName XDRInternals

        { Get-XdrConfigurationAttackDisruptionDeviceState } | Should -Throw '*Boolean IsAutomatedIrContainDeviceEnabled*'
    }

    It 'refreshes only the active tenant and retries after a denied forced refresh' {
        $transport = @{ Status = 200; Enabled = $true }
        Mock Invoke-XdrIsolatedHttpRequest {
            @{
                StatusCode = $transport.Status
                Settings = [System.Management.Automation.OrderedHashtable]@{
                    IsAutomatedIrContainDeviceEnabled = $transport.Enabled
                }
            }
        } -ModuleName XDRInternals

        (Get-XdrConfigurationAttackDisruptionDeviceState).IsAutomatedIrContainDeviceEnabled | Should -BeTrue
        $connection.TenantId = $connection.TenantHeader = 'tenant-b'
        $transport.Enabled = $false
        (Get-XdrConfigurationAttackDisruptionDeviceState).IsAutomatedIrContainDeviceEnabled | Should -BeFalse

        $transport.Status = 403
        { Get-XdrConfigurationAttackDisruptionDeviceState -Force } | Should -Throw '*HTTP 403*'
        $transport.Status = 200
        (Get-XdrConfigurationAttackDisruptionDeviceState).IsAutomatedIrContainDeviceEnabled | Should -BeFalse

        $connection.TenantId = $connection.TenantHeader = 'tenant-a'
        (Get-XdrConfigurationAttackDisruptionDeviceState).IsAutomatedIrContainDeviceEnabled | Should -BeTrue
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 4
    }

    It 'reports denied access through the shared HTTP handling' {
        Mock Invoke-XdrIsolatedHttpRequest { @{ StatusCode = 403 } } -ModuleName XDRInternals
        { Get-XdrConfigurationAttackDisruptionDeviceState } | Should -Throw '*HTTP 403*'
    }

    It 'rejects <Json> without caching the Boolean' -ForEach @(
        @{ Json = '{"IsAutomatedIrContainDeviceEnabled":false,"Success":false}' }
        @{ Json = '{"IsAutomatedIrContainDeviceEnabled":true,"success":"false"}' }
        @{ Json = '{"IsAutomatedIrContainDeviceEnabled":true,"Error":{"code":"Denied"}}' }
    ) {
        $payload = @{ Json = $Json }
        Mock Invoke-XdrIsolatedHttpRequest {
            @{ StatusCode = 200; Settings = (ConvertFrom-Json -InputObject $payload.Json -AsHashtable) }
        } -ModuleName XDRInternals

        { Get-XdrConfigurationAttackDisruptionDeviceState } | Should -Throw '*response reported a failure*'
        $payload.Json = '{"IsAutomatedIrContainDeviceEnabled":false}'
        (Get-XdrConfigurationAttackDisruptionDeviceState).IsAutomatedIrContainDeviceEnabled | Should -BeFalse
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'discards the response if the active tenant changes during the read' {
        Mock Invoke-XdrIsolatedHttpRequest {
            $connection.TenantId = 'tenant-b'
            @{
                StatusCode = 200
                Settings = (ConvertFrom-Json -InputObject '{"IsAutomatedIrContainDeviceEnabled":true}' -AsHashtable)
            }
        } -ModuleName XDRInternals

        { Get-XdrConfigurationAttackDisruptionDeviceState } | Should -Throw '*connection changed*'
    }
}
