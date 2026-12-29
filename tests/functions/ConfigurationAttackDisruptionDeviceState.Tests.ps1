Describe 'Get-XdrConfigurationAttackDisruptionDeviceState' -Tag 'Functions', 'Endpoint' {
    BeforeEach {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.SettingsConnection.ps1')
        $connection = Initialize-XdrSettingsFixture
        $connection.Headers['X-XSRF-TOKEN'] = 'RequestFixtureMarker'
    }

    AfterEach { Restore-XdrSettingsFixture $connection }

    It 'isolates nested edits on fresh and cached settings' {
        Mock Invoke-XdrPortalRequest {
            @{ StatusCode = 200; Content = '{"IsAutomatedIrContainDeviceEnabled":true,"Future":{"Tags":["original"]}}' }
        } -ModuleName XDRInternals
        foreach ($pass in 1, 2, 3) {
            $settings = Get-XdrConfigurationAttackDisruptionDeviceState
            $settings.Future.Tags[0] | Should -BeExactly 'original'
            $settings.Future.Tags[0] = 'edited'
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'returns the native object for <Json> on an exact bodyless GET' -ForEach @(
        @{ Json = '{"IsAutomatedIrContainDeviceEnabled":true}' }
        @{ Json = '{"IsAutomatedIrContainDeviceEnabled":false,"FutureSetting":null,"error":null,"success":true}' }
    ) {
        Mock Invoke-XdrPortalRequest {
            @{ StatusCode = 200; Content = $Json }
        } -ModuleName XDRInternals

        foreach ($force in $false, $false, $true) {
            $result = @(Get-XdrConfigurationAttackDisruptionDeviceState -Force:$force)
            $result.Count | Should -Be 1
            $result[0] | Should -BeOfType ([pscustomobject])
            ConvertTo-Json -InputObject $result[0] -Compress | Should -BeExactly $Json
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
            $Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/device-containment' -and
            $Method -ceq 'Get' -and -not $Body -and -not $PSBoundParameters.ContainsKey('ContentType') -and $RawResponse -and $SkipHttpErrorCheck -and
            [object]::ReferenceEquals($WebSession, $connection.Session) -and
            -not [object]::ReferenceEquals($Headers, $connection.Headers) -and
            $Headers.Count -eq $connection.Headers.Count -and
            $Headers['x-tid'] -eq 'tenant-a' -and $Headers['tenant-id'] -eq 'tenant-a' -and
            $Headers['X-XSRF-TOKEN'] -ceq 'RequestFixtureMarker'
        }
    }

    It 'rejects a malformed or unrelated response <Json>' -ForEach @(
        @{ Json = '[]' }
        @{ Json = '{"ExclusionType":"IP","Exclusions":[]}' }
        @{ Json = '{"IsAutomatedIrContainDeviceEnabled":"false"}' }
        @{ Json = '{"IsAutomatedIrContainDeviceEnabled":null}' }
        @{ Json = '{"isAutomatedIrContainDeviceEnabled":false}' }
    ) {
        Mock Invoke-XdrPortalRequest {
            @{ StatusCode = 200; Content = $Json }
        } -ModuleName XDRInternals

        { Get-XdrConfigurationAttackDisruptionDeviceState } | Should -Throw '*Boolean IsAutomatedIrContainDeviceEnabled*'
    }

    It 'refreshes only the active tenant and retries after a denied forced refresh' {
        $transport = @{ Status = 200; Enabled = $true }
        Mock Invoke-XdrPortalRequest {
            @{
                StatusCode = $transport.Status
                Content = ConvertTo-Json -InputObject @{ IsAutomatedIrContainDeviceEnabled = $transport.Enabled } -Compress
            }
        } -ModuleName XDRInternals

        (Get-XdrConfigurationAttackDisruptionDeviceState).IsAutomatedIrContainDeviceEnabled | Should -BeTrue
        $connection.Headers['x-tid'] = $connection.Headers['tenant-id'] = 'tenant-b'
        $transport.Enabled = $false
        (Get-XdrConfigurationAttackDisruptionDeviceState).IsAutomatedIrContainDeviceEnabled | Should -BeFalse

        $transport.Status = 403
        { Get-XdrConfigurationAttackDisruptionDeviceState -Force } | Should -Throw '*HTTP 403*'
        $transport.Status = 200
        (Get-XdrConfigurationAttackDisruptionDeviceState).IsAutomatedIrContainDeviceEnabled | Should -BeFalse

        $connection.Headers['x-tid'] = $connection.Headers['tenant-id'] = 'tenant-a'
        (Get-XdrConfigurationAttackDisruptionDeviceState).IsAutomatedIrContainDeviceEnabled | Should -BeTrue
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 4
    }

    It 'reports denied access through the shared HTTP handling' {
        Mock Invoke-XdrPortalRequest { @{ StatusCode = 403 } } -ModuleName XDRInternals
        { Get-XdrConfigurationAttackDisruptionDeviceState } | Should -Throw '*HTTP 403*'
    }

    It 'rejects <Json> without caching the Boolean' -ForEach @(
        @{ Json = '{"IsAutomatedIrContainDeviceEnabled":false,"Success":false}' }
        @{ Json = '{"IsAutomatedIrContainDeviceEnabled":true,"success":"false"}' }
        @{ Json = '{"IsAutomatedIrContainDeviceEnabled":true,"Error":{"code":"Denied"}}' }
    ) {
        $payload = @{ Json = $Json }
        Mock Invoke-XdrPortalRequest {
            @{ StatusCode = 200; Content = $payload.Json }
        } -ModuleName XDRInternals

        { Get-XdrConfigurationAttackDisruptionDeviceState } | Should -Throw '*response reported a failure*'
        $payload.Json = '{"IsAutomatedIrContainDeviceEnabled":false}'
        (Get-XdrConfigurationAttackDisruptionDeviceState).IsAutomatedIrContainDeviceEnabled | Should -BeFalse
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'discards the response if the active tenant changes during the read' {
        Mock Invoke-XdrPortalRequest {
            $connection.Headers['x-tid'] = 'tenant-b'
            @{
                StatusCode = 200
                Content = '{"IsAutomatedIrContainDeviceEnabled":true}'
            }
        } -ModuleName XDRInternals

        { Get-XdrConfigurationAttackDisruptionDeviceState } | Should -Throw '*connection changed*'
    }
}
