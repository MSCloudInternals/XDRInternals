Describe 'Get-XdrConfigurationAccount' -Tag 'Functions' {
    BeforeAll {
        $expectedUri = 'https://security.microsoft.com/apiproxy/mtp/settings/GetUserSettings'
        $json = '{"GeoRegion":"ExampleRegion","RetentionPolicy":180,"MinEndpoints":0,"MaxEndpoints":100,"CommunicationsAndMedia":null,"FinancialServices":null,"ManufacturingAndResources":null,"PublicSector":null,"RetailConsumerProductsAndService":null}'
    }

    BeforeEach {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.SettingsConnection.ps1')
        $connection = Initialize-XdrSettingsFixture
    }

    AfterEach { Restore-XdrSettingsFixture $connection }

    Context 'Bound settings reads for <command>' -ForEach @(
        @{ command = 'Get-XdrConfigurationAccount' }
        @{ command = 'Get-XdrConfigurationAdvancedFeatures' }
        @{ command = 'Get-XdrConfigurationAttackDisruptionDeviceState' }
    ) {
        It 'rejects a stale selector before renewal or I/O' {
            & (Get-Module XDRInternals) { Set-XdrCache -CacheKey XdrTenantId -Value tenant-b -TTLMinutes 30 }
            Mock Invoke-XdrPortalRequest { throw 'unexpected request' } -ModuleName XDRInternals
            { & $command -Force } | Should -Throw '*selector conflicts*'
            Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 0
        }

        It 'rejects a missing session even with matching tenant headers' {
            & (Get-Module XDRInternals) { $script:session = $null }
            Mock Invoke-XdrPortalRequest { throw 'unexpected request' } -ModuleName XDRInternals
            { & $command } | Should -Throw '*matching tenant headers*'
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 0
        }

        It 'clears the session on a 401 without exposing the response body' {
            Mock Invoke-XdrPortalRequest {
                @{ StatusCode = 401; Content = 'ResponseFixtureMarker' }
            } -ModuleName XDRInternals
            $failure = { & $command } | Should -Throw '*HTTP 401*' -PassThru
            $failure.Exception.Message | Should -Not -Match 'ResponseFixtureMarker'
            (& (Get-Module XDRInternals) { $script:session }) | Should -BeNullOrEmpty
        }

        It 'preserves the authentication change error even if the request failed' {
            Mock Invoke-XdrPortalRequest {
                $WebSession.Cookies.Add([Net.Cookie]::new('sccauth', 'changed', '/', 'security.microsoft.com'))
                throw 'transport failed'
            } -ModuleName XDRInternals
            { & $command } | Should -Throw 'XDR authentication changed*'
            (& (Get-Module XDRInternals) { $script:session }) | Should -BeNullOrEmpty
        }
    }

    It 'isolates nested edits on fresh and cached settings' {
        Mock Invoke-XdrPortalRequest {
            @{ StatusCode = 200; Content = '{"GeoRegion":"West","Future":{"Tags":["original"]}}' }
        } -ModuleName XDRInternals
        foreach ($pass in 1, 2, 3) {
            $settings = Get-XdrConfigurationAccount
            $settings.Future.Tags[0] | Should -BeExactly 'original'
            $settings.Future.Tags[0] = 'edited'
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'preserves a recognized null, omitted keys, and additional values on cold, warm, and forced reads' {
        $partial = '{"Future":{"Flag":true,"Date":"2026-01-01T00:00:00Z"},"RetentionPolicy":null,"Keys":null}'
        Mock Invoke-XdrPortalRequest { @{ StatusCode = 200; Content = $partial } } -ModuleName XDRInternals

        foreach ($read in 'cold', 'warm', 'forced') {
            $settings = Get-XdrConfigurationAccount -Force:($read -eq 'forced')
            ConvertTo-Json -InputObject $settings -Depth 5 -Compress | Should -BeExactly $partial
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'sends the exact bodyless GET and emits one native object on cold and warm reads' {
        Mock Invoke-XdrPortalRequest { @{ StatusCode = 200; Content = $json } } -ModuleName XDRInternals

        foreach ($read in 1..2) {
            $results = @(Get-XdrConfigurationAccount)
            $results.Count | Should -Be 1
            $results[0] | Should -BeOfType ([pscustomobject])
            ConvertTo-Json -InputObject $results[0] -Depth 5 -Compress | Should -BeExactly $json
        }

        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri.AbsoluteUri -ceq $expectedUri -and $Method -ceq 'Get' -and -not $Body -and -not $PSBoundParameters.ContainsKey('ContentType') -and $RawResponse -and $SkipHttpErrorCheck -and
            [object]::ReferenceEquals($WebSession, $connection.Session) -and
            -not [object]::ReferenceEquals($Headers, $connection.Headers) -and
            $Headers.Count -eq $connection.Headers.Count -and
            $Headers['x-tid'] -eq 'tenant-a' -and $Headers['tenant-id'] -eq 'tenant-a' -and
            $Headers['X-XSRF-TOKEN'] -ceq 'RequestFixtureMarker'
        }
    }

    It 'scopes Force to the active tenant and retries after an unsuccessful refresh' {
        $response = @{ StatusCode = 200; Content = $json }
        Mock Invoke-XdrPortalRequest { $response } -ModuleName XDRInternals
        $null = Get-XdrConfigurationAccount

        $connection.Headers['x-tid'] = $connection.Headers['tenant-id'] = 'tenant-b'
        $response.Content = ($json.Replace('"RetentionPolicy":180', '"RetentionPolicy":90'))
        (Get-XdrConfigurationAccount).RetentionPolicy | Should -Be 90
        $response.StatusCode = 403
        { Get-XdrConfigurationAccount -Force } | Should -Throw '*HTTP 403*'
        $response.StatusCode = 200
        $response.Content = $json
        (Get-XdrConfigurationAccount).RetentionPolicy | Should -Be 180
        $response.Content = ($json.Replace('"RetentionPolicy":180', '"RetentionPolicy":90'))
        (Get-XdrConfigurationAccount -Force).RetentionPolicy | Should -Be 90
        (Get-XdrConfigurationAccount).RetentionPolicy | Should -Be 90

        $connection.Headers['x-tid'] = $connection.Headers['tenant-id'] = 'tenant-a'
        (Get-XdrConfigurationAccount).RetentionPolicy | Should -Be 180
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 5
    }

    It 'rejects <Label> before caching and keeps body and header values out of the error' -ForEach @(
        @{ Label = 'a bodyless response'; Content = ''; Expected = '*invalid JSON*' }
        @{ Label = 'HTML'; Content = '<html>ResponseFixtureMarker</html>'; Expected = '*invalid JSON*' }
        @{ Label = 'truncated JSON'; Content = '{"a":"ResponseFixtureMarker"'; Expected = '*invalid JSON*' }
        @{ Label = 'an array'; Content = '[{"a":"ResponseFixtureMarker"}]'; Expected = '*settings object*' }
        @{ Label = 'null'; Content = 'null'; Expected = '*settings object*' }
        @{ Label = 'a nested success envelope'; Content = '{"success":true,"data":{"GeoRegion":"example"}}'; Expected = '*no recognized settings*' }
        @{ Label = 'an error object'; Content = '{"error":{"message":"ResponseFixtureMarker"}}'; Expected = '*reported a failure*' }
        @{ Label = 'unknown keys only'; Content = '{"Future":false}'; Expected = '*no recognized settings*' }
        @{ Label = 'an incorrectly cased key'; Content = '{"geoRegion":"example"}'; Expected = '*no recognized settings*' }
        @{ Label = 'a key with an invisible extra character'; Content = '{"Geo\u200bRegion":false}'; Expected = '*no recognized settings*' }
        @{ Label = 'an error mixed with settings'; Extra = ',"error":{"message":"ResponseFixtureMarker"}'; Expected = '*reported a failure*' }
        @{ Label = 'explicit failure mixed with settings'; Extra = ',"Success":false,"message":"ResponseFixtureMarker"'; Expected = '*reported a failure*' }
    ) {
        $body = if ($Extra) {
            $json.Substring(0, $json.Length - 1) + $Extra + '}'
        } else {
            $Content
        }
        $response = @{ StatusCode = 200; Content = $body }
        Mock Invoke-XdrPortalRequest { $response } -ModuleName XDRInternals

        $errorsBefore = @($global:Error)
        $emitted = [System.Collections.Generic.List[object]]::new()
        { Get-XdrConfigurationAccount | ForEach-Object { $emitted.Add($_) } } | Should -Throw $Expected
        $emitted.Count | Should -Be 0
        $newErrors = @($global:Error | Where-Object { $_ -notin $errorsBefore })
        [System.Management.Automation.PSSerializer]::Serialize($newErrors, 12) |
            Should -Not -Match '(Request|Response)FixtureMarker'

        $response.Content = $json
        (Get-XdrConfigurationAccount).RetentionPolicy | Should -Be 180
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'rejects a tenant change during the request' {
        Mock Invoke-XdrPortalRequest {
            $connection.Headers['x-tid'] = 'tenant-b'
            @{ StatusCode = 200; Content = $json }
        } -ModuleName XDRInternals
        { Get-XdrConfigurationAccount } | Should -Throw '*connection changed*'
        { Get-XdrConfigurationAccount } | Should -Throw '*selector conflicts*'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        $cache = & (Get-Module XDRInternals) { Get-XdrCache -CacheKey GetXdrConfigurationAccount -TenantId tenant-a }
        $cache | Should -BeNullOrEmpty
    }

    It 'isolates native HTTP <Status> <Label> and restores session state' -ForEach @(
        @{ Status = '200 OK' }
        @{ Status = '302 Found' }
        @{ Status = '403 Forbidden' }
        @{ Status = '200 OK'; Label = 'an extra property'; Body = '{"GeoRegion":null,"FutureRegion":"extra"}' }
        @{ Status = '200 OK'; Label = 'duplicate success'; Invalid = '{"GeoRegion":null,"success":false,"success":true}' }
        @{ Status = '200 OK'; Label = 'duplicate error'; Invalid = '{"GeoRegion":null,"error":{"FixturePrivateProperty":"ResponseFixtureMarker"},"error":null}' }
        @{ Status = '200 OK'; Label = 'duplicate nested key'; Invalid = '{"GeoRegion":null,"extra":{"FixturePrivateProperty":1,"FixturePrivateProperty":2}}' }
        @{ Status = '200 OK'; Label = 'malformed JSON'; Invalid = '{"GeoRegion":"ResponseFixtureMarker"' }
        @{ Status = '200 OK'; Label = 'Advanced features duplicate success'; Advanced = $true; Invalid = '{"SurfaceAlertDesc":true,"success":false,"success":true}' }
    ) {
        $getter = if ($Advanced) { 'Get-XdrConfigurationAdvancedFeatures' } else { 'Get-XdrConfigurationAccount' }
        $settingsBody = if ($Invalid) { $Invalid } elseif ($Body) { $Body } else { $json }
        $recoveryBody = if ($Invalid) {
            if ($Advanced) { '{"SurfaceAlertDesc":true}' } else { $json }
        }
        Assert-XdrSettingsRedirectIsolation -WebSession $connection.Session -Status $Status -ResponseBody $settingsBody -RecoveryBody $recoveryBody -ReadSettings {
            if ($Invalid) {
                $errorsBefore = @($global:Error)
                { & $getter } | Should -Throw '*invalid JSON*'
                $newErrors = @($global:Error | Where-Object { $_ -notin $errorsBefore })
                [System.Management.Automation.PSSerializer]::Serialize($newErrors, 12) |
                    Should -Not -Match '(Request|Response)FixtureMarker|FixturePrivateProperty'
                foreach ($read in 'recovery', 'warm') {
                    ConvertTo-Json -InputObject (& $getter) -Compress | Should -BeExactly $recoveryBody
                }
            } elseif ($Status -eq '200 OK') {
                ConvertTo-Json -InputObject (Get-XdrConfigurationAccount) -Compress | Should -BeExactly $settingsBody
            } else {
                { Get-XdrConfigurationAccount } | Should -Throw "*HTTP $($Status.Split(' ')[0])*"
            }
        }
    }
}
