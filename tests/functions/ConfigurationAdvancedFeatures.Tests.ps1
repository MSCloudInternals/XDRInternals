Describe 'Get-XdrConfigurationAdvancedFeatures' -Tag 'Functions' {
    BeforeAll {
        $uri = 'https://security.microsoft.com/apiproxy/mtp/settings/mtpAdvancedFeaturesSetting'
        $json = '{"RedirectAlertsToAttackStory":false,"IsEnhancedTelemetryEnabled":true,"ExcludeSentinelAlertsFromXDRCorrelation":false,"SurfaceAlertDesc":true,"UseCasesOverIncidents":false,"Future":{"Flag":true,"flag":false,"Date":"2026-01-01T00:00:00Z"}}'
    }

    BeforeEach {
        $originalCache = & (Get-Module XDRInternals) {
            $original = $script:XdrCacheStore
            $script:XdrCacheStore = @{}
            $original
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot {
            $connection
        } -ModuleName XDRInternals
        $connection = [pscustomobject]@{
            TenantId = 'tenant-a'
            TenantHeader = 'tenant-a'
            Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            Headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a'; 'X-XSRF-TOKEN' = 'RequestFixtureMarker' }
        }
    }

    AfterEach {
        & (Get-Module XDRInternals) { $script:XdrCacheStore = $originalCache }
    }

    It 'sends the exact bodyless GET and emits one native object on cold and warm reads' {
        Mock Invoke-XdrIsolatedHttpRequest { @{ StatusCode = 200; Content = $json } } -ModuleName XDRInternals

        foreach ($read in 1..2) {
            $results = @(Get-XdrConfigurationAdvancedFeatures)
            $results.Count | Should -Be 1
            $results[0] | Should -BeOfType ([System.Management.Automation.OrderedHashtable])
            ConvertTo-Json -InputObject $results[0] -Depth 5 -Compress | Should -BeExactly $json
        }

        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Request.Uri -ceq $uri -and $Request.Method -ceq 'Get' -and -not $Request.ContainsKey('Body') -and
            [object]::ReferenceEquals($Request.WebSession, $connection.Session) -and
            [object]::ReferenceEquals($Request.Headers, $connection.Headers)
        }
    }

    It 'scopes Force to the active tenant and retries after an unsuccessful refresh' {
        $response = @{ StatusCode = 200; Content = $json }
        Mock Invoke-XdrIsolatedHttpRequest { $response } -ModuleName XDRInternals
        $tenantA = $connection
        $null = Get-XdrConfigurationAdvancedFeatures

        $connection = [pscustomobject]@{
            TenantId = 'tenant-b'
            TenantHeader = 'tenant-b'
            Session = $tenantA.Session
            Headers = @{ 'x-tid' = 'tenant-b'; 'tenant-id' = 'tenant-b' }
        }
        $response.Content = $json.Replace('"SurfaceAlertDesc":true', '"SurfaceAlertDesc":false')
        (Get-XdrConfigurationAdvancedFeatures).SurfaceAlertDesc | Should -BeFalse
        $response.StatusCode = 403
        { Get-XdrConfigurationAdvancedFeatures -Force } | Should -Throw '*HTTP 403*'
        $response.StatusCode = 200
        $response.Content = $json
        (Get-XdrConfigurationAdvancedFeatures).SurfaceAlertDesc | Should -BeTrue
        $response.Content = $json.Replace('"SurfaceAlertDesc":true', '"SurfaceAlertDesc":false')
        (Get-XdrConfigurationAdvancedFeatures -Force).SurfaceAlertDesc | Should -BeFalse
        (Get-XdrConfigurationAdvancedFeatures).SurfaceAlertDesc | Should -BeFalse

        $connection = $tenantA
        (Get-XdrConfigurationAdvancedFeatures).SurfaceAlertDesc | Should -BeTrue
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 5
    }

    It 'rejects <Label> before caching and keeps body and header values out of the error' -ForEach @(
        @{ Label = 'a bodyless response'; Content = ''; Expected = '*invalid JSON*' }
        @{ Label = 'HTML'; Content = '<html>ResponseFixtureMarker</html>'; Expected = '*invalid JSON*' }
        @{ Label = 'truncated JSON'; Content = '{"a":"ResponseFixtureMarker"'; Expected = '*invalid JSON*' }
        @{ Label = 'an array'; Content = '[{"a":"ResponseFixtureMarker"}]'; Expected = '*settings object*' }
        @{ Label = 'null'; Content = 'null'; Expected = '*settings object*' }
        @{ Label = 'an error object'; Content = '{"message":"ResponseFixtureMarker"}'; Expected = '*incomplete*' }
        @{ Label = 'a partial settings object'; Content = '{"SurfaceAlertDesc":false}'; Expected = '*incomplete*' }
        @{ Label = 'an incorrectly cased key'; Content = 'wrong case fixture'; Expected = '*incomplete*' }
    ) {
        $response = @{ StatusCode = 200; Content = if ($Content -eq 'wrong case fixture') {
            $json.Replace('"SurfaceAlertDesc"', '"surfaceAlertDesc"')
        } else {
            $Content
        } }
        Mock Invoke-XdrIsolatedHttpRequest { $response } -ModuleName XDRInternals

        $errorsBefore = @($global:Error)
        $emitted = [System.Collections.Generic.List[object]]::new()
        { Get-XdrConfigurationAdvancedFeatures | ForEach-Object { $emitted.Add($_) } } | Should -Throw $Expected
        $emitted.Count | Should -Be 0
        $newErrors = @($global:Error | Where-Object { $_ -notin $errorsBefore })
        [System.Management.Automation.PSSerializer]::Serialize($newErrors, 12) |
            Should -Not -Match '(Request|Response)FixtureMarker'

        $response.Content = $json
        (Get-XdrConfigurationAdvancedFeatures).SurfaceAlertDesc | Should -BeTrue
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'rejects a tenant change during the request' {
        Mock Invoke-XdrIsolatedHttpRequest {
            $connection.Headers['x-tid'] = 'tenant-b'
            @{ StatusCode = 200; Content = $json }
        } -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot {
            [pscustomobject]@{
                Session = $connection.Session
                Headers = $connection.Headers
                TenantId = $connection.Headers['x-tid']
                TenantHeader = $connection.Headers['tenant-id']
            }
        } -ModuleName XDRInternals

        { Get-XdrConfigurationAdvancedFeatures } | Should -Throw '*connection changed*'
        { Get-XdrConfigurationAdvancedFeatures } | Should -Throw '*matching tenant headers*'
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1
        $cache = & (Get-Module XDRInternals) { Get-XdrCache -CacheKey GetXdrConfigurationAdvancedFeatures -TenantId tenant-a }
        $cache | Should -BeNullOrEmpty
    }
}
