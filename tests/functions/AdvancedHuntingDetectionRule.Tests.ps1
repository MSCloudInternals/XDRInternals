Describe 'Get-XdrAdvancedHuntingDetectionRule' -Tag 'Functions' {
    InModuleScope XDRInternals {
        BeforeEach {
            $variables = $ExecutionContext.SessionState.PSVariable
            $fixture = @{}
            $fixture.Saved = foreach ($name in 'headers', 'session', 'XdrConnection', 'XdrCacheStore', 'XdrCacheRevocations', 'XdrRetainedBrowserProfilePath') {
                $path = "script:$name"
                @{ Path = $path; Exists = $null -ne $variables.Get($path); Value = $variables.GetValue($path) }
                $variables.Set($path, $null)
            }
            $script:XdrCacheStore = @{}
            $script:XdrCacheRevocations = @{}
            $tenant = '11111111-1111-1111-1111-111111111111'
            $fixture.OtherTenant = '22222222-2222-2222-2222-222222222222'
            $fixture.CatalogKey = 'GetXdrAdvancedHuntingUnifiedDetectionRules'
            $script:headers = @{ 'x-tid' = $tenant; 'tenant-id' = $tenant }
            $script:session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
            Mock Update-XdrConnectionSettings {}
            Mock Get-XdrPortalBaseUrl { 'https://security.microsoft.us' }
            Mock Invoke-XdrPortalRequest { throw 'Unexpected request' }
        }

        AfterEach {
            foreach ($item in $fixture.Saved) {
                if ($item.Exists) { $variables.Set($item.Path, $item.Value) }
                else { $variables.Remove($item.Path) }
            }
        }

        It 'reads each Id or RuleId in order without caching and preserves detail fields' {
            Mock Invoke-XdrPortalRequest {
                $id = $Uri.Segments[-1]
                @{ StatusCode = 200; Content = '{"Id":' + $id + ',"HuntingQuery":"fixture","LastRun":42}' }
            } -ParameterFilter {
                $Method -eq 'Get' -and $RawResponse -and $SkipHttpErrorCheck -and
                $WebSession -eq $script:session -and $Headers['tenant-id'] -eq $tenant -and
                $Uri.AbsoluteUri -ceq "https://security.microsoft.us/apiproxy/hunting/huntingService/rules/$($Uri.Segments[-1])?includeLastRun=true&includeQuery=true&tenantIds=$tenant&isUnifiedRulesListEnabled=true"
            }
            $rows = [pscustomobject]@{ Id = 42 }, [pscustomobject]@{ RuleId = 43 }
            $result = @($rows | Get-XdrAdvancedHuntingDetectionRule)
            ($result.Id -join ',') | Should -Be '42,43'
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 1
            (Get-XdrAdvancedHuntingDetectionRule -RuleId 42).LastRun | Should -Be 42
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 3
            $script:XdrCacheStore.Count | Should -Be 0
        }

        It 'reads details in catalog order including duplicates and never stores queries in the catalog' {
            Mock Invoke-XdrPortalRequest {
                [pscustomobject]@{ Id = 43; Name = 'First' }
                [pscustomobject]@{ Id = 42; Name = 'Second' }
                [pscustomobject]@{ Id = 43; Name = 'Third' }
            } -ParameterFilter { $Uri.AbsolutePath -like '*/rules/unified' }
            Mock Invoke-XdrPortalRequest {
                @{ StatusCode = 200; Content = '{"Id":' + $Uri.Segments[-1] + ',"HuntingQuery":"private-query"}' }
            } -ParameterFilter { $RawResponse -and $Uri.AbsolutePath -match '/rules/[0-9]+$' }

            $result = @(Get-XdrAdvancedHuntingUnifiedDetectionRules | Get-XdrAdvancedHuntingDetectionRule)
            ($result.Id -join ',') | Should -Be '43,42,43'
            $result[0].HuntingQuery | Should -Be 'private-query'
            @(Get-XdrAdvancedHuntingUnifiedDetectionRules | Where-Object { $_.HuntingQuery }) | Should -HaveCount 0
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 4
        }

        It 'stops when the connection changes between the catalog and the first detail' {
            Mock Invoke-XdrPortalRequest { [pscustomobject]@{ Id = 42 } } -ParameterFilter {
                $Uri.AbsolutePath -like '*/rules/unified' -and $Headers['x-tid'] -eq $tenant
            }
            {
                Get-XdrAdvancedHuntingUnifiedDetectionRules | ForEach-Object {
                    $script:session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
                    $script:headers = @{ 'x-tid' = $fixture.OtherTenant; 'tenant-id' = $fixture.OtherTenant }
                    $_
                } | Get-XdrAdvancedHuntingDetectionRule
            } | Should -Throw '*connection changed*'
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 1
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 0 -ParameterFilter { $Headers['x-tid'] -eq $fixture.OtherTenant }
        }

        It 'stops before the next detail when a downstream consumer changes the connection' {
            Mock Invoke-XdrPortalRequest {
                @{ StatusCode = 200; Content = '{"Id":42,"HuntingQuery":"fixture"}' }
            }
            $seen = New-Object 'System.Collections.Generic.List[int]'
            {
                [pscustomobject]@{ Id = 42 }, [pscustomobject]@{ RuleId = 43 } |
                    Get-XdrAdvancedHuntingDetectionRule | ForEach-Object {
                        $seen.Add($_.Id)
                        $script:session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
                        $script:headers = @{ 'x-tid' = $fixture.OtherTenant; 'tenant-id' = $fixture.OtherTenant }
                    }
            } | Should -Throw '*connection changed*'
            ($seen -join ',') | Should -Be '42'
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 1
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 0 -ParameterFilter { $Headers['x-tid'] -eq $fixture.OtherTenant }
        }

        It 'preserves nested query details for the active tenant' {
            Mock Invoke-XdrPortalRequest {
                @{ StatusCode = 200; Content = '{"Id":42,"HuntingQuery":{"QueryText":"fixture"},"TenantId":"' + $tenant + '"}' }
            }
            $row = [pscustomobject]@{ Id = 42; OwningTenantId = $tenant }
            ($row | Get-XdrAdvancedHuntingDetectionRule).HuntingQuery.QueryText | Should -Be 'fixture'
        }

        It 'requires Boolean true when Success is present' {
            Mock Invoke-XdrPortalRequest {
                @{ StatusCode = 200; Content = '{"Id":42,"HuntingQuery":{"QueryText":"fixture"},"Success":' + $successJson + '}' }
            }
            $successJson = 'true'
            (Get-XdrAdvancedHuntingDetectionRule -RuleId 42).Id | Should -Be 42
            foreach ($successJson in @('false', 'null', '"true"', '"false"', '1', '{}', '[]', '[true]')) {
                { Get-XdrAdvancedHuntingDetectionRule -RuleId 42 } | Should -Throw '*Unexpected Defender*'
            }
        }

        It 'rejects invalid identifiers before requesting detail' {
            foreach ($bad in @($null, '', 0, -1, '1.5', '01', '1/2', "42`n", '9223372036854775808')) {
                { Get-XdrAdvancedHuntingDetectionRule -RuleId $bad } | Should -Throw
            }
            { [pscustomobject]@{ Id = '01' } | Get-XdrAdvancedHuntingDetectionRule } | Should -Throw
            @(@() | Get-XdrAdvancedHuntingDetectionRule) | Should -HaveCount 0
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 0
        }

        It 'rejects invalid tenant GUIDs before renewal' {
            foreach ($bad in 'invalid', ([guid]::Empty.ToString()), " $tenant") {
                $script:headers = @{ 'x-tid' = $bad; 'tenant-id' = $bad }
                { Get-XdrAdvancedHuntingDetectionRule -Id 42 } | Should -Throw '*valid Defender tenant*'
            }
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 0
        }

        It 'rejects conflicting tenant selectors and foreign pipeline rows' {
            $script:headers['tenant-id'] = 'other'
            { Get-XdrAdvancedHuntingDetectionRule -Id 42 } | Should -Throw
            $script:headers['tenant-id'] = $tenant
            { [pscustomobject]@{ Id = 42; TenantId = 'other' } | Get-XdrAdvancedHuntingDetectionRule } | Should -Throw
            { [pscustomobject]@{ Id = 42; OwningTenantId = 'other' } | Get-XdrAdvancedHuntingDetectionRule } | Should -Throw
            { [pscustomobject]@{ Id = 42; TenantId = $tenant; OwningTenantId = $fixture.OtherTenant } | Get-XdrAdvancedHuntingDetectionRule } | Should -Throw
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 0
        }

        It 'stops before fetching detail if renewal replaces the session' {
            Mock Update-XdrConnectionSettings { $script:session = New-Object Microsoft.PowerShell.Commands.WebRequestSession }
            { Get-XdrAdvancedHuntingDetectionRule -Id 42 } | Should -Throw '*connection changed*'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 0
        }

        It 'preserves the sccauth change when transport failure is <fails>' -ForEach @(
            @{ fails = $true }
            @{ fails = $false }
        ) {
            Mock Invoke-XdrPortalRequest {
                $WebSession.Cookies.Add((New-Object Net.Cookie -ArgumentList 'sccauth', 'changed', '/', $Uri.Host))
                if ($fails) { throw 'private-query' }
                @{ StatusCode = 200; Content = '{"Id":42,"HuntingQuery":"private-query"}' }
            }
            { Get-XdrAdvancedHuntingDetectionRule -Id 42 -ErrorAction Continue -WarningAction SilentlyContinue } |
                Should -Throw 'XDR authentication changed during the read. Reconnect before continuing.'
            $script:session | Should -BeNullOrEmpty
        }

        It 'clears the connection on HTTP 401 without returning response contents' {
            Mock Invoke-XdrPortalRequest { @{ StatusCode = 401; Content = 'private-query' } }
            { Get-XdrAdvancedHuntingDetectionRule -Id 42 } | Should -Throw 'The Defender XDR custom detection rule request returned HTTP 401.'
            $script:session | Should -BeNullOrEmpty
        }

        It 'evicts only the denied tenant catalog on HTTP 403 (thrown=<thrown>)' -ForEach @(
            @{ thrown = $false; expected = '*HTTP 403.' }
            @{ thrown = $true; expected = 'The Defender XDR custom detection rule request failed.' }
        ) {
            foreach ($id in $tenant, $fixture.OtherTenant) {
                Set-XdrCache -CacheKey $fixture.CatalogKey -TenantId $id -ExactTenant -Value 'cached' -TTLMinutes 30
            }
            Mock Invoke-XdrPortalRequest {
                if ($thrown) {
                    $denied = New-Object InvalidOperationException 'private-query'
                    $denied.Data['XdrHttpStatusCode'] = 403
                    throw $denied
                }
                @{ StatusCode = 403; Content = 'private-query' }
            }
            { Get-XdrAdvancedHuntingDetectionRule -Id 42 } | Should -Throw $expected
            Get-XdrCache -CacheKey $fixture.CatalogKey -TenantId $tenant -ExactTenant | Should -BeNullOrEmpty
            (Get-XdrCache -CacheKey $fixture.CatalogKey -TenantId $fixture.OtherTenant -ExactTenant).Value | Should -Be 'cached'
            $script:session | Should -Not -BeNullOrEmpty
        }

        It 'rejects HTTP 200 partial results and keeps query text out of diagnostics' {
            Mock Invoke-XdrPortalRequest {
                @{ StatusCode = 200; Headers = $responseHeaders; Content = $jsonFixture }
            }
            $responseHeaders = @{ 'Content-Range' = 'items 0-0/2' }
            $jsonFixture = '{"Id":42,"HuntingQuery":"private-query"}'
            { Get-XdrAdvancedHuntingDetectionRule -Id 42 } | Should -Throw '*advertised partial results.'
            $responseHeaders = @{}
            $logs = @(Get-XdrAdvancedHuntingDetectionRule -Id 42 -Verbose -Debug *>&1 | Where-Object { -not $_.PSObject.Properties['HuntingQuery'] })
            ($logs | Out-String) | Should -Not -Match 'private-query'
            $jsonFixture = '{"Id":42,"HuntingQuery":"private-query","Error":"private-query"}'
            { Get-XdrAdvancedHuntingDetectionRule -Id 42 } | Should -Throw 'Unexpected Defender custom detection rule detail.'
            $jsonFixture = '{"HuntingQuery":"private-query"'
            { Get-XdrAdvancedHuntingDetectionRule -Id 42 } | Should -Throw 'The Defender XDR custom detection rule response contained invalid JSON.'
        }

        It 'discards detail if the connection changes during the request' {
            Mock Invoke-XdrPortalRequest {
                $script:headers['x-tid'] = 'other'
                @{ StatusCode = 200; Content = '{"Id":42,"HuntingQuery":"fixture"}' }
            }
            { Get-XdrAdvancedHuntingDetectionRule -Id 42 } | Should -Throw '*connection changed*'
        }

        It 'rejects invalid, mismatched, partial and failed responses' {
            Mock Invoke-XdrPortalRequest { @{ StatusCode = 200; Content = $jsonFixture } }
            foreach ($jsonFixture in @('null', '[]', '{"Id":42}', '{"Id":42,"HuntingQuery":" "}',
                '{"Id":42,"HuntingQuery":{}}', '{"Id":42,"HuntingQuery":{"QueryText":" "}}',
                '{"Id":42,"HuntingQuery":{"QueryText":["fixture"]}}',
                '{"Id":42,"HuntingQuery":"fixture","TenantId":"other"}',
                '{"Id":43,"HuntingQuery":"fixture"}', '{"Id":[42],"HuntingQuery":"fixture"}',
                '{"Id":42,"HuntingQuery":"fixture","OwningTenantId":"other"}',
                '{"Id":42,"HuntingQuery":"fixture","Success":false}')) {
                { Get-XdrAdvancedHuntingDetectionRule -Id 42 } | Should -Throw '*Unexpected Defender*'
            }
            Mock Invoke-XdrPortalRequest { @{ StatusCode = 206; Content = 'private' } }
            { Get-XdrAdvancedHuntingDetectionRule -Id 42 } | Should -Throw '*HTTP 206.'
            Mock Invoke-XdrPortalRequest { throw 'private' }
            { Get-XdrAdvancedHuntingDetectionRule -Id 42 } | Should -Throw '*rule request failed.'
        }
    }
}
