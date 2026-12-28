Describe 'Defender rule catalog reads' -Tag 'Functions' {
    InModuleScope XDRInternals {
        BeforeEach {
            $savedCache = @{}
            $cache = $ExecutionContext.SessionState.PSVariable.Get('script:XdrCacheStore')
            if ($null -ne $cache) { $savedCache.Value = $cache.Value }
            $script:XdrCacheStore = @{}
            Mock Update-XdrConnectionSettings {}
            Mock Invoke-WebRequest { throw 'Unexpected web request' }
            Mock Invoke-RestMethod { throw "Unexpected request: $Method $Uri" }
        }

        AfterEach {
            if ($savedCache.ContainsKey('Value')) { $script:XdrCacheStore = $savedCache.Value }
            else { $ExecutionContext.SessionState.PSVariable.Remove('script:XdrCacheStore') }
            Should -Invoke Invoke-RestMethod -Times 0 -Exactly -ParameterFilter { $Method -ne 'Get' }
            Should -Invoke Invoke-WebRequest -Times 0 -Exactly
        }

        Context '<Origin>' -ForEach @(
            @{ Origin = 'https://security.microsoft.com' }
            @{ Origin = 'https://security.microsoft.us' }
        ) {
            BeforeEach {
                Mock Get-XdrPortalBaseUrl { $Origin }
            }

            It 'reads unified detections through the hunting proxy' {
                $expectedUri = "$Origin/apiproxy/hunting/huntingService/rules/unified?pageIndex=1&pageSize=10000&sortOrder=Ascending&isUnifiedRulesListEnabled=true"
                $rows = @(
                    [pscustomobject]@{ Id = 42; Name = 'Alpha'; RuleTitle = 'Beta' }
                    [pscustomobject]@{ Id = 43; Name = 'Beta'; RuleTitle = 'Alpha' }
                )
                Mock Invoke-RestMethod { ,$rows } -ParameterFilter {
                    $Method -eq 'Get' -and $Uri.AbsoluteUri -ceq $expectedUri
                }

                (Get-XdrAdvancedHuntingUnifiedDetectionRules -Force -Name 'Alpha').Id | Should -Be 42
                ((Get-XdrAdvancedHuntingUnifiedDetectionRules).Id -join ',') | Should -Be '42,43'
                (Get-XdrAdvancedHuntingUnifiedDetectionRules -Name 'Beta').Id | Should -Be 43
                Should -Invoke Invoke-RestMethod -Exactly -Times 1
            }

            It '<Getter> refreshes the full suppression collection and filters by RuleTitle' -ForEach @(
                @{ Getter = 'Get-XdrConfigurationAlertTuning' }
                @{ Getter = 'Get-XdrSuppressionRule' }
            ) {
                $expectedUri = "$Origin/apiproxy/mtp/suppressionRulesService/suppressionRules"
                $fixture = @{ Rows = @([pscustomobject]@{ id = 'old'; RuleTitle = 'Alpha' }) }
                Mock Invoke-RestMethod { ,$fixture.Rows } -ParameterFilter {
                    $Method -eq 'Get' -and $Uri.AbsoluteUri -ceq $expectedUri
                }

                (& $Getter).id | Should -Be 'old'
                $fixture.Rows = @(
                    [pscustomobject]@{ id = 'a'; RuleTitle = 'Alpha'; name = 'Beta' }
                    [pscustomobject]@{ id = 'b'; RuleTitle = 'Beta'; name = 'Alpha' }
                )
                (& $Getter).id | Should -Be 'old'
                (& $Getter -Force -Name 'Alpha').id | Should -Be 'a'
                ((& $Getter).id -join ',') | Should -Be 'a,b'
                (& $Getter -Name 'Beta').id | Should -Be 'b'
                Should -Invoke Invoke-RestMethod -Exactly -Times 2
            }
        }
    }
}

Describe 'Defender rule catalogs across connections' -Tag 'Functions', 'Cache' {
    InModuleScope XDRInternals {
        BeforeAll {
            function Connect-RuleTenant ($Tenant) {
                # Let setup discover the tenant for the same synthetic operator on each visit.
                Set-XdrConnectionSettings -SccAuth 'fixture-operator' -Xsrf "fixture-$Tenant" -ErrorAction Stop 6>$null
                Get-RuleFixtureTenant $script:session | Should -BeExactly $Tenant
                $script:headers['x-tid'] | Should -BeExactly $tenantIds[$Tenant]
                $script:headers['tenant-id'] | Should -BeExactly $tenantIds[$Tenant]
                (Get-XdrCache -CacheKey XdrTenantId).Value | Should -BeExactly $tenantIds[$Tenant]
            }

            function Get-RuleFixtureTenant ($WebSession) {
                $cookies = $WebSession.Cookies.GetCookies($portal)
                if ($cookies['sccauth'].Value -cne 'fixture-operator' -or
                    $cookies['XSRF-TOKEN'].Value -cnotmatch '^fixture-([AB])(-renewed)?$') {
                    throw 'Unexpected catalog fixture session'
                }
                $Matches[1]
            }

            function Assert-RuleResult ($Rows, $Version, [int[]]$Ids = @(17, 4, 12)) {
                $Rows.Id -join ',' | Should -BeExactly ($Ids -join ',')
                foreach ($row in $Rows) {
                    $row.Id | Should -BeOfType [int]
                    $row.Version | Should -BeExactly $Version
                    $row.$Field | Should -BeExactly "$Version-$Field-$($row.Id)"
                    $row.AdditionalDetails.Origin | Should -BeExactly $Version
                    $row.AdditionalDetails.Tags -join ',' | Should -BeExactly "$Version,tag-$($row.Id)"
                }
            }
        }

        Context '<Getter>' -ForEach @(
            @{ Getter = 'Get-XdrAdvancedHuntingUnifiedDetectionRules'; Field = 'Name' }
            @{ Getter = 'Get-XdrConfigurationAlertTuning'; Field = 'RuleTitle' }
            @{ Getter = 'Get-XdrSuppressionRule'; Field = 'RuleTitle' }
        ) {
            BeforeEach {
                $variables = $ExecutionContext.SessionState.PSVariable
                $stateNames = 'session', 'headers', 'XdrCacheStore', 'XdrBaseUrl', 'XdrRetainedBrowserProfilePath'
                $saved = @{}
                foreach ($name in $stateNames) {
                    $path = "script:$name"
                    $item = $variables.Get($path)
                    if ($null -ne $item) { $saved[$path] = $item.Value }
                    $variables.Set($path, $null)
                }
                $script:XdrCacheStore = @{}

                $portal = 'https://security.microsoft.com'
                $tenantIds = @{ A = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'; B = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb' }
                $calls = @{ Setup = ''; Refresh = ''; Data = '' }
                $versions = @{ A = 'A1'; B = 'B1' }
                $catalogUri = if ($Field -eq 'Name') {
                    "$portal/apiproxy/hunting/huntingService/rules/unified?pageIndex=1&pageSize=10000&sortOrder=Ascending&isUnifiedRulesListEnabled=true"
                } else {
                    "$portal/apiproxy/mtp/suppressionRulesService/suppressionRules"
                }

                Mock Invoke-XdrRedirectCapturingWebRequest { throw 'Unexpected platform request' }
                Mock Invoke-WebRequest {
                    $tenant = Get-RuleFixtureTenant $WebSession
                    if ($Method -ne 'Get' -or $Uri.AbsoluteUri -cne "$portal/?tid=$($tenantIds[$tenant])") {
                        throw 'Unexpected refresh request'
                    }
                    $calls.Refresh += $tenant
                    $WebSession.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', "fixture-$tenant-renewed", '/', $Uri.Host))
                    [pscustomobject]@{ StatusCode = 200 }
                }
                Mock Invoke-RestMethod {
                    $tenant = Get-RuleFixtureTenant $WebSession
                    if ($Headers['X-XSRF-TOKEN'] -cne $WebSession.Cookies.GetCookies($portal)['XSRF-TOKEN'].Value) {
                        throw 'Unexpected catalog fixture token'
                    }
                    if ($Uri.AbsoluteUri -ceq "$portal/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true" -and
                        $Method -in $null, 'Default', 'Get') {
                        foreach ($selector in 'x-tid', 'tenant-id') {
                            if ($Headers.Contains($selector) -and $tenantIds[$tenant] -cne $Headers[$selector]) {
                                throw "Unexpected tenant selector '$selector' on discovery"
                            }
                        }
                        # Count only valid requests so teardown detects swallowed errors.
                        $calls.Setup += $tenant
                        return @{ AuthInfo = @{ TenantId = $tenantIds[$tenant]; UserName = 'operator@example.invalid' } }
                    }
                    if ($Method -ne 'Get' -or $Uri.AbsoluteUri -cne $catalogUri -or
                        $Headers['x-tid'] -cne $tenantIds[$tenant] -or $Headers['tenant-id'] -cne $tenantIds[$tenant]) {
                        throw 'Unexpected catalog request'
                    }
                    $calls.Data += $tenant
                    $version = $versions[$tenant]
                    $rows = foreach ($id in 17, 4, 12) {
                        [pscustomobject]@{
                            Id = $id
                            Version = $version
                            Name = "$version-Name-$id"
                            RuleTitle = "$version-RuleTitle-$id"
                            AdditionalDetails = [pscustomobject]@{ Origin = $version; Tags = @($version, "tag-$id") }
                        }
                    }
                    ,$rows
                }
            }

            AfterEach {
                foreach ($name in $stateNames) {
                    $path = "script:$name"
                    if ($saved.ContainsKey($path)) { $variables.Set($path, $saved[$path]) }
                    else { $variables.Remove($path) }
                }
                Should -Invoke Invoke-XdrRedirectCapturingWebRequest -Exactly -Times 0
                Should -Invoke Invoke-WebRequest -Exactly -Times $calls.Refresh.Length
                Should -Invoke Invoke-RestMethod -Exactly -Times ($calls.Setup.Length + $calls.Data.Length)
            }

            It 'keeps saved A and B comparable across filtering, renewal, forced replacement and return to A' {
                Connect-RuleTenant A
                $savedA = @(& $Getter)
                Assert-RuleResult $savedA A1
                Connect-RuleTenant B
                $savedB = @(& $Getter)
                Assert-RuleResult $savedB B1
                Assert-RuleResult $savedA A1
                $savedA.Id -join ',' | Should -BeExactly ($savedB.Id -join ',')
                $calls.Data | Should -BeExactly 'AB'
                $calls.Refresh | Should -BeExactly ''

                (Get-XdrCache -CacheKey XsrfToken).NotValidAfter = (Get-Date).AddMinutes(-1)
                $patterns = "B*-$Field-12", "b*-$Field-1?"
                Assert-RuleResult @(& $Getter -Name $patterns) B1 -Ids 17, 12
                Assert-RuleResult $savedA A1
                $calls.Refresh | Should -BeExactly 'B'
                $calls.Data | Should -BeExactly 'AB'
                ($script:headers['X-XSRF-TOKEN'] -ceq 'fixture-B-renewed') | Should -BeTrue

                $versions.B = 'B2'
                Assert-RuleResult @(& $Getter -Force -Name $patterns) B2 -Ids 17, 12
                Assert-RuleResult @(& $Getter) B2
                Assert-RuleResult $savedA A1
                Assert-RuleResult $savedB B1

                Connect-RuleTenant A
                Assert-RuleResult @(& $Getter) A1
                Assert-RuleResult $savedA A1
                Assert-RuleResult $savedB B1
                $calls.Setup | Should -BeExactly 'ABA'
                $calls.Refresh | Should -BeExactly 'B'
                $calls.Data | Should -BeExactly 'ABB'
            }

            It 'honors early pipeline cancellation and keeps the full catalog available' {
                Connect-RuleTenant A
                $seen = [Collections.Generic.List[int]]::new()
                $first = & $Getter -ErrorAction Stop | ForEach-Object { $seen.Add($_.Id); $_ } | Select-Object -First 1
                Assert-RuleResult $first A1 -Ids 17
                $seen -join ',' | Should -BeExactly '17'
                { & $Getter -Name "A*-$Field-1?" | ForEach-Object { throw 'Stopped downstream' } } |
                    Should -Throw 'Stopped downstream'
                Assert-RuleResult @(& $Getter) A1
                $calls.Setup | Should -BeExactly 'A'
                $calls.Refresh | Should -BeExactly ''
                $calls.Data | Should -BeExactly 'A'
            }
        }
    }
}
