Describe 'MTO Advanced Hunting tenant scope' {
    InModuleScope XDRInternals {
        BeforeEach {
            $originalHeaders = $script:headers
            $originalPicker = $script:picker
            $originalSentRequests = $script:sentRequests
            $script:headers = @{ 'x-tid' = '11111111-1111-1111-1111-111111111111' }
            $current = '11111111-1111-1111-1111-111111111111'
            $other = '22222222-2222-2222-2222-222222222222'
            $inaccessible = '33333333-3333-3333-3333-333333333333'
            $script:picker = @(
                [pscustomobject]@{ tenantId = $current; selected = $true; lostAccess = $false }
                [pscustomobject]@{ tenantId = $other; selected = $false; lostAccess = $false }
                [pscustomobject]@{ tenantId = $inaccessible; selected = $false; lostAccess = $true }
            )
            $script:sentRequests = [System.Collections.Generic.List[object]]::new()
            Mock Update-XdrConnectionSettings {}
            Mock Set-XdrConnectionSettings {}
            Mock Get-XdrCache {}
            Mock Get-XdrCache {
                [pscustomobject]@{ Value = $script:picker; NotValidAfter = (Get-Date).AddMinutes(1) }
            } -ParameterFilter { $CacheKey -eq 'XdrTenants' }
            Mock Get-XdrMtoTenantList { $script:picker }
            Mock Invoke-RestMethod {
                $script:sentRequests.Add([pscustomobject]@{
                    Body = ConvertFrom-Json -InputObject $Body -AsHashtable
                    Context = $Headers['mto-context'] | ConvertFrom-Json
                })
                $responses = @{}
                foreach ($id in $script:sentRequests[-1].Context.targetTenantIds) {
                    $responses[$id] = @([pscustomobject]@{ status = 200; errorCode = 'OK' })
                }
                [pscustomobject]@{
                    result = [pscustomobject]@{ Schema = @(); Results = @() }
                    metadata = [pscustomobject]@{ responses = [pscustomobject]$responses }
                }
            }
        }

        AfterEach {
            $script:headers = $originalHeaders
            $script:picker = $originalPicker
            $script:sentRequests = $originalSentRequests
        }

        It 'sends only the active tenant in both body fields and the routing header' {
            $null = Invoke-XdrMtoAdvancedHunting -QueryText 'print 1'
            $script:sentRequests | Should -HaveCount 1
            $request = $script:sentRequests[0]
            foreach ($list in @($request.Body['TenantIds'], $request.Body['tenantIds'], $request.Context.targetTenantIds)) {
                $list | Should -HaveCount 1
                $list[0] | Should -BeExactly $current
            }
        }

        It 'keeps an explicitly selected connection as the default when the picker has a different selection' {
            $script:picker[0].selected = $false
            $script:picker[1].selected = $true
            $null = Invoke-XdrMtoAdvancedHunting -QueryText 'print 1'
            $script:sentRequests[0].Context.targetTenantIds | Should -HaveCount 1
            $script:sentRequests[0].Context.targetTenantIds[0] | Should -BeExactly $current
        }

        It 'sends all accessible tenants with -AllTenants' {
            $script:picker += $script:picker[0]
            $null = Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -AllTenants
            Should -Invoke Invoke-RestMethod -Times 0 -Exactly -ParameterFilter { $Method -eq 'Get' }
            $request = $script:sentRequests[0]
            foreach ($list in @($request.Body['TenantIds'], $request.Body['tenantIds'], $request.Context.targetTenantIds)) {
                $list | Should -HaveCount 2
                ($list -join ',') | Should -BeExactly "$current,$other"
            }
        }

        It 'accepts -All and keeps the default scope when it is explicitly false' {
            $null = Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -All -MinutesAgo 2
            $null = Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -All:$false -StartTime ([datetime]'2025-01-01')
            $script:sentRequests[0].Context.targetTenantIds | Should -HaveCount 2
            $script:sentRequests[1].Context.targetTenantIds | Should -HaveCount 1
            $script:sentRequests[1].Context.targetTenantIds[0] | Should -BeExactly $current
        }

        It 'fails when -AllTenants has no accessible targets' {
            $script:picker = @($script:picker[2])
            { Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -AllTenants -ErrorAction Stop } |
                Should -Throw '*no accessible tenants*'
            $script:sentRequests | Should -HaveCount 0
        }

        It 'rejects combined scope selectors before reading the picker or querying' {
            foreach ($scope in @(
                @{ TenantIds = @($other); AllTenants = $true }
                @{ TenantIds = @($other); TenantGroup = 'SML' }
                @{ AllTenants = $true; TenantGroup = 'SML' }
            )) {
                { Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' @scope -ErrorAction Stop } |
                    Should -Throw '*Specify only one*'
            }
            Should -Invoke Get-XdrMtoTenantList -Times 0 -Exactly
            $script:sentRequests | Should -HaveCount 0
        }

        It 'queries only the accessible members of the named group' {
            Mock Invoke-RestMethod {
                ,@(
                    [pscustomobject]@{
                        name = 'SML'
                        exposedTargetTenantsInfo = @(
                            [pscustomobject]@{ tenantId = $other }
                            [pscustomobject]@{ tenantId = $inaccessible }
                            [pscustomobject]@{ tenantId = '44444444-4444-4444-4444-444444444444' }
                        )
                    }
                    [pscustomobject]@{
                        name = 'SML other'
                        exposedTargetTenantsInfo = @([pscustomobject]@{ tenantId = $current })
                    }
                )
            } -ParameterFilter {
                $Method -eq 'Get' -and $Uri -ceq 'https://mto.security.microsoft.com/apiproxy/mtoapi/tenantGroups' -and
                    $MaximumRedirection -eq 0 -and $Headers['mtoproxyurl'] -ceq 'MTO'
            }

            $null = Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -TenantGroup 'sml'
            $script:sentRequests | Should -HaveCount 1
            $request = $script:sentRequests[0]
            foreach ($list in @($request.Body['TenantIds'], $request.Body['tenantIds'], $request.Context.targetTenantIds)) {
                $list | Should -HaveCount 1
                $list[0] | Should -BeExactly $other
            }
            Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter { $Method -eq 'Get' }
            $script:headers.ContainsKey('mtoproxyurl') | Should -BeFalse
        }

        It 'rejects a tenant group with <Count> matching names' -ForEach @(
            @{ Count = 0 }
            @{ Count = 2 }
        ) {
            Mock Invoke-RestMethod {
                ,@(for ($i = 0; $i -lt $Count; $i++) { [pscustomobject]@{ name = 'SML' } })
            } -ParameterFilter { $Method -eq 'Get' }
            { Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -TenantGroup 'SML' -ErrorAction Stop } |
                Should -Throw "*exactly one*Found $Count*"
            $script:sentRequests | Should -HaveCount 0
        }

        It 'rejects a tenant group without accessible members' {
            Mock Invoke-RestMethod {
                ,@([pscustomobject]@{
                    name = 'SML'
                    exposedTargetTenantsInfo = @([pscustomobject]@{ tenantId = $inaccessible })
                })
            } -ParameterFilter { $Method -eq 'Get' }
            { Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -TenantGroup 'SML' -ErrorAction Stop } |
                Should -Throw '*no accessible tenants*'
            $script:sentRequests | Should -HaveCount 0
        }

        It 'does not query after a tenant group read fails' {
            Mock Invoke-RestMethod { throw 'Group lookup failed' } -ParameterFilter { $Method -eq 'Get' }
            { Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -TenantGroup 'SML' -ErrorAction Stop } |
                Should -Throw '*Group lookup failed*'
            $script:sentRequests | Should -HaveCount 0
        }

        It 'keeps explicit scope when two accessible tenants are supplied' {
            $null = Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -TenantIds $other, $current
            $request = $script:sentRequests[0]
            foreach ($list in @($request.Body['TenantIds'], $request.Body['tenantIds'], $request.Context.targetTenantIds)) {
                $list | Should -HaveCount 2
                ($list -join ',') | Should -BeExactly "$other,$current"
            }
        }

        It 'fails before dispatch when an explicit tenant has lost access' {
            { Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -TenantIds $current, $inaccessible -ErrorAction Stop } |
                Should -Throw '*accessible*'
            $script:sentRequests | Should -HaveCount 0
        }

        It 'rejects an empty explicit array instead of substituting a default' {
            { Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -TenantIds @() -ErrorAction Stop } |
                Should -Throw
            $script:sentRequests | Should -HaveCount 0
        }

        It 'does not dispatch when the connection and picker cannot identify a default tenant' {
            $script:headers = @{}
            $script:picker[0].selected = $false
            { Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -ErrorAction Stop } |
                Should -Throw '*selected tenant*'
            $script:sentRequests | Should -HaveCount 0
        }

        It 'uses only the picker selection when the connection has no tenant ID' {
            $script:headers = @{}
            $null = Invoke-XdrMtoAdvancedHunting -QueryText 'print 1'
            $script:sentRequests[0].Context.targetTenantIds | Should -HaveCount 1
            $script:sentRequests[0].Context.targetTenantIds[0] | Should -BeExactly $current
        }

        It 'rejects a valid GUID from outside the picker' {
            {
                Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -TenantIds '44444444-4444-4444-4444-444444444444' -ErrorAction Stop
            } | Should -Throw '*accessible*'
            $script:sentRequests | Should -HaveCount 0
        }

        It 'rejects an inaccessible active tenant even when another tenant is selected' {
            $script:headers['x-tid'] = $inaccessible
            { Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -ErrorAction Stop } | Should -Throw '*accessible*'
            $script:sentRequests | Should -HaveCount 0
        }

        It 'retains a workspace selection for the target tenant' {
            $workspaces = @{ $current = @('workspace') }
            $null = Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -SelectedWorkspaces $workspaces
            $script:sentRequests[0].Body.selectedWorkspaces[$current][0] | Should -BeExactly 'workspace'
        }

        It 'stops without posting when the tenant picker cannot be retrieved' {
            Mock Get-XdrMtoTenantList { throw 'Tenant picker unavailable' }
            { Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -ErrorAction Stop } |
                Should -Throw '*Tenant picker unavailable*'
            $script:sentRequests | Should -HaveCount 0
        }

        It 'validates the actual workspace keys even when one entry is named Keys' {
            $workspaces = @{ Keys = @($current); $other = @('workspace') }
            { Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -SelectedWorkspaces $workspaces -ErrorAction Stop } |
                Should -Throw '*workspace*'
            $script:sentRequests | Should -HaveCount 0
        }

        It 'evaluates pipeline tenant IDs separately for each record' {
            @([pscustomobject]@{ TenantId = $other }, [pscustomobject]@{ TenantId = $current }) |
                Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' | Out-Null
            $script:sentRequests | Should -HaveCount 2
            $script:sentRequests[0].Context.targetTenantIds[0] | Should -BeExactly $other
            $script:sentRequests[1].Context.targetTenantIds[0] | Should -BeExactly $current
        }

        It 'keeps successful rows and warns about <Description>' -ForEach @(
            @{ Description = 'a forbidden tenant'; IncludeOther = $true; Expected = 'Forbidden' }
            @{ Description = 'a tenant with no reported outcome'; IncludeOther = $false; Expected = 'no outcome' }
        ) {
            $responses = @{ $current = @([pscustomobject]@{ errorCode = 'OK'; status = 200 }) }
            if ($IncludeOther) {
                $responses[$other] = @([pscustomobject]@{ errorCode = 'Forbidden'; status = 403 })
            }
            Mock Invoke-RestMethod {
                [pscustomobject]@{
                    metadata = [pscustomobject]@{ responses = [pscustomobject]$responses }
                    result = [pscustomobject]@{
                        Schema = @([pscustomobject]@{ Name = 'Fixture' })
                        Results = @([pscustomobject]@{ Fixture = 1 })
                    }
                }
            }
            $rows = @(Invoke-XdrMtoAdvancedHunting -QueryText 'print Fixture=1' -All -WarningVariable warnings -WarningAction SilentlyContinue)
            $rows | Should -HaveCount 1
            $rows[0].Fixture | Should -Be 1
            @($warnings) | Should -HaveCount 1
            $warnings[0].Message | Should -BeLike "*$other*$Expected*"
        }

        It 'reports an error when every requested tenant fails' {
            $responses = @{
                $current = @([pscustomobject]@{ errorCode = 'Forbidden'; status = 403 })
                $other = @([pscustomobject]@{ errorCode = 'TooManyRequests'; status = 429 })
            }
            Mock Invoke-RestMethod {
                [pscustomobject]@{ metadata = [pscustomobject]@{ responses = [pscustomobject]$responses } }
            }
            {
                Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -All -WarningAction SilentlyContinue -ErrorAction Stop
            } | Should -Throw '*failed for all 2 requested tenant*'
        }

        It 'reports an error when the service returns neither rows nor any tenant outcome' {
            Mock Invoke-RestMethod { [pscustomobject]@{ result = [pscustomobject]@{ Results = @() } } }
            {
                Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -All -WarningAction SilentlyContinue -ErrorAction Stop
            } | Should -Throw '*did not confirm success*'
        }

        It 'reports a failed transport request without resetting the portal session' {
            Mock Invoke-RestMethod { throw 'Synthetic HTTP failure' }
            { Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -All -ErrorAction Stop } |
                Should -Throw '*Synthetic HTTP failure*'
            Should -Invoke Set-XdrConnectionSettings -Times 0 -Exactly -ParameterFilter { $ResetWebSession }
        }

        It 'rejects workspace selections outside the requested tenants' {
            $workspaces = @{ $other = @('workspace') }
            { Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -SelectedWorkspaces $workspaces -ErrorAction Stop } |
                Should -Throw '*workspace*'
            $script:sentRequests | Should -HaveCount 0
        }
    }
}
