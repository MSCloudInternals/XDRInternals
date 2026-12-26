Describe 'Exposure Management catalog reads' -Tag 'Functions', 'ExposureManagement' {
    InModuleScope XDRInternals {
        BeforeEach {
            $script:XdrCacheStore = @{}
            Mock Update-XdrConnectionSettings {}
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -TenantId tenant-a
            Mock Invoke-XdrPortalRequest {
                if ($RawResponse) { return @{ Content = '[{"name":"one"},{"name":"two"}]' } }
                if ($Uri.AbsoluteUri -match '/initiatives/a%2Fb$') { return [pscustomobject]@{ id = 'a/b' } }
                $id = if ($Uri.AbsoluteUri -match 'pageNumber=2') { 'b' } else { 'a' }
                $rows = [System.Collections.ArrayList]::new()
                $null = $rows.Add([pscustomobject]@{ id = $id })
                @{ results = $rows; recordsCount = 2; calculationId = 'snap+1' }
            }
        }

        It 'pages IList results using the first snapshot and indexed filters' {
            $items = @(Get-XdrExposureManagementInitiative -InitiativeTypes XSPM,'T&A' -DaysAgo 0)
            ($items.id -join ',') | Should -Be 'a,b'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Get' -and $Uri.AbsoluteUri -match '/initiatives\?highlights=false&daysAgo=0&initiativeTypes\[0\]=XSPM&initiativeTypes\[1\]=T%26A&calculationId=snap%2B1&pagination.pageNumber=2&pagination.numberOfPageRecords=100$'
            }
        }

        It 'keeps an explicit snapshot across pages' {
            $null = Get-XdrExposureManagementInitiative -CalculationId 'a b'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2 -ParameterFilter { $Uri.AbsoluteUri -match 'calculationId=a%20b&pagination' }
        }

        It 'escapes a detail path and returns a single object' {
            (Get-XdrExposureManagementInitiative -InitiativeId 'a/b').id | Should -Be 'a/b'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1
        }

        It 'rejects an invalid detail response' {
            { Get-XdrExposureManagementInitiative -InitiativeId missing } | Should -Throw '*detail*'
        }

        It 'binds the first initiative id to a paged metrics request' {
            $items = @(Get-XdrExposureManagementInitiative | Select-Object -First 1 | Get-XdrExposureManagementMetric)
            $items.Count | Should -Be 2
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2 -ParameterFilter {
                $Uri.AbsoluteUri -match '/metrics\?highlights=false&fullData=true&initiativeId=a&'
            }
        }

        It 'binds both property names and continues after a cache hit' {
            $null = Get-XdrExposureManagementMetric -InitiativeId a -Highlights -FullData $false
            $items = @([pscustomobject]@{ InitiativeId = 'a' }, [pscustomobject]@{ Id = 'b&c' } |
                Get-XdrExposureManagementMetric -Highlights -FullData $false)
            $items.Count | Should -Be 2
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1 -ParameterFilter {
                $Uri.AbsoluteUri -match 'highlights=true&fullData=false&initiativeId=b%26c$'
            }
        }

        It 'reads a bare connector array with cloned headers' {
            $items = @(Get-XdrXspmConnector)
            ($items.name -join ',') | Should -Be 'one,two'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1 -ParameterFilter {
                $RawResponse -and $Uri.AbsolutePath.EndsWith('/apiproxy/mtp/unifiedConnectors/public/connectors') -and
                $Headers['x-tid'] -eq 'tenant-a' -and -not [object]::ReferenceEquals($Headers, $script:headers)
            }
        }

        It 'handles <Count> connector rows' -ForEach @(
            @{ Json = '[]'; Count = 0 }
            @{ Json = '[{"name":"only"}]'; Count = 1 }
        ) {
            Mock Invoke-XdrPortalRequest { @{ Content = $Json } }
            @(Get-XdrXspmConnector).Count | Should -Be $Count
            @(Get-XdrXspmConnector).Count | Should -Be $Count
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1
        }

        It 'rejects a connector envelope' {
            Mock Invoke-XdrPortalRequest { @{ Content = '{"results":[]}' } }
            { Get-XdrXspmConnector } | Should -Throw '*connector array*'
        }

        It 'rejects <Fault> without caching a partial catalog' -ForEach @(
            @{ Fault = 'duplicate'; Rows = @(@{ id = 'a' }) }
            @{ Fault = 'empty page'; Rows = @() }
            @{ Fault = 'scalar'; Rows = 'bad' }
            @{ Fault = 'missing ID'; Rows = @(@{ name = 'bad' }) }
        ) {
            Mock Set-XdrCache {}
            Mock Invoke-XdrPortalRequest { @{ results = $Rows; recordsCount = 2 } }
            { Get-XdrExposureManagementMetric } | Should -Throw
            Should -Invoke Set-XdrCache -Times 0 -Exactly
        }

        It 'uses a fresh tenant cache for <Command> and refreshes on Force' -ForEach @(
            @{ Command = 'Get-XdrXspmConnector' }
            @{ Command = 'Get-XdrExposureManagementMetric' }
            @{ Command = 'Get-XdrExposureManagementInitiative' }
        ) {
            Mock Get-XdrCache {}
            Mock Get-XdrCache { @{ NotValidAfter = (Get-Date).AddMinutes(5); Value = 'cached' } } -ParameterFilter {
                $ExactTenant -and $TenantId -eq 'tenant-a'
            }
            Mock Set-XdrCache {}
            (& $Command) | Should -Be 'cached'
            Should -Invoke Invoke-XdrPortalRequest -Times 0 -Exactly
            @(& $Command -Force).Count | Should -Be 2
            Should -Invoke Set-XdrCache -Times 1 -Exactly -ParameterFilter { $ExactTenant -and $TenantId -eq 'tenant-a' -and $TTLMinutes -eq 30 }
        }

        It 'reads a fresh page when the local cache expires' {
            Mock Get-XdrCache { if ($ExactTenant) { @{ NotValidAfter = (Get-Date).AddMinutes(-1); Value = 'expired' } } }
            @(Get-XdrExposureManagementInitiative -Highlights).Count | Should -Be 1
            Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
        }

        It 'does not cache results when the tenant changes during the request' {
            Mock Set-XdrCache {}
            Mock Invoke-XdrPortalRequest {
                $script:headers['tenant-id'] = 'tenant-b'
                @{ Content = '[]' }
            }
            { Get-XdrXspmConnector } | Should -Throw
            Should -Invoke Set-XdrCache -Times 0 -Exactly
        }

        It 'rejects count changes between pages' {
            Mock Invoke-XdrPortalRequest { @{ results = @(@{ id = 'b' }); recordsCount = 3 } } -ParameterFilter {
                $Uri.Query -match 'pageNumber=2'
            }
            { Get-XdrExposureManagementInitiative } | Should -Throw '*inconsistent*'
        }
    }
}
