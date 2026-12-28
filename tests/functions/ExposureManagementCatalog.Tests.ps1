Describe 'Exposure Management catalog reads' -Tag 'Functions', 'ExposureManagement' {
    InModuleScope XDRInternals {
        BeforeEach {
            . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
            $script:XdrCacheStore = @{}
            Mock Update-XdrConnectionSettings {}
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -TenantId tenant-a
            Mock Invoke-XdrPortalRequest {
                if ($RawResponse) { return @{ Content = '[{"name":"one"},{"name":"two"}]' } }
                if ($Uri.AbsoluteUri -match '/initiatives/a%2Fb$') { return [pscustomobject]@{ id = 'a/b' } }
                $id = if ($Uri.AbsoluteUri -match 'pageNumber=2') { 'b' } else { 'a' }
                if ($Uri.AbsolutePath -match '/initiatives/([ab])$') {
                    return [pscustomobject]@{ id = $Matches[1]; metricIds = @("metric-$($Matches[1])") }
                }
                $rows = [System.Collections.ArrayList]::new()
                if ($Uri.AbsolutePath.EndsWith('/metrics')) {
                    $null = $rows.Add([pscustomobject]@{ id = "metric-$id" })
                } else {
                    $null = $rows.Add([pscustomobject]@{ id = $id; metricIds = @("metric-$id") })
                }
                @{ results = $rows; recordsCount = 2; calculationId = 'snap+1' }
            }
        }

        AfterEach { $connectionHttp.Unexpected | Should -BeFalse }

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

        It 'filters the first piped initiative without a detail request' {
            $items = @(Get-XdrExposureManagementInitiative | Select-Object -First 1 | Get-XdrExposureManagementMetric)
            $items.Count | Should -Be 1
            $items[0].id | Should -Be 'metric-a'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 0 -ParameterFilter {
                $Uri.AbsolutePath -match '/initiatives/' -or $Uri.Query -match 'initiativeId='
            }
        }

        It 'filters each initiative against the same paged catalog' {
            $items = @(Get-XdrExposureManagementInitiative | Select-Object -First 2 | Get-XdrExposureManagementMetric)
            ($items.id -join ',') | Should -Be 'metric-a,metric-b'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2 -ParameterFilter { $Uri.AbsolutePath.EndsWith('/metrics') }
        }

        It 'filters cached and fresh catalogs without polluting the unfiltered cache' {
            (Get-XdrExposureManagementMetric -InitiativeId b).id | Should -Be 'metric-b'
            @(Get-XdrExposureManagementMetric).Count | Should -Be 2
            $items = @([pscustomobject]@{ InitiativeId = 'a' }, [pscustomobject]@{ Id = 'b' } |
                Get-XdrExposureManagementMetric)
            ($items.id -join ',') | Should -Be 'metric-a,metric-b'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2 -ParameterFilter { $Uri.AbsolutePath.EndsWith('/metrics') }
        }

        It 'refreshes both detail and catalog on Force' {
            $null = Get-XdrExposureManagementMetric -InitiativeId a
            (Get-XdrExposureManagementMetric -InitiativeId a -Force).id | Should -Be 'metric-a'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2 -ParameterFilter { $Uri.AbsolutePath.EndsWith('/initiatives/a') }
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 4 -ParameterFilter { $Uri.AbsolutePath.EndsWith('/metrics') }
        }

        It 'intersects highlights with initiative membership' {
            @(Get-XdrExposureManagementMetric -InitiativeId b -Highlights -FullData $false).Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1 -ParameterFilter {
                $Uri.Query -eq '?highlights=true&fullData=false'
            }
        }

        It 'handles empty membership and continues with a later input' {
            $items = @([pscustomobject]@{ Id = 'a'; MetricIds = @() }, [pscustomobject]@{ Id = 'b'; MetricIds = 'metric-b' } |
                Get-XdrExposureManagementMetric)
            ($items.id -join ',') | Should -Be 'metric-b'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 0 -ParameterFilter { $Uri.AbsolutePath -match '/initiatives/' }
        }

        It 'fails closed on missing detail membership' {
            { Get-XdrExposureManagementMetric -InitiativeId 'a/b' } | Should -Throw '*metricIds*'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 0 -ParameterFilter { $Uri.AbsolutePath.EndsWith('/metrics') }
        }

        It 'accepts singleton <Shape> results' -ForEach @(
            @{ Shape = 'PSCustomObject'; Row = [pscustomobject]@{ id = 'a' } }
            @{ Shape = 'IDictionary'; Row = @{ id = 'a'; name = 'example' } }
        ) {
            Mock Invoke-XdrPortalRequest { @{ results = $Row; recordsCount = 1 } }
            $items = @(Get-XdrExposureManagementInitiative)
            $items.Count | Should -Be 1
            $items[0].id | Should -Be 'a'
        }

        It 'matches metricId on a singleton metric record' {
            Mock Invoke-XdrPortalRequest { @{ results = [pscustomobject]@{ metricId = 'one' }; recordsCount = 1 } }
            $item = [pscustomobject]@{ Id = 'a'; MetricIds = @('one') } | Get-XdrExposureManagementMetric
            $item.metricId | Should -Be 'one'
        }

        It 'caches empty results when recordsCount is zero' {
            Mock Invoke-XdrPortalRequest { @{ results = @(); recordsCount = 0 } }
            @(Get-XdrExposureManagementMetric).Count | Should -Be 0
            @(Get-XdrExposureManagementMetric).Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1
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
