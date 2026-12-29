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

        It 'uses the piped membership and refreshes the shared catalog only once per pipeline' {
            $items = @(Get-XdrExposureManagementInitiative | Get-XdrExposureManagementMetric)
            $items.id | Should -Be @('metric-a', 'metric-b')
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 4
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 0 -ParameterFilter { $Uri.AbsolutePath -match '/initiatives/' }

            $items = @(Get-XdrExposureManagementInitiative | Get-XdrExposureManagementMetric -Force)
            $items.id | Should -Be @('metric-a', 'metric-b')
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2 -ParameterFilter { $Uri.AbsolutePath -match '/initiatives/' }
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 4 -ParameterFilter { $Uri.AbsolutePath.EndsWith('/metrics') }
        }

        It 'uses distinct opaque variants for query values, details, and metric options' {
            foreach ($snapshot in 'Case', 'case', 'Case') {
                $null = Get-XdrExposureManagementInitiative -CalculationId $snapshot
            }
            $null = Get-XdrExposureManagementInitiative -InitiativeId a
            $null = Get-XdrExposureManagementMetric
            $null = Get-XdrExposureManagementMetric -FullData $false
            $null = Get-XdrExposureManagementMetric -Highlights
            $keys = @($script:XdrCacheStore.Keys -like 'tenant-a_XdrExposureManagement*')
            $keys.Count | Should -Be 6
            foreach ($key in $keys) { $key | Should -Match '^tenant-a_XdrExposureManagement(Initiative|Metric)/[0-9A-F]{64}$' }
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 10
        }

        It 'supports dictionary headers on every page without mutating the source' {
            $map = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($key in $script:headers.Keys) { $map[$key] = $script:headers[$key] }
            $script:headers = $map
            (Get-XdrExposureManagementInitiative).id | Should -Be @('a', 'b')
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2 -ParameterFilter {
                $Headers['x-tid'] -eq 'tenant-a' -and -not [object]::ReferenceEquals($Headers, $script:headers)
            }
        }

        It 'keeps matching tenant headers mandatory for <Command>' -ForEach @(
            @{ Command = 'Get-XdrExposureManagementInitiative' }
            @{ Command = 'Get-XdrExposureManagementMetric' }
        ) {
            $script:headers.Remove('tenant-id')
            { & $Command } | Should -Throw '*matching tenant headers*'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 0
        }

        Context 'Wave 2 catalog ownership' {
            BeforeEach {
                $fixture = @{ Reads = 0; Seen = 0 }
                Mock Invoke-XdrPortalRequest {
                    $fixture.Reads++
                    if ($fixture.Fail) { throw 'fixture failure' }
                    if ($fixture.Denied) {
                        $denial = [InvalidOperationException]::new('fixture denial')
                        $denial.Data['XdrHttpStatusCode'] = $fixture.Denied
                        throw $denial
                    }
                    $second = $Uri.Query -match '(pageNumber|pageIndex)=2'
                    if ($second -and $fixture.Rotate) {
                        $WebSession.Cookies.Add([Net.Cookie]::new('sccauth','rotated','/','security.microsoft.com'))
                        throw 'fixture transport failure'
                    }
                    $id = if ($second) { 'b' } else { 'a' }
                    $row = [pscustomobject]@{ id = $id; name = $id; data = @{ tags = @("tag-$id") } }
                    if ($Uri.AbsolutePath.EndsWith('/initiatives/a')) { return $row }
                    @{ results = @($row); recordsCount = 2; numOfResults = 2 }
                }
            }

            It 'isolates caller edits on cold, warm, and forced <Command> reads' -ForEach @(
                @{ Command = 'Get-XdrExposureManagementInitiative'; Options = @{}; Pages = 2 }
                @{ Command = 'Get-XdrExposureManagementInitiative'; Options = @{ InitiativeId = 'a' }; Pages = 1 }
                @{ Command = 'Get-XdrExposureManagementMetric'; Options = @{}; Pages = 2 }
                @{ Command = 'Get-XdrExposureManagementRecommendations'; Options = @{}; Pages = 2 }
            ) {
                foreach ($forceRead in $false, $true) {
                    $rows = @(& $Command @Options -Force:$forceRead)
                    $rows[0].data.tags[0] = 'caller edit'
                    $calls = $fixture.Reads
                    foreach ($pass in 1, 2) {
                        $warm = @(& $Command @Options)
                        $warm[0].data.tags[0] | Should -Be 'tag-a'
                        $warm[0].data.tags[0] = 'another edit'
                        $fixture.Reads | Should -Be $calls
                    }
                }
                $fixture.Reads | Should -Be (2 * $Pages)
            }

            It 'stops <Command> before row two on <Change> (warm=<Warm>)' -ForEach @(
                foreach ($cmd in 'Initiative', 'Metric', 'Recommendations') {
                    foreach ($change in 'switch', 'replacement', '403') {
                        foreach ($warm in $false, $true) {
                            @{ Command = "Get-XdrExposureManagement$cmd"; Change = $change; Warm = $warm }
                        }
                    }
                }
            ) {
                if ($Warm) { $null = & $Command }
                $expected = if ($Change -eq 'switch') { '*connection changed*' } else { '*cached read was superseded*' }
                {
                    & $Command | ForEach-Object {
                        $fixture.Seen++
                        if ($fixture.Seen -eq 1) {
                            if ($Change -eq 'switch') {
                                $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -TenantId tenant-b
                            } elseif ($Change -eq '403') {
                                $fixture.Denied = 403
                                try { $null = & $Command -Force -ErrorAction Stop } catch {
                                    $fixture.ErrorMessage = $_.Exception.Message
                                }
                            } else {
                                $null = & $Command -Force
                            }
                        }
                    }
                } | Should -Throw $expected
                $fixture.Seen | Should -Be 1
                if ($Change -eq '403') {
                    $fixture.ErrorMessage | Should -BeLike '*fixture denial*'
                    $script:session | Should -Not -BeNullOrEmpty
                    $script:XdrCacheStore.Keys -like '*XdrExposureManagement*' | Should -BeNullOrEmpty
                }
            }

            It 'clears the session on <Failure> for <Command> and preserves the error' -ForEach @(
                foreach ($cmd in 'Initiative', 'Metric', 'Recommendations') {
                    @{ Command = "Get-XdrExposureManagement$cmd"; Failure = '401'; Expected = '*fixture denial*' }
                    @{ Command = "Get-XdrExposureManagement$cmd"; Failure = 'sccauth'; Expected = 'XDR authentication changed during the read.*' }
                }
            ) {
                if ($Failure -eq '401') { $fixture.Denied = 401 } else { $fixture.Rotate = $true }
                { & $Command -ErrorAction Stop } | Should -Throw $Expected
                if ($Failure -eq 'sccauth') { $fixture.Reads | Should -Be 2 }
                $script:session | Should -BeNullOrEmpty
                $script:headers | Should -BeNullOrEmpty
                $script:XdrCacheStore.Count | Should -Be 0
            }

            It 'retains the previous <Command> catalog on a failed refresh' -ForEach @(
                @{ Command = 'Get-XdrExposureManagementMetric' }
                @{ Command = 'Get-XdrExposureManagementInitiative' }
            ) {
                $null = & $Command
                $fixture.Fail = $true
                { & $Command -Force } | Should -Throw '*fixture failure*'
                (& $Command).id | Should -Be @('a', 'b')
                $fixture.Reads | Should -Be 3
            }

            It 'evicts recommendations on Force and reports ordinary failures non-terminatingly' {
                $null = Get-XdrExposureManagementRecommendations
                $fixture.Fail = $true
                $rows = @(Get-XdrExposureManagementRecommendations -Force -ErrorAction SilentlyContinue -ErrorVariable failures)
                $rows.Count | Should -Be 0
                $failures[-1].Exception.Message | Should -BeLike '*fixture failure*'
                $fixture.Fail = $false
                (Get-XdrExposureManagementRecommendations).id | Should -Be @('a','b')
                $fixture.Reads | Should -Be 5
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
            Mock Invoke-XdrPortalRequest { @{ results = $Rows; recordsCount = 2 } }
            { Get-XdrExposureManagementMetric } | Should -Throw
            $script:XdrCacheStore.Keys -like 'tenant-a_XdrExposureManagementMetric/*' | Should -BeNullOrEmpty
        }

        It 'uses a fresh tenant cache for <Command> and refreshes on Force' -ForEach @(
            @{ Command = 'Get-XdrXspmConnector'; CacheKey = 'XdrXspmConnector_https://security.microsoft.com/apiproxy/mtp/unifiedConnectors/public/connectors' }
            @{ Command = 'Get-XdrExposureManagementMetric'; Path = 'metrics?highlights=false&fullData=true' }
            @{ Command = 'Get-XdrExposureManagementInitiative'; Path = 'initiatives?highlights=false' }
        ) {
            if ($Command -ne 'Get-XdrXspmConnector') {
                $variant = Get-XdrRequestCacheFingerprint -Method Get -Uri "https://security.microsoft.com/apiproxy/mtp/posture/oversight/$Path"
                $CacheKey = $Command.Substring(4) + "/$variant"
            }
            Set-XdrCache -CacheKey $CacheKey -TenantId tenant-a -ExactTenant -Value 'cached' -TTLMinutes 5
            (& $Command) | Should -Be 'cached'
            Should -Invoke Invoke-XdrPortalRequest -Times 0 -Exactly
            @(& $Command -Force).Count | Should -Be 2
            $entry = Get-XdrCache -CacheKey $CacheKey -TenantId tenant-a -ExactTenant
            $entry.Value.Count | Should -Be 2
            ($entry.NotValidAfter - $entry.CachedAt).TotalMinutes | Should -Be 30
        }

        It 'reads a fresh page when the local cache expires' {
            $null = Get-XdrExposureManagementInitiative -Highlights
            $key = $script:XdrCacheStore.Keys -like 'tenant-a_XdrExposureManagementInitiative/*'
            $script:XdrCacheStore[$key[0]].Entry.NotValidAfter = (Get-Date).AddMinutes(-1)
            @(Get-XdrExposureManagementInitiative -Highlights).Count | Should -Be 1
            Should -Invoke Invoke-XdrPortalRequest -Times 2 -Exactly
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
