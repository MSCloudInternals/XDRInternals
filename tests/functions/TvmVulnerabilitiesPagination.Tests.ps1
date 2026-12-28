Describe 'TVM vulnerability pagination' {
    BeforeEach {
        InModuleScope XDRInternals {
            $script:headers = @{}
            $script:XdrCacheStore = @{}
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
    }

    It 'uses the measured default and caches a complete full read without warning' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $rows = if ($Uri -match 'pageIndex=1&') { 1, 2 } else { 3 }
            [pscustomobject]@{ numOfResults = 3; results = @($rows | ForEach-Object { [pscustomobject]@{ id = "fixture-$_" } }) }
        }

        $rows = @(Get-XdrVulnerabilityManagementVulnerabilities -WarningVariable warnings)
        $rows.id | Should -Be @('fixture-1', 'fixture-2', 'fixture-3')
        $warnings | Should -HaveCount 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
            $Uri -match '\?pageIndex=[12]&pageSize=100&\$filter=\(numOfImpactedAssets\+gt\+0\)&\$orderby=numOfImpactedAssets\+desc$'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Value.numOfResults -eq 3 -and $Value.results.Count -eq 3
        }
    }

    It 'preserves the request shape for Top and forwards an explicit page size' -ForEach @(
        @{ Options = @{}; Query = '\?pageIndex=1$' }
        @{ Options = @{ PageSize = 50 }; Query = '\?pageIndex=1&pageSize=50$' }
    ) {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{ numOfResults = 100; results = @(1..3 | ForEach-Object { [pscustomobject]@{ id = "fixture-$_" } }) }
        }

        $rows = @(Get-XdrVulnerabilityManagementVulnerabilities -AllVulnerabilities -Top 2 @Options -WarningVariable warnings)
        $rows.id | Should -Be @('fixture-1', 'fixture-2')
        $warnings | Should -HaveCount 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Uri -match $Query }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'preserves the single filtered CountOnly request and Int64 result' {
        Mock Invoke-RestMethod -ModuleName XDRInternals { [pscustomobject]@{ numOfResults = 41 } }

        Get-XdrVulnerabilityManagementVulnerabilities -CountOnly | Should -BeOfType ([long])
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -like '*?pageIndex=1&$filter=(numOfImpactedAssets+gt+0)&$orderby=numOfImpactedAssets+desc'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'returns a capped catalog prefix with one warning and leaves the cache empty (<Name>)' -ForEach @(
        @{ Name = 'all'; Options = @{}; PagerDefaults = @{}; Limit = 1000; Total = 1002; Target = 1002 }
        @{ Name = 'top'; Options = @{ Top = 4 }; PagerDefaults = @{ 'Invoke-XdrPaginatedPortalRequest:MaxPages' = 3 }; Limit = 3; Total = 5; Target = 4 }
    ) {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = ([uri]$Uri).Query -replace '^\?pageIndex=(\d+).*', '$1'
            [pscustomobject]@{ numOfResults = $Total; results = @([pscustomobject]@{ id = "fixture-$page" }) }
        }

        InModuleScope XDRInternals -Parameters @{ Options = $Options; PagerDefaults = $PagerDefaults; Limit = $Limit; Target = $Target } {
            $PSDefaultParameterValues = $PagerDefaults
            $rows = @(Get-XdrVulnerabilityManagementVulnerabilities -AllVulnerabilities -PageSize 1 @Options -WarningVariable warnings)
            $rows | Should -HaveCount $Limit
            $rows[0].id | Should -BeExactly 'fixture-1'
            $rows[-1].id | Should -BeExactly "fixture-$Limit"
            $warnings | Should -HaveCount 1
            $warnings[0].Message | Should -BeLike "*$Limit-page limit and returned $Limit of $Target requested *"
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times $Limit
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -like "*?pageIndex=$Limit&pageSize=1"
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'returns no partial rows and writes no cache when a later page has <Problem>' -ForEach @(
        @{ Problem = 'a request error'; Response = $null; Message = '*Failed to retrieve*page 2*' }
        @{ Problem = 'a failure envelope'; Response = @{ success = $false; numOfResults = 3; results = @([pscustomobject]@{ id = 'third' }) }; Message = '*Invalid inventory response*page 2*' }
        @{ Problem = 'a string failure flag'; Response = @{ success = 'false'; numOfResults = 3; results = @([pscustomobject]@{ id = 'third' }) }; Message = '*Invalid inventory response*page 2*' }
        @{ Problem = 'no results array'; Response = @{ numOfResults = 3 }; Message = '*Missing results array*page 2*' }
        @{ Problem = 'an empty page before the total'; Response = @{ numOfResults = 3; results = @() }; Message = '*Page 2 was empty*2 of 3*' }
        @{ Problem = 'a changed total'; Response = @{ numOfResults = 4; results = @([pscustomobject]@{ id = 'third' }) }; Message = '*total*changed from 3 to 4*page 2*' }
        @{ Problem = 'a shrinking total'; Response = @{ numOfResults = 2; results = @() }; Message = '*total*changed from 3 to 2*page 2*' }
        @{ Problem = 'a missing total'; Response = @{ results = @([pscustomobject]@{ id = 'third' }) }; Message = '*Invalid total count*page 2*' }
        @{ Problem = 'a repeated ID'; Response = @{ numOfResults = 3; results = @([pscustomobject]@{ id = 'FIRST' }) }; Message = '*repeated a vulnerability ID*page 2*' }
        @{ Problem = 'a null row'; Response = @{ numOfResults = 3; results = @($null) }; Message = '*page 2*valid ID*' }
        @{ Problem = 'too many rows'; Response = @{ numOfResults = 3; results = @([pscustomobject]@{ id = 'third' }, [pscustomobject]@{ id = 'extra' }) }; Message = '*exceeded the reported total*page 2*' }
    ) {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -match 'pageIndex=1&') {
                return [pscustomobject]@{ numOfResults = 3; results = @([pscustomobject]@{ id = 'first' }, [pscustomobject]@{ id = 'second' }) }
            }
            if ($null -eq $Response) { throw 'Page failed' }
            [pscustomobject]$Response
        }

        $seen = [System.Collections.Generic.List[object]]::new()
        {
            Get-XdrVulnerabilityManagementVulnerabilities -ErrorAction Continue |
                ForEach-Object { $seen.Add($_) }
        } | Should -Throw -ExpectedMessage $Message
        $seen | Should -HaveCount 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'caches a confirmed empty inventory' {
        Mock Invoke-RestMethod -ModuleName XDRInternals { [pscustomobject]@{ numOfResults = 0; results = @() } }

        @(Get-XdrVulnerabilityManagementVulnerabilities) | Should -HaveCount 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Value.numOfResults -eq 0 -and $Value.results -is [array] -and $Value.results.Count -eq 0
        }
    }

    It 'rejects an invalid <Shape> count instead of converting it to zero' -ForEach @(
        @{ Shape = 'absent'; Total = $null }
        @{ Shape = 'negative'; Total = -1 }
        @{ Shape = 'fractional'; Total = 1.5 }
        @{ Shape = 'singleton array'; Total = @(0) }
    ) {
        Mock Invoke-RestMethod -ModuleName XDRInternals { [pscustomobject]@{ numOfResults = $Total } }

        {
            Get-XdrVulnerabilityManagementVulnerabilities -CountOnly -ErrorAction Stop
        } | Should -Throw -ExpectedMessage '*Invalid total count*page 1*'
    }

    It 'does not invalidate the inventory cache after a forced CountOnly response with <Problem>' -ForEach @(
        @{ Problem = 'an explicit failure'; Response = @{ success = $false; numOfResults = 0 }; Message = '*Invalid inventory response*page 1*' }
        @{ Problem = 'an object instead of a results array'; Response = @{ numOfResults = 0; results = [pscustomobject]@{ id = 'unexpected' } }; Message = '*Invalid results array*page 1*' }
        @{ Problem = 'more rows than its total'; Response = @{ numOfResults = 0; results = @([pscustomobject]@{ id = 'unexpected' }) }; Message = '*exceeded the reported total*page 1*' }
    ) {
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals { [pscustomobject]$Response }

        { Get-XdrVulnerabilityManagementVulnerabilities -CountOnly -Force -ErrorAction Stop } | Should -Throw -ExpectedMessage $Message
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'accepts a forced CountOnly response with <Shape> results' -ForEach @(
        @{ Shape = 'omitted'; Response = @{ numOfResults = 7 } }
        @{ Shape = 'null'; Response = @{ numOfResults = 7; results = $null } }
    ) {
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals { [pscustomobject]$Response }

        $count = Get-XdrVulnerabilityManagementVulnerabilities -CountOnly -Force
        $count | Should -BeOfType ([long])
        $count | Should -Be 7
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'validates received rows outside the Top prefix (<Problem>)' -ForEach @(
        @{ Problem = 'null row'; Extra = $null; Message = '*page 2*valid ID*' }
        @{ Problem = 'nested row'; Extra = @([pscustomobject]@{ id = 'extra' }); Message = '*page 2*valid ID*' }
        @{ Problem = 'duplicate ID'; Extra = [pscustomobject]@{ id = 'second' }; Message = '*repeated a vulnerability ID*page 2*' }
    ) {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -match 'pageIndex=1&') {
                return [pscustomobject]@{ numOfResults = 4; results = @([pscustomobject]@{ id = 'first' }, [pscustomobject]@{ id = 'second' }) }
            }
            [pscustomobject]@{ numOfResults = 4; results = @([pscustomobject]@{ id = 'third' }, $Extra) }
        }

        { Get-XdrVulnerabilityManagementVulnerabilities -Top 3 -PageSize 2 } | Should -Throw -ExpectedMessage $Message
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'returns a bounded result when the total exceeds Int32' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{ numOfResults = 3000000000L; results = @([pscustomobject]@{ id = 'first' }) }
        }

        (Get-XdrVulnerabilityManagementVulnerabilities -Top 1).id | Should -BeExactly 'first'
    }

    It 'invalidates the complete cache after a successful forced <Mode> read' -ForEach @(
        @{ Mode = 'CountOnly'; Options = @{ CountOnly = $true } }
        @{ Mode = 'Top'; Options = @{ Top = 1 } }
    ) {
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{ numOfResults = 2; results = @([pscustomobject]@{ id = 'fresh' }) }
        }

        $null = Get-XdrVulnerabilityManagementVulnerabilities -Force @Options
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $CacheKey -eq 'XdrVulnerabilityManagementVulnerabilities_Verified_Filtered'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'keeps the previous verified result when Force fails' {
        Mock Get-XdrCache -ModuleName XDRInternals {
            [pscustomobject]@{
                NotValidAfter = (Get-Date).AddMinutes(5)
                Value = [pscustomobject]@{ numOfResults = 1; results = @([pscustomobject]@{ id = 'cached' }) }
            }
        }
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals { throw 'fixture failure' }

        { Get-XdrVulnerabilityManagementVulnerabilities -Force } | Should -Throw
        (Get-XdrVulnerabilityManagementVulnerabilities).id | Should -Be 'cached'
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }
}

Describe 'TVM vulnerability inventory cache' {
    BeforeEach {
        $previousState = InModuleScope XDRInternals {
            $state = @{ Headers = $script:headers; Cache = $script:XdrCacheStore }
            $script:headers = @{}
            $script:XdrCacheStore = @{}
            $state
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
    }

    AfterEach {
        InModuleScope XDRInternals -Parameters @{ State = $previousState } {
            $script:headers = $State.Headers
            $script:XdrCacheStore = $State.Cache
        }
    }

    It 'isolates older complete caches from verified filtered and catalog reads' {
        InModuleScope XDRInternals {
            $old = [pscustomobject]@{ numOfResults = 1; results = @([pscustomobject]@{ id = 'old' }) }
            Set-XdrCache -CacheKey 'XdrVulnerabilityManagementVulnerabilities_Complete_Filtered' -Value $old -TTLMinutes 30
            Set-XdrCache -CacheKey 'XdrVulnerabilityManagementVulnerabilities_Complete_All' -Value $old -TTLMinutes 30
        }
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $id = if ($Uri -like '*orderby*') { 'filtered' } else { 'catalog' }
            [pscustomobject]@{ numOfResults = 1; results = @([pscustomobject]@{ id = $id }) }
        }

        (Get-XdrVulnerabilityManagementVulnerabilities).id | Should -BeExactly 'filtered'
        (Get-XdrVulnerabilityManagementVulnerabilities -AllVulnerabilities).id | Should -BeExactly 'catalog'
        (Get-XdrVulnerabilityManagementVulnerabilities).id | Should -BeExactly 'filtered'
        (Get-XdrVulnerabilityManagementVulnerabilities -AllVulnerabilities).id | Should -BeExactly 'catalog'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'keeps the verified inventory after a forced Top read underfills at the page cap' {
        InModuleScope XDRInternals {
            $verified = [pscustomobject]@{ numOfResults = 1; results = @([pscustomobject]@{ id = 'cached' }) }
            Set-XdrCache -CacheKey 'XdrVulnerabilityManagementVulnerabilities_Verified_Filtered' -Value $verified -TTLMinutes 30
        }
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = ([uri]$Uri).Query -replace '^\?pageIndex=(\d+).*', '$1'
            [pscustomobject]@{ numOfResults = 5; results = @([pscustomobject]@{ id = "fresh-$page" }) }
        }

        InModuleScope XDRInternals {
            $PSDefaultParameterValues = @{ 'Invoke-XdrPaginatedPortalRequest:MaxPages' = 3 }
            $rows = @(Get-XdrVulnerabilityManagementVulnerabilities -Force -Top 4 -PageSize 1 -WarningVariable warnings)
            $rows.id | Should -Be @('fresh-1', 'fresh-2', 'fresh-3')
            $warnings | Should -HaveCount 1
            $warnings[0].Message | Should -Match '3-page limit and returned 3 of 4 requested'
        }
        (Get-XdrVulnerabilityManagementVulnerabilities).id | Should -BeExactly 'cached'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3
    }

    It 'keeps complete ordered rows and first-page metadata available to Top and CountOnly' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -match 'pageIndex=1&') {
                return ('{"numOfResults":"2","meta":{"source":"first"},"results":[{"id":"a","payload":{"items":[1,2]}}]}' | ConvertFrom-Json)
            }
            '{"numOfResults":2,"meta":{"source":"second"},"results":[{"id":"b","payload":{"items":[]}}]}' | ConvertFrom-Json
        }

        $fresh = @(Get-XdrVulnerabilityManagementVulnerabilities)
        $fresh.id | Should -Be @('a', 'b')
        $fresh[0].payload.items | Should -Be @(1, 2)
        $cached = @(Get-XdrVulnerabilityManagementVulnerabilities)
        ConvertTo-Json -InputObject $cached -Depth 5 -Compress |
            Should -BeExactly (ConvertTo-Json -InputObject $fresh -Depth 5 -Compress)
        (Get-XdrVulnerabilityManagementVulnerabilities -Top 1).id | Should -BeExactly 'a'
        $count = Get-XdrVulnerabilityManagementVulnerabilities -CountOnly
        $count | Should -BeOfType ([long])
        $count | Should -Be 2
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2

        InModuleScope XDRInternals {
            $entry = Get-XdrCache -CacheKey 'XdrVulnerabilityManagementVulnerabilities_Verified_Filtered'
            $entry.Value.meta.source | Should -BeExactly 'first'
            $entry.Value.results -is [array] | Should -BeTrue
            ($entry.NotValidAfter - $entry.CachedAt).TotalMinutes | Should -BeGreaterOrEqual 30
            ($entry.NotValidAfter - $entry.CachedAt).TotalMinutes | Should -BeLessThan 31
        }
    }
}
