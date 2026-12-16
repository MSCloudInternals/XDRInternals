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
        @{ Name = 'all'; Options = @{} }
        @{ Name = 'top'; Options = @{ Top = 1001 } }
    ) {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = ([uri]$Uri).Query -replace '^\?pageIndex=(\d+).*', '$1'
            [pscustomobject]@{ numOfResults = 1002; results = @([pscustomobject]@{ id = "fixture-$page" }) }
        }

        $rows = @(Get-XdrVulnerabilityManagementVulnerabilities -AllVulnerabilities -PageSize 1 @Options -WarningVariable warnings)
        $rows | Should -HaveCount 1000
        $warnings | Should -HaveCount 1
        $warnings[0].Message | Should -Match '1000-page limit and returned 1000 of 100[12] requested'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1000
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -like '*?pageIndex=1000&pageSize=1'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'returns no partial rows and writes no cache when a later page has <Problem>' -ForEach @(
        @{ Problem = 'a request error'; Response = $null; Message = '*Failed to retrieve*page 2*' }
        @{ Problem = 'no results array'; Response = @{ numOfResults = 3 }; Message = '*Missing results array*page 2*' }
        @{ Problem = 'an empty page before the total'; Response = @{ numOfResults = 3; results = @() }; Message = '*Page 2 was empty*2 of 3*' }
        @{ Problem = 'a changed total'; Response = @{ numOfResults = 4; results = @([pscustomobject]@{ id = 'third' }) }; Message = '*total*changed from 3 to 4*page 2*' }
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
