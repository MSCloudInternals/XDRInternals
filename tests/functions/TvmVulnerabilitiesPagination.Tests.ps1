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
            [pscustomobject]@{ numOfResults = 3; results = @($rows) }
        }

        $rows = @(Get-XdrVulnerabilityManagementVulnerabilities -WarningVariable warnings)
        $rows | Should -Be @(1, 2, 3)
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
            [pscustomobject]@{ numOfResults = 100; results = @(1, 2, 3) }
        }

        $rows = @(Get-XdrVulnerabilityManagementVulnerabilities -AllVulnerabilities -Top 2 @Options -WarningVariable warnings)
        $rows | Should -Be @(1, 2)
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

    It 'returns the capped catalog prefix with one warning and leaves the cache empty' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{ numOfResults = 1001; results = @(1) }
        }

        $rows = @(Get-XdrVulnerabilityManagementVulnerabilities -AllVulnerabilities -PageSize 1 -WarningVariable warnings)
        $rows | Should -HaveCount 1000
        $warnings | Should -HaveCount 1
        $warnings[0].Message | Should -Match '1000-page limit and returned 1000 of 1001'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1000
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -like '*?pageIndex=1000&pageSize=1'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'does not publish a partial cache after a failed page' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -match 'pageIndex=2&') { throw 'Page failed' }
            [pscustomobject]@{ numOfResults = 3; results = @(1, 2) }
        }

        $rows = @(Get-XdrVulnerabilityManagementVulnerabilities -ErrorAction SilentlyContinue -ErrorVariable errors)
        $rows | Should -Be @(1, 2)
        $errors[-1].Exception.Message | Should -Match 'page 2'
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }
}
