Describe 'Get-XdrEndpointLicenseReport' -Tag 'Functions', 'Output', 'Caching' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
            $script:previousLicenseReportCache = $script:XdrCacheStore
            $script:XdrCacheStore = @{}
            Set-XdrCache -CacheKey 'XdrTenantId' -Value 'offline-license-report' -TTLMinutes 30
        }
    }

    AfterEach {
        InModuleScope XDRInternals {
            $script:XdrCacheStore = $script:previousLicenseReportCache
            $script:previousLicenseReportCache = $null
        }
    }

    It 'reports a response missing sums as a retrieval error and retries on the next call' {
        Mock Invoke-RestMethod { '{"status":"unavailable"}' | ConvertFrom-Json } -ModuleName XDRInternals

        { Get-XdrEndpointLicenseReport -ErrorAction Stop } |
            Should -Throw -ExpectedMessage '*Failed to retrieve endpoint license report*missing the sums field*'

        Mock Invoke-RestMethod {
            '{"sums":[{"sku":"p1","DetectedUsers":0},{"sku":"p2","DetectedUsers":12}]}' | ConvertFrom-Json
        } -ModuleName XDRInternals

        $report = @(Get-XdrEndpointLicenseReport -ErrorAction Stop)
        $report | Should -HaveCount 2
        $report[0].sku | Should -Be 'p1'
        $report[0].DetectedUsers | Should -Be 0
        $report[1].DetectedUsers | Should -Be 12
        @(Get-XdrEndpointLicenseReport -ErrorAction Stop) | Should -HaveCount 2
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2 -Exactly
    }

    It 'returns no rows and caches a report with empty sums' {
        Mock Invoke-RestMethod { '{"sums":[]}' | ConvertFrom-Json } -ModuleName XDRInternals

        @(Get-XdrEndpointLicenseReport -ErrorAction Stop) | Should -HaveCount 0
        @(Get-XdrEndpointLicenseReport -ErrorAction Stop) | Should -HaveCount 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly
    }

    It 'returns no rows for explicitly null sums and retries on the next call' {
        Mock Invoke-RestMethod { '{"sums":null}' | ConvertFrom-Json } -ModuleName XDRInternals

        Get-XdrEndpointLicenseReport -ErrorAction Stop | Should -BeNullOrEmpty
        Get-XdrEndpointLicenseReport -ErrorAction Stop | Should -BeNullOrEmpty
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2 -Exactly
    }
}
