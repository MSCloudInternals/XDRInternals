Describe 'Authenticated telemetry cache refresh' -Tag 'Functions', 'Endpoint', 'Cache' {
    BeforeAll {
        $module = Get-Module XDRInternals
    }

    BeforeEach {
        $priorCache = & $module { $script:XdrCacheStore }
        & $module { $script:XdrCacheStore = @{} }

        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Invoke-RestMethod { [pscustomobject]@{ Enabled = $true; Source = 'warm' } } -ModuleName XDRInternals
        (Get-XdrEndpointConfigurationAuthenticatedTelemetry).Source | Should -Be 'warm'
    }

    AfterEach {
        & $module {
            param($PriorCache)
            $script:XdrCacheStore = $PriorCache
        } $priorCache
    }

    It 'reports the forced request failure without output and preserves the warm entry' {
        Mock Invoke-RestMethod { throw 'fixture request failed' } -ModuleName XDRInternals

        $result = @(Get-XdrEndpointConfigurationAuthenticatedTelemetry -Force -ErrorAction Continue 2>&1)
        $result | Should -HaveCount 1
        $result[0] | Should -BeOfType ([System.Management.Automation.ErrorRecord])
        $result[0].Exception.Message | Should -Match '^Failed to retrieve authenticated telemetry configuration: .*fixture request failed'

        (Get-XdrEndpointConfigurationAuthenticatedTelemetry).Source | Should -Be 'warm'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'replaces the warm entry with the full refreshed response' {
        Mock Invoke-RestMethod {
            [pscustomobject]@{ Enabled = $false; Source = 'refreshed' }
        } -ModuleName XDRInternals

        $forced = Get-XdrEndpointConfigurationAuthenticatedTelemetry -Force
        $cached = Get-XdrEndpointConfigurationAuthenticatedTelemetry
        foreach ($result in @($forced, $cached)) {
            $result | Should -BeOfType ([pscustomobject])
            $result.Source | Should -Be 'refreshed'
            $result.Enabled | Should -BeFalse
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'returns and caches a scalar false from a forced refresh' {
        Mock Invoke-RestMethod { $false } -ModuleName XDRInternals

        $forced = Get-XdrEndpointConfigurationAuthenticatedTelemetry -Force
        $cached = Get-XdrEndpointConfigurationAuthenticatedTelemetry
        $forced | Should -BeOfType ([bool])
        $forced | Should -BeFalse
        $cached | Should -BeOfType ([bool])
        $cached | Should -BeFalse
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }
}
