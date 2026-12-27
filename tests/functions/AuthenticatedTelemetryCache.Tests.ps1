BeforeAll {
    $script:startTelemetryTest = {
        $fixture = @{ UnexpectedHttp = $false; Response = [pscustomobject]@{ Enabled = $true; Source = 'warm' } }
        $denyHttp = { $fixture.UnexpectedHttp = $true; throw 'Unexpected fixture HTTP request' }
        Mock Invoke-WebRequest -ModuleName XDRInternals -MockWith $denyHttp
        Mock Invoke-RestMethod -ModuleName XDRInternals -MockWith $denyHttp
        Mock Invoke-XdrRedirectCapturingWebRequest -ModuleName XDRInternals -MockWith $denyHttp

        $moduleVars = (Get-Module XDRInternals).SessionState.PSVariable
        $fixture.Prior = foreach ($name in 'session', 'headers', 'XdrCacheStore', 'XdrBaseUrl', 'XdrRetainedBrowserProfilePath') {
            $path = "script:$name"
            @{ Path = $path; Exists = $null -ne $moduleVars.Get($path); Value = $moduleVars.GetValue($path) }
            $moduleVars.Set($path, $null)
        }
        $moduleVars.Set('script:XdrCacheStore', @{})
    }

    $script:restoreTelemetryTest = {
        foreach ($entry in $fixture.Prior) {
            if ($entry.Exists) { $moduleVars.Set($entry.Path, $entry.Value) }
            else { $moduleVars.Remove($entry.Path) }
        }
        foreach ($entry in $fixture.Prior) {
            ($null -ne $moduleVars.Get($entry.Path)) | Should -Be $entry.Exists
            [object]::ReferenceEquals($moduleVars.GetValue($entry.Path), $entry.Value) | Should -BeTrue
        }
        # The getter can turn a caught exception into a nonterminating error.
        $fixture.UnexpectedHttp | Should -BeFalse
    }

    $script:telemetryUri = 'https://security.microsoft.com/apiproxy/mtp/responseApiPortal/senseauth/allownonauthsense'
}

Describe 'Authenticated telemetry cache refresh' -Tag 'Functions', 'Endpoint', 'Cache' {
    BeforeEach {
        . $script:startTelemetryTest
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and [string]$Uri -ceq $script:telemetryUri -and $ErrorAction -eq 'Stop' -and
                $MaximumRedirection -eq 0 -and $null -eq $Headers -and $null -eq $WebSession
        } -MockWith {
            if ($fixture.Fail) { throw 'fixture request failed' }
            $fixture.Response
        }
        (Get-XdrEndpointConfigurationAuthenticatedTelemetry).Source | Should -Be 'warm'
    }
    AfterEach { . $script:restoreTelemetryTest }

    It 'reports the forced request failure without output and preserves the warm entry' {
        $fixture.Fail = $true

        $result = @(Get-XdrEndpointConfigurationAuthenticatedTelemetry -Force -ErrorAction Continue 2>&1)
        $result | Should -HaveCount 1
        $result[0] | Should -BeOfType ([System.Management.Automation.ErrorRecord])
        $result[0].Exception.Message | Should -Match '^Failed to retrieve authenticated telemetry configuration: .*fixture request failed'

        (Get-XdrEndpointConfigurationAuthenticatedTelemetry).Source | Should -Be 'warm'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'replaces the warm entry with the full refreshed response' {
        $fixture.Response = [pscustomobject]@{ Enabled = $false; Source = 'refreshed' }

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
        $fixture.Response = $false

        $forced = Get-XdrEndpointConfigurationAuthenticatedTelemetry -Force
        $cached = Get-XdrEndpointConfigurationAuthenticatedTelemetry
        $forced | Should -BeOfType ([bool])
        $forced | Should -BeFalse
        $cached | Should -BeOfType ([bool])
        $cached | Should -BeFalse
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }
}

Describe 'Authenticated telemetry with portal refresh' -Tag 'Functions', 'Endpoint', 'Cache' {
    BeforeAll {
        function Assert-TelemetryRequestCount {
            param([int]$Data, [int]$Refresh = 0)
            Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Exactly -Times $Refresh
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times $Data
        }

        function Invoke-TelemetryTokenExpiry {
            InModuleScope XDRInternals { (Get-XdrCache -CacheKey XsrfToken).NotValidAfter = (Get-Date).AddMinutes(-1) }
            $fixture.Token = 'rotated+token'
            Mock Invoke-WebRequest -ModuleName XDRInternals -ParameterFilter {
                $Method -eq 'Get' -and [string]$Uri -ceq 'https://security.microsoft.com/?tid=tenant-a' -and
                    $ErrorAction -eq 'Stop' -and $MaximumRedirection -eq 0 -and $null -ne $WebSession -and
                    $WebSession.Cookies.GetCookies('https://security.microsoft.com/')['sccauth'].Value -ceq 'fixture'
            } -MockWith {
                $WebSession.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'rotated%2Btoken', '/', 'security.microsoft.com'))
                [pscustomobject]@{ StatusCode = 200 }
            }
        }
    }

    BeforeEach {
        . $script:startTelemetryTest
        Set-XdrConnectionSettings -SccAuth fixture -Xsrf initial -TenantId tenant-a 6>$null
        Assert-TelemetryRequestCount -Data 0
        InModuleScope XDRInternals { (Get-XdrCache -CacheKey XdrTenantId).Value | Should -BeExactly 'tenant-a' }
        $fixture.Token = 'initial'
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and [string]$Uri -ceq $script:telemetryUri -and $ErrorAction -eq 'Stop' -and
                $MaximumRedirection -eq 0 -and $null -ne $Headers -and $null -ne $WebSession -and
                $Headers['tenant-id'] -ceq 'tenant-a' -and $Headers['x-tid'] -ceq 'tenant-a' -and
                $Headers['X-XSRF-TOKEN'] -ceq $fixture.Token -and
                $WebSession.Cookies.GetCookies('https://security.microsoft.com/')['sccauth'].Value -ceq 'fixture'
        } -MockWith {
            if ($fixture.Fail) { throw 'fixture telemetry unavailable' }
            $fixture.Response
        }
    }
    AfterEach { . $script:restoreTelemetryTest }

    It 'reads matching telemetry (expired=<Expired>, warm=<Warm>, Force=<Force>)' -ForEach @(
        foreach ($expired in $false, $true) {
            @{ Expired = $expired; Warm = $false; Force = $false; Reads = 1 }
            @{ Expired = $expired; Warm = $false; Force = $true;  Reads = 1 }
            @{ Expired = $expired; Warm = $true;  Force = $false; Reads = 0 }
            @{ Expired = $expired; Warm = $true;  Force = $true;  Reads = 1 }
        }
    ) {
        if ($Warm) { (Get-XdrEndpointConfigurationAuthenticatedTelemetry).Enabled | Should -BeTrue }
        Assert-TelemetryRequestCount -Data ([int]$Warm)
        if ($Expired) { Invoke-TelemetryTokenExpiry }
        $fixture.Response = $false
        $result = @(Get-XdrEndpointConfigurationAuthenticatedTelemetry -Force:$Force)
        $result | Should -HaveCount 1
        $token = InModuleScope XDRInternals { Get-XdrCache -CacheKey XsrfToken -TenantId tenant-a }
        $token.Value | Should -BeExactly $fixture.Token
        $token.NotValidAfter | Should -BeGreaterThan (Get-Date)
        $moduleVars.GetValue('script:headers')['X-XSRF-TOKEN'] | Should -BeExactly $fixture.Token
        Assert-TelemetryRequestCount -Data ([int]$Warm + $Reads) -Refresh ([int]$Expired)

        $fixture.Response = $true
        $again = @(Get-XdrEndpointConfigurationAuthenticatedTelemetry)
        $again | Should -HaveCount 1
        foreach ($value in $result[0], $again[0]) {
            if ($Reads) {
                $value | Should -BeOfType ([bool])
                $value | Should -BeFalse
            } else {
                $value.Enabled | Should -BeTrue
                $value.Source | Should -BeExactly 'warm'
            }
        }
        Assert-TelemetryRequestCount -Data ([int]$Warm + $Reads) -Refresh ([int]$Expired)
    }

    It 'retains warm telemetry on a forced data failure after renewal (<Mode>)' -ForEach @(
        @{ Mode = 'default'; Options = @{} }
        @{ Mode = 'Continue'; Options = @{ ErrorAction = 'Continue' } }
        @{ Mode = 'SilentlyContinue'; Options = @{ ErrorAction = 'SilentlyContinue' } }
        @{ Mode = 'Stop'; Options = @{ ErrorAction = 'Stop' } }
    ) {
        (Get-XdrEndpointConfigurationAuthenticatedTelemetry).Source | Should -BeExactly 'warm'
        Assert-TelemetryRequestCount -Data 1
        $expires = InModuleScope XDRInternals {
            (Get-XdrCache -CacheKey GetXdrEndpointConfigurationAuthenticatedTelemetry -TenantId tenant-a).NotValidAfter
        }
        $expires | Should -BeGreaterThan (Get-Date)
        Invoke-TelemetryTokenExpiry
        $fixture.Fail = $true
        if ($Mode -eq 'Stop') {
            $emitted = [Collections.Generic.List[object]]::new()
            { Get-XdrEndpointConfigurationAuthenticatedTelemetry -Force @Options | ForEach-Object { $emitted.Add($_) } } |
                Should -Throw '*Failed to retrieve authenticated telemetry configuration*fixture telemetry unavailable*'
            $emitted | Should -HaveCount 0
        } else {
            # The repository runner sets Stop outside the module. Exercise the PowerShell default locally.
            $result = @(InModuleScope XDRInternals -Parameters @{ Options = $Options } {
                param($Options)
                $ErrorActionPreference = 'Continue'
                Get-XdrEndpointConfigurationAuthenticatedTelemetry -Force @Options 2>&1
            })
            if ($Mode -eq 'SilentlyContinue') {
                $result | Should -HaveCount 0
            } else {
                $result | Should -HaveCount 1
                $result[0] | Should -BeOfType ([System.Management.Automation.ErrorRecord])
                $result[0].Exception.Message | Should -Match '^Failed to retrieve authenticated telemetry configuration: .*fixture telemetry unavailable'
            }
        }
        Assert-TelemetryRequestCount -Refresh 1 -Data 2
        $retained = InModuleScope XDRInternals {
            Get-XdrCache -CacheKey GetXdrEndpointConfigurationAuthenticatedTelemetry -TenantId tenant-a
        }
        $retained.NotValidAfter | Should -Be $expires
        (Get-XdrEndpointConfigurationAuthenticatedTelemetry).Source | Should -BeExactly 'warm'
        Assert-TelemetryRequestCount -Refresh 1 -Data 2
    }
}
