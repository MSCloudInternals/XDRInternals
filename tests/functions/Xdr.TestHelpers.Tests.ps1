$helperPath = Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1'
. $helperPath

Describe 'Xdr.TestHelpers live scenario generation' -Tag 'Functions', 'Live' {
    BeforeAll {
        $runtimeHelperPath = Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1'
        . $runtimeHelperPath
    }

    BeforeEach {
        Remove-Item Env:XDRINTERNALS_ENABLE_MUTATION_TESTS -ErrorAction Ignore
        $script:XdrTestSettings = $null
        $script:XdrTestSettingsPath = $null
        $script:XdrConnectionEstablished = $false
        $script:XdrWorkloadStatus = $null
        $script:XdrFixtureCache = @{}
        $script:XdrTestSettings = Get-XdrDefaultTestSettings
        $script:XdrTestSettings['scenarios']['Invoke-XdrEndpointDeviceLiveResponseCommand'] = @(
            @{
                name       = 'Configured'
                parameters = @{
                    SessionId = 'CLR-smoke'
                    Command   = 'processes'
                }
            }
        )
    }

    It 'skips configured scenarios for mutating cmdlets without WhatIf when mutation tests are disabled' {
        $command = Get-Command Invoke-XdrEndpointDeviceLiveResponseCommand

        $scenario = Get-XdrConfiguredScenarios -Command $command

        $scenario | Should -BeNullOrEmpty
    }

    It 'allows configured scenarios for mutating cmdlets without WhatIf when mutation tests are enabled' {
        $script:XdrTestSettings['execution']['enableMutationTests'] = $true

        $command = Get-Command Invoke-XdrEndpointDeviceLiveResponseCommand

        $scenario = Get-XdrConfiguredScenarios -Command $command

        $scenario | Should -Not -BeNullOrEmpty
        @($scenario).Count | Should -Be 1
        $scenario[0].Parameters.Command | Should -Be 'processes'
        $script:XdrTestSettings['execution']['enableMutationTests'] = $false
        Mock Test-XdrScenarioShouldSkip { $null }
        Mock Invoke-RestMethod { throw 'Unexpected transport' } -ModuleName XDRInternals
        $execution = Invoke-XdrLiveScenario -Scenario $scenario[0]
        $execution.Status | Should -Be 'Skipped'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'previews configured and auto <Name> scenarios with mutations disabled' -ForEach @(
        @{ Name = 'Connect-XdrEndpointDeviceLiveResponse'; FixtureArgs = @{ DeviceId = 'a' * 40 } }
        @{ Name = 'Disconnect-XdrEndpointDeviceLiveResponse'; FixtureArgs = @{ SessionId = 'CLR-fixture' } }
        @{ Name = 'Invoke-XdrEndpointDeviceAction'; FixtureArgs = @{ DeviceId = 'a' * 40; LiveResponse = $true } }
    ) {
        $command = Get-Command $Name
        Test-XdrCommandRequiresMutationOptIn -Command $command | Should -BeTrue
        $parameters = $FixtureArgs.Clone()
        $parameters.WhatIf = $false
        $parameters.Confirm = $false
        $script:XdrTestSettings['scenarios'][$Name] = @(@{ name = 'Fixture'; parameters = $parameters })
        Mock Test-XdrScenarioShouldSkip { $null }
        Mock Update-XdrConnectionSettings { throw 'Unexpected session refresh' } -ModuleName XDRInternals
        Mock Invoke-RestMethod { throw 'Unexpected transport' } -ModuleName XDRInternals
        Mock Get-XdrEndpointDevice { throw 'Unexpected device lookup' } -ModuleName XDRInternals
        Mock Invoke-XdrRateLimitedBatch { throw 'Unexpected batch' } -ModuleName XDRInternals
        $script:XdrTestSettings['fixtures']['DeviceId'] = 'a' * 40
        $script:XdrTestSettings['fixtures']['SessionId'] = 'CLR-fixture'
        $scenario = @(Get-XdrConfiguredScenarios -Command $command)[0]
        $scenario.Parameters.WhatIf | Should -BeTrue
        $scenario.Parameters.Confirm | Should -BeFalse
        $set = if ($Name -eq 'Invoke-XdrEndpointDeviceAction') {
            $command.ParameterSets | Where-Object Name -eq 'LiveResponse'
        } else {
            $command.ParameterSets[0]
        }
        $auto = New-XdrAutoScenarioForParameterSet -Command $command -ParameterSet $set
        $auto.Parameters.WhatIf | Should -BeTrue
        foreach ($preview in @($auto, $scenario)) {
            (Invoke-XdrLiveScenario -Scenario $preview).Status | Should -Be 'Passed'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0 -Exactly
        Should -Invoke Invoke-XdrRateLimitedBatch -ModuleName XDRInternals -Times 0 -Exactly
        $script:XdrTestSettings['execution']['enableMutationTests'] = $true
        $approved = @(Get-XdrConfiguredScenarios -Command $command)[0]
        $approved.Parameters.WhatIf | Should -BeFalse
    }

    It 'runs an opted-in disconnect scenario against the mocked transport' {
        Mock Test-XdrScenarioShouldSkip { $null }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Invoke-RestMethod { @{ Closed = $true } } -ModuleName XDRInternals
        $script:XdrTestSettings['execution']['enableMutationTests'] = $true
        $command = Get-Command Disconnect-XdrEndpointDeviceLiveResponse
        $script:XdrTestSettings['scenarios'][$command.Name] = @(
            @{ name = 'Fixture'; parameters = @{ SessionId = 'CLR-fixture'; WhatIf = $false; Confirm = $false } }
        )
        $scenario = @(Get-XdrConfiguredScenarios -Command $command)[0]
        $script:XdrTestSettings['execution']['enableMutationTests'] = $false
        $preview = Invoke-XdrLiveScenario -Scenario $scenario
        $preview.Status | Should -Be 'Passed'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
        $scenario.Parameters.WhatIf | Should -BeFalse
        $script:XdrTestSettings['execution']['enableMutationTests'] = $true
        $execution = Invoke-XdrLiveScenario -Scenario $scenario
        $execution.Result.Closed | Should -BeTrue
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'Post' -and $Uri -like '*/close_session?*'
        }
    }
}
