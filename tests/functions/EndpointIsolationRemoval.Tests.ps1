Describe 'Remove-XdrEndpointConfigurationIsolationAllowRule' -Tag 'Functions', 'Endpoint' {
    InModuleScope XDRInternals {
        BeforeEach {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ 'x-tid' = 'tenant-fixture'; 'tenant-id' = 'tenant-fixture' }
            $script:originalSession = $script:session
            $script:originalHeaders = $script:headers
            $script:ruleId = '55555555-aaaa-2222-3333-444444444444'
            $script:rule = [pscustomobject]@{
                id = $script:ruleId
                name = 'Same name'
                supportedOs = 'Windows'
                customizationType = 'IsolationAllowRules'
                orgId = 'tenant-fixture'
            }
            $script:unrelated = $script:rule.PSObject.Copy()
            $script:unrelated.id = '55555555-aaaa-2222-3333-444444444445'
            $script:rules = @($script:unrelated, $script:rule)
            Mock Update-XdrConnectionSettings {}
            Mock Get-XdrCache { $null }
            Mock Clear-XdrCache {}
            Mock Invoke-RestMethod { return ,$script:rules }
            Mock Invoke-XdrPortalWriteRequest { $script:rules = @($script:unrelated); 'ignored write response' }
        }

        It 'sends a bodyless item DELETE and verifies absence for <Platform>' -ForEach @(
            @{ Platform = 'Windows'; PlatformArgument = 'windows' }
            @{ Platform = 'MacOs'; PlatformArgument = 'macos' }
        ) {
            $script:rule.supportedOs = $Platform
            $script:rule.id = $script:ruleId.ToUpperInvariant()
            $output = Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform $PlatformArgument -Id $script:ruleId -Confirm:$false
            $output | Should -BeNullOrEmpty
            $script:rules[0].id | Should -Be $script:unrelated.id
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Delete' -and
                $Uri.AbsoluteUri -ceq "https://security.microsoft.com/apiproxy/mtp/customizationApi/$($script:rule.id)" -and
                -not $Body -and [object]::ReferenceEquals($WebSession, $script:originalSession) -and
                [object]::ReferenceEquals($Headers, $script:originalHeaders)
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 2 -ParameterFilter {
                $Method -eq 'Get' -and
                $Uri -ceq "https://security.microsoft.com/apiproxy/mtp/customizationApi/?customizationType=IsolationAllowRules&osPlatform=$Platform" -and
                [object]::ReferenceEquals($WebSession, $script:originalSession) -and
                [object]::ReferenceEquals($Headers, $script:originalHeaders)
            }
            Should -Invoke Clear-XdrCache -Exactly -Times 1 -ParameterFilter {
                $CacheKey -ceq "GetXdrEndpointConfigurationIsolationAllowRule$Platform" -and $TenantId -eq 'tenant-fixture'
            }
        }

        It 'makes no HTTP requests or cache changes under WhatIf' {
            Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id $script:ruleId -WhatIf
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 0
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
            Should -Invoke Clear-XdrCache -Exactly -Times 0
        }

        It 'rejects <Scenario> before dispatch' -ForEach @(
            @{ Scenario = 'a missing ID'; Problem = 'missing'; Message = '*exactly one*' }
            @{ Scenario = 'case-variant duplicate IDs'; Problem = 'duplicate'; Message = '*exactly one*' }
            @{ Scenario = 'an invalid ID in the collection'; Problem = 'invalid'; Message = '*invalid rule ID*' }
            @{ Scenario = 'the wrong platform'; Problem = 'platform'; Message = '*does not match*' }
            @{ Scenario = 'the wrong tenant'; Problem = 'tenant'; Message = '*does not match*' }
            @{ Scenario = 'the wrong customization type'; Problem = 'type'; Message = '*does not match*' }
            @{ Scenario = 'a malformed response'; Problem = 'shape'; Message = '*Expected an array*' }
        ) {
            switch ($Problem) {
                missing { $script:rules = @($script:unrelated) }
                duplicate { $script:unrelated.id = $script:ruleId.ToUpperInvariant() }
                invalid { $script:unrelated.id = 'invalid' }
                platform { $script:rule.supportedOs = 'MacOs' }
                tenant { $script:rule.orgId = 'another-tenant' }
                type { $script:rule.customizationType = 'Unknown' }
                shape { $script:rules = $script:rule }
            }
            { Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id $script:ruleId -Confirm:$false } |
                Should -Throw $Message
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
            Should -Invoke Clear-XdrCache -Exactly -Times 0
        }

        It 'rejects a replacement connection during the lookup' {
            Mock Invoke-RestMethod {
                $script:headers = @{ 'x-tid' = 'replacement'; 'tenant-id' = 'replacement' }
                return ,$script:rules
            }
            { Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id $script:ruleId -Confirm:$false } |
                Should -Throw '*connection changed*'
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
        }

        It 'invalidates the original cache and stops if the connection changes after dispatch' {
            Mock Invoke-XdrPortalWriteRequest {
                $script:headers['tenant-id'] = 'replacement'
            }
            { Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id $script:ruleId -Confirm:$false } |
                Should -Throw '*could not be verified*'
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1
            Should -Invoke Invoke-RestMethod -Exactly -Times 1
            Should -Invoke Clear-XdrCache -Exactly -Times 1 -ParameterFilter { $TenantId -eq 'tenant-fixture' }
        }

        It 'fails without replay when <Scenario>' -ForEach @(
            @{ Scenario = 'the transport fails'; Problem = 'transport' }
            @{ Scenario = 'the rule remains visible'; Problem = 'present' }
            @{ Scenario = 'readback fails'; Problem = 'readback' }
        ) {
            if ($Problem -eq 'transport') {
                Mock Invoke-XdrPortalWriteRequest { throw 'Uncertain transport outcome' }
            } elseif ($Problem -eq 'present') {
                Mock Invoke-XdrPortalWriteRequest {}
            } else {
                Mock Invoke-RestMethod { throw 'Readback failed' } -ParameterFilter { $script:rules.Count -eq 1 }
            }
            { Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id $script:ruleId -Confirm:$false } |
                Should -Throw '*could not be verified*'
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1
            Should -Invoke Clear-XdrCache -Exactly -Times 1
        }
    }

    It 'returns without refreshing the connection when the operator declines confirmation' {
        $manifest = (Get-Module XDRInternals).Path
        $command = @'
param([string]$Manifest)
$ErrorActionPreference = 'Stop'
Import-Module -Name $Manifest
Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id '55555555-aaaa-2222-3333-444444444444'
'Declined successfully'
'@
        $probe = Join-Path $TestDrive 'DeclineIsolationRemoval.ps1'
        Set-Content -LiteralPath $probe -Value $command
        $pwsh = Get-Process -Id $PID | Select-Object -ExpandProperty Path
        $result = 'n' | & $pwsh -NoLogo -NoProfile -File $probe -Manifest $manifest
        $LASTEXITCODE | Should -Be 0
        ($result -join "`n") | Should -Match 'Declined successfully'
    }
}
