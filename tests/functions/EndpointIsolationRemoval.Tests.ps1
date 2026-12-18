Describe 'Remove-XdrEndpointConfigurationIsolationAllowRule' -Tag 'Functions', 'Endpoint' {
    InModuleScope XDRInternals {
        BeforeEach {
            $savedSession = $script:session
            $savedHeaders = $script:headers
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ 'x-tid' = 'tenant-fixture'; 'tenant-id' = 'tenant-fixture' }
            $originalSession = $script:session
            $originalHeaders = $script:headers
            $script:defenderOrg = '88888888-aaaa-2222-3333-444444444444'
            $script:tenantContext = @{ OrgId = $script:defenderOrg; AuthInfo = @{ TenantId = 'tenant-fixture' } }
            $script:ruleId = '55555555-aaaa-2222-3333-444444444444'
            $script:rule = [pscustomobject]@{
                id = $script:ruleId
                name = 'Same name'
                supportedOs = 'Windows'
                customizationType = 'IsolationAllowRules'
                orgId = $script:defenderOrg
            }
            $script:unrelated = $script:rule.PSObject.Copy()
            $script:unrelated.id = '55555555-aaaa-2222-3333-444444444445'
            $script:rules = @($script:unrelated, $script:rule)
            Mock Update-XdrConnectionSettings {}
            Mock Get-XdrCache { $null }
            Mock Read-XdrPortalSettingsObject { $script:tenantContext }
            Mock Clear-XdrCache {}
            Mock Invoke-RestMethod { return ,$script:rules }
            Mock Invoke-XdrPortalWriteRequest { $script:rules = @($script:unrelated); 'ignored write response' }
        }

        AfterEach {
            $script:session = $savedSession
            $script:headers = $savedHeaders
        }

        It 'sends the native item DELETE and verifies absence for <Platform>' -ForEach @(
            @{ Platform = 'Windows'; PlatformArgument = 'windows' }
            @{ Platform = 'MacOs'; PlatformArgument = 'macos' }
        ) {
            $script:rule.supportedOs = $Platform
            $script:unrelated.supportedOs = $Platform
            $script:rule.id = $script:ruleId.ToUpperInvariant()
            $output = Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform $PlatformArgument -Id $script:ruleId -Confirm:$false
            $output | Should -BeNullOrEmpty
            $script:rules[0].id | Should -Be $script:unrelated.id
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Delete' -and
                $Uri.AbsoluteUri -ceq "https://security.microsoft.com/apiproxy/mtp/customizationApi/$($script:rule.id)?customizationType=IsolationAllowRules" -and
                $Body -ceq '{}' -and [object]::ReferenceEquals($WebSession, $originalSession) -and
                [object]::ReferenceEquals($Headers, $originalHeaders)
            }
            Should -Invoke Read-XdrPortalSettingsObject -Exactly -Times 1 -ParameterFilter {
                $Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true' -and
                $Connection.TenantId -eq 'tenant-fixture' -and
                [object]::ReferenceEquals($Connection.Session, $originalSession) -and
                [object]::ReferenceEquals($Connection.Headers, $originalHeaders)
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 2 -ParameterFilter {
                $Method -eq 'Get' -and
                $Uri -ceq "https://security.microsoft.com/apiproxy/mtp/customizationApi/?customizationType=IsolationAllowRules&osPlatform=$Platform" -and
                [object]::ReferenceEquals($WebSession, $originalSession) -and
                [object]::ReferenceEquals($Headers, $originalHeaders)
            }
            Should -Invoke Clear-XdrCache -Exactly -Times 1 -ParameterFilter {
                $CacheKey -ceq "GetXdrEndpointConfigurationIsolationAllowRule$Platform" -and $TenantId -eq 'tenant-fixture'
            }
        }

        It 'makes no HTTP requests or cache changes under WhatIf' {
            Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id $script:ruleId -WhatIf
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 0
            Should -Invoke Read-XdrPortalSettingsObject -Exactly -Times 0
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
            Should -Invoke Clear-XdrCache -Exactly -Times 0
        }

        It 'accepts an empty collection after removing the last rule on the selected platform' {
            $script:rules = @($script:rule)
            Mock Invoke-XdrPortalWriteRequest { $script:rules = @() }
            Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id $script:ruleId -Confirm:$false |
                Should -BeNullOrEmpty
            Should -Invoke Invoke-RestMethod -Exactly -Times 2
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1
        }

        It 'rejects <Scenario> before dispatch' -ForEach @(
            @{ Scenario = 'a missing ID'; Problem = 'missing'; Message = '*exactly one*' }
            @{ Scenario = 'case-variant duplicate IDs'; Problem = 'duplicate'; Message = '*duplicate rule ID*' }
            @{ Scenario = 'an invalid ID in the collection'; Problem = 'invalid'; Message = '*invalid rule ID*' }
            @{ Scenario = 'the wrong platform'; Problem = 'platform'; Message = '*does not match*' }
            @{ Scenario = 'the wrong Defender organization'; Problem = 'organization'; Message = '*does not match*' }
            @{ Scenario = 'the wrong customization type'; Problem = 'type'; Message = '*does not match*' }
            @{ Scenario = 'a malformed response'; Problem = 'shape'; Message = '*Expected an array*' }
        ) {
            switch ($Problem) {
                missing { $script:rules = @($script:unrelated) }
                duplicate { $script:unrelated.id = $script:ruleId.ToUpperInvariant() }
                invalid { $script:unrelated.id = 'invalid' }
                platform { $script:rule.supportedOs = 'MacOs' }
                organization { $script:rule.orgId = '99999999-aaaa-2222-3333-444444444444' }
                type { $script:rule.customizationType = 'Unknown' }
                shape { $script:rules = $script:rule }
            }
            { Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id $script:ruleId -Confirm:$false } |
                Should -Throw $Message
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
            Should -Invoke Clear-XdrCache -Exactly -Times 0
        }

        It 'rejects <Scenario> before taking a connection snapshot' -ForEach @(
            @{ Scenario = 'an empty pipeline'; PipelineInput = @() }
            @{ Scenario = 'an incompatible pipeline object'; PipelineInput = @([pscustomobject]@{ Unknown = 'value' }) }
        ) {
            Mock Get-XdrPortalConnectionSnapshot { throw 'Unexpected connection snapshot' }
            { $PipelineInput | Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id $script:ruleId } |
                Should -Throw '*Pipeline input is unsupported*'
            Should -Invoke Get-XdrPortalConnectionSnapshot -Exactly -Times 0
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
            Should -Invoke Clear-XdrCache -Exactly -Times 0
        }

        It 'rejects <Problem> in the <Phase> collection' -ForEach @(
            foreach ($phase in 'initial', 'verification') {
                foreach ($problem in 'null row', 'array row', 'scalar row', 'ID-only object',
                    'ID array', 'whitespace-padded ID', 'newline-suffixed ID', 'nil ID',
                    'platform array', 'incorrect platform', 'incorrect platform casing',
                    'type array', 'incorrect type casing', 'organization array', 'incorrect organization', 'row org equals Entra tenant',
                    'duplicate unrelated ID') {
                    @{ Phase = $phase; Problem = $problem }
                }
            }
        ) {
            $row = $script:unrelated.PSObject.Copy()
            switch ($Problem) {
                'null row' { $row = $null }
                'array row' { $row = @($script:unrelated) }
                'scalar row' { $row = $script:unrelated.id }
                'ID-only object' { $row = [pscustomobject]@{ id = $row.id } }
                'ID array' { $row.id = @($row.id) }
                'whitespace-padded ID' { $row.id = " $($row.id) " }
                'newline-suffixed ID' { $row.id = "$($row.id)`n" }
                'nil ID' { $row.id = [guid]::Empty.ToString() }
                'platform array' { $row.supportedOs = @('Windows') }
                'incorrect platform' { $row.supportedOs = 'MacOs' }
                'incorrect platform casing' { $row.supportedOs = 'windows' }
                'type array' { $row.customizationType = @('IsolationAllowRules') }
                'incorrect type casing' { $row.customizationType = 'isolationallowrules' }
                'organization array' { $row.orgId = @($script:defenderOrg) }
                'incorrect organization' { $row.orgId = '99999999-aaaa-2222-3333-444444444444' }
                'row org equals Entra tenant' { $row.orgId = 'tenant-fixture' }
                'duplicate unrelated ID' { $row.id = $row.id.ToUpperInvariant() }
            }
            $script:invalidCollection = @($script:unrelated, $row)
            $invokeRemoval = { Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id $script:ruleId -Confirm:$false }

            if ($Phase -eq 'initial') {
                # The target occurs before the bad row and still must not be deleted.
                $script:rules = @($script:rule) + $script:invalidCollection
                $invokeRemoval | Should -Throw '*collection contains*'
                Should -Invoke Invoke-RestMethod -Exactly -Times 1
                Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
                Should -Invoke Clear-XdrCache -Exactly -Times 0
            } else {
                Mock Invoke-XdrPortalWriteRequest { $script:rules = $script:invalidCollection }
                $invokeRemoval | Should -Throw '*could not be verified*'
                Should -Invoke Invoke-RestMethod -Exactly -Times 2
                Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1
                Should -Invoke Clear-XdrCache -Exactly -Times 1 -ParameterFilter { $TenantId -eq 'tenant-fixture' }
            }
        }

        It 'rejects a whitespace-padded matching ID before it can be used in the DELETE URI' {
            $script:rule.id = " $($script:ruleId) "
            { Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id $script:ruleId -Confirm:$false } |
                Should -Throw '*invalid rule ID*'
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
        }

        It 'fails closed when the fresh tenant context has <Problem>' -ForEach @(
            @{ Problem = 'the wrong Entra tenant' }
            @{ Problem = 'an array-valued Entra tenant' }
            @{ Problem = 'array-valued authentication information' }
            @{ Problem = 'no Defender organization' }
            @{ Problem = 'the nil Defender organization ID' }
            @{ Problem = 'an array-valued Defender organization' }
        ) {
            switch ($Problem) {
                'the wrong Entra tenant' { $script:tenantContext.AuthInfo.TenantId = 'another-tenant' }
                'an array-valued Entra tenant' { $script:tenantContext.AuthInfo.TenantId = @('tenant-fixture') }
                'array-valued authentication information' { $script:tenantContext.AuthInfo = @($script:tenantContext.AuthInfo) }
                'no Defender organization' { $script:tenantContext.Remove('OrgId') }
                'the nil Defender organization ID' { $script:tenantContext.OrgId = [guid]::Empty.ToString() }
                'an array-valued Defender organization' { $script:tenantContext.OrgId = @($script:defenderOrg) }
            }
            { Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id $script:ruleId -Confirm:$false } |
                Should -Throw '*original connection*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
        }

        It 'rejects a connection switch during the Defender organization lookup' {
            Mock Read-XdrPortalSettingsObject {
                $script:headers = @{ 'x-tid' = 'replacement'; 'tenant-id' = 'replacement' }
                $script:tenantContext
            }
            { Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id $script:ruleId -Confirm:$false } |
                Should -Throw '*connection changed*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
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
