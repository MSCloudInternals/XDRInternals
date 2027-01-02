Describe 'Remaining catalog name filters and validation' -Tag 'Functions' {
    InModuleScope XDRInternals {
        BeforeEach {
            . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
            $script:XdrCacheStore = @{}
            Mock Update-XdrConnectionSettings {}
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -TenantId tenant-a
        }

        AfterEach { $connectionHttp.Unexpected | Should -BeFalse }

        It 'filters <cmd> by <field> and caches all records' -ForEach @(
            @{ cmd = 'Get-XdrConfigurationAlertTuning'; field = 'RuleTitle' }
            @{ cmd = 'Get-XdrConfigurationAssetRuleManagement'; field = 'ruleName' }
            @{ cmd = 'Get-XdrEndpointConfigurationCustomCollectionRule'; field = 'ruleName' }
            @{ cmd = 'Get-XdrEndpointConfigurationIsolationAllowRule'; field = 'name' }
            @{ cmd = 'Get-XdrConfigurationAttackDisruptionExclusion'; field = 'Name' }
            @{ cmd = 'Get-XdrIdentityDetectionExclusion'; field = 'SecurityAlertTypeName' }
            @{ cmd = 'Get-XdrIdentityGlobalExclusion'; field = 'SystemDisplayName' }
            @{ cmd = 'Get-XdrConfigurationUnifiedRBACPermission'; field = 'permission' }
            @{ cmd = 'Get-XdrConfigurationUnifiedRBACRoleAssignment'; field = 'displayName' }
            @{ cmd = 'Get-XdrEndpointDeviceRbacGroup'; field = 'Name' }
            @{ cmd = 'Get-XdrConfigurationIncidentNotification'; field = 'Name' }
            @{ cmd = 'Get-XdrCloudAppsPolicy'; field = 'name' }
            @{ cmd = 'Get-XdrEndpointWebContentFilteringPolicy'; field = 'PolicyName' }
            @{ cmd = 'Get-XdrSuppressionRule'; field = 'RuleTitle' }
            @{ cmd = 'Get-XdrAdvancedHuntingUnifiedDetectionRules'; field = 'Name' }
        ) {
            $params = @{}
            if ($cmd -eq 'Get-XdrConfigurationUnifiedRBACRoleAssignment') {
                $params.RoleDefinitionId = '11111111-2222-3333-4444-555555555555'
            }
            switch ($cmd) {
                'Get-XdrEndpointConfigurationIsolationAllowRule' { $params.OsPlatform = 'Windows' }
                'Get-XdrConfigurationAttackDisruptionExclusion' { $params.Area = 'Device'; $params.Scope = 'DeviceTag' }
                'Get-XdrIdentityGlobalExclusion' { $params.ExclusionType = 'User' }
            }
            { & $cmd @params -Name '' } | Should -Throw -ExceptionType ([System.Management.Automation.ParameterBindingException])
            $rows = @(
                [pscustomobject]@{ id = 'a'; $field = 'Alpha' }
                [pscustomobject]@{ id = 'b'; $field = 'Beta' }
                [pscustomobject]@{ id = 'c'; $field = 'Gamma' }
            )
            Mock Get-XdrIdentityExclusionPageSet { ,$rows }
            $fixture = switch ($cmd) {
                'Get-XdrConfigurationAssetRuleManagement' { @{ rules = $rows } }
                'Get-XdrConfigurationAttackDisruptionExclusion' {
                    @{ StatusCode = 200; Content = ConvertTo-Json @{ ExclusionType = 'DeviceTag'; Exclusions = $rows } -Depth 4 }
                }
                'Get-XdrConfigurationUnifiedRBACPermission' { @{ value = $rows } }
                'Get-XdrConfigurationUnifiedRBACRoleAssignment' { @{ value = $rows } }
                'Get-XdrEndpointDeviceRbacGroup' { @{ items = $rows } }
                'Get-XdrConfigurationIncidentNotification' { @{ Content = ConvertTo-Json -InputObject $rows } }
                'Get-XdrCloudAppsPolicy' { @{ data = $rows } }
                default { $rows }
            }
            Mock Invoke-XdrPortalRequest { ,$fixture }

            (& $cmd @params -Name 'Alpha').id | Should -Be 'a'
            $all = & $cmd @params
            if ($cmd -eq 'Get-XdrConfigurationAttackDisruptionExclusion') { $all = $all.Exclusions }
            ($all.id -join ',') | Should -Be 'a,b,c'
            (& $cmd @params -Name 'bETA').id | Should -Be 'b'
            (& $cmd @params -Name '*ph*').id | Should -Be 'a'
            (& $cmd @params -Name 'G?mma').id | Should -Be 'c'
            ((& $cmd @params -Name 'B*','*pha','A*').id -join ',') | Should -Be 'a,b'
            @(& $cmd @params -Name 'missing*').Count | Should -Be 0
            if ($cmd -like 'Get-XdrIdentity*') {
                # Identity reads validate a fresh page set on each call.
                Should -Invoke Get-XdrIdentityExclusionPageSet -Exactly -Times 7
                return
            }
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1

            @(& $cmd @params -Force -Name 'missing*').Count | Should -Be 0
            $all = & $cmd @params
            if ($cmd -eq 'Get-XdrConfigurationAttackDisruptionExclusion') { $all = $all.Exclusions }
            ($all.id -join ',') | Should -Be 'a,b,c'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2
        }

        It 'filters before YAML conversion on fresh and cached reads' {
            function ConvertTo-Yaml {
                param($Data)
                "name: $($Data.name)" + [Environment]::NewLine
            }
            Mock Invoke-XdrPortalRequest {
                ,@(
                    [pscustomobject]@{ ruleName = 'Alpha'; ruleId = 'a'; filters = @{} }
                    [pscustomobject]@{ ruleName = 'Beta'; ruleId = 'b'; filters = @{} }
                )
            }

            $first = Get-XdrEndpointConfigurationCustomCollectionRule -Output YAML -Name 'A*'
            $first | Should -Match '^name: Alpha\r?\n# Metadata:\r?\n# ruleId: a'
            $first | Should -Not -Match 'Beta'
            $second = Get-XdrEndpointConfigurationCustomCollectionRule -Output YAML -Name 'B*'
            $second | Should -Match '^name: Beta\r?\n# Metadata:\r?\n# ruleId: b'
            $second | Should -Not -Match 'Alpha'
            Get-XdrEndpointConfigurationCustomCollectionRule -Output YAML -Name 'missing' |
                Should -BeExactly '# No custom collection rules found'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1
        }

        It 'rejects <Case> before serializing any YAML' -ForEach @(
            @{ Case = 'a null rule after a valid rule'; ErrorSource = 'Get-XdrEndpointConfigurationCustomCollectionRule' }
            @{ Case = 'a null filter'; ErrorSource = 'ConvertTo-CustomCollectionYaml' }
        ) {
            $state = @{ Calls = 0 }
            function ConvertTo-Yaml {
                param($Data)
                $state.Calls++
            }
            $rows = if ($Case -eq 'a null filter') {
                [pscustomobject]@{ ruleName = 'Broken'; filters = $null }
            } else {
                @([pscustomobject]@{ ruleName = 'Valid'; filters = @{} }, $null)
            }
            Mock Invoke-XdrPortalRequest { ,$rows }

            { Get-XdrEndpointConfigurationCustomCollectionRule -Output YAML -ErrorAction Stop } |
                Should -Throw -ErrorId "ParameterArgumentValidationErrorNullNotAllowed,$ErrorSource"
            $state.Calls | Should -Be 0
        }

        It 'combines detection type and name filters' {
            Mock Get-XdrIdentityExclusionPageSet {
                ,@(
                    [pscustomobject]@{ SecurityAlertTypeName = 'Alpha'; ExclusionTypes = 'User, Computer' }
                    [pscustomobject]@{ SecurityAlertTypeName = 'Another'; ExclusionTypes = 'Subnet' }
                    [pscustomobject]@{ SecurityAlertTypeName = 'Beta'; ExclusionTypes = 'User' }
                )
            }
            (Get-XdrIdentityDetectionExclusion -ExclusionType User -Name 'A*').SecurityAlertTypeName | Should -Be 'Alpha'
        }

        It 'preserves platform groups and full cached payloads' {
            Mock Invoke-XdrPortalRequest { ,@([pscustomobject]@{ name = 'Alpha' }) }
            $groups = @(Get-XdrEndpointConfigurationIsolationAllowRule -Name 'missing')
            $groups.Count | Should -Be 2
            foreach ($group in $groups) { $group.Payload.Count | Should -Be 0 }
            foreach ($group in (Get-XdrEndpointConfigurationIsolationAllowRule)) { $group.Payload.Count | Should -Be 1 }
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2
        }

        It 'filters global entities inside each group' {
            Mock Get-XdrIdentityExclusionPageSet { ,@([pscustomobject]@{ SystemDisplayName = 'Alpha' }) }
            $groups = @(Get-XdrIdentityGlobalExclusion -Name 'missing')
            $groups.Count | Should -Be 4
            foreach ($group in $groups) { $group.Payload.Count | Should -Be 0 }
        }

        It 'restricts detection patterns to catalog mode' {
            { Get-XdrIdentityDetectionExclusion -Name '*' -DetectionName 'Alpha' } |
                Should -Throw -ExceptionType ([System.Management.Automation.ParameterBindingException])
        }
    }
}
