Describe 'Expanded catalog discovery by friendly name' -Tag 'Functions' {
    InModuleScope XDRInternals {
        BeforeEach {
            . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
            $script:XdrCacheStore = @{}
            Mock Update-XdrConnectionSettings {}
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -TenantId tenant-a
        }

        AfterEach { $connectionHttp.Unexpected | Should -BeFalse }

        It 'filters <cmd> by <field> and caches all records' -ForEach @(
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
            $rows = @(
                [pscustomobject]@{ id = 'a'; $field = 'Alpha' }
                [pscustomobject]@{ id = 'b'; $field = 'Beta' }
                [pscustomobject]@{ id = 'c'; $field = 'Gamma' }
            )
            $fixture = switch ($cmd) {
                'Get-XdrConfigurationUnifiedRBACPermission' { @{ value = $rows } }
                'Get-XdrConfigurationUnifiedRBACRoleAssignment' { @{ value = $rows } }
                'Get-XdrEndpointDeviceRbacGroup' { @{ items = $rows } }
                'Get-XdrConfigurationIncidentNotification' { @{ Content = ConvertTo-Json -InputObject $rows } }
                'Get-XdrCloudAppsPolicy' { @{ data = $rows } }
                default { $rows }
            }
            Mock Invoke-XdrPortalRequest { ,$fixture }

            (& $cmd @params -Name 'Alpha').id | Should -Be 'a'
            ((& $cmd @params).id -join ',') | Should -Be 'a,b,c'
            (& $cmd @params -Name 'bETA').id | Should -Be 'b'
            (& $cmd @params -Name '*ph*').id | Should -Be 'a'
            (& $cmd @params -Name 'G?mma').id | Should -Be 'c'
            ((& $cmd @params -Name 'B*','*pha','A*').id -join ',') | Should -Be 'a,b'
            @(& $cmd @params -Name 'missing*').Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1

            @(& $cmd @params -Force -Name 'missing*').Count | Should -Be 0
            ((& $cmd @params).id -join ',') | Should -Be 'a,b,c'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2
        }

        It 'retains typed Cloud Apps policy formatting and excludes non-list modes' {
            Mock Invoke-XdrPortalRequest { @{ data = @([pscustomobject]@{ name = 'Alpha' }) } }
            (Get-XdrCloudAppsPolicy -Type File -Name 'A*').PSObject.TypeNames[0] | Should -Be 'XdrCloudAppsPolicyFile'
            { Get-XdrCloudAppsPolicy -Setting -Name '*' } | Should -Throw -ExceptionType ([System.Management.Automation.ParameterBindingException])
        }
    }
}
