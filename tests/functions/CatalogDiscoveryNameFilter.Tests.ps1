Describe 'Catalog discovery by friendly name' -Tag 'Functions' {
    InModuleScope XDRInternals {
        BeforeEach {
            . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
            $script:XdrCacheStore = @{}
            Mock Update-XdrConnectionSettings {}
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -TenantId tenant-a
            Mock Invoke-XdrPortalRequest {
                $path = $Uri.AbsolutePath
                if ($path -like '*/initiatives/a') {
                    return [pscustomobject]@{ id = 'a'; metricIds = @('b') }
                }
                $field = switch -Wildcard ($path) {
                    '*/connectors' { 'displayName' }
                    '*/roleDefinitions' { 'displayName' }
                    '*/sensors' { 'Name' }
                    default { 'name' }
                }
                $rows = @(
                    [pscustomobject]@{ id = 'a'; $field = 'Alpha'; metricIds = @('b') }
                    [pscustomobject]@{ id = 'b'; $field = 'Beta'; metricIds = @('a') }
                    [pscustomobject]@{ id = 'c'; $field = 'Gamma'; metricIds = @() }
                )
                switch -Wildcard ($path) {
                    '*/connectors' { @{ Content = ConvertTo-Json -InputObject $rows -Compress } }
                    '*/securityPolicies' { @{ policiesDetails = $rows } }
                    '*/roleDefinitions' { [pscustomobject]@{ value = $rows; isPartial = $false } }
                    '*/sensors' { @{ value = $rows; '@odata.count' = 3 } }
                    default { @{ results = $rows; recordsCount = 3 } }
                }
            }
        }

        AfterEach { $connectionHttp.Unexpected | Should -BeFalse }

        It 'filters <cmd> once per record and preserves the full cache' -ForEach @(
            @{ cmd = 'Get-XdrExposureManagementInitiative' }
            @{ cmd = 'Get-XdrExposureManagementMetric' }
            @{ cmd = 'Get-XdrConfigurationUnifiedRBACRoleDefinition' }
            @{ cmd = 'Get-XdrEndpointSecurityPolicy' }
            @{ cmd = 'Get-XdrXspmConnector' }
            @{ cmd = 'Get-XdrIdentitySensor' }
        ) {
            $params = @{}
            if ($cmd -eq 'Get-XdrEndpointSecurityPolicy') { $params.Platform = 'Windows' }
            (& $cmd @params -Name 'aLPHA').id | Should -Be 'a'
            ((& $cmd @params).id -join ',') | Should -Be 'a,b,c'
            (& $cmd @params -Name '*ET*').id | Should -Be 'b'
            (& $cmd @params -Name 'G?mma').id | Should -Be 'c'
            ((& $cmd @params -Name 'B*','*pha','A*').id -join ',') | Should -Be 'a,b'
            @(& $cmd @params -Name 'missing*').Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1

            @(& $cmd @params -Force -Name 'missing*').Count | Should -Be 0
            @(& $cmd @params).Count | Should -Be 3
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2
        }

        It 'pipes only matching initiatives and reuses their metric IDs' {
            (Get-XdrExposureManagementInitiative -Name '*PH*' | Get-XdrExposureManagementMetric).id | Should -Be 'b'
            @(Get-XdrExposureManagementInitiative -Name 'A*' | Get-XdrExposureManagementMetric -Name 'A*').Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2
        }

        It 'intersects metric names with a positional initiative ID' {
            (Get-XdrExposureManagementMetric a -Name 'B*').id | Should -Be 'b'
            @(Get-XdrExposureManagementMetric -InitiativeId a -Name 'A*').Count | Should -Be 0
        }

        It 'preserves positional platform binding' {
            (Get-XdrEndpointSecurityPolicy Windows -Name 'Beta').id | Should -Be 'b'
        }

        It 'rejects filtering initiative details and raw roles' {
            { Get-XdrExposureManagementInitiative -InitiativeId a -Name '*' } | Should -Throw -ExceptionType ([System.Management.Automation.ParameterBindingException])
            { Get-XdrConfigurationUnifiedRBACRoleDefinition -Raw -Name '*' } | Should -Throw -ExceptionType ([System.Management.Automation.ParameterBindingException])
            $null = Get-XdrConfigurationUnifiedRBACRoleDefinition -Name 'A*'
            (Get-XdrConfigurationUnifiedRBACRoleDefinition -Raw).value.Count | Should -Be 3
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1
        }
    }
}
