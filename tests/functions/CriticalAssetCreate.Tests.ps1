Describe 'Critical asset rule creation' {
    InModuleScope XDRInternals {
        BeforeEach {
            $createParameters = @{
                RuleName = 'Synthetic rule'
                RuleDescription = 'Synthetic description'
                AssetType = 'Devices'
                CriticalityLevel = 'Low'
                Confirm = $false
            }
            $simpleParameters = @{
                Property = 'Tags'
                Operator = 'Contains'
                Value = 'synthetic'
            }
            $advancedParameters = @{
                RuleDefinition = @{
                    conditionType = 'Operational'
                    logicalOperator = 'AND'
                    conditions = @(@{
                        conditionType = 'Simple'
                        predicate = @{ property = 'Tags'; operator = 'Contains'; value = @('synthetic') }
                    })
                }
            }
            $savedSession = $script:session
            $savedHeaders = $script:headers
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ 'x-tid' = 'original'; 'tenant-id' = 'original' }
            Mock Update-XdrConnectionSettings {}
            Mock Invoke-XdrPortalWriteRequest { [pscustomobject]@{ ruleId = 'synthetic-created' } }
            Mock Set-XdrConfigurationCriticalAssetManagementClassification {
                [pscustomobject]@{ ruleId = 'synthetic-created'; ruleName = 'Synthetic rule'; isDisabled = $true }
            }
            Mock Remove-XdrConfigurationCriticalAssetManagementClassification {}
            Mock Invoke-RestMethod { [pscustomobject]@{ ruleId = 'synthetic-created' } }
            Mock Clear-XdrCache {}
            Mock Get-XdrConfigurationCriticalAssetManagementClassification {
                [pscustomobject]@{ ruleId = 'synthetic-created'; ruleName = 'Synthetic rule'; isDisabled = $false }
            }
        }

        AfterEach {
            $script:session = $savedSession
            $script:headers = $savedHeaders
        }

        It 'creates and then verifies a disabled rule for <parameterSet> with PassThru set to <pass>' -ForEach @(
            @{ parameterSet = 'Simple'; pass = $false }
            @{ parameterSet = 'Advanced'; pass = $true }
        ) {
            $ruleParameters = if ($parameterSet -eq 'Simple') { $simpleParameters } else { $advancedParameters }
            $result = New-XdrConfigurationCriticalAssetManagementClassification @createParameters @ruleParameters -Disabled -PassThru:$pass
            $result.ruleId | Should -Be 'synthetic-created'
            if ($pass) { $result.isDisabled | Should -BeTrue }
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1 -ParameterFilter {
                $payload = $Body | ConvertFrom-Json
                $Method -eq 'Post' -and $payload.isDisabled -and $payload.ruleName -eq 'Synthetic rule'
            }
            Should -Invoke Set-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 1 -ParameterFilter {
                $RuleId -eq 'synthetic-created' -and -not $Enabled -and $PassThru
            }
            Should -Invoke Remove-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 0
        }

        It 'skips creation and the disable under WhatIf' {
            New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled -WhatIf
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
            Should -Invoke Set-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 0
        }

        It 'stops if the POST does not identify the new rule' {
            Mock Invoke-XdrPortalWriteRequest {}
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*did not return a rule ID*'
            Should -Invoke Set-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 0
            Should -Invoke Remove-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 0
        }

        It 'does not attempt to disable or remove a rule after an unconfirmed create' {
            Mock Invoke-XdrPortalWriteRequest { throw 'synthetic create error' }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*Failed to create*synthetic create error*'
            Should -Invoke Set-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 0
            Should -Invoke Remove-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 0
        }

        It 'removes only the new rule when the disable is unconfirmed' {
            Mock Set-XdrConfigurationCriticalAssetManagementClassification {
                [pscustomobject]@{ ruleId = 'synthetic-created'; isDisabled = $false }
            }
            Mock Get-XdrConfigurationCriticalAssetManagementClassification {}
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*synthetic-created*new rule was removed*'
            Should -Invoke Remove-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 1 -ParameterFilter {
                $InputObject.ruleId -eq 'synthetic-created' -and $Force
            }
        }

        It 'marks cleanup unverified when the removed rule is still visible' {
            Mock Set-XdrConfigurationCriticalAssetManagementClassification { throw 'synthetic disable error' }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*synthetic-created*synthetic disable error*Removal could not be verified*'
            Should -Invoke Remove-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 1
        }

        It 'preserves the created rule ID and stops when the connection changed after the POST' {
            Mock Invoke-XdrPortalWriteRequest {
                $script:headers = @{ 'x-tid' = 'replacement'; 'tenant-id' = 'replacement' }
                [pscustomobject]@{ ruleId = 'synthetic-created' }
            }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*synthetic-created*connection changed*Reconnect to the original tenant*'
            Should -Invoke Set-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 0
            Should -Invoke Remove-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 0
        }

        It 'preserves enabled creation and returns the created rule ID' {
            $result = New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters
            $result.ruleId | Should -Be 'synthetic-created'
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $payload = $Body | ConvertFrom-Json
                $Method -eq 'Post' -and $Uri -like '*/xspmatlas/assetrules' -and
                    $payload.isDisabled -is [bool] -and $payload.isDisabled -eq $false -and
                    $payload.ruleDefinition.conditions[0].predicate.property -eq 'Tags'
            }
            Should -Invoke Clear-XdrCache -Exactly -Times 1
        }

        It 'accepts an explicit false switch and preserves advanced PassThru' {
            $result = New-XdrConfigurationCriticalAssetManagementClassification @createParameters @advancedParameters -Disabled:$false -PassThru
            $result.ruleName | Should -Be 'Synthetic rule'
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $payload = $Body | ConvertFrom-Json
                $payload.isDisabled -is [bool] -and $payload.isDisabled -eq $false -and
                    $payload.ruleDefinition.conditions[0].predicate.value[0] -eq 'synthetic'
            }
            Should -Invoke Get-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 1 -ParameterFilter {
                $Force -and $RuleId -eq 'synthetic-created'
            }
        }

        It 'honors WhatIf for an ordinary enabled rule' {
            New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -WhatIf
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
            Should -Invoke Clear-XdrCache -Exactly -Times 0
        }
    }
}
