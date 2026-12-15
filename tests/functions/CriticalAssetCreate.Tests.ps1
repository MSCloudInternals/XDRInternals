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
            Mock Update-XdrConnectionSettings {}
            Mock Invoke-RestMethod { [pscustomobject]@{ ruleId = 'synthetic-created' } }
            Mock Clear-XdrCache {}
            Mock Get-XdrConfigurationCriticalAssetManagementClassification {
                [pscustomobject]@{ ruleId = 'synthetic-created'; ruleName = 'Synthetic rule'; isDisabled = $false }
            }
        }

        It 'rejects disabled creation in <parameterSet> with WhatIf set to <preview>' -ForEach @(
            @{ parameterSet = 'Simple'; preview = $false }
            @{ parameterSet = 'Simple'; preview = $true }
            @{ parameterSet = 'Advanced'; preview = $false }
            @{ parameterSet = 'Advanced'; preview = $true }
        ) {
            $ruleParameters = if ($parameterSet -eq 'Simple') { $simpleParameters } else { $advancedParameters }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @ruleParameters -Disabled -WhatIf:$preview -ErrorAction Continue
            } | Should -Throw '*Defender creates rules in an enabled state*No rule was created*'
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 0
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
            Should -Invoke Clear-XdrCache -Exactly -Times 0
            Should -Invoke Get-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 0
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
