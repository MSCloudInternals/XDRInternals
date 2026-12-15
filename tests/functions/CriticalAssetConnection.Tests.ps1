Describe 'Critical asset rule connection binding' {
    InModuleScope XDRInternals {
        BeforeEach {
            $savedSession = $script:session
            $savedHeaders = $script:headers
            $originalSession = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $originalHeaders = @{ 'x-tid' = 'original'; 'tenant-id' = 'original'; 'X-XSRF-TOKEN' = 'initial' }
            $script:session = $originalSession
            $script:headers = $originalHeaders
            $rule = [pscustomobject]@{
                ruleId = 'rule-1'
                ruleName = 'Synthetic rule'
                ruleDescription = 'Synthetic description'
                ruleDefinition = @{ condition = 'synthetic' }
                actions = @(@{ type = 'synthetic' })
                ruleType = 'CreatedByUser'
                assetType = 'Devices'
                isDisabled = $true
            }
            Mock Update-XdrConnectionSettings {}
            Mock Get-XdrConfigurationCriticalAssetManagementClassification { $rule }
            Mock Clear-XdrCache {}
            Mock Invoke-RestMethod {}
        }

        AfterEach {
            $script:session = $savedSession
            $script:headers = $savedHeaders
        }

        It 'writes once with the original rule and connection and reads back with PassThru' {
            $result = Set-XdrConfigurationCriticalAssetManagementClassification -RuleId $rule.ruleId -Enabled $true -PassThru -Confirm:$false
            $result.ruleId | Should -Be $rule.ruleId
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $payload = $Body | ConvertFrom-Json
                $Method -eq 'Patch' -and $Uri -like '*/assetrules/rule-1/metadata' -and
                    [object]::ReferenceEquals($WebSession, $originalSession) -and $Headers['x-tid'] -eq 'original' -and
                    $payload.ruleId -eq 'rule-1' -and $payload.ruleName -eq 'Synthetic rule' -and
                    $payload.ruleDescription -eq 'Synthetic description' -and $payload.ruleType -eq 'CreatedByUser' -and
                    $payload.assetType -eq 'Devices' -and $payload.ruleDefinition.condition -eq 'synthetic' -and
                    $payload.actions[0].type -eq 'synthetic' -and $payload.isDisabled -eq $false
            }
            Should -Invoke Get-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 2 -ParameterFilter { $Force }
            Should -Invoke Clear-XdrCache -Exactly -Times 1
        }

        It 'continues with the same connection when the XSRF token refreshes' {
            Mock Get-XdrConfigurationCriticalAssetManagementClassification {
                $script:headers['X-XSRF-TOKEN'] = 'refreshed'
                $rule
            }
            Set-XdrConfigurationCriticalAssetManagementClassification -RuleId $rule.ruleId -Enabled $true -Confirm:$false
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { $Headers['X-XSRF-TOKEN'] -eq 'refreshed' }
        }

        It 'rejects a connection switch after confirmation before dispatch' {
            Mock Write-Verbose {
                $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            } -ParameterFilter { $Message -like 'Updating critical asset management rule:*' }
            {
                Set-XdrConfigurationCriticalAssetManagementClassification -RuleId $rule.ruleId -Enabled $true -Confirm:$false -Verbose
            } | Should -Throw '*connection changed*start a new invocation*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
            Should -Invoke Clear-XdrCache -Exactly -Times 0
        }

        It 'declines WhatIf without a write or cache invalidation' {
            Set-XdrConfigurationCriticalAssetManagementClassification -RuleId $rule.ruleId -Enabled $true -WhatIf
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
            Should -Invoke Clear-XdrCache -Exactly -Times 0
        }

        It 'keeps complete pipeline input and skips a rule already in the desired state' {
            $unchanged = $rule | Set-XdrConfigurationCriticalAssetManagementClassification -Enabled $false -PassThru -Confirm:$false
            $unchanged.ruleId | Should -Be $rule.ruleId
            $rule | Set-XdrConfigurationCriticalAssetManagementClassification -Enabled $true -Confirm:$false
            Should -Invoke Get-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 0
            Should -Invoke Invoke-RestMethod -Exactly -Times 1
        }

        It 'stops before dispatch if preflight replaces the <part>' -ForEach @(
            @{ part = 'session' }
            @{ part = 'headers' }
            @{ part = 'tenant' }
        ) {
            Mock Get-XdrConfigurationCriticalAssetManagementClassification {
                switch ($part) {
                    'session' { $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new() }
                    'headers' { $script:headers = $script:headers.Clone() }
                    'tenant' { $script:headers['tenant-id'] = 'replacement' }
                }
                $rule
            }
            {
                [pscustomobject]@{ ruleId = $rule.ruleId } |
                    Set-XdrConfigurationCriticalAssetManagementClassification -Enabled $true -Confirm:$false
            } | Should -Throw '*connection changed*start a new invocation*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
            Should -Invoke Clear-XdrCache -Exactly -Times 0
        }

        It 'stops the invocation if a later pipeline record arrives under a new connection' {
            {
                & {
                    $rule
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $rule
                } | Set-XdrConfigurationCriticalAssetManagementClassification -Enabled $true -Confirm:$false
            } | Should -Throw '*connection changed*start a new invocation*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 1
        }

        It 'does not read back or clear the replacement tenant cache after a successful PATCH' {
            Mock Invoke-RestMethod {
                $script:headers = @{ 'x-tid' = 'replacement'; 'tenant-id' = 'replacement' }
            }
            {
                Set-XdrConfigurationCriticalAssetManagementClassification -RuleId $rule.ruleId -Enabled $true -PassThru -Confirm:$false
            } | Should -Throw '*updated*connection changed*readback*'
            Should -Invoke Get-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 1
            Should -Invoke Clear-XdrCache -Exactly -Times 1 -ParameterFilter { $TenantId -eq 'original' }
        }

        It 'retains the transport error and skips readback and cache invalidation on failure' {
            Mock Invoke-RestMethod { throw 'synthetic transport failure' }
            {
                Set-XdrConfigurationCriticalAssetManagementClassification -RuleId $rule.ruleId -Enabled $true -PassThru -Confirm:$false -ErrorAction Stop
            } | Should -Throw '*Failed to update*synthetic transport failure*'
            Should -Invoke Get-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 1
            Should -Invoke Clear-XdrCache -Exactly -Times 0
        }

        It 'rejects an unconfirmed redirect before readback or cache invalidation' {
            Mock Invoke-XdrPortalWriteRequest { throw 'Defender returned HTTP 307. The write outcome is unconfirmed.' }
            {
                Set-XdrConfigurationCriticalAssetManagementClassification -RuleId $rule.ruleId -Enabled $true -PassThru -Confirm:$false -ErrorAction Stop
            } | Should -Throw '*HTTP 307*write outcome is unconfirmed*'
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1
            Should -Invoke Get-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 1
            Should -Invoke Clear-XdrCache -Exactly -Times 0
        }
    }
}
