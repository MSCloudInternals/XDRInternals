Describe 'Attack disruption device-tag exclusion lifecycle' {
    BeforeEach {
        $id = 'f17723fb-96e9-4ab5-9c72-aa82027c00b7'
        $connection = [pscustomobject]@{
            TenantId = 'tenant-fixture'
            TenantHeader = 'tenant-fixture'
            Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            Headers = @{ 'x-tid' = 'tenant-fixture'; 'tenant-id' = 'tenant-fixture' }
        }
        $tag = @{ TagName = 'LabTag'; ProviderName = 'LabTag'; TagId = 'LabTag'; TagType = 'BuiltIn' }
        $firstFeature = 'IsolateDevice'
        $secondFeature = 'FutureAction'
        $features = [ordered]@{
            $firstFeature = @{ FeatureIdentifier = $firstFeature; IsExcluded = $false; IsExcludedAsPreview = $false; FeatureDisplayName = 'Isolate' }
            $secondFeature = @{ FeatureIdentifier = $secondFeature; IsExcluded = $false; IsExcludedAsPreview = $true; FeatureDisplayName = 'Future' }
        }
        $defaults = '{ "ExclusionType": "DeviceTag", "DefaultIdentifiers": [] }' | ConvertFrom-Json -AsHashtable
        $defaults.DefaultIdentifiers = @(@{ FeaturesExclusions = $features })
        $catalog = '{"rules":[{"actions":[{"actionType":"TaggingAction","isDeleted":false,"value":"LabTag"}]}]}' |
            ConvertFrom-Json -AsHashtable
        $rule = @{
            Id = $id
            Name = 'fixture'
            Notes = 'original notes'
            Identifiers = @(@{ Tag = $tag; FeaturesExclusions = $features; ExcludeFromAllFeatures = $false })
            IsDisabled = $true
        }
        $rows = [System.Collections.Generic.Queue[object]]::new()
        $rowsAfter = [System.Collections.Generic.Queue[object]]::new()
        $writes = [System.Collections.Generic.List[object]]::new()

        Mock Initialize-XdrCollectionReadConnection { $connection } -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot { $connection } -ModuleName XDRInternals
        Mock Get-XdrPortalSettingsObject {
            if ($Uri.EndsWith('/rulesengine/rules')) { return (ConvertTo-Json -InputObject $catalog -Depth 16 | ConvertFrom-Json) }
            if ($Uri.EndsWith('/deviceTag/default')) {
                return (ConvertTo-Json -InputObject $defaults -Depth 16 | ConvertFrom-Json -DateKind String)
            }
            if ($writes.Count) { $source = $rowsAfter } else { $source = $rows }
            return (ConvertTo-Json -InputObject @{ ExclusionType = 'DeviceTag'; Exclusions = $source.Dequeue() } -Depth 16 |
                ConvertFrom-Json -DateKind String)
        } -ModuleName XDRInternals
        Mock Invoke-XdrPortalWriteRequest {
            $writes.Add([pscustomobject]@{ Uri = $Uri; Method = $Method; Body = (ConvertFrom-Json -InputObject $Body -AsHashtable -NoEnumerate) })
        } -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
    }

    It 'creates a disabled rule from the tenant feature catalog and returns its verified ID' {
        $rows.Enqueue(@())
        $created = ConvertTo-Json -InputObject $rule -Depth 16 | ConvertFrom-Json -AsHashtable
        $created.Identifiers[0].FeaturesExclusions[$secondFeature].IsExcluded = $true
        $rowsAfter.Enqueue(@($created))

        $result = New-XdrConfigurationAttackDisruptionDeviceTagExclusion -Name fixture -Notes 'original notes' -DeviceTag LabTag -ExcludedFeature $secondFeature -Enabled $false -Confirm:$false

        $result.Id | Should -BeExactly $id
        $writes.Count | Should -Be 1
        $writes[0].Uri.AbsolutePath | Should -BeExactly '/apiproxy/mtp/exclusionsApi/exclusions/DeviceTag'
        $posted = $writes[0].Body.ExclusionsToAdd[0]
        $posted.IsDisabled | Should -BeTrue
        $posted.Identifiers[0].FeaturesExclusions[$firstFeature].IsExcluded | Should -BeFalse
        $posted.Identifiers[0].FeaturesExclusions[$secondFeature].IsExcluded | Should -BeTrue
        $posted.Identifiers[0].FeaturesExclusions[$secondFeature].IsExcludedAsPreview | Should -BeTrue
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 2 -Exactly -ParameterFilter {
            $ExactTenant -and $TenantId -eq 'tenant-fixture'
        }
    }

    It 'updates the exact rule without changing its unbound settings' {
        $features[$firstFeature].IsExcluded = $true
        $rows.Enqueue(@($rule))
        $edited = ConvertTo-Json -InputObject $rule -Depth 16 | ConvertFrom-Json -AsHashtable
        $edited.Notes = 'updated notes'
        $rowsAfter.Enqueue(@($edited))

        $result = Set-XdrConfigurationAttackDisruptionDeviceTagExclusion -Id $id -Notes 'updated notes' -Confirm:$false

        $result.Notes | Should -BeExactly 'updated notes'
        $writes.Count | Should -Be 1
        $writes[0].Uri.AbsolutePath | Should -BeExactly '/apiproxy/mtp/exclusionsApi/exclusions/DeviceTag/update'
        $writes[0].Body.ExclusionsId | Should -BeExactly $id
        $writes[0].Body.UpdatedExclusion.IsDisabled | Should -BeTrue
        $writes[0].Body.UpdatedExclusion.Identifiers[0].FeaturesExclusions[$firstFeature].IsExcluded | Should -BeTrue
        Should -Invoke Get-XdrPortalSettingsObject -ModuleName XDRInternals -Times 2 -Exactly
    }

    It 'sets the exclude-all flag and selects every current feature' {
        $rows.Enqueue(@($rule))
        $edited = ConvertTo-Json -InputObject $rule -Depth 16 | ConvertFrom-Json -AsHashtable
        $edited.Identifiers[0].ExcludeFromAllFeatures = $true
        foreach ($item in $edited.Identifiers[0].FeaturesExclusions.Values) { $item.IsExcluded = $true }
        $rowsAfter.Enqueue(@($edited))

        $null = Set-XdrConfigurationAttackDisruptionDeviceTagExclusion -Id $id -ExcludeAllFeatures $true -Confirm:$false
        $identifier = $writes[0].Body.UpdatedExclusion.Identifiers[0]
        $identifier.ExcludeFromAllFeatures | Should -BeTrue
        $identifier.FeaturesExclusions[$firstFeature].IsExcluded | Should -BeTrue
        $identifier.FeaturesExclusions[$secondFeature].IsExcluded | Should -BeTrue
    }

    It 'supports a verified exact-ID singleton removal' {
        $rows.Enqueue(@($rule))
        $rowsAfter.Enqueue(@())
        Remove-XdrConfigurationAttackDisruptionDeviceTagExclusion -Id $id -Confirm:$false
        $writes[0].Method | Should -BeExactly 'Delete'
        $writes[0].Body | Should -Be $id
        $writes[0].Body.GetType().IsArray | Should -BeTrue
    }

    It 'rejects unknown feature selectors before writing' {
        $rows.Enqueue(@())
        { New-XdrConfigurationAttackDisruptionDeviceTagExclusion -Name fixture -DeviceTag LabTag -ExcludedFeature Unknown -Confirm:$false } |
            Should -Throw '*absent from the Defender*'
        $writes.Count | Should -Be 0
    }

    It 'rejects a tag missing from the live tag catalog' {
        $rows.Enqueue(@())
        { New-XdrConfigurationAttackDisruptionDeviceTagExclusion -Name fixture -DeviceTag MissingTag -ExcludeAllFeatures $true -Confirm:$false } |
            Should -Throw '*absent from the Defender tag catalog*'
        $writes.Count | Should -Be 0
    }

    It 'rejects creation of a second rule for a tag already in use' {
        $rows.Enqueue(@($rule))
        { New-XdrConfigurationAttackDisruptionDeviceTagExclusion -Name duplicate -DeviceTag LabTag -ExcludeAllFeatures $true -Confirm:$false } |
            Should -Throw '*already has a Defender exclusion rule*'
        $writes.Count | Should -Be 0
    }

    It 'does not consult the catalog when the rule retains an explicitly supplied existing tag' {
        $features[$firstFeature].IsExcluded = $true
        $rows.Enqueue(@($rule))
        $rowsAfter.Enqueue(@($rule))
        $catalog['rules'] = @()
        $null = Set-XdrConfigurationAttackDisruptionDeviceTagExclusion -Id $id -DeviceTag LabTag -Confirm:$false
        $writes.Count | Should -Be 1
        Should -Invoke Get-XdrPortalSettingsObject -ModuleName XDRInternals -Times 2 -Exactly
    }

    It 'rejects a feature catalog with a blank selector name' {
        $defaults.DefaultIdentifiers[0].FeaturesExclusions = '{
            "IsolateDevice": {"FeatureIdentifier":"IsolateDevice","IsExcluded":false,"IsExcludedAsPreview":false},
            " ": {"FeatureIdentifier":" ","IsExcluded":false,"IsExcludedAsPreview":false}
        }' | ConvertFrom-Json -AsHashtable
        $rows.Enqueue(@())
        { New-XdrConfigurationAttackDisruptionDeviceTagExclusion -Name fixture -DeviceTag LabTag -ExcludedFeature IsolateDevice -Confirm:$false } |
            Should -Throw '*blank or ambiguous identifier*'
        $writes.Count | Should -Be 0
    }

    It 'rejects malformed persisted features before writing' {
        $features[$firstFeature].IsExcluded = 'false'
        $rows.Enqueue(@($rule))
        { Set-XdrConfigurationAttackDisruptionDeviceTagExclusion -Id $id -Notes edited -Confirm:$false } |
            Should -Throw '*invalid entry*'
        $writes.Count | Should -Be 0
    }

    It 'rejects a readback with changed feature selections' {
        $rows.Enqueue(@($rule))
        $updated = ConvertTo-Json -InputObject $rule -Depth 16 | ConvertFrom-Json -AsHashtable
        $updated.Notes = 'updated'
        $updated.Identifiers[0].FeaturesExclusions[$firstFeature].IsExcluded = $true
        $rowsAfter.Enqueue(@($updated))
        { Set-XdrConfigurationAttackDisruptionDeviceTagExclusion -Id $id -Notes updated -Confirm:$false } |
            Should -Throw '*did not verify*'
        $writes.Count | Should -Be 1
    }

    It 'does not start read or write operations for WhatIf' {
        New-XdrConfigurationAttackDisruptionDeviceTagExclusion -Name fixture -DeviceTag LabTag -ExcludeAllFeatures $true -WhatIf
        Set-XdrConfigurationAttackDisruptionDeviceTagExclusion -Id $id -Enabled $false -WhatIf
        Remove-XdrConfigurationAttackDisruptionDeviceTagExclusion -Id $id -WhatIf
        Should -Invoke Initialize-XdrCollectionReadConnection -ModuleName XDRInternals -Times 0 -Exactly
        $writes.Count | Should -Be 0
    }

    It 'binds both piped rule IDs and honors WhatIf per item' {
        $ids = @([guid]::NewGuid(), [guid]::NewGuid())
        $rules = foreach ($ruleId in $ids) { [pscustomobject]@{ Id = $ruleId.ToString() } }
        Mock Invoke-XdrAttackDisruptionDeviceTagExclusionChange {} -ModuleName XDRInternals

        $rules | Remove-XdrConfigurationAttackDisruptionDeviceTagExclusion -WhatIf
        Should -Invoke Invoke-XdrAttackDisruptionDeviceTagExclusionChange -ModuleName XDRInternals -Exactly -Times 0

        $rules | Remove-XdrConfigurationAttackDisruptionDeviceTagExclusion -Confirm:$false
        Should -Invoke Invoke-XdrAttackDisruptionDeviceTagExclusionChange -ModuleName XDRInternals -Exactly -Times 2
        foreach ($ruleId in $ids) {
            Should -Invoke Invoke-XdrAttackDisruptionDeviceTagExclusionChange -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Id -eq $ruleId }
        }
    }

    It 'sets both piped rule IDs and emits one verified object per update' {
        $ids = @([guid]::NewGuid(), [guid]::NewGuid())
        $rules = foreach ($ruleId in $ids) { [pscustomobject]@{ Id = $ruleId.ToString() } }
        Mock Invoke-XdrAttackDisruptionDeviceTagExclusionChange {
            [pscustomobject]@{ Id = $Id; Notes = $Changes.Notes }
        } -ModuleName XDRInternals

        @($rules | Set-XdrConfigurationAttackDisruptionDeviceTagExclusion -Notes updated -WhatIf).Count | Should -Be 0
        Should -Invoke Invoke-XdrAttackDisruptionDeviceTagExclusionChange -ModuleName XDRInternals -Exactly -Times 0

        $updated = @($rules | Set-XdrConfigurationAttackDisruptionDeviceTagExclusion -Notes updated -Confirm:$false)
        $updated.Id | Should -Be $ids
        foreach ($rule in $updated) {
            $rule | Should -BeOfType ([pscustomobject])
            $rule.Notes | Should -BeExactly 'updated'
        }
    }
}
