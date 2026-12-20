Describe 'Defender OAuth app exclusion mutations' {
    BeforeEach {
        $appId = 'c16daa63-5730-428d-82cd-628c5e7aad9f'
        $objectId = 'f92bde7a-50a3-4beb-b771-3ccec136450f'
        $id = 'acb96cf4-3f28-4779-be6b-e39d72c6f6c7'
        $appTenant = '644cc641-66a8-4f52-87d5-3c2431424487'
        $extraObject = 'd228ab91-b8db-4f77-994c-823cf1d6e9b3'
        $boundConnection = [pscustomobject]@{
            TenantId = 'tenant-fixture'
            TenantHeader = 'tenant-fixture'
            Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            Headers = @{ 'x-tid' = 'tenant-fixture'; 'tenant-id' = 'tenant-fixture' }
        }
        $app = [ordered]@{ AppId = $appId; ObjectId = $objectId; DisplayName = 'Fixture'; ProviderSource = 'Microsoft'; TenantId = $appTenant }
        $extra = [ordered]@{ AppId = '0a1dbbec-8d5d-4ec8-bc47-283b49354aa8'; ObjectId = $extraObject; DisplayName = 'Other app'; ProviderSource = 'Microsoft' }
        $rule = [ordered]@{ Id = $id; Name = 'Fixture'; Notes = 'Disposable fixture'; IsDisabled = $false; Identifiers = @($app) }
        $replies = [System.Collections.Generic.Queue[object]]::new()
        $writes = [System.Collections.Generic.List[object]]::new()

        Mock Initialize-XdrCollectionReadConnection { $boundConnection } -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot { $boundConnection } -ModuleName XDRInternals
        Mock Get-XdrPortalSettingsObject {
            $response = @{ ExclusionType = 'OAuthApplication'; Exclusions = $replies.Dequeue() }
            ConvertTo-Json -InputObject $response -Depth 16 | ConvertFrom-Json -NoEnumerate
        } -ModuleName XDRInternals
        Mock Invoke-XdrPortalWriteRequest {
            $writes.Add([pscustomobject]@{ Method = $Method; Uri = $Uri; Body = ConvertFrom-Json -InputObject $Body -AsHashtable -NoEnumerate })
        } -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
    }

    It 'posts native application identifiers and verifies the assigned ID' {
        $replies.Enqueue(@())
        $replies.Enqueue(@($rule))

        $result = New-XdrConfigurationOAuthAppExclusion -AppId $appId -ObjectId $objectId -DisplayName Fixture -Notes 'Disposable fixture' -AppTenantId $appTenant -Confirm:$false

        $result.Id | Should -BeExactly $id
        $writes.Count | Should -Be 1
        $writes[0].Method | Should -BeExactly 'Post'
        $writes[0].Uri.AbsolutePath | Should -BeExactly '/apiproxy/mtp/exclusionsApi/exclusions/OAuthApplication/specific-exclusion'
        $posted = $writes[0].Body.ExclusionsToAdd[0].identifiers[0]
        $posted.AppId | Should -BeExactly $appId
        $posted.ObjectId | Should -BeExactly $objectId
        $posted.TenantId | Should -BeExactly $appTenant
        $posted.ProviderSource | Should -BeExactly 'Microsoft'
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $ExactTenant -and $TenantId -eq 'tenant-fixture'
        }
    }

    It 'verifies a persisted identifier containing only the native ID pair' {
        $rule.Identifiers = @([ordered]@{ AppId = $appId; ObjectId = $objectId })
        $replies.Enqueue(@())
        $replies.Enqueue(@($rule))

        $created = New-XdrConfigurationOAuthAppExclusion -AppId $appId -ObjectId $objectId -DisplayName Fixture -Notes 'Disposable fixture' -AppTenantId $appTenant -Confirm:$false

        $created.Id | Should -BeExactly $id
        (@($created.Identifiers[0].PSObject.Properties).Count) | Should -Be 2
    }

    It 'omits the publisher tenant when the preview supplied none' {
        $app.Remove('TenantId')
        $rule.Notes = ''
        $replies.Enqueue(@())
        $replies.Enqueue(@($rule))
        $null = New-XdrConfigurationOAuthAppExclusion -AppId $appId -ObjectId $objectId -DisplayName Fixture -Confirm:$false
        $writes[0].Body.ExclusionsToAdd[0].identifiers[0].Contains('TenantId') | Should -BeFalse
    }

    It 'rejects an app with an existing exclusion before sending a request' {
        $replies.Enqueue(@($rule))
        { New-XdrConfigurationOAuthAppExclusion -AppId $appId -ObjectId $objectId -DisplayName Duplicate -Confirm:$false } |
            Should -Throw '*already has a Defender OAuth app exclusion*'
        $writes.Count | Should -Be 0
    }

    It 'deletes an exact single rule ID and verifies absence' {
        $replies.Enqueue(@($rule))
        $replies.Enqueue(@())
        Remove-XdrConfigurationOAuthAppExclusion -Id $id -Confirm:$false

        $writes[0].Method | Should -BeExactly 'Delete'
        $writes[0].Body.GetType().IsArray | Should -BeTrue
        $writes[0].Body | Should -BeExactly $id
    }

    It 'preserves other apps when removing one app in a multi-app rule' {
        $rule.Identifiers = @($app, $extra)
        $replies.Enqueue(@($rule))
        $modified = [ordered]@{ Id = $id; Name = $rule.Name; Notes = $rule.Notes; IsDisabled = $false; Identifiers = @($extra) }
        $replies.Enqueue(@($modified))
        Remove-XdrConfigurationOAuthAppExclusion -Id $id -ObjectId $objectId -Confirm:$false

        $writes.Count | Should -Be 1
        $writes[0].Method | Should -BeExactly 'Post'
        $writes[0].Uri.AbsolutePath | Should -BeExactly '/apiproxy/mtp/exclusionsApi/exclusions/OAuthApplication/specific-exclusion/update'
        $writes[0].Body.ExclusionsId | Should -BeExactly $id
        $writes[0].Body.UpdatedExclusion.identifiers.GetType().IsArray | Should -BeTrue
        $writes[0].Body.UpdatedExclusion.identifiers[0].ObjectId | Should -BeExactly $extraObject
    }

    It 'rejects readback that replaced the retained app' {
        $rule.Identifiers = @($app, $extra)
        $replies.Enqueue(@($rule))
        $replacement = [ordered]@{
            AppId = '3edc12be-3ad2-4bf3-beee-76ca0041a096'
            ObjectId = '41eaf79f-af6d-4e0c-8711-ce3c2afa22c7'
            DisplayName = 'Unexpected app'
            ProviderSource = 'Microsoft'
        }
        $modified = [ordered]@{ Id = $id; Name = $rule.Name; Notes = $rule.Notes; IsDisabled = $false; Identifiers = @($replacement) }
        $replies.Enqueue(@($modified))

        { Remove-XdrConfigurationOAuthAppExclusion -Id $id -ObjectId $objectId -Confirm:$false } |
            Should -Throw '*did not verify the retained app identifiers*'
        $writes.Count | Should -Be 1
    }

    It 'accepts a retained identifier whose fields were reordered and recased' {
        $rule.Identifiers = @($app, $extra)
        $replies.Enqueue(@($rule))
        $recased = [ordered]@{ providerSource = 'Microsoft'; displayName = $extra.DisplayName; objectId = $extraObject; appId = $extra.AppId }
        $modified = [ordered]@{ Id = $id; Name = $rule.Name; Notes = $rule.Notes; IsDisabled = $false; Identifiers = @($recased) }
        $replies.Enqueue(@($modified))

        Remove-XdrConfigurationOAuthAppExclusion -Id $id -ObjectId $objectId -Confirm:$false
        $writes.Count | Should -Be 1
    }

    It 'rejects an unmatched object ID before writing' {
        $replies.Enqueue(@($rule))
        { Remove-XdrConfigurationOAuthAppExclusion -Id $id -ObjectId $extraObject -Confirm:$false } |
            Should -Throw '*does not identify exactly one app*'
        $writes.Count | Should -Be 0
    }

    It 'preserves camelCase rule field names in the public result' {
        $camel = [ordered]@{ id = $id; name = $rule.Name; notes = $rule.Notes; isDisabled = $false; identifiers = @($app) }
        $replies.Enqueue(@())
        $replies.Enqueue(@($camel))
        $created = New-XdrConfigurationOAuthAppExclusion -AppId $appId -ObjectId $objectId -DisplayName Fixture -Notes 'Disposable fixture' -Confirm:$false
        $created.id | Should -BeExactly $id
        ($created.PSObject.Properties.Name -ccontains 'Id') | Should -BeFalse
    }

    It 'deletes a row with native camelCase keys' {
        $camel = [ordered]@{ id = $id; name = $rule.Name; notes = $rule.Notes; identifiers = @($app) }
        $replies.Enqueue(@($camel))
        $replies.Enqueue(@())
        Remove-XdrConfigurationOAuthAppExclusion -Id $id -Confirm:$false
        $writes[0].Body | Should -BeExactly $id
    }

    It 'allows an unrelated legacy row containing only an application ID' {
        $old = [ordered]@{ Id = '062a7a5a-f0e8-4c5f-b4e7-d84825111be6'; Identifiers = @(@{ AppId = $extra.AppId }) }
        $replies.Enqueue(@($old))
        $replies.Enqueue(@($old, $rule))
        $created = New-XdrConfigurationOAuthAppExclusion -AppId $appId -ObjectId $objectId -DisplayName Fixture -Notes 'Disposable fixture' -Confirm:$false
        $created.Id | Should -BeExactly $id
    }

    It 'does not connect or write in WhatIf' {
        New-XdrConfigurationOAuthAppExclusion -AppId $appId -ObjectId $objectId -DisplayName Fixture -WhatIf
        Remove-XdrConfigurationOAuthAppExclusion -Id $id -ObjectId $objectId -WhatIf
        Should -Invoke Initialize-XdrCollectionReadConnection -ModuleName XDRInternals -Times 0 -Exactly
        $writes.Count | Should -Be 0
    }

    It 'binds both piped rule IDs and honors WhatIf per item' {
        $ids = @([guid]::NewGuid(), [guid]::NewGuid())
        $rules = foreach ($ruleId in $ids) { [pscustomobject]@{ Id = $ruleId.ToString() } }
        Mock Invoke-XdrOAuthAppExclusionChange {} -ModuleName XDRInternals

        $rules | Remove-XdrConfigurationOAuthAppExclusion -WhatIf
        Should -Invoke Invoke-XdrOAuthAppExclusionChange -ModuleName XDRInternals -Exactly -Times 0

        $rules | Remove-XdrConfigurationOAuthAppExclusion -Confirm:$false
        Should -Invoke Invoke-XdrOAuthAppExclusionChange -ModuleName XDRInternals -Exactly -Times 2
        foreach ($ruleId in $ids) {
            Should -Invoke Invoke-XdrOAuthAppExclusionChange -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Id -eq $ruleId }
        }
    }
}
