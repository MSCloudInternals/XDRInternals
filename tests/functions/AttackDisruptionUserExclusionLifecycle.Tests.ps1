Describe 'Attack disruption specific-user exclusions' {
    BeforeEach {
        $ruleId = '7c19ce45-8f7b-4dae-81a2-3e5821a8e310'
        $aad = '8e9d7d09-ab7d-4da7-99f7-a9d24f4e0373'
        $sid = 'S-1-5-21-100-101-102-200'
        $notes = 'Synthetic lab fixture'
        $boundConnection = [pscustomobject]@{
            TenantId = 'tenant-fixture'; TenantHeader = 'tenant-fixture'
            Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            Headers = @{ 'x-tid' = 'tenant-fixture'; 'tenant-id' = 'tenant-fixture' }
        }
        $rule = [ordered]@{
            Id = $ruleId; Name = 'Fixture user'; Notes = $notes; IsDisabled = $false
            Identifiers = @([ordered]@{ ProviderSource = 'Microsoft'; AadId = $aad; DisplayName = 'Fixture user' })
        }
        $reads = [System.Collections.Generic.Queue[object]]::new()
        $writes = [System.Collections.Generic.List[object]]::new()
        Mock Initialize-XdrCollectionReadConnection { $boundConnection } -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot { $boundConnection } -ModuleName XDRInternals
        Mock Get-XdrPortalSettingsObject {
            ConvertTo-Json -InputObject @{ ExclusionType = 'Identity'; Exclusions = $reads.Dequeue() } -Depth 12 |
                ConvertFrom-Json -NoEnumerate
        } -ModuleName XDRInternals
        Mock Invoke-XdrPortalWriteRequest {
            $writes.Add([pscustomobject]@{
                Method = $Method; Uri = $Uri
                Payload = ConvertFrom-Json -InputObject $Body -AsHashtable -NoEnumerate
            })
        } -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
    }

    It 'creates a Microsoft exclusion using the verified native persisted fields' {
        $reads.Enqueue(@())
        $reads.Enqueue(@($rule))

        $result = New-XdrConfigurationAttackDisruptionUserExclusion -DisplayName 'Fixture user' -AadId $aad -Notes $notes -Confirm:$false

        $result.Id | Should -BeExactly $ruleId
        $writes.Count | Should -Be 1
        $writes[0].Uri.AbsolutePath | Should -BeExactly '/apiproxy/mtp/exclusionsApi/exclusions/Identity'
        $writes[0].Payload.ExclusionsToAdd[0].identifiers[0].AadId | Should -BeExactly $aad
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $ExactTenant -and $TenantId -eq 'tenant-fixture' -and $CacheKey -eq 'GetXdrConfigurationAttackDisruptionExclusionIdentitySpecific'
        }
    }

    It 'rejects a hybrid duplicate when the existing rule uses only the SID' {
        $rule.Identifiers[0].Remove('AadId')
        $rule.Identifiers[0].Id = $sid
        $reads.Enqueue(@($rule))

        { New-XdrConfigurationAttackDisruptionUserExclusion -DisplayName 'Fixture user' -AadId $aad -Sid $sid -Confirm:$false } |
            Should -Throw '*already has a Defender XDR exclusion*'
        $writes.Count | Should -Be 0
    }

    It 'uses the native AWS IAM ARN representation' {
        $reads.Enqueue(@())
        $rule.Identifiers = @(@{ ProviderSource = 'AWS IAM'; Arn = 'arn:aws:iam:-:123456789012:user/fixture' })
        $reads.Enqueue(@($rule))
        $null = New-XdrConfigurationAttackDisruptionUserExclusion -DisplayName 'Fixture user' -AwsArn 'arn:aws:iam::123456789012:user/fixture' -Notes $notes -Confirm:$false
        $posted = $writes[0].Payload.ExclusionsToAdd[0].identifiers[0]
        $posted.ProviderSource | Should -BeExactly 'AWS IAM'
        $posted.DomainName | Should -BeExactly 'AWS IAM'
        $posted.Arn | Should -BeExactly 'arn:aws:iam:-:123456789012:user/fixture'
    }

    It 'forwards an Okta user ID as an opaque string' {
        $reads.Enqueue(@())
        $rule.Identifiers = @(@{ ProviderSource = 'Okta'; OktaUserId = '00uFixture' })
        $reads.Enqueue(@($rule))
        $null = New-XdrConfigurationAttackDisruptionUserExclusion -DisplayName 'Fixture user' -OktaUserId '00uFixture' -DomainName 'corp.example.test' -Notes $notes -Confirm:$false
        $posted = $writes[0].Payload.ExclusionsToAdd[0].identifiers[0]
        $posted.ProviderSource | Should -BeExactly 'Okta'
        $posted.OktaUserId | Should -BeExactly '00uFixture'
        $posted.DomainName | Should -BeExactly 'corp.example.test'
    }

    It 'does not verify a different persisted Microsoft identity' {
        $reads.Enqueue(@())
        $rule.Identifiers[0].AadId = 'a458568c-179c-40c4-ac99-e4efcc458d06'
        $reads.Enqueue(@($rule))

        { New-XdrConfigurationAttackDisruptionUserExclusion -DisplayName 'Fixture user' -AadId $aad -Notes $notes -Confirm:$false } |
            Should -Throw '*did not verify a unique newly added user exclusion*'
        $writes.Count | Should -Be 1
    }

    It 'deletes the exact rule ID in a singleton JSON array' {
        $reads.Enqueue(@($rule))
        $reads.Enqueue(@())

        Remove-XdrConfigurationAttackDisruptionUserExclusion -Id $ruleId -Confirm:$false

        $writes.Count | Should -Be 1
        $writes[0].Method | Should -BeExactly 'Delete'
        $writes[0].Payload.GetType().IsArray | Should -BeTrue
        $writes[0].Payload | Should -BeExactly $ruleId
    }

    It 'does not connect under valid previews or incomplete Microsoft input' {
        New-XdrConfigurationAttackDisruptionUserExclusion -DisplayName 'Fixture user' -Sid $sid -WhatIf
        New-XdrConfigurationAttackDisruptionUserExclusion -DisplayName 'Fixture user' -AwsArn 'arn:aws:iam::123456789012:user/fixture' -WhatIf
        New-XdrConfigurationAttackDisruptionUserExclusion -DisplayName 'Fixture user' -OktaUserId '00uFixture' -WhatIf
        Remove-XdrConfigurationAttackDisruptionUserExclusion -Id $ruleId -WhatIf
        { New-XdrConfigurationAttackDisruptionUserExclusion -DisplayName 'Fixture user' -WhatIf } |
            Should -Throw '*user object ID, an account SID, or both*'
        Should -Invoke Initialize-XdrCollectionReadConnection -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'binds both piped rule IDs and honors WhatIf per item' {
        $ids = @([guid]::NewGuid(), [guid]::NewGuid())
        $rules = foreach ($ruleId in $ids) { [pscustomobject]@{ Id = $ruleId.ToString() } }
        Mock Invoke-XdrAttackDisruptionUserExclusionChange {} -ModuleName XDRInternals

        $rules | Remove-XdrConfigurationAttackDisruptionUserExclusion -WhatIf
        Should -Invoke Invoke-XdrAttackDisruptionUserExclusionChange -ModuleName XDRInternals -Exactly -Times 0

        $rules | Remove-XdrConfigurationAttackDisruptionUserExclusion -Confirm:$false
        Should -Invoke Invoke-XdrAttackDisruptionUserExclusionChange -ModuleName XDRInternals -Exactly -Times 2
        foreach ($ruleId in $ids) {
            Should -Invoke Invoke-XdrAttackDisruptionUserExclusionChange -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Id -eq $ruleId }
        }
    }
}
