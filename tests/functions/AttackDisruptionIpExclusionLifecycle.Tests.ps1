Describe 'Attack disruption IP exclusion lifecycle' {
    BeforeEach {
        $id = 'f17723fb-96e9-4ab5-9c72-aa82027c00b7'
        $connection = [pscustomobject]@{
            TenantId = 'tenant-fixture'
            TenantHeader = 'tenant-fixture'
            Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            Headers = @{ 'x-tid' = 'tenant-fixture'; 'tenant-id' = 'tenant-fixture' }
        }
        $addresses = @('192.0.2.123', '198.51.100.128/28', '2001:db8::123', '2001:db8:123::/64')
        $rule = [ordered]@{
            Id = $id
            Name = 'fixture'
            Notes = 'fixture notes'
            Identifiers = @($addresses | ForEach-Object { [ordered]@{ Address = $_ } })
            IsDisabled = $false
        }
        $replies = [System.Collections.Generic.Queue[object]]::new()

        Mock Initialize-XdrCollectionReadConnection { $connection } -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot { $connection } -ModuleName XDRInternals
        Mock Get-XdrPortalSettingsObject { ConvertTo-Json -InputObject ($replies.Dequeue()) -Depth 16 | ConvertFrom-Json } -ModuleName XDRInternals
        Mock Invoke-XdrPortalWriteRequest {} -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
    }

    It 'creates one mixed address rule using the native JSON and verifies and returns its new ID' {
        $replies.Enqueue(@{ ExclusionType = 'IP'; Exclusions = @() })
        $replies.Enqueue(@{ ExclusionType = 'IP'; Exclusions = @($rule) })

        $result = New-XdrConfigurationAttackDisruptionIpExclusion -Name fixture -Notes 'fixture notes' -Address $addresses -Confirm:$false
        $result.Id | Should -BeExactly $id
        ($result.Identifiers | ForEach-Object { $_.Address }) | Should -Be $addresses

        Should -Invoke Get-XdrPortalSettingsObject -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter { $RejectPartialResponse }
        Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $item = (ConvertFrom-Json -InputObject $Body).ExclusionsToAdd
            $Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/IP' -and $Method -ceq 'Post' -and
                $item -is [array] -and $item.Length -eq 1 -and $item[0].name -ceq 'fixture' -and $item[0].notes -ceq 'fixture notes' -and
                (($item[0].identifiers | ForEach-Object { $_.address }) -join ',') -ceq ($addresses -join ',') -and
                [object]::ReferenceEquals($connection.Session, $WebSession)
        }
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
            $ExactTenant -and $TenantId -eq 'tenant-fixture'
        }
    }

    It 'rejects a <Reason> create readback without returning a verified rule' -ForEach @(
        @{ Reason = 'non-scalar note'; Field = 'Notes'; Replacement = @('fixture notes') }
        @{ Reason = 'altered note'; Field = 'Notes'; Replacement = "fixture notes$([char]0)" }
        @{ Reason = 'altered name'; Field = 'Name'; Replacement = "fix$([char]0xAD)ture" }
        @{ Reason = 'disabled rule'; Field = 'IsDisabled'; Replacement = $true }
        @{ Reason = 'non-Boolean status'; Field = 'IsDisabled'; Replacement = 'false' }
    ) {
        $rule[$Field] = $Replacement
        $replies.Enqueue(@{ ExclusionType = 'IP'; Exclusions = @() })
        $replies.Enqueue(@{ ExclusionType = 'IP'; Exclusions = @($rule) })
        { New-XdrConfigurationAttackDisruptionIpExclusion -Name fixture -Notes 'fixture notes' -Address $addresses -Confirm:$false } |
            Should -Throw '*did not verify a unique newly created IP exclusion*'
        Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'sends the exact verified ID as a singleton JSON array and confirms deletion' {
        $replies.Enqueue(@{ ExclusionType = 'IP'; Exclusions = @($rule) })
        $replies.Enqueue(@{ ExclusionType = 'IP'; Exclusions = @() })

        Remove-XdrConfigurationAttackDisruptionIpExclusion -Id $id -Confirm:$false

        Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Method -eq 'Delete' -and $Body -ceq ('["' + $id + '"]')
        }
        Should -Invoke Get-XdrPortalSettingsObject -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'rejects a missing removal target before transport or cache changes' {
        $replies.Enqueue(@{ ExclusionType = 'IP'; Exclusions = @() })
        { Remove-XdrConfigurationAttackDisruptionIpExclusion -Id $id -Confirm:$false } | Should -Throw '*does not exist*'
        Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects duplicate rule IDs before sending a removal' {
        $replies.Enqueue(@{ ExclusionType = 'IP'; Exclusions = @($rule, $rule) })
        { Remove-XdrConfigurationAttackDisruptionIpExclusion -Id $id -Confirm:$false } | Should -Throw '*duplicate rule ID*'
        Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'reports a submitted removal that is still present and invalidates both caches' {
        $replies.Enqueue(@{ ExclusionType = 'IP'; Exclusions = @($rule) })
        $replies.Enqueue(@{ ExclusionType = 'IP'; Exclusions = @($rule) })

        { Remove-XdrConfigurationAttackDisruptionIpExclusion -Id $id -Confirm:$false } | Should -Throw '*did not verify removal*'
        Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'does not reconnect or send requests on either WhatIf path' {
        New-XdrConfigurationAttackDisruptionIpExclusion -Name fixture -Address $addresses -WhatIf
        Remove-XdrConfigurationAttackDisruptionIpExclusion -Id $id -WhatIf
        Should -Invoke Initialize-XdrCollectionReadConnection -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects invalid address <Value> before connection' -ForEach @(
        @{ Value = '192.0.2.10-192.0.2.12' }
        @{ Value = '198.51.100.128/33' }
        @{ Value = '2001:db8::/129' }
        @{ Value = 'fe80::1%7' }
        @{ Value = '[2001:db8::1]' }
    ) {
        { New-XdrConfigurationAttackDisruptionIpExclusion -Name fixture -Address $Value -Confirm:$false } | Should -Throw
        Should -Invoke Initialize-XdrCollectionReadConnection -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'binds both piped rule IDs and honors WhatIf per item' {
        $ids = @([guid]::NewGuid(), [guid]::NewGuid())
        $rules = foreach ($ruleId in $ids) { [pscustomobject]@{ Id = $ruleId.ToString() } }
        Mock Invoke-XdrAttackDisruptionIpExclusionChange {} -ModuleName XDRInternals

        $rules | Remove-XdrConfigurationAttackDisruptionIpExclusion -WhatIf
        Should -Invoke Invoke-XdrAttackDisruptionIpExclusionChange -ModuleName XDRInternals -Exactly -Times 0

        $rules | Remove-XdrConfigurationAttackDisruptionIpExclusion -Confirm:$false
        Should -Invoke Invoke-XdrAttackDisruptionIpExclusionChange -ModuleName XDRInternals -Exactly -Times 2
        foreach ($ruleId in $ids) {
            Should -Invoke Invoke-XdrAttackDisruptionIpExclusionChange -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Id -eq $ruleId }
        }
    }
}
