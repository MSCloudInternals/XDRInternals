. (Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1')

Describe 'Set-XdrEndpointConfigurationIsolationAllowRule' -Tag 'Functions', 'Endpoint' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        $global:__xdrIsolationSetterTest = @{ Rule = $null; Body = $null; Behavior = 'success' }
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ 'x-tid' = 'tenant-fixture'; 'tenant-id' = 'tenant-fixture' }
            $global:__xdrIsolationSetterTest.Rule = [pscustomobject][ordered]@{
                allowRule = [pscustomobject][ordered]@{
                    applicationPath = $null
                    direction = 'Out'
                    ipProtocolNumber = $null
                    localPortRanges = $null
                    packageFamilyName = $null
                    remoteIpAddress = @([pscustomobject][ordered]@{
                        address = '192.0.2.4'
                        ipVersion = 4
                        prefix = $null
                        extension = 'preserve this nested field'
                    })
                    remotePortRanges = @([pscustomobject]@{ minimum = 443; maximum = 443 })
                    serviceName = $null
                    opaqueField = [pscustomobject]@{ Values = @('first', 'second') }
                    Keys = 'preserve literally named Keys'
                }
                createTime = '2026-01-01T00:00:00Z'
                createdBy = 'creator'
                customizationType = 'IsolationAllowRules'
                description = 'Original'
                id = '55555555-1111-2222-3333-444444444444'
                lastModificationTime = '2026-01-02T00:00:00Z'
                modifiedBy = 'editor'
                name = 'Original name'
                orgId = 'tenant-fixture'
                profileId = 'profile-fixture'
                supportedOs = 'Windows'
            }
        }
        Mock Invoke-RestMethod {
            if ($Method -eq 'Get') {
                return ,@(($global:__xdrIsolationSetterTest.Rule | ConvertTo-Json -Depth 20 | ConvertFrom-Json))
            }
            $global:__xdrIsolationSetterTest.Body = ConvertFrom-Json -InputObject $Body -AsHashtable
            if ($global:__xdrIsolationSetterTest.Behavior -eq 'uncertain') {
                throw 'A transport failure after dispatch'
            }
            $result = $global:__xdrIsolationSetterTest.Rule | ConvertTo-Json -Depth 20 | ConvertFrom-Json
            $result.name = $global:__xdrIsolationSetterTest.Body.name
            $result.description = $global:__xdrIsolationSetterTest.Body.description
            $result.allowRule.remoteIpAddress = @($global:__xdrIsolationSetterTest.Body.allowRule.remoteIpAddress)
            $result.lastModificationTime = '2026-01-03T00:00:00Z'
            if ($global:__xdrIsolationSetterTest.Behavior -eq 'duplicate response') {
                return ,@($result, $result)
            }
            if ($global:__xdrIsolationSetterTest.Behavior -eq 'response array name') {
                $result.name = @($result.name)
                return $result
            }
            if ($global:__xdrIsolationSetterTest.Behavior -eq 'response null description') {
                $result.description = $null
                return $result
            }
            if ($global:__xdrIsolationSetterTest.Behavior -ne 'mismatch') {
                $global:__xdrIsolationSetterTest.Rule = $result | ConvertTo-Json -Depth 20 | ConvertFrom-Json
                if ($global:__xdrIsolationSetterTest.Behavior -eq 'unexpected field') {
                    $global:__xdrIsolationSetterTest.Rule | Add-Member -NotePropertyName futureItemField -NotePropertyValue 'unexpected'
                }
                if ($global:__xdrIsolationSetterTest.Behavior -eq 'empty metadata') {
                    $global:__xdrIsolationSetterTest.Rule.lastModificationTime = ''
                }
                if ($global:__xdrIsolationSetterTest.Behavior -eq 'readback array name') {
                    $global:__xdrIsolationSetterTest.Rule.name = @($result.name)
                }
                if ($global:__xdrIsolationSetterTest.Behavior -eq 'readback empty description') {
                    $global:__xdrIsolationSetterTest.Rule.description = ''
                }
            }
            $result
        } -ModuleName XDRInternals
    }

    AfterEach { $global:__xdrIsolationSetterTest = $null }

    It 'updates one <Platform> item and preserves unrelated fields' -ForEach @(
        @{ Platform = 'Windows' }
        @{ Platform = 'MacOs' }
    ) {
        InModuleScope XDRInternals -Parameters @{ Os = $Platform } { $global:__xdrIsolationSetterTest.Rule.supportedOs = $Os }
        $snapshot = (Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform $Platform -Force)[0]
        $result = $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'Edited name' -Description 'Edited description' -RemoteIpAddress '198.51.100.4' -PassThru -Confirm:$false

        $result.name | Should -BeExactly 'Edited name'
        $result.description | Should -BeExactly 'Edited description'
        $result.allowRule.remoteIpAddress[0].address | Should -BeExactly '198.51.100.4'
        $snapshot.allowRule.remoteIpAddress[0].address | Should -BeExactly '192.0.2.4'
        InModuleScope XDRInternals {
            $body = $global:__xdrIsolationSetterTest.Body
            $body.allowRule.Contains('localPortRanges') | Should -BeFalse
            $body.allowRule.remotePortRanges[0].minimum | Should -Be 443
            $body.allowRule.remoteIpAddress[0].extension | Should -BeExactly 'preserve this nested field'
            $body.allowRule.opaqueField.Values | Should -Be @('first', 'second')
            $body.allowRule['Keys'] | Should -BeExactly 'preserve literally named Keys'
            $body.allowRule.direction | Should -BeExactly 'Out'
            $body.Contains('orgId') | Should -BeFalse
            $body.Contains('profileId') | Should -BeFalse
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Method -eq 'Put' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/customizationApi/55555555-1111-2222-3333-444444444444'
        }
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 4 -ParameterFilter {
            $CacheKey -ceq "GetXdrEndpointConfigurationIsolationAllowRule$Platform"
        }
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter {
            $CacheKey -cne "GetXdrEndpointConfigurationIsolationAllowRule$Platform"
        }
    }

    It 'does not open a connection or write for WhatIf' {
        $snapshot = InModuleScope XDRInternals { $global:__xdrIsolationSetterTest.Rule }
        Set-XdrEndpointConfigurationIsolationAllowRule -InputObject $snapshot -Name 'Edited name' -WhatIf
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects stale snapshots and unsupported top-level fields before writing' {
        $snapshot = (Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        InModuleScope XDRInternals { $global:__xdrIsolationSetterTest.Rule.description = 'Concurrent change' }
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'New name' } |
            Should -Throw '*differs from the supplied snapshot*'
        $snapshot | Add-Member -NotePropertyName futureItemField -NotePropertyValue 'opaque'
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'New name' } |
            Should -Throw '*complete Windows or MacOs*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -eq 'Put' }
    }

    It 'accepts reordered root and nested objects while preserving array order and property casing' {
        $snapshot = (Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        $reorderedRoot = [ordered]@{}
        $rootNames = @($snapshot.PSObject.Properties.Name)
        [array]::Reverse($rootNames)
        foreach ($field in $rootNames) {
            $reorderedRoot[$field] = $snapshot.$field
        }
        $reorderedRule = [ordered]@{}
        $ruleNames = @($snapshot.allowRule.PSObject.Properties.Name)
        [array]::Reverse($ruleNames)
        foreach ($field in $ruleNames) {
            $reorderedRule[$field] = $snapshot.allowRule.$field
        }
        $reorderedRoot.allowRule = [pscustomobject]$reorderedRule
        $result = [pscustomobject]$reorderedRoot | Set-XdrEndpointConfigurationIsolationAllowRule -Description 'Updated' -PassThru
        $result.description | Should -BeExactly 'Updated'
        $result.allowRule.opaqueField.Values | Should -Be @('first', 'second')
    }

    It 'rejects an array reorder or a nested key case change as a stale snapshot' {
        $snapshot = (Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        $snapshot.allowRule.opaqueField.Values = @('second', 'first')
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'Updated' } |
            Should -Throw '*differs from the supplied snapshot*'
        $snapshot.allowRule.opaqueField = [pscustomobject]@{ values = @('first', 'second') }
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'Updated' } |
            Should -Throw '*differs from the supplied snapshot*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -eq 'Put' }
    }

    It 'treats a zero-width space difference as a stale snapshot' {
        $snapshot = (Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        $snapshot.description += [char]0x200B
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'Updated' } |
            Should -Throw '*differs from the supplied snapshot*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -eq 'Put' }
    }

    It 'rejects an existing host with <SourceShape> before PUT' -ForEach @(
        @{ SourceShape = 'CIDR syntax'; Location = @([pscustomobject]@{ address = '192.0.2.4/32'; ipVersion = 4; prefix = $null }) }
        @{ SourceShape = 'IPv6 content with IPv4 tag'; Location = @([pscustomobject]@{ address = '2001:db8::4'; ipVersion = 4; prefix = $null }) }
        @{ SourceShape = 'noncanonical IPv4'; Location = @([pscustomobject]@{ address = '0xc0000204'; ipVersion = 4; prefix = $null }) }
        @{ SourceShape = 'nonarray address object'; Location = [pscustomobject]@{ address = '192.0.2.4'; ipVersion = 4; prefix = $null } }
        @{ SourceShape = 'case alias'; Location = @([pscustomobject]@{ Address = '192.0.2.4'; ipVersion = 4; prefix = $null }) }
        @{ SourceShape = 'missing prefix metadata'; Location = @([pscustomobject]@{ address = '192.0.2.4'; ipVersion = 4 }) }
        @{ SourceShape = 'string version alias'; Location = @([pscustomobject]@{ address = '192.0.2.4'; ipVersion = '4'; prefix = $null }) }
    ) {
        $global:__xdrIsolationSetterTest.Rule.allowRule.remoteIpAddress = $Location
        $snapshot = (Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -RemoteIpAddress '198.51.100.10' } |
            Should -Throw '*outbound rule with one IPv4 host*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -eq 'Put' }
    }

    It 'preserves a distinct null extension key and a legitimately null description' {
        $global:__xdrIsolationSetterTest.Rule.description = $null
        $extension = 'localPort' + [char]0x200B + 'Ranges'
        $global:__xdrIsolationSetterTest.Rule.allowRule | Add-Member -NotePropertyName $extension -NotePropertyValue $null
        $snapshot = (Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        $result = $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'Updated' -PassThru
        $result.name | Should -BeExactly 'Updated'
        ($null -eq $result.description) | Should -BeTrue
        $bodyRule = $global:__xdrIsolationSetterTest.Body.allowRule
        $ordinalKeys = [System.Collections.Generic.HashSet[string]]::new([string[]]@($bodyRule.psbase.Keys), [StringComparer]::Ordinal)
        $ordinalKeys.Contains($extension) | Should -BeTrue
        $ordinalKeys.Contains('localPortRanges') | Should -BeFalse
        ($null -eq $bodyRule[$extension]) | Should -BeTrue
    }

    It 'rejects array-valued <Field> in a snapshot before PUT' -ForEach @(
        @{ Field = 'description' }
        @{ Field = 'customizationType' }
        @{ Field = 'direction' }
    ) {
        if ($Field -eq 'direction') {
            $global:__xdrIsolationSetterTest.Rule.allowRule.direction = @('Out')
        } else {
            $global:__xdrIsolationSetterTest.Rule.$Field = @($global:__xdrIsolationSetterTest.Rule.$Field)
        }
        $snapshot = (Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'Updated' } |
            Should -Throw '*complete Windows or MacOs*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -eq 'Put' }
    }

    It 'rejects post-write scalar coercion on <Behavior>' -ForEach @(
        @{ Behavior = 'response array name'; Clears = 2 }
        @{ Behavior = 'response null description'; Clears = 2 }
        @{ Behavior = 'readback array name'; Clears = 3 }
        @{ Behavior = 'readback empty description'; Clears = 3 }
    ) {
        $global:__xdrIsolationSetterTest.Rule.description = if ($Behavior -eq 'readback empty description') { $null } else { '' }
        $snapshot = (Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        $global:__xdrIsolationSetterTest.Behavior = $Behavior
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'Updated' } |
            Should -Throw '*update could not be verified*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Method -eq 'Put' }
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times $Clears -ParameterFilter {
            $CacheKey -ceq 'GetXdrEndpointConfigurationIsolationAllowRuleWindows'
        }
    }

    It 'does not write when the requested values already match' {
        $snapshot = (Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        $result = $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name $snapshot.name -PassThru
        $result.id | Should -BeExactly $snapshot.id
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -eq 'Put' }
    }

    It 'rejects a change to a multi-address destination and noncanonical input before PUT' {
        InModuleScope XDRInternals {
            $global:__xdrIsolationSetterTest.Rule.allowRule.remoteIpAddress += [pscustomobject]@{ address = '192.0.2.5'; ipVersion = 4; prefix = $null }
        }
        $snapshot = (Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -RemoteIpAddress '198.51.100.10' } |
            Should -Throw '*outbound rule with one IPv4 host*'
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -RemoteIpAddress '198.51.100.10/32' } |
            Should -Throw
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -eq 'Put' }
    }

    It 'invalidates only the attempted platform on <Behavior> and never retries PUT' -ForEach @(
        @{ Behavior = 'uncertain'; Clears = 2 }
        @{ Behavior = 'mismatch'; Clears = 3 }
        @{ Behavior = 'unexpected field'; Clears = 3 }
        @{ Behavior = 'duplicate response'; Clears = 2 }
        @{ Behavior = 'empty metadata'; Clears = 3 }
    ) {
        $snapshot = (Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        InModuleScope XDRInternals -Parameters @{ Mode = $Behavior } { $global:__xdrIsolationSetterTest.Behavior = $Mode }
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Description 'New description' } |
            Should -Throw '*update could not be verified*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Method -eq 'Put' }
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times $Clears -ParameterFilter {
            $CacheKey -ceq 'GetXdrEndpointConfigurationIsolationAllowRuleWindows'
        }
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter {
            $CacheKey -ceq 'GetXdrEndpointConfigurationIsolationAllowRuleMacOs'
        }
    }
}
