. (Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1')

Describe 'Set-XdrEndpointConfigurationIsolationAllowRule' -Tag 'Functions', 'Endpoint' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        $global:__xdrIsolationSetterTest = @{ Rule = $null; Body = $null; Behavior = 'success'; ExtraRows = @(); Tenant = 'tenant-fixture'; Org = '77777777-1111-2222-3333-444444444444' }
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
                orgId = $global:__xdrIsolationSetterTest.Org
                profileId = 'profile-fixture'
                supportedOs = 'Windows'
            }
        }
        Mock Get-XdrPortalSettingsObject {
            [pscustomobject]@{
                AuthInfo = [pscustomobject]@{ TenantId = $global:__xdrIsolationSetterTest.Tenant }
                OrgId = $global:__xdrIsolationSetterTest.Org
            }
        } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            if ($Method -eq 'Get') {
                if ($global:__xdrIsolationSetterTest.Behavior -eq 'no rows') { return ,@() }
                $row = $global:__xdrIsolationSetterTest.Rule | ConvertTo-Json -Depth 20 | ConvertFrom-Json
                return ,(@($row) + $global:__xdrIsolationSetterTest.ExtraRows)
            }
            $global:__xdrIsolationSetterTest.Body = ConvertFrom-Json -InputObject $Body -AsHashtable
            if ($global:__xdrIsolationSetterTest.Behavior -eq 'uncertain') {
                throw 'A transport failure after dispatch'
            }
            $result = $global:__xdrIsolationSetterTest.Rule | ConvertTo-Json -Depth 20 | ConvertFrom-Json
            $result.name = $global:__xdrIsolationSetterTest.Body.name
            $result.description = $global:__xdrIsolationSetterTest.Body.description
            $result.allowRule = $global:__xdrIsolationSetterTest.Body.allowRule | ConvertTo-Json -Depth 20 | ConvertFrom-Json
            $result.allowRule | Add-Member -NotePropertyName localPortRanges -NotePropertyValue $null -Force
            if ($global:__xdrIsolationSetterTest.Behavior -eq 'switch during PUT') {
                $script:headers['x-tid'] = $script:headers['tenant-id'] = 'other-tenant'
            }
            if ($global:__xdrIsolationSetterTest.Behavior -eq 'omit cleared') {
                $result.allowRule.PSObject.Properties.Remove('serviceName')
                $result.allowRule.PSObject.Properties.Remove('remoteIpAddress')
            }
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
                if ($global:__xdrIsolationSetterTest.Behavior -eq 'readback malformed extra row') {
                    $global:__xdrIsolationSetterTest.ExtraRows = @([pscustomobject]@{ id = @('aaaaaaaa-1111-2222-3333-444444444444') })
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
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform $Platform -Force)[0]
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
            $Method -eq 'Put' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/customizationApi/55555555-1111-2222-3333-444444444444' -and
                $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0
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
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        InModuleScope XDRInternals { $global:__xdrIsolationSetterTest.Rule.description = 'Concurrent change' }
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'New name' } |
            Should -Throw '*differs from the supplied snapshot*'
        $snapshot | Add-Member -NotePropertyName futureItemField -NotePropertyValue 'opaque'
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'New name' } |
            Should -Throw '*complete Windows or MacOs*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -eq 'Put' }
    }

    It 'accepts reordered root and nested objects while preserving array order and property casing' {
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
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
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        $snapshot.allowRule.opaqueField.Values = @('second', 'first')
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'Updated' } |
            Should -Throw '*differs from the supplied snapshot*'
        $snapshot.allowRule.opaqueField = [pscustomobject]@{ values = @('first', 'second') }
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'Updated' } |
            Should -Throw '*differs from the supplied snapshot*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -eq 'Put' }
    }

    It 'treats a zero-width space difference as a stale snapshot' {
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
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
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -RemoteIpAddress '198.51.100.10' } |
            Should -Throw
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -eq 'Put' }
    }

    It 'preserves a distinct null extension key and a legitimately null description' {
        $global:__xdrIsolationSetterTest.Rule.description = $null
        $extension = 'localPort' + [char]0x200B + 'Ranges'
        $global:__xdrIsolationSetterTest.Rule.allowRule | Add-Member -NotePropertyName $extension -NotePropertyValue $null
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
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
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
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
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        $global:__xdrIsolationSetterTest.Behavior = $Behavior
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'Updated' } |
            Should -Throw '*update could not be verified*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Method -eq 'Put' }
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times $Clears -ParameterFilter {
            $CacheKey -ceq 'GetXdrEndpointConfigurationIsolationAllowRuleWindows'
        }
    }

    It 'does not write when the requested values already match' {
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        $result = $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name $snapshot.name -PassThru
        $result.id | Should -BeExactly $snapshot.id
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -eq 'Put' }
    }

    It 'replaces inbound mixed hosts and CIDRs on <Platform>' -ForEach @(
        @{ Platform = 'Windows' }
        @{ Platform = 'MacOs' }
    ) {
        $rule = $global:__xdrIsolationSetterTest.Rule
        $rule.supportedOs = $Platform
        $rule.allowRule.direction = 'In'
        $rule.allowRule.remoteIpAddress = @(
            [pscustomobject]@{ address = '192.0.2.4'; ipVersion = 4; prefix = 28; extension = 'retained' }
            [pscustomobject]@{ address = '2001:db8::5'; ipVersion = 6; prefix = $null }
        )
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform $Platform)[0]
        $edit = @{ Direction = 'Outbound'; RemoteIpAddress = @('2001:db8:1::/64, 192.0.2.4/28', '198.51.100.4') }
        $result = $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule @edit -PassThru
        $result.allowRule.direction | Should -BeExactly 'Out'
        @($result.allowRule.remoteIpAddress | ForEach-Object { $_.address }) | Should -Be @('2001:db8:1::', '192.0.2.4', '198.51.100.4')
        @($result.allowRule.remoteIpAddress | ForEach-Object { $_.ipVersion }) | Should -Be @(6, 4, 4)
        $result.allowRule.remoteIpAddress[0].prefix | Should -Be 64
        $result.allowRule.remoteIpAddress[1].extension | Should -BeExactly 'retained'
        $snapshot.allowRule.direction | Should -BeExactly 'In'
    }

    It 'rejects a replacement that would discard opaque per-address data' {
        $snapshot = $global:__xdrIsolationSetterTest.Rule
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -RemoteIpAddress '2001:db8::1' } |
            Should -Throw '*discard an unsupported field*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'replaces an inbound IPv6 CIDR using the original single-address parameter syntax' {
        $rule = $global:__xdrIsolationSetterTest.Rule
        $rule.allowRule.direction = 'In'
        $rule.allowRule.remoteIpAddress = @([pscustomobject]@{ address = '2001:db8::'; ipVersion = 6; prefix = 64 })
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        $result = $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -RemoteIpAddress '198.51.100.10' -PassThru
        $result.allowRule.direction | Should -BeExactly 'In'
        $result.allowRule.remoteIpAddress.Count | Should -Be 1
        $result.allowRule.remoteIpAddress[0].address | Should -BeExactly '198.51.100.10'
    }

    It 'switches Windows service to package only when the existing service is explicitly cleared' {
        $rule = $global:__xdrIsolationSetterTest.Rule
        $rule.allowRule.serviceName = 'FixtureService'
        $rule.allowRule.remoteIpAddress[0].PSObject.Properties.Remove('extension')
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -PackageFamilyName 'Fixture_8wekyb3d8bbwe' } |
            Should -Throw '*Clear the existing matcher explicitly*'
        $global:__xdrIsolationSetterTest.Behavior = 'omit cleared'
        $edit = @{
            ServiceName = ''; PackageFamilyName = 'Fixture_8wekyb3d8bbwe'; ProcessPath = '%WINDIR%\Fixture.exe'
            RemoteIpAddress = @(); Direction = 'Inbound'
        }
        $result = $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule @edit -PassThru
        $result.allowRule.direction | Should -BeExactly 'In'
        $result.allowRule.packageFamilyName | Should -BeExactly 'Fixture_8wekyb3d8bbwe'
        $result.allowRule.applicationPath | Should -BeExactly '%WINDIR%\Fixture.exe'
        $body = $global:__xdrIsolationSetterTest.Body
        $body.allowRule.Contains('serviceName') | Should -BeTrue
        ($null -eq $body.allowRule.serviceName) | Should -BeTrue
        $body.allowRule.remoteIpAddress.GetType().IsArray | Should -BeTrue
        $body.allowRule.remoteIpAddress.Count | Should -Be 0
    }

    It 'switches package to service and clears the process while preserving remote settings' {
        $rule = $global:__xdrIsolationSetterTest.Rule
        $rule.allowRule.packageFamilyName = 'Fixture_8wekyb3d8bbwe'
        $rule.allowRule.applicationPath = 'C:\Fixture.exe'
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        $edit = @{ ServiceName = 'FixtureService'; PackageFamilyName = ''; ProcessPath = '' }
        $result = $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule @edit -PassThru
        $result.allowRule.serviceName | Should -BeExactly 'FixtureService'
        $result.allowRule.packageFamilyName | Should -BeNullOrEmpty
        $result.allowRule.applicationPath | Should -BeNullOrEmpty
        $result.allowRule.remoteIpAddress[0].extension | Should -BeExactly 'preserve this nested field'
    }

    It 'rejects a noncanonical snapshot ID before connecting' {
        $snapshot = $global:__xdrIsolationSetterTest.Rule
        $snapshot.id = " $($snapshot.id) "
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'Updated' } |
            Should -Throw '*complete Windows or MacOs*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects an ignorable Unicode character in place of the native prefix key before replacing or clearing an entry' {
        $snapshot = $global:__xdrIsolationSetterTest.Rule
        $snapshot.allowRule.serviceName = 'FixtureService'
        $wire = [ordered]@{ address = '192.0.2.4'; ipVersion = 4 }
        $wire["pre$([char]0x200B)fix"] = $null
        $snapshot.allowRule.remoteIpAddress = @([pscustomobject]$wire)
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -RemoteIpAddress '198.51.100.10' } |
            Should -Throw '*unsupported shape*'
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -RemoteIpAddress @() } |
            Should -Throw '*unsupported shape*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects <Label> before replacing or clearing its matcher' -ForEach @(
        @{ Label = 'a null address row'; Field = 'remoteIpAddress'; Invalid = [object[]]@(,$null); Change = @{ ServiceName = '' } }
        @{ Label = 'a scalar address row'; Field = 'remoteIpAddress'; Invalid = @('192.0.2.4'); Change = @{ ServiceName = '' } }
        @{ Label = 'an array-valued service'; Field = 'serviceName'; Invalid = @('FixtureService'); Change = @{ ServiceName = 'AnotherService' } }
    ) {
        $snapshot = $global:__xdrIsolationSetterTest.Rule
        $snapshot.allowRule.serviceName = 'FixtureService'
        $snapshot.allowRule.$Field = $Invalid
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule @Change } | Should -Throw '*unsupported shape*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects a direction-only edit for <Platform> with <Label>' -ForEach @(
        @{ Platform = 'Windows'; Label = 'no address or text matcher'; Addresses = @(); Failure = '*Keep at least one*' }
        @{ Platform = 'Windows'; Label = 'a null address row'; Addresses = ,$null; Failure = '*unsupported shape*' }
        @{ Platform = 'MacOs'; Label = 'no remote address'; Addresses = @(); Failure = '*RemoteIpAddress is required for macOS*' }
        @{ Platform = 'MacOs'; Label = 'a null address row'; Addresses = ,$null; Failure = '*unsupported shape*' }
    ) {
        $snapshot = $global:__xdrIsolationSetterTest.Rule
        $snapshot.supportedOs = $Platform
        $snapshot.allowRule.remoteIpAddress = $Addresses
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Direction Inbound } | Should -Throw $Failure
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'preserves a valid Windows text-only rule when editing only direction' {
        $rule = $global:__xdrIsolationSetterTest.Rule
        $rule.allowRule.serviceName = 'FixtureService'
        $rule.allowRule.remoteIpAddress = @()
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        $result = $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Direction Inbound -PassThru
        $result.allowRule.direction | Should -BeExactly 'In'
        $result.allowRule.serviceName | Should -BeExactly 'FixtureService'
        $result.allowRule.remoteIpAddress.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Method -eq 'Put' }
    }

    It 'rejects an invalid stored direction when replacing another matcher' {
        $snapshot = $global:__xdrIsolationSetterTest.Rule
        $snapshot.allowRule.direction = 'Unknown'
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -RemoteIpAddress '198.51.100.10' } |
            Should -Throw '*direction matcher has an unsupported value*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects a valid target accompanied by <Label> before PUT' -ForEach @(
        @{ Label = 'a null row'; Change = $null; Failure = '*non-object row*' }
        @{ Label = 'an array ID'; Change = @{ id = @('aaaaaaaa-1111-2222-3333-444444444444') }; Failure = '*invalid rule ID*' }
        @{ Label = 'an array organization'; Change = @{ orgId = @('77777777-1111-2222-3333-444444444444') }; Failure = '*Defender organization*' }
        @{ Label = 'a foreign organization'; Change = @{ orgId = '88888888-1111-2222-3333-444444444444' }; Failure = '*Defender organization*' }
        @{ Label = 'a foreign platform'; Change = @{ supportedOs = 'MacOs' }; Failure = '*selected platform*' }
        @{ Label = 'an array rule type'; Change = @{ customizationType = @('IsolationAllowRules') }; Failure = '*rule type*' }
        @{ Label = 'a duplicate rule ID'; Change = @{ id = '55555555-1111-2222-3333-444444444444' }; Failure = '*duplicate rule ID*' }
    ) {
        $fixture = $global:__xdrIsolationSetterTest
        $snapshot = $fixture.Rule
        $row = if ($null -ne $Change) {
            $other = $snapshot | ConvertTo-Json -Depth 20 | ConvertFrom-Json
            $other.id = 'aaaaaaaa-1111-2222-3333-444444444444'
            foreach ($field in $Change.Keys) { $other.$field = $Change[$field] }
            $other
        }
        $fixture.ExtraRows = ,$row
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'New name' } | Should -Throw $Failure
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -eq 'Put' }
    }

    It 'rejects <Label> even for an unchanged requested value' -ForEach @(
        @{ Label = 'a different signed-in tenant'; Tenant = 'other-tenant'; Org = '77777777-1111-2222-3333-444444444444'; Failure = '*original connection*' }
        @{ Label = 'a mismatched Defender organization'; Tenant = 'tenant-fixture'; Org = '88888888-1111-2222-3333-444444444444'; Failure = '*verified Defender organization*' }
        @{ Label = 'an invalid organization identifier'; Tenant = 'tenant-fixture'; Org = 'arbitrary'; Failure = '*original connection*' }
    ) {
        $fixture = $global:__xdrIsolationSetterTest
        $fixture.Tenant = $Tenant
        $fixture.Org = $Org
        { $fixture.Rule | Set-XdrEndpointConfigurationIsolationAllowRule -Name $fixture.Rule.name } | Should -Throw $Failure
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'treats an absent matcher clear as a verified no-op and an empty native list as a missing rule' {
        $fixture = $global:__xdrIsolationSetterTest
        $fixture.Rule.allowRule.PSObject.Properties.Remove('serviceName')
        $verified = $fixture.Rule | Set-XdrEndpointConfigurationIsolationAllowRule -ServiceName '' -PassThru
        $verified.id | Should -BeExactly $fixture.Rule.id
        ($null -eq $verified.allowRule.PSObject.Properties['serviceName']) | Should -BeTrue
        $fixture.Behavior = 'no rows'
        { $fixture.Rule | Set-XdrEndpointConfigurationIsolationAllowRule -ServiceName '' } | Should -Throw '*exactly one canonical item*'
        Should -Invoke Get-XdrPortalSettingsObject -ModuleName XDRInternals -Exactly -Times 2
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter { $Method -eq 'Get' }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -eq 'Put' }
    }

    It 'binds 256-character names and descriptions without contacting Defender under WhatIf' {
        $snapshot = $global:__xdrIsolationSetterTest.Rule
        $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name ('n' * 256) -Description ('d' * 256) -WhatIf
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name ('n' * 257) } | Should -Throw
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Description ('d' * 257) } | Should -Throw
        Should -Invoke Get-XdrPortalSettingsObject -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects invalid edits on <Platform> before the connection is used' -ForEach @(
        @{ Platform = 'Windows'; Edit = @{ RemoteIpAddress = @() }; Failure = '*at least one*' }
        @{ Platform = 'MacOs'; Edit = @{ RemoteIpAddress = @() }; Failure = '*required for macOS*' }
        @{ Platform = 'MacOs'; Edit = @{ ProcessPath = 'C:\Fixture.exe' }; Failure = '*require Windows*' }
        @{ Platform = 'Windows'; Edit = @{ ProcessPath = 'Fixture.exe' }; Failure = '*absolute Windows*' }
        @{ Platform = 'Windows'; Edit = @{ ServiceName = 'Fixture Service' }; Failure = '*short name*' }
        @{ Platform = 'Windows'; Edit = @{ PackageFamilyName = 'Fixture' }; Failure = '*package family format*' }
        @{ Platform = 'Windows'; Edit = @{ RemoteIpAddress = '192.0.2.1/0' }; Failure = '*zero prefix*' }
        @{ Platform = 'Windows'; Edit = @{ RemoteIpAddress = '[2001:db8::1]:443' }; Failure = '*bare IPv4 or IPv6*' }
    ) {
        $snapshot = $global:__xdrIsolationSetterTest.Rule
        $snapshot.supportedOs = $Platform
        $snapshot.allowRule.remoteIpAddress[0].PSObject.Properties.Remove('extension')
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule @Edit } | Should -Throw $Failure
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'invalidates the original tenant without reading again after a switch during PUT' {
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
        $global:__xdrIsolationSetterTest.Behavior = 'switch during PUT'
        { $snapshot | Set-XdrEndpointConfigurationIsolationAllowRule -Name 'Updated' -PassThru } |
            Should -Throw '*update could not be verified*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter { $Method -eq 'Get' }
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
            $TenantId -ceq 'tenant-fixture'
        }
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter {
            $TenantId -cne 'tenant-fixture'
        }
    }

    It 'invalidates only the attempted platform on <Behavior> and never retries PUT' -ForEach @(
        @{ Behavior = 'uncertain'; Clears = 2 }
        @{ Behavior = 'mismatch'; Clears = 3 }
        @{ Behavior = 'readback malformed extra row'; Clears = 3 }
        @{ Behavior = 'unexpected field'; Clears = 3 }
        @{ Behavior = 'duplicate response'; Clears = 2 }
        @{ Behavior = 'empty metadata'; Clears = 3 }
    ) {
        $snapshot = @(Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows)[0]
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

Describe 'Isolation rule PUT transport' -Tag 'Functions', 'Endpoint' {
    It 'sends one PUT on a real loopback HTTP <Status> and restores session limits' -ForEach @(
        @{ Status = 307 }
        @{ Status = 503 }
    ) {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $job = $null
        try {
            $job = Start-ThreadJob -ArgumentList $listener, $Status -ScriptBlock {
                param($server, $code)

                # Respond to any mistaken follow-up as well, so the probe stays bounded.
                $requests = [System.Collections.Generic.List[string]]::new()
                do {
                    $client = $server.AcceptTcpClientAsync().WaitAsync([TimeSpan]::FromSeconds(8)).GetAwaiter().GetResult()
                    try {
                        $client.ReceiveTimeout = 4000
                        $stream = $client.GetStream()
                        $reader = [IO.StreamReader]::new($stream)
                        $requests.Add($reader.ReadLine())
                        do { $line = $reader.ReadLine() } while ($line)
                        $packet = [Text.Encoding]::ASCII.GetBytes(
                            "HTTP/1.1 $code Synthetic fault`r`nLocation: /unexpected`r`nRetry-After: 0`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"
                        )
                        $stream.Write($packet, 0, $packet.Length)
                    } finally {
                        $client.Dispose()
                    }
                    $socket = $server.Server
                } while ($socket.Poll(500000, [Net.Sockets.SelectMode]::SelectRead) -and $requests.Count -lt 8)
                $requests
            }

            $uri = 'http://127.0.0.1:' + $listener.LocalEndpoint.Port + '/fixture'
            InModuleScope XDRInternals -Parameters @{ Uri = $uri; Status = $Status } {
                $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $session.MaximumRedirection = 3
                $session.MaximumRetryCount = 2
                $session.RetryIntervalInSeconds = 1
                {
                    Invoke-XdrPortalWriteRequest -Uri $Uri -Method Put -Body '{}' -WebSession $session -TimeoutSeconds 4
                } | Should -Throw "*$Status*"
                $session.MaximumRedirection | Should -Be 3
                $session.MaximumRetryCount | Should -Be 2
            }
            @(Receive-Job -Job $job -Wait -ErrorAction Stop) | Should -Be @('PUT /fixture HTTP/1.1')
        } finally {
            $listener.Stop()
            if ($null -ne $job) { Remove-Job -Job $job -Force }
        }
    }
}
