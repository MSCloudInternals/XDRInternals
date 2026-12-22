Describe 'New-XdrEndpointConfigurationIsolationAllowRule' -Tag 'Functions', 'Endpoint' {
    InModuleScope XDRInternals {
        BeforeEach {
            $savedSession = $script:session
            $savedHeaders = $script:headers
            $originalSession = $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $originalHeaders = $script:headers = @{ 'x-tid' = 'tenant-fixture'; 'tenant-id' = 'tenant-fixture' }
            $script:org = '88888888-aaaa-2222-3333-444444444444'
            $script:context = [pscustomobject]@{ OrgId = $script:org; AuthInfo = [pscustomobject]@{ TenantId = 'tenant-fixture' } }
            $script:argsForNew = @{ OsPlatform = 'Windows'; Name = 'Support "fixture"'; Description = 'Temporary rule'; RemoteIpAddress = '192.0.2.7'; Confirm = $false }
            $script:stored = [pscustomobject]@{
                allowRule = [pscustomobject]@{
                    applicationPath = $null
                    direction = 'Out'
                    ipProtocolNumber = $null
                    localPortRanges = $null
                    packageFamilyName = $null
                    remoteIpAddress = @([pscustomobject]@{ address = '192.0.2.7'; ipVersion = 4; prefix = $null })
                    remotePortRanges = $null
                    serviceName = $null
                }
                createTime = '2026-12-17T13:00:00Z'
                createdBy = 'fixture'
                customizationType = 'IsolationAllowRules'
                description = $script:argsForNew.Description
                id = '55555555-aaaa-2222-3333-444444444444'
                lastModificationTime = [datetime]'2026-12-17T13:00:00Z'
                modifiedBy = 'fixture'
                name = $script:argsForNew.Name
                orgId = $script:org
                profileId = 'fixture'
                supportedOs = 'Windows'
            }
            $script:postReply = $script:stored.PSObject.Copy()
            $script:prior = @()
            $script:later = @($script:stored)
            $script:dispatched = $false
            Mock Update-XdrConnectionSettings {}
            Mock Get-XdrCache {}
            Mock Clear-XdrCache {}
            Mock Get-XdrPortalSettingsObject { $script:context }
            Mock Invoke-WebRequest {
                $rows = if ($script:dispatched) { ,$script:later } else { ,$script:prior }
                [pscustomobject]@{
                    StatusCode = 200
                    Headers = @{}
                    Content = ConvertTo-Json -InputObject $rows -Depth 20 -Compress
                }
            }
            Mock Invoke-XdrPortalWriteRequest {
                $script:dispatched = $true
                $script:sentBody = $Body
                return ,$script:postReply
            }
        }

        AfterEach {
            $script:session = $savedSession
            $script:headers = $savedHeaders
        }

        It 'posts the native <Platform> object once and returns the fresh stored rule' -ForEach @(
            @{ Platform = 'Windows'; Argument = 'windows' }
            @{ Platform = 'MacOs'; Argument = 'macos' }
        ) {
            $script:argsForNew.OsPlatform = $Argument
            $script:stored.supportedOs = $Platform
            $script:postReply.supportedOs = $Platform
            $script:postReply.id = $script:stored.id.ToUpperInvariant()
            $script:postReply.modifiedBy = 'different response marker'
            $params = $script:argsForNew
            $result = @(New-XdrEndpointConfigurationIsolationAllowRule @params)
            $result.Count | Should -Be 1
            ($result[0] | ConvertTo-Json -Depth 20 -Compress) | Should -BeExactly ($script:stored | ConvertTo-Json -Depth 20 -Compress)
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Post' -and $Uri.AbsoluteUri -ceq 'https://security.microsoft.com/apiproxy/mtp/customizationApi/' -and
                [object]::ReferenceEquals($WebSession, $originalSession) -and [object]::ReferenceEquals($Headers, $originalHeaders)
            }
            $payload = ConvertFrom-Json -InputObject $script:sentBody -AsHashtable
            ($payload.Keys | Sort-Object) -join ',' | Should -BeExactly 'allowRule,customizationType,description,id,name,supportedOs'
            ($payload.allowRule.Keys | Sort-Object) -join ',' | Should -BeExactly 'direction,ipProtocolNumber,remoteIpAddress'
            $payload.name | Should -BeExactly $params.Name
            $payload.description | Should -BeExactly $params.Description
            $payload.supportedOs | Should -BeExactly $Platform
            $payload.customizationType | Should -BeExactly 'IsolationAllowRules'
            $payload.id | Should -Match '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
            $payload.id | Should -Not -Be $script:stored.id
            $payload.allowRule.direction | Should -BeExactly 'Out'
            $payload.allowRule.ipProtocolNumber | Should -BeNullOrEmpty
            ($payload.allowRule.remoteIpAddress -is [array]) | Should -BeTrue
            $payload.allowRule.remoteIpAddress.Length | Should -Be 1
            $destination = $payload.allowRule.remoteIpAddress[0]
            ($destination.Keys | Sort-Object) -join ',' | Should -BeExactly 'address,ipVersion,prefix'
            $destination.address | Should -BeExactly $params.RemoteIpAddress
            ($destination.ipVersion -is [long] -or $destination.ipVersion -is [int]) | Should -BeTrue
            $destination.ipVersion | Should -Be 4
            ($null -eq $destination.prefix) | Should -BeTrue
            Should -Invoke Get-XdrPortalSettingsObject -Exactly -Times 1 -ParameterFilter {
                $Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true' -and
                $Connection.TenantId -eq 'tenant-fixture' -and [object]::ReferenceEquals($Connection.Session, $originalSession)
            }
            Should -Invoke Invoke-WebRequest -Exactly -Times 2 -ParameterFilter {
                $Method -eq 'Get' -and $MaximumRedirection -eq 0 -and
                $Uri -ceq "https://security.microsoft.com/apiproxy/mtp/customizationApi/?customizationType=IsolationAllowRules&osPlatform=$Platform" -and
                [object]::ReferenceEquals($WebSession, $originalSession) -and [object]::ReferenceEquals($Headers, $originalHeaders)
            }
            Should -Invoke Clear-XdrCache -Exactly -Times 1
            Should -Invoke Clear-XdrCache -Exactly -Times 1 -ParameterFilter {
                $CacheKey -ceq "GetXdrEndpointConfigurationIsolationAllowRule$Platform" -and $TenantId -eq 'tenant-fixture'
            }
        }

        It 'shows WhatIf with no portal or cache operations' {
            $params = $script:argsForNew
            $output = @(New-XdrEndpointConfigurationIsolationAllowRule @params -WhatIf)
            $output.Count | Should -Be 0
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 0
            Should -Invoke Get-XdrPortalSettingsObject -Exactly -Times 0
            Should -Invoke Invoke-WebRequest -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
            Should -Invoke Clear-XdrCache -Exactly -Times 0
        }

        It 'rejects a timestamp in <Field> before taking a connection snapshot' -ForEach @(
            @{ Field = 'Name'; Value = '2026-12-17T13:00:00Z' }
            @{ Field = 'Description'; Value = '2026-12-17T13:00:00+02:00' }
            @{ Field = 'Description'; Value = '2026-12-17T13:00:00' }
        ) {
            Mock Get-XdrPortalConnectionSnapshot { throw 'Unexpected snapshot' }
            $params = $script:argsForNew
            $params[$Field] = $Value
            if ($PSVersionTable.PSVersion -ge [version]'7.5') {
                # A caller preference for ConvertFrom-Json does not alter REST parsing.
                $PSDefaultParameterValues = @{ 'ConvertFrom-Json:DateKind' = 'String' }
            }
            { New-XdrEndpointConfigurationIsolationAllowRule @params } | Should -Throw "*$Field must be text*"
            Should -Invoke Get-XdrPortalConnectionSnapshot -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
        }

        It 'preserves date-like text that the REST parser leaves as a string' {
            $params = $script:argsForNew
            $params.Name = '2026-12-17'
            $params.Description = 'Approved until 2026-12-17T13:00:00Z'
            $script:stored.name = $script:postReply.name = $params.Name
            $script:stored.description = $script:postReply.description = $params.Description
            $result = New-XdrEndpointConfigurationIsolationAllowRule @params
            $result.name | Should -BeExactly $params.Name
            $result.description | Should -BeExactly $params.Description
        }

        It 'returns a Set-compatible snapshot with nullable metadata and omitted null matchers' {
            $script:stored.allowRule.PSObject.Properties.Remove('localPortRanges')
            $script:stored.allowRule.PSObject.Properties.Remove('remotePortRanges')
            $script:stored.allowRule | Add-Member -NotePropertyName optionalMatcher -NotePropertyValue $null
            $script:stored.allowRule.remoteIpAddress[0] | Add-Member -NotePropertyName optionalAddressField -NotePropertyValue $null
            foreach ($rule in @($script:stored, $script:postReply)) {
                $rule.createdBy = $null
                $rule.modifiedBy = $null
                $rule.profileId = $null
                $rule.createTime = $null
            }

            $params = $script:argsForNew
            $result = New-XdrEndpointConfigurationIsolationAllowRule @params
            ($result | ConvertTo-Json -Depth 20 -Compress) | Should -BeExactly ($script:stored | ConvertTo-Json -Depth 20 -Compress)

            Mock Invoke-RestMethod { ,$script:later } -ParameterFilter {
                $Method -eq 'Get' -and $Uri.AbsolutePath -ceq '/apiproxy/mtp/customizationApi/'
            }
            Mock Set-XdrCache {}
            $setterResult = $result | Set-XdrEndpointConfigurationIsolationAllowRule -RemoteIpAddress $params.RemoteIpAddress -PassThru -Confirm:$false
            [object]::ReferenceEquals($setterResult, $script:stored) | Should -BeTrue
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1
        }

        It 'rejects the input <Field> = <Value> before using the connection' -ForEach @(
            @{ Field = 'Name'; Value = ' ' }
            @{ Field = 'Description'; Value = '' }
            @{ Field = 'OsPlatform'; Value = 'Linux' }
            @{ Field = 'Name'; Value = ('n' * 257) }
            @{ Field = 'Direction'; Value = 'Both' }
            @{ Field = 'ProcessPath'; Value = 'C:\fixture\*.exe' }
            @{ Field = 'ProcessPath'; Value = '%CUSTOM%\fixture.exe' }
            @{ Field = 'ServiceName'; Value = 'with spaces' }
            @{ Field = 'ServiceName'; Value = 'fixture*' }
            @{ Field = 'PackageFamilyName'; Value = 'Fixture_iiiiiiiiiiiii' }
            foreach ($address in @('192.0.2.07', '192.0.2.7/33', '2001:db8::1/129', 'fe80::1%1', '192.0.2.256', '192.0.2', '0xc0000207', '192.0.2.7,',
                    '192.0.2.7/', '192.0.2.7/-1', '192.0.2.7/0', '192.0.2.7/024', '2001:db8::1/0',
                    '[2001:db8::1]', '[2001:db8::1]:443', ('192.0.2.7,' * 20 + '192.0.2.7'))) {
                @{ Field = 'RemoteIpAddress'; Value = $address }
            }
        ) {
            Mock Get-XdrPortalConnectionSnapshot { throw 'Unexpected snapshot' }
            $params = $script:argsForNew
            $params[$Field] = $Value
            { New-XdrEndpointConfigurationIsolationAllowRule @params } | Should -Throw
            Should -Invoke Get-XdrPortalConnectionSnapshot -Exactly -Times 0
        }

        It 'rejects <Label> before using the connection' -ForEach @(
            @{ Label = 'Windows without a matcher'; Platform = 'Windows'; Extra = @{} }
            @{ Label = 'macOS without a remote IP'; Platform = 'MacOs'; Extra = @{} }
            @{ Label = 'a Windows matcher on macOS'; Platform = 'MacOs'; Extra = @{ ProcessPath = 'fixture.exe'; RemoteIpAddress = '192.0.2.7' } }
            @{ Label = 'both a service and a package'; Platform = 'Windows'; Extra = @{ ServiceName = 'fixture'; PackageFamilyName = 'fixture_123456789abcd' } }
        ) {
            Mock Get-XdrPortalConnectionSnapshot { throw 'Unexpected snapshot' }
            { New-XdrEndpointConfigurationIsolationAllowRule -OsPlatform $Platform -Name 'Fixture' -Description 'Probe' @Extra -Confirm:$false } |
                Should -Throw
            Should -Invoke Get-XdrPortalConnectionSnapshot -Exactly -Times 0
        }

        It 'sends the intercepted Windows inbound matcher shape and rejects changed readback matchers' {
            $params = $script:argsForNew
            $params.Direction = 'Inbound'
            $params.ProcessPath = 'C:\fixture\probe.exe'
            $params.ServiceName = 'NoSuchFixtureService'
            $params.RemoteIpAddress = @('192.0.2.153/24, 2001:0db8::1', '198.51.100.2')
            $script:stored.allowRule = $script:postReply.allowRule = [pscustomobject]@{
                direction = 'In'
                applicationPath = $params.ProcessPath
                serviceName = $params.ServiceName
                packageFamilyName = $null
                remoteIpAddress = @(
                    [pscustomobject]@{ address = '192.0.2.153'; prefix = 24; ipVersion = 4 }
                    [pscustomobject]@{ address = '2001:0db8::1'; prefix = $null; ipVersion = 6 }
                    [pscustomobject]@{ address = '198.51.100.2'; prefix = $null; ipVersion = 4 }
                )
            }
            (New-XdrEndpointConfigurationIsolationAllowRule @params).id | Should -BeExactly $script:stored.id
            $payload = ConvertFrom-Json -InputObject $script:sentBody
            ($payload.allowRule.PSObject.Properties.Name | Sort-Object) -join ',' |
                Should -BeExactly 'applicationPath,direction,ipProtocolNumber,remoteIpAddress,serviceName'
            $payload.allowRule.direction | Should -BeExactly 'In'
            $payload.allowRule.applicationPath | Should -BeExactly $params.ProcessPath
            $payload.allowRule.serviceName | Should -BeExactly $params.ServiceName
            ($payload.allowRule.remoteIpAddress | ForEach-Object { $_.address }) -join ',' |
                Should -BeExactly '192.0.2.153,2001:0db8::1,198.51.100.2'
            $payload.allowRule.remoteIpAddress[0].prefix | Should -Be 24
            $payload.allowRule.remoteIpAddress[1].ipVersion | Should -Be 6
            $script:dispatched = $false
            $script:stored.allowRule = $script:postReply.allowRule.PSObject.Copy()
            $script:stored.allowRule.serviceName = 'UnexpectedService'
            { New-XdrEndpointConfigurationIsolationAllowRule @params } | Should -Throw '*could not be verified*'
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 2
        }

        It 'can create a Windows package rule without a remote IP condition' {
            $params = $script:argsForNew
            $params.Remove('RemoteIpAddress')
            $params.PackageFamilyName = 'Fixture_123456789abcd'
            $script:stored.allowRule.remoteIpAddress = $null
            $script:stored.allowRule.packageFamilyName = $params.PackageFamilyName
            (New-XdrEndpointConfigurationIsolationAllowRule @params).id | Should -BeExactly $script:stored.id
            $payload = ConvertFrom-Json -InputObject $script:sentBody -AsHashtable
            ($payload.allowRule.Keys | Sort-Object) -join ',' | Should -BeExactly 'direction,ipProtocolNumber,packageFamilyName,remoteIpAddress'
            $payload.allowRule.packageFamilyName | Should -BeExactly $params.PackageFamilyName
            ($payload.allowRule.remoteIpAddress -is [array]) | Should -BeTrue
            $payload.allowRule.remoteIpAddress.Length | Should -Be 0
        }

        It 'sends the intercepted macOS inbound host and CIDR list shape' {
            $params = $script:argsForNew
            $params.OsPlatform = 'MacOs'
            $params.Direction = 'Inbound'
            $params.RemoteIpAddress = '2001:db8::abcd/64, 192.0.2.3, 198.51.100.4/25'
            $script:stored.supportedOs = $script:postReply.supportedOs = 'MacOs'
            $script:stored.allowRule = $script:postReply.allowRule = [pscustomobject]@{
                direction = 'In'
                remoteIpAddress = @(
                    [pscustomobject]@{ address = '2001:db8::abcd'; prefix = 64; ipVersion = 6 }
                    [pscustomobject]@{ address = '192.0.2.3'; prefix = $null; ipVersion = 4 }
                    [pscustomobject]@{ address = '198.51.100.4'; prefix = 25; ipVersion = 4 }
                )
            }
            (New-XdrEndpointConfigurationIsolationAllowRule @params).id | Should -BeExactly $script:stored.id
            $payload = ConvertFrom-Json -InputObject $script:sentBody
            ($payload.allowRule.PSObject.Properties.Name | Sort-Object) -join ',' |
                Should -BeExactly 'direction,ipProtocolNumber,remoteIpAddress'
            $payload.allowRule.direction | Should -BeExactly 'In'
            $payload.allowRule.remoteIpAddress[0].prefix | Should -Be 64
            $payload.allowRule.remoteIpAddress[0].ipVersion | Should -Be 6
            $payload.allowRule.remoteIpAddress[2].prefix | Should -Be 25
        }

        It 'rejects piped input before taking a connection snapshot' {
            Mock Get-XdrPortalConnectionSnapshot { throw 'Unexpected snapshot' }
            $params = $script:argsForNew
            { @() | New-XdrEndpointConfigurationIsolationAllowRule @params } | Should -Throw '*Pipeline input is unsupported*'
            { 'pipeline' | New-XdrEndpointConfigurationIsolationAllowRule @params } | Should -Throw '*Pipeline input is unsupported*'
            Should -Invoke Get-XdrPortalConnectionSnapshot -Exactly -Times 0
        }

        It 'stops before the list read for <Problem>' -ForEach @(
            'mismatched headers', 'cached tenant', 'wrong Entra tenant', 'non-object AuthInfo', 'missing OrgId',
            'nil OrgId', 'array OrgId', 'tenant context failure', 'connection swap inside tenant context' |
                ForEach-Object { @{ Problem = $_ } }
        ) {
            switch ($Problem) {
                'mismatched headers' { $script:headers['tenant-id'] = 'different' }
                'cached tenant' { Mock Get-XdrCache { @{ Value = 'different' } } }
                'wrong Entra tenant' { $script:context.AuthInfo.TenantId = 'different' }
                'non-object AuthInfo' { $script:context.AuthInfo = @($script:context.AuthInfo) }
                'missing OrgId' { $script:context.PSObject.Properties.Remove('OrgId') }
                'nil OrgId' { $script:context.OrgId = [guid]::Empty.ToString() }
                'array OrgId' { $script:context.OrgId = @($script:org) }
                'tenant context failure' { Mock Get-XdrPortalSettingsObject { throw 'Context failed' } }
                'connection swap inside tenant context' {
                    Mock Get-XdrPortalSettingsObject {
                        $script:headers = $script:headers.Clone()
                        $script:context
                    }
                }
            }
            $params = $script:argsForNew
            { New-XdrEndpointConfigurationIsolationAllowRule @params } | Should -Throw
            Should -Invoke Invoke-WebRequest -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
            Should -Invoke Clear-XdrCache -Exactly -Times 0
        }

        It 'rejects <Problem> in the <Phase> collection' -ForEach @(
            foreach ($phase in 'preflight', 'readback') {
                foreach ($problem in 'missing array', 'non-object row', 'padded ID', 'duplicate IDs',
                    'wrong platform', 'wrong organization', 'wrong type', 'array name', 'HTTP failure', 'tenant switch') {
                    @{ Phase = $phase; Problem = $problem }
                }
            }
        ) {
            $row = $script:stored.PSObject.Copy()
            $row.name = 'Different name'
            $collection = @($row)
            switch ($Problem) {
                'missing array' { $collection = $row }
                'non-object row' { $collection = @(42) }
                'padded ID' { $row.id = " $($row.id)" }
                'duplicate IDs' {
                    $duplicate = $row.PSObject.Copy()
                    $duplicate.id = $row.id.ToUpperInvariant()
                    $collection += $duplicate
                }
                'wrong platform' { $row.supportedOs = 'MacOs' }
                'wrong organization' { $row.orgId = 'tenant-fixture' }
                'wrong type' { $row.customizationType = 'Other' }
                'array name' { $row.name = @('Different name') }
                'HTTP failure' { Mock Invoke-WebRequest { throw 'Read failed' } -ParameterFilter { $script:dispatched -eq ($Phase -eq 'readback') } }
                'tenant switch' {
                    Mock Invoke-WebRequest {
                        $script:headers['tenant-id'] = 'different'
                        [pscustomobject]@{ StatusCode = 200; Headers = @{}; Content = '[]' }
                    } -ParameterFilter { $script:dispatched -eq ($Phase -eq 'readback') }
                }
            }

            $params = $script:argsForNew
            if ($Phase -eq 'preflight') {
                $script:prior = $collection
                { New-XdrEndpointConfigurationIsolationAllowRule @params } | Should -Throw
                Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
                Should -Invoke Clear-XdrCache -Exactly -Times 0
            } else {
                $script:later = $collection
                { New-XdrEndpointConfigurationIsolationAllowRule @params } | Should -Throw '*could not be verified*'
                Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1
                Should -Invoke Clear-XdrCache -Exactly -Times 1 -ParameterFilter { $TenantId -eq 'tenant-fixture' }
            }
        }

        It 'blocks a case-insensitive name collision on the selected platform' {
            $script:prior = @($script:stored.PSObject.Copy())
            $script:prior[0].name = $script:stored.name.ToUpperInvariant()
            $params = $script:argsForNew
            { New-XdrEndpointConfigurationIsolationAllowRule @params } | Should -Throw '*already exists*'
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
            Should -Invoke Clear-XdrCache -Exactly -Times 0
        }

        It 'rejects <Indicator> on the <Phase> collection' -ForEach @(
            @{ Phase = 'preflight'; Indicator = 'HTTP 206'; Status = 206; Response = @{} }
            @{ Phase = 'preflight'; Indicator = 'a continuation token'; Status = 200; Response = @{ 'x-ms-continuation-token' = 'fixture' } }
            @{ Phase = 'readback'; Indicator = 'Content-Range'; Status = 200; Response = @{ 'Content-Range' = 'items 0-0/2' } }
            @{ Phase = 'readback'; Indicator = 'a next link'; Status = 200; Response = @{ Link = @('<https://example.invalid/next>; rel="next"') } }
            @{ Phase = 'readback'; Indicator = 'a multi-relation next link'; Status = 200; Response = @{ Link = @('<https://example.invalid/prev>; rel=prev, <https://example.invalid/next>; rel="alternate next"') } }
        ) {
            Mock Invoke-WebRequest {
                $rows = if ($script:dispatched) { ,$script:later } else { ,$script:prior }
                $match = $script:dispatched -eq ($Phase -eq 'readback')
                [pscustomobject]@{
                    StatusCode = if ($match) { $Status } else { 200 }
                    Headers = if ($match) { $Response } else { @{} }
                    Content = ConvertTo-Json -InputObject $rows -Depth 20 -Compress
                }
            }
            $params = $script:argsForNew
            if ($Phase -eq 'preflight') {
                { New-XdrEndpointConfigurationIsolationAllowRule @params } | Should -Throw '*advertised partial results*'
                Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
                Should -Invoke Clear-XdrCache -Exactly -Times 0
            } else {
                $failure = { New-XdrEndpointConfigurationIsolationAllowRule @params } | Should -Throw '*could not be verified*' -PassThru
                $failure.Exception.InnerException.Message | Should -BeLike '*advertised partial results*'
                Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1
                Should -Invoke Clear-XdrCache -Exactly -Times 1
            }
        }

        It 'allows a complete collection with next-like text inside a Link URI or title' {
            Mock Invoke-WebRequest {
                $rows = if ($script:dispatched) { ,$script:later } else { ,$script:prior }
                [pscustomobject]@{
                    StatusCode = 200
                    Headers = @{ Link = @('<https://example.invalid/prev;rel=next>; rel=prev; title="previous; rel=next; page"') }
                    Content = ConvertTo-Json -InputObject $rows -Depth 20 -Compress
                }
            }
            $params = $script:argsForNew
            (New-XdrEndpointConfigurationIsolationAllowRule @params).id | Should -BeExactly $script:stored.id
        }

        It 'fails closed for <Problem> with a single protected dispatch and no success output' -ForEach @(
            'transport error', 'redirect', 'switch during POST', 'null POST', 'POST array', 'POST nil ID', 'POST reuses ID',
            'POST wrong org', 'POST wrong platform', 'POST wrong type', 'POST wrong description', 'missing readback',
            'different readback ID', 'ambiguous readback', 'inbound readback', 'array address', 'object destination',
            'wrong host', 'network prefix', 'string version', 'extra matcher', 'extra address filter', 'typed actor',
            'missing prefix', 'bad timestamp', 'missing metadata', 'extra top-level property' |
                ForEach-Object { @{ Problem = $_ } }
        ) {
            # Copy nested fields independently so a bad stored rule cannot also corrupt the POST fixture.
            $script:stored.allowRule = $script:stored.allowRule.PSObject.Copy()
            $script:stored.allowRule.remoteIpAddress = @($script:stored.allowRule.remoteIpAddress[0].PSObject.Copy())
            switch ($Problem) {
                'transport error' { Mock Invoke-XdrPortalWriteRequest { throw 'Timeout' } }
                'redirect' { Mock Invoke-XdrPortalWriteRequest { throw 'Defender returned HTTP 307' } }
                'switch during POST' {
                    Mock Invoke-XdrPortalWriteRequest {
                        $script:headers['x-tid'] = 'different'
                        $script:postReply
                    }
                }
                'null POST' { $script:postReply = $null }
                'POST array' { $script:postReply = @($script:postReply) }
                'POST nil ID' { $script:postReply.id = [guid]::Empty.ToString() }
                'POST reuses ID' {
                    $script:prior = @($script:stored.PSObject.Copy())
                    $script:prior[0].name = 'Pre-existing rule'
                }
                'POST wrong org' { $script:postReply.orgId = 'different' }
                'POST wrong platform' { $script:postReply.supportedOs = 'MacOs' }
                'POST wrong type' { $script:postReply.customizationType = 'Other' }
                'POST wrong description' { $script:postReply.description = 'different' }
                'missing readback' { $script:later = @() }
                'different readback ID' { $script:stored.id = [guid]::NewGuid().ToString() }
                'ambiguous readback' {
                    $second = $script:stored.PSObject.Copy()
                    $second.id = [guid]::NewGuid().ToString()
                    $script:later += $second
                }
                'inbound readback' { $script:stored.allowRule.direction = 'In' }
                'array address' { $script:stored.allowRule.remoteIpAddress[0].address = @('192.0.2.7') }
                'object destination' { $script:stored.allowRule.remoteIpAddress = $script:stored.allowRule.remoteIpAddress[0] }
                'wrong host' { $script:stored.allowRule.remoteIpAddress[0].address = '192.0.2.8' }
                'network prefix' { $script:stored.allowRule.remoteIpAddress[0].prefix = 32 }
                'string version' { $script:stored.allowRule.remoteIpAddress[0].ipVersion = '4' }
                'extra matcher' { $script:stored.allowRule | Add-Member -NotePropertyName localIpAddress -NotePropertyValue @('192.0.2.8') }
                'extra address filter' { $script:stored.allowRule.remoteIpAddress[0] | Add-Member -NotePropertyName mask -NotePropertyValue '' }
                'typed actor' { $script:stored.createdBy = @('actor') }
                'missing prefix' { $script:stored.allowRule.remoteIpAddress[0].PSObject.Properties.Remove('prefix') }
                'bad timestamp' { $script:stored.lastModificationTime = 'garbage' }
                'missing metadata' { $script:stored.PSObject.Properties.Remove('profileId') }
                'extra top-level property' { $script:stored | Add-Member -NotePropertyName extra -NotePropertyValue $null }
            }

            $params = $script:argsForNew
            $emitted = [System.Collections.Generic.List[object]]::new()
            { New-XdrEndpointConfigurationIsolationAllowRule @params | ForEach-Object { $emitted.Add($_) } } |
                Should -Throw '*could not be verified*'
            $emitted.Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1
            Should -Invoke Clear-XdrCache -Exactly -Times 1
            Should -Invoke Clear-XdrCache -Exactly -Times 1 -ParameterFilter {
                $CacheKey -eq 'GetXdrEndpointConfigurationIsolationAllowRuleWindows' -and $TenantId -eq 'tenant-fixture'
            }
        }
    }

    It 'prompts by default and returns without a connection when the operator declines' {
        $manifest = (Get-Module XDRInternals).Path
        $command = @'
param([string]$Manifest)
$ErrorActionPreference = 'Stop'
Import-Module -Name $Manifest
New-XdrEndpointConfigurationIsolationAllowRule -OsPlatform MacOs -Name 'Disposable' -Description 'Synthetic' -RemoteIpAddress '192.0.2.7'
'Declined successfully'
'@
        $probe = Join-Path $TestDrive 'DeclineIsolationCreation.ps1'
        Set-Content -LiteralPath $probe -Value $command
        $pwsh = (Get-Process -Id $PID).Path
        $result = 'n' | & $pwsh -NoLogo -NoProfile -File $probe -Manifest $manifest
        $LASTEXITCODE | Should -Be 0
        ($result -join "`n") | Should -Match 'Declined successfully'
    }
}
