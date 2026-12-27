. (Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1')

Describe 'Defender for Identity exclusion mutations' -Tag 'Functions', 'Identity' {
    BeforeEach {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        InModuleScope XDRInternals { $script:XdrCacheStore = @{} }
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a

        $global:__xdrIdentityExclusionWriteTest = @{
            Global = @([pscustomobject]@{ Id = '192.0.2.1'; SystemDisplayName = '192.0.2.1'; ExclusionType = 'Subnet' })
            FirstSecurityAlert = @()
            Requests = [System.Collections.Generic.List[object]]::new()
            Fault = ''
            FailOnRequest = 0
        }
        Mock Invoke-RestMethod {
            $request = [uri]$Uri
            $state = $global:__xdrIdentityExclusionWriteTest
            $scope = $request.Segments[-1].TrimEnd('/')
            if ($Method -eq 'Get') {
                if ($scope -eq 'SecurityAlertExclusionDatas') {
                    $items = @([pscustomobject]@{ SecurityAlertTypeName = 'FirstSecurityAlert'; ExclusionTypes = 'User, Subnet' })
                } else {
                    $items = @($state[$scope])
                }
                $offset = [int][regex]::Match($request.Query, '\$skip=(\d+)').Groups[1].Value
                $page = @($items | Select-Object -Skip $offset -First 20)
                return [pscustomobject]@{ '@odata.count' = $items.Count; value = $page }
            }
            $payload = $Body | ConvertFrom-Json
            $state.Requests.Add([pscustomobject]@{ Scope = $scope; Method = $Method; Payload = $payload })
            if ($state.Fault -eq 'transport') { throw 'Synthetic failure after dispatch' }

            if ($Method -eq 'Post') {
                $addresses = @($payload.ExcludedEntityIdentifiers | ForEach-Object { $_ -replace '/32$', '' })
                if ($state.Fault -eq 'partial' -and ($state.FailOnRequest -eq 0 -or $state.Requests.Count -eq $state.FailOnRequest)) {
                    $addresses = @($addresses[0])
                }
                foreach ($address in $addresses) {
                    $display = $address
                    if ($state.Fault -eq 'invalid display readback') {
                        $display = @($address, '198.51.100.59')
                    }
                    $state[$scope] += [pscustomobject]@{ Id = $address; SystemDisplayName = $display; ExclusionType = 'Subnet' }
                }
                if ($state.Fault -eq 'drop unrelated') {
                    $state[$scope] = @($state[$scope] | Where-Object { $_.Id -ne '192.0.2.1' })
                }
                return $addresses.Count
            }

            $state[$scope] = @($state[$scope] | Where-Object { $_.Id -cnotin $payload.ExcludedEntityIdentifiers })
        } -ModuleName XDRInternals
    }

    AfterEach {
        $global:__xdrIdentityExclusionWriteTest = $null
        $connectionHttp.Unexpected | Should -BeFalse
    }

    BeforeAll {
        function New-SyntheticSubnetRows {
            param ([int]$Count)

            for ($i = 0; $i -lt $Count; $i++) {
                $address = '10.0.{0}.{1}' -f [Math]::Floor($i / 256), ($i % 256)
                [pscustomobject]@{ Id = $address; SystemDisplayName = $null; ExclusionType = 'Subnet' }
            }
        }
    }

    It 'sends one native-shaped detection POST and DELETE for two exact owned IPv4 hosts' {
        $state = $global:__xdrIdentityExclusionWriteTest
        Add-XdrIdentityDetectionExclusion FirstSecurityAlert subnet @('192.0.2.56', '198.51.100.56/32') -Confirm:$false
        $state.FirstSecurityAlert.Count | Should -Be 2
        $state.Requests[0].Scope | Should -BeExactly 'FirstSecurityAlert'
        $state.Requests[0].Payload.ExclusionType | Should -Be @('Subnet')
        ($state.Requests[0].Payload.ExclusionType -is [array]) | Should -BeTrue
        $state.Requests[0].Payload.ExcludedEntityIdentifiers | Should -Be @('192.0.2.56/32', '198.51.100.56/32')

        Remove-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet -IpAddress @('192.0.2.56/32', '198.51.100.56') -Confirm:$false
        $state.FirstSecurityAlert.Count | Should -Be 0
        $state.Requests.Count | Should -Be 2
        $state.Requests[0].Method | Should -Be 'Post'
        $state.Requests[1].Method | Should -Be 'Delete'
        $state.Requests[1].Payload.ExcludedEntityIdentifiers | Should -Be @('192.0.2.56', '198.51.100.56')
        $state.Global.Count | Should -Be 1
    }

    It 'updates 108 hosts in deterministic two-identifier requests for Add and Remove' {
        $state = $global:__xdrIdentityExclusionWriteTest
        $addresses = @(1..108 | ForEach-Object { '203.0.113.{0}' -f $_ })
        Add-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet -IpAddress $addresses -Confirm:$false
        $state.Requests.Count | Should -Be 54
        $state.FirstSecurityAlert.Count | Should -Be 108
        for ($i = 0; $i -lt 54; $i++) {
            $request = $state.Requests[$i]
            $request.Method | Should -Be 'Post'
            $request.Payload.ExcludedEntityIdentifiers | Should -Be @(($addresses[2 * $i] + '/32'), ($addresses[2 * $i + 1] + '/32'))
        }
        Remove-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet -IpAddress $addresses -Confirm:$false
        $state.Requests.Count | Should -Be 108
        $state.FirstSecurityAlert.Count | Should -Be 0
        for ($i = 0; $i -lt 54; $i++) {
            $request = $state.Requests[54 + $i]
            $request.Method | Should -Be 'Delete'
            $request.Payload.ExcludedEntityIdentifiers | Should -Be @($addresses[2 * $i], $addresses[2 * $i + 1])
        }
    }

    It 'stops a 108-host command at a partial third chunk and reports the untouched input range' {
        $state = $global:__xdrIdentityExclusionWriteTest
        $state.Fault = 'partial'
        $state.FailOnRequest = 3
        $addresses = @(1..108 | ForEach-Object { '203.0.113.{0}' -f $_ })
        { Add-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet -IpAddress $addresses -Confirm:$false } |
            Should -Throw '*4 earlier entries were verified*positions 5 through 6 were attempted*102 later entries were not submitted*1 of 2*'
        $state.Requests.Count | Should -Be 3
        $state.FirstSecurityAlert.Count | Should -Be 5
        $state.Requests[2].Payload.ExcludedEntityIdentifiers | Should -Be @('203.0.113.5/32', '203.0.113.6/32')
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -eq 'Delete' }
    }

    It 'rejects a duplicate at the end of a 108-host request before writing' {
        $addresses = @(1..107 | ForEach-Object { '203.0.113.{0}' -f $_ })
        $addresses += '203.0.113.1/32'
        { Add-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet -IpAddress $addresses -Confirm:$false } |
            Should -Throw '*distinct IPv4*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'uses explicit singleton Global scope and preserves unrelated membership' {
        $state = $global:__xdrIdentityExclusionWriteTest
        Add-XdrIdentityGlobalExclusion -IpAddress '198.51.100.56/32' -Confirm:$false
        $state.Global.Id | Should -Be @('192.0.2.1', '198.51.100.56')
        Remove-XdrIdentityGlobalExclusion -IpAddress '198.51.100.56' -Confirm:$false
        $state.Global.Id | Should -Be @('192.0.2.1')
        @($state.Requests | Where-Object Scope -EQ 'Global').Count | Should -Be 2
        $state.Requests[0].Payload.ExcludedEntityIdentifiers | Should -Be @('198.51.100.56/32')
        ($state.Requests[0].Payload.ExcludedEntityIdentifiers -is [array]) | Should -BeTrue
    }

    It 'creates and removes mixed IPv4 and IPv6 hosts and CIDRs in Global' {
        $state = $global:__xdrIdentityExclusionWriteTest
        $targets = @('192.0.2.8', '192.0.2.128/27', '2001:0DB8::8', '2001:db8:1::/64')

        Add-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress $targets -Confirm:$false
        $state.Requests.Count | Should -Be 1
        $state.Requests[0].Payload.ExcludedEntityIdentifiers | Should -Be @('192.0.2.8/32', '192.0.2.128/27', '2001:db8::8', '2001:db8:1::/64')
        $state.Global.Count | Should -Be 5
        Remove-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress $targets -Confirm:$false
        $state.Requests[1].Payload.ExcludedEntityIdentifiers | Should -Be @('192.0.2.8', '192.0.2.128/27', '2001:db8::8', '2001:db8:1::/64')
        $state.Global.Id | Should -Be @('192.0.2.1')
    }

    It 'prevents equivalent IPv6 targets and inconsistent address family representations' {
        { Add-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress @('2001:db8::8/128', '2001:0db8:0::8') -Confirm:$false } |
            Should -Throw '*distinct IPv4 or IPv6*'
        { Add-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress @('2001:db8::1/64', '2001:db8::2/64') -Confirm:$false } |
            Should -Throw '*distinct IPv4 or IPv6*'
        { Add-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '2001:db8::8/129' -Confirm:$false } |
            Should -Throw '*prefix outside the address family range*'
        { Add-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress 'fe80::8%1' -Confirm:$false } | Should -Throw '*unscoped IPv6*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'removes an equivalent IPv6 range by the exact persisted ID' {
        $state = $global:__xdrIdentityExclusionWriteTest
        $state.Global += [pscustomobject]@{
            Id = '2001:0db8:0000::/64'; SystemDisplayName = '2001:db8::/64'; ExclusionType = 'Subnet'
        }
        Remove-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '2001:db8::/64' -Confirm:$false
        $state.Requests[0].Payload.ExcludedEntityIdentifiers | Should -Be @('2001:0db8:0000::/64')
        $state.Global.Id | Should -Be @('192.0.2.1')
    }

    It 'rejects overlapping targets across the entire add command in <Case>' -ForEach @(
        @{ Case = 'network first'; Addresses = @('2001:db8::/64', '192.0.2.8', '2001:db8::8') }
        @{ Case = 'network last'; Addresses = @('2001:db8::8', '192.0.2.8', '2001:db8::/64') }
        @{ Case = 'IPv4 ranges'; Addresses = @('192.0.2.128/27', '192.0.2.136/29') }
    ) {
        { Add-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet -IpAddress $Addresses -Confirm:$false } |
            Should -Throw '*already covers another entry*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter { $Method -ne 'Get' }
    }

    It 'rejects an IPv6 target already covered by an existing IPv6 exclusion' {
        $state = $global:__xdrIdentityExclusionWriteTest
        $state.Global += [pscustomobject]@{ Id = '2001:db8::/64'; SystemDisplayName = $null; ExclusionType = 'Subnet' }
        { Add-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '2001:DB8::0008' -Confirm:$false } |
            Should -Throw '*already contains a requested*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter { $Method -ne 'Get' }
    }

    It 'does not connect or write under WhatIf on any public mutation' {
        Add-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet -IpAddress '192.0.2.56' -WhatIf
        Remove-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet -IpAddress '192.0.2.56' -WhatIf
        Add-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '192.0.2.56' -WhatIf
        Remove-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '192.0.2.56' -WhatIf
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'infers IP and domain types and rejects mismatches for <Command>' -ForEach @(
        @{ Command = 'Add-XdrIdentityGlobalExclusion'; Arguments = @{} }
        @{ Command = 'Remove-XdrIdentityGlobalExclusion'; Arguments = @{} }
        @{ Command = 'Add-XdrIdentityDetectionExclusion'; Arguments = @{ DetectionName = 'FirstSecurityAlert' } }
        @{ Command = 'Remove-XdrIdentityDetectionExclusion'; Arguments = @{ DetectionName = 'FirstSecurityAlert' } }
    ) {
        $parameterSets = (Get-Command $Command).ParameterSets
        foreach ($set in $parameterSets) {
            $typeParameter = $set.Parameters | Where-Object Name -EQ ExclusionType
            $typeParameter.IsMandatory | Should -Be ($set.Name -eq 'Entity')
            $typeParameter.ValueFromPipelineByPropertyName | Should -Be ($set.Name -eq 'Entity')
            foreach ($selector in $set.Parameters | Where-Object Name -In IpAddress, DomainName) {
                $selector.ValueFromPipelineByPropertyName | Should -BeFalse
            }
        }
        & $Command @Arguments -IpAddress '192.0.2.4' -WhatIf
        & $Command @Arguments -DomainName 'example.com' -WhatIf
        if ($Arguments.ContainsKey('DetectionName')) {
            $detections = @(
                [pscustomobject]@{ DetectionName = 'FirstSecurityAlert'; Type = 'User' }
                [pscustomobject]@{ DetectionName = 'SecondSecurityAlert'; ExclusionType = 'Computer' }
            )
            $detections | & $Command -IpAddress '192.0.2.4' -WhatIf
            $detections | & $Command -DomainName 'example.com' -WhatIf
        }
        { & $Command @Arguments -ExclusionType User -IpAddress '192.0.2.4' -WhatIf } | Should -Throw '*only the Subnet*'
        { & $Command @Arguments -ExclusionType Computer -DomainName 'example.com' -WhatIf } | Should -Throw '*ExclusionType DomainName*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It '<Command> completes and validates the four exclusion types' -ForEach @(
        @{ Command = 'Get-XdrIdentityGlobalExclusion'; Arguments = @{} }
        @{ Command = 'Get-XdrIdentityDetectionExclusion'; Arguments = @{} }
        @{ Command = 'Add-XdrIdentityGlobalExclusion'; Arguments = @{ IpAddress = '192.0.2.4'; WhatIf = $true } }
        @{ Command = 'Remove-XdrIdentityGlobalExclusion'; Arguments = @{ IpAddress = '192.0.2.4'; WhatIf = $true } }
        @{ Command = 'Add-XdrIdentityDetectionExclusion'; Arguments = @{ DetectionName = 'FirstSecurityAlert'; IpAddress = '192.0.2.4'; WhatIf = $true } }
        @{ Command = 'Remove-XdrIdentityDetectionExclusion'; Arguments = @{ DetectionName = 'FirstSecurityAlert'; IpAddress = '192.0.2.4'; WhatIf = $true } }
    ) {
        $line = "$Command -ExclusionType "
        $completions = [System.Management.Automation.CommandCompletion]::CompleteInput($line, $line.Length, $null).CompletionMatches
        ($completions.CompletionText | Sort-Object) | Should -Be @('Computer', 'DomainName', 'Subnet', 'User')
        { & $Command @Arguments -ExclusionType Unsupported } | Should -Throw -ErrorId 'ParameterArgumentValidationError,*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects unsupported types, a scope alias, duplicates and malformed literals before connecting' {
        { Add-XdrIdentityGlobalExclusion -ExclusionType DomainName -IpAddress '192.0.2.56' -Confirm:$false } | Should -Throw '*only the Subnet*'
        { Add-XdrIdentityDetectionExclusion -DetectionName Global -ExclusionType Subnet -IpAddress '192.0.2.56' } | Should -Throw '*explicit Global*'
        { Add-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet -IpAddress @('192.0.2.56', '192.0.2.56/32') } | Should -Throw '*distinct IPv4*'
        { Remove-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '192.0.2.0/33' -Confirm:$false } | Should -Throw '*prefix outside the address family range*'
        { Remove-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '::ffff:192.0.2.56' -Confirm:$false } | Should -Throw '*canonical IPv4*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'fails preflight on a covering subnet or missing exact removal target' {
        $global:__xdrIdentityExclusionWriteTest.Global = @([pscustomobject]@{
            Id = '192.0.2.0/24'; SystemDisplayName = '192.0.2.0/24'; ExclusionType = 'Subnet'
        })
        { Add-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '192.0.2.56' -Confirm:$false } | Should -Throw '*already contains*'
        { Remove-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '192.0.2.56' -Confirm:$false } | Should -Throw '*exact IP host or network*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Method -ne 'Get' }
    }

    It 'reports a partial or uncertain request without retrying' -ForEach @(
        @{ Mode = 'partial' }
        @{ Mode = 'transport' }
    ) {
        $global:__xdrIdentityExclusionWriteTest.Fault = $Mode
        { Add-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet -IpAddress @('192.0.2.56', '198.51.100.56') } |
            Should -Throw '*mutation could not be verified*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Method -eq 'Post' }
    }


    It 'accepts a command with more than 108 explicit hosts under WhatIf' {
        $addresses = @(1..109 | ForEach-Object { '203.0.113.{0}' -f $_ })
        Add-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet -IpAddress $addresses -WhatIf
        Remove-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet -IpAddress $addresses -WhatIf
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'verifies an addition from 3999 to 4000 Subnet rows in <Scope>' -ForEach @(
        @{ Scope = 'FirstSecurityAlert' }
        @{ Scope = 'Global' }
    ) {
        $state = $global:__xdrIdentityExclusionWriteTest
        $state[$Scope] = @(New-SyntheticSubnetRows -Count 3999)
        if ($Scope -eq 'Global') {
            Add-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '203.0.113.56' -Confirm:$false
        } else {
            Add-XdrIdentityDetectionExclusion -DetectionName $Scope -ExclusionType Subnet -IpAddress '203.0.113.56' -Confirm:$false
        }
        $state[$Scope].Count | Should -Be 4000
        $state.Requests.Count | Should -Be 1
    }

    It 'writes nothing when <Scope> would exceed the read ceiling from <StartingCount> rows' -ForEach @(
        @{ Scope = 'FirstSecurityAlert'; StartingCount = 4000; AddedCount = 1 }
        @{ Scope = 'Global'; StartingCount = 4000; AddedCount = 1 }
        @{ Scope = 'FirstSecurityAlert'; StartingCount = 3998; AddedCount = 5 }
    ) {
        $state = $global:__xdrIdentityExclusionWriteTest
        $state[$Scope] = @(New-SyntheticSubnetRows -Count $StartingCount)
        $addresses = @(1..$AddedCount | ForEach-Object { '203.0.113.{0}' -f $_ })
        if ($Scope -eq 'Global') {
            { Add-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress $addresses[0] -Confirm:$false } |
                Should -Throw '*verified 4000-row limit*'
        } else {
            { Add-XdrIdentityDetectionExclusion -DetectionName $Scope -ExclusionType Subnet -IpAddress $addresses -Confirm:$false } |
                Should -Throw '*verified 4000-row limit*'
        }
        $state.Requests.Count | Should -Be 0
        $state[$Scope].Count | Should -Be $StartingCount
    }

    It 'rejects non-scalar or conflicting display values before sending any write' -ForEach @(
        @{ Display = @('192.0.2.1', '192.0.2.2') }
        @{ Display = @('192.0.2.1') }
        @{ Display = '192.0.2.2' }
        @{ Display = '' }
    ) {
        $state = $global:__xdrIdentityExclusionWriteTest
        $state.Global[0].SystemDisplayName = $Display
        { Add-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '198.51.100.56' -Confirm:$false } | Should -Throw
        $state.Requests.Count | Should -Be 0
    }

    It 'stops before later chunks when readback has a non-scalar display value' {
        $state = $global:__xdrIdentityExclusionWriteTest
        $state.Fault = 'invalid display readback'
        { Add-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet -IpAddress @('203.0.113.56', '203.0.113.57', '203.0.113.58') } |
            Should -Throw '*1 later entries were not submitted*could not be reconciled*'
        $state.Requests.Count | Should -Be 1
    }

    It 'does not accept readback that lost an unrelated member' {
        $global:__xdrIdentityExclusionWriteTest.Fault = 'drop unrelated'
        { Add-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '198.51.100.56' -Confirm:$false } |
            Should -Throw '*mutation could not be verified*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Method -eq 'Post' }
    }
}
