Describe 'Defender for Identity user and computer exclusion commands' {
    BeforeEach {
        $id = 'bcd8e7a8-5124-4b57-b908-a9a5a6709427'
        $secondId = 'bf59a507-1b7c-445c-a536-c8cb947aa36a'
        $connection = [pscustomobject]@{
            TenantId = 'tenant-fixture'; TenantHeader = 'tenant-fixture'
            Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            Headers = @{ 'x-tid' = 'tenant-fixture'; 'tenant-id' = 'tenant-fixture' }
        }
        $pages = [System.Collections.Generic.Queue[object]]::new()
        $pickerReplies = [System.Collections.Generic.Queue[object]]::new()
        $writes = [System.Collections.Generic.List[object]]::new()
        $which = [pscustomobject]@{ SecurityAlertTypeName = 'FixtureDetection'; ExclusionTypes = 'User, Computer' }
        Mock Initialize-XdrCollectionReadConnection { $connection } -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot { $connection } -ModuleName XDRInternals
        Mock Get-XdrIdentityExclusionPageSet {
            if ($Catalog) { return ,@($which) }
            return ,($pages.Dequeue())
        } -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest {
            $writes.Add([pscustomobject]@{ Method = $Method; Uri = $Uri; Payload = ConvertFrom-Json -InputObject $Body -AsHashtable -NoEnumerate })
            return $pickerReplies.Dequeue()
        } -ModuleName XDRInternals
        Mock Invoke-XdrPortalWriteRequest {
            $writes.Add([pscustomobject]@{ Method = $Method; Uri = $Uri; Payload = ConvertFrom-Json -InputObject $Body -AsHashtable -NoEnumerate })
        } -ModuleName XDRInternals
    }

    It 'accepts picker metadata and advances by actual row count' {
        $first = [pscustomobject]@{ Id = $id; Type = 'User'; IsFullyResolved = $true; SystemDisplayName = 'Fixture user' }
        $second = [pscustomobject]@{ Id = $secondId; Type = 'User'; IsFullyResolved = $true; SystemDisplayName = 'Second user' }
        $pickerReplies.Enqueue([pscustomobject]@{ '@odata.count' = 2; value = @($first); '@odata.etag' = 'fixture'; serviceVersion = '1' })
        $pickerReplies.Enqueue([pscustomobject]@{ '@odata.count' = 2; value = @($second) })

        $records = @(Get-XdrIdentityExclusionEntity -ExclusionType User -Search fixture)

        $records.Id | Should -Be @($id, $secondId)
        $writes[0].Uri.Query | Should -Match '\$skip=0'
        $writes[1].Uri.Query | Should -Match '\$skip=1'
        $writes[0].Payload.SearchType | Should -BeExactly 'User'
        $writes[0].Payload.Filter | Should -BeExactly 'fixture'
    }

    It 'streams individual picker results and emits nothing when empty' {
        $rows = @(1..6 | ForEach-Object {
            [pscustomobject]@{ Id = [guid]::NewGuid().ToString(); Type = 'User'; IsFullyResolved = $true }
        })
        $pickerReplies.Enqueue([pscustomobject]@{ '@odata.count' = $rows.Count; value = $rows })
        $pickerReplies.Enqueue([pscustomobject]@{ '@odata.count' = 0; value = @() })

        $first = @(Get-XdrIdentityExclusionEntity -ExclusionType User | Select-Object -First 5)
        $first.Id | Should -Be $rows[0..4].Id
        @(Get-XdrIdentityExclusionEntity -ExclusionType User).Count | Should -Be 0
    }

    It 'preserves the original <Kind> search error without calling the write helper' -ForEach @(
        @{ Kind = 'timeout'; Exception = [TimeoutException]::new('Read timeout') }
        @{ Kind = 'disconnect'; Exception = [Net.Http.HttpRequestException]::new(
            [Net.Http.HttpRequestError]::ResponseEnded, 'Read disconnected', $null, $null
        ) }
    ) {
        Mock Invoke-XdrPortalRequest { throw $Exception } -ModuleName XDRInternals
        $failure = { Get-XdrIdentityExclusionEntity -ExclusionType User } | Should -Throw -PassThru
        [object]::ReferenceEquals($failure.Exception, $Exception) | Should -BeTrue
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Method -eq 'Post' -and $Uri.AbsolutePath.EndsWith('/SearchSecurityPrincipals')
        }
        Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'fails the entire picker read on a repeated entity ID' {
        $row = [pscustomobject]@{ Id = $id; Type = 'Computer'; IsFullyResolved = $true }
        $pickerReplies.Enqueue([pscustomobject]@{ '@odata.count' = 2; value = @($row, $row) })
        { Get-XdrIdentityExclusionEntity -ExclusionType Computer } | Should -Throw '*invalid or duplicate entity*'
    }

    It 'returns unresolved native computer suggestions but rejects them as write targets' {
        $opaque = 'computer  fixture-only'
        $pickerReplies.Enqueue([pscustomobject]@{ '@odata.count' = 1; value = @(
            [pscustomobject]@{ Id = $opaque; Type = 'Computer'; IsFullyResolved = $false }
        ) })

        $records = @(Get-XdrIdentityExclusionEntity -ExclusionType Computer)

        $records[0].Id | Should -BeExactly $opaque
        $records[0].IsFullyResolved | Should -BeFalse
        { Add-XdrIdentityGlobalExclusion -ExclusionType Computer -EntityId $opaque -Confirm:$false } | Should -Throw
        $writes.Count | Should -Be 1
    }

    It 'rejects picker pages with <Fault>' -ForEach @(
        @{ Fault = 'an explicit error'; Page = @{ '@odata.count' = 0; value = @(); error = 'Service error' } }
        @{ Fault = 'missing value'; Page = @{ '@odata.count' = 0 } }
        @{ Fault = 'missing count'; Page = @{ value = @() } }
        @{ Fault = 'a continuation'; Page = @{ '@odata.count' = 0; value = @(); '@odata.nextLink' = 'https://example.invalid/' } }
    ) {
        $pickerReplies.Enqueue([pscustomobject]$Page)
        { Get-XdrIdentityExclusionEntity -ExclusionType User } | Should -Throw '*Invalid identity exclusion page*'
    }

    It 'rejects a noncanonical persisted member ID before writing' {
        $pages.Enqueue(@([pscustomobject]@{ Id = '{' + $id + '}'; ExclusionType = 'User' }))
        { Add-XdrIdentityGlobalExclusion -ExclusionType User -EntityId $id -Confirm:$false } |
            Should -Throw '*invalid security principal ID*'
        $writes.Count | Should -Be 0
    }

    It 'preserves an unrelated opaque computer exclusion when adding and removing a resolved computer' {
        $legacy = [pscustomobject]@{ Id = 'computer  legacy-fixture'; ExclusionType = 'Computer'; IsFullyResolved = $false }
        $resolved = [pscustomobject]@{ Id = $id; ExclusionType = 'Computer'; IsFullyResolved = $true }
        $pages.Enqueue(@($legacy))
        $pages.Enqueue(@($legacy, $resolved))
        $pages.Enqueue(@($legacy, $resolved))
        $pages.Enqueue(@($legacy))

        Add-XdrIdentityGlobalExclusion -ExclusionType Computer -EntityId $id -Confirm:$false
        Remove-XdrIdentityGlobalExclusion -ExclusionType Computer -EntityId $id -Confirm:$false

        $writes.Count | Should -Be 2
        $writes[0].Payload.ExcludedEntityIdentifiers | Should -BeExactly $id
        $writes[1].Payload.ExcludedEntityIdentifiers | Should -BeExactly $id
    }

    It 'adds a picker user ID to the global collection and verifies membership' {
        $pages.Enqueue(@())
        $pages.Enqueue(@([pscustomobject]@{ Id = $id; ExclusionType = 'User'; IsFullyResolved = $true; SystemDisplayName = 'Fixture' }))

        Add-XdrIdentityGlobalExclusion -ExclusionType User -EntityId $id -Confirm:$false

        $writes.Count | Should -Be 1
        $writes[0].Uri.AbsolutePath | Should -BeExactly '/apiproxy/aatp/api/workspace/configuration/exclusion/Global'
        $writes[0].Payload.ExclusionType | Should -BeExactly 'User'
        $writes[0].Payload.ExcludedEntityIdentifiers | Should -BeExactly $id
        $writes[0].Payload.ExcludedEntityIdentifiers.GetType().IsArray | Should -BeTrue
    }

    It 'removes a computer by exact persisted ID in an eligible detection' {
        $pages.Enqueue(@([pscustomobject]@{ Id = $id.ToUpperInvariant(); ExclusionType = 'Computer' }))
        $pages.Enqueue(@())

        Remove-XdrIdentityDetectionExclusion -DetectionName FixtureDetection -ExclusionType Computer -EntityId $id -Confirm:$false

        $writes.Count | Should -Be 1
        $writes[0].Method | Should -BeExactly 'Delete'
        $writes[0].Uri.AbsolutePath | Should -BeExactly '/apiproxy/aatp/api/workspace/configuration/exclusion/FixtureDetection'
        $writes[0].Payload.ExclusionType | Should -BeExactly 'Computer'
        $writes[0].Payload.ExcludedEntityIdentifiers | Should -BeExactly $id.ToUpperInvariant()
    }

    It 'pipes picker users with extra properties into <Action> for <Scope> with preview and verified writes' -ForEach @(
        @{ Action = 'Add'; Scope = 'Global'; Method = 'Post' }
        @{ Action = 'Remove'; Scope = 'Global'; Method = 'Delete' }
        @{ Action = 'Add'; Scope = 'FixtureDetection'; Method = 'Post' }
        @{ Action = 'Remove'; Scope = 'FixtureDetection'; Method = 'Delete' }
    ) {
        $arguments = @{}
        if ($Scope -eq 'Global') {
            $command = "$Action-XdrIdentityGlobalExclusion"
        } else {
            $command = "$Action-XdrIdentityDetectionExclusion"
            $arguments.DetectionName = $Scope
        }
        $rows = @(
            [pscustomobject]@{ Id = $id; Type = 'User'; DomainName = 'example.com'; IsFullyResolved = $true }
            [pscustomobject]@{ Id = $secondId; Type = 'User'; DomainName = $null; IpAddress = '192.0.2.4'; IsFullyResolved = $true }
        )
        $reply = [pscustomobject]@{ '@odata.count' = $rows.Count; value = $rows }
        $pickerReplies.Enqueue($reply)
        $pickerReplies.Enqueue($reply)

        Get-XdrIdentityExclusionEntity -ExclusionType User | & $command @arguments -WhatIf
        Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 0

        $members = @($rows | ForEach-Object {
            [pscustomobject]@{ Id = $_.Id; ExclusionType = $_.Type; IsFullyResolved = $true }
        })
        if ($Action -eq 'Add') {
            $pages.Enqueue(@())
            $pages.Enqueue(@($members[0]))
            $pages.Enqueue(@($members[0]))
            $pages.Enqueue($members)
        } else {
            $pages.Enqueue($members)
            $pages.Enqueue(@($members[1]))
            $pages.Enqueue(@($members[1]))
            $pages.Enqueue(@())
        }

        Get-XdrIdentityExclusionEntity -ExclusionType User | & $command @arguments -Confirm:$false

        $mutations = @($writes | Where-Object { $_.Uri.AbsolutePath -like '*/configuration/exclusion/*' })
        $mutations.Count | Should -Be 2
        foreach ($i in 0..1) {
            $mutations[$i].Method | Should -BeExactly $Method
            $mutations[$i].Uri.AbsolutePath | Should -BeExactly "/apiproxy/aatp/api/workspace/configuration/exclusion/$Scope"
            $mutations[$i].Payload.ExclusionType | Should -BeExactly 'User'
            $mutations[$i].Payload.ExcludedEntityIdentifiers | Should -BeExactly $rows[$i].Id
        }
        $pages.Count | Should -Be 0
    }

    Context 'Pipeline entity validation' -ForEach @(
        @{ Command = 'Add-XdrIdentityGlobalExclusion'; Arguments = @{} }
        @{ Command = 'Remove-XdrIdentityGlobalExclusion'; Arguments = @{} }
        @{ Command = 'Add-XdrIdentityDetectionExclusion'; Arguments = @{ DetectionName = 'FixtureDetection' } }
        @{ Command = 'Remove-XdrIdentityDetectionExclusion'; Arguments = @{ DetectionName = 'FixtureDetection' } }
    ) {
        It '<Command> rejects a guid-shaped unresolved picker object even in preview' {
            $row = [pscustomobject]@{ Id = $id; Type = 'User'; IsFullyResolved = $false }
            { $row | & $Command @Arguments -WhatIf } | Should -Throw '*unresolved identity*'
            { $row | & $Command @Arguments -Confirm:$false } | Should -Throw '*unresolved identity*'
            Should -Invoke Initialize-XdrCollectionReadConnection -ModuleName XDRInternals -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 0
        }

        It '<Command> rejects the opaque ID of an unresolved picker object before GUID conversion' {
            $row = [pscustomobject]@{ Id = 'computer  fixture-only'; Type = 'Computer'; IsFullyResolved = $false }
            { $row | & $Command @Arguments -WhatIf } | Should -Throw '*unresolved identity*'
            { $row | & $Command @Arguments -Confirm:$false } | Should -Throw '*unresolved identity*'
            Should -Invoke Initialize-XdrCollectionReadConnection -ModuleName XDRInternals -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 0
        }

        It '<Command> rejects conflicting ID properties and accepts matching GUIDs' {
            $row = [pscustomobject]@{ EntityId = [guid]$secondId; Id = $id; Type = 'User' }
            { $row | & $Command @Arguments -WhatIf } | Should -Throw '*conflicting EntityId and Id*'
            $row.EntityId = [guid]$id
            $row | & $Command @Arguments -WhatIf
            Should -Invoke Initialize-XdrCollectionReadConnection -ModuleName XDRInternals -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 0
        }
    }

    It 'rejects duplicate IDs and mismatched types before connecting' {
        { Add-XdrIdentityGlobalExclusion -ExclusionType User -EntityId @($id, $id.ToUpperInvariant()) -WhatIf } | Should -Throw '*distinct, nonempty*'
        { Add-XdrIdentityDetectionExclusion -DetectionName FixtureDetection -ExclusionType DomainName -EntityId $id -WhatIf } | Should -Throw '*User or Computer*'
        Should -Invoke Initialize-XdrCollectionReadConnection -ModuleName XDRInternals -Times 0 -Exactly
    }
}
