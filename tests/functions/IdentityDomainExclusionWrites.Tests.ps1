Describe 'Defender for Identity domain exclusion writes' {
    BeforeEach {
        $boundConnection = [pscustomobject]@{
            TenantId = 'tenant-fixture'
            TenantHeader = 'tenant-fixture'
            Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            Headers = @{ 'x-tid' = 'tenant-fixture'; 'tenant-id' = 'tenant-fixture' }
        }
        $unrelated = [pscustomobject][ordered]@{ Id = 'existing.example'; ExclusionType = 'DomainName'; DomainName = 'existing.example'; SystemDisplayName = 'existing.example' }
        $one = [pscustomobject][ordered]@{ Id = 'one.example'; ExclusionType = 'DomainName'; DomainName = 'one.example'; SystemDisplayName = 'one.example' }
        $two = [pscustomobject][ordered]@{ Id = 'xn--bcher-kva.example'; ExclusionType = 'DomainName'; DomainName = 'bücher.example'; SystemDisplayName = 'bücher.example' }
        $inventory = [System.Collections.Generic.Queue[object]]::new()
        $requests = [System.Collections.Generic.List[object]]::new()
        $detectionCatalog = @([pscustomobject]@{ SecurityAlertTypeName = 'FixtureDetection'; ExclusionTypes = 'DomainName, Subnet' })
        Mock Initialize-XdrCollectionReadConnection { $boundConnection } -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot { $boundConnection } -ModuleName XDRInternals
        Mock Get-XdrIdentityExclusionPageSet {
            if ($Catalog) { return ,$detectionCatalog }
            return ,($inventory.Dequeue())
        } -ModuleName XDRInternals
        Mock Invoke-XdrPortalWriteRequest {
            [void]$requests.Add([pscustomobject]@{
                Uri = $Uri
                Method = $Method
                Body = ConvertFrom-Json -InputObject $Body -AsHashtable -NoEnumerate
                SameSession = [object]::ReferenceEquals($WebSession, $boundConnection.Session)
            })
        } -ModuleName XDRInternals
    }

    It 'creates multiple global domains in order and verifies each write' {
        $inventory.Enqueue(@($unrelated))
        $inventory.Enqueue(@($unrelated, $one))
        $inventory.Enqueue(@($unrelated, $one, $two))

        $returned = Add-XdrIdentityGlobalExclusion -ExclusionType DomainName -DomainName one.example, 'bücher.example' -Confirm:$false

        $returned | Should -BeNullOrEmpty
        $requests.Count | Should -Be 2
        $requests[0].Uri.AbsolutePath | Should -BeExactly '/apiproxy/aatp/api/workspace/configuration/exclusion/Global'
        $requests[0].Method | Should -BeExactly 'Post'
        $requests[0].Body.ExclusionType.GetType().IsArray | Should -BeTrue
        $requests[0].Body.ExclusionType | Should -BeExactly 'DomainName'
        $requests[0].Body.ExcludedEntityIdentifiers | Should -BeExactly 'one.example'
        $requests[1].Body.ExcludedEntityIdentifiers | Should -BeExactly 'xn--bcher-kva.example'
        $requests[0].SameSession | Should -BeTrue
        Should -Invoke Get-XdrIdentityExclusionPageSet -ModuleName XDRInternals -Times 3 -Exactly
    }

    It 'removes the exact persisted ID in the requested supported detection' {
        $one.Id = 'ONE.EXAMPLE'
        $inventory.Enqueue(@($unrelated, $one))
        $inventory.Enqueue(@($unrelated))

        Remove-XdrIdentityDetectionExclusion -DetectionName FixtureDetection -ExclusionType DomainName -DomainName one.example -Confirm:$false

        $requests.Count | Should -Be 1
        $requests[0].Uri.AbsolutePath | Should -BeExactly '/apiproxy/aatp/api/workspace/configuration/exclusion/FixtureDetection'
        $requests[0].Method | Should -BeExactly 'Delete'
        $requests[0].Body.ExcludedEntityIdentifiers | Should -BeExactly 'ONE.EXAMPLE'
    }

    It 'rejects a detection with no domain exclusions' {
        $detectionCatalog[0].ExclusionTypes = 'Subnet'
        { Add-XdrIdentityDetectionExclusion -DetectionName FixtureDetection -ExclusionType DomainName -DomainName one.example -Confirm:$false } |
            Should -Throw '*does not advertise domains*'
        $requests.Count | Should -Be 0
    }

    It 'checks all requested removal members before sending any writes' {
        $inventory.Enqueue(@($unrelated, $one))
        { Remove-XdrIdentityGlobalExclusion -ExclusionType DomainName -DomainName one.example, two.example -Confirm:$false } |
            Should -Throw '*No matching domain exclusion*'
        $requests.Count | Should -Be 0
    }

    It 'accepts unchanged rows whose properties arrived in another order' {
        $reordered = [pscustomobject][ordered]@{
            SystemDisplayName = 'existing.example'; DomainName = 'existing.example'
            ExclusionType = 'DomainName'; Id = 'existing.example'
        }
        $inventory.Enqueue(@($unrelated))
        $inventory.Enqueue(@($reordered, $one))

        Add-XdrIdentityGlobalExclusion -ExclusionType DomainName -DomainName one.example -Confirm:$false

        $requests.Count | Should -Be 1
    }

    It 'stops subsequent writes when unrelated rows change' {
        $edited = [pscustomobject][ordered]@{ Id = 'existing.example'; ExclusionType = 'DomainName'; DomainName = 'existing.example'; SystemDisplayName = 'changed' }
        $inventory.Enqueue(@($unrelated))
        $inventory.Enqueue(@($edited, $one))
        { Add-XdrIdentityGlobalExclusion -ExclusionType DomainName -DomainName one.example, two.example -Confirm:$false } |
            Should -Throw '*not verified*'
        $requests.Count | Should -Be 1
    }

    It 'rejects duplicate selections across internationalized spellings' {
        { Add-XdrIdentityGlobalExclusion -ExclusionType DomainName -DomainName 'bücher.example', 'xn--bcher-kva.example' -WhatIf } |
            Should -Throw '*distinct domain names*'
        Should -Invoke Initialize-XdrCollectionReadConnection -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'rejects invalid DNS spelling <Sample> before connecting' -ForEach @(
        @{ Sample = '*' }
        @{ Sample = '*.example.com' }
        @{ Sample = 'example' }
        @{ Sample = 'example.com.' }
        @{ Sample = 'a_b.example' }
        @{ Sample = 'example.com/path' }
        @{ Sample = '192.0.2.1' }
    ) {
        { Add-XdrIdentityGlobalExclusion -ExclusionType DomainName -DomainName $Sample -WhatIf } |
            Should -Throw '*fully qualified DNS domain names*'
        Should -Invoke Initialize-XdrCollectionReadConnection -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'previews a valid domain without connecting' {
        Add-XdrIdentityGlobalExclusion -ExclusionType DomainName -DomainName 'one.example' -WhatIf
        Should -Invoke Initialize-XdrCollectionReadConnection -ModuleName XDRInternals -Times 0 -Exactly
    }
}
