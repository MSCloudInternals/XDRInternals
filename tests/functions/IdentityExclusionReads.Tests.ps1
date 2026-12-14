. (Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1')

Describe 'Defender for Identity exclusion reads' -Tag 'Functions', 'Identity' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:session = $null
            $script:headers = @{}
        }
        $global:__xdrIdentityExclusionReadTest = @{
            Catalog = @(
                [pscustomobject]@{ SecurityAlertTypeName = 'FirstSecurityAlert'; ExclusionTypes = 'User, Computer, Subnet' }
                [pscustomobject]@{ SecurityAlertTypeName = 'SecondSecurityAlert'; ExclusionTypes = 'DomainName' }
            )
            Entities = @([pscustomobject]@{ Id = 'fixture'; ExclusionType = 'Subnet'; SystemDisplayName = 'fixture' })
            Fault = ''
        }
        Mock Invoke-RestMethod {
            $uriObject = [uri]$Uri
            $query = $uriObject.Query
            $offset = [int][regex]::Match($query, '\$skip=(\d+)').Groups[1].Value
            $state = $global:__xdrIdentityExclusionReadTest
            $items = if ($uriObject.AbsolutePath -like '*/SecurityAlertExclusionDatas/') { $state.Catalog } else { $state.Entities }
            $pageItems = @($items | Select-Object -Skip $offset -First 20)
            $total = $items.Count
            switch ($state.Fault) {
                'duplicate' { if ($offset) { $pageItems[0] = $items[0] } }
                'short page' { if ($offset) { $pageItems = @() } }
                'changed count' { if ($offset) { $total++ } }
                'malformed value' { return [pscustomobject]@{ '@odata.count' = 1; value = $items[0] } }
                'next link' { return [pscustomobject]@{ '@odata.count' = $total; value = $pageItems; '@odata.nextLink' = 'https://example.invalid/' } }
                'error envelope' { return [pscustomobject]@{ '@odata.count' = 0; value = @(); error = [pscustomobject]@{ code = 'fixture' } } }
                'entity error envelope' {
                    if ($uriObject.AbsolutePath -like '*ExclusionEntityDatas/*') {
                        return [pscustomobject]@{ '@odata.count' = 0; value = @(); error = [pscustomobject]@{ code = 'fixture' } }
                    }
                }
                'over cap' { $total = 4001 }
                'http' { if ($offset) { throw 'Synthetic transport error' } }
            }
            [pscustomobject]@{ '@odata.count' = $total; value = $pageItems }
        } -ModuleName XDRInternals
    }

    AfterEach { $global:__xdrIdentityExclusionReadTest = $null }

    It 'loads four counted catalog pages and filters using the current enum metadata' {
        $global:__xdrIdentityExclusionReadTest.Catalog = @(for ($i = 0; $i -lt 69; $i++) {
            $types = if ($i % 2 -eq 0) { 'User, Subnet' } else { 'DomainName' }
            [pscustomobject]@{ SecurityAlertTypeName = "Detection$i"; ExclusionTypes = $types }
        })
        $catalog = Get-XdrIdentityDetectionExclusion -ListDetections -ExclusionType subnet
        $catalog.Count | Should -Be 35
        $catalog[0].SecurityAlertTypeName | Should -BeExactly 'Detection0'
        $catalog[-1].SecurityAlertTypeName | Should -BeExactly 'Detection68'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 4 -ParameterFilter { $Method -eq 'Get' }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -ceq 'https://security.microsoft.com/apiproxy/aatp/odata/SecurityAlertExclusionDatas/?$count=true&$top=20&$skip=60'
        }
    }

    It 'uses a verified explicit detection and byte-encoded type query' {
        $items = Get-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet
        ($items -is [object[]]) | Should -BeTrue
        $items.Count | Should -Be 1
        $items[0].Id | Should -BeExactly 'fixture'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -ceq 'https://security.microsoft.com/apiproxy/aatp/odata/ExclusionEntityDatas/FirstSecurityAlert?$count=true&$top=20&$skip=0&$filter=ExclusionType%20eq%20%27Subnet%27'
        }
    }

    It 'uses the explicit Global scope and returns a real empty array' {
        $global:__xdrIdentityExclusionReadTest.Entities = @()
        $items = Get-XdrIdentityGlobalExclusion -ExclusionType domainname
        ($items -is [object[]]) | Should -BeTrue
        $items.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -ceq 'https://security.microsoft.com/apiproxy/aatp/odata/ExclusionEntityDatas/Global?$count=true&$top=20&$skip=0&$filter=ExclusionType%20eq%20%27DomainName%27'
        }
    }

    It 'fails before any entity request for unknown detections or unsupported types' {
        { Get-XdrIdentityDetectionExclusion -DetectionName firstsecurityalert -ExclusionType Subnet } | Should -Throw '*exact entry*'
        { Get-XdrIdentityDetectionExclusion -DetectionName SecondSecurityAlert -ExclusionType User } | Should -Throw '*does not advertise*'
        { Get-XdrIdentityDetectionExclusion -DetectionName Global -ExclusionType User } | Should -Throw '*explicitly select global*'
        { Get-XdrIdentityDetectionExclusion -DetectionName 'Unsafe%2FPath' -ExclusionType User } | Should -Throw
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Uri -like '*ExclusionEntityDatas/*' }
    }

    It 'fails closed without streamed results on <Fault>' -ForEach @(
        @{ Fault = 'duplicate' }
        @{ Fault = 'short page' }
        @{ Fault = 'changed count' }
        @{ Fault = 'malformed value' }
        @{ Fault = 'next link' }
        @{ Fault = 'over cap' }
        @{ Fault = 'http' }
    ) {
        $global:__xdrIdentityExclusionReadTest.Fault = $Fault
        $global:__xdrIdentityExclusionReadTest.Entities = @(for ($i = 0; $i -lt 21; $i++) {
            [pscustomobject]@{ Id = "fixture$i"; ExclusionType = 'Subnet' }
        })
        $observed = [System.Collections.Generic.List[object]]::new()
        { Get-XdrIdentityGlobalExclusion -ExclusionType Subnet | ForEach-Object { $observed.Add($_) } } | Should -Throw
        $observed.Count | Should -Be 0
    }

    It 'rejects counted empty service errors in catalog, detection and Global routes' {
        $global:__xdrIdentityExclusionReadTest.Fault = 'error envelope'
        { Get-XdrIdentityDetectionExclusion -ListDetections } | Should -Throw '*Invalid identity exclusion page*'

        $global:__xdrIdentityExclusionReadTest.Fault = 'entity error envelope'
        { Get-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet } |
            Should -Throw '*Invalid identity exclusion page*'
        { Get-XdrIdentityGlobalExclusion -ExclusionType Subnet } | Should -Throw '*Invalid identity exclusion page*'
    }

    It 'rejects malformed catalog flags <Flags> rather than inferring capability' -ForEach @(
        @{ Flags = 'No Subnet' }
        @{ Flags = 'User,|Subnet' }
        @{ Flags = 'Subnet, Subnet' }
        @{ Flags = 'None, Subnet' }
    ) {
        $global:__xdrIdentityExclusionReadTest.Catalog[0].ExclusionTypes = $Flags
        { Get-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet } |
            Should -Throw '*Invalid identity exclusion detection metadata*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Uri -like '*ExclusionEntityDatas/*' }
    }

    It 'rejects a public type with a zero-width character before connecting' {
        $typeAlias = 'Sub' + [char]0x200B + 'net'
        { Get-XdrIdentityGlobalExclusion -ExclusionType $typeAlias } | Should -Throw '*exact identity exclusion type*'
        { Get-XdrIdentityDetectionExclusion -ListDetections -ExclusionType $typeAlias } | Should -Throw '*exact identity exclusion type*'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects an entity type inconsistent with the requested scope filter' {
        $global:__xdrIdentityExclusionReadTest.Entities[0].ExclusionType = 'User'
        { Get-XdrIdentityGlobalExclusion -ExclusionType Subnet } | Should -Throw '*mismatched identity exclusion entity*'
    }
}
