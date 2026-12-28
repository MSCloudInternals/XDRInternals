. (Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1')

Describe 'Defender for Identity exclusion reads' -Tag 'Functions', 'Identity' {
    BeforeEach {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        InModuleScope XDRInternals { $script:XdrCacheStore = @{} }
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        $global:__xdrIdentityExclusionReadTest = @{
            Catalog = @(
                [pscustomobject]@{ SecurityAlertTypeName = 'FirstSecurityAlert'; ExclusionTypes = 'User, Computer, Subnet' }
                [pscustomobject]@{ SecurityAlertTypeName = 'SecondSecurityAlert'; ExclusionTypes = 'DomainName' }
            )
            UseTypedEntities = $false
            FailType = $null
            Entities = @([pscustomobject]@{ Id = 'fixture'; ExclusionType = 'Subnet'; SystemDisplayName = 'fixture' })
            Fault = ''
            PageLimit = 20
        }
        Mock Invoke-RestMethod {
            $uriObject = [uri]$Uri
            $query = $uriObject.Query
            $offset = [int][regex]::Match($query, '\$skip=(\d+)').Groups[1].Value
            $state = $global:__xdrIdentityExclusionReadTest
            if ($uriObject.AbsolutePath -like '*/SecurityAlertExclusionDatas/') {
                $items = $state.Catalog
            } elseif ($state.UseTypedEntities) {
                $filter = [uri]::UnescapeDataString($query)
                $type = [regex]::Match($filter, "ExclusionType eq '([^']+)'").Groups[1].Value
                if ($type -eq $state.FailType) { throw "Synthetic $type failure" }
                $items = @($state.Entities | Where-Object ExclusionType -CEQ $type)
            } else {
                $items = $state.Entities
            }
            $pageItems = @($items | Select-Object -Skip $offset -First $state.PageLimit)
            $total = $items.Count
            switch ($state.Fault) {
                'duplicate' { if ($offset) { $pageItems[0] = $items[0] } }
                'premature empty page' { if ($offset) { $pageItems = @() } }
                'oversized page' { $pageItems = @($items) }
                'wrapped page' { return ,@([pscustomobject]@{ '@odata.count' = $total; value = $pageItems }) }
                'changed count' { if ($offset) { $total++ } }
                'missing value' { return [pscustomobject]@{ '@odata.count' = $total } }
                'missing count' { return [pscustomobject]@{ value = $pageItems } }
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
            [pscustomobject]@{ '@odata.count' = $total; value = $pageItems; '@odata.etag' = 'fixture'; serviceVersion = '1'; error = $null }
        } -ModuleName XDRInternals
    }

    AfterEach {
        $global:__xdrIdentityExclusionReadTest = $null
        $connectionHttp.Unexpected | Should -BeFalse
    }

    It 'rejects mismatched initial tenant headers before a catalog or entity read' {
        InModuleScope XDRInternals { $script:headers['tenant-id'] = 'tenant-b' }
        { Get-XdrIdentityDetectionExclusion } | Should -Throw '*matching tenant headers*'
        { Get-XdrIdentityGlobalExclusion } | Should -Throw '*matching tenant headers*'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'stops an A to B to A connection change before fetching the second page of <Mode>' -ForEach @(
        @{ Mode = 'catalog'; Command = 'Get-XdrIdentityDetectionExclusion'; Arguments = @{} }
        @{ Mode = 'entities'; Command = 'Get-XdrIdentityGlobalExclusion'; Arguments = @{ ExclusionType = 'Subnet' } }
    ) {
        Mock Invoke-RestMethod {
            if ($Uri -like '*$skip=0*') {
                $global:__xdrIdentityExclusionReadTest.Original = InModuleScope XDRInternals { Get-XdrPortalConnectionSnapshot }
                Invoke-XdrOfflineSetup -DataMock Invoke-RestMethod {
                    $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-b
                }
                $items = @(1..20 | ForEach-Object {
                    [pscustomobject]@{ SecurityAlertTypeName = "Detection$_"; ExclusionTypes = 'Subnet'; Id = "fixture$_"; ExclusionType = 'Subnet' }
                })
            } else {
                InModuleScope XDRInternals {
                    $script:session = $global:__xdrIdentityExclusionReadTest.Original.Session
                    $script:headers = $global:__xdrIdentityExclusionReadTest.Original.Headers
                }
                $items = @([pscustomobject]@{ SecurityAlertTypeName = 'MixedTenant'; ExclusionTypes = 'Subnet'; Id = 'mixed'; ExclusionType = 'Subnet' })
            }
            [pscustomobject]@{ '@odata.count' = 21; value = $items }
        } -ModuleName XDRInternals
        $observed = [System.Collections.Generic.List[object]]::new()
        { & $Command @Arguments | ForEach-Object { $observed.Add($_) } } | Should -Throw '*connection changed*'
        $observed.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
    }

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

    It 'defaults to the native catalog and supports a type-only catalog filter' {
        $all = @(Get-XdrIdentityDetectionExclusion)
        $all.Count | Should -Be 2
        ($all.SecurityAlertTypeName -join ',') | Should -BeExactly 'FirstSecurityAlert,SecondSecurityAlert'
        $first = Get-XdrIdentityDetectionExclusion | Select-Object -First 1
        $first.SecurityAlertTypeName | Should -BeExactly 'FirstSecurityAlert'
        $filtered = Get-XdrIdentityDetectionExclusion -ExclusionType domainname
        $filtered | Should -BeOfType ([pscustomobject])
        $filtered.Count | Should -Be 1
        $filtered[0].SecurityAlertTypeName | Should -BeExactly 'SecondSecurityAlert'
        $global:__xdrIdentityExclusionReadTest.Catalog[1].ExclusionTypes = 'None'
        $noMatches = @(Get-XdrIdentityDetectionExclusion -ExclusionType DomainName)
        $noMatches.Count | Should -Be 0
        $global:__xdrIdentityExclusionReadTest.Catalog = @()
        $empty = @(Get-XdrIdentityDetectionExclusion)
        $empty.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Uri -like '*ExclusionEntityDatas/*' }
    }

    It 'binds catalog and detection selectors to separate modes' {
        { Get-XdrIdentityDetectionExclusion -ListDetections -DetectionName FirstSecurityAlert } | Should -Throw
        { Get-XdrIdentityDetectionExclusion -ListDetections:$false } | Should -Throw '*ListDetections*'
        { Get-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType '' } | Should -Throw
        { Get-XdrIdentityGlobalExclusion -ExclusionType '' } | Should -Throw
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'emits all four Global types with native entity arrays including empty groups' {
        $global:__xdrIdentityExclusionReadTest.UseTypedEntities = $true
        $groups = @(Get-XdrIdentityGlobalExclusion)
        ($groups.ExclusionType -join ',') | Should -BeExactly 'User,Computer,DomainName,Subnet'
        ($groups.Scope -join ',') | Should -BeExactly 'Global,Global,Global,Global'
        $groups[0].PSObject.Properties.Name | Should -Not -Contain 'DetectionName'
        ($groups[0].Payload -is [array]) | Should -BeTrue
        $groups[0].Payload.Count | Should -Be 0
        $groups[3].Payload[0].Id | Should -BeExactly 'fixture'
        $groups[3].Payload[0].PSObject.Properties.Name | Should -Not -Contain 'Scope'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 4 -ParameterFilter {
            $Uri -clike '*/ExclusionEntityDatas/Global?*'
        }
    }

    It 'reads only the selected detection in advertised type order' {
        $global:__xdrIdentityExclusionReadTest.UseTypedEntities = $true
        $global:__xdrIdentityExclusionReadTest.Catalog[0].ExclusionTypes = 'Subnet,User, Computer'
        $groups = @(Get-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert)
        ($groups.ExclusionType -join ',') | Should -BeExactly 'Subnet,User,Computer'
        ($groups.Scope -join ',') | Should -BeExactly 'Detection,Detection,Detection'
        ($groups.DetectionName -join ',') | Should -BeExactly 'FirstSecurityAlert,FirstSecurityAlert,FirstSecurityAlert'
        $groups[0].Payload[0].Id | Should -BeExactly 'fixture'
        ($groups[1].Payload -is [array]) | Should -BeTrue
        $groups[1].Payload.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 4
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3 -ParameterFilter {
            $Uri -clike '*/ExclusionEntityDatas/FirstSecurityAlert?*'
        }
    }

    It 'returns zero groups for None and rejects an explicit unsupported type or absent detection' {
        $global:__xdrIdentityExclusionReadTest.Catalog[0].ExclusionTypes = 'None'
        @(Get-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert).Count | Should -Be 0
        { Get-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType User } |
            Should -Throw '*does not advertise*'
        { Get-XdrIdentityDetectionExclusion -DetectionName firstsecurityalert } | Should -Throw '*exact entry*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Uri -like '*ExclusionEntityDatas/*' }
    }

    It 'emits no groups if a later type fails in either aggregate mode' {
        $global:__xdrIdentityExclusionReadTest.UseTypedEntities = $true
        $global:__xdrIdentityExclusionReadTest.FailType = 'Computer'
        $observed = [System.Collections.Generic.List[object]]::new()
        { Get-XdrIdentityGlobalExclusion | ForEach-Object { $observed.Add($_) } } | Should -Throw '*Synthetic Computer failure*'
        { Get-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert | ForEach-Object { $observed.Add($_) } } |
            Should -Throw '*Synthetic Computer failure*'
        $observed.Count | Should -Be 0
    }

    It 'uses a verified explicit detection and byte-encoded type query' {
        $items = @(Get-XdrIdentityDetectionExclusion -DetectionName FirstSecurityAlert -ExclusionType Subnet | Select-Object -First 1)
        $items.Count | Should -Be 1
        $items[0].Id | Should -BeExactly 'fixture'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -ceq 'https://security.microsoft.com/apiproxy/aatp/odata/ExclusionEntityDatas/FirstSecurityAlert?$count=true&$top=20&$skip=0&$filter=ExclusionType%20eq%20%27Subnet%27'
        }
    }

    It 'uses the explicit Global scope and streams no items from an empty collection' {
        $global:__xdrIdentityExclusionReadTest.Entities = @()
        $items = @(Get-XdrIdentityGlobalExclusion -ExclusionType domainname)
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

    It 'advances by returned rows when the service provides short pages for catalog and entity reads' {
        $state = $global:__xdrIdentityExclusionReadTest
        $state.PageLimit = 7
        $state.Catalog = @(1..21 | ForEach-Object {
                [pscustomobject]@{ SecurityAlertTypeName = "Detection$_"; ExclusionTypes = 'Subnet' }
            })
        $state.Entities = @(1..21 | ForEach-Object {
                [pscustomobject]@{ Id = "fixture$_"; ExclusionType = 'Subnet' }
            })

        $catalog = Get-XdrIdentityDetectionExclusion
        $entities = Get-XdrIdentityGlobalExclusion -ExclusionType Subnet
        ($catalog.SecurityAlertTypeName -join ',') | Should -Be ($state.Catalog.SecurityAlertTypeName -join ',')
        ($entities.Id -join ',') | Should -Be ($state.Entities.Id -join ',')
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter { $Uri -match '\$skip=7(?:&|$)' }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter { $Uri -match '\$skip=14(?:&|$)' }
    }

    It 'fails closed without streamed results on <Fault>' -ForEach @(
        @{ Fault = 'duplicate' }
        @{ Fault = 'premature empty page' }
        @{ Fault = 'oversized page' }
        @{ Fault = 'wrapped page' }
        @{ Fault = 'changed count' }
        @{ Fault = 'missing value' }
        @{ Fault = 'missing count' }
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
