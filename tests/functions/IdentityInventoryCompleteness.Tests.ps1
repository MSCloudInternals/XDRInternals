Describe 'Get-XdrIdentityIdentity -All completeness' {
    BeforeEach {
        $script:requests = [System.Collections.Generic.List[object]]::new()
        $script:cached = @{}
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ 'x-tid' = 'fixture-tenant'; 'tenant-id' = 'fixture-tenant' }
        }
        $script:total = 501
        $script:countJson = $null
        $script:countDictionary = $null
        $script:rawPageJson = $null
        $script:pages = @{}
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrCache { $script:cached["$TenantId|$CacheKey"] } -ModuleName XDRInternals
        Mock Set-XdrCache {
            $script:cached["$TenantId|$CacheKey"] = [pscustomobject]@{ Value = $Value; NotValidAfter = (Get-Date).AddMinutes($TTLMinutes) }
        } -ModuleName XDRInternals
        Mock Clear-XdrCache { $script:cached = $null } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            $request = ConvertFrom-Json -InputObject $Body
            if ($Uri.AbsolutePath.EndsWith('/identities/count')) {
                if ($null -ne $script:countDictionary) { return $script:countDictionary }
                if ($null -ne $script:countJson) { return ,(ConvertFrom-Json -InputObject $script:countJson -NoEnumerate) }
                return [pscustomobject]@{ count = $script:total }
            }
            $script:requests.Add($request)
            if ($null -ne $script:rawPageJson) { return ,(ConvertFrom-Json -InputObject $script:rawPageJson -NoEnumerate) }
            $page = $script:pages[[int]$request.Skip]
            if ($page -is [Exception]) { throw $page }
            if (-not $script:pages.ContainsKey([int]$request.Skip)) { throw 'Unexpected inventory offset' }
            if ($page -is [array]) { return [pscustomobject]@{ data = $page } }
            $page
        } -ModuleName XDRInternals
    }

    AfterEach {
        InModuleScope XDRInternals {
            $script:session = $null
            $script:headers = $null
        }
    }

    It 'uses returned lengths through short intermediate pages and caches ordered, typed rows' {
        $rows = foreach ($number in 1..501) {
            [pscustomobject]@{ displayName = 'Shared display name'; ids = @{ aad = "identity-$number" } }
        }
        $script:pages = @{ 0 = $rows[0..149]; 150 = $rows[150..399]; 400 = $rows[400..500]; 501 = @() }
        $arguments = @{
            All = $true
            SearchText = 'shared'
            SortByField = 'AccountDomain'
            SortDirection = 'Dsc'
            IdentityProvider = @('ActiveDirectory', 'EntraID')
            IdentityEnvironment = 'EntraID'
        }

        $items = @(Get-XdrIdentityIdentity @arguments -ErrorAction Stop)
        $warm = @(Get-XdrIdentityIdentity @arguments -ErrorAction Stop)

        $items.Count | Should -Be 501
        $items.ids.aad | Should -Be $rows.ids.aad
        $warm.ids.aad | Should -Be $rows.ids.aad
        $items[0].PSObject.TypeNames[0] | Should -BeExactly 'XdrIdentityIdentity'
        $script:requests.Skip | Should -Be @(0, 150, 400, 501)
        $script:requests.PageSize | Should -Be @(500, 500, 500, 1)
        foreach ($request in $script:requests) {
            $request.SearchText | Should -BeExactly 'shared'
            $request.SortBy.Field | Should -BeExactly 'AccountDomain'
            $request.SortBy.Direction | Should -BeExactly 'Desc'
            $request.Filters.IdentityProviders.has | Should -Be @('ActiveDirectory', 'AzureActiveDirectory')
            $request.Filters.PrimaryIdentityProvider.eq | Should -Be @('AzureActiveDirectory')
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $TTLMinutes -eq 30 }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Uri -like '*/identities/count' -and
            ($Body | ConvertFrom-Json).SearchText -eq 'shared' -and
            ($Body | ConvertFrom-Json).Filters.PrimaryIdentityProvider.eq[0] -eq 'AzureActiveDirectory'
        }
    }

    It 'fails atomically for <Scenario> on the second page' -ForEach @(
        @{ Scenario = 'early empty'; SecondPage = @(); Message = '*inconsistent*' }
        @{ Scenario = 'a repeated identity'; SecondPage = @([pscustomobject]@{ ids = @{ sid = 'S-1-5-21-1' }; displayName = 'Changed name' }); Message = '*duplicate*' }
        @{ Scenario = 'a malformed envelope'; SecondPage = [pscustomobject]@{ value = @() }; Message = '*data array*' }
        @{ Scenario = 'a null member'; SecondPage = @($null); Message = '*page member*' }
        @{ Scenario = 'transport failure'; SecondPage = [System.TimeoutException]::new('Synthetic timeout'); Message = '*Synthetic timeout*' }
    ) {
        $script:pages = @{
            0 = @([pscustomobject]@{ ids = @{ sid = 'S-1-5-21-1' } })
            1 = $SecondPage
        }

        $published = [System.Collections.Generic.List[object]]::new()
        { Get-XdrIdentityIdentity -All -ErrorAction Stop | ForEach-Object { $published.Add($_) } } | Should -Throw -ExpectedMessage $Message
        $published.Count | Should -Be 0
        $script:requests.Skip | Should -Be @(0, 1)
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'detects a count underrun at the declared end and retains the warm cache on a failed refresh' {
        $script:total = 1
        $script:pages = @{ 0 = @([pscustomobject]@{ ids = @{ aad = 'first' } }); 1 = @() }
        @(Get-XdrIdentityIdentity -All -ErrorAction Stop).ids.aad | Should -Be 'first'

        $script:pages[1] = @([pscustomobject]@{ ids = @{ aad = 'unexpected' } })
        $published = [System.Collections.Generic.List[object]]::new()
        { Get-XdrIdentityIdentity -All -Force -ErrorAction Stop | ForEach-Object { $published.Add($_) } } |
            Should -Throw -ExpectedMessage '*inconsistent*'
        $published.Count | Should -Be 0

        @(Get-XdrIdentityIdentity -All -ErrorAction Stop).ids.aad | Should -Be 'first'
        $script:requests.Skip | Should -Be @(0, 1, 0, 1)
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -Exactly
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'reports an early empty page without publishing rows when errors are nonterminating' {
        $script:pages = @{ 0 = @([pscustomobject]@{ ids = @{ aad = 'first' } }); 1 = @() }

        $items = @(Get-XdrIdentityIdentity -All -ErrorAction SilentlyContinue -ErrorVariable readError)

        $items.Count | Should -Be 0
        $readError[-1].FullyQualifiedErrorId | Should -BeLike 'XdrIdentityIdentityRequestFailed*'
        $script:requests.Skip | Should -Be @(0, 1)
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'caches the verified zero count without requesting a page' {
        $script:total = 0
        $script:pages = @{ 0 = @() }

        @(Get-XdrIdentityIdentity -All -ErrorAction Stop).Count | Should -Be 0
        @(Get-XdrIdentityIdentity -All -ErrorAction Stop).Count | Should -Be 0
        $script:requests.Count | Should -Be 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $Value.Count -eq 0 -and $TTLMinutes -eq 5 }
    }

    It 'rejects a negative count before fetching pages' {
        $script:total = -1

        { Get-XdrIdentityIdentity -All -ErrorAction Stop } | Should -Throw -ExpectedMessage '*nonnegative integer identity count*'
        $script:requests.Count | Should -Be 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'rejects an invalid count response <CountJson> before requesting or caching pages' -ForEach @(
        @{ CountJson = '[909]' }
        @{ CountJson = '{"count":[1]}' }
        @{ CountJson = '{"count":1,"totalCount":2}' }
        @{ CountJson = '{"count":0,"errors":["bad"]}' }
        @{ CountJson = '{"value":true}' }
        @{ CountJson = '1.5' }
        @{ CountJson = '{"count":null}' }
    ) {
        $script:countJson = $CountJson
        { Get-XdrIdentityIdentity -All -ErrorAction Stop } | Should -Throw -ExpectedMessage '*nonnegative integer identity count*'
        $script:requests.Count | Should -Be 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'ignores intrinsic dictionary Count when looking for explicit count fields' {
        $script:countDictionary = @{ unexpected = 'field' }
        { Get-XdrIdentityIdentity -All -ErrorAction Stop } | Should -Throw -ExpectedMessage '*nonnegative integer identity count*'
        $script:requests.Count | Should -Be 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'accepts an actual <Field> field from a dictionary' -ForEach @(
        @{ Field = 'count' }
        @{ Field = 'totalCount' }
        @{ Field = 'value' }
    ) {
        $script:countDictionary = @{ $Field = 1 }
        $script:pages = @{ 0 = @([pscustomobject]@{ ids = @{ aad = 'fixture' } }); 1 = @() }
        (Get-XdrIdentityIdentity -All -ErrorAction Stop).ids.aad | Should -BeExactly 'fixture'
        $script:requests.Skip | Should -Be @(0, 1)
    }

    It 'rejects a duplicate across <Alias> aliases in either order' -ForEach @(
        @{ Alias = 'hybrid/SID'; FirstIds = '{"aad":"object","sid":"S-1-5-21-1"}'; SecondIds = '{"sid":"S-1-5-21-1"}' }
        @{ Alias = 'SID/cloudSid'; FirstIds = '{"sid":"S-1-5-21-1"}'; SecondIds = '{"cloudSid":"s-1-5-21-1"}' }
        @{ Alias = 'Entra/complex'; FirstIds = '{"aad":"object"}'; SecondIds = '{"complexId":{"id":"object","saas":11161,"inst":0}}' }
        @{ Alias = 'AD'; FirstIds = '{"ad":"ad-object","aad":"object"}'; SecondIds = '{"ad":"AD-object"}' }
    ) {
        $script:total = 2
        $first = ('{"ids":' + $FirstIds + '}') | ConvertFrom-Json
        $second = ('{"ids":' + $SecondIds + '}') | ConvertFrom-Json
        foreach ($pair in @(@($first, $second), @($second, $first))) {
            $script:pages = @{ 0 = @($pair[0]); 1 = @($pair[1]); 2 = @() }
            $published = [System.Collections.Generic.List[object]]::new()
            { Get-XdrIdentityIdentity -All -ErrorAction Stop | ForEach-Object { $published.Add($_) } } |
                Should -Throw -ExpectedMessage '*duplicate*'
            $published.Count | Should -Be 0
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'accepts AD, cloud SID and scoped complex IDs without conflating shared metadata or same-row aliases' {
        $rows = ConvertFrom-Json -NoEnumerate -InputObject @'
[
    {"ids":{"ad":"shared-text","accountDomain":"shared.example","armIds":[]}},
    {"ids":{"aad":"shared-text","sid":"S-1-5-21-1","cloudSid":"S-1-5-21-1","accountDomain":"shared.example"}},
    {"ids":{"cloudSid":"S-1-5-21-2"}},
    {"ids":{"complexId":{"id":"same","saas":15,"inst":1}}},
    {"ids":{"complexId":{"id":"same","saas":15,"inst":2}}}
]
'@
        $script:total = $rows.Length
        $script:pages = @{ 0 = $rows; 5 = @() }
        @(Get-XdrIdentityIdentity -All -ErrorAction Stop).Count | Should -Be 5
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -Exactly
    }

    It 'preserves rows without recognized aliases in order across pages and cache hits' {
        $rows = ConvertFrom-Json -NoEnumerate -InputObject @'
[
    {"displayName":"First","ids":{"aad":"fixture","sid":null}},
    {"displayName":"Shared","type":"User","representableName":"Shared","ids":{"aad":null,"ad":null,"sid":null,"cloudSid":null,"complexId":null,"armIds":[],"accountName":"same","upn":"same"}},
    {"displayName":"Shared","type":"User","representableName":"Shared","ids":{"aad":null,"ad":null,"sid":null,"cloudSid":null,"complexId":null,"armIds":[],"accountName":"same","upn":"same"}},
    {"displayName":"Last","ids":{"aad":"other","sid":null}}
]
'@
        $script:total = 4
        $script:pages = @{ 0 = $rows[0..1]; 2 = $rows[2..3]; 4 = @() }

        $published = @(Get-XdrIdentityIdentity -All -ErrorAction Stop)
        $cached = @(Get-XdrIdentityIdentity -All -ErrorAction Stop)
        $published.displayName | Should -Be @('First', 'Shared', 'Shared', 'Last')
        $cached.displayName | Should -Be $published.displayName
        $script:requests.Skip | Should -Be @(0, 2, 4)
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -Exactly
    }

    It 'rejects malformed aliasless rows and preserves the previous complete cache' -ForEach @(
        @{ InvalidRow = '{}' }
        @{ InvalidRow = '{"error":"failed"}' }
        @{ InvalidRow = '{"type":"User","representableName":["fixture"]}' }
        @{ InvalidRow = '{"type":" ","representableName":"fixture"}' }
    ) {
        $script:total = 2
        $first = [pscustomobject]@{ ids = @{ aad = 'first' } }
        $second = [pscustomobject]@{ ids = @{ aad = 'second' } }
        $script:pages = @{ 0 = @($first); 1 = @($second); 2 = @() }
        @(Get-XdrIdentityIdentity -All -ErrorAction Stop).ids.aad | Should -Be @('first', 'second')

        $script:pages[1] = @(ConvertFrom-Json -InputObject $InvalidRow)
        $published = [System.Collections.Generic.List[object]]::new()
        { Get-XdrIdentityIdentity -All -Force -ErrorAction Stop | ForEach-Object { $published.Add($_) } } |
            Should -Throw -ExpectedMessage '*Invalid identity page member without a stable identifier*'

        $published.Count | Should -Be 0
        @(Get-XdrIdentityIdentity -All -ErrorAction Stop).ids.aad | Should -Be @('first', 'second')
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -Exactly
    }

    It 'rejects a malformed list response in <Mode> mode' -ForEach @(
        @{ Mode = 'Paged'; PageJson = '[{"data":[]}]' }
        @{ Mode = 'Paged'; PageJson = '{"data":[[{"ids":{"aad":"object"}}]]}' }
        @{ Mode = 'Paged'; PageJson = '{"data":[{"ids":[{"aad":"object"}]}]}' }
        @{ Mode = 'Paged'; PageJson = '{"data":[],"error":"bad"}' }
        @{ Mode = 'All'; PageJson = '{"data":[{"ids":{"complexId":[{"id":"object","saas":15,"inst":1}]}}]}' }
        @{ Mode = 'All'; PageJson = '{"data":[{"ids":{"complexId":{"id":"object","saas":[15],"inst":1}}}]}' }
        @{ Mode = 'All'; PageJson = '{"data":[{"ids":{"complexId":{"id":"object","saas":15,"inst":[1]}}}]}' }
    ) {
        $script:total = 1
        $script:rawPageJson = $PageJson
        $arguments = if ($Mode -eq 'All') { @{ All = $true } } else { @{ PageSize = 1 } }
        { Get-XdrIdentityIdentity @arguments -ErrorAction Stop } | Should -Throw -ErrorId 'XdrIdentityIdentityRequestFailed*'
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'uses matching active headers for count, list and cache when the cached tenant selector is absent' {
        Mock Invoke-RestMethod {
            if ($Uri.AbsolutePath.EndsWith('/identities/count')) {
                return 1
            }
            $skip = (ConvertFrom-Json -InputObject $Body).Skip
            if ($skip -eq 0) { return [pscustomobject]@{ data = @([pscustomobject]@{ ids = @{ aad = 'fixture' } }) } }
            [pscustomobject]@{ data = @() }
        } -ModuleName XDRInternals

        (Get-XdrIdentityIdentity -All -ErrorAction Stop).ids.aad | Should -Be 'fixture'
        Should -Invoke Get-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $TenantId -eq 'fixture-tenant' }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $TenantId -eq 'fixture-tenant' }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 3 -Exactly -ParameterFilter {
            $Headers['x-tid'] -eq 'fixture-tenant' -and $Headers['tenant-id'] -eq 'fixture-tenant' -and $null -ne $WebSession
        }
    }

    It 'requires matching active tenant selectors before refresh' {
        InModuleScope XDRInternals { $script:headers['tenant-id'] = 'other-tenant' }
        { Get-XdrIdentityIdentity -All } | Should -Throw '*matching tenant headers*'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0 -Exactly
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'rejects a stale cached selector before refresh in <Mode> mode' -ForEach @(
        @{ Mode = 'All'; Arguments = @{ All = $true } }
        @{ Mode = 'Paged'; Arguments = @{ PageSize = 1 } }
    ) {
        Mock Get-XdrCache { [pscustomobject]@{ Value = 'other-tenant' } } -ModuleName XDRInternals -ParameterFilter { $CacheKey -eq 'XdrTenantId' }
        { Get-XdrIdentityIdentity @Arguments } | Should -Throw '*cached XDR tenant selector conflicts*'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0 -Exactly
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'stops in-place tenant drift during the count before any page or cache publication' {
        Mock Invoke-RestMethod {
            InModuleScope XDRInternals { $script:headers['tenant-id'] = 'other-tenant' }
            return 0
        } -ModuleName XDRInternals
        { Get-XdrIdentityIdentity -All } | Should -Throw '*XDR connection changed*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $Uri -like '*/identities/count' }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'stops an A to B to A connection replacement during a page before requesting the next page' {
        Mock Invoke-RestMethod {
            if ($Uri -like '*/identities/count') { return 2 }
            InModuleScope XDRInternals {
                $script:headers = @{ 'x-tid' = 'other-tenant'; 'tenant-id' = 'other-tenant' }
                $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $script:headers = @{ 'x-tid' = 'fixture-tenant'; 'tenant-id' = 'fixture-tenant' }
                $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            }
            [pscustomobject]@{ data = @([pscustomobject]@{ ids = @{ aad = 'fixture' } }) }
        } -ModuleName XDRInternals
        $published = [System.Collections.Generic.List[object]]::new()
        { Get-XdrIdentityIdentity -All -ErrorAction Stop | ForEach-Object { $published.Add($_) } } |
            Should -Throw '*XDR connection changed*'
        $published.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $Uri -like '*/identities' }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'rejects a warm cache hit if its session is replaced while reading the cache' {
        Mock Get-XdrCache {
            InModuleScope XDRInternals { $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new() }
            [pscustomobject]@{ Value = @('cached row'); NotValidAfter = (Get-Date).AddMinutes(10) }
        } -ModuleName XDRInternals -ParameterFilter { $CacheKey -like 'XdrIdentityIdentity-All-v3-*' }
        { Get-XdrIdentityIdentity -All } | Should -Throw '*XDR connection changed*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'bypasses earlier complete-inventory cache keys' {
        $key = 'fixture-tenant|XdrIdentityIdentity-All-v2-RepresentableName-Asc--All-All'
        $script:cached[$key] = [pscustomobject]@{ Value = @('incomplete'); NotValidAfter = (Get-Date).AddMinutes(30) }
        $script:total = 0

        @(Get-XdrIdentityIdentity -All -ErrorAction Stop).Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $Uri -like '*/identities/count' }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $CacheKey -like 'XdrIdentityIdentity-All-v3-*' }
    }
}
