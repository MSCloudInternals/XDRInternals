Describe 'TVM Vulnerabilities pagination' {
    BeforeEach {
        InModuleScope XDRInternals {
            $script:headers = @{}
            $script:XdrCacheStore = @{}
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
    }

    It 'uses 100-row pages and reuses only a complete cache for <Scope>' -ForEach @(
        @{ Scope = 'impacted'; Options = @{}; Query = '&$filter=(numOfImpactedAssets+gt+0)&$orderby=numOfImpactedAssets+desc' }
        @{ Scope = 'all'; Options = @{ AllVulnerabilities = $true }; Query = '' }
    ) {
        $script:queries = [System.Collections.Generic.List[string]]::new()
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $script:queries.Add(([uri]$Uri).OriginalString.Split('?')[1])
            $numbers = if ($Uri -match 'pageIndex=1&') { 1..100 } else { 101..102 }
            $rows = @(foreach ($number in $numbers) { [pscustomobject]@{ id = "v-$number"; position = $number } })
            [pscustomobject]@{ numOfResults = 102; results = $rows }
        }
        Mock Set-XdrCache -ModuleName XDRInternals {
            InModuleScope XDRInternals -Parameters @{ Key = $CacheKey; CachedValue = $Value; Ttl = $TTLMinutes } {
                $script:XdrCacheStore[$Key] = [pscustomobject]@{
                    Value = $CachedValue
                    NotValidAfter = (Get-Date).AddMinutes($Ttl)
                }
            }
        }

        (Get-XdrVulnerabilityManagementVulnerabilities @Options).position | Should -Be @(1..102)
        (Get-XdrVulnerabilityManagementVulnerabilities @Options -Top 2).position | Should -Be @(1, 2)
        if ($Scope -eq 'impacted') {
            Get-XdrVulnerabilityManagementVulnerabilities -CountOnly | Should -Be 102
        }
        $script:queries.ToArray() | Should -Be @("pageIndex=1&pageSize=100$Query", "pageIndex=2&pageSize=100$Query")
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'keeps the original request size for a Top prefix spanning pages' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $positions = if ($Uri -match 'pageIndex=1&') { 1..20 } else { 21..40 }
            [pscustomobject]@{ numOfResults = 40; results = @(foreach ($position in $positions) {
                [pscustomobject]@{ id = 'same-id'; position = $position }
            }) }
        }

        (Get-XdrVulnerabilityManagementVulnerabilities -Top 25).position | Should -Be @(1..25)
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
            $Uri -match 'pageIndex=[12]&' -and $Uri -notmatch 'pageSize='
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'reads CountOnly from the first filtered page as an Int64' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{ numOfResults = '70' }
        }
        $count = Get-XdrVulnerabilityManagementVulnerabilities -CountOnly
        $count | Should -BeOfType ([long])
        $count | Should -Be 70
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -like '*?pageIndex=1&$filter=(numOfImpactedAssets+gt+0)&$orderby=numOfImpactedAssets+desc'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'disregards a legacy false-empty cache for <Scope> and caches a verified empty inventory' -ForEach @(
        @{ Scope = 'impacted'; Options = @{}; Legacy = 'XdrVulnerabilityManagementVulnerabilities_Filtered' }
        @{ Scope = 'all'; Options = @{ AllVulnerabilities = $true }; Legacy = 'XdrVulnerabilityManagementVulnerabilities_All' }
    ) {
        InModuleScope XDRInternals -Parameters @{ Key = $Legacy } {
            $script:XdrCacheStore[$Key] = [pscustomobject]@{
                Value = [pscustomobject]@{ numOfResults = 0; results = @() }
                NotValidAfter = (Get-Date).AddMinutes(30)
            }
        }
        Mock Invoke-RestMethod -ModuleName XDRInternals { [pscustomobject]@{ numOfResults = 0; results = @() } }

        @(Get-XdrVulnerabilityManagementVulnerabilities @Options) | Should -HaveCount 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Value.numOfResults -eq 0 -and $Value.results.Count -eq 0
        }
    }

    It 'rejects a first page with <Rows> rows for a 102-row inventory' -ForEach @(
        @{ Rows = 99 }
        @{ Rows = 101 }
    ) {
        $script:rowCount = $Rows
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $rows = @(foreach ($number in 1..$script:rowCount) { [pscustomobject]@{ id = "v-$number" } })
            [pscustomobject]@{ numOfResults = 102; results = $rows }
        }

        $received = [System.Collections.Generic.List[object]]::new()
        { Get-XdrVulnerabilityManagementVulnerabilities | ForEach-Object { $received.Add($_) } } |
            Should -Throw '*Unexpected page length*page 1*'
        $received.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -match 'pageIndex=1&pageSize=100&'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects a materialized target above the array limit before requesting another page' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -notmatch 'pageIndex=1&') { throw 'Unexpected additional request' }
            $rows = @(foreach ($number in 1..100) { [pscustomobject]@{ id = "v-$number" } })
            [pscustomobject]@{ numOfResults = ([long][Array]::MaxLength + 1); results = $rows }
        }

        $received = [System.Collections.Generic.List[object]]::new()
        { Get-XdrVulnerabilityManagementVulnerabilities | ForEach-Object { $received.Add($_) } } |
            Should -Throw '*runtime array limit*'
        $received.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'returns a total above the array limit as Int64 in CountOnly mode' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{ numOfResults = [long]::MaxValue }
        }

        $count = Get-XdrVulnerabilityManagementVulnerabilities -CountOnly
        $count | Should -BeOfType ([long])
        $count | Should -Be ([long]::MaxValue)
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'returns a small Top prefix even when the reported total exceeds the array limit' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $rows = @(foreach ($number in 1..20) { [pscustomobject]@{ id = "v-$number" } })
            [pscustomobject]@{ numOfResults = [long]::MaxValue; results = $rows }
        }

        (Get-XdrVulnerabilityManagementVulnerabilities -Top 3).id | Should -Be @('v-1', 'v-2', 'v-3')
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -match 'pageIndex=1&' -and $Uri -notmatch 'pageSize='
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'emits no rows and skips the cache on <Failure>' -ForEach @(
        @{ Failure = 'a transport failure'; Problem = 'transport' }
        @{ Failure = 'an empty second page'; Problem = 'empty' }
        @{ Failure = 'a short interior page'; Problem = 'short' }
        @{ Failure = 'a shrinking total'; Problem = 'shrink' }
        @{ Failure = 'a growing total'; Problem = 'grow' }
        @{ Failure = 'a missing count'; Problem = 'missing' }
        @{ Failure = 'an array count'; Problem = 'array' }
        @{ Failure = 'a non-array results property'; Problem = 'scalar' }
    ) {
        $script:problem = $Problem
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -match 'pageIndex=1&') {
                $firstPage = @(foreach ($number in 1..100) { [pscustomobject]@{ id = "v-$number" } })
                return [pscustomobject]@{ numOfResults = 300; results = $firstPage }
            }
            if ($Uri -notmatch 'pageIndex=2&') { throw 'Unexpected additional request' }
            $rows = @(foreach ($number in 101..200) { [pscustomobject]@{ id = "v-$number" } })
            switch ($script:problem) {
                'transport' { throw 'fixture transport failed' }
                'empty' { [pscustomobject]@{ numOfResults = 300; results = @() } }
                'short' { [pscustomobject]@{ numOfResults = 300; results = @($rows[0]) } }
                'shrink' { [pscustomobject]@{ numOfResults = 200; results = $rows } }
                'grow' { [pscustomobject]@{ numOfResults = 400; results = $rows } }
                'missing' { [pscustomobject]@{ results = $rows } }
                'array' { [pscustomobject]@{ numOfResults = @(300); results = $rows } }
                'scalar' { [pscustomobject]@{ numOfResults = 300; results = $rows[0] } }
            }
        }

        $received = [System.Collections.Generic.List[object]]::new()
        { Get-XdrVulnerabilityManagementVulnerabilities | ForEach-Object { $received.Add($_) } } | Should -Throw '*page 2*'
        $received.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -match 'pageIndex=2&pageSize=100&'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'keeps overlapping IDs in service order with a warning and skips the cache' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $ids = if ($Uri -match 'pageIndex=1&') { @('b', 'b') + (1..98) } else { 'a', 'b' }
            [pscustomobject]@{ numOfResults = 102; results = @(foreach ($id in $ids) { [pscustomobject]@{ id = [string]$id } }) }
        }

        $warnings = @()
        (Get-XdrVulnerabilityManagementVulnerabilities -WarningAction SilentlyContinue -WarningVariable warnings).id |
            Should -Be (@('b', 'b') + (1..98 | ForEach-Object { [string]$_ }) + @('a', 'b'))
        ($warnings -join ' ') | Should -Match 'overlap across pages'
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'continues past page 1000 when more inventory remains' {
        Mock Write-Progress {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = [int][regex]::Match($Uri, 'pageIndex=(\d+)').Groups[1].Value
            $start = 100 * ($page - 1) + 1
            $end = [math]::Min(100 * $page, 100001)
            $rows = @(foreach ($number in $start..$end) { [pscustomobject]@{ id = "v-$number" } })
            [pscustomobject]@{ numOfResults = 100001; results = $rows }
        }
        $items = @(Get-XdrVulnerabilityManagementVulnerabilities -AllVulnerabilities)
        $items.Count | Should -Be 100001
        $items[-1].id | Should -Be 'v-100001'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1001
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -match 'pageIndex=1001&pageSize=100$'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }
}
