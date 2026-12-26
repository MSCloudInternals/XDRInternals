Describe 'XSPM graph pagination' {
    InModuleScope XDRInternals {
        BeforeEach {
            $script:previousHeaders = $script:headers
            $script:headers = @{ fixture = 'original' }
            $script:requests = [Collections.Generic.List[object]]::new()
            $script:pages = [Collections.Generic.Queue[object]]::new()
            Mock Update-XdrConnectionSettings {}
            Mock Get-XdrCache {}
            Mock Set-XdrCache {}
            Mock Clear-XdrCache {}
            Mock Get-XdrPortalBaseUrl { 'https://portal.example' }
            Mock Invoke-XdrPortalRequest {
                $Headers.fixture | Should -Be 'original'
                $Headers.fixture = 'changed'
                $request = $Body | ConvertFrom-Json
                $request.options.top | Should -BeNullOrEmpty
                $request.options.skip | Should -BeNullOrEmpty
                $script:requests.Add($request)
                $script:pages.Dequeue()
            }
            $script:arguments = @{ Query = 'AttackPathsV2'; ScenarioName = 'fixture' }
        }

        AfterEach {
            $script:headers = $script:previousHeaders
        }

        It 'returns and caches the native first page with a warning for missing cursors' {
            foreach ($cursor in $null, '', ' ') {
                $page = [pscustomobject]@{ data = @(1); count = 1; totalRecords = 2; skipToken = $cursor; extra = 42 }
                $script:pages.Enqueue($page)
                $script:pages.Enqueue($page)
                $result = Invoke-XdrXspmHuntingQuery @arguments -WarningVariable notices -WarningAction SilentlyContinue
                $result.extra | Should -Be 42
                $result.data[0] | Should -Be 1
                $notices.Count | Should -Be 1
                "$notices" | Should -Match 'returned 1 of 2 total records without a continuation token'
                $path = Get-XdrXspmAttackPath -WarningVariable notices -WarningAction SilentlyContinue
                $path | Should -Be 1
                $notices.Count | Should -Be 1
            }
            Should -Invoke Set-XdrCache -Times 6 -Exactly
        }

        It 'repeats the partial page warning on a cache hit without another request' {
            Mock Get-XdrCache {
                [pscustomobject]@{
                    NotValidAfter = (Get-Date).AddMinutes(5)
                    Value = [pscustomobject]@{ data = @(1); totalRecords = 3; skipToken = $null }
                }
            }
            $result = Invoke-XdrXspmHuntingQuery @arguments -WarningVariable notices -WarningAction SilentlyContinue
            $result.data[0] | Should -Be 1
            "$notices" | Should -Match 'returned 1 of 3'
            Should -Invoke Invoke-XdrPortalRequest -Times 0 -Exactly
        }

        It 'warns and returns the unskipped remainder using the native row count' {
            $script:pages.Enqueue([pscustomobject]@{ data = @(1,2); totalRecords = 3; skipToken = $null })
            $result = Invoke-XdrXspmHuntingQuery @arguments -Skip 1 -WarningVariable notices -WarningAction SilentlyContinue
            $result.data.Length | Should -Be 1
            $result.data[0] | Should -Be 2
            "$notices" | Should -Match 'returned 2 of 3'
            Should -Invoke Set-XdrCache -Times 1 -Exactly
        }

        It 'rejects an unreachable offset or unsatisfied Top without caching' {
            foreach ($options in @{ Skip = 2 }, @{ Top = 5 }, @{ Skip = 1; Top = 1 }) {
                $script:pages.Enqueue([pscustomobject]@{ data = @(1); totalRecords = 3; skipToken = $null })
                { Invoke-XdrXspmHuntingQuery @arguments @options } | Should -Throw '*no continuation token*'
            }
            Should -Invoke Set-XdrCache -Times 0 -Exactly
        }

        It 'returns a satisfied Top without warning even when more rows exist' {
            $script:pages.Enqueue([pscustomobject]@{ data = @(1,2); totalRecords = 3; skipToken = $null })
            $result = Invoke-XdrXspmHuntingQuery @arguments -Top 1 -WarningAction Stop
            $result.data.Length | Should -Be 1
            $result.data[0] | Should -Be 1
            Should -Invoke Set-XdrCache -Times 1 -Exactly
        }

        It 'requires a non-negative integer total on every page' {
            $script:pages.Enqueue([pscustomobject]@{ data = @() })
            { Invoke-XdrXspmHuntingQuery @arguments } | Should -Throw '*totalRecords*'
            foreach ($invalid in $null, '1', $true, -1, 1.5) {
                $script:pages.Enqueue([pscustomobject]@{ data = @(1); totalRecords = 2L; skipToken = 'next' })
                $script:pages.Enqueue([pscustomobject]@{ data = @(2); totalRecords = $invalid })
                { Invoke-XdrXspmHuntingQuery @arguments -All } | Should -Throw '*totalRecords*'
            }
            Should -Invoke Set-XdrCache -Times 0 -Exactly
        }

        It 'accepts a complete empty page with a long total of zero' {
            $script:pages.Enqueue([pscustomobject]@{ data = @(); totalRecords = 0L })
            (Invoke-XdrXspmHuntingQuery @arguments).data.Length | Should -Be 0
        }

        It 'stops after 1000 pages even when every cursor is distinct' {
            $script:pageNumber = 0
            Mock Invoke-XdrPortalRequest {
                $script:pageNumber++
                if ($script:pageNumber -gt 1000) { throw 'Unexpected extra request' }
                [pscustomobject]@{ data = @(); totalRecords = 1; skipToken = "page-$script:pageNumber" }
            }
            { Invoke-XdrXspmHuntingQuery @arguments -All } | Should -Throw '*limit of 1000 pages*'
            $script:pageNumber | Should -Be 1000
            Should -Invoke Set-XdrCache -Times 0 -Exactly
        }

        It 'fails closed when a truncated response has no cursor' {
            $script:pages.Enqueue([pscustomobject]@{ data = @(1); totalRecords = 2; skipToken = $null })
            { Invoke-XdrXspmHuntingQuery @arguments -All } | Should -Throw '*no continuation token*'
            Should -Invoke Set-XdrCache -Times 0 -Exactly
        }

        It 'rejects a repeated cursor even when the duplicate page satisfies Top' {
            1..2 | ForEach-Object {
                $script:pages.Enqueue([pscustomobject]@{ data = @(1); totalRecords = 2; skipToken = 'a' })
            }
            { Invoke-XdrXspmHuntingQuery @arguments -Top 2 } | Should -Throw '*repeated*'
        }

        It 'returns the native first page including additional metadata' {
            $script:pages.Enqueue([pscustomobject]@{ data = @(1); count = 1; totalRecords = 3; skipToken = 'next'; extra = 42 })
            $result = Invoke-XdrXspmHuntingQuery @arguments
            $result.extra | Should -Be 42
            $result.skipToken | Should -Be 'next'
            $result.totalRecords | Should -Be 3
            $script:requests.Count | Should -Be 1
            $script:requests[0].options | Should -BeNullOrEmpty
            $script:requests[0].query | Should -Be 'AttackPathsV2'
            $script:headers.fixture | Should -Be 'original'
        }

        It 'follows opaque case-sensitive cursors through empty pages' {
            $script:pages.Enqueue([pscustomobject]@{ data = @(); totalRecords = 2; skipToken = 'A+=' })
            $script:pages.Enqueue([pscustomobject]@{ data = @(1); totalRecords = 2; skipToken = 'a+=' })
            $script:pages.Enqueue([pscustomobject]@{ data = @(2); totalRecords = 2; skipToken = $null })
            $result = Invoke-XdrXspmHuntingQuery @arguments -All
            $result.data -join ',' | Should -Be '1,2'
            $result.count | Should -Be 2
            $result.skipToken | Should -BeNullOrEmpty
            $script:requests[1].options.skipToken | Should -BeExactly 'A+='
            $script:requests[2].options.skipToken | Should -BeExactly 'a+='
        }

        It 'rejects a cursor cycle without caching partial results' {
            foreach ($cursor in 'a','b','a') {
                $script:pages.Enqueue([pscustomobject]@{ data = @(1); totalRecords = 2; skipToken = $cursor })
            }
            { Invoke-XdrXspmHuntingQuery @arguments -All } | Should -Throw '*repeated*'
            Should -Invoke Set-XdrCache -Times 0 -Exactly
        }

        It 'rejects malformed pages' {
            foreach ($page in @($null, @{}, @{ data = 'bad' }, @{ data = @(); totalRecords = 2; skipToken = 123 })) {
                $script:pages.Enqueue($page)
                { Invoke-XdrXspmHuntingQuery @arguments -All } | Should -Throw '*Invalid XSPM*'
            }
            Should -Invoke Set-XdrCache -Times 0 -Exactly
        }

        It 'returns empty data when skipping beyond the last page' {
            $script:pages.Enqueue([pscustomobject]@{ data = @(1); totalRecords = 1; skipToken = 'b' })
            $script:pages.Enqueue([pscustomobject]@{ data = @(); totalRecords = 1 })
            $result = Invoke-XdrXspmHuntingQuery @arguments -Skip 2
            $result.data.Length | Should -Be 0
            $result.count | Should -Be 0
        }

        Context '<_>' -ForEach 'Get-XdrXspmAttackPath','Get-XdrXspmChokePoint','Get-XdrXspmTopEntryPoint','Get-XdrXspmTopTarget' {
            BeforeEach {
                $script:pages.Enqueue([pscustomobject]@{ data = @(1,2); totalRecords = 6; count = 2; skipToken = 'b' })
                $script:pages.Enqueue([pscustomobject]@{ data = @(3,4); totalRecords = 6; skipToken = 'c' })
                $script:pages.Enqueue([pscustomobject]@{ data = @(5,6); totalRecords = 6; skipToken = $null })
            }
            It 'returns rows across all pages and ignores limits with All' {
                (& $_ -All -Skip 2 -Top 1 -Force) -join ',' | Should -Be '1,2,3,4,5,6'
                Should -Invoke Clear-XdrCache -Times 1 -Exactly
            }
            It 'slices across pages and stops at Top' {
                $result = & $_ -Skip 1 -Top 2 -Raw
                $result.data -join ',' | Should -Be '2,3'
                $result.count | Should -Be 2
                $result.totalRecords | Should -Be 6
                $result.skipToken | Should -BeNullOrEmpty
                $script:requests.Count | Should -Be 2
            }
            It 'skips a complete page and retains a cursor at a page boundary' {
                $result = & $_ -Skip 2 -Top 2 -Raw
                $result.data -join ',' | Should -Be '3,4'
                $result.skipToken | Should -Be 'c'
            }
        }
    }
}
