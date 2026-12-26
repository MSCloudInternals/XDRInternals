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

        It 'fails closed when a truncated response has no cursor' {
            $script:pages.Enqueue([pscustomobject]@{ data = @(1); totalRecords = 2; skipToken = $null })
            { Invoke-XdrXspmHuntingQuery @arguments -All } | Should -Throw '*no continuation token*'
            Should -Invoke Set-XdrCache -Times 0 -Exactly
        }

        It 'rejects a repeated cursor even when the duplicate page satisfies Top' {
            1..2 | ForEach-Object {
                $script:pages.Enqueue([pscustomobject]@{ data = @(1); skipToken = 'a' })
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
            $script:pages.Enqueue([pscustomobject]@{ data = @(); skipToken = 'A+=' })
            $script:pages.Enqueue([pscustomobject]@{ data = @(1); skipToken = 'a+=' })
            $script:pages.Enqueue([pscustomobject]@{ data = @(2); skipToken = $null })
            $result = Invoke-XdrXspmHuntingQuery @arguments -All
            $result.data -join ',' | Should -Be '1,2'
            $result.count | Should -Be 2
            $result.skipToken | Should -BeNullOrEmpty
            $script:requests[1].options.skipToken | Should -BeExactly 'A+='
            $script:requests[2].options.skipToken | Should -BeExactly 'a+='
        }

        It 'rejects a cursor cycle without caching partial results' {
            foreach ($cursor in 'a','b','a') {
                $script:pages.Enqueue([pscustomobject]@{ data = @(1); skipToken = $cursor })
            }
            { Invoke-XdrXspmHuntingQuery @arguments -All } | Should -Throw '*repeated*'
            Should -Invoke Set-XdrCache -Times 0 -Exactly
        }

        It 'rejects malformed pages' {
            foreach ($page in @($null, @{}, @{ data = 'bad' }, @{ data = @(); skipToken = 123 })) {
                $script:pages.Enqueue($page)
                { Invoke-XdrXspmHuntingQuery @arguments -All } | Should -Throw '*Invalid XSPM*'
            }
            Should -Invoke Set-XdrCache -Times 0 -Exactly
        }

        It 'returns empty data when skipping beyond the last page' {
            $script:pages.Enqueue([pscustomobject]@{ data = @(1); skipToken = 'b' })
            $script:pages.Enqueue([pscustomobject]@{ data = @() })
            $result = Invoke-XdrXspmHuntingQuery @arguments -Skip 2
            $result.data.Length | Should -Be 0
            $result.count | Should -Be 0
        }

        Context '<_>' -ForEach 'Get-XdrXspmAttackPath','Get-XdrXspmChokePoint','Get-XdrXspmTopEntryPoint','Get-XdrXspmTopTarget' {
            BeforeEach {
                $script:pages.Enqueue([pscustomobject]@{ data = @(1,2); totalRecords = 6; count = 2; skipToken = 'b' })
                $script:pages.Enqueue([pscustomobject]@{ data = @(3,4); skipToken = 'c' })
                $script:pages.Enqueue([pscustomobject]@{ data = @(5,6); skipToken = $null })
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
