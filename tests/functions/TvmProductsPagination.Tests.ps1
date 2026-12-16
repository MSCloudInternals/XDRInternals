Describe 'TVM Products pagination' {
    BeforeEach {
        InModuleScope XDRInternals { $script:headers = @{} }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrCache {} -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
    }

    It 'invalidates the complete cache after a successful forced <Mode> read' -ForEach @(
        @{ Mode = 'CountOnly'; Options = @{ CountOnly = $true } }
        @{ Mode = 'Top'; Options = @{ Top = 1 } }
    ) {
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{ numOfResults = 2; results = @([pscustomobject]@{ id = 'fresh' }) }
        }

        $null = Get-XdrVulnerabilityManagementProducts -Force @Options
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $CacheKey -eq 'XdrVulnerabilityManagementProducts_OverlapChecked'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'accepts an ordinary bounded read when later pages report inventory growth' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -match 'pageIndex=1$') {
                return [pscustomobject]@{ numOfResults = 25; results = @(1..20 | ForEach-Object { [pscustomobject]@{ id = $_ } }) }
            }
            [pscustomobject]@{ numOfResults = 26; results = @(21..26 | ForEach-Object { [pscustomobject]@{ id = $_ } }) }
        }

        $items = @(Get-XdrVulnerabilityManagementProducts -Top 21 -WarningAction Stop)
        ($items.id -join ',') | Should -BeExactly (1..21 -join ',')
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects a count-only response with more rows than its reported total' {
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{ numOfResults = 0; results = @([pscustomobject]@{ id = 'unexpected' }) }
        }

        { Get-XdrVulnerabilityManagementProducts -CountOnly -Force -ErrorAction Stop } |
            Should -Throw -ExpectedMessage '*more rows than the reported total*'
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'accepts a count-only response that omits rows' {
        Mock Invoke-RestMethod -ModuleName XDRInternals { [pscustomobject]@{ numOfResults = 12 } }

        Get-XdrVulnerabilityManagementProducts -CountOnly | Should -Be 12
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'keeps verified products when count-only receives an explicit service failure' {
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{ success = $false; numOfResults = 2 }
        }

        { Get-XdrVulnerabilityManagementProducts -CountOnly -Force -ErrorAction Stop } |
            Should -Throw -ExpectedMessage '*Invalid inventory response*'
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects more rows than the reported total before caching a forced Top read' {
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{
                numOfResults = 1
                results = @([pscustomobject]@{ id = 'first' }, [pscustomobject]@{ id = 'second' })
            }
        }

        { Get-XdrVulnerabilityManagementProducts -Top 1 -Force } | Should -Throw -ExpectedMessage '*more rows than the reported total*'
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'recognizes duplicate payloads across pages when a scalar has PowerShell metadata' {
        $script:productScan = 0
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -match 'pageIndex=1') {
                $script:productScan++
                return [pscustomobject]@{ numOfResults = 2; results = @([pscustomobject]@{ id = 1; count = 7 }) }
            }
            $value = if ($script:productScan -eq 1) {
                Add-Member -InputObject 7 -NotePropertyName Synthetic -NotePropertyValue $true -PassThru
            } else { 8 }
            [pscustomobject]@{ numOfResults = 2; results = @([pscustomobject]@{ id = 1; count = $value }) }
        }

        $items = @(Get-XdrVulnerabilityManagementProducts)
        $items[1].count | Should -Be 8
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 4
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'keeps the verified cache when a forced Top read has <Problem>' -ForEach @(
        @{ Problem = 'an inconsistent total'; Total = 1; SecondId = 'second'; Warning = '*inconsistent totals*' }
        @{ Problem = 'overlapping pages'; Total = 3; SecondId = 'first'; Warning = '*overlapped*' }
    ) {
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -match 'pageIndex=1$') {
                return [pscustomobject]@{ numOfResults = 3; results = @([pscustomobject]@{ id = 'first' }) }
            }
            [pscustomobject]@{ numOfResults = $Total; results = @([pscustomobject]@{ id = $SecondId }) }
        }

        @(Get-XdrVulnerabilityManagementProducts -Force -Top 2 -WarningVariable warnings) | Should -HaveCount 2
        $warnings | Should -HaveCount 1
        $warnings[0].Message | Should -BeLike $Warning
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects a nested array row outside a forced Top prefix' {
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{ numOfResults = 2; results = @([pscustomobject]@{ id = 'first' }, @()) }
        }

        { Get-XdrVulnerabilityManagementProducts -Force -Top 1 } | Should -Throw -ExpectedMessage '*A product row was invalid*'
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects a scalar row from a forced inventory read (<Shape>, total <Total>)' -ForEach @(
        @{ Shape = 'false'; Value = $false; Total = 1 }
        @{ Shape = 'false'; Value = $false; Total = 2 }
        @{ Shape = 'zero'; Value = 0; Total = 1 }
        @{ Shape = 'empty string'; Value = ''; Total = 1 }
    ) {
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{ numOfResults = $Total; results = @($Value) }
        }

        { Get-XdrVulnerabilityManagementProducts -Force -Top 1 } | Should -Throw -ExpectedMessage '*A product row was invalid*'
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'does not cache a full read when a later page reports a larger total' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -like '*pageIndex=1&*') {
                return [pscustomobject]@{ numOfResults = 200; results = @(1..100 | ForEach-Object { [pscustomobject]@{ id = $_ } }) }
            }
            [pscustomobject]@{ numOfResults = 201; results = @(101..200 | ForEach-Object { [pscustomobject]@{ id = $_ } }) }
        }
        $warnings = @()
        @(Get-XdrVulnerabilityManagementProducts -WarningVariable warnings -WarningAction SilentlyContinue) | Should -HaveCount 200
        ($warnings -join ' ') | Should -Match 'inconsistent totals'
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'recovers overlapping pages when the verification scan returns all rows on its first page' {
        $script:productScan = 0
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = [int]([regex]::Match($Uri, 'pageIndex=(\d+)').Groups[1].Value)
            if ($page -eq 1) { $script:productScan++ }
            $ids = if ($script:productScan -eq 2) { 'one', 'two', 'three' } elseif ($page -eq 1) { 'one', 'two' } else { 'two' }
            [pscustomobject]@{
                numOfResults = 3
                results = @(foreach ($id in $ids) { [pscustomobject]@{ id = $id } })
            }
        }

        $items = @(Get-XdrVulnerabilityManagementProducts -Force -WarningAction Stop)
        ($items.id -join ',') | Should -BeExactly 'one,two,three'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'detects overlap despite reordered object members, but preserves array order and case' {
        $script:productScan = 0
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = [int]([regex]::Match($Uri, 'pageIndex=(\d+)').Groups[1].Value)
            if ($page -eq 1) { $script:productScan++ }
            $json = switch ($page) {
                1 { '{"id":1,"info":{"name":"ABC","items":[{"b":2,"a":1},"x"]}}' }
                2 { '{"info":{"items":["x",{"a":1,"b":2}],"name":"ABC"},"id":1}' }
                3 {
                    if ($script:productScan -eq 1) {
                        '{"info":{"items":[{"a":1,"b":2},"x"],"name":"ABC"},"id":1}'
                    } else {
                        '{"info":{"items":[{"a":1,"b":2},"x"],"name":"abc"},"id":1}'
                    }
                }
            }
            [pscustomobject]@{ numOfResults = 3; results = @(ConvertFrom-Json -InputObject $json) }
        }
        $items = @(Get-XdrVulnerabilityManagementProducts)
        $items[2].info.name | Should -BeExactly 'abc'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 6
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'rejects replacement of a payload with a nested dictionary field named Keys' {
        $script:productScan = 0
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -like '*pageIndex=1&*') { $script:productScan++ }
            $entry = if ($script:productScan -eq 1) {
                [ordered]@{ Keys = 'id'; id = 1; name = 'Original' }
            } elseif ($Uri -like '*pageIndex=1&*') {
                [ordered]@{ Keys = 'id'; id = 1; name = 'Substitution' }
            } else {
                [ordered]@{ Keys = 'id'; id = 2; name = 'Recovered' }
            }
            [pscustomobject]@{
                numOfResults = 2
                results = @([pscustomobject]@{ details = $entry })
            }
        }
        $items = @(Get-XdrVulnerabilityManagementProducts -WarningAction SilentlyContinue)
        ($items.details.name -join ',') | Should -BeExactly 'Original,Original'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 4
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'does not accept a verification scan whose later page reports a different total' {
        $script:productScan = 0
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -like '*pageIndex=1&*') {
                $script:productScan++
                return [pscustomobject]@{ numOfResults = 2; results = @([pscustomobject]@{ id = 'first' }) }
            }
            if ($script:productScan -eq 1) {
                return [pscustomobject]@{ numOfResults = 2; results = @([pscustomobject]@{ id = 'first' }) }
            }
            [pscustomobject]@{ numOfResults = 3; results = @([pscustomobject]@{ id = 'recovered' }) }
        }
        (Get-XdrVulnerabilityManagementProducts -WarningAction SilentlyContinue).id | Should -Be @('first', 'first')
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'uses 100-row pages and keeps the default sort for a full inventory read' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -like '*pageIndex=1&*') {
                return [pscustomobject]@{numOfResults=101;results=@(1..100 | ForEach-Object { [pscustomobject]@{ id = $_ } })}
            }
            [pscustomobject]@{numOfResults=101;results=@([pscustomobject]@{ id = 101 })}
        }
        (Get-XdrVulnerabilityManagementProducts).id | Should -Be @(1..101)
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
            $Uri -match '\?pageIndex=[12]&pageSize=100$'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'keeps the original request for <Mode>' -ForEach @(
        @{Mode='Top'; Options=@{Top=1}; Expected=1}
        @{Mode='CountOnly'; Options=@{CountOnly=$true}; Expected=3}
    ) {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{numOfResults=3;results=@(1..3 | ForEach-Object { [pscustomobject]@{ id = $_ } })}
        }
        $result = Get-XdrVulnerabilityManagementProducts @Options
        if ($Mode -eq 'Top') { $result = $result.id }
        $result | Should -Be $Expected
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -match '\?pageIndex=1$'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'never caches a full inventory when its second page fails' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -like '*pageIndex=1&*') {
                return [pscustomobject]@{numOfResults=2;results=@([pscustomobject]@{ id = 1 })}
            }
            throw 'fixture page failure'
        }
        { Get-XdrVulnerabilityManagementProducts } | Should -Throw
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'does not publish or cache an inventory containing a missing product row' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -like '*pageIndex=1&*') {
                return [pscustomobject]@{ numOfResults = 3; results = @([pscustomobject]@{ id = "first" }) }
            }
            [pscustomobject]@{ numOfResults = 3; results = @([pscustomobject]@{ id = "second" }, $null) }
        }

        $items = [System.Collections.Generic.List[object]]::new()
        { Get-XdrVulnerabilityManagementProducts -Force | ForEach-Object { $items.Add($_) } } |
            Should -Throw -ExpectedMessage '*row was missing*page 2*'
        $items | Should -HaveCount 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'recovers products lost to nonadjacent page overlap when the verified read reorders rows' {
        $script:productScan = 0
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = [int]([regex]::Match($Uri, 'pageIndex=(\d+)').Groups[1].Value)
            if ($page -eq 1) { $script:productScan++ }
            $order = if ($script:productScan -eq 1) { @(1, 2, 1) } else { @(2, 1, 3) }
            $id = $order[$page - 1]
            [pscustomobject]@{numOfResults=3;results=@([pscustomobject]@{Id=$id})}
        }
        (Get-XdrVulnerabilityManagementProducts).Id | Should -Be @(2, 1, 3)
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 6
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $CacheKey -eq 'XdrVulnerabilityManagementProducts_OverlapChecked' -and
                ($Value.results.Id -join ',') -eq '2,1,3'
        }
    }

    It 'preserves the original product multiplicity without caching when verification is <Case>' -ForEach @(
        @{Case='still overlapping'}, @{Case='missing a prior payload'}, @{Case='unavailable'}
    ) {
        $script:productScan = 0
        $script:verificationCase = $Case
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = [int]([regex]::Match($Uri, 'pageIndex=(\d+)').Groups[1].Value)
            if ($page -eq 1) { $script:productScan++ }
            if ($script:productScan -eq 2 -and $script:verificationCase -eq 'unavailable') { throw 'fixture failure' }
            $ids = if ($script:productScan -eq 2 -and $script:verificationCase -eq 'missing a prior payload') {
                @(1, 4, 3)
            } else { @(1, 2, 1) }
            [pscustomobject]@{numOfResults=3;results=@([pscustomobject]@{Id=$ids[$page - 1]})}
        }
        (Get-XdrVulnerabilityManagementProducts -WarningAction SilentlyContinue).Id | Should -Be @(1, 2, 1)
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter { $Uri -match 'pageIndex=1(?:&|$)' }
    }

    It 'does not treat products sharing an ID with different payloads as overlapping' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{numOfResults=2;results=@([pscustomobject]@{Id=1;Source=$Uri})}
        }
        @(Get-XdrVulnerabilityManagementProducts) | Should -HaveCount 2
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'accepts recovery only when same-page product multiplicity is preserved (<Preserve>)' -ForEach @(
        @{Preserve=$true}, @{Preserve=$false}
    ) {
        $script:productScan = 0
        $script:preserveProductMultiplicity = $Preserve
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = [int]([regex]::Match($Uri, 'pageIndex=(\d+)').Groups[1].Value)
            if ($page -eq 1) { $script:productScan++ }
            $items = switch ($page) {
                1 {
                    'first'
                    if ($script:productScan -eq 1 -or $script:preserveProductMultiplicity) { 'first' }
                }
                2 { 'second' }
                3 {
                    if ($script:productScan -eq 1) { 'second' } else { 'recovered' }
                    'third'
                    if ($script:productScan -eq 2 -and -not $script:preserveProductMultiplicity) { 'replacement' }
                }
            }
            [pscustomobject]@{numOfResults=5;results=@($items | ForEach-Object { [pscustomobject]@{ id = $_; GetType = 'portal field'; nested = [pscustomobject]@{ GetType = 'nested field' } } })}
        }
        $results = @(Get-XdrVulnerabilityManagementProducts -WarningAction SilentlyContinue)
        $results[0].GetType | Should -BeExactly 'portal field'
        if ($Preserve) {
            ($results.id -join ',') | Should -BeExactly 'first,first,second,recovered,third'
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
        } else {
            ($results.id -join ',') | Should -BeExactly 'first,first,second,second,third'
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 6
    }

}
