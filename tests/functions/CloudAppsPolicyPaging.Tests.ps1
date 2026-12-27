Describe 'Cloud Apps policy paging' -Tag Functions {
    InModuleScope XDRInternals {
        BeforeEach {
            $script:XdrCacheStore = @{}
            Mock Update-XdrConnectionSettings {}
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -TenantId tenant-a
            $script:requests = [System.Collections.Generic.List[object]]::new()
            Mock Invoke-XdrPortalRequest {
                $query = $Body | ConvertFrom-Json
                $script:requests.Add($query)
                if ($query.skip -eq 3) {
                    return @{ data = @([pscustomobject]@{ _id = 'a'; name = 'Alpha' }); hasNext = $true }
                }
                @{ data = [pscustomobject]@{ _id = 'b'; name = 'Beta' }; hasNext = $false }
            }
        }

        It 'retains named paging and separates page and complete caches before matching' {
            $filters = @{ enabled = @{ eq = @($true) } }
            $params = @{ Type = 'File'; Limit = 2; Skip = 3; Filters = $filters; SortField = 'name'; SortDirection = 'asc' }
            @(Get-XdrCloudAppsPolicy @params -Name 'Beta').Count | Should -Be 0
            $match = Get-XdrCloudAppsPolicy @params -All -Name 'b*','Beta'
            $match.PSObject.TypeNames[0] | Should -Be 'XdrCloudAppsPolicyFile'
            $match.name | Should -Be Beta
            (Get-XdrCloudAppsPolicy @params -All).name -join ',' | Should -Be 'Alpha,Beta'
            (Get-XdrCloudAppsPolicy @params).name | Should -Be Alpha
            $script:requests.skip -join ',' | Should -Be '3,3,4'
            Get-XdrCloudAppsPolicy @params -All -Force | Out-Null
            $script:requests.skip -join ',' | Should -Be '3,3,4,3,4'
            foreach ($query in $script:requests) {
                $query.limit | Should -Be 2
                $query.filters.type.eq[0] | Should -Be FILE
                $query.filters.enabled.eq[0] | Should -BeTrue
                $query.sortField | Should -Be name
                $query.sortDirection | Should -Be asc
            }
            $filters.ContainsKey('type') | Should -BeFalse
        }

        It 'caches empty lists and keeps the default request size' {
            Mock Invoke-XdrPortalRequest { @{ data = @(); hasNext = $false } }
            foreach ($allPages in $false, $true) {
                @(Get-XdrCloudAppsPolicy -All:$allPages).Count | Should -Be 0
                @(Get-XdrCloudAppsPolicy -All:$allPages -Name '*').Count | Should -Be 0
            }
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2 -ParameterFilter {
                ($Body | ConvertFrom-Json).limit -eq 20 -and ($Body | ConvertFrom-Json).skip -eq 0
            }
        }

        It 'restricts All to list sets' {
            { Get-XdrCloudAppsPolicy File } | Should -Throw -ExceptionType ([System.Management.Automation.ParameterBindingException])
            (Get-Command Get-XdrCloudAppsPolicy).ParameterSets.Where({ $_.Parameters.Name -contains 'All' }).Name |
                Sort-Object | Should -Be @('Default','Typed')
        }

        It 'rejects <case> without caching a partial result' -ForEach @(
            @{ case = 'repeat'; page = @{ data = @(@{ _id = 'a' }); hasNext = $true }; calls = 2 }
            @{ case = 'missing flag'; page = @{ data = @() }; calls = 1 }
            @{ case = 'empty continuation'; page = @{ data = @(); hasNext = $true }; calls = 1 }
        ) {
            Mock Invoke-XdrPortalRequest { $page }
            Mock Set-XdrCache {}
            { Get-XdrCloudAppsPolicy -All -ErrorAction Stop } | Should -Throw
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times $calls
            Should -Invoke Set-XdrCache -Exactly -Times 0
        }

        It 'bounds endless unique pages without returning or caching partial data' {
            Mock Set-XdrCache {}
            Mock Invoke-XdrPortalRequest {
                $offset = ($Body | ConvertFrom-Json).skip
                @{ data = @(@{ _id = "id-$offset" }); hasNext = $true }
            }
            $received = [System.Collections.Generic.List[object]]::new()
            { Get-XdrCloudAppsPolicy -All -ErrorAction Stop | ForEach-Object { $received.Add($_) } } |
                Should -Throw '*500 requests*'
            $received.Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 500
            Should -Invoke Set-XdrCache -Exactly -Times 0
        }

        It 'isolates complete lists by tenant' {
            (Get-XdrCloudAppsPolicy -All).name | Should -Be Beta
            $null = Set-XdrConnectionSettings -SccAuth other -Xsrf other -TenantId tenant-b
            (Get-XdrCloudAppsPolicy -All).name | Should -Be Beta
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2
        }

        It 'rejects connection changes during paging' {
            Mock Invoke-XdrPortalRequest {
                $null = Set-XdrConnectionSettings -SccAuth other -Xsrf other -TenantId tenant-b
                @{ data = @(); hasNext = $false }
            }
            { Get-XdrCloudAppsPolicy -All -ErrorAction Stop } | Should -Throw '*connection changed*'
        }
    }
}
