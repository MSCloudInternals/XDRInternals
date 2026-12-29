Describe 'Cloud Apps policy paging' -Tag Functions {
    InModuleScope XDRInternals {
        BeforeEach {
            . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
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
                @{ data = @([pscustomobject]@{ _id = 'b'; name = 'Beta' }); hasNext = $false }
            }
        }

        AfterEach { $connectionHttp.Unexpected | Should -BeFalse }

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

        It 'advances by the returned count and keeps a singleton final page after a failed refresh' {
            $state = @{ Fail = $false }
            Mock Invoke-XdrPortalRequest {
                $query = $Body | ConvertFrom-Json
                $script:requests.Add($query)
                if ($query.skip -eq 7) {
                    return @{ data = @(@{ _id = 1; name = 'Alpha' }, @{ _id = 2; name = 'Beta' }); hasNext = $true }
                }
                if ($state.Fail) { throw 'Page two unavailable' }
                @{ data = @(@{ _id = 3; name = 'Gamma' }); hasNext = $false }
            }
            $params = @{ All = $true; Type = 'File'; Skip = 7; Limit = 10 }
            (Get-XdrCloudAppsPolicy @params -Name 'G*').name | Should -Be Gamma
            $state.Fail = $true
            { Get-XdrCloudAppsPolicy @params -Force -ErrorAction Stop } | Should -Throw '*Page two unavailable*'
            $warm = @(Get-XdrCloudAppsPolicy @params)
            ($warm.name -join ',') | Should -Be 'Alpha,Beta,Gamma'
            $warm[2].PSObject.TypeNames[0] | Should -Be XdrCloudAppsPolicyFile
            ($script:requests.skip -join ',') | Should -Be '7,9,7,9'
        }

        It 'revokes both policy page variants on a denied refresh' {
            $null = Get-XdrCloudAppsPolicy
            $null = Get-XdrCloudAppsPolicy -All
            Mock Invoke-XdrPortalRequest {
                $denied = [InvalidOperationException]::new('denied')
                $denied.Data['XdrHttpStatusCode'] = 403
                throw $denied
            }
            { Get-XdrCloudAppsPolicy -All -Force -ErrorAction Stop } | Should -Throw '*denied*'
            { Get-XdrCloudAppsPolicy -ErrorAction Stop } | Should -Throw '*denied*'
            { Get-XdrCloudAppsPolicy -All -ErrorAction Stop } | Should -Throw '*denied*'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 5
        }

        It 'keeps the raw <path> response cached for 15 minutes' -ForEach @(
            @{ options = @{ Setting = $true }; path = 'settings' }
            @{ options = @{ Type = 'File'; Action = $true }; path = 'policy/file/actions' }
            @{ options = @{ Type = 'OAuth'; Action = $true }; path = 'policy/app_permissions/actions' }
            @{ options = @{ Type = 'File'; PolicyLimit = $true }; path = 'policy/file/get_limit' }
            @{ options = @{ Type = 'Template'; Metadata = $true }; path = 'policy_templates_inmemo/metadata' }
            @{ options = @{ Type = 'OAuth'; Metadata = $true }; path = 'policies/oauth/metadata' }
        ) {
            Mock Invoke-XdrPortalRequest { [pscustomobject]@{ data = @('original') } }
            $result = Get-XdrCloudAppsPolicy @options
            $result.data[0] = 'edited'
            (Get-XdrCloudAppsPolicy @options).data[0] | Should -Be original
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Get' -and $Uri -like "*/api/v1/$path/"
            }
            $key = @($script:XdrCacheStore.Keys -like '*XdrCloudApps*')[0]
            $entry = $script:XdrCacheStore[$key].Entry
            ($entry.NotValidAfter - $entry.CachedAt).TotalMinutes | Should -Be 15
        }

        It 'restricts All to list sets' {
            { Get-XdrCloudAppsPolicy File } | Should -Throw -ExceptionType ([System.Management.Automation.ParameterBindingException])
            (Get-Command Get-XdrCloudAppsPolicy).ParameterSets.Where({ $_.Parameters.Name -contains 'All' }).Name |
                Sort-Object | Should -Be @('Default','Typed')
        }

        It 'rejects <case> without caching a partial result' -ForEach @(
            @{ case = 'repeat'; page = @{ data = @(@{ _id = 'a' }); hasNext = $true }; calls = 2 }
            @{ case = 'nested data'; page = @{ data = ,@(@{ _id = 'nested' }); hasNext = $false }; calls = 1 }
            @{ case = 'scalar data'; page = @{ data = 'invalid'; hasNext = $false }; calls = 1 }
            @{ case = 'missing ID'; page = @{ data = @(@{ name = 'Unknown' }); hasNext = $false }; calls = 1 }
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

        It 'rejects a stale selector before renewal or I/O (All=<allPages>, Force=<refresh>)' -ForEach @(
            @{ allPages = $false; refresh = $false }
            @{ allPages = $false; refresh = $true }
            @{ allPages = $true; refresh = $false }
            @{ allPages = $true; refresh = $true }
        ) {
            Mock Invoke-XdrPortalRequest {
                $tenant = $Headers['x-tid']
                @{ data = @([pscustomobject]@{ _id = $tenant; name = "Policy $tenant" }); hasNext = $false }
            }
            (Get-XdrCloudAppsPolicy -All:$allPages).name | Should -Be 'Policy tenant-a'
            $script:headers['x-tid'] = $script:headers['tenant-id'] = 'tenant-b'
            (Get-XdrCache -CacheKey XdrTenantId).Value | Should -Be 'tenant-a'
            { Get-XdrCloudAppsPolicy -All:$allPages -Force:$refresh } | Should -Throw '*selector conflicts*'
            { Get-XdrCloudAppsPolicy -All:$allPages -Name '*' } | Should -Throw '*selector conflicts*'
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 1
            $script:headers['x-tid'] = $script:headers['tenant-id'] = 'tenant-a'
            (Get-XdrCloudAppsPolicy -All:$allPages).name | Should -Be 'Policy tenant-a'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1
        }

        It 'checks the connection again on a cache hit (All=<allPages>)' -ForEach @(
            @{ allPages = $false }
            @{ allPages = $true }
        ) {
            $null = Get-XdrCloudAppsPolicy -All:$allPages
            $openSlot = (Get-Command Open-XdrCacheSlot).ScriptBlock
            Mock Open-XdrCacheSlot {
                $hit = & $openSlot -FullKey $FullKey -Origin $Origin
                $script:headers['x-tid'] = 'tenant-b'
                $hit
            }
            { Get-XdrCloudAppsPolicy -All:$allPages -Name '*' -ErrorAction Stop } | Should -Throw '*connection changed*'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1
        }

        It 'accepts string and integer IDs in policy arrays' {
            Mock Invoke-XdrPortalRequest {
                @{ data = @(@{ _id = 'alpha' }, @{ _id = 0 }, @{ _id = [long]4294967296 }); hasNext = $false }
            }
            (Get-XdrCloudAppsPolicy -All)._id -join ',' | Should -Be 'alpha,0,4294967296'
        }

        It 'discards both pages for <case> on page two' -ForEach @(
            @{ case = 'non-array data'; badData = [pscustomobject]@{ _id = 'second' } }
            @{ case = 'object ID'; badData = @(@{ _id = [pscustomobject]@{ value = 'second' } }) }
            @{ case = 'Boolean ID'; badData = @(@{ _id = $true }) }
            @{ case = 'array ID'; badData = @(@{ _id = @('second') }) }
            @{ case = 'missing ID'; badData = @(@{ name = 'Unknown' }) }
            @{ case = 'blank ID'; badData = @(@{ _id = ' ' }) }
        ) {
            Mock Invoke-XdrPortalRequest {
                if (($Body | ConvertFrom-Json).skip -eq 0) {
                    return @{ data = @(@{ _id = 'first' }); hasNext = $true }
                }
                @{ data = $badData; hasNext = $false }
            }
            $received = [System.Collections.Generic.List[object]]::new()
            { Get-XdrCloudAppsPolicy -All -ErrorAction Stop | ForEach-Object { $received.Add($_) } } | Should -Throw
            $received.Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2
            @($script:XdrCacheStore.Keys -like '*XdrCloudAppsPolicy*').Count | Should -Be 0
        }

        It 'discards earlier pages when a later request throws' {
            Mock Invoke-XdrPortalRequest {
                if (($Body | ConvertFrom-Json).skip -gt 0) { throw 'Page two failed' }
                @{ data = @(@{ _id = 'first' }); hasNext = $true }
            }
            $received = [System.Collections.Generic.List[object]]::new()
            { Get-XdrCloudAppsPolicy -All -ErrorAction Stop | ForEach-Object { $received.Add($_) } } |
                Should -Throw '*Page two failed*'
            $received.Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2
            @($script:XdrCacheStore.Keys -like '*XdrCloudAppsPolicy*').Count | Should -Be 0
        }

        It 'rejects connection changes during retrieval (All=<allPages>)' -ForEach @(
            @{ allPages = $false }
            @{ allPages = $true }
        ) {
            Mock Invoke-XdrPortalRequest {
                Invoke-XdrOfflineSetup -DataMock Invoke-XdrPortalRequest {
                    $null = Set-XdrConnectionSettings -SccAuth other -Xsrf other -TenantId tenant-b
                }
                @{ data = @(); hasNext = $false }
            }
            { Get-XdrCloudAppsPolicy -All:$allPages -ErrorAction Stop } | Should -Throw '*connection changed*'
            @($script:XdrCacheStore.Keys -like '*XdrCloudAppsPolicy*').Count | Should -Be 0
        }
    }
}
