Describe 'Cloud Apps discovery output and request isolation' {
    BeforeEach {
        InModuleScope XDRInternals {
            $script:XdrCacheStore = @{}
            $script:headers = @{}
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrCloudAppsDiscoveryStream {
            @(
                [pscustomobject]@{ _id = 'stream1'; displayName = 'first' }
                if (-not $StreamId) {
                    [pscustomobject]@{ _id = 'stream2'; displayName = 'second' }
                }
            )
        } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            [pscustomobject]@{ data = @([pscustomobject]@{ RequestUri = $Uri; RequestBody = $Body }); total = 1 }
        } -ModuleName XDRInternals
    }

    It 'emits one record per stream on fresh and cached <Name> reads' -ForEach @(
        @{ Name = 'category statistics'; Selector = @{ Type = 'CategoryStat' } }
        @{ Name = 'entities'; Selector = @{ Type = 'Entity'; EntityType = 'User' } }
        @{ Name = 'top apps'; Selector = @{ Type = 'Top'; TopType = 'App' } }
        @{ Name = 'top categories'; Selector = @{ Type = 'Top'; TopType = 'Category' } }
        @{ Name = 'top entities'; Selector = @{ Type = 'Top'; TopType = 'Entity'; TopEntityField = 'users' } }
        @{ Name = 'unsanctioned apps'; Selector = @{ Type = 'UnsanctionedApp' } }
    ) {
        foreach ($iteration in 1..2) {
            $result = @(Get-XdrCloudAppsDiscovery @Selector)
            $result.Count | Should -Be 2
            $result[0].SourceStreamId | Should -Be 'stream1'
            $result[1].SourceStreamName | Should -Be 'second'
        }
        $single = @(Get-XdrCloudAppsDiscovery @Selector -StreamId stream1)
        $single.Count | Should -Be 1
        $single[0].PSObject.Properties.Name | Should -Not -Contain 'SourceStreamId'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'keeps category labels as plain strings on fresh, cached and forced reads' {
        Mock Invoke-RestMethod {
            [pscustomobject]@{ data = @('Storage', 'Productivity') }
        } -ModuleName XDRInternals

        foreach ($refresh in $false, $false, $true) {
            $labels = @(Get-XdrCloudAppsDiscovery -Type Category -Force:$refresh)
            $labels | Should -Be @('Storage', 'Productivity')
            foreach ($label in $labels) { $label.PSObject.TypeNames[0] | Should -Be 'System.String' }
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'preserves array-valued row boundaries on fresh and cached reads' {
        Mock Invoke-RestMethod {
            '{"data":[[1,2],[3,4]]}' | ConvertFrom-Json
        } -ModuleName XDRInternals

        foreach ($read in 1..2) {
            $result = @(Get-XdrCloudAppsDiscovery -Type CategoryStat -StreamId stream1)
            $result.Count | Should -Be 2
            $result[0] | Should -Be @(1, 2)
            $result[1] | Should -Be @(3, 4)
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'keeps empty discovery arrays distinct from null responses' {
        Mock Invoke-RestMethod { '{"data":[]}' | ConvertFrom-Json } -ModuleName XDRInternals
        @(Get-XdrCloudAppsDiscovery -Type CategoryStat -StreamId stream1).Count | Should -Be 0
        @(Get-XdrCloudAppsDiscovery -Type CategoryStat -StreamId stream1).Count | Should -Be 0

        Mock Invoke-RestMethod { $null } -ModuleName XDRInternals
        $nullRows = @(Get-XdrCloudAppsDiscovery -Type CategoryStat -StreamId stream1 -Force)
        $nullRows.Count | Should -Be 1
        ($null -eq $nullRows[0]) | Should -BeTrue
    }

    It 'keeps singleton arrays as rows and puts stream labels on the row' {
        Mock Invoke-RestMethod { '{"data":[[1,2]]}' | ConvertFrom-Json } -ModuleName XDRInternals
        foreach ($read in 1..2) {
            $result = @(Get-XdrCloudAppsDiscovery -Type CategoryStat)
            $result.Count | Should -Be 2
            $result[0] | Should -Be @(1, 2)
            $result[0].PSObject.Properties['SourceStreamId'].Value | Should -Be 'stream1'
            $result[1].PSObject.Properties['SourceStreamName'].Value | Should -Be 'second'
        }
        $single = @(Get-XdrCloudAppsDiscovery -Type CategoryStat -StreamId stream1)
        $single.Count | Should -Be 1
        $single[0].PSObject.Properties.Name | Should -Not -Contain SourceStreamId
    }

    It 'caches a valid quoted JSON string after parsing it' {
        Mock Invoke-RestMethod { '"available"' } -ModuleName XDRInternals
        foreach ($pass in 1, 2) {
            Get-XdrCloudAppsConfiguration -Raw | Should -BeExactly 'available'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'returns unparsed text once without tagging or caching it (Raw=<raw>)' -ForEach @(
        @{ raw = $false }
        @{ raw = $true }
    ) {
        $state = @{ calls = 0 }
        Mock Invoke-RestMethod {
            $state.calls++
            if ($state.calls -eq 1) { return '<html>unavailable</html>' }
            return '{"data":[{"name":"recovered"}]}'
        } -ModuleName XDRInternals

        $first = @(Get-XdrCloudAppsConfiguration -Raw:$raw)
        $first.Count | Should -Be 1
        $first[0] | Should -BeExactly '<html>unavailable</html>'
        $first[0].PSObject.TypeNames[0] | Should -Be 'System.String'
        foreach ($pass in 1, 2) {
            $result = Get-XdrCloudAppsConfiguration -Raw:$raw
            if ($raw) { $result.data[0].name | Should -Be 'recovered' }
            else { $result.name | Should -Be 'recovered' }
        }
        $state.calls | Should -Be 2
    }

    It 'isolates fresh and cached raw and typed response shapes with raw first = <RawFirst>' -ForEach @(
        @{ RawFirst = $false }
        @{ RawFirst = $true }
    ) {
        foreach ($raw in @($RawFirst, -not $RawFirst, $RawFirst, -not $RawFirst)) {
            $result = Get-XdrCloudAppsConfiguration -Type Settings -Raw:$raw
            if ($raw) {
                $result.total | Should -Be 1
                $result.data.Count | Should -Be 1
            } else {
                $result.RequestUri | Should -Match '/settings/'
                $result.PSObject.TypeNames[0] | Should -Be 'XdrCloudAppsConfigurationSettings'
            }
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
        $null = Get-XdrCloudAppsConfiguration -Type Settings -Raw -Force
        $null = Get-XdrCloudAppsConfiguration -Type Settings
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 4
    }

    It 'isolates locations by id including case and reuses exact requests' {
        foreach ($id in @('siteA', 'siteB', 'sitea', 'siteA')) {
            (Get-XdrCloudAppsDiscovery -Type Location -LocationId $id).RequestUri | Should -BeLikeExactly "*locationId=$id&*"
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3
    }

    It 'isolates all three top category exclusion switches' {
        foreach ($exclude in @('', 'Sanctioned', 'Unsanctioned', 'Other', 'Sanctioned')) {
            $options = @{}
            if ($exclude) { $options["Exclude$exclude"] = $true }
            $result = Get-XdrCloudAppsDiscovery -Type Top -TopType Category -StreamId stream1 @options
            foreach ($name in 'Sanctioned', 'Unsanctioned', 'Other') {
                $expected = ($name -ne $exclude).ToString().ToLowerInvariant()
                $result.RequestUri | Should -Match "&${name}=$expected"
            }
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 4
    }
}

Describe 'Cloud Apps stream-list cache coherence' {
    BeforeEach {
        InModuleScope XDRInternals {
            $script:XdrCacheStore = @{}
            $script:headers = @{}
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
    }

    It 'refreshes <Consumer> with the other public stream-list command' -ForEach @(
        @{ Consumer = 'Discovery'; ConfigurationRefresh = $true }
        @{ Consumer = 'Configuration'; ConfigurationRefresh = $false }
    ) {
        Mock Invoke-RestMethod {
            [pscustomobject]@{ streams = @([pscustomobject]@{ _id = 'old' }) }
        } -ModuleName XDRInternals
        (Get-XdrCloudAppsDiscovery -ListStreams)._id | Should -Be 'old'
        (Get-XdrCloudAppsConfiguration -Type DiscoveryStream)._id | Should -Be 'old'

        Mock Invoke-RestMethod {
            [pscustomobject]@{ streams = @([pscustomobject]@{ _id = 'new' }) }
        } -ModuleName XDRInternals
        if ($ConfigurationRefresh) {
            (Get-XdrCloudAppsConfiguration -Type DiscoveryStream -Raw -Force).streams[0]._id | Should -Be 'new'
        } else {
            (Get-XdrCloudAppsDiscovery -ListStreams -Force)._id | Should -Be 'new'
        }

        (Get-XdrCloudAppsDiscovery -ListStreams)._id | Should -Be 'new'
        (Get-XdrCloudAppsConfiguration -Type DiscoveryStream)._id | Should -Be 'new'
        $expectedRequests = if ($ConfigurationRefresh) { 3 } else { 2 }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times $expectedRequests -ParameterFilter {
            $Uri -ceq 'https://security.microsoft.com/apiproxy/mcas/cas/api/discovery/streams/'
        }
    }
}

Describe 'Cloud Apps bound reads' {
    InModuleScope XDRInternals {
        BeforeEach {
            . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
            $script:XdrCacheStore = @{}
            $script:XdrCacheRevocations = @{}
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -TenantId tenant-a
            Mock Update-XdrConnectionSettings {}
            $state = @{ Calls = 0; Seen = 0 }
            Mock Invoke-XdrPortalRequest {
                $state.Calls++
                if ($state.Rotate) {
                    $WebSession.Cookies.Add([Net.Cookie]::new('sccauth', 'changed', '/', 'security.microsoft.com'))
                    throw 'transport failure'
                }
                if ($state.Status) {
                    $failure = [InvalidOperationException]::new('denied')
                    $failure.Data['XdrHttpStatusCode'] = $state.Status
                    throw $failure
                }
                $rows = foreach ($id in 1,2) {
                    [pscustomobject]@{
                        PSTypeName = 'Original.Record'
                        _id = $id
                        name = "item$id"
                        nested = [pscustomobject]@{ tags = @('original') }
                    }
                }
                [pscustomobject]@{ data = $rows; streams = $rows; hasNext = $false }
            }
        }

        AfterEach { $connectionHttp.Unexpected | Should -BeFalse }

        It 'isolates nested edits and preserves types with a <ttl> minute TTL for <typeName>' -ForEach @(
            @{ command = 'Get-XdrCloudAppsApp'; options = @{ Type = 'Catalog' }; typeName = 'XdrCloudAppsAppCatalog'; ttl = 5 }
            @{ command = 'Get-XdrCloudAppsConfiguration'; options = @{}; typeName = 'XdrCloudAppsConfigurationSettings'; ttl = 30 }
            @{ command = 'Get-XdrCloudAppsDiscovery'; options = @{ Type = 'Category' }; typeName = 'XdrCloudAppsDiscoveryCategory'; ttl = 15 }
            @{ command = 'Get-XdrCloudAppsPolicy'; options = @{ Type = 'Template'; All = $true }; typeName = 'XdrCloudAppsPolicyTemplate'; ttl = 15 }
            @{ command = 'Get-XdrCloudAppsPolicy'; options = @{ Type = 'File'; PolicyId = 'one' }; typeName = 'XdrCloudAppsPolicyFile'; ttl = 5 }
        ) {
            foreach ($refresh in $false, $false, $true) {
                $rows = @(& $command @options -Force:$refresh)
                $rows.Count | Should -Be 2
                $rows[0].PSObject.TypeNames[0] | Should -Be $typeName
                $rows[0].PSObject.TypeNames[1] | Should -Be 'Original.Record'
                $rows[0].nested.tags[0] | Should -BeExactly 'original'
                $rows[0].nested.tags[0] = 'edited'
                $rows[0].PSObject.TypeNames.Clear()
                $state.Calls | Should -Be (1 + [int]$refresh)
            }
            $entries = @($script:XdrCacheStore.Values | ForEach-Object { if ($_.Entry) { $_.Entry } })
            $entries.Count | Should -Be 1
            ($entries[0].NotValidAfter - $entries[0].CachedAt).TotalMinutes | Should -Be $ttl
        }

        It 'stops <command> before row two on <change> (warm=<warm>)' -ForEach @(
            foreach ($case in @(
                @{ command = 'Get-XdrCloudAppsApp'; options = @{ Type = 'Tag' } }
                @{ command = 'Get-XdrCloudAppsDiscovery'; options = @{ Type = 'Category' } }
                @{ command = 'Get-XdrCloudAppsDiscovery'; options = @{ ListStreams = $true } }
                @{ command = 'Get-XdrCloudAppsGeneralSetting'; options = @{} }
                @{ command = 'Get-XdrCloudAppsPolicy'; options = @{ All = $true; Name = 'item*' } }
            )) {
                foreach ($warm in $false,$true) {
                    foreach ($change in 'replacement','connection') {
                        $case + @{ warm = $warm; change = $change }
                    }
                }
            }
        ) {
            if ($warm) { $null = & $command @options }
            $expected = if ($change -eq 'replacement') { 'The cached read was superseded*' } else { 'The XDR connection changed*' }
            {
                & $command @options | ForEach-Object {
                    $state.Seen++
                    if ($state.Seen -eq 1) {
                        if ($change -eq 'replacement') {
                            $null = & $command @options -Force
                        } else {
                            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                        }
                    }
                }
            } | Should -Throw $expected
            $state.Seen | Should -Be 1
        }

        It 'keeps legacy settings edits separate from the shared typed cache' {
            $legacy = @(Get-XdrCloudAppsGeneralSetting)
            $legacy[0].nested.tags[0] = 'modified'
            $legacy[0].PSObject.TypeNames | Should -Not -Contain XdrCloudAppsConfigurationSettings
            $typed = @(Get-XdrCloudAppsConfiguration)
            $typed[0].PSObject.TypeNames[0] | Should -Be XdrCloudAppsConfigurationSettings
            $typed[0].nested.tags[0] | Should -Be original
            $state.Calls | Should -Be 1
        }

        It 'revokes the in-flight typed reader and both projections after a raw 403' {
            $null = Get-XdrCloudAppsConfiguration -Raw
            $null = Get-XdrCloudAppsConfiguration
            {
                Get-XdrCloudAppsConfiguration | ForEach-Object {
                    $state.Seen++
                    if ($state.Seen -eq 1) {
                        $state.Status = 403
                        { Get-XdrCloudAppsConfiguration -Raw -Force } | Should -Throw 'Cloud Apps request failed:*denied*'
                    }
                }
            } | Should -Throw 'The cached read was superseded*'
            $state.Seen | Should -Be 1
            $script:session | Should -Not -BeNullOrEmpty
            $state.Status = $null
            $null = Get-XdrCloudAppsConfiguration
            $null = Get-XdrCloudAppsConfiguration -Raw
            $state.Calls | Should -Be 5
        }

        It 'wipes the session and all cached data on 401' {
            $null = Get-XdrCloudAppsApp -Type Service
            $state.Status = 401
            { Get-XdrCloudAppsConfiguration } | Should -Throw 'Cloud Apps request failed:*denied*'
            $script:session | Should -BeNullOrEmpty
            $script:headers | Should -BeNullOrEmpty
            $script:XdrCacheStore.Count | Should -Be 0
        }

        It 'preserves authentication change errors on <command>' -ForEach @(
            @{ command = 'Get-XdrCloudAppsApp'; options = @{ Type = 'Service' } }
            @{ command = 'Get-XdrCloudAppsDiscovery'; options = @{ Type = 'Location' } }
            @{ command = 'Get-XdrCloudAppsPolicy'; options = @{ PolicyId = 'one' } }
            @{ command = 'Set-XdrCloudAppsDiscoveredApp'; options = @{ AppId = 'one'; Note = 'test'; Confirm = $false } }
        ) {
            $state.Rotate = $true
            { & $command @options } | Should -Throw 'XDR authentication changed*'
            $script:session | Should -BeNullOrEmpty
            $script:XdrCacheStore.Count | Should -Be 0
        }

        It 'rejects conflicting tenant selectors before refresh or data requests' {
            Set-XdrCache -CacheKey XdrTenantId -Value tenant-b -TTLMinutes 5
            { Get-XdrCloudAppsConfiguration -Force } | Should -Throw '*selector conflicts*'
            { Get-XdrCloudAppsApp -Type Tag } | Should -Throw '*selector conflicts*'
            { Get-XdrCloudAppsDiscovery -ListStreams } | Should -Throw '*selector conflicts*'
            { Set-XdrCloudAppsDiscoveredApp -AppId one -Note test -Confirm:$false } | Should -Throw '*selector conflicts*'
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 0
            $state.Calls | Should -Be 0
        }
    }
}
