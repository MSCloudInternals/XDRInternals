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
