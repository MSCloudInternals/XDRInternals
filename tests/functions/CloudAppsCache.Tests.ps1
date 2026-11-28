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

    It 'isolates pre-remediation request bodies including nested filter values' {
        foreach ($value in @('first', 'second', 'first')) {
            $target = @{ name = $value }
            foreach ($level in 1..12) { $target = @{ child = $target } }
            $body = @{ remediation = @{ targets = @($target) } }
            $result = Get-XdrVulnerabilityManagementRemediationTasks -PreRemediation -Body $body
            $returned = ($result.data[0].RequestBody | ConvertFrom-Json).remediation.targets[0]
            foreach ($level in 1..12) { $returned = $returned.child }
            $returned.name | Should -Be $value
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }
}
