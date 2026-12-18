Describe 'Automated investigation readers' -Tag 'Functions', 'Endpoint' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:SavedCache = $script:XdrCacheStore
            $script:SavedSession = $script:session
            $script:SavedHeaders = $script:headers
            $script:XdrCacheStore = @{}
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:session.MaximumRedirection = 7
            $script:headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a' }
            Set-XdrCache -CacheKey XdrTenantId -Value tenant-a -TTLMinutes 30
        }
    }

    AfterEach {
        InModuleScope XDRInternals {
            $script:XdrCacheStore = $script:SavedCache
            $script:session = $script:SavedSession
            $script:headers = $script:SavedHeaders
        }
    }

    It 'preserves the advanced settings envelope and caches it for the connected tenant' {
        Mock Invoke-RestMethod {
            $WebSession.MaximumRedirection = 0
            [pscustomobject]@{ Data = [pscustomobject]@{
                cloud_upload = $true
                upload_memory_content = $false
                computer_file_extension = 'exe'
            }; Extra = 'preserved' }
        } -ModuleName XDRInternals

        $result = Get-XdrEndpointConfigurationAutomatedInvestigation -ErrorAction Stop
        $result.PSObject.Properties['data'].Name | Should -BeExactly 'Data'
        $result.Data.cloud_upload | Should -BeTrue
        $result.Data.upload_memory_content | Should -BeFalse
        $result.Data.computer_file_extension | Should -BeExactly 'exe'
        $result.Extra | Should -BeExactly 'preserved'
        Get-XdrEndpointConfigurationAutomatedInvestigation | Should -Be $result
        InModuleScope XDRInternals {
            $entry = $script:XdrCacheStore['tenant-a_GetXdrEndpointConfigurationAutomatedInvestigation']
            $entry.NotValidAfter | Should -BeGreaterThan (Get-Date).AddMinutes(29)
            $script:session.MaximumRedirection | Should -Be 7
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'Get' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/autoIr/ui/admin/advanced' -and
            $MaximumRedirection -eq 0 -and $ErrorAction -eq 'Stop'
        }
    }

    It 'clears only the active tenant advanced settings entry when Force fails' {
        InModuleScope XDRInternals {
            $key = 'GetXdrEndpointConfigurationAutomatedInvestigation'
            Set-XdrCache -CacheKey $key -Value 'stale' -TTLMinutes 30
            Set-XdrCache -CacheKey $key -TenantId tenant-b -Value 'other tenant' -TTLMinutes 30
        }
        Mock Invoke-RestMethod {
            $WebSession.MaximumRedirection = 0
            '<html>Unexpected response</html>'
        } -ModuleName XDRInternals

        { Get-XdrEndpointConfigurationAutomatedInvestigation -Force -ErrorAction Stop } |
            Should -Throw '*Expected an advanced settings data object*'
        InModuleScope XDRInternals {
            $key = 'GetXdrEndpointConfigurationAutomatedInvestigation'
            Get-XdrCache -CacheKey $key | Should -BeNullOrEmpty
            (Get-XdrCache -CacheKey $key -TenantId tenant-b).Value | Should -BeExactly 'other tenant'
            $script:session.MaximumRedirection | Should -Be 7
        }
    }

    It 'uses the exact <Type> route and canonical cache key for mixed-case input' -ForEach @(
        @{ Type = 'MemoryContent'; InputType = 'memoryCONTENT'; Path = 'acl/all?type=memory_content' }
        @{ Type = 'Folder'; InputType = 'FOLDER'; Path = 'folder_exclusion/all?page_size=99999&type=folder' }
    ) {
        Mock Invoke-RestMethod { [pscustomobject]@{ Count = 0; Results = @(); Extra = 'preserved' } } -ModuleName XDRInternals

        $result = Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type $InputType -ErrorAction Stop
        $result.PSObject.Properties['results'].Name | Should -BeExactly 'Results'
        $result.results | Should -HaveCount 0
        $result.Extra | Should -BeExactly 'preserved'
        $result.PSObject.Properties['next'] | Should -BeNullOrEmpty
        Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type $Type | Should -Be $result
        $refreshed = Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type $InputType -Force
        [object]::ReferenceEquals($result, $refreshed) | Should -BeFalse
        Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type $Type | Should -Be $refreshed
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2 -Exactly -ParameterFilter {
            $Method -eq 'Get' -and $Uri -ceq "https://security.microsoft.com/apiproxy/mtp/autoIr/$Path"
        }
        InModuleScope XDRInternals -Parameters @{ Type = $Type } {
            $script:XdrCacheStore.ContainsKey("tenant-a_GetXdrEndpointConfigurationAutomatedInvestigationExclusion$Type") |
                Should -BeTrue
        }
    }

    It 'appends whole pages in order and preserves first-page metadata' {
        Mock Invoke-RestMethod {
            if ($Uri -like '*page=3') {
                return [pscustomobject]@{ results = @([pscustomobject]@{ Id = 'third' }) }
            }
            if ($Uri -like '*page=2') {
                return [pscustomobject]@{ count = 1; results = @(); next = '?page=3' }
            }
            [pscustomobject]@{
                Count = 42
                Results = @([pscustomobject]@{ Id = 'first' }, [pscustomobject]@{ Id = 'second' })
                Next = '?type=memory_content&page=2'
                Extra = 'first page'
            }
        } -ModuleName XDRInternals

        $result = Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type MemoryContent -ErrorAction Stop
        $result.Count | Should -Be 42
        $result.Results.Id | Should -Be @('first', 'second', 'third')
        $result.PSObject.Properties['results'].Name | Should -BeExactly 'Results'
        $result.Next | Should -BeNullOrEmpty
        $result.Extra | Should -BeExactly 'first page'
        Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type MemoryContent | Should -Be $result
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 3 -Exactly
    }

    It 'rejects a malformed later page and clears only the forced exclusion type' {
        InModuleScope XDRInternals {
            Set-XdrCache -CacheKey GetXdrEndpointConfigurationAutomatedInvestigationExclusionFolder -Value 'old folder' -TTLMinutes 30
            Set-XdrCache -CacheKey GetXdrEndpointConfigurationAutomatedInvestigationExclusionMemoryContent -Value 'cached ACL' -TTLMinutes 30
            Set-XdrCache -CacheKey GetXdrEndpointConfigurationAutomatedInvestigationExclusionFolder -TenantId tenant-b -Value 'other tenant folder' -TTLMinutes 30
        }
        Mock Invoke-RestMethod {
            if ($Uri -like '*page=2') { return [pscustomobject]@{ results = $null } }
            [pscustomobject]@{ count = 1; results = @('first'); next = '?page=2' }
        } -ModuleName XDRInternals

        { Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type folder -Force -ErrorAction Stop } |
            Should -Throw '*Invalid continuation response*'
        InModuleScope XDRInternals {
            Get-XdrCache -CacheKey GetXdrEndpointConfigurationAutomatedInvestigationExclusionFolder | Should -BeNullOrEmpty
            (Get-XdrCache -CacheKey GetXdrEndpointConfigurationAutomatedInvestigationExclusionMemoryContent).Value |
                Should -BeExactly 'cached ACL'
            (Get-XdrCache -CacheKey GetXdrEndpointConfigurationAutomatedInvestigationExclusionFolder -TenantId tenant-b).Value |
                Should -BeExactly 'other tenant folder'
        }
    }
    It 'rejects connection replacement during the <Reader> GET and keeps both cache partitions and sessions intact' -ForEach @(
        @{ Reader = 'settings'; Key = 'GetXdrEndpointConfigurationAutomatedInvestigation' }
        @{ Reader = 'exclusions'; Key = 'GetXdrEndpointConfigurationAutomatedInvestigationExclusionFolder' }
    ) {
        InModuleScope XDRInternals -Parameters @{ Key = $Key } {
            $script:OriginalAutoIrSession = $script:session
            Set-XdrCache -CacheKey $Key -TenantId tenant-b -Value 'tenant B baseline' -TTLMinutes 30
        }
        Mock Invoke-RestMethod {
            $WebSession.MaximumRedirection = 0
            InModuleScope XDRInternals {
                $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $script:session.MaximumRedirection = 9
                $script:headers = @{ 'x-tid' = 'tenant-b'; 'tenant-id' = 'tenant-b' }
                Set-XdrCache -CacheKey XdrTenantId -Value tenant-b -TTLMinutes 30
            }
            [pscustomobject]@{
                data = [pscustomobject]@{ cloud_upload = $true }
                count = 2
                results = @('tenant A row')
                next = '?page=2'
            }
        } -ModuleName XDRInternals

        if ($Reader -eq 'settings') {
            { Get-XdrEndpointConfigurationAutomatedInvestigation -Force -ErrorAction Stop } | Should -Throw '*connection changed*'
        } else {
            { Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type Folder -Force -ErrorAction Stop } |
                Should -Throw '*connection changed*'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        InModuleScope XDRInternals -Parameters @{ Key = $Key } {
            Get-XdrCache -CacheKey $Key -TenantId tenant-a -ExactTenant | Should -BeNullOrEmpty
            (Get-XdrCache -CacheKey $Key -TenantId tenant-b -ExactTenant).Value | Should -BeExactly 'tenant B baseline'
            $script:OriginalAutoIrSession.MaximumRedirection | Should -Be 7
            $script:session.MaximumRedirection | Should -Be 9
            $script:OriginalAutoIrSession = $null
        }
    }

    It 'rejects a malformed initial count without caching rows' -ForEach @(
        @{ InvalidCount = $null }
        @{ InvalidCount = -1 }
        @{ InvalidCount = '1' }
        @{ InvalidCount = @{ error = $true } }
    ) {
        Mock Invoke-RestMethod {
            [pscustomobject]@{ count = $InvalidCount; results = @('row'); next = $null }
        } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals

        { Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type Folder -ErrorAction Stop } |
            Should -Throw '*Expected a nonnegative integer count and a results array*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

}

Describe 'Automated investigation JSON envelopes' -Tag 'Functions', 'Endpoint' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Get-XdrCache {} -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:SavedSession = $script:session
            $script:SavedHeaders = $script:headers
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a' }
        }
    }

    AfterEach {
        InModuleScope XDRInternals {
            $script:session = $script:SavedSession
            $script:headers = $script:SavedHeaders
        }
    }

    It 'rejects a single-element array at the settings <Location>' -ForEach @(
        @{ Location = 'envelope' }
        @{ Location = 'data' }
    ) {
        Mock Invoke-RestMethod {
            if ($Location -eq 'envelope') {
                return ConvertFrom-Json -NoEnumerate '[{"data":{"cloud_upload":true}}]'
            }
            ConvertFrom-Json -NoEnumerate '{"data":[{"cloud_upload":true}]}'
        } -ModuleName XDRInternals

        { Get-XdrEndpointConfigurationAutomatedInvestigation -Force -ErrorAction Stop } |
            Should -Throw '*Expected an advanced settings data object*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects a single-element array at the <Location> exclusion envelope' -ForEach @(
        @{ Location = 'initial'; ExpectedRequests = 1 }
        @{ Location = 'continuation'; ExpectedRequests = 2 }
    ) {
        Mock Invoke-RestMethod {
            if ($Location -eq 'initial' -or $Uri -like '*scroll=*') {
                # Two rows keep property enumeration array-shaped even when the envelope is wrong.
                return ConvertFrom-Json -NoEnumerate '[{"count":2,"results":["row","second"],"next":null}]'
            }
            ConvertFrom-Json -NoEnumerate '{"count":1,"results":["row"],"next":"?scroll=synthetic"}'
        } -ModuleName XDRInternals

        { Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type Folder -Force -ErrorAction Stop } |
            Should -Throw '*Expected *results array*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times $ExpectedRequests
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }
}
