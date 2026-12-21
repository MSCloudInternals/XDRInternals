Describe 'Shared Defender portal pagination' {
    BeforeEach {
        Mock Get-XdrPortalBaseUrl { 'https://portal.example.test' } -ModuleName XDRInternals
    }

    It 'uses the configured portal and zero-based indices and stops at Top' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            $first = if ($Uri -like '*page=0') { 1 } else { 3 }
            [pscustomobject]@{ rows = @($first, ($first + 1)); total = '9'; details = @{ First = $first } }
        }

        InModuleScope XDRInternals {
            $result = Invoke-XdrPaginatedPortalRequest -BuildUri { param($index) "/inventory?page=$index" } `
                -DisplayName 'fixtures' -StartPageIndex 0 -PageSize 2 -MaxResults 3 `
                -ResultsProperty rows -CountProperty total -MetaProperty details
            $result.Results | Should -Be @(1, 2, 3)
            $result.TotalCount | Should -Be 9
            $result.Metadata.First | Should -Be 1
            $result.Complete | Should -BeFalse
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1 -ParameterFilter {
                $Uri -eq 'https://portal.example.test/inventory?page=0'
            }
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1 -ParameterFilter {
                $Uri -eq 'https://portal.example.test/inventory?page=1'
            }
        }
    }

    It 'stops at a <Name> page even when the total is higher' -ForEach @(
        @{ Name = 'short'; Rows = @(3) }
        @{ Name = 'empty'; Rows = @() }
    ) {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            $pageRows = if ($Uri -like '*page=1') { 1, 2 } else { $Rows }
            [pscustomobject]@{ results = @($pageRows); numOfResults = 99 }
        }

        InModuleScope XDRInternals -Parameters @{ ExpectedCount = 2 + $Rows.Count } {
            $result = Invoke-XdrPaginatedPortalRequest -BuildUri { param($index) "/inventory?page=$index" } -DisplayName 'fixtures' -PageSize 2
            $result.Results | Should -HaveCount $ExpectedCount
            $result.Complete | Should -BeFalse
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2
        }
    }

    It 'completes progress and throws when a later page has <Name>' -ForEach @(
        @{ Name = 'a non-numeric count'; CountValue = 'bogus'; Message = '*Invalid total count*page 2*' }
        @{ Name = 'a negative count'; CountValue = -1; Message = '*Invalid total count*page 2*' }
        @{ Name = 'a mismatched count'; CountValue = 51; Message = '*changed from 50 to 51 on page 2*' }
        @{ Name = 'an HTTP failure'; CountValue = $null; Message = '*request failed*' }
    ) {
        Mock Write-Progress {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            if ($Uri -like '*page=1') {
                return [pscustomobject]@{ results = @(1..25); numOfResults = 50 }
            }
            if ($null -eq $CountValue) { throw 'request failed' }
            [pscustomobject]@{ results = @(26..50); numOfResults = $CountValue }
        }

        InModuleScope XDRInternals -Parameters @{ ExpectedMessage = $Message } {
            { Invoke-XdrPaginatedPortalRequest -BuildUri { param($index) "/inventory?page=$index" } -DisplayName 'fixtures' -PageSize 25 } |
                Should -Throw -ExpectedMessage $ExpectedMessage
            Should -Invoke Write-Progress -Exactly -Times 1 -ParameterFilter { $Completed -and $Activity -eq 'Retrieving fixtures' }
        }
    }
}

Describe 'Migrated TVM and Exposure requests' {
    BeforeEach {
        $script:previousTvmState = InModuleScope XDRInternals {
            $state = @{ Headers = $script:headers; Cache = $script:XdrCacheStore }
            $script:headers = @{ 'api-version' = 'original' }
            $script:XdrCacheStore = @{}
            $state
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrPortalBaseUrl { 'https://portal.example.test' } -ModuleName XDRInternals
    }

    AfterEach {
        InModuleScope XDRInternals -Parameters @{ State = $script:previousTvmState } {
            $script:headers = $State.Headers
            $script:XdrCacheStore = $State.Cache
        }
    }

    It 'routes <Command> Top reads through the portal transport' -ForEach @(
        @{ Command = 'Get-XdrVulnerabilityManagementChangeEvents'; Endpoint = 'changeEvents'; Options = @{} }
        @{ Command = 'Get-XdrVulnerabilityManagementBaseline'; Endpoint = 'profiles'; Options = @{ Profiles = $true } }
        @{ Command = 'Get-XdrVulnerabilityManagementCertificates'; Endpoint = 'certificates'; Options = @{} }
        @{ Command = 'Get-XdrVulnerabilityManagementVulnerabilities'; Endpoint = 'vulnerabilities'; Options = @{} }
        @{ Command = 'Get-XdrVulnerabilityManagementExtensions'; Endpoint = 'extensions'; Options = @{} }
        @{ Command = 'Get-XdrExposureManagementRecommendations'; Endpoint = 'recommendations'; Options = @{} }
        @{ Command = 'Get-XdrVulnerabilityManagementAdvisories'; Endpoint = 'advisories'; Options = @{} }
    ) {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            [pscustomobject]@{ results = @([pscustomobject]@{ id = 'a' }, [pscustomobject]@{ id = 'b' }); numOfResults = 2 }
        }

        (& $Command -Top 1 @Options).id | Should -BeExactly 'a'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -like "https://portal.example.test/*/${Endpoint}?pageIndex=1*" -and $Headers['api-version'] -eq '1.0'
        }
        InModuleScope XDRInternals { $script:headers['api-version'] | Should -BeExactly 'original' }
    }

    It 'retains the recommendations cache across Top and replaces it with Force' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            [pscustomobject]@{ results = @([pscustomobject]@{ id = 'fresh' }); numOfResults = 1 }
        }
        InModuleScope XDRInternals {
            Set-XdrCache -CacheKey 'XdrExposureManagementRecommendations' -TTLMinutes 30 -Value @{
                results = @([pscustomobject]@{ id = 'cached' })
                numOfResults = 1
            }
        }

        (Get-XdrExposureManagementRecommendations).id | Should -BeExactly 'cached'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 0
        (Get-XdrExposureManagementRecommendations -Top 1).id | Should -BeExactly 'fresh'
        (Get-XdrExposureManagementRecommendations).id | Should -BeExactly 'cached'
        (Get-XdrExposureManagementRecommendations -Force).id | Should -BeExactly 'fresh'
        (Get-XdrExposureManagementRecommendations).id | Should -BeExactly 'fresh'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'uses the exposure count field and retains endpoint-specific headers' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            [pscustomobject]@{ results = @([pscustomobject]@{ id = 'posture' }); recordsCount = 1 }
        }

        (Get-XdrExposureManagementRecommendations -Misconfigurations -Top 1).id | Should -BeExactly 'posture'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -like '*posture/oversight/recommendations?*pagination.pageNumber=1*' -and $Headers['api-version'] -eq 'original'
        }
    }

    It 'routes a simple baseline statistics request through the portal transport' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals { [pscustomobject]@{ fixture = 1 } }

        (Get-XdrVulnerabilityManagementBaseline -ProfilesStatistics -Force).fixture | Should -Be 1
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -eq 'https://portal.example.test/apiproxy/mtp/tvm/analytics/baseline/profilesStatistics' -and $Headers['api-version'] -eq '1.0'
        }
    }
}
