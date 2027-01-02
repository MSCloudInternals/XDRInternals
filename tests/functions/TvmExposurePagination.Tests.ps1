Describe 'Shared Defender portal pagination' {
    BeforeEach {
        Mock Get-XdrPortalBaseUrl { 'https://portal.example.test' } -ModuleName XDRInternals
    }

    It 'uses the configured portal and one-based indices and stops at Top' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            $first = if ($Uri -like '*page=1') { 1 } else { 3 }
            [pscustomobject]@{ results = @(@{ id = $first }, @{ id = $first + 1 }); total = '9'; meta = @{ First = $first } }
        }

        InModuleScope XDRInternals {
            $result = Invoke-XdrPaginatedPortalRequest -BuildUri { param($index) "/inventory?page=$index" } `
                -DisplayName 'fixtures' -PageSize 2 -MaxResults 3 -CountProperty total
            $result.Results.id | Should -Be @(1, 2, 3)
            $result.TotalCount | Should -Be 9
            $result.Metadata.First | Should -Be 1
            $result.Complete | Should -BeFalse
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1 -ParameterFilter {
                $Uri -eq 'https://portal.example.test/inventory?page=1'
            }
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1 -ParameterFilter {
                $Uri -eq 'https://portal.example.test/inventory?page=2'
            }
        }
    }

    It 'reads past nonempty short pages to the reported total' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            if ($Uri -like '*page=1') {
                return [pscustomobject]@{ results = @([pscustomobject]@{ id = 1 }, @{ id = 2 }); numOfResults = 3 }
            }
            [pscustomobject]@{ results = @(@{ id = 3 }); numOfResults = 3 }
        }

        InModuleScope XDRInternals {
            $result = Invoke-XdrPaginatedPortalRequest -BuildUri { param($index) "/inventory?page=$index" } -DisplayName 'fixtures' -PageSize 25
            $result.Results.id | Should -Be @(1, 2, 3)
            $result.Complete | Should -BeTrue
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2
        }
    }

    It 'warns and stops on an empty page before the reported total' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            $pageRows = if ($Uri -like '*page=1') { @{ id = 1 } }
            [pscustomobject]@{ results = @($pageRows | Where-Object { $null -ne $_ }); numOfResults = 3 }
        }

        InModuleScope XDRInternals {
            $result = Invoke-XdrPaginatedPortalRequest -BuildUri { param($index) "/inventory?page=$index" } -DisplayName 'fixtures' -PageSize 25 -WarningVariable warnings
            $result.Results.id | Should -Be 1
            $result.Complete | Should -BeFalse
            $warnings | Should -HaveCount 1
            $warnings[0].Message | Should -Match 'empty page.*page 2.*1 of 3'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 2
        }
    }

    It 'accepts a <Name> result in default mode' -ForEach @(
        @{ Name = 'dictionary singleton'; Rows = @{ id = 'only' } }
        @{ Name = 'object singleton'; Rows = [pscustomobject]@{ id = 'only' } }
        @{ Name = 'generic list'; Rows = [System.Collections.Generic.List[object]]@(@{ id = 'only' }) }
    ) {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            [pscustomobject]@{ results = $Rows; numOfResults = 1 }
        }

        InModuleScope XDRInternals {
            $result = Invoke-XdrPaginatedPortalRequest -BuildUri { '/inventory' } -DisplayName 'fixtures'
            $result.Results | Should -HaveCount 1
            $result.Results[0].id | Should -BeExactly 'only'
            $result.Complete | Should -BeTrue
        }
    }

    It 'accepts an empty default response with <Name>' -ForEach @(
        @{ Name = 'an empty results field'; Response = [pscustomobject]@{ results = @() } }
        @{ Name = 'a null dictionary results field'; Response = @{ results = $null } }
        @{ Name = 'an explicit zero count'; Response = @{ numOfResults = 0 } }
    ) {
        Mock Invoke-XdrPortalRequest { $Response } -ModuleName XDRInternals

        InModuleScope XDRInternals {
            $result = Invoke-XdrPaginatedPortalRequest -BuildUri { '/inventory' } -DisplayName 'fixtures' -WarningVariable warnings
            $result.Results | Should -HaveCount 0
            $result.TotalCount | Should -Be 0
            $result.Complete | Should -BeTrue
            $warnings | Should -HaveCount 0
        }
    }

    It 'clears progress once on the first HTTP request failure (strict = <Strict>)' -ForEach @(
        @{ Strict = $false }
        @{ Strict = $true }
    ) {
        Mock Write-Progress {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest { throw 'request failed' } -ModuleName XDRInternals

        InModuleScope XDRInternals -Parameters @{ StrictMode = $Strict } {
            { Invoke-XdrPaginatedPortalRequest -BuildUri { '/inventory' } -DisplayName 'fixtures' -StrictValidation:$StrictMode } |
                Should -Throw -ExpectedMessage '*Failed to retrieve fixtures*'
            Should -Invoke Write-Progress -Exactly -Times 1 -ParameterFilter { $Completed -and $Activity -eq 'Retrieving fixtures' }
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
                return [pscustomobject]@{ results = @(1..25 | ForEach-Object { @{ id = $_ } }); numOfResults = 50 }
            }
            if ($null -eq $CountValue) { throw 'request failed' }
            [pscustomobject]@{ results = @(26..50 | ForEach-Object { @{ id = $_ } }); numOfResults = $CountValue }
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
            $state = @{ Headers = $script:headers; Cache = $script:XdrCacheStore; Session = $script:session }
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ 'api-version' = 'original' }
            $script:XdrCacheStore = @{}
            $state
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrPortalBaseUrl { 'https://portal.example.test' } -ModuleName XDRInternals
    }

    AfterEach {
        InModuleScope XDRInternals -Parameters @{ State = $script:previousTvmState } {
            $script:session = $State.Session
            $script:headers = $State.Headers
            $script:XdrCacheStore = $State.Cache
        }
    }

    It 'routes both pages of <Command> Top reads through the portal transport' -ForEach @(
        @{ Command = 'Get-XdrVulnerabilityManagementChangeEvents'; Endpoint = 'changeEvents'; Options = @{} }
        @{ Command = 'Get-XdrVulnerabilityManagementBaseline'; Endpoint = 'baseline/profiles'; Options = @{ Profiles = $true } }
        @{ Command = 'Get-XdrVulnerabilityManagementCertificates'; Endpoint = 'certificates'; Options = @{} }
        @{ Command = 'Get-XdrVulnerabilityManagementVulnerabilities'; Endpoint = 'vulnerabilities'; Options = @{} }
        @{ Command = 'Get-XdrVulnerabilityManagementExtensions'; Endpoint = 'extensions'; Options = @{} }
        @{ Command = 'Get-XdrExposureManagementRecommendations'; Endpoint = 'recommendations'; Options = @{} }
        @{ Command = 'Get-XdrVulnerabilityManagementAdvisories'; Endpoint = 'advisories'; Options = @{} }
    ) {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            $rows = if ($Uri -match 'pageIndex=1(?:&|$)') { 'a' } else { 'b', 'c' }
            [pscustomobject]@{ results = @($rows | ForEach-Object { @{ id = $_ } }); numOfResults = 3 }
        }

        (& $Command -Top 2 @Options).id | Should -Be @('a', 'b')
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
        foreach ($page in 1, 2) {
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                $Uri -match "^https://portal\.example\.test/apiproxy/mtp/tvm/analytics/${Endpoint}\?pageIndex=$page(?:&|$)" -and
                $Headers['api-version'] -eq '1.0'
            }
        }
        InModuleScope XDRInternals { $script:headers['api-version'] | Should -BeExactly 'original' }
    }

    It 'returns and caches Int64 totals from the <Inventory> count endpoint' -ForEach @(
        @{ Inventory = 'certificates'; Command = 'Get-XdrVulnerabilityManagementCertificates' }
        @{ Inventory = 'extensions'; Command = 'Get-XdrVulnerabilityManagementExtensions' }
    ) {
        $fixture = @{ Response = [pscustomobject]@{ count = 0 } }
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals { $fixture.Response }

        $zero = & $Command -CountOnly
        $zero | Should -BeOfType ([long])
        $zero | Should -Be 0
        $fixture.Response = 2147483648L
        & $Command -CountOnly | Should -Be 0
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1

        $fresh = & $Command -CountOnly -Force
        $fresh | Should -BeOfType ([long])
        $fresh | Should -Be 2147483648L
        & $Command -CountOnly | Should -Be 2147483648L
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
            $Uri -eq "https://portal.example.test/apiproxy/mtp/tvm/analytics/$Inventory/count" -and
            $Method -eq 'Get' -and $Headers['api-version'] -eq '1.0'
        }
    }

    It 'rejects <Problem> without caching a synthetic count' -ForEach @(
        @{ Problem = 'a missing field'; Response = [pscustomobject]@{ success = $true } }
        @{ Problem = 'a dictionary without a count'; Response = @{ success = $true } }
        @{ Problem = 'a failed response with a count'; Response = @{ success = $false; count = 3 } }
    ) {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals { $Response }
        Mock Set-XdrCache -ModuleName XDRInternals {}

        { Get-XdrVulnerabilityManagementCertificates -CountOnly -ErrorAction Stop } |
            Should -Throw -ExpectedMessage '*Failed to retrieve TVM certificates*'
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'keeps the complete <Command> cache across Top and replaces it with Force' -ForEach @(
        @{ Command = 'Get-XdrExposureManagementRecommendations'; CacheKey = 'XdrExposureManagementRecommendations'; Options = @{} }
        @{ Command = 'Get-XdrVulnerabilityManagementBaseline'; CacheKey = 'XdrVulnerabilityManagementBaseline_Profiles'; Options = @{ Profiles = $true } }
        @{ Command = 'Get-XdrVulnerabilityManagementCertificates'; CacheKey = 'XdrVulnerabilityManagementCertificates'; Options = @{} }
        @{ Command = 'Get-XdrVulnerabilityManagementExtensions'; CacheKey = 'XdrVulnerabilityManagementExtensions'; Options = @{} }
    ) {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            [pscustomobject]@{
                results = @([pscustomobject]@{ id = 'first' }, [pscustomobject]@{ id = 'second' })
                numOfResults = 2
            }
        }
        InModuleScope XDRInternals -Parameters @{ Key = $CacheKey } {
            Set-XdrCache -CacheKey $Key -TTLMinutes 30 -Value @{
                results = @([pscustomobject]@{ id = 'cached' })
                numOfResults = 1
            }
        }

        (& $Command @Options).id | Should -BeExactly 'cached'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 0

        (& $Command @Options -Top 1).id | Should -BeExactly 'first'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        (& $Command @Options).id | Should -BeExactly 'cached'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1

        # A bounded read must leave the entry alone even when every row fits.
        (& $Command @Options -Top 2).id | Should -BeExactly @('first', 'second')
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
        (& $Command @Options).id | Should -BeExactly 'cached'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2

        (& $Command @Options -Force).id | Should -BeExactly @('first', 'second')
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 3
        (& $Command @Options).id | Should -BeExactly @('first', 'second')
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 3
    }

    It 'refreshes the complete tag selection on Top and isolates nested edits' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            @{ tags = @(@{ id = 'a'; data = @{ labels = @('one') } }, @{ id = 'b' }) }
        }
        $first = @(Get-XdrExposureManagementRecommendations -Tags -Top 1)
        $first.Count | Should -Be 1
        $first[0].data.labels[0] = 'caller edit'
        $tags = @(Get-XdrExposureManagementRecommendations -Tags)
        $tags.id | Should -Be @('a', 'b')
        $tags[0].data.labels[0] | Should -Be 'one'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri.PathAndQuery -eq '/apiproxy/mtp/tvm/analytics/recommendations/va/tags' -and $Headers['api-version'] -eq '1.0'
        }
    }

    It 'partitions asset and operating system reads by recommendation ID' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            $row = [pscustomobject]@{ id = $Uri.PathAndQuery }
            if ($Uri.AbsolutePath.EndsWith('/assets')) { return @{ numOfResults = 1; results = @($row) } }
            $row
        }
        $path = '/apiproxy/mtp/tvm/analytics/recommendations/recommendation'
        foreach ($id in 'Case', 'case', 'Case') {
            (Get-XdrExposureManagementRecommendations -ByAssets -RecommendationId $id).id |
                Should -BeExactly "$path/assets?recommendationId=$id&pageIndex=1"
            (Get-XdrExposureManagementRecommendations -ByOperatingSystems -RecommendationId $id).id |
                Should -BeExactly "$path/operatingSystems?recommendationId=$id"
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 4
        InModuleScope XDRInternals {
            $keys = @($script:XdrCacheStore.Keys -like 'XdrExposureManagementRecommendations_*')
            $keys.Count | Should -Be 4
            foreach ($key in $keys) { $key | Should -Match '_(OS|Assets)/[0-9A-F]{64}$' }
        }
    }

    It 'keeps active and unfiltered vulnerability reads separate' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            @{ numOfResults = 1; results = @(@{ id = $Uri.PathAndQuery }) }
        }
        $path = '/apiproxy/mtp/tvm/analytics/recommendations/va?pageIndex=1&pageSize=25'
        foreach ($pass in 1, 2) {
            (Get-XdrExposureManagementRecommendations -ActiveVulnerabilities).id |
                Should -BeExactly ($path + '&$filter=(status+eq+%27Active%27+or+status+eq+%27PartialException%27)')
            (Get-XdrExposureManagementRecommendations -AllVulnerabilities).id | Should -BeExactly $path
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'shares the full count with list reads and evicts without caching a forced preview' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            @{ results = @(@{ id = 'one' }, @{ id = 'two' }); numOfResults = 2 }
        }
        Get-XdrExposureManagementRecommendations -CountOnly | Should -Be 2
        (Get-XdrExposureManagementRecommendations).id | Should -Be @('one','two')
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        Get-XdrExposureManagementRecommendations -Force -CountOnly -Top 1 | Should -Be 2
        InModuleScope XDRInternals { Get-XdrCache -CacheKey XdrExposureManagementRecommendations | Should -BeNullOrEmpty }
        (Get-XdrExposureManagementRecommendations).id | Should -Be @('one','two')
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 3
    }

    It 'uses the exposure count field and retains endpoint-specific headers' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            $page = ([uri]$Uri).Query -replace '^.*&pagination\.pageNumber=(\d+)&.*$', '$1'
            [pscustomobject]@{ results = @(@{ id = "posture-$page" }); recordsCount = '2' }
        }

        (Get-XdrExposureManagementRecommendations -Misconfigurations -Top 2).id | Should -Be @('posture-1', 'posture-2')
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
        foreach ($page in 1, 2) {
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                $Uri -like "*posture/oversight/recommendations?*&pagination.pageNumber=$page&*" -and
                $Headers['api-version'] -eq 'original'
            }
        }
    }

    It 'routes a simple baseline statistics request through the portal transport' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals { [pscustomobject]@{ fixture = 1 } }

        (Get-XdrVulnerabilityManagementBaseline -ProfilesStatistics -Force).fixture | Should -Be 1
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -eq 'https://portal.example.test/apiproxy/mtp/tvm/analytics/baseline/profilesStatistics' -and $Headers['api-version'] -eq '1.0'
        }
    }

    It 'rejects <Name> results on page one without writing cache (strict = <Strict>)' -ForEach @(
        @{ Name = 'string'; Rows = 'bad'; Strict = $false }
        @{ Name = 'number'; Rows = 7; Strict = $false }
        @{ Name = 'boolean'; Rows = $false; Strict = $false }
        @{ Name = 'mixed records and scalars'; Rows = @(@{ id = 'valid' }, 'bad'); Strict = $false }
        @{ Name = 'string'; Rows = 'bad'; Strict = $true }
        @{ Name = 'number'; Rows = 7; Strict = $true }
        @{ Name = 'boolean'; Rows = $false; Strict = $true }
        @{ Name = 'mixed records and scalars'; Rows = @(@{ id = 'valid' }, 'bad'); Strict = $true }
    ) {
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            [pscustomobject]@{ results = $Rows; numOfResults = 1002 }
        }

        $command = if ($Strict) { 'Get-XdrVulnerabilityManagementVulnerabilities' } else { 'Get-XdrExposureManagementRecommendations' }
        { & $command -ErrorAction Stop } | Should -Throw -ExpectedMessage '*page 1*'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects pipeline-wrapped <Name> results on page one without writing cache' -ForEach @(
        @{ Name = 'singleton'; WrapArray = $false }
        @{ Name = 'array'; WrapArray = $true }
    ) {
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            $wrapped = @('bad', 7, $false | ForEach-Object { $_ })
            $response = @{ numOfResults = 1002; results = $wrapped }
            if (-not $WrapArray) { $response.results = $wrapped[0] }
            [pscustomobject]$response
        }

        { Get-XdrExposureManagementRecommendations -ErrorAction Stop } |
            Should -Throw -ExpectedMessage '*Invalid results*page 1*'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects <Name> on page one without writing cache (strict = <Strict>)' -ForEach @(
        @{ Name = 'an HTML response'; Payload = '<html>Unavailable</html>'; Strict = $false; Message = '*Invalid inventory response*' }
        @{ Name = 'an error envelope'; Payload = '{"message":"fixture error"}'; Strict = $false; Message = '*Invalid inventory response*' }
        @{ Name = 'rows exceeding the total'; Payload = '{"results":[{"id":"a"}],"numOfResults":0}'; Strict = $false; Message = '*exceeded the reported total*' }
        @{ Name = 'an HTML response'; Payload = '<html>Unavailable</html>'; Strict = $true; Message = '*Invalid inventory response*' }
        @{ Name = 'an error envelope'; Payload = '{"message":"fixture error"}'; Strict = $true; Message = '*Invalid total count*' }
        @{ Name = 'rows exceeding the total'; Payload = '{"results":[{"id":"a"}],"numOfResults":0}'; Strict = $true; Message = '*exceeded the reported total*' }
    ) {
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            if ($Payload.StartsWith('<')) { return ($Payload | ForEach-Object { $_ }) }
            ConvertFrom-Json -InputObject $Payload
        }

        $command = if ($Strict) { 'Get-XdrVulnerabilityManagementVulnerabilities' } else { 'Get-XdrExposureManagementRecommendations' }
        { & $command -ErrorAction Stop } | Should -Throw -ExpectedMessage "${Message}page 1*"
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects <Name> on page one without disclosing details or writing cache' -ForEach @(
        @{ Name = 'an error with null results'; Payload = '{"error":{"code":"ServiceUnavailable"},"results":null}'; Cmdlet = 'Get-XdrExposureManagementRecommendations' }
        @{ Name = 'an error with a zero count'; Payload = '{"error":{"code":"ServiceUnavailable"},"numOfResults":0}'; Cmdlet = 'Get-XdrExposureManagementRecommendations' }
        @{ Name = 'an error with an empty inventory'; Payload = '{"error":{"code":"ServiceUnavailable"},"results":[],"numOfResults":0}'; Cmdlet = 'Get-XdrExposureManagementRecommendations' }
        @{ Name = 'an errors array with an empty inventory'; Payload = '{"errors":[{"code":"ServiceUnavailable"}],"results":[],"numOfResults":0}'; Cmdlet = 'Get-XdrExposureManagementRecommendations' }
        @{ Name = 'a string error with an empty inventory'; Payload = '{"error":"ServiceUnavailable","results":[],"numOfResults":0}'; Cmdlet = 'Get-XdrExposureManagementRecommendations' }
        @{ Name = 'a boolean error with an empty inventory'; Payload = '{"error":false,"results":[],"numOfResults":0}'; Cmdlet = 'Get-XdrExposureManagementRecommendations' }
        @{ Name = 'an error on a Change Events count read'; Payload = '{"error":{"code":"ServiceUnavailable"},"numOfResults":0}'; Cmdlet = 'Get-XdrVulnerabilityManagementChangeEvents' }
        @{ Name = 'an error on a strict count read'; Payload = '{"error":{"code":"ServiceUnavailable"},"numOfResults":0}'; Cmdlet = 'Get-XdrVulnerabilityManagementVulnerabilities' }
        @{ Name = 'a false success flag with an empty inventory'; Payload = '{"success":false,"results":[],"numOfResults":0}'; Cmdlet = 'Get-XdrExposureManagementRecommendations' }
    ) {
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest { ConvertFrom-Json -InputObject $Payload } -ModuleName XDRInternals

        $options = if ($Cmdlet -eq 'Get-XdrExposureManagementRecommendations') { @{} } else { @{ CountOnly = $true } }
        $failure = { & $Cmdlet @options -ErrorAction Stop } |
            Should -Throw -ExpectedMessage '*Invalid inventory response*page 1*' -PassThru
        ($failure | Out-String) | Should -Not -Match 'ServiceUnavailable'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'accepts and caches a valid empty inventory with <Name>' -ForEach @(
        @{ Name = 'a null error'; Payload = '{"error":null,"results":[],"numOfResults":0}' }
        @{ Name = 'an empty error string'; Payload = '{"error":"","results":[],"numOfResults":0}' }
        @{ Name = 'a whitespace error string'; Payload = '{"error":"  ","results":[],"numOfResults":0}' }
        @{ Name = 'an empty errors array'; Payload = '{"errors":[],"results":[],"numOfResults":0}' }
        @{ Name = 'an empty error object'; Payload = '{"error":{},"results":[],"numOfResults":0}' }
        @{ Name = 'an empty error hashtable'; Payload = $null }
    ) {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            if ($null -eq $Payload) { return @{ error = @{}; results = @(); numOfResults = 0 } }
            ConvertFrom-Json -InputObject $Payload
        }

        Get-XdrExposureManagementRecommendations -CountOnly -ErrorAction Stop | Should -Be 0
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        InModuleScope XDRInternals {
            $entry = Get-XdrCache -CacheKey XdrExposureManagementRecommendations
            $entry.Value.numOfResults | Should -Be 0
            $entry.Value.results.Count | Should -Be 0
        }
        Get-XdrExposureManagementRecommendations -CountOnly | Should -Be 0
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'rejects a <Name> total when rows are present without writing cache' -ForEach @(
        @{ Name = 'missing'; Response = @{ results = @(@{ id = 'fixture' }) } }
        @{ Name = 'null'; Response = @{ results = @(@{ id = 'fixture' }); numOfResults = $null } }
        @{ Name = 'negative'; Response = @{ results = @(@{ id = 'fixture' }); numOfResults = -1 } }
        @{ Name = 'fractional'; Response = @{ results = @(@{ id = 'fixture' }); numOfResults = 1.5 } }
        @{ Name = 'boolean'; Response = @{ results = @(@{ id = 'fixture' }); numOfResults = $true } }
    ) {
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest { [pscustomobject]$Response } -ModuleName XDRInternals

        { Get-XdrExposureManagementRecommendations -CountOnly -ErrorAction Stop } |
            Should -Throw -ExpectedMessage '*Invalid total count*page 1*'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'warns without caching when <Command> receives <Name> results before the target' -ForEach @(
        @{ Command = 'Get-XdrVulnerabilityManagementChangeEvents'; Name = 'empty'; Rows = @(); Options = @{} }
        @{ Command = 'Get-XdrVulnerabilityManagementBaseline'; Name = 'empty'; Rows = @(); Options = @{ Profiles = $true } }
        @{ Command = 'Get-XdrVulnerabilityManagementCertificates'; Name = 'empty'; Rows = @(); Options = @{} }
        @{ Command = 'Get-XdrVulnerabilityManagementExtensions'; Name = 'null'; Rows = $null; Options = @{} }
        @{ Command = 'Get-XdrExposureManagementRecommendations'; Name = 'null'; Rows = $null; Options = @{} }
        @{ Command = 'Get-XdrVulnerabilityManagementAdvisories'; Name = 'null'; Rows = $null; Options = @{} }
    ) {
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            [pscustomobject]@{ results = $Rows; numOfResults = 3 }
        }

        @(& $Command @Options -WarningVariable warnings) | Should -HaveCount 0
        $warnings | Should -HaveCount 1
        $warnings[0].Message | Should -Match 'empty page.*page 1.*0 of 3'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'warns without caching when the page limit leaves one row unread' {
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            [pscustomobject]@{ results = @(@{ id = ([uri]$Uri).Query }); numOfResults = 4 }
        }

        InModuleScope XDRInternals {
            $PSDefaultParameterValues = @{ 'Invoke-XdrPaginatedPortalRequest:MaxPages' = 3 }
            $rows = @(Get-XdrExposureManagementRecommendations -WarningVariable warnings)
            $rows.id | Should -Be @('?pageIndex=1', '?pageIndex=2', '?pageIndex=3')
            $warnings | Should -HaveCount 1
            $warnings[0].Message | Should -Match '3-page limit.*3 of 4'
            Get-XdrCache -CacheKey XdrExposureManagementRecommendations | Should -BeNullOrEmpty
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 3
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'caches a complete recommendations read on the last allowed request' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            [pscustomobject]@{ results = @(@{ id = ([uri]$Uri).Query }); numOfResults = 3 }
        }

        InModuleScope XDRInternals {
            $PSDefaultParameterValues = @{ 'Invoke-XdrPaginatedPortalRequest:MaxPages' = 3 }
            $rows = @(Get-XdrExposureManagementRecommendations -WarningVariable warnings)
            $rows.id | Should -Be @('?pageIndex=1', '?pageIndex=2', '?pageIndex=3')
            $warnings | Should -HaveCount 0
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 3
        InModuleScope XDRInternals {
            $entry = Get-XdrCache -CacheKey XdrExposureManagementRecommendations
            $entry.Value.numOfResults | Should -Be 3
            $entry.Value.results.Count | Should -Be 3
        }
        Get-XdrExposureManagementRecommendations -CountOnly | Should -Be 3
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 3
    }
}
