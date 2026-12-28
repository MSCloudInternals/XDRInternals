$helperPath = Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1'
. $helperPath

$reportCases = InModuleScope XDRInternals {
    Get-XdrReportCatalog | Where-Object { -not $_.Binary } | ForEach-Object {
        $query = @{}
        foreach ($key in $_.RequiredParameters) { $query[$key] = 'example.org' }
        @{ Name = $_.Name; Path = $_.Path; Method = $_.Method; Query = $query }
    }
}

Describe 'Discovered report catalog' -Tag 'Functions', 'Reports' {
    BeforeEach {
        InModuleScope XDRInternals { $script:headers = @{ 'x-tid' = '00000000-0000-0000-0000-000000000001' } }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod { [pscustomobject]@{ sample = 'report' } } -ModuleName XDRInternals
    }

    It 'requests <Name> using its discovered endpoint' -ForEach $reportCases {
        $expectedMethod = $Method
        (Get-XdrReport -Name $Name -Parameters $Query).sample | Should -Be 'report'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter {
            ([uri]$Uri).AbsolutePath -eq $Path -and $Method -eq $expectedMethod
        }
    }

    It 'loads one catalog per pipeline and keeps report selectors and cached results separate' {
        InModuleScope XDRInternals {
            $definitions = Get-XdrReportCatalog
            Mock Get-XdrReportCatalog { $definitions }
            $responses = @{}
            Mock Get-XdrCache { $responses[$CacheKey] }
            Mock Set-XdrCache {
                $responses[$CacheKey] = @{ NotValidAfter = (Get-Date).AddMinutes(30); Value = $Value }
            }
            Mock Invoke-RestMethod {
                [pscustomobject]@{ Provider = [System.Web.HttpUtility]::ParseQueryString(([uri]$Uri).Query)['dataProviders'] }
            }
            $reports = @(
                [pscustomobject]@{ Name = 'MonthlySecurity.SecureScore' }
                [pscustomobject]@{ Name = 'MonthlySecurity.Incidents' }
                [pscustomobject]@{ Name = 'monthlysecurity.securescore' }
            )
            $rows = @($reports | Get-XdrReport)
            ($rows.Provider -join ',') | Should -BeExactly 'SecureScore,Incidents,SecureScore'
            Should -Invoke Get-XdrReportCatalog -Exactly -Times 1
            Should -Invoke Invoke-RestMethod -Exactly -Times 2

            (Get-XdrReport -Name 'MonthlySecurity.Incidents').Provider | Should -BeExactly 'Incidents'
            Should -Invoke Get-XdrReportCatalog -Exactly -Times 2
            Should -Invoke Invoke-RestMethod -Exactly -Times 2
        }
    }

    It 'loads the catalog only on input and rejects unknown names before refreshing the connection' {
        InModuleScope XDRInternals {
            $definitions = Get-XdrReportCatalog
            Mock Get-XdrReportCatalog { $definitions }
            @() | Get-XdrReport
            Should -Invoke Get-XdrReportCatalog -Exactly -Times 0

            $valid = [pscustomobject]@{ Name = 'MonthlySecurity.SecureScore' }
            $missing = [pscustomobject]@{ Name = 'Missing' }
            { $valid, $missing | Get-XdrReport } | Should -Throw "*Unknown report 'Missing'*"
            Should -Invoke Get-XdrReportCatalog -Exactly -Times 1
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 1
        }
    }

    It 'rejects unknown report names and query parameters before connecting' {
        { Get-XdrReport -Name 'Missing' } | Should -Throw '*Unknown report*'
        { Get-XdrReport -Name 'Hunting.Quota' -Parameters @{ unexpected = 'value' } } | Should -Throw '*Unknown query*'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0
    }

    It 'discovers report definitions offline with name and family filters' {
        @(Get-XdrReportDefinition -Family 'Cloud').Count | Should -Be 44
        @(Get-XdrReportDefinition -Name @('Identity.*.Download', 'Missing') -Family 'Identity').Count | Should -Be 4
        @(Get-XdrReportDefinition -Name 'Missing').Count | Should -Be 0
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0
    }

    It 'keeps omitted, false, and true WCF activity requests distinct in the cache' {
        InModuleScope XDRInternals {
            $script:wcfReportCache = @{}
            Mock Get-XdrCache { $script:wcfReportCache[$CacheKey] }
            Mock Set-XdrCache {
                $script:wcfReportCache[$CacheKey] = @{ NotValidAfter = (Get-Date).AddMinutes(30); Value = $Value }
            }
            Mock Invoke-RestMethod {
                $query = [System.Web.HttpUtility]::ParseQueryString(([uri]$Uri).Query)
                [pscustomobject]@{ TopParentCategories = @([pscustomobject]@{
                    ActivityDeltaPercentage = 42
                    IsDeltaPercentageValid = $query['includeActivityChange'] -ceq 'true'
                }) }
            }

            $name = 'WebContentFiltering.TopParentCategories'
            $uriPrefix = 'https://security.microsoft.com/apiproxy/mtp/webThreatProtection/WebContentFiltering/Reports/TopParentCategories'
            (Get-XdrReport -Name $name).TopParentCategories.IsDeltaPercentageValid | Should -BeFalse
            (Get-XdrReport -Name $name -Parameters @{ includeActivityChange = $false }).TopParentCategories.IsDeltaPercentageValid | Should -BeFalse
            (Get-XdrReport -Name $name -Parameters @{ INCLUDEACTIVITYCHANGE = 'TRUE' }).TopParentCategories.IsDeltaPercentageValid | Should -BeTrue
            (Get-XdrReport -Name $name -Parameters @{ includeActivityChange = $true }).TopParentCategories.ActivityDeltaPercentage | Should -Be 42
            $null = Get-XdrReport -Name $name -Parameters @{ includeActivityChange = 'False' } -Force
            $null = Get-XdrReport -Name $name

            Should -Invoke Invoke-RestMethod -Exactly -Times 4 -ParameterFilter {
                $Method -eq 'Get' -and $Headers['X-ServiceType'] -eq 'MATP' -and -not $Body
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Uri -ceq "${uriPrefix}?lookBackInDays=30"
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 2 -ParameterFilter {
                $Uri -ceq "${uriPrefix}?includeActivityChange=false&lookBackInDays=30"
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Uri -ceq "${uriPrefix}?includeActivityChange=true&lookBackInDays=30"
            }
            Should -Invoke Clear-XdrCache -Exactly -Times 1
            $script:wcfReportCache = $null
        }
    }

    It 'rejects invalid WCF activity values before connecting' {
        $name = 'WebContentFiltering.TopParentCategories'
        foreach ($value in @(' true ', '1', 1, 'yes', '', $null, @('true', 'false'))) {
            { Get-XdrReport -Name $name -Parameters @{ includeActivityChange = $value } } | Should -Throw
        }
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'passes optional device group selectors through to <Route>' -ForEach @(
        @{ Route = 'CategoryReports' }
        @{ Route = 'DomainReports' }
        @{ Route = 'MachineList' }
    ) {
        $definition = Get-XdrReportDefinition -Name "WebContentFiltering.$Route"
        $definition.Query.ContainsKey('rbacGroupIds') | Should -BeTrue
        $definition.Query.rbacGroupIds | Should -BeNullOrEmpty
        $definition.Availability | Should -Be 'HistoricalRead'

        $uriPrefix = "https://security.microsoft.com$($definition.Path)?lookBackInDays=30"
        Mock Invoke-RestMethod { ,@() } -ModuleName XDRInternals
        foreach ($query in @(@{}, @{ rbacGroupIds = '' }, @{ rbacGroupIds = 17 }, @{ RBACGROUPIDS = '17,24' })) {
            $result = Get-XdrReport -Name $definition.Name -Parameters $query
            $result.GetType() | Should -Be ([object[]])
            $result.Count | Should -Be 0
        }
        foreach ($suffix in @('', '&rbacGroupIds=', '&rbacGroupIds=17', '&rbacGroupIds=17%2C24')) {
            $expectedUri = $uriPrefix + $suffix
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                $Uri -ceq $expectedUri -and $Method -eq 'Get' -and $Headers['X-ServiceType'] -eq 'MATP' -and -not $Body
            }
        }
    }

    It 'rejects malformed device group selectors and confines WCF options to their routes' {
        foreach ($value in @(' ', '-1', '17,', '17, 24', '7e2', '17%2C24', '17&other=24', $true, $null, @(17, 24))) {
            { Get-XdrReport -Name 'WebContentFiltering.MachineList' -Parameters @{ rbacGroupIds = $value } } | Should -Throw
        }
        foreach ($name in @('WebContentFiltering.TopParentCategories', 'WebContentFiltering.CategoryLookup', 'MonthlySecurity.WebContentFiltering')) {
            { Get-XdrReport -Name $name -Parameters @{ rbacGroupIds = '17' } } | Should -Throw '*Unknown query*'
        }
        foreach ($name in @('WebContentFiltering.CategoryReports', 'WebContentFiltering.DomainReports', 'WebContentFiltering.MachineList', 'WebContentFiltering.CategoryLookup')) {
            { Get-XdrReport -Name $name -Parameters @{ includeActivityChange = $true } } | Should -Throw '*Unknown query*'
        }
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'requests unfiltered and selected ASR rule states with separate cache entries' {
        InModuleScope XDRInternals {
            $script:asrReportCache = @{}
            Mock Get-XdrCache { $script:asrReportCache[$CacheKey] }
            Mock Set-XdrCache {
                $script:asrReportCache[$CacheKey] = @{ NotValidAfter = (Get-Date).AddMinutes(30); Value = $Value }
            }
            Mock Invoke-RestMethod {
                $query = ([uri]$Uri).Query
                [pscustomobject]@{ perRuleStatistics = if ($query) { @('selected') } else { @('default') } }
            }

            $name = 'AttackSurfaceReductionConfiguration.configurationstates'
            $ruleIds = '56a863a9-875e-4185-98a7-b882c64b5ce5,9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2'
            foreach ($selection in @(' 56a863a9-875e-4185-98a7-b882c64b5ce5 , 9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2 ', $ruleIds)) {
                (Get-XdrReport -Name $name).perRuleStatistics | Should -Be 'default'
                (Get-XdrReport -Name $name -Parameters @{ ASRRuleIds = $selection }).perRuleStatistics | Should -Be 'selected'
            }
            $path = '/apiproxy/mtp/tvm/analytics/asrconfiguration/configurationstates'
            $encodedSelection = 'asrRuleIds=' + [uri]::EscapeDataString($ruleIds)
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Get' -and $Headers['api-version'] -eq '2.0' -and $Uri -ceq "https://security.microsoft.com$path"
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Get' -and $Headers['api-version'] -eq '2.0' -and $Uri -ceq "https://security.microsoft.com${path}?$encodedSelection"
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 2
            $script:asrReportCache = $null
        }
    }

    It 'rejects <Case> before connecting or dispatching an ASR report' -ForEach @(
        @{ Case = 'an empty string'; RuleIds = '' }
        @{ Case = 'an empty GUID'; RuleIds = '00000000-0000-0000-0000-000000000000' }
        @{ Case = 'a malformed GUID'; RuleIds = 'not-a-guid' }
        @{ Case = 'a leading plus sign in a GUID'; RuleIds = '+6a863a9-875e-4185-98a7-b882c64b5ce5' }
        @{ Case = 'a hex prefix in the second GUID'; RuleIds = '56a863a9-875e-4185-98a7-b882c64b5ce5,56a863a9-0x5e-4185-98a7-b882c64b5ce5' }
        @{ Case = 'an invalid second GUID'; RuleIds = '56a863a9-875e-4185-98a7-b882c64b5ce5,wrong' }
        @{ Case = 'a trailing delimiter'; RuleIds = '56a863a9-875e-4185-98a7-b882c64b5ce5,' }
        @{ Case = 'an array'; RuleIds = @('56a863a9-875e-4185-98a7-b882c64b5ce5') }
        @{ Case = 'an injected query'; RuleIds = '56a863a9-875e-4185-98a7-b882c64b5ce5&other=true' }
    ) {
        { Get-XdrReport -Name 'AttackSurfaceReductionConfiguration.configurationstates' -Parameters @{ asrRuleIds = $RuleIds } } | Should -Throw
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'keeps ASR machine states query-free and rejects rule selection on that route' {
        $name = 'AttackSurfaceReductionConfiguration.MachineSecurityStates'
        { Get-XdrReport -Name $name -Parameters @{ asrRuleIds = '56a863a9-875e-4185-98a7-b882c64b5ce5' } } | Should -Throw '*Unknown query*'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0

        $null = Get-XdrReport -Name $name
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Method -eq 'Get' -and $Headers['api-version'] -eq '2.0' -and
            $Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/tvm/analytics/asrconfiguration/MachineSecurityStates'
        }
    }

    It 'encodes an explicit drilldown target without allowing query injection' {
        $null = Get-XdrReport -Name 'WebThreat.urls' -Parameters @{ id = 'example.org&unexpected=true' }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $Uri -like '*id=example.org%26unexpected%3Dtrue*'
        }
    }

    It 'rejects tenant and report discriminator overrides before connecting' -ForEach @(
        @{ Report = 'Email.MailLatencyData'; Override = @{ tenantid = '00000000-0000-0000-0000-000000000002' } }
        @{ Report = 'Email.TopMalware.Summary'; Override = @{ reportId = 'SpoofMailReport' } }
        @{ Report = 'Email.TopMalware.Summary'; Override = @{ dataSourceId = 'Other' } }
        @{ Report = 'Email.MailLatencyData'; Override = @{ Keys = @(); tenantid = '00000000-0000-0000-0000-000000000002' } }
        @{ Report = 'Email.TopMalware.Summary'; Override = @{ Keys = @(); reportId = 'SpoofMailReport' } }
        @{ Report = 'Cloud.public-catalog'; Override = @{ '$expand' = 'Other' } }
    ) {
        { Get-XdrReport -Name $Report -Parameters $Override } | Should -Throw
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0
    }

    It 'uses the captured TVM API version without modifying session headers' {
        $null = Get-XdrReport -Name 'AntivirusHealth.avsignature'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $Headers['api-version'] -eq '1.0'
        }
        InModuleScope XDRInternals { $script:headers.ContainsKey('api-version') | Should -BeFalse }
    }

    It 'uses the observed Data Insights search content type with a JSON body' {
        $null = Get-XdrReport -Name 'Email.AdminSubmissions.Detail'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $ContentType -eq 'multipart/form-data' -and ($Body | ConvertFrom-Json).QueryFilter.Filter.Value -eq 2
        }
    }

    It 'requests Cloud chart rows with the observed schema and numeric paging size' {
        $null = Get-XdrReport -Name 'Cloud.CoverageByPlan' -Top 25
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $Body -and ($Body | ConvertFrom-Json).schemaId -eq 'dashboardsAndReports_CoverageByPlan' -and
            ($Body | ConvertFrom-Json).paging.pageSize -eq 25 -and ($Body | ConvertFrom-Json).paging.pageSize -is [long] -and
            ($Body | ConvertFrom-Json).filters.Count -eq 0
        }
    }

    It 'uses the correct secure-score route and preserves Cloud metric dimensions' {
        $null = Get-XdrReport -Name 'Cloud.SecureScoreByWorkload'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter { ([uri]$Uri).AbsolutePath -eq '/apiproxy/mdc/views/secureScore/items' }
        $null = Get-XdrReport -Name 'Cloud.SecureScore.Compute.Trend' -FromDate '2026-09-01T00:00:00Z'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter {
            ([uri]$Uri).AbsolutePath -eq '/apiproxy/mdc/views/dashboards/overtimeData' -and $Body -and
            ($Body | ConvertFrom-Json).metricsProperties[0].requestOption -eq 'All' -and
            ($Body | ConvertFrom-Json).metricsProperties[0].dimensionsFilters[0].value -eq 'compute' -and
            $Body.Contains('"startDateTime":"2026-09-01T00:00:00.000Z"')
        }
    }

    It 'rejects missing required drilldown targets before connecting' {
        { Get-XdrReport -Name 'WebThreat.urls' } | Should -Throw '*id*required*'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0
    }

    It 'rejects invalid dates and invalid body or file combinations before connecting' {
        { Get-XdrReport -Name 'Hunting.Quota' -FromDate '2026-09-30' -ToDate '2026-09-01' } | Should -Throw '*FromDate*'
        { Get-XdrReport -Name 'Hunting.Quota' -Body @{} } | Should -Throw '*Body*'
        { Get-XdrReport -Name 'Hunting.Quota' -OutFile 'report.zip' } | Should -Throw '*OutFile*'
        { Get-XdrReport -Name 'Identity.Summary.Download' } | Should -Throw '*OutFile*'
        { Get-XdrReport -Name 'Identity.Summary.Download' -OutFile 'report.zip' -All } | Should -Throw '*OutFile*'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0
    }

    It 'substitutes dates, tenant, and numeric body tokens' {
        $null = Get-XdrReport -Name 'Email.MailLatencyData' -FromDate '2026-09-01T00:00:00Z' -ToDate '2026-09-02T00:00:00Z'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $Uri -like '*StartTime=2026-09-01T00%3A00%3A00.000Z*' -and $Uri -like '*tenantid=00000000-0000-0000-0000-000000000001*'
        }
        $null = Get-XdrReport -Name 'Hunting.UserHistory' -Top 10
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $Body -and ($Body | ConvertFrom-Json).maxResults -eq 10 -and ($Body | ConvertFrom-Json).maxResults -is [long]
        }
    }

    It 'rejects missing, extra and changed read body fields before connecting' -ForEach @(
        @{ Report = 'Hunting.QueryResources'; RequestBody = @{} }
        @{ Report = 'Email.DownloadableReports'; RequestBody = @{ operation = 'Create' } }
        @{ Report = 'Cloud.CoverageByPlan'; RequestBody = @{ schemaId = 'Different'; paging = @{ pageSize = 20 }; filters = @() } }
        @{ Report = 'Cloud.CoverageByPlan'; RequestBody = @{ schemaId = 'dashboardsAndReports_CoverageByPlan'; paging = @{ pageSize = 20001 }; filters = @() } }
    ) {
        { Get-XdrReport -Name $Report -Body $RequestBody } | Should -Throw '*Body must match*'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0
    }

    It 'accepts a proved numeric page-size override with fixed fields intact' {
        $body = @{ schemaId = 'dashboardsAndReports_CoverageByPlan'; paging = @{ pageSize = 42 }; filters = @() }
        $null = Get-XdrReport -Name 'Cloud.CoverageByPlan' -Body $body
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter { ($Body | ConvertFrom-Json).paging.pageSize -eq 42 }
    }

    It 'keeps default date request URIs stable within a cache interval' {
        Mock Get-Date { [datetime]'2026-09-30T12:17:23Z' } -ModuleName XDRInternals
        $null = Get-XdrReport -Name 'Hunting.Quota'
        $null = Get-XdrReport -Name 'Hunting.Quota'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2 -ParameterFilter {
            $Uri -like '*endTime=2026-09-30T12%3A00%3A00.000Z*'
        }
    }

    It 'marks on-demand Identity exports unavailable and blocks them before connection or staging' {
        $definition = Get-XdrReportDefinition -Name 'Identity.Summary.Download'
        $definition.Availability | Should -Be 'Unavailable'
        $definition.AvailabilityReason | Should -Match 'on demand'
        $destination = Join-Path $TestDrive 'report.zip'
        { Get-XdrReport -Name $definition.Name -OutFile $destination } | Should -Throw '*on-demand report generation*'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0
        @(Get-ChildItem $TestDrive -Force).Count | Should -Be 0
    }

}

Describe 'Shared report request handling' -Tag 'Functions', 'Reports' {
    BeforeEach {
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ 'x-tid' = '00000000-0000-0000-0000-000000000001' }
        }
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod { [pscustomobject]@{ value = @('sample') } } -ModuleName XDRInternals
    }

    It 'preserves report envelopes' {
        InModuleScope XDRInternals {
            $result = Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data'
            $result.value[0] | Should -Be 'sample'
        }
    }

    It 'rejects external endpoints before sending credentials' {
        InModuleScope XDRInternals {
            { Invoke-XdrReportRequest -Uri 'https://example.com/apiproxy/report/data' } | Should -Throw '*Defender portal*'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0
    }

    It 'preserves structured request errors' {
        Mock Invoke-RestMethod { throw 'Read failed' } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data' } | Should -Throw '*Read failed*'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }

    It 'returns valid cached data and refreshes expired or forced reads' {
        Mock Get-XdrCache { [pscustomobject]@{ NotValidAfter = (Get-Date).AddMinutes(10); Value = 'cached' } } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data' | Should -Be 'cached'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0
        InModuleScope XDRInternals { $null = Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data' -Force }
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 1
        Mock Get-XdrCache { [pscustomobject]@{ NotValidAfter = (Get-Date).AddMinutes(-1); Value = 'expired' } } -ModuleName XDRInternals
        InModuleScope XDRInternals { $null = Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data' }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2
    }

    It 'separates cache keys by query, method, body, pagination, and tenant' {
        InModuleScope XDRInternals {
            $script:reportCacheKeys = [System.Collections.Generic.List[string]]::new()
            Mock Set-XdrCache { $script:reportCacheKeys.Add($CacheKey) }
            $Uri = 'https://security.microsoft.com/apiproxy/report/data'
            $null = Invoke-XdrReportRequest -Uri $Uri
            $null = Invoke-XdrReportRequest -Uri "${Uri}?filter=other"
            $null = Invoke-XdrReportRequest -Uri $Uri -Method Post
            $null = Invoke-XdrReportRequest -Uri $Uri -Body '{"filter":"other"}'
            $null = Invoke-XdrReportRequest -Uri $Uri -All
            $script:headers['x-tid'] = '00000000-0000-0000-0000-000000000002'
            $null = Invoke-XdrReportRequest -Uri $Uri
            @($script:reportCacheKeys | Select-Object -Unique).Count | Should -Be 6
        }
    }

    It 'isolates authenticated sessions and scopes without invalidating on XSRF rotation' {
        InModuleScope XDRInternals {
            $script:reportCacheKeys = [System.Collections.Generic.List[string]]::new()
            Mock Set-XdrCache { $script:reportCacheKeys.Add($CacheKey) }
            $Uri = 'https://security.microsoft.com/apiproxy/report/data'
            $script:session.Cookies.Add([System.Net.Cookie]::new('sccauth', 'first-session', '/', 'security.microsoft.com'))
            $null = Invoke-XdrReportRequest -Uri $Uri
            $script:session.Cookies.Add([System.Net.Cookie]::new('sccauth', 'second-session', '/', 'security.microsoft.com'))
            $null = Invoke-XdrReportRequest -Uri $Uri
            $script:headers['m-native-scopes'] = '["scope-a"]'
            $null = Invoke-XdrReportRequest -Uri $Uri
            $script:headers['m-scopes'] = '["scope-b"]'
            $null = Invoke-XdrReportRequest -Uri $Uri
            $script:headers['X-XSRF-TOKEN'] = 'rotated-token'
            $null = Invoke-XdrReportRequest -Uri $Uri
            @($script:reportCacheKeys | Select-Object -Unique).Count | Should -Be 4
            $script:reportCacheKeys[3] | Should -Be $script:reportCacheKeys[4]
        }
    }

    It 'follows safe relative OData links while preserving envelopes' {
        Mock Invoke-RestMethod {
            if ($Uri -like '*skip=1') { [pscustomobject]@{ value = @('second') } } else {
                [pscustomobject]@{ value = @('first'); '@odata.nextLink' = '?$skip=1' }
            }
        } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $pages = @(Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data' -All)
            $pages.Count | Should -Be 2
            $pages[0].value[0] | Should -Be 'first'
            $pages[1].value[0] | Should -Be 'second'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2
    }

    It 'keeps an absolute continuation on the same exact path and bound query' {
        Mock Invoke-RestMethod {
            if (([uri]$Uri).Query -match 'skip') { [pscustomobject]@{ value = @('second'); '@odata.count' = 2 } }
            else { [pscustomobject]@{ value = @('first'); '@odata.count' = 2; '@odata.nextLink' = 'https://security.microsoft.com/apiproxy/report/data?filter=expected&$skip=1' } }
        } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $pages = @(Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data?filter=expected' -All)
            $pages.Count | Should -Be 2
            $pages[1].value[0] | Should -Be 'second'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2
    }

    It 'follows Device Control continuation headers without changing session headers' {
        Mock Invoke-RestMethod {
            if ($Headers['Continuation-Token']) { [pscustomobject]@{ currentPage = @('second'); morePagesAvailable = $false } } else {
                [pscustomobject]@{ currentPage = @('first'); morePagesAvailable = $true; pagingContext = 'next-page' }
            }
        } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            @(Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/mdepdevicecontrol/m365/devicecontrolservice/SummaryStatistics' -All).Count | Should -Be 2
            $script:headers.ContainsKey('Continuation-Token') | Should -BeFalse
        }
    }

    It 'rejects unsafe, repeated, or missing continuations without caching partial results' -ForEach @(
        @{ Response = @{ value = @('first'); '@odata.nextLink' = 'https://example.com/apiproxy/report/data' }; Error = '*unsafe*' }
        @{ Response = @{ value = @('first'); '@odata.nextLink' = 'https://security.microsoft.com/apiproxy/other/action' }; Error = '*unsafe*' }
        @{ Response = @{ value = @('first'); '@odata.nextLink' = '?tenantid=other' }; Error = '*bound query*' }
        @{ Response = @{ value = @('first'); '@odata.nextLink' = 'https://security.microsoft.com/apiproxy/report/data' }; Error = '*numeric offset*' }
        @{ Response = @{ morePagesAvailable = $true; pagingContext = '' }; Error = '*no continuation*' }
    ) {
        Mock Invoke-RestMethod { [pscustomobject]$Response } -ModuleName XDRInternals
        InModuleScope XDRInternals -Parameters @{ ExpectedError = $Error } {
            { Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data' -All } | Should -Throw $ExpectedError
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }

    It 'does not follow a continuation from a POST to a GET or another path' {
        Mock Invoke-RestMethod { [pscustomobject]@{ value = @('first'); '@odata.nextLink' = '?$skip=1' } } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data' -Method Post -Body '{}' -All } | Should -Throw '*unsafe*'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }

    It 'rejects an error envelope or an incomplete counted response without caching' -ForEach @(
        @{ Page = @{ value = @(); '@odata.count' = 0; error = @{ message = 'synthetic' } } }
        @{ Page = @{ value = @('first'); '@odata.count' = 2 } }
        @{ Page = @{ value = 'scalar'; '@odata.count' = 1 } }
        @{ Page = @{ value = @(); '@odata.count' = 0; '@odata.nextLink' = '?$skip=1' } }
        @{ Page = @{ value = @('last'); '@odata.count' = 1; '@odata.nextLink' = '?$skip=1' } }
        @{ Page = @{ '@odata.context' = 'context'; unrelated = @('first') } }
        @{ Page = @{ '@odata.nextLink' = '?$skip=1'; items = @('first') } }
        @{ Page = @{ '@odata.nextLink' = '?$skip=1'; value = @() } }
    ) {
        Mock Invoke-RestMethod { [pscustomobject]$Page } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data' -All } | Should -Throw
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }

    It 'accepts the native empty terminal link for a complete ASR detection page' {
        Mock Invoke-RestMethod { [pscustomobject]@{ '@odata.count' = 1; value = @('first'); '@odata.nextLink' = '' } } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $result = Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/mdepasrdetections/m365/reporting/asrinsights/AsrDetections' -All
            $result.value.Count | Should -Be 1
            $result.'@odata.nextLink' | Should -BeExactly ''
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'returns only a full-sized ASR first page and clears an unsupported relative marker without caching' {
        Mock Invoke-RestMethod { [pscustomobject]@{ '@odata.count' = 202; value = @(1..200); '@odata.nextLink' = 'relative-marker' } } -ModuleName XDRInternals
        Mock Write-Warning {} -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $result = Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/mdepasrdetections/m365/reporting/asrinsights/AsrDetections?$top=200'
            $result.value.Count | Should -Be 200
            $result.'@odata.count' | Should -Be 202
            $result.'@odata.nextLink' | Should -BeNullOrEmpty
        }
        Should -Invoke Write-Warning -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Message -notmatch 'relative-marker' }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'hard-stops ASR All on an unsupported relative marker without another dispatch or cache' {
        Mock Invoke-RestMethod { [pscustomobject]@{ '@odata.count' = 202; value = @(1..200); '@odata.nextLink' = 'relative-marker' } } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/mdepasrdetections/m365/reporting/asrinsights/AsrDetections?$top=200' -All } |
                Should -Throw '*unsafe continuation link*'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'does not use the ASR first-page exception for <Case>' -ForEach @(
        @{ Case = 'a short page'; Rows = 199; Total = 202; Link = 'relative-marker' }
        @{ Case = 'an inconsistent total'; Rows = 200; Total = 199; Link = 'relative-marker' }
        @{ Case = 'a malformed count'; Rows = 200; Total = '202'; Link = 'relative-marker' }
        @{ Case = 'a different absolute route'; Rows = 200; Total = 202; Link = '/apiproxy/other/action' }
        @{ Case = 'an absolute alternate origin'; Rows = 200; Total = 202; Link = 'https://example.test/report' }
        @{ Case = 'a relative alternate route with a query'; Rows = 200; Total = 202; Link = 'relative-marker?offset=200' }
        @{ Case = 'leading whitespace'; Rows = 200; Total = 202; Link = ' relative-marker' }
        @{ Case = 'trailing whitespace'; Rows = 200; Total = 202; Link = 'relative-marker ' }
        @{ Case = 'a leading parent segment'; Rows = 200; Total = 202; Link = '../relative-marker' }
        @{ Case = 'an embedded parent segment'; Rows = 200; Total = 202; Link = 'nested/../relative-marker' }
        @{ Case = 'a leading current-directory segment'; Rows = 200; Total = 202; Link = './relative-marker' }
        @{ Case = 'an encoded parent segment'; Rows = 200; Total = 202; Link = '%2e%2e/relative-marker' }
        @{ Case = 'an encoded slash'; Rows = 200; Total = 202; Link = 'opaque%2frelative-marker' }
        @{ Case = 'an empty path segment'; Rows = 200; Total = 202; Link = 'nested//relative-marker' }
    ) {
        Mock Invoke-RestMethod { [pscustomobject]@{ '@odata.count' = $Total; value = @(1..$Rows); '@odata.nextLink' = $Link } } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/mdepasrdetections/m365/reporting/asrinsights/AsrDetections?$top=200' } | Should -Throw
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects the same relative marker on every other report path' {
        Mock Invoke-RestMethod { [pscustomobject]@{ '@odata.count' = 202; value = @(1..200); '@odata.nextLink' = 'relative-marker' } } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data?$top=200' } | Should -Throw '*unsafe continuation link*'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects the ASR terminal sentinel when the count says more rows remain' {
        Mock Invoke-RestMethod { [pscustomobject]@{ '@odata.count' = 2; value = @('first'); '@odata.nextLink' = '' } } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/mdepasrdetections/m365/reporting/asrinsights/AsrDetections' -All } | Should -Throw '*incomplete counted collection*'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }

    It 'rejects markup in the body before storing a cache entry' {
        Mock Invoke-RestMethod { '<!DOCTYPE html><html><body>synthetic</body></html>' } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data' } | Should -Throw '*markup*'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }

    It 'rejects collection pages with a changing total' {
        Mock Invoke-RestMethod {
            if (([uri]$Uri).Query -match 'skip') { [pscustomobject]@{ '@odata.count' = 3; value = @('second') } }
            else { [pscustomobject]@{ '@odata.count' = 2; value = @('first'); '@odata.nextLink' = '?$skip=1' } }
        } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data' -All } | Should -Throw '*counted collection*'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }

    It 'rejects a counted continuation with <Cursor> before another dispatch or cache write' -ForEach @(
        @{ Cursor = '?$skip=0' }
        @{ Cursor = '?$skip=20' }
        @{ Cursor = '?$skip=X' }
        @{ Cursor = '?$Skip=1' }
        @{ Cursor = '?$skip=01' }
        @{ Cursor = '?$skiptoken=1' }
        @{ Cursor = '?$skip=1&$skip=1' }
    ) {
        Mock Invoke-RestMethod { [pscustomobject]@{ '@odata.count' = 2; value = @('first'); '@odata.nextLink' = $Cursor } } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data' -All } | Should -Throw '*continuation*'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'checks an explicit next offset even when the caller reads only the first page' {
        Mock Invoke-RestMethod { [pscustomobject]@{ '@odata.count' = 2; value = @('first'); '@odata.nextLink' = '?$skip=0' } } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data' } | Should -Throw '*numeric offset*'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects a Device Control terminal page with missing or scalar currentPage' -ForEach @(
        @{ Page = @{ morePagesAvailable = $false } }
        @{ Page = @{ morePagesAvailable = $false; currentPage = 'not an array' } }
    ) {
        Mock Invoke-RestMethod { [pscustomobject]$Page } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/mdepdevicecontrol/m365/devicecontrolservice/SummaryStatistics' } |
                Should -Throw '*Device Control page contents*'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'preserves a terminal Device Control page with the expected empty array' {
        Mock Invoke-RestMethod { [pscustomobject]@{ morePagesAvailable = $false; currentPage = @() } } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $response = Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/mdepdevicecontrol/m365/devicecontrolservice/SummaryStatistics'
            ($response.currentPage -is [array]) | Should -BeTrue
            $response.currentPage.Count | Should -Be 0
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'preserves a real HTTP-deserialized Firewall array with an extended PowerShell wrapper' {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $job = $null
        try {
            $loopback = 'http://127.0.0.1:' + $listener.LocalEndpoint.Port
            $job = Start-ThreadJob -ArgumentList $listener -ScriptBlock {
                param($server)
                $client = $server.AcceptTcpClientAsync().WaitAsync([TimeSpan]::FromSeconds(8)).GetAwaiter().GetResult()
                try {
                    $client.ReceiveTimeout = 4000
                    $stream = $client.GetStream()
                    $reader = [IO.StreamReader]::new($stream)
                    do { $line = $reader.ReadLine() } while ($line)
                    $json = '[{"eventDate":"2026-12-01","totalBlocks":5},{"eventDate":"2026-12-02","totalBlocks":1}]'
                    $header = "HTTP/1.1 200 OK`r`nContent-Type: application/json`r`nContent-Length: $($json.Length)`r`nConnection: close`r`n`r`n"
                    $packet = [Text.Encoding]::ASCII.GetBytes($header + $json)
                    $stream.Write($packet, 0, $packet.Length)
                } finally {
                    $client.Dispose()
                }
            }
            $unmocked = [powershell]::Create()
            try {
                $null = $unmocked.AddScript({ param($address) ,(Invoke-RestMethod -Uri $address -TimeoutSec 8) }).AddArgument($loopback)
                $wireOutput = $unmocked.Invoke()
                if ($unmocked.HadErrors -or $wireOutput.Count -ne 1) { throw 'The neutral loopback response was not read as one array.' }
                $wireArray = $wireOutput[0]
            } finally {
                $unmocked.Dispose()
            }
            InModuleScope XDRInternals -Parameters @{ WireArray = $wireArray } {
                $script:neutralFirewallResponse = [psobject]::AsPSObject($WireArray)
                try {
                    ($script:neutralFirewallResponse -is [array]) | Should -BeTrue
                    ($script:neutralFirewallResponse -is [pscustomobject]) | Should -BeTrue
                    Mock Invoke-RestMethod { ,$script:neutralFirewallResponse }
                    $response = Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/mdepfirewall/m365/firewallservice/firewallInbound/blockSummary'
                    ($response -is [array]) | Should -BeTrue
                    $response.Count | Should -Be 2
                } finally {
                    $script:neutralFirewallResponse = $null
                }
            }
            $null = Receive-Job -Job $job -Wait -ErrorAction Stop
        } finally {
            $listener.Stop()
            if ($job) { Remove-Job -Job $job -Force }
        }
    }

    It 'preserves a plain native firewall JSON array with no pagination metadata' {
        $stub = '[{"eventDate":"2026-12-01","totalBlocks":5,"cookTime":"2026-12-02"}]'
        Mock Invoke-RestMethod { ConvertFrom-Json -InputObject $stub -NoEnumerate } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $response = Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/mdepfirewall/m365/firewallservice/firewallInbound/blockSummary'
            ($response -is [array]) | Should -BeTrue
            $response.Count | Should -Be 1
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'stops an endless same-path GET continuation at the page ceiling' {
        Mock Invoke-RestMethod {
            $n = [System.Web.HttpUtility]::ParseQueryString(([uri]$Uri).Query)['$skip'] -as [int]
            [pscustomobject]@{ value = @('test'); '@odata.nextLink' = ('?$skip=' + ($n + 1)) }
        } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data' -All } | Should -Throw '*100-page*'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 100
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }

    It 'keeps a top-level array with <Items> items as an array' -ForEach @(
        @{ Items = 0 }
        @{ Items = 1 }
    ) {
        Mock Invoke-RestMethod { ,([object[]]@('row' | Select-Object -First $Items)) } -ModuleName XDRInternals
        InModuleScope XDRInternals -Parameters @{ Count = $Items } {
            $result = Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/report/data'
            ($result -is [array]) | Should -BeTrue
            $result.Length | Should -Be $Count
        }
    }

}

Describe 'Endpoint Device Control report' -Tag 'Functions', 'Endpoint' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            @([pscustomobject]@{
                    latestCookTime  = '2026-09-30T00:00:00Z'
                    actionTypeName  = 'DeviceControlRemovableStoragePolicyTriggered'
                    classStatistics = @([pscustomobject]@{
                            date        = '2026-09-29'
                            totalCount  = 5
                            classCounts = [pscustomobject]@{ RemovableMediaDevices = 5 }
                            actionType  = 'DeviceControlRemovableStoragePolicyTriggered'
                        })
                })
        } -ModuleName XDRInternals
    }

    It 'requests the captured default lookback and preserves response fields' {
        $result = @(Get-XdrEndpointDeviceControlReport)

        $result.Count | Should -Be 1
        $result[0].latestCookTime | Should -Be '2026-09-30T00:00:00Z'
        $result[0].actionTypeName | Should -Be 'DeviceControlRemovableStoragePolicyTriggered'
        $result[0].classStatistics[0].totalCount | Should -Be 5
        $result[0].classStatistics[0].classCounts.RemovableMediaDevices | Should -Be 5
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $Method -eq 'Get' -and $Uri -eq 'https://security.microsoft.com/apiproxy/mdepdevicecontrol/m365/devicecontrolservice/SummaryStatistics?lookbackInDays=180'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $CacheKey -like 'XdrReport:*' -and $TTLMinutes -eq 30
        }
    }

    It 'uses a separate request and cache for a different lookback' {
        $null = Get-XdrEndpointDeviceControlReport -LookbackInDays 30

        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $Uri -like '*SummaryStatistics?lookbackInDays=30'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $CacheKey -like 'XdrReport:*'
        }
    }

    It 'returns a valid cached report without making a request' {
        Mock Get-XdrCache {
            [pscustomobject]@{ NotValidAfter = (Get-Date).AddMinutes(10); Value = @([pscustomobject]@{ Count = 8 }) }
        } -ModuleName XDRInternals

        (Get-XdrEndpointDeviceControlReport).Count | Should -Be 8
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0
    }

    It 'bypasses a valid cache with Force' {
        Mock Get-XdrCache {
            [pscustomobject]@{ NotValidAfter = (Get-Date).AddMinutes(10); Value = 'cached' }
        } -ModuleName XDRInternals

        $null = Get-XdrEndpointDeviceControlReport -LookbackInDays 30 -Force

        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $CacheKey -like 'XdrReport:*'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1
    }

    It 'preserves request errors and does not cache failed responses' {
        Mock Invoke-RestMethod { throw 'Report unavailable' } -ModuleName XDRInternals

        { Get-XdrEndpointDeviceControlReport -ErrorAction Stop } | Should -Throw '*Report unavailable*'
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }

    It 'rejects lookbacks outside the supported range' {
        { Get-XdrEndpointDeviceControlReport -LookbackInDays 0 } | Should -Throw
        { Get-XdrEndpointDeviceControlReport -LookbackInDays 181 } | Should -Throw
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0
    }

    It 'retrieves <ReportType> without a lookback query' -ForEach @(
        @{ ReportType = 'Policies' }
        @{ ReportType = 'CookMark' }
    ) {
        $null = Get-XdrEndpointDeviceControlReport -ReportType $ReportType

        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $Uri -eq "https://security.microsoft.com/apiproxy/mdepdevicecontrol/m365/devicecontrolservice/$ReportType"
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -ParameterFilter {
            $CacheKey -like 'XdrReport:*' -and $TTLMinutes -eq 30
        }
    }

    It 'rejects an explicit lookback for a non-summary report before connecting' {
        { Get-XdrEndpointDeviceControlReport -ReportType Policies -LookbackInDays 30 } | Should -Throw '*applies only*'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0
    }

    It 'retrieves fresh data when the cache has expired' {
        Mock Get-XdrCache {
            [pscustomobject]@{ NotValidAfter = (Get-Date).AddMinutes(-1); Value = 'expired' }
        } -ModuleName XDRInternals

        $null = Get-XdrEndpointDeviceControlReport

        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1
    }

    It 'preserves an empty summary response' {
        Mock Invoke-RestMethod { , @() } -ModuleName XDRInternals

        $response = Get-XdrEndpointDeviceControlReport
        ($response -is [array]) | Should -BeTrue
        $response.Count | Should -Be 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1
    }
}