function Get-XdrReportCatalog {
    <#
    .SYNOPSIS
        Gets observed Defender portal report request definitions.

    .DESCRIPTION
        Defines read operations discovered from portal navigation, HAR captures, and nodoc.
        Query and body placeholders are resolved against the active session and requested dates.

    .EXAMPLE
        Get-XdrReportCatalog
        Lists the supported report request definitions.
    #>
    [CmdletBinding()]
    param ()

    $groups = @(
        @{ Family = 'DeviceControl'; Root = '/apiproxy/mdepdevicecontrol/m365/devicecontrolservice/'; Names = @('SummaryStatistics', 'Policies', 'CookMark', 'EventDetails', 'AhQuery') }
        @{ Family = 'DeviceHealth'; Root = '/apiproxy/mtp/mdepDnH/reports/machineHealth/'; Names = @('healthStatus', 'osPlatform', 'osVersion'); Query = @{ fromDate = '{FromDate}'; toDate = '{ToDate}'; alignToPeriod = 'true' } }
        @{ Family = 'AntivirusHealth'; Root = '/apiproxy/mtp/tvm/analytics/deviceHealth/'; Names = @('avsignature', 'avengine', 'avplatform', 'avscan', 'avmode') }
        @{ Family = 'VulnerableDevices'; Root = '/apiproxy/mtp/tvm/analytics/vulnerableDevicesReport/'; Names = @('severityLevel', 'exploitAvailability', 'vulnerabilityAge', 'operationSystem'); Query = @{ '$filter' = '(date ge {FromDate} and date le {ToDate})' } }
        @{ Family = 'AttackSurfaceReduction'; Root = '/apiproxy/mdepasrdetections/m365/reporting/asrinsights/'; Names = @('AsrDetections', 'AsrDetectionsTrend', 'TopFiles') }
        @{ Family = 'AttackSurfaceReductionConfiguration'; Root = '/apiproxy/mtp/tvm/analytics/asrconfiguration/'; Names = @('MachineSecurityStates', 'configurationstates') }
        @{ Family = 'WebThreat'; Root = '/apiproxy/mtp/webThreatProtection/webThreats/reports/'; Names = @('webThreatHealthStatus', 'webThreatSummary') }
        @{ Family = 'WebContentFiltering'; Root = '/apiproxy/mtp/webThreatProtection/WebContentFiltering/Reports/'; Names = @('TopParentCategories', 'CategoryReports', 'DomainReports', 'MachineList', 'CategoryLookup') }
        @{ Family = 'UnifiedSecurity'; Root = '/apiproxy/mtp/phoenixValueReflectionApi/'; Names = @('secure-score', 'saas-score', 'phishing-ransomware', 'devices', 'mdi/mpu', 'disrupt', 'disrupt/incidents', 'avblocks', 'webcontentfiltering', 'emails/blocked', 'summary', 'summary/trend', 'custom-detection', 'incidents/top', 'autoir', 'emails/zapped', 'optimize/coverage/threat', 'optimize/coverage/risk'); Query = @{ lookbackDays = '{LookbackInDays}' } }
    )
    foreach ($group in $groups) {
        foreach ($reportName in $group.Names) {
            $query = @{}
            if ($group.Query) {
                foreach ($key in $group.Query.Keys) { $query[$key] = $group.Query[$key] }
            }
            if ($group.Family -eq 'DeviceControl' -and $reportName -eq 'SummaryStatistics') { $query.lookbackInDays = '{LookbackInDays}' }
            if ($group.Family -eq 'DeviceControl' -and $reportName -in @('EventDetails', 'AhQuery')) {
                $query = @{ lookbackInDays = '{LookbackInDays}'; actionMode = $null; deviceClassName = $null; deviceId = $null; policies = $null }
            }
            if ($group.Family -eq 'WebThreat' -and $reportName -eq 'webThreatHealthStatus') { $query.lookBackInDays = '{LookbackInDays}' }
            if ($group.Family -eq 'WebContentFiltering' -and $reportName -ne 'CategoryLookup') {
                $query.lookBackInDays = '{LookbackInDays}'
                if ($reportName -eq 'TopParentCategories') { $query.includeActivityChange = $null } else {
                    $query.rbacGroupIds = $null
                    if ($reportName -ne 'MachineList') { $query.parentCategory = $null; $query.activityType = $null }
                }
            }
            if ($reportName -in @('AsrDetections', 'AsrDetectionsTrend')) { $query['$filter'] = 'eventTime ge {FromDate} and eventTime le {ToDate}' }
            if ($reportName -eq 'AsrDetections') { $query['$orderby'] = 'eventTime desc'; $query['$top'] = '{Top}' }
            if ($reportName -eq 'TopFiles') { $query['$top'] = '{Top}' }
            if ($reportName -eq 'configurationstates') { $query.asrRuleIds = $null }
            $method = 'Get'
            $body = $null
            if ($reportName -eq 'CategoryLookup') { $method = 'Post'; $body = @{ Url = 'https://www.microsoft.com' } }
            [pscustomobject]@{ Name = "$($group.Family).$($reportName.Replace('/', '.'))"; Family = $group.Family; Method = $method; Path = $group.Root + $reportName; Query = $query; Body = $body; Source = 'HAR' }
        }
    }
    foreach ($direction in @('firewallInbound', 'firewallOutbound', 'firewallBlockedApp')) {
        $names = if ($direction -eq 'firewallBlockedApp') { @('blockSummary', 'topBlockedAppProcesses', 'topBlockedAppComputers', 'blockedAppProfileConnection') } else { @('blockSummary', 'topLocalPorts', 'topProcesses', 'topComputers', 'topRemoteIPsToComputers', 'topRemoteIPsToConnections') }
        foreach ($reportName in $names) {
            [pscustomobject]@{ Name = "Firewall.$direction.$reportName"; Family = 'Firewall'; Method = 'Get'; Path = "/apiproxy/mdepfirewall/m365/firewallservice/$direction/$reportName"; Query = @{}; Body = $null; Source = 'HAR' }
            if ($reportName -ne 'blockedAppProfileConnection') {
                [pscustomobject]@{ Name = "Firewall.$direction.${reportName}AhQuery"; Family = 'Firewall'; Method = 'Get'; Path = "/apiproxy/mdepfirewall/m365/firewallservice/$direction/${reportName}AhQuery"; Query = @{}; Body = $null; Source = 'HAR' }
            }
        }
    }
    foreach ($reportName in @('allDomains', 'urls', 'exposedMachines')) {
        $query = @{ lookBackInDays = '{LookbackInDays}'; webThreatCategory = 'Any'; status = '0'; severity = '0' }
        $requiredParameters = @()
        if ($reportName -ne 'allDomains') {
            $query.id = $null
            $query.fullList = 'false'
            $requiredParameters = @('id')
        }
        [pscustomobject]@{ Name = "WebThreat.$reportName"; Family = 'WebThreat'; Method = 'Get'; Path = "/apiproxy/mtp/webThreatProtection/webThreats/domains/$reportName/"; Query = $query; Body = $null; RequiredParameters = $requiredParameters; Source = 'HAR client' }
    }
    foreach ($provider in @('SecureScore', 'DeviceInventory', 'WebContentFiltering', 'Incidents')) {
        [pscustomobject]@{ Name = "MonthlySecurity.$provider"; Family = 'MonthlySecurity'; Method = 'Get'; Path = '/apiproxy/mtp/valueReport/mdb/securityreport/test/providers/fetch'; Query = @{ dataProviders = $provider; lookBackDays = '{LookbackInDays}' }; Body = $null; Source = 'HAR' }
    }
    [pscustomobject]@{ Name = 'Hunting.Quota'; Family = 'Hunting'; Method = 'Get'; Path = '/apiproxy/hunting/huntingService/reports/quota'; Query = @{ aggregationType = 'Average'; startTime = '{FromDate}'; endTime = '{ToDate}' }; Body = $null; Source = 'HAR' }
    [pscustomobject]@{ Name = 'Hunting.QueryResources'; Family = 'Hunting'; Method = 'Post'; Path = '/apiproxy/hunting/huntingService/reports'; Query = @{}; Body = @{ startTime = '{FromDate}'; endTime = '{ToDate}' }; Source = 'HAR' }

    $emailReports = @(
        @{ Id = 'TPSAggregateReportATP'; Summary = 'AggTPSReportData'; Body = @{ DetectionFilter = @('ATP', 'EOP'); PolicyType = @('AntiMalwarePolicy', 'SafeAttachmentPolicy', 'AntiPhishPolicy', 'HostedContentFilterPolicy', 'ExchangeTransportRule', 'Unknown'); EventType = @('File Detonation', 'Anti-malware Engine', 'URL Detonation Malware', 'File Reputation', 'FileHashList', 'URLList Malware', 'Url Reputation Malware', 'Campaign Malware', 'URLList', 'Advanced phish filter', 'General phish filter', 'Anti-spoof: Intra-org', 'Anti-spoof: external domain', 'Brand Impersonation', 'Dmarc', 'Mixed analysis detection', 'FileHashList Phish', 'Fingerprint matching', 'Url Reputation', 'URL Detonation Phish', 'User Impersonation', 'Domain Impersonation', 'Mailbox intelligence impersonation', 'File Detonation Phish', 'File Reputation Phish', 'Campaign Phish', 'LLM content analysis', 'Prompt Injection Protection', 'URL Malicious Reputation - Spam', 'Advanced Filter - Spam', 'General Filter - Spam', 'Mixed Analysis Detection - Spam', 'Fingerprint Matching - Spam', 'Domain Reputation - Spam', 'IPList', 'Bulk', 'Mail bombing', 'MalwareEngine - Content Malware', 'FileDetonation - Content Malware', 'FileReputation - Content Malware') } }
        @{ Id = 'ZapReport'; Summary = 'AggZapReport'; Detail = 'DetailZapReport'; Body = @{ EventType = @('NotSpamZAP', 'SpamZAP', 'PhishZAP', 'MalwareZAP') } }
        @{ Id = 'URLProtectionActionReport'; Summary = 'AggSafeLinksReport'; Detail = 'DetailSafeLinksReport'; Body = @{ Action = @('Blocked', 'TenantBlocked', 'ClickedEvenBlocked', 'TenantBlockedAndClickedThrough', 'ClickedDuringScan', 'Scanning'); DisplayBy = 'Action'; App = @('Email Client', 'OfficeDocs', 'Teams', 'Copilot'); EvalValue = @('Default') } }
        @{ Id = 'TopMalware'; Summary = 'MailTrafficSummaryReport'; Detail = 'MailTrafficSummaryReport'; Body = @{ Category = 'TopMalware' } }
        @{ Id = 'SpoofMailReport'; Summary = 'SpoofMailCompAuthReport'; Detail = 'SpoofMailReport'; Body = @{ EventType = 'SpoofMailCompAuthResult'; Action = @('pass', 'fail', 'softpass', 'none', 'other'); SpoofType = @('Internal', 'External') } }
        @{ Id = 'CompromisedUsers'; Summary = 'AggCompromiseReport'; Detail = 'CompromiseReportDetailData'; Body = @{ Action = @('Restricted', 'Suspicious') } }
    )
    foreach ($report in $emailReports) {
        [pscustomobject]@{ Name = "Email.$($report.Id).Definition"; Family = 'Email'; Method = 'Get'; Path = '/api/Report/GetReportDefinition/'; Query = @{ reportId = $report.Id }; Body = $null; Source = 'Browser' }
        foreach ($view in @('Summary', 'Detail')) {
            if (-not $report[$view]) { continue }
            $body = @{ StartDate = '{FromDate}'; EndDate = '{ToDate}' }
            if (-not ($report.Id -eq 'SpoofMailReport' -and $view -eq 'Detail')) {
                foreach ($key in $report.Body.Keys) { $body[$key] = $report.Body[$key] }
            }
            if ($view -eq 'Detail' -and $report.Id -in @('URLProtectionActionReport', 'CompromisedUsers')) { $body.UserTag = @('') }
            [pscustomobject]@{ Name = "Email.$($report.Id).$view"; Family = 'Email'; Method = 'Post'; Path = "/api/Report/GetReport${view}Data/"; Query = @{ reportId = $report.Id; dataSourceId = $report[$view] }; Body = $body; Source = 'Browser' }
        }
    }
    foreach ($endpoint in @('MailLatencyData', 'MailLatencyDataExtension')) {
        $filter = "MailLatencyMessageView eq 'AllMessages'"
        if ($endpoint -eq 'MailLatencyData') { $filter += " and MailLatencyStatisticsName eq 'P50'" }
        [pscustomobject]@{ Name = "Email.$endpoint"; Family = 'Email'; Method = 'Get'; Path = "/apiproxy/di/Find/$endpoint"; Query = @{ tenantid = '{TenantId}'; StartTime = '{FromDate}'; EndTime = '{ToDate}'; PageSize = '{Top}'; Filter = $filter }; Body = $null; Source = 'Browser' }
    }
    foreach ($category in @('TopMailSender', 'TopMailRecipient')) {
        [pscustomobject]@{ Name = "Email.$category"; Family = 'Email'; Method = 'Get'; Path = '/apiproxy/di/Find/MailTopTrafficReport'; Query = @{ tenantid = '{TenantId}'; startTime = '{FromDate}'; endTime = '{ToDate}'; filter = "Category eq '$category' and TagIds eq 'All'" }; Body = $null; Source = 'Browser' }
    }
    foreach ($channel in @('User', 'Admin')) {
        $channelFilter = if ($channel -eq 'User') { @{ Name = 'Channel'; Op = 'any'; Value = '1,4,5,6'; ValueType = 'int32' } } else { @{ Name = 'Channel'; Op = 'eq'; Value = 2; ValueType = 'int32' } }
        $query = @{ tenantid = '{TenantId}'; StartTime = '{FromDate}'; EndTime = '{ToDate}' }
        [pscustomobject]@{ Name = "Email.${channel}Submissions.Detail"; Family = 'Email'; Method = 'Post'; Path = '/apiproxy/di/Search/SubmissionDIESData'; Query = $query; Body = @{ WaterMark = ''; PageSize = 100; QueryFilter = @{ Filter = $channelFilter } }; Source = 'Browser' }
        $pivot = if ($channel -eq 'User') { 'SubmissionCategory' } else { 'SubmissionStatus' }
        [pscustomobject]@{ Name = "Email.${channel}Submissions.Summary"; Family = 'Email'; Method = 'Post'; Path = '/apiproxy/di/Search/SubmissionDIESDataAggregation'; Query = $query; Body = @{ WaterMark = $null; PageSize = 100; QueryFilter = @{ Filter = @{ Name = ''; ValueType = 'string'; Value = ''; Op = 'and' }; Expressions = @(@{ Filter = $channelFilter }, @{ Filter = @{ Name = 'Interval'; Op = 'eq'; Value = '4'; ValueType = 'string' } }, @{ Filter = @{ Name = 'PivotBy'; Op = 'eq'; Value = $pivot; ValueType = 'string' } }) } }; Source = 'Browser' }
    }
    [pscustomobject]@{ Name = 'CloudApps.ExportedReports.Metadata'; Family = 'CloudApps'; Method = 'Get'; Path = '/apiproxy/mcas/cas/api/v1/custom_reports/metadata/'; Query = @{}; Body = $null; Source = 'Browser' }
    [pscustomobject]@{ Name = 'CloudApps.ExportedReports'; Family = 'CloudApps'; Method = 'Post'; Path = '/apiproxy/mcas/cas/api/v1/custom_reports/'; Query = @{}; Body = @{ skip = 0; limit = 20; filters = @{}; performAsyncTotal = $false; sortDirection = 'desc'; sortField = 'created' }; Source = 'Browser' }
    foreach ($catalog in @('public-catalog', 'executive-catalog', 'personal-catalog')) {
        [pscustomobject]@{ Name = "Cloud.$catalog"; Family = 'Cloud'; Method = 'Get'; Path = "/apiproxy/mdc/dashboards/$catalog/rule-collections"; Query = @{ '$expand' = 'Rules'; '$filter' = $null }; Body = $null; Source = 'Browser' }
    }
    foreach ($report in @(
        @{ Name = 'CnappExecutiveSummary'; Identifier = '901899bd-08ca-4484-bb87-4bb9e98dfc74' }
        @{ Name = 'CloudPosture'; Identifier = '8cd8e724-0a8a-4118-86d2-76bb63db0f78' }
    )) {
        [pscustomobject]@{ Name = "Cloud.$($report.Name).Definition"; Family = 'Cloud'; Method = 'Get'; Path = '/apiproxy/mdc/dashboards/public-catalog/rule-collections'; Query = @{ '$filter' = "Identifier Eq $($report.Identifier)"; '$expand' = 'Rules' }; Body = $null; Source = 'Browser' }
    }
    [pscustomobject]@{ Name = 'Cloud.Coverage.Schema'; Family = 'Cloud'; Method = 'Post'; Path = '/apiproxy/mdc/views/dashboards/schema'; Query = @{ c = 'en-us'; v = '1.0.3236.0' }; Body = @{ schemaId = 'dashboardsAndReports_CoverageByPlan' }; Source = 'Browser' }
    foreach ($chart in @('AlertsData', 'CoverageByWorkload', 'CoverageByPlan', 'RegulatoryCompliance', 'RemediationEffort', 'TopCloudCVEs', 'TopCloudRecommendations', 'TopRecommendationsByCriticality', 'AssetCountByCriticality', 'AssetCountByCloudProvider', 'RecommendationCountByCloudProvider', 'AssetCountByCloudWorkload', 'RecommendationCountByCategory', 'RecommendationCountByWorkload', 'CloudVulnerabilitiesRecommendationCountByFixAvailable', 'CloudCvesInsights')) {
        $path = if ($chart -eq 'TopCloudCVEs') { '/apiproxy/mdc/views/vulnerabilities/topCloudCVEsItems' } else { '/apiproxy/mdc/views/dashboards/items' }
        [pscustomobject]@{ Name = "Cloud.$chart"; Family = 'Cloud'; Method = 'Post'; Path = $path; Query = @{ c = 'en-us'; v = '1.0.3236.0' }; Body = @{ schemaId = "dashboardsAndReports_$chart"; paging = @{ pageSize = '{Top}' }; filters = @() }; Source = 'Browser client' }
    }
    foreach ($dimension in @('Workload', 'Scope')) {
        [pscustomobject]@{ Name = "Cloud.SecureScoreBy$dimension"; Family = 'Cloud'; Method = 'Post'; Path = '/apiproxy/mdc/views/secureScore/items'; Query = @{ c = 'en-us'; v = '1.0.3236.0' }; Body = @{ schemaId = "CloudInitiative_SecureScoreBy$dimension"; schemaParameters = @{ startDate = '{FromDate}' }; paging = @{ pageSize = '{Top}' }; filters = @() }; Source = 'Browser client' }
    }
    [pscustomobject]@{ Name = 'Cloud.DcspmCoverageByScope'; Family = 'Cloud'; Method = 'Post'; Path = '/apiproxy/mdc/views/dashboards/metrics'; Query = @{ c = 'en-us'; v = '1.0.3236.0' }; Body = @{ schemaId = 'dashboardsAndReports_DcspmCoverageByScope'; aggregatedColumns = @(@{ id = 'CriticalAssetsCount' }, @{ id = 'DcspmEnabledCount' }, @{ id = 'DcspmNotEnabledCount' }, @{ id = 'IsPartiallyCoveredCount' }); filters = @() }; Source = 'Browser client' }
    foreach ($metric in @(
        @{ Name = 'SecureScore.Trend'; Id = 'bfe1ef21-4a0f-4403-8c3b-974634756076'; Filters = @(@{ id = 'Workload'; operator = 'Equals'; value = 'All' }, @{ id = 'AssessmentCategory'; operator = 'Equals'; value = 'All' }) }
        @{ Name = 'SecureScore.Category.Secrets.Trend'; Id = 'bfe1ef21-4a0f-4403-8c3b-974634756076'; Filters = @(@{ id = 'Workload'; operator = 'Equals'; value = 'All' }, @{ id = 'AssessmentCategory'; operator = 'Equals'; value = 'Secrets' }) }
        @{ Name = 'SecureScore.Category.Vulnerabilities.Trend'; Id = 'bfe1ef21-4a0f-4403-8c3b-974634756076'; Filters = @(@{ id = 'Workload'; operator = 'Equals'; value = 'All' }, @{ id = 'AssessmentCategory'; operator = 'Equals'; value = 'Vulnerabilities' }) }
        @{ Name = 'SecureScore.Category.Misconfigurations.Trend'; Id = 'bfe1ef21-4a0f-4403-8c3b-974634756076'; Filters = @(@{ id = 'Workload'; operator = 'Equals'; value = 'All' }, @{ id = 'AssessmentCategory'; operator = 'Equals'; value = 'Misconfigurations' }) }
        @{ Name = 'Alerts.Trend'; Id = 'b88fc1ae-7689-4f0e-bf5a-cee3b682cbbf'; Filters = @() }
        @{ Name = 'Coverage.Trend'; Id = 'b91982bd-5197-4fb7-bcd0-52c3a3ccd361'; Filters = @() }
        @{ Name = 'Recommendations.Trend'; Id = '28eed83f-c704-4729-992b-305f089932b6'; Filters = @(@{ id = 'category'; operator = 'Equals'; value = 'All' }) }
        @{ Name = 'RecommendationsByCategory.Trend'; Id = '371a0598-b0dd-4b40-8dd0-de3896d56802'; Filters = @(@{ id = 'category'; operator = 'NotEquals'; value = 'All' }, @{ id = 'riskLevel'; operator = 'Equals'; value = 'All' }) }
        @{ Name = 'Vulnerabilities.Trend'; Id = '02b6c709-62b7-47af-9a65-786f53eae965'; Filters = @(@{ id = 'severity'; operator = 'NotEquals'; value = @(0) }) }
    )) {
        [pscustomobject]@{ Name = "Cloud.$($metric.Name)"; Family = 'Cloud'; Method = 'Post'; Path = '/apiproxy/mdc/views/dashboards/overtimeData'; Query = @{ c = 'en-us'; v = '1.0.3236.0' }; Body = @{ startDateTime = '{FromDate}'; metricsProperties = @(@{ metricId = $metric.Id; metricName = $metric.Id; requestOption = 'All'; dimensionsFilters = $metric.Filters }) }; Source = 'Browser client' }
    }
    foreach ($workload in @(
        @{ Name = 'ByWorkload'; Value = 'All'; Operator = 'NotEquals' }
        @{ Name = 'Compute'; Value = 'compute'; Operator = 'Equals' }
        @{ Name = 'Data'; Value = 'data'; Operator = 'Equals' }
        @{ Name = 'Containers'; Value = 'container'; Operator = 'Equals' }
        @{ Name = 'AI'; Value = 'AI'; Operator = 'Equals' }
        @{ Name = 'API'; Value = 'api'; Operator = 'Equals' }
        @{ Name = 'DevOps'; Value = 'devops'; Operator = 'Equals' }
        @{ Name = 'Identity'; Value = 'identity'; Operator = 'Equals' }
        @{ Name = 'Secrets'; Value = 'secret'; Operator = 'Equals' }
        @{ Name = 'Network'; Value = 'network'; Operator = 'Equals' }
    )) {
        $metricId = 'bfe1ef21-4a0f-4403-8c3b-974634756076'
        [pscustomobject]@{ Name = "Cloud.SecureScore.$($workload.Name).Trend"; Family = 'Cloud'; Method = 'Post'; Path = '/apiproxy/mdc/views/dashboards/overtimeData'; Query = @{ c = 'en-us'; v = '1.0.3236.0' }; Body = @{ startDateTime = '{FromDate}'; metricsProperties = @(@{ metricId = $metricId; metricName = $metricId; requestOption = 'All'; dimensionsFilters = @(@{ id = 'Workload'; operator = $workload.Operator; value = $workload.Value }, @{ id = 'AssessmentCategory'; operator = 'Equals'; value = 'All' }) }) }; Source = 'Browser client' }
    }
    foreach ($reportType in @('PasswordHygiene', 'PasswordPolicies', 'ExposedPasswords', 'LeakedCredentials')) {
        [pscustomobject]@{ Name = "Identity.$reportType.Definition"; Family = 'Identity'; Method = 'Get'; Path = "/apiproxy/mdi/identity/userapiservice/pdProtection/reportDefinitions/$reportType"; Query = @{}; Body = $null; Source = 'nodoc' }
        if ($reportType -in @('PasswordHygiene', 'PasswordPolicies')) {
            [pscustomobject]@{ Name = "Identity.$reportType"; Family = 'Identity'; Method = 'Get'; Path = "/apiproxy/mdi/identity/userapiservice/pdProtection/mdaReports/$reportType"; Query = @{}; Body = $null; Source = 'nodoc' }
        }
    }
    foreach ($view in @('Summary', 'Detail')) {
        [pscustomobject]@{ Name = "Email.MailFlowStatusReport.$view"; Family = 'Email'; Method = 'Post'; Path = "/api/ReportV2/GetReport${view}Data/"; Query = @{ reportId = 'MailFlowStatusReport'; dataSourceId = "MailFlowStatus$view" }; Body = @{ Direction = @('Inbound', 'Outbound', 'IntraOrg'); EventType = @('GoodMail', 'EmailMalware', 'SpamDetections', 'EdgeBlockSpam', 'TransportRules', 'EmailPhish', 'DLP'); StartDate = '{FromDate}'; EndDate = '{ToDate}' }; Source = 'Browser' }
    }
    [pscustomobject]@{ Name = 'Email.DownloadableReports'; Family = 'Email'; Method = 'Post'; Path = '/api/historicalsearch/GetList'; Query = @{}; Body = $null; Source = 'Browser' }
    [pscustomobject]@{ Name = 'Email.ReportSchedules'; Family = 'Email'; Method = 'Post'; Path = '/api/reportschedule/GetList'; Query = @{}; Body = $null; Source = 'Browser' }
    [pscustomobject]@{ Name = 'Hunting.UserHistory'; Family = 'Hunting'; Method = 'Post'; Path = '/apiproxy/mtp/huntingService/reports/userHistory'; Query = @{}; Body = @{ startTime = '{FromDate}'; maxResults = '{Top}' }; Source = 'Existing cmdlet' }
    foreach ($chart in @('NRT/RepeatOffender', 'NRT/TrainingCompletion', 'TrainingEfficacy', 'UserCoverage')) {
        [pscustomobject]@{ Name = "AttackSimulation.$($chart.Replace('/', '.'))"; Family = 'AttackSimulation'; Method = 'Get'; Path = "/apiproxy/astgws/AttackSimulator/api/v1/AdvanceReporting/chart/$chart"; Query = @{}; Body = $null; Source = 'nodoc' }
    }
    [pscustomobject]@{ Name = 'CloudApps.DiscoverySnapshotReports'; Family = 'CloudApps'; Method = 'Post'; Path = '/apiproxy/mcas/cas/api/v1/discovery/snapshot_reports/'; Query = @{}; Body = @{ skip = 0; limit = 20; filters = @{} }; Source = 'nodoc' }
    foreach ($reportType in @('Summary', 'SensitiveGroupMembershipChanges', 'LdapCleartextPasswords', 'LateralMovementPaths')) {
        $query = @{ startTime = '{FromDate}'; endTime = '{ToDate}'; isV2 = 'false' }
        [pscustomobject]@{ Name = "Identity.$reportType.Validate"; Family = 'Identity'; Method = 'Get'; Path = "/apiproxy/aatp/api/reports/$reportType/validate"; Query = $query.Clone(); Body = $null; Source = 'Browser client' }
        $query.localeId = 'en'; $query.utcOffset = '0'
        [pscustomobject]@{ Name = "Identity.$reportType.Download"; Family = 'Identity'; Method = 'Get'; Path = "/apiproxy/aatp/api/reports/$reportType"; Query = $query; Body = $null; Binary = $true; ValidationPath = "/apiproxy/aatp/api/reports/$reportType/validate"; Source = 'Browser client' }
    }
    [pscustomobject]@{ Name = 'EndpointLicense.SkuUsage'; Family = 'EndpointLicense'; Method = 'Get'; Path = '/apiproxy/mtp/k8sMachineApi/ine/machineapiservice/machines/skuReport'; Query = @{}; Body = $null; Source = 'Existing cmdlet' }
}

function Get-XdrReportQueryOverrideKey {
    <#
    .SYNOPSIS
        Lists the caller-adjustable query fields in a Defender report definition.

    .DESCRIPTION
        Keeps fixed operation discriminators and the authenticated tenant bound to the definition.

    .PARAMETER Definition
        The selected report definition.

    .EXAMPLE
        Get-XdrReportQueryOverrideKey -Definition (Get-XdrReportDefinition -Name 'DeviceHealth.healthStatus')
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [pscustomobject]$Definition
    )

    foreach ($key in $Definition.Query.Keys) {
        $value = $Definition.Query[$key]
        if (($null -eq $value -and $key -cin @('id', 'parentCategory', 'activityType', 'actionMode', 'deviceClassName', 'deviceId', 'policies')) -or
            ($Definition.Name -ceq 'AttackSurfaceReductionConfiguration.configurationstates' -and $key -ceq 'asrRuleIds' -and $null -eq $value) -or
            ($Definition.Name -ceq 'WebContentFiltering.TopParentCategories' -and $key -ceq 'includeActivityChange' -and $null -eq $value) -or
            ($Definition.Family -ceq 'WebContentFiltering' -and $key -ceq 'rbacGroupIds' -and $null -eq $value) -or
            $value -cmatch '\A\{(?:FromDate|ToDate|LookbackInDays|Top)\}\z' -or
            ($Definition.Family -eq 'Identity' -and $key -ceq 'isV2')) {
            [string]$key
        }
    }
}

function Test-XdrReportRequestBody {
    <#
    .SYNOPSIS
        Tests whether a supplied request body matches a cataloged report read.

    .DESCRIPTION
        Preserves exact keys and fixed discriminator values. Supports typed date, page,
        and documented watermark overrides in the positions reserved by the template.

    .PARAMETER Template
        Catalog body template or a nested template value.

    .PARAMETER Value
        Caller-supplied body or nested value.

    .PARAMETER Field
        Name of the template field being compared.

    .EXAMPLE
        Test-XdrReportRequestBody -Template $definition.Body -Value $Body
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [AllowNull()]$Template,
        [AllowNull()]$Value,
        [string]$Field
    )

    if ($Template -is [System.Collections.IDictionary]) {
        if ($Value -isnot [System.Collections.IDictionary] -or $Value.psbase.Count -ne $Template.psbase.Count) { return $false }
        $keys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($key in $Value.psbase.Keys) {
            if ($key -isnot [string] -or -not $keys.Add($key)) { return $false }
        }
        foreach ($key in $Template.psbase.Keys) {
            if (-not $keys.Contains($key) -or -not (Test-XdrReportRequestBody -Template $Template[$key] -Value $Value[$key] -Field $key)) { return $false }
        }
        return $true
    }
    if ($Template -is [array]) {
        if ($Value -isnot [array] -or $Value.Length -ne $Template.Length) { return $false }
        if ($Field -cin @('metricsProperties', 'dimensionsFilters', 'aggregatedColumns')) {
            $identityKey = if ($Field -ceq 'metricsProperties') { 'metricId' } else { 'id' }
            foreach ($entry in $Template) {
                $entries = @($Value | Where-Object {
                    $_ -is [System.Collections.IDictionary] -and $_[$identityKey] -is [string] -and
                        [string]::Equals($entry[$identityKey], $_[$identityKey], [StringComparison]::Ordinal)
                })
                if ($entries.Count -ne 1 -or -not (Test-XdrReportRequestBody -Template $entry -Value $entries[0] -Field $Field)) { return $false }
            }
        } else {
            for ($i = 0; $i -lt $Template.Length; $i++) {
                if (-not (Test-XdrReportRequestBody -Template $Template[$i] -Value $Value[$i] -Field $Field)) { return $false }
            }
        }
        return $true
    }
    if ($Field -ceq 'WaterMark') {
        return $null -eq $Value -or ($Value -is [string] -and $Value.Length -le 4096 -and $Value -notmatch '[\p{Cc}]')
    }
    if (($Template -is [string] -and $Template -ceq '{Top}') -or
        ($Field -cin @('skip', 'limit', 'PageSize') -and $Template -is [int])) {
        return ($Value -is [int] -or $Value -is [long]) -and $Value -ge 0 -and $Value -le 10000 -and ($Field -ceq 'skip' -or $Value -gt 0)
    }
    if ($Template -is [string] -and $Template -cmatch '^\{(?:FromDate|ToDate)\}$') {
        if ($Value -is [datetimeoffset] -or $Value -is [datetime]) { return $true }
        $parsed = [datetimeoffset]::MinValue
        return ($Value -is [string]) -and $Value -cmatch '\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})\z' -and
            [datetimeoffset]::TryParse($Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)
    }
    if ($Field -ceq 'Url' -and $Template -ceq 'https://www.microsoft.com') {
        $address = $null
        return ($Value -is [string]) -and $Value.Length -le 2048 -and
            [uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$address) -and $address.Scheme -in @('https', 'http') -and -not $address.UserInfo
    }
    if ($null -eq $Template) { return $null -eq $Value }
    if ($Template -is [string]) { return $Value -is [string] -and [string]::Equals($Template, $Value, [StringComparison]::Ordinal) }
    if ($Template -is [int] -or $Template -is [long]) {
        return ($Value -is [int] -or $Value -is [long]) -and $Template -eq $Value
    }
    return ($Value -is [bool]) -and ($Template -is [bool]) -and $Template -eq $Value
}

function Invoke-XdrReportRequest {
    <#
    .SYNOPSIS
        Retrieves and caches data from a Defender report endpoint.

    .DESCRIPTION
        Sends a report read request with the current Defender portal session.
        Separates cached responses by URI, HTTP method, and JSON request body.

    .PARAMETER Uri
        Defender portal API URI to retrieve.

    .PARAMETER Method
        HTTP method for the observed read operation, either Get or Post.

    .PARAMETER Body
        JSON request body for a read-only Post operation.

    .PARAMETER Force
        Bypasses the cached response.

    .PARAMETER All
        Retrieves additional OData pages, preserving each page's response envelope.

    .EXAMPLE
        Invoke-XdrReportRequest -Uri 'https://security.microsoft.com/apiproxy/mdepdevicecontrol/m365/devicecontrolservice/Policies'
        Retrieves Device Control report policy names.

    .OUTPUTS
        Object
        Returns each report envelope or top-level array. An ASR first page may
        have its unsupported continuation marker cleared and is then uncached.
    #>
    [CmdletBinding()]
    [OutputType([object], [array])]
    param (
        [Parameter(Mandatory)]
        [uri]$Uri,

        [Parameter()]
        [ValidateSet('Get', 'Post')]
        [string]$Method = 'Get',

        [Parameter()]
        [string]$Body,

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [switch]$All
    )

    $portalUri = [uri](Get-XdrPortalBaseUrl)
    if (-not $Uri.IsAbsoluteUri -or -not $portalUri.IsAbsoluteUri -or $portalUri.Scheme -ne 'https' -or $portalUri.UserInfo -or
        $Uri.Scheme -ne 'https' -or $Uri.Host -ne $portalUri.Host -or $Uri.Port -ne $portalUri.Port -or
        -not ($Uri.AbsolutePath.StartsWith('/apiproxy/') -or $Uri.AbsolutePath -match '^/api/(Report(V2)?/GetReport(Definition|SummaryData|DetailData)/?|historicalsearch/GetList|reportschedule/GetList)$') -or $Uri.UserInfo) {
        throw 'Report requests must target the Defender portal API.'
    }
    $requestHeaders = @{}
    foreach ($key in $script:headers.Keys) { $requestHeaders[$key] = $script:headers[$key] }
    $requestHeaders.Remove('Continuation-Token')
    if ($Uri.AbsolutePath.StartsWith('/apiproxy/mtp/tvm/')) {
        $requestHeaders['api-version'] = if ($Uri.AbsolutePath.Contains('/asrconfiguration/')) { '2.0' } else { '1.0' }
    }
    if ($Uri.AbsolutePath.StartsWith('/apiproxy/mtp/webThreatProtection/')) { $requestHeaders['X-ServiceType'] = 'MATP' }
    $cacheIdentity = [ordered]@{
        Authentication = if ($script:session) { $script:session.Cookies.GetCookies($portalUri)['sccauth'].Value } else { $null }
        Headers = [ordered]@{}
        Method = $Method
        Uri = $Uri.AbsoluteUri
        Body = $Body
        All = [bool]$All
    }
    foreach ($key in ($requestHeaders.Keys | Sort-Object)) {
        if ($key -ne 'X-XSRF-TOKEN') { $cacheIdentity.Headers[$key.ToLowerInvariant()] = $requestHeaders[$key] }
    }
    $hashAlgorithm = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $hashAlgorithm.ComputeHash([System.Text.Encoding]::UTF8.GetBytes(($cacheIdentity | ConvertTo-Json -Depth 10 -Compress)))
        $cacheKey = 'XdrReport:v2:' + [System.BitConverter]::ToString($hashBytes).Replace('-', '')
    } finally {
        $hashAlgorithm.Dispose()
    }
    $cached = $null
    try {
        $cached = Get-XdrCache -CacheKey $cacheKey -ErrorAction SilentlyContinue
    } catch {
        Write-Verbose 'Report cache is unavailable.'
    }
    if (-not $Force -and $cached.NotValidAfter -gt (Get-Date)) {
        foreach ($page in $cached.Value) { if ($page -is [array]) { ,$page } else { $page } }
        return
    }
    if ($Force) {
        Clear-XdrCache -CacheKey $cacheKey
    }
    $request = @{
        Uri                = $Uri.AbsoluteUri
        Method             = $Method
        ContentType        = 'application/json'
        WebSession         = $script:session
        Headers            = $requestHeaders
        ErrorAction        = 'Stop'
        TimeoutSec         = 120
        MaximumRedirection = 0
        MaximumRetryCount  = 0
    }
    if ($Body) {
        $request.Body = $Body
    }
    if ($Uri.AbsolutePath.StartsWith('/apiproxy/di/Search/')) {
        $request.ContentType = 'multipart/form-data'
    }
    $pages = [System.Collections.Generic.List[object]]::new()
    $visited = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $baseQuery = [System.Web.HttpUtility]::ParseQueryString($Uri.Query)
    $baseKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $continuation = $null
    $counted = $null
    $observedRows = 0L
    $firstPageHasCount = $false
    $initialOffset = 0L
    $isAsrDetectionReport = $Method -eq 'Get' -and
        $Uri.AbsolutePath -ceq '/apiproxy/mdepasrdetections/m365/reporting/asrinsights/AsrDetections'
    $isDeviceControl = $Method -eq 'Get' -and
        $Uri.AbsolutePath -cmatch '^/apiproxy/mdepdevicecontrol/m365/devicecontrolservice/(?:SummaryStatistics|Policies|CookMark|EventDetails|AhQuery)$'
    foreach ($key in $baseQuery.AllKeys) {
        if ($null -eq $key -or $baseQuery.GetValues($key).Length -ne 1 -or -not $baseKeys.Add($key)) {
            throw 'Invalid or duplicate initial report query field.'
        }
        if ($key -imatch '\A\$(?:skip|skiptoken)\z') {
            $offset = $baseQuery[$key]
            if (-not [string]::Equals($key, '$skip', [StringComparison]::Ordinal) -or
                $offset -cnotmatch '\A(?:0|[1-9][0-9]{0,18})\z' -or
                -not [long]::TryParse($offset, [ref]$initialOffset) -or $initialOffset -gt [int]::MaxValue) {
                throw 'Invalid initial report page offset.'
            }
        }
    }

    do {
        if ($pages.Count -ge 100) { throw 'The report exceeded the 100-page continuation limit.' }
        $pageIdentity = $request.Uri + '|' + $request.Headers['Continuation-Token']
        if (-not $visited.Add($pageIdentity)) { throw 'The report API returned a repeated continuation link.' }
        $httpStatus = $null
        $responseHeaders = $null
        # Keep native JSON parsing and HTTP metadata in this scope. The web cmdlet
        # merges report headers into the session, so use a temporary header dictionary.
        $session = $request.WebSession
        $originalHeaders = $session.Headers
        $originalRetryLimit = $session.MaximumRetryCount
        $originalRedirectLimit = $session.MaximumRedirection
        try {
            if ($session) {
                $session.Headers = [System.Collections.Generic.Dictionary[string, string]]::new(
                    $originalHeaders, $originalHeaders.get_Comparer()
                )
                $session.MaximumRetryCount = 0
            }
            $result = Invoke-RestMethod @request -StatusCodeVariable httpStatus -ResponseHeadersVariable responseHeaders
        } finally {
            if ($session) {
                $session.Headers = $originalHeaders
                $session.MaximumRetryCount = $originalRetryLimit
                $session.MaximumRedirection = $originalRedirectLimit
            }
        }
        $nextLink = $null
        $nextContext = $null
        if ($null -eq $result -and $httpStatus -ne 204) { throw 'The report API returned no response body.' }
        if (($responseHeaders -and ($responseHeaders['Content-Type'] -join ';') -match '(?:text/html|application/xhtml\+xml)') -or
            ($result -is [string] -and $result -match '\A[\s\uFEFF]*<')) {
            throw 'The report API returned markup instead of report data.'
        }

        if ($result -isnot [array] -and ($result -is [pscustomobject] -or $result -is [System.Collections.IDictionary])) {
            $fields = if ($result -is [System.Collections.IDictionary]) { @($result.psbase.Keys) } else { @($result.PSObject.Properties.Name) }
            foreach ($field in @('error', 'errors', 'errorCode', 'exception')) {
                if ($field -in $fields -and $null -ne $result.$field) { throw 'The report API returned an error envelope.' }
            }
            if (($result.success -is [bool] -and -not $result.success) -or
                ($result.status -is [string] -and $result.status -in @('Failed', 'Error'))) {
                throw 'The report API returned a failed envelope.'
            }
            $nextLink = $result.'@odata.nextLink'
            if ($isAsrDetectionReport -and
                $nextLink -is [string] -and $nextLink.Length -eq 0 -and '@odata.count' -in $fields) {
                $nextLink = $null
            }
            if ($null -ne $nextLink -and ($nextLink -isnot [string] -or [string]::IsNullOrWhiteSpace($nextLink) -or
                -not [string]::Equals($nextLink, $nextLink.Trim(), [StringComparison]::Ordinal))) {
                throw 'The report API returned an invalid continuation link.'
            }
            if ('morePagesAvailable' -in $fields -and $result.morePagesAvailable -isnot [bool]) {
                throw 'The report API returned an invalid continuation flag.'
            }
            if ($result.morePagesAvailable) {
                $nextContext = $result.pagingContext
                if ($nextContext -isnot [string] -or [string]::IsNullOrWhiteSpace($nextContext) -or
                    $nextContext.Length -gt 4096 -or $nextContext -match '[\p{Cc}]') {
                    throw 'The report API indicated more pages but returned no continuation token.'
                }
            }
            $hasCount = '@odata.count' -in $fields
            $isOData = $hasCount -or '@odata.nextLink' -in $fields -or '@odata.context' -in $fields -or $continuation -eq 'odata'
            if ($isOData -and ($result.value -isnot [array] -or ($nextLink -and $result.value.Length -eq 0))) {
                throw 'The report API returned invalid OData page contents or no page progress.'
            }
            if ($isOData) { $observedRows += $result.value.Length }
            if ($pages.Count -eq 0) { $firstPageHasCount = $hasCount }
            if ($firstPageHasCount -ne $hasCount) { throw 'The report API changed the counted collection response shape.' }
            if ($hasCount) {
                $total = $result.'@odata.count'
                if (($total -isnot [int] -and $total -isnot [long]) -or $total -lt 0 -or
                    $result.value -isnot [array] -or ($null -ne $counted -and $counted -ne $total)) {
                    throw 'The report API returned an invalid counted collection.'
                }
                $counted = [long]$total
                $remaining = [Math]::Max(0, $counted - $initialOffset) - $observedRows
                if ($remaining -lt 0 -or ($remaining -eq 0 -and ($nextLink -or $nextContext)) -or
                    ($remaining -gt 0 -and -not $nextLink -and -not $nextContext)) {
                    throw 'The report API returned an incomplete counted collection.'
                }
            }
            $hasDevicePage = $isDeviceControl -and
                ('currentPage' -in $fields -or 'pagingContext' -in $fields -or 'morePagesAvailable' -in $fields)
            if (($hasDevicePage -or $nextContext -or $continuation -eq 'device-control') -and
                ($result.currentPage -isnot [array] -or ($nextContext -and $result.currentPage.Length -eq 0))) {
                throw 'The report API returned invalid Device Control page contents or no page progress.'
            }
        } elseif ($continuation -or $null -ne $counted) {
            throw 'The report API changed the continuation response shape.'
        }
        if ($nextLink -and $nextContext) { throw 'The report API returned conflicting continuation forms.' }

        if ($nextContext) {
            if (-not $isDeviceControl -or $continuation -eq 'odata') {
                throw 'The report operation does not support continuation tokens.'
            }
            $request.Headers['Continuation-Token'] = $nextContext
            $continuation = 'device-control'
        }
        if ($nextLink) {
            $nextUri = $null
            $resolved = [uri]::TryCreate([uri]$request.Uri, $nextLink, [ref]$nextUri)
            $requestedTop = 0
            # ASR can supply an opaque relative marker in place of a same-path continuation.
            # Return only the proven first page. The marker is never returned, followed, or cached.
            if ($isAsrDetectionReport -and -not $All -and $pages.Count -eq 0 -and $initialOffset -eq 0 -and
                $null -ne $counted -and $counted -gt $observedRows -and $baseKeys.Contains('$top') -and
                $baseQuery['$top'] -cmatch '\A[1-9][0-9]{0,4}\z' -and
                [int]::TryParse($baseQuery['$top'], [ref]$requestedTop) -and $requestedTop -le 10000 -and
                $observedRows -eq [Math]::Min([long]$requestedTop, $counted) -and
                $nextLink -cmatch '\A[^/\\:?#\p{Cc}][^\\:?#\p{Cc}]{0,4095}\z' -and
                $nextLink -cnotmatch '%|//|(?:\A|/)\.{1,2}(?:/|\z)' -and
                $resolved -and $nextUri.Scheme -eq 'https' -and $nextUri.Host -ceq $Uri.Host -and
                $nextUri.Port -eq $Uri.Port -and -not $nextUri.UserInfo -and -not $nextUri.Query -and -not $nextUri.Fragment -and
                -not [string]::Equals($nextUri.AbsolutePath, $Uri.AbsolutePath, [StringComparison]::OrdinalIgnoreCase)) {
                $result.'@odata.nextLink' = $null
                Write-Warning 'The ASR detection report returned only the requested first page. The service continuation is unsupported and this page was not cached.'
                return $result
            }
            if ($Method -ne 'Get' -or $continuation -eq 'device-control' -or
                -not $resolved -or
                $nextUri.Scheme -ne 'https' -or $nextUri.Host -ne $Uri.Host -or $nextUri.Port -ne $Uri.Port -or
                -not [string]::Equals($nextUri.AbsolutePath, $Uri.AbsolutePath, [StringComparison]::Ordinal) -or
                $nextUri.UserInfo -or $nextUri.Fragment) {
                throw 'The report API returned an unsafe continuation link.'
            }
            $nextQuery = [System.Web.HttpUtility]::ParseQueryString($nextUri.Query)
            $nextKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($key in $nextQuery.AllKeys) {
                if ($null -eq $key -or $nextQuery.GetValues($key).Length -ne 1 -or -not $nextKeys.Add($key)) {
                    throw 'The report continuation contains an invalid or duplicate query field.'
                }
                if (-not [string]::Equals($key, '$skip', [StringComparison]::Ordinal) -and
                    (-not $baseKeys.Contains($key) -or
                        -not [string]::Equals($nextQuery[$key], $baseQuery[$key], [StringComparison]::Ordinal))) {
                    throw 'The report continuation changed a bound query field.'
                }
            }
            foreach ($key in $baseKeys) {
                if (-not $nextKeys.Contains($key)) { throw 'The report continuation removed a bound query field.' }
            }
            $nextOffset = 0L
            if (-not $nextKeys.Contains('$skip') -or $nextQuery['$skip'] -cnotmatch '\A(?:0|[1-9][0-9]{0,18})\z' -or
                -not [long]::TryParse($nextQuery['$skip'], [ref]$nextOffset) -or
                $nextOffset -ne ($initialOffset + $observedRows)) {
                throw 'The report continuation does not identify the exact next numeric offset.'
            }
            $request.Uri = $nextUri.AbsoluteUri
            $continuation = 'odata'
        }

        $pages.Add($result)
    } while ($All -and ($nextLink -or $nextContext))

    $verifiedPages = $pages.ToArray()
    Set-XdrCache -CacheKey $cacheKey -Value $verifiedPages -TTLMinutes 30
    foreach ($page in $verifiedPages) { if ($page -is [array]) { ,$page } else { $page } }
}
