Describe 'Public Get cmdlet portal transport guardrail' {
    It 'uses shared transport and routing in executable code' {
        $functions = Join-Path $PSScriptRoot '../../XDRInternals/functions'
        $findings = foreach ($file in Get-ChildItem -LiteralPath $functions -Filter 'Get-*.ps1') {
            if ($file.Name -eq 'Get-XdrEndpointDeviceTimeline.ps1') { continue }
            $tokens = $parseErrors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$parseErrors)
            $parseErrors
            foreach ($token in $tokens) {
                if ($token.Kind -ne 'Comment' -and $token.Text -like '*https://security.microsoft.com*') {
                    "$($file.Name) line $($token.Extent.StartLineNumber) contains a public-cloud URL"
                }
            }
            $commands = $ast.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.CommandAst] -and
                    $node.GetCommandName() -match '(?:^|\\)(?:Invoke-RestMethod|Invoke-WebRequest|irm|iwr)$'
            }, $true)
            foreach ($command in $commands) {
                # The two action-result calls receive the external SAS URL from the portal.
                if ($file.Name -eq 'Get-XdrEndpointDeviceActionResult.ps1' -and
                    $command.Extent.Text -ceq 'Invoke-WebRequest -Uri $downloadUri -OutFile $outFile') { continue }
                "$($file.Name) line $($command.Extent.StartLineNumber) calls a native web cmdlet"
            }
        }
        $findings | Should -BeNullOrEmpty
    }
}

Describe 'Transitive portal transport guardrail' {
    It 'routes native HTTP calls from public Get cmdlets through the approved dispatch sites' {
        $moduleRoot = Join-Path $PSScriptRoot '../../XDRInternals'
        $publicPath = (Resolve-Path -LiteralPath (Join-Path $moduleRoot 'functions')).Path
        $internalPath = Join-Path $moduleRoot 'internal/functions'
        $functions = @{}
        $pending = [Collections.Generic.Queue[string]]::new()
        foreach ($file in Get-ChildItem -LiteralPath $publicPath, $internalPath -Filter '*.ps1' -File -Recurse) {
            $parseErrors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$parseErrors)
            $parseErrors | Should -BeNullOrEmpty
            foreach ($definition in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
                $entry = @{ Name = $definition.Name; Body = $definition.Body; File = $file.Name }
                $functions[$definition.Name] = $entry
                foreach ($attribute in $definition.Body.ParamBlock.Attributes) {
                    if ($attribute.TypeName.Name -notin 'Alias', 'AliasAttribute', 'System.Management.Automation.AliasAttribute') { continue }
                    foreach ($argument in $attribute.PositionalArguments) {
                        $functions[$argument.Value] = $entry
                    }
                }
                if ($file.DirectoryName -eq $publicPath -and
                    $file.BaseName -eq $definition.Name -and $definition.Name -like 'Get-*' -and
                    $definition.Name -ne 'Get-XdrEndpointDeviceTimeline') {
                    $pending.Enqueue($definition.Name)
                }
            }
        }
        $pending.Count | Should -BeGreaterThan 0

        $dispatch = @{
            'Invoke-XdrPortalRequest' = @('Invoke-RestMethod @request', 'Invoke-WebRequest @request')
            'Invoke-XdrRedirectCapturingWebRequest' = @('Invoke-WebRequest @request -ErrorVariable transportErrors')
            # Reports consumes the native status and response headers in the dispatch scope.
            'Invoke-XdrReportRequest' = @('Invoke-RestMethod @request -StatusCodeVariable httpStatus -ResponseHeadersVariable responseHeaders')
            # Action-result downloads use external SAS URLs and omit portal credentials.
            'Get-XdrEndpointDeviceActionResult' = @('Invoke-WebRequest -Uri $downloadUri -OutFile $outFile')
        }
        $dispatchFiles = @{
            'Invoke-XdrPortalRequest' = 'PortalTransport.ps1'
            'Invoke-XdrRedirectCapturingWebRequest' = 'PortalTransport.ps1'
            'Invoke-XdrReportRequest' = 'Reports.ps1'
            'Get-XdrEndpointDeviceActionResult' = 'Get-XdrEndpointDeviceActionResult.ps1'
        }
        $dotNetDispatch = @{
            'Invoke-XdrAzureDataExplorerTimedRequest' = @{
                File = 'AzureDataExplorer.ps1'
                Policy = '$handler.AllowAutoRedirect=$false'
                Calls = @('[Net.Http.HttpClient]::new($handler)', '$client.SendAsync($message,$cancel.Token)')
            }
            'New-XdrTimelineHttpClient' = @{
                File = 'TimelineCommon.ps1'
                Policy = '$handler.AllowAutoRedirect=$false'
                # Explicitly injected message handlers are used by worker tests.
                Calls = @('[System.Net.Http.HttpClient]::new($handler,$true)', '[System.Net.Http.HttpClient]::new($MessageHandler,$false)')
            }
            'Invoke-XdrTimelineJsonPost' = @{
                File = 'TimelineCommon.ps1'
                # Production callers use the redirect-disabled timeline client.
                Calls = @('$HttpClient.SendAsync($httpRequest,[System.Net.Http.HttpCompletionOption]::ResponseHeadersRead,$linkedCts.Token)')
            }
            'Invoke-XdrRedirectCapturingWebRequest' = @{
                File = 'PortalTransport.ps1'
                Policy = '$legacyRequest.AllowAutoRedirect=$MaximumRedirection-gt0'
                Calls = @('[Net.HttpWebRequest]::Create($Uri)', '$legacyRequest.GetResponse()', '$legacyRequest.GetResponseAsync()')
            }
        }
        $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $findings = while ($pending.Count -gt 0) {
            $entry = $functions[$pending.Dequeue()]
            if (-not $visited.Add($entry.Name)) { continue }

            foreach ($command in $entry.Body.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $name = $command.GetCommandName() -replace '^.*\\', ''
                if ($name -and $functions.ContainsKey($name) -and $functions[$name].Name -ne 'Get-XdrEndpointDeviceTimeline') {
                    $pending.Enqueue($name)
                }
                if ($name -eq 'Invoke-XdrRedirectCapturingWebRequest' -and
                    ('MaximumRedirection' -in $command.CommandElements.ParameterName -or $command.CommandElements.Splatted -contains $true)) {
                    "$($entry.File) line $($command.Extent.StartLineNumber) can override the authentication redirect limit"
                }
                if ($name -notin 'Invoke-RestMethod', 'Invoke-WebRequest', 'irm', 'iwr') { continue }
                if ($entry.File -eq $dispatchFiles[$entry.Name] -and $command.Extent.Text -cin $dispatch[$entry.Name]) { continue }
                "$($entry.File) line $($command.Extent.StartLineNumber) calls a native web cmdlet in $($entry.Name)"
            }
            $approved = $dotNetDispatch[$entry.Name]
            $httpCalls = $entry.Body.FindAll({
                param($node)
                if ($node -isnot [System.Management.Automation.Language.InvokeMemberExpressionAst]) { return $false }
                $node.Member.Value -in 'Send', 'SendAsync', 'GetAsync', 'PostAsync', 'PutAsync', 'PatchAsync', 'DeleteAsync',
                    'GetStringAsync', 'GetByteArrayAsync', 'GetStreamAsync', 'GetResponse', 'GetResponseAsync', 'BeginGetResponse' -or
                    ($node.Static -and $node.Member.Value -in 'new', 'Create', 'CreateHttp' -and
                        $node.Expression.TypeName.FullName -match '(?:^|\.)(?:HttpClient|HttpWebRequest|WebRequest)$')
            }, $true)
            foreach ($call in $httpCalls) {
                $expression = $call.Extent.Text -replace '\s', ''
                if ($entry.File -eq $approved.File -and $expression -cin $approved.Calls) { continue }
                "$($entry.File) line $($call.Extent.StartLineNumber) uses unapproved .NET HTTP dispatch in $($entry.Name)"
            }
            if ($approved.Policy) {
                $redirectPolicies = @($entry.Body.FindAll({
                    $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                        $args[0].Left.Member.Value -eq 'AllowAutoRedirect'
                }, $true))
                if ($redirectPolicies.Count -ne 1 -or ($redirectPolicies[0].Extent.Text -replace '\s', '') -cne $approved.Policy) {
                    "$($entry.File) has an unexpected .NET redirect policy in $($entry.Name)"
                }
            }
            if ($entry.Name -eq 'Invoke-XdrRedirectCapturingWebRequest') {
                $redirectParameter = $entry.Body.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'MaximumRedirection' }
                if ($redirectParameter.DefaultValue.Extent.Text -cne '0') {
                    "$($entry.File) no longer defaults to capturing redirects"
                }
            }
            $strings = $entry.Body.FindAll({
                $args[0] -is [System.Management.Automation.Language.StringConstantExpressionAst] -or
                    $args[0] -is [System.Management.Automation.Language.ExpandableStringExpressionAst]
            }, $true)
            foreach ($literal in $strings) {
                # Runspace worker manifests resolve literal function names at runtime.
                if ($literal.Value -and $functions.ContainsKey($literal.Value) -and
                    $functions[$literal.Value].Name -ne 'Get-XdrEndpointDeviceTimeline') {
                    $pending.Enqueue($literal.Value)
                }
                if ($literal.Extent.Text -notlike '*https://security.microsoft.com*') { continue }
                if ($entry.File -eq 'PortalTransport.ps1' -and $entry.Name -eq 'Get-XdrPortalBaseUrl' -and
                    $literal.Extent.Text -ceq "'https://security.microsoft.com'") { continue }
                "$($entry.File) line $($literal.Extent.StartLineNumber) hardcodes the public-cloud portal in $($entry.Name)"
            }
        }
        $findings | Should -BeNullOrEmpty
    }
}

Describe 'Migrated Get cmdlets on a configured portal' {
    InModuleScope XDRInternals {
        BeforeEach {
            $savedBaseUrl = Get-Item -LiteralPath Variable:script:XdrBaseUrl -ErrorAction SilentlyContinue
            $script:getTransportTestState = @{
                Session = $script:session
                Headers = $script:headers
                HasBaseUrl = $null -ne $savedBaseUrl
                BaseUrl = $savedBaseUrl.Value
            }
            $script:XdrBaseUrl = 'https://security.microsoft.us/'
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:session.Headers['X-Fixture'] = 'original'
            $script:session.MaximumRedirection = 3
            $script:session.MaximumRetryCount = 2
            $script:getTransportTestState.OriginalSessionHeaders = $script:session.Headers
            $script:headers = @{ 'X-Fixture' = 'request'; 'x-tid' = 'fixture'; 'tenant-id' = 'fixture' }
            Mock Update-XdrConnectionSettings {}
            Mock Get-XdrCache {}
            Mock Set-XdrCache {}
            Mock Clear-XdrCache {}
        }

        AfterEach {
            $script:session = $script:getTransportTestState.Session
            $script:headers = $script:getTransportTestState.Headers
            if ($script:getTransportTestState.HasBaseUrl) { $script:XdrBaseUrl = $script:getTransportTestState.BaseUrl }
            else { Remove-Item -LiteralPath Variable:script:XdrBaseUrl -ErrorAction SilentlyContinue }
            Remove-Item -LiteralPath Variable:script:getTransportTestState
        }

        It 'routes <Name> through the native request with scoped headers' -ForEach @(
            @{ Name = 'Get-XdrIncident'; Arguments = @{ Force = $true }; Path = '*/incidentQueue/incidents/alerts'; Verb = 'Post' }
            @{ Name = 'Get-XdrAlert'; Arguments = @{}; Path = '*/alertsApiService/alerts'; Verb = 'Post' }
            @{ Name = 'Get-XdrEndpointDevice'; Arguments = @{}; Path = '*/ndr/machines?*'; Verb = 'Get' }
            @{ Name = 'Get-XdrCloudAppsPolicy'; Arguments = @{ Force = $true }; Path = '*/api/v1/policies/'; Verb = 'Post' }
            @{ Name = 'Get-XdrIdentityOnboardingStatus'; Arguments = @{ Force = $true }; Path = '*/workspaces/isWorkspaceExists/'; Verb = 'Get' }
            @{ Name = 'Get-XdrConfigurationPreviewFeatures'; Arguments = @{}; Path = '*/apiproxy/*'; Verb = 'Get'; Count = 4 }
            @{ Name = 'Get-XdrThreatAnalyticsOutbreaks'; Arguments = @{ Force = $true }; Path = '*/threatAnalytics/outbreaks'; Verb = 'Get' }
            @{ Name = 'Get-XdrVulnerabilityManagementDashboard'; Arguments = @{ Force = $true; RiskScore = $true }; Path = '*/tvm/analytics/riskscore'; Verb = 'Get'; ApiVersion = '1.0' }
            @{ Name = 'Get-XdrVulnerabilityManagementProducts'; Arguments = @{ Force = $true; CountOnly = $true }; Path = '*/tvm/analytics/products*'; Verb = 'Get'; ApiVersion = '1.0' }
            @{ Name = 'Get-XdrVulnerabilityManagementRemediationTasks'; Arguments = @{ Force = $true }; Path = '*/remediation-tasks/remediationTasks'; Verb = 'Get'; ApiVersion = '1.0' }
            @{ Name = 'Get-XdrActionsCenterHistory'; Arguments = @{}; Path = '*/actioncenterui/history-actions/?*'; Verb = 'Get' }
            @{ Name = 'Get-XdrAdvancedHuntingTableSchema'; Arguments = @{ Force = $true }; Path = '*/huntingService/schema'; Verb = 'Get' }
            @{ Name = 'Get-XdrTenantContext'; Arguments = @{ Force = $true }; Path = '*/mgmt/TenantContext?realTime=true'; Verb = 'Get' }
        ) {
            Mock Invoke-RestMethod {
                # Model the native web cmdlet merging per-request headers into the session.
                foreach ($key in $Headers.Keys) { $WebSession.Headers[$key] = $Headers[$key] }
                [pscustomobject]@{ entities = @(); results = @(); numOfResults = 0; Tables = @(); Severity = 1 }
            }

            $null = & $Name @Arguments -ErrorAction Stop
            $expectedCount = if ($Count) { $Count } else { 1 }
            Should -Invoke Invoke-RestMethod -Exactly -Times $expectedCount
            Should -Invoke Invoke-RestMethod -Exactly -Times $expectedCount -ParameterFilter {
                $Uri.Scheme -eq 'https' -and $Uri.Host -eq 'security.microsoft.us' -and
                    $Uri.PathAndQuery -like $Path -and $Method -eq $Verb -and
                    $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0 -and
                    $ContentType -eq 'application/json' -and
                    [object]::ReferenceEquals($WebSession, $script:session) -and
                    $Headers['X-Fixture'] -eq 'request' -and $Headers['api-version'] -eq $ApiVersion -and
                    ($Verb -ne 'Post' -or $Body)
            }
            [object]::ReferenceEquals($script:session.Headers, $script:getTransportTestState.OriginalSessionHeaders) | Should -BeTrue
            $script:session.Headers['X-Fixture'] | Should -BeExactly 'original'
            $script:session.Headers.Count | Should -Be 1
            $script:session.MaximumRedirection | Should -Be 3
            $script:session.MaximumRetryCount | Should -Be 2
            $script:headers.ContainsKey('api-version') | Should -BeFalse
        }

        It 'downloads <SwitchName> from the SAS URL without portal credentials' -ForEach @(
            @{ SwitchName = 'DownloadInvestigationPackage'; Path = '*/forensics/downloaduribyguid/V2' }
            @{ SwitchName = 'DownloadSupportLogs'; Path = '*/logscollection/downloaduribyguid/V2' }
        ) {
            $sas = 'https://fixture.blob.core.windows.net/download/result.zip?sig=fixture'
            Mock Invoke-RestMethod { $sas }
            Mock Invoke-WebRequest {
                $Uri.AbsoluteUri | Should -BeExactly 'https://fixture.blob.core.windows.net/download/result.zip?sig=fixture'
                $Headers | Should -BeNullOrEmpty
                $WebSession | Should -BeNullOrEmpty
                [IO.File]::WriteAllBytes($OutFile, [byte[]]@(1, 2, 255))
            }
            $arguments = @{ $SwitchName = $true; RequestGuid = 'fixture' }
            Push-Location $TestDrive
            try {
                $file = Get-XdrEndpointDeviceActionResult @arguments -ErrorAction Stop
                [Convert]::ToBase64String([IO.File]::ReadAllBytes($file.FullName)) | Should -BeExactly 'AQL/'
            } finally {
                Pop-Location
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Uri.Host -eq 'security.microsoft.us' -and $Uri.AbsolutePath -like $Path -and $MaximumRedirection -eq 0
            }
            Should -Invoke Invoke-WebRequest -Exactly -Times 1
        }

        It 'gets raw library content from the configured portal without enabling redirects' {
            Mock Invoke-WebRequest {
                $WebSession.Headers['X-Fixture'] = $Headers['X-Fixture']
                [pscustomobject]@{ RawContentStream = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes('fixture text')) }
            }
            Get-XdrEndpointDeviceLiveResponseLibraryFile -FileName 'a+b.txt' -ErrorAction Stop | Should -BeExactly 'fixture text'
            Should -Invoke Invoke-WebRequest -Exactly -Times 1 -ParameterFilter {
                $Uri.AbsoluteUri -like 'https://security.microsoft.us/*/library/download_file?file_name=a%2Bb.txt' -and
                    $Method -eq 'Get' -and $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0 -and -not $ContentType
            }
            $script:session.Headers['X-Fixture'] | Should -BeExactly 'original'
        }

        It 'preserves the incident case detail and raw list contracts on the configured portal' {
            Mock Invoke-RestMethod { [pscustomobject]@{ id = '42'; incidentId = 17; caseType = 'Incident' } }
            Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 302; Headers = @{ Location = 'https://login.example.invalid/' } } }
            (Get-XdrIncidentCase -CaseId '42' -ErrorAction Stop).incidentId | Should -Be 17
            { Get-XdrIncidentCase -ErrorAction Stop } | Should -Throw '*HTTP 302 on page 1*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Uri.AbsoluteUri -like 'https://security.microsoft.us/*/cases/incidents/42' -and
                    $Method -eq 'Get' -and $MaximumRedirection -eq 0 -and -not $ContentType
            }
            Should -Invoke Invoke-WebRequest -Exactly -Times 1 -ParameterFilter {
                $Uri.AbsoluteUri -like 'https://security.microsoft.us/*/cases/incidents/list' -and
                    $Method -eq 'Post' -and $MaximumRedirection -eq 0 -and $SkipHttpErrorCheck
            }
        }

        It 'routes the identity inventory count and pages through the same isolated portal session' {
            Mock Invoke-RestMethod {
                foreach ($key in $Headers.Keys) { $WebSession.Headers[$key] = $Headers[$key] }
                if ($Uri.AbsolutePath.EndsWith('/count')) { return 1 }
                if (($Body | ConvertFrom-Json).Skip -eq 0) {
                    return [pscustomobject]@{ data = @([pscustomobject]@{ ids = @{ aad = 'fixture' } }) }
                }
                [pscustomobject]@{ data = @() }
            }

            $items = @(Get-XdrIdentityIdentity -All -Force -ErrorAction Stop)
            $items | Should -HaveCount 1
            Should -Invoke Invoke-RestMethod -Exactly -Times 3
            Should -Invoke Invoke-RestMethod -Exactly -Times 3 -ParameterFilter {
                $Uri.Host -eq 'security.microsoft.us' -and $MaximumRedirection -eq 0 -and
                    $MaximumRetryCount -eq 0 -and $Method -eq 'Post' -and $Headers['m-package']
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Uri.AbsolutePath -eq '/apiproxy/mdi/identity/userapiservice/identities/count'
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 2 -ParameterFilter {
                $Uri.AbsolutePath -eq '/apiproxy/mdi/identity/userapiservice/identities'
            }
            [object]::ReferenceEquals($script:session.Headers, $script:getTransportTestState.OriginalSessionHeaders) | Should -BeTrue
            foreach ($key in 'm-package', 'm-name', 'm-type', 'x-clientpage') {
                $script:headers.ContainsKey($key) | Should -BeFalse
                $script:session.Headers.ContainsKey($key) | Should -BeFalse
            }
        }

        It 'routes stream discovery, category statistics, and both activity count segments to the configured portal' {
            Mock Invoke-RestMethod {
                foreach ($key in $Headers.Keys) { $WebSession.Headers[$key] = $Headers[$key] }
                switch -Wildcard ($Uri.AbsolutePath) {
                    '*/discovery/streams/' { [pscustomobject]@{ streams = @([pscustomobject]@{ _id = 'fixture'; displayName = 'Fixture' }) } }
                    '*/discovery/category_stats/' { @{ data = [pscustomobject]@{ total = 2 } } }
                    '*/count/' { [pscustomobject]@{ count = 1 } }
                    default { throw 'Unexpected Cloud Apps request.' }
                }
            }
            (Get-XdrCloudAppsDiscovery -Type CategoryStat -Force -ErrorAction Stop).total | Should -Be 2
            $now = [datetime]::UtcNow
            @(Get-XdrCloudAppsActivityTimeline -FromDate ($now.AddDays(-40)) -ToDate ($now.AddDays(-1)) -CountOnly -Force -ErrorAction Stop) |
                Should -HaveCount 2
            Should -Invoke Invoke-RestMethod -Exactly -Times 4
            Should -Invoke Invoke-RestMethod -Exactly -Times 4 -ParameterFilter {
                $Uri.Host -eq 'security.microsoft.us' -and $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Get' -and $Uri.AbsolutePath -like '*/discovery/streams/'
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Get' -and $Uri.AbsolutePath -like '*/discovery/category_stats/' -and $Uri.Query -like '*streamId=fixture&*'
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 2 -ParameterFilter {
                $Method -eq 'Post' -and $Uri.AbsolutePath -match '/(?:archived_)?activities/count/$' -and
                    ($Body | ConvertFrom-Json).filters.date
            }
            [object]::ReferenceEquals($script:session.Headers, $script:getTransportTestState.OriginalSessionHeaders) | Should -BeTrue
            $script:session.Headers['X-Fixture'] | Should -BeExactly 'original'
        }

        It 'routes Device Health, Antivirus Health, and Device Control report requests and restores report headers' {
            Mock Invoke-RestMethod {
                foreach ($key in $Headers.Keys) { $WebSession.Headers[$key] = $Headers[$key] }
                [pscustomobject]@{ value = @('fixture') }
            }
            (Get-XdrReport -Name 'DeviceHealth.healthStatus' -Force -ErrorAction Stop).value | Should -Be 'fixture'
            (Get-XdrReport -Name 'AntivirusHealth.avsignature' -Force -ErrorAction Stop).value | Should -Be 'fixture'
            (Get-XdrEndpointDeviceControlReport -Force -ErrorAction Stop).value | Should -Be 'fixture'
            Should -Invoke Invoke-RestMethod -Exactly -Times 3
            Should -Invoke Invoke-RestMethod -Exactly -Times 3 -ParameterFilter {
                ([uri]$Uri).Host -eq 'security.microsoft.us' -and $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0 -and
                    $TimeoutSec -eq 120 -and $StatusCodeVariable -eq 'httpStatus' -and $ResponseHeadersVariable -eq 'responseHeaders'
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Uri -like '*/deviceHealth/avsignature*' -and $Headers['api-version'] -eq '1.0'
            }
            [object]::ReferenceEquals($script:session.Headers, $script:getTransportTestState.OriginalSessionHeaders) | Should -BeTrue
            $script:session.Headers['X-Fixture'] | Should -BeExactly 'original'
            $script:session.Headers.ContainsKey('api-version') | Should -BeFalse
            $script:headers.ContainsKey('api-version') | Should -BeFalse
        }

        It 'scopes the report cache to the configured portal cookie and rejects cross-origin report requests and continuations' {
            $path = '/apiproxy/mtp/tvm/analytics/deviceHealth/avsignature'
            $uri = "https://security.microsoft.us$path"
            $keys = [System.Collections.Generic.List[string]]::new()
            Mock Set-XdrCache { $keys.Add($CacheKey) }
            Mock Invoke-RestMethod { [pscustomobject]@{ value = @('fixture') } }
            $script:session.Cookies.Add([Net.Cookie]::new('sccauth', 'sovereign-first', '/', 'security.microsoft.us'))
            $script:session.Cookies.Add([Net.Cookie]::new('sccauth', 'public-first', '/', 'security.microsoft.com'))
            $null = Invoke-XdrReportRequest -Uri $uri
            $script:session.Cookies.Add([Net.Cookie]::new('sccauth', 'public-second', '/', 'security.microsoft.com'))
            $null = Invoke-XdrReportRequest -Uri $uri
            $script:session.Cookies.Add([Net.Cookie]::new('sccauth', 'sovereign-second', '/', 'security.microsoft.us'))
            $null = Invoke-XdrReportRequest -Uri $uri
            $keys[0] | Should -BeExactly $keys[1]
            $keys[2] | Should -Not -Be $keys[1]

            foreach ($origin in 'https://security.microsoft.com', 'https://security.microsoft.us.example.invalid',
                'http://security.microsoft.us', 'https://security.microsoft.us:444', 'https://fixture@security.microsoft.us') {
                { Invoke-XdrReportRequest -Uri "$origin$path" } | Should -Throw '*Defender portal API*'
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 3
            Mock Invoke-RestMethod {
                $WebSession.Headers['api-version'] = $Headers['api-version']
                [pscustomobject]@{ value = @('fixture'); '@odata.nextLink' = "https://security.microsoft.com${path}?`$skip=1" }
            }
            { Invoke-XdrReportRequest -Uri $uri -All } | Should -Throw '*unsafe continuation link*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 4
            Should -Invoke Set-XdrCache -Exactly -Times 3
            [object]::ReferenceEquals($script:session.Headers, $script:getTransportTestState.OriginalSessionHeaders) | Should -BeTrue
            $script:session.Headers.ContainsKey('api-version') | Should -BeFalse
        }

        It 'keeps the exact connection and sovereign cookies after an MTO tenant lookup' {
            $session = $script:session
            $headers = $script:headers
            $session.Cookies.Add([Net.Cookie]::new('sccauth', 'sovereign-fixture', '/', 'security.microsoft.us'))
            Mock Set-XdrConnectionSettings { throw 'Unexpected connection reset.' }
            Mock Invoke-RestMethod {
                foreach ($key in $Headers.Keys) { $WebSession.Headers[$key] = $Headers[$key] }
                [pscustomobject]@{ tenantInfoList = @([pscustomobject]@{ tenantId = 'fixture' }) }
            }
            (Get-XdrMtoTenantList -Force -ErrorAction Stop).tenantId | Should -Be 'fixture'
            Should -Invoke Set-XdrConnectionSettings -Exactly -Times 0
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Uri.Host -eq 'security.microsoft.us' -and $Uri.AbsolutePath -like '*/tenants/TenantPicker' -and
                    $Headers['mtoproxyurl'] -eq 'MTO' -and $Headers['X-Fixture'] -eq 'request' -and
                    $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0
            }
            [object]::ReferenceEquals($script:session, $session) | Should -BeTrue
            [object]::ReferenceEquals($script:headers, $headers) | Should -BeTrue
            [object]::ReferenceEquals($session.Headers, $script:getTransportTestState.OriginalSessionHeaders) | Should -BeTrue
            $headers.ContainsKey('mtoproxyurl') | Should -BeFalse
            $session.Headers.ContainsKey('mtoproxyurl') | Should -BeFalse
            $session.Headers['X-Fixture'] | Should -BeExactly 'original'
            $headers['X-Fixture'] | Should -BeExactly 'request'
            $session.Cookies.GetCookies([uri]'https://security.microsoft.us/')['sccauth'].Value | Should -BeExactly 'sovereign-fixture'
        }

        It 'routes <Name> through the shared transport and preserves the active connection' -ForEach @(
            @{ Name = 'Get-XdrEndpointConfigurationAdvancedFeatures'; Arguments = @{ Force = $true }; Path = '*/settings/GetAdvancedFeaturesSetting'; Verb = 'Get' }
            @{ Name = 'Get-XdrEndpointConfigurationLiveResponse'; Arguments = @{ Force = $true }; Path = '*/liveResponseApi/get_properties'; Verb = 'Get' }
            @{ Name = 'Get-XdrIdentityGlobalExclusion'; Arguments = @{ ExclusionType = 'User' }; Path = '*/ExclusionEntityDatas/Global'; Verb = 'Get' }
            @{ Name = 'Get-XdrIdentityDetectionExclusion'; Arguments = @{ DetectionName = 'FixtureDetection'; ExclusionType = 'User' }; Path = '*/ExclusionEntityDatas/FixtureDetection'; Verb = 'Get'; IncludesCatalog = $true }
            @{ Name = 'Get-XdrXspmAttackPath'; Arguments = @{ Force = $true }; Path = '*/attacksurface/query'; Verb = 'Post'; Scenario = 'AttackPathOverview_get_has_attack_paths' }
            @{ Name = 'Get-XdrXspmChokePoint'; Arguments = @{ Force = $true }; Path = '*/attacksurface/query'; Verb = 'Post'; Scenario = 'ChokePoints_get_choke_point_types_filter' }
            @{ Name = 'Get-XdrXspmTopEntryPoint'; Arguments = @{ Force = $true }; Path = '*/attacksurface/query'; Verb = 'Post'; Scenario = 'AttackPathOverview_get_attack_paths_top_entry_points' }
            @{ Name = 'Get-XdrXspmTopTarget'; Arguments = @{ Force = $true }; Path = '*/attacksurface/query'; Verb = 'Post'; Scenario = 'AttackPathOverview_get_attack_paths_top_targets' }
        ) {
            $session = $script:session
            $headers = $script:headers
            $session.Cookies.Add([Net.Cookie]::new('sccauth', 'sovereign-fixture', '/', 'security.microsoft.us'))
            Mock Set-XdrConnectionSettings { throw 'Unexpected connection reset.' }
            Mock Invoke-RestMethod {
                foreach ($key in $Headers.Keys) { $WebSession.Headers[$key] = $Headers[$key] }
                switch -Wildcard ($Uri.AbsolutePath) {
                    '*/SecurityAlertExclusionDatas/' {
                        [pscustomobject]@{ '@odata.count' = 1; value = @([pscustomobject]@{ SecurityAlertTypeName = 'FixtureDetection'; ExclusionTypes = 'User' }) }
                    }
                    '*/ExclusionEntityDatas/*' {
                        [pscustomobject]@{ '@odata.count' = 1; value = @([pscustomobject]@{ Id = 'fixture'; ExclusionType = 'User' }) }
                    }
                    '*/attacksurface/query' {
                        [pscustomobject]@{ totalRecords = 1; data = @([pscustomobject]@{ Id = 'fixture' }) }
                    }
                    default { [pscustomobject]@{ Id = 'fixture' } }
                }
            }
            $result = @(& $Name @Arguments -ErrorAction Stop)
            $result | Should -HaveCount 1
            $result[0].Id | Should -Be 'fixture'
            $count = if ($IncludesCatalog) { 2 } else { 1 }
            Should -Invoke Invoke-RestMethod -Exactly -Times $count
            Should -Invoke Invoke-RestMethod -Exactly -Times $count -ParameterFilter {
                $Uri.Host -eq 'security.microsoft.us' -and $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0 -and
                    $Method -eq $Verb -and $Headers['X-Fixture'] -eq 'request'
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Uri.AbsolutePath -like $Path -and $Headers['x-ms-scenario-name'] -eq $Scenario -and
                    ($Verb -ne 'Post' -or ($Body | ConvertFrom-Json).apiVersion -eq 'v2')
            }
            if ($IncludesCatalog) {
                Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                    $Uri.AbsolutePath -like '*/SecurityAlertExclusionDatas/'
                }
            }
            Should -Invoke Set-XdrConnectionSettings -Exactly -Times 0
            [object]::ReferenceEquals($script:session, $session) | Should -BeTrue
            [object]::ReferenceEquals($script:headers, $headers) | Should -BeTrue
            [object]::ReferenceEquals($session.Headers, $script:getTransportTestState.OriginalSessionHeaders) | Should -BeTrue
            $session.Headers.Count | Should -Be 1
            $session.Headers['X-Fixture'] | Should -BeExactly 'original'
            $headers['X-Fixture'] | Should -BeExactly 'request'
            $headers.ContainsKey('x-ms-scenario-name') | Should -BeFalse
            $session.Cookies.GetCookies([uri]'https://security.microsoft.us/')['sccauth'].Value | Should -BeExactly 'sovereign-fixture'
        }

        It 'rejects an actual HTTP 302 on a forced tenant read without requesting the login path' {
            $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
            $server = [powershell]::Create()
            $finished = [Threading.ManualResetEventSlim]::new($false)
            try {
                $listener.Start()
                $script:XdrBaseUrl = "http://127.0.0.1:$($listener.LocalEndpoint.Port)"
                $serve = {
                    param($Listener, $Finished)
                    while (-not $Finished.IsSet -or $Listener.Pending()) {
                        if (-not $Listener.Pending()) {
                            Start-Sleep -Milliseconds 10
                            continue
                        }
                        $client = $Listener.AcceptTcpClient()
                        try {
                            $stream = $client.GetStream()
                            $stream.ReadTimeout = 5000
                            $reader = [IO.StreamReader]::new($stream)
                            $requestLine = $reader.ReadLine()
                            while ($reader.ReadLine()) {}
                            $requestLine
                            $reply = if ($requestLine -like 'GET /login *') {
                                "HTTP/1.1 200 OK`r`nContent-Length: 2`r`nConnection: close`r`n`r`n{}"
                            } else {
                                "HTTP/1.1 302 Found`r`nLocation: /login`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"
                            }
                            $bytes = [Text.Encoding]::ASCII.GetBytes($reply)
                            $stream.Write($bytes, 0, $bytes.Length)
                        } finally {
                            $client.Dispose()
                        }
                    }
                }
                $null = $server.AddScript($serve.ToString()).AddArgument($listener).AddArgument($finished)
                $pending = $server.BeginInvoke()
                { Get-XdrTenantContext -Force } | Should -Throw '*Failed to retrieve XDR Tenant Context*'
                Should -Invoke Set-XdrCache -Exactly -Times 0
                $finished.Set()
                @($server.EndInvoke($pending)) | Should -Be @('GET /apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true HTTP/1.1')
                [object]::ReferenceEquals($script:session.Headers, $script:getTransportTestState.OriginalSessionHeaders) | Should -BeTrue
            } finally {
                $finished.Set()
                $server.Dispose()
                $listener.Stop()
                $finished.Dispose()
            }
        }
    }
}

Describe 'Tenant context refresh on a configured portal' {
    InModuleScope XDRInternals {
        It 'blocks tenant reads and clears stale XSRF when portal refresh returns <Outcome>' -ForEach @(
            @{ Outcome = 'HTTP 302'; Status = 302 }
            @{ Outcome = 'HTTP 403'; Status = 403 }
            @{ Outcome = 'HTTP 500'; Status = 500 }
            @{ Outcome = 'no cookie'; Status = 200 }
            @{ Outcome = 'a transport error'; Status = 0 }
        ) {
            $priorState = @{
                Session = $script:session
                Headers = $script:headers
                BaseUrl = $script:XdrBaseUrl
                HasBaseUrl = Test-Path -LiteralPath Variable:script:XdrBaseUrl
            }
            try {
                $script:XdrBaseUrl = 'https://security.microsoft.us/'
                $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $script:session.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'public-fixture', '/', 'security.microsoft.com'))
                $script:session.Headers['X-XSRF-TOKEN'] = 'public-fixture'
                $script:session.Headers['X-Session-Fixture'] = 'preserved'
                $script:headers = @{ 'X-XSRF-TOKEN' = 'public-fixture'; 'x-tid' = 'fixture'; 'tenant-id' = 'fixture'; 'X-Custom' = 'preserved' }
                Mock Get-XdrCache {}
                Mock Clear-XdrCache {}
                Mock Set-XdrCache {}
                Mock Invoke-RestMethod { throw 'Tenant API must not be called.' }
                $staleTokens = [Collections.Generic.List[bool]]::new()
                Mock Invoke-WebRequest {
                    $staleTokens.Add($WebSession.Headers.ContainsKey('X-XSRF-TOKEN') -or
                        $script:headers.ContainsKey('X-XSRF-TOKEN') -or ($Headers -and $Headers['X-XSRF-TOKEN']))
                    if ($Status -eq 0) { throw 'Synthetic transport failure' }
                    [pscustomobject]@{ StatusCode = $Status; Headers = @{ Location = 'https://login.example.invalid/' } }
                }

                { Get-XdrTenantContext -Force -ErrorAction SilentlyContinue } | Should -Throw '*XDR portal session refresh*'
                Should -Invoke Invoke-WebRequest -Exactly -Times 1 -ParameterFilter {
                    $Uri.AbsoluteUri -eq 'https://security.microsoft.us/?tid=fixture' -and
                        $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0
                }
                Should -Invoke Invoke-RestMethod -Exactly -Times 0
                Should -Invoke Set-XdrCache -Exactly -Times 0
                Should -Invoke Clear-XdrCache -Exactly -Times 0
                $staleTokens | Should -HaveCount 1
                $staleTokens[0] | Should -BeFalse
                $script:headers.ContainsKey('X-XSRF-TOKEN') | Should -BeFalse
                $script:session.Headers.ContainsKey('X-XSRF-TOKEN') | Should -BeFalse
                $script:headers['X-Custom'] | Should -BeExactly 'preserved'
                $script:session.Headers['X-Session-Fixture'] | Should -BeExactly 'preserved'
                $script:session.Cookies.GetCookies([uri]'https://security.microsoft.com/')['XSRF-TOKEN'].Value | Should -BeExactly 'public-fixture'
            } finally {
                $script:session = $priorState.Session
                $script:headers = $priorState.Headers
                if ($priorState.HasBaseUrl) { $script:XdrBaseUrl = $priorState.BaseUrl }
                else { Remove-Item -LiteralPath Variable:script:XdrBaseUrl -ErrorAction SilentlyContinue }
            }
        }

        It 'refreshes the <Freshness> public-cloud cache entry on the sovereign host' -ForEach @(
            @{ Freshness = 'expired'; Lifetime = -1 }
            @{ Freshness = 'fresh'; Lifetime = 5 }
        ) {
            $originalSession = $script:session
            $originalHeaders = $script:headers
            $originalCache = $script:XdrCacheStore
            $originalBase = Get-Item -LiteralPath Variable:script:XdrBaseUrl -ErrorAction SilentlyContinue
            $originalBaseValue = $originalBase.Value
            try {
                $script:XdrBaseUrl = 'https://security.microsoft.us/'
                $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $script:headers = @{ 'x-tid' = 'fixture'; 'tenant-id' = 'fixture'; 'X-XSRF-TOKEN' = 'public-fixture'; 'X-Custom' = 'fixture' }
                $script:XdrCacheStore = @{}
                Set-XdrCache -CacheKey XdrTenantId -Value 'fixture' -TTLMinutes 30
                Set-XdrCache -CacheKey XsrfToken -TenantId 'fixture' -Value 'public-fixture' -TTLMinutes 5
                (Get-XdrCache -CacheKey XsrfToken -TenantId 'fixture').NotValidAfter = (Get-Date).AddMinutes($Lifetime)
                $script:session.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'public-fixture', '/', 'security.microsoft.com'))
                Mock Invoke-WebRequest {
                    $WebSession.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'sovereign%2Bfixture', '/', $Uri.Host))
                    [pscustomobject]@{ StatusCode = 200 }
                }
                Mock Invoke-RestMethod { [pscustomobject]@{ AuthInfo = @{ TenantId = 'fixture' } } }

                (Get-XdrTenantContext -Force -ErrorAction Stop).AuthInfo.TenantId | Should -Be 'fixture'
                Should -Invoke Invoke-WebRequest -Exactly -Times 1
                Should -Invoke Invoke-WebRequest -Exactly -Times 1 -ParameterFilter {
                    $Uri.AbsoluteUri -eq 'https://security.microsoft.us/?tid=fixture' -and
                        $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0
                }
                Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                    $Uri.AbsoluteUri -eq 'https://security.microsoft.us/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true' -and
                        $Headers['X-XSRF-TOKEN'] -eq 'sovereign+fixture' -and $Headers['X-Custom'] -eq 'fixture'
                }
                (Get-XdrCache -CacheKey XsrfToken -TenantId 'fixture').Value | Should -BeExactly 'sovereign+fixture'
                $script:session.Cookies.GetCookies([uri]'https://security.microsoft.com/')['XSRF-TOKEN'].Value | Should -BeExactly 'public-fixture'
            } finally {
                $script:session = $originalSession
                $script:headers = $originalHeaders
                $script:XdrCacheStore = $originalCache
                if ($originalBase) { $script:XdrBaseUrl = $originalBaseValue }
                else { Remove-Item -LiteralPath Variable:script:XdrBaseUrl -ErrorAction SilentlyContinue }
            }
        }
    }
}

Describe 'Azure Data Explorer ingestion status redirect policy' {
    BeforeAll {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.TimelineTestHelpers.ps1')
    }

    It 'handles HTTP <Status> with WaitForCompletion=<Wait> in one request' -ForEach @(
        @{ Status = 302; Wait = $false }
        @{ Status = 302; Wait = $true }
        @{ Status = 200; Wait = $false }
        @{ Status = 200; Wait = $true }
    ) {
        $server = Open-XdrTimelineLoopbackServer -State @{ Status = $Status } -Handler {
            param($Request, $State)
            if ($State.Status -eq 302 -and $Request.Path -ne '/result') {
                return @{ StatusCode = 302; Headers = @{ Location = '/result' } }
            }
            @{ StatusCode = 200; Body = '{"status":{"Succeeded":1}}' }
        }
        try {
            $connection = @{
                ClusterUri = [uri]$server.BaseUrl
                IngestionUri = [uri]$server.BaseUrl
                Database = 'fixture'
                AccessToken = 'fixture-token'
            }
            Mock Get-XdrAzureDataExplorerConnection { $connection } -ModuleName XDRInternals
            $arguments = @{
                TableName = 'FixtureTable'
                OperationId = 'fixture-operation'
                WaitForCompletion = $Wait
                TimeoutMinutes = 1
                PollingIntervalSeconds = 1
                ErrorAction = 'Stop'
            }
            if ($Status -eq 302) {
                if ($Wait) {
                    { Get-XdrAzureDataExplorerIngestionStatus @arguments } | Should -Throw '*Azure Data Explorer returned HTTP 302*'
                } else {
                    { Get-XdrAzureDataExplorerIngestionStatus @arguments } | Should -Throw
                }
            } else {
                $result = @(Get-XdrAzureDataExplorerIngestionStatus @arguments)
                $result | Should -HaveCount 1
                $result[0].Status | Should -BeExactly 'Succeeded'
            }
            $requests = $server.Requests.ToArray()
            $requests | Should -HaveCount 1
            $requests[0].Path | Should -BeExactly '/v1/rest/ingestion/queued/fixture/FixtureTable/fixture-operation'
        } finally {
            Close-XdrTimelineLoopbackServer -Server $server
        }
    }
}

Describe 'Exposure Management initiative paging through portal transport' {
    InModuleScope XDRInternals {
        It 'publishes complete catalogs before row one and retains the previous catalog on page two failure' {
            $stateNames = 'session', 'headers', 'XdrCacheStore', 'XdrBaseUrl', 'XdrRetainedBrowserProfilePath'
            $variables = $ExecutionContext.SessionState.PSVariable
            $saved = foreach ($name in $stateNames) {
                $path = "script:$name"
                $item = $variables.Get($path)
                @{ Path = $path; Exists = $null -ne $item; Value = $item.Value }
            }
            $blocked = [Collections.Generic.List[string]]::new()
            Mock Invoke-RestMethod { $blocked.Add('REST'); throw 'Unexpected REST request.' }
            Mock Invoke-WebRequest { $blocked.Add('web'); throw 'Unexpected web request.' }
            Mock Invoke-XdrRedirectCapturingWebRequest { $blocked.Add('adapter'); throw 'Unexpected adapter request.' }
            try {
                $script:session = $script:headers = $script:XdrRetainedBrowserProfilePath = $null
                $script:XdrCacheStore = @{}
                $script:XdrBaseUrl = 'https://security.microsoft.com'
                Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -TenantId tenant-a 6>$null
                $originalSession = $script:session
                $catalogUri = 'https://security.microsoft.com/apiproxy/mtp/posture/oversight/initiatives?highlights=false'
                $firstPage = "$catalogUri&pagination.pageNumber=1&pagination.numberOfPageRecords=100"
                $secondPage = "$catalogUri&calculationId=snap%2B1&pagination.pageNumber=2&pagination.numberOfPageRecords=100"
                $storageKey = "tenant-a_XdrExposureManagementInitiative_$catalogUri"
                $events = [Collections.Generic.List[string]]::new()
                $observe = {
                    param($Stage)
                    $entry = $script:XdrCacheStore[$storageKey]
                    $ids = if ($null -eq $entry) { 'absent' } else { $entry.Value.id -join ',' }
                    $events.Add("$Stage [$ids]")
                }
                $fixture = @{}
                Mock Invoke-RestMethod {
                    $page = if ($Uri.AbsoluteUri -ceq $firstPage) { 1 } else { 2 }
                    & $observe "dispatch $page"
                    $response = [pscustomobject]@{
                        page = $page
                        calculationId = 'snap+1'
                        results = @([pscustomobject]@{ id = "$($fixture.Batch)$page" })
                    }
                    # Observe the response when the real pager consumes it, after transport returns.
                    $response | Add-Member ScriptProperty recordsCount {
                        & $observe "response $($this.page)"
                        if ($fixture.Batch -eq 'bad' -and $this.page -eq 2) { return 3 }
                        return 2
                    }
                    $response
                } -ParameterFilter {
                    $Method -eq 'Get' -and $Uri.AbsoluteUri -cin $firstPage, $secondPage -and
                    [object]::ReferenceEquals($WebSession, $originalSession) -and
                    $Headers['x-tid'] -ceq 'tenant-a' -and $Headers['tenant-id'] -ceq 'tenant-a' -and
                    $Headers['X-XSRF-TOKEN'] -ceq 'fixture' -and $MaximumRedirection -eq 0 -and
                    ($PSVersionTable.PSVersion.Major -lt 6 -or $MaximumRetryCount -eq 0)
                }

                $read = {
                    param($Batch, [switch]$Force)
                    $events.Clear()
                    $fixture.Batch = $Batch
                    Get-XdrExposureManagementInitiative -Force:$Force | ForEach-Object { & $observe "row $($_.id)" }
                }
                $pages = {
                    param($Stored)
                    "dispatch 1 [$Stored]", "response 1 [$Stored]", "dispatch 2 [$Stored]", "response 2 [$Stored]"
                }

                $initial = @('row a1 [a1,a2]', 'row a2 [a1,a2]')
                & $read 'a'
                $events | Should -BeExactly ((& $pages 'absent') + $initial)
                & $read 'warm'
                $events | Should -BeExactly $initial

                $replacement = @('row b1 [b1,b2]', 'row b2 [b1,b2]')
                & $read 'b' -Force
                $events | Should -BeExactly ((& $pages 'a1,a2') + $replacement)
                $prior = $script:XdrCacheStore[$storageKey]
                { & $read 'bad' -Force } | Should -Throw '*page 2 or inconsistent record count*'
                $events | Should -BeExactly (& $pages 'b1,b2')
                [object]::ReferenceEquals($prior, $script:XdrCacheStore[$storageKey]) | Should -BeTrue
                $script:XdrCacheStore.Count | Should -Be 3
                & $read 'retained'
                $events | Should -BeExactly $replacement

                $recovered = @('row c1 [c1,c2]', 'row c2 [c1,c2]')
                & $read 'c' -Force
                $events | Should -BeExactly ((& $pages 'b1,b2') + $recovered)
                & $read 'warm'
                $events | Should -BeExactly $recovered
                Should -Invoke Invoke-RestMethod -Exactly -Times 8
            } finally {
                foreach ($entry in $saved) {
                    if ($entry.Exists) { $variables.Set($entry.Path, $entry.Value) }
                    else { $variables.Remove($entry.Path) }
                }
                $blocked | Should -BeNullOrEmpty
            }
        }
    }
}
