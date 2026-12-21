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
