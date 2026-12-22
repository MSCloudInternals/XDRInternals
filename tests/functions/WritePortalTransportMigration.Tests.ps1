Describe 'Public cmdlet transitive portal transport guardrail' {
    BeforeAll {
        function Find-PortalTransportViolation {
            param([string]$Probe)

            $moduleRoot = Join-Path $PSScriptRoot '../../XDRInternals'
            $publicPath = (Resolve-Path -LiteralPath (Join-Path $moduleRoot 'functions')).Path
            $internalPath = Join-Path $moduleRoot 'internal/functions'
            $excluded = @(
                'Get-XdrEndpointDeviceTimeline', 'Export-XdrEndpointDeviceTimeline'
                'Connect-XdrByBrowser', 'Connect-XdrByCredential', 'Connect-XdrByEstsCookie'
                'Connect-XdrByPhoneSignIn', 'Connect-XdrBySoftwarePasskey', 'Connect-XdrBySSO'
                'Connect-XdrByTemporaryAccessPass', 'Set-XdrConnectionSettings', 'Invoke-XdrRestMethod'
            )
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
                        $file.BaseName -eq $definition.Name -and $definition.Name -notin $excluded) {
                        $pending.Enqueue($definition.Name)
                    }
                }
            }
            $pending.Count | Should -BeGreaterThan 100
            if ($Probe) {
                $pending.Clear()
                $functions['Invoke-TestPortalCaller'] = @{
                    Name = 'Invoke-TestPortalCaller'
                    File = 'Caller.ps1'
                    Body = [System.Management.Automation.Language.Parser]::ParseInput('Invoke-TestPortalProbe', [ref]$null, [ref]$null)
                }
                $functions['Invoke-TestPortalProbe'] = @{
                    Name = 'Invoke-TestPortalProbe'
                    File = 'Probe.ps1'
                    Body = [System.Management.Automation.Language.Parser]::ParseInput($Probe, [ref]$null, [ref]$null)
                }
                $pending.Enqueue('Invoke-TestPortalCaller')
            }

            $dispatch = @{
                'Invoke-XdrPortalRequest' = @('Invoke-RestMethod @request', 'Invoke-WebRequest @request -SkipHttpErrorCheck:$SkipHttpErrorCheck')
                'Invoke-XdrRedirectCapturingWebRequest' = @('Invoke-WebRequest @request -ErrorVariable transportErrors')
                # Reports consumes the native status and response headers in the dispatch scope.
                'Invoke-XdrKustainerRestRequest' = @('Invoke-RestMethod @request')
                'Send-XdrAzureDataExplorerBlobUpload' = @('Invoke-WebRequest -UseBasicParsing -Uri $BlobUri -Method Put -InFile $FilePath -Headers $headers -ContentType $contentType -ErrorAction Stop -Verbose:$false')
                'Invoke-XdrReportRequest' = @('Invoke-RestMethod @request -StatusCodeVariable httpStatus -ResponseHeadersVariable responseHeaders')
                # Action-result downloads use external SAS URLs and omit portal credentials.
                'Get-XdrEndpointDeviceActionResult' = @('Invoke-WebRequest -Uri $downloadUri -OutFile $outFile')
            }
            $dispatchFiles = @{
                'Invoke-XdrPortalRequest' = 'PortalTransport.ps1'
                'Invoke-XdrRedirectCapturingWebRequest' = 'PortalTransport.ps1'
                'Invoke-XdrKustainerRestRequest' = 'Kustainer.ps1'
                'Send-XdrAzureDataExplorerBlobUpload' = 'AzureDataExplorer.ps1'
                'Invoke-XdrReportRequest' = 'Reports.ps1'
                'Get-XdrEndpointDeviceActionResult' = 'Get-XdrEndpointDeviceActionResult.ps1'
            }
            # These callbacks come from fixed worker code, typed scriptblock parameters, or recursive local helpers.
            $dynamicCallbacks = @{
                'Export-XdrCloudAppsActivityTimeline.ps1' = @('Export-XdrCloudAppsActivityTimeline: ([scriptblock]::Create($WorkerText))')
                'Get-XdrCloudAppsActivityTimeline.ps1' = @('Get-XdrCloudAppsActivityTimeline: $invokeWorker')
                'Invoke-XdrRateLimitedBatch.ps1' = @('Invoke-XdrRateLimitedBatch: $BatchStartedScript', 'Invoke-XdrRateLimitedBatch: $ItemCompletedScript')
                'TimelineCommon.ps1' = @('Test-XdrTimelineRegularSidecar: $testFileType', 'Open-XdrTimelinePrivatePartialFile: $mktemp')
                'PortalTransport.ps1' = @('Invoke-XdrPaginatedPortalRequest: $BuildUri')
                'Export-XdrToSentinel.ps1' = @('Test-XdrSentinelRecordDepth: $inspect')
                'AzureDataExplorer.ps1' = @('Select-XdrAzureDataExplorerDiscoveredValue: $DisplayScript')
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
                'Invoke-XdrLiveResponsePollRequest' = @{
                    File = 'LiveResponse.ps1'
                    Policy = '$handler.AllowAutoRedirect=$false'
                    Calls = @('[Net.Http.HttpClient]::new($handler)', '$client.SendAsync($message,$cancel.Token)')
                }
                'Invoke-XdrRedirectCapturingWebRequest' = @{
                    File = 'PortalTransport.ps1'
                    Policy = '$legacyRequest.AllowAutoRedirect=$MaximumRedirection-gt0'
                    Calls = @('[Net.HttpWebRequest]::Create($Uri)', '$legacyRequest.GetResponse()')
                }
            }
            $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            while ($pending.Count -gt 0) {
                $entry = $functions[$pending.Dequeue()]
                if (-not $visited.Add($entry.Name)) { continue }

                $assignments = $entry.Body.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)
                foreach ($command in $entry.Body.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                    $name = $command.GetCommandName() -replace '^.*\\', ''
                    if ($name -and $functions.ContainsKey($name) -and $functions[$name].Name -notin $excluded) {
                        $pending.Enqueue($name)
                    }
                    if ($name -eq 'Set-XdrConnectionSettings' -and
                        ($command.CommandElements.ParameterName -match '^Reset' -or $command.CommandElements.Splatted -contains $true)) {
                        "$($entry.File) line $($command.Extent.StartLineNumber) can reset the portal session in $($entry.Name)"
                    }
                    if (-not $name) {
                        $target = $command.CommandElements[0]
                        $bindings = @($assignments | Where-Object { $_.Left.Extent.Text -eq $target.Extent.Text })
                        $scriptblockBindings = @($bindings | Where-Object {
                            $_.Right.Expression -is [System.Management.Automation.Language.ScriptBlockExpressionAst]
                        })
                        if ($target -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst] -and
                            "$($entry.Name): $($target.Extent.Text)" -cnotin $dynamicCallbacks[$entry.File] -and
                            ($scriptblockBindings.Count -eq 0 -or $bindings.Count -ne $scriptblockBindings.Count)) {
                            "$($entry.File) line $($command.Extent.StartLineNumber) invokes a dynamic command in $($entry.Name): $($target.Extent.Text)"
                        }
                    }
                    if ($name -in 'Invoke-Expression', 'iex') {
                        "$($entry.File) line $($command.Extent.StartLineNumber) evaluates a dynamic command in $($entry.Name)"
                    }
                    if ($name -eq 'Invoke-XdrRestMethod') {
                        "$($entry.File) line $($command.Extent.StartLineNumber) calls the generic REST wrapper in $($entry.Name)"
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
                        $functions[$literal.Value].Name -notin $excluded) {
                        $pending.Enqueue($literal.Value)
                    }
                    $text = $literal.Value
                    if ($entry.File -eq 'PortalTransport.ps1' -and $entry.Name -eq 'Get-XdrPortalBaseUrl' -and
                        $text -ceq 'https://security.microsoft.com') { continue }
                    if ($entry.File -eq 'Invoke-XdrMtoAdvancedHunting.ps1' -and $entry.Name -eq 'Invoke-XdrMtoAdvancedHunting') {
                        if ($text -ceq 'security.microsoft.com' -and
                            $literal.Parent.Extent.Text -ceq '$portalOrigin.Host -ne ''security.microsoft.com''') { continue }
                        if ($text -ceq 'https://mto.security.microsoft.com' -and
                            $literal.Parent.Parent.Extent.Text -ceq '$mtoBaseUrl = ''https://mto.security.microsoft.com''') { continue }
                    }
                    if ($text -match '(?i)(?<![a-z0-9.-])(?:[a-z0-9-]+\.)*security\.microsoft\.com(?![a-z0-9.-])') {
                        "$($entry.File) line $($literal.Extent.StartLineNumber) hardcodes the public-cloud portal in $($entry.Name)"
                    }
                }
            }
        }
    }

    It 'routes HTTP calls from non-auth public cmdlets through the approved dispatch sites' {
        Find-PortalTransportViolation | Should -BeNullOrEmpty
    }

    It 'rejects an injected <Kind>' -ForEach @(
        @{ Kind = 'session reset'; Probe = 'Set-XdrConnectionSettings -ResetWebSession'; Message = '*can reset the portal session*' }
        @{ Kind = 'HttpClient call'; Probe = '[Net.Http.HttpClient]::new().GetAsync($Uri)'; Message = '*unapproved .NET HTTP dispatch*' }
        @{ Kind = 'HttpClient send'; Probe = '$client.Send($request)'; Message = '*unapproved .NET HTTP dispatch*' }
        @{ Kind = 'HttpClient async send'; Probe = '$client.SendAsync($request)'; Message = '*unapproved .NET HTTP dispatch*' }
        @{ Kind = 'commercial subdomain'; Probe = "'https://mto.security.microsoft.com/apiproxy/test'"; Message = '*hardcodes the public-cloud portal*' }
        @{ Kind = 'constructed native command'; Probe = '& ("Invoke-" + "RestMethod") -Uri $Uri'; Message = '*invokes a dynamic command*' }
        @{ Kind = 'variable native command'; Probe = '$Command = "Invoke-" + "RestMethod"; & $Command -Uri $Uri'; Message = '*invokes a dynamic command*' }
    ) {
        @(Find-PortalTransportViolation -Probe $Probe | Where-Object { $_ -like 'Probe.ps1*' -and $_ -like $Message }).Count |
            Should -BeGreaterThan 0
    }
}

Describe 'Migrated write and specialized portal requests' {
    InModuleScope XDRInternals {
        BeforeEach {
            $script:writeTransportOriginalState = @{
                Session = $script:session
                Headers = $script:headers
                BaseUrl = $script:XdrBaseUrl
                LiveResponse = $script:LiveResponseSession
            }
            $script:XdrBaseUrl = 'https://security.microsoft.us/'
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:session.MaximumRedirection = 4
            $script:session.MaximumRetryCount = 2
            $script:session.Cookies.Add([Net.Cookie]::new('qualification', 'synthetic', '/', 'security.microsoft.us'))
            $script:writeTransportOriginalState.FixtureSessionHeaders = $script:session.Headers
            $script:headers = @{ 'x-tid' = '11111111-1111-1111-1111-111111111111'; 'tenant-id' = '11111111-1111-1111-1111-111111111111'; 'x-fixture' = 'custom' }
            $script:LiveResponseSession = $null
            Mock Update-XdrConnectionSettings {}
            Mock Get-XdrCache {}
            Mock Set-XdrCache {}
            Mock Clear-XdrCache {}
            Mock Get-XdrIdentityExclusionPageSet {}
            Mock Get-XdrEndpointDevice {
                [pscustomobject]@{ ComputerDnsName = 'fixture'; LastSeen = '2026-01-01T00:00:00Z'; OsPlatform = 'Windows' }
            }
        }

        AfterEach {
            try {
                [object]::ReferenceEquals($script:session.Headers, $script:writeTransportOriginalState.FixtureSessionHeaders) | Should -BeTrue
                $script:session.Headers.Count | Should -Be 0
                $script:session.MaximumRedirection | Should -Be 4
                $script:session.MaximumRetryCount | Should -Be 2
                $script:headers.Count | Should -Be 3
                $script:headers['x-fixture'] | Should -BeExactly 'custom'
            } finally {
                $script:session = $script:writeTransportOriginalState.Session
                $script:headers = $script:writeTransportOriginalState.Headers
                $script:XdrBaseUrl = $script:writeTransportOriginalState.BaseUrl
                $script:LiveResponseSession = $script:writeTransportOriginalState.LiveResponse
                $script:writeTransportOriginalState = $null
            }
        }

        Context '<Name>' -ForEach @(
            @{ Name = 'query encoding'; Verb = 'Post'; Path = '/apiproxy/hunting/huntingService/queries/encode'
                Command = { ConvertTo-XdrEncodedAdvancedHuntingQuery 'print 1' -ErrorAction Stop } }
            @{ Name = 'query validation'; Verb = 'Post'; Path = '/apiproxy/hunting/huntingService/rules/validateQuery'
                Command = { Invoke-XdrHuntingQueryValidation -QueryText 'print 1' -ErrorAction Stop } }
            @{ Name = 'device asset value'; Verb = 'Post'; Path = '/apiproxy/mtp/ndr/machines/assetValues'
                Command = { Set-XdrEndpointDeviceAssetValue -DeviceId ('a' * 40) -AssetValue High -Confirm:$false -ErrorAction Stop } }
            @{ Name = 'attack disruption exclusion'; Verb = 'Get'; Path = '/apiproxy/mtp/exclusionsApi/exclusions/IP'; Raw = $true
                Command = { Invoke-XdrAttackDisruptionIpExclusionChange -Rule @{ name = 'fixture' } } }
            @{ Name = 'custom collection rule recovery'; Verb = 'Get'; Path = '/apiproxy/mtp/mdeCustomCollection/rules'
                Command = {
                    $connection = Get-XdrPortalConnectionSnapshot
                    $rule = [pscustomobject]@{ scope = 'Tags'; ruleId = 'fixture'; version = 1; updateKey = 'fixture' }
                    Resolve-XdrCustomCollectionRuleTagPayload -Scope Tags -ExistingRule $rule -RefreshMissingTags -Connection $connection -RequestHeaders $connection.Headers.Clone() -RuleName fixture
                } }
            @{ Name = 'alert search'; Verb = 'Get'; Path = '/apiproxy/mtp/alerts/searchAlertTitlesandId?searchTerm=fixture&limit=10'
                Command = { Get-XdrAlertSearch -SearchTerm fixture -ErrorAction Stop } }
            @{ Name = 'incident search'; Verb = 'Get'; Path = '/apiproxy/mtp/incidentSearch?term=fixture&pageSize=10'
                Command = { Get-XdrIncidentSearch -Term fixture -PageSize 10 -ErrorAction Stop } }
            @{ Name = 'identity exclusion'; Verb = 'Post'; Path = '/apiproxy/aatp/api/workspace/configuration/exclusion/Global'
                Command = { Invoke-XdrIdentityMembershipExclusionChange -Scope Global -Action Add -ExclusionType DomainName -Targets 'example.test' } }
            @{ Name = 'isolation rule organization'; Verb = 'Get'; Path = '/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true'; Raw = $true
                Command = { Get-XdrIsolationAllowRuleOrganization -Connection (Get-XdrPortalConnectionSnapshot) } }
            @{ Name = 'live response creation'; Verb = 'Post'; Path = '/apiproxy/mtp/liveResponseApi/create_session?useV3Api=true&tenantIds=undefined'
                Command = { Connect-XdrEndpointDeviceLiveResponse -DeviceId ('a' * 40) -Confirm:$false -ErrorAction Stop } }
            @{ Name = 'cancel device action'; Verb = 'Post'; AmbiguousWrite = $true
                Path = '/apiproxy/mtp/responseApiPortal/requests/cancelbyid?requestGuid=11111111-2222-3333-4444-555555555555&comment=fixture'
                Command = {
                    param($CommandOptions = @{})
                    Stop-XdrEndpointDeviceAction -RequestGuid '11111111-2222-3333-4444-555555555555' -Comment fixture -Confirm:$false -ErrorAction Stop @CommandOptions
                } }
            @{ Name = 'live response upload'; AmbiguousWrite = $true; Verb = 'Post'; Path = '/apiproxy/mtp/liveResponseApi/library/upload_file?useV3Api=true'
                Command = {
                    param($CommandOptions = @{})
                    $file = Join-Path $TestDrive 'fixture.ps1'
                    [IO.File]::WriteAllBytes($file, [byte[]]@(0, 255, 128, 13, 10))
                    New-XdrEndpointDeviceLiveResponseLibraryFile -FilePath $file -Description 'fixture' -HasParameters -Confirm:$false -ErrorAction Stop @CommandOptions
                } }
        ) {
            It 'uses the sovereign portal and isolates native request headers' {
                $native = if ($Raw) { 'Invoke-WebRequest' } else { 'Invoke-RestMethod' }
                Mock $native {
                    $WebSession.Headers['x-fixture'] = $Headers['x-fixture']
                    if ($Raw) { return [pscustomobject]@{ StatusCode = 302 } }
                    throw 'fixture HTTP 302'
                }
                $failure = { & $Command } | Should -Throw -PassThru
                $failure.Exception.ToString() | Should -Match '302'
                Should -Invoke $native -Exactly -Times 1 -ParameterFilter {
                    $Uri.AbsoluteUri -ceq "https://security.microsoft.us$Path" -and $Method -eq $Verb -and
                    $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0 -and
                    [object]::ReferenceEquals($WebSession, $script:session) -and $Headers['x-fixture'] -ceq 'custom'
                }
            }

            It 'rejects a native HTTP 302 without dispatching to its Location' {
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
                                $stream.ReadTimeout = 3000
                                $reader = [IO.StreamReader]::new($stream)
                                $reader.ReadLine()
                                while ($reader.ReadLine()) {}
                                $body = '{"requestId":"ok"}'
                                $reply = "HTTP/1.1 302 Found`r`nLocation: /unexpected`r`nContent-Type: application/json`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n$body"
                                $bytes = [Text.Encoding]::ASCII.GetBytes($reply)
                                $stream.Write($bytes, 0, $bytes.Length)
                            } finally {
                                $client.Dispose()
                            }
                        }
                    }
                    $null = $server.AddScript($serve.ToString()).AddArgument($listener).AddArgument($finished)
                    $pending = $server.BeginInvoke()
                    $priorErrors = @($global:Error)
                    $script:redirectWriteErrors = @()
                    $commandOptions = @{}
                    if ($AmbiguousWrite) { $commandOptions.ErrorVariable = 'script:redirectWriteErrors' }
                    $failure = { & $Command $commandOptions } | Should -Throw -PassThru
                    if ($AmbiguousWrite) {
                        $failure.Exception.Message | Should -Match 'HTTP 302.*write outcome is unconfirmed.*Verify the current state in the original tenant before retrying'
                        $failure.ToString() | Should -Not -Match 'requestId'
                        $failure.ErrorDetails.Message | Should -Not -Match 'requestId'
                        $newErrors = @($global:Error | Where-Object { $_ -notin $priorErrors })
                        $captured = @($script:redirectWriteErrors | ForEach-Object { $_ })
                        $captured | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | Should -Not -BeNullOrEmpty
                        foreach ($record in $newErrors + $captured) {
                            $record.ErrorDetails.Message | Should -Not -Match 'requestId|"ok"'
                            $record.ToString() | Should -Not -Match 'requestId|"ok"'
                            "$($record.Exception)" | Should -Not -Match 'requestId|"ok"'
                        }
                    }
                    $finished.Set()
                    @($server.EndInvoke($pending)) | Should -Be @("$($Verb.ToUpperInvariant()) $Path HTTP/1.1")
                    $server.Streams.Error | Should -BeNullOrEmpty
                } finally {
                    $script:redirectWriteErrors = $null
                    $finished.Set()
                    $listener.Stop()
                    $server.Dispose()
                    $finished.Dispose()
                }
            }
        }

        It 'rejects <Origin> before any MTO or session refresh request' -ForEach @(
            @{ Origin = 'https://security.microsoft.us/' }
            @{ Origin = 'https://custom.example.test/' }
            @{ Origin = 'http://security.microsoft.com' }
            @{ Origin = 'https://security.microsoft.com:8443/' }
            @{ Origin = 'https://security.microsoft.com@custom.example.test/' }
        ) {
            $script:XdrBaseUrl = $Origin
            Mock Invoke-RestMethod { throw 'unexpected MTO request' }
            Mock Invoke-WebRequest { throw 'unexpected portal request' }
            { Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -TenantGroup fixture } |
                Should -Throw '*supported only on the commercial Defender portal*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
            Should -Invoke Invoke-WebRequest -Exactly -Times 0
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 0
        }

        It 'preserves the active commercial session, headers and cookie during the MTO group lookup and query' {
            $script:XdrBaseUrl = 'https://security.microsoft.com/'
            $script:session.Cookies.Add([Net.Cookie]::new('qualification', 'commercial-fixture', '/', 'security.microsoft.com'))
            $headerSnapshot = $script:headers.Clone()
            $originalSession = $script:session
            $originalHeaders = $script:headers
            Mock Set-XdrConnectionSettings { throw 'unexpected connection reset' }
            Mock Invoke-RestMethod {
                foreach ($key in $Headers.Keys) { $WebSession.Headers[$key] = $Headers[$key] }
                $id = $script:headers['x-tid']
                switch -Wildcard ($Uri.AbsolutePath) {
                    '*/TenantPicker' { @{ tenantInfoList = @([pscustomobject]@{ tenantId = $id; lostAccess = $false }) } }
                    '*/tenantGroups' { [pscustomobject]@{ name = 'fixture'; exposedTargetTenantsInfo = @(@{ tenantId = $id }) } }
                    '*/queryExecutor' {
                        @{
                            result = @{ Schema = @(); Results = @() }
                            metadata = @{ responses = [pscustomobject]@{ $id = @(@{ status = 200; errorCode = 'OK' }) } }
                        }
                    }
                }
            }
            $null = Invoke-XdrMtoAdvancedHunting -QueryText 'print 1' -TenantGroup fixture -ErrorAction Stop
            [object]::ReferenceEquals($originalSession, $script:session) | Should -BeTrue
            [object]::ReferenceEquals($originalHeaders, $script:headers) | Should -BeTrue
            $script:session.Cookies.GetCookies('https://security.microsoft.com')['qualification'].Value | Should -BeExactly 'commercial-fixture'
            $script:headers.Count | Should -Be $headerSnapshot.Count
            foreach ($key in $headerSnapshot.Keys) {
                $script:headers[$key] | Should -BeExactly $headerSnapshot[$key]
            }
            Should -Invoke Set-XdrConnectionSettings -Exactly -Times 0
            Should -Invoke Invoke-RestMethod -Exactly -Times 3 -ParameterFilter {
                $Headers['x-fixture'] -ceq 'custom' -and $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { $Uri.Host -eq 'security.microsoft.com' }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Uri.Host -eq 'mto.security.microsoft.com' -and $Uri.AbsolutePath -like '*/tenantGroups' -and $Headers['mtoproxyurl'] -ceq 'MTO'
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Uri.Host -eq 'mto.security.microsoft.com' -and $Uri.AbsolutePath -like '*/queryExecutor' -and
                ($Headers['mto-context'] | ConvertFrom-Json).targetTenantIds[0] -eq $script:headers['x-tid']
            }
        }

        It 'creates and polls a live response session and saves raw binary data from the sovereign portal' {
            Mock Get-Command {} -ParameterFilter { $Name -eq 'Set-PSReadLineKeyHandler' }
            $outputFile = Join-Path $TestDrive 'download.bin'
            $prompts = [Collections.Generic.Queue[string]]::new()
            $prompts.Enqueue('getfile fixture.bin')
            $prompts.Enqueue($outputFile)
            $prompts.Enqueue('exit')
            Mock Read-Host { $prompts.Dequeue() }
            Mock Disconnect-XdrEndpointDeviceLiveResponse {}
            Mock Invoke-XdrEndpointDeviceLiveResponseCommand { @{ status = 1; context = @{ download_token = 'a+/=' } } }
            Mock Invoke-WebRequest {
                $WebSession.Headers['x-fixture'] = $Headers['x-fixture']
                @{
                    StatusCode = 200
                    Headers = @{ 'Content-Type' = 'application/octet-stream' }
                    RawContentStream = [IO.MemoryStream]::new([byte[]]@(0, 255, 128, 13, 10))
                }
            }
            Mock Invoke-XdrLiveResponsePollRequest {
                switch -Wildcard ([string]$Uri) {
                    '*/commands/?*' { @{ command_id = 'initial-command'; status = 1 } }
                    '*/sessions/*' { @{ session_status = 'Connected' } }
                }
            }
            Mock Invoke-RestMethod {
                $WebSession.Headers['x-fixture'] = $Headers['x-fixture']
                @{ session_id = 'fixture-session' }
            }
            Connect-XdrEndpointDeviceLiveResponse -DeviceId ('a' * 40) -Confirm:$false -ErrorAction Stop
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Uri.Host -eq 'security.microsoft.us' -and $Uri.AbsolutePath -like '*/create_session' -and
                ($Body | ConvertFrom-Json).machine_id -ceq ('a' * 40) -and
                ($Body | ConvertFrom-Json -DateKind String).machine_last_seen -ceq '2026-01-01T00:00:00Z'
            }
            Should -Invoke Invoke-XdrLiveResponsePollRequest -Exactly -Times 1 -ParameterFilter {
                $Uri.Host -eq 'security.microsoft.us' -and $Uri.AbsolutePath -ceq '/apiproxy/mtp/liveResponseApi/sessions/fixture-session'
            }
            Should -Invoke Invoke-XdrLiveResponsePollRequest -Exactly -Times 1 -ParameterFilter {
                [string]$Uri -like 'https://security.microsoft.us/*/get_command_definitions?session_id=fixture-session*'
            }
            [IO.File]::ReadAllBytes($outputFile) | Should -Be ([byte[]]@(0, 255, 128, 13, 10))
            Should -Invoke Invoke-WebRequest -Exactly -Times 1 -ParameterFilter {
                $Uri.AbsoluteUri -ceq 'https://security.microsoft.us/apiproxy/mtp/liveResponseApi/download_file?token=a%2B%2F%3D&session_id=fixture-session&useV2Api=false&useV3Api=true' -and
                $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0 -and -not $SkipHttpErrorCheck
            }
        }

        It 'preserves live response multipart boundaries, binary bytes, metadata and the upload response' {
            $file = Join-Path $TestDrive 'fixture.ps1'
            $bytes = [byte[]]@(0, 255, 128, 13, 10)
            [IO.File]::WriteAllBytes($file, $bytes)
            Mock Invoke-RestMethod {
                $WebSession.Headers['x-fixture'] = $Headers['x-fixture']
                $Body.GetType() | Should -Be ([byte[]])
                $boundary = $ContentType -replace '^multipart/form-data; boundary=', ''
                $wire = [Text.Encoding]::Latin1.GetString($Body)
                $wire | Should -BeLike "--${boundary}`r`nContent-Disposition: form-data; name=`"file[[]]`"; filename=`"fixture.ps1`"*"
                $binaryOffset = $wire.IndexOf("`r`n`r`n") + 4
                $Body[$binaryOffset..($binaryOffset + 4)] | Should -Be ([byte[]]@(0, 255, 128, 13, 10))
                $suffix = $wire.Substring($binaryOffset + 5)
                $suffix | Should -BeExactly ("`r`n--$boundary`r`n" +
                    "Content-Disposition: form-data; name=`"file_fields`"`r`n`r`n" +
                    '{"description":"fixture","has_parameters":true,"parameters_description":null,"override_if_exists":true}' +
                    "`r`n--$boundary--`r`n")
                @{ uploaded = 'fixture.ps1' }
            }
            $result = New-XdrEndpointDeviceLiveResponseLibraryFile -FilePath $file -Description fixture -HasParameters -OverrideIfExists -Confirm:$false -ErrorAction Stop
            $result.uploaded | Should -BeExactly 'fixture.ps1'
            Should -Invoke Clear-XdrCache -Exactly -Times 1 -ParameterFilter { $CacheKey -eq 'XdrLiveResponseLibrary' }
        }
    }
}
