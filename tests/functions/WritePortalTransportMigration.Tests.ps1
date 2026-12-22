Describe 'Public cmdlet transitive portal transport guardrail' {
    It 'routes native HTTP calls from non-auth public cmdlets through the approved dispatch sites' {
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
        $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $findings = while ($pending.Count -gt 0) {
            $entry = $functions[$pending.Dequeue()]
            if (-not $visited.Add($entry.Name)) { continue }

            foreach ($command in $entry.Body.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $name = $command.GetCommandName() -replace '^.*\\', ''
                if ($name -and $functions.ContainsKey($name) -and $functions[$name].Name -notin $excluded) {
                    $pending.Enqueue($name)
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
                if ($literal.Extent.Text -notlike '*https://security.microsoft.com*') { continue }
                if ($entry.File -eq 'PortalTransport.ps1' -and $entry.Name -eq 'Get-XdrPortalBaseUrl' -and
                    $literal.Extent.Text -ceq "'https://security.microsoft.com'") { continue }
                "$($entry.File) line $($literal.Extent.StartLineNumber) hardcodes the public-cloud portal in $($entry.Name)"
            }
        }
        $findings | Should -BeNullOrEmpty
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
                Remove-Variable writeTransportOriginalState -Scope Script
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
            @{ Name = 'live response upload'; Verb = 'Post'; Path = '/apiproxy/mtp/liveResponseApi/library/upload_file?useV3Api=true'
                Command = {
                    $file = Join-Path $TestDrive 'fixture.ps1'
                    [IO.File]::WriteAllBytes($file, [byte[]]@(0, 255, 128, 13, 10))
                    New-XdrEndpointDeviceLiveResponseLibraryFile -FilePath $file -Description 'fixture' -HasParameters -Confirm:$false -ErrorAction Stop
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
                                $reply = "HTTP/1.1 302 Found`r`nLocation: /unexpected`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"
                                $bytes = [Text.Encoding]::ASCII.GetBytes($reply)
                                $stream.Write($bytes, 0, $bytes.Length)
                            } finally {
                                $client.Dispose()
                            }
                        }
                    }
                    $null = $server.AddScript($serve.ToString()).AddArgument($listener).AddArgument($finished)
                    $pending = $server.BeginInvoke()
                    { & $Command } | Should -Throw
                    $finished.Set()
                    @($server.EndInvoke($pending)) | Should -Be @("$($Verb.ToUpperInvariant()) $Path HTTP/1.1")
                    $server.Streams.Error | Should -BeNullOrEmpty
                } finally {
                    $finished.Set()
                    $listener.Stop()
                    $server.Dispose()
                    $finished.Dispose()
                }
            }
        }

        It 'preserves the active session, headers and sovereign cookie during the MTO group lookup and query' {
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
            $script:session.Cookies.GetCookies('https://security.microsoft.us')['qualification'].Value | Should -BeExactly 'synthetic'
            Should -Invoke Set-XdrConnectionSettings -Exactly -Times 0
            Should -Invoke Invoke-RestMethod -Exactly -Times 3 -ParameterFilter {
                $Headers['x-fixture'] -ceq 'custom' -and $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { $Uri.Host -eq 'security.microsoft.us' }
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
