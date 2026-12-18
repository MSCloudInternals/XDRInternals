Describe 'Confirmed Defender portal mutations' {
    InModuleScope XDRInternals {
        BeforeEach {
            Mock Update-XdrConnectionSettings {}
            Mock Get-XdrEndpointFeatureConfiguration { [pscustomobject]@{ MagellanOptOut = $true } } -ParameterFilter { $Area -eq 'AdvancedFeatures' }
            Mock Get-XdrEndpointFeatureConfiguration { [pscustomobject]@{ AutomatedIrLiveResponse = $false } } -ParameterFilter { $Area -eq 'LiveResponse' }
            Mock Get-XdrEndpointDevice {
                [pscustomobject]@{ ComputerDnsName = 'synthetic.example.invalid'; OsPlatform = 'Windows'; SenseClientVersion = 'fixture' }
            }
            $script:redirectMutationBody = $null
            Mock Invoke-XdrPortalWriteRequest {
                $script:redirectMutationBody = $Body
                [pscustomobject]@{ requestId = 'original' }
            }
        }

        It 'submits the confirmed <setting> setting once with its original method and body' -ForEach @(
            @{ setting='DeviceDiscovery'; value=$true; verb='Post'; path='*/SaveAdvancedFeaturesSetting'; field='MagellanOptOut'; expected=$false }
            @{ setting='LiveResponse'; value=$true; verb='Patch'; path='*/update_properties?*'; field='properties'; expected=@{AutomatedIrLiveResponse=$true} }
            @{ setting='PreviewFeatures'; value=$true; verb='Post'; path='*/SavePreviewExperienceSetting?*'; field='IsOptIn'; expected=$true }
            @{ setting='PurviewSharing'; value=$true; verb='Post'; path='*/alertSharing/status/'; field=$null; expected=$true }
            @{ setting='MicrosoftIntuneConnection'; value=$true; verb='Post'; path='*/intune/provision'; field='timeout'; expected=60000 }
            @{ setting='AuthenticatedTelemetry'; value=$true; verb='Post'; path='*/allownonauthsense'; field='allowNonAuthenticatedSense'; expected='true' }
        ) {
            $settings = @{ $setting = $value }
            Set-XdrEndpointAdvancedFeatures @settings -Confirm:$false
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1 -ParameterFilter {
                $Method -eq $verb -and $Uri -like $path
            }
            $payload = $script:redirectMutationBody | ConvertFrom-Json -AsHashtable
            if ($null -eq $field) { $payload | Should -Be $expected }
            elseif ($field -eq 'properties') { $payload.properties.AutomatedIrLiveResponse | Should -Be $expected.AutomatedIrLiveResponse }
            else { $payload[$field] | Should -Be $expected }
        }

        It 'submits the confirmed <action> endpoint action once and preserves its response' -ForEach @(
            @{ action='Scan'; value='Quick'; type='ScanRequest' }
            @{ action='Isolate'; value='Full'; type='IsolationRequest' }
            @{ action='ReleaseFromIsolation'; value=$true; type='IsolationRequest' }
            @{ action='RestrictAppExecution'; value=$true; type='RestrictExecutionRequest' }
            @{ action='RemoveAppExecutionRestriction'; value=$true; type='RestrictExecutionRequest' }
            @{ action='CollectInvestigationPackage'; value=$true; type='ForensicsRequest' }
            @{ action='CollectSupportLogs'; value=$true; type='LogsCollectionRequest' }
            @{ action='StartTroubleshoot'; value=$true; type='TroubleshootRequest' }
            @{ action='StopTroubleshoot'; value=$true; type='TroubleshootRequest' }
        ) {
            $deviceId = '1' * 40
            $parameters = @{ $action = $value }
            $result = Invoke-XdrEndpointDeviceAction -DeviceId $deviceId @parameters -Comment 'synthetic' -Confirm:$false
            $result.requestId | Should -Be 'original'
            $result.PSObject.TypeNames[0] | Should -Be 'XdrEndpointDeviceActionResult'
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1 -ParameterFilter {
                $Uri -like '*/requests/create' -and $Method -eq 'Post'
            }
            $payload = $script:redirectMutationBody | ConvertFrom-Json
            $payload.MachineId | Should -Be $deviceId
            $payload.Type | Should -Be $type
            if ($action -eq 'Scan') { $payload.Params.ScanType | Should -Be 'Quick' }
        }

        It 'does not export or dispatch the retired manual investigation action' {
            Get-Command -Name Invoke-XdrEndpointDeviceAutomatedInvestigation -Module XDRInternals -ErrorAction SilentlyContinue |
                Should -BeNullOrEmpty
            $command = Get-Command Invoke-XdrEndpointDeviceAction
            $command.ParameterSets.Name | Should -Not -Contain 'StartInvestigation'
            $command.ParameterSets.Name | Should -Contain 'CollectInvestigationPackage'

            {
                Invoke-XdrEndpointDeviceAction -DeviceId ('1' * 40) -StartInvestigation -Confirm:$false -ErrorAction Stop
            } | Should -Throw '*StartInvestigation*'
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
        }

        It 'retains the existing conflict message for a scan already in progress' {
            Mock Invoke-XdrPortalWriteRequest {
                $failure = [System.Management.Automation.ErrorRecord]::new(
                    [InvalidOperationException]::new('Conflict'),
                    'SyntheticConflict', 'InvalidOperation', $null
                )
                $failure.ErrorDetails = [System.Management.Automation.ErrorDetails]::new(
                    '{"error":{"code":"ActiveRequestAlreadyExists","message":"synthetic backend conflict"}}'
                )
                throw $failure
            }
            {
                Invoke-XdrEndpointDeviceAction -DeviceId ('1' * 40) -Scan Quick -Confirm:$false -ErrorAction Stop
            } | Should -Throw '*already pending or running*synthetic backend conflict*'
        }

        It 'reports a redirected <operation> without success output or a retry' -ForEach @(
            @{operation='setting'}
            @{operation='scan'}
        ) {
            Mock Invoke-XdrPortalWriteRequest {
                throw 'Defender returned HTTP 307. The write outcome is unconfirmed.'
            }
            $errors = @()
            if ($operation -eq 'setting') {
                $output = @(Set-XdrEndpointAdvancedFeatures -DeviceDiscovery:$true -Confirm:$false -ErrorAction SilentlyContinue -ErrorVariable errors 6>&1)
            }
            else {
                $output = @(Invoke-XdrEndpointDeviceAction -DeviceId ('1' * 40) -Scan Quick -Confirm:$false -ErrorAction SilentlyContinue -ErrorVariable errors)
            }
            $output | Should -BeNullOrEmpty
            $errors[-1].Exception.Message | Should -Match 'HTTP 307.*unconfirmed'
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1
        }

        It 'does not submit an Advanced Features change or device scan under WhatIf' {
            Set-XdrEndpointAdvancedFeatures -DeviceDiscovery:$true -WhatIf
            Invoke-XdrEndpointDeviceAction -DeviceId ('1' * 40) -Scan Quick -WhatIf
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
        }
    }
}

Describe 'Confirmed Defender portal mutation transport' {
    InModuleScope XDRInternals {
        It 'handles original HTTP <status> for <verb> and preserves a redirected read on the same session' -ForEach @(
            @{ status=302; verb='Post'; originalLimit=-1; originalRetries=0 }
            @{ status=307; verb='Patch'; originalLimit=2; originalRetries=0 }
            @{ status=200; verb='Post'; originalLimit=-1; originalRetries=0 }
            @{ status=409; verb='Post'; originalLimit=2; originalRetries=1 }
            @{ status=307; verb='Delete'; originalLimit=2; originalRetries=1 }
            @{ status=503; verb='Delete'; originalLimit=2; originalRetries=1 }
        ) {
            $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
            $server = [powershell]::Create()
            $finished = [Threading.ManualResetEventSlim]::new($false)
            try {
                $listener.Start()
                $origin = "http://127.0.0.1:$($listener.LocalEndpoint.Port)"
                $serve = {
                    param($Listener, $Finished, $WriteStatus, $ReadRetries)
                    $requests = [System.Collections.Generic.List[object]]::new()
                    $readCount = 0
                    while (-not $Finished.IsSet) {
                        if (-not $Listener.Pending()) {
                            Start-Sleep -Milliseconds 15
                            continue
                        }
                        $client = $Listener.AcceptTcpClient()
                        try {
                            $stream = $client.GetStream()
                            $stream.ReadTimeout = 5000
                            $reader = [IO.StreamReader]::new($stream)
                            $method, $path, $null = $reader.ReadLine() -split ' '
                            $length = 0
                            $cookie = $null
                            $marker = $null
                            while ($line = $reader.ReadLine()) {
                                if ($line -match '^Content-Length:\s*(\d+)$') { $length = [int]$Matches[1] }
                                if ($line -match '^Cookie:\s*(.+)$') { $cookie = $Matches[1] }
                                if ($line -match '^X-Qualification:\s*(.+)$') { $marker = $Matches[1] }
                            }
                            $buffer = [char[]]::new($length)
                            if ($length -gt 0) { $null = $reader.ReadBlock($buffer, 0, $length) }
                            $requests.Add([pscustomobject]@{ Method=$method; Path=$path; Body=(-join $buffer); Cookie=$cookie; Marker=$marker })

                            $code = 200
                            $location = ''
                            $body = '{"result":"original"}'
                            if ($path -eq '/write') {
                                $code = $WriteStatus
                                if ($code -ge 300 -and $code -lt 400) { $location = "Location: /redirected-write`r`n" }
                                if ($code -eq 409) { $body = '{"error":{"code":"ActiveRequestAlreadyExists","message":"synthetic conflict"}}' }
                            }
                            elseif ($path -eq '/read') {
                                $readCount++
                                if ($ReadRetries -gt 0 -and $readCount -eq 1) { $code = 503 }
                                else {
                                    $code = 302
                                    $location = "Location: /redirected-read`r`n"
                                }
                            }
                            else { $body = '{"result":"redirected"}' }

                            $reply = "HTTP/1.1 $code Synthetic`r`n${location}Content-Type: application/json`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n$body"
                            $bytes = [Text.Encoding]::ASCII.GetBytes($reply)
                            $stream.Write($bytes, 0, $bytes.Length)
                        }
                        finally { $client.Dispose() }
                    }
                    return $requests.ToArray()
                }
                $null = $server.AddScript($serve.ToString()).AddArgument($listener).AddArgument($finished).AddArgument($status).AddArgument($originalRetries)
                $pending = $server.BeginInvoke()

                $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $session.MaximumRedirection = $originalLimit
                $session.MaximumRetryCount = $originalRetries
                $session.RetryIntervalInSeconds = 1
                $session.Cookies.Add([Net.Cookie]::new('qualification', 'synthetic-cookie', '/', '127.0.0.1'))
                $headers = @{ 'X-Qualification' = 'synthetic-header' }
                $response = $null
                $failure = $null
                try {
                    $bodyArguments = @{}
                    if ($verb -ne 'Delete') { $bodyArguments.Body = '{"fixture":true}' }
                    $response = Invoke-XdrPortalWriteRequest -Uri "$origin/write" -Method $verb @bodyArguments -WebSession $session -Headers $headers
                }
                catch { $failure = $_ }

                $session.MaximumRedirection | Should -Be $originalLimit
                $session.MaximumRetryCount | Should -Be $originalRetries
                $read = Invoke-RestMethod -Uri "$origin/read" -WebSession $session -Headers $headers -ErrorAction Stop
                $finished.Set()
                $requests = @($server.EndInvoke($pending))

                if ($status -eq 200) {
                    $failure | Should -BeNullOrEmpty
                    $response.result | Should -Be 'original'
                }
                elseif ($status -eq 409) {
                    $detail = Get-XdrParsedErrorDetail -ErrorRecord $failure
                    $detail.error.code | Should -Be 'ActiveRequestAlreadyExists'
                    $detail.error.message | Should -Be 'synthetic conflict'
                    $response | Should -BeNullOrEmpty
                }
                elseif ($status -eq 503) {
                    [int]$failure.Exception.Response.StatusCode | Should -Be 503
                    $response | Should -BeNullOrEmpty
                }
                else {
                    $failure.Exception.Message | Should -Match "HTTP $status.*unconfirmed"
                    $response | Should -BeNullOrEmpty
                }
                $read.result | Should -Be 'redirected'
                $readPaths = if ($originalRetries -gt 0) { '/read,/read,/redirected-read' } else { '/read,/redirected-read' }
                $readMethods = if ($originalRetries -gt 0) { 'GET,GET,GET' } else { 'GET,GET' }
                $requests.Path -join ',' | Should -Be "/write,$readPaths"
                $requests.Method -join ',' | Should -Be "$($verb.ToUpperInvariant()),$readMethods"
                $requests[0].Body | Should -Be ([string]$bodyArguments.Body)
                foreach ($request in $requests) {
                    $request.Cookie | Should -Be 'qualification=synthetic-cookie'
                    $request.Marker | Should -Be 'synthetic-header'
                }
            }
            finally {
                $finished.Set()
                $listener.Stop()
                $server.Dispose()
                $finished.Dispose()
            }
        }
    }
}
