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
            @{ status=200; verb='Get'; originalLimit=2; originalRetries=1 }
            @{ status=200; verb='Put'; originalLimit=2; originalRetries=1; ResponseKind='Text' }
            @{ status=204; verb='Delete'; originalLimit=2; originalRetries=1; ResponseKind='Empty' }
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
                    param($Listener, $Finished, $WriteStatus, $ReadRetries, $ResponseKind)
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
                            $requestOnly = $null
                            while ($line = $reader.ReadLine()) {
                                if ($line -match '^Content-Length:\s*(\d+)$') { $length = [int]$Matches[1] }
                                if ($line -match '^Cookie:\s*(.+)$') { $cookie = $Matches[1] }
                                if ($line -match '^X-Qualification:\s*(.+)$') { $marker = $Matches[1] }
                                if ($line -match '^X-Request-Only:\s*(.+)$') { $requestOnly = $Matches[1] }
                            }
                            $buffer = [char[]]::new($length)
                            if ($length -gt 0) { $null = $reader.ReadBlock($buffer, 0, $length) }
                            $requests.Add([pscustomobject]@{ Method=$method; Path=$path; Body=(-join $buffer); Cookie=$cookie; Marker=$marker; RequestOnly=$requestOnly })

                            $code = 200
                            $location = ''
                            $contentType = 'application/json'
                            $body = '{"result":"original"}'
                            if ($path -eq '/write') {
                                $code = $WriteStatus
                                if ($ResponseKind -eq 'Text') {
                                    $contentType = 'text/plain'
                                    $body = 'original text'
                                } elseif ($ResponseKind -eq 'Empty') {
                                    $body = ''
                                }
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

                            $reply = "HTTP/1.1 $code Synthetic`r`n${location}Content-Type: $contentType`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n$body"
                            $bytes = [Text.Encoding]::ASCII.GetBytes($reply)
                            $stream.Write($bytes, 0, $bytes.Length)
                        }
                        finally { $client.Dispose() }
                    }
                    return $requests.ToArray()
                }
                $null = $server.AddScript($serve.ToString()).AddArgument($listener).AddArgument($finished).AddArgument($status).AddArgument($originalRetries).AddArgument($ResponseKind)
                $pending = $server.BeginInvoke()

                $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $session.MaximumRedirection = $originalLimit
                $session.MaximumRetryCount = $originalRetries
                $session.RetryIntervalInSeconds = 1
                $session.Cookies.Add([Net.Cookie]::new('qualification', 'synthetic-cookie', '/', '127.0.0.1'))
                $session.Headers['X-Qualification'] = 'session-header'
                $originalHeaders = $session.Headers
                $headers = @{ 'X-Qualification' = 'synthetic-header'; 'X-Request-Only' = 'request-header' }
                $response = $null
                $failure = $null
                try {
                    $bodyArguments = @{}
                    if ($verb -in 'Post', 'Patch') { $bodyArguments.Body = '{"fixture":true}' }
                    $transport = if ($verb -eq 'Get') { 'Invoke-XdrPortalRequest' } else { 'Invoke-XdrPortalWriteRequest' }
                    $response = & $transport -Uri "$origin/write" -Method $verb @bodyArguments -WebSession $session -Headers $headers
                }
                catch { $failure = $_ }

                $session.MaximumRedirection | Should -Be $originalLimit
                $session.MaximumRetryCount | Should -Be $originalRetries
                [object]::ReferenceEquals($session.Headers, $originalHeaders) | Should -BeTrue
                $session.Headers['X-Qualification'] | Should -BeExactly 'session-header'
                $session.Headers.ContainsKey('X-Request-Only') | Should -BeFalse
                $read = Invoke-RestMethod -Uri "$origin/read" -WebSession $session -ErrorAction Stop
                $finished.Set()
                $requests = @($server.EndInvoke($pending))

                if ($ResponseKind -eq 'Text') {
                    $failure | Should -BeNullOrEmpty
                    $response | Should -BeExactly 'original text'
                } elseif ($ResponseKind -eq 'Empty') {
                    $failure | Should -BeNullOrEmpty
                    $response | Should -BeExactly ''
                } elseif ($status -eq 200) {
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
                    $failure.FullyQualifiedErrorId | Should -BeLike 'XdrPortalWriteOutcomeUnconfirmed,*'
                    [int]$failure.Exception.InnerException.Response.StatusCode | Should -Be $status
                    $response | Should -BeNullOrEmpty
                }
                $read.result | Should -Be 'redirected'
                $readPaths = if ($originalRetries -gt 0) { '/read,/read,/redirected-read' } else { '/read,/redirected-read' }
                $readMethods = if ($originalRetries -gt 0) { 'GET,GET,GET' } else { 'GET,GET' }
                $requests.Path -join ',' | Should -Be "/write,$readPaths"
                $requests.Method -join ',' | Should -Be "$($verb.ToUpperInvariant()),$readMethods"
                $requests[0].Body | Should -Be ([string]$bodyArguments.Body)
                $requests[0].Marker | Should -BeExactly 'synthetic-header'
                $requests[0].RequestOnly | Should -BeExactly 'request-header'
                foreach ($request in ($requests | Select-Object -Skip 1)) {
                    $request.Marker | Should -BeExactly 'session-header'
                    $request.RequestOnly | Should -BeNullOrEmpty
                }
                foreach ($request in $requests) {
                    $request.Cookie | Should -Be 'qualification=synthetic-cookie'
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

Describe 'Unconfirmed Defender portal writes' {
    It 'reports a single dispatch with the original exception on <Failure>' -ForEach @(
        @{ Failure = 'timeout'; Reason = 'timed out' }
        @{ Failure = 'disconnect'; Reason = 'interrupted' }
        @{ Failure = 'reset'; Reason = 'interrupted' }
        @{ Failure = 'truncated response'; Reason = 'interrupted' }
        @{ Failure = 'mid-body reset'; Reason = 'interrupted' }
    ) {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $finished = [Threading.ManualResetEventSlim]::new($false)
        $listener.Start()
        $job = $null
        try {
            $uri = "http://127.0.0.1:$($listener.LocalEndpoint.Port)/write"
            $job = Start-ThreadJob -ArgumentList $listener, $finished, $Failure -ScriptBlock {
                param($Listener, $Finished, $Failure)
                while (-not $Finished.IsSet -or $Listener.Pending()) {
                    if (-not $Listener.Pending()) {
                        $null = $Finished.Wait(15)
                        continue
                    }
                    $client = $Listener.AcceptTcpClient()
                    try {
                        $client.ReceiveTimeout = 3000
                        $stream = $client.GetStream()
                        $reader = [IO.StreamReader]::new($stream)
                        $reader.ReadLine()
                        while ($line = $reader.ReadLine()) {
                            if ($line -match '^Content-Length: (\d+)$') { $length = [int]$Matches[1] }
                        }
                        $body = [char[]]::new($length)
                        $null = $reader.ReadBlock($body, 0, $length)
                        if (-join $body -cne '{"fixture":true}') { throw 'Unexpected request body.' }
                        switch ($Failure) {
                            'timeout' { $null = $Finished.Wait(5000) }
                            'reset' { $client.Client.LingerState = [Net.Sockets.LingerOption]::new($true, 0) }
                            { $_ -in 'truncated response', 'mid-body reset' } {
                                $bytes = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Type: application/json`r`nContent-Length: 100`r`nConnection: close`r`n`r`n{")
                                $stream.Write($bytes)
                                if ($Failure -eq 'mid-body reset') {
                                    # Let the client begin reading the declared response body before resetting.
                                    Start-Sleep -Milliseconds 100
                                    $client.Client.LingerState = [Net.Sockets.LingerOption]::new($true, 0)
                                    $client.Client.Close(0)
                                }
                            }
                        }
                    } finally {
                        $client.Dispose()
                    }
                }
            }

            InModuleScope XDRInternals -Parameters @{ Origin = $uri; Reason = $Reason; FailureKind = $Failure } {
                $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $session.MaximumRetryCount = 3
                $session.MaximumRedirection = 4
                $failure = { Invoke-XdrPortalWriteRequest -Uri $Origin -Method Post -Body '{"fixture":true}' -WebSession $session -TimeoutSeconds 2 } |
                    Should -Throw -PassThru
                $failure.FullyQualifiedErrorId | Should -BeLike 'XdrPortalWriteOutcomeUnconfirmed,*'
                $failure.CategoryInfo.Category | Should -Be 'InvalidResult'
                $failure.Exception.Message | Should -BeLike "*$Reason*Verify the current state in the original tenant before retrying."
                $failure.Exception.InnerException | Should -Not -BeNullOrEmpty
                if ($FailureKind -eq 'mid-body reset') {
                    $failure.Exception.InnerException | Should -BeOfType ([System.IO.IOException])
                    $failure.Exception.InnerException.InnerException | Should -BeOfType ([Net.Sockets.SocketException])
                }
                $session.MaximumRetryCount | Should -Be 3
                $session.MaximumRedirection | Should -Be 4
            }
            $finished.Set()
            $requests = @(Receive-Job -Job $job -Wait -ErrorAction Stop)
            $requests | Should -HaveCount 1
            $requests[0] | Should -BeLike 'POST /write HTTP/*'
        } finally {
            $finished.Set()
            if ($job) { Remove-Job $job -Force }
            $listener.Stop()
            $finished.Dispose()
        }
    }
}

Describe 'Defender portal write error identity' {
    It 'preserves the original exception for <Label>' -ForEach @(
        @{
            Label = 'a timeout'
            Exception = [OperationCanceledException]::new('Canceled', [TimeoutException]::new('Timeout'))
            Unconfirmed = $true
        }
        @{
            Label = 'a pre-send connection error'
            Exception = [Net.Http.HttpRequestException]::new(
                [Net.Http.HttpRequestError]::ConnectionError, 'Connection refused', $null, $null
            )
            Unconfirmed = $false
        }
        @{
            Label = 'a redirect with a direct StatusCode'
            Exception = [Net.Http.HttpRequestException]::new('Redirect', $null, [Net.HttpStatusCode]::TemporaryRedirect)
            Unconfirmed = $true
        }
        @{
            Label = 'an HTTP error with a direct StatusCode'
            Exception = [Net.Http.HttpRequestException]::new('Conflict', $null, [Net.HttpStatusCode]::Conflict)
            Unconfirmed = $false
        }
    ) {
        Mock Invoke-XdrPortalRequest { throw $Exception } -ModuleName XDRInternals
        InModuleScope XDRInternals -Parameters @{ Original = $Exception; Unconfirmed = $Unconfirmed } {
            $failure = { Invoke-XdrPortalWriteRequest -Uri 'http://127.0.0.1/write' -Method Post -Body '{}' } |
                Should -Throw -PassThru
            if ($Unconfirmed) {
                $failure.FullyQualifiedErrorId | Should -BeLike 'XdrPortalWriteOutcomeUnconfirmed,*'
                [object]::ReferenceEquals($failure.Exception.InnerException, $Original) | Should -BeTrue
            } else {
                [object]::ReferenceEquals($failure.Exception, $Original) | Should -BeTrue
            }
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
    }
}


Describe 'Windows PowerShell portal transport' {
    BeforeAll {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.TimelineTestHelpers.ps1')
    }

    It 'isolates captured errors, redacts redirect details, and classifies interrupted writes' {
        $server = Open-XdrTimelineLoopbackServer -Handler {
            param($request, $state)
            [void]$state
            switch ($request.Path) {
                '/read' { @{ StatusCode = 409; Body = '{"error":"read conflict"}'; Headers = @{ 'X-Fixture' = 'conflict' } } }
                '/write' { @{ StatusCode = 302; Body = 'LegacyRedirectBodyFixture'; Headers = @{
                    Location = '/LegacyRedirectLocationFixture'
                    'Set-Cookie' = 'fixture=LegacyRedirectCookieFixture'
                } } }
                '/truncated' { @{ AbortConnection = $true } }
                default { @{ StatusCode = 200; Body = '{"value":42}' } }
            }
        }
        try {
            InModuleScope XDRInternals -Parameters @{ Origin = $server.BaseUrl } {
                [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidAssignmentToAutomaticVariable', 'PSVersionTable',
                    Justification = 'A local version table selects the legacy branch under PowerShell 7.')]
                param()

                $local:PSVersionTable = @{ PSVersion = [version]'5.1'; PSEdition = 'Desktop' }
                $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $beforeRead = @($global:Error)
                $response = Invoke-XdrPortalRequest -Uri "$Origin/read" -Method Get -WebSession $session -RawResponse -SkipHttpErrorCheck -ErrorVariable readErrors
                @($readErrors).Count | Should -Be 0
                @($global:Error | Where-Object { $_ -notin $beforeRead }).Count | Should -Be 0
                $response.StatusCode | Should -Be 409
                $response.Headers['X-Fixture'] | Should -Be 'conflict'
                $response.Content | Should -Be '{"error":"read conflict"}'
                $raw = Invoke-XdrPortalRequest -Uri "$Origin/ok" -Method Get -WebSession $session -RawResponse
                $raw.Content | Should -Be '{"value":42}'
                $success = Invoke-XdrPortalWriteRequest -Uri "$Origin/ok" -Method Post -Body '{}' -WebSession $session
                $success.value | Should -Be 42
                $beforeWrite = @($global:Error)
                $failure = $null
                try {
                    Invoke-XdrPortalWriteRequest -Uri "$Origin/write" -Method Post -Body '{}' -WebSession $session -ErrorVariable callerErrors
                } catch {
                    $failure = $_
                }
                $failure.Exception.Message | Should -BeLike '*HTTP 302*write outcome is unconfirmed*'
                @($callerErrors).Count | Should -BeGreaterThan 0
                $records = @($global:Error | Where-Object { $_ -notin $beforeWrite }) + @($callerErrors) + @($failure)
                $details = foreach ($record in $records) {
                    $record.ErrorDetails.Message
                    for ($exception = $record.Exception; $exception; $exception = $exception.InnerException) {
                        $exception.Message
                        ConvertTo-Json -InputObject $exception.Data -Depth 8 -Compress
                    }
                }
                ($details -join "`n") | Should -Not -Match 'LegacyRedirect(?:Body|Cookie|Location)Fixture'

                $interrupted = {
                    Invoke-XdrPortalWriteRequest -Uri "$Origin/truncated" -Method Post -Body '{}' -WebSession $session
                } | Should -Throw -PassThru
                $interrupted.FullyQualifiedErrorId | Should -BeLike 'XdrPortalWriteOutcomeUnconfirmed,*'
                $interrupted.Exception.Message | Should -BeLike '*interrupted*Verify the current state in the original tenant before retrying.'
                $interrupted.Exception.InnerException | Should -Not -BeNullOrEmpty
            }
            $requests = $server.Requests.ToArray()
            $requests.Count | Should -Be 5
            @($requests | Where-Object { $_.Method -eq 'POST' -and $_.Body -eq '{}' }).Count | Should -Be 3
        } finally {
            Close-XdrTimelineLoopbackServer -Server $server
        }
    }
}
