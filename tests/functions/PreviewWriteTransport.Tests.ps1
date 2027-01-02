Describe 'Preview writes over loopback HTTP' -Tag Functions {
    BeforeAll {
        # Record the complete write before sending a response or dropping the connection.
        $recordPosts = {
            param($Listener, $Done, $State, $Reply)
            $first = $true
            while (-not $Done.IsSet -or $Listener.Pending()) {
                if (-not $Listener.Pending()) {
                    $null = $Done.Wait(10)
                    continue
                }
                $client = $Listener.AcceptTcpClient()
                try {
                    $client.ReceiveTimeout = 3000
                    $stream = $client.GetStream()
                    $reader = [IO.StreamReader]::new($stream)
                    $request = $reader.ReadLine()
                    $length = 0
                    while ($line = $reader.ReadLine()) {
                        if ($line -match '^Content-Length:\s*(\d+)$') { $length = [int]$Matches[1] }
                    }
                    # All request bodies in this fixture are ASCII JSON.
                    $body = [char[]]::new($length)
                    if (!$length -or $reader.ReadBlock($body, 0, $length) -ne $length) { throw 'Incomplete POST' }
                    $payload = (-join $body) | ConvertFrom-Json -ErrorAction Stop
                    if ($request -like '*MdatpContext*' -and $Reply -notmatch '^4') { $State.Mde = $payload.IsOptIn }
                    [pscustomobject]@{ Request = $request; Payload = $payload }
                    $status = '200 OK'
                    $response = '{}'
                    if ($first) {
                        $first = $false
                        if ($Reply -eq 'disconnect') { continue }
                        if ($Reply -eq 'malformed JSON') { $response = '{' }
                        else { $status = "$Reply Test" }
                    }
                    $packet = "HTTP/1.1 $status`r`nContent-Type: application/json`r`nContent-Length: $($response.Length)`r`nConnection: close`r`n`r`n$response"
                    $stream.Write([Text.Encoding]::ASCII.GetBytes($packet))
                } finally { $client.Dispose() }
            }
        }
    }

    BeforeEach {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.SettingsConnection.ps1')
        $connection = Initialize-XdrSettingsFixture
        # Never send loopback requests through an ambient proxy.
        $connection.Session.Proxy = [Net.WebProxy]::new()
    }

    AfterEach {
        try { Restore-XdrSettingsFixture $connection }
        finally { $connection.Session.Dispose() }
    }

    Context '<Writer> writer' -ForEach @(
        @{ Writer = 'Configuration'; Command = 'Set-XdrConfigurationPreviewFeatures' }
        @{ Writer = 'Endpoint'; Command = 'Set-XdrEndpointAdvancedFeatures' }
    ) {
        It 'handles <Reply> with ErrorAction <Action>' -ForEach @(
            @{ Reply = '302'; Action = 'Continue' }
            @{ Reply = '400'; Action = 'Stop' }
            @{ Reply = '401'; Action = 'Stop' }
            @{ Reply = '403'; Action = 'Stop' }
            @{ Reply = 'refusal'; Action = 'Stop' }
            @{ Reply = 'malformed JSON'; Action = 'Stop' }
            @{ Reply = 'disconnect'; Action = 'Stop' }
            @{ Reply = 'disconnect'; Action = 'Continue' }
        ) {
            # Only writes go over HTTP. Reads use the state recorded by the listener.
            $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
            $done = [Threading.ManualResetEventSlim]::new($false)
            $job = $null
            $state = [hashtable]::Synchronized(@{ Mde = $false; Reads = 0; Attempts = 0 })
            try {
                if ($Reply -eq 'refusal') {
                    # Reserve the port without listening so another process cannot accept the request.
                    $listener.Server.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
                } else {
                    $listener.Start()
                    $job = Start-ThreadJob -ArgumentList $listener, $done, $state, $Reply -ScriptBlock $recordPosts
                }

                $origin = "http://127.0.0.1:$($listener.Server.LocalEndPoint.Port)"
                $transport = & (Get-Module XDRInternals) { (Get-Command Invoke-XdrPortalRequest).ScriptBlock }
                Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
                    if ($Method -eq 'Get') {
                        $state.Reads++
                        return [pscustomobject]@{ IsOptIn = $state.Mde; previewFeaturesEnabled = $false }
                    }
                    $state.Attempts++
                    try {
                        & $transport -Uri "$origin$($Uri.PathAndQuery)" -Method $Method -Body $Body -WebSession $WebSession `
                            -Headers $Headers -CheckWriteStatus:$CheckWriteStatus -TimeoutSeconds 3
                    } catch {
                        $state.NativeError = $_.Exception
                        throw
                    }
                }
                (Get-XdrConfigurationPreviewFeatures).MDE | Should -Be 'Disabled'
                (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should-BeFalse
                $state.Reads | Should -Be 5

                $terminated = $false
                $result = try {
                    if ($Writer -eq 'Configuration') {
                        Set-XdrConfigurationPreviewFeatures -EnableMde $true -EnableMda $true -Confirm:$false -ErrorAction $Action 2>&1
                    } else {
                        [pscustomobject]@{ PreviewFeatures = $true }, [pscustomobject]@{ PreviewFeatures = $false } |
                            Set-XdrEndpointAdvancedFeatures -Confirm:$false -ErrorAction $Action 2>&1
                    }
                } catch {
                    $terminated = $true
                    $_
                }
                $done.Set()
                $posts = @(if ($job) { Receive-Job $job -Wait -ErrorAction Stop })
                $terminated | Should -Be ($Action -eq 'Stop' -and $Reply -ne 'malformed JSON')
                $errorsSeen = @($result | Where-Object { $_ -is [Management.Automation.ErrorRecord] })
                if ($Reply -eq 'malformed JSON') {
                    $errorsSeen | Should -BeNullOrEmpty
                } else {
                    $errorsSeen | Should -HaveCount 1
                    $errorRecord = $errorsSeen[0]
                    if ($Reply -in 'disconnect', '302') {
                        $errorRecord.FullyQualifiedErrorId | Should -Be "XdrPortalWriteOutcomeUnconfirmed,$Command"
                        $errorRecord.CategoryInfo.Category | Should -Be 'InvalidResult'
                        $errorRecord.Exception.InnerException | Should -Not -BeNullOrEmpty
                        $errorRecord.Exception.Message | Should -BeLike '*Verify*original tenant*before retrying*'
                        if ($Reply -eq 'disconnect') {
                            $errorRecord.Exception.Message | Should -BeLike '*response was interrupted or could not be read*write outcome is unconfirmed*'
                        } else {
                            $errorRecord.Exception.Message | Should -BeLike '*HTTP 302*'
                        }
                    } else {
                        $errorRecord.FullyQualifiedErrorId | Should -Be "Microsoft.PowerShell.Commands.WriteErrorException,$Command"
                        $errorRecord.CategoryInfo.Category | Should -Be 'NotSpecified'
                        $errorRecord.Exception.InnerException | Should -Not -BeNullOrEmpty
                    }
                    if ($Reply -eq 'refusal') {
                        $cause = $state.NativeError.GetBaseException()
                        $cause | Should -BeOfType ([Net.Sockets.SocketException])
                        $cause.SocketErrorCode | Should -Be ([Net.Sockets.SocketError]::ConnectionRefused)
                        $errorsSeen[0].Exception.Message | Should -Not -Match 'outcome is unconfirmed'
                    }
                }

                # A complete 200 confirms the write even when its unused body is malformed.
                $continued = $Reply -eq 'malformed JSON'
                if ($Reply -eq 'refusal') {
                    $state.Attempts | Should -Be 1
                    $posts | Should -BeNullOrEmpty
                } else {
                    $state.Attempts | Should -Be $posts.Count
                    $posts[0].Request | Should -BeLike 'POST /apiproxy/mtp/settings/SavePreviewExperienceSetting[?]context=MdatpContext HTTP/*'
                    $posts[0].Payload.IsOptIn | Should-BeTrue
                    if ($continued) {
                        $posts | Should -HaveCount 2
                        if ($Writer -eq 'Configuration') {
                            $posts[1].Request | Should -BeLike 'POST /apiproxy/mcas/cas/api/v1/preview_features/update/ HTTP/*'
                            $posts[1].Payload.previewFeaturesEnabled | Should-BeTrue
                        } else {
                            $posts[1].Request | Should -Be $posts[0].Request
                            $posts[1].Payload.IsOptIn | Should-BeFalse
                        }
                    } else {
                        $posts | Should -HaveCount 1
                        $state.Mde | Should -Be ($Reply -notmatch '^4')
                    }
                }

                $readback = $continued -and $Writer -eq 'Configuration'
                $expectedReads = if ($readback) { 9 } else { 5 }
                $results = @($result | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] })
                if ($readback) {
                    $results | Should -HaveCount 1
                    $results[0].MDE | Should -Be 'Enabled'
                } else {
                    $results | Should -BeNullOrEmpty
                }
                $state.Reads | Should -Be $expectedReads
                if ($Reply -eq '401') {
                    & (Get-Module XDRInternals) { $script:session } | Should -BeNullOrEmpty
                } else {
                    $expectedSummary = if ($state.Mde) { 'Enabled' } else { 'Disabled' }
                    (Get-XdrConfigurationPreviewFeatures).MDE | Should -Be $expectedSummary
                    $raw = Get-XdrEndpointConfigurationPreviewFeature
                    $raw.IsOptIn | Should -BeOfType ([bool])
                    $raw.IsOptIn | Should -Be $state.Mde
                    $state.Reads | Should -Be $(if ($Reply -in 'refusal','400') { 5 } else { 10 })
                }
            } finally {
                $done.Set()
                if ($job) { Remove-Job $job -Force }
                $listener.Stop()
                $done.Dispose()
            }
        }
    }
}
