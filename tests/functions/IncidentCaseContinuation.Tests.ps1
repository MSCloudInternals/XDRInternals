Describe 'Get-XdrIncidentCase continuation safety' {
    BeforeEach {
        $script:requests = [System.Collections.Generic.List[object]]::new()
        $script:pages = [System.Collections.Generic.Queue[object]]::new()
        $script:initialCase = [pscustomobject]@{ id = '9007199254740993'; incidentId = 101; caseType = 'Incident' }
        $script:nextCase = [pscustomobject]@{ id = '9007199254740994'; incidentId = 102; caseType = 'Incident' }
        $script:marker = '/api/cases/incidents/list?%24skipToken=%7B%22filterState%22%3A%22synthetic-page-two+%2526%22%7D'
        $script:proxyPath = '/apiproxy/mtp/CaseManagement/be/cases/incidents/list'

        Mock Get-Date -ModuleName XDRInternals { [datetime]::new(2026, 12, 15, 5, 6, 7, 456, [DateTimeKind]::Utc) }
        Mock Update-XdrConnectionSettings -ModuleName XDRInternals {}
        Mock Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals {
            $script:requests.Add([pscustomobject]@{ Uri = [uri]$Request.Uri; Body = $Request.Body })
            if ($script:pages.Count -eq 0) { throw 'Unexpected continuation request' }
            $page = $script:pages.Dequeue()
            if ($null -eq $page) { return }
            if ($page -is [hashtable]) { return [pscustomobject]$page }
            [pscustomobject]@{ Status = 200; Response = $page }
        }
    }

    It 'keeps every request on the fixed proxy and returns the complete ordered list' {
        $script:pages.Enqueue([pscustomobject]@{ value = @($script:initialCase); nextPageLink = $script:marker })
        $script:pages.Enqueue([pscustomobject]@{ value = @($script:nextCase); nextPageLink = $null })

        $rows = @(Get-XdrIncidentCase -ErrorAction Stop)

        $rows.id | Should -Be @($script:initialCase.id, $script:nextCase.id)
        $script:requests.Count | Should -Be 2
        foreach ($request in $script:requests) {
            $request.Uri.GetLeftPart([System.UriPartial]::Authority) | Should -BeExactly 'https://security.microsoft.com'
            $request.Uri.AbsolutePath | Should -BeExactly $script:proxyPath
            $request.Uri.Fragment | Should -BeNullOrEmpty
            $request.Uri.Query | Should -BeNullOrEmpty
        }
        $firstBody = $script:requests[0].Body | ConvertFrom-Json
        $secondBody = $script:requests[1].Body | ConvertFrom-Json
        $firstBody.PSObject.Properties.Name | Should -Be @('filter')
        @($secondBody.PSObject.Properties.Name | Sort-Object) | Should -Be @('filter', 'skipToken')
        $secondBody.filter | Should -BeExactly $firstBody.filter
        $secondBody.skipToken | Should -BeExactly '{"filterState":"synthetic-page-two+%26"}'
    }

    It 'rejects <Label> without passing the returned target to transport' -ForEach @(
        @{ Label = 'an absolute host'; Link = 'https://example.invalid/api/cases/incidents/list?$skipToken=synthetic-page-two' }
        @{ Label = 'a network path'; Link = '//example.invalid/api/cases/incidents/list?$skipToken=synthetic-page-two' }
        @{ Label = 'an already proxied path'; Link = '/apiproxy/mtp/CaseManagement/be/cases/incidents/list?$skipToken=synthetic-page-two' }
        @{ Label = 'a generic case path'; Link = '/api/cases/generic/list?$skipToken=synthetic-page-two' }
        @{ Label = 'a path traversal segment'; Link = '/api/cases/incidents/other/../list?$skipToken=synthetic-page-two' }
        @{ Label = 'an encoded path character'; Link = '/api/cases/incidents/%6Cist?$skipToken=synthetic-page-two' }
        @{ Label = 'a repeated token key'; Link = '/api/cases/incidents/list?$skipToken=synthetic-page-two&$skipToken=other' }
        @{ Label = 'an added filter'; Link = '/api/cases/incidents/list?$skipToken=synthetic-page-two&filter=other' }
        @{ Label = 'a fragment'; Link = '/api/cases/incidents/list?$skipToken=synthetic-page-two#other' }
        @{ Label = 'an encoded query key'; Link = '/api/cases/incidents/list?%24%73kipToken=synthetic-page-two' }
        @{ Label = 'an invalid escape'; Link = '/api/cases/incidents/list?$skipToken=synthetic-page-two%ZZ' }
        @{ Label = 'invalid UTF-8'; Link = '/api/cases/incidents/list?$skipToken=synthetic-page-two%C0%AF' }
        @{ Label = 'an encoded newline'; Link = '/api/cases/incidents/list?$skipToken=synthetic-page-two%0A' }
        @{ Label = 'an empty token'; Link = '/api/cases/incidents/list?$skipToken=' }
    ) {
        $script:pages.Enqueue([pscustomobject]@{ value = @($script:initialCase); nextPageLink = $Link })
        $rows = [System.Collections.Generic.List[object]]::new()
        $failure = $null

        try { Get-XdrIncidentCase -ErrorAction Stop | ForEach-Object { $rows.Add($_) } } catch { $failure = $_ }

        $failure | Should -Not -BeNullOrEmpty
        $failure.Exception.ToString() | Should -Not -Match 'synthetic-page-two'
        $rows.Count | Should -Be 0
        $script:requests.Count | Should -Be 1
    }

    It 'recognizes a repeated decoded continuation across literal and escaped keys' {
        $script:pages.Enqueue([pscustomobject]@{ value = @($script:initialCase); nextPageLink = $script:marker })
        $script:pages.Enqueue([pscustomobject]@{ value = @($script:nextCase); nextPageLink = ($script:marker.Replace('%24skipToken', '$skipToken')) })
        $rows = [System.Collections.Generic.List[object]]::new()

        { Get-XdrIncidentCase -ErrorAction Stop | ForEach-Object { $rows.Add($_) } } | Should -Throw
        $rows.Count | Should -Be 0
        $script:requests.Count | Should -Be 2
    }

    It 'stops a changing cursor that returns a duplicate case' {
        $script:pages.Enqueue([pscustomobject]@{ value = @($script:initialCase); nextPageLink = $script:marker })
        $script:pages.Enqueue([pscustomobject]@{
            value = @($script:initialCase)
            nextPageLink = '/api/cases/incidents/list?$skipToken=different-token'
        })
        $rows = [System.Collections.Generic.List[object]]::new()

        { Get-XdrIncidentCase -ErrorAction Stop | ForEach-Object { $rows.Add($_) } } | Should -Throw '*duplicate case ID*'
        $rows.Count | Should -Be 0
        $script:requests.Count | Should -Be 2
    }

    It 'enforces the page limit without dispatching another request or emitting records' {
        for ($number = 1; $number -le 100; $number++) {
            $script:pages.Enqueue([pscustomobject]@{
                value = @([pscustomobject]@{ id = [string]$number; incidentId = $number; caseType = 'Incident' })
                nextPageLink = '/api/cases/incidents/list?$skipToken=' + $number
            })
        }
        $rows = [System.Collections.Generic.List[object]]::new()

        { Get-XdrIncidentCase -ErrorAction Stop | ForEach-Object { $rows.Add($_) } } | Should -Throw '*100-page limit*'
        $rows.Count | Should -Be 0
        $script:requests.Count | Should -Be 100
    }

    It 'keeps the continuation out of ErrorVariable on later HTTP <StatusCode>' -ForEach @(
        @{ StatusCode = 302 }
        @{ StatusCode = 400 }
        @{ StatusCode = 500 }
    ) {
        $script:pages.Enqueue([pscustomobject]@{ value = @($script:initialCase); nextPageLink = $script:marker })
        $script:pages.Enqueue(@{
            Status = $StatusCode
            Response = $null
        })
        $rows = [System.Collections.Generic.List[object]]::new()
        $failure = $null
        $capturedErrors = @()

        try {
            Get-XdrIncidentCase -ErrorAction Stop -ErrorVariable capturedErrors | ForEach-Object { $rows.Add($_) }
        } catch {
            $failure = $_
        }

        $failure.Exception.Message | Should -Match "HTTP $StatusCode on page 2"
        ($capturedErrors | Out-String) | Should -Not -Match 'synthetic-page-two|synthetic-request-header'
        ($capturedErrors.Exception | Out-String) | Should -Not -Match 'synthetic-page-two|synthetic-request-header'
        $rows.Count | Should -Be 0
        $script:requests.Count | Should -Be 2
    }

    It 'emits no earlier rows when a continuation request has no response' {
        $script:pages.Enqueue([pscustomobject]@{ value = @($script:initialCase); nextPageLink = $script:marker })
        $script:pages.Enqueue($null)
        $rows = [System.Collections.Generic.List[object]]::new()
        $failure = $null

        try { Get-XdrIncidentCase -ErrorAction Stop | ForEach-Object { $rows.Add($_) } } catch { $failure = $_ }

        $failure | Should -Not -BeNullOrEmpty
        $failure.Exception.ToString() | Should -Not -Match 'synthetic-page-two'
        $rows.Count | Should -Be 0
        $script:requests.Count | Should -Be 2
    }
}

Describe 'Invoke-XdrIsolatedHttpRequest error isolation' {
    It 'does not add the web exception to caller error records on a refused connection' {
        InModuleScope XDRInternals {
            # A bound socket without listen reserves a local port that refuses connections.
            $socket = [System.Net.Sockets.Socket]::new([System.Net.Sockets.AddressFamily]::InterNetwork, [System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Tcp)
            try {
                $socket.Bind([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, 0))
                $uri = 'http://127.0.0.1:' + $socket.LocalEndPoint.Port
                $captured = @()
                $errorCount = $Error.Count
                $send = ${function:Get-XdrIncidentCase}.Ast.Find({
                    param($Node)
                    $Node -is [System.Management.Automation.Language.CommandAst] -and $Node.GetCommandName() -eq 'Invoke-XdrIsolatedHttpRequest'
                }, $true).CommandElements[-1].ScriptBlock.GetScriptBlock()
                $result = Invoke-XdrIsolatedHttpRequest -Send $send -Request @{
                    Uri = $uri; Method = 'Post'; Body = '{"skipToken":"synthetic-token"}'
                    Headers = @{'X-Synthetic-Header'='synthetic-header'}
                } -ErrorVariable captured -ErrorAction Stop

                $result | Should -BeNullOrEmpty
                $captured | Should -HaveCount 0
                $Error.Count | Should -Be $errorCount
            } finally {
                $socket.Dispose()
            }
        }
    }
}

Describe 'Isolated incident HTTP responses' {
    It 'preserves the native incident response for <Label>' -ForEach @(
        @{ Label = 'JSON null'; Status = 200; Json = 'null' }
        @{ Label = 'an empty array'; Status = 200; Json = '[]' }
        @{ Label = 'a singleton array'; Status = 200; Json = '[{"incidentId":1}]' }
        @{ Label = 'a multi-item array'; Status = 200; Json = '[{"incidentId":1},{"incidentId":2}]' }
        @{ Label = 'no content'; Status = 204; Json = '' }
        @{ Label = 'a redirect'; Status = 302; Json = '{"marker":"synthetic-response"}' }
        @{ Label = 'an HTTP error'; Status = 500; Json = '{"marker":"synthetic-response"}' }
    ) {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $job = $null
        try {
            $uri = "http://127.0.0.1:$($listener.LocalEndpoint.Port)/list"
            $job = Start-ThreadJob -ArgumentList $listener, $Status, $Json -ScriptBlock {
                param($Server, $Status, $Json)
                $client = $Server.AcceptTcpClientAsync().WaitAsync([TimeSpan]::FromSeconds(8)).GetAwaiter().GetResult()
                try {
                    $client.ReceiveTimeout = 4000
                    $stream = $client.GetStream()
                    $reader = [IO.StreamReader]::new($stream)
                    if ($reader.ReadLine() -cnotmatch '^POST /list HTTP/1\.[01]$') { throw 'Expected a list POST.' }
                    $headers = @{}
                    while ($line = $reader.ReadLine()) {
                        $name, $value = $line.Split(':', 2)
                        $headers[$name] = $value.Trim()
                    }
                    $body = [char[]]::new([int]$headers['Content-Length'])
                    $null = $reader.ReadBlock($body, 0, $body.Length)
                    if ($headers.Cookie -ne 'fixture=original' -or (-join $body) -cne '{"skipToken":"synthetic-token"}') {
                        throw 'Missing session cookie or request body.'
                    }
                    $packet = [Text.Encoding]::ASCII.GetBytes(
                        "HTTP/1.1 $Status Synthetic`r`nLocation: /unexpected`r`nSet-Cookie: fixture=updated; Path=/`r`nContent-Type: application/json`r`nContent-Length: $($Json.Length)`r`nConnection: close`r`n`r`n$Json"
                    )
                    $stream.Write($packet, 0, $packet.Length)
                } finally {
                    $client.Dispose()
                }
            }

            InModuleScope XDRInternals -Parameters @{ Uri = $uri; Status = $Status; Json = $Json } {
                $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $session.MaximumRedirection = 4
                $session.Cookies.SetCookies($Uri, 'fixture=original; Path=/')
                $errorCount = $Error.Count
                $send = ${function:Get-XdrIncidentCase}.Ast.Find({
                    param($Node)
                    $Node -is [System.Management.Automation.Language.CommandAst] -and $Node.GetCommandName() -eq 'Invoke-XdrIsolatedHttpRequest'
                }, $true).CommandElements[-1].ScriptBlock.GetScriptBlock()
                $result = Invoke-XdrIsolatedHttpRequest -Send $send -Request @{
                    Uri = $Uri; Method = 'Post'; Body = '{"skipToken":"synthetic-token"}'
                    ContentType = 'application/json'; WebSession = $session; OperationTimeoutSeconds = 3
                } -ErrorVariable captured -ErrorAction Stop

                $captured | Should -HaveCount 0
                $Error.Count | Should -Be $errorCount
                $session.MaximumRedirection | Should -Be 4
                $session.Cookies.GetCookies($Uri)['fixture'].Value | Should -BeExactly 'updated'
                if ($Status -eq 302) {
                    $result | Should -BeNullOrEmpty
                } else {
                    $result.Status | Should -Be $Status
                    if ($Status -eq 500) {
                        ($null -eq $result.Response) | Should -BeTrue
                    } elseif ($Status -eq 204) {
                        ($result.Response -is [string] -and $result.Response.Length -eq 0) | Should -BeTrue
                    } else {
                        ConvertTo-Json -InputObject $result.Response -Compress | Should -BeExactly $Json
                    }
                }
            }
            $null = Receive-Job -Job $job -Wait -ErrorAction Stop
            $listener.Pending() | Should -BeFalse
        } finally {
            $listener.Stop()
            if ($null -ne $job) { Remove-Job -Job $job -Force }
        }
    }
}
