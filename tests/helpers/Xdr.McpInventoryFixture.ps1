function Invoke-McpInventoryFixture {
    param(
        [ValidateSet('list_custom_detection_rules', 'list_alert_tuning_rules')]
        [string]$Operation,
        [int[]]$PageSize = @(1, 1),
        [int]$DataStatus,
        [string]$AfterFirst
    )

    $bridge = Join-Path $PSScriptRoot '../../mcp/bridge/ReadOnlyHost.ps1'
    $requests = for ($i = 0; $i -lt $PageSize.Count; $i++) {
        @{ id = [string]($i + 1); operation = $Operation; args = @{ pageSize = $PageSize[$i] } } | ConvertTo-Json -Compress
    }

    # A new, synchronous runspace lets the host import its own manifest, independent
    # of the runner's module, Pester mocks and connection state.
    $ps = [powershell]::Create()
    try {
        $null = $ps.AddScript({
            param($Bridge, $Requests, $DataStatus, $AfterFirst)
            $ErrorActionPreference = 'Stop'
            $tenant = '11111111-1111-1111-1111-111111111111'
            $operator = 'operator@example.test'
            $fixture = @{
                Calls = [Collections.Generic.List[string]]::new()
                Replies = [Collections.Generic.List[object]]::new()
                DataStatus = $DataStatus
                AfterFirst = $AfterFirst
                OtherTenant = '22222222-2222-2222-2222-222222222222'
            }

            function Block-UnexpectedCall {
                $fixture.Blocked = $true
                throw 'Unexpected sign-in or transport call'
            }

            # Keep the alias targets parameterless. Even a binding error must reach
            # Block-UnexpectedCall before the caller gets a chance to catch it.
            function Connect-FixtureOperator {
                try {
                    $allowed = & {
                        param([switch]$PrivateSession, $ErrorAction)
                        $PrivateSession -and 'Stop' -eq $ErrorAction -and $args.Count -eq 0
                    } @args
                } catch { Block-UnexpectedCall }
                if (-not $allowed -or $fixture.Ready -or $fixture.Module) { Block-UnexpectedCall }
                $fixture.Module = Get-Module XDRInternals
                & $fixture.Module {
                    if ((Get-Command Invoke-RestMethod).Definition -ne 'Invoke-FixtureRest' -or
                        (Get-Command Invoke-WebRequest).Definition -ne 'Invoke-FixtureRefresh' -or
                        (Get-Command Invoke-XdrRedirectCapturingWebRequest).Definition -ne 'Block-UnexpectedCall') { Block-UnexpectedCall }
                    Set-XdrConnectionSettings -TenantId $env:XDR_MCP_TENANT_ID -SccAuth fixture -Xsrf synthetic
                    $fixture.Session = $script:session
                    Set-XdrCache -CacheKey Unrelated -TenantId $fixture.OtherTenant -Value 'present' -TTLMinutes 30
                    if ((Get-XdrCache -CacheKey Unrelated -TenantId $fixture.OtherTenant).Value -ne 'present') { throw 'Seed failed' }
                }
                $fixture.Ready = $true
            }

            function Get-FixtureRoute {
                param($Method, $Uri, $Headers, $WebSession, $ContentType, $MaximumRedirection,
                    $MaximumRetryCount, $ErrorAction, $Verbose, $Debug, $SkipHttpErrorCheck)

                # The fresh session has an unset redirect limit (-1). Portal calls
                # must still pass zero explicitly for both request limits below.
                if (-not $fixture.Ready -or $Method -isnot [string] -or $Method -ne 'Get' -or $args.Count -or
                    ($Uri -isnot [string] -and $Uri -isnot [uri]) -or
                    -not [object]::ReferenceEquals($WebSession, $fixture.Session) -or
                    $WebSession.MaximumRetryCount -ne 0 -or $WebSession.MaximumRedirection -notin -1, 0) { Block-UnexpectedCall }
                foreach ($key in 'x-tid', 'tenant-id') {
                    if ($WebSession.Headers.ContainsKey($key) -and $WebSession.Headers[$key] -ne $tenant) { Block-UnexpectedCall }
                }

                $route = switch -CaseSensitive ($Uri) {
                    'https://security.microsoft.com/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true' { 'context' }
                    'https://security.microsoft.com/apiproxy/hunting/huntingService/rules/unified?pageIndex=1&pageSize=10000&sortOrder=Ascending&isUnifiedRulesListEnabled=true' { 'detection' }
                    'https://security.microsoft.com/apiproxy/mtp/suppressionRulesService/suppressionRules' { 'tuning' }
                    "https://security.microsoft.com/?tid=$tenant" { 'refresh' }
                    default { Block-UnexpectedCall }
                }
                if ($route -eq 'context') {
                    # Explicit REST supplies only method, URI, headers, session and content type.
                    if ($PSBoundParameters.Count -ne 5) { Block-UnexpectedCall }
                    $fixture.ContextRequest = $PSBoundParameters
                } elseif (-not [object]::Equals($MaximumRedirection, 0) -or -not [object]::Equals($MaximumRetryCount, 0) -or
                    'Stop' -ne $ErrorAction -or $Verbose -ne $false -or $Debug -ne $false) { Block-UnexpectedCall }

                if ($route -eq 'refresh') {
                    if ($PSBoundParameters.ContainsKey('Headers') -or $PSBoundParameters.ContainsKey('ContentType') -or
                        $SkipHttpErrorCheck -ne $false) { Block-UnexpectedCall }
                } elseif ($PSBoundParameters.ContainsKey('SkipHttpErrorCheck') -or 'application/json' -ne $ContentType -or
                    -not [object]::Equals($Headers['x-tid'], $tenant) -or -not [object]::Equals($Headers['tenant-id'], $tenant) -or
                    -not [object]::Equals($Headers['X-XSRF-TOKEN'], 'synthetic')) { Block-UnexpectedCall }
                $route
            }

            function Invoke-FixtureRefresh {
                try { $route = Get-FixtureRoute @args } catch { Block-UnexpectedCall }
                if (-not $fixture.ExpectRefresh -or $route -ne 'refresh') { Block-UnexpectedCall }
                $fixture.ExpectRefresh = $false
                $fixture.Calls.Add('refresh')
                throw 'Synthetic refresh outage'
            }

            function Invoke-FixtureRest {
                try { $route = Get-FixtureRoute @args } catch { Block-UnexpectedCall }
                if ($route -eq 'refresh') { Block-UnexpectedCall }

                # Fail once, with the status only on Response. An admitted retry can succeed.
                $status = 0
                if ($route -eq 'context') {
                    $auth = @{ TenantId = $tenant; UserName = $operator }
                    if ($fixture.Replies.Count -eq 1) {
                        switch ($fixture.AfterFirst) {
                            'operator mismatch' { $auth.UserName = 'other@example.test' }
                            'tenant mismatch' { $auth.TenantId = $fixture.OtherTenant }
                            'context HTTP 403' { $status = 403 }
                            'context HTTP 500' { $status = 500 }
                        }
                    }
                } else {
                    $status = $fixture.DataStatus
                    $fixture.DataStatus = 0
                }
                if ($status) {
                    $response = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]$status)
                    $failure = [Microsoft.PowerShell.Commands.HttpResponseException]::new('Synthetic HTTP failure', $response)
                    $fixture.Calls.Add("$route/$status")
                    throw $failure
                }
                $fixture.Calls.Add($route)
                if ($route -eq 'context') { return @{ AuthInfo = $auth } }
                if ($route -eq 'detection') {
                    return ,@(
                        [pscustomobject]@{ Id = 41; IsEnabled = $false; Name = 'omit' }
                        [pscustomobject]@{ Id = 42; IsEnabled = $true; Name = 'omit' }
                    )
                }
                return ,@(
                    [pscustomobject]@{ Id = 61; IsEnabled = $true; IsSilent = $false; RuleTitle = 'omit' }
                    [pscustomobject]@{ Id = 62; IsEnabled = $false; IsSilent = $true; RuleTitle = 'omit' }
                )
            }

            # Constant aliases take precedence over the host's subsequent module import.
            # Install every guard before enabling the browser branch or running setup.
            Set-Alias Connect-XdrByBrowser Connect-FixtureOperator -Option Constant,AllScope
            Set-Alias Connect-XdrBySoftwarePasskey Block-UnexpectedCall -Option Constant,AllScope
            Set-Alias Invoke-WebRequest Invoke-FixtureRefresh -Option Constant,AllScope
            Set-Alias Invoke-RestMethod Invoke-FixtureRest -Option Constant,AllScope
            Set-Alias Invoke-XdrRedirectCapturingWebRequest Block-UnexpectedCall -Option Constant,AllScope
            if ((Get-Alias Connect-XdrByBrowser).Definition -ne 'Connect-FixtureOperator' -or
                (Get-Alias Connect-XdrBySoftwarePasskey).Definition -ne 'Block-UnexpectedCall') { throw 'Missing sign-in guard' }

            # Observe the store at each response. A later not_connected response can
            # clear it again and would otherwise hide a missed clear on the first error.
            class McpReplyWriter : IO.StringWriter {
                [scriptblock]$OnReply
                [void] WriteLine([string]$line) { & $this.OnReply $line }
            }
            $writer = [McpReplyWriter]::new()
            $writer.OnReply = {
                param($Line)
                $fixture.Replies.Add([pscustomobject]@{
                    Reply = ConvertFrom-Json -InputObject $Line
                    Calls = $fixture.Calls -join ','
                    Seeded = & $fixture.Module { $null -ne (Get-XdrCache -CacheKey Unrelated -TenantId $fixture.OtherTenant) }
                    CacheCount = & $fixture.Module { $script:XdrCacheStore.Count }
                })
                $fixture.Calls.Clear()
                if ($fixture.Replies.Count -eq 1 -and $fixture.Replies[0].Reply.ok) {
                    if ($fixture.AfterFirst -eq 'a conflicting selector') {
                        # Make refresh unnecessary so only the bridge's own tenant check can reject this.
                        & $fixture.Module {
                            Set-XdrCache -CacheKey XsrfToken -TenantId $fixture.OtherTenant -Value synthetic -TTLMinutes 5
                            Set-XdrCache -CacheKey XdrTenantId -Value $fixture.OtherTenant -TTLMinutes 5
                        }
                    }
                    if ($fixture.AfterFirst -eq 'token expiry and failed refresh') {
                        & $fixture.Module { (Get-XdrCache -CacheKey XsrfToken).NotValidAfter = (Get-Date).AddMinutes(-1) }
                        $fixture.ExpectRefresh = $true
                    }
                    # Simulate a caller swallowing a rejected call between two valid reads.
                    if ($fixture.AfterFirst -like 'swallowed *') {
                        try {
                            switch ($fixture.AfterFirst) {
                                'swallowed REST body' { Invoke-RestMethod -Method Post -Uri 'urn:fixture' -Body 'synthetic' }
                                'swallowed REST timeout' {
                                    # Repeat a valid context GET with just one unexpected argument.
                                    $contextRequest = $fixture.ContextRequest
                                    & (Get-Alias Invoke-RestMethod) @contextRequest -TimeoutSec 1
                                }
                                'swallowed web binding error' { Invoke-WebRequest -Uri 'urn:fixture' -Method }
                                'swallowed browser tenant' { & (Get-Alias Connect-XdrByBrowser) -PrivateSession -TenantId $tenant }
                                'swallowed passkey call' { & (Get-Alias Connect-XdrBySoftwarePasskey) }
                                'swallowed platform call' { Invoke-XdrRedirectCapturingWebRequest -Method Get -Uri 'urn:fixture' }
                            }
                        } catch { $null = $_ }
                    }
                }
            }

            $reader = [IO.StringReader]::new($Requests -join [Environment]::NewLine)
            $oldIn, $oldOut = [Console]::In, [Console]::Out
            $oldAuth, $oldTenant, $oldOperator = $env:XDR_MCP_AUTH, $env:XDR_MCP_TENANT_ID, $env:XDR_MCP_OPERATOR
            try {
                [Console]::SetIn($reader)
                [Console]::SetOut($writer)
                $env:XDR_MCP_TENANT_ID = $tenant
                $env:XDR_MCP_OPERATOR = $operator
                $env:XDR_MCP_AUTH = 'browser'
                & $Bridge
            } finally {
                $env:XDR_MCP_AUTH, $env:XDR_MCP_TENANT_ID, $env:XDR_MCP_OPERATOR = $oldAuth, $oldTenant, $oldOperator
                [Console]::SetIn($oldIn)
                [Console]::SetOut($oldOut)
                $reader.Dispose()
                $writer.Dispose()
            }
            if ($fixture.Blocked) { throw 'Fixture boundary failed' }
            if (-not $fixture.Ready -or $fixture.Calls.Count) { throw 'Incomplete fixture run' }
            $fixture.Replies
        }).AddArgument($bridge).AddArgument($requests).AddArgument($DataStatus).AddArgument($AfterFirst)
        $result = $ps.Invoke()
        if ($ps.HadErrors) { throw $ps.Streams.Error[0] }
        if ($result.Count -ne $PageSize.Count) { throw 'Unexpected number of host responses' }
        $result
    } finally {
        $ps.Dispose()
    }
}
