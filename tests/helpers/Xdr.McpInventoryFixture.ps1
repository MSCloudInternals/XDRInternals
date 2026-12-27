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

            function Connect-FixtureOperator {
                [CmdletBinding()]
                param([switch]$PrivateSession)

                if (-not $PrivateSession -or $fixture.Ready) { Block-UnexpectedCall }
                $fixture.Module = Get-Module XDRInternals
                & $fixture.Module {
                    if ((Get-Command Invoke-RestMethod).Definition -ne 'Invoke-FixtureRest' -or
                        (Get-Command Invoke-WebRequest).Definition -ne 'Invoke-FixtureRefresh' -or
                        (Get-Command Invoke-XdrRedirectCapturingWebRequest).Definition -ne 'Block-UnexpectedCall') { Block-UnexpectedCall }
                    Set-XdrConnectionSettings -TenantId $env:XDR_MCP_TENANT_ID -SccAuth fixture -Xsrf synthetic
                    Set-XdrCache -CacheKey Unrelated -TenantId $fixture.OtherTenant -Value 'present' -TTLMinutes 30
                    if ((Get-XdrCache -CacheKey Unrelated -TenantId $fixture.OtherTenant).Value -ne 'present') { throw 'Seed failed' }
                }
                $fixture.Ready = $true
            }

            function Invoke-FixtureRefresh {
                param($Method, $Uri)

                if (-not $fixture.ExpectRefresh -or $Method -ne 'Get' -or
                    $Uri -cne "https://security.microsoft.com/?tid=$tenant") { Block-UnexpectedCall }
                $fixture.ExpectRefresh = $false
                $fixture.Calls.Add('refresh')
                throw 'Synthetic refresh outage'
            }

            function Invoke-FixtureRest {
                [CmdletBinding()]
                [OutputType([hashtable], [object[]])]
                param($Method, $Uri, $Headers, $WebSession, $ContentType, $MaximumRedirection, $MaximumRetryCount)

                if (-not $fixture.Ready -or $Method -ne 'Get' -or $ContentType -ne 'application/json' -or
                    -not $WebSession -or $Headers['x-tid'] -ne $tenant -or $Headers['X-XSRF-TOKEN'] -ne 'synthetic' -or
                    $MaximumRedirection -or $MaximumRetryCount) { Block-UnexpectedCall }

                $route = switch -CaseSensitive ($Uri) {
                    'https://security.microsoft.com/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true' { 'context' }
                    'https://security.microsoft.com/apiproxy/hunting/huntingService/rules/unified?pageIndex=1&pageSize=10000&sortOrder=Ascending&isUnifiedRulesListEnabled=true' { 'detection' }
                    'https://security.microsoft.com/apiproxy/mtp/suppressionRulesService/suppressionRules' { 'tuning' }
                    default { Block-UnexpectedCall }
                }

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
                if ($fixture.Replies.Count -eq 1) {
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
            if (-not $fixture.Ready -or $fixture.Blocked -or $fixture.Calls.Count) { throw 'Fixture boundary failed' }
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
