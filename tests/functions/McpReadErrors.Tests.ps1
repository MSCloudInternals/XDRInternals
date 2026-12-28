Describe 'MCP read error boundaries' {
    BeforeAll {
        . (Join-Path $PSScriptRoot '../../mcp/bridge/Connection.ps1')
        . (Join-Path $PSScriptRoot '../../mcp/bridge/Operations.ps1')
    }

    BeforeEach {
        Mock Initialize-XdrCollectionReadConnection { [pscustomobject]@{ TenantId = 'fixture-tenant'; Session = $null } } -ModuleName XDRInternals
        Mock Assert-XdrPortalConnection {} -ModuleName XDRInternals
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrIdentityHeaders { @{} } -ModuleName XDRInternals
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache { throw 'Failed reads must not populate the cache' } -ModuleName XDRInternals
        $mcpHttp = @{}
        Mock Invoke-RestMethod {
            $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]$mcpHttp.Status)
            $exception = [Microsoft.PowerShell.Commands.HttpResponseException]::new('Request for incident 401 failed.', $response)
            $failure = [System.Management.Automation.ErrorRecord]::new($exception, 'SyntheticHttpFailure', 'InvalidOperation', $null)
            $failure.ErrorDetails = [System.Management.Automation.ErrorDetails]::new('{"error":"Access denied"}')
            throw $failure
        } -ModuleName XDRInternals
    }

    It 'preserves HTTP status through the real <Name> read' -TestCases @(
        @{ Name = 'incident list'; Command = 'Get-XdrIncident'; Arguments = @{ LookBackInDays = 7; PageIndex = 1; PageSize = 1 } }
        @{ Name = 'incident detail'; Command = 'Get-XdrIncident'; Arguments = @{ IncidentId = 401 } }
        @{ Name = 'incident alerts'; Command = 'Get-XdrIncidentAssociatedAlert'; Arguments = @{ IncidentId = 401; PageIndex = 1; PageSize = 1 } }
        @{ Name = 'alert list'; Command = 'Get-XdrAlert'; Arguments = @{ DaysAgo = 7; PageNumber = 1; PageSize = 1 } }
        @{ Name = 'device list'; Command = 'Get-XdrEndpointDevice'; Arguments = @{ PageIndex = 1; PageSize = 1 } }
        @{ Name = 'device detail'; Command = 'Get-XdrEndpointDevice'; Arguments = @{ DeviceId = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' } }
        @{ Name = 'identity list'; Command = 'Get-XdrIdentityIdentity'; Arguments = @{ PageSize = 1; Skip = 0 } }
        @{ Name = 'identity detail'; Command = 'Get-XdrIdentityUser'; Arguments = @{ Upn = 'analyst@example.test'; ResolveOnly = $true } }
        @{ Name = 'pending actions'; Command = 'Get-XdrActionsCenterPending'; Arguments = @{ PageIndex = 1; PageSize = 1 } }
        @{ Name = 'action history'; Command = 'Get-XdrActionsCenterHistory'; Arguments = @{ Months = 1; PageIndex = 1; PageSize = 1 } }
        @{ Name = 'cloud policies'; Command = 'Get-XdrCloudAppsPolicy'; Arguments = @{ Limit = 1; Skip = 0 } }
    ) {
        param($Name, $Command, $Arguments)

        foreach ($statusCode in @(401, 403, 404, 500)) {
            $mcpHttp.Status = $statusCode
            $failure = $null
            try { & $Command @Arguments -ErrorAction Stop } catch { $failure = $_ }

            $failure | Should -Not -BeNullOrEmpty
            $expected = switch ($statusCode) {
                401 { 'not_connected' }
                403 { 'access_denied' }
                404 { 'not_found' }
                500 { 'upstream_failed' }
            }
            Get-UpstreamErrorCode $failure | Should -Be $expected
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }

    It 'maps an empty identity resolve result to not_found' {
        Mock Invoke-RestMethod { [pscustomobject]@{ results = $null } } -ModuleName XDRInternals
        $failure = $null
        try { Get-XdrIdentityUser -Upn 'missing@example.test' -ResolveOnly -ErrorAction Stop } catch { $failure = $_ }

        $failure | Should -Not -BeNullOrEmpty
        Get-UpstreamErrorCode $failure | Should -Be 'not_found'
    }

    It 'distinguishes empty, missing, scalar and oversized alert pages' {
        foreach ($response in @([pscustomobject]@{}, [pscustomobject]@{ entities = 'bad' }, [pscustomobject]@{ entities = @(1, 2) })) {
            Mock Invoke-RestMethod { $response } -ModuleName XDRInternals
            { Get-XdrAlert -DaysAgo 7 -PageNumber 2 -PageSize 1 -ErrorAction Stop } | Should -Throw
        }
        Mock Invoke-RestMethod { [pscustomobject]@{ entities = @() } } -ModuleName XDRInternals
        @(Get-XdrAlert -DaysAgo 7 -PageNumber 2 -PageSize 1) | Should -HaveCount 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 4 -Exactly -ParameterFilter {
            $request = $Body | ConvertFrom-Json
            $request.daysAgo -eq '7' -and $request.pageNumber -eq 2 -and $request.pageSize -eq 1
        }
    }

    It 'rejects <Name> before paged alert and identity rows reach the bridge or cache' -ForEach @(
        @{ Name = 'null envelope fields'; Rows = $null }
        @{ Name = 'null singleton'; Rows = @($null) }
        @{ Name = 'false singleton'; Rows = @($false) }
        @{ Name = 'zero singleton'; Rows = @(0) }
        @{ Name = 'mixed null'; Rows = @([pscustomobject]@{ alertId = 'a'; representableName = 'b' }, $null) }
        @{ Name = 'scalar object'; Rows = [pscustomobject]@{ alertId = 'a'; representableName = 'b' } }
    ) {
        $script:pageRows = $Rows
        Mock Invoke-RestMethod { [pscustomobject]@{ entities = $script:pageRows; data = $script:pageRows } } -ModuleName XDRInternals
        { Get-XdrAlert -PageSize 2 -ErrorAction Stop } | Should -Throw
        { Get-XdrIdentityIdentity -PageSize 2 -ErrorAction Stop } | Should -Throw
        foreach ($operation in 'list_alerts', 'list_identities') {
            { Invoke-PortalRead -Operation $operation -Parameters @{ days = 7; page = 1; pageSize = 2 } } | Should -Throw -ExpectedMessage 'upstream_failed'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }

    It 'preserves valid empty and singleton arrays from both real paged cmdlets' {
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod { [pscustomobject]@{ entities = $script:pageRows; data = $script:pageRows } } -ModuleName XDRInternals
        foreach ($operation in 'list_alerts', 'list_identities') {
            $parameters = @{ days = 7; page = 1; pageSize = 2 }
            $script:pageRows = @()
            $empty = Invoke-PortalRead -Operation $operation -Parameters $parameters
            ($empty -is [array]) | Should -BeTrue
            $empty | Should -HaveCount 0
            $script:pageRows = @([pscustomobject]@{ alertId = 'a'; representableName = 'b' })
            $one = Invoke-PortalRead -Operation $operation -Parameters $parameters
            ($one -is [array]) | Should -BeTrue
            $one | Should -HaveCount 1
        }
    }

    It 'rejects malformed Action Center envelopes instead of returning an empty page' {
        foreach ($response in @([pscustomobject]@{ Results = $null }, [pscustomobject]@{ Other = @() }, [pscustomobject]@{ Results = 'unexpected' }, [pscustomobject]@{ Results = @($null) }, [pscustomobject]@{ Results = @([pscustomobject]@{ actionType = 'valid' }, $null) })) {
            Mock Invoke-RestMethod { $response } -ModuleName XDRInternals
            { Get-XdrActionsCenterPending -PageIndex 1 -PageSize 1 -ErrorAction Stop } | Should -Throw
            { Get-XdrActionsCenterHistory -Months 1 -PageIndex 1 -PageSize 1 -ErrorAction Stop } | Should -Throw
        }
        Mock Invoke-RestMethod { [pscustomobject]@{ Results = @() } } -ModuleName XDRInternals
        @(Get-XdrActionsCenterPending -PageIndex 1 -PageSize 1 -ErrorAction Stop) | Should -HaveCount 0
        @(Get-XdrActionsCenterHistory -Months 1 -PageIndex 1 -PageSize 1 -ErrorAction Stop) | Should -HaveCount 0
    }
}

Describe 'MCP inventory reads through ReadOnlyHost' {
    BeforeAll {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.McpInventoryFixture.ps1')

        function Assert-McpError {
            param($Result, $Code)

            $Result.Reply.ok | Should -BeFalse
            $Result.Reply.error | Should -BeExactly $Code
            $Result.Reply.PSObject.Properties.Name | Should -Not -Contain 'data'
        }

        function Assert-McpDisconnect {
            param($Failure, $Next, $Code)

            Assert-McpError -Result $Failure -Code $Code
            $Failure.Seeded | Should -BeFalse
            $Failure.CacheCount | Should -Be 0
            Assert-McpError -Result $Next -Code 'not_connected'
            $Next.Calls | Should -BeExactly ''
            $Next.Seeded | Should -BeFalse
            $Next.CacheCount | Should -Be 0
        }
    }

    It 'fails the final fixture guard after a <Probe>' -ForEach @(
        @{ Probe = 'swallowed REST body' }
        @{ Probe = 'swallowed REST timeout' }
        @{ Probe = 'swallowed web binding error' }
        @{ Probe = 'swallowed browser tenant' }
        @{ Probe = 'swallowed passkey call' }
        @{ Probe = 'swallowed platform call' }
    ) {
        { Invoke-McpInventoryFixture -Operation list_custom_detection_rules -AfterFirst $Probe } |
            Should -Throw -ExpectedMessage '*Fixture boundary failed*'
    }

    Context '<Operation>' -ForEach @(
        @{
            Operation = 'list_custom_detection_rules'
            Route = 'detection'
            Rows = @(
                @{ id = '41'; isEnabled = $false }
                @{ id = '42'; isEnabled = $true }
            )
        }
        @{
            Operation = 'list_alert_tuning_rules'
            Route = 'tuning'
            Rows = @(
                @{ id = '61'; isEnabled = $true; isSilent = $false }
                @{ id = '62'; isEnabled = $false; isSilent = $true }
            )
        }
    ) {
        It 'verifies each accepted page, reuses the full catalog and projects only the requested fields' {
            $results = Invoke-McpInventoryFixture -Operation $Operation -PageSize 1, 2, 50, 0, 51

            ($results.Reply.id -join ',') | Should -BeExactly '1,2,3,4,5'
            $results[0].Calls | Should -BeExactly "context,$Route"
            foreach ($i in 0, 1, 2) {
                if ($i -gt 0) { $results[$i].Calls | Should -BeExactly 'context' }
                $reply = $results[$i].Reply
                $reply.ok | Should -BeTrue
                ($reply.data -is [array]) | Should -BeTrue
                $reply.data | Should -HaveCount @(1, 2, 2)[$i]
                for ($j = 0; $j -lt $reply.data.Count; $j++) {
                    $actual = $reply.data[$j]
                    $expected = $Rows[$j]
                    $fields = ($actual.PSObject.Properties.Name | Sort-Object) -join ','
                    $fields | Should -BeExactly (($expected.Keys | Sort-Object) -join ',')
                    foreach ($key in $expected.Keys) {
                        $actual.$key | Should -BeOfType ($expected[$key].GetType())
                        $actual.$key | Should -BeExactly $expected[$key]
                    }
                }
            }
            foreach ($i in 3, 4) {
                Assert-McpError -Result $results[$i] -Code 'invalid_arguments'
                $results[$i].Calls | Should -BeExactly ''
            }
        }

        It 'disconnects before serving a warm page after <Change>' -ForEach @(
            @{ Change = 'a conflicting selector'; Calls = ''; Code = 'not_connected' }
            @{ Change = 'token expiry and failed refresh'; Calls = 'refresh'; Code = 'not_connected' }
            @{ Change = 'operator mismatch'; Calls = 'context'; Code = 'not_connected' }
            @{ Change = 'tenant mismatch'; Calls = 'context'; Code = 'not_connected' }
            @{ Change = 'context HTTP 403'; Calls = 'context/403'; Code = 'access_denied' }
            @{ Change = 'context HTTP 500'; Calls = 'context/500'; Code = 'not_connected' }
        ) {
            $results = Invoke-McpInventoryFixture -Operation $Operation -PageSize 1, 1, 1 -AfterFirst $Change

            $results[0].Reply.ok | Should -BeTrue
            $results[0].Calls | Should -BeExactly "context,$Route"
            $results[0].Seeded | Should -BeTrue
            $results[1].Calls | Should -BeExactly $Calls
            Assert-McpDisconnect -Failure $results[1] -Next $results[2] -Code $Code
        }

        It 'preserves unrelated cache and permits a fresh read after a data 500' {
            $results = Invoke-McpInventoryFixture -Operation $Operation -DataStatus 500

            $results[0].Calls | Should -BeExactly "context,$Route/500"
            Assert-McpError -Result $results[0] -Code 'upstream_failed'
            $results[0].Seeded | Should -BeTrue
            $results[1].Calls | Should -BeExactly "context,$Route"
            $results[1].Reply.ok | Should -BeTrue
            $results[1].Reply.data[0].id | Should -BeExactly $Rows[0].id
            $results[1].Seeded | Should -BeTrue
        }
    }

    It 'clears the host cache and refuses the next read after <Operation> data HTTP <Status>' -ForEach @(
        @{ Operation = 'list_custom_detection_rules'; Route = 'detection'; Status = 401; Code = 'not_connected' }
        @{ Operation = 'list_custom_detection_rules'; Route = 'detection'; Status = 403; Code = 'access_denied' }
    ) {
        $results = Invoke-McpInventoryFixture -Operation $Operation -DataStatus $Status

        $results[0].Calls | Should -BeExactly "context,$Route/$Status"
        Assert-McpDisconnect -Failure $results[0] -Next $results[1] -Code $Code
    }
}
