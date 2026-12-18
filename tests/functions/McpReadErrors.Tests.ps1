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
        Mock Invoke-RestMethod {
            $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]$global:__pester_data.McpHttpStatus)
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
            $global:__pester_data.McpHttpStatus = $statusCode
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
