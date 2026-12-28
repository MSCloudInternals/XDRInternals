Describe 'Invoke-XdrAdvancedHunting' {
    It 'stops an uncaught script at a malformed response under the default error preference' {
        # Pester catches errors in this runspace. Run the caller with its own default preferences.
        $caller = [powershell]::Create()
        try {
            $null = $caller.AddScript({
                param($manifest)
                $module = Import-Module $manifest -PassThru -ErrorAction Stop
                & $module {
                    $script:headers = @{}
                    Set-Item Function:script:Update-XdrConnectionSettings -Value {}
                    Set-Item Function:script:Invoke-XdrPortalRequest -Value { [pscustomobject]@{} }
                }
                Invoke-XdrAdvancedHunting 'print 1'
                'continued'
            }).AddArgument((Join-Path $PSScriptRoot '../../XDRInternals/XDRInternals.psd1'))
            { $caller.Invoke() } | Should -Throw '*Invalid Advanced Hunting response*'
        } finally {
            $caller.Dispose()
        }
    }

    InModuleScope XDRInternals {
        BeforeEach {
            $script:huntSavedSession = $script:session
            $script:huntSavedHeaders = $script:headers
            $script:huntSavedUrl = $script:XdrBaseUrl
            $script:XdrBaseUrl = 'https://security.microsoft.us/'
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ 'x-fixture' = 'original' }
            Mock Update-XdrConnectionSettings {}
            Mock Invoke-RestMethod {
                [pscustomobject]@{
                    Results = @()
                    Schema = @([pscustomobject]@{ Name = 'DeviceName' })
                    Stats = [pscustomobject]@{ Quota = 42 }
                }
            }
        }

        AfterEach {
            $script:session = $script:huntSavedSession
            $script:headers = $script:huntSavedHeaders
            $script:XdrBaseUrl = $script:huntSavedUrl
            Remove-Item -LiteralPath Variable:script:huntSavedSession, Variable:script:huntSavedHeaders, Variable:script:huntSavedUrl -ErrorAction SilentlyContinue
        }

        It 'posts both query fields and UTC times to the configured origin' {
            $start = [datetime]::new(2026, 1, 1, 12, 30, 0, 123, [DateTimeKind]::Utc)
            Invoke-XdrAdvancedHunting 'DeviceInfo | take 3' -StartTime $start.ToLocalTime() -EndTime $start.AddHours(1) -Top 3 -TimeoutSeconds 45
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $json = ConvertFrom-Json -InputObject $Body -AsHashtable
                $Uri.AbsoluteUri -ceq 'https://security.microsoft.us/apiproxy/hunting/huntingService/queryExecutor' -and
                $Method -eq 'Post' -and $ContentType -eq 'application/json' -and
                $OperationTimeoutSeconds -eq 45 -and $json.Count -eq 5 -and
                $json.QueryText -ceq 'DeviceInfo | take 3' -and $json.EncodedQueryText -ceq $json.QueryText -and
                $Body.Contains('"StartTime":"2026-01-01T12:30:00.123Z"') -and
                $Body.Contains('"EndTime":"2026-01-01T13:30:00.123Z"') -and
                $json.MaxRecordCount -eq 3
            }
        }

        It 'uses a 24-hour window ending at the supplied time' {
            Invoke-XdrAdvancedHunting 'print 1' -EndTime ([datetime]::new(2026, 1, 2, 0, 0, 0, [DateTimeKind]::Utc))
            Should -Invoke Invoke-RestMethod -Times 1 -ParameterFilter {
                $Body -match '"StartTime":"2026-01-01T00:00:00.000Z"' -and $Body -match '"MaxRecordCount":10000'
            }
        }

        It 'emits individual rows for each piped query' {
            Mock Invoke-RestMethod {
                $q = ($Body | ConvertFrom-Json).QueryText
                [pscustomobject]@{ Results = @([pscustomobject]@{ Q = $q }, [pscustomobject]@{ Q = $q }) }
            }
            $values = 'A', 'B' | Invoke-XdrAdvancedHunting | Select-Object -ExpandProperty Q
            ($values -join '') | Should -Be 'AABB'
        }

        It 'emits no empty rows and retains metadata with Raw' {
            @(Invoke-XdrAdvancedHunting 'print 1 | take 0').Count | Should -Be 0
            $response = Invoke-XdrAdvancedHunting 'print 1 | take 0' -Raw
            $response.Results.Count | Should -Be 0
            $response.Schema[0].Name | Should -Be 'DeviceName'
            $response.Stats.Quota | Should -Be 42
        }

        It 'disables redirects and restores session headers after HTTP 302' {
            Mock Invoke-RestMethod {
                $Headers['x-fixture'] = 'changed'
                $WebSession.Headers['x-fixture'] = 'changed'
                throw 'HTTP 302'
            }
            { Invoke-XdrAdvancedHunting 'print 1' } | Should -Throw '*302*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0
            }
            $script:headers['x-fixture'] | Should -Be 'original'
            $script:session.Headers.ContainsKey('x-fixture') | Should -BeFalse
        }

        It 'preserves HTTP status classification' {
            Mock Invoke-RestMethod {
                $exception = [InvalidOperationException]::new('request failed')
                $exception.Data['XdrHttpStatusCode'] = 429
                throw $exception
            }
            $failure = { Invoke-XdrAdvancedHunting 'print 1' -Raw } | Should -Throw -PassThru
            $failure.Exception.Data['XdrHttpStatusCode'] | Should -Be 429
        }

        It 'preserves a one-row array with benign error metadata and ErrorCode <Code>' -ForEach @(
            @{ Code = 'OK' }
            @{ Code = 0 }
            @{ Code = '0' }
        ) {
            Mock Invoke-RestMethod {
                [pscustomobject]@{
                    Results = @([pscustomobject]@{ Value = 7 })
                    Error = $null
                    Errors = @()
                    ErrorCode = $Code
                    Success = $true
                }
            }
            $rows = @(Invoke-XdrAdvancedHunting 'print Value=7' -Top 1)
            $rows.Count | Should -Be 1
            $rows[0].Value | Should -Be 7
            $raw = Invoke-XdrAdvancedHunting 'print Value=7' -Top 1 -Raw
            ($raw.Results -is [array]) | Should -BeTrue
            $raw.Results.Count | Should -Be 1
            $raw.Results[0].Value | Should -Be 7
        }

        It 'maps a <Kind> through the bridge using the real cmdlet' -ForEach @(
            @{ Kind = 'malformed envelope'; Reply = 'bad'; Code = 'invalid_response' }
            @{ Kind = 'missing Results'; Reply = [pscustomobject]@{}; Code = 'invalid_response' }
            @{ Kind = 'malformed row'; Reply = [pscustomobject]@{ Results = @(1) }; Code = 'invalid_response' }
            @{ Kind = 'query error'; Reply = [pscustomobject]@{ Error = 'bad query' }; Code = 'upstream_failed' }
            @{ Kind = 'transport error with similar wording'; Reply = [InvalidOperationException]::new('Invalid Advanced Hunting response. Transport failed.'); Code = 'upstream_failed' }
        ) {
            . (Join-Path $PSScriptRoot '../../mcp/bridge/Connection.ps1')
            . (Join-Path $PSScriptRoot '../../mcp/bridge/Operations.ps1')
            Mock Invoke-XdrPortalRequest {
                if ($Reply -is [Exception]) { throw $Reply }
                $Reply
            }

            { Invoke-BoundedPortalHunt -Query 'print 1' -PageSize 1 } | Should -Throw -ExpectedMessage $Code
            Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
        }

        It 'rejects a <Kind> response' -ForEach @(
            @{ Kind = 'login page'; Reply = '<html>login</html>' }
            @{ Kind = 'plain string'; Reply = 'unexpected' }
            @{ Kind = 'null'; Reply = $null }
        ) {
            Mock Invoke-RestMethod { $Reply }
            $failure = { Invoke-XdrAdvancedHunting 'print 1' } | Should -Throw '*Invalid Advanced Hunting response*' -PassThru
            $failure.FullyQualifiedErrorId | Should -BeExactly 'XdrInvalidAdvancedHuntingResponse'
            $failure.CategoryInfo.Category | Should -Be 'InvalidData'
            $failure.Exception | Should -BeOfType ([IO.InvalidDataException])
        }

        It 'rejects a pipeline-wrapped primitive row' {
            Mock Invoke-RestMethod { [pscustomobject]@{ Results = @('bad' | ForEach-Object { $_ }) } }
            { Invoke-XdrAdvancedHunting 'print 1' -Raw } | Should -Throw '*Invalid Advanced Hunting response*'
        }

        It 'rejects malformed or oversized responses <Json>' -ForEach @(
            @{ Json = '{}' }
            @{ Json = '{"Results":null}' }
            @{ Json = '{"Results":{}}' }
            @{ Json = '{"Results":[1]}' }
            @{ Json = '{"Results":[{},{}]}' }
        ) {
            Mock Invoke-RestMethod { ConvertFrom-Json -InputObject $Json }
            { Invoke-XdrAdvancedHunting 'print 1' -Top 1 -Raw } | Should -Throw '*Invalid Advanced Hunting response*'
        }

        It 'rejects error envelopes even with empty results' -ForEach @(
            @{ FailureField = 'Error'; FailureValue = 'invalid KQL' }
            @{ FailureField = 'Errors'; FailureValue = @('failed') }
            @{ FailureField = 'Error'; FailureValue = [pscustomobject]@{ Message = 'failed' } }
            @{ FailureField = 'Success'; FailureValue = $false }
            @{ FailureField = 'Success'; FailureValue = 'false' }
            @{ FailureField = 'HasErrors'; FailureValue = $true }
            @{ FailureField = 'ErrorCode'; FailureValue = 'BadRequest' }
        ) {
            Mock Invoke-RestMethod { [pscustomobject]@{ Results = @(); $FailureField = $FailureValue } }
            { Invoke-XdrAdvancedHunting 'bad query' } | Should -Throw '*query error*'
        }

        It 'rejects invalid bounds and blank queries before dispatch' {
            { Invoke-XdrAdvancedHunting ' ' } | Should -Throw
            { Invoke-XdrAdvancedHunting 'A' -StartTime '2026-01-02' -EndTime '2026-01-01' } | Should -Throw '*StartTime*'
            { Invoke-XdrAdvancedHunting 'A' -Top 0 } | Should -Throw
            { Invoke-XdrAdvancedHunting 'A' -MaxRecordCount 10001 } | Should -Throw
            { Invoke-XdrAdvancedHunting 'A' -TimeoutSeconds 601 } | Should -Throw
            Should -Invoke Invoke-RestMethod -Times 0 -Exactly
        }
    }
}
