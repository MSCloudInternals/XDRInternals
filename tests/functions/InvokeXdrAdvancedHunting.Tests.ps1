Describe 'Invoke-XdrAdvancedHunting' {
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
            Remove-Variable huntSavedSession, huntSavedHeaders, huntSavedUrl -Scope Script
        }

        It 'posts both query fields and UTC times to the configured origin' {
            $start = [datetime]::new(2026, 1, 1, 12, 30, 0, 123, [DateTimeKind]::Utc)
            Invoke-XdrAdvancedHunting 'DeviceInfo | take 3' -StartTime $start.ToLocalTime() -EndTime $start.AddHours(1) -Top 3 -TimeoutSeconds 45
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $json = ConvertFrom-Json -InputObject $Body -AsHashtable -DateKind String
                $Uri.AbsoluteUri -ceq 'https://security.microsoft.us/apiproxy/hunting/huntingService/queryExecutor' -and
                $Method -eq 'Post' -and $ContentType -eq 'application/json' -and
                $OperationTimeoutSeconds -eq 45 -and $json.Count -eq 5 -and
                $json.QueryText -ceq 'DeviceInfo | take 3' -and $json.EncodedQueryText -ceq $json.QueryText -and
                $json.StartTime -ceq '2026-01-01T12:30:00.123Z' -and $json.EndTime -ceq '2026-01-01T13:30:00.123Z' -and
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
            @{ FailureField = 'Success'; FailureValue = $false }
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
