Describe 'Critical asset rule creation' {
    InModuleScope XDRInternals {
        BeforeEach {
            $createParameters = @{
                RuleName = 'Synthetic rule'
                RuleDescription = 'Synthetic description'
                AssetType = 'Devices'
                CriticalityLevel = 'Low'
                Confirm = $false
            }
            $simpleParameters = @{ Property = 'Tags'; Operator = 'Contains'; Value = 'synthetic' }
            $advancedParameters = @{
                RuleDefinition = @{
                    conditionType = 'Operational'
                    logicalOperator = 'AND'
                    conditions = @(@{
                        conditionType = 'Simple'
                        predicate = @{ property = 'Tags'; operator = 'Contains'; value = @('synthetic') }
                    })
                }
            }
            $savedSession = $script:session
            $savedHeaders = $script:headers
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:session.MaximumRetryCount = 2
            $script:session.MaximumRedirection = 3
            $script:headers = @{ 'x-tid' = 'original'; 'tenant-id' = 'original' }
            $fixture = @{
                ruleId = 'synthetic-created'
                ruleName = 'Synthetic rule'
                ruleDescription = 'Synthetic description'
                ruleType = 'CreatedByUser'
                assetType = 'Devices'
                ruleDefinition = $advancedParameters.RuleDefinition
                actions = @(@{ actionType = 'CriticalityLevel'; value = 3 })
                isDisabled = $false
            }
            $script:responses = [System.Collections.Generic.Queue[object]]::new()
            Mock Update-XdrConnectionSettings {}
            Mock Start-Sleep {}
            Mock Clear-XdrCache {}
            Mock Get-XdrConfigurationCriticalAssetManagementClassification {
                [pscustomobject]@{ ruleId = 'synthetic-created'; ruleName = 'Synthetic rule'; isDisabled = $false }
            }
            Mock Invoke-RestMethod {
                if ($Method -eq 'Get') {
                    if ($script:responses.Count -gt 0) { $script:responses.Dequeue() }
                    else { @{ rules = @([pscustomobject]$fixture.Clone()) } }
                } elseif ($Method -eq 'Post') {
                    [pscustomobject]@{ ruleId = $fixture.ruleId }
                } elseif ($Uri -like '*/metadata') {
                    $fixture.isDisabled = $true
                }
            }
        }

        AfterEach {
            $script:session = $savedSession
            $script:headers = $savedHeaders
        }

        It 'confirms disabled creation for <parameterSet> with PassThru set to <pass>' -ForEach @(
            @{ parameterSet = 'Simple'; pass = $false }
            @{ parameterSet = 'Advanced'; pass = $true }
        ) {
            $ruleParameters = if ($parameterSet -eq 'Simple') { $simpleParameters } else { $advancedParameters }
            $result = New-XdrConfigurationCriticalAssetManagementClassification @createParameters @ruleParameters -Disabled -PassThru:$pass
            $result.ruleId | Should -Be 'synthetic-created'
            if ($pass) { $result.isDisabled | Should -BeTrue }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Post' -and $MaximumRetryCount -eq 0 -and $MaximumRedirection -eq 0
            }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Patch' -and $Uri -like '*/synthetic-created/metadata' -and
                    $MaximumRetryCount -eq 0 -and $MaximumRedirection -eq 0 -and
                    ($Body | ConvertFrom-Json).isDisabled -eq $true
            }
            $script:session.MaximumRetryCount | Should -Be 2
            $script:session.MaximumRedirection | Should -Be 3
        }

        It 'waits for a missing creation read and an enabled stale read without resending writes' {
            $script:responses.Enqueue(@{ rules = @() })
            $script:responses.Enqueue(@{ rules = @([pscustomobject]$fixture.Clone()) })
            $script:responses.Enqueue(@{ rules = @([pscustomobject]$fixture.Clone()) })
            $result = New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled -PassThru
            $result.isDisabled | Should -BeTrue
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { $Method -eq 'Post' }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { $Method -eq 'Patch' }
            Should -Invoke Invoke-RestMethod -Exactly -Times 4 -ParameterFilter { $Method -eq 'Get' }
        }

        It 'checks the live state after an uncertain disable without repeating it or removing a disabled rule' {
            Mock Invoke-RestMethod {
                $fixture.isDisabled = $true
                throw 'synthetic committed PATCH timeout'
            } -ParameterFilter { $Method -eq 'Patch' -and $Uri -like '*/metadata' }
            $result = New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled -PassThru
            $result.isDisabled | Should -BeTrue
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { $Method -eq 'Patch' }
            Should -Invoke Clear-XdrCache -Exactly -Times 2 -ParameterFilter { $TenantId -eq 'original' }
        }

        It 'skips both writes under WhatIf' {
            New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled -WhatIf
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
        }

        It 'invalidates the original cache and reports uncertainty rather than retrying a POST with no confirmed ID' {
            Mock Invoke-RestMethod { throw 'synthetic POST timeout' } -ParameterFilter { $Method -eq 'Post' }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*may be active*before retrying*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { $Method -eq 'Post' }
            Should -Invoke Invoke-RestMethod -Exactly -Times 0 -ParameterFilter { $Method -ne 'Post' }
            Should -Invoke Clear-XdrCache -Exactly -Times 1 -ParameterFilter { $TenantId -eq 'original' }
        }

        It 'stops if the POST does not identify the new rule' {
            Mock Invoke-RestMethod { [pscustomobject]@{ success = $true } } -ParameterFilter { $Method -eq 'Post' }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*did not return a rule ID*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 0 -ParameterFilter { $Method -ne 'Post' }
        }

        It 'rejects a <shape> create response without acting on any returned ID' -ForEach @(
            @{ shape = 'failed'; payload = @{ success = $false; error = 'rejected'; ruleId = 'synthetic-created' } }
            @{ shape = 'non-Boolean success'; payload = @{ success = 'True'; ruleId = 'synthetic-created' } }
            @{ shape = 'array-wrapped'; payload = @(@{ ruleId = 'synthetic-created' }) }
        ) {
            Mock Invoke-RestMethod { return ,$payload } -ParameterFilter { $Method -eq 'Post' }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*did not confirm creation*may be active*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 0 -ParameterFilter { $Method -ne 'Post' }
            Should -Invoke Clear-XdrCache -Exactly -Times 1 -ParameterFilter { $TenantId -eq 'original' }
        }

        It 'does not modify an ID that resolves to a different or predefined rule' {
            $fixture.ruleName = 'Different rule'
            $fixture.ruleType = 'Predefined'
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*did not identify*newly created rule*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 0 -ParameterFilter { $Method -eq 'Patch' }
        }

        It 'does not accept a string disabled state and does not delete when readback is inconclusive' {
            Mock Invoke-RestMethod { $fixture.isDisabled = 'True' } -ParameterFilter { $Method -eq 'Patch' -and $Uri -like '*/metadata' }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*Could not verify*disabled*may be active*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { $Method -eq 'Patch' }
            Should -Invoke Invoke-RestMethod -Exactly -Times 4 -ParameterFilter { $Method -eq 'Get' }
        }

        It 'treats explicit failed readbacks as inconclusive even when the row says <disabled>' -ForEach @(
            @{ disabled = $true }
            @{ disabled = $false }
        ) {
            Mock Invoke-RestMethod {
                $fixture.isDisabled = $true
                $failedRow = $fixture.Clone()
                $failedRow.isDisabled = $disabled
                foreach ($index in 1..3) {
                    $script:responses.Enqueue(@{ success = $false; rules = @([pscustomobject]$failedRow) })
                }
            } -ParameterFilter { $Method -eq 'Patch' -and $Uri -like '*/metadata' }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*Could not verify*disabled*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { $Method -eq 'Patch' }
        }

        It 'does not dispatch a disable when the original row uses <identity>' -ForEach @(
            @{ identity = 'an array name'; field = 'ruleName'; value = @('Synthetic rule') }
            @{ identity = 'an array ID'; field = 'ruleId'; value = @('synthetic-created') }
            @{ identity = 'an ordinally different name'; field = 'ruleName'; value = ('Synthetic rule' + [char]0x200B) }
            @{ identity = 'an ordinally different ID'; field = 'ruleId'; value = ('synthetic-created' + [char]0x200B) }
        ) {
            $fixture[$field] = $value
            Mock Invoke-RestMethod {
                [pscustomobject]@{ ruleId = 'synthetic-created' }
            } -ParameterFilter { $Method -eq 'Post' }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw
            Should -Invoke Invoke-RestMethod -Exactly -Times 0 -ParameterFilter { $Method -eq 'Patch' }
        }

        It 'requires the rule list response itself to be a single object' {
            Mock Invoke-RestMethod {
                return ,@(@{ rules = @([pscustomobject]$fixture.Clone()) })
            } -ParameterFilter { $Method -eq 'Get' }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*Could not verify*disabled*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 0 -ParameterFilter { $Method -eq 'Patch' }
        }

        It 'rejects a singleton <route> array decoded by the actual HTTP client' -ForEach @(
            @{ route = 'POST'; post = '[{"ruleId":"synthetic-created"}]'; failure = '*did not confirm creation*' }
            @{ route = 'GET'; post = '{"ruleId":"synthetic-created"}'; failure = '*Could not verify*disabled*' }
        ) {
            $realRestMethod = Get-Command Microsoft.PowerShell.Utility\Invoke-RestMethod -CommandType Cmdlet
            $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
            $server = [powershell]::Create()
            $stop = [Threading.ManualResetEventSlim]::new($false)
            try {
                $listener.Start()
                $origin = "http://127.0.0.1:$($listener.LocalEndpoint.Port)"
                $get = '[{"rules":[{"ruleId":"synthetic-created","ruleName":"Synthetic rule","ruleType":"CreatedByUser","assetType":"Devices","isDisabled":true},{"ruleId":"unrelated","ruleName":"Unrelated","ruleType":"CreatedByUser","assetType":"Devices","isDisabled":true}]}]'
                $serve = {
                    param($Listener, $Stop, $Post, $Get)
                    while (-not $Stop.IsSet) {
                        if (-not $Listener.Pending()) {
                            Start-Sleep -Milliseconds 15
                            continue
                        }
                        $client = $Listener.AcceptTcpClient()
                        try {
                            $stream = $client.GetStream()
                            $stream.ReadTimeout = 5000
                            $reader = [IO.StreamReader]::new($stream)
                            $request = $reader.ReadLine()
                            $length = 0
                            while ($line = $reader.ReadLine()) {
                                if ($line -match '^Content-Length:\s*(\d+)$') { $length = [int]$Matches[1] }
                            }
                            if ($length) {
                                $buffer = [char[]]::new($length)
                                $null = $reader.ReadBlock($buffer, 0, $length)
                            }
                            $body = if ($request -like 'POST *') { $Post } else { $Get }
                            $reply = "HTTP/1.1 200 OK`r`nContent-Type: application/json`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n$body"
                            $bytes = [Text.Encoding]::ASCII.GetBytes($reply)
                            $stream.Write($bytes, 0, $bytes.Length)
                        } finally {
                            $client.Dispose()
                        }
                    }
                }
                $null = $server.AddScript($serve.ToString()).AddArgument($listener).AddArgument($stop).AddArgument($post).AddArgument($get)
                $pending = $server.BeginInvoke()
                Mock Invoke-RestMethod {
                    $request = @{ Uri = "$origin/rules"; Method = $Method; TimeoutSec = 5; ErrorAction = 'Stop' }
                    if ($Body) { $request.Body = $Body; $request.ContentType = 'application/json' }
                    & $realRestMethod @request
                }
                {
                    New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled -PassThru
                } | Should -Throw $failure
                Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { $Method -eq 'Post' }
                Should -Invoke Invoke-RestMethod -Exactly -Times 0 -ParameterFilter { $Method -eq 'Patch' }
                $stop.Set()
                $null = $server.EndInvoke($pending)
            } finally {
                $stop.Set()
                $listener.Stop()
                $server.Dispose()
                $stop.Dispose()
            }
        }

        It 'removes only the owned ID, once, and reconciles a committed cleanup timeout' {
            Mock Invoke-RestMethod {} -ParameterFilter { $Method -eq 'Patch' -and $Uri -like '*/metadata' }
            Mock Invoke-RestMethod {
                $script:responses.Enqueue(@{ rules = @([pscustomobject]$fixture.Clone()) })
                $script:responses.Enqueue(@{ rules = @() })
                throw 'synthetic committed cleanup timeout'
            } -ParameterFilter { $Method -eq 'Patch' -and $Uri -like '*/synthetic-created' }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*synthetic-created*new rule was removed*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Patch' -and $Uri -like '*/synthetic-created' -and
                    ($Body | ConvertFrom-Json).isDeleted -and
                    $MaximumRetryCount -eq 0 -and $MaximumRedirection -eq 0
            }
            Should -Invoke Clear-XdrCache -Exactly -Times 3 -ParameterFilter { $TenantId -eq 'original' }
        }

        It 'does not confirm removal from <shape>' -ForEach @(
            @{ shape = 'an error envelope'; payload = @{ error = 'synthetic backend error' } }
            @{ shape = 'a list with a null row'; payload = @{ rules = @($null) } }
            @{ shape = 'an explicitly failed empty list'; payload = @{ success = $false; rules = @() } }
            @{ shape = 'an empty page with a continuation'; payload = @{ rules = @(); continuationToken = 'pending' } }
        ) {
            Mock Invoke-RestMethod {} -ParameterFilter { $Method -eq 'Patch' -and $Uri -like '*/metadata' }
            Mock Invoke-RestMethod {
                foreach ($index in 1..3) { $script:responses.Enqueue($payload) }
            } -ParameterFilter { $Method -eq 'Patch' -and $Uri -like '*/synthetic-created' }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*synthetic-created*Cleanup could not be verified*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 2 -ParameterFilter { $Method -eq 'Patch' }
        }

        It 'stops on a replacement connection during reconciliation before it can remove a rule' {
            Mock Invoke-RestMethod {
                $script:headers = @{ 'x-tid' = 'replacement'; 'tenant-id' = 'replacement' }
            } -ParameterFilter { $Method -eq 'Patch' -and $Uri -like '*/metadata' }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*connection changed*synthetic-created*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { $Method -eq 'Patch' }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { $Method -eq 'Get' }
        }

        It 'stops when the connection switches on the last enabled read before rollback' {
            $script:ruleReadCount = 0
            Mock Invoke-RestMethod {} -ParameterFilter { $Method -eq 'Patch' -and $Uri -like '*/metadata' }
            Mock Invoke-RestMethod {
                $script:ruleReadCount++
                if ($script:ruleReadCount -eq 4) {
                    $script:headers = @{ 'x-tid' = 'replacement'; 'tenant-id' = 'replacement' }
                }
                @{ rules = @([pscustomobject]$fixture.Clone()) }
            } -ParameterFilter { $Method -eq 'Get' }
            {
                New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled
            } | Should -Throw '*connection changed*synthetic-created*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 4 -ParameterFilter { $Method -eq 'Get' }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { $Method -eq 'Patch' }
        }

        It 'preserves ordinary enabled creation, including PassThru with an explicit false switch' {
            $result = New-XdrConfigurationCriticalAssetManagementClassification @createParameters @simpleParameters -Disabled:$false -PassThru
            $result.ruleName | Should -Be 'Synthetic rule'
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $payload = $Body | ConvertFrom-Json
                $Method -eq 'Post' -and $Uri -like '*/xspmatlas/assetrules' -and
                    $payload.isDisabled -is [bool] -and $payload.isDisabled -eq $false
            }
            Should -Invoke Get-XdrConfigurationCriticalAssetManagementClassification -Exactly -Times 1 -ParameterFilter { $Force }
        }
    }
}
