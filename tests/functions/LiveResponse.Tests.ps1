Describe 'Live Response batching' {
    BeforeAll {
        Import-Module "$global:testroot\..\XDRInternals\XDRInternals.psd1" -Force
    }

    BeforeEach {
        Mock Invoke-XdrLiveResponsePollRequest {
            # Reuse the fixture transport for polling and submission routes.
            & (Get-Module XDRInternals) {
                param($Uri, $WebSession, $Headers)
                Invoke-RestMethod -Uri $Uri -Method Get -WebSession $WebSession -Headers $Headers
            } $Uri $WebSession $Headers
        } -ModuleName XDRInternals
    }

    Describe 'Invoke-XdrRateLimitedBatch' {
        It 'automatically loads caller-scoped helpers and their module dependencies in background runspaces' {
            InModuleScope XDRInternals {
                function Get-TestBatchState {
                    param($Status)
                    Get-XdrLiveResponseCommandState -Response @{ status = $Status }
                }

                $callerRunspace = [runspace]::DefaultRunspace.InstanceId
                $results = Invoke-XdrRateLimitedBatch -Items @(1, 2) -OperationName 'Load helpers' -ItemScript {
                    param($Item)
                    [pscustomobject]@{
                        State    = Get-TestBatchState -Status $Item
                        Runspace = [runspace]::DefaultRunspace.InstanceId
                    }
                }

                $results.Success | Should -Be @($true, $true)
                $results.Result.State | Should -Be @('Completed', 'Failed')
                $results.Result.Runspace | Should -Not -Contain $callerRunspace
            }
        }

        It 'does not warn when all items fit in a single batch' {
            InModuleScope XDRInternals {
                $warnings = @()
                $result = @(Invoke-XdrRateLimitedBatch -Items @(1..5) -OperationName 'Example' -ItemScript {
                        param($Item, $SharedParameters)
                        $Item
                    } -WarningVariable warnings)

                $result.Count | Should -Be 5
                $warnings.Count | Should -Be 0
            }
        }

        It 'warns when multiple batches are required' {
            InModuleScope XDRInternals {
                $warnings = @()
                $result = @(Invoke-XdrRateLimitedBatch -Items @(1..11) -OperationName 'Example' -ItemScript {
                        param($Item, $SharedParameters)
                        $Item
                    } -BatchDelaySeconds 0 -WarningVariable warnings)

                $result.Count | Should -Be 11
                $warnings.Count | Should -Be 1
                $warnings[0].ToString() | Should -Match '11 items in 2 minute\(s\)'
            }
        }

        It 'invokes batch and completion callbacks' {
            InModuleScope XDRInternals {
                $startedBatches = [System.Collections.Generic.List[object]]::new()
                $completedItems = [System.Collections.Generic.List[int]]::new()

                $null = Invoke-XdrRateLimitedBatch -Items @(1..11) -OperationName 'Example' -ItemScript {
                    param($Item, $SharedParameters)
                    $Item
                } -BatchDelaySeconds 0 -BatchStartedScript {
                    param($BatchNumber, $TotalBatches, $Items)

                    $startedBatches.Add([PSCustomObject]@{
                            BatchNumber  = $BatchNumber
                            TotalBatches = $TotalBatches
                            Count        = @($Items).Count
                        }) | Out-Null
                } -ItemCompletedScript {
                    param($BatchNumber, $TotalBatches, $Result)

                    if ($Result.Success) {
                        $completedItems.Add([int]$Result.Item) | Out-Null
                    }
                }

                $startedBatches.Count | Should -Be 2
                $startedBatches[0].BatchNumber | Should -Be 1
                $startedBatches[0].TotalBatches | Should -Be 2
                $startedBatches[0].Count | Should -Be 10
                $startedBatches[1].Count | Should -Be 1
                @($completedItems | Sort-Object) | Should -Be @(1..11)
            }
        }
    }

    Describe 'Live Response mutation guards' {
        BeforeEach {
            Mock Update-XdrConnectionSettings { throw 'unexpected connection refresh' } -ModuleName XDRInternals
            Mock Invoke-RestMethod { throw 'unexpected transport' } -ModuleName XDRInternals
            Mock Get-XdrEndpointDevice { throw 'unexpected lookup' } -ModuleName XDRInternals
            Mock Invoke-XdrRateLimitedBatch { throw 'unexpected batch' } -ModuleName XDRInternals
        }

        It 'previews a bound wrapper action without dispatching (LiveResponse=<Selector>)' -ForEach @(
            @{ Selector = $true }
            @{ Selector = $false }
        ) {
            Mock Connect-XdrEndpointDeviceLiveResponse {} -ModuleName XDRInternals
            Invoke-XdrEndpointDeviceAction -LiveResponse:$Selector -DeviceId ('a' * 40) -WhatIf
            Should -Invoke Connect-XdrEndpointDeviceLiveResponse -ModuleName XDRInternals -Times 0 -Exactly
            Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0 -Exactly
        }

        It 'dispatches a confirmed wrapper action once' {
            Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
            Mock Connect-XdrEndpointDeviceLiveResponse {} -ModuleName XDRInternals
            Invoke-XdrEndpointDeviceAction -LiveResponse -DeviceId ('a' * 40) -Confirm:$false
            Should -Invoke Connect-XdrEndpointDeviceLiveResponse -ModuleName XDRInternals -Times 1 -Exactly
        }

        It 'previews pipeline sessions without service or worker calls (NonInteractive=<Batch>)' -ForEach @(
            @{ Batch = $true }
            @{ Batch = $false }
        ) {
            $devices = @('a', 'b') | ForEach-Object { [pscustomobject]@{ DeviceId = $_ * 40 } }
            @($devices | Connect-XdrEndpointDeviceLiveResponse -NonInteractive:$Batch -WhatIf).Count | Should -Be 0
            Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0 -Exactly
            Should -Invoke Get-XdrEndpointDevice -ModuleName XDRInternals -Times 0 -Exactly
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
            Should -Invoke Invoke-XdrRateLimitedBatch -ModuleName XDRInternals -Times 0 -Exactly
        }

        It 'does not prompt again when Connect closes its own session' {
            $command = Get-Command Connect-XdrEndpointDeviceLiveResponse
            $disconnectCalls = $command.ScriptBlock.Ast.FindAll({
                    param($node)
                    $node -is [System.Management.Automation.Language.CommandAst] -and
                    $node.GetCommandName() -eq 'Disconnect-XdrEndpointDeviceLiveResponse'
                }, $true)

            $disconnectCalls.Count | Should -Be 1
            foreach ($call in $disconnectCalls) {
                $confirm = $call.CommandElements | Where-Object {
                    $_ -is [System.Management.Automation.Language.CommandParameterAst] -and
                    $_.ParameterName -eq 'Confirm'
                }
                $confirm.Argument.Extent.Text | Should -Be '$false'
            }
        }

        It 'previews disconnect while retaining the active session' {
            InModuleScope XDRInternals {
                $original = $script:LiveResponseSession
                try {
                    $script:LiveResponseSession = @{ SessionId = 'CLR-fixture' }
                    Disconnect-XdrEndpointDeviceLiveResponse -SessionId 'CLR-fixture' -WhatIf
                    $script:LiveResponseSession.SessionId | Should -Be 'CLR-fixture'
                } finally {
                    $script:LiveResponseSession = $original
                }
            }
            Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0 -Exactly
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
        }
    }

    Describe 'Connect-XdrEndpointDeviceLiveResponse -NonInteractive' {
        BeforeEach {
            Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
            Mock Get-XdrRequestContextSnapshot {
                [PSCustomObject]@{
                    BaseUrl     = 'https://security.microsoft.com'
                    CookieData  = @()
                    HeadersData = @{}
                    UserAgent   = 'XDRInternals-Test-Browser/1.0'
                }
            } -ModuleName XDRInternals
        }

        It 'restores the browser user-agent on requests made by connection workers' {
            Mock Start-Sleep {} -ModuleName XDRInternals
            Mock Invoke-RestMethod {
                if ($Uri -like '*create_session*') {
                    return [PSCustomObject]@{ session_id = 'CLR-worker' }
                }
                if ($Uri -like '*/sessions/CLR-worker`?*') {
                    return [PSCustomObject]@{ session_status = 1 }
                }
                if ($Uri -like '*/sessions/CLR-worker/commands/*') {
                    return [PSCustomObject]@{ command_id = 'cmd-worker'; status = 1 }
                }
                if ($Uri -like '*get_command_definitions*') {
                    return [PSCustomObject]@{ command_definition_id = 'processes' }
                }
                throw "Unexpected Uri: $Uri"
            } -ModuleName XDRInternals
            Mock Invoke-XdrRateLimitedBatch {
                param($Items, $ItemScript, $SharedParameters)
                foreach ($item in $Items) {
                    [PSCustomObject]@{
                        Success = $true
                        Item    = $item
                        Result  = & $ItemScript -Item $item -SharedParameters $SharedParameters
                    }
                }
            } -ModuleName XDRInternals

            $devices = 1..2 | ForEach-Object {
                [PSCustomObject]@{
                    SenseMachineId  = ('{0:x40}' -f $_)
                    ComputerDnsName = "device$_"
                    LastSeen        = '2026-03-25T12:34:56Z'
                    OsPlatform      = 'Windows10'
                }
            }
            $result = @($devices | Connect-XdrEndpointDeviceLiveResponse -NonInteractive -NoStatusTable)

            $result.Count | Should -Be 2
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 8 -Exactly
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 8 -Exactly -ParameterFilter {
                $WebSession.UserAgent -eq 'XDRInternals-Test-Browser/1.0'
            }
        }

        It 'throws when more than 50 devices are piped to noninteractive connect' {
            $devices = 1..51 | ForEach-Object {
                [PSCustomObject]@{
                    SenseMachineId = ('{0:x40}' -f $_)
                }
            }

            {
                $devices | Connect-XdrEndpointDeviceLiveResponse -NonInteractive -WarningAction SilentlyContinue | Out-Null
            } | Should -Throw '*maximum of 50*'
        }

        It 'buffers all piped devices into a single rate-limited batch call' {
            Mock Invoke-XdrRateLimitedBatch {
                param($Items)

                @($Items | ForEach-Object {
                        [PSCustomObject]@{
                            Success   = $true
                            Item      = $_
                            ErrorText = $null
                            Result    = [PSCustomObject]@{
                                SessionId = "CLR-$($_.DeviceId.Substring(0, 6))"
                                DeviceId  = $_.DeviceId
                            }
                        }
                    })
            } -ModuleName XDRInternals

            $devices = 1..27 | ForEach-Object {
                [PSCustomObject]@{
                    SenseMachineId  = ('{0:x40}' -f $_)
                    ComputerDnsName = "device$_"
                    LastSeen        = '2026-03-25T12:34:56Z'
                    OsPlatform      = 'Windows10'
                }
            }

            $result = @($devices | Connect-XdrEndpointDeviceLiveResponse -NonInteractive -WarningAction SilentlyContinue)

            $result.Count | Should -Be 27
            Should -Invoke Invoke-XdrRateLimitedBatch -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
                $OperationName -eq 'Connect-XdrEndpointDeviceLiveResponse -NonInteractive' -and
                $Items.Count -eq 27 -and
                $Items[0].DeviceName -eq 'device1' -and
                $Items[0].LastSeen -eq '2026-03-25T12:34:56Z' -and
                $Items[0].OsPlatform -eq 'Windows10' -and
                $SharedParameters.UserAgent -eq 'XDRInternals-Test-Browser/1.0'
            }
        }

        It 'suppresses the live status table when NoStatusTable is used' {
            Mock Invoke-XdrRateLimitedBatch {
                param($Items, $BatchStartedScript, $ItemCompletedScript)

                if ($BatchStartedScript) {
                    & $BatchStartedScript -BatchNumber 1 -TotalBatches 1 -Items $Items
                }

                $results = @($Items | ForEach-Object {
                        $result = [PSCustomObject]@{
                            Success   = $true
                            Item      = $_
                            ErrorText = $null
                            Result    = [PSCustomObject]@{
                                SessionId          = "CLR-$($_.DeviceId.Substring(0, 6))"
                                DeviceId           = $_.DeviceId
                                DeviceName         = $_.DeviceName
                                OsPlatform         = $_.OsPlatform
                                CurrentDirectory   = 'C:\'
                                CommandDefinitions = @()
                                AvailableCommands  = @('processes')
                                ConnectedOnUtc     = '2026-03-26T05:00:00Z'
                            }
                        }

                        if ($ItemCompletedScript) {
                            & $ItemCompletedScript -BatchNumber 1 -TotalBatches 1 -Result $result
                        }

                        $result
                    })

                @($results)
            } -ModuleName XDRInternals
            Mock Write-Host {} -ModuleName XDRInternals

            $devices = 1..2 | ForEach-Object {
                [PSCustomObject]@{
                    SenseMachineId  = ('{0:x40}' -f $_)
                    ComputerDnsName = "device$_"
                    LastSeen        = '2026-03-25T12:34:56Z'
                    OsPlatform      = 'Windows10'
                }
            }

            $result = @($devices | Connect-XdrEndpointDeviceLiveResponse -NonInteractive -NoStatusTable -WarningAction SilentlyContinue)

            $result.Count | Should -Be 2
            Should -Invoke Write-Host -ModuleName XDRInternals -Times 0 -Exactly
        }

        It 'updates the live status title as items complete' {
            $hostLines = [System.Collections.Generic.List[string]]::new()

            Mock Invoke-XdrRateLimitedBatch {
                param($Items, $BatchStartedScript, $ItemCompletedScript)

                if ($BatchStartedScript) {
                    & $BatchStartedScript -BatchNumber 1 -TotalBatches 1 -Items $Items
                }

                $results = @()
                foreach ($item in @($Items)) {
                    $result = [PSCustomObject]@{
                        Success   = $true
                        Item      = $item
                        ErrorText = $null
                        Result    = [PSCustomObject]@{
                            SessionId          = "CLR-$($item.DeviceId.Substring(0, 6))"
                            DeviceId           = $item.DeviceId
                            DeviceName         = $item.DeviceName
                            OsPlatform         = $item.OsPlatform
                            CurrentDirectory   = 'C:\'
                            CommandDefinitions = @()
                            AvailableCommands  = @('processes')
                            ConnectedOnUtc     = '2026-03-26T05:00:00Z'
                        }
                    }

                    if ($ItemCompletedScript) {
                        & $ItemCompletedScript -BatchNumber 1 -TotalBatches 1 -Result $result
                    }

                    $results += $result
                }

                @($results)
            } -ModuleName XDRInternals
            Mock Write-Host {
                param($Object, $ForegroundColor, [switch]$NoNewline)
                if (-not $NoNewline -and $null -ne $Object) {
                    $hostLines.Add([string]$Object) | Out-Null
                }
            } -ModuleName XDRInternals

            $devices = 1..2 | ForEach-Object {
                [PSCustomObject]@{
                    SenseMachineId  = ('{0:x40}' -f $_)
                    ComputerDnsName = "device$_"
                    LastSeen        = '2026-03-25T12:34:56Z'
                    OsPlatform      = 'Windows10'
                }
            }

            $result = @($devices | Connect-XdrEndpointDeviceLiveResponse -NonInteractive -WarningAction SilentlyContinue)

            $result.Count | Should -Be 2
            @($hostLines | Where-Object { $_ -like 'Connecting Live Response sessions:*' } | ForEach-Object { $_.TrimEnd() }) | Should -Contain 'Connecting Live Response sessions: 1/2 completed'
            @($hostLines | Where-Object { $_ -like 'Connecting Live Response sessions:*' } | ForEach-Object { $_.TrimEnd() }) | Should -Contain 'Connecting Live Response sessions: 2/2 completed'
        }
    }

    Describe 'Invoke-XdrEndpointDeviceLiveResponseCommand' {
        BeforeEach {
            Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
            Mock Get-XdrRequestContextSnapshot {
                [PSCustomObject]@{
                    BaseUrl     = 'https://security.microsoft.com'
                    CookieData  = @()
                    HeadersData = @{}
                    UserAgent   = 'XDRInternals-Test-Browser/1.0'
                }
            } -ModuleName XDRInternals
        }

        It 'restores the browser user-agent on requests made by command workers' {
            Mock Start-Sleep {} -ModuleName XDRInternals
            Mock Invoke-RestMethod {
                if ($Uri -like '*create_command*') {
                    return [PSCustomObject]@{ command_id = 'cmd-worker' }
                }
                if ($Uri -like '*/commands/cmd-worker?*') {
                    return [PSCustomObject]@{
                        command_id   = 'cmd-worker'
                        completed_on = '2026-03-26T06:30:00Z'
                        status       = 1
                    }
                }
                throw "Unexpected Uri: $Uri"
            } -ModuleName XDRInternals
            Mock Invoke-XdrRateLimitedBatch {
                param($Items, $ItemScript, $SharedParameters)
                foreach ($item in $Items) {
                    [PSCustomObject]@{
                        Success = $true
                        Item    = $item
                        Result  = & $ItemScript -Item $item -SharedParameters $SharedParameters
                    }
                }
            } -ModuleName XDRInternals

            $sessions = 1..2 | ForEach-Object {
                [PSCustomObject]@{ SessionId = "CLR$_"; DeviceName = "device$_" }
            }
            $result = @($sessions | Invoke-XdrEndpointDeviceLiveResponseCommand -Command 'processes' -RawCommandResult)

            $result.Count | Should -Be 2
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 4 -Exactly
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 4 -Exactly -ParameterFilter {
                $WebSession.UserAgent -eq 'XDRInternals-Test-Browser/1.0'
            }
        }

        It 'unwraps nested command definitions for alias and positional parsing' {
            $createCommandBodies = [System.Collections.Generic.List[object]]::new()

            Mock Invoke-RestMethod {
                if ($Uri -like '*create_command*') {
                    $createCommandBodies.Add(($Body | ConvertFrom-Json -Depth 10)) | Out-Null
                    return [PSCustomObject]@{ command_id = 'cmd-1' }
                }

                if ($Uri -like '*commands/cmd-1*') {
                    return [PSCustomObject]@{
                        command_id            = 'cmd-1'
                        command_definition_id = 'dir'
                        raw_command_line      = 'ls C:\Windows'
                        status                = 1
                        completed_on          = '2026-03-26T06:30:00Z'
                        outputs               = @()
                        errors                = @()
                    }
                }

                throw "Unexpected Uri: $Uri"
            } -ModuleName XDRInternals

            $nestedDefinitions = @(
                @(
                    [PSCustomObject]@{
                        command_definition_id = 'dir'
                        aliases               = @('ls')
                        params                = @(
                            [PSCustomObject]@{
                                param_id = 'path'
                                optional = $true
                                isHidden = $false
                            }
                        )
                        flags                 = @()
                    }
                )
            )

            $result = @(Invoke-XdrEndpointDeviceLiveResponseCommand -SessionId 'CLR1' -Command 'ls C:\Windows' -CommandDefinitions $nestedDefinitions -WarningAction SilentlyContinue)

            $result.Count | Should -Be 1
            $result[0].PSObject.TypeNames[0] | Should -Be 'XdrEndpointDeviceLiveResponseCommand'
            $createCommandBodies.Count | Should -Be 1
            $createCommandBodies[0].command_definition_id | Should -Be 'dir'
            $createCommandBodies[0].params.Count | Should -Be 1
            $createCommandBodies[0].params[0].param_id | Should -Be 'path'
            $createCommandBodies[0].params[0].value | Should -Be 'C:\Windows'
            $createCommandBodies[0].raw_command_line | Should -Be 'ls C:\Windows'
        }

        It 'canonicalizes mixed positional and named arguments for run commands' {
            $createCommandBodies = [System.Collections.Generic.List[object]]::new()

            Mock Invoke-RestMethod {
                if ($Uri -like '*create_command*') {
                    $createCommandBodies.Add(($Body | ConvertFrom-Json -Depth 10)) | Out-Null
                    return [PSCustomObject]@{ command_id = 'cmd-run-1' }
                }

                if ($Uri -like '*commands/cmd-run-1*') {
                    return [PSCustomObject]@{
                        command_id            = 'cmd-run-1'
                        command_definition_id = 'run'
                        raw_command_line      = 'run -id hello-world.ps1 -parameters "-List"'
                        status                = 1
                        completed_on          = '2026-05-23T06:20:56Z'
                        outputs               = @()
                        errors                = @()
                    }
                }

                throw "Unexpected Uri: $Uri"
            } -ModuleName XDRInternals

            $runDefinitions = @(
                [PSCustomObject]@{
                    command_definition_id = 'run'
                    aliases               = @('execute', 'PS', 'start', 'PowerShell')
                    params                = @(
                        [PSCustomObject]@{
                            param_id = 'id'
                            optional = $false
                            isHidden = $false
                        },
                        [PSCustomObject]@{
                            param_id = 'parameters'
                            optional = $true
                            isHidden = $false
                        }
                    )
                    flags                 = @()
                }
            )

            $result = @(Invoke-XdrEndpointDeviceLiveResponseCommand -SessionId 'CLR1' -Command 'run hello-world.ps1 -parameters "-List"' -CommandDefinitions $runDefinitions -RawCommandResult -WarningAction SilentlyContinue)

            $result.Count | Should -Be 1
            $createCommandBodies.Count | Should -Be 1
            $createCommandBodies[0].command_definition_id | Should -Be 'run'
            $createCommandBodies[0].params.Count | Should -Be 2
            $createCommandBodies[0].params[0].param_id | Should -Be 'id'
            $createCommandBodies[0].params[0].value | Should -Be 'hello-world.ps1'
            $createCommandBodies[0].params[1].param_id | Should -Be 'parameters'
            $createCommandBodies[0].params[1].value | Should -Be '-List'
            @($createCommandBodies[0].params[0].PSObject.Properties.Name) | Should -Not -Contain 'raw_value'
            @($createCommandBodies[0].params[1].PSObject.Properties.Name) | Should -Not -Contain 'raw_value'
            $createCommandBodies[0].raw_command_line | Should -Be 'run -id hello-world.ps1 -parameters "-List"'
        }

        It 'canonicalizes named-before-positional run arguments into command definition order' {
            $createCommandBodies = [System.Collections.Generic.List[object]]::new()

            Mock Invoke-RestMethod {
                if ($Uri -like '*create_command*') {
                    $createCommandBodies.Add(($Body | ConvertFrom-Json -Depth 10)) | Out-Null
                    return [PSCustomObject]@{ command_id = 'cmd-run-2' }
                }

                if ($Uri -like '*commands/cmd-run-2*') {
                    return [PSCustomObject]@{
                        command_id            = 'cmd-run-2'
                        command_definition_id = 'run'
                        raw_command_line      = 'run -id hello-world.ps1 -parameters "-List"'
                        status                = 1
                        completed_on          = '2026-05-23T06:21:56Z'
                        outputs               = @()
                        errors                = @()
                    }
                }

                throw "Unexpected Uri: $Uri"
            } -ModuleName XDRInternals

            $runDefinitions = @(
                [PSCustomObject]@{
                    command_definition_id = 'run'
                    aliases               = @('execute', 'PS', 'start', 'PowerShell')
                    params                = @(
                        [PSCustomObject]@{
                            param_id = 'id'
                            optional = $false
                            isHidden = $false
                        },
                        [PSCustomObject]@{
                            param_id = 'parameters'
                            optional = $true
                            isHidden = $false
                        }
                    )
                    flags                 = @()
                }
            )

            $result = @(Invoke-XdrEndpointDeviceLiveResponseCommand -SessionId 'CLR1' -Command 'run -parameters "-List" hello-world.ps1' -CommandDefinitions $runDefinitions -RawCommandResult -WarningAction SilentlyContinue)

            $result.Count | Should -Be 1
            $createCommandBodies.Count | Should -Be 1
            $createCommandBodies[0].params.Count | Should -Be 2
            $createCommandBodies[0].params[0].param_id | Should -Be 'id'
            $createCommandBodies[0].params[0].value | Should -Be 'hello-world.ps1'
            $createCommandBodies[0].params[1].param_id | Should -Be 'parameters'
            $createCommandBodies[0].params[1].value | Should -Be '-List'
            @($createCommandBodies[0].params[0].PSObject.Properties.Name) | Should -Not -Contain 'raw_value'
            $createCommandBodies[0].raw_command_line | Should -Be 'run -id hello-world.ps1 -parameters "-List"'
        }

        It 'preserves encounter order for fully named run arguments' {
            $createCommandBodies = [System.Collections.Generic.List[object]]::new()

            Mock Invoke-RestMethod {
                if ($Uri -like '*create_command*') {
                    $createCommandBodies.Add(($Body | ConvertFrom-Json -Depth 10)) | Out-Null
                    return [PSCustomObject]@{ command_id = 'cmd-run-named' }
                }

                if ($Uri -like '*commands/cmd-run-named*') {
                    return [PSCustomObject]@{
                        command_id            = 'cmd-run-named'
                        command_definition_id = 'run'
                        raw_command_line      = 'run -parameters "-List" -id hello-world.ps1'
                        status                = 1
                        completed_on          = '2026-07-18T04:00:00Z'
                        outputs               = @()
                        errors                = @()
                    }
                }

                throw "Unexpected Uri: $Uri"
            } -ModuleName XDRInternals

            $runDefinitions = @(
                [PSCustomObject]@{
                    command_definition_id = 'run'
                    aliases               = @('execute', 'PS', 'start', 'PowerShell')
                    params                = @(
                        [PSCustomObject]@{
                            param_id = 'id'
                            optional = $false
                            isHidden = $false
                        },
                        [PSCustomObject]@{
                            param_id = 'parameters'
                            optional = $true
                            isHidden = $false
                        }
                    )
                    flags                 = @()
                }
            )

            $result = @(Invoke-XdrEndpointDeviceLiveResponseCommand -SessionId 'CLR1' -Command 'run -parameters "-List" -id hello-world.ps1' -CommandDefinitions $runDefinitions -RawCommandResult -WarningAction SilentlyContinue)

            $result.Count | Should -Be 1
            $createCommandBodies.Count | Should -Be 1
            $createCommandBodies[0].params.Count | Should -Be 2
            $createCommandBodies[0].params[0].param_id | Should -Be 'parameters'
            $createCommandBodies[0].params[0].value | Should -Be '-List'
            $createCommandBodies[0].params[1].param_id | Should -Be 'id'
            $createCommandBodies[0].params[1].value | Should -Be 'hello-world.ps1'
            @($createCommandBodies[0].params[0].PSObject.Properties.Name) | Should -Not -Contain 'raw_value'
            @($createCommandBodies[0].params[1].PSObject.Properties.Name) | Should -Not -Contain 'raw_value'
            $createCommandBodies[0].raw_command_line | Should -Be 'run -parameters "-List" -id hello-world.ps1'
        }

        It 'preserves original quoted named values when rebuilding mixed run arguments' {
            $createCommandBodies = [System.Collections.Generic.List[object]]::new()

            Mock Invoke-RestMethod {
                if ($Uri -like '*create_command*') {
                    $createCommandBodies.Add(($Body | ConvertFrom-Json -Depth 10)) | Out-Null
                    return [PSCustomObject]@{ command_id = 'cmd-run-3' }
                }

                if ($Uri -like '*commands/cmd-run-3*') {
                    return [PSCustomObject]@{
                        command_id            = 'cmd-run-3'
                        command_definition_id = 'run'
                        raw_command_line      = 'run -id hello-world.ps1 -parameters ''Write-Host "hi there"'''
                        status                = 1
                        completed_on          = '2026-05-23T06:22:56Z'
                        outputs               = @()
                        errors                = @()
                    }
                }

                throw "Unexpected Uri: $Uri"
            } -ModuleName XDRInternals

            $runDefinitions = @(
                [PSCustomObject]@{
                    command_definition_id = 'run'
                    aliases               = @('execute', 'PS', 'start', 'PowerShell')
                    params                = @(
                        [PSCustomObject]@{
                            param_id = 'id'
                            optional = $false
                            isHidden = $false
                        },
                        [PSCustomObject]@{
                            param_id = 'parameters'
                            optional = $true
                            isHidden = $false
                        }
                    )
                    flags                 = @()
                }
            )

            $result = @(Invoke-XdrEndpointDeviceLiveResponseCommand -SessionId 'CLR1' -Command 'run hello-world.ps1 -parameters ''Write-Host "hi there"''' -CommandDefinitions $runDefinitions -RawCommandResult -WarningAction SilentlyContinue)

            $result.Count | Should -Be 1
            $createCommandBodies.Count | Should -Be 1
            $createCommandBodies[0].params[0].param_id | Should -Be 'id'
            $createCommandBodies[0].params[1].param_id | Should -Be 'parameters'
            $createCommandBodies[0].params[1].value | Should -Be 'Write-Host "hi there"'
            @($createCommandBodies[0].params[1].PSObject.Properties.Name) | Should -Not -Contain 'raw_value'
            $createCommandBodies[0].raw_command_line | Should -Be 'run -id hello-world.ps1 -parameters ''Write-Host "hi there"'''
        }

        It 'fails fast when rebuild would drop unmapped positional arguments' {
            Mock Invoke-RestMethod {
                throw "Invoke-RestMethod should not be called when unmapped positional arguments are present."
            } -ModuleName XDRInternals

            $runDefinitions = @(
                [PSCustomObject]@{
                    command_definition_id = 'run'
                    aliases               = @('execute', 'PS', 'start', 'PowerShell')
                    params                = @(
                        [PSCustomObject]@{
                            param_id = 'id'
                            optional = $false
                            isHidden = $false
                        },
                        [PSCustomObject]@{
                            param_id = 'parameters'
                            optional = $true
                            isHidden = $false
                        }
                    )
                    flags                 = @()
                }
            )

            {
                Invoke-XdrEndpointDeviceLiveResponseCommand -SessionId 'CLR1' -Command 'run hello-world.ps1 -parameters "-List" extra-arg' -CommandDefinitions $runDefinitions -RawCommandResult -ErrorAction Stop
            } | Should -Throw '*unmapped positional arguments*extra-arg*'
        }

        It 'normalizes nested command definitions before batching' {
            Mock Invoke-XdrRateLimitedBatch { @() } -ModuleName XDRInternals

            $nestedDefinitions = @(
                @(
                    [PSCustomObject]@{
                        command_definition_id = 'processes'
                        aliases               = @()
                        params                = @()
                        flags                 = @()
                    }
                )
            )

            $sessions = @(
                [PSCustomObject]@{
                    SessionId          = 'CLR1'
                    DeviceId           = ('{0:x40}' -f 1)
                    DeviceName         = 'device1'
                    CurrentDirectory   = '/'
                    CommandDefinitions = $nestedDefinitions
                },
                [PSCustomObject]@{
                    SessionId          = 'CLR2'
                    DeviceId           = ('{0:x40}' -f 2)
                    DeviceName         = 'device2'
                    CurrentDirectory   = '/'
                    CommandDefinitions = $nestedDefinitions
                }
            )

            $null = @($sessions | Invoke-XdrEndpointDeviceLiveResponseCommand -Command 'processes' -WarningAction SilentlyContinue)

            Should -Invoke Invoke-XdrRateLimitedBatch -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
                $OperationName -eq 'Invoke-XdrEndpointDeviceLiveResponseCommand' -and
                $Items.Count -eq 2 -and
                (@($Items | Where-Object { @($_.CommandDefinitions).Count -ne 1 }).Count -eq 0) -and
                (@($Items | Where-Object { $_.CommandDefinitions[0] -is [System.Array] }).Count -eq 0) -and
                (@($Items | Where-Object { $_.CommandDefinitions[0].command_definition_id -ne 'processes' }).Count -eq 0) -and
                $SharedParameters.UserAgent -eq 'XDRInternals-Test-Browser/1.0'
            }
        }

        It 'batches piped session objects and preserves session properties' {
            Mock Invoke-XdrRateLimitedBatch {
                param($Items)

                @($Items | ForEach-Object {
                        [PSCustomObject]@{
                            Success   = $true
                            Item      = $_
                            ErrorText = $null
                            Result    = [PSCustomObject]@{
                                SessionId        = $_.SessionId
                                Status           = 1
                                completed_on     = '2026-03-25T12:34:56Z'
                                raw_command_line = 'processes'
                            }
                        }
                    })
            } -ModuleName XDRInternals

            $sessions = 1..12 | ForEach-Object {
                [PSCustomObject]@{
                    SessionId          = "CLR$_"
                    DeviceId           = ('{0:x40}' -f $_)
                    DeviceName         = "device$_"
                    CurrentDirectory   = '/'
                    CommandDefinitions = @([PSCustomObject]@{ command_definition_id = 'processes' })
                }
            }

            $result = @($sessions | Invoke-XdrEndpointDeviceLiveResponseCommand -Command 'processes' -WarningAction SilentlyContinue)

            $result.Count | Should -Be 12
            $result[0].DeviceId | Should -Be ('{0:x40}' -f 1)
            $result[0].DeviceName | Should -Be 'device1'
            $result[0].Timestamp | Should -Be ([datetime]'2026-03-25T12:34:56Z')
            $result[0].ShortDeviceId | Should -Be ((('{0:x40}' -f 1).Substring(0, 12)) + '...')
            $result[0].StatusText | Should -Be 'Completed'
            Should -Invoke Invoke-XdrRateLimitedBatch -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
                $OperationName -eq 'Invoke-XdrEndpointDeviceLiveResponseCommand' -and
                $Items.Count -eq 12 -and
                (@($Items | Where-Object { $_.CurrentDirectory -ne '/' }).Count -eq 0) -and
                (@($Items | Where-Object { [string]::IsNullOrWhiteSpace($_.DeviceId) }).Count -eq 0) -and
                (@($Items | Where-Object { [string]::IsNullOrWhiteSpace($_.DeviceName) }).Count -eq 0) -and
                (@($Items | Where-Object { $_.Command -ne 'processes' }).Count -eq 0) -and
                (@($Items | Where-Object { @($_.CommandDefinitions).Count -eq 0 }).Count -eq 0)
            }
        }

        It 'accepts piped session id strings for batch execution' {
            Mock Invoke-XdrRateLimitedBatch {
                param($Items)

                @($Items | ForEach-Object {
                        [PSCustomObject]@{
                            Success   = $true
                            Item      = $_
                            ErrorText = $null
                            Result    = [PSCustomObject]@{
                                SessionId = $_.SessionId
                                Status    = 1
                            }
                        }
                    })
            } -ModuleName XDRInternals

            $result = @('CLR100', 'CLR200' | Invoke-XdrEndpointDeviceLiveResponseCommand -Command 'processes' -WarningAction SilentlyContinue)

            $result.Count | Should -Be 2
            Should -Invoke Invoke-XdrRateLimitedBatch -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
                $OperationName -eq 'Invoke-XdrEndpointDeviceLiveResponseCommand' -and
                $Items.Count -eq 2 -and
                $Items[0].SessionId -eq 'CLR100' -and
                $Items[1].SessionId -eq 'CLR200'
            }
        }

        It 'does not depend on cmdlet-local helpers when batching multiple sessions' {
            $nestedDefinitions = @(
                @(
                    [PSCustomObject]@{
                        command_definition_id = 'processes'
                        aliases               = @()
                        params                = @()
                        flags                 = @()
                    }
                )
            )

            $sessions = @(
                [PSCustomObject]@{
                    SessionId          = 'CLR1'
                    DeviceId           = ('{0:x40}' -f 1)
                    DeviceName         = 'device1'
                    CurrentDirectory   = '/'
                    CommandDefinitions = $nestedDefinitions
                },
                [PSCustomObject]@{
                    SessionId          = 'CLR2'
                    DeviceId           = ('{0:x40}' -f 2)
                    DeviceName         = 'device2'
                    CurrentDirectory   = '/'
                    CommandDefinitions = $nestedDefinitions
                }
            )

            $batchErrors = @()
            $result = @($sessions | Invoke-XdrEndpointDeviceLiveResponseCommand -Command ' ' -ErrorAction SilentlyContinue -ErrorVariable batchErrors -WarningAction SilentlyContinue)

            $result.Count | Should -Be 0
            @($batchErrors).Count | Should -Be 2
            @($batchErrors | ForEach-Object { $_.ToString() } | Where-Object { $_ -match 'Get-XdrLiveResponseCommandDefinitionList' }).Count | Should -Be 0
            @($batchErrors | ForEach-Object { $_.ToString() } | Where-Object { $_ -match 'Empty command' }).Count | Should -Be 2
        }

        It 'can expand table output rows with stamped metadata' {
            Mock Invoke-RestMethod {
                if ($Uri -like '*create_command*') {
                    return [PSCustomObject]@{ command_id = 'cmd-1' }
                }

                if ($Uri -like '*commands/cmd-1*') {
                    return [PSCustomObject]@{
                        SessionId        = 'CLR1'
                        session_id       = 'CLR1'
                        status           = 1
                        completed_on     = '2026-03-25T12:34:56Z'
                        raw_command_line = 'processes'
                        duration_seconds = 2.5
                        outputs          = @(
                            [PSCustomObject]@{
                                data_type = 'table'
                                data      = @(
                                    [PSCustomObject]@{ name = 'proc1'; pid = 100 },
                                    [PSCustomObject]@{ name = 'proc2'; pid = 200 }
                                )
                            }
                        )
                    }
                }

                throw "Unexpected Uri: $Uri"
            } -ModuleName XDRInternals

            $sessions = @(
                [PSCustomObject]@{
                    SessionId          = 'CLR1'
                    DeviceId           = ('{0:x40}' -f 1)
                    DeviceName         = 'device1'
                    CurrentDirectory   = '/'
                    CommandDefinitions = @([PSCustomObject]@{ command_definition_id = 'processes' })
                }
            )

            $result = @($sessions | Invoke-XdrEndpointDeviceLiveResponseCommand -Command 'processes' -ExpandTableOutput -WarningAction SilentlyContinue)

            $result.Count | Should -Be 2
            $result[0].PSObject.TypeNames[0] | Should -Be 'XdrEndpointDeviceLiveResponseProcessRow'
            $result[0].DeviceName | Should -Be 'device1'
            $result[0].DeviceId | Should -Be ('{0:x40}' -f 1)
            $result[0].StatusText | Should -Be 'Completed'
            $result[0].Command | Should -Be 'processes'
            $result[0].Name | Should -Be 'proc1'
            $result[1].Pid | Should -Be 200
        }

        It 'auto-expands structured command results by default' {
            Mock Invoke-RestMethod {
                if ($Uri -like '*create_command*') {
                    return [PSCustomObject]@{ command_id = 'cmd-1' }
                }

                if ($Uri -like '*commands/cmd-1*') {
                    return [PSCustomObject]@{
                        SessionId             = 'CLR1'
                        session_id            = 'CLR1'
                        command_definition_id = 'processes'
                        status                = 1
                        completed_on          = '2026-03-25T12:34:56Z'
                        raw_command_line      = 'processes'
                        duration_seconds      = 2.5
                        outputs               = @(
                            [PSCustomObject]@{
                                data_type = 'table'
                                data      = @(
                                    [PSCustomObject]@{ name = 'proc2'; pid = 200; parent_id = 1; user_name = 'user2'; status = 'Running'; 'memory (K)' = 100; 'cpu_cycles (K)' = 2 },
                                    [PSCustomObject]@{ name = 'proc1'; pid = 100; parent_id = 1; user_name = 'user1'; status = 'Running'; 'memory (K)' = 500; 'cpu_cycles (K)' = 10 }
                                )
                            }
                        )
                    }
                }

                throw "Unexpected Uri: $Uri"
            } -ModuleName XDRInternals

            $session = [PSCustomObject]@{
                SessionId          = 'CLR1'
                DeviceId           = ('{0:x40}' -f 1)
                DeviceName         = 'device1'
                CurrentDirectory   = '/'
                CommandDefinitions = @([PSCustomObject]@{ command_definition_id = 'processes' })
            }

            $result = @($session | Invoke-XdrEndpointDeviceLiveResponseCommand -Command 'processes' -WarningAction SilentlyContinue)

            $result.Count | Should -Be 2
            $result[0].PSObject.TypeNames[0] | Should -Be 'XdrEndpointDeviceLiveResponseProcessRow'
            $result[0].Name | Should -Be 'proc1'
            $result[1].Name | Should -Be 'proc2'
        }

        It 'can return the raw command result without structured expansion' {
            Mock Invoke-RestMethod {
                if ($Uri -like '*create_command*') {
                    return [PSCustomObject]@{ command_id = 'cmd-1' }
                }

                if ($Uri -like '*commands/cmd-1*') {
                    return [PSCustomObject]@{
                        SessionId             = 'CLR1'
                        session_id            = 'CLR1'
                        command_definition_id = 'processes'
                        status                = 1
                        completed_on          = '2026-03-25T12:34:56Z'
                        raw_command_line      = 'processes'
                        duration_seconds      = 2.5
                        outputs               = @(
                            [PSCustomObject]@{
                                data_type = 'table'
                                data      = @(
                                    [PSCustomObject]@{ name = 'proc1'; pid = 100 }
                                )
                            }
                        )
                    }
                }

                throw "Unexpected Uri: $Uri"
            } -ModuleName XDRInternals

            $session = [PSCustomObject]@{
                SessionId          = 'CLR1'
                DeviceId           = ('{0:x40}' -f 1)
                DeviceName         = 'device1'
                CurrentDirectory   = '/'
                CommandDefinitions = @([PSCustomObject]@{ command_definition_id = 'processes' })
            }

            $result = @($session | Invoke-XdrEndpointDeviceLiveResponseCommand -Command 'processes' -RawCommandResult -WarningAction SilentlyContinue)

            $result.Count | Should -Be 1
            $result[0].PSObject.TypeNames[0] | Should -Be 'XdrEndpointDeviceLiveResponseCommand'
            $result[0].Command | Should -Be 'processes'
            $result[0].outputs.Count | Should -Be 1
        }

        It 'sorts expanded rows by device name across batch results' {
            Mock Invoke-XdrRateLimitedBatch {
                param($Items)

                @($Items | ForEach-Object {
                        [PSCustomObject]@{
                            Success   = $true
                            Item      = $_
                            ErrorText = $null
                            Result    = [PSCustomObject]@{
                                SessionId             = $_.SessionId
                                session_id            = $_.SessionId
                                command_definition_id = 'processes'
                                status                = 1
                                completed_on          = '2026-03-25T12:34:56Z'
                                raw_command_line      = 'processes'
                                duration_seconds      = 2.5
                                outputs               = @(
                                    [PSCustomObject]@{
                                        data_type = 'table'
                                        data      = @(
                                            [PSCustomObject]@{ name = $_.DeviceName; pid = 100; parent_id = 1; user_name = 'user'; status = 'Running'; 'memory (K)' = 100; 'cpu_cycles (K)' = 1 }
                                        )
                                    }
                                )
                            }
                        }
                    })
            } -ModuleName XDRInternals

            $sessions = @(
                [PSCustomObject]@{ SessionId = 'CLR2'; DeviceId = ('{0:x40}' -f 2); DeviceName = 'device-b'; CurrentDirectory = '/'; CommandDefinitions = @([PSCustomObject]@{ command_definition_id = 'processes' }) },
                [PSCustomObject]@{ SessionId = 'CLR1'; DeviceId = ('{0:x40}' -f 1); DeviceName = 'device-a'; CurrentDirectory = '/'; CommandDefinitions = @([PSCustomObject]@{ command_definition_id = 'processes' }) }
            )

            $result = @($sessions | Invoke-XdrEndpointDeviceLiveResponseCommand -Command 'processes' -WarningAction SilentlyContinue)

            $result.Count | Should -Be 2
            $result[0].DeviceName | Should -Be 'device-a'
            $result[1].DeviceName | Should -Be 'device-b'
        }

        It 'flattens persistence object output into rows' {
            Mock Invoke-RestMethod {
                if ($Uri -like '*create_command*') {
                    return [PSCustomObject]@{ command_id = 'cmd-1' }
                }

                if ($Uri -like '*commands/cmd-1*') {
                    return [PSCustomObject]@{
                        SessionId             = 'CLR1'
                        session_id            = 'CLR1'
                        command_definition_id = 'persistence'
                        status                = 1
                        completed_on          = '2026-03-25T12:34:56Z'
                        raw_command_line      = 'persistence'
                        duration_seconds      = 2.5
                        outputs               = @(
                            [PSCustomObject]@{
                                data_type = 'object'
                                data      = [PSCustomObject]@{
                                    autoruns = [PSCustomObject]@{
                                        startup_folders = @(
                                            [PSCustomObject]@{ filePath = 'C:\\Startup\\a.lnk'; executablePath = 'C:\\App\\a.exe'; category = '.lnk file' }
                                        )
                                        registry        = @(
                                            [PSCustomObject]@{ reg_path = 'HKLM\\Software\\Run'; display_name = 'Run -> App'; value_name = 'App'; value_type = 'REG_SZ'; value = 'C:\\App\\a.exe' }
                                        )
                                        schedule_tasks  = @(
                                            [PSCustomObject]@{
                                                id         = '\\TaskA'
                                                is_enabled = $true
                                                task       = [PSCustomObject]@{
                                                    registrationInfo = [PSCustomObject]@{ uri = '\\TaskA' }
                                                    principals       = [PSCustomObject]@{ principal = [PSCustomObject]@{ userId = 'SYSTEM'; id = 'Author' } }
                                                    actions          = [PSCustomObject]@{
                                                        exec = @([PSCustomObject]@{ command = 'cmd.exe'; arguments = '/c whoami' })
                                                    }
                                                }
                                            }
                                        )
                                    }
                                }
                            }
                        )
                    }
                }

                throw "Unexpected Uri: $Uri"
            } -ModuleName XDRInternals

            $session = [PSCustomObject]@{
                SessionId        = 'CLR1'
                DeviceId         = ('{0:x40}' -f 1)
                DeviceName       = 'device1'
                CurrentDirectory = '/'
            }

            $result = @($session | Invoke-XdrEndpointDeviceLiveResponseCommand -Command 'persistence' -WarningAction SilentlyContinue)

            $result.Count | Should -Be 3
            $result[0].PSObject.TypeNames[0] | Should -Be 'XdrEndpointDeviceLiveResponsePersistenceRow'
            $result[0].Category | Should -Be 'Registry'
            $result[1].Category | Should -Be 'ScheduledTask'
            $result[2].Category | Should -Be 'StartupFolder'
        }

        It 'can include the command result alongside expanded table rows' {
            Mock Invoke-RestMethod {
                if ($Uri -like '*create_command*') {
                    return [PSCustomObject]@{ command_id = 'cmd-1' }
                }

                if ($Uri -like '*commands/cmd-1*') {
                    return [PSCustomObject]@{
                        SessionId        = 'CLR1'
                        session_id       = 'CLR1'
                        status           = 1
                        completed_on     = '2026-03-25T12:34:56Z'
                        raw_command_line = 'processes'
                        duration_seconds = 2.5
                        outputs          = @(
                            [PSCustomObject]@{
                                data_type = 'table'
                                data      = @(
                                    [PSCustomObject]@{ name = 'proc1'; pid = 100 },
                                    [PSCustomObject]@{ name = 'proc2'; pid = 200 }
                                )
                            }
                        )
                    }
                }

                throw "Unexpected Uri: $Uri"
            } -ModuleName XDRInternals

            $session = [PSCustomObject]@{
                SessionId          = 'CLR1'
                DeviceId           = ('{0:x40}' -f 1)
                DeviceName         = 'device1'
                CurrentDirectory   = '/'
                CommandDefinitions = @([PSCustomObject]@{ command_definition_id = 'processes' })
            }

            $result = @($session | Invoke-XdrEndpointDeviceLiveResponseCommand -Command 'processes' -ExpandTableOutput -IncludeCommandResult -WarningAction SilentlyContinue)

            $result.Count | Should -Be 3
            $result[0].PSObject.TypeNames[0] | Should -Be 'XdrEndpointDeviceLiveResponseCommand'
            $result[0].Command | Should -Be 'processes'
            $result[0].SessionId | Should -Be 'CLR1'
            $result[0].DurationSeconds | Should -Be 2.5
            $result[1].PSObject.TypeNames[0] | Should -Be 'XdrEndpointDeviceLiveResponseProcessRow'
            $result[2].Name | Should -Be 'proc2'
        }
    }

    Describe 'Disconnect-XdrEndpointDeviceLiveResponse' {
        BeforeEach {
            Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
            Mock Invoke-RestMethod {
                [PSCustomObject]@{
                    success    = $true
                    session_id = $Body | ConvertFrom-Json | Select-Object -ExpandProperty session_id
                }
            } -ModuleName XDRInternals
        }

        It 'clears the matching active session after a successful close' {
            InModuleScope XDRInternals {
                $original = $script:LiveResponseSession
                try {
                    $script:LiveResponseSession = @{ SessionId = 'CLR-fixture' }
                    $result = Disconnect-XdrEndpointDeviceLiveResponse -SessionId 'CLR-fixture' -Confirm:$false
                    $result.success | Should -BeTrue
                    $script:LiveResponseSession | Should -BeNullOrEmpty
                } finally {
                    $script:LiveResponseSession = $original
                }
            }
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
                $Uri -like '*close_session*' -and ($Body | ConvertFrom-Json).session_id -eq 'CLR-fixture'
            }
        }

        It 'accepts piped session objects by SessionId property' {
            $sessions = @(
                [PSCustomObject]@{ SessionId = 'CLR100' },
                [PSCustomObject]@{ SessionId = 'CLR200' }
            )

            $result = @($sessions | Disconnect-XdrEndpointDeviceLiveResponse)

            $result.Count | Should -Be 2
            $result[0].session_id | Should -Be 'CLR100'
            $result[1].session_id | Should -Be 'CLR200'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2 -Exactly -ParameterFilter {
                $Uri -like '*close_session*'
            }
        }

        It 'accepts piped raw session id strings' {
            $result = @('CLR100', 'CLR200' | Disconnect-XdrEndpointDeviceLiveResponse)

            $result.Count | Should -Be 2
            $result[0].session_id | Should -Be 'CLR100'
            $result[1].session_id | Should -Be 'CLR200'
        }
    }
}

Describe 'Live Response polling outcomes' {
    BeforeAll {
        Import-Module "$global:testroot\..\XDRInternals\XDRInternals.psd1" -Force
    }

    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrRequestContextSnapshot {
            @{ BaseUrl = 'https://security.microsoft.com'; CookieData = @(); HeadersData = @{}; UserAgent = 'XDRInternals-Test' }
        } -ModuleName XDRInternals
        Mock Invoke-XdrRateLimitedBatch {
            param($Items, $ItemScript, $SharedParameters)
            foreach ($item in $Items) {
                try {
                    $result = & $ItemScript -Item $item -SharedParameters $SharedParameters
                    [pscustomobject]@{ Success = $true; Item = $item; Result = $result }
                } catch {
                    [pscustomobject]@{ Success = $false; Item = $item; ErrorText = $_.ToString() }
                }
            }
        } -ModuleName XDRInternals
        Mock Invoke-RestMethod { throw "Unexpected transport: $Uri" } -ModuleName XDRInternals
    }

    It 'rejects <Parameter> = <Value> before submitting a command' -ForEach @(
        @{ Parameter = 'PollIntervalSeconds'; Value = 0 }
        @{ Parameter = 'PollIntervalSeconds'; Value = -1 }
        @{ Parameter = 'TimeoutSeconds'; Value = 0 }
        @{ Parameter = 'TimeoutSeconds'; Value = -1 }
    ) {
        $options = @{ $Parameter = $Value }
        { Invoke-XdrEndpointDeviceLiveResponseCommand -SessionId CLR-test -Command dir @options } | Should -Throw "*$Parameter*"
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'waits for the real connect command before retrieving definitions (Status=<FirstPollStatus>)' -ForEach @(
        @{ FirstPollStatus = 0 }
        @{ FirstPollStatus = 130 }
    ) {
        Mock Start-Sleep {} -ModuleName XDRInternals
        $calls = [System.Collections.Generic.List[string]]::new()
        $respond = {
            if ($Uri -like '*create_session*') {
                return [pscustomobject]@{ session_id = 'CLR-owned' }
            }
            if ($Uri -like '*/sessions/CLR-owned`?*') {
                return [pscustomobject]@{ session_status = 1 }
            }
            if ($Uri -like '*/sessions/CLR-owned/commands/*') {
                $calls.Add('list')
                return [pscustomobject]@{ command_id = 'connect'; status = 7 }
            }
            if ($Uri -like '*/commands/connect`?*') {
                $calls.Add('poll')
                $status = if (@($calls | Where-Object { $_ -eq 'poll' }).Count -eq 1) { $FirstPollStatus } else { 1 }
                return [pscustomobject]@{ command_id = 'connect'; status = $status }
            }
            if ($Uri -like '*get_command_definitions*') {
                $calls.Add('definitions')
                return [pscustomobject]@{ command_definition_id = 'dir' }
            }
            throw "Unexpected transport: $Uri"
        }
        Mock Invoke-RestMethod $respond -ModuleName XDRInternals
        Mock Invoke-XdrLiveResponsePollRequest $respond -ModuleName XDRInternals

        $result = Connect-XdrEndpointDeviceLiveResponse -DeviceId ('a' * 40) -DeviceName fixture -LastSeen '2026-12-16T00:00:00Z' -OsPlatform Linux -NonInteractive -NoStatusTable -Confirm:$false -ErrorAction Stop
        $result.SessionId | Should -Be 'CLR-owned'
        $result.AvailableCommands | Should -Be 'dir'
        $calls.ToArray() | Should -Be @('list', 'poll', 'poll', 'definitions')
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter { $Uri -like '*close_session*' }
    }

    It 'closes only the newly returned ID on connect failure (NonInteractive=<NonInteractive>, CleanupFails=<CleanupFails>)' -ForEach @(
        @{ NonInteractive = $false; CleanupFails = $false }
        @{ NonInteractive = $false; CleanupFails = $true }
        @{ NonInteractive = $true; CleanupFails = $false }
        @{ NonInteractive = $true; CleanupFails = $true }
    ) {
        Mock Start-Sleep {} -ModuleName XDRInternals
        Mock Get-XdrEndpointDevice { [pscustomobject]@{ ComputerDnsName = 'fixture'; LastSeen = '2026-12-16T00:00:00Z'; OsPlatform = 'Linux' } } -ModuleName XDRInternals
        $respond = {
            if ($Uri -like '*create_session*') {
                return [pscustomobject]@{ session_id = 'CLR-owned' }
            }
            if ($Uri -like '*/sessions/CLR-owned`?*') {
                return [pscustomobject]@{ session_status = 1 }
            }
            if ($Uri -like '*/sessions/CLR-owned/commands/*') {
                return [pscustomobject]@{ command_id = 'connect'; status = 0 }
            }
            if ($Uri -like '*/commands/connect`?*') {
                return [pscustomobject]@{ command_id = 'connect'; status = 5; error_message = '<portal-link>{"id":"CLR-other-session"}</portal-link>' }
            }
            if ($Uri -like '*close_session*') {
                if ($CleanupFails) { throw [TimeoutException]::new('Fixture cleanup timeout') }
                return
            }
            throw "Unexpected transport: $Uri"
        }
        Mock Invoke-RestMethod $respond -ModuleName XDRInternals
        Mock Invoke-XdrLiveResponsePollRequest $respond -ModuleName XDRInternals

        $failure = {
            Connect-XdrEndpointDeviceLiveResponse -DeviceId ('a' * 40) -DeviceName fixture -LastSeen '2026-12-16T00:00:00Z' -OsPlatform Linux -NonInteractive:$NonInteractive -NoStatusTable -Confirm:$false -ErrorAction Stop
        } | Should -Throw '*CLR-other-session*CLR-owned*' -PassThru
        if ($CleanupFails) {
            $failure.Exception.Message | Should -BeLike "*Cleanup of session 'CLR-owned' could not be confirmed. Verify the session state in the original tenant before retrying cleanup.*"
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $Uri -like '*close_session*' }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Uri -like '*close_session*' -and ($Body | ConvertFrom-Json).session_id -ceq 'CLR-owned' -and
            $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0
        }
        Should -Invoke Invoke-XdrLiveResponsePollRequest -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter { $Uri -like '*get_command_definitions*' }
    }

    It 'returns only completed results and preserves terminal errors without timestamps (Sessions=<Count>)' -ForEach @(
        @{ Count = 1 }
        @{ Count = 2 }
    ) {
        $respond = {
            if ($Uri -like '*create_command*') {
                $request = $Body | ConvertFrom-Json
                return [pscustomobject]@{ command_id = "cmd-$($request.session_id)" }
            }
            if ($Uri -like '*/commands/cmd-CLR1`?*') {
                return [pscustomobject]@{ command_id = 'cmd-CLR1'; status = 3 }
            }
            if ($Uri -like '*/commands/cmd-CLR2`?*') {
                return [pscustomobject]@{ command_id = 'cmd-CLR2'; status = 1 }
            }
            throw "Unexpected transport: $Uri"
        }
        Mock Invoke-RestMethod $respond -ModuleName XDRInternals
        Mock Invoke-XdrLiveResponsePollRequest $respond -ModuleName XDRInternals

        $requests = 1..$Count | ForEach-Object { [pscustomobject]@{ SessionId = "CLR$_"; DeviceName = "fixture$_" } }
        $result = @($requests | Invoke-XdrEndpointDeviceLiveResponseCommand -Command dir -RawCommandResult -ErrorAction SilentlyContinue -ErrorVariable pollError)
        $result.Count | Should -Be ($Count - 1)
        if ($Count -eq 2) { $result[0].status | Should -Be 1 }
        $pollError[0].FullyQualifiedErrorId | Should -Match '^XdrLiveResponseCommandFailed'
        $pollError[0].TargetObject.SessionId | Should -Be 'CLR1'
        $pollError[0].TargetObject.CommandId | Should -Be 'cmd-CLR1'
        $pollError[0].TargetObject.LastResponse.status | Should -Be 3
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times $Count -Exactly -ParameterFilter {
            $Uri -like '*create_command*' -and $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0
        }
    }

    It 'uses wall-clock time for <Status> and returns no pending or late results' -ForEach @(
        @{ Status = 0; ResponseDelay = 0 }
        @{ Status = 1; ResponseDelay = 1200 }
    ) {
        $respond = {
            if ($Uri -like '*create_command*') {
                return [pscustomobject]@{ command_id = 'cmd-poll' }
            }
            if ($Uri -like '*/commands/cmd-poll`?*') {
                if ($constDelay.Milliseconds) { Microsoft.PowerShell.Utility\Start-Sleep -Milliseconds $constDelay.Milliseconds }
                return [pscustomobject]@{ command_id = 'cmd-poll'; status = $constDelay.Status }
            }
            throw "Unexpected transport: $Uri"
        }
        Mock Invoke-RestMethod $respond -ModuleName XDRInternals
        Mock Invoke-XdrLiveResponsePollRequest $respond -ModuleName XDRInternals
        $constDelay = @{ Milliseconds = $ResponseDelay; Status = $Status }

        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        $result = @(Invoke-XdrEndpointDeviceLiveResponseCommand -SessionId CLR-deadline -Command dir -TimeoutSeconds 1 -PollIntervalSeconds 15 -RawCommandResult -ErrorAction SilentlyContinue -ErrorVariable pollError)
        $clock.Elapsed.TotalSeconds | Should -BeLessThan 5
        $result.Count | Should -Be 0
        $pollError[0].FullyQualifiedErrorId | Should -Match '^XdrLiveResponseCommandTimedOut'
        $pollError[0].CategoryInfo.Category | Should -Be 'OperationTimeout'
        $pollError[0].TargetObject.LastResponse.status | Should -Be $Status
        Should -Invoke Invoke-XdrLiveResponsePollRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Uri -like '*/commands/cmd-poll`?*' -and $RemainingSeconds -gt 0 -and $RemainingSeconds -le 1
        }
    }
}

Describe 'Live Response polling transport' {
    BeforeAll {
        Import-Module "$global:testroot\..\XDRInternals\XDRInternals.psd1" -Force
    }

    It 'cancels a trickling response while preserving the authenticated GET context' {
        InModuleScope XDRInternals {
            $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
            $server = [powershell]::Create()
            $operation = $null
            $stop = [Threading.ManualResetEventSlim]::new()
            $ready = [Threading.ManualResetEventSlim]::new()
            try {
                $listener.Start()
                $uri = [uri]"http://127.0.0.1:$($listener.LocalEndpoint.Port)/poll"
                $serve = {
                    param($Listener, $Stop, $Ready)
                    $Ready.Set()
                    $client = $Listener.AcceptTcpClient()
                    try {
                        $stream = $client.GetStream()
                        $stream.ReadTimeout = 4000
                        $reader = [IO.StreamReader]::new($stream)
                        $request = $reader.ReadLine()
                        $headers = @{}
                        while ($line = $reader.ReadLine()) {
                            $name, $value = $line -split ':', 2
                            $headers[$name] = $value.Trim()
                        }
                        $request
                        $headers
                        $body = '{"status":' + (' ' * 20) + '1}'
                        $header = "HTTP/1.1 200 OK`r`nContent-Type: application/json`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n"
                        $bytes = [Text.Encoding]::ASCII.GetBytes($header)
                        $stream.Write($bytes, 0, $bytes.Length)
                        foreach ($byte in [Text.Encoding]::ASCII.GetBytes($body)) {
                            if ($Stop.IsSet) { break }
                            $stream.WriteByte($byte)
                            if ($Stop.Wait(200)) { break }
                        }
                    } catch [IO.IOException] {
                        # Expected when the client cancels before the response body is complete.
                    } finally {
                        $client.Dispose()
                    }
                }
                $operation = $server.AddScript($serve).AddArgument($listener).AddArgument($stop).AddArgument($ready).BeginInvoke()
                $ready.Wait(5000) | Should -BeTrue
                $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $session.UserAgent = 'XDRInternals-Fixture/1.0'
                $session.Headers['X-Qualification'] = 'session'
                $session.Cookies.Add($uri, [Net.Cookie]::new('sccauth', 'synthetic', '/'))
                $session.MaximumRedirection = 4
                $session.MaximumRetryCount = 2

                $clock = [Diagnostics.Stopwatch]::StartNew()
                try {
                    $null = Invoke-XdrLiveResponsePollRequest -Uri $uri -WebSession $session -Headers @{ 'X-Qualification' = 'request' } -RemainingSeconds 1
                    $failure = $null
                } catch {
                    $failure = $_.Exception
                }
                $clock.Stop()
                $stop.Set()
                $operation.AsyncWaitHandle.WaitOne(5000) | Should -BeTrue
                $trace = $server.EndInvoke($operation)

                $failure | Should -BeOfType ([TimeoutException])
                $clock.Elapsed.TotalSeconds | Should -BeLessThan 3
                $trace[0] | Should -Match '^GET /poll HTTP/'
                $trace[1]['Cookie'] | Should -Be 'sccauth=synthetic'
                $trace[1]['User-Agent'] | Should -Be 'XDRInternals-Fixture/1.0'
                $trace[1]['X-Qualification'] | Should -Be 'request'
                $session.MaximumRedirection | Should -Be 4
                $session.MaximumRetryCount | Should -Be 2
            } finally {
                $stop.Set()
                $listener.Stop()
                if ($operation -and -not $operation.IsCompleted) { $server.Stop() }
                $server.Dispose()
                $stop.Dispose()
                $ready.Dispose()
            }
        }
    }
}

Describe 'Live Response background workers over localhost HTTP' {
    BeforeAll {
        Import-Module "$global:testroot\..\XDRInternals\XDRInternals.psd1" -Force
    }

    It 'opens <Count> session(s) and executes a command in each over localhost HTTP' -ForEach @(
        @{ Count = 1 }
        @{ Count = 2 }
    ) {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $server = [powershell]::Create()
        $operation = $null
        try {
            $listener.Start()
            $baseUrl = "http://127.0.0.1:$($listener.LocalEndpoint.Port)"
            $serve = {
                param($Listener, $RequestCount)

                for ($i = 0; $i -lt $RequestCount; $i++) {
                    $client = $Listener.AcceptTcpClient()
                    try {
                        $stream = $client.GetStream()
                        $stream.ReadTimeout = 5000
                        $reader = [IO.StreamReader]::new($stream)
                        $request = $reader.ReadLine()
                        $headers = @{}
                        while ($line = $reader.ReadLine()) {
                            $name, $value = $line -split ':', 2
                            $headers[$name] = $value.Trim()
                        }
                        if ($headers['Content-Length']) {
                            $bodyBuffer = [char[]]::new([int]$headers['Content-Length'])
                            [void]$reader.ReadBlock($bodyBuffer, 0, $bodyBuffer.Length)
                        }
                        $body = switch -Regex ($request) {
                            '^POST .*/create_session\?' { '{"session_id":"CLR-' + $i + '"}' }
                            '^GET .*/sessions/CLR-\d+\?' { '{"session_status":1}' }
                            '^GET .*/sessions/CLR-\d+/commands/' { '{"command_id":"connect","status":1}' }
                            '^GET .*/get_command_definitions\?' { '{"command_definition_id":"dir"}' }
                            '^POST .*/create_command\?' { '{"command_id":"dir-' + $i + '"}' }
                            '^GET .*/commands/(dir-\d+)\?' { '{"command_id":"' + $Matches[1] + '","status":1}' }
                            default { throw "Unexpected localhost request: $request" }
                        }
                        $response = "HTTP/1.1 200 OK`r`nContent-Type: application/json`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n$body"
                        $bytes = [Text.Encoding]::ASCII.GetBytes($response)
                        $stream.Write($bytes, 0, $bytes.Length)
                        [pscustomobject]@{ Request = $request; UserAgent = $headers['User-Agent'] }
                    } finally {
                        $client.Dispose()
                    }
                }
            }
            $expectedRequests = 6 * $Count
            $operation = $server.AddScript($serve).AddArgument($listener).AddArgument($expectedRequests).BeginInvoke()

            Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
            InModuleScope XDRInternals -Parameters @{ FixtureBaseUrl = "$baseUrl///" } {
                $script:XdrBaseUrl = $FixtureBaseUrl
                $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $script:session.UserAgent = 'XDRInternals-Loopback'
                $script:headers = @{}
            }
            $devices = 1..$Count | ForEach-Object {
                [pscustomobject]@{
                    DeviceId   = ('{0:x40}' -f $_)
                    DeviceName = "device$_"
                    LastSeen   = '2026-03-25T12:34:56Z'
                    OsPlatform = 'Windows10'
                }
            }
            $sessions = @($devices | Connect-XdrEndpointDeviceLiveResponse -NonInteractive -NoStatusTable -Confirm:$false -ErrorAction Stop)
            $sessions.Count | Should -Be $Count
            $sessions.DeviceName | Should -Be $devices.DeviceName
            $sessions | ForEach-Object {
                $_.PSObject.TypeNames[0] | Should -Be 'XdrEndpointDeviceLiveResponseSession'
                $_.AvailableCommands | Should -Be 'dir'
            }

            $results = @($sessions | Invoke-XdrEndpointDeviceLiveResponseCommand -Command dir -RawCommandResult -ErrorAction Stop)
            $results.Count | Should -Be $Count
            $results | ForEach-Object {
                $_.PSObject.TypeNames[0] | Should -Be 'XdrEndpointDeviceLiveResponseCommand'
                $_.command_id | Should -Match '^dir-\d+$'
            }

            $operation.AsyncWaitHandle.WaitOne(5000) | Should -BeTrue
            $trace = $server.EndInvoke($operation)
            $trace.Count | Should -Be $expectedRequests
            $trace | ForEach-Object { $_.Request | Should -Match '^(GET|POST) /apiproxy/' }
            $trace.UserAgent | Select-Object -Unique | Should -Be 'XDRInternals-Loopback'
        } finally {
            $listener.Stop()
            if ($operation -and -not $operation.IsCompleted) { $server.Stop() }
            $server.Dispose()
            InModuleScope XDRInternals {
                $script:XdrBaseUrl = $null
                $script:session = $null
                $script:headers = $null
            }
        }
    }
}
