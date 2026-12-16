Describe 'Endpoint device timeline page failure propagation' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
        }
    }

    It 'rejects multiple pipeline inputs before authenticating or touching the export' {
        $file = Join-Path $TestDrive 'original.json'
        Set-Content -LiteralPath $file -Value 'existing export'

        { ('a' * 40), ('b' * 40) | Get-XdrEndpointDeviceTimeline -ExportPath $file } |
            Should -Throw -ExpectedMessage '*accepts one device*'

        (Get-Content -LiteralPath $file -Raw).Trim() | Should -BeExactly 'existing export'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects a DNS prefix without an exact match' {
        Mock Get-XdrEndpointDevice -ModuleName XDRInternals {
            [pscustomobject]@{ machines = @([pscustomobject]@{ ComputerDnsName = 'host10'; SenseMachineId = 'a' * 40 }) }
        }

        { Get-XdrEndpointDeviceTimeline -MachineDnsName 'host1' } |
            Should -Throw -ExpectedMessage '*one exact DNS match*Found 0*'
    }

    It 'rejects exact DNS matches on different inventory pages' {
        Mock Get-XdrEndpointDevice -ModuleName XDRInternals {
            $rows = @([pscustomobject]@{ ComputerDnsName = 'host1'; SenseMachineId = if ($PageIndex -eq 1) { 'a' * 40 } else { 'b' * 40 } })
            if ($PageIndex -eq 1) {
                $rows += @(1..24 | ForEach-Object { [pscustomobject]@{ ComputerDnsName = "host1-extra-$_" } })
            }
            [pscustomobject]@{ machines = $rows }
        }

        { Get-XdrEndpointDeviceTimeline -MachineDnsName 'host1' } |
            Should -Throw -ExpectedMessage '*one exact DNS match*Found 2*'
        Should -Invoke Get-XdrEndpointDevice -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'fails a DNS lookup when inventory repeats a full page' {
        Mock Get-XdrEndpointDevice -ModuleName XDRInternals {
            [pscustomobject]@{ machines = @(1..25 | ForEach-Object {
                [pscustomobject]@{ ComputerDnsName = "host1-extra-$_" }
            }) }
        }
        { Get-XdrEndpointDeviceTimeline -MachineDnsName 'host1' } |
            Should -Throw -ExpectedMessage '*received a repeated device page*'
        Should -Invoke Get-XdrEndpointDevice -ModuleName XDRInternals -Exactly -Times 2
    }

    It '<Cmdlet> handles <Scenario>' -ForEach @(
        foreach ($scenario in "null", "429", "empty", "nullItem", "arrayItem", "singleEmptyArray", "falseItem", "zeroItem", "emptyStringItem", "partial", "recovered", "late429", "repeat", "exportAll", "exportFiltered", "pipelineFiltered", "singlePipedExport", "exactDnsName", "cursorRecovery", "cursorRecoveryIncomplete", "cursorRecoveryMissingOriginal", "cursorPayloadVariants", "mixedContinuation") {
            @{ Cmdlet = "Get-XdrEndpointDeviceTimeline"; Scenario = $scenario }
        }
    ) {
        # The workers run in separate runspaces. Replace only their HTTP call so the
        # real retry loop, result publication and caller error handling all execute.
        $definition = (Get-Command $Cmdlet).ScriptBlock.ToString()
        $call = '$response = Invoke-RestMethod -Uri $Uri -ContentType "application/json" -WebSession $webSession -Headers $headerInfo -ErrorAction Stop'
        $definition.Contains($call) | Should -BeTrue
        $replacement = switch ($Scenario) {
            { $_ -in 'exportAll','exportFiltered','pipelineFiltered','singlePipedExport','exactDnsName' } {
                '$response = [pscustomobject]@{Items=@([pscustomobject]@{ActionType="First"},[pscustomobject]@{Type="Second"; GetType="portal field"; Time="2026-01-01T12:00:00.0000000+02:00"; Value=[decimal]::Parse("0.1234567890123456789",[cultureinfo]::InvariantCulture)});Prev=$null}'
            }
            { $_ -in 'cursorRecovery','cursorRecoveryIncomplete','cursorRecoveryMissingOriginal' } {
                $repairContinuation = if ($Scenario -eq 'cursorRecoveryIncomplete') { '"/another-page"' } else { '$null' }
                $repairRows = if ($Scenario -eq 'cursorRecoveryMissingOriginal') { '@($missing,$older)' } else { '@($missing,$first,$older)' }
                '$first = [pscustomobject]@{ActionType="First";ActionTimeIsoString="2026-01-01T00:00:10.800Z";ReportId=1}; $older = [pscustomobject]@{ActionType="Older";ActionTimeIsoString="2026-01-01T00:00:09Z";ReportId=2}; $missing = [pscustomobject]@{ActionType="Missing";ActionTimeIsoString="2026-01-01T00:00:10.950Z";ReportId=3}; if ($Uri -like "*/fixture-next*") { $response = [pscustomobject]@{Items=@($older);Prev=$null} } elseif ($Uri -like "*toDate=2026-01-01T00%3A01%3A11.000Z*") { $response = [pscustomobject]@{Items=' + $repairRows + ';Prev=' + $repairContinuation + '} } else { $response = [pscustomobject]@{Items=@($first);Prev="/fixture-next?toDate=2026-01-01T00%3A00%3A11Z&ReportIdForScrolling=1"} }'
            }
            'cursorPayloadVariants' {
                '$first = [pscustomobject]@{ActionType="Same";ActionTimeIsoString="2026-01-01T00:00:10.800Z";ReportId=1;Payload="already present"}; $new = [pscustomobject]@{ActionType="Same";ActionTimeIsoString="2026-01-01T00:00:10.800Z";ReportId=1;Payload="distinct"}; if ($Uri -like "*/fixture-next*") { $response = [pscustomobject]@{Items=@();Prev=$null} } elseif ($Uri -like "*toDate=2026-01-01T00%3A01%3A11.000Z*") { $response = [pscustomobject]@{Items=@($new,$first);Prev=$null} } else { $response = [pscustomobject]@{Items=@($first);Prev="/fixture-next?toDate=2026-01-01T00%3A00%3A11Z&ReportIdForScrolling=1"} }'
            }
            'mixedContinuation' {
                '$first = [pscustomobject]@{ActionType="First";ActionTimeIsoString="2026-01-01T00:00:10.800Z";ReportId=1}; $middle = [pscustomobject]@{ActionType="Middle";ActionTimeIsoString="2026-01-01T00:00:10.600Z";ReportId=2}; if ($Uri -like "*/fixture-next*") { $response = [pscustomobject]@{Items=@();Prev=$null} } elseif ($Uri -like "*/opaque*") { $response = [pscustomobject]@{Items=@($middle);Prev="/fixture-next?toDate=2026-01-01T00%3A00%3A11Z&ReportIdForScrolling=2"} } elseif ($Uri -like "*toDate=2026-01-01T00%3A01%3A11.000Z*") { $response = [pscustomobject]@{Items=@($first,$middle);Prev=$null} } else { $response = [pscustomobject]@{Items=@($first);Prev="/opaque"} }'
            }
            'null'    { '$response = $null' }
            'recovered' { 'if ($attempt -eq 1) { $failure = [Exception]::new("fixture rate limit"); $failure | Add-Member NoteProperty Response ([pscustomobject]@{StatusCode=429}); throw $failure }; $response = [pscustomobject]@{ Items=@(); data=@(); count=0; errors=$null }' }
            '429'     { '$failure = [Exception]::new("fixture rate limit"); $failure | Add-Member NoteProperty Response ([pscustomobject]@{StatusCode=429}); throw $failure' }
            'late429' { 'if ($Uri -like "*/fixture-next") { $failure = [Exception]::new("fixture rate limit"); $failure | Add-Member NoteProperty Response ([pscustomobject]@{StatusCode=429}); throw $failure }; $response = [pscustomobject]@{Items=@([pscustomobject]@{ActionType="First"});Prev="/fixture-next"}' }
            'repeat'  { '$response = [pscustomobject]@{Items=@([pscustomobject]@{ActionType="First"});Prev="/fixture-next"}' }
            'nullItem' { 'if ($Uri -like "*/fixture-next") { $response = [pscustomobject]@{Items=@($null);Prev=$null} } else { $response = [pscustomobject]@{Items=@([pscustomobject]@{ActionType="First"});Prev="/fixture-next"} }' }
            'singleEmptyArray' { '$response = [pscustomobject]@{Items=(,@());Prev=$null}' }
            { $_ -in 'falseItem','zeroItem','emptyStringItem' } {
                $value = @{ falseItem = '$false'; zeroItem = '0'; emptyStringItem = '""' }[$Scenario]
                'if ($Uri -like "*/fixture-next") { $response = [pscustomobject]@{Items=@(' + $value + ');Prev=$null} } else { $response = [pscustomobject]@{Items=@([pscustomobject]@{ActionType="First"});Prev="/fixture-next"} }'
            }
            'arrayItem' { '$response = [pscustomobject]@{Items=@([pscustomobject]@{ActionType="First"},@());Prev=$null}' }
            'empty'   { '$response = [pscustomobject]@{ Items=@(); data=@(); count=0; errors=$null }' }
            'partial' { '$response = [pscustomobject]@{ Items=@(); PartialResponseReasons=@("fixture"); data=@(); count=2; errors=$null }' }
        }
        $candidate = $definition.Replace($call, $replacement).Replace('https://security.microsoft.com', 'http://127.0.0.1:1')
        $candidate = $candidate.Replace('Start-Sleep -Seconds $delay', 'Start-Sleep -Milliseconds 1')
        $candidate = $candidate.Replace('Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 1500)', 'Start-Sleep -Milliseconds 1')
        $arguments = @{
            FromDate = [datetime]'2026-01-01T00:00:00Z'
            ToDate = [datetime]'2026-01-01T01:00:00Z'
            OutputPath = $TestDrive
            MaxRetries = if ($Scenario -in 'recovered','late429') { 2 } else { 1 }
            ErrorAction = 'Stop'
        }
        if ($Scenario -in 'exportAll','exportFiltered','singlePipedExport','exactDnsName','late429','repeat','nullItem','arrayItem','singleEmptyArray','falseItem','zeroItem','emptyStringItem','cursorRecoveryIncomplete','cursorRecoveryMissingOriginal') {
            $arguments.OutputPath = Resolve-Path -LiteralPath $TestDrive -Relative
            $arguments.ExportPath = Join-Path $TestDrive 'worker-export.json'
            if ($Scenario -ne 'exportAll') {
                Set-Content -LiteralPath $arguments.ExportPath -Value 'existing destination'
            }
            if ($Scenario -eq 'exportFiltered') {
                $arguments.EventType = 'Sec*'
            }
        } elseif ($Scenario -eq 'pipelineFiltered') {
            $arguments.OutputPath = Join-Path $TestDrive 'pipeline-filtered-temp'
            $arguments.EventType = 'Sec*'
            $arguments.KeepTempFiles = $true
        }
        if ($Scenario -eq 'cursorRecovery') { $arguments.PageSize = 12 }
        if ($Scenario -eq 'exactDnsName') {
            Mock Get-XdrEndpointDevice -ModuleName XDRInternals {
                if ($PageIndex -eq 1) {
                    [pscustomobject]@{ machines = @(1..25 | ForEach-Object {
                        [pscustomobject]@{ ComputerDnsName = "host1-extra-$_"; SenseMachineId = 'b' * 40 }
                    }) }
                } else {
                    [pscustomobject]@{ machines = @([pscustomobject]@{ ComputerDnsName = 'HOST1'; SenseMachineId = 'a' * 40 }) }
                }
            }
            $arguments.MachineDnsName = 'host1'
            $candidate = $candidate.Replace('if ($response.Items.Count -gt 0) {', 'if ($Uri -notlike (("*" + ("a" * 40) + "*"))) { throw "wrong endpoint" }; if ($response.Items.Count -gt 0) {')
        } elseif ($Scenario -ne 'singlePipedExport') {
            $arguments.DeviceId = 'a' * 40
        }
        try {
            InModuleScope XDRInternals -Parameters @{ Name = $Cmdlet; Source = $candidate } {
                param($Name,$Source)
                Set-Item "Function:script:$Name" ([scriptblock]::Create($Source))
            }
            $invoke = { & (Get-Module XDRInternals) { param($name,$parameters) & $name @parameters } $Cmdlet $arguments 6>$null }
            if ($Scenario -eq 'singlePipedExport') {
                $invoke = { & (Get-Module XDRInternals) { param($name,$parameters) ('a' * 40) | & $name @parameters } $Cmdlet $arguments 6>$null }
            }
            if ($Scenario -in 'exportAll','exportFiltered','singlePipedExport','exactDnsName') {
                $summary = & $invoke
                $rows = @(Get-Content -LiteralPath $arguments.ExportPath -Raw | ConvertFrom-Json | ForEach-Object { $_ })
                $expected = if ($Scenario -eq 'exportFiltered') { @('Second') } else { @('First','Second') }
                $summary.TotalEvents | Should -Be @($expected).Count
                $summary.TotalChunks | Should -Be 1
                @($rows | ForEach-Object { if ($_.ActionType) { $_.ActionType } else { $_.Type } }) | Should -Be @($expected)
                $raw = Get-Content -LiteralPath $arguments.ExportPath -Raw
                $raw | Should -Match ([regex]::Escape('2026-01-01T12:00:00.0000000+02:00'))
                $raw | Should -Match ([regex]::Escape('0.1234567890123456789'))
                $rows[-1].GetType | Should -BeExactly 'portal field'
            } elseif ($Scenario -eq 'cursorPayloadVariants') {
                (@(& $invoke).Payload -join ',') | Should -BeExactly 'already present,distinct'
            } elseif ($Scenario -eq 'mixedContinuation') {
                (@(& $invoke).ActionType -join ',') | Should -BeExactly 'First,Middle'
            } elseif ($Scenario -eq 'cursorRecovery') {
                (@(& $invoke).ActionType -join ',') | Should -BeExactly 'First,Older,Missing'
            } elseif ($Scenario -eq 'pipelineFiltered') {
                $rows = @(& $invoke)
                $rows | Should -HaveCount 1
                $rows[0].Type | Should -BeExactly 'Second'
                $tempChunks = @(Get-ChildItem -LiteralPath $arguments.OutputPath -Filter '*.json' -File -Recurse)
                $tempChunks | Should -HaveCount 1
                $rawChunk = Get-Content -LiteralPath $tempChunks[0].FullName -Raw | ConvertFrom-Json
                $rawChunk.EventCount | Should -Be 2
                @($rawChunk.Events).Count | Should -Be 2
            } elseif ($Scenario -in 'late429','repeat','nullItem','arrayItem','singleEmptyArray','falseItem','zeroItem','emptyStringItem','cursorRecoveryIncomplete','cursorRecoveryMissingOriginal') {
                $invoke | Should -Throw -ExpectedMessage '*timeline*'
                (Get-Content -LiteralPath $arguments.ExportPath -Raw) | Should -Match '^existing destination'
            } elseif ($Scenario -in 'empty','recovered') { @(& $invoke) | Should -HaveCount 0 }
            else { $invoke | Should -Throw -ExpectedMessage '*timeline*' }
        } finally {
            InModuleScope XDRInternals -Parameters @{ Name = $Cmdlet; Source = $definition } {
                param($Name,$Source)
                Set-Item "Function:script:$Name" ([scriptblock]::Create($Source))
            }
        }
    }
}
