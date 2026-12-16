Describe 'Endpoint device timeline page failure propagation' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
        }
    }

    It '<Cmdlet> handles <Scenario>' -ForEach @(
        foreach ($scenario in "null", "429", "empty", "nullItem", "arrayItem", "singleEmptyArray", "falseItem", "zeroItem", "emptyStringItem", "partial", "recovered", "late429", "repeat", "exportAll", "exportFiltered", "pipelineFiltered") {
            @{ Cmdlet = "Get-XdrEndpointDeviceTimeline"; Scenario = $scenario }
        }
    ) {
        # The workers run in separate runspaces. Replace only their HTTP call so the
        # real retry loop, result publication and caller error handling all execute.
        $definition = (Get-Command $Cmdlet).ScriptBlock.ToString()
        $call = '$response = Invoke-RestMethod -Uri $Uri -ContentType "application/json" -WebSession $webSession -Headers $headerInfo -ErrorAction Stop'
        $definition.Contains($call) | Should -BeTrue
        $replacement = switch ($Scenario) {
            { $_ -in 'exportAll','exportFiltered','pipelineFiltered' } {
                '$response = [pscustomobject]@{Items=@([pscustomobject]@{ActionType="First"},[pscustomobject]@{Type="Second"; GetType="portal field"; Time="2026-01-01T12:00:00.0000000+02:00"; Value=[decimal]::Parse("0.1234567890123456789",[cultureinfo]::InvariantCulture)});Prev=$null}'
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
        if ($Scenario -in 'exportAll','exportFiltered','late429','repeat','nullItem','arrayItem','singleEmptyArray','falseItem','zeroItem','emptyStringItem') {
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
        $arguments.DeviceId = 'a' * 40
        try {
            InModuleScope XDRInternals -Parameters @{ Name = $Cmdlet; Source = $candidate } {
                param($Name,$Source)
                Set-Item "Function:script:$Name" ([scriptblock]::Create($Source))
            }
            $invoke = { & (Get-Module XDRInternals) { param($name,$parameters) & $name @parameters } $Cmdlet $arguments 6>$null }
            if ($Scenario -in 'exportAll','exportFiltered') {
                $summary = & $invoke
                $rows = @(Get-Content -LiteralPath $arguments.ExportPath -Raw | ConvertFrom-Json | ForEach-Object { $_ })
                $expected = if ($Scenario -eq 'exportAll') { @('First','Second') } else { @('Second') }
                $summary.TotalEvents | Should -Be @($expected).Count
                $summary.TotalChunks | Should -Be 1
                @($rows | ForEach-Object { if ($_.ActionType) { $_.ActionType } else { $_.Type } }) | Should -Be @($expected)
                $raw = Get-Content -LiteralPath $arguments.ExportPath -Raw
                $raw | Should -Match ([regex]::Escape('2026-01-01T12:00:00.0000000+02:00'))
                $raw | Should -Match ([regex]::Escape('0.1234567890123456789'))
                $rows[-1].GetType | Should -BeExactly 'portal field'
            } elseif ($Scenario -eq 'pipelineFiltered') {
                $rows = @(& $invoke)
                $rows | Should -HaveCount 1
                $rows[0].Type | Should -BeExactly 'Second'
                $tempChunks = @(Get-ChildItem -LiteralPath $arguments.OutputPath -Filter '*.json' -File -Recurse)
                $tempChunks | Should -HaveCount 1
                $rawChunk = Get-Content -LiteralPath $tempChunks[0].FullName -Raw | ConvertFrom-Json
                $rawChunk.EventCount | Should -Be 2
                @($rawChunk.Events).Count | Should -Be 2
            } elseif ($Scenario -in 'late429','repeat','nullItem','arrayItem','singleEmptyArray','falseItem','zeroItem','emptyStringItem') {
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
