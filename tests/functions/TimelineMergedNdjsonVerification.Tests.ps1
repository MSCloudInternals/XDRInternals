Describe 'Timeline merged NDJSON verification' {
    Context '<PartCount> part(s)' -ForEach @(@{ PartCount = 1 }, @{ PartCount = 2 }) {
        It 'returns <Expected> for <Case>' -ForEach @(
            @{ Case = 'matching metadata'; Expected = $true; Field = $null }
            @{ Case = 'missing final LF'; Expected = $false; Field = $null }
            if ($PartCount -eq 1) {
                @{ Case = 'empty part'; Expected = $true; Field = $null }
                @{ Case = 'unplanned trailing line'; Expected = $false; Field = $null }
            }
            foreach ($target in 'Part', 'Summary') {
                foreach ($field in 'FileSha256', 'EventCount', 'FileBytes') {
                    @{ Case = "incorrect $target $field"; Expected = $false; Target = $target; Field = $field }
                }
            }
        ) {
            $lines = @('{"id":1}', '{"id":22}')
            $path = Join-Path $TestDrive 'merged.ndjson'
            $partPath = Join-Path $TestDrive 'part.ndjson'
            $text = ''
            $plan = @(for ($i = 0; $i -lt $PartCount; $i++) {
                $line = $lines[$i] + "`n"
                if ($Case -eq 'empty part') {
                    $line = ''
                } elseif ($Case -eq 'missing final LF' -and $i -eq $PartCount - 1) {
                    $line = $lines[$i]
                }
                $text += $line
                [IO.File]::WriteAllText($partPath, $line)
                @{
                    FileBytes = (Get-Item -LiteralPath $partPath).Length
                    EventCount = [int]$line.EndsWith("`n")
                    FileSha256 = (Get-FileHash -LiteralPath $partPath).Hash
                }
            })
            [IO.File]::WriteAllText($path, $text)
            $summary = @{
                FileBytes = (Get-Item -LiteralPath $path).Length
                EventCount = ($plan | Measure-Object -Property EventCount -Sum).Sum
                FileSha256 = (Get-FileHash -LiteralPath $path).Hash
            }
            if ($Case -eq 'unplanned trailing line') {
                # Only the summary length accounts for the extra line. Both hashes cover the planned prefix.
                [IO.File]::AppendAllText($path, $lines[1] + "`n")
                $summary.FileBytes = (Get-Item -LiteralPath $path).Length
            }
            if ($Field) {
                $metadata = if ($Target -eq 'Part') { $plan[-1] } else { $summary }
                $metadata[$Field] = if ($Field -eq 'FileSha256') { '0' * 64 } else { $metadata[$Field] + 1 }
            }
            $valid = InModuleScope XDRInternals -Parameters @{ FilePath = $path; Plan = $plan; Summary = $summary } {
                Test-XdrTimelineMergedNdjsonFile -FilePath $FilePath -Plan $Plan -Summary $Summary
            }
            $valid | Should -Be $Expected
        }
    }
}
