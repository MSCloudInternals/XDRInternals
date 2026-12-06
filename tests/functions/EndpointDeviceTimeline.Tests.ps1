BeforeAll {
    $script:HasStartThreadJob = $PSVersionTable.PSVersion.Major -ge 7 -and $null -ne (Get-Command Start-ThreadJob -ErrorAction SilentlyContinue)

    if ($script:HasStartThreadJob -and -not ('EndpointDeviceTimelineTestJob' -as [type])) {
        Add-Type -TypeDefinition @"
using System.Management.Automation;

public sealed class EndpointDeviceTimelineTestJob : Job
{
    public EndpointDeviceTimelineTestJob() : base("Get-XdrEndpointDeviceTimeline", "EndpointDeviceTimelineTestJob")
    {
        SetJobState(JobState.Completed);
    }

    public override string StatusMessage => string.Empty;

    public override bool HasMoreData => false;

    public override string Location => "localhost";

    public override void StopJob()
    {
    }
}
"@
    }
}

Describe 'Get-XdrEndpointDeviceTimeline' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        if ($script:HasStartThreadJob) {
            Mock Start-ThreadJob {
                [EndpointDeviceTimelineTestJob]::new()
            } -ModuleName XDRInternals
            Mock Receive-Job {
                foreach ($result in $script:FakeTimelineResults) {
                    if ($result.Success -and -not $result.PSObject.Properties['FileLength'] -and
                        (Test-Path -LiteralPath $result.FilePath -PathType Leaf)) {
                        $result | Add-Member -NotePropertyName FileLength -NotePropertyValue (Get-Item -LiteralPath $result.FilePath).Length
                    }
                    $result
                }
            } -ModuleName XDRInternals
            Mock Remove-Job {} -ModuleName XDRInternals
        }

        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
        }

        $script:DeviceId = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        $script:FromDate = [datetime]'2026-01-01T00:00:00Z'
        $script:ToDate = [datetime]'2026-01-01T02:00:00Z'
        $script:FakeTimelineResults = @()
    }

    It 'exposes the AllowPartial parameter' {
        $command = Get-Command Get-XdrEndpointDeviceTimeline

        $command.Parameters.ContainsKey('AllowPartial') | Should -BeTrue
    }

    It 'throws when a chunk fails and partial results are not allowed' {
        if (-not $script:HasStartThreadJob) {
            Set-ItResult -Skipped -Because 'The active implementation uses the legacy runspace pool. Worker coverage runs in PaginatedReadCompleteness.Tests.ps1.'
            return
        }

        $goodFile = Join-Path $TestDrive 'device-timeline-good.json'
        Set-Content -Path $goodFile -Value '{"Events":[{"ActionType":"ProcessCreated"}],"EventCount":1}' -Encoding UTF8

        $script:FakeTimelineResults = @(
            [pscustomobject]@{
                ChunkIndex     = 0
                Success        = $true
                FilePath       = $goodFile
                EventCount     = 1
                FromDate       = $script:FromDate
                ToDate         = $script:FromDate.AddHours(1)
                ElapsedSeconds = 1
                PagesRetrieved = 1
                FileSizeKB     = 1
            },
            [pscustomobject]@{
                ChunkIndex     = 1
                Success        = $false
                Error          = 'boom'
                FromDate       = $script:FromDate.AddHours(1)
                ToDate         = $script:ToDate
                ElapsedSeconds = 1
                PagesRetrieved = 0
                FileSizeKB     = 0
            }
        )

        {
            Get-XdrEndpointDeviceTimeline -DeviceId $script:DeviceId -FromDate $script:FromDate -ToDate $script:ToDate -OutputPath $TestDrive
        } | Should -Throw -ExpectedMessage '*Failed to retrieve device timeline chunks: chunk 1: boom. Re-run with -AllowPartial to return completed chunks.*'
    }

    It 'returns events from successful chunks when partial results are allowed' {
        if (-not $script:HasStartThreadJob) {
            Set-ItResult -Skipped -Because 'The active implementation uses the legacy runspace pool. Worker coverage runs in PaginatedReadCompleteness.Tests.ps1.'
            return
        }

        $goodFile = Join-Path $TestDrive 'device-timeline-partial-good.json'
        Set-Content -Path $goodFile -Value '{"Events":[{"ActionType":"ProcessCreated"}],"EventCount":1}' -Encoding UTF8

        $script:FakeTimelineResults = @(
            [pscustomobject]@{
                ChunkIndex     = 0
                Success        = $true
                FilePath       = $goodFile
                EventCount     = 1
                FromDate       = $script:FromDate
                ToDate         = $script:FromDate.AddHours(1)
                ElapsedSeconds = 1
                PagesRetrieved = 1
                FileSizeKB     = 1
            },
            [pscustomobject]@{
                ChunkIndex     = 1
                Success        = $false
                Error          = 'boom'
                FromDate       = $script:FromDate.AddHours(1)
                ToDate         = $script:ToDate
                ElapsedSeconds = 1
                PagesRetrieved = 0
                FileSizeKB     = 0
            }
        )

        $result = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:DeviceId -FromDate $script:FromDate -ToDate $script:ToDate -OutputPath $TestDrive -AllowPartial)

        $result.Count | Should -Be 1
        $result[0].ActionType | Should -Be 'ProcessCreated'
    }

    It 'skips unreadable completed chunk files when partial results are allowed' {
        if (-not $script:HasStartThreadJob) {
            Set-ItResult -Skipped -Because 'The active implementation uses the legacy runspace pool. Worker coverage runs in PaginatedReadCompleteness.Tests.ps1.'
            return
        }

        $goodFile = Join-Path $TestDrive 'device-timeline-readable.json'
        $badFile = Join-Path $TestDrive 'device-timeline-unreadable.json'
        Set-Content -Path $goodFile -Value '{"Events":[{"ActionType":"ProcessCreated"}],"EventCount":1}' -Encoding UTF8
        Set-Content -Path $badFile -Value '{"Events":[{"ActionType":"Broken"}' -Encoding UTF8

        $script:FakeTimelineResults = @(
            [pscustomobject]@{
                ChunkIndex     = 0
                Success        = $true
                FilePath       = $goodFile
                EventCount     = 1
                FromDate       = $script:FromDate
                ToDate         = $script:FromDate.AddHours(1)
                ElapsedSeconds = 1
                PagesRetrieved = 1
                FileSizeKB     = 1
            },
            [pscustomobject]@{
                ChunkIndex     = 1
                Success        = $true
                FilePath       = $badFile
                EventCount     = 1
                FromDate       = $script:FromDate.AddHours(1)
                ToDate         = $script:ToDate
                ElapsedSeconds = 1
                PagesRetrieved = 1
                FileSizeKB     = 1
            }
        )

        $result = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:DeviceId -FromDate $script:FromDate -ToDate $script:ToDate -OutputPath $TestDrive -AllowPartial -WarningAction SilentlyContinue)

        $result.Count | Should -Be 1
        $result[0].ActionType | Should -Be 'ProcessCreated'
    }

    It 'skips unreadable completed chunk files during export when partial results are allowed' {
        if (-not $script:HasStartThreadJob) {
            Set-ItResult -Skipped -Because 'The active implementation uses the legacy runspace pool. Worker coverage runs in PaginatedReadCompleteness.Tests.ps1.'
            return
        }

        $goodFile = Join-Path $TestDrive 'device-timeline-export-readable.json'
        $badFile = Join-Path $TestDrive 'device-timeline-export-unreadable.json'
        $exportPath = Join-Path $TestDrive 'device-timeline-export.json'
        Set-Content -Path $goodFile -Value '{"Events":[{"ActionType":"ProcessCreated"}],"EventCount":1}' -Encoding UTF8
        Set-Content -Path $badFile -Value '{"Events":[{"ActionType":"Broken"}' -Encoding UTF8

        $script:FakeTimelineResults = @(
            [pscustomobject]@{
                ChunkIndex     = 0
                Success        = $true
                FilePath       = $goodFile
                EventCount     = 1
                FromDate       = $script:FromDate
                ToDate         = $script:FromDate.AddHours(1)
                ElapsedSeconds = 1
                PagesRetrieved = 1
                FileSizeKB     = 1
            },
            [pscustomobject]@{
                ChunkIndex     = 1
                Success        = $true
                FilePath       = $badFile
                EventCount     = 1
                FromDate       = $script:FromDate.AddHours(1)
                ToDate         = $script:ToDate
                ElapsedSeconds = 1
                PagesRetrieved = 1
                FileSizeKB     = 1
            }
        )

        $result = Get-XdrEndpointDeviceTimeline -DeviceId $script:DeviceId -FromDate $script:FromDate -ToDate $script:ToDate -OutputPath $TestDrive -ExportPath $exportPath -AllowPartial -WarningAction SilentlyContinue
        $exportedEvents = Get-Content -Path $exportPath -Raw | ConvertFrom-Json

        $result.ExportPath | Should -Be $exportPath
        $result.TotalEvents | Should -Be 1
        @($exportedEvents).Count | Should -Be 1
        $exportedEvents[0].ActionType | Should -Be 'ProcessCreated'
    }

    It 'exports a valid empty chunk and preserves serialized event values' {
        if (-not $script:HasStartThreadJob) {
            Set-ItResult -Skipped -Because 'The active implementation uses the legacy runspace pool. Worker coverage runs in PaginatedReadCompleteness.Tests.ps1.'
            return
        }
        $empty = Join-Path $TestDrive 'chunk-a.json'
        $mixed = Join-Path $TestDrive 'chunk-b.json'
        Set-Content $empty '{"Events":[],"EventCount":0}'
        Set-Content $mixed '{"Events":[{"ActionType":"A"},{"Type":"B1","Time":"2026-01-01T12:00:00.0000000+02:00","Value":0.1234567890123456789},{"EventType":"B2"}],"EventCount":3}'
        $script:FakeTimelineResults = foreach ($chunk in @(
            @{ Path = $empty; Count = 0; Index = 0 }, @{ Path = $mixed; Count = 3; Index = 1 }
        )) {
            [pscustomobject]@{
                ChunkIndex = $chunk.Index; Success = $true; FilePath = (Resolve-Path -LiteralPath $chunk.Path -Relative)
                EventCount = $chunk.Count; FromDate = $script:FromDate; ToDate = $script:ToDate
                ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1
            }
        }
        $dest = Join-Path $TestDrive 'export.json'
        Set-Content -LiteralPath $dest -Value 'old export'
        $exportPath = $dest
        $canCheckUnixMode = -not $IsWindows -and ('System.IO.UnixFileMode' -as [type])
        if (-not $IsWindows) {
            if ($canCheckUnixMode) {
                $restrictedMode = [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite
                [IO.File]::SetUnixFileMode($dest, $restrictedMode)
            }
            $exportPath = Join-Path $TestDrive 'export-link.json'
            $null = New-Item -ItemType SymbolicLink -Path $exportPath -Target $dest
        }
        $relativeOutputPath = Resolve-Path -LiteralPath $TestDrive -Relative
        $unfiltered = Get-XdrEndpointDeviceTimeline -DeviceId $script:DeviceId -FromDate $script:FromDate -ToDate $script:ToDate -OutputPath $relativeOutputPath -ExportPath $exportPath
        $unfiltered.TotalEvents | Should -Be 3
        (Get-Content $dest -Raw | ConvertFrom-Json).Count | Should -Be 3
        $rawExport = Get-Content -LiteralPath $dest -Raw
        $rawExport | Should -Match ([regex]::Escape('2026-01-01T12:00:00.0000000+02:00'))
        $rawExport | Should -Match ([regex]::Escape('0.1234567890123456789'))
        if (-not $IsWindows) {
            (Get-Item -LiteralPath $exportPath).LinkType | Should -BeExactly 'SymbolicLink'
        }
        if ($canCheckUnixMode) {
            [IO.File]::GetUnixFileMode($dest) | Should -Be $restrictedMode
        }
    }

    It 'preserves an existing export when a later chunk has an incomplete envelope (<Payload>)' -ForEach @(
        @{ Payload = '{"Events":[{"Tags":["truncated"]}' },
        @{ Payload = '{"Events":[{"Tags":[],"EventCount":1}'; Truncated = $true },
        @{ Payload = '{"Events":[],"EventCount":1}' },
        @{ Payload = '{"Events":[{"ActionType":"Unexpected"}],"EventCount":2}' }
    ) {
        if (-not $script:HasStartThreadJob) {
            Set-ItResult -Skipped -Because 'This test substitutes completed PowerShell 7 worker results.'
            return
        }
        $fixturePath = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -Path $fixturePath -ItemType Directory
        $good = Join-Path $fixturePath 'chunk-good.json'
        $bad = Join-Path $fixturePath 'chunk-later.json'
        Set-Content -LiteralPath $good -Value '{"Events":[{"ActionType":"Complete"}],"EventCount":1}'
        Set-Content -LiteralPath $bad -Value $Payload
        $script:FakeTimelineResults = foreach ($chunk in @(
            @{ Path = $good; Index = 0 }, @{ Path = $bad; Index = 1 }
        )) {
            $length = (Get-Item -LiteralPath $chunk.Path).Length
            if ($Truncated -and $chunk.Index -eq 1) { $length += '],"EventCount":1}'.Length }
            [pscustomobject]@{
                ChunkIndex = $chunk.Index; Success = $true; FilePath = $chunk.Path
                EventCount = 1; FileLength = $length; FromDate = $script:FromDate; ToDate = $script:ToDate
                ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1
            }
        }
        $destination = Join-Path $fixturePath 'existing.json'
        [IO.File]::WriteAllText($destination, 'existing export')
        $options = @{
            DeviceId = $script:DeviceId; FromDate = $script:FromDate; ToDate = $script:ToDate
            OutputPath = $fixturePath; ExportPath = $destination; ErrorAction = 'Stop'
        }
        { Get-XdrEndpointDeviceTimeline @options } | Should -Throw '*could not be read*'
        [IO.File]::ReadAllText($destination) | Should -BeExactly 'existing export'
        @(Get-ChildItem -LiteralPath $fixturePath -File -Recurse) | Should -HaveCount 3
        $partial = Get-XdrEndpointDeviceTimeline @options -AllowPartial -WarningAction SilentlyContinue
        $partial.TotalEvents | Should -Be 1
        ([IO.File]::ReadAllText($destination) | ConvertFrom-Json).ActionType | Should -BeExactly 'Complete'
    }

    It 'streams multi-buffer chunks preserving UTF-8 BOM, multibyte Unicode across buffer and trailer boundaries, and zero-row chunks' {
        if (-not $script:HasStartThreadJob) {
            Set-ItResult -Skipped -Because 'This test substitutes completed PowerShell 7 worker results.'
            return
        }
        $fixturePath = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -Path $fixturePath -ItemType Directory
        $chunk0 = Join-Path $fixturePath 'chunk_0000.json'
        $chunk1 = Join-Path $fixturePath 'chunk_0001.json'
        $chunk2 = Join-Path $fixturePath 'chunk_0002.json'

        $utf8WithBom = [System.Text.UTF8Encoding]::new($true)
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        $unicodeTag = "caf$([char]0x00E9)-$([char]0x65E5)$([char]0x672C)$([char]0x8A9E)-$([char]::ConvertFromUtf32(0x1F680))"
        # Pad payload beyond the 64 KiB copy buffer and place multibyte UTF-8 right near both 64 KiB and tail-128 boundaries.
        $pad64k = 'p' * 65400
        $padTail = 't' * 90
        $chunk0Content = '{"ChunkIndex":0,"FromDate":"2026-01-01T00:00:00.0000000Z","ToDate":"2026-01-01T01:00:00.0000000Z","Events":[{"ActionType":"Large","Pad":"' + $pad64k + $unicodeTag + '"},{"ActionType":"NearTail","Note":"' + $unicodeTag + $padTail + '"}],"EventCount":2}'
        $chunk1Content = '{"ChunkIndex":1,"FromDate":"2026-01-01T01:00:00.0000000Z","ToDate":"2026-01-01T02:00:00.0000000Z","Events":[],"EventCount":0}'
        $chunk2Content = '{"Events":[{"ActionType":"Tail","Time":"2026-01-01T12:00:00.0000000+02:00","Value":0.1234567890123456789}],"EventCount":1}' + "`r`n"

        [IO.File]::WriteAllText($chunk0, $chunk0Content, $utf8WithBom)
        [IO.File]::WriteAllText($chunk1, $chunk1Content, $utf8WithBom)
        [IO.File]::WriteAllText($chunk2, $chunk2Content, $utf8NoBom)

        $script:FakeTimelineResults = @(
            [pscustomobject]@{ ChunkIndex = 0; Success = $true; FilePath = $chunk0; EventCount = 2; FileLength = (Get-Item -LiteralPath $chunk0).Length; FromDate = $script:FromDate; ToDate = $script:FromDate.AddHours(1); ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 65 },
            [pscustomobject]@{ ChunkIndex = 1; Success = $true; FilePath = $chunk1; EventCount = 0; FileLength = (Get-Item -LiteralPath $chunk1).Length; FromDate = $script:FromDate.AddHours(1); ToDate = $script:FromDate.AddHours(2); ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 },
            [pscustomobject]@{ ChunkIndex = 2; Success = $true; FilePath = $chunk2; EventCount = 1; FileLength = (Get-Item -LiteralPath $chunk2).Length; FromDate = $script:FromDate.AddHours(2); ToDate = $script:FromDate.AddHours(3); ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 }
        )

        $destination = Join-Path $fixturePath 'streamed-export.json'
        $summary = Get-XdrEndpointDeviceTimeline -DeviceId $script:DeviceId -FromDate $script:FromDate -ToDate $script:FromDate.AddHours(3) -ChunkHours 1 -OutputPath $fixturePath -ExportPath $destination

        $summary.TotalEvents | Should -Be 3
        $summary.TotalChunks | Should -Be 3
        $rawBytes = [IO.File]::ReadAllBytes($destination)
        $rawBytes[0] | Should -Be 0xEF
        $rawBytes[1] | Should -Be 0xBB
        $rawBytes[2] | Should -Be 0xBF
        $rawBytes[3] | Should -Be 0x5B
        $rawBytes[$rawBytes.Length - 1] | Should -Be 0x5D

        $rawText = [IO.File]::ReadAllText($destination, $utf8WithBom)
        $rawText | Should -Match ([regex]::Escape('2026-01-01T12:00:00.0000000+02:00'))
        $rawText | Should -Match ([regex]::Escape('0.1234567890123456789'))
        $rows = @($rawText | ConvertFrom-Json)
        $rows.Count | Should -Be 3
        @($rows.ActionType) | Should -Be @('Large', 'NearTail', 'Tail')
        $rows[0].Pad.EndsWith($unicodeTag) | Should -BeTrue
        $rows[1].Note.StartsWith($unicodeTag) | Should -BeTrue
    }

    It 'rejects boundary envelope violations while preserving existing export (<Name>)' -ForEach @(
        @{ Name = 'non-empty payload with zero EventCount'; Payload = '{"Events":[{"ActionType":"Extra"}],"EventCount":0}'; ReportedCount = 0; LengthDelta = 0 },
        @{ Name = 'zero-byte chunk file'; Payload = ''; ReportedCount = 0; LengthDelta = 0 },
        @{ Name = 'header beyond 512-byte bound'; Payload = ('{"Pad":"' + ('a' * 520) + '","Events":[{"ActionType":"Late"}],"EventCount":1}'); ReportedCount = 1; LengthDelta = 0 },
        @{ Name = 'trailer beyond 128-byte bound'; Payload = ('{"Events":[{"ActionType":"Spaced"}],"EventCount":1}' + (' ' * 140)); ReportedCount = 1; LengthDelta = 0 },
        @{ Name = 'recorded FileLength mismatch'; Payload = '{"Events":[{"ActionType":"Valid"}],"EventCount":1}'; ReportedCount = 1; LengthDelta = 5 }
    ) {
        if (-not $script:HasStartThreadJob) {
            Set-ItResult -Skipped -Because 'This test substitutes completed PowerShell 7 worker results.'
            return
        }
        $fixturePath = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -Path $fixturePath -ItemType Directory
        $good = Join-Path $fixturePath 'chunk-good.json'
        $bad = Join-Path $fixturePath 'chunk-bad.json'
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        [IO.File]::WriteAllText($good, '{"Events":[{"ActionType":"Complete"}],"EventCount":1}', $utf8NoBom)
        [IO.File]::WriteAllText($bad, $Payload, $utf8NoBom)

        $script:FakeTimelineResults = @(
            [pscustomobject]@{ ChunkIndex = 0; Success = $true; FilePath = $good; EventCount = 1; FileLength = (Get-Item -LiteralPath $good).Length; FromDate = $script:FromDate; ToDate = $script:FromDate.AddHours(1); ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 },
            [pscustomobject]@{ ChunkIndex = 1; Success = $true; FilePath = $bad; EventCount = $ReportedCount; FileLength = ((Get-Item -LiteralPath $bad).Length + $LengthDelta); FromDate = $script:FromDate.AddHours(1); ToDate = $script:ToDate; ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 }
        )

        $destination = Join-Path $fixturePath 'existing.json'
        [IO.File]::WriteAllText($destination, 'existing export')
        $options = @{
            DeviceId = $script:DeviceId; FromDate = $script:FromDate; ToDate = $script:ToDate
            OutputPath = $fixturePath; ExportPath = $destination; ErrorAction = 'Stop'
        }
        { Get-XdrEndpointDeviceTimeline @options } | Should -Throw '*could not be read*'
        [IO.File]::ReadAllText($destination) | Should -BeExactly 'existing export'
        @(Get-ChildItem -LiteralPath $fixturePath -File -Recurse) | Should -HaveCount 3
        $partial = Get-XdrEndpointDeviceTimeline @options -AllowPartial -WarningAction SilentlyContinue
        $partial.TotalEvents | Should -Be 1
        ([IO.File]::ReadAllText($destination) | ConvertFrom-Json).ActionType | Should -BeExactly 'Complete'
    }
}
