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

    if ($script:HasStartThreadJob -and -not ('EndpointTimelineFaultReadStream' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.IO;

public sealed class EndpointTimelineFaultReadStream : Stream
{
    private readonly FileStream _inner;
    private readonly string _mode;
    private int _payloadReads;
    private bool _copyCompleted;
    private bool _disposed;

    public EndpointTimelineFaultReadStream(string path, string mode)
    {
        _inner = File.OpenRead(path);
        _mode = mode;
    }

    public override bool CanRead => _inner.CanRead;
    public override bool CanSeek => _inner.CanSeek;
    public override bool CanWrite => false;
    public override long Length => (_mode == "LateLengthRecheck" && _copyCompleted) ? (_inner.Length + 1) : _inner.Length;
    public override long Position { get => _inner.Position; set => _inner.Position = value; }
    public override void Flush() => _inner.Flush();
    public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override int Read(byte[] buffer, int offset, int count)
    {
        // Header reads use <= 512 bytes, trailer reads use <= 128 bytes; copy-loop reads start after Seek(eventsStart).
        if (count > 512)
        {
            _payloadReads++;
            if (_mode == "MidCopyRead" && _payloadReads == 2)
            {
                throw new IOException("injected mid-copy source read failure");
            }
        }
        int n = _inner.Read(buffer, offset, count);
        if (_payloadReads > 0 && count < 65536)
        {
            _copyCompleted = true;
        }
        return n;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            _inner.Dispose();
            if (_mode == "LateDispose" && _copyCompleted)
            {
                throw new IOException("injected source dispose failure");
            }
        }
        base.Dispose(disposing);
    }
}

public sealed class EndpointTimelineFaultStageStream : Stream
{
    private readonly Stream _inner;
    private readonly string _mode;
    private int _writeCalls;

    public EndpointTimelineFaultStageStream(Stream inner, string mode)
    {
        _inner = inner;
        _mode = mode;
    }

    public override bool CanRead => _inner.CanRead;
    public override bool CanSeek => _inner.CanSeek;
    public override bool CanWrite => _inner.CanWrite;
    public override long Length => _inner.Length;
    public override long Position { get => _inner.Position; set => _inner.Position = value; }
    public override void Flush() => _inner.Flush();
    public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
    public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);

    public override void SetLength(long value)
    {
        if (_mode == "RollbackFail")
        {
            throw new IOException("injected staging rollback failure");
        }
        _inner.SetLength(value);
    }

    public override void WriteByte(byte value)
    {
        if (_mode == "SeparatorWriteFail" && value == 0x2C)
        {
            throw new IOException("injected staging separator write failure");
        }
        _inner.WriteByte(value);
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        _writeCalls++;
        // Write #1 is UTF-8 BOM, Write #2 is chunk 0 payload, Write #3 is chunk 1 payload.
        if (_mode == "PayloadWriteFail" && _writeCalls >= 3)
        {
            throw new IOException("injected staging payload write failure");
        }
        _inner.Write(buffer, offset, count);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _inner.Dispose();
        }
        base.Dispose(disposing);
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

    It 'streams multi-buffer chunks preserving UTF-8 BOM, multibyte Unicode split across buffer and trailer boundaries, and zero-row chunks' {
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
        $emoji = [char]::ConvertFromUtf32(0x1F680) # 4-byte UTF-8: F0 9F 9A 80
        $unicodeTag = "caf$([char]0x00E9)-$([char]0x65E5)$([char]0x672C)$([char]0x8A9E)-$emoji"

        # Position the 4-byte emoji so its bytes land at payload offsets 65534..65537 (genuinely split 2+2 across the 65536-byte copy buffer).
        $event0Prefix = '{"ActionType":"Large","Pad":"'
        $padToSplit64k = 'p' * (65534 - $utf8NoBom.GetByteCount($event0Prefix))
        # Also place a 4-byte emoji right across the 128-byte trailer-window boundary (bytes Length-130..Length-127).
        $afterTailEmoji = '","Note":"' + $unicodeTag + '"}'
        $trailerText = '],"EventCount":2}'
        $bytesAfterTailEmoji = $utf8NoBom.GetByteCount($afterTailEmoji + $trailerText)
        $tailPadLen = 126 - $bytesAfterTailEmoji
        $tailPadLen | Should -BeGreaterThan 0
        $chunk0Events = $event0Prefix + $padToSplit64k + $emoji + '"},{"ActionType":"NearTail","TailSplit":"' + $emoji + ('t' * $tailPadLen) + $afterTailEmoji
        $chunk0Header = '{"ChunkIndex":0,"FromDate":"2026-01-01T00:00:00.0000000Z","ToDate":"2026-01-01T01:00:00.0000000Z","Events":['
        $chunk0Content = $chunk0Header + $chunk0Events + $trailerText
        $chunk1Content = '{"ChunkIndex":1,"FromDate":"2026-01-01T01:00:00.0000000Z","ToDate":"2026-01-01T02:00:00.0000000Z","Events":[],"EventCount":0}'
        $chunk2Events = '{"ActionType":"Tail","Time":"2026-01-01T12:00:00.0000000+02:00","Value":0.1234567890123456789}'
        $chunk2Content = '{"Events":[' + $chunk2Events + '],"EventCount":1}' + "`r`n"

        [IO.File]::WriteAllText($chunk0, $chunk0Content, $utf8WithBom)
        [IO.File]::WriteAllText($chunk1, $chunk1Content, $utf8WithBom)
        [IO.File]::WriteAllText($chunk2, $chunk2Content, $utf8NoBom)

        # Verify the test fixture genuinely splits both 4-byte UTF-8 emojis across the exact 65536 and Length-128 boundaries.
        $chunk0Bytes = [IO.File]::ReadAllBytes($chunk0)
        $eventsStart0 = 3 + $utf8NoBom.GetByteCount($chunk0Header)
        $chunk0Bytes[$eventsStart0 + 65534] | Should -Be 0xF0
        $chunk0Bytes[$eventsStart0 + 65535] | Should -Be 0x9F
        $chunk0Bytes[$eventsStart0 + 65536] | Should -Be 0x9A
        $chunk0Bytes[$eventsStart0 + 65537] | Should -Be 0x80
        $tailBoundary = $chunk0Bytes.Length - 128
        $chunk0Bytes[$tailBoundary - 2] | Should -Be 0xF0
        $chunk0Bytes[$tailBoundary - 1] | Should -Be 0x9F
        $chunk0Bytes[$tailBoundary]     | Should -Be 0x9A
        $chunk0Bytes[$tailBoundary + 1] | Should -Be 0x80

        $script:FakeTimelineResults = @(
            [pscustomobject]@{ ChunkIndex = 0; Success = $true; FilePath = $chunk0; EventCount = 2; FileLength = $chunk0Bytes.Length; FromDate = $script:FromDate; ToDate = $script:FromDate.AddHours(1); ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 65 },
            [pscustomobject]@{ ChunkIndex = 1; Success = $true; FilePath = $chunk1; EventCount = 0; FileLength = (Get-Item -LiteralPath $chunk1).Length; FromDate = $script:FromDate.AddHours(1); ToDate = $script:FromDate.AddHours(2); ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 },
            [pscustomobject]@{ ChunkIndex = 2; Success = $true; FilePath = $chunk2; EventCount = 1; FileLength = (Get-Item -LiteralPath $chunk2).Length; FromDate = $script:FromDate.AddHours(2); ToDate = $script:FromDate.AddHours(3); ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 }
        )

        $destination = Join-Path $fixturePath 'streamed-export.json'
        $summary = Get-XdrEndpointDeviceTimeline -DeviceId $script:DeviceId -FromDate $script:FromDate -ToDate $script:FromDate.AddHours(3) -ChunkHours 1 -OutputPath $fixturePath -ExportPath $destination

        $summary.TotalEvents | Should -Be 3
        $summary.TotalChunks | Should -Be 3
        $actualBytes = [IO.File]::ReadAllBytes($destination)
        $expectedBytes = [byte[]]($utf8WithBom.GetPreamble() + $utf8NoBom.GetBytes('[' + $chunk0Events + ',' + $chunk2Events + ']'))
        $actualBytes.Length | Should -Be $expectedBytes.Length
        [System.Linq.Enumerable]::SequenceEqual([byte[]]$actualBytes, [byte[]]$expectedBytes) | Should -BeTrue

        $rows = @([IO.File]::ReadAllText($destination, $utf8WithBom) | ConvertFrom-Json)
        $rows.Count | Should -Be 3
        @($rows.ActionType) | Should -Be @('Large', 'NearTail', 'Tail')
        $rows[0].Pad.EndsWith($emoji) | Should -BeTrue
        $rows[1].TailSplit.StartsWith($emoji) | Should -BeTrue
        $rows[1].Note | Should -BeExactly $unicodeTag
    }

    It 'rolls back mid-copy and late source failures cleanly between good chunks (<FaultMode>, chunk <FaultIndex>)' -ForEach @(
        @{ FaultMode = 'MidCopyRead'; FaultIndex = 1 },
        @{ FaultMode = 'LateLengthRecheck'; FaultIndex = 1 },
        @{ FaultMode = 'LateDispose'; FaultIndex = 1 },
        @{ FaultMode = 'MidCopyRead'; FaultIndex = 0 }
    ) {
        if (-not $script:HasStartThreadJob) {
            Set-ItResult -Skipped -Because 'This test substitutes completed PowerShell 7 worker results.'
            return
        }
        $fixturePath = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -Path $fixturePath -ItemType Directory
        $utf8WithBom = [System.Text.UTF8Encoding]::new($true)
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)

        $c0 = Join-Path $fixturePath 'chunk_0000.json'
        $c1 = Join-Path $fixturePath 'chunk_0001.json'
        $c2 = Join-Path $fixturePath 'chunk_0002.json'
        $largePayload = '{"ActionType":"FaultingA","Pad":"' + ('x' * 70000) + '"},{"ActionType":"FaultingB"}'
        $c0Text = if ($FaultIndex -eq 0) { '{"Events":[' + $largePayload + '],"EventCount":2}' } else { '{"Events":[{"ActionType":"First"}],"EventCount":1}' }
        $c1Text = if ($FaultIndex -eq 1) { '{"Events":[' + $largePayload + '],"EventCount":2}' } else { '{"Events":[{"ActionType":"Second"}],"EventCount":1}' }
        $c2Text = '{"Events":[{"ActionType":"Third"}],"EventCount":1}'
        [IO.File]::WriteAllText($c0, $c0Text, $utf8WithBom)
        [IO.File]::WriteAllText($c1, $c1Text, $utf8WithBom)
        [IO.File]::WriteAllText($c2, $c2Text, $utf8WithBom)

        $faultPath = if ($FaultIndex -eq 0) { $c0 } else { $c1 }
        $script:FakeTimelineResults = @(
            [pscustomobject]@{ ChunkIndex = 0; Success = $true; FilePath = $c0; EventCount = $(if ($FaultIndex -eq 0) { 2 } else { 1 }); FileLength = (Get-Item -LiteralPath $c0).Length; FromDate = $script:FromDate; ToDate = $script:FromDate.AddHours(1); ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 },
            [pscustomobject]@{ ChunkIndex = 1; Success = $true; FilePath = $c1; EventCount = $(if ($FaultIndex -eq 1) { 2 } else { 1 }); FileLength = (Get-Item -LiteralPath $c1).Length; FromDate = $script:FromDate.AddHours(1); ToDate = $script:FromDate.AddHours(2); ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 },
            [pscustomobject]@{ ChunkIndex = 2; Success = $true; FilePath = $c2; EventCount = 1; FileLength = (Get-Item -LiteralPath $c2).Length; FromDate = $script:FromDate.AddHours(2); ToDate = $script:FromDate.AddHours(3); ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 }
        )

        $destination = Join-Path $fixturePath 'existing.json'
        [IO.File]::WriteAllText($destination, 'existing export')

        $definition = (Get-Command Get-XdrEndpointDeviceTimeline).ScriptBlock.ToString()
        $needle = '$chunkStream = [IO.File]::OpenRead($file.FullName)'
        $definition.Contains($needle) | Should -BeTrue
        $escapedFaultPath = $faultPath.Replace("'", "''")
        $replacement = "`$chunkStream = if (`$file.FullName -eq '$escapedFaultPath') { [EndpointTimelineFaultReadStream]::new(`$file.FullName, '$FaultMode') } else { [IO.File]::OpenRead(`$file.FullName) }"
        $patched = $definition.Replace($needle, $replacement)

        $options = @{
            DeviceId = $script:DeviceId; FromDate = $script:FromDate; ToDate = $script:FromDate.AddHours(3)
            ChunkHours = 1; OutputPath = $fixturePath; ExportPath = $destination; ErrorAction = 'Stop'
        }

        try {
            InModuleScope XDRInternals -Parameters @{ Source = $patched } {
                param($Source)
                Set-Item 'Function:script:Get-XdrEndpointDeviceTimeline' ([scriptblock]::Create($Source))
            }

            { & (Get-Module XDRInternals) { param($p) Get-XdrEndpointDeviceTimeline @p } $options } | Should -Throw '*could not be read*'
            [IO.File]::ReadAllText($destination) | Should -BeExactly 'existing export'

            $partial = & (Get-Module XDRInternals) { param($p) Get-XdrEndpointDeviceTimeline @p -AllowPartial -WarningAction SilentlyContinue } $options
            $partial.TotalEvents | Should -Be 2
            $expectedJson = if ($FaultIndex -eq 0) { '[{"ActionType":"Second"},{"ActionType":"Third"}]' } else { '[{"ActionType":"First"},{"ActionType":"Third"}]' }
            $expectedBytes = [byte[]]($utf8WithBom.GetPreamble() + $utf8NoBom.GetBytes($expectedJson))
            $actualBytes = [IO.File]::ReadAllBytes($destination)
            $actualBytes.Length | Should -Be $expectedBytes.Length
            [System.Linq.Enumerable]::SequenceEqual([byte[]]$actualBytes, [byte[]]$expectedBytes) | Should -BeTrue
        } finally {
            InModuleScope XDRInternals -Parameters @{ Source = $definition } {
                param($Source)
                Set-Item 'Function:script:Get-XdrEndpointDeviceTimeline' ([scriptblock]::Create($Source))
            }
        }
    }

    It 'treats staging write and rollback failures as fatal even with -AllowPartial (<StageFault>)' -ForEach @(
        @{ StageFault = 'PayloadWriteFail'; InjectSourceFault = $false },
        @{ StageFault = 'SeparatorWriteFail'; InjectSourceFault = $false },
        @{ StageFault = 'RollbackFail'; InjectSourceFault = $true }
    ) {
        if (-not $script:HasStartThreadJob) {
            Set-ItResult -Skipped -Because 'This test substitutes completed PowerShell 7 worker results.'
            return
        }
        $fixturePath = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -Path $fixturePath -ItemType Directory
        $utf8WithBom = [System.Text.UTF8Encoding]::new($true)

        $c0 = Join-Path $fixturePath 'chunk_0000.json'
        $c1 = Join-Path $fixturePath 'chunk_0001.json'
        [IO.File]::WriteAllText($c0, '{"Events":[{"ActionType":"First"}],"EventCount":1}', $utf8WithBom)
        $c1Content = if ($InjectSourceFault) { '{"Events":[{"ActionType":"Pad","Data":"' + ('y' * 70000) + '"}],"EventCount":1}' } else { '{"Events":[{"ActionType":"Second"}],"EventCount":1}' }
        [IO.File]::WriteAllText($c1, $c1Content, $utf8WithBom)

        $script:FakeTimelineResults = @(
            [pscustomobject]@{ ChunkIndex = 0; Success = $true; FilePath = $c0; EventCount = 1; FileLength = (Get-Item -LiteralPath $c0).Length; FromDate = $script:FromDate; ToDate = $script:FromDate.AddHours(1); ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 },
            [pscustomobject]@{ ChunkIndex = 1; Success = $true; FilePath = $c1; EventCount = 1; FileLength = (Get-Item -LiteralPath $c1).Length; FromDate = $script:FromDate.AddHours(1); ToDate = $script:ToDate; ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 }
        )

        $destination = Join-Path $fixturePath 'existing.json'
        [IO.File]::WriteAllText($destination, 'existing export')

        $definition = (Get-Command Get-XdrEndpointDeviceTimeline).ScriptBlock.ToString()
        $stageNeedle = '$utf8Bom = [Text.Encoding]::UTF8.GetPreamble()'
        $definition.Contains($stageNeedle) | Should -BeTrue
        $patched = $definition.Replace($stageNeedle, "`$stage = [EndpointTimelineFaultStageStream]::new(`$stage, '$StageFault'); $stageNeedle")
        if ($InjectSourceFault) {
            $readNeedle = '$chunkStream = [IO.File]::OpenRead($file.FullName)'
            $escapedC1 = $c1.Replace("'", "''")
            $patched = $patched.Replace($readNeedle, "`$chunkStream = if (`$file.FullName -eq '$escapedC1') { [EndpointTimelineFaultReadStream]::new(`$file.FullName, 'MidCopyRead') } else { [IO.File]::OpenRead(`$file.FullName) }")
        }

        $options = @{
            DeviceId = $script:DeviceId; FromDate = $script:FromDate; ToDate = $script:ToDate
            OutputPath = $fixturePath; ExportPath = $destination; AllowPartial = $true; ErrorAction = 'Stop'
        }

        try {
            InModuleScope XDRInternals -Parameters @{ Source = $patched } {
                param($Source)
                Set-Item 'Function:script:Get-XdrEndpointDeviceTimeline' ([scriptblock]::Create($Source))
            }

            { & (Get-Module XDRInternals) { param($p) Get-XdrEndpointDeviceTimeline @p -WarningAction SilentlyContinue } $options } | Should -Throw '*injected staging*'
            [IO.File]::ReadAllText($destination) | Should -BeExactly 'existing export'
            @(Get-ChildItem -LiteralPath $fixturePath -File -Recurse) | Should -HaveCount 3
        } finally {
            InModuleScope XDRInternals -Parameters @{ Source = $definition } {
                param($Source)
                Set-Item 'Function:script:Get-XdrEndpointDeviceTimeline' ([scriptblock]::Create($Source))
            }
        }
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

    It 'filters pipeline output per chunk preserving matcher precedence, truthiness, wildcards, multiplicity, and counts (<Case>)' -ForEach @(
        @{
            Case             = 'selective'
            Pattern          = 'process*'
            ExpectedIds      = @('a1', 'a3', 'a4', 'b1', 'b1')
            ExpectedInfo     = "Filtered from 9 to 5 events matching 'process*'"
        },
        @{
            Case             = 'no-match'
            Pattern          = 'NonExistent*'
            ExpectedIds      = @()
            ExpectedInfo     = "Filtered from 9 to 0 events matching 'NonExistent*'"
        },
        @{
            Case             = 'match-all'
            Pattern          = '*'
            ExpectedIds      = @('a1', 'a2', 'a3', 'a4', 'a5', 'b1', 'b1', 'b2')
            ExpectedInfo     = "Filtered from 9 to 8 events matching '*'"
        }
    ) {
        if (-not $script:HasStartThreadJob) {
            Set-ItResult -Skipped -Because 'This test substitutes completed PowerShell 7 worker results.'
            return
        }

        $fixturePath = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -Path $fixturePath -ItemType Directory
        $chunk0 = Join-Path $fixturePath 'chunk-0.json'
        $chunk1 = Join-Path $fixturePath 'chunk-1.json'
        $chunk2 = Join-Path $fixturePath 'chunk-2.json'
        Set-Content -LiteralPath $chunk0 -Value '{"Events":[],"EventCount":0}' -Encoding UTF8
        Set-Content -LiteralPath $chunk1 -Value '{"Events":[{"Id":"a1","ActionType":"ProcessCreated"},{"Id":"a2","ActionType":"FileCreated","Type":"ProcessCreated"},{"Id":"a3","ActionType":null,"Type":"ProcessTerminated"},{"Id":"a4","ActionType":"","Type":"","EventType":"ProcessInjected"},{"Id":"a5","ActionType":"","Type":"NetworkConnected","EventType":"ProcessSpoofed"},{"Id":"a6","Note":"NoTypeFields"}],"EventCount":6}' -Encoding UTF8
        Set-Content -LiteralPath $chunk2 -Value '{"Events":[{"Id":"b1","ActionType":"ProcessCreated"},{"Id":"b1","ActionType":"ProcessCreated"},{"Id":"b2","ActionType":"RegistryValueSet"}],"EventCount":3}' -Encoding UTF8

        $script:FakeTimelineResults = @(
            @{ Path = $chunk0; Count = 0; Index = 0 },
            @{ Path = $chunk1; Count = 6; Index = 1 },
            @{ Path = $chunk2; Count = 3; Index = 2 }
        ) | ForEach-Object {
            [pscustomobject]@{
                ChunkIndex     = $_.Index
                Success        = $true
                FilePath       = $_.Path
                EventCount     = $_.Count
                FromDate       = $script:FromDate
                ToDate         = $script:ToDate
                ElapsedSeconds = 1
                PagesRetrieved = 1
                FileSizeKB     = 1
            }
        }

        $threeHourEnd = $script:FromDate.AddHours(3)
        $infoRecords = @()
        $rawResult = Get-XdrEndpointDeviceTimeline -DeviceId $script:DeviceId -FromDate $script:FromDate -ToDate $threeHourEnd -OutputPath $fixturePath -EventType $Pattern -InformationVariable infoRecords 6>$null
        $result = @($rawResult)
        $infoText = @($infoRecords | ForEach-Object { $_.MessageData.ToString() })

        if ($ExpectedIds.Count -eq 0) {
            $rawResult | Should -BeNullOrEmpty
            $result | Should -HaveCount 0
        } else {
            @($result | ForEach-Object { $_.Id }) | Should -Be $ExpectedIds
        }
        ($infoText -contains $ExpectedInfo) | Should -BeTrue
        ($infoText -match 'Total events: 9') | Should -Not -BeNullOrEmpty
    }

    It 'does not emit filtered summary when all chunks are empty with EventType set' {
        if (-not $script:HasStartThreadJob) {
            Set-ItResult -Skipped -Because 'This test substitutes completed PowerShell 7 worker results.'
            return
        }

        $fixturePath = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -Path $fixturePath -ItemType Directory
        $empty0 = Join-Path $fixturePath 'chunk-0.json'
        $empty1 = Join-Path $fixturePath 'chunk-1.json'
        Set-Content -LiteralPath $empty0 -Value '{"Events":[],"EventCount":0}' -Encoding UTF8
        Set-Content -LiteralPath $empty1 -Value '{"Events":[],"EventCount":0}' -Encoding UTF8

        $script:FakeTimelineResults = @(
            [pscustomobject]@{
                ChunkIndex     = 0
                Success        = $true
                FilePath       = $empty0
                EventCount     = 0
                FromDate       = $script:FromDate
                ToDate         = $script:FromDate.AddHours(1)
                ElapsedSeconds = 1
                PagesRetrieved = 1
                FileSizeKB     = 1
            },
            [pscustomobject]@{
                ChunkIndex     = 1
                Success        = $true
                FilePath       = $empty1
                EventCount     = 0
                FromDate       = $script:FromDate.AddHours(1)
                ToDate         = $script:ToDate
                ElapsedSeconds = 1
                PagesRetrieved = 1
                FileSizeKB     = 1
            }
        )

        $infoRecords = @()
        $rawResult = Get-XdrEndpointDeviceTimeline -DeviceId $script:DeviceId -FromDate $script:FromDate -ToDate $script:ToDate -OutputPath $fixturePath -EventType 'Process*' -InformationVariable infoRecords 6>$null
        $infoText = @($infoRecords | ForEach-Object { $_.MessageData.ToString() })

        $rawResult | Should -BeNullOrEmpty
        @($infoText | Where-Object { $_ -like 'Filtered from *' }) | Should -HaveCount 0
    }

    It 'preserves first-qualifying-row Timestamp sorting semantics when EventType filters out leading rows' {
        if (-not $script:HasStartThreadJob) {
            Set-ItResult -Skipped -Because 'This test substitutes completed PowerShell 7 worker results.'
            return
        }

        $fixturePath = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -Path $fixturePath -ItemType Directory

        # Case A: leading rejected row lacks Timestamp, first qualifying row has Timestamp -> sorts descending
        $chunkA0 = Join-Path $fixturePath 'chunk-a0.json'
        $chunkA1 = Join-Path $fixturePath 'chunk-a1.json'
        Set-Content -LiteralPath $chunkA0 -Value '{"Events":[{"Id":"noise","ActionType":"Noise"},{"Id":"old","ActionType":"ProcessCreated","Timestamp":"2026-01-01T00:10:00Z"}],"EventCount":2}' -Encoding UTF8
        Set-Content -LiteralPath $chunkA1 -Value '{"Events":[{"Id":"new","ActionType":"ProcessCreated","Timestamp":"2026-01-01T01:20:00Z"},{"Id":"mid","ActionType":"ProcessCreated","Timestamp":"2026-01-01T00:40:00Z"}],"EventCount":2}' -Encoding UTF8

        $script:FakeTimelineResults = @(
            [pscustomobject]@{ ChunkIndex = 0; Success = $true; FilePath = $chunkA0; EventCount = 2; FromDate = $script:FromDate; ToDate = $script:ToDate; ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 },
            [pscustomobject]@{ ChunkIndex = 1; Success = $true; FilePath = $chunkA1; EventCount = 2; FromDate = $script:FromDate; ToDate = $script:ToDate; ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 }
        )

        $sorted = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:DeviceId -FromDate $script:FromDate -ToDate $script:ToDate -OutputPath $fixturePath -EventType 'Process*' 6>$null)
        @($sorted | ForEach-Object { $_.Id }) | Should -Be @('new', 'mid', 'old')

        # Case B: leading rejected row has Timestamp, first qualifying row lacks Timestamp, and two later qualifying rows
        # have out-of-descending-order Timestamps -> preserves chunk/item order without sorting
        $chunkB0 = Join-Path $fixturePath 'chunk-b0.json'
        $chunkB1 = Join-Path $fixturePath 'chunk-b1.json'
        Set-Content -LiteralPath $chunkB0 -Value '{"Events":[{"Id":"noise","ActionType":"Noise","Timestamp":"2026-01-01T02:00:00Z"},{"Id":"first","ActionType":"ProcessCreated"}],"EventCount":2}' -Encoding UTF8
        Set-Content -LiteralPath $chunkB1 -Value '{"Events":[{"Id":"older","ActionType":"ProcessCreated","Timestamp":"2026-01-01T00:10:00Z"},{"Id":"newer","ActionType":"ProcessCreated","Timestamp":"2026-01-01T01:20:00Z"}],"EventCount":2}' -Encoding UTF8

        $script:FakeTimelineResults = @(
            [pscustomobject]@{ ChunkIndex = 0; Success = $true; FilePath = $chunkB0; EventCount = 2; FromDate = $script:FromDate; ToDate = $script:FromDate.AddHours(1); ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 },
            [pscustomobject]@{ ChunkIndex = 1; Success = $true; FilePath = $chunkB1; EventCount = 2; FromDate = $script:FromDate.AddHours(1); ToDate = $script:ToDate; ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 }
        )

        $unsorted = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:DeviceId -FromDate $script:FromDate -ToDate $script:ToDate -OutputPath $fixturePath -EventType 'Process*' 6>$null)
        @($unsorted | ForEach-Object { $_.Id }) | Should -Be @('first', 'older', 'newer')
    }

    It 'handles unreadable chunks under EventType filtering with and without AllowPartial' {
        if (-not $script:HasStartThreadJob) {
            Set-ItResult -Skipped -Because 'This test substitutes completed PowerShell 7 worker results.'
            return
        }

        $fixturePath = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -Path $fixturePath -ItemType Directory
        $chunk0 = Join-Path $fixturePath 'chunk-0.json'
        $chunk1 = Join-Path $fixturePath 'chunk-1.json'
        $chunk2 = Join-Path $fixturePath 'chunk-2.json'
        Set-Content -LiteralPath $chunk0 -Value '{"Events":[{"Id":"p1","ActionType":"ProcessCreated"},{"Id":"f1","ActionType":"FileCreated"}],"EventCount":2}' -Encoding UTF8
        Set-Content -LiteralPath $chunk1 -Value '{"Events":[{"Id":"bad"' -Encoding UTF8
        Set-Content -LiteralPath $chunk2 -Value '{"Events":[{"Id":"p2","ActionType":"ProcessTerminated"},{"Id":"r1","ActionType":"RegistryValueSet"}],"EventCount":2}' -Encoding UTF8

        $script:FakeTimelineResults = @(
            [pscustomobject]@{ ChunkIndex = 0; Success = $true; FilePath = $chunk0; EventCount = 2; FromDate = $script:FromDate; ToDate = $script:ToDate; ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 },
            [pscustomobject]@{ ChunkIndex = 1; Success = $true; FilePath = $chunk1; EventCount = 1; FromDate = $script:FromDate; ToDate = $script:ToDate; ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 },
            [pscustomobject]@{ ChunkIndex = 2; Success = $true; FilePath = $chunk2; EventCount = 2; FromDate = $script:FromDate; ToDate = $script:ToDate; ElapsedSeconds = 1; PagesRetrieved = 1; FileSizeKB = 1 }
        )

        $threeHourEnd = $script:FromDate.AddHours(3)
        {
            Get-XdrEndpointDeviceTimeline -DeviceId $script:DeviceId -FromDate $script:FromDate -ToDate $threeHourEnd -OutputPath $fixturePath -EventType 'Process*' 6>$null
        } | Should -Throw -ExpectedMessage '*could not be read*'

        $infoRecords = @()
        $partial = @(Get-XdrEndpointDeviceTimeline -DeviceId $script:DeviceId -FromDate $script:FromDate -ToDate $threeHourEnd -OutputPath $fixturePath -EventType 'Process*' -AllowPartial -WarningAction SilentlyContinue -InformationVariable infoRecords 6>$null)
        $infoText = @($infoRecords | ForEach-Object { $_.MessageData.ToString() })

        @($partial | ForEach-Object { $_.Id }) | Should -Be @('p1', 'p2')
        ($infoText -contains "Filtered from 4 to 2 events matching 'Process*'") | Should -BeTrue
    }
}
