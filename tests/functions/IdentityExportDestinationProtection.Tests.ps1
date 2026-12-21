Describe 'Identity export destination protection' {
    BeforeAll {
        function New-IdentityDestinationFixture {
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates only Pester TestDrive fixtures.')]
            [OutputType([hashtable])]
            [CmdletBinding()]
            param([string]$Root, [string]$State, [bool]$Replacement = $true, [string]$Destination = 'A')
            $root = Join-Path $Root ([guid]::NewGuid().ToString('N'))
            $null = New-Item $root -ItemType Directory
            $output = Join-Path $root 'identity.ndjson'
            $parts = "$output.parts"
            $null = New-Item $parts -ItemType Directory
            $old = "{`"id`":`"A`"}`n"; $new = "{`"id`":`"B`"}`n"; $changed = "{`"id`":`"C`"}`n"
            $from = ([datetime]'2026-01-01T00:00:00Z').ToUniversalTime(); $to = $from.AddHours(1)
            $partName = 'chunk_0000_{0:yyyyMMddTHHmmssfffZ}_{1:yyyyMMddTHHmmssfffZ}.ndjson' -f $from, $to
            $part = Join-Path $parts $partName
            [IO.File]::WriteAllText($part, $new)
            if ($Destination -ne 'Missing') { [IO.File]::WriteAllText($output, $(if ($Destination -eq 'A') { $old } else { $changed })) }
            $oldHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($old))).ToLowerInvariant()
            $newHash = (Get-FileHash $part).Hash.ToLowerInvariant()
            $ids = [ordered]@{ aad = '11111111-1111-1111-1111-111111111111'; upn = 'user@contoso.com' } | ConvertTo-Json -Compress
            $fingerprint = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($ids))).ToLowerInvariant()
            $manifest = [ordered]@{
                SchemaVersion = 2; State = $State; IdentityFingerprint = $fingerprint; IdentitySelector = 'Upn'
                FromDateUtc = $from.ToString('o'); ToDateUtc = $to.ToString('o'); ChunkHours = 12; PageSize = 1000
                PaginationStrategy = 'TimestampKeysetV4'; CanonicalizationVersion = 2; Ordering = 'NewestTimeWindowFirst;ApiTimestampDescending'
                ReplaceExisting = $Replacement; CreatedUtc = $from.ToString('o'); UpdatedUtc = $from.ToString('o'); Summary = $null
                Replacement = $(if ($Replacement) { @{ FileBytes = [Text.Encoding]::UTF8.GetByteCount($old); FileSha256 = $oldHash } } else { $null })
                Chunks = @(@{
                    Index = 0; FromDateUtc = $from.ToString('o'); ToDateUtc = $to.ToString('o'); DurationTicks = ($to - $from).Ticks
                    FileName = $partName; Status = 'Completed'; EventCount = 1; PageCount = 1; RetryCount = 0
                    RewindCount = 0; AttemptCount = 0; FileBytes = (Get-Item $part).Length; FileSha256 = $newHash
                    MissingTimestampCount = 0; BoundaryTimestampCount = 0; ElapsedSeconds = 0; Error = $null; DuplicateRepresentationCount = 0
                })
            }
            if ($State -eq 'Publishing') {
                [IO.File]::WriteAllText("$output.partial", $new)
                $manifest.Summary = @{
                    EventCount = 1; PageCount = 1; RetryCount = 0; ChunkRestartCount = 0; PaginationRewindCount = 0
                    FileBytes = (Get-Item $part).Length; FileSha256 = $newHash; MissingTimestampCount = 0; BoundaryTimestampCount = 0
                    DuplicateRepresentationCount = 0; MergeSeconds = 0; ElapsedSeconds = 0; PartsRetained = $true
                }
            }
            [IO.File]::WriteAllText("$output.manifest.json", ($manifest | ConvertTo-Json -Depth 20))
            @{ Output = $output; Part = $part; Old = $old; New = $new; Changed = $changed; Manifest = $manifest
                Arguments = @{ Upn = 'user@contoso.com'; FromDate = $from; ToDate = $to; Path = $output } }
        }
    }
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrIdentityHeaders { @{} } -ModuleName XDRInternals
        Mock Get-XdrIdentityUser { [pscustomobject]@{ ids = [pscustomobject]@{ aad = '11111111-1111-1111-1111-111111111111'; upn = 'user@contoso.com' } } } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new(); $script:headers = @{}
            $script:DestinationRealMerge = (Get-Command Merge-XdrTimelineNdjsonPart).ScriptBlock
        }
        Mock New-XdrIdentityTimelineExportWorker {
            return { throw 'Completed fixture must not be recollected' }
        } -ModuleName XDRInternals
    }
    It 'rejects hash-valid V3 empty data in <_> before touching the export' -ForEach @('Failed', 'Publishing', 'Complete') {
        $state = $_
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State Publishing -Destination Missing -Replacement $false
        $output = $fixture.Output
        $arguments = $fixture.Arguments
        $manifest = $fixture.Manifest
        $manifest.PaginationStrategy = 'TimestampKeysetV3'
        $manifest.State = $state
        [IO.File]::WriteAllText($fixture.Part, '')
        foreach ($record in @($manifest.Chunks[0], $manifest.Summary)) {
            $record.FileBytes = 0
            $record.FileSha256 = (Get-FileHash $fixture.Part).Hash
            $record.EventCount = 0
        }
        Remove-Item -LiteralPath "$output.partial"
        if ($state -eq 'Publishing') { [IO.File]::WriteAllText("$output.partial", '') }
        if ($state -eq 'Complete') { [IO.File]::WriteAllText($output, '') }
        $before = $manifest | ConvertTo-Json -Depth 20
        [IO.File]::WriteAllText("$output.manifest.json", $before)
        { Export-XdrIdentityUserTimeline @arguments } | Should -Throw '*does not match this request*'
        [IO.File]::ReadAllText("$output.manifest.json") | Should -BeExactly $before
        [IO.File]::ReadAllText($fixture.Part) | Should -BeExactly ''
        Test-Path $output | Should -Be ($state -eq 'Complete')
        Test-Path "$output.partial" | Should -Be ($state -eq 'Publishing')
    }

    It 'protects an existing <Suffix> <Kind> before collection (Force=<Forced>)' -ForEach @(
        foreach ($suffix in @('.partial', '.manifest.json.partial')) {
            foreach ($kind in @('file', 'link', 'dangling link')) {
                foreach ($forced in @($true, $false)) {
                    @{ Suffix = $suffix; Kind = $kind; Forced = $forced }
                }
            }
        }
    ) {
        $output = Join-Path $TestDrive "$([guid]::NewGuid()).ndjson"
        $sidecar = "$output$Suffix"
        $target = "$output.sentinel"
        if ($Kind -eq 'file') { [IO.File]::WriteAllText($sidecar, 'keep') }
        else {
            if ($Kind -eq 'link') { [IO.File]::WriteAllText($target, 'keep') }
            $null = New-Item -ItemType SymbolicLink -Path $sidecar -Target $target
        }
        $from = [datetime]'2026-01-01Z'
        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $from -ToDate $from.AddHours(1) -Path $output -Force:$Forced } |
            Should -Throw '*sidecar*'
        Should -Invoke New-XdrIdentityTimelineExportWorker -ModuleName XDRInternals -Times 0 -Exactly
        if ($Kind -ne 'file') { (Get-Item -LiteralPath $sidecar -Force).LinkType | Should -Be 'SymbolicLink' }
        if ($Kind -eq 'dangling link') { Test-Path $target | Should -BeFalse }
        else { [IO.File]::ReadAllText($sidecar) | Should -BeExactly 'keep' }
        Test-Path "$output.manifest.json" | Should -BeFalse
        Test-Path "$output.parts" | Should -BeFalse
        Test-Path $output | Should -BeFalse
    }

    It 'refuses <Kind> during Publishing before modifying recovery files (Force=<Forced>)' -ForEach @(
        foreach ($kind in @('wrong hash', 'linked partial', 'manifest temporary')) {
            foreach ($forced in @($true, $false)) { @{ Kind = $kind; Forced = $forced } }
        }
    ) {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State Publishing
        $arguments = $fixture.Arguments
        $output = $fixture.Output
        $before = [IO.File]::ReadAllText("$output.manifest.json")
        switch ($Kind) {
            'wrong hash' { [IO.File]::WriteAllText("$output.partial", $fixture.Changed) }
            'linked partial' {
                [IO.File]::Move("$output.partial", "$output.sentinel")
                $null = New-Item -ItemType SymbolicLink -Path "$output.partial" -Target "$output.sentinel"
            }
            'manifest temporary' { [IO.File]::WriteAllText("$output.manifest.json.partial", 'keep') }
        }
        { Export-XdrIdentityUserTimeline @arguments -Force:$Forced } | Should -Throw '*sidecar*'
        [IO.File]::ReadAllText("$output.manifest.json") | Should -BeExactly $before
        [IO.File]::ReadAllText($fixture.Part) | Should -BeExactly $fixture.New
        [IO.File]::ReadAllText($output) | Should -BeExactly $fixture.Old
        if ($Kind -eq 'linked partial') { (Get-Item "$output.partial").LinkType | Should -Be 'SymbolicLink' }
        if ($Kind -eq 'manifest temporary') { [IO.File]::ReadAllText("$output.manifest.json.partial") | Should -BeExactly 'keep' }
        if ($Kind -eq 'wrong hash') { [IO.File]::ReadAllText("$output.partial") | Should -BeExactly $fixture.Changed }
    }

    It 'refuses an unowned parts directory before changing any files (Force=<Forced>)' -ForEach @(
        @{ Forced = $false }; @{ Forced = $true }
    ) {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State Failed -Replacement $false -Destination Missing
        $output = $fixture.Output
        Remove-Item -LiteralPath "$output.manifest.json"
        $sentinel = Join-Path "$output.parts" 'unrelated.txt'
        [IO.File]::WriteAllText($sentinel, 'keep')
        [IO.File]::WriteAllText("$output.partial", 'pending')
        $arguments = $fixture.Arguments
        { Export-XdrIdentityUserTimeline @arguments -Force:$Forced } | Should -Throw '*parts directory*'
        Should -Invoke New-XdrIdentityTimelineExportWorker -ModuleName XDRInternals -Times 0 -Exactly
        [IO.File]::ReadAllText($sentinel) | Should -BeExactly 'keep'
        [IO.File]::ReadAllText($fixture.Part) | Should -BeExactly $fixture.New
        [IO.File]::ReadAllText("$output.partial") | Should -BeExactly 'pending'
        Test-Path "$output.manifest.json" | Should -BeFalse
        Test-Path $output | Should -BeFalse
    }

    It 'protects unrelated files alongside manifest parts in <State> (Force=<Forced>)' -ForEach @(
        @{ State = 'Failed'; Forced = $true }
        @{ State = 'Publishing'; Forced = $false }
        @{ State = 'Failed'; Forced = $false }
    ) {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State $State
        $sentinel = Join-Path "$($fixture.Output).parts" 'unrelated.txt'
        [IO.File]::WriteAllText($sentinel, 'keep')
        $before = [IO.File]::ReadAllText("$($fixture.Output).manifest.json")
        $arguments = $fixture.Arguments
        { Export-XdrIdentityUserTimeline @arguments -Force:$Forced } | Should -Throw '*parts directory*'
        [IO.File]::ReadAllText($sentinel) | Should -BeExactly 'keep'
        [IO.File]::ReadAllText($fixture.Part) | Should -BeExactly $fixture.New
        [IO.File]::ReadAllText($fixture.Output) | Should -BeExactly $fixture.Old
        [IO.File]::ReadAllText("$($fixture.Output).manifest.json") | Should -BeExactly $before
    }

    It 'leaves a directory created after a completed export alone' {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State Publishing
        $arguments = $fixture.Arguments
        $null = Export-XdrIdentityUserTimeline @arguments
        $null = New-Item "$($fixture.Output).parts" -ItemType Directory
        [IO.File]::WriteAllText($fixture.Part, 'new owner')
        { Export-XdrIdentityUserTimeline @arguments } | Should -Throw '*parts directory*'
        [IO.File]::ReadAllText($fixture.Part) | Should -BeExactly 'new owner'
        [IO.File]::ReadAllText($fixture.Output) | Should -BeExactly $fixture.New
    }

    It 'preserves files added during publication and reports retained parts' {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State Failed
        Mock Merge-XdrTimelineNdjsonPart {
            param($Part, $DestinationPath)
            InModuleScope XDRInternals -Parameters @{ Part = $Part; DestinationPath = $DestinationPath } {
                $result = & $script:DestinationRealMerge -Part $Part -DestinationPath $DestinationPath
                [IO.File]::WriteAllText((Join-Path (Split-Path $Part[0].FilePath) 'new.txt'), 'keep')
                $result
            }
        } -ModuleName XDRInternals
        $arguments = $fixture.Arguments
        $result = Export-XdrIdentityUserTimeline @arguments
        $result.TemporaryPartsRetained | Should -BeTrue
        [IO.File]::ReadAllText((Join-Path "$($fixture.Output).parts" 'new.txt')) | Should -BeExactly 'keep'
        [IO.File]::ReadAllText($fixture.Output) | Should -BeExactly $fixture.New
    }

    It 'preserves <Kind> destination on <State> resume without Force' -ForEach @(
        foreach ($state in @('InProgress', 'Failed', 'Publishing')) {
            foreach ($kind in @('newly appeared', 'same-size changed replacement', 'legacy replacement without fingerprint')) {
                @{ State = $state; Kind = $kind }
            }
        }
    ) {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State $State -Replacement ($Kind -ne 'newly appeared') -Destination C
        if ($Kind -eq 'legacy replacement without fingerprint') {
            $fixture.Manifest.Replacement = $null
            [IO.File]::WriteAllText("$($fixture.Output).manifest.json", ($fixture.Manifest | ConvertTo-Json -Depth 20))
        }
        $beforeManifest = [IO.File]::ReadAllText("$($fixture.Output).manifest.json")
        $arguments = $fixture.Arguments
        { Export-XdrIdentityUserTimeline @arguments } | Should -Throw '*destination*'
        [IO.File]::ReadAllText($fixture.Output) | Should -BeExactly $fixture.Changed
        [IO.File]::ReadAllText($fixture.Part) | Should -BeExactly $fixture.New
        [IO.File]::ReadAllText("$($fixture.Output).manifest.json") | Should -BeExactly $beforeManifest
        if ($State -eq 'Publishing') { [IO.File]::ReadAllText("$($fixture.Output).partial") | Should -BeExactly $fixture.New }
    }
    It 'resumes a valid authorized replacement in <State> without recollection' -ForEach @(
        @{ State = 'InProgress' }; @{ State = 'Failed' }; @{ State = 'Publishing' }
    ) {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State $State
        $arguments = $fixture.Arguments
        $result = Export-XdrIdentityUserTimeline @arguments
        $result.ResumedChunks | Should -Be 1
        [IO.File]::ReadAllText($fixture.Output) | Should -BeExactly $fixture.New
        (Get-Content "$($fixture.Output).manifest.json" -Raw | ConvertFrom-Json).State | Should -Be 'Complete'
    }
    It 'rejects a Publishing partial whose new hash no longer matches the completed part' {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State Publishing
        $partial = "$($fixture.Output).partial"
        [IO.File]::WriteAllText($partial, $fixture.Changed)
        $fixture.Manifest.Summary.FileSha256 = (Get-FileHash -LiteralPath $partial).Hash.ToLowerInvariant()
        [IO.File]::WriteAllText("$($fixture.Output).manifest.json", ($fixture.Manifest | ConvertTo-Json -Depth 20))
        $arguments = $fixture.Arguments

        { Export-XdrIdentityUserTimeline @arguments } | Should -Throw '*sidecar*'
        [IO.File]::ReadAllText($fixture.Output) | Should -BeExactly $fixture.Old
        [IO.File]::ReadAllText($fixture.Part) | Should -BeExactly $fixture.New
        [IO.File]::ReadAllText($partial) | Should -BeExactly $fixture.Changed
    }

    It 'rejects a false summary event count in <State>' -ForEach @(
        @{ State = 'Publishing' }
        @{ State = 'Complete' }
    ) {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State Publishing
        if ($State -eq 'Complete') {
            [IO.File]::Move("$($fixture.Output).partial", $fixture.Output, $true)
        }
        $fixture.Manifest.State = $State
        $fixture.Manifest.Summary.EventCount = 99
        [IO.File]::WriteAllText("$($fixture.Output).manifest.json", ($fixture.Manifest | ConvertTo-Json -Depth 20))
        $arguments = $fixture.Arguments

        { Export-XdrIdentityUserTimeline @arguments } | Should -Throw '*summary does not match*'
        [IO.File]::ReadAllText($fixture.Part) | Should -BeExactly $fixture.New
    }

    It 'preserves an altered completed part during <State> validation (Force=<Forced>)' -ForEach @(
        @{ State = 'Publishing'; Forced = $false }
        @{ State = 'Publishing'; Forced = $true }
        @{ State = 'Failed'; Forced = $true }
    ) {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State $State
        [IO.File]::WriteAllText($fixture.Part, $fixture.Changed)
        $arguments = $fixture.Arguments

        { Export-XdrIdentityUserTimeline @arguments -Force:$Forced } | Should -Throw '*parts directory*'
        [IO.File]::ReadAllText($fixture.Part) | Should -BeExactly $fixture.Changed
        [IO.File]::ReadAllText($fixture.Output) | Should -BeExactly $fixture.Old
    }

    It 'validates the publication partial after authorizing the destination in <State>' -ForEach @(
        @{ State = 'Publishing' }
        @{ State = 'InProgress' }
    ) {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State $State
        Mock Assert-XdrTimelinePublicationDestination { $true } -ModuleName XDRInternals
        Mock Assert-XdrTimelinePublicationDestination {
            [IO.File]::WriteAllText("$OutputPath.partial", "{`"id`":`"C`"}`n")
            return $true
        } -ModuleName XDRInternals -ParameterFilter { $Manifest.State -eq 'Publishing' }

        $arguments = $fixture.Arguments
        { Export-XdrIdentityUserTimeline @arguments } | Should -Throw '*before publication*'
        [IO.File]::ReadAllText($fixture.Output) | Should -BeExactly $fixture.Old
        [IO.File]::ReadAllText($fixture.Part) | Should -BeExactly $fixture.New
        [IO.File]::ReadAllText("$($fixture.Output).partial") | Should -BeExactly $fixture.Changed
        ([IO.File]::ReadAllText("$($fixture.Output).manifest.json") | ConvertFrom-Json).State | Should -BeExactly 'Publishing'
    }

    It 'preserves verified parts when the normal publication fails its post-move check' {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State InProgress
        Mock Test-XdrTimelineMergedNdjsonFile { $true } -ModuleName XDRInternals
        $publishedPath = $fixture.Output
        Mock Test-XdrTimelineMergedNdjsonFile {
            [IO.File]::WriteAllText($FilePath, "{`"id`":`"C`"}`n")
            return $false
        } -ModuleName XDRInternals -ParameterFilter { $FilePath -eq $publishedPath }

        $arguments = $fixture.Arguments
        { Export-XdrIdentityUserTimeline @arguments } | Should -Throw '*failed validation after publication*'
        [IO.File]::ReadAllText($fixture.Part) | Should -BeExactly $fixture.New
        ([IO.File]::ReadAllText("$publishedPath.manifest.json") | ConvertFrom-Json).State | Should -BeExactly 'Publishing'
        Should -Invoke Test-XdrTimelineMergedNdjsonFile -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $FilePath -eq $publishedPath
        }
    }

    It 'rejects a FIFO sidecar without opening it' -Skip:$IsWindows {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State Publishing
        $path = "$($fixture.Output).partial"
        [IO.File]::Delete($path)
        & mkfifo $path
        $LASTEXITCODE | Should -Be 0
        try {
            $arguments = $fixture.Arguments
            { Export-XdrIdentityUserTimeline @arguments } | Should -Throw '*non-file sidecar*'
            [IO.File]::ReadAllText($fixture.Part) | Should -BeExactly $fixture.New
        } finally {
            [IO.File]::Delete($path)
        }
    }

    It 'rechecks the destination after validating a Publishing partial' {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State Publishing
        Mock Test-XdrTimelineMergedNdjsonFile {
            (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash -eq $Summary.FileSha256
        } -ModuleName XDRInternals
        Mock Test-XdrTimelineMergedNdjsonFile {
            [IO.File]::WriteAllText(($FilePath -replace '\.partial$', ''), "{`"id`":`"C`"}`n")
            return $true
        } -ModuleName XDRInternals -ParameterFilter { $FilePath -like '*.partial' }
        $arguments = $fixture.Arguments
        { Export-XdrIdentityUserTimeline @arguments } | Should -Throw '*destination*'
        [IO.File]::ReadAllText($fixture.Output) | Should -BeExactly $fixture.Changed
        [IO.File]::ReadAllText($fixture.Part) | Should -BeExactly $fixture.New
        [IO.File]::ReadAllText("$($fixture.Output).partial") | Should -BeExactly $fixture.New
    }
    It 'does not overwrite a destination that appeared during a fresh export' {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State Failed -Replacement $false -Destination Missing
        Remove-Item -LiteralPath "$($fixture.Output).manifest.json"
        Remove-Item -LiteralPath $fixture.Part
        Remove-Item -LiteralPath "$($fixture.Output).parts"
        Mock New-XdrIdentityTimelineExportWorker {
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$statusMap
                $part = Join-Path $sharedParameters.PartsPath $chunk.FileName
                [IO.File]::WriteAllText($part, "{`"id`":`"B`"}`n")
                [pscustomobject]@{ Success = $true; ChunkIndex = $chunk.Index; EventCount = 1; PageCount = 1; RetryCount = 0; RewindCount = 0; FileBytes = (Get-Item $part).Length; FileSha256 = (Get-FileHash $part).Hash.ToLowerInvariant(); MissingTimestampCount = 0; BoundaryTimestampCount = 0; DuplicateRepresentationCount = 0; ElapsedSeconds = 0 }
            }
        } -ModuleName XDRInternals
        Mock Merge-XdrTimelineNdjsonPart {
            param($Part, $DestinationPath)
            InModuleScope XDRInternals -Parameters @{ Part = $Part; DestinationPath = $DestinationPath } {
                $result = & $script:DestinationRealMerge -Part $Part -DestinationPath $DestinationPath
                [IO.File]::WriteAllText(($DestinationPath -replace '\.partial$', ''), "{`"id`":`"C`"}`n")
                $result
            }
        } -ModuleName XDRInternals
        $arguments = $fixture.Arguments
        { Export-XdrIdentityUserTimeline @arguments } | Should -Throw '*destination*'
        [IO.File]::ReadAllText($fixture.Output) | Should -BeExactly $fixture.Changed
        Test-Path "$($fixture.Output).parts" | Should -BeTrue
        Test-Path "$($fixture.Output).partial" | Should -BeTrue
    }
    It 'records authorization during Force over <_> and resumes only new parts after a failed replacement' -ForEach @('Failed', 'Publishing') {
        $fixture = New-IdentityDestinationFixture -Root $TestDrive -State $_
        if ($_ -eq 'Publishing') {
            $fixture.Manifest.PaginationStrategy = 'TimestampKeysetV3'
            [IO.File]::WriteAllText("$($fixture.Output).manifest.json", ($fixture.Manifest | ConvertTo-Json -Depth 20))
        }
        $arguments = $fixture.Arguments
        $arguments.ToDate = $arguments.FromDate.AddDays(1)
        $oldHash = (Get-FileHash $fixture.Output).Hash.ToLowerInvariant()
        Mock New-XdrIdentityTimelineExportWorker {
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$statusMap
                if ($chunk.Index -eq 1) {
                    return [pscustomobject]@{ Success = $false; ChunkIndex = 1; EventCount = 0; PageCount = 0; RetryCount = 0; RewindCount = 0; DuplicateRepresentationCount = 0; ElapsedSeconds = 0; Error = 'synthetic interruption'; FailureClass = 'PermanentHttp' }
                }
                $part = Join-Path $sharedParameters.PartsPath $chunk.FileName
                [IO.File]::WriteAllText($part, "{`"id`":`"B`"}`n")
                [pscustomobject]@{ Success = $true; ChunkIndex = $chunk.Index; EventCount = 1; PageCount = 1; RetryCount = 0; RewindCount = 0; FileBytes = (Get-Item $part).Length; FileSha256 = (Get-FileHash $part).Hash.ToLowerInvariant(); MissingTimestampCount = 0; BoundaryTimestampCount = 0; DuplicateRepresentationCount = 0; ElapsedSeconds = 0 }
            }
        } -ModuleName XDRInternals
        { Export-XdrIdentityUserTimeline @arguments -Force } | Should -Throw '*preserved for resume*'
        [IO.File]::ReadAllText($fixture.Output) | Should -BeExactly $fixture.Old
        $manifest = Get-Content "$($fixture.Output).manifest.json" -Raw | ConvertFrom-Json
        $manifest.PaginationStrategy | Should -Be 'TimestampKeysetV4'
        Test-Path "$($fixture.Output).partial" | Should -BeFalse
        Test-Path "$($fixture.Output).manifest.json.partial" | Should -BeFalse
        $manifest.ReplaceExisting | Should -BeTrue
        $manifest.Replacement.FileSha256 | Should -Be $oldHash
        $manifest.Replacement.FileBytes | Should -Be 11
        @($manifest.Chunks | Where-Object Status -eq 'Completed') | Should -HaveCount 1
        Mock New-XdrIdentityTimelineExportWorker {
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$statusMap
                if ($chunk.Index -eq 0) { throw 'Completed replacement part was recollected' }
                $part = Join-Path $sharedParameters.PartsPath $chunk.FileName
                [IO.File]::WriteAllText($part, "{`"id`":`"B`"}`n")
                [pscustomobject]@{ Success = $true; ChunkIndex = $chunk.Index; EventCount = 1; PageCount = 1; RetryCount = 0; RewindCount = 0; FileBytes = (Get-Item $part).Length; FileSha256 = (Get-FileHash $part).Hash.ToLowerInvariant(); MissingTimestampCount = 0; BoundaryTimestampCount = 0; DuplicateRepresentationCount = 0; ElapsedSeconds = 0 }
            }
        } -ModuleName XDRInternals
        $summary = Export-XdrIdentityUserTimeline @arguments
        $summary.ResumedChunks | Should -Be 1
        $summary.TotalEvents | Should -Be 2
        [IO.File]::ReadAllText($fixture.Output) | Should -BeExactly ($fixture.New + $fixture.New)
    }

}
