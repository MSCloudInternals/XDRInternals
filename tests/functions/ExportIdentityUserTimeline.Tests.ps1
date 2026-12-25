BeforeAll {
    . (Join-Path $PSScriptRoot '..\helpers\Xdr.TimelineTestHelpers.ps1')
}

Describe 'Export-XdrIdentityUserTimeline' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrIdentityHeaders { @{} } -ModuleName XDRInternals
        Mock Get-XdrIdentityUser {
            [PSCustomObject]@{
                displayName = 'Timeline User'
                ids = [PSCustomObject]@{
                    aad = '11111111-1111-1111-1111-111111111111'
                    upn = 'user@contoso.com'
                }
            }
        } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
        }
        $script:FromDate = [datetime]'2026-01-01T00:00:00Z'
        $script:ToDate = [datetime]'2026-01-05T01:00:00Z'
    }

    It 'keeps the public parameter surface intentionally small' {
        $command = Get-Command Export-XdrIdentityUserTimeline
        $publicParameters = @($command.Parameters.Keys | Where-Object {
                $_ -notin [System.Management.Automation.PSCmdlet]::CommonParameters -and
                $_ -notin [System.Management.Automation.PSCmdlet]::OptionalCommonParameters
            })

        $publicParameters | Sort-Object | Should -Be @('AadId', 'Force', 'FromDate', 'Path', 'RadiusUserId', 'Sid', 'ToDate', 'Upn')
    }

    It 'rejects invalid ranges and non-NDJSON output paths before collection' {
        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:ToDate -ToDate $script:FromDate -Path (Join-Path $TestDrive 'reversed.ndjson') } |
            Should -Throw -ExpectedMessage '*FromDate must be before ToDate*'
        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:FromDate.AddDays(181) -Path (Join-Path $TestDrive 'too-long.ndjson') } |
            Should -Throw -ExpectedMessage '*cannot exceed 180 days*'
        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:FromDate.AddHours(1) -Path (Join-Path $TestDrive 'wrong.json') } |
            Should -Throw -ExpectedMessage '*.ndjson extension*'
        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:FromDate.AddHours(1) -Path 'Env:identity.ndjson' } |
            Should -Throw -ExpectedMessage '*must use the FileSystem provider*'
    }

    It 'uses exclusive API bounds to implement a logical half-open interval' {
        $server = Open-XdrTimelineLoopbackServer -Handler {
            return @{
                StatusCode = 200
                Body       = '{"count":1,"data":[{"EventId":"lower","Timestamp":"2026-01-01T00:00:00Z","Id":"raw"}],"errors":{}}'
            }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $worker = New-XdrIdentityTimelineExportWorker
                $chunk = [PSCustomObject]@{
                    Index = 0; FromDate = [datetime]'2026-01-01T00:00:00Z'
                    ToDate = [datetime]'2026-01-01T01:00:00Z'; FileName = 'bounds.ndjson'
                }
                $shared = @{
                    PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'user@contoso.com' }
                    CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 30
                }
                & $worker $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $requestBody = ($server.Requests.ToArray()[0].Body | ConvertFrom-Json)

            $result.Success | Should -BeTrue -Because $result.Error
            $result.EventCount | Should -Be 1
            $requestBody.filters.Timeframe.between[0] | Should -Be 1767225599
            $requestBody.filters.Timeframe.between[1] | Should -Be 1767229200
            (Get-Content -LiteralPath $result.FilePath -Raw | ConvertFrom-Json).Id | Should -Be 'raw'
            if (-not $IsWindows) {
                $mode = [System.IO.File]::GetUnixFileMode($result.FilePath)
                ($mode -band [System.IO.UnixFileMode]::GroupRead) | Should -Be ([System.IO.UnixFileMode]::None)
                ($mode -band [System.IO.UnixFileMode]::OtherRead) | Should -Be ([System.IO.UnixFileMode]::None)
            }
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'fails closed on <Scenario>' -ForEach @(
        @{ Scenario = 'nonempty service errors'; Body = '{"count":0,"data":[],"errors":{"backend":"partial"}}'; Message = '*service errors*' }
        @{ Scenario = 'duplicate envelope keys'; Body = '{"errors":{"message":"partial"},"count":0,"data":[],"errors":{}}'; Message = '*duplicate envelope property*' }
    ) {
        $server = Open-XdrTimelineLoopbackServer -State @{ Body = $Body } -Handler {
            param($req, $st)
            [void]$req
            return @{ StatusCode = 200; Body = $st.Body }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'errors.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeFalse
            $result.FailureClass | Should -Be 'PartialResponse'
            $result.Error | Should -BeLike $Message
            Test-Path -LiteralPath (Join-Path $TestDrive 'errors.ndjson') | Should -BeFalse
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'fails closed for <Scenario>' -ForEach @(
        @{ Scenario = 'count mismatch'; Reported = 2; Rows = 1; Expected = '*count=2*data contained 1*' }
        @{ Scenario = 'oversized response'; Reported = 1001; Rows = 1001; Expected = '*1001 events*page size of 1000*' }
    ) {
        $server = Open-XdrTimelineLoopbackServer -State @{ Reported = $Reported; Rows = $Rows } -Handler {
            param($req, $st)
            [void]$req
            $events = @(1..$st.Rows | ForEach-Object { @{ EventId = $_; Timestamp = '2026-01-01T12:00:00Z' } })
            return @{ StatusCode = 200; Body = (@{ count = $st.Reported; data = $events; errors = @{} } | ConvertTo-Json -Depth 10 -Compress) }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'count.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeFalse
            $result.FailureClass | Should -Be 'PartialResponse'
            $result.Error | Should -BeLike $Expected
            $result.EventCount | Should -Be 0
            Test-Path -LiteralPath $result.FilePath | Should -BeFalse
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'fails closed when a required response field is absent' -ForEach @('count', 'data', 'errors') {
        $server = Open-XdrTimelineLoopbackServer -State @{ MissingField = $_ } -Handler {
            param($req, $st)
            [void]$req
            $resp = [ordered]@{ count = 0; data = @(); errors = @{} }
            $resp.Remove($st.MissingField)
            return @{ StatusCode = 200; Body = ($resp | ConvertTo-Json -Depth 10 -Compress) }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'missing-field.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeFalse
            $result.FailureClass | Should -Be 'PartialResponse'
            $result.Error | Should -BeLike "*without '$_'*"
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'rejects ascending events' {
        $server = Open-XdrTimelineLoopbackServer -Handler {
            return @{
                StatusCode = 200
                Body       = '{"count":2,"data":[{"EventId":"a","Timestamp":"2026-01-01T01:00:00Z"},{"EventId":"b","Timestamp":"2026-01-01T02:00:00Z"}],"errors":{}}'
            }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'invalid.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeFalse
            $result.Error | Should -BeLike '*descending timestamp order*'
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'retains a reused EventId when its timestamp differs' {
        $server = Open-XdrTimelineLoopbackServer -Handler {
            return @{
                StatusCode = 200
                Body       = '{"count":2,"data":[{"EventId":"repeat","Timestamp":"2026-01-01T02:00:00Z"},{"EventId":"repeat","Timestamp":"2026-01-01T01:00:00Z"}],"errors":{}}'
            }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'reused-id.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeTrue -Because $result.Error
            $result.EventCount | Should -Be 2
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'suppresses only request-volatile duplicate representations and retains the first raw object' {
        $server = Open-XdrTimelineLoopbackServer -Handler {
            return @{
                StatusCode = 200
                Body       = '{"count":2,"data":[{"EventId":"same","Timestamp":"2026-01-01T00:20:00Z","Id":"first","RowNumber":1,"Description":"first description","Title":"Stable"},{"EventId":"same","Timestamp":"2026-01-01T00:20:00Z","Id":"second","RowNumber":9,"Description":"second description","Title":"Stable"}],"errors":{}}'
            }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; FileName = 'duplicate-representation.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $eventItem = Get-Content -LiteralPath $result.FilePath -Raw | ConvertFrom-Json

            $result.Success | Should -BeTrue -Because $result.Error
            $result.EventCount | Should -Be 1
            $result.DuplicateRepresentationCount | Should -Be 1
            $eventItem.Id | Should -Be 'first'
            $eventItem.Description | Should -Be 'first description'
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'checks previously observed timestamp ties with <Scenario>' -ForEach @(
        @{ Scenario = 'complete replay'; Replay = @('40a', '40b', '30'); Complete = $true }
        @{ Scenario = 'rotated replay'; Replay = @('40a', '40c', '30'); Complete = $false }
        @{ Scenario = 'empty replay'; Replay = @(); Complete = $false }
    ) {
        $caseRoot = (New-Item -Path (Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))) -ItemType Directory).FullName
        $server = Open-XdrTimelineLoopbackServer -State @{ Replay = $Replay } -Handler {
            param($req, $st)
            $request = $req.Body | ConvertFrom-Json
            $to = [long]$request.filters.Timeframe.between[1]
            $pages = @{
                '1767229200' = @('50', '40a', '40b')
                '1767228001' = $st.Replay
                '1767227401' = @('30')
            }
            $events = @($pages["$to"] | ForEach-Object {
                $minute = ([string]$_ -replace '[abc]$')
                @{ EventId = $_; Timestamp = "2026-01-01T00:$minute`:00Z" }
            })
            return @{ StatusCode = 200; Body = (@{ count = $events.Count; data = $events; errors = @{} } | ConvertTo-Json -Depth 10 -Compress) }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $caseRoot; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; FileName = 'keyset.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 3; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            if (-not $Complete) {
                $result.Success | Should -BeFalse
                $result.FailureClass | Should -Be 'PartialResponse'
                $result.Error | Should -BeLike '*replay lost rows already observed*'
                Test-Path -LiteralPath $result.FilePath | Should -BeFalse
                Test-Path -LiteralPath "$($result.FilePath).partial" | Should -BeFalse
                return
            }
            $ids = @(Get-Content -LiteralPath $result.FilePath | ForEach-Object { ($_ | ConvertFrom-Json).EventId })
            $reqs = @($server.Requests.ToArray() | ForEach-Object { $_.Body | ConvertFrom-Json })

            $result.Success | Should -BeTrue -Because $result.Error
            $result.RewindCount | Should -Be 2
            $ids | Should -Be @('50', '40a', '40b', '30')
            $reqs | Should -HaveCount 3
            foreach ($r in $reqs) { $r.skip | Should -Be 0 }
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'fails rather than dropping an unpageable timestamp' {
        $server = Open-XdrTimelineLoopbackServer -Handler {
            return @{
                StatusCode = 200
                Body       = '{"count":2,"data":[{"EventId":"first-a","Timestamp":"2026-01-01T00:20:00Z"},{"EventId":"first-b","Timestamp":"2026-01-01T00:20:00Z"}],"errors":{}}'
            }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; FileName = 'unpageable.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 2; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeFalse
            $result.FailureClass | Should -Be 'UnpageableBoundary'
            $result.Error | Should -BeLike '*cannot prove completeness*one API timestamp second filled*'
            Test-Path -LiteralPath (Join-Path $TestDrive 'unpageable.ndjson') | Should -BeFalse
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'withholds the complete oldest API second when fractional timestamps share it' {
        $server = Open-XdrTimelineLoopbackServer -Handler {
            param($req)
            $to = [long](($req.Body | ConvertFrom-Json).filters.Timeframe.between[1])
            $events = if ($to -eq 1767229200) {
                @(
                    @{ EventId = 'newer'; Timestamp = '2026-01-01T00:50:00Z' },
                    @{ EventId = 'fraction-a'; Timestamp = '2026-01-01T00:40:00.900Z' },
                    @{ EventId = 'fraction-b'; Timestamp = '2026-01-01T00:40:00.100Z' }
                )
            } else {
                @(
                    @{ EventId = 'fraction-a'; Timestamp = '2026-01-01T00:40:00.900Z' },
                    @{ EventId = 'fraction-b'; Timestamp = '2026-01-01T00:40:00.100Z' }
                )
            }
            return @{ StatusCode = 200; Body = (@{ count = $events.Count; data = $events; errors = @{} } | ConvertTo-Json -Depth 10 -Compress) }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; FileName = 'fractional-keyset.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 3; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $ids = @(Get-Content -LiteralPath $result.FilePath | ForEach-Object { ($_ | ConvertFrom-Json).EventId })
            $result.Success | Should -BeTrue -Because $result.Error
            $result.RewindCount | Should -Be 1
            $ids | Should -Be @('newer', 'fraction-a', 'fraction-b')
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'publishes newest-first validated parts and records the identity fingerprint' {
        Mock New-XdrIdentityTimelineExportWorker {
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$statusMap
                $filePath = Join-Path $sharedParameters.PartsPath ([string]$chunk.FileName)
                $line = [string]::Format('{{"chunk":{0}}}{1}', [int]$chunk.Index, "`n")
                [System.IO.File]::WriteAllText($filePath, $line, [System.Text.UTF8Encoding]::new($false))
                [PSCustomObject]@{
                    Success = $true; ChunkIndex = [int]$chunk.Index; EventCount = 1L; PageCount = 1
                    RetryCount = 0; RewindCount = 0; FileBytes = (Get-Item $filePath).Length
                    FileSha256 = (Get-FileHash $filePath).Hash.ToLowerInvariant(); MissingTimestampCount = 0L
                    BoundaryTimestampCount = 0L; ElapsedSeconds = 0.01; Error = $null; FailureClass = $null
                }
            }
        } -ModuleName XDRInternals
        $outputPath = Join-Path $TestDrive 'identity.ndjson'

        Push-Location -LiteralPath $TestDrive
        try {
            $result = Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:ToDate -Path './identity.ndjson'
        } finally {
            Pop-Location
        }
        $result.OutputPath | Should -BeExactly $outputPath
        $manifest = Get-Content -LiteralPath "$outputPath.manifest.json" -Raw | ConvertFrom-Json
        $chunks = @(Get-Content -LiteralPath $outputPath | ForEach-Object { ($_ | ConvertFrom-Json).chunk })

        $result.TotalChunks | Should -Be 9
        $result.TotalEvents | Should -Be 9
        $chunks | Should -Be @(0, 1, 2, 3, 4, 5, 6, 7, 8)
        $manifest.IdentityFingerprint | Should -Match '^[0-9a-f]{64}$'
        $manifest.State | Should -Be 'Complete'
        $manifest.ChunkHours | Should -Be 12
        $manifest.PaginationStrategy | Should -Be 'TimestampKeysetV4'
        $result.FileSha256 | Should -Be (Get-FileHash -LiteralPath $outputPath).Hash.ToLowerInvariant()
    }

    It 'preserves an existing final file when a forced replacement fails' {
        Mock New-XdrIdentityTimelineExportWorker {
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$sharedParameters
                [void]$statusMap
                [PSCustomObject]@{
                    Success = $false; ChunkIndex = [int]$chunk.Index; EventCount = 0L; PageCount = 0
                    RetryCount = 0; RewindCount = 0; FileBytes = 0L; FileSha256 = $null
                    MissingTimestampCount = 0L; BoundaryTimestampCount = 0L; ElapsedSeconds = 0.01
                    Error = 'simulated permanent failure'; FailureClass = 'PermanentHttp'
                }
            }
        } -ModuleName XDRInternals
        $outputPath = Join-Path $TestDrive 'existing.ndjson'
        [System.IO.File]::WriteAllText($outputPath, "old`n", [System.Text.UTF8Encoding]::new($false))

        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:ToDate -Path $outputPath -Force } |
            Should -Throw -ExpectedMessage '*preserved for resume*'

        [System.IO.File]::ReadAllText($outputPath) | Should -Be "old`n"
        Test-Path -LiteralPath "$outputPath.parts" | Should -BeTrue
    }

    It 'resolves the selected identity exactly once' {
        Mock New-XdrIdentityTimelineExportWorker {
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$statusMap
                $filePath = Join-Path $sharedParameters.PartsPath ([string]$chunk.FileName)
                [System.IO.File]::WriteAllText($filePath, "{}`n", [System.Text.UTF8Encoding]::new($false))
                [PSCustomObject]@{
                    Success = $true; ChunkIndex = [int]$chunk.Index; EventCount = 1L; PageCount = 1
                    RetryCount = 0; RewindCount = 0; FileBytes = (Get-Item $filePath).Length
                    FileSha256 = (Get-FileHash $filePath).Hash.ToLowerInvariant(); MissingTimestampCount = 0L
                    BoundaryTimestampCount = 0L; ElapsedSeconds = 0.01; Error = $null; FailureClass = $null
                }
            }
        } -ModuleName XDRInternals
        $outputPath = Join-Path $TestDrive 'resolved-once.ndjson'

        $null = Export-XdrIdentityUserTimeline -AadId '11111111-1111-1111-1111-111111111111' `
            -FromDate $script:FromDate -ToDate $script:FromDate.AddHours(1) -Path $outputPath

        Should -Invoke Get-XdrIdentityUser -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $AadId -eq '11111111-1111-1111-1111-111111111111'
        }
    }

    It 'rounds subsecond logical bounds outward for the exclusive API' {
        $server = Open-XdrTimelineLoopbackServer -Handler {
            return @{ StatusCode = 200; Body = '{"count":1,"data":[{"EventId":"inside","Timestamp":"2026-01-01T00:00:01Z"}],"errors":{}}' }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{
                    Index = 0; FromDate = [datetime]'2026-01-01T00:00:00.250Z'
                    ToDate = [datetime]'2026-01-01T01:00:00.100Z'; FileName = 'subsecond.ndjson'
                }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $body = $server.Requests.ToArray()[0].Body | ConvertFrom-Json
            $result.Success | Should -BeTrue -Because $result.Error
            $body.filters.Timeframe.between[0] | Should -Be 1767225600
            $body.filters.Timeframe.between[1] | Should -Be 1767229201
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'retries transient transport failures but fails authentication without retrying' {
        $server = Open-XdrTimelineLoopbackServer -State @{ Mode = 'transport'; Calls = 0 } -Handler {
            param($req, $st)
            [void]$req
            $st.Calls++
            if ($st.Mode -eq 'transport') {
                if ($st.Calls -eq 1) { return @{ AbortConnection = $true } }
                return @{ StatusCode = 200; Body = '{"count":0,"data":[],"errors":{}}' }
            }
            return @{ StatusCode = 401; Body = '{"error":"unauthorized"}' }
        }
        try {
            $retried = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                Mock Wait-XdrTimelineDelay {}
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'retry.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 2; RequestTimeoutSeconds = 30 }
                $r = & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
                Should -Invoke Wait-XdrTimelineDelay -Times 1 -Exactly
                return $r
            }
            $retried.Success | Should -BeTrue -Because $retried.Error
            $retried.RetryCount | Should -Be 1

            $server.State.Mode = 'auth'
            $denied = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'authentication.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 2; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $denied.Success | Should -BeFalse
            $denied.FailureClass | Should -Be 'Authentication'
            $denied.RetryCount | Should -Be 0
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'honors Retry-After when retrying a throttled request' {
        $server = Open-XdrTimelineLoopbackServer -State @{ Calls = 0 } -Handler {
            param($req, $st)
            [void]$req
            $st.Calls++
            if ($st.Calls -eq 1) {
                return @{ StatusCode = 429; Body = '{"error":"throttled"}'; Headers = @{ 'Retry-After' = '7' } }
            }
            return @{ StatusCode = 200; Body = '{"count":0,"data":[],"errors":{}}' }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                Mock Wait-XdrTimelineDelay {}
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'throttle.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 2; RequestTimeoutSeconds = 30 }
                $r = & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
                Should -Invoke Wait-XdrTimelineDelay -Times 1 -Exactly -ParameterFilter { $Seconds -eq 7 }
                return $r
            }
            $result.Success | Should -BeTrue -Because $result.Error
            $result.RetryCount | Should -Be 1
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'retries a server failure but does not retry a permanent HTTP failure' {
        $server = Open-XdrTimelineLoopbackServer -State @{ Mode = '503'; Calls = 0 } -Handler {
            param($req, $st)
            [void]$req
            $st.Calls++
            if ($st.Mode -eq '503') {
                if ($st.Calls -eq 1) { return @{ StatusCode = 503; Body = '{"error":"unavailable"}' } }
                return @{ StatusCode = 200; Body = '{"count":0,"data":[],"errors":{}}' }
            }
            return @{ StatusCode = 400; Body = '{"error":"bad request"}' }
        }
        try {
            $retried = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                Mock Get-Random { 0 }
                Mock Wait-XdrTimelineDelay {}
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'server.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 2; RequestTimeoutSeconds = 30 }
                $r = & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
                Should -Invoke Wait-XdrTimelineDelay -Times 1 -Exactly -ParameterFilter { $Seconds -eq 1 }
                return $r
            }
            $retried.Success | Should -BeTrue -Because $retried.Error
            $retried.RetryCount | Should -Be 1

            $server.State.Mode = '400'
            $permanent = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'permanent.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 2; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $permanent.Success | Should -BeFalse
            $permanent.FailureClass | Should -Be 'PermanentHttp'
            $permanent.RetryCount | Should -Be 0
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'discards an interval when service errors follow an earlier valid page' {
        $server = Open-XdrTimelineLoopbackServer -State @{ Calls = 0 } -Handler {
            param($req, $st)
            [void]$req
            $st.Calls++
            if ($st.Calls -eq 1) {
                return @{
                    StatusCode = 200
                    Body       = '{"count":2,"data":[{"EventId":"newer","Timestamp":"2026-01-01T00:50:00Z"},{"EventId":"boundary","Timestamp":"2026-01-01T00:40:00Z"}],"errors":{}}'
                }
            }
            return @{ StatusCode = 200; Body = '{"count":0,"data":[],"errors":{"backend":"partial"}}' }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; FileName = 'late-errors.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 2; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeFalse
            $result.FailureClass | Should -Be 'PartialResponse'
            $result.PageCount | Should -Be 1
            Test-Path -LiteralPath (Join-Path $TestDrive 'late-errors.ndjson') | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $TestDrive 'late-errors.ndjson.partial') | Should -BeFalse
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'rejects an out-of-range timestamp' {
        $server = Open-XdrTimelineLoopbackServer -Handler {
            return @{ StatusCode = 200; Body = '{"count":1,"data":[{"EventId":"outside","Timestamp":"2026-01-02T00:00:00Z"}],"errors":{}}' }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'outside.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeFalse
            $result.FailureClass | Should -Be 'Protocol'
            $result.Error | Should -BeLike '*outside*interval*'
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'rejects an ordering reversal on a continuation page' {
        $server = Open-XdrTimelineLoopbackServer -State @{ Calls = 0 } -Handler {
            param($req, $st)
            [void]$req
            $st.Calls++
            if ($st.Calls -eq 1) {
                return @{
                    StatusCode = 200
                    Body       = '{"count":2,"data":[{"EventId":"newer","Timestamp":"2026-01-01T00:50:00Z"},{"EventId":"boundary","Timestamp":"2026-01-01T00:40:00Z"}],"errors":{}}'
                }
            }
            return @{
                StatusCode = 200
                Body       = '{"count":2,"data":[{"EventId":"older","Timestamp":"2026-01-01T00:30:00.100Z"},{"EventId":"reversed","Timestamp":"2026-01-01T00:30:00.900Z"}],"errors":{}}'
            }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; FileName = 'page-order.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 2; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeFalse
            $result.FailureClass | Should -Be 'Protocol'
            $result.Error | Should -BeLike '*descending timestamp order*'
            $server.State.Calls | Should -Be 2
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'fails closed on a missing timestamp' {
        $server = Open-XdrTimelineLoopbackServer -Handler {
            return @{ StatusCode = 200; Body = '{"count":1,"data":[{"EventId":"missing"}],"errors":{}}' }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'missing.ndjson' }
                $shared = @{ PartsPath = $TestRoot; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeFalse
            $result.MissingTimestampCount | Should -Be 1
            Test-Path -LiteralPath (Join-Path $TestDrive 'missing.ndjson') | Should -BeFalse
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'rejects incompatible resumable state' {
        Mock New-XdrIdentityTimelineExportWorker {
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$sharedParameters
                [void]$statusMap
                [PSCustomObject]@{
                    Success = $false; ChunkIndex = [int]$chunk.Index; EventCount = 0L; PageCount = 0
                    RetryCount = 0; RewindCount = 0; FileBytes = 0L; FileSha256 = $null
                    MissingTimestampCount = 0L; BoundaryTimestampCount = 0L; ElapsedSeconds = 0.01
                    Error = 'stop after manifest creation'; FailureClass = 'PermanentHttp'
                }
            }
        } -ModuleName XDRInternals
        $outputPath = Join-Path $TestDrive 'incompatible.ndjson'
        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:ToDate -Path $outputPath } | Should -Throw

        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate.AddSeconds(1) -ToDate $script:ToDate -Path $outputPath } |
            Should -Throw -ExpectedMessage '*does not match this request*'

        $manifestPath = "$outputPath.manifest.json"
        $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -AsHashtable
        $firstPart = Join-Path "$outputPath.parts" $manifest.Chunks[0].FileName
        [IO.File]::WriteAllText($firstPart, '{}')
        $manifest.Chunks[0].Status = 'Completed'
        $manifest.Chunks[0].FileBytes = 2
        Mock Get-FileHash { throw 'Resume checked a part before validating compatibility' } -ModuleName XDRInternals
        $manifest.PaginationStrategy = 'TimestampKeysetV2'
        $legacyManifest = $manifest | ConvertTo-Json -Depth 20
        [IO.File]::WriteAllText($manifestPath, $legacyManifest)
        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:ToDate -Path $outputPath } |
            Should -Throw -ExpectedMessage '*does not match this request*'
        [IO.File]::ReadAllText($manifestPath) | Should -BeExactly $legacyManifest

        $manifest.PaginationStrategy = 'TimestampKeysetV4'
        $manifest.Chunks[-1].FileName = 'different-part.ndjson'
        $invalidManifest = $manifest | ConvertTo-Json -Depth 20
        [IO.File]::WriteAllText($manifestPath, $invalidManifest)
        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:ToDate -Path $outputPath } |
            Should -Throw -ExpectedMessage '*does not match the requested chunk plan*'
        Should -Invoke Get-FileHash -ModuleName XDRInternals -Times 0 -Exactly
        [IO.File]::ReadAllText($firstPart) | Should -BeExactly '{}'
        [IO.File]::ReadAllText($manifestPath) | Should -BeExactly $invalidManifest

        $exporterAst = (Get-Command Export-XdrIdentityUserTimeline).ScriptBlock.Ast
        $filenameChecks = $exporterAst.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
                $node.Static -and $node.Member.Value -eq 'Equals' -and
                $node.Arguments.Count -eq 3 -and $node.Arguments[0].Extent.Text -eq '$manifestChunk.FileName' -and
                $node.Arguments[1].Extent.Text -eq '$plannedChunk.FileName'
        }, $true)
        $filenameChecks | Should -HaveCount 1
        $filenameChecks[0].Arguments[2].Extent.Text | Should -Be '[StringComparison]::Ordinal'
    }

    It 're-downloads missing completed parts and resumes only validated parts while failing closed on corrupted parts' {
        $script:ResumePhase = 1
        Mock New-XdrIdentityTimelineExportWorker {
            if ($script:ResumePhase -eq 1) {
                return {
                    param($chunk, $sharedParameters, $statusMap)
                    [void]$statusMap
                    if ([int]$chunk.Index -eq 1) {
                        return [PSCustomObject]@{
                            Success = $false; ChunkIndex = 1; EventCount = 0L; PageCount = 0; RetryCount = 0
                            RewindCount = 0; FileBytes = 0L; FileSha256 = $null; MissingTimestampCount = 0L
                            BoundaryTimestampCount = 0L; ElapsedSeconds = 0.01; Error = 'simulated interruption'; FailureClass = 'PermanentHttp'
                        }
                    }
                    $filePath = Join-Path $sharedParameters.PartsPath ([string]$chunk.FileName)
                    [System.IO.File]::WriteAllText($filePath, "{`"chunk`":$([int]$chunk.Index)}`n", [System.Text.UTF8Encoding]::new($false))
                    return [PSCustomObject]@{
                        Success = $true; ChunkIndex = [int]$chunk.Index; EventCount = 1L; PageCount = 1; RetryCount = 0
                        RewindCount = 0; FileBytes = (Get-Item $filePath).Length; FileSha256 = (Get-FileHash $filePath).Hash.ToLowerInvariant()
                        MissingTimestampCount = 0L; BoundaryTimestampCount = 0L; ElapsedSeconds = 0.01; Error = $null; FailureClass = $null
                    }
                }
            }
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$statusMap
                $filePath = Join-Path $sharedParameters.PartsPath ([string]$chunk.FileName)
                [System.IO.File]::WriteAllText($filePath, "{`"chunk`":$([int]$chunk.Index)}`n", [System.Text.UTF8Encoding]::new($false))
                [PSCustomObject]@{
                    Success = $true; ChunkIndex = [int]$chunk.Index; EventCount = 1L; PageCount = 1; RetryCount = 0
                    RewindCount = 0; FileBytes = (Get-Item $filePath).Length; FileSha256 = (Get-FileHash $filePath).Hash.ToLowerInvariant()
                    MissingTimestampCount = 0L; BoundaryTimestampCount = 0L; ElapsedSeconds = 0.01; Error = $null; FailureClass = $null
                }
            }
        } -ModuleName XDRInternals
        $outputPath = Join-Path $TestDrive 'resume-corrupt.ndjson'

        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:ToDate -Path $outputPath } | Should -Throw
        $manifest = Get-Content -LiteralPath "$outputPath.manifest.json" -Raw | ConvertFrom-Json
        $corruptPart = Join-Path "$outputPath.parts" ([string]$manifest.Chunks[0].FileName)
        [System.IO.File]::AppendAllText($corruptPart, "corrupt`n", [System.Text.UTF8Encoding]::new($false))

        $script:ResumePhase = 2
        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:ToDate -Path $outputPath } |
            Should -Throw -ExpectedMessage '*Cannot verify ownership of parts directory*'
        Test-Path -LiteralPath $corruptPart | Should -BeTrue

        Remove-Item -LiteralPath $corruptPart -Force
        $result = Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:ToDate -Path $outputPath

        $result.ResumedChunks | Should -BeGreaterThan 0
        $result.ResumedChunks | Should -BeLessThan $result.TotalChunks
        $result.TotalChunks | Should -Be 9
        $result.TotalEvents | Should -Be 9
        Test-Path -LiteralPath "$outputPath.parts" | Should -BeFalse
    }

    It 'stops scheduling after authentication failure and resumes completed parts after reconnect' {
        $script:AuthenticationPhase = 1
        Mock New-XdrIdentityTimelineExportWorker {
            if ($script:AuthenticationPhase -eq 1) {
                return {
                    param($chunk, $sharedParameters, $statusMap)
                    [void]$statusMap
                    if ([int]$chunk.Index -eq 0) {
                        return [PSCustomObject]@{
                            Success = $false; ChunkIndex = 0; EventCount = 0L; PageCount = 0; RetryCount = 0
                            RewindCount = 0; FileBytes = 0L; FileSha256 = $null; MissingTimestampCount = 0L
                            BoundaryTimestampCount = 0L; DuplicateRepresentationCount = 0L; ElapsedSeconds = 0.01
                            Error = 'simulated authentication interruption'; FailureClass = 'Authentication'
                        }
                    }
                    $filePath = Join-Path $sharedParameters.PartsPath ([string]$chunk.FileName)
                    [System.IO.File]::WriteAllText($filePath, "{`"chunk`":$([int]$chunk.Index)}`n", [System.Text.UTF8Encoding]::new($false))
                    return [PSCustomObject]@{
                        Success = $true; ChunkIndex = [int]$chunk.Index; EventCount = 1L; PageCount = 1; RetryCount = 0
                        RewindCount = 0; FileBytes = (Get-Item $filePath).Length; FileSha256 = (Get-FileHash $filePath).Hash.ToLowerInvariant()
                        MissingTimestampCount = 0L; BoundaryTimestampCount = 0L; DuplicateRepresentationCount = 0L
                        ElapsedSeconds = 0.01; Error = $null; FailureClass = $null
                    }
                }
            }
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$statusMap
                $filePath = Join-Path $sharedParameters.PartsPath ([string]$chunk.FileName)
                [System.IO.File]::WriteAllText($filePath, "{`"chunk`":$([int]$chunk.Index)}`n", [System.Text.UTF8Encoding]::new($false))
                [PSCustomObject]@{
                    Success = $true; ChunkIndex = [int]$chunk.Index; EventCount = 1L; PageCount = 1; RetryCount = 0
                    RewindCount = 0; FileBytes = (Get-Item $filePath).Length; FileSha256 = (Get-FileHash $filePath).Hash.ToLowerInvariant()
                    MissingTimestampCount = 0L; BoundaryTimestampCount = 0L; DuplicateRepresentationCount = 0L
                    ElapsedSeconds = 0.01; Error = $null; FailureClass = $null
                }
            }
        } -ModuleName XDRInternals
        $outputPath = Join-Path $TestDrive 'authentication-resume.ndjson'

        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:ToDate -Path $outputPath } |
            Should -Throw -ExpectedMessage '*preserved for resume*'

        $interruptedManifest = Get-Content -LiteralPath "$outputPath.manifest.json" -Raw | ConvertFrom-Json
        @($interruptedManifest.Chunks | Where-Object Status -eq 'Completed').Count | Should -BeGreaterThan 0
        @($interruptedManifest.Chunks | Where-Object Status -eq 'Pending').Count | Should -BeGreaterThan 0
        Test-Path -LiteralPath "$outputPath.parts" | Should -BeTrue

        $script:AuthenticationPhase = 2
        $result = Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:ToDate -Path $outputPath

        $result.ResumedChunks | Should -BeGreaterThan 0
        $result.TotalChunks | Should -Be 9
        $result.TotalEvents | Should -Be 9
        (Get-Content -LiteralPath "$outputPath.manifest.json" -Raw | ConvertFrom-Json).State | Should -Be 'Complete'
    }

    It 'completes a manifest left in Publishing after validating the partial output' {
        Mock New-XdrIdentityTimelineExportWorker {
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$statusMap
                $filePath = Join-Path $sharedParameters.PartsPath ([string]$chunk.FileName)
                [System.IO.File]::WriteAllText($filePath, "{`"recovered`":true}`n", [System.Text.UTF8Encoding]::new($false))
                [PSCustomObject]@{
                    Success = $true; ChunkIndex = [int]$chunk.Index; EventCount = 1L; PageCount = 1; RetryCount = 0
                    RewindCount = 0; FileBytes = (Get-Item $filePath).Length; FileSha256 = (Get-FileHash $filePath).Hash.ToLowerInvariant()
                    MissingTimestampCount = 0L; BoundaryTimestampCount = 0L; ElapsedSeconds = 0.01; Error = $null; FailureClass = $null
                }
            }
        } -ModuleName XDRInternals
        $outputPath = Join-Path $TestDrive 'publishing.ndjson'
        $null = Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:FromDate.AddHours(1) -Path $outputPath
        $manifestPath = "$outputPath.manifest.json"
        $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -AsHashtable
        $manifest.State = 'Publishing'
        $manifest.Summary.PartsRetained = $true
        [System.IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 20), [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::Move($outputPath, "$outputPath.partial")

        $result = Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:FromDate.AddHours(1) -Path $outputPath

        $result.TotalEvents | Should -Be 1
        (Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json).State | Should -Be 'Complete'
        (Get-FileHash -LiteralPath $outputPath).Hash.ToLowerInvariant() | Should -Be $result.FileSha256
    }

    It 'refuses a completed final file whose hash no longer matches its manifest' {
        Mock New-XdrIdentityTimelineExportWorker {
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$statusMap
                $filePath = Join-Path $sharedParameters.PartsPath ([string]$chunk.FileName)
                [System.IO.File]::WriteAllText($filePath, "{`"valid`":true}`n", [System.Text.UTF8Encoding]::new($false))
                [PSCustomObject]@{
                    Success = $true; ChunkIndex = [int]$chunk.Index; EventCount = 1L; PageCount = 1; RetryCount = 0
                    RewindCount = 0; FileBytes = (Get-Item $filePath).Length; FileSha256 = (Get-FileHash $filePath).Hash.ToLowerInvariant()
                    MissingTimestampCount = 0L; BoundaryTimestampCount = 0L; ElapsedSeconds = 0.01; Error = $null; FailureClass = $null
                }
            }
        } -ModuleName XDRInternals
        $outputPath = Join-Path $TestDrive 'invalid-final.ndjson'
        $null = Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:FromDate.AddHours(1) -Path $outputPath
        [System.IO.File]::WriteAllText($outputPath, "changed but same?`n", [System.Text.UTF8Encoding]::new($false))

        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:FromDate.AddHours(1) -Path $outputPath } |
            Should -Throw -ExpectedMessage '*failed validation*'
    }

    It 'preserves completed parts when available disk space is insufficient' {
        Mock New-XdrIdentityTimelineExportWorker {
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$statusMap
                $filePath = Join-Path $sharedParameters.PartsPath ([string]$chunk.FileName)
                [System.IO.File]::WriteAllText($filePath, "{}`n", [System.Text.UTF8Encoding]::new($false))
                [PSCustomObject]@{
                    Success = $true; ChunkIndex = [int]$chunk.Index; EventCount = 1L; PageCount = 1; RetryCount = 0
                    RewindCount = 0; FileBytes = ([long]::MaxValue / 2); FileSha256 = (Get-FileHash $filePath).Hash.ToLowerInvariant()
                    MissingTimestampCount = 0L; BoundaryTimestampCount = 0L; ElapsedSeconds = 0.01; Error = $null; FailureClass = $null
                }
            }
        } -ModuleName XDRInternals
        $outputPath = Join-Path $TestDrive 'no-space.ndjson'

        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:FromDate.AddHours(1) -Path $outputPath } |
            Should -Throw -ExpectedMessage '*requires at least*free*'

        Test-Path -LiteralPath $outputPath | Should -BeFalse
        Test-Path -LiteralPath "$outputPath.parts" | Should -BeTrue
    }

    It 'checks free space on the destination mount before merging' -Skip:(-not $IsLinux -or -not [IO.Directory]::Exists('/dev/shm')) {
        $folder = Join-Path '/dev/shm' ('xdr-identity-test-' + [guid]::NewGuid().ToString('N'))
        try {
            $null = [IO.Directory]::CreateDirectory($folder)
            $destinationFree = [IO.DriveInfo]::new($folder).AvailableFreeSpace
            $rootFree = [IO.DriveInfo]::new('/').AvailableFreeSpace
            if ([math]::Abs($destinationFree - $rootFree) -lt 128MB) {
                Set-ItResult -Skipped -Because 'The destination and root have similar available capacity.'
                return
            }

            Mock New-XdrIdentityTimelineExportWorker {
                {
                    param($chunk, $sharedParameters, $statusMap)
                    [void]$statusMap
                    $destinationFree = [IO.DriveInfo]::new($sharedParameters.PartsPath).AvailableFreeSpace
                    $rootFree = [IO.DriveInfo]::new('/').AvailableFreeSpace
                    $minimum = [long](($destinationFree + $rootFree) / 2)
                    $claimed = [long][math]::Min($minimum - 64MB, $minimum / 1.05)
                    [PSCustomObject]@{
                        Success = $true; ChunkIndex = [int]$chunk.Index; EventCount = 0L; PageCount = 1
                        RetryCount = 0; RewindCount = 0; FileBytes = $claimed; FileSha256 = ('0' * 64)
                        MissingTimestampCount = 0L; BoundaryTimestampCount = 0L
                        DuplicateRepresentationCount = 0L; ElapsedSeconds = 0.01
                    }
                }
            } -ModuleName XDRInternals
            Mock Merge-XdrTimelineNdjsonPart { throw 'destination capacity accepted' } -ModuleName XDRInternals
            $expected = if ($destinationFree -gt $rootFree) { '*destination capacity accepted*' } else { '*requires at least*GiB free*' }

            $outputPath = Join-Path $folder 'mount.ndjson'
            { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:FromDate.AddHours(1) -Path $outputPath } |
                Should -Throw -ExpectedMessage $expected
        }
        finally {
            if ([IO.Directory]::Exists($folder)) { [IO.Directory]::Delete($folder, $true) }
        }
    }

    It 'cancels sibling in-flight workers promptly when any chunk hits HTTP 401' {
        $server = Open-XdrTimelineLoopbackServer -State @{ Calls = 0 } -Handler {
            param($req, $st)
            [void]$req
            $call = ++$st.Calls
            if ($call -eq 1) {
                return @{ StatusCode = 401; Body = '{"error":"unauthorized"}' }
            }
            return @{ StatusCode = 200; Body = '{"count":0,"data":[],"errors":{}}'; DelayMilliseconds = 15000 }
        }
        try {
            $baseUrl = $server.BaseUrl
            Mock New-XdrTimelineHttpClient {
                New-XdrTestLoopbackHttpClient -TargetBaseUrl $baseUrl -CookieData $CookieData
            } -ModuleName XDRInternals

            $outputPath = Join-Path $TestDrive 'cancel-on-401.ndjson'
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $script:FromDate -ToDate $script:FromDate.AddDays(2) -Path $outputPath } |
                Should -Throw -ExpectedMessage '*authentication failed*'
            $sw.Stop()
            $sw.Elapsed.TotalSeconds | Should -BeLessThan 8
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'distinguishes differently cased timestamp properties when hashing timeline events' {
        $server = Open-XdrTimelineLoopbackServer -Handler {
            return @{ StatusCode = 200; Body = '{"count":2,"data":[{"EventId":"x","Timestamp":"2026-01-01T00:00:01Z","timestamp":"first"},{"EventId":"x","Timestamp":"2026-01-01T00:00:01Z","timestamp":"second"}],"errors":{}}' }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ Root = $TestDrive; BaseUrl = $server.BaseUrl } {
                $chunk = [pscustomobject]@{ Index = 0; FromDate = [datetime]'2026-01-01T00:00:00Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; FileName = 'case.ndjson' }
                $shared = @{ PartsPath = $Root; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'fixture' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 10 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeTrue -Because $result.Error
            $result.EventCount | Should -Be 2
            $result.DuplicateRepresentationCount | Should -Be 0
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'rejects a verified chunk whose bytes changed after collection' {
        InModuleScope XDRInternals -Parameters @{ Root = $TestDrive } {
            $partFile = Join-Path $Root 'tampered.ndjson'
            $content = '{"EventId":"a","Timestamp":"2026-01-01T00:00:01Z"}' + "`n"
            [System.IO.File]::WriteAllText($partFile, $content, [System.Text.UTF8Encoding]::new($false))
            $goodHash = (Get-FileHash -LiteralPath $partFile -Algorithm SHA256).Hash.ToLowerInvariant()

            $verified = Read-XdrTimelineVerifiedChunk -FilePath $partFile -ExpectedSha256 $goodHash -ExpectedEventCount 1
            $verified.EventCount | Should -Be 1
            $verified.Events[0].EventId | Should -Be 'a'

            # Corrupt byte without changing length.
            $tampered = '{"EventId":"b","Timestamp":"2026-01-01T00:00:01Z"}' + "`n"
            [System.IO.File]::WriteAllText($partFile, $tampered, [System.Text.UTF8Encoding]::new($false))
            { Read-XdrTimelineVerifiedChunk -FilePath $partFile -ExpectedSha256 $goodHash -ExpectedEventCount 1 } |
                Should -Throw -ExpectedMessage '*SHA-256 integrity verification*'
        }
    }

    It 'produces exact ordinal canonical JSON including duplicate keys, single-key, empty, and nested values' {
        InModuleScope XDRInternals {
            $json = '{"z":1,"A":2,"a":{"d":4,"b":[{},{"only":true}]},"a":{"c":3},"B":"x"}'
            $doc = [System.Text.Json.JsonDocument]::Parse($json)
            try {
                $ms = [System.IO.MemoryStream]::new()
                try {
                    $opts = [System.Text.Json.JsonWriterOptions]::new()
                    $opts.Indented = $false
                    $opts.Encoder = [System.Text.Encodings.Web.JavaScriptEncoder]::UnsafeRelaxedJsonEscaping
                    $writer = [System.Text.Json.Utf8JsonWriter]::new($ms, $opts)
                    try {
                        Write-XdrTimelineCanonicalJsonElement -Element $doc.RootElement -Writer $writer
                        $writer.Flush()
                    } finally {
                        $writer.Dispose()
                    }
                    $canonical = [System.Text.Encoding]::UTF8.GetString($ms.ToArray())
                    $canonical | Should -BeExactly '{"A":2,"B":"x","a":{"b":[{},{"only":true}],"d":4},"a":{"c":3},"z":1}'
                    $expectedHash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($ms.ToArray()))
                    Get-XdrTimelineCanonicalJsonHash -Element $doc.RootElement -BufferStream $ms | Should -BeExactly $expectedHash
                } finally {
                    $ms.Dispose()
                }
            } finally {
                $doc.Dispose()
            }
        }
    }

    It 'reports OwnershipCollision and preserves a pre-existing <TargetKind> file for identity chunks' -ForEach @(
        @{ TargetKind = 'partial'; Suffix = '.partial' }
        @{ TargetKind = 'final'; Suffix = '' }
    ) {
        $server = Open-XdrTimelineLoopbackServer -Handler {
            return @{
                StatusCode = 200
                Body       = '{"count":1,"data":[{"EventId":"e1","Timestamp":"2026-01-01T00:00:01Z"}],"errors":{}}'
            }
        }
        try {
            $name = "collision-$TargetKind.ndjson"
            $targetPath = Join-Path $TestDrive "$name$Suffix"
            [System.IO.File]::WriteAllText($targetPath, 'foreign', [System.Text.UTF8Encoding]::new($false))
            $result = InModuleScope XDRInternals -Parameters @{ Root = $TestDrive; BaseUrl = $server.BaseUrl; Name = $name } {
                $chunk = [pscustomobject]@{ Index = 0; FromDate = [datetime]'2026-01-01T00:00:00Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; FileName = $Name }
                $shared = @{ PartsPath = $Root; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'fixture' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 10 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeFalse
            $result.FailureClass | Should -Be 'OwnershipCollision'
            [System.IO.File]::ReadAllText($targetPath) | Should -BeExactly 'foreign'
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'fails closed without deleting a tampered completed part on resume' {
        $from = ([datetime]'2026-01-01T00:00:00Z').ToUniversalTime()
        $to = $from.AddHours(1)
        $outputPath = Join-Path $TestDrive 'tampered-resume.ndjson'
        $partsPath = "$outputPath.parts"
        $null = New-Item -Path $partsPath -ItemType Directory
        $partName = 'chunk_0000_{0:yyyyMMddTHHmmssfffZ}_{1:yyyyMMddTHHmmssfffZ}.ndjson' -f $from, $to
        $partFile = Join-Path $partsPath $partName
        [System.IO.File]::WriteAllText($partFile, "{`"EventId`":`"tampered`"}`n", [System.Text.UTF8Encoding]::new($false))
        $ids = [ordered]@{ aad = '11111111-1111-1111-1111-111111111111'; upn = 'user@contoso.com' } | ConvertTo-Json -Compress
        $fingerprint = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($ids))).ToLowerInvariant()
        $manifest = [ordered]@{
            SchemaVersion           = 2
            CanonicalizationVersion = 2
            State                   = 'Failed'
            IdentityFingerprint     = $fingerprint
            IdentitySelector        = 'Upn'
            FromDateUtc             = $from.ToString('o')
            ToDateUtc               = $to.ToString('o')
            ChunkHours              = 12
            PageSize                = 1000
            PaginationStrategy      = 'TimestampKeysetV4'
            Ordering                = 'NewestTimeWindowFirst;ApiTimestampDescending'
            ReplaceExisting         = $false
            Replacement             = $null
            CreatedUtc              = $from.ToString('o')
            UpdatedUtc              = $from.ToString('o')
            Summary                 = $null
            Chunks                  = @(@{
                Index                        = 0
                FromDateUtc                  = $from.ToString('o')
                ToDateUtc                    = $to.ToString('o')
                DurationTicks                = ($to - $from).Ticks
                FileName                     = $partName
                Status                       = 'Completed'
                EventCount                   = 1L
                PageCount                    = 1
                RetryCount                   = 0
                RewindCount                  = 0
                AttemptCount                 = 0
                FileBytes                    = (Get-Item -LiteralPath $partFile).Length
                FileSha256                   = ('0' * 64)
                MissingTimestampCount        = 0L
                BoundaryTimestampCount       = 0L
                ElapsedSeconds               = 0.0
                Error                        = $null
                DuplicateRepresentationCount = 0L
            })
        }
        [System.IO.File]::WriteAllText("$outputPath.manifest.json", ($manifest | ConvertTo-Json -Depth 20), [System.Text.UTF8Encoding]::new($false))

        { Export-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate $from -ToDate $to -Path $outputPath } |
            Should -Throw -ExpectedMessage '*Cannot verify ownership of parts directory*'
        Test-Path -LiteralPath $partFile | Should -BeTrue
        [System.IO.File]::ReadAllText($partFile) | Should -BeExactly "{`"EventId`":`"tampered`"}`n"
    }

    It 'sanitizes unsafe display names and removes empty parent temp directories' -ForEach @(
        @{ DisplayName = '..'; ExpectedChild = 'user' }
        @{ DisplayName = ('a' * 120); ExpectedChild = ('a' * 80) }
    ) {
        $server = Open-XdrTimelineLoopbackServer -Handler {
            return @{ StatusCode = 200; Body = '{"count":0,"data":[],"errors":{}}' }
        }
        try {
            $script:capturedDisplayName = $DisplayName
            Mock Get-XdrIdentityUser {
                [PSCustomObject]@{
                    displayName = $script:capturedDisplayName
                    ids         = [PSCustomObject]@{ aad = '11111111-1111-1111-1111-111111111111'; upn = 'user@contoso.com' }
                }
            } -ModuleName XDRInternals
            Mock Get-XdrPortalBaseUrl { $server.BaseUrl } -ModuleName XDRInternals
            $tempRoot = Join-Path $TestDrive ("id-temp-" + [guid]::NewGuid().ToString('N'))
            $null = New-Item -Path $tempRoot -ItemType Directory
            $null = Get-XdrIdentityUserTimeline -Upn 'user@contoso.com' -FromDate ([datetime]'2026-01-01T00:00:00Z') -ToDate ([datetime]'2026-01-01T01:00:00Z') -TempPath $tempRoot
            @(Get-ChildItem -LiteralPath $tempRoot -Force).Count | Should -Be 0
            Test-Path -LiteralPath (Join-Path $tempRoot $ExpectedChild) | Should -BeFalse
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }
}
