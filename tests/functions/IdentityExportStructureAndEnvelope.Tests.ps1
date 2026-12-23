BeforeAll {
    . (Join-Path $PSScriptRoot '..\helpers\Xdr.TimelineTestHelpers.ps1')
}

Describe 'Identity export structure and envelope regressions' {
    BeforeEach {
        $caseRoot = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item $caseRoot -ItemType Directory
    }

    It 'checks the raw timeline envelope for <Case>' -ForEach @(
        @{ Case = 'null count'; Json = '{"count":null,"data":[],"errors":{}}' }
        @{ Case = 'boolean count'; Json = '{"count":false,"data":[],"errors":{}}' }
        @{ Case = 'fractional count'; Json = '{"count":0.1,"data":[],"errors":{}}' }
        @{ Case = 'string count'; Json = '{"count":"0","data":[],"errors":{}}' }
        @{ Case = 'null errors'; Json = '{"count":0,"data":[],"errors":null}' }
        @{ Case = 'boolean errors'; Json = '{"count":0,"data":[],"errors":true}' }
        @{ Case = 'numeric errors'; Json = '{"count":0,"data":[],"errors":1}' }
        @{ Case = 'null data'; Json = '{"count":0,"data":null,"errors":{}}' }
        @{ Case = 'scalar row'; Json = '{"count":1,"data":{"Timestamp":"2026-01-01T00:00:01Z"},"errors":{}}' }
        @{ Case = 'Count masks mismatch'; Json = '{"count":0,"data":[{"Timestamp":"2026-01-01T00:00:01Z","Count":0}],"errors":{}}' }
        @{ Case = 'valid singleton with Count'; Json = '{"count":1,"data":[{"Timestamp":"2026-01-01T00:00:01Z","Count":1000}],"errors":{}}'; Valid = $true }
        @{ Case = 'offsetless UTC'; Json = '{"count":1,"data":[{"Timestamp":"2026-01-01T00:00:01"}],"errors":{}}'; Valid = $true }
    ) {
        $server = Open-XdrTimelineLoopbackServer -State @{ Json = $Json } -Handler {
            param($req, $st)
            [void]$req
            return @{ StatusCode = 200; Body = $st.Json }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ Root = $caseRoot; BaseUrl = $server.BaseUrl } {
                $chunk = [pscustomobject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T00:01:00Z'; FileName = 'raw.ndjson' }
                $shared = @{ PartsPath = $Root; BaseUrl = $BaseUrl; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            if ($Valid) {
                $result.Success | Should -BeTrue -Because $result.Error
                $result.EventCount | Should -Be 1
                [IO.File]::ReadAllText($result.FilePath) | Should -Match '"Timestamp":"2026-01-01T00:00:01Z"'
            } else {
                $result.Success | Should -BeFalse
                $result.FailureClass | Should -Be 'PartialResponse'
                Test-Path -LiteralPath $result.FilePath | Should -BeFalse
            }
            Test-Path -LiteralPath "$($result.FilePath).partial" | Should -BeFalse
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'rejects truncation in <Field> before publication with shallow row <Shallow>' -ForEach @(
        @{ Field = 'Payload'; Shallow = -1 }
        @{ Field = 'Description'; Shallow = 0 }
        @{ Field = 'Description'; Shallow = 1 }
    ) {
        $deepLeft = ('{"child":' * 105) + '"left"' + ('}' * 105)
        $deepRight = ('{"child":' * 105) + '"right"' + ('}' * 105)
        $row0Val = if ($Shallow -eq 0) { '"short"' } else { $deepLeft }
        $row1Val = if ($Shallow -eq 1) { '"short"' } else { $deepRight }
        $rawBody = '{"count":2,"data":[{"Timestamp":"2026-01-01T00:00:01Z","EventId":"shared","' + $Field + '":' + $row0Val + '},{"Timestamp":"2026-01-01T00:00:01Z","EventId":"shared","' + $Field + '":' + $row1Val + '}],"errors":{}}'

        $server = Open-XdrTimelineLoopbackServer -State @{ Body = $rawBody } -Handler {
            param($req, $st)
            [void]$req
            return @{ StatusCode = 200; Body = $st.Body }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ Root = $caseRoot; BaseUrl = $server.BaseUrl } {
                $chunk = [pscustomobject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'deep.ndjson' }
                $shared = @{ PartsPath = $Root; BaseUrl = $BaseUrl; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeFalse
            $result.Error | Should -Match 'depth'
            $result.DuplicateRepresentationCount | Should -Be 0
            Test-Path -LiteralPath $result.FilePath | Should -BeFalse
            Test-Path -LiteralPath "$($result.FilePath).partial" | Should -BeFalse
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'preserves payload structure for <Case> with EventId <HasId>' -ForEach @(
        foreach ($hasId in @($true, $false)) {
            foreach ($case in @(
                @{ Case = 'empty versus null'; Left = '[]'; Right = 'null' }
                @{ Case = 'singleton versus scalar'; Left = '["x"]'; Right = '"x"' }
                @{ Case = 'nested versus flat'; Left = '[["x"]]'; Right = '["x"]' }
                @{ Case = 'null member versus empty'; Left = '[null]'; Right = '[]' }
            )) { @{ Case = $case.Case; Left = $case.Left; Right = $case.Right; HasId = $hasId } }
        }
    ) {
        $idPart = if ($HasId) { ',"EventId":"same"' } else { '' }
        $rawBody = '{"count":2,"data":[{"Timestamp":"2026-01-01T00:00:01Z"' + $idPart + ',"Payload":{"v":' + $Left + '}},{"Timestamp":"2026-01-01T00:00:01Z"' + $idPart + ',"Payload":{"v":' + $Right + '}}],"errors":{}}'
        $server = Open-XdrTimelineLoopbackServer -State @{ Body = $rawBody } -Handler {
            param($req, $st)
            [void]$req
            return @{ StatusCode = 200; Body = $st.Body }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ Root = $caseRoot; BaseUrl = $server.BaseUrl } {
                $chunk = [pscustomobject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'structure.ndjson' }
                $shared = @{ PartsPath = $Root; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeTrue -Because $result.Error
            $result.EventCount | Should -Be 2
            $result.DuplicateRepresentationCount | Should -Be 0
            @(Get-Content $result.FilePath) | Should -HaveCount 2
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'deduplicates equivalent property orders while retaining volatile exclusions' {
        $rawBody = '{"count":2,"data":[{"Timestamp":"2026-01-01T00:00:01Z","EventId":"same","Payload":{"a":[{"x":1,"y":2}],"b":null},"Id":"a","Description":"a","RowNumber":1},{"RowNumber":2,"Description":"b","Id":"b","Payload":{"b":null,"a":[{"y":2,"x":1}]},"EventId":"same","Timestamp":"2026-01-01T00:00:01Z"}],"errors":{}}'
        $server = Open-XdrTimelineLoopbackServer -State @{ Body = $rawBody } -Handler {
            param($req, $st)
            [void]$req
            return @{ StatusCode = 200; Body = $st.Body }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ Root = $caseRoot; BaseUrl = $server.BaseUrl } {
                $chunk = [pscustomobject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-02Z'; FileName = 'equivalent.ndjson' }
                $shared = @{ PartsPath = $Root; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = 1000; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $result.Success | Should -BeTrue -Because $result.Error
            $result.EventCount | Should -Be 1
            $result.DuplicateRepresentationCount | Should -Be 1
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'validates raw pages and filters exact logical bounds for <Case>' -ForEach @(
        @{ Case = 'short page with both margins and exact boundaries'; Times = @(@('03.8', '03.5', '03.4999999', '01.5', '01.4999999')); Size = 10; Expected = @('03.4999999', '01.5'); Success = $true; Pages = 1 }
        @{ Case = 'full mixed page with withheld oldest second'; Times = @(@('03.8', '03.5', '02.8', '01.7'), @('01.7', '01.5', '01.2')); Size = 4; Expected = @('02.8', '01.7', '01.5'); Success = $true; Pages = 2 }
        @{ Case = 'padding-only full page keeps raw progress'; Times = @(@('03.9', '03.8', '01.4', '01.3'), @('01.4', '01.3')); Size = 4; Expected = @(); Success = $true; Pages = 2 }
        @{ Case = 'padding-only full single second is unpageable'; Times = @(@('03.9', '03.8', '03.7', '03.6')); Size = 4; Expected = @(); Success = $false; Error = '*cannot prove completeness*' }
        @{ Case = 'below API lower bound'; Times = @(@('00.9999999')); Size = 10; Expected = @(); Success = $false; Error = '*exclusive interval*' }
        @{ Case = 'API exclusive upper bound'; Times = @(@('04.0')); Size = 10; Expected = @(); Success = $false; Error = '*exclusive interval*' }
        @{ Case = 'ascending padding is invalid'; Times = @(@('03.6', '03.8')); Size = 10; Expected = @(); Success = $false; Error = '*descending timestamp order*' }
    ) {
        $pageList = [Collections.Generic.List[object]]::new()
        if ($Times[0] -is [string]) { $pageList.Add($Times) } else { foreach ($page in $Times) { $pageList.Add($page) } }
        $server = Open-XdrTimelineLoopbackServer -State @{ Pages = $pageList.ToArray(); PageIndex = 0 } -Handler {
            param($req, $st)
            [void]$req
            $rows = @($st.Pages[$st.PageIndex++] | ForEach-Object { @{ Timestamp = "2026-01-01T00:00:${_}Z"; EventId = $_ } })
            return @{ StatusCode = 200; Body = (@{ count = $rows.Count; data = $rows; errors = @{} } | ConvertTo-Json -Depth 10 -Compress) }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ Root = $caseRoot; BaseUrl = $server.BaseUrl; Size = $Size } {
                $chunk = [pscustomobject]@{ Index = 0; FromDate = [datetime]'2026-01-01T00:00:01.5Z'; ToDate = [datetime]'2026-01-01T00:00:03.5Z'; FileName = 'envelope.ndjson' }
                $shared = @{ PartsPath = $Root; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'u' }; CookieData = @(); HeadersData = @{}; PageSize = $Size; MaxRetries = 1; RequestTimeoutSeconds = 30 }
                & (New-XdrIdentityTimelineExportWorker) $chunk $shared ([Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }
            $bodies = @($server.Requests.ToArray() | ForEach-Object { $_.Body | ConvertFrom-Json })
            $result.Success | Should -Be $Success -Because $result.Error
            $bodies[0].filters.Timeframe.between[0] | Should -Be 1767225601
            $bodies[0].filters.Timeframe.between[1] | Should -Be 1767225604
            if ($Success) {
                $result.EventCount | Should -Be $Expected.Count
                $result.PageCount | Should -Be $Pages
                $actual = @(Get-Content $result.FilePath | ForEach-Object { ($_ | ConvertFrom-Json).EventId })
                ($actual -join ',') | Should -BeExactly ($Expected -join ',')
                if ($Pages -eq 2) { $bodies[1].filters.Timeframe.between[1] | Should -Be 1767225602 }
            } else {
                $result.Error | Should -BeLike $Error
                Test-Path (Join-Path $caseRoot 'envelope.ndjson') | Should -BeFalse
            }
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'fingerprints the complete identifier JSON structure including armIds arrays' {
        InModuleScope XDRInternals -Parameters @{ Root = $caseRoot } {
            Mock Update-XdrConnectionSettings {}
            Mock Get-XdrIdentityHeaders { @{} }
            Mock Get-XdrIdentityUser { [pscustomobject]@{ ids = [pscustomobject]@{ upn = 'u' } } }
            Mock ConvertTo-XdrIdentityUserIdentifiers { @{ armIds = @('x'); upn = 'u' } }
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
            Mock New-XdrIdentityTimelineExportWorker {
                return {
                    param($chunk, $sharedParameters, $statusMap)
                    [void]$statusMap
                    $part = Join-Path $sharedParameters.PartsPath $chunk.FileName
                    [IO.File]::WriteAllText($part, '')
                    [pscustomobject]@{ Success = $true; ChunkIndex = $chunk.Index; EventCount = 0; PageCount = 1; RetryCount = 0; RewindCount = 0; FileBytes = 0; FileSha256 = (Get-FileHash $part).Hash.ToLowerInvariant(); MissingTimestampCount = 0; BoundaryTimestampCount = 0; DuplicateRepresentationCount = 0; ElapsedSeconds = 0 }
                }
            }
            $output = Join-Path $Root 'identifiers.ndjson'
            $null = Export-XdrIdentityUserTimeline -Upn 'u@contoso.com' -FromDate ([datetime]'2026-01-01Z') -ToDate ([datetime]'2026-01-01T01:00:00Z') -Path $output
            $manifest = Get-Content "$output.manifest.json" -Raw | ConvertFrom-Json
            $expected = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('{"armIds":["x"],"upn":"u"}'))).ToLowerInvariant()
            $manifest.IdentityFingerprint | Should -Be $expected
            $manifest.CanonicalizationVersion | Should -Be 2

            $manifest.PSObject.Properties.Remove('CanonicalizationVersion')
            $manifest.State = 'Failed'
            $null = New-Item "$output.parts" -ItemType Directory
            $legacyPart = Join-Path "$output.parts" 'legacy.ndjson'
            [IO.File]::WriteAllText($legacyPart, '{"legacy":"possibly collapsed"}')
            $manifest | ConvertTo-Json -Depth 20 | Set-Content "$output.manifest.json"
            $manifestBefore = [IO.File]::ReadAllText("$output.manifest.json")
            $outputHash = (Get-FileHash $output).Hash
            { Export-XdrIdentityUserTimeline -Upn 'u@contoso.com' -FromDate ([datetime]'2026-01-01Z') -ToDate ([datetime]'2026-01-01T01:00:00Z') -Path $output } | Should -Throw '*does not match this request*'
            [IO.File]::ReadAllText($legacyPart) | Should -BeExactly '{"legacy":"possibly collapsed"}'
            [IO.File]::ReadAllText("$output.manifest.json") | Should -BeExactly $manifestBefore
            (Get-FileHash $output).Hash | Should -Be $outputHash
            $manifest | Add-Member CanonicalizationVersion 2
            $manifest.IdentityFingerprint = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('{"armIds":"x","upn":"u"}'))).ToLowerInvariant()
            $manifest | ConvertTo-Json -Depth 20 | Set-Content "$output.manifest.json"
            { Export-XdrIdentityUserTimeline -Upn 'u@contoso.com' -FromDate ([datetime]'2026-01-01Z') -ToDate ([datetime]'2026-01-01T01:00:00Z') -Path $output } | Should -Throw '*does not match this request*'
        }
    }
}
