BeforeAll {
    . (Join-Path $PSScriptRoot '..\helpers\Xdr.TimelineTestHelpers.ps1')
}

Describe 'Identity export exact lower-bound tolerance' {
    BeforeEach {
        $caseRoot = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item $caseRoot -ItemType Directory
    }

    It 'Exporter handles <Case> with raw pagination intact' -ForEach @(
        foreach ($case in @(
            @{ Case = 'short fractional interval'; From = '01.5'; To = '03.5'; Pages = @('03.5,03.4,01.5,01.0'); Size = 10; Expected = @('03.4', '01.5'); Upper = @(1767225604); Success = $true }
            @{ Case = 'integer logical lower boundary'; From = '02.0'; To = '04.0'; Pages = @('03.9,02.0,01.0'); Size = 10; Expected = @('03.9', '02.0'); Upper = @(1767225604); Success = $true }
            @{ Case = 'one tick above echoed lower'; From = '01.0000001'; To = '03.5'; Pages = @('01.0000001,01.0'); Size = 10; Expected = @('01.0000001'); Upper = @(1767225604); Success = $true }
            @{ Case = 'full page counts lower echo and replays oldest second'; From = '01.5'; To = '03.5'; Pages = @('03.4,02.8,01.7,01.5,01.0', '01.7,01.5,01.0'); Size = 5; Expected = @('03.4', '02.8', '01.7', '01.5'); Upper = @(1767225604, 1767225602); Success = $true }
            @{ Case = 'padding-only full page retains raw progress'; From = '01.5'; To = '03.5'; Pages = @('03.8,03.6,01.0,01.0', '01.0,01.0'); Size = 4; Expected = @(); Upper = @(1767225604, 1767225602); Success = $true }
            @{ Case = 'all-lower full page remains unpageable'; From = '01.5'; To = '03.5'; Pages = @('01.0,01.0'); Size = 2; Expected = @(); Success = $false; Error = '*complete*page*' }
            @{ Case = 'reversed raw padding order'; From = '01.5'; To = '03.5'; Pages = @('01.0,01.1'); Size = 10; Expected = @(); Success = $false; Error = '*descending timestamp order*' }
            @{ Case = 'one tick below sent lower'; From = '01.5'; To = '03.5'; Pages = @('00.9999999'); Size = 10; Expected = @(); Success = $false; Error = '*exclusive interval*' }
            @{ Case = 'equality at sent upper'; From = '01.5'; To = '03.5'; Pages = @('04.0'); Size = 10; Expected = @(); Success = $false; Error = '*exclusive interval*' }
            @{ Case = 'echo colliding with logical range fails'; From = '02.0'; To = '04.0'; Pages = @('02.0'); Size = 10; Expected = @(); Success = $false; Error = '*exclusive interval*'; Collision = $true }
        )) { $case }
    ) {
        if ($Collision) {
            Mock Get-XdrIdentityTimelineCeilingUnixSecond {
                $second = [datetimeoffset]::new($Value.ToUniversalTime()).ToUnixTimeSeconds()
                if ($second -eq 1767225602L) { return 1767225603L }
                return $second
            } -ModuleName XDRInternals
        }
        $server = Open-XdrTimelineLoopbackServer -State @{ Pages = $Pages; PageIndex = 0 } -Handler {
            param($req, $st)
            [void]$req
            if ($st.PageIndex -ge $st.Pages.Count) {
                return @{ StatusCode = 500; Body = '{"error":"Unexpected extra page"}' }
            }
            $rows = @($st.Pages[$st.PageIndex++].Split(',') | ForEach-Object {
                @{ Timestamp = "2026-01-01T00:00:${_}Z"; EventId = $_ }
            })
            return @{ StatusCode = 200; Body = (@{ count = $rows.Count; data = $rows; errors = @{} } | ConvertTo-Json -Depth 10 -Compress) }
        }
        try {
            $result = InModuleScope XDRInternals -Parameters @{ Root = $caseRoot; BaseUrl = $server.BaseUrl; From = $From; To = $To; Size = $Size } {
                $chunk = [pscustomobject]@{ Index = 0; FromDate = [datetime]"2026-01-01T00:00:${From}Z"; ToDate = [datetime]"2026-01-01T00:00:${To}Z"; FileName = 'part.ndjson' }
                $shared = @{
                    PartsPath = $Root; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'synthetic' }
                    CookieData = @(); HeadersData = @{}; PageSize = $Size; MaxRetries = 1; RequestTimeoutSeconds = 10
                }
                $run = New-XdrIdentityTimelineExportWorker
                & $run $chunk $shared ([Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
            }

            $requests = @($server.Requests.ToArray() | ForEach-Object { $_.Body | ConvertFrom-Json })
            $actual = if ($result.Success) { @(Get-Content $result.FilePath | ForEach-Object { ($_ | ConvertFrom-Json).EventId }) } else { @() }
            $result.Success | Should -Be $Success -Because $result.Error
            $requests | Should -HaveCount $Pages.Count
            foreach ($request in $requests) {
                $request.skip | Should -Be 0
                $request.filters.Timeframe.between[0] | Should -Be $(if ($Collision) { 1767225602 } else { 1767225601 })
            }
            if ($Success) {
                $result.EventCount | Should -Be $Expected.Count
                ($actual -join ',') | Should -BeExactly ($Expected -join ',')
                @($requests | ForEach-Object { $_.filters.Timeframe.between[1] }) | Should -Be $Upper
            } else {
                $result.Error | Should -BeLike $Error
                $actual | Should -HaveCount 0
            }
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'keeps adjacent half-open sets exact with lower-bound echoes' {
        $server = Open-XdrTimelineLoopbackServer -Handler {
            param($req)
            $bounds = ($req.Body | ConvertFrom-Json).filters.Timeframe.between
            $from = [datetimeoffset]::FromUnixTimeSeconds($bounds[0]).UtcDateTime
            $to = [datetimeoffset]::FromUnixTimeSeconds($bounds[1]).UtcDateTime
            $rows = @(@('03.8', '03.4', '02.5', '02.0', '01.5', '01.0') | ForEach-Object {
                @{ Timestamp = "2026-01-01T00:00:${_}Z"; EventId = $_ }
            } | Where-Object { ([datetime]$_.Timestamp).ToUniversalTime() -ge $from -and ([datetime]$_.Timestamp).ToUniversalTime() -lt $to })
            return @{ StatusCode = 200; Body = (@{ count = $rows.Count; data = $rows; errors = @{} } | ConvertTo-Json -Depth 10 -Compress) }
        }
        try {
            $sets = InModuleScope XDRInternals -Parameters @{ Root = $caseRoot; BaseUrl = $server.BaseUrl } {
                $run = New-XdrIdentityTimelineExportWorker
                $map = @{}
                foreach ($range in @(@{ Name = 'whole'; From = '01.5'; To = '03.5' }, @{ Name = 'left'; From = '01.5'; To = '02.0000001' }, @{ Name = 'right'; From = '02.0000001'; To = '03.5' })) {
                    $root = Join-Path $Root $range.Name
                    $null = New-Item $root -ItemType Directory
                    $chunk = [pscustomobject]@{ Index = 0; FromDate = [datetime]"2026-01-01T00:00:$($range.From)Z"; ToDate = [datetime]"2026-01-01T00:00:$($range.To)Z"; FileName = 'part.ndjson' }
                    $result = & $run $chunk @{ PartsPath = $root; BaseUrl = $BaseUrl; UserIdentifiers = @{ upn = 'synthetic' }; CookieData = @(); HeadersData = @{}; PageSize = 20; MaxRetries = 1; RequestTimeoutSeconds = 10 } ([Collections.Concurrent.ConcurrentDictionary[int, object]]::new())
                    $result.Success | Should -BeTrue -Because $result.Error
                    $rows = @(Get-Content $result.FilePath | ForEach-Object { $_ | ConvertFrom-Json })
                    $map[$range.Name] = @($rows.EventId)
                }
                return $map
            }
            $sets.whole | Should -Be @('03.4', '02.5', '02.0', '01.5')
            $sets.left | Should -Be @('02.0', '01.5')
            $sets.right | Should -Be @('03.4', '02.5')
            @($sets.left + $sets.right | Sort-Object) | Should -Be @($sets.whole | Sort-Object)
            $server.Requests.Count | Should -Be 3
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }
}
