BeforeAll {
    . (Join-Path $PSScriptRoot '..\helpers\Xdr.TimelineTestHelpers.ps1')
}

Describe 'Identity timeline event type listing' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrIdentityHeaders { @{} } -ModuleName XDRInternals
        Mock Get-XdrIdentityUser {
            [pscustomobject]@{ displayName = 'fixture'; ids = [pscustomobject]@{ upn = 'fixture@example.invalid' } }
        } -ModuleName XDRInternals
    }

    It 'lists <Scope> event types with <Range>' -ForEach @(
        @{ Scope = 'User'; Range = 'fixed dates' }
        @{ Scope = 'User'; Range = 'last N days' }
        @{ Scope = 'User'; Range = 'default dates' }
        @{ Scope = 'Global'; Range = 'fixed dates' }
        @{ Scope = 'Global'; Range = 'last N days' }
        @{ Scope = 'Global'; Range = 'default dates' }
    ) {
        Mock Invoke-XdrPortalRequest {
            $request = $Body | ConvertFrom-Json -AsHashtable
            if ($request.userIdentifiers.Count -eq 0) { return @{ data = @() } }
            @{ data = @(@{ Type = 'UserActivity' }, @{ Type = 'Alerts' }) }
        } -ModuleName XDRInternals
        $parameters = if ($Range -eq 'fixed dates') {
            @{ FromDate = [datetime]'2026-01-01T00:00:00Z'; ToDate = [datetime]'2026-01-02T00:00:00Z' }
        } elseif ($Range -eq 'last N days') {
            @{ LastNDays = 1 }
        } else {
            @{}
        }
        if ($Scope -eq 'User') { $parameters.Upn = 'fixture@example.invalid' }

        $result = @(Get-XdrIdentityUserTimeline @parameters -ListEventTypes)

        if ($Scope -eq 'User') {
            $result.EventType | Should -Be @('Alerts', 'UserActivity')
            @($result | Where-Object Scope -ne 'User') | Should -HaveCount 0
        } else {
            $result | Should -HaveCount 0
        }
        $expectedIdentifierCount = if ($Scope -eq 'User') { 1 } else { 0 }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $filterRequest = $Body | ConvertFrom-Json -AsHashtable
            $Uri -like '*/timeline/FilterOptions/mtp' -and
                $filterRequest.userIdentifiers -is [System.Collections.IDictionary] -and
                $filterRequest.userIdentifiers.Count -eq $expectedIdentifierCount
        }
    }

    It 'reports only the sanitized error after <Failure>' -ForEach @(
        @{ Failure = 'a mocked exception'; Loopback = $false }
        @{ Failure = 'an HTTP 400 response'; Loopback = $true }
    ) {
        $server = $null
        try {
            if ($Loopback) {
                $server = Open-XdrTimelineLoopbackServer -Handler {
                    @{ StatusCode = 400; Body = '{"message":"sensitive fixture details"}' }
                }
                $loopbackUri = "$($server.BaseUrl)/timeline/FilterOptions/mtp"
                Mock Invoke-RestMethod {
                    Microsoft.PowerShell.Utility\Invoke-RestMethod -Uri $loopbackUri -Method $Method -Body $Body -ContentType $ContentType -ErrorAction Stop
                } -ModuleName XDRInternals
            } else {
                Mock Invoke-XdrPortalRequest {
                    throw [System.InvalidOperationException]::new('sensitive fixture details')
                } -ModuleName XDRInternals
            }

            $errors = @()
            $result = @(Get-XdrIdentityUserTimeline -Upn fixture@example.invalid -ListEventTypes -ErrorAction SilentlyContinue -ErrorVariable errors)
            $result | Should -HaveCount 0
            $errors | Should -HaveCount 1
            $errors[0].FullyQualifiedErrorId | Should -BeExactly 'XdrIdentityTimelineFilterOptionsFailed,Get-XdrIdentityUserTimeline'
            $errors[0].Exception.Message | Should -BeExactly 'Failed to retrieve identity timeline filter options.'
            $errors[0].Exception.InnerException | Should -BeNullOrEmpty
            $errors[0].ErrorDetails | Should -BeNullOrEmpty
            foreach ($record in $errors) {
                $record.Exception.Message | Should -Not -Match 'sensitive fixture details'
                $record.ErrorDetails.Message | Should -Not -Match 'sensitive fixture details'
            }
            if ($Loopback) { $server.Requests.Count | Should -Be 1 }
            { Get-XdrIdentityUserTimeline -Upn fixture@example.invalid -ListEventTypes -ErrorAction Stop } |
                Should -Throw -ExpectedMessage 'Failed to retrieve identity timeline filter options.'
        } finally {
            if ($null -ne $server) { Close-XdrTimelineLoopbackServer $server }
        }
    }
}

Describe 'Identity timeline single and disjoint window consistency' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrIdentityHeaders { @{} } -ModuleName XDRInternals
        Mock Get-XdrIdentityUser {
            [pscustomobject]@{
                displayName = 'fixture'
                ids = [pscustomobject]@{
                    upn = 'fixture@example.invalid'
                    armId = '/subscriptions/s/resourceGroups/g/providers/Microsoft.OperationalInsights/workspaces/w/providers/Microsoft.SecurityInsights/entities/e'
                }
            }
        } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
        }

        $script:fixtureFile = Join-Path $TestDrive ("identity-fixture-$([guid]::NewGuid().ToString('N')).json")
        $script:server = Open-XdrTimelineLoopbackServer -State @{ FixtureFile = $script:fixtureFile } -Handler {
            param($req, $st)
            $query = $req.Body | ConvertFrom-Json
            $bounds = $query.filters.Timeframe.between
            $start = [datetimeoffset]::FromUnixTimeSeconds($bounds[0]).UtcDateTime
            $end = [datetimeoffset]::FromUnixTimeSeconds($bounds[1]).UtcDateTime
            $fixture = Get-Content -LiteralPath $st.FixtureFile -Raw | ConvertFrom-Json
            if ($null -ne $fixture.FailUpperBound -and [long]$bounds[1] -eq [long]$fixture.FailUpperBound) {
                return @{ StatusCode = 500; Body = '{"error":"fixture chunk failure"}' }
            }

            $descendingTie = (($query.skip / $query.count + $bounds[0]) % 2 -ne 0)
            $entries = @(foreach ($item in $fixture.Events) {
                $wireText = if ($fixture.TimestampMode) {
                    $wire = $item.Wire.Substring(4)
                    $instant = [datetimeoffset]::Parse($wire, [cultureinfo]::InvariantCulture)
                    switch ($fixture.TimestampMode) {
                        'Utc'          { $instant.UtcDateTime.ToString('o', [cultureinfo]::InvariantCulture) }
                        'Local'        { $instant.LocalDateTime.ToString('o', [cultureinfo]::InvariantCulture) }
                        'Offset'       { $instant.ToString('o', [cultureinfo]::InvariantCulture) }
                        'Text'         { $wire }
                        'Unspecified'  { $instant.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffffff', [cultureinfo]::InvariantCulture) }
                        'TextNoOffset' { $instant.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffffff', [cultureinfo]::InvariantCulture) }
                    }
                } elseif ($item.Timestamp -is [datetime]) {
                    $item.Timestamp.ToUniversalTime().ToString('o', [cultureinfo]::InvariantCulture)
                } else {
                    [string]$item.Timestamp
                }
                $utcInstant = if ($fixture.TimestampMode) {
                    ([datetimeoffset]::Parse($item.Wire.Substring(4), [cultureinfo]::InvariantCulture)).UtcDateTime
                } else {
                    ([datetimeoffset]::Parse($wireText, [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal)).UtcDateTime
                }
                if ($utcInstant -gt $start -and $utcInstant -lt $end) {
                    $clone = [ordered]@{}
                    foreach ($p in $item.PSObject.Properties) {
                        $clone[$p.Name] = if ($p.Name -eq 'Timestamp') { $wireText } else { $p.Value }
                    }
                    [pscustomobject]@{
                        UtcTicks  = $utcInstant.Ticks
                        RowNumber = if ($null -ne $item.RowNumber) { [int]$item.RowNumber } else { 0 }
                        Name      = $item.Name
                        Payload   = $clone
                    }
                }
            })

            $sorted = @($entries | Sort-Object -Property @{ Expression = 'UtcTicks'; Descending = $true }, @{ Expression = 'RowNumber'; Descending = $descendingTie })
            $page = @($sorted | Select-Object -Skip ([int]$query.skip) -First ([int]$query.count))
            if ($fixture.ShrinkOnReplay -and [int]$query.count -gt 1) { $page = @() }
            if ($null -ne $fixture.HideBoundaryAt -and [long]$fixture.HideBoundaryAt -eq [long]$bounds[1]) {
                $page = @($page | Where-Object { $_.Name -ne 'deferred' })
            }
            $data = @($page | ForEach-Object { $_.Payload })
            $json = @{ count = $data.Count; data = $data; errors = $null } | ConvertTo-Json -Depth 15 -Compress
            return @{ StatusCode = 200; Body = $json }
        }

        $baseUrl = $script:server.BaseUrl
        Mock New-XdrTimelineHttpClient {
            New-XdrTestLoopbackHttpClient -TargetBaseUrl $baseUrl -CookieData $CookieData
        } -ModuleName XDRInternals

        $script:epoch = [datetimeoffset]::FromUnixTimeSeconds(1767225600).UtcDateTime
        $script:readWindow = {
            param([double]$Start, [double]$End, [int]$PageSize, [string]$ExportPath, [int]$ChunkSizeHours)
            $params = @{
                Upn         = 'fixture@example.invalid'
                FromDate    = $script:epoch.AddTicks([long]($Start * [timespan]::TicksPerSecond))
                ToDate      = $script:epoch.AddTicks([long]($End * [timespan]::TicksPerSecond))
                PageSize    = $PageSize
                MaxRetries  = 1
                TempPath    = $TestDrive
                ErrorAction = 'Stop'
            }
            if ($ExportPath) { $params.ExportPath = $ExportPath }
            if ($ChunkSizeHours) {
                $params.ChunkSizeHours = $ChunkSizeHours
                $params.DisableAdaptiveChunking = $true
            }
            Get-XdrIdentityUserTimeline @params 6>$null
        }
    }

    AfterEach {
        Close-XdrTimelineLoopbackServer $script:server
    }

    It 'uses the native Type filter contract with <Case> event types' -ForEach @(
        @{ Case = 'no'; Filter = @() }
        @{ Case = 'one'; Filter = @('Alerts') }
        @{ Case = 'multiple'; Filter = @('Alerts', 'UserActivity') }
    ) {
        @{ Events = @() } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $script:fixtureFile
        $parameters = @{
            Upn        = 'fixture@example.invalid'
            FromDate   = $script:epoch
            ToDate     = $script:epoch.AddMinutes(1)
            TempPath   = $TestDrive
            MaxRetries = 1
        }
        if ($Filter.Count -gt 0) { $parameters.EventType = $Filter }
        Get-XdrIdentityUserTimeline @parameters -ErrorAction Stop 6>$null

        $script:server.Requests.Count | Should -Be 1
        $request = $script:server.Requests.ToArray()[0].Body | ConvertFrom-Json -AsHashtable
        if ($Filter.Count -eq 0) {
            $request.filters.Contains('Type') | Should -BeFalse
        } else {
            @($request.filters.Type.Keys) | Should -BeExactly 'Eq'
            ($request.filters.Type.Eq -is [array]) | Should -BeTrue
            $request.filters.Type.Eq | Should -Be $Filter
            $request.filters.Type.Contains('values') | Should -BeFalse
        }
    }

    It 'resolves relative export and temporary paths from the PowerShell location' {
        $parent = Join-Path $TestDrive 'relative'
        $child = Join-Path $parent 'sub'
        $null = New-Item -ItemType Directory -Path $child -Force
        $unrelated = Join-Path $parent 'out.json'
        [IO.File]::WriteAllText($unrelated, 'unrelated')
        @{ Events = @(@{ Timestamp = $script:epoch.AddSeconds(20); EventId = 'A' }) } |
            ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $script:fixtureFile
        Push-Location -LiteralPath $parent
        try {
            Push-Location ./sub
            try {
                $result = Get-XdrIdentityUserTimeline -Upn fixture@example.invalid -FromDate $script:epoch -ToDate $script:epoch.AddMinutes(1) -ExportPath out.json -TempPath . -ErrorAction Stop 6>$null
                $result.EventId | Should -BeExactly 'A'
            } finally {
                Pop-Location
            }
        } finally {
            Pop-Location
        }
        [IO.File]::ReadAllText($unrelated) | Should -BeExactly 'unrelated'
        ([IO.File]::ReadAllText((Join-Path $child 'out.json')) | ConvertFrom-Json).EventId | Should -BeExactly 'A'
    }

    It 'rejects <Case> paths before collection' -ForEach @(
        @{ Case = 'non-filesystem export'; Export = 'Env:ignored'; Temp = $null }
        @{ Case = 'non-filesystem temporary'; Export = $null; Temp = 'Env:' }
        @{ Case = 'directory export'; Export = '.'; Temp = $null }
        @{ Case = 'missing export parent'; Export = 'missing-parent/out.json'; Temp = $null }
    ) {
        $parameters = @{ Upn = 'fixture@example.invalid'; FromDate = $script:epoch; ToDate = $script:epoch.AddMinutes(1) }
        if ($null -ne $Export) { $parameters.ExportPath = $Export }
        if ($null -ne $Temp) { $parameters.TempPath = $Temp }
        { Get-XdrIdentityUserTimeline @parameters -ErrorAction Stop } | Should -Throw '*filesystem directory*'
        $script:server.Requests.Count | Should -Be 0
    }

    It 'interleaves and deduplicates Sentinel <Case> and preserves SourceTable in both outputs' -ForEach @(
        @{ Case = 'property-order variants'; SecondRow = 1; SecondDescription = 'first' }
        @{ Case = 'regenerated representations'; SecondRow = 2; SecondDescription = 'regenerated' }
    ) {
        Mock Invoke-XdrPortalRequest {
            $time = '2026-01-01T00:00:40Z'
            @{ value = @(
                [pscustomobject][ordered]@{ Timestamp = $time; EventId = 'S'; RowNumber = 1; Description = 'first' }
                [pscustomobject][ordered]@{ EventId = 'S'; Timestamp = $time; RowNumber = $SecondRow; Description = $SecondDescription }
            ) }
        } -ModuleName XDRInternals -ParameterFilter { $Uri -like '*gettimeline*' }
        @{ Events = @(
            @{ Timestamp = $script:epoch.AddSeconds(50); EventId = 'A'; sourceTable = 'custom' }
            @{ Timestamp = $script:epoch.AddSeconds(20); EventId = 'B'; SourceTable = $false }
        ) } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $script:fixtureFile
        $exportPath = Join-Path $TestDrive 'combined.json'

        $result = @(Get-XdrIdentityUserTimeline -Upn fixture@example.invalid -FromDate $script:epoch -ToDate $script:epoch.AddMinutes(1) -IncludeSentinelEvents -ExportPath $exportPath -TempPath $TestDrive -ErrorAction Stop 6>$null)
        $exported = [IO.File]::ReadAllText($exportPath) | ConvertFrom-Json
        $result.EventId | Should -Be @('A', 'S', 'B')
        $exported.EventId | Should -Be @('A', 'S', 'B')
        foreach ($events in @($result, $exported)) {
            $events[0].PSObject.Properties['SourceTable'].Name | Should -BeExactly 'sourceTable'
            $events[0].SourceTable | Should -BeExactly 'custom'
            $events[1].SourceTable | Should -BeExactly 'SentinelAnomaly'
            $events[2].SourceTable | Should -BeOfType ([bool])
            $events[2].SourceTable | Should -BeFalse
        }
    }

    It 'streams a 65-level Sentinel anomaly and the ordinary anomaly that follows it' {
        Mock Invoke-XdrPortalRequest {
            $nested = 'leaf'
            for ($level = 0; $level -lt 65; $level++) {
                $nested = [pscustomobject]@{ Next = $nested }
            }
            @{ value = @(
                [pscustomobject]@{ Timestamp = '2026-01-01T00:00:40Z'; EventId = 'deep'; Payload = $nested }
                [pscustomobject]@{ Timestamp = '2026-01-01T00:00:30Z'; EventId = 'ordinary' }
            ) }
        } -ModuleName XDRInternals -ParameterFilter { $Uri -like '*gettimeline*' }
        @{ Events = @() } | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        $exportPath = Join-Path $TestDrive 'deep-sentinel.json'

        $result = @(Get-XdrIdentityUserTimeline -Upn fixture@example.invalid -FromDate $script:epoch -ToDate $script:epoch.AddMinutes(1) -IncludeSentinelEvents -ExportPath $exportPath -TempPath $TestDrive -ErrorAction Stop -WarningAction Stop 6>$null)
        $exported = [IO.File]::ReadAllText($exportPath) | ConvertFrom-Json -Depth 100
        foreach ($events in @($result, $exported)) {
            $events.EventId | Should -Be @('deep', 'ordinary')
            $payload = $events[0].Payload
            for ($level = 0; $level -lt 65; $level++) { $payload = $payload.Next }
            $payload | Should -BeExactly 'leaf'
        }
    }

    It 'rejects a <Case> staged JSON export substituted by the downstream pipeline' -Skip:$IsWindows -ForEach @(
        @{ Case = 'same-length'; Expected = '*partial failed integrity verification*' }
        @{ Case = 'different-length'; Expected = '*partial failed integrity verification*' }
        @{ Case = 'symbolic-link'; Expected = '*linked or non-file sidecar*' }
    ) {
        @{ Events = @(@{ Timestamp = $script:epoch.AddSeconds(20); EventId = 'A' }) } |
            ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $script:fixtureFile
        $exportPath = Join-Path $TestDrive 'substituted.json'
        [IO.File]::WriteAllText($exportPath, 'original')
        $detached = Join-Path $TestDrive 'detached-export'
        try {
            {
                Get-XdrIdentityUserTimeline -Upn fixture@example.invalid -FromDate $script:epoch -ToDate $script:epoch.AddMinutes(1) -ExportPath $exportPath -TempPath $TestDrive -ErrorAction Stop 6>$null |
                    ForEach-Object {
                        $partial = @(Get-ChildItem -LiteralPath $TestDrive -Filter '*.partial')
                        $partial | Should -HaveCount 1
                        [IO.File]::Move($partial[0].FullName, $detached)
                        if ($Case -eq 'symbolic-link') {
                            $null = New-Item -ItemType SymbolicLink -Path $partial[0].FullName -Target $detached -ErrorAction Stop
                        } else {
                            $genuine = "[$(ConvertTo-Json -InputObject $_ -Depth 100 -Compress)]"
                            $replacement = $genuine.Replace('"EventId":"A"', '"EventId":"B"')
                            $replacement | Should -Not -BeExactly $genuine
                            if ($Case -eq 'different-length') { $replacement += ' ' }
                            [IO.File]::WriteAllText($partial[0].FullName, $replacement)
                        }
                    }
            } | Should -Throw $Expected
            [IO.File]::ReadAllText($exportPath) | Should -BeExactly 'original'
            @(Get-ChildItem -LiteralPath $TestDrive -Filter '*.partial') | Should -HaveCount 0
        } finally {
            [IO.File]::Delete($detached)
        }
    }

    It 'keeps the destination intact when a verified chunk cannot be parsed as objects' {
        $unparseable = Open-XdrTimelineLoopbackServer -Handler {
            return @{ StatusCode = 200; Body = '{"count":1,"data":[{"Timestamp":"2026-01-01T00:00:20Z","a":1,"A":2}],"errors":null}' }
        }
        try {
            $baseUrl = $unparseable.BaseUrl
            Mock New-XdrTimelineHttpClient {
                New-XdrTestLoopbackHttpClient -TargetBaseUrl $baseUrl -CookieData $CookieData
            } -ModuleName XDRInternals
            $exportPath = Join-Path $TestDrive 'parse-failure.json'
            [IO.File]::WriteAllText($exportPath, 'original')
            {
                Get-XdrIdentityUserTimeline -Upn fixture@example.invalid -FromDate $script:epoch -ToDate $script:epoch.AddMinutes(1) -ExportPath $exportPath -TempPath $TestDrive -ErrorAction Stop 6>$null
            } | Should -Throw '*different casing*'
            [IO.File]::ReadAllText($exportPath) | Should -BeExactly 'original'
            @(Get-ChildItem -LiteralPath $TestDrive -Filter '*.partial') | Should -HaveCount 0
        } finally {
            Close-XdrTimelineLoopbackServer $unparseable
        }
    }

    It 'removes the run directory if <Constructor> initialization throws' -ForEach @(
        @{ Constructor = 'New-XdrTimelineRunspacePool' }
        @{ Constructor = 'New-XdrTimelineHttpClient' }
    ) {
        Mock $Constructor { throw 'fixture initialization failed' } -ModuleName XDRInternals
        {
            Get-XdrIdentityUserTimeline -Upn fixture@example.invalid -FromDate $script:epoch -ToDate $script:epoch.AddMinutes(1) -TempPath $TestDrive -ErrorAction Stop 6>$null
        } | Should -Throw '*initialization failed*'
        @(Get-ChildItem -LiteralPath $TestDrive -Directory -Recurse | Where-Object Name -Match '^[0-9a-f]{8}$') | Should -HaveCount 0
    }

    It 'returns the known identity set even when service tie order changes between offset requests' {
        $events = @(foreach ($second in 1..16) {
            foreach ($row in 1..(1 + $second % 3)) {
                [pscustomobject]@{ Timestamp = $script:epoch.AddSeconds($second + 0.25); RowNumber = $row; Name = "$second-$row" }
            }
        })
        @{ Events = $events } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $script:fixtureFile
        $single = @(& $script:readWindow 0 17 4)
        $split = @(& $script:readWindow 0 4 4; & $script:readWindow 4 8 4; & $script:readWindow 8 12 4; & $script:readWindow 12 17 4)
        $expected = @($events.Name | Sort-Object)
        @($single.Name | Sort-Object) | Should -Be $expected
        @($split.Name | Sort-Object) | Should -Be $expected
    }

    It 'retrieves older rows after a full page ends in a typed fractional API second' {
        $events = @(foreach ($second in 1..12) {
            $at = $script:epoch.AddSeconds($second).AddMilliseconds(750)
            [pscustomobject]@{ Timestamp = $at; Name = [string]$second }
        })
        @{ Events = $events } | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        $result = @(& $script:readWindow 0 13 3)
        @($result.Name) | Should -Be @(12..1 | ForEach-Object { [string]$_ })
    }

    It 'proves the complete tied second for PageSize=<Size> and <Count> rows' -ForEach @(
        @{ Size = 1; Count = 1 }, @{ Size = 1; Count = 4 }, @{ Size = 250; Count = 251 }, @{ Size = 250; Count = 1000 },
        @{ Size = 1000; Count = 1000 }, @{ Size = 1000; Count = 1000; NoOlder = $true }, @{ Size = 250; Count = 1001 }
    ) {
        $at = $script:epoch.AddSeconds(2)
        $events = @(foreach ($i in 1..$Count) {
            [pscustomobject]@{ Timestamp = $at; RowNumber = $i; Name = "tie-$i" }
        })
        if (-not $NoOlder) { $events += [pscustomobject]@{ Timestamp = $script:epoch.AddSeconds(1); RowNumber = 0; Name = 'older' } }
        @{ Events = $events } | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        if ($Count -gt 1000) {
            { & $script:readWindow 0 3 $Size } | Should -Throw '*failed*'
        } else {
            $result = @(& $script:readWindow 0 3 $Size)
            @($result.Name | Sort-Object) | Should -Be @($events.Name | Sort-Object)
        }
    }

    It 'rejects a lookahead replay that loses the already observed tied rows' {
        $events = @([pscustomobject]@{ Timestamp = $script:epoch.AddSeconds(1); Name = 'observed' })
        @{ Events = $events; ShrinkOnReplay = $true } | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        { & $script:readWindow 0 3 1 } | Should -Throw '*failed*'
    }

    It 'rejects a replay when an older row hides a missing boundary event' {
        $events = @(
            [pscustomobject]@{ Timestamp = $script:epoch.AddSeconds(12); Name = 'newest' }
            [pscustomobject]@{ Timestamp = $script:epoch.AddSeconds(11); Name = 'deferred' }
            [pscustomobject]@{ Timestamp = $script:epoch.AddSeconds(10); Name = 'older' }
        )
        $replayUpperBound = [datetimeoffset]::new($script:epoch.AddSeconds(12)).ToUnixTimeSeconds()
        @{ Events = $events; HideBoundaryAt = $replayUpperBound } | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        { & $script:readWindow 0 13 2 } | Should -Throw '*failed*'
    }

    It 'rejects a replay that loses the older event seen by the 1000-row probe' {
        $events = @(foreach ($row in 1..1000) {
            [pscustomobject]@{ Timestamp = $script:epoch.AddSeconds(12); Name = "tie-$row"; RowNumber = $row }
        })
        $events += [pscustomobject]@{ Timestamp = $script:epoch.AddSeconds(11); Name = 'deferred' }
        $events += [pscustomobject]@{ Timestamp = $script:epoch.AddSeconds(10); Name = 'older' }
        $replayUpperBound = [datetimeoffset]::new($script:epoch.AddSeconds(12)).ToUnixTimeSeconds()
        @{ Events = $events; HideBoundaryAt = $replayUpperBound } | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        { & $script:readWindow 0 13 1000 } | Should -Throw '*failed*'
    }

    It 'uses the exact inclusive lower bound on the density probe (page size <Size>, offset <Offset>)' -ForEach @(
        @{ Size = 250; Offset = 250 }, @{ Size = 1000; Offset = 250 },
        @{ Size = 250; Offset = 500 }, @{ Size = 1000; Offset = 500 }
    ) {
        $events = @(foreach ($row in 1..1000) {
            [pscustomobject]@{ Timestamp = $script:epoch.AddMilliseconds(10750); Name = "tie-$row"; RowNumber = $row }
        })
        $events += [pscustomobject]@{ Timestamp = $script:epoch.AddMilliseconds(10000 + $Offset); Name = 'probe' }
        @{ Events = $events } | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        if ($Offset -eq 500) {
            { & $script:readWindow 10.5 12 $Size } | Should -Throw '*failed*'
        } else {
            $result = @(& $script:readWindow 10.5 12 $Size)
            $result | Should -HaveCount 1000
            $result.Name | Should -Not -Contain 'probe'
        }
    }

    It 'finishes before an out-of-window dense second at page size <Size>' -ForEach @(
        @{ Size = 250 }, @{ Size = 1000 }
    ) {
        $events = @([pscustomobject]@{ Timestamp = $script:epoch.AddSeconds(10.5); Name = 'in-range' })
        $events += @(foreach ($index in 1..1001) {
            [pscustomobject]@{ Timestamp = $script:epoch.AddSeconds(9.5); Name = "padding-$index" }
        })
        @{ Events = $events } | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        (@(& $script:readWindow 10 12 $Size)).Name | Should -Be 'in-range'
    }

    It 'removes successful chunk files after another chunk fails without replacing an existing export' {
        $events = @([pscustomobject]@{ Timestamp = $script:epoch.AddSeconds(10); Name = 'first chunk' })
        $failUpperBound = [datetimeoffset]::new($script:epoch.AddSeconds(7200)).ToUnixTimeSeconds()
        @{ Events = $events; FailUpperBound = $failUpperBound } | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        $export = Join-Path $TestDrive 'existing.json'
        Set-Content -LiteralPath $export -Value 'existing export'
        { & $script:readWindow 0 7200 10 $export 1 } | Should -Throw '*failed*'
        Get-Content -LiteralPath $export -Raw | Should -Match '^existing export'
        Test-Path -LiteralPath (Join-Path $TestDrive 'fixture') | Should -BeFalse
    }

    It 'preserves distinct identifiers and payloads while coalescing volatile representations' {
        $at = $script:epoch.AddSeconds(1)
        $events = @(
            [pscustomobject]@{ Timestamp = $at; EventId = 'A'; ReportId = 'r1'; Payload = [ordered]@{ x = 1; y = 2 }; RowNumber = 1; Description = 'first'; Id = 'id1' }
            [pscustomobject]@{ Timestamp = $at; EventId = 'B'; ReportId = 'r2'; Payload = [ordered]@{ x = 1; y = 2 }; RowNumber = 2; Description = 'first'; Id = 'id2' }
            [pscustomobject]@{ Timestamp = $at; EventId = 'A'; ReportId = 'r1'; Payload = [ordered]@{ y = 2; x = 1 }; RowNumber = 3; Description = 'changed'; Id = 'id3' }
            [pscustomobject]@{ Timestamp = $at; EventId = 'A'; ReportId = 'r1'; Payload = [ordered]@{ x = 9; y = 2 }; RowNumber = 4; Description = 'first'; Id = 'id4' }
            [pscustomobject]@{ Timestamp = $at; EventId = 'A'; ReportId = 'r3'; Payload = [ordered]@{ x = 1; y = 2 }; RowNumber = 5; Description = 'first'; Id = 'id5' }
        )
        @{ Events = $events } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $script:fixtureFile
        foreach ($start in 0, -1) {
            $rows = @(& $script:readWindow $start 3 10)
            @($rows | ForEach-Object { "$($_.EventId)/$($_.ReportId)/$($_.Payload.x)" } | Sort-Object) |
                Should -Be @('A/r1/1', 'A/r1/9', 'A/r3/1', 'B/r2/1')
        }
    }

    It 'owns exact half-second boundaries for <Mode> timestamps originating with <Suffix>' -ForEach @(
        @{ Mode = 'Utc'; Suffix = 'Z' }, @{ Mode = 'Local'; Suffix = '+09:00' }, @{ Mode = 'Offset'; Suffix = '+09:00' },
        @{ Mode = 'Text'; Suffix = 'Z' }, @{ Mode = 'Text'; Suffix = '+09:00' },
        @{ Mode = 'Unspecified'; Suffix = 'Z' }, @{ Mode = 'TextNoOffset'; Suffix = 'Z' }
    ) {
        $points = @(4999999L, 5000000L, 5000001L, 7500000L)
        $events = @(foreach ($ticks in $points) {
            $utc = $script:epoch.AddTicks($ticks)
            $wire = if ($Suffix -eq 'Z') { $utc.ToString('o') } else {
                ([datetimeoffset]::new($utc)).ToOffset([timespan]::FromHours(9)).ToString('o')
            }
            [pscustomobject]@{ Timestamp = $null; Wire = "iso=$wire"; Name = [string]$ticks }
        })
        @{ Events = $events; TimestampMode = $Mode } | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        $before = @(& $script:readWindow 0.4999999 0.5 10)
        $exportFile = Join-Path $TestDrive 'precise-events.json'
        $after = @(& $script:readWindow 0.5 0.75 10 $exportFile)
        @($before.Name) | Should -Be @('4999999')
        @($after.Name) | Should -Be @('5000001', '5000000')
        $onDisk = Get-Content -LiteralPath $exportFile -Raw | ConvertFrom-Json
        $onDisk.Count | Should -Be 2
        foreach ($row in @($before + $after + $onDisk)) {
            $stamp = $row.Timestamp
            $utc = if ($stamp -is [datetime]) {
                if ($stamp.Kind -eq [DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($stamp, 'Utc') } else { $stamp.ToUniversalTime() }
            } else {
                [datetimeoffset]::Parse($stamp, [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
            }
            ($utc.Ticks - $script:epoch.Ticks) | Should -Be ([long]$row.Name)
        }
        if ($Mode -in 'Utc', 'Local', 'Unspecified', 'Offset') {
            foreach ($row in @($before + $after)) { $row.Timestamp | Should -BeOfType ([datetime]) }
        }
    }

    It 'preserves integer and fractional half-open boundaries and typed subsecond timestamps' {
        $events = @(foreach ($point in 0.5, 0.75, 1.0, 1.249, 1.25, 1.75, 2.5, 2.75) {
            [pscustomobject]@{ Timestamp = $script:epoch.AddSeconds($point); Name = $point.ToString([cultureinfo]::InvariantCulture) }
        })
        @{ Events = $events } | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        $a = @(& $script:readWindow 0.75 1 10)
        $b = @(& $script:readWindow 1 1.25 10)
        $c = @(& $script:readWindow 1.25 2.75 10)
        @($a.Name) | Should -Be @('0.75')
        @($b.Name) | Should -Be @('1.249', '1')
        @($c.Name) | Should -Be @('2.5', '1.75', '1.25')
    }

    It 'accepts legacy -OutputPath alias and propagates downstream pipeline exceptions cleanly' {
        $events = @([pscustomobject]@{ Timestamp = $script:epoch.AddSeconds(1); Name = 'row1' })
        @{ Events = $events } | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        $res = @(Get-XdrIdentityUserTimeline -Upn 'fixture@example.invalid' -FromDate $script:epoch -ToDate $script:epoch.AddSeconds(5) -OutputPath $TestDrive -MaxRetries 1 -ErrorAction Stop 6>$null)
        $res | Should -HaveCount 1
        $res[0].SourceTable | Should -Be 'MDI'
        $res[0].PSObject.TypeNames[0] | Should -Be 'XdrIdentityUserTimelineEvent'

        {
            Get-XdrIdentityUserTimeline -Upn 'fixture@example.invalid' -FromDate $script:epoch -ToDate $script:epoch.AddSeconds(5) -TempPath $TestDrive -MaxRetries 1 -ErrorAction Stop 6>$null |
                ForEach-Object { throw 'downstream-consumer-boom' }
        } | Should -Throw -ExpectedMessage 'downstream-consumer-boom'
    }
}
