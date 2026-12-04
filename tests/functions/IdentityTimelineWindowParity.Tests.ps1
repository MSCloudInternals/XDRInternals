Describe 'Identity timeline single and disjoint window consistency' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrIdentityHeaders { @{} } -ModuleName XDRInternals
        Mock Get-XdrIdentityUser {
            [pscustomobject]@{ displayName='fixture'; ids=[pscustomobject]@{upn='fixture@example.invalid'} }
        } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
        }

        $script:originalDefinition = (Get-Command Get-XdrIdentityUserTimeline).ScriptBlock.ToString()
        $script:fixtureFile = Join-Path $TestDrive 'identity-fixture.json'
        # Stub only transport inside the worker runspaces; the request, paging, chunk
        # serialization and final merge all run through the real public command.
        $transport = {
            $query = $bodyJson | ConvertFrom-Json
            $bounds = $query.filters.Timeframe.between
            $start = [datetimeoffset]::FromUnixTimeSeconds($bounds[0]).UtcDateTime
            $end = [datetimeoffset]::FromUnixTimeSeconds($bounds[1]).UtcDateTime
            $fixture = Get-Content -LiteralPath '__FIXTURE_FILE__' -Raw | ConvertFrom-Json
            if ($null -ne $fixture.FailChunkIndex -and $chunkIndex -eq $fixture.FailChunkIndex) {
                throw 'fixture chunk failure'
            }
            if ($null -ne $fixture.LegacyMaxSkip) {
                # Shorten the historical 9,000-row rollover only for this control fixture.
                $maxSkip = $fixture.LegacyMaxSkip
            }
            if ($fixture.TimestampMode) {
                foreach ($item in $fixture.Events) {
                    # The prefix preserves the actual on-wire text through JSON fixture loading.
                    $wire = $item.Wire.Substring(4)
                    $instant = [datetimeoffset]::Parse($wire, [cultureinfo]::InvariantCulture)
                    $item.Timestamp = switch ($fixture.TimestampMode) {
                        'Utc' { $instant.UtcDateTime }
                        'Local' { $instant.LocalDateTime }
                        'Offset' { $instant }
                        'Text' { $wire }
                        'Unspecified' { [datetime]::SpecifyKind($instant.UtcDateTime, [DateTimeKind]::Unspecified) }
                        'TextNoOffset' { $instant.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffffff') }
                    }
                }
            }
            $descendingTie = (($query.skip / $query.count + $bounds[0]) % 2 -ne 0)
            $sorted = @($fixture.Events | Where-Object {
                # Select by original UTC wire instant independently of how the runtime represents it.
                $timestamp = if ($fixture.TimestampMode) {
                    ([datetimeoffset]::Parse($_.Wire.Substring(4), [cultureinfo]::InvariantCulture)).UtcDateTime
                } else { ([datetime]$_.Timestamp).ToUniversalTime() }
                $timestamp -gt $start -and $timestamp -lt $end
            } | Sort-Object -Property @{Expression={ if ($fixture.TimestampMode) { ([datetimeoffset]::Parse($_.Wire.Substring(4), [cultureinfo]::InvariantCulture)).UtcTicks } else { ([datetime]$_.Timestamp).Ticks } };Descending=$true},
                @{Expression={ $_.RowNumber };Descending=$descendingTie})
            $data = @($sorted | Select-Object -Skip $query.skip -First $query.count)
            if ($fixture.ShrinkOnReplay -and $query.count -gt 1) { $data = @() }
            if ($fixture.HideBoundaryAt -eq $bounds[1]) {
                $data = @($data | Where-Object Name -ne 'deferred')
            }
            if ($fixture.TypedTimestamps) { foreach ($item in $data) { $item.Timestamp = [datetime]$item.Timestamp } }
            [pscustomobject]@{count=$data.Count;data=$data;errors=$null}
        }
        $line = '$response = Invoke-RestMethod -Uri $Uri -Method POST -ContentType "application/json" -Body $bodyJson -WebSession $webSession -Headers $headerInfo -TimeoutSec $requestTimeout -ErrorAction Stop'
        $script:originalDefinition.Contains($line) | Should -BeTrue
        $source = $script:originalDefinition.Replace($line, '$response = . {' + $transport.ToString().Replace('__FIXTURE_FILE__', $script:fixtureFile.Replace("'", "''")) + '}')
        InModuleScope XDRInternals -Parameters @{Source=$source} {
            param($Source)
            Set-Item Function:script:Get-XdrIdentityUserTimeline ([scriptblock]::Create($Source))
        }
        $script:epoch = [datetimeoffset]::FromUnixTimeSeconds(1767225600).UtcDateTime
        $script:readWindow = {
            param([double]$Start, [double]$End, [int]$PageSize, [string]$ExportPath, [int]$ChunkSizeHours)
            $params = @{
                Upn='fixture@example.invalid';FromDate=$script:epoch.AddTicks([long]($Start * [timespan]::TicksPerSecond));ToDate=$script:epoch.AddTicks([long]($End * [timespan]::TicksPerSecond))
                PageSize=$PageSize;MaxRetries=1;OutputPath=$TestDrive;ErrorAction='Stop'
            }
            if ($ExportPath) { $params.ExportPath = $ExportPath }
            if ($ChunkSizeHours) {
                $params.ChunkSizeHours = $ChunkSizeHours
                $params.DisableAdaptiveChunking = $true
            }
            & (Get-Module XDRInternals) { param($p) Get-XdrIdentityUserTimeline @p } $params 6>$null
        }
    }
    AfterEach {
        InModuleScope XDRInternals -Parameters @{Source=$script:originalDefinition} {
            param($Source)
            Set-Item Function:script:Get-XdrIdentityUserTimeline ([scriptblock]::Create($Source))
        }
    }

    It 'returns the known identity set even when service tie order changes between offset requests' {
        $events = @(foreach ($second in 1..16) {
            foreach ($row in 1..(1 + $second % 3)) {
                [pscustomobject]@{Timestamp=$script:epoch.AddSeconds($second + 0.25);RowNumber=$row;Name="$second-$row"}
            }
        })
        @{Events=$events} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $script:fixtureFile
        $single = @(& $script:readWindow 0 17 4)
        $split = @(& $script:readWindow 0 4 4; & $script:readWindow 4 8 4; & $script:readWindow 8 12 4; & $script:readWindow 12 17 4)
        # Compare identities and multiplicities against the fixture independently.
        $expected = @($events.Name | Sort-Object)
        @($single.Name | Sort-Object) | Should -Be $expected
        @($split.Name | Sort-Object) | Should -Be $expected
    }

    It 'retrieves older rows after a full page ends in a typed fractional API second' {
        $events = @(foreach ($second in 1..12) {
            $at = $script:epoch.AddSeconds($second).AddMilliseconds(750)
            [pscustomobject]@{Timestamp=$at;Name=[string]$second}
        })
        @{Events=$events;LegacyMaxSkip=0;TypedTimestamps=$true} | ConvertTo-Json |
            Set-Content -LiteralPath $script:fixtureFile
        $result = @(& $script:readWindow 0 13 3)
        @($result.Name) | Should -Be @(12..1 | ForEach-Object { [string]$_ })
    }

    It 'proves the complete tied second for PageSize=<Size> and <Count> rows' -ForEach @(
        @{Size=1;Count=1}, @{Size=1;Count=4}, @{Size=250;Count=251}, @{Size=250;Count=1000},
        @{Size=1000;Count=1000}, @{Size=1000;Count=1000;NoOlder=$true}, @{Size=250;Count=1001}
    ) {
        $at = $script:epoch.AddSeconds(2)
        $events = @(foreach ($i in 1..$Count) {
            [pscustomobject]@{Timestamp=$at;RowNumber=$i;Name="tie-$i"}
        })
        # An older row proves both page ordering and continued progress below the tied second.
        if (-not $NoOlder) { $events += [pscustomobject]@{Timestamp=$script:epoch.AddSeconds(1);RowNumber=0;Name='older'} }
        @{Events=$events} | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        if ($Count -gt 1000) {
            { & $script:readWindow 0 3 $Size } | Should -Throw '*failed*'
        } else {
            $result = @(& $script:readWindow 0 3 $Size)
            @($result.Name | Sort-Object) | Should -Be @($events.Name | Sort-Object)
        }
    }

    It 'rejects a lookahead replay that loses the already observed tied rows' {
        $events = @([pscustomobject]@{Timestamp=$script:epoch.AddSeconds(1);Name='observed'})
        @{Events=$events;ShrinkOnReplay=$true} | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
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
        @{ Events = $events; FailChunkIndex = 1 } | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        $export = Join-Path $TestDrive 'existing.json'
        Set-Content -LiteralPath $export -Value 'existing export'
        { & $script:readWindow 0 7200 10 $export 1 } | Should -Throw '*failed*'
        Get-Content -LiteralPath $export -Raw | Should -Match '^existing export'
        @(Get-ChildItem -LiteralPath (Join-Path $TestDrive 'fixture') -Directory -ErrorAction Stop) | Should -HaveCount 0
    }

    It 'preserves distinct identifiers and payloads while coalescing volatile representations' {
        $at = $script:epoch.AddSeconds(1)
        $events = @(
            [pscustomobject]@{Timestamp=$at;EventId='A';ReportId='r1';Payload=[ordered]@{x=1;y=2};RowNumber=1;Description='first';Id='id1'}
            [pscustomobject]@{Timestamp=$at;EventId='B';ReportId='r2';Payload=[ordered]@{x=1;y=2};RowNumber=2;Description='first';Id='id2'}
            [pscustomobject]@{Timestamp=$at;EventId='A';ReportId='r1';Payload=[ordered]@{y=2;x=1};RowNumber=3;Description='changed';Id='id3'}
            [pscustomobject]@{Timestamp=$at;EventId='A';ReportId='r1';Payload=[ordered]@{x=9;y=2};RowNumber=4;Description='first';Id='id4'}
            [pscustomobject]@{Timestamp=$at;EventId='A';ReportId='r3';Payload=[ordered]@{x=1;y=2};RowNumber=5;Description='first';Id='id5'}
        )
        @{Events=$events} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $script:fixtureFile
        foreach ($start in 0,-1) {
            $rows = @(& $script:readWindow $start 3 10)
            @($rows | ForEach-Object { "$($_.EventId)/$($_.ReportId)/$($_.Payload.x)" } | Sort-Object) |
                Should -Be @('A/r1/1','A/r1/9','A/r3/1','B/r2/1')
        }
    }

    It 'owns exact half-second boundaries for <Mode> timestamps originating with <Suffix>' -ForEach @(
        @{Mode='Utc';Suffix='Z'}, @{Mode='Local';Suffix='+09:00'}, @{Mode='Offset';Suffix='+09:00'},
        @{Mode='Text';Suffix='Z'}, @{Mode='Text';Suffix='+09:00'},
        @{Mode='Unspecified';Suffix='Z'}, @{Mode='TextNoOffset';Suffix='Z'}
    ) {
        $points = @(4999999L,5000000L,5000001L,7500000L)
        $events = @(foreach ($ticks in $points) {
            $utc = $script:epoch.AddTicks($ticks)
            $wire = if ($Suffix -eq 'Z') { $utc.ToString('o') } else {
                ([datetimeoffset]::new($utc)).ToOffset([timespan]::FromHours(9)).ToString('o')
            }
            [pscustomobject]@{Timestamp=$null;Wire="iso=$wire";Name=[string]$ticks}
        })
        @{Events=$events;TimestampMode=$Mode} | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        $before = @(& $script:readWindow 0.4999999 0.5 10)
        $exportFile = Join-Path $TestDrive 'precise-events.json'
        $after = @(& $script:readWindow 0.5 0.75 10 $exportFile)
        @($before.Name) | Should -Be @('4999999')
        @($after.Name) | Should -Be @('5000001','5000000')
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
        $events = @(foreach ($point in 0.5,0.75,1.0,1.249,1.25,1.75,2.5,2.75) {
            [pscustomobject]@{Timestamp=$script:epoch.AddSeconds($point);Name=$point.ToString([cultureinfo]::InvariantCulture)}
        })
        @{Events=$events;TypedTimestamps=$true} | ConvertTo-Json | Set-Content -LiteralPath $script:fixtureFile
        $a = @(& $script:readWindow 0.75 1 10)
        $b = @(& $script:readWindow 1 1.25 10)
        $c = @(& $script:readWindow 1.25 2.75 10)
        @($a.Name) | Should -Be @('0.75')
        @($b.Name) | Should -Be @('1.249','1')
        @($c.Name) | Should -Be @('2.5','1.75','1.25')
    }
}
