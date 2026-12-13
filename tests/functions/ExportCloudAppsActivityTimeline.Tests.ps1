Describe 'Export-XdrCloudAppsActivityTimeline worker' {
    BeforeEach {
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
        }
    }

    It 'checks replay and response integrity for <_>' -ForEach @(
        'timestamp', 'recent dense', 'archived dense', 'created', 'page size one', 'list errors', 'count errors', 'invalid continuation', 'primary collision'
    ) {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; Scenario = $_ } {
            $from = [datetime]'2026-01-01T00:00:00Z'
            $t = [datetimeoffset]::new($from).ToUnixTimeMilliseconds()
            $a = @{ _id = 'A'; timestamp = $t; created = $t + 3 }
            $b = @{ _id = 'B'; timestamp = $t; created = $t + 2 }
            $c = @{ _id = 'C'; timestamp = $t; created = $t + 1 }
            if ($Scenario -eq 'timestamp') { $a.timestamp += 3; $b.timestamp += 2; $c.timestamp++ }
            $script:Page = 0
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') {
                    $count = @{ total = 2; moreThanTotal = $false }
                    if ($Scenario -eq 'count errors') { $count.errors = @('partial') }
                    if ($Scenario -eq 'page size one') { $count.total = 1 }
                    return $count
                }
                $script:Page++
                if ($Scenario -eq 'invalid continuation') { return @{ data = @($a); hasNext = 'bad' } }
                if ($Scenario -eq 'primary collision') {
                    $b._id = $a._id
                    if ($script:Page -eq 1) { return @{ data = @($a, $b); hasNext = $true } }
                    return @{ data = @($a, $c); hasNext = $false }
                }
                if ($Scenario -eq 'page size one') { return @{ data = @($a); hasNext = $false } }
                if ($Scenario -eq 'count errors') { return @{ data = @($a); hasNext = $false } }
                if ($Scenario -like '*errors') {
                    return @{ data = @($a); hasNext = $false; errors = @('partial') }
                }
                if ($script:Page -eq 1 -or ($Scenario -eq 'created' -and $script:Page -eq 2)) {
                    return @{ data = @($a, $b); hasNext = $true }
                }
                return @{ data = @($c); hasNext = $false }
            }
            $chunk = @{ Index = 0; Attempt = 1; FromDate = $from; ToDate = $from.AddHours(1); Archived = ($Scenario -in @('archived dense', 'primary collision')); FileName = "$Scenario.ndjson" }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 2; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100; MaxCountMismatchRestarts = 1 }
            if ($Scenario -eq 'page size one') { $shared.PageSize = 1 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
            $result = & (New-XdrCloudAppsActivityTimelineExportWorker) $chunk $shared $status
            if ($Scenario -eq 'page size one') {
                $result.Success | Should -BeTrue
                $result.EventCount | Should -Be 1
            }
            else {
                $result.Success | Should -BeFalse
                if ($Scenario -in @('primary collision','timestamp','recent dense','archived dense','created')) { $result.FailureClass | Should -Be 'UnpageableBoundary' }
                else { $result.FailureClass | Should -Be 'PartialResponse' }
                Test-Path (Join-Path $TestRoot $chunk.FileName) | Should -BeFalse
            }
        }
    }

    It 'uses timestamp keyset pagination and writes every counted activity once' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $from = [datetime]'2026-01-01T00:00:00Z'
            $to = $from.AddHours(1)
            $firstTimestamp = [datetimeoffset]::new($from.AddMinutes(50)).ToUnixTimeMilliseconds()
            $firstPage = @(
                for ($i = 0; $i -lt 250; $i++) {
                    [ordered]@{ _id = "activity-$i"; timestamp = $firstTimestamp - $i; date = [datetimeoffset]::FromUnixTimeMilliseconds($firstTimestamp - $i).ToString('o') }
                }
            )
            $oldestTimestamp = [long]$firstPage[-1].timestamp
            $secondPage = @(
                $firstPage[-1],
                [ordered]@{ _id = 'activity-250'; timestamp = $oldestTimestamp - 1; date = [datetimeoffset]::FromUnixTimeMilliseconds($oldestTimestamp - 1).ToString('o') }
            )
            $script:ActivityRequest = 0
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') {
                    return [PSCustomObject]@{ total = 251; moreThanTotal = $false; searchedSince = 'test' }
                }
                $script:ActivityRequest++
                if ($script:ActivityRequest -eq 1) {
                    return [PSCustomObject]@{ data = $firstPage; hasNext = $true; performAsyncTotal = $true }
                }
                $request = $Body | ConvertFrom-Json
                $request.filters.date.lte | Should -Be $oldestTimestamp
                return [PSCustomObject]@{ data = $secondPage; hasNext = $false; performAsyncTotal = $true }
            }

            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = $from; ToDate = $to; Archived = $false; FileName = 'part.ndjson' }
            $shared = @{
                PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}
                CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1
                RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100
            }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeTrue
            $result.EventCount | Should -Be 251
            $result.ExpectedEventCount | Should -Be 251
            $result.PageCount | Should -Be 2
            $result.RewindCount | Should -Be 1
            @(Get-Content -LiteralPath $result.FilePath) | Should -HaveCount 251
            Should -Invoke Invoke-RestMethod -Times 3 -Exactly
        }
    }

    It 'continues timestamp keyset pagination when a short page reports more data' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $from = [datetime]'2026-01-01T00:00:00Z'
            $newer = [datetimeoffset]::new($from.AddMinutes(40)).ToUnixTimeMilliseconds()
            $boundary = [datetimeoffset]::new($from.AddMinutes(30)).ToUnixTimeMilliseconds()
            $older = [datetimeoffset]::new($from.AddMinutes(20)).ToUnixTimeMilliseconds()
            $script:ActivityRequest = 0
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') {
                    return [PSCustomObject]@{ total = 3; moreThanTotal = $false; searchedSince = 'test' }
                }
                $script:ActivityRequest++
                if ($script:ActivityRequest -eq 1) {
                    return [PSCustomObject]@{
                        data = @(
                            [PSCustomObject]@{ _id = 'newer'; timestamp = $newer },
                            [PSCustomObject]@{ _id = 'boundary'; timestamp = $boundary }
                        )
                        hasNext = $true
                    }
                }
                $request = $Body | ConvertFrom-Json
                $request.filters.date.lte | Should -Be $boundary
                return [PSCustomObject]@{
                    data = @(
                        [PSCustomObject]@{ _id = 'boundary'; timestamp = $boundary },
                        [PSCustomObject]@{ _id = 'older'; timestamp = $older }
                    )
                    hasNext = $false
                }
            }

            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); Archived = $false; FileName = 'short-page.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeTrue
            $result.EventCount | Should -Be 3
            $result.PageCount | Should -Be 2
            $result.RewindCount | Should -Be 1
            @(Get-Content -LiteralPath $result.FilePath) | Should -HaveCount 3
        }
    }

    It 'preserves response keys that differ only by case' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $from = [datetime]'2026-01-01T00:00:00Z'
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') {
                    return [PSCustomObject]@{ total = 1; moreThanTotal = $false; searchedSince = 'test' }
                }
                return '{"data":[{"_id":"activity-1","timestamp":1767227400000,"level":"low","Level":"High"}],"hasNext":false,"performAsyncTotal":true}'
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); Archived = $false; FileName = 'case.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status
            $line = Get-Content -LiteralPath $result.FilePath -Raw

            $result.Success | Should -BeTrue
            $line | Should -Match '"level":"low"'
            $line | Should -Match '"Level":"High"'
        }
    }

    It 'uses the archived range filter for archived chunks' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $from = [datetime]'2025-01-01T00:00:00Z'
            Mock Invoke-RestMethod {
                $request = $Body | ConvertFrom-Json
                $request.filters.date.range | Should -Not -BeNullOrEmpty
                $request.filters.date.PSObject.Properties.Name | Should -Not -Contain 'gte'
                if ($Uri -like '*/count/') {
                    $Uri | Should -BeLike '*/archived_activities/count/'
                    return [PSCustomObject]@{ total = 0; moreThanTotal = $false; searchedSince = 'test' }
                }
                $Uri | Should -BeLike '*/archived_activities/'
                return [PSCustomObject]@{ data = @(); hasNext = $false }
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); Archived = $true; FileName = 'archived.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeTrue
            $result.Archived | Should -BeTrue
            $result.EventCount | Should -Be 0
        }
    }

    It 'rejects malformed <_> even at zero count after a retry' -ForEach @('null row', 'null data', 'null count', 'count array', 'list array', 'timestamp array') {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive; Scenario = $_ } {
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') {
                    if ($Scenario -eq 'count array') { return '[{"total":0,"moreThanTotal":false}]' }
                    return @{ total = $(if ($Scenario -ne 'null count') { 0 }); moreThanTotal = $false }
                }
                if ($Scenario -eq 'list array') { return '[{"data":[],"hasNext":false}]' }
                if ($Scenario -eq 'timestamp array') { return '{"data":[{"timestamp":[1767227400000]}],"hasNext":false}' }
                $page = @{ data = @(); hasNext = $false }
                if ($Scenario -eq 'null data') { $page.data = $null }
                if ($Scenario -eq 'null row') { $page.data = @($null) }
                return $page
            }
            $chunk = @{ Index = 0; Attempt = 1; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'bad.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
            $result = & (New-XdrCloudAppsActivityTimelineExportWorker) $chunk $shared $status
            $result.Success | Should -BeFalse
            $result.FailureClass | Should -Be 'PartialResponse'
        }
    }

    It 'preserves ISO milliseconds and interprets numeric dates consistently in the worker and getter' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $from = ([datetime]'2026-01-01T00:00:00.123Z').ToUniversalTime()
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') { return @{ total = 1; moreThanTotal = $false } }
                return '{"data":[{"timestamp":"2026-01-01T00:00:00.123Z"}],"hasNext":false}'
            }
            $chunk = @{ Index = 0; FromDate = $from; ToDate = $from.AddMilliseconds(1); Archived = $false; FileName = 'millisecond.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
            $result = & (New-XdrCloudAppsActivityTimelineExportWorker) $chunk $shared $status
            $result.Success | Should -BeTrue
            Get-XdrCloudAppsActivityEventTime -Activity @{ timestamp = $from.ToString('o') } | Should -Be $from
            Get-XdrCloudAppsActivityEventTime -Activity @{ date = [datetimeoffset]::new($from).ToUnixTimeMilliseconds() } | Should -Be $from
        }
    }

    It 'accepts an empty response only when the count is zero' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') { return [PSCustomObject]@{ total = 0; moreThanTotal = $false; searchedSince = 'test' } }
                return [PSCustomObject]@{}
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'empty.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeTrue
            $result.EventCount | Should -Be 0
            (Get-Item -LiteralPath $result.FilePath).Length | Should -Be 0
        }
    }

    It 'fails closed when the list does not match the count API' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $timestamp = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') { return [PSCustomObject]@{ total = 2; moreThanTotal = $false; searchedSince = 'test' } }
                return [PSCustomObject]@{ data = @([PSCustomObject]@{ _id = 'one'; timestamp = $timestamp }); hasNext = $false }
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'mismatch.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeFalse
            $result.FailureClass | Should -Be 'PartialResponse'
            Test-Path -LiteralPath $result.FilePath | Should -BeFalse
        }
    }

    It 'records a persistent count overestimate after fresh-window retries are exhausted' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $timestamp = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') { return [PSCustomObject]@{ total = 2; moreThanTotal = $false; searchedSince = 'test' } }
                return [PSCustomObject]@{ data = @([PSCustomObject]@{ _id = 'one'; timestamp = $timestamp }); hasNext = $false }
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'stable-mismatch.ndjson'; Attempt = 2 }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100; MaxCountMismatchRestarts = 2 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeTrue
            $result.EventCount | Should -Be 1
            $result.ExpectedEventCount | Should -Be 2
            $result.CountDelta | Should -Be -1
        }
    }

    It 'suppresses repeated stable activity representations before count validation' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $newer = [datetimeoffset]::new([datetime]'2026-01-01T00:40:00Z').ToUnixTimeMilliseconds()
            $older = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') { return [PSCustomObject]@{ total = 2; moreThanTotal = $false; searchedSince = 'test' } }
                return [PSCustomObject]@{
                    data = @(
                        [PSCustomObject]@{ _id = 'one'; timestamp = $newer },
                        [PSCustomObject]@{ _id = 'one'; timestamp = $newer },
                        [PSCustomObject]@{ _id = 'two'; timestamp = $older }
                    )
                    hasNext = $false
                }
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'duplicates.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeTrue
            $result.EventCount | Should -Be 2
            $result.DuplicateRepresentationCount | Should -Be 1
            @(Get-Content -LiteralPath $result.FilePath) | Should -HaveCount 2
        }
    }

    It 'preserves unique activities returned beyond the count API snapshot' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $timestamp = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') { return [PSCustomObject]@{ total = 2; moreThanTotal = $false; searchedSince = 'test' } }
                return [PSCustomObject]@{
                    data = @(
                        [PSCustomObject]@{ _id = 'one'; timestamp = $timestamp + 2 },
                        [PSCustomObject]@{ _id = 'two'; timestamp = $timestamp + 1 },
                        [PSCustomObject]@{ _id = 'three'; timestamp = $timestamp }
                    )
                    hasNext = $false
                }
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'count-delta.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeTrue
            $result.EventCount | Should -Be 3
            $result.ExpectedEventCount | Should -Be 2
            $result.CountDelta | Should -Be 1
        }
    }

    It 'preserves identifier reuse at different timestamps' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $timestamp = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') { return [PSCustomObject]@{ total = 2; moreThanTotal = $false; searchedSince = 'test' } }
                return [PSCustomObject]@{
                    data = @(
                        [PSCustomObject]@{ _id = 'reused'; timestamp = $timestamp + 1 },
                        [PSCustomObject]@{ _id = 'reused'; timestamp = $timestamp }
                    )
                    hasNext = $false
                }
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'reused.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeTrue
            $result.EventCount | Should -Be 2
            $result.DuplicateRepresentationCount | Should -Be 0
        }
    }

    It 'preserves distinct payloads that share an identifier and timestamp' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $timestamp = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') { return [PSCustomObject]@{ total = 2; moreThanTotal = $false; searchedSince = 'test' } }
                return [PSCustomObject]@{
                    data = @(
                        [PSCustomObject]@{ _id = 'shared'; timestamp = $timestamp; detail = 'first' },
                        [PSCustomObject]@{ _id = 'shared'; timestamp = $timestamp; detail = 'second' }
                    )
                    hasNext = $false
                }
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'shared.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeTrue
            $result.EventCount | Should -Be 2
            $result.DuplicateRepresentationCount | Should -Be 0
        }
    }

    It 'fails closed on a missing activity timestamp' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') { return [PSCustomObject]@{ total = 1; moreThanTotal = $false; searchedSince = 'test' } }
                return [PSCustomObject]@{ data = @([PSCustomObject]@{ _id = 'missing' }); hasNext = $false }
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'missing.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeFalse
            $result.MissingTimestampCount | Should -Be 1
        }
    }

    It 'classifies authentication failures without retrying them' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            Mock Invoke-RestMethod {
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::Forbidden)
                throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('Forbidden', $response)
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'denied.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 3; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeFalse
            $result.FailureClass | Should -Be 'Authentication'
            $result.RetryCount | Should -Be 0
            Should -Invoke Invoke-RestMethod -Times 1 -Exactly
        }
    }

    It 'honors Retry-After when retrying a throttled request' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $script:RequestCount = 0
            Mock Start-Sleep {}
            Mock Invoke-RestMethod {
                $script:RequestCount++
                if ($script:RequestCount -eq 1) {
                    $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::TooManyRequests)
                    $response.Headers.RetryAfter = [System.Net.Http.Headers.RetryConditionHeaderValue]::new([timespan]::FromSeconds(7))
                    throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('Throttled', $response)
                }
                if ($Uri -like '*/count/') {
                    return [PSCustomObject]@{ total = 0; moreThanTotal = $false; searchedSince = 'test' }
                }
                return [PSCustomObject]@{ data = @(); hasNext = $false }
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'throttled.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 2; RetryDelaySeconds = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeTrue
            $result.RetryCount | Should -Be 1
            Should -Invoke Start-Sleep -Times 1 -Exactly -ParameterFilter { $Seconds -ge 7 }
        }
    }

    It 'retries transport and server failures before succeeding' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $script:RequestCount = 0
            Mock Start-Sleep {}
            Mock Invoke-RestMethod {
                $script:RequestCount++
                if ($script:RequestCount -eq 1) { throw [System.TimeoutException]::new('simulated timeout') }
                if ($script:RequestCount -eq 2) {
                    $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::InternalServerError)
                    throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('server failure', $response)
                }
                if ($Uri -like '*/count/') {
                    return [PSCustomObject]@{ total = 0; moreThanTotal = $false; searchedSince = 'test' }
                }
                return [PSCustomObject]@{ data = @(); hasNext = $false }
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'transient.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 3; RetryDelaySeconds = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeTrue
            $result.RetryCount | Should -Be 2
            Should -Invoke Start-Sleep -Times 2 -Exactly
            Should -Invoke Invoke-RestMethod -Times 4 -Exactly
        }
    }

    It 'uses created keyset pagination when one activity timestamp fills a complete page' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $from = [datetime]'2026-01-01T00:00:00Z'
            $expectedTimestampMilliseconds = [datetimeoffset]::new($from).ToUnixTimeMilliseconds()
            $firstCreated = $expectedTimestampMilliseconds + 1000
            $firstPage = @(
                for ($i = 0; $i -lt 250; $i++) {
                    [PSCustomObject]@{ _id = "dense-$i"; timestamp = $expectedTimestampMilliseconds; created = $firstCreated - $i }
                }
            )
            $oldestCreated = [long]$firstPage[-1].created
            $secondPage = @(
                $firstPage[-1],
                [PSCustomObject]@{ _id = 'dense-250'; timestamp = $expectedTimestampMilliseconds; created = $oldestCreated - 1 }
            )
            $script:ActivityRequest = 0
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') {
                    return [PSCustomObject]@{ total = 251; moreThanTotal = $false; searchedSince = 'test' }
                }
                $script:ActivityRequest++
                $request = $Body | ConvertFrom-Json
                if ($script:ActivityRequest -eq 1) {
                    $request.sortField | Should -Be 'date'
                    return [PSCustomObject]@{ data = $firstPage; hasNext = $true }
                }
                $request.sortField | Should -Be 'created'
                $request.filters.date.gte | Should -Be $expectedTimestampMilliseconds
                $request.filters.date.lte | Should -Be $expectedTimestampMilliseconds
                if ($script:ActivityRequest -eq 2) {
                    $request.filters.PSObject.Properties.Name | Should -Not -Contain 'created'
                    return [PSCustomObject]@{ data = $firstPage; hasNext = $true }
                }
                $request.filters.created.lte | Should -Be $oldestCreated
                return [PSCustomObject]@{ data = $secondPage; hasNext = $false }
            }

            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); Archived = $false; FileName = 'dense.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Error | Should -BeNullOrEmpty
            $result.Success | Should -BeTrue
            $result.EventCount | Should -Be 251
            $result.PageCount | Should -Be 3
            $result.RewindCount | Should -Be 2
            @(Get-Content -LiteralPath $result.FilePath) | Should -HaveCount 251
            Should -Invoke Invoke-RestMethod -Times 4 -Exactly
        }
    }

    It 'uses stable activity IDs to complete an archived dense timestamp' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $from = [datetime]'2025-01-01T00:00:00Z'
            $expectedTimestampMilliseconds = [datetimeoffset]::new($from).ToUnixTimeMilliseconds()
            $firstCreated = $expectedTimestampMilliseconds + 1000
            $firstPage = @(
                for ($i = 0; $i -lt 250; $i++) {
                    [PSCustomObject]@{ _id = "archived-$i"; timestamp = $expectedTimestampMilliseconds; created = $firstCreated - $i }
                }
            )
            $lastPage = @(
                [PSCustomObject]@{ _id = 'archived-250'; timestamp = $expectedTimestampMilliseconds; created = $firstCreated - 250 }
            )
            $ascendingFirstPage = @($firstPage[249..0])
            $script:ActivityRequest = 0
            $script:CountRequest = 0
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') {
                    $script:CountRequest++
                    $count = if ($script:CountRequest -eq 1) { 251 } else { 252 }
                    return [PSCustomObject]@{ total = $count; moreThanTotal = $false; searchedSince = 'test' }
                }
                $script:ActivityRequest++
                $request = $Body | ConvertFrom-Json
                if ($script:ActivityRequest -eq 1) {
                    $request.sortField | Should -Be 'date'
                    return [PSCustomObject]@{ data = $firstPage; hasNext = $true }
                }
                $request.sortField | Should -Be 'created'
                $request.filters.date.range[0].start | Should -Be $expectedTimestampMilliseconds
                $request.filters.date.range[0].end | Should -Be $expectedTimestampMilliseconds
                if ($request.skip -eq 0) {
                    $request.skip | Should -Be 0
                    $page = if ($request.sortDirection -eq 'asc') { $ascendingFirstPage } else { $firstPage }
                    return [PSCustomObject]@{ data = $page; hasNext = $true }
                }
                $request.skip | Should -Be 250
                return [PSCustomObject]@{ data = $lastPage; hasNext = $false }
            }

            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); Archived = $true; FileName = 'archived-dense.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Error | Should -BeNullOrEmpty
            $result.Success | Should -BeTrue
            $result.EventCount | Should -Be 251
            $result.PageCount | Should -Be 7
            $result.RewindCount | Should -Be 1
            @(Get-Content -LiteralPath $result.FilePath) | Should -HaveCount 251
            Should -Invoke Invoke-RestMethod -Times 9 -Exactly
        }
    }

    It 'fails closed when a recent created timestamp also fills a complete page' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $timestamp = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
            $created = $timestamp + 1000
            $events = @(for ($i = 0; $i -lt 250; $i++) { [PSCustomObject]@{ _id = "created-$i"; timestamp = $timestamp; created = $created } })
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') { return [PSCustomObject]@{ total = 251; moreThanTotal = $false; searchedSince = 'test' } }
                return [PSCustomObject]@{ data = $events; hasNext = $true }
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'dense-created.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeFalse
            $result.FailureClass | Should -Be 'UnpageableBoundary'
            $result.Error | Should -BeLike '*one created timestamp millisecond filled*'
        }
    }

    It 'fails closed when an archived stable identifier maps to different dense payloads' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $expectedTimestampMilliseconds = [datetimeoffset]::new([datetime]'2025-01-01T00:30:00Z').ToUnixTimeMilliseconds()
            $primaryEvents = @(for ($i = 0; $i -lt 250; $i++) { [PSCustomObject]@{ _id = "primary-$i"; timestamp = $expectedTimestampMilliseconds; created = ($expectedTimestampMilliseconds + 1000 - $i) } })
            $script:CountRequest = 0
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') {
                    $script:CountRequest++
                    return [PSCustomObject]@{ total = $(if ($script:CountRequest -eq 1) { 250 } else { 2 }); moreThanTotal = $false; searchedSince = 'test' }
                }
                $request = $Body | ConvertFrom-Json
                if ($request.sortField -eq 'date') {
                    return [PSCustomObject]@{ data = $primaryEvents; hasNext = $true }
                }
                return [PSCustomObject]@{
                    data = @(
                        [PSCustomObject]@{ _id = 'reused'; timestamp = $expectedTimestampMilliseconds; created = ($expectedTimestampMilliseconds + 2); detail = 'first' },
                        [PSCustomObject]@{ _id = 'reused'; timestamp = $expectedTimestampMilliseconds; created = ($expectedTimestampMilliseconds + 1); detail = 'second' }
                    )
                    hasNext = $false
                }
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2025-01-01Z'; ToDate = [datetime]'2025-01-01T01:00:00Z'; Archived = $true; FileName = 'dense-id-collision.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeFalse
            $result.Error | Should -BeLike '*different archived dense-timestamp payloads*'
            $result.FailureClass | Should -Be 'UnpageableBoundary'
        }
    }

    It 'fails when created cannot disambiguate a full activity timestamp page' {
        InModuleScope XDRInternals -Parameters @{ TestRoot = $TestDrive } {
            $timestamp = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
            $events = @(for ($i = 0; $i -lt 250; $i++) { [PSCustomObject]@{ _id = "same-$i"; timestamp = $timestamp } })
            Mock Invoke-RestMethod {
                if ($Uri -like '*/count/') { return [PSCustomObject]@{ total = 250; moreThanTotal = $false; searchedSince = 'test' } }
                return [PSCustomObject]@{ data = $events; hasNext = $false }
            }
            $worker = New-XdrCloudAppsActivityTimelineExportWorker
            $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'unpageable.ndjson' }
            $shared = @{ PartsPath = $TestRoot; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

            $result = & $worker $chunk $shared $status

            $result.Success | Should -BeFalse
            $result.FailureClass | Should -Be 'UnpageableBoundary'
        }
    }
}

Describe 'Export-XdrCloudAppsActivityTimeline orchestration' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
        }
        Mock New-XdrCloudAppsActivityTimelineExportWorker {
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$statusMap
                $filePath = Join-Path $sharedParameters.PartsPath ([string]$chunk.FileName)
                [System.IO.File]::WriteAllText($filePath, "{`"chunk`":$([int]$chunk.Index)}`n", [System.Text.UTF8Encoding]::new($false))
                [PSCustomObject]@{
                    Success = $true; ChunkIndex = [int]$chunk.Index; EventCount = 1L; ExpectedEventCount = 1L
                    CountIsLowerBound = $false; PageCount = 1; RetryCount = 0; RewindCount = 0
                    FileBytes = (Get-Item $filePath).Length; FileSha256 = (Get-FileHash $filePath).Hash.ToLowerInvariant()
                    MissingTimestampCount = 0L; BoundaryTimestampCount = 0L; ElapsedSeconds = 0.01
                    Error = $null; FailureClass = $null
                }
            }
        } -ModuleName XDRInternals
    }

    It 'rejects <_> nested filter levels before connecting or touching export state' -ForEach @(22, 103) {
        $filters = @{ value = 'old' }
        for ($i = 0; $i -lt $_; $i++) { $filters = @{ nested = $filters } }
        $request = @{ FromDate = '2026-01-01'; ToDate = '2026-01-01T01:00:00'; Filters = $filters }
        $path = Join-Path $TestDrive "deep-$_.ndjson"
        [IO.File]::WriteAllText($path, 'original')
        { Export-XdrCloudAppsActivityTimeline @request -Path $path -Force } | Should -Throw '*filter*'
        { Get-XdrCloudAppsActivityTimeline @request -CountOnly } | Should -Throw '*filter*'
        { Get-XdrCloudAppsActivityTimeline @request } | Should -Throw '*filter*'
        [IO.File]::ReadAllText($path) | Should -BeExactly 'original'
        Test-Path "$path.manifest.json" | Should -BeFalse
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Times 0 -Exactly
        Should -Invoke New-XdrCloudAppsActivityTimelineExportWorker -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'preserves unowned <_> on forced export' -ForEach @('parts', 'partial', 'manifest.json.partial') {
        $path = Join-Path $TestDrive "owned-$_.ndjson"
        $foreign = "$path.$_"
        if ($_ -eq 'parts') {
            $null = New-Item $foreign -ItemType Directory
            $foreign = Join-Path $foreign 'unrelated'
        }
        [IO.File]::WriteAllText($foreign, 'original')
        { Export-XdrCloudAppsActivityTimeline -FromDate '2026-01-01' -ToDate '2026-01-02' -Path $path -Force } | Should -Throw
        [IO.File]::ReadAllText($foreign) | Should -BeExactly 'original'
    }

    It 'never follows a linked manifest staging path' -Skip:$IsWindows {
        $path = Join-Path $TestDrive 'link.ndjson'
        $target = Join-Path $TestDrive 'sentinel'
        [IO.File]::WriteAllText($target, 'original')
        $null = New-Item -ItemType SymbolicLink -Path "$path.manifest.json.partial" -Target $target
        { Export-XdrCloudAppsActivityTimeline -FromDate '2026-01-01' -ToDate '2026-01-02' -Path $path } | Should -Throw
        [IO.File]::ReadAllText($target) | Should -BeExactly 'original'
    }

    It 'rejects <_> before reusing a validated export' -ForEach @('legacy state','changed destination','wrong part name','scalar filter','array fingerprint','failed publishing chunk','previous pagination') {
        $path = Join-Path $TestDrive "ownership-$_.ndjson"
        $request = @{ FromDate = '2026-01-01'; ToDate = '2026-01-02'; Path = $path; Filters = @{ ids = @('one') } }
        [IO.File]::WriteAllText($path, 'original')
        $null = Export-XdrCloudAppsActivityTimeline @request -Force
        $manifest = Get-Content "$path.manifest.json" -Raw | ConvertFrom-Json -AsHashtable
        switch ($_) {
            'previous pagination' { $manifest.PaginationStrategy = 'TimestampKeysetDenseFallbackV4' }
            { $_ -in @('array fingerprint', 'failed publishing chunk') } {
                $manifest.State = 'Publishing'
                $manifest.Summary.PartsRetained = $true
                [IO.File]::Move($path, "$path.partial")
                [IO.File]::WriteAllText($path, 'original')
                if ($_ -eq 'array fingerprint') {
                    $manifest.FilterFingerprint = @()
                    $request.Filters.ids = @('two')
                }
                else { $manifest.Chunks[0].Status = 'Failed' }
            }
            'legacy state' { $manifest.SchemaVersion = 1 }
            'changed destination' {
                $manifest.State = 'Publishing'
                [IO.File]::Move($path, "$path.partial")
                [IO.File]::WriteAllText($path, 'modified')
            }
            'wrong part name' { $manifest.Chunks[0].FileName = 'foreign.ndjson' }
            'scalar filter' { $request.Filters.ids = 'one' }
        }
        [IO.File]::WriteAllText("$path.manifest.json", ($manifest | ConvertTo-Json -Depth 30))
        $before = (Get-FileHash $path).Hash
        { Export-XdrCloudAppsActivityTimeline @request } | Should -Throw
        (Get-FileHash $path).Hash | Should -Be $before
    }

    It 'checks the entire <_> filter before recovering a forced publication' -ForEach @('keys', 'case-sensitive') {
        $path = Join-Path $TestDrive "filter-$_.ndjson"
        $nested = [hashtable]::new([StringComparer]::Ordinal)
        $nested['A'] = 'old'
        $nested['a'] = 'one'
        $filters = if ($_ -eq 'keys') { @{ keys = 'x'; ids = @('old') } } else { @{ ids = $nested } }
        $request = @{ FromDate = '2026-01-01'; ToDate = '2026-01-02'; Path = $path; Filters = $filters }
        [IO.File]::WriteAllText($path, 'original')
        $null = Export-XdrCloudAppsActivityTimeline @request -Force
        $manifest = Get-Content "$path.manifest.json" -Raw | ConvertFrom-Json -AsHashtable
        $manifest.State = 'Publishing'
        $manifest.Summary.PartsRetained = $true
        [IO.File]::Move($path, "$path.partial")
        [IO.File]::WriteAllText($path, 'original')
        [IO.File]::WriteAllText("$path.manifest.json", ($manifest | ConvertTo-Json -Depth 30))
        if ($_ -eq 'keys') { $filters.ids = @('different') }
        else { $nested['A'] = 'different' }
        { Export-XdrCloudAppsActivityTimeline @request } | Should -Throw '*does not match this request*'
        [IO.File]::ReadAllText($path) | Should -BeExactly 'original'
        Test-Path "$path.partial" | Should -BeTrue
    }

    It 'checks surviving parts and row counts for <_> without starting new workers' -ForEach @(
        'before rename', 'after rename', 'valid complete', 'wrong count', 'empty with count', 'changed part after rename', 'changed part complete', 'changed part', 'changed part with Force', 'final and partial'
    ) {
        $path = Join-Path $TestDrive "recover-$_.ndjson"
        $request = @{ FromDate = '2026-01-01'; ToDate = '2026-01-01T18:00:00'; Path = $path }
        [IO.File]::WriteAllText($path, 'original')
        $null = Export-XdrCloudAppsActivityTimeline @request -Force
        $manifest = Get-Content "$path.manifest.json" -Raw | ConvertFrom-Json -AsHashtable
        $manifest.State = 'Publishing'
        $manifest.Summary.PartsRetained = $true
        $null = New-Item "$path.parts" -ItemType Directory
        # An interrupted cleanup may leave only some of the original 8/0/8 bytes.
        $files = @()
        foreach ($chunk in $manifest.Chunks) {
            $part = Join-Path "$path.parts" $chunk.FileName
            $line = if ($chunk.Index -eq 1) { '' } else { '{"i":' + $chunk.Index + "}`n" }
            [IO.File]::WriteAllText($part, $line)
            $chunk.EventCount = [int]($line.Length -gt 0)
            $chunk.FileBytes = $line.Length
            $chunk.FileSha256 = (Get-FileHash $part).Hash
            $files += $part
        }
        [IO.File]::WriteAllText($path, "{`"i`":0}`n{`"i`":2}`n")
        $manifest.Summary.EventCount = 2
        $manifest.Summary.FileBytes = 16
        $manifest.Summary.FileSha256 = (Get-FileHash $path).Hash
        if ($_ -eq 'after rename') { [IO.File]::Delete($files[0]) }
        if ($_ -eq 'empty with count') {
            $manifest.Chunks[1].EventCount = 1
            $manifest.Chunks[0].EventCount = 0
        }
        if ($_ -eq 'wrong count') {
            $manifest.Chunks[2].EventCount = 8
            $manifest.Summary.EventCount = 9
        }
        if ($_ -like 'changed part*' -or $_ -eq 'final and partial') {
            [IO.File]::WriteAllText($part, "{`"i`":9}`n")
        }
        if ($_ -eq 'final and partial') { [IO.File]::Copy($path, "$path.partial") }
        elseif ($_ -like '*complete') { $manifest.State = 'Complete' }
        elseif ($_ -notlike '*after rename') {
            [IO.File]::Move($path, "$path.partial")
            [IO.File]::WriteAllText($path, 'original')
        }
        [IO.File]::WriteAllText("$path.manifest.json", ($manifest | ConvertTo-Json -Depth 30))
        if ($_ -in @('before rename','after rename','valid complete')) {
            $result = Export-XdrCloudAppsActivityTimeline @request
            $result.ResumedChunks | Should -Be 3
            (Get-FileHash $path).Hash | Should -Be $manifest.Summary.FileSha256
            Test-Path "$path.parts" | Should -BeFalse
        }
        else {
            $files += @($path, "$path.manifest.json")
            if (Test-Path "$path.partial") { $files += "$path.partial" }
            $hashes = (Get-FileHash -LiteralPath $files).Hash
            $request.Force = $_ -like '*Force'
            { Export-XdrCloudAppsActivityTimeline @request } | Should -Throw
            (Get-FileHash -LiteralPath $files).Hash | Should -Be $hashes
        }
        Should -Invoke New-XdrCloudAppsActivityTimelineExportWorker -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'preserves the retained parts when <_> bytes match the summary but not their ordered chunks' -ForEach @('Publishing', 'Complete') {
        $path = Join-Path $TestDrive "segments-$_.ndjson"
        $request = @{ FromDate = '2026-01-01'; ToDate = '2026-01-01T12:00:00'; Path = $path }
        $null = Export-XdrCloudAppsActivityTimeline @request
        $manifest = Get-Content "$path.manifest.json" -Raw | ConvertFrom-Json -AsHashtable
        $manifest.State = $_
        $manifest.Summary.PartsRetained = $true
        $null = New-Item "$path.parts" -ItemType Directory
        $lines = [IO.File]::ReadAllLines($path)
        foreach ($chunk in $manifest.Chunks) {
            [IO.File]::WriteAllText((Join-Path "$path.parts" $chunk.FileName), ($lines[$chunk.Index] + "`n"))
        }
        $file = $path
        if ($_ -eq 'Publishing') {
            $file = "$path.partial"
            [IO.File]::Move($path, $file)
        }
        [IO.File]::WriteAllText($file, ($lines[1] + "`n" + $lines[0] + "`n"))
        $manifest.Summary.FileSha256 = (Get-FileHash $file).Hash
        [IO.File]::WriteAllText("$path.manifest.json", ($manifest | ConvertTo-Json -Depth 30))
        { Export-XdrCloudAppsActivityTimeline @request } | Should -Throw
        @(Get-ChildItem "$path.parts") | Should -HaveCount 2
        Test-Path $file | Should -BeTrue
    }

    It 'rejects a same-length change to the merged partial' {
        InModuleScope XDRInternals {
            $script:cloudMerge = (Get-Command Merge-XdrTimelineNdjsonPart).ScriptBlock
        }
        Mock Merge-XdrTimelineNdjsonPart {
            param($Part, $DestinationPath)
            InModuleScope XDRInternals -Parameters @{ Part = $Part; DestinationPath = $DestinationPath } {
                & $script:cloudMerge -Part $Part -DestinationPath $DestinationPath
                $bytes = [IO.File]::ReadAllBytes($DestinationPath)
                $bytes[0] = 0
                [IO.File]::WriteAllBytes($DestinationPath, $bytes)
            }
        } -ModuleName XDRInternals
        $path = Join-Path $TestDrive 'tamper.ndjson'
        [IO.File]::WriteAllText($path, 'original')
        { Export-XdrCloudAppsActivityTimeline -FromDate '2026-01-01' -ToDate '2026-01-02' -Path $path -Force } | Should -Throw '*partial*'
        [IO.File]::ReadAllText($path) | Should -BeExactly 'original'
    }

    It 'does not overwrite a destination created during the merge' {
        InModuleScope XDRInternals {
            $script:cloudMerge = (Get-Command Merge-XdrTimelineNdjsonPart).ScriptBlock
        }
        Mock Merge-XdrTimelineNdjsonPart {
            param($Part, $DestinationPath)
            InModuleScope XDRInternals -Parameters @{ Part = $Part; DestinationPath = $DestinationPath } {
                & $script:cloudMerge -Part $Part -DestinationPath $DestinationPath
                [IO.File]::WriteAllText($DestinationPath.Replace('.partial', ''), 'concurrent')
            }
        } -ModuleName XDRInternals
        $path = Join-Path $TestDrive 'late.ndjson'
        { Export-XdrCloudAppsActivityTimeline -FromDate '2026-01-01' -ToDate '2026-01-02' -Path $path } | Should -Throw '*authorized replacement*'
        [IO.File]::ReadAllText($path) | Should -BeExactly 'concurrent'
    }

    It 'exports newest windows first and publishes a validated manifest' {
        $from = [datetime]'2026-01-01T00:00:00Z'
        $outputPath = Join-Path $TestDrive 'cloud-apps.ndjson'

        $result = Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $from.AddHours(7) -Path $outputPath
        $manifest = Get-Content -LiteralPath "$outputPath.manifest.json" -Raw | ConvertFrom-Json

        $result.TotalEvents | Should -Be 2
        $result.TotalChunks | Should -Be 2
        $manifest.State | Should -Be 'Complete'
        @(Get-Content -LiteralPath $outputPath) | Should -Be @('{"chunk":0}', '{"chunk":1}')
        (Get-FileHash -LiteralPath $outputPath).Hash.ToLowerInvariant() | Should -Be $result.FileSha256
        Test-Path -LiteralPath "$outputPath.parts" | Should -BeFalse
    }

    It 'splits a range crossing the archive boundary into both API routes' {
        $to = [datetime]::UtcNow.AddDays(-29)
        $from = [datetime]::UtcNow.AddDays(-31)
        $outputPath = Join-Path $TestDrive 'mixed.ndjson'

        $null = Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $to -Path $outputPath
        $manifest = Get-Content -LiteralPath "$outputPath.manifest.json" -Raw | ConvertFrom-Json

        @($manifest.Chunks | Where-Object Archived).Count | Should -BeGreaterThan 0
        @($manifest.Chunks | Where-Object { -not $_.Archived }).Count | Should -BeGreaterThan 0
    }

    It 'rejects a caller-supplied date filter' {
        $from = [datetime]'2026-01-01T00:00:00Z'
        { Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $from.AddHours(1) -Path (Join-Path $TestDrive 'date.ndjson') -Filters @{ date = @{ gte = 1 } } } |
            Should -Throw -ExpectedMessage '*cannot contain date*'
    }

    It 'rejects a created filter when the range includes archived activity' {
        $from = [datetime]::UtcNow.AddDays(-31)
        $to = [datetime]::UtcNow.AddDays(-30).AddHours(-1)

        { Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $to -Path (Join-Path $TestDrive 'archived-created.ndjson') -Filters @{ created = @{ gte = 1 } } } |
            Should -Throw -ExpectedMessage '*archived API does not support that filter*'
    }

    It 'rejects incompatible filter state on resume' {
        Mock New-XdrCloudAppsActivityTimelineExportWorker {
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$sharedParameters
                [void]$statusMap
                [PSCustomObject]@{
                    Success = $false; ChunkIndex = [int]$chunk.Index; EventCount = 0L; ExpectedEventCount = 0L
                    CountIsLowerBound = $false; PageCount = 0; RetryCount = 0; RewindCount = 0
                    FileBytes = 0L; FileSha256 = $null; MissingTimestampCount = 0L; BoundaryTimestampCount = 0L
                    ElapsedSeconds = 0.01; Error = 'stop after manifest creation'; FailureClass = 'PermanentHttp'
                }
            }
        } -ModuleName XDRInternals
        $from = [datetime]'2026-01-01T00:00:00Z'
        $outputPath = Join-Path $TestDrive 'incompatible.ndjson'
        { Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $from.AddHours(1) -Path $outputPath -Filters @{ app = @{ eq = @('One') } } } | Should -Throw

        { Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $from.AddHours(1) -Path $outputPath -Filters @{ app = @{ eq = @('Two') } } } |
            Should -Throw -ExpectedMessage '*does not match this request*'
    }

    It 'resumes validated completed parts after an interrupted export' {
        $script:ResumePhase = 1
        Mock New-XdrCloudAppsActivityTimelineExportWorker {
            if ($script:ResumePhase -eq 1) {
                return {
                    param($chunk, $sharedParameters, $statusMap)
                    [void]$statusMap
                    if ([int]$chunk.Index -eq 1) {
                        return [PSCustomObject]@{
                            Success = $false; ChunkIndex = 1; EventCount = 0L; ExpectedEventCount = 0L
                            CountIsLowerBound = $false; CountDelta = 0L; PageCount = 0; RetryCount = 0
                            RewindCount = 0; FileBytes = 0L; FileSha256 = $null; MissingTimestampCount = 0L
                            BoundaryTimestampCount = 0L; DuplicateRepresentationCount = 0L; ElapsedSeconds = 0.01
                            Error = 'simulated interruption'; FailureClass = 'PermanentHttp'
                        }
                    }
                    $filePath = Join-Path $sharedParameters.PartsPath ([string]$chunk.FileName)
                    [System.IO.File]::WriteAllText($filePath, "{`"chunk`":$([int]$chunk.Index)}`n", [System.Text.UTF8Encoding]::new($false))
                    return [PSCustomObject]@{
                        Success = $true; ChunkIndex = [int]$chunk.Index; EventCount = 1L; ExpectedEventCount = 1L
                        CountIsLowerBound = $false; CountDelta = 0L; PageCount = 1; RetryCount = 0
                        RewindCount = 0; FileBytes = (Get-Item $filePath).Length
                        FileSha256 = (Get-FileHash $filePath).Hash.ToLowerInvariant(); MissingTimestampCount = 0L
                        BoundaryTimestampCount = 0L; DuplicateRepresentationCount = 0L; ElapsedSeconds = 0.01
                        Error = $null; FailureClass = $null
                    }
                }
            }
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$statusMap
                $filePath = Join-Path $sharedParameters.PartsPath ([string]$chunk.FileName)
                [System.IO.File]::WriteAllText($filePath, "{`"chunk`":$([int]$chunk.Index)}`n", [System.Text.UTF8Encoding]::new($false))
                [PSCustomObject]@{
                    Success = $true; ChunkIndex = [int]$chunk.Index; EventCount = 1L; ExpectedEventCount = 1L
                    CountIsLowerBound = $false; CountDelta = 0L; PageCount = 1; RetryCount = 0
                    RewindCount = 0; FileBytes = (Get-Item $filePath).Length
                    FileSha256 = (Get-FileHash $filePath).Hash.ToLowerInvariant(); MissingTimestampCount = 0L
                    BoundaryTimestampCount = 0L; DuplicateRepresentationCount = 0L; ElapsedSeconds = 0.01
                    Error = $null; FailureClass = $null
                }
            }
        } -ModuleName XDRInternals
        $from = [datetime]'2026-01-01T00:00:00Z'
        $outputPath = Join-Path $TestDrive 'resume.ndjson'

        { Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $from.AddHours(13) -Path $outputPath } | Should -Throw
        $script:ResumePhase = 2
        $result = Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $from.AddHours(13) -Path $outputPath

        $result.TotalEvents | Should -Be 3
        $result.ResumedChunks | Should -Be 2
        @(Get-Content -LiteralPath $outputPath) | Should -Be @('{"chunk":0}', '{"chunk":1}', '{"chunk":2}')
    }

    It 'replans pending windows when resume crosses the moving archive boundary' {
        $script:ArchiveResumePhase = 1
        Mock New-XdrCloudAppsActivityTimelineExportWorker {
            if ($script:ArchiveResumePhase -eq 1) {
                return {
                    param($chunk, $sharedParameters, $statusMap)
                    [void]$sharedParameters
                    [void]$statusMap
                    [PSCustomObject]@{
                        Success = $false; ChunkIndex = [int]$chunk.Index; EventCount = 0L; ExpectedEventCount = 0L
                        CountIsLowerBound = $false; CountDelta = 0L; PageCount = 0; RetryCount = 0; RewindCount = 0
                        FileBytes = 0L; FileSha256 = $null; MissingTimestampCount = 0L; BoundaryTimestampCount = 0L
                        DuplicateRepresentationCount = 0L; ElapsedSeconds = 0.01
                        Error = 'simulated interruption'; FailureClass = 'PermanentHttp'
                    }
                }
            }
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$statusMap
                $filePath = Join-Path $sharedParameters.PartsPath ([string]$chunk.FileName)
                [System.IO.File]::WriteAllText($filePath, "{`"archived`":$(([bool]$chunk.Archived).ToString().ToLowerInvariant())}`n", [System.Text.UTF8Encoding]::new($false))
                [PSCustomObject]@{
                    Success = $true; ChunkIndex = [int]$chunk.Index; EventCount = 1L; ExpectedEventCount = 1L
                    CountIsLowerBound = $false; CountDelta = 0L; PageCount = 1; RetryCount = 0; RewindCount = 0
                    FileBytes = (Get-Item $filePath).Length; FileSha256 = (Get-FileHash $filePath).Hash.ToLowerInvariant()
                    MissingTimestampCount = 0L; BoundaryTimestampCount = 0L; DuplicateRepresentationCount = 0L
                    ElapsedSeconds = 0.01; Error = $null; FailureClass = $null
                }
            }
        } -ModuleName XDRInternals

        $boundary = [datetime]::UtcNow.AddDays(-30)
        $from = $boundary.AddHours(-1)
        $to = $boundary.AddHours(1)
        $outputPath = Join-Path $TestDrive 'archive-boundary-resume.ndjson'
        { Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $to -Path $outputPath } | Should -Throw

        $manifestPath = "$outputPath.manifest.json"
        $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -AsHashtable
        $pending = $manifest.Chunks[0]
        $pending.FromDateUtc = $from.ToString('o')
        $pending.ToDateUtc = $to.ToString('o')
        $pending.DurationTicks = ($to - $from).Ticks
        $pending.Archived = $false
        $pending.FileName = 'chunk_0000_recent_{0:yyyyMMddTHHmmssfffZ}_{1:yyyyMMddTHHmmssfffZ}.ndjson' -f $from, $to
        $pending.Status = 'Pending'
        $manifest.Chunks = @($pending)
        $manifest.ArchiveBoundaryUtc = $boundary.AddDays(-1).ToString('o')
        [System.IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 30), [System.Text.UTF8Encoding]::new($false))

        $script:ArchiveResumePhase = 2
        $result = Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $to -Path $outputPath
        $resumedManifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json

        $result.TotalChunks | Should -Be 2
        $result.ArchivedChunks | Should -Be 1
        @($resumedManifest.Chunks | Where-Object Archived).Count | Should -Be 1
        @($resumedManifest.Chunks | Where-Object { -not $_.Archived }).Count | Should -Be 1
        @(Get-Content -LiteralPath $outputPath) | Should -Be @('{"archived":false}', '{"archived":true}')
    }

    It 'preserves an existing final file when a forced replacement fails' {
        Mock New-XdrCloudAppsActivityTimelineExportWorker {
            return {
                param($chunk, $sharedParameters, $statusMap)
                [void]$sharedParameters
                [void]$statusMap
                [PSCustomObject]@{
                    Success = $false; ChunkIndex = [int]$chunk.Index; EventCount = 0L; ExpectedEventCount = 0L
                    CountIsLowerBound = $false; PageCount = 0; RetryCount = 0; RewindCount = 0
                    FileBytes = 0L; FileSha256 = $null; MissingTimestampCount = 0L; BoundaryTimestampCount = 0L
                    ElapsedSeconds = 0.01; Error = 'simulated failure'; FailureClass = 'PermanentHttp'
                }
            }
        } -ModuleName XDRInternals
        $from = [datetime]'2026-01-01T00:00:00Z'
        $outputPath = Join-Path $TestDrive 'existing.ndjson'
        Set-Content -LiteralPath $outputPath -Value 'original' -NoNewline

        { Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $from.AddHours(1) -Path $outputPath -Force } | Should -Throw

        Get-Content -LiteralPath $outputPath -Raw | Should -Be 'original'
    }

    It 'recovers a publishing manifest from a validated partial output' {
        $from = [datetime]'2026-01-01T00:00:00Z'
        $outputPath = Join-Path $TestDrive 'publishing.ndjson'
        $null = Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $from.AddHours(1) -Path $outputPath
        $manifestPath = "$outputPath.manifest.json"
        $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -AsHashtable
        $manifest.State = 'Publishing'
        $manifest.Summary.PartsRetained = $true
        [System.IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 30), [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::Move($outputPath, "$outputPath.partial")

        $result = Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $from.AddHours(1) -Path $outputPath

        $result.TotalEvents | Should -Be 1
        (Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json).State | Should -Be 'Complete'
        (Get-FileHash -LiteralPath $outputPath).Hash.ToLowerInvariant() | Should -Be $result.FileSha256
    }

    It 'refuses a completed final file whose hash no longer matches its manifest' {
        $from = [datetime]'2026-01-01T00:00:00Z'
        $outputPath = Join-Path $TestDrive 'invalid-final.ndjson'
        $null = Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $from.AddHours(1) -Path $outputPath
        [System.IO.File]::WriteAllText($outputPath, "changed`n", [System.Text.UTF8Encoding]::new($false))

        { Export-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $from.AddHours(1) -Path $outputPath } |
            Should -Throw -ExpectedMessage '*failed validation*'
    }
}
