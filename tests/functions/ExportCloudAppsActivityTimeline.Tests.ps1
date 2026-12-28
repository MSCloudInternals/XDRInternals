Describe 'Export-XdrCloudAppsActivityTimeline worker' {
    BeforeAll {
        $script:timelineTestModule = Get-Module XDRInternals | Select-Object -First 1
        . (Join-Path $PSScriptRoot '../helpers/Xdr.TimelineTestHelpers.ps1')

        function Invoke-TestCloudAppsWorker {
            param($Worker, $Chunk, $Shared, $Status, [scriptblock]$Handler, [hashtable]$State)

            $server = $client = $cancellation = $null
            try {
                $State.HandlerText = $Handler.ToString()
                $server = Open-XdrTimelineLoopbackServer -State $State -Handler {
                    param($Request, $State)
                    $response = & ([scriptblock]::Create($State.HandlerText)) $Request $State
                    if ($response.StatusCode -or $response.AbortConnection) { return $response }
                    if ($response -isnot [string]) { $response = ConvertTo-Json -InputObject $response -Depth 30 -Compress }
                    return @{ Body = $response }
                }
                $client = New-XdrTestLoopbackHttpClient -TargetBaseUrl $server.BaseUrl
                $cancellation = [Threading.CancellationTokenSource]::new()
                $Shared.HttpClient = $client
                $Shared.CancellationTokenSource = $cancellation
                $Shared.RetryDelaySeconds = 0
                $result = & $Worker $Chunk $Shared $Status
                $result | Add-Member -NotePropertyName RequestCount -NotePropertyValue $server.Requests.Count
                return $result
            }
            finally {
                if ($cancellation) { $cancellation.Dispose() }
                if ($client) { $client.Dispose() }
                Close-XdrTimelineLoopbackServer $server
            }
        }
    }

    It 'checks replay and response integrity for <_>' -ForEach @(
        'timestamp', 'recent dense', 'archived dense', 'created', 'page size one', 'list errors', 'count errors', 'invalid continuation', 'primary collision'
    ) {
        $scenario = [string]$_
        $from = [datetime]'2026-01-01T00:00:00Z'
        $t = [datetimeoffset]::new($from).ToUnixTimeMilliseconds()
        $a = @{ _id = 'A'; timestamp = $t; created = $t + 3 }
        $b = @{ _id = 'B'; timestamp = $t; created = $t + 2 }
        $c = @{ _id = 'C'; timestamp = $t; created = $t + 1 }
        if ($scenario -eq 'timestamp') { $a.timestamp += 3; $b.timestamp += 2; $c.timestamp++ }
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') {
                $count = @{ total = 2; moreThanTotal = $false }
                if ($State.Scenario -eq 'count errors') { $count.errors = @('partial') }
                if ($State.Scenario -eq 'page size one') { $count.total = 1 }
                return $count
            }
            $State.Page++
            if ($State.Scenario -eq 'invalid continuation') { return @{ data = @($State.a); hasNext = 'bad' } }
            if ($State.Scenario -eq 'primary collision') {
                $State.b._id = $State.a._id
                if ($State.Page -eq 1) { return @{ data = @($State.a, $State.b); hasNext = $true } }
                return @{ data = @($State.a, $State.c); hasNext = $false }
            }
            if ($State.Scenario -eq 'page size one') { return @{ data = @($State.a); hasNext = $false } }
            if ($State.Scenario -eq 'count errors') { return @{ data = @($State.a); hasNext = $false } }
            if ($State.Scenario -like '*errors') {
                return @{ data = @($State.a); hasNext = $false; errors = @('partial') }
            }
            if ($State.Page -eq 1 -or ($State.Scenario -eq 'created' -and $State.Page -eq 2)) {
                return @{ data = @($State.a, $State.b); hasNext = $true }
            }
            return @{ data = @($State.c); hasNext = $false }
        }
        $requestState = @{ a = $a; b = $b; c = $c; Scenario = $scenario; Page = 0 }
        $chunk = @{ Index = 0; Attempt = 1; FromDate = $from; ToDate = $from.AddHours(1); Archived = ($scenario -in @('archived dense', 'primary collision')); FileName = "scenario-$scenario.ndjson" }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 2; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100; MaxCountMismatchRestarts = 1 }
        if ($scenario -eq 'page size one') { $shared.PageSize = 1 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
        $result = Invoke-TestCloudAppsWorker -Worker (& $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }) -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState
        if ($scenario -eq 'page size one') {
            $result.Error | Should -BeNullOrEmpty
            $result.Success | Should -BeTrue
            $result.EventCount | Should -Be 1
        }
        else {
            $result.Success | Should -BeFalse
            if ($scenario -in @('primary collision','timestamp','recent dense','archived dense','created')) { $result.FailureClass | Should -Be 'UnpageableBoundary' }
            else { $result.FailureClass | Should -Be 'PartialResponse' }
            Test-Path (Join-Path $TestDrive $chunk.FileName) | Should -BeFalse
        }
    }

    It 'canonicalizes reordered activity properties for <_>' -ForEach @('deduplication', 'withheld replay') {
        $from = [datetime]'2026-01-01T00:00:00Z'
        $t = [datetimeoffset]::new($from).ToUnixTimeMilliseconds()
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') {
                return @{ total = $State.Total; moreThanTotal = $false }
            }
            $State.Page++
            $wire = '{"_id":"A","timestamp":' + $State.T + ',"details":{"b":2,"a":1},"Level":"High","level":"low"}'
            $reordered = '{"level":"low","Level":"High","details":{"a":1,"b":2},"timestamp":' + $State.T + ',"_id":"A"}'
            if ($State.Total -eq 1) { return ('{"data":[' + $wire + ',' + $reordered + '],"hasNext":false}') }
            if ($State.Page -eq 1) {
                $newer = '{"_id":"B","timestamp":' + ($State.T + 1) + '}'
                return ('{"data":[' + $newer + ',' + $wire + '],"hasNext":true}')
            }
            return ('{"data":[' + $reordered + '],"hasNext":false}')
        }
        $replay = $_ -eq 'withheld replay'
        $total = if ($replay) { 2 } else { 1 }
        $pageSize = if ($replay) { 2 } else { 3 }
        $fixture = @{ Page = 0; T = $t; Total = $total }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = @{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); FileName = "ordinal-$_.ndjson" }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; HeadersData = @{}; PageSize = $pageSize; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 10 }
        $status = [Collections.Concurrent.ConcurrentDictionary[int,object]]::new()
        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $fixture
        $result.Error | Should -BeNullOrEmpty
        $result.EventCount | Should -Be $total
        $result.CountDelta | Should -Be 0
        $lines = [IO.File]::ReadAllLines($result.FilePath)
        $lines | Should -HaveCount $total
        if ($replay) { $lines[-1] | Should -Match '^\{"level":"low","Level":"High","details":\{"a":1,"b":2\}' }
        else { $lines[0] | Should -Match '^\{"_id":"A".*"details":\{"b":2,"a":1\},"Level":"High","level":"low"\}$' }
    }

    It 'preserves a foreign <_> arriving during the worker request' -ForEach @('final part', 'partial') {
        $from = [datetime]'2026-01-01T00:00:00Z'
        $finalPath = Join-Path $TestDrive "collision-$_.ndjson"
        $path = if ($_ -eq 'partial') { "$finalPath.partial" } else { $finalPath }
        $fixture = @{ Path = $path; Timestamp = [datetimeoffset]::new($from).ToUnixTimeMilliseconds(); AtCount = $_ -eq 'partial' }
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') {
                if ($State.AtCount) { [IO.File]::WriteAllText($State.Path, 'foreign') }
                return @{ total = 1; moreThanTotal = $false }
            }
            [IO.File]::WriteAllText($State.Path, 'foreign')
            return @{ data = @(@{ timestamp = $State.Timestamp }); hasNext = $false }
        }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = @{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); FileName = [IO.Path]::GetFileName($finalPath) }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 10 }
        $status = [Collections.Concurrent.ConcurrentDictionary[int,object]]::new()
        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $fixture
        $result.Success | Should -BeFalse
        $result.FailureClass | Should -Be 'OwnershipCollision'
        [IO.File]::ReadAllText($path) | Should -BeExactly 'foreign'
        if ($fixture.AtCount) { [IO.File]::Exists($finalPath) | Should -BeFalse }
        else { [IO.File]::Exists("$finalPath.partial") | Should -BeFalse }
    }

    It 'preserves a same-length swapped partial on <_>' -Skip:$IsWindows -ForEach @('null-activity failure', 'valid completion') {
        $from = [datetime]'2026-01-01T00:00:00Z'
        $t = [datetimeoffset]::new($from).ToUnixTimeMilliseconds()
        $name = "swap-$_.ndjson"
        $partial = Join-Path $TestDrive "$name.partial"
        $fixture = @{
            Page = 0; FromMilliseconds = $t; FailOnNull = $_ -eq 'null-activity failure'
            Partial = $partial; Detached = "$partial.detached"
        }
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') {
                $total = if ($State.FailOnNull) { 2 } else { 1 }
                return @{ total = $total; moreThanTotal = $false }
            }
            $State.Page++
            $older = '{"timestamp":' + $State.FromMilliseconds + '}'
            $newer = '{"timestamp":' + ($State.FromMilliseconds + 1) + '}'
            if ($State.FailOnNull -and $State.Page -eq 1) {
                return ('{"data":[' + $newer + ',' + $older + '],"hasNext":true}')
            }
            [IO.File]::Move($State.Partial, $State.Detached)
            $length = if ($State.FailOnNull) { $newer.Length + 1 } else { $older.Length + 1 }
            [IO.File]::WriteAllText($State.Partial, ('X' * $length))
            if ($State.FailOnNull) { return '{"data":[null],"hasNext":false}' }
            return ('{"data":[' + $older + '],"hasNext":false}')
        }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = @{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); FileName = $name }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; HeadersData = @{}; PageSize = 2; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 10 }
        $status = [Collections.Concurrent.ConcurrentDictionary[int,object]]::new()
        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $fixture
        $result.Success | Should -BeFalse
        $result.FailureClass | Should -Be 'OwnershipCollision'
        [IO.File]::Exists((Join-Path $TestDrive $name)) | Should -BeFalse
        $detached = [IO.File]::ReadAllText($fixture.Detached)
        $detached | Should -Match '^\{"timestamp":\d+\}\s$'
        [IO.File]::ReadAllText($partial) | Should -BeExactly ('X' * $detached.Length)
    }

    It 'preserves Authentication errors when SharedParameters is an ordered dictionary with no CancellationTokenSource' {
        $from = [datetime]'2026-01-01T00:00:00Z'
        $handler = {
            param($Request, $State)
            [void]$Request; [void]$State
            return @{ StatusCode = 401; Body = '{"error":"unauthorized"}' }
        }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = @{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); FileName = 'auth-no-cts.ndjson' }
        $shared = [ordered]@{
            PartsPath             = $TestDrive
            BaseUrl               = 'https://security.microsoft.com'
            Filters               = @{}
            HeadersData           = @{}
            PageSize              = 250
            MaxRetries            = 1
            RequestTimeoutSeconds = 30
            MaxPagesPerChunk      = 10
        }
        $status = [Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State @{}
        $result.Success | Should -BeFalse
        $result.FailureClass | Should -Be 'Authentication'
        $result.Error | Should -Match '401|Authentication'
        $result.Error | Should -Not -Match 'null-valued expression'
    }

    It 'rejects a dense row outside <_> bounds' -ForEach @('refined lte', 'caller gte', 'caller gt', 'caller lt') {
        $from = [datetime]'2026-01-01T00:00:00Z'
        $t = [datetimeoffset]::new($from).ToUnixTimeMilliseconds()
        $scenario = [string]$_
        $filter = switch ($scenario) {
            'caller gte' { [PSCustomObject]@{ gte = $t + 1 } }
            'caller gt' { @{ gt = $t } }
            'caller lt' { @{ lt = $t + 3 } }
            default { @{ lte = $t + 3 } }
        }
        $fixture = @{ T = $t; Scenario = $scenario }
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') { return @{ total = 2; moreThanTotal = $false } }
            $payload = ConvertFrom-Json -InputObject $Request.Body
            $a = @{ _id = 'A'; timestamp = $State.T; created = $State.T + 3 }
            $b = @{ _id = 'B'; timestamp = $State.T; created = $State.T + 1 }
            if ($payload.sortField -eq 'date') { return @{ data = @($a, $b); hasNext = $true } }
            if ($State.Scenario -eq 'refined lte') {
                if ($payload.filters.created.lte -eq $State.T + 3) {
                    return @{ data = @($a, $b); hasNext = $true }
                }
                if ($payload.filters.created.lte -ne $State.T + 1) { throw 'Unexpected created cursor.' }
                $a.created = $State.T + 4
            }
            elseif ($State.Scenario -ne 'caller lt') { $a.created = $State.T }
            return @{ data = @($a); hasNext = $false }
        }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = @{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); FileName = "bounds-$scenario.ndjson" }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{ created = $filter }; HeadersData = @{}; PageSize = 2; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 10 }
        $status = [Collections.Concurrent.ConcurrentDictionary[int,object]]::new()
        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $fixture
        $result.Success | Should -BeFalse
        $result.FailureClass | Should -Be 'Protocol' -Because $result.Error
        $result.Error | Should -Match 'outside its effective created bounds'
    }

    It 'uses timestamp keyset pagination and writes every counted activity once' {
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
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') {
                return [PSCustomObject]@{ total = 251; moreThanTotal = $false; searchedSince = 'test' }
            }
            $State.ActivityRequest++
            if ($State.ActivityRequest -eq 1) {
                return [PSCustomObject]@{ data = $State.firstPage; hasNext = $true; performAsyncTotal = $true }
            }
            $payload = ConvertFrom-Json -InputObject $Request.Body
            if ($payload.filters.date.lte -ne $State.oldestTimestamp) { throw 'Unexpected Cloud Apps request.' }
            return [PSCustomObject]@{ data = $State.secondPage; hasNext = $false; performAsyncTotal = $true }
        }
        $requestState = @{ firstPage = $firstPage; oldestTimestamp = $oldestTimestamp; secondPage = $secondPage; ActivityRequest = 0 }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = $from; ToDate = $to; Archived = $false; FileName = 'part.ndjson' }
        $shared = @{
            PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}
            CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1
            RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100
        }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        $result.EventCount | Should -Be 251
        $result.ExpectedEventCount | Should -Be 251
        $result.PageCount | Should -Be 2
        $result.RewindCount | Should -Be 1
        @(Get-Content -LiteralPath $result.FilePath) | Should -HaveCount 251
        $result.RequestCount | Should -Be 3
    }

    It 'continues timestamp keyset pagination when a short page reports more data' {
        $from = [datetime]'2026-01-01T00:00:00Z'
        $newer = [datetimeoffset]::new($from.AddMinutes(40)).ToUnixTimeMilliseconds()
        $boundary = [datetimeoffset]::new($from.AddMinutes(30)).ToUnixTimeMilliseconds()
        $older = [datetimeoffset]::new($from.AddMinutes(20)).ToUnixTimeMilliseconds()
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') {
                return [PSCustomObject]@{ total = 3; moreThanTotal = $false; searchedSince = 'test' }
            }
            $State.ActivityRequest++
            if ($State.ActivityRequest -eq 1) {
                return [PSCustomObject]@{
                    data = @(
                        [PSCustomObject]@{ _id = 'newer'; timestamp = $State.newer },
                        [PSCustomObject]@{ _id = 'boundary'; timestamp = $State.boundary }
                    )
                    hasNext = $true
                }
            }
            $payload = ConvertFrom-Json -InputObject $Request.Body
            if ($payload.filters.date.lte -ne $State.boundary) { throw 'Unexpected Cloud Apps request.' }
            return [PSCustomObject]@{
                data = @(
                    [PSCustomObject]@{ _id = 'boundary'; timestamp = $State.boundary },
                    [PSCustomObject]@{ _id = 'older'; timestamp = $State.older }
                )
                hasNext = $false
            }
        }
        $requestState = @{ newer = $newer; boundary = $boundary; older = $older; ActivityRequest = 0 }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); Archived = $false; FileName = 'short-page.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        $result.EventCount | Should -Be 3
        $result.PageCount | Should -Be 2
        $result.RewindCount | Should -Be 1
        @(Get-Content -LiteralPath $result.FilePath) | Should -HaveCount 3
    }

    It 'preserves response keys that differ only by case' {
        $from = [datetime]'2026-01-01T00:00:00Z'
        $handler = {
            param($Request)
            if ($Request.Path -like '*/count/') {
                return [PSCustomObject]@{ total = 1; moreThanTotal = $false; searchedSince = 'test' }
            }
            return '{"data":[{"_id":"activity-1","timestamp":1767227400000,"level":"low","Level":"High"}],"hasNext":false,"performAsyncTotal":true}'
        }
        $requestState = @{}
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); Archived = $false; FileName = 'case.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState
        $line = Get-Content -LiteralPath $result.FilePath -Raw

        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        $line | Should -Match '"level":"low"'
        $line | Should -Match '"Level":"High"'
    }

    It 'uses the archived range filter for archived chunks' {
        $from = [datetime]'2025-01-01T00:00:00Z'
        $handler = {
            param($Request)
            $payload = ConvertFrom-Json -InputObject $Request.Body
            if (-not $payload.filters.date.range) { throw 'Unexpected Cloud Apps request.' }
            if ($payload.filters.date.PSObject.Properties.Name -contains 'gte') { throw 'Unexpected Cloud Apps request.' }
            if ($Request.Path -like '*/count/') {
                if ($Request.Path -notlike '*/archived_activities/count/') { throw 'Unexpected Cloud Apps request.' }
                return [PSCustomObject]@{ total = 0; moreThanTotal = $false; searchedSince = 'test' }
            }
            if ($Request.Path -notlike '*/archived_activities/') { throw 'Unexpected Cloud Apps request.' }
            return [PSCustomObject]@{ data = @(); hasNext = $false }
        }
        $requestState = @{}
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); Archived = $true; FileName = 'archived.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        $result.Archived | Should -BeTrue
        $result.EventCount | Should -Be 0
    }

    It 'rejects malformed <_> even at zero count after a retry' -ForEach @('null row', 'null data', 'null count', 'count array', 'list array', 'timestamp array') {
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') {
                if ($State.Scenario -eq 'count array') { return '[{"total":0,"moreThanTotal":false}]' }
                return @{ total = $(if ($State.Scenario -ne 'null count') { 0 }); moreThanTotal = $false }
            }
            if ($State.Scenario -eq 'list array') { return '[{"data":[],"hasNext":false}]' }
            if ($State.Scenario -eq 'timestamp array') { return '{"data":[{"timestamp":[1767227400000]}],"hasNext":false}' }
            $page = @{ data = @(); hasNext = $false }
            if ($State.Scenario -eq 'null data') { $page.data = $null }
            if ($State.Scenario -eq 'null row') { $page.data = @($null) }
            return $page
        }
        $requestState = @{ Scenario = [string]$_ }
        $chunk = @{ Index = 0; Attempt = 1; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'bad.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
        $result = Invoke-TestCloudAppsWorker -Worker (& $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }) -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState
        $result.Success | Should -BeFalse
        $result.FailureClass | Should -Be 'PartialResponse'
    }

    It 'validates <Format> at the inclusive start and exclusive end in the worker' -ForEach @(
        @{ Format = 'ISO'; Time = '2026-01-01T00:00:00.123Z'; Row = '{"timestamp":"2026-01-01T00:00:00.123Z"}' }
        @{ Format = 'epoch milliseconds'; Time = '2026-01-01T00:00:00.123Z'; Row = '{"date":1767225600123}' }
        @{ Format = 'epoch seconds'; Time = '2026-01-01T00:00:00Z'; Row = '{"timestamp":1767225600}' }
    ) {
        $from = ([datetime]$Time).ToUniversalTime()
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') { return @{ total = 1; moreThanTotal = $false } }
            return '{"data":[' + $State.Row + '],"hasNext":false}'
        }
        $requestState = @{ Row = $Row }
        $chunk = @{ Index = 0; FromDate = $from; ToDate = $from.AddMilliseconds(1); Archived = $false; FileName = "$Format.ndjson" }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState
        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        [IO.File]::ReadAllText($result.FilePath) | Should -BeExactly "$Row`n"

        $chunk.FromDate = $from.AddMilliseconds(-1)
        $chunk.ToDate = $from
        $chunk.FileName = "$Format-outside.ndjson"
        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState
        $result.Success | Should -BeFalse
        $result.Error | Should -Match 'outside its logical interval'
        Test-Path $result.FilePath | Should -BeFalse
    }

    It 'accepts an empty response only when the count is zero' {
        $handler = {
            param($Request)
            if ($Request.Path -like '*/count/') { return [PSCustomObject]@{ total = 0; moreThanTotal = $false; searchedSince = 'test' } }
            return [PSCustomObject]@{}
        }
        $requestState = @{}
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'empty.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        $result.EventCount | Should -Be 0
        (Get-Item -LiteralPath $result.FilePath).Length | Should -Be 0
    }

    It 'fails closed when the list does not match the count API' {
        $timestamp = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') { return [PSCustomObject]@{ total = 2; moreThanTotal = $false; searchedSince = 'test' } }
            return [PSCustomObject]@{ data = @([PSCustomObject]@{ _id = 'one'; timestamp = $State.timestamp }); hasNext = $false }
        }
        $requestState = @{ timestamp = $timestamp }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'mismatch.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Success | Should -BeFalse
        $result.FailureClass | Should -Be 'PartialResponse'
        Test-Path -LiteralPath $result.FilePath | Should -BeFalse
    }

    It 'records a persistent count overestimate after fresh-window retries are exhausted' {
        $timestamp = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') { return [PSCustomObject]@{ total = 2; moreThanTotal = $false; searchedSince = 'test' } }
            return [PSCustomObject]@{ data = @([PSCustomObject]@{ _id = 'one'; timestamp = $State.timestamp }); hasNext = $false }
        }
        $requestState = @{ timestamp = $timestamp }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'stable-mismatch.ndjson'; Attempt = 2 }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100; MaxCountMismatchRestarts = 2 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        $result.EventCount | Should -Be 1
        $result.ExpectedEventCount | Should -Be 2
        $result.CountDelta | Should -Be -1
    }

    It 'suppresses repeated stable activity representations before count validation' {
        $newer = [datetimeoffset]::new([datetime]'2026-01-01T00:40:00Z').ToUnixTimeMilliseconds()
        $older = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') { return [PSCustomObject]@{ total = 2; moreThanTotal = $false; searchedSince = 'test' } }
            return [PSCustomObject]@{
                data = @(
                    [PSCustomObject]@{ _id = 'one'; timestamp = $State.newer },
                    [PSCustomObject]@{ _id = 'one'; timestamp = $State.newer },
                    [PSCustomObject]@{ _id = 'two'; timestamp = $State.older }
                )
                hasNext = $false
            }
        }
        $requestState = @{ newer = $newer; older = $older }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'duplicates.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        $result.EventCount | Should -Be 2
        $result.DuplicateRepresentationCount | Should -Be 1
        @(Get-Content -LiteralPath $result.FilePath) | Should -HaveCount 2
    }

    It 'preserves unique activities returned beyond the count API snapshot' {
        $timestamp = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') { return [PSCustomObject]@{ total = 2; moreThanTotal = $false; searchedSince = 'test' } }
            return [PSCustomObject]@{
                data = @(
                    [PSCustomObject]@{ _id = 'one'; timestamp = $State.timestamp + 2 },
                    [PSCustomObject]@{ _id = 'two'; timestamp = $State.timestamp + 1 },
                    [PSCustomObject]@{ _id = 'three'; timestamp = $State.timestamp }
                )
                hasNext = $false
            }
        }
        $requestState = @{ timestamp = $timestamp }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'count-delta.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        $result.EventCount | Should -Be 3
        $result.ExpectedEventCount | Should -Be 2
        $result.CountDelta | Should -Be 1
    }

    It 'preserves identifier reuse at different timestamps' {
        $timestamp = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') { return [PSCustomObject]@{ total = 2; moreThanTotal = $false; searchedSince = 'test' } }
            return [PSCustomObject]@{
                data = @(
                    [PSCustomObject]@{ _id = 'reused'; timestamp = $State.timestamp + 1 },
                    [PSCustomObject]@{ _id = 'reused'; timestamp = $State.timestamp }
                )
                hasNext = $false
            }
        }
        $requestState = @{ timestamp = $timestamp }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'reused.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        $result.EventCount | Should -Be 2
        $result.DuplicateRepresentationCount | Should -Be 0
    }

    It 'preserves distinct payloads that share an identifier and timestamp' {
        $timestamp = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') { return [PSCustomObject]@{ total = 2; moreThanTotal = $false; searchedSince = 'test' } }
            return [PSCustomObject]@{
                data = @(
                    [PSCustomObject]@{ _id = 'shared'; timestamp = $State.timestamp; detail = 'first' },
                    [PSCustomObject]@{ _id = 'shared'; timestamp = $State.timestamp; detail = 'second' }
                )
                hasNext = $false
            }
        }
        $requestState = @{ timestamp = $timestamp }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'shared.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        $result.EventCount | Should -Be 2
        $result.DuplicateRepresentationCount | Should -Be 0
    }

    It 'fails closed on a missing activity timestamp' {
        $handler = {
            param($Request)
            if ($Request.Path -like '*/count/') { return [PSCustomObject]@{ total = 1; moreThanTotal = $false; searchedSince = 'test' } }
            return [PSCustomObject]@{ data = @([PSCustomObject]@{ _id = 'missing' }); hasNext = $false }
        }
        $requestState = @{}
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'missing.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Success | Should -BeFalse
        $result.MissingTimestampCount | Should -Be 1
    }

    It 'classifies authentication failures without retrying them' {
        $handler = {
            return @{ StatusCode = 403 }
        }
        $requestState = @{}
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'denied.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 3; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Success | Should -BeFalse
        $result.FailureClass | Should -Be 'Authentication'
        $result.RetryCount | Should -Be 0
        $result.RequestCount | Should -Be 1
    }

    It 'honors Retry-After when retrying a throttled request' {
        $handler = {
            param($Request, $State)
            $State.RequestCount++
            if ($State.RequestCount -eq 1) {
                return @{ StatusCode = 429; Headers = @{ 'Retry-After' = '1' } }
            }
            if ($Request.Path -like '*/count/') {
                return [PSCustomObject]@{ total = 0; moreThanTotal = $false; searchedSince = 'test' }
            }
            return [PSCustomObject]@{ data = @(); hasNext = $false }
        }
        $requestState = @{ RequestCount = 0 }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'throttled.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 2; RetryDelaySeconds = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        $result.RetryCount | Should -Be 1
        $result.ElapsedSeconds | Should -BeGreaterOrEqual 1
    }

    It 'retries transport and server failures before succeeding' {
        $handler = {
            param($Request, $State)
            $State.RequestCount++
            if ($State.RequestCount -eq 1) { return @{ AbortConnection = $true } }
            if ($State.RequestCount -eq 2) {
                return @{ StatusCode = 500 }
            }
            if ($Request.Path -like '*/count/') {
                return [PSCustomObject]@{ total = 0; moreThanTotal = $false; searchedSince = 'test' }
            }
            return [PSCustomObject]@{ data = @(); hasNext = $false }
        }
        $requestState = @{ RequestCount = 0 }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'transient.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 3; RetryDelaySeconds = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        $result.RetryCount | Should -Be 2
        $result.RequestCount | Should -Be 4
    }

    It 'uses created keyset pagination when one activity timestamp fills a complete page' {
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
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') {
                return [PSCustomObject]@{ total = 251; moreThanTotal = $false; searchedSince = 'test' }
            }
            $State.ActivityRequest++
            $payload = ConvertFrom-Json -InputObject $Request.Body
            if ($State.ActivityRequest -eq 1) {
                if ($payload.sortField -ne 'date') { throw 'Unexpected Cloud Apps request.' }
                return [PSCustomObject]@{ data = $State.firstPage; hasNext = $true }
            }
            if ($payload.sortField -ne 'created') { throw 'Unexpected Cloud Apps request.' }
            if ($payload.filters.date.gte -ne $State.expectedTimestampMilliseconds) { throw 'Unexpected Cloud Apps request.' }
            if ($payload.filters.date.lte -ne $State.expectedTimestampMilliseconds) { throw 'Unexpected Cloud Apps request.' }
            if ($State.ActivityRequest -eq 2) {
                if ($payload.filters.PSObject.Properties.Name -contains 'created') { throw 'Unexpected Cloud Apps request.' }
                return [PSCustomObject]@{ data = $State.firstPage; hasNext = $true }
            }
            if ($payload.filters.created.lte -ne $State.oldestCreated) { throw 'Unexpected Cloud Apps request.' }
            return [PSCustomObject]@{ data = $State.secondPage; hasNext = $false }
        }
        $requestState = @{ expectedTimestampMilliseconds = $expectedTimestampMilliseconds; firstPage = $firstPage; oldestCreated = $oldestCreated; secondPage = $secondPage; ActivityRequest = 0 }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); Archived = $false; FileName = 'dense.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        $result.EventCount | Should -Be 251
        $result.PageCount | Should -Be 3
        $result.RewindCount | Should -Be 2
        $expected = (($firstPage + @($secondPage[-1]) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress }) -join "`n") + "`n"
        [IO.File]::ReadAllText($result.FilePath) | Should -BeExactly $expected
        (Get-FileHash -LiteralPath $result.FilePath).Hash | Should -Be $result.FileSha256
        $result.RequestCount | Should -Be 4
    }

    It 'uses stable activity IDs to complete an archived dense timestamp' {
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
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') {
                $State.CountRequest++
                $count = if ($State.CountRequest -eq 1) { 251 } else { 252 }
                return [PSCustomObject]@{ total = $count; moreThanTotal = $false; searchedSince = 'test' }
            }
            $State.ActivityRequest++
            $payload = ConvertFrom-Json -InputObject $Request.Body
            if ($State.ActivityRequest -eq 1) {
                if ($payload.sortField -ne 'date') { throw 'Unexpected Cloud Apps request.' }
                return [PSCustomObject]@{ data = $State.firstPage; hasNext = $true }
            }
            if ($payload.sortField -ne 'created') { throw 'Unexpected Cloud Apps request.' }
            if ($payload.filters.date.range[0].start -ne $State.expectedTimestampMilliseconds) { throw 'Unexpected Cloud Apps request.' }
            if ($payload.filters.date.range[0].end -ne $State.expectedTimestampMilliseconds) { throw 'Unexpected Cloud Apps request.' }
            if ($payload.skip -eq 0) {
                $page = if ($payload.sortDirection -eq 'asc') { $State.ascendingFirstPage } else { $State.firstPage }
                return [PSCustomObject]@{ data = $page; hasNext = $true }
            }
            if ($payload.skip -ne 250) { throw 'Unexpected Cloud Apps request.' }
            return [PSCustomObject]@{ data = $State.lastPage; hasNext = $false }
        }
        $requestState = @{ expectedTimestampMilliseconds = $expectedTimestampMilliseconds; firstPage = $firstPage; lastPage = $lastPage; ascendingFirstPage = $ascendingFirstPage; ActivityRequest = 0; CountRequest = 0 }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = $from; ToDate = $from.AddHours(1); Archived = $true; FileName = 'archived-dense.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Error | Should -BeNullOrEmpty
        $result.Success | Should -BeTrue
        $result.EventCount | Should -Be 251
        $result.PageCount | Should -Be 7
        $result.RewindCount | Should -Be 1
        $expected = (($firstPage + $lastPage | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress }) -join "`n") + "`n"
        [IO.File]::ReadAllText($result.FilePath) | Should -BeExactly $expected
        (Get-FileHash -LiteralPath $result.FilePath).Hash | Should -Be $result.FileSha256
        $result.RequestCount | Should -Be 9
    }

    It 'fails closed when a recent created timestamp also fills a complete page' {
        $timestamp = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
        $created = $timestamp + 1000
        $events = @(for ($i = 0; $i -lt 250; $i++) { [PSCustomObject]@{ _id = "created-$i"; timestamp = $timestamp; created = $created } })
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') { return [PSCustomObject]@{ total = 251; moreThanTotal = $false; searchedSince = 'test' } }
            return [PSCustomObject]@{ data = $State.events; hasNext = $true }
        }
        $requestState = @{ events = $events }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'dense-created.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Success | Should -BeFalse
        $result.FailureClass | Should -Be 'UnpageableBoundary'
        $result.Error | Should -BeLike '*one created timestamp millisecond filled*'
    }

    It 'fails closed when an archived stable identifier maps to different dense payloads' {
        $expectedTimestampMilliseconds = [datetimeoffset]::new([datetime]'2025-01-01T00:30:00Z').ToUnixTimeMilliseconds()
        $primaryEvents = @(for ($i = 0; $i -lt 250; $i++) { [PSCustomObject]@{ _id = "primary-$i"; timestamp = $expectedTimestampMilliseconds; created = ($expectedTimestampMilliseconds + 1000 - $i) } })
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') {
                $State.CountRequest++
                return [PSCustomObject]@{ total = $(if ($State.CountRequest -eq 1) { 250 } else { 2 }); moreThanTotal = $false; searchedSince = 'test' }
            }
            $payload = ConvertFrom-Json -InputObject $Request.Body
            if ($payload.sortField -eq 'date') {
                return [PSCustomObject]@{ data = $State.primaryEvents; hasNext = $true }
            }
            return [PSCustomObject]@{
                data = @(
                    [PSCustomObject]@{ _id = 'reused'; timestamp = $State.expectedTimestampMilliseconds; created = ($State.expectedTimestampMilliseconds + 2); detail = 'first' },
                    [PSCustomObject]@{ _id = 'reused'; timestamp = $State.expectedTimestampMilliseconds; created = ($State.expectedTimestampMilliseconds + 1); detail = 'second' }
                )
                hasNext = $false
            }
        }
        $requestState = @{ expectedTimestampMilliseconds = $expectedTimestampMilliseconds; primaryEvents = $primaryEvents; CountRequest = 0 }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2025-01-01Z'; ToDate = [datetime]'2025-01-01T01:00:00Z'; Archived = $true; FileName = 'dense-id-collision.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Success | Should -BeFalse
        $result.Error | Should -BeLike '*different archived dense-timestamp payloads*'
        $result.FailureClass | Should -Be 'UnpageableBoundary'
    }

    It 'fails when created cannot disambiguate a full activity timestamp page' {
        $timestamp = [datetimeoffset]::new([datetime]'2026-01-01T00:30:00Z').ToUnixTimeMilliseconds()
        $events = @(for ($i = 0; $i -lt 250; $i++) { [PSCustomObject]@{ _id = "same-$i"; timestamp = $timestamp } })
        $handler = {
            param($Request, $State)
            if ($Request.Path -like '*/count/') { return [PSCustomObject]@{ total = 250; moreThanTotal = $false; searchedSince = 'test' } }
            return [PSCustomObject]@{ data = $State.events; hasNext = $false }
        }
        $requestState = @{ events = $events }
        $worker = & $script:timelineTestModule { New-XdrCloudAppsActivityTimelineExportWorker }
        $chunk = [PSCustomObject]@{ Index = 0; FromDate = [datetime]'2026-01-01Z'; ToDate = [datetime]'2026-01-01T01:00:00Z'; Archived = $false; FileName = 'unpageable.ndjson' }
        $shared = @{ PartsPath = $TestDrive; BaseUrl = 'https://security.microsoft.com'; Filters = @{}; CookieData = @(); HeadersData = @{}; PageSize = 250; MaxRetries = 1; RequestTimeoutSeconds = 30; MaxPagesPerChunk = 100 }
        $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()

        $result = Invoke-TestCloudAppsWorker -Worker $worker -Chunk $chunk -Shared $shared -Status $status -Handler $handler -State $requestState

        $result.Success | Should -BeFalse
        $result.FailureClass | Should -Be 'UnpageableBoundary'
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

    It 'publishes merged NDJSON with owner-only permissions' -Skip:$IsWindows {
        $path = Join-Path $TestDrive 'private-merge.ndjson'
        $null = Export-XdrCloudAppsActivityTimeline -FromDate '2026-01-01T00:00:00Z' -ToDate '2026-01-01T01:00:00Z' -Path $path
        if ([Environment]::Version.Major -ge 7) {
            [IO.File]::GetUnixFileMode($path) | Should -Be ([IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite)
        }
        elseif ($IsLinux) { (& stat -c '%a' $path) | Should -Be '600' }
        else { (& stat -f '%Lp' $path) | Should -Be '600' }
    }

    It 'checks free space on the destination mount before merging' -Skip:(-not $IsLinux -or -not [IO.Directory]::Exists('/dev/shm')) {
        $folder = Join-Path '/dev/shm' ('xdr-test-' + [guid]::NewGuid().ToString('N'))
        try {
            $null = [IO.Directory]::CreateDirectory($folder)
            $destinationFree = [IO.DriveInfo]::new($folder).AvailableFreeSpace
            $rootFree = [IO.DriveInfo]::new('/').AvailableFreeSpace
            if ([math]::Abs($destinationFree - $rootFree) -lt 128MB) {
                Set-ItResult -Skipped -Because 'The destination and root have similar available capacity.'
                return
            }
            $minimum = [long](($destinationFree + $rootFree) / 2)
            $claimed = [long][math]::Min($minimum - 64MB, $minimum / 1.05)
            Mock New-XdrCloudAppsActivityTimelineExportWorker {
                {
                    param($chunk, $sharedParameters, $statusMap)
                    [void]$statusMap
                    [PSCustomObject]@{
                        Success = $true; ChunkIndex = $chunk.Index; FileBytes = [long]$sharedParameters.Filters.testBytes
                        FileSha256 = ('0' * 64); EventCount = 0
                    }
                }
            } -ModuleName XDRInternals
            Mock Merge-XdrTimelineNdjsonPart { throw 'destination capacity accepted' } -ModuleName XDRInternals
            $expected = if ($destinationFree -gt $rootFree) { '*destination capacity accepted*' } else { '*requires at least*GiB free*' }
            {
                Export-XdrCloudAppsActivityTimeline -FromDate '2026-01-01T00:00:00Z' -ToDate '2026-01-01T01:00:00Z' `
                    -Filters @{ testBytes = $claimed } -Path (Join-Path $folder 'mount.ndjson')
            } | Should -Throw -ExpectedMessage $expected
        }
        finally {
            if ([IO.Directory]::Exists($folder)) { [IO.Directory]::Delete($folder, $true) }
        }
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
        $nested = ConvertFrom-Json -InputObject '{"A":"old","a":"one"}' -AsHashtable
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

    It 'loads a manifest with an optional false collision marker' {
        $path = Join-Path $TestDrive 'no-collision.ndjson'
        $request = @{ FromDate = '2026-01-01T00:00:00Z'; ToDate = '2026-01-01T01:00:00Z'; Path = $path }
        $null = Export-XdrCloudAppsActivityTimeline @request
        $manifest = ConvertFrom-Json -AsHashtable -InputObject ([IO.File]::ReadAllText("$path.manifest.json"))
        $manifest.Chunks[0].OwnershipCollision = $false
        [IO.File]::WriteAllText("$path.manifest.json", (ConvertTo-Json -InputObject $manifest -Depth 20))
        (Export-XdrCloudAppsActivityTimeline @request).ResumedChunks | Should -Be 1

        $manifest.Chunks[0].OwnershipCollision = 'false'
        [IO.File]::WriteAllText("$path.manifest.json", (ConvertTo-Json -InputObject $manifest -Depth 20))
        { Export-XdrCloudAppsActivityTimeline @request } | Should -Throw '*Invalid Cloud Apps chunk plan*'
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
