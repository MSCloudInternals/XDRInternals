BeforeAll {
    . (Join-Path $PSScriptRoot '..\helpers\Xdr.TimelineTestHelpers.ps1')
}

Describe 'Identity timeline page failure propagation' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrIdentityHeaders { @{} } -ModuleName XDRInternals
        Mock Get-XdrIdentityUser { [pscustomobject]@{ displayName = 'Synthetic'; ids = [pscustomobject]@{ upn = 'test@example.invalid' } } } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
        }
    }

    It 'treats a scheduled Retry-After as progress until its grace period expires' {
        $server = Open-XdrTimelineLoopbackServer -State @{ Calls = 0 } -Handler {
            param($request, $state)
            [void]$request
            if ($state.Calls++ -eq 0) {
                return @{ StatusCode = 429; Body = ''; Headers = @{ 'Retry-After' = '270' } }
            }
            return @{ StatusCode = 200; Body = '{}' }
        }
        try {
            InModuleScope XDRInternals -Parameters @{ BaseUrl = $server.BaseUrl } {
                $map = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
                Mock Start-Sleep {
                    $progress = $map[0]
                    ($progress.WaitingUntilUtc - $progress.UpdatedUtc).TotalSeconds | Should -Be 270
                    Test-XdrTimelineRecentWorkerProgress -Status $map.Values -UtcNow $progress.UpdatedUtc.AddSeconds(200) -RecentProgressSeconds 30 | Should -BeTrue
                    Test-XdrTimelineRecentWorkerProgress -Status $map.Values -UtcNow $progress.WaitingUntilUtc.AddSeconds(30) -RecentProgressSeconds 30 | Should -BeFalse
                }
                $client = New-XdrTimelineHttpClient
                try {
                    $result = Invoke-XdrTimelineJsonPost -Uri "$BaseUrl/timeline" -HttpClient $client -Headers @{} -RequestBodyJson '{}' -ChunkIndex 0 -StatusMap $map -MaxRetries 2
                    $result.Document.Dispose()
                    $result.RetryCount | Should -Be 1
                    $map[0].WaitingUntilUtc | Should -BeNullOrEmpty
                    Should -Invoke Start-Sleep -Times 1 -Exactly
                } finally {
                    $client.Dispose()
                }
            }
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It 'classifies cancellation during transport backoff and honors the deadline' {
        $server = Open-XdrTimelineLoopbackServer -Handler { @{ AbortConnection = $true } }
        try {
            InModuleScope XDRInternals -Parameters @{ BaseUrl = $server.BaseUrl } {
                $cts = [System.Threading.CancellationTokenSource]::new()
                $client = New-XdrTimelineHttpClient
                $realWait = (Get-Command Wait-XdrTimelineDelay).ScriptBlock
                Mock Wait-XdrTimelineDelay {
                    $cts.CancelAfter(100)
                    & $realWait -Seconds $Seconds -CancellationToken $CancellationToken -StatusMap $StatusMap -ChunkIndex $ChunkIndex
                }
                try {
                    $clock = [System.Diagnostics.Stopwatch]::StartNew()
                    {
                        Invoke-XdrTimelineJsonPost -Uri "$BaseUrl/timeline" -HttpClient $client -Headers @{} -RequestBodyJson '{}' -ChunkIndex 0 -MaxRetries 2 -RetryDelaySeconds 270 -CancellationToken $cts.Token -ErrorAction Stop
                    } | Should -Throw '*Cancelled|1|Chunk 0*request cancelled*'
                    $clock.Elapsed.TotalSeconds | Should -BeLessThan 10
                    Should -Invoke Wait-XdrTimelineDelay -Times 1 -Exactly
                } finally {
                    $client.Dispose()
                    $cts.Dispose()
                }
            }
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }

    It '<Cmdlet> handles <Scenario>' -ForEach @(
        foreach ($scenario in 'null', '429', 'empty', 'partial', 'recovered', 'dense',
            'emptyArrayErrors', 'emptyStringErrors', 'emptyObjectErrors', 'populatedArrayErrors',
            'populatedStringErrors', 'populatedObjectErrors', 'invalidScalarErrors') {
            @{ Cmdlet = 'Get-XdrIdentityUserTimeline'; Scenario = $scenario }
        }
    ) {
        $server = Open-XdrTimelineLoopbackServer -State @{ Scenario = $Scenario; Calls = 0 } -Handler {
            param($req, $st)
            $st.Calls++
            switch ($st.Scenario) {
                'emptyArrayErrors'      { return @{ StatusCode = 200; Body = '{"data":[],"count":0,"errors":[]}' } }
                'emptyStringErrors'     { return @{ StatusCode = 200; Body = '{"data":[],"count":0,"errors":""}' } }
                'emptyObjectErrors'     { return @{ StatusCode = 200; Body = '{"data":[],"count":0,"errors":{}}' } }
                'populatedArrayErrors'  { return @{ StatusCode = 200; Body = '{"data":[],"count":0,"errors":["failure"]}' } }
                'populatedStringErrors' { return @{ StatusCode = 200; Body = '{"data":[],"count":0,"errors":"failure"}' } }
                'populatedObjectErrors' { return @{ StatusCode = 200; Body = '{"data":[],"count":0,"errors":{"code":"failure"}}' } }
                'invalidScalarErrors'   { return @{ StatusCode = 200; Body = '{"data":[],"count":0,"errors":7}' } }
                'null'                  { return @{ StatusCode = 200; Body = 'null' } }
                'empty'                 { return @{ StatusCode = 200; Body = '{"data":[],"count":0,"errors":null}' } }
                'partial'               { return @{ StatusCode = 200; Body = '{"data":[],"count":2,"errors":null}' } }
                '429'                   { return @{ StatusCode = 429; Body = '{"error":"throttled"}'; Headers = @{ 'Retry-After' = '0' } } }
                'recovered' {
                    if ($st.Calls -eq 1) {
                        return @{ StatusCode = 429; Body = '{"error":"throttled"}'; Headers = @{ 'Retry-After' = '0' } }
                    }
                    return @{ StatusCode = 200; Body = '{"data":[],"count":0,"errors":null}' }
                }
                'dense' {
                    $q = $req.Body | ConvertFrom-Json
                    $bounds = $q.filters.Timeframe.between
                    $available = [Math]::Min([int]$q.count, 1001 - [int]$q.skip)
                    $events = @(if ($bounds[1] -ge 1767227400 -and $available -gt 0) {
                        for ($i = 0; $i -lt $available; $i++) {
                            @{ Timestamp = '2026-01-01T00:30:00Z'; EventId = "fixture-$($q.skip + $i)" }
                        }
                    })
                    return @{ StatusCode = 200; Body = (@{ data = $events; count = $events.Count; errors = $null } | ConvertTo-Json -Depth 10 -Compress) }
                }
            }
        }
        try {
            $baseUrl = $server.BaseUrl
            Mock New-XdrTimelineHttpClient {
                New-XdrTestLoopbackHttpClient -TargetBaseUrl $baseUrl -CookieData $CookieData
            } -ModuleName XDRInternals

            $arguments = @{
                Upn               = 'test@example.invalid'
                FromDate          = [datetime]'2026-01-01T00:00:00Z'
                ToDate            = [datetime]'2026-01-01T01:00:00Z'
                OutputPath        = $TestDrive
                MaxRetries        = if ($Scenario -eq 'recovered') { 2 } else { 1 }
                RetryDelaySeconds = 1
                ErrorAction       = 'Stop'
            }
            if ($Scenario -eq 'dense') { $arguments.PageSize = 1 }

            $invoke = { Get-XdrIdentityUserTimeline @arguments 6>$null }
            if ($Scenario -in 'empty', 'recovered', 'emptyArrayErrors', 'emptyStringErrors', 'emptyObjectErrors') {
                @(& $invoke) | Should -HaveCount 0
            } else {
                $invoke | Should -Throw -ExpectedMessage '*timeline*'
            }
        } finally {
            Close-XdrTimelineLoopbackServer $server
        }
    }
}
