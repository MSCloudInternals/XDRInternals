BeforeAll {
    . (Join-Path $PSScriptRoot '../helpers/Xdr.LiteralCommand.ps1')
    . (Join-Path $PSScriptRoot '../helpers/Xdr.TimelineTestHelpers.ps1')
    $module = Import-Module (Join-Path $PSScriptRoot '../../XDRInternals/XDRInternals.psd1') -Scope Local -PassThru
    $index = & (Join-Path $PSScriptRoot '../helpers/Xdr.PortalFunctionIndex.ps1')

    function Get-WorkerExpression {
        param($Command, $Variable)

        $assignments = @($index.Functions[$Command].Ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.VariablePath.UserPath -eq $Variable
        }, $true))
        $assignments.Count | Should -Be 1 -Because "$Command should define one $Variable assignment"
        $assignments[0].Right.Expression
    }

    function Find-WorkerRegistrationIssue {
        param([string[]]$Names, [scriptblock[]]$Workers)

        # A worker receives only the listed function definitions, without module aliases.
        $sources = [Collections.Generic.List[System.Management.Automation.Language.Ast]]::new()
        foreach ($worker in $Workers) { $sources.Add($worker.Ast) }
        foreach ($name in $Names) {
            $entry = $index.Functions[$name]
            if ($entry.Name -ne $name) {
                "Unknown worker function '$name'"
                continue
            }
            $sources.Add($entry.Ast)
        }
        foreach ($source in $sources) {
            foreach ($call in Get-XdrLiteralCommand $source) {
                if ($index.Functions.ContainsKey($call.Name) -and $call.Name -notin $Names) {
                    $extent = $call.Target.Extent
                    "$([IO.Path]::GetFileName($extent.File)):$($extent.StartLineNumber) missing worker registration '$($call.Name)'"
                }
            }
        }
    }
}

Describe '<Family> timeline runspace' -ForEach @(
    @{ Family = 'Identity'; Dependency = 'Get-XdrIdentityTimelineCeilingUnixSecond' }
    @{ Family = 'CloudApps'; Dependency = 'Test-XdrCloudAppsTimelineReplayLoss' }
) {
    BeforeAll {
        if ($Family -eq 'Identity') {
            $names = @(& $module { Get-XdrIdentityTimelineWorkerFunctionName })
            $worker = & $module { New-XdrIdentityTimelineExportWorker }
            $workers = @($worker)
        } else {
            $names = @(& $module { Get-XdrCloudAppsTimelineWorkerFunctionName })
            $worker = & $module { New-XdrCloudAppsActivityTimelineExportWorker }
            $getter = (Get-WorkerExpression 'Get-XdrCloudAppsActivityTimeline' 'executeChunk').ScriptBlock.GetScriptBlock()
            $retry = (Get-WorkerExpression 'Export-XdrCloudAppsActivityTimeline' 'retryWorker').ScriptBlock.GetScriptBlock()
            $workers = @($worker, $getter, $retry)
        }
    }

    It 'registers the literal dependencies of every worker and helper' {
        $issues = Find-WorkerRegistrationIssue $names $workers
        ($issues -join [Environment]::NewLine) | Should -BeNullOrEmpty
    }

    It 'reports the call site when <Dependency> is omitted' {
        $incomplete = $names | Where-Object { $_ -ne $Dependency }
        $issues = Find-WorkerRegistrationIssue $incomplete $workers
        ($issues -join [Environment]::NewLine) | Should -Match "\.ps1:\d+ missing worker registration '$Dependency'"
    }

    It 'rejects a registration without a function definition' {
        Find-WorkerRegistrationIssue ($names + 'Invoke-XdrMissingWorker') $workers |
            Should -BeExactly "Unknown worker function 'Invoke-XdrMissingWorker'"
    }

    It 'writes one event through the production pool with no worker errors' {
        $server = $client = $pool = $pipeline = $null
        $cancel = [Threading.CancellationTokenSource]::new()
        try {
            $server = Open-XdrTimelineLoopbackServer -Handler {
                param($Request)
                switch ($Request.Path) {
                    '/apiproxy/mdi/identity/userapiservice/timeline/mtp' {
                        @{ Body = '{"count":1,"data":[{"EventId":"identity","Timestamp":"2026-01-01T00:00:00Z"}],"errors":{}}' }
                    }
                    '/apiproxy/mcas/cas/api/v1/activities/count/' { @{ Body = '{"total":1,"moreThanTotal":false}' } }
                    '/apiproxy/mcas/cas/api/v1/activities/' {
                        @{ Body = '{"data":[{"_id":"cloud","timestamp":1767225600000,"created":1767225600003}],"hasNext":false}' }
                    }
                    default { @{ StatusCode = 404 } }
                }
            }
            $client = New-XdrTestLoopbackHttpClient -TargetBaseUrl $server.BaseUrl
            $from = [datetime]'2026-01-01T00:00:00Z'
            $chunk = @{ Index = 0; Attempt = 0; FromDate = $from; ToDate = $from.AddHours(1); FileName = "$Family.ndjson" }
            $shared = @{
                BaseUrl = $server.BaseUrl; PartsPath = $TestDrive; HttpClient = $client; HeadersData = @{}
                PageSize = 10; MaxRetries = 1; RequestTimeoutSeconds = 10; CancellationTokenSource = $cancel
                UserIdentifiers = @{ upn = 'user@example.invalid' }; Filters = @{}; MaxPagesPerChunk = 2
            }
            $status = [System.Collections.Concurrent.ConcurrentDictionary[int, object]]::new()
            $pool = & $module { param($list) New-XdrTimelineRunspacePool -ThrottleLimit 1 -FunctionNames $list } $names
            $pool.Open()
            $pipeline = [powershell]::Create()
            $pipeline.RunspacePool = $pool
            if ($Family -eq 'Identity') {
                $null = $pipeline.AddScript($worker.ToString())
            } else {
                $null = $pipeline.AddScript($getter.ToString()).AddParameter('WorkerText', $worker.ToString())
            }
            $null = $pipeline.AddParameter('Chunk', $chunk).AddParameter('SharedParameters', $shared).AddParameter('StatusMap', $status)
            $result = $pipeline.Invoke()
            $pipeline.Streams.Error | Should -BeNullOrEmpty
            $result.Count | Should -Be 1
            $result[0].Success | Should -BeTrue -Because $result[0].Error
            $result[0].EventCount | Should -Be 1
            $rows = @(Get-Content -LiteralPath (Join-Path $TestDrive $chunk.FileName) | ConvertFrom-Json)
            $rows.Count | Should -Be 1
            $requests = @($server.Requests.ToArray() | ForEach-Object { "$($_.Method) $($_.Path)" })
            if ($Family -eq 'Identity') {
                $rows[0].EventId | Should -BeExactly 'identity'
                $requests | Should -BeExactly @('POST /apiproxy/mdi/identity/userapiservice/timeline/mtp')
            } else {
                $rows[0]._id | Should -BeExactly 'cloud'
                $requests | Should -BeExactly @(
                    'POST /apiproxy/mcas/cas/api/v1/activities/count/'
                    'POST /apiproxy/mcas/cas/api/v1/activities/'
                )
            }
        } finally {
            if ($pipeline) { $pipeline.Dispose() }
            if ($pool) { $pool.Dispose() }
            if ($client) { $client.Dispose() }
            $cancel.Dispose()
            Close-XdrTimelineLoopbackServer $server
        }
    }
}

Describe 'Endpoint Device Timeline worker registration' {
    BeforeAll {
        # The exporter builds its own InitialSessionState and starts the worker by name.
        $exporter = 'Export-XdrEndpointDeviceTimeline'
        $names = (Get-WorkerExpression $exporter 'workerHelpers').SafeGetValue()
        $start = Get-WorkerExpression $exporter 'startChunkJob'
    }

    It 'dispatches a literal AddCommand target registered in the pool' {
        $calls = @($start.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
                $node.Member.Value -eq 'AddCommand'
        }, $true))
        $calls.Count | Should -Be 1
        $target = $calls[0].Arguments[0]
        $target | Should -BeOfType ([System.Management.Automation.Language.StringConstantExpressionAst])
        $names | Should -Contain $target.Value -Because "$exporter must register its AddCommand target"
    }

    It 'registers the literal dependencies of the worker functions' {
        $issues = Find-WorkerRegistrationIssue -Names $names
        ($issues -join [Environment]::NewLine) | Should -BeNullOrEmpty
    }

    It 'reports the page fetch call site when its registration is omitted' {
        $incomplete = $names | Where-Object { $_ -ne 'Invoke-XdrEndpointTimelinePageFetch' }
        $issues = Find-WorkerRegistrationIssue -Names $incomplete
        ($issues -join [Environment]::NewLine) | Should -Match "EndpointTimeline\.ps1:\d+ missing worker registration 'Invoke-XdrEndpointTimelinePageFetch'"
    }
}
