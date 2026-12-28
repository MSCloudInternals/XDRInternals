Describe 'Kustainer loopback and configuration' {
    BeforeEach {
        InModuleScope XDRInternals { $script:KustainerConnection = $null }
        Mock Invoke-XdrKustainerManagementCommand {
            @{ Tables = @(@{ Columns = @(@{ ColumnName = 'TableName' }); Rows = @() }) }
        } -ModuleName XDRInternals
    }

    It 'stores the verified loopback connection after a normal show tables request' {
        Set-XdrKustainer -ClusterUri 'http://127.0.0.1:8080' -Database 'SyntheticDB' -Confirm:$false
        InModuleScope XDRInternals { (Get-XdrKustainerConnection).Database | Should -BeExactly 'SyntheticDB' }
        Should -Invoke Invoke-XdrKustainerManagementCommand -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Command -eq '.show tables' }
    }

    It 'stops before connecting under WhatIf' {
        Set-XdrKustainer -ClusterUri 'http://localhost:8080' -Database 'SyntheticDB' -WhatIf
        Should -Invoke Invoke-XdrKustainerManagementCommand -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects endpoint <Endpoint> before any remote call' -ForEach @(
        @{ Endpoint = 'https://kustainer.example.test/' }
        @{ Endpoint = 'http://localhost.example.test:8080/' }
        @{ Endpoint = 'http://127.0.0.2:8080/' }
        @{ Endpoint = 'http://someone@localhost:8080/' }
        @{ Endpoint = 'http://localhost:8080/a/..' }
        @{ Endpoint = 'https://localhost:8080/?x=1' }
        @{ Endpoint = 'https://localhost:8080/#x' }
        @{ Endpoint = 'ftp://localhost:8080/' }
    ) {
        { Set-XdrKustainer -ClusterUri $Endpoint -Database 'SyntheticDB' -Confirm:$false } | Should -Throw '*loopback*'
        Should -Invoke Invoke-XdrKustainerManagementCommand -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'sends no portal token, ambient proxy or redirect to the selected origin' {
        Mock Invoke-RestMethod { @{ Tables = @() } } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $null = Invoke-XdrKustainerRestRequest -BaseUri 'https://[::1]:8443' -Path '/v1/rest/mgmt' -Body @{ db = 'SyntheticDB'; csl = '.show tables' }
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $NoProxy -and $MaximumRedirection -eq 0 -and -not $Headers.ContainsKey('Authorization')
        }
    }
}

Describe 'Kustainer response contracts' {
    It 'rejects malformed or unconfirmed query frames before publishing any rows' -ForEach @(
        @{ Variant = 'missing completion' }
        @{ Variant = 'null frame' }
        @{ Variant = 'explicit error' }
        @{ Variant = 'duplicate header' }
        @{ Variant = 'array frame type' }
        @{ Variant = 'array table kind' }
        @{ Variant = 'failed completion' }
        @{ Variant = 'cancelled completion' }
        @{ Variant = 'duplicate completion' }
        @{ Variant = 'multiple results' }
        @{ Variant = 'ragged row' }
        @{ Variant = 'case-distinct columns' }
    ) {
        InModuleScope XDRInternals -Parameters @{ Case = $Variant } {
            $header = @{ FrameType = 'DataSetHeader' }
            $result = @{ FrameType = 'DataTable'; TableKind = 'PrimaryResult'; Columns = @(@{ ColumnName = 'Value' }); Rows = @(,@(1)) }
            $end = @{ FrameType = 'DataSetCompletion'; HasErrors = $false; Cancelled = $false }
            $frames = @($header, $result, $end)
            switch ($Case) {
                'missing completion' { $frames = @($header, $result) }
                'null frame' { $frames = @($header, $result, $null, $end) }
                'explicit error' { $result.error = @{ Code = 'Synthetic' } }
                'duplicate header' { $frames = @($header, $header, $result, $end) }
                'array frame type' { $result.FrameType = @('DataTable') }
                'array table kind' { $result.TableKind = @('PrimaryResult') }
                'failed completion' { $end.HasErrors = $true }
                'cancelled completion' { $end.Cancelled = $true }
                'duplicate completion' { $frames = @($header, $result, $end, $end) }
                'multiple results' { $frames = @($header, $result, $result, $end) }
                'ragged row' { $result.Rows = @(,@(1, 2)) }
                'case-distinct columns' { $result.Columns = @(@{ ColumnName = 'A' }, @{ ColumnName = 'a' }); $result.Rows = @(,@(1, 2)) }
            }
            $seen = [Collections.Generic.List[object]]::new()
            { ConvertFrom-XdrKustainerResponse -Response $frames | ForEach-Object { $seen.Add($_) } } | Should -Throw
            $seen.Count | Should -Be 0
        }
    }

    It 'preserves Raw metadata and validates completion (HasErrors=<HasErrors>, Cancelled=<Cancelled>, Level=<Level>)' -ForEach @(
        @{ HasErrors = $false; Cancelled = $false; Level = 4 }
        @{ HasErrors = $true; Cancelled = $false; Level = 4 }
        @{ HasErrors = $false; Cancelled = $true; Level = 4 }
        @{ HasErrors = $false; Cancelled = $false; Level = 2 }
    ) {
        $script:rawQueryResponse = @(
            @{ FrameType = 'DataSetHeader'; IsProgressive = $false }
            foreach ($kind in 'PrimaryResult', 'PrimaryResult', 'QueryPlan', 'QueryTraceLog', 'QueryPerfLog') {
                @{
                    FrameType = 'DataTable'; TableKind = $kind
                    Columns = @(@{ ColumnName = 'Value'; ColumnType = 'string' })
                    Rows = @(,@("Fixture for $kind"))
                }
            }
            @{
                FrameType = 'DataTable'; TableKind = 'QueryCompletionInformation'
                Columns = @(@{ ColumnName = 'Level'; ColumnType = 'int' })
                Rows = @(,@($Level))
            }
            @{ FrameType = 'DataSetCompletion'; HasErrors = $HasErrors; Cancelled = $Cancelled }
        )
        Mock Invoke-XdrKustainerRestRequest { ,$script:rawQueryResponse } -ModuleName XDRInternals
        $target = @{ ClusterUri = 'http://localhost:8080'; Database = 'SyntheticDB'; Query = 'print 1'; Raw = $true }
        if ($HasErrors -or $Cancelled) {
            { Invoke-XdrKustainerQuery @target } | Should -Throw '*failed or was cancelled*'
        }
        elseif ($Level -lt 4) {
            { Invoke-XdrKustainerQuery @target } | Should -Throw '*completion information reported an error*'
        }
        else {
            $output = @(Invoke-XdrKustainerQuery @target)
            $output.Count | Should -Be 1
            ConvertTo-Json -InputObject $output[0] -Depth 6 -Compress |
                Should -BeExactly (ConvertTo-Json -InputObject $script:rawQueryResponse -Depth 6 -Compress)
        }
    }

    It 'returns the one completed PrimaryResult table as rows' {
        InModuleScope XDRInternals {
            $response = @(
                @{ FrameType = 'DataSetHeader' }
                @{ FrameType = 'DataTable'; TableKind = 'PrimaryResult'; Columns = @(@{ ColumnName = 'Value' }); Rows = @(,@(17)) }
                @{ FrameType = 'DataSetCompletion'; HasErrors = $false; Cancelled = $false }
            )
            (ConvertFrom-XdrKustainerResponse -Response $response).Value | Should -Be 17
        }
    }

    It 'rejects management responses without a validated single result' {
        InModuleScope XDRInternals {
            $result = @{ Columns = @(@{ ColumnName = 'Value' }); Rows = @(,@(1)) }
            { ConvertFrom-XdrKustainerResponse -Response @{ Tables = @($result,$result) } -Management } | Should -Throw
            { ConvertFrom-XdrKustainerResponse -Response @{ Tables = @($result); error = @{ Code = 'Synthetic' } } -Management } | Should -Throw
        }
    }

    It 'counts genuine zero rows as absence only with the expected metadata schema' {
        InModuleScope XDRInternals {
            $valid = @{ Tables = @(@{ Columns = @(@{ ColumnName = 'Name' }, @{ ColumnName = 'Mapping' }); Rows = @() }) }
            $bad = @{ Tables = @(@{ Columns = @(@{ ColumnName = 'Other' }); Rows = @() }) }
            Get-XdrKustainerMetadataRow -Response $valid -RequiredColumns @('Name','Mapping') | Should -BeNullOrEmpty
            { Get-XdrKustainerMetadataRow -Response $bad -RequiredColumns @('Name','Mapping') } | Should -Throw '*required column*'
        }
    }
}

Describe 'Kustainer inline export behavior' {
    BeforeEach {
        Mock Initialize-XdrKustainerTable {} -ModuleName XDRInternals
        Mock Send-XdrKustainerInlineIngestion {} -ModuleName XDRInternals
        $script:target = @{ ClusterUri = 'http://localhost:8080'; Database = 'SyntheticDB'; TempPath = $TestDrive; MaxBatchSizeMB = .0625 }
    }

    It 'routes typed identity events and retains full unmatched records in <Fallback>' -ForEach @(
        @{ Fallback = 'XDRIdentityTimelineOtherEvents'; Explicit = $false }
        @{ Fallback = 'XDRIdentityTimelineOtherEvents'; Explicit = $true }
        @{ Fallback = 'CallerFallback'; Explicit = $true }
    ) {
        $params = $script:target.Clone()
        if ($Explicit) { $params.TableName = $Fallback }
        $sources = 'CloudAppEvents', 'SignInEvents', 'Alerts', 'MDI', 'SentinelAnomaly', 'Unprofiled'
        $records = foreach ($source in $sources) {
            [pscustomobject]@{ SourceTable = $source; Detail = @{ Value = $source } }
        }
        $records | Export-XdrKustainer @params -Source IdentityTimeline -KeepTempFiles
        foreach ($source in $sources[0..2]) {
            Should -Invoke Send-XdrKustainerInlineIngestion -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                $TableName -eq "XDRIdentityTimeline$source"
            }
        }
        Should -Invoke Initialize-XdrKustainerTable -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $TableName -eq $Fallback -and $MappingName -eq "${Fallback}_EventMapping" -and -not $TableProfile
        }
        $payload = @(Get-ChildItem -LiteralPath $TestDrive -Recurse -Filter '*.json' |
            Where-Object { $_.Directory.Name -eq $Fallback } | Get-Content | ConvertFrom-Json)
        $payload.Count | Should -Be 3
        for ($i = 0; $i -lt $payload.Count; $i++) {
            $payload[$i].SourceTable | Should -BeExactly $sources[$i + 3]
            $payload[$i].Detail.Value | Should -BeExactly $sources[$i + 3]
        }
        Get-ChildItem -LiteralPath $TestDrive -Directory -Filter 'XdrKustainer-*' | Remove-Item -Recurse -Force
    }

    Context 'when a device event has no matching profile' {
        BeforeEach {
            # The shipped device profiles have a catch-all. Simulate a profile miss for one event.
            $script:deviceProfile = InModuleScope XDRInternals {
                (Get-XdrAzureDataExplorerTableProfile).XDRDeviceTimelineProcessEvents
            }
            Mock Resolve-XdrAzureDataExplorerTableProfile {
                if ($InputEvent.ActionType -eq 'ProcessCreated') { $script:deviceProfile }
            } -ModuleName XDRInternals
            $script:deviceRecords = @(
                [pscustomobject]@{ ActionType = 'ProcessCreated' }
                [pscustomobject]@{ ActionType = 'UnmappedAction' }
            )
        }

        It 'throws and removes staged records without ingesting' {
            $params = $script:target
            { $script:deviceRecords | Export-XdrKustainer @params -Source DeviceTimeline } |
                Should -Throw "No table profile matched this 'DeviceTimeline' event. Specify -TableName to supply a fallback destination."
            Should -Invoke Initialize-XdrKustainerTable -ModuleName XDRInternals -Exactly -Times 1
            Should -Invoke Send-XdrKustainerInlineIngestion -ModuleName XDRInternals -Exactly -Times 0
            Get-ChildItem -LiteralPath $TestDrive -Force | Should -BeNullOrEmpty
        }

        It 'routes a device event without a profile to the caller fallback' {
            $params = $script:target
            $script:deviceRecords | Export-XdrKustainer @params -Source DeviceTimeline -TableName CallerFallback
            foreach ($table in 'XDRDeviceTimelineProcessEvents', 'CallerFallback') {
                Should -Invoke Send-XdrKustainerInlineIngestion -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $TableName -eq $table }
            }
        }
    }

    It 'splits on encoded body bytes before the combined records can exceed the limit' {
        $params = $script:target
        @([pscustomobject]@{ Text = '"' * 12000 }, [pscustomobject]@{ Text = '\' * 12000 }) |
            Export-XdrKustainer @params -TableName RawEvents
        Should -Invoke Send-XdrKustainerInlineIngestion -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter { $MaxRequestBytes -eq 65536 }
    }

    It 'rejects an oversized or serializer-truncated single record before table mutation' {
        $params = $script:target
        { [pscustomobject]@{ Text = '"' * 40000 } | Export-XdrKustainer @params -TableName RawEvents } | Should -Throw '*serialized request*'
        $deep = @{ Leaf = 1 }
        for ($i = 0; $i -lt 105; $i++) { $deep = @{ Nested = $deep } }
        { $deep | Export-XdrKustainer @params -TableName RawEvents } | Should -Throw
        Should -Invoke Initialize-XdrKustainerTable -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Send-XdrKustainerInlineIngestion -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'stops after a possibly committed batch and reports earlier confirmation' {
        $params = $script:target
        Mock Send-XdrKustainerInlineIngestion { throw 'Synthetic ambiguous failure.' } -ModuleName XDRInternals -ParameterFilter { $FilePath -like '*000001.json' }
        { 1..4 | ForEach-Object { [pscustomobject]@{ Text = 'x' * 40000 } } | Export-XdrKustainer @params -TableName RawEvents } |
            Should -Throw "*confirmed 1 earlier records*batch of 1 records*"
        Should -Invoke Send-XdrKustainerInlineIngestion -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'keeps cloud routing and transform emulator-specific' {
        InModuleScope XDRInternals {
            $routing = Get-XdrAzureDataExplorerTableRouting -Source CloudAppsActivityTimeline
            $hosted = Resolve-XdrAzureDataExplorerTableProfile -Routing $routing -InputEvent @{ timestamp = 1 }
            $local = Get-XdrKustainerTableProfile -ResolvedProfile $hosted
            ($hosted.ColumnMappings | Where-Object Column -eq 'Date').Properties.Path | Should -BeExactly '$.date'
            ($local.ColumnMappings | Where-Object Column -eq 'Date').Properties.Transform | Should -BeExactly 'DateTimeFromUnixMilliseconds'
        }
    }

    Context 'with invocation-local typed routing' {
        BeforeEach {
            $catalogBuilder = InModuleScope XDRInternals { (Get-Command Get-XdrAzureDataExplorerTableProfile).ScriptBlock }
            $mappingAdapter = InModuleScope XDRInternals { (Get-Command Get-XdrKustainerTableProfile).ScriptBlock }
            Mock Get-XdrAzureDataExplorerTableProfile -MockWith $catalogBuilder -ModuleName XDRInternals
            Mock Get-XdrKustainerTableProfile -MockWith $mappingAdapter -ModuleName XDRInternals
        }

        It 'prepares <Timeline> once and preserves the staged bytes (SkipBootstrap=<Skip>)' -ForEach @(
            @{ Timeline = 'CloudAppsActivityTimeline'; Skip = $false }
            @{ Timeline = 'CloudAppsTimeline'; Skip = $true }
        ) {
            $params = $script:target
            $rows = 1..3 | ForEach-Object { [pscustomobject]@{ timestamp = 1700000000000L + $_; uid = "event-$_" } }
            $rows | Export-XdrKustainer @params -Source $Timeline -SkipBootstrap:$Skip -KeepTempFiles

            Should -Invoke Get-XdrAzureDataExplorerTableProfile -ModuleName XDRInternals -Exactly -Times 1
            Should -Invoke Send-XdrKustainerInlineIngestion -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                $TableName -eq 'XDRCloudAppsActivityTimeline' -and $MappingName -eq 'XDRCloudAppsActivityTimeline_EventMapping'
            }
            if ($Skip) {
                Should -Invoke Get-XdrKustainerTableProfile -ModuleName XDRInternals -Exactly -Times 0
                Should -Invoke Initialize-XdrKustainerTable -ModuleName XDRInternals -Exactly -Times 0
            }
            else {
                Should -Invoke Get-XdrKustainerTableProfile -ModuleName XDRInternals -Exactly -Times 1
                Should -Invoke Initialize-XdrKustainerTable -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                    $dateMapping = ($TableProfile.ColumnMappings | Where-Object Column -eq Date).Properties
                    $dateMapping.Path -ceq '$.timestamp' -and $dateMapping.Transform -ceq 'DateTimeFromUnixMilliseconds'
                }
            }
            $file = Get-ChildItem -LiteralPath $TestDrive -Recurse -Filter '*.json'
            $expected = $rows | ForEach-Object { "{`"timestamp`":$($_.timestamp),`"uid`":`"$($_.uid)`"}`n" }
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($file.FullName)) |
                Should -BeExactly ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(-join $expected)))
            Get-ChildItem -LiteralPath $TestDrive -Directory -Filter 'XdrKustainer-*' | Remove-Item -Recurse -Force
        }

        It 'adapts each device destination once across interleaved rows including the catch-all' {
            $params = $script:target
            'ProcessCreated', 'UnmappedAction', 'FileCreated', 'ProcessCreated', 'UnmappedAction' |
                ForEach-Object { [pscustomobject]@{ ActionType = $_ } } |
                Export-XdrKustainer @params -Source DeviceTimeline

            Should -Invoke Get-XdrAzureDataExplorerTableProfile -ModuleName XDRInternals -Exactly -Times 1
            Should -Invoke Get-XdrKustainerTableProfile -ModuleName XDRInternals -Exactly -Times 3
            foreach ($table in 'XDRDeviceTimelineProcessEvents', 'XDRDeviceTimelineOtherEvents', 'XDRDeviceTimelineFileEvents') {
                Should -Invoke Get-XdrKustainerTableProfile -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                    $ResolvedProfile.TableName -eq $table
                }
                Should -Invoke Send-XdrKustainerInlineIngestion -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                    $TableName -eq $table
                }
            }
        }
    }
}

Describe 'Kustainer inline receipt validation' {
    It 'rejects an unsuccessful or missing extent without a replay' -ForEach @(
        @{ Extent = '00000000-0000-0000-0000-000000000000'; Failed = $false; HasRow = $true }
        @{ Extent = '00000000-0000-0000-0000-000000000001'; Failed = $true; HasRow = $true }
        @{ Extent = '00000000-0000-0000-0000-000000000001'; Failed = $false; HasRow = $false }
        @{ Extent = @('00000000-0000-0000-0000-000000000001'); Failed = $false; HasRow = $true }
    ) {
        $fixture = Join-Path $TestDrive 'single.json'
        [IO.File]::WriteAllText($fixture, '{"fixture":1}')
        Mock Invoke-XdrKustainerRestRequest {
            $dataRows = if ($HasRow) { ,@(@($Extent, $Failed)) } else { ,@() }
            @{ Tables = @(@{ Columns = @(@{ ColumnName = 'ExtentId' }, @{ ColumnName = 'HasErrors' }); Rows = $dataRows }) }
        } -ModuleName XDRInternals
        InModuleScope XDRInternals -Parameters @{ FixturePath = $fixture } {
            { Send-XdrKustainerInlineIngestion -ClusterUri 'http://localhost:8080' -Database SyntheticDB -TableName RawEvents -MappingName TestMap -FilePath $FixturePath -MaxRequestBytes 65536 } |
                Should -Throw
        }
        Should -Invoke Invoke-XdrKustainerRestRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'does not start a request once final JSON body size exceeds the wire ceiling' {
        $fixture = Join-Path $TestDrive 'large.json'
        [IO.File]::WriteAllText($fixture, '"' * 40000)
        Mock Invoke-XdrKustainerRestRequest {} -ModuleName XDRInternals
        InModuleScope XDRInternals -Parameters @{ FixturePath = $fixture } {
            { Send-XdrKustainerInlineIngestion -ClusterUri 'http://localhost:8080' -Database SyntheticDB -TableName RawEvents -MappingName TestMap -FilePath $FixturePath -MaxRequestBytes 65536 } |
                Should -Throw '*byte limit*'
        }
        Should -Invoke Invoke-XdrKustainerRestRequest -ModuleName XDRInternals -Exactly -Times 0
    }
}

Describe 'Kustainer retry and bootstrap safeguards' {
    It 'retries a transient read but never retries a management request' {
        Mock Start-Sleep {} -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            $response = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::ServiceUnavailable)
            throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('Synthetic rate pressure.', $response)
        } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Invoke-XdrKustainerRestRequest -BaseUri 'http://localhost:8080' -Path '/v2/rest/query' -Body '{}' -RetryCount 3 } | Should -Throw
            { Invoke-XdrKustainerRestRequest -BaseUri 'http://localhost:8080' -Path '/v1/rest/mgmt' -Body '{}' -RetryCount 3 } | Should -Throw
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3 -ParameterFilter { $Uri.AbsolutePath -eq '/v2/rest/query' }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Uri.AbsolutePath -eq '/v1/rest/mgmt' }
        Should -Invoke Start-Sleep -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'validates native mapping metadata before permitting use (<Variant>)' -ForEach @(
        @{ Variant = 'valid' }
        @{ Variant = 'native empty datatype' }
        @{ Variant = 'array database' }
        @{ Variant = 'array table' }
        @{ Variant = 'wrapped mapping entry' }
        @{ Variant = 'nonordinal path' }
        @{ Variant = 'array schema database' }
    ) {
        Mock Invoke-XdrKustainerManagementCommand {
            if ($Command -like '.show table * schema as json') {
                $databaseIdentity = 'SyntheticDB'
                if ($Variant -eq 'array schema database') { $databaseIdentity = @($databaseIdentity) }
                @{ Tables = @(@{
                    Columns = @(@{ ColumnName = 'TableName' }, @{ ColumnName = 'Schema' }, @{ ColumnName = 'DatabaseName' })
                    Rows = @(,@('RawEvents', '{"Name":"RawEvents","OrderedColumns":[{"Name":"Event","CslType":"dynamic"}]}', $databaseIdentity))
                }) }
            }
            elseif ($Command -like '.show table * ingestion json mappings*') {
                $databaseIdentity = 'SyntheticDB'
                $tableIdentity = 'RawEvents'
                $mapping = '[{"column":"Event","path":"$","datatype":"dynamic"}]'
                switch ($Variant) {
                    'native empty datatype' { $mapping = $mapping.Replace('"datatype":"dynamic"', '"datatype":""') }
                    'array database' { $databaseIdentity = @($databaseIdentity) }
                    'array table' { $tableIdentity = @($tableIdentity) }
                    'wrapped mapping entry' { $mapping = '[' + $mapping + ']' }
                    'nonordinal path' { $mapping = $mapping.Replace('$', '$' + [char]0x200B) }
                }
                @{ Tables = @(@{
                    Columns = @(@{ ColumnName = 'Name' }, @{ ColumnName = 'Kind' }, @{ ColumnName = 'Mapping' }, @{ ColumnName = 'Database' }, @{ ColumnName = 'Table' })
                    Rows = @(,@('TestMap', 'Json', $mapping, $databaseIdentity, $tableIdentity))
                }) }
            }
            else { throw 'Unexpected management write.' }
        } -ModuleName XDRInternals
        InModuleScope XDRInternals -Parameters @{ IsValid = $Variant -in @('valid', 'native empty datatype') } {
            $initialize = { Initialize-XdrKustainerTable -ClusterUri 'http://localhost:8080' -Database SyntheticDB -TableName RawEvents -MappingName TestMap }
            if ($IsValid) { $initialize | Should -Not -Throw }
            else { $initialize | Should -Throw }
        }
        Should -Invoke Invoke-XdrKustainerManagementCommand -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Command -like '.create*' }
    }

    It 'never ingests into a <Mode> table after <Variant> metadata' -ForEach @(
        foreach ($mode in @('raw', 'typed')) {
            foreach ($variant in @('wrapped schema', 'wrapped properties', 'conflicting paths', 'incompatible datatype', 'whitespace datatype', 'array datatype')) {
                @{ Mode = $mode; Variant = $variant }
            }
        }
    ) {
        Mock Resolve-XdrAzureDataExplorerTableProfile {
            @{
                TableName = 'SyntheticTyped'
                Columns = @(@{ Name = 'Event'; Type = 'dynamic' })
                ColumnMappings = @(@{ Column = 'Event'; Properties = @{ Path = '$' } })
            }
        } -ModuleName XDRInternals
        Mock Invoke-XdrKustainerManagementCommand {
            $target = if ($Mode -eq 'raw') { 'RawEvents' } else { 'SyntheticTyped' }
            if ($Command -like '.show table * schema as json') {
                $schema = '{"Name":"' + $target + '","OrderedColumns":[{"Name":"Event","CslType":"dynamic"}]}'
                if ($Variant -eq 'wrapped schema') { $schema = '[' + $schema + ']' }
                @{ Tables = @(@{
                    Columns = @(@{ ColumnName = 'TableName' }, @{ ColumnName = 'Schema' }, @{ ColumnName = 'DatabaseName' })
                    Rows = @(,@($target, $schema, 'SyntheticDB'))
                }) }
            }
            elseif ($Command -like '.show table * ingestion json mappings*') {
                $mapping = switch ($Variant) {
                    'wrapped properties' { '[{"column":"Event","properties":[{"path":"$"}]}]' }
                    'conflicting paths' { '[{"column":"Event","path":"$.other","properties":{"path":"$"}}]' }
                    'incompatible datatype' { '[{"column":"Event","path":"$","datatype":"string"}]' }
                    'whitespace datatype' { '[{"column":"Event","path":"$","datatype":" "}]' }
                    'array datatype' { '[{"column":"Event","path":"$","datatype":[""]}]' }
                }
                @{ Tables = @(@{
                    Columns = @(@{ ColumnName = 'Name' }, @{ ColumnName = 'Kind' }, @{ ColumnName = 'Mapping' }, @{ ColumnName = 'Database' }, @{ ColumnName = 'Table' })
                    Rows = @(,@("${target}_EventMapping", 'Json', $mapping, 'SyntheticDB', $target))
                }) }
            }
            else { throw 'Unexpected management write.' }
        } -ModuleName XDRInternals
        Mock Send-XdrKustainerInlineIngestion {} -ModuleName XDRInternals
        $params = @{ ClusterUri = 'http://localhost:8080'; Database = 'SyntheticDB'; TempPath = $TestDrive }
        if ($Mode -eq 'raw') { $params += @{ TableName = 'RawEvents'; MappingName = 'RawEvents_EventMapping' } }
        else { $params.Source = 'DeviceTimeline' }
        $expectedError = switch ($Variant) {
            'wrapped schema' { '*invalid table schema*' }
            'wrapped properties' { '*invalid nested ingestion mapping properties*' }
            'conflicting paths' { '*conflicting flattened and nested*' }
            default { '*mapping data type incompatible*' }
        }
        { [pscustomobject]@{ ActionType = 'ProcessCreated' } | Export-XdrKustainer @params } | Should -Throw $expectedError
        Should -Invoke Invoke-XdrKustainerManagementCommand -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Command -like '.create*' }
        Should -Invoke Send-XdrKustainerInlineIngestion -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'does not treat empty malformed schema metadata as permission to create a table' {
        Mock Invoke-XdrKustainerManagementCommand {
            @{ Tables = @(@{ Columns = @(@{ ColumnName = 'Unrelated' }); Rows = @() }) }
        } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            { Initialize-XdrKustainerTable -ClusterUri 'http://localhost:8080' -Database SyntheticDB -TableName RawEvents -MappingName TestMap } |
                Should -Throw '*required column*'
        }
        Should -Invoke Invoke-XdrKustainerManagementCommand -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-XdrKustainerManagementCommand -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter { $Command -like '.create*' }
    }
}
