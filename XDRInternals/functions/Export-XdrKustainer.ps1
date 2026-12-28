function Export-XdrKustainer {
    <#
    .SYNOPSIS
        Exports pipeline data to a local Kusto emulator (Kustainer).

    .DESCRIPTION
        Accepts pipeline input, stages records as newline-delimited JSON, bootstraps the target
        tables and JSON mappings when needed, and ingests each batch with a synchronous
        inline command through the loopback emulator's management endpoint.

        When used with -TableName alone, the cmdlet creates a raw table with one Event:dynamic
        column. When used with -Source, it routes events to the same typed table profiles used by
        Export-XdrAzureDataExplorer.

    .PARAMETER Data
        The objects to export. Accepts pipeline input.

    .PARAMETER ClusterUri
        Optional loopback HTTP or HTTPS emulator endpoint.
        When omitted, uses the endpoint configured by Set-XdrKustainer.

    .PARAMETER Database
        Optional emulator database to receive the data. When omitted, uses the database configured
        by Set-XdrKustainer.

    .PARAMETER TableName
        The target table name. Mandatory when -Source isn't specified. With -Source, this is an
        optional fallback table for events that don't match a typed table profile.
        IdentityTimeline defaults to XDRIdentityTimelineOtherEvents, which retains the full
        record in its Event column. An unmatched event without a fallback causes an error.

    .PARAMETER Source
        Enables typed table routing based on ActionType or SourceTable.

    .PARAMETER MappingName
        Optional mapping name for raw-table mode. Defaults to <TableName>_EventMapping.

    .PARAMETER MaxBatchSizeMB
        Maximum serialized UTF-8 request body size in MB, including JSON framing and escaped
        record bytes. Defaults to 100 MB. Supports fractional values up to 256 MB.

    .PARAMETER RequestTimeout
        Client-side timeout for each ingestion request, in seconds. Defaults to 600 seconds.

    .PARAMETER TempPath
        Optional root path for temporary staging files.

    .PARAMETER KeepTempFiles
        Keeps temporary staging files after ingestion.

    .PARAMETER SkipBootstrap
        Skips the create-if-missing table and mapping bootstrap logic.

    .PARAMETER PassThru
        Outputs the original input objects after staging them for ingestion.

    .EXAMPLE
        Get-XdrEndpointDeviceTimeline -DeviceId "2bec169acc9def3ebd0bf8cdcbd9d16eb37e50e2" |
            Export-XdrKustainer -ClusterUri "http://localhost:8080" -Database "NetDefaultDB" -TableName "DeviceTimeline"

        Exports a device timeline to one raw table in the local emulator.

    .EXAMPLE
        Get-XdrEndpointDeviceTimeline -DeviceId "2bec169acc9def3ebd0bf8cdcbd9d16eb37e50e2" |
            Export-XdrKustainer -ClusterUri "http://localhost:8080" -Database "NetDefaultDB" -Source DeviceTimeline -Verbose

        Routes device timeline events into typed tables in the local emulator.

    .EXAMPLE
        Get-Content '.\large-export.ndjson' | ConvertFrom-Json |
            Export-XdrKustainer -TableName 'BulkEvents' -MaxBatchSizeMB 200

        Uses 200 MB inline requests for a large local bulk load.
    #>
    [CmdletBinding(DefaultParameterSetName = 'ManualTable')]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [object]$Data,

        [uri]$ClusterUri,

        [ValidatePattern('\A(?-i:[A-Za-z_][A-Za-z0-9_]{0,127})\z')]
        [string]$Database,

        [Parameter(ParameterSetName = 'ManualTable')]
        [Parameter(ParameterSetName = 'TypedSource')]
        [Alias('Table')]
        [ValidatePattern('\A(?-i:[A-Za-z_][A-Za-z0-9_]{0,127})\z')]
        [string]$TableName,

        [Parameter(Mandatory, ParameterSetName = 'TypedSource')]
        [ValidateSet('DeviceTimeline', 'IdentityTimeline', 'CloudAppsActivityTimeline', 'CloudAppsTimeline', 'Alert', 'Incident', 'Device', 'AdvancedHunting')]
        [string]$Source,

        [Parameter(ParameterSetName = 'ManualTable')]
        [ValidatePattern('\A(?-i:[A-Za-z_][A-Za-z0-9_]{0,127})\z')]
        [string]$MappingName,

        [ValidateRange(0.0625, 256.0)]
        [double]$MaxBatchSizeMB,

        [ValidateRange(1, 3600)]
        [int]$RequestTimeout = 600,

        [string]$TempPath,

        [switch]$KeepTempFiles,

        [switch]$SkipBootstrap,

        [switch]$PassThru
    )

    begin {
        $cleanupExport = {
            Clear-XdrAzureDataExplorerExportState `
                -TableStates $tableStates `
                -SessionStagingPath $sessionStagingPath `
                -KeepTempFiles:$KeepTempFiles `
                -CleanupCompleted ([ref]$cleanupCompleted)
        }
        try {
        $sessionStagingPath = $null
        $cleanupCompleted = $false
        $tableStates = @{}
        $isSourceMode = $PSCmdlet.ParameterSetName -eq 'TypedSource'

        if ($Source -eq 'IdentityTimeline' -and -not $TableName) {
            $TableName = 'XDRIdentityTimelineOtherEvents'
        }

        if (-not $isSourceMode -and [string]::IsNullOrWhiteSpace($TableName)) {
            throw 'Specify -TableName when -Source is not used.'
        }

        if (-not $ClusterUri -or [string]::IsNullOrWhiteSpace($Database)) {
            $configuredConnection = Get-XdrKustainerConnection
            if (-not $ClusterUri) {
                $ClusterUri = $configuredConnection.ClusterUri
            }
            if ([string]::IsNullOrWhiteSpace($Database)) {
                $Database = $configuredConnection.Database
            }
        }

        $normalizedClusterUri = Resolve-XdrKustainerEndpoint -ClusterUri $ClusterUri
        $effectiveMaxBatchSizeMB = if ($PSBoundParameters.ContainsKey('MaxBatchSizeMB')) { $MaxBatchSizeMB } else { 100.0 }

        if ($isSourceMode) {
            $catalog = Get-XdrAzureDataExplorerTableProfile
            if ($TableName -and $catalog.ContainsKey($TableName)) {
                throw 'Choose a raw fallback table name distinct from the typed XDR table names.'
            }
            $tableRouting = Get-XdrAzureDataExplorerTableRouting -Source $Source -Profiles $catalog
        }
        if ($TempPath) {
            $stagingRoot = Resolve-Path -LiteralPath $TempPath -ErrorAction Stop
            if ($stagingRoot.Provider.Name -ne 'FileSystem' -or -not [IO.Directory]::Exists($stagingRoot.ProviderPath)) {
                throw 'TempPath must be an existing filesystem directory.'
            }
            $sessionStagingPath = Join-Path $stagingRoot.ProviderPath ('XdrKustainer-' + [guid]::NewGuid().ToString('N'))
            if ([OperatingSystem]::IsWindows()) {
                $null = [IO.Directory]::CreateDirectory($sessionStagingPath)
            }
            else {
                $mode = [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite -bor [IO.UnixFileMode]::UserExecute
                $null = [IO.Directory]::CreateDirectory($sessionStagingPath, $mode)
            }
        }
        else {
            $sessionStagingPath = [IO.Directory]::CreateTempSubdirectory('XdrKustainer-').FullName
        }
        $utf8 = [System.Text.UTF8Encoding]::new($false)
        $maxBatchSizeBytes = [int64][math]::Floor($effectiveMaxBatchSizeMB * 1MB)

        $newTableState = {
            param(
                [Parameter(Mandatory)]
                [string]$TargetTableName,

                [Parameter(Mandatory)]
                [string]$TargetMappingName,

                $TargetProfile
            )

            $tableStagingPath = Join-Path $sessionStagingPath $TargetTableName
            $null = New-Item -ItemType Directory -Path $tableStagingPath -Force

            $prefix = Get-XdrKustainerInlinePrefix -TableName $TargetTableName -MappingName $TargetMappingName
            $header = ConvertTo-Json -InputObject @{ db = $Database; csl = $prefix } -Compress -WarningAction Stop

            return @{
                requestOverhead = $utf8.GetByteCount($header)
                batchCount      = 0
                confirmedCount  = 0
                tableName     = $TargetTableName
                mappingName   = $TargetMappingName
                profile       = $TargetProfile
                initialized   = $false
                writer        = $null
                jsonPath      = $null
                rawSizeBytes  = 0L
                batchSequence = 0
                recordCount   = 0
                stagingPath   = $tableStagingPath
            }
        }

        $closeStagedBatch = {
            param(
                [Parameter(Mandatory)]
                [hashtable]$TableState
            )

            if (-not $TableState.writer -or $TableState.rawSizeBytes -le 0) {
                return
            }

            $TableState.writer.Flush()
            $TableState.writer.Dispose()
            $TableState.writer = $null

            try {
                Send-XdrKustainerInlineIngestion -ClusterUri $normalizedClusterUri -Database $Database `
                    -TableName $TableState.tableName -MappingName $TableState.mappingName -FilePath $TableState.jsonPath `
                    -RequestTimeout $RequestTimeout -MaxRequestBytes $maxBatchSizeBytes
                $TableState.confirmedCount += $TableState.batchCount
                $TableState.batchCount = 0
            }
            catch {
                $message = "Kustainer confirmed $($TableState.confirmedCount) earlier records for '$($TableState.tableName)'. The batch of $($TableState.batchCount) records could not be confirmed. Inspect the destination before any resend."
                throw [InvalidOperationException]::new($message, $_.Exception)
            }

            if (-not $KeepTempFiles) {
                Remove-Item -LiteralPath $TableState.jsonPath -Force -ErrorAction SilentlyContinue
            }

            $TableState.jsonPath = $null
            $TableState.rawSizeBytes = 0L
        }

        if (-not $isSourceMode) {
            $resolvedMappingName = if ($PSBoundParameters.ContainsKey('MappingName')) { $MappingName } else { "${TableName}_EventMapping" }
            $tableStates[$TableName] = & $newTableState $TableName $resolvedMappingName $null


        }
        } catch {
            . $cleanupExport
            throw
        }
    }

    process {
        $recordCompleted = $false
        try {
        $targetTableName = $null
        $targetMappingName = $null
        $resolvedProfile = $null

        if ($isSourceMode) {
            $resolvedProfile = Resolve-XdrAzureDataExplorerTableProfile -Source $Source -InputEvent $Data -Routing $tableRouting
            if (-not $resolvedProfile) {
                if (-not $TableName) {
                    throw "No table profile matched this '$Source' event. Specify -TableName to supply a fallback destination."
                }

                $targetTableName = $TableName
                $targetMappingName = "${TableName}_EventMapping"
            }
            else {
                $targetTableName = $resolvedProfile.TableName
                $targetMappingName = "$($resolvedProfile.TableName)_EventMapping"
            }
        }
        else {
            $targetTableName = $TableName
            $targetMappingName = $resolvedMappingName
        }

        if (-not $tableStates.ContainsKey($targetTableName)) {
            $targetProfile = if ($resolvedProfile) { Get-XdrKustainerTableProfile -ResolvedProfile $resolvedProfile }
            $tableStates[$targetTableName] = & $newTableState $targetTableName $targetMappingName $targetProfile
        }

        $tableState = $tableStates[$targetTableName]

        $jsonLine = ConvertTo-Json -InputObject $Data -Depth 100 -Compress -WarningAction Stop
        if (-not $jsonLine.StartsWith('{', [StringComparison]::Ordinal)) {
            throw 'Kustainer inline export requires one JSON object per input record.'
        }
        $lineText = "$jsonLine`n"
        $escapedLine = ConvertTo-Json -InputObject $lineText -Compress -WarningAction Stop
        $lineByteCount = $utf8.GetByteCount($escapedLine) - 2
        if (($tableState.requestOverhead + $lineByteCount) -gt $maxBatchSizeBytes) {
            throw "The serialized request for one record exceeds the configured maximum of $maxBatchSizeBytes bytes."
        }

        if (-not $tableState.initialized -and -not $SkipBootstrap) {
            $initializeParams = @{
                ClusterUri  = $normalizedClusterUri
                Database    = $Database
                TableName   = $tableState.tableName
                MappingName = $tableState.mappingName
                PreserveExistingMapping = (-not $isSourceMode -and $PSBoundParameters.ContainsKey('MappingName'))
            }
            if ($tableState.profile) {
                $initializeParams['TableProfile'] = $tableState.profile
            }

            Initialize-XdrKustainerTable @initializeParams
            $tableState.initialized = $true
        }


        if ($tableState.rawSizeBytes -gt 0 -and ($tableState.requestOverhead + $tableState.rawSizeBytes + $lineByteCount) -gt $maxBatchSizeBytes) {
            & $closeStagedBatch $tableState
        }

        if (-not $tableState.writer) {
            $tableState.jsonPath = Join-Path $tableState.stagingPath ("{0:D6}.json" -f $tableState.batchSequence)
            $tableState.writer = [System.IO.StreamWriter]::new($tableState.jsonPath, $false, $utf8)
            $tableState.batchSequence++
        }

        $tableState.writer.Write($lineText)
        $tableState.rawSizeBytes += $lineByteCount
        $tableState.recordCount++
        $tableState.batchCount++

        if ($PassThru) {
            $Data
        }
        $recordCompleted = $true
        } catch {
            . $cleanupExport
            throw
        } finally {
            # Downstream pipeline cancellation bypasses catch and end.
            if (-not $recordCompleted) { . $cleanupExport }
        }
    }

    end {
        try {
        foreach ($tableState in $tableStates.Values) {
            & $closeStagedBatch $tableState
        }

        foreach ($tableState in $tableStates.Values) {
            if ($tableState.recordCount -gt 0) {
                Write-Verbose "Ingested $($tableState.recordCount) record(s) into Kustainer table '$($tableState.tableName)' using inline ingestion."
            }
        }
        } finally {
            . $cleanupExport
        }
    }
}
