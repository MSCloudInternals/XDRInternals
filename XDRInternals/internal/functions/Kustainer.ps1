function Resolve-XdrKustainerEndpoint {
    [CmdletBinding()]
    [OutputType([uri])]
    param([Parameter(Mandatory)][uri]$ClusterUri)

    if (-not $ClusterUri.IsAbsoluteUri -or
        $ClusterUri.OriginalString -notmatch '\Ahttps?://(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?/?\z' -or
        -not $ClusterUri.IsLoopback -or $ClusterUri.Port -lt 1) {
        throw 'Kustainer requires an absolute loopback HTTP or HTTPS endpoint without credentials, a path, query, or fragment.'
    }
    return [uri]$ClusterUri.GetLeftPart([UriPartial]::Authority)
}

function Get-XdrKustainerConnection {
    [CmdletBinding()]
    param()

    if (-not $script:KustainerConnection) {
        throw 'Kustainer connection not configured. Use Set-XdrKustainer or specify ClusterUri and Database.'
    }
    return $script:KustainerConnection
}

function Invoke-XdrKustainerRestRequest {
    [CmdletBinding()]
    [OutputType([object], [array])]
    param(
        [Parameter(Mandatory)][uri]$BaseUri,
        [Parameter(Mandatory)][ValidateSet('/v1/rest/mgmt', '/v2/rest/query')][string]$Path,
        [Parameter(Mandatory)]$Body,
        [ValidateRange(1, 3600)][int]$TimeoutSec = 300,
        [ValidateRange(1, 3)][int]$RetryCount = 1
    )

    $endpoint = Resolve-XdrKustainerEndpoint -ClusterUri $BaseUri
    $request = @{
        Uri                = [uri]::new($endpoint, $Path)
        Method             = 'Post'
        ContentType        = 'application/json; charset=utf-8'
        Headers            = @{ Accept = 'application/json'; 'x-ms-app' = 'XDRInternals' }
        Body               = if ($Body -is [string]) { $Body } else { ConvertTo-Json -InputObject $Body -Depth 100 -Compress -WarningAction Stop }
        NoProxy            = $true
        MaximumRedirection = 0
        TimeoutSec         = $TimeoutSec
        ErrorAction        = 'Stop'
    }

    for ($attempt = 1; $attempt -le $RetryCount; $attempt++) {
        try {
            $result = Invoke-RestMethod @request
            if ($result -is [string]) { $result = ConvertFrom-Json -InputObject $result -NoEnumerate -ErrorAction Stop }
            if ($result -is [array]) { ,$result } else { $result }
            return
        }
        catch {
            if ($Path -ne '/v2/rest/query' -or $attempt -ge $RetryCount -or
                $_.Exception -isnot [Microsoft.PowerShell.Commands.HttpResponseException] -or
                [int]$_.Exception.Response.StatusCode -notin @(429, 502, 503, 504)) {
                throw
            }
            Start-Sleep -Seconds $attempt
        }
    }
}

function Invoke-XdrKustainerManagementCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][uri]$ClusterUri,
        [Parameter(Mandatory)][string]$Database,
        [Parameter(Mandatory)][string]$Command,
        [ValidateRange(1, 3600)][int]$TimeoutSec = 300
    )
    Invoke-XdrKustainerRestRequest -BaseUri $ClusterUri -Path '/v1/rest/mgmt' -Body @{ db = $Database; csl = $Command } -TimeoutSec $TimeoutSec
}

function ConvertFrom-XdrKustainerTable {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)]$Table)

    if ($Table.Columns -isnot [array] -or $Table.Columns.Length -eq 0 -or $Table.Rows -isnot [array]) {
        throw 'Kustainer returned a malformed table schema or row collection.'
    }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $names = [Collections.Generic.List[string]]::new()
    foreach ($column in $Table.Columns) {
        if ($column.ColumnName -isnot [string] -or [string]::IsNullOrWhiteSpace($column.ColumnName) -or -not $seen.Add($column.ColumnName)) {
            throw 'Kustainer returned an invalid or ambiguous column name.'
        }
        $names.Add($column.ColumnName)
    }

    $rows = [Collections.Generic.List[object]]::new()
    foreach ($row in $Table.Rows) {
        if ($row -isnot [array] -or $row.Length -ne $names.Count) {
            throw 'Kustainer returned a row whose width does not match its schema.'
        }
        $fields = [ordered]@{}
        for ($i = 0; $i -lt $names.Count; $i++) { $fields.Add($names[$i], $row[$i]) }
        $rows.Add([pscustomobject]$fields)
    }
    return $rows.ToArray()
}

function Resolve-XdrKustainerManagementResult {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Response)

    $tables = $Response.Tables
    if ($Response -is [array] -or $tables -isnot [array] -or $tables.Length -lt 1) {
        throw 'Kustainer returned an invalid management response.'
    }
    if ($tables.Length -eq 1) {
        return @{ Result = $tables[0]; OtherResults = @() }
    }

    $descriptors = @(ConvertFrom-XdrKustainerTable -Table $tables[-1])
    if ($descriptors.Count -ne ($tables.Length - 1)) {
        throw 'Kustainer returned multiple management tables without a complete table of contents.'
    }

    $used = [Collections.Generic.HashSet[int]]::new()
    $results = [Collections.Generic.List[object]]::new()
    foreach ($entry in $descriptors) {
        if (($entry.Ordinal -isnot [int] -and $entry.Ordinal -isnot [long]) -or $entry.Ordinal -lt 0 -or
            $entry.Ordinal -ge ($tables.Length - 1) -or -not $used.Add([int]$entry.Ordinal) -or $entry.Kind -isnot [string]) {
            throw 'Kustainer returned an invalid management result descriptor.'
        }
        $table = $tables[$entry.Ordinal]
        switch -CaseSensitive ($entry.Kind) {
            'QueryResult' { $results.Add($table) }
            'QueryProperties' { $null = ConvertFrom-XdrKustainerTable -Table $table }
            'QueryStatus' {
                foreach ($row in @(ConvertFrom-XdrKustainerTable -Table $table)) {
                    if (($row.StatusCode -isnot [int] -and $row.StatusCode -isnot [long]) -or $row.StatusCode -lt 0 -or
                        $row.SeverityName -in @('Error', 'Fatal')) {
                        throw 'Kustainer reported a failed or unverified management operation.'
                    }
                }
            }
            default { throw 'Kustainer returned an unsupported management result descriptor.' }
        }
    }
    if ($results.Count -lt 1) { throw 'Kustainer did not identify a management result.' }
    return @{ Result = $results[0]; OtherResults = $results.GetRange(1, $results.Count - 1).ToArray() }
}

function ConvertFrom-XdrKustainerResponse {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param($Response,[switch]$Management)

    if ($Management) {
        $resolved = Resolve-XdrKustainerManagementResult -Response $Response
        if ($resolved.OtherResults.Count -gt 0) {
            throw 'Kustainer returned multiple management result tables. Use Raw to retain all tables.'
        }
        ConvertFrom-XdrKustainerTable -Table $resolved.Result
        return
    }

    if ($Response -isnot [array] -or $Response.Length -lt 2 -or $Response[0].FrameType -cne 'DataSetHeader') {
        throw 'Kustainer returned an invalid query data set.'
    }
    $completions = @($Response | Where-Object { $_.FrameType -ceq 'DataSetCompletion' })
    if ($completions.Count -ne 1 -or $Response[-1].FrameType -cne 'DataSetCompletion' -or
        $completions[0].HasErrors -isnot [bool] -or $completions[0].Cancelled -isnot [bool]) {
        throw 'Kustainer query did not return an unambiguous completion frame.'
    }
    if ($completions[0].HasErrors -or $completions[0].Cancelled) {
        throw 'Kustainer query failed or was cancelled. The response can be inspected with Raw.'
    }
    $primary = @($Response | Where-Object { $_.FrameType -ceq 'DataTable' -and $_.TableKind -ceq 'PrimaryResult' })
    if ($primary.Count -ne 1) {
        throw 'Kustainer expected exactly one PrimaryResult table. Use Raw to retain all tables.'
    }
    ConvertFrom-XdrKustainerTable -Table $primary[0]
}

function Get-XdrKustainerInlinePrefix {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$TableName,[Parameter(Mandatory)][string]$MappingName)
    return ".ingest inline into table $TableName with (format='multijson', ingestionMappingReference='$MappingName') <|`n"
}

function Send-XdrKustainerInlineIngestion {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][uri]$ClusterUri,
        [Parameter(Mandatory)][string]$Database,
        [Parameter(Mandatory)][string]$TableName,
        [Parameter(Mandatory)][string]$MappingName,
        [Parameter(Mandatory)][string]$FilePath,
        [ValidateRange(1,3600)][int]$RequestTimeout = 600,
        [Parameter(Mandatory)][long]$MaxRequestBytes
    )

    $prefix = Get-XdrKustainerInlinePrefix -TableName $TableName -MappingName $MappingName
    $json = [IO.File]::ReadAllText($FilePath, [Text.Encoding]::UTF8)
    $body = ConvertTo-Json -InputObject @{ db = $Database; csl = $prefix + $json } -Compress -WarningAction Stop
    if ([Text.Encoding]::UTF8.GetByteCount($body) -gt $MaxRequestBytes) {
        throw 'The serialized inline request exceeds the configured byte limit.'
    }

    $response = Invoke-XdrKustainerRestRequest -BaseUri $ClusterUri -Path '/v1/rest/mgmt' -Body $body -TimeoutSec $RequestTimeout
    $result = Resolve-XdrKustainerManagementResult -Response $response
    foreach ($failureTable in $result.OtherResults) {
        if (@(ConvertFrom-XdrKustainerTable -Table $failureTable).Count -gt 0 -or
            $failureTable.Columns.ColumnName -notcontains 'FailureKind') {
            throw 'Kustainer returned ingestion failures or unrecognized receipt tables.'
        }
    }
    $receipts = @(ConvertFrom-XdrKustainerTable -Table $result.Result)
    if ($receipts.Count -eq 0) { throw 'Kustainer did not confirm an ingestion extent.' }
    foreach ($entry in $receipts) {
        $extent = [guid]::Empty
        if ($entry.HasErrors -isnot [bool] -or $entry.HasErrors -or
            -not [guid]::TryParse([string]$entry.ExtentId, [ref]$extent) -or $extent -eq [guid]::Empty) {
            throw 'Kustainer returned an unsuccessful or unverified ingestion extent.'
        }
    }
}

function Get-XdrKustainerTableProfile {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][hashtable]$Profile)

    if ($Profile.TableName -ne 'XDRCloudAppsActivityTimeline') { return $Profile }

    $paths = @{
        Date = '$.timestamp'; RecordId = '$.uid'; UserName = '$.user.userName'; User = '$.user.userName'
        Account = '$.resolvedActor.id'; AppName = '$.rawDataJson.ApplicationName'; App = '$.appId'
        Service = '$.rawDataJson.Workload'; ActivityType = '$.mainInfo.prettyOperationName'; EventType = '$.eventTypeName'
        Action = '$.mainInfo.rawOperationName'; IpAddress = '$.device.clientIP'; Ip = '$.rawDataJson.IpAddress'
        Location = '$.location.city'; Country = '$.location.countryCode'
    }
    $copy = $Profile.Clone()
    $copy.ColumnMappings = @(foreach ($mapping in $Profile.ColumnMappings) {
        if ($paths.ContainsKey($mapping.Column)) {
            $properties = @{ Path = $paths[$mapping.Column] }
            if ($mapping.Column -eq 'Date') { $properties.Transform = 'DateTimeFromUnixMilliseconds' }
            @{ Column = $mapping.Column; Properties = $properties }
        }
        else { $mapping }
    })
    return $copy
}

function Get-XdrKustainerMetadataRow {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]$Response,
        [Parameter(Mandatory)][string[]]$RequiredColumns
    )

    $metadata = Resolve-XdrKustainerManagementResult -Response $Response
    if ($metadata.OtherResults.Count -gt 0) { throw 'Kustainer returned ambiguous schema or mapping metadata.' }
    $rows = @(ConvertFrom-XdrKustainerTable -Table $metadata.Result)
    foreach ($name in $RequiredColumns) {
        if ([Array]::IndexOf([string[]]@($metadata.Result.Columns.ColumnName), $name) -lt 0) {
            throw 'Kustainer schema or mapping metadata omitted a required column.'
        }
    }
    if ($rows.Count -gt 1) { throw 'Kustainer returned duplicate schema or mapping metadata.' }
    if ($rows.Count -eq 1) { return $rows[0] }
}

function Initialize-XdrKustainerTable {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][uri]$ClusterUri,
        [Parameter(Mandatory)][string]$Database,
        [Parameter(Mandatory)][string]$TableName,
        [Parameter(Mandatory)][string]$MappingName,
        [hashtable]$TableProfile,
        [switch]$PreserveExistingMapping
    )

    $connection = @{ ClusterUri = $ClusterUri; Database = $Database }
    $desired = if ($TableProfile) { @($TableProfile.Columns) } else { @(@{ Name = 'Event'; Type = 'dynamic' }) }
    $schemaResponse = Invoke-XdrKustainerManagementCommand @connection -Command ".show table $TableName schema as json"
    $schemaRow = Get-XdrKustainerMetadataRow -Response $schemaResponse -RequiredColumns @('TableName', 'Schema', 'DatabaseName')
    if ($null -eq $schemaRow) {
        $spec = ($desired | ForEach-Object { "$($_.Name):$($_.Type)" }) -join ', '
        $creation = Invoke-XdrKustainerManagementCommand @connection -Command ".create table $TableName ($spec)"
        $schemaRow = Get-XdrKustainerMetadataRow -Response $creation -RequiredColumns @('TableName', 'Schema', 'DatabaseName')
    }
    if ($null -eq $schemaRow -or $schemaRow.TableName -cne $TableName -or $schemaRow.DatabaseName -cne $Database -or
        $schemaRow.Schema -isnot [string] -or [string]::IsNullOrWhiteSpace($schemaRow.Schema)) {
        throw 'Kustainer returned invalid metadata for the requested table.'
    }

    $schema = ConvertFrom-Json -InputObject $schemaRow.Schema -ErrorAction Stop
    if ($schema.Name -cne $TableName -or $schema.OrderedColumns -isnot [array] -or $schema.OrderedColumns.Length -eq 0) {
        throw 'Kustainer returned an invalid table schema.'
    }
    $columns = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    foreach ($column in $schema.OrderedColumns) {
        if ($column.Name -isnot [string] -or [string]::IsNullOrWhiteSpace($column.Name) -or $column.CslType -isnot [string] -or
            [string]::IsNullOrWhiteSpace($column.CslType) -or -not $columns.TryAdd($column.Name, $column.CslType)) {
            throw 'Kustainer returned a malformed or duplicate schema column.'
        }
    }
    foreach ($column in $desired) {
        if (-not $columns.ContainsKey($column.Name) -or $columns[$column.Name] -ine $column.Type) {
            throw "Kustainer table '$TableName' has a missing or incompatible '$($column.Name)' column."
        }
    }

    $mapping = if ($TableProfile) { @($TableProfile.ColumnMappings) } else { @(@{ Column = 'Event'; Properties = @{ Path = '$' } }) }
    $current = Invoke-XdrKustainerManagementCommand @connection -Command ".show table $TableName ingestion json mappings | where Name == '$MappingName'"
    $mappingRow = Get-XdrKustainerMetadataRow -Response $current -RequiredColumns @('Name', 'Kind', 'Mapping', 'Database', 'Table')
    $created = $null -eq $mappingRow
    if ($created) {
        $wireMapping = @(foreach ($entry in $mapping) {
            $properties = @{ path = $entry.Properties.Path }
            if ($entry.Properties.ContainsKey('Transform')) { $properties['transform'] = $entry.Properties.Transform }
            @{ column = $entry.Column; properties = $properties }
        })
        $json = ConvertTo-Json -InputObject $wireMapping -Depth 10 -Compress -WarningAction Stop
        $creation = Invoke-XdrKustainerManagementCommand @connection -Command ".create table $TableName ingestion json mapping '$MappingName' '$json'"
        $mappingRow = Get-XdrKustainerMetadataRow -Response $creation -RequiredColumns @('Name', 'Kind', 'Mapping', 'Database', 'Table')
    }
    if ($null -eq $mappingRow -or $mappingRow.Name -cne $MappingName -or $mappingRow.Kind -ine 'Json' -or
        $mappingRow.Database -cne $Database -or $mappingRow.Table -cne $TableName -or
        $mappingRow.Mapping -isnot [string] -or [string]::IsNullOrWhiteSpace($mappingRow.Mapping)) {
        throw 'Kustainer returned invalid metadata for the requested ingestion mapping.'
    }

    $entries = ConvertFrom-Json -InputObject $mappingRow.Mapping -NoEnumerate -ErrorAction Stop
    if ($entries -isnot [array] -or $entries.Length -eq 0) { throw 'Kustainer returned an invalid JSON ingestion mapping.' }
    $actual = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($entry in $entries) {
        $properties = if ($entry.Properties -is [pscustomobject]) { $entry.Properties } elseif ($null -eq $entry.Properties) { $entry }
        if ($entry.Column -isnot [string] -or -not $columns.ContainsKey($entry.Column) -or $null -eq $properties -or
            ((($properties.Path -isnot [string]) -or [string]::IsNullOrWhiteSpace($properties.Path)) -and $null -eq $properties.ConstValue) -or
            -not $actual.TryAdd($entry.Column, $properties)) {
            throw 'Kustainer returned a malformed or duplicate ingestion mapping entry.'
        }
    }
    if ($PreserveExistingMapping -and -not $created) { return }
    if ($actual.Count -ne $mapping.Count) { throw 'The existing Kustainer ingestion mapping differs from the expected mapping.' }
    foreach ($entry in $mapping) {
        $properties = $actual[$entry.Column]
        if ($null -eq $properties -or $properties.Path -cne $entry.Properties.Path -or
            [string]$properties.Transform -cne [string]$entry.Properties.Transform -or $null -ne $properties.ConstValue) {
            throw 'The existing Kustainer ingestion mapping differs from the expected mapping.'
        }
    }
}
