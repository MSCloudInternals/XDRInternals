function Invoke-XdrAdvancedHunting {
    <#
    .SYNOPSIS
        Runs an Advanced Hunting query in the connected Microsoft Defender XDR tenant.

    .DESCRIPTION
        Submits Kusto Query Language (KQL) to the Defender portal and emits each result
        row as a separate object. An empty result emits no rows. Use -Raw to inspect
        the schema and execution metadata even when no rows match.

        A malformed response stops the script with error ID XdrInvalidAdvancedHuntingResponse
        and an InvalidDataException. TargetObject is null. Query and transport failures retain
        their own errors.

    .PARAMETER Query
        KQL to execute. Accepts query strings from the pipeline.

    .PARAMETER StartTime
        Start of the query window. Defaults to 24 hours before EndTime. Times without
        a time zone are interpreted as local time and converted to UTC.

    .PARAMETER EndTime
        End of the query window. Defaults to the current UTC time.

    .PARAMETER MaxRecordCount
        Maximum number of rows to request, from 1 through 10000. Defaults to 10000.
        Top is an alias.

    .PARAMETER Raw
        Returns the complete parsed portal response, including Results, Schema and
        any available statistics or quota information.

    .PARAMETER TimeoutSeconds
        Request timeout in seconds, from 1 through 600. Defaults to 180.

    .EXAMPLE
        Invoke-XdrAdvancedHunting 'DeviceInfo | take 3' | Select-Object DeviceName, OSPlatform

        Selects device properties from up to three matching rows.

    .EXAMPLE
        Invoke-XdrAdvancedHunting -Query 'ExposureGraphNodes | take 2' -StartTime ([datetime]::UtcNow.AddDays(-7)) -Raw

        Returns the portal response for a seven-day query.

    .OUTPUTS
        System.Management.Automation.PSCustomObject
        One object per result row, or one response object per query with -Raw.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory, Position = 0, ValueFromPipeline)]
        [ValidatePattern('\S')]
        [string]$Query,

        [datetime]$StartTime,

        [datetime]$EndTime = [datetime]::UtcNow,

        [Alias('Top')]
        [ValidateRange(1, 10000)]
        [int]$MaxRecordCount = 10000,

        [switch]$Raw,

        [ValidateRange(1, 600)]
        [int]$TimeoutSeconds = 180
    )

    begin {
        $endUtc = $EndTime.ToUniversalTime()
        $startUtc = if ($PSBoundParameters.ContainsKey('StartTime')) {
            $StartTime.ToUniversalTime()
        } else {
            $endUtc.AddDays(-1)
        }
        $format = 'yyyy-MM-ddTHH:mm:ss.fffZ'
        $start = $startUtc.ToString($format, [cultureinfo]::InvariantCulture)
        $end = $endUtc.ToString($format, [cultureinfo]::InvariantCulture)
        if ($startUtc -ge $endUtc -or $start -eq $end) {
            throw 'StartTime must precede EndTime at millisecond precision.'
        }
        Update-XdrConnectionSettings
    }

    process {
        $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/hunting/huntingService/queryExecutor"
        $body = @{
            QueryText        = $Query
            EncodedQueryText = $Query
            StartTime        = $start
            EndTime          = $end
            MaxRecordCount   = $MaxRecordCount
        } | ConvertTo-Json -Compress

        $response = Invoke-XdrPortalRequest -Uri $uri -Method Post -ContentType 'application/json' -Body $body `
            -WebSession $script:session -Headers $script:headers.Clone() -TimeoutSeconds $TimeoutSeconds -ErrorAction Stop

        if ($response.PSObject.BaseObject -isnot [System.Management.Automation.PSCustomObject]) {
            throw [System.Management.Automation.ErrorRecord]::new(
                [System.IO.InvalidDataException]::new('Invalid Advanced Hunting response. Expected a response object.'),
                'XdrInvalidAdvancedHuntingResponse', 'InvalidData', $null
            )
        }

        $queryError = 'Advanced Hunting reported a query error. Check the KQL and query window.'
        foreach ($field in 'Error', 'Errors', 'ErrorMessage') {
            $detail = $response.$field
            if ($null -eq $detail -or
                ($detail -is [string] -and [string]::IsNullOrWhiteSpace($detail)) -or
                ($detail -is [array] -and $detail.Length -eq 0) -or
                ($detail -is [bool] -and -not $detail) -or
                ($detail.PSObject.BaseObject -is [System.Management.Automation.PSCustomObject] -and
                    $null -eq ($detail.PSObject.Properties | Select-Object -First 1))) {
                continue
            }
            throw $queryError
        }
        if (([string]$response.HasErrors).Trim() -notin '', 'False', '0' -or
            ([string]$response.Success).Trim() -notin '', 'True', '1' -or
            ([string]$response.ErrorCode).Trim() -notin '', 'OK', '0') {
            throw $queryError
        }
        if ($response.Results -isnot [array] -or
            $response.Results.Count -gt $MaxRecordCount) {
            throw [System.Management.Automation.ErrorRecord]::new(
                [System.IO.InvalidDataException]::new('Invalid Advanced Hunting response. Expected a Results array within the requested row limit.'),
                'XdrInvalidAdvancedHuntingResponse', 'InvalidData', $null
            )
        }
        foreach ($row in $response.Results) {
            if ($row.PSObject.BaseObject -isnot [System.Management.Automation.PSCustomObject]) {
                throw [System.Management.Automation.ErrorRecord]::new(
                    [System.IO.InvalidDataException]::new('Invalid Advanced Hunting response. Expected an object for each result row.'),
                    'XdrInvalidAdvancedHuntingResponse', 'InvalidData', $null
                )
            }
        }
        if ($Raw) { $response } else { $response.Results }
    }
}
