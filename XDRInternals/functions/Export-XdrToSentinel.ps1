function Export-XdrToSentinel {
    <#
    .SYNOPSIS
        Exports XDR data to a Microsoft Sentinel (Log Analytics) custom table.

    .DESCRIPTION
        Sends data to a Log Analytics workspace using the HTTP Data Collector API.
        Data appears in the workspace as a custom log table with the "_CL" suffix.

        Requires Set-XdrSentinelConnection to be called first with workspace credentials.

        Accepts pipeline input from any XDRInternals Get-* cmdlet or any PowerShell object array.
        Objects are serialized to JSON and posted in batches (max 30 MB per batch).
        String field values larger than 32 KB of UTF-8 text exceed the workspace field limit.
        Those values and records nested beyond ten levels stop the batch before posting.
        If a batch cannot be prepared or its submission cannot be confirmed, the export stops.
        The terminating error's TargetObject contains the records in that batch. Earlier accepted batches remain submitted.
        If transport fails after sending, confirm ingestion before retrying to avoid duplicates.

    .PARAMETER Data
        The data to export. Accepts pipeline input or an explicit array of objects.

    .PARAMETER LogType
        The custom log type name. This becomes the table name in Log Analytics with "_CL" appended.
        Example: "XdrSuppressionRules" becomes "XdrSuppressionRules_CL".
        Must contain only letters, numbers, and underscores, max 100 characters.

    .PARAMETER TimestampField
        Optional field name in the data that contains a timestamp. If specified,
        Log Analytics uses this as the TimeGenerated field instead of ingestion time.

    .PARAMETER BatchSize
        Maximum number of records per API call. Defaults to 500. Reduce it if a batch exceeds 30 MB.

    .PARAMETER PassThru
        When specified, outputs the original data to the pipeline after exporting.

    .EXAMPLE
        Get-XdrSuppressionRule | Export-XdrToSentinel -LogType "XdrSuppressionRules"

        Exports all suppression rules to the XdrSuppressionRules_CL table.

    .EXAMPLE
        Get-XdrEndpointAdvancedFeatures | Export-XdrToSentinel -LogType "XdrAdvancedFeatures"

    .EXAMPLE
        Get-XdrAlert -Top 100 | Export-XdrToSentinel -LogType "XdrAlerts" -TimestampField "CreationTime" -PassThru | Format-Table

        Exports alerts and also passes them through for display.

    .EXAMPLE
        $devices = Get-XdrEndpointDevice
        Export-XdrToSentinel -Data $devices -LogType "XdrDevices"

    .OUTPUTS
        None by default. With -PassThru, outputs the original input objects.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory, ValueFromPipeline)]
        [object]$Data,

        [Parameter(Mandatory)]
        [ValidatePattern('^[a-zA-Z0-9_]{1,100}$')]
        [string]$LogType,

        [string]$TimestampField,

        [int]$BatchSize = 500,

        [switch]$PassThru
    )

    begin {
        if (-not $script:SentinelWorkspaceId -or -not $script:SentinelSharedKey) {
            throw "Sentinel connection not configured. Run Set-XdrSentinelConnection first."
        }

        $collected = [System.Collections.Generic.List[object]]::new()
        $totalSent = 0
    }

    process {
        foreach ($record in $Data) {
            $collected.Add($record)
            if ($collected.Count -ge $BatchSize) {
                $totalSent += Send-XdrSentinelBatch -Records $collected -LogType $LogType -TimestampField $TimestampField
                if ($PassThru) { $PSCmdlet.WriteObject($collected, $true) }
                $collected.Clear()
            }
        }
    }

    end {
        if ($collected.Count -gt 0) {
            $totalSent += Send-XdrSentinelBatch -Records $collected -LogType $LogType -TimestampField $TimestampField
            if ($PassThru) { $PSCmdlet.WriteObject($collected, $true) }
        }

        Write-Verbose "Exported $totalSent records to ${LogType}_CL"
    }
}

function Send-XdrSentinelBatch {
    <#
    .SYNOPSIS
        Internal function that posts a batch of records to Log Analytics HTTP Data Collector API.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param (
        [Parameter(Mandatory)]
        [System.Collections.Generic.List[object]]$Records,

        [Parameter(Mandatory)]
        [string]$LogType,

        [string]$TimestampField
    )

    $workspaceId = $script:SentinelWorkspaceId
    $sharedKey = $script:SentinelSharedKey

    $errorId = 'XdrSentinelBatchPreparationFailed'
    $category = 'InvalidData'
    try {
        # Include one extra level to detect overflow even on PowerShell editions that
        # silently stringify values beyond ConvertTo-Json's requested depth.
        $json = ConvertTo-Json -InputObject $Records.ToArray() -Depth 12 -Compress -ErrorAction Stop -WarningAction Stop
        $body = [System.Text.Encoding]::UTF8.GetBytes($json)
        if ($body.Length -gt 30MB) {
            $errorId = 'XdrSentinelBatchTooLarge'
            $category = 'LimitsExceeded'
            throw "Batch exceeds the 30 MB limit."
        }

        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
            $parser = [System.Web.Script.Serialization.JavaScriptSerializer]::new()
            # Desktop treats a property named __type as a serializer directive. Give that
            # key an unused name in the validation copy while preserving the signed JSON.
            $parserInput = $json
            if ($json.Contains('"__type":')) {
                $alias = '__type_'
                while ($json.Contains(('"{0}":' -f $alias))) { $alias += '_' }
                $parserInput = $json.Replace('"__type":', ('"{0}":' -f $alias))
            }
            $parser.MaxJsonLength = $parserInput.Length
            $parsed = $parser.DeserializeObject($parserInput)
        }
        else {
            $parsed = ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -ErrorAction Stop
        }

        $validationError = Get-XdrSentinelPayloadError -Value $parsed -Depth 0
        if ($validationError) {
            $errorId = $validationError.Id
            $category = 'LimitsExceeded'
            throw $validationError.Message
        }

        # Build the signature per https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-collector-api
        $rfc1123Date = [DateTime]::UtcNow.ToString("r")
        $contentLength = $body.Length
        $method = "POST"
        $contentType = "application/json"
        $resource = "/api/logs"

        $stringToSign = "$method`n$contentLength`n$contentType`nx-ms-date:$rfc1123Date`n$resource"
        $bytesToSign = [System.Text.Encoding]::UTF8.GetBytes($stringToSign)
        $keyBytes = [Convert]::FromBase64String($sharedKey)

        $hmac = New-Object System.Security.Cryptography.HMACSHA256(, $keyBytes)
        try {
            $signature = [Convert]::ToBase64String($hmac.ComputeHash($bytesToSign))
        }
        finally {
            $hmac.Dispose()
        }

        $authorization = "SharedKey ${workspaceId}:${signature}"

        $headers = @{
            "Authorization"        = $authorization
            "Log-Type"             = $LogType
            "x-ms-date"           = $rfc1123Date
        }
        if ($TimestampField) {
            $headers["time-generated-field"] = $TimestampField
        }

        $uri = "https://${workspaceId}.ods.opinsights.azure.com/api/logs?api-version=2016-04-01"

        $errorId = 'XdrSentinelBatchUnconfirmed'
        $category = 'WriteError'
        $response = Invoke-WebRequest -UseBasicParsing -Uri $uri -Method Post -Headers $headers -Body $body -ContentType $contentType -Verbose:$false -ErrorAction Stop
        if ($response.StatusCode -ne 200) {
            throw "Sentinel returned HTTP $($response.StatusCode)."
        }
    }
    catch {
        $errorRecord = [System.Management.Automation.ErrorRecord]::new(
            [System.InvalidOperationException]::new("Ingestion of $($Records.Count) records into ${LogType}_CL was not confirmed: $($_.Exception.Message)", $_.Exception),
            $errorId, $category, $Records.ToArray()
        )
        $PSCmdlet.ThrowTerminatingError($errorRecord)
    }

    Write-Verbose "Sent $($Records.Count) records to ${LogType}_CL"
    return $Records.Count
}

function Get-XdrSentinelPayloadError {
    param ($Value, [int]$Depth)

    if ($Value -is [System.Collections.IDictionary]) {
        $children = $Value.get_Values()
    }
    elseif ($Value -is [array]) {
        $children = $Value
    }
    else {
        # The parser has removed JSON escapes, so this counts bytes of the field itself.
        if ($Value -is [string] -and [Text.Encoding]::UTF8.GetByteCount($Value) -gt 32KB) {
            return @{Id = 'XdrSentinelFieldTooLarge'; Message = 'String field exceeds the 32 KB UTF-8 field limit.'}
        }
        return
    }

    # The batch array has depth zero. The record at depth one allows ten nested levels.
    if ($Depth -gt 11) {
        return @{Id = 'XdrSentinelBatchPreparationFailed'; Message = 'Record exceeds the ten-level JSON depth limit.'}
    }
    foreach ($child in $children) {
        $failure = Get-XdrSentinelPayloadError -Value $child -Depth ($Depth + 1)
        if ($failure) { return $failure }
    }
}
