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
        A nonpositive size retains legacy flushing once per input argument or pipeline item.
        An explicit collection counts as one input argument by default.

    .PARAMETER FlattenInput
        Submits the elements of an explicitly supplied collection as individual table records.
        Without this switch, an explicit collection retains its legacy JSON shape. Individual
        records received from the pipeline continue to be submitted as separate records.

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
        Export-XdrToSentinel -Data $devices -LogType "XdrDevices" -FlattenInput

        Writes one table record per device from the explicit array.

    .OUTPUTS
        None by default. With -PassThru, outputs the original input objects.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory, ValueFromPipeline)]
        [AllowNull()]
        [object]$Data,

        [Parameter(Mandatory)]
        [ValidatePattern('^[a-zA-Z0-9_]{1,100}$')]
        [string]$LogType,

        [string]$TimestampField,

        [int]$BatchSize = 500,

        [switch]$PassThru,

        [switch]$FlattenInput
    )

    begin {
        if (-not $script:SentinelWorkspaceId -or -not $script:SentinelSharedKey) {
            throw "Sentinel connection not configured. Run Set-XdrSentinelConnection first."
        }

        $collected = [System.Collections.Generic.List[object]]::new()
        $originals = [System.Collections.Generic.List[object]]::new()
        $totalSent = 0
        $sendCollected = {
            param ([switch]$EmitOriginals, [string]$TimeField)

            if ($collected.Count -gt 0) {
                $totalSent += Send-XdrSentinelBatch -Records $collected -Originals $originals -FlattenInput:$FlattenInput -LogType $LogType -TimestampField $TimeField
                if ($EmitOriginals) { $PSCmdlet.WriteObject($originals, $true) }
                $collected.Clear()
                $originals.Clear()
            }
        }
    }

    process {
        # Bind the legacy group's membership to the same items used for acknowledgement.
        # Enumerables can be consumed once or reused by the caller between pipeline inputs.
        $snapshot = $null
        if (-not $FlattenInput -and $Data -is [System.Collections.IEnumerable] -and
            $Data -isnot [System.Collections.IDictionary] -and $Data -isnot [string]) {
            $snapshot = [System.Collections.Generic.List[object]]::new()
        }
        $flushing = $false
        try {
            if ($null -eq $Data) { $items = ,$null } else { $items = $Data }
            foreach ($item in $items) {
                $originals.Add($item)
                if ($null -ne $snapshot) { $snapshot.Add($item) }
                if ($FlattenInput) {
                    $collected.Add($item)
                    if ($BatchSize -gt 0 -and $collected.Count -ge $BatchSize) {
                        $flushing = $true
                        . $sendCollected -EmitOriginals:$PassThru -TimeField $TimestampField
                        $flushing = $false
                    }
                }
            }
            if (-not $FlattenInput) {
                if ($null -eq $snapshot) {
                    $collected.Add($Data)
                }
                else {
                    if ($Data -is [array]) {
                        # List.ToArray() can share a singleton empty array. Each
                        # snapshot needs its own instance to carry its ETS members.
                        $arraySnapshot = [object[]]::new($snapshot.Count)
                        $snapshot.CopyTo($arraySnapshot)
                        $snapshot = $arraySnapshot
                    }
                    foreach ($property in $Data.PSObject.Properties) {
                        if (-not $property.IsInstance -or -not $property.IsGettable -or $property.MemberType -eq 'Property') { continue }
                        if ($Data -is [System.Collections.IList]) {
                            if ($property.MemberType -eq 'NoteProperty') {
                                $snapshot.PSObject.Properties.Add($property.Copy())
                            }
                            else {
                                $originalMember = $property
                                $getter = { return ,$originalMember.Value }.GetNewClosure()
                                $snapshot.PSObject.Properties.Add([System.Management.Automation.PSScriptProperty]::new($property.Name, $getter))
                            }
                        }
                        else {
                            $snapshot = Add-Member -InputObject $snapshot -NotePropertyName $property.Name -NotePropertyValue $property.Value -PassThru -Force
                        }
                    }
                    $collected.Add($snapshot)
                }
            }
        }
        catch {
            if ($flushing) { throw }
            $message = "Preparation failed before sending input to ${LogType}_CL. Reading the input collection failed: $($_.Exception.Message)"
            $errorRecord = [System.Management.Automation.ErrorRecord]::new(
                [System.InvalidOperationException]::new($message, $_.Exception),
                'XdrSentinelBatchPreparationFailed', 'InvalidData', $originals.ToArray()
            )
            $PSCmdlet.ThrowTerminatingError($errorRecord)
        }
        if ($BatchSize -le 0 -or $collected.Count -ge $BatchSize) { . $sendCollected -EmitOriginals:$PassThru -TimeField $TimestampField }
    }

    end {
        . $sendCollected -EmitOriginals:$PassThru -TimeField $TimestampField

        Write-Verbose "Exported $totalSent input items to ${LogType}_CL"
    }
}
