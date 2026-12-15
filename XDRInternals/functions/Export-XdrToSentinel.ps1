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

function Send-XdrSentinelBatch {
    <#
    .SYNOPSIS
        Internal function that posts a batch of records to Log Analytics HTTP Data Collector API.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param (
        [Parameter(Mandatory)]
        [AllowNull()]
        [System.Collections.Generic.List[object]]$Records,

        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[object]]$Originals,

        [switch]$FlattenInput,

        [Parameter(Mandatory)]
        [string]$LogType,

        [string]$TimestampField
    )

    $workspaceId = $script:SentinelWorkspaceId
    $sharedKey = $script:SentinelSharedKey

    $errorId = 'XdrSentinelBatchPreparationFailed'
    $category = 'InvalidData'
    $response = $null
    try {
        if ($Records.Contains($null)) {
            throw 'A batch contains a null record. Supply one object per record.'
        }
        # Inspect stored data before conversion, including ETS cycles on Desktop.
        # The serializer reads computed members in native order through their original getters.
        $deferred = [System.Collections.Generic.List[object]]::new()
        $capture = @{Failure=$null}
        $prepared = [System.Collections.Generic.List[object]]::new()
        for ($index = 0; $index -lt $Records.Count; $index++) {
            $source = $Records[$index]
            $sourceDepth = 0
            if (-not $FlattenInput -and $source -is [System.Collections.IEnumerable] -and
                $source -isnot [string] -and $source -isnot [System.Collections.IDictionary]) {
                $sourceDepth = -1
            }
            $projection = @{Value=$source}
            if (-not (Test-XdrSentinelRecordDepth -Value $source -Depth $sourceDepth -Path @($index) -Deferred $deferred -Capture $capture -Projection $projection)) {
                $category = 'LimitsExceeded'
                throw 'Record exceeds the ten-level JSON depth limit.'
            }
            $prepared.Add($projection.Value)
        }
        # Preserve the published edition-specific projection of each bound input, including
        # Desktop's ETS wrapper around explicit arrays. Leave room for those wrappers.
        $json = $prepared | ConvertTo-Json -Depth 15 -Compress -ErrorAction Stop -WarningAction Stop
        if ($capture.Failure) { throw $capture.Failure }
        if ($Records.Count -eq 1) { $json = "[$json]" }
        $body = [System.Text.Encoding]::UTF8.GetBytes($json)
        if ($body.Length -gt 30MB) {
            $errorId = 'XdrSentinelBatchTooLarge'
            $category = 'LimitsExceeded'
            throw "Batch exceeds the 30 MB limit."
        }

        $shiftedKeys = $false
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
            $parser = [System.Web.Script.Serialization.JavaScriptSerializer]::new()
            # Desktop reserves __type. Shift that family of keys by one underscore in the
            # validation copy so adjacent names stay distinct. The posted bytes stay intact.
            $parserInput = $json
            if ($json.Contains('"__type":')) {
                $shiftedKeys = $true
                $parserInput = [regex]::Replace($json, '(?<=[{,])"(__type_*)":', '"${1}_":')
            }
            $parser.MaxJsonLength = $parserInput.Length
            $parsed = $parser.DeserializeObject($parserInput)
        }
        else {
            $parsed = ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -ErrorAction Stop
        }

        $validationError = Get-XdrSentinelPayloadError -Value $parsed
        foreach ($pending in $deferred) {
            if ($validationError) { break }
            $node = $parsed
            foreach ($part in $pending.Path) {
                if ($part -is [int]) {
                    # Desktop exposes an ETS-decorated array under its native value field.
                    if ($node -is [System.Collections.IDictionary]) { $node = $node['value'] }
                    if ($node -isnot [array] -or $part -ge $node.Length) { $node = $null; break }
                    $node = $node[$part]
                }
                else {
                    if ($node -isnot [System.Collections.IDictionary]) { $node = $null; break }
                    $name = $part
                    if ($shiftedKeys -and $name -cmatch '^__type_*$') { $name += '_' }
                    $node = $node[$name]
                }
            }
            $validationError = Get-XdrSentinelPayloadError -Value $node -Depth $pending.Depth -CheckDepth
        }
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
        $response = Invoke-XdrSentinelHttpPost -Uri $uri -Headers $headers -Body $body -ContentType $contentType
        if ($response.StatusCode -ne 200) { throw 'The original POST did not return HTTP 200.' }
    }
    catch {
        $detail = if ($errorId -eq 'XdrSentinelBatchUnconfirmed') {
            "Ingestion of $($Originals.Count) input items into ${LogType}_CL was not confirmed."
        }
        else {
            "Preparation failed before sending $($Originals.Count) input items to ${LogType}_CL."
        }
        $exception = if ($errorId -eq 'XdrSentinelBatchUnconfirmed') {
            if ($response.StatusCode) { $detail += " The original POST returned HTTP $($response.StatusCode)." }
            [System.InvalidOperationException]::new($detail)
        }
        else { [System.InvalidOperationException]::new("$detail $($_.Exception.Message)", $_.Exception) }
        $errorRecord = [System.Management.Automation.ErrorRecord]::new($exception, $errorId, $category, $Originals.ToArray())
        $PSCmdlet.ThrowTerminatingError($errorRecord)
    }

    Write-Verbose "Sent $($Originals.Count) input items to ${LogType}_CL"
    return $Originals.Count
}

function Invoke-XdrSentinelHttpPost {
    <#
    .SYNOPSIS
        Posts a Sentinel ingestion batch without exposing web request diagnostics.

    .DESCRIPTION
        Returns the original HTTP response status, if available, without following redirects.

    .PARAMETER Uri
        The Log Analytics ingestion endpoint.

    .PARAMETER Headers
        The signed headers for the specific request.

    .PARAMETER Body
        The exact UTF-8 bytes signed for submission.

    .PARAMETER ContentType
        The media type used when signing the request.

    .EXAMPLE
        Invoke-XdrSentinelHttpPost -Uri $uri -Headers $headers -Body $body -ContentType 'application/json'
    #>
    [CmdletBinding()]
    param ([uri]$Uri, [System.Collections.IDictionary]$Headers, [byte[]]$Body, [string]$ContentType)

    # PowerShell web errors retain the signed request headers. Keep all web
    # error records in a private runspace and return only an HTTP status.
    $requestScript = {
        param($Uri, $Headers, $Body, $ContentType)
        try {
            $result = Invoke-WebRequest -UseBasicParsing -Uri $Uri -Method Post -Headers $Headers -Body $Body -ContentType $ContentType -MaximumRedirection 0 -Verbose:$false -Debug:$false -ErrorAction Stop
            return [int]$result.StatusCode
        }
        catch {
            if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
                return [int]$_.Exception.Response.StatusCode
            }
        }
    }
    $request = [System.Management.Automation.PowerShell]::Create()
    try {
        $null = $request.AddScript($requestScript.ToString(), $true).AddArgument($Uri).AddArgument($Headers).AddArgument($Body).AddArgument($ContentType)
        $results = $request.Invoke()
        if ($results.Count -eq 1 -and $results[0] -is [int]) {
            return [pscustomobject]@{ StatusCode = [int]$results[0] }
        }
    }
    finally { $request.Dispose() }
}

function Get-XdrSentinelPayloadError {
    param ($Value, [int]$Depth, [switch]$CheckDepth)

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

    if ($CheckDepth -and $Depth -gt 10) {
        return @{Id = 'XdrSentinelBatchPreparationFailed'; Message = 'Record exceeds the ten-level JSON depth limit.'}
    }
    foreach ($child in $children) {
        $failure = Get-XdrSentinelPayloadError -Value $child -Depth ($Depth + 1) -CheckDepth:$CheckDepth
        if ($failure) { return $failure }
    }
}

function Test-XdrSentinelRecordDepth {
    param ($Value, [int]$Depth, [object[]]$Path, $Deferred, $Capture, [hashtable]$Projection)

    if ($null -eq $Value) { return $true }
    $type = $Value.GetType()
    $isDictionary = $Value -is [System.Collections.IDictionary]
    $isList = $Value -is [System.Collections.IList]
    $isCustomObject = $type -eq [System.Management.Automation.PSCustomObject]
    if (($isDictionary -or $isList -or $isCustomObject) -and $Depth -gt 10) { return $false }

    $changedItems = $null
    if ($isDictionary -or $isList) {
        if ($isDictionary) {
            $keys = $Value.get_Keys()
        }
        else {
            $keys = [System.Linq.Enumerable]::Range(0, $Value.Count)
        }
        foreach ($key in $keys) {
            $child = $Value[$key]
            $preparedChild = @{Value=$child}
            $step = $key
            if ($isDictionary) { $step = [string]$key }
            if (-not (Test-XdrSentinelRecordDepth -Value $child -Depth ($Depth + 1) -Path ($Path + $step) -Deferred $Deferred -Capture $Capture -Projection $preparedChild)) { return $false }
            if (-not [object]::ReferenceEquals($child, $preparedChild.Value)) {
                if (-not $changedItems) { $changedItems = [System.Collections.Generic.Dictionary[object,object]]::new() }
                $changedItems[$key] = $preparedChild.Value
            }
        }
    }
    elseif (-not $isCustomObject -and -not $type.IsPrimitive -and -not $type.IsEnum -and
        $Value -isnot [string] -and $Value -isnot [datetime] -and $Value -isnot [decimal]) {
        # A CLR projection can be either a string (Uri) or an object (IPAddress).
        # Inspect its actual wire value without reading reflected getters or enumerating again.
        $Deferred.Add(@{Path=$Path; Depth=$Depth})
    }

    # A nested base collection is serialized without ETS. A retained PSObject
    # wrapper (or a top-level pipeline binding) exposes its additional members.
    $omitMembers = ($isDictionary -or $isList) -and $Path.Count -gt 1 -and $Value -isnot [psobject]
    $members = @()
    if (-not $omitMembers) { $members = $Value.PSObject.Properties }
    $changedMembers = $null
    foreach ($property in $members) {
        if (-not $property.IsGettable -or -not $property.IsInstance -or $property.MemberType -eq 'Property') { continue }
        $shadowed = $false
        if ($isDictionary -and ([System.Collections.IDictionary]$Value).Contains($property.Name)) {
            # Native JSON keys are case-sensitive even when the input dictionary's
            # comparer considers two names equal. Only an exact key hides a member.
            foreach ($key in $Value.get_Keys()) {
                if ([string]::Equals([string]$key, $property.Name, [StringComparison]::Ordinal)) { $shadowed = $true; break }
            }
        }
        if ($Depth -gt 11) { return $false }
        $propertyPath = $Path + $property.Name
        if ($property.MemberType -eq 'NoteProperty') {
            if ($shadowed) { continue }
            $child = $property.Value
            $preparedChild = @{Value=$child}
            if (-not (Test-XdrSentinelRecordDepth -Value $child -Depth ($Depth + 1) -Path $propertyPath -Deferred $Deferred -Capture $Capture -Projection $preparedChild)) { return $false }
            if ([object]::ReferenceEquals($child, $preparedChild.Value)) { continue }
            # A PowerShell assignment preserves an ETS-decorated child here. Calling
            # the .NET PSNoteProperty constructor directly unwraps that child.
            $name = $property.Name
            $carrier = [pscustomobject]@{$name=$preparedChild.Value}
            $replacement = $carrier.PSObject.Properties[$name].Copy()
        }
        elseif (-not ($isCustomObject -or $isDictionary -or $isList)) {
            $Deferred.Add(@{Path=$propertyPath; Depth=$Depth + 1})
            continue
        }
        else {
            # Let the native serializer determine when the getter runs. Its original,
            # typed result distinguishes a decorated scalar from a real child object
            # with identical JSON. Keep the original receiver and read the getter once.
            $originalMember = $property
            $childDepth = $Depth + 1
            $inspect = ${function:Test-XdrSentinelRecordDepth}
            $getter = {
                try {
                    $typed = $originalMember.Value
                    if ($shadowed) { return ,$typed }
                    $rendered = @{Value=$typed}
                    if (-not (& $inspect -Value $typed -Depth $childDepth -Path $propertyPath -Deferred $Deferred -Capture $Capture -Projection $rendered)) {
                        $Capture.Failure = 'Record exceeds the ten-level JSON depth limit.'
                        return
                    }
                    return ,$rendered.Value
                }
                catch {
                    $Capture.Failure = $_.Exception.Message
                }
            }.GetNewClosure()
            $replacement = [System.Management.Automation.PSScriptProperty]::new($property.Name, $getter)
        }
        if (-not $changedMembers) { $changedMembers = [System.Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase) }
        $changedMembers[$property.Name] = $replacement
    }

    if ($changedItems -or $changedMembers) {
        if ($isDictionary -or $isList) {
            # Preserve key enumeration order and each edition's array/list projection.
            if ($isDictionary) {
                $copy = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
                foreach ($key in $Value.get_Keys()) {
                    if ($changedItems -and $changedItems.ContainsKey($key)) { $copy[$key] = $changedItems[$key] }
                    else { $copy[$key] = $Value[$key] }
                }
            }
            else {
                if ($Value -is [array]) { $copy = [object[]]::new($Value.Count) }
                else { $copy = [System.Collections.Generic.List[object]]::new($Value.Count) }
                for ($i = 0; $i -lt $Value.Count; $i++) {
                    $item = $Value[$i]
                    if ($changedItems -and $changedItems.ContainsKey($i)) { $item = $changedItems[$i] }
                    if ($Value -isnot [array]) { $copy.Add($null) }
                    $copy[$i] = $item
                }
            }
        }
        else { $copy = $Value.PSObject.Copy() }

        # Re-add instance members in their original order. Neither the input object nor
        # the order in which its getters execute changes when a member needs a proxy.
        foreach ($member in $members) {
            if (-not $member.IsInstance -or $member.MemberType -eq 'Property') { continue }
            $copy.PSObject.Properties.Remove($member.Name)
        }
        foreach ($member in $members) {
            if (-not $member.IsInstance -or $member.MemberType -eq 'Property') { continue }
            if ($changedMembers -and $changedMembers.ContainsKey($member.Name)) {
                $copy.PSObject.Properties.Add($changedMembers[$member.Name])
            }
            else { $copy.PSObject.Properties.Add($member.Copy()) }
        }
        if ($omitMembers) { $Projection['Value'] = $copy }
        else { $Projection['Value'] = [psobject]::AsPSObject($copy) }
    }
    return $true
}
