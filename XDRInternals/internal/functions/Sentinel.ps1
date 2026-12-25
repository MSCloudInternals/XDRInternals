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
        # Let PowerShell attach the response to HTTP errors before reading a potentially malformed body.
        $response = Invoke-XdrPortalRequest -Uri $uri -Method Post -Headers $headers -Body $body -ContentType $contentType -RawResponse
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
            $status = 0
            if ($null -ne $response -and $null -ne $response.PSObject.Properties['StatusCode'] -and $null -ne $response.StatusCode) {
                $status = [int]$response.StatusCode
            }
            elseif ($null -ne $_.Exception -and $null -ne $_.Exception.PSObject.Properties['StatusCode'] -and $null -ne $_.Exception.StatusCode) {
                $status = [int]$_.Exception.StatusCode
            }
            elseif ($null -ne $_.Exception -and $null -ne $_.Exception.PSObject.Properties['Response'] -and
                $null -ne $_.Exception.Response -and
                $null -ne $_.Exception.Response.PSObject.Properties['StatusCode'] -and
                $null -ne $_.Exception.Response.StatusCode) {
                $status = [int]$_.Exception.Response.StatusCode
            }
            if ($status) { $detail += " The original POST returned HTTP $status." }
            [System.InvalidOperationException]::new($detail)
        }
        else { [System.InvalidOperationException]::new("$detail $($_.Exception.Message)", $_.Exception) }
        $errorRecord = [System.Management.Automation.ErrorRecord]::new($exception, $errorId, $category, $Originals.ToArray())
        $PSCmdlet.ThrowTerminatingError($errorRecord)
    }

    Write-Verbose "Sent $($Originals.Count) input items to ${LogType}_CL"
    return $Originals.Count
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
