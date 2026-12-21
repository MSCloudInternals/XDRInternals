function Get-XdrEndpointTimelineJsonTimestampUtc {
    <#
    .SYNOPSIS
        Parses an endpoint device timeline event timestamp into UTC from a JsonElement or PSObject.
    #>
    [OutputType([Nullable[datetime]])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        $EventItem
    )

    $rawValue = $null
    if ($EventItem -is [System.Text.Json.JsonElement]) {
        if ($EventItem.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
            return $null
        }
        $prop = [System.Text.Json.JsonElement]::new()
        if ($EventItem.TryGetProperty('ActionTimeIsoString', [ref]$prop) -and $prop.ValueKind -eq [System.Text.Json.JsonValueKind]::String) {
            $rawValue = $prop.GetString()
        } elseif ($EventItem.TryGetProperty('ActionTime', [ref]$prop) -and $prop.ValueKind -eq [System.Text.Json.JsonValueKind]::String) {
            $rawValue = $prop.GetString()
        }
    } else {
        if ($null -ne $EventItem.PSObject.Properties['ActionTimeIsoString'] -and $EventItem.ActionTimeIsoString) {
            $rawValue = $EventItem.ActionTimeIsoString
        } elseif ($null -ne $EventItem.PSObject.Properties['ActionTime'] -and $EventItem.ActionTime) {
            $rawValue = $EventItem.ActionTime
        }
    }

    if ($null -eq $rawValue) {
        return $null
    }
    if ($rawValue -is [datetime]) {
        return ([datetime]$rawValue).ToUniversalTime()
    }
    if ($rawValue -is [datetimeoffset]) {
        return ([datetimeoffset]$rawValue).UtcDateTime
    }

    $parsed = [datetimeoffset]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    if ([datetimeoffset]::TryParse([string]$rawValue, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        return $parsed.UtcDateTime
    }

    return $null
}

function Write-XdrCanonicalJsonElement {
    <#
    .SYNOPSIS
        Writes a JsonElement with ordinally sorted object keys to a Utf8JsonWriter.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement]$Element,

        [Parameter(Mandatory)]
        [System.Text.Json.Utf8JsonWriter]$Writer,

        [switch]$ExcludeRootPageMergeFields,

        [switch]$ExcludeRootEphemeralReportId
    )

    switch ($Element.ValueKind) {
        ([System.Text.Json.JsonValueKind]::Object) {
            $Writer.WriteStartObject()
            $props = [System.Collections.Generic.List[System.Text.Json.JsonProperty]]::new()
            foreach ($p in $Element.EnumerateObject()) {
                if ($ExcludeRootPageMergeFields -and ($p.Name -ceq 'MergedItemsReportIds' -or $p.Name -ceq 'MergedItemsReportIdsToTimes')) {
                    continue
                }
                if ($ExcludeRootEphemeralReportId -and ($p.Name -ceq 'ReportId' -or $p.Name -ceq 'CyberActionType')) {
                    continue
                }
                $props.Add($p)
            }
            $props.Sort([System.Comparison[System.Text.Json.JsonProperty]] {
                param($a, $b)
                [System.StringComparer]::Ordinal.Compare($a.Name, $b.Name)
            })
            foreach ($p in $props) {
                $Writer.WritePropertyName($p.Name)
                Write-XdrCanonicalJsonElement -Element $p.Value -Writer $Writer
            }
            $Writer.WriteEndObject()
        }
        ([System.Text.Json.JsonValueKind]::Array) {
            $Writer.WriteStartArray()
            foreach ($item in $Element.EnumerateArray()) {
                Write-XdrCanonicalJsonElement -Element $item -Writer $Writer
            }
            $Writer.WriteEndArray()
        }
        default {
            $Element.WriteTo($Writer)
        }
    }
}

function Get-XdrEndpointTimelineCanonicalJson {
    <#
    .SYNOPSIS
        Produces a deterministic compressed JSON fingerprint for a single timeline JsonElement.
    #>
    [OutputType([string])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement]$Element,

        [switch]$ExcludePageMergeFields,

        [switch]$ExcludeEphemeralReportId
    )

    $ms = [System.IO.MemoryStream]::new()
    try {
        $opts = [System.Text.Json.JsonWriterOptions]::new()
        $opts.Indented = $false
        $opts.Encoder = [System.Text.Encodings.Web.JavaScriptEncoder]::UnsafeRelaxedJsonEscaping
        $w = [System.Text.Json.Utf8JsonWriter]::new($ms, $opts)
        try {
            Write-XdrCanonicalJsonElement `
                -Element $Element `
                -Writer $w `
                -ExcludeRootPageMergeFields:$ExcludePageMergeFields `
                -ExcludeRootEphemeralReportId:$ExcludeEphemeralReportId
            $w.Flush()
        } finally {
            $w.Dispose()
        }
        return [System.Text.Encoding]::UTF8.GetString($ms.GetBuffer(), 0, [int]$ms.Length)
    } finally {
        $ms.Dispose()
    }
}

function Test-XdrEndpointTimelineIsOneCyberEvent {
    <#
    .SYNOPSIS
        Returns true only for Defender OneCyber events (ActionType=OneCyber with JSON boolean IsCyberData=true),
        whose ReportId and MergedItemsReportIds are synthesized ephemerally per HTTP query.
    #>
    [OutputType([bool])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement]$Element
    )

    if ($Element.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
        return $false
    }
    $cyberProp = [System.Text.Json.JsonElement]::new()
    if (-not $Element.TryGetProperty('IsCyberData', [ref]$cyberProp) -or $cyberProp.ValueKind -ne [System.Text.Json.JsonValueKind]::True) {
        return $false
    }
    $actionProp = [System.Text.Json.JsonElement]::new()
    return ($Element.TryGetProperty('ActionType', [ref]$actionProp) -and
        $actionProp.ValueKind -eq [System.Text.Json.JsonValueKind]::String -and
        $actionProp.GetString() -ceq 'OneCyber')
}

function Test-XdrEndpointTimelineEventTypeMatch {
    <#
    .SYNOPSIS
        Evaluates wildcard EventType matching against a timeline JsonElement using case-insensitive ActionType -> Type -> EventType precedence and PowerShell truthiness.
    #>
    [OutputType([bool])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement]$Element,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Pattern
    )

    if ($Element.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
        return $false
    }

    $matchedValues = @{}
    foreach ($p in $Element.EnumerateObject()) {
        foreach ($field in @('ActionType', 'Type', 'EventType')) {
            if (-not $matchedValues.ContainsKey($field) -and $p.Name.Equals($field, [System.StringComparison]::OrdinalIgnoreCase)) {
                $matchedValues[$field] = $p.Value
                break
            }
        }
    }

    foreach ($field in @('ActionType', 'Type', 'EventType')) {
        if (-not $matchedValues.ContainsKey($field)) {
            continue
        }
        $prop = $matchedValues[$field]
        $isTruthy = $false
        $stringValue = ''

        switch ($prop.ValueKind) {
            ([System.Text.Json.JsonValueKind]::String) {
                $s = $prop.GetString()
                if (-not [string]::IsNullOrEmpty($s)) {
                    $isTruthy = $true
                    $stringValue = $s
                }
            }
            ([System.Text.Json.JsonValueKind]::Number) {
                $dVal = [double]0
                $raw = $prop.GetRawText()
                if ([double]::TryParse($raw, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$dVal)) {
                    if ($dVal -ne 0) {
                        $isTruthy = $true
                        $stringValue = $raw
                    }
                } elseif (-not [string]::IsNullOrEmpty($raw)) {
                    $isTruthy = $true
                    $stringValue = $raw
                }
            }
            ([System.Text.Json.JsonValueKind]::True) {
                $isTruthy = $true
                $stringValue = 'True'
            }
            ([System.Text.Json.JsonValueKind]::Array) {
                if ($prop.GetArrayLength() -gt 0) {
                    $isTruthy = $true
                    $stringValue = $prop.GetRawText()
                }
            }
            ([System.Text.Json.JsonValueKind]::Object) {
                $isTruthy = $true
                $stringValue = $prop.GetRawText()
            }
        }

        if ($isTruthy) {
            return ($stringValue -like $Pattern)
        }
    }

    return $false
}

function Resolve-XdrEndpointTimelineDeviceId {
    <#
    .SYNOPSIS
        Resolves an exact MachineDnsName to a validated 40-character hexadecimal DeviceId via paginated inventory lookup.
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$MachineDnsName
    )

    Write-Verbose "Looking up device by exact DNS name: $MachineDnsName"
    $exactMatches = [System.Collections.Generic.List[object]]::new()
    $pageIdx = 1
    $lookupPageSize = 100
    $lookupCompleted = $false

    while ($pageIdx -le 50) {
        $lookupErrors = @()
        $pageDevices = @(Get-XdrEndpointDevice -MachineSearchPrefix $MachineDnsName -PageSize $lookupPageSize -PageIndex $pageIdx -ErrorAction Stop -ErrorVariable lookupErrors)
        if ($lookupErrors.Count -gt 0) {
            throw $lookupErrors[0]
        }
        foreach ($dev in $pageDevices) {
            $dnsVal = if ($null -ne $dev.PSObject.Properties['ComputerDnsName'] -and $dev.ComputerDnsName) {
                [string]$dev.ComputerDnsName
            } elseif ($null -ne $dev.PSObject.Properties['MachineName'] -and $dev.MachineName) {
                [string]$dev.MachineName
            } else {
                ''
            }
            if ($dnsVal.Equals($MachineDnsName, [System.StringComparison]::OrdinalIgnoreCase)) {
                $exactMatches.Add($dev)
            }
        }
        if ($pageDevices.Count -lt $lookupPageSize) {
            $lookupCompleted = $true
            break
        }
        $pageIdx++
    }

    if (-not $lookupCompleted) {
        throw "Device lookup by DNS name '$MachineDnsName' reached the pagination safety limit without completing. Specify -DeviceId explicitly."
    }
    if ($exactMatches.Count -eq 0) {
        throw "Could not find a device with exact DNS name '$MachineDnsName'."
    }
    if ($exactMatches.Count -gt 1) {
        throw "Multiple devices matched exact DNS name '$MachineDnsName' ($($exactMatches.Count) matches). Specify -DeviceId explicitly."
    }

    $matchedDevice = $exactMatches[0]
    $candidateId = if ($null -ne $matchedDevice.PSObject.Properties['MachineId'] -and $matchedDevice.MachineId) {
        [string]$matchedDevice.MachineId
    } elseif ($null -ne $matchedDevice.PSObject.Properties['SenseMachineId'] -and $matchedDevice.SenseMachineId) {
        [string]$matchedDevice.SenseMachineId
    } else {
        ''
    }
    if ($candidateId -notmatch '^[0-9a-fA-F]{40}$') {
        throw "Resolved device identifier for '$MachineDnsName' is not a valid 40-character hexadecimal DeviceId."
    }

    $resolvedDns = if ($null -ne $matchedDevice.PSObject.Properties['ComputerDnsName'] -and $matchedDevice.ComputerDnsName) {
        [string]$matchedDevice.ComputerDnsName
    } elseif ($null -ne $matchedDevice.PSObject.Properties['MachineName'] -and $matchedDevice.MachineName) {
        [string]$matchedDevice.MachineName
    } else {
        $MachineDnsName
    }

    return [PSCustomObject]@{
        DeviceId        = $candidateId
        ComputerDnsName = $resolvedDns
    }
}

function Get-XdrJsonStringProperty {
    [OutputType([string])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement]$Element,

        [Parameter(Mandatory)]
        [string]$Name
    )

    $prop = [System.Text.Json.JsonElement]::new()
    if ($Element.ValueKind -ne [System.Text.Json.JsonValueKind]::Object -or -not $Element.TryGetProperty($Name, [ref]$prop)) {
        return ''
    }
    switch ($prop.ValueKind) {
        ([System.Text.Json.JsonValueKind]::String) { return [string]$prop.GetString() }
        ([System.Text.Json.JsonValueKind]::Number) { return [string]$prop.GetRawText() }
        ([System.Text.Json.JsonValueKind]::True) { return 'true' }
        ([System.Text.Json.JsonValueKind]::False) { return 'false' }
        default { return '' }
    }
}

function Test-XdrEndpointTimelineCompatibleReconciliation {
    <#
    .SYNOPSIS
        Tests whether two timeline JsonElement representations at the same exact tick can be reconciled.
    #>
    [OutputType([bool])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement]$FirstElement,

        [Parameter(Mandatory)]
        [string]$FirstStableJson,

        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement]$SecondElement,

        [Parameter(Mandatory)]
        [string]$SecondStableJson
    )

    $firstReportId = Get-XdrJsonStringProperty -Element $FirstElement -Name 'ReportId'
    $secondReportId = Get-XdrJsonStringProperty -Element $SecondElement -Name 'ReportId'
    if ([string]::IsNullOrWhiteSpace($firstReportId) -or -not $firstReportId.Equals($secondReportId, [System.StringComparison]::Ordinal)) {
        return $false
    }

    $getMergedIds = {
        param([System.Text.Json.JsonElement]$El)
        $list = [System.Collections.Generic.List[string]]::new()
        $prop = [System.Text.Json.JsonElement]::new()
        if ($El.TryGetProperty('MergedItemsReportIds', [ref]$prop) -and $prop.ValueKind -eq [System.Text.Json.JsonValueKind]::Array) {
            foreach ($item in $prop.EnumerateArray()) {
                $val = switch ($item.ValueKind) {
                    ([System.Text.Json.JsonValueKind]::String) { $item.GetString() }
                    ([System.Text.Json.JsonValueKind]::Number) { $item.GetRawText() }
                    default { '' }
                }
                if (-not [string]::IsNullOrWhiteSpace($val)) { $list.Add($val) }
            }
        }
        return ,$list
    }

    $firstMerged = & $getMergedIds $FirstElement
    $secondMerged = & $getMergedIds $SecondElement

    $mergeCompatible = $false
    if ($firstMerged.Count -eq 0 -or $secondMerged.Count -eq 0) {
        $mergeCompatible = $true
    } else {
        $firstSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($id in $firstMerged) { [void]$firstSet.Add($id) }
        foreach ($id in $secondMerged) {
            if ($firstSet.Contains($id)) {
                $mergeCompatible = $true
                break
            }
        }
    }
    if (-not $mergeCompatible) {
        return $false
    }

    # Standard MDE event: require exact stable payload match (excluding page-dependent merge arrays).
    return $FirstStableJson.Equals($SecondStableJson, [System.StringComparison]::Ordinal)
}

function Find-XdrEndpointTimelineBipartiteMatch {
    <#
    .SYNOPSIS
        Computes an order-independent maximum bipartite matching in O(N) memory, preferring exact canonical matches.
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [System.Collections.Generic.List[object]]$SeenEntries,

        [Parameter(Mandatory)]
        [System.Collections.Generic.List[object]]$ProbeEntries
    )

    $nSeen = $SeenEntries.Count
    $nProbe = $ProbeEntries.Count
    $matchProbeToSeen = [int[]]::new($nProbe)
    for ($v = 0; $v -lt $nProbe; $v++) { $matchProbeToSeen[$v] = -1 }

    $tryAugment = {
        param([int]$u, [bool[]]$visited)
        $seenEntry = $SeenEntries[$u]

        # Pass A: prefer exact canonical matches first.
        if (-not [string]::IsNullOrEmpty($seenEntry.ExactJson)) {
            for ($v = 0; $v -lt $nProbe; $v++) {
                if ($visited[$v]) { continue }
                if (-not [string]::IsNullOrEmpty($ProbeEntries[$v].ExactJson) -and
                    $seenEntry.ExactJson.Equals($ProbeEntries[$v].ExactJson, [System.StringComparison]::Ordinal)) {
                    $visited[$v] = $true
                    if ($matchProbeToSeen[$v] -lt 0 -or (& $tryAugment $matchProbeToSeen[$v] $visited)) {
                        $matchProbeToSeen[$v] = $u
                        return $true
                    }
                }
            }
        }

        # Pass B: compatible merge / OneCyber matches (allowing reassignment of earlier exact matches if needed).
        for ($v = 0; $v -lt $nProbe; $v++) {
            if ($visited[$v]) { continue }
            if (Test-XdrEndpointTimelineCompatibleReconciliation `
                -FirstElement $seenEntry.Element `
                -FirstStableJson $seenEntry.StableJson `
                -SecondElement $ProbeEntries[$v].Element `
                -SecondStableJson $ProbeEntries[$v].StableJson) {
                $visited[$v] = $true
                if ($matchProbeToSeen[$v] -lt 0 -or (& $tryAugment $matchProbeToSeen[$v] $visited)) {
                    $matchProbeToSeen[$v] = $u
                    return $true
                }
            }
        }
        return $false
    }

    $matchedCount = 0
    for ($u = 0; $u -lt $nSeen; $u++) {
        $visited = [bool[]]::new($nProbe)
        if (& $tryAugment $u $visited) {
            $matchedCount++
        }
    }

    $matchedProbeSet = [System.Collections.Generic.HashSet[int]]::new()
    for ($v = 0; $v -lt $nProbe; $v++) {
        if ($matchProbeToSeen[$v] -ge 0) {
            [void]$matchedProbeSet.Add($v)
        }
    }

    return [PSCustomObject]@{
        MatchedCount    = $matchedCount
        UnmatchedSeen   = ($nSeen - $matchedCount)
        MatchedProbeSet = $matchedProbeSet
    }
}

function New-XdrEndpointTimelineChunkPlan {
    <#
    .SYNOPSIS
        Divides a half-open UTC interval into deterministic newest-first export chunks.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure in-memory interval planner with no side effects.')]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [datetime]$FromDateUtc,

        [Parameter(Mandatory)]
        [datetime]$ToDateUtc,

        [Parameter(Mandatory)]
        [ValidateRange(1, 24)]
        [int]$ChunkHours
    )

    $rangeStart = $FromDateUtc.ToUniversalTime()
    $rangeEnd = $ToDateUtc.ToUniversalTime()
    if ($rangeStart -ge $rangeEnd) {
        throw 'FromDate must be before ToDate.'
    }

    $chunks = [System.Collections.Generic.List[object]]::new()
    $currentEnd = $rangeEnd
    $index = 0

    while ($currentEnd -gt $rangeStart) {
        $currentStart = $currentEnd.AddHours(-$ChunkHours)
        if ($currentStart -lt $rangeStart) {
            $currentStart = $rangeStart
        }

        $fileName = 'chunk_{0:D4}_{1:yyyyMMddTHHmmssfffffffZ}_{2:yyyyMMddTHHmmssfffffffZ}.ndjson' -f $index, $currentStart, $currentEnd
        $chunks.Add([PSCustomObject]@{
            Index         = $index
            FromDate      = $currentStart
            ToDate        = $currentEnd
            DurationTicks = ($currentEnd - $currentStart).Ticks
            FileName      = $fileName
            Attempt       = 0
        })
        $index++
        $currentEnd = $currentStart
    }

    return $chunks.ToArray()
}

function New-XdrEndpointTimelineRequestUri {
    <#
    .SYNOPSIS
        Builds a Defender for Endpoint device timeline API request URI.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure URI builder with no side effects.')]
    [OutputType([string])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$BaseUrl,

        [Parameter(Mandatory)]
        [string]$DeviceId,

        [Parameter(Mandatory)]
        [datetime]$FromDateUtc,

        [Parameter(Mandatory)]
        [datetime]$ToDateUtc,

        [Parameter(Mandatory)]
        [ValidateRange(1, 1000)]
        [int]$PageSize,

        [System.Collections.IDictionary]$Options = @{},

        [switch]$ExactTickPrecision
    )

    $dateFormat = if ($ExactTickPrecision) { 'yyyy-MM-ddTHH:mm:ss.fffffffZ' } else { 'yyyy-MM-ddTHH:mm:ss.fffZ' }
    $fromString = $FromDateUtc.ToUniversalTime().ToString($dateFormat, [System.Globalization.CultureInfo]::InvariantCulture)
    $toString = $ToDateUtc.ToUniversalTime().ToString($dateFormat, [System.Globalization.CultureInfo]::InvariantCulture)

    $generateIdentity = if ($Options.Contains('GenerateIdentityEvents')) { [bool]$Options['GenerateIdentityEvents'] } else { $true }
    $includeIdentity = if ($Options.Contains('IncludeIdentityEvents')) { [bool]$Options['IncludeIdentityEvents'] } else { $true }
    $supportMdiOnly = if ($Options.Contains('SupportMdiOnlyEvents')) { [bool]$Options['SupportMdiOnlyEvents'] } else { $true }
    $doNotUseCache = if ($Options.Contains('DoNotUseCache')) { [bool]$Options['DoNotUseCache'] } else { $false }
    $forceUseCache = if ($Options.Contains('ForceUseCache')) { [bool]$Options['ForceUseCache'] } else { $false }
    $includeSentinel = if ($Options.Contains('IncludeSentinelEvents')) { [bool]$Options['IncludeSentinelEvents'] } else { $false }

    $queryParams = [System.Collections.Generic.List[string]]::new()

    if ($Options.Contains('MachineDnsName') -and -not [string]::IsNullOrWhiteSpace([string]$Options['MachineDnsName'])) {
        $queryParams.Add("machineDnsName=$([System.Uri]::EscapeDataString([string]$Options['MachineDnsName']))")
    }
    if ($Options.Contains('SenseClientVersion') -and -not [string]::IsNullOrWhiteSpace([string]$Options['SenseClientVersion'])) {
        $queryParams.Add("SenseClientVersion=$([System.Uri]::EscapeDataString([string]$Options['SenseClientVersion']))")
    }
    if ($Options.Contains('MarkedEventsOnly') -and [bool]$Options['MarkedEventsOnly']) {
        $queryParams.Add('markedEventsOnly=true')
    }

    $queryParams.Add("generateIdentityEvents=$($generateIdentity.ToString().ToLowerInvariant())")
    $queryParams.Add("includeIdentityEvents=$($includeIdentity.ToString().ToLowerInvariant())")
    $queryParams.Add("supportMdiOnlyEvents=$($supportMdiOnly.ToString().ToLowerInvariant())")
    $queryParams.Add("fromDate=$([System.Uri]::EscapeDataString($fromString))")
    $queryParams.Add("toDate=$([System.Uri]::EscapeDataString($toString))")
    $queryParams.Add("correlationId=$([guid]::NewGuid())")
    $queryParams.Add("doNotUseCache=$($doNotUseCache.ToString().ToLowerInvariant())")
    $queryParams.Add("forceUseCache=$($forceUseCache.ToString().ToLowerInvariant())")
    $queryParams.Add("pageSize=$PageSize")
    $queryParams.Add("includeSentinelEvents=$($includeSentinel.ToString().ToLowerInvariant())")

    if ($Options.Contains('EventsGroups') -and $Options['EventsGroups']) {
        foreach ($group in @($Options['EventsGroups'])) {
            $queryParams.Add("eventsGroups=$([System.Uri]::EscapeDataString([string]$group))")
        }
    }
    if ($Options.Contains('DataTypes') -and $Options['DataTypes']) {
        foreach ($dataType in @($Options['DataTypes'])) {
            $queryParams.Add("dataTypes=$([System.Uri]::EscapeDataString([string]$dataType))")
        }
    }
    if ($Options.Contains('SourceProviders') -and $Options['SourceProviders']) {
        foreach ($provider in @($Options['SourceProviders'])) {
            $queryParams.Add("sourceProviders=$([System.Uri]::EscapeDataString([string]$provider))")
        }
    }

    $normalizedBase = $BaseUrl.TrimEnd('/')
    return "$normalizedBase/apiproxy/mtp/mdeTimelineExperience/machines/$DeviceId/events/?$($queryParams -join '&')"
}

function Resolve-XdrEndpointTimelinePrevUri {
    <#
    .SYNOPSIS
        Validates a Defender timeline Prev continuation reference against security and filter invariants.
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$BaseUrl,

        [Parameter(Mandatory)]
        [string]$DeviceId,

        [Parameter(Mandatory)]
        [string]$PrevReference,

        [Parameter(Mandatory)]
        [datetime]$ServiceFromDateUtc,

        [Parameter(Mandatory)]
        [datetime]$ServiceToDateUtc,

        [Parameter(Mandatory)]
        [datetime]$CurrentRequestToUtc,

        [Parameter(Mandatory)]
        [int]$ExpectedPageSize,

        [System.Collections.IDictionary]$ExpectedOptions = @{}
    )

    if ([string]::IsNullOrWhiteSpace($PrevReference) -or
        -not $PrevReference.StartsWith('/', [System.StringComparison]::Ordinal) -or
        $PrevReference.StartsWith('//', [System.StringComparison]::Ordinal) -or
        $PrevReference.Contains('#') -or
        $PrevReference.Contains('\')) {
        throw 'Endpoint timeline returned an invalid pagination URI.'
    }

    $querySeparator = $PrevReference.IndexOf('?')
    if ($querySeparator -lt 0) {
        throw 'Endpoint timeline returned a pagination URI without query parameters.'
    }

    $prevPath = $PrevReference.Substring(0, $querySeparator).TrimEnd('/')
    $prevQuery = $PrevReference.Substring($querySeparator + 1)
    $expectedPath = "/machines/$DeviceId/events"
    if (-not $prevPath.Equals($expectedPath, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Endpoint timeline pagination URI targeted an unexpected device or path.'
    }
    if ([string]::IsNullOrWhiteSpace($prevQuery) -or $prevQuery -match '%(?![0-9A-Fa-f]{2})') {
        throw 'Endpoint timeline pagination URI contained a malformed query string.'
    }

    $singletonKeys = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@(
            'fromDate', 'toDate', 'pageSize', 'includeSentinelEvents', 'IsScrollingForward',
            'ReportIdForScrolling', 'generateIdentityEvents', 'includeIdentityEvents',
            'supportMdiOnlyEvents', 'doNotUseCache', 'forceUseCache', 'markedEventsOnly',
            'machineDnsName', 'SenseClientVersion'
        ),
        [System.StringComparer]::OrdinalIgnoreCase
    )
    $multiKeys = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('eventsGroups', 'dataTypes', 'sourceProviders'),
        [System.StringComparer]::OrdinalIgnoreCase
    )
    $singleValues = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $multiValues = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[string]]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($part in ($prevQuery -split '&')) {
        if ($part -notmatch '^(?<Key>[A-Za-z][A-Za-z0-9._-]*)=(?<Val>.*)$') {
            throw 'Endpoint timeline pagination URI contained an invalid query parameter.'
        }
        $key = $Matches['Key']
        $rawVal = $Matches['Val']
        if ([string]::IsNullOrEmpty($rawVal)) {
            throw "Endpoint timeline pagination URI contained an empty value for '$key'."
        }
        try {
            $decodedVal = [System.Uri]::UnescapeDataString($rawVal)
        } catch {
            throw "Endpoint timeline pagination URI failed to decode '$key'."
        }

        if ($singletonKeys.Contains($key)) {
            if ($singleValues.ContainsKey($key)) {
                throw "Endpoint timeline pagination URI contained duplicate '$key' parameters."
            }
            $singleValues[$key] = $decodedVal
        } elseif ($multiKeys.Contains($key)) {
            if (-not $multiValues.ContainsKey($key)) {
                $multiValues[$key] = [System.Collections.Generic.List[string]]::new()
            }
            $multiValues[$key].Add($decodedVal)
        }
    }

    foreach ($reqKey in @('fromDate', 'toDate', 'pageSize', 'includeSentinelEvents', 'IsScrollingForward')) {
        if (-not $singleValues.ContainsKey($reqKey)) {
            throw "Endpoint timeline pagination URI is missing required parameter '$reqKey'."
        }
    }

    if (-not $singleValues['IsScrollingForward'].Equals('false', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Endpoint timeline pagination URI changed scroll direction.'
    }
    if ($singleValues['pageSize'] -ne [string]$ExpectedPageSize) {
        throw 'Endpoint timeline pagination URI changed pageSize.'
    }
    if ($singleValues.ContainsKey('ReportIdForScrolling') -and [string]::IsNullOrWhiteSpace($singleValues['ReportIdForScrolling'])) {
        throw 'Endpoint timeline pagination URI contained a blank ReportIdForScrolling.'
    }

    # Enforce preservation of all requested boolean flags (especially when configured to non-default values).
    $boolSpecs = @(
        @{ Key = 'generateIdentityEvents'; Option = 'GenerateIdentityEvents'; Default = $true }
        @{ Key = 'includeIdentityEvents';  Option = 'IncludeIdentityEvents';  Default = $true }
        @{ Key = 'supportMdiOnlyEvents';   Option = 'SupportMdiOnlyEvents';   Default = $true }
        @{ Key = 'doNotUseCache';          Option = 'DoNotUseCache';          Default = $false }
        @{ Key = 'forceUseCache';          Option = 'ForceUseCache';          Default = $false }
        @{ Key = 'includeSentinelEvents';  Option = 'IncludeSentinelEvents';  Default = $false }
    )
    foreach ($spec in $boolSpecs) {
        $expectedBool = if ($ExpectedOptions.Contains($spec.Option)) { [bool]$ExpectedOptions[$spec.Option] } else { [bool]$spec.Default }
        $expectedText = $expectedBool.ToString().ToLowerInvariant()
        if ($singleValues.ContainsKey($spec.Key)) {
            if (-not $singleValues[$spec.Key].Equals($expectedText, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Endpoint timeline pagination URI changed '$($spec.Key)'."
            }
        } elseif ($expectedBool -ne [bool]$spec.Default) {
            throw "Endpoint timeline pagination URI omitted non-default '$($spec.Key)'."
        }
    }

    $expectedMarked = if ($ExpectedOptions.Contains('MarkedEventsOnly')) { [bool]$ExpectedOptions['MarkedEventsOnly'] } else { $false }
    if ($expectedMarked) {
        if (-not $singleValues.ContainsKey('markedEventsOnly') -or -not $singleValues['markedEventsOnly'].Equals('true', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw 'Endpoint timeline pagination URI dropped or changed markedEventsOnly.'
        }
    } elseif ($singleValues.ContainsKey('markedEventsOnly') -and -not $singleValues['markedEventsOnly'].Equals('false', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Endpoint timeline pagination URI unexpectedly enabled markedEventsOnly.'
    }

    foreach ($strPair in @(
        @{ Key = 'machineDnsName'; Option = 'MachineDnsName' }
        @{ Key = 'SenseClientVersion'; Option = 'SenseClientVersion' }
    )) {
        $expectedStr = if ($ExpectedOptions.Contains($strPair.Option)) { [string]$ExpectedOptions[$strPair.Option] } else { '' }
        if (-not [string]::IsNullOrWhiteSpace($expectedStr)) {
            if (-not $singleValues.ContainsKey($strPair.Key) -or -not $singleValues[$strPair.Key].Equals($expectedStr, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Endpoint timeline pagination URI omitted or changed '$($strPair.Key)'."
            }
        } elseif ($singleValues.ContainsKey($strPair.Key)) {
            throw "Endpoint timeline pagination URI unexpectedly introduced '$($strPair.Key)'."
        }
    }

    foreach ($listPair in @(
        @{ Key = 'eventsGroups'; Option = 'EventsGroups' }
        @{ Key = 'dataTypes'; Option = 'DataTypes' }
        @{ Key = 'sourceProviders'; Option = 'SourceProviders' }
    )) {
        $expectedList = @(
            if ($ExpectedOptions.Contains($listPair.Option) -and $ExpectedOptions[$listPair.Option]) {
                $ExpectedOptions[$listPair.Option] | ForEach-Object { [string]$_ } | Sort-Object -Unique
            }
        )
        $actualList = @(
            if ($multiValues.ContainsKey($listPair.Key)) {
                $multiValues[$listPair.Key] | Sort-Object -Unique
            }
        )
        if ($expectedList.Count -ne $actualList.Count) {
            throw "Endpoint timeline pagination URI changed filter set '$($listPair.Key)'."
        }
        for ($i = 0; $i -lt $expectedList.Count; $i++) {
            if (-not [string]::Equals([string]$expectedList[$i], [string]$actualList[$i], [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Endpoint timeline pagination URI changed filter value in '$($listPair.Key)'."
            }
        }
    }

    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    $parsedFrom = [datetimeoffset]::MinValue
    $parsedTo = [datetimeoffset]::MinValue
    if (-not [datetimeoffset]::TryParse($singleValues['fromDate'], [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsedFrom) -or
        -not [datetimeoffset]::TryParse($singleValues['toDate'], [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsedTo)) {
        throw 'Endpoint timeline pagination URI contained unparseable dates.'
    }

    $contFromUtc = $parsedFrom.UtcDateTime
    $contToUtc = $parsedTo.UtcDateTime
    if ($contFromUtc -ne $ServiceFromDateUtc) {
        throw 'Endpoint timeline pagination URI changed fromDate.'
    }
    if ($contToUtc -ge $ServiceToDateUtc -or $contToUtc -gt $CurrentRequestToUtc -or $contToUtc -lt $ServiceFromDateUtc) {
        throw 'Endpoint timeline pagination URI returned an out-of-window toDate.'
    }

    $normalizedBase = $BaseUrl.TrimEnd('/')
    return [PSCustomObject]@{
        Uri         = "$normalizedBase/apiproxy/mtp/mdeTimelineExperience$PrevReference"
        FromDateUtc = $contFromUtc
        ToDateUtc   = $contToUtc
    }
}

function New-XdrEndpointTimelineHttpClient {
    <#
    .SYNOPSIS
        Creates a reusable streaming HttpClient configured with session cookies and automatic decompression.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory HTTP client instance.')]
    [OutputType([System.Net.Http.HttpClient])]
    [CmdletBinding()]
    param (
        [Parameter()]
        [object[]]$CookieData
    )

    $cookieContainer = [System.Net.CookieContainer]::new()
    foreach ($cookieInfo in @($CookieData)) {
        if ($null -eq $cookieInfo) { continue }
        $cookie = [System.Net.Cookie]::new(
            [string]$cookieInfo.Name,
            [string]$cookieInfo.Value,
            [string]$cookieInfo.Path,
            [string]$cookieInfo.Domain
        )
        $cookieContainer.Add($cookie)
    }

    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.CookieContainer = $cookieContainer
    $handler.UseCookies = $true
    $handler.AllowAutoRedirect = $false
    $handler.AutomaticDecompression = [System.Net.DecompressionMethods]::All

    $client = [System.Net.Http.HttpClient]::new($handler, $true)
    $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
    return $client
}

function Invoke-XdrEndpointTimelinePageFetch {
    <#
    .SYNOPSIS
        Streams a single endpoint timeline page directly from HttpClient into System.Text.Json.JsonDocument with zero UTF-16 string or PSCustomObject buffering.
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$Uri,

        [Parameter(Mandatory)]
        [System.Net.Http.HttpClient]$HttpClient,

        [Parameter(Mandatory)]
        [hashtable]$Headers,

        [Parameter(Mandatory)]
        [int]$ChunkIndex,

        [int]$MaxRetries = 5,

        [int]$RequestTimeoutSeconds = 120,

        [int]$PartialResponseAttempts = 4,

        [int]$MaxRetryAfterSeconds = 300,

        [int]$MaxBackoffSeconds = 30,

        [System.Threading.CancellationToken]$CancellationToken = [System.Threading.CancellationToken]::None
    )

    $retryCount = 0

    for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
        if ($CancellationToken.IsCancellationRequested) {
            throw [System.InvalidOperationException]::new("Transport|$retryCount|Chunk $ChunkIndex endpoint timeline request cancelled by overall timeout.")
        }
        $jsonDoc = $null
        $httpRequest = $null
        $httpResponse = $null
        $responseStream = $null
        $cts = $null
        try {
            $httpRequest = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $Uri)
            $null = $httpRequest.Headers.TryAddWithoutValidation('Accept', 'application/json')
            foreach ($kv in $Headers.GetEnumerator()) {
                $key = [string]$kv.Key
                if ([string]::IsNullOrWhiteSpace($key) -or $key.Equals('Content-Type', [System.StringComparison]::OrdinalIgnoreCase)) {
                    continue
                }
                $null = $httpRequest.Headers.TryAddWithoutValidation($key, [string]$kv.Value)
            }

            $cts = [System.Threading.CancellationTokenSource]::CreateLinkedTokenSource($CancellationToken)
            $cts.CancelAfter([timespan]::FromSeconds($RequestTimeoutSeconds))
            $httpResponse = $HttpClient.SendAsync(
                $httpRequest,
                [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead,
                $cts.Token
            ).GetAwaiter().GetResult()

            $statusCode = [int]$httpResponse.StatusCode
            if ($statusCode -ne 200) {
                if ($statusCode -in @(401, 403)) {
                    throw [System.InvalidOperationException]::new("Authentication|$retryCount|Chunk $ChunkIndex endpoint timeline authentication failed (HTTP $statusCode).")
                }

                $isTransientHttp = ($statusCode -in @(408, 429)) -or ($statusCode -ge 500 -and $statusCode -le 599)
                if ($isTransientHttp) {
                    if ($attempt -eq $MaxRetries) {
                        throw [System.InvalidOperationException]::new("TransientHttp|$retryCount|Chunk $ChunkIndex endpoint timeline request failed after $attempt attempt(s) (HTTP $statusCode).")
                    }
                    $retryCount++
                    $delaySeconds = $null
                    if ($statusCode -eq 429 -and $httpResponse.Headers -and $httpResponse.Headers.RetryAfter) {
                        $retryAfter = $httpResponse.Headers.RetryAfter
                        if ($null -ne $retryAfter.Delta) {
                            $delaySeconds = [math]::Ceiling($retryAfter.Delta.TotalSeconds)
                        } elseif ($null -ne $retryAfter.Date) {
                            $delaySeconds = [math]::Ceiling(($retryAfter.Date.UtcDateTime - [datetime]::UtcNow).TotalSeconds)
                        }
                        if ($null -ne $delaySeconds) {
                            $delaySeconds = [math]::Max(0, [math]::Min($MaxRetryAfterSeconds, $delaySeconds))
                        }
                    }
                    if ($null -eq $delaySeconds) {
                        $delaySeconds = [math]::Max(0, [math]::Min($MaxBackoffSeconds, [math]::Pow(2, $attempt - 1) + (Get-Random -Minimum 0 -Maximum 3)))
                    }
                    if ($delaySeconds -gt 0 -and $CancellationToken.WaitHandle.WaitOne([timespan]::FromSeconds($delaySeconds))) {
                        throw [System.InvalidOperationException]::new("Transport|$retryCount|Chunk $ChunkIndex endpoint timeline request cancelled by overall timeout.")
                    }
                    continue
                }

                if ($statusCode -ge 200 -and $statusCode -le 299) {
                    throw [System.InvalidOperationException]::new("Protocol|$retryCount|Chunk $ChunkIndex received unexpected HTTP status $statusCode from the endpoint timeline API.")
                }
                throw [System.InvalidOperationException]::new("PermanentHttp|$retryCount|Chunk $ChunkIndex endpoint timeline request failed permanently (HTTP $statusCode).")
            }

            $responseStream = $httpResponse.Content.ReadAsStreamAsync($cts.Token).GetAwaiter().GetResult()
            $jsonDoc = [System.Text.Json.JsonDocument]::ParseAsync(
                $responseStream,
                [System.Text.Json.JsonDocumentOptions]::new(),
                $cts.Token
            ).GetAwaiter().GetResult()

            $root = $jsonDoc.RootElement
            $itemsProp = [System.Text.Json.JsonElement]::new()
            if ($root.ValueKind -ne [System.Text.Json.JsonValueKind]::Object -or
                -not $root.TryGetProperty('Items', [ref]$itemsProp) -or
                $itemsProp.ValueKind -ne [System.Text.Json.JsonValueKind]::Array) {
                $jsonDoc.Dispose()
                $jsonDoc = $null
                throw [System.InvalidOperationException]::new("Protocol|$retryCount|Chunk $ChunkIndex received an invalid endpoint timeline page.")
            }

            $prevCheckProp = [System.Text.Json.JsonElement]::new()
            if ($root.TryGetProperty('Prev', [ref]$prevCheckProp) -and
                $prevCheckProp.ValueKind -ne [System.Text.Json.JsonValueKind]::Null -and
                $prevCheckProp.ValueKind -ne [System.Text.Json.JsonValueKind]::String) {
                $jsonDoc.Dispose()
                $jsonDoc = $null
                throw [System.InvalidOperationException]::new("Protocol|$retryCount|Chunk $ChunkIndex received a non-string Prev continuation value.")
            }

            $hasPartialReasons = $false
            $partialProp = [System.Text.Json.JsonElement]::new()
            if ($root.TryGetProperty('PartialResponseReasons', [ref]$partialProp)) {
                if ($partialProp.ValueKind -eq [System.Text.Json.JsonValueKind]::Array) {
                    foreach ($reasonEl in $partialProp.EnumerateArray()) {
                        $reasonText = if ($reasonEl.ValueKind -eq [System.Text.Json.JsonValueKind]::String) { $reasonEl.GetString() } else { $reasonEl.GetRawText() }
                        if (-not [string]::IsNullOrWhiteSpace($reasonText) -and $reasonText -ne 'null') {
                            $hasPartialReasons = $true
                            break
                        }
                    }
                } elseif ($partialProp.ValueKind -ne [System.Text.Json.JsonValueKind]::Null) {
                    $jsonDoc.Dispose()
                    $jsonDoc = $null
                    throw [System.InvalidOperationException]::new("Protocol|$retryCount|Chunk $ChunkIndex received an invalid PartialResponseReasons value.")
                }
            }

            if ($hasPartialReasons) {
                $jsonDoc.Dispose()
                $jsonDoc = $null
                if ($attempt -ge $PartialResponseAttempts -or $attempt -eq $MaxRetries) {
                    throw [System.InvalidOperationException]::new("PartialResponse|$retryCount|Chunk $ChunkIndex received a partial API response after $attempt attempt(s).")
                }
                $retryCount++
                $delaySeconds = if ($PartialResponseAttempts -le 3) {
                    [math]::Min($MaxBackoffSeconds, $attempt)
                } else {
                    [math]::Min([math]::Min(15, $MaxBackoffSeconds), [math]::Pow(2, $attempt - 1) + (Get-Random -Minimum 1 -Maximum 3))
                }
                if ($delaySeconds -gt 0 -and $CancellationToken.WaitHandle.WaitOne([timespan]::FromSeconds($delaySeconds))) {
                    throw [System.InvalidOperationException]::new("Transport|$retryCount|Chunk $ChunkIndex endpoint timeline request cancelled by overall timeout.")
                }
                continue
            }

            $returnedDoc = $jsonDoc
            $jsonDoc = $null
            return [PSCustomObject]@{
                Document   = $returnedDoc
                RetryCount = $retryCount
            }
        } catch {
            if ($jsonDoc) {
                $jsonDoc.Dispose()
                $jsonDoc = $null
            }
            if ($_.Exception -and $_.Exception.Message -match '^(Authentication|PermanentHttp|TransientHttp|Transport|PartialResponse|Protocol|BoundaryOverflow)\|\d+\|') {
                throw
            }

            if ($CancellationToken.IsCancellationRequested) {
                throw [System.InvalidOperationException]::new("Transport|$retryCount|Chunk $ChunkIndex endpoint timeline request cancelled by overall timeout.", $_.Exception)
            }

            $isMalformedJson = $false
            $isTransportFailure = $false
            $cursor = $_.Exception
            while ($null -ne $cursor) {
                if ($cursor -is [System.Text.Json.JsonException] -or
                    $cursor.GetType().FullName -in @(
                        'Newtonsoft.Json.JsonReaderException',
                        'Newtonsoft.Json.JsonSerializationException'
                    )) {
                    $isMalformedJson = $true
                    break
                }
                if ($cursor -is [System.Net.Http.HttpRequestException] -or
                    $cursor -is [System.Net.WebException] -or
                    $cursor -is [System.Net.Sockets.SocketException] -or
                    $cursor -is [System.IO.IOException] -or
                    $cursor -is [System.Threading.Tasks.TaskCanceledException] -or
                    $cursor -is [System.OperationCanceledException] -or
                    $cursor -is [System.TimeoutException]) {
                    $isTransportFailure = $true
                }
                $cursor = $cursor.InnerException
            }

            if ($isMalformedJson) {
                throw [System.InvalidOperationException]::new("Protocol|$retryCount|Chunk $ChunkIndex received malformed JSON from the endpoint timeline API.", $_.Exception)
            }

            if (-not $isTransportFailure -or $attempt -eq $MaxRetries) {
                if ($isTransportFailure) {
                    throw [System.InvalidOperationException]::new("Transport|$retryCount|Chunk $ChunkIndex endpoint timeline transport failed after $attempt attempt(s).", $_.Exception)
                }
                throw [System.InvalidOperationException]::new("Protocol|$retryCount|Chunk $ChunkIndex endpoint timeline request failed with a protocol error.", $_.Exception)
            }

            $retryCount++
            $delaySeconds = [math]::Max(0, [math]::Min($MaxBackoffSeconds, [math]::Pow(2, $attempt - 1) + (Get-Random -Minimum 0 -Maximum 3)))
            if ($delaySeconds -gt 0 -and $CancellationToken.WaitHandle.WaitOne([timespan]::FromSeconds($delaySeconds))) {
                throw [System.InvalidOperationException]::new("Transport|$retryCount|Chunk $ChunkIndex endpoint timeline request cancelled by overall timeout.")
            }
        } finally {
            if ($responseStream) { try { $responseStream.Dispose() } catch { $null = $_ } }
            if ($httpResponse) { try { $httpResponse.Dispose() } catch { $null = $_ } }
            if ($httpRequest) { try { $httpRequest.Dispose() } catch { $null = $_ } }
            if ($cts) { try { $cts.Dispose() } catch { $null = $_ } }
        }
    }
}

function Invoke-XdrEndpointTimelineChunk {
    <#
    .SYNOPSIS
        Downloads one bounded endpoint timeline interval to an atomic NDJSON part using zero-PSCustomObject JsonDocument streaming.
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        $Chunk,

        [Parameter(Mandatory)]
        [hashtable]$SharedParameters,

        $StatusMap
    )

    $chunkIndex = [int]$Chunk.Index
    $chunkFromDate = ([datetime]$Chunk.FromDate).ToUniversalTime()
    $chunkToDate = ([datetime]$Chunk.ToDate).ToUniversalTime()
    $filePath = Join-Path ([string]$SharedParameters['PartsPath']) ([string]$Chunk.FileName)
    $partialPath = "$filePath.partial"
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

    $fileStream = $null
    $fileHasher = $null
    $hashingStream = $null
    $jsonWriter = $null
    $ownedHttpClient = $null

    $eventCount = 0L
    $pageCount = 0
    $boundaryProbeCount = 0
    $recoveredBoundaryEventCount = 0L
    $retryCount = 0
    $missingTimestampCount = 0L
    $boundaryTimestampCount = 0L
    $failureClass = 'Protocol'
    $requestUri = $null

    try {
        if (Test-Path -LiteralPath $partialPath) {
            Remove-Item -LiteralPath $partialPath -Force
        }

        $httpClient = if ($SharedParameters.Contains('HttpClient') -and $SharedParameters['HttpClient'] -is [System.Net.Http.HttpClient]) {
            $SharedParameters['HttpClient']
        } else {
            try {
                $ownedHttpClient = New-XdrEndpointTimelineHttpClient -CookieData @($SharedParameters['CookieData'])
                $ownedHttpClient
            } catch {
                throw [System.InvalidOperationException]::new("Authentication|0|Chunk $chunkIndex failed to construct endpoint timeline authentication session.")
            }
        }

        $partialResponseAttempts = if ($null -ne $Chunk.PSObject.Properties['Attempt'] -and [int]$Chunk.Attempt -gt 0) { 4 } else { 3 }

        $headersData = @{}
        foreach ($kv in $SharedParameters['HeadersData'].GetEnumerator()) {
            $headersData[[string]$kv.Key] = [string]$kv.Value
        }

        # Outward millisecond envelope for initial request; filter emitted rows strictly to [chunkFromDate, chunkToDate).
        $serviceFromDate = $chunkFromDate.AddTicks(-($chunkFromDate.Ticks % [timespan]::TicksPerMillisecond))
        $serviceToDate = $chunkToDate
        $toRemainder = $chunkToDate.Ticks % [timespan]::TicksPerMillisecond
        if ($toRemainder -ne 0) {
            $serviceToDate = $chunkToDate.AddTicks([timespan]::TicksPerMillisecond - $toRemainder)
        }

        $baseUrl = [string]$SharedParameters['BaseUrl']
        $deviceId = [string]$SharedParameters['DeviceId']
        $pageSize = [int]$SharedParameters['PageSize']
        $maxRetries = [int]$SharedParameters['MaxRetries']
        $requestTimeoutSeconds = [int]$SharedParameters['RequestTimeoutSeconds']
        $maxPagesPerChunk = [int]$SharedParameters['MaxPagesPerChunk']
        $maxRetryAfterSeconds = if ($SharedParameters.Contains('MaxRetryAfterSeconds') -and $null -ne $SharedParameters['MaxRetryAfterSeconds']) { [int]$SharedParameters['MaxRetryAfterSeconds'] } else { 300 }
        $maxBackoffSeconds = if ($SharedParameters.Contains('MaxBackoffSeconds') -and $null -ne $SharedParameters['MaxBackoffSeconds']) { [int]$SharedParameters['MaxBackoffSeconds'] } else { 30 }
        $cancellationToken = if ($SharedParameters.Contains('CancellationToken') -and $SharedParameters['CancellationToken'] -is [System.Threading.CancellationToken]) {
            $SharedParameters['CancellationToken']
        } else {
            [System.Threading.CancellationToken]::None
        }
        $maxExactTickEvents = 1000
        $requestOptions = if ($SharedParameters.Contains('RequestOptions') -and $SharedParameters['RequestOptions']) {
            $SharedParameters['RequestOptions']
        } else {
            @{}
        }

        $requestUri = New-XdrEndpointTimelineRequestUri `
            -BaseUrl $baseUrl `
            -DeviceId $deviceId `
            -FromDateUtc $serviceFromDate `
            -ToDateUtc $serviceToDate `
            -PageSize $pageSize `
            -Options $requestOptions

        $seenUris = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        $currentRequestToUtc = $serviceToDate

        if (-not $IsWindows -and ('System.IO.UnixFileMode' -as [type])) {
            $chunkStreamOpts = [System.IO.FileStreamOptions]::new()
            $chunkStreamOpts.Mode = [System.IO.FileMode]::CreateNew
            $chunkStreamOpts.Access = [System.IO.FileAccess]::Write
            $chunkStreamOpts.Share = [System.IO.FileShare]::None
            $chunkStreamOpts.BufferSize = 1MB
            $chunkStreamOpts.Options = [System.IO.FileOptions]::SequentialScan
            $chunkStreamOpts.UnixCreateMode = [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite
            $fileStream = [System.IO.FileStream]::new($partialPath, $chunkStreamOpts)
        } else {
            $fileStream = [System.IO.FileStream]::new(
                $partialPath,
                [System.IO.FileMode]::CreateNew,
                [System.IO.FileAccess]::Write,
                [System.IO.FileShare]::None,
                1MB,
                [System.IO.FileOptions]::SequentialScan
            )
        }
        $fileHasher = [System.Security.Cryptography.SHA256]::Create()
        $hashingStream = [System.Security.Cryptography.CryptoStream]::new(
            $fileStream,
            $fileHasher,
            [System.Security.Cryptography.CryptoStreamMode]::Write,
            $true
        )
        $writerOptions = [System.Text.Json.JsonWriterOptions]::new()
        $writerOptions.Indented = $false
        $writerOptions.Encoder = [System.Text.Encodings.Web.JavaScriptEncoder]::UnsafeRelaxedJsonEscaping
        $jsonWriter = [System.Text.Json.Utf8JsonWriter]::new($hashingStream, $writerOptions)

        # Bounded per-worker state: retains cloned JsonElements only for the active oldest timestamp (<= 1000).
        $trackedTailTimestampUtc = $null
        $trackedTailElements = [System.Collections.Generic.List[System.Text.Json.JsonElement]]::new()
        $previousTimestampUtc = $null
        $lastReconciledTimestampUtc = $null

        while ($requestUri) {
            if ($cancellationToken.IsCancellationRequested) {
                throw [System.InvalidOperationException]::new("Transport|0|Chunk $chunkIndex endpoint timeline request cancelled by overall timeout.")
            }
            if (-not $seenUris.Add($requestUri)) {
                throw [System.InvalidOperationException]::new("Protocol|0|Chunk $chunkIndex encountered a repeated pagination URI.")
            }
            if ($pageCount -ge $maxPagesPerChunk) {
                throw [System.InvalidOperationException]::new("Protocol|0|Chunk $chunkIndex exceeded the internal page limit of $maxPagesPerChunk.")
            }

            $fetchResult = Invoke-XdrEndpointTimelinePageFetch `
                -Uri $requestUri `
                -HttpClient $httpClient `
                -Headers $headersData `
                -ChunkIndex $chunkIndex `
                -MaxRetries $maxRetries `
                -RequestTimeoutSeconds $requestTimeoutSeconds `
                -PartialResponseAttempts $partialResponseAttempts `
                -MaxRetryAfterSeconds $maxRetryAfterSeconds `
                -MaxBackoffSeconds $maxBackoffSeconds `
                -CancellationToken $cancellationToken

            $retryCount += [int]$fetchResult.RetryCount
            $pageDoc = $fetchResult.Document
            $prevReference = $null

            try {
                $root = $pageDoc.RootElement
                $itemsProp = $root.GetProperty('Items')
                $pageCount++

                foreach ($itemElement in $itemsProp.EnumerateArray()) {
                    $utcTimestamp = Get-XdrEndpointTimelineJsonTimestampUtc -EventItem $itemElement
                    if ($null -eq $utcTimestamp) {
                        $missingTimestampCount++
                        throw [System.InvalidOperationException]::new("Protocol|0|Chunk $chunkIndex received an event without a parseable timestamp.")
                    }
                    if ($utcTimestamp -lt $serviceFromDate -or $utcTimestamp -gt $currentRequestToUtc) {
                        throw [System.InvalidOperationException]::new("Protocol|0|Chunk $chunkIndex received an event outside its active request bounds: $($utcTimestamp.ToString('o')).")
                    }
                    if ($null -ne $previousTimestampUtc -and $utcTimestamp -gt $previousTimestampUtc) {
                        throw [System.InvalidOperationException]::new("Protocol|0|Chunk $chunkIndex received out-of-order events: $($utcTimestamp.ToString('o')) followed $($previousTimestampUtc.ToString('o')).")
                    }
                    if ($null -ne $lastReconciledTimestampUtc -and $utcTimestamp -ge $lastReconciledTimestampUtc) {
                        throw [System.InvalidOperationException]::new("Protocol|0|Chunk $chunkIndex received an event at or after a previously reconciled timestamp: $($utcTimestamp.ToString('o')).")
                    }
                    $previousTimestampUtc = $utcTimestamp

                    if ($utcTimestamp -eq $chunkFromDate -or $utcTimestamp -eq $chunkToDate) {
                        $boundaryTimestampCount++
                    }
                    if ($utcTimestamp -lt $chunkFromDate -or $utcTimestamp -ge $chunkToDate) {
                        continue
                    }

                    if ($null -eq $trackedTailTimestampUtc -or $utcTimestamp -lt $trackedTailTimestampUtc) {
                        $trackedTailTimestampUtc = $utcTimestamp
                        $trackedTailElements.Clear()
                        $trackedTailElements.Add($itemElement.Clone())
                    } elseif ($utcTimestamp -eq $trackedTailTimestampUtc) {
                        $trackedTailElements.Add($itemElement.Clone())
                        if ($trackedTailElements.Count -gt $maxExactTickEvents) {
                            throw [System.InvalidOperationException]::new("BoundaryOverflow|0|Chunk $chunkIndex exceeded $maxExactTickEvents events at exact timestamp $($trackedTailTimestampUtc.ToString('o')); completeness cannot be verified.")
                        }
                    }

                    $itemElement.WriteTo($jsonWriter)
                    $jsonWriter.Flush()
                    $hashingStream.WriteByte(0x0A)
                    $jsonWriter.Reset()
                    $eventCount++
                }

                $prevProp = [System.Text.Json.JsonElement]::new()
                if ($root.TryGetProperty('Prev', [ref]$prevProp) -and $prevProp.ValueKind -eq [System.Text.Json.JsonValueKind]::String) {
                    $prevReference = $prevProp.GetString()
                }
            } finally {
                $pageDoc.Dispose()
            }

            if ($null -ne $StatusMap) {
                $StatusMap[$chunkIndex] = [PSCustomObject]@{
                    Pages      = $pageCount
                    Events     = $eventCount
                    Bytes      = $fileStream.Position
                    UpdatedUtc = [datetime]::UtcNow
                }
            }

            if ([string]::IsNullOrWhiteSpace($prevReference)) {
                $requestUri = $null
                continue
            }

            $prevInfo = Resolve-XdrEndpointTimelinePrevUri `
                -BaseUrl $baseUrl `
                -DeviceId $deviceId `
                -PrevReference $prevReference `
                -ServiceFromDateUtc $serviceFromDate `
                -ServiceToDateUtc $serviceToDate `
                -CurrentRequestToUtc $currentRequestToUtc `
                -ExpectedPageSize $pageSize `
                -ExpectedOptions $requestOptions

            # #235: Exact-tick boundary reconciliation when Prev steps strictly past T_tail.
            if ($null -ne $trackedTailTimestampUtc -and
                $trackedTailElements.Count -gt 0 -and
                $prevInfo.ToDateUtc -lt $trackedTailTimestampUtc) {

                $probeUri = New-XdrEndpointTimelineRequestUri `
                    -BaseUrl $baseUrl `
                    -DeviceId $deviceId `
                    -FromDateUtc $trackedTailTimestampUtc `
                    -ToDateUtc $trackedTailTimestampUtc `
                    -PageSize $maxExactTickEvents `
                    -Options $requestOptions `
                    -ExactTickPrecision

                $probeFetch = Invoke-XdrEndpointTimelinePageFetch `
                    -Uri $probeUri `
                    -HttpClient $httpClient `
                    -Headers $headersData `
                    -ChunkIndex $chunkIndex `
                    -MaxRetries $maxRetries `
                    -RequestTimeoutSeconds $requestTimeoutSeconds `
                    -PartialResponseAttempts $partialResponseAttempts `
                    -MaxRetryAfterSeconds $maxRetryAfterSeconds `
                    -MaxBackoffSeconds $maxBackoffSeconds `
                    -CancellationToken $cancellationToken

                $retryCount += [int]$probeFetch.RetryCount
                $boundaryProbeCount++
                $probeDoc = $probeFetch.Document

                try {
                    $probeRoot = $probeDoc.RootElement
                    $probePrevProp = [System.Text.Json.JsonElement]::new()
                    if ($probeRoot.TryGetProperty('Prev', [ref]$probePrevProp) -and
                        $probePrevProp.ValueKind -eq [System.Text.Json.JsonValueKind]::String -and
                        -not [string]::IsNullOrWhiteSpace($probePrevProp.GetString())) {
                        throw [System.InvalidOperationException]::new("BoundaryOverflow|0|Chunk $chunkIndex exceeded $maxExactTickEvents events at exact timestamp $($trackedTailTimestampUtc.ToString('o')); completeness cannot be verified.")
                    }

                    $probeExactElements = [System.Collections.Generic.List[System.Text.Json.JsonElement]]::new()
                    foreach ($probeEl in $probeRoot.GetProperty('Items').EnumerateArray()) {
                        $probeTs = Get-XdrEndpointTimelineJsonTimestampUtc -EventItem $probeEl
                        if ($null -eq $probeTs) {
                            $missingTimestampCount++
                            throw [System.InvalidOperationException]::new("Protocol|0|Chunk $chunkIndex boundary probe received an event without a parseable timestamp.")
                        }
                        if ($probeTs -eq $trackedTailTimestampUtc) {
                            $probeExactElements.Add($probeEl)
                        }
                    }

                    if ($probeExactElements.Count -gt $maxExactTickEvents) {
                        throw [System.InvalidOperationException]::new("BoundaryOverflow|0|Chunk $chunkIndex exceeded $maxExactTickEvents events at exact timestamp $($trackedTailTimestampUtc.ToString('o')); completeness cannot be verified.")
                    }

                    # Pass 1: exact canonical multiset matching
                    $seenByExact = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[System.Text.Json.JsonElement]]]::new([System.StringComparer]::Ordinal)
                    foreach ($seenEl in $trackedTailElements) {
                        $seenKey = Get-XdrEndpointTimelineCanonicalJson -Element $seenEl
                        if (-not $seenByExact.ContainsKey($seenKey)) {
                            $seenByExact[$seenKey] = [System.Collections.Generic.List[System.Text.Json.JsonElement]]::new()
                        }
                        $seenByExact[$seenKey].Add($seenEl)
                    }

                    $unmatchedProbe = [System.Collections.Generic.List[System.Text.Json.JsonElement]]::new()
                    foreach ($probeEl in $probeExactElements) {
                        $probeKey = Get-XdrEndpointTimelineCanonicalJson -Element $probeEl
                        if ($seenByExact.ContainsKey($probeKey) -and $seenByExact[$probeKey].Count -gt 0) {
                            $seenByExact[$probeKey].RemoveAt($seenByExact[$probeKey].Count - 1)
                            continue
                        }
                        $unmatchedProbe.Add($probeEl)
                    }

                    $unmatchedSeen = [System.Collections.Generic.List[System.Text.Json.JsonElement]]::new()
                    foreach ($remainingList in $seenByExact.Values) {
                        foreach ($el in $remainingList) {
                            $unmatchedSeen.Add($el)
                        }
                    }

                    # Pass 1B: OneCyber rows (ActionType=OneCyber & JSON bool IsCyberData=true) receive ephemeral
                    # ReportId/MergedItemsReportIds/CyberActionType per HTTP query while all other payload fields stay
                    # identical; Defender's 1-tick probe may also return a strict subset of already-emitted OneCyber rows.
                    if ($unmatchedSeen.Count -gt 0 -and $unmatchedProbe.Count -gt 0) {
                        $oneCyberSeen = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[System.Text.Json.JsonElement]]]::new([System.StringComparer]::Ordinal)
                        $stillUnmatchedSeen = [System.Collections.Generic.List[System.Text.Json.JsonElement]]::new()
                        foreach ($seenEl in $unmatchedSeen) {
                            if (Test-XdrEndpointTimelineIsOneCyberEvent -Element $seenEl) {
                                $cyberKey = Get-XdrEndpointTimelineCanonicalJson -Element $seenEl -ExcludePageMergeFields -ExcludeEphemeralReportId
                                if (-not $oneCyberSeen.ContainsKey($cyberKey)) {
                                    $oneCyberSeen[$cyberKey] = [System.Collections.Generic.List[System.Text.Json.JsonElement]]::new()
                                }
                                $oneCyberSeen[$cyberKey].Add($seenEl)
                            } else {
                                $stillUnmatchedSeen.Add($seenEl)
                            }
                        }

                        if ($oneCyberSeen.Count -gt 0) {
                            $stillUnmatchedProbe = [System.Collections.Generic.List[System.Text.Json.JsonElement]]::new()
                            $unmatchedProbeOneCyberCount = 0
                            foreach ($probeEl in $unmatchedProbe) {
                                if (Test-XdrEndpointTimelineIsOneCyberEvent -Element $probeEl) {
                                    $cyberKey = Get-XdrEndpointTimelineCanonicalJson -Element $probeEl -ExcludePageMergeFields -ExcludeEphemeralReportId
                                    if ($oneCyberSeen.ContainsKey($cyberKey) -and $oneCyberSeen[$cyberKey].Count -gt 0) {
                                        $oneCyberSeen[$cyberKey].RemoveAt($oneCyberSeen[$cyberKey].Count - 1)
                                        continue
                                    }
                                    $unmatchedProbeOneCyberCount++
                                }
                                $stillUnmatchedProbe.Add($probeEl)
                            }
                            # If Defender's 1-tick probe returned a strict subset of already-emitted OneCyber rows
                            # (zero unexplained probe OneCyber rows), do not fail the chunk for rows already emitted.
                            if ($unmatchedProbeOneCyberCount -gt 0) {
                                foreach ($remList in $oneCyberSeen.Values) {
                                    foreach ($el in $remList) {
                                        $stillUnmatchedSeen.Add($el)
                                    }
                                }
                            }
                            $unmatchedSeen = $stillUnmatchedSeen
                            $unmatchedProbe = $stillUnmatchedProbe
                        }
                    } elseif ($unmatchedSeen.Count -gt 0 -and $unmatchedProbe.Count -eq 0) {
                        # Strict subset where probe omitted already-emitted OneCyber row(s) and returned zero unmatched probe rows.
                        $stillUnmatchedSeen = [System.Collections.Generic.List[System.Text.Json.JsonElement]]::new()
                        foreach ($seenEl in $unmatchedSeen) {
                            if (-not (Test-XdrEndpointTimelineIsOneCyberEvent -Element $seenEl)) {
                                $stillUnmatchedSeen.Add($seenEl)
                            }
                        }
                        $unmatchedSeen = $stillUnmatchedSeen
                    }

                    # Pass 2: order-independent maximum bipartite matching (residual first, with per-ReportId full-graph fallback)
                    $missingToEmit = [System.Collections.Generic.List[System.Text.Json.JsonElement]]::new()
                    if ($unmatchedSeen.Count -gt 0) {
                        $residualResolved = $false
                        if ($unmatchedProbe.Count -ge $unmatchedSeen.Count) {
                            $seenEntries = [System.Collections.Generic.List[object]]::new($unmatchedSeen.Count)
                            foreach ($el in $unmatchedSeen) {
                                $seenEntries.Add([PSCustomObject]@{
                                    Element    = $el
                                    ExactJson  = ''
                                    StableJson = (Get-XdrEndpointTimelineCanonicalJson -Element $el -ExcludePageMergeFields)
                                })
                            }
                            $probeEntries = [System.Collections.Generic.List[object]]::new($unmatchedProbe.Count)
                            foreach ($el in $unmatchedProbe) {
                                $probeEntries.Add([PSCustomObject]@{
                                    Element    = $el
                                    ExactJson  = ''
                                    StableJson = (Get-XdrEndpointTimelineCanonicalJson -Element $el -ExcludePageMergeFields)
                                })
                            }

                            $bipartite = Find-XdrEndpointTimelineBipartiteMatch -SeenEntries $seenEntries -ProbeEntries $probeEntries
                            if ($bipartite.UnmatchedSeen -eq 0) {
                                $residualResolved = $true
                                for ($v = 0; $v -lt $unmatchedProbe.Count; $v++) {
                                    if (-not $bipartite.MatchedProbeSet.Contains($v)) {
                                        $missingToEmit.Add($unmatchedProbe[$v])
                                    }
                                }
                            }
                        }

                        if (-not $residualResolved) {
                            # Full-graph per-ReportId fallback permits reassigning exact-matched pairs when required
                            # while still respecting strict-subset OneCyber omissions.
                            $seenNoId = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
                            $seenOneCyber = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
                            $seenById = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[object]]]::new([System.StringComparer]::Ordinal)
                            foreach ($el in $trackedTailElements) {
                                if (Test-XdrEndpointTimelineIsOneCyberEvent -Element $el) {
                                    $cyberKey = Get-XdrEndpointTimelineCanonicalJson -Element $el -ExcludePageMergeFields -ExcludeEphemeralReportId
                                    if (-not $seenOneCyber.ContainsKey($cyberKey)) { $seenOneCyber[$cyberKey] = 0 }
                                    $seenOneCyber[$cyberKey] = $seenOneCyber[$cyberKey] + 1
                                    continue
                                }
                                $rid = Get-XdrJsonStringProperty -Element $el -Name 'ReportId'
                                $exactKey = Get-XdrEndpointTimelineCanonicalJson -Element $el
                                if ([string]::IsNullOrWhiteSpace($rid)) {
                                    if (-not $seenNoId.ContainsKey($exactKey)) { $seenNoId[$exactKey] = 0 }
                                    $seenNoId[$exactKey] = $seenNoId[$exactKey] + 1
                                } else {
                                    if (-not $seenById.ContainsKey($rid)) {
                                        $seenById[$rid] = [System.Collections.Generic.List[object]]::new()
                                    }
                                    $seenById[$rid].Add([PSCustomObject]@{
                                        Element    = $el
                                        ExactJson  = $exactKey
                                        StableJson = (Get-XdrEndpointTimelineCanonicalJson -Element $el -ExcludePageMergeFields)
                                    })
                                }
                            }

                            $probeById = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[object]]]::new([System.StringComparer]::Ordinal)
                            $unmatchedProbeOneCyberFull = 0
                            foreach ($el in $probeExactElements) {
                                if (Test-XdrEndpointTimelineIsOneCyberEvent -Element $el) {
                                    $cyberKey = Get-XdrEndpointTimelineCanonicalJson -Element $el -ExcludePageMergeFields -ExcludeEphemeralReportId
                                    if ($seenOneCyber.ContainsKey($cyberKey) -and $seenOneCyber[$cyberKey] -gt 0) {
                                        $seenOneCyber[$cyberKey] = $seenOneCyber[$cyberKey] - 1
                                    } else {
                                        $unmatchedProbeOneCyberFull++
                                        $missingToEmit.Add($el)
                                    }
                                    continue
                                }
                                $rid = Get-XdrJsonStringProperty -Element $el -Name 'ReportId'
                                $exactKey = Get-XdrEndpointTimelineCanonicalJson -Element $el
                                if ([string]::IsNullOrWhiteSpace($rid)) {
                                    if ($seenNoId.ContainsKey($exactKey) -and $seenNoId[$exactKey] -gt 0) {
                                        $seenNoId[$exactKey] = $seenNoId[$exactKey] - 1
                                    } else {
                                        $missingToEmit.Add($el)
                                    }
                                } else {
                                    if (-not $probeById.ContainsKey($rid)) {
                                        $probeById[$rid] = [System.Collections.Generic.List[object]]::new()
                                    }
                                    $probeById[$rid].Add([PSCustomObject]@{
                                        Element    = $el
                                        ExactJson  = $exactKey
                                        StableJson = (Get-XdrEndpointTimelineCanonicalJson -Element $el -ExcludePageMergeFields)
                                    })
                                }
                            }

                            $unmatchedTotal = 0
                            foreach ($remCount in $seenNoId.Values) { $unmatchedTotal += $remCount }
                            if ($unmatchedProbeOneCyberFull -gt 0) {
                                foreach ($remCount in $seenOneCyber.Values) { $unmatchedTotal += $remCount }
                            }
                            foreach ($kv in $seenById.GetEnumerator()) {
                                $rid = $kv.Key
                                $sList = $kv.Value
                                if (-not $probeById.ContainsKey($rid)) {
                                    $unmatchedTotal += $sList.Count
                                    continue
                                }
                                $pList = $probeById[$rid]
                                $groupMatch = Find-XdrEndpointTimelineBipartiteMatch -SeenEntries $sList -ProbeEntries $pList
                                if ($groupMatch.UnmatchedSeen -gt 0) {
                                    $unmatchedTotal += $groupMatch.UnmatchedSeen
                                } else {
                                    for ($v = 0; $v -lt $pList.Count; $v++) {
                                        if (-not $groupMatch.MatchedProbeSet.Contains($v)) {
                                            $missingToEmit.Add($pList[$v].Element)
                                        }
                                    }
                                }
                            }
                            if ($unmatchedTotal -gt 0) {
                                throw [System.InvalidOperationException]::new("Protocol|0|Chunk $chunkIndex exact-tick boundary probe at $($trackedTailTimestampUtc.ToString('o')) could not reconcile $unmatchedTotal previously emitted event(s).")
                            }
                            foreach ($kv in $probeById.GetEnumerator()) {
                                if (-not $seenById.ContainsKey($kv.Key)) {
                                    foreach ($entry in $kv.Value) {
                                        $missingToEmit.Add($entry.Element)
                                    }
                                }
                            }
                        }
                    } else {
                        foreach ($probeEl in $unmatchedProbe) {
                            $missingToEmit.Add($probeEl)
                        }
                    }

                    if (($trackedTailElements.Count + $missingToEmit.Count) -gt $maxExactTickEvents) {
                        throw [System.InvalidOperationException]::new("BoundaryOverflow|0|Chunk $chunkIndex exceeded $maxExactTickEvents events at exact timestamp $($trackedTailTimestampUtc.ToString('o')); completeness cannot be verified.")
                    }

                    foreach ($emitEl in $missingToEmit) {
                        $emitEl.WriteTo($jsonWriter)
                        $jsonWriter.Flush()
                        $hashingStream.WriteByte(0x0A)
                        $jsonWriter.Reset()
                        $eventCount++
                        $recoveredBoundaryEventCount++
                    }
                } finally {
                    $probeDoc.Dispose()
                }

                $lastReconciledTimestampUtc = $trackedTailTimestampUtc
                $trackedTailElements.Clear()
                $trackedTailTimestampUtc = $null
            }

            $requestUri = $prevInfo.Uri
            $currentRequestToUtc = $prevInfo.ToDateUtc
        }

        $jsonWriter.Flush()
        $jsonWriter.Dispose()
        $jsonWriter = $null
        $hashingStream.FlushFinalBlock()
        $hashingStream.Dispose()
        $hashingStream = $null
        $fileStream.Flush($true)
        $fileStream.Dispose()
        $fileStream = $null

        $fileSha256 = [System.BitConverter]::ToString($fileHasher.Hash).Replace('-', '').ToLowerInvariant()
        $fileHasher.Dispose()
        $fileHasher = $null

        if (Test-Path -LiteralPath $filePath) {
            Remove-Item -LiteralPath $filePath -Force
        }
        [System.IO.File]::Move($partialPath, $filePath)
        $stopwatch.Stop()

        return [PSCustomObject]@{
            Success                 = $true
            ChunkIndex              = $chunkIndex
            FromDate                = $chunkFromDate
            ToDate                  = $chunkToDate
            FilePath                = $filePath
            FileSha256              = $fileSha256
            FileBytes               = (Get-Item -LiteralPath $filePath).Length
            EventCount              = $eventCount
            PageCount               = $pageCount
            BoundaryProbeCount      = $boundaryProbeCount
            RecoveredBoundaryEvents = $recoveredBoundaryEventCount
            RetryCount              = $retryCount
            MissingTimestampCount   = $missingTimestampCount
            BoundaryTimestampCount  = $boundaryTimestampCount
            ElapsedSeconds          = [math]::Round($stopwatch.Elapsed.TotalSeconds, 3)
            Error                   = $null
            FailureClass            = $null
        }
    } catch {
        $rawError = if ($_.Exception -and -not [string]::IsNullOrWhiteSpace($_.Exception.Message)) {
            $_.Exception.Message
        } else {
            "Chunk $chunkIndex endpoint timeline worker failed."
        }

        if ($rawError -match '^(Authentication|PermanentHttp|TransientHttp|Transport|PartialResponse|Protocol|BoundaryOverflow)\|(?<Retries>\d+)\|(?<Detail>.+)$') {
            $failureClass = $Matches[1]
            $retryCount += [int]$Matches['Retries']
            $rawError = $Matches['Detail']
        } else {
            $rawError = "Chunk $chunkIndex endpoint timeline worker failed with a classified $failureClass error."
        }

        if (-not [string]::IsNullOrWhiteSpace($requestUri)) {
            $rawError = $rawError.Replace($requestUri, '[request URI redacted]')
        }
        $rawError = [regex]::Replace($rawError, '(?i)(ReportIdForScrolling=)[^&\s"''<>]+', '$1[redacted]')

        $stopwatch.Stop()
        return [PSCustomObject]@{
            Success                 = $false
            ChunkIndex              = $chunkIndex
            FromDate                = $chunkFromDate
            ToDate                  = $chunkToDate
            FilePath                = $filePath
            FileSha256              = $null
            FileBytes               = 0L
            EventCount              = $eventCount
            PageCount               = $pageCount
            BoundaryProbeCount      = $boundaryProbeCount
            RecoveredBoundaryEvents = $recoveredBoundaryEventCount
            RetryCount              = $retryCount
            MissingTimestampCount   = $missingTimestampCount
            BoundaryTimestampCount  = $boundaryTimestampCount
            ElapsedSeconds          = [math]::Round($stopwatch.Elapsed.TotalSeconds, 3)
            Error                   = $rawError
            FailureClass            = $failureClass
        }
    } finally {
        if ($jsonWriter) { $jsonWriter.Dispose() }
        if ($hashingStream) { $hashingStream.Dispose() }
        if ($fileHasher) { $fileHasher.Dispose() }
        if ($fileStream) { $fileStream.Dispose() }
        if ($ownedHttpClient) { $ownedHttpClient.Dispose() }
        if (Test-Path -LiteralPath $partialPath) {
            Remove-Item -LiteralPath $partialPath -Force -ErrorAction SilentlyContinue
        }
        if ($null -ne $StatusMap) {
            $removed = $null
            [void]$StatusMap.TryRemove($chunkIndex, [ref]$removed)
        }
    }
}
