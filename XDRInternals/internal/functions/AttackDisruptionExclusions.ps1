function Assert-XdrAttackDisruptionExclusionComplete {
    <#
    .SYNOPSIS
        Rejects attack disruption exclusion responses that report a failure or partial results.
    .DESCRIPTION
        Checks response metadata for errors, continuation markers, and inconsistent
        counts before the caller returns or caches the payload.
    .PARAMETER Payload
        The native response object or parsed dictionary.
    .PARAMETER SettingName
        The setting name used in error messages.
    .PARAMETER CollectionCount
        The returned row count. Omit for responses without a collection.
    .PARAMETER RequireMatchingCount
        Rejects a reported count lower than the number of returned rows as well.
    .EXAMPLE
        Assert-XdrAttackDisruptionExclusionComplete -Payload $result -SettingName IP -CollectionCount $result.Exclusions.Count
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object]$Payload,

        [Parameter(Mandatory)]
        [string]$SettingName,

        [Parameter()]
        [int]$CollectionCount = -1,

        [Parameter()]
        [switch]$RequireMatchingCount
    )

    $dictionary = $Payload -is [System.Collections.IDictionary]
    $keys = if ($dictionary) { $Payload.get_Keys() } else { $Payload.PSObject.Properties.Name }
    foreach ($key in $keys) {
        if ($dictionary) {
            $value = $Payload[$key]
        } else {
            $value = $Payload.PSObject.Properties[$key].Value
        }
        $incomplete = switch -Regex ($key) {
            '^(nextLink|@odata\.nextLink|nextPageLink|continuation|continuationToken|skipToken)$' {
                $null -ne $value -and -not ($value -is [bool] -and -not $value) -and
                    ($value -isnot [string] -or -not [string]::IsNullOrWhiteSpace($value))
            }
            '^(hasMore|isPartial)$' { ($value -is [bool] -and $value) -or ($value -is [string] -and $value -eq 'true') }
            '^(isComplete|success)$' { ($value -is [bool] -and -not $value) -or ($value -is [string] -and $value -eq 'false') }
            '^error$' { $null -ne $value }
            '^errors$' { $null -ne $value -and ($value -isnot [array] -or $value.Length -gt 0) }
            '^(count|totalCount|@odata\.count)$' {
                if ($CollectionCount -lt 0) { break }
                if ($value -is [string]) {
                    $reportedCount = [bigint]::Zero
                    if ([bigint]::TryParse($value, [System.Globalization.NumberStyles]::Integer,
                        [System.Globalization.CultureInfo]::InvariantCulture, [ref]$reportedCount)) {
                        $reportedCount -gt $CollectionCount -or ($RequireMatchingCount -and $reportedCount -ne $CollectionCount)
                    }
                } else {
                    ($value -is [long] -or $value -is [int] -or $value -is [double] -or $value -is [bigint]) -and
                        ($value -gt $CollectionCount -or ($RequireMatchingCount -and $value -ne $CollectionCount))
                }
            }
        }
        if ($incomplete) {
            throw "The Defender XDR $SettingName exclusion response reported a failure or incomplete results."
        }
    }
}

function Get-XdrAttackDisruptionIpExclusionIndex {
    <#
    .SYNOPSIS
        Reads and indexes complete Defender XDR IP exclusions by rule ID.

    .DESCRIPTION
        Validates the IP collection and requires a unique Defender rule ID on every row.

    .PARAMETER Uri
        The native IP exclusion collection URI.

    .PARAMETER Connection
        The original verified Defender connection.

    .EXAMPLE
        Get-XdrAttackDisruptionIpExclusionIndex -Uri $uri -Connection $connection
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.Dictionary[guid, object]])]
    param (
        [Parameter(Mandatory)]
        [string]$Uri,

        [Parameter(Mandatory)]
        [pscustomobject]$Connection
    )

    Assert-XdrPortalConnection -Connection $Connection
    $payload = Read-XdrPortalSettingsObject -Uri $Uri -Connection $Connection -SettingName 'IP exclusions' -RejectPartialResponse
    Assert-XdrPortalConnection -Connection $Connection
    if ($null -eq $payload -or $payload['ExclusionType'] -isnot [string] -or $payload['ExclusionType'] -cne 'IP' -or
        $payload['Exclusions'] -isnot [array]) {
        throw 'Expected a complete Defender XDR IP exclusions object.'
    }
    Assert-XdrAttackDisruptionExclusionComplete -Payload $payload -SettingName 'IP' -CollectionCount $payload['Exclusions'].Length

    $byId = [System.Collections.Generic.Dictionary[guid, object]]::new()
    foreach ($row in $payload['Exclusions']) {
        $id = [guid]::Empty
        if ($row -isnot [System.Collections.IDictionary] -or $row['Id'] -isnot [string] -or
            $row['Id'] -cnotmatch '\A[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\z' -or
            -not [guid]::TryParseExact($row['Id'], 'D', [ref]$id) -or $id -eq [guid]::Empty -or
            -not $byId.TryAdd($id, $row)) {
            throw 'The Defender IP exclusion collection contains an invalid or duplicate rule ID.'
        }
    }
    return $byId
}

function Invoke-XdrAttackDisruptionDeviceTagExclusionChange {
    <#
    .SYNOPSIS
        Applies and verifies one confirmed Defender XDR device-tag exclusion change.

    .DESCRIPTION
        Checks the requested feature identifiers against Defender's rule or defaults.
        Uses a pinned connection for the complete read, protected write and verification.

    .PARAMETER Operation
        The confirmed create, update or remove operation.

    .PARAMETER Id
        The existing rule ID for an update or removal.

    .PARAMETER Changes
        Only settings the caller supplied, with creation defaults applied.

    .EXAMPLE
        Invoke-XdrAttackDisruptionDeviceTagExclusionChange -Operation Remove -Id $id
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.OrderedHashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateSet('Create', 'Update', 'Remove')]
        [string]$Operation,

        [guid]$Id,

        [hashtable]$Changes
    )

    $connection = Initialize-XdrCollectionReadConnection
    $baseUri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions'
    $uri = "$baseUri/DeviceTag"

    function Read-DeviceTagCollection {
        param([string]$RequestUri, [string]$Collection)
        Assert-XdrPortalConnection -Connection $connection
        $payload = Read-XdrPortalSettingsObject -Uri $RequestUri -Connection $connection -SettingName 'device-tag exclusions' -RejectPartialResponse
        Assert-XdrPortalConnection -Connection $connection
        if ($payload['ExclusionType'] -isnot [string] -or $payload['ExclusionType'] -cne 'DeviceTag' -or $payload[$Collection] -isnot [array]) {
            throw 'Expected a complete Defender device-tag exclusion collection.'
        }
        Assert-XdrAttackDisruptionExclusionComplete -Payload $payload -SettingName 'DeviceTag' -CollectionCount $payload[$Collection].Length
        return ,$payload[$Collection]
    }

    function Read-DeviceTagIndex {
        $index = [System.Collections.Generic.Dictionary[guid, object]]::new()
        foreach ($row in (Read-DeviceTagCollection -RequestUri $uri -Collection Exclusions)) {
            $ruleId = [guid]::Empty
            if ($row -isnot [System.Collections.IDictionary] -or $row['Id'] -isnot [string] -or
                -not [guid]::TryParseExact($row['Id'], 'D', [ref]$ruleId) -or $ruleId -eq [guid]::Empty -or
                -not [string]::Equals($row['Id'], $ruleId.ToString('D'), [StringComparison]::OrdinalIgnoreCase) -or
                -not $index.TryAdd($ruleId, $row)) {
                throw 'The Defender device-tag collection contains an invalid or duplicate rule ID.'
            }
        }
        return $index
    }

    $before = Read-DeviceTagIndex
    if ($Operation -ne 'Create' -and -not $before.ContainsKey($Id)) {
        throw "Device-tag exclusion '$Id' does not exist in the active tenant."
    }
    $requestUri = $uri
    $method = 'Post'
    if ($Operation -eq 'Remove') {
        $method = 'Delete'
        $payload = @($before[$Id]['Id'])
    } else {
        if ($Operation -eq 'Create') {
            $defaults = Read-DeviceTagCollection -RequestUri "$baseUri/deviceTag/default" -Collection DefaultIdentifiers
            if ($defaults.Count -ne 1 -or $defaults[0] -isnot [System.Collections.IDictionary]) {
                throw 'Defender did not return a single default device-tag identifier.'
            }
            $identifier = [ordered]@{
                Tag = $null
                FeaturesExclusions = $defaults[0]['FeaturesExclusions']
                ExcludeFromAllFeatures = $false
            }
            $rule = @{ Name = $Changes.Name; Notes = $Changes.Notes; IsDisabled = -not $Changes.Enabled }
        } else {
            $previous = $before[$Id]
            if ($previous['Name'] -isnot [string] -or
                ($null -ne $previous['Notes'] -and $previous['Notes'] -isnot [string]) -or
                $previous['IsDisabled'] -isnot [bool] -or $previous['Identifiers'] -isnot [array] -or
                $previous['Identifiers'].Length -ne 1 -or $previous['Identifiers'][0] -isnot [System.Collections.IDictionary]) {
                throw 'The selected device-tag rule has an unsupported shape and cannot be updated safely.'
            }
            $identifier = $previous['Identifiers'][0]
            $rule = @{ Name = $previous['Name']; Notes = $previous['Notes']; IsDisabled = $previous['IsDisabled'] }
        }

        foreach ($field in 'Name', 'Notes') {
            if ($Changes.ContainsKey($field)) { $rule[$field] = $Changes[$field] }
        }
        if ($Changes.ContainsKey('Enabled')) { $rule.IsDisabled = -not $Changes.Enabled }
        if ($Changes.ContainsKey('DeviceTag')) {
            $tag = $Changes.DeviceTag
            $currentTag = $identifier['Tag']
            if ($currentTag -isnot [System.Collections.IDictionary] -or
                -not [string]::Equals($currentTag['TagName'], $tag, [StringComparison]::Ordinal)) {
                foreach ($otherId in $before.get_Keys()) {
                    if ($Operation -eq 'Update' -and $otherId -eq $Id) { continue }
                    $others = $before[$otherId]['Identifiers']
                    if ($others -isnot [array] -or $others.Length -ne 1 -or
                        $others[0] -isnot [System.Collections.IDictionary] -or
                        $others[0]['Tag'] -isnot [System.Collections.IDictionary] -or
                        $others[0]['Tag']['TagName'] -isnot [string]) {
                        throw 'An existing Defender device-tag rule has an invalid tag selection.'
                    }
                    if ([string]::Equals($others[0]['Tag']['TagName'], $tag, [StringComparison]::OrdinalIgnoreCase)) {
                        throw 'The device tag already has a Defender exclusion rule.'
                    }
                }

                Assert-XdrPortalConnection -Connection $connection
                $tagCatalog = Read-XdrPortalSettingsObject -Uri 'https://security.microsoft.com/apiproxy/mtp/ndr/rulesengine/rules' -Connection $connection -SettingName 'device-tag catalog' -RejectPartialResponse
                Assert-XdrPortalConnection -Connection $connection
                if ($tagCatalog['rules'] -isnot [array]) { throw 'Defender did not return a complete device-tag catalog.' }
                $available = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                foreach ($entry in $tagCatalog['rules']) {
                    if ($entry -isnot [System.Collections.IDictionary] -or $entry['actions'] -isnot [array]) {
                        throw 'The Defender device-tag catalog contains a malformed entry.'
                    }
                    foreach ($action in $entry['actions']) {
                        if ($action -isnot [System.Collections.IDictionary] -or $action['actionType'] -isnot [string]) {
                            throw 'The Defender device-tag catalog contains a malformed action.'
                        }
                        if ([string]::Equals($action['actionType'], 'TaggingAction', [StringComparison]::Ordinal) -and -not $action['isDeleted']) {
                            if ($action['value'] -is [string] -and -not [string]::IsNullOrWhiteSpace($action['value'])) {
                                $null = $available.Add($action['value'])
                            }
                            break
                        }
                    }
                }
                if (-not $available.Contains($tag)) { throw 'The device tag is absent from the Defender tag catalog.' }
                $identifier['Tag'] = @{ TagName = $tag; ProviderName = $tag; TagId = $tag; TagType = 'BuiltIn' }
            }
        }
        $features = $identifier['FeaturesExclusions']
        if ($identifier['Tag'] -isnot [System.Collections.IDictionary] -or
            $identifier['Tag']['TagName'] -isnot [string] -or
            [string]::IsNullOrWhiteSpace($identifier['Tag']['TagName']) -or
            $features -isnot [System.Collections.IDictionary] -or $features.Count -eq 0 -or
            $identifier['ExcludeFromAllFeatures'] -isnot [bool]) {
            throw 'The Defender device-tag identifier or feature list is malformed.'
        }

        $replaceSelection = $Changes.ContainsKey('ExcludedFeature') -or $Changes.ExcludeAllFeatures
        if ($Changes.ContainsKey('ExcludeAllFeatures') -or $replaceSelection) {
            $identifier['ExcludeFromAllFeatures'] = $Changes.ExcludeAllFeatures -eq $true
        }
        $selection = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($feature in $Changes.ExcludedFeature) {
            if ([string]::IsNullOrWhiteSpace($feature) -or -not $selection.Add($feature)) {
                throw 'The excluded feature list contains a blank or repeated identifier.'
            }
        }
        $selectedCount = 0
        $featureKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($key in $features.get_Keys()) {
            if ($key -isnot [string] -or [string]::IsNullOrWhiteSpace($key) -or -not $featureKeys.Add($key)) {
                throw 'The Defender device-tag feature list contains a blank or ambiguous identifier.'
            }
            $feature = $features[$key]
            if ($feature -isnot [System.Collections.IDictionary] -or $feature['FeatureIdentifier'] -isnot [string] -or
                -not [string]::Equals($key, $feature['FeatureIdentifier'], [StringComparison]::Ordinal) -or
                $feature['IsExcluded'] -isnot [bool] -or $feature['IsExcludedAsPreview'] -isnot [bool]) {
                throw 'The Defender device-tag feature list contains an invalid entry.'
            }
            if ($replaceSelection) {
                $feature['IsExcluded'] = $Changes.ExcludeAllFeatures -eq $true -or $selection.Remove($key)
            }
            if ($feature['IsExcluded']) { $selectedCount++ }
        }
        if ($selection.Count -gt 0) { throw 'An excluded feature is absent from the Defender device-tag feature list.' }
        if ($replaceSelection -and $selectedCount -eq 0) { throw 'Select at least one feature to exclude.' }

        $rule.Identifiers = @($identifier)
        if ($Operation -eq 'Create') {
            $payload = @{ ExclusionsToAdd = @($rule) }
        } else {
            $requestUri = "$uri/update"
            $payload = @{ ExclusionsId = $before[$Id]['Id']; UpdatedExclusion = $rule }
        }
    }

    $body = ConvertTo-Json -InputObject $payload -Depth 20 -Compress -WarningAction Stop
    Assert-XdrPortalConnection -Connection $connection
    try {
        $null = Invoke-XdrPortalWriteRequest -Uri $requestUri -Method $method -Body $body -WebSession $connection.Session -Headers $connection.Headers -TimeoutSeconds 30 -ErrorAction Stop
    } finally {
        Clear-XdrCache -CacheKey 'GetXdrConfigurationAttackDisruptionExclusionDeviceTag' -TenantId $connection.TenantId -ExactTenant
        Clear-XdrCache -CacheKey 'GetXdrEndpointConfigurationAttackDisruptionExclusionDeviceTag' -TenantId $connection.TenantId -ExactTenant
    }

    $after = Read-DeviceTagIndex
    if ($Operation -eq 'Remove') {
        if ($after.ContainsKey($Id)) { throw "Defender did not verify removal of device-tag exclusion '$Id'." }
        return
    }

    $expectedIdentifiers = [System.Text.Json.JsonDocument]::Parse(
        (ConvertTo-Json -InputObject $rule.Identifiers -Depth 20 -Compress -WarningAction Stop)
    )
    try {
        $verifiedRules = @(
            foreach ($key in $after.get_Keys()) {
                if ($Operation -eq 'Create' -and $before.ContainsKey($key)) { continue }
                if ($Operation -eq 'Update' -and $key -ne $Id) { continue }
                $candidate = $after[$key]
                if ($candidate['Name'] -isnot [string] -or $candidate['IsDisabled'] -isnot [bool] -or
                    $candidate['IsDisabled'] -ne $rule.IsDisabled -or
                    -not [string]::Equals($candidate['Name'], $rule.Name, [StringComparison]::Ordinal) -or
                    ($null -ne $candidate['Notes'] -and $candidate['Notes'] -isnot [string]) -or
                    -not [string]::Equals([string]$candidate['Notes'], [string]$rule.Notes, [StringComparison]::Ordinal) -or
                    $candidate['Identifiers'] -isnot [array]) { continue }
                $json = [System.Text.Json.JsonDocument]::Parse((ConvertTo-Json -InputObject $candidate['Identifiers'] -Depth 20 -Compress -WarningAction Stop))
                try {
                    if ([System.Text.Json.JsonElement]::DeepEquals($expectedIdentifiers.RootElement, $json.RootElement)) { $candidate }
                } finally {
                    $json.Dispose()
                }
            }
        )
    } finally {
        $expectedIdentifiers.Dispose()
    }
    if ($verifiedRules.Count -ne 1) {
        throw 'Defender did not verify a unique device-tag exclusion with the requested settings.'
    }
    return $verifiedRules[0]
}

function Invoke-XdrAttackDisruptionIpExclusionChange {
    <#
    .SYNOPSIS
        Sends and verifies one confirmed Defender XDR IP exclusion mutation.

    .DESCRIPTION
        Reads the active tenant's complete collection before and after the request.
        Uses the original connection and invalidates both IP exclusion cache entries.

    .PARAMETER Rule
        The new IP exclusion request object.

    .PARAMETER Id
        The exact rule ID to delete.

    .EXAMPLE
        Invoke-XdrAttackDisruptionIpExclusionChange -Id $id
    #>
    [CmdletBinding(DefaultParameterSetName = 'Create')]
    [OutputType([System.Management.Automation.OrderedHashtable], ParameterSetName = 'Create')]
    [OutputType([void], ParameterSetName = 'Remove')]
    param (
        [Parameter(Mandatory, ParameterSetName = 'Create')]
        [hashtable]$Rule,

        [Parameter(Mandatory, ParameterSetName = 'Remove')]
        [guid]$Id
    )

    $connection = Initialize-XdrCollectionReadConnection
    $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/IP'
    $before = Get-XdrAttackDisruptionIpExclusionIndex -Uri $uri -Connection $connection
    if ($PSCmdlet.ParameterSetName -eq 'Remove') {
        if (-not $before.ContainsKey($Id)) { throw "IP exclusion '$Id' does not exist in the active tenant." }
        $method = 'Delete'
        $payload = @($before[$Id]['Id'])
    } else {
        $method = 'Post'
        $payload = @{ ExclusionsToAdd = @($Rule) }
    }
    $body = ConvertTo-Json -InputObject $payload -Depth 6 -Compress

    Assert-XdrPortalConnection -Connection $connection
    try {
        $request = @{
            Uri = $uri
            Method = $method
            Body = $body
            WebSession = $connection.Session
            Headers = $connection.Headers
            TimeoutSeconds = 30
        }
        $null = Invoke-XdrPortalWriteRequest @request -ErrorAction Stop
    } finally {
        $tenantId = $connection.TenantId
        Clear-XdrCache -CacheKey 'GetXdrConfigurationAttackDisruptionExclusionIP' -TenantId $tenantId -ExactTenant
        Clear-XdrCache -CacheKey 'GetXdrEndpointConfigurationAttackDisruptionExclusionIP' -TenantId $tenantId -ExactTenant
    }

    $after = Get-XdrAttackDisruptionIpExclusionIndex -Uri $uri -Connection $connection
    if ($method -eq 'Delete') {
        if ($after.ContainsKey($Id)) { throw "Defender did not verify removal of IP exclusion '$Id'." }
        return
    }

    $expected = @($Rule.identifiers | ForEach-Object { $_['address'] })
    $newRules = @(
        foreach ($ruleId in $after.get_Keys()) {
            if ($before.ContainsKey($ruleId)) { continue }
            $candidate = $after[$ruleId]
            if ($candidate['Name'] -isnot [string] -or
                -not [string]::Equals($candidate['Name'], $Rule.name, [StringComparison]::Ordinal) -or
                $candidate['IsDisabled'] -isnot [bool] -or $candidate['IsDisabled']) { continue }
            if ($Rule.ContainsKey('notes') -and ($candidate['Notes'] -isnot [string] -or
                -not [string]::Equals($candidate['Notes'], $Rule.notes, [StringComparison]::Ordinal))) { continue }
            if ($candidate['Identifiers'] -isnot [array] -or $candidate['Identifiers'].Length -ne $expected.Length) { continue }
            $candidateAddresses = @(
                foreach ($identifier in $candidate['Identifiers']) {
                    if ($identifier -is [System.Collections.IDictionary] -and $identifier['Address'] -is [string]) {
                        $identifier['Address']
                    }
                }
            )
            if ($candidateAddresses.Count -eq $expected.Length -and
                [string]::Equals(($candidateAddresses -join '|'), ($expected -join '|'), [StringComparison]::OrdinalIgnoreCase)) {
                $candidate
            }
        }
    )
    if ($newRules.Count -ne 1) {
        throw 'Defender did not verify a unique newly created IP exclusion with the requested settings.'
    }
    return $newRules[0]
}

function Invoke-XdrAttackDisruptionUserExclusionChange {
    <#
    .SYNOPSIS
        Applies and verifies a specific Defender XDR user exclusion change.

    .DESCRIPTION
        Uses the verified Defender tenant for a complete preflight, protected
        mutation and exact membership verification.

    .PARAMETER Rule
        The native model for one provider-specific user exclusion.

    .PARAMETER Id
        The existing Defender exclusion rule ID to remove.

    .EXAMPLE
        Invoke-XdrAttackDisruptionUserExclusionChange -Id $id
    #>
    [CmdletBinding(DefaultParameterSetName = 'Add')]
    [OutputType([System.Management.Automation.OrderedHashtable], ParameterSetName = 'Add')]
    [OutputType([void], ParameterSetName = 'Remove')]
    param (
        [Parameter(Mandatory, ParameterSetName = 'Add')]
        [hashtable]$Rule,

        [Parameter(Mandatory, ParameterSetName = 'Remove')]
        [guid]$Id
    )

    $connection = Initialize-XdrCollectionReadConnection
    $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/Identity'

    function Get-UserExclusionFieldMap {
        param($Item)
        if ($Item -isnot [System.Collections.IDictionary]) {
            throw 'Defender returned a malformed user exclusion object.'
        }
        $fields = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($key in $Item.get_Keys()) {
            if ($key -isnot [string] -or -not $fields.TryAdd($key, $Item[$key])) {
                throw 'Defender returned an ambiguous user exclusion property.'
            }
        }
        return $fields
    }

    function Read-UserExclusionIndex {
        Assert-XdrPortalConnection -Connection $connection
        $payload = Read-XdrPortalSettingsObject -Uri $uri -Connection $connection -SettingName 'specific user exclusions' -RejectPartialResponse
        Assert-XdrPortalConnection -Connection $connection
        if ($null -eq $payload -or $payload['ExclusionType'] -isnot [string] -or
            -not [string]::Equals($payload['ExclusionType'], 'Identity', [StringComparison]::Ordinal) -or
            $payload['Exclusions'] -isnot [array]) {
            throw 'Defender did not return a complete user exclusion collection.'
        }
        Assert-XdrAttackDisruptionExclusionComplete -Payload $payload -SettingName Identity -CollectionCount $payload['Exclusions'].Length
        $index = [System.Collections.Generic.Dictionary[guid, object]]::new()
        foreach ($row in $payload['Exclusions']) {
            $fields = Get-UserExclusionFieldMap -Item $row
            $ruleId = [guid]::Empty
            if ($fields['Id'] -isnot [string] -or -not [guid]::TryParseExact($fields['Id'], 'D', [ref]$ruleId) -or
                $ruleId -eq [guid]::Empty -or -not [string]::Equals($fields['Id'], $ruleId.ToString('D'), [StringComparison]::OrdinalIgnoreCase) -or
                -not $index.TryAdd($ruleId, [pscustomobject]@{ Fields = $fields; Native = $row })) {
                throw 'The Defender user exclusions contain an invalid or duplicate rule ID.'
            }
        }
        return $index
    }

    $before = Read-UserExclusionIndex
    $remove = $PSCmdlet.ParameterSetName -eq 'Remove'
    if ($remove) {
        if (-not $before.ContainsKey($Id)) { throw "User exclusion '$Id' does not exist in the active tenant." }
        $bodyModel = @($before[$Id].Fields['Id'])
        $method = 'Delete'
    } else {
        $wanted = $Rule.identifiers[0]
        $selectors = @{
            AadId = [StringComparison]::OrdinalIgnoreCase
            Id = [StringComparison]::OrdinalIgnoreCase
            Arn = [StringComparison]::Ordinal
            OktaUserId = [StringComparison]::Ordinal
        }
        $selected = @($selectors.Keys | Where-Object { $wanted.ContainsKey($_) })
        foreach ($entry in $before.Values) {
            $identifiers = $entry.Fields['Identifiers']
            if ($identifiers -isnot [array]) { throw 'Defender returned an invalid user exclusion identifier list.' }
            foreach ($item in $identifiers) {
                $fields = Get-UserExclusionFieldMap -Item $item
                foreach ($field in $selected) {
                    $current = $fields[$field]
                    if ($null -eq $current) { continue }
                    if ($current -isnot [string]) { throw 'Defender returned a nonscalar user exclusion identifier.' }
                    if ($field -eq 'Arn') { $current = $current -creplace '^arn:aws:iam:[^:]*:', 'arn:aws:iam:-:' }
                    if ([string]::Equals($current, $wanted[$field], $selectors[$field])) {
                        throw 'The selected user already has a Defender XDR exclusion.'
                    }
                }
            }
        }
        $bodyModel = @{ ExclusionsToAdd = @($Rule) }
        $method = 'Post'
    }

    $body = ConvertTo-Json -InputObject $bodyModel -Depth 12 -Compress -WarningAction Stop
    Assert-XdrPortalConnection -Connection $connection
    try {
        $null = Invoke-XdrPortalWriteRequest -Uri $uri -Method $method -Body $body -WebSession $connection.Session -Headers $connection.Headers -TimeoutSeconds 30 -ErrorAction Stop
    } finally {
        Clear-XdrCache -CacheKey 'GetXdrConfigurationAttackDisruptionExclusionIdentitySpecific' -TenantId $connection.TenantId -ExactTenant
    }

    $after = Read-UserExclusionIndex
    if ($remove) {
        if ($after.ContainsKey($Id)) { throw "Defender did not verify removal of user exclusion '$Id'." }
        return
    }

    $verified = @(
        foreach ($key in $after.get_Keys()) {
            if ($before.ContainsKey($key)) { continue }
            $row = $after[$key].Fields
            if ($row['Name'] -isnot [string] -or
                -not [string]::Equals($row['Name'], $Rule.name, [StringComparison]::Ordinal) -or
                ($null -ne $row['Notes'] -and $row['Notes'] -isnot [string]) -or
                -not [string]::Equals([string]$row['Notes'], $Rule.notes, [StringComparison]::Ordinal) -or
                $row['IsDisabled'] -isnot [bool] -or $row['IsDisabled'] -or
                $row['Identifiers'] -isnot [array] -or $row['Identifiers'].Length -ne 1) { continue }
            $identifier = Get-UserExclusionFieldMap -Item $row['Identifiers'][0]
            if ($identifier['ProviderSource'] -isnot [string] -or
                -not [string]::Equals($identifier['ProviderSource'], $wanted.ProviderSource, [StringComparison]::Ordinal)) { continue }
            $matchesSelectors = $true
            foreach ($field in $selected) {
                $actual = $identifier[$field]
                if ($actual -isnot [string] -or -not [string]::Equals($actual, $wanted[$field], $selectors[$field])) {
                    $matchesSelectors = $false
                    break
                }
            }
            if ($matchesSelectors) { $after[$key].Native }
        }
    )
    if ($verified.Count -ne 1) { throw 'Defender did not verify a unique newly added user exclusion.' }
    return $verified[0]
}

function Invoke-XdrOAuthAppExclusionChange {
    <#
    .SYNOPSIS
        Applies and verifies a confirmed Defender OAuth app exclusion change.

    .DESCRIPTION
        Scope reads and a single protected write to the verified tenant. Removal
        checks the exact exclusion ID and optionally retains other app identifiers.

    .PARAMETER Rule
        The native request model for one OAuth app exclusion.

    .PARAMETER Id
        The existing exclusion's exact ID for removal.

    .PARAMETER ObjectId
        An optional service principal identifier for removing one app in a rule.

    .EXAMPLE
        Invoke-XdrOAuthAppExclusionChange -Id $rule.Id
    #>
    [CmdletBinding(DefaultParameterSetName = 'Create')]
    [OutputType([System.Management.Automation.OrderedHashtable], ParameterSetName = 'Create')]
    [OutputType([void], ParameterSetName = 'Remove')]
    param (
        [Parameter(Mandatory, ParameterSetName = 'Create')]
        [hashtable]$Rule,

        [Parameter(Mandatory, ParameterSetName = 'Remove')]
        [guid]$Id,

        [Parameter(ParameterSetName = 'Remove')]
        [guid]$ObjectId
    )

    $connection = Initialize-XdrCollectionReadConnection
    $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/OAuthApplication/specific-exclusion'
    function Get-OAuthExclusionFieldMap {
        param($Item)
        if ($Item -isnot [System.Collections.IDictionary]) { throw 'Defender returned a malformed OAuth app exclusion object.' }
        $fields = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($key in $Item.get_Keys()) {
            if ($key -isnot [string] -or -not $fields.TryAdd($key, $Item[$key])) {
                throw 'Defender returned an ambiguous OAuth app exclusion property.'
            }
        }
        return $fields
    }

    function Read-OAuthIdentifierFieldMap {
        param($Identifier)
        $fields = Get-OAuthExclusionFieldMap -Item $Identifier
        $hasId = $false
        foreach ($key in 'AppId', 'ObjectId') {
            $value = $fields[$key]
            if ($null -eq $value -or ($value -is [string] -and $value.Length -eq 0)) { continue }
            $identifierId = [guid]::Empty
            if ($value -isnot [string] -or -not [guid]::TryParseExact($value, 'D', [ref]$identifierId) -or
                $identifierId -eq [guid]::Empty -or -not [string]::Equals($value, $identifierId.ToString('D'), [StringComparison]::OrdinalIgnoreCase)) {
                throw 'Defender returned an invalid OAuth app or service principal identifier.'
            }
            $hasId = $true
        }
        if (-not $hasId) { throw 'Defender returned an OAuth app identifier without an app or service principal ID.' }
        return $fields
    }

    function Read-OAuthExclusionIndex {
        Assert-XdrPortalConnection -Connection $connection
        $collection = Read-XdrPortalSettingsObject -Uri $uri -Connection $connection -SettingName 'OAuth app exclusions' -RejectPartialResponse
        Assert-XdrPortalConnection -Connection $connection
        if ($collection['ExclusionType'] -isnot [string] -or
            -not [string]::Equals($collection['ExclusionType'], 'OAuthApplication', [StringComparison]::Ordinal) -or
            $collection['Exclusions'] -isnot [array]) {
            throw 'Defender did not return a complete OAuth app exclusion collection.'
        }
        Assert-XdrAttackDisruptionExclusionComplete -Payload $collection -SettingName 'OAuth app' -CollectionCount $collection['Exclusions'].Length
        $index = [System.Collections.Generic.Dictionary[guid, object]]::new()
        foreach ($row in $collection['Exclusions']) {
            $ruleId = [guid]::Empty
            $fields = Get-OAuthExclusionFieldMap -Item $row
            if ($fields['Id'] -isnot [string] -or -not [guid]::TryParseExact($fields['Id'], 'D', [ref]$ruleId) -or
                $ruleId -eq [guid]::Empty -or -not [string]::Equals($fields['Id'], $ruleId.ToString('D'), [StringComparison]::OrdinalIgnoreCase) -or
                -not $index.TryAdd($ruleId, [pscustomobject]@{ Fields = $fields; Native = $row })) {
                throw 'The OAuth app exclusions contain an invalid or duplicate rule ID.'
            }
        }
        return $index
    }

    function Convert-OAuthIdentifiersForComparison {
        param([object[]]$Identifiers)
        $normalized = @(
            foreach ($identifier in $Identifiers) {
                $fields = Read-OAuthIdentifierFieldMap -Identifier $identifier
                $orderedFields = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
                [string[]]$keys = @($fields.get_Keys() | ForEach-Object { $_.ToLowerInvariant() })
                [Array]::Sort($keys, [StringComparer]::Ordinal)
                foreach ($key in $keys) { $orderedFields.Add($key, $fields[$key]) }
                $orderedFields
            }
        )
        ConvertTo-Json -InputObject $normalized -Depth 20 -Compress -WarningAction Stop
    }

    $before = Read-OAuthExclusionIndex
    $create = $PSCmdlet.ParameterSetName -eq 'Create'
    $method = 'Post'
    $target = $uri
    $expected = $null
    if ($create) {
        $app = $Rule.identifiers[0]
        foreach ($entry in $before.Values) {
            $row = $entry.Fields
            if ($row['Identifiers'] -isnot [array]) { throw 'An existing OAuth app exclusion has an invalid identifier collection.' }
            foreach ($identifier in $row['Identifiers']) {
                $fields = Read-OAuthIdentifierFieldMap -Identifier $identifier
                if ([string]::Equals($fields['AppId'], $app.AppId, [StringComparison]::OrdinalIgnoreCase) -or
                    [string]::Equals($fields['ObjectId'], $app.ObjectId, [StringComparison]::OrdinalIgnoreCase)) {
                    throw 'The app already has a Defender OAuth app exclusion.'
                }
            }
        }
        $payload = @{ ExclusionsToAdd = @($Rule) }
    } else {
        if (-not $before.ContainsKey($Id)) { throw "OAuth app exclusion '$Id' does not exist in the active tenant." }
        $existing = $before[$Id].Fields
        if ($PSBoundParameters.ContainsKey('ObjectId')) {
            if ($existing['Identifiers'] -isnot [array] -or $existing['Identifiers'].Length -eq 0) {
                throw 'The selected OAuth app exclusion has an invalid identifier collection.'
            }
            $selected = 0
            $retained = @(
                foreach ($identifier in $existing['Identifiers']) {
                    $fields = Read-OAuthIdentifierFieldMap -Identifier $identifier
                    if ([string]::Equals($fields['ObjectId'], $ObjectId.ToString('D'), [StringComparison]::OrdinalIgnoreCase)) {
                        $selected++
                    } else { $identifier }
                }
            )
            if ($selected -ne 1) { throw 'The service principal does not identify exactly one app in the selected rule.' }
            if ($retained.Count) {
                if ($existing['Name'] -isnot [string] -or ($null -ne $existing['Notes'] -and $existing['Notes'] -isnot [string]) -or
                    ($null -ne $existing['IsDisabled'] -and $existing['IsDisabled'] -isnot [bool])) {
                    throw 'The selected OAuth app exclusion is missing its persisted settings.'
                }
                $target = "$uri/update"
                $expected = @{ name = $existing['Name']; notes = [string]$existing['Notes']; isDisabled = [bool]$existing['IsDisabled']; identifiers = $retained }
                $payload = @{ ExclusionsId = $existing['Id']; UpdatedExclusion = $expected }
            }
        }
        if ($null -eq $expected) {
            $method = 'Delete'
            $payload = @($existing['Id'])
        }
    }

    $body = ConvertTo-Json -InputObject $payload -Depth 20 -Compress -WarningAction Stop
    Assert-XdrPortalConnection -Connection $connection
    try {
        $null = Invoke-XdrPortalWriteRequest -Uri $target -Method $method -Body $body -WebSession $connection.Session -Headers $connection.Headers -TimeoutSeconds 30 -ErrorAction Stop
    } finally {
        Clear-XdrCache -CacheKey 'GetXdrConfigurationOAuthAppExclusion' -TenantId $connection.TenantId -ExactTenant
    }

    $after = Read-OAuthExclusionIndex
    if ($method -eq 'Delete') {
        if ($after.ContainsKey($Id)) { throw "Defender did not verify removal of OAuth app exclusion '$Id'." }
        return
    }
    if (-not $create) {
        $updated = $after[$Id].Fields
        if ($null -eq $updated -or $updated['Name'] -isnot [string] -or $updated['IsDisabled'] -isnot [bool] -or
            ($null -ne $updated['Notes'] -and $updated['Notes'] -isnot [string]) -or
            -not [string]::Equals($updated['Name'], $expected.name, [StringComparison]::Ordinal) -or
            -not [string]::Equals([string]$updated['Notes'], $expected.notes, [StringComparison]::Ordinal) -or
            $updated['IsDisabled'] -ne $expected.isDisabled -or $updated['Identifiers'] -isnot [array] -or
            -not [string]::Equals(
                (Convert-OAuthIdentifiersForComparison -Identifiers $updated['Identifiers']),
                (Convert-OAuthIdentifiersForComparison -Identifiers $expected.identifiers),
                [StringComparison]::Ordinal)) {
            throw 'Defender did not verify the retained app identifiers and rule settings.'
        }
        return
    }

    $verified = @(
        foreach ($key in $after.get_Keys()) {
            if ($before.ContainsKey($key)) { continue }
            $row = $after[$key].Fields
            if ($row['Name'] -isnot [string] -or -not [string]::Equals($row['Name'], $Rule.name, [StringComparison]::Ordinal) -or
                ($null -ne $row['Notes'] -and $row['Notes'] -isnot [string]) -or
                -not [string]::Equals([string]$row['Notes'], $Rule.notes, [StringComparison]::Ordinal) -or
                $row['IsDisabled'] -isnot [bool] -or $row['IsDisabled'] -or $row['Identifiers'] -isnot [array] -or
                $row['Identifiers'].Length -ne 1 -or $row['Identifiers'][0] -isnot [System.Collections.IDictionary]) { continue }
            $candidate = Read-OAuthIdentifierFieldMap -Identifier $row['Identifiers'][0]
            if ($candidate['AppId'] -is [string] -and $candidate['ObjectId'] -is [string] -and
                [string]::Equals($candidate['AppId'], $app.AppId, [StringComparison]::OrdinalIgnoreCase) -and
                [string]::Equals($candidate['ObjectId'], $app.ObjectId, [StringComparison]::OrdinalIgnoreCase)) {
                $after[$key].Native
            }
        }
    )
    if ($verified.Count -ne 1) { throw 'Defender did not verify a unique newly created OAuth app exclusion.' }
    return $verified[0]
}
