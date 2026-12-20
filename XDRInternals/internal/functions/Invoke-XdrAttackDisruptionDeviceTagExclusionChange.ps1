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
