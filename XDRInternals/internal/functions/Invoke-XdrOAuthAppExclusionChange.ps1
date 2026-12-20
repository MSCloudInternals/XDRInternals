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
    function Get-OAuthExclusionFields {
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

    function Read-OAuthIdentifierFields {
        param($Identifier)
        $fields = Get-OAuthExclusionFields -Item $Identifier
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
            $fields = Get-OAuthExclusionFields -Item $row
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
                $fields = Read-OAuthIdentifierFields -Identifier $identifier
                $orderedFields = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
                [string[]]$keys = @($fields.get_Keys() | ForEach-Object { $_.ToLowerInvariant() })
                [Array]::Sort($keys, [StringComparer]::Ordinal)
                foreach ($key in $keys) { $orderedFields.Add($key, $fields[$key]) }
                $orderedFields = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
                foreach ($key in $keys) { $orderedFields.Add($key, $identifier[$key]) }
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
                $fields = Read-OAuthIdentifierFields -Identifier $identifier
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
                    $fields = Read-OAuthIdentifierFields -Identifier $identifier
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
            $candidate = Read-OAuthIdentifierFields -Identifier $row['Identifiers'][0]
            if ($candidate['AppId'] -is [string] -and $candidate['ObjectId'] -is [string] -and
                [string]::Equals($candidate['AppId'], $app.AppId, [StringComparison]::OrdinalIgnoreCase) -and
                [string]::Equals($candidate['ObjectId'], $app.ObjectId, [StringComparison]::OrdinalIgnoreCase) -and
                $candidate['DisplayName'] -is [string] -and [string]::Equals($candidate['DisplayName'], $app.DisplayName, [StringComparison]::Ordinal) -and
                $candidate['ProviderSource'] -is [string] -and [string]::Equals($candidate['ProviderSource'], 'Microsoft', [StringComparison]::Ordinal) -and
                (-not $app.ContainsKey('TenantId') -or ($candidate['TenantId'] -is [string] -and
                        [string]::Equals($candidate['TenantId'], $app.TenantId, [StringComparison]::OrdinalIgnoreCase)))) {
                $after[$key].Native
            }
        }
    )
    if ($verified.Count -ne 1) { throw 'Defender did not verify a unique newly created OAuth app exclusion.' }
    return $verified[0]
}
