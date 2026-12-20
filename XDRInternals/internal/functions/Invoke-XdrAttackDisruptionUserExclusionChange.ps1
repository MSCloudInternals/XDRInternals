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
