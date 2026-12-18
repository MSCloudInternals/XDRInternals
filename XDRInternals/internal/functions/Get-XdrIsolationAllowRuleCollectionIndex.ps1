function Get-XdrIsolationAllowRuleCollectionIndex {
    <#
    .SYNOPSIS
        Validates and indexes a native isolation allow-rule collection.
    .DESCRIPTION
        Checks the platform, rule type, organization, and canonical ID of each
        row before returning the index. Duplicate rule IDs are rejected.
    .PARAMETER Rules
        The complete array from the native collection response.
    .PARAMETER Platform
        The selected Defender platform.
    .PARAMETER OrgId
        The Defender organization ID verified for the pinned connection.
    .EXAMPLE
        $index = Get-XdrIsolationAllowRuleCollectionIndex -Rules $rules -Platform Windows -OrgId $orgId
    .OUTPUTS
        System.Collections.Generic.Dictionary[System.Guid, System.Object]
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.Dictionary[guid, object]])]
    param (
        $Rules,
        [Parameter(Mandatory)]
        [string]$Platform,
        [Parameter(Mandatory)]
        [string]$OrgId
    )

    $guidPattern = '\A[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\z'
    if ($rules -isnot [array]) {
        throw 'Expected an array of isolation allow rules.'
    }

    $rulesById = [System.Collections.Generic.Dictionary[guid, object]]::new()
    foreach ($entry in $rules) {
        if ($entry -isnot [pscustomobject]) {
            throw 'The isolation allow-rule collection contains a non-object row.'
        }
        $fields = [System.Collections.Generic.HashSet[string]]::new([string[]]$entry.PSObject.Properties.Name, [StringComparer]::Ordinal)
        $entryId = [guid]::Empty
        if (-not $fields.Contains('id') -or $entry.id -isnot [string] -or
            $entry.id -cnotmatch $guidPattern -or
            -not [guid]::TryParseExact($entry.id, 'D', [ref]$entryId) -or $entryId -eq [guid]::Empty) {
            throw 'The isolation allow-rule collection contains an invalid rule ID.'
        }
        if (-not ($fields.Contains('supportedOs') -and $fields.Contains('customizationType') -and $fields.Contains('orgId')) -or
            $entry.supportedOs -isnot [string] -or -not [string]::Equals($entry.supportedOs, $platform, [StringComparison]::Ordinal) -or
            $entry.customizationType -isnot [string] -or -not [string]::Equals($entry.customizationType, 'IsolationAllowRules', [StringComparison]::Ordinal) -or
            $entry.orgId -isnot [string] -or -not [string]::Equals($entry.orgId, $orgId, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'The isolation allow-rule collection contains a row that does not match the selected platform, rule type, and Defender organization.'
        }
        if (-not $rulesById.TryAdd($entryId, $entry)) {
            throw 'The isolation allow-rule collection contains a duplicate rule ID.'
        }
    }
    return $rulesById
}
