function Get-XdrIdentityDetectionExclusion {
    <#
    .SYNOPSIS
        Retrieves Defender for Identity detections or their excluded entities.

    .DESCRIPTION
        Without DetectionName, returns the current detection catalog, optionally
        filtered by ExclusionType. With DetectionName, reads exclusions only for
        that exact catalog entry. If ExclusionType is omitted, reads all types
        advertised by the detection, in catalog order. A detection that advertises
        no types returns zero groups. An explicit unsupported type raises an error.
        All selected pages must validate before output.

        Exclusions are specific to the Defender for Identity detection engine.
        Microsoft documents that they stop applying when a detection migrates.

    .PARAMETER ListDetections
        Explicitly selects the default catalog mode. Use ExclusionType to filter it.

    .PARAMETER DetectionName
        The exact, case-sensitive SecurityAlertTypeName from the catalog.

    .PARAMETER ExclusionType
        The entity type. User identifies users, Computer identifies devices,
        DomainName identifies domains, and Subnet identifies IP addresses or subnets.

    .EXAMPLE
        Get-XdrIdentityDetectionExclusion

    .EXAMPLE
        Get-XdrIdentityDetectionExclusion -ExclusionType Subnet

    .EXAMPLE
        Get-XdrIdentityDetectionExclusion -DetectionName $detection.SecurityAlertTypeName

    .EXAMPLE
        Get-XdrIdentityDetectionExclusion -DetectionName $detection.SecurityAlertTypeName -ExclusionType Subnet

    .OUTPUTS
        Object
        Catalog mode returns the native detection metadata array as a single
        pipeline object, including SecurityAlertTypeName and ExclusionTypes.
        With both selectors, returns the native entities array the same way.
        With DetectionName alone, emits one group per supported type with Scope
        (Detection), DetectionName, ExclusionType, and Payload (the entities array).
        Catalog and entity arrays can be empty.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Catalog')]
    [OutputType([pscustomobject], [object[]])]
    param (
        [Parameter(ParameterSetName = 'Catalog')]
        [switch]$ListDetections,

        [Parameter(Mandatory, ParameterSetName = 'Detection')]
        [ValidatePattern('(?-i)\A[A-Za-z][A-Za-z0-9_]{0,127}\z')]
        [string]$DetectionName,

        [Parameter(ParameterSetName = 'Catalog')]
        [Parameter(ParameterSetName = 'Detection')]
        [ValidateNotNullOrEmpty()]
        [ArgumentCompletions('User', 'Computer', 'DomainName', 'Subnet')]
        [string]$ExclusionType
    )

    if ($PSBoundParameters.ContainsKey('ListDetections') -and -not $ListDetections) {
        throw 'Specify ListDetections to request the detection catalog.'
    }
    if ($PSCmdlet.ParameterSetName -eq 'Detection' -and
        [string]::Equals($DetectionName, 'Global', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Use Get-XdrIdentityGlobalExclusion to explicitly select global scope.'
    }

    $wireType = if ($PSBoundParameters.ContainsKey('ExclusionType')) {
        Resolve-XdrIdentityExclusionType -ExclusionType $ExclusionType
    }

    Update-XdrConnectionSettings
    $connection = Get-XdrPortalConnectionSnapshot
    $catalog = Get-XdrIdentityExclusionPageSet -Catalog
    Assert-XdrPortalConnection -Connection $connection
    if ($PSCmdlet.ParameterSetName -eq 'Catalog') {
        if ($wireType) {
            $typePattern = "(?:\A|, ?)$wireType(?:,|\z)"
            $catalog = @(foreach ($entry in $catalog) {
                if ($entry.ExclusionTypes -cmatch $typePattern) {
                    $entry
                }
            })
        }
        return ,$catalog
    }

    $detection = $null
    foreach ($entry in $catalog) {
        if ([string]::Equals($entry.SecurityAlertTypeName, $DetectionName, [StringComparison]::Ordinal)) {
            $detection = $entry
            break
        }
    }
    if ($null -eq $detection) {
        throw 'DetectionName did not identify an exact entry in the current identity exclusion catalog.'
    }
    $types = $detection.ExclusionTypes -split ', ?'
    if ($wireType) {
        if ([Array]::IndexOf($types, $wireType) -lt 0) {
            throw 'The current identity exclusion catalog does not advertise that type for this detection.'
        }
        $entities = Get-XdrIdentityExclusionPageSet -Scope $DetectionName -ExclusionType $wireType
        Assert-XdrPortalConnection -Connection $connection
        return ,$entities
    }

    if ($detection.ExclusionTypes -ceq 'None') {
        return
    }
    $groups = [System.Collections.Generic.List[object]]::new($types.Count)
    foreach ($type in $types) {
        Assert-XdrPortalConnection -Connection $connection
        $entities = Get-XdrIdentityExclusionPageSet -Scope $DetectionName -ExclusionType $type
        Assert-XdrPortalConnection -Connection $connection
        $groups.Add([pscustomobject]@{
            Scope = 'Detection'
            DetectionName = $DetectionName
            ExclusionType = $type
            Payload = $entities
        })
    }
    foreach ($group in $groups) {
        $group
    }
}
