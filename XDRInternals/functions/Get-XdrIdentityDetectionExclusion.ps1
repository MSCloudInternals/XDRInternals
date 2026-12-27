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

        Each collection is verified against the service count, up to 4,000 rows.
        An incomplete collection or unsupported continuation raises an error.

    .PARAMETER ListDetections
        Explicitly selects the default catalog mode. Use ExclusionType to filter it.

    .PARAMETER DetectionName
        The exact, case-sensitive SecurityAlertTypeName from the catalog.

    .PARAMETER ExclusionType
        The entity type. User identifies users, Computer identifies devices,
        DomainName identifies domains, and Subnet identifies IP addresses or subnets.

    .PARAMETER Name
        Matches SecurityAlertTypeName against one or more case-insensitive wildcard patterns. Available only in catalog mode.

    .EXAMPLE
        Get-XdrIdentityDetectionExclusion

    .EXAMPLE
        Get-XdrIdentityDetectionExclusion -ExclusionType Subnet

    .EXAMPLE
        Get-XdrIdentityDetectionExclusion -DetectionName $detection.SecurityAlertTypeName

    .EXAMPLE
        Get-XdrIdentityDetectionExclusion -DetectionName $detection.SecurityAlertTypeName -ExclusionType Subnet

    .OUTPUTS
        System.Management.Automation.PSCustomObject
        Catalog mode emits individual detections with SecurityAlertTypeName and
        ExclusionTypes. With both selectors, emits individual excluded entities.
        With DetectionName alone, emits one group per supported type with Scope
        (Detection), DetectionName, ExclusionType, and Payload (the entities array).
        An empty catalog or single-type result emits nothing.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Catalog')]
    [OutputType([pscustomobject])]
    param (
        [Parameter(ParameterSetName = 'Catalog')]
        [switch]$ListDetections,

        [Parameter(Mandatory, ParameterSetName = 'Detection')]
        [ValidatePattern('(?-i)\A[A-Za-z][A-Za-z0-9_]{0,127}\z')]
        [string]$DetectionName,

        [Parameter(ParameterSetName = 'Catalog')]
        [Parameter(ParameterSetName = 'Detection')]
        [ValidateNotNullOrEmpty()]
        [ValidateSet('User', 'Computer', 'DomainName', 'Subnet')]
        [string]$ExclusionType,

        [Parameter(ParameterSetName = 'Catalog')]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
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

    $connection = Initialize-XdrCollectionReadConnection
    $catalog = Get-XdrIdentityExclusionPageSet -Connection $connection -Catalog
    if ($PSCmdlet.ParameterSetName -eq 'Catalog') {
        if ($wireType) {
            $typePattern = "(?:\A|, ?)$wireType(?:,|\z)"
            $catalog = @(foreach ($entry in $catalog) {
                if ($entry.ExclusionTypes -cmatch $typePattern) {
                    $entry
                }
            })
        }
        if ($Name) { return Select-XdrByNamePattern -Records $catalog -Name $Name -Property SecurityAlertTypeName }
        return $catalog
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
        $entities = Get-XdrIdentityExclusionPageSet -Connection $connection -Scope $DetectionName -ExclusionType $wireType
        return $entities
    }

    if ($detection.ExclusionTypes -ceq 'None') {
        return
    }
    $groups = [System.Collections.Generic.List[object]]::new($types.Count)
    foreach ($type in $types) {
        $entities = Get-XdrIdentityExclusionPageSet -Connection $connection -Scope $DetectionName -ExclusionType $type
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
