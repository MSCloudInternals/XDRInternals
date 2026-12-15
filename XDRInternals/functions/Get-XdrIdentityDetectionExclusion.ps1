function Get-XdrIdentityDetectionExclusion {
    <#
    .SYNOPSIS
        Retrieves Defender for Identity detections or their excluded entities.

    .DESCRIPTION
        Reads the current detection catalog or lists entities excluded from one
        detection. Entity reads verify that the requested type is supported by
        the selected detection in the current catalog. All pages must validate
        before the command returns any results.

        Exclusions are specific to the Defender for Identity detection engine.
        Microsoft documents that they stop applying when a detection migrates.

    .PARAMETER ListDetections
        Returns current detection metadata. Use ExclusionType to filter the catalog.

    .PARAMETER DetectionName
        The exact SecurityAlertTypeName from ListDetections.

    .PARAMETER ExclusionType
        The entity type. User identifies users, Computer identifies devices,
        DomainName identifies domains, and Subnet identifies IP addresses or subnets.

    .EXAMPLE
        Get-XdrIdentityDetectionExclusion -ListDetections -ExclusionType Subnet

    .EXAMPLE
        Get-XdrIdentityDetectionExclusion -DetectionName $detection.SecurityAlertTypeName -ExclusionType Subnet

    .OUTPUTS
        System.Object[]
        Returns detection metadata or excluded entities as an array.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Catalog')]
    [OutputType([object[]])]
    param (
        [Parameter(Mandatory, ParameterSetName = 'Catalog')]
        [switch]$ListDetections,

        [Parameter(Mandatory, ParameterSetName = 'Detection')]
        [ValidatePattern('(?-i)\A[A-Za-z][A-Za-z0-9_]{0,127}\z')]
        [string]$DetectionName,

        [Parameter(ParameterSetName = 'Catalog')]
        [Parameter(Mandatory, ParameterSetName = 'Detection')]
        [ArgumentCompletions('User', 'Computer', 'DomainName', 'Subnet')]
        [string]$ExclusionType
    )

    if ($PSCmdlet.ParameterSetName -eq 'Catalog' -and -not $ListDetections) {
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
    $catalog = Get-XdrIdentityExclusionPageSet -Catalog
    if ($PSCmdlet.ParameterSetName -eq 'Catalog') {
        if ($wireType) {
            $catalog = @($catalog | Where-Object {
                [Array]::IndexOf([string[]]($_.ExclusionTypes -split ', ?'), $wireType) -ge 0
            })
        }
        return ,$catalog
    }

    $detection = @($catalog | Where-Object {
        [string]::Equals($_.SecurityAlertTypeName, $DetectionName, [StringComparison]::Ordinal)
    })
    if ($detection.Count -ne 1) {
        throw 'DetectionName did not identify an exact entry in the current identity exclusion catalog.'
    }
    if ([Array]::IndexOf([string[]]($detection[0].ExclusionTypes -split ', ?'), $wireType) -lt 0) {
        throw 'The current identity exclusion catalog does not advertise that type for this detection.'
    }

    $entities = Get-XdrIdentityExclusionPageSet -Scope $DetectionName -ExclusionType $wireType
    return ,$entities
}
