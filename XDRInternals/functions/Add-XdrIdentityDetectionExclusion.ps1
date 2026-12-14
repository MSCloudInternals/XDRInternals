function Add-XdrIdentityDetectionExclusion {
    <#
    .SYNOPSIS
        Adds detection-specific Defender for Identity IPv4 host exclusions.

    .DESCRIPTION
        Adds explicitly supplied IPv4 host exclusions in a detection-specific scope.
        Checks every input before writing. The command sends at most two hosts per
        request in input order and verifies membership between requests. If a
        request cannot be verified, it stops and reports the submitted positions.
        The module rejects additions that would exceed 4,000 rows in the scoped
        Subnet collection it can fully verify.
        Concurrent edits of the same exclusion collection should be coordinated.
        Only Subnet is supported for this mutation. Use the current catalog and
        Microsoft guidance to verify the detection still uses these exclusions.

    .PARAMETER DetectionName
        The exact SecurityAlertTypeName from the current exclusion catalog.

    .PARAMETER ExclusionType
        The explicit entity type. Use Subnet for IPv4 host exclusions.

    .PARAMETER IpAddress
        Specify one or more distinct canonical IPv4 hosts. A /32 suffix is optional.

    .PARAMETER Confirm
        Prompts before connecting or changing the explicitly selected scope.

    .PARAMETER WhatIf
        Shows the intended change without connecting, reading, or changing an exclusion.

    .EXAMPLE
        Add-XdrIdentityDetectionExclusion -DetectionName $detection.SecurityAlertTypeName -ExclusionType Subnet -IpAddress '192.0.2.4' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param (
        [Parameter(Mandatory)]
        [ValidatePattern('(?-i)\A[A-Za-z][A-Za-z0-9_]{0,127}\z')]
        [string]$DetectionName,

        [Parameter(Mandatory)]
        [ArgumentCompletions('Subnet')]
        [string]$ExclusionType,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$IpAddress
    )

    if ([string]::Equals($DetectionName, 'Global', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Use the explicit Global exclusion cmdlet for global scope.'
    }
    $targets = Resolve-XdrIdentityExclusionHost -ExclusionType $ExclusionType -IpAddress $IpAddress
    if ($PSCmdlet.ShouldProcess("identity detection $DetectionName ($($targets.Count) IPv4 host exclusions)", 'Add exclusions')) {
        Invoke-XdrIdentitySubnetExclusionChange -Scope $DetectionName -Action Add -Targets $targets
    }
}
