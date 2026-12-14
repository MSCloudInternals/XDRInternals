function Add-XdrIdentityGlobalExclusion {
    <#
    .SYNOPSIS
        Adds a global Defender for Identity IPv4 host exclusion.

    .DESCRIPTION
        Adds one explicitly supplied IPv4 host exclusion in the global scope.
        Uses a complete current read and verifies the exact resulting membership.
        The module rejects additions that would exceed 4,000 rows in the scoped
        Subnet collection it can fully verify.
        Concurrent edits of the same exclusion collection should be coordinated.
        Only Subnet is supported for this mutation. Use the current catalog and
        Microsoft guidance to verify the detection still uses these exclusions.

    .PARAMETER ExclusionType
        The explicit entity type. Use Subnet for IPv4 host exclusions.

    .PARAMETER IpAddress
        Specify one canonical IPv4 host. A /32 suffix is optional.

    .PARAMETER Confirm
        Prompts before connecting or changing the explicitly selected scope.

    .PARAMETER WhatIf
        Shows the intended change without connecting, reading, or changing an exclusion.

    .EXAMPLE
        Add-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '192.0.2.4' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param (
        [Parameter(Mandatory)]
        [ArgumentCompletions('Subnet')]
        [string]$ExclusionType,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$IpAddress
    )

    $targets = Resolve-XdrIdentityExclusionHost -ExclusionType $ExclusionType -IpAddress $IpAddress
    if ($PSCmdlet.ShouldProcess("global identity exclusions (one IPv4 host)", 'Add exclusions')) {
        Invoke-XdrIdentitySubnetExclusionChange -Scope 'Global' -Action Add -Targets $targets
    }
}
