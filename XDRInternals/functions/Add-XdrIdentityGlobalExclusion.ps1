function Add-XdrIdentityGlobalExclusion {
    <#
    .SYNOPSIS
        Adds a global Defender for Identity IP host or domain exclusion.

    .DESCRIPTION
        Adds one explicitly supplied IPv4 host exclusion in the global scope.
        Uses a complete current read and verifies the exact resulting membership.
        The module rejects additions that would exceed 4,000 rows in the scoped
        Subnet collection it can fully verify.
        Concurrent edits of the same exclusion collection should be coordinated.
        Subnet accepts IPv4 hosts. DomainName accepts one or more fully qualified
        domain names, including internationalized DNS names, and verifies each change
        before sending the next. Use the current catalog and Microsoft guidance
        to verify that the detection still uses legacy exclusions.

    .PARAMETER ExclusionType
        Select Subnet for IPv4 hosts or DomainName for DNS domain names.

    .PARAMETER IpAddress
        Specify one canonical IPv4 host. A /32 suffix is optional.

    .PARAMETER DomainName
        One or more fully qualified DNS domain names. Internationalized names are
        accepted. Wildcards, IP addresses and trailing dots are rejected.

    .PARAMETER Confirm
        Prompts before connecting or changing the explicitly selected scope.

    .PARAMETER WhatIf
        Shows the intended change without connecting, reading, or changing an exclusion.

    .EXAMPLE
        Add-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '192.0.2.4' -WhatIf
    .EXAMPLE
        Add-XdrIdentityGlobalExclusion -ExclusionType DomainName -DomainName 'example.com' -WhatIf
    #>
    [CmdletBinding(DefaultParameterSetName = 'Subnet', SupportsShouldProcess, ConfirmImpact = 'High')]
    param (
        [Parameter(Mandatory, Position = 0)]
        [ArgumentCompletions('Subnet', 'DomainName')]
        [string]$ExclusionType,

        [Parameter(Mandatory, Position = 1, ParameterSetName = 'Subnet')]
        [ValidateNotNullOrEmpty()]
        [string]$IpAddress,

        [Parameter(Mandatory, ParameterSetName = 'DomainName')]
        [ValidateNotNullOrEmpty()]
        [string[]]$DomainName
    )

    if ($PSCmdlet.ParameterSetName -eq 'DomainName') {
        if ((Resolve-XdrIdentityExclusionType -ExclusionType $ExclusionType) -cne 'DomainName') {
            throw 'Specify ExclusionType DomainName when using the DomainName parameter.'
        }
        $domainTargets = ConvertTo-XdrIdentityExclusionDomainName -DomainName $DomainName
        if ($PSCmdlet.ShouldProcess("identity exclusion scope Global ($($domainTargets.Count) domains)", 'Add exclusions')) {
            Invoke-XdrIdentityDomainExclusionChange -Scope 'Global' -Action Add -Targets $domainTargets
        }
        return
    }
    $targets = Resolve-XdrIdentityExclusionHost -ExclusionType $ExclusionType -IpAddress $IpAddress
    if ($PSCmdlet.ShouldProcess("global identity exclusions (one IPv4 host)", 'Add exclusions')) {
        Invoke-XdrIdentitySubnetExclusionChange -Scope 'Global' -Action Add -Targets $targets
    }
}
