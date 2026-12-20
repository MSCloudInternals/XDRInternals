function Add-XdrIdentityDetectionExclusion {
    <#
    .SYNOPSIS
        Adds detection-specific Defender for Identity IP host, subnet, domain, user, or computer exclusions.

    .DESCRIPTION
        Adds explicitly supplied IP host or subnet exclusions in a detection-specific scope.
        Checks every input before writing. The command sends at most two IP entries per
        request in input order and verifies membership between requests. If a
        request cannot be verified, it stops and reports the submitted positions.
        The module rejects additions that would exceed 4,000 rows in the scoped
        Subnet collection it can fully verify.
        Concurrent edits of the same exclusion collection should be coordinated.
        Subnet accepts IPv4 and IPv6 hosts and CIDR networks. DomainName accepts
        fully qualified DNS names, including internationalized names, and verifies
        each change before sending the next. Use the current catalog and Microsoft guidance
        to verify that the detection still uses legacy exclusions.

    .PARAMETER DetectionName
        The exact SecurityAlertTypeName from the current exclusion catalog.

    .PARAMETER ExclusionType
        Select Subnet, DomainName, User, or Computer.

    .PARAMETER IpAddress
        One or more distinct IPv4 or IPv6 address literals or CIDR networks.

    .PARAMETER DomainName
        One or more fully qualified DNS domain names. Internationalized names are
        accepted. Wildcards, IP addresses and trailing dots are rejected.

    .PARAMETER EntityId
        One or more resolved user or computer GUIDs returned by Get-XdrIdentityExclusionEntity.

    .PARAMETER Confirm
        Prompts before connecting or changing the explicitly selected scope.

    .PARAMETER WhatIf
        Shows the intended change without connecting, reading, or changing an exclusion.

    .EXAMPLE
        Add-XdrIdentityDetectionExclusion -DetectionName $detection.SecurityAlertTypeName -ExclusionType Subnet -IpAddress '192.0.2.4' -WhatIf
    .EXAMPLE
        Add-XdrIdentityDetectionExclusion -DetectionName $detection.SecurityAlertTypeName -ExclusionType DomainName -DomainName 'example.com' -WhatIf
    #>
    [CmdletBinding(DefaultParameterSetName = 'Subnet', SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param (
        [Parameter(Mandatory, Position = 0)]
        [ValidatePattern('(?-i)\A[A-Za-z][A-Za-z0-9_]{0,127}\z')]
        [string]$DetectionName,

        [Parameter(Mandatory, Position = 1)]
        [ArgumentCompletions('Subnet', 'DomainName', 'User', 'Computer')]
        [string]$ExclusionType,

        [Parameter(Mandatory, Position = 2, ParameterSetName = 'Subnet')]
        [ValidateNotNullOrEmpty()]
        [string[]]$IpAddress,

        [Parameter(Mandatory, ParameterSetName = 'DomainName')]
        [ValidateNotNullOrEmpty()]
        [string[]]$DomainName,

        [Parameter(Mandatory, ParameterSetName = 'Entity')]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ $_ -ne [guid]::Empty })]
        [guid[]]$EntityId
    )

    if ([string]::Equals($DetectionName, 'Global', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Use the explicit Global exclusion cmdlet for global scope.'
    }
    if ($PSCmdlet.ParameterSetName -eq 'Entity') {
        $type = Resolve-XdrIdentityExclusionType -ExclusionType $ExclusionType
        if ($type -cnotin 'User', 'Computer') { throw 'Specify ExclusionType User or Computer with EntityId.' }
        $targets = ConvertTo-XdrIdentityExclusionEntityId -EntityId $EntityId
        if ($PSCmdlet.ShouldProcess("identity exclusion scope $DetectionName ($($targets.Count) $type entries)", 'Add exclusions')) {
            Invoke-XdrIdentityMembershipExclusionChange -Scope $DetectionName -Action Add -ExclusionType $type -Targets $targets
        }
        return
    }
    if ($PSCmdlet.ParameterSetName -eq 'DomainName') {
        if ((Resolve-XdrIdentityExclusionType -ExclusionType $ExclusionType) -cne 'DomainName') {
            throw 'Specify ExclusionType DomainName when using the DomainName parameter.'
        }
        $domainTargets = ConvertTo-XdrIdentityExclusionDomainName -DomainName $DomainName
        if ($PSCmdlet.ShouldProcess("identity exclusion scope $DetectionName ($($domainTargets.Count) domains)", 'Add exclusions')) {
            Invoke-XdrIdentityMembershipExclusionChange -Scope $DetectionName -Action Add -ExclusionType DomainName -Targets $domainTargets
        }
        return
    }
    $targets = Resolve-XdrIdentityExclusionSubnet -ExclusionType $ExclusionType -IpAddress $IpAddress
    if ($PSCmdlet.ShouldProcess("identity detection $DetectionName ($($targets.Count) IP exclusions)", 'Add exclusions')) {
        Invoke-XdrIdentitySubnetExclusionChange -Scope $DetectionName -Action Add -Targets $targets
    }
}
