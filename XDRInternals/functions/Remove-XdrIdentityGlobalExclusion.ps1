function Remove-XdrIdentityGlobalExclusion {
    <#
    .SYNOPSIS
        Removes a global Defender for Identity IP host, subnet, domain, user, or computer exclusion.

    .DESCRIPTION
        Removes explicitly supplied IP host or subnet exclusions in the global scope.
        Sends up to four IP entries per request and verifies membership after each request.
        The module verifies scoped Subnet collections of up to 4,000 rows.
        Concurrent edits of the same exclusion collection should be coordinated.
        Subnet accepts IPv4 and IPv6 hosts and CIDR networks. DomainName accepts
        fully qualified DNS names, including internationalized names, and verifies
        each change before sending the next. Use the current catalog and Microsoft guidance
        to verify that the detection still uses legacy exclusions.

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
        Remove-XdrIdentityGlobalExclusion -ExclusionType Subnet -IpAddress '192.0.2.4' -WhatIf
    .EXAMPLE
        Remove-XdrIdentityGlobalExclusion -ExclusionType DomainName -DomainName 'example.com' -WhatIf
    #>
    [CmdletBinding(DefaultParameterSetName = 'Subnet', SupportsShouldProcess, ConfirmImpact = 'High')]
    param (
        [Parameter(Mandatory, Position = 0)]
        [ArgumentCompletions('Subnet', 'DomainName', 'User', 'Computer')]
        [string]$ExclusionType,

        [Parameter(Mandatory, Position = 1, ParameterSetName = 'Subnet')]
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

    if ($PSCmdlet.ParameterSetName -eq 'Entity') {
        $type = Resolve-XdrIdentityExclusionType -ExclusionType $ExclusionType
        if ($type -cnotin 'User', 'Computer') { throw 'Specify ExclusionType User or Computer with EntityId.' }
        $targets = ConvertTo-XdrIdentityExclusionEntityId -EntityId $EntityId
        if ($PSCmdlet.ShouldProcess("identity exclusion scope Global ($($targets.Count) $type entries)", 'Remove exclusions')) {
            Invoke-XdrIdentityMembershipExclusionChange -Scope 'Global' -Action Remove -ExclusionType $type -Targets $targets
        }
        return
    }
    if ($PSCmdlet.ParameterSetName -eq 'DomainName') {
        if ((Resolve-XdrIdentityExclusionType -ExclusionType $ExclusionType) -cne 'DomainName') {
            throw 'Specify ExclusionType DomainName when using the DomainName parameter.'
        }
        $domainTargets = ConvertTo-XdrIdentityExclusionDomainName -DomainName $DomainName
        if ($PSCmdlet.ShouldProcess("identity exclusion scope Global ($($domainTargets.Count) domains)", 'Remove exclusions')) {
            Invoke-XdrIdentityMembershipExclusionChange -Scope 'Global' -Action Remove -ExclusionType DomainName -Targets $domainTargets
        }
        return
    }
    $targets = Resolve-XdrIdentityExclusionSubnet -ExclusionType $ExclusionType -IpAddress $IpAddress
    if ($PSCmdlet.ShouldProcess("global identity exclusions ($($targets.Count) IP entries)", 'Remove exclusions')) {
        Invoke-XdrIdentitySubnetExclusionChange -Scope 'Global' -Action Remove -Targets $targets
    }
}
