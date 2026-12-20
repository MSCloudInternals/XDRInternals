function Add-XdrIdentityGlobalExclusion {
    <#
    .SYNOPSIS
        Adds a global Defender for Identity IP host, subnet, domain, user, or computer exclusion.

    .DESCRIPTION
        Adds explicitly supplied IP host or subnet exclusions in the global scope.
        Sends up to four IP entries per request and verifies membership after each request.
        The module rejects additions that would exceed 4,000 rows in the scoped
        Subnet collection it can fully verify.
        Concurrent edits of the same exclusion collection should be coordinated.
        Subnet accepts IPv4 and IPv6 hosts and CIDR networks. DomainName accepts
        fully qualified DNS names, including internationalized names, and verifies
        each change before sending the next. Use the current catalog and Microsoft guidance
        to verify that the detection still uses legacy exclusions.

    .PARAMETER ExclusionType
        Select Subnet, DomainName, User, or Computer. IpAddress and DomainName
        imply their respective types. EntityId requires User or Computer.

    .PARAMETER IpAddress
        One or more distinct IPv4 or IPv6 address literals or CIDR networks.

    .PARAMETER DomainName
        One or more fully qualified DNS domain names. Internationalized names are
        accepted. Wildcards, IP addresses and trailing dots are rejected.

    .PARAMETER EntityId
        One or more resolved user or computer GUIDs. You can pipe resolved records
        from Get-XdrIdentityExclusionEntity to supply both EntityId and ExclusionType.

    .PARAMETER Confirm
        Prompts before connecting or changing the explicitly selected scope.

    .PARAMETER WhatIf
        Shows the intended change without connecting, reading, or changing an exclusion.

    .EXAMPLE
        Add-XdrIdentityGlobalExclusion -IpAddress '192.0.2.4' -WhatIf
    .EXAMPLE
        Add-XdrIdentityGlobalExclusion -DomainName 'example.com' -WhatIf
    .EXAMPLE
        Get-XdrIdentityExclusionEntity -ExclusionType User | Add-XdrIdentityGlobalExclusion -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param (
        [Parameter(Position = 0, ParameterSetName = 'Subnet')]
        [Parameter(Position = 0, ParameterSetName = 'DomainName')]
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Entity', ValueFromPipelineByPropertyName)]
        [Alias('Type')]
        [ValidateSet('User', 'Computer', 'DomainName', 'Subnet')]
        [string]$ExclusionType,

        [Parameter(Mandatory, Position = 1, ParameterSetName = 'Subnet')]
        [ValidateNotNullOrEmpty()]
        [string[]]$IpAddress,

        [Parameter(Mandatory, ParameterSetName = 'DomainName')]
        [ValidateNotNullOrEmpty()]
        [string[]]$DomainName,

        [Parameter(Mandatory, ParameterSetName = 'Entity', ValueFromPipelineByPropertyName)]
        [Alias('Id')]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ $_ -ne [guid]::Empty })]
        [string[]]$EntityId
    )

    process {
        if ($PSCmdlet.ParameterSetName -eq 'Entity') {
            if ($MyInvocation.ExpectingInput) {
                Assert-XdrIdentityExclusionPipelineEntity -InputObject $_
            }
            $type = Resolve-XdrIdentityExclusionType -ExclusionType $ExclusionType
            if ($type -cnotin 'User', 'Computer') { throw 'Specify ExclusionType User or Computer with EntityId.' }
            $targets = ConvertTo-XdrIdentityExclusionEntityId -EntityId $EntityId
            if ($PSCmdlet.ShouldProcess("identity exclusion scope Global ($($targets.Count) $type entries)", 'Add exclusions')) {
                Invoke-XdrIdentityMembershipExclusionChange -Scope 'Global' -Action Add -ExclusionType $type -Targets $targets
            }
            return
        }
        if ($PSCmdlet.ParameterSetName -eq 'DomainName') {
            if (-not [string]::IsNullOrWhiteSpace($ExclusionType) -and
                (Resolve-XdrIdentityExclusionType -ExclusionType $ExclusionType) -cne 'DomainName') {
                throw 'Specify ExclusionType DomainName when using the DomainName parameter.'
            }
            $domainTargets = ConvertTo-XdrIdentityExclusionDomainName -DomainName $DomainName
            if ($PSCmdlet.ShouldProcess("identity exclusion scope Global ($($domainTargets.Count) domains)", 'Add exclusions')) {
                Invoke-XdrIdentityMembershipExclusionChange -Scope 'Global' -Action Add -ExclusionType DomainName -Targets $domainTargets
            }
            return
        }
        $subnetType = if ([string]::IsNullOrWhiteSpace($ExclusionType)) { 'Subnet' } else { $ExclusionType }
        $targets = Resolve-XdrIdentityExclusionSubnet -ExclusionType $subnetType -IpAddress $IpAddress
        if ($PSCmdlet.ShouldProcess("global identity exclusions ($($targets.Count) IP entries)", 'Add exclusions')) {
            Invoke-XdrIdentitySubnetExclusionChange -Scope 'Global' -Action Add -Targets $targets
        }
    }
}
