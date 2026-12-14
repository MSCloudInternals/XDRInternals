function Get-XdrIdentityGlobalExclusion {
    <#
    .SYNOPSIS
        Retrieves Defender for Identity global excluded entities.

    .DESCRIPTION
        Reads global exclusions for exactly one entity type. Results are returned
        only after all counted pages validate.

    .PARAMETER ExclusionType
        The entity type. User identifies users, Computer identifies devices,
        DomainName identifies domains, and Subnet identifies IP addresses or subnets.

    .EXAMPLE
        Get-XdrIdentityGlobalExclusion -ExclusionType DomainName

    .OUTPUTS
        System.Object[]
        Returns an array of global excluded entities.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param (
        [Parameter(Mandatory)]
        [ArgumentCompletions('User', 'Computer', 'DomainName', 'Subnet')]
        [string]$ExclusionType
    )

    $wireType = if ($PSBoundParameters.ContainsKey('ExclusionType')) {
        Resolve-XdrIdentityExclusionType -ExclusionType $ExclusionType
    }

    Update-XdrConnectionSettings
    $entities = Get-XdrIdentityExclusionPageSet -Scope Global -ExclusionType $wireType
    return ,$entities
}
