function Resolve-XdrIdentityExclusionType {
    <#
    .SYNOPSIS
        Resolves a supported identity exclusion type to its wire spelling.

    .DESCRIPTION
        Matches an explicit entity type using ordinal case-insensitive comparison.

    .PARAMETER ExclusionType
        User, Computer, DomainName, or Subnet.

    .EXAMPLE
        Resolve-XdrIdentityExclusionType -ExclusionType subnet
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [string]$ExclusionType
    )

    foreach ($type in @('User', 'Computer', 'DomainName', 'Subnet')) {
        if ([string]::Equals($type, $ExclusionType, [StringComparison]::OrdinalIgnoreCase)) {
            return $type
        }
    }
    throw 'Specify an exact identity exclusion type: User, Computer, DomainName, or Subnet.'
}
