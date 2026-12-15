function Resolve-XdrIdentityExclusionHost {
    <#
    .SYNOPSIS
        Validates explicit hosts for an identity exclusion mutation.

    .DESCRIPTION
        Resolves the supported Subnet type and canonical IPv4 single hosts.
        Empty, duplicate, ranged, or ambiguous inputs produce no targets.

    .PARAMETER ExclusionType
        The supported mutation type, Subnet.

    .PARAMETER IpAddress
        One or more distinct canonical IPv4 hosts.

    .EXAMPLE
        Resolve-XdrIdentityExclusionHost -ExclusionType Subnet -IpAddress '192.0.2.4/32'
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param (
        [Parameter(Mandatory)]
        [string]$ExclusionType,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$IpAddress
    )

    $type = Resolve-XdrIdentityExclusionType -ExclusionType $ExclusionType
    if (-not [string]::Equals($type, 'Subnet', [StringComparison]::Ordinal)) {
        throw 'Writes currently support only the Subnet exclusion type for an explicit IPv4 host.'
    }

    $targets = [System.Collections.Generic.List[string]]::new()
    $seenHosts = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($value in $IpAddress) {
        $network = ConvertTo-XdrIdentityExclusionIPv4Network -Value $value
        if ($network.Prefix -ne 32 -or -not $seenHosts.Add($network.Address)) {
            throw 'Specify distinct IPv4 single hosts without broad prefixes.'
        }
        $targets.Add($network.Address + '/32')
    }
    return ,$targets.ToArray()
}
