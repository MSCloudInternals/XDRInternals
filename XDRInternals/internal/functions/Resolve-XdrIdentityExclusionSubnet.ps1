function Resolve-XdrIdentityExclusionSubnet {
    <#
    .SYNOPSIS
        Validates IP hosts and networks for an identity exclusion mutation.

    .DESCRIPTION
        Resolves the Subnet type and canonical IPv4 or IPv6 literals and CIDRs.
        Empty, duplicate, ranged, or ambiguous inputs produce no targets.

    .PARAMETER ExclusionType
        The supported mutation type, Subnet.

    .PARAMETER IpAddress
        One or more distinct IPv4 or IPv6 hosts or CIDR networks.

    .EXAMPLE
        Resolve-XdrIdentityExclusionSubnet -ExclusionType Subnet -IpAddress '192.0.2.4/32'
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
        throw 'Writes with IpAddress support only the Subnet exclusion type.'
    }

    $targets = [System.Collections.Generic.List[string]]::new()
    $seenNetworks = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($value in $IpAddress) {
        $network = ConvertTo-XdrIdentityExclusionNetwork -Value $value
        if (-not $seenNetworks.Add($network.Key)) {
            throw 'Specify distinct IPv4 or IPv6 hosts or networks.'
        }
        $target = if ($network.Width -eq 128 -and $network.Prefix -eq 128) {
            $network.Address
        } else {
            '{0}/{1}' -f $network.Address, $network.Prefix
        }
        $targets.Add($target)
    }
    return ,$targets.ToArray()
}
