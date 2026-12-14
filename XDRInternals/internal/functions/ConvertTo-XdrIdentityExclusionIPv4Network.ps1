function ConvertTo-XdrIdentityExclusionIPv4Network {
    <#
    .SYNOPSIS
        Parses a canonical IPv4 exclusion network.

    .DESCRIPTION
        Parses a dotted-decimal IPv4 host or CIDR for coverage comparison.

    .PARAMETER Value
        A canonical IPv4 address with an optional CIDR prefix.

    .EXAMPLE
        ConvertTo-XdrIdentityExclusionIPv4Network -Value '192.0.2.5/32'
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory)]
        [string]$Value
    )

    $pattern = '\A(?<address>(?:[0-9]{1,3}\.){3}[0-9]{1,3})(?:/(?<prefix>0|[1-9][0-9]?))?\z'
    $parsed = [regex]::Match($Value, $pattern)
    $address = $null
    if (-not $parsed.Success -or -not [System.Net.IPAddress]::TryParse($parsed.Groups['address'].Value, [ref]$address) -or
        $address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
        -not [string]::Equals($address.ToString(), $parsed.Groups['address'].Value, [StringComparison]::Ordinal)) {
        throw 'An identity exclusion address is not a canonical IPv4 literal.'
    }
    $prefix = if ($parsed.Groups['prefix'].Success) { [int]$parsed.Groups['prefix'].Value } else { 32 }
    if ($prefix -gt 32) {
        throw 'An identity exclusion has an invalid IPv4 prefix.'
    }
    $bytes = $address.GetAddressBytes()
    $number = [long]$bytes[0] * 16777216 + [long]$bytes[1] * 65536 + [long]$bytes[2] * 256 + $bytes[3]
    $size = [long][math]::Pow(2, 32 - $prefix)
    $start = $number - ($number % $size)
    [pscustomobject]@{
        Address = $address.ToString()
        Prefix = $prefix
        Number = $number
        Start = $start
        End = $start + $size - 1
    }
}
