function ConvertTo-XdrIdentityExclusionNetwork {
    <#
    .SYNOPSIS
        Parses a Defender for Identity exclusion network.

    .DESCRIPTION
        Parses an IPv4 or unscoped IPv6 host or CIDR for coverage comparison.

    .PARAMETER Value
        An IPv4 or unscoped IPv6 address with an optional CIDR prefix.

    .EXAMPLE
        ConvertTo-XdrIdentityExclusionNetwork -Value '192.0.2.5/32'
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory)]
        [string]$Value
    )

    $pattern = '\A(?<address>[0-9A-Fa-f:.]+)(?:/(?<prefix>0|[1-9][0-9]{0,2}))?\z'
    $parsed = [regex]::Match($Value, $pattern)
    $address = $null
    if (-not $parsed.Success -or -not [System.Net.IPAddress]::TryParse($parsed.Groups['address'].Value, [ref]$address)) {
        throw 'An identity exclusion address is not a valid IPv4 or unscoped IPv6 literal.'
    }

    $canonical = $address.ToString()
    $bytes = $address.GetAddressBytes()
    $width = $bytes.Length * 8
    if ($width -eq 32 -and -not [string]::Equals($canonical, $parsed.Groups['address'].Value, [StringComparison]::Ordinal)) {
        throw 'An identity exclusion address is not a canonical dotted-decimal IPv4 literal.'
    }
    if ($address.IsIPv4MappedToIPv6) {
        throw 'Specify the canonical IPv4 address for an IPv4-mapped IPv6 literal.'
    }
    $prefix = if ($parsed.Groups['prefix'].Success) { [int]$parsed.Groups['prefix'].Value } else { $width }
    if ($prefix -gt $width) {
        throw 'An identity exclusion has a prefix outside the address family range.'
    }

    if ($width -eq 32) {
        $number = [long]$bytes[0] * 16777216 + [long]$bytes[1] * 65536 + [long]$bytes[2] * 256 + $bytes[3]
        $size = [long][math]::Pow(2, 32 - $prefix)
    } else {
        [Array]::Reverse($bytes)
        $unsignedBytes = [byte[]]::new($bytes.Length + 1)
        [Array]::Copy($bytes, $unsignedBytes, $bytes.Length)
        $number = [bigint]::new($unsignedBytes)
        $size = [bigint]::Pow(2, 128 - $prefix)
    }
    $start = $number - ($number % $size)
    [pscustomobject]@{
        Address = $canonical
        Width = $width
        Prefix = $prefix
        Start = $start
        End = $start + $size - 1
        Key = '{0}:{1}/{2}' -f $width, $start, $prefix
    }
}
