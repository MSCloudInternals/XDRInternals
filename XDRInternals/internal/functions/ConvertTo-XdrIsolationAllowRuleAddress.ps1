function ConvertTo-XdrIsolationAllowRuleAddress {
    <#
    .SYNOPSIS
        Converts remote address literals and CIDRs to isolation allow-rule entries.
    .DESCRIPTION
        Validates IPv4 and IPv6 addresses and emits wire entries in input order.
    .PARAMETER RemoteIpAddress
        Up to 20 IPv4 or IPv6 hosts or ranges, as an array or comma-separated string.
    .EXAMPLE
        ConvertTo-XdrIsolationAllowRuleAddress -RemoteIpAddress '192.0.2.4', '2001:db8::/64'
    .OUTPUTS
        System.Collections.Hashtable
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$RemoteIpAddress
    )

    $addresses = @($RemoteIpAddress -split ',')
    if ($addresses.Count -gt 20) {
        throw 'RemoteIpAddress accepts at most 20 addresses or CIDR ranges.'
    }

    foreach ($entry in $addresses) {
        $addressText, $prefixText = $entry.Trim() -split '/', 2
        $addressText = $addressText.Trim()
        $address = $null
        # IPAddress.TryParse also accepts bracketed IPv6 endpoints, even with ports.
        if ($addressText -cnotmatch '\A[0-9A-Fa-f:.]+\z' -or -not [System.Net.IPAddress]::TryParse($addressText, [ref]$address)) {
            throw "Invalid RemoteIpAddress '$entry'. Specify a bare IPv4 or IPv6 address."
        }
        $ipv4 = $address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork
        if ($ipv4 -and -not [string]::Equals($address.ToString(), $addressText, [StringComparison]::Ordinal)) {
            throw "Invalid RemoteIpAddress '$entry'. Use canonical dotted-decimal IPv4 notation."
        }
        $prefix = $null
        if ($null -ne $prefixText) {
            $prefixText = $prefixText.Trim()
            $maxPrefix = if ($ipv4) { 32 } else { 128 }
            $number = 0
            if ($prefixText -cnotmatch '\A[1-9][0-9]*\z' -or -not [int]::TryParse($prefixText, [ref]$number) -or $number -gt $maxPrefix) {
                throw "Invalid RemoteIpAddress '$entry'. Use a prefix between 1 and $maxPrefix. Defender's form serializes a zero prefix as a host."
            }
            $prefix = $number
        }
        @{
            address = $addressText
            ipVersion = if ($ipv4) { 4 } else { 6 }
            prefix = $prefix
        }
    }
}
