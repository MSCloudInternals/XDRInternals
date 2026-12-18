function New-XdrConfigurationAttackDisruptionIpExclusion {
    <#
    .SYNOPSIS
        Creates an IP exclusion for Microsoft Defender XDR automatic attack disruption.

    .DESCRIPTION
        Creates one named exclusion for up to 50 IPv4 or IPv6 hosts and CIDR networks.
        Returns the rule after verifying its newly assigned ID in a fresh read.

    .PARAMETER Name
        Name of the exclusion, up to 50 characters.

    .PARAMETER Address
        One or more IPv4 or IPv6 hosts or CIDR networks.

    .PARAMETER Notes
        Optional notes, up to 250 characters.

    .PARAMETER Confirm
        Prompts before changing IP exclusions in the active tenant.

    .PARAMETER WhatIf
        Shows the planned creation without connecting or sending any requests.

    .EXAMPLE
        New-XdrConfigurationAttackDisruptionIpExclusion -Name 'Example' -Address '192.0.2.10', '2001:db8::/64' -WhatIf

    .OUTPUTS
        System.Management.Automation.OrderedHashtable
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    [OutputType([System.Management.Automation.OrderedHashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrWhiteSpace()]
        [ValidateLength(1, 50)]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateCount(1, 50)]
        [string[]]$Address,

        [ValidateLength(0, 250)]
        [string]$Notes
    )

    $addresses = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $Address) {
        $parts = $entry -split '/', 2
        $ip = $null
        if ($entry -match '[\[\]%\s]' -or -not [ipaddress]::TryParse($parts[0], [ref]$ip) -or
            ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and $parts[0] -cne $ip.ToString())) {
            throw 'Specify a valid IPv4 or unscoped IPv6 host or CIDR network.'
        }
        $maxPrefixLength = $ip.GetAddressBytes().Length * 8
        if ($parts.Count -eq 2 -and ($parts[1] -cnotmatch '\A(?:0|[1-9][0-9]{0,2})\z' -or [int]$parts[1] -gt $maxPrefixLength)) {
            throw 'The prefix length is invalid for the address family.'
        }
        if (-not $addresses.Add($entry)) {
            throw 'Each address must be distinct.'
        }
    }

    if ($PSCmdlet.ShouldProcess("Defender XDR IP exclusion '$Name' ($($Address.Length) addresses)", 'Create')) {
        $rule = @{ name = $Name; identifiers = @($Address | ForEach-Object { @{ address = $_ } }) }
        if ($PSBoundParameters.ContainsKey('Notes')) { $rule.notes = $Notes }
        Invoke-XdrAttackDisruptionIpExclusionChange -Rule $rule -ErrorAction Stop
    }
}
