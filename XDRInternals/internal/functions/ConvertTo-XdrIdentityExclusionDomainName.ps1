function ConvertTo-XdrIdentityExclusionDomainName {
    <#
    .SYNOPSIS
        Converts Defender for Identity domain selections to canonical DNS names.

    .DESCRIPTION
        Converts internationalized labels to their ASCII wire form and rejects
        duplicates, wildcards and inputs that are not fully qualified domains.

    .PARAMETER DomainName
        The explicit DNS names to validate and normalize.

    .EXAMPLE
        ConvertTo-XdrIdentityExclusionDomainName -DomainName 'example.com'
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$DomainName
    )

    $idn = [System.Globalization.IdnMapping]::new()
    $idn.UseStd3AsciiRules = $true
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $names = foreach ($value in $DomainName) {
        try {
            $ascii = $idn.GetAscii($value)
        } catch {
            throw 'Specify valid fully qualified DNS domain names.'
        }
        $ip = $null
        if ($ascii.Length -gt 253 -or
            $ascii -cnotmatch '\A(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\z' -or
            [System.Net.IPAddress]::TryParse($ascii, [ref]$ip)) {
            throw 'Specify valid fully qualified DNS domain names.'
        }
        if (-not $seen.Add($ascii)) { throw 'Specify distinct domain names.' }
        $ascii
    }
    return ,([string[]]$names)
}
