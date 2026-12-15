function Test-XdrReportRequestBody {
    <#
    .SYNOPSIS
        Tests whether a supplied request body matches a cataloged report read.

    .DESCRIPTION
        Preserves exact keys and fixed discriminator values. Supports typed date, page,
        and documented watermark overrides in the positions reserved by the template.

    .PARAMETER Template
        Catalog body template or a nested template value.

    .PARAMETER Value
        Caller-supplied body or nested value.

    .PARAMETER Field
        Name of the template field being compared.

    .EXAMPLE
        Test-XdrReportRequestBody -Template $definition.Body -Value $Body
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [AllowNull()]$Template,
        [AllowNull()]$Value,
        [string]$Field
    )

    if ($Template -is [System.Collections.IDictionary]) {
        if ($Value -isnot [System.Collections.IDictionary] -or $Value.psbase.Count -ne $Template.psbase.Count) { return $false }
        $keys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($key in $Value.psbase.Keys) {
            if ($key -isnot [string] -or -not $keys.Add($key)) { return $false }
        }
        foreach ($key in $Template.psbase.Keys) {
            if (-not $keys.Contains($key) -or -not (Test-XdrReportRequestBody -Template $Template[$key] -Value $Value[$key] -Field $key)) { return $false }
        }
        return $true
    }
    if ($Template -is [array]) {
        if ($Value -isnot [array] -or $Value.Length -ne $Template.Length) { return $false }
        if ($Field -cin @('metricsProperties', 'dimensionsFilters', 'aggregatedColumns')) {
            $identityKey = if ($Field -ceq 'metricsProperties') { 'metricId' } else { 'id' }
            foreach ($entry in $Template) {
                $entries = @($Value | Where-Object {
                    $_ -is [System.Collections.IDictionary] -and $_[$identityKey] -is [string] -and
                        [string]::Equals($entry[$identityKey], $_[$identityKey], [StringComparison]::Ordinal)
                })
                if ($entries.Count -ne 1 -or -not (Test-XdrReportRequestBody -Template $entry -Value $entries[0] -Field $Field)) { return $false }
            }
        } else {
            for ($i = 0; $i -lt $Template.Length; $i++) {
                if (-not (Test-XdrReportRequestBody -Template $Template[$i] -Value $Value[$i] -Field $Field)) { return $false }
            }
        }
        return $true
    }
    if ($Field -ceq 'WaterMark') {
        return $null -eq $Value -or ($Value -is [string] -and $Value.Length -le 4096 -and $Value -notmatch '[\p{Cc}]')
    }
    if (($Template -is [string] -and $Template -ceq '{Top}') -or
        ($Field -cin @('skip', 'limit', 'PageSize') -and $Template -is [int])) {
        return ($Value -is [int] -or $Value -is [long]) -and $Value -ge 0 -and $Value -le 10000 -and ($Field -ceq 'skip' -or $Value -gt 0)
    }
    if ($Template -is [string] -and $Template -cmatch '^\{(?:FromDate|ToDate)\}$') {
        if ($Value -is [datetimeoffset] -or $Value -is [datetime]) { return $true }
        $parsed = [datetimeoffset]::MinValue
        return ($Value -is [string]) -and $Value -cmatch '\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})\z' -and
            [datetimeoffset]::TryParse($Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)
    }
    if ($Field -ceq 'Url' -and $Template -ceq 'https://www.microsoft.com') {
        $address = $null
        return ($Value -is [string]) -and $Value.Length -le 2048 -and
            [uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$address) -and $address.Scheme -in @('https', 'http') -and -not $address.UserInfo
    }
    if ($null -eq $Template) { return $null -eq $Value }
    if ($Template -is [string]) { return $Value -is [string] -and [string]::Equals($Template, $Value, [StringComparison]::Ordinal) }
    if ($Template -is [int] -or $Template -is [long]) {
        return ($Value -is [int] -or $Value -is [long]) -and $Template -eq $Value
    }
    return ($Value -is [bool]) -and ($Template -is [bool]) -and $Template -eq $Value
}
