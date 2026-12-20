function ConvertTo-XdrIdentityExclusionFingerprint {
    <#
    .SYNOPSIS
        Serializes an identity exclusion row in a stable order.

    .DESCRIPTION
        Orders the row's fields ordinally so service property order does not
        affect verification of unchanged rows.

    .PARAMETER InputObject
        A validated identity exclusion row.

    .EXAMPLE
        ConvertTo-XdrIdentityExclusionFingerprint -InputObject $row
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [pscustomobject]$InputObject
    )

    [string[]]$fieldNames = @($InputObject.PSObject.Properties.Name)
    [Array]::Sort($fieldNames, [StringComparer]::Ordinal)
    $stableFields = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
    foreach ($field in $fieldNames) {
        $stableFields.Add($field, $InputObject.PSObject.Properties[$field].Value)
    }
    ConvertTo-Json -InputObject $stableFields -Depth 32 -Compress -WarningAction Stop
}
