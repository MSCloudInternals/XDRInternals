function Select-XdrByNamePattern {
    <#
    .SYNOPSIS
        Selects catalog records matching any friendly name pattern in catalog order.
    .PARAMETER Records
        Catalog records to filter after caching.
    .PARAMETER Name
        Case-insensitive PowerShell wildcard patterns.
    .PARAMETER Property
        Portal field containing the friendly name.
    .EXAMPLE
        Select-XdrByNamePattern -Records $roles -Name 'Security*' -Property displayName
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [object[]]$Records,
        [string[]]$Name,
        [string]$Property = 'name'
    )

    foreach ($record in $Records) {
        $value = $record.$Property
        if ($null -eq $value) { continue }
        foreach ($pattern in $Name) {
            if ($value -like $pattern) {
                $record
                break
            }
        }
    }
}
