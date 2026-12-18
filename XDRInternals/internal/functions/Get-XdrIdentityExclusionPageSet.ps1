function Get-XdrIdentityExclusionPageSet {
    <#
    .SYNOPSIS
        Retrieves a complete counted identity exclusion collection.

    .DESCRIPTION
        Reads bounded OData pages and stops before returning results if a page is inconsistent.

    .PARAMETER Catalog
        Reads the detection catalog.

    .PARAMETER Scope
        The exact detection name or Global for entity reads.

    .PARAMETER ExclusionType
        The canonical entity type to read within the selected scope.

    .PARAMETER Connection
        The original connection for the read. Defaults to the active snapshot
        when called directly for mutation readback.

    .EXAMPLE
        Get-XdrIdentityExclusionPageSet -Catalog
    #>
    [OutputType([object[]])]
    [CmdletBinding(DefaultParameterSetName = 'Entities')]
    param (
        [Parameter(Mandatory, ParameterSetName = 'Catalog')]
        [switch]$Catalog,

        [Parameter(Mandatory, ParameterSetName = 'Entities')]
        [ValidatePattern('(?-i)\A[A-Za-z][A-Za-z0-9_]{0,127}\z')]
        [string]$Scope,

        [Parameter(Mandatory, ParameterSetName = 'Entities')]
        [ValidateSet('User', 'Computer', 'DomainName', 'Subnet', IgnoreCase = $false)]
        [string]$ExclusionType,

        [Parameter()]
        [pscustomobject]$Connection
    )

    if ($null -eq $Connection) { $Connection = Get-XdrPortalConnectionSnapshot }

    $base = 'https://security.microsoft.com/apiproxy/aatp/odata'
    $pageSize = 20
    if ($Catalog) {
        $path = "$base/SecurityAlertExclusionDatas/"
    } else {
        $path = "$base/ExclusionEntityDatas/$([uri]::EscapeDataString($Scope))"
        $filter = [uri]::EscapeDataString("ExclusionType eq '$ExclusionType'")
    }

    $allItems = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $total = $null
    do {
        $query = '$count=true&$top={0}&$skip={1}' -f $pageSize, $allItems.Count
        if (-not $Catalog) {
            $query += '&$filter={0}' -f $filter
        }
        $requestUri = '{0}?{1}' -f $path, $query
        Assert-XdrPortalConnection -Connection $Connection
        $page = Invoke-RestMethod -Uri $requestUri -Method Get -ContentType 'application/json' -WebSession $Connection.Session -Headers $Connection.Headers -ErrorAction Stop
        Assert-XdrPortalConnection -Connection $Connection

        if ($page -isnot [System.Management.Automation.PSCustomObject]) {
            throw 'Invalid identity exclusion page. Expected an OData object.'
        }
        $pageFields = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $pageFields.UnionWith([string[]]$page.PSObject.Properties.Name)
        if (-not $pageFields.Contains('value') -or -not $pageFields.Contains('@odata.count') -or
            -not $pageFields.IsSubsetOf([string[]]@('@odata.context', '@odata.count', '@odata.nextLink', 'value')) -or
            $page.value -isnot [array] -or
            ($page.'@odata.count' -isnot [int] -and $page.'@odata.count' -isnot [long]) -or
            $page.'@odata.count' -lt 0 -or $page.'@odata.count' -gt $script:XdrIdentityExclusionReadLimit -or
            $null -ne $page.'@odata.nextLink') {
            throw 'Invalid identity exclusion page. Expected a bounded counted OData collection with an array value.'
        }

        if ($null -eq $total) {
            $total = [int]$page.'@odata.count'
        }
        $remaining = $total - $allItems.Count
        $returned = $page.value.Length
        if ($page.'@odata.count' -ne $total -or $returned -gt [Math]::Min($pageSize, $remaining) -or
            ($returned -eq 0 -and $remaining -gt 0)) {
            throw 'Incomplete or changing identity exclusion collection. Refresh and retry the read.'
        }

        foreach ($item in $page.value) {
            if ($item -isnot [System.Management.Automation.PSCustomObject]) {
                throw 'Invalid identity exclusion collection item.'
            }
            if ($Catalog) {
                $key = $item.SecurityAlertTypeName
                if ($key -isnot [string] -or $key -cnotmatch '\A[A-Za-z][A-Za-z0-9_]{0,127}\z' -or
                    [string]::Equals($key, 'Global', [StringComparison]::OrdinalIgnoreCase) -or
                    $item.ExclusionTypes -isnot [string] -or
                    $item.ExclusionTypes -cnotmatch '\A(?:None|(?:User|Computer|DomainName|Subnet)(?:, ?(?:User|Computer|DomainName|Subnet))*)\z') {
                    throw 'Invalid identity exclusion detection metadata.'
                }
                $types = $item.ExclusionTypes -split ', ?'
                $distinctTypes = [System.Collections.Generic.HashSet[string]]::new([string[]]$types, [StringComparer]::Ordinal)
                if ($distinctTypes.Count -ne $types.Count) {
                    throw 'Invalid identity exclusion detection metadata. Duplicate entity types.'
                }
            } else {
                $key = $item.Id
                if ($key -isnot [string] -or [string]::IsNullOrWhiteSpace($key) -or $item.ExclusionType -isnot [string] -or
                    -not [string]::Equals($item.ExclusionType, $ExclusionType, [StringComparison]::Ordinal)) {
                    throw 'Invalid or mismatched identity exclusion entity.'
                }
            }
            if (-not $seen.Add($key)) {
                throw 'Identity exclusion pages repeated an item. Refresh and retry the read.'
            }
            $allItems.Add($item)
        }
    } while ($allItems.Count -lt $total)

    return ,$allItems.ToArray()
}
