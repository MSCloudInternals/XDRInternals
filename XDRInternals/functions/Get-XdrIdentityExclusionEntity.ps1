function Get-XdrIdentityExclusionEntity {
    <#
    .SYNOPSIS
        Lists users or computers available to the Defender for Identity exclusion picker.

    .DESCRIPTION
        Returns the records offered by the native exclusion picker, including its
        Id for Add-XdrIdentityGlobalExclusion and Add-XdrIdentityDetectionExclusion.
        The command verifies the complete list and raises an error if the result exceeds
        4,000 rows. Use Search to narrow larger results.

    .PARAMETER ExclusionType
        Select User or Computer.

    .PARAMETER Search
        Optional search text passed to the native picker.

    .EXAMPLE
        Get-XdrIdentityExclusionEntity -ExclusionType User -Search 'example'

    .OUTPUTS
        Object[]
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param (
        [Parameter(Mandatory)]
        [ValidateSet('User', 'Computer')]
        [string]$ExclusionType,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Search
    )

    $type = Resolve-XdrIdentityExclusionType -ExclusionType $ExclusionType
    $query = @{ SearchType = $type }
    if ($PSBoundParameters.ContainsKey('Search')) { $query.Filter = $Search }
    $body = ConvertTo-Json -InputObject $query -Compress

    $connection = Initialize-XdrCollectionReadConnection
    $items = [System.Collections.Generic.List[object]]::new()
    $keys = [System.Collections.Generic.HashSet[guid]]::new()
    $pageSize = 20
    $total = $null
    do {
        Assert-XdrPortalConnection -Connection $connection
        $uri = 'https://security.microsoft.com/apiproxy/aatp/odata/SearchSecurityPrincipals?$count=true&$top={0}&$skip={1}' -f $pageSize, $items.Count
        $response = Invoke-XdrPortalWriteRequest -Uri $uri -Method Post -Body $body -WebSession $connection.Session -Headers $connection.Headers -TimeoutSeconds 30 -ErrorAction Stop
        Assert-XdrPortalConnection -Connection $connection
        if ($response -isnot [pscustomobject] -or $response.value -isnot [array] -or
            ($response.'@odata.count' -isnot [int] -and $response.'@odata.count' -isnot [long]) -or
            $response.'@odata.count' -lt 0 -or $response.'@odata.count' -gt $script:XdrIdentityExclusionReadLimit -or
            $null -ne $response.'@odata.nextLink') {
            throw 'The identity exclusion picker returned an invalid or oversized collection. Narrow the search and retry.'
        }
        if ($null -eq $total) { $total = $response.'@odata.count' }
        $remaining = $total - $items.Count
        if ($response.'@odata.count' -ne $total -or $response.value.Length -gt [Math]::Min($remaining, $pageSize) -or
            ($response.value.Length -eq 0 -and $remaining -gt 0)) {
            throw 'The identity exclusion picker collection is incomplete or changed during retrieval.'
        }
        foreach ($row in $response.value) {
            $id = [guid]::Empty
            if ($row -isnot [pscustomobject] -or $row.Id -isnot [string] -or
                -not [guid]::TryParseExact($row.Id, 'D', [ref]$id) -or $id -eq [guid]::Empty -or
                -not [string]::Equals($row.Id, $id.ToString('D'), [StringComparison]::OrdinalIgnoreCase) -or
                $row.Type -isnot [string] -or -not [string]::Equals($row.Type, $type, [StringComparison]::Ordinal) -or
                -not $keys.Add($id)) {
                throw 'The identity exclusion picker returned an invalid or duplicate entity.'
            }
            $items.Add($row)
        }
    } while ($items.Count -lt $total)

    return ,$items.ToArray()
}
