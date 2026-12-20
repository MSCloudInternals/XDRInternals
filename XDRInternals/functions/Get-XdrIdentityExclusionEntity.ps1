function Get-XdrIdentityExclusionEntity {
    <#
    .SYNOPSIS
        Lists users or computers available to the Defender for Identity exclusion picker.

    .DESCRIPTION
        Returns the records offered by the native exclusion picker, including its
        Id for Add-XdrIdentityGlobalExclusion and Add-XdrIdentityDetectionExclusion.
        The command verifies the complete list and raises an error if the result exceeds
        4,000 rows. Use Search to narrow larger results. Unresolved entries remain
        visible with IsFullyResolved set to false. Select a resolved GUID for Add
        or Remove.

    .PARAMETER ExclusionType
        Select User or Computer.

    .PARAMETER Search
        Optional search text passed to the native picker.

    .EXAMPLE
        Get-XdrIdentityExclusionEntity -ExclusionType User -Search 'example'

    .EXAMPLE
        Get-XdrIdentityExclusionEntity -ExclusionType User | Select-Object -First 5

    .OUTPUTS
        System.Management.Automation.PSCustomObject
        Emits one picker record at a time. An empty result emits nothing.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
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
    $keys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $pageSize = 20
    $total = $null
    do {
        Assert-XdrPortalConnection -Connection $connection
        $uri = 'https://security.microsoft.com/apiproxy/aatp/odata/SearchSecurityPrincipals?$count=true&$top={0}&$skip={1}' -f $pageSize, $items.Count
        $response = Invoke-XdrPortalRequest -Uri $uri -Method Post -Body $body -WebSession $connection.Session -Headers $connection.Headers -TimeoutSeconds 30 -ErrorAction Stop
        Assert-XdrPortalConnection -Connection $connection
        Assert-XdrIdentityExclusionPage -Page $response
        if ($null -eq $total) { $total = $response.'@odata.count' }
        $remaining = $total - $items.Count
        if ($response.'@odata.count' -ne $total -or $response.value.Length -gt [Math]::Min($remaining, $pageSize) -or
            ($response.value.Length -eq 0 -and $remaining -gt 0)) {
            throw 'The identity exclusion picker collection is incomplete or changed during retrieval.'
        }
        foreach ($row in $response.value) {
            if ($row -isnot [pscustomobject] -or $row.Id -isnot [string] -or
                [string]::IsNullOrWhiteSpace($row.Id) -or $row.Id -match '[\u0000-\u001f\u007f]' -or
                $row.IsFullyResolved -isnot [bool] -or $row.Type -isnot [string] -or
                -not [string]::Equals($row.Type, $type, [StringComparison]::Ordinal)) {
                throw 'The identity exclusion picker returned an invalid entity.'
            }
            $id = [guid]::Empty
            $isGuid = [guid]::TryParse($row.Id, [ref]$id)
            if (($row.IsFullyResolved -and -not $isGuid) -or
                ($isGuid -and ($id -eq [guid]::Empty -or
                        -not [string]::Equals($row.Id, $id.ToString('D'), [StringComparison]::OrdinalIgnoreCase))) -or
                -not $keys.Add($row.Id)) {
                throw 'The identity exclusion picker returned an invalid or duplicate entity ID.'
            }
            $items.Add($row)
        }
    } while ($items.Count -lt $total)

    foreach ($item in $items) {
        [pscustomobject]$item
    }
}
