function Assert-XdrIdentityExclusionPage {
    <#
    .SYNOPSIS
        Validates a counted Defender for Identity exclusion page.

    .DESCRIPTION
        Requires the native bounded OData envelope and rejects unsupported
        continuation and error response properties.

    .PARAMETER Page
        The JSON-deserialized response from the native endpoint.

    .EXAMPLE
        Assert-XdrIdentityExclusionPage -Page $response
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param (
        [Parameter(Mandatory)]
        [AllowNull()]
        $Page
    )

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
}
