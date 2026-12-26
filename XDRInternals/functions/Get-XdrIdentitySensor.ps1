function Get-XdrIdentitySensor {
    <#
    .SYNOPSIS
        Retrieves Microsoft Defender for Identity sensors.

    .DESCRIPTION
        Returns one record per item across all OData pages. Complete results
        are cached for five minutes per tenant.

    .PARAMETER Name
        Matches Name against one or more case-insensitive wildcard patterns after caching.

    .PARAMETER Force
        Clears the tenant's cached results and requests fresh data.

    .EXAMPLE
        Get-XdrIdentitySensor -Name 'DC??'

    .EXAMPLE
        Get-XdrIdentitySensor

    .EXAMPLE
        Get-XdrIdentitySensor -Force

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    $connection = Initialize-XdrCollectionReadConnection
    $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/aatp/odata/sensors?`$count=true"
    $parameters = @{ Connection = $connection; Uri = $uri; CacheKey = 'XdrIdentitySensor'; Force = $Force }
    if ($Name) {
        $records = @(Get-XdrIdentityHealthCollection @parameters)
        return Select-XdrByNamePattern -Records $records -Name $Name -Property Name
    }
    Get-XdrIdentityHealthCollection @parameters
}
