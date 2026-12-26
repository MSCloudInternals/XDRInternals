function Get-XdrIdentityWorkspaceHealthAlert {
    <#
    .SYNOPSIS
        Retrieves Microsoft Defender for Identity workspace health alerts.

    .DESCRIPTION
        Returns one record per item across all OData pages. Complete results
        are cached for five minutes per tenant.

    .PARAMETER Force
        Clears the tenant's cached results and requests fresh data.

    .EXAMPLE
        Get-XdrIdentityWorkspaceHealthAlert

    .EXAMPLE
        Get-XdrIdentityWorkspaceHealthAlert -Force

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter()]
        [switch]$Force
    )

    $connection = Initialize-XdrCollectionReadConnection
    $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/aatp/odata/workspaceMonitoringAlerts?`$count=true"
    Get-XdrIdentityHealthCollection -Connection $connection -Uri $uri -CacheKey 'XdrIdentityWorkspaceHealthAlert' -Force:$Force
}
