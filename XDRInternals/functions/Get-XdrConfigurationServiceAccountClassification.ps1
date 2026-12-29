function Get-XdrConfigurationServiceAccountClassification {
    <#
    .SYNOPSIS
        Retrieves service account classification rules from Microsoft Defender XDR.

    .DESCRIPTION
        Gets the service account classification rules from the Microsoft Defender XDR portal,
        including rules for identifying and classifying service accounts.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Get-XdrConfigurationServiceAccountClassification
        Retrieves the service account classification rules using cached data if available.

    .EXAMPLE
        Get-XdrConfigurationServiceAccountClassification -Force
        Forces a fresh retrieval of the service account classification rules, bypassing the cache.

    .OUTPUTS
        Object
        Returns the service account classification rules configuration.
    #>
    [CmdletBinding()]
    param (
        [Parameter()]
        [switch]$Force
    )

    Invoke-XdrPortalRead -Path '/apiproxy/radius/api/radius/serviceaccounts/classificationrule/getall' -AllowLegacyRouting `
        -CacheKey XdrConfigurationServiceAccountClassification -TTLMinutes 30 -Force:$Force -EvictOnForce -PreserveEmptyOutput `
        -ErrorContext 'Failed to retrieve service account classification rules' -ErrorWriter $PSCmdlet
}
