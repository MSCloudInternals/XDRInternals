function Get-XdrEndpointFeatureConfiguration {
    <#
    .SYNOPSIS
        Reads current Endpoint feature settings directly from Defender.

    .DESCRIPTION
        Reads Advanced Features or Live Response settings without updating the module cache.

    .PARAMETER Area
        The group of Endpoint settings to retrieve.

    .EXAMPLE
        Get-XdrEndpointFeatureConfiguration -Area AdvancedFeatures
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [ValidateSet('AdvancedFeatures', 'LiveResponse')]
        [string]$Area
    )

    $uri = switch ($Area) {
        'AdvancedFeatures' { '/apiproxy/mtp/settings/GetAdvancedFeaturesSetting' }
        'LiveResponse' { '/apiproxy/mtp/liveResponseApi/get_properties?useV2Api=true&useV3Api=true' }
    }
    Invoke-XdrPortalRequest -Uri "$(Get-XdrPortalBaseUrl)$uri" -Method Get -ContentType 'application/json' -WebSession $script:session -Headers $script:headers -ErrorAction Stop
}
