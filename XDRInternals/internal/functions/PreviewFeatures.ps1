function Get-XdrPreviewFeatureSummary {
    param([switch]$Force, $Connection)

    Invoke-XdrPortalRead -Connection $Connection -CacheKey GetXdrConfigurationPreviewFeatures -TTLMinutes 30 -Force:$Force `
        -PinAuthentication -EvictOnForce -AllowLegacyRouting -SingleObject -Fetch {
        param($connection)

        # Publish the ordered summary only after all four reads use the same connection.
        $paths = [ordered]@{
            'XDR+MDI' = '/apiproxy/mtp/settings/GetPreviewExperienceSetting?context=MtpContext'
            MDE       = '/apiproxy/mtp/settings/GetPreviewExperienceSetting?context=MdatpContext'
            MDA       = '/apiproxy/mcas/cas/api/v1/preview_features/get/'
            MDC       = '/apiproxy/mdc/management/optin'
        }
        $result = [ordered]@{}
        foreach ($service in $paths.Keys) {
            Write-Verbose "Retrieving preview feature settings for $service"
            $uri = $connection.BaseUrl + $paths[$service]
            try {
                $response = Invoke-XdrBoundPortalRead -Connection $connection -Uri $uri
            } catch {
                # Only the MDE request shares its resource with the raw endpoint getter.
                if ($service -eq 'MDE' -and (Get-XdrPortalDenialStatus $_) -eq 403) {
                    Assert-XdrPortalConnection $connection -ForCleanup
                    Clear-XdrCache -CacheKey GetXdrEndpointConfigurationPreviewFeature -TenantId $connection.CacheTenantId `
                        -ExactTenant -Revoke -Verbose:$false
                }
                throw
            }
            $property = if ($service -eq 'MDA') { 'previewFeaturesEnabled' } else { 'IsOptIn' }
            $value = $response.$property
            $result[$service] = if ($value -eq $true) { 'Enabled' } elseif ($value -eq $false) { 'Disabled' } else { 'Unknown' }
        }
        return $result
    }
}

function New-XdrMdePreviewFeatureRequest {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds request data only. The public setters confirm the change.')]
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][bool]$Enabled)

    @{
        Path = '/apiproxy/mtp/settings/SavePreviewExperienceSetting?context=MdatpContext'
        Method = 'POST'
        Body = @{ IsOptIn = $Enabled } | ConvertTo-Json
        InvalidateCacheKeys = @('GetXdrConfigurationPreviewFeatures', 'GetXdrEndpointConfigurationPreviewFeature')
    }
}
