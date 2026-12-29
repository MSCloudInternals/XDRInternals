function Get-XdrConfigurationAlertServiceSetting {
    <#
    .SYNOPSIS
        Retrieves alert service settings from Microsoft Defender XDR.

    .DESCRIPTION
        Gets the alert service settings for various workloads from the Microsoft Defender XDR portal,
        showing which services have alerts disabled and the reasons for disablement.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Get-XdrConfigurationAlertServiceSetting
        Retrieves the alert service settings using cached data if available.

    .EXAMPLE
        Get-XdrConfigurationAlertServiceSetting -Force
        Forces a fresh retrieval of the alert service settings, bypassing the cache.

    .OUTPUTS
        Object[]
        Returns the alert service settings for each workload with translated names and normalized reasons.
    #>
    [OutputType([object[]])]
    [CmdletBinding()]
    param (
        [Parameter()]
        [switch]$Force
    )

    Invoke-XdrPortalRead -Path '/apiproxy/mtp/alertsApiService/workloads/disabled?includeDetails=true' -AllowLegacyRouting `
        -CacheKey XdrAlertServiceSettings -TTLMinutes 30 -Force:$Force -EvictOnForce `
        -ErrorContext 'Failed to retrieve alert service settings' -ErrorWriter $PSCmdlet -Transform {
            param($response)
            $settings = foreach ($property in $response.PSObject.Properties) {
                $workload = $property.Value
                $service = switch ($property.Name) {
                    'Aad' { 'EntraID' }
                    'Mdc' { 'DefenderForCloud' }
                    default { $property.Name }
                }

                $reasons = $workload.reasons
                $alertSetting = if ($property.Name -eq 'Mdc' -and ($null -eq $reasons -or $reasons.Count -eq 0)) {
                    'MonitorAllAlerts'
                } elseif ($reasons -and $reasons.Count -eq 1) {
                    $reasons[0]
                } elseif ($reasons -and $reasons.Count -gt 1) {
                    $reasons -join ', '
                }

                [PSCustomObject]@{
                    Service         = $service
                    AlertSetting    = $alertSetting
                    Feedback        = $workload.feedback
                    DisabledTime    = $workload.disabledTime
                    DisablementType = $workload.disablementType
                }
            }
            return ,@($settings)
        }
}
