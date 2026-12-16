function Get-XdrEndpointConfigurationAutomatedInvestigation {
    <#
    .SYNOPSIS
        Retrieves advanced automated investigation settings for Defender for Endpoint.

    .DESCRIPTION
        Gets the advanced automated investigation settings, including cloud upload,
        memory content upload, and file extension settings. Results are cached for 30 minutes.

    .PARAMETER Force
        Bypasses the cache and retrieves the current settings.

    .EXAMPLE
        Get-XdrEndpointConfigurationAutomatedInvestigation -Force

    .OUTPUTS
        Object
        Returns the API response with the advanced settings in its data property.
    #>
    [CmdletBinding()]
    param (
        [Parameter()]
        [switch]$Force
    )

    begin {
        Update-XdrConnectionSettings
    }

    process {
        $cacheKey = 'GetXdrEndpointConfigurationAutomatedInvestigation'
        if ($Force) {
            Clear-XdrCache -CacheKey $cacheKey
        } else {
            $currentCacheValue = Get-XdrCache -CacheKey $cacheKey -ErrorAction SilentlyContinue
            if ($currentCacheValue.NotValidAfter -gt (Get-Date)) {
                return $currentCacheValue.Value
            }
        }

        $uri = 'https://security.microsoft.com/apiproxy/mtp/autoIr/ui/admin/advanced'
        $previousRedirectLimit = $script:session.MaximumRedirection
        try {
            $result = Invoke-RestMethod -Uri $uri -Method Get -ContentType 'application/json' -WebSession $script:session -Headers $script:headers -MaximumRedirection 0 -ErrorAction Stop
            if ($result -isnot [System.Management.Automation.PSCustomObject] -or $result.data -isnot [System.Management.Automation.PSCustomObject]) {
                throw 'Invalid response. Expected an advanced settings data object.'
            }
            Set-XdrCache -CacheKey $cacheKey -Value $result -TTLMinutes 30
            return $result
        } catch {
            Write-Error "Failed to retrieve automated investigation advanced settings: $_"
        } finally {
            if ($null -ne $script:session) {
                $script:session.MaximumRedirection = $previousRedirectLimit
            }
        }
    }
}
