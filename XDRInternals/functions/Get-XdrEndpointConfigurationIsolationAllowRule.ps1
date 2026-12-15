function Get-XdrEndpointConfigurationIsolationAllowRule {
    <#
    .SYNOPSIS
        Retrieves Defender for Endpoint device isolation allow rules.

    .DESCRIPTION
        Gets the isolation allow rules for Windows or macOS from the Defender portal.
        Results are cached for 30 minutes per tenant and platform.

    .PARAMETER OsPlatform
        The platform whose rules to retrieve. Specify Windows or MacOs.

    .PARAMETER Force
        Bypasses the cached response for the selected tenant and platform.

    .EXAMPLE
        Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows

    .OUTPUTS
        Object[]
        Returns an array of rules, which can be empty.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param (
        [Parameter(Mandatory)]
        [ValidateSet('Windows', 'MacOs')]
        [string]$OsPlatform,

        [Parameter()]
        [switch]$Force
    )

    begin {
        Update-XdrConnectionSettings
    }

    process {
        $platform = if ($OsPlatform -eq 'Windows') { 'Windows' } else { 'MacOs' }
        $cacheKey = "GetXdrEndpointConfigurationIsolationAllowRule$platform"
        $currentCacheValue = Get-XdrCache -CacheKey $cacheKey -ErrorAction SilentlyContinue
        if (-not $Force -and $currentCacheValue.NotValidAfter -gt (Get-Date)) {
            return ,$currentCacheValue.Value
        } elseif ($Force) {
            Clear-XdrCache -CacheKey $cacheKey
        }

        try {
            $requestUri = "https://security.microsoft.com/apiproxy/mtp/customizationApi/?customizationType=IsolationAllowRules&osPlatform=$platform"
            $result = Invoke-RestMethod -Uri $requestUri -Method Get -ContentType 'application/json' -WebSession $script:session -Headers $script:headers -ErrorAction Stop
            if ($result -isnot [array]) {
                throw 'Invalid response. Expected an array of isolation allow rules.'
            }
            Set-XdrCache -CacheKey $cacheKey -Value $result -TTLMinutes 30
            return ,$result
        } catch {
            Write-Error "Failed to retrieve $platform isolation allow rules: $_"
        }
    }
}
