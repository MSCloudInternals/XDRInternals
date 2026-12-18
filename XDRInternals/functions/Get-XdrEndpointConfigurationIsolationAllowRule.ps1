function Get-XdrEndpointConfigurationIsolationAllowRule {
    <#
    .SYNOPSIS
        Retrieves Defender for Endpoint device isolation allow rules.

    .DESCRIPTION
        Gets isolation allow rules for Windows and macOS, in that order, when OsPlatform
        is omitted. Both platform reads must succeed before any groups are returned.
        Results are cached for 30 minutes per tenant and platform.

    .PARAMETER OsPlatform
        The platform whose rules to retrieve. Specify Windows or MacOs.

    .PARAMETER Force
        Bypasses the cached response for the selected tenant and platform.

    .EXAMPLE
        Get-XdrEndpointConfigurationIsolationAllowRule

    .EXAMPLE
        Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows

    .OUTPUTS
        Object
        Without OsPlatform, emits one group per platform with OsPlatform and Payload
        (the rules array). With OsPlatform, returns the rules array as a single
        pipeline object. The array can be empty in either mode.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject], [object[]])]
    param (
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [ValidateSet('Windows', 'MacOs')]
        [string]$OsPlatform,

        [Parameter()]
        [switch]$Force
    )

    $explicit = $PSBoundParameters.ContainsKey('OsPlatform')
    if ($explicit) {
        $selected = if ($OsPlatform -eq 'Windows') { 'Windows' } else { 'MacOs' }
    } else {
        $selected = 'Windows', 'MacOs'
    }

    Update-XdrConnectionSettings
    $connection = Get-XdrPortalConnectionSnapshot
    $tenantId = $connection.TenantId
    if ($null -eq $connection.Session -or [string]::IsNullOrWhiteSpace($tenantId) -or $tenantId -ne $connection.TenantHeader) {
        throw 'An active Defender portal connection with matching tenant headers is required.'
    }

    $groups = [System.Collections.Generic.List[object]]::new()
    foreach ($platform in $selected) {
        Assert-XdrPortalConnection -Connection $connection
        $cacheKey = "GetXdrEndpointConfigurationIsolationAllowRule$platform"
        $cached = $null
        if ($Force) {
            Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
        } else {
            $cached = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
        }

        if ($cached.NotValidAfter -gt (Get-Date)) {
            $result = $cached.Value
        } else {
            try {
                $requestUri = "https://security.microsoft.com/apiproxy/mtp/customizationApi/?customizationType=IsolationAllowRules&osPlatform=$platform"
                $result = Invoke-RestMethod -Uri $requestUri -Method Get -ContentType 'application/json' -WebSession $connection.Session -Headers $connection.Headers -ErrorAction Stop
                if ($result -isnot [array]) {
                    throw 'Invalid response. Expected an array of isolation allow rules.'
                }
                Assert-XdrPortalConnection -Connection $connection
                Set-XdrCache -CacheKey $cacheKey -Value $result -TTLMinutes 30 -TenantId $tenantId
            } catch {
                $message = "Failed to retrieve $platform isolation allow rules: $_"
                if (-not $explicit) {
                    throw $message
                }
                Write-Error $message
                return
            }
        }

        if ($explicit) {
            return ,$result
        }
        $groups.Add([pscustomobject]@{
            OsPlatform = $platform
            Payload = $result
        })
    }

    Assert-XdrPortalConnection -Connection $connection
    foreach ($group in $groups) {
        $group
    }
}
