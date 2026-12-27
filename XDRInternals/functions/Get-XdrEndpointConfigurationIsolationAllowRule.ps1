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

    .PARAMETER Name
        Matches name against one or more case-insensitive wildcard patterns. Filters each platform payload and preserves empty groups.

    .EXAMPLE
        Get-XdrEndpointConfigurationIsolationAllowRule

    .EXAMPLE
        Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows

    .OUTPUTS
        System.Management.Automation.PSCustomObject
        Without OsPlatform, emits one group per platform with OsPlatform and Payload
        (the rules array). With OsPlatform, emits individual rules. A platform
        with no rules emits nothing when selected explicitly.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [ValidateSet('Windows', 'MacOs')]
        [string]$OsPlatform,

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    $explicit = $PSBoundParameters.ContainsKey('OsPlatform')
    if ($explicit) {
        $selected = if ($OsPlatform -eq 'Windows') { 'Windows' } else { 'MacOs' }
    } else {
        $selected = 'Windows', 'MacOs'
    }

    $connection = Initialize-XdrCollectionReadConnection
    $tenantId = $connection.TenantId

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
                $requestUri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/customizationApi/?customizationType=IsolationAllowRules&osPlatform=$platform"
                $result = Invoke-XdrPortalRequest -Uri $requestUri -Method Get -ContentType 'application/json' -WebSession $connection.Session -Headers $connection.Headers -ErrorAction Stop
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

        if ($Name) {
            $result = @(Select-XdrByNamePattern -Records $result -Name $Name -Property name)
        }
        if ($explicit) {
            return $result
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
