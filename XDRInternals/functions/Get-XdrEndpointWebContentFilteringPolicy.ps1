function Get-XdrEndpointWebContentFilteringPolicy {
    <#
    .SYNOPSIS
        Retrieves Defender for Endpoint web content filtering policies.

    .DESCRIPTION
        Gets web content filtering policies, including blocked and audited categories.
        Results are cached for 30 minutes.

    .PARAMETER Force
        Bypasses the cached response.

    .PARAMETER Name
        Matches PolicyName values using case-insensitive wildcard patterns after caching.
        Records matching multiple patterns are returned once in catalog order.

    .EXAMPLE
        Get-XdrEndpointWebContentFilteringPolicy -Name '*Security*', 'Admin?'

    .EXAMPLE
        Get-XdrEndpointWebContentFilteringPolicy -Force

    .OUTPUTS
        Object[]
        Returns the policies from the API.
    #>
    [CmdletBinding()]
    param (
        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    begin {
        Update-XdrConnectionSettings
    }

    process {
        $cacheKey = 'GetXdrEndpointWebContentFilteringPolicy'
        $currentCacheValue = Get-XdrCache -CacheKey $cacheKey -ErrorAction SilentlyContinue
        if (-not $Force -and $currentCacheValue.NotValidAfter -gt (Get-Date)) {
            if ($Name) { return Select-XdrByNamePattern -Records $currentCacheValue.Value -Name $Name -Property PolicyName }
            return $currentCacheValue.Value
        } elseif ($Force) {
            Clear-XdrCache -CacheKey $cacheKey
        }

        try {
            $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/userRequests/webcategory/policies"
            $result = Invoke-XdrPortalRequest -Uri $uri -Method Get -ContentType 'application/json' -WebSession $script:session -Headers $script:headers
            Set-XdrCache -CacheKey $cacheKey -Value $result -TTLMinutes 30
            if ($Name) { return Select-XdrByNamePattern -Records $result -Name $Name -Property PolicyName }
            return $result
        } catch {
            Write-Error "Failed to retrieve web content filtering policies: $_"
        }
    }
}