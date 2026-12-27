function Get-XdrConfigurationIncidentNotification {
    <#
    .SYNOPSIS
        Retrieves incident email notification rules from Microsoft Defender XDR.

    .DESCRIPTION
        Reads incident notification settings from the Defender portal and caches results per tenant
        for 30 minutes.

    .PARAMETER Force
        Bypasses the cache and retrieves fresh data from the portal.

    .PARAMETER Name
        Matches Name values using case-insensitive wildcard patterns after caching.
        Records matching multiple patterns are returned once in catalog order.

    .EXAMPLE
        Get-XdrConfigurationIncidentNotification -Name '*Security*', 'Admin?'

    .EXAMPLE
        Get-XdrConfigurationIncidentNotification

    .EXAMPLE
        Get-XdrConfigurationIncidentNotification -Force

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection
    }

    process {
        $cacheKey = "XdrIncidentNotification"
        $tenantId = $connection.TenantId
        $cached = $null
        if ($Force) {
            Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
        } else {
            $cached = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
        }

        if ($cached.NotValidAfter -gt (Get-Date)) {
            Assert-XdrPortalConnection -Connection $connection
            $response = $cached.Value
        } else {
            $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/papin/api/cloud/public/internal/IncidentNotificationSettingsV2"
            $raw = Invoke-XdrPortalRequest -Uri $uri -Method Get -ContentType 'application/json' -RawResponse -WebSession $connection.Session -Headers $connection.Headers.Clone() -ErrorAction Stop
            Assert-XdrPortalConnection -Connection $connection

            # Nest the bare array to preserve empty and singleton arrays on Windows PowerShell.
            $response = (ConvertFrom-Json -InputObject ('{"settings":' + $raw.Content + '}') -ErrorAction Stop).settings
            if ($response -isnot [System.Collections.IList]) { throw 'Expected a notification settings array.' }
            foreach ($setting in $response) {
                if ($setting -isnot [pscustomobject]) { throw 'Invalid incident notification setting.' }
            }
            Set-XdrCache -CacheKey $cacheKey -Value $response -TTLMinutes 30 -TenantId $tenantId
        }
        if ($Name) { return Select-XdrByNamePattern -Records $response -Name $Name -Property Name }
        return $response
    }
}
