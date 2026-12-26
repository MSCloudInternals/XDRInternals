function Get-XdrXspmConnector {
    <#
    .SYNOPSIS
        Retrieves the Defender unified connector catalog.

    .DESCRIPTION
        Returns individual connector definitions from the unified connectors API.

    .PARAMETER Force
        Bypasses the 30-minute tenant cache and refreshes the result.

    .EXAMPLE
        Get-XdrXspmConnector

    .OUTPUTS
        System.Management.Automation.PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [switch]$Force
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection
    }

    process {
        Assert-XdrPortalConnection -Connection $connection
        $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/unifiedConnectors/public/connectors"
        $cache = @{
            CacheKey = "XdrXspmConnector_$uri"
            TenantId = $connection.TenantId
            ExactTenant = $true
        }
        if (-not $Force) {
            $entry = Get-XdrCache @cache -ErrorAction SilentlyContinue
            if ($entry.NotValidAfter -gt (Get-Date)) {
                Assert-XdrPortalConnection -Connection $connection
                return $entry.Value
            }
        }

        $response = Invoke-XdrPortalRequest -Uri $uri -Method Get -RawResponse -Headers $connection.Headers.Clone() -WebSession $connection.Session
        # Nest the array to preserve empty and singleton responses on Windows PowerShell.
        $payload = ConvertFrom-Json -InputObject ('{"items":' + $response.Content + '}') -ErrorAction Stop
        if ($payload.items -isnot [System.Collections.IList]) { throw 'Expected a connector array.' }
        $result = $payload.items
        foreach ($item in $result) {
            if ($item -isnot [System.Management.Automation.PSCustomObject]) { throw 'Invalid connector record.' }
        }
        Assert-XdrPortalConnection -Connection $connection
        Set-XdrCache @cache -Value $result -TTLMinutes 30
        return $result
    }
}
