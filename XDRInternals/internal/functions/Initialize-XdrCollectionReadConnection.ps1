function Initialize-XdrCollectionReadConnection {
    <#
    .SYNOPSIS
        Refreshes the active Defender connection for a collection read.
    .DESCRIPTION
        Rejects inconsistent tenant selectors before the refresh can use a
        cached tenant. Returns the original connection after confirming that
        the refresh did not replace it or change its tenant.
    .EXAMPLE
        $connection = Initialize-XdrCollectionReadConnection
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param ()

    $connection = Get-XdrPortalConnectionSnapshot
    $tenantId = $connection.TenantId
    if ($null -eq $connection.Session -or [string]::IsNullOrWhiteSpace($tenantId) -or
        -not [string]::Equals($tenantId, $connection.TenantHeader, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'An active Defender portal connection with matching tenant headers is required.'
    }

    $cachedTenantId = (Get-XdrCache -CacheKey XdrTenantId -ErrorAction SilentlyContinue).Value
    if ($cachedTenantId -and -not [string]::Equals($tenantId, $cachedTenantId, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The cached XDR tenant selector conflicts with the active connection. Reconnect to the intended tenant.'
    }

    Assert-XdrPortalConnection -Connection $connection
    Update-XdrConnectionSettings -ErrorAction Stop
    Assert-XdrPortalConnection -Connection $connection
    $connection
}
