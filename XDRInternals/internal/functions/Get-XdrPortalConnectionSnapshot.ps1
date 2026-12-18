function Get-XdrPortalConnectionSnapshot {
    <#
    .SYNOPSIS
        Captures the active Defender portal connection for a pending write.

    .DESCRIPTION
        Keeps the session and header references and copies the tenant selectors
        so a caller can detect a replaced connection or an in-place tenant change.

    .PARAMETER IncludeCacheScope
        Captures the effective read cache tenant and the active cache selector.
        A connection without a known tenant uses the unscoped cache key.

    .EXAMPLE
        $connection = Get-XdrPortalConnectionSnapshot
    #>
    param ([switch]$IncludeCacheScope)

    # Keep the original request objects and the values of the mutable tenant headers.
    $connection = [pscustomobject]@{
        Session      = $script:session
        Headers      = $script:headers
        TenantId     = if ($script:headers) { $script:headers['x-tid'] }
        TenantHeader = if ($script:headers) { $script:headers['tenant-id'] }
    }

    if ($IncludeCacheScope) {
        $selector = try { (Get-XdrCache -CacheKey 'XdrTenantId' -ErrorAction Stop).Value } catch { $null }
        $cacheTenant = if ($connection.TenantId) {
            $connection.TenantId
        } elseif ($connection.TenantHeader) {
            $connection.TenantHeader
        } else {
            $selector
        }
        $connection | Add-Member -NotePropertyMembers @{
            CacheTenantId       = $cacheTenant
            CacheTenantSelector = $selector
        }
    }
    return $connection
}
