function Get-XdrPortalConnectionSnapshot {
    # Keep the original request objects and the values of the mutable tenant headers.
    [pscustomobject]@{
        Session      = $script:session
        Headers      = $script:headers
        TenantId     = if ($script:headers) { $script:headers['x-tid'] }
        TenantHeader = if ($script:headers) { $script:headers['tenant-id'] }
    }
}
