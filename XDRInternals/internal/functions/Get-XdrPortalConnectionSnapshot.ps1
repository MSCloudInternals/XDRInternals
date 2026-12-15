function Get-XdrPortalConnectionSnapshot {
    <#
    .SYNOPSIS
        Captures the active Defender portal connection for a pending write.

    .DESCRIPTION
        Keeps the session and header references and copies the tenant selectors
        so a caller can detect a replaced connection or an in-place tenant change.

    .EXAMPLE
        $connection = Get-XdrPortalConnectionSnapshot
    #>
    # Keep the original request objects and the values of the mutable tenant headers.
    [pscustomobject]@{
        Session      = $script:session
        Headers      = $script:headers
        TenantId     = if ($script:headers) { $script:headers['x-tid'] }
        TenantHeader = if ($script:headers) { $script:headers['tenant-id'] }
    }
}
