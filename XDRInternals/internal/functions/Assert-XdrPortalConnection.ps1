function Assert-XdrPortalConnection {
    <#
    .SYNOPSIS
        Verifies that a pending write still belongs to the active connection.

    .DESCRIPTION
        Compares the original session, headers, and tenant selectors with the
        current connection. Throws if the connection changed after preparation.

    .PARAMETER Connection
        The original snapshot from Get-XdrPortalConnectionSnapshot.

    .EXAMPLE
        Assert-XdrPortalConnection -Connection $connection
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [pscustomobject]$Connection
    )

    $current = Get-XdrPortalConnectionSnapshot
    if (-not [object]::ReferenceEquals($Connection.Session, $current.Session) -or
        -not [object]::ReferenceEquals($Connection.Headers, $current.Headers) -or
        $Connection.TenantId -ne $current.TenantId -or $Connection.TenantHeader -ne $current.TenantHeader) {
        throw 'The XDR connection changed. Start a new invocation on the intended connection.'
    }
}
