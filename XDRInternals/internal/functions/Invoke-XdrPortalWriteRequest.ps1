function Invoke-XdrPortalWriteRequest {
    <#
    .SYNOPSIS
        Sends a single Defender portal write request.

    .DESCRIPTION
        Disables redirects and retries for the mutation. Restores the connection's
        limits afterward because PowerShell stores them on the web session.

    .PARAMETER Uri
        The original Defender portal endpoint.

    .PARAMETER Method
        The HTTP method for the confirmed mutation.

    .PARAMETER Body
        The request body prepared by the caller, when applicable.

    .PARAMETER WebSession
        The current authenticated portal session.

    .PARAMETER Headers
        Headers for the authenticated portal request.

    .EXAMPLE
        Invoke-XdrPortalWriteRequest -Uri $uri -Method Post -Body $body -WebSession $session -Headers $headers
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [uri]$Uri,

        [Parameter(Mandatory)]
        [ValidateSet('Post', 'Patch', 'Delete')]
        [string]$Method,

        [string]$Body,

        [Microsoft.PowerShell.Commands.WebRequestSession]$WebSession,

        [System.Collections.IDictionary]$Headers
    )

    $previousRedirectLimit = $WebSession.MaximumRedirection
    $previousRetryLimit = $WebSession.MaximumRetryCount
    try {
        # Passing MaximumRetryCount 0 alone does not override retries already
        # configured on a WebRequestSession.
        if ($null -ne $WebSession) {
            $WebSession.MaximumRetryCount = 0
        }
        $bodyArguments = @{}
        if ($PSBoundParameters.ContainsKey('Body')) { $bodyArguments.Body = $Body }
        Invoke-RestMethod -Uri $Uri -Method $Method @bodyArguments -ContentType 'application/json' -WebSession $WebSession -Headers $Headers -MaximumRedirection 0 -MaximumRetryCount 0 -ErrorAction Stop
    }
    catch {
        $status = [int]$_.Exception.Response.StatusCode
        if ($status -ge 300 -and $status -lt 400) {
            throw "Defender returned HTTP $status. The write outcome is unconfirmed."
        }
        throw
    }
    finally {
        if ($null -ne $WebSession) {
            $WebSession.MaximumRedirection = $previousRedirectLimit
            $WebSession.MaximumRetryCount = $previousRetryLimit
        }
    }
}
