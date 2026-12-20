function Invoke-XdrPortalWriteRequest {
    <#
    .SYNOPSIS
        Sends a single Defender portal write request.

    .DESCRIPTION
        Disables redirects and retries for the mutation. Restores the connection's
        limits afterward because PowerShell stores them on the web session.
        Reports a redirect, timeout, or interrupted response for a mutation as
        unconfirmed and preserves the original exception.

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

    .PARAMETER TimeoutSeconds
        Optional timeout for the connection and response operation.

    .EXAMPLE
        Invoke-XdrPortalWriteRequest -Uri $uri -Method Post -Body $body -WebSession $session -Headers $headers
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [uri]$Uri,

        [Parameter(Mandatory)]
        [ValidateSet('Post', 'Put', 'Patch', 'Delete')]
        [string]$Method,

        [string]$Body,

        [Microsoft.PowerShell.Commands.WebRequestSession]$WebSession,

        [System.Collections.IDictionary]$Headers,

        [ValidateRange(1, [int]::MaxValue)]
        [int]$TimeoutSeconds
    )

    try {
        Invoke-XdrPortalRequest @PSBoundParameters
    }
    catch {
        $exception = $_.Exception
        $status = $exception.Response.StatusCode
        if ($null -eq $status) { $status = $exception.StatusCode }
        $status = [int]$status
        $requestError = [string]$exception.PSObject.Properties['HttpRequestError'].Value
        if ($status -ge 300 -and $status -lt 400) {
            $reason = "Defender returned HTTP $status."
        } elseif ($status -ne 0) {
            throw
        } elseif ($exception -is [TimeoutException] -or
            ($exception -is [OperationCanceledException] -and $exception.InnerException -is [TimeoutException])) {
            $reason = 'The Defender request timed out.'
        } elseif ($requestError -in 'ResponseEnded', 'InvalidResponse', 'HttpProtocolError', 'ConfigurationLimitExceeded' -or
            ($requestError -in '', 'Unknown' -and $exception -is [System.Net.Http.HttpRequestException] -and
                $exception.InnerException -is [System.IO.IOException])) {
            $reason = 'The Defender response was interrupted or could not be read.'
        } else {
            throw
        }

        $message = "$reason The write outcome is unconfirmed. Verify the current state in the original tenant before retrying."
        $failure = [System.Management.Automation.ErrorRecord]::new(
            [InvalidOperationException]::new($message, $exception),
            'XdrPortalWriteOutcomeUnconfirmed',
            [System.Management.Automation.ErrorCategory]::InvalidResult,
            $null
        )
        $PSCmdlet.ThrowTerminatingError($failure)
    }
}
