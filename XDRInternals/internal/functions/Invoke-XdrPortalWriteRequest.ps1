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

    .PARAMETER ReadOnly
        Uses the same transport policy for a read-only POST and preserves
        its original request errors.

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
        [int]$TimeoutSeconds,

        [switch]$ReadOnly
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
        if ($PSBoundParameters.ContainsKey('TimeoutSeconds')) {
            $bodyArguments.TimeoutSec = $TimeoutSeconds
            if ($PSVersionTable.PSVersion -ge [version]'7.4') {
                $bodyArguments.OperationTimeoutSeconds = $TimeoutSeconds
            }
        }
        Invoke-RestMethod -Uri $Uri -Method $Method @bodyArguments -ContentType 'application/json' -WebSession $WebSession -Headers $Headers -MaximumRedirection 0 -MaximumRetryCount 0 -ErrorAction Stop
    }
    catch {
        if ($ReadOnly) {
            throw
        }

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
    finally {
        if ($null -ne $WebSession) {
            $WebSession.MaximumRedirection = $previousRedirectLimit
            $WebSession.MaximumRetryCount = $previousRetryLimit
        }
    }
}
