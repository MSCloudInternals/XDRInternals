function Invoke-XdrOnboardingActivatorRequest {
    <#
    .SYNOPSIS
        Sends an authenticated onboarding activator list GET request.

    .DESCRIPTION
        Uses a separate PowerShell runspace to contain native request diagnostics.
        Returns the HTTP response when available and restores the session redirect limit.

    .PARAMETER Uri
        The Defender portal list endpoint.

    .PARAMETER WebSession
        The authenticated portal session.

    .PARAMETER Headers
        The headers from the active portal connection.

    .PARAMETER TimeoutSeconds
        An optional connection and read timeout in seconds. Zero uses the native defaults.

    .EXAMPLE
        Invoke-XdrOnboardingActivatorRequest -Uri $uri -WebSession $session -Headers $headers
    #>
    [CmdletBinding()]
    param (
        [uri]$Uri,
        [Microsoft.PowerShell.Commands.WebRequestSession]$WebSession,
        [System.Collections.IDictionary]$Headers,
        [Int32]$TimeoutSeconds
    )

    # Native web cmdlets can add terminating errors to the runspace's error history
    # even with ErrorAction Ignore. Keep that history outside the caller's runspace.
    $transport = [powershell]::Create()
    $previousRedirectLimit = $WebSession.MaximumRedirection
    try {
        $request = @{
            Uri = $Uri
            WebSession = $WebSession
            Headers = $Headers
            Method = 'Get'
            MaximumRedirection = 0
            SkipHttpErrorCheck = $true
            ErrorAction = 'Ignore'
        }
        if ($TimeoutSeconds -gt 0) {
            $request.ConnectionTimeoutSeconds = $TimeoutSeconds
            $request.OperationTimeoutSeconds = $TimeoutSeconds
        }
        $null = $transport.AddScript({
            param($Request)
            try {
                Microsoft.PowerShell.Utility\Invoke-WebRequest @Request
            } catch {
                return
            }
        }.ToString(), $true).AddArgument($request)
        $transport.Invoke()
    } finally {
        $WebSession.MaximumRedirection = $previousRedirectLimit
        $transport.Dispose()
    }
}
