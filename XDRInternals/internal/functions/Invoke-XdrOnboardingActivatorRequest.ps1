function Invoke-XdrOnboardingActivatorRequest {
    [CmdletBinding()]
    param (
        [uri]$Uri,
        [Microsoft.PowerShell.Commands.WebRequestSession]$WebSession,
        [System.Collections.IDictionary]$Headers,
        [int]$TimeoutSeconds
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
                # The caller supplies a sanitized error when no response is returned.
            }
        }.ToString(), $true).AddArgument($request)
        $transport.Invoke()
    } finally {
        $WebSession.MaximumRedirection = $previousRedirectLimit
        $transport.Dispose()
    }
}
