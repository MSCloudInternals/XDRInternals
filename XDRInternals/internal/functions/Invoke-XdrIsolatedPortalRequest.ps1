function Invoke-XdrIsolatedPortalRequest {
    <#
    .SYNOPSIS
        Sends one portal request with isolated native diagnostics.

    .DESCRIPTION
        Returns the native web response, or a status and parsed body with RestMethod.
        Returns no response on transport failure and restores the session redirect limit.

    .PARAMETER Request
        Native request parameters supplied by the caller.

    .PARAMETER RestMethod
        Uses Invoke-RestMethod and returns its HTTP status with the successful response body.

    .EXAMPLE
        Invoke-XdrIsolatedPortalRequest -Request @{ Uri = $uri; Method = 'Get'; WebSession = $session }
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [hashtable]$Request,

        [switch]$RestMethod
    )

    # Keep native request errors, which can contain headers and body, in a private runspace.
    $transport = [powershell]::Create()
    $session = $Request.WebSession
    $redirectLimit = $session.MaximumRedirection
    try {
        $null = $transport.AddScript({
            param($Request, $RestMethod)
            try {
                if ($RestMethod) {
                    $status = $null
                    $response = Microsoft.PowerShell.Utility\Invoke-RestMethod @Request -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Stop -StatusCodeVariable status
                    if ($status -is [int]) {
                        if ($status -lt 200 -or $status -ge 300) { $response = $null }
                        [pscustomobject]@{ Status = $status; Response = $response }
                    }
                } else {
                    Microsoft.PowerShell.Utility\Invoke-WebRequest @Request -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Ignore
                }
            } catch {
                return
            }
        }.ToString(), $true).AddArgument($Request).AddArgument([bool]$RestMethod)
        $results = $transport.Invoke()
        if ($results.Count -eq 1) { $results[0] }
    } finally {
        if ($null -ne $session) { $session.MaximumRedirection = $redirectLimit }
        $transport.Dispose()
    }
}
