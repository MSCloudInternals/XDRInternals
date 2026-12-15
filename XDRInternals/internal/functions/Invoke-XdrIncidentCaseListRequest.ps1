function Invoke-XdrIncidentCaseListRequest {
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [uri]$Uri,

        [Parameter(Mandatory)]
        [string]$Body,

        [Microsoft.PowerShell.Commands.WebRequestSession]$WebSession,

        [System.Collections.IDictionary]$Headers
    )

    # A terminating PowerShell web request error can retain request headers and body in
    # the caller's error records. Use a separate in-process runspace for the list transport.
    $requestScript = {
        param($Uri, $Body, $WebSession, $Headers)

        try {
            $status = $null
            $requestParameters = @{
                Uri                   = $Uri
                Body                  = $Body
                Method                = 'Post'
                ContentType           = 'application/json'
                MaximumRedirection    = 0
                SkipHttpErrorCheck    = $true
                StatusCodeVariable    = 'status'
                ErrorAction           = 'Stop'
                Verbose               = $false
                Debug                 = $false
            }
            if ($null -ne $WebSession) { $requestParameters.WebSession = $WebSession }
            if ($null -ne $Headers) { $requestParameters.Headers = $Headers }

            $response = Invoke-RestMethod @requestParameters
            if ($status -isnot [int]) { return }
            if ($status -lt 200 -or $status -ge 300) {
                return [pscustomobject]@{ Status = $status; Response = $null }
            }

            return [pscustomobject]@{ Status = $status; Response = $response }
        } catch {
            return
        }
    }

    $request = [System.Management.Automation.PowerShell]::Create()
    try {
        $null = $request.AddScript($requestScript.ToString(), $true).AddArgument($Uri).AddArgument($Body).AddArgument($WebSession).AddArgument($Headers)
        $results = $request.Invoke()
        if ($results.Count -eq 1) { return $results[0] }
    } finally {
        $request.Dispose()
    }
}
