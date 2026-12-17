function Invoke-XdrIsolatedHttpRequest {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [hashtable]$Request,

        [Parameter(Mandatory)]
        [scriptblock]$Send
    )

    # Native HTTP diagnostics can retain request headers and body. Keep them in a private runspace.
    $session = $Request.WebSession
    $redirectLimit = $session.MaximumRedirection
    $transport = [powershell]::Create()
    try {
        $null = $transport.AddScript($Send.ToString(), $true).AddArgument($Request)
        $results = $transport.Invoke()
        if ($results.Count -eq 1) { $results[0] }
    } finally {
        if ($null -ne $session) { $session.MaximumRedirection = $redirectLimit }
        $transport.Dispose()
    }
}
