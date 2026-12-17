function Invoke-XdrIsolatedHttpRequest {
    <#
    .SYNOPSIS
        Runs a native HTTP request with isolated diagnostics.

    .DESCRIPTION
        Returns the single result from the request script and restores the supplied session's redirect limit.

    .PARAMETER Request
        The native request arguments passed to the script.

    .PARAMETER Send
        The script that sends the request and chooses which result to return.

    .EXAMPLE
        Invoke-XdrIsolatedHttpRequest -Request $request -Send $send
    #>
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
