function Invoke-XdrLiveResponsePollRequest {
    <#
    .SYNOPSIS
        Reads a Live Response endpoint within the polling budget.

    .DESCRIPTION
        Caps connection and operation timeouts to the remaining polling budget
        at whole-second granularity. Disables automatic retries and redirects.

    .PARAMETER Uri
        The Defender Live Response read endpoint.

    .PARAMETER WebSession
        The authenticated web session.

    .PARAMETER Headers
        Headers for the authenticated request.

    .PARAMETER RemainingSeconds
        The remaining time on the monotonic polling clock.

    .EXAMPLE
        Invoke-XdrLiveResponsePollRequest -Uri $uri -WebSession $session -Headers $headers -RemainingSeconds 8
    #>
    param($Uri, $WebSession, $Headers, [double]$RemainingSeconds)

    if ($RemainingSeconds -le 0) {
        throw [System.TimeoutException]::new('The Live Response polling deadline expired.')
    }

    $requestTimeout = [int][Math]::Min(15, [Math]::Ceiling($RemainingSeconds))
    $parameters = @{
        TimeoutSec         = $requestTimeout
        MaximumRedirection = 0
        MaximumRetryCount  = 0
        ErrorAction        = 'Stop'
    }
    if ($PSVersionTable.PSVersion -ge [version]'7.4') {
        $parameters.OperationTimeoutSeconds = $requestTimeout
    }
    $previousRedirectLimit = $WebSession.MaximumRedirection
    $previousRetryLimit = $WebSession.MaximumRetryCount
    try {
        if ($null -ne $WebSession) { $WebSession.MaximumRetryCount = 0 }
        Invoke-RestMethod -Uri $Uri -Method Get -ContentType 'application/json' -WebSession $WebSession -Headers $Headers @parameters
    } finally {
        if ($null -ne $WebSession) {
            $WebSession.MaximumRedirection = $previousRedirectLimit
            $WebSession.MaximumRetryCount = $previousRetryLimit
        }
    }
}
