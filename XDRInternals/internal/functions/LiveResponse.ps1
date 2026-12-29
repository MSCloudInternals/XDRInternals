function Get-XdrLiveResponseCommandState {
    <#
    .SYNOPSIS
        Classifies a Defender Live Response command response.

    .DESCRIPTION
        Recognizes terminal status codes even when the response has no completion time.
        A completion timestamp also marks an unrecognized status as terminal.

    .PARAMETER Response
        The last response for the command.

    .EXAMPLE
        Get-XdrLiveResponseCommandState -Response $commandResponse
    #>
    param($Response)

    switch ($Response.status) {
        1 { return 'Completed' }
        { $_ -in 2, 3, 4, 5, 6 } { return 'Failed' }
        { $_ -in 0, 7, 130 } { return 'Pending' }
    }
    if ($Response.completed_on) { return 'Finished' }
    'Pending'
}

function Invoke-XdrLiveResponsePollRequest {
    <#
    .SYNOPSIS
        Reads a Live Response endpoint within the polling budget.

    .DESCRIPTION
        Applies one cancellation budget to connecting, receiving headers and
        receiving the complete response body. Does not follow redirects.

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
    param([uri]$Uri, $WebSession, $Headers, [double]$RemainingSeconds)

    if ($RemainingSeconds -le 0) {
        throw [System.TimeoutException]::new('The Live Response polling deadline expired.')
    }

    # Invoke-RestMethod's operation timeout resets between reads. Use one token for
    # the entire response so continuous partial data cannot prolong polling.
    $timeout = [timespan]::FromMilliseconds([Math]::Ceiling(1000 * [Math]::Min(15, $RemainingSeconds)))
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.AutomaticDecompression = [Net.DecompressionMethods]::All
    $client = [Net.Http.HttpClient]::new($handler)
    $message = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get, $Uri)
    $cancel = [Threading.CancellationTokenSource]::new()
    $response = $null
    try {
        $requestHeaders = @{}
        if ($WebSession) {
            $handler.CookieContainer = $WebSession.Cookies
            $handler.Proxy = $WebSession.Proxy
            if ($WebSession.UseDefaultCredentials) {
                $handler.UseDefaultCredentials = $true
            } else {
                $handler.Credentials = $WebSession.Credentials
            }
            if ($WebSession.Certificates) {
                $handler.ClientCertificates.AddRange($WebSession.Certificates)
            }
            if ($WebSession.UserAgent) {
                $requestHeaders['User-Agent'] = $WebSession.UserAgent
            }
        }
        foreach ($source in @($WebSession.Headers, $Headers)) {
            if ($null -eq $source) { continue }
            foreach ($header in $source.GetEnumerator()) {
                $requestHeaders[$header.Key] = $header.Value
            }
        }

        foreach ($header in $requestHeaders.GetEnumerator()) {
            $null = $message.Headers.TryAddWithoutValidation($header.Key, $header.Value)
        }

        $cancel.CancelAfter($timeout)
        $response = $client.SendAsync($message, $cancel.Token).GetAwaiter().GetResult()
        $null = $response.EnsureSuccessStatusCode()
        $text = $response.Content.ReadAsStringAsync($cancel.Token).GetAwaiter().GetResult()
        if ($text) { ConvertFrom-Json -InputObject $text -NoEnumerate -ErrorAction Stop }
    } catch {
        if ($cancel.IsCancellationRequested) {
            throw [TimeoutException]::new('The Live Response poll request timed out.')
        }
        throw
    } finally {
        if ($response) { $response.Dispose() }
        $cancel.Dispose()
        $message.Dispose()
        $client.Dispose()
    }
}

function Get-XdrEndpointFeatureConfiguration {
    <#
    .SYNOPSIS
        Reads current Endpoint feature settings directly from Defender.

    .DESCRIPTION
        Reads Advanced Features or Live Response settings without updating the module cache.

    .PARAMETER Area
        The group of Endpoint settings to retrieve.

    .EXAMPLE
        Get-XdrEndpointFeatureConfiguration -Area AdvancedFeatures
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [ValidateSet('AdvancedFeatures', 'LiveResponse')]
        [string]$Area
    )

    $uri = switch ($Area) {
        'AdvancedFeatures' { '/apiproxy/mtp/settings/GetAdvancedFeaturesSetting' }
        'LiveResponse' { '/apiproxy/mtp/liveResponseApi/get_properties?useV2Api=true&useV3Api=true' }
    }
    Invoke-XdrPortalRequest -Uri "$(Get-XdrPortalBaseUrl)$uri" -Method Get -ContentType 'application/json' -WebSession $script:session -Headers $script:headers -ErrorAction Stop
}
