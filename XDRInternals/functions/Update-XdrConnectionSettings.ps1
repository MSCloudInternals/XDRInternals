function Update-XdrConnectionSettings {
    <#
    .SYNOPSIS
        Updates XDR connection session cookies and authentication tokens.

    .DESCRIPTION
        Refreshes the web session cookies and XSRF tokens for Microsoft Defender XDR by making a request to the portal.
        This function is called automatically by other XDR cmdlets to ensure the session remains valid.

    .EXAMPLE
        Update-XdrConnectionSettings
        Updates the XDR session cookies and headers.

    .NOTES
        This function requires an existing connection established by Connect-XdrByEstsCookie or Set-XdrConnectionSettings.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'ConnectionSettings is singular by design')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'No state is changed outside of the current session')]
    [CmdletBinding()]
    param (

    )

    $TenantId = (Get-XdrCache -CacheKey "XdrTenantId" -ErrorAction SilentlyContinue).Value
    if (-not $TenantId -and $script:headers) {
        $TenantId = $script:headers['x-tid']
    }

    $portalBaseUrl = Get-XdrPortalBaseUrl
    $portalUri = [uri]"$portalBaseUrl/"
    Write-Verbose "Checking cached XSRF token validity"
    # Check if cached XSRF token is still valid
    $cachedXsrfToken = Get-XdrCache -CacheKey "XsrfToken" -TenantId $TenantId -ErrorAction SilentlyContinue
    if ($cachedXsrfToken.NotValidAfter -gt (Get-Date) -and $script:session -and $script:headers) {
        $portalToken = [System.Net.WebUtility]::UrlDecode($script:session.Cookies.GetCookies($portalUri)['xsrf-token'].Value)
        if (-not [string]::IsNullOrWhiteSpace($portalToken) -and $portalToken -notmatch '[\r\n]' -and $portalToken -ceq $script:headers['X-XSRF-TOKEN']) {
            Write-Verbose "Cached XSRF token is still valid. Skipping session update."
            return
        }
    }

    Write-Verbose "Cached XSRF token expired or not found. Updating session cookies for XDR webpage requests"

    # Clear stale request headers before refreshing so even callers that handle a failure
    # cannot reuse an unvalidated token. Preserve all other session headers.
    if ($script:headers) { $script:headers.Remove('X-XSRF-TOKEN') | Out-Null }
    if (-not $script:session) {
        throw 'Not connected to XDR. Please run Connect-XdrByEstsCookie or Set-XdrConnectionSettings first.'
    }
    $script:session.Headers.Remove('X-XSRF-TOKEN') | Out-Null

    $previousSccAuthValue = $script:session.Cookies.GetCookies($portalUri)['sccauth'].Value
    $refreshUri = if ($TenantId) { "$portalBaseUrl/?tid=$TenantId" } else { $portalUri }
    try {
        $response = Invoke-XdrPortalRequest -Uri $refreshUri -Method Get -WebSession $script:session -RawResponse
    } catch {
        throw 'XDR portal session refresh failed.'
    }
    if ($null -eq $response -or $response.StatusCode -lt 200 -or $response.StatusCode -ge 300) {
        throw 'XDR portal session refresh did not return a successful HTTP response.'
    }

    $xsrfCookie = $script:session.Cookies.GetCookies($portalUri)['xsrf-token']
    $xsrfToken = [System.Net.WebUtility]::UrlDecode($xsrfCookie.Value)
    if ([string]::IsNullOrWhiteSpace($xsrfToken) -or $xsrfToken -match '[\r\n]') {
        throw 'XDR portal session refresh returned an invalid XSRF cookie.'
    }

    if ($null -eq $script:headers) {
        [Hashtable]$script:headers = @{}
    }
    $script:headers["X-XSRF-TOKEN"] = $xsrfToken
    Write-Verbose "Caching validated XSRF token with 5 minute TTL"
    Set-XdrCache -CacheKey "XsrfToken" -Value $xsrfToken -TTLMinutes 5 -TenantId $TenantId

    if ($PreviousSccAuthValue -ne $script:session.Cookies.GetCookies($portalUri)['sccauth'].Value) {
        Write-Verbose "sccauth cookie has been updated."
    } else {
        Write-Verbose "sccauth cookie remains unchanged."
    }
}