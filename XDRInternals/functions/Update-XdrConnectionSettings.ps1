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
        if ($portalToken -and $portalToken -ceq $cachedXsrfToken.Value -and $portalToken -ceq $script:headers['X-XSRF-TOKEN']) {
            Write-Verbose "Cached XSRF token is still valid. Skipping session update."
            return
        }
    }

    Write-Verbose "Cached XSRF token expired or not found. Updating session cookies for XDR webpage requests"

    # Check if script variables exist
    if (Test-Path variable:script:session) {
        # Update session and headers in script scope
        $PreviousSccAuthValue = $script:session.Cookies.GetCookies($portalUri)['sccauth'].Value
        if ($TenantId) {
            $SecurityPortalUri = "$portalBaseUrl/?tid=$TenantId"
        } else {
            $SecurityPortalUri = $portalUri
        }
        try {
            $null = Invoke-XdrPortalRequest -Uri $SecurityPortalUri -Method Get -WebSession $script:session -RawResponse
        } catch {
            Write-Verbose "XDR portal session refresh failed."
            return
        }
    } else {
        throw "Not connected to XDR. Please run Connect-XdrByEstsCookie or Set-XdrConnectionSettings first."
    }

    $xsrfCookie = $script:session.Cookies.GetCookies($portalUri)['xsrf-token']
    $xsrfToken = [System.Net.WebUtility]::UrlDecode($xsrfCookie.Value)
    if ([string]::IsNullOrWhiteSpace($xsrfToken) -or $xsrfToken -match '[\r\n]') {
        Write-Verbose "XDR portal session refresh returned an invalid XSRF cookie."
        return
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