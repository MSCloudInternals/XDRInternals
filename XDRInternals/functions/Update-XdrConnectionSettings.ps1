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

    $connection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope -ValidateRouting
    $tenantId = $connection.CacheTenantSelector
    if (-not $tenantId) { $tenantId = $connection.TenantId }
    $portalUri = [uri]"$($connection.BaseUrl)/"
    Write-Verbose "Checking cached XSRF token validity"
    $cached = Get-XdrCache -CacheKey XsrfToken -TenantId $tenantId -ExactTenant -ErrorAction SilentlyContinue
    Assert-XdrPortalConnection $connection
    if (-not $connection.Session) {
        throw 'Not connected to XDR. Please run Connect-XdrByEstsCookie or Set-XdrConnectionSettings first.'
    }
    $cookies = $connection.Session.Cookies
    $token = [Net.WebUtility]::UrlDecode($cookies.GetCookies($portalUri)['xsrf-token'].Value)
    if ($cached.NotValidAfter -gt [datetime]::Now -and $connection.Headers -and
        -not [string]::IsNullOrWhiteSpace($token) -and $token -notmatch '[\r\n]' -and
        $token -ceq $cached.Value -and $token -ceq $connection.Headers['X-XSRF-TOKEN']) {
        return
    }

    if ($connection.Headers) { $null = $connection.Headers.Remove('X-XSRF-TOKEN') }
    $null = $connection.Session.Headers.Remove('X-XSRF-TOKEN')
    $failure = $null
    $before = $cookies.GetCookies($portalUri)['sccauth'].Value
    $refreshUri = if ($tenantId) { "${portalUri}?tid=$tenantId" } else { $portalUri }
    if (-not $script:XdrConnection) { $script:XdrConnection = @{ Generation = 0L } }
    $owner = [object]::new()
    $script:XdrConnection.Renewal = $owner
    try {
        $response = Invoke-XdrPortalRequest -Uri $refreshUri -Method Get -WebSession $connection.Session -RawResponse -ErrorAction Stop
    } catch {
        $failure = $_
    }
    Assert-XdrPortalConnection $connection
    if (-not [object]::ReferenceEquals($owner, $script:XdrConnection.Renewal)) {
        throw 'The XDR connection changed during renewal. Start a new invocation.'
    }
    $script:XdrConnection.Remove('Renewal')
    if ($before -cne $connection.Session.Cookies.GetCookies($portalUri)['sccauth'].Value) {
        Clear-XdrPortalConnection
        throw 'XDR authentication changed during renewal. Reconnect before continuing.'
    }
    if ($failure) {
        Clear-XdrDeniedRead -Connection $connection -ErrorRecord $failure
        throw 'XDR portal session refresh failed.'
    }
    if ($response.StatusCode -eq 401) { Clear-XdrPortalConnection }
    if ($null -eq $response -or $response.StatusCode -lt 200 -or $response.StatusCode -ge 300) {
        throw 'XDR portal session refresh did not return a successful HTTP response.'
    }
    $token = [Net.WebUtility]::UrlDecode($connection.Session.Cookies.GetCookies($portalUri)['xsrf-token'].Value)
    if ([string]::IsNullOrWhiteSpace($token) -or $token -match '[\r\n]') {
        throw 'XDR portal session refresh returned an invalid XSRF cookie.'
    }
    if ($null -eq $script:headers) {
        $script:headers = @{}
        $script:XdrConnection.Headers = $script:headers
    }
    $script:headers['X-XSRF-TOKEN'] = $token
    Set-XdrCache -CacheKey XsrfToken -Value $token -TTLMinutes 5 -TenantId $tenantId -ExactTenant
}
