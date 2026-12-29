function Connect-XdrAuthArtifactSet {
    [CmdletBinding()]
    param(
        [string]$EstsAuthCookieValue,

        [string]$SccAuthCookieValue,

        [string]$XsrfToken,

        [string]$TenantId,

        [string]$UserAgent,

        [ValidateSet('PreferEsts', 'PreferPortal')]
        [string]$ConnectionPreference = 'PreferEsts',

        [switch]$FallbackToPortalOnEstsBootstrapFailure,

        $PreviousConnection,
        $RetainedBrowserProfilePath,
        [string]$FailureLabel = 'Authentication'
    )

    if (-not $PreviousConnection) { $PreviousConnection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope }
    $setup = @{ PreviousConnection = $PreviousConnection; RetainedBrowserProfilePath = $RetainedBrowserProfilePath }
    $hasEsts = -not [string]::IsNullOrWhiteSpace($EstsAuthCookieValue)
    $hasPortalCookies = -not [string]::IsNullOrWhiteSpace($SccAuthCookieValue)

    if (-not $hasEsts -and -not $hasPortalCookies) {
        throw "$FailureLabel failed - no supported authentication cookies were returned."
    }

    $estsConnectParams = $null
    if ($hasEsts) {
        $estsConnectParams = @{ EstsAuthCookieValue = $EstsAuthCookieValue }
        if ($TenantId) {
            $estsConnectParams.TenantId = $TenantId
        }
        if (-not [string]::IsNullOrWhiteSpace($UserAgent)) {
            $estsConnectParams.UserAgent = $UserAgent
        }
    }

    $portalConnectParams = $null
    if ($hasPortalCookies) {
        $portalConnectParams = @{ SccAuth = $SccAuthCookieValue }
        if ($XsrfToken) {
            $portalConnectParams.Xsrf = $XsrfToken
        }
        if ($TenantId) {
            $portalConnectParams.TenantId = $TenantId
        }
    }

    $attemptOrder = if ($ConnectionPreference -eq 'PreferPortal') {
        @('Portal', 'Ests')
    } else {
        @('Ests', 'Portal')
    }

    foreach ($attempt in $attemptOrder) {
        switch ($attempt) {
            'Ests' {
                if (-not $estsConnectParams) {
                    continue
                }

                try {
                    return Connect-XdrEstsSession @estsConnectParams @setup
                } catch {
                    if ($_.FullyQualifiedErrorId -like 'XdrTenantVerificationFailed*') { throw }
                    Assert-XdrPortalConnection $PreviousConnection
                    if (-not $FallbackToPortalOnEstsBootstrapFailure -or -not $portalConnectParams) {
                        throw
                    }

                    if ($_.Exception.Message -match 'Session information is not sufficient for single-sign-on') {
                        Write-Verbose 'ESTS bootstrap was not sufficient for Defender SSO. Falling back to the captured Defender portal session cookies.'
                    } else {
                        Write-Verbose "ESTS bootstrap failed: $($_.Exception.Message). Falling back to the captured Defender portal session cookies."
                    }

                    continue
                }
            }

            'Portal' {
                if (-not $portalConnectParams) {
                    continue
                }

                try {
                    return Initialize-XdrPortalConnection @portalConnectParams @setup -VerifyTenant
                } catch {
                    if ($_.FullyQualifiedErrorId -like 'XdrTenantVerificationFailed*') { throw }
                    Assert-XdrPortalConnection $PreviousConnection
                    if (-not $estsConnectParams -or $ConnectionPreference -ne 'PreferPortal') {
                        throw
                    }

                    Write-Verbose "Defender portal bootstrap failed: $($_.Exception.Message). Falling back to ESTS cookie bootstrap."
                    continue
                }
            }
        }
    }

    throw "$FailureLabel failed - no supported authentication cookies were returned."
}

function Connect-XdrEstsSession {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
    [CmdletBinding()]
    param(
        [string]$EstsAuthCookieValue, [string]$TenantId, [string]$UserAgent = (Get-XdrDefaultUserAgent),
        $PreviousConnection, $RetainedBrowserProfilePath
    )

    if (-not $PreviousConnection) { $PreviousConnection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope }
    Assert-XdrPortalConnection $PreviousConnection
    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $session.UserAgent = $UserAgent
    # Bootstrap the session by making an initial request to login.microsoftonline.com
    $null = Invoke-WebRequest -UseBasicParsing -MaximumRedirection 99 -ErrorAction SilentlyContinue -WebSession $session -Method Get -Uri "https://login.microsoftonline.com/error" -Verbose:$false

    foreach ($cookieName in @('ESTSAUTH', 'ESTSAUTHPERSISTENT')) {
        $cookie = [System.Net.Cookie]::new($cookieName, $EstsAuthCookieValue)
        $session.Cookies.Add('https://login.microsoftonline.com/', $cookie)
    }
    $SessionCookies = $session.Cookies.GetCookies('https://login.microsoftonline.com') | Select-Object -ExpandProperty Name
    Write-Verbose "Session cookies: $( $SessionCookies -join ', ' )"

    # Invoke a GET request to security.microsoft.com to initiate the authentication flow
    if ($PreviousConnection.BaseUrl -notin 'https://security.microsoft.com', 'https://security.microsoft.us') {
        throw 'Unsupported Defender portal origin.'
    }
    $SecurityPortalUri = "$($PreviousConnection.BaseUrl)/"
    if ($TenantId) { $SecurityPortalUri += "?tid=$TenantId" }
    Write-Verbose "Initiating authentication flow to $SecurityPortalUri"
    $SecurityPortal = Invoke-WebRequest -UseBasicParsing -ErrorAction SilentlyContinue -WebSession $session -Method Get -Uri $SecurityPortalUri -Verbose:$false

    $body = Get-XdrSecurityPortalFormBody -Response $SecurityPortal
    if (-not $body) {
        $authState = Get-XdrAuthStateFromResponse -Response $SecurityPortal
        if ([string]$authState.sErrorCode -eq '50058') {
            throw 'Session information is not sufficient for single-sign-on.'
        }
        if ($authState.sErrorCode -is [string] -and $authState.sErrorCode -cmatch '\A[0-9]{5,8}\z') {
            throw "Authentication flow failed with error code: $($authState.sErrorCode). Please verify the ESTSAUTH cookie value."
        }
        throw 'Failed to complete authentication flow. Please verify the ESTSAUTH cookie value.'
    }

    $null = Complete-XdrSecurityPortalFormPost -Body $body -Session $session -PortalUri $SecurityPortalUri
    Initialize-XdrPortalConnection -WebSession $session -TenantId $TenantId -VerifyTenant `
        -PreviousConnection $PreviousConnection -RetainedBrowserProfilePath $RetainedBrowserProfilePath
    Write-Host "Successfully obtained XDR session cookies."
}

function Resolve-XdrPortalConnectionTenant {
    [CmdletBinding()]
    param([uri]$PortalUri, $WebSession, $Headers, [string]$TenantId)

    try {
        $uri = [uri]::new($PortalUri, '/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true')
        $context = Invoke-XdrPortalRequest -Uri $uri -Method Get -ContentType 'application/json' `
            -WebSession $WebSession -Headers (@{} + $Headers) -ErrorAction Stop
        $actual = $context.AuthInfo.TenantId
        if ($actual -isnot [string] -or [string]::IsNullOrWhiteSpace($actual)) {
            throw 'TenantContext did not return a tenant ID. The XDR connection could not be established.'
        }
        if ($TenantId -and $TenantId -ne $actual) { throw 'The verified tenant does not match the requested tenant.' }
        $actual
    } catch {
        $errorMessage = "Tenant verification failed. $($_.Exception.Message)"
        $exception = [InvalidOperationException]::new($errorMessage, $_.Exception)
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            $exception, 'XdrTenantVerificationFailed', 'InvalidData', $TenantId
        ))
    }
}

function Initialize-XdrPortalConnection {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
    [CmdletBinding()]
    param(
        $SccAuth, $Xsrf, [string]$TenantId, $WebSession, [switch]$ResetWebSession,
        $PreviousConnection, $RetainedBrowserProfilePath, [switch]$VerifyTenant
    )

    $isReset = [bool]$ResetWebSession
    if (-not $PreviousConnection) { $PreviousConnection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope -ValidateRouting:$isReset }
    Assert-XdrPortalConnection $PreviousConnection
    if ($PreviousConnection.BaseUrl -notin 'https://security.microsoft.com', 'https://security.microsoft.us') {
        throw 'Unsupported Defender portal origin.'
    }
    $portalUri = [uri]"$($PreviousConnection.BaseUrl)/"
    $candidateSession = $null
    Write-Verbose "Setting session cookies for XDR webpage requests"
    if ($PSBoundParameters.ContainsKey('SccAuth')) {
        if ($SccAuth -is [System.Security.SecureString]) {
            Write-Verbose "SccAuth is secure string, converting to plain text"
            $ssPtr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SccAuth)
            try {
                $SccAuthValue = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($ssPtr)
            } finally {
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ssPtr)
            }
        } else {
            $SccAuthValue = $SccAuth
        }
        # Create session and cookies
        $candidateSession = New-Object Microsoft.PowerShell.Commands.WebRequestSession
        $candidateSession.UserAgent = Get-XdrDefaultUserAgent
        $candidateSession.Cookies.Add((New-Object System.Net.Cookie("sccauth", $SccAuthValue, "/", $portalUri.Host)))

        if ($PSBoundParameters.ContainsKey('Xsrf')) {
            if ($Xsrf -is [System.Security.SecureString]) {
                Write-Verbose "Xsrf is secure string, converting to plain text"
                $ssPtr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Xsrf)
                try {
                    $XsrfValue = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($ssPtr)
                } finally {
                    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ssPtr)
                }
            } else {
                $XsrfValue = $Xsrf
            }
            $candidateSession.Cookies.Add((New-Object System.Net.Cookie("XSRF-TOKEN", $XsrfValue, "/", $portalUri.Host)))
        } else {
            if ($TenantId) {
                $SecurityPortalUri = "${portalUri}?tid=$TenantId"
            } else {
                $SecurityPortalUri = $portalUri
            }
            Write-Verbose "Obtaining XSRF token from $SecurityPortalUri"
            $null = Invoke-WebRequest -UseBasicParsing -ErrorAction SilentlyContinue -WebSession $candidateSession -Method Get -Uri $SecurityPortalUri -Verbose:$false
            $XsrfValue = $candidateSession.Cookies.GetCookies($portalUri)['xsrf-token'].Value
            if ([string]::IsNullOrWhiteSpace($XsrfValue)) {
                throw "Failed to obtain XSRF-TOKEN cookie from security.microsoft.com. Verify the provided sccauth value."
            }
        }
    }

    if ($PSBoundParameters.ContainsKey('WebSession')) {
        $candidateSession = $WebSession
        if ([object]::ReferenceEquals($WebSession, $script:session) -and -not $TenantId) {
            # Tenant lookup can update the session's cookies and request settings.
            $candidateSession = New-Object Microsoft.PowerShell.Commands.WebRequestSession
            $cookies = $WebSession.Cookies
            $candidateSession.Cookies = [System.Net.CookieContainer]::new(
                $cookies.Capacity, $cookies.PerDomainCapacity, $cookies.MaxCookieSize
            )
            if ($cookies.PSObject.Methods['GetAllCookies']) {
                $candidateSession.Cookies.Add($cookies.GetAllCookies())
            } else {
                $candidateSession.Cookies.Add($cookies.GetCookies($portalUri))
            }
            foreach ($name in $WebSession.Headers.Keys) {
                $candidateSession.Headers[$name] = $WebSession.Headers[$name]
            }
            if ($WebSession.Certificates) {
                $candidateSession.Certificates = [System.Security.Cryptography.X509Certificates.X509CertificateCollection]::new(
                    $WebSession.Certificates
                )
            }
            $candidateSession.Credentials = $WebSession.Credentials
            $candidateSession.UseDefaultCredentials = $WebSession.UseDefaultCredentials
            $candidateSession.UserAgent = $WebSession.UserAgent
            $candidateSession.Proxy = $WebSession.Proxy
            $candidateSession.MaximumRedirection = $WebSession.MaximumRedirection
            if ($WebSession.PSObject.Properties['MaximumRetryCount']) {
                $candidateSession.MaximumRetryCount = $WebSession.MaximumRetryCount
                $candidateSession.RetryIntervalInSeconds = $WebSession.RetryIntervalInSeconds
            }
        }
    }

    if ($isReset) {
        if (-not $PreviousConnection.Session) { throw 'Not connected to XDR.' }
        if ($TenantId -and $TenantId -ne $PreviousConnection.CacheTenantId) { throw 'Reset cannot change tenants.' }
        $TenantId = $PreviousConnection.CacheTenantId
        $RetainedBrowserProfilePath = $script:XdrRetainedBrowserProfilePath
        $candidateSession = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
        $candidateSession.UserAgent = $PreviousConnection.Session.UserAgent
        $cookies = $PreviousConnection.Session.Cookies.GetCookies($portalUri)
        foreach ($name in 'sccauth', 'XSRF-TOKEN') {
            if ($cookies[$name]) { $candidateSession.Cookies.Add($cookies[$name]) }
        }
    }
    if (-not $candidateSession) { return }

    $candidateHeaders = @{}
    $token = [Net.WebUtility]::UrlDecode($candidateSession.Cookies.GetCookies($portalUri)['xsrf-token'].Value)
    if (-not [string]::IsNullOrWhiteSpace($token) -and $token -notmatch '[\r\n]') {
        $candidateHeaders['X-XSRF-TOKEN'] = $token
    }
    if ($isReset) {
        $cached = Get-XdrCache -CacheKey XsrfToken -TenantId $TenantId -ExactTenant
        if ($cached.NotValidAfter -le [datetime]::Now -or $cached.Value -cne $token -or
            -not $PreviousConnection.Headers -or $PreviousConnection.Headers['X-XSRF-TOKEN'] -cne $token) {
            $candidateHeaders.Remove('X-XSRF-TOKEN')
        }
    } elseif ($VerifyTenant -or -not $TenantId) {
        $TenantId = Resolve-XdrPortalConnectionTenant -PortalUri $portalUri -WebSession $candidateSession -Headers $candidateHeaders -TenantId $TenantId
    }
    foreach ($key in $candidateSession.Headers.Keys) {
        if ($key -in 'x-tid', 'tenant-id' -and $candidateSession.Headers[$key] -ne $TenantId) {
            throw 'The supplied session conflicts with the requested tenant.'
        }
    }
    if ($TenantId) {
        $candidateHeaders['x-tid'] = $TenantId
        $candidateHeaders['tenant-id'] = $TenantId
    }

    Assert-XdrPortalConnection $PreviousConnection
    if (-not $isReset -and $PreviousConnection.Session) {
        $prior = $PreviousConnection.Session.Cookies.GetCookies($portalUri)['sccauth'].Value
        $next = $candidateSession.Cookies.GetCookies($portalUri)['sccauth'].Value
        if (-not $prior -or $prior -cne $next -or [object]::ReferenceEquals($WebSession, $PreviousConnection.Session)) {
            Clear-XdrCache -Verbose:$false
        }
    }

    # Publish the record and all compatibility projections before any host callbacks.
    $script:XdrConnection = @{
        Generation = $PreviousConnection.Generation + 1L
        BaseUrl = $PreviousConnection.BaseUrl
        TenantId = $TenantId
        Session = $candidateSession
        Headers = $candidateHeaders
        RetainedBrowserProfilePath = $RetainedBrowserProfilePath
    }
    $script:session = $candidateSession
    $script:headers = $candidateHeaders
    $script:XdrRetainedBrowserProfilePath = $RetainedBrowserProfilePath
    Set-XdrCache -CacheKey XdrTenantId -Value $TenantId -TTLMinutes 1440 -Verbose:$false
    if ($isReset) { return }
    if (-not $candidateHeaders['X-XSRF-TOKEN']) {
        Clear-XdrCache -CacheKey XsrfToken -TenantId $TenantId -ExactTenant -Verbose:$false
    }
    Set-XdrCache -CacheKey XsrfToken -Value $candidateHeaders['X-XSRF-TOKEN'] -TTLMinutes 5 -TenantId $TenantId -ExactTenant -Verbose:$false
    Write-Host "XDR Connection Settings created"
    Write-Host "You can now run other XDRInternals cmdlets to interact with the XDR portal."
}
