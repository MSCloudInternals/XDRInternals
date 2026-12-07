function Connect-XdrByEstsCookie {
    <#
    .SYNOPSIS
        Establishes an authenticated session to the Microsoft Defender XDR portal.

    .DESCRIPTION
        Connects to security.microsoft.com using an ESTSAUTH cookie value to establish
        an authenticated web session. This function creates global session and headers variables
        that can be used by other XDR cmdlets to interact with the portal APIs.

        You can provide the cookie value as either a plain string or as a secure string.

    .PARAMETER EstsAuthCookieValue
        The ESTSAUTH cookie value from an authenticated browser session as a plain string.
        Use this parameter set when you have the cookie as a plain text value.

    .PARAMETER SecureEstsAuthCookieValue
        The ESTSAUTH cookie value from an authenticated browser session as a secure string.
        Use this parameter set when you want to pass the cookie value securely (e.g., from credential object).

    .PARAMETER TenantId
        The Tenant ID to use for the connection. If not provided, the default tenant will be used.

    .PARAMETER UserAgent
        The User-Agent string to use for the web requests. By default, uses the value returned by Get-XdrDefaultUserAgent.

    .EXAMPLE
        Connect-XdrByEstsCookie -EstsAuthCookieValue "your_cookie_value_here"
        Connects to the XDR portal using the provided authentication cookie as plain text.

    .EXAMPLE
        $secureCookie = ConvertTo-SecureString -String "your_cookie_value_here" -AsPlainText -Force
        Connect-XdrByEstsCookie -SecureEstsAuthCookieValue $secureCookie
        Connects to the XDR portal using the provided authentication cookie as a secure string.

    .EXAMPLE
        Read-Host -AsSecureString "Enter ESTSAUTH cookie" | Connect-XdrByEstsCookie
        Prompts for the cookie value securely via pipeline and connects to the XDR portal.

    .OUTPUTS
        String
        Returns a confirmation message when successfully connected.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
    [CmdletBinding(DefaultParameterSetName = 'PlainText')]
    param (
        [Parameter(Mandatory, ParameterSetName = 'PlainText', ValueFromPipeline)]
        [string]$EstsAuthCookieValue,

        [Parameter(Mandatory, ParameterSetName = 'SecureString', ValueFromPipeline)]
        [System.Security.SecureString]$SecureEstsAuthCookieValue,

        [Parameter(ParameterSetName = 'PlainText')]
        [Parameter(ParameterSetName = 'SecureString')]
        [string]$TenantId,

        [Parameter(ParameterSetName = 'PlainText')]
        [Parameter(ParameterSetName = 'SecureString')]
        [string]$UserAgent = (Get-XdrDefaultUserAgent)
    )

    process {
        # Convert secure string to plain text if provided
        if ($PSCmdlet.ParameterSetName -eq 'SecureString') {
            #$EstsAuthCookieValue = [System.Net.NetworkCredential]::new('', $SecureEstsAuthCookieValue).Password
            $ssPtr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureEstsAuthCookieValue)
            try {
                $EstsAuthCookieValue = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($ssPtr)
            } finally {
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ssPtr)
            }
        }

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
        if ($TenantId) {
            $SecurityPortalUri = "https://security.microsoft.com/" + "?tid=$TenantId"
        } else {
            $SecurityPortalUri = "https://security.microsoft.com/"
        }
        Write-Verbose "Initiating authentication flow to $SecurityPortalUri"
        $SecurityPortal = Invoke-WebRequest -UseBasicParsing -ErrorAction SilentlyContinue -WebSession $session -Method Get -Uri $SecurityPortalUri -Verbose:$false

        $body = Get-XdrSecurityPortalFormBody -Response $SecurityPortal
        if (-not $body) {
            $authState = Get-XdrAuthStateFromResponse -Response $SecurityPortal
            if ([string]$authState.sErrorCode -eq '50058') {
                throw 'Session information is not sufficient for single-sign-on. Please use a incognito/private browsing session to obtain a new ESTSAUTH cookie value.'
            }
            if ($authState.sErrorCode -is [string] -and $authState.sErrorCode -cmatch '\A[0-9]{5,8}\z') {
                throw "Authentication flow failed with error code: $($authState.sErrorCode). Please verify the ESTSAUTH cookie value."
            }
            throw 'Failed to complete authentication flow. Please verify the ESTSAUTH cookie value.'
        }

        $null = Complete-XdrSecurityPortalFormPost -Body $body -Session $session -PortalUri $SecurityPortalUri
        Write-Host "Successfully obtained XDR session cookies."
        # Save session and headers in script scope
        Set-XdrConnectionSettings -WebSession $session
    }
}