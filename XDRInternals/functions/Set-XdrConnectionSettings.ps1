function Set-XdrConnectionSettings {
    <#
    .SYNOPSIS
        Creates XDR connection settings using authentication cookies.

    .DESCRIPTION
        Creates global session and headers variables for XDR API calls using the provided
        sccauth value and optionally an XSRF token value. If xsrf is not provided, the
        function will bootstrap the session against security.microsoft.com to obtain
        XSRF-TOKEN automatically.

    .PARAMETER sccauth
        The sccauth cookie value from an authenticated session to security.microsoft.com.

    .PARAMETER xsrf
        The XSRF-TOKEN cookie value from an authenticated session to security.microsoft.com.
        If not provided, XSRF-TOKEN is obtained automatically using the provided sccauth
        and an initial request to security.microsoft.com.

    .PARAMETER TenantId
        The Tenant ID to use for XDR API requests. If not provided, the Tenant ID will be
        determined automatically from the XDR portal.

    .PARAMETER WebSession
        An optional WebRequestSession object to use for the requests. If not provided,
        a new session will be created.

    .PARAMETER ResetWebSession
        If specified, resets the existing WebSession by creating a new one while retaining
        the existing authentication cookies.

    .EXAMPLE
        Set-XdrConnectionSettings -sccauth "your_sccauth_value" -xsrf "your_xsrf_value"
        Creates XDR connection settings using the provided authentication cookies.

    .EXAMPLE
        Set-XdrConnectionSettings -sccauth "your_sccauth_value" -TenantId "your_tenant_id"
        Creates XDR connection settings and automatically obtains XSRF-TOKEN.

    .OUTPUTS
        String
        Returns a confirmation message when connection settings are created.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'ConnectionSettings is singular by design')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'No state is changed outside of the current session')]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory, ParameterSetName = 'Manual')]
        $SccAuth,

        [Parameter(ParameterSetName = 'Manual')]
        $Xsrf,

        $TenantId,

        [Parameter(Mandatory, ParameterSetName = 'Websession')]
        $WebSession,

        [Parameter(Mandatory, ParameterSetName = 'ResetWebSession')]
        [switch]$ResetWebSession
    )

    if ($PSCmdlet.ParameterSetName -eq 'ResetWebSession' -and -not $ResetWebSession) { return }
    Initialize-XdrPortalConnection @PSBoundParameters
}
