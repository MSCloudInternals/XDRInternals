# Only operator configuration selects the account. No tool accepts connection settings.
function Connect-Operator {
    if ($env:XDR_MCP_TENANT_ID -notmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z' -or
        $env:XDR_MCP_OPERATOR -notmatch '^[^@\s]+@[^@\s]+\z') { throw 'invalid_configuration' }
    if ($env:XDR_MCP_AUTH -eq 'browser') {
        Connect-XdrByBrowser -PrivateSession -ErrorAction Stop *> $null
    } elseif ($env:XDR_MCP_AUTH -eq 'software-passkey') {
        $keyFile = $env:XDR_MCP_PASSKEY_FILE
        if (-not [IO.Path]::IsPathFullyQualified($keyFile) -or -not (Test-Path -LiteralPath $keyFile -PathType Leaf)) {
            throw 'invalid_configuration'
        }
        if (-not $IsWindows -and ([int][IO.File]::GetUnixFileMode($keyFile) -band 63)) {
            throw 'invalid_configuration'
        }
        Connect-XdrBySoftwarePasskey -KeyFilePath $keyFile -TenantId $env:XDR_MCP_TENANT_ID -ErrorAction Stop *> $null
    } else { throw 'invalid_configuration' }
}

function Assert-Operator {
    # The normal module allows refresh retries. A silent refresh failure cannot
    # authorize a cached read here. Check freshness inside module scope only.
    try {
        $fresh = & $module {
            Update-XdrConnectionSettings -ErrorAction Stop
            $tenant = (Get-XdrPortalConnectionSnapshot -IncludeCacheScope -ValidateRouting).CacheTenantId
            $expires = (Get-XdrCache -CacheKey XsrfToken -TenantId $tenant -ExactTenant).NotValidAfter
            return $tenant -is [string] -and $tenant -eq $env:XDR_MCP_TENANT_ID -and $expires -gt (Get-Date)
        }
        if ($fresh -isnot [bool] -or -not $fresh) { throw 'expired' }
        $context = Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true' -ErrorAction Stop
    } catch {
        if ((Get-UpstreamErrorCode $_) -eq 'access_denied') { throw 'access_denied' }
        throw 'not_connected'
    }
    $auth = $context.AuthInfo
    if ($auth.TenantId -isnot [string] -or $auth.TenantId -ine $env:XDR_MCP_TENANT_ID -or
        $auth.UserName -isnot [string] -or $auth.UserName -ine $env:XDR_MCP_OPERATOR) { throw 'not_connected' }
}

function Get-UpstreamErrorCode {
    param($Failure)

    $exception = $Failure.Exception
    while ($null -ne $exception) {
        if ($null -ne $exception.Response -and $null -ne $exception.Response.StatusCode) {
            $statusCode = [int]$exception.Response.StatusCode
            if ($statusCode -eq 403) { return 'access_denied' }
            if ($statusCode -eq 401) { return 'not_connected' }
            if ($statusCode -eq 404) { return 'not_found' }
            return 'upstream_failed'
        }
        $exception = $exception.InnerException
    }
    if ($Failure.FullyQualifiedErrorId -like 'XdrIdentityUserNotFound*') { return 'not_found' }
    return 'upstream_failed'
}
