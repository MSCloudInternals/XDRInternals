function Get-XdrConfigurationAccount {
    <#
    .SYNOPSIS
        Retrieves Microsoft Defender XDR Account settings.

    .DESCRIPTION
        Reads Microsoft Defender XDR > Account in the Defender portal. Returns one
        object with the original JSON key casing, order, and values, including any
        additional fields. Explicit null values and omitted keys are preserved.
        Verified settings are cached per tenant for 30 minutes.

    .PARAMETER Force
        Refreshes the Account settings cache for the active tenant.

    .EXAMPLE
        Get-XdrConfigurationAccount

    .EXAMPLE
        (Get-XdrConfigurationAccount -Force)['GeoRegion']

    .OUTPUTS
        System.Management.Automation.OrderedHashtable
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.OrderedHashtable])]
    param (
        [Parameter()]
        [switch]$Force
    )

    Update-XdrConnectionSettings
    $connection = Get-XdrPortalConnectionSnapshot
    $tenantId = $connection.TenantId
    if ($null -eq $connection.Session -or [string]::IsNullOrWhiteSpace($tenantId) -or $tenantId -ne $connection.TenantHeader) {
        throw 'An active Defender portal connection with matching tenant headers is required.'
    }

    $cacheKey = 'GetXdrConfigurationAccount'
    if ($Force) {
        Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
    } else {
        $cached = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
        if ($cached.NotValidAfter -gt (Get-Date)) {
            Assert-XdrPortalConnection -Connection $connection
            return $cached.Value
        }
    }

    $uri = 'https://security.microsoft.com/apiproxy/mtp/settings/GetUserSettings'
    $response = Invoke-XdrIsolatedHttpRequest -Request @{
        Uri = $uri
        Method = 'Get'
        WebSession = $connection.Session
        Headers = $connection.Headers
    } -Send {
        param($Request)
        # Invoke-WebRequest merges explicit headers into the supplied session.
        $session = $Request.WebSession
        $originalHeaders = $session.Headers
        try {
            $session.Headers = [System.Collections.Generic.Dictionary[string, string]]::new(
                $originalHeaders, $originalHeaders.get_Comparer()
            )
            Microsoft.PowerShell.Utility\Invoke-WebRequest @Request -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Ignore
        } catch {
            return
        } finally {
            $session.Headers = $originalHeaders
        }
    }

    if ($null -eq $response) {
        throw 'The Defender XDR Account settings request failed.'
    }
    if ($response.StatusCode -ne 200) {
        throw "The Defender XDR Account settings request returned HTTP $([int]$response.StatusCode)."
    }

    $content = $response.Content
    if ([string]::IsNullOrWhiteSpace($content) -or -not (Test-Json -Json $content -ErrorAction Ignore)) {
        throw 'The Defender XDR Account settings response contained invalid JSON.'
    }

    $settings = ConvertFrom-Json -InputObject $content -AsHashtable -NoEnumerate -DateKind String -ErrorAction Ignore
    if ($settings -isnot [System.Collections.IDictionary]) {
        throw 'Expected a Defender XDR Account settings object.'
    }
    $knownSettings = 'GeoRegion', 'RetentionPolicy', 'MinEndpoints', 'MaxEndpoints',
        'CommunicationsAndMedia', 'FinancialServices', 'ManufacturingAndResources',
        'PublicSector', 'RetailConsumerProductsAndService'
    $hasKnownSetting = $false
    foreach ($key in $settings.get_Keys()) {
        $value = $settings[$key]
        if (($key -eq 'error' -and $null -ne $value) -or ($key -eq 'success' -and $value -is [bool] -and -not $value)) {
            throw 'The Defender XDR Account settings response reported a failure.'
        }
        if ($knownSettings.Contains($key)) {
            $hasKnownSetting = $true
        }
    }
    if (-not $hasKnownSetting) {
        throw 'The Defender XDR Account settings response contained no recognized settings.'
    }

    Assert-XdrPortalConnection -Connection $connection
    Set-XdrCache -CacheKey $cacheKey -Value $settings -TTLMinutes 30 -TenantId $tenantId
    return $settings
}
