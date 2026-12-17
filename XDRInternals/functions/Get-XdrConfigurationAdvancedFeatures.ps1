function Get-XdrConfigurationAdvancedFeatures {
    <#
    .SYNOPSIS
        Retrieves advanced feature settings for the Microsoft Defender XDR service.

    .DESCRIPTION
        Reads the settings shown under Microsoft Defender XDR > Advanced features
        in the Defender portal. Returns one object with the original JSON keys and values,
        including additional fields returned by the service. The response must contain
        at least one recognized setting. Recognized values can be Boolean or null.
        Explicit null values and omitted keys are preserved. Settings are cached per
        tenant for 30 minutes.

    .PARAMETER Force
        Refreshes the advanced feature settings cache for the active tenant.

    .EXAMPLE
        Get-XdrConfigurationAdvancedFeatures

    .EXAMPLE
        (Get-XdrConfigurationAdvancedFeatures -Force)['SurfaceAlertDesc']

    .OUTPUTS
        System.Management.Automation.OrderedHashtable
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Advanced features is the portal setting name')]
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

    $cacheKey = 'GetXdrConfigurationAdvancedFeatures'
    if ($Force) {
        Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
    } else {
        $cached = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
        if ($cached.NotValidAfter -gt (Get-Date)) {
            Assert-XdrPortalConnection -Connection $connection
            return $cached.Value
        }
    }

    $uri = 'https://security.microsoft.com/apiproxy/mtp/settings/mtpAdvancedFeaturesSetting'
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
        throw 'The Defender XDR advanced features request failed.'
    }
    if ($response.StatusCode -ne 200) {
        throw "The Defender XDR advanced features request returned HTTP $([int]$response.StatusCode)."
    }

    $content = $response.Content
    if ([string]::IsNullOrWhiteSpace($content) -or -not (Test-Json -Json $content -ErrorAction Ignore)) {
        throw 'The Defender XDR advanced features response contained invalid JSON.'
    }

    $settings = ConvertFrom-Json -InputObject $content -AsHashtable -NoEnumerate -DateKind String -ErrorAction Ignore
    if ($settings -isnot [System.Collections.IDictionary]) {
        throw 'Expected a Defender XDR advanced features settings object.'
    }
    $knownSettings = 'RedirectAlertsToAttackStory', 'IsEnhancedTelemetryEnabled',
        'ExcludeSentinelAlertsFromXDRCorrelation', 'SurfaceAlertDesc', 'UseCasesOverIncidents'
    $hasKnownSetting = $false
    foreach ($key in $settings.get_Keys()) {
        $value = $settings[$key]
        if (($key -eq 'error' -and $null -ne $value) -or ($key -eq 'success' -and $value -is [bool] -and -not $value)) {
            throw 'The Defender XDR advanced features response reported a failure.'
        }
        if ($knownSettings.Contains($key)) {
            if ($null -ne $value -and $value -isnot [bool]) {
                throw 'The Defender XDR advanced features response contained a setting that was neither Boolean nor null.'
            }
            $hasKnownSetting = $true
        }
    }
    if (-not $hasKnownSetting) {
        throw 'The Defender XDR advanced features response contained no recognized settings.'
    }

    Assert-XdrPortalConnection -Connection $connection
    Set-XdrCache -CacheKey $cacheKey -Value $settings -TTLMinutes 30 -TenantId $tenantId
    return $settings
}
