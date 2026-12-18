function Get-XdrEndpointOnboardingActivator {
    <#
    .SYNOPSIS
        Lists Defender for Endpoint Windows onboarding activator metadata.

    .DESCRIPTION
        Gets the visible or hidden Windows onboarding activator metadata from the
        Defender portal. Each list is cached independently per tenant for 30 minutes.
        The cmdlet emits one ordered dictionary per row. Use @() to collect the rows
        into an array, including for an empty list. If keys differ only by case, use
        exact-case bracket access such as $_['Name'] to select the intended key.

    .PARAMETER Hidden
        Retrieves the hidden list.

    .PARAMETER Force
        Refreshes the selected tenant and list cache entry.

    .EXAMPLE
        $hidden = @(Get-XdrEndpointOnboardingActivator -Hidden -Force)

    .EXAMPLE
        Get-XdrEndpointOnboardingActivator | Where-Object { $_['Name'] -eq 'Example' }

    .OUTPUTS
        System.Management.Automation.OrderedHashtable
        Returns metadata rows with the original JSON key order, casing, and values.
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.OrderedHashtable])]
    param (
        [Parameter()]
        [switch]$Hidden,

        [Parameter()]
        [switch]$Force
    )

    begin {
        Update-XdrConnectionSettings
    }

    process {
        $connection = Get-XdrPortalConnectionSnapshot
        if ($null -eq $connection.Session -or [string]::IsNullOrWhiteSpace($connection.TenantId) -or
            $connection.TenantId -ne $connection.TenantHeader) {
            throw 'An active Defender portal connection with matching tenant headers is required.'
        }

        if ($Hidden) {
            $uri = 'https://security.microsoft.com/apiproxy/mtp/packages/DownloadOnboardingWindowsActivator/ListHidden'
            $cacheKey = 'GetXdrEndpointOnboardingActivatorListHidden'
        } else {
            $uri = 'https://security.microsoft.com/apiproxy/mtp/packages/DownloadOnboardingWindowsActivator/List'
            $cacheKey = 'GetXdrEndpointOnboardingActivatorList'
        }

        $tenantId = $connection.TenantId
        if ($Force) {
            Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
        } else {
            $cached = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
            if ($cached.NotValidAfter -gt (Get-Date)) {
                Assert-XdrPortalConnection -Connection $connection
                return $cached.Value
            }
        }

        $response = Invoke-XdrIsolatedHttpRequest -Request @{
            Uri = $uri
            Method = 'Get'
            WebSession = $connection.Session
            Headers = $connection.Headers
        } -Send {
            param($Request)
            try {
                Microsoft.PowerShell.Utility\Invoke-WebRequest @Request -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Ignore
            } catch {
                return
            }
        }

        if ($null -eq $response) {
            throw 'The Windows onboarding activator list request failed.'
        }
        if ($response.StatusCode -ne 200) {
            throw "The Windows onboarding activator list request returned HTTP $([int]$response.StatusCode)."
        }

        $content = $response.Content
        # ConvertFrom-Json can accept truncated arrays and trailing commas.
        if ([string]::IsNullOrWhiteSpace($content) -or -not (Test-Json -Json $content -ErrorAction Ignore)) {
            throw 'The Windows onboarding activator list returned invalid JSON.'
        }
        $result = ConvertFrom-Json -InputObject $content -AsHashtable -NoEnumerate -DateKind String -ErrorAction Ignore

        if ($result -isnot [array]) {
            throw 'Expected an array of Windows onboarding activator metadata objects.'
        }
        foreach ($entry in $result) {
            if ($entry -isnot [System.Collections.IDictionary]) {
                throw 'Expected an array of Windows onboarding activator metadata objects.'
            }
        }

        Assert-XdrPortalConnection -Connection $connection
        Set-XdrCache -CacheKey $cacheKey -Value $result -TTLMinutes 30 -TenantId $tenantId
        return $result
    }
}
