function Get-XdrEndpointOnboardingActivator {
    <#
    .SYNOPSIS
        Lists Defender for Endpoint Windows onboarding activator metadata.

    .DESCRIPTION
        Gets the visible or hidden Windows onboarding activator metadata from the
        Defender portal. Each list is cached independently per tenant for 30 minutes.

    .PARAMETER Hidden
        Retrieves the hidden list.

    .PARAMETER Force
        Refreshes the selected tenant and list cache entry.

    .EXAMPLE
        Get-XdrEndpointOnboardingActivator -Hidden -Force

    .OUTPUTS
        Object[]
        Returns the metadata array, which can be empty. Entries preserve the JSON keys and values.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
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
                return ,$cached.Value
            }
        }

        $session = $connection.Session
        $previousRedirectLimit = $session.MaximumRedirection
        try {
            $response = Invoke-WebRequest -Uri $uri -Method Get -WebSession $session -Headers $connection.Headers `
                -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Stop -Verbose:$false -Debug:$false
        } catch {
            throw 'The Windows onboarding activator list request failed.'
        } finally {
            $session.MaximumRedirection = $previousRedirectLimit
        }

        if ($response.StatusCode -ne 200) {
            throw "The Windows onboarding activator list request returned HTTP $([int]$response.StatusCode)."
        }

        try {
            $result = ConvertFrom-Json -InputObject $response.Content -AsHashtable -NoEnumerate -DateKind String -ErrorAction Stop
        } catch {
            throw 'The Windows onboarding activator list returned invalid JSON.'
        }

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
        return ,$result
    }
}
