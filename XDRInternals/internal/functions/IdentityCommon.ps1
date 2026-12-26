function Get-XdrIdentityHeaders {
    <#
    .SYNOPSIS
        Builds request headers for MDI identity API calls.

    .DESCRIPTION
        Clones the current XDR session headers and appends the additional headers
        required by MDI identity APIs. Tenant headers are added from cache when
        available.

    .PARAMETER Package
        Header value for m-package.

    .PARAMETER Type
        Header value for m-type.

    .PARAMETER Name
        Header value for m-name.

    .PARAMETER ComponentName
        Header value for m-componentName.

    .PARAMETER ClientPage
        Header value for x-clientpage.

    .PARAMETER AcceptLanguage
        Header value for accept-language.

    .PARAMETER IncludeTenantId
        If true, adds tenant-id (and x-tid when missing) from cached tenant context.

    .EXAMPLE
        Get-XdrIdentityHeaders

        Returns default MDI identity headers merged with current XDR session headers.

    .EXAMPLE
        Get-XdrIdentityHeaders -Package 'identities' -Name 'TimelinePage' -ClientPage 'timeline@msec-identities'

        Returns headers customized for an identity timeline request.

    .OUTPUTS
        Hashtable
    #>
    [OutputType([System.Collections.Hashtable])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Headers is a collection of HTTP header values.')]
    [CmdletBinding()]
    param(
        [Parameter()]
        [string]$Package = 'identities',

        [Parameter()]
        [string]$Type = 'Page',

        [Parameter()]
        [string]$Name = 'UserPageRouteResolver[identities]',

        [Parameter()]
        [string]$ComponentName = 'UserPageRouteResolver',

        [Parameter()]
        [string]$ClientPage = 'user@msec-identities',

        [Parameter()]
        [string]$AcceptLanguage = 'en-us',

        [Parameter()]
        [bool]$IncludeTenantId = $true
    )

    process {
        if ($null -eq $ExecutionContext.SessionState.PSVariable.GetValue('script:headers')) {
            throw 'XDR connection headers are not initialized. Run Set-XdrConnectionSettings first.'
        }

        $mdiHeaders = @{}
        foreach ($key in $script:headers.Keys) {
            $mdiHeaders[$key] = $script:headers[$key]
        }

        if ($IncludeTenantId) {
            $tenantId = $null
            $tenantIdCache = Get-XdrCache -CacheKey 'XdrTenantId' -ErrorAction SilentlyContinue
            if ($null -ne $tenantIdCache) {
                if ($tenantIdCache -is [string]) {
                    $tenantId = $tenantIdCache
                } elseif ($tenantIdCache.PSObject.Properties['Value']) {
                    $tenantId = [string]$tenantIdCache.Value
                }
            }

            if (-not [string]::IsNullOrWhiteSpace($tenantId)) {
                $mdiHeaders['tenant-id'] = $tenantId
                if (-not $mdiHeaders.ContainsKey('x-tid')) {
                    $mdiHeaders['x-tid'] = $tenantId
                }
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($AcceptLanguage)) {
            $mdiHeaders['accept-language'] = $AcceptLanguage
        }
        if (-not [string]::IsNullOrWhiteSpace($Package)) {
            $mdiHeaders['m-package'] = $Package
        }
        if (-not [string]::IsNullOrWhiteSpace($Type)) {
            $mdiHeaders['m-type'] = $Type
        }
        if (-not [string]::IsNullOrWhiteSpace($Name)) {
            $mdiHeaders['m-name'] = $Name
        }
        if (-not [string]::IsNullOrWhiteSpace($ComponentName)) {
            $mdiHeaders['m-componentName'] = $ComponentName
        }
        if (-not [string]::IsNullOrWhiteSpace($ClientPage)) {
            $mdiHeaders['x-clientpage'] = $ClientPage
        }

        return $mdiHeaders
    }
}

function Get-XdrIdentityIdentityCount {
    <#
    .SYNOPSIS
        Retrieves the total count of identities matching the specified filters.

    .DESCRIPTION
        Gets the total count of identities from Microsoft Defender for Identity based on the provided filters and search text.
        This is an internal function used for pagination support.

    .PARAMETER Filters
        The filters to apply when counting identities.

    .PARAMETER SearchText
        Text to search for in identities.

    .PARAMETER Headers
        The identity request headers captured for the inventory scan.

    .PARAMETER WebSession
        The web session captured for the inventory scan.

    .EXAMPLE
        Get-XdrIdentityIdentityCount -Filters @{} -SearchText "" -Headers (Get-XdrIdentityHeaders) -WebSession $script:session
        Gets the total count of all identities.

    .EXAMPLE
        Get-XdrIdentityIdentityCount -Filters @{ IdentityProviders = @{ has = @('ActiveDirectory') } } -SearchText "admin" -Headers (Get-XdrIdentityHeaders) -WebSession $script:session
        Gets the count of Active Directory identities matching "admin".
    #>
    [OutputType([int])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [hashtable]$Filters,

        [Parameter()]
        [string]$SearchText = '',

        [Parameter(Mandatory)]
        [hashtable]$Headers,

        [Parameter(Mandatory)]
        [AllowNull()]
        [Microsoft.PowerShell.Commands.WebRequestSession]$WebSession
    )

    process {
        $body = @{
            Filters    = $Filters
            SearchText = $SearchText
        }

        try {
            $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mdi/identity/userapiservice/identities/count"
            Write-Verbose "Retrieving XDR identity count (SearchText: '$SearchText')"
            $response = Invoke-XdrPortalRequest -Uri $uri -Method Post -ContentType 'application/json' -Body ($body | ConvertTo-Json -Depth 10) -WebSession $WebSession -Headers $Headers -ErrorAction Stop
        } catch {
            Write-Error -Exception $_.Exception `
                -ErrorId 'XdrIdentityIdentityCountRequestFailed' `
                -Category ConnectionError `
                -TargetObject $body `
                -Message "Failed to retrieve XDR identity count: $($_.Exception.Message)"
            throw
        }

        $candidates = ,$response
        if ($response -is [System.Management.Automation.PSCustomObject] -or $response -is [System.Collections.IDictionary]) {
            $candidates = @(
                foreach ($name in 'count', 'totalCount', 'value') {
                    if ($response -is [System.Collections.IDictionary]) {
                        if ($response.Contains($name)) { ,$response[$name] }
                    } elseif ($response.PSObject.Properties[$name]) {
                        ,$response.PSObject.Properties[$name].Value
                    }
                }
            )
            if ($null -ne $response.error -or
                ($null -ne $response.errors -and ($response.errors -isnot [array] -or $response.errors.Length -gt 0)) -or
                ($null -ne $response.success -and ($response.success -isnot [bool] -or -not $response.success))) {
                $candidates = @()
            }
        }

        $count = $null
        foreach ($candidate in $candidates) {
            $parsed = 0
            if (($candidate -isnot [int] -and $candidate -isnot [long] -and $candidate -isnot [string]) -or
                -not [int]::TryParse([string]$candidate, [ref]$parsed) -or $parsed -lt 0 -or
                ($null -ne $count -and $count -ne $parsed)) {
                $count = $null
                break
            }
            $count = $parsed
        }
        if ($null -eq $count) {
            Write-Error -ErrorId 'XdrIdentityIdentityCountInvalidResponse' -Category InvalidResult -Message 'Expected a consistent nonnegative integer identity count.' -ErrorAction Stop
        }

        return $count
    }
}

function Get-XdrIdentityHealthCollection {
    <#
    .SYNOPSIS
        Reads and caches a complete Defender for Identity health collection.
    .DESCRIPTION
        Buffers records until all pages have been validated.
    .PARAMETER Connection
        Snapshot of the active portal connection.
    .PARAMETER Uri
        Initial portal collection URI.
    .PARAMETER CacheKey
        Cache key for this collection.
    .PARAMETER Force
        Clears the cached collection before reading.
    .PARAMETER MaxPages
        Maximum number of pages to request.
    .EXAMPLE
        Get-XdrIdentityHealthCollection -Connection $connection -Uri $uri -CacheKey XdrIdentitySensor
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param (
        [Parameter(Mandatory)]
        [pscustomobject]$Connection,
        [Parameter(Mandatory)]
        [uri]$Uri,
        [Parameter(Mandatory)]
        [string]$CacheKey,
        [switch]$Force,
        [ValidateRange(1, 1000)]
        [int]$MaxPages = 1000
    )

    $cache = @{ CacheKey = $CacheKey; TenantId = $Connection.TenantId; ExactTenant = $true }
    Assert-XdrPortalConnection -Connection $Connection
    if ($Force) {
        Clear-XdrCache @cache
    } else {
        $cached = Get-XdrCache @cache -ErrorAction SilentlyContinue
        if ($cached.NotValidAfter -gt (Get-Date)) {
            Assert-XdrPortalConnection -Connection $Connection
            return $cached.Value
        }
    }

    $items = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $pageUri = $Uri
    $total = $null
    while ($true) {
        if ($seen.Count -ge $MaxPages -or -not $seen.Add($pageUri.AbsoluteUri)) {
            throw 'Identity health pagination repeated a link or exceeded the page limit.'
        }
        Assert-XdrPortalConnection -Connection $Connection
        $page = Invoke-XdrPortalRequest -Uri $pageUri.AbsoluteUri -Method Get -WebSession $Connection.Session -Headers $Connection.Headers.Clone() -TimeoutSeconds 30 -ErrorAction Stop
        Assert-XdrPortalConnection -Connection $Connection
        if ($page -is [System.Collections.IList] -or $page.value -isnot [System.Collections.IList] -or $page.error -or $page.isPartial) {
            throw 'Invalid or partial identity health response.'
        }
        if ($null -ne $page.'@odata.count') {
            $count = Get-XdrPortalPageCount -Response $page -CountProperty '@odata.count' -DisplayName $CacheKey -PageIndex $seen.Count
            if ($null -ne $total -and $total -ne $count) {
                throw 'Identity health collection count changed during retrieval.'
            }
            $total = $count
        }
        foreach ($item in $page.value) {
            if ($item -isnot [System.Management.Automation.PSCustomObject] -and $item -isnot [System.Collections.IDictionary]) {
                throw 'Invalid identity health record.'
            }
            $items.Add($item)
        }

        $link = $page.'@odata.nextLink'
        if ($null -eq $link -or ($link -is [string] -and $link.Length -eq 0)) { break }
        $next = $null
        if ($link -isnot [string] -or [string]::IsNullOrWhiteSpace($link) -or
            -not [uri]::TryCreate($pageUri, $link, [ref]$next) -or
            $next.Scheme -ne 'https' -or $next.Authority -ne $Uri.Authority -or
            $next.UserInfo -or $next.Fragment -or $next.AbsolutePath -cne $Uri.AbsolutePath) {
            throw 'Invalid identity health continuation link.'
        }
        $pageUri = $next
    }

    if ($null -ne $total -and $items.Count -ne $total) {
        throw 'Incomplete identity health collection.'
    }
    $records = $items.ToArray()
    Set-XdrCache @cache -Value $records -TTLMinutes 5
    return $records
}
