function Get-XdrIdentityIdentity {
    <#
    .SYNOPSIS
        Retrieves identities from Microsoft Defender for Identity.

    .DESCRIPTION
        Gets identities from Microsoft Defender for Identity with support for pagination,
        sorting, and search filtering.
        This function includes caching support with a 10-minute TTL to reduce API calls.

    .PARAMETER SortByField
        The field to sort results by. Valid values are "RepresentableName", "AccountDomain", and "CreatedDateTime".
        Default is "RepresentableName".

    .PARAMETER SortDirection
        The sort direction. Valid values are "Asc" (ascending) and "Dsc" (descending).
        Default is "Asc".

    .PARAMETER PageSize
        The number of identities to retrieve per page. Default is 20. Maximum is 500.

    .PARAMETER Skip
        The number of identities to skip. Used for pagination. Default is 0.

    .PARAMETER SearchText
        Text to search for in identities. Only non-special characters are allowed.

    .PARAMETER IdentityProvider
        Filters identities by identity provider. Valid values are "ActiveDirectory", "EntraID", and "Hybrid".
        Multiple values can be specified.

    .PARAMETER IdentityEnvironment
        Filters identities by primary identity provider. Valid values are "ActiveDirectory", "EntraID", and "Hybrid".
        Multiple values can be specified.

    .PARAMETER All
        Retrieves all identities by automatically paging through all results.
        When specified, PageSize and Skip parameters are ignored.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Get-XdrIdentityIdentity
        Retrieves the first 20 identities sorted by RepresentableName in ascending order.

    .EXAMPLE
        Get-XdrIdentityIdentity -SortByField CreatedDateTime -SortDirection Dsc
        Retrieves identities sorted by creation date in descending order (newest first).

    .EXAMPLE
        Get-XdrIdentityIdentity -PageSize 50 -Skip 100
        Retrieves 50 identities, skipping the first 100 (for pagination).

    .EXAMPLE
        Get-XdrIdentityIdentity -SearchText "admin"
        Retrieves identities matching the search text "admin".

    .EXAMPLE
        Get-XdrIdentityIdentity -SortByField AccountDomain -PageSize 100 -SearchText "contoso"
        Retrieves up to 100 identities containing "contoso", sorted by account domain.

    .EXAMPLE
        Get-XdrIdentityIdentity -IdentityProvider ActiveDirectory
        Retrieves identities from Active Directory only.

    .EXAMPLE
        Get-XdrIdentityIdentity -IdentityProvider ActiveDirectory, EntraID
        Retrieves identities from both Active Directory and Entra ID.

    .EXAMPLE
        Get-XdrIdentityIdentity -IdentityEnvironment ActiveDirectory
        Retrieves identities with Active Directory as primary identity provider.

    .EXAMPLE
        Get-XdrIdentityIdentity -IdentityEnvironment ActiveDirectory, EntraID
        Retrieves identities with Active Directory or Entra ID as primary identity provider.

    .EXAMPLE
        Get-XdrIdentityIdentity -SearchText "bob" -IdentityEnvironment ActiveDirectory
        Retrieves identities matching "bob" from Active Directory only.

    .EXAMPLE
        Get-XdrIdentityIdentity -Force
        Forces a fresh retrieval of identities, bypassing the cache.

    .EXAMPLE
        Get-XdrIdentityIdentity -All
        Retrieves all identities by automatically paging through all results.

    .EXAMPLE
        Get-XdrIdentityIdentity -All -SearchText "admin"
        Retrieves all identities matching "admin" by paging through all results.

    .OUTPUTS
        Object
        Returns the identities data from the API.
    #>
    [OutputType([System.Object[]])]
    [CmdletBinding(DefaultParameterSetName = 'Paged')]
    param (
        [Parameter()]
        [ValidateSet('RepresentableName', 'AccountDomain', 'CreatedDateTime')]
        [string]$SortByField = 'RepresentableName',

        [Parameter()]
        [ValidateSet('Asc', 'Dsc')]
        [string]$SortDirection = 'Asc',

        [Parameter(ParameterSetName = 'Paged')]
        [ValidateRange(1, 500)]
        [int]$PageSize = 20,

        [Parameter(ParameterSetName = 'Paged')]
        [int]$Skip = 0,

        [Parameter()]
        [ValidatePattern('^[a-zA-Z0-9\s]*$')]
        [string]$SearchText = '',

        [Parameter()]
        [ValidateSet('ActiveDirectory', 'EntraID', 'Hybrid')]
        [string[]]$IdentityProvider,

        [Parameter()]
        [ValidateSet('ActiveDirectory', 'EntraID', 'Hybrid')]
        [string[]]$IdentityEnvironment,

        [Parameter(ParameterSetName = 'All', Mandatory)]
        [switch]$All,

        [Parameter()]
        [switch]$Force
    )

    begin {
        function Assert-IdentityInventoryPage ($Response, [int]$RequestedSize) {
            if ($Response -isnot [System.Management.Automation.PSCustomObject] -or $Response.data -isnot [array] -or $Response.data.Length -gt $RequestedSize) {
                throw 'Invalid identity page. Expected a bounded data array.'
            }
            if ($null -ne $Response.error -or
                ($null -ne $Response.errors -and ($Response.errors -isnot [array] -or $Response.errors.Length -gt 0)) -or
                ($null -ne $Response.success -and ($Response.success -isnot [bool] -or -not $Response.success))) {
                throw 'The service returned an error envelope for the identity page.'
            }
            foreach ($identity in $Response.data) {
                if ($identity -isnot [System.Management.Automation.PSCustomObject] -or
                    ($null -ne $identity.ids -and $identity.ids -isnot [System.Management.Automation.PSCustomObject] -and $identity.ids -isnot [System.Collections.IDictionary])) {
                    throw 'Invalid identity page member.'
                }
            }
        }

        $connection = Initialize-XdrCollectionReadConnection
        $tenantId = $connection.TenantId
        $mdiHeaders = Get-XdrIdentityHeaders -IncludeTenantId:$false
        Assert-XdrPortalConnection -Connection $connection
        # Keep the public Dsc spelling while using the API's SortDirectionType value.
        $apiSortDirection = if ($SortDirection -eq 'Dsc') { 'Desc' } else { 'Asc' }
    }

    process {
        # Build filters first as they're needed for caching and API calls
        $filters = @{}

        # Add IdentityProvider filter if specified
        if ($PSBoundParameters.ContainsKey('IdentityProvider')) {
            Write-Verbose "Filtering by IdentityProvider: $($IdentityProvider -join ', ')"
            # Translate EntraID to AzureActiveDirectory for API
            $translatedIdentityProvider = $IdentityProvider | ForEach-Object {
                if ($_ -eq 'EntraID') { 'AzureActiveDirectory' } else { $_ }
            }
            $filters['IdentityProviders'] = @{
                has = @($translatedIdentityProvider)
            }
        }

        # Add IdentityEnvironment filter if specified
        if ($PSBoundParameters.ContainsKey('IdentityEnvironment')) {
            Write-Verbose "Filtering by IdentityEnvironment: $($IdentityEnvironment -join ', ')"
            # Translate EntraID to AzureActiveDirectory for API
            $translatedIdentityEnvironment = $IdentityEnvironment | ForEach-Object {
                if ($_ -eq 'EntraID') { 'AzureActiveDirectory' } else { $_ }
            }
            $filters['PrimaryIdentityProvider'] = @{
                eq = @($translatedIdentityEnvironment)
            }
        }

        # If All switch is specified, retrieve all identities through pagination
        if ($All) {
            Write-Verbose "Retrieving all identities with pagination"

            # Create cache key for All parameter
            $identityProviderKey = if ($PSBoundParameters.ContainsKey('IdentityProvider')) {
                ($IdentityProvider | Sort-Object) -join '-'
            } else {
                'All'
            }
            $primaryIdentityProviderKey = if ($PSBoundParameters.ContainsKey('IdentityEnvironment')) {
                ($IdentityEnvironment | Sort-Object) -join '-'
            } else {
                'All'
            }
            # Earlier inventory entries may have been cached before all offsets were read.
            $cacheKeySuffix = "All-v3-$SortByField-$SortDirection-$SearchText-$identityProviderKey-$primaryIdentityProviderKey"
            $cacheKey = "XdrIdentityIdentity-$cacheKeySuffix"

            $currentCacheValue = $null
            if (-not $Force) {
                Assert-XdrPortalConnection -Connection $connection
                $currentCacheValue = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
                Assert-XdrPortalConnection -Connection $connection
            }
            if (-not $Force -and $currentCacheValue.NotValidAfter -gt (Get-Date)) {
                Write-Verbose "Using cached XDR identities (All)"
                return $currentCacheValue.Value
            }

            Assert-XdrPortalConnection -Connection $connection
            $totalCount = Get-XdrIdentityIdentityCount -Filters $filters -SearchText $SearchText -Headers $mdiHeaders -WebSession $connection.Session
            Assert-XdrPortalConnection -Connection $connection
            Write-Verbose "Total identities to retrieve: $totalCount"
            if ($totalCount -eq 0) {
                $emptyResult = @()
                Set-XdrCache -CacheKey $cacheKey -TenantId $tenantId -Value $emptyResult -TTLMinutes 5
                Assert-XdrPortalConnection -Connection $connection
                return $emptyResult
            }

            # The service accepts a maximum request size of 500 but can return fewer rows.
            $pageSizeForAll = 500
            $allResults = [System.Collections.Generic.List[object]]::new()
            $seenAliases = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
            $aliasKeys = [System.Collections.Generic.List[string]]::new(5)
            $scalarAliases = @('aad', 'ad', 'sid', 'cloudSid')
            $rowIndex = 0

            # Every data page advances the offset. Confirm the end of a nonempty scan once.
            while ($true) {
                $currentSkip = $allResults.Count
                $remaining = $totalCount - $currentSkip
                $requestSize = if ($remaining -eq 0) { 1 } else { $pageSizeForAll }
                Write-Verbose "Retrieving page: Skip=$currentSkip, PageSize=$requestSize"

                # Build the request body for this page
                $body = @{
                    PageSize   = $requestSize
                    Skip       = $currentSkip
                    SortBy     = @{
                        Field     = $SortByField
                        Direction = $apiSortDirection
                    }
                    Filters    = $filters
                    SearchText = $SearchText
                }

                try {
                    $Uri = "https://security.microsoft.com/apiproxy/mdi/identity/userapiservice/identities"
                    Assert-XdrPortalConnection -Connection $connection
                    $result = Invoke-RestMethod -Uri $Uri -Method Post -ContentType "application/json" -Body ($body | ConvertTo-Json -Depth 10) -WebSession $connection.Session -Headers $mdiHeaders -ErrorAction Stop
                    Assert-XdrPortalConnection -Connection $connection
                    Assert-IdentityInventoryPage $result $requestSize
                    $pageData = $result.data
                    if ($pageData.Count -gt $remaining -or ($pageData.Count -eq 0 -and $remaining -gt 0)) {
                        throw "Identity page at offset $currentSkip is inconsistent with the declared total of $totalCount."
                    }
                    if ($remaining -eq 0) { break }

                    foreach ($identity in $pageData) {
                        $ids = $identity.ids
                        $aliasKeys.Clear()
                        foreach ($name in $scalarAliases) {
                            $alias = $ids.$name
                            if ($null -eq $alias) { continue }
                            if ($alias -isnot [string]) { throw "Invalid $name identifier at offset $currentSkip." }
                            if ([string]::IsNullOrWhiteSpace($alias)) { continue }
                            $alias = $alias.ToLowerInvariant()
                            if ($name -eq 'cloudSid') {
                                $aliasKeys.Add("sid:$alias")
                            } else {
                                $aliasKeys.Add("${name}:$alias")
                            }
                        }
                        $complex = $ids.complexId
                        if ($null -ne $complex) {
                            $saas = 0
                            $instance = 0
                            if (($complex -isnot [System.Management.Automation.PSCustomObject] -and $complex -isnot [System.Collections.IDictionary]) -or
                                $complex.id -isnot [string] -or [string]::IsNullOrWhiteSpace($complex.id) -or
                                ($complex.saas -isnot [int] -and $complex.saas -isnot [long] -and $complex.saas -isnot [string]) -or
                                ($complex.inst -isnot [int] -and $complex.inst -isnot [long] -and $complex.inst -isnot [string]) -or
                                -not [int]::TryParse([string]$complex.saas, [ref]$saas) -or $saas -lt 0 -or
                                -not [int]::TryParse([string]$complex.inst, [ref]$instance) -or $instance -lt 0) {
                                throw "Invalid complex identifier at offset $currentSkip."
                            }
                            # The identity lookup helper uses SaaS 11161, instance 0 for Entra object IDs.
                            if ($saas -eq 11161 -and $instance -eq 0) {
                                $aliasKeys.Add("aad:$($complex.id.ToLowerInvariant())")
                            } else {
                                $aliasKeys.Add("complex:${saas}:${instance}:$($complex.id)")
                            }
                        }
                        # Some inventory rows have none of these aliases. Keep those rows
                        # in service order and check for overlaps only on known aliases.
                        if ($aliasKeys.Count -eq 0 -and
                            ($identity.type -isnot [string] -or [string]::IsNullOrWhiteSpace($identity.type) -or
                                $identity.representableName -isnot [string] -or [string]::IsNullOrWhiteSpace($identity.representableName))) {
                            throw "Invalid identity page member without a stable identifier at offset $currentSkip."
                        }
                        foreach ($aliasKey in $aliasKeys) {
                            if ($seenAliases.ContainsKey($aliasKey)) {
                                if ($seenAliases[$aliasKey] -ne $rowIndex) {
                                    throw "Identity page at offset $currentSkip contains a duplicate identity."
                                }
                            } else {
                                $seenAliases.Add($aliasKey, $rowIndex)
                            }
                        }
                        $rowIndex++
                    }
                } catch {
                    Write-Error -Exception $_.Exception `
                        -ErrorId 'XdrIdentityIdentityRequestFailed' `
                        -Category ConnectionError `
                        -TargetObject $body `
                        -Message "Failed to retrieve identities: $($_.Exception.Message)"
                    return
                }

                $allResults.AddRange($pageData)
                Write-Verbose "Retrieved $($pageData.Count) identities (Total so far: $($allResults.Count))"
            }

            Write-Verbose "Completed retrieving all identities: $($allResults.Count) total"

            # Add type name for custom formatting
            foreach ($item in $allResults) {
                $item.PSObject.TypeNames.Insert(0, 'XdrIdentityIdentity')
            }

            # Cache the complete result
            $finalResult = $allResults.ToArray()
            Assert-XdrPortalConnection -Connection $connection
            Set-XdrCache -CacheKey $cacheKey -TenantId $tenantId -Value $finalResult -TTLMinutes 30
            Assert-XdrPortalConnection -Connection $connection

            return $finalResult
        }

        # Standard single-page retrieval with caching
        # Create cache key based on parameters
        $identityProviderKey = if ($PSBoundParameters.ContainsKey('IdentityProvider')) {
            ($IdentityProvider | Sort-Object) -join '-'
        } else {
            'All'
        }
        $primaryIdentityProviderKey = if ($PSBoundParameters.ContainsKey('IdentityEnvironment')) {
            ($IdentityEnvironment | Sort-Object) -join '-'
        } else {
            'All'
        }
        $cacheKeySuffix = "$SortByField-$SortDirection-$PageSize-$Skip-$SearchText-$identityProviderKey-$primaryIdentityProviderKey"
        $cacheKey = "XdrIdentityIdentity-$cacheKeySuffix"

        Assert-XdrPortalConnection -Connection $connection
        $currentCacheValue = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
        Assert-XdrPortalConnection -Connection $connection
        if (-not $Force -and $currentCacheValue.NotValidAfter -gt (Get-Date)) {
            Write-Verbose "Using cached XDR identities"
            return $currentCacheValue.Value
        } elseif ($Force) {
            Write-Verbose "Force parameter specified, bypassing cache"
            Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
        } else {
            Write-Verbose "XDR identities cache is missing or expired"
        }

        # Build the request body
        $body = @{
            PageSize   = $PageSize
            Skip       = $Skip
            SortBy     = @{
                Field     = $SortByField
                Direction = $apiSortDirection
            }
            Filters    = $filters
            SearchText = $SearchText
        }

        try {
            $Uri = "https://security.microsoft.com/apiproxy/mdi/identity/userapiservice/identities"
            Write-Verbose "Retrieving XDR identities (SortBy: $SortByField $SortDirection, PageSize: $PageSize, Skip: $Skip, SearchText: '$SearchText', IdentityProvider: '$identityProviderKey', IdentityEnvironment: '$primaryIdentityProviderKey')"
            Assert-XdrPortalConnection -Connection $connection
            $result = Invoke-RestMethod -Uri $Uri -Method Post -ContentType "application/json" -Body ($body | ConvertTo-Json -Depth 10) -WebSession $connection.Session -Headers $mdiHeaders -ErrorAction Stop
            Assert-XdrPortalConnection -Connection $connection
            Assert-IdentityInventoryPage $result $PageSize
            $result = $result.data
        } catch {
            Write-Error -Exception $_.Exception `
                -ErrorId 'XdrIdentityIdentityRequestFailed' `
                -Category ConnectionError `
                -TargetObject $body `
                -Message "Failed to retrieve identities: $($_.Exception.Message)"
            return
        }

        # Add type name for custom formatting
        foreach ($item in $result) {
            $item.PSObject.TypeNames.Insert(0, 'XdrIdentityIdentity')
        }

        Assert-XdrPortalConnection -Connection $connection
        Set-XdrCache -CacheKey $cacheKey -TenantId $tenantId -Value $result -TTLMinutes 10
        Assert-XdrPortalConnection -Connection $connection
        return $result
    }

    end {

    }
}
