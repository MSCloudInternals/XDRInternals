function Get-XdrCache {
    <#
    .SYNOPSIS
        Retrieves a cached value from the XDR cache store.

    .DESCRIPTION
        Gets a cached value based on the provided cache key. Returns the cached object which includes the Value and NotValidAfter properties.
        Supports multi-tenant caching by incorporating the tenant ID into the cache key.

    .PARAMETER CacheKey
        The unique key to identify the cached item.

    .PARAMETER TenantId
        The Tenant ID to use for the cache key. If not provided, defaults to the currently cached tenant ID.
        This enables multi-tenant caching support.

    .PARAMETER ExactTenant
        Uses the supplied tenant key exactly. An empty TenantId selects the unscoped key.
    .EXAMPLE
        Get-XdrCache -CacheKey "XdrEndpointDeviceModels"
        Retrieves the cached device models for the current tenant if they exist.

    .EXAMPLE
        Get-XdrCache -CacheKey "XdrEndpointDeviceModels" -TenantId "12345678-1234-1234-1234-123456789012"
        Retrieves the cached device models for a specific tenant.

    .EXAMPLE
        $cache = Get-XdrCache -CacheKey "XdrEndpointDeviceModels" -ErrorAction SilentlyContinue
        if ($cache.NotValidAfter -gt (Get-Date)) { return $cache.Value }
        Retrieves cached data and checks if it's still valid.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$CacheKey,

        [Parameter()]
        [string]$TenantId,

        [switch]$ExactTenant
    )

    process {
        # Get current tenant ID if not provided and cache key is not XdrTenantId itself
        if (-not $ExactTenant -and -not $TenantId -and $CacheKey -ne "XdrTenantId") {
            $cachedTenantId = Get-XdrCache -CacheKey "XdrTenantId" -ErrorAction SilentlyContinue
            if ($cachedTenantId) {
                $TenantId = $cachedTenantId.Value
                Write-Verbose "Using cached tenant ID: $TenantId"
            }
        }

        # Build the full cache key with tenant ID prefix
        $fullCacheKey = if ($TenantId) {
            "${TenantId}_${CacheKey}"
        } else {
            $CacheKey
        }

        if (-not $script:XdrCacheStore) {
            Write-Verbose "Cache store does not exist"
            throw "Cache store is not initialized. Cache key '$fullCacheKey' not found."
        }

        if ($script:XdrCacheStore.ContainsKey($fullCacheKey)) {
            Write-Verbose "Cache hit for key: $fullCacheKey"
            return $script:XdrCacheStore[$fullCacheKey]
        } else {
            Write-Verbose "Cache miss for key: $fullCacheKey"
        }
    }
}

function Set-XdrCache {
    <#
    .SYNOPSIS
        Sets a value in the XDR cache store with a time-to-live (TTL).

    .DESCRIPTION
        Stores a value in the cache with a specified cache key and TTL in minutes. The cached object includes the value and an expiration timestamp.
        Supports multi-tenant caching by incorporating the tenant ID into the cache key.
        Null values are skipped to avoid persisting empty cache entries that mask subsequent refresh attempts.

    .PARAMETER CacheKey
        The unique key to identify the cached item.

    .PARAMETER Value
        The value to store in the cache. If the value is $null, the cache write is skipped.

    .PARAMETER TTLMinutes
        The time-to-live in minutes for the cached item. After this time, the cache is considered expired.

    .PARAMETER TenantId
        The Tenant ID to use for the cache key. If not provided, defaults to the currently cached tenant ID.
        This enables multi-tenant caching support.

    .PARAMETER ExactTenant
        Uses the supplied tenant key exactly. An empty TenantId selects the unscoped key.
    .EXAMPLE
        Set-XdrCache -CacheKey "XdrEndpointDeviceModels" -Value $deviceModels -TTLMinutes 15
        Caches device models for the current tenant for 15 minutes.

    .EXAMPLE
        Set-XdrCache -CacheKey "TenantInfo" -Value $tenantData -TTLMinutes 60 -TenantId "12345678-1234-1234-1234-123456789012"
        Caches tenant information for a specific tenant for 1 hour.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'No state is changed outside of the current session')]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$CacheKey,

        [AllowNull()]
        [Parameter(Mandatory = $true)]
        [object]$Value,

        [Parameter(Mandatory = $true)]
        [int]$TTLMinutes,

        [Parameter()]
        [string]$TenantId,

        [switch]$ExactTenant
    )

    process {
        if ($null -eq $Value) {
            Write-Verbose "Skipping cache write for key '$CacheKey' because the value is null"
            return
        }

        # Get current tenant ID if not provided and cache key is not XdrTenantId itself
        if (-not $ExactTenant -and -not $TenantId -and $CacheKey -ne "XdrTenantId") {
            $cachedTenantId = Get-XdrCache -CacheKey "XdrTenantId" -ErrorAction SilentlyContinue
            if ($cachedTenantId) {
                $TenantId = $cachedTenantId.Value
                Write-Verbose "Using cached tenant ID: $TenantId"
            }
        }

        # Build the full cache key with tenant ID prefix
        $fullCacheKey = if ($TenantId) {
            "${TenantId}_${CacheKey}"
        } else {
            $CacheKey
        }

        # Initialize cache store if it doesn't exist
        if (-not $script:XdrCacheStore) {
            Write-Verbose "Initializing XDR cache store"
            $script:XdrCacheStore = @{}
        }

        $cacheObject = [PSCustomObject]@{
            Value         = $Value
            CachedAt      = Get-Date
            NotValidAfter = (Get-Date).AddMinutes($TTLMinutes)
        }

        $script:XdrCacheStore[$fullCacheKey] = $cacheObject
        Write-Verbose "Cached key '$fullCacheKey' with TTL of $TTLMinutes minutes (valid until $($cacheObject.NotValidAfter))"
    }
}

function Clear-XdrCache {
    <#
    .SYNOPSIS
        Clears cached values from the XDR cache store.

    .DESCRIPTION
        Removes cached items from the cache store. Can clear a specific cache key, all cache items for a tenant, or all cached items.
        Supports multi-tenant caching by incorporating the tenant ID into the cache key.

    .PARAMETER CacheKey
        The unique key of the cached item to remove. If not specified along with TenantId, all cache items will be cleared.

    .PARAMETER TenantId
        The Tenant ID to use for the cache key. If not provided, defaults to the currently cached tenant ID.
        If provided without CacheKey, clears all cache entries for that tenant.
        This enables multi-tenant caching support.

    .PARAMETER ExactTenant
        For a named cache key, uses the supplied tenant exactly. An empty TenantId selects the unscoped key.
    .EXAMPLE
        Clear-XdrCache -CacheKey "XdrEndpointDeviceModels"
        Clears only the cached device models for the current tenant.

    .EXAMPLE
        Clear-XdrCache -CacheKey "XdrEndpointDeviceModels" -TenantId "12345678-1234-1234-1234-123456789012"
        Clears the cached device models for a specific tenant.

    .EXAMPLE
        Clear-XdrCache -TenantId "12345678-1234-1234-1234-123456789012"
        Clears all cached items for a specific tenant.

    .EXAMPLE
        Clear-XdrCache
        Clears all cached items from the cache store.
    #>
    [CmdletBinding()]
    param (
        [Parameter()]
        [string]$CacheKey,

        [Parameter()]
        [string]$TenantId,

        [switch]$ExactTenant
    )

    process {
        if (-not $script:XdrCacheStore) {
            Write-Verbose "Cache store does not exist, nothing to clear"
            return
        }

        if ($CacheKey) {
            # Get current tenant ID if not provided and cache key is not XdrTenantId itself
            if (-not $ExactTenant -and -not $TenantId -and $CacheKey -ne "XdrTenantId") {
                $cachedTenantId = Get-XdrCache -CacheKey "XdrTenantId" -ErrorAction SilentlyContinue
                if ($cachedTenantId) {
                    $TenantId = $cachedTenantId.Value
                    Write-Verbose "Using cached tenant ID: $TenantId"
                }
            }

            # Build the full cache key with tenant ID prefix
            $fullCacheKey = if ($TenantId) {
                "${TenantId}_${CacheKey}"
            } else {
                $CacheKey
            }

            if ($script:XdrCacheStore.ContainsKey($fullCacheKey)) {
                $script:XdrCacheStore.Remove($fullCacheKey)
                Write-Verbose "Cleared cache key: $fullCacheKey"
            } else {
                Write-Verbose "Cache key '$fullCacheKey' not found"
            }
        } elseif ($TenantId) {
            # Clear all cache entries for the specified tenant
            $tenantPrefix = "${TenantId}_"
            $keysToRemove = @($script:XdrCacheStore.Keys | Where-Object { $_ -like "${tenantPrefix}*" })
            foreach ($key in $keysToRemove) {
                $script:XdrCacheStore.Remove($key)
                Write-Verbose "Cleared cache key: $key"
            }
            if ($keysToRemove.Count -gt 0) {
                Write-Verbose "Cleared $($keysToRemove.Count) cache entries for tenant: $TenantId"
            } else {
                Write-Verbose "No cache entries found for tenant: $TenantId"
            }
        } else {
            # Clear all cache entries
            $script:XdrCacheStore.Clear()
            Write-Verbose "Cleared all cache entries"
        }
    }
}

function Get-XdrRequestCacheFingerprint {
    <#
    .SYNOPSIS
        Gets a case-sensitive fingerprint of an HTTP request for cache lookup.
    .DESCRIPTION
        Hashes the method, URI and serialized request body so selectors are not exposed in cache diagnostics.
    .PARAMETER Method
        HTTP request method.
    .PARAMETER Uri
        Complete request URI.
    .PARAMETER Body
        Serialized body sent with the request.
    .EXAMPLE
        Get-XdrRequestCacheFingerprint -Method Get -Uri 'https://example.com/settings'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$Method,
        [Parameter(Mandatory)]
        [string]$Uri,
        [string]$Body
    )

    $bytes = [Text.Encoding]::UTF8.GetBytes("$Method`n$Uri`n$Body")
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
}
