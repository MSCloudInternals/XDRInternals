# Revocations outlive benign evictions so a detached reader still sees a later denial.
$script:XdrCacheRevocations = @{}

function Get-XdrCacheKey {
    param([string]$CacheKey, [string]$TenantId, [switch]$ExactTenant, [string]$Variant)

    if (-not $ExactTenant -and -not $TenantId -and $CacheKey -ne 'XdrTenantId') {
        $TenantId = $script:XdrCacheStore.XdrTenantId.Value
        if (-not $TenantId -and $CacheKey -ne 'XsrfToken' -and $script:headers) { $TenantId = $script:headers['x-tid'] }
    }
    if ($TenantId) { $CacheKey = "${TenantId}_$CacheKey" }
    if ($Variant) { $CacheKey = "$CacheKey/$Variant" }
    $CacheKey
}

function Get-XdrCache {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$CacheKey, [string]$TenantId, [switch]$ExactTenant)

    if ($null -eq $script:XdrCacheStore) { return }
    $key = Get-XdrCacheKey $CacheKey $TenantId -ExactTenant:$ExactTenant
    $slot = $script:XdrCacheStore[$key]
    # Selectors and renewal deadlines remain observable even after expiry.
    if ($CacheKey -in 'XdrTenantId', 'XsrfToken') { return $slot }
    if ($slot.Entry.NotValidAfter -gt [datetime]::Now -and $slot.Entry.Origin -eq (Get-XdrPortalBaseUrl)) {
        return $slot.Entry
    }
}

function New-XdrCacheEntry {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSUseShouldProcessForStateChangingFunctions", "", Justification = "Constructs a value only")]
    [CmdletBinding()]
    param($Value, [int]$TTLMinutes, [string]$Origin)
    $now = [datetime]::Now
    [pscustomobject]@{
        Value = $Value
        CachedAt = $now
        NotValidAfter = $now.AddMinutes($TTLMinutes)
        Origin = $Origin
    }
}

function Set-XdrCache {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'In-memory cache only')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$CacheKey,
        [Parameter(Mandatory)][AllowNull()]$Value,
        [Parameter(Mandatory)][int]$TTLMinutes,
        [string]$TenantId,
        [switch]$ExactTenant
    )

    if ($null -eq $Value) { return }
    if ($null -eq $script:XdrCacheStore) { $script:XdrCacheStore = @{} }
    $key = Get-XdrCacheKey $CacheKey $TenantId -ExactTenant:$ExactTenant
    $entry = New-XdrCacheEntry -Value $Value -TTLMinutes $TTLMinutes -Origin (Get-XdrPortalBaseUrl)
    if ($CacheKey -in 'XdrTenantId', 'XsrfToken') {
        $script:XdrCacheStore[$key] = $entry
    } else {
        $script:XdrCacheStore[$key] = @{ Entry = $entry; Revoked = $false; PendingFill = $null }
    }
}

function Clear-XdrCache {
    [CmdletBinding()]
    param(
        [string]$CacheKey, [string]$TenantId, [switch]$ExactTenant,
        [switch]$IncludeVariants, [switch]$Revoke
    )

    $key = Get-XdrCacheKey $CacheKey $TenantId -ExactTenant:$ExactTenant
    $revoking = $Revoke -or -not $CacheKey
    $keys = @{}
    if ($CacheKey) { $keys[$key] = $true }
    if (-not $CacheKey -or $IncludeVariants) {
        foreach ($name in $script:XdrCacheStore.psbase.Keys) { $keys[$name] = $true }
        if ($revoking) {
            foreach ($name in $script:XdrCacheRevocations.psbase.Keys) { $keys[$name] = $true }
        }
    }
    foreach ($name in $keys.psbase.Keys) {
        if ($CacheKey) {
            if ($name -ne $key -and -not $name.StartsWith("$key/", [StringComparison]::OrdinalIgnoreCase)) { continue }
        } elseif ($TenantId -and -not $name.StartsWith("${TenantId}_", [StringComparison]::OrdinalIgnoreCase)) {
            continue
        }
        if ($revoking) {
            $script:XdrCacheRevocations[$name] = [long]$script:XdrCacheRevocations[$name] + 1L
        }
        if ($null -ne $script:XdrCacheStore) {
            $slot = $script:XdrCacheStore[$name]
            if ($revoking -and $slot -is [hashtable]) { $slot.Revoked = $true }
            $script:XdrCacheStore.Remove($name)
        }
    }
    if (-not $CacheKey -and -not $TenantId) { $script:XdrCacheRevocations = @{} }
}

function Open-XdrCacheSlot {
    param([string]$FullKey, [string]$Origin, [switch]$Force, [switch]$EvictOnForce)

    if ($null -eq $script:XdrCacheStore) { $script:XdrCacheStore = @{} }
    $slot = $script:XdrCacheStore[$FullKey]
    if ($slot -and $Force -and $EvictOnForce) { $slot.Entry = $null }
    if (-not $slot) {
        $slot = @{ Entry = $null; Revoked = $false; PendingFill = $null }
        $script:XdrCacheStore[$FullKey] = $slot
    }
    # Register even version zero so tenant and variant clears find detached keys.
    if (-not $script:XdrCacheRevocations.ContainsKey($FullKey)) { $script:XdrCacheRevocations[$FullKey] = 0L }
    $read = @{ FullKey = $FullKey; Origin = $Origin; Slot = $slot; RevocationVersion = [long]$script:XdrCacheRevocations[$FullKey] }
    if (-not $Force -and $slot.Entry.NotValidAfter -gt [datetime]::Now -and $slot.Entry.Origin -eq $Origin) {
        $read.Entry = $slot.Entry
    } else {
        # A retaining refresh owns the fill, never the published value.
        $read.Token = [object]::new()
        $slot.PendingFill = $read.Token
    }
    $read
}

function Complete-XdrCacheSlot {
    param($Read, $Value, [int]$TTLMinutes, [switch]$Release)

    $slot = $Read.Slot
    if ($slot.Revoked -or -not $script:XdrCacheStore -or
        -not [object]::ReferenceEquals($script:XdrCacheStore[$Read.FullKey], $slot) -or
        -not [object]::ReferenceEquals($slot.PendingFill, $Read.Token)) {
        if ($Release) { return }
        throw 'The cached read was superseded. Start a new invocation.'
    }
    if ($Release) {
        if ($null -eq $slot.Entry) { $script:XdrCacheStore.Remove($Read.FullKey) }
    } else {
        $slot.Entry = New-XdrCacheEntry -Value $Value -TTLMinutes $TTLMinutes -Origin $Read.Origin
        $Read.Entry = $slot.Entry
        $Read.RevocationVersion = [long]$script:XdrCacheRevocations[$Read.FullKey]
    }
    $slot.PendingFill = $null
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
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '') }
    finally { $sha.Dispose() }
}
