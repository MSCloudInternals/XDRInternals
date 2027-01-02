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

function Copy-XdrCachedValue {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'A literal would discard the source dictionary key comparer.')]
    param($Value, [switch]$FlatChildren)

    if ($null -eq $Value -or $Value -is [ValueType] -or $Value -is [string]) { return $Value }
    if ($Value -is [System.Collections.IDictionary]) {
        if ($Value -is [hashtable]) {
            # Clone retains the hashtable's private key comparer.
            $copy = $Value.Clone()
            foreach ($entry in $Value.GetEnumerator()) {
                $copy[$entry.Key] = Copy-XdrCachedValue $entry.Value
            }
            return $copy
        }
        if ($Value -is [System.Collections.Specialized.IOrderedDictionary]) {
            # Keep PowerShell's ordered lookup behavior unless it would merge distinct keys.
            $comparer = [StringComparer]::OrdinalIgnoreCase
            $seen = [System.Collections.Generic.HashSet[string]]::new($comparer)
            foreach ($key in $Value.psbase.Keys) {
                if ($key -is [string] -and -not $seen.Add($key)) {
                    $comparer = [StringComparer]::Ordinal
                    break
                }
            }
            $copy = [System.Collections.Specialized.OrderedDictionary]::new($comparer)
        } elseif ($Value.psbase.Comparer -is [System.Collections.IEqualityComparer]) {
            $copy = [hashtable]::new($Value.psbase.Comparer)
        } else {
            # Integer keys must select entries by key, not by ordinal position.
            $copy = @{}
        }
        foreach ($entry in $Value.GetEnumerator()) {
            $copy.Add($entry.Key, (Copy-XdrCachedValue $entry.Value))
        }
        return $copy
    }
    if ($Value -is [array] -and ($Value.Rank -gt 1 -or $Value.GetLowerBound(0) -ne 0)) {
        # Rectangular arrays enumerate in row-major order. Preserve rank and lower bounds.
        $copy = $Value.Clone()
        $indices = [int[]]::new($Value.Rank)
        for ($d = 0; $d -lt $Value.Rank; $d++) { $indices[$d] = $Value.GetLowerBound($d) }
        foreach ($item in $Value) {
            $copy.SetValue((Copy-XdrCachedValue $item), $indices)
            for ($d = $Value.Rank - 1; $d -ge 0; $d--) {
                if (++$indices[$d] -le $Value.GetUpperBound($d)) { break }
                $indices[$d] = $Value.GetLowerBound($d)
            }
        }
        return ,$copy
    }

    # Copy each level in a single loop, recursing only for mutable children.
    $array = $Value -is [array]
    if ($array) { $items = $Value.Clone() } else { $items = ,$Value }
    for ($i = 0; $i -lt $items.Length; $i++) {
        $item = $items[$i]
        if ($null -eq $item -or $item -is [ValueType] -or $item -is [string]) { continue }
        if ($item -is [array] -or $item -is [System.Collections.IDictionary]) {
            $items[$i] = Copy-XdrCachedValue $item
            continue
        }
        $copy = $item.PSObject.Copy()
        foreach ($member in $copy.PSObject.Properties) {
            if (-not $member.IsSettable) { continue }
            $child = $member.Value
            if ($null -eq $child -or $child -is [ValueType] -or $child -is [string]) { continue }
            if ($FlatChildren -and $child -is [object[]] -and $child.Rank -eq 1) {
                $children = $child.Clone()
                for ($j = 0; $j -lt $children.Length; $j++) {
                    $record = $children[$j]
                    if ($null -eq $record -or $record -is [ValueType] -or $record -is [string]) { continue }
                    if ($record -is [array] -or $record -is [System.Collections.IDictionary]) {
                        $children[$j] = Copy-XdrCachedValue $record
                    } else {
                        $source = $record.PSObject
                        $recordCopy = $source.Copy()
                        foreach ($property in $source.Properties) {
                            if (-not $property.IsSettable) { continue }
                            $v = $property.Value
                            if ($null -ne $v -and $v -isnot [string] -and $v -isnot [ValueType]) {
                                $recordCopy.PSObject.Properties[$property.Name].Value = Copy-XdrCachedValue $v
                            }
                        }
                        $children[$j] = $recordCopy
                    }
                }
                $member.Value = $children
            } else {
                $member.Value = Copy-XdrCachedValue $child
            }
        }
        $items[$i] = $copy
    }
    if ($array) { return ,$items }
    return ,$items[0]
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
