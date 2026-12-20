function Invoke-XdrIdentitySubnetExclusionChange {
    <#
    .SYNOPSIS
        Applies and verifies a scoped IP host or subnet exclusion change.

    .DESCRIPTION
        Invoked by the public exclusion cmdlets after ShouldProcess approves.
        Uses complete preflight and readback around bounded targeted requests.

    .PARAMETER Scope
        The exact catalog detection name or Global.

    .PARAMETER Action
        Add or Remove.

    .PARAMETER Targets
        Validated IPv4 or IPv6 hosts or networks.

    .EXAMPLE
        Invoke-XdrIdentitySubnetExclusionChange -Scope Global -Action Add -Targets '192.0.2.5/32'
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [ValidatePattern('(?-i)\A[A-Za-z][A-Za-z0-9_]{0,127}\z')]
        [string]$Scope,

        [Parameter(Mandatory)]
        [ValidateSet('Add', 'Remove')]
        [string]$Action,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$Targets
    )

    # Keep both exact identifier membership and effective address-family coverage. The
    # displayed address can be null. When supplied, it must represent the same network.
    function Get-SubnetItemMap {
        param ([object[]]$Items)

        $map = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
        foreach ($item in $Items) {
            $network = ConvertTo-XdrIdentityExclusionNetwork -Value $item.Id
            $displayAddress = $item.SystemDisplayName
            if ($null -ne $displayAddress) {
                if ($displayAddress -isnot [string]) {
                    throw 'An identity exclusion display address must be a string or null.'
                }
                $display = ConvertTo-XdrIdentityExclusionNetwork -Value $displayAddress
                if ($display.Key -cne $network.Key) {
                    throw 'An identity exclusion has conflicting identifier and display address values.'
                }
            }
            $key = $network.Key
            if ($map.ContainsKey($key)) {
                throw 'The current identity exclusions contain duplicate effective networks.'
            }
            $fingerprint = ConvertTo-XdrIdentityExclusionFingerprint -InputObject $item
            $map.Add($key, [pscustomobject]@{ Network = $network; Fingerprint = $fingerprint; WireId = $item.Id })
        }
        return ,$map
    }

    $connection = Initialize-XdrCollectionReadConnection
    $globalScope = [string]::Equals($Scope, 'Global', [StringComparison]::Ordinal)
    if (-not $globalScope) {
        $catalog = Get-XdrIdentityExclusionPageSet -Connection $connection -Catalog
        $detection = $catalog | Where-Object { [string]::Equals($_.SecurityAlertTypeName, $Scope, [StringComparison]::Ordinal) }
        if ($null -eq $detection -or 'Subnet' -cnotin ($detection.ExclusionTypes -split ', ?')) {
            throw 'The current exclusion catalog does not advertise subnets for this detection.'
        }
    }
    $before = Get-XdrIdentityExclusionPageSet -Connection $connection -Scope $Scope -ExclusionType Subnet

    if ($Action -eq 'Add' -and ([long]$before.Count + $Targets.Length) -gt $script:XdrIdentityExclusionReadLimit) {
        throw "The requested additions would exceed the verified $script:XdrIdentityExclusionReadLimit-row limit for this exclusion collection. No exclusions were added."
    }

    $beforeMap = Get-SubnetItemMap $before
    $targetKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $orderedKeys = [System.Collections.Generic.List[string]]::new()
    $requestedNetworks = [System.Collections.Generic.List[object]]::new()
    $identifiers = [System.Collections.Generic.List[string]]::new()
    foreach ($address in $Targets) {
        $network = ConvertTo-XdrIdentityExclusionNetwork -Value $address
        $key = $network.Key
        if (-not $targetKeys.Add($key)) {
            throw 'Specify distinct IPv4 or IPv6 hosts or networks.'
        }
        $orderedKeys.Add($key)
        if ($Action -eq 'Add') {
            $requestedNetworks.Add($network)
            foreach ($other in $beforeMap.Values) {
                if ($other.Network.Width -eq $network.Width -and $other.Network.Start -le $network.Start -and $other.Network.End -ge $network.End) {
                    throw 'An existing exclusion already contains a requested IP host or network.'
                }
            }
            $identifiers.Add($address)
        } else {
            if (-not $beforeMap.ContainsKey($key)) {
                throw 'An exact IP host or network exclusion was not found. No exclusions were removed.'
            }
            $identifiers.Add($beforeMap[$key].WireId)
        }
    }

    $previous = $null
    foreach ($network in ($requestedNetworks | Sort-Object -Property Width, Start, Prefix)) {
        if ($null -ne $previous -and $previous.Width -eq $network.Width -and $previous.End -ge $network.Start) {
            throw 'A requested IP exclusion already covers another entry in this command.'
        }
        $previous = $network
    }

    $uri = 'https://security.microsoft.com/apiproxy/aatp/api/workspace/configuration/exclusion/{0}' -f [uri]::EscapeDataString($Scope)
    $method = if ($Action -eq 'Add') { 'Post' } else { 'Delete' }
    $adding = $Action -eq 'Add'
    $requestWidth = if ($globalScope) { 4 } else { 2 }

    for ($offset = 0; $offset -lt $identifiers.Count; $offset += $requestWidth) {
        $length = [Math]::Min($requestWidth, $identifiers.Count - $offset)
        $chunk = $identifiers.GetRange($offset, $length).ToArray()
        $chunkKeys = $orderedKeys.GetRange($offset, $length)
        $body = [ordered]@{
            ExclusionType = @('Subnet')
            ExcludedEntityIdentifiers = $chunk
        } | ConvertTo-Json -Depth 4 -Compress
        $afterMap = $null

        Assert-XdrPortalConnection -Connection $connection
        try {
            $receipt = Invoke-XdrPortalWriteRequest -Uri $uri -Method $method -Body $body -WebSession $connection.Session -Headers $connection.Headers -TimeoutSeconds 30 -ErrorAction Stop
            if ($adding -and (($receipt -isnot [int] -and $receipt -isnot [long]) -or $receipt -ne $length)) {
                throw 'The service did not confirm the requested number of exclusions.'
            }
            if (-not $adding -and $null -ne $receipt -and
                ($receipt -isnot [string] -or -not [string]::IsNullOrEmpty($receipt))) {
                throw 'The service returned an unexpected removal response.'
            }

            $after = Get-XdrIdentityExclusionPageSet -Connection $connection -Scope $Scope -ExclusionType Subnet
            $afterMap = Get-SubnetItemMap $after
            $expectedCount = if ($adding) { $beforeMap.Count + $length } else { $beforeMap.Count - $length }
            if ($afterMap.Count -ne $expectedCount) {
                throw 'The identity exclusion count did not match the requested change.'
            }
            foreach ($targetKey in $chunkKeys) {
                if ($afterMap.ContainsKey($targetKey) -ne $adding) {
                    throw 'Fresh reads did not confirm the exact requested exclusions.'
                }
            }

            foreach ($key in $beforeMap.Keys) {
                if ($chunkKeys.Contains($key)) {
                    continue
                }
                if (-not $afterMap.ContainsKey($key) -or
                    -not [string]::Equals($beforeMap[$key].Fingerprint, $afterMap[$key].Fingerprint, [StringComparison]::Ordinal)) {
                    throw 'Fresh reads did not preserve unrelated identity exclusions.'
                }
            }
            $beforeMap = $afterMap
        } catch {
            $failure = $_.Exception
            $state = 'The current chunk could not be reconciled.'
            try {
                if ($null -eq $afterMap) {
                    $after = Get-XdrIdentityExclusionPageSet -Connection $connection -Scope $Scope -ExclusionType Subnet
                    $afterMap = Get-SubnetItemMap $after
                }
                $matchingCount = 0
                foreach ($targetKey in $chunkKeys) {
                    if ($afterMap.ContainsKey($targetKey) -eq $adding) {
                        $matchingCount++
                    }
                }
                $state = "A fresh read found the requested state for $matchingCount of $length entries in the current chunk."
            } catch {
                Write-Verbose 'The read-only reconciliation did not return a complete identity exclusion collection.'
            }
            $last = $offset + $length
            $remaining = $identifiers.Count - $last
            throw [System.InvalidOperationException]::new(
                "The identity exclusion mutation could not be verified. $offset earlier entries were verified. Request positions $($offset + 1) through $last were attempted, and $remaining later entries were not submitted. $state Refresh the exact scope before retrying.",
                $failure
            )
        }
    }
}
