function Invoke-XdrIdentitySubnetExclusionChange {
    <#
    .SYNOPSIS
        Applies and verifies a scoped IPv4 host exclusion change.

    .DESCRIPTION
        Invoked by the public exclusion cmdlets after ShouldProcess approves.
        Uses complete preflight and readback around bounded targeted requests.

    .PARAMETER Scope
        The exact catalog detection name or Global.

    .PARAMETER Action
        Add or Remove.

    .PARAMETER Targets
        Canonical IPv4 host strings in explicit slash-32 form.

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

    # Keep both exact identifier membership and effective IP coverage. The
    # displayed address can be null. When supplied, it must represent the same network.
    function Get-SubnetItemMap {
        param ([object[]]$Items)

        $map = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
        foreach ($item in $Items) {
            $network = ConvertTo-XdrIdentityExclusionIPv4Network -Value $item.Id
            $displayAddress = $item.SystemDisplayName
            if ($null -ne $displayAddress) {
                if ($displayAddress -isnot [string]) {
                    throw 'An identity exclusion display address must be a string or null.'
                }
                $display = ConvertTo-XdrIdentityExclusionIPv4Network -Value $displayAddress
                if ($display.Start -ne $network.Start -or $display.Prefix -ne $network.Prefix) {
                    throw 'An identity exclusion has conflicting identifier and display address values.'
                }
            }
            $key = '{0}/{1}' -f $network.Start, $network.Prefix
            if ($map.ContainsKey($key)) {
                throw 'The current identity exclusions contain duplicate effective networks.'
            }
            [string[]]$fieldNames = @($item.PSObject.Properties.Name)
            [Array]::Sort($fieldNames, [StringComparer]::Ordinal)
            $stableFields = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
            foreach ($field in $fieldNames) {
                $stableFields.Add($field, $item.PSObject.Properties[$field].Value)
            }
            $fingerprint = ConvertTo-Json -InputObject $stableFields -Depth 32 -Compress -WarningAction Stop
            $map.Add($key, [pscustomobject]@{ Network = $network; Fingerprint = $fingerprint })
        }
        return ,$map
    }

    if ([string]::Equals($Scope, 'Global', [StringComparison]::Ordinal)) {
        if ($Targets.Length -ne 1) {
            throw 'A Global mutation accepts exactly one explicit IPv4 host.'
        }
        $before = Get-XdrIdentityGlobalExclusion -ExclusionType Subnet
    } else {
        $before = Get-XdrIdentityDetectionExclusion -DetectionName $Scope -ExclusionType Subnet
    }

    if ($Action -eq 'Add' -and ([long]$before.Count + $Targets.Length) -gt $script:XdrIdentityExclusionReadLimit) {
        throw "The requested additions would exceed the verified $script:XdrIdentityExclusionReadLimit-row limit for this exclusion collection. No exclusions were added."
    }

    $beforeMap = Get-SubnetItemMap $before
    $targetKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $orderedKeys = [System.Collections.Generic.List[string]]::new()
    $identifiers = [System.Collections.Generic.List[string]]::new()
    foreach ($address in $Targets) {
        $network = ConvertTo-XdrIdentityExclusionIPv4Network -Value $address
        $key = '{0}/32' -f $network.Number
        if ($network.Prefix -ne 32 -or -not $targetKeys.Add($key)) {
            throw 'Specify distinct IPv4 single-host addresses.'
        }
        $orderedKeys.Add($key)
        if ($Action -eq 'Add') {
            foreach ($other in $beforeMap.Values) {
                if ($other.Network.Start -le $network.Number -and $other.Network.End -ge $network.Number) {
                    throw 'An existing exclusion already contains a requested IPv4 host.'
                }
            }
            $identifiers.Add($address)
        } else {
            if (-not $beforeMap.ContainsKey($key)) {
                throw 'An exact IPv4 host exclusion was not found. No exclusions were removed.'
            }
            $identifiers.Add($network.Address)
        }
    }

    $uri = 'https://security.microsoft.com/apiproxy/aatp/api/workspace/configuration/exclusion/{0}' -f [uri]::EscapeDataString($Scope)
    $method = if ($Action -eq 'Add') { 'Post' } else { 'Delete' }
    $adding = $Action -eq 'Add'
    $requestWidth = if ([string]::Equals($Scope, 'Global', [StringComparison]::Ordinal)) { 1 } else { 2 }

    for ($offset = 0; $offset -lt $identifiers.Count; $offset += $requestWidth) {
        $length = [Math]::Min($requestWidth, $identifiers.Count - $offset)
        $chunk = $identifiers.GetRange($offset, $length).ToArray()
        $chunkKeys = $orderedKeys.GetRange($offset, $length)
        $body = [ordered]@{
            ExclusionType = @('Subnet')
            ExcludedEntityIdentifiers = $chunk
        } | ConvertTo-Json -Depth 4 -Compress
        $afterMap = $null

        try {
            $receipt = Invoke-RestMethod -Uri $uri -Method $method -Body $body -ContentType 'application/json' -WebSession $script:session -Headers $script:headers -ErrorAction Stop
            if ($adding -and (($receipt -isnot [int] -and $receipt -isnot [long]) -or $receipt -ne $length)) {
                throw 'The service did not confirm the requested number of exclusions.'
            }
            if (-not $adding -and $null -ne $receipt -and
                ($receipt -isnot [string] -or -not [string]::IsNullOrEmpty($receipt))) {
                throw 'The service returned an unexpected removal response.'
            }

            $after = Get-XdrIdentityExclusionPageSet -Scope $Scope -ExclusionType Subnet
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
                    $after = Get-XdrIdentityExclusionPageSet -Scope $Scope -ExclusionType Subnet
                    $afterMap = Get-SubnetItemMap $after
                }
                $matchingCount = 0
                foreach ($targetKey in $chunkKeys) {
                    if ($afterMap.ContainsKey($targetKey) -eq $adding) {
                        $matchingCount++
                    }
                }
                $state = "A fresh read found the requested state for $matchingCount of $length hosts in the current chunk."
            } catch {
                Write-Verbose 'The read-only reconciliation did not return a complete identity exclusion collection.'
            }
            $last = $offset + $length
            $remaining = $identifiers.Count - $last
            throw [System.InvalidOperationException]::new(
                "The identity exclusion mutation could not be verified. $offset earlier hosts were verified. Request positions $($offset + 1) through $last were attempted, and $remaining later hosts were not submitted. $state Refresh the exact scope before retrying.",
                $failure
            )
        }
    }
}
