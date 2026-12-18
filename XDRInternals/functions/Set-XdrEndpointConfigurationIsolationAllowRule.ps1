function Set-XdrEndpointConfigurationIsolationAllowRule {
    <#
    .SYNOPSIS
        Updates a Defender for Endpoint isolation allow rule.

    .DESCRIPTION
        Updates one Windows or macOS rule from a snapshot returned by
        Get-XdrEndpointConfigurationIsolationAllowRule. Specify the properties to
        change. Obtain the snapshot in the same tenant and refresh it if the rule
        has changed.

        The command checks the current rule before sending the update and verifies
        the result with a fresh read. The portal operation has no verified atomic
        compare-and-set. Coordinate concurrent edits of the same rule.

    .PARAMETER InputObject
        The complete rule snapshot returned by the getter, using the current tenant.
        If the snapshot is stale or the rule contains unsupported fields at the item
        level, the command stops before writing.

    .PARAMETER Name
        The new, nonblank rule name.

    .PARAMETER Description
        The new, nonblank description.

    .PARAMETER RemoteIpAddress
        Replaces the ordered list with up to 20 IPv4 or IPv6 hosts or CIDRs.
        Accepts an array or comma-separated string. Use @() to clear the list on
        Windows when another matcher remains. macOS requires a remote address.

    .PARAMETER Direction
        Inbound or Outbound.

    .PARAMETER ProcessPath
        The Windows executable path. Use an empty string to clear it.

    .PARAMETER ServiceName
        The Windows service short name. Use an empty string to clear it.
        Clear PackageFamilyName explicitly when switching to a service.

    .PARAMETER PackageFamilyName
        The Windows package family name. Use an empty string to clear it.
        Clear ServiceName explicitly when switching to a package.

    .PARAMETER PassThru
        Returns the verified rule after the update, or the current rule if no change
        was needed.

    .PARAMETER WhatIf
        Shows the intended update without connecting, reading, or changing a rule.

    .PARAMETER Confirm
        Prompts for confirmation before reading or updating the rule.

    .EXAMPLE
        $rule = Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform MacOs -Force |
            ForEach-Object { $_ } | Where-Object Name -EQ 'Remote support'
        $rule | Set-XdrEndpointConfigurationIsolationAllowRule -Description 'Approved remote support destination' -WhatIf

    .OUTPUTS
        System.Management.Automation.PSCustomObject
        With PassThru, returns the verified rule.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory, ValueFromPipeline)]
        [psobject]$InputObject,

        [Parameter()]
        [ValidateLength(1, 256)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Name,

        [Parameter()]
        [ValidateLength(1, 256)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Description,

        [Parameter()]
        [AllowEmptyCollection()]
        [string[]]$RemoteIpAddress,

        [ValidateSet('Inbound', 'Outbound')]
        [string]$Direction,

        [ValidateLength(0, 260)]
        [string]$ProcessPath,

        [ValidateLength(0, 256)]
        [string]$ServiceName,

        [ValidateLength(0, 256)]
        [string]$PackageFamilyName,

        [Parameter()]
        [switch]$PassThru
    )

    begin {
        function ConvertTo-ComparableIsolationRuleValue {
            param ($Value, [int]$RemainingDepth = 100)

            if ($RemainingDepth -lt 0) {
                throw 'Isolation rule payload exceeds the comparison depth.'
            }
            if ($Value -is [System.Collections.IDictionary] -or $Value -is [pscustomobject]) {
                $isDictionary = $Value -is [System.Collections.IDictionary]
                $members = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
                if ($isDictionary) {
                    foreach ($name in $Value.psbase.Keys) { $members.Add($name, $Value[$name]) }
                } else {
                    foreach ($property in $Value.PSObject.Properties) { $members.Add($property.Name, $property.Value) }
                }
                [string[]]$names = @($members.psbase.Keys)
                [Array]::Sort($names, [StringComparer]::Ordinal)
                $ordered = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
                foreach ($propertyName in $names) {
                    $ordered.Add($propertyName, (ConvertTo-ComparableIsolationRuleValue $members[$propertyName] ($RemainingDepth - 1)))
                }
                return $ordered
            }
            if ($Value -is [array]) {
                $items = [object[]]::new($Value.Length)
                for ($index = 0; $index -lt $Value.Length; $index++) {
                    $items[$index] = ConvertTo-ComparableIsolationRuleValue $Value[$index] ($RemainingDepth - 1)
                }
                return ,$items
            }
            return ,$Value
        }

        $setName = $PSBoundParameters.ContainsKey('Name')
        $setDescription = $PSBoundParameters.ContainsKey('Description')
        $matcherFields = [ordered]@{
            ProcessPath = 'applicationPath'
            ServiceName = 'serviceName'
            PackageFamilyName = 'packageFamilyName'
        }
        $changes = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
        foreach ($parameter in $matcherFields.Keys) {
            if ($PSBoundParameters.ContainsKey($parameter)) {
                $value = $PSBoundParameters[$parameter]
                $changes[$matcherFields[$parameter]] = if ($value.Length -gt 0) { $value } else { $null }
            }
        }
        Assert-XdrIsolationAllowRuleMatcher -ProcessPath $ProcessPath -ServiceName $ServiceName -PackageFamilyName $PackageFamilyName
        $windowsEdit = $changes.Count -gt 0
        $setAddress = $PSBoundParameters.ContainsKey('RemoteIpAddress')
        if ($setAddress) {
            if ($null -eq $RemoteIpAddress) {
                throw 'Specify an address list, or use an empty array to clear it.'
            }
            $changes['remoteIpAddress'] = @()
            if ($RemoteIpAddress.Length -gt 0) {
                $changes['remoteIpAddress'] = @(ConvertTo-XdrIsolationAllowRuleAddress -RemoteIpAddress $RemoteIpAddress)
            }
        }
        if ($PSBoundParameters.ContainsKey('Direction')) {
            $changes['direction'] = if ($Direction -eq 'Inbound') { 'In' } else { 'Out' }
        }
        if (-not ($setName -or $setDescription -or $changes.Count)) {
            throw 'Specify at least one editable isolation rule property.'
        }
        $guidPattern = '\A[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\z'
        $connection = $null
        $writeFields = @(
            'allowRule', 'createTime', 'createdBy', 'customizationType', 'description',
            'id', 'lastModificationTime', 'modifiedBy', 'name', 'supportedOs'
        )
        $snapshotFields = $writeFields + @('orgId', 'profileId')

        function Test-IsolationRuleStringEqual {
            param ($Left, $Right)

            if ($null -eq $Left -or $null -eq $Right) {
                return ($null -eq $Left -and $null -eq $Right)
            }
            return ($Left -is [string] -and $Right -is [string] -and
                [string]::Equals($Left, $Right, [StringComparison]::Ordinal))
        }

        function Test-IsolationRuleSnapshot {
            param ($Rule)

            if ($Rule -isnot [pscustomobject]) {
                return $false
            }
            $names = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            $names.UnionWith([string[]]$Rule.PSObject.Properties.Name)
            $id = [guid]::Empty
            if ($Rule.allowRule -isnot [pscustomobject]) {
                return $false
            }
            $allowNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            $allowNames.UnionWith([string[]]$Rule.allowRule.PSObject.Properties.Name)
            return (
                $names.SetEquals([string[]]$snapshotFields) -and
                $Rule.id -is [string] -and $Rule.id -cmatch $guidPattern -and [guid]::TryParseExact($Rule.id, 'D', [ref]$id) -and $id -ne [guid]::Empty -and
                (Test-IsolationRuleStringEqual $Rule.customizationType 'IsolationAllowRules') -and
                ((Test-IsolationRuleStringEqual $Rule.supportedOs 'Windows') -or (Test-IsolationRuleStringEqual $Rule.supportedOs 'MacOs')) -and
                $Rule.name -is [string] -and -not [string]::IsNullOrWhiteSpace($Rule.name) -and
                ($null -eq $Rule.description -or $Rule.description -is [string]) -and
                ($null -eq $Rule.createdBy -or $Rule.createdBy -is [string]) -and
                ($null -eq $Rule.modifiedBy -or $Rule.modifiedBy -is [string]) -and
                ($null -eq $Rule.profileId -or $Rule.profileId -is [string]) -and
                ($null -eq $Rule.createTime -or $Rule.createTime -is [string] -or $Rule.createTime -is [DateTime] -or $Rule.createTime -is [DateTimeOffset]) -and
                $allowNames.Contains('direction') -and $Rule.allowRule.direction -is [string] -and
                -not [string]::IsNullOrWhiteSpace($Rule.allowRule.direction) -and
                ($Rule.lastModificationTime -is [DateTime] -or $Rule.lastModificationTime -is [DateTimeOffset] -or
                    ($Rule.lastModificationTime -is [string] -and -not [string]::IsNullOrWhiteSpace($Rule.lastModificationTime))) -and
                $Rule.orgId -is [string] -and $Rule.orgId -cmatch $guidPattern
            )
        }

        function Get-ExactIsolationRule {
            param ([string]$Id)

            Assert-XdrPortalConnection -Connection $connection
            $rules = Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform $platform -Force -ErrorAction Stop
            Assert-XdrPortalConnection -Connection $connection
            $index = Get-XdrIsolationAllowRuleCollectionIndex -Rules $rules -Platform $platform -OrgId $orgId
            $canonicalId = [guid]$Id
            if (-not $index.ContainsKey($canonicalId) -or -not (Test-IsolationRuleSnapshot $index[$canonicalId]) -or
                -not (Test-IsolationRuleStringEqual $index[$canonicalId].id $Id)) {
                throw 'The isolation rule ID did not identify exactly one canonical item on the selected platform.'
            }
            $index[$canonicalId]
        }

        function ConvertTo-IsolationRuleJson {
            param ($Value)

            ConvertTo-Json -InputObject (ConvertTo-ComparableIsolationRuleValue $Value) -Depth 100 -Compress -WarningAction Stop
        }

        $addressFields = [System.Collections.Generic.HashSet[string]]::new(
            [string[]]@('address', 'ipVersion', 'prefix'), [StringComparer]::Ordinal
        )

        function Assert-IsolationRuleAddressList {
            param ($Existing)

            if ($null -ne $Existing -and $Existing -isnot [array]) {
                throw 'The existing remote address list has an unsupported shape.'
            }
            foreach ($row in $Existing) {
                if ($row -isnot [pscustomobject]) {
                    throw 'The existing remote address entry has an unsupported shape.'
                }
                $entry = ConvertTo-ComparableIsolationRuleValue $row
                if (-not $addressFields.IsSubsetOf([string[]]@($entry.psbase.Keys)) -or
                    $entry['address'] -isnot [string] -or ($entry['ipVersion'] -isnot [int] -and $entry['ipVersion'] -isnot [long]) -or
                    ($null -ne $entry['prefix'] -and $entry['prefix'] -isnot [int] -and $entry['prefix'] -isnot [long])) {
                    throw 'The existing remote address entry has an unsupported shape.'
                }
                $literal = $entry['address']
                if ($null -ne $entry['prefix']) { $literal += "/$($entry['prefix'])" }
                $parsed = ConvertTo-XdrIsolationAllowRuleAddress -RemoteIpAddress $literal
                if ($parsed -isnot [hashtable] -or $parsed.ipVersion -ne $entry['ipVersion'] -or
                    -not (Test-IsolationRuleStringEqual $parsed.address $entry['address'])) {
                    throw 'The existing remote address entry has an unsupported shape.'
                }
            }
        }

        function Merge-IsolationRuleAddressList {
            param ($Existing, [array]$Replacement)

            $remaining = [System.Collections.Generic.List[object]]::new()
            foreach ($entry in $Existing) { $remaining.Add($entry) }

            # The original single-host edit carried opaque entry fields along with the replacement.
            $legacyHostEdit = $Existing.Count -eq 1 -and $Replacement.Count -eq 1 -and
                $Existing[0]['ipVersion'] -eq 4 -and $Replacement[0].ipVersion -eq 4 -and
                $null -eq $Existing[0]['prefix'] -and $null -eq $Replacement[0].prefix
            foreach ($address in $Replacement) {
                $retained = $null
                foreach ($entry in $remaining) {
                    if ($legacyHostEdit -or ((Test-IsolationRuleStringEqual $entry['address'] $address.address) -and
                        $entry['ipVersion'] -eq $address.ipVersion -and $entry['prefix'] -eq $address.prefix)) {
                        $retained = $entry
                        break
                    }
                }
                if ($null -ne $retained) {
                    $null = $remaining.Remove($retained)
                    $address = $retained
                    if ($legacyHostEdit) { $address['address'] = $Replacement[0].address }
                }
                $address
            }
            foreach ($entry in $remaining) {
                if (-not $addressFields.SetEquals([string[]]@($entry.psbase.Keys))) {
                    throw 'Replacing the remote address list would discard an unsupported field on an existing entry.'
                }
            }
        }
    }

    process {
        if (-not (Test-IsolationRuleSnapshot $InputObject)) {
            throw 'Provide a complete Windows or MacOs isolation rule snapshot from the getter.'
        }

        $platform = $InputObject.supportedOs
        if ($platform -eq 'MacOs' -and $windowsEdit) {
            throw 'ProcessPath, ServiceName, and PackageFamilyName require Windows.'
        }
        $snapshot = ConvertTo-IsolationRuleJson $InputObject
        $ruleId = $InputObject.id
        $expectedAllowRule = ConvertTo-ComparableIsolationRuleValue $InputObject.allowRule
        $nativeMatcherFields = if ($windowsEdit -or $setAddress) {
            @($matcherFields.Values) + @('remoteIpAddress', 'direction')
        } else {
            @($changes.psbase.Keys)
        }
        foreach ($field in $nativeMatcherFields) {
            foreach ($existingField in $expectedAllowRule.psbase.Keys) {
                if ($existingField -ieq $field -and -not (Test-IsolationRuleStringEqual $existingField $field)) {
                    throw "The existing matcher has an unsupported spelling for $field."
                }
            }
        }
        if ($windowsEdit -or $setAddress) {
            Assert-IsolationRuleAddressList $InputObject.allowRule.remoteIpAddress
            foreach ($field in $matcherFields.Values) {
                $value = $expectedAllowRule[$field]
                if ($null -ne $value -and $value -isnot [string]) {
                    throw "The existing $field matcher has an unsupported shape."
                }
            }
        }
        if ($changes.Contains('direction') -and
            -not ((Test-IsolationRuleStringEqual $expectedAllowRule['direction'] 'In') -or
                (Test-IsolationRuleStringEqual $expectedAllowRule['direction'] 'Out'))) {
            throw 'The existing direction matcher has an unsupported value.'
        }
        foreach ($field in $changes.psbase.Keys) {
            $value = $changes[$field]
            if ($field -eq 'remoteIpAddress') {
                $value = @(Merge-IsolationRuleAddressList -Existing $expectedAllowRule['remoteIpAddress'] -Replacement $value)
            }
            if ($null -eq $expectedAllowRule[$field] -and
                ($null -eq $value -or ($field -eq 'remoteIpAddress' -and $value.Count -eq 0))) {
                continue
            }
            $expectedAllowRule[$field] = $value
        }
        if ($windowsEdit -or $setAddress) {
            $remoteAddresses = $expectedAllowRule['remoteIpAddress']
            if ($platform -eq 'MacOs' -and $remoteAddresses.Count -eq 0) {
                throw 'RemoteIpAddress is required for macOS.'
            }
            Assert-XdrIsolationAllowRuleMatcher -ProcessPath $expectedAllowRule['applicationPath'] -ServiceName $expectedAllowRule['serviceName'] -PackageFamilyName $expectedAllowRule['packageFamilyName']
            $activeTextMatchers = @(
                foreach ($field in $matcherFields.Values) {
                    if (-not [string]::IsNullOrWhiteSpace($expectedAllowRule[$field])) { $field }
                }
            )
            if ('serviceName' -cin $activeTextMatchers -and 'packageFamilyName' -cin $activeTextMatchers) {
                throw 'Specify either ServiceName or PackageFamilyName. Clear the existing matcher explicitly when switching.'
            }
            if ($remoteAddresses.Count -eq 0 -and $activeTextMatchers.Count -eq 0) {
                throw 'Keep at least one remote address, process path, service name, or package family matcher.'
            }
        }

        if ($PSCmdlet.ShouldProcess("$platform isolation allow rule $ruleId", 'Update rule')) {
            if ($null -eq $connection) {
                $connection = Initialize-XdrCollectionReadConnection
                $orgId = Get-XdrIsolationAllowRuleOrganization -Connection $connection
            }
            if (-not [string]::Equals($InputObject.orgId, $orgId, [StringComparison]::OrdinalIgnoreCase)) {
                throw 'The isolation rule snapshot does not belong to the verified Defender organization.'
            }
            $current = Get-ExactIsolationRule -Id $ruleId
            if (-not (Test-IsolationRuleStringEqual $snapshot (ConvertTo-IsolationRuleJson $current))) {
                throw 'The isolation rule differs from the supplied snapshot. Refresh it and review the current rule before retrying.'
            }

            $desiredName = if ($setName) { $Name } else { $current.name }
            $desiredDescription = if ($setDescription) { $Description } else { $current.description }
            if ((Test-IsolationRuleStringEqual $current.name $desiredName) -and
                (Test-IsolationRuleStringEqual $current.description $desiredDescription) -and
                (Test-IsolationRuleStringEqual (ConvertTo-IsolationRuleJson $current.allowRule) (ConvertTo-IsolationRuleJson $expectedAllowRule))) {
                if ($PassThru) {
                    $current
                }
            } else {
                $body = [ordered]@{}
                foreach ($field in $writeFields) {
                    $body[$field] = $current.$field
                }
                $body.name = $desiredName
                $body.description = $desiredDescription

                # Both portal variants omit unset port ranges from this update.
                $bodyAllowRule = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
                foreach ($field in $expectedAllowRule.psbase.Keys) {
                    $isPortRange = (Test-IsolationRuleStringEqual $field 'localPortRanges') -or
                        (Test-IsolationRuleStringEqual $field 'remotePortRanges')
                    if ($null -ne $expectedAllowRule[$field] -or -not $isPortRange) {
                        $bodyAllowRule[$field] = $expectedAllowRule[$field]
                    }
                }
                $body.allowRule = $bodyAllowRule
                $bodyJson = $body | ConvertTo-Json -Depth 100 -Compress -WarningAction Stop
                $requestUri = "https://security.microsoft.com/apiproxy/mtp/customizationApi/$($current.id)"

                Assert-XdrPortalConnection -Connection $connection
                try {
                    $result = Invoke-XdrPortalWriteRequest -Uri $requestUri -Method Put -Body $bodyJson -WebSession $connection.Session -Headers $connection.Headers -ErrorAction Stop
                    Assert-XdrPortalConnection -Connection $connection
                    if (-not (Test-IsolationRuleSnapshot $result) -or
                        -not (Test-IsolationRuleStringEqual $result.id $current.id) -or
                        -not (Test-IsolationRuleStringEqual $result.supportedOs $platform) -or
                        -not (Test-IsolationRuleStringEqual $result.orgId $current.orgId) -or
                        -not (Test-IsolationRuleStringEqual $result.name $desiredName) -or
                        -not (Test-IsolationRuleStringEqual $result.description $desiredDescription)) {
                        throw 'The update response did not confirm the requested isolation rule and requested values.'
                    }

                    $verified = Get-ExactIsolationRule -Id $current.id
                    if (-not (Test-IsolationRuleStringEqual $verified.name $desiredName) -or
                        -not (Test-IsolationRuleStringEqual $verified.description $desiredDescription)) {
                        throw 'A fresh read did not confirm the requested isolation rule values and item metadata.'
                    }
                    $expected = [ordered]@{}
                    $observed = [ordered]@{}
                    foreach ($field in $snapshotFields) {
                        if ($field -cnotin @('name', 'description', 'lastModificationTime', 'modifiedBy', 'allowRule')) {
                            $expected[$field] = $current.$field
                            $observed[$field] = $verified.$field
                        }
                    }
                    $expected.allowRule = $expectedAllowRule
                    $observed.allowRule = ConvertTo-ComparableIsolationRuleValue $verified.allowRule
                    # A cleared optional matcher may be absent or null on readback.
                    foreach ($field in $changes.psbase.Keys) {
                        if ($field -ne 'direction' -and $null -eq $expectedAllowRule[$field] -and
                            $null -eq $observed.allowRule[$field] -and $expectedAllowRule.Contains($field)) {
                            $observed.allowRule[$field] = $null
                        }
                    }
                    if ($setAddress -and $expectedAllowRule.Contains('remoteIpAddress') -and
                        $expectedAllowRule['remoteIpAddress'] -is [array] -and $expectedAllowRule['remoteIpAddress'].Count -eq 0 -and
                        $null -eq $observed.allowRule['remoteIpAddress']) {
                        $observed.allowRule['remoteIpAddress'] = @()
                    }
                    $expectedJson = ConvertTo-IsolationRuleJson $expected
                    $observedJson = ConvertTo-IsolationRuleJson $observed
                    if (-not [string]::Equals($expectedJson, $observedJson, [StringComparison]::Ordinal)) {
                        throw 'A fresh read found unexpected changes to other isolation rule fields.'
                    }
                    if ($PassThru) {
                        $verified
                    }
                } catch {
                    throw [System.InvalidOperationException]::new(
                        "The isolation rule update could not be verified. Refresh the rule on the original tenant before deciding whether to retry.",
                        $_.Exception
                    )
                } finally {
                    Clear-XdrCache -CacheKey "GetXdrEndpointConfigurationIsolationAllowRule$platform" -TenantId $connection.TenantId
                }
            }
        }
    }
}
