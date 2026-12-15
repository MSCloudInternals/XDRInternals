function Set-XdrEndpointConfigurationIsolationAllowRule {
    <#
    .SYNOPSIS
        Updates a Defender for Endpoint isolation allow rule.

    .DESCRIPTION
        Updates one Windows or macOS rule from a snapshot returned by
        Get-XdrEndpointConfigurationIsolationAllowRule. The command edits only
        the name, description, or one outbound IPv4 destination. Obtain the snapshot
        in the same tenant and refresh it if the rule has changed.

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
        The new single IPv4 host address. The current rule must be outbound and
        already contain exactly one IPv4 host address without a network prefix.
        The command leaves the direction, process and service matchers, ports, and
        other settings intact. Specify at least one editable property.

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
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Name,

        [Parameter()]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Description,

        [Parameter()]
        [ValidateScript({
            $address = $null
            [System.Net.IPAddress]::TryParse($_, [ref]$address) -and
            $address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and
            $address.ToString() -ceq $_
        })]
        [string]$RemoteIpAddress,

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
                [string[]]$names = if ($isDictionary) { @($Value.psbase.Keys) } else { @($Value.PSObject.Properties.Name) }
                if ($null -ne $names) {
                    [Array]::Sort($names, [StringComparer]::Ordinal)
                }
                $ordered = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
                foreach ($propertyName in $names) {
                    $member = if ($isDictionary) { ,$Value[$propertyName] } else { ,$Value.PSObject.Properties[$propertyName].Value }
                    $ordered.Add($propertyName, (ConvertTo-ComparableIsolationRuleValue $member ($RemainingDepth - 1)))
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
        $setAddress = $PSBoundParameters.ContainsKey('RemoteIpAddress')
        if (-not ($setName -or $setDescription -or $setAddress)) {
            throw 'Specify Name, Description, or RemoteIpAddress.'
        }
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
                $Rule.id -is [string] -and [guid]::TryParseExact($Rule.id, 'D', [ref]$id) -and $id -ne [guid]::Empty -and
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
                $Rule.orgId -is [string] -and -not [string]::IsNullOrWhiteSpace($Rule.orgId)
            )
        }

        function Test-IsolationRuleSingleIPv4Host {
            param ($Rule)

            $properties = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            $properties.UnionWith([string[]]$Rule.PSObject.Properties.Name)
            if (-not ($properties.Contains('direction') -and $properties.Contains('remoteIpAddress')) -or
                -not (Test-IsolationRuleStringEqual $Rule.direction 'Out') -or
                $Rule.remoteIpAddress -isnot [array] -or $Rule.remoteIpAddress.Length -ne 1 -or
                $Rule.remoteIpAddress[0] -isnot [pscustomobject]) {
                return $false
            }

            $destination = $Rule.remoteIpAddress[0]
            $properties.Clear()
            $properties.UnionWith([string[]]$destination.PSObject.Properties.Name)
            $address = $null
            return (
                $properties.Contains('address') -and $properties.Contains('ipVersion') -and $properties.Contains('prefix') -and
                $null -eq $destination.prefix -and ($destination.ipVersion -is [int] -or $destination.ipVersion -is [long]) -and
                $destination.ipVersion -eq 4 -and $destination.address -is [string] -and
                [System.Net.IPAddress]::TryParse($destination.address, [ref]$address) -and
                $address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and
                [string]::Equals($address.ToString(), $destination.address, [StringComparison]::Ordinal)
            )
        }
    }

    process {
        if (-not (Test-IsolationRuleSnapshot $InputObject)) {
            throw 'Provide a complete Windows or MacOs isolation rule snapshot from the getter.'
        }

        $platform = $InputObject.supportedOs
        if ($PSCmdlet.ShouldProcess("$platform isolation allow rule $($InputObject.id)", 'Update rule')) {
            $rules = Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform $platform -Force -ErrorAction Stop
            $matchingRules = @($rules | Where-Object { Test-IsolationRuleStringEqual $_.id $InputObject.id })
            if ($matchingRules.Count -ne 1) {
                throw 'The isolation rule ID did not identify exactly one item on the selected platform.'
            }

            $current = $matchingRules[0]
            $snapshot = ConvertTo-Json -InputObject (ConvertTo-ComparableIsolationRuleValue $InputObject) -Depth 100 -Compress -WarningAction Stop
            $currentJson = ConvertTo-Json -InputObject (ConvertTo-ComparableIsolationRuleValue $current) -Depth 100 -Compress -WarningAction Stop
            if (-not [string]::Equals($snapshot, $currentJson, [StringComparison]::Ordinal)) {
                throw 'The isolation rule differs from the supplied snapshot. Refresh it and review the current rule before retrying.'
            }

            $desiredName = if ($setName) { $Name } else { $current.name }
            $desiredDescription = if ($setDescription) { $Description } else { $current.description }
            if ($setAddress -and -not (Test-IsolationRuleSingleIPv4Host $current.allowRule)) {
                throw 'RemoteIpAddress requires an outbound rule with one IPv4 host and no network prefix.'
            }

            if ((Test-IsolationRuleStringEqual $current.name $desiredName) -and
                (Test-IsolationRuleStringEqual $current.description $desiredDescription) -and
                (-not $setAddress -or (Test-IsolationRuleStringEqual $current.allowRule.remoteIpAddress[0].address $RemoteIpAddress))) {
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

                $expectedAllowRule = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
                foreach ($property in $current.allowRule.PSObject.Properties) {
                    $expectedAllowRule[$property.Name] = $property.Value
                }
                if ($setAddress) {
                    $destination = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
                    foreach ($property in $current.allowRule.remoteIpAddress[0].PSObject.Properties) {
                        $destination[$property.Name] = $property.Value
                    }
                    $destination['address'] = $RemoteIpAddress
                    $expectedAllowRule['remoteIpAddress'] = @($destination)
                }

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

                try {
                    $result = Invoke-RestMethod -Uri $requestUri -Method Put -ContentType 'application/json' -Body $bodyJson -WebSession $script:session -Headers $script:headers -ErrorAction Stop
                    if (-not (Test-IsolationRuleSnapshot $result) -or
                        -not (Test-IsolationRuleStringEqual $result.id $current.id) -or
                        -not (Test-IsolationRuleStringEqual $result.supportedOs $platform) -or
                        -not (Test-IsolationRuleStringEqual $result.name $desiredName) -or
                        -not (Test-IsolationRuleStringEqual $result.description $desiredDescription)) {
                        throw 'The update response did not confirm the requested isolation rule and requested values.'
                    }

                    $rules = Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform $platform -Force -ErrorAction Stop
                    $verified = @($rules | Where-Object { Test-IsolationRuleStringEqual $_.id $current.id })
                    if ($verified.Count -ne 1 -or -not (Test-IsolationRuleSnapshot $verified[0]) -or
                        -not (Test-IsolationRuleStringEqual $verified[0].name $desiredName) -or
                        -not (Test-IsolationRuleStringEqual $verified[0].description $desiredDescription)) {
                        throw 'A fresh read did not confirm the requested isolation rule values and item metadata.'
                    }
                    $expected = [ordered]@{}
                    $observed = [ordered]@{}
                    foreach ($field in $snapshotFields) {
                        if ($field -cnotin @('name', 'description', 'lastModificationTime', 'modifiedBy', 'allowRule')) {
                            $expected[$field] = $current.$field
                            $observed[$field] = $verified[0].$field
                        }
                    }
                    $expected.allowRule = $expectedAllowRule
                    $observed.allowRule = $verified[0].allowRule
                    $expectedJson = ConvertTo-Json -InputObject (ConvertTo-ComparableIsolationRuleValue $expected) -Depth 100 -Compress -WarningAction Stop
                    $observedJson = ConvertTo-Json -InputObject (ConvertTo-ComparableIsolationRuleValue $observed) -Depth 100 -Compress -WarningAction Stop
                    if (-not [string]::Equals($expectedJson, $observedJson, [StringComparison]::Ordinal)) {
                        throw 'A fresh read found unexpected changes to other isolation rule fields.'
                    }
                    if ($PassThru) {
                        $verified[0]
                    }
                } catch {
                    throw [System.InvalidOperationException]::new(
                        "The isolation rule update could not be verified. Refresh the rule before deciding whether to retry.",
                        $_.Exception
                    )
                } finally {
                    Clear-XdrCache -CacheKey "GetXdrEndpointConfigurationIsolationAllowRule$platform"
                }
            }
        }
    }
}
