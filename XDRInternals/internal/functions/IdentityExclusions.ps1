function Resolve-XdrIdentityExclusionType {
    <#
    .SYNOPSIS
        Resolves a supported identity exclusion type to its wire spelling.

    .DESCRIPTION
        Matches an explicit entity type using ordinal case-insensitive comparison.

    .PARAMETER ExclusionType
        User, Computer, DomainName, or Subnet.

    .EXAMPLE
        Resolve-XdrIdentityExclusionType -ExclusionType subnet
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [string]$ExclusionType
    )

    foreach ($type in @('User', 'Computer', 'DomainName', 'Subnet')) {
        if ([string]::Equals($type, $ExclusionType, [StringComparison]::OrdinalIgnoreCase)) {
            return $type
        }
    }
    throw 'Specify an exact identity exclusion type: User, Computer, DomainName, or Subnet.'
}

function ConvertTo-XdrIdentityExclusionDomainName {
    <#
    .SYNOPSIS
        Converts Defender for Identity domain selections to canonical DNS names.

    .DESCRIPTION
        Converts internationalized labels to their ASCII wire form and rejects
        duplicates, wildcards and inputs that are not fully qualified domains.

    .PARAMETER DomainName
        The explicit DNS names to validate and normalize.

    .EXAMPLE
        ConvertTo-XdrIdentityExclusionDomainName -DomainName 'example.com'
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$DomainName
    )

    $idn = [System.Globalization.IdnMapping]::new()
    $idn.UseStd3AsciiRules = $true
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $names = foreach ($value in $DomainName) {
        try {
            $ascii = $idn.GetAscii($value)
        } catch {
            throw 'Specify valid fully qualified DNS domain names.'
        }
        $ip = $null
        if ($ascii.Length -gt 253 -or
            $ascii -cnotmatch '\A(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\z' -or
            [System.Net.IPAddress]::TryParse($ascii, [ref]$ip)) {
            throw 'Specify valid fully qualified DNS domain names.'
        }
        if (-not $seen.Add($ascii)) { throw 'Specify distinct domain names.' }
        $ascii
    }
    return ,([string[]]$names)
}

function Assert-XdrIdentityExclusionPipelineEntity {
    <#
    .SYNOPSIS
        Checks whether a piped identity exclusion target is resolved and unambiguous.

    .PARAMETER InputObject
        The object supplying user or computer identifiers to an exclusion cmdlet.

    .EXAMPLE
        Assert-XdrIdentityExclusionPipelineEntity -InputObject $entity
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object]$InputObject
    )

    $properties = $InputObject.PSObject.Properties
    $resolution = $properties['IsFullyResolved']
    if ($null -ne $resolution -and [object]::Equals($resolution.Value, $false)) {
        throw 'Cannot change exclusions for an unresolved identity. Select a resolved entity from Get-XdrIdentityExclusionEntity.'
    }
    if ($null -ne $properties['EntityId'] -and $null -ne $properties['Id']) {
        try {
            $entityIds = [guid[]]$properties['EntityId'].Value
            $ids = [guid[]]$properties['Id'].Value
        } catch {
            throw 'The pipeline object supplies both EntityId and Id. Both properties must contain the same GUIDs.'
        }
        if (($entityIds -join ',') -ne ($ids -join ',')) {
            throw 'The pipeline object supplies conflicting EntityId and Id values. Supply one identifier property or matching GUIDs.'
        }
    }
}

function ConvertTo-XdrIdentityExclusionEntityId {
    <#
    .SYNOPSIS
        Validates Defender for Identity user and computer picker IDs.

    .DESCRIPTION
        Rejects empty or duplicate identifiers before returning canonical GUIDs
        in the supplied order.

    .PARAMETER EntityId
        The IDs returned by the native Defender for Identity picker.

    .EXAMPLE
        ConvertTo-XdrIdentityExclusionEntityId -EntityId $entity.Id
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [guid[]]$EntityId
    )

    $seen = [System.Collections.Generic.HashSet[guid]]::new()
    $targets = foreach ($id in $EntityId) {
        if ($id -eq [guid]::Empty -or -not $seen.Add($id)) {
            throw 'Specify distinct, nonempty user or computer picker IDs.'
        }
        $id.ToString('D')
    }
    return ,([string[]]$targets)
}

function ConvertTo-XdrIdentityExclusionNetwork {
    <#
    .SYNOPSIS
        Parses a Defender for Identity exclusion network.

    .DESCRIPTION
        Parses an IPv4 or unscoped IPv6 host or CIDR for coverage comparison.

    .PARAMETER Value
        An IPv4 or unscoped IPv6 address with an optional CIDR prefix.

    .EXAMPLE
        ConvertTo-XdrIdentityExclusionNetwork -Value '192.0.2.5/32'
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory)]
        [string]$Value
    )

    $pattern = '\A(?<address>[0-9A-Fa-f:.]+)(?:/(?<prefix>0|[1-9][0-9]{0,2}))?\z'
    $parsed = [regex]::Match($Value, $pattern)
    $address = $null
    if (-not $parsed.Success -or -not [System.Net.IPAddress]::TryParse($parsed.Groups['address'].Value, [ref]$address)) {
        throw 'An identity exclusion address is not a valid IPv4 or unscoped IPv6 literal.'
    }

    $canonical = $address.ToString()
    $bytes = $address.GetAddressBytes()
    $width = $bytes.Length * 8
    if ($width -eq 32 -and -not [string]::Equals($canonical, $parsed.Groups['address'].Value, [StringComparison]::Ordinal)) {
        throw 'An identity exclusion address is not a canonical dotted-decimal IPv4 literal.'
    }
    if ($address.IsIPv4MappedToIPv6) {
        throw 'Specify the canonical IPv4 address for an IPv4-mapped IPv6 literal.'
    }
    $prefix = if ($parsed.Groups['prefix'].Success) { [int]$parsed.Groups['prefix'].Value } else { $width }
    if ($prefix -gt $width) {
        throw 'An identity exclusion has a prefix outside the address family range.'
    }

    if ($width -eq 32) {
        $number = [long]$bytes[0] * 16777216 + [long]$bytes[1] * 65536 + [long]$bytes[2] * 256 + $bytes[3]
        $size = [long][math]::Pow(2, 32 - $prefix)
    } else {
        [Array]::Reverse($bytes)
        $unsignedBytes = [byte[]]::new($bytes.Length + 1)
        [Array]::Copy($bytes, $unsignedBytes, $bytes.Length)
        $number = [bigint]::new($unsignedBytes)
        $size = [bigint]::Pow(2, 128 - $prefix)
    }
    $start = $number - ($number % $size)
    [pscustomobject]@{
        Address = $canonical
        Width = $width
        Prefix = $prefix
        Start = $start
        End = $start + $size - 1
        Key = '{0}:{1}/{2}' -f $width, $start, $prefix
    }
}

function Resolve-XdrIdentityExclusionSubnet {
    <#
    .SYNOPSIS
        Validates IP hosts and networks for an identity exclusion mutation.

    .DESCRIPTION
        Resolves the Subnet type and canonical IPv4 or IPv6 literals and CIDRs.
        Empty, duplicate, ranged, or ambiguous inputs produce no targets.

    .PARAMETER ExclusionType
        The supported mutation type, Subnet.

    .PARAMETER IpAddress
        One or more distinct IPv4 or IPv6 hosts or CIDR networks.

    .EXAMPLE
        Resolve-XdrIdentityExclusionSubnet -ExclusionType Subnet -IpAddress '192.0.2.4/32'
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param (
        [Parameter(Mandatory)]
        [string]$ExclusionType,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$IpAddress
    )

    $type = Resolve-XdrIdentityExclusionType -ExclusionType $ExclusionType
    if (-not [string]::Equals($type, 'Subnet', [StringComparison]::Ordinal)) {
        throw 'Writes with IpAddress support only the Subnet exclusion type.'
    }

    $targets = [System.Collections.Generic.List[string]]::new()
    $seenNetworks = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($value in $IpAddress) {
        $network = ConvertTo-XdrIdentityExclusionNetwork -Value $value
        if (-not $seenNetworks.Add($network.Key)) {
            throw 'Specify distinct IPv4 or IPv6 hosts or networks.'
        }
        $target = if ($network.Width -eq 128 -and $network.Prefix -eq 128) {
            $network.Address
        } else {
            '{0}/{1}' -f $network.Address, $network.Prefix
        }
        $targets.Add($target)
    }
    return ,$targets.ToArray()
}

function ConvertTo-XdrIdentityExclusionFingerprint {
    <#
    .SYNOPSIS
        Serializes an identity exclusion row in a stable order.

    .DESCRIPTION
        Orders the row's fields ordinally so service property order does not
        affect verification of unchanged rows.

    .PARAMETER InputObject
        A validated identity exclusion row.

    .EXAMPLE
        ConvertTo-XdrIdentityExclusionFingerprint -InputObject $row
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [pscustomobject]$InputObject
    )

    [string[]]$fieldNames = @($InputObject.PSObject.Properties.Name)
    [Array]::Sort($fieldNames, [StringComparer]::Ordinal)
    $stableFields = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
    foreach ($field in $fieldNames) {
        $stableFields.Add($field, $InputObject.PSObject.Properties[$field].Value)
    }
    ConvertTo-Json -InputObject $stableFields -Depth 32 -Compress -WarningAction Stop
}

function Assert-XdrIdentityExclusionPage {
    <#
    .SYNOPSIS
        Validates a counted Defender for Identity exclusion page.

    .DESCRIPTION
        Requires the native bounded OData envelope and rejects unsupported
        continuation and error response properties.

    .PARAMETER Page
        The JSON-deserialized response from the native endpoint.

    .EXAMPLE
        Assert-XdrIdentityExclusionPage -Page $response
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param (
        [Parameter(Mandatory)]
        [AllowNull()]
        $Page
    )

    if ($page -isnot [System.Management.Automation.PSCustomObject]) {
        throw 'Invalid identity exclusion page. Expected an OData object.'
    }
    $pageFields = $page.PSObject.Properties.Name
    if ('value' -cnotin $pageFields -or '@odata.count' -cnotin $pageFields -or
        ($null -ne $page.PSObject.Properties['error'] -and $null -ne $page.error) -or
        $page.value -isnot [array] -or
        ($page.'@odata.count' -isnot [int] -and $page.'@odata.count' -isnot [long]) -or
        $page.'@odata.count' -lt 0 -or $page.'@odata.count' -gt $script:XdrIdentityExclusionReadLimit -or
        $null -ne $page.'@odata.nextLink') {
        throw 'Invalid identity exclusion page. Expected a bounded counted OData collection with an array value.'
    }
}

function Get-XdrIdentityExclusionPageSet {
    <#
    .SYNOPSIS
        Retrieves a complete counted identity exclusion collection.

    .DESCRIPTION
        Reads bounded OData pages and stops before returning results if a page is inconsistent.

    .PARAMETER Catalog
        Reads the detection catalog.

    .PARAMETER Scope
        The exact detection name or Global for entity reads.

    .PARAMETER ExclusionType
        The canonical entity type to read within the selected scope.

    .PARAMETER Connection
        The original connection for the read. Defaults to the active snapshot
        when called directly for mutation readback.

    .EXAMPLE
        Get-XdrIdentityExclusionPageSet -Catalog
    #>
    [OutputType([object[]])]
    [CmdletBinding(DefaultParameterSetName = 'Entities')]
    param (
        [Parameter(Mandatory, ParameterSetName = 'Catalog')]
        [switch]$Catalog,

        [Parameter(Mandatory, ParameterSetName = 'Entities')]
        [ValidatePattern('(?-i)\A[A-Za-z][A-Za-z0-9_]{0,127}\z')]
        [string]$Scope,

        [Parameter(Mandatory, ParameterSetName = 'Entities')]
        [ValidateSet('User', 'Computer', 'DomainName', 'Subnet', IgnoreCase = $false)]
        [string]$ExclusionType,

        [Parameter()]
        [pscustomobject]$Connection
    )

    if ($null -eq $Connection) { $Connection = Get-XdrPortalConnectionSnapshot }

    $base = 'https://security.microsoft.com/apiproxy/aatp/odata'
    $pageSize = 20
    if ($Catalog) {
        $path = "$base/SecurityAlertExclusionDatas/"
    } else {
        $path = "$base/ExclusionEntityDatas/$([uri]::EscapeDataString($Scope))"
        $filter = [uri]::EscapeDataString("ExclusionType eq '$ExclusionType'")
    }

    $allItems = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $total = $null
    do {
        $query = '$count=true&$top={0}&$skip={1}' -f $pageSize, $allItems.Count
        if (-not $Catalog) {
            $query += '&$filter={0}' -f $filter
        }
        $requestUri = '{0}?{1}' -f $path, $query
        Assert-XdrPortalConnection -Connection $Connection
        $page = Invoke-RestMethod -Uri $requestUri -Method Get -ContentType 'application/json' -WebSession $Connection.Session -Headers $Connection.Headers -ErrorAction Stop
        Assert-XdrPortalConnection -Connection $Connection

        Assert-XdrIdentityExclusionPage -Page $page

        if ($null -eq $total) { $total = [int]$page.'@odata.count' }
        $remaining = $total - $allItems.Count
        $returned = $page.value.Length
        if ($page.'@odata.count' -ne $total -or $returned -gt [Math]::Min($pageSize, $remaining) -or
            ($returned -eq 0 -and $remaining -gt 0)) {
            throw 'Incomplete or changing identity exclusion collection. Refresh and retry the read.'
        }

        foreach ($item in $page.value) {
            if ($item -isnot [System.Management.Automation.PSCustomObject]) {
                throw 'Invalid identity exclusion collection item.'
            }
            if ($Catalog) {
                $key = $item.SecurityAlertTypeName
                if ($key -isnot [string] -or $key -cnotmatch '\A[A-Za-z][A-Za-z0-9_]{0,127}\z' -or
                    [string]::Equals($key, 'Global', [StringComparison]::OrdinalIgnoreCase) -or
                    $item.ExclusionTypes -isnot [string] -or
                    $item.ExclusionTypes -cnotmatch '\A(?:None|(?:User|Computer|DomainName|Subnet)(?:, ?(?:User|Computer|DomainName|Subnet))*)\z') {
                    throw 'Invalid identity exclusion detection metadata.'
                }
                $types = $item.ExclusionTypes -split ', ?'
                $distinctTypes = [System.Collections.Generic.HashSet[string]]::new([string[]]$types, [StringComparer]::Ordinal)
                if ($distinctTypes.Count -ne $types.Count) {
                    throw 'Invalid identity exclusion detection metadata. Duplicate entity types.'
                }
            } else {
                $key = $item.Id
                if ($key -isnot [string] -or [string]::IsNullOrWhiteSpace($key) -or $item.ExclusionType -isnot [string] -or
                    -not [string]::Equals($item.ExclusionType, $ExclusionType, [StringComparison]::Ordinal)) {
                    throw 'Invalid or mismatched identity exclusion entity.'
                }
            }
            if (-not $seen.Add($key)) {
                throw 'Identity exclusion pages repeated an item. Refresh and retry the read.'
            }
            $allItems.Add($item)
        }
    } while ($allItems.Count -lt $total)

    return ,$allItems.ToArray()
}

function Invoke-XdrIdentityMembershipExclusionChange {
    <#
    .SYNOPSIS
        Applies and verifies scoped Defender for Identity domain, user and computer exclusions.

    .DESCRIPTION
        Pins the tenant connection, checks the complete scope and sends one protected
        request per validated identifier. Verifies membership and other rows after each request.

    .PARAMETER Scope
        Global or an exact detection name from the current exclusion catalog.

    .PARAMETER Action
        Add or Remove.

    .PARAMETER ExclusionType
        DomainName, User, or Computer.

    .PARAMETER Targets
        Distinct DNS domains or security principal IDs from the native picker.

    .EXAMPLE
        Invoke-XdrIdentityMembershipExclusionChange -Scope Global -Action Add -ExclusionType DomainName -Targets 'example.com'
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param (
        [Parameter(Mandatory)]
        [ValidatePattern('(?-i)\A[A-Za-z][A-Za-z0-9_]{0,127}\z')]
        [string]$Scope,

        [Parameter(Mandatory)]
        [ValidateSet('Add', 'Remove')]
        [string]$Action,

        [Parameter(Mandatory)]
        [ValidateSet('DomainName', 'User', 'Computer', IgnoreCase = $false)]
        [string]$ExclusionType,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$Targets
    )

    $typeLabel = if ($ExclusionType -ceq 'DomainName') { 'domain' } else { $ExclusionType }
    $connection = Initialize-XdrCollectionReadConnection
    if ($Scope -cne 'Global') {
        $catalog = Get-XdrIdentityExclusionPageSet -Connection $connection -Catalog
        $detection = $catalog | Where-Object { [string]::Equals($_.SecurityAlertTypeName, $Scope, [StringComparison]::Ordinal) }
        if ($null -eq $detection -or $ExclusionType -cnotin ($detection.ExclusionTypes -split ', ?')) {
            throw "The current exclusion catalog does not advertise $($typeLabel)s for this detection."
        }
    }

    function Read-IdentityMembershipIndex {
        Assert-XdrPortalConnection -Connection $connection
        $rows = Get-XdrIdentityExclusionPageSet -Connection $connection -Scope $Scope -ExclusionType $ExclusionType
        Assert-XdrPortalConnection -Connection $connection

        $index = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($row in $rows) {
            $key = $row.Id
            if ($ExclusionType -ceq 'DomainName') {
                $key = (ConvertTo-XdrIdentityExclusionDomainName -DomainName $key)[0]
                if ($null -ne $row.DomainName -and ($row.DomainName -isnot [string] -or
                    -not [string]::Equals((ConvertTo-XdrIdentityExclusionDomainName -DomainName $row.DomainName)[0],
                        $key, [StringComparison]::OrdinalIgnoreCase))) {
                    throw 'A Defender for Identity domain exclusion has conflicting identifiers.'
                }
            }
            if ($ExclusionType -cne 'DomainName') {
                $entityId = [guid]::Empty
                if ($key -isnot [string] -or [string]::IsNullOrWhiteSpace($key) -or $key -match '[\u0000-\u001f\u007f]') {
                    throw 'The Defender for Identity collection contains an invalid security principal ID.'
                }
                # Legacy exclusions may contain opaque IDs. Only resolved GUIDs can be targeted.
                if ([guid]::TryParse($key, [ref]$entityId) -and ($entityId -eq [guid]::Empty -or
                    -not [string]::Equals($key, $entityId.ToString('D'), [StringComparison]::OrdinalIgnoreCase))) {
                    throw 'The Defender for Identity collection contains an invalid security principal ID.'
                }
            }
            if (-not $index.TryAdd($key, $row)) {
                throw 'The Defender for Identity collection contains duplicate effective identifiers.'
            }
        }
        return $index
    }

    $before = Read-IdentityMembershipIndex
    $adding = $Action -eq 'Add'
    if ($adding -and ([long]$before.Count + $Targets.Length) -gt $script:XdrIdentityExclusionReadLimit) {
        throw "The requested additions would exceed the verified $script:XdrIdentityExclusionReadLimit-row limit for this exclusion collection."
    }
    foreach ($target in $Targets) {
        if ($before.ContainsKey($target) -eq $adding) {
            if ($adding) { throw "Identifier '$target' is already excluded in the selected scope." }
            throw "No matching $typeLabel exclusion for '$target' exists in the selected scope."
        }
    }

    $uri = 'https://security.microsoft.com/apiproxy/aatp/api/workspace/configuration/exclusion/{0}' -f [uri]::EscapeDataString($Scope)
    $method = if ($adding) { 'Post' } else { 'Delete' }
    $verifiedCount = 0
    foreach ($target in $Targets) {
        $wireId = if ($adding) { $target } else { $before[$target].Id }
        $body = ConvertTo-Json -InputObject @{
            ExclusionType = @($ExclusionType)
            ExcludedEntityIdentifiers = @($wireId)
        } -Depth 4 -Compress
        Assert-XdrPortalConnection -Connection $connection
        try {
            $null = Invoke-XdrPortalWriteRequest -Uri $uri -Method $method -Body $body -WebSession $connection.Session -Headers $connection.Headers -TimeoutSeconds 30 -ErrorAction Stop
            $after = Read-IdentityMembershipIndex
            $expectedCount = if ($adding) { $before.Count + 1 } else { $before.Count - 1 }
            if ($after.Count -ne $expectedCount -or $after.ContainsKey($target) -ne $adding) {
                throw 'Fresh reads did not confirm the requested membership change.'
            }
            foreach ($key in $before.get_Keys()) {
                if ([string]::Equals($key, $target, [StringComparison]::OrdinalIgnoreCase)) { continue }
                if (-not $after.ContainsKey($key) -or -not [string]::Equals(
                    (ConvertTo-XdrIdentityExclusionFingerprint -InputObject $before[$key]),
                    (ConvertTo-XdrIdentityExclusionFingerprint -InputObject $after[$key]),
                    [StringComparison]::Ordinal)) {
                    throw 'Fresh reads did not confirm preservation of unrelated exclusions.'
                }
            }
        } catch {
            throw [System.InvalidOperationException]::new(
                "The exclusion change for '$target' was not verified. Verified $verifiedCount of $($Targets.Length) previous changes. Read the scope before retrying.",
                $_.Exception
            )
        }
        $before = $after
        $verifiedCount++
    }
}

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
