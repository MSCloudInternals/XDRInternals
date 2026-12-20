function Get-XdrIsolationAllowRuleOrganization {
    <#
    .SYNOPSIS
        Resolves the Defender organization for an isolation rule operation.
    .DESCRIPTION
        Confirms that the native Defender tenant context matches the Entra tenant
        on the pinned connection and returns its canonical organization ID.
    .PARAMETER Connection
        The initialized and pinned Defender portal connection.
    .EXAMPLE
        $orgId = Get-XdrIsolationAllowRuleOrganization -Connection $connection
    .OUTPUTS
        System.String
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [pscustomobject]$Connection
    )

    # Defender's rule ownership uses OrgId, while the portal connection uses the Entra tenant ID.
    $tenantContext = Read-XdrPortalSettingsObject -Uri 'https://security.microsoft.com/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true' `
        -Connection $connection -SettingName 'tenant context' -ErrorAction Stop
    Assert-XdrPortalConnection -Connection $connection
    $guidPattern = '\A[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\z'
    $orgId = $tenantContext.OrgId
    $contextTenantId = $tenantContext.AuthInfo.TenantId
    $organization = [guid]::Empty
    if ($tenantContext.AuthInfo -isnot [System.Collections.IDictionary] -or
        $contextTenantId -isnot [string] -or -not [string]::Equals($contextTenantId, $Connection.TenantId, [StringComparison]::OrdinalIgnoreCase) -or
        $orgId -isnot [string] -or $orgId -cnotmatch $guidPattern -or
        -not [guid]::TryParseExact($orgId, 'D', [ref]$organization) -or $organization -eq [guid]::Empty) {
        throw 'The Defender tenant context did not identify the organization on the original connection.'
    }
    $orgId
}

function Get-XdrIsolationAllowRuleCollectionIndex {
    <#
    .SYNOPSIS
        Validates and indexes a native isolation allow-rule collection.
    .DESCRIPTION
        Checks the platform, rule type, organization, and canonical ID of each
        row before returning the index. Duplicate rule IDs are rejected.
    .PARAMETER Rules
        The complete array from the native collection response.
    .PARAMETER Platform
        The selected Defender platform.
    .PARAMETER OrgId
        The Defender organization ID verified for the pinned connection.
    .EXAMPLE
        $index = Get-XdrIsolationAllowRuleCollectionIndex -Rules $rules -Platform Windows -OrgId $orgId
    .OUTPUTS
        System.Collections.Generic.Dictionary[System.Guid, System.Object]
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.Dictionary[guid, object]])]
    param (
        $Rules,
        [Parameter(Mandatory)]
        [string]$Platform,
        [Parameter(Mandatory)]
        [string]$OrgId
    )

    $guidPattern = '\A[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\z'
    if ($rules -isnot [array]) {
        throw 'Expected an array of isolation allow rules.'
    }

    $rulesById = [System.Collections.Generic.Dictionary[guid, object]]::new()
    foreach ($entry in $rules) {
        if ($entry -isnot [pscustomobject]) {
            throw 'The isolation allow-rule collection contains a non-object row.'
        }
        $fields = [System.Collections.Generic.HashSet[string]]::new([string[]]$entry.PSObject.Properties.Name, [StringComparer]::Ordinal)
        $entryId = [guid]::Empty
        if (-not $fields.Contains('id') -or $entry.id -isnot [string] -or
            $entry.id -cnotmatch $guidPattern -or
            -not [guid]::TryParseExact($entry.id, 'D', [ref]$entryId) -or $entryId -eq [guid]::Empty) {
            throw 'The isolation allow-rule collection contains an invalid rule ID.'
        }
        if (-not ($fields.Contains('supportedOs') -and $fields.Contains('customizationType') -and $fields.Contains('orgId')) -or
            $entry.supportedOs -isnot [string] -or -not [string]::Equals($entry.supportedOs, $platform, [StringComparison]::Ordinal) -or
            $entry.customizationType -isnot [string] -or -not [string]::Equals($entry.customizationType, 'IsolationAllowRules', [StringComparison]::Ordinal) -or
            $entry.orgId -isnot [string] -or -not [string]::Equals($entry.orgId, $orgId, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'The isolation allow-rule collection contains a row that does not match the selected platform, rule type, and Defender organization.'
        }
        if (-not $rulesById.TryAdd($entryId, $entry)) {
            throw 'The isolation allow-rule collection contains a duplicate rule ID.'
        }
    }
    return $rulesById
}

function ConvertTo-XdrIsolationAllowRuleAddress {
    <#
    .SYNOPSIS
        Converts remote address literals and CIDRs to isolation allow-rule entries.
    .DESCRIPTION
        Validates IPv4 and IPv6 addresses and emits wire entries in input order.
    .PARAMETER RemoteIpAddress
        Up to 20 IPv4 or IPv6 hosts or ranges, as an array or comma-separated string.
    .EXAMPLE
        ConvertTo-XdrIsolationAllowRuleAddress -RemoteIpAddress '192.0.2.4', '2001:db8::/64'
    .OUTPUTS
        System.Collections.Hashtable
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$RemoteIpAddress
    )

    $addresses = @($RemoteIpAddress -split ',')
    if ($addresses.Count -gt 20) {
        throw 'RemoteIpAddress accepts at most 20 addresses or CIDR ranges.'
    }

    foreach ($entry in $addresses) {
        $addressText, $prefixText = $entry.Trim() -split '/', 2
        $addressText = $addressText.Trim()
        $address = $null
        # IPAddress.TryParse also accepts bracketed IPv6 endpoints, even with ports.
        if ($addressText -cnotmatch '\A[0-9A-Fa-f:.]+\z' -or -not [System.Net.IPAddress]::TryParse($addressText, [ref]$address)) {
            throw "Invalid RemoteIpAddress '$entry'. Specify a bare IPv4 or IPv6 address."
        }
        $ipv4 = $address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork
        if ($ipv4 -and -not [string]::Equals($address.ToString(), $addressText, [StringComparison]::Ordinal)) {
            throw "Invalid RemoteIpAddress '$entry'. Use canonical dotted-decimal IPv4 notation."
        }
        $prefix = $null
        if ($null -ne $prefixText) {
            $prefixText = $prefixText.Trim()
            $maxPrefix = if ($ipv4) { 32 } else { 128 }
            $number = 0
            if ($prefixText -cnotmatch '\A[1-9][0-9]*\z' -or -not [int]::TryParse($prefixText, [ref]$number) -or $number -gt $maxPrefix) {
                throw "Invalid RemoteIpAddress '$entry'. Use a prefix between 1 and $maxPrefix. Defender's form serializes a zero prefix as a host."
            }
            $prefix = $number
        }
        @{
            address = $addressText
            ipVersion = if ($ipv4) { 4 } else { 6 }
            prefix = $prefix
        }
    }
}

function Assert-XdrIsolationAllowRuleMatcher {
    <#
    .SYNOPSIS
        Validates supplied Windows isolation allow-rule matcher text.
    .DESCRIPTION
        Checks the format of supplied process, service, and package conditions.
        Empty values are handled by the caller as omitted or explicitly cleared.
    .PARAMETER ProcessPath
        The executable path.
    .PARAMETER ServiceName
        The Windows service short name.
    .PARAMETER PackageFamilyName
        The Windows package family name.
    .EXAMPLE
        Assert-XdrIsolationAllowRuleMatcher -ServiceName 'FixtureService'
    #>
    [CmdletBinding()]
    param (
        [string]$ProcessPath,
        [string]$ServiceName,
        [string]$PackageFamilyName
    )

    if ($ProcessPath -and $ProcessPath -notmatch '\A(?:[a-z]:\\|%(?:windir|systemroot|programfiles(?:\(x86\))?|programdata)%)[^<>:"/|?*\p{Cc}]+\.exe\z') {
        throw 'ProcessPath must be an absolute Windows executable path with a drive or supported environment variable and no wildcards.'
    }
    if ($ServiceName -match '[*\s\p{Cc}]') {
        throw 'ServiceName must be a Windows service short name without whitespace or an asterisk.'
    }
    if ($PackageFamilyName -and $PackageFamilyName -cnotmatch '\A[A-Za-z0-9.-]{3,50}_[0-9a-hjkmnp-tv-z]{13}\z') {
        throw 'PackageFamilyName must have the Defender package family format, for example MSTeams_8wekyb3d8bbwe.'
    }
}
