function New-XdrEndpointConfigurationIsolationAllowRule {
    <#
    .SYNOPSIS
        Creates one Defender for Endpoint device isolation allow rule.

    .DESCRIPTION
        Creates one inbound or outbound rule on Windows or macOS. Windows
        requires at least one of ProcessPath, ServiceName, PackageFamilyName,
        or RemoteIpAddress. ServiceName and PackageFamilyName are mutually
        exclusive. macOS requires RemoteIpAddress.
        A name already present on the selected platform blocks creation. The
        command prompts by default, sends one create request, and returns the
        verified rule from a fresh read on the original tenant. Coordinate
        concurrent creates because the name check and create are separate calls.

    .PARAMETER OsPlatform
        The platform for the new rule. Specify Windows or MacOs.

    .PARAMETER Name
        The nonblank name of the new rule, up to 256 characters.
        Timestamp strings that PowerShell parses as dates are unsupported.

    .PARAMETER Description
        The nonblank description of the new rule, up to 256 characters.
        Timestamp strings that PowerShell parses as dates are unsupported.

    .PARAMETER RemoteIpAddress
        One or more remote IPv4 or IPv6 host addresses or CIDR ranges. Supply
        an array of strings or a comma-separated string, up to 20 entries.
        The remote endpoint is the destination for outbound rules and the
        source for inbound rules. Use unscoped addresses and nonzero CIDR
        prefixes. Defender's form serializes a zero prefix as a host.

    .PARAMETER Direction
        The traffic direction, Outbound (default) or Inbound.

    .PARAMETER ProcessPath
        The Windows executable path, up to 260 characters. Use an absolute
        drive path or start with %WINDIR%, %SystemRoot%, %ProgramFiles%,
        %ProgramFiles(x86)%, or %ProgramData%. Wildcards are unsupported.

    .PARAMETER ServiceName
        The Windows service short name, up to 256 characters.

    .PARAMETER PackageFamilyName
        The Windows package family name, up to 256 characters.

    .PARAMETER WhatIf
        Shows the target tenant, platform, name, direction, and match conditions without contacting the portal.

    .PARAMETER Confirm
        Prompts for confirmation before contacting the portal.

    .EXAMPLE
        New-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Name 'Remote support' -Description 'Approved support destination' -RemoteIpAddress '192.0.2.10' -WhatIf

    .EXAMPLE
        New-XdrEndpointConfigurationIsolationAllowRule -OsPlatform MacOs -Name 'Inbound support' -Description 'Approved support sources' -Direction Inbound -RemoteIpAddress '192.0.2.10', '2001:db8:1::/64' -WhatIf

    .OUTPUTS
        System.Management.Automation.PSCustomObject
        Returns the verified rule with its persistent Defender ID after successful creation.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory)]
        [ValidateSet('Windows', 'MacOs')]
        [string]$OsPlatform,

        [Parameter(Mandatory)]
        [ValidateLength(1, 256)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateLength(1, 256)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Description,

        [ValidateNotNullOrEmpty()]
        [string[]]$RemoteIpAddress,

        [ValidateSet('Outbound', 'Inbound')]
        [string]$Direction = 'Outbound',

        [ValidateLength(1, 260)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$ProcessPath,

        [ValidateLength(1, 256)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$ServiceName,

        [ValidateLength(1, 256)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$PackageFamilyName
    )

    begin {
        if ($PSCmdlet.MyInvocation.ExpectingInput) {
            throw 'Pipeline input is unsupported. Invoke the command directly with the rule settings.'
        }
        $platform = if ($OsPlatform -eq 'Windows') { 'Windows' } else { 'MacOs' }
        $hasWindowsMatcher = $ProcessPath -or $ServiceName -or $PackageFamilyName
        if ($platform -eq 'MacOs' -and $hasWindowsMatcher) {
            throw 'ProcessPath, ServiceName, and PackageFamilyName require Windows.'
        }
        if ($ServiceName -and $PackageFamilyName) {
            throw 'Specify either ServiceName or PackageFamilyName.'
        }
        if (-not ($RemoteIpAddress -or $hasWindowsMatcher)) {
            if ($platform -eq 'MacOs') { throw 'RemoteIpAddress is required for macOS.' }
            throw 'Specify at least one of RemoteIpAddress, ProcessPath, ServiceName, or PackageFamilyName.'
        }
        if ($ProcessPath -and $ProcessPath -notmatch '\A(?:[a-z]:\\|%(?:windir|systemroot|programfiles(?:\(x86\))?|programdata)%)[^<>:"/|?*\p{Cc}]+\.exe\z') {
            throw 'ProcessPath must be an absolute Windows executable path with a drive or supported environment variable and no wildcards.'
        }
        if ($ServiceName -match '[*\s\p{Cc}]') {
            throw 'ServiceName must be a Windows service short name without whitespace or an asterisk.'
        }
        if ($PackageFamilyName -and $PackageFamilyName -cnotmatch '\A[A-Za-z0-9.-]{3,50}_[0-9a-hjkmnp-tv-z]{13}\z') {
            throw 'PackageFamilyName must have the Defender package family format, for example MSTeams_8wekyb3d8bbwe.'
        }

        $allowSettings = @{
            direction = if ($Direction -eq 'Inbound') { 'In' } else { 'Out' }
            ipProtocolNumber = $null
            remoteIpAddress = @()
        }
        $matchSummary = @()
        if ($PSBoundParameters.ContainsKey('RemoteIpAddress')) {
            $addresses = @($RemoteIpAddress -split ',')
            if ($addresses.Count -gt 20) {
                throw 'RemoteIpAddress accepts at most 20 addresses or CIDR ranges.'
            }
            $allowSettings.remoteIpAddress = @(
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
            )
            $matchSummary += "RemoteIpAddress '$($addresses -join ', ')'"
        }
        foreach ($matcher in @(
            @{ Parameter = 'ProcessPath'; Field = 'applicationPath' }
            @{ Parameter = 'ServiceName'; Field = 'serviceName' }
            @{ Parameter = 'PackageFamilyName'; Field = 'packageFamilyName' }
        )) {
            if ($PSBoundParameters.ContainsKey($matcher.Parameter)) {
                $value = $PSBoundParameters[$matcher.Parameter]
                $allowSettings[$matcher.Field] = $value
                $matchSummary += "$($matcher.Parameter) '$value'"
            }
        }
        # Get and Set use PowerShell's default REST parser. Once it converts a
        # JSON string to a date, the original name or description cannot be verified.
        $textFields = @{ Name = $Name; Description = $Description }
        foreach ($field in @('ProcessPath', 'ServiceName', 'PackageFamilyName')) {
            if ($PSBoundParameters.ContainsKey($field)) {
                $textFields[$field] = $PSBoundParameters[$field]
            }
        }
        $text = ConvertTo-Json -InputObject $textFields -Compress
        $dateParsing = @{}
        if ($PSVersionTable.PSVersion -ge [version]'7.5') {
            $dateParsing.DateKind = 'Default'
        }
        $parsedText = ConvertFrom-Json -InputObject $text @dateParsing -ErrorAction Stop
        foreach ($field in $textFields.Keys) {
            if ($parsedText.$field -isnot [string]) {
                throw "$field must be text that PowerShell preserves as a JSON string. Use wording other than a standalone timestamp."
            }
        }
    }

    end {
        $connection = Get-XdrPortalConnectionSnapshot
        $tenantId = $connection.TenantId
        if (-not $PSCmdlet.ShouldProcess("$platform $Direction isolation allow rule '$Name' in tenant $tenantId ($($matchSummary -join ', '))", 'Create rule')) {
            return
        }

        Assert-XdrPortalConnection -Connection $connection
        $null = Initialize-XdrCollectionReadConnection
        Assert-XdrPortalConnection -Connection $connection

        # Defender's rule ownership uses OrgId, while the portal connection uses the Entra tenant ID.
        $tenantContext = Read-XdrPortalSettingsObject -Uri 'https://security.microsoft.com/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true' `
            -Connection $connection -SettingName 'tenant context' -ErrorAction Stop
        Assert-XdrPortalConnection -Connection $connection
        $guidPattern = '\A[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\z'
        $orgId = $tenantContext.OrgId
        $contextTenantId = $tenantContext.AuthInfo.TenantId
        $organization = [guid]::Empty
        if ($tenantContext.AuthInfo -isnot [System.Collections.IDictionary] -or
            $contextTenantId -isnot [string] -or -not [string]::Equals($contextTenantId, $tenantId, [StringComparison]::OrdinalIgnoreCase) -or
            $orgId -isnot [string] -or $orgId -cnotmatch $guidPattern -or
            -not [guid]::TryParseExact($orgId, 'D', [ref]$organization) -or $organization -eq [guid]::Empty) {
            throw 'The Defender tenant context did not identify the organization on the original connection.'
        }

        function Read-IsolationAllowRuleCollection {
            Assert-XdrPortalConnection -Connection $connection
            $listUri = "${collectionUri}?customizationType=IsolationAllowRules&osPlatform=$platform"
            $redirectLimit = $connection.Session.MaximumRedirection
            $statusCode = $null
            $responseHeaders = $null
            try {
                $rules = Invoke-RestMethod -Uri $listUri -Method Get -MaximumRedirection 0 -ContentType 'application/json' `
                    -WebSession $connection.Session -Headers $connection.Headers -StatusCodeVariable statusCode -ResponseHeadersVariable responseHeaders -ErrorAction Stop
            } finally {
                $connection.Session.MaximumRedirection = $redirectLimit
            }
            Assert-XdrPortalConnection -Connection $connection
            # Consume URI references and quoted parameters as units so that
            # text inside them cannot be mistaken for a relation parameter.
            $linkPattern = '<[^>]*>|"(?:\\.|[^"\\])*"|;\s*rel\s*=\s*(?:"(?<relation>[^"]*)"|(?<relation>[^,;\s]+))'
            $nextLinks = if ($responseHeaders) {
                [regex]::Matches(($responseHeaders['Link'] -join ','), $linkPattern, 'IgnoreCase') |
                    Where-Object { ($_.Groups['relation'].Value -split '\s+') -contains 'next' }
            }
            if ($statusCode -eq 206 -or
                ($responseHeaders -and
                    ($responseHeaders.Keys -match '^(content-range|x-ms-continuation(?:token|-token)?|continuation(?:token|-token)?|x-ms-next-page)$' -or
                        $nextLinks))) {
                throw 'The isolation allow-rule collection advertised partial results.'
            }
            if ($rules -isnot [array]) {
                throw 'Expected an array of isolation allow rules.'
            }

            $rulesById = [System.Collections.Generic.Dictionary[guid, object]]::new()
            foreach ($entry in $rules) {
                if ($entry -isnot [pscustomobject]) {
                    throw 'The isolation allow-rule collection contains a non-object row.'
                }
                $entryId = [guid]::Empty
                if ($entry.id -isnot [string] -or
                    $entry.id -cnotmatch $guidPattern -or
                    -not [guid]::TryParseExact($entry.id, 'D', [ref]$entryId) -or $entryId -eq [guid]::Empty) {
                    throw 'The isolation allow-rule collection contains an invalid rule ID.'
                }
                if ($entry.supportedOs -isnot [string] -or -not [string]::Equals($entry.supportedOs, $platform, [StringComparison]::Ordinal) -or
                    $entry.customizationType -isnot [string] -or -not [string]::Equals($entry.customizationType, 'IsolationAllowRules', [StringComparison]::Ordinal) -or
                    $entry.orgId -isnot [string] -or -not [string]::Equals($entry.orgId, $orgId, [StringComparison]::OrdinalIgnoreCase)) {
                    throw 'The isolation allow-rule collection contains a row that does not match the selected platform, rule type, and Defender organization.'
                }
                if (-not $rulesById.TryAdd($entryId, $entry)) {
                    throw 'The isolation allow-rule collection contains a duplicate rule ID.'
                }
                if ($entry.name -isnot [string] -or [string]::IsNullOrWhiteSpace($entry.name)) {
                    throw 'The isolation allow-rule collection contains an invalid rule name.'
                }
            }
            return ,$rulesById
        }

        function Test-IsolationRuleShape {
            param ($Value, [string[]]$Fields, [switch]$AllowNullExtensions)

            if ($Value -isnot [pscustomobject]) {
                return $false
            }
            $remaining = [System.Collections.Generic.HashSet[string]]::new($Fields, [StringComparer]::Ordinal)
            foreach ($property in $Value.PSObject.Properties) {
                if (-not $remaining.Remove($property.Name) -and (-not $AllowNullExtensions -or $null -ne $property.Value)) {
                    return $false
                }
            }
            $remaining.Count -eq 0
        }

        function Test-CreatedIsolationRule {
            param ($Rule)

            $fields = @('allowRule', 'createTime', 'createdBy', 'customizationType', 'description', 'id',
                'lastModificationTime', 'modifiedBy', 'name', 'orgId', 'profileId', 'supportedOs')
            if (-not (Test-IsolationRuleShape $Rule $fields)) {
                return $false
            }
            $allowRule = $Rule.allowRule
            $requiredSettings = @($allowSettings.Keys | Where-Object { $null -ne $allowSettings[$_] -and $_ -ne 'remoteIpAddress' })
            $actualAddresses = $allowRule.remoteIpAddress
            $expectedAddresses = $allowSettings.remoteIpAddress
            $addressFields = if ($expectedAddresses.Length -gt 0 -or $null -ne $actualAddresses) {
                $requiredSettings + 'remoteIpAddress'
            } else {
                $requiredSettings
            }
            if (-not (Test-IsolationRuleShape $allowRule $addressFields -AllowNullExtensions)) {
                return $false
            }
            foreach ($field in $requiredSettings) {
                if ($allowRule.$field -isnot [string] -or
                    -not [string]::Equals($allowRule.$field, $allowSettings[$field], [StringComparison]::Ordinal)) {
                    return $false
                }
            }
            if ($expectedAddresses.Length -gt 0 -or $null -ne $actualAddresses) {
                if ($actualAddresses -isnot [array] -or $actualAddresses.Length -ne $expectedAddresses.Length) {
                    return $false
                }
                for ($index = 0; $index -lt $expectedAddresses.Length; $index++) {
                    $actual = $actualAddresses[$index]
                    $expected = $expectedAddresses[$index]
                    if (-not (Test-IsolationRuleShape $actual @('address', 'ipVersion', 'prefix') -AllowNullExtensions) -or
                        $actual.address -isnot [string] -or
                        -not [string]::Equals($actual.address, $expected.address, [StringComparison]::Ordinal) -or
                        ($actual.ipVersion -isnot [int] -and $actual.ipVersion -isnot [long]) -or
                        $actual.ipVersion -ne $expected.ipVersion -or
                        ($null -ne $actual.prefix -and $actual.prefix -isnot [int] -and $actual.prefix -isnot [long]) -or
                        $actual.prefix -ne $expected.prefix) {
                        return $false
                    }
                }
            }
            foreach ($field in @('createdBy', 'modifiedBy', 'profileId')) {
                if ($null -ne $Rule.$field -and $Rule.$field -isnot [string]) { return $false }
            }
            foreach ($field in @('createTime', 'lastModificationTime')) {
                if ($field -eq 'createTime' -and $null -eq $Rule.$field) { continue }
                $timestamp = [datetimeoffset]::MinValue
                if ($Rule.$field -isnot [datetime] -and $Rule.$field -isnot [datetimeoffset] -and
                    ($Rule.$field -isnot [string] -or -not [datetimeoffset]::TryParse(
                        $Rule.$field, [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$timestamp))) {
                    return $false
                }
            }
            return (
                $Rule.name -is [string] -and [string]::Equals($Rule.name, $Name, [StringComparison]::Ordinal) -and
                $Rule.description -is [string] -and [string]::Equals($Rule.description, $Description, [StringComparison]::Ordinal) -and
                $Rule.supportedOs -is [string] -and [string]::Equals($Rule.supportedOs, $platform, [StringComparison]::Ordinal) -and
                $Rule.customizationType -is [string] -and [string]::Equals($Rule.customizationType, 'IsolationAllowRules', [StringComparison]::Ordinal) -and
                $Rule.orgId -is [string] -and [string]::Equals($Rule.orgId, $orgId, [StringComparison]::OrdinalIgnoreCase)
            )
        }

        # The collection route serves several customization types. XDRay uses generic replay.
        $collectionUri = 'https://security.microsoft.com/apiproxy/mtp/customizationApi/'
        $before = Read-IsolationAllowRuleCollection
        foreach ($entry in $before.Values) {
            if ([string]::Equals($entry.name, $Name, [StringComparison]::OrdinalIgnoreCase)) {
                throw 'An isolation allow rule with that name already exists on the selected platform.'
            }
        }

        # The native create sends a client UUID. Defender assigns the persistent rule ID in the response.
        $requestId = [guid]::NewGuid()
        $body = @{
            allowRule = $allowSettings
            customizationType = 'IsolationAllowRules'
            description = $Description
            id = $requestId.ToString('D')
            name = $Name
            supportedOs = $platform
        } | ConvertTo-Json -Depth 5 -Compress -WarningAction Stop

        Assert-XdrPortalConnection -Connection $connection
        $cacheKey = "GetXdrEndpointConfigurationIsolationAllowRule$platform"
        try {
            $result = Invoke-XdrPortalWriteRequest -Uri $collectionUri -Method Post -Body $body -WebSession $connection.Session -Headers $connection.Headers -ErrorAction Stop
            Assert-XdrPortalConnection -Connection $connection
            $createdId = [guid]::Empty
            if (-not (Test-CreatedIsolationRule $result) -or $result.id -isnot [string] -or
                $result.id -cnotmatch $guidPattern -or -not [guid]::TryParseExact($result.id, 'D', [ref]$createdId) -or
                $createdId -eq [guid]::Empty -or $before.ContainsKey($createdId)) {
                throw 'The create response did not identify a new rule with the requested settings.'
            }

            $after = Read-IsolationAllowRuleCollection
            $verified = $after[$createdId]
            $sameName = @($after.Values | Where-Object { [string]::Equals($_.name, $Name, [StringComparison]::OrdinalIgnoreCase) })
            if ($sameName.Count -ne 1 -or -not (Test-CreatedIsolationRule $verified)) {
                throw 'The fresh collection did not confirm exactly one new rule with the returned ID and requested settings.'
            }
        } catch {
            throw [InvalidOperationException]::new(
                'The isolation allow-rule creation could not be verified. Refresh the rules on the original tenant before deciding whether to retry.',
                $_.Exception
            )
        } finally {
            Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
        }
        $verified
    }
}
