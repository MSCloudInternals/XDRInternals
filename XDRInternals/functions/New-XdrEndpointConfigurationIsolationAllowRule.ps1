function New-XdrEndpointConfigurationIsolationAllowRule {
    <#
    .SYNOPSIS
        Creates one Defender for Endpoint device isolation allow rule.

    .DESCRIPTION
        Creates one outbound rule for a single IPv4 host on Windows or macOS.
        A name already present on the selected platform blocks creation. The
        command prompts by default, sends one create request, and returns the
        verified rule from a fresh read on the original tenant. Coordinate
        concurrent creates because the name check and create are separate calls.

    .PARAMETER OsPlatform
        The platform for the new rule. Specify Windows or MacOs.

    .PARAMETER Name
        The nonblank name of the new rule.
        Timestamp strings that PowerShell parses as dates are unsupported.

    .PARAMETER Description
        The nonblank description of the new rule.
        Timestamp strings that PowerShell parses as dates are unsupported.

    .PARAMETER RemoteIpAddress
        The outbound destination as a canonical dotted-decimal IPv4 host address.

    .PARAMETER WhatIf
        Shows the target tenant, platform, name, and destination without contacting the portal.

    .PARAMETER Confirm
        Prompts for confirmation before contacting the portal.

    .EXAMPLE
        New-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Name 'Remote support' -Description 'Approved support destination' -RemoteIpAddress '192.0.2.10' -WhatIf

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
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Description,

        [Parameter(Mandatory)]
        [ValidateScript({
            $address = $null
            [System.Net.IPAddress]::TryParse($_, [ref]$address) -and
            $address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and
            [string]::Equals($address.ToString(), $_, [StringComparison]::Ordinal)
        })]
        [string]$RemoteIpAddress
    )

    begin {
        if ($PSCmdlet.MyInvocation.ExpectingInput) {
            throw 'Pipeline input is unsupported. Invoke the command directly with OsPlatform, Name, Description, and RemoteIpAddress.'
        }
        # Get and Set use PowerShell's default REST parser. Once it converts a
        # JSON string to a date, the original name or description cannot be verified.
        $text = ConvertTo-Json -InputObject @{ Name = $Name; Description = $Description } -Compress
        $dateParsing = @{}
        if ($PSVersionTable.PSVersion -ge [version]'7.5') {
            $dateParsing.DateKind = 'Default'
        }
        $parsedText = ConvertFrom-Json -InputObject $text @dateParsing -ErrorAction Stop
        foreach ($field in @('Name', 'Description')) {
            if ($parsedText.$field -isnot [string]) {
                throw "$field must be text that PowerShell preserves as a JSON string. Use wording other than a standalone timestamp."
            }
        }
    }

    end {
        $platform = if ($OsPlatform -eq 'Windows') { 'Windows' } else { 'MacOs' }
        $connection = Get-XdrPortalConnectionSnapshot
        $tenantId = $connection.TenantId
        if (-not $PSCmdlet.ShouldProcess("$platform outbound isolation allow rule '$Name' to $RemoteIpAddress in tenant $tenantId", 'Create rule')) {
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
            if ($statusCode -eq 206 -or
                ($responseHeaders -and
                    ($responseHeaders.Keys -match '^(content-range|x-ms-continuation(?:token|-token)?|continuation(?:token|-token)?|x-ms-next-page)$' -or
                        $responseHeaders['Link'] -match ';\s*rel\s*=\s*(?:"(?:[^"\s]+\s+)*next(?:\s+[^"\s]+)*"|next\s*(?:[,;]|$))'))) {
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
            if (-not (Test-IsolationRuleShape $allowRule @('direction', 'remoteIpAddress') -AllowNullExtensions) -or
                $allowRule.direction -isnot [string] -or
                -not [string]::Equals($allowRule.direction, 'Out', [StringComparison]::Ordinal) -or
                $allowRule.remoteIpAddress -isnot [array] -or $allowRule.remoteIpAddress.Length -ne 1) {
                return $false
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
            $hostAddress = $allowRule.remoteIpAddress[0]
            return (
                (Test-IsolationRuleShape $hostAddress @('address', 'ipVersion', 'prefix') -AllowNullExtensions) -and
                $null -eq $hostAddress.prefix -and ($hostAddress.ipVersion -is [int] -or $hostAddress.ipVersion -is [long]) -and
                $hostAddress.ipVersion -eq 4 -and $hostAddress.address -is [string] -and
                [string]::Equals($hostAddress.address, $RemoteIpAddress, [StringComparison]::Ordinal) -and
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
            allowRule = @{
                direction = 'Out'
                ipProtocolNumber = $null
                remoteIpAddress = @(@{ address = $RemoteIpAddress; ipVersion = 4; prefix = $null })
            }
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
