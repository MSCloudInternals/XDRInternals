function Remove-XdrEndpointConfigurationIsolationAllowRule {
    <#
    .SYNOPSIS
        Removes one Defender for Endpoint device isolation allow rule.

    .DESCRIPTION
        Looks up the exact rule ID in the selected platform on the original tenant
        connection. Sends one deletion and verifies the rule's absence with a
        fresh read. This command prompts for confirmation by default and requires
        direct invocation with explicit platform and rule ID.

    .PARAMETER OsPlatform
        The platform whose rule to remove. Specify Windows or MacOs.

    .PARAMETER Id
        The stable GUID from the rule's id property.

    .PARAMETER WhatIf
        Shows the targeted tenant, platform, and rule ID without sending a deletion.

    .PARAMETER Confirm
        Prompts for confirmation before removing the rule.

    .EXAMPLE
        Remove-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows -Id '178ad918-61f4-4cc6-9f15-72cadf182296' -WhatIf

    .OUTPUTS
        None
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param (
        [Parameter(Mandatory)]
        [ValidateSet('Windows', 'MacOs')]
        [string]$OsPlatform,

        [Parameter(Mandatory)]
        [ValidateScript({ $_ -ne [guid]::Empty })]
        [guid]$Id
    )

    begin {
        if ($PSCmdlet.MyInvocation.ExpectingInput) {
            throw 'Pipeline input is unsupported. Invoke the command directly with OsPlatform and Id.'
        }
    }

    end {
        $platform = if ($OsPlatform -eq 'Windows') { 'Windows' } else { 'MacOs' }
        $connection = Get-XdrPortalConnectionSnapshot
        $tenantId = $connection.TenantId
        if (-not $PSCmdlet.ShouldProcess("$platform isolation allow rule $Id in tenant $tenantId", 'Remove rule')) {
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

        function Find-IsolationAllowRule {
            Assert-XdrPortalConnection -Connection $connection
            $listUri = "https://security.microsoft.com/apiproxy/mtp/customizationApi/?customizationType=IsolationAllowRules&osPlatform=$platform"
            $rules = Invoke-RestMethod -Uri $listUri -Method Get -ContentType 'application/json' -WebSession $connection.Session -Headers $connection.Headers -ErrorAction Stop
            Assert-XdrPortalConnection -Connection $connection
            if ($rules -isnot [array]) {
                throw 'Expected an array of isolation allow rules.'
            }

            $seenIds = [System.Collections.Generic.HashSet[guid]]::new()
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
                if (-not $seenIds.Add($entryId)) {
                    throw 'The isolation allow-rule collection contains a duplicate rule ID.'
                }
                if ($entryId -eq $Id) {
                    $entry
                }
            }
        }

        $matchingRules = @(Find-IsolationAllowRule)
        if ($matchingRules.Count -ne 1) {
            throw 'The isolation allow-rule ID did not identify exactly one rule on the selected platform.'
        }
        $rule = $matchingRules[0]

        $Uri = "https://security.microsoft.com/apiproxy/mtp/customizationApi/$($rule.id)?customizationType=IsolationAllowRules"
        $cacheKey = "GetXdrEndpointConfigurationIsolationAllowRule$platform"
        Assert-XdrPortalConnection -Connection $connection
        try {
            $null = Invoke-XdrPortalWriteRequest -Uri $Uri -Method Delete -Body '{}' -WebSession $connection.Session -Headers $connection.Headers -ErrorAction Stop
            if (@(Find-IsolationAllowRule).Count -ne 0) {
                throw 'The rule is still present in the fresh isolation allow-rule collection.'
            }
        } catch {
            throw [InvalidOperationException]::new(
                'The isolation allow-rule deletion could not be verified. Refresh the rules on the original tenant before deciding whether to retry.',
                $_.Exception
            )
        } finally {
            Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
        }
    }
}
