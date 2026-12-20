function Remove-XdrEndpointConfigurationIsolationAllowRule {
    <#
    .SYNOPSIS
        Removes one Defender for Endpoint device isolation allow rule.

    .DESCRIPTION
        Looks up the exact rule ID in the selected platform on the original tenant
        connection. Sends one deletion and verifies the rule's absence with a
        fresh read. This command prompts for confirmation for each rule by default.
        Pass rules from Get-XdrEndpointConfigurationIsolationAllowRule with OsPlatform selected.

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

    .EXAMPLE
        Get-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows |
            Remove-XdrEndpointConfigurationIsolationAllowRule -WhatIf

    .OUTPUTS
        None
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param (
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [Alias('supportedOs')]
        [ValidateSet('Windows', 'MacOs')]
        [string]$OsPlatform,

        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [ValidateScript({ $_ -ne [guid]::Empty })]
        [guid]$Id
    )

    begin {
        $connection = $null

        function Find-IsolationAllowRule {
            Assert-XdrPortalConnection -Connection $connection
            $listUri = "https://security.microsoft.com/apiproxy/mtp/customizationApi/?customizationType=IsolationAllowRules&osPlatform=$platform"
            $rules = Invoke-RestMethod -Uri $listUri -Method Get -ContentType 'application/json' -WebSession $connection.Session -Headers $connection.Headers -ErrorAction Stop
            Assert-XdrPortalConnection -Connection $connection
            $rulesById = Get-XdrIsolationAllowRuleCollectionIndex -Rules $rules -Platform $platform -OrgId $orgId
            if ($rulesById.ContainsKey($Id)) { $rulesById[$Id] }
        }
    }

    process {
        $platform = if ($OsPlatform -eq 'Windows') { 'Windows' } else { 'MacOs' }
        if ($null -eq $connection) { $connection = Get-XdrPortalConnectionSnapshot }
        $tenantId = $connection.TenantId
        if (-not $PSCmdlet.ShouldProcess("$platform isolation allow rule $Id in tenant $tenantId", 'Remove rule')) {
            return
        }

        Assert-XdrPortalConnection -Connection $connection
        $null = Initialize-XdrCollectionReadConnection
        Assert-XdrPortalConnection -Connection $connection

        $orgId = Get-XdrIsolationAllowRuleOrganization -Connection $connection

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
