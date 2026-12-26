function Remove-XdrConfigurationUnifiedRBACRoleDefinition {
    <#
    .SYNOPSIS
        Removes a Unified RBAC role definition in Microsoft Defender XDR.

    .DESCRIPTION
        Only custom roles can be changed. The current definition is checked before writing.

    .PARAMETER RoleDefinitionId
        UUID of the role definition.

    .PARAMETER WhatIf
        Shows the proposed change without sending it to Defender.

    .PARAMETER Confirm
        Prompts for confirmation before sending the change.

    .EXAMPLE
        Remove-XdrConfigurationUnifiedRBACRoleDefinition -RoleDefinitionId $role.Id -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [Alias('Id')]
        [ValidatePattern('^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z')]
        [string]$RoleDefinitionId
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection
        $baseUri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/roleDefinitions"
    }

    process {
        if ($PSCmdlet.ShouldProcess($RoleDefinitionId, 'Remove Unified RBAC role definition')) {
            $roles = @(Get-XdrConfigurationUnifiedRBACRoleDefinition -Force -ErrorAction Stop | Where-Object { $_.id -eq $RoleDefinitionId })
            if ($roles.Count -ne 1 -or $roles[0].isReadOnly -isnot [bool] -or $roles[0].isReadOnly) {
                throw 'Cannot change a read-only or unverified role definition.'
            }

            $uri = "$baseUri/$RoleDefinitionId"
            Assert-XdrPortalConnection -Connection $connection
            try {
                Invoke-XdrPortalWriteRequest -Uri $uri -Method Delete -WebSession $connection.Session -Headers $connection.Headers.Clone() -ErrorAction Stop
            } finally {
                Clear-XdrCache -CacheKey 'XdrUnifiedRBACRoleDefinition' -TenantId $connection.TenantId
                Clear-XdrCache -CacheKey "XdrUnifiedRBACRoleAssignment-$RoleDefinitionId" -TenantId $connection.TenantId
            }
        }
    }
}
