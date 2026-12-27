function Remove-XdrConfigurationUnifiedRBACRoleAssignment {
    <#
    .SYNOPSIS
        Removes a Unified RBAC role assignment in Microsoft Defender XDR.

    .DESCRIPTION
        Deletes the specified assignment from its parent role.

    .PARAMETER RoleDefinitionId
        UUID of the role definition.

    .PARAMETER RoleAssignmentId
        UUID of the role assignment.

    .PARAMETER WhatIf
        Shows the proposed change without sending it to Defender.

    .PARAMETER Confirm
        Prompts for confirmation before sending the change.

    .EXAMPLE
        Remove-XdrConfigurationUnifiedRBACRoleAssignment -RoleDefinitionId $role.Id -RoleAssignmentId $assignment.Id -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [ValidatePattern('^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z')]
        [string]$RoleDefinitionId,

        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [Alias('Id')]
        [ValidatePattern('^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z')]
        [string]$RoleAssignmentId
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection
        $baseUri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/roleDefinitions"
    }

    process {
        if ($PSCmdlet.ShouldProcess($RoleAssignmentId, 'Remove Unified RBAC role assignment')) {
            $uri = "$baseUri/$RoleDefinitionId/roleAssignments/$RoleAssignmentId"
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
