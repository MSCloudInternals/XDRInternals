function Set-XdrConfigurationUnifiedRBACRoleDefinition {
    <#
    .SYNOPSIS
        Updates a Unified RBAC role definition in Microsoft Defender XDR.

    .DESCRIPTION
        Only custom roles can be changed. The current definition is checked before writing.

    .PARAMETER RoleDefinitionId
        UUID of the role definition.

    .PARAMETER DisplayName
        Name shown in Defender.

    .PARAMETER Description
        Text describing the role.

    .PARAMETER AllowedResourceActions
        Resource actions to grant as a single permission entry.

    .PARAMETER IsEnabled
        Whether the role is enabled. Omit to preserve the current setting.

    .PARAMETER WhatIf
        Shows the proposed change without sending it to Defender.

    .PARAMETER Confirm
        Prompts for confirmation before sending the change.

    .EXAMPLE
        Set-XdrConfigurationUnifiedRBACRoleDefinition -RoleDefinitionId $role.Id -DisplayName 'Audit readers'
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [Alias('Id')]
        [ValidatePattern('^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z')]
        [string]$RoleDefinitionId,

        [ValidateNotNullOrEmpty()]
        [string]$DisplayName,

        [string]$Description,

        [string[]]$AllowedResourceActions,

        [bool]$IsEnabled
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection
        $baseUri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/roleDefinitions"
    }

    process {
        $fields = 'DisplayName', 'Description', 'AllowedResourceActions', 'IsEnabled'
        if (-not ($fields | Where-Object { $PSBoundParameters.ContainsKey($_) })) {
            throw 'Specify at least one field to update.'
        }

        if ($PSCmdlet.ShouldProcess($RoleDefinitionId, 'Update Unified RBAC role definition')) {
            $roles = @(Get-XdrConfigurationUnifiedRBACRoleDefinition -Force -ErrorAction Stop | Where-Object { $_.id -eq $RoleDefinitionId })
            if ($roles.Count -ne 1 -or $roles[0].isReadOnly -isnot [bool] -or $roles[0].isReadOnly) {
                throw 'Cannot change a read-only or unverified role definition.'
            }

            # Defender enables disabled roles when isEnabled is omitted from PATCH.
            $enabled = $IsEnabled
            if (-not $PSBoundParameters.ContainsKey('IsEnabled')) {
                $enabled = $roles[0].isEnabled
                if ($enabled -isnot [bool]) {
                    throw 'Cannot preserve isEnabled because the current role lacks a boolean isEnabled value.'
                }
            }

            $payload = @{ id = $RoleDefinitionId; isEnabled = $enabled }
            if ($PSBoundParameters.ContainsKey('DisplayName')) { $payload.displayName = $DisplayName }
            if ($PSBoundParameters.ContainsKey('Description')) { $payload.description = $Description }
            if ($PSBoundParameters.ContainsKey('AllowedResourceActions')) {
                $payload.rolePermissions = @(@{ allowedResourceActions = @($AllowedResourceActions) })
            }
            $uri = "$baseUri/$RoleDefinitionId"
            $body = ConvertTo-Json -InputObject $payload -Depth 30 -Compress -ErrorAction Stop -WarningAction Stop
            Assert-XdrPortalConnection -Connection $connection
            try {
                Invoke-XdrPortalWriteRequest -Uri $uri -Method Patch -Body $body -WebSession $connection.Session -Headers $connection.Headers.Clone() -ErrorAction Stop
            } finally {
                Clear-XdrCache -CacheKey 'XdrUnifiedRBACRoleDefinition' -TenantId $connection.TenantId
            }
        }
    }
}
