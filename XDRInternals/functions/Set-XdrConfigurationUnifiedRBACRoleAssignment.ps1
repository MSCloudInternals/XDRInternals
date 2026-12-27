function Set-XdrConfigurationUnifiedRBACRoleAssignment {
    <#
    .SYNOPSIS
        Updates a Unified RBAC role assignment in Microsoft Defender XDR.

    .DESCRIPTION
        Reads the current assignment and replaces only the supplied fields before sending a full PUT.

    .PARAMETER RoleDefinitionId
        UUID of the role definition.

    .PARAMETER RoleAssignmentId
        UUID of the role assignment.

    .PARAMETER DisplayName
        Name shown in Defender.

    .PARAMETER AppScopeIds
        Application scope IDs. Omit to preserve current scopes.

    .PARAMETER Scopes
        Scope entries for this assignment.

    .PARAMETER PrincipalId
        Principal GUIDs used to build assignees. Replaces the full list. Cannot be combined with Assignees or PrincipalIds.

    .PARAMETER PrincipalType
        Type shared by all PrincipalId entries. Defaults to User.

    .PARAMETER Assignees
        Portal assignee records.

    .PARAMETER DataCollections
        Data collection entries.

    .PARAMETER AllowedLabelIds
        Label IDs to allow.

    .PARAMETER RestrictedLabelIds
        Label IDs to restrict.

    .PARAMETER WhatIf
        Shows the proposed change without sending it to Defender.

    .PARAMETER Confirm
        Prompts for confirmation before sending the change.

    .EXAMPLE
        Set-XdrConfigurationUnifiedRBACRoleAssignment -RoleDefinitionId $role.Id -RoleAssignmentId $assignment.Id -DisplayName 'Audit readers'
    #>
    [CmdletBinding(PositionalBinding = $false, DefaultParameterSetName = 'Explicit', SupportsShouldProcess = $true)]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Position = 0, Mandatory, ValueFromPipelineByPropertyName)]
        [ValidatePattern('^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z')]
        [string]$RoleDefinitionId,

        [Parameter(Position = 1, Mandatory, ValueFromPipelineByPropertyName)]
        [Alias('Id')]
        [ValidatePattern('^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z')]
        [string]$RoleAssignmentId,

        [Parameter(Position = 2)]
        [ValidateNotNullOrEmpty()]
        [string]$DisplayName,

        [Parameter(Position = 3)]
        [string[]]$AppScopeIds,

        [Parameter(Position = 4)]
        [object[]]$Scopes,

        [Parameter(Mandatory, ParameterSetName = 'Friendly')]
        [ValidateNotNullOrEmpty()]
        [ValidatePattern('^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z')]
        [string[]]$PrincipalId,

        [Parameter(ParameterSetName = 'Friendly')]
        [ValidateSet('User', 'Group', 'ServicePrincipal')]
        [string]$PrincipalType = 'User',

        [Parameter(Position = 5, ParameterSetName = 'Explicit')]
        [object[]]$Assignees,

        [Parameter(Position = 6)]
        [object[]]$DataCollections,

        [Parameter(Position = 7)]
        [string[]]$AllowedLabelIds,

        [Parameter(Position = 8)]
        [string[]]$RestrictedLabelIds
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection
        $baseUri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/roleDefinitions"
    }

    process {
        $fields = 'DisplayName', 'AppScopeIds', 'Scopes', 'Assignees', 'DataCollections', 'AllowedLabelIds', 'RestrictedLabelIds'
        if ($PSCmdlet.ParameterSetName -ne 'Friendly' -and -not ($fields | Where-Object { $PSBoundParameters.ContainsKey($_) })) {
            throw 'Specify at least one field to update.'
        }

        if ($PSCmdlet.ShouldProcess($RoleAssignmentId, 'Update Unified RBAC role assignment')) {
            $matchesById = @(Get-XdrConfigurationUnifiedRBACRoleAssignment -RoleDefinitionId $RoleDefinitionId -Force -ErrorAction Stop |
                Where-Object { $_.id -eq $RoleAssignmentId })
            if ($matchesById.Count -ne 1) { throw 'Expected exactly one matching role assignment.' }
            $current = $matchesById[0]
            $payload = @{ id = $RoleAssignmentId; roleDefinitionId = $RoleDefinitionId }
            foreach ($field in $fields) {
                $key = $field.Substring(0, 1).ToLowerInvariant() + $field.Substring(1)
                $value = $current.$field
                if ($PSBoundParameters.ContainsKey($field)) { $value = $PSBoundParameters[$field] }
                if ($field -eq 'Assignees' -and $PSCmdlet.ParameterSetName -eq 'Friendly') {
                    $value = @(foreach ($id in $PrincipalId) { @{ id = $id; type = $PrincipalType } })
                }
                if ($field -eq 'DisplayName') {
                    if ([string]::IsNullOrWhiteSpace($value)) { throw 'Missing assignment display name.' }
                    $payload[$key] = $value
                } else {
                    # Defender returns null for label filters with no entries.
                    if ($null -eq $value -and $field -in 'AllowedLabelIds', 'RestrictedLabelIds') {
                        $value = @()
                    }
                    if ($value -isnot [System.Collections.IList]) { throw "Expected an array for $field." }
                    $payload[$key] = @($value)
                }
            }
            $uri = "$baseUri/$RoleDefinitionId/roleAssignments/$RoleAssignmentId"
            $body = ConvertTo-Json -InputObject $payload -Depth 30 -Compress -ErrorAction Stop -WarningAction Stop
            Assert-XdrPortalConnection -Connection $connection
            try {
                Invoke-XdrPortalWriteRequest -Uri $uri -Method Put -Body $body -WebSession $connection.Session -Headers $connection.Headers.Clone() -ErrorAction Stop
            } finally {
                Clear-XdrCache -CacheKey 'XdrUnifiedRBACRoleDefinition' -TenantId $connection.TenantId
                Clear-XdrCache -CacheKey "XdrUnifiedRBACRoleAssignment-$RoleDefinitionId" -TenantId $connection.TenantId
            }
        }
    }
}
