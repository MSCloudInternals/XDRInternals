function New-XdrConfigurationUnifiedRBACRoleAssignment {
    <#
    .SYNOPSIS
        Creates a Unified RBAC role assignment in Microsoft Defender XDR.

    .DESCRIPTION
        Grants the role to principals using the supplied scopes.

        Earlier versions accepted -PrincipalId as an abbreviation for -PrincipalIds.
        Now -PrincipalId generates assignee records. If you supply -Assignees,
        spell out -PrincipalIds to keep using your explicit records.

    .PARAMETER RoleDefinitionId
        UUID of the role definition.

    .PARAMETER DisplayName
        Name shown in Defender.

    .PARAMETER PrincipalIds
        Directory IDs of the assigned principals.

    .PARAMETER AppScopeIds
        Application scope IDs. Creation defaults to All.

    .PARAMETER Scopes
        Scope entries for this assignment.

    .PARAMETER PrincipalId
        Principal GUIDs used to build assignees. Replaces the full list. Cannot be combined with Assignees or PrincipalIds.

    .PARAMETER PrincipalType
        Choose User or Group for all PrincipalId entries. Defaults to User.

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
        New-XdrConfigurationUnifiedRBACRoleAssignment -RoleDefinitionId $role.Id -DisplayName 'Audit readers' -PrincipalId $group.Id -PrincipalType Group
    #>
    [CmdletBinding(PositionalBinding = $false, DefaultParameterSetName = 'Explicit', SupportsShouldProcess = $true)]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Position = 0, Mandatory, ValueFromPipelineByPropertyName)]
        [Alias('Id')]
        [ValidatePattern('^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z')]
        [string]$RoleDefinitionId,

        [Parameter(Position = 1, Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$DisplayName,

        [Parameter(Position = 2, Mandatory, ParameterSetName = 'Explicit')]
        [ValidateNotNullOrEmpty()]
        [string[]]$PrincipalIds,

        [Parameter(Position = 3)]
        [string[]]$AppScopeIds = @('All'),

        [Parameter(Position = 4)]
        [object[]]$Scopes = @(),

        [Parameter(Mandatory, ParameterSetName = 'Friendly')]
        [ValidateNotNullOrEmpty()]
        [ValidatePattern('^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z')]
        [string[]]$PrincipalId,

        [Parameter(ParameterSetName = 'Friendly')]
        [ValidateSet('User', 'Group')]
        [string]$PrincipalType = 'User',

        [Parameter(Position = 5, ParameterSetName = 'Explicit')]
        [object[]]$Assignees = @(),

        [Parameter(Position = 6)]
        [object[]]$DataCollections = @(),

        [Parameter(Position = 7)]
        [string[]]$AllowedLabelIds = @(),

        [Parameter(Position = 8)]
        [string[]]$RestrictedLabelIds = @()
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection
        $baseUri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/roleDefinitions"
    }

    process {
        if ($PSCmdlet.ShouldProcess($DisplayName, 'Create Unified RBAC role assignment')) {
            if ($PSCmdlet.ParameterSetName -eq 'Friendly') {
                $PrincipalIds = $PrincipalId
                $Assignees = @(foreach ($id in $PrincipalId) { @{ id = $id; type = $PrincipalType } })
            }
            $payload = @{
                displayName = $DisplayName
                id = ''
                roleDefinitionId = $RoleDefinitionId
                principalIds = @($PrincipalIds)
                appScopeIds = @($AppScopeIds)
                scopes = @($Scopes)
                assignees = @($Assignees)
                dataCollections = @($DataCollections)
                allowedLabelIds = @($AllowedLabelIds)
                restrictedLabelIds = @($RestrictedLabelIds)
            }
            $uri = "$baseUri/$RoleDefinitionId/roleAssignments"
            $body = ConvertTo-Json -InputObject $payload -Depth 30 -Compress -ErrorAction Stop -WarningAction Stop
            Assert-XdrPortalConnection -Connection $connection
            try {
                Invoke-XdrPortalWriteRequest -Uri $uri -Method Post -Body $body -WebSession $connection.Session -Headers $connection.Headers.Clone() -ErrorAction Stop
            } finally {
                Clear-XdrCache -CacheKey 'XdrUnifiedRBACRoleDefinition' -TenantId $connection.TenantId
                Clear-XdrCache -CacheKey "XdrUnifiedRBACRoleAssignment-$RoleDefinitionId" -TenantId $connection.TenantId
            }
        }
    }
}
