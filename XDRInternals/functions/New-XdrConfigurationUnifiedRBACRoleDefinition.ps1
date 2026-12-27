function New-XdrConfigurationUnifiedRBACRoleDefinition {
    <#
    .SYNOPSIS
        Creates a Unified RBAC role definition in Microsoft Defender XDR.

    .DESCRIPTION
        Creates a custom role with the specified permissions and optional assignments.

    .PARAMETER DisplayName
        Name shown in Defender.

    .PARAMETER Description
        Text describing the role.

    .PARAMETER AllowedResourceActions
        Resource actions to grant as a single permission entry.

    .PARAMETER RoleAssignments
        Initial assignment records. Defaults to an empty array.

    .PARAMETER IsEnabled
        Whether the role is enabled. Creation defaults to true.

    .PARAMETER WhatIf
        Shows the proposed change without sending it to Defender.

    .PARAMETER Confirm
        Prompts for confirmation before sending the change.

    .EXAMPLE
        New-XdrConfigurationUnifiedRBACRoleDefinition -DisplayName 'Audit readers' -AllowedResourceActions 'microsoft.xdr/secops/*/read'
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$DisplayName,

        [string]$Description,

        [string[]]$AllowedResourceActions = @(),

        [object[]]$RoleAssignments = @(),

        [bool]$IsEnabled = $true
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection
        $baseUri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/roleDefinitions"
    }

    process {
        if ($PSCmdlet.ShouldProcess($DisplayName, 'Create Unified RBAC role definition')) {
            $payload = @{
                displayName = $DisplayName
                description = $Description
                rolePermissions = @(@{ allowedResourceActions = @($AllowedResourceActions) })
                roleAssignments = @($RoleAssignments)
                isEnabled = $IsEnabled
            }
            $uri = "$baseUri/"
            $body = ConvertTo-Json -InputObject $payload -Depth 30 -Compress -ErrorAction Stop -WarningAction Stop
            Assert-XdrPortalConnection -Connection $connection
            try {
                Invoke-XdrPortalWriteRequest -Uri $uri -Method Post -Body $body -WebSession $connection.Session -Headers $connection.Headers.Clone() -ErrorAction Stop
            } finally {
                Clear-XdrCache -CacheKey 'XdrUnifiedRBACRoleDefinition' -TenantId $connection.TenantId
            }
        }
    }
}
