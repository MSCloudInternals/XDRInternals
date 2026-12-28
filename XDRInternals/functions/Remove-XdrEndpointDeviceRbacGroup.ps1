function Remove-XdrEndpointDeviceRbacGroup {
    <#
    .SYNOPSIS
        Removes a Defender for Endpoint device group.

    .DESCRIPTION
        Resolves one group from the current collection and replaces the collection
        without that group. The unassigned group cannot be removed. Avoid concurrent
        edits because the portal accepts the entire collection in one request.

    .PARAMETER Id
        The MachineGroupId or Id of the group to remove.

    .PARAMETER Name
        The exact, case-insensitive name of a single group.

    .PARAMETER PassThru
        Returns the removed group after verifying its absence.

    .PARAMETER WhatIf
        Shows which group would be removed.

    .PARAMETER Confirm
        Prompts before removing the group.

    .EXAMPLE
        Remove-XdrEndpointDeviceRbacGroup -Name 'Retired devices' -WhatIf
        Previews the removal by name.

    .EXAMPLE
        Get-XdrEndpointDeviceRbacGroup -Force | Where-Object MachineGroupId -eq 42 | Remove-XdrEndpointDeviceRbacGroup -PassThru
        Removes the selected group by ID and returns its previous settings.

    .OUTPUTS
        PSCustomObject
        Returns the removed group only when PassThru is specified.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'ById')]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory, ParameterSetName = 'ById', ValueFromPipelineByPropertyName)]
        [Alias('MachineGroupId')]
        [ValidateNotNullOrEmpty()]
        [string]$Id,

        [Parameter(Mandatory, ParameterSetName = 'ByName')]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        [switch]$PassThru
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection
        $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/rbacManagementApi/rbac/machine_groups"
        $headers = @{}
        foreach ($key in $connection.Headers.Keys) {
            $headers[$key] = $connection.Headers[$key]
        }

        # Read the envelope directly so malformed or missing items cannot become an empty collection.
        $readGroups = {
            Assert-XdrPortalConnection -Connection $connection
            $result = Invoke-XdrPortalRequest -Uri "${uri}?addAadGroupNames=true&addMachineGroupCount=false" -Method Get -ContentType 'application/json' -WebSession $connection.Session -Headers $headers -ErrorAction Stop
            Assert-XdrPortalConnection -Connection $connection
            if ($result.items -isnot [System.Collections.IList]) {
                throw 'Expected a device group collection from Defender.'
            }
            $seen = @{}
            foreach ($group in $result.items) {
                $groupId = if ($null -ne $group.MachineGroupId) { $group.MachineGroupId } else { $group.Id }
                if ([string]::IsNullOrWhiteSpace($groupId) -or $seen.ContainsKey([string]$groupId)) {
                    throw 'The device group collection contains missing or ambiguous IDs.'
                }
                $seen[[string]$groupId] = $true
                [pscustomobject]@{ Id = [string]$groupId; Group = $group }
            }
        }
    }

    process {
        $groups = @(& $readGroups)
        if ($PSCmdlet.ParameterSetName -eq 'ById') {
            $selector = "ID '$Id'"
            $targets = @($groups | Where-Object { $_.Id -eq $Id })
        } else {
            $selector = "name '$Name'"
            $targets = @($groups | Where-Object { $_.Group.Name -eq $Name })
        }
        if (!$targets.Count) { throw "Device group with $selector was not found." }
        if ($targets.Count -gt 1) { throw "Device group with $selector is ambiguous. Specify a unique ID." }

        $target = $targets[0]
        $group = $target.Group
        if ($group.IsUnassignedMachineGroup -or $group.IsDefault -or $group.IsDefaultGroup -or
            $group.Priority -eq [int]::MaxValue -or $target.Id -in '0', '-1') {
            throw 'Cannot remove the default or unassigned device group.'
        }

        if ($PSCmdlet.ShouldProcess("$($group.Name) (ID $($target.Id))", 'Remove device group')) {
            # A confirmation prompt may have been open while another administrator made changes.
            $current = @(& $readGroups)
            if ((ConvertTo-Json -InputObject $groups -Depth 10) -cne (ConvertTo-Json -InputObject $current -Depth 10)) {
                throw 'The device group collection changed. Review the current groups before retrying.'
            }
            # Keep the outer array explicit on both PowerShell editions, even for zero or one group.
            $expectedIds = @{}
            $remaining = @(foreach ($entry in $groups) {
                if ($entry.Id -ne $target.Id) {
                    $expectedIds[$entry.Id] = $true
                    ConvertTo-Json -InputObject $entry.Group -Depth 10 -Compress -ErrorAction Stop -WarningAction Stop
                }
            })
            $body = '[' + ($remaining -join ',') + ']'
            Assert-XdrPortalConnection -Connection $connection
            try {
                $null = Invoke-XdrPortalWriteRequest -Uri $uri -Method Put -Body $body -WebSession $connection.Session -Headers $headers -ErrorAction Stop
            } finally {
                # Defender may have applied the PUT even if the response was lost.
                Clear-XdrCache -CacheKey 'GetXdrEndpointDeviceRbacGroup' -TenantId $connection.TenantId
            }
            $after = @(& $readGroups)
            $unexpected = @($after | Where-Object { -not $expectedIds.ContainsKey($_.Id) })
            if ($unexpected.Count -or $after.Count -ne $remaining.Count) {
                throw 'Device group removal is unconfirmed. Verify the current groups before retrying.'
            }
            if ($PassThru) { $group }
        }
    }
}
