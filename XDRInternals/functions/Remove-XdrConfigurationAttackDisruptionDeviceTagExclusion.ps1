function Remove-XdrConfigurationAttackDisruptionDeviceTagExclusion {
    <#
    .SYNOPSIS
        Removes a Microsoft Defender XDR automatic attack disruption device-tag exclusion.

    .DESCRIPTION
        Deletes one rule by exact ID and verifies its absence in the active tenant.

    .PARAMETER Id
        The Defender rule ID from the device-tag exclusion collection. Accepts Id from pipeline objects.

    .PARAMETER Confirm
        Prompts before changing exclusions in the active tenant.

    .PARAMETER WhatIf
        Previews the operation without connecting or making requests.

    .EXAMPLE
        Remove-XdrConfigurationAttackDisruptionDeviceTagExclusion -Id '927439a7-5ef8-46ac-9394-a69aefafc5da' -WhatIf

    .OUTPUTS
        None
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', PositionalBinding = $false)]
    [OutputType([void])]
    param (
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [ValidateScript({ $_ -ne [guid]::Empty })]
        [guid]$Id
    )

    process {
        if ($PSCmdlet.ShouldProcess("Defender XDR device-tag exclusion '$Id'", 'Remove')) {
            Invoke-XdrAttackDisruptionDeviceTagExclusionChange -Operation Remove -Id $Id
        }
    }
}
