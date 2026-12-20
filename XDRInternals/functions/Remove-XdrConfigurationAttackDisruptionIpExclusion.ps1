function Remove-XdrConfigurationAttackDisruptionIpExclusion {
    <#
    .SYNOPSIS
        Removes one Microsoft Defender XDR automatic attack disruption IP exclusion.

    .DESCRIPTION
        Locates the exact rule ID in the active tenant and verifies its absence after deletion.

    .PARAMETER Id
        The Defender rule ID from the IP exclusion collection. Accepts Id from pipeline objects.

    .PARAMETER Confirm
        Prompts before changing IP exclusions in the active tenant.

    .PARAMETER WhatIf
        Shows the planned removal without connecting or sending any requests.

    .EXAMPLE
        Remove-XdrConfigurationAttackDisruptionIpExclusion -Id '927439a7-5ef8-46ac-9394-a69aefafc5da' -WhatIf

    .OUTPUTS
        None
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    [OutputType([void])]
    param (
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [ValidateScript({ $_ -ne [guid]::Empty })]
        [guid]$Id
    )

    process {
        if ($PSCmdlet.ShouldProcess("Defender XDR IP exclusion $Id", 'Remove')) {
            Invoke-XdrAttackDisruptionIpExclusionChange -Id $Id -ErrorAction Stop
        }
    }
}
