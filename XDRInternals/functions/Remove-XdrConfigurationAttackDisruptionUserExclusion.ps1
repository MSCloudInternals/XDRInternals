function Remove-XdrConfigurationAttackDisruptionUserExclusion {
    <#
    .SYNOPSIS
        Removes a specific Microsoft Defender XDR automatic attack disruption user exclusion.

    .DESCRIPTION
        Removes one exact Defender rule ID from the specific-user exclusion collection
        and verifies its absence.

    .PARAMETER Id
        The rule ID from Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope Specific. Accepts Id from pipeline objects.

    .PARAMETER Confirm
        Prompts before removing the selected rule.

    .PARAMETER WhatIf
        Shows the planned removal without connecting or sending requests.

    .EXAMPLE
        Remove-XdrConfigurationAttackDisruptionUserExclusion -Id $rule.Id -WhatIf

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
        if ($PSCmdlet.ShouldProcess("Defender XDR specific user exclusion $Id", 'Remove')) {
            Invoke-XdrAttackDisruptionUserExclusionChange -Id $Id
        }
    }
}
