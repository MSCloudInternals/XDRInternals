function Remove-XdrConfigurationOAuthAppExclusion {
    <#
    .SYNOPSIS
        Removes a Microsoft Defender XDR OAuth app exclusion.

    .DESCRIPTION
        Deletes a specific exclusion rule by ID and verifies its absence. An optional
        service principal object ID selects one app within an older multi-app rule
        and preserves the rest of that rule.

    .PARAMETER Id
        The rule ID returned by Get-XdrConfigurationOAuthAppExclusion. Accepts Id from pipeline objects.

    .PARAMETER ObjectId
        The service principal object ID to remove when retaining other apps in the rule.

    .PARAMETER Confirm
        Prompts before deleting the selected exclusion.

    .PARAMETER WhatIf
        Shows the planned removal without connecting or sending requests.

    .EXAMPLE
        Remove-XdrConfigurationOAuthAppExclusion -Id $rule.Id -WhatIf

    .OUTPUTS
        None
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', PositionalBinding = $false)]
    [OutputType([void])]
    param (
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [ValidateScript({ $_ -ne [guid]::Empty })]
        [guid]$Id,

        [Parameter()]
        [ValidateScript({ $_ -ne [guid]::Empty })]
        [guid]$ObjectId
    )

    process {
        $arguments = @{ Id = $Id }
        $target = "Defender OAuth app exclusion $Id"
        if ($PSBoundParameters.ContainsKey('ObjectId')) {
            $arguments.ObjectId = $ObjectId
            $target = "Defender OAuth app $ObjectId in exclusion $Id"
        }
        if ($PSCmdlet.ShouldProcess($target, 'Remove')) {
            Invoke-XdrOAuthAppExclusionChange @arguments
        }
    }
}
