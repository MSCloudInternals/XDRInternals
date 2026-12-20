function New-XdrConfigurationOAuthAppExclusion {
    <#
    .SYNOPSIS
        Creates an automated response exclusion for a Microsoft OAuth app.

    .DESCRIPTION
        Excludes one app by its application ID and service principal object ID.
        Verifies the persisted rule and both identifiers in the active Defender
        tenant. Defender can omit request-only app metadata from the returned rule.

    .PARAMETER AppId
        The Microsoft Entra application (client) ID.

    .PARAMETER ObjectId
        The service principal object ID from the enterprise application's overview.

    .PARAMETER DisplayName
        The display name from the enterprise application's overview.

    .PARAMETER Notes
        Optional justification, up to 250 characters.

    .PARAMETER AppTenantId
        The tenant ID associated with the app result, when supplied by Defender's app picker.

    .PARAMETER Confirm
        Prompts before writing to the active Defender tenant.

    .PARAMETER WhatIf
        Shows the planned exclusion without connecting or sending requests.

    .EXAMPLE
        New-XdrConfigurationOAuthAppExclusion -AppId $app.AppId -ObjectId $app.Id -DisplayName $app.DisplayName -WhatIf

    .OUTPUTS
        System.Management.Automation.OrderedHashtable
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', PositionalBinding = $false)]
    [OutputType([System.Management.Automation.OrderedHashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateScript({ $_ -ne [guid]::Empty })]
        [guid]$AppId,

        [Parameter(Mandatory)]
        [ValidateScript({ $_ -ne [guid]::Empty })]
        [guid]$ObjectId,

        [Parameter(Mandatory)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$DisplayName,

        [Parameter()]
        [AllowEmptyString()]
        [ValidateLength(0, 250)]
        [string]$Notes,

        [Parameter()]
        [ValidateScript({ $_ -ne [guid]::Empty })]
        [guid]$AppTenantId
    )

    if ($PSCmdlet.ShouldProcess("Defender OAuth app '$DisplayName' ($ObjectId)", 'Create exclusion')) {
        $identifier = @{
            AppId = $AppId.ToString('D')
            ObjectId = $ObjectId.ToString('D')
            DisplayName = $DisplayName
            ProviderSource = 'Microsoft'
        }
        if ($PSBoundParameters.ContainsKey('AppTenantId')) { $identifier.TenantId = $AppTenantId.ToString('D') }
        $rule = @{ name = $DisplayName; notes = [string]$Notes; identifiers = @($identifier) }
        Invoke-XdrOAuthAppExclusionChange -Rule $rule
    }
}
