function Add-XdrConfigurationAttackDisruptionUserExclusion {
    <#
    .SYNOPSIS
        Adds a specific user exclusion to Microsoft Defender XDR automatic attack disruption.

    .DESCRIPTION
        Adds one existing Microsoft, AWS IAM, or Okta identity to the specific-user
        exclusion collection and verifies the assigned Defender rule ID.

    .PARAMETER DisplayName
        The name from the native identity picker.

    .PARAMETER Notes
        Optional justification, up to 250 characters.

    .PARAMETER DomainName
        The domain from the native Microsoft or Okta identity selection, when available.

    .PARAMETER AadId
        The Microsoft Entra user object ID.

    .PARAMETER Sid
        The Microsoft account's security identifier, if available.

    .PARAMETER AwsArn
        A commercial AWS IAM user ARN. Defender uses a hyphen in the global region field.

    .PARAMETER OktaUserId
        The user identifier from the native Okta identity selection.

    .PARAMETER Confirm
        Prompts before adding an exclusion to the active tenant.

    .PARAMETER WhatIf
        Previews the operation without connecting or sending requests.

    .EXAMPLE
        Add-XdrConfigurationAttackDisruptionUserExclusion -DisplayName $user.displayName -AadId $user.ids.aad -WhatIf

    .OUTPUTS
        System.Management.Automation.OrderedHashtable
    #>
    [CmdletBinding(DefaultParameterSetName = 'Microsoft', SupportsShouldProcess, ConfirmImpact = 'High', PositionalBinding = $false)]
    [OutputType([System.Management.Automation.OrderedHashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$DisplayName,

        [Parameter()]
        [AllowEmptyString()]
        [ValidateLength(0, 250)]
        [string]$Notes,

        [Parameter(ParameterSetName = 'Microsoft')]
        [Parameter(ParameterSetName = 'Okta')]
        [AllowEmptyString()]
        [string]$DomainName,

        [Parameter(ParameterSetName = 'Microsoft')]
        [ValidateScript({ $_ -ne [guid]::Empty })]
        [guid]$AadId,

        [Parameter(ParameterSetName = 'Microsoft')]
        [ValidatePattern('\AS-1-(?:[0-9]+-){1,14}[0-9]+\z')]
        [string]$Sid,

        [Parameter(Mandatory, ParameterSetName = 'Aws')]
        [ValidatePattern('(?-i)\Aarn:aws:iam:[A-Za-z0-9-]*:[0-9]{12}:user/[A-Za-z0-9+=,.@_-]{1,64}\z')]
        [string]$AwsArn,

        [Parameter(Mandatory, ParameterSetName = 'Okta')]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$OktaUserId
    )

    $identifier = @{ DisplayName = $DisplayName; DomainName = [string]$DomainName }
    switch ($PSCmdlet.ParameterSetName) {
        'Microsoft' {
            if (-not $PSBoundParameters.ContainsKey('AadId') -and -not $PSBoundParameters.ContainsKey('Sid')) {
                throw 'Specify a Microsoft Entra user object ID, an account SID, or both.'
            }
            $identifier.ProviderSource = 'Microsoft'
            if ($PSBoundParameters.ContainsKey('AadId')) { $identifier.AadId = $AadId.ToString('D') }
            if ($PSBoundParameters.ContainsKey('Sid')) { $identifier.Id = $Sid }
        }
        'Aws' {
            $identifier.ProviderSource = 'AWS IAM'
            $identifier.DomainName = 'AWS IAM'
            $identifier.Arn = $AwsArn -creplace '^arn:aws:iam:[^:]*:', 'arn:aws:iam:-:'
        }
        'Okta' {
            $identifier.ProviderSource = 'Okta'
            $identifier.OktaUserId = $OktaUserId
        }
    }
    if ($PSCmdlet.ShouldProcess("Defender XDR user '$DisplayName' ($($identifier.ProviderSource))", 'Add specific exclusion')) {
        $rule = @{ name = $DisplayName; notes = [string]$Notes; identifiers = @($identifier) }
        Invoke-XdrAttackDisruptionUserExclusionChange -Rule $rule
    }
}
