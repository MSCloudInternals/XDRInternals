function Set-XdrConfigurationAttackDisruptionDeviceTagExclusion {
    <#
    .SYNOPSIS
        Updates a Microsoft Defender XDR automatic attack disruption device-tag exclusion.

    .DESCRIPTION
        Updates only the specified settings of the exact rule and verifies the result.
        Selecting individual features also clears the exclude-all option.

    .PARAMETER Id
        The Defender rule ID from the device-tag exclusion collection. Accepts Id from pipeline objects.

    .PARAMETER Name
        The rule name, up to 100 characters.

    .PARAMETER Notes
        Optional rule notes, up to 4,000 characters. Pass an empty string to clear them.

    .PARAMETER DeviceTag
        The device tag used by the Defender rule.

    .PARAMETER ExcludedFeature
        The full selection of excluded feature identifiers. Use the DefaultDeviceTag
        scope of Get-XdrConfigurationAttackDisruptionExclusion to discover current identifiers.

    .PARAMETER ExcludeAllFeatures
        Enables the portal's exclude-all option and selects all current features.
        Pass false to clear the exclude-all option.

    .PARAMETER Enabled
        Explicitly enables or disables the rule.

    .PARAMETER Confirm
        Prompts before changing exclusions in the active tenant.

    .PARAMETER WhatIf
        Previews the operation without connecting or making requests.

    .EXAMPLE
        Set-XdrConfigurationAttackDisruptionDeviceTagExclusion -Id '927439a7-5ef8-46ac-9394-a69aefafc5da' -Notes 'LAB fixture' -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [ValidateScript({ $_ -ne [guid]::Empty })]
        [guid]$Id,

        [Parameter()]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [ValidateLength(1, 100)]
        [string]$Name,

        [Parameter()]
        [AllowEmptyString()]
        [ValidateLength(0, 4000)]
        [string]$Notes,

        [Parameter()]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$DeviceTag,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string[]]$ExcludedFeature,

        [Parameter()]
        [bool]$ExcludeAllFeatures,

        [Parameter()]
        [bool]$Enabled
    )

    begin {
        if ($PSBoundParameters.ContainsKey('ExcludedFeature') -and $ExcludeAllFeatures) {
            throw 'Select individual features or ExcludeAllFeatures, using one option at a time.'
        }
        $changes = @{}
        foreach ($field in 'Name', 'Notes', 'DeviceTag', 'ExcludedFeature', 'ExcludeAllFeatures', 'Enabled') {
            if ($PSBoundParameters.ContainsKey($field)) { $changes[$field] = $PSBoundParameters[$field] }
        }
        if ($changes.Count -eq 0) { throw 'Specify at least one field to change.' }
    }

    process {
        if ($PSCmdlet.ShouldProcess("Defender XDR device-tag exclusion '$Id'", 'Update')) {
            Invoke-XdrAttackDisruptionDeviceTagExclusionChange -Operation Update -Id $Id -Changes $changes
        }
    }
}
