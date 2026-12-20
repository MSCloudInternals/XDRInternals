function New-XdrConfigurationAttackDisruptionDeviceTagExclusion {
    <#
    .SYNOPSIS
        Creates a Microsoft Defender XDR automatic attack disruption device-tag exclusion.

    .DESCRIPTION
        Creates one rule with an existing device tag and verifies its settings after saving.
        New rules are enabled by default. Specify ExcludedFeature or ExcludeAllFeatures.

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
        New-XdrConfigurationAttackDisruptionDeviceTagExclusion -Name 'Lab example' -DeviceTag 'LabTag' -ExcludedFeature IsolateDevice -Enabled $false -WhatIf

    .OUTPUTS
        System.Management.Automation.OrderedHashtable
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', PositionalBinding = $false)]
    [OutputType([System.Management.Automation.OrderedHashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [ValidateLength(1, 100)]
        [string]$Name,

        [Parameter()]
        [AllowEmptyString()]
        [ValidateLength(0, 4000)]
        [string]$Notes,

        [Parameter(Mandatory)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$DeviceTag,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string[]]$ExcludedFeature,

        [Parameter()]
        [bool]$ExcludeAllFeatures,

        [Parameter()]
        [bool]$Enabled = $true
    )

    if ($PSBoundParameters.ContainsKey('ExcludedFeature') -and $ExcludeAllFeatures) {
        throw 'Select individual features or ExcludeAllFeatures, using one option at a time.'
    }
    if (-not $ExcludeAllFeatures -and -not $PSBoundParameters.ContainsKey('ExcludedFeature')) {
        throw 'Specify at least one excluded feature or enable ExcludeAllFeatures.'
    }

    if ($PSCmdlet.ShouldProcess("Defender XDR device-tag exclusion '$Name'", 'Create')) {
        $changes = @{ Name = $Name; Notes = $Notes; DeviceTag = $DeviceTag; Enabled = $Enabled }
        if ($ExcludeAllFeatures) { $changes.ExcludeAllFeatures = $true }
        if ($PSBoundParameters.ContainsKey('ExcludedFeature')) { $changes.ExcludedFeature = $ExcludedFeature }
        Invoke-XdrAttackDisruptionDeviceTagExclusionChange -Operation Create -Changes $changes
    }
}
