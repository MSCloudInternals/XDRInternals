function Get-XdrConnectionStatus {
    <#
    .SYNOPSIS
        Reports local Defender portal connection and browser profile status.

    .DESCRIPTION
        Reports whether the module has a configured portal connection and whether
        that connection's retained browser profile directory still exists.
        This local check does not contact Defender or verify authentication.

    .EXAMPLE
        Get-XdrConnectionStatus
        Reports local connection and retained browser profile availability.

    .OUTPUTS
        PSCustomObject
        Returns ConnectionConfigured and RetainedBrowserProfileAvailable booleans.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param ()

    $connectionConfigured = $null -ne $script:session
    [pscustomobject]@{
        ConnectionConfigured            = $connectionConfigured
        RetainedBrowserProfileAvailable = $connectionConfigured -and $script:XdrRetainedBrowserProfilePath -and
            (Test-Path -LiteralPath $script:XdrRetainedBrowserProfilePath -PathType Container)
    }
}
