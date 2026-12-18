function Assert-XdrIsolationAllowRuleMatcher {
    <#
    .SYNOPSIS
        Validates supplied Windows isolation allow-rule matcher text.
    .DESCRIPTION
        Checks the format of supplied process, service, and package conditions.
        Empty values are handled by the caller as omitted or explicitly cleared.
    .PARAMETER ProcessPath
        The executable path.
    .PARAMETER ServiceName
        The Windows service short name.
    .PARAMETER PackageFamilyName
        The Windows package family name.
    .EXAMPLE
        Assert-XdrIsolationAllowRuleMatcher -ServiceName 'FixtureService'
    #>
    [CmdletBinding()]
    param (
        [string]$ProcessPath,
        [string]$ServiceName,
        [string]$PackageFamilyName
    )

    if ($ProcessPath -and $ProcessPath -notmatch '\A(?:[a-z]:\\|%(?:windir|systemroot|programfiles(?:\(x86\))?|programdata)%)[^<>:"/|?*\p{Cc}]+\.exe\z') {
        throw 'ProcessPath must be an absolute Windows executable path with a drive or supported environment variable and no wildcards.'
    }
    if ($ServiceName -match '[*\s\p{Cc}]') {
        throw 'ServiceName must be a Windows service short name without whitespace or an asterisk.'
    }
    if ($PackageFamilyName -and $PackageFamilyName -cnotmatch '\A[A-Za-z0-9.-]{3,50}_[0-9a-hjkmnp-tv-z]{13}\z') {
        throw 'PackageFamilyName must have the Defender package family format, for example MSTeams_8wekyb3d8bbwe.'
    }
}
