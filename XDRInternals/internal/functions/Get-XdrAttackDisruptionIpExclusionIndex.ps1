function Get-XdrAttackDisruptionIpExclusionIndex {
    <#
    .SYNOPSIS
        Reads and indexes complete Defender XDR IP exclusions by rule ID.

    .DESCRIPTION
        Validates the IP collection and requires a unique Defender rule ID on every row.

    .PARAMETER Uri
        The native IP exclusion collection URI.

    .PARAMETER Connection
        The original verified Defender connection.

    .EXAMPLE
        Get-XdrAttackDisruptionIpExclusionIndex -Uri $uri -Connection $connection
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.Dictionary[guid, object]])]
    param (
        [Parameter(Mandatory)]
        [string]$Uri,

        [Parameter(Mandatory)]
        [pscustomobject]$Connection
    )

    Assert-XdrPortalConnection -Connection $Connection
    $payload = Read-XdrPortalSettingsObject -Uri $Uri -Connection $Connection -SettingName 'IP exclusions' -RejectPartialResponse
    Assert-XdrPortalConnection -Connection $Connection
    if ($null -eq $payload -or $payload['ExclusionType'] -isnot [string] -or $payload['ExclusionType'] -cne 'IP' -or
        $payload['Exclusions'] -isnot [array]) {
        throw 'Expected a complete Defender XDR IP exclusions object.'
    }
    Assert-XdrAttackDisruptionExclusionComplete -Payload $payload -SettingName 'IP' -CollectionCount $payload['Exclusions'].Length

    $byId = [System.Collections.Generic.Dictionary[guid, object]]::new()
    foreach ($row in $payload['Exclusions']) {
        $id = [guid]::Empty
        if ($row -isnot [System.Collections.IDictionary] -or $row['Id'] -isnot [string] -or
            $row['Id'] -cnotmatch '\A[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\z' -or
            -not [guid]::TryParseExact($row['Id'], 'D', [ref]$id) -or $id -eq [guid]::Empty -or
            -not $byId.TryAdd($id, $row)) {
            throw 'The Defender IP exclusion collection contains an invalid or duplicate rule ID.'
        }
    }
    return $byId
}
