function ConvertTo-XdrIdentityExclusionEntityId {
    <#
    .SYNOPSIS
        Validates Defender for Identity user and computer picker IDs.

    .DESCRIPTION
        Rejects empty or duplicate identifiers before returning canonical GUIDs
        in the supplied order.

    .PARAMETER EntityId
        The IDs returned by the native Defender for Identity picker.

    .EXAMPLE
        ConvertTo-XdrIdentityExclusionEntityId -EntityId $entity.Id
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [guid[]]$EntityId
    )

    $seen = [System.Collections.Generic.HashSet[guid]]::new()
    $targets = foreach ($id in $EntityId) {
        if ($id -eq [guid]::Empty -or -not $seen.Add($id)) {
            throw 'Specify distinct, nonempty user or computer picker IDs.'
        }
        $id.ToString('D')
    }
    return ,([string[]]$targets)
}
