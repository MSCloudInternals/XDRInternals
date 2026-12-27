function Get-XdrIdentityGlobalExclusion {
    <#
    .SYNOPSIS
        Retrieves Defender for Identity global excluded entities.

    .DESCRIPTION
        Reads User, Computer, DomainName, and Subnet global exclusions, in that order,
        when ExclusionType is omitted. All selected pages must validate before
        any groups are returned.

        Each collection is verified against the service count, up to 4,000 rows.
        An incomplete collection or unsupported continuation raises an error.

    .PARAMETER ExclusionType
        The entity type. User identifies users, Computer identifies devices,
        DomainName identifies domains, and Subnet identifies IP addresses or subnets.

    .PARAMETER Name
        Matches SystemDisplayName against one or more case-insensitive wildcard patterns. Filters each entity payload and preserves empty groups.

    .EXAMPLE
        Get-XdrIdentityGlobalExclusion

    .EXAMPLE
        Get-XdrIdentityGlobalExclusion -ExclusionType DomainName

    .OUTPUTS
        System.Management.Automation.PSCustomObject
        Without ExclusionType, emits one group per type with Scope (Global),
        ExclusionType, and Payload (the entities array). With ExclusionType,
        emits individual entities. An empty single-type result emits nothing.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [ValidateSet('User', 'Computer', 'DomainName', 'Subnet')]
        [string]$ExclusionType,

        [Parameter()]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    $explicit = $PSBoundParameters.ContainsKey('ExclusionType')
    $selectedTypes = if ($explicit) {
        Resolve-XdrIdentityExclusionType -ExclusionType $ExclusionType
    } else {
        'User', 'Computer', 'DomainName', 'Subnet'
    }

    $connection = Initialize-XdrCollectionReadConnection
    $groups = [System.Collections.Generic.List[object]]::new()
    foreach ($wireType in $selectedTypes) {
        $entities = Get-XdrIdentityExclusionPageSet -Connection $connection -Scope Global -ExclusionType $wireType
        if ($Name) {
            $entities = @(Select-XdrByNamePattern -Records $entities -Name $Name -Property SystemDisplayName)
        }
        if ($explicit) {
            return $entities
        }
        $groups.Add([pscustomobject]@{
            Scope = 'Global'
            ExclusionType = $wireType
            Payload = $entities
        })
    }
    foreach ($group in $groups) {
        $group
    }
}
