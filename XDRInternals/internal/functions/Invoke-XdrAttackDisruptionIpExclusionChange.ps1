function Invoke-XdrAttackDisruptionIpExclusionChange {
    <#
    .SYNOPSIS
        Sends and verifies one confirmed Defender XDR IP exclusion mutation.

    .DESCRIPTION
        Reads the active tenant's complete collection before and after the request.
        Uses the original connection and invalidates both IP exclusion cache entries.

    .PARAMETER Rule
        The new IP exclusion request object.

    .PARAMETER Id
        The exact rule ID to delete.

    .EXAMPLE
        Invoke-XdrAttackDisruptionIpExclusionChange -Id $id
    #>
    [CmdletBinding(DefaultParameterSetName = 'Create')]
    [OutputType([System.Management.Automation.OrderedHashtable], ParameterSetName = 'Create')]
    [OutputType([void], ParameterSetName = 'Remove')]
    param (
        [Parameter(Mandatory, ParameterSetName = 'Create')]
        [hashtable]$Rule,

        [Parameter(Mandatory, ParameterSetName = 'Remove')]
        [guid]$Id
    )

    $connection = Initialize-XdrCollectionReadConnection
    $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/IP'
    $before = Get-XdrAttackDisruptionIpExclusionIndex -Uri $uri -Connection $connection
    if ($PSCmdlet.ParameterSetName -eq 'Remove') {
        if (-not $before.ContainsKey($Id)) { throw "IP exclusion '$Id' does not exist in the active tenant." }
        $method = 'Delete'
        $payload = @($before[$Id]['Id'])
    } else {
        $method = 'Post'
        $payload = @{ ExclusionsToAdd = @($Rule) }
    }
    $body = ConvertTo-Json -InputObject $payload -Depth 6 -Compress

    Assert-XdrPortalConnection -Connection $connection
    try {
        $request = @{
            Uri = $uri
            Method = $method
            Body = $body
            WebSession = $connection.Session
            Headers = $connection.Headers
            TimeoutSeconds = 30
        }
        $null = Invoke-XdrPortalWriteRequest @request -ErrorAction Stop
    } finally {
        $tenantId = $connection.TenantId
        Clear-XdrCache -CacheKey 'GetXdrConfigurationAttackDisruptionExclusionIP' -TenantId $tenantId -ExactTenant
        Clear-XdrCache -CacheKey 'GetXdrEndpointConfigurationAttackDisruptionExclusionIP' -TenantId $tenantId -ExactTenant
    }

    $after = Get-XdrAttackDisruptionIpExclusionIndex -Uri $uri -Connection $connection
    if ($method -eq 'Delete') {
        if ($after.ContainsKey($Id)) { throw "Defender did not verify removal of IP exclusion '$Id'." }
        return
    }

    $expected = @($Rule.identifiers | ForEach-Object { $_['address'] })
    $newRules = @(
        foreach ($ruleId in $after.get_Keys()) {
            if ($before.ContainsKey($ruleId)) { continue }
            $candidate = $after[$ruleId]
            if ($candidate['Name'] -isnot [string] -or
                -not [string]::Equals($candidate['Name'], $Rule.name, [StringComparison]::Ordinal) -or
                $candidate['IsDisabled'] -isnot [bool] -or $candidate['IsDisabled']) { continue }
            if ($Rule.ContainsKey('notes') -and ($candidate['Notes'] -isnot [string] -or
                -not [string]::Equals($candidate['Notes'], $Rule.notes, [StringComparison]::Ordinal))) { continue }
            if ($candidate['Identifiers'] -isnot [array] -or $candidate['Identifiers'].Length -ne $expected.Length) { continue }
            $candidateAddresses = @(
                foreach ($identifier in $candidate['Identifiers']) {
                    if ($identifier -is [System.Collections.IDictionary] -and $identifier['Address'] -is [string]) {
                        $identifier['Address']
                    }
                }
            )
            if ($candidateAddresses.Count -eq $expected.Length -and
                [string]::Equals(($candidateAddresses -join '|'), ($expected -join '|'), [StringComparison]::OrdinalIgnoreCase)) {
                $candidate
            }
        }
    )
    if ($newRules.Count -ne 1) {
        throw 'Defender did not verify a unique newly created IP exclusion with the requested settings.'
    }
    return $newRules[0]
}
