function Invoke-XdrIdentityMembershipExclusionChange {
    <#
    .SYNOPSIS
        Applies and verifies scoped Defender for Identity domain, user and computer exclusions.

    .DESCRIPTION
        Pins the tenant connection, checks the complete scope and sends one protected
        request per validated identifier. Verifies membership and other rows after each request.

    .PARAMETER Scope
        Global or an exact detection name from the current exclusion catalog.

    .PARAMETER Action
        Add or Remove.

    .PARAMETER ExclusionType
        DomainName, User, or Computer.

    .PARAMETER Targets
        Distinct DNS domains or security principal IDs from the native picker.

    .EXAMPLE
        Invoke-XdrIdentityMembershipExclusionChange -Scope Global -Action Add -ExclusionType DomainName -Targets 'example.com'
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param (
        [Parameter(Mandatory)]
        [ValidatePattern('(?-i)\A[A-Za-z][A-Za-z0-9_]{0,127}\z')]
        [string]$Scope,

        [Parameter(Mandatory)]
        [ValidateSet('Add', 'Remove')]
        [string]$Action,

        [Parameter(Mandatory)]
        [ValidateSet('DomainName', 'User', 'Computer', IgnoreCase = $false)]
        [string]$ExclusionType,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$Targets
    )

    $typeLabel = if ($ExclusionType -ceq 'DomainName') { 'domain' } else { $ExclusionType }
    $connection = Initialize-XdrCollectionReadConnection
    if ($Scope -cne 'Global') {
        $catalog = Get-XdrIdentityExclusionPageSet -Connection $connection -Catalog
        $detection = $catalog | Where-Object { [string]::Equals($_.SecurityAlertTypeName, $Scope, [StringComparison]::Ordinal) }
        if ($null -eq $detection -or $ExclusionType -cnotin ($detection.ExclusionTypes -split ', ?')) {
            throw "The current exclusion catalog does not advertise $($typeLabel)s for this detection."
        }
    }

    function Read-IdentityMembershipIndex {
        Assert-XdrPortalConnection -Connection $connection
        $rows = Get-XdrIdentityExclusionPageSet -Connection $connection -Scope $Scope -ExclusionType $ExclusionType
        Assert-XdrPortalConnection -Connection $connection

        $index = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($row in $rows) {
            $key = $row.Id
            if ($ExclusionType -ceq 'DomainName') {
                $key = (ConvertTo-XdrIdentityExclusionDomainName -DomainName $key)[0]
                if ($null -ne $row.DomainName -and ($row.DomainName -isnot [string] -or
                    -not [string]::Equals((ConvertTo-XdrIdentityExclusionDomainName -DomainName $row.DomainName)[0],
                        $key, [StringComparison]::OrdinalIgnoreCase))) {
                    throw 'A Defender for Identity domain exclusion has conflicting identifiers.'
                }
            }
            if ($ExclusionType -cne 'DomainName') {
                $entityId = [guid]::Empty
                if ($key -isnot [string] -or [string]::IsNullOrWhiteSpace($key) -or $key -match '[\u0000-\u001f\u007f]') {
                    throw 'The Defender for Identity collection contains an invalid security principal ID.'
                }
                # Legacy exclusions may contain opaque IDs. Only resolved GUIDs can be targeted.
                if ([guid]::TryParse($key, [ref]$entityId) -and ($entityId -eq [guid]::Empty -or
                    -not [string]::Equals($key, $entityId.ToString('D'), [StringComparison]::OrdinalIgnoreCase))) {
                    throw 'The Defender for Identity collection contains an invalid security principal ID.'
                }
            }
            if (-not $index.TryAdd($key, $row)) {
                throw 'The Defender for Identity collection contains duplicate effective identifiers.'
            }
        }
        return $index
    }

    $before = Read-IdentityMembershipIndex
    $adding = $Action -eq 'Add'
    if ($adding -and ([long]$before.Count + $Targets.Length) -gt $script:XdrIdentityExclusionReadLimit) {
        throw "The requested additions would exceed the verified $script:XdrIdentityExclusionReadLimit-row limit for this exclusion collection."
    }
    foreach ($target in $Targets) {
        if ($before.ContainsKey($target) -eq $adding) {
            if ($adding) { throw "Identifier '$target' is already excluded in the selected scope." }
            throw "No matching $typeLabel exclusion for '$target' exists in the selected scope."
        }
    }

    $uri = 'https://security.microsoft.com/apiproxy/aatp/api/workspace/configuration/exclusion/{0}' -f [uri]::EscapeDataString($Scope)
    $method = if ($adding) { 'Post' } else { 'Delete' }
    $verifiedCount = 0
    foreach ($target in $Targets) {
        $wireId = if ($adding) { $target } else { $before[$target].Id }
        $body = ConvertTo-Json -InputObject @{
            ExclusionType = @($ExclusionType)
            ExcludedEntityIdentifiers = @($wireId)
        } -Depth 4 -Compress
        Assert-XdrPortalConnection -Connection $connection
        try {
            $null = Invoke-XdrPortalWriteRequest -Uri $uri -Method $method -Body $body -WebSession $connection.Session -Headers $connection.Headers -TimeoutSeconds 30 -ErrorAction Stop
            $after = Read-IdentityMembershipIndex
            $expectedCount = if ($adding) { $before.Count + 1 } else { $before.Count - 1 }
            if ($after.Count -ne $expectedCount -or $after.ContainsKey($target) -ne $adding) {
                throw 'Fresh reads did not confirm the requested membership change.'
            }
            foreach ($key in $before.get_Keys()) {
                if ([string]::Equals($key, $target, [StringComparison]::OrdinalIgnoreCase)) { continue }
                if (-not $after.ContainsKey($key) -or -not [string]::Equals(
                    (ConvertTo-XdrIdentityExclusionFingerprint -InputObject $before[$key]),
                    (ConvertTo-XdrIdentityExclusionFingerprint -InputObject $after[$key]),
                    [StringComparison]::Ordinal)) {
                    throw 'Fresh reads did not confirm preservation of unrelated exclusions.'
                }
            }
        } catch {
            throw [System.InvalidOperationException]::new(
                "The exclusion change for '$target' was not verified. Verified $verifiedCount of $($Targets.Length) previous changes. Read the scope before retrying.",
                $_.Exception
            )
        }
        $before = $after
        $verifiedCount++
    }
}
