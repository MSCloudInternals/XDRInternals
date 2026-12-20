function Invoke-XdrIdentityDomainExclusionChange {
    <#
    .SYNOPSIS
        Applies and verifies scoped Defender for Identity domain exclusion changes.

    .DESCRIPTION
        Pins the tenant connection, checks the complete scope and sends one protected
        request per validated domain. Verifies membership and other rows after each request.

    .PARAMETER Scope
        Global or an exact detection name from the current exclusion catalog.

    .PARAMETER Action
        Add or Remove.

    .PARAMETER Targets
        Distinct fully qualified ASCII DNS domain names.

    .EXAMPLE
        Invoke-XdrIdentityDomainExclusionChange -Scope Global -Action Add -Targets 'example.com'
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
        [ValidateNotNullOrEmpty()]
        [string[]]$Targets
    )

    $connection = Initialize-XdrCollectionReadConnection
    if ($Scope -cne 'Global') {
        $catalog = Get-XdrIdentityExclusionPageSet -Connection $connection -Catalog
        $detection = $catalog | Where-Object { [string]::Equals($_.SecurityAlertTypeName, $Scope, [StringComparison]::Ordinal) }
        if ($null -eq $detection -or 'DomainName' -cnotin ($detection.ExclusionTypes -split ', ?')) {
            throw 'The current exclusion catalog does not advertise domains for this detection.'
        }
    }

    function Read-DomainExclusionIndex {
        Assert-XdrPortalConnection -Connection $connection
        $rows = Get-XdrIdentityExclusionPageSet -Connection $connection -Scope $Scope -ExclusionType DomainName
        Assert-XdrPortalConnection -Connection $connection

        $index = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($row in $rows) {
            $key = (ConvertTo-XdrIdentityExclusionDomainName -DomainName $row.Id)[0]
            if ($null -ne $row.DomainName -and ($row.DomainName -isnot [string] -or
                -not [string]::Equals((ConvertTo-XdrIdentityExclusionDomainName -DomainName $row.DomainName)[0],
                    $key, [StringComparison]::OrdinalIgnoreCase))) {
                throw 'A Defender for Identity domain exclusion has conflicting identifiers.'
            }
            if (-not $index.TryAdd($key, $row)) {
                throw 'The Defender for Identity domain exclusions contain duplicate effective domains.'
            }
        }
        return $index
    }

    $before = Read-DomainExclusionIndex
    $adding = $Action -eq 'Add'
    if ($adding -and ([long]$before.Count + $Targets.Length) -gt $script:XdrIdentityExclusionReadLimit) {
        throw "The requested additions would exceed the verified $script:XdrIdentityExclusionReadLimit-row limit for this exclusion collection."
    }
    foreach ($domain in $Targets) {
        if ($before.ContainsKey($domain) -eq $adding) {
            if ($adding) { throw "Domain '$domain' is already excluded in the selected scope." }
            throw "No matching domain exclusion for '$domain' exists in the selected scope."
        }
    }

    $uri = 'https://security.microsoft.com/apiproxy/aatp/api/workspace/configuration/exclusion/{0}' -f [uri]::EscapeDataString($Scope)
    $method = if ($adding) { 'Post' } else { 'Delete' }
    $verifiedCount = 0
    foreach ($domain in $Targets) {
        $wireId = if ($adding) { $domain } else { $before[$domain].Id }
        $body = ConvertTo-Json -InputObject @{
            ExclusionType = @('DomainName')
            ExcludedEntityIdentifiers = @($wireId)
        } -Depth 4 -Compress
        Assert-XdrPortalConnection -Connection $connection
        try {
            $null = Invoke-XdrPortalWriteRequest -Uri $uri -Method $method -Body $body -WebSession $connection.Session -Headers $connection.Headers -TimeoutSeconds 30 -ErrorAction Stop
            $after = Read-DomainExclusionIndex
            $expectedCount = if ($adding) { $before.Count + 1 } else { $before.Count - 1 }
            if ($after.Count -ne $expectedCount -or $after.ContainsKey($domain) -ne $adding) {
                throw 'Fresh reads did not confirm the requested membership change.'
            }
            foreach ($key in $before.get_Keys()) {
                if ([string]::Equals($key, $domain, [StringComparison]::OrdinalIgnoreCase)) { continue }
                if (-not $after.ContainsKey($key)) {
                    throw 'Fresh reads did not confirm preservation of unrelated exclusions.'
                }
                $existing = [System.Text.Json.JsonDocument]::Parse((ConvertTo-Json -InputObject $before[$key] -Depth 20 -Compress -WarningAction Stop))
                try {
                    $current = [System.Text.Json.JsonDocument]::Parse((ConvertTo-Json -InputObject $after[$key] -Depth 20 -Compress -WarningAction Stop))
                    try {
                        if (-not [System.Text.Json.JsonElement]::DeepEquals($existing.RootElement, $current.RootElement)) {
                            throw 'Fresh reads did not confirm preservation of unrelated exclusions.'
                        }
                    } finally {
                        $current.Dispose()
                    }
                } finally {
                    $existing.Dispose()
                }
            }
        } catch {
            throw [System.InvalidOperationException]::new(
                "The domain change for '$domain' was not verified. Verified $verifiedCount of $($Targets.Length) previous changes. Read the scope before retrying.",
                $_.Exception
            )
        }
        $before = $after
        $verifiedCount++
    }
}
