function Get-XdrConfigurationAttackDisruptionExclusion {
    <#
    .SYNOPSIS
        Retrieves exclusions from Microsoft Defender XDR automated attack disruption.

    .DESCRIPTION
        Returns the native Defender portal exclusion object for one selected scope.
        Successful responses are cached per tenant and scope for 30 minutes,
        including empty exclusion arrays. An unavailable scope or incomplete
        response produces a terminating error. Availability depends on the active
        tenant and account. The global User scope returns the native Boolean
        IsGlobalyExcluded setting. The default device-tag scope returns
        DefaultIdentifiers. Other scopes return Exclusions.

    .PARAMETER Area
        The automated response area to read: Device or User.

    .PARAMETER Scope
        Device requires IP, DeviceTag, or DefaultDeviceTag. User defaults to
        Specific and also supports Global.

    .PARAMETER Force
        Refreshes the selected scope for the active tenant.

    .EXAMPLE
        Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag

    .EXAMPLE
        Get-XdrConfigurationAttackDisruptionExclusion -Area User

    .EXAMPLE
        Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope Global

    .OUTPUTS
        System.Management.Automation.OrderedHashtable
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.OrderedHashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateSet('Device', 'User')]
        [string]$Area,

        [Parameter()]
        [ValidateSet('IP', 'DeviceTag', 'DefaultDeviceTag', 'Specific', 'Global')]
        [string]$Scope,

        [Parameter()]
        [switch]$Force
    )

    $collection = 'Exclusions'
    switch ($Area) {
        'Device' {
            $deviceUri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions'
            switch ($Scope) {
                'IP' {
                    $uri = "$deviceUri/IP"
                    $cacheScope = $expectedType = 'IP'
                }
                'DeviceTag' {
                    $uri = "$deviceUri/DeviceTag"
                    $cacheScope = $expectedType = 'DeviceTag'
                }
                'DefaultDeviceTag' {
                    $uri = "$deviceUri/deviceTag/default"
                    $cacheScope = 'DefaultDeviceTag'
                    $expectedType = 'DeviceTag'
                    $collection = 'DefaultIdentifiers'
                }
                default { throw 'Specify -Scope IP, DeviceTag, or DefaultDeviceTag for -Area Device.' }
            }
        }
        'User' {
            $expectedType = 'Identity'
            switch ($Scope) {
                { $_ -in '', 'Specific' } {
                    $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/Identity'
                    $cacheScope = 'IdentitySpecific'
                }
                'Global' {
                    $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/Identity/global-exclusion'
                    $cacheScope = 'IdentityGlobal'
                    $collection = $null
                }
                default { throw 'Specify -Scope Specific or Global for -Area User.' }
            }
        }
    }

    Update-XdrConnectionSettings
    $connection = Get-XdrPortalConnectionSnapshot
    $tenantId = $connection.TenantId
    if ($null -eq $connection.Session -or [string]::IsNullOrWhiteSpace($tenantId) -or $tenantId -ne $connection.TenantHeader) {
        throw 'An active Defender portal connection with matching tenant headers is required.'
    }

    $cacheKey = "GetXdrConfigurationAttackDisruptionExclusion$cacheScope"
    if ($Force) {
        Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
    } else {
        $cached = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
        if ($cached.NotValidAfter -gt (Get-Date)) {
            Assert-XdrPortalConnection -Connection $connection
            return $cached.Value
        }
    }

    $exclusion = Read-XdrPortalSettingsObject -Uri $uri -Connection $connection -SettingName "$cacheScope attack disruption exclusions" -RejectPartialResponse
    if ($null -eq $exclusion -or $exclusion['ExclusionType'] -isnot [string] -or
        -not [string]::Equals($exclusion['ExclusionType'], $expectedType, [StringComparison]::Ordinal)) {
        throw "Expected a Defender XDR $cacheScope exclusion object with ExclusionType '$expectedType'."
    }
    if ($collection) {
        if ($exclusion[$collection] -isnot [array]) {
            throw "Expected a Defender XDR $cacheScope exclusion object with a $collection array."
        }
    } elseif ($exclusion['IsGlobalyExcluded'] -isnot [bool]) {
        throw 'Expected a Defender XDR global identity exclusion object with a Boolean IsGlobalyExcluded property.'
    }

    foreach ($key in $exclusion.get_Keys()) {
        $value = $exclusion[$key]
        $incomplete = switch -Regex ($key) {
            '^(nextLink|@odata\.nextLink|nextPageLink|continuation|continuationToken|skipToken)$' {
                $null -ne $value -and -not ($value -is [bool] -and -not $value) -and
                    ($value -isnot [string] -or -not [string]::IsNullOrWhiteSpace($value))
            }
            '^(hasMore|isPartial)$' { ($value -is [bool] -and $value) -or ($value -is [string] -and $value -eq 'true') }
            '^(isComplete|success)$' { ($value -is [bool] -and -not $value) -or ($value -is [string] -and $value -eq 'false') }
            '^error$' { $null -ne $value }
            '^errors$' { $null -ne $value -and ($value -isnot [array] -or $value.Length -gt 0) }
            '^(count|totalCount|@odata\.count)$' {
                if (-not $collection) { break }
                $rowCount = $exclusion[$collection].Length
                if ($value -is [string]) {
                    $reportedCount = [bigint]::Zero
                    [bigint]::TryParse($value, [System.Globalization.NumberStyles]::Integer,
                        [System.Globalization.CultureInfo]::InvariantCulture, [ref]$reportedCount) -and $reportedCount -gt $rowCount
                } else {
                    ($value -is [long] -or $value -is [int] -or $value -is [double] -or $value -is [bigint]) -and $value -gt $rowCount
                }
            }
        }
        if ($incomplete) {
            throw "The Defender XDR $cacheScope exclusion response reported a failure or incomplete results."
        }
    }

    Assert-XdrPortalConnection -Connection $connection
    Set-XdrCache -CacheKey $cacheKey -Value $exclusion -TTLMinutes 30 -TenantId $tenantId
    return $exclusion
}
