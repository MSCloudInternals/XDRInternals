function Get-XdrConfigurationAttackDisruptionExclusion {
    <#
    .SYNOPSIS
        Retrieves device and user exclusions from Microsoft Defender XDR automated attack disruption.

    .DESCRIPTION
        Returns one native Defender portal object per selected scope. By default,
        returns Device IP, DeviceTag, and DefaultDeviceTag, followed by User Specific
        and Global. Use Area to select all scopes in that area, or Area and Scope
        together to select a single scope.

        Successful responses are cached per tenant and scope for 30 minutes.
        The User Global scope returns the native Boolean IsGlobalyExcluded setting.
        DefaultDeviceTag returns DefaultIdentifiers. Other scopes return Exclusions.
        Empty arrays and a false global setting are preserved. If any selected scope
        is unavailable or incomplete, the command throws before emitting results.

    .PARAMETER Area
        The automated response area to read: Device or User. Omit to read both.

    .PARAMETER Scope
        Selects a single scope and requires Area. Device supports IP, DeviceTag,
        and DefaultDeviceTag. User supports Specific and Global.

    .PARAMETER Force
        Refreshes each selected scope for the active tenant.

    .EXAMPLE
        Get-XdrConfigurationAttackDisruptionExclusion

    .EXAMPLE
        Get-XdrConfigurationAttackDisruptionExclusion -Area User

    .EXAMPLE
        Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag

    .EXAMPLE
        Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope Specific

    .OUTPUTS
        System.Management.Automation.OrderedHashtable
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.OrderedHashtable])]
    param (
        [Parameter()]
        [ValidateSet('Device', 'User')]
        [string]$Area,

        [Parameter()]
        [ValidateSet('IP', 'DeviceTag', 'DefaultDeviceTag', 'Specific', 'Global')]
        [string]$Scope,

        [Parameter()]
        [switch]$Force
    )

    $deviceScopes = 'IP', 'DeviceTag', 'DefaultDeviceTag'
    $userScopes = 'Specific', 'Global'
    $selectedScopes = switch ($Area) {
        'Device' { $deviceScopes }
        'User' { $userScopes }
        default { $deviceScopes + $userScopes }
    }
    if ($PSBoundParameters.ContainsKey('Scope')) {
        if (-not $Area) {
            throw 'Specify -Area Device or User when using -Scope.'
        }
        if ($Scope -notin $selectedScopes) {
            $validScopes = if ($Area -eq 'Device') { 'IP, DeviceTag, or DefaultDeviceTag' } else { 'Specific or Global' }
            throw "Specify -Scope $validScopes for -Area $Area."
        }
        $selectedScopes = $Scope
    }

    Update-XdrConnectionSettings
    $connection = Get-XdrPortalConnectionSnapshot
    $tenantId = $connection.TenantId
    if ($null -eq $connection.Session -or [string]::IsNullOrWhiteSpace($tenantId) -or $tenantId -ne $connection.TenantHeader) {
        throw 'An active Defender portal connection with matching tenant headers is required.'
    }

    $deviceUri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions'
    $results = [System.Collections.Generic.List[object]]::new()
    foreach ($selectedScope in $selectedScopes) {
        Assert-XdrPortalConnection -Connection $connection
        $collection = 'Exclusions'
        switch ($selectedScope) {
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
            'Specific' {
                $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/Identity'
                $cacheScope = 'IdentitySpecific'
                $expectedType = 'Identity'
            }
            'Global' {
                $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/Identity/global-exclusion'
                $cacheScope = 'IdentityGlobal'
                $expectedType = 'Identity'
                $collection = $null
            }
        }

        $cacheKey = "GetXdrConfigurationAttackDisruptionExclusion$cacheScope"
        if ($Force) {
            Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
        } else {
            $cached = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
            if ($cached.NotValidAfter -gt (Get-Date)) {
                $results.Add($cached.Value)
                continue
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
        $results.Add($exclusion)
    }

    Assert-XdrPortalConnection -Connection $connection
    foreach ($result in $results) {
        $result
    }
}
