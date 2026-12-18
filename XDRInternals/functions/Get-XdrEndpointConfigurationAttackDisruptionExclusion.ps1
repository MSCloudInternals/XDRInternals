function Get-XdrEndpointConfigurationAttackDisruptionExclusion {
    <#
    .SYNOPSIS
        Retrieves device exclusions from automated attack disruption.

    .DESCRIPTION
        Gets IP, DeviceTag, and DefaultDeviceTag exclusions in that order when Type is omitted.
        All selected scopes must succeed before any groups are returned.

    .PARAMETER Type
        Selects one device exclusion type and returns its native response.

    .PARAMETER Force
        Bypasses the cached response.

    .EXAMPLE
        Get-XdrEndpointConfigurationAttackDisruptionExclusion

    .EXAMPLE
        Get-XdrEndpointConfigurationAttackDisruptionExclusion -Type DeviceTag

    .OUTPUTS
        Object
        Without Type, emits a group per scope with Area (Device), Scope (the Type
        value), and Payload (the native response). With Type, returns the native
        response directly. Exclusions or DefaultIdentifiers can be an empty array.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [ValidateSet('IP', 'DeviceTag', 'DefaultDeviceTag')]
        [string]$Type,

        [Parameter()]
        [switch]$Force
    )

    $explicit = $PSBoundParameters.ContainsKey('Type')
    if ($explicit) {
            $selected = switch ($Type) {
                'IP' { 'IP' }
                'DeviceTag' { 'DeviceTag' }
                'DefaultDeviceTag' { 'DefaultDeviceTag' }
            }
    } else {
        $selected = 'IP', 'DeviceTag', 'DefaultDeviceTag'
    }

    $connection = Initialize-XdrCollectionReadConnection
    $tenantId = $connection.TenantId

    $groups = [System.Collections.Generic.List[object]]::new()
    foreach ($canonicalType in $selected) {
        Assert-XdrPortalConnection -Connection $connection
        $cacheKey = "GetXdrEndpointConfigurationAttackDisruptionExclusion$canonicalType"
        $cached = $null
        if ($Force) {
            Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
        } else {
            $cached = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
        }

        $useCached = $cached.NotValidAfter -gt (Get-Date)
        $expectedExclusionType = $canonicalType
        $collection = 'Exclusions'
        switch ($canonicalType) {
            'IP' { $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/IP' }
            'DeviceTag' { $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/DeviceTag' }
            'DefaultDeviceTag' {
                $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/deviceTag/default'
                $expectedExclusionType = 'DeviceTag'
                $collection = 'DefaultIdentifiers'
            }
        }

        try {
            if ($useCached) {
                $result = $cached.Value
            } else {
                $result = Invoke-RestMethod -Uri $uri -Method Get -ContentType 'application/json' -WebSession $connection.Session -Headers $connection.Headers -ErrorAction Stop
                Assert-XdrPortalConnection -Connection $connection
            }

            if ($result -is [array] -or $result.ExclusionType -isnot [string] -or
                $result.ExclusionType -ine $expectedExclusionType -or $result.$collection -isnot [System.Collections.IList]) {
                throw "Invalid response. Expected ExclusionType '$expectedExclusionType' and a $collection array."
            }
            Assert-XdrAttackDisruptionExclusionComplete -Payload $result -SettingName $canonicalType -CollectionCount $result.$collection.Count -RequireMatchingCount
            if (-not $useCached) {
                Set-XdrCache -CacheKey $cacheKey -Value $result -TTLMinutes 30 -TenantId $tenantId
            }
        } catch {
            if ($useCached) {
                Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
            }
            $message = "Failed to retrieve endpoint attack disruption $canonicalType exclusions: $_"
            if (-not $explicit) {
                throw $message
            }
            Write-Error $message
            return
        }

        if ($explicit) {
            return $result
        }
        $groups.Add([pscustomobject]@{
            Area = 'Device'
            Scope = $canonicalType
            Payload = $result
        })
    }

    Assert-XdrPortalConnection -Connection $connection
    foreach ($group in $groups) {
        $group
    }
}
