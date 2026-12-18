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

    Update-XdrConnectionSettings
    $connection = Get-XdrPortalConnectionSnapshot
    $tenantId = $connection.TenantId
    if ($null -eq $connection.Session -or [string]::IsNullOrWhiteSpace($tenantId) -or $tenantId -ne $connection.TenantHeader) {
        throw 'An active Defender portal connection with matching tenant headers is required.'
    }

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

        if ($cached.NotValidAfter -gt (Get-Date)) {
            $result = $cached.Value
        } else {
            try {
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
                $result = Invoke-RestMethod -Uri $uri -Method Get -ContentType 'application/json' -WebSession $connection.Session -Headers $connection.Headers -ErrorAction Stop
                if ($result -is [array] -or $result.ExclusionType -isnot [string] -or
                    $result.ExclusionType -ine $expectedExclusionType -or $result.$collection -isnot [System.Collections.IList]) {
                    throw "Invalid response. Expected ExclusionType '$expectedExclusionType' and a $collection array."
                }
                Assert-XdrPortalConnection -Connection $connection
                Set-XdrCache -CacheKey $cacheKey -Value $result -TTLMinutes 30 -TenantId $tenantId
            } catch {
                $message = "Failed to retrieve endpoint attack disruption $canonicalType exclusions: $_"
                if (-not $explicit) {
                    throw $message
                }
                Write-Error $message
                return
            }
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
