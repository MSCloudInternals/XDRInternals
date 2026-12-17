function Get-XdrConfigurationOAuthAppExclusion {
    <#
    .SYNOPSIS
        Retrieves Microsoft Defender XDR automated response exclusions for OAuth apps.

    .DESCRIPTION
        Reads Microsoft Defender XDR > Automated response > OAuth apps in the
        Defender portal. Returns the native response object with ExclusionType
        and Exclusions. A successful response is cached per tenant for 30
        minutes, including when Exclusions is an empty array.

    .PARAMETER Force
        Refreshes the OAuth app exclusions cache for the active tenant.

    .EXAMPLE
        Get-XdrConfigurationOAuthAppExclusion

    .EXAMPLE
        (Get-XdrConfigurationOAuthAppExclusion -Force)['Exclusions']

    .OUTPUTS
        System.Management.Automation.OrderedHashtable
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.OrderedHashtable])]
    param (
        [Parameter()]
        [switch]$Force
    )

    Update-XdrConnectionSettings
    $connection = Get-XdrPortalConnectionSnapshot
    $tenantId = $connection.TenantId
    if ($null -eq $connection.Session -or [string]::IsNullOrWhiteSpace($tenantId) -or $tenantId -ne $connection.TenantHeader) {
        throw 'An active Defender portal connection with matching tenant headers is required.'
    }

    $cacheKey = 'GetXdrConfigurationOAuthAppExclusion'
    if ($Force) {
        Clear-XdrCache -CacheKey $cacheKey -TenantId $tenantId
    } else {
        $cached = Get-XdrCache -CacheKey $cacheKey -TenantId $tenantId -ErrorAction SilentlyContinue
        if ($cached.NotValidAfter -gt (Get-Date)) {
            Assert-XdrPortalConnection -Connection $connection
            return $cached.Value
        }
    }

    $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/OAuthApplication/specific-exclusion'
    $exclusion = Read-XdrPortalSettingsObject -Uri $uri -Connection $connection -SettingName 'OAuth app exclusions'
    if ($null -eq $exclusion -or
        $null -eq $exclusion['ExclusionType'] -or $exclusion['Exclusions'] -isnot [array]) {
        throw 'Expected a complete Defender XDR OAuth app exclusions object with ExclusionType and an Exclusions array.'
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
                $rowCount = $exclusion['Exclusions'].Length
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
            throw 'The Defender XDR OAuth app exclusions response reported a failure or incomplete results.'
        }
    }

    Assert-XdrPortalConnection -Connection $connection
    Set-XdrCache -CacheKey $cacheKey -Value $exclusion -TTLMinutes 30 -TenantId $tenantId
    return $exclusion
}
