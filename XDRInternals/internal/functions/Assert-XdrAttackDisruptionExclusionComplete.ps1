function Assert-XdrAttackDisruptionExclusionComplete {
    <#
    .SYNOPSIS
        Rejects attack disruption exclusion responses that report a failure or partial results.
    .DESCRIPTION
        Checks response metadata for errors, continuation markers, and inconsistent
        counts before the caller returns or caches the payload.
    .PARAMETER Payload
        The native response object or parsed dictionary.
    .PARAMETER SettingName
        The setting name used in error messages.
    .PARAMETER CollectionCount
        The returned row count. Omit for responses without a collection.
    .PARAMETER RequireMatchingCount
        Rejects a reported count lower than the number of returned rows as well.
    .EXAMPLE
        Assert-XdrAttackDisruptionExclusionComplete -Payload $result -SettingName IP -CollectionCount $result.Exclusions.Count
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object]$Payload,

        [Parameter(Mandatory)]
        [string]$SettingName,

        [Parameter()]
        [int]$CollectionCount = -1,

        [Parameter()]
        [switch]$RequireMatchingCount
    )

    $dictionary = $Payload -is [System.Collections.IDictionary]
    $keys = if ($dictionary) { $Payload.get_Keys() } else { $Payload.PSObject.Properties.Name }
    foreach ($key in $keys) {
        if ($dictionary) {
            $value = $Payload[$key]
        } else {
            $value = $Payload.PSObject.Properties[$key].Value
        }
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
                if ($CollectionCount -lt 0) { break }
                if ($value -is [string]) {
                    $reportedCount = [bigint]::Zero
                    if ([bigint]::TryParse($value, [System.Globalization.NumberStyles]::Integer,
                        [System.Globalization.CultureInfo]::InvariantCulture, [ref]$reportedCount)) {
                        $reportedCount -gt $CollectionCount -or ($RequireMatchingCount -and $reportedCount -ne $CollectionCount)
                    }
                } else {
                    ($value -is [long] -or $value -is [int] -or $value -is [double] -or $value -is [bigint]) -and
                        ($value -gt $CollectionCount -or ($RequireMatchingCount -and $value -ne $CollectionCount))
                }
            }
        }
        if ($incomplete) {
            throw "The Defender XDR $SettingName exclusion response reported a failure or incomplete results."
        }
    }
}
