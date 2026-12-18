function Get-XdrCustomCollectionRuleSnapshot {
    <#
    .SYNOPSIS
        Selects the persisted rule and validates its metadata before an update.

    .DESCRIPTION
        Requires a single matching rule object and valid optimistic concurrency metadata.

    .PARAMETER Rules
        Rule snapshots returned by the collection rules getter.

    .PARAMETER RuleId
        Exact identifier of the rule requested by the caller.

    .EXAMPLE
        Get-XdrCustomCollectionRuleSnapshot -Rules $existingRules -RuleId $ruleId
    #>
    [OutputType([System.Management.Automation.PSCustomObject])]
    [CmdletBinding()]
    param (
        [object[]]$Rules,
        $RuleId
    )

    if ($RuleId -isnot [string] -or [string]::IsNullOrWhiteSpace($RuleId)) {
        throw "A scalar 'ruleId' is required to update a custom collection rule."
    }

    $matchingRules = @(foreach ($rule in $Rules) {
            if ($rule -is [System.Management.Automation.PSCustomObject] -and $rule.ruleId -is [string] -and
                [string]::Equals($rule.ruleId, $RuleId, [StringComparison]::Ordinal)) {
                $rule
            }
        })
    if ($matchingRules.Count -ne 1) {
        throw "Expected exactly one custom collection rule with ruleId '$RuleId'. Use New-XdrEndpointConfigurationCustomCollectionRule to create a new rule."
    }

    $snapshot = $matchingRules[0]
    $version = $snapshot.version
    if ($snapshot.scope -isnot [string] -or [string]::IsNullOrWhiteSpace($snapshot.scope) -or
        ($version -isnot [int] -and $version -isnot [long]) -or $version -lt 0 -or $version -gt [int]::MaxValue -or
        $snapshot.updateKey -isnot [string] -or [string]::IsNullOrWhiteSpace($snapshot.updateKey)) {
        throw "Custom collection rule '$RuleId' has invalid persisted scope, version, or update key."
    }

    return $snapshot
}
