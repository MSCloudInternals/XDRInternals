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

function Resolve-XdrCustomCollectionRuleTagPayload {
    <#
    .SYNOPSIS
        Resolves tags for a custom collection rule write.

    .DESCRIPTION
        Clears tags for Organization scope and resolves selected tags from the input or existing rule.

    .PARAMETER Scope
        Requested scope of the rule.

    .PARAMETER Tags
        Tags supplied by the caller.

    .PARAMETER ExistingRule
        Existing rule whose tags can be reused when the update supplies no tags.

    .PARAMETER RefreshMissingTags
        Re-read a tag-scoped rule when its cached tags are missing. Require the same scope,
        version, and update key before using the refreshed tags.

    .PARAMETER Connection
        Original Set connection for a recovery read.

    .PARAMETER RequestHeaders
        Pinned headers for the recovery read, shared with the corresponding update.

    .PARAMETER RuleName
        Name of the rule to include in validation errors.

    .EXAMPLE
        Resolve-XdrCustomCollectionRuleTagPayload -Scope Tags -Tags @('Servers') -RuleName 'Server events'
        Returns an array containing the selected tag.
    #>
    [OutputType([object[]])]
    [CmdletBinding()]
    param (
        $Scope,
        $Tags,
        $ExistingRule,
        [switch]$RefreshMissingTags,
        $Connection,
        $RequestHeaders,
        $RuleName
    )

    if ($Scope -eq 'Organization') {
        return $null
    }

    if ($null -eq $Tags -or @($Tags).Count -eq 0) {
        $Tags = $ExistingRule.tags
        if ($RefreshMissingTags -and $Scope -eq 'Tags' -and
            [string]::Equals($ExistingRule.scope, 'Tags', [StringComparison]::Ordinal) -and
            ($null -eq $Tags -or @($Tags).Count -eq 0)) {
            # A cached rule can lack the persisted tags needed to prepare the write.
            try {
                $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/mdeCustomCollection/rules"
                # Keep recovery isolated from the public getter's mutable connection and cache.
                Assert-XdrPortalConnection -Connection $Connection
                $refreshedRules = Invoke-XdrPortalRequest -Uri $uri -Method Get -ContentType 'application/json' -WebSession $Connection.Session -Headers $RequestHeaders -ErrorAction Stop
                Assert-XdrPortalConnection -Connection $Connection
                $refreshedRule = Get-XdrCustomCollectionRuleSnapshot -Rules @($refreshedRules) -RuleId $ExistingRule.ruleId
                if ($Scope -isnot [string] -or -not [string]::Equals($Scope, 'Tags', [StringComparison]::Ordinal) -or
                    -not [string]::Equals($ExistingRule.scope, $refreshedRule.scope, [StringComparison]::Ordinal) -or
                    $refreshedRule.version -ne $ExistingRule.version -or
                    -not [string]::Equals($refreshedRule.updateKey, $ExistingRule.updateKey, [StringComparison]::Ordinal)) {
                    throw "The rule scope, version, or update key changed."
                }
                $Tags = $refreshedRule.tags
            } catch {
                throw "Rule '$RuleName' changed, could not be found, or could not be validated while reloading its tags. Retrieve the rule again before updating it. $($_.Exception.Message)"
            } finally {
                Clear-XdrCache -CacheKey 'XdrEndpointConfigurationCustomCollectionRule' -TenantId $Connection.TenantId -ExactTenant -ErrorAction SilentlyContinue
            }
        }
    }

    if ($Scope -eq 'Tags') {
        if ($null -eq $Tags -or @($Tags).Count -eq 0) {
            throw "Rule '$RuleName' has scope 'Tags' but no 'tags' property. Add the device tags the rule applies to, or set scope to 'Organization'."
        }

        # Keep a single tag in a JSON array when PowerShell returns it to the caller.
        return ,@($Tags)
    }

    return ,$Tags
}

function ConvertTo-CustomCollectionYaml {
    <#
    .SYNOPSIS
        Converts custom collection rules to YAML format.

    .DESCRIPTION
        Internal helper function to convert rule objects to YAML format using ConvertTo-Yaml.

    .PARAMETER Rules
        Array of rule objects to convert.
    #>
    [OutputType([System.String])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Rules
    )

    if ($Rules.Count -eq 0) {
        return "# No custom collection rules found"
    }

    $yamlOutput = [System.Text.StringBuilder]::new()

    foreach ($rule in $Rules) {
        # Add rule header with separator
        if ($yamlOutput.Length -gt 0) {
            [void]$yamlOutput.AppendLine("---")
        }

        # Prepare rule object for YAML conversion (exclude metadata, only keep schema fields)
        $yamlRule = [ordered]@{ name = $rule.ruleName }

        if (-not [string]::IsNullOrWhiteSpace($rule.ruleDescription)) {
            $yamlRule.description = $rule.ruleDescription
        }

        $yamlRule.enabled = $rule.isEnabled
        $yamlRule.platform = $rule.platform
        $yamlRule.scope = $rule.scope

        # Tag-scoped rules can't be recreated without their tags, so keep them in the API's structure
        if ($null -ne $rule.tags -and @($rule.tags).Count -gt 0) {
            $yamlRule.tags = $rule.tags
        }

        $yamlRule.table = $rule.table
        $yamlRule.actionType = $rule.actionType

        # Convert filters to simplified format (remove expressionType properties)
        $yamlRule.filters = ConvertTo-YamlFilterFormat -Expression $rule.filters

        # Convert to YAML
        $ruleYaml = ConvertTo-Yaml -Data $yamlRule
        [void]$yamlOutput.Append($ruleYaml)

        # Add metadata as comments
        [void]$yamlOutput.AppendLine("# Metadata:")
        [void]$yamlOutput.AppendLine("# ruleId: $($rule.ruleId)")
        [void]$yamlOutput.AppendLine("# createdBy: $($rule.createdBy)")
        [void]$yamlOutput.AppendLine("# creationDateTimeUtc: $($rule.creationDateTimeUtc)")
        [void]$yamlOutput.AppendLine("# lastModifiedBy: $($rule.lastModifiedBy)")
        [void]$yamlOutput.AppendLine("# lastModificationDateTimeUtc: $($rule.lastModificationDateTimeUtc)")
        [void]$yamlOutput.AppendLine("# version: $($rule.version)")
    }

    return $yamlOutput.ToString()
}

function ConvertTo-YamlFilterFormat {
    <#
    .SYNOPSIS
        Converts API filter format to simplified YAML format.

    .DESCRIPTION
        Removes expressionType properties and simplifies the filter structure for YAML export.

    .PARAMETER Expression
        The filter expression object to convert.
    #>
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object]$Expression
    )

    $expressions = [System.Collections.Generic.List[object]]::new()

    foreach ($expr in $Expression.expressions) {
        if ($expr.expressionType -eq "Predicate") {
            # Predicate expression - remove expressionType
            $expressions.Add([ordered]@{
                source = $expr.source
                filter = $expr.filter
                values = $expr.values
            })
        } elseif ($expr.expressionType -eq "Nested") {
            # Nested group - recurse and wrap in group key
            $expressions.Add([ordered]@{
                group = ConvertTo-YamlFilterFormat -Expression $expr
            })
        }
    }

    return [ordered]@{
        operator    = $Expression.operator
        expressions = $expressions.ToArray()
    }
}

function ConvertTo-ApiFilterFormat {
    <#
    .SYNOPSIS
        Converts filter object to API format with expressionType properties.

    .DESCRIPTION
        Recursively processes filter expressions and adds expressionType properties.

    .PARAMETER Filters
        Filter object from YAML (PSCustomObject or Hashtable).

    .EXAMPLE
        $filter = @{
            operator = "AND"
            expressions = @(
                @{
                    source = "severity"
                    filter = "equals"
                    values = "high"
                },
                @{
                    group = @{
                        operator = "OR"
                        expressions = @(
                            @{
                                source = "status"
                                filter = "equals"
                                values = @("active", "inProgress")
                            },
                            @{
                                source = "assignedTo"
                                filter = "equals"
                                values = "john.doe"
                            }
                        )
                    }
                }
            )
        }
        $apiFilter = ConvertTo-ApiFilterFormat -Filters $filter
        Converts the filter object to the API format.

    .OUTPUTS
        Hashtable
        Returns the filter object formatted for API consumption.
    #>
    [OutputType([System.Collections.Hashtable])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object]$Filters
    )

    # Convert PSCustomObject to hashtable for easier processing
    if ($Filters -is [System.Management.Automation.PSCustomObject]) {
        $filtersHash = @{}
        foreach ($prop in $Filters.PSObject.Properties) {
            $filtersHash[$prop.Name] = $prop.Value
        }
    } else {
        $filtersHash = $Filters
    }

    $result = @{
        operator       = $filtersHash.operator
        expressionType = "Nested"
        expressions    = [System.Collections.Generic.List[object]]::new()
    }

    if ($filtersHash.ContainsKey('expressions') -and $filtersHash.expressions) {
        foreach ($expr in $filtersHash.expressions) {
            # Convert expression to hashtable if it's a PSCustomObject
            if ($expr -is [System.Management.Automation.PSCustomObject]) {
                $exprHash = @{}
                foreach ($prop in $expr.PSObject.Properties) {
                    $exprHash[$prop.Name] = $prop.Value
                }
            } else {
                $exprHash = $expr
            }

            if ($exprHash.ContainsKey('source')) {
                # Predicate expression
                $values = $exprHash.values
                # Preserve lists and wrap scalar values
                if ($values -isnot [System.Collections.IList]) {
                    $values = @($values)
                }

                $predicate = @{
                    expressionType = "Predicate"
                    source         = $exprHash.source
                    filter         = $exprHash.filter
                    values         = $values
                }
                [void]$result.expressions.Add($predicate)
            } elseif ($exprHash.ContainsKey('group')) {
                # Nested group
                $nestedGroup = ConvertTo-ApiFilterFormat -Filters $exprHash.group
                [void]$result.expressions.Add($nestedGroup)
            }
        }
    }

    return $result
}
