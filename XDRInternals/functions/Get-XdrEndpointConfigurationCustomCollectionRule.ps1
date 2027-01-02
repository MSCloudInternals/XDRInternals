function Get-XdrEndpointConfigurationCustomCollectionRule {
    <#
    .SYNOPSIS
        Retrieves custom collection rules for Microsoft Defender for Endpoint.

    .DESCRIPTION
        Gets the custom collection rules configured for Microsoft Defender for Endpoint.
        Custom collection rules allow you to collect specific file, registry, process, and network events
        based on defined criteria to support advanced hunting and detection scenarios.
        This function includes caching support with a 30-minute TTL to reduce API calls.

        It incorporates the same YAML schema as used by Telemetry Collection Manager
        https://github.com/FalconForceTeam/TelemetryCollectionManager
        for easy export and version control of custom collection rules.

    .PARAMETER Output
        Specifies the output format. Valid values are 'PSObject' (default) and 'YAML'.
        - PSObject: Returns PowerShell objects
        - YAML: Returns rules formatted as YAML text for easy export and version control

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .PARAMETER Name
        Matches ruleName against one or more case-insensitive wildcard patterns.

    .EXAMPLE
        Get-XdrEndpointConfigurationCustomCollectionRule
        Retrieves all custom collection rules using cached data if available.

    .EXAMPLE
        Get-XdrEndpointConfigurationCustomCollectionRule -Force
        Forces a fresh retrieval of custom collection rules, bypassing the cache.

    .EXAMPLE
        Get-XdrEndpointConfigurationCustomCollectionRule | Where-Object { $_.isEnabled -eq $true }
        Retrieves only enabled custom collection rules.

    .EXAMPLE
        Get-XdrEndpointConfigurationCustomCollectionRule |
            Where-Object { $_.table -eq "DeviceFileEvents" } |
            Format-Table ruleName, actionType, platform, isEnabled -AutoSize
        Retrieves custom collection rules for file events and displays them in a table.

    .EXAMPLE
        $rules = Get-XdrEndpointConfigurationCustomCollectionRule
        $rules | Where-Object { $_.createdBy -eq "admin@contoso.com" }
        Retrieves all rules created by a specific user.

    .EXAMPLE
        Get-XdrEndpointConfigurationCustomCollectionRule |
            Select-Object ruleName, table, actionType, scope, isEnabled
        Retrieves custom collection rules and displays key properties.

    .EXAMPLE
        Get-XdrEndpointConfigurationCustomCollectionRule -Output YAML
        Retrieves custom collection rules in YAML format for export.
        YAML format is intended to use with https://github.com/FalconForceTeam/TelemetryCollectionManager

    .EXAMPLE
        Get-XdrEndpointConfigurationCustomCollectionRule -Output YAML | Out-File "rules.yaml"
        Exports all custom collection rules to a YAML file.

    .OUTPUTS
        Object[] or String
        When Output is 'PSObject' (default): Returns an array of custom collection rule objects.
        When Output is 'YAML': Returns a string containing YAML-formatted rules.
        When Output is 'PSObject' (default): Returns an array of custom collection rule objects containing:
        - ruleId: Unique identifier for the rule (GUID)
        - ruleName: Name of the collection rule
        - ruleDescription: Description of the rule
        - scope: Rule scope (e.g., "Organization")
        - isEnabled: Boolean indicating if the rule is active
        - table: Target table (e.g., DeviceFileEvents, DeviceNetworkEvents)
        - actionType: Event type to collect (e.g., FileDeleted, ConnectionSuccess)
        - createdBy: User who created the rule
        - creationDateTimeUtc: Creation timestamp
        - lastModifiedBy: User who last modified the rule
        - lastModificationDateTimeUtc: Last modification timestamp
        - platform: Target platform (e.g., Windows, Linux, macOS)
        - filters: Filter criteria for the collection rule
        - tags: Device tags the rule applies to when scope is 'Tags' (included in YAML output when present)
        - version: Rule version number
        - updateKey: Optimistic concurrency control key
    #>
    [CmdletBinding()]
    param (
        [Parameter()]
        [ValidateSet('PSObject', 'YAML')]
        [string]$Output = 'PSObject',

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    $connection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope -ValidateRouting
    $read = @{
        Connection = $connection
        Path = '/apiproxy/mtp/mdeCustomCollection/rules'
        CacheKey = 'XdrEndpointConfigurationCustomCollectionRule'
        TTLMinutes = 30
        Force = $Force
        EvictOnForce = $true
        FilterName = $Name
        NameProperty = 'ruleName'
        AllowLegacyRouting = $true
        NonTerminatingError = $true
        ErrorContext = 'Failed to retrieve custom collection rules'
        Transform = { param($raw) if ($null -ne $raw) { return ,$raw }; return ,@() }
    }
    if ($Output -ne 'YAML') { return Invoke-XdrPortalRead @read }
    if (-not (Get-Command ConvertTo-Yaml -ErrorAction SilentlyContinue)) {
        if (-not (Get-Module -Name powershell-yaml -ListAvailable)) {
            throw "YAML output requires either PowerShell 7+ or the 'powershell-yaml' module. Install with: Install-Module -Name powershell-yaml"
        }
        Import-Module powershell-yaml -ErrorAction Stop
    }
    $rules = @(Invoke-XdrPortalRead @read -ErrorVariable readError)
    if ($readError) { return }

    function ConvertTo-YamlFilterFormat {
        [OutputType([System.Collections.Specialized.OrderedDictionary])]
        [CmdletBinding()]
        param (
            [Parameter(Mandatory)]
            [object]$Expression
        )

        $expressions = [System.Collections.Generic.List[object]]::new()

        foreach ($expr in $Expression.expressions) {
            if ($expr.expressionType -eq "Predicate") {
                $expressions.Add([ordered]@{
                    source = $expr.source
                    filter = $expr.filter
                    values = $expr.values
                })
            } elseif ($expr.expressionType -eq "Nested") {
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

    # Keep the formatter name and binding scope in error IDs for malformed filters.
    function ConvertTo-CustomCollectionYaml {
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
            if ($yamlOutput.Length -gt 0) {
                [void]$yamlOutput.AppendLine("---")
            }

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
            $yamlRule.filters = ConvertTo-YamlFilterFormat -Expression $rule.filters

            $ruleYaml = ConvertTo-Yaml -Data $yamlRule
            [void]$yamlOutput.Append($ruleYaml)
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

    $yaml = ConvertTo-CustomCollectionYaml -Rules $rules
    Assert-XdrPortalConnection $connection
    $yaml
}
