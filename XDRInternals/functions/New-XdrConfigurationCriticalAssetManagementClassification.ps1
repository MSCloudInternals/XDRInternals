function New-XdrConfigurationCriticalAssetManagementClassification {
    <#
    .SYNOPSIS
        Creates a new Critical Asset Management classification rule in Microsoft Defender XDR.

    .DESCRIPTION
        Creates a custom Critical Asset Management classification rule to identify and classify
        critical assets in your organization. Rules can target Devices, Identities, or CloudResources
        and use property-based conditions to match assets.

        Use Get-XdrConfigurationCriticalAssetManagementClassificationSchema to discover available properties
        and their types for building rule conditions.

    .PARAMETER RuleName
        The display name for the new classification rule. Must be unique.

    .PARAMETER RuleDescription
        A description explaining what the rule identifies and its purpose.

    .PARAMETER AssetType
        The type of assets this rule applies to. Valid values are:
        - Devices: Target device/endpoint assets
        - Identities: Target user/identity assets
        - CloudResources: Target cloud resource assets

    .PARAMETER CriticalityLevel
        The criticality level to assign to matching assets. Accepts either numeric values
        or friendly names:
        - 0 or 'VeryHigh': Very High criticality
        - 1 or 'High': High criticality
        - 2 or 'Medium': Medium criticality
        - 3 or 'Low': Low criticality

    .PARAMETER Property
        The property name to filter on. Use Get-XdrConfigurationCriticalAssetManagementClassificationSchema
        to see available properties for each asset type.

    .PARAMETER Operator
        The comparison operator. Valid values are:
        - Equals: Exact match
        - NotEquals: Does not match
        - Contains: Contains the value (for string properties)
        - NotContains: Does not contain the value

    .PARAMETER Value
        The value(s) to match against. Can be a single value or an array of values.

    .PARAMETER RuleDefinition
        Advanced: A complete rule definition hashtable for complex rules with multiple conditions.
        When specified, Property, Operator, and Value parameters are ignored.

        Example structure:
        @{
            conditionType = "Operational"
            logicalOperator = "AND"  # or "OR"
            conditions = @(
                @{
                    conditionType = "Simple"
                    predicate = @{
                        property = "Property Name"
                        operator = "Equals"
                        value = @("value1", "value2")
                    }
                }
            )
        }

    .PARAMETER Disabled
        Creates the rule and confirms it is disabled before returning. Defender
        initially creates the rule enabled, so it can affect matching assets until
        the separate disable request succeeds. If fresh reads still show the
        newly created rule enabled, the cmdlet attempts to remove it using the
        original connection.

    .PARAMETER PassThru
        When specified, returns the full rule object after creation.
        By default, only the ruleId is returned.

    .PARAMETER WhatIf
        Shows what would happen if the cmdlet runs. The cmdlet is not run.

    .PARAMETER Confirm
        Prompts you for confirmation before running the cmdlet.

    .EXAMPLE
        New-XdrConfigurationCriticalAssetManagementClassification -RuleName "Executive Accounts" `
            -RuleDescription "Identifies executive user accounts" `
            -AssetType Identities `
            -CriticalityLevel VeryHigh `
            -Property "Job Title" `
            -Operator Equals `
            -Value "CEO", "CFO", "CTO"

        Creates a Very High criticality rule for executive accounts using the friendly name.

    .EXAMPLE
        New-XdrConfigurationCriticalAssetManagementClassification -RuleName "Domain Controllers" `
            -RuleDescription "Identifies domain controller servers" `
            -AssetType Devices `
            -CriticalityLevel 1 `
            -Property "Device Role" `
            -Operator Equals `
            -Value "DomainController"

        Creates a High criticality rule for domain controllers using numeric level.

    .EXAMPLE
        # Discover available properties for Devices, then create a rule
        Get-XdrConfigurationCriticalAssetManagementClassificationSchema -AssetType Devices |
            Select-Object -ExpandProperty properties

        New-XdrConfigurationCriticalAssetManagementClassification -RuleName "Windows Servers" `
            -RuleDescription "Windows Server devices" `
            -AssetType Devices `
            -CriticalityLevel High `
            -Property "OS Platform" `
            -Operator Equals `
            -Value "Windows" `
            -PassThru

        Discovers schema properties, then creates a rule and returns the full rule object.

    .EXAMPLE
        $rule = @{
            conditionType = "Operational"
            logicalOperator = "AND"
            conditions = @(
                @{
                    conditionType = "Simple"
                    predicate = @{
                        property = "Device Type"
                        operator = "Equals"
                        value = @("Server")
                    }
                },
                @{
                    conditionType = "Simple"
                    predicate = @{
                        property = "Tags"
                        operator = "Contains"
                        value = @("Production")
                    }
                }
            )
        }
        New-XdrConfigurationCriticalAssetManagementClassification -RuleName "Production Servers" `
            -RuleDescription "Production server devices" `
            -AssetType Devices `
            -CriticalityLevel High `
            -RuleDefinition $rule

        Creates a rule with multiple conditions using AND logic.

    .EXAMPLE
        # Full workflow: Create, verify, check affected assets, then clean up
        $newRule = New-XdrConfigurationCriticalAssetManagementClassification `
            -RuleName "Test Rule" `
            -RuleDescription "Temporary test rule" `
            -AssetType Devices `
            -CriticalityLevel Low `
            -Property "Tags" `
            -Operator Contains `
            -Value "Test" `
            -PassThru

        # View the created rule with affected assets
        Get-XdrConfigurationCriticalAssetManagementClassification -RuleId $newRule.ruleId -IncludeAffectedAssets

        # Clean up test rule
        $newRule | Remove-XdrConfigurationCriticalAssetManagementClassification -Force

        Demonstrates a complete workflow of creating, verifying, and removing a rule.

    .OUTPUTS
        PSCustomObject
        Returns an object containing the ruleId of the newly created rule.

    .NOTES
        - Rule names must be unique within the tenant
        - Use Get-XdrConfigurationCriticalAssetManagementClassificationSchema to discover available properties
        - Predefined rules cannot be created; this cmdlet only creates user-defined rules
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding(DefaultParameterSetName = 'Simple', SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$RuleName,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$RuleDescription,

        [Parameter(Mandatory = $true)]
        [ValidateSet('Devices', 'Identities', 'CloudResources')]
        [string]$AssetType,

        [Parameter(Mandatory = $true)]
        [ValidateScript({
            if ($_ -is [int] -and $_ -ge 0 -and $_ -le 3) { return $true }
            if ($_ -in 'VeryHigh', 'High', 'Medium', 'Low') { return $true }
            throw "CriticalityLevel must be 0-3 or 'VeryHigh', 'High', 'Medium', 'Low'"
        })]
        $CriticalityLevel,

        [Parameter(Mandatory = $true, ParameterSetName = 'Simple')]
        [ValidateNotNullOrEmpty()]
        [string]$Property,

        [Parameter(Mandatory = $true, ParameterSetName = 'Simple')]
        [ValidateSet('Equals', 'NotEquals', 'Contains', 'NotContains')]
        [string]$Operator,

        [Parameter(Mandatory = $true, ParameterSetName = 'Simple')]
        [ValidateNotNullOrEmpty()]
        [string[]]$Value,

        [Parameter(Mandatory = $true, ParameterSetName = 'Advanced')]
        [ValidateNotNull()]
        [hashtable]$RuleDefinition,

        [Parameter()]
        [switch]$Disabled,

        [Parameter()]
        [switch]$PassThru
    )

    begin {
        Update-XdrConnectionSettings
        if ($Disabled) {
            $originalSession = $script:session
            $originalHeaders = $script:headers
            if ($null -eq $originalSession -or $null -eq $originalHeaders -or
                [string]::IsNullOrWhiteSpace($originalHeaders['x-tid'])) {
                throw 'An active XDR tenant connection is required to create and disable a rule.'
            }
            $originalTenantId = $originalHeaders['x-tid']
            $originalTenantHeader = $originalHeaders['tenant-id']
            $connectionChanged = {
                -not [object]::ReferenceEquals($originalSession, $script:session) -or
                -not [object]::ReferenceEquals($originalHeaders, $script:headers) -or
                $originalTenantId -ne $script:headers['x-tid'] -or
                $originalTenantHeader -ne $script:headers['tenant-id']
            }
        }

        # Transform CriticalityLevel if string alias was provided
        $criticalityMap = @{
            'VeryHigh' = 0
            'High'     = 1
            'Medium'   = 2
            'Low'      = 3
        }
    }

    process {
        # Transform CriticalityLevel from string to int if needed
        $criticalityValue = if ($CriticalityLevel -is [string]) {
            $criticalityMap[$CriticalityLevel]
        } else {
            [int]$CriticalityLevel
        }

        # Build rule definition based on parameter set
        if ($PSCmdlet.ParameterSetName -eq 'Simple') {
            $ruleDefBody = @{
                conditionType    = "Operational"
                logicalOperator  = "AND"
                conditions       = @(
                    @{
                        conditionType = "Simple"
                        predicate     = @{
                            property = $Property
                            operator = $Operator
                            value    = @($Value)
                        }
                    }
                )
            }
        } else {
            $ruleDefBody = $RuleDefinition
        }

        # Build the complete request body
        $body = @{
            actions        = @(
                @{
                    actionType = "CriticalityLevel"
                    value      = $criticalityValue
                }
            )
            assetType      = $AssetType
            isDisabled     = [bool]$Disabled
            ruleDefinition = $ruleDefBody
            ruleDescription = $RuleDescription
            ruleId         = ""
            ruleName       = $RuleName
            ruleType       = "CreatedByUser"
        }

        $Uri = "https://security.microsoft.com/apiproxy/mtp/xspmatlas/assetrules"
        Write-Verbose "Creating new Critical Asset Management rule: $RuleName"
        Write-Verbose "Request body: $($body | ConvertTo-Json -Depth 10)"

        $action = if ($Disabled) {
            'Create Critical Asset Management rule, then disable it'
        } else {
            'Create Critical Asset Management rule'
        }
        if (-not $PSCmdlet.ShouldProcess($RuleName, $action)) {
            return
        }

        $requestBody = $body | ConvertTo-Json -Depth 10
        if (-not $Disabled) {
            try {
                $result = Invoke-RestMethod -Uri $Uri -Method Post -ContentType "application/json" -Body $requestBody -WebSession $script:session -Headers $script:headers
                Clear-XdrCache -CacheKey "XdrConfigurationCriticalAssetManagementClassification" -ErrorAction SilentlyContinue
                Write-Verbose "Successfully created rule with ID: $($result.ruleId)"
                if ($PassThru) {
                    return Get-XdrConfigurationCriticalAssetManagementClassification -RuleId $result.ruleId -Force
                }
                return $result
            } catch {
                $errorMessage = if ($_.ErrorDetails.Message) { $_.ErrorDetails.Message } else { $_.Exception.Message }
                throw "Failed to create Critical Asset Management rule: $errorMessage"
            }
        }

        if (& $connectionChanged) {
            throw 'The XDR connection changed before creation. Start a new invocation on the intended connection.'
        }

        $writeRequest = @{
            WebSession = $originalSession
            Headers = $originalHeaders
        }
        $cache = @{
            CacheKey = 'XdrConfigurationCriticalAssetManagementClassification'
            TenantId = $originalTenantId
            ErrorAction = 'SilentlyContinue'
        }
        try {
            $result = Invoke-XdrPortalWriteRequest -Uri $Uri -Method Post -Body $requestBody @writeRequest
        } catch {
            throw "Could not confirm creation of '$RuleName'. It may be active in the original tenant. Check there before retrying. $($_.Exception.Message)"
        } finally {
            Clear-XdrCache @cache
        }

        $ruleId = $result.ruleId
        if ($ruleId -isnot [string] -or [string]::IsNullOrWhiteSpace($ruleId)) {
            throw "Defender did not return a rule ID for '$RuleName'. It may be active in the original tenant. Check there before retrying."
        }

        $getRule = {
            param([ValidateSet('Owned', 'Disabled', 'Removed')][string]$Until)

            $observation = @{ State = 'Unknown'; Rule = $null }
            foreach ($delay in 0, 250, 750) {
                if ($delay) { Start-Sleep -Milliseconds $delay }
                if (& $connectionChanged) {
                    throw "The XDR connection changed after creating '$RuleName' ($ruleId). Reconnect to the original tenant to check it."
                }

                $observation.State = 'Unknown'
                $observation.Rule = $null
                $previousRetryLimit = $originalSession.MaximumRetryCount
                $previousRedirectLimit = $originalSession.MaximumRedirection
                try {
                    $originalSession.MaximumRetryCount = 0
                    $response = Invoke-RestMethod -Uri $Uri -Method Get -ContentType 'application/json' @writeRequest `
                        -MaximumRetryCount 0 -MaximumRedirection 0 -TimeoutSec 10 -OperationTimeoutSeconds 10 -ErrorAction Stop
                } catch {
                    continue
                } finally {
                    $originalSession.MaximumRetryCount = $previousRetryLimit
                    $originalSession.MaximumRedirection = $previousRedirectLimit
                }

                if (& $connectionChanged) {
                    throw "The XDR connection changed after creating '$RuleName' ($ruleId). Reconnect to the original tenant to check it."
                }
                if ($response.rules -isnot [System.Collections.IList] -or
                    $response.error -or $response.errors) { continue }
                $invalidRows = @($response.rules | Where-Object {
                    $_.ruleId -isnot [string] -or [string]::IsNullOrWhiteSpace($_.ruleId)
                } | Select-Object -First 1)
                if ($invalidRows.Count) { continue }

                $matchingRules = @($response.rules | Where-Object ruleId -EQ $ruleId)
                if ($matchingRules.Count -eq 0) {
                    $observation.State = 'Missing'
                    if ($Until -eq 'Removed') { break }
                    continue
                }
                if ($matchingRules.Count -ne 1 -or $matchingRules[0].ruleName -cne $RuleName -or
                    $matchingRules[0].ruleType -ne 'CreatedByUser' -or $matchingRules[0].assetType -ne $AssetType) {
                    throw "Defender did not identify '$RuleName' ($ruleId) as the newly created rule. Check the original tenant."
                }
                $rule = $matchingRules[0]
                if ($rule.isDisabled -isnot [bool]) { continue }
                if ($Until -eq 'Owned' -and -not $rule.isDisabled -and
                    ($rule.ruleDescription -isnot [string] -or -not $rule.ruleDefinition -or -not $rule.actions)) { continue }

                $observation.Rule = $rule
                $observation.State = if ($rule.isDisabled) { 'Disabled' } else { 'Enabled' }
                if ($Until -eq 'Owned' -or ($Until -eq 'Disabled' -and $observation.State -eq 'Disabled')) { break }
            }
            $observation
        }

        $observed = & $getRule Owned
        if ($observed.State -eq 'Enabled') {
            # Use the server's current rule fields when changing its metadata.
            $patch = @{
                ruleId = $ruleId
                ruleName = $observed.Rule.ruleName
                ruleDescription = $observed.Rule.ruleDescription
                ruleDefinition = $observed.Rule.ruleDefinition
                isDisabled = $true
                actions = $observed.Rule.actions
                ruleType = $observed.Rule.ruleType
                assetType = $observed.Rule.assetType
            } | ConvertTo-Json -Depth 10 -Compress
            $encodedRuleId = [uri]::EscapeDataString($ruleId)
            if (& $connectionChanged) {
                throw "The XDR connection changed before disabling '$RuleName' ($ruleId). Check the original tenant."
            }
            $disableError = 'Defender did not confirm the disabled state.'
            try {
                $null = Invoke-XdrPortalWriteRequest -Uri "$Uri/$encodedRuleId/metadata" -Method Patch -Body $patch @writeRequest
            } catch {
                $disableError = $_.Exception.Message
            } finally {
                Clear-XdrCache @cache
            }

            $observed = & $getRule Disabled
            if ($observed.State -eq 'Enabled') {
                if (& $connectionChanged) {
                    throw "The XDR connection changed before cleaning up '$RuleName' ($ruleId). Check the original tenant."
                }
                $deleteBody = @{ ruleId = $ruleId; isDeleted = $true } | ConvertTo-Json -Compress
                $cleanupError = 'Defender did not confirm removal.'
                try {
                    $null = Invoke-XdrPortalWriteRequest -Uri "$Uri/$encodedRuleId" -Method Patch -Body $deleteBody @writeRequest
                } catch {
                    $cleanupError = $_.Exception.Message
                } finally {
                    Clear-XdrCache @cache
                }
                $observed = & $getRule Removed
                if ($observed.State -eq 'Missing') {
                    throw "Could not disable '$RuleName' ($ruleId). The new rule was removed. $disableError"
                }
                throw "Could not disable '$RuleName' ($ruleId). Cleanup could not be verified in the original tenant. $cleanupError"
            }
        }

        if ($observed.State -ne 'Disabled') {
            throw "Could not verify that '$RuleName' ($ruleId) is disabled. It may be active in the original tenant."
        }
        Write-Verbose "Successfully created and disabled rule with ID: $ruleId"
        if ($PassThru) { return $observed.Rule }
        return $result
    }

    end {
    }
}
