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
            # An object returned by Get can share its tags property with the cached rule.
            $previousRedirectLimit = $Connection.Session.MaximumRedirection
            try {
                $uri = 'https://security.microsoft.com/apiproxy/mtp/mdeCustomCollection/rules'
                # Keep recovery isolated from the public getter's mutable connection and cache.
                Assert-XdrPortalConnection -Connection $Connection
                $refreshedRules = Invoke-RestMethod -Uri $uri -Method Get -ContentType 'application/json' -WebSession $Connection.Session -Headers $RequestHeaders -MaximumRedirection 0 -ErrorAction Stop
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
                $Connection.Session.MaximumRedirection = $previousRedirectLimit
                Clear-XdrCache -CacheKey 'XdrEndpointConfigurationCustomCollectionRule' -TenantId $Connection.TenantId -ErrorAction SilentlyContinue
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
