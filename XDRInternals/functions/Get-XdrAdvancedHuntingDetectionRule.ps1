function Get-XdrAdvancedHuntingDetectionRule {
    <#
    .SYNOPSIS
        Retrieves one Advanced Hunting custom detection rule with its query and last run details.

    .DESCRIPTION
        Reads the current rule directly from the connected Defender tenant without caching.
        The returned object can contain sensitive query text and identity information.
        Select only the fields needed before displaying or logging results.

    .PARAMETER RuleId
        Positive numeric rule identifier. Accepts Id or RuleId from pipeline objects.

    .EXAMPLE
        Get-XdrAdvancedHuntingDetectionRule -RuleId 42 | Select-Object Id

    .EXAMPLE
        Get-XdrAdvancedHuntingUnifiedDetectionRules -Force | Get-XdrAdvancedHuntingDetectionRule | Select-Object Id

    .OUTPUTS
        PSCustomObject
        The validated portal rule detail.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('Id')]
        [string]$RuleId
    )

    begin {
        $connection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope -ValidateRouting
        $refreshed = $false
        $tenantId = $connection.TenantId
        $tenant = [guid]::Empty
        if (-not $connection.Session -or $tenantId -isnot [string] -or $tenantId.Length -ne 36 -or
            -not [string]::Equals($tenantId, $connection.TenantHeader, [StringComparison]::OrdinalIgnoreCase) -or
            -not [guid]::TryParseExact($tenantId, 'D', [ref]$tenant) -or $tenant -eq [guid]::Empty) {
            throw 'A valid Defender tenant ID is required.'
        }
    }

    process {
        if ($RuleId -notmatch '\A[1-9][0-9]*\z' -or -not [long]::TryParse($RuleId, [ref]$null)) {
            throw 'A positive numeric detection rule ID is required.'
        }
        foreach ($field in 'TenantId', 'OwningTenantId') {
            if ($null -ne $_.$field -and ($_.$field -isnot [string] -or $_.$field -ne $tenantId)) {
                throw 'The input rule belongs to a different tenant.'
            }
        }
        Assert-XdrPortalConnection $connection
        if (-not $refreshed) {
            Update-XdrConnectionSettings -ErrorAction Stop
            Assert-XdrPortalConnection $connection
            $connection.Xsrf = $connection.Headers['X-XSRF-TOKEN']
            $connection.RequireXsrf = [bool]$connection.Xsrf
            $refreshed = $true
        }
        $uri = "$($connection.BaseUrl)/apiproxy/hunting/huntingService/rules/${RuleId}?includeLastRun=true&includeQuery=true&tenantIds=$tenantId&isUnifiedRulesListEnabled=true"
        try {
            $response = Invoke-XdrBoundPortalRead -Connection $connection -Uri $uri -RawResponse
        } catch {
            if ($_.Exception.Message -eq 'XDR authentication changed during the read. Reconnect before continuing.') { throw }
            Assert-XdrPortalConnection $connection
            Clear-XdrDeniedRead -Connection $connection -ErrorRecord $_ -EvictKeys GetXdrAdvancedHuntingUnifiedDetectionRules
            throw 'The Defender XDR custom detection rule request failed.'
        }
        try {
            $rule = ConvertFrom-XdrPortalSettingsResponse -Response $response -SettingName 'custom detection rule' -RejectPartialResponse
        } catch {
            Clear-XdrDeniedRead -Connection $connection -ErrorRecord $_ -EvictKeys GetXdrAdvancedHuntingUnifiedDetectionRules
            throw
        }
        Assert-XdrPortalConnection $connection
        foreach ($field in 'TenantId', 'OwningTenantId') {
            if ($null -ne $rule.$field -and ($rule.$field -isnot [string] -or $rule.$field -ne $tenantId)) {
                throw 'Unexpected Defender custom detection rule tenant.'
            }
        }
        $queryText = $rule.HuntingQuery
        if ($queryText -is [pscustomobject]) {
            $queryText = $queryText.QueryText
        }
        if ($null -eq $rule -or $null -ne $rule.Error -or
            ($null -ne $rule.PSObject.Properties['Success'] -and ($rule.Success -isnot [bool] -or -not $rule.Success)) -or
            ($rule.Id -isnot [long] -and $rule.Id -isnot [int] -and $rule.Id -isnot [string]) -or
            [string]$rule.Id -cne $RuleId -or
            $queryText -isnot [string] -or [string]::IsNullOrWhiteSpace($queryText)) {
            throw 'Unexpected Defender custom detection rule detail.'
        }
        $rule
    }
}
