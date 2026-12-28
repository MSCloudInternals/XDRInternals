function Get-XdrReport {
    <#
    .SYNOPSIS
        Retrieves Microsoft Defender portal report data.

    .DESCRIPTION
        Executes a discovered read operation from Get-XdrReportDefinition using the
        current portal session. Preserves response fields and envelopes, and caches
        requests separately by endpoint, parameters, body, and pagination mode for 30 minutes.
        Only cataloged report endpoints can be called. Some reports require additional licenses.

    .PARAMETER Name
        Exact report operation name from Get-XdrReportDefinition.

    .PARAMETER FromDate
        Beginning of the report time range. Defaults to 30 days before ToDate.

    .PARAMETER ToDate
        End of the report time range. Defaults to the latest half-hour boundary,
        so repeated default requests can reuse the 30-minute cache.

    .PARAMETER LookbackInDays
        Lookback period for reports using a relative date range. Defaults to 30 days.

    .PARAMETER Top
        Page size for report operations exposing a top parameter. Defaults to 200.

    .PARAMETER Parameters
        Overrides for query parameters exposed by the selected report definition.
        Values are URI-encoded. Fixed report identifiers and the tenant cannot be overridden.
        For AttackSurfaceReductionConfiguration.configurationstates, asrRuleIds accepts
        one or more hyphenated, nonzero rule GUIDs as a comma-separated string.
        Spaces around each GUID are trimmed.
        Omit asrRuleIds to retrieve the unfiltered configuration report.
        A syntactically valid but unknown rule GUID can cause Defender to return the full report.
        For WebContentFiltering.TopParentCategories, includeActivityChange accepts a Boolean
        or the strings true and false. Omit it to use the service default.
        For WebContentFiltering.CategoryReports, DomainReports, and MachineList, rbacGroupIds
        accepts a device group ID or a comma-separated string of decimal device group IDs.
        Omit rbacGroupIds or use an empty string for the unfiltered report.

    .PARAMETER Body
        Supplies a report body matching the cataloged read shape and fixed discriminators.

    .PARAMETER All
        Retrieves all OData pages, returning each page with its response envelope intact.

    .PARAMETER Force
        Bypasses the cached response and retrieves fresh report data.

    .PARAMETER OutFile
        Reserved for an existing-file download with a verified read contract.
        The historical on-demand Identity downloads are unavailable through this command.

    .EXAMPLE
        Get-XdrReport -Name 'DeviceHealth.healthStatus'
        Retrieves the device health report for the default time range.

    .EXAMPLE
        Get-XdrReport -Name 'Firewall.firewallInbound.topComputers' -Force
        Retrieves fresh inbound firewall report data.

    .EXAMPLE
        Get-XdrReport -Name 'AttackSurfaceReduction.AsrDetections' -All
        Retrieves all detection pages, preserving their response metadata.

    .OUTPUTS
        Object
        Returns the report API response, or response pages when All is specified.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [string]$Name,

        [Parameter()]
        [datetime]$FromDate,

        [Parameter()]
        # Keep local time for half-hour rounding and the 30-day calendar lookback.
        [datetime]$ToDate = (Get-Date),

        [Parameter()]
        [ValidateRange(1, 3650)]
        [int]$LookbackInDays = 30,

        [Parameter()]
        [ValidateRange(1, 10000)]
        [int]$Top = 200,

        [Parameter()]
        [hashtable]$Parameters = @{},

        [Parameter()]
        [hashtable]$Body,

        [Parameter()]
        [switch]$All,

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [string]$OutFile
    )

    begin {
        $catalog = [System.Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    }

    process {
        if ($catalog.Count -eq 0) {
            foreach ($report in Get-XdrReportCatalog) {
                $catalog.Add($report.Name, $report)
            }
        }
        $definition = $catalog[$Name]
        if (-not $definition) { throw "Unknown report '$Name'. Use Get-XdrReportDefinition to list supported reports." }
        if (-not $PSBoundParameters.ContainsKey('ToDate')) { $ToDate = $ToDate.Date.AddMinutes([math]::Floor($ToDate.TimeOfDay.TotalMinutes / 30) * 30) }
        if (-not $PSBoundParameters.ContainsKey('FromDate')) { $FromDate = $ToDate.AddDays(-30) }
        if ($FromDate -gt $ToDate) { throw 'FromDate must not be later than ToDate.' }
        $adjustable = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Get-XdrReportQueryOverrideKey -Definition $definition), [StringComparer]::OrdinalIgnoreCase)
        $queryOverrides = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($key in $Parameters.psbase.Keys) {
            if ($key -isnot [string] -or -not $definition.Query.ContainsKey($key)) { throw 'Unknown query parameter for the selected report.' }
            if (-not $adjustable.Contains($key) -or $queryOverrides.ContainsKey($key)) { throw 'A fixed or duplicate report query parameter was supplied.' }
            $override = $Parameters[$key]
            if (($override -isnot [string] -and $override -isnot [int] -and $override -isnot [long] -and $override -isnot [bool]) -or
                ([string]$override).Length -gt 2048 -or [string]$override -match '[\p{Cc}]') {
                throw 'Report query overrides must be bounded scalar values.'
            }
            $template = $definition.Query[$key]
            if ($template -cmatch '\A\{(?:FromDate|ToDate|LookbackInDays|Top)\}\z') {
                $typedValue = $override
                if ($template -in @('{LookbackInDays}', '{Top}')) {
                    $typedValue = 0
                    if (-not [int]::TryParse([string]$override, [ref]$typedValue) -or $typedValue -lt 1 -or
                        $typedValue -gt $(if ($template -eq '{Top}') { 10000 } else { 3650 })) { throw 'Invalid report query limit.' }
                } elseif (-not (Test-XdrReportRequestBody -Template $template -Value $typedValue)) {
                    throw 'Invalid report query date.'
                }
            }
            if ($key -eq 'isV2' -and [string]$override -notin @('true', 'false')) { throw 'isV2 must be true or false.' }
            if ($key -eq 'includeActivityChange') {
                if ([string]$override -notin @('true', 'false')) { throw 'includeActivityChange must be true or false.' }
                $override = ([string]$override).ToLowerInvariant()
            }
            if ($key -eq 'rbacGroupIds' -and [string]$override -cnotmatch '\A(?:[0-9]+(?:,[0-9]+)*)?\z') {
                throw 'rbacGroupIds must be empty or contain comma-separated decimal device group IDs.'
            }
            if ($key -eq 'asrRuleIds') {
                $ruleIds = foreach ($entry in ([string]$override).Split(',')) {
                    $ruleId = $entry.Trim()
                    $parsedRuleId = [guid]::Empty
                    if (-not [guid]::TryParseExact($ruleId, 'D', [ref]$parsedRuleId) -or $parsedRuleId -eq [guid]::Empty -or
                        -not [string]::Equals($ruleId, $parsedRuleId.ToString('D'), [StringComparison]::OrdinalIgnoreCase)) {
                        throw 'asrRuleIds must be a comma-separated string of hyphenated, nonzero rule GUIDs.'
                    }
                    $ruleId
                }
                $override = $ruleIds -join ','
            }
            $queryOverrides.Add($key, $override)
        }
        foreach ($key in $definition.RequiredParameters) {
            if (-not $queryOverrides.ContainsKey($key) -or [string]::IsNullOrWhiteSpace([string]$queryOverrides[$key])) { throw "Query parameter '$key' is required for report '$Name'." }
        }
        if ($definition.Binary) { throw 'OutFile is unavailable for on-demand report generation. An existing-file download contract is required.' }
        if ($PSBoundParameters.ContainsKey('OutFile')) { throw 'OutFile applies only to verified existing-file report downloads.' }
        if ($PSBoundParameters.ContainsKey('Body') -and ($definition.Method -ne 'Post' -or
            $null -eq $definition.Body -or -not (Test-XdrReportRequestBody -Template $definition.Body -Value $Body))) {
            throw 'Body must match the selected read operation and preserve fixed report fields.'
        }
        Update-XdrConnectionSettings
        $tokens = @{
            '{FromDate}' = $FromDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [System.Globalization.CultureInfo]::InvariantCulture)
            '{ToDate}' = $ToDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [System.Globalization.CultureInfo]::InvariantCulture)
            '{LookbackInDays}' = [string]$LookbackInDays
            '{Top}' = [string]$Top
            '{TenantId}' = [string]$script:headers['x-tid']
        }
        if ($definition.Query.Values -contains '{TenantId}') {
            $boundTenant = [guid]::Empty
            if (-not [guid]::TryParseExact($tokens['{TenantId}'], 'D', [ref]$boundTenant) -or $boundTenant -eq [guid]::Empty) {
                throw 'The active report session does not identify a tenant.'
            }
        }
        $path = $definition.Path
        foreach ($token in $tokens.Keys) { $path = $path.Replace($token, $tokens[$token]) }
        $queryParts = foreach ($key in ($definition.Query.Keys | Sort-Object)) {
            if (-not $queryOverrides.ContainsKey($key) -and $null -eq $definition.Query[$key]) { continue }
            $value = [string]$definition.Query[$key]
            if ($queryOverrides.ContainsKey($key)) { $value = [string]$queryOverrides[$key] }
            else { foreach ($token in $tokens.Keys) { $value = $value.Replace($token, $tokens[$token]) } }
            [uri]::EscapeDataString($key) + '=' + [uri]::EscapeDataString($value)
        }
        $Uri = "$(Get-XdrPortalBaseUrl)$path"
        if ($queryParts) { $Uri += '?' + ($queryParts -join '&') }
        $request = @{ Uri = $Uri; Method = $definition.Method; All = $All; Force = $Force }
        $requestBody = if ($PSBoundParameters.ContainsKey('Body')) { $Body } else { $definition.Body }
        if ($null -ne $requestBody) {
            $json = $requestBody | ConvertTo-Json -Depth 30 -Compress
            if (-not $PSBoundParameters.ContainsKey('Body')) {
                $json = $json.Replace('"{Top}"', [string]$Top)
                foreach ($token in $tokens.Keys) { $json = $json.Replace($token, $tokens[$token]) }
            }
            $request.Body = $json
        }
        Invoke-XdrReportRequest @request
    }
}