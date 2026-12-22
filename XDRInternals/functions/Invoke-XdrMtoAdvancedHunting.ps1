function Invoke-XdrMtoAdvancedHunting {
    <#
    .SYNOPSIS
        Executes an Advanced Hunting query across multiple tenants in MTO (Multi-Tenant Organization).

    .DESCRIPTION
        Runs a KQL (Kusto Query Language) Advanced Hunting query across one or more tenants
        in the Microsoft Defender XDR multi-tenant view. Supports querying across tenants
        with configurable time ranges and optional workspace selection.

    .PARAMETER QueryText
        The KQL query to execute. This is a required parameter.

    .PARAMETER TenantIds
        Array of accessible tenant IDs (GUIDs) to query. If omitted, queries only the
        active connection's tenant or the sole selected tenant in the MTO picker.
        Use only one of -TenantIds, -TenantGroup, and -AllTenants.

    .PARAMETER TenantGroup
        Name of a Defender multitenant management tenant group. Queries only the
        group's members listed as accessible in the tenant picker.

    .PARAMETER AllTenants
        Queries every accessible tenant in the tenant picker. Alias: All.

    .PARAMETER DaysAgo
        Number of days to look back from now for the query time range. Default is 7 days.
        Cannot be used with -StartTime or -MinutesAgo parameters.

    .PARAMETER MinutesAgo
        Number of minutes to look back from now for the query time range.
        Cannot be used with -StartTime or -DaysAgo parameters.

    .PARAMETER StartTime
        Custom start time for the query (DateTime object or string in ISO 8601 format).
        Cannot be used with -DaysAgo or -MinutesAgo parameters.

    .PARAMETER EndTime
        End time for the query (DateTime object or string in ISO 8601 format).
        Default is the current time.

    .PARAMETER MaxRecordCount
        Maximum number of records to return. If not specified, the API default is used.

    .PARAMETER SelectedWorkspaces
        Hashtable mapping target tenant IDs to arrays of workspace IDs for querying specific workspaces.
        Example: @{ "tenantId1" = @("workspaceId1", "workspaceId2"); "tenantId2" = @("workspaceId3") }

    .EXAMPLE
        Invoke-XdrMtoAdvancedHunting -QueryText "DeviceEvents | limit 10"
        Executes a simple query across the current tenant for the last 7 days.

    .EXAMPLE
        Invoke-XdrMtoAdvancedHunting -QueryText "DeviceEvents | limit 10" -DaysAgo 30
        Executes a query across the current tenant for the last 30 days.

    .EXAMPLE
        Invoke-XdrMtoAdvancedHunting -QueryText "DeviceEvents | limit 10" -MinutesAgo 60
        Executes a query for the last 60 minutes.

    .EXAMPLE
        $tenants = @("e3686c4f-af27-4f22-b9de-062f05b93aac", "48315f62-774c-49c9-884b-34a8931b2b1f")
        Invoke-XdrMtoAdvancedHunting -QueryText "DeviceInfo | take 5" -TenantIds $tenants
        Executes a query across multiple specified tenants.

    .EXAMPLE
        Invoke-XdrMtoAdvancedHunting -QueryText "DeviceInfo | take 5" -TenantGroup 'Lab tenants'
        Queries accessible members of the named Defender tenant group.

    .EXAMPLE
        Invoke-XdrMtoAdvancedHunting -QueryText "DeviceInfo | take 5" -AllTenants
        Queries every accessible tenant in the tenant picker.

    .EXAMPLE
        $query = @"
        DeviceProcessEvents
        | where Timestamp > ago(1h)
        | where FileName =~ "powershell.exe"
        | take 100
        "@
        Invoke-XdrMtoAdvancedHunting -QueryText $query -DaysAgo 1 -Verbose
        Executes a multi-line query with verbose output showing per-tenant latency.

    .EXAMPLE
        $workspaces = @{
            "e3686c4f-af27-4f22-b9de-062f05b93aac" = @("008e3d12-e648-46e1-83ec-f631d94bf434")
        }
        Invoke-XdrMtoAdvancedHunting -QueryText "DeviceEvents | limit 10" -TenantIds @($workspaces.Keys) -SelectedWorkspaces $workspaces
        Executes a query with specific workspace selection.

    .OUTPUTS
        PSCustomObject
        Returns one object per result row using the columns in the response schema.

    .NOTES
        This cmdlet requires an active MTO session established via Connect-Xdr.
        Partial responses return available rows and warn for each failed or
        unreported tenant. The cmdlet reports an error if all requested tenants
        fail, or if the service returns no rows and confirms no successful tenant.
        Verbose output includes per-tenant latency information.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'PSUseLiteralInitializerForHashtable')]
    [CmdletBinding(DefaultParameterSetName = 'DaysAgo')]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory = $true)]
        [string]$QueryText,

        [Alias("TenantId")]
        [Parameter(ValueFromPipelineByPropertyName)]
        [ValidateNotNullOrEmpty()]
        [ValidatePattern('^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\z')]
        [string[]]$TenantIds,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [ValidatePattern('\S')]
        [string]$TenantGroup,

        [Alias('All')]
        [Parameter()]
        [switch]$AllTenants,

        [Parameter(ParameterSetName = 'DaysAgo')]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$DaysAgo = 7,

        [Parameter(ParameterSetName = 'MinutesAgo')]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$MinutesAgo,

        [Parameter(ParameterSetName = 'CustomTime')]
        [datetime]$StartTime,

        [Parameter()]
        [datetime]$EndTime = (Get-Date),

        [Parameter()]
        [int]$MaxRecordCount,

        [Parameter()]
        [hashtable]$SelectedWorkspaces
    )

    begin {
        $portalBaseUrl = Get-XdrPortalBaseUrl
        $portalOrigin = $null
        if (-not [uri]::TryCreate($portalBaseUrl, [UriKind]::Absolute, [ref]$portalOrigin) -or
            $portalOrigin.Scheme -ne 'https' -or $portalOrigin.Host -ne 'security.microsoft.com' -or
            -not $portalOrigin.IsDefaultPort -or $portalOrigin.UserInfo -or
            $portalOrigin.PathAndQuery -ne '/' -or $portalOrigin.Fragment) {
            throw 'MTO Advanced Hunting is supported only on the commercial Defender portal.'
        }
        $mtoBaseUrl = 'https://mto.security.microsoft.com'
        Update-XdrConnectionSettings
    }

    process {
        if ((Get-XdrPortalBaseUrl) -cne $portalBaseUrl) {
            throw 'The Defender portal origin changed. Start a new MTO Advanced Hunting invocation.'
        }
        $hasTenantIds = $PSBoundParameters.ContainsKey('TenantIds')
        if (($hasTenantIds -and ($TenantGroup -or $AllTenants)) -or ($TenantGroup -and $AllTenants)) {
            throw 'Specify only one of -TenantIds, -TenantGroup, and -AllTenants.'
        }

        $tenants = @(Get-XdrMtoTenantList -ErrorAction Stop)
        $accessibleTenantIds = @($tenants | Where-Object {
            $_.lostAccess -eq $false -and $_.tenantId -is [string] -and
                $_.tenantId -match '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\z'
        } | ForEach-Object { $_.tenantId.ToLowerInvariant() } | Select-Object -Unique)

        if ($AllTenants) {
            if (-not $accessibleTenantIds.Count) {
                throw 'The MTO tenant picker returned no accessible tenants.'
            }
            $targetTenantIds = $accessibleTenantIds
        } elseif ($TenantGroup) {
            $tenantGroupUri = "$mtoBaseUrl/apiproxy/mtoapi/tenantGroups"
            $groupHeaders = $script:headers.Clone()
            $groupHeaders['mtoproxyurl'] = 'MTO'
            $groups = Invoke-XdrPortalRequest -Uri $tenantGroupUri -Method Get -ContentType 'application/json' `
                -WebSession $script:session -Headers $groupHeaders -ErrorAction Stop
            $matchingGroups = @($groups | Where-Object {
                $_.name -is [string] -and [string]::Equals($_.name, $TenantGroup, [StringComparison]::OrdinalIgnoreCase)
            })
            if ($matchingGroups.Count -ne 1) {
                throw "Expected exactly one MTO tenant group named '$TenantGroup'. Found $($matchingGroups.Count)."
            }
            $memberIds = @($matchingGroups[0].exposedTargetTenantsInfo | Where-Object { $_.tenantId -is [string] } |
                ForEach-Object { $_.tenantId })
            $targetTenantIds = @($accessibleTenantIds | Where-Object { $_ -in $memberIds })
            if (-not $targetTenantIds.Count) {
                throw "MTO tenant group '$TenantGroup' has no accessible tenants in the picker."
            }
        } elseif ($hasTenantIds) {
            $targetTenantIds = @($TenantIds | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
        } else {
            $currentTenantId = $script:headers['x-tid']
            if (-not $currentTenantId) {
                $currentTenantId = (Get-XdrCache -CacheKey 'XdrTenantId' -ErrorAction SilentlyContinue).Value
            }
            if (-not $currentTenantId) {
                $selectedTenants = @($tenants | Where-Object { $_.selected -eq $true })
                if ($selectedTenants.Count -eq 1) {
                    $currentTenantId = $selectedTenants[0].tenantId
                }
            }
            if (-not $currentTenantId) {
                throw 'No selected tenant could be determined. Specify -TenantIds explicitly or reconnect to the intended tenant.'
            }
            $targetTenantIds = @($currentTenantId)
        }

        foreach ($targetTenantId in $targetTenantIds) {
            if ($targetTenantId -notin $accessibleTenantIds) {
                throw "Tenant '$targetTenantId' is not listed as accessible in the MTO tenant picker."
            }
        }

        foreach ($workspaceTenantId in $SelectedWorkspaces.psbase.Keys) {
            if ($workspaceTenantId -notin $targetTenantIds) {
                throw "A workspace selection targets tenant '$workspaceTenantId', which is outside the selected query scope."
            }
        }

        Write-Verbose "Querying MTO tenant IDs: $($targetTenantIds -join ', ')"

        # Calculate StartTime based on parameter set
        switch ($PSCmdlet.ParameterSetName) {
            'DaysAgo' {
                $calculatedStartTime = $EndTime.AddDays(-$DaysAgo)
                Write-Verbose "Time range: Last $DaysAgo days"
            }
            'MinutesAgo' {
                $calculatedStartTime = $EndTime.AddMinutes(-$MinutesAgo)
                Write-Verbose "Time range: Last $MinutesAgo minutes"
            }
            'CustomTime' {
                $calculatedStartTime = $StartTime
                Write-Verbose "Time range: Custom from $StartTime to $EndTime"
            }
        }

        # Convert times to ISO 8601 format
        $startTimeString = $calculatedStartTime.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
        $endTimeString = $EndTime.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")

        Write-Verbose "Start time: $startTimeString"
        Write-Verbose "End time: $endTimeString"

        # Build the request body
        $body = [hashtable]::new();
        $body.Add("QueryText" , $QueryText)
        $body.Add("EncodedQueryText" , $QueryText)
        $body.Add("StartTime"        , $startTimeString)
        $body.Add("EndTime"          , $endTimeString)
        $body.Add("MaxRecordCount"   , $null)
        $body.Add("TenantIds"        , $targetTenantIds)
        $body.Add("tenantIds"        , $targetTenantIds)

        Write-Debug "Request Body: $($body | ConvertTo-Json -Depth 10 -Compress)"

        # Add optional parameters
        if ($PSBoundParameters.ContainsKey('MaxRecordCount')) {
            $body.MaxRecordCount = $MaxRecordCount
        }

        if ($SelectedWorkspaces) {
            $body.selectedWorkspaces = $SelectedWorkspaces
        }

        $bodyJson = $body | ConvertTo-Json -Depth 10 -Compress

        # Create custom MTO context header
        $mtoContextHeader = @{
            targetTenantIds = $targetTenantIds
            stoTimeoutInMs  = 600000
        } | ConvertTo-Json -Compress
        
        # Clone script headers and add the MTO context header
        $customHeaders = $script:headers.Clone()
        $customHeaders["mto-context"] = $mtoContextHeader
        $customHeaders["m-package"] = "hunting"
        $customHeaders["m-componentname"] = "createHuntingUsxMsecHost"

        $Uri = "$mtoBaseUrl/apiproxy/mtoapi/mtp/huntingService/queryExecutor?useFanOut=true"
        
        Write-Verbose "Executing MTO Advanced Hunting query across $($targetTenantIds.Count) tenant(s)"
        
        Write-Debug "Request URI: $Uri"
        Write-Debug "Request Body JSON: $bodyJson"

        try {
            $response = Invoke-XdrPortalRequest -ContentType 'application/json' -Uri $Uri -Method Post -Body $bodyJson `
                -Headers $customHeaders -WebSession $script:session -ErrorAction Stop
        } catch {
            Write-Error "Failed to execute MTO Advanced Hunting query: $_"
            return
        }

        $failedTenantCount = 0
        $successfulTenantCount = 0
        foreach ($targetTenantId in $targetTenantIds) {
            $tenantResponses = if ($response.metadata.responses) {
                $response.metadata.responses.PSObject.Properties[$targetTenantId].Value
            }
            if (-not $tenantResponses) {
                Write-Warning "Tenant $targetTenantId had no outcome reported by MTO Advanced Hunting."
                continue
            }

            $tenantSucceeded = $false
            foreach ($tenantResponse in $tenantResponses) {
                if ($tenantResponse.errorCode -eq 'OK') {
                    $tenantSucceeded = $true
                } else {
                    Write-Warning "Tenant $targetTenantId returned error: $($tenantResponse.errorCode) (Status: $($tenantResponse.status))"
                }
                Write-Verbose "Tenant $targetTenantId - Latency: $($tenantResponse.latencyInMs)ms, Status: $($tenantResponse.status), Retries: $($tenantResponse.retryCount)"
            }

            if ($tenantSucceeded) {
                $successfulTenantCount++
            } else {
                $failedTenantCount++
            }
        }

        if ($failedTenantCount -eq $targetTenantIds.Count) {
            throw "MTO Advanced Hunting failed for all $failedTenantCount requested tenant(s)."
        }

        $rows = $response.result.Results
        if (-not $rows -and -not $successfulTenantCount) {
            throw 'MTO Advanced Hunting did not confirm success for any requested tenant and returned no results.'
        }

        Write-Verbose "Query returned $($rows.Count) result(s)"
        foreach ($row in $rows) {
            $properties = [ordered]@{}
            foreach ($column in $response.result.Schema) {
                $properties[$column.Name] = $row.($column.Name)
            }
            [pscustomobject]$properties
        }
    }

    end {
    }
}
