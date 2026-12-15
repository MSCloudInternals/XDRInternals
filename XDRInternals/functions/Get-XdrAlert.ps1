function Get-XdrAlert {
    <#
    .SYNOPSIS
        Retrieves alerts from Microsoft Defender XDR.

    .DESCRIPTION
        Gets alerts from Microsoft Defender XDR with support for filtering by time range and pagination.
        Alerts can be retrieved with automatic pagination using the -All parameter or with manual page control.
        Both modes now default to 30 days. Specify -DaysAgo 7 to retain the previous seven-day range.

    .PARAMETER DaysAgo
        Number of days to look back for alerts. Default is 30 days.

    .PARAMETER Order
        Sort order for results. Valid values are "desc" (descending, newest first) or "asc" (ascending, oldest first).
        Default is "desc".

    .PARAMETER PageNumber
        Specific page number to retrieve. Cannot be used with -All parameter.
        Default is 1.

    .PARAMETER PageSize
        Number of alerts to retrieve per page. Default is 60.
        Maximum value depends on API limits.

    .PARAMETER Severity
        Filter alerts by severity. Valid values are "Informational", "Low", "Medium", "High".
        Multiple values can be specified as an array.

    .PARAMETER Status
        Filter alerts by status. Valid values are "New", "InProgress", "Resolved".
        Multiple values can be specified as an array. When omitted, no status filter is sent.

    .PARAMETER All
        Automatically retrieves all pages of alerts for the specified time range.
        Cannot be used with -PageNumber parameter. Automatic results are returned only after paging
        completes. If the service advertises further pages without showing a new alert ID on 16
        consecutive pages, the cmdlet reports an error and returns no alerts.

    .EXAMPLE
        Get-XdrAlert
        Retrieves the first page of alerts from the last 30 days, sorted by newest first.

    .EXAMPLE
        Get-XdrAlert -DaysAgo 7
        Retrieves the first page of alerts using the previous seven-day range.

    .EXAMPLE
        Get-XdrAlert -Order asc
        Retrieves alerts sorted by oldest first.

    .EXAMPLE
        Get-XdrAlert -PageNumber 2 -PageSize 100
        Retrieves the second page with 100 alerts per page.

    .EXAMPLE
        Get-XdrAlert -All
        Automatically retrieves all alerts from the last 30 days across all pages.

    .EXAMPLE
        Get-XdrAlert -DaysAgo 14 -All
        Retrieves all alerts from the last 14 days with automatic pagination.

    .EXAMPLE
        Get-XdrAlert -Severity High, Medium
        Retrieves only high and medium severity alerts from the last 30 days.

    .EXAMPLE
        Get-XdrAlert -Status New, InProgress
        Retrieves only new and in-progress alerts.

    .EXAMPLE
        Get-XdrAlert -Severity High -Status New -DaysAgo 30
        Retrieves high severity new alerts from the last 30 days.

    .EXAMPLE
        Get-XdrAlert | Where-Object { $_.severity -eq "High" }
        Retrieves alerts and filters for high severity only.

    .OUTPUTS
        Object[]
        Returns an array of alert objects containing:
        - alertId: Unique identifier for the alert
        - alertDisplayName: Display name of the alert
        - providerName: Source provider (e.g., Microsoft Sentinel, Microsoft Defender)
        - status: Alert status (New, InProgress, Resolved)
        - severity: Alert severity (Informational, Low, Medium, High)
        - classification: Alert classification if set
        - determination: Alert determination if set
        - assignedTo: User assigned to the alert
        - incidentId: Associated incident ID
        - startTimeUtc: Alert start time
        - endTimeUtc: Alert end time
        - timeGenerated: Alert generation time
        - impactedEntities: List of impacted entities
        - mitreAttackCategory: MITRE ATT&CK category
        - mitreAttackTechnique: MITRE ATT&CK technique IDs
        And many other properties depending on the alert type.
    #>
    [OutputType([object[]])]
    [CmdletBinding(DefaultParameterSetName = 'Paged')]
    param (
        [Parameter()]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$DaysAgo = 30,

        [Parameter()]
        [ValidateSet('desc', 'asc')]
        [string]$Order = 'desc',

        [Parameter(ParameterSetName = 'Paged')]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$PageNumber = 1,

        [Parameter()]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$PageSize = 60,

        [Parameter()]
        [ValidateSet('Informational', 'Low', 'Medium', 'High')]
        [string[]]$Severity,

        [Parameter()]
        [ValidateSet('New', 'InProgress', 'Resolved')]
        [string[]]$Status,

        [Parameter(ParameterSetName = 'All')]
        [switch]$All
    )

    begin {
        Update-XdrConnectionSettings
        $Uri = "https://security.microsoft.com/apiproxy/mtp/alertsApiService/alerts"
    }

    process {
        $automatic = $PSCmdlet.ParameterSetName -eq 'All' -and $All
        $body = @{
            sortByField                = 'LastEventTime'
            order                      = $Order
            daysAgo                    = [string]$DaysAgo
            shouldReturnAlertsLinkedBy = $false
            pageNumber                 = $PageNumber
            pageSize                   = $PageSize
        }

        if ($Severity) { $body.severity = $Severity }
        if ($Status) { $body.status = $Status }

        if ($automatic) {
            $allAlerts = [System.Collections.Generic.List[object]]::new()
            $seenAlertIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            $consecutivePagesWithoutProgress = 0
            $maxPagesWithoutProgress = 16
        }

        do {
            Write-Verbose "Retrieving alert page $($body.pageNumber) (PageSize: $PageSize)"
            $bodyJson = ConvertTo-Json -InputObject $body

            try {
                $result = Invoke-RestMethod -Uri $Uri -Method Post -ContentType "application/json" -Body $bodyJson -WebSession $script:session -Headers $script:headers
                if ($result -is [array] -or $result -isnot [pscustomobject] -or $result.entities -isnot [array] -or $result.entities.Count -gt $PageSize) {
                    throw 'Invalid alert page. Expected a bounded entities array.'
                }
                $pageErrors = $result.errors
                if (($result.success -is [bool] -and -not $result.success) -or $null -ne $result.error -or
                    ($null -ne $pageErrors -and ($pageErrors -isnot [array] -or $pageErrors.Length -gt 0))) {
                    throw 'The service returned an error envelope for the alert page.'
                }
                # Check members before PowerShell can treat a singleton falsey row as empty.
                foreach ($entity in $result.entities) {
                    if ($entity -is [array] -or $entity -isnot [pscustomobject]) { throw 'Invalid alert page member.' }
                }

                $count = $result.entities.Count
                Write-Verbose "Retrieved $count of $($result.totalEntities) total alert(s)"
                if (-not $automatic) { return $result.entities }

                $allAlerts.AddRange($result.entities)
                $marker = $result.nextPageParameters
                $hasContinuation = $null -ne $marker -and ($marker -isnot [string] -or -not [string]::IsNullOrWhiteSpace($marker))
                if (-not $hasContinuation -and $count -lt $PageSize) { break }

                # The response marker only indicates that another numeric page may exist.
                $pageHasNewId = $false
                foreach ($entity in $result.entities) {
                    $id = $entity.alertId
                    if ($id -is [string] -and -not [string]::IsNullOrWhiteSpace($id) -and $seenAlertIds.Add($id)) {
                        $pageHasNewId = $true
                    }
                }
                if ($pageHasNewId) { $consecutivePagesWithoutProgress = 0 }
                else { $consecutivePagesWithoutProgress++ }

                if ($consecutivePagesWithoutProgress -ge $maxPagesWithoutProgress) {
                    throw "Alert pagination stopped after $maxPagesWithoutProgress consecutive pages without a new alert ID."
                }
                if ($body.pageNumber -eq [int]::MaxValue) {
                    throw 'Alert pagination cannot advance beyond the maximum page number.'
                }
                $body.pageNumber++
            } catch {
                Write-Error -Exception $_.Exception -Message "Failed to retrieve alerts on page $($body.pageNumber) : $($_.Exception.Message)"
                return
            }
        } while ($true)

        Write-Verbose "Total alerts retrieved: $($allAlerts.Count)"
        return $allAlerts.ToArray()
    }
}
