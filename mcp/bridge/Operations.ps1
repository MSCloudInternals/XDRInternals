function Get-RemoteHost {
    param($Value)
    if ([string]::IsNullOrEmpty($Value)) { return $null }
    if ($Value -isnot [string]) { throw 'invalid_response' }
    $url = if ($Value -cmatch '^[A-Za-z][A-Za-z0-9+.-]*://') { $Value } else { "https://$Value" }
    $parsed = $null
    if ([uri]::TryCreate($url, [UriKind]::Absolute, [ref]$parsed) -and
        $parsed.HostNameType -in @('Dns', 'IPv4', 'IPv6')) { return Limit-Text $parsed.IdnHost }
    return $null
}

function Limit-Text {
    param($Value)

    if ($null -eq $Value) { return $null }
    if ($Value -isnot [string]) { throw 'invalid_response' }
    if ($Value.Length -gt 500) { return $Value.Substring(0, 500) }
    return $Value
}

function Limit-Integer {
    param($Value)

    $number = 0
    if ($Value -isnot [string] -and $Value -isnot [int] -and $Value -isnot [long]) { return $null }
    if ([int]::TryParse([string]$Value, [ref]$number)) { return $number }
    return $null
}

function Limit-Status {
    param($Value)

    if ($Value -is [int] -or $Value -is [long]) { return Limit-Integer $Value }
    return Limit-Text $Value
}

function Limit-Date {
    param($Value)

    if ($null -eq $Value) { return $null }
    if ($Value -is [DateTime]) { return $Value.ToUniversalTime().ToString('o', [cultureinfo]::InvariantCulture) }
    if ($Value -isnot [string]) { throw 'invalid_response' }
    $date = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse($Value, [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$date)) {
        return $null
    }
    return $date.ToUniversalTime().ToString('o', [cultureinfo]::InvariantCulture)
}

function Invoke-BoundedPortalHunt {
    param([string]$Query, [int]$PageSize, [int]$Minutes = 1440)

    $end = [DateTime]::UtcNow
    try {
        $result = Invoke-XdrAdvancedHunting -Query $Query -StartTime $end.AddMinutes(-$Minutes) -EndTime $end `
            -MaxRecordCount $PageSize -TimeoutSeconds 60 -Raw -ErrorAction Stop
    } catch {
        if (($_.FullyQualifiedErrorId -split ',', 2)[0] -eq 'XdrInvalidAdvancedHuntingResponse') { throw 'invalid_response' }
        throw (Get-UpstreamErrorCode $_)
    }
    if ($result -isnot [pscustomobject] -or $result.Results -isnot [array] -or $result.Results.Count -gt $PageSize) { throw 'invalid_response' }
    return , @($result.Results)
}

function Limit-Count {
    param($Value)
    if (($Value -isnot [int] -and $Value -isnot [long]) -or $Value -lt 0) { throw 'invalid_response' }
    return $Value
}

function Limit-RuleId {
    param($Value)
    if ($Value -isnot [int] -and $Value -isnot [long] -and $Value -isnot [string]) { throw 'invalid_response' }
    if ([string]$Value -notmatch '\A(?:[0-9]{1,20}|[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12})\z') { throw 'invalid_response' }
    return [string]$Value
}

function Limit-Flag {
    param($Value)
    if ($null -ne $Value -and $Value -isnot [bool]) { throw 'invalid_response' }
    return $Value
}

function Limit-Score {
    param($Value)
    if ($null -ne $Value -and $Value -isnot [double] -and $Value -isnot [long] -and $Value -isnot [int]) { throw 'invalid_response' }
    return $Value
}

function Confirm-Page {
    param([array]$Items, [int]$PageSize)
    if ($Items.Count -gt $PageSize) { throw 'invalid_response' }
    foreach ($item in $Items) {
        if ($item.PSObject.BaseObject -isnot [System.Management.Automation.PSCustomObject]) { throw 'invalid_response' }
        $item
    }
}

function Get-VerifiedDevice {
    param([string]$DeviceId)
    try { $item = Get-XdrEndpointDevice -DeviceId $DeviceId -ErrorAction Stop } catch { throw (Get-UpstreamErrorCode $_) }
    if ($null -eq $item) { throw 'not_found' }
    if ($item -is [array] -or $item.MachineId -isnot [string] -or $item.MachineId -ne $DeviceId) { throw 'invalid_response' }
    return $item
}

function Invoke-PortalRead {
    param([string]$Operation, [hashtable]$Parameters, $ParsedIp)

    $data = switch ($Operation) {
        'list_incident_evidence' {
            try { $items = @(Get-XdrIncidentEvidence -IncidentId $Parameters.incidentId -PageIndex $Parameters.page -PageSize $Parameters.pageSize -ErrorAction Stop) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    if ($null -ne $_.IncidentId -and (Limit-Integer $_.IncidentId) -ne $Parameters.incidentId) { throw 'invalid_response' }
                    @{ type = Limit-Text $_.EntityData.Type; firstSeen = Limit-Date $_.firstSeen; verdictStatus = Limit-Text $_.verdictStatus; remediation = Limit-Text $_.remediation }
                })
            break
        }
        'count_incident_evidence' {
            try { $items = @(Get-XdrIncidentEvidence -IncidentId $Parameters.incidentId -CountOnly -ErrorAction Stop | Select-Object -First $Parameters.pageSize) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    if ($null -ne $_.IncidentId -and (Limit-Integer $_.IncidentId) -ne $Parameters.incidentId) { throw 'invalid_response' }
                    @{ type = Limit-Text $_.type; count = Limit-Count $_.count }
                })
            break
        }
        'list_incident_audit_history' {
            try { $items = @(Get-XdrIncidentAuditHistory -IncidentId $Parameters.incidentId -PageIndex $Parameters.page -PageSize $Parameters.pageSize -ErrorAction Stop) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    if ($null -ne $_.IncidentId -and (Limit-Integer $_.IncidentId) -ne $Parameters.incidentId) { throw 'invalid_response' }
                    @{ auditId = Limit-Count $_.auditId; type = Limit-Text $_.type; entityType = Limit-Text $_.entityType; timestamp = Limit-Date $_.timestamp }
                })
            break
        }
        'list_unified_rbac_role_definitions' {
            try { $items = @(Get-XdrConfigurationUnifiedRBACRoleDefinition -ErrorAction Stop | Select-Object -First $Parameters.pageSize) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    @{ id = Limit-Text $_.id; displayName = Limit-Text $_.displayName; isEnabled = Limit-Flag $_.isEnabled; lastUpdated = Limit-Date $_.lastUpdated }
                })
            break
        }
        'list_unified_rbac_role_assignments' {
            try { $items = @(Get-XdrConfigurationUnifiedRBACRoleAssignment -RoleDefinitionId $Parameters.roleDefinitionId -ErrorAction Stop | Select-Object -First $Parameters.pageSize) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    if ($null -ne $_.roleDefinitionId -and $_.roleDefinitionId -ne $Parameters.roleDefinitionId) { throw 'invalid_response' }
                    @{ id = Limit-Text $_.id; displayName = Limit-Text $_.displayName; roleDefinitionId = Limit-Text $_.roleDefinitionId }
                })
            break
        }
        'list_unified_rbac_permissions' {
            try { $items = @(Get-XdrConfigurationUnifiedRBACPermission -ErrorAction Stop | Select-Object -First $Parameters.pageSize) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    @{ id = Limit-Text $_.id; permission = Limit-Text $_.permission; isReadOnly = Limit-Flag $_.isReadOnly }
                })
            break
        }
        'list_endpoint_indicators' {
            try { $items = @(Get-XdrEndpointIndicator -MaxPages 10 -ErrorAction Stop | Select-Object -First $Parameters.pageSize) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    @{ indicatorId = Limit-Count $_.indicatorId; indicatorType = Limit-Status $_.indicatorType; indicatorValue = Limit-Text $_.indicatorValue; action = Limit-Status $_.action; isEnabled = Limit-Flag $_.isEnabled }
                })
            break
        }
        'count_endpoint_indicators' {
            try { $items = @(Get-XdrEndpointIndicator -CountOnly -ErrorAction Stop) } catch { throw (Get-UpstreamErrorCode $_) }
            if ($items.Count -ne 1) { throw 'invalid_response' }
            $item = $items[0]
            @{ total = Limit-Count $item.total; limit = Limit-Count $item.limit }
            break
        }
        'list_incident_notifications' {
            try { $items = @(Get-XdrConfigurationIncidentNotification -ErrorAction Stop | Select-Object -First $Parameters.pageSize) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    @{ name = Limit-Text $_.name; alertSeverities = Limit-Status $_.alertSeverities; sendOncePerIncident = Limit-Flag $_.sendOncePerIncident; lastUpdateTime = Limit-Date $_.lastUpdateTime }
                })
            break
        }
        'list_identity_sensors' {
            try { $items = @(Get-XdrIdentitySensor -ErrorAction Stop | Select-Object -First $Parameters.pageSize) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    @{ id = Limit-Text $_.id; name = Limit-Text $_.name; sensorHealthStatus = Limit-Text $_.sensorHealthStatus; serviceStatus = Limit-Text $_.serviceStatus; openHealthIssuesCount = Limit-Count $_.openHealthIssuesCount }
                })
            break
        }
        'list_identity_workspace_health_alerts' {
            try { $items = @(Get-XdrIdentityWorkspaceHealthAlert -ErrorAction Stop | Select-Object -First $Parameters.pageSize) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    @{ id = Limit-Text $_.id; type = Limit-Text $_.type; severity = Limit-Text $_.severity; status = Limit-Text $_.status; startTime = Limit-Date $_.startTime }
                })
            break
        }
        'list_endpoint_security_policies' {
            try { $items = @(Get-XdrEndpointSecurityPolicy -Platform $Parameters.platform -ErrorAction Stop | Select-Object -First $Parameters.pageSize) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    @{ id = Limit-Text $_.id; name = Limit-Text $_.name; platform = Limit-Text $_.platform; category = Limit-Text $_.category; isAssigned = Limit-Flag $_.isAssigned }
                })
            break
        }
        'list_endpoint_device_security_policies' {
            $device = Get-VerifiedDevice $Parameters.deviceId
            $context = @{}
            if ($device.AadDeviceId) {
                if ($device.AadDeviceId -isnot [string] -or $device.AadDeviceId -cnotmatch '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z') {
                    throw 'invalid_response'
                }
                $context.AadDeviceId = $device.AadDeviceId
            }
            if ($null -ne $device.IsManagedByMdatp) { $context.IsManagedByMde = Limit-Flag $device.IsManagedByMdatp }
            try {
                $items = @(Get-XdrEndpointDeviceSecurityPolicy -DeviceId $Parameters.deviceId @context -Page $Parameters.page -PageSize $Parameters.pageSize -ErrorAction Stop)
            } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    @{ policyId = Limit-Status $_.policyId; policyName = Limit-Text $_.policyName; status = Limit-Status $_.status }
                })
            break
        }
        'list_exposure_management_initiatives' {
            try { $items = @(Get-XdrExposureManagementInitiative -ErrorAction Stop | Select-Object -First $Parameters.pageSize) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    @{ id = Limit-Text $_.id; name = Limit-Text $_.name; latestScore = Limit-Score $_.latestScore; targetValue = Limit-Score $_.targetValue }
                })
            break
        }
        'list_exposure_management_metrics' {
            try { $items = @(Get-XdrExposureManagementMetric -FullData:$false -ErrorAction Stop | Select-Object -First $Parameters.pageSize) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    @{ id = Limit-Text $_.id; name = Limit-Text $_.name; latestScore = Limit-Score $_.latestScore; latestValue = Limit-Score $_.latestValue }
                })
            break
        }
        'list_custom_detection_rules' {
            try { $items = @(Get-XdrAdvancedHuntingUnifiedDetectionRules -ErrorAction Stop | Select-Object -First $Parameters.pageSize) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    @{ id = Limit-RuleId $_.Id; isEnabled = Limit-Flag $_.IsEnabled }
                })
            break
        }
        'list_alert_tuning_rules' {
            try { $items = @(Get-XdrConfigurationAlertTuning -ErrorAction Stop | Select-Object -First $Parameters.pageSize) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    @{ id = Limit-RuleId $_.Id; isEnabled = Limit-Flag $_.IsEnabled; isSilent = Limit-Flag $_.IsSilent }
                })
            break
        }
        'list_xspm_connectors' {
            try { $items = @(Get-XdrXspmConnector -ErrorAction Stop | Select-Object -First $Parameters.pageSize) } catch { throw (Get-UpstreamErrorCode $_) }
            , @(Confirm-Page $items $Parameters.pageSize | ForEach-Object {
                    @{ id = Limit-Text $_.id; displayName = Limit-Text $_.displayName; kind = Limit-Text $_.kind; instancesCount = Limit-Count $_.instancesCount }
                })
            break
        }
        'list_incidents' {
            try {
                $items = @(Get-XdrIncident -LookBackInDays $parameters.days -PageIndex $parameters.page -PageSize $parameters.pageSize -SortByField TopRisk -SortOrder Descending -ErrorAction Stop)
            } catch { throw (Get-UpstreamErrorCode $_) }
            if ($items.Count -gt $parameters.pageSize) { throw 'invalid_response' }
            , @($items | ForEach-Object {
                    if ($_ -isnot [pscustomobject]) { throw 'invalid_response' }
                    if ((Limit-Integer $_.IncidentId) -le 0) { throw 'invalid_response' }
                    @{ incidentId = Limit-Integer $_.IncidentId; title = Limit-Text $_.Title; severity = Limit-Text $_.SeverityName; status = Limit-Status $_.Status; lastUpdated = Limit-Date $_.LastUpdateTime; alertCount = Limit-Integer $_.AlertCount }
                })
            break
        }
        'get_incident' {
            try { $item = Get-XdrIncident -IncidentId $parameters.incidentId -ErrorAction Stop } catch { throw (Get-UpstreamErrorCode $_) }
            if ($null -eq $item) { throw 'not_found' }
            if ($item -is [array] -or (Limit-Integer $item.IncidentId) -ne $parameters.incidentId) { throw 'invalid_response' }
            @{ incidentId = Limit-Integer $item.IncidentId; title = Limit-Text $item.Title; severity = Limit-Text $item.SeverityName; status = Limit-Status $item.Status; created = Limit-Date $item.CreatedTime; lastUpdated = Limit-Date $item.LastUpdateTime; alertCount = Limit-Integer $item.AlertCount }
            break
        }
        'list_incident_alerts' {
            try {
                $items = @(Get-XdrIncidentAssociatedAlert -IncidentId $parameters.incidentId -PageIndex $parameters.page -PageSize $parameters.pageSize -ErrorAction Stop)
            } catch { throw (Get-UpstreamErrorCode $_) }
            if ($items.Count -gt $parameters.pageSize) { throw 'invalid_response' }
            , @($items | ForEach-Object {
                    if ($_ -isnot [pscustomobject]) { throw 'invalid_response' }
                    if ($_.alertId -isnot [string] -or [string]::IsNullOrWhiteSpace($_.alertId)) { throw 'invalid_response' }
                    if ($null -ne $_.incidentId -and (Limit-Integer $_.incidentId) -ne $parameters.incidentId) { throw 'invalid_response' }
                    @{ alertId = Limit-Text $_.alertId; title = Limit-Text $_.alertDisplayName; severity = Limit-Text $_.severity; status = Limit-Text $_.status; incidentId = Limit-Integer $_.incidentId; generated = Limit-Date $_.timeGenerated }
                })
            break
        }
        'list_alerts' {
            $filters = @{}
            if ($parameters.ContainsKey('severity')) { $filters.Severity = [string[]]@($parameters.severity) }
            if ($parameters.ContainsKey('status')) { $filters.Status = [string[]]@($parameters.status) }
            try {
                $items = @(Get-XdrAlert -DaysAgo $parameters.days -PageNumber $parameters.page -PageSize $parameters.pageSize -Order desc @filters -ErrorAction Stop)
            } catch { throw (Get-UpstreamErrorCode $_) }
            if ($items.Count -gt $parameters.pageSize) { throw 'invalid_response' }
            , @($items | ForEach-Object {
                    if ($_ -isnot [pscustomobject]) { throw 'invalid_response' }
                    if ($_.alertId -isnot [string] -or [string]::IsNullOrWhiteSpace($_.alertId)) { throw 'invalid_response' }
                    @{ alertId = Limit-Text $_.alertId; title = Limit-Text $_.alertDisplayName; severity = Limit-Text $_.severity; status = Limit-Text $_.status; incidentId = Limit-Integer $_.incidentId; generated = Limit-Date $_.timeGenerated }
                })
            break
        }
        'get_alert' {
            $uri = "https://security.microsoft.com/apiproxy/mtp/alertsApiService/alerts/$([uri]::EscapeDataString($parameters.alertId))"
            try { $item = Invoke-XdrRestMethod -Uri $uri -ErrorAction Stop } catch { throw (Get-UpstreamErrorCode $_) }
            if ($null -eq $item) { throw 'not_found' }
            if ($item -is [array] -or $item.alertId -isnot [string] -or $item.alertId -cne $parameters.alertId) { throw 'invalid_response' }
            @{ alertId = Limit-Text $item.alertId; title = Limit-Text $item.alertDisplayName; severity = Limit-Text $item.severity; status = Limit-Text $item.status; incidentId = Limit-Integer $item.incidentId; generated = Limit-Date $item.timeGenerated }
            break
        }
        'list_devices' {
            $filters = @{}
            if ($parameters.ContainsKey('hostnamePrefix')) { $filters.MachineSearchPrefix = $parameters.hostnamePrefix }
            try {
                $items = @(Get-XdrEndpointDevice -LookingBackInDays $parameters.days -PageIndex $parameters.page -PageSize $parameters.pageSize -SortByField riskscore -SortOrder Descending @filters -ErrorAction Stop)
            } catch { throw (Get-UpstreamErrorCode $_) }
            if ($items.Count -gt $parameters.pageSize) { throw 'invalid_response' }
            , @($items | ForEach-Object {
                    if ($_ -isnot [pscustomobject]) { throw 'invalid_response' }
                    $machineId = @($_.MachineId, $_.SenseMachineId, $_.id) | Where-Object { $_ -is [string] -and $_ -cmatch '^[0-9a-fA-F]{40}\z' } | Select-Object -First 1
                    if ($null -eq $machineId) { throw 'invalid_response' }
                    @{ deviceId = Limit-Text $machineId; name = Limit-Text $_.ComputerDnsName; risk = Limit-Status $_.RiskScore; health = Limit-Text $_.HealthStatus; lastSeen = Limit-Date $_.LastSeen }
                })
            break
        }
        'list_identities' {
            try {
                $items = @(Get-XdrIdentityIdentity -PageSize $parameters.pageSize -Skip (($parameters.page - 1) * $parameters.pageSize) -SortByField RepresentableName -SortDirection Asc -ErrorAction Stop)
            } catch { throw (Get-UpstreamErrorCode $_) }
            if ($items.Count -gt $parameters.pageSize) { throw 'invalid_response' }
            , @($items | ForEach-Object {
                    if ($_ -isnot [pscustomobject]) { throw 'invalid_response' }
                    if ($_.representableName -isnot [string] -and $_.userPrincipalName -isnot [string] -and
                        $_.ids.sid -isnot [string] -and $_.ids.aad -isnot [string]) { throw 'invalid_response' }
                    @{ name = Limit-Text $_.representableName; upn = Limit-Text $_.userPrincipalName; domain = Limit-Text $_.accountDomain; sid = Limit-Text $_.ids.sid; objectId = Limit-Text $_.ids.aad }
                })
            break
        }
        'list_pending_actions' {
            try {
                $items = @(Get-XdrActionsCenterPending -PageIndex $parameters.page -PageSize $parameters.pageSize -SortByField ActionUpdateTime -SortOrder Descending -ErrorAction Stop)
            } catch { throw (Get-UpstreamErrorCode $_) }
            if ($items.Count -gt $parameters.pageSize) { throw 'invalid_response' }
            , @($items | ForEach-Object {
                    if ($_ -isnot [pscustomobject]) { throw 'invalid_response' }
                    if ($_.bulkId -isnot [string] -and $_.actionType -isnot [string]) { throw 'invalid_response' }
                    @{ approvalId = Limit-Text $_.bulkId; investigationId = Limit-Integer $_.investigationId; actionType = Limit-Text $_.actionType; asset = Limit-Text $_.computerName; status = Limit-Text $_.actionStatus; updated = Limit-Date $_.eventTime }
                })
            break
        }
        'list_action_history' {
            try {
                $items = @(Get-XdrActionsCenterHistory -Months 1 -PageIndex $parameters.page -PageSize $parameters.pageSize -SortByField ActionUpdateTime -SortOrder Descending -ErrorAction Stop)
            } catch { throw (Get-UpstreamErrorCode $_) }
            if ($items.Count -gt $parameters.pageSize) { throw 'invalid_response' }
            , @($items | ForEach-Object {
                    if ($_ -isnot [pscustomobject]) { throw 'invalid_response' }
                    if ($_.bulkId -isnot [string] -and $_.actionType -isnot [string]) { throw 'invalid_response' }
                    @{ approvalId = Limit-Text $_.bulkId; investigationId = Limit-Integer $_.investigationId; actionType = Limit-Text $_.actionType; asset = Limit-Text $_.computerName; status = Limit-Text $_.actionStatus; updated = Limit-Date $_.eventTime }
                })
            break
        }
        'list_cloud_policies' {
            try {
                $items = @(Get-XdrCloudAppsPolicy -Limit $parameters.pageSize -Skip (($parameters.page - 1) * $parameters.pageSize) -SortField severity -SortDirection desc -ErrorAction Stop)
            } catch { throw (Get-UpstreamErrorCode $_) }
            if ($items.Count -gt $parameters.pageSize) { throw 'invalid_response' }
            , @($items | ForEach-Object {
                    if ($_ -isnot [pscustomobject]) { throw 'invalid_response' }
                    if ($_._id -isnot [string] -and $_.name -isnot [string]) { throw 'invalid_response' }
                    @{ policyId = Limit-Text $_._id; name = Limit-Text $_.name; severity = Limit-Status $_.severity }
                })
            break
        }
        'get_device' {
            $item = Get-VerifiedDevice $parameters.deviceId
            @{ deviceId = Limit-Text $item.MachineId; name = Limit-Text $item.ComputerDnsName; risk = Limit-Status $item.RiskScore; health = Limit-Text $item.HealthStatus; lastSeen = Limit-Date $item.LastSeen }
            break
        }
        'list_device_timeline' {
            $end = [DateTime]::UtcNow
            $start = $end.AddMinutes(-$parameters.minutes)
            $query = @(
                'generateIdentityEvents=false', 'includeIdentityEvents=false', 'supportMdiOnlyEvents=false',
                "fromDate=$([uri]::EscapeDataString($start.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [cultureinfo]::InvariantCulture)))",
                "toDate=$([uri]::EscapeDataString($end.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [cultureinfo]::InvariantCulture)))",
                "correlationId=$([guid]::NewGuid())", 'doNotUseCache=false', 'forceUseCache=false',
                "pageSize=$($parameters.pageSize)", 'includeSentinelEvents=false'
            ) -join '&'
            $uri = "https://security.microsoft.com/apiproxy/mtp/mdeTimelineExperience/machines/$($parameters.deviceId)/events/?$query"
            try { $result = Invoke-XdrRestMethod -Uri $uri -ErrorAction Stop } catch { throw (Get-UpstreamErrorCode $_) }
            if ($result -isnot [pscustomobject] -or $result.Items -isnot [array]) { throw 'invalid_response' }
            $items = @($result.Items)
            if ($items.Count -gt $parameters.pageSize) { throw 'invalid_response' }
            , @($items | ForEach-Object {
                    if ($_ -isnot [pscustomobject]) { throw 'invalid_response' }
                    foreach ($field in @('MachineId', 'SenseMachineId', 'DeviceId')) {
                        if ($null -ne $_.$field -and ($_.$field -isnot [string] -or $_.$field -ine $parameters.deviceId)) { throw 'invalid_response' }
                    }
                    $eventType = if ($_.ActionType) { $_.ActionType } elseif ($_.Type) { $_.Type } else { $_.EventType }
                    $eventTime = if ($null -ne $_.Timestamp) { $_.Timestamp } elseif ($null -ne $_.ActionTimeIsoString) { $_.ActionTimeIsoString } else { $_.ActionTime }
                    if ($eventType -isnot [string] -or [string]::IsNullOrWhiteSpace($eventType) -or $null -eq $eventTime) { throw 'invalid_response' }
                    $timestamp = Limit-Date $eventTime
                    if ($null -eq $timestamp) { throw 'invalid_response' }
                    @{ timestamp = $timestamp; eventType = Limit-Text $eventType; title = Limit-Text $_.Title; deviceId = $parameters.deviceId }
                })
            break
        }
        'list_device_alert_evidence' {
            $query = 'AlertEvidence | where Timestamp > ago(1d) and DeviceId == "{0}" | project Timestamp, DeviceId, AlertId, Title, Severity | take {1}' -f $parameters.deviceId.ToLowerInvariant(), $parameters.pageSize
            $rows = Invoke-BoundedPortalHunt -Query $query -PageSize $parameters.pageSize
            , @($rows | ForEach-Object {
                    if ($_ -isnot [pscustomobject] -or $_.DeviceId -isnot [string] -or $_.DeviceId -ine $parameters.deviceId -or
                        $_.AlertId -isnot [string] -or [string]::IsNullOrWhiteSpace($_.AlertId)) { throw 'invalid_response' }
                    $timestamp = Limit-Date $_.Timestamp
                    if ($null -eq $timestamp) { throw 'invalid_response' }
                    @{ timestamp = $timestamp; deviceId = $parameters.deviceId; alertId = Limit-Text $_.AlertId; title = Limit-Text $_.Title; severity = Limit-Text $_.Severity }
                })
            break
        }
        'list_file_events' {
            $query = 'DeviceFileEvents | where Timestamp > ago(1d) and SHA256 =~ "{0}" | project Timestamp, DeviceId, FileName, SHA256 | take {1}' -f $parameters.sha256, $parameters.pageSize
            $rows = Invoke-BoundedPortalHunt -Query $query -PageSize $parameters.pageSize
            , @($rows | ForEach-Object {
                    if ($_ -isnot [pscustomobject] -or $_.SHA256 -isnot [string] -or $_.SHA256 -ine $parameters.sha256) { throw 'invalid_response' }
                    $timestamp = Limit-Date $_.Timestamp
                    if ($null -eq $timestamp) { throw 'invalid_response' }
                    @{ timestamp = $timestamp; deviceId = Limit-Text $_.DeviceId; fileName = Limit-Text $_.FileName; sha256 = $parameters.sha256 }
                })
            break
        }
        'list_network_observations' {
            if ($parameters.kind -eq 'ip') {
                $predicate = 'ipv6_is_match(RemoteIP, "{0}")' -f $parsedIp.ToString()
            } else {
                $predicate = 'RemoteUrl has "{0}" | extend UrlHost = tostring(parse_url(iff(RemoteUrl matches regex @"^[A-Za-z][A-Za-z0-9+.-]*://", RemoteUrl, strcat("https://", RemoteUrl))).Host) | where UrlHost =~ "{0}" or UrlHost endswith ".{0}"' -f $parameters.value
            }
            $query = 'DeviceNetworkEvents | where Timestamp > ago(1d) and {0} | project Timestamp, DeviceId, RemoteIP, RemoteUrl | take {1}' -f $predicate, $parameters.pageSize
            $rows = Invoke-BoundedPortalHunt -Query $query -PageSize $parameters.pageSize
            , @($rows | ForEach-Object {
                    if ($_ -isnot [pscustomobject]) { throw 'invalid_response' }
                    if ($parameters.kind -eq 'ip') {
                        $remoteIp = $null
                        if ($_.RemoteIP -isnot [string] -or -not [System.Net.IPAddress]::TryParse($_.RemoteIP, [ref]$remoteIp)) { throw 'invalid_response' }
                        $normalizedRemoteIp = if ($remoteIp.IsIPv4MappedToIPv6) { $remoteIp.MapToIPv4() } else { $remoteIp }
                        $normalizedTargetIp = if ($parsedIp.IsIPv4MappedToIPv6) { $parsedIp.MapToIPv4() } else { $parsedIp }
                        if (-not $normalizedRemoteIp.Equals($normalizedTargetIp)) { throw 'invalid_response' }
                    } else {
                        if ($_.RemoteUrl -isnot [string]) { throw 'invalid_response' }
                        $remoteUrl = $null
                        $urlToParse = if ($_.RemoteUrl -cmatch '^[A-Za-z][A-Za-z0-9+.-]*://') { $_.RemoteUrl } else { "https://$($_.RemoteUrl)" }
                        if (-not [uri]::TryCreate($urlToParse, [UriKind]::Absolute, [ref]$remoteUrl)) { throw 'invalid_response' }
                        if ($remoteUrl.Host -ine $parameters.value -and -not $remoteUrl.Host.EndsWith(".$($parameters.value)", [StringComparison]::OrdinalIgnoreCase)) { throw 'invalid_response' }
                    }
                    $timestamp = Limit-Date $_.Timestamp
                    if ($null -eq $timestamp) { throw 'invalid_response' }
                    @{ timestamp = $timestamp; deviceId = Limit-Text $_.DeviceId; remoteIp = Limit-Text $_.RemoteIP; remoteHost = Get-RemoteHost $_.RemoteUrl }
                })
            break
        }
        'list_user_alert_evidence' {
            $query = 'AlertEvidence | where Timestamp > ago(1d) and AccountUpn =~ "{0}" | project Timestamp, AccountUpn, DeviceId, AlertId, Title, Severity | take {1}' -f $parameters.upn, $parameters.pageSize
            $rows = Invoke-BoundedPortalHunt -Query $query -PageSize $parameters.pageSize
            , @($rows | ForEach-Object {
                    if ($_ -isnot [pscustomobject] -or $_.AccountUpn -isnot [string] -or $_.AccountUpn -ine $parameters.upn -or
                        $_.AlertId -isnot [string] -or [string]::IsNullOrWhiteSpace($_.AlertId)) { throw 'invalid_response' }
                    $timestamp = Limit-Date $_.Timestamp
                    if ($null -eq $timestamp) { throw 'invalid_response' }
                    @{ timestamp = $timestamp; upn = $parameters.upn; deviceId = Limit-Text $_.DeviceId; alertId = Limit-Text $_.AlertId; title = Limit-Text $_.Title; severity = Limit-Text $_.Severity }
                })
            break
        }
        'list_user_device_logons' {
            $query = 'IdentityLogonEvents | where Timestamp > ago(1d) and AccountUpn =~ "{0}" and isnotempty(DeviceName) | project Timestamp, AccountUpn, DeviceName | take {1}' -f $parameters.upn, $parameters.pageSize
            $rows = Invoke-BoundedPortalHunt -Query $query -PageSize $parameters.pageSize
            , @($rows | ForEach-Object {
                    if ($_ -isnot [pscustomobject] -or $_.AccountUpn -isnot [string] -or $_.AccountUpn -ine $parameters.upn -or
                        $_.DeviceName -isnot [string] -or [string]::IsNullOrWhiteSpace($_.DeviceName)) { throw 'invalid_response' }
                    $timestamp = Limit-Date $_.Timestamp
                    if ($null -eq $timestamp) { throw 'invalid_response' }
                    @{ timestamp = $timestamp; upn = $parameters.upn; deviceName = Limit-Text $_.DeviceName }
                })
            break
        }
        'list_user_timeline' {
            $query = 'IdentityLogonEvents | where Timestamp > ago({0}m) and AccountUpn =~ "{1}" | project Timestamp, AccountUpn, ActionType, DeviceName | take {2}' -f $parameters.minutes, $parameters.upn, $parameters.pageSize
            $rows = Invoke-BoundedPortalHunt -Query $query -PageSize $parameters.pageSize -Minutes $parameters.minutes
            , @($rows | ForEach-Object {
                    if ($_ -isnot [pscustomobject] -or $_.AccountUpn -isnot [string] -or $_.AccountUpn -ine $parameters.upn -or
                        $_.ActionType -isnot [string] -or [string]::IsNullOrWhiteSpace($_.ActionType)) { throw 'invalid_response' }
                    $timestamp = Limit-Date $_.Timestamp
                    if ($null -eq $timestamp) { throw 'invalid_response' }
                    @{ timestamp = $timestamp; upn = $parameters.upn; eventType = Limit-Text $_.ActionType; deviceName = Limit-Text $_.DeviceName }
                })
            break
        }
        'hunt_recent' {
            $columns = switch -CaseSensitive ($parameters.table) {
                'DeviceEvents' { 'Timestamp, DeviceId, ActionType' }
                'DeviceFileEvents' { 'Timestamp, DeviceId, FileName' }
                'DeviceNetworkEvents' { 'Timestamp, DeviceId, RemoteUrl' }
                'AlertEvidence' { 'Timestamp, DeviceId, AlertId, Title' }
                'IdentityLogonEvents' { 'Timestamp, AccountUpn, DeviceName' }
            }
            $query = if ($parameters.table -ceq 'DeviceInfo') {
                'DeviceInfo | take {0}' -f $parameters.pageSize
            } else {
                '{0} | where Timestamp > ago(1h) | project {1} | take {2}' -f $parameters.table, $columns, $parameters.pageSize
            }
            $rows = Invoke-BoundedPortalHunt -Query $query -PageSize $parameters.pageSize -Minutes 60
            , @($rows | ForEach-Object {
                    if ($_ -isnot [pscustomobject]) { throw 'invalid_response' }
                    $row = $_
                    $timestamp = Limit-Date $_.Timestamp
                    if ($null -eq $timestamp) { throw 'invalid_response' }
                    $summary = switch -CaseSensitive ($parameters.table) {
                        'DeviceInfo' { $row.DeviceName }
                        'DeviceEvents' { $row.ActionType }
                        'DeviceFileEvents' { $row.FileName }
                        'DeviceNetworkEvents' { Get-RemoteHost $row.RemoteUrl }
                        'AlertEvidence' { $row.Title }
                        'IdentityLogonEvents' { $row.DeviceName }
                    }
                    @{ table = $parameters.table; timestamp = $timestamp; deviceId = Limit-Text $_.DeviceId; summary = Limit-Text $summary; alertId = Limit-Text $_.AlertId; upn = Limit-Text $_.AccountUpn }
                })
            break
        }
        'get_hunting_table_schema' {
            # Same single catalog GET as Get-XdrAdvancedHuntingTableSchema.
            # Keep the envelope and HTTP status until both have been checked.
            try { $result = Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/hunting/huntingService/schema' -ErrorAction Stop } catch { throw (Get-UpstreamErrorCode $_) }
            if ($result -isnot [pscustomobject] -or $result.Tables -isnot [array]) { throw 'invalid_response' }
            $tables = @($result.Tables | Where-Object { $_ -is [pscustomobject] -and $_.Name -is [string] -and $_.Name -ceq $parameters.table })
            if ($tables.Count -eq 0) { throw 'not_found' }
            if ($tables.Count -ne 1 -or $tables[0].Schema -isnot [array]) { throw 'invalid_response' }
            $columns = @($tables[0].Schema)
            @{ table = $parameters.table; truncated = $columns.Count -gt 50; columns = @($columns | Select-Object -First 50 | ForEach-Object {
                        if ($_ -isnot [pscustomobject] -or $_.Name -isnot [string] -or
                            $_.Name -cnotmatch '^[A-Za-z][A-Za-z0-9_]{0,79}\z' -or
                            $_.Type -isnot [string] -or [string]::IsNullOrWhiteSpace($_.Type)) { throw 'invalid_response' }
                        @{ name = Limit-Text $_.Name; type = Limit-Text $_.Type; description = Limit-Text $_.Description }
                    })
            }
            break
        }
        'get_identity' {
            try {
                if ($parameters.ContainsKey('objectId')) {
                    $item = Get-XdrIdentityUser -AadId $parameters.objectId -ResolveOnly -ErrorAction Stop
                } elseif ($parameters.ContainsKey('sid')) {
                    $item = Get-XdrIdentityUser -Sid $parameters.sid -ResolveOnly -ErrorAction Stop
                } else {
                    $item = Get-XdrIdentityUser -Upn $parameters.upn -ResolveOnly -ErrorAction Stop
                }
            } catch { throw (Get-UpstreamErrorCode $_) }
            if ($null -eq $item) { throw 'not_found' }
            if ($item -is [array]) { throw 'invalid_response' }
            if ($parameters.ContainsKey('objectId') -and $item.ids.aad -ne $parameters.objectId) { throw 'invalid_response' }
            if ($parameters.ContainsKey('sid') -and $item.ids.sid -cne $parameters.sid) { throw 'invalid_response' }
            if ($parameters.ContainsKey('upn') -and $item.userPrincipalName -ne $parameters.upn) { throw 'invalid_response' }
            @{ upn = Limit-Text $item.userPrincipalName; name = Limit-Text $item.displayName; objectId = Limit-Text $item.ids.aad; sid = Limit-Text $item.ids.sid; firstSeen = Limit-Date $item.firstSeen; lastSeen = Limit-Date $item.lastSeen }
            break
        }
    }
    return ,$data
}
