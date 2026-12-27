. (Join-Path $PSScriptRoot 'Connection.ps1')
. (Join-Path $PSScriptRoot 'Operations.ps1')
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Test-ArgumentSet {
    param([hashtable]$Arguments, [hashtable]$Limits)

    if ($Arguments.get_Count() -ne $Limits.get_Count()) { return $false }
    foreach ($key in $Arguments.get_Keys()) {
        if ($key -cnotin $Limits.Keys) { return $false }
        $value = $Arguments[$key]
        if ($value -isnot [int] -and $value -isnot [long]) { return $false }
        if ($value -lt $Limits[$key][0] -or $value -gt $Limits[$key][1]) { return $false }
    }
    return $true
}

function Send-Response {
    param([string]$Id, [bool]$Ok, $Data, [string]$ErrorCode)

    $response = @{ id = $Id; ok = $Ok }
    if ($Ok) { $response.data = $Data } else { $response.error = $ErrorCode }
    $json = $response | ConvertTo-Json -Depth 5 -Compress
    if ([System.Text.Encoding]::UTF8.GetByteCount($json + [Environment]::NewLine) -gt 256 * 1024) {
        $json = @{ id = $Id; ok = $false; error = 'invalid_response' } | ConvertTo-Json -Compress
    }
    [Console]::Out.WriteLine($json)
    [Console]::Out.Flush()
}

$module = $null
$connected = $false
if ($env:XDR_MCP_AUTH -in @('browser', 'software-passkey')) {
    try {
        $module = Import-Module (Join-Path $PSScriptRoot '../../XDRInternals/XDRInternals.psd1') -PassThru -ErrorAction Stop
    } catch {
        [Console]::Error.WriteLine('XDRInternals module could not be loaded.')
        exit 1
    }
    try {
        Connect-Operator
        $connected = $true
    } catch {
        [Console]::Error.WriteLine('Sign-in failed. Restart the server to try again.')
    }
}

while ($null -ne ($line = [Console]::In.ReadLine())) {
    $id = ''
    try {
        if ($line.Length -gt 8192) { throw 'invalid_request' }
        $request = ConvertFrom-Json -InputObject $line -NoEnumerate -AsHashtable -DateKind String -ErrorAction Stop
        if ($request -isnot [hashtable] -or $request.get_Count() -ne 3 -or
            @($request.get_Keys() | Where-Object { $_ -notin @('id', 'operation', 'args') }).Count -gt 0 -or
            $request.id -isnot [string] -or $request.id -cnotmatch '^[1-9][0-9]{0,15}\z' -or
            $request.operation -isnot [string] -or
            $request.args -isnot [hashtable]) { throw 'invalid_request' }

        $id = $request.id
        $parameters = $request.args
        $limits = switch -CaseSensitive ($request.operation) {
            'list_incident_evidence' { @{ incidentId = @(1, [int]::MaxValue); page = @(1, 10); pageSize = @(1, 50) }; break }
            'count_incident_evidence' { @{ incidentId = @(1, [int]::MaxValue); pageSize = @(1, 50) }; break }
            'list_incident_audit_history' { @{ incidentId = @(1, [int]::MaxValue); page = @(1, 10); pageSize = @(1, 50) }; break }
            'list_unified_rbac_role_definitions' { @{ pageSize = @(1, 50) }; break }
            'list_unified_rbac_role_assignments' { $null; break }
            'list_unified_rbac_permissions' { @{ pageSize = @(1, 50) }; break }
            'list_endpoint_indicators' { @{ pageSize = @(1, 50) }; break }
            'count_endpoint_indicators' { @{}; break }
            'list_incident_notifications' { @{ pageSize = @(1, 50) }; break }
            'list_identity_sensors' { @{ pageSize = @(1, 50) }; break }
            'list_identity_workspace_health_alerts' { @{ pageSize = @(1, 50) }; break }
            'list_endpoint_security_policies' { $null; break }
            'list_endpoint_device_security_policies' { $null; break }
            'list_exposure_management_initiatives' { @{ pageSize = @(1, 50) }; break }
            'list_exposure_management_metrics' { @{ pageSize = @(1, 50) }; break }
            'list_custom_detection_rules' { @{ pageSize = @(1, 50) }; break }
            'list_alert_tuning_rules' { @{ pageSize = @(1, 50) }; break }
            'list_xspm_connectors' { @{ pageSize = @(1, 50) }; break }
            'list_incidents' { @{ days = @(1, 30); page = @(1, 10); pageSize = @(1, 50) }; break }
            'get_incident' { @{ incidentId = @(1, [int]::MaxValue) }; break }
            'list_incident_alerts' { @{ incidentId = @(1, [int]::MaxValue); page = @(1, 10); pageSize = @(1, 50) }; break }
            'list_alerts' { $null; break }
            'get_alert' { $null; break }
            'list_devices' { $null; break }
            'list_identities' { @{ page = @(1, 10); pageSize = @(1, 50) }; break }
            'list_pending_actions' { @{ page = @(1, 10); pageSize = @(1, 50) }; break }
            'list_action_history' { @{ page = @(1, 10); pageSize = @(1, 50) }; break }
            'list_cloud_policies' { @{ page = @(1, 10); pageSize = @(1, 50) }; break }
            'get_device' { $null; break }
            'list_device_timeline' { $null; break }
            'list_device_alert_evidence' { $null; break }
            'list_file_events' { $null; break }
            'list_network_observations' { $null; break }
            'list_user_alert_evidence' { $null; break }
            'list_user_device_logons' { $null; break }
            'list_user_timeline' { $null; break }
            'hunt_recent' { $null; break }
            'get_hunting_table_schema' { $null; break }
            'get_identity' { $null; break }
            default { throw 'operation_not_allowed' }
        }
        if ($request.operation -eq 'list_endpoint_device_security_policies') {
            if ($parameters.get_Count() -ne 3 -or $parameters.deviceId -isnot [string] -or
                $parameters.deviceId -cnotmatch '^[0-9a-fA-F]{40}\z' -or
                -not (Test-ArgumentSet @{ page = $parameters.page; pageSize = $parameters.pageSize } @{ page = @(1, 10); pageSize = @(1, 50) })) {
                throw 'invalid_arguments'
            }
        } elseif ($request.operation -in @('list_unified_rbac_role_assignments', 'list_endpoint_security_policies')) {
            if ($parameters.get_Count() -ne 2 -or -not (Test-ArgumentSet @{ pageSize = $parameters.pageSize } @{ pageSize = @(1, 50) })) {
                throw 'invalid_arguments'
            }
            if ($request.operation -eq 'list_endpoint_security_policies') {
                if ($parameters.platform -isnot [string] -or $parameters.platform -cnotin @('Windows', 'Mac', 'Linux')) { throw 'invalid_arguments' }
            } elseif ($parameters.roleDefinitionId -isnot [string] -or
                $parameters.roleDefinitionId -cnotmatch '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z') { throw 'invalid_arguments' }
        } elseif ($request.operation -in @('list_alerts', 'list_devices')) {
            $pageArguments = @{ days = $parameters.days; page = $parameters.page; pageSize = $parameters.pageSize }
            $filterPatterns = if ($request.operation -eq 'list_alerts') {
                @{ severity = '\A(?:Informational|Low|Medium|High)\z'; status = '\A(?:New|InProgress|Resolved)\z' }
            } else {
                @{ hostnamePrefix = '\A[A-Za-z0-9.-]{3,63}\z' }
            }
            if (-not (Test-ArgumentSet -Arguments $pageArguments -Limits @{ days = @(1, 30); page = @(1, 10); pageSize = @(1, 50) })) {
                throw 'invalid_arguments'
            }
            foreach ($key in $parameters.get_Keys()) {
                if ($key -cmatch '\A(?:days|page|pageSize)\z') { continue }
                if ([array]::IndexOf([string[]]$filterPatterns.Keys, $key) -lt 0 -or $parameters[$key] -isnot [string] -or
                    $parameters[$key] -cnotmatch $filterPatterns[$key]) { throw 'invalid_arguments' }
            }
        } elseif ($request.operation -eq 'get_alert') {
            if ($parameters.get_Count() -ne 1 -or $parameters.alertId -isnot [string] -or
                $parameters.alertId -cnotmatch '^[A-Za-z0-9._:-]{1,160}\z') { throw 'invalid_arguments' }
        } elseif ($request.operation -eq 'get_hunting_table_schema') {
            if ($parameters.get_Count() -ne 1 -or $parameters.table -isnot [string] -or
                $parameters.table -cnotmatch '^[A-Za-z][A-Za-z0-9_]{0,79}\z') { throw 'invalid_arguments' }
        } elseif ($request.operation -eq 'list_device_timeline') {
            if ($parameters.get_Count() -ne 3 -or $parameters.deviceId -isnot [string] -or
                $parameters.deviceId -cnotmatch '^[0-9a-fA-F]{40}\z' -or
                -not (Test-ArgumentSet -Arguments @{ minutes = $parameters.minutes; pageSize = $parameters.pageSize } -Limits @{ minutes = @(1, 60); pageSize = @(1, 50) })) {
                throw 'invalid_arguments'
            }
        } elseif ($request.operation -eq 'list_device_alert_evidence') {
            if ($parameters.get_Count() -ne 2 -or $parameters.deviceId -isnot [string] -or
                $parameters.deviceId -cnotmatch '^[0-9a-fA-F]{40}\z' -or
                -not (Test-ArgumentSet -Arguments @{ pageSize = $parameters.pageSize } -Limits @{ pageSize = @(1, 50) })) {
                throw 'invalid_arguments'
            }
        } elseif ($request.operation -eq 'list_file_events') {
            if ($parameters.get_Count() -ne 2 -or $parameters.sha256 -isnot [string] -or
                $parameters.sha256 -cnotmatch '^[0-9a-fA-F]{64}\z' -or
                -not (Test-ArgumentSet -Arguments @{ pageSize = $parameters.pageSize } -Limits @{ pageSize = @(1, 50) })) { throw 'invalid_arguments' }
        } elseif ($request.operation -eq 'list_network_observations') {
            if ($parameters.get_Count() -ne 3 -or $parameters.kind -isnot [string] -or $parameters.kind -cnotin @('ip', 'domain') -or
                $parameters.value -isnot [string] -or
                -not (Test-ArgumentSet -Arguments @{ pageSize = $parameters.pageSize } -Limits @{ pageSize = @(1, 50) })) { throw 'invalid_arguments' }
            if ($parameters.kind -eq 'ip') {
                $parsedIp = $null
                if ($parameters.value -cnotmatch '^[0-9a-fA-F:.]{3,45}\z' -or
                    -not [System.Net.IPAddress]::TryParse($parameters.value, [ref]$parsedIp) -or
                    ($parsedIp.AddressFamily -eq 'InterNetwork' -and $parsedIp.ToString() -cne $parameters.value)) { throw 'invalid_arguments' }
            } elseif ($parameters.value -cnotmatch '^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\z') {
                throw 'invalid_arguments'
            }
        } elseif ($request.operation -in @('list_user_alert_evidence', 'list_user_device_logons')) {
            if ($parameters.get_Count() -ne 2 -or $parameters.upn -isnot [string] -or
                $parameters.upn -cnotmatch '^[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{1,189}\z' -or
                -not (Test-ArgumentSet -Arguments @{ pageSize = $parameters.pageSize } -Limits @{ pageSize = @(1, 50) })) { throw 'invalid_arguments' }
        } elseif ($request.operation -eq 'list_user_timeline') {
            if ($parameters.get_Count() -ne 3 -or $parameters.upn -isnot [string] -or
                $parameters.upn -cnotmatch '^[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{1,189}\z' -or
                -not (Test-ArgumentSet -Arguments @{ minutes = $parameters.minutes; pageSize = $parameters.pageSize } -Limits @{ minutes = @(1, 60); pageSize = @(1, 50) })) { throw 'invalid_arguments' }
        } elseif ($request.operation -eq 'hunt_recent') {
            if ($parameters.get_Count() -ne 2 -or $parameters.table -isnot [string] -or
                $parameters.table -cnotin @('DeviceInfo', 'DeviceEvents', 'DeviceFileEvents', 'DeviceNetworkEvents', 'AlertEvidence', 'IdentityLogonEvents') -or
                -not (Test-ArgumentSet -Arguments @{ pageSize = $parameters.pageSize } -Limits @{ pageSize = @(1, 20) })) { throw 'invalid_arguments' }
        } elseif ($request.operation -eq 'get_device') {
            if ($parameters.get_Count() -ne 1 -or $parameters.deviceId -isnot [string] -or
                $parameters.deviceId -cnotmatch '^[0-9a-fA-F]{40}\z') { throw 'invalid_arguments' }
        } elseif ($request.operation -eq 'get_identity') {
            if ($parameters.get_Count() -ne 1 -or -not (
                    ($parameters.upn -is [string] -and $parameters.upn -cmatch '^[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{1,189}\z') -or
                    ($parameters.objectId -is [string] -and $parameters.objectId -cmatch '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z') -or
                    ($parameters.sid -is [string] -and $parameters.sid -cmatch '^S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}\z')
                )) { throw 'invalid_arguments' }
        } elseif (-not (Test-ArgumentSet -Arguments $parameters -Limits $limits)) { throw 'invalid_arguments' }
        if (-not $connected) { throw 'not_connected' }
        Assert-Operator

        $data = Invoke-PortalRead -Operation $request.operation -Parameters $parameters -ParsedIp $parsedIp
        Send-Response -Id $id -Ok $true -Data $data
    } catch {
        $errorCode = if ($_.Exception.Message -in @('invalid_request', 'invalid_arguments', 'operation_not_allowed', 'not_connected', 'access_denied', 'not_found', 'invalid_response', 'upstream_failed')) { $_.Exception.Message } else { 'operation_failed' }
        if ($errorCode -in @('not_connected', 'access_denied')) {
            $connected = $false
            if ($null -ne $module) {
                try { & $module { Clear-XdrCache } *> $null } catch { $null = $_ }
            }
        }
        Send-Response -Id $id -Ok $false -ErrorCode $errorCode
    }
}
