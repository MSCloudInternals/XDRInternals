$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$phase = 'authentication'
try {
    if ($env:XDR_MCP_AUTH -ne 'software-passkey' -or -not [Console]::IsOutputRedirected) { throw 'invalid_discovery' }
    . (Join-Path $PSScriptRoot '../bridge/Connection.ps1')
    . (Join-Path $PSScriptRoot '../bridge/Operations.ps1')
    $module = Import-Module (Join-Path $PSScriptRoot '../../XDRInternals/XDRInternals.psd1') -PassThru -ErrorAction Stop
    Connect-Operator
    $queries = [ordered]@{
        devices  = 'DeviceEvents | where Timestamp > ago(1h) and isnotempty(DeviceId) | summarize Timestamp=max(Timestamp) by DeviceId | top 5 by Timestamp desc | project DeviceId'
        evidence = 'AlertEvidence | where Timestamp > ago(1d) and isnotempty(DeviceId) and isnotempty(AlertId) | top 1 by Timestamp desc | project DeviceId'
        files    = 'DeviceFileEvents | where Timestamp > ago(1d) and isnotempty(SHA256) | top 1 by Timestamp desc | project SHA256'
        network  = 'DeviceNetworkEvents | where Timestamp > ago(1d) and isnotempty(RemoteIP) | top 1 by Timestamp desc | project RemoteIP'
        domains  = 'DeviceNetworkEvents | where Timestamp > ago(1d) and isnotempty(RemoteUrl) | top 20 by Timestamp desc | project RemoteUrl'
    }
    $targets = @{}
    foreach ($entry in $queries.GetEnumerator()) {
        $phase = $entry.Key
        Assert-Operator
        $minutes = if ($entry.Key -eq 'devices') { 60 } else { 1440 }
        $rows = Invoke-BoundedPortalHunt -Query $entry.Value -PageSize 20 -Minutes $minutes
        $targets[$entry.Key] = switch ($entry.Key) {
            'domains' { ,@($rows | ForEach-Object { @{ RemoteUrl = Get-RemoteHost $_.RemoteUrl } }) }
            'files' { ,@($rows | Select-Object SHA256) }
            'network' { ,@($rows | Select-Object RemoteIP) }
            default { ,@($rows | Select-Object DeviceId) }
        }
    }
    [Console]::Out.WriteLine(($targets | ConvertTo-Json -Depth 4 -Compress))
} catch {
    $status = 'none'
    $exception = $_.Exception
    while ($null -ne $exception) {
        if ($null -ne $exception.Response -and $null -ne $exception.Response.StatusCode) { $status = [int]$exception.Response.StatusCode; break }
        $exception = $exception.InnerException
    }
    [Console]::Error.WriteLine("discovery phase=$phase status=$status")
    exit 1
}