. (Join-Path $PSScriptRoot 'PortalTransport.ps1')
. (Join-Path $PSScriptRoot 'Get-XdrAlert.ps1')
. (Join-Path $PSScriptRoot 'Get-XdrEndpointDevice.ps1')

function Invoke-RestMethod {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'This fixture replaces network I/O in the synthetic module.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'The mock accepts the native connection parameters for command binding.')]
    [CmdletBinding()]
    param([string]$Uri, [string]$Method = 'Get', [string]$ContentType, [string]$Body, $WebSession, $Headers, [int]$MaximumRedirection, [int]$MaximumRetryCount)

    if ($MaximumRedirection -ne 0 -or $MaximumRetryCount -ne 0) { throw 'Unexpected redirect or retry policy in lookup fixture.' }

    $target = [uri]$Uri
    $request = if ($Body) { ConvertFrom-Json -InputObject $Body -AsHashtable } else { $null }
    $entry = @{ uri = $Uri; method = $Method; contentType = $ContentType; body = $request } | ConvertTo-Json -Compress
    [IO.File]::AppendAllText($env:XDR_MCP_TEST_LOOKUP_TAP, $entry + [Environment]::NewLine)

    switch ($target.AbsolutePath) {
        '/apiproxy/mtp/alertsApiService/alerts' {
            $rows = @(
                [pscustomobject]@{ alertId = 'alert-1'; severity = 'Low'; status = 'New' }
                [pscustomobject]@{ alertId = 'alert-2'; severity = 'High'; status = 'Resolved' }
                [pscustomobject]@{ alertId = 'alert-3'; severity = 'High'; status = 'New' }
                [pscustomobject]@{ alertId = 'alert-4'; severity = 'High'; status = 'New' }
            )
            if ($request.ContainsKey('severity')) { $rows = @($rows | Where-Object { $_.severity -in $request.severity }) }
            if ($request.ContainsKey('status')) { $rows = @($rows | Where-Object { $_.status -in $request.status }) }
            $rows = @($rows | Select-Object -Skip (($request.pageNumber - 1) * $request.pageSize) -First $request.pageSize)
            return [pscustomobject]@{ entities = $rows; nextPageParameters = 'advertised' }
        }
        '/apiproxy/mtp/ndr/machines' {
            $query = [System.Web.HttpUtility]::ParseQueryString($target.Query)
            $rows = @(
                [pscustomobject]@{ MachineId = 'a' * 40; ComputerDnsName = 'other.example' }
                [pscustomobject]@{ MachineId = 'b' * 40; ComputerDnsName = 'LabXtest-0.example' }
                [pscustomobject]@{ MachineId = 'c' * 40; ComputerDnsName = 'Lab.test-1.example' }
                [pscustomobject]@{ MachineId = 'd' * 40; ComputerDnsName = 'Lab.test-2.example' }
            )
            if ($query.AllKeys -contains 'machineSearchPrefix') {
                $rows = @($rows | Where-Object { $_.ComputerDnsName.StartsWith($query['machineSearchPrefix'], [StringComparison]::OrdinalIgnoreCase) })
            }
            return $rows | Select-Object -Skip (([int]$query['pageIndex'] - 1) * [int]$query['pageSize']) -First ([int]$query['pageSize'])
        }
        default { throw 'Unexpected request in lookup fixture.' }
    }
}
