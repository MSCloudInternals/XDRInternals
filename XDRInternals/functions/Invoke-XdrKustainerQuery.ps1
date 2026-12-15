function Invoke-XdrKustainerQuery {
    <#
    .SYNOPSIS
        Executes a KQL query or management command against Kustainer.

    .DESCRIPTION
        Runs a Kusto Query Language query or management command against the configured local Kusto
        emulator and returns the result rows as PowerShell objects. Regular queries use
        /v2/rest/query. Commands beginning with a period use /v1/rest/mgmt.

        Configure the default endpoint and database with Set-XdrKustainer, or provide both values
        directly with ClusterUri and Database. Ordinary query output supports at most one
        PrimaryResult table. Multiple primary tables are rejected before emitting rows;
        use -Raw to retain all tables, their schemas, and completion frames.

    .PARAMETER Query
        The KQL query or management command to execute.

    .PARAMETER ClusterUri
        Optional loopback HTTP or HTTPS emulator endpoint.

    .PARAMETER Database
        Optional database name. When omitted, uses the configured Kustainer database.

    .PARAMETER ServerTimeout
        Server-side timeout for regular KQL queries. Defaults to four minutes.

    .PARAMETER RequestTimeout
        Client-side HTTP timeout in seconds. Defaults to 300 seconds.

    .PARAMETER Raw
        Returns the raw Kusto REST response instead of row objects.
        The caller is responsible for checking the response for partial failures or cancellation.

    .EXAMPLE
        Invoke-XdrKustainerQuery -Query 'XDRAlerts | take 10'

        Returns up to ten rows from the configured Kustainer database.

    .EXAMPLE
        Invoke-XdrKustainerQuery -Query '.show tables'

        Lists tables by using the management endpoint.

    .EXAMPLE
        Invoke-XdrKustainerQuery -ClusterUri 'http://localhost:8080' `
            -Database 'NetDefaultDB' -Query 'XDRCloudAppsActivityTimeline | count'

        Queries Kustainer without first storing a connection.
    #>
    [OutputType([object], [array])]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Query,

        [uri]$ClusterUri,

        [ValidatePattern('\A(?-i:[A-Za-z_][A-Za-z0-9_]{0,127})\z')]
        [string]$Database,

        [timespan]$ServerTimeout = [timespan]::FromMinutes(4),

        [ValidateRange(1, 3600)]
        [int]$RequestTimeout = 300,

        [switch]$Raw
    )

    begin {
        if (-not $ClusterUri -or [string]::IsNullOrWhiteSpace($Database)) {
            $connection = Get-XdrKustainerConnection
            if (-not $ClusterUri) {
                $ClusterUri = $connection.ClusterUri
            }
            if ([string]::IsNullOrWhiteSpace($Database)) {
                $Database = $connection.Database
            }
        }

        $normalizedClusterUri = Resolve-XdrKustainerEndpoint -ClusterUri $ClusterUri
    }

    process {
        $isManagementCommand = $Query.TrimStart().StartsWith('.')
        $body = @{
            db  = $Database
            csl = $Query
        }

        if ($isManagementCommand) {
            $path = '/v1/rest/mgmt'
        }
        else {
            $path = '/v2/rest/query'
            $body['properties'] = @{
                Options = @{
                    servertimeout = $ServerTimeout.ToString()
                }
            }
        }

        $response = Invoke-XdrKustainerRestRequest `
            -BaseUri $normalizedClusterUri `
            -Path $path `
            -Body $body `
            -TimeoutSec $RequestTimeout `
            -RetryCount $(if ($isManagementCommand) { 1 } else { 3 })

        if ($Raw) {
            if ($response -is [array]) { ,$response } else { $response }
            return
        }

        ConvertFrom-XdrKustainerResponse -Response $response -Management:$isManagementCommand
    }
}
