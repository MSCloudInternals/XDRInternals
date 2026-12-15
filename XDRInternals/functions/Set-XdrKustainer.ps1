function Set-XdrKustainer {
    <#
    .SYNOPSIS
        Configures the local Kusto emulator connection used by Export-XdrKustainer.

    .DESCRIPTION
        Validates and stores an unauthenticated endpoint and database for a local Kusto emulator
        (Kustainer). Uses a loopback endpoint for inline exports and queries.

    .PARAMETER ClusterUri
        Loopback HTTP or HTTPS endpoint, such as http://localhost:8080.

    .PARAMETER Database
        The emulator database to use.

    .PARAMETER Confirm
        Prompts for confirmation before changing the stored connection.

    .PARAMETER WhatIf
        Shows what would happen without changing the stored connection.

    .EXAMPLE
        Set-XdrKustainer -ClusterUri 'http://localhost:8080' -Database 'NetDefaultDB'

        Configures Kustainer for inline exports.

    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)]
        [Alias('Endpoint')]
        [uri]$ClusterUri,

        [Parameter(Mandatory)]
        [ValidatePattern('\A(?-i:[A-Za-z_][A-Za-z0-9_]{0,127})\z')]
        [string]$Database
    )

    process {
        $normalizedClusterUri = Resolve-XdrKustainerEndpoint -ClusterUri $ClusterUri
        if (-not $PSCmdlet.ShouldProcess("$Database at $($normalizedClusterUri.AbsoluteUri)", 'Configure Kustainer connection')) {
            return
        }

        $response = Invoke-XdrKustainerManagementCommand -ClusterUri $normalizedClusterUri -Database $Database -Command '.show tables'
        $null = ConvertFrom-XdrKustainerResponse -Response $response -Management

        $script:KustainerConnection = [pscustomobject]@{
            ClusterUri                = $normalizedClusterUri
            Database                  = $Database
        }

        Write-Verbose "Configured Kustainer connection for database '$Database' using '$($normalizedClusterUri.AbsoluteUri)'."
    }
}
