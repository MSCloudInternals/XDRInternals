function Get-XdrIsolationAllowRuleOrganization {
    <#
    .SYNOPSIS
        Resolves the Defender organization for an isolation rule operation.
    .DESCRIPTION
        Confirms that the native Defender tenant context matches the Entra tenant
        on the pinned connection and returns its canonical organization ID.
    .PARAMETER Connection
        The initialized and pinned Defender portal connection.
    .EXAMPLE
        $orgId = Get-XdrIsolationAllowRuleOrganization -Connection $connection
    .OUTPUTS
        System.String
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [pscustomobject]$Connection
    )

    # Defender's rule ownership uses OrgId, while the portal connection uses the Entra tenant ID.
    $tenantContext = Read-XdrPortalSettingsObject -Uri 'https://security.microsoft.com/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true' `
        -Connection $connection -SettingName 'tenant context' -ErrorAction Stop
    Assert-XdrPortalConnection -Connection $connection
    $guidPattern = '\A[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\z'
    $orgId = $tenantContext.OrgId
    $contextTenantId = $tenantContext.AuthInfo.TenantId
    $organization = [guid]::Empty
    if ($tenantContext.AuthInfo -isnot [System.Collections.IDictionary] -or
        $contextTenantId -isnot [string] -or -not [string]::Equals($contextTenantId, $Connection.TenantId, [StringComparison]::OrdinalIgnoreCase) -or
        $orgId -isnot [string] -or $orgId -cnotmatch $guidPattern -or
        -not [guid]::TryParseExact($orgId, 'D', [ref]$organization) -or $organization -eq [guid]::Empty) {
        throw 'The Defender tenant context did not identify the organization on the original connection.'
    }
    $orgId
}
