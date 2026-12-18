function Get-XdrReportQueryOverrideKey {
    <#
    .SYNOPSIS
        Lists the caller-adjustable query fields in a Defender report definition.

    .DESCRIPTION
        Keeps fixed operation discriminators and the authenticated tenant bound to the definition.

    .PARAMETER Definition
        The selected report definition.

    .EXAMPLE
        Get-XdrReportQueryOverrideKey -Definition (Get-XdrReportDefinition -Name 'DeviceHealth.healthStatus')
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [pscustomobject]$Definition
    )

    foreach ($key in $Definition.Query.Keys) {
        $value = $Definition.Query[$key]
        if (($null -eq $value -and $key -cin @('id', 'parentCategory', 'activityType', 'actionMode', 'deviceClassName', 'deviceId', 'policies')) -or
            ($Definition.Name -ceq 'AttackSurfaceReductionConfiguration.configurationstates' -and $key -ceq 'asrRuleIds' -and $null -eq $value) -or
            ($Definition.Name -ceq 'WebContentFiltering.TopParentCategories' -and $key -ceq 'includeActivityChange' -and $null -eq $value) -or
            ($Definition.Family -ceq 'WebContentFiltering' -and $key -ceq 'rbacGroupIds' -and $null -eq $value) -or
            $value -cmatch '\A\{(?:FromDate|ToDate|LookbackInDays|Top)\}\z' -or
            ($Definition.Family -eq 'Identity' -and $key -ceq 'isV2')) {
            [string]$key
        }
    }
}
