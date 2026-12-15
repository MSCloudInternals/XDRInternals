[CmdletBinding()]
param (
    [Parameter(Mandatory)]
    [string]$KeyFilePath,

    [Parameter(Mandatory)]
    [string]$ExpectedPrincipal,

    [Parameter(Mandatory)]
    [guid]$ExpectedTenantId,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string[]]$Name,

    [ValidateRange(1, 30)]
    [int]$Days = 30
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
Import-Module (Join-Path $PSScriptRoot '../XDRInternals/XDRInternals.psd1') -Force
$requested = foreach ($operation in $Name) {
    $definition = @(Get-XdrReportDefinition -Name $operation | Where-Object {
        [string]::Equals($_.Name, $operation, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($definition.Count -ne 1 -or $definition[0].Availability -ne 'HistoricalRead') {
        throw 'Specify an exact executable report definition that does not require a drilldown target.'
    }
    $definition[0].Name
}
try {
    Connect-XdrBySoftwarePasskey -KeyFilePath $KeyFilePath -TenantId $ExpectedTenantId.ToString('D') -ErrorAction Stop *> $null
    $context = Get-XdrTenantContext -Force
} catch {
    throw 'The approved report qualification session could not be initialized.'
}
$principalMatches = [string]::Equals($context.AuthInfo.UserName, $ExpectedPrincipal, [StringComparison]::Ordinal)
$tenantMatches = [string]::Equals($context.AuthInfo.TenantId, $ExpectedTenantId.ToString('D'), [StringComparison]::OrdinalIgnoreCase)
if (-not ($principalMatches -and $tenantMatches)) { throw 'The fresh report qualification context did not match the approved binding.' }

$to = [datetime]::UtcNow.Date
$from = $to.AddDays(-$Days)
foreach ($operation in $requested) {
    try {
        $result = Get-XdrReport -Name $operation -FromDate $from -ToDate $to -LookbackInDays $Days -Force -ErrorAction Stop
        $kind = if ($null -eq $result) { 'Null' } elseif ($result -is [array]) { 'Array' } elseif ($result -is [pscustomobject]) { 'Object' } else { 'Scalar' }
        $structuralFields = [System.Collections.Generic.HashSet[string]]::new(
            [string[]]@('value', 'items', 'rows', 'data', 'properties', 'currentPage', 'morePagesAvailable',
                '@odata.count', '@odata.nextLink', 'totalsStatistics', 'perRuleStatistics', 'DataSource', 'Summary', 'Detail'),
            [StringComparer]::Ordinal)
        $fields = if ($kind -eq 'Object') {
            @($result.PSObject.Properties.Name | Where-Object { $structuralFields.Contains($_) })
        }
        $collections = [ordered]@{}
        foreach ($field in $fields) {
            if ($result.$field -is [array]) { $collections[$field] = $result.$field.Length }
        }
        [pscustomobject]@{
            Name = $operation
            Outcome = 'ReadCompleted'
            ExactPrincipal = $principalMatches
            ExactTenant = $tenantMatches
            Shape = $kind
            ArrayCount = if ($kind -eq 'Array') { $result.Length }
            ObjectFields = @($fields)
            CollectionCounts = $collections
        }
    } catch {
        $status = if ($_.Exception -is [Microsoft.PowerShell.Commands.HttpResponseException]) { [int]$_.Exception.Response.StatusCode }
        [pscustomobject]@{
            Name = $operation
            Outcome = 'ReadFailed'
            ExactPrincipal = $principalMatches
            ExactTenant = $tenantMatches
            ExceptionType = $_.Exception.GetType().Name
            HttpStatus = $status
        }
    }
}
