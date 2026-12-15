function Get-XdrReportDefinition {
    <#
    .SYNOPSIS
        Lists Microsoft Defender portal report definitions and their availability.

    .DESCRIPTION
        Returns the report catalog, including report names, families, HTTP methods,
        paths, request templates, provenance, and availability reason.
        Does not connect to the portal or retrieve tenant data.

    .PARAMETER Name
        Report operation names to select. Supports wildcard patterns.

    .PARAMETER Family
        Report family to select. Supports wildcard patterns.

    .EXAMPLE
        Get-XdrReportDefinition
        Lists the historical catalog and marks definitions gated from execution.

    .EXAMPLE
        Get-XdrReportDefinition -Family Firewall
        Lists firewall report data and advanced hunting query operations.

    .OUTPUTS
        Object
        Returns report request definitions.
    #>
    [CmdletBinding()]
    param (
        [Parameter()]
        [string[]]$Name = @('*'),

        [Parameter()]
        [string]$Family = '*'
    )

    Get-XdrReportCatalog | Where-Object {
        $definition = $_
        $definition.Family -like $Family -and @($Name | Where-Object { $definition.Name -like $_ }).Count -gt 0
    } | ForEach-Object {
        $availability = 'HistoricalRead'
        $reason = 'Cataloged reporting read. Current native coverage is documented separately.'
        if ($_.Binary) {
            $availability = 'Unavailable'
            $reason = 'This operation generates a report on demand. No existing-file read contract was verified.'
        } elseif ($_.RequiredParameters) {
            $availability = 'RequiresTarget'
            $reason = 'Requires an exact target from the associated parent report. Populated drilldown was unavailable in the historical sweep.'
        }
        $_ | Add-Member -NotePropertyMembers @{ Availability = $availability; AvailabilityReason = $reason } -PassThru
    }
}