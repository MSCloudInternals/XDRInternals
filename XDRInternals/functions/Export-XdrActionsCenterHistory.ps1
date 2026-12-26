function Export-XdrActionsCenterHistory {
    <#
    .SYNOPSIS
        Exports Microsoft Defender XDR Action Center history to CSV.

    .DESCRIPTION
        Saves the original CSV bytes from the Microsoft Defender XDR Action Center with options to filter by date range, sort, and paginate the results.

    .PARAMETER SortByField
        The field to sort actions by. Valid values are: InvestigationId, ApprovalId, ActionType, EntityType, Asset, Decision, DecidedBy, ActionSource, Status, ActionUpdateTime. Defaults to 'ActionUpdateTime'.

    .PARAMETER SortOrder
        The sort order for results. Valid values are 'Ascending' or 'Descending'. Defaults to 'Descending'.

    .PARAMETER PageIndex
        The page index for pagination. Defaults to 1.

    .PARAMETER PageSize
        The page size sent to the export endpoint. The portal may return more rows. Defaults to 9.

    .PARAMETER ToDate
        The end date for the history query. Defaults to current time.

    .PARAMETER FromDate
        The start date for the history query. Defaults to 6 months before ToDate.

    .PARAMETER Type
        Action Center dataset. Defaults to history.

    .PARAMETER Months
        Months before ToDate to include. Defaults to six. Mutually exclusive with FromDate.

    .PARAMETER Path
        Destination CSV file. Missing parent directories are created.

    .PARAMETER Force
        Replace an existing file after downloading the CSV.

    .PARAMETER PassThru
        Return the saved FileInfo.

    .PARAMETER WhatIf
        Show the destination without requesting or writing the export.

    .PARAMETER Confirm
        Prompt before requesting and saving the CSV.

    .EXAMPLE
        Export-XdrActionsCenterHistory -Path ./history.csv

    .EXAMPLE
        Export-XdrActionsCenterHistory -Months 1 -Path ./history.csv -Force -PassThru

    .OUTPUTS
        System.IO.FileInfo
    #>
    [CmdletBinding(DefaultParameterSetName = 'Months', SupportsShouldProcess)]
    [OutputType([System.IO.FileInfo])]
    param (
        [Parameter(Mandatory)]
        [Alias('OutFile')]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Type = 'history',

        [Parameter()]
        [ValidateSet("InvestigationId", "ApprovalId", "ActionType", "EntityType", "Asset", "Decision", "DecidedBy", "ActionSource", "Status", "ActionUpdateTime")]
        [string]$SortByField = "ActionUpdateTime",

        [Parameter()]
        [ValidateSet("Ascending", "Descending")]
        [string]$SortOrder = "Descending",

        [Parameter()]
        [ValidateRange(1, 2147483647)]
        [int]$PageIndex = 1,

        [Parameter()]
        [ValidateRange(1, 2147483647)]
        [int]$PageSize = 9,

        [Parameter()]
        [datetime]$ToDate = (Get-Date),

        [Parameter(ParameterSetName = 'FromDate')]
        [datetime]$FromDate,

        [Parameter(ParameterSetName = 'Months')]
        [ValidateRange(1, 2147483647)]
        [int]$Months = 6,

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [switch]$PassThru
    )

    process {
        $provider = $drive = $null
        $outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
        if ($provider.Name -ne 'FileSystem') { throw 'Path must use the FileSystem provider.' }
        if ([IO.Directory]::Exists($outputPath)) { throw 'Path resolves to a directory.' }
        if ([IO.Path]::GetExtension($outputPath) -ine '.csv') { throw 'Path must have a .csv extension.' }
        $replace = [IO.File]::Exists($outputPath)
        if ($replace -and -not $Force) { throw 'File already exists. Use -Force to replace it.' }

        # Translate friendly SortByField names to internal field names
        $sortFieldMap = @{
            "InvestigationId"  = "investigationId"
            "ApprovalId"       = "bulkId"
            "ActionType"       = "actionType"
            "EntityType"       = "entityType"
            "Asset"            = "computerName"
            "Decision"         = "actionDecision"
            "DecidedBy"        = "decidedBy"
            "ActionSource"     = "actionSource"
            "Status"           = "actionStatus"
            "ActionUpdateTime" = "eventTime"
        }
        $internalSortField = $sortFieldMap[$SortByField]

        # Calculate the actual from date based on parameter set
        if ($PSCmdlet.ParameterSetName -eq 'Months') {
            $calculatedFromDate = $ToDate.AddMonths(-$Months)
        } else {
            $calculatedFromDate = $FromDate
        }

        # Convert dates to ISO 8601 format with milliseconds
        $toDateString = $ToDate.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", [cultureinfo]::InvariantCulture)
        $fromDateString = $calculatedFromDate.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", [cultureinfo]::InvariantCulture)

        # Build the URI with query parameters
        $queryParams = @(
            "sortByField=$([System.Uri]::EscapeDataString($internalSortField))"
            "sortOrder=$([System.Uri]::EscapeDataString($SortOrder))"
            "type=$([uri]::EscapeDataString($Type))"
            "pageIndex=$PageIndex"
            "pageSize=$PageSize"
            "toDate=$([System.Uri]::EscapeDataString($toDateString))"
            "fromDate=$([System.Uri]::EscapeDataString($fromDateString))"
        )
        if ($calculatedFromDate.ToUniversalTime() -ge $ToDate.ToUniversalTime()) {
            throw 'FromDate must precede ToDate.'
        }
        if (-not $PSCmdlet.ShouldProcess($outputPath, 'Export Action Center history')) { return }

        $connection = Initialize-XdrCollectionReadConnection
        $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/actionCenter/actioncenterui/history-actions/export?$($queryParams -join '&')"
        $response = Invoke-XdrPortalRequest -Uri $uri -Method Get -ContentType 'application/json' -RawResponse -WebSession $connection.Session -Headers $connection.Headers.Clone() -ErrorAction Stop
        Assert-XdrPortalConnection -Connection $connection
        if ($response.StatusCode -ne 200 -or [string]$response.Headers['Content-Type'] -notmatch '^text/csv(?:\s*;|$)' -or
            $response.RawContentStream.Length -le 0) {
            throw 'Expected a non-empty CSV response from Action Center.'
        }

        # Stage beside the destination so publication stays on the same filesystem.
        $directory = [IO.Path]::GetDirectoryName($outputPath)
        $null = [IO.Directory]::CreateDirectory($directory)
        $temporary = [IO.Path]::Combine($directory, [IO.Path]::GetRandomFileName())
        $file = [IO.File]::Open($temporary, 'CreateNew', 'Write', 'None')
        try {
            try {
                $response.RawContentStream.Position = 0
                $response.RawContentStream.CopyTo($file)
            } finally {
                $file.Dispose()
            }
            if ($replace) {
                [IO.File]::Replace($temporary, $outputPath, [NullString]::Value)
            } else {
                [IO.File]::Move($temporary, $outputPath)
            }
        } finally {
            [IO.File]::Delete($temporary)
        }
        if ($PassThru) { return [IO.FileInfo]::new($outputPath) }
    }
}
