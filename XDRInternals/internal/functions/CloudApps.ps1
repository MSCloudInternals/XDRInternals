function Invoke-XdrCloudAppsRequest {
    <#
    .SYNOPSIS
        Invokes a Defender for Cloud Apps API request.

    .DESCRIPTION
        Internal helper that builds Cloud Apps apiproxy URLs, applies optional caching,
        unwraps common response envelopes, and assigns PSTypeNames to returned objects.

    .PARAMETER Path
        Absolute URL or apiproxy-relative API path.

    .PARAMETER Method
        HTTP method to use for the request.

    .PARAMETER Body
        Optional request body. Non-string values are converted to JSON.

    .PARAMETER TypeName
        PSTypeName to assign to returned objects.

    .PARAMETER CacheKey
        Optional cache key for cached responses.

    .PARAMETER TTLMinutes
        Cache lifetime in minutes.

    .PARAMETER Force
        Bypasses and clears a matching cached value.

    .PARAMETER Raw
        Returns the raw selected response instead of applying conversion or type names.

    .PARAMETER GridResponse
        Converts Cloud Apps grid responses with columns and rows into objects.

    .PARAMETER DataProperty
        Response property to unwrap before returning data.

    .EXAMPLE
        Invoke-XdrCloudAppsRequest -Path /mcas/cas/api/v1/settings/ -TypeName XdrCloudAppsConfigurationSettings

        Retrieves Cloud Apps settings and applies a type name.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter()]
        [ValidateSet('Get', 'Post', 'Put', 'Delete')]
        [string]$Method = 'Get',

        [Parameter()]
        [object]$Body,

        [Parameter()]
        [string]$TypeName,

        [Parameter()]
        [string]$CacheKey,

        [Parameter()]
        [Int32]$TTLMinutes = 5,

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [switch]$Raw,

        [Parameter()]
        [switch]$GridResponse,

        [Parameter()]
        [string]$DataProperty = 'data'
    )

    if (-not $Path.StartsWith('http', [System.StringComparison]::OrdinalIgnoreCase)) {
        if (-not $Path.StartsWith('/')) {
            $Path = "/$Path"
        }
        $Path = "https://security.microsoft.com/apiproxy$Path"
    }

    $requestParams = @{
        Uri         = $Path
        Method      = $Method
        ContentType = 'application/json'
        WebSession  = $script:session
        Headers     = $script:headers
        ErrorAction = 'Stop'
    }

    if ($PSBoundParameters.ContainsKey('Body')) {
        $requestParams.Body = if ($Body -is [string]) {
            $Body
        }
        else {
            $Body | ConvertTo-Json -Depth 20 -Compress
        }
    }

    if ($CacheKey) {
        $fingerprint = Get-XdrRequestCacheFingerprint -Method $Method -Uri $Path -Body $requestParams.Body
        $baseKey = "XdrCloudAppsRequest_${fingerprint}_${DataProperty}_${TypeName}_$($GridResponse.IsPresent)"
        # Both projections must observe an explicit refresh.
        if ($Force) {
            Clear-XdrCache -CacheKey "${baseKey}_True" -ErrorAction SilentlyContinue
            Clear-XdrCache -CacheKey "${baseKey}_False" -ErrorAction SilentlyContinue
        }
        $CacheKey = "${baseKey}_$($Raw.IsPresent)"
        $cachedValue = Get-XdrCache -CacheKey $CacheKey -ErrorAction SilentlyContinue
        if (-not $Force -and $cachedValue -and $cachedValue.NotValidAfter -gt (Get-Date)) {
            $cachedResult = $cachedValue.Value
            if (-not $Raw -and $GridResponse) {
                return ConvertFrom-XdrCloudAppsResponse -InputObject $cachedResult -TypeName $TypeName
            }
            if (-not $Raw -and $TypeName) {
                return $cachedResult | Add-XdrCloudAppsTypeName -TypeName $TypeName
            }
            return $cachedResult
        }
    }

    try {
        $response = Invoke-RestMethod @requestParams
    }
    catch {
        $statusCode = $null
        $reasonPhrase = $null
        if ($_.Exception.Response) {
            $statusCode = [int]$_.Exception.Response.StatusCode
            $reasonPhrase = $_.Exception.Response.ReasonPhrase
        }

        $detail = $_.ErrorDetails.Message
        if ([string]::IsNullOrWhiteSpace($detail)) {
            $detail = $_.Exception.Message
        }
        elseif ($detail -match '<html|<!doctype|var __ADALLOM_CONSTS|Page not found') {
            $detail = 'The service returned an HTML portal error page.'
        }
        elseif ($detail.Length -gt 500) {
            $detail = $detail.Substring(0, 500) + '...'
        }

        $statusText = if ($statusCode) { "HTTP $statusCode $reasonPhrase" } else { 'request failure' }
        throw "Cloud Apps request failed: $Method $Path returned $statusText. $detail"
    }
    if ($response -is [string] -and -not [string]::IsNullOrWhiteSpace($response)) {
        try {
            $response = $response | ConvertFrom-Json
        }
        catch {
            return $response
        }
    }

    $result = if (-not $Raw -and $DataProperty -and $response.PSObject.Properties[$DataProperty]) {
        $response.$DataProperty
    }
    else {
        $response
    }

    if ($CacheKey -and $null -ne $result) {
        Set-XdrCache -CacheKey $CacheKey -Value $result -TTLMinutes $TTLMinutes
    }

    if ($Raw) {
        return $result
    }

    if ($GridResponse) {
        return ConvertFrom-XdrCloudAppsResponse -InputObject $result -TypeName $TypeName
    }

    if ($TypeName) {
        return $result | Add-XdrCloudAppsTypeName -TypeName $TypeName
    }

    return $result
}

function ConvertFrom-XdrCloudAppsResponse {
    <#
    .SYNOPSIS
        Transforms Cloud Apps API responses from grid/table format to PowerShell objects.

    .DESCRIPTION
        Converts Microsoft Defender for Cloud Apps API responses that use the
        properties.columns/properties.rows structure into proper PowerShell objects.
        This flattens the data structure to make it more PowerShell-friendly.

        The raw API returns data like:
        @{
            type = "itemsResponse"
            properties = @{
                columns = @("col1", "col2", "col3")
                rows = @(
                    @("val1", "val2", "val3"),
                    @("val4", "val5", "val6")
                )
                paging = @{ continuationToken = "..." }
            }
        }

        This function transforms it to:
        @(
            @{ col1 = "val1"; col2 = "val2"; col3 = "val3" },
            @{ col1 = "val4"; col2 = "val5"; col3 = "val6" }
        )

    .PARAMETER InputObject
        The raw API response object to transform. Can be a single object or array.

    .PARAMETER TypeName
        Optional PSTypeName to assign to transformed objects for custom formatting.

    .EXAMPLE
        $raw = Get-XdrCloudAppsAiAgent -Raw
        $transformed = ConvertFrom-XdrCloudAppsResponse -InputObject $raw

    .NOTES
        TODO: Automatic pagination support - when .properties.paging.continuationToken exists,
        implement logic to automatically fetch additional pages and aggregate all results.
        This will be added once testable data with pagination is available.
    #>
    [OutputType([object[]])]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [object]$InputObject,

        [Parameter()]
        [string]$TypeName
    )

    process {
        # If input is null, return null
        if ($null -eq $InputObject) {
            return $null
        }

        # Check if this object has the properties.columns/rows structure
        if ($InputObject.PSObject.Properties['properties'] -and
            $InputObject.properties.PSObject.Properties['columns'] -and
            $InputObject.properties.PSObject.Properties['rows']) {

            $columns = $InputObject.properties.columns
            $rows = $InputObject.properties.rows

            # If no rows, return empty array
            if ($null -eq $rows -or $rows.Count -eq 0) {
                return @()
            }

            # Transform each row into an object
            $transformedObjects = foreach ($row in $rows) {
                $obj = [ordered]@{}

                for ($i = 0; $i -lt $columns.Count; $i++) {
                    # Column can be a string or an object with 'id' property
                    $columnName = if ($columns[$i] -is [string]) {
                        $columns[$i]
                    } elseif ($columns[$i].PSObject.Properties['id']) {
                        $columns[$i].id
                    } else {
                        "Column$i"
                    }

                    $value = if ($i -lt $row.Count) { $row[$i] } else { $null }
                    $obj[$columnName] = $value
                }

                $psObj = [PSCustomObject]$obj

                # Add TypeName if specified
                if ($TypeName) {
                    $psObj.PSObject.TypeNames.Insert(0, $TypeName)
                }

                $psObj
            }

            return $transformedObjects
        }

        # If it doesn't have the expected structure, return as-is
        # This handles objects that don't need transformation (like Schema responses)
        if ($TypeName -and $InputObject.PSObject.TypeNames[0] -ne $TypeName) {
            $InputObject.PSObject.TypeNames.Insert(0, $TypeName)
        }

        return $InputObject
    }
}

function Add-XdrCloudAppsTypeName {
    <#
    .SYNOPSIS
        Adds a Cloud Apps PSTypeName to objects.

    .DESCRIPTION
        Adds a PSTypeName to one or more Cloud Apps response objects so default formatting can apply.

    .PARAMETER InputObject
        Object to tag with the provided type name.

    .PARAMETER TypeName
        PSTypeName to insert at the front of the object's type name list.

    .EXAMPLE
        $items | Add-XdrCloudAppsTypeName -TypeName XdrCloudAppsActivity

        Tags activity objects for formatting.
    #>
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline)]
        [AllowNull()]
        [object]$InputObject,

        [Parameter(Mandatory)]
        [string]$TypeName
    )

    process {
        foreach ($item in $InputObject) {
            if ($null -eq $item) {
                continue
            }

            if ($item.PSObject.TypeNames[0] -ne $TypeName) {
                $item.PSObject.TypeNames.Insert(0, $TypeName)
            }

            $item
        }
    }
}

function Get-XdrCloudAppsDiscoveryStream {
    <#
    .SYNOPSIS
        Internal function to get discovery streams by ID, name pattern, or return all streams.

    .DESCRIPTION
        Gets discovery streams for use by grouped Cloud Apps discovery commands.
        Supports explicit StreamId, wildcard StreamName matching, or returning all streams when neither
        is specified.

    .PARAMETER StreamId
        Explicit stream ID to use. If specified, validates the stream exists.

    .PARAMETER StreamName
        Stream name pattern supporting wildcards. If specified, returns matching streams.

    .PARAMETER Force
        Forces refresh of the streams cache.

    .EXAMPLE
        Get-XdrCloudAppsDiscoveryStream
        Returns all available discovery streams.

    .EXAMPLE
        Get-XdrCloudAppsDiscoveryStream -StreamId "12345678901234567890"
        Returns the stream with the specified ID.

    .EXAMPLE
        Get-XdrCloudAppsDiscoveryStream -StreamName "Defender*"
        Returns all streams whose display name matches the wildcard pattern.

    .OUTPUTS
        Returns an array of stream objects, each containing _id and displayName properties.
    #>
    [CmdletBinding()]
    [OutputType([System.Object[]])]
    param (
        [Parameter()]
        [string]$StreamId,

        [Parameter()]
        [string]$StreamName,

        [Parameter()]
        [switch]$Force
    )

    $allStreams = Invoke-XdrCloudAppsRequest `
        -Path '/mcas/cas/api/discovery/streams/' `
        -TypeName 'XdrCloudAppsConfigurationDiscoveryStream' `
        -DataProperty 'streams' `
        -CacheKey 'XdrCloudAppsConfigurationDiscoveryStream' `
        -TTLMinutes 15 `
        -Force:$Force

    if (-not $allStreams) {
        Write-Error "No discovery streams found. Ensure Cloud Discovery is configured in your tenant."
        return @()
    }

    # If explicit StreamId provided, validate and return it
    if ($PSBoundParameters.ContainsKey('StreamId') -and $StreamId) {
        $stream = $allStreams | Where-Object { $_._id -eq $StreamId }
        if (-not $stream) {
            $availableStreams = ($allStreams | ForEach-Object { "$($_.displayName) ($_._id)" }) -join ', '
            Write-Error "Stream ID '$StreamId' not found. Available streams: $availableStreams"
            return @()
        }
        return @($stream)
    }

    # If StreamName provided, filter by name pattern (supports wildcards)
    if ($PSBoundParameters.ContainsKey('StreamName') -and $StreamName) {
        $matchingStreams = $allStreams | Where-Object { $_.displayName -like $StreamName }
        if (-not $matchingStreams) {
            $availableNames = ($allStreams | ForEach-Object { $_.displayName }) -join ', '
            Write-Error "No streams found matching '$StreamName'. Available streams: $availableNames"
            return @()
        }
        return @($matchingStreams)
    }

    # Return all streams
    return @($allStreams)
}

function Get-XdrCloudAppsActivityThreatScore {
    <#
    .SYNOPSIS
        Retrieves Cloud Apps activity threat scores.

    .DESCRIPTION
        Internal helper that retrieves threat score details for activity record identifiers.

    .PARAMETER RecordIds
        Activity record identifiers.

    .PARAMETER StartDate
        Start of the score lookup range.

    .PARAMETER EndDate
        End of the score lookup range.

    .EXAMPLE
        Get-XdrCloudAppsActivityThreatScore -RecordIds @("record-id") -StartDate (Get-Date).AddDays(-1) -EndDate (Get-Date)

        Retrieves threat scores for a record.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string[]]$RecordIds,

        [Parameter(Mandatory)]
        [datetime]$StartDate,

        [Parameter(Mandatory)]
        [datetime]$EndDate
    )

    $body = @{
        recordIds = $RecordIds
        startDate = [long]($StartDate.ToUniversalTime() - [datetime]'1970-01-01').TotalMilliseconds
        endDate   = [long]($EndDate.ToUniversalTime() - [datetime]'1970-01-01').TotalMilliseconds
    }

    Invoke-XdrCloudAppsRequest -Path '/mcas/cas/api/v1/activities/get_activities_threat_scores/' -Method Post -Body $body -Raw
}
