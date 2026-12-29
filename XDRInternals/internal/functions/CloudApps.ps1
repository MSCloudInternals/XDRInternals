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

    .PARAMETER Connection
        Connection pinned by the calling command for the entire pipeline.

    .PARAMETER Stream
        Optional stream label for discovered app rows.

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
        [string]$DataProperty = 'data',

        [Parameter()]
        $Connection,

        [Parameter()]
        $Stream
    )

    if (-not $Connection) {
        $Connection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope -ValidateRouting
    }
    if (-not $Path.StartsWith('http', [System.StringComparison]::OrdinalIgnoreCase)) {
        $Path = "$($Connection.BaseUrl)/apiproxy/$($Path.TrimStart('/'))"
    }

    $request = @{ Uri = $Path; Method = $Method }
    if ($PSBoundParameters.ContainsKey('Body')) {
        $request.Body = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 20 -Compress }
    }

    $readOptions = @{
        Connection = $Connection
        AllowLegacyRouting = $true
        Force = $Force
        TTLMinutes = $TTLMinutes
    }
    if ($CacheKey) {
        $fingerprint = Get-XdrRequestCacheFingerprint -Method $Method -Uri $Path -Body $request.Body
        $readOptions.CacheKey = "XdrCloudAppsRequest_${fingerprint}_${DataProperty}_${TypeName}_$($GridResponse.IsPresent)"
        $readOptions.Variant = $Raw.IsPresent.ToString()
        $readOptions.EvictOnForce = $true
    }

    $readOptions.Fetch = {
        param($conn)
        # The slot handles the requested projection. Evict its sibling only after
        # renewal has validated the connection. A denial revokes both variants.
        if ($Force -and $readOptions.CacheKey) {
            $otherKey = "$($readOptions.CacheKey)/$(-not $Raw)"
            Clear-XdrCache -CacheKey $otherKey -TenantId $conn.CacheTenantId -ExactTenant
        }
        try {
            Invoke-XdrBoundPortalRead -Connection $conn @request
        } catch {
            if ($_.Exception.Message -match '^(XDR authentication changed|The cached read was superseded|The XDR connection changed)') { throw }
            $statusCode = [int]$_.Exception.Response.StatusCode
            $reasonPhrase = $_.Exception.Response.ReasonPhrase
            $detail = $_.ErrorDetails.Message
            if ([string]::IsNullOrWhiteSpace($detail)) { $detail = $_.Exception.Message }
            if ($detail -match '<html|<!doctype|var __ADALLOM_CONSTS|Page not found') {
                $detail = 'The service returned an HTML portal error page.'
            } elseif ($detail.Length -gt 500) {
                $detail = $detail.Substring(0, 500) + '...'
            }

            $statusText = if ($statusCode) { "HTTP $statusCode $reasonPhrase" } else { 'request failure' }
            $message = "Cloud Apps request failed: $($request.Method) $($request.Uri) returned $statusText. $detail"
            # Keep the original HTTP exception available to the denial handler.
            throw [InvalidOperationException]::new($message, $_.Exception)
        }
    }
    $fallback = @{}
    $readOptions.Transform = {
        param($response)
        if ($response -is [string] -and -not [string]::IsNullOrWhiteSpace($response)) {
            try { $response = $response | ConvertFrom-Json -ErrorAction Stop }
            catch {
                # A null transform releases the cache slot without publishing the text.
                $fallback.Text = $response
                return $null
            }
        }
        if ($Raw) { return ,$response }
        $result = Select-XdrCloudAppsData -Response $response -DataProperty $DataProperty
        if ($GridResponse -and $null -ne $result) {
            return ,@(ConvertFrom-XdrCloudAppsResponse -InputObject $result -TypeName $TypeName)
        }
        return ,$result
    }

    # Emit fallback text only after the reader checks the connection. Tag only parsed records.
    Invoke-XdrPortalRead @readOptions | ForEach-Object {
        if ($null -ne $fallback.Text) {
            $fallback.Text
        } elseif ($TypeName -and -not $Raw) {
            Add-XdrCloudAppsTypeName -InputObject $_ -TypeName $TypeName -Stream $Stream
        } else {
            ,$_
        }
    }
}

function Select-XdrCloudAppsData {
    <#
    .SYNOPSIS
        Selects a Cloud Apps envelope property without enumerating arrays.
    .DESCRIPTION
        Discovery and policy endpoints can return an object with a null data
        field alongside the actual response. Keep that object when requested.
    .EXAMPLE
        Select-XdrCloudAppsData -Response $response -KeepNullEnvelope
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param($Response, [string]$DataProperty = 'data', [switch]$KeepNullEnvelope)

    if ($null -ne $Response -and $DataProperty -and ($Response.PSObject.Properties[$DataProperty] -or
        ($Response -is [System.Collections.IDictionary] -and $Response.Contains($DataProperty)))) {
        if (-not $KeepNullEnvelope -or $null -ne $Response.$DataProperty) {
            return ,$Response.$DataProperty
        }
    }
    return ,$Response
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

    .PARAMETER DiscoveryRow
        Preserve nulls and the native types of scalar discovery results.

    .PARAMETER Stream
        Label rows when a query spans multiple streams.

    .EXAMPLE
        $items | Add-XdrCloudAppsTypeName -TypeName XdrCloudAppsActivity

        Tags activity objects for formatting.
    #>
    [CmdletBinding()]
    [OutputType([System.Array])]
    param(
        [Parameter(ValueFromPipeline)]
        [AllowNull()]
        [object]$InputObject,

        [Parameter(Mandatory)]
        [string]$TypeName,

        [switch]$DiscoveryRow,
        $Stream
    )

    process {
        if ($null -eq $InputObject) {
            if ($DiscoveryRow) { return $null }
            return
        }
        $scalar = $InputObject -is [string] -or $InputObject -is [ValueType]
        if (-not ($DiscoveryRow -and $scalar) -and $InputObject.PSObject.TypeNames[0] -ne $TypeName) {
            $InputObject.PSObject.TypeNames.Insert(0, $TypeName)
        }
        if ($Stream) {
            Add-Member -InputObject $InputObject -NotePropertyName SourceStreamId -NotePropertyValue $Stream._id -Force
            Add-Member -InputObject $InputObject -NotePropertyName SourceStreamName -NotePropertyValue $Stream.displayName -Force
        }
        # A discovery row can itself be an array.
        ,$InputObject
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

    .PARAMETER Connection
        Connection pinned by the calling command.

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
        [switch]$Force,

        [Parameter()]
        $Connection
    )

    $available = [System.Collections.Generic.List[string]]::new()
    $selection = @{ Found = $false }
    Invoke-XdrCloudAppsRequest -Connection $Connection `
        -Path '/mcas/cas/api/discovery/streams/' `
        -TypeName 'XdrCloudAppsConfigurationDiscoveryStream' `
        -DataProperty 'streams' `
        -CacheKey 'XdrCloudAppsConfigurationDiscoveryStream' `
        -TTLMinutes 15 `
        -Force:$Force | ForEach-Object {
            if ($StreamId) {
                $available.Add("$($_.displayName) ($($_._id))")
                $match = $_._id -eq $StreamId
            } else {
                $available.Add($_.displayName)
                $match = -not $StreamName -or $_.displayName -like $StreamName
            }
            if ($match) {
                $selection.Found = $true
                $_
            }
        }

    if (-not $available.Count) {
        Write-Error "No discovery streams found. Ensure Cloud Discovery is configured in your tenant."
    } elseif (-not $selection.Found -and $StreamId) {
        Write-Error "Stream ID '$StreamId' not found. Available streams: $($available -join ', ')"
    } elseif (-not $selection.Found) {
        Write-Error "No streams found matching '$StreamName'. Available streams: $($available -join ', ')"
    }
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
