function Get-XdrCloudAppsDiscovery {
    <#
    .SYNOPSIS
        Retrieves Cloud Discovery data from Microsoft Defender for Cloud Apps.

    .DESCRIPTION
        Gets Cloud Discovery data from Microsoft Defender for Cloud Apps. This consolidated
        cmdlet provides access to discovery data types including categories, entities,
        top rankings, locations, constants, unsanctioned apps, and user deanonymization
        through a single interface. This function includes caching support to reduce API calls.

        When no StreamId or StreamName is specified for types that require streams, queries
        ALL available discovery streams and includes StreamId/StreamName properties on each result.

    .PARAMETER Type
        The type of discovery data to retrieve. Valid values are:
        - Category: App category definitions (no StreamId required)
        - CategoryStat: Category statistics with traffic/user data
        - Constant: Discovery constants and enumerations (no StreamId required)
        - Entity: Entities (IP, Machine, User, Resource) - use with -EntityType
        - Location: Discovery service locations (no StreamId required)
        - Top: Top apps, categories, or entities - use with -TopType
        - UnsanctionedApp: Apps marked as unsanctioned/blocked

    .PARAMETER ListStreams
        When specified, lists all available discovery streams. Useful for discovering
        stream IDs and names before querying data.

    .PARAMETER DeanonymizeUser
        When specified, deanonymizes Cloud Discovery usernames using the provided
        justification text.

    .PARAMETER Usernames
        One or more anonymized Cloud Discovery usernames to deanonymize.

    .PARAMETER Justification
        Required justification for deanonymizing Cloud Discovery usernames.

    .PARAMETER StreamId
        The ID of the discovery stream to query. If not specified for types that require it,
        queries all available streams.
        Accepts pipeline input from Get-XdrCloudAppsConfiguration -Type DiscoveryStream via the _id property.

    .PARAMETER StreamName
        The name of the discovery stream to query. Supports wildcards (e.g., "Defender*").
        If not specified along with StreamId, queries all available streams for types that require it.

    .PARAMETER EntityType
        Required when Type is Entity. Specifies the entity type to retrieve.
        Valid values are: IP, Machine, User, Resource

    .PARAMETER TopType
        Required when Type is Top. Specifies what top data to retrieve.
        Valid values are: App, Category, Entity (use with -TopEntityField)

    .PARAMETER TopEntityField
        Required when Type is Top and TopType is Entity. Specifies the entity field.
        Valid values are: users, machines, ipAddresses

    .PARAMETER Timeframe
        The number of days to include in the results. Default is 30 days.
        Applies to CategoryStat, Entity, Top, and UnsanctionedApp types.

    .PARAMETER AppId
        Optional app ID to filter entities by a specific application.
        Only applies to Entity type (not Resource EntityType).

    .PARAMETER Limit
        Maximum number of results to return. Applies to Entity and Top types.

    .PARAMETER Skip
        Number of results to skip for pagination. Applies to Entity type.

    .PARAMETER Offset
        Number of results to skip for pagination. Applies to Top type.

    .PARAMETER SortField
        The field to sort results by. Applies to Entity type. Default is "lastSeen".

    .PARAMETER SortDirection
        The sort direction. Valid values are "asc" or "desc". Default is "desc".

    .PARAMETER Filters
        A hashtable of filters to apply to the query. Applies to Entity type.

    .PARAMETER CategoryFilter
        Filter top apps to a specific category. Only applies to Top type with TopType App.

    .PARAMETER Metric
        The metric used to rank results. Valid values are traffic, users, transactions, upload.
        Applies to Top type with TopType App or Category. Default is traffic.

    .PARAMETER LocationType
        The type of location to retrieve. Valid values are "hq", "branch", or "".
        Only applies to Location type. Default is "hq".

    .PARAMETER Search
        A search string to filter locations. Only applies to Location type.

    .PARAMETER LocationId
        A specific location ID to retrieve. Only applies to Location type.

    .PARAMETER ExcludeSanctioned
        Excludes sanctioned apps. Only applies to Top type with TopType Category.

    .PARAMETER ExcludeUnsanctioned
        Excludes unsanctioned apps. Only applies to Top type with TopType Category.

    .PARAMETER ExcludeOther
        Excludes apps with no sanction status. Only applies to Top type with TopType Category.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Get-XdrCloudAppsDiscovery -ListStreams
        Lists all available discovery streams.

    .EXAMPLE
        Get-XdrCloudAppsDiscovery -DeanonymizeUser -Usernames "User_aaaaaabbbbb=" -Justification "Incident response investigation"
        Deanonymizes a Cloud Discovery username.

    .EXAMPLE
        Get-XdrCloudAppsDiscovery -Type Category
        Retrieves all app category definitions.

    .EXAMPLE
        Get-XdrCloudAppsDiscovery -Type Constant
        Retrieves discovery constants and enumerations.

    .EXAMPLE
        Get-XdrCloudAppsDiscovery -Type Location -LocationType branch
        Retrieves branch office locations.

    .EXAMPLE
        Get-XdrCloudAppsDiscovery -Type CategoryStat
        Retrieves category statistics from ALL streams (includes stream context on results).

    .EXAMPLE
        Get-XdrCloudAppsDiscovery -Type CategoryStat -StreamName "Defender*"
        Retrieves category statistics from streams matching the wildcard pattern.

    .EXAMPLE
        Get-XdrCloudAppsDiscovery -Type Entity -EntityType IP
        Retrieves discovered IP addresses from ALL streams.

    .EXAMPLE
        Get-XdrCloudAppsDiscovery -Type Entity -StreamId "64a75731967076e7d6bd00ea" -EntityType User -Limit 50
        Retrieves up to 50 discovered users from a specific stream.

    .EXAMPLE
        Get-XdrCloudAppsDiscovery -Type Top -TopType App
        Retrieves top discovered apps from ALL streams.

    .EXAMPLE
        Get-XdrCloudAppsDiscovery -Type Top -StreamName "Defender-managed endpoints" -TopType Entity -TopEntityField users
        Retrieves top users by app usage from a specific stream.

    .EXAMPLE
        Get-XdrCloudAppsDiscovery -Type UnsanctionedApp
        Retrieves apps marked as unsanctioned from ALL streams.

    .EXAMPLE
        Get-XdrCloudAppsConfiguration -Type DiscoveryStream | Get-XdrCloudAppsDiscovery -Type Entity -EntityType Machine
        Retrieves discovered machines from all streams via pipeline.

    .OUTPUTS
        Returns discovery data objects based on the Type parameter. Each type returns
        appropriately typed objects (XdrCloudAppsDiscoveryCategory, XdrCloudAppsDiscoveryEntity, etc.)
        When querying multiple streams, includes SourceStreamId and SourceStreamName properties.

        XdrCloudAppsConfigurationDiscoveryStream[]
        When -ListStreams is specified, returns available discovery streams.

        XdrCloudAppsDiscoveryDeanonymizedUser[]
        When -DeanonymizeUser is specified, returns deanonymized Cloud Discovery usernames.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'ListStreams', Justification = 'Parameter used for parameter set selection')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'DeanonymizeUser', Justification = 'Parameter used for parameter set selection')]
    [CmdletBinding(DefaultParameterSetName = 'Default')]
    param (
        [Parameter(ParameterSetName = 'Default', Mandatory = $true)]
        [ValidateSet("Category", "CategoryStat", "Constant", "Entity", "Location", "Top", "UnsanctionedApp")]
        [string]$Type,

        [Parameter(ParameterSetName = 'ListStreams', Mandatory = $true)]
        [switch]$ListStreams,

        [Parameter(ParameterSetName = 'DeanonymizeUser', Mandatory = $true)]
        [switch]$DeanonymizeUser,

        [Parameter(ParameterSetName = 'DeanonymizeUser', Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Username')]
        [ValidateNotNullOrEmpty()]
        [string[]]$Usernames,

        [Parameter(ParameterSetName = 'DeanonymizeUser', Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$Justification,

        [Parameter(ParameterSetName = 'Default', ValueFromPipelineByPropertyName = $true)]
        [Alias('_id')]
        [string]$StreamId,

        [Parameter(ParameterSetName = 'Default')]
        [SupportsWildcards()]
        [string]$StreamName,

        [Parameter(ParameterSetName = 'Default')]
        [ValidateSet("IP", "Machine", "User", "Resource")]
        [string]$EntityType,

        [Parameter(ParameterSetName = 'Default')]
        [ValidateSet("App", "Category", "Entity")]
        [string]$TopType,

        [Parameter(ParameterSetName = 'Default')]
        [ValidateSet("users", "machines", "ipAddresses")]
        [string]$TopEntityField,

        [Parameter(ParameterSetName = 'Default')]
        [ValidateRange(1, 365)]
        [int]$Timeframe = 30,

        [Parameter(ParameterSetName = 'Default')]
        [int]$AppId,

        [Parameter(ParameterSetName = 'Default')]
        [ValidateRange(1, 1000)]
        [int]$Limit,

        [Parameter(ParameterSetName = 'Default')]
        [ValidateRange(0, 2147483647)]
        [int]$Skip = 0,

        [Parameter(ParameterSetName = 'Default')]
        [ValidateRange(0, 2147483647)]
        [int]$Offset = 0,

        [Parameter(ParameterSetName = 'Default')]
        [string]$SortField = "lastSeen",

        [Parameter(ParameterSetName = 'Default')]
        [ValidateSet("asc", "desc")]
        [string]$SortDirection = "desc",

        [Parameter(ParameterSetName = 'Default')]
        [hashtable]$Filters = @{},

        [Parameter(ParameterSetName = 'Default')]
        [string]$CategoryFilter = "all",

        [Parameter(ParameterSetName = 'Default')]
        [ValidateSet("traffic", "users", "transactions", "upload")]
        [string]$Metric = "traffic",

        [Parameter(ParameterSetName = 'Default')]
        [ValidateSet("hq", "branch", "")]
        [string]$LocationType = "hq",

        [Parameter(ParameterSetName = 'Default')]
        [string]$Search = "",

        [Parameter(ParameterSetName = 'Default')]
        [string]$LocationId = "",

        [Parameter(ParameterSetName = 'Default')]
        [switch]$ExcludeSanctioned,

        [Parameter(ParameterSetName = 'Default')]
        [switch]$ExcludeUnsanctioned,

        [Parameter(ParameterSetName = 'Default')]
        [switch]$ExcludeOther,

        [Parameter()]
        [switch]$Force
    )

    begin {
        $connection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope -ValidateRouting
        $usernamesToDeanonymize = [System.Collections.Generic.List[string]]::new()

        if ($PSCmdlet.ParameterSetName -eq 'Default') {
            # Validate EntityType is provided when Type is Entity
            if ($Type -eq "Entity" -and -not $PSBoundParameters.ContainsKey('EntityType')) {
                throw "The -EntityType parameter is required when -Type is 'Entity'. Valid values are: IP, Machine, User, Resource"
            }

            # Validate TopType is provided when Type is Top
            if ($Type -eq "Top" -and -not $PSBoundParameters.ContainsKey('TopType')) {
                throw "The -TopType parameter is required when -Type is 'Top'. Valid values are: App, Category, Entity"
            }

            # Validate TopEntityField is provided when TopType is Entity
            if ($Type -eq "Top" -and $TopType -eq "Entity" -and -not $PSBoundParameters.ContainsKey('TopEntityField')) {
                throw "The -TopEntityField parameter is required when -TopType is 'Entity'. Valid values are: users, machines, ipAddresses"
            }
        }
    }

    process {
        # Handle ListStreams
        if ($PSCmdlet.ParameterSetName -eq 'ListStreams') {
            Get-XdrCloudAppsDiscoveryStream -Connection $connection -Force:$Force
            return
        }

        if ($PSCmdlet.ParameterSetName -eq 'DeanonymizeUser') {
            foreach ($username in $Usernames) {
                $usernamesToDeanonymize.Add($username)
            }
            return
        }

        $readOptions = @{
            Connection = $connection
            AllowLegacyRouting = $true
            Force = $Force
            EvictOnForce = $true
            NonTerminatingError = $true
            Transform = { param($response) Select-XdrCloudAppsData -Response $response -KeepNullEnvelope }
        }
        $basePath = '/apiproxy/mcas/cas/api/v1/discovery'
        switch ($Type) {
            'Category' {
                $path = "$basePath/categories/"
                $description = 'categories'
            }
            'Constant' {
                $path = "$basePath/constants/"
                $description = 'constants'
            }
            'Location' {
                $path = "$basePath/get_locations/?locationId=$([uri]::EscapeDataString($LocationId))&locationType=$LocationType&search=$([uri]::EscapeDataString($Search))"
                $description = 'locations'
            }
            default { $path = $null }
        }
        if ($path) {
            $key = Get-XdrRequestCacheFingerprint -Method Get -Uri "$($connection.BaseUrl)$path"
            Invoke-XdrPortalRead @readOptions -Path $path -CacheKey $key -TTLMinutes 15 `
                -ErrorContext "Failed to retrieve Cloud Apps discovery $description" |
                Add-XdrCloudAppsTypeName -TypeName "XdrCloudAppsDiscovery$Type" -DiscoveryRow
            return
        }

        $streams = @(Get-XdrCloudAppsDiscoveryStream -Connection $connection -Force:$Force -StreamId $StreamId -StreamName $StreamName)
        if (-not $streams.Count) {
            Write-Warning "No streams to query. Use -ListStreams to see available streams."
            return
        }

        foreach ($stream in $streams) {
            $currentStreamId = $stream._id
            $context = if ($streams.Count -gt 1) { $stream }
            $request = @{ Method = 'Get' }
            $ttl = 5
            $typeName = "XdrCloudAppsDiscovery$Type"
            switch ($Type) {
                'CategoryStat' {
                    $path = "$basePath/category_stats/?streamId=$currentStreamId&timeframe=$Timeframe"
                    $description = 'category statistics'
                }
                'Entity' {
                    $endpoint = @{ IP = 'ips'; Machine = 'machines'; User = 'users'; Resource = 'resources' }[$EntityType]
                    $path = "$basePath/$endpoint/"
                    $description = "${EntityType}s"
                    $typeName = "XdrCloudAppsDiscovery$EntityType"
                    $resource = $EntityType -eq 'Resource'
                    if (-not $PSBoundParameters.ContainsKey('Timeframe')) {
                        $Timeframe = if ($resource) { 30 } else { 90 }
                    }
                    if (-not $PSBoundParameters.ContainsKey('Limit')) {
                        $Limit = if ($resource) { 20 } else { 100 }
                    }
                    $query = [ordered]@{
                        filters           = $Filters
                        limit             = $Limit
                        performAsyncTotal = $resource
                        skip              = $Skip
                        sortDirection     = $SortDirection
                        sortField         = $SortField
                        streamId          = $currentStreamId
                        timeframe         = $Timeframe.ToString()
                    }
                    if (-not $resource) {
                        $query.appId = if ($PSBoundParameters.ContainsKey('AppId')) { $AppId } else { $null }
                    }
                    $request.Method = 'Post'
                    $request.Body = $query | ConvertTo-Json -Compress -Depth 10
                    if ($Filters.Count) { $ttl = 0 }
                }
                'Top' {
                    $typeName = "XdrCloudAppsDiscoveryTop$TopType"
                    switch ($TopType) {
                        'App' {
                            if (-not $PSBoundParameters.ContainsKey('Limit')) { $Limit = 15 }
                            $path = "$basePath/top_apps/?streamId=$currentStreamId&timeframe=$Timeframe&category=$CategoryFilter&metric=$Metric&limit=$Limit&offset=$Offset"
                            $description = 'top apps'
                        }
                        'Category' {
                            if (-not $PSBoundParameters.ContainsKey('Limit')) { $Limit = 10 }
                            $sanctioned = (-not $ExcludeSanctioned).ToString().ToLowerInvariant()
                            $unsanctioned = (-not $ExcludeUnsanctioned).ToString().ToLowerInvariant()
                            $other = (-not $ExcludeOther).ToString().ToLowerInvariant()
                            $path = "$basePath/top_categories/?streamId=$currentStreamId&timeframe=$Timeframe&metric=$Metric&limit=$Limit&offset=$Offset&sanctioned=$sanctioned&unsanctioned=$unsanctioned&other=$other"
                            $description = 'top categories'
                        }
                        'Entity' {
                            $path = "$basePath/top_entities/?field=$TopEntityField&streamId=$currentStreamId&timeframe=$Timeframe"
                            $description = 'top entities'
                        }
                    }
                }
                'UnsanctionedApp' {
                    $path = "/apiproxy/mcas/cas/api/discovery/get_unsanctioned_apps/?streamId=$currentStreamId&timeframe=$Timeframe"
                    $description = 'unsanctioned apps'
                }
            }

            $request.Uri = "$($connection.BaseUrl)$path"
            $key = Get-XdrRequestCacheFingerprint @request
            $errorContext = "Failed to retrieve Cloud Apps discovery $description for stream '$($stream.displayName)'"
            Invoke-XdrPortalRead @readOptions -CacheKey $key -TTLMinutes $ttl -ErrorContext $errorContext -Fetch {
                param($conn)
                Invoke-XdrBoundPortalRead -Connection $conn @request
            } | Add-XdrCloudAppsTypeName -TypeName $typeName -DiscoveryRow -Stream $context
        }
    }

    end {
        if ($PSCmdlet.ParameterSetName -eq 'DeanonymizeUser') {
            if ($usernamesToDeanonymize.Count -eq 0) {
                return
            }

            # Observed Cloud Apps deanonymization API value for user identities.
            # The current public cmdlet surface intentionally supports users only.
            $userEntityType = 1

            $body = @{
                usernames     = @($usernamesToDeanonymize)
                justification = $Justification
                entityType    = $userEntityType
            }

            Invoke-XdrCloudAppsRequest -Connection $connection -Path '/mcas/cas/api/v1/discovery/deanonymize_entity_names/' -Method Post -Body $body -TypeName 'XdrCloudAppsDiscoveryDeanonymizedUser' -Force:$Force
        }
    }
}

