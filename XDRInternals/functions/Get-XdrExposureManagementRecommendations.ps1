function Get-XdrExposureManagementRecommendations {
    <#
    .SYNOPSIS
        Retrieves recommendations from Exposure Management.

    .DESCRIPTION
        Gets security recommendations from Microsoft Defender XDR Exposure Management.
        Supports multiple data sources including TVM recommendations, vulnerability assessments, and device misconfigurations.
        This function includes caching support with a 30-minute TTL to reduce API calls.
        By default, returns the recommendations array.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .PARAMETER CountOnly
        Returns only the total count of recommendations (numOfResults).

    .PARAMETER Top
        Limits the number of results returned. Useful for previewing data without fetching all pages.

    .PARAMETER Tags
        Retrieves vulnerability assessment recommendation tags.

    .PARAMETER ActiveVulnerabilities
        Retrieves vulnerability assessment recommendations with filters (Active or PartialException status).

    .PARAMETER AllVulnerabilities
        Retrieves all vulnerability assessment recommendations without status filters.

    .PARAMETER Misconfigurations
        Retrieves device misconfiguration recommendations from the posture/oversight API.

    .PARAMETER ByAssets
        Retrieves assets for a specific recommendation. Requires -RecommendationId.

    .PARAMETER ByOperatingSystems
        Retrieves operating systems for a specific recommendation. Requires -RecommendationId.

    .PARAMETER RecommendationId
        The recommendation ID required for -ByAssets and -ByOperatingSystems parameters.

    .EXAMPLE
        Get-XdrExposureManagementRecommendations
        Retrieves all recommendations using cached data if available.

    .EXAMPLE
        Get-XdrExposureManagementRecommendations -Force
        Forces a fresh retrieval of recommendations, bypassing the cache.

    .EXAMPLE
        Get-XdrExposureManagementRecommendations -CountOnly
        Returns only the total number of recommendations.

    .EXAMPLE
        Get-XdrExposureManagementRecommendations -Top 10
        Returns only the first 10 recommendations.

    .EXAMPLE
        Get-XdrExposureManagementRecommendations -Tags
        Retrieves vulnerability assessment recommendation tags.

    .EXAMPLE
        Get-XdrExposureManagementRecommendations -ActiveVulnerabilities
        Retrieves vulnerability assessment recommendations with Active or PartialException status.

    .EXAMPLE
        Get-XdrExposureManagementRecommendations -AllVulnerabilities
        Retrieves all vulnerability assessment recommendations regardless of status.

    .EXAMPLE
        Get-XdrExposureManagementRecommendations -Misconfigurations
        Retrieves device misconfiguration recommendations.

    .EXAMPLE
        Get-XdrExposureManagementRecommendations -ByAssets -RecommendationId "sca-_-scid-69"
        Retrieves assets for a specific recommendation.

    .EXAMPLE
        Get-XdrExposureManagementRecommendations -ByOperatingSystems -RecommendationId "va-_-microsoft-_-windows_11"
        Retrieves operating system breakdown for a specific recommendation.

    .OUTPUTS
        System.Object[]
        Returns an array of recommendation objects. Output varies based on parameters used.

    .OUTPUTS
        System.Int64
        When -CountOnly is specified, returns the total count as an integer.
    #>
    # Suppress false positive: Switch parameters are used via $PSCmdlet.ParameterSetName, not direct reference
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '')]
    [CmdletBinding(DefaultParameterSetName = 'Default')]
    [OutputType([System.Object[]])]
    [OutputType([System.Int64], ParameterSetName = 'CountOnly')]
    param (
        [Parameter()]
        [switch]$Force,

        [Parameter(ParameterSetName = 'CountOnly')]
        [switch]$CountOnly,

        [Parameter()]
        [ValidateRange(1, 10000)]
        [int]$Top,

        [Parameter(ParameterSetName = 'Tags')]
        [switch]$Tags,

        [Parameter(ParameterSetName = 'ActiveVulnerabilities')]
        [switch]$ActiveVulnerabilities,

        [Parameter(ParameterSetName = 'AllVulnerabilities')]
        [switch]$AllVulnerabilities,

        [Parameter(ParameterSetName = 'Misconfigurations')]
        [switch]$Misconfigurations,

        [Parameter(ParameterSetName = 'ByAssets')]
        [switch]$ByAssets,

        [Parameter(ParameterSetName = 'ByOperatingSystems')]
        [switch]$ByOperatingSystems,

        [Parameter(ParameterSetName = 'ByAssets', Mandatory = $true)]
        [Parameter(ParameterSetName = 'ByOperatingSystems', Mandatory = $true)]
        [string]$RecommendationId
    )

    process {
        $tvmPath = '/apiproxy/mtp/tvm/analytics/recommendations'
        $config = switch ($PSCmdlet.ParameterSetName) {
            'Tags' {
                @{
                    CacheKey    = 'XdrExposureManagementRecommendations_Tags'
                    DisplayName = 'recommendation tags'
                    Endpoint    = "$tvmPath/va/tags"
                    Extract     = 'tags'
                }
            }
            'ByOperatingSystems' {
                @{
                    CacheKey    = 'XdrExposureManagementRecommendations_OS'
                    DisplayName = 'recommendation operating systems'
                    Endpoint    = "$tvmPath/recommendation/operatingSystems?recommendationId=$RecommendationId"
                }
            }
            'ByAssets' {
                @{
                    CacheKey      = 'XdrExposureManagementRecommendations_Assets'
                    UseTvmHeaders = $true
                    DisplayName   = "assets for recommendation"
                    PagePrefix    = "$tvmPath/recommendation/assets?recommendationId=$RecommendationId&pageIndex="
                }
            }
            'ActiveVulnerabilities' {
                $filter = "`$filter=(status+eq+%27Active%27+or+status+eq+%27PartialException%27)"
                @{
                    CacheKey      = "XdrExposureManagementRecommendations_ActiveVulnerabilities"
                    UseTvmHeaders = $true
                    DisplayName   = "ActiveVulnerabilities recommendations"
                    PagePrefix    = "$tvmPath/va?pageIndex="
                    PageSuffix    = "&pageSize=25&$filter"
                }
            }
            'AllVulnerabilities' {
                @{
                    CacheKey      = "XdrExposureManagementRecommendations_AllVulnerabilities"
                    UseTvmHeaders = $true
                    DisplayName   = "AllVulnerabilities recommendations"
                    PagePrefix    = "$tvmPath/va?pageIndex="
                    PageSuffix    = "&pageSize=25"
                }
            }
            'Misconfigurations' {
                $miscFilter = "filters[0].key=category&filters[0].value[0]=DeviceMisconfiguration&filters[0].operator=Contains"
                @{
                    CacheKey      = "XdrExposureManagementRecommendations_Misconfigurations"
                    UseTvmHeaders = $false
                    DisplayName   = "Misconfigurations recommendations"
                    CountProperty = 'recordsCount'
                    PagePrefix    = "/apiproxy/mtp/posture/oversight/recommendations?calculationId=undefined&sort.sortDirection=desc&sort.sortByField=domainScoreImpact&pagination.pageNumber="
                    PageSuffix    = "&pagination.numberOfPageRecords=25&$miscFilter&highlights=false"
                }
            }
            { $_ -in 'Default', 'CountOnly' } {
                @{
                    CacheKey      = "XdrExposureManagementRecommendations"
                    UseTvmHeaders = $true
                    DisplayName   = "recommendations"
                    PagePrefix    = "${tvmPath}?pageIndex="
                }
            }
        }

        $connection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope -ValidateRouting
        $options = @{
            Connection = $connection
            CacheKey = $config.CacheKey
            TTLMinutes = 30
            Force = $Force
            EvictOnForce = $true
            AllowLegacyRouting = $true
            NonTerminatingError = $true
            ErrorContext = "Failed to retrieve $($config.DisplayName)"
        }
        if ($RecommendationId) {
            $firstPath = if ($config.Endpoint) { $config.Endpoint } else { $config.PagePrefix + '1' }
            $options.Variant = Get-XdrRequestCacheFingerprint -Method Get -Uri "$($connection.BaseUrl)$firstPath"
        }

        $tvmHeaders = @{ 'api-version' = '1.0' }
        if ($config.Endpoint) {
            # Simple endpoints always return a complete selection, even for a preview.
            if ($Top) {
                $options.Force = $true
                $options.EvictOnForce = $Force
            }
            $options.Transform = {
                param($raw)
                if ($config.Extract) { $raw = $raw.($config.Extract) }
                if ($null -eq $raw) { return ,@() }
                return ,$raw
            }
            if ($Top) {
                Invoke-XdrPortalRead @options -Path $config.Endpoint -Headers $tvmHeaders | Select-Object -First $Top
            } else {
                Invoke-XdrPortalRead @options -Path $config.Endpoint -Headers $tvmHeaders
            }
            return
        }

        $countProp = if ($config.CountProperty) { $config.CountProperty } else { 'numOfResults' }
        $displayName = $config.DisplayName
        $pageHeaders = if ($config.UseTvmHeaders) { $tvmHeaders }
        $state = @{}
        if ($Top -and -not $Force) { $options.TTLMinutes = 0 }

        # Bind every page individually so a denial or auth change reaches the read
        # foundation with its original exception, even on a later page.
        $inventory = Invoke-XdrPortalRead @options -SingleObject -Fetch {
            param($conn)
            $rows = [Collections.Generic.List[object]]::new()
            # Respect the same page cap as other TVM inventories.
            $pageLimit = $PSDefaultParameterValues['Invoke-XdrPaginatedPortalRequest:MaxPages']
            [ValidateRange(1, [int]::MaxValue)][int]$maxPages = if ($null -eq $pageLimit) { 1000 } else { $pageLimit }
            $activity = "Retrieving $displayName"
            $target = 0L
            try {
                for ($page = 1; $page -le $maxPages; $page++) {
                    $pagePath = $config.PagePrefix + $page + $config.PageSuffix
                    $response = Invoke-XdrBoundPortalRead -Connection $conn -Uri "$($conn.BaseUrl)$pagePath" -Headers $pageHeaders
                    $items = [object[]]$response.results
                    $reported = Get-XdrPortalPageCount -Response $response -CountProperty $countProp -DisplayName $displayName `
                        -PageIndex $page -AllowMissing:($items.Length -eq 0)
                    if ($page -eq 1) {
                        $total = $reported
                        $target = if ($Top) { [math]::Min([long]$Top, $total) } else { $total }
                        Write-Information "Total ${displayName}: $total$(if ($Top) { " (fetching $target)" })" -InformationAction Continue
                        $state.Fetched = $true
                    } elseif ($null -ne $response.$countProp -and $reported -ne $total) {
                        throw "The total for $displayName changed from $total to $reported on page $page."
                    }
                    if ($items.Length -gt $total - $rows.Count) {
                        throw "The response for $displayName exceeded the reported total on page $page."
                    }
                    foreach ($item in $items) {
                        $record = $item.PSObject.BaseObject
                        if ($record -isnot [System.Management.Automation.PSCustomObject] -and $record -isnot [Collections.IDictionary]) {
                            throw "Invalid results for $displayName (page $page). Expected inventory records."
                        }
                        if ($rows.Count -lt $target) { $rows.Add($item) }
                    }
                    if ($target -gt 25) {
                        Write-Progress -Activity $activity -Status "$($rows.Count) of $target" -PercentComplete (100 * $rows.Count / $target)
                    }
                    if ($rows.Count -ge $target -or $items.Length -eq 0) { break }
                }
            } catch {
                Write-Progress -Activity $activity -Completed
                throw
            }
            if ($target -gt 25) { Write-Progress -Activity $activity -Completed }
            if ($rows.Count -lt $target) {
                if ($items.Length -eq 0) {
                    Write-Warning "The portal returned an empty page for $displayName (page $page) after receiving $($rows.Count) of $target requested rows."
                } else {
                    Write-Warning "The TVM API read reached the $maxPages-page limit and returned $($rows.Count) of $target requested $displayName."
                }
            }
            $result = [pscustomobject]@{ $countProp = $total; results = $rows.ToArray() }
            if ($Top -or $rows.Count -lt $total) {
                # Release the fill without publishing a preview or incomplete inventory.
                $state.Partial = $result
                return $null
            }
            $result
        }

        if ($state.Partial) { $inventory = $state.Partial }
        if ($null -eq $inventory) { return }
        if (-not $state.Fetched) {
            Write-Information "Total ${displayName}: $($inventory.$countProp)" -InformationAction Continue
        }
        if ($PSCmdlet.ParameterSetName -eq 'CountOnly') { return $inventory.$countProp }

        # The shared count/list entry is an envelope. Pin it while streaming its rows.
        $reader = $null
        if (-not $state.Partial) {
            $key = Get-XdrCacheKey -CacheKey $config.CacheKey -Variant $options.Variant -TenantId $connection.CacheTenantId -ExactTenant
            $reader = Open-XdrCacheSlot -FullKey $key -Origin $connection.BaseUrl
            if (-not $reader.Entry) {
                Complete-XdrCacheSlot -Read $reader -Release
                throw 'The cached read was superseded. Start a new invocation.'
            }
        }
        Write-XdrPortalRecord -Connection $connection -Read $reader -Value $inventory.results
    }
}
