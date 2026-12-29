function Get-XdrCloudAppsPolicy {
    <#
    .SYNOPSIS
        Retrieves policies from Microsoft Defender for Cloud Apps.

    .DESCRIPTION
        The Get-XdrCloudAppsPolicy cmdlet retrieves policies from Microsoft Defender for Cloud Apps.
        Policies help control and govern cloud application usage and data protection within your
        organization. You can filter, sort, and paginate the results using the available parameters.

        Use -Type to retrieve specific policy types (ConditionalAccess, File, InformationProtection,
        OAuth, ShadowIT, Template, ThreatDetection). Use -Metadata with -Type to get filter and field
        definitions for that policy type. Use -Setting to retrieve policy settings.

        For File and OAuth policies, additional options are available:
        - Use -PolicyId with -Type to retrieve a specific policy by ID
        - Use -Action with -Type File or -Type OAuth to get available actions
        - Use -PolicyLimit with -Type File to get file policy limits

    .PARAMETER Type
        The type of policies to retrieve. Valid values are:
        - ConditionalAccess: Policies controlling access based on conditions
        - File: File policies for data protection
        - InformationProtection: Policies protecting sensitive data
        - OAuth: OAuth app policies for third-party app governance
        - ShadowIT: Policies detecting unsanctioned cloud app usage
        - Template: Pre-configured policy templates
        - ThreatDetection: Policies identifying security threats

    .PARAMETER PolicyId
        The unique identifier of a specific policy to retrieve.
        If -Type is specified, retrieves from that policy type's endpoint.
        If -Type is not specified, attempts to discover the policy type automatically.

    .PARAMETER Metadata
        When specified with -Type, retrieves metadata including available filters, fields,
        and configuration options instead of the policies themselves.

    .PARAMETER Action
        When specified with -Type File or -Type OAuth, retrieves available actions
        that can be configured for those policy types.

    .PARAMETER PolicyLimit
        When specified with -Type File, retrieves file policy limits and constraints.

    .PARAMETER Setting
        When specified, retrieves policy settings configuration.

    .PARAMETER Limit
        The maximum number of policies per request. Default is 20.

    .PARAMETER All
        Fetches all remaining pages starting at -Skip, using -Limit as the page size.
        Stops with an error if paging is inconsistent or requires more than 500 requests.
        Each page must contain an array of policies with unique, nonblank string or integer IDs.
        Only complete lists are cached, separately from single pages for the active tenant.

    .PARAMETER Skip
        The number of policies to skip for pagination. Default is 0.

    .PARAMETER SortField
        The field to sort results by. Default is "severity".

    .PARAMETER SortDirection
        The sort direction. Valid values are "asc" or "desc". Default is "desc".

    .PARAMETER Filters
        A hashtable of filters to apply to the policies query.

    .PARAMETER Force
        Bypasses the cache and retrieves fresh data from the API.

    .PARAMETER Name
        Matches name values on the requested page (all remaining pages with -All) using case-insensitive wildcard patterns after caching.
        Records matching multiple patterns are returned once in catalog order.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -Name '*Security*', 'Admin?'

    .EXAMPLE
        Get-XdrCloudAppsPolicy

        Retrieves the first 20 policies sorted by severity (highest first).

    .EXAMPLE
        Get-XdrCloudAppsPolicy -All -Name '*Security*'

        Searches every page for policies whose names contain Security.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -Type ConditionalAccess

        Retrieves conditional access policies.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -Type File

        Retrieves file policies.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -Type OAuth

        Retrieves OAuth app policies.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -Type File -PolicyId "abc123"

        Retrieves a specific file policy by ID.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -PolicyId "abc123"

        Retrieves a policy by ID, automatically discovering the policy type.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -Type ThreatDetection -Metadata

        Retrieves metadata for threat detection policies including available filters.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -Type OAuth -Metadata

        Retrieves metadata for OAuth policies including available filters.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -Type File -Action

        Retrieves available actions for file policies.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -Type OAuth -Action

        Retrieves available actions for OAuth policies.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -Type File -PolicyLimit

        Retrieves file policy limits and constraints.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -Type ShadowIT -Limit 50 -SortField "name" -SortDirection "asc"

        Retrieves 50 Shadow IT policies sorted by name ascending.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -Type Template

        Retrieves policy templates.

    .EXAMPLE
        $filters = @{ "enabled" = @{ "eq" = @($true) } }
        Get-XdrCloudAppsPolicy -Type InformationProtection -Filters $filters

        Retrieves enabled information protection policies.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -Setting

        Retrieves policy settings configuration.

    .EXAMPLE
        Get-XdrCloudAppsPolicy -Force

        Forces a fresh retrieval of the first page, bypassing the cache.

    .NOTES
        Requires an active XDR session established via Connect-XdrByEstsCookie.
    #>
    [OutputType([PSCustomObject])]
    [CmdletBinding(DefaultParameterSetName = 'Default')]
    param(
        [Parameter(ParameterSetName = 'Typed', Mandatory = $true)]
        [Parameter(ParameterSetName = 'TypedMetadata', Mandatory = $true)]
        [Parameter(ParameterSetName = 'TypedAction', Mandatory = $true)]
        [Parameter(ParameterSetName = 'TypedPolicyLimit', Mandatory = $true)]
        [Parameter(ParameterSetName = 'TypedPolicyId', Mandatory = $true)]
        [ValidateSet("ConditionalAccess", "File", "InformationProtection", "OAuth", "ShadowIT", "Template", "ThreatDetection")]
        [string]$Type,

        [Parameter(ParameterSetName = 'TypedPolicyId', Mandatory = $true)]
        [Parameter(ParameterSetName = 'PolicyIdOnly', Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias("_id", "Id")]
        [string]$PolicyId,

        [Parameter(ParameterSetName = 'TypedMetadata', Mandatory = $true)]
        [switch]$Metadata,

        [Parameter(ParameterSetName = 'TypedAction', Mandatory = $true)]
        [switch]$Action,

        [Parameter(ParameterSetName = 'TypedPolicyLimit', Mandatory = $true)]
        [switch]$PolicyLimit,

        [Parameter(ParameterSetName = 'Setting', Mandatory = $true)]
        [switch]$Setting,

        [Parameter(ParameterSetName = 'Default')]
        [Parameter(ParameterSetName = 'Typed')]
        [ValidateRange(1, 5000)]
        [int]$Limit = 20,

        [Parameter(ParameterSetName = 'Default')]
        [Parameter(ParameterSetName = 'Typed')]
        [ValidateRange(0, 2147483647)]
        [int]$Skip = 0,

        [Parameter(ParameterSetName = 'Default')]
        [Parameter(ParameterSetName = 'Typed')]
        [string]$SortField = "severity",

        [Parameter(ParameterSetName = 'Default')]
        [Parameter(ParameterSetName = 'Typed')]
        [ValidateSet("asc", "desc")]
        [string]$SortDirection = "desc",

        [Parameter(ParameterSetName = 'Default')]
        [Parameter(ParameterSetName = 'Typed')]
        [hashtable]$Filters = @{},

        [Parameter()]
        [switch]$Force,

        [Parameter(ParameterSetName = 'Default')]
        [Parameter(ParameterSetName = 'Typed')]
        [SupportsWildcards()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name,

        [Parameter(ParameterSetName = 'Default')]
        [Parameter(ParameterSetName = 'Typed')]
        [switch]$All
    )

    begin {
        $connection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope -ValidateRouting

        # Define URL mappings for policy types
        $typeUrlMap = @{
            "ConditionalAccess"     = "conditional_access"
            "File"                  = "file"
            "InformationProtection" = "information_protection"
            "OAuth"                 = "oauth"
            "ShadowIT"              = "shadow_it"
            "Template"              = "policy_templates_inmemo"
            "ThreatDetection"       = "threat_detection"
        }
    }

    process {
        $basePath = '/apiproxy/mcas/cas/api/v1'
        $readOptions = @{
            Connection = $connection
            AllowLegacyRouting = $true
            Force = $Force
            NonTerminatingError = $true
        }
        if ($Setting) {
            Invoke-XdrPortalRead @readOptions -Path "$basePath/settings/" -CacheKey XdrCloudAppsPolicySetting `
                -TTLMinutes 15 -ErrorContext 'Failed to retrieve policy settings'
            return
        }

        if ($Action) {
            if ($Type -eq 'File') {
                $segment = 'file'
            } elseif ($Type -eq 'OAuth') {
                $segment = 'app_permissions'
            } else {
                Write-Error "-Action is only supported with -Type File or -Type OAuth"
                return
            }
            Invoke-XdrPortalRead @readOptions -Path "$basePath/policy/$segment/actions/" `
                -CacheKey "XdrCloudApps${Type}PolicyAction" -TTLMinutes 15 -ErrorContext "Failed to retrieve $Type policy actions"
            return
        }

        if ($PolicyLimit) {
            if ($Type -ne 'File') {
                Write-Error "-PolicyLimit is only supported with -Type File"
                return
            }
            Invoke-XdrPortalRead @readOptions -Path "$basePath/policy/file/get_limit/" `
                -CacheKey XdrCloudAppsFilePolicyLimit -TTLMinutes 15 -ErrorContext 'Failed to retrieve file policy limits'
            return
        }

        if ($PSBoundParameters.ContainsKey('PolicyId')) {
            if ($Type -and $Type -ne 'File') {
                Write-Error "-PolicyId with -Type is currently only supported for File policies. For other types, omit -Type to use auto-discovery."
                return
            }

            # File is the only discovery endpoint. Untyped lookups still bypass the cache.
            $key = "XdrCloudAppsFilePolicy_$PolicyId"
            if ($Type) {
                $readOptions.CacheKey = $key
                $readOptions.ErrorContext = "Failed to retrieve $Type policy '$PolicyId'"
            } else {
                $readOptions.EvictKeys = @($key)
                $readOptions.ErrorContext = "Policy '$PolicyId' not found. Specify -Type to narrow the search or verify the PolicyId is correct."
            }
            Invoke-XdrPortalRead @readOptions -Path "$basePath/policy/file/$PolicyId/" -TTLMinutes 5 -Transform {
                param($response)
                if (-not $Type -and $null -eq $response) { throw 'Empty policy response.' }
                Select-XdrCloudAppsData -Response $response -KeepNullEnvelope
            } | Add-XdrCloudAppsTypeName -TypeName XdrCloudAppsPolicyFile
            return
        }

        if ($Metadata) {
            if ($Type -eq "File") {
                throw 'File policy metadata is not exposed by the live Cloud Apps API. Use Get-XdrCloudAppsPolicy -Type File for file policy data, or -Type File -Action / -PolicyLimit for supported file policy metadata surfaces.'
            }

            $segment = $typeUrlMap[$Type]
            $path = if ($Type -eq 'Template') { "$basePath/$segment/metadata/" } else { "$basePath/policies/$segment/metadata/" }
            Invoke-XdrPortalRead @readOptions -Path $path -CacheKey "XdrCloudAppsPolicy${Type}Metadata" `
                -TTLMinutes 15 -ErrorContext "Failed to retrieve $Type policy metadata"
            return
        }

        $effectiveFilters = @{}
        foreach ($filterKey in $Filters.Keys) {
            $effectiveFilters[$filterKey] = $Filters[$filterKey]
        }

        $typeName = "XdrCloudAppsPolicy$Type"
        $uri = "$($connection.BaseUrl)$basePath/policies/"
        if ($Type -eq 'Template') {
            $uri = "$($connection.BaseUrl)$basePath/$($typeUrlMap[$Type])/"
        } elseif ($Type -eq 'File') {
            if (-not $effectiveFilters.ContainsKey('type')) {
                $effectiveFilters.type = @{ eq = @('FILE') }
            }
        } elseif ($Type) {
            $uri += "$($typeUrlMap[$Type])/"
        }

        $body = [ordered]@{
            filters           = $effectiveFilters
            limit             = $Limit
            performAsyncTotal = $true
            skip              = $Skip
            sortDirection     = $SortDirection
            sortField         = $SortField
        }

        # Cache the complete unfiltered result of this request, never a partial page sequence.
        $ttl = if ($Type -eq 'Template') { 15 } else { 5 }
        $fingerprint = Get-XdrRequestCacheFingerprint -Method Post -Uri $uri -Body ($body | ConvertTo-Json -Depth 10)
        $variant = if ($All) { "All_$fingerprint" } else { $fingerprint }
        Invoke-XdrPortalRead @readOptions -CacheKey $typeName -Variant $variant -TTLMinutes $ttl -FilterName $Name -Fetch {
            param($conn)
            if ($All) {
                $records = [System.Collections.Generic.List[object]]::new()
                $seen = [System.Collections.Generic.HashSet[string]]::new()
                $pageCount = 0
            }

            do {
                $jsonBody = $body | ConvertTo-Json -Depth 10
                Write-Verbose "Retrieving policies from $Uri at offset $($body.skip)"
                $response = Invoke-XdrBoundPortalRead -Connection $conn -Uri $uri -Method Post -Body $jsonBody
                if (-not $All) {
                    return Select-XdrCloudAppsData -Response $response -KeepNullEnvelope
                }

                if ($response.data -isnot [array] -or $response.hasNext -isnot [bool]) {
                    throw 'Expected a policy data array and a Boolean hasNext flag.'
                }
                $page = $response.data
                foreach ($policy in $page) {
                    # Reject nested arrays before PowerShell enumerates their _id properties.
                    if ($policy -isnot [System.Collections.IDictionary] -and
                        $policy -isnot [System.Management.Automation.PSCustomObject]) {
                        throw 'Expected a policy object in the data page.'
                    }
                    $recordId = $policy._id
                    $isInteger = $recordId -is [int] -or $recordId -is [long] -or $recordId -is [bigint]
                    if (-not $isInteger -and ($recordId -isnot [string] -or [string]::IsNullOrWhiteSpace($recordId))) {
                        throw 'Missing or invalid policy ID while paging.'
                    }
                    if (-not $seen.Add([string]$recordId)) {
                        throw 'Repeated policy ID while paging. The result set may have changed.'
                    }
                    $records.Add($policy)
                }

                $pageCount++
                if ($response.hasNext) {
                    if ($page.Count -eq 0) { throw 'Empty policy page with hasNext set.' }
                    if ($pageCount -ge 500) { throw 'Policy paging exceeded 500 requests. Increase -Limit.' }
                    $body.skip = [int]($body.skip + $page.Count)
                }
            } while ($response.hasNext)

            return ,$records.ToArray()
        } | Add-XdrCloudAppsTypeName -TypeName $typeName
    }
}
