function Get-XdrAdvancedHuntingFunction {
    <#
    .SYNOPSIS
        Retrieves Advanced Hunting functions from Microsoft Defender XDR.

    .DESCRIPTION
        Gets saved functions for Advanced Hunting queries in Microsoft Defender XDR.
        Functions can be filtered by ID or retrieved all at once.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Id
        Optional ID of a specific function to retrieve.
        If not specified, all functions will be returned.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Get-XdrAdvancedHuntingFunction
        Retrieves all Advanced Hunting functions using cached data if available.

    .EXAMPLE
        Get-XdrAdvancedHuntingFunction -Force
        Forces a fresh retrieval of all functions, bypassing the cache.

    .EXAMPLE
        Get-XdrAdvancedHuntingFunction -Id 6
        Retrieves a specific function by ID.

    .EXAMPLE
        Get-XdrAdvancedHuntingFunction | Where-Object { $_.IsShared -eq $true }
        Retrieves only shared functions.

    .EXAMPLE
        Get-XdrAdvancedHuntingFunction | Where-Object { $_.Path -like "MyFolder*" }
        Retrieves functions in a specific folder path.

    .OUTPUTS
        Object[]
        Returns an array of Advanced Hunting function objects containing:
        - Id: Unique identifier for the function
        - Name: Function name
        - Body: KQL query body
        - Description: Function description
        - Path: Folder path
        - IsShared: Sharing status
        - CreatedBy: Creator's UPN
        - LastUpdatedBy: Last updater's UPN
        - LastUpdateTime: Last update timestamp
        - InputParameters: Function parameters (if any)
        - OutputColumns: Schema of the function output
        - IsReadOnly: Whether the function is read-only
    #>
    [CmdletBinding()]
    param (
        [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [int]$Id,

        [Parameter()]
        [switch]$Force
    )

    begin {
        $connection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope -ValidateRouting
        $path = '/apiproxy/hunting/huntingService/savedFunctions'
    }

    process {
        if ($PSBoundParameters.ContainsKey('Id')) {
            Invoke-XdrPortalRead -Connection $connection -Path "$path/$Id" -AllowLegacyRouting `
                -EvictKeys XdrAdvancedHuntingFunction -WarningOnError "No function found with ID: $Id"
            return
        }
        Write-Warning "Without specifying an ID, all functions will be retrieved but the KQL query will not be included in the output."
        Invoke-XdrPortalRead -Connection $connection -Path $path -AllowLegacyRouting -NonTerminatingError `
            -CacheKey XdrAdvancedHuntingFunction -TTLMinutes 30 -Force:$Force -EvictOnForce `
            -Transform { param($raw) if ($null -ne $raw) { return ,$raw }; return ,@() }
    }
}
