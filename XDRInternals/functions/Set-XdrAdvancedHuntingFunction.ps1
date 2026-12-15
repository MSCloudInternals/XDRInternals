function Set-XdrAdvancedHuntingFunction {
    <#
    .SYNOPSIS
        Updates an existing Advanced Hunting function in Microsoft Defender XDR.

    .DESCRIPTION
        Updates a saved function for Advanced Hunting queries in Microsoft Defender XDR.
        The function must exist before it can be updated. The cmdlet will verify the function exists before attempting the update.

    .PARAMETER Id
        The ID of the function to update. This is mandatory to ensure the correct function is updated.

    .PARAMETER Name
        The new name of the function. If not specified, the existing name is preserved.

    .PARAMETER KQLQuery
        The new KQL (Kusto Query Language) body of the function.
        If not specified, the existing query is preserved.

    .PARAMETER Description
        The new description of the function. If not specified, the existing description is preserved.

    .PARAMETER IsShared
        Switch to make the function shared with the organization.
        If not specified, the existing sharing status is preserved.

    .PARAMETER FolderPath
        The new folder path for organizing the function.
        Use forward slashes (/) or backslashes (\) - they will be automatically converted to double backslashes.
        If not specified, the existing path is preserved.

    .PARAMETER InputObject
        PSObject containing the function to update. The object must include an Id property.
        Typically obtained from Get-XdrAdvancedHuntingFunction.
        Omitted properties use their current saved values. A null Body also uses
        the current saved KQL so a list result can update metadata safely.

    .PARAMETER WhatIf
        Shows what would happen if the cmdlet runs. The function is not created.

    .PARAMETER Confirm
        Prompts you for confirmation before running the cmdlet.

    .EXAMPLE
        Set-XdrAdvancedHuntingFunction -Id 6 -Name "UpdatedFunctionName"
        Updates the name of function with ID 6.

    .EXAMPLE
        Set-XdrAdvancedHuntingFunction -Id 6 -KQLQuery $newQuery -Description "Updated description"
        Updates the query and description of a function.

    .EXAMPLE
        $function = Get-XdrAdvancedHuntingFunction -Id 6
        $function.IsShared = $false
        Set-XdrAdvancedHuntingFunction -InputObject $function
        Gets a function, modifies it, and updates it.

    .EXAMPLE
        Set-XdrAdvancedHuntingFunction -Id 6 -IsShared -FolderPath "NewFolder/SubFolder"
        Makes a function shared and moves it to a new folder path.

    .OUTPUTS
        Object
        Returns the updated function object from the API.

    .NOTES
        The function must exist before it can be updated.
        All unspecified parameters will preserve their existing values.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
    [CmdletBinding(DefaultParameterSetName = 'Parameters', SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param (
        [Parameter(Mandatory = $true, ParameterSetName = 'Parameters')]
        [int]$Id,

        [Parameter(ParameterSetName = 'Parameters')]
        [string]$Name,

        [Parameter(ParameterSetName = 'Parameters')]
        [string]$KQLQuery,

        [Parameter(ParameterSetName = 'Parameters')]
        [string]$Description,

        [Parameter(ParameterSetName = 'Parameters')]
        [switch]$IsShared,

        [Parameter(ParameterSetName = 'Parameters')]
        [string]$FolderPath,

        [Parameter(Mandatory = $true, ParameterSetName = 'InputObject', ValueFromPipeline = $true)]
        [object]$InputObject
    )

    begin {
        Update-XdrConnectionSettings
        $huntingSession = $script:session
        $huntingHeaders = $script:headers
        $huntingTenant = if ($huntingHeaders) { $huntingHeaders['x-tid'] }
        $huntingTenantHeader = if ($huntingHeaders) { $huntingHeaders['tenant-id'] }
        $checkHuntingConnection = {
            $currentTenant = if ($script:headers) { $script:headers['x-tid'] }
            $currentTenantHeader = if ($script:headers) { $script:headers['tenant-id'] }
            if (-not [object]::ReferenceEquals($huntingSession, $script:session) -or
                -not [object]::ReferenceEquals($huntingHeaders, $script:headers) -or
                $huntingTenant -ne $currentTenant -or $huntingTenantHeader -ne $currentTenantHeader) {
                throw 'The XDR connection changed. Start a new invocation on the intended connection.'
            }
        }
    }

    process {
        try {
            if ($PSCmdlet.ParameterSetName -eq 'InputObject') {
                # Extract parameters from InputObject
                if (-not $InputObject.Id) {
                    throw "InputObject must contain an 'Id' property. Ensure you're passing an object from Get-XdrAdvancedHuntingFunction."
                }
                $Id = $InputObject.Id
            }

            # Verify the function exists by forcing a fresh retrieval
            Write-Verbose "Verifying function with ID $Id exists"
            & $checkHuntingConnection
            $existingFunction = Get-XdrAdvancedHuntingFunction -Id $Id -Force

            & $checkHuntingConnection
            if (-not $existingFunction) {
                throw "No Advanced Hunting function found with ID '$Id'. Use New-XdrAdvancedHuntingFunction to create a new function."
            }

            $functionName = $existingFunction.Name
            $functionBody = $existingFunction.Body
            $functionDescription = if ($existingFunction.Description) { $existingFunction.Description } else { "" }
            $functionIsShared = $existingFunction.IsShared
            $functionPath = if ($existingFunction.Path) { $existingFunction.Path } else { "" }
            $functionInputParameters = @()
            if ($null -ne $existingFunction.InputParameters) {
                $functionInputParameters = @($existingFunction.InputParameters)
            }

            if ($PSCmdlet.ParameterSetName -eq 'InputObject') {
                $inputFields = if ($InputObject -is [System.Collections.IDictionary]) {
                    $InputObject.psbase.Keys
                } else {
                    $InputObject.PSObject.Properties.Name
                }

                if ($inputFields -contains 'Name') { $functionName = $InputObject.Name }
                if ($inputFields -contains 'Body' -and $null -ne $InputObject.Body) { $functionBody = $InputObject.Body }
                if ($inputFields -contains 'Description') {
                    $functionDescription = if ($InputObject.Description) { $InputObject.Description } else { "" }
                }
                if ($inputFields -contains 'IsShared') { $functionIsShared = $InputObject.IsShared }
                if ($inputFields -contains 'Path') {
                    $functionPath = if ($InputObject.Path) { $InputObject.Path } else { "" }
                }
                if ($inputFields -contains 'InputParameters') {
                    if ($null -eq $InputObject.InputParameters) {
                        $functionInputParameters = @()
                    } else {
                        $functionInputParameters = @($InputObject.InputParameters)
                    }
                }
            } else {
                if ($PSBoundParameters.ContainsKey('Name')) { $functionName = $Name }
                if ($PSBoundParameters.ContainsKey('KQLQuery')) { $functionBody = $KQLQuery }
                if ($PSBoundParameters.ContainsKey('Description')) { $functionDescription = $Description }
                if ($PSBoundParameters.ContainsKey('IsShared')) { $functionIsShared = $IsShared.IsPresent }

                # Handle folder path
                if ($PSBoundParameters.ContainsKey('FolderPath')) {
                    if (-not [string]::IsNullOrWhiteSpace($FolderPath)) {
                        # Replace forward slashes with backslashes first
                        $functionPath = $FolderPath -replace '/', '\'
                        # Then double the backslashes for JSON
                        $functionPath = $functionPath -replace '\\', '\\'
                    } else {
                        $functionPath = ""
                    }
                }
            }

            if ($null -eq $functionBody) {
                throw "No KQL body was available for function ID '$Id'. Supply the KQL query before updating the function."
            }

            # Build API request body
            $body = @{
                Id              = $Id
                Name            = $functionName
                Path            = $functionPath
                Description     = $functionDescription
                InputParameters = $functionInputParameters
                IsShared        = $functionIsShared
                Body            = $functionBody
            } | ConvertTo-Json -Depth 10

            $Uri = "https://security.microsoft.com/apiproxy/hunting/huntingService/savedFunctions/$Id"

            # If WhatIf is specified, output the JSON body
            if ($WhatIfPreference) {
                Write-Host "JSON Body for function '$functionName' (ID: $Id):"
                Write-Host $body
                return
            }

            if ($PSCmdlet.ShouldProcess("$functionName (ID: $Id)", "Update Advanced Hunting function")) {
                Write-Verbose "Updating Advanced Hunting function: $functionName (ID: $Id)"

                & $checkHuntingConnection
                $result = Invoke-XdrPortalWriteRequest -Uri $Uri -Method PATCH -Body $body -WebSession $huntingSession -Headers $huntingHeaders

                # Clear the cache for the Get cmdlet
                Clear-XdrCache -CacheKey "XdrAdvancedHuntingFunction" -TenantId $huntingTenant -ErrorAction SilentlyContinue

                Write-Verbose "Successfully updated function with ID: $($result.Id)"
                $result
            }
        } catch {
            Write-Error "Failed to update Advanced Hunting function with ID '$Id': $($_.Exception.Message)"
        }
    }
}
