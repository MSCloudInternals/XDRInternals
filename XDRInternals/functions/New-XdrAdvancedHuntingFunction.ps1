function New-XdrAdvancedHuntingFunction {
    <#
    .SYNOPSIS
        Creates a new Advanced Hunting function in Microsoft Defender XDR.

    .DESCRIPTION
        Creates a new saved function for Advanced Hunting queries in Microsoft Defender XDR.
        These functions can be reused across multiple hunting queries and detection rules.
        Functions can be shared with the organization or kept private in folder structures.

    .PARAMETER Name
        The name of the function. This will be used to call the function in queries.

    .PARAMETER KQLQuery
        The KQL (Kusto Query Language) body of the function.
        This is the query logic that will be executed when the function is called.

    .PARAMETER Description
        Optional description of what the function does.

    .PARAMETER IsShared
        Switch to make the function shared with the organization.
        If not specified, the function will be private to the creator.

    .PARAMETER FolderPath
        Optional folder path for organizing private functions.
        Use forward slashes (/) or backslashes (\) - they will be automatically converted to double backslashes.
        Example: "MyFolder/SubFolder" or "MyFolder\SubFolder"

    .PARAMETER InputParameters
        Optional function parameter definitions. Pass the InputParameters value from a saved
        function's detail object to reuse its definitions, or supply one or more parameter
        objects or dictionaries. Scalar definitions use Id, Name, CslType, and optional
        DefaultValue as KQL literal text. Tabular definitions use a null CslType and a
        Columns array. Tabular definitions are sent before scalar definitions, as in the
        portal. Omit this parameter or pass null to send an empty parameter list.

    .PARAMETER WhatIf
        Shows what would happen if the cmdlet runs. The function is not created.

    .PARAMETER Confirm
        Prompts you for confirmation before running the cmdlet.

    .EXAMPLE
        New-XdrAdvancedHuntingFunction -Name "GetSuspiciousLogons" -KQLQuery "DeviceLogonEvents | where LogonType == 'Network'" -IsShared
        Creates a shared function that can be used across the organization.

    .EXAMPLE
        New-XdrAdvancedHuntingFunction -Name "ExtendedEntraIdSignInEvents" -KQLQuery $query -Description "Combines XDR and Sentinel data" -IsShared
        Creates a shared function with a description.

    .EXAMPLE
        New-XdrAdvancedHuntingFunction -Name "MyFunction" -KQLQuery "DeviceEvents" -FolderPath "TestFolder/SubFolder"
        Creates a private function in a folder structure.

    .EXAMPLE
        $definition = @{ Id = 1; Name = 'message'; CslType = 'string'; DefaultValue = "'sample'" }
        New-XdrAdvancedHuntingFunction -Name "PrintMessage" -KQLQuery 'print Message=message' -InputParameters $definition
        Creates a private function with a string parameter and a default value.

    .EXAMPLE
        $query = @"
        EntraIdSignInEvents
        | where RiskLevelAggregated > 50
        | project Timestamp, AccountUpn, IPAddress
        "@
        New-XdrAdvancedHuntingFunction -Name "HighRiskSignIns" -KQLQuery $query -Description "Returns high-risk sign-ins" -IsShared
        Creates a shared function with a multi-line query.

    .OUTPUTS
        Object
        Returns the created function object from the API including:
        - Id: Unique identifier for the function
        - Name: Function name
        - Body: KQL query body
        - Description: Function description
        - Path: Folder path
        - IsShared: Sharing status
        - CreatedBy: Creator's UPN
        - LastUpdatedBy: Last updater's UPN
        - LastUpdateTime: Last update timestamp
        - InputParameters: Function parameter definitions
        - OutputColumns: Schema of the function output

    .NOTES
        Functions can be called in queries using their name, e.g.: GetSuspiciousLogons()
        Shared functions are visible to all users in the organization.
        Private functions can be organized in folders for better management.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$KQLQuery,

        [Parameter()]
        [string]$Description = "",

        [Parameter()]
        [switch]$IsShared,

        [Parameter()]
        [string]$FolderPath = "",

        [Parameter()]
        [object[]]$InputParameters = @()
    )

    begin {
        Update-XdrConnectionSettings
        $connection = Get-XdrPortalConnectionSnapshot
    }

    process {
        try {
            # Normalize folder path: convert / or \ to \\
            if (-not [string]::IsNullOrWhiteSpace($FolderPath)) {
                # Replace forward slashes with backslashes first
                $normalizedPath = $FolderPath -replace '/', '\'
                # Then double the backslashes for JSON
                $normalizedPath = $normalizedPath -replace '\\', '\\'
            } else {
                $normalizedPath = ""
            }

            $knownFields = [System.Collections.Generic.HashSet[string]]::new(
                [string[]]@('Name', 'CslType', 'Columns'), [StringComparer]::OrdinalIgnoreCase
            )
            $validatedParameters = foreach ($definition in $InputParameters) {
                $isDictionary = $definition -is [System.Collections.IDictionary]
                if (-not $isDictionary -and
                    $definition -isnot [System.Management.Automation.PSCustomObject]) {
                    throw 'InputParameters must contain parameter objects or dictionaries.'
                }
                $fields = if ($isDictionary) {
                    $definition.psbase.Keys
                } else {
                    $definition.PSObject.Properties.Name
                }
                $values = [System.Collections.Generic.Dictionary[string, object]]::new(
                    [StringComparer]::OrdinalIgnoreCase
                )
                foreach ($field in $fields) {
                    if (-not $knownFields.Contains($field)) { continue }
                    if ($isDictionary) {
                        $value = $definition[$field]
                    } else {
                        $value = $definition.PSObject.Properties[$field].Value
                    }
                    if (-not $values.TryAdd($field, $value)) {
                        throw "InputParameters contains ambiguous variants of the '$field' field."
                    }
                }

                $parameterName = $values['Name']
                if ($parameterName -isnot [string] -or [string]::IsNullOrWhiteSpace($parameterName) -or
                    -not $values.ContainsKey('CslType')) {
                    throw 'Each InputParameters definition must have a nonempty Name and a CslType field.'
                }
                $parameterType = $values['CslType']
                $isScalar = $null -ne $parameterType
                if ($isScalar -and ($parameterType -isnot [string] -or [string]::IsNullOrWhiteSpace($parameterType))) {
                    throw 'A scalar InputParameters definition must have a nonempty string CslType.'
                }
                if (-not $isScalar -and $values['Columns'] -isnot [System.Collections.IList]) {
                    throw 'A tabular InputParameters definition must have a Columns array.'
                }
                [pscustomobject]@{ IsScalar = $isScalar; Definition = $definition }
            }
            $functionInputParameters = @($validatedParameters | Sort-Object -Stable -Property IsScalar |
                ForEach-Object { $_.Definition })

            # Build API request body
            $body = @{
                Name            = $Name
                Path            = $normalizedPath
                Description     = $Description
                InputParameters = $functionInputParameters
                IsShared        = $IsShared.IsPresent
                Body            = $KQLQuery
            } | ConvertTo-Json -Depth 10

            $Uri = "https://security.microsoft.com/apiproxy/hunting/huntingService/savedFunctions"

            # If WhatIf is specified, output the JSON body
            if ($WhatIfPreference) {
                Write-Host "JSON Body for function '$Name':"
                Write-Host $body
                return
            }

            if ($PSCmdlet.ShouldProcess($Name, "Create Advanced Hunting function")) {
                Write-Verbose "Creating Advanced Hunting function: $Name"

                Assert-XdrPortalConnection -Connection $connection
                $result = Invoke-XdrPortalWriteRequest -Uri $Uri -Method Post -Body $body -WebSession $connection.Session -Headers $connection.Headers
                Clear-XdrCache -CacheKey 'XdrAdvancedHuntingFunction' -TenantId $connection.TenantId -ErrorAction SilentlyContinue

                Write-Verbose "Successfully created function with ID: $($result.Id)"
                $result
            }
        } catch {
            Write-Error "Failed to create Advanced Hunting function '$Name': $($_.Exception.Message)"
        }
    }
}
