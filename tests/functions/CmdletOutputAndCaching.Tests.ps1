$helperPath = Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1'
. $helperPath

Describe 'Cmdlet output and caching behavior' -Tag 'Functions', 'Output', 'Caching', 'ReviewRegression' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals

        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
        }
    }

    It 'sends invariant Action Center history dates with <Name>' -ForEach @(
        @{ Name = 'an explicit start date'; Window = @{ FromDate = [datetime]::new(2025, 1, 2, 3, 4, 5, 456, [DateTimeKind]::Utc) } }
        @{ Name = 'a month lookback'; Window = @{ Months = 1 } }
    ) {
        Mock Invoke-RestMethod {
            [pscustomobject]@{ Results = @([pscustomobject]@{ Id = 'history-record' }) }
        } -ModuleName XDRInternals

        $toDate = [datetime]::new(2025, 2, 2, 3, 4, 5, 456, [DateTimeKind]::Utc)
        $thread = [System.Threading.Thread]::CurrentThread
        $previousCulture = $thread.CurrentCulture
        try {
            $thread.CurrentCulture = [cultureinfo]'th-TH'
            $result = Get-XdrActionsCenterHistory -ToDate $toDate @Window
        } finally {
            $thread.CurrentCulture = $previousCulture
        }

        $result.Id | Should -Be 'history-record'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Uri.Query -cmatch '[?&]fromDate=2025-01-02T03%3A04%3A05\.456Z(&|$)' -and
            $Uri.Query -cmatch '[?&]toDate=2025-02-02T03%3A04%3A05\.456Z(&|$)'
        }
    }

    It 'binds refreshed REST headers and preserves HTTP status for callers' {
        Mock Update-XdrConnectionSettings {
            InModuleScope XDRInternals {
                $script:headers = @{ Authorization = 'refreshed' }
                $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            }
        } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            if ($Headers.Authorization -ne 'refreshed') { throw 'stale_headers' }
            if ($null -eq $WebSession) { throw 'missing_session' }
            $failure = [System.InvalidOperationException]::new('unauthorized')
            $failure | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 403 })
            throw $failure
        } -ModuleName XDRInternals

        $status = $null
        try {
            Invoke-XdrRestMethod -Uri 'https://security.microsoft.com/apiproxy/hunting/huntingService/schema' -ErrorAction Stop
        } catch {
            if ($null -eq $_.Exception.Response) { throw "unexpected_exception_type: $($_.Exception.GetType().Name) $($_.Exception.Message)" }
            $status = $_.Exception.Response.StatusCode
        }
        $status | Should -Be 403
    }

    It 'documents and refreshes the device group cache when creating RBAC groups' {
        Mock Get-XdrEndpointDeviceRbacGroup {
            @(
                [pscustomobject]@{ Name = 'Tier 0'; Priority = 0 }
                [pscustomobject]@{ Name = 'All devices'; Priority = 999 }
            )
        } -ModuleName XDRInternals
        Mock Set-XdrEndpointDeviceRbacGroup {
            param($GroupObject)
            @($GroupObject)
        } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals

        $groupObject = [pscustomobject]@{
            id           = ''
            name         = 'Pester Smoke Device Group'
            description  = 'Validation group'
            machinesRule = @()
        }

        $result = @(New-XdrEndpointDeviceRbacGroup -GroupObject $groupObject -Confirm:$false)
        $helpText = Get-Help New-XdrEndpointDeviceRbacGroup -Full | Out-String
        $outputTypes = (Get-Command New-XdrEndpointDeviceRbacGroup).OutputType.Type.FullName

        $groupObject.Priority | Should -Be 1
        $result | Should -HaveCount 3
        $helpText | Should -Not -Match 'includes caching support'
        $helpText | Should -Match '(?is)GroupObject.*required'
        $outputTypes | Should -Contain 'System.Object[]'
        Should -Invoke Set-XdrEndpointDeviceRbacGroup -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            @($GroupObject).Count -eq 3 -and
            $GroupObject[-1].name -eq 'Pester Smoke Device Group' -and
            $GroupObject[-1].Priority -eq 1
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $CacheKey -eq 'GetXdrEndpointDeviceRbacGroup' -and
            $TTLMinutes -eq 30 -and
            @($Value).Count -eq 3
        }
    }

    It 'still throws a clear error when GroupObject is omitted' {
        { New-XdrEndpointDeviceRbacGroup -Confirm:$false } |
            Should -Throw -ExpectedMessage '*GroupObject is required*'
    }

    It 'returns the created Advanced Hunting function to the pipeline' {
        Mock Invoke-RestMethod {
            [pscustomobject]@{
                Id   = 42
                Name = 'PesterSmokeFunction'
            }
        } -ModuleName XDRInternals

        $result = New-XdrAdvancedHuntingFunction -Name 'PesterSmokeFunction' -KQLQuery 'DeviceInfo | take 1' -Confirm:$false

        $result.Id | Should -Be 42
        $result.Name | Should -Be 'PesterSmokeFunction'
    }

    It 'returns the updated Advanced Hunting function to the pipeline' {
        Mock Get-XdrAdvancedHuntingFunction {
            [pscustomobject]@{
                Id              = 42
                Name            = 'ExistingFunction'
                Body            = 'DeviceInfo | take 1'
                Description     = 'Existing description'
                IsShared        = $false
                Path            = ''
                InputParameters = @()
            }
        } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            [pscustomobject]@{
                Id   = 42
                Name = 'UpdatedFunction'
            }
        } -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals

        $result = Set-XdrAdvancedHuntingFunction -Id 42 -Name 'UpdatedFunction' -Confirm:$false

        $result.Name | Should -Be 'UpdatedFunction'
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $CacheKey -eq 'XdrAdvancedHuntingFunction'
        }
    }

    It 'returns created custom collection rules to the pipeline' {
        $rulePath = Join-Path $TestDrive 'custom-collection-rule.yaml'
        @'
name: Pester Smoke Rule
description: Validation rule
platform: Windows
scope: Organization
table: DeviceEvents
actionType: RegistryValueSet
filters:
  conditionType: Operational
  logicalOperator: AND
  conditions: []
'@ | Set-Content -Path $rulePath -Encoding UTF8

        Mock Get-XdrTenantContext {
            [pscustomobject]@{
                AuthInfo = [pscustomobject]@{
                    UserName = 'pester@contoso.com'
                }
            }
        } -ModuleName XDRInternals
        Mock Get-XdrEndpointConfigurationCustomCollectionRule { @() } -ModuleName XDRInternals
        Mock ConvertTo-ApiFilterFormat { @{ parsed = $true } } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            [pscustomobject]@{
                ruleId   = '11111111-1111-1111-1111-111111111111'
                ruleName = 'Pester Smoke Rule'
            }
        } -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals

        function global:ConvertFrom-Yaml {
            param([string]$Yaml, [switch]$AllDocuments)

            [ordered]@{
                name        = 'Pester Smoke Rule'
                description = 'Validation rule'
                platform    = 'Windows'
                scope       = 'Organization'
                table       = 'DeviceEvents'
                actionType  = 'RegistryValueSet'
                filters     = [ordered]@{
                    conditionType   = 'Operational'
                    logicalOperator = 'AND'
                    conditions      = @()
                }
            }
        }

        try {
            $result = New-XdrEndpointConfigurationCustomCollectionRule -FilePath $rulePath -Enabled:$true -Confirm:$false
        } finally {
            Remove-Item Function:\ConvertFrom-Yaml -ErrorAction SilentlyContinue
        }

        $result.ruleId | Should -Be '11111111-1111-1111-1111-111111111111'
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $CacheKey -eq 'XdrEndpointConfigurationCustomCollectionRule'
        }
    }

    It 'includes API error details when custom collection rule creation fails' {
        $rulePath = Join-Path $TestDrive 'custom-collection-rule-error.yaml'
        'name: Pester Error Rule' | Set-Content -Path $rulePath -Encoding UTF8

        Mock Get-XdrTenantContext {
            [pscustomobject]@{
                AuthInfo = [pscustomobject]@{
                    UserName = 'pester@contoso.com'
                }
            }
        } -ModuleName XDRInternals
        Mock Get-XdrEndpointConfigurationCustomCollectionRule { @() } -ModuleName XDRInternals
        Mock ConvertTo-ApiFilterFormat { @{ parsed = $true } } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            $errorRecord = [System.Management.Automation.ErrorRecord]::new(
                [System.Exception]::new('Response status code does not indicate success: 400 (Bad Request).'),
                'HttpError',
                [System.Management.Automation.ErrorCategory]::InvalidOperation,
                $null
            )
            $errorRecord.ErrorDetails = [System.Management.Automation.ErrorDetails]::new('{"message":"ActionType is not supported for table"}')
            throw $errorRecord
        } -ModuleName XDRInternals

        function global:ConvertFrom-Yaml {
            param([string]$Yaml, [switch]$AllDocuments)

            [ordered]@{
                name       = 'Pester Error Rule'
                platform   = 'Windows'
                scope      = 'Organization'
                table      = 'DeviceEvents'
                actionType = 'RegistryValueSet'
                filters    = [ordered]@{ operator = 'And'; expressions = @() }
            }
        }

        try {
            New-XdrEndpointConfigurationCustomCollectionRule -FilePath $rulePath -Confirm:$false -ErrorVariable createErrors -ErrorAction SilentlyContinue
        } finally {
            Remove-Item Function:\ConvertFrom-Yaml -ErrorAction SilentlyContinue
        }

        $createError = @($createErrors | Where-Object { $_.Exception.Message -like 'Failed to create custom collection rule*' })
        $createError | Should -HaveCount 1
        $createError[0].Exception.Message | Should -Match '400 \(Bad Request\)'
        $createError[0].Exception.Message | Should -Match 'ActionType is not supported for table'
    }

    It 'creates every rule from a multi-rule YAML file and continues past invalid rules' {
        $rulePath = Join-Path $TestDrive 'custom-collection-rules-multi.yaml'
        'name: placeholder' | Set-Content -Path $rulePath -Encoding UTF8

        Mock Get-XdrTenantContext {
            [pscustomobject]@{ AuthInfo = [pscustomobject]@{ UserName = 'pester@contoso.com' } }
        } -ModuleName XDRInternals
        Mock Get-XdrEndpointConfigurationCustomCollectionRule { @() } -ModuleName XDRInternals
        Mock ConvertTo-ApiFilterFormat { @{ parsed = $true } } -ModuleName XDRInternals
        Mock Invoke-RestMethod { [pscustomobject]@{ ruleId = [guid]::NewGuid().Guid } } -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals

        function global:ConvertFrom-Yaml {
            param([string]$Yaml, [switch]$AllDocuments)

            if (-not $AllDocuments) {
                throw 'Expected -AllDocuments'
            }
            $validRule = { param($Name) @{ name = $Name; platform = 'Windows'; scope = 'Organization'; table = 'DeviceEvents'; actionType = 'RegistryValueSet'; filters = @{ operator = 'And'; expressions = @() } } }
            & $validRule 'Rule One'
            @{ name = 'Broken Rule'; platform = 'Windows' }
            & $validRule 'Rule Three'
            $null
        }

        try {
            $result = New-XdrEndpointConfigurationCustomCollectionRule -FilePath $rulePath -Confirm:$false -ErrorVariable createErrors -ErrorAction SilentlyContinue
        } finally {
            Remove-Item Function:\ConvertFrom-Yaml -ErrorAction SilentlyContinue
        }

        @($result) | Should -HaveCount 2
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $Body -match '"ruleName":\s*"Rule One"' }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $Body -match '"ruleName":\s*"Rule Three"' }
        $ruleErrors = @($createErrors | Where-Object { $_.Exception.Message -like 'Failed to create custom collection rule*' })
        $ruleErrors | Should -HaveCount 1
        $ruleErrors[0].Exception.Message | Should -Match "'Broken Rule'.*Missing required property: scope"
    }

    It 'sends tags from YAML when creating a tag-scoped custom collection rule' {
        $rulePath = Join-Path $TestDrive 'custom-collection-rule-tags.yaml'
        'name: Pester Tag Rule' | Set-Content -Path $rulePath -Encoding UTF8

        Mock Get-XdrTenantContext {
            [pscustomobject]@{ AuthInfo = [pscustomobject]@{ UserName = 'pester@contoso.com' } }
        } -ModuleName XDRInternals
        Mock Get-XdrEndpointConfigurationCustomCollectionRule { @() } -ModuleName XDRInternals
        Mock ConvertTo-ApiFilterFormat { @{ parsed = $true } } -ModuleName XDRInternals
        Mock Invoke-RestMethod { [pscustomobject]@{ ruleId = '33333333-3333-3333-3333-333333333333' } } -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals

        function global:ConvertFrom-Yaml {
            param([string]$Yaml, [switch]$AllDocuments)

            @{
                name       = 'Pester Tag Rule'
                platform   = 'Windows'
                scope      = 'Tags'
                tags       = [System.Collections.Generic.List[object]]@('Servers')
                table      = 'DeviceScriptEvents'
                actionType = 'AmsiScriptContent'
                filters    = @{ operator = 'And'; expressions = @() }
            }
        }

        try {
            $null = New-XdrEndpointConfigurationCustomCollectionRule -FilePath $rulePath -Confirm:$false
        } finally {
            Remove-Item Function:\ConvertFrom-Yaml -ErrorAction SilentlyContinue
        }

        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'Post' -and $Body -match '"tags":\s*\[\s*"Servers"\s*\]'
        }
    }

    It 'rejects tag-scoped custom collection rules without tags before calling the API' {
        $rulePath = Join-Path $TestDrive 'custom-collection-rule-no-tags.yaml'
        'name: Pester Missing Tags' | Set-Content -Path $rulePath -Encoding UTF8

        Mock Get-XdrTenantContext {
            [pscustomobject]@{ AuthInfo = [pscustomobject]@{ UserName = 'pester@contoso.com' } }
        } -ModuleName XDRInternals
        Mock Get-XdrEndpointConfigurationCustomCollectionRule { @() } -ModuleName XDRInternals
        Mock Invoke-RestMethod {} -ModuleName XDRInternals

        function global:ConvertFrom-Yaml {
            param([string]$Yaml, [switch]$AllDocuments)

            @{
                name       = 'Pester Missing Tags'
                platform   = 'Windows'
                scope      = 'Tags'
                table      = 'DeviceScriptEvents'
                actionType = 'AmsiScriptContent'
                filters    = @{ operator = 'And'; expressions = @() }
            }
        }

        try {
            New-XdrEndpointConfigurationCustomCollectionRule -FilePath $rulePath -Confirm:$false -ErrorVariable createErrors -ErrorAction SilentlyContinue
        } finally {
            Remove-Item Function:\ConvertFrom-Yaml -ErrorAction SilentlyContinue
        }

        ($createErrors.Exception.Message -join "`n") | Should -Match "scope 'Tags' but no 'tags'"
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'exports tags of tag-scoped custom collection rules to YAML' {
        function global:ConvertTo-Yaml {
            param($Data)

            $Data | ConvertTo-Json -Depth 10
        }

        try {
            $yaml = InModuleScope XDRInternals {
                ConvertTo-CustomCollectionYaml -Rules @([pscustomobject]@{
                        ruleName   = 'Tagged Rule'
                        isEnabled  = $false
                        platform   = 'Windows'
                        scope      = 'Tags'
                        tags       = @('Servers')
                        table      = 'DeviceScriptEvents'
                        actionType = 'AmsiScriptContent'
                        filters    = [pscustomobject]@{ operator = 'And'; expressions = @() }
                    })
            }
        } finally {
            Remove-Item Function:\ConvertTo-Yaml -ErrorAction SilentlyContinue
        }

        $yaml | Should -Match '"tags":\s*\[\s*"Servers"\s*\]'
    }

    It 'returns updated custom collection rules to the pipeline' {
        $existingRule = [pscustomobject]@{
            ruleId              = '22222222-2222-2222-2222-222222222222'
            ruleName            = 'Existing Rule'
            ruleDescription     = 'Existing description'
            isEnabled           = $true
            platform            = 'Windows'
            scope               = 'Organization'
            table               = 'DeviceEvents'
            actionType          = 'RegistryValueSet'
            filters             = @{}
            tags                = @()
            createdBy           = 'pester@contoso.com'
            creationDateTimeUtc = '2026-01-01T00:00:00Z'
            version             = 3
            updateKey           = 'update-key'
        }
        Mock Get-XdrTenantContext {
            [pscustomobject]@{
                AuthInfo = [pscustomobject]@{
                    UserName = 'pester@contoso.com'
                }
            }
        } -ModuleName XDRInternals
        Mock Get-XdrEndpointConfigurationCustomCollectionRule { @($existingRule) } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            [pscustomobject]@{
                ruleId   = '22222222-2222-2222-2222-222222222222'
                ruleName = 'Updated Rule'
            }
        } -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals

        $inputRule = [pscustomobject]@{
            ruleId          = '22222222-2222-2222-2222-222222222222'
            ruleName        = 'Updated Rule'
            ruleDescription = 'Updated description'
            isEnabled       = $false
            platform        = 'Windows'
            scope           = 'Organization'
            table           = 'DeviceEvents'
            actionType      = 'RegistryValueSet'
            filters         = @{}
            tags            = @()
        }

        $result = Set-XdrEndpointConfigurationCustomCollectionRule -InputObject $inputRule -Confirm:$false

        $result.ruleName | Should -Be 'Updated Rule'
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $CacheKey -eq 'XdrEndpointConfigurationCustomCollectionRule'
        }
    }

    It 'clears tags on YAML updates to Organization and inherits omitted tags for Tags scope' {
        $ruleId = '22222222-2222-2222-2222-222222222222'
        $rulePath = Join-Path $TestDrive 'custom-collection-update.yaml'
        $rule = [ordered]@{
            name       = 'Existing Rule'
            enabled    = $false
            platform   = 'Windows'
            scope      = 'Organization'
            table      = 'DeviceEvents'
            actionType = 'RegistryValueSet'
            filters    = @{}
        }
        Mock Get-XdrTenantContext {
            @{ AuthInfo = @{ UserName = 'pester@contoso.com' } }
        } -ModuleName XDRInternals
        Mock Get-XdrEndpointConfigurationCustomCollectionRule {
            [pscustomobject]@{
                ruleId = '22222222-2222-2222-2222-222222222222'
                scope  = 'Tags'
                tags   = @('Servers')
            }
        } -ModuleName XDRInternals
        Mock ConvertTo-ApiFilterFormat { @{} } -ModuleName XDRInternals
        Mock Invoke-RestMethod {} -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals

        function global:ConvertFrom-Yaml {
            [CmdletBinding()]
            param([string]$Yaml)

            ConvertFrom-Json -InputObject $Yaml -AsHashtable
        }

        try {
            $rule | ConvertTo-Json | Set-Content -LiteralPath $rulePath
            Set-XdrEndpointConfigurationCustomCollectionRule -FilePath $rulePath -RuleId $ruleId -Confirm:$false -ErrorAction Stop

            $rule.scope = 'Tags'
            $rule | ConvertTo-Json | Set-Content -LiteralPath $rulePath
            Set-XdrEndpointConfigurationCustomCollectionRule -FilePath $rulePath -RuleId $ruleId -Confirm:$false -ErrorAction Stop
        } finally {
            Remove-Item Function:\ConvertFrom-Yaml -ErrorAction SilentlyContinue
        }

        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $request = ConvertFrom-Json -InputObject $Body -AsHashtable
            $Method -eq 'Put' -and $request.scope -eq 'Organization' -and
            $request.Contains('tags') -and $null -eq $request.tags
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $request = ConvertFrom-Json -InputObject $Body -AsHashtable
            $Method -eq 'Put' -and $request.scope -eq 'Tags' -and
            $request.tags -is [array] -and $request.tags.Count -eq 1 -and $request.tags[0] -ceq 'Servers'
        }
    }

    It 'uses stable cache keys for paged incident retrieval' {
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock ConvertFrom-XdrDetectionSourceId { 'Email' } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            $request = $Body | ConvertFrom-Json
            switch ($request.pageIndex) {
                1 {
                    @(
                        [pscustomobject]@{ Severity = 128; DetectionSources = @(1) }
                        [pscustomobject]@{ Severity = 64; DetectionSources = @() }
                    )
                }
                2 {
                    @(
                        [pscustomobject]@{ Severity = 32; DetectionSources = @() }
                    )
                }
                default { @() }
            }
        } -ModuleName XDRInternals

        $result = @(Get-XdrIncident -TitleSearchTerms 'malware', 'phishing' -LookBackInDays 7 -SortByField CreatedDate -SortOrder Ascending -PageSize 2 -All)

        $result | Should -HaveCount 3
        $result[0].SeverityName | Should -Be 'Medium'
        @($result[0].DetectionSourceNames) | Should -Contain 'Email'
        Should -Invoke Get-XdrCache -ModuleName XDRInternals -Times 2 -Exactly -ParameterFilter {
            $CacheKey -match '^XdrIncidents_[0-9a-f]{64}$'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 2 -Exactly -ParameterFilter {
            $CacheKey -match '^XdrIncidents_[0-9a-f]{64}$'
        }
    }

    It 'keeps ambiguous title search term arrays in separate cache entries' {
        $observedCacheKeys = [System.Collections.Generic.List[string]]::new()
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {
            $observedCacheKeys.Add($CacheKey)
        } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            @([pscustomobject]@{ Severity = 64; DetectionSources = @() })
        } -ModuleName XDRInternals

        $null = Get-XdrIncident -TitleSearchTerms 'alpha,beta', 'gamma' -PageSize 1
        $null = Get-XdrIncident -TitleSearchTerms 'alpha', 'beta,gamma' -PageSize 1

        $observedCacheKeys | Should -HaveCount 2
        $observedCacheKeys[0] | Should -Not -Be $observedCacheKeys[1]
        $observedCacheKeys | ForEach-Object { $_ | Should -Match '^XdrIncidents_[0-9a-f]{64}$' }
    }

    It 'returns flattened unified RBAC workload settings plus cloud scoping status' {
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            [pscustomobject]@{
                workloads = [pscustomobject]@{
                    Aad = [pscustomobject]@{
                        isWorkloadEligible                = $true
                        isWorkloadProvisioned             = $true
                        isUrbacEnabled                    = $true
                        migrationInfo                     = [pscustomobject]@{
                            lastImportedDate = '2026-01-01T00:00:00Z'
                            hasRoles         = $true
                        }
                        userAccessLevel                   = 'Admin'
                        maxAccessLevelForAllUnifiedScopes = 'Admin'
                        maxAccessLevelIgnoreScopes        = 'Reader'
                        hasEnablementToggle               = $true
                        uiTextKey                         = 'aad'
                    }
                    Mdo = [pscustomobject]@{
                        isWorkloadEligible                = $true
                        isWorkloadProvisioned             = $true
                        isUrbacEnabled                    = $false
                        migrationInfo                     = [pscustomobject]@{
                            lastImportedDate = $null
                            hasRoles         = $false
                        }
                        userAccessLevel                   = 'Reader'
                        maxAccessLevelForAllUnifiedScopes = 'Reader'
                        maxAccessLevelIgnoreScopes        = 'Reader'
                        hasEnablementToggle               = $false
                        uiTextKey                         = 'mdo'
                        isExoEnabled                      = $true
                    }
                }
                cloudScopingActivationStatus = 'Enabled'
            }
        } -ModuleName XDRInternals

        $result = @(Get-XdrConfigurationUnifiedRBACWorkload)
        $cloudScoping = $result | Where-Object Workload -eq 'CloudScopingActivationStatus'
        $mdo = $result | Where-Object Workload -eq 'DefenderForOffice365'

        $result | Should -HaveCount 3
        ($result | Where-Object Workload -eq 'EntraID').IsUrbacEnabled | Should -BeTrue
        $mdo.IsExoEnabled | Should -BeTrue
        $cloudScoping.CloudScopingActivationStatus | Should -Be 'Enabled'
    }

    It 'returns normalized alert service settings as objects' {
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            [pscustomobject]@{
                Mdc = [pscustomobject]@{
                    reasons         = @()
                    feedback        = 'feedback'
                    disabledTime    = '2026-01-02T00:00:00Z'
                    disablementType = 'Manual'
                }
                Aad = [pscustomobject]@{
                    reasons         = @('TenantDisabled')
                    feedback        = $null
                    disabledTime    = $null
                    disablementType = 'Inherited'
                }
            }
        } -ModuleName XDRInternals

        $result = @(Get-XdrConfigurationAlertServiceSetting)
        $outputTypes = (Get-Command Get-XdrConfigurationAlertServiceSetting).OutputType.Type.FullName

        $result | Should -HaveCount 2
        ($result | Where-Object Service -eq 'DefenderForCloud').AlertSetting | Should -Be 'MonitorAllAlerts'
        ($result | Where-Object Service -eq 'EntraID').AlertSetting | Should -Be 'TenantDisabled'
        $outputTypes | Should -Contain 'System.Object[]'
    }
}
