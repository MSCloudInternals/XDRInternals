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

    It 'refreshes the correct rules cache and blocks a duplicate after New with <mode>' -ForEach @(
        @{ mode = 'tenant headers only'; tenant = 'tenant-a' }
        @{ mode = 'a selected tenant'; tenant = 'tenant-a'; selected = $true }
        @{ mode = 'the unscoped default'; tenant = '' }
        @{ mode = 'a forced Get after warming the cache'; tenant = 'tenant-a'; force = $true }
        @{ mode = 'a connection replacement during POST'; tenant = 'tenant-a'; drift = $true }
    ) {
        $ruleName = 'Pester New Cache Rule'
        $rulePath = Join-Path $TestDrive 'new-cache-rule.yaml'
        @{
            name = $ruleName; platform = 'Windows'; scope = 'Organization'; table = 'DeviceEvents'
            actionType = 'RegistryValueSet'; filters = @{ operator = 'And'; expressions = @() }
        } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $rulePath

        function global:ConvertFrom-Yaml {
            [CmdletBinding()]
            param([string]$Yaml, [switch]$AllDocuments)

            ConvertFrom-Json -InputObject $Yaml -AsHashtable
        }

        $headers = if ($tenant) { @{ 'x-tid' = $tenant; 'tenant-id' = $tenant } } else { @{} }
        $original = InModuleScope XDRInternals -Parameters @{ FixtureHeaders = $headers; Selected = $selected } {
            param($FixtureHeaders, $Selected)

            $previous = @{ Cache = $script:XdrCacheStore; Headers = $script:headers; Session = $script:session }
            $script:XdrCacheStore = @{}
            $script:headers = $FixtureHeaders
            if ($Selected) {
                Set-XdrCache -CacheKey 'XdrTenantId' -Value 'tenant-a' -TTLMinutes 5
            }
            Set-XdrCache -CacheKey 'XdrEndpointConfigurationCustomCollectionRule' -TenantId tenant-b -Value @(
                [pscustomobject]@{ ruleName = 'Tenant B existing rule' }
            ) -TTLMinutes 5
            $previous
        }
        $state = @{ Gets = 0; Rules = @([pscustomobject]@{ ruleName = 'Existing rule' }) }

        Mock Get-XdrTenantContext {
            [pscustomobject]@{ AuthInfo = [pscustomobject]@{ UserName = 'pester@contoso.com' } }
        } -ModuleName XDRInternals
        Mock Invoke-RestMethod { throw "Unexpected custom collection request: $Method $Uri" } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            $state.Gets++
            return ,$state.Rules
        } -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and $Uri.AbsolutePath -eq '/apiproxy/mtp/mdeCustomCollection/rules'
        }
        Mock Invoke-RestMethod {
            $body = ConvertFrom-Json -InputObject $Body
            $created = [pscustomobject]@{ ruleId = '44444444-4444-4444-4444-444444444444'; ruleName = $body.ruleName }
            $state.Rules += $created
            if ($drift) {
                InModuleScope XDRInternals {
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-b'; 'tenant-id' = 'tenant-b' }
                    Set-XdrCache -CacheKey 'XdrTenantId' -Value 'tenant-b' -TTLMinutes 5
                }
            }
            $created
        } -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Post' -and $Uri.AbsolutePath -eq '/apiproxy/mtp/mdeCustomCollection/rules'
        }

        try {
            (Get-XdrEndpointConfigurationCustomCollectionRule -ErrorAction Stop).ruleName | Should -BeExactly 'Existing rule'
            $created = New-XdrEndpointConfigurationCustomCollectionRule -FilePath $rulePath -Confirm:$false -ErrorAction Stop
            $created.ruleName | Should -BeExactly $ruleName
            $state.Gets | Should -Be 1

            if ($drift) {
                (Get-XdrEndpointConfigurationCustomCollectionRule -ErrorAction Stop).ruleName | Should -BeExactly 'Tenant B existing rule'
                InModuleScope XDRInternals -Parameters @{ Original = $original; FixtureHeaders = $headers } {
                    param($Original, $FixtureHeaders)

                    $script:session = $Original.Session
                    $script:headers = $FixtureHeaders
                    Clear-XdrCache -CacheKey 'XdrTenantId'
                }
            }

            $warmRules = @(Get-XdrEndpointConfigurationCustomCollectionRule -ErrorAction Stop)
            $getsAfterWarming = $state.Gets
            {
                New-XdrEndpointConfigurationCustomCollectionRule -FilePath $rulePath -Confirm:$false -ErrorAction Stop
            } | Should -Throw '*already exists*'
            $warmRules.ruleName | Should -Contain $ruleName
            $getsAfterWarming | Should -Be 2
            $state.Gets | Should -Be $getsAfterWarming
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $Method -eq 'Post' }

            if ($force) {
                @(Get-XdrEndpointConfigurationCustomCollectionRule -Force -ErrorAction Stop).ruleName | Should -Contain $ruleName
                $state.Gets | Should -Be 3
            }
        } finally {
            Remove-Item Function:\ConvertFrom-Yaml -ErrorAction SilentlyContinue
            InModuleScope XDRInternals -Parameters @{ Original = $original } {
                param($Original)

                $script:XdrCacheStore = $Original.Cache
                $script:headers = $Original.Headers
                $script:session = $Original.Session
            }
        }
    }

    It 'keeps a multi-rule New invocation on its original connection in <mode>' -ForEach @(
        @{ mode = 'normal import'; expectedRequests = @('GET:tenant-a', 'POST:tenant-a', 'GET:tenant-a', 'POST:tenant-a', 'GET:tenant-a', 'POST:tenant-a') }
        @{ mode = 'WhatIf'; preview = $true; expectedRequests = @('GET:tenant-a') }
        @{ mode = 'filter conversion drift'; drift = $true; expectedRequests = @('GET:tenant-a', 'POST:tenant-a', 'GET:tenant-a') }
    ) {
        $names = @('First fixture', 'Switching fixture', 'Last fixture')
        $rules = foreach ($ruleName in $names) {
            @{
                name = $ruleName; platform = 'Windows'; scope = 'Organization'; table = 'DeviceNetworkEvents'
                actionType = 'ConnectionSuccess'
                filters = @{
                    operator = 'And'
                    expressions = @(@{ filter = 'Equals'; source = 'InitiatingProcessFileName'; values = @("$ruleName.exe") })
                }
            }
        }
        $firstPath = Join-Path $TestDrive 'multi-rule-first.yaml'
        $secondPath = Join-Path $TestDrive 'multi-rule-second.yaml'
        ConvertTo-Json -InputObject @($rules[0], $rules[1]) -Depth 10 | Set-Content -LiteralPath $firstPath
        ConvertTo-Json -InputObject @($rules[2]) -Depth 10 | Set-Content -LiteralPath $secondPath

        function global:ConvertFrom-Yaml {
            [CmdletBinding()]
            param([string]$Yaml, [switch]$AllDocuments)

            ConvertFrom-Json -InputObject $Yaml -AsHashtable
        }

        $original = InModuleScope XDRInternals {
            $previous = @{ Cache = $script:XdrCacheStore; Headers = $script:headers; Session = $script:session }
            $script:XdrCacheStore = @{}
            $script:headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a' }
            Set-XdrCache -CacheKey 'XdrTenantId' -Value 'tenant-a' -TTLMinutes 5
            $previous
        }
        $state = @{ Requests = @(); Converted = @(); Created = @(); Preview = @() }
        Mock Get-XdrTenantContext {
            @{ AuthInfo = @{ UserName = 'pester@contoso.com' } }
        } -ModuleName XDRInternals
        Mock ConvertTo-ApiFilterFormat {
            $fileName = $Filters.expressions[0].values[0]
            $state.Converted += $fileName
            if ($drift -and $fileName -eq 'Switching fixture.exe') {
                InModuleScope XDRInternals {
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'tenant-b'; 'tenant-id' = 'tenant-b' }
                    Set-XdrCache -CacheKey 'XdrTenantId' -Value 'tenant-b' -TTLMinutes 5
                }
            }
            @{ parsed = $true }
        } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            $state.Requests += "$(([string]$Method).ToUpperInvariant()):$($Headers['x-tid'])"
            if ($Method -eq 'Get') {
                return ,$state.Created
            }

            $request = ConvertFrom-Json -InputObject $Body
            $created = [pscustomobject]@{ ruleId = [guid]::NewGuid().Guid; ruleName = $request.ruleName }
            $state.Created += $created
            $created
        } -ModuleName XDRInternals
        Mock Write-Host {
            $message = -join $Object
            if ($message -like '{*') {
                $state.Preview += ConvertFrom-Json -InputObject $message
            }
        } -ModuleName XDRInternals

        try {
            $result = @(@($firstPath, $secondPath) |
                New-XdrEndpointConfigurationCustomCollectionRule -WhatIf:([bool]$preview) -Confirm:$false -ErrorAction SilentlyContinue -ErrorVariable creationErrors)
            $state.Requests | Should -Be $expectedRequests
            $errors = @($creationErrors | Where-Object { $_.Exception.Message -like 'Failed to create custom collection rule*' })
            if ($drift) {
                $result.ruleName | Should -BeExactly $names[0]
                $errors | Should -HaveCount 2
                $errors[0].Exception.Message | Should -Match 'Switching fixture.*XDR connection changed'
                $errors[1].Exception.Message | Should -Match 'Last fixture.*XDR connection changed'
                $state.Converted | Should -Be @('First fixture.exe', 'Switching fixture.exe')
                Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter {
                    $Method -eq 'Post' -and $Headers['x-tid'] -eq 'tenant-b'
                }
            } elseif ($preview) {
                $errors | Should -HaveCount 0
                $result | Should -HaveCount 0
                $state.Preview.ruleName | Should -Be $names
                @($state.Preview | Where-Object isEnabled) | Should -HaveCount 0
            } else {
                $errors | Should -HaveCount 0
                $result.ruleName | Should -Be $names
            }
        } finally {
            Remove-Item Function:\ConvertFrom-Yaml -ErrorAction SilentlyContinue
            InModuleScope XDRInternals -Parameters @{ Original = $original } {
                param($Original)

                $script:XdrCacheStore = $Original.Cache
                $script:headers = $Original.Headers
                $script:session = $Original.Session
            }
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

    It 'sends exact tags when creating a custom collection rule with <name>' -ForEach @(
        @{ name = 'Organization and stale tags'; scope = 'Organization'; suppliedTags = @('Servers'); expectedTags = 'null' }
        @{ name = 'a single selected tag'; scope = 'Tags'; suppliedTags = [System.Collections.Generic.List[object]]@('Servers'); expectedTags = '["Servers"]' }
        @{ name = 'multiple selected tags'; scope = 'Tags'; suppliedTags = @('Servers', 'Pilot'); expectedTags = '["Servers","Pilot"]' }
        @{ name = 'a scalar tag'; scope = 'Tags'; suppliedTags = 'Servers'; expectedTags = '["Servers"]' }
        @{
            name = 'ordered structured and primitive tags'; scope = 'Tags'
            suppliedTags = [System.Collections.Generic.List[object]]@([pscustomobject][ordered]@{ name = 'Pilot'; ids = @(2, 1) }, 17, $true, 17)
            expectedTags = '[{"name":"Pilot","ids":[2,1]},17,true,17]'
        }
    ) {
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
        }

        Mock ConvertFrom-Yaml {
            @{
                name       = 'Pester Tag Rule'
                platform   = 'Windows'
                scope      = $scope
                tags       = $suppliedTags
                table      = 'DeviceScriptEvents'
                actionType = 'AmsiScriptContent'
                filters    = @{ operator = 'And'; expressions = @() }
            }
        } -ModuleName XDRInternals

        try {
            $null = New-XdrEndpointConfigurationCustomCollectionRule -FilePath $rulePath -Confirm:$false
        } finally {
            Remove-Item Function:\ConvertFrom-Yaml -ErrorAction SilentlyContinue
        }

        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $request = ConvertFrom-Json -InputObject $Body -AsHashtable
            $Method -eq 'Post' -and $Uri.AbsolutePath -eq '/apiproxy/mtp/mdeCustomCollection/rules' -and
            $request.scope -ceq $scope -and $request.isEnabled -eq $false -and $request.Contains('tags') -and
            (ConvertTo-Json -InputObject $request.tags -Compress) -ceq $expectedTags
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
        InModuleScope XDRInternals {
            function ConvertTo-Yaml {
                param($Data)
                (ConvertTo-Json -InputObject $Data -Depth 10 -Compress) + [Environment]::NewLine
            }

            Mock Get-XdrPortalConnectionSnapshot { [pscustomobject]@{} }
            Mock Assert-XdrPortalConnection {}
            Mock Invoke-XdrPortalRead {
                [pscustomobject]@{
                    ruleName   = 'Tagged Rule'
                    isEnabled  = $false
                    platform   = 'Windows'
                    scope      = 'Tags'
                    tags       = @('Servers')
                    table      = 'DeviceScriptEvents'
                    actionType = 'AmsiScriptContent'
                    filters    = @{ operator = 'And'; expressions = @(
                        @{ expressionType = 'Nested'; operator = 'Or'; expressions = @(
                            @{ expressionType = 'Predicate'; source = 'FileName'; filter = 'Equals'; values = @('test.exe') }
                        ) }
                    ) }
                }
            }

            $yaml = Get-XdrEndpointConfigurationCustomCollectionRule -Output YAML
            $rule = ($yaml -split '\r?\n')[0] | ConvertFrom-Json
            ($rule.tags -is [array]) | Should-BeTrue
            $rule.tags | Should -Be @('Servers')
            $rule.enabled | Should-BeFalse
            $rule.filters.expressions[0].group.operator | Should -BeExactly 'Or'
            $rule.filters.expressions[0].group.expressions[0].values | Should -Be @('test.exe')
            $yaml | Should -Not -Match 'expressionType'
        }
    }

    It 'returns updated custom collection rules to the pipeline' {
        Mock Get-XdrCache {} -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:headers = @{ 'x-tid' = 'custom-collection-fixture'; 'tenant-id' = 'custom-collection-fixture' }
        }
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

    It 'sends exact tags for <name> through <inputKind>' -ForEach @(
        foreach ($inputKind in 'YAML', 'InputObject') {
            @{ inputKind = $inputKind; name = 'Organization and stale tags'; scope = 'Organization'; suppliedTags = @('Stale'); existingTags = @('Servers'); expectedTags = 'null' }
            @{ inputKind = $inputKind; name = 'explicit selected tags'; scope = 'Tags'; suppliedTags = @('Pilot'); existingTags = @('Servers'); expectedTags = '["Pilot"]' }
            @{ inputKind = $inputKind; name = 'omitted selected tags'; scope = 'Tags'; suppliedTags = $null; existingTags = @('Servers'); expectedTags = '["Servers"]' }
            @{ inputKind = $inputKind; name = 'explicit null selected tags'; scope = 'Tags'; setNull = $true; suppliedTags = $null; existingTags = @('Servers'); expectedTags = '["Servers"]' }
            @{ inputKind = $inputKind; name = 'a scalar tag'; scope = 'Tags'; suppliedTags = 'Pilot'; existingTags = @('Servers'); expectedTags = '["Pilot"]' }
            @{
                inputKind = $inputKind; name = 'ordered structured and primitive tags'; scope = 'Tags'
                suppliedTags = [System.Collections.Generic.List[object]]@([ordered]@{ name = 'Pilot'; ids = @(2, 1) }, 17, $true, 17)
                existingTags = @('Servers')
                expectedTags = '[{"name":"Pilot","ids":[2,1]},17,true,17]'
            }
            @{ inputKind = $inputKind; name = 'empty selected tags'; scope = 'Tags'; suppliedTags = @(); existingTags = @('Servers', 'Pilot'); expectedTags = '["Servers","Pilot"]' }
            @{ inputKind = $inputKind; name = 'missing selected tags with no fallback'; scope = 'Tags'; suppliedTags = @(); existingTags = @(); expectedTags = $null }
        }
    ) {
        $ruleId = '22222222-2222-2222-2222-222222222222'
        Mock Get-XdrCache {} -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:headers = @{ 'x-tid' = 'custom-collection-fixture'; 'tenant-id' = 'custom-collection-fixture' }
        }
        Mock Get-XdrTenantContext {
            @{ AuthInfo = @{ UserName = 'pester@contoso.com' } }
        } -ModuleName XDRInternals
        Mock Get-XdrEndpointConfigurationCustomCollectionRule {
            [pscustomobject]@{
                ruleId    = $ruleId
                scope     = 'Tags'
                tags      = $existingTags
                version   = 3
                updateKey = 'update-key'
            }
        } -ModuleName XDRInternals
        Mock ConvertTo-ApiFilterFormat { @{} } -ModuleName XDRInternals
        Mock Invoke-RestMethod {} -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals

        if ($inputKind -eq 'YAML') {
            $rule = @{
                name       = 'Existing Rule'
                enabled    = $false
                platform   = 'Windows'
                scope      = $scope
                table      = 'DeviceEvents'
                actionType = 'RegistryValueSet'
                filters    = @{}
            }
            if ($setNull -or $null -ne $suppliedTags) {
                $rule.tags = $suppliedTags
            }
            $rulePath = Join-Path $TestDrive 'custom-collection-update.yaml'
            $rule | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $rulePath
            $parameters = @{ FilePath = $rulePath; RuleId = $ruleId }

            function global:ConvertFrom-Yaml {
                [CmdletBinding()]
                param([string]$Yaml)

                ConvertFrom-Json -InputObject $Yaml -AsHashtable
            }
        } else {
            $rule = [pscustomobject]@{
                ruleId     = $ruleId
                ruleName   = 'Existing Rule'
                isEnabled  = $false
                platform   = 'Windows'
                scope      = $scope
                table      = 'DeviceEvents'
                actionType = 'RegistryValueSet'
                filters    = @{}
            }
            if ($setNull -or $null -ne $suppliedTags) {
                $rule | Add-Member -NotePropertyName tags -NotePropertyValue $suppliedTags
            }
            $parameters = @{ InputObject = $rule }
        }

        try {
            if ($null -eq $expectedTags) {
                { Set-XdrEndpointConfigurationCustomCollectionRule @parameters -BypassCache -Confirm:$false -ErrorAction Stop } |
                    Should -Throw "*scope 'Tags' but no 'tags'*"
                Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
                Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
            } else {
                Set-XdrEndpointConfigurationCustomCollectionRule @parameters -Confirm:$false -ErrorAction Stop
                Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
                    $request = ConvertFrom-Json -InputObject $Body -AsHashtable
                    $Method -eq 'Put' -and $Uri.AbsolutePath -eq "/apiproxy/mtp/mdeCustomCollection/rules/$ruleId" -and
                    $request.scope -ceq $scope -and $request.isEnabled -eq $false -and $request.Contains('tags') -and
                    (ConvertTo-Json -InputObject $request.tags -Compress) -ceq $expectedTags -and
                    $request.version -eq 3 -and $request.updateKey -ceq 'update-key'
                }
                Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 1 -Exactly
            }
            if ($inputKind -eq 'InputObject') {
                (ConvertTo-Json -InputObject $rule.tags -Compress) | Should -BeExactly (ConvertTo-Json -InputObject $suppliedTags -Compress)
            }
        } finally {
            if ($inputKind -eq 'YAML') {
                Remove-Item Function:\ConvertFrom-Yaml -ErrorAction SilentlyContinue
            }
        }
    }

    It 'handles <name> through the real custom collection getter and cache (<inputKind>)' -ForEach @(
        @{ name = 'a removed tags property'; edit = 'Remove' }
        @{ name = 'an explicit null tags property'; edit = 'Null' }
        @{ name = 'an empty tags collection'; edit = 'Empty'; populatedCache = $true }
        @{ name = 'an explicit scalar tag'; edit = 'Explicit'; expectedTags = '["Pilot"]' }
        @{ name = 'a genuinely empty persisted selection'; edit = 'Empty'; persistedEmpty = $true; expectedError = "*scope 'Tags' but no 'tags'*" }
        @{ name = 'a different persisted version'; edit = 'Empty'; refreshChanges = @{ version = 4 }; expectedError = '*while reloading its tags*' }
        @{ name = 'a different persisted update key'; edit = 'Empty'; refreshChanges = @{ updateKey = 'new-key' }; expectedError = '*while reloading its tags*' }
        @{ name = 'a different persisted scope'; edit = 'Empty'; refreshChanges = @{ scope = 'Organization' }; expectedError = '*while reloading its tags*' }
        @{ name = 'a disappeared rule'; edit = 'Empty'; refreshChanges = @{ ruleId = '33333333-3333-3333-3333-333333333333' }; expectedError = '*while reloading its tags*' }
        foreach ($case in @(
            @{ name = 'versions and keys missing from both reads'; missingFields = @('version', 'updateKey') }
            @{ name = 'an empty refreshed version array'; refreshChanges = @{ version = @() } }
            @{ name = 'a singleton refreshed version array'; refreshChanges = @{ version = @(3) } }
            @{ name = 'a string version in both reads'; cachedChanges = @{ version = '3' } }
            @{ name = 'a negative version in both reads'; cachedChanges = @{ version = -1 } }
            @{ name = 'an overflowing version in both reads'; cachedChanges = @{ version = 2147483648L } }
            @{ name = 'a fractional version in both reads'; cachedChanges = @{ version = 3.5 } }
            @{ name = 'an empty refreshed key array'; refreshChanges = @{ updateKey = @() } }
            @{ name = 'a singleton refreshed key array'; refreshChanges = @{ updateKey = @('update-key') } }
            @{ name = 'a blank key in both reads'; cachedChanges = @{ updateKey = ' ' } }
            @{ name = 'an invisible character in a refreshed key'; refreshChanges = @{ updateKey = "update-`u{00AD}key" } }
            @{ name = 'an empty refreshed scope array'; refreshChanges = @{ scope = @() } }
            @{ name = 'an invisible character in a refreshed scope'; refreshChanges = @{ scope = "Ta`u{00AD}gs" } }
            @{ name = 'an array containing the expected ID'; refreshChanges = @{ ruleId = @('22222222-2222-2222-2222-222222222222') } }
            @{ name = 'an invisible character in a refreshed ID'; refreshChanges = @{ ruleId = "22222222-`u{00AD}2222-2222-2222-222222222222" } }
        )) {
            if ($case['cachedChanges'] -or $case['missingFields']) {
                $case + @{ edit = 'Empty'; expectedError = '*invalid persisted*'; expectedReads = 1 }
            } else {
                $case + @{ edit = 'Empty'; expectedError = '*while reloading its tags*' }
            }
        }
        @{ name = 'a detached caller ID with an invisible character'; edit = 'DetachedId'; expectedError = '*Expected exactly one*'; expectedReads = 1 }
        foreach ($format in 'YAML', 'InputObject') {
            foreach ($case in @(
                @{ name = 'a rejected refresh with a missing key'; refreshChanges = @{ updateKey = $null }; retryError = '*invalid persisted*' }
                @{ name = 'a rejected refresh with an invalid version'; refreshChanges = @{ version = -1 }; retryError = '*invalid persisted*' }
                @{ name = 'a rejected refresh with an array scope'; refreshChanges = @{ scope = @('Tags') }; retryError = '*invalid persisted*' }
                @{ name = 'a rejected refresh with an array ID'; refreshChanges = @{ ruleId = @('22222222-2222-2222-2222-222222222222') }; retryError = '*Expected exactly one*' }
                @{ name = 'a rejected refresh with a wrapped rule'; wrapRefresh = $true; retryError = '*Expected exactly one*' }
            )) {
                $case + @{ inputKind = $format; edit = 'Empty'; expectedError = '*while reloading its tags*'; expectedReads = 3; evicted = $true }
            }
            @{
                name = 'a connection replacement during recovery'; inputKind = $format
                edit = 'Empty'; replaceConnection = $true; expectedError = '*XDR connection changed*'; expectedReads = 2; evicted = $true
            }
            @{
                name = 'a cached rule with populated tags and an invalid update key'; inputKind = $format
                edit = 'Keep'; cachedChanges = @{ updateKey = @() }; expectedError = '*invalid persisted*'
                retryError = '*invalid persisted*'; expectedReads = 1
            }
        }
        @{
            name = 'a mixed pipeline after a connection replacement'; inputKind = 'InputObject'
            edit = 'Empty'; replaceConnection = $true; mixedPipeline = $true; expectedError = '*XDR connection changed*'; expectedReads = 2; evicted = $true
        }
        @{
            name = 'a YAML filter conversion changing connection without recovery'; inputKind = 'YAML'
            edit = 'Keep'; replaceAfterRecovery = $true; expectedError = '*XDR connection changed*'; expectedReads = 1
        }
        @{
            name = 'a redirect response during recovery'; inputKind = 'InputObject'
            edit = 'Empty'; redirectRecovery = $true; expectedError = '*302*'; expectedReads = 2; evicted = $true
        }
        @{
            name = 'a connection replacement after recovery'; inputKind = 'YAML'
            edit = 'Empty'; replaceAfterRecovery = $true; expectedError = '*XDR connection changed*'; expectedReads = 2; evicted = $true
        }
        @{ name = 'an already forced read of a genuinely empty selection'; edit = 'Null'; persistedEmpty = $true; bypass = $true; expectedError = "*scope 'Tags' but no 'tags'*" }
    ) {
        $ruleId = '22222222-2222-2222-2222-222222222222'
        $fixture = @{
            ruleId              = $ruleId
            ruleName            = 'Existing Rule'
            isEnabled           = $false
            platform            = 'Windows'
            scope               = 'Tags'
            table               = 'DeviceEvents'
            actionType          = 'RegistryValueSet'
            filters             = @{}
            tags                = @([ordered]@{ name = 'Servers'; ids = @(2, 1) })
            createdBy           = 'creator@contoso.com'
            creationDateTimeUtc = '2026-01-01T00:00:00Z'
            version             = 3
            updateKey           = 'update-key'
        }
        if ($persistedEmpty) {
            $fixture.tags = @()
        }
        foreach ($field in $missingFields) {
            $fixture.Remove($field)
        }
        if ($cachedChanges) {
            foreach ($field in $cachedChanges.Keys) {
                $fixture[$field] = $cachedChanges[$field]
            }
        }

        Mock Get-XdrTenantContext {
            @{ AuthInfo = @{ UserName = 'pester@contoso.com' } }
        } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            throw "Unexpected custom collection request: $Method $Uri"
        } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            $readState.Count++
            if ($readState.Count -gt 1) {
                if (-not [object]::ReferenceEquals($WebSession, $originalSession) -or $Headers['x-tid'] -ne 'custom-collection-fixture') {
                    throw 'Recovery did not use the original transport.'
                }
                if ($readState.Count -eq 2 -and -not $bypass -and $MaximumRedirection -ne 0) {
                    throw 'Recovery did not disable HTTP redirects.'
                }
                if ($readState.Count -eq 2 -and -not $bypass) {
                    # PowerShell changes the shared WebSession when MaximumRedirection is bound.
                    $WebSession.MaximumRedirection = $MaximumRedirection
                }
                if ($redirectRecovery) {
                    throw 'HTTP 302 redirect rejected.'
                }
                if ($replaceConnection) {
                    InModuleScope XDRInternals {
                        $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                        $script:headers = @{ 'x-tid' = 'other-tenant'; 'tenant-id' = 'other-tenant' }
                        Set-XdrCache -CacheKey 'XdrTenantId' -Value 'other-tenant' -TTLMinutes 5
                    }
                }
            }
            $row = $fixture.Clone()
            # Exercise recovery from an incomplete cached rule independently of caller edits.
            if ($readState.Count -eq 1 -and $missingCachedTags) { $row.tags = @() }
            if ($readState.Count -gt 1 -and $refreshChanges) {
                foreach ($field in $refreshChanges.Keys) {
                    $row[$field] = $refreshChanges[$field]
                }
            }
            if ($mixedPipeline) {
                $secondRow = $fixture.Clone()
                $secondRow.ruleId = '33333333-3333-3333-3333-333333333333'
                $secondRow.ruleName = 'Second Rule'
                $json = ConvertTo-Json -InputObject @($row, $secondRow) -Depth 10
                ConvertFrom-Json -InputObject $json -NoEnumerate
                return
            }
            $json = ConvertTo-Json -InputObject $row -Depth 10
            if ($wrapRefresh -and $readState.Count -gt 1) {
                ConvertFrom-Json -InputObject "[[$json]]" -NoEnumerate
            } else {
                ConvertFrom-Json -InputObject "[$json]" -NoEnumerate
            }
        } -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and $Uri.AbsolutePath -eq '/apiproxy/mtp/mdeCustomCollection/rules'
        }
        Mock Invoke-RestMethod {
            [pscustomobject]@{ ruleId = $ruleId }
        } -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Put' -and $Uri.AbsolutePath -eq "/apiproxy/mtp/mdeCustomCollection/rules/$ruleId"
        }

        if ($replaceAfterRecovery) {
            Mock ConvertTo-ApiFilterFormat {
                InModuleScope XDRInternals {
                    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:headers = @{ 'x-tid' = 'other-tenant'; 'tenant-id' = 'other-tenant' }
                    Set-XdrCache -CacheKey 'XdrTenantId' -Value 'other-tenant' -TTLMinutes 5
                }
                @{}
            } -ModuleName XDRInternals
        }
        $readState = @{ Count = 0 }
        $originalSession = InModuleScope XDRInternals {
            $script:headers = @{ 'x-tid' = 'custom-collection-fixture'; 'tenant-id' = 'custom-collection-fixture' }
            $script:session.MaximumRedirection = 4
            $script:session
        }
        $originalCache = InModuleScope XDRInternals {
            $previousCache = $script:XdrCacheStore
            $script:XdrCacheStore = @{}
            Set-XdrCache -CacheKey 'XdrTenantId' -Value 'custom-collection-fixture' -TTLMinutes 5
            Set-XdrCache -CacheKey 'XdrEndpointConfigurationCustomCollectionRule' -TenantId 'other-tenant' -Value 'other baseline' -TTLMinutes 5
            return $previousCache
        }
        try {
            $missingCachedTags = $edit -eq 'Empty' -and -not $populatedCache
            $rules = @(Get-XdrEndpointConfigurationCustomCollectionRule -Force -ErrorAction Stop)
            $rule = $rules[0]
            switch ($edit) {
                'Remove' { $rule.PSObject.Properties.Remove('tags') }
                'Null' { $rule.tags = $null }
                'Empty' { $rule.tags = @() }
                'Explicit' { $rule.tags = 'Pilot' }
            }
            $cachedRules = @(Get-XdrEndpointConfigurationCustomCollectionRule -ErrorAction Stop)
            [object]::ReferenceEquals($rule, $cachedRules[0]) | Should -BeFalse
            if ($missingCachedTags -or $persistedEmpty) {
                $cachedRules[0].tags | Should -BeNullOrEmpty
            } else {
                $cachedRules[0].tags[0].name | Should -BeExactly 'Servers'
            }
            $readState.Count | Should -Be 1

            $parameters = @{ BypassCache = [bool]$bypass; Confirm = $false; ErrorAction = 'Stop' }
            if ($inputKind -eq 'YAML') {
                function global:ConvertFrom-Yaml {
                    param([string]$Yaml)
                    ConvertFrom-Json -InputObject $Yaml -AsHashtable
                }

                $rulePath = Join-Path $TestDrive 'repeat-custom-collection.json'
                @{
                    name = $fixture.ruleName; enabled = $false; platform = $fixture.platform; scope = 'Tags'
                    table = $fixture.table; actionType = $fixture.actionType; filters = @{ operator = 'And'; expressions = @() }
                } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $rulePath
                $parameters.FilePath = $rulePath
                $parameters.RuleId = $ruleId
            } else {
                $parameters.InputObject = $rule
                if ($edit -eq 'DetachedId') {
                    $detached = $rule.PSObject.Copy()
                    $detached.ruleId = "22222222-`u{00AD}2222-2222-2222-222222222222"
                    $parameters.InputObject = $detached
                }
            }

            if ($expectedError) {
                if ($mixedPipeline) {
                    @($rule, $rules[1]) | Set-XdrEndpointConfigurationCustomCollectionRule -Confirm:$false -ErrorAction SilentlyContinue -ErrorVariable pipelineErrors
                    $pipelineErrors = @($pipelineErrors | Where-Object { $_.Exception.Message -like 'Failed to update custom collection rule*' })
                    $pipelineErrors | Should -HaveCount 2
                    $pipelineErrors[0].Exception.Message | Should -BeLike $expectedError
                    $pipelineErrors[1].Exception.Message | Should -BeLike $expectedError
                } else {
                    { Set-XdrEndpointConfigurationCustomCollectionRule @parameters } | Should -Throw $expectedError
                }
                if ($evicted) {
                    InModuleScope XDRInternals { Get-XdrCache -CacheKey 'XdrEndpointConfigurationCustomCollectionRule' -TenantId 'custom-collection-fixture' } |
                        Should -BeNullOrEmpty
                    InModuleScope XDRInternals { (Get-XdrCache -CacheKey 'XdrEndpointConfigurationCustomCollectionRule' -TenantId 'other-tenant').Value } |
                        Should -BeExactly 'other baseline'
                }
                if ($retryError) {
                    { Set-XdrEndpointConfigurationCustomCollectionRule @parameters } | Should -Throw $retryError
                }
                Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter { $Method -eq 'Put' }
            } else {
                if (-not $expectedTags) {
                    $expectedTags = '[{"name":"Servers","ids":[2,1]}]'
                }
                $result = Set-XdrEndpointConfigurationCustomCollectionRule @parameters
                $result.ruleId | Should -BeExactly $ruleId
                Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
                    if ($Method -ne 'Put') { return $false }
                    $request = ConvertFrom-Json -InputObject $Body -AsHashtable
                    $request.scope -ceq 'Tags' -and $request.isEnabled -eq $false -and
                    [object]::ReferenceEquals($WebSession, $originalSession) -and $Headers['x-tid'] -ceq 'custom-collection-fixture' -and
                    (ConvertTo-Json -InputObject $request.tags -Compress) -ceq $expectedTags -and
                    $request.createdBy -ceq $fixture.createdBy -and $request.version -eq 3 -and $request.updateKey -ceq 'update-key'
                }
            }

            if (-not $expectedReads) {
                $expectedReads = if ($missingCachedTags -or $persistedEmpty) { 2 } else { 1 }
            }
            $readState.Count | Should -Be $expectedReads
            $originalSession.MaximumRedirection | Should -Be 4
        } finally {
            if ($inputKind -eq 'YAML') {
                Remove-Item Function:\ConvertFrom-Yaml -ErrorAction SilentlyContinue
            }
            InModuleScope XDRInternals -Parameters @{ OriginalCache = $originalCache } {
                param($OriginalCache)
                $script:XdrCacheStore = $OriginalCache
            }
        }
    }

    It 'preserves tenant B rules across a drifting initial <entryPoint> read and Set retry' -ForEach @(
        @{ entryPoint = 'Get' }
        @{ entryPoint = 'Set object' }
        @{ entryPoint = 'Set YAML' }
    ) {
        $ruleId = '22222222-2222-2222-2222-222222222222'
        $ruleA = [pscustomobject]@{
            ruleId = $ruleId; ruleName = 'A fixture'; isEnabled = $false; scope = 'Organization'
            platform = 'Windows'; table = 'DeviceEvents'; actionType = 'RegistryValueSet'; filters = @{}
            version = 3; updateKey = 'tenant-a-key'
        }
        $ruleB = [pscustomobject]@{
            ruleId = '33333333-3333-3333-3333-333333333333'; ruleName = 'B fixture'; scope = 'Organization'
            version = 6; updateKey = 'tenant-b-key'
        }
        $sessionA = InModuleScope XDRInternals {
            $script:headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a' }
            $script:session
        }
        $originalCache = InModuleScope XDRInternals -Parameters @{ RuleB = $ruleB } {
            param($RuleB)
            $previous = $script:XdrCacheStore
            $script:XdrCacheStore = @{}
            Set-XdrCache -CacheKey XdrTenantId -Value 'tenant-a' -TTLMinutes 5
            Set-XdrCache -CacheKey XdrEndpointConfigurationCustomCollectionRule -TenantId tenant-b -Value @($RuleB) -TTLMinutes 5
            return $previous
        }
        Mock Get-XdrTenantContext { @{ AuthInfo = @{ UserName = 'pester@contoso.com' } } } -ModuleName XDRInternals
        Mock ConvertTo-ApiFilterFormat { @{} } -ModuleName XDRInternals
        Mock Invoke-RestMethod { throw 'Unexpected transport' } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            [object]::ReferenceEquals($WebSession, $sessionA) | Should -BeTrue
            $Headers['tenant-id'] | Should -BeExactly 'tenant-a'
            InModuleScope XDRInternals {
                $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $script:headers = @{ 'x-tid' = 'tenant-b'; 'tenant-id' = 'tenant-b' }
                Set-XdrCache -CacheKey XdrTenantId -Value 'tenant-b' -TTLMinutes 5
            }
            $ruleA
        } -ModuleName XDRInternals -ParameterFilter { $Method -eq 'Get' }

        try {
            $parameters = @{ InputObject = $ruleA; Confirm = $false; ErrorAction = 'Stop' }
            if ($entryPoint -eq 'Set YAML') {
                function global:ConvertFrom-Yaml {
                    param([string]$Yaml)
                    ConvertFrom-Json -InputObject $Yaml -AsHashtable
                }
                $rulePath = Join-Path $TestDrive 'drifting-custom-collection.json'
                @{
                    name = $ruleA.ruleName; enabled = $false; platform = $ruleA.platform; scope = $ruleA.scope
                    table = $ruleA.table; actionType = $ruleA.actionType; filters = @{}
                } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $rulePath
                $parameters.Remove('InputObject')
                $parameters.FilePath = $rulePath
                $parameters.RuleId = $ruleId
            }

            if ($entryPoint -eq 'Get') {
                { Get-XdrEndpointConfigurationCustomCollectionRule -ErrorAction Stop } | Should -Throw '*XDR connection changed*'
            } else {
                { Set-XdrEndpointConfigurationCustomCollectionRule @parameters } | Should -Throw '*XDR connection changed*'
            }
            (Get-XdrEndpointConfigurationCustomCollectionRule -ErrorAction Stop).updateKey | Should -BeExactly 'tenant-b-key'
            { Set-XdrEndpointConfigurationCustomCollectionRule @parameters } | Should -Throw '*Expected exactly one custom collection rule*'
            (Get-XdrEndpointConfigurationCustomCollectionRule -ErrorAction Stop).updateKey | Should -BeExactly 'tenant-b-key'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $Method -eq 'Get' }
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter { $Method -eq 'Put' }
        } finally {
            if ($entryPoint -eq 'Set YAML') {
                Remove-Item Function:\ConvertFrom-Yaml -ErrorAction SilentlyContinue
            }
            InModuleScope XDRInternals -Parameters @{ OriginalCache = $originalCache } {
                param($OriginalCache)
                $script:XdrCacheStore = $OriginalCache
            }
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

        $result = @(Get-XdrConfigurationAlertServiceSetting -Force)
        $outputTypes = (Get-Command Get-XdrConfigurationAlertServiceSetting).OutputType.Type.FullName

        $result | Should -HaveCount 2
        ($result | Where-Object Service -eq 'DefenderForCloud').AlertSetting | Should -Be 'MonitorAllAlerts'
        ($result | Where-Object Service -eq 'EntraID').AlertSetting | Should -Be 'TenantDisabled'
        $outputTypes | Should -Contain 'System.Object[]'
    }
}
