Describe 'Endpoint setting updates and their read caches' {
    InModuleScope XDRInternals {
        BeforeEach {
            $savedCache = $script:XdrCacheStore
            $savedHeaders = $script:headers
            $script:XdrCacheStore = @{}
            $script:headers = @{ 'x-tid' = 'fixture-tenant'; 'tenant-id' = 'fixture-tenant' }
            Set-XdrCache -CacheKey XdrTenantId -Value 'fixture-tenant' -TTLMinutes 30
            $advancedKey = 'GetXdrEndpointConfigurationAdvancedFeatures'
            $responseKey = 'GetXdrEndpointConfigurationLiveResponse'
            Set-XdrCache -CacheKey $advancedKey -TTLMinutes 30 -Value (
                [pscustomobject]@{ MagellanOptOut = $true; ShowUserAadProfile = $false; Unrelated = 'cached' }
            )
            Set-XdrCache -CacheKey $responseKey -TTLMinutes 30 -Value (
                [pscustomobject]@{ AutomatedIrLiveResponse = $false; LiveResponseForServers = $false; Unrelated = 'cached' }
            )
            Mock Update-XdrConnectionSettings {}
            Mock Invoke-RestMethod {
                throw "Unexpected request to $Uri"
            }
            Mock Invoke-RestMethod {
                [pscustomobject]@{ MagellanOptOut = $true; ShowUserAadProfile = $false; EnableHVAOnboardingOptions = $true; Unrelated = 'live' }
            } -ParameterFilter { $Method -eq 'Get' -and $Uri -like '*/GetAdvancedFeaturesSetting' }
            Mock Invoke-RestMethod {
                [pscustomobject]@{ AutomatedIrLiveResponse = $false; LiveResponseForServers = $false; Unrelated = 'live' }
            } -ParameterFilter { $Method -eq 'Get' -and $Uri -like '*/liveResponseApi/get_properties?*' }
            Mock Invoke-XdrPortalWriteRequest {}
        }

        AfterEach {
            $script:XdrCacheStore = $savedCache
            $script:headers = $savedHeaders
        }

        It 'leaves both cached objects intact after WhatIf' {
            Set-XdrEndpointAdvancedFeatures -DeviceDiscovery:$true -LiveResponse:$true -WhatIf
            (Get-XdrEndpointConfigurationAdvancedFeatures).MagellanOptOut | Should -BeTrue
            (Get-XdrEndpointConfigurationLiveResponse).AutomatedIrLiveResponse | Should -BeFalse
            (Get-XdrEndpointConfigurationAdvancedFeatures).Unrelated | Should -Be 'cached'
            (Get-XdrEndpointConfigurationLiveResponse).Unrelated | Should -Be 'cached'
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
        }

        It 'preserves both caches after failed writes' {
            Mock Invoke-XdrPortalWriteRequest { throw 'Synthetic write failure' }
            Set-XdrEndpointAdvancedFeatures -DeviceDiscovery:$true -LiveResponse:$true -Confirm:$false -ErrorAction SilentlyContinue
            (Get-XdrEndpointConfigurationAdvancedFeatures).MagellanOptOut | Should -BeTrue
            (Get-XdrEndpointConfigurationLiveResponse).AutomatedIrLiveResponse | Should -BeFalse
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 2
        }

        It 'submits fresh unrelated values and invalidates only the cache of a successful write' {
            Set-XdrEndpointAdvancedFeatures -DeviceDiscovery:$true -WhatIf
            Set-XdrEndpointAdvancedFeatures -ShowUserDetails:$true -Confirm:$false
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1 -ParameterFilter {
                $payload = $Body | ConvertFrom-Json
                $Uri -like '*/SaveAdvancedFeaturesSetting' -and $payload.MagellanOptOut -eq $true -and
                    $payload.ShowUserAadProfile -eq $true -and $payload.Unrelated -eq 'live'
            }
            (Get-XdrCache -CacheKey $advancedKey -ErrorAction SilentlyContinue) | Should -BeNullOrEmpty
            (Get-XdrEndpointConfigurationLiveResponse).Unrelated | Should -Be 'cached'
        }

        It 'changes the supplied restricted onboarding Boolean while preserving other settings' {
            Set-XdrEndpointAdvancedFeatures -AllowRestrictedSecurityOperationsDuringOnboarding:$false -Confirm:$false

            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1 -ParameterFilter {
                $payload = $Body | ConvertFrom-Json
                $Uri -like '*/SaveAdvancedFeaturesSetting' -and $payload.EnableHVAOnboardingOptions -is [bool] -and
                    -not $payload.EnableHVAOnboardingOptions -and $payload.MagellanOptOut -and $payload.Unrelated -eq 'live'
            }
            (Get-XdrCache -CacheKey $advancedKey -ErrorAction SilentlyContinue) | Should -BeNullOrEmpty
        }

        It 'updates only the fields bound on each heterogeneous pipeline record' {
            $records = @(
                [pscustomobject]@{ AllowRestrictedSecurityOperationsDuringOnboarding = $false }
                [pscustomobject]@{ ShowUserDetails = $true }
                [pscustomobject]@{ PreviewFeatures = $true }
            )
            $records | Set-XdrEndpointAdvancedFeatures -Confirm:$false

            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 3
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1 -ParameterFilter {
                $Uri -like '*/SaveAdvancedFeaturesSetting' -and -not ($Body | ConvertFrom-Json).EnableHVAOnboardingOptions
            }
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1 -ParameterFilter {
                $payload = $Body | ConvertFrom-Json
                $Uri -like '*/SaveAdvancedFeaturesSetting' -and $payload.EnableHVAOnboardingOptions -and $payload.ShowUserAadProfile
            }
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1 -ParameterFilter {
                $Uri -like '*/SavePreviewExperienceSetting?*' -and ($Body | ConvertFrom-Json).IsOptIn
            }
        }

        It 'preserves explicitly supplied settings for each pipeline record' {
            @(
                [pscustomobject]@{ ShowUserDetails = $true }
                [pscustomobject]@{ DeviceDiscovery = $false }
            ) | Set-XdrEndpointAdvancedFeatures -AllowRestrictedSecurityOperationsDuringOnboarding:$false -Confirm:$false

            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 2 -ParameterFilter {
                $Uri -like '*/SaveAdvancedFeaturesSetting' -and -not ($Body | ConvertFrom-Json).EnableHVAOnboardingOptions
            }
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1 -ParameterFilter {
                $payload = $Body | ConvertFrom-Json
                $Uri -like '*/SaveAdvancedFeaturesSetting' -and $payload.ShowUserAadProfile
            }
        }

        It 'keeps existing positional settings and appends restricted onboarding' {
            $syntax = (Get-Command Set-XdrEndpointAdvancedFeatures).ParameterSets[0].Parameters
            ($syntax | Where-Object Name -EQ 'LowFidelityEnrichmentEnabled').Position | Should -Be 20
            ($syntax | Where-Object Name -EQ 'LiveResponseUnsignedScriptExecution').Position | Should -Be 30
            ($syntax | Where-Object Name -EQ 'AllowRestrictedSecurityOperationsDuringOnboarding').Position | Should -Be 31
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
        }

        It 'sends no write when the tenant omits the restricted onboarding setting' {
            Mock Invoke-RestMethod { [pscustomobject]@{ MagellanOptOut = $true } } -ParameterFilter { $Method -eq 'Get' }
            {
                Set-XdrEndpointAdvancedFeatures -AllowRestrictedSecurityOperationsDuringOnboarding:$true -Confirm:$false
            } | Should -Throw '*did not return a configurable restricted onboarding setting*'
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
            (Get-XdrEndpointConfigurationAdvancedFeatures).Unrelated | Should -Be 'cached'
        }

        It 'uses a fresh Live Response payload and invalidates its cache after success' {
            Set-XdrEndpointAdvancedFeatures -LiveResponse:$true -WhatIf
            Set-XdrEndpointAdvancedFeatures -LiveResponseForServers:$true -Confirm:$false
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1 -ParameterFilter {
                $payload = ($Body | ConvertFrom-Json).properties
                $Uri -like '*/update_properties?*' -and $payload.AutomatedIrLiveResponse -eq $false -and
                    $payload.LiveResponseForServers -eq $true -and $payload.Unrelated -eq 'live'
            }
            (Get-XdrCache -CacheKey $responseKey -ErrorAction SilentlyContinue) | Should -BeNullOrEmpty
            (Get-XdrEndpointConfigurationAdvancedFeatures).Unrelated | Should -Be 'cached'
        }

        It 'preserves the warm cache and sends no write when the fresh read fails' {
            Mock Invoke-RestMethod { throw 'Synthetic read failure' } -ParameterFilter { $Method -eq 'Get' }
            {
                Set-XdrEndpointAdvancedFeatures -DeviceDiscovery:$true -Confirm:$false -ErrorAction Stop
            } | Should -Throw '*Synthetic read failure*'
            (Get-XdrEndpointConfigurationAdvancedFeatures).MagellanOptOut | Should -BeTrue
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
        }

        It 'stops before sending a later settings write when the original connection changes' {
            Mock Invoke-XdrPortalWriteRequest {
                $script:headers['tenant-id'] = 'replacement'
            } -ParameterFilter { $Uri -like '*/SaveAdvancedFeaturesSetting' }
            {
                Set-XdrEndpointAdvancedFeatures -DeviceDiscovery:$true -PreviewFeatures:$true -Confirm:$false -ErrorAction Stop
            } | Should -Throw '*XDR connection changed*'
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 1 -ParameterFilter { $Uri -like '*/SaveAdvancedFeaturesSetting' }
        }

        It 'does not send the fresh payload after the preflight connection changes' {
            Mock Invoke-RestMethod {
                $script:headers = @{ 'x-tid' = 'replacement'; 'tenant-id' = 'replacement' }
                [pscustomobject]@{ MagellanOptOut = $true }
            } -ParameterFilter { $Method -eq 'Get' -and $Uri -like '*/GetAdvancedFeaturesSetting' }
            {
                Set-XdrEndpointAdvancedFeatures -DeviceDiscovery:$true -Confirm:$false -ErrorAction Stop
            } | Should -Throw '*XDR connection changed*'
            Should -Invoke Invoke-XdrPortalWriteRequest -Exactly -Times 0
        }
    }
}

Describe 'Saved Advanced Hunting function pipeline updates' {
    InModuleScope XDRInternals {
        BeforeEach {
            $savedCache = $script:XdrCacheStore
            $savedHeaders = $script:headers
            $script:headers = @{ 'x-tid' = 'fixture-tenant'; 'tenant-id' = 'fixture-tenant' }
            $script:XdrCacheStore = @{}
            Set-XdrCache -CacheKey XdrTenantId -Value 'fixture-tenant' -TTLMinutes 30
            $script:updatedPayload = $null
            $script:createdPayload = $null
            $stored = [pscustomobject]@{
                Id = 42
                Name = 'SyntheticFunction'
                Description = 'Saved description'
                Path = 'folder'
                IsShared = $true
                Body = 'datatable(value:string)["fixture"]'
                InputParameters = @(@{ Id = 1; Name = 'arg'; CslType = 'string' })
            }
            Mock Update-XdrConnectionSettings {}
            Mock Invoke-RestMethod { throw "Unexpected request to $Uri" }
            Mock Invoke-RestMethod {
                [pscustomobject]@{ Id = 42; Name = 'SyntheticFunction'; Description = 'New description'; IsShared = $false }
            } -ParameterFilter { $Method -eq 'Get' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/hunting/huntingService/savedFunctions' }
            Mock Invoke-RestMethod { $stored } -ParameterFilter { $Method -eq 'Get' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/hunting/huntingService/savedFunctions/42' }
            Mock Invoke-RestMethod {
                $script:updatedPayload = $Body | ConvertFrom-Json -AsHashtable
                [pscustomobject]@{ Id = 42 }
            } -ParameterFilter { $Method -eq 'Patch' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/hunting/huntingService/savedFunctions/42' }
        }

        AfterEach {
            $script:XdrCacheStore = $savedCache
            $script:headers = $savedHeaders
        }

        It 'preserves KQL and omitted metadata from the detail response on real list-to-set entry points' {
            Get-XdrAdvancedHuntingFunction -WarningAction SilentlyContinue |
                Set-XdrAdvancedHuntingFunction -Confirm:$false
            $script:updatedPayload.Body | Should -BeExactly $stored.Body
            $script:updatedPayload.Path | Should -BeExactly $stored.Path
            $script:updatedPayload.IsShared | Should -BeFalse
            $script:updatedPayload.Description | Should -BeExactly 'New description'
            ($script:updatedPayload.InputParameters -is [array]) | Should -BeTrue
            $script:updatedPayload.InputParameters[0].Name | Should -BeExactly 'arg'
        }

        It 'accepts dictionary input, a new body, and explicit empty metadata' {
            [ordered]@{ Id = 42; Keys = 'unrelated'; Body = 'print replacement=1'; Description = ''; Path = ''; IsShared = $false; InputParameters = @() } |
                Set-XdrAdvancedHuntingFunction -Confirm:$false
            $script:updatedPayload.Body | Should -BeExactly 'print replacement=1'
            $script:updatedPayload.Name | Should -BeExactly 'SyntheticFunction'
            $script:updatedPayload.Description | Should -BeExactly ''
            $script:updatedPayload.Path | Should -BeExactly ''
            $script:updatedPayload.IsShared | Should -BeFalse
            ($script:updatedPayload.InputParameters -is [array]) | Should -BeTrue
            $script:updatedPayload.InputParameters.Count | Should -Be 0
        }

        It 'preserves the saved body when the list represents a missing body as null' {
            [pscustomobject]@{ Id = 42; Body = $null; Description = 'New description' } |
                Set-XdrAdvancedHuntingFunction -Confirm:$false
            $script:updatedPayload.Body | Should -BeExactly $stored.Body
        }

        It 'stops before updating if neither input nor details contain KQL' {
            $stored.Body = $null
            {
                [pscustomobject]@{ Id = 42; Name = 'SyntheticFunction' } |
                    Set-XdrAdvancedHuntingFunction -Confirm:$false -ErrorAction Stop
            } | Should -Throw '*No KQL body*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 0 -ParameterFilter { $Method -eq 'Patch' }
        }

        It 'withholds saved KQL when the tenant changes during preflight' {
            Mock Invoke-RestMethod {
                $script:headers['tenant-id'] = 'replacement'
                $stored
            } -ParameterFilter { $Method -eq 'Get' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/hunting/huntingService/savedFunctions/42' }
            {
                Set-XdrAdvancedHuntingFunction -Id 42 -Description 'new description' -Confirm:$false -ErrorAction Stop
            } | Should -Throw '*XDR connection changed*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 0 -ParameterFilter { $Method -eq 'Patch' }
        }

        It 'invalidates the original tenant list when the connection changes during the write' {
            Set-XdrCache -CacheKey XdrAdvancedHuntingFunction -Value 'original list' -TTLMinutes 30
            Set-XdrCache -CacheKey XdrAdvancedHuntingFunction -Value 'replacement list' -TTLMinutes 30 -TenantId 'replacement'
            Mock Invoke-RestMethod {
                $script:headers = @{ 'x-tid' = 'replacement'; 'tenant-id' = 'replacement' }
                Set-XdrCache -CacheKey XdrTenantId -Value 'replacement' -TTLMinutes 30
                [pscustomobject]@{ Id = 42 }
            } -ParameterFilter { $Method -eq 'Patch' -and $Headers['x-tid'] -eq 'fixture-tenant' }
            $null = Set-XdrAdvancedHuntingFunction -Id 42 -Description 'new description' -Confirm:$false
            Get-XdrCache -CacheKey XdrAdvancedHuntingFunction -TenantId 'fixture-tenant' -ErrorAction SilentlyContinue |
                Should -BeNullOrEmpty
            (Get-XdrCache -CacheKey XdrAdvancedHuntingFunction).Value | Should -BeExactly 'replacement list'
        }

        It 'invalidates the original cached list after a successful create' {
            Set-XdrCache -CacheKey XdrAdvancedHuntingFunction -Value 'original list' -TTLMinutes 30
            Set-XdrCache -CacheKey XdrAdvancedHuntingFunction -Value 'replacement list' -TTLMinutes 30 -TenantId 'replacement'
            Mock Invoke-RestMethod {
                $script:createdPayload = $Body | ConvertFrom-Json -AsHashtable
                $script:headers = @{ 'x-tid' = 'replacement'; 'tenant-id' = 'replacement' }
                Set-XdrCache -CacheKey XdrTenantId -Value 'replacement' -TTLMinutes 30
                [pscustomobject]@{ Id = 42 }
            } -ParameterFilter { $Method -eq 'Post' -and $Headers['x-tid'] -eq 'fixture-tenant' }
            $null = New-XdrAdvancedHuntingFunction -Name SyntheticFunction -KQLQuery 'print example=1' -InputParameters $stored.InputParameters -Confirm:$false
            $script:createdPayload.InputParameters[0].Name | Should -BeExactly 'arg'
            Get-XdrCache -CacheKey XdrAdvancedHuntingFunction -TenantId 'fixture-tenant' -ErrorAction SilentlyContinue |
                Should -BeNullOrEmpty
            (Get-XdrCache -CacheKey XdrAdvancedHuntingFunction).Value | Should -BeExactly 'replacement list'
        }

        It 'serializes <Label> input parameters through one POST' -ForEach @(
            @{ Label = 'omitted'; Arguments = @{}; Expected = '[]' }
            @{ Label = 'null'; Arguments = @{ InputParameters = $null }; Expected = '[]' }
            @{ Label = 'empty'; Arguments = @{ InputParameters = @() }; Expected = '[]' }
            @{
                Label = 'one scalar object'
                Arguments = @{ InputParameters = [pscustomobject][ordered]@{ Id = 1; Name = 'arg'; CslType = 'string' } }
                Expected = '[{"Id":1,"Name":"arg","CslType":"string"}]'
            }
            @{
                Label = 'mixed case JSON definitions'
                Arguments = @{
                    InputParameters = '[{"name":"arg","cslType":"string"},{"NAME":"rows","CSLTYPE":null,"columns":[]}]' |
                        ConvertFrom-Json -AsHashtable
                }
                Expected = '[{"NAME":"rows","CSLTYPE":null,"columns":[]},{"name":"arg","cslType":"string"}]'
            }
            @{
                Label = 'mixed tabular and scalar definitions'
                Arguments = @{
                    InputParameters = @(
                        [ordered]@{ Id = 1; Name = 'message'; CslType = 'string'; DefaultValue = "'sample'" }
                        [ordered]@{
                            Id = 2
                            Name = 'rows'
                            CslType = $null
                            Columns = @([ordered]@{ Id = 1; Name = 'value'; CslType = 'long'; isTabularParameter = $false })
                        }
                        [ordered]@{ Id = 3; Name = 'enabled'; CslType = 'bool'; DefaultValue = 'false' }
                        [ordered]@{ Id = 4; Name = 'anyTable'; CslType = $null; Columns = @() }
                    )
                }
                Expected = '[' + (@(
                    '{"Id":2,"Name":"rows","CslType":null,"Columns":[{"Id":1,"Name":"value","CslType":"long","isTabularParameter":false}]}'
                    '{"Id":4,"Name":"anyTable","CslType":null,"Columns":[]}'
                    '{"Id":1,"Name":"message","CslType":"string","DefaultValue":"''sample''"}'
                    '{"Id":3,"Name":"enabled","CslType":"bool","DefaultValue":"false"}'
                ) -join ',') + ']'
            }
        ) {
            Mock Invoke-RestMethod {
                $script:createdPayload = $Body | ConvertFrom-Json -AsHashtable
                [pscustomobject]@{ Id = 42 }
            } -ParameterFilter {
                $Method -eq 'Post' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/hunting/huntingService/savedFunctions'
            }

            $created = New-XdrAdvancedHuntingFunction -Name SyntheticFunction -KQLQuery 'print example=1' @Arguments -ErrorAction Stop

            $created.Id | Should -Be 42
            $script:createdPayload.Body | Should -BeExactly 'print example=1'
            ConvertTo-Json -InputObject $script:createdPayload.InputParameters -Depth 10 -Compress |
                Should -BeExactly $Expected
            Should -Invoke Invoke-RestMethod -Exactly -Times 1
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Post' -and $Headers['x-tid'] -eq 'fixture-tenant' -and
                    $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0
            }
        }

        It 'rejects <Label> input parameters before sending a request' -ForEach @(
            @{
                Label = 'string'
                Value = 'arg:string'
                Message = '*must contain parameter objects or dictionaries*'
            }
            @{
                Label = 'mixed object and primitive'
                Value = @(@{ Id = 1; Name = 'arg'; CslType = 'string' }, 42)
                Message = '*must contain parameter objects or dictionaries*'
            }
            @{
                Label = 'blank name'
                Value = [pscustomobject]@{ Name = ' '; CslType = 'string' }
                Message = '*must have a nonempty Name and a CslType field*'
            }
            @{
                Label = 'missing CslType'
                Value = @{ Name = 'arg'; Columns = @() }
                Message = '*must have a nonempty Name and a CslType field*'
            }
            @{
                Label = 'CslType with a soft hyphen'
                Value = [ordered]@{ Name = 'arg'; "Csl`u{00AD}Type" = $null; Columns = @() }
                Message = '*must have a nonempty Name and a CslType field*'
            }
            @{
                Label = 'CslType with a zero-width space'
                Value = [pscustomobject]@{ Name = 'arg'; "Csl`u{200B}Type" = $null; Columns = @() }
                Message = '*must have a nonempty Name and a CslType field*'
            }
            @{
                Label = 'non-string scalar CslType'
                Value = @{ Name = 'arg'; CslType = 42 }
                Message = '*must have a nonempty string CslType*'
            }
            @{
                Label = 'non-string lowercase scalar CslType in JSON'
                Value = '{"Name":"arg","cslType":42,"Columns":[]}' | ConvertFrom-Json -AsHashtable
                Message = '*must have a nonempty string CslType*'
            }
            @{
                Label = 'duplicate case variants of CslType in JSON'
                Value = '{"Name":"arg","CslType":"string","cslType":null,"Columns":[]}' | ConvertFrom-Json -AsHashtable
                Message = '*contains ambiguous variants of the ''cslType'' field*'
            }
            @{
                Label = 'non-array tabular Columns'
                Value = [pscustomobject]@{ Name = 'rows'; CslType = $null; Columns = @{ Name = 'value' } }
                Message = '*must have a Columns array*'
            }
        ) {
            {
                New-XdrAdvancedHuntingFunction -Name SyntheticFunction -KQLQuery 'print example=1' -InputParameters $Value -ErrorAction Stop
            } | Should -Throw $Message
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
        }

        It 'previews parameterized creation without a request or cache invalidation' {
            Set-XdrCache -CacheKey XdrAdvancedHuntingFunction -Value 'warm list' -TTLMinutes 30
            $preview = @(New-XdrAdvancedHuntingFunction -Name SyntheticFunction -KQLQuery 'print example=1' -InputParameters $stored.InputParameters -WhatIf 6>&1)
            ($preview[-1].MessageData.Message | ConvertFrom-Json).InputParameters[0].Name | Should -BeExactly 'arg'
            (Get-XdrCache -CacheKey XdrAdvancedHuntingFunction).Value | Should -BeExactly 'warm list'
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
        }

        It 'does not delete from the replacement tenant when a detail read changes the connection' {
            Mock Invoke-RestMethod {
                $script:headers['tenant-id'] = 'replacement'
                $stored
            } -ParameterFilter { $Method -eq 'Get' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/hunting/huntingService/savedFunctions/42' }
            {
                Remove-XdrAdvancedHuntingFunction -Id 42 -Confirm:$false -ErrorAction Stop
            } | Should -Throw '*XDR connection changed*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 0 -ParameterFilter { $Method -eq 'Delete' }
        }

        It 'uses the same portal resource for creating, reading, and removing saved functions' {
            Mock Invoke-RestMethod { [pscustomobject]@{ Id = 42 } } -ParameterFilter {
                $Method -eq 'Post' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/hunting/huntingService/savedFunctions'
            }
            Mock Invoke-RestMethod {} -ParameterFilter {
                $Method -eq 'Delete' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/hunting/huntingService/savedFunctions/42'
            }
            $created = New-XdrAdvancedHuntingFunction -Name SyntheticFunction -KQLQuery 'print example=1' -Confirm:$false -ErrorAction Stop
            (Get-XdrAdvancedHuntingFunction -Id $created.Id).Body | Should -BeExactly $stored.Body
            Remove-XdrAdvancedHuntingFunction -Id $created.Id -Confirm:$false -ErrorAction Stop
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { $Method -eq 'Post' }
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Delete' -and $null -eq $Body -and $MaximumRedirection -eq 0 -and $MaximumRetryCount -eq 0
            }
        }

        It 'preserves explicit named-parameter updates' {
            Set-XdrAdvancedHuntingFunction -Id 42 -KQLQuery 'print replacement=1' -IsShared:$false -Confirm:$false
            $script:updatedPayload.Body | Should -BeExactly 'print replacement=1'
            $script:updatedPayload.Description | Should -BeExactly $stored.Description
            $script:updatedPayload.IsShared | Should -BeFalse
            ($script:updatedPayload.InputParameters -is [array]) | Should -BeTrue
        }
    }
}
