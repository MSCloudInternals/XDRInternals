$helperPath = Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1'
. $helperPath

Describe 'Endpoint advanced features' -Tag 'Functions', 'Endpoint', 'ReviewRegression' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrEndpointConfigurationAdvancedFeatures {
            [pscustomobject]@{
                LicenseEnabled                             = $true
                EnableCustomAsrAdvancedProcessTermination = $true
                EnableHVAOnboardingOptions                 = $false
                MobileDeactivationPeriodInDays             = 30
                BilbaoApproved                             = $true
                BilbaoEnabled                              = $false
            }
        } -ModuleName XDRInternals
        Mock Get-XdrEndpointConfigurationIntuneConnection { 1 } -ModuleName XDRInternals
        Mock Get-XdrEndpointConfigurationLiveResponse { [pscustomobject]@{} } -ModuleName XDRInternals
        Mock Get-XdrEndpointConfigurationPreviewFeature { [pscustomobject]@{} } -ModuleName XDRInternals
        Mock Get-XdrEndpointConfigurationPurviewSharing { $false } -ModuleName XDRInternals
        Mock Get-XdrEndpointConfigurationAuthenticatedTelemetry { $false } -ModuleName XDRInternals
        Mock Invoke-RestMethod { throw "Unexpected request to $Uri" } -ModuleName XDRInternals
    }

    It 'includes both optional feature toggles missing from the consolidated getter' {
        $features = @(Get-XdrEndpointAdvancedFeatures)

        $customAsr = $features | Where-Object Name -EQ 'CustomASRRulesAdvancedProcessTermination'
        $restrictedOnboarding = $features | Where-Object Name -EQ 'AllowRestrictedSecurityOperationsDuringOnboarding'

        $customAsr.Value | Should -BeTrue
        $customAsr.Description | Should -Be 'Enable or disable the ability to kill parent processes.'
        $customAsr.ConfigurableInPortal | Should -BeFalse
        $restrictedOnboarding.Value | Should -BeFalse
        $restrictedOnboarding.Description | Should -Match '^Provides the option to restrict security operations'
        $restrictedOnboarding.ConfigurableInPortal | Should -BeTrue
    }

    It 'includes the native mobile deactivation period and preserves legacy notification values' {
        $features = @(Get-XdrEndpointAdvancedFeatures)
        $mobile = $features | Where-Object Name -EQ 'MobileDeactivationPeriodInDays'
        $approved = $features | Where-Object Name -EQ 'EndpointAttackNotificationsApproved'
        $enabled = $features | Where-Object Name -EQ 'EndpointAttackNotificationsEnabled'

        $mobile.Value | Should -Be 30
        $mobile.ConfigurableInPortal | Should -BeFalse
        $approved.Value | Should -BeTrue
        $approved.ConfigurableInPortal | Should -BeFalse
        $enabled.Value | Should -BeFalse
        $enabled.ConfigurableInPortal | Should -BeFalse
    }

    It 'preserves unavailable native settings without reporting an onboarding switch' {
        Mock Get-XdrEndpointConfigurationAdvancedFeatures {
            [pscustomobject]@{ LicenseEnabled = $false; MobileDeactivationPeriodInDays = $null }
        } -ModuleName XDRInternals
        $features = @(Get-XdrEndpointOptionalFeatures)
        $onboarding = $features | Where-Object Name -EQ 'AllowRestrictedSecurityOperationsDuringOnboarding'
        $mobile = $features | Where-Object Name -EQ 'MobileDeactivationPeriodInDays'
        $onboarding.Value | Should -BeNullOrEmpty
        $onboarding.ConfigurableInPortal | Should -BeFalse
        $mobile.Value | Should -BeNullOrEmpty
        $mobile.ConfigurableInPortal | Should -BeFalse
    }

    It 'returns identical rows through the alias and canonical getter without the retired rows' {
        $canonical = @(Get-XdrEndpointAdvancedFeatures -ErrorAction Stop)
        $aliased = @(Get-XdrEndpointOptionalFeatures -ErrorAction Stop)

        (ConvertTo-Json -InputObject $aliased -Compress) | Should -BeExactly (ConvertTo-Json -InputObject $canonical -Compress)
        $canonical.Name | Should -Not -Contain 'AlwaysRemediatePUA'
        $canonical.Name | Should -Not -Contain 'EnableAutomaticAttackDisruption'
        foreach ($getter in @(
            'Get-XdrEndpointConfigurationAdvancedFeatures'
            'Get-XdrEndpointConfigurationIntuneConnection'
            'Get-XdrEndpointConfigurationLiveResponse'
            'Get-XdrEndpointConfigurationPreviewFeature'
            'Get-XdrEndpointConfigurationPurviewSharing'
            'Get-XdrEndpointConfigurationAuthenticatedTelemetry'
        )) {
            Should -Invoke $getter -ModuleName XDRInternals -Exactly -Times 2
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }
}

Describe 'Endpoint optional features exports' -Tag 'Functions', 'Endpoint', 'ReviewRegression' {
    It 'exports both aliases after the first default manifest import and removes the retired command' {
        $manifestPath = Join-Path $PSScriptRoot '../../XDRInternals/XDRInternals.psd1'
        $probePath = Join-Path $TestDrive 'Test-EndpointExports.ps1'
        @'
param([string]$ManifestPath)
$ErrorActionPreference = 'Stop'
$module = Import-Module $ManifestPath -PassThru
foreach ($name in 'Get-XdrEndpointOptionalFeatures', 'Get-XdrEndpointConfigurationOptionalFeatures') {
    $alias = Get-Command $name -CommandType Alias
    if (-not $module.ExportedAliases.ContainsKey($name)) { throw "Missing exported alias: $name" }
    $alias.Definition
}
if (Get-Command Get-XdrEndpointConfigurationPotentiallyUnwantedApplications -ErrorAction SilentlyContinue) {
    throw 'The retired getter is still discoverable.'
}
'@ | Set-Content -LiteralPath $probePath

        $definitions = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File $probePath $manifestPath
        $LASTEXITCODE | Should -Be 0
        ($definitions -join ',') | Should -BeExactly 'Get-XdrEndpointAdvancedFeatures,Get-XdrEndpointConfigurationAdvancedFeatures'
    }
}

Describe 'Endpoint service settings reads' -Tag 'Functions', 'Endpoint' -ForEach @(
    @{ Type = 'ip'; Path = 'exclusionsApi/exclusions/IP'; ResponseType = 'IP'; Collection = 'Exclusions' }
    @{ Type = 'devicetag'; Path = 'exclusionsApi/exclusions/DeviceTag'; ResponseType = 'DeviceTag'; Collection = 'Exclusions' }
    @{ Type = 'defaultdevicetag'; Path = 'exclusionsApi/exclusions/deviceTag/default'; ResponseType = 'DeviceTag'; Collection = 'DefaultIdentifiers' }
    @{ Type = $null; Path = 'mdeCustomCollection/model'; ResponseType = $null; Collection = 'platforms' }
) {
    BeforeAll {
        $command = 'Get-XdrEndpointConfigurationCustomCollectionModel'
        $arguments = @{}
        if ($Type) {
            $command = 'Get-XdrEndpointConfigurationAttackDisruptionExclusion'
            $arguments.Type = $Type
        }
        $expectedUri = "https://security.microsoft.com/apiproxy/mtp/$Path"
    }

    BeforeEach {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
        InModuleScope XDRInternals {
            $script:previousEndpointCacheStore = $script:XdrCacheStore
            $script:previousEndpointSession = $script:session
            $script:previousEndpointHeaders = $script:headers
            $script:XdrCacheStore = @{}
            Set-XdrCache -CacheKey XdrTenantId -Value 'tenant-a' -TTLMinutes 30
        }
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Invoke-RestMethod { throw 'Unexpected route' } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            $tenant = InModuleScope XDRInternals { (Get-XdrCache -CacheKey XdrTenantId).Value }
            $response = @{ $Collection = @(); TenantMarker = $tenant }
            if ($tenant -eq 'tenant-b') { $response[$Collection] = @(@{ Name = 'fixture' }) }
            if ($ResponseType) {
                $response.ExclusionType = if ($tenant -eq 'tenant-b') { $ResponseType.ToLowerInvariant() } else { $ResponseType }
            }
            [pscustomobject]$response
        } -ModuleName XDRInternals -ParameterFilter { $Method -eq 'Get' -and [string]$Uri -ceq $expectedUri }
    }

    AfterEach {
        InModuleScope XDRInternals {
            $script:session = $script:previousEndpointSession
            $script:headers = $script:previousEndpointHeaders
            $script:XdrCacheStore = $script:previousEndpointCacheStore
            $script:previousEndpointCacheStore = $null
        }
        $connectionHttp.Unexpected | Should -BeFalse
    }

    It 'preserves empty and populated <Collection> responses and refreshes only the selected tenant' {
        $empty = & $command @arguments -ErrorAction Stop
        ($empty.$Collection -is [array]) | Should -BeTrue
        $empty.$Collection.Count | Should -Be 0
        $empty.TenantMarker | Should -Be 'tenant-a'
        if ($ResponseType) { $empty.ExclusionType | Should -Be $ResponseType }

        Invoke-XdrOfflineSetup -DataMock Invoke-RestMethod {
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-b
        }
        $populated = & $command @arguments -ErrorAction Stop
        $populated.$Collection[0].Name | Should -Be 'fixture'
        if ($ResponseType) { $populated.ExclusionType | Should -BeExactly $ResponseType.ToLowerInvariant() }
        (& $command @arguments -Force -ErrorAction Stop).TenantMarker | Should -Be 'tenant-b'
        (& $command @arguments -ErrorAction Stop).TenantMarker | Should -Be 'tenant-b'

        Invoke-XdrOfflineSetup -DataMock Invoke-RestMethod {
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        }
        (& $command @arguments -ErrorAction Stop).TenantMarker | Should -Be 'tenant-a'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3
    }

    It 'retries <Failure> for <Collection> after a failed forced refresh' -ForEach @(
        @{ Failure = 'null response'; Body = $null; ExpectedError = '*Invalid response*' }
        @{ Failure = 'missing collection'; Body = [pscustomobject]@{ ExclusionType = 'IP' }; ExpectedError = '*Invalid response*' }
        @{ Failure = 'wrong collection type'; Body = [pscustomobject]@{
            ExclusionType = $ResponseType; $Collection = 'bad'
        }; ExpectedError = '*Invalid response*' }
        if ($ResponseType) {
            $otherType = if ($ResponseType -eq 'IP') { 'DeviceTag' } else { 'IP' }
            @{ Failure = 'contradictory discriminator'; Body = [pscustomobject]@{
                ExclusionType = $otherType; $Collection = @()
            }; ExpectedError = "*Expected ExclusionType '$ResponseType'*" }
        }
        @{ Failure = 'transport error'; Body = $null; ExpectedError = '*Request failed*' }
    ) {
        $null = & $command @arguments -ErrorAction Stop
        $script:endpointFailure = $true
        Mock Invoke-RestMethod {
            if ($Failure -eq 'transport error') { throw 'Request failed' }
            $Body
        } -ModuleName XDRInternals -ParameterFilter { $script:endpointFailure -and [string]$Uri -ceq $expectedUri }
        try {
            { & $command @arguments -Force -ErrorAction Stop } | Should -Throw -ExpectedMessage $ExpectedError
        } finally {
            $script:endpointFailure = $false
        }

        (& $command @arguments -ErrorAction Stop).TenantMarker | Should -Be 'tenant-a'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3
    }
}

Describe 'Default Device attack disruption exclusion reads' -Tag 'Functions', 'Endpoint' {
    BeforeEach {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
        InModuleScope XDRInternals { $script:XdrCacheStore = @{} }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        Mock Invoke-RestMethod {
            switch -CaseSensitive (([uri]$Uri).Segments[-1]) {
                'IP' { [pscustomobject]@{ ExclusionType = 'IP'; Exclusions = @('fixture'); Tenant = $Headers['tenant-id'] } }
                'DeviceTag' { [pscustomobject]@{ ExclusionType = 'DeviceTag'; Exclusions = @() } }
                'default' { [pscustomobject]@{ ExclusionType = 'DeviceTag'; DefaultIdentifiers = @() } }
                default { throw "Unexpected request: $Uri" }
            }
        } -ModuleName XDRInternals
    }

    AfterEach { $connectionHttp.Unexpected | Should -BeFalse }

    It 'emits three labeled groups and reuses the native cache entries across modes' {
        $ip = Get-XdrEndpointConfigurationAttackDisruptionExclusion -Type IP
        $groups = @(Get-XdrEndpointConfigurationAttackDisruptionExclusion)
        ($groups.Scope -join ',') | Should -BeExactly 'IP,DeviceTag,DefaultDeviceTag'
        ($groups.Area -join ',') | Should -BeExactly 'Device,Device,Device'
        [object]::ReferenceEquals($groups[0].Payload, $ip) | Should -BeTrue
        $groups[0].Payload.PSObject.Properties.Name | Should -Not -Contain 'Area'
        ($groups[1].Payload.Exclusions -is [array]) | Should -BeTrue
        $groups[1].Payload.Exclusions.Count | Should -Be 0
        ($groups[2].Payload.DefaultIdentifiers -is [array]) | Should -BeTrue
        $groups[2].Payload.DefaultIdentifiers.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3
    }

    It 'uses the connected tenant and forces each selected scope without crossing tenant cache entries' {
        $null = Get-XdrEndpointConfigurationAttackDisruptionExclusion
        Invoke-XdrOfflineSetup -DataMock Invoke-RestMethod {
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-b
        }
        (Get-XdrEndpointConfigurationAttackDisruptionExclusion)[0].Payload.Tenant | Should -Be 'tenant-b'
        $null = Get-XdrEndpointConfigurationAttackDisruptionExclusion -Force
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 6 -ParameterFilter { $Headers['tenant-id'] -eq 'tenant-b' }
        Invoke-XdrOfflineSetup -DataMock Invoke-RestMethod {
            $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        }
        (Get-XdrEndpointConfigurationAttackDisruptionExclusion)[0].Payload.Tenant | Should -Be 'tenant-a'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 9
    }

    It 'rejects an invalid or empty explicit type before connecting' {
        { Get-XdrEndpointConfigurationAttackDisruptionExclusion -Type Unknown } | Should -Throw
        { Get-XdrEndpointConfigurationAttackDisruptionExclusion -Type '' } | Should -Throw
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'aborts without output or a cache write when the connection changes during a read' {
        Mock Invoke-RestMethod {
            InModuleScope XDRInternals {
                $script:headers['x-tid'] = 'tenant-b'
                $script:headers['tenant-id'] = 'tenant-b'
            }
            [pscustomobject]@{ ExclusionType = 'IP'; Exclusions = @() }
        } -ModuleName XDRInternals -ParameterFilter { $Uri -clike '*/IP' }
        $observed = [System.Collections.Generic.List[object]]::new()
        { Get-XdrEndpointConfigurationAttackDisruptionExclusion | ForEach-Object { $observed.Add($_) } } |
            Should -Throw '*connection changed*'
        $observed.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        InModuleScope XDRInternals {
            Get-XdrCache -TenantId tenant-a -CacheKey GetXdrEndpointConfigurationAttackDisruptionExclusionIP | Should -BeNullOrEmpty
            Get-XdrCache -TenantId tenant-b -CacheKey GetXdrEndpointConfigurationAttackDisruptionExclusionIP | Should -BeNullOrEmpty
        }
    }

    It 'rejects <Label> in a later scope and does not cache that response' -ForEach @(
        @{ Label = 'failed status'; Field = 'success'; Value = $false }
        @{ Label = 'error'; Field = 'error'; Value = [pscustomobject]@{ Code = 'fixture' } }
        @{ Label = 'continuation'; Field = 'nextLink'; Value = 'next' }
        @{ Label = 'larger count'; Field = 'totalCount'; Value = '2' }
        @{ Label = 'smaller count'; Field = '@odata.count'; Value = 0 }
    ) {
        Mock Invoke-RestMethod {
            $payload = @{ ExclusionType = 'DeviceTag'; Exclusions = @('fixture') }
            $payload[$Field] = $Value
            [pscustomobject]$payload
        } -ModuleName XDRInternals -ParameterFilter { $Uri -clike '*/DeviceTag' }

        $observed = [System.Collections.Generic.List[object]]::new()
        { Get-XdrEndpointConfigurationAttackDisruptionExclusion | ForEach-Object { $observed.Add($_) } } |
            Should -Throw '*failure or incomplete results*'
        $observed.Count | Should -Be 0
        InModuleScope XDRInternals {
            Get-XdrCache -CacheKey GetXdrEndpointConfigurationAttackDisruptionExclusionDeviceTag -TenantId tenant-a |
                Should -BeNullOrEmpty
        }

        Mock Invoke-RestMethod {
            [pscustomobject]@{ ExclusionType = 'DeviceTag'; Exclusions = @(); Count = 0; errors = @() }
        } -ModuleName XDRInternals -ParameterFilter { $Uri -clike '*/DeviceTag' }
        $groups = @(Get-XdrEndpointConfigurationAttackDisruptionExclusion)
        $groups.Count | Should -Be 3
        $explicit = Get-XdrEndpointConfigurationAttackDisruptionExclusion -Type DeviceTag
        [object]::ReferenceEquals($groups[1].Payload, $explicit) | Should -BeTrue
        ($explicit.errors -is [array]) | Should -BeTrue
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Uri -clike '*/IP' }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter { $Uri -clike '*/DeviceTag' }
    }

    It 'evicts an incomplete warm entry and the next explicit read fetches its native replacement' {
        InModuleScope XDRInternals {
            Set-XdrCache -CacheKey GetXdrEndpointConfigurationAttackDisruptionExclusionDeviceTag -TenantId tenant-a -TTLMinutes 30 -Value (
                [pscustomobject]@{ ExclusionType = 'DeviceTag'; Exclusions = @(); continuationToken = 'next' }
            )
        }

        $observed = [System.Collections.Generic.List[object]]::new()
        { Get-XdrEndpointConfigurationAttackDisruptionExclusion | ForEach-Object { $observed.Add($_) } } |
            Should -Throw '*failure or incomplete results*'
        $observed.Count | Should -Be 0
        $result = Get-XdrEndpointConfigurationAttackDisruptionExclusion -Type DeviceTag
        $result.ExclusionType | Should -Be 'DeviceTag'
        $result.PSObject.Properties.Name | Should -Not -Contain 'Payload'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Uri -clike '*/DeviceTag' }
    }

    It 'emits nothing on a later failure' {
        Mock Invoke-RestMethod { throw 'Synthetic DeviceTag failure' } -ModuleName XDRInternals -ParameterFilter { $Uri -clike '*/DeviceTag' }
        $observed = [System.Collections.Generic.List[object]]::new()
        { Get-XdrEndpointConfigurationAttackDisruptionExclusion | ForEach-Object { $observed.Add($_) } } |
            Should -Throw '*Synthetic DeviceTag failure*'
        $observed.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }
}
