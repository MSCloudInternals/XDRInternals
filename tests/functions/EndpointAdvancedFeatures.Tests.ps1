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
        InModuleScope XDRInternals {
            $script:previousEndpointCacheStore = $script:XdrCacheStore
            $script:XdrCacheStore = @{}
            Set-XdrCache -CacheKey XdrTenantId -Value 'tenant-a' -TTLMinutes 30
        }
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
            $script:XdrCacheStore = $script:previousEndpointCacheStore
            $script:previousEndpointCacheStore = $null
        }
    }

    It 'preserves empty and populated <Collection> responses and refreshes only the selected tenant' {
        $empty = & $command @arguments -ErrorAction Stop
        ($empty.$Collection -is [array]) | Should -BeTrue
        $empty.$Collection.Count | Should -Be 0
        $empty.TenantMarker | Should -Be 'tenant-a'
        if ($ResponseType) { $empty.ExclusionType | Should -Be $ResponseType }

        InModuleScope XDRInternals { Set-XdrCache -CacheKey XdrTenantId -Value 'tenant-b' -TTLMinutes 30 }
        $populated = & $command @arguments -ErrorAction Stop
        $populated.$Collection[0].Name | Should -Be 'fixture'
        if ($ResponseType) { $populated.ExclusionType | Should -BeExactly $ResponseType.ToLowerInvariant() }
        (& $command @arguments -Force -ErrorAction Stop).TenantMarker | Should -Be 'tenant-b'
        (& $command @arguments -ErrorAction Stop).TenantMarker | Should -Be 'tenant-b'

        InModuleScope XDRInternals { Set-XdrCache -CacheKey XdrTenantId -Value 'tenant-a' -TTLMinutes 30 }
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
