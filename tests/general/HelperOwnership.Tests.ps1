Describe 'Private helper ownership' {
    BeforeAll {
        . "$PSScriptRoot/../helpers/Xdr.HelperOwnership.ps1"
        $policy = Get-Content -LiteralPath "$PSScriptRoot/../helpers/HelperOwnership.json" -Raw | ConvertFrom-Json -AsHashtable
        $moduleGraph = Get-OwnershipGraph
        function New-FixturePolicy {
            @{
                files = @{
                    'PortalTransport.ps1' = @{ layer = 'infrastructure'; shared = @('Invoke-Read') }
                    'Features.ps1' = @{ layer = 'feature'; shared = @('Get-Shared') }
                }
                placement = @{}
                decisions = @{}
            }
        }
        function New-FixtureSource {
            @{
                'internal/functions/PortalTransport.ps1' = 'function Invoke-Read { param($Path) $Path }'
                'internal/functions/Features.ps1' = 'function Get-Shared { Invoke-Read -Path "/api/widget" }'
                'functions/Get-One.ps1' = 'function Get-One { Get-Shared }'
                'functions/Get-Two.ps1' = 'function Get-Two { Get-Shared }'
            }
        }
    }

    It 'accounts for every module helper and locks existing transport placements' {
        Get-OwnershipIssue $moduleGraph $policy | Should -BeNullOrEmpty
    }

    It 'recognizes the Endpoint worker entry point and traces its dependencies' {
        $moduleGraph['Invoke-XdrEndpointTimelineChunk'].Roots['Export-XdrEndpointDeviceTimeline'] | Should -BeTrue
        $moduleGraph['Get-XdrEndpointTimelineCanonicalJson'].Roots['Export-XdrEndpointDeviceTimeline'] | Should -BeTrue
        $moduleGraph['Get-XdrIdentityTimelineWorkerFunctionName'].Workers | Should -Contain 'Invoke-XdrIdentityTimelineChunk'
        $moduleGraph['Get-XdrCloudAppsTimelineWorkerFunctionName'].Workers | Should -Contain 'Invoke-XdrCloudAppsTimelineChunk'
    }

    It 'accepts shared features outside transport, ignoring comments and help' {
        $src = New-FixtureSource
        $src['internal/functions/PortalTransport.ps1'] = 'function Invoke-Read { <# /api/preview #> param($Path) $Path }'
        Get-OwnershipIssue (Get-OwnershipGraph $src) (New-FixturePolicy) | Should -BeNullOrEmpty
    }

    It 'rejects feature policy embedded in shared infrastructure including <Label>' -ForEach @(
        @{Label='summary route'; Body='"/apiproxy/mtp/settings/GetPreviewExperienceSetting?context=MdatpContext"'}
        @{Label='write key'; Body='@{InvalidateCacheKeys=@("GetXdrEndpointConfigurationPreviewFeature")}'}
        @{Label='interpolated endpoint'; Body='"$base/api/$resource"'}
        @{Label='feature switch'; Body='switch ($x) { "MDE" { 1 } }'}
        @{Label='service parameter'; Body='param($Service) $Service'}
        @{Label='qualified feature command'; Body='XDRInternals\Get-Shared'}
        @{Label='public feature call'; Body='Get-Two'}
    ) {
        $src = New-FixtureSource
        $src['internal/functions/PortalTransport.ps1'] = "function Invoke-Read { $Body }"
        (Get-PlacementIssue (Get-OwnershipGraph $src) (New-FixturePolicy)) -join ',' | Should -Match 'PortalTransport.ps1 Invoke-Read line'
    }

    It 'rejects an expanded, renamed or stale placement exception' {
        $src = New-FixtureSource
        $path = 'internal/functions/PortalTransport.ps1'
        $src[$path] = 'function Invoke-Read { "/api/old" }'
        $graph = Get-OwnershipGraph $src
        $rules = New-FixturePolicy
        $rules.placement['Invoke-Read'] = @{
            file='PortalTransport.ps1'; owner='fixture'; reason='legacy'; retireBy='pilot'; digest=$graph['Invoke-Read'].Digest
        }
        Get-PlacementIssue $graph $rules | Should -BeNullOrEmpty
        $src[$path] = 'function Invoke-Read { "/api/old"; "/api/new" }'
        Get-PlacementIssue (Get-OwnershipGraph $src) $rules | Should -Match 'changed placement'
        $src[$path] = 'function Invoke-Renamed { "/api/old" }'
        $issues = (Get-PlacementIssue (Get-OwnershipGraph $src) $rules) -join ','
        $issues | Should -Match 'Stale'
        $issues | Should -Match 'Invoke-Renamed'
    }

    It 'does not count an alias, string, forwarding cmdlet or nested definition as another consumer' {
        $src = New-FixtureSource
        $src['functions/Get-One.ps1'] = 'function Get-One { [Alias("Get-Three")] param() Get-Shared }'
        $src['functions/Get-Two.ps1'] = 'function Get-Two { Get-Three }'
        $src['functions/Get-Four.ps1'] = 'function Get-Four { function Local-Only {} "Get-Shared" }'
        $g = Get-OwnershipGraph $src
        $g['Get-Shared'].Roots.Count | Should -Be 1
        $g.ContainsKey('Local-Only') | Should -BeFalse
        (Get-OwnershipIssue $g (New-FixturePolicy)) -join ',' | Should -Match 'different consumers'
    }

    It 'rejects duplicate top-level definitions, unlisted helpers and missing registrations' {
        $src = New-FixtureSource
        $src['internal/functions/Another.ps1'] = 'function Get-Shared {}'
        { Get-OwnershipGraph $src } | Should -Throw '*duplicates*'
        $src['internal/functions/Another.ps1'] = 'function Get-Other { $workerHelpers = @("Invoke-XdrMissing") }'
        $issues = (Get-OwnershipIssue (Get-OwnershipGraph $src) (New-FixturePolicy)) -join ','
        $issues | Should -Match 'missing ledger entry for Get-Other'
        $issues | Should -Match 'missing worker function Invoke-XdrMissing'
    }

    It 'blocks retiring a helper with unknown callers even with a removal record' {
        $src = New-FixtureSource
        $after = Get-OwnershipGraph $src
        $src['internal/functions/Another.ps1'] = 'function Get-Unknown {}'
        $changes = Get-OwnershipChange (Get-OwnershipGraph $src) $after
        $rules = New-FixturePolicy
        $rules.decisions['Get-Unknown'] = @{action='remove'; owner='demo'; alternative='none'; contract='obsolete'; test='fixture'}
        Get-DecisionIssue $changes $rules (New-FixturePolicy) | Should -Match 'unresolved consumers'
    }

    It 'requires a fresh decision for a changed helper, including the nearest alternative and proof' {
        $src = New-FixtureSource
        $before = Get-OwnershipGraph $src
        $src['internal/functions/Features.ps1'] = 'function Get-Shared { Invoke-Read -Path "/api/changed" }'
        $changes = Get-OwnershipChange $before (Get-OwnershipGraph $src)
        $rules = New-FixturePolicy
        Get-DecisionIssue $changes $rules (New-FixturePolicy) | Should -Match 'fresh ownership decision'
        $rules.decisions['Get-Shared'] = @{action='extend'; owner='demo'; alternative='Invoke-Read'; contract='same binding'; test='fixture'}
        Get-DecisionIssue $changes $rules (New-FixturePolicy) | Should -BeNullOrEmpty
        Get-DecisionIssue $changes $rules $rules | Should -Match 'fresh ownership decision'
    }

    It 'reports structural overlap without equating two contracts' {
        $src = New-FixtureSource
        $src['functions/Get-Two.ps1'] = 'function Get-Two { Invoke-Read -Path "/api/widget" }'
        $clusters = @(Get-OwnershipOverlap (Get-OwnershipGraph $src))
        $clusters.Signal | Should -Contain 'Route /api/widget'
    }
}
