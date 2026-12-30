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

    It 'allows the generic uncertain-write error pattern alongside the cache control keys' {
        $src = New-FixtureSource
        $src['internal/functions/PortalTransport.ps1'] = 'function Invoke-Read { if ($_.FullyQualifiedErrorId -like "XdrPortalWriteOutcomeUnconfirmed,*") { Get-XdrCache -CacheKey XdrTenantId } }'
        Get-PlacementIssue (Get-OwnershipGraph $src) (New-FixturePolicy) | Should -BeNullOrEmpty
    }

    It 'rejects feature policy embedded in shared infrastructure including <Label>' -ForEach @(
        @{Label='RBAC key'; Body='if ($CacheKey -eq "XdrUnifiedRBACRoleDefinition") { Clear-XdrCache "XdrUnifiedRBACRoleAssignment" }'}
        @{Label='tenant data'; Body='Get-XdrCache -CacheKey XdrTenantContext'}
        @{Label='unprefixed key'; Body='Clear-XdrCache -CacheKey "Library"'}
        @{Label='computed suffix'; Body='"XdrIncidentEvidence_$id"'}
        @{Label='query route'; Body='"/v2/rest/query"'}
        @{Label='governance route'; Body='"/m365appprotection/policy"'}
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

    It 'tracks loss of the second public caller and requires a locked exception' {
        $src = New-FixtureSource
        $before = Get-OwnershipGraph $src
        $src.Remove('functions/Get-Two.ps1')
        $after = Get-OwnershipGraph $src
        $changes = @(Get-OwnershipChange $before $after | Where-Object Name -eq 'Get-Shared')
        $changes.Kind | Should -Be 'Lost caller'
        $rules = New-FixturePolicy
        $record = @{action='retain'; owner='demo'; alternative='Invoke-Read'; contract='same binding'; test='example'}
        $rules.decisions['Get-Shared'] = $record
        Get-DecisionIssue $changes $rules (New-FixturePolicy) | Should -Match 'scoped exception'
        $record.reason = 'fixture isolation'
        $record.retireBy = 'next slice'
        $record.digest = $after['Get-Shared'].Digest
        Get-DecisionIssue $changes $rules (New-FixturePolicy) | Should -BeNullOrEmpty
    }

    It 'requires dispatch proof for retirement by <action>' -ForEach @(
        @{action='remove'}, @{action='inline'}, @{action='consolidate'}, @{action='reuse'}
    ) {
        $src = New-FixtureSource
        $src['internal/functions/Features.ps1'] = 'function Get-Shared { & $callback }'
        $before = Get-OwnershipGraph $src
        $src.Remove('internal/functions/Features.ps1')
        $changes = @(Get-OwnershipChange $before (Get-OwnershipGraph $src) | Where-Object Name -eq 'Get-Shared')
        $rules = New-FixturePolicy
        $record = @{action=$action; owner='demo'; alternative='Invoke-Read'; contract='same binding'; test='example'}
        $rules.decisions['Get-Shared'] = $record
        Get-DecisionIssue $changes $rules (New-FixturePolicy) | Should -Match 'dispatchProof'
        $record.dispatchProof = 'worker invocation fixture'
        Get-DecisionIssue $changes $rules (New-FixturePolicy) | Should -BeNullOrEmpty
        $record.action = 'retain'
        Get-DecisionIssue $changes $rules (New-FixturePolicy) | Should -Match 'retirement'
    }

    It 'rejects a new exception, expanded digest and infrastructure reclassification' {
        $old = New-FixturePolicy
        $new = New-FixturePolicy
        $new.placement['Invoke-Read'] = @{digest='abc'}
        Get-PolicyChangeIssue $new $old | Should -Match 'expanded placement'
        $old.placement['Invoke-Read'] = @{digest='def'}
        Get-PolicyChangeIssue $new $old | Should -Match 'expanded placement'
        $new.placement.Clear()
        $new.files['PortalTransport.ps1'].layer = 'feature'
        Get-PolicyChangeIssue $new $old | Should -Match 'reclassify'
    }

    It 'reports preference strings without treating them as calls' {
        $src = New-FixtureSource
        $src['functions/Get-Two.ps1'] = 'function Get-Two { $PSDefaultParameterValues["Get-Shared:Limit"] }'
        $graph = Get-OwnershipGraph $src
        $graph['Get-Shared'].References | Should -Match 'Get-Shared:Limit'
        $graph['Get-Shared'].Roots.Count | Should -Be 1
    }

    It 'reports structural overlap without equating two contracts' {
        $src = New-FixtureSource
        $src['functions/Get-Two.ps1'] = 'function Get-Two { Invoke-Read -Path "/api/widget" }'
        $clusters = @(Get-OwnershipOverlap (Get-OwnershipGraph $src))
        $clusters.Signal | Should -Contain 'Route /api/widget'
    }
}
