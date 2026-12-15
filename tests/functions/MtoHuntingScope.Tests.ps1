Describe 'MTO hunting tenant scope' {
    BeforeAll {
        $module = Get-Module XDRInternals
        $priorState = & $module { @{ Headers = $script:headers; Cache = $script:XdrCacheStore } }
        $current = '11111111-1111-4111-8111-111111111111'
        $other = '22222222-2222-4222-8222-222222222222'
        $lost = '33333333-3333-4333-8333-333333333333'
    }

    BeforeEach {
        & $module {
            $script:headers = @{}
            $script:XdrCacheStore = @{}
        }
        $picker = @(
            [pscustomobject]@{ tenantId = $current; selected = $true; lostAccess = $false }
            [pscustomobject]@{ tenantId = $other; selected = $false; lostAccess = $false }
            [pscustomobject]@{ tenantId = $lost; selected = $false; lostAccess = $true }
        )
        & $module {
            param($Id, $Rows)
            Set-XdrCache -CacheKey XdrTenantId -Value $Id -TTLMinutes 30
            Set-XdrCache -CacheKey XdrTenants -Value $Rows -TTLMinutes 30
        } $current $picker
        Mock Update-XdrConnectionSettings -ModuleName XDRInternals {}
        Mock Set-XdrConnectionSettings -ModuleName XDRInternals {}
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -notlike '*/queryExecutor?useFanOut=true') { throw 'Unexpected transport.' }
            $request = ConvertFrom-Json -AsHashtable -InputObject $Body
            $context = $Headers['mto-context'] | ConvertFrom-Json
            @{
                result = @{
                    Schema = @(@{ Name = 'BodyIds' }, @{ Name = 'LowerIds' }, @{ Name = 'HeaderIds' }, @{ Name = 'Workspaces' })
                    Results = @(@{
                        BodyIds = $request['TenantIds']
                        LowerIds = $request['tenantIds']
                        HeaderIds = $context.targetTenantIds
                        Workspaces = $request['selectedWorkspaces']
                    })
                }
            }
        }
    }
    AfterAll {
        & $module {
            param($State)
            $script:headers = $State.Headers
            $script:XdrCacheStore = $State.Cache
        } $priorState
    }

    It 'sends only the selected tenant using both body keys and the MTO header' {
        $r = Invoke-XdrMtoAdvancedHunting -QueryText 'print n=1'
        $r.BodyIds | Should -Be @($current)
        $r.LowerIds | Should -Be @($current)
        $r.HeaderIds | Should -Be @($current)
        $r.BodyIds -is [array] | Should -BeTrue
        $r.HeaderIds -is [array] | Should -BeTrue
    }

    It 'uses the accessible current tenant if the picker has no selection' {
        $picker[0].selected = $false
        (Invoke-XdrMtoAdvancedHunting -QueryText 'print n=1').BodyIds | Should -Be @($current)
    }

    It 'preserves explicit tenant order, including piped alias binding' {
        $r = [pscustomobject]@{TenantId = @($other, $current)} | Invoke-XdrMtoAdvancedHunting -QueryText 'print n=1'
        $r.BodyIds | Should -Be @($other, $current)
        $r.LowerIds | Should -Be @($other, $current)
        $r.HeaderIds | Should -Be @($other, $current)
    }

    It 'keeps a workspace for the requested tenant and isolates piped scopes' {
        $scoped = Invoke-XdrMtoAdvancedHunting -QueryText 'print n=1' -MinutesAgo 1 -SelectedWorkspaces @{ $current = @('fixture') }
        $scoped.Workspaces[$current] | Should -Be @('fixture')
        $results = @(
            [pscustomobject]@{ TenantId = $other }
            [pscustomobject]@{ TenantId = $current }
        ) | Invoke-XdrMtoAdvancedHunting -QueryText 'print n=1'
        $results[0].BodyIds | Should -Be @($other)
        $results[1].HeaderIds | Should -Be @($current)
    }

    It 'sends no hunting request for invalid scope: <Case>' -ForEach @(
        @{Case='empty explicit list'}
        @{Case='malformed explicit ID'}
        @{Case='inaccessible explicit ID among valid IDs'}
        @{Case='absent explicit ID'}
        @{Case='inaccessible selection'}
        @{Case='conflicting picker selections'}
        @{Case='no current tenant or selection'}
        @{Case='conflicting current tenant and picker selection'}
        @{Case='unselected workspace tenant'}
        @{Case='unverified picker'}
    ) {
        $arguments = @{QueryText='print n=1'; ErrorAction='Stop'}
        switch ($Case) {
            'empty explicit list' { $arguments.TenantIds = @() }
            'malformed explicit ID' { $arguments.TenantIds = @('invalid') }
            'inaccessible explicit ID among valid IDs' { $arguments.TenantIds = @($current,$lost) }
            'absent explicit ID' { $arguments.TenantIds = @('44444444-4444-4444-8444-444444444444') }
            'inaccessible selection' { $picker[0].lostAccess = $true }
            'conflicting picker selections' { $picker[1].selected = $true }
            'no current tenant or selection' {
                $picker[0].selected = $false
                & $module { Clear-XdrCache -CacheKey XdrTenantId }
                Mock Get-XdrMtoTenantList -ModuleName XDRInternals { $picker }
            }
            'conflicting current tenant and picker selection' { $picker[0].selected = $false; $picker[1].selected = $true }
            'unselected workspace tenant' { $arguments.SelectedWorkspaces = @{ $other = @('workspace-fixture') } }
            'unverified picker' { Mock Get-XdrMtoTenantList -ModuleName XDRInternals { throw 'Picker unavailable' } }
        }
        { Invoke-XdrMtoAdvancedHunting @arguments } | Should -Throw
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter { $Uri -like '*/queryExecutor?useFanOut=true' } -Exactly -Times 0
    }
}
