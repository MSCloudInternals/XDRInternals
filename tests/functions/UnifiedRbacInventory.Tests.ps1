Describe 'Unified RBAC inventory' -Tag 'Functions' {
    BeforeAll {
        $script:firstId = '11111111-2222-3333-4444-555555555555'
        $script:secondId = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        $script:base = 'https://security.microsoft.us/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration'
    }

    BeforeEach {
        $script:originalCache = & (Get-Module XDRInternals) {
            $saved = $script:XdrCacheStore
            $script:XdrCacheStore = @{}
            $saved
        }
        $connection = [pscustomobject]@{
            TenantId = 'tenant-a'
            TenantHeader = 'tenant-a'
            Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            Headers = @{ 'x-tid' = 'tenant-a' }
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot { $connection } -ModuleName XDRInternals
        Mock Get-XdrPortalBaseUrl { 'https://security.microsoft.us' } -ModuleName XDRInternals
        $fixture = @{}
        $fixture.Response = [pscustomobject]@{ value = @([pscustomobject]@{ Id = $firstId }) }
        Mock Invoke-XdrPortalRequest { ,$fixture.Response } -ModuleName XDRInternals
    }

    AfterEach {
        & (Get-Module XDRInternals) { $script:XdrCacheStore = $originalCache }
    }

    Context '<Kind>' -ForEach @(
        @{ Kind = 'RoleDefinition'; Path = 'roleDefinitions' }
        @{ Kind = 'Permission'; Path = 'permissions' }
        @{ Kind = 'RoleAssignment'; Path = 'roleDefinitions/11111111-2222-3333-4444-555555555555/roleAssignments' }
    ) {
        BeforeEach {
            $script:command = "Get-XdrConfigurationUnifiedRBAC$Kind"
            $parameters = @{}
            if ($Kind -eq 'RoleAssignment') { $parameters.RoleDefinitionId = $firstId }
        }

        It 'uses a sovereign GET with cloned headers and refreshes the tenant cache on Force' {
            (& $command @parameters).Id | Should -Be $firstId
            $fixture.Response = [pscustomobject]@{ value = @([pscustomobject]@{ Id = $secondId }) }
            (& $command @parameters).Id | Should -Be $firstId
            (& $command @parameters -Force).Id | Should -Be $secondId
            (& $command @parameters).Id | Should -Be $secondId
            $connection.TenantId = 'tenant-b'
            $connection.TenantHeader = 'tenant-b'
            $connection.Headers['x-tid'] = 'tenant-b'
            (& $command @parameters).Id | Should -Be $secondId
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 3
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 3 -ParameterFilter {
                $Uri.AbsoluteUri -ceq "$base/$Path" -and $Method -eq 'Get' -and -not $Body -and
                $ContentType -eq 'application/json' -and $Headers['x-tid'] -in 'tenant-a', 'tenant-b' -and
                -not [object]::ReferenceEquals($Headers, $connection.Headers) -and
                [object]::ReferenceEquals($WebSession, $connection.Session)
            }
        }

        It 'rejects conflicting tenant headers even with a warm cache' {
            $null = & $command @parameters
            $connection.TenantHeader = 'tenant-b'
            { & $command @parameters } | Should -Throw '*matching tenant headers*'
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        }

        It 'streams zero, one and multiple entries on cold and cached reads' {
            foreach ($count in 0, 1, 2) {
                $fixture.Response = [pscustomobject]@{ value = @(for ($i = 0; $i -lt $count; $i++) { [pscustomobject]@{ Id = $i } }) }
                @(& $command @parameters -Force).Count | Should -Be $count
                @(& $command @parameters).Count | Should -Be $count
            }
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 3
        }

        It 'unwraps ArrayList entries on fresh and cached reads' {
            $fixture.Response = [pscustomobject]@{ value = [System.Collections.ArrayList]@(
                [pscustomobject]@{ Id = $firstId }
                [pscustomobject]@{ Id = $secondId }
            ) }
            foreach ($read in 1..2) {
                $rows = @(& $command @parameters)
                $rows.Count | Should -Be 2
                $rows.Id -join ',' | Should -Be "$firstId,$secondId"
            }
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        }

        It 'warns and retries when the portal returns a partial list' {
            $fixture.Response = [pscustomobject]@{ value = @([pscustomobject]@{ Id = $firstId }); isPartial = $true }
            (& $command @parameters -WarningVariable warnings -WarningAction SilentlyContinue).Id | Should -Be $firstId
            "$warnings" | Should -Match 'partial'
            $fixture.Response = [pscustomobject]@{ value = @(); isPartial = $false }
            @(& $command @parameters).Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
        }

        It 'propagates request failures without caching them' {
            Mock Invoke-XdrPortalRequest { throw 'portal failed' } -ModuleName XDRInternals
            { & $command @parameters } | Should -Throw '*portal failed*'
            { & $command @parameters } | Should -Throw '*portal failed*'
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
        }
    }

    It 'shares the complete envelope between default and Raw reads' {
        $fixture.Response = [pscustomobject]@{ value = @(); isPartial = $false }
        @(Get-XdrConfigurationUnifiedRBACRoleDefinition).Count | Should -Be 0
        (Get-XdrConfigurationUnifiedRBACRoleDefinition -Raw).isPartial | Should -BeFalse
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'warns on partial definitions and retries instead of caching them' {
        $fixture.Response = [pscustomobject]@{ value = @([pscustomobject]@{ Id = $firstId }); isPartial = $true }
        (Get-XdrConfigurationUnifiedRBACRoleDefinition -WarningVariable warnings -WarningAction SilentlyContinue).Id | Should -Be $firstId
        "$warnings" | Should -Match 'partial'
        (Get-XdrConfigurationUnifiedRBACRoleDefinition -Raw -WarningAction SilentlyContinue).isPartial | Should -BeTrue
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'pipes definitions and string IDs through distinct assignment caches' {
        $fixture.Response = [pscustomobject]@{ value = [System.Collections.ArrayList]@([pscustomobject]@{ Id = $firstId }, [pscustomobject]@{ Id = $secondId }) }
        Mock Invoke-XdrPortalRequest { [pscustomobject]@{ Role = $Uri.Segments[-2].TrimEnd('/') } } -ModuleName XDRInternals -ParameterFilter { $Uri.AbsolutePath -like '*/roleAssignments' }
        $rows = @(Get-XdrConfigurationUnifiedRBACRoleDefinition | Get-XdrConfigurationUnifiedRBACRoleAssignment)
        $rows.Role -join ',' | Should -Be "$firstId,$secondId"
        $cached = @($secondId, $firstId | Get-XdrConfigurationUnifiedRBACRoleAssignment)
        $cached.Role -join ',' | Should -Be "$secondId,$firstId"
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 3
    }

    It 'rejects invalid IDs before transport' {
        foreach ($invalid in '', '../other', "${firstId}?query") {
            { Get-XdrConfigurationUnifiedRBACRoleAssignment -RoleDefinitionId $invalid } | Should -Throw
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'preserves raw objects and arrays for <Kind>' -ForEach @(
        @{ Kind = 'Permission' }
        @{ Kind = 'RoleAssignment' }
    ) {
        $command = "Get-XdrConfigurationUnifiedRBAC$Kind"
        $parameters = @{}
        if ($Kind -eq 'RoleAssignment') { $parameters.RoleDefinitionId = $firstId }
        $fixture.Response = [pscustomobject]@{ value = 'scalar'; name = 'catalog' }
        (& $command @parameters).name | Should -Be 'catalog'
        $fixture.Response = @([pscustomobject]@{ value = 'a' }, [pscustomobject]@{ value = 'b' })
        @(& $command @parameters -Force).value -join ',' | Should -Be 'a,b'
        $fixture.Response = @()
        @(& $command @parameters -Force).Count | Should -Be 0
    }
}
