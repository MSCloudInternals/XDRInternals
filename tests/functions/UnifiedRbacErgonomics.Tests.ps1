Describe 'Unified RBAC workspaces, permitted scopes and friendly principals' {
    BeforeEach {
        $script:role = '11111111-2222-3333-4444-555555555555'
        $assignment = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        $script:principal = '33333333-4444-5555-6666-777777777777'
        $fixture = @{
            Connection = [pscustomobject]@{
                TenantId = 'tenant'
                Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                Headers = @{ 'x-tid' = 'tenant' }
            }
            Response = [pscustomobject]@{ workspaces = [pscustomobject]@{
                first = [pscustomobject]@{ workspaceName = 'Prod' }
                second = [pscustomobject]@{ workspaceName = 'Test' }
            } }
        }
        Mock Initialize-XdrCollectionReadConnection { $fixture.Connection } -ModuleName XDRInternals
        Mock Assert-XdrPortalConnection {} -ModuleName XDRInternals
        Mock Get-XdrPortalBaseUrl { 'https://security.microsoft.us' } -ModuleName XDRInternals
        Mock Get-XdrCache { $fixture.Cache } -ModuleName XDRInternals
        Mock Set-XdrCache {
            $fixture.Cache = @{ Value = $Value; NotValidAfter = (Get-Date).AddMinutes(30) }
        } -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest {
            $fixture.Body = $Body
            $fixture.Response
        } -ModuleName XDRInternals
        Mock Invoke-XdrPortalWriteRequest { $fixture.Body = $Body } -ModuleName XDRInternals
        Mock Get-XdrConfigurationUnifiedRBACRoleAssignment {
            [pscustomobject]@{
                id = $assignment
                displayName = 'Old'
                appScopeIds = @('All')
                scopes = @()
                assignees = @(@{ id = 'old' })
                dataCollections = @()
            }
        } -ModuleName XDRInternals
    }

    It 'filters the workspace map after caching the complete tenant response' {
        (Get-XdrConfigurationUnifiedRBACWorkspace -Name 'pr*','Prod').workspaceName | Should -Be 'Prod'
        @(Get-XdrConfigurationUnifiedRBACWorkspace).Count | Should -Be 2
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Method -eq 'Get' -and $Uri -eq 'https://security.microsoft.us/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/workspaces'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $ExactTenant -and $TenantId -eq 'tenant' -and $TTLMinutes -eq 30 -and $CacheKey -eq 'XdrUnifiedRBACWorkspace-False'
        }
        Should -Invoke Assert-XdrPortalConnection -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'forces refresh of only the sync variant and unwraps a singleton list' {
        $fixture.Response.workspaces = [System.Collections.ArrayList]@($fixture.Response.workspaces.first)
        (Get-XdrConfigurationUnifiedRBACWorkspace -Force -IncludeWorkspaceSyncStatus).workspaceName | Should -Be 'Prod'
        Should -Invoke Get-XdrCache -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $ExactTenant -and $TenantId -eq 'tenant' -and $CacheKey -eq 'XdrUnifiedRBACWorkspace-True'
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri.AbsoluteUri.EndsWith('/workspaces?includeCanWorkspaceBeEnabled=false&includeWorkspaceSyncStatus=true')
        }
    }

    Context 'Scope queries' {
        BeforeEach {
            $fixture.Response = '{"scopeTypeToScopes":{"One":{"scopes":[{"displayName":"Prod","scopeType":"One"}],"hasAllAndFuture":true},"Two":{"scopes":[{"displayName":"Test","scopeType":"Two"}]},"Empty":{"scopes":[]}}}' | ConvertFrom-Json
        }

        It 'posts empty arrays and boolean defaults and lists individual scopes' {
            @(Get-XdrConfigurationUnifiedRBACPermittedScope).displayName | Should -Be @('Prod','Test')
            $body = $fixture.Body | ConvertFrom-Json
            $body.workloads.Count | Should -Be 0
            $body.dataCollectionIds.Count | Should -Be 0
            $body.includeFutureDataSources | Should -BeTrue
            $body.requireOnlyReadPermission | Should -BeFalse
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                $Method -eq 'Post' -and $Uri.AbsoluteUri.EndsWith('/configuration/scoping/permittedScopesV2')
            }
        }

        It 'preserves singleton arrays, flags and raw group metadata' {
            $raw = Get-XdrConfigurationUnifiedRBACPermittedScope -Workloads Mde -DataCollectionIds one -IncludeFutureDataSources:$false -RequireOnlyReadPermission -Raw
            $raw.scopeTypeToScopes.One.hasAllAndFuture | Should -BeTrue
            $fixture.Body | Should -Match '"workloads":\["Mde"\]'
            $fixture.Body | Should -Match '"dataCollectionIds":\["one"\]'
            $body = $fixture.Body | ConvertFrom-Json
            $body.includeFutureDataSources | Should -BeFalse
            $body.requireOnlyReadPermission | Should -BeTrue
        }

        It 'matches display names without duplicates and rejects filtering raw results' {
            (Get-XdrConfigurationUnifiedRBACPermittedScope -Name 'Te*','Test').scopeType | Should -Be 'Two'
            { Get-XdrConfigurationUnifiedRBACPermittedScope -Name '*' -Raw } | Should -Throw
        }
    }

    Context '<Verb> assignment' -ForEach @(
        @{ Verb = 'New'; MethodName = 'Post' }
        @{ Verb = 'Set'; MethodName = 'Put' }
    ) {
        BeforeEach {
            $script:command = "$Verb-XdrConfigurationUnifiedRBACRoleAssignment"
            $options = @{ RoleDefinitionId = $script:role; DisplayName = 'Updated' }
            if ($Verb -eq 'Set') { $options.RoleAssignmentId = $assignment }
        }

        It 'keeps both friendly parameters named only' {
            $friendly = (Get-Command $script:command).ParameterSets | Where-Object Name -eq 'Friendly'
            foreach ($parameter in 'PrincipalId', 'PrincipalType') {
                ($friendly.Parameters | Where-Object Name -eq $parameter).Position | Should -Be ([int]::MinValue)
            }
        }

        It 'binds the original three positional arguments with WhatIf' {
            if ($Verb -eq 'New') {
                & $script:command $script:role Readers $script:principal -WhatIf
            } else {
                & $script:command $script:role $assignment Readers -WhatIf
            }
            Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 0
        }

        It 'preserves all nine original positional arguments in the write payload' {
            $scope = @{ scopeValue = 'scope' }
            $assignee = @{ id = $script:principal; displayName = 'Original' }
            $collection = @{ id = 'collection' }
            if ($Verb -eq 'New') {
                & $script:command $script:role Readers $script:principal App $scope $assignee $collection Allow Restrict
            } else {
                & $script:command $script:role $assignment Readers App $scope $assignee $collection Allow Restrict
            }
            $body = $fixture.Body | ConvertFrom-Json
            $body.roleDefinitionId | Should -Be $script:role
            if ($Verb -eq 'New') { $body.principalIds[0] | Should -Be $script:principal }
            else { $body.id | Should -Be $assignment }
            $body.displayName | Should -Be 'Readers'
            $body.appScopeIds[0] | Should -Be 'App'
            $body.scopes[0].scopeValue | Should -Be 'scope'
            $body.assignees[0].displayName | Should -Be 'Original'
            $body.dataCollections[0].id | Should -Be 'collection'
            $body.allowedLabelIds[0] | Should -Be 'Allow'
            $body.restrictedLabelIds[0] | Should -Be 'Restrict'
        }

        It 'sends a minimal user array via the protected write path' {
            & $script:command @options -PrincipalId $script:principal
            $body = $fixture.Body | ConvertFrom-Json
            $body.assignees | Should -HaveCount 1
            $body.assignees[0].type | Should -Be 'User'
            $body.assignees[0].id | Should -Be $script:principal
            $body.displayName | Should -Be 'Updated'
            $fixture.Body | Should -Match '"assignees":\[\{'
            if ($Verb -eq 'New') { $fixture.Body | Should -Match '"principalIds":\["' }
            else { $fixture.Body | Should -Not -Match '"principalIds"' }
            Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Method -eq $MethodName }
        }

        It 'rejects ServicePrincipal during parameter binding before any I/O' {
            { & $script:command @options -PrincipalId $script:principal -PrincipalType ServicePrincipal } |
                Should -Throw -ExceptionType ([System.Management.Automation.ParameterBindingException])
            Should -Invoke Initialize-XdrCollectionReadConnection -ModuleName XDRInternals -Exactly -Times 0
            Should -Invoke Get-XdrConfigurationUnifiedRBACRoleAssignment -ModuleName XDRInternals -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 0
            Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 0
        }

        It 'supports multiple groups' {
            & $script:command @options -PrincipalId $script:principal,$script:role -PrincipalType Group
            $body = $fixture.Body | ConvertFrom-Json
            $body.assignees.type | Should -Be @('Group','Group')
            $body.assignees.id | Should -Be @($script:principal,$script:role)
        }

        It 'rejects invalid identifiers, types and mixed input and honors WhatIf' {
            { & $script:command @options -PrincipalId $script:principal,bad } | Should -Throw
            { & $script:command @options -PrincipalId $script:principal -PrincipalType Invalid } | Should -Throw
            { & $script:command @options -PrincipalId $script:principal -Assignees @() } | Should -Throw
            & $script:command @options -PrincipalId $script:principal -WhatIf
            Should -Invoke Invoke-XdrPortalWriteRequest -ModuleName XDRInternals -Exactly -Times 0
        }
    }

    It 'supports a principal-only replacement' {
        Set-XdrConfigurationUnifiedRBACRoleAssignment -RoleDefinitionId $script:role -RoleAssignmentId $assignment -PrincipalId $script:principal -PrincipalType Group
        $body = $fixture.Body | ConvertFrom-Json
        $body.displayName | Should -Be 'Old'
        $body.assignees | Should -HaveCount 1
        $body.assignees[0].id | Should -Be $script:principal
        $body.assignees[0].type | Should -Be 'Group'
    }
}
