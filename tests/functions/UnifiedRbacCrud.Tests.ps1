Describe 'Unified RBAC writes' {
    BeforeAll {
        function Assert-StringArray {
            param($Actual, [string[]]$Expected = @())

            ($Actual -is [array]) | Should -BeTrue
            $Actual.Count | Should -Be $Expected.Count
            for ($i = 0; $i -lt $Expected.Count; $i++) {
                ($Actual[$i] -is [string]) | Should -BeTrue
                $Actual[$i] | Should -BeExactly $Expected[$i]
            }
        }
    }

    BeforeEach {
        $roleId = '11111111-2222-3333-4444-555555555555'
        $assignmentId = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        $script:root = 'https://security.microsoft.us/apiproxy/mtp/urbacConfiguration/gw/unifiedrbac/configuration/roleDefinitions'
        $fixture = @{
            Connection = [pscustomobject]@{
                TenantId = 'fixture'
                TenantHeader = 'fixture'
                Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                Headers = @{ 'x-tid' = 'fixture' }
            }
            Role = [pscustomobject]@{ id = $roleId; isReadOnly = $false; isEnabled = $true }
            Assignment = [pscustomobject]@{
                id = $assignmentId
                roleDefinitionId = $roleId
                displayName = 'Original'
                appScopeIds = @('All')
                scopes = @('one')
                assignees = @(@{ id = 'principal' })
                dataCollections = @(@{ name = 'collection' })
                allowedLabelIds = @()
                restrictedLabelIds = @()
            }
        }
        Mock Initialize-XdrCollectionReadConnection { $fixture.Connection } -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot { $fixture.Connection } -ModuleName XDRInternals
        Mock Get-XdrPortalBaseUrl { 'https://security.microsoft.us' } -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Get-XdrConfigurationUnifiedRBACRoleDefinition { $fixture.Role } -ModuleName XDRInternals
        Mock Get-XdrConfigurationUnifiedRBACRoleAssignment { $fixture.Assignment } -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest {
            $fixture.Body = $Body
            $fixture.Cloned = -not [object]::ReferenceEquals($Headers, $fixture.Connection.Headers)
            if ($fixture.Redirect) {
                $failure = [InvalidOperationException]::new()
                $failure.Data['XdrHttpStatusCode'] = 302
                throw $failure
            }
        } -ModuleName XDRInternals
    }

    Context '<Verb> role <Kind>' -ForEach @(
        @{ Verb = 'New'; Kind = 'Definition'; Http = 'Post' }
        @{ Verb = 'Set'; Kind = 'Definition'; Http = 'Patch' }
        @{ Verb = 'Remove'; Kind = 'Definition'; Http = 'Delete' }
        @{ Verb = 'New'; Kind = 'Assignment'; Http = 'Post' }
        @{ Verb = 'Set'; Kind = 'Assignment'; Http = 'Put' }
        @{ Verb = 'Remove'; Kind = 'Assignment'; Http = 'Delete' }
    ) {
        BeforeEach {
            $script:command = "$Verb-XdrConfigurationUnifiedRBACRole$Kind"
            $options = @{ Confirm = $false }
            $expected = "$root/"
            if ($Verb -ne 'Remove') { $options.DisplayName = 'Readers' }
            if ($Kind -eq 'Assignment' -or $Verb -ne 'New') {
                $options.RoleDefinitionId = $roleId
                $expected += $roleId
            }
            if ($Kind -eq 'Assignment') {
                $expected += '/roleAssignments'
                if ($Verb -eq 'New') {
                    $options.PrincipalIds = @('principal')
                } else {
                    $options.RoleAssignmentId = $assignmentId
                    $expected += "/$assignmentId"
                }
            }
        }

        It 'previews without writing or clearing cache' {
            & $command @options -WhatIf
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 0 -Exactly
            Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
        }

        It 'uses the protected sovereign route with cloned headers' {
            & $command @options
            $fixture.Cloned | Should -BeTrue
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
                $Uri.AbsoluteUri -ceq $expected -and $Method -eq $Http -and $CheckWriteStatus -and $Headers['x-tid'] -eq 'fixture'
            }
            if ($Verb -eq 'Remove') {
                $fixture.Body | Should -BeNullOrEmpty
            } else {
                ($fixture.Body | ConvertFrom-Json).displayName | Should -Be 'Readers'
            }
        }

        It 'rejects redirects and evicts affected tenant caches' {
            $fixture.Redirect = $true
            { & $command @options } | Should -Throw '*HTTP 302*unconfirmed*'
            Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
                $CacheKey -eq 'XdrUnifiedRBACRoleDefinition' -and $TenantId -eq 'fixture'
            }
            if ($Kind -eq 'Assignment' -or $Verb -eq 'Remove') {
                Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
                    $CacheKey -eq "XdrUnifiedRBACRoleAssignment-$roleId" -and $TenantId -eq 'fixture'
                }
            }
        }

        It 'rejects malformed required inputs' {
            if ($Verb -eq 'New' -and $Kind -eq 'Definition') {
                { & $command -DisplayName '' } | Should -Throw
            }
            foreach ($key in @('RoleDefinitionId', 'RoleAssignmentId')) {
                if ($options.ContainsKey($key)) {
                    $invalid = $options.Clone()
                    $invalid[$key] += "/bad"
                    { & $command @invalid } | Should -Throw '*validate*'
                }
            }
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 0 -Exactly
        }
    }

    It 'creates a role with a single permission and empty assignments' {
        New-XdrConfigurationUnifiedRBACRoleDefinition -DisplayName Readers -AllowedResourceActions read
        $payload = $fixture.Body | ConvertFrom-Json
        ($payload.rolePermissions -is [array]) | Should -BeTrue
        $payload.rolePermissions.Count | Should -Be 1
        $payload.rolePermissions[0].PSObject.Properties.Name | Should -BeExactly 'allowedResourceActions'
        Assert-StringArray $payload.rolePermissions[0].allowedResourceActions @('read')
        Assert-StringArray $payload.roleAssignments
        $payload.isEnabled | Should -BeTrue
    }

    It 'binds the role ID and patches only supplied fields including false and empty actions' {
        $fixture.Role | Set-XdrConfigurationUnifiedRBACRoleDefinition -Description '' -IsEnabled $false -AllowedResourceActions @()
        $payload = $fixture.Body | ConvertFrom-Json
        $payload.id | Should -Be $roleId
        $payload.isEnabled | Should -BeFalse
        ($payload.description -is [string]) | Should -BeTrue
        $payload.description | Should -BeExactly ''
        ($payload.rolePermissions -is [array]) | Should -BeTrue
        $payload.rolePermissions.Count | Should -Be 1
        Assert-StringArray $payload.rolePermissions[0].allowedResourceActions
        $payload.PSObject.Properties.Name | Should -Not -Contain 'displayName'
        $payload.PSObject.Properties.Name | Should -Not -Contain 'roleAssignments'
    }

    Context 'Role definition with isEnabled=<CurrentState>' -ForEach @(
        @{ CurrentState = $false }
        @{ CurrentState = $true }
    ) {
        BeforeEach {
            $fixture.Role.isEnabled = $CurrentState
        }

        It 'preserves the fresh boolean when changing only <Field>' -ForEach @(
            @{ Field = 'Description' }
            @{ Field = 'DisplayName' }
            @{ Field = 'AllowedResourceActions' }
        ) {
            $change = @{ $Field = 'read' }
            Set-XdrConfigurationUnifiedRBACRoleDefinition -RoleDefinitionId $roleId @change
            Should -Invoke Get-XdrConfigurationUnifiedRBACRoleDefinition -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter { $Force }
            $payload = $fixture.Body | ConvertFrom-Json
            $payload.isEnabled | Should -BeOfType [bool]
            $payload.isEnabled | Should -Be $CurrentState
            if ($Field -eq 'AllowedResourceActions') {
                $payload.rolePermissions[0].allowedResourceActions[0] | Should -Be 'read'
            } else {
                $payload.$Field | Should -Be 'read'
            }
        }

        It 'honors an explicit change to the opposite state' {
            Set-XdrConfigurationUnifiedRBACRoleDefinition -RoleDefinitionId $roleId -IsEnabled (-not $CurrentState)
            $payload = $fixture.Body | ConvertFrom-Json
            $payload.isEnabled | Should -BeOfType [bool]
            $payload.isEnabled | Should -Be (-not $CurrentState)
        }
    }

    It 'refuses to infer isEnabled from a <Kind> value' -ForEach @(
        @{ Kind = 'missing' }
        @{ Kind = 'null'; State = $null }
        @{ Kind = 'string'; State = 'false' }
        @{ Kind = 'numeric'; State = 0 }
    ) {
        if ($Kind -eq 'missing') {
            $fixture.Role.PSObject.Properties.Remove('isEnabled')
        } else {
            $fixture.Role.isEnabled = $State
        }
        { Set-XdrConfigurationUnifiedRBACRoleDefinition -RoleDefinitionId $roleId -Description test } | Should -Throw '*isEnabled*'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'refuses read-only mutations and empty updates' {
        $fixture.Role.isReadOnly = $true
        { $fixture.Role | Remove-XdrConfigurationUnifiedRBACRoleDefinition -Confirm:$false } | Should -Throw '*read-only*'
        { $fixture.Role | Set-XdrConfigurationUnifiedRBACRoleDefinition -Description test } | Should -Throw '*read-only*'
        { $fixture.Role | Set-XdrConfigurationUnifiedRBACRoleDefinition } | Should -Throw '*at least one*'
        { $fixture.Assignment | Set-XdrConfigurationUnifiedRBACRoleAssignment } | Should -Throw '*at least one*'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'creates an assignment with array defaults from a piped role' {
        $fixture.Role | New-XdrConfigurationUnifiedRBACRoleAssignment -DisplayName Readers -PrincipalIds principal
        $payload = $fixture.Body | ConvertFrom-Json
        ($payload.id -is [string]) | Should -BeTrue
        $payload.id | Should -BeExactly ''
        Assert-StringArray $payload.principalIds @('principal')
        Assert-StringArray $payload.appScopeIds @('All')
        foreach ($key in 'scopes', 'assignees', 'dataCollections', 'allowedLabelIds', 'restrictedLabelIds') {
            Assert-StringArray $payload.$key
        }
    }

    It 'binds both IDs and preserves nested singleton and empty arrays during rename' {
        $fixture.Assignment | Set-XdrConfigurationUnifiedRBACRoleAssignment -DisplayName Renamed
        Should -Invoke Get-XdrConfigurationUnifiedRBACRoleAssignment -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Force -and $RoleDefinitionId -eq $roleId
        }
        $payload = $fixture.Body | ConvertFrom-Json
        $payload.id | Should -Be $assignmentId
        $payload.roleDefinitionId | Should -Be $roleId
        $payload.displayName | Should -Be Renamed
        foreach ($key in 'appScopeIds', 'scopes', 'assignees', 'dataCollections', 'allowedLabelIds', 'restrictedLabelIds') {
            (ConvertTo-Json -InputObject $payload.$key) | Should -Be (ConvertTo-Json -InputObject $fixture.Assignment.$key)
        }
    }

    It 'normalizes absent label filters and preserves explicit label replacements' {
        $fixture.Assignment.allowedLabelIds = $null
        $fixture.Assignment.PSObject.Properties.Remove('restrictedLabelIds')
        $fixture.Assignment | Set-XdrConfigurationUnifiedRBACRoleAssignment -DisplayName Renamed
        $payload = $fixture.Body | ConvertFrom-Json
        Assert-StringArray $payload.allowedLabelIds
        Assert-StringArray $payload.restrictedLabelIds
        $fixture.Assignment | Set-XdrConfigurationUnifiedRBACRoleAssignment -RestrictedLabelIds label
        Assert-StringArray ($fixture.Body | ConvertFrom-Json).restrictedLabelIds @('label')
    }

    It 'refuses incomplete assignment reads unless missing arrays are supplied' {
        $fixture.Assignment.scopes = $null
        { $fixture.Assignment | Set-XdrConfigurationUnifiedRBACRoleAssignment -DisplayName test } | Should -Throw '*array*'
        $fixture.Assignment | Set-XdrConfigurationUnifiedRBACRoleAssignment -Scopes @()
        Assert-StringArray ($fixture.Body | ConvertFrom-Json).scopes
    }
}
