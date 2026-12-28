Describe 'Remove-XdrEndpointDeviceRbacGroup' {
    BeforeEach {
        $fixture = @{
            Connection = [pscustomobject]@{
                Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                Headers = @{ 'x-tid' = 'fixture' }
                TenantId = 'fixture'
                TenantHeader = 'fixture'
            }
            Items = @(
                [pscustomobject]@{ MachineGroupId = 42; Name = 'Retired' }
                [pscustomobject]@{ Id = 17; Name = 'Fallback'; IsUnassignedMachineGroup = $true; GroupRules = @(@{ Property = 2 }) }
            )
            Reads = 0
            Writes = 0
        }
        Mock Initialize-XdrCollectionReadConnection { $fixture.Connection } -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot { $fixture.Connection } -ModuleName XDRInternals
        Mock Get-XdrPortalBaseUrl { 'https://security.microsoft.us' } -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest {
            if ($Method -eq 'Get') {
                $fixture.Reads++
                if ($fixture.Change -and $fixture.Reads -eq 2) { return @{ items = @($fixture.Items[1]) } }
                if ($fixture.Writes -and $fixture.ContainsKey('After')) { return @{ items = $fixture.After } }
                return @{ items = $fixture.Items }
            }
            $fixture.Writes++
            $fixture.Body = $Body
            $fixture.Cloned = ![object]::ReferenceEquals($Headers, $fixture.Connection.Headers)
            if ($fixture.Redirect) {
                $failure = [InvalidOperationException]::new()
                $failure.Data['XdrHttpStatusCode'] = 302
                throw $failure
            }
            if (!$fixture.IgnoreWrite) { $fixture.Items = @(ConvertFrom-Json -InputObject $Body) }
        } -ModuleName XDRInternals
    }

    It 'previews without writing or clearing cache' {
        Remove-XdrEndpointDeviceRbacGroup -Id 42 -WhatIf
        $fixture.Writes | Should -Be 0
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'uses a protected sovereign PUT with copied headers and preserves the singleton array' {
        (Remove-XdrEndpointDeviceRbacGroup -Id 42 -Confirm:$false -PassThru).Name | Should -Be Retired
        $fixture.Body | Should -Match '^\[\{.*\}\]$'
        $fixture.Items[0].GroupRules[0].Property | Should -Be 2
        $fixture.Cloned | Should -BeTrue
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'Put' -and $CheckWriteStatus -and $Headers['x-tid'] -eq 'fixture' -and
            $Uri -eq 'https://security.microsoft.us/apiproxy/mtp/rbacManagementApi/rbac/machine_groups'
        }
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $CacheKey -eq 'GetXdrEndpointDeviceRbacGroup' }
    }

    It 'matches exact names case insensitively and sends an empty array for the last group' {
        $fixture.Items = @($fixture.Items[0])
        Remove-XdrEndpointDeviceRbacGroup -Name retired -Confirm:$false | Should -BeNullOrEmpty
        $fixture.Body | Should -Be '[]'
    }

    It 'binds both ID properties from the getter and refreshes between removals' {
        $fixture.Items += [pscustomobject]@{ Id = 19; Name = 'Other' }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrCache {} -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Get-XdrEndpointDeviceRbacGroup -Force | Where-Object { !$_.IsUnassignedMachineGroup } |
            Remove-XdrEndpointDeviceRbacGroup -Confirm:$false
        $fixture.Writes | Should -Be 2
        $fixture.Items.Count | Should -Be 1
        $fixture.Items[0].Id | Should -Be 17
    }

    It 'refuses missing and ambiguous selectors' {
        { Remove-XdrEndpointDeviceRbacGroup -Id 99 -Confirm:$false } | Should -Throw '*not found*'
        { Remove-XdrEndpointDeviceRbacGroup -Name 'Ret*' -Confirm:$false } | Should -Throw '*not found*'
        $fixture.Items[1].Name = 'retired'
        { Remove-XdrEndpointDeviceRbacGroup -Name Retired -Confirm:$false } | Should -Throw '*ambiguous*'
        $fixture.Writes | Should -Be 0
    }

    It 'protects the unassigned group by ID and name' {
        { Remove-XdrEndpointDeviceRbacGroup -Id 17 -Confirm:$false } | Should -Throw '*unassigned*'
        { Remove-XdrEndpointDeviceRbacGroup -Name Fallback -Confirm:$false } | Should -Throw '*unassigned*'
        $fixture.Writes | Should -Be 0
    }

    It 'rejects malformed or changed collections' {
        $fixture.Change = $true
        { Remove-XdrEndpointDeviceRbacGroup -Id 42 -Confirm:$false } | Should -Throw '*changed*'
        $fixture.Items = $fixture.Items[0]
        { Remove-XdrEndpointDeviceRbacGroup -Id 42 -Confirm:$false } | Should -Throw '*expected*collection*'
        $fixture.Writes | Should -Be 0
    }

    It 'does not claim success if the group remains' {
        $fixture.IgnoreWrite = $true
        { Remove-XdrEndpointDeviceRbacGroup -Id 42 -PassThru -Confirm:$false } | Should -Throw '*unconfirmed*'
        $fixture.Writes | Should -Be 1
    }

    It 'rejects confirmation when the remaining group is <Change>' -ForEach @(
        @{ Change = 'missing'; After = @() }
        @{ Change = 'replaced with an unrelated group'; After = @([pscustomobject]@{ MachineGroupId = 25 }) }
    ) {
        $fixture.After = $After
        { Remove-XdrEndpointDeviceRbacGroup -Id 42 -PassThru -Confirm:$false } | Should -Throw '*unconfirmed*'
        $fixture.Writes | Should -Be 1
    }

    It 'accepts reordered survivors and keeps their original order in the request' {
        $fixture.Items += [pscustomobject]@{ MachineGroupId = 'Team-A'; Name = 'Engineering' }
        $fixture.After = @([pscustomobject]@{ MachineGroupId = 'team-a' }, $fixture.Items[1])
        (Remove-XdrEndpointDeviceRbacGroup -Id 42 -PassThru -Confirm:$false).Name | Should -Be Retired
        $fixture.Writes | Should -Be 1
        $fixture.Items[0].Id | Should -Be 17
        $fixture.Items[1].MachineGroupId | Should -BeExactly 'Team-A'
    }

    It 'clears the original tenant cache without replaying a redirected write' {
        $fixture.Redirect = $true
        { Remove-XdrEndpointDeviceRbacGroup -Id 42 -Confirm:$false } | Should -Throw '*HTTP 302*unconfirmed*'
        $fixture.Writes | Should -Be 1
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $CacheKey -eq 'GetXdrEndpointDeviceRbacGroup' -and $TenantId -eq 'fixture'
        }
    }
}
