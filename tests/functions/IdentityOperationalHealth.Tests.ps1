Describe 'MDI operational health' -Tag 'Functions', 'Identity' {
    InModuleScope XDRInternals {
        BeforeEach {
            $script:healthConnection = [pscustomobject]@{ TenantId = 'tenant-a'; Session = New-Object Microsoft.PowerShell.Commands.WebRequestSession; Headers = @{ Test = 'original' } }
            Mock Initialize-XdrCollectionReadConnection { $script:healthConnection }
            Mock Assert-XdrPortalConnection {}
            Mock Get-XdrPortalBaseUrl { 'https://portal.example' }
            Mock Get-XdrCache {}
            Mock Clear-XdrCache {}
            Mock Set-XdrCache {}
            Mock Invoke-XdrPortalRequest { [pscustomobject]@{ value = @() } }
        }

        AfterEach {
            $script:healthConnection = $null
        }

        Context '<command>' -ForEach @(
            @{ command = 'Get-XdrIdentitySensor'; path = 'sensors'; key = 'XdrIdentitySensor' }
            @{ command = 'Get-XdrIdentityWorkspaceHealthAlert'; path = 'workspaceMonitoringAlerts'; key = 'XdrIdentityWorkspaceHealthAlert' }
        ) {
            It 'unwraps a Windows PowerShell ArrayList and sends cloned headers' {
                Mock Invoke-XdrPortalRequest {
                    $Headers.Test = 'changed'
                    [pscustomobject]@{ '@odata.context' = 'fixture'; value = [System.Collections.ArrayList]@([pscustomobject]@{ Id = 1 }, [pscustomobject]@{ Id = 2 }) }
                }
                $rows = @(& $command)
                $rows.Id | Should -Be @(1, 2)
                $script:healthConnection.Headers.Test | Should -Be 'original'
                Should -Invoke Initialize-XdrCollectionReadConnection -Exactly -Times 1
                Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1 -ParameterFilter {
                    $Method -eq 'Get' -and $Uri -ceq "https://portal.example/apiproxy/aatp/odata/$path" -and $WebSession -eq $script:healthConnection.Session
                }
                Should -Invoke Set-XdrCache -Exactly -Times 1 -ParameterFilter {
                    $CacheKey -eq $key -and $TenantId -eq 'tenant-a' -and $Value.Count -eq 2 -and $TTLMinutes -eq 5
                }
            }

            It 'uses an unexpired tenant cache without a request' {
                Mock Get-XdrCache { @{ NotValidAfter = (Get-Date).ToUniversalTime().AddMinutes(1); Value = @([pscustomobject]@{ Id = 7 }) } }
                (& $command).Id | Should -Be 7
                Should -Invoke Get-XdrCache -Exactly -Times 1 -ParameterFilter { $CacheKey -eq $key -and $TenantId -eq 'tenant-a' }
                Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 0
            }

            It 'clears only this tenant collection on Force and caches an empty result' {
                @(& $command -Force).Count | Should -Be 0
                Should -Invoke Get-XdrCache -Exactly -Times 0
                Should -Invoke Clear-XdrCache -Exactly -Times 1 -ParameterFilter { $CacheKey -eq $key -and $TenantId -eq 'tenant-a' }
                Should -Invoke Set-XdrCache -Exactly -Times 1 -ParameterFilter { $Value.Count -eq 0 }
            }

            It 'refreshes an expired entry across relative and absolute next links' {
                Mock Get-XdrCache { @{ NotValidAfter = (Get-Date).ToUniversalTime().AddMinutes(-1); Value = @() } }
                Mock Invoke-XdrPortalRequest {
                    $base = ([uri]$Uri).GetLeftPart([UriPartial]::Path)
                    switch (([uri]$Uri).Query) {
                        '' { @{ value = @(@{Id=1}); '@odata.count' = 3; '@odata.nextLink' = '?page=2' } }
                        '?page=2' { @{ value = @(@{Id=2}); '@odata.nextLink' = "$($base)?page=3" } }
                        '?page=3' { @{ value = @(@{Id=3}) } }
                    }
                }
                @(& $command).Id | Should -Be @(1, 2, 3)
                Should -Invoke Set-XdrCache -Exactly -Times 1 -ParameterFilter { $Value.Count -eq 3 }
            }
        }

        It 'rejects unsafe, malformed or repeated continuation <link>' -ForEach @(
            @{ link = 'https://other.example/apiproxy/aatp/odata/sensors' }
            @{ link = 'http://portal.example/apiproxy/aatp/odata/sensors' }
            @{ link = 'https://portal.example:8443/apiproxy/aatp/odata/sensors' }
            @{ link = 'https://user@portal.example/apiproxy/aatp/odata/sensors' }
            @{ link = '/other' }
            @{ link = '/apiproxy/aatp/odata/sensors' }
            @{ link = 42 }
        ) {
            Mock Invoke-XdrPortalRequest { @{ value = @(); '@odata.nextLink' = $link } }
            { Get-XdrIdentitySensor } | Should -Throw
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1
            Should -Invoke Set-XdrCache -Exactly -Times 0
        }

        It 'stops at the page limit' {
            Mock Invoke-XdrPortalRequest { @{ value = @(); '@odata.nextLink' = '?page=2' } }
            { Get-XdrIdentityHealthCollection -Connection $script:healthConnection -Uri https://portal.example/items -CacheKey fixture -MaxPages 1 } | Should -Throw '*page limit*'
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1
            Should -Invoke Set-XdrCache -Exactly -Times 0
        }

        It 'rejects <fault> without caching' -ForEach @(
            @{ fault = 'missing value'; page = @{} }
            @{ fault = 'scalar'; page = @{ value = 'bad' } }
            @{ fault = 'invalid record'; page = @{ value = @(1) } }
            @{ fault = 'short collection'; page = @{ value = @(); '@odata.count' = 1 } }
            @{ fault = 'partial result'; page = @{ value = @(); isPartial = $true } }
        ) {
            Mock Invoke-XdrPortalRequest { $page }
            { Get-XdrIdentityWorkspaceHealthAlert } | Should -Throw
            Should -Invoke Set-XdrCache -Exactly -Times 0
        }

        It 'discards a response when the connection changes' {
            Mock Assert-XdrPortalConnection { if ($script:healthConnection.Changed) { throw 'changed' } }
            Mock Invoke-XdrPortalRequest {
                $script:healthConnection | Add-Member NoteProperty Changed $true
                @{ value = @() }
            }
            { Get-XdrIdentitySensor } | Should -Throw '*changed*'
            Should -Invoke Set-XdrCache -Exactly -Times 0
        }
    }
}
