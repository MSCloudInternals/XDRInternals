Describe 'Configuration reads through the shared portal reader' -Tag Functions {
    InModuleScope XDRInternals {
        BeforeEach {
            . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
            $state = @{ Calls = 0; Seen = 0 }
            $state.Saved = @{
                Headers = $script:headers
                Session = $script:session
                Connection = $script:XdrConnection
                Profile = $script:XdrRetainedBrowserProfilePath
                Cache = $script:XdrCacheStore
                Revocations = $script:XdrCacheRevocations
            }
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a' }
            $script:XdrCacheStore = @{}
            $script:XdrCacheRevocations = @{}
            Mock Update-XdrConnectionSettings {}
            Mock Invoke-XdrPortalRequest {
                $state.Calls++
                if ($state.Fail) { throw 'service unavailable' }
                $rows = foreach ($id in 1, 2) {
                    [pscustomobject]@{ ruleName = "rule$id"; feedback = [pscustomobject]@{ tags = @('original') } }
                }
                switch -Wildcard ($Uri) {
                    '*/workloads/disabled?includeDetails=true' { [pscustomobject]@{ Aad = $rows[0]; Mdc = $rows[1] } }
                    '*/rulesengine/rules' { [pscustomobject]@{ rules = $rows } }
                    '*/classificationrule/getall' { $rows }
                    default { throw "Unexpected route $Uri" }
                }
            }
        }

        AfterEach {
            $script:XdrConnection = $state.Saved.Connection
            $script:XdrRetainedBrowserProfilePath = $state.Saved.Profile
            $script:headers = $state.Saved.Headers
            $script:session = $state.Saved.Session
            $script:XdrCacheStore = $state.Saved.Cache
            $script:XdrCacheRevocations = $state.Saved.Revocations
            $connectionHttp.Unexpected | Should -BeFalse
        }

        It 'reports an invalid rule wildcard nonterminating on a fresh read but throws on a cache hit' {
            $rows = @(Get-XdrConfigurationAssetRuleManagement -Name '[' -ErrorAction SilentlyContinue -ErrorVariable problems)
            $rows.Count | Should -Be 0
            $problems[-1].Exception.Message | Should -BeLike 'Failed to retrieve asset rule management configuration:*'
            { Get-XdrConfigurationAssetRuleManagement -Name '[' -ErrorAction SilentlyContinue } | Should -Throw
            @(Get-XdrConfigurationAssetRuleManagement -Name 'rule*').Count | Should -Be 2
            $state.Calls | Should -Be 1
        }

        It 'preserves an empty service-account pipeline without caching a missing result' {
            Mock Invoke-XdrPortalRequest {}
            foreach ($pass in 1, 2) {
                @(Get-XdrConfigurationServiceAccountClassification).Count | Should -Be 0
            }
            Should -Invoke Invoke-XdrPortalRequest -Times 2 -Exactly
        }

        It 'keeps a single explicit null distinct from an empty pipeline' {
            Mock Invoke-XdrPortalRequest { return $null }
            $rows = @(Get-XdrConfigurationServiceAccountClassification)
            $rows.Count | Should -Be 1
            ($null -eq $rows[0]) | Should -BeTrue
        }

        It 'streams prior matches before a later malformed rule pattern on both fresh and warm reads' {
            $seen = [System.Collections.Generic.List[string]]::new()
            Get-XdrConfigurationAssetRuleManagement -Name 'rule1','[' -ErrorAction SilentlyContinue -ErrorVariable problems |
                ForEach-Object { $seen.Add($_.ruleName) }
            $seen.ToArray() | Should -Be @('rule1')
            $problems[-1].Exception.Message | Should -BeLike 'Failed to retrieve asset rule management configuration:*'
            $seen.Clear()
            {
                Get-XdrConfigurationAssetRuleManagement -Name 'rule1','[' |
                    ForEach-Object { $seen.Add($_.ruleName) }
            } | Should -Throw
            $seen.ToArray() | Should -Be @('rule1')
            $state.Calls | Should -Be 1
        }

        It 'leaves the default null record behavior of existing readers unchanged' {
            Mock Invoke-XdrPortalRequest {}
            @(Get-XdrTenantContext).Count | Should -Be 1
            @(Get-XdrEndpointConfigurationAuthenticatedTelemetry).Count | Should -Be 1
        }

        Context '<command>' -ForEach @(
            @{ command = 'Get-XdrConfigurationAlertServiceSetting' }
            @{ command = 'Get-XdrConfigurationAssetRuleManagement' }
            @{ command = 'Get-XdrConfigurationServiceAccountClassification' }
        ) {
            It 'keeps the replacement tenant intact if a late 401 arrives after routing changes' {
                $sessionBefore = $script:session
                Mock Invoke-XdrPortalRequest {
                    $script:headers = @{ 'tenant-id' = 'tenant-b'; 'x-tid' = 'tenant-b' }
                    Set-XdrCache -CacheKey ReplacementFixture -TenantId tenant-b -Value 'preserved' -TTLMinutes 30
                    $failure = [InvalidOperationException]::new('late denial')
                    $failure.Data['XdrHttpStatusCode'] = 401
                    throw $failure
                }
                { & $command -ErrorAction SilentlyContinue } | Should -Throw '*connection changed*'
                [object]::ReferenceEquals($sessionBefore, $script:session) | Should -BeTrue
                $script:headers['tenant-id'] | Should -Be 'tenant-b'
                (Get-XdrCache -CacheKey ReplacementFixture -TenantId tenant-b).Value | Should -Be 'preserved'
            }

            It 'reports HTTP <status> through the public getter and clears only an unauthorized session' -ForEach @(
                @{ status = 401 }
                @{ status = 403 }
                @{ status = 500 }
            ) {
                $state.Status = $status
                Mock Invoke-XdrPortalRequest {
                    $failure = [InvalidOperationException]::new('request failed')
                    $failure.Data['XdrHttpStatusCode'] = $state.Status
                    throw $failure
                }
                $rows = @(& $command -ErrorAction SilentlyContinue -ErrorVariable problems)
                $rows.Count | Should -Be 0
                $problems[-1].FullyQualifiedErrorId | Should -Be "Microsoft.PowerShell.Commands.WriteErrorException,$command"
                $problems[-1].Exception.Message | Should -BeLike 'Failed to retrieve *request failed*'
                ($null -eq $script:session) | Should -Be ($status -eq 401)
            }

            It 'isolates nested caller edits on both fresh and warm reads' {
                foreach ($pass in 1, 2, 3) {
                    $rows = @(& $command -ErrorAction Stop)
                    $rows.Count | Should -Be 2
                    $rows[0].feedback.tags[0] | Should -Be 'original'
                    $rows[0].feedback.tags[0] = 'edited'
                }
                $state.Calls | Should -Be 1
            }

            It 'stops a warm reader before row two when a forced refresh replaces its entry' {
                $null = & $command
                {
                    & $command | ForEach-Object {
                        $state.Seen++
                        if ($state.Seen -eq 1) { $null = & $command -Force }
                    }
                } | Should -Throw '*superseded*'
                $state.Seen | Should -Be 1
                $state.Calls | Should -Be 2
            }

            It 'evicts on force and preserves the nonterminating error contract' {
                $null = & $command
                $state.Fail = $true
                $result = @(& $command -Force -ErrorAction SilentlyContinue -ErrorVariable problems)
                $result.Count | Should -Be 0
                $problems[-1].Exception.Message | Should -BeLike 'Failed to retrieve *service unavailable*'
                $state.Fail = $false
                @(& $command).Count | Should -Be 2
                $state.Calls | Should -Be 3
            }
        }
    }
}
