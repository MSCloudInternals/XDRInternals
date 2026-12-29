Describe 'Connection commit and renewal' {
    InModuleScope XDRInternals {
        BeforeEach {
            $variables = $ExecutionContext.SessionState.PSVariable
            $saved = foreach ($name in 'session','headers','XdrBaseUrl','XdrConnection','XdrRetainedBrowserProfilePath','XdrCacheStore') {
                $path = "script:$name"
                @{ Path = $path; Exists = $null -ne $variables.Get($path); Value = $variables.GetValue($path) }
                $variables.Set($path, $null)
            }
            Mock Invoke-WebRequest { throw 'unexpected HTTP' }
            Mock Invoke-RestMethod { throw 'unexpected HTTP' }
            Mock Invoke-XdrPortalRequest { throw 'offline' }
            Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -TenantId tenant-a 6>$null
        }
        AfterEach {
            foreach ($item in $saved) {
                if ($item.Exists) { $variables.Set($item.Path, $item.Value) }
                else { $variables.Remove($item.Path) }
            }
        }

        It 'does not restore a stale XSRF header on reset after <reason>' -ForEach @(
            'failed renewal', 'missing cache', 'expired cache', 'mismatch', 'removed header' | ForEach-Object { @{ reason = $_ } }
        ) {
            switch ($reason) {
                'failed renewal' {
                    Clear-XdrCache -CacheKey XsrfToken
                    { Update-XdrConnectionSettings } | Should -Throw '*refresh failed*'
                }
                'missing cache' { Clear-XdrCache -CacheKey XsrfToken }
                'expired cache' { Set-XdrCache -CacheKey XsrfToken -Value fixture -TTLMinutes -1 }
                'mismatch' { Set-XdrCache -CacheKey XsrfToken -Value stale -TTLMinutes 1 }
                'removed header' { $script:headers.Remove('X-XSRF-TOKEN') }
            }
            Set-XdrConnectionSettings -ResetWebSession
            $script:headers.ContainsKey('X-XSRF-TOKEN') | Should -BeFalse
            { Update-XdrConnectionSettings } | Should -Throw '*refresh failed*'
        }

        It 'leaves the session and generation unchanged for an explicit false reset' {
            $before = Get-XdrPortalConnectionSnapshot
            Set-XdrConnectionSettings -ResetWebSession:$false
            [object]::ReferenceEquals($before.Session, $script:session) | Should -BeTrue
            (Get-XdrPortalConnectionSnapshot).Generation | Should -Be $before.Generation
        }

        It 'publishes the retained profile before confirmation and never attaches it to a replacement' {
            $state = @{}
            Mock Invoke-XdrPortalRequest { @{ AuthInfo = @{ TenantId = 'tenant-a' } } }
            Mock Invoke-XdrBrowserAuthentication { @{ SccAuthCookieValue = 'fixture'; XsrfToken = 'fixture'; RetainedProfilePath = $TestDrive } }
            Connect-XdrByBrowser -Username fixture@example.test 6>&1 | ForEach-Object {
                if (-not $state.Replaced) {
                    $state.Profile = $script:XdrConnection.RetainedBrowserProfilePath
                    $state.Projection = $script:XdrRetainedBrowserProfilePath
                    $state.Replaced = $true
                    Set-XdrConnectionSettings -SccAuth replacement -Xsrf fresh -TenantId tenant-b 6>$null
                }
            }
            $state.Profile | Should -Be $TestDrive
            $state.Projection | Should -Be $TestDrive
            $script:XdrConnection.TenantId | Should -Be tenant-b
            $script:XdrRetainedBrowserProfilePath | Should -BeNullOrEmpty
        }

        It 'preserves the inner tenant verification failure and uses only the shared transport' {
            $caught = try { Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -ErrorAction Stop } catch { $_ }
            $caught.FullyQualifiedErrorId | Should -BeLike 'XdrTenantVerificationFailed*'
            $caught.Exception.InnerException.Message | Should -BeExactly offline
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1 -ParameterFilter { $Method -eq 'Get' -and $Uri -like '*/TenantContext?realTime=true' }
            Should -Invoke Invoke-RestMethod -Times 0 -Exactly
        }

        It 'publishes the renewed token through the same newly created header map' {
            $script:headers = $null
            $script:XdrConnection.Headers = $null
            Clear-XdrCache -CacheKey XsrfToken
            Mock Invoke-XdrPortalRequest {
                $WebSession.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'fresh%2Btoken', '/', 'security.microsoft.com'))
                @{ StatusCode = 200 }
            }

            Update-XdrConnectionSettings

            [object]::ReferenceEquals($script:XdrConnection.Headers, $script:headers) | Should -BeTrue
            $script:XdrConnection.Headers['X-XSRF-TOKEN'] | Should -BeExactly 'fresh+token'
        }

        It 'invalidates the connection on renewal auth drift even on a failed response' {
            Clear-XdrCache -CacheKey XsrfToken
            Mock Invoke-XdrPortalRequest {
                $WebSession.Cookies.Add([Net.Cookie]::new('sccauth','other','/','security.microsoft.com'))
                throw 'failure'
            }
            { Update-XdrConnectionSettings } | Should -Throw '*authentication changed during renewal*'
            $script:session | Should -BeNullOrEmpty
            Get-XdrCache -CacheKey XdrTenantId | Should -BeNullOrEmpty
        }

        It 'will not commit an older renewal over a replacement' {
            Clear-XdrCache -CacheKey XsrfToken
            Mock Invoke-XdrPortalRequest {
                Set-XdrConnectionSettings -SccAuth other -Xsrf newer -TenantId tenant-b 6>$null
                @{ StatusCode = 200 }
            }
            { Update-XdrConnectionSettings } | Should -Throw '*connection changed*'
            $script:headers['X-XSRF-TOKEN'] | Should -BeExactly newer
            (Get-XdrCache -CacheKey XdrTenantId).Value | Should -BeExactly tenant-b
        }

        It 'clears both the record and compatibility projections on HTTP 401' {
            $prior = (Get-XdrPortalConnectionSnapshot).Generation
            Mock Invoke-XdrPortalRequest {
                $denied = [InvalidOperationException]::new('unauthorized')
                $denied.Data['XdrHttpStatusCode'] = 401
                throw $denied
            }
            { Get-XdrTenantContext } | Should -Throw '*unauthorized*'
            $script:XdrConnection.Generation | Should -BeGreaterThan $prior
            $script:XdrConnection.Session | Should -BeNullOrEmpty
            $script:session | Should -BeNullOrEmpty
            $script:headers | Should -BeNullOrEmpty
            Get-XdrCache -CacheKey XdrTenantId | Should -BeNullOrEmpty
        }
    }
}
