Describe 'Defender connection status' {
    InModuleScope XDRInternals {
        BeforeEach {
            $originalSession = $script:session
            $originalHeaders = $script:headers
            $originalProfile = $script:XdrRetainedBrowserProfilePath
            $script:session = $null
            $script:headers = $null
            $script:XdrRetainedBrowserProfilePath = $null
            $tenant = '8612f621-73ca-4c12-973c-0da732bc44c2'
            $profile = (New-Item -ItemType Directory -Path (Join-Path $TestDrive ([guid]::NewGuid()))).FullName

            Mock Invoke-RestMethod { throw 'Unexpected network request' }
            Mock Invoke-WebRequest { throw 'Unexpected network request' }
            Mock Set-XdrCache {}
            Mock Clear-XdrCache {}
            Mock Invoke-XdrBrowserAuthentication {
                [pscustomobject]@{
                    SccAuthCookieValue  = 'fixture-cookie'
                    XsrfToken           = 'fixture-xsrf'
                    RetainedProfilePath = if (-not $PrivateSession) { $profile }
                }
            }
            Mock Invoke-XdrSsoAuthentication {
                [pscustomobject]@{
                    SccAuthCookieValue = 'fixture-cookie'
                    XsrfToken          = 'fixture-xsrf'
                    SelectedTenantId   = $tenant
                    ProfilePath        = $profile
                }
            }
        }

        AfterEach {
            $script:session = $originalSession
            $script:headers = $originalHeaders
            $script:XdrRetainedBrowserProfilePath = $originalProfile
        }

        It 'returns only the two Boolean fields without network calls' {
            $status = Get-XdrConnectionStatus
            $status.PSObject.Properties.Name | Should -HaveCount 2
            $status.ConnectionConfigured | Should -BeOfType [bool]
            $status.ConnectionConfigured | Should -BeFalse
            $status.RetainedBrowserProfileAvailable | Should -BeOfType [bool]
            $status.RetainedBrowserProfileAvailable | Should -BeFalse
            Should -Invoke Invoke-WebRequest -Exactly -Times 0
            Should -Invoke Invoke-RestMethod -Exactly -Times 0
        }

        It 'reports a retained browser profile across session resets and detects its removal' {
            Connect-XdrByBrowser -TenantId $tenant -ProfilePath $profile
            (Get-XdrConnectionStatus).ConnectionConfigured | Should -BeTrue
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeTrue
            Set-XdrConnectionSettings -ResetWebSession
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeTrue
            Remove-Item -LiteralPath $profile
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeFalse
        }

        It 'does not carry a retained profile into a private browser connection' {
            Connect-XdrByBrowser -TenantId $tenant -ProfilePath $profile
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeTrue
            Connect-XdrByBrowser -TenantId $tenant -PrivateSession
            (Get-XdrConnectionStatus).ConnectionConfigured | Should -BeTrue
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeFalse
        }

        It 'reports a retained SSO profile, then clears it at manual replacement even with the same cookie' {
            Connect-XdrBySSO -TenantId $tenant -ProfilePath $profile
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeTrue
            Set-XdrConnectionSettings -SccAuth 'fixture-cookie' -Xsrf 'fixture-xsrf' -TenantId $tenant
            (Get-XdrConnectionStatus).ConnectionConfigured | Should -BeTrue
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeFalse
        }

        It 'preserves the previous status if replacement fails before committing a connection' {
            Connect-XdrByBrowser -TenantId $tenant -ProfilePath $profile
            { Set-XdrConnectionSettings -SccAuth 'new-cookie' -Xsrf 'fixture-xsrf' -ErrorAction Stop } |
                Should -Throw '*Unexpected network request*'
            (Get-XdrConnectionStatus).ConnectionConfigured | Should -BeTrue
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeTrue
        }
    }
}
