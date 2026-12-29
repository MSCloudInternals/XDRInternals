Describe 'Defender connection status' {
    InModuleScope XDRInternals {
        BeforeEach {
            . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
            $prior = @{}
            $prior.Connection = $script:XdrConnection
            $prior.Session = $script:session
            $prior.Headers = $script:headers
            $prior.Cache = $script:XdrCacheStore
            $prior.Profile = $script:XdrRetainedBrowserProfilePath
            $script:XdrConnection = $null
            $script:session = $null
            $script:headers = $null
            $script:XdrCacheStore = @{}
            $script:XdrRetainedBrowserProfilePath = $null
            $tenant = '8612f621-73ca-4c12-973c-0da732bc44c2'
            $fixtureProfile = (New-Item -ItemType Directory -Path (Join-Path $TestDrive ([guid]::NewGuid()))).FullName

            Mock Set-XdrCache {}
            Mock Clear-XdrCache {}
            Mock Invoke-RestMethod { @{ AuthInfo = @{ TenantId = $tenant } } } -ParameterFilter {
                $Uri -eq 'https://security.microsoft.com/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true' -and
                $Headers['X-XSRF-TOKEN'] -ceq 'fixture-xsrf'
            }
            Mock Invoke-XdrBrowserAuthentication {
                [pscustomobject]@{
                    SccAuthCookieValue  = 'fixture-cookie'
                    XsrfToken           = 'fixture-xsrf'
                    RetainedProfilePath = if (-not $PrivateSession) { $fixtureProfile }
                }
            }
            Mock Invoke-XdrSsoAuthentication {
                [pscustomobject]@{
                    SccAuthCookieValue = 'fixture-cookie'
                    XsrfToken          = 'fixture-xsrf'
                    SelectedTenantId   = $tenant
                    ProfilePath        = $fixtureProfile
                }
            }
        }

        AfterEach {
            $script:XdrCacheStore = $prior.Cache
            $script:XdrConnection = $prior.Connection
            $script:session = $prior.Session
            $script:headers = $prior.Headers
            $script:XdrRetainedBrowserProfilePath = $prior.Profile
            $connectionHttp.Unexpected | Should -BeFalse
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
            Connect-XdrByBrowser -TenantId $tenant -ProfilePath $fixtureProfile
            (Get-XdrConnectionStatus).ConnectionConfigured | Should -BeTrue
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeTrue
            Set-XdrConnectionSettings -ResetWebSession
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeTrue
            Remove-Item -LiteralPath $fixtureProfile
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeFalse
        }

        It 'does not carry a retained profile into a private browser connection' {
            Connect-XdrByBrowser -TenantId $tenant -ProfilePath $fixtureProfile
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeTrue
            Connect-XdrByBrowser -TenantId $tenant -PrivateSession
            (Get-XdrConnectionStatus).ConnectionConfigured | Should -BeTrue
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeFalse
        }

        It 'reports a retained SSO profile, then clears it at manual replacement even with the same cookie' {
            Connect-XdrBySSO -TenantId $tenant -ProfilePath $fixtureProfile
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeTrue
            Set-XdrConnectionSettings -SccAuth 'fixture-cookie' -Xsrf 'fixture-xsrf' -TenantId $tenant
            (Get-XdrConnectionStatus).ConnectionConfigured | Should -BeTrue
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeFalse
        }

        It 'preserves the previous status if replacement fails before committing a connection' {
            Connect-XdrByBrowser -TenantId $tenant -ProfilePath $fixtureProfile
            Should -Invoke Invoke-RestMethod -Exactly -Times 1
            Mock Invoke-RestMethod -ParameterFilter {
                ($null -eq $Method -or $Method -eq 'Get') -and $ErrorAction -eq 'Stop' -and
                    [string]$Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/sccManagement/mgmt/TenantContext?realTime=true' -and
                    $WebSession -is [Microsoft.PowerShell.Commands.WebRequestSession] -and
                    $WebSession.Cookies.GetCookies([uri]'https://security.microsoft.com/')['sccauth'].Value -ceq 'new-cookie'
            } -MockWith { throw 'Unexpected network request' }
            { Set-XdrConnectionSettings -SccAuth 'new-cookie' -Xsrf 'fixture-xsrf' -ErrorAction Stop } |
                Should -Throw '*Unexpected network request*'
            Should -Invoke Invoke-RestMethod -Exactly -Times 2
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter {
                $WebSession.Cookies.GetCookies([uri]'https://security.microsoft.com/')['sccauth'].Value -ceq 'new-cookie'
            }
            (Get-XdrConnectionStatus).ConnectionConfigured | Should -BeTrue
            (Get-XdrConnectionStatus).RetainedBrowserProfileAvailable | Should -BeTrue
        }
    }
}
