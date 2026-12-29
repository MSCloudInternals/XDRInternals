InModuleScope XDRInternals {
    Describe 'Defender request context preservation' {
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
        }

        AfterEach {
            $script:XdrConnection = $prior.Connection
            $script:session = $prior.Session
            $script:headers = $prior.Headers
            $script:XdrCacheStore = $prior.Cache
            $script:XdrRetainedBrowserProfilePath = $prior.Profile
            $connectionHttp.Unexpected | Should -BeFalse
        }

        It 'includes the authenticated browser user-agent in worker snapshots' {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:session.UserAgent = 'XDRInternals-Test-Browser/1.0'
            $script:session.Cookies.Add([System.Net.Cookie]::new('sccauth', 'cookie-value', '/', 'security.microsoft.com'))
            $script:headers = @{
                'X-XSRF-TOKEN' = 'xsrf-value'
                'x-tid' = 'tenant-id'
                'tenant-id' = 'tenant-id'
            }

            $snapshot = Get-XdrRequestContextSnapshot

            $snapshot.UserAgent | Should -Be 'XDRInternals-Test-Browser/1.0'
            $snapshot.HeadersData['x-tid'] | Should -Be 'tenant-id'
            $snapshot.HeadersData['tenant-id'] | Should -Be 'tenant-id'
            $snapshot.CookieData.Name | Should -Contain 'sccauth'
        }

        It 'uses the browser-compatible user-agent for a manually constructed portal session' {
            Mock Set-XdrCache {} -ModuleName XDRInternals
            Mock Write-Host {} -ModuleName XDRInternals

            Set-XdrConnectionSettings -SccAuth 'cookie-value' -Xsrf 'xsrf-value' -TenantId 'tenant-id'

            $script:session.UserAgent | Should -Be (Get-XdrDefaultUserAgent)
            $script:headers['X-XSRF-TOKEN'] | Should -Be 'xsrf-value'
            $script:headers['x-tid'] | Should -Be 'tenant-id'
            $script:headers['tenant-id'] | Should -Be 'tenant-id'
        }

        It 'preserves a custom user-agent when resetting the portal session' {
            Mock Set-XdrCache {} -ModuleName XDRInternals
            Mock Write-Host {} -ModuleName XDRInternals

            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:session.UserAgent = 'XDRInternals-Custom-Browser/1.0'
            $script:session.Cookies.Add([System.Net.Cookie]::new('sccauth', 'cookie-value', '/', 'security.microsoft.com'))
            $script:session.Cookies.Add([System.Net.Cookie]::new('XSRF-TOKEN', 'xsrf-value', '/', 'security.microsoft.com'))
            $script:headers = @{
                'x-tid' = 'tenant-id'
            }

            Set-XdrConnectionSettings -ResetWebSession

            $script:session.UserAgent | Should -Be 'XDRInternals-Custom-Browser/1.0'
            $script:headers.ContainsKey("X-XSRF-TOKEN") | Should -BeFalse
            $script:headers['x-tid'] | Should -Be 'tenant-id'
            $script:headers['tenant-id'] | Should -Be 'tenant-id'
        }
    }
}
