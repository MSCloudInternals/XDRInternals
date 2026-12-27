Describe 'Sentinel service settings' -Tag 'Functions', 'Sentinel' {
    BeforeAll {
        $script:sentinelFixtureModule = Get-Module XDRInternals
        $script:sentinelFixtureWorkspace = @{ SubscriptionId = 'sub-id'; ResourceGroupName = 'test-rg'; WorkspaceName = 'test-ws' }
    }

    BeforeEach {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
        $script:sentinelFixturePriorState = & $script:sentinelFixtureModule {
            foreach ($name in 'session', 'headers', 'XdrCacheStore') {
                $path = "variable:script:$name"
                [pscustomobject]@{ Path = $path; Exists = Test-Path $path; Value = (Get-Item $path -ErrorAction SilentlyContinue).Value }
            }
        }

        & $script:sentinelFixtureModule { $script:XdrCacheStore = @{} }
        Set-XdrConnectionSettings -SccAuth 'fixture-auth' -Xsrf 'original' -TenantId 'fixture-tenant' 6>$null
        & $script:sentinelFixtureModule { $script:headers['X-Caller-Header'] = 'fixture-custom' }

        Mock Invoke-RestMethod {
            [pscustomobject]@{ properties = [pscustomobject]@{ isEnabled = $true } }
        } -ModuleName XDRInternals
    }

    AfterEach {
        & $script:sentinelFixtureModule {
            param($State)
            foreach ($entry in $State) {
                if ($entry.Exists) {
                    Set-Item -Path $entry.Path -Value $entry.Value
                } else {
                    Remove-Item -Path $entry.Path -ErrorAction SilentlyContinue
                }
            }
        } $script:sentinelFixturePriorState
        $connectionHttp.Unexpected | Should -BeFalse
    }

    It 'exports the workspace setting cmdlet' {
        (Get-Command Get-XdrSentinelConfigurationSetting).CommandType | Should -Be 'Function'
    }

    It 'uses the captured API version and route for <Setting>' -ForEach @(
        @{ Setting = 'Anomalies'; Path = 'providers/Microsoft.SecurityInsights/settings/Anomalies'; Version = '2019-01-01-preview' }
        @{ Setting = 'EntityAnalytics'; Path = 'providers/Microsoft.SecurityInsights/settings/EntityAnalytics'; Version = '2022-04-01-preview' }
        @{ Setting = 'Ueba'; Path = 'providers/Microsoft.SecurityInsights/settings/Ueba'; Version = '2022-04-01-preview' }
        @{ Setting = 'SecurityInsightsSecurityEventCollectionConfiguration'; Path = 'datasources/SecurityInsightsSecurityEventCollectionConfiguration'; Version = '2015-11-01-preview' }
        @{ Setting = 'SecurityEventCollectionConfiguration'; Path = 'datasources/SecurityEventCollectionConfiguration'; Version = '2015-11-01-preview' }
    ) {
        $result = Get-XdrSentinelConfigurationSetting @script:sentinelFixtureWorkspace -Setting $Setting

        $result.properties.isEnabled | Should -BeTrue
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Uri -eq "https://security.microsoft.com/apiproxy/arm/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.OperationalInsights/workspaces/test-ws/$Path`?api-version=$Version" -and
            $Method -eq 'Get' -and $ContentType -eq 'application/json'
        }
    }

    It 'rejects unobserved setting names before sending a request' {
        { Get-XdrSentinelConfigurationSetting @script:sentinelFixtureWorkspace -Setting 'Unknown' } | Should -Throw
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'rejects whitespace-only <ParameterName> before sending a request' -ForEach @(
        @{ ParameterName = 'SubscriptionId' }
        @{ ParameterName = 'ResourceGroupName' }
        @{ ParameterName = 'WorkspaceName' }
    ) {
        $parameters = $script:sentinelFixtureWorkspace.Clone()
        $parameters.Setting = 'Ueba'
        $parameters[$ParameterName] = ' '
        { Get-XdrSentinelConfigurationSetting @parameters } | Should -Throw
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'encodes workspace path segments without changing the selected setting' {
        Mock Invoke-RestMethod { $Uri } -ModuleName XDRInternals
        $result = Get-XdrSentinelConfigurationSetting @script:sentinelFixtureWorkspace -ResourceGroupName 'rg + team' -Setting Ueba

        ([uri]$result).AbsoluteUri | Should -BeLike '*/resourceGroups/rg%20%2B%20team/providers/Microsoft.OperationalInsights/workspaces/test-ws/providers/Microsoft.SecurityInsights/settings/Ueba?api-version=2022-04-01-preview'
    }

    It 'preserves the HTTP exception for callers using ErrorAction Stop' {
        Mock Invoke-RestMethod {
            throw [System.Net.Http.HttpRequestException]::new('Forbidden', $null, [System.Net.HttpStatusCode]::Forbidden)
        } -ModuleName XDRInternals

        try {
            Get-XdrSentinelConfigurationSetting @script:sentinelFixtureWorkspace -Setting Ueba -ErrorAction Stop
            throw 'Expected an HTTP error'
        } catch {
            $_.Exception.StatusCode | Should -Be ([System.Net.HttpStatusCode]::Forbidden)
        }
    }

    It 'refreshes and reuses the selected tenant token after the tenant cache entry is cleared' {
        Mock Invoke-WebRequest -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and $ErrorAction -eq 'Stop' -and
                [string]$Uri -ceq 'https://security.microsoft.com/?tid=fixture-tenant' -and
                $WebSession -is [Microsoft.PowerShell.Commands.WebRequestSession] -and
                $WebSession.Cookies.GetCookies([uri]'https://security.microsoft.com/')['sccauth'].Value -ceq 'fixture-auth'
        } -MockWith {
            $WebSession.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN', 'rotated%2Btoken', '/', 'security.microsoft.com'))
            [pscustomobject]@{ StatusCode = 200 }
        }
        & $script:sentinelFixtureModule {
            Clear-XdrCache -CacheKey XdrTenantId
            Clear-XdrCache -CacheKey XsrfToken -TenantId 'fixture-tenant'
            Set-XdrCache -CacheKey XsrfToken -Value 'fresh-unscoped' -TTLMinutes 5
        }
        $bareToken = & $script:sentinelFixtureModule { Get-XdrCache -CacheKey XsrfToken }
        $bareToken.NotValidAfter | Should -BeGreaterThan (Get-Date)

        Get-XdrSentinelConfigurationSetting @script:sentinelFixtureWorkspace -Setting Ueba | Out-Null
        Get-XdrSentinelConfigurationSetting @script:sentinelFixtureWorkspace -Setting Ueba | Out-Null

        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Times 1 -Exactly
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Uri -eq 'https://security.microsoft.com/?tid=fixture-tenant' -and $Method -eq 'Get' -and
            $WebSession.Cookies.GetCookies([uri]'https://security.microsoft.com/')['sccauth'].Value -eq 'fixture-auth'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2 -Exactly
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2 -Exactly -ParameterFilter {
            $Headers['X-XSRF-TOKEN'] -ceq 'rotated+token' -and
            $Headers['x-tid'] -eq 'fixture-tenant' -and $Headers['tenant-id'] -eq 'fixture-tenant' -and
            $Headers['X-Caller-Header'] -eq 'fixture-custom'
        }
        $scopedToken = & $script:sentinelFixtureModule { Get-XdrCache -CacheKey XsrfToken -TenantId 'fixture-tenant' }
        $scopedToken.Value | Should -BeExactly 'rotated+token'
        $scopedToken.NotValidAfter | Should -BeGreaterThan (Get-Date)
        (& $script:sentinelFixtureModule { (Get-XdrCache -CacheKey XsrfToken).Value }) | Should -BeExactly 'fresh-unscoped'
        (& $script:sentinelFixtureModule { Get-XdrCache -CacheKey XdrTenantId }) | Should -BeNullOrEmpty
    }
}
