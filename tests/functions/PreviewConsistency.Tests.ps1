Describe 'Preview settings across Configuration and Endpoint' -Tag Functions {
    InModuleScope XDRInternals {
        BeforeEach {
            . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
            $state = @{
                Reads = 0
                Writes = 0
                Mde = $false
                Saved = @($script:session, $script:headers, $script:XdrCacheStore, $script:XdrCacheRevocations,
                    $script:XdrConnection, $script:XdrRetainedBrowserProfilePath)
            }
            $state.Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:session = $state.Session
            $script:headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a' }
            $script:XdrCacheStore = @{}
            $script:XdrCacheRevocations = @{}
            $state.Aggregate = 'GetXdrConfigurationPreviewFeatures'
            $state.Endpoint = 'GetXdrEndpointConfigurationPreviewFeature'
            Mock Update-XdrConnectionSettings {}
            Mock Invoke-XdrPortalRequest {
                if ($Method -eq 'Get') {
                    $state.Reads++
                    if ($state.ReadReplacement) {
                        if ($state.ReadReplacement -ne 'headers') {
                            $state.Replacement = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                            $script:session = $state.Replacement
                            $script:XdrConnection = @{ Generation = 1 + [long]$script:XdrConnection.Generation }
                        }
                        $next = if ($state.ReadReplacement -eq 'same') { 'tenant-a' } else { 'tenant-b' }
                        $script:headers = @{ 'x-tid' = $next; 'tenant-id' = $next }
                        Set-XdrCache -CacheKey Unrelated -Value 'retained' -TTLMinutes 30
                    }
                    if ($state.RotateOnRead) {
                        $WebSession.Cookies.Add($Uri, [Net.Cookie]::new('sccauth', 'rotated', '/apiproxy'))
                    }
                    if ($state.DenyRead) {
                        $failure = [InvalidOperationException]::new('denied')
                        $failure.Data['XdrHttpStatusCode'] = $state.DenyRead
                        throw $failure
                    }
                    switch ($Uri.PathAndQuery) {
                        '/apiproxy/mtp/settings/GetPreviewExperienceSetting?context=MdatpContext' {
                            [pscustomobject]@{ IsOptIn = $state.Mde; details = @{ flags = @('original') } }
                        }
                        '/apiproxy/mtp/settings/GetPreviewExperienceSetting?context=MtpContext' { @{ IsOptIn = $false } }
                        '/apiproxy/mcas/cas/api/v1/preview_features/get/' { @{ previewFeaturesEnabled = $false } }
                        '/apiproxy/mdc/management/optin' { @{ isOptIn = $true } }
                        '/apiproxy/mtp/settings/GetAdvancedFeaturesSetting' { [pscustomobject]@{ MagellanOptOut = $true } }
                        default { throw 'Unexpected read' }
                    }
                    return
                }
                $state.Writes++
                if ($state.NewTenant) {
                    $state.Replacement = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                    $script:session = $state.Replacement
                    $script:headers = @{ 'x-tid' = $state.NewTenant; 'tenant-id' = $state.NewTenant }
                    $script:XdrConnection = @{ Generation = 1 + [long]$script:XdrConnection.Generation }
                    Set-XdrCache -CacheKey Unrelated -Value 'retained' -TTLMinutes 30
                    $state.Pending = @{}
                    foreach ($key in $state.Aggregate, $state.Endpoint) {
                        Set-XdrCache -CacheKey $key -Value 'replacement' -TTLMinutes 30
                        $state.Pending[$key] = Open-XdrCacheSlot -FullKey (Get-XdrCacheKey $key) -Origin (Get-XdrPortalBaseUrl) -Force
                    }
                }
                if ($state.Renew) { $script:headers['X-XSRF-TOKEN'] = 'renewed' }
                if ($state.Rotate) {
                    $path = if ($state.CookiePath) { $state.CookiePath } else { '/' }
                    $WebSession.Cookies.Add([Net.Cookie]::new('sccauth', 'rotated', $path, $Uri.Host))
                }
                if ($state.Timeout) { throw [TimeoutException]::new('timeout') }
                if ($state.Switch) {
                    $script:headers = @{ 'x-tid' = 'tenant-b'; 'tenant-id' = 'tenant-b' }
                }
                if ($state.FailAt -eq $state.Writes) {
                    $failure = [InvalidOperationException]::new('rejected')
                    $failure.Data['XdrHttpStatusCode'] = if ($state.Status) { $state.Status } else { 400 }
                    throw $failure
                }
                $state.Path = $Uri.PathAndQuery
                $state.Body = $Body
                $state.Payload = $Body | ConvertFrom-Json
                if ($state.Path -like '*MdatpContext') { $state.Mde = $state.Payload.IsOptIn }
            }
            $null = Get-XdrConfigurationPreviewFeatures
            $null = Get-XdrEndpointConfigurationPreviewFeature
        }

        AfterEach {
            $script:session, $script:headers, $script:XdrCacheStore, $script:XdrCacheRevocations,
                $script:XdrConnection, $script:XdrRetainedBrowserProfilePath = $state.Saved
            $state.Session.Dispose()
            if ($state.Replacement) { $state.Replacement.Dispose() }
            $connectionHttp.Unexpected | Should-BeFalse
        }

        It 'uses a fresh request for display and sends the same MDE payload' {
            $request = New-XdrMdePreviewFeatureRequest -Enabled $true
            $request.InvalidateCacheKeys[0] = 'edited'
            $request.Path = '/edited'
            $display = @(Set-XdrEndpointAdvancedFeatures -PreviewFeatures $false -WhatIf 6>&1) -join "`n"
            $state.Writes | Should -Be 0
            Set-XdrEndpointAdvancedFeatures -PreviewFeatures $false -Confirm:$false
            $display | Should -Match ([regex]::Escape("URI: $(Get-XdrPortalBaseUrl)$($state.Path)"))
            $display | Should -Match 'Method: POST'
            $display | Should -Match ([regex]::Escape($state.Body))
            $state.Payload.IsOptIn | Should-BeFalse
            Get-XdrCache -CacheKey $state.Aggregate | Should -BeNullOrEmpty
        }

        It 'preserves the raw view after a denied <_> update' -ForEach @('EnableMda','EnableXdrAndMdi') {
            $params = @{ $_ = $true }
            $state.FailAt = 1
            $state.Status = 403
            $null = Set-XdrConfigurationPreviewFeatures @params -Confirm:$false -ErrorAction SilentlyContinue
            Get-XdrCache -CacheKey $state.Aggregate | Should -BeNullOrEmpty
            (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should-BeFalse
            $state.Reads | Should -Be 5
            $state.Writes | Should -Be 1
        }

        It 'rejects routing changes during readback renewal before any GET' {
            Mock Update-XdrConnectionSettings {
                if ($state.Writes) { $script:headers = @{ 'x-tid' = 'tenant-b'; 'tenant-id' = 'tenant-b' } }
            }
            { Set-XdrConfigurationPreviewFeatures -EnableMde $true -Confirm:$false } | Should -Throw '*connection changed*'
            $state.Writes | Should -Be 1
            $state.Reads | Should -Be 5
            foreach ($key in $state.Aggregate, $state.Endpoint) {
                Get-XdrCache -CacheKey $key -TenantId tenant-b | Should -BeNullOrEmpty
            }
        }

        It 'refuses a foreign write origin without dispatch or eviction' {
            $request = New-XdrMdePreviewFeatureRequest -Enabled $true
            $request.Path = 'https://other.example.invalid/preview'
            $snapshot = Initialize-XdrSettingsConnection
            function Invoke-TestWrite {
                [CmdletBinding()]
                param()
                Invoke-XdrBoundPortalWrite -Connection $snapshot @request -ErrorWriter $PSCmdlet -ErrorContext 'test'
            }
            { Invoke-TestWrite } | Should -Throw '*origin does not match*'
            $state.Writes | Should -Be 0
            $null = Get-XdrConfigurationPreviewFeatures
            $null = Get-XdrEndpointConfigurationPreviewFeature
            $state.Reads | Should -Be 5
        }

        It 'keeps a forced readback pinned instead of rebinding the public getter' {
            $PSDefaultParameterValues = @{
                'Get-XdrConfigurationPreviewFeatures:Verbose' = {
                    $state.Rebound = $true
                    $false
                }
            }
            $summary = Set-XdrConfigurationPreviewFeatures -EnableMde $true -Confirm:$false
            $summary.MDE | Should -Be 'Enabled'
            $state.Rebound | Should -BeNullOrEmpty
            $state.Reads | Should -Be 9
            $null = Get-XdrConfigurationPreviewFeatures
            $state.Rebound | Should-BeTrue
        }

        It 'accepts XSRF renewal on the same session during readback' {
            $script:headers['X-XSRF-TOKEN'] = 'initial'
            Mock Update-XdrConnectionSettings {
                if ($state.Writes) { $script:headers['X-XSRF-TOKEN'] = 'renewed' }
            }
            (Set-XdrConfigurationPreviewFeatures -EnableMde $true -Confirm:$false).MDE | Should -Be 'Enabled'
            $state.Reads | Should -Be 9
            $script:headers['X-XSRF-TOKEN'] | Should -Be 'renewed'
        }

        It 'rejects a changed Preview token between begin and process' {
            $script:headers['X-XSRF-TOKEN'] = 'original'
            $headersToRenew = $script:headers
            {
                1 | ForEach-Object {
                    $headersToRenew['X-XSRF-TOKEN'] = 'renewed'
                    [pscustomobject]@{ PreviewFeatures = $true }
                } | Set-XdrEndpointAdvancedFeatures -Confirm:$false
            } | Should -Throw '*connection changed*'
            $state.Writes | Should -Be 0
        }

        It 'refuses a changed <credential> at <path> before Preview dispatch (existing = <existing>)' -ForEach @(
            @{ credential = 'XSRF'; path = '/'; existing = $false }
            @{ credential = 'sccauth'; path = '/'; existing = $true }
            @{ credential = 'sccauth'; path = '/apiproxy'; existing = $true }
            @{ credential = 'sccauth'; path = '/apiproxy/mtp'; existing = $false }
        ) {
            $origin = [uri](Get-XdrPortalBaseUrl)
            $headersToChange = $script:headers
            $cookies = $script:session.Cookies
            if ($existing) { $cookies.Add([Net.Cookie]::new('sccauth', 'initial', $path, $origin.Host)) }
            {
                1 | ForEach-Object {
                    if ($credential -eq 'XSRF') {
                        $headersToChange['X-XSRF-TOKEN'] = 'introduced'
                    } else {
                        $cookies.Add([Net.Cookie]::new('sccauth', 'changed', $path, $origin.Host))
                    }
                    [pscustomobject]@{ PreviewFeatures = $false }
                } | Set-XdrEndpointAdvancedFeatures -Confirm:$false
            } | Should -Throw '*changed*'
            $state.Writes | Should -Be 0
        }

        It 'stops later settings and pipeline records on an uncertain Preview write' {
            $state.Timeout = $true
            [pscustomobject]@{ PreviewFeatures = $true; PurviewSharing = $true },
                [pscustomobject]@{ DeviceDiscovery = $true } |
                Set-XdrEndpointAdvancedFeatures -Confirm:$false -ErrorAction SilentlyContinue -ErrorVariable problems
            $problems[-1].FullyQualifiedErrorId | Should -Be 'XdrPortalWriteOutcomeUnconfirmed,Set-XdrEndpointAdvancedFeatures'
            $state.Reads | Should -Be 5
            $state.Writes | Should -Be 1
        }

        It 'does not evict the raw MDE view for <parameter>' -ForEach @(
            @{ parameter = 'EnableMda'; field = 'previewFeaturesEnabled'; path = '/apiproxy/mcas/cas/api/v1/preview_features/update/' }
            @{ parameter = 'EnableXdrAndMdi'; field = 'IsOptIn'; path = '/apiproxy/mtp/settings/SavePreviewExperienceSetting?context=MtpContext' }
        ) {
            $params = @{ $parameter = $false }
            $null = Set-XdrConfigurationPreviewFeatures @params -Confirm:$false
            $state.Path | Should -BeExactly $path
            $state.Payload.$field | Should -BeOfType ([bool])
            $state.Payload.$field | Should-BeFalse
            $null = Get-XdrEndpointConfigurationPreviewFeature
            $state.Reads | Should -Be 9
        }

        It 'takes explicit false from the pipeline and sends the MDE boolean only once' {
            [pscustomobject]@{ PreviewFeatures = $false } | Set-XdrEndpointAdvancedFeatures -Confirm:$false -ErrorAction Stop
            $state.Path | Should -BeExactly '/apiproxy/mtp/settings/SavePreviewExperienceSetting?context=MdatpContext'
            $state.Payload.IsOptIn | Should -BeOfType ([bool])
            $state.Payload.IsOptIn | Should-BeFalse
            $state.Writes | Should -Be 1
        }

        It 'refreshes the preview row in the advanced display and its alias' {
            Mock Get-XdrEndpointConfigurationAdvancedFeatures { [pscustomobject]@{ LicenseEnabled = $false } }
            Mock Get-XdrEndpointConfigurationLiveResponse { @{} }
            Mock Get-XdrEndpointConfigurationPurviewSharing { @{} }
            Mock Get-XdrEndpointConfigurationAuthenticatedTelemetry { @{} }
            (Get-XdrEndpointAdvancedFeatures | Where-Object Name -eq PreviewFeatures).Value | Should-BeFalse
            $null = Set-XdrConfigurationPreviewFeatures -EnableMde $true -Confirm:$false
            (Get-XdrEndpointOptionalFeatures | Where-Object Name -eq PreviewFeatures).Value | Should-BeTrue
            $state.Reads | Should -Be 10
        }

        It 'continues after a definite rejection but never emits a partial success summary' {
            $state.FailAt = 1
            $rows = @(Set-XdrConfigurationPreviewFeatures -EnableXdrAndMdi $true -EnableMde $true -Confirm:$false -ErrorAction SilentlyContinue)
            $rows.Count | Should -Be 0
            $state.Reads | Should -Be 5
            $state.Writes | Should -Be 2
            (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should-BeTrue
        }

        It 'stops the remaining writes on authentication changes at <path>' -ForEach @(
            @{ path = '/'; existing = $false }
            @{ path = '/apiproxy'; existing = $true }
            @{ path = '/apiproxy/mcas'; existing = $false }
        ) {
            $origin = [uri](Get-XdrPortalBaseUrl)
            if ($existing) {
                $script:session.Cookies.Add([Net.Cookie]::new('sccauth', 'initial', $path, $origin.Host))
            }
            $state.CookiePath = $path
            $state.Rotate = $true
            { Set-XdrConfigurationPreviewFeatures -EnableMde $true -EnableMda $true -Confirm:$false -ErrorAction SilentlyContinue } |
                Should -Throw '*authentication changed*'
            $script:session | Should -BeNullOrEmpty
            $state.Writes | Should -Be 1
            $state.Reads | Should -Be 5
        }

        It 'rejects a new path-scoped cookie during readback renewal before any GET' {
            Mock Update-XdrConnectionSettings {
                if ($state.Writes) {
                    $origin = [uri](Get-XdrPortalBaseUrl)
                    $script:session.Cookies.Add([Net.Cookie]::new('sccauth', 'changed', '/apiproxy', $origin.Host))
                }
            }
            { Set-XdrConfigurationPreviewFeatures -EnableMde $true -Confirm:$false } | Should -Throw '*authentication changed*'
            $state.Writes | Should -Be 1
            $state.Reads | Should -Be 5
        }

        It 'stops a summary read on path-scoped authentication rotation' {
            $state.RotateOnRead = $true
            { Get-XdrConfigurationPreviewFeatures -Force } | Should -Throw '*authentication changed*'
            $state.Reads | Should -Be 6
            $script:session | Should -BeNullOrEmpty
        }

        It 'rejects an authentication change between summary requests with no cache publication' {
            Mock Write-Verbose {
                if ($Message -eq 'Retrieving preview feature settings for MDA') {
                    $origin = [uri](Get-XdrPortalBaseUrl)
                    $script:session.Cookies.Add([Net.Cookie]::new('sccauth', 'new', '/apiproxy/mcas', $origin.Host))
                }
            }
            { Get-XdrConfigurationPreviewFeatures -Force } | Should -Throw '*authentication changed*'
            $state.Reads | Should -Be 7
            Get-XdrCache -CacheKey $state.Aggregate | Should -BeNullOrEmpty
        }

        It 'rejects an authentication change after the last GET before caching the summary' {
            Mock Invoke-XdrPortalRequest {
                $state.Reads++
                $item = [pscustomobject]@{}
                $item | Add-Member ScriptProperty IsOptIn {
                    $origin = [uri](Get-XdrPortalBaseUrl)
                    $script:session.Cookies.Add([Net.Cookie]::new('sccauth', 'new', '/apiproxy', $origin.Host))
                    return $true
                }
                $item
            } -ParameterFilter { $Uri.AbsolutePath -eq '/apiproxy/mdc/management/optin' }
            { Get-XdrConfigurationPreviewFeatures -Force } | Should -Throw '*authentication changed*'
            $state.Reads | Should -Be 9
            Get-XdrCache -CacheKey $state.Aggregate | Should -BeNullOrEmpty
        }

        It 'protects a <_> replacement when a late read rotates authentication' -ForEach 'headers','same','different' {
            $state.ReadReplacement = $_
            $state.RotateOnRead = $true
            { Get-XdrConfigurationPreviewFeatures -Force } | Should -Throw '*changed*'
            $state.Reads | Should -Be 6
            $expected = if ($state.ReadReplacement -eq 'same') { 'tenant-a' } else { 'tenant-b' }
            $script:headers['x-tid'] | Should -Be $expected
            (Get-XdrCache -CacheKey Unrelated).Value | Should -Be 'retained'
        }

        It 'preserves raw read failure <status> on rotation under <preference>' -ForEach @(
            foreach ($status in 401,403) {
                foreach ($preference in 'Stop','SilentlyContinue') { @{ status = $status; preference = $preference } }
            }
        ) {
            $state.DenyRead = $status
            $state.RotateOnRead = $true
            $problem = try {
                $null = Get-XdrEndpointConfigurationPreviewFeature -Force -ErrorAction $preference -ErrorVariable problems
                $problems[-1]
            } catch { $_ }
            $problem.FullyQualifiedErrorId | Should -Be 'Microsoft.PowerShell.Commands.WriteErrorException,Get-XdrEndpointConfigurationPreviewFeature'
            $problem.Exception.Message | Should -BeLike '*Failed to retrieve Preview Features configuration*denied*'
            $problem.Exception.InnerException.Message | Should -Be 'denied'
            $script:session | Should -BeNullOrEmpty
            $state.Reads | Should -Be 6
        }

        It 'allows stable path-scoped authentication and unrelated cookie changes' {
            $origin = [uri](Get-XdrPortalBaseUrl)
            $script:session.Cookies.Add([Net.Cookie]::new('sccauth', 'initial', '/apiproxy', $origin.Host))
            Mock Update-XdrConnectionSettings {
                if ($state.Writes) {
                    $script:session.Cookies.Add([Net.Cookie]::new('sccauth', 'other', '/', 'other.invalid'))
                    $script:session.Cookies.Add([Net.Cookie]::new('preference', 'updated', '/', ([uri](Get-XdrPortalBaseUrl)).Host))
                }
            }
            (Set-XdrConfigurationPreviewFeatures -EnableMde $true -Confirm:$false).MDE | Should -Be 'Enabled'
            $state.Reads | Should -Be 9
        }

        It 'rejects conflicting selectors before renewal or dispatch' {
            Set-XdrCache -CacheKey XdrTenantId -Value tenant-b -TTLMinutes 30
            { Set-XdrConfigurationPreviewFeatures -EnableMde $true -Confirm:$false } | Should -Throw '*conflicts*'
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 2
            $state.Writes | Should -Be 0
        }

        It 'permits same-connection renewal for DeviceDiscovery between begin and process' {
            $script:headers['X-XSRF-TOKEN'] = 'original'
            $headersToRenew = $script:headers
            1 | ForEach-Object {
                $headersToRenew['X-XSRF-TOKEN'] = 'renewed'
                [pscustomobject]@{ DeviceDiscovery = $true }
            } | Set-XdrEndpointAdvancedFeatures -Confirm:$false -ErrorAction Stop
            $state.Reads | Should -Be 6
            $state.Writes | Should -Be 1
            $state.Payload.MagellanOptOut | Should-BeFalse
        }

        Context 'MDE writes via <writer>' -ForEach @(
            @{ writer = 'Set-XdrEndpointAdvancedFeatures'; setting = 'PreviewFeatures' }
            @{ writer = 'Set-XdrConfigurationPreviewFeatures'; setting = 'EnableMde' }
        ) {
            BeforeEach {
                $params = @{ Confirm = $false }
                $params[$setting] = $true
                foreach ($key in $state.Aggregate, $state.Endpoint) {
                    Set-XdrCache -CacheKey $key -Value 'preserved' -TenantId tenant-b -TTLMinutes 30
                }
            }

            It 'handles <outcome> after replacement by <tenant>' -ForEach @(
                foreach ($tenant in 'tenant-a','tenant-b') {
                    foreach ($outcome in '401','403','confirmed','timeout') {
                        @{ tenant = $tenant; outcome = $outcome }
                    }
                }
            ) {
                $state.NewTenant = $tenant
                $denied = $outcome -in '401','403'
                if ($denied) {
                    $state.FailAt = 1
                    $state.Status = [int]$outcome
                }
                if ($setting -eq 'EnableMde') { $params.EnableMda = $true }
                if ($outcome -eq 'timeout') {
                    $state.Timeout = $true
                    $null = & $writer @params -ErrorAction SilentlyContinue -ErrorVariable problems
                    $problems[-1].FullyQualifiedErrorId | Should -Be "XdrPortalWriteOutcomeUnconfirmed,$writer"
                } else {
                    { & $writer @params -ErrorAction SilentlyContinue } | Should -Throw '*connection changed*'
                }
                $state.Writes | Should -Be 1
                $state.Reads | Should -Be 5
                [object]::ReferenceEquals($script:session, $state.Replacement) | Should-BeTrue
                (Get-XdrCache -CacheKey Unrelated).Value | Should -Be 'retained'
                foreach ($key in $state.Aggregate, $state.Endpoint) {
                    if ($denied -or $tenant -eq 'tenant-b') {
                        (Get-XdrCache -CacheKey $key).Value | Should -Be 'replacement'
                    } else {
                        Get-XdrCache -CacheKey $key | Should -BeNullOrEmpty
                        { Complete-XdrCacheSlot -Read $state.Pending[$key] -Value 'late' -TTLMinutes 30 } |
                            Should -Throw '*superseded*'
                    }
                    if (-not $denied) { Get-XdrCache -CacheKey $key -TenantId tenant-a | Should -BeNullOrEmpty }
                }
                if (-not $denied -and $tenant -eq 'tenant-a') {
                    $null = Get-XdrConfigurationPreviewFeatures
                    $null = Get-XdrEndpointConfigurationPreviewFeature
                    $state.Reads | Should -Be 10
                }
            }

            It 'stops before dispatch if renewal changes routing' {
                Mock Update-XdrConnectionSettings { $script:headers['tenant-id'] = 'tenant-b' }
                { & $writer @params -ErrorAction SilentlyContinue } | Should -Throw
                $state.Writes | Should -Be 0
                $state.Reads | Should -Be 5
            }

            It 'handles a current <status> despite in-flight XSRF renewal' -ForEach @(
                @{ status = 401 }
                @{ status = 403 }
            ) {
                $script:headers['X-XSRF-TOKEN'] = 'initial'
                $state.Renew = $true
                $state.Status = $status
                $state.FailAt = 1
                $problem = try { & $writer @params -ErrorAction Stop } catch { $_ }
                $problem.FullyQualifiedErrorId | Should -Be "Microsoft.PowerShell.Commands.WriteErrorException,$writer"
                $problem.Exception.InnerException.Message | Should -Be 'rejected'
                if ($status -eq 401) { $script:session | Should -BeNullOrEmpty }
                else { [object]::ReferenceEquals($script:session, $state.Session) | Should-BeTrue }
                foreach ($key in $state.Aggregate, $state.Endpoint) {
                    Get-XdrCache -CacheKey $key -TenantId tenant-a | Should -BeNullOrEmpty
                }
            }

            It 'preserves rejection <status> on rotation under <preference> and stops' -ForEach @(
                foreach ($status in 401,403) {
                    foreach ($preference in 'Stop','SilentlyContinue') { @{ status = $status; preference = $preference } }
                }
            ) {
                $state.Rotate = $true
                $state.FailAt = 1
                $state.Status = $status
                if ($setting -eq 'EnableMde') { $params.EnableMda = $true }
                $problem = try { & $writer @params -ErrorAction $preference -ErrorVariable problems } catch { $_ }
                if ($preference -eq 'SilentlyContinue') {
                    $problem.Exception.Message | Should -BeLike '*connection changed*'
                    $problem = $problems | Where-Object FullyQualifiedErrorId -eq "Microsoft.PowerShell.Commands.WriteErrorException,$writer" | Select-Object -First 1
                }
                $problem.FullyQualifiedErrorId | Should -Be "Microsoft.PowerShell.Commands.WriteErrorException,$writer"
                $problem.Exception.Message | Should -BeLike '*Failed to update*rejected*'
                $problem.Exception.InnerException.Message | Should -Be 'rejected'
                $script:session | Should -BeNullOrEmpty
                $state.Writes | Should -Be 1
                $state.Reads | Should -Be 5
            }

            It 'clears the original session on an ordinary 401' {
                $state.Status = 401
                $state.FailAt = 1
                { & $writer @params -ErrorAction SilentlyContinue } | Should -Throw '*connection changed*'
                $script:session | Should -BeNullOrEmpty
                $state.Reads | Should -Be 5
            }

            It 'preserves replacement routing and cache on a late 401' {
                $state.FailAt = 1
                $state.Status = 401
                $state.Switch = $true
                { & $writer @params -ErrorAction SilentlyContinue } | Should -Throw '*connection changed*'
                $script:headers['tenant-id'] | Should -Be 'tenant-b'
                (Get-XdrCache -CacheKey $state.Aggregate -TenantId tenant-b).Value | Should -Be 'preserved'
            }

            It 'revokes both denied views on 403 without clearing another tenant' {
                $state.FailAt = 1
                $state.Status = 403
                $null = & $writer @params -ErrorAction SilentlyContinue
                foreach ($key in $state.Aggregate, $state.Endpoint) {
                    Get-XdrCache -CacheKey $key -TenantId tenant-a | Should -BeNullOrEmpty
                    (Get-XdrCache -CacheKey $key -TenantId tenant-b).Value | Should -Be 'preserved'
                }
                $state.Reads | Should -Be 5
            }

            It 'retains valid entries after a definite rejection' {
                $state.FailAt = 1
                $null = & $writer @params -ErrorAction SilentlyContinue -ErrorVariable problems
                $problems[-1].Exception.Message | Should -BeLike '*rejected*'
                $null = Get-XdrEndpointConfigurationPreviewFeature
                $null = Get-XdrConfigurationPreviewFeatures
                $state.Reads | Should -Be 5
                $state.Writes | Should -Be 1
            }

            It 'retains retry guidance and clears rotated authentication on timeout under <preference>' -ForEach @(
                @{ preference = 'Stop' }
                @{ preference = 'SilentlyContinue' }
            ) {
                $script:headers['X-XSRF-TOKEN'] = 'initial'
                $state.Renew = $true
                $state.Timeout = $true
                $state.Rotate = $true
                if ($setting -eq 'EnableMde') { $params.EnableMda = $true }
                $failure = $null
                try {
                    $null = & $writer @params -ErrorAction $preference -ErrorVariable problems
                    $failure = $problems[-1]
                } catch { $failure = $_ }
                $failure.FullyQualifiedErrorId | Should -BeLike 'XdrPortalWriteOutcomeUnconfirmed*'
                $failure.Exception.Message | Should -BeLike '*Verify*original tenant*before retrying*'
                $script:session | Should -BeNullOrEmpty
                $state.Writes | Should -Be 1
                $state.Reads | Should -Be 5
            }

            It 'preserves the unconfirmed error and never retries or performs readback' {
                $state.Timeout = $true
                $null = & $writer @params -ErrorAction SilentlyContinue -ErrorVariable problems
                $failure = $problems[-1]
                $failure.FullyQualifiedErrorId | Should -BeLike 'XdrPortalWriteOutcomeUnconfirmed*'
                $state.Writes | Should -Be 1
                $state.Reads | Should -Be 5
                foreach ($key in $state.Aggregate, $state.Endpoint) {
                    Get-XdrCache -CacheKey $key -TenantId tenant-a | Should -BeNullOrEmpty
                    (Get-XdrCache -CacheKey $key -TenantId tenant-b).Value | Should -Be 'preserved'
                }
            }

            It 'evicts only the original tenant and stops if routing changes during the write' {
                $state.Switch = $true
                if ($setting -eq 'EnableMde') { $params.EnableMda = $true }
                { & $writer @params -ErrorAction SilentlyContinue } | Should -Throw '*connection changed*'
                $state.Writes | Should -Be 1
                $state.Reads | Should -Be 5
                foreach ($key in $state.Aggregate, $state.Endpoint) {
                    Get-XdrCache -CacheKey $key -TenantId tenant-a | Should -BeNullOrEmpty
                    (Get-XdrCache -CacheKey $key -TenantId tenant-b).Value | Should -Be 'preserved'
                }
            }
        }
    }
}
