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
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a' }
            $script:XdrCacheStore = @{}
            $script:XdrCacheRevocations = @{}
            $state.Aggregate = 'GetXdrConfigurationPreviewFeatures'
            $state.Endpoint = 'GetXdrEndpointConfigurationPreviewFeature'
            Mock Update-XdrConnectionSettings {}
            Mock Invoke-XdrPortalRequest {
                if ($Method -eq 'Get') {
                    $state.Reads++
                    if ($state.DenyRead -eq $state.Reads) {
                        $denial = [InvalidOperationException]::new('denied')
                        $denial.Data['XdrHttpStatusCode'] = 403
                        throw $denial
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
                if ($state.Rotate) {
                    $WebSession.Cookies.Add($Uri, [Net.Cookie]::new('sccauth', 'rotated', '/'))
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
                $state.Payload = $Body | ConvertFrom-Json
                if ($state.Path -like '*MdatpContext') { $state.Mde = $state.Payload.IsOptIn }
            }
            $null = Get-XdrConfigurationPreviewFeatures
            $null = Get-XdrEndpointConfigurationPreviewFeature
        }

        AfterEach {
            $script:session, $script:headers, $script:XdrCacheStore, $script:XdrCacheRevocations,
                $script:XdrConnection, $script:XdrRetainedBrowserProfilePath = $state.Saved
            $connectionHttp.Unexpected | Should -BeFalse
        }

        It 'keeps both warm entries through WhatIf' {
            Set-XdrConfigurationPreviewFeatures -EnableMde $true -WhatIf
            Set-XdrEndpointAdvancedFeatures -PreviewFeatures $true -WhatIf
            $null = Get-XdrConfigurationPreviewFeatures
            $null = Get-XdrEndpointConfigurationPreviewFeature
            $state.Reads | Should -Be 5
            $state.Writes | Should -Be 0
        }

        It 'refreshes the endpoint view after a configuration update' {
            $row = Set-XdrConfigurationPreviewFeatures -EnableMde $true -Confirm:$false -ErrorAction Stop
            $row.MDE | Should -Be 'Enabled'
            (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should -BeTrue
            $state.Reads | Should -Be 10
            $state.Writes | Should -Be 1
        }

        It 'refreshes both views after an endpoint update' {
            Set-XdrEndpointAdvancedFeatures -PreviewFeatures $true -Confirm:$false -ErrorAction Stop
            (Get-XdrConfigurationPreviewFeatures).MDE | Should -Be 'Enabled'
            (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should -BeTrue
            $state.Reads | Should -Be 10
            $state.Writes | Should -Be 1
        }

        It 'invalidates the first success before a later failure stops the command' {
            $state.FailAt = 2
            { Set-XdrConfigurationPreviewFeatures -EnableMde $true -EnableMda $true -Confirm:$false -ErrorAction Stop } |
                Should -Throw '*rejected*'
            (Get-XdrConfigurationPreviewFeatures).MDE | Should -Be 'Enabled'
            (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should -BeTrue
            $state.Writes | Should -Be 2
        }

        It 'isolates nested edits in the raw endpoint result' {
            $item = Get-XdrEndpointConfigurationPreviewFeature
            $item.details.flags[0] = 'edited'
            (Get-XdrEndpointConfigurationPreviewFeature).details.flags[0] | Should -Be 'original'
            $state.Reads | Should -Be 5
        }
        It 'keeps the no-argument configuration query as a fresh ordered summary' {
            $row = Set-XdrConfigurationPreviewFeatures
            ($row.Keys -join ',') | Should -Be 'XDR+MDI,MDE,MDA,MDC'
            $state.Reads | Should -Be 9
            $state.Writes | Should -Be 0
        }

        It 'does not evict the raw MDE view for <parameter>' -ForEach @(
            @{ parameter = 'EnableMda'; field = 'previewFeaturesEnabled'; path = '/apiproxy/mcas/cas/api/v1/preview_features/update/' }
            @{ parameter = 'EnableXdrAndMdi'; field = 'IsOptIn'; path = '/apiproxy/mtp/settings/SavePreviewExperienceSetting?context=MtpContext' }
        ) {
            $params = @{ $parameter = $false }
            $null = Set-XdrConfigurationPreviewFeatures @params -Confirm:$false
            $state.Path | Should -BeExactly $path
            $state.Payload.$field | Should -BeOfType ([bool])
            $state.Payload.$field | Should -BeFalse
            $null = Get-XdrEndpointConfigurationPreviewFeature
            $state.Reads | Should -Be 9
        }

        It 'takes explicit false from the pipeline and sends the MDE boolean only once' {
            [pscustomobject]@{ PreviewFeatures = $false } | Set-XdrEndpointAdvancedFeatures -Confirm:$false -ErrorAction Stop
            $state.Path | Should -BeExactly '/apiproxy/mtp/settings/SavePreviewExperienceSetting?context=MdatpContext'
            $state.Payload.IsOptIn | Should -BeOfType ([bool])
            $state.Payload.IsOptIn | Should -BeFalse
            $state.Writes | Should -Be 1
        }

        It 'refreshes the preview row in the advanced display and its alias' {
            Mock Get-XdrEndpointConfigurationAdvancedFeatures { [pscustomobject]@{ LicenseEnabled = $false } }
            Mock Get-XdrEndpointConfigurationLiveResponse { @{} }
            Mock Get-XdrEndpointConfigurationPurviewSharing { @{} }
            Mock Get-XdrEndpointConfigurationAuthenticatedTelemetry { @{} }
            (Get-XdrEndpointAdvancedFeatures | Where-Object Name -eq PreviewFeatures).Value | Should -BeFalse
            $null = Set-XdrConfigurationPreviewFeatures -EnableMde $true -Confirm:$false
            (Get-XdrEndpointOptionalFeatures | Where-Object Name -eq PreviewFeatures).Value | Should -BeTrue
            $state.Reads | Should -Be 10
        }

        It 'continues after a definite rejection but never emits a partial success summary' {
            $state.FailAt = 1
            $rows = @(Set-XdrConfigurationPreviewFeatures -EnableXdrAndMdi $true -EnableMde $true -Confirm:$false -ErrorAction SilentlyContinue)
            $rows.Count | Should -Be 0
            $state.Reads | Should -Be 5
            $state.Writes | Should -Be 2
            (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should -BeTrue
        }

        It 'stops the remaining writes on cookie rotation' {
            $state.Rotate = $true
            { Set-XdrConfigurationPreviewFeatures -EnableMde $true -EnableMda $true -Confirm:$false -ErrorAction SilentlyContinue } |
                Should -Throw '*authentication changed*'
            $script:session | Should -BeNullOrEmpty
            $state.Writes | Should -Be 1
            $state.Reads | Should -Be 5
        }

        It 'rejects conflicting selectors before renewal or dispatch' {
            Set-XdrCache -CacheKey XdrTenantId -Value tenant-b -TTLMinutes 30
            { Set-XdrConfigurationPreviewFeatures -EnableMde $true -Confirm:$false } | Should -Throw '*conflicts*'
            Should -Invoke Update-XdrConnectionSettings -Exactly -Times 2
            $state.Writes | Should -Be 0
        }

        It 'revokes the raw alias only for an MDE denial on summary GET <step>' -ForEach @(
            @{ step = 1; expected = 6 }
            @{ step = 2; expected = 8 }
            @{ step = 3; expected = 8 }
        ) {
            $state.DenyRead = 5 + $step
            { Get-XdrConfigurationPreviewFeatures -Force } | Should -Throw '*denied*'
            (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should -BeFalse
            $state.Reads | Should -Be $expected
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
            $state.Payload.MagellanOptOut | Should -BeFalse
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

            It 'stops before dispatch if renewal changes routing' {
                Mock Update-XdrConnectionSettings { $script:headers['tenant-id'] = 'tenant-b' }
                { & $writer @params -ErrorAction SilentlyContinue } | Should -Throw
                $state.Writes | Should -Be 0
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
