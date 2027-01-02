Describe 'Preview feature settings' -Tag Functions {
    InModuleScope XDRInternals {
        BeforeEach {
            . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
            $probe = @{ Reads = 0; Writes = @(); Mde = $false }
            $probe.Saved = @($script:session, $script:headers, $script:XdrCacheStore, $script:XdrCacheRevocations)
            $probe.Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:session = $probe.Session
            $script:headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a' }
            $script:XdrCacheStore = @{}
            $script:XdrCacheRevocations = @{}
            Mock Update-XdrConnectionSettings {}
            Mock Invoke-XdrPortalRequest {
                if ($Method -eq 'Post') {
                    switch ($Uri.PathAndQuery) {
                        '/apiproxy/mtp/settings/SavePreviewExperienceSetting?context=MdatpContext' {
                            $probe.Writes += 'MDE'
                            $probe.Mde = ($Body | ConvertFrom-Json).IsOptIn
                            if ($probe.Mde -isnot [bool]) { throw 'Expected a boolean IsOptIn' }
                        }
                        '/apiproxy/mcas/cas/api/v1/preview_features/update/' {
                            $probe.Writes += 'MDA'
                            $rejection = [InvalidOperationException]::new('MDA rejected')
                            $rejection.Data['XdrHttpStatusCode'] = 400
                            throw $rejection
                        }
                        default { throw 'Unexpected preview write' }
                    }
                    return
                }
                if ($Method -ne 'Get') { throw 'Unexpected preview method' }
                $probe.Reads++
                if ($probe.SwitchAt -eq $probe.Reads) { $script:headers = $script:headers.Clone() }
                if ($probe.DenyAt -eq $probe.Reads) {
                    if ($probe.Renew) { $script:headers['X-XSRF-TOKEN'] = 'renewed' }
                    $denial = [InvalidOperationException]::new('denied')
                    $denial.Data['XdrHttpStatusCode'] = 403
                    throw $denial
                }
                if ($probe.FailAt -eq $probe.Reads) { throw 'preview unavailable' }
                switch ($Uri.PathAndQuery) {
                    '/apiproxy/mtp/settings/GetPreviewExperienceSetting?context=MtpContext' { @{ IsOptIn = $true } }
                    '/apiproxy/mtp/settings/GetPreviewExperienceSetting?context=MdatpContext' {
                        [pscustomobject]@{ IsOptIn = $probe.Mde; details = @{ flags = @('original') } }
                    }
                    '/apiproxy/mcas/cas/api/v1/preview_features/get/' { @{ previewFeaturesEnabled = $true } }
                    '/apiproxy/mdc/management/optin' { @{} }
                    default { throw 'Unexpected preview request' }
                }
            }
        }

        AfterEach {
            $script:session, $script:headers, $script:XdrCacheStore, $script:XdrCacheRevocations = $probe.Saved
            $probe.Session.Dispose()
            $connectionHttp.Unexpected | Should -BeFalse
        }

        It 'returns one ordered result and isolates edits on fresh and cached reads' {
            $rows = @(Get-XdrConfigurationPreviewFeatures)
            $rows.Count | Should -Be 1
            $rows[0] | Should -BeOfType ([System.Collections.Specialized.OrderedDictionary])
            ($rows[0].Keys -join ',') | Should -Be 'XDR+MDI,MDE,MDA,MDC'
            ($rows[0].Values -join ',') | Should -Be 'Enabled,Disabled,Enabled,Unknown'
            $rows[0].MDE = 'edited'
            $warm = Get-XdrConfigurationPreviewFeatures
            $warm.MDE | Should -Be 'Disabled'
            $warm.MDA = 'edited'
            (Get-XdrConfigurationPreviewFeatures).MDA | Should -Be 'Enabled'
            $probe.Reads | Should -Be 4
            $entry = Get-XdrCache -CacheKey GetXdrConfigurationPreviewFeatures
            ($entry.NotValidAfter - $entry.CachedAt).TotalMinutes | Should -Be 30
            Clear-XdrCache -CacheKey GetXdrConfigurationPreviewFeatures
            $null = Get-XdrConfigurationPreviewFeatures
            $probe.Reads | Should -Be 8
        }

        It 'publishes no partial result and evicts stale data when a forced read fails' {
            $null = Get-XdrConfigurationPreviewFeatures
            $probe.FailAt = 7
            { Get-XdrConfigurationPreviewFeatures -Force } | Should -Throw '*preview unavailable*'
            $null = Get-XdrConfigurationPreviewFeatures
            $probe.Reads | Should -Be 11
        }

        It 'stops between services when the connection changes' {
            $probe.SwitchAt = 2
            { Get-XdrConfigurationPreviewFeatures } | Should -Throw '*connection changed*'
            $probe.Reads | Should -Be 2
            Get-XdrCache -CacheKey GetXdrConfigurationPreviewFeatures | Should -BeNullOrEmpty
        }

        It 'isolates fresh raw data and honors its independent 30 minute lifetime' {
            $raw = Get-XdrEndpointConfigurationPreviewFeature
            $raw.details.flags[0] = 'edited'
            (Get-XdrEndpointConfigurationPreviewFeature).details.flags[0] | Should -Be 'original'
            $entry = Get-XdrCache -CacheKey GetXdrEndpointConfigurationPreviewFeature
            ($entry.NotValidAfter - $entry.CachedAt).TotalMinutes | Should -Be 30
            $probe.Reads | Should -Be 1
        }

        It 'keeps the distinction between explicit null and no output' {
            Mock Invoke-XdrPortalRequest { return $null }
            @(Get-XdrEndpointConfigurationPreviewFeature).Count | Should -Be 1
            Mock Invoke-XdrPortalRequest { return }
            @(Get-XdrEndpointConfigurationPreviewFeature).Count | Should -Be 0
        }

        Context 'Warm Configuration and Endpoint views' {
            BeforeEach {
                (Get-XdrConfigurationPreviewFeatures).MDE | Should -Be 'Disabled'
                (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should-BeFalse
                $probe.Reads | Should -Be 5
            }

            It 'revokes both views on a <view> MDE denial during XSRF renewal' -ForEach @(
                @{ view = 'raw'; denyAt = 6 }
                @{ view = 'summary'; denyAt = 7 }
            ) {
                $script:headers['X-XSRF-TOKEN'] = 'initial'
                $probe.Renew = $true
                $probe.DenyAt = $denyAt
                if ($view -eq 'raw') {
                    { Get-XdrEndpointConfigurationPreviewFeature -Force -ErrorAction Stop } | Should -Throw '*denied*'
                } else {
                    { Get-XdrConfigurationPreviewFeatures -Force } | Should -Throw '*denied*'
                }
                Get-XdrCache -CacheKey GetXdrConfigurationPreviewFeatures | Should -BeNullOrEmpty
                Get-XdrCache -CacheKey GetXdrEndpointConfigurationPreviewFeature | Should -BeNullOrEmpty
            }

            It 'revokes both views when the raw MDE read is denied' {
                $probe.DenyAt = 6
                @(Get-XdrEndpointConfigurationPreviewFeature -Force -ErrorAction SilentlyContinue -ErrorVariable problems).Count | Should -Be 0
                $problems[-1].FullyQualifiedErrorId | Should -Be 'Microsoft.PowerShell.Commands.WriteErrorException,Get-XdrEndpointConfigurationPreviewFeature'
                $problems[-1].Exception.Message | Should -BeLike '*Failed to retrieve Preview Features configuration*denied*'
                $null = Get-XdrConfigurationPreviewFeatures
                $null = Get-XdrEndpointConfigurationPreviewFeature
                $probe.Reads | Should -Be 11
            }

            It 'revokes the raw view only on MDE denial at summary request <step>' -ForEach @(
                @{ step = 1; expected = 6 }
                @{ step = 2; expected = 8 }
                @{ step = 3; expected = 8 }
                @{ step = 4; expected = 9 }
            ) {
                $probe.DenyAt = 5 + $step
                { Get-XdrConfigurationPreviewFeatures -Force } | Should -Throw '*denied*'
                (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should-BeFalse
                $probe.Reads | Should -Be $expected
            }

            It 'refreshes the raw Endpoint view after a Configuration update' {
                $summary = Set-XdrConfigurationPreviewFeatures -EnableMde $true -Confirm:$false -ErrorAction Stop
                $probe.Writes | Should -Be @('MDE')
                $summary.MDE | Should -Be 'Enabled'
                (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should-BeTrue
                $probe.Reads | Should -Be 10
                (Get-XdrEndpointConfigurationPreviewFeature -Force).IsOptIn | Should-BeTrue
            }

            It 'refreshes both views after an Endpoint update' {
                Set-XdrEndpointAdvancedFeatures -PreviewFeatures $true -Confirm:$false -ErrorAction Stop
                $probe.Writes | Should -Be @('MDE')
                (Get-XdrConfigurationPreviewFeatures).MDE | Should -Be 'Enabled'
                (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should-BeTrue
                $probe.Reads | Should -Be 10
                (Get-XdrConfigurationPreviewFeatures -Force).MDE | Should -Be 'Enabled'
                (Get-XdrEndpointConfigurationPreviewFeature -Force).IsOptIn | Should-BeTrue
            }

            It 'preserves an earlier MDE success when a later MDA failure stops the update' {
                { Set-XdrConfigurationPreviewFeatures -EnableMde $true -EnableMda $true -Confirm:$false -ErrorAction Stop } |
                    Should -Throw '*MDA rejected*'
                $probe.Writes | Should -Be @('MDE', 'MDA')
                (Get-XdrConfigurationPreviewFeatures).MDE | Should -Be 'Enabled'
                (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should-BeTrue
                $probe.Reads | Should -Be 10
                (Get-XdrConfigurationPreviewFeatures -Force).MDE | Should -Be 'Enabled'
            }

            It 'keeps both entries warm after Endpoint WhatIf without writing' {
                Set-XdrEndpointAdvancedFeatures -PreviewFeatures $true -WhatIf
                $probe.Writes | Should -BeNullOrEmpty
                (Get-XdrConfigurationPreviewFeatures).MDE | Should -Be 'Disabled'
                (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should-BeFalse
                $probe.Reads | Should -Be 5
            }

            It 'keeps the summary warm after Configuration WhatIf without writing' {
                Set-XdrConfigurationPreviewFeatures -EnableMde $true -WhatIf
                $probe.Writes | Should -BeNullOrEmpty
                $probe.Reads | Should -Be 5
                (Get-XdrConfigurationPreviewFeatures).MDE | Should -Be 'Disabled'
                $probe.Reads | Should -Be 5
                (Get-XdrEndpointConfigurationPreviewFeature).IsOptIn | Should-BeFalse
                $probe.Reads | Should -Be 5
            }

            It 'isolates nested edits from the next cached Endpoint read' {
                $raw = Get-XdrEndpointConfigurationPreviewFeature
                $raw.details.flags[0] = 'edited'
                (Get-XdrEndpointConfigurationPreviewFeature).details.flags[0] | Should -Be 'original'
                $probe.Reads | Should -Be 5
                (Get-XdrEndpointConfigurationPreviewFeature -Force).details.flags[0] | Should -Be 'original'
            }

            It 'returns a fresh ordered summary without writing when no setting is supplied' {
                $probe.Mde = $true
                $summary = Set-XdrConfigurationPreviewFeatures -ErrorAction Stop
                $probe.Writes | Should -BeNullOrEmpty
                ($summary.Keys -join ',') | Should -Be 'XDR+MDI,MDE,MDA,MDC'
                $summary.MDE | Should -Be 'Enabled'
                $probe.Reads | Should -Be 9
            }
        }
    }
}
