Describe 'Preview feature settings' -Tag Functions {
    InModuleScope XDRInternals {
        BeforeEach {
            . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
            $probe = @{ Calls = 0 }
            $probe.Saved = @($script:session, $script:headers, $script:XdrCacheStore, $script:XdrCacheRevocations)
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a' }
            $script:XdrCacheStore = @{}
            $script:XdrCacheRevocations = @{}
            Mock Update-XdrConnectionSettings {}
            Mock Invoke-XdrPortalRequest {
                $probe.Calls++
                if ($probe.SwitchAt -eq $probe.Calls) { $script:headers = $script:headers.Clone() }
                if ($probe.FailAt -eq $probe.Calls) { throw 'preview unavailable' }
                switch ($Uri.PathAndQuery) {
                    '/apiproxy/mtp/settings/GetPreviewExperienceSetting?context=MtpContext' { @{ IsOptIn = $true } }
                    '/apiproxy/mtp/settings/GetPreviewExperienceSetting?context=MdatpContext' { @{ IsOptIn = $false } }
                    '/apiproxy/mcas/cas/api/v1/preview_features/get/' { @{ previewFeaturesEnabled = $true } }
                    '/apiproxy/mdc/management/optin' { @{} }
                    default { throw 'Unexpected preview request' }
                }
            }
        }

        AfterEach {
            $script:session, $script:headers, $script:XdrCacheStore, $script:XdrCacheRevocations = $probe.Saved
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
            $probe.Calls | Should -Be 4
            $entry = Get-XdrCache -CacheKey GetXdrConfigurationPreviewFeatures
            ($entry.NotValidAfter - $entry.CachedAt).TotalMinutes | Should -Be 30
            Clear-XdrCache -CacheKey GetXdrConfigurationPreviewFeatures
            $null = Get-XdrConfigurationPreviewFeatures
            $probe.Calls | Should -Be 8
        }

        It 'publishes no partial result and evicts stale data when a forced read fails' {
            $null = Get-XdrConfigurationPreviewFeatures
            $probe.FailAt = 7
            { Get-XdrConfigurationPreviewFeatures -Force } | Should -Throw '*preview unavailable*'
            $null = Get-XdrConfigurationPreviewFeatures
            $probe.Calls | Should -Be 11
        }

        It 'stops between services when the connection changes' {
            $probe.SwitchAt = 2
            { Get-XdrConfigurationPreviewFeatures } | Should -Throw '*connection changed*'
            $probe.Calls | Should -Be 2
            Get-XdrCache -CacheKey GetXdrConfigurationPreviewFeatures | Should -BeNullOrEmpty
        }
    }
}
