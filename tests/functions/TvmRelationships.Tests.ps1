. (Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1')

Describe 'TVM relationships' -Tag 'Functions', 'VulnerabilityManagement' {
    BeforeEach {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.OfflineConnection.ps1')
        InModuleScope XDRInternals {
            $script:XdrCacheStore = @{}
            $script:session = $null
            $script:headers = @{}
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
        Mock Get-XdrPortalBaseUrl { 'https://security.microsoft.us' } -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest { throw 'Unexpected request' } -ModuleName XDRInternals
        $script:cve = 'CVE-2026-56117'
        $script:machineA = 'a' * 40
        $script:machineB = 'b' * 40
    }

    AfterEach { $connectionHttp.Unexpected | Should -BeFalse }

    Context 'Get-XdrVulnerabilityManagementAffectedDevice' {
        It 'paginates affected devices, sets api-version on cloned headers, and handles ArrayList' {
            Mock Invoke-XdrPortalRequest {
                $Headers['probe'] = '1'
                if ($Headers['api-version'] -cne '1.0') { throw 'Missing api-version header' }
                if ($Uri.Query -ceq '?pageIndex=1&pageSize=2&$orderby=name%20asc%2CdnsName%20asc') {
                    return [pscustomobject]@{
                        numOfResults        = 3
                        resourceGlobalIndex = 0
                        pageIndex           = 1
                        results             = [Collections.ArrayList]@(
                            [pscustomobject]@{ id = $machineA; name = 'host-a'; tags = @('prod', 'srv') },
                            [pscustomobject]@{ id = $machineB; name = 'host-b'; tags = @() }
                        )
                    }
                }
                if ($Uri.Query -ceq '?pageIndex=2&pageSize=2&$orderby=name%20asc%2CdnsName%20asc') {
                    return [pscustomobject]@{
                        numOfResults        = 3
                        resourceGlobalIndex = 2
                        pageIndex           = 2
                        results             = [Collections.ArrayList]@(
                            [pscustomobject]@{ id = 'c' * 40; name = 'host-c'; affectedSoftwareIds = @('sw-1') }
                        )
                    }
                }
                throw "Unexpected URI: $($Uri.AbsoluteUri)"
            } -ModuleName XDRInternals -ParameterFilter {
                $Uri.AbsolutePath -ceq "/apiproxy/mtp/tvm/analytics/vulnerabilities/$cve/assets" -and
                $Method -eq 'Get' -and $WebSession -and $ContentType -eq 'application/json'
            }

            $rows = @(Get-XdrVulnerabilityManagementAffectedDevice -CveId $cve.ToLowerInvariant() -PageSize 2)
            $rows.Count | Should -Be 3
            $rows[0].tags.Count | Should -Be 2
            $rows[2].name | Should -Be 'host-c'

            # Second call hits cache (also case-insensitive on CVE)
            $cachedRows = @(Get-XdrVulnerabilityManagementAffectedDevice -CveId $cve -PageSize 2)
            $cachedRows.Count | Should -Be 3

            # Top slices cached complete results without another API call
            $topRows = @(Get-XdrVulnerabilityManagementAffectedDevice -CveId $cve -Top 1)
            $topRows.Count | Should -Be 1
            $topRows[0].name | Should -Be 'host-a'

            # Force clears cache and re-queries both pages
            $refreshed = @(Get-XdrVulnerabilityManagementAffectedDevice -CveId $cve -PageSize 2 -Force)
            $refreshed.Count | Should -Be 3

            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 4 -Exactly
            InModuleScope XDRInternals {
                $script:headers.ContainsKey('probe') | Should -BeFalse
                $script:headers.ContainsKey('api-version') | Should -BeFalse
            }
        }

        It 'binds pipeline input by value, Id, Name, and both Id and Name together' {
            Mock Invoke-XdrPortalRequest {
                [pscustomobject]@{
                    numOfResults = 1
                    results      = @([pscustomobject]@{ id = $machineA; name = 'host-a' })
                    meta         = $null
                }
            } -ModuleName XDRInternals

            $fromVuln = [pscustomobject]@{ id = 'CVE-2026-10001'; name = 'CVE-2026-99999' }
            $fromName = [pscustomobject]@{ name = 'CVE-2026-10002' }
            $fromId = [pscustomobject]@{ id = 'CVE-2026-10003' }

            $rows = @($fromVuln, $fromName, $fromId, 'CVE-2026-10004' | Get-XdrVulnerabilityManagementAffectedDevice)
            $rows.Count | Should -Be 4

            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
                $Uri.AbsolutePath -ceq '/apiproxy/mtp/tvm/analytics/vulnerabilities/CVE-2026-10001/assets'
            }
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
                $Uri.AbsolutePath -ceq '/apiproxy/mtp/tvm/analytics/vulnerabilities/CVE-2026-10002/assets'
            }
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
                $Uri.AbsolutePath -ceq '/apiproxy/mtp/tvm/analytics/vulnerabilities/CVE-2026-10003/assets'
            }
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
                $Uri.AbsolutePath -ceq '/apiproxy/mtp/tvm/analytics/vulnerabilities/CVE-2026-10004/assets'
            }
        }

        It 'isolates cached empty results by tenant and refreshes expired cache entries' {
            Mock Invoke-XdrPortalRequest {
                [pscustomobject]@{
                    numOfResults        = 0
                    resourceGlobalIndex = 0
                    pageIndex           = 1
                    results             = @()
                }
            } -ModuleName XDRInternals

            @(Get-XdrVulnerabilityManagementAffectedDevice -CveId $cve).Count | Should -Be 0
            @(Get-XdrVulnerabilityManagementAffectedDevice -CveId $cve).Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly

            Invoke-XdrOfflineSetup -DataMock Invoke-XdrPortalRequest {
                $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-b
            }
            @(Get-XdrVulnerabilityManagementAffectedDevice -CveId $cve).Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 2 -Exactly

            InModuleScope XDRInternals -Parameters @{ key = "tenant-b_XdrVulnerabilityManagementAffectedDevice_$cve" } {
                (Get-XdrCache -CacheKey $key -ExactTenant).NotValidAfter = (Get-Date).AddMinutes(-5)
            }
            @(Get-XdrVulnerabilityManagementAffectedDevice -CveId $cve).Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 3 -Exactly
        }

        It 'does not cache incomplete -Top results' {
            Mock Set-XdrCache {} -ModuleName XDRInternals
            Mock Invoke-XdrPortalRequest {
                [pscustomobject]@{
                    numOfResults = 5
                    results      = @(
                        [pscustomobject]@{ id = $machineA },
                        [pscustomobject]@{ id = $machineB }
                    )
                    meta         = $null
                }
            } -ModuleName XDRInternals

            $rows = @(Get-XdrVulnerabilityManagementAffectedDevice -CveId $cve -Top 2 -PageSize 2)
            $rows.Count | Should -Be 2
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter {
                $CacheKey -like 'XdrVulnerabilityManagementAffectedDevice_*'
            }
        }

        It 'rejects invalid CVE identifiers before making any request' {
            { Get-XdrVulnerabilityManagementAffectedDevice -CveId '../etc/passwd' } | Should -Throw
            { Get-XdrVulnerabilityManagementAffectedDevice -CveId 'CVE-2026-12' } | Should -Throw
            { Get-XdrVulnerabilityManagementAffectedDevice -CveId 'NOT-A-CVE' } | Should -Throw
            { Get-XdrVulnerabilityManagementAffectedDevice -CveId $cve -PageSize 0 } | Should -Throw
            { Get-XdrVulnerabilityManagementAffectedDevice -CveId $cve -Top 0 } | Should -Throw
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 0 -Exactly
        }

        It 'warns and skips cache when affected device pages contain duplicate IDs' {
            Mock Set-XdrCache {} -ModuleName XDRInternals
            Mock Invoke-XdrPortalRequest {
                [pscustomobject]@{
                    numOfResults = 2
                    results      = @(
                        [pscustomobject]@{ id = $machineA; name = 'host-a' },
                        [pscustomobject]@{ id = $machineA; name = 'host-a' }
                    )
                }
            } -ModuleName XDRInternals

            $rows = @(Get-XdrVulnerabilityManagementAffectedDevice -CveId $cve -WarningVariable warnings -WarningAction SilentlyContinue)
            $rows.Count | Should -Be 2
            ($warnings -join ' ') | Should -Match '1 duplicate.*1 unique.*Skipping cache'
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter {
                $CacheKey -like 'XdrVulnerabilityManagementAffectedDevice_*'
            }
        }

        It 'discards responses and skips caching when the connection changes mid-request' {
            Mock Set-XdrCache {} -ModuleName XDRInternals
            Mock Invoke-XdrPortalRequest {
                InModuleScope XDRInternals { $script:session = $null }
                [pscustomobject]@{ numOfResults = 1; results = @([pscustomobject]@{ id = $machineA }) }
            } -ModuleName XDRInternals

            { Get-XdrVulnerabilityManagementAffectedDevice -CveId $cve } | Should -Throw '*connection changed*'
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter {
                $CacheKey -like 'XdrVulnerabilityManagementAffectedDevice_*'
            }
        }
    }

    Context 'Get-XdrVulnerabilityManagementDeviceExposure' {
        It 'auto-paginates device vulnerabilities, clones headers, caches, and supports ArrayList' {
            Mock Invoke-XdrPortalRequest {
                $Headers['probe'] = '1'
                if ($Headers['api-version'] -cne '1.0') { throw 'Missing api-version header' }
                if ($Uri.Query -ceq '?pageIndex=1&pageSize=2&$orderby=id%20asc') {
                    return [pscustomobject]@{
                        numOfResults = 3
                        results      = [Collections.ArrayList]@(
                            [pscustomobject]@{ id = 'CVE-2026-10001'; severity = 'Critical'; productIds = @('p1', 'p2') },
                            [pscustomobject]@{ id = 'CVE-2026-10002'; severity = 'High'; productIds = @('p3') }
                        )
                        meta         = $null
                    }
                }
                if ($Uri.Query -ceq '?pageIndex=2&pageSize=2&$orderby=id%20asc') {
                    return [pscustomobject]@{
                        numOfResults = 3
                        results      = [Collections.ArrayList]@(
                            [pscustomobject]@{ id = 'CVE-2026-10003'; severity = 'Medium'; productIds = @() }
                        )
                        meta         = $null
                    }
                }
                throw "Unexpected URI: $($Uri.AbsoluteUri)"
            } -ModuleName XDRInternals -ParameterFilter {
                $Uri.AbsolutePath -ceq "/apiproxy/mtp/tvm/analytics/assets/$machineA/vulnerabilities" -and
                $Method -eq 'Get' -and $WebSession -and $ContentType -eq 'application/json'
            }

            $rows = @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA.ToUpperInvariant() -PageSize 2)
            $rows.Count | Should -Be 3
            $rows[0].productIds.Count | Should -Be 2
            $rows[2].id | Should -Be 'CVE-2026-10003'

            # Cache hit + -Top slicing
            @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -PageSize 2).Count | Should -Be 3
            $topRows = @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -Top 2)
            $topRows.Count | Should -Be 2
            $topRows[1].id | Should -Be 'CVE-2026-10002'

            # Force bypasses cache
            @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -PageSize 2 -Force).Count | Should -Be 3

            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 4 -Exactly
            InModuleScope XDRInternals {
                $script:headers.ContainsKey('probe') | Should -BeFalse
                $script:headers.ContainsKey('api-version') | Should -BeFalse
            }
        }

        It 'fetches a single page with encoded filter and orderby and caches per query' {
            Mock Invoke-XdrPortalRequest {
                [pscustomobject]@{
                    numOfResults = 50
                    results      = [Collections.ArrayList]@(
                        [pscustomobject]@{ id = 'CVE-2026-20001'; cvssV3 = 9.8 }
                    )
                    meta         = $null
                }
            } -ModuleName XDRInternals -ParameterFilter {
                $Uri.AbsolutePath -ceq "/apiproxy/mtp/tvm/analytics/assets/$machineA/vulnerabilities" -and
                $Uri.Query -ceq '?pageIndex=2&pageSize=10&$filter=severity%20eq%20%27Critical%27&$orderby=cvssV3%20desc' -and
                $Headers['api-version'] -ceq '1.0'
            }

            $rows = @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -PageIndex 2 -PageSize 10 -Filter "severity eq 'Critical'" -OrderBy 'cvssV3 desc')
            $rows.Count | Should -Be 1
            $rows[0].id | Should -Be 'CVE-2026-20001'

            # Cache hit for identical page + query
            @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -PageIndex 2 -PageSize 10 -Filter "severity eq 'Critical'" -OrderBy 'cvssV3 desc').Count | Should -Be 1
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly

            # Force clears single-page cache
            @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -PageIndex 2 -PageSize 10 -Filter "severity eq 'Critical'" -OrderBy 'cvssV3 desc' -Force).Count | Should -Be 1
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 2 -Exactly
        }

        It 'binds <_> from pipeline objects and deduplicates cached requests' -ForEach 'DeviceId', 'MachineId', 'SenseMachineId', 'AssetId', 'Id' {
            Mock Invoke-XdrPortalRequest {
                [pscustomobject]@{
                    numOfResults = 1
                    results      = @([pscustomobject]@{ id = 'CVE-2026-30001' })
                    meta         = $null
                }
            } -ModuleName XDRInternals -ParameterFilter {
                $Uri.AbsolutePath -ceq "/apiproxy/mtp/tvm/analytics/assets/$machineA/vulnerabilities"
            }

            $device = [pscustomobject]@{ $_ = $machineA }
            $rows = @($device, $device | Get-XdrVulnerabilityManagementDeviceExposure)
            $rows.Count | Should -Be 2
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly
        }

        It 'isolates empty device exposure cache by tenant and refreshes expired entries' {
            Mock Invoke-XdrPortalRequest {
                [pscustomobject]@{ numOfResults = 0; results = @(); meta = $null }
            } -ModuleName XDRInternals

            @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA).Count | Should -Be 0
            @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA).Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly

            Invoke-XdrOfflineSetup -DataMock Invoke-XdrPortalRequest {
                $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-b
            }
            @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA).Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 2 -Exactly

            $sha256 = [System.Security.Cryptography.SHA256]::Create()
            try {
                $defaultKey = [BitConverter]::ToString($sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes('&' + '$orderby=id%20asc'))).Replace('-', '')
            } finally {
                $sha256.Dispose()
            }
            InModuleScope XDRInternals -Parameters @{ key = "tenant-b_XdrVulnerabilityManagementDeviceExposure_${machineA}_${defaultKey}" } {
                (Get-XdrCache -CacheKey $key -ExactTenant).NotValidAfter = (Get-Date).AddMinutes(-5)
            }
            @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA).Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 3 -Exactly
        }

        It 'warns and skips cache when device exposure pagination returns duplicate CVE IDs' {
            Mock Set-XdrCache {} -ModuleName XDRInternals
            Mock Invoke-XdrPortalRequest {
                [pscustomobject]@{
                    numOfResults = 2
                    results      = @(
                        [pscustomobject]@{ id = 'CVE-2026-50001' },
                        [pscustomobject]@{ id = 'CVE-2026-50001' }
                    )
                    meta         = $null
                }
            } -ModuleName XDRInternals

            $rows = @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -OrderBy 'cvssV3 desc' -WarningVariable warnings -WarningAction SilentlyContinue)
            $rows.Count | Should -Be 2
            ($warnings -join ' ') | Should -Match '1 duplicate.*1 unique.*Skipping cache'
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter {
                $CacheKey -like 'XdrVulnerabilityManagementDeviceExposure_*'
            }
        }

        It 'normalizes singleton PSCustomObject and IDictionary results in -PageIndex mode' {
            Mock Invoke-XdrPortalRequest {
                [pscustomobject]@{
                    numOfResults = 1
                    results      = [pscustomobject]@{ id = 'CVE-2026-60001'; cvssV3 = 8.1 }
                    meta         = $null
                }
            } -ModuleName XDRInternals

            $rows = @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -PageIndex 1 -PageSize 10)
            $rows.Count | Should -Be 1
            $rows[0].id | Should -Be 'CVE-2026-60001'
            @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -PageIndex 1 -PageSize 10).Count | Should -Be 1
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly

            Mock Invoke-XdrPortalRequest {
                [pscustomobject]@{
                    numOfResults = 1
                    results      = @{ id = 'CVE-2026-60002' }
                    meta         = $null
                }
            } -ModuleName XDRInternals

            $dictRows = @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineB -PageIndex 1 -PageSize 10)
            $dictRows.Count | Should -Be 1
            $dictRows[0].id | Should -Be 'CVE-2026-60002'
        }

        It 'allows omitted numOfResults when single-page results are empty' {
            Mock Invoke-XdrPortalRequest {
                [pscustomobject]@{ results = @() }
            } -ModuleName XDRInternals

            @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -PageIndex 1 -PageSize 10).Count | Should -Be 0
            @(Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -PageIndex 1 -PageSize 10).Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly
        }

        It 'rejects malformed single-page responses without caching' {
            Mock Set-XdrCache {} -ModuleName XDRInternals
            Mock Invoke-XdrPortalRequest {
                [pscustomobject]@{ numOfResults = 2; results = 'not-a-list'; meta = $null }
            } -ModuleName XDRInternals

            { Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -PageIndex 1 -PageSize 10 } | Should -Throw '*results collection*'
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter {
                $CacheKey -like 'XdrVulnerabilityManagementDeviceExposure_*'
            }
        }

        It 'rejects invalid device IDs and paging arguments before any request' {
            { Get-XdrVulnerabilityManagementDeviceExposure -DeviceId '../bad' } | Should -Throw
            { Get-XdrVulnerabilityManagementDeviceExposure -DeviceId '1234' } | Should -Throw
            { Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -PageIndex 0 } | Should -Throw
            { Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -PageSize 0 } | Should -Throw
            { Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -Top 0 } | Should -Throw
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 0 -Exactly
        }

        It 'discards single-page and paginated responses if the connection changes mid-request' {
            Mock Set-XdrCache {} -ModuleName XDRInternals
            Mock Invoke-XdrPortalRequest {
                InModuleScope XDRInternals { $script:session = $null }
                [pscustomobject]@{ numOfResults = 1; results = @([pscustomobject]@{ id = 'CVE-2026-40001' }); meta = $null }
            } -ModuleName XDRInternals

            { Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA -PageIndex 1 } | Should -Throw '*connection changed*'
            Invoke-XdrOfflineSetup -DataMock Invoke-XdrPortalRequest {
                $null = Set-XdrConnectionSettings -SccAuth fixture -Xsrf xsrf -TenantId tenant-a
            }
            { Get-XdrVulnerabilityManagementDeviceExposure -DeviceId $machineA } | Should -Throw '*connection changed*'
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly -ParameterFilter {
                $CacheKey -like 'XdrVulnerabilityManagementDeviceExposure_*'
            }
        }
    }
}
