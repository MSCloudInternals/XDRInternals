Describe 'Incident enrichment' {
    BeforeEach {
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ Accept = 'application/json' }
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrPortalBaseUrl { 'https://security.microsoft.us' } -ModuleName XDRInternals
        Mock Get-XdrCache {} -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-XdrPortalRequest { [pscustomobject]@{ Content = '[]' } } -ModuleName XDRInternals
    }

    Context '<Command>' -ForEach @(
        @{ Command = 'Get-XdrIncidentEvidence' }
        @{ Command = 'Get-XdrIncidentAuditHistory' }
    ) {
        It 'rejects nonpositive IDs and page selectors before dispatch' {
            { & $Command -IncidentId 0 } | Should -Throw
            { & $Command -IncidentId 2 -PageSize -1 } | Should -Throw
            { & $Command -IncidentId 2 -PageIndex 0 } | Should -Throw
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 0
        }

        It 'handles empty arrays and both forms of pipeline input' {
            @(42, ([pscustomobject]@{ IncidentId = 43 }) | & $Command) | Should -HaveCount 0
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                $Uri.AbsoluteUri -match '(/|id=)42(&|$)'
            }
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                $Uri.AbsoluteUri -match '(/|id=)43(&|$)'
            }
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 2 -Exactly -ParameterFilter {
                $Value -is [array] -and $Value.Length -eq 0
            }
        }

        It 'uses the sovereign portal, session and a separate headers dictionary for each page' {
            Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
                if ($Headers.ContainsKey('Touched')) { throw 'reused headers' }
                $Headers.Touched = 1
                $index = if ($Method -eq 'Post') {
                    ($Body | ConvertFrom-Json).pageIndex
                } elseif ($Uri.Query -match 'pageIndex=(\d+)') { [int]$Matches[1] }
                switch ($index) {
                    1 { [pscustomobject]@{ Content = (ConvertTo-Json -InputObject @(1..30 | ForEach-Object { @{ n = $_ } })) } }
                    2 { [pscustomobject]@{ Content = '[{"n":31}]' } }
                    default { throw 'unexpected page' }
                }
            }
            $rows = @(& $Command -IncidentId 42)
            ($rows.n -join ',') | Should -Be (1..31 -join ',')
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
                $Uri.Host -eq 'security.microsoft.us' -and $RawResponse -and $Headers.Accept -eq 'application/json' -and
                $null -ne $WebSession
            }
            InModuleScope XDRInternals { $script:headers.ContainsKey('Touched') | Should -BeFalse }
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                $Value.Length -eq 31 -and $TTLMinutes -eq 10
            }
        }

        It 'returns a cached result unless forced' {
            Mock Get-XdrCache -ModuleName XDRInternals {
                @{ Value = @([pscustomobject]@{ n = 7 }); NotValidAfter = (Get-Date).AddMinutes(1) }
            }
            (& $Command -IncidentId 42).n | Should -Be 7
            @(& $Command -IncidentId 42 -Force) | Should -HaveCount 0
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        }

        It 'rejects malformed JSON, envelopes, invalid rows and oversized pages' {
            Mock Invoke-XdrPortalRequest -ModuleName XDRInternals { [pscustomobject]@{ Content = $script:payloadText } }
            # A null mock payload would also throw for every invalid case.
            $script:payloadText = '[{"n":7}]'
            (& $Command -IncidentId 42 -PageSize 1).n | Should -Be 7
            foreach ($payload in @('broken', 'null', '{"items":[]}', '[null]', '[1]', '[{}]', '[{"n":1},{"n":2}]')) {
                $script:payloadText = $payload
                { & $Command -IncidentId 42 -PageSize 1 } | Should -Throw
            }
        }

        It 'returns and caches a complete one-row first page as an array' {
            Mock Invoke-XdrPortalRequest -ModuleName XDRInternals { [pscustomobject]@{ Content = '[{"n":7}]' } }
            $rows = @(& $Command -IncidentId 42)
            $rows | Should -HaveCount 1
            $rows[0].n | Should -Be 7
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
                $Value -is [array] -and $Value.Length -eq 1 -and $Value[0].n -eq 7
            }
        }

        It 'stops after 1000 distinct full pages without caching partial results' {
            Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
                $index = if ($Method -eq 'Post') {
                    ($Body | ConvertFrom-Json).pageIndex
                } elseif ($Uri.Query -match 'pageIndex=(\d+)') { [int]$Matches[1] }
                if ($index -gt 1000) { throw 'Unexpected request beyond page 1000' }
                $row = '{"n":' + $index + '}'
                [pscustomobject]@{ Content = '[' + ((@($row) * 30) -join ',') + ']' }
            }
            { & $Command -IncidentId 42 } | Should -Throw '*1000-page limit*'
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1000
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
        }

        It 'stops on a repeated full page without caching it' {
            Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
                [pscustomobject]@{ Content = (ConvertTo-Json -InputObject (@(@{ n = 1 }) * 30)) }
            }
            { & $Command -IncidentId 42 } | Should -Throw '*repeated*'
            Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
        }

        It 'propagates failures without caching partial results' {
            Mock Invoke-XdrPortalRequest -ModuleName XDRInternals { throw 'page failed' }
            Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
                [pscustomobject]@{ Content = (ConvertTo-Json -InputObject (@(@{ n = 1 }) * 30)) }
            } -ParameterFilter { $Uri.Query -match 'pageIndex=1' -or $Body -match '"pageIndex":1' }
            { & $Command -IncidentId 42 } | Should -Throw '*page failed*'
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
        }
    }

    It 'posts the selected evidence page and bypasses both cache operations' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals { [pscustomobject]@{ Content = '[{"EntityData":{}}]' } }
        @(Get-XdrIncidentEvidence -IncidentId 5 -PageIndex 2 -PageSize 1) | Should -HaveCount 1
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $request = $Body | ConvertFrom-Json
            $Method -eq 'Post' -and $ContentType -eq 'application/json' -and
            $Uri.AbsolutePath -ceq '/apiproxy/mtp/useServiceBaseUrl/ine/evidenceapiservice/evidence/incident/5' -and
            $request.pageIndex -eq 2 -and $request.pageSize -eq 1
        }
        Should -Invoke Get-XdrCache -ModuleName XDRInternals -Times 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }

    It 'requests grouped counts once with an empty object and disallows page selectors' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals {
            [pscustomobject]@{ Content = '[{"Count":3,"Type":"File"},{"Count":1,"Type":"Url"}]' }
        }
        $rows = @(Get-XdrIncidentEvidence -IncidentId 42 -CountOnly)
        $rows | Should -HaveCount 2
        $rows[0].Count | Should -Be 3
        { Get-XdrIncidentEvidence -IncidentId 42 -CountOnly -PageSize 1 } | Should -Throw
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Method -eq 'Post' -and $Uri.AbsolutePath.EndsWith('/incident/42/count') -and $Body -eq '{}'
        }
    }

    It 'returns no rows and caches an empty CountOnly array' {
        @(Get-XdrIncidentEvidence -IncidentId 42 -CountOnly) | Should -HaveCount 0
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri.AbsolutePath.EndsWith('/incident/42/count') -and $Body -eq '{}'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Value -is [array] -and $Value.Length -eq 0
        }
    }

    It 'keeps counts, evidence and filtered audit reads separate' {
        $script:keys = [System.Collections.Generic.List[string]]::new()
        Mock Set-XdrCache -ModuleName XDRInternals { $script:keys.Add($CacheKey) }
        Get-XdrIncidentEvidence -IncidentId 42
        Get-XdrIncidentEvidence -IncidentId 42 -CountOnly
        Get-XdrIncidentAuditHistory -IncidentId 42
        Get-XdrIncidentAuditHistory -IncidentId 42 -AuditType 0
        @($script:keys | Sort-Object -Unique) | Should -HaveCount 4
    }

    It 'rejects missing counts even when PowerShell supplies an implicit Count' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals { [pscustomobject]@{ Content = '[{"Type":"File"}]' } }
        { Get-XdrIncidentEvidence -IncidentId 42 -CountOnly } | Should -Throw
    }

    It 'rejects invalid counts' {
        Mock Invoke-XdrPortalRequest -ModuleName XDRInternals { [pscustomobject]@{ Content = '[{"Type":"File","Count":-1}]' } }
        { Get-XdrIncidentEvidence -IncidentId 42 -CountOnly } | Should -Throw
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }

    It 'encodes repeated content filters and accepts audit type zero' {
        Get-XdrIncidentAuditHistory -IncidentId 42 -AuditType 0 -ContentTypes 'a b','x&y' -IncidentSourceAudits 'a+b' -PageSize 5
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Method -eq 'Get' -and $Uri.PathAndQuery -ceq (
                '/apiproxy/mtp/auditHistory/AuditHistory?entityType=IncidentEntity&id=42&auditType=0' +
                '&contentTypes[]=a%20b&contentTypes[]=x%26y&incidentSourceAudits=a%2Bb&pageIndex=1&pageSize=5')
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0
    }
}
