Describe 'Cloud Apps grouped command surface' {
    BeforeEach {
        InModuleScope XDRInternals { $script:XdrCacheStore = @{} }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Invoke-XdrCloudAppsRequest { [pscustomobject]@{ ok = $true; path = $Path; body = $Body } } -ModuleName XDRInternals
        Mock Get-XdrCloudAppsDiscoveryStream {
            [pscustomobject]@{
                _id         = 'stream-1'
                displayName = 'Test stream'
            }
        } -ModuleName XDRInternals
    }

    It 'does not expose the misspelled Agressive timeline parameter alias' {
        $command = Get-Command Get-XdrCloudAppsActivityTimeline

        $command.Parameters.ContainsKey('Aggressive') | Should -BeTrue
        $command.Parameters.ContainsKey('Agressive') | Should -BeFalse
        $command.Parameters.ContainsKey('ExportFormat') | Should -BeTrue
    }

    It 'keeps only live-validated app type choices public' {
        $typeParameter = (Get-Command Get-XdrCloudAppsApp).Parameters['Type']
        $validValues = $typeParameter.Attributes |
            Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] } |
            Select-Object -ExpandProperty ValidValues

        $validValues | Should -Contain 'Discovered'
        $validValues | Should -Contain 'OAuth'
        $validValues | Should -Not -Contain 'AiAgent'
        $validValues | Should -Not -Contain 'ConnectedService'
    }

    It 'routes app catalog metadata through the grouped app command' {
        Get-XdrCloudAppsApp -Type Catalog -Metadata

        Should -Invoke Invoke-XdrCloudAppsRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Path -eq '/mcas/cas/api/v1/discovery/app_catalog/metadata/' -and
            $TypeName -eq 'XdrCloudAppsAppCatalogMetadata'
        }
    }

    It 'routes discovered app queries through discovery stream context' {
        Get-XdrCloudAppsApp -Type Discovered -StreamName 'Test*' -Limit 25

        Should -Invoke Get-XdrCloudAppsDiscoveryStream -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $StreamName -eq 'Test*'
        }
        Should -Invoke Invoke-XdrCloudAppsRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Path -eq '/mcas/cas/api/v1/discovery/discovered_apps/' -and
            $Method -eq 'Post' -and
            $Body.streamId -eq 'stream-1' -and
            $Body.limit -eq 25
        }
    }

    It 'keeps the legacy general settings wrapper routed through grouped configuration' {
        Mock Get-XdrCloudAppsConfiguration {
            $result = [pscustomobject]@{
                environmentName = 'Commercial'
                orgDisplayName  = 'Contoso'
            }
            $result.PSObject.TypeNames.Insert(0, 'XdrCloudAppsConfigurationSettings')
            $result
        } -ModuleName XDRInternals

        $result = Get-XdrCloudAppsGeneralSetting -Force

        $result.environmentName | Should -Be 'Commercial'
        $result.orgDisplayName | Should -Be 'Contoso'
        $result.PSObject.TypeNames | Should -Not -Contain 'XdrCloudAppsConfigurationSettings'
        Should -Invoke Get-XdrCloudAppsConfiguration -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Type -eq 'Settings' -and
            $Force
        }
    }

    It 'returns discovery streams from the dedicated parameter set' {
        $result = Get-XdrCloudAppsDiscovery -ListStreams

        $result._id | Should -Be 'stream-1'
        Should -Invoke Get-XdrCloudAppsDiscoveryStream -ModuleName XDRInternals -Times 1 -Exactly
    }

    It 'keeps the default discovery parameter set working for category queries' {
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            [pscustomobject]@{
                data = @([pscustomobject]@{ categoryName = 'Storage' })
            }
        } -ModuleName XDRInternals

        $result = Get-XdrCloudAppsDiscovery -Type Category

        $result[0].categoryName | Should -Be 'Storage'
        $result[0].PSObject.TypeNames[0] | Should -Be 'XdrCloudAppsDiscoveryCategory'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Uri -eq 'https://security.microsoft.com/apiproxy/mcas/cas/api/v1/discovery/categories/' -and
            $Method -eq 'Get'
        }
    }

    It 'still requires EntityType for default discovery entity queries' {
        { Get-XdrCloudAppsDiscovery -Type Entity } |
            Should -Throw -ExpectedMessage "*The -EntityType parameter is required when -Type is 'Entity'*"
    }

    It 'routes Cloud Discovery user deanonymization through the grouped discovery command' {
        Get-XdrCloudAppsDiscovery -DeanonymizeUser -Usernames 'User_aaaaaabbbbb=' -Justification 'Incident response' | Out-Null

        Should -Invoke Invoke-XdrCloudAppsRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Path -eq '/mcas/cas/api/v1/discovery/deanonymize_entity_names/' -and
            $Method -eq 'Post' -and
            $Body.justification -eq 'Incident response' -and
            $Body.entityType -eq 1 -and
            $Body.usernames.Count -eq 1 -and
            $Body.usernames[0] -eq 'User_aaaaaabbbbb='
        }
    }

    It 'aggregates piped usernames for grouped Cloud Discovery deanonymization' {
        'User_aaaaaabbbbb=', 'User_zzzzzzzzXXXXXXX=' | Get-XdrCloudAppsDiscovery -DeanonymizeUser -Justification 'Incident response' | Out-Null

        Should -Invoke Invoke-XdrCloudAppsRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Path -eq '/mcas/cas/api/v1/discovery/deanonymize_entity_names/' -and
            $Body.usernames.Count -eq 2 -and
            $Body.usernames[0] -eq 'User_aaaaaabbbbb=' -and
            $Body.usernames[1] -eq 'User_zzzzzzzzXXXXXXX='
        }
    }

    It 'routes governance summary through App Governance status APIs' {
        Mock Invoke-XdrCloudAppsRequest {
            switch -Wildcard ($Path) {
                '*istenantonboarded' { $true }
                '*istenantinsightsready' { $true }
                '*tenantmetrics' { [pscustomobject]@{ numberOfApps = 10; numberOfHighPrivilegedApps = 2; numberOfOverPermissionedApps = 1; numberOfUnusedApps = 3; numberOfRiskyApps = 4 } }
            }
        } -ModuleName XDRInternals

        $result = Get-XdrCloudAppsGovernance

        $result.TotalApps | Should -Be 10
        $result.HighPrivilegeApps | Should -Be 2
        $result.IsOnboarded | Should -BeTrue
    }

    It 'reports File policy metadata as unsupported by the live Cloud Apps API' {
        { Get-XdrCloudAppsPolicy -Type File -Metadata } |
            Should -Throw -ExpectedMessage '*File policy metadata is not exposed by the live Cloud Apps API*'
    }

    It 'adds the File policy type filter without mutating caller filters' {
        $filters = @{ enabled = @{ eq = @($true) } }
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod { [pscustomobject]@{ data = @([pscustomobject]@{ name = 'File policy' }) } } -ModuleName XDRInternals

        Get-XdrCloudAppsPolicy -Type File -Filters $filters | Out-Null

        $filters.ContainsKey('type') | Should -BeFalse
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            ($Body | ConvertFrom-Json).filters.type.eq[0] -eq 'FILE'
        }
    }

    It 'applies typed policy names when the API returns a single policy object' {
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            [pscustomobject]@{
                data = [pscustomobject]@{ name = 'Shadow IT policy' }
            }
        } -ModuleName XDRInternals

        $result = Get-XdrCloudAppsPolicy -Type ShadowIT -Force

        $result.name | Should -Be 'Shadow IT policy'
        $result.PSObject.TypeNames[0] | Should -Be 'XdrCloudAppsPolicyShadowIT'
    }

    It 'skips null entries when typing policy arrays returned by the API' {
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            [pscustomobject]@{
                data = @(
                    $null,
                    [pscustomobject]@{ name = 'Shadow IT policy' }
                )
            }
        } -ModuleName XDRInternals

        $result = @(Get-XdrCloudAppsPolicy -Type ShadowIT -Force)

        $result | Should -HaveCount 1
        $result[0].name | Should -Be 'Shadow IT policy'
        $result[0].PSObject.TypeNames[0] | Should -Be 'XdrCloudAppsPolicyShadowIT'
    }

    It 'skips null entries when returning cached typed policy arrays' {
        Mock Invoke-XdrPortalRequest {
            [pscustomobject]@{ data = @($null, [pscustomobject]@{ name = 'Shadow IT policy' }) }
        } -ModuleName XDRInternals
        $null = Get-XdrCloudAppsPolicy -Type ShadowIT -Force
        $result = @(Get-XdrCloudAppsPolicy -Type ShadowIT)
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1

        $result | Should -HaveCount 1
        $result[0].name | Should -Be 'Shadow IT policy'
        $result[0].PSObject.TypeNames[0] | Should -Be 'XdrCloudAppsPolicyShadowIT'
    }

    It 'uses the same inclusive lower and exclusive upper milliseconds for count and list' {
        $from = [datetime]::UtcNow.Date.AddDays(-2).AddTicks(1)
        $startMs = [datetimeoffset]::new($from).ToUnixTimeMilliseconds()
        Get-XdrCloudAppsActivityTimeline -CountOnly -FromDate $from -ToDate $from.AddHours(1).AddTicks(-1)
        Should -Invoke Invoke-XdrCloudAppsRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Body.filters.date.gte -eq ($startMs + 1) -and $Body.filters.date.lte -eq ($startMs + 3599999)
        }
    }

    It 'splits mixed recent and archived count-only timeline requests' {
        $from = [datetime]::UtcNow.AddDays(-35)
        $to = [datetime]::UtcNow.AddDays(-1)

        Get-XdrCloudAppsActivityTimeline -CountOnly -FromDate $from -ToDate $to

        Should -Invoke Invoke-XdrCloudAppsRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Path -eq '/mcas/cas/api/v1/archived_activities/count/'
        }
        Should -Invoke Invoke-XdrCloudAppsRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Path -eq '/mcas/cas/api/v1/activities/count/'
        }
    }

    It 'rejects caller-supplied date filters for bounded requests' {
        $from = [datetime]::UtcNow.AddHours(-2)
        $to = [datetime]::UtcNow.AddHours(-1)

        {
            Get-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $to -Filters @{ date = @{ gte = 1 } }
        } | Should -Throw -ExpectedMessage '*Filters cannot contain date for a bounded request*'
    }

    It 'rejects created filters when bounded requests include archived activity' {
        $from = [datetime]::UtcNow.AddDays(-31)
        $to = [datetime]::UtcNow.AddDays(-30).AddHours(-1)

        {
            Get-XdrCloudAppsActivityTimeline -FromDate $from -ToDate $to -Filters @{ created = @{ gte = 1 } }
        } | Should -Throw -ExpectedMessage '*archived API does not support that filter*'
    }

    It 'decides whether to retry <FailureClass> with ReplayLoss=<ReplayLoss> independently of the diagnostic' -ForEach @(
        @{ FailureClass = 'UnpageableBoundary'; ReplayLoss = $true; Diagnostic = 'Replay omitted activities.'; Expected = $true }
        @{ FailureClass = 'UnpageableBoundary'; ReplayLoss = $false; Diagnostic = 'Chunk 0 lost previously observed activities during pagination replay.'; Expected = $false }
        @{ FailureClass = 'OwnershipCollision'; ReplayLoss = $true; Diagnostic = 'Chunk 0 encountered a part ownership collision.'; Expected = $false }
    ) {
        $result = [pscustomobject]@{ FailureClass = $FailureClass; ReplayLoss = $ReplayLoss; Error = $Diagnostic }
        $retry = InModuleScope XDRInternals -Parameters @{ Result = $result } {
            Test-XdrCloudAppsTimelineReplayLoss -Result $Result
        }
        $retry | Should -Be $Expected
    }

    It 'does not collapse distinct payloads that reuse an activity identifier' {
        InModuleScope XDRInternals {
            $first = [Text.Json.JsonDocument]::Parse('{"_id":"shared","detail":"first"}')
            $second = [Text.Json.JsonDocument]::Parse('{"_id":"shared","detail":"second"}')
            try {
                $firstKey = Get-XdrTimelineCanonicalJsonHash -Element $first.RootElement
                $firstKey | Should -Not -Be (Get-XdrTimelineCanonicalJsonHash -Element $second.RootElement)
            }
            finally { $first.Dispose(); $second.Dispose() }
        }
    }

    It 'routes discovered app note updates through the write cmdlet' {
        Set-XdrCloudAppsDiscoveredApp -AppId '12345' -Note 'Approved' -Confirm:$false | Out-Null

        Should -Invoke Invoke-XdrCloudAppsRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Path -eq '/mcas/cas/api/v1/discovery/discovery_app/update_app_note/' -and
            $Method -eq 'Post' -and
            $Body.pk -eq '12345' -and
            $Body.note -eq 'Approved'
        }
    }

    It 'honors WhatIf for discovered app note updates' {
        Set-XdrCloudAppsDiscoveredApp -AppId '12345' -Note 'Approved' -WhatIf

        Should -Invoke Invoke-XdrCloudAppsRequest -ModuleName XDRInternals -Times 0 -Exactly
    }
}

Describe 'Invoke-XdrCloudAppsRequest' {
    BeforeEach {
        InModuleScope XDRInternals {
            $script:XdrCacheStore = @{}
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a' }
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Invoke-RestMethod { [pscustomobject]@{ data = @([pscustomobject]@{ name = 'Item1' }) } } -ModuleName XDRInternals
    }

    It 'unwraps data arrays and applies the requested type name' {
        InModuleScope XDRInternals {
            $result = Invoke-XdrCloudAppsRequest -Path '/mcas/test' -TypeName 'XdrCloudAppsTest'

            $result.name | Should -Be 'Item1'
            $result.PSObject.TypeNames[0] | Should -Be 'XdrCloudAppsTest'
        }
    }

    It 'skips null items without duplicating an existing Cloud Apps type name' {
        Mock Invoke-RestMethod {
            $typedItem = [pscustomobject]@{ name = 'Item1' }
            $typedItem.PSObject.TypeNames.Insert(0, 'XdrCloudAppsTest')

            [pscustomobject]@{
                data = @(
                    $null,
                    $typedItem,
                    [pscustomobject]@{ name = 'Item2' }
                )
            }
        } -ModuleName XDRInternals

        InModuleScope XDRInternals {
            $result = @(Invoke-XdrCloudAppsRequest -Path '/mcas/test' -TypeName 'XdrCloudAppsTest')

            $result | Should -HaveCount 2
            $result[0].name | Should -Be 'Item1'
            ($result[0].PSObject.TypeNames | Where-Object { $_ -eq 'XdrCloudAppsTest' }).Count | Should -Be 1
            $result[1].name | Should -Be 'Item2'
            ($result[1].PSObject.TypeNames | Where-Object { $_ -eq 'XdrCloudAppsTest' }).Count | Should -Be 1
        }
    }

    It 'isolates discovery stream records and raw envelopes on fresh and cached reads' {
        Mock Invoke-RestMethod {
            '{"streams":[{"displayName":"first","detail":{"tag":"original"}},{"displayName":"second"}],"marker":"envelope"}'
        } -ModuleName XDRInternals

        foreach ($pass in 1,2) {
            $rows = @(Get-XdrCloudAppsConfiguration -Type DiscoveryStream)
            $rows.displayName | Should -BeExactly @('first', 'second')
            $rows[0].PSObject.TypeNames[0] | Should -BeExactly 'XdrCloudAppsConfigurationDiscoveryStream'
            $rows[0].detail.tag | Should -BeExactly 'original'
            $rows[0].detail.tag = 'modified'

            $envelope = Get-XdrCloudAppsConfiguration -Type DiscoveryStream -Raw
            $envelope.marker | Should -BeExactly 'envelope'
            $envelope.streams[0].detail.tag | Should -BeExactly 'original'
            $envelope.streams[0].detail.tag = 'modified'
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
                $Method -eq 'Get' -and $Uri -like '*/apiproxy/mcas/cas/api/discovery/streams/'
            }
        }
    }

    It 'binds <verb> requests to the current connection without caching writes' -ForEach @(
        @{ verb = 'Put' }
        @{ verb = 'Delete' }
    ) {
        InModuleScope XDRInternals -Parameters @{ verb = $verb } {
            param($verb)
            foreach ($pass in 1,2) {
                $null = Invoke-XdrCloudAppsRequest -Path '/mcas/test' -Method $verb -Body @{ value = 1 } -Raw
            }
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
            $Method -eq $verb -and $Headers['x-tid'] -eq 'tenant-a' -and $Body -eq '{"value":1}'
        }
    }

    It 'binds the uncached activity score request and retains its raw envelope' {
        InModuleScope XDRInternals {
            $date = [datetime]'2026-01-01'
            $result = Get-XdrCloudAppsActivityThreatScore -RecordIds 'one','two' -StartDate $date -EndDate $date.AddDays(1)
            $result.data[0].name | Should -Be Item1
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $query = $Body | ConvertFrom-Json
            $Method -eq 'Post' -and $Uri -like '*/activities/get_activities_threat_scores/' -and
            ($query.recordIds -join ',') -eq 'one,two' -and ($query.endDate - $query.startDate) -eq 86400000
        }
    }

    It 'emits compact Cloud Apps request errors without portal HTML' {
        Mock Invoke-RestMethod {
            $exception = [System.Exception]::new('Response status code does not indicate success: 404 (Not Found).')
            $errorRecord = [System.Management.Automation.ErrorRecord]::new($exception, 'NotFound', [System.Management.Automation.ErrorCategory]::InvalidOperation, $null)
            $errorRecord.ErrorDetails = [System.Management.Automation.ErrorDetails]::new('var __ADALLOM_CONSTS = {};404Page not found')
            throw $errorRecord
        } -ModuleName XDRInternals

        InModuleScope XDRInternals {
            { Invoke-XdrCloudAppsRequest -Path '/mcas/missing' } |
                Should -Throw -ExpectedMessage '*Cloud Apps request failed: Get https://security.microsoft.com/apiproxy/mcas/missing returned request failure. The service returned an HTML portal error page.*'
        }
    }
}


Describe 'Cloud Apps bounded activity HTTP streaming' {
    BeforeAll {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.TimelineTestHelpers.ps1')
    }

    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
        }
        $script:activityFixture = @{
            Mode = 'valid'
            Calls = 0
        }
        $script:cloudAppsServer = Open-XdrTimelineLoopbackServer -State $script:activityFixture -Handler {
            param($Request, $State)

            $State.Calls++
            if ($State.Mode -in @('401', '403')) {
                if ($State.Calls -eq 1) { return @{ StatusCode = 429; Headers = @{ 'Retry-After' = '25' } } }
                return @{ StatusCode = [int]$State.Mode }
            }
            if ($State.Mode -in @('transient replay', 'persistent replay', 'unpageable density')) {
                if ($Request.Path -like '*/count/') {
                    $State.Generation = [int]$State.Generation + 1
                    $State.Page = 0
                    return @{ Body = '{"total":250,"moreThanTotal":false}' }
                }
                $bounds = (ConvertFrom-Json -InputObject $Request.Body).filters.date
                $State.Page++
                if ($State.Page -eq 1 -or $State.Mode -eq 'unpageable density') {
                    $step = if ($State.Mode -eq 'unpageable density') { 0 } else { 1 }
                    $State.Boundary = [long]$bounds.lte - 249L
                    $events = @(for ($i = 0; $i -lt 250; $i++) {
                        @{ _id = "fixture-$i"; timestamp = [long]$bounds.lte - ($i * $step); created = 1 }
                    })
                    return @{ Body = (ConvertTo-Json -InputObject @{ data = $events; hasNext = $true } -Compress) }
                }
                $created = if ($State.Generation -eq 1 -or $State.Mode -eq 'persistent replay') { 2 } else { 1 }
                return @{ Body = (ConvertTo-Json -InputObject @{
                    data = @(@{ _id = 'fixture-249'; timestamp = $State.Boundary; created = $created }); hasNext = $false
                } -Compress) }
            }
            if (($State.Mode -eq 'inject partial' -and $Request.Path -like '*/count/') -or
                ($State.Mode -eq 'inject final' -and $Request.Path -notlike '*/count/')) {
                $manifestPath = "$($State.Destination).manifest.json"
                $manifest = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($manifestPath))
                $State.ForeignPath = Join-Path "$($State.Destination).parts" $manifest.Chunks[0].FileName
                if ($State.Mode -eq 'inject partial') { $State.ForeignPath += '.partial' }
                [IO.File]::WriteAllText($State.ForeignPath, 'unrelated content')
            }
            if ($Request.Path -like '*/count/') {
                if ($State.Mode -eq 'duplicate count') { return @{ Body = '{"total":1,"total":2,"moreThanTotal":false}' } }
                return @{ Body = '{"total":1,"moreThanTotal":false}' }
            }
            if ($State.Mode -eq 'portal page') { return @{ Body = '<!doctype html><html>portal</html>'; ContentType = 'text/html' } }
            if ($State.Mode -eq 'portal script') { return @{ Body = 'var __ADALLOM_CONSTS = {};' } }
            if ($State.Mode -eq 'duplicate list') { return @{ Body = '{"data":[],"hasNext":false,"hasNext":false}' } }
            $requestBody = ConvertFrom-Json -InputObject $Request.Body
            $timestamp = $requestBody.filters.date.lte
            if ($State.Mode -eq 'null row') { return @{ Body = '{"hasNext":false,"data":[null]}' } }
            if ($State.Mode -eq 'large integer' -or
                ($State.Mode -eq 'partial duplicate' -and $timestamp -lt $State.Newest)) {
                return @{ Body = ('{"hasNext":false,"data":[{"timestamp":' + $timestamp + ',"value":' + ('9' * 400) + '}]}') }
            }
            if ($State.Mode -in @('duplicate property', 'partial duplicate')) {
                return @{ Body = ('{"hasNext":false,"data":[{"timestamp":' + $timestamp + ',"foo":1,"foo":2}]}') }
            }

            $nested = ('{"deep":' * 25) + '"retained"' + ('}' * 25)
            return @{ Body = ('{"hasNext":false,"data":[{"_id":"fixture","timestamp":' + $timestamp + ',"level":"low","Level":"High","payload":' + $nested + '}]}') }
        }
        Mock New-XdrTimelineHttpClient {
            New-XdrTestLoopbackHttpClient -TargetBaseUrl $script:cloudAppsServer.BaseUrl
        } -ModuleName XDRInternals
        $to = [datetime]::UtcNow.AddMinutes(-5)
        $script:activityWindow = @{ FromDate = $to.AddHours(-2); ToDate = $to }
    }

    AfterEach {
        Close-XdrTimelineLoopbackServer $script:cloudAppsServer
        $script:cloudAppsServer = $null
    }

    It 'resolves relative output and temp paths and writes private case-preserving NDJSON' {
        Push-Location -LiteralPath $TestDrive
        try {
            $result = Get-XdrCloudAppsActivityTimeline @activityWindow -ChunkHours 1 -OutputPath './parts' -KeepTempFiles -ExportPath './activity.ndjson' -ExportFormat Ndjson
            $result.TotalEvents | Should -Be 2
            $result.ExportPath | Should -Be (Join-Path $TestDrive 'activity.ndjson')
            $lines = [IO.File]::ReadAllLines($result.ExportPath)
            $lines | Should -HaveCount 2
            $first = ConvertFrom-Json -InputObject $lines[0] -AsHashtable
            $last = ConvertFrom-Json -InputObject $lines[1] -AsHashtable
            $first['level'] | Should -Be 'low'
            $first['Level'] | Should -Be 'High'
            $deep = $first.payload
            for ($i = 0; $i -lt 25; $i++) { $deep = $deep.deep }
            $deep | Should -Be 'retained'
            $first.timestamp | Should -BeGreaterThan $last.timestamp
            $files = @(Get-ChildItem -LiteralPath (Join-Path $TestDrive 'parts') -Recurse -File)
            $files | Should -HaveCount 2
            if (-not $IsWindows) {
                foreach ($file in $files) { (& stat -c '%a' $file.FullName) | Should -Be '600' }
            }
        }
        finally { Pop-Location }
    }

    It 'streams a JSON array and returns its enriched objects with Compress set to <_>' -ForEach @($true, $false) {
        $destination = Join-Path $TestDrive "enriched-$_.json"
        Mock Get-XdrCloudAppsActivityThreatScore {
            @{ data = @(@{ recordId = 'fixture'; score = 42 }) }
        } -ModuleName XDRInternals

        $events = @(Get-XdrCloudAppsActivityTimeline @activityWindow -ChunkHours 1 -TempPath $TestDrive -ExportPath $destination -PassThru -IncludeThreatScores -Compress:$_)
        $events | Should -HaveCount 2
        $events[0].ThreatScore.score | Should -Be 42
        $events[0].PSObject.TypeNames[0] | Should -Be 'XdrCloudAppsActivity'
        $json = [IO.File]::ReadAllText($destination)
        $persisted = ConvertFrom-Json -InputObject $json -AsHashtable -Depth 100 -NoEnumerate
        $persisted | Should -HaveCount 2
        $persisted[0]['level'] | Should -Be 'low'
        $persisted[0]['Level'] | Should -Be 'High'
        $persisted[0].ThreatScore.score | Should -Be 42
        $json.Contains("`n") | Should -Be (-not $_)
        $deep = $persisted[0].payload
        for ($i = 0; $i -lt 25; $i++) { $deep = $deep.deep }
        $deep | Should -Be 'retained'
    }

    It 'holds a chunk until all rows pass <Failure> verification' -ForEach @(
        @{ Failure = 'parse'; Message = '*Conversion from JSON failed*' }
        @{ Failure = 'digest'; Message = '*failed SHA-256 integrity verification*' }
        @{ Failure = 'count'; Message = '*event count mismatch*' }
    ) {
        Mock New-XdrCloudAppsActivityTimelineExportWorker {
            return {
                param($chunk, $sharedParameters, $statusMap)
                $null = $statusMap # This fixture only writes the chunk, without progress updates.
                $filePath = Join-Path $sharedParameters.PartsPath $chunk.FileName
                $line = '{"chunk":' + $chunk.Index + "}`n"
                [IO.File]::WriteAllText($filePath, $line)
                $hash = (Get-FileHash -LiteralPath $filePath).Hash
                $eventCount = 1
                if ($chunk.Index -eq 0) {
                    switch ($sharedParameters.Filters.fixtureFailure) {
                        'parse' { [IO.File]::AppendAllText($filePath, "{broken}`n") }
                        'digest' { [IO.File]::WriteAllText($filePath, $line.Replace('0', '9')) }
                        'count' { $eventCount = 2 }
                    }
                }
                [pscustomobject]@{ Success = $true; ChunkIndex = $chunk.Index; FilePath = $filePath; FileSha256 = $hash; EventCount = $eventCount }
            }
        } -ModuleName XDRInternals

        $request = $activityWindow + @{ ChunkHours = 1; TempPath = $TestDrive; Filters = @{ fixtureFailure = $Failure } }
        $emitted = [Collections.Generic.List[object]]::new()
        {
            Get-XdrCloudAppsActivityTimeline @request | ForEach-Object { $emitted.Add($_) }
        } | Should -Throw -ExpectedMessage $Message
        $emitted.Count | Should -Be 0

        $events = @(Get-XdrCloudAppsActivityTimeline @request -AllowPartial -WarningAction SilentlyContinue)
        $events | Should -HaveCount 1
        $events[0]['chunk'] | Should -Be 1
    }

    It 'preserves an existing NDJSON destination when PassThru parsing fails' {
        $script:cloudAppsServer.State.Mode = 'large integer'
        $destination = Join-Path $TestDrive 'pass-through-existing.ndjson'
        [IO.File]::WriteAllText($destination, 'existing file')
        {
            Get-XdrCloudAppsActivityTimeline @activityWindow -TempPath $TestDrive -ExportPath $destination -ExportFormat Ndjson -PassThru
        } | Should -Throw '*integer*'
        [IO.File]::ReadAllText($destination) | Should -BeExactly 'existing file'
        @(Get-ChildItem -LiteralPath $TestDrive -Filter '*.partial' -Force) | Should -HaveCount 0
    }

    It 'writes the same accepted <Format> records it emits for <Mode>' -ForEach @(
        @{ Format = 'Ndjson'; Mode = 'duplicate property'; Expected = 2 }
        @{ Format = 'Json'; Mode = 'duplicate property'; Expected = 2 }
        @{ Format = 'Ndjson'; Mode = 'partial duplicate'; Expected = 1 }
        @{ Format = 'Json'; Mode = 'partial duplicate'; Expected = 1 }
    ) {
        $script:cloudAppsServer.State.Mode = $Mode
        $script:cloudAppsServer.State.Newest = [datetimeoffset]::new($script:activityWindow.ToDate.AddMinutes(-30)).ToUnixTimeMilliseconds()
        $destination = Join-Path $TestDrive "pass-through-$Format-$Mode.json"
        $events = @(Get-XdrCloudAppsActivityTimeline @activityWindow -ChunkHours 1 -TempPath $TestDrive -ExportPath $destination -ExportFormat $Format -PassThru -AllowPartial:($Mode -eq 'partial duplicate') -WarningAction SilentlyContinue)
        $events | Should -HaveCount $Expected
        $json = [IO.File]::ReadAllText($destination)
        $json | Should -Not -Match '"foo"\s*:\s*1'
        $published = @(
            if ($Format -eq 'Json') {
                ConvertFrom-Json -InputObject $json -AsHashtable
            }
            else {
                foreach ($line in [IO.File]::ReadLines($destination)) { ConvertFrom-Json -InputObject $line -AsHashtable }
            }
        )
        $published | Should -HaveCount $Expected
        for ($i = 0; $i -lt $Expected; $i++) {
            $events[$i].foo | Should -Be 2
            $published[$i].foo | Should -Be $events[$i].foo
            $published[$i].timestamp | Should -Be $events[$i].timestamp
        }
    }

    It 'preserves <_> collisions across resume and Force' -ForEach @('inject final', 'inject partial') {
        $mode = [string]$_
        $destination = Join-Path $TestDrive "$mode.ndjson"
        $script:cloudAppsServer.State.Mode = $mode
        $script:cloudAppsServer.State.Destination = $destination
        $request = @{
            FromDate = $script:activityWindow.ToDate.AddMinutes(-20)
            ToDate = $script:activityWindow.ToDate
            Path = $destination
        }
        { Export-XdrCloudAppsActivityTimeline @request } | Should -Throw '*part ownership collision*'
        $manifestPath = "$destination.manifest.json"
        $manifest = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($manifestPath))
        $manifest.Chunks[0].OwnershipCollision | Should -BeTrue
        $manifest.Chunks[0].AttemptCount | Should -Be 0
        $foreign = $script:cloudAppsServer.State.ForeignPath
        [IO.File]::ReadAllText($foreign) | Should -BeExactly 'unrelated content'
        $originalManifestHash = (Get-FileHash -LiteralPath $manifestPath).Hash
        $calls = $script:cloudAppsServer.Requests.Count
        foreach ($force in @($false, $true)) {
            { Export-XdrCloudAppsActivityTimeline @request -Force:$force } |
                Should -Throw '*Cannot verify ownership of parts directory*'
            [IO.File]::ReadAllText($foreign) | Should -BeExactly 'unrelated content'
            (Get-FileHash -LiteralPath $manifestPath).Hash | Should -Be $originalManifestHash
            [IO.File]::Exists($destination) | Should -BeFalse
        }
        $script:cloudAppsServer.Requests.Count | Should -Be $calls
    }

    It 'handles <Mode> for the <Command> coordinator' -ForEach @(
        @{ Mode = 'transient replay'; Command = 'Get'; ExpectedRequests = 2 }
        @{ Mode = 'persistent replay'; Command = 'Get'; ExpectedRequests = 3 }
        @{ Mode = 'transient replay'; Command = 'Export'; ExpectedRequests = 2 }
        @{ Mode = 'persistent replay'; Command = 'Export'; ExpectedRequests = 3 }
        @{ Mode = 'unpageable density'; Command = 'Get'; ExpectedRequests = 1 }
        @{ Mode = 'unpageable density'; Command = 'Export'; ExpectedRequests = 1 }
    ) {
        $script:cloudAppsServer.State.Mode = $Mode
        $window = @{ FromDate = $script:activityWindow.ToDate.AddMinutes(-20); ToDate = $script:activityWindow.ToDate }
        $destination = Join-Path $TestDrive "$Command-$Mode.ndjson"
        [IO.File]::WriteAllText($destination, 'original')
        $retrieve = {
            if ($Command -eq 'Get') {
                Get-XdrCloudAppsActivityTimeline @window -TempPath $TestDrive -ExportPath $destination -ExportFormat Ndjson
            }
            else {
                Export-XdrCloudAppsActivityTimeline @window -Path $destination -Force
            }
        }
        if ($Mode -ne 'transient replay') {
            $message = if ($Mode -eq 'persistent replay') { '*lost previously observed activities during pagination replay*' }
            else { '*one created timestamp millisecond filled a complete*' }
            { & $retrieve } | Should -Throw -ExpectedMessage $message
            [IO.File]::ReadAllText($destination) | Should -BeExactly 'original'
        }
        else {
            $result = & $retrieve
            $result.TotalEvents | Should -Be 250
            [IO.File]::ReadAllLines($destination) | Should -HaveCount 250
            if ($Command -eq 'Export') { $result.TotalChunkRestarts | Should -Be 1 }
        }
        $script:cloudAppsServer.State.Generation | Should -Be $ExpectedRequests
    }

    It 'rejects <_> envelopes' -ForEach @('duplicate count', 'duplicate list', 'null row') {
        $script:cloudAppsServer.State.Mode = $_
        {
            Get-XdrCloudAppsActivityTimeline @activityWindow -TempPath $TestDrive -MaxRetries 1
        } | Should -Throw -ExpectedMessage $(if ($_ -eq 'null row') { '*null activity record*' } else { '*duplicate envelope property*' })
    }

    It 'compacts <_> diagnostics' -ForEach @('portal page', 'portal script') {
        $script:cloudAppsServer.State.Mode = $_
        {
            Get-XdrCloudAppsActivityTimeline @activityWindow -TempPath $TestDrive -MaxRetries 1
        } | Should -Throw -ExpectedMessage '*HTML portal error page*'
    }

    It 'surfaces downstream exceptions under AllowPartial and cleans up' {
        $root = Join-Path $TestDrive 'downstream'
        {
            Get-XdrCloudAppsActivityTimeline @activityWindow -TempPath $root -AllowPartial |
                ForEach-Object { throw 'consumer failure' }
        } | Should -Throw -ExpectedMessage '*consumer failure*'
        @(Get-ChildItem -LiteralPath $root -Force) | Should -HaveCount 0
    }

    It 'cleans up when an early consumer stops the pipeline' {
        $root = Join-Path $TestDrive 'early'
        $result = @(Get-XdrCloudAppsActivityTimeline @activityWindow -TempPath $root -ChunkHours 1 | Select-Object -First 1)
        $result | Should -HaveCount 1
        $result[0].PSObject.TypeNames[0] | Should -Be 'XdrCloudAppsActivity'
        @(Get-ChildItem -LiteralPath $root -Force) | Should -HaveCount 0
    }

    It 'rejects a staged export that changes during destination authorization' {
        $destination = Join-Path $TestDrive 'existing.json'
        [IO.File]::WriteAllText($destination, 'existing')
        Mock Test-XdrTimelineRegularSidecar { [IO.File]::Exists($FilePath) } -ModuleName XDRInternals
        Mock Test-XdrTimelineRegularSidecar {
            $partial = @(Get-ChildItem -LiteralPath (Split-Path -Parent $FilePath) -Filter '*.partial' -Force)[0]
            if ($partial) {
                $bytes = [IO.File]::ReadAllBytes($partial.FullName)
                $bytes[0] = 32
                [IO.File]::WriteAllBytes($partial.FullName, $bytes)
            }
            return $true
        } -ModuleName XDRInternals -ParameterFilter { [IO.Path]::GetFileName($FilePath) -eq 'existing.json' }
        {
            Get-XdrCloudAppsActivityTimeline @activityWindow -TempPath $TestDrive -ExportPath $destination
        } | Should -Throw -ExpectedMessage '*staged Cloud Apps activity export failed integrity verification*'
        [IO.File]::ReadAllText($destination) | Should -BeExactly 'existing'
        @(Get-ChildItem -LiteralPath $TestDrive -Filter '*.partial' -Force) | Should -HaveCount 0
    }

    It 'cancels sibling retry waits promptly on HTTP <Status> in <Command>' -ForEach @(
        @{ Status = 401; Command = 'Get' }
        @{ Status = 403; Command = 'Get' }
        @{ Status = 401; Command = 'Export' }
        @{ Status = 403; Command = 'Export' }
    ) {
        $script:cloudAppsServer.State.Mode = [string]$Status
        $watch = [Diagnostics.Stopwatch]::StartNew()
        {
            if ($Command -eq 'Get') {
                Get-XdrCloudAppsActivityTimeline @activityWindow -TempPath $TestDrive -ChunkHours 1 -AllowPartial
            }
            else {
                $exportWindow = @{ FromDate = $script:activityWindow.ToDate.AddHours(-12); ToDate = $script:activityWindow.ToDate }
                Export-XdrCloudAppsActivityTimeline @exportWindow -Path (Join-Path $TestDrive ("cancel-$Status.ndjson"))
            }
        } | Should -Throw -ExpectedMessage "*HTTP $Status*"
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 15
        $script:cloudAppsServer.Requests.Count | Should -Be 2
    }
}
