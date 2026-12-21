Describe 'Cloud Apps grouped command surface' {
    BeforeEach {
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
        $cachedPolicy = [pscustomobject]@{ name = 'Shadow IT policy' }
        Mock Get-XdrCache {
            [pscustomobject]@{
                NotValidAfter = (Get-Date).AddMinutes(5)
                Value         = @(
                    $null,
                    $cachedPolicy
                )
            }
        } -ModuleName XDRInternals

        $result = @(Get-XdrCloudAppsPolicy -Type ShadowIT)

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

    It 'does not collapse distinct payloads that reuse an activity identifier' {
        InModuleScope XDRInternals {
            $first = Get-XdrCloudAppsActivityStableKey -Payload ([Text.Encoding]::UTF8.GetBytes('{"_id":"shared","detail":"first"}'))
            $second = Get-XdrCloudAppsActivityStableKey -Payload ([Text.Encoding]::UTF8.GetBytes('{"_id":"shared","detail":"second"}'))
            $first | Should -Not -Be $second
        }
    }

    It 'skips unreadable activity part files when partial data is allowed' {
        $chunkPath = Join-Path $TestDrive 'chunk_bad.ndjson'
        Set-Content -Path $chunkPath -Value '{"_id":"activity-1"' -Encoding UTF8

        InModuleScope -ModuleName XDRInternals -Parameters @{ ChunkPath = $chunkPath } {
            param($ChunkPath)

            $result = @(Read-XdrCloudAppsActivityPartFile -File (Get-Item -Path $ChunkPath) -AllowPartial -WarningAction SilentlyContinue)

            $result | Should -BeNullOrEmpty
        }
    }

    It 'reads activity part files that contain keys differing only by case' {
        $chunkPath = Join-Path $TestDrive 'chunk_case_keys.ndjson'
        Set-Content -Path $chunkPath -Value '{"_id":"activity-1","timestamp":1710000000000,"level":"low","Level":"High"}' -Encoding UTF8

        InModuleScope -ModuleName XDRInternals -Parameters @{ ChunkPath = $chunkPath } {
            param($ChunkPath)

            $activity = @(Read-XdrCloudAppsActivityPartFile -File (Get-Item -Path $ChunkPath))[0]

            (Get-XdrCloudAppsObjectValue -InputObject $activity -Name 'level') | Should -Be 'low'
            (Get-XdrCloudAppsObjectValue -InputObject $activity -Name 'Level') | Should -Be 'High'
            (Get-XdrCloudAppsActivityEventTime -Activity $activity).Kind | Should -Be ([DateTimeKind]::Utc)
        }
    }

    It 'throws unreadable activity part errors when partial data is not allowed' {
        $chunkPath = Join-Path $TestDrive 'chunk_bad_strict.ndjson'
        Set-Content -Path $chunkPath -Value '{"_id":"activity-1"' -Encoding UTF8

        InModuleScope -ModuleName XDRInternals -Parameters @{ ChunkPath = $chunkPath } {
            param($ChunkPath)

            $file = Get-Item -LiteralPath $ChunkPath
            { Read-XdrCloudAppsActivityPartFile -File $file } |
                Should -Throw -ExpectedMessage '*Conversion from JSON failed*'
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
        $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
        $script:headers = @{}
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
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
