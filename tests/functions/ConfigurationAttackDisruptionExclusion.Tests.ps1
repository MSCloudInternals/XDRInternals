Describe 'Get-XdrConfigurationAttackDisruptionExclusion' -Tag 'Functions' {
    BeforeAll {
        $expectedUri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/DeviceTag'
        $empty = '{"ExclusionType":"DeviceTag","Exclusions":[]}'
        $populated = '{"Exclusions":[{"Fixture":"value"},{"DifferentFixture":null}],"ExclusionType":"DeviceTag"}'
    }

    BeforeEach {
        $originalCache = & (Get-Module XDRInternals) {
            $saved = $script:XdrCacheStore
            $script:XdrCacheStore = @{}
            $saved
        }
        $connection = [pscustomobject]@{
            TenantId = 'tenant-a'
            TenantHeader = 'tenant-a'
            Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            Headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a' }
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot { $connection } -ModuleName XDRInternals
        $response = @{ StatusCode = 200; Content = $empty }
        Mock Invoke-XdrPortalRequest { $response } -ModuleName XDRInternals
    }

    AfterEach {
        & (Get-Module XDRInternals) { $script:XdrCacheStore = $originalCache }
    }

    It 'sends one exact bodyless GET and caches one native envelope with an empty array for 30 minutes' {
        foreach ($read in 1..2) {
            $objects = @(Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag)
            $objects.Count | Should -Be 1
            $objects[0] | Should -BeOfType ([pscustomobject])
            ConvertTo-Json -InputObject $objects[0] -Compress | Should -BeExactly $empty
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri.AbsoluteUri -ceq $expectedUri -and $Method -ceq 'Get' -and -not $Body -and $RawResponse -and $SkipHttpErrorCheck -and
            [object]::ReferenceEquals($WebSession, $connection.Session) -and
            [object]::ReferenceEquals($Headers, $connection.Headers)
        }
        $entry = & (Get-Module XDRInternals) { Get-XdrCache -CacheKey GetXdrConfigurationAttackDisruptionExclusionDeviceTag -TenantId tenant-a }
        ($entry.NotValidAfter - $entry.CachedAt).TotalMinutes | Should -BeGreaterOrEqual 30
        ($entry.NotValidAfter - $entry.CachedAt).TotalMinutes | Should -BeLessThan 31
    }

    It 'keeps tenant caches isolated and a failed forced refresh uncached' {
        $null = Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag
        $tenantA = $connection
        $connection = [pscustomobject]@{
            TenantId = 'tenant-b'
            TenantHeader = 'tenant-b'
            Session = $tenantA.Session
            Headers = @{ 'x-tid' = 'tenant-b'; 'tenant-id' = 'tenant-b' }
        }
        $response.Content = $populated
        ConvertTo-Json -InputObject (Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag) -Depth 4 -Compress | Should -BeExactly $populated
        $response.StatusCode = 403
        { Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag -Force } | Should -Throw '*HTTP 403*'
        $response.StatusCode = 200
        $response.Content = $empty
        ConvertTo-Json -InputObject (Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag) -Compress | Should -BeExactly $empty
        $connection = $tenantA
        ConvertTo-Json -InputObject (Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag) -Compress | Should -BeExactly $empty
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 4
    }

    It 'preserves benign completion metadata and unknown fields on cold and warm reads' {
        $complete = '{"Exclusions":[{"Fixture":null}],"ExclusionType":"DeviceTag","totalCount":1,"Count":"1","nextLink":null,"continuation":false,"@odata.deltaLink":"checkpoint","hasMore":false,"isPartial":false,"success":true,"errors":[],"Other":{"state":"uninterpreted"}}'
        $response.Content = $complete
        foreach ($read in 1..2) {
            ConvertTo-Json -InputObject (Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag) -Depth 4 -Compress | Should -BeExactly $complete
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'preserves a lower reported count represented as <Label>' -ForEach @(
        @{ Label = 'a number'; CountJson = '0' }
        @{ Label = 'a numeric string'; CountJson = '"0"' }
    ) {
        $complete = '{"ExclusionType":"DeviceTag","Exclusions":[{"Fixture":null}],"totalCount":' + $CountJson + '}'
        $response.Content = $complete
        foreach ($read in 1..2) {
            ConvertTo-Json -InputObject (Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag) -Depth 4 -Compress | Should -BeExactly $complete
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'rejects <Label> before caching' -ForEach @(
        @{ Label = 'partial HTTP content'; Status = 206; Expected = '*HTTP 206*' }
        @{ Label = 'an unavailable feature'; Status = 404; Expected = '*HTTP 404*' }
        @{ Label = 'a continuation header'; PartialResponse = $true; Expected = '*advertised partial results*' }
        @{ Label = 'a discriminator from another area'; Body = '{"ExclusionType":"Identity","Exclusions":[]}' }
        @{ Label = 'a numeric discriminator'; Body = '{"ExclusionType":0,"Exclusions":[]}' }
        @{ Label = 'a differently cased discriminator'; Body = '{"ExclusionType":"devicetag","Exclusions":[]}' }
        @{ Label = 'a differently cased property'; Body = '{"exclusionType":"DeviceTag","Exclusions":[]}' }
        @{ Label = 'invalid JSON'; InvalidJson = $true; Expected = '*invalid JSON*' }
        @{ Label = 'an array at the root'; Body = '[{"ExclusionType":"DeviceTag","Exclusions":[]}]' }
        @{ Label = 'an error envelope'; Body = '{"error":{"message":"ResponseFixtureMarker"}}' }
        @{ Label = 'an error mixed with settings'; Body = '{"ExclusionType":"DeviceTag","Exclusions":[],"error":"ResponseFixtureMarker"}'; Expected = '*failure or incomplete*' }
        @{ Label = 'a missing discriminator'; Body = '{"Exclusions":[]}' }
        @{ Label = 'a null discriminator'; Body = '{"ExclusionType":null,"Exclusions":[]}' }
        @{ Label = 'a missing array'; Body = '{"ExclusionType":"DeviceTag"}' }
        @{ Label = 'a null array'; Body = '{"ExclusionType":"DeviceTag","Exclusions":null}' }
        @{ Label = 'an object instead of an array'; Body = '{"ExclusionType":"DeviceTag","Exclusions":{}}' }
        @{ Label = 'a continuation marker'; Body = '{"ExclusionType":"DeviceTag","Exclusions":[],"nextLink":"ResponseFixtureMarker"}'; Expected = '*failure or incomplete*' }
        @{ Label = 'an OData continuation'; Body = '{"ExclusionType":"DeviceTag","Exclusions":[],"@odata.nextLink":"ResponseFixtureMarker"}'; Expected = '*failure or incomplete*' }
        @{ Label = 'additional rows'; Body = '{"ExclusionType":"DeviceTag","Exclusions":[],"hasMore":true}'; Expected = '*failure or incomplete*' }
        @{ Label = 'a partial response'; Body = '{"ExclusionType":"DeviceTag","Exclusions":[],"isPartial":true}'; Expected = '*failure or incomplete*' }
        @{ Label = 'an incomplete response'; Body = '{"ExclusionType":"DeviceTag","Exclusions":[],"isComplete":false}'; Expected = '*failure or incomplete*' }
        @{ Label = 'an explicit failure'; Body = '{"ExclusionType":"DeviceTag","Exclusions":[],"Success":false}'; Expected = '*failure or incomplete*' }
        @{ Label = 'a populated error list'; Body = '{"ExclusionType":"DeviceTag","Exclusions":[],"errors":["ResponseFixtureMarker"]}'; Expected = '*failure or incomplete*' }
        @{ Label = 'a string indicating additional rows'; Body = '{"ExclusionType":"DeviceTag","Exclusions":[],"hasMore":"true"}'; Expected = '*failure or incomplete*' }
        @{ Label = 'a string indicating failure'; Body = '{"ExclusionType":"DeviceTag","Exclusions":[],"success":"false"}'; Expected = '*failure or incomplete*' }
        @{ Label = 'a numeric-string total exceeding the row count'; Body = '{"ExclusionType":"DeviceTag","Exclusions":[],"totalCount":"1"}'; Expected = '*failure or incomplete*' }
        @{ Label = 'a reported count exceeding the row count'; Body = '{"ExclusionType":"DeviceTag","Exclusions":[],"totalCount":1}'; Expected = '*failure or incomplete*' }
    ) {
        if ($Status) { $response.StatusCode = $Status }
        if ($InvalidJson) { $response.Content = '{"Marker":"ResponseFixtureMarker"' }
        if ($PartialResponse) { $response.Headers = @{ 'x-ms-continuation' = 'synthetic' } }
        if ($Body) { $response.Content = $Body }
        if (-not $Expected) { $Expected = '*Defender XDR DeviceTag exclusion object*' }
        $errorsBefore = @($global:Error)
        { Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag } | Should -Throw $Expected
        $newErrors = @($global:Error | Where-Object { $_ -notin $errorsBefore })
        [System.Management.Automation.PSSerializer]::Serialize($newErrors, 12) | Should -Not -Match 'ResponseFixtureMarker'
        $response.StatusCode = 200
        $response.Headers = @{}
        $response.Content = $empty
        ConvertTo-Json -InputObject (Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag) -Compress | Should -BeExactly $empty
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'reads the exact device route and preserves the returned property and row order for <Type>' -ForEach @(
        @{ Type = 'IP'; Path = 'IP'; Json = '{"Exclusions":[{"Value":"second"},{"Value":"first"}],"ExclusionType":"IP"}' }
        @{ Type = 'DeviceTag'; Path = 'DeviceTag'; Json = '{"ExclusionType":"DeviceTag","Exclusions":[]}' }
        @{ Type = 'DefaultDeviceTag'; Path = 'deviceTag/default'; Json = '{"DefaultIdentifiers":["second","first"],"ExclusionType":"DeviceTag"}' }
    ) {
        $response.Content = $Json
        $deviceUri = "https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/$Path"
        foreach ($force in $false, $false, $true) {
            $result = @(Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope $Type.ToLowerInvariant() -Force:$force)
            $result.Count | Should -Be 1
            ConvertTo-Json -InputObject $result[0] -Depth 4 -Compress | Should -BeExactly $Json
        }
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
            $Uri -ceq $deviceUri -and $Method -ceq 'Get' -and -not $Body
        }
    }

    It 'keeps DeviceTag and IP cache entries independent' {
        $null = Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1

        $response.StatusCode = 403
        { Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope IP } | Should -Throw '*HTTP 403*'
        (Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag).Exclusions.Count | Should -Be 0
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
    }


    It 'reads the native Identity <IdentityScope> object from the exact relay route' -ForEach @(
        @{ IdentityScope = 'Specific'; Path = 'Identity'; Json = '{"Exclusions":[{"Fixture":2},{"Fixture":1}],"ExclusionType":"Identity"}' }
        @{ IdentityScope = 'Global'; Path = 'Identity/global-exclusion'; Json = '{"IsGlobalyExcluded":false,"count":1,"ExclusionType":"Identity"}' }
    ) {
        $response.Content = $Json
        $identityUri = "https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/$Path"
        $first = @(Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope $IdentityScope.ToLowerInvariant())
        $second = Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope $IdentityScope
        $first.Count | Should -Be 1
        ConvertTo-Json -InputObject $first[0] -Depth 4 -Compress | Should -BeExactly $Json
        ConvertTo-Json -InputObject $second -Depth 4 -Compress | Should -BeExactly $Json
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -ceq $identityUri -and $Method -ceq 'Get' -and -not $Body
        }
    }

    It 'rejects <Label> in the Identity global response' -ForEach @(
        @{ Label = 'a string Boolean'; Json = '{"ExclusionType":"Identity","IsGlobalyExcluded":"false"}'; Expected = '*Boolean IsGlobalyExcluded*' }
        @{ Label = 'an altered property spelling'; Json = '{"ExclusionType":"Identity","IsGloballyExcluded":false}'; Expected = '*Boolean IsGlobalyExcluded*' }
        @{ Label = 'a specific exclusion envelope'; Json = '{"ExclusionType":"Identity","Exclusions":[]}'; Expected = '*Boolean IsGlobalyExcluded*' }
        @{ Label = 'a wrong discriminator'; Json = '{"ExclusionType":"identity","IsGlobalyExcluded":false}'; Expected = '*ExclusionType*' }
        @{ Label = 'a continuation'; Json = '{"ExclusionType":"Identity","IsGlobalyExcluded":false,"count":1,"nextLink":"fixture"}'; Expected = '*incomplete*' }
    ) {
        $response.Content = $Json
        { Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope Global } | Should -Throw $Expected
        $response.Content = '{"ExclusionType":"Identity","IsGlobalyExcluded":true}'
        (Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope Global).IsGlobalyExcluded | Should -BeTrue
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'keeps Identity global and specific cache entries independent when one is unavailable' {
        $response.Content = '{"ExclusionType":"Identity","Exclusions":[]}'
        (Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope Specific).Exclusions.Count | Should -Be 0
        $response.StatusCode = 403
        { Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope Global } | Should -Throw '*HTTP 403*'
        (Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope Specific).Exclusions.Count | Should -Be 0
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'rejects invalid selections before using the connection or cache' {
        { Get-XdrConfigurationAttackDisruptionExclusion -Scope Specific } | Should -Throw '*Specify -Area*'
        { Get-XdrConfigurationAttackDisruptionExclusion -Area App } | Should -Throw '*ValidateSet*'
        { Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope App } | Should -Throw '*ValidateSet*'
        { Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope IP } | Should -Throw '*Specific or Global*'
        { Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope Global } | Should -Throw '*Specify -Scope IP*'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 0
    }

    Context 'Multiple scopes' {
        BeforeEach {
            $fixtures = [ordered]@{
                'IP' = '{"ExclusionType":"IP","Exclusions":[]}'
                'DeviceTag' = '{"ExclusionType":"DeviceTag","Exclusions":[]}'
                'deviceTag/default' = '{"DefaultIdentifiers":[],"ExclusionType":"DeviceTag"}'
                'Identity' = '{"Exclusions":[],"ExclusionType":"Identity"}'
                'Identity/global-exclusion' = '{"IsGlobalyExcluded":false,"ExclusionType":"Identity"}'
            }
            $requests = [System.Collections.Generic.List[string]]::new()
            $state = @{ Connection = $connection }
            Mock Get-XdrPortalConnectionSnapshot { $state.Connection } -ModuleName XDRInternals
            Mock Invoke-XdrPortalRequest {
                $root = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/'
                $Uri | Should -BeLike "$root*"
                $Method | Should -BeExactly 'Get'
                $Body | Should -BeFalse
                $path = $Uri.AbsoluteUri.Substring($root.Length)
                $requests.Add($path)
                if ($state.SwitchAt -ceq $path) {
                    $state.Connection = [pscustomobject]@{
                        TenantId = $connection.TenantId
                        TenantHeader = $connection.TenantHeader
                        Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                        Headers = $connection.Headers
                    }
                }
                if ($state.Deny -ceq $path) { return @{ StatusCode = 403 } }
                @{ StatusCode = 200; Content = $fixtures[$path] }
            } -ModuleName XDRInternals
        }

        It 'returns native envelopes in order with five cold reads, no warm reads, and five forced reads' {
            $expectedRoutes = 'IP,DeviceTag,deviceTag/default,Identity,Identity/global-exclusion'
            foreach ($force in $false, $false, $true) {
                $results = @(Get-XdrConfigurationAttackDisruptionExclusion -Force:$force)
                $results.Count | Should -Be 5
                ConvertTo-Json -InputObject $results -Depth 4 -Compress | Should -BeExactly ('[' + ($fixtures.Values -join ',') + ']')
                if ($force) {
                    $requests.Count | Should -Be 10
                    ($requests[5..9] -join ',') | Should -BeExactly $expectedRoutes
                } else {
                    $requests.Count | Should -Be 5
                }
                ($requests[0..4] -join ',') | Should -BeExactly $expectedRoutes
            }
        }

        It 'uses only <Area> scopes in order when Scope is omitted' -ForEach @(
            @{ Area = 'device'; Paths = @('IP', 'DeviceTag', 'deviceTag/default') }
            @{ Area = 'user'; Paths = @('Identity', 'Identity/global-exclusion') }
        ) {
            $results = @(Get-XdrConfigurationAttackDisruptionExclusion -Area $Area)
            $results.Count | Should -Be $Paths.Count
            ConvertTo-Json -InputObject $results -Depth 4 -Compress | Should -BeExactly ('[' + ($fixtures[$Paths] -join ',') + ']')
            ($requests -join ',') | Should -BeExactly ($Paths -join ',')
        }

        It 'keeps independent cached scopes when a mixed read fails with <Failure>' -ForEach @(
            @{ Failure = 'HTTP 403'; Expected = '*IdentityGlobal*HTTP 403*' }
            @{ Failure = 'an invalid envelope'; Expected = '*Boolean IsGlobalyExcluded*' }
        ) {
            $null = Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag
            $globalJson = $fixtures['Identity/global-exclusion']
            if ($Failure -eq 'HTTP 403') {
                $state.Deny = 'Identity/global-exclusion'
            } else {
                $fixtures['Identity/global-exclusion'] = '{"ExclusionType":"Identity","IsGlobalyExcluded":"false"}'
            }

            $emitted = [System.Collections.Generic.List[object]]::new()
            { Get-XdrConfigurationAttackDisruptionExclusion | ForEach-Object { $emitted.Add($_) } } | Should -Throw $Expected
            $emitted.Count | Should -Be 0
            ($requests -join ',') | Should -BeExactly 'DeviceTag,IP,deviceTag/default,Identity,Identity/global-exclusion'

            $state.Deny = $null
            $fixtures['Identity/global-exclusion'] = $globalJson
            $results = @(Get-XdrConfigurationAttackDisruptionExclusion)
            ConvertTo-Json -InputObject $results -Depth 4 -Compress | Should -BeExactly ('[' + ($fixtures.Values -join ',') + ']')
            $requests.Count | Should -Be 6
            $requests[-1] | Should -BeExactly 'Identity/global-exclusion'

            $null = Get-XdrConfigurationAttackDisruptionExclusion -Area User -Force
            $requests.Count | Should -Be 8
            ($requests[6..7] -join ',') | Should -BeExactly 'Identity,Identity/global-exclusion'
        }

        It 'stops on a same-tenant session change before emitting or caching the in-flight scope' {
            $state.SwitchAt = 'DeviceTag'
            $emitted = [System.Collections.Generic.List[object]]::new()
            { Get-XdrConfigurationAttackDisruptionExclusion | ForEach-Object { $emitted.Add($_) } } | Should -Throw '*connection changed*'
            $emitted.Count | Should -Be 0
            ($requests -join ',') | Should -BeExactly 'IP,DeviceTag'

            $state.SwitchAt = $null
            $null = Get-XdrConfigurationAttackDisruptionExclusion
            ($requests -join ',') | Should -BeExactly 'IP,DeviceTag,DeviceTag,deviceTag/default,Identity,Identity/global-exclusion'
        }
    }

}

Describe 'Partial response headers over the native portal transport' -Tag 'Functions' {
    It 'handles <Label>' -ForEach @(
        @{ Label = 'a continuation header alongside a Keys header'; Headers = @('Keys: fixture', 'X-MS-Continuation: fixture'); Reject = $true; Partial = $true }
        @{ Label = 'a next token in a quoted relation list'; Headers = @('Link: </first>; rel=prev, </second>; rel="alternate next"'); Reject = $true; Partial = $true }
        @{ Label = 'a quoted title containing rel=next'; Headers = @('Link: </first,a>; rel=prev; title="text; rel=next, \"quoted\""'); Reject = $true; Partial = $false }
        @{ Label = 'a continuation header for an existing caller'; Headers = @('X-MS-Continuation: fixture'); Reject = $false; Partial = $false }
    ) {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $job = $null
        try {
            $listener.Start()
            $uri = "http://127.0.0.1:$($listener.LocalEndpoint.Port)/settings"
            $headerBlock = $Headers -join "`r`n"
            $job = Start-ThreadJob -ArgumentList $listener, $headerBlock -ScriptBlock {
                param($Listener, $HeaderBlock)
                $client = $Listener.AcceptTcpClientAsync().WaitAsync([TimeSpan]::FromSeconds(10)).GetAwaiter().GetResult()
                try {
                    $client.ReceiveTimeout = 4000
                    $stream = $client.GetStream()
                    $reader = [IO.StreamReader]::new($stream)
                    $requestLine = $reader.ReadLine()
                    while ($reader.ReadLine()) {}
                    $body = '{"Fixture":true}'
                    $packet = "HTTP/1.1 200 OK`r`n$HeaderBlock`r`nContent-Type: application/json`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n$body"
                    $stream.Write([Text.Encoding]::ASCII.GetBytes($packet))
                    $requestLine
                } finally {
                    $client.Dispose()
                }
            }
            $connection = [pscustomobject]@{
                Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                Headers = @{}
            }
            $read = {
                & (Get-Module XDRInternals) {
                    param($Uri, $Connection, $Reject)
                    Get-XdrPortalSettingsObject -Uri $Uri -Connection $Connection -SettingName 'fixture' -RejectPartialResponse:$Reject
                } $uri $connection $Reject
            }
            if ($Partial) {
                $read | Should -Throw '*advertised partial results*'
            } else {
                (& $read).Fixture | Should -BeTrue
            }
            Receive-Job -Job $job -Wait -ErrorAction Stop | Should -BeLike 'GET /settings HTTP/*'
        } finally {
            $listener.Stop()
            if ($job) { Remove-Job -Job $job -Force }
        }
    }
}

Describe 'Desktop portal settings JSON fallback' -Tag 'Functions' {
    InModuleScope XDRInternals {
        BeforeAll {
            # Force only the runtime capability probe off, even on .NET 10.
            $source = (Get-Command Get-XdrPortalSettingsObject).ScriptBlock.ToString()
            $probe = "'System.Text.Json.JsonDocumentOptions' -as [type]"
            $source.Contains($probe) | Should -BeTrue
            $fallback = [scriptblock]::Create($source.Replace($probe, '$null'))

            function Read-FixtureSetting {
                param([string]$JsonText)
                $reply = @{ StatusCode = 200; Content = $JsonText }
                Mock Invoke-XdrPortalRequest { $reply }
                & $fallback -Uri 'https://example.invalid/settings' -Connection ([pscustomobject]@{}) -SettingName 'fixture'
            }
        }

        It 'preserves both Int64 limits exactly' {
            $result = Read-FixtureSetting -JsonText '{"min":-9223372036854775808,"max":9223372036854775807}'
            $result.min | Should -BeOfType ([long])
            $result.max | Should -BeOfType ([long])
            $result.min.ToString() | Should -BeExactly '-9223372036854775808'
            $result.max.ToString() | Should -BeExactly '9223372036854775807'
        }

        It 'accepts 64 levels including the root and rejects level 65' {
            $json = '{"items":' + ('[' * 63) + '0' + (']' * 63) + '}'
            (Read-FixtureSetting -JsonText $json).items.Length | Should -Be 1
            $json = '{"items":' + ('[' * 64) + '0' + (']' * 64) + '}'
            { Read-FixtureSetting -JsonText $json } | Should -Throw '*contained invalid JSON*'
        }

        It 'preserves DeviceTag arrays, escaped strings, numbers, nulls and string dates' {
            $fixtureJson = ' {"ExclusionType":"DeviceTag","Exclusions":[{"Name":"A\"B\\C\/D","Date":"2026-01-01T00:00:00Z","Values":[[],[null],true,false,-1,2.5e2]}],"Other":{"Name":"\u0041"}} '
            $result = Read-FixtureSetting -JsonText $fixtureJson
            $result.ExclusionType | Should -BeExactly 'DeviceTag'
            $result.Exclusions.GetType().IsArray | Should -BeTrue
            $rule = $result.Exclusions[0]
            $rule.Name | Should -BeExactly 'A"B\C/D'
            $rule.Date | Should -BeOfType ([string])
            $rule.Date | Should -BeExactly '2026-01-01T00:00:00Z'
            $rule.Values[0].Length | Should -Be 0
            $rule.Values[1].Length | Should -Be 1
            $rule.Values[1][0] | Should -BeNullOrEmpty
            ($rule.Values[2..5] -join ',') | Should -Be 'True,False,-1,250'
            $result.Other.Name | Should -BeExactly 'A'
        }

        It 'does not unwrap a non-object root <fixtureJson>' -ForEach @(
            @{ fixtureJson = '[{"Name":"fixture"}]' }
            @{ fixtureJson = 'null' }
            @{ fixtureJson = '"fixture"' }
            @{ fixtureJson = 'true' }
        ) {
            @(Read-FixtureSetting -JsonText $fixtureJson).Count | Should -Be 0
        }

        It 'rejects invalid JSON without leaking content for <fixtureJson>' -ForEach @(
            @{ fixtureJson = '{"private":1,"private":2}' }
            @{ fixtureJson = '{"private":1,"pr\u0069vate":2}' }
            @{ fixtureJson = '{"items":[{"private":null,"private":true}]}' }
            @{ fixtureJson = '{"items":[{"private":null,"pr\u0069vate":true}]}' }
            @{ fixtureJson = '{"private":1} junk' }
            @{ fixtureJson = '{"private":1}{}' }
            @{ fixtureJson = '{"private":1,}' }
            @{ fixtureJson = '{"private":[1,]}' }
            @{ fixtureJson = '{"private":01}' }
            @{ fixtureJson = '{"private":9223372036854775808}' }
            @{ fixtureJson = '{"private":-9223372036854775809}' }
            @{ fixtureJson = '{"private":1e999}' }
            @{ fixtureJson = '{"private":"\x20"}' }
            @{ fixtureJson = '{"private":/*comment*/true}' }
            @{ fixtureJson = '{"private":' }
            @{ fixtureJson = '' }
        ) {
            $errorRecord = { Read-FixtureSetting -JsonText $fixtureJson } | Should -Throw -PassThru
            $errorRecord.Exception.Message | Should -BeExactly 'The Defender XDR fixture response contained invalid JSON.'
        }
    }
}
