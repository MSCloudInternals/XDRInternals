Describe 'Get-XdrConfigurationAttackDisruptionExclusion' -Tag 'Functions' {
    BeforeAll {
        $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/DeviceTag'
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
        $response = @{ StatusCode = 200; Settings = (ConvertFrom-Json -InputObject $empty -AsHashtable) }
        Mock Invoke-XdrIsolatedHttpRequest { $response } -ModuleName XDRInternals
    }

    AfterEach {
        & (Get-Module XDRInternals) { $script:XdrCacheStore = $originalCache }
    }

    It 'sends one exact bodyless GET and caches one native envelope with an empty array for 30 minutes' {
        foreach ($read in 1..2) {
            $objects = @(Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag)
            $objects.Count | Should -Be 1
            $objects[0] | Should -BeOfType ([System.Management.Automation.OrderedHashtable])
            ConvertTo-Json -InputObject $objects[0] -Compress | Should -BeExactly $empty
        }
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Request.Uri -ceq $uri -and $Request.Method -ceq 'Get' -and -not $Request.ContainsKey('Body') -and
            [object]::ReferenceEquals($Request.WebSession, $connection.Session) -and
            [object]::ReferenceEquals($Request.Headers, $connection.Headers)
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
        $response.Settings = ConvertFrom-Json -InputObject $populated -AsHashtable
        ConvertTo-Json -InputObject (Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag) -Depth 4 -Compress | Should -BeExactly $populated
        $response.StatusCode = 403
        { Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag -Force } | Should -Throw '*HTTP 403*'
        $response.StatusCode = 200
        $response.Settings = ConvertFrom-Json -InputObject $empty -AsHashtable
        ConvertTo-Json -InputObject (Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag) -Compress | Should -BeExactly $empty
        $connection = $tenantA
        ConvertTo-Json -InputObject (Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag) -Compress | Should -BeExactly $empty
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 4
    }

    It 'preserves benign completion metadata and unknown fields on cold and warm reads' {
        $complete = '{"Exclusions":[{"Fixture":null}],"ExclusionType":"DeviceTag","totalCount":1,"Count":"1","nextLink":null,"continuation":false,"@odata.deltaLink":"checkpoint","hasMore":false,"isPartial":false,"success":true,"errors":[],"Other":{"state":"uninterpreted"}}'
        $response.Settings = ConvertFrom-Json -InputObject $complete -AsHashtable
        foreach ($read in 1..2) {
            ConvertTo-Json -InputObject (Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag) -Depth 4 -Compress | Should -BeExactly $complete
        }
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'preserves a lower reported count represented as <Label>' -ForEach @(
        @{ Label = 'a number'; CountJson = '0' }
        @{ Label = 'a numeric string'; CountJson = '"0"' }
    ) {
        $complete = '{"ExclusionType":"DeviceTag","Exclusions":[{"Fixture":null}],"totalCount":' + $CountJson + '}'
        $response.Settings = ConvertFrom-Json -InputObject $complete -AsHashtable
        foreach ($read in 1..2) {
            ConvertTo-Json -InputObject (Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag) -Depth 4 -Compress | Should -BeExactly $complete
        }
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1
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
        if ($InvalidJson) { $response.InvalidJson = $true }
        if ($PartialResponse) { $response.PartialResponse = $true }
        if ($Body) { $response.Settings = ConvertFrom-Json -InputObject $Body -AsHashtable -NoEnumerate }
        if (-not $Expected) { $Expected = '*Defender XDR DeviceTag exclusion object*' }
        $errorsBefore = @($global:Error)
        { Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag } | Should -Throw $Expected
        $newErrors = @($global:Error | Where-Object { $_ -notin $errorsBefore })
        [System.Management.Automation.PSSerializer]::Serialize($newErrors, 12) | Should -Not -Match 'ResponseFixtureMarker'
        $response.StatusCode = 200
        $response.InvalidJson = $false
        $response.PartialResponse = $false
        $response.Settings = ConvertFrom-Json -InputObject $empty -AsHashtable
        ConvertTo-Json -InputObject (Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag) -Compress | Should -BeExactly $empty
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'reads the exact device route and preserves the returned property and row order for <Type>' -ForEach @(
        @{ Type = 'IP'; Path = 'IP'; Json = '{"Exclusions":[{"Value":"second"},{"Value":"first"}],"ExclusionType":"IP"}' }
        @{ Type = 'DeviceTag'; Path = 'DeviceTag'; Json = '{"ExclusionType":"DeviceTag","Exclusions":[]}' }
        @{ Type = 'DefaultDeviceTag'; Path = 'deviceTag/default'; Json = '{"DefaultIdentifiers":["second","first"],"ExclusionType":"DeviceTag"}' }
    ) {
        $response.Settings = ConvertFrom-Json -InputObject $Json -AsHashtable
        $deviceUri = "https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/$Path"
        foreach ($force in $false, $false, $true) {
            $result = @(Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope $Type.ToLowerInvariant() -Force:$force)
            $result.Count | Should -Be 1
            ConvertTo-Json -InputObject $result[0] -Depth 4 -Compress | Should -BeExactly $Json
        }
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 2
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter {
            $Request.Uri -ceq $deviceUri -and $Request.Method -ceq 'Get' -and -not $Request.ContainsKey('Body')
        }
    }

    It 'keeps DeviceTag and IP cache entries independent and rejects incompatible parameters' {
        $null = Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag
        { Get-XdrConfigurationAttackDisruptionExclusion -Area Device } | Should -Throw '*Specify -Scope*'
        { Get-XdrConfigurationAttackDisruptionExclusion -Area Unsupported } | Should -Throw '*ValidateSet*'
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1

        $response.StatusCode = 403
        { Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope IP } | Should -Throw '*HTTP 403*'
        (Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope DeviceTag).Exclusions.Count | Should -Be 0
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 2
    }


    It 'reads the native Identity <IdentityScope> object from the exact relay route' -ForEach @(
        @{ IdentityScope = 'Specific'; Path = 'Identity'; Json = '{"Exclusions":[{"Fixture":2},{"Fixture":1}],"ExclusionType":"Identity"}' }
        @{ IdentityScope = 'Global'; Path = 'Identity/global-exclusion'; Json = '{"IsGlobalyExcluded":false,"count":1,"ExclusionType":"Identity"}' }
    ) {
        $response.Settings = ConvertFrom-Json -InputObject $Json -AsHashtable
        $identityUri = "https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/$Path"
        $first = @(Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope $IdentityScope.ToLowerInvariant())
        $second = if ($IdentityScope -eq 'Specific') {
            Get-XdrConfigurationAttackDisruptionExclusion -Area User
        } else {
            Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope Global
        }
        $first.Count | Should -Be 1
        ConvertTo-Json -InputObject $first[0] -Depth 4 -Compress | Should -BeExactly $Json
        ConvertTo-Json -InputObject $second -Depth 4 -Compress | Should -BeExactly $Json
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Request.Uri -ceq $identityUri -and $Request.Method -ceq 'Get' -and -not $Request.ContainsKey('Body')
        }
    }

    It 'rejects <Label> in the Identity global response' -ForEach @(
        @{ Label = 'a string Boolean'; Json = '{"ExclusionType":"Identity","IsGlobalyExcluded":"false"}'; Expected = '*Boolean IsGlobalyExcluded*' }
        @{ Label = 'an altered property spelling'; Json = '{"ExclusionType":"Identity","IsGloballyExcluded":false}'; Expected = '*Boolean IsGlobalyExcluded*' }
        @{ Label = 'a specific exclusion envelope'; Json = '{"ExclusionType":"Identity","Exclusions":[]}'; Expected = '*Boolean IsGlobalyExcluded*' }
        @{ Label = 'a wrong discriminator'; Json = '{"ExclusionType":"identity","IsGlobalyExcluded":false}'; Expected = '*ExclusionType*' }
        @{ Label = 'a continuation'; Json = '{"ExclusionType":"Identity","IsGlobalyExcluded":false,"count":1,"nextLink":"fixture"}'; Expected = '*incomplete*' }
    ) {
        $response.Settings = ConvertFrom-Json -InputObject $Json -AsHashtable
        { Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope Global } | Should -Throw $Expected
        $response.Settings = ConvertFrom-Json -InputObject '{"ExclusionType":"Identity","IsGlobalyExcluded":true}' -AsHashtable
        (Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope Global)['IsGlobalyExcluded'] | Should -BeTrue
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'keeps Identity global and specific cache entries independent when one is unavailable' {
        $response.Settings = ConvertFrom-Json -InputObject '{"ExclusionType":"Identity","Exclusions":[]}' -AsHashtable
        (Get-XdrConfigurationAttackDisruptionExclusion -Area User).Exclusions.Count | Should -Be 0
        $response.StatusCode = 403
        { Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope Global } | Should -Throw '*HTTP 403*'
        (Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope Specific).Exclusions.Count | Should -Be 0
        { Get-XdrConfigurationAttackDisruptionExclusion -Area User -Scope IP } | Should -Throw '*Specific or Global*'
        { Get-XdrConfigurationAttackDisruptionExclusion -Area Device -Scope Global } | Should -Throw '*Specify -Scope IP*'
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 2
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
                    Read-XdrPortalSettingsObject -Uri $Uri -Connection $Connection -SettingName 'fixture' -RejectPartialResponse:$Reject
                } $uri $connection $Reject
            }
            if ($Partial) {
                $read | Should -Throw '*advertised partial results*'
            } else {
                (& $read)['Fixture'] | Should -BeTrue
            }
            Receive-Job -Job $job -Wait -ErrorAction Stop | Should -BeLike 'GET /settings HTTP/*'
        } finally {
            $listener.Stop()
            if ($job) { Remove-Job -Job $job -Force }
        }
    }
}
