Describe 'Get-XdrConfigurationOAuthAppExclusion' -Tag 'Functions' {
    BeforeAll {
        $uri = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/OAuthApplication/specific-exclusion'
        $empty = '{"ExclusionType":"OAuthApplication","Exclusions":[]}'
        $populated = '{"Exclusions":[{"Fixture":"value"},{"DifferentFixture":null}],"ExclusionType":"OAuthApplication"}'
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
            $objects = @(Get-XdrConfigurationOAuthAppExclusion)
            $objects.Count | Should -Be 1
            $objects[0] | Should -BeOfType ([System.Management.Automation.OrderedHashtable])
            ConvertTo-Json -InputObject $objects[0] -Compress | Should -BeExactly $empty
        }
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Request.Uri -ceq $uri -and $Request.Method -ceq 'Get' -and -not $Request.ContainsKey('Body') -and $Request.RejectPartialResponse -and
            [object]::ReferenceEquals($Request.WebSession, $connection.Session) -and
            [object]::ReferenceEquals($Request.Headers, $connection.Headers)
        }
        $entry = & (Get-Module XDRInternals) { Get-XdrCache -CacheKey GetXdrConfigurationOAuthAppExclusion -TenantId tenant-a }
        ($entry.NotValidAfter - $entry.CachedAt).TotalMinutes | Should -BeGreaterOrEqual 30
        ($entry.NotValidAfter - $entry.CachedAt).TotalMinutes | Should -BeLessThan 31
    }

    It 'keeps tenant caches isolated and a failed forced refresh uncached' {
        $null = Get-XdrConfigurationOAuthAppExclusion
        $tenantA = $connection
        $connection = [pscustomobject]@{
            TenantId = 'tenant-b'
            TenantHeader = 'tenant-b'
            Session = $tenantA.Session
            Headers = @{ 'x-tid' = 'tenant-b'; 'tenant-id' = 'tenant-b' }
        }
        $response.Settings = ConvertFrom-Json -InputObject $populated -AsHashtable
        ConvertTo-Json -InputObject (Get-XdrConfigurationOAuthAppExclusion) -Depth 4 -Compress | Should -BeExactly $populated
        $response.StatusCode = 403
        { Get-XdrConfigurationOAuthAppExclusion -Force } | Should -Throw '*HTTP 403*'
        $response.StatusCode = 200
        $response.Settings = ConvertFrom-Json -InputObject $empty -AsHashtable
        ConvertTo-Json -InputObject (Get-XdrConfigurationOAuthAppExclusion) -Compress | Should -BeExactly $empty
        $connection = $tenantA
        ConvertTo-Json -InputObject (Get-XdrConfigurationOAuthAppExclusion) -Compress | Should -BeExactly $empty
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 4
    }

    It 'rejects a stale tenant selector before refreshing or dispatching' {
        & (Get-Module XDRInternals) { Set-XdrCache -CacheKey XdrTenantId -Value tenant-b -TTLMinutes 30 }
        { Get-XdrConfigurationOAuthAppExclusion -Force } | Should -Throw '*selector conflicts*'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'preserves benign completion metadata and unknown fields on cold and warm reads' {
        $complete = '{"Exclusions":[{"Fixture":null}],"ExclusionType":"OAuthApplication","totalCount":1,"Count":"1","nextLink":null,"continuation":false,"@odata.deltaLink":"checkpoint","hasMore":false,"isPartial":false,"success":true,"errors":[],"Other":{"state":"uninterpreted"}}'
        $response.Settings = ConvertFrom-Json -InputObject $complete -AsHashtable
        foreach ($read in 1..2) {
            ConvertTo-Json -InputObject (Get-XdrConfigurationOAuthAppExclusion) -Depth 4 -Compress | Should -BeExactly $complete
        }
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'preserves a lower reported count represented as <Label>' -ForEach @(
        @{ Label = 'a number'; CountJson = '0' }
        @{ Label = 'a numeric string'; CountJson = '"0"' }
    ) {
        $complete = '{"ExclusionType":"OAuthApplication","Exclusions":[{"Fixture":null}],"totalCount":' + $CountJson + '}'
        $response.Settings = ConvertFrom-Json -InputObject $complete -AsHashtable
        foreach ($read in 1..2) {
            ConvertTo-Json -InputObject (Get-XdrConfigurationOAuthAppExclusion) -Depth 4 -Compress | Should -BeExactly $complete
        }
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'rejects <Label> before caching' -ForEach @(
        @{ Label = 'partial HTTP content'; Status = 206; Expected = '*HTTP 206*' }
        @{ Label = 'an unavailable feature'; Status = 404; Expected = '*HTTP 404*' }
        @{ Label = 'invalid JSON'; InvalidJson = $true; Expected = '*invalid JSON*' }
        @{ Label = 'an array at the root'; Body = '[{"ExclusionType":"OAuthApplication","Exclusions":[]}]' }
        @{ Label = 'an error envelope'; Body = '{"error":{"message":"ResponseFixtureMarker"}}' }
        @{ Label = 'an error mixed with settings'; Body = '{"ExclusionType":"OAuthApplication","Exclusions":[],"error":"ResponseFixtureMarker"}'; Expected = '*failure or incomplete*' }
        @{ Label = 'a missing discriminator'; Body = '{"Exclusions":[]}' }
        @{ Label = 'a null discriminator'; Body = '{"ExclusionType":null,"Exclusions":[]}' }
        @{ Label = 'a different discriminator'; Body = '{"ExclusionType":"IP","Exclusions":[]}' }
        @{ Label = 'a numeric discriminator'; Body = '{"ExclusionType":0,"Exclusions":[]}' }
        @{ Label = 'a partial response header'; PartialResponse = $true; Expected = '*advertised partial results*' }
        @{ Label = 'a missing array'; Body = '{"ExclusionType":"OAuthApplication"}' }
        @{ Label = 'a null array'; Body = '{"ExclusionType":"OAuthApplication","Exclusions":null}' }
        @{ Label = 'an object instead of an array'; Body = '{"ExclusionType":"OAuthApplication","Exclusions":{}}' }
        @{ Label = 'a continuation marker'; Body = '{"ExclusionType":"OAuthApplication","Exclusions":[],"nextLink":"ResponseFixtureMarker"}'; Expected = '*failure or incomplete*' }
        @{ Label = 'an OData continuation'; Body = '{"ExclusionType":"OAuthApplication","Exclusions":[],"@odata.nextLink":"ResponseFixtureMarker"}'; Expected = '*failure or incomplete*' }
        @{ Label = 'additional rows'; Body = '{"ExclusionType":"OAuthApplication","Exclusions":[],"hasMore":true}'; Expected = '*failure or incomplete*' }
        @{ Label = 'a partial response'; Body = '{"ExclusionType":"OAuthApplication","Exclusions":[],"isPartial":true}'; Expected = '*failure or incomplete*' }
        @{ Label = 'an incomplete response'; Body = '{"ExclusionType":"OAuthApplication","Exclusions":[],"isComplete":false}'; Expected = '*failure or incomplete*' }
        @{ Label = 'an explicit failure'; Body = '{"ExclusionType":"OAuthApplication","Exclusions":[],"Success":false}'; Expected = '*failure or incomplete*' }
        @{ Label = 'a populated error list'; Body = '{"ExclusionType":"OAuthApplication","Exclusions":[],"errors":["ResponseFixtureMarker"]}'; Expected = '*failure or incomplete*' }
        @{ Label = 'a string indicating additional rows'; Body = '{"ExclusionType":"OAuthApplication","Exclusions":[],"hasMore":"true"}'; Expected = '*failure or incomplete*' }
        @{ Label = 'a string indicating failure'; Body = '{"ExclusionType":"OAuthApplication","Exclusions":[],"success":"false"}'; Expected = '*failure or incomplete*' }
        @{ Label = 'a numeric-string total exceeding the row count'; Body = '{"ExclusionType":"OAuthApplication","Exclusions":[],"totalCount":"1"}'; Expected = '*failure or incomplete*' }
        @{ Label = 'a reported count exceeding the row count'; Body = '{"ExclusionType":"OAuthApplication","Exclusions":[],"totalCount":1}'; Expected = '*failure or incomplete*' }
    ) {
        if ($Status) { $response.StatusCode = $Status }
        if ($InvalidJson) { $response.InvalidJson = $true }
        if ($PartialResponse) { $response.PartialResponse = $true }
        if ($Body) { $response.Settings = ConvertFrom-Json -InputObject $Body -AsHashtable -NoEnumerate }
        if (-not $Expected) { $Expected = '*complete Defender XDR OAuth app exclusions object*' }
        $errorsBefore = @($global:Error)
        { Get-XdrConfigurationOAuthAppExclusion } | Should -Throw $Expected
        $newErrors = @($global:Error | Where-Object { $_ -notin $errorsBefore })
        [System.Management.Automation.PSSerializer]::Serialize($newErrors, 12) | Should -Not -Match 'ResponseFixtureMarker'
        $response.StatusCode = 200
        $response.InvalidJson = $false
        $response.PartialResponse = $false
        $response.Settings = ConvertFrom-Json -InputObject $empty -AsHashtable
        ConvertTo-Json -InputObject (Get-XdrConfigurationOAuthAppExclusion) -Compress | Should -BeExactly $empty
        Should -Invoke Invoke-XdrIsolatedHttpRequest -ModuleName XDRInternals -Exactly -Times 2
    }
}
