. (Join-Path $PSScriptRoot '..\helpers\Xdr.TestHelpers.ps1')

Describe 'Get-XdrEndpointIndicator' -Tag 'Functions', 'Endpoint' {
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
    }

    AfterEach { $connectionHttp.Unexpected | Should -BeFalse }

    It 'reads zero-based pages without a type and preserves singleton rows and nested fields' {
        Mock Invoke-XdrPortalRequest {
            $Headers['probe'] = 1
            switch ($Uri.AbsoluteUri.Split('?')[-1]) {
                'PageIndex=0' { @{ Content = '[{"IndicatorId":1},{"IndicatorId":2}]' } }
                'PageIndex=1' { @{ Content = '[{"IndicatorId":3,"DeviceGroups":["a","b"]}]' } }
                'PageIndex=2' { @{ Content = '[]' } }
                default { throw 'Unexpected query' }
            }
        } -ModuleName XDRInternals -ParameterFilter {
            $RawResponse -and $Method -eq 'Get' -and $WebSession -and
            $Uri.AbsoluteUri.StartsWith('https://security.microsoft.us/apiproxy/mtp/responseApiPortal/ti/indicators?')
        }
        $rows = @(Get-XdrEndpointIndicator)
        $rows.IndicatorId -join ',' | Should -Be '1,2,3'
        $rows[2].DeviceGroups.Count | Should -Be 2
        @(Get-XdrEndpointIndicator).Count | Should -Be 3
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 3 -Exactly
        InModuleScope XDRInternals { $script:headers.ContainsKey('probe') | Should -BeFalse }
    }

    It 'normalizes <_> and caches empty pages until forced' -ForEach 'files','ip','url','certificate' {
        $type = $_
        Mock Invoke-XdrPortalRequest { @{ Content = '[]' } } -ModuleName XDRInternals
        @(Get-XdrEndpointIndicator -Type $type.ToUpperInvariant()).Count | Should -Be 0
        @(Get-XdrEndpointIndicator -Type $type).Count | Should -Be 0
        @(Get-XdrEndpointIndicator -Type $type -Force).Count | Should -Be 0
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 2 -Exactly -ParameterFilter {
            $Uri -ceq "https://security.microsoft.us/apiproxy/mtp/responseApiPortal/ti/indicators?type=$type&PageIndex=0"
        }
    }

    It 'keeps the count object separate from list and type caches' {
        Mock Invoke-XdrPortalRequest { @{ Content = '[]' } } -ModuleName XDRInternals -ParameterFilter { $RawResponse }
        Mock Invoke-XdrPortalRequest {
            [pscustomobject]@{ total = 0; limit = 15000 }
        } -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and $Uri -eq 'https://security.microsoft.us/apiproxy/mtp/papin/api/cloud/public/internal/indicators/count'
        }
        Get-XdrEndpointIndicator
        Get-XdrEndpointIndicator -Type files
        Get-XdrEndpointIndicator -Type url
        (Get-XdrEndpointIndicator -CountOnly).total | Should -Be 0
        (Get-XdrEndpointIndicator -CountOnly).limit | Should -Be 15000
        (Get-XdrEndpointIndicator -CountOnly -Force).limit | Should -Be 15000
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 5
    }

    It 'rejects malformed counts' {
        Mock Invoke-XdrPortalRequest { [pscustomobject]@{ total = 1 } } -ModuleName XDRInternals
        { Get-XdrEndpointIndicator -CountOnly } | Should -Throw '*limit*'
    }

    It 'rejects malformed pages <_>' -ForEach '{}','null','[{}]','[{"IndicatorId":"1"}]','[' {
        $content = $_
        Mock Invoke-XdrPortalRequest { @{ Content = $content } } -ModuleName XDRInternals
        { Get-XdrEndpointIndicator } | Should -Throw
    }

    It 'keeps the first copy of a shifted row and preserves the URL filter through the empty page' {
        Mock Invoke-XdrPortalRequest {
            switch ($Uri.Query) {
                '?type=url&PageIndex=0' { @{ Content = '[{"IndicatorId":1},{"IndicatorId":2,"Title":"first"}]' } }
                '?type=url&PageIndex=1' { @{ Content = '[{"IndicatorId":2,"Title":"later"},{"IndicatorId":3}]' } }
                '?type=url&PageIndex=2' { @{ Content = '[]' } }
                default { throw 'Unexpected typed page query' }
            }
        } -ModuleName XDRInternals

        $rows = @(Get-XdrEndpointIndicator -Type url)
        $rows.IndicatorId -join ',' | Should -Be '1,2,3'
        $rows[1].Title | Should -Be 'first'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 3
    }

    It 'stops immediately when a non-empty page adds no new IDs' {
        Mock Invoke-XdrPortalRequest { @{ Content = '[{"IndicatorId":1},{"IndicatorId":2}]' } } -ModuleName XDRInternals
        { Get-XdrEndpointIndicator } | Should -Throw '*page 1 contained no new IndicatorIds*'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'enforces the request bound without caching partial results' {
        Mock Invoke-XdrPortalRequest { @{ Content = '[{"IndicatorId":1}]' } } -ModuleName XDRInternals
        { Get-XdrEndpointIndicator -MaxPages 1 } | Should -Throw '*MaxPages*'
        { Get-XdrEndpointIndicator -MaxPages 1 } | Should -Throw '*MaxPages*'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'stops on a tenant change' {
        Mock Invoke-XdrPortalRequest {
            $script:headers['x-tid'] = 'tenant-b'
            @{ Content = '[]' }
        } -ModuleName XDRInternals
        { Get-XdrEndpointIndicator } | Should -Throw
    }

    It 'rejects conflicting parameters, invalid types and page bounds before transport' {
        { Get-XdrEndpointIndicator -Type url -CountOnly } | Should -Throw
        { Get-XdrEndpointIndicator -MaxPages 1 -CountOnly } | Should -Throw
        { Get-XdrEndpointIndicator -Type domain } | Should -Throw
        { Get-XdrEndpointIndicator -MaxPages 0 } | Should -Throw
        { Get-XdrEndpointIndicator -MaxPages 1001 } | Should -Throw
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 0 -Exactly
    }
}
