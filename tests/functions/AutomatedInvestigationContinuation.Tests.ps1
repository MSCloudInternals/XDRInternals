Describe 'Automated investigation exclusion continuation origin' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:SavedSession = $script:session
            $script:SavedHeaders = $script:headers
            $script:ContinuationCalls = [System.Collections.Generic.List[string]]::new()
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a' }
        }
    }

    AfterEach {
        InModuleScope XDRInternals {
            $script:session = $script:SavedSession
            $script:headers = $script:SavedHeaders
        }
    }

    It 'validates <Type> continuation <Link>' -ForEach @(
        foreach ($type in @('Folder', 'MemoryContent')) {
            foreach ($link in @('https', 'relative', 'query', 'explicit443', 'networkRelative', 'http', 'port', 'userinfo', 'host', 'path', 'wrongCase', 'fragment', 'malformed', 'initial', 'repeat', 'otherType', 'encodedOtherType', 'duplicateType', 'bareType', 'encodedMatchingType')) {
                @{ Type = $type; Link = $link }
            }
        }
    ) {
        $path = if ($Type -eq 'Folder') { '/apiproxy/mtp/autoIr/folder_exclusion/all' } else { '/apiproxy/mtp/autoIr/acl/all' }
        $wireType = if ($Type -eq 'Folder') { 'folder' } else { 'memory_content' }
        $otherType = if ($Type -eq 'Folder') { 'memory_content' } else { 'folder' }
        $next = switch ($Link) {
            https { "https://security.microsoft.com${path}?scroll=synthetic" }
            relative { "${path}?scroll=synthetic" }
            query { '?scroll=synthetic' }
            explicit443 { "https://security.microsoft.com:443${path}?scroll=synthetic" }
            networkRelative { "//security.microsoft.com${path}?scroll=synthetic" }
            http { "http://security.microsoft.com${path}?scroll=synthetic" }
            port { "https://security.microsoft.com:8443${path}?scroll=synthetic" }
            userinfo { "https://synthetic@security.microsoft.com${path}?scroll=synthetic" }
            host { "https://example.invalid${path}?scroll=synthetic" }
            path { 'https://security.microsoft.com/other?scroll=synthetic' }
            wrongCase { "$($path.ToUpperInvariant())?scroll=synthetic" }
            fragment { '?scroll=synthetic#fragment' }
            malformed { 'https://[' }
            initial {
                if ($Type -eq 'Folder') { '?page_size=99999&type=folder' }
                else { '?type=memory_content' }
            }
            encodedMatchingType { '?scroll=synthetic&%74ype=%{0:X2}{1}' -f [int]$wireType[0], $wireType.Substring(1) }
            otherType { "?scroll=synthetic&type=$otherType" }
            encodedOtherType { "?scroll=synthetic&%74ype=$otherType" }
            duplicateType { "?scroll=synthetic&type=$wireType&%54ype=$wireType" }
            bareType { '?scroll=synthetic&%74ype' }
            repeat { "${path}?scroll=synthetic" }
        }
        InModuleScope XDRInternals -Parameters @{ Next = $next; Repeat = ($Link -eq 'repeat') } {
            param($Next, $Repeat)
            $script:NextFixture = $Next
            $script:RepeatFixture = $Repeat
        }
        Mock Invoke-RestMethod {
            param($Uri)
            InModuleScope XDRInternals -Parameters @{ Uri = [string]$Uri } {
                param($Uri)
                $script:ContinuationCalls.Add($Uri)
                if ($script:ContinuationCalls.Count -gt 2) { throw 'Unexpected third transport call' }
                if ($script:ContinuationCalls.Count -eq 1) {
                    return [pscustomobject]@{ count = 9001; results = @(); next = $script:NextFixture }
                }
                [pscustomobject]@{
                    count = 9002
                    results = @([pscustomobject]@{ id = 'second' })
                    next = if ($script:RepeatFixture) { $script:NextFixture }
                }
            }
        } -ModuleName XDRInternals

        if ($Link -in @('http', 'port', 'userinfo', 'host', 'path', 'wrongCase', 'fragment', 'malformed', 'initial', 'repeat', 'otherType', 'encodedOtherType', 'duplicateType', 'bareType')) {
            { Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type $Type -Force -ErrorAction Stop } |
                Should -Throw '*Invalid automated investigation exclusion continuation link*'
            $expectedCalls = if ($Link -eq 'repeat') { 2 } else { 1 }
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times $expectedCalls -Exactly
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
        } else {
            $result = Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type $Type -Force -ErrorAction Stop
            $result.results | Should -HaveCount 1
            $result.results[0].id | Should -Be 'second'
            $result.count | Should -Be 9001
            $result.next | Should -BeNullOrEmpty
            Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2 -Exactly
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -Exactly
        }
    }
    It 'rejects a redirect on the <Stage> request for <Type> without caching partial results' -ForEach @(
        foreach ($type in @('Folder', 'MemoryContent')) {
            foreach ($stage in @('initial', 'continuation')) {
                @{ Type = $type; Stage = $stage }
            }
        }
    ) {
        $script:RedirectCalls = 0
        Mock Invoke-RestMethod {
            param($ErrorAction)
            $script:RedirectCalls++
            if ($Stage -eq 'initial' -or $script:RedirectCalls -eq 2) {
                Write-Error -Message 'Synthetic redirect rejected' -ErrorAction $ErrorAction
            }
            [pscustomobject]@{ count = 1; results = @([pscustomobject]@{ id = 'first' }); next = '?scroll=synthetic' }
        } -ModuleName XDRInternals

        $capturedErrors = @()
        $result = @(Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type $Type -Force -ErrorAction SilentlyContinue -ErrorVariable +capturedErrors)
        $result | Should -HaveCount 0
        $capturedErrors | Should -Not -BeNullOrEmpty
        ($capturedErrors | Out-String) | Should -BeLike '*Synthetic redirect rejected*'
        $expectedCalls = if ($Stage -eq 'initial') { 1 } else { 2 }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times $expectedCalls -Exactly
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times $expectedCalls -Exactly -ParameterFilter {
            $PesterBoundParameters.ContainsKey('MaximumRedirection') -and $MaximumRedirection -eq 0 -and $ErrorAction -eq 'Stop'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'allows exactly 100 pages and rejects an endless sequence before request 101' -ForEach @(
        @{ LastPage = 100; Stops = $true }
        @{ LastPage = 101; Stops = $false }
    ) {
        $script:PageNumber = 0
        Mock Invoke-RestMethod {
            $script:PageNumber++
            if ($script:PageNumber -gt 101) { throw 'Stopped unbounded test fixture' }
            [pscustomobject]@{
                count = $script:PageNumber
                results = @($script:PageNumber)
                next = if ($script:PageNumber -lt $LastPage) { "?scroll=$script:PageNumber" }
            }
        } -ModuleName XDRInternals

        if ($Stops) {
            $result = Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type Folder -Force -ErrorAction Stop
            $result.results | Should -Be (1..100)
            $result.count | Should -Be 1
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -Exactly
        } else {
            { Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type Folder -Force -ErrorAction Stop } |
                Should -Throw '*100-page limit*'
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 0 -Exactly
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 100 -Exactly
    }

}
