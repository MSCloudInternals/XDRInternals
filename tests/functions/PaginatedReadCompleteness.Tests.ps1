Describe 'Paginated read completeness' {
    BeforeEach {
        InModuleScope XDRInternals { $script:headers = @{} }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrCache {} -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
    }

    It 'recovers products lost to nonadjacent page overlap when the verified read reorders rows' {
        $script:productScan = 0
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = [int]([regex]::Match($Uri, 'pageIndex=(\d+)').Groups[1].Value)
            if ($page -eq 1) { $script:productScan++ }
            $order = if ($script:productScan -eq 1) { @(1, 2, 1) } else { @(2, 1, 3) }
            $id = $order[$page - 1]
            [pscustomobject]@{numOfResults=3;results=@([pscustomobject]@{Id=$id})}
        }
        (Get-XdrVulnerabilityManagementProducts).Id | Should -Be @(2, 1, 3)
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 6
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $CacheKey -eq 'XdrVulnerabilityManagementProducts_OverlapChecked' -and
                ($Value.results.Id -join ',') -eq '2,1,3'
        }
    }

    It 'preserves the original product multiplicity without caching when verification is <Case>' -ForEach @(
        @{Case='still overlapping'}, @{Case='missing a prior payload'}, @{Case='unavailable'}
    ) {
        $script:productScan = 0
        $script:verificationCase = $Case
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = [int]([regex]::Match($Uri, 'pageIndex=(\d+)').Groups[1].Value)
            if ($page -eq 1) { $script:productScan++ }
            if ($script:productScan -eq 2 -and $script:verificationCase -eq 'unavailable') { throw 'fixture failure' }
            $ids = if ($script:productScan -eq 2 -and $script:verificationCase -eq 'missing a prior payload') {
                @(1, 4, 3)
            } else { @(1, 2, 1) }
            [pscustomobject]@{numOfResults=3;results=@([pscustomobject]@{Id=$ids[$page - 1]})}
        }
        (Get-XdrVulnerabilityManagementProducts -WarningAction SilentlyContinue).Id | Should -Be @(1, 2, 1)
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2 -ParameterFilter { $Uri -match 'pageIndex=1(?:&|$)' }
    }

    It 'does not treat products sharing an ID with different payloads as overlapping' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{numOfResults=2;results=@([pscustomobject]@{Id=1;Source=$Uri})}
        }
        @(Get-XdrVulnerabilityManagementProducts) | Should -HaveCount 2
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'accepts recovery only when same-page product multiplicity is preserved (<Preserve>)' -ForEach @(
        @{Preserve=$true}, @{Preserve=$false}
    ) {
        $script:productScan = 0
        $script:preserveProductMultiplicity = $Preserve
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = [int]([regex]::Match($Uri, 'pageIndex=(\d+)').Groups[1].Value)
            if ($page -eq 1) { $script:productScan++ }
            $items = switch ($page) {
                1 {
                    'first'
                    if ($script:productScan -eq 1 -or $script:preserveProductMultiplicity) { 'first' }
                }
                2 { 'second' }
                3 {
                    if ($script:productScan -eq 1) { 'second' } else { 'recovered' }
                    'third'
                    if ($script:productScan -eq 2 -and -not $script:preserveProductMultiplicity) { 'replacement' }
                }
            }
            [pscustomobject]@{numOfResults=5;results=@($items)}
        }
        $results = @(Get-XdrVulnerabilityManagementProducts -WarningAction SilentlyContinue)
        if ($Preserve) {
            ($results -join ',') | Should -BeExactly 'first,first,second,recovered,third'
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
        } else {
            ($results -join ',') | Should -BeExactly 'first,first,second,second,third'
            Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 6
    }

    It 'refreshes an unverified empty cache for <LegacyKey>' -ForEach @(
        @{Cmdlet='Get-XdrVulnerabilityManagementProducts'; LegacyKey='XdrVulnerabilityManagementProducts'; Options=@{}}
        @{Cmdlet='Get-XdrVulnerabilityManagementVulnerabilities'; LegacyKey='XdrVulnerabilityManagementVulnerabilities_Filtered'; Options=@{}}
        @{Cmdlet='Get-XdrVulnerabilityManagementVulnerabilities'; LegacyKey='XdrVulnerabilityManagementVulnerabilities_All'; Options=@{AllVulnerabilities=$true}}
    ) {
        $script:legacyKey = $LegacyKey
        Mock Get-XdrCache -ModuleName XDRInternals {
            if ($CacheKey -eq $script:legacyKey) {
                return [pscustomobject]@{NotValidAfter=(Get-Date).AddHours(1);Value=[pscustomobject]@{results=@();numOfResults=0}}
            }
        }
        Mock Invoke-RestMethod -ModuleName XDRInternals { [pscustomobject]@{results=@('verified');numOfResults=1} }
        @(& $Cmdlet @Options) | Should -Be @('verified')
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'reuses a verified empty inventory for <Case>' -ForEach @(
        @{Case='products'; Cmdlet='Get-XdrVulnerabilityManagementProducts'; Options=@{}}
        @{Case='filtered vulnerabilities'; Cmdlet='Get-XdrVulnerabilityManagementVulnerabilities'; Options=@{}}
        @{Case='all vulnerabilities'; Cmdlet='Get-XdrVulnerabilityManagementVulnerabilities'; Options=@{AllVulnerabilities=$true}}
    ) {
        $script:verifiedEntries = @{}
        Mock Get-XdrCache -ModuleName XDRInternals { $script:verifiedEntries[$CacheKey] }
        Mock Set-XdrCache -ModuleName XDRInternals {
            $script:verifiedEntries[$CacheKey] = [pscustomobject]@{NotValidAfter=(Get-Date).AddHours(1);Value=$Value}
        }
        Mock Invoke-RestMethod -ModuleName XDRInternals { [pscustomobject]@{results=@();numOfResults='0'} }
        @(& $Cmdlet @Options) | Should -HaveCount 0
        @(& $Cmdlet @Options) | Should -HaveCount 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }

    It '<Cmdlet> ignores a cached count that can coerce to zero' -ForEach @(
        @{Cmdlet='Get-XdrVulnerabilityManagementProducts'}
        @{Cmdlet='Get-XdrVulnerabilityManagementVulnerabilities'}
    ) {
        Mock Get-XdrCache -ModuleName XDRInternals {
            [pscustomobject]@{NotValidAfter=(Get-Date).AddHours(1);Value=[pscustomobject]@{results=@();numOfResults=$false}}
        }
        Mock Invoke-RestMethod -ModuleName XDRInternals { [pscustomobject]@{results=@('verified');numOfResults=1} }
        & $Cmdlet -CountOnly | Should -Be 1
    }

    It '<Cmdlet> rejects a non-scalar count from the service in <Mode> mode' -ForEach @(
        foreach ($name in 'Get-XdrVulnerabilityManagementProducts','Get-XdrVulnerabilityManagementVulnerabilities') {
            foreach ($mode in 'enumerate','count') { @{Cmdlet=$name; Mode=$mode} }
        }
    ) {
        Mock Invoke-RestMethod -ModuleName XDRInternals { [pscustomobject]@{results=@();numOfResults=@(0)} }
        $options = @{ErrorAction='Stop'}
        if ($Mode -eq 'count') { $options.CountOnly = $true }
        { & $Cmdlet @options } | Should -Throw
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It '<Cmdlet> rejects a failed second page without caching any rows' -ForEach @(
        @{ Cmdlet = 'Get-XdrVulnerabilityManagementProducts' }
        @{ Cmdlet = 'Get-XdrVulnerabilityManagementVulnerabilities' }
    ) {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($Uri -like '*pageIndex=1*') { return [pscustomobject]@{numOfResults=2; results=@('first')} }
            throw 'fixture transport failed'
        }
        { & $Cmdlet -ErrorAction SilentlyContinue } | Should -Throw
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It '<Cmdlet> rejects a premature empty page' -ForEach @(
        @{ Cmdlet = 'Get-XdrVulnerabilityManagementProducts' }
        @{ Cmdlet = 'Get-XdrVulnerabilityManagementVulnerabilities' }
    ) {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{numOfResults=2; results=@()}
        }
        { & $Cmdlet -ErrorAction SilentlyContinue } | Should -Throw
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It '<Cmdlet> caches a verified empty inventory' -ForEach @(
        @{ Cmdlet = 'Get-XdrVulnerabilityManagementProducts' }
        @{ Cmdlet = 'Get-XdrVulnerabilityManagementVulnerabilities' }
    ) {
        Mock Invoke-RestMethod -ModuleName XDRInternals { [pscustomobject]@{numOfResults=0; results=@()} }
        @(& $Cmdlet).Count | Should -Be 0
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'never caches associated alerts after a null or failed page' -ForEach @(
        @{ TransportFails = $true }, @{ TransportFails = $false }
    ) {
        $script:failTransport = $TransportFails
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if (($Body | ConvertFrom-Json).PageIndex -eq 1) {
                return [pscustomobject]@{totalPagesAvailable=2;items=@([pscustomobject]@{Id=1})}
            }
            if ($script:failTransport) { throw 'fixture transport failed' }
            return $null
        }
        { Get-XdrIncidentAssociatedAlert -IncidentId 7 -ErrorAction SilentlyContinue } | Should -Throw
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'continues through an empty associated-alert page when more pages exist' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = ($Body | ConvertFrom-Json).PageIndex
            $items = @()
            if ($page -eq 2) { $items = @([pscustomobject]@{ Id = 1 }) }
            [pscustomobject]@{ totalPagesAvailable=2; items=$items }
        }
        @(Get-XdrIncidentAssociatedAlert -IncidentId 7).Count | Should -Be 1
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2 -Exactly
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Times 1 -Exactly
    }
}

Describe 'Timeline page failure propagation' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrIdentityHeaders { @{} } -ModuleName XDRInternals
        Mock Get-XdrIdentityUser { [pscustomobject]@{ displayName='Synthetic'; ids=[pscustomobject]@{upn='test@example.invalid'} } } -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
        }
    }

    It '<Cmdlet> handles <Scenario>' -ForEach @(
        foreach ($name in 'Get-XdrEndpointDeviceTimeline','Get-XdrIdentityUserTimeline') {
            foreach ($case in 'null','429','empty','partial','recovered') {
                @{ Cmdlet = $name; Scenario = $case }
            }
        }
        foreach ($mode in 'exportAll','exportFiltered') { @{Cmdlet='Get-XdrEndpointDeviceTimeline'; Scenario=$mode} }
        foreach ($shape in 'dense','legacyEmpty','emptyArrayErrors','emptyStringErrors','emptyObjectErrors','populatedArrayErrors','populatedStringErrors','populatedObjectErrors','invalidScalarErrors') {
            @{ Cmdlet = 'Get-XdrIdentityUserTimeline'; Scenario = $shape }
        }
    ) {
        # The workers run in separate runspaces. Replace only their HTTP call so the
        # real retry loop, result publication and caller error handling all execute.
        $definition = (Get-Command $Cmdlet).ScriptBlock.ToString()
        $call = if ($Cmdlet -eq 'Get-XdrEndpointDeviceTimeline') {
            '$response = Invoke-RestMethod -Uri $Uri -ContentType "application/json" -WebSession $webSession -Headers $headerInfo -ErrorAction Stop'
        } else {
            '$response = Invoke-RestMethod -Uri $Uri -Method POST -ContentType "application/json" -Body $bodyJson -WebSession $webSession -Headers $headerInfo -TimeoutSec $requestTimeout -ErrorAction Stop'
        }
        $definition.Contains($call) | Should -BeTrue
        $replacement = switch ($Scenario) {
            { $_ -in 'exportAll','exportFiltered' } {
                '$response = [pscustomobject]@{Items=@([pscustomobject]@{ActionType="First"},[pscustomobject]@{ActionType="Second"});Prev=$null}'
            }
            'emptyArrayErrors'      { '$response = [pscustomobject]@{data=@();count=0;errors=@()}' }
            'emptyStringErrors'     { '$response = [pscustomobject]@{data=@();count=0;errors=""}' }
            'emptyObjectErrors'     { '$response = [pscustomobject]@{data=@();count=0;errors=[pscustomobject]@{}}' }
            'populatedArrayErrors'  { '$response = [pscustomobject]@{data=@();count=0;errors=@("failure")}' }
            'populatedStringErrors' { '$response = [pscustomobject]@{data=@();count=0;errors="failure"}' }
            'populatedObjectErrors' { '$response = [pscustomobject]@{data=@();count=0;errors=[pscustomobject]@{code="failure"}}' }
            'invalidScalarErrors'   { '$response = [pscustomobject]@{data=@();count=0;errors=7}' }
            'dense' {
                # The old offset paginator uses a smaller fixture cap; the candidate
                # sees a genuine 1,001-row second even with maximum-sized lookahead.
                '$maxSkip = 0; $available = [Math]::Min($requestBody.count, 1001 - $requestBody.skip); $events = @(if ($currentToUnix -ge 1767227400) { for ($i = 0; $i -lt $available; $i++) { [pscustomobject]@{Timestamp="2026-01-01T00:30:00Z"; Id="fixture-$i"} } }); $response = [pscustomobject]@{data=$events; count=$events.Count; errors=$null}'
            }
            'null'    { '$response = $null' }
            'recovered' { 'if ($attempt -eq 1) { $failure = [Exception]::new("fixture rate limit"); $failure | Add-Member NoteProperty Response ([pscustomobject]@{StatusCode=429}); throw $failure }; $response = [pscustomobject]@{ Items=@(); data=@(); count=0; errors=$null }' }
            '429'     { '$failure = [Exception]::new("fixture rate limit"); $failure | Add-Member NoteProperty Response ([pscustomobject]@{StatusCode=429}); throw $failure' }
            'legacyEmpty' { '$response = [pscustomobject]@{data=@();count=0;errors=$null}' }
            'empty'   { '$response = [pscustomobject]@{ Items=@(); data=@(); count=0; errors=$null }' }
            'partial' { '$response = [pscustomobject]@{ Items=@(); PartialResponseReasons=@("fixture"); data=@(); count=2; errors=$null }' }
        }
        $candidate = $definition.Replace($call, $replacement).Replace('https://security.microsoft.com', 'http://127.0.0.1:1')
        $candidate = $candidate.Replace('Start-Sleep -Seconds $delay', 'Start-Sleep -Milliseconds 1')
        if ($Scenario -eq 'legacyEmpty') {
            # Exercise the legacy worker pool on Core CI as well as Windows PowerShell.
            $candidate = $candidate.Replace('$PSVersionTable.PSVersion.Major -ge 7', '$false')
        }
        $arguments = @{
            FromDate = [datetime]'2026-01-01T00:00:00Z'
            ToDate = [datetime]'2026-01-01T01:00:00Z'
            OutputPath = $TestDrive
            MaxRetries = if ($Scenario -eq 'recovered') { 2 } else { 1 }
            ErrorAction = 'Stop'
        }
        if ($Scenario -in 'exportAll','exportFiltered') {
            $arguments.OutputPath = Resolve-Path -LiteralPath $TestDrive -Relative
            $arguments.ExportPath = Join-Path $TestDrive 'worker-export.json'
            if ($Scenario -eq 'exportFiltered') {
                Set-Content -LiteralPath $arguments.ExportPath -Value 'existing destination'
                $arguments.EventType = 'Sec*'
            }
        }
        if ($Scenario -eq 'dense') { $arguments.PageSize = 1 }
        if ($Cmdlet -eq 'Get-XdrEndpointDeviceTimeline') { $arguments.DeviceId = 'a' * 40 }
        else { $arguments.Upn = 'test@example.invalid' }
        try {
            InModuleScope XDRInternals -Parameters @{ Name = $Cmdlet; Source = $candidate } {
                param($Name,$Source)
                Set-Item "Function:script:$Name" ([scriptblock]::Create($Source))
            }
            $invoke = { & (Get-Module XDRInternals) { param($name,$parameters) & $name @parameters } $Cmdlet $arguments 6>$null }
            if ($Scenario -in 'exportAll','exportFiltered') {
                $summary = & $invoke
                $rows = @(Get-Content -LiteralPath $arguments.ExportPath -Raw | ConvertFrom-Json | ForEach-Object { $_ })
                $expected = if ($Scenario -eq 'exportAll') { @('First','Second') } else { @('Second') }
                $summary.TotalEvents | Should -Be @($expected).Count
                @($rows.ActionType) | Should -Be @($expected)
            } elseif ($Scenario -in 'empty','legacyEmpty','recovered','emptyArrayErrors','emptyStringErrors','emptyObjectErrors') { @(& $invoke) | Should -HaveCount 0 }
            else { $invoke | Should -Throw -ExpectedMessage '*timeline*' }
        } finally {
            InModuleScope XDRInternals -Parameters @{ Name = $Cmdlet; Source = $definition } {
                param($Name,$Source)
                Set-Item "Function:script:$Name" ([scriptblock]::Create($Source))
            }
        }
    }
}
