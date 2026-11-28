Describe 'Paginated read completeness' {
    BeforeEach {
        InModuleScope XDRInternals { $script:headers = @{} }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrCache {} -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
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
        @{ Cmdlet = 'Get-XdrIdentityUserTimeline'; Scenario = 'dense' }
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
            'dense' {
                # Exercise a full page at one indivisible second without 9,000 fixture requests.
                '$maxSkip = 0; $events = @(if ($currentToUnix -ge 1767227400) { [pscustomobject]@{Timestamp="2026-01-01T00:30:00Z"; Id="fixture"} }); $response = [pscustomobject]@{data=$events; count=$events.Count; errors=$null}'
            }
            'null'    { '$response = $null' }
            'recovered' { 'if ($attempt -eq 1) { $failure = [Exception]::new("fixture rate limit"); $failure | Add-Member NoteProperty Response ([pscustomobject]@{StatusCode=429}); throw $failure }; $response = [pscustomobject]@{ Items=@(); data=@(); count=0; errors=$null }' }
            '429'     { '$failure = [Exception]::new("fixture rate limit"); $failure | Add-Member NoteProperty Response ([pscustomobject]@{StatusCode=429}); throw $failure' }
            'empty'   { '$response = [pscustomobject]@{ Items=@(); data=@(); count=0; errors=$null }' }
            'partial' { '$response = [pscustomobject]@{ Items=@(); PartialResponseReasons=@("fixture"); data=@(); count=2; errors=$null }' }
        }
        $candidate = $definition.Replace($call, $replacement).Replace('https://security.microsoft.com', 'http://127.0.0.1:1')
        $candidate = $candidate.Replace('Start-Sleep -Seconds $delay', 'Start-Sleep -Milliseconds 1')
        $arguments = @{
            FromDate = [datetime]'2026-01-01T00:00:00Z'
            ToDate = [datetime]'2026-01-01T01:00:00Z'
            OutputPath = $TestDrive
            MaxRetries = if ($Scenario -eq 'recovered') { 2 } else { 1 }
            ErrorAction = 'Stop'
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
            if ($Scenario -in 'empty','recovered') { @(& $invoke) | Should -HaveCount 0 }
            else { $invoke | Should -Throw -ExpectedMessage '*timeline*' }
        } finally {
            InModuleScope XDRInternals -Parameters @{ Name = $Cmdlet; Source = $definition } {
                param($Name,$Source)
                Set-Item "Function:script:$Name" ([scriptblock]::Create($Source))
            }
        }
    }
}
