Describe 'Identity timeline page failure propagation' {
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
        foreach ($scenario in "null", "429", "empty", "partial", "recovered", "dense", "legacyEmpty",
            "emptyArrayErrors", "emptyStringErrors", "emptyObjectErrors", "populatedArrayErrors",
            "populatedStringErrors", "populatedObjectErrors", "invalidScalarErrors") {
            @{ Cmdlet = "Get-XdrIdentityUserTimeline"; Scenario = $scenario }
        }
    ) {
        # The workers run in separate runspaces. Replace only their HTTP call so the
        # real retry loop, result publication and caller error handling all execute.
        $definition = (Get-Command $Cmdlet).ScriptBlock.ToString()
        $call = '$response = Invoke-RestMethod -Uri $Uri -Method POST -ContentType "application/json" -Body $bodyJson -WebSession $webSession -Headers $headerInfo -TimeoutSec $requestTimeout -ErrorAction Stop'
        $definition.Contains($call) | Should -BeTrue
        $replacement = switch ($Scenario) {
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
        if ($Scenario -eq "dense") { $arguments.PageSize = 1 }
        $arguments.Upn = "test@example.invalid"
        try {
            InModuleScope XDRInternals -Parameters @{ Name = $Cmdlet; Source = $candidate } {
                param($Name,$Source)
                Set-Item "Function:script:$Name" ([scriptblock]::Create($Source))
            }
            $invoke = { & (Get-Module XDRInternals) { param($name,$parameters) & $name @parameters } $Cmdlet $arguments 6>$null }
            if ($Scenario -in 'empty','legacyEmpty','recovered','emptyArrayErrors','emptyStringErrors','emptyObjectErrors') { @(& $invoke) | Should -HaveCount 0 }
            else { $invoke | Should -Throw -ExpectedMessage '*timeline*' }
        } finally {
            InModuleScope XDRInternals -Parameters @{ Name = $Cmdlet; Source = $definition } {
                param($Name,$Source)
                Set-Item "Function:script:$Name" ([scriptblock]::Create($Source))
            }
        }
    }
}
