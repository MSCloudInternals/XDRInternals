Describe 'Live validation runner' {
    BeforeAll {
        $shellName = if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' }
        $shellPath = Join-Path $PSHOME $shellName
        $sourceTests = Split-Path $PSScriptRoot
        $fixture = Join-Path $TestDrive 'fixture'
        foreach ($directory in 'tests/live', 'tests/helpers', 'XDRInternals') {
            $null = New-Item -ItemType Directory -Force -Path (Join-Path $fixture $directory)
        }
        Copy-Item "$PSScriptRoot/../helpers/Xdr.Pester.ps1" "$fixture/tests/helpers/"
        Copy-Item "$sourceTests/pester.live.ps1" "$fixture/tests/"
        Copy-Item "$sourceTests/helpers/Xdr.TestHelpers.ps1" "$fixture/tests/helpers/"
        Set-Content "$fixture/XDRInternals/XDRInternals.psm1" '# Isolated runner fixture.'
        Set-Content "$fixture/XDRInternals/XDRInternals.psd1" "@{ ModuleVersion = '1.0' }"
        Set-Content "$fixture/lab.json" '{"liveTests":{"enabled":true}}'
        Set-Content "$fixture/invoke.ps1" @'
param($Include, $Mode, $PesterVersion)
Import-Module Pester -RequiredVersion $PesterVersion -ErrorAction Stop
$ErrorActionPreference = 'Stop'
$env:XDRINTERNALS_TEST_CONFIG_PATH = 'previous.json'
$env:XDRINTERNALS_ENABLE_LIVE_TESTS = 'false'
$env:XDRINTERNALS_ENABLE_MUTATION_TESTS = $null
$arguments = @{ Include = $Include; LiveConfigurationPath = "$PSScriptRoot/lab.json" }
if ($Mode -eq 'switch') {
    $arguments.EnableLiveTests = $true
    $arguments.EnableMutationTests = $true
}
if ($Mode -eq 'environment') {
    $env:XDRINTERNALS_ENABLE_LIVE_TESTS = 'yes'
    $env:XDRINTERNALS_ENABLE_MUTATION_TESTS = 'on'
    $arguments.EnableMutationTests = $true
}
if ($Mode -eq 'settings') {
    $env:XDRINTERNALS_ENABLE_LIVE_TESTS = $null
}
if ($Mode -eq 'inherited') {
    $PesterPreference = [PesterConfiguration]::Default
    $PesterPreference.Run.ScriptBlock = { Describe 'unrelated' { It 'passes' {} } }
    $arguments.EnableLiveTests = $true
}
$previousMutation = $env:XDRINTERNALS_ENABLE_MUTATION_TESTS
$previousLive = $env:XDRINTERNALS_ENABLE_LIVE_TESTS
try {
    & "$PSScriptRoot/tests/pester.live.ps1" @arguments
} catch {
    Write-Host $_.Exception.Message
    exit 1
} finally {
    if ($env:XDRINTERNALS_TEST_CONFIG_PATH -cne 'previous.json' -or
        $env:XDRINTERNALS_ENABLE_LIVE_TESTS -cne $previousLive -or
        $env:XDRINTERNALS_ENABLE_MUTATION_TESTS -cne $previousMutation) {
        Write-Host 'The runner leaked its environment changes.'
        exit 2
    }
}
'@
    }

    It '<Name>' -ForEach @(
        @{ Name = 'passes an executed test with active opt-ins'; TestBody = 'Describe "checks" { It "runs" { $env:XDRINTERNALS_ENABLE_MUTATION_TESTS | Should -Be true } }'; Mode = 'switch'; Include = 'Fixture.Tests.ps1'; Code = 0; Message = '1 passed' }
        @{ Name = 'honors existing live opt-in and restores an overridden mutation opt-in'; TestBody = 'Describe "checks" { It "runs" { $env:XDRINTERNALS_ENABLE_MUTATION_TESTS | Should -Be true } }'; Mode = 'environment'; Include = 'Fixture.Tests.ps1'; Code = 0; Message = '1 passed' }
        @{ Name = 'reports disabled mode separately'; TestBody = ''; Mode = 'disabled'; Include = 'Fixture.Tests.ps1'; Code = 0; Message = 'Live validation is disabled' }
        @{ Name = 'rejects unmatched include with settings opt-in'; TestBody = ''; Mode = 'settings'; Include = 'unmatched'; Code = 1; Message = 'No live tests passed' }
        @{ Name = 'rejects an empty container'; TestBody = ''; Mode = 'switch'; Include = 'Fixture.Tests.ps1'; Code = 1; Message = 'No live tests passed' }
        @{ Name = 'rejects a pass from an inherited script block'; TestBody = 'Describe "checks" { It "skips" -Skip {} }'; Mode = 'inherited'; Include = 'Fixture.Tests.ps1'; Code = 1; Message = 'No live tests passed' }
        @{ Name = 'rejects entirely skipped execution'; TestBody = 'Describe "checks" { It "skips" -Skip {} }'; Mode = 'switch'; Include = 'Fixture.Tests.ps1'; Code = 1; Message = 'No live tests passed' }
        @{ Name = 'rejects a discovery authentication exception'; TestBody = 'throw "fixture authentication failed"'; Mode = 'switch'; Include = 'Fixture.Tests.ps1'; Code = 1; Message = '1 failed containers' }
        @{ Name = 'rejects a failed block even after a passing assertion'; TestBody = 'Describe "checks" { It "passes" { $true | Should -BeTrue }; AfterAll { throw "fixture cleanup failure" } }'; Mode = 'switch'; Include = 'Fixture.Tests.ps1'; Code = 1; Message = '1 failed blocks' }
        @{ Name = 'rejects a failed assertion'; TestBody = 'Describe "checks" { It "fails" { $true | Should -BeFalse } }'; Mode = 'switch'; Include = 'Fixture.Tests.ps1'; Code = 1; Message = '1 failed tests' }
    ) {
        if ($Mode -eq 'disabled') {
            Copy-Item "$sourceTests/live/PublicCmdlets.Live.Tests.ps1" "$fixture/tests/live/Fixture.Tests.ps1" -Force
        } else {
            Set-Content "$fixture/tests/live/Fixture.Tests.ps1" $TestBody
        }
        $result = & $shellPath -NoProfile -File "$fixture/invoke.ps1" $Include $Mode (Get-Module Pester).Version.ToString() 2>&1
        $LASTEXITCODE | Should -Be $Code
        ($result | Out-String) | Should -Match $Message
    }
}
