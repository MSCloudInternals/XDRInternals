Describe 'Offline validation runner' {
    BeforeAll {
        $fixture = Join-Path $TestDrive 'fixture'
        foreach ($directory in 'tests/helpers', 'tests/general', 'tests/build', 'tests/functions/nested', 'XDRInternals') {
            $null = New-Item -ItemType Directory -Force -Path (Join-Path $fixture $directory)
        }
        Copy-Item "$PSScriptRoot/../helpers/Xdr.Pester.ps1" "$fixture/tests/helpers/"
        Copy-Item "$PSScriptRoot/../pester.ps1" "$fixture/tests/"
        Set-Content "$fixture/XDRInternals/XDRInternals.psm1" @'
function Get-PrivateValue { $script:value }
function Get-FixtureValue { Get-PrivateValue }
function Set-FixtureValue { $script:value = 1 }
'@
        Set-Content "$fixture/XDRInternals/XDRInternals.psd1" @'
@{
    ModuleVersion = '1.0'
    RootModule = 'XDRInternals.psm1'
    FunctionsToExport = 'Get-FixtureValue', 'Set-FixtureValue'
}
'@
        Set-Content "$fixture/tests/general/Good.Tests.ps1" @'
Describe 'control' {
    It 'uses the required test version' { (Get-Module Pester).Version.ToString() | Should -Be '6.2.0' }
}
'@
        Set-Content "$fixture/run.ps1" @'
param($Selection)
& "$PSScriptRoot/tests/pester.ps1" -Include ($Selection.Split(',')) -ExcludeTag 'Omit' -Exclude 'Excluded*'
'@
        Set-Content "$fixture/tests/build/Excluded.Tests.ps1" 'throw "Excluded file ran"'
    }

    It '<Name>' -ForEach @(
        @{ Name = 'runs overlapping patterns once with accurate skip and filter counts'
           Selection = 'Good*,*.Tests.ps1'; Code = 0; Message = '2 passed, 1 skipped, 1 filtered'
           Body = 'Describe "valid" { It "ok" {}; It "skipped" -Skip {}; It "filtered" -Tag Omit { throw "filtered" } }' }
        @{ Name = 'names a missing selection even alongside a pass'
           Selection = 'Good*,Missing.Tests.ps1'; Code = 1; Message = 'Missing\.Tests\.ps1'; Body = '' }
        @{ Name = 'rejects a skipped file alongside a passing file'
           Selection = 'Good*,Case*'; Code = 1; Message = 'No tests passed.*Case'; Body = 'Describe "skip" { It "skip" -Skip {} }' }
        @{ Name = 'rejects an empty file alongside a passing file'
           Selection = 'Good*,Case*'; Code = 1; Message = 'No tests passed.*Case'; Body = '' }
        @{ Name = 'rejects an entirely filtered selection'
           Selection = 'Case*'; Code = 1; Message = 'No tests passed.*Case'; Body = 'Describe "filtered" { It "excluded" -Tag Omit {} }' }
        @{ Name = 'rejects an inconclusive case even with a passing neighbor'
           Selection = 'Good*,Case*'; Code = 1; Message = '1 inconclusive'; Body = 'Describe "mixed" { It "ok" {}; It "unknown" { Set-ItResult -Inconclusive } }' }
        @{ Name = 'preserves discovery diagnostics'
           Selection = 'Case*'; Code = 1; Message = 'discovery fixture'; Body = 'throw "discovery fixture"' }
        @{ Name = 'reports setup failure separately from the affected test'
           Selection = 'Case*'; Code = 1; Message = '1 failed block'; Body = 'Describe "setup" { BeforeAll { throw "setup fixture" }; It "blocked" {} }' }
        @{ Name = 'reports a cleanup failure after a pass'
           Selection = 'Good*,Case*'; Code = 1; Message = 'cleanup fixture'; Body = 'Describe "cleanup" { AfterAll { throw "cleanup fixture" }; It "ok" {} }' }
        @{ Name = 'reports a failed assertion alongside a passing file'
           Selection = 'Good*,Case*'; Code = 1; Message = '1 failed test'; Body = 'Describe "assertion" { It "fails" { 1 | Should -Be 2 } }' }
    ) {
        Set-Content "$fixture/tests/functions/nested/Case.Tests.ps1" $Body
        $PSNativeCommandUseErrorActionPreference = $false
        $result = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File "$fixture/run.ps1" $Selection 2>&1
        $LASTEXITCODE | Should -Be $Code -Because ($result -join ' ')
        ($result -join ' ') | Should -Match $Message
        if ($Code -eq 0) {
            ($result -join ' ') | Should -Match 'PowerShell .*Pester 6\.2\.0'
        }
    }

    It 'unloads the module for static checks and gives each functional file fresh manifest exports' {
        Set-Content "$fixture/tests/general/InfrastructureRoutes.Tests.ps1" @'
Describe 'static check' {
    It 'starts without a module' { Get-Module XDRInternals | Should -BeNullOrEmpty }
}
'@
        Set-Content "$fixture/mixed.ps1" @'
Import-Module "$PSScriptRoot/XDRInternals/XDRInternals.psd1"
& "$PSScriptRoot/tests/pester.ps1" -Include 'InfrastructureRoutes*', 'First*', 'FileIntegrity*'
'@
        # Identical suites make this independent of file ordering.
        foreach ($name in 'First', 'FileIntegrity') {
            Set-Content "$fixture/tests/functions/$name.Tests.ps1" @'
Describe 'module boundary' {
    It 'hides private commands' {
        Get-Command Get-PrivateValue -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
    }
    It 'starts clean and can change module state' {
        Get-FixtureValue | Should -BeNullOrEmpty
        Set-FixtureValue
        Get-FixtureValue | Should -Be 1
    }
}
'@
        }
        $PSNativeCommandUseErrorActionPreference = $false
        $result = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File "$fixture/mixed.ps1" 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($result -join ' ')
        ($result -join ' ') | Should -Match '3 files: 5 passed'
    }

    It 'does not credit an inherited <Source> when the selected file has no passes' -ForEach @(
        @{ Source = 'Container' }
        @{ Source = 'ScriptBlock' }
    ) {
        Set-Content "$fixture/tests/functions/nested/Case.Tests.ps1" 'Describe "selected" { It "skipped" -Skip {} }'
        Set-Content "$fixture/inherited-source.ps1" @'
param($Source)
Import-Module Pester -RequiredVersion 6.2.0
$PesterPreference = [PesterConfiguration]::Default
if ($Source -eq 'Container') {
    $PesterPreference.Run.Container = New-PesterContainer -Path "$PSScriptRoot/tests/general/Good.Tests.ps1"
} else {
    $PesterPreference.Run.ScriptBlock = { Describe 'unrelated' { It 'passes' {} } }
}
& "$PSScriptRoot/tests/pester.ps1" -Include 'Case*' -Exclude 'Good*'
'@
        $PSNativeCommandUseErrorActionPreference = $false
        $result = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File "$fixture/inherited-source.ps1" $Source 2>&1
        $LASTEXITCODE | Should -Be 1 -Because ($result -join ' ')
        ($result -join ' ') | Should -Match 'No tests passed in Case\.Tests\.ps1'
    }

    It 'respects inherited tag exclusions when no override is supplied' {
        Set-Content "$fixture/tests/functions/nested/Case.Tests.ps1" @'
Describe "inherited filters" {
    It "runs" {}
    It "excluded" -Tag Omit { throw "Ignored the inherited exclusion" }
}
'@
        Set-Content "$fixture/inherited.ps1" @'
Import-Module Pester -RequiredVersion 6.2.0
$PesterPreference = [PesterConfiguration]::Default
$PesterPreference.Filter.ExcludeTag = 'Omit'
& "$PSScriptRoot/tests/pester.ps1" -Include 'Case*'
'@
        $PSNativeCommandUseErrorActionPreference = $false
        $result = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File "$fixture/inherited.ps1" 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($result -join ' ')
        ($result -join ' ') | Should -Match '1 passed, 0 skipped, 1 filtered'
    }

    It 'executes a bracketed filename even when a wildcard neighbor passes' {
        Set-Content -LiteralPath "$fixture/tests/functions/Case1.Tests.ps1" -Value 'Describe "neighbor" { It "ok" {} }'
        Set-Content -LiteralPath "$fixture/tests/functions/Case[1].Tests.ps1" -Value 'Describe "literal" { It "fails" { throw "literal fixture" } }'
        $PSNativeCommandUseErrorActionPreference = $false
        $result = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File "$fixture/run.ps1" 'Case*' 2>&1
        $LASTEXITCODE | Should -Be 1 -Because ($result -join ' ')
        ($result -join ' ') | Should -Match 'literal fixture'
    }

    It 'reports all analyzer findings against the correct file alongside a passing neighbor' {
        Copy-Item "$PSScriptRoot/../general/PSScriptAnalyzer.Tests.ps1" "$fixture/tests/general/"
        $null = New-Item -ItemType Directory -Force "$fixture/XDRInternals/functions", "$fixture/XDRInternals/internal/functions"
        Set-Content -LiteralPath "$fixture/XDRInternals/functions/Case1.ps1" -Value 'Get-ChildItem .'
        Set-Content -LiteralPath "$fixture/XDRInternals/functions/Case[1].ps1" -Value @'
function Set-Widget {
    [CmdletBinding(SupportsShouldProcess)]
    param()
    gci .
}
'@
        $PSNativeCommandUseErrorActionPreference = $false
        $result = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File "$fixture/run.ps1" 'PSScriptAnalyzer.Tests.ps1' 2>&1
        $LASTEXITCODE | Should -Be 1 -Because ($result -join ' ')

        [xml]$report = Get-Content -Raw "$fixture/TestResults/TEST-PSScriptAnalyzer.Tests.xml"
        $cases = $report.SelectNodes('//test-case')
        $cases.Count | Should -Be 2
        ($cases | Where-Object name -like '*Case1.ps1*').result | Should -Be 'Success'
        $failed = $cases | Where-Object result -eq 'Failure'
        $failed.name | Should -Match 'Case\[1\]\.ps1'
        $failed.InnerText | Should -Match 'PSShouldProcess'
        $failed.InnerText | Should -Match 'PSAvoidUsingCmdletAliases at 4:5'
    }

    It 'rejects two files that would overwrite the same report' {
        Set-Content "$fixture/tests/build/Good.Tests.ps1" 'Describe "other" { It "ok" {} }'
        $PSNativeCommandUseErrorActionPreference = $false
        $result = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File "$fixture/run.ps1" 'Good.Tests.ps1' 2>&1
        $LASTEXITCODE | Should -Be 1
        ($result -join ' ') | Should -Match 'Duplicate test report names.*Good'
    }
}
