param (
	[string]$LiveConfigurationPath,

	[switch]$EnableLiveTests,

	[switch]$EnableMutationTests,
	
	[ValidateSet('None', 'Normal', 'Detailed', 'Diagnostic')]
	[Alias('Show')]
	$Output = "None",
	
	$Include = "*",
	
	$Exclude = ""
)

$ErrorActionPreference = 'Stop'
$previousConfiguration = $env:XDRINTERNALS_TEST_CONFIG_PATH
$previousLive = $env:XDRINTERNALS_ENABLE_LIVE_TESTS
$previousMutation = $env:XDRINTERNALS_ENABLE_MUTATION_TESTS

Write-Host "Starting Live Tests"
try {
    if ($LiveConfigurationPath) {
        $env:XDRINTERNALS_TEST_CONFIG_PATH = (Resolve-Path -LiteralPath $LiveConfigurationPath).Path
    }
    if ($EnableLiveTests) {
        $env:XDRINTERNALS_ENABLE_LIVE_TESTS = 'true'
    }
    if ($EnableMutationTests) {
        $env:XDRINTERNALS_ENABLE_MUTATION_TESTS = 'true'
    }

    $liveEnabled = & {
        . "$PSScriptRoot/helpers/Xdr.TestHelpers.ps1"
        [bool](Get-XdrTestSettings)['liveTests']['enabled']
    }

    Write-Host "Importing Module"

    $global:testroot = $PSScriptRoot
    $global:__pester_data = @{ }

    Remove-Module XDRInternals -ErrorAction Ignore
    Import-Module "$PSScriptRoot\..\XDRInternals\XDRInternals.psd1"
    Import-Module "$PSScriptRoot\..\XDRInternals\XDRInternals.psm1" -Force

    if (-not (Get-Module Pester)) {
        Import-Module Pester
    }

    Write-Host "Creating test result folder"
    $null = New-Item -Path "$PSScriptRoot\.." -Name TestResults -ItemType Directory -Force

    $totalFailed = 0
    $totalPassed = 0
    $totalSkipped = 0
    $failedBlocks = 0
    $failedContainers = 0

    $testresults = @()
    $config = [PesterConfiguration]::Default
    $config.TestResult.Enabled = $true

    Write-Host "Proceeding with live tests"
    foreach ($file in (Get-ChildItem "$PSScriptRoot\live" -Recurse -File | Where-Object Name -like "*Tests.ps1"))
    {
        if ($file.Name -notlike $Include) { continue }
        if ($file.Name -like $Exclude) { continue }

        Write-Host "  Executing $($file.Name)"
        $config.TestResult.OutputPath = Join-Path "$PSScriptRoot\..\TestResults" "TEST-$($file.BaseName).xml"
        $config.Run.Path = $file.FullName
        $config.Run.PassThru = $true
        $config.Output.Verbosity = $Output
        $results = Invoke-Pester -Configuration $config
        if ($null -eq $results) { throw "Pester returned no result for $($file.Name)." }
        foreach ($result in $results)
        {
            $totalPassed += $result.PassedCount
            $totalSkipped += $result.SkippedCount
            $failedContainers += $result.FailedContainersCount
            $failedBlocks += $result.FailedBlocksCount
            $totalFailed += $result.FailedCount
            $result.Tests | Where-Object Result -ne 'Passed' | ForEach-Object {
                $testresults += [pscustomobject]@{
                    Block    = $_.Block
                    Name     = "It $($_.Name)"
                    Result   = $_.Result
                    Message  = $_.ErrorRecord.DisplayErrorMessage
                }
            }
        }
    }

    $testresults | Sort-Object Block, Name, Result, Message | Format-List

    if ($totalFailed -gt 0 -or $failedBlocks -gt 0 -or $failedContainers -gt 0) {
        throw "Live validation failed ($totalFailed failed tests, $failedBlocks failed blocks, $failedContainers failed containers)."
    }

    if (-not $liveEnabled) {
        Write-Host 'Live validation is disabled.'
        return
    }
    if ($totalPassed -eq 0) {
        throw 'No live tests passed. Enabled validation requires at least one executed, passing test.'
    }
    Write-Host "Live validation completed ($totalPassed passed, $totalSkipped skipped)."
} finally {
    $env:XDRINTERNALS_TEST_CONFIG_PATH = $previousConfiguration
    $env:XDRINTERNALS_ENABLE_LIVE_TESTS = $previousLive
    $env:XDRINTERNALS_ENABLE_MUTATION_TESTS = $previousMutation
}
