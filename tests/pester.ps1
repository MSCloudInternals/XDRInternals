param (
    $TestGeneral = $true,
    $TestFunctions = $true,
    [string[]]$ExcludeTag = @(),
    [ValidateSet('None', 'Normal', 'Detailed', 'Diagnostic')]
    [Alias('Show')]
    $Output = 'None',
    [string[]]$Include = @('*'),
    [string[]]$Exclude = @()
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/helpers/Xdr.Pester.ps1"

$global:testroot = $PSScriptRoot
$global:__pester_data = @{}
$manifestPath = Join-Path $PSScriptRoot '../XDRInternals/XDRInternals.psd1'

# Resolve the selection before execution so a typo cannot hide behind a passing file.
$candidates = @(
    if ($TestGeneral) {
        foreach ($directory in 'general', 'build') {
            Get-ChildItem -LiteralPath "$PSScriptRoot/$directory" -File | Where-Object Name -like '*.Tests.ps1'
        }
    }
    if ($TestFunctions) {
        Get-ChildItem -LiteralPath "$PSScriptRoot/functions" -File -Recurse | Where-Object Name -like '*Tests.ps1'
    }
)
foreach ($pattern in $Include) {
    if (-not ($candidates.Name -like $pattern)) {
        throw "No offline test file matched '$pattern'."
    }
}
$files = @(foreach ($file in $candidates) {
    if (-not ($Include | Where-Object { $file.Name -like $_ })) { continue }
    if ($Exclude | Where-Object { $file.Name -like $_ }) { continue }
    $file
})
if (!$files.Count) { throw 'No offline test files selected.' }
$duplicates = $files | Group-Object BaseName | Where-Object Count -gt 1
if ($duplicates) { throw "Duplicate test report names: $($duplicates.Name -join ', ')" }

$reportDirectory = New-Item -Path "$PSScriptRoot/../TestResults" -ItemType Directory -Force
$config = New-XdrFileTestConfiguration
$config.Output.Verbosity = $Output
if ($ExcludeTag.Count) { $config.Filter.ExcludeTag = $ExcludeTag }

# These files inspect source or perform their own clean import. Match full paths
# so a functional suite with the same name still gets a fresh module.
$noPreload = @(
    Join-Path $PSScriptRoot 'general/FileIntegrity.Tests.ps1'
    Join-Path $PSScriptRoot 'general/InfrastructureRoutes.Tests.ps1'
    Join-Path $PSScriptRoot 'general/Manifest.Tests.ps1'
    Join-Path $PSScriptRoot 'general/PSScriptAnalyzer.Tests.ps1'
)

$passed = $skipped = $filtered = 0
$failures = [System.Collections.Generic.List[string]]::new()
foreach ($file in $files) {
    Write-Host "Executing $($file.Name)"
    Remove-Module XDRInternals -ErrorAction Ignore
    if (!$noPreload.Contains($file.FullName)) {
        Import-Module $manifestPath -Force
    }

    $config.TestResult.OutputPath = Join-Path $reportDirectory.FullName "TEST-$($file.BaseName).xml"
    # Pester treats Run.Path as a wildcard even after file selection.
    $config.Run.Path = [System.Management.Automation.WildcardPattern]::Escape($file.FullName)
    $result = Invoke-Pester -Configuration $config
    if ($null -eq $result) { throw "Pester returned no result for $($file.Name)." }

    $passed += $result.PassedCount
    $skipped += $result.SkippedCount
    $unexpected = @($result.NotRun | Where-Object ShouldRun).Count
    $filtered += $result.NotRunCount - $unexpected
    $diagnostics = @($result.FailedContainers) + @($result.FailedBlocks) + @($result.Failed) +
        @($result.Inconclusive) + @($result.Skipped)
    foreach ($item in $diagnostics) {
        Write-Host "$($file.Name) $($item.Result) $($item.ExpandedPath) $($item.ErrorRecord.DisplayErrorMessage)"
    }

    # A setup failure can also fail its child tests. Keep the counts separate.
    if ($result.Result -ne 'Passed' -or $result.FailedCount -or $result.FailedContainersCount -or
        $result.FailedBlocksCount -or $result.InconclusiveCount -or $unexpected) {
        $failures.Add("$($file.Name): $($result.FailedCount) failed tests, $($result.FailedBlocksCount) failed blocks, $($result.FailedContainersCount) failed containers, $($result.InconclusiveCount) inconclusive, $unexpected unexpectedly not run.")
    } elseif (!$result.PassedCount) {
        $failures.Add("No tests passed in $($file.Name).")
    }
}

$global:__pester_data.ScriptAnalyzer | Out-Host
Write-Host "Offline tests in $($files.Count) files: $passed passed, $skipped skipped, $filtered filtered."
if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
