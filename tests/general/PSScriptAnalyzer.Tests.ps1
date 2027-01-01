[CmdletBinding()]
param(
    [switch]$SkipTest,
    [string[]]$CommandPath = @(
        [WildcardPattern]::Escape("$PSScriptRoot/../../XDRInternals/functions")
        [WildcardPattern]::Escape("$PSScriptRoot/../../XDRInternals/internal/functions")
    )
)

if ($SkipTest) { return }

BeforeDiscovery {
    if ($null -ne $global:__pester_data) {
        $global:__pester_data.ScriptAnalyzer = [System.Collections.Generic.List[object]]::new()
    }
    $moduleRoot = Join-Path $PSScriptRoot '../../XDRInternals'
    # Overlapping selections can return the same path. Distinct Unicode file names must stay distinct.
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $scripts = Get-ChildItem -Path $CommandPath -Recurse -File -ErrorAction Stop
    $commandFiles = foreach ($file in $scripts) {
        if ($file.Name -notlike '*.ps1' -or !$seen.Add($file.FullName)) { continue }
        @{
            Name = [IO.Path]::GetRelativePath($moduleRoot, $file.FullName)
            FullName = $file.FullName
        }
    }
    if (!$commandFiles) { throw 'No command scripts found for analysis.' }
}

Describe 'PowerShell static analysis' {
    It '<Name> has no analyzer findings' -ForEach $commandFiles {
        # FileIntegrity checks trailing spaces on nonblank lines.
        $path = [WildcardPattern]::Escape($FullName)
        $issues = Invoke-ScriptAnalyzer -Path $path -ExcludeRule PSAvoidTrailingWhitespace -ErrorAction Stop
        $messages = foreach ($issue in $issues) {
            if ($null -ne $global:__pester_data) { $global:__pester_data.ScriptAnalyzer.Add($issue) }
            "$($issue.RuleName) at $($issue.Line):$($issue.Column) [$($issue.Severity)] $($issue.Message)"
        }
        ($messages -join [Environment]::NewLine) | Should -BeNullOrEmpty
    }
}
