param (
    [string]
    $Repository = 'PSGallery'
)

# Skip if running in GitHub Actions to avoid conflicts
if ($env:GITHUB_ACTIONS -eq 'true') {
    Write-Host "Skipping prerequisite installation in GitHub Actions environment." -ForegroundColor Yellow
    return
}

$modules = [ordered]@{
    Pester = @('Pester')
    PSScriptAnalyzer = @('PSScriptAnalyzer')
}

$data = Import-PowerShellDataFile -LiteralPath "$PSScriptRoot\..\XDRInternals\XDRInternals.psd1" -ErrorAction Stop
foreach ($dependency in $data['RequiredModules']) {
    if ($dependency -is [string]) {
        if (-not $modules.Contains($dependency)) {
            $modules[$dependency] = @($dependency)
        }
        continue
    }

    try {
        $specification = [Microsoft.PowerShell.Commands.ModuleSpecification]::new($dependency)
    } catch {
        throw
    }
    $name = $specification.Name
    # Replace a name-only entry with the first manifest specification for that name.
    if (-not $modules.Contains($name) -or $modules[$name][0] -is [string]) {
        $modules[$name] = @()
    }
    $modules[$name] += $specification
}

foreach ($name in $modules.psbase.Keys) {
    foreach ($module in $modules[$name]) {
        $installParameters = @{}
        $importParameters = @{ Name = $name }
        if ($module -is [Microsoft.PowerShell.Commands.ModuleSpecification]) {
            if ($module.Version) { $installParameters.MinimumVersion = $module.Version.ToString() }
            if ($module.MaximumVersion) {
                # The property setter parses the manifest maximum, including wildcards.
                $versionParser = [Microsoft.PowerShell.Commands.ImportModuleCommand]::new()
                $versionParser.MaximumVersion = $module.MaximumVersion
                $installParameters.MaximumVersion = $versionParser.MaximumVersion
            }
            if ($module.RequiredVersion) { $installParameters.RequiredVersion = $module.RequiredVersion.ToString() }
            $importParameters = @{ FullyQualifiedName = $module }
        }

        Write-Host "Installing $name" -ForegroundColor Cyan
        Install-Module -Name $name -Force -Repository $Repository @installParameters -ErrorAction Stop
        Import-Module @importParameters -Force -PassThru -ErrorAction Stop
    }
}
