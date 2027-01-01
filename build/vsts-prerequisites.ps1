param (
    [string]
    $Repository = 'PSGallery'
)

$pesterVersion = '6.2.0'

# Hosted runners supply the other build tools. A different Pester may be preinstalled.
if ($env:GITHUB_ACTIONS -eq 'true') {
    if (-not (Get-Module Pester -ListAvailable | Where-Object Version -eq ([version]$pesterVersion))) {
        Install-Module Pester -RequiredVersion $pesterVersion -Repository $Repository -Scope CurrentUser -Force -ErrorAction Stop
    }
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
        if ($module -is [string] -and $module -eq 'Pester') {
            $installParameters.RequiredVersion = $pesterVersion
            $importParameters.RequiredVersion = $pesterVersion
        }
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
