#Requires -Version 7.6

# Both test runners use Pester types. Load the same version in a clean process.
$pesterVersion = [version]'6.2.0'
if (Get-Module Pester | Where-Object Version -ne $pesterVersion) {
    throw "Start a fresh pwsh session to run tests with Pester $pesterVersion."
}
$pesterModule = Import-Module Pester -RequiredVersion $pesterVersion -PassThru -ErrorAction Stop
Write-Information -InformationAction Continue "PowerShell $($PSVersionTable.PSVersion), Pester $($pesterModule.Version)"
