Describe 'Build prerequisite installation' {
    BeforeAll {
        $sourceRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
        $null = New-Item -ItemType Directory -Path "$TestDrive/build", "$TestDrive/XDRInternals"
        $installer = "$TestDrive/build/vsts-prerequisites.ps1"
        $manifest = "$TestDrive/XDRInternals/XDRInternals.psd1"
        Copy-Item "$sourceRoot/build/vsts-prerequisites.ps1" $installer
    }

    BeforeEach {
        $previousGitHubActions = $env:GITHUB_ACTIONS
        $env:GITHUB_ACTIONS = 'false'
        Set-Content -LiteralPath $manifest -Value "@{ ModuleVersion = '1.0' }"
        Mock Install-Module {}
        Mock Import-Module {}
    }

    AfterEach {
        $env:GITHUB_ACTIONS = $previousGitHubActions
    }

    It 'installs and imports only the two default tools when RequiredModules is absent' {
        & $installer
        Should -Invoke Install-Module -Exactly 2 -Scope It
        Should -Invoke Import-Module -Exactly 2 -Scope It
        Should -Invoke Install-Module -Exactly 1 -Scope It -ParameterFilter { $Name -eq 'Pester' -and $RequiredVersion -eq '6.2.0' }
        Should -Invoke Import-Module -Exactly 1 -Scope It -ParameterFilter { $Name -eq 'Pester' -and $RequiredVersion -eq '6.2.0' }
        foreach ($tool in 'Pester', 'PSScriptAnalyzer') {
            Should -Invoke Install-Module -Exactly 1 -Scope It -ParameterFilter {
                $Name -eq $tool -and $Repository -eq 'PSGallery' -and -not $SkipPublisherCheck
            }
            Should -Invoke Import-Module -Exactly 1 -Scope It -ParameterFilter {
                $Name -eq $tool -and $PassThru
            }
        }
    }

    It 'installs string dependencies by name without repeating default tools' {
        Set-Content -LiteralPath $manifest -Value "@{ RequiredModules = @('pester', 'FixtureTools', 'fixturetools') }"

        & $installer -Repository FixtureRepository

        Should -Invoke Install-Module -Exactly 3 -Scope It
        Should -Invoke Install-Module -Exactly 1 -Scope It -ParameterFilter {
            $Name -eq 'FixtureTools' -and $Repository -eq 'FixtureRepository' -and
                -not ($MinimumVersion -or $MaximumVersion -or $RequiredVersion -or $SkipPublisherCheck)
        }
        Should -Invoke Import-Module -Exactly 1 -Scope It -ParameterFilter {
            $Name -eq 'FixtureTools' -and -not $FullyQualifiedName
        }
    }

    It 'installs and imports the default tools alongside a dependency named Keys' {
        Set-Content -LiteralPath $manifest -Value "@{ RequiredModules = 'Keys' }"

        & $installer

        Should -Invoke Install-Module -Exactly 3 -Scope It
        Should -Invoke Import-Module -Exactly 3 -Scope It
        foreach ($tool in 'Pester', 'PSScriptAnalyzer', 'Keys') {
            Should -Invoke Install-Module -Exactly 1 -Scope It -ParameterFilter { $Name -eq $tool }
            Should -Invoke Import-Module -Exactly 1 -Scope It -ParameterFilter { $Name -eq $tool }
        }
    }

    It 'uses native range and exact constraints and imports by module specification with GUID' {
        Set-Content -LiteralPath $manifest -Value @'
@{
    RequiredModules = @(
        'Pester'
        @{ ModuleName = 'pester'; ModuleVersion = '5.1'; MaximumVersion = '5.9'; GUID = '8ba46214-8190-437f-8905-255426c5bd76' }
        @{ ModuleName = 'FixtureExact'; RequiredVersion = '2.3.4' }
    )
}
'@

        & $installer -Repository FixtureRepository

        Should -Invoke Install-Module -Exactly 1 -Scope It -ParameterFilter { $Name -eq 'Pester' }
        Should -Invoke Install-Module -Exactly 1 -Scope It -ParameterFilter {
            $Name -eq 'Pester' -and $Repository -eq 'FixtureRepository' -and
                $MinimumVersion -eq '5.1' -and $MaximumVersion -eq '5.9' -and
                -not ($RequiredVersion -or $SkipPublisherCheck)
        }
        Should -Invoke Install-Module -Exactly 1 -Scope It -ParameterFilter {
            $Name -eq 'FixtureExact' -and $RequiredVersion -eq '2.3.4' -and
                -not ($MinimumVersion -or $MaximumVersion -or $SkipPublisherCheck)
        }
        Should -Invoke Import-Module -Exactly 0 -Scope It -ParameterFilter { $Name -eq 'Pester' }
        Should -Invoke Import-Module -Exactly 1 -Scope It -ParameterFilter {
            $FullyQualifiedName.Name -eq 'Pester' -and $FullyQualifiedName.Version -eq [version]'5.1' -and
                $FullyQualifiedName.MaximumVersion -eq '5.9' -and
                $FullyQualifiedName.Guid -eq [guid]'8ba46214-8190-437f-8905-255426c5bd76'
        }
        Should -Invoke Import-Module -Exactly 1 -Scope It -ParameterFilter {
            $FullyQualifiedName.Name -eq 'FixtureExact' -and $FullyQualifiedName.RequiredVersion -eq [version]'2.3.4'
        }
    }

    It 'rejects a wildcard maximum that PowerShell cannot represent before installing' {
        Set-Content -LiteralPath $manifest -Value "@{ RequiredModules = @{ ModuleName = 'FixtureTools'; MaximumVersion = '5.2*' } }"

        { & $installer } | Should -Throw
        Should -Invoke Install-Module -Exactly 0 -Scope It
    }

    It 'stops before installing when a later specification is invalid under the default error preference' {
        Set-Content -LiteralPath $manifest -Value @'
@{
    RequiredModules = @(
        @{ ModuleName = 'FixtureValid'; RequiredVersion = '1.0' }
        @{ ModuleName = 'FixtureInvalid'; UnexpectedKey = '2.0' }
    )
}
'@
        $probePath = Join-Path $TestDrive 'probe.ps1'
        Set-Content -LiteralPath $probePath -Value @'
$ErrorActionPreference = 'Continue'
function Install-Module {
    param($Name, [switch]$Force, $Repository, $RequiredVersion)
    Write-Output "INSTALL ATTEMPT: $Name"
}
function Import-Module {
    param($Name, [switch]$Force, [switch]$PassThru, $FullyQualifiedName)
    Write-Output "IMPORT ATTEMPT: $Name"
}
& "$PSScriptRoot/build/vsts-prerequisites.ps1"
'@

        $PSNativeCommandUseErrorActionPreference = $false
        $output = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File $probePath 2>&1
        $LASTEXITCODE | Should -Not -Be 0
        ($output -join "`n") | Should -Match 'UnexpectedKey'
        ($output -join "`n") | Should -Not -Match '(INSTALL|IMPORT) ATTEMPT:'
    }

    It 'installs with a numeric ceiling and imports with the original <Wildcard> ceiling' -ForEach @(
        @{ Wildcard = '*'; Ceiling = '999999999.999999999.999999999.999999999' }
        @{ Wildcard = '05.002.*'; Ceiling = '5.2.999999999.999999999' }
        @{ Wildcard = '5.1*'; Ceiling = '5.1999999999.999999999.999999999' }
    ) {
        Set-Content -LiteralPath $manifest -Value "@{ RequiredModules = @{ ModuleName = 'FixtureTools'; MaximumVersion = '$Wildcard' } }"

        & $installer

        Should -Invoke Install-Module -Exactly 1 -Scope It -ParameterFilter {
            $Name -eq 'FixtureTools' -and $MaximumVersion -eq $Ceiling
        }
        Should -Invoke Import-Module -Exactly 1 -Scope It -ParameterFilter {
            $FullyQualifiedName.Name -eq 'FixtureTools' -and $FullyQualifiedName.MaximumVersion -eq $Wildcard
        }
    }

    It 'stops before importing or installing another module if installation fails' {
        Mock Install-Module { Write-Error 'Fixture installation failed' }

        { & $installer } | Should -Throw '*Fixture installation failed*'

        Should -Invoke Install-Module -Exactly 1 -Scope It
        Should -Invoke Import-Module -Exactly 0 -Scope It
    }

    It 'stops before installing another module if import fails' {
        Mock Import-Module { Write-Error 'Fixture import failed' }

        { & $installer } | Should -Throw '*Fixture import failed*'

        Should -Invoke Install-Module -Exactly 1 -Scope It
        Should -Invoke Import-Module -Exactly 1 -Scope It
    }

    It 'uses preinstalled Pester in GitHub Actions when the required version is available' {
        $env:GITHUB_ACTIONS = 'true'
        Remove-Item -LiteralPath $manifest
        Mock Get-Module { [pscustomobject]@{ Version = [version]'6.2.0' } } -ParameterFilter { $ListAvailable -and $Name -eq 'Pester' }

        & $installer

        Should -Invoke Install-Module -Exactly 0 -Scope It
        Should -Invoke Import-Module -Exactly 0 -Scope It
    }

    It 'installs just the missing Pester version on a hosted runner' {
        $env:GITHUB_ACTIONS = 'true'
        Mock Get-Module { [pscustomobject]@{ Version = [version]'6.1.0' } } -ParameterFilter { $ListAvailable -and $Name -eq 'Pester' }

        & $installer -Repository FixtureRepository

        Should -Invoke Install-Module -Exactly 1 -Scope It
        Should -Invoke Install-Module -Exactly 1 -Scope It -ParameterFilter {
            $Name -eq 'Pester' -and $RequiredVersion -eq '6.2.0' -and $Repository -eq 'FixtureRepository' -and $Scope -eq 'CurrentUser'
        }
    }
}
