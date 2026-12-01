Describe 'vsts-build staging' {
    BeforeAll {
        $buildScript = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'build/vsts-build.ps1'
    }

    BeforeEach {
        $workingDirectory = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $workingDirectory
        $publishRoot = Join-Path $workingDirectory 'publish'
    }

    It 'isolates consecutive builds and preserves existing staging' {
        $source = New-Item -ItemType Directory -Path (Join-Path $workingDirectory 'XDRInternals')
        $legacy = New-Item -ItemType Directory -Path (Join-Path $publishRoot 'XDRInternals') -Force
        Set-Content -LiteralPath (Join-Path $legacy.FullName 'Legacy.ps1') -Value '# Legacy stage'
        Set-Content -LiteralPath (Join-Path $source.FullName 'Removed.ps1') -Value '# First build only'
        $moduleFile = Join-Path $source.FullName 'XDRInternals.psm1'
        Set-Content -LiteralPath $moduleFile -Value '# First build'

        & $buildScript -WorkingDirectory $workingDirectory -SkipPublish
        $first = @(Get-ChildItem -LiteralPath $publishRoot -Directory | Where-Object Name -ne 'XDRInternals')
        $first.Count | Should -Be 1
        Test-Path -LiteralPath (Join-Path $first[0].FullName 'XDRInternals/Removed.ps1') | Should -BeTrue

        Remove-Item -LiteralPath (Join-Path $source.FullName 'Removed.ps1')
        Set-Content -LiteralPath $moduleFile -Value '# Second build'
        & $buildScript -WorkingDirectory $workingDirectory -SkipPublish
        $second = @(Get-ChildItem -LiteralPath $publishRoot -Directory |
            Where-Object Name -NotIn @('XDRInternals', $first[0].Name))
        $second.Count | Should -Be 1
        $secondModule = Join-Path $second[0].FullName 'XDRInternals'
        Get-Content -LiteralPath (Join-Path $secondModule 'XDRInternals.psm1') | Should -Be '# Second build'
        Test-Path -LiteralPath (Join-Path $secondModule 'Removed.ps1') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $secondModule 'Legacy.ps1') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $first[0].FullName 'XDRInternals/Removed.ps1') | Should -BeTrue
        Get-Content -LiteralPath (Join-Path $legacy.FullName 'Legacy.ps1') | Should -Be '# Legacy stage'
    }

    It 'terminates when the source cannot be copied' {
        {
            $ErrorActionPreference = 'Continue'
            & $buildScript -WorkingDirectory $workingDirectory -SkipPublish
        } | Should -Throw '*XDRInternals*' -ErrorId 'PathNotFound,Microsoft.PowerShell.Commands.CopyItemCommand'
    }

    It 'terminates when the publish directory cannot be created' {
        Set-Content -LiteralPath $publishRoot -Value 'Existing file'
        {
            $ErrorActionPreference = 'Continue'
            & $buildScript -WorkingDirectory $workingDirectory -SkipPublish
        } | Should -Throw -ErrorId '*,Microsoft.PowerShell.Commands.NewItemCommand'
        Get-Content -LiteralPath $publishRoot | Should -Be 'Existing file'
    }
}
