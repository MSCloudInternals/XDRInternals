Describe 'Shared infrastructure exception history' {
    BeforeAll {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.InfrastructureRoutes.ps1')
        $check = Join-Path $PSScriptRoot '../Test-InfrastructureExceptions.ps1'
        $repo = Join-Path $TestDrive 'history'
        $shared = Join-Path $repo 'XDRInternals/internal/functions'
        $policy = Join-Path $repo 'tests/helpers/InfrastructureRoutes.psd1'
        $transport = Join-Path $shared 'PortalTransport.ps1'
        $testFile = Join-Path $repo 'tests/functions/Feature.Tests.ps1'
        $null = New-Item -ItemType Directory $shared, (Split-Path $policy), (Split-Path $testFile) -Force
        & git -C $repo init -q
        if ($LASTEXITCODE) { throw 'Cannot initialize fixture repository' }

        # Each case starts from the same parent, independent of test order or the current branch.
        function Save-Revision {
            param([string]$Parent)
            & git -C $repo add -A
            if ($LASTEXITCODE) { throw 'Cannot stage fixture' }
            $tree = & git -C $repo write-tree
            if ($LASTEXITCODE) { throw 'Cannot write fixture tree' }
            $options = if ($Parent) { @('-p', $Parent) } else { @() }
            $commit = & git -C $repo -c user.name=Fixture -c user.email=fixture@example.invalid commit-tree $tree -m fixture @options
            if ($LASTEXITCODE) { throw 'Cannot save fixture commit' }
            $commit
        }

        function Set-Example {
            param([string]$Route = 'original')
            $code = "function Get-Example { '/$Route' }"
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$null, [ref]$null)
            $digest = Get-XdrDeclarationDigest $ast.EndBlock.Statements[0]
            Set-Content $transport $code
            Set-Content (Join-Path $shared 'Cache.ps1') '# neutral'
            Set-Content $testFile '# fixture'
            Set-Content $policy "@{ 'Get-Example' = @{ File='PortalTransport.ps1'; Owner='Feature'; Reason='Route'; RetireWhen='Move'; Test='Feature.Tests.ps1'; Digest='$digest' } }"
        }

        Set-Example
        $base = Save-Revision
    }

    BeforeEach {
        Set-Example
        Set-Content (Join-Path $shared 'Select-XdrByNamePattern.ps1') 'function Select-XdrByNamePattern {}'
        Set-Content (Join-Path $shared 'PortalSettings.ps1') 'function Get-XdrPortalSettingsObject {}'
    }

    It 'checks <FileName> on the head even when the ancestor predates it' -ForEach @(
        @{ FileName = 'Select-XdrByNamePattern.ps1'; Command = 'Select-XdrByNamePattern' }
        @{ FileName = 'PortalSettings.ps1'; Command = 'Get-XdrPortalSettingsObject' }
    ) {
        $path = Join-Path $shared $FileName
        Set-Content $path "function $Command { '/settings' }"
        $head = Save-Revision $base
        { & $check -Repository $repo -Base $base -Head $head } | Should -Throw "*${FileName}:1 $Command contains product route*"
        Remove-Item -LiteralPath $path
        $missing = Save-Revision $base
        { & $check -Repository $repo -Base $base -Head $missing } | Should -Throw "*Missing required file*$FileName*"
    }

    It 'accepts formatting and reordered fields and ignores uncommitted changes' {
        Set-Content $transport "function Get-Example { <# comment #>  '/original' }"
        Set-Content $policy (Get-Content $policy -Raw).Replace("Owner='Feature'; Reason='Route'", "Reason='Route'; Owner='Feature'")
        $head = Save-Revision $base
        Remove-Item -LiteralPath $policy
        & $check -Repository $repo -Base $base -Head $head
    }

    It 'compares the common ancestor even when the base advanced independently' {
        Set-Example 'base-only'
        $advanced = Save-Revision $base
        Set-Example
        $head = Save-Revision $base
        & $check -Repository $repo -Base $advanced -Head $head
    }

    It 'rejects a route change even with a matching replacement digest' {
        Set-Example 'replacement'
        $head = Save-Revision $base
        { & $check -Repository $repo -Base $base -Head $head } | Should -Throw '*Changed Digest*Get-Example*'
    }

    It 'rejects metadata changes without a source edit' {
        Set-Content $policy (Get-Content $policy -Raw).Replace("Owner='Feature'", "Owner='Other'")
        $head = Save-Revision $base
        { & $check -Repository $repo -Base $base -Head $head } | Should -Throw '*Changed Owner*Get-Example*'
    }

    It 'checks the declaration in each revision against its own policy' {
        Set-Content $transport "function Get-Example { '/drift' }"
        $broken = Save-Revision $base
        Set-Example
        $head = Save-Revision $broken
        { & $check -Repository $repo -Base $base -Head $broken } | Should -Throw "*$broken*changed declaration*Get-Example*"
        { & $check -Repository $repo -Base $broken -Head $head } | Should -Throw "*$broken*changed declaration*Get-Example*"
    }

    It 'requires the exception and operation to retire together and forbids adding them back' {
        Set-Content $policy '@{}'
        $exposed = Save-Revision $base
        { & $check -Repository $repo -Base $base -Head $exposed } | Should -Throw '*Get-Example contains product route*'
        Set-Content $transport 'function Get-Example {}'
        $retained = Save-Revision $base
        { & $check -Repository $repo -Base $base -Head $retained } | Should -Throw '*Get-Example still declared*'
        Set-Content $transport "function Get-Shared { [Alias('Get-Example')] param() }"
        $alias = Save-Revision $base
        { & $check -Repository $repo -Base $base -Head $alias } | Should -Throw '*Get-Example still declared*'
        Set-Content $transport '# moved'
        $moved = Save-Revision $base
        & $check -Repository $repo -Base $base -Head $moved
        Set-Example
        $added = Save-Revision $moved
        { & $check -Repository $repo -Base $moved -Head $added } | Should -Throw '*Added infrastructure exception*Get-Example*'
    }

    It 'rejects missing policy on either side' {
        Remove-Item -LiteralPath $policy
        $broken = Save-Revision $base
        Set-Example
        $head = Save-Revision $broken
        { & $check -Repository $repo -Base $base -Head $broken } | Should -Throw '*Missing required file*InfrastructureRoutes.psd1*'
        { & $check -Repository $repo -Base $broken -Head $head } | Should -Throw '*Missing required file*InfrastructureRoutes.psd1*'
    }

    It 'rejects a missing test or shared source' {
        Remove-Item -LiteralPath $testFile
        $head = Save-Revision $base
        { & $check -Repository $repo -Base $base -Head $head } | Should -Throw '*Missing test Feature.Tests.ps1*'
        Set-Example
        Remove-Item -LiteralPath $transport
        $head = Save-Revision $base
        { & $check -Repository $repo -Base $base -Head $head } | Should -Throw '*Missing required file*PortalTransport.ps1*'
    }

    It 'fails closed on missing history' {
        { & $check -Repository $repo -Base ('0' * 40) -Head $base } | Should -Throw '*common ancestor*'
    }
}
