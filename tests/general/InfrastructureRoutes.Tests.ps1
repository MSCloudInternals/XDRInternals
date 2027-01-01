BeforeAll {
    . (Join-Path $PSScriptRoot '../helpers/Xdr.InfrastructureRoutes.ps1')
    $exceptions = Import-PowerShellDataFile (Join-Path $PSScriptRoot '../helpers/InfrastructureRoutes.psd1')
    $index = & (Join-Path $PSScriptRoot '../helpers/Xdr.PortalFunctionIndex.ps1')
    $scripts = @{}
    foreach ($ast in $index.Scripts) {
        $file = [IO.Path]::GetFileName($ast.Extent.File)
        if ($file -in 'PortalTransport.ps1', 'Cache.ps1') { $scripts.Add($file, $ast) }
    }

    function Read-RouteFixture {
        param($Code, $File = 'PortalTransport.ps1')
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($Code, $File, [ref]$null, [ref]$errors)
        $errors | Should -BeNullOrEmpty
        $ast
    }
}

Describe 'Product routes in shared infrastructure' {
    It 'checks both shared files and restricts exceptions to covered transport functions' {
        $scripts.Count | Should -Be 2
        $exceptions.Count | Should -Be 3
        foreach ($entry in $exceptions.Values) {
            $entry.File | Should -BeExactly 'PortalTransport.ps1'
            foreach ($field in 'Owner', 'Reason', 'RetireWhen', 'Test') {
                [string]::IsNullOrWhiteSpace($entry[$field]) | Should -BeFalse -Because "$field is required"
            }
            Test-Path -LiteralPath (Join-Path $PSScriptRoot "../functions/$($entry.Test)") -PathType Leaf | Should -BeTrue
        }
        $issues = foreach ($ast in $scripts.Values) { Find-XdrInfrastructureRoute $ast $exceptions }
        ($issues -join [Environment]::NewLine) | Should -BeNullOrEmpty
    }

    It 'identifies the existing product logic without the <Name> exception' -ForEach @(
        @{ Name = 'Get-XdrPostureCatalog'; Marker = '/oversight/metrics' }
        @{ Name = 'Invoke-XdrPaginatedPortalRequest'; Marker = 'TVM API paging diagnostic' }
        @{ Name = 'Get-XdrEndpointFeatureConfiguration'; Marker = '/apiproxy/mtp/settings/' }
    ) {
        $reduced = $exceptions.Clone()
        $reduced.Remove($Name)
        $issues = Find-XdrInfrastructureRoute $scripts['PortalTransport.ps1'] $reduced
        ($issues -join [Environment]::NewLine) | Should -Match "PortalTransport\.ps1:\d+ $Name contains .*$Marker"
    }

    It 'reports <Case> with the file, line, owner and route' -ForEach @(
        @{ Case = 'inline default'; Code = 'function Read-Data($p="/settings") {}'; Name = 'Read-Data'; Route = '/settings' }
        @{ Case = 'literal splat'; Code = 'function Read-Data { $s=@{ Path="/api/alerts" }; Read-Item @s }'; Name = 'Read-Data'; Route = '/api/alerts' }
        @{ Case = 'interpolation'; Code = 'function Read-Data { "$base/settings/$id" }'; Name = 'Read-Data'; Route = '/settings/' }
        @{ Case = 'variable segment'; Code = 'function Read-Data { "/$service/settings" }'; Name = 'Read-Data'; Route = '/settings' }
        @{ Case = 'multiple segments'; Code = 'function Read-Data { Send-Item -Uri "$base/$service/$version/settings" }'; Name = 'Read-Data'; Route = '/settings' }
        @{ Case = 'interpolated splat'; Code = 'function Read-Data { $s=@{ Path="/$service/$version/oversight/metrics" }; Send-Item @s }'; Name = 'Read-Data'; Route = '/oversight/metrics' }
        @{ Case = 'origin expression'; Code = 'function Read-Data { "$($base.TrimEnd("/"))/settings" }'; Name = 'Read-Data'; Route = '/settings' }
        @{ Case = 'variable scheme'; Code = 'function Read-Data { "${scheme}://$server/oversight/metrics" }'; Name = 'Read-Data'; Route = '/oversight/metrics' }
        @{ Case = 'variable port'; Code = 'function Read-Data { "${base}:$port/oversight/metrics" }'; Name = 'Read-Data'; Route = '/oversight/metrics' }
        @{ Case = 'absolute URI'; Code = 'function Read-Data { "https://example.invalid/settings" }'; Name = 'Read-Data'; Route = '/settings' }
        @{ Case = 'nested callback'; Code = 'function Read-Data { & { "/apiproxy/mtp/settings/$id" } }'; Name = 'Read-Data'; Route = '/apiproxy/' }
        @{ Case = 'script scope'; Code = '$path = "/inventory"'; Name = '<script>'; Route = '/inventory' }
    ) {
        foreach ($file in $scripts.Keys) {
            $issues = @(Find-XdrInfrastructureRoute (Read-RouteFixture $Code $file) @{})
            $issues.Count | Should -Be 1
            $issues[0] | Should -BeLike "${file}:1 $Name contains product route *$Route*"
        }
    }

    It 'permits forwarding, protocol constants, ordinary lookups and routes in feature files' {
        $code = {
            function Send-Data($path) {
                $map = @{ 1 = "application/json" }
                $headers = @{ Accept = "$accept, application/json" }
                Write-Verbose "$method returned application/json"
                Send-Item -Uri "https://${server}?format=application/json"
                Send-Item -Uri "https://${server}#foo/bar"
                Send-Item -Uri "$base/$path" -Type $map[1] -Headers $headers
            }
        }
        foreach ($file in $scripts.Keys) {
            Find-XdrInfrastructureRoute (Read-RouteFixture $code.ToString() $file) @{} | Should -BeNullOrEmpty
        }
        $feature = Read-RouteFixture 'function Read-Data { "/apiproxy/mtp/settings" }' 'Settings.ps1'
        Find-XdrInfrastructureRoute $feature @{} | Should -BeNullOrEmpty
    }

    It 'locks the declaration including parameters and rejects stale exceptions' {
        $code = 'function Read-Data($p="/settings") { $p }'
        $ast = Read-RouteFixture $code
        $policy = @{ 'Read-Data' = @{ File = 'PortalTransport.ps1'; Digest = Get-XdrDeclarationDigest $ast.EndBlock.Statements[0] } }
        $formatted = Read-RouteFixture 'function Read-Data( $p = "/settings" ) { <# comment #> $p }'
        Find-XdrInfrastructureRoute $formatted $policy | Should -BeNullOrEmpty
        foreach ($change in $code.Replace('/settings', '/other'), $code.Replace('{ $p }', '{ if ($p) { $p } }')) {
            $issues = @(Find-XdrInfrastructureRoute (Read-RouteFixture $change) $policy)
            $issues | Should -Contain "PortalTransport.ps1: changed declaration for route exception 'Read-Data'"
        }
        Find-XdrInfrastructureRoute (Read-RouteFixture '') $policy |
            Should -BeExactly "PortalTransport.ps1: expected one declaration for route exception 'Read-Data'"
        Find-XdrInfrastructureRoute (Read-RouteFixture $code 'Cache.ps1') $policy |
            Should -BeLike 'Cache.ps1:1 Read-Data contains product route *'
    }
}
