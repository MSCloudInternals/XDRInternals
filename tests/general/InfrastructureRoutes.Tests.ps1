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
        $exceptions.Count | Should -Be 2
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
        @{ Name = 'Invoke-XdrPaginatedPortalRequest'; Marker = 'TVM API paging diagnostic' }
        @{ Name = 'Get-XdrEndpointFeatureConfiguration'; Marker = '/apiproxy/mtp/settings/' }
    ) {
        $reduced = $exceptions.Clone()
        $reduced.Remove($Name)
        $issues = Find-XdrInfrastructureRoute $scripts['PortalTransport.ps1'] $reduced
        ($issues -join [Environment]::NewLine) | Should -Match "PortalTransport\.ps1:\d+ $Name contains .*$Marker"
    }

    It 'keeps oversight catalog paging in Exposure Management' {
        $catalog = $index.Functions['Get-XdrPostureCatalog']
        $catalog.File | Should -BeExactly 'ExposureManagement.ps1'
        $issues = Find-XdrInfrastructureRoute (Read-RouteFixture $catalog.Ast.Extent.Text) $exceptions
        ($issues -join [Environment]::NewLine) | Should -Match 'PortalTransport\.ps1:\d+ Get-XdrPostureCatalog contains .*/oversight/metrics'
    }

    It 'keeps <Name> and its Preview route in feature code' -ForEach @(
        @{
            Name = 'Get-XdrPreviewFeatureSummary'
            Route = '/apiproxy/mtp/settings/GetPreviewExperienceSetting?context=MtpContext'
            Body = '$paths = [ordered]@{ "XDR+MDI" = "/apiproxy/mtp/settings/GetPreviewExperienceSetting?context=MtpContext" }'
        }
        @{
            Name = 'Invoke-XdrPreviewFeatureUpdate'
            Route = '/apiproxy/mcas/cas/api/v1/preview_features/update/'
            Body = 'if ($Service -eq "MDA") { $path = "/apiproxy/mcas/cas/api/v1/preview_features/update/" }'
        }
    ) {
        $code = "function $Name {`n$Body`n}"
        $issues = Find-XdrInfrastructureRoute (Read-RouteFixture $code) @{}
        $issues | Should -Contain "PortalTransport.ps1:2 $Name contains product route '$Route'"
        Find-XdrInfrastructureRoute (Read-RouteFixture $code 'PreviewFeatures.ps1') @{} | Should -BeNullOrEmpty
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

    It 'reports <Case> even without a literal route' -ForEach @(
        @{ Case = 'inline default'; Code = 'function Read-Data([string]$Service="MDE") {}'; Reason = "parameter 'Service'" }
        @{ Case = 'param block'; Code = 'function Read-Data { param($Product=("Alerts")) }'; Reason = "parameter 'Product'" }
        @{ Case = 'constrained input'; Code = 'function Read-Data { param([ValidateSet("MDE","MDA")]$Workload) }'; Reason = "parameter 'Workload'" }
        @{ Case = 'computed label'; Code = 'function Read-Data { switch ($Path) { ("al"+"erts") { 1 } } }'; Reason = "switch 'Path'" }
        @{ Case = 'predicate'; Code = 'function Read-Data { switch ($Area) { { $_ -eq $key } { 1 } } }'; Reason = "switch 'Area'" }
        @{ Case = 'normalized member'; Code = 'function Read-Data { switch ($request.Service.ToLowerInvariant()) { "mde" { 1 } } }'; Reason = "switch 'Service'" }
        @{ Case = 'quoted path'; Code = 'function Read-Data { switch ("$Path") { "alerts" { 1 } } }'; Reason = "switch 'Path'" }
        @{ Case = 'indexed input'; Code = 'function Read-Data { switch ($request["Area"]) { "Alerts" { 1 } } }'; Reason = "switch 'Area'" }
        @{ Case = 'trimmed path'; Code = 'function Read-Data { switch ($Path.TrimStart("/")) { "alerts" { 1 } } }'; Reason = "switch 'Path'" }
        @{ Case = 'chained methods'; Code = 'function Read-Data { switch ($Service.TrimEnd().ToLowerInvariant()) { "mde" { 1 } } }'; Reason = "switch 'Service'" }
        @{ Case = 'trimmed comparison'; Code = 'function Read-Data { if ($Product.TrimEnd() -ne "MDA") { 1 } }'; Reason = "comparison 'Product'" }
        @{ Case = 'interpolated member'; Code = 'function Read-Data { switch ("$($request.Service)") { "MDE" { 1 } } }'; Reason = "switch 'Service'" }
        @{ Case = 'scoped name'; Code = 'function Read-Data { switch -Regex ([string]$script:Feature) { "^A" { 1 } } }'; Reason = "switch 'Feature'" }
        @{ Case = 'comparison'; Code = 'function Read-Data { if ($Service -eq "MDA") { 1 } }'; Reason = "comparison 'Service'" }
        @{ Case = 'reversed comparison'; Code = 'function Read-Data { if (("Alerts") -cne ($request.Area)) { 1 } }'; Reason = "comparison 'Area'" }
    ) {
        foreach ($file in $scripts.Keys) {
            $issues = @(Find-XdrInfrastructureRoute (Read-RouteFixture $Code $file) @{})
            $issues.Count | Should -Be 1
            $issues[0] | Should -BeExactly "${file}:1 Read-Data contains product $Reason"
        }
        Find-XdrInfrastructureRoute (Read-RouteFixture $Code 'Settings.ps1') @{} | Should -BeNullOrEmpty
    }

    It 'permits caller-supplied selectors, numeric lookups and protocol switches' {
        $code = {
            function Send-Data($Service = "", $Path, $Area = $callerArea) {
                $headers = @{ Service = $Service; Area = $Area }
                switch ($name) { "Accept" { $headers.Accept = $value } }
                switch ($Path.Length) { 0 { return } }
                switch ($status) { 200 { return $map[1] } }
                if ($Service -eq "" -or $Service -ne $expected) { return }
                Send-Item -Path $Path -Headers $headers
            }
        }
        foreach ($file in $scripts.Keys) {
            Find-XdrInfrastructureRoute (Read-RouteFixture $code.ToString() $file) @{} | Should -BeNullOrEmpty
        }
    }

    It 'reports a concrete cache key supplied by <Case>' -ForEach @(
        @{ Case = 'name'; Code = 'Invoke-XdrPortalRead -Path $path -CacheKey Library' }
        @{ Case = 'position'; Code = 'Clear-XdrCache Library' }
        @{ Case = 'position after options'; Code = 'Get-XdrCache -ExactTenant -TenantId $tenant "Library"' }
        @{ Case = 'qualified command'; Code = "& 'XDRInternals\Set-XdrCache' Library 2 5" }
        @{ Case = 'colon'; Code = 'Clear-XdrCache -CacheKey:"Library"' }
        @{ Case = 'array'; Code = 'Invoke-XdrBoundPortalWrite -InvalidateCacheKeys @($key, "Library")' }
        @{ Case = 'list'; Code = 'Clear-XdrDeniedRead -EvictKeys $key,("Library")' }
        @{ Case = 'interpolation'; Code = 'Get-XdrCacheKey "Library_$id"' }
        @{ Case = 'literal splat'; Code = '$p = @{ CacheKey = "Library" }; Clear-XdrCache @p' }
        @{ Case = 'typed splat'; Code = '[hashtable]$p = @{ CacheKey = "Library" }; Clear-XdrCache @p' }
        @{ Case = 'attributed splat'; Code = '[ValidateNotNull()][hashtable]$p = @{ CacheKey = "Library" }; Clear-XdrCache @p' }
        @{ Case = 'explicit local target'; Code = '$local:p = @{ CacheKey = "Library" }; Clear-XdrCache @p' }
        @{ Case = 'explicit local splat'; Code = '$p = @{ CacheKey = "Library" }; Clear-XdrCache @local:p' }
        @{ Case = 'private local target'; Code = '$private:p = @{ CacheKey = "Library" }; Clear-XdrCache @p' }
        @{ Case = 'ordered splat'; Code = '$p = [ordered]@{ EvictKeys = @($key, "Library") }; Invoke-XdrPortalRead @p' }
    ) {
        foreach ($file in $scripts.Keys) {
            $source = "function Read-Data {`n$Code`n}"
            $issues = @(Find-XdrInfrastructureRoute (Read-RouteFixture $source $file) @{})
            $issues.Count | Should -Be 1
            $issues[0] | Should -BeExactly "${file}:2 Read-Data contains product cache key"
        }
        Find-XdrInfrastructureRoute (Read-RouteFixture $source 'Settings.ps1') @{} | Should -BeNullOrEmpty
    }

    It 'permits session keys, forwarded keys, ordinary data and unrelated splats' {
        $code = {
            function Read-Data {
                Get-XdrCache -CacheKey XdrTenantId
                Get-XdrCache XsrfToken
                Set-XdrCache -CacheKey $key "Library" 10
                Set-XdrCache "Library" 10 -CacheKey $key
                Clear-XdrDeniedRead -EvictKeys @($keys[1], "$key", "$($request.CacheKey)")
                $data = @{ CacheKey = 'Library' }
                Send-Item @data
                $p = @{ CacheKey = $key; Value = 'Library' }
                Set-XdrCache @p
                [hashtable]$data = @{ CacheKey = $key }
                Get-XdrCache @data
                $options = @{ CacheKey = 'Library' }
                $local:options = @{ CacheKey = $key }
                Clear-XdrCache @options
                $script:other = @{ CacheKey = 'Library' }
                Clear-XdrCache @local:other
            }
        }
        foreach ($file in $scripts.Keys) {
            Find-XdrInfrastructureRoute (Read-RouteFixture $code.ToString() $file) @{} | Should -BeNullOrEmpty
        }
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
