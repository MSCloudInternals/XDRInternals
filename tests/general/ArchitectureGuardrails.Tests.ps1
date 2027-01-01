Describe 'Public cmdlet architecture guardrails' {
    It 'defines exactly one script-scope function matching each public filename' {
        $publicFunctions = Join-Path $PSScriptRoot '../../XDRInternals/functions'
        $violations = foreach ($file in Get-ChildItem -LiteralPath $publicFunctions -Filter '*.ps1' -File -Recurse) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            $definitions = @($ast.FindAll({
                $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst]
            }, $false))
            if ($definitions.Count -ne 1 -or $definitions[0].Name -cne $file.BaseName) {
                '{0}: found [{1}]' -f $file.Name, ($definitions.Name -join ', ')
            }
        }
        $violations | Should -BeNullOrEmpty
    }

    It 'does not serialize function definitions through the Function drive' {
        $publicFunctions = Join-Path $PSScriptRoot '../../XDRInternals/functions'
        $violations = foreach ($file in Get-ChildItem -LiteralPath $publicFunctions -Filter '*.ps1' -File -Recurse) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            $ast.FindAll({
                param($node)

                if ($node -isnot [System.Management.Automation.Language.InvokeMemberExpressionAst] -or
                    $node.Member -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or
                    $node.Member.Value -ine 'ToString') {
                    return $false
                }

                $receiver = $node.Expression
                while ($receiver -is [System.Management.Automation.Language.ParenExpressionAst] -and
                    $receiver.Pipeline -is [System.Management.Automation.Language.PipelineAst]) {
                    $receiver = $receiver.Pipeline.GetPureExpression()
                }
                $receiver -is [System.Management.Automation.Language.VariableExpressionAst] -and
                    $receiver.VariablePath.DriveName -ieq 'function'
            }, $true) | ForEach-Object { '{0}:{1}: {2}' -f $file.FullName, $_.Extent.StartLineNumber, $_.Extent.Text }
        }
        $violations | Should -BeNullOrEmpty
    }

    It 'declares no hashtable output on public cmdlets' {
        $publicFunctions = Join-Path $PSScriptRoot '../../XDRInternals/functions'
        $violations = foreach ($file in Get-ChildItem -LiteralPath $publicFunctions -Filter '*.ps1' -File -Recurse) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            foreach ($function in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
                foreach ($attribute in $function.Body.ParamBlock.Attributes) {
                    if ($attribute.TypeName.GetReflectionAttributeType() -ne [OutputType]) { continue }
                    foreach ($argument in $attribute.PositionalArguments) {
                        $typeName = switch ($argument) {
                            { $_ -is [System.Management.Automation.Language.TypeExpressionAst] } { $_.TypeName.FullName }
                            { $_ -is [System.Management.Automation.Language.StringConstantExpressionAst] } { $_.Value }
                        }
                        if (-not $typeName) { continue }
                        $type = ([System.Management.Automation.PSTypeName]$typeName).Type
                        if ($null -eq $type) {
                            $type = ([System.Management.Automation.PSTypeName]"System.Management.Automation.$typeName").Type
                        }
                        while ($type.IsArray) { $type = $type.GetElementType() }
                        if ($type -in [System.Management.Automation.OrderedHashtable], [hashtable]) {
                            '{0}:{1}: {2}' -f $file.FullName, $attribute.Extent.StartLineNumber, $attribute.Extent.Text
                        }
                    }
                }
            }
        }
        $violations | Should -BeNullOrEmpty
    }

    It 'does not suppress pipeline enumeration in public getters' {
        $publicFunctions = Join-Path $PSScriptRoot '../../XDRInternals/functions'
        $violations = foreach ($file in Get-ChildItem -LiteralPath $publicFunctions -Filter 'Get-*.ps1' -File -Recurse) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            foreach ($function in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
                $function.Body.FindAll({
                    param($node)
                    if ($node -is [System.Management.Automation.Language.CommandAst] -and
                        $node.GetCommandName() -in 'Write-Output', 'Microsoft.PowerShell.Utility\Write-Output') {
                        return [bool]($node.CommandElements | Where-Object {
                            $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq 'NoEnumerate'
                        })
                    }

                    if ($node -isnot [System.Management.Automation.Language.PipelineAst] -or
                        ($node.Parent -isnot [System.Management.Automation.Language.NamedBlockAst] -and
                        $node.Parent -isnot [System.Management.Automation.Language.StatementBlockAst] -and
                        $node.Parent -isnot [System.Management.Automation.Language.ReturnStatementAst])) {
                        return $false
                    }
                    $expression = $node.GetPureExpression()
                    while ($expression -is [System.Management.Automation.Language.ParenExpressionAst] -and
                        $expression.Pipeline -is [System.Management.Automation.Language.PipelineAst]) {
                        $expression = $expression.Pipeline.GetPureExpression()
                    }
                    if ($expression -isnot [System.Management.Automation.Language.ArrayLiteralAst] -or $expression.Elements.Count -ne 1) {
                        return $false
                    }

                    # Branches inside assignments can preserve an array for local use.
                    for ($parent = $node.Parent; $null -ne $parent; $parent = $parent.Parent) {
                        if ($parent -is [System.Management.Automation.Language.ReturnStatementAst]) { return $true }
                        if ($parent -is [System.Management.Automation.Language.AssignmentStatementAst]) { return $false }
                    }
                    return $true
                }, $false) | ForEach-Object { '{0}:{1}: {2}' -f $file.FullName, $_.Extent.StartLineNumber, $_.Extent.Text }
            }
        }
        $violations | Should -BeNullOrEmpty
    }
}

Describe 'Portal function index' {
    BeforeAll {
        $indexScript = Join-Path $PSScriptRoot '../helpers/Xdr.PortalFunctionIndex.ps1'
        . (Join-Path $PSScriptRoot '../helpers/Xdr.PortalHttpDispatch.ps1')
    }

    BeforeEach {
        $root = Join-Path $TestDrive 'module'
        $null = New-Item -ItemType Directory -Force "$root/functions", "$root/internal/functions"
        $privateFile = Join-Path $root 'internal/functions/Shared.ps1'
        Set-Content "$root/functions/Get-Example.ps1" @'
function Get-Example {
    [Alias('Get-Alternate')]
    param()
    Get-Shared
}
'@
    }

    It 'indexes the loaded module functions and their aliases' {
        $index = & $indexScript
        $manifest = Join-Path $PSScriptRoot '../../XDRInternals/XDRInternals.psd1'
        $module = Import-Module $manifest -Scope Local -PassThru -ErrorAction Stop
        $names = & $module {
            Get-ChildItem Function:\ | Where-Object { $_.ScriptBlock.Module -eq $ExecutionContext.SessionState.Module } |
                ForEach-Object Name
        }
        $aliases = & $module {
            Get-ChildItem Alias:\ | Where-Object { $_.Module -eq $ExecutionContext.SessionState.Module }
        }
        Compare-Object @($module.ExportedFunctions.Keys) $index.PublicNames | Should -BeNullOrEmpty
        Compare-Object ($names + $aliases.Name) @($index.Functions.Keys) | Should -BeNullOrEmpty
        foreach ($alias in $aliases) {
            $index.Functions[$alias.Name].Name | Should -BeExactly $alias.Definition
        }
    }

    It 'keeps local definitions out of the module index without hiding nested HTTP calls' {
        Set-Content $privateFile @'
function Get-Shared { 1 }
function Get-Other {
    function Get-Shared { 2 }
    function Invoke-Local { $client.GetAsync($uri) }
    Get-Shared
}
'@
        $index = & $indexScript -ModuleRoot $root
        $index.Functions['Get-Shared'].Ast.Body.Extent.Text | Should -BeExactly '{ 1 }'
        $index.Functions.ContainsKey('Invoke-Local') | Should -BeFalse
        $index.Functions['Get-Alternate'].Name | Should -BeExactly 'Get-Example'
        $index.PublicNames | Should -Be @('Get-Example')
        Find-XdrDotNetHttpViolation -Entry $index.Functions['Get-Other'] |
            Should -BeExactly 'Shared.ps1 line 4 uses unapproved .NET HTTP dispatch in Get-Other'
    }

    It 'detects HTTP calls inside a local function in an inline parameter default' {
        Set-Content $privateFile @'
function Get-Outer($item = $(
    function Invoke-Local { $client.GetAsync($uri) }
    Invoke-Local
)) { $item }
'@
        $index = & $indexScript -ModuleRoot $root
        $index.Functions.ContainsKey('Invoke-Local') | Should -BeFalse
        Find-XdrDotNetHttpViolation -Entry $index.Functions['Get-Outer'] |
            Should -BeExactly 'Shared.ps1 line 2 uses unapproved .NET HTTP dispatch in Get-Outer'
    }

    It 'rejects <Case> instead of depending on load order' -ForEach @(
        @{ Case = 'a duplicate function'; Code = "function Get-Shared {}`nfunction GET-SHARED {}"; Name = 'Get-Shared' }
        @{ Case = 'a public function collision'; Code = 'function Get-Example {}'; Name = 'Get-Example' }
        @{ Case = 'a public alias collision'; Code = 'function Get-Alternate {}'; Name = 'Get-Alternate' }
        @{ Case = 'a duplicate alias'; Code = "function Get-Other { [Alias('get-alternate')] param() }"; Name = 'Get-Alternate' }
    ) {
        Set-Content $privateFile $Code
        { & $indexScript -ModuleRoot $root } | Should -Throw -ExpectedMessage "*Duplicate*'$Name'*Shared.ps1:*"
    }

    It 'detects a duplicate alias declared via <_>' -ForEach @(
        'System.Management.Automation.Alias', 'System.Management.Automation.AliasAttribute',
        'Management.Automation.Alias', 'Management.Automation.AliasAttribute',
        'Automation.Alias', 'Automation.AliasAttribute'
    ) {
        Set-Content $privateFile "using namespace System.Management`nfunction Get-Other { [$_('Get-Alternate')] param() }"
        { & $indexScript -ModuleRoot $root } | Should -Throw -ExpectedMessage "*Duplicate*'Get-Alternate'*Shared.ps1:2*"
    }

    It 'rejects <Case> at the declaration' -ForEach @(
        @{ Case = 'a begin block definition'; Code = 'begin { function Get-Shared { function Invoke-Local {} } }' }
        @{ Case = 'a conditional definition'; Code = 'if ($flag) { function Get-Shared {} }' }
        @{ Case = 'a dynamically installed definition'; Code = '. { function Get-Shared {} }' }
        @{ Case = 'an unresolved alias attribute'; Code = "function Get-Shared { [Unknown.Alias('Get-Alt')] param() }" }
        @{ Case = 'a computed alias'; Code = 'function Get-Shared { [Alias("Get-" + "Other")] param() }' }
        @{ Case = 'a scoped definition'; Code = 'function script:Get-Shared {}' }
        @{ Case = 'a nested module definition'; Code = 'function Get-Other { function script:Get-Shared {} }' }
    ) {
        Set-Content $privateFile $Code
        { & $indexScript -ModuleRoot $root } | Should -Throw -ExpectedMessage '*Unsupported*Get-Shared*Shared.ps1:1*'
    }
}

Describe 'Literal module command references' {
    BeforeAll {
        . (Join-Path $PSScriptRoot '../helpers/Xdr.LiteralCommand.ps1')
        $indexScript = Join-Path $PSScriptRoot '../helpers/Xdr.PortalFunctionIndex.ps1'

        function Find-MissingModuleCommand {
            param($Ast, $Functions)

            # Custom collection rules also call three helpers without the Xdr prefix.
            $collectionHelpers = 'ConvertTo-CustomCollectionYaml', 'ConvertTo-YamlFilterFormat', 'ConvertTo-ApiFilterFormat'
            $order = @{ Begin = 1; Process = 2; End = 3; Clean = 4 }
            $locals = @{}
            foreach ($definition in $Ast.FindAll({
                $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                    $args[0].Parent -is [System.Management.Automation.Language.NamedBlockAst]
            }, $true)) {
                $locals[$definition.Name] += @($definition)
            }
            :calls foreach ($call in Get-XdrLiteralCommand $Ast) {
                if ($call.Name.Contains('/') -or ($call.Module -and $call.Module -ne 'XDRInternals')) { continue }
                if ($Functions.ContainsKey($call.Name)) { continue }
                if (-not $call.Module) {
                    if ($call.Name -notmatch '^[a-z]+-Xdr' -and $call.Name -notin $collectionHelpers) { continue }

                    # Within one block use source order. Sibling blocks run in pipeline order,
                    # even when the author writes end before begin.
                    for ($block = $call.Target.Parent; $block; $block = $block.Parent) {
                        if ($block -isnot [System.Management.Automation.Language.NamedBlockAst]) { continue }
                        foreach ($local in $locals[$call.Name]) {
                            $declaration = $local.Parent
                            if ($declaration.Parent -ne $block.Parent) { continue }
                            if ($declaration -eq $block) {
                                if ($local.Extent.StartOffset -lt $call.Target.Extent.StartOffset) { continue calls }
                            } else {
                                $from = $order[$declaration.BlockKind.ToString()]
                                if ($from -and $from -lt $order[$block.BlockKind.ToString()]) { continue calls }
                            }
                        }
                    }
                }

                $extent = $call.Target.Extent
                "$($extent.File):$($extent.StartLineNumber) missing module command '$($call.Name)'"
            }
        }
    }

    It 'resolves literal module calls in the module, loader, build scripts and MCP bridge' {
        $root = Join-Path $PSScriptRoot '../..'
        $index = & $indexScript
        $scripts = @(
            $index.Scripts
            foreach ($path in 'XDRInternals/XDRInternals.psm1', 'XDRInternals/internal/scripts', 'build', 'mcp/bridge') {
                foreach ($file in Get-ChildItem -LiteralPath (Join-Path $root $path) -File -Recurse -ErrorAction Stop) {
                    if ($file.Extension -notin '.ps1', '.psm1') { continue }
                    $errors = $null
                    $scriptAst = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$errors)
                    $errors | Should -BeNullOrEmpty
                    $scriptAst
                }
            }
        )
        $missing = foreach ($ast in $scripts) {
            Find-MissingModuleCommand $ast $index.Functions
        }
        ($missing -join [Environment]::NewLine) | Should -BeNullOrEmpty
    }

    It 'detects a retired function and alias until both callers migrate' {
        $root = Join-Path $TestDrive 'module'
        $null = New-Item -ItemType Directory "$root/functions", "$root/internal/functions" -Force
        $file = Join-Path $root 'functions/Get-XdrOld.ps1'
        $caller = Join-Path $root 'functions/Get-XdrExample.ps1'
        Set-Content $file "function Get-XdrOld { [Alias('Get-XdrAlternate')] param() }"
        Set-Content $caller "function Get-XdrExample {`n    Get-XdrOld`n    & 'XDRInternals\Get-XdrAlternate'`n}"
        $index = & $indexScript -ModuleRoot $root
        $calls = $index.Scripts | Where-Object { $_.Extent.File -eq $caller }
        Find-MissingModuleCommand $calls $index.Functions | Should -BeNullOrEmpty

        Rename-Item -LiteralPath $file -NewName 'Get-XdrNew.ps1'
        Set-Content (Join-Path $root 'functions/Get-XdrNew.ps1') 'function Get-XdrNew {}'
        $index = & $indexScript -ModuleRoot $root
        @(Find-MissingModuleCommand $calls $index.Functions) | Should -BeExactly @(
            "$($caller):2 missing module command 'Get-XdrOld'"
            "$($caller):3 missing module command 'Get-XdrAlternate'"
        )

        Set-Content $caller "function Get-XdrExample { Get-XdrNew; & 'XDRInternals\Get-XdrNew' }"
        $index = & $indexScript -ModuleRoot $root
        foreach ($ast in $index.Scripts) {
            Find-MissingModuleCommand $ast $index.Functions | Should -BeNullOrEmpty
        }
    }

    It 'reports the missing target in <_>' -ForEach @(
        'Get-XdrMissing'
        "& (('XDRInternals\1.2\Get-XdrMissing'))"
        'function Test-Caller($v = (Get-XdrMissing)) {}'
        'function Test-Caller { param($v = (Get-XdrMissing)) }'
        'function Test-Other { function Get-XdrMissing {} }; Get-XdrMissing'
        'function Test-Caller { & { function Get-XdrMissing {} }; Get-XdrMissing }'
        'function Test-Other { Get-XdrMissing; function Get-XdrMissing {} }'
        'function Test-Other { end { function Get-XdrMissing {} } begin { Get-XdrMissing } }'
        'function Test-Other { end { function Get-XdrMissing {} } process { Get-XdrMissing } }'
        'function Test-Other { function Get-XdrMissing {}; XDRInternals\Get-XdrMissing }'
        'ConvertTo-CustomCollectionYaml'
        'ConvertTo-YamlFilterFormat'
        'ConvertTo-ApiFilterFormat'
    ) {
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($_, 'Caller.ps1', [ref]$null, [ref]$errors)
        $errors | Should -BeNullOrEmpty
        Find-MissingModuleCommand $ast @{} | Should -BeLike "Caller.ps1:1 missing module command '*'"
    }

    It 'allows local calls and ignores other modules, paths, data and computed names' {
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput(@'
function Get-Example {
    begin { function Get-XdrLocal {} }
    process { Get-XdrLocal; & { GET-XDRLOCAL } }
}
function Get-Reordered {
    end { Get-XdrLocal }
    process { Get-XdrLocal }
    begin { function Get-XdrLocal {} }
}
OtherModule\Get-XdrOther
& 'Get-XdrDir/tool.ps1'
& '.\Get-XdrTool'
Write-Verbose 'Get-XdrOther'
& $command Get-XdrOther
'@, [ref]$null, [ref]$errors)
        $errors | Should -BeNullOrEmpty
        Find-MissingModuleCommand $ast @{} | Should -BeNullOrEmpty
    }
}

Describe 'Internal architecture guardrails' {
    BeforeAll {
        function Find-XdrVariableDriveTestPath {
            param([System.Management.Automation.Language.Ast]$Ast)

            $Ast.FindAll({
                param($node)

                if ($node -isnot [System.Management.Automation.Language.CommandAst] -or
                    $node.GetCommandName() -notin 'Test-Path', 'Microsoft.PowerShell.Management\Test-Path') {
                    return $false
                }

                $null -ne $node.Find({
                    param($argument)

                    ($argument -is [System.Management.Automation.Language.StringConstantExpressionAst] -or
                        $argument -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) -and
                    $argument.Value -match '^(?:Microsoft\.PowerShell\.Core\\)?variable:'
                }, $true)
            }, $true)
        }
    }

    It 'uses at most 33 internal function scripts' {
        $internalFunctions = Join-Path $PSScriptRoot '../../XDRInternals/internal/functions'
        @(Get-ChildItem -LiteralPath $internalFunctions -Filter '*.ps1' -File -Recurse).Count | Should -BeLessOrEqual 33
    }

    It 'finds no legacy array lists in module files' {
        $root = Join-Path $PSScriptRoot '../../XDRInternals'
        $violations = Get-ChildItem -LiteralPath $root -File -Recurse |
            Where-Object Extension -in '.ps1', '.psm1', '.psd1' |
            Select-String -Pattern '\bCollections\.ArrayList\b'
        $violations | Should -BeNullOrEmpty
    }

    It 'detects Variable drive paths in <Name>' -ForEach @(
        @{
            Name = 'a multiline command'
            Source = @'
Test-Path `
    -LiteralPath 'variable:script:headers'
'@
        }
        @{ Name = 'a qualified command with an expandable path'; Source = 'Microsoft.PowerShell.Management\Test-Path "VaRiAbLe:$name"' }
        @{ Name = 'an expression argument'; Source = "Test-Path -Path:('variable:' + `$name)" }
    ) {
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($Source, [ref]$null, [ref]$null)
        @(Find-XdrVariableDriveTestPath -Ast $ast).Count | Should -Be 1
    }

    It 'ignores Variable drive text outside Test-Path arguments' {
        $source = @'
# Test-Path 'variable:script:headers'
'Test-Path variable:script:headers'
Test-Path -LiteralPath './settings.json' # variable:script:headers
Write-Verbose 'variable:script:headers'
'@
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$null, [ref]$null)
        Find-XdrVariableDriveTestPath -Ast $ast | Should -BeNullOrEmpty
    }

    It 'finds no Test-Path calls on the Variable drive in module files' {
        $root = Join-Path $PSScriptRoot '../../XDRInternals'
        $violations = foreach ($file in Get-ChildItem -LiteralPath $root -File -Recurse |
                Where-Object Extension -in '.ps1', '.psm1', '.psd1') {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            Find-XdrVariableDriveTestPath -Ast $ast |
                ForEach-Object { '{0}:{1}: {2}' -f $file.FullName, $_.Extent.StartLineNumber, $_.Extent.Text }
        }
        $violations | Should -BeNullOrEmpty
    }
}

Describe 'Windows PowerShell 5.1 syntax' {
    BeforeAll {
        function Find-XdrIncompatibleWindowsSyntax {
            param($Ast)

            # PSUseCompatibleSyntax does not flag these constructs.
            $Ast.FindAll({
                $args[0] -is [System.Management.Automation.Language.NamedBlockAst] -and $args[0].BlockKind -eq 'Clean'
            }, $true)
            foreach ($table in $Ast.FindAll({ $args[0] -is [System.Management.Automation.Language.HashtableAst] }, $true)) {
                foreach ($pair in $table.KeyValuePairs) {
                    if ($pair.Item2 -is [System.Management.Automation.Language.IfStatementAst] -and -not $pair.Item2.ElseClause) {
                        $pair.Item2
                    }
                }
            }
        }

        $syntaxSettings = @{
            IncludeRules = @('PSUseCompatibleSyntax')
            Rules = @{ PSUseCompatibleSyntax = @{ Enable = $true; TargetVersions = @('5.1') } }
        }
    }

    It 'detects the incompatible syntax in <Source>' -ForEach @(
        @{ Source = '$value ?? 1'; Analyzer = $true }
        @{ Source = '$value ??= 1'; Analyzer = $true }
        @{ Source = '@{ value = if ($condition) { 1 } }'; Analyzer = $false }
        @{ Source = 'function Test-Syntax { process {} clean {} }'; Analyzer = $false }
    ) {
        if ($Analyzer) {
            @(Invoke-ScriptAnalyzer -ScriptDefinition $Source -Settings $syntaxSettings).Count | Should -BeGreaterThan 0
        } else {
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($Source, [ref]$null, [ref]$null)
            @(Find-XdrIncompatibleWindowsSyntax $ast).Count | Should -BeGreaterThan 0
        }
    }

    It 'finds no incompatible syntax in module scripts' {
        $root = Join-Path $PSScriptRoot '../../XDRInternals'
        $violations = @(
            Invoke-ScriptAnalyzer -Path $root -Recurse -Settings $syntaxSettings |
                Where-Object ScriptName -like '*.ps1' | ForEach-Object { "$($_.ScriptName):$($_.Line): $($_.Message)" }
            foreach ($file in Get-ChildItem -LiteralPath $root -Filter '*.ps1' -File -Recurse) {
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
                Find-XdrIncompatibleWindowsSyntax $ast |
                    ForEach-Object { "$($file.Name):$($_.Extent.StartLineNumber): $($_.Extent.Text)" }
            }
        )
        $violations | Should -BeNullOrEmpty
    }
}
