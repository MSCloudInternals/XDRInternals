param([string]$ModuleRoot = (Join-Path $PSScriptRoot '../../XDRInternals'))

. (Join-Path $PSScriptRoot 'Xdr.LiteralCommand.ps1')

$publicPath = (Resolve-Path -LiteralPath (Join-Path $ModuleRoot 'functions')).Path
$internalPath = Join-Path $ModuleRoot 'internal/functions'
$functions = @{}
$scripts = [Collections.Generic.List[object]]::new()
$publicNames = [Collections.Generic.List[string]]::new()
foreach ($file in Get-ChildItem -LiteralPath $publicPath, $internalPath -Filter '*.ps1' -File -Recurse) {
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$parseErrors)
    $parseErrors | Should -BeNullOrEmpty
    $scripts.Add($ast)
    foreach ($definition in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        $location = "$($file.Name):$($definition.Extent.StartLineNumber)"
        if ($definition.Name -like '*:*') {
            throw "Unsupported scoped function '$($definition.Name)' at $location"
        }
        if ($definition -notin $ast.EndBlock.Statements) {
            # The HTTP checks already traverse nested code through the enclosing function.
            $parent = $definition.Parent
            while ($parent -and $parent -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) {
                $parent = $parent.Parent
            }
            if ($parent) { continue }
            throw "Unsupported indirect function '$($definition.Name)' at $location"
        }

        # Inline parameter defaults can execute code outside the function body.
        $entry = @{ Name = $definition.Name; Ast = $definition; File = $file.Name; Location = $location }
        foreach ($name in Get-XdrDeclaredName $definition $location) {
            if ($functions.ContainsKey($name)) {
                throw "Duplicate module name '$name' at $location and $($functions[$name].Location)"
            }
            $functions[$name] = $entry
        }
        if ($file.DirectoryName -eq $publicPath -and $file.BaseName -eq $definition.Name) {
            $publicNames.Add($definition.Name)
        }
    }
}

@{ Functions = $functions; PublicNames = $publicNames; Scripts = $scripts }
