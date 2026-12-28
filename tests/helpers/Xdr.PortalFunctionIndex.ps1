$moduleRoot = Join-Path $PSScriptRoot '../../XDRInternals'
$publicPath = (Resolve-Path -LiteralPath (Join-Path $moduleRoot 'functions')).Path
$internalPath = Join-Path $moduleRoot 'internal/functions'
$functions = @{}
$publicNames = [Collections.Generic.List[string]]::new()
foreach ($file in Get-ChildItem -LiteralPath $publicPath, $internalPath -Filter '*.ps1' -File -Recurse) {
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$parseErrors)
    $parseErrors | Should -BeNullOrEmpty
    foreach ($definition in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        $entry = @{ Name = $definition.Name; Body = $definition.Body; File = $file.Name }
        $functions[$definition.Name] = $entry
        foreach ($attribute in $definition.Body.ParamBlock.Attributes) {
            if ($attribute.TypeName.Name -notin 'Alias', 'AliasAttribute', 'System.Management.Automation.AliasAttribute') { continue }
            foreach ($argument in $attribute.PositionalArguments) {
                $functions[$argument.Value] = $entry
            }
        }
        if ($file.DirectoryName -eq $publicPath -and $file.BaseName -eq $definition.Name) {
            $publicNames.Add($definition.Name)
        }
    }
}

@{ Functions = $functions; PublicNames = $publicNames }
