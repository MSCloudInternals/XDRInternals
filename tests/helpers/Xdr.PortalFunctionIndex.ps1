param(
    [switch]$TopLevel,
    [hashtable]$Sources
)

$moduleRoot = Join-Path $PSScriptRoot '../../XDRInternals'
if ($null -eq $Sources) {
    $Sources = @{}
    $rootPath = (Resolve-Path $moduleRoot).Path
    foreach ($directory in 'functions', 'internal/functions') {
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $moduleRoot $directory) -Filter '*.ps1' -File -Recurse) {
            $relative = $file.FullName.Substring($rootPath.Length + 1).Replace('\','/')
            $Sources[$relative] = [IO.File]::ReadAllText($file.FullName)
        }
    }
}

$functions = @{}
$publicNames = [Collections.Generic.List[string]]::new()
foreach ($path in $Sources.Keys | Sort-Object) {
    $source = $Sources[$path].TrimStart([char]0xfeff).Replace("`r`n","`n")
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($source, $path, [ref]$null, [ref]$parseErrors)
    if ($parseErrors) { throw "$path failed to parse. $($parseErrors[0].Message)" }
    # HTTP migration checks also inspect local helpers. Ownership only indexes module symbols.
    $definitions = if ($TopLevel) {
        $ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] }
    } else {
        $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
    }
    foreach ($definition in $definitions) {
        $entry = @{ Name = $definition.Name; Body = $definition.Body; File = [IO.Path]::GetFileName($path); Path = $path }
        $names = @($definition.Name)
        foreach ($attribute in $definition.Body.ParamBlock.Attributes) {
            if ($attribute.TypeName.Name -notin 'Alias', 'AliasAttribute', 'System.Management.Automation.AliasAttribute') { continue }
            foreach ($argument in $attribute.PositionalArguments) { $names += $argument.Value }
        }
        foreach ($name in $names) {
            if ($TopLevel -and $functions.ContainsKey($name)) { throw "$path duplicates $name from $($functions[$name].Path)" }
            $functions[$name] = $entry
        }
        if ($path -eq "functions/$($definition.Name).ps1") { $publicNames.Add($definition.Name) }
    }
}
@{ Functions = $functions; PublicNames = $publicNames }
