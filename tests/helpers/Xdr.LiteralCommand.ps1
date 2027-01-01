# Return syntax only. A literal target can name a local function, an alias or another module.
function Get-XdrLiteralCommand {
    param([System.Management.Automation.Language.ScriptBlockAst]$Ast)

    foreach ($call in $Ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true)) {
        $target = $call.CommandElements[0]
        while ($target -is [System.Management.Automation.Language.ParenExpressionAst] -and
            $target.Pipeline -is [System.Management.Automation.Language.PipelineAst]) {
            $target = $target.Pipeline.GetPureExpression()
        }
        if ($target -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { continue }

        # Accept Module\Command and Module\Version\Command. Keep explicit paths intact.
        $parts = $target.Value.Split('\')
        if ($parts.Count -gt 1) {
            if ($parts[0] -in '', '.', '..', '~' -or $parts[0] -match '[:/]') { continue }
            if ($parts.Count -gt 3 -or ($parts.Count -eq 3 -and -not ($parts[1] -as [version]))) { continue }
        }
        @{
            Name = $parts[-1]
            Module = if ($parts.Count -gt 1) { $parts[0] }
            Target = $target
        }
    }
}
