Describe 'Public cmdlet architecture guardrails' {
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
}
