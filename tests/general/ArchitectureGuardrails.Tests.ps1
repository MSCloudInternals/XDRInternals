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

    It 'declares no hashtable output on public cmdlets' {
        $publicFunctions = Join-Path $PSScriptRoot '../../XDRInternals/functions'
        $violations = foreach ($file in Get-ChildItem -LiteralPath $publicFunctions -Filter '*.ps1' -File -Recurse) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            foreach ($function in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
                foreach ($attribute in $function.Body.ParamBlock.Attributes) {
                    if ($attribute.TypeName.GetReflectionAttributeType() -ne [OutputType]) { continue }
                    foreach ($argument in $attribute.PositionalArguments) {
                        $type = switch ($argument) {
                            { $_ -is [System.Management.Automation.Language.TypeExpressionAst] } { $_.TypeName.GetReflectionType() }
                            { $_ -is [System.Management.Automation.Language.StringConstantExpressionAst] } { ([System.Management.Automation.PSTypeName]$_.Value).Type }
                        }
                        if ($type -in [System.Management.Automation.OrderedHashtable], [hashtable]) {
                            '{0}:{1}: {2}' -f $file.FullName, $attribute.Extent.StartLineNumber, $attribute.Extent.Text
                        }
                    }
                }
            }
        }
        $violations | Should -BeNullOrEmpty
    }

    It 'does not suppress pipeline enumeration with unary-comma returns in public getters' {
        $publicFunctions = Join-Path $PSScriptRoot '../../XDRInternals/functions'
        $violations = foreach ($file in Get-ChildItem -LiteralPath $publicFunctions -Filter 'Get-*.ps1' -File -Recurse) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            foreach ($function in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
                $function.Body.FindAll({
                    param($node)
                    if ($node -isnot [System.Management.Automation.Language.ReturnStatementAst] -or
                        $node.Pipeline -isnot [System.Management.Automation.Language.PipelineAst]) {
                        return $false
                    }
                    $expression = $node.Pipeline.GetPureExpression()
                    while ($expression -is [System.Management.Automation.Language.ParenExpressionAst] -and
                        $expression.Pipeline -is [System.Management.Automation.Language.PipelineAst]) {
                        $expression = $expression.Pipeline.GetPureExpression()
                    }
                    $expression -is [System.Management.Automation.Language.ArrayLiteralAst] -and $expression.Elements.Count -eq 1
                }, $false) | ForEach-Object { '{0}:{1}: {2}' -f $file.FullName, $_.Extent.StartLineNumber, $_.Extent.Text }
            }
        }
        $violations | Should -BeNullOrEmpty
    }
}
