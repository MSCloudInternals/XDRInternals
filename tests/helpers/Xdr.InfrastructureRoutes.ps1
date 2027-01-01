using namespace System.Management.Automation.Language

function Get-XdrDeclarationDigest {
    param([FunctionDefinitionAst]$Declaration)

    # Include inline defaults and preserve token boundaries, spelling and string contents.
    $tokens = $null
    $null = [Parser]::ParseInput($Declaration.Extent.Text, [ref]$tokens, [ref]$null)
    $parts = foreach ($token in $tokens) {
        if ($token.Kind -notin 'Comment', 'NewLine', 'LineContinuation', 'EndOfInput') {
            "$($token.Kind):$($token.Text.Length):$($token.Text)"
        }
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($parts -join ''))
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
}

function Get-XdrRouteOperand {
    param([Ast]$Expression)

    # Follow transparent wrappers only. A property such as $Path.Length is a different selector.
    while ($Expression) {
        if ($Expression -is [ParenExpressionAst] -and $Expression.Pipeline -is [PipelineAst]) {
            $Expression = $Expression.Pipeline.GetPureExpression()
        } elseif ($Expression -is [SubExpressionAst] -and $Expression.SubExpression.Statements.Count -eq 1 -and
            $Expression.SubExpression.Statements[0] -is [PipelineAst]) {
            $Expression = $Expression.SubExpression.Statements[0].GetPureExpression()
        } elseif ($Expression -is [ConvertExpressionAst]) {
            $Expression = $Expression.Child
        } elseif ($Expression -is [ExpandableStringExpressionAst] -and $Expression.NestedExpressions.Count -eq 1 -and
            $Expression.Value -ceq $Expression.NestedExpressions[0].Extent.Text) {
            $Expression = $Expression.NestedExpressions[0]
        } elseif ($Expression -is [InvokeMemberExpressionAst] -and
            $Expression.Member.Value -in 'ToLower', 'ToLowerInvariant', 'ToUpper', 'ToUpperInvariant', 'Trim', 'TrimStart', 'TrimEnd') {
            $Expression = $Expression.Expression
        } else { break }
    }
    $Expression
}

function Get-XdrSelectorName {
    param([Ast]$Expression)

    if ($Expression -is [IndexExpressionAst] -and $Expression.Index -is [StringConstantExpressionAst]) {
        return $Expression.Index.Value
    }
    if ($Expression -is [VariableExpressionAst]) {
        return $Expression.VariablePath.UserPath -replace '^(local|script|private|global):', ''
    }
    if ($Expression -is [MemberExpressionAst] -and $Expression -isnot [InvokeMemberExpressionAst]) {
        return $Expression.Member.Value
    }
}

function Get-XdrRouteLiteralReason {
    param([ExpressionAst]$node)

    $path = $node.Value
    if ($node -is [ExpandableStringExpressionAst]) {
        # Replace complete expressions from right to left so offsets stay valid.
        $path = $node.Extent.Text
        for ($i = $node.NestedExpressions.Count - 1; $i -ge 0; $i--) {
            $part = $node.NestedExpressions[$i].Extent
            $offset = $part.StartOffset - $node.Extent.StartOffset
            $path = $path.Remove($offset, $part.Text.Length).Insert($offset, '@')
        }
        $path = $path -replace '^@?"(\r?\n)?', ''
    }
    # Strip query and fragment before inspecting the origin, which may itself be supplied.
    $path = ($path -split '[?#]', 2)[0]
    $path = $path -replace '^(?:https?|@)://[^/\s]+', ''
    $path = $path -replace '^@+(?::(?:@|\d+))?(?=/)', ''
    # A concrete path component distinguishes a route from "$base/$path".
    if ($path -match '^/\S*[a-z]') {
        return "product route '$($node.Value)'"
    } elseif ($node.Value -match '\bTVM API\b') {
        return 'TVM API paging diagnostic'
    }
}

function Find-XdrInfrastructureRoute {
    param([ScriptBlockAst]$ScriptAst, [hashtable]$Exceptions)

    $file = [IO.Path]::GetFileName($ScriptAst.Extent.File)
    if ($file -notin 'PortalTransport.ps1', 'Cache.ps1') { return }

    $allowed = @{}
    foreach ($name in $Exceptions.Keys) {
        $entry = $Exceptions[$name]
        if ($entry.File -ne $file) { continue }
        $definitions = @($ScriptAst.EndBlock.Statements | Where-Object {
            $_ -is [FunctionDefinitionAst] -and $_.Name -eq $name
        })
        if ($definitions.Count -ne 1) {
            "${file}: expected one declaration for route exception '$name'"
        } elseif ((Get-XdrDeclarationDigest $definitions[0]) -cne $entry.Digest) {
            "${file}: changed declaration for route exception '$name'"
        } else {
            $allowed[$name] = $definitions[0]
        }
    }

    $selectors = 'Service', 'Area', 'Feature', 'Product', 'Workload'
    $nodes = $ScriptAst.FindAll({
        $args[0] -is [StringConstantExpressionAst] -or $args[0] -is [ExpandableStringExpressionAst] -or
            $args[0] -is [ParameterAst] -or $args[0] -is [SwitchStatementAst] -or
            $args[0] -is [BinaryExpressionAst]
    }, $true)
    foreach ($node in $nodes) {
        if ($node -is [ParameterAst]) {
            $selector = Get-XdrSelectorName $node.Name
            if ($selector -notin $selectors) { continue }
            $set = $node.Attributes | Where-Object {
                $_ -is [AttributeAst] -and $_.TypeName.GetReflectionAttributeType() -eq [System.Management.Automation.ValidateSetAttribute]
            }
            $default = Get-XdrRouteOperand $node.DefaultValue
            if (-not $set -and ($default -isnot [StringConstantExpressionAst] -or [string]::IsNullOrWhiteSpace($default.Value))) { continue }
            $reason = "product parameter '$selector'"
        } elseif ($node -is [SwitchStatementAst]) {
            # The input determines dispatch even when case labels are computed.
            if ($node.Condition -isnot [PipelineAst]) { continue }
            $selector = Get-XdrSelectorName (Get-XdrRouteOperand $node.Condition.GetPureExpression())
            if ($selector -ne 'Path' -and $selector -notin $selectors) { continue }
            $reason = "product switch '$selector'"
        } elseif ($node -is [BinaryExpressionAst]) {
            if ($node.Operator -notin 'Ieq', 'Ceq', 'Ine', 'Cne') { continue }
            $left = Get-XdrRouteOperand $node.Left
            $right = Get-XdrRouteOperand $node.Right
            if ($right -is [StringConstantExpressionAst] -and -not [string]::IsNullOrWhiteSpace($right.Value)) {
                $selector = Get-XdrSelectorName $left
            } elseif ($left -is [StringConstantExpressionAst] -and -not [string]::IsNullOrWhiteSpace($left.Value)) {
                $selector = Get-XdrSelectorName $right
            } else { continue }
            if ($selector -notin $selectors) { continue }
            $reason = "product comparison '$selector'"
        } else {
            $reason = Get-XdrRouteLiteralReason $node
            if (-not $reason) { continue }
        }

        $owner = $node.Parent
        while ($owner -and $owner -isnot [FunctionDefinitionAst]) { $owner = $owner.Parent }
        $name = if ($owner) { $owner.Name } else { '<script>' }
        if ($owner -and $allowed[$name] -eq $owner) { continue }
        "${file}:$($node.Extent.StartLineNumber) $name contains $reason"
    }
}
