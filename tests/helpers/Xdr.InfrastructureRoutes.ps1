using namespace System.Management.Automation.Language

. (Join-Path $PSScriptRoot 'Xdr.LiteralCommand.ps1')

function Get-XdrInfrastructureFileName {
    'PortalTransport.ps1', 'Cache.ps1', 'Select-XdrByNamePattern.ps1', 'PortalSettings.ps1'
}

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

function Test-XdrConcreteCacheKey {
    param([Ast]$Value)

    $value = Get-XdrRouteOperand $Value
    if ($value -is [StringConstantExpressionAst]) {
        return $value.Value -notin 'XdrTenantId', 'XsrfToken' -and -not [string]::IsNullOrWhiteSpace($value.Value)
    }
    if ($value -is [ExpandableStringExpressionAst]) {
        return (Get-XdrLiteralText $value) -match '[\p{L}\p{N}]'
    }
    if ($value -is [ArrayLiteralAst]) {
        foreach ($element in $value.Elements) {
            if (Test-XdrConcreteCacheKey $element) { return $true }
        }
    } elseif ($value -is [ArrayExpressionAst]) {
        foreach ($statement in $value.SubExpression.Statements) {
            if ($statement -is [PipelineAst] -and (Test-XdrConcreteCacheKey $statement.GetPureExpression())) { return $true }
        }
    }
    return $false
}

function Get-XdrLiteralSplat {
    param([VariableExpressionAst]$Variable)

    # Local and private qualifiers address this scope. Keep script and global names distinct.
    $localPrefix = '^(local|private):'
    $name = $Variable.VariablePath.UserPath -replace $localPrefix, ''

    # Only follow direct assignments in enclosing statement lists within this script block.
    for ($block = $Variable.Parent; $block -and $block -isnot [ScriptBlockAst]; $block = $block.Parent) {
        if ($block -isnot [NamedBlockAst] -and $block -isnot [StatementBlockAst]) { continue }
        for ($i = $block.Statements.Count - 1; $i -ge 0; $i--) {
            $item = $block.Statements[$i]
            if ($item -isnot [AssignmentStatementAst] -or $item.Extent.EndOffset -gt $Variable.Extent.StartOffset) { continue }
            $target = $item.Left
            while ($target -is [AttributedExpressionAst]) { $target = $target.Child }
            if ($target -isnot [VariableExpressionAst] -or ($target.VariablePath.UserPath -replace $localPrefix, '') -ne $name) { continue }
            if ($item.Operator -eq 'Equals' -and $item.Right -is [CommandExpressionAst]) {
                $table = Get-XdrRouteOperand $item.Right.Expression
                if ($table -is [HashtableAst]) { return $table }
            }
            return
        }
    }
}

function Find-XdrCacheKeyCall {
    param([ScriptBlockAst]$ScriptAst)

    $keys = 'CacheKey', 'EvictKeys', 'InvalidateCacheKeys'
    :calls foreach ($call in Get-XdrLiteralCommand $ScriptAst) {
        if ($call.Name -notlike '*-Xdr*' -or ($call.Module -and $call.Module -ne 'XDRInternals')) { continue }
        $command = $call.Target
        while ($command -isnot [CommandAst]) { $command = $command.Parent }
        $elements = $command.CommandElements
        # Only these four commands take CacheKey as their first positional argument.
        $positional = $call.Name -in 'Get-XdrCacheKey', 'Get-XdrCache', 'Set-XdrCache', 'Clear-XdrCache'
        $first = $null
        for ($i = 1; $i -lt $elements.Count; $i++) {
            $element = $elements[$i]
            if ($element -is [CommandParameterAst]) {
                $name = $element.ParameterName
                if ($name -in $keys) {
                    $positional = $false
                    $argument = $element.Argument
                    if (-not $argument -and $i + 1 -lt $elements.Count) { $argument = $elements[++$i] }
                    if (Test-XdrConcreteCacheKey $argument) { $command; continue calls }
                } elseif ($positional -and -not $element.Argument -and
                    $name -notin 'ExactTenant', 'Revoke', 'IncludeVariants', 'Verbose', 'Debug') {
                    $i++
                }
            } elseif ($element -is [VariableExpressionAst] -and $element.Splatted) {
                $table = Get-XdrLiteralSplat $element
                if (-not $table) { continue }
                foreach ($pair in $table.KeyValuePairs) {
                    if ($pair.Item1 -isnot [StringConstantExpressionAst] -or $pair.Item1.Value -notin $keys) { continue }
                    $positional = $false
                    if ($pair.Item2 -is [PipelineAst] -and (Test-XdrConcreteCacheKey $pair.Item2.GetPureExpression())) {
                        $command
                        continue calls
                    }
                }
            } elseif (-not $first) {
                $first = $element
            }
        }
        if ($positional -and (Test-XdrConcreteCacheKey $first)) { $command }
    }
}

function Get-XdrLiteralText {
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
    $path
}

function Get-XdrRouteLiteralReason {
    param([ExpressionAst]$node)

    $path = Get-XdrLiteralText $node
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
    if ($file -notin (Get-XdrInfrastructureFileName)) { return }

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
    foreach ($node in @($nodes) + @(Find-XdrCacheKeyCall $ScriptAst)) {
        if ($node -is [CommandAst]) {
            $reason = 'product cache key'
        } elseif ($node -is [ParameterAst]) {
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
