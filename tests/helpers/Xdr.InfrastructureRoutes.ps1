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

    # Inspect syntax, including hashtables and nested code, without evaluating string expressions.
    $strings = $ScriptAst.FindAll({
        $args[0] -is [StringConstantExpressionAst] -or $args[0] -is [ExpandableStringExpressionAst]
    }, $true)
    foreach ($node in $strings) {
        $value = $node.Value
        if ($value -match '^(?:https?://[^/]+|\$[^/]+)?/(?:[a-z]|\$[^/]+/[a-z])') {
            $reason = "product route '$value'"
        } elseif ($value -match '\bTVM API\b') {
            $reason = 'TVM API paging diagnostic'
        } else { continue }

        $owner = $node.Parent
        while ($owner -and $owner -isnot [FunctionDefinitionAst]) { $owner = $owner.Parent }
        $name = if ($owner) { $owner.Name } else { '<script>' }
        if ($owner -and $allowed[$name] -eq $owner) { continue }
        "${file}:$($node.Extent.StartLineNumber) $name contains $reason"
    }
}
