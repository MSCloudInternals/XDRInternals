function Find-XdrDotNetHttpViolation {
    param(
        [hashtable]$Entry,
        [hashtable]$Approved
    )

    # Each suite supplies its own rule for this function. Without a rule, every HTTP call is a violation.
    $httpCalls = $Entry.Ast.FindAll({
        param($node)
        if ($node -isnot [System.Management.Automation.Language.InvokeMemberExpressionAst]) { return $false }
        $node.Member.Value -in 'Send', 'SendAsync', 'GetAsync', 'PostAsync', 'PutAsync', 'PatchAsync', 'DeleteAsync',
            'GetStringAsync', 'GetByteArrayAsync', 'GetStreamAsync', 'GetResponse', 'GetResponseAsync', 'BeginGetResponse' -or
            ($node.Static -and $node.Member.Value -in 'new', 'Create', 'CreateHttp' -and
                $node.Expression.TypeName.FullName -match '(?:^|\.)(?:HttpClient|HttpWebRequest|WebRequest)$')
    }, $true)
    foreach ($call in $httpCalls) {
        $expression = $call.Extent.Text -replace '\s', ''
        if ($Entry.File -eq $Approved.File -and $expression -cin $Approved.Calls) { continue }
        "$($Entry.File) line $($call.Extent.StartLineNumber) uses unapproved .NET HTTP dispatch in $($Entry.Name)"
    }
    if ($Approved.Policy) {
        $redirectPolicies = @($Entry.Ast.FindAll({
            $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $args[0].Left.Member.Value -eq 'AllowAutoRedirect'
        }, $true))
        if ($redirectPolicies.Count -ne 1 -or ($redirectPolicies[0].Extent.Text -replace '\s', '') -cne $Approved.Policy) {
            "$($Entry.File) has an unexpected .NET redirect policy in $($Entry.Name)"
        }
    }
    if ($Entry.Name -eq 'Invoke-XdrRedirectCapturingWebRequest') {
        $redirectParameter = @($Entry.Ast.Parameters) + @($Entry.Ast.Body.ParamBlock.Parameters) | Where-Object { $_.Name.VariablePath.UserPath -eq 'MaximumRedirection' }
        if ($redirectParameter.DefaultValue.Extent.Text -cne '0') {
            "$($Entry.File) no longer defaults to capturing redirects"
        }
    }
}
