using namespace System.Management.Automation.Language

# Run separately from checkout validation. Only the contribution's changes to exceptions count.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$Base,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$Head,
    [string]$Repository = (Split-Path -Parent $PSScriptRoot)
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'helpers/Xdr.InfrastructureRoutes.ps1')

function Read-RevisionScript {
    param($Commit, $Path)

    $lines = & git -C $Repository cat-file blob "${Commit}:$Path" 2>$null
    if ($LASTEXITCODE) { throw "Missing required file $Path at $Commit" }
    $errors = $null
    $ast = [Parser]::ParseInput(($lines -join "`n").TrimStart([char]0xFEFF), $Path, [ref]$null, [ref]$errors)
    if ($errors) { throw "Cannot parse $Path at $Commit. $($errors[0].Message)" }
    $ast
}

function Read-InfrastructureRevision {
    param($Commit, [switch]$Ancestor)

    $ast = Read-RevisionScript $Commit 'tests/helpers/InfrastructureRoutes.psd1'
    $statements = $ast.EndBlock.Statements
    if ($statements.Count -ne 1 -or $statements[0] -isnot [PipelineAst] -or
        $statements[0].GetPureExpression() -isnot [HashtableAst]) {
        throw "Expected a literal exception table at $Commit"
    }
    $policy = $statements[0].GetPureExpression().SafeGetValue()
    foreach ($name in $policy.Keys) {
        $entry = $policy[$name]
        if ($entry -isnot [hashtable] -or $entry.Count -ne $fields.Count) {
            throw "Invalid exception fields for $name at $Commit"
        }
        foreach ($field in $fields) {
            if ($entry[$field] -isnot [string] -or [string]::IsNullOrWhiteSpace($entry[$field])) {
                throw "Invalid $field for $name at $Commit"
            }
        }
        if ($entry.File -cne 'PortalTransport.ps1') { throw "Unexpected exception file for $name at $Commit" }
        if ($entry.Test -notmatch '^[\w.-]+\.Tests\.ps1$') { throw "Invalid test name for $name at $Commit" }
        $null = & git -C $Repository cat-file blob "${Commit}:tests/functions/$($entry.Test)" 2>$null
        if ($LASTEXITCODE) { throw "Missing test $($entry.Test) for $name at $Commit" }
    }

    $definitions = foreach ($file in Get-XdrInfrastructureFileName) {
        $path = "XDRInternals/internal/functions/$file"
        # Older ancestors can still contain these helpers in PortalTransport.ps1.
        if ($Ancestor -and $file -in 'Select-XdrByNamePattern.ps1', 'PortalSettings.ps1') {
            $found = & git -C $Repository ls-tree --name-only $Commit -- $path
            if ($LASTEXITCODE) { throw "Cannot inspect $path at $Commit" }
            if (-not $found) { continue }
        }
        $source = Read-RevisionScript $Commit $path
        $issues = Find-XdrInfrastructureRoute $source $policy
        if ($issues) { throw "Invalid shared code at $Commit`n$($issues -join "`n")" }
        foreach ($statement in $source.EndBlock.Statements) {
            if ($statement -is [FunctionDefinitionAst]) {
                Get-XdrDeclaredName $statement "${file}:$($statement.Extent.StartLineNumber)"
            }
        }
    }
    @{ Policy = $policy; Definitions = @($definitions) }
}

$fields = 'File', 'Owner', 'Reason', 'RetireWhen', 'Test', 'Digest'
$ancestor = @(& git -C $Repository merge-base --all $Base $Head 2>$null)
if ($LASTEXITCODE -or $ancestor.Count -ne 1) { throw "Expected one common ancestor for $Base and $Head" }
$before = Read-InfrastructureRevision $ancestor[0] -Ancestor
$after = Read-InfrastructureRevision $Head

foreach ($name in $after.Policy.Keys) {
    if (-not $before.Policy.ContainsKey($name)) { throw "Added infrastructure exception for $name" }
    foreach ($field in $fields) {
        if (-not [string]::Equals($before.Policy[$name][$field], $after.Policy[$name][$field], [StringComparison]::Ordinal)) {
            throw "Changed $field for infrastructure exception $name"
        }
    }
}
foreach ($name in $before.Policy.Keys) {
    if (-not $after.Policy.ContainsKey($name) -and $name -in $after.Definitions) {
        throw "Retired exception for $name still declared in shared code"
    }
}
