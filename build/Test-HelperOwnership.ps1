[CmdletBinding()]
param(
    [switch]$Report,
    [ValidatePattern('^[0-9a-f]{40}$')][string]$Base,
    [ValidatePattern('^[0-9a-f]{40}$')][string]$Head
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
. "$root/tests/helpers/Xdr.HelperOwnership.ps1"
$ledger = 'tests/helpers/HelperOwnership.json'

function Read-SourceTree {
    param($Revision)
    $paths = git -C $root ls-tree -r --name-only $Revision -- XDRInternals/functions XDRInternals/internal/functions
    if ($LASTEXITCODE -or !$paths) { throw "Cannot read comparison tree $Revision" }
    $sources = @{}
    foreach ($path in $paths) {
        if ($path -notlike '*.ps1') { continue }
        $text = git -C $root show "${Revision}:$path"
        if ($LASTEXITCODE) { throw "Cannot read $path at $Revision" }
        $sources[$path.Substring('XDRInternals/'.Length)] = $text -join "`n"
    }
    Get-OwnershipGraph $sources
}

function Read-PolicyAtRevision {
    param($Revision)
    $path = git -C $root ls-tree --name-only $Revision -- $ledger
    if ($LASTEXITCODE) { throw "Cannot inspect $Revision" }
    if (!$path) { return }
    $content = git -C $root show "${Revision}:$ledger"
    if ($LASTEXITCODE -or !$content) { throw "Cannot load ownership ledger from $Revision" }
    ($content -join "`n") | ConvertFrom-Json -AsHashtable
}

if ([bool]$Base -ne [bool]$Head) { throw 'Specify both Base and Head' }
$policy = Get-Content -Raw -LiteralPath "$root/$ledger" | ConvertFrom-Json -AsHashtable
$issues = @()
if ($Head) {
    # Compare the contribution, excluding changes made only on the target branch.
    # Ordinary Pester validation separately checks the combined checkout.
    $fork = git -C $root merge-base $Base $Head
    if ($LASTEXITCODE -or !$fork) { throw "Missing common base for $Base and $Head" }
    $before = Read-SourceTree $fork
    $graph = Read-SourceTree $Head
    $previous = Read-PolicyAtRevision $fork
    $candidate = Read-PolicyAtRevision $Head
    if ($candidate) { $policy = $candidate }
    elseif ($previous -or $env:GITHUB_ACTIONS) { throw "Missing ownership ledger on $Head" }
    else { Write-Host "Historical comparison predates the ledger. Applying the local policy." }
    if ($previous) { $issues += @(Get-PolicyChangeIssue $policy $previous) }
    else { $previous = @{ decisions = @{} } }
    $oldFiles = @($before.Values.Where({!$_.Public}).Path | Sort-Object -Unique).Count
    $newFiles = @($graph.Values.Where({!$_.Public}).Path | Sort-Object -Unique).Count
    Write-Host "Internal files $oldFiles -> $newFiles"
    $changes = @(Get-OwnershipChange $before $graph)
    foreach ($change in $changes) {
        $node = if ($change.After) { $change.After } else { $change.Before }
        $callers = foreach ($caller in $node.Callers.Keys) { "$caller@$($node.Callers[$caller])" }
        Write-Host "$($change.Kind) $($node.Path) $($node.Name) callers [$($callers -join ', ')] roots [$($node.Roots.Keys -join ', ')] dynamic [$($node.Dynamic -join ', ')]"
    }
    $issues += @(Get-DecisionIssue $changes $policy $previous)
} else {
    $graph = Get-OwnershipGraph
}
$issues += @(Get-OwnershipIssue $graph $policy)
Write-Host "Checked $($graph.Count) functions. Locked placements [$($policy.placement.Keys -join ', ')]"
if ($Report) {
    foreach ($node in $graph.Values | Sort-Object Name) {
        if ($node.Forward -or ($node.Public -and $node.Shape.Count -eq 1)) { Write-Host "Review forwarding $($node.Name)" }
        foreach ($reference in $node.References) { Write-Host "Review reference $reference" }
        foreach ($worker in $node.Workers) { Write-Host "Worker $($node.Name) registers $worker" }
        if ($node.Branches.Count) { Write-Host "Verify consumers per branch $($node.Name) [$($node.Branches -join ', ')]" }
        if ($node.Dynamic.Count) { Write-Host "Review dispatch $($node.Name) [$($node.Dynamic -join ', ')]" }
    }
    foreach ($cluster in Get-OwnershipOverlap $graph) {
        Write-Host "$($cluster.Signal) -> $($cluster.Functions -join ', ')"
    }
}
if ($issues.Count) { throw ($issues -join "`n") }
