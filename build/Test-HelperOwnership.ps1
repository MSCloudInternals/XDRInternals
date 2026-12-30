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

if ([bool]$Base -ne [bool]$Head) { throw 'Specify both Base and Head' }
$policy = Get-Content -Raw -LiteralPath "$root/$ledger" | ConvertFrom-Json -AsHashtable
$issues = @()
if ($Head) {
    $before = Read-SourceTree $Base
    $graph = Read-SourceTree $Head
    $paths = git -C $root ls-tree --name-only $Base -- $ledger
    if ($LASTEXITCODE) { throw "Cannot inspect $Base" }
    $previous = @{ decisions = @{} }
    if ($paths) {
        $previous = (git -C $root show "${Base}:$ledger") -join "`n" | ConvertFrom-Json -AsHashtable
        if ($LASTEXITCODE -or !$previous) { throw 'Cannot load previous ownership ledger' }
    }
    $changes = @(Get-OwnershipChange $before $graph)
    foreach ($change in $changes) {
        $node = if ($change.After) { $change.After } else { $change.Before }
        $callers = foreach ($caller in $node.Callers.Keys) { "$caller@$($node.Callers[$caller])" }
        Write-Host "$($change.Kind) $($node.Path) $($node.Name) callers [$($callers -join ', ')] roots [$($node.Roots.Keys -join ', ')] dynamic [$($node.Dynamic -join ', ')]"
    }
    if ($paths) {
        foreach ($file in $previous.files.Keys) {
            if ($previous.files[$file].layer -eq 'infrastructure' -and $policy.files[$file].layer -eq 'feature') {
                $issues += "Cannot reclassify shared infrastructure $file as a feature"
            }
        }
        foreach ($key in $policy.placement.Keys) {
            if ($policy.placement[$key].digest -ne $previous.placement[$key].digest) {
                $issues += "New or expanded placement exception for $key"
            }
        }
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
        if ($node.Dynamic.Count) { Write-Host "Review dispatch $($node.Name) [$($node.Dynamic -join ', ')]" }
    }
    foreach ($cluster in Get-OwnershipOverlap $graph) {
        Write-Host "$($cluster.Signal) -> $($cluster.Functions -join ', ')"
    }
}
if ($issues.Count) { throw ($issues -join "`n") }
