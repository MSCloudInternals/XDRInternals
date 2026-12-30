using namespace System.Management.Automation.Language

# Source-only analysis. Never import the module or invoke commands in a comparison tree.
function Get-OwnershipGraph {
    param([hashtable]$Sources)

    $index = & "$PSScriptRoot/Xdr.PortalFunctionIndex.ps1" -TopLevel -Sources $Sources
    $nodes = @{}
    foreach ($name in $index.Functions.Keys) {
        $node = $index.Functions[$name]
        if ($name -ne $node.Name) { continue }
        $nodes[$name] = $node
        $node.Public = $node.Path -like 'functions/*'
        $node.Line = $node.Body.Extent.StartLineNumber
        $node.Roots = @{}
        $node.Callers = @{}
        $node.Edges = @{}
        $node.Dynamic = @()
        $node.Workers = @()
        $node.References = @()
        $node.Branches = @()
        $node.Forward = $false
        $node.Literals = @()
        $node.Shape = @()
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($node.Body.Extent.Text))
            $node.Digest = [BitConverter]::ToString($hash).Replace('-', '')
        } finally { $sha.Dispose() }
    }

    foreach ($node in $nodes.Values) {
        $body = $node.Body
        $commands = $body.FindAll({ $args[0] -is [CommandAst] }, $true)
        $targets = @{}
        foreach ($command in $commands) {
            $target = $command.GetCommandName()
            if (!$target) {
                $node.Dynamic += "$($command.CommandElements[0].GetType().Name)@$($command.Extent.StartLineNumber)"
                continue
            }
            $target = $target -replace '^XDRInternals\\',''
            $node.Shape += $target
            $targets[$target] = $command.Extent.StartLineNumber
        }
        # Worker entry points are called by name. Loading a helper into a pool alone
        # does not prove it runs. Follow the entry point's actual calls as well.
        foreach ($call in $body.FindAll({ $args[0] -is [InvokeMemberExpressionAst] -and $args[0].Member.Value -eq 'AddCommand' }, $true)) {
            if ($call.Arguments[0] -is [StringConstantExpressionAst]) {
                $targets[$call.Arguments[0].Value] = $call.Extent.StartLineNumber
            } else { $node.Dynamic += $call.Extent.Text }
        }
        $node.Literals = @($body.FindAll({
            $args[0] -is [StringConstantExpressionAst] -or $args[0] -is [ExpandableStringExpressionAst]
        }, $true))
        # A preference such as 'Invoke-Example:MaxPages' can break on rename.
        foreach ($text in $node.Literals) {
            if ($text.StringConstantType -eq 'BareWord' -or $text.Value -notmatch '^([\w-]+)(:\w+)?$') { continue }
            $target = $index.Functions[$Matches[1]]
            if ($target) { $target.References += "$($node.Path)@$($text.Extent.StartLineNumber) $($text.Value)" }
        }
        foreach ($branch in $body.FindAll({ $args[0] -is [SwitchStatementAst] }, $true)) {
            if ($branch.Condition.Extent.Text -match '\$(Service|Area|Mode|Product|Feature|Workload|Type)\b') {
                foreach ($clause in $branch.Clauses) {
                    $node.Branches += "$($clause.Item1.Extent.Text)@$($clause.Item1.Extent.StartLineNumber)"
                }
            }
        }
        # Registration is a dependency for retirement, never a synthetic caller.
        $registrations = $body.FindAll({
            $item = $args[0]
            ($item -is [AssignmentStatementAst] -and $item.Left.Extent.Text -eq '$workerHelpers') -or
            ($item -is [CommandAst] -and $item.GetCommandName() -eq 'New-XdrTimelineRunspacePool')
        }, $true)
        if ($node.Name -in 'Get-XdrIdentityTimelineWorkerFunctionName','Get-XdrCloudAppsTimelineWorkerFunctionName') {
            $registrations = @($body)
        }
        foreach ($registration in $registrations) {
            foreach ($text in $registration.FindAll({ $args[0] -is [StringConstantExpressionAst] }, $true)) {
                if ($text.StringConstantType -ne 'BareWord' -and $text.Value -match '^\w+-Xdr\w+$') {
                    $node.Workers += $text.Value
                }
            }
        }
        foreach ($key in $targets.Keys) {
            $callee = $index.Functions[$key]
            if (!$callee -or $callee.Name -eq $node.Name) { continue }
            $node.Edges[$callee.Name] = $targets[$key]
            $callee.Callers[$node.Name] = $targets[$key]
        }
    }
    foreach ($root in $index.PublicNames) {
        # A pass-through public command is not an independent private consumer.
        $entry = $nodes[$root]
        if ($entry.Shape.Count -eq 1 -and $entry.Edges.Count -eq 1 -and
            $nodes[@($entry.Edges.Keys)[0]].Public) {
            $entry.Forward = $true
            continue
        }
        $queue = [Collections.Generic.Queue[string]]::new()
        $queue.Enqueue($root)
        while ($queue.Count) {
            $node = $nodes[$queue.Dequeue()]
            if ($node.Roots[$root]) { continue }
            $node.Roots[$root] = $true
            foreach ($next in $node.Edges.Keys) { $queue.Enqueue($next) }
        }
    }
    $nodes
}

function Get-OwnershipOverlap {
    param($Graph)
    $groups = @{}
    foreach ($node in $Graph.Values) {
        $signals = @(
            foreach ($literal in $node.Literals) {
                if ($literal.Value -match '/(?:apiproxy|api|mtp|mcas|security)/[a-z0-9_./-]+') {
                    'Route ' + $Matches[0]
                }
            }
            # Repeated adjacent calls are leads for review, never proof of equivalence.
            for ($i = 2; $i -lt $node.Shape.Count; $i++) {
                'Calls ' + ($node.Shape[($i-2)..$i] -join ' ')
            }
            $parameters = @($node.Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
            if ($parameters.Count -ge 3) { 'Parameters ' + (($parameters | Sort-Object) -join ' ') }
        )
        foreach ($signal in $signals) {
            if (!$groups[$signal]) { $groups[$signal] = @{} }
            $groups[$signal][$node.Name] = $true
        }
    }
    foreach ($signal in $groups.Keys | Sort-Object) {
        if ($groups[$signal].Count -gt 1) {
            [pscustomobject]@{ Signal = $signal; Functions = @($groups[$signal].Keys | Sort-Object) }
        }
    }
}

function Get-PlacementIssue {
    param($Graph, $Policy)
    foreach ($file in $Policy.files.Keys) {
        if ($Policy.files[$file].layer -notin 'infrastructure','feature' -or
            ($file -in 'PortalTransport.ps1','Cache.ps1' -and $Policy.files[$file].layer -ne 'infrastructure')) {
            "Invalid layer for $file"
        }
    }
    foreach ($symbol in $Policy.placement.Keys) {
        $lock = $Policy.placement[$symbol]
        $node = $Graph[$symbol]
        if (!$node -or $node.Path -ne "internal/functions/$($lock.file)" -or
            $Policy.files[$lock.file].layer -ne 'infrastructure' -or $node.Digest -ne $lock.digest -or
            !$lock.owner -or !$lock.reason -or !$lock.retireBy) {
            "Stale or changed placement exception for $symbol in $($lock.file)"
        }
    }
    foreach ($node in $Graph.Values) {
        $file = $node.Path -replace '^internal/functions/', ''
        if ($node.Public -or $Policy.files[$file].layer -ne 'infrastructure') { continue }
        $name = $node.Name
        if ($Policy.placement[$name]) { continue } # Exact function bodies locked above.
        $location = "$file $name"
        $consumers = "callers [$($node.Callers.Keys -join ', ')]"
        foreach ($target in $node.Edges.Keys) {
            $callee = $Graph[$target]
            # Existing neutral dependencies outside the two infrastructure files.
            if ($target -eq 'Update-XdrConnectionSettings' -and $callee.Path -eq 'functions/Update-XdrConnectionSettings.ps1') { continue }
            if ($target -eq 'ConvertTo-XdrFormUrlEncodedBody' -and
                $callee.File -eq 'Invoke-XdrCredentialAuthentication.ps1') { continue }
            if ($callee.Public -or $Policy.placement[$target] -or
                $Policy.files[($callee.Path -replace '^internal/functions/', '')].layer -ne 'infrastructure') {
                "$location line $($node.Edges[$target]) calls feature $target $consumers"
            }
        }
        foreach ($literal in $node.Literals) {
            $value = $literal.Value
            # Control keys and transport error metadata are not feature identities.
            $featureKey = $value -match '^(?:Get|Set)?Xdr\w' -and
                $value -notin 'XdrTenantId','XsrfToken','XdrHttpHeaders','XdrHttpStatusCode','XdrPortalWriteOutcomeUnconfirmed','XdrPortalWriteOutcomeUnconfirmed,*'
            $featurePath = $value -match '/[a-z][a-z0-9_.-]*/'
            $featureTerm = $value -match 'Exposure Management|\bTVM\b|\bvulnerability (row|ID)\b|^(MDE|MDA|MDC|XDR\+MDI|MdatpContext|MtpContext|IsOptIn|previewFeaturesEnabled)$'
            if ($featureKey -or $featurePath -or $featureTerm) {
                "$location line $($literal.Extent.StartLineNumber) contains feature data $consumers"
            }
        }
        foreach ($cmd in $node.Body.FindAll({ $args[0] -is [CommandAst] }, $true)) {
            $parts = $cmd.CommandElements
            for ($i = 1; $i -lt $parts.Count; $i++) {
                $part = $parts[$i]
                $cacheArgument = $parts[$i-1] -is [CommandParameterAst] -and
                    $parts[$i-1].ParameterName -in 'CacheKey','EvictKeys','InvalidateCacheKeys'
                $positionalKey = $i -eq 1 -and $cmd.GetCommandName() -match '(Get|Set|Clear)-XdrCache(Key)?$'
                if (($cacheArgument -or $positionalKey) -and $part -is [StringConstantExpressionAst] -and
                    $part.Value -notin 'XdrTenantId','XsrfToken') {
                    "$location line $($part.Extent.StartLineNumber) supplies a literal cache key $consumers"
                }
            }
        }
        foreach ($parameter in $node.Body.ParamBlock.Parameters) {
            if ($parameter.Name.VariablePath.UserPath -in 'Service','Product','Feature','Workload') {
                "$location line $($parameter.Extent.StartLineNumber) selects a service $consumers"
            }
        }
    }
}

function Get-OwnershipIssue {
    param($Graph, $Policy)
    $seen = @{}
    foreach ($file in $Policy.files.Keys) {
        $group = $Policy.files[$file]
        $owners = @{}
        foreach ($root in $group.single.Keys) {
            foreach ($name in $group.single[$root]) {
                if ($owners[$name]) { "Duplicate single owner for $name" }
                $owners[$name] = $root
            }
        }
        $members = @($group.shared) + @($group.hold) + @($owners.Keys)
        if (!($members -ne $null)) { "Empty ledger file $file" }
        foreach ($name in $members) {
            if (!$name) { continue }
            $node = $Graph[$name]
            if ($seen[$name]) { "Duplicate ledger entry for $name" }
            $seen[$name] = $true
            if (!$node -or $node.Path -cne "internal/functions/$file" -or $node.Name -cne $name) {
                "Stale ledger entry for $name in $file"
                continue
            }
            $count = $node.Roots.Count
            if (($name -in $group.shared -and $count -lt 2) -or ($name -in $group.hold -and $count -ne 0) -or
                ($owners[$name] -and ($count -ne 1 -or !$node.Roots[$owners[$name]]))) {
                "$file line $($node.Line) $name has different consumers [$($node.Roots.Keys -join ', ')]"
            }
        }
    }
    foreach ($node in $Graph.Values) {
        foreach ($worker in $node.Workers) {
            if (!$Graph[$worker]) { "$($node.Name) references missing worker function $worker" }
        }
        if (!$node.Public -and !$seen[$node.Name]) {
            "$($node.Path) line $($node.Line) missing ledger entry for $($node.Name)"
        }
    }
    Get-PlacementIssue $Graph $Policy
}

function Get-OwnershipChange {
    param($Before, $After)
    foreach ($name in (@($Before.Keys) + @($After.Keys) | Sort-Object -Unique)) {
        $old = $Before[$name]
        $new = $After[$name]
        if (!$old) { $kind = 'Added' }
        elseif (!$new) { $kind = 'Removed' }
        elseif ($old.Path -cne $new.Path) { $kind = 'Moved' }
        elseif ($old.Digest -ne $new.Digest) { $kind = 'Edited' }
        elseif (@($old.Callers.Keys | Where-Object { !$new.Callers.ContainsKey($_) }).Count -or
                @($old.Roots.Keys | Where-Object { !$new.Roots.ContainsKey($_) }).Count) { $kind = 'Lost caller' }
        else { continue }
        [pscustomobject]@{ Name = $name; Kind = $kind; Before = $old; After = $new }
    }
}

function Get-PolicyChangeIssue {
    param($Policy, $Previous)
    foreach ($file in $Previous.files.Keys) {
        if ($Previous.files[$file].layer -eq 'infrastructure' -and $Policy.files[$file].layer -eq 'feature') {
            "Cannot reclassify shared infrastructure $file as a feature"
        }
    }
    foreach ($key in $Policy.placement.Keys) {
        foreach ($field in 'file','digest','owner','reason','retireBy') {
            if (!$Previous.placement[$key] -or $Policy.placement[$key][$field] -ne $Previous.placement[$key][$field]) {
                "New or expanded placement exception for $key"
                break
            }
        }
    }
}

function Get-DecisionIssue {
    param($Changes, $Policy, $Previous)
    foreach ($change in $Changes) {
        $name = $change.Name
        $old = $change.Before
        $new = $change.After
        if ((!$old -or $old.Public) -and (!$new -or $new.Public)) { continue }
        $decision = $Policy.decisions[$name]
        if ($old -and !$old.Public -and !$old.Roots.Count -and (!$new -or $new.Public -or $decision.action -in 'inline','remove')) {
            "$name has unresolved consumers. Establish a production path before retirement."
        }
        $retiring = !$new -or $new.Public
        if ($retiring -and $decision.action -notin 'remove','inline','consolidate','reuse') {
            "$name was retired but the decision does not describe retirement"
        }
        if (!$retiring -and $decision.action -in 'remove','inline') {
            "$name still exists despite a retirement decision"
        }
        if ($retiring -and ($old.Dynamic.Count -or $old.References.Count) -and !$decision.dispatchProof) {
            "$name has dynamic dispatch or non-call references. Record dispatchProof before retirement."
        }
        if (!$decision -or $decision.action -notin 'retain','reuse','extend','consolidate','inline','remove' -or
            !$decision.owner -or !$decision.alternative -or !$decision.contract -or !$decision.test -or
            ($Previous.decisions[$name] -and
             ($decision | ConvertTo-Json -Compress) -eq ($Previous.decisions[$name] | ConvertTo-Json -Compress))) {
            "$name ($($change.Kind)) needs a fresh ownership decision with alternative, contract, owner and test"
        }
        if ($new -and !$new.Public -and !$new.Roots.Count -and !$old) {
            "$name has no proven production consumer"
        }
        if ($new -and !$new.Public -and $new.Roots.Count -lt 2 -and
            (!$decision.reason -or !$decision.retireBy -or $decision.digest -ne $new.Digest)) {
            "$name needs a scoped exception with reason, retirement milestone and source digest"
        }
    }
}
