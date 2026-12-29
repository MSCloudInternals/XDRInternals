Describe 'Portal read ownership and isolation' {
    InModuleScope XDRInternals {
        BeforeEach {
            $variables = $ExecutionContext.SessionState.PSVariable
            $saved = foreach ($name in 'session','headers','XdrBaseUrl','XdrConnection','XdrRetainedBrowserProfilePath','XdrCacheStore','XdrCacheRevocations') {
                $path = "script:$name"
                @{ Path = $path; Exists = $null -ne $variables.Get($path); Value = $variables.GetValue($path) }
                $variables.Set($path, $null)
            }
            $script:XdrCacheRevocations = @{}
            Mock Invoke-WebRequest { throw 'unexpected HTTP' }
            Mock Invoke-RestMethod { throw 'unexpected HTTP' }
            Set-XdrConnectionSettings -SccAuth fixture -Xsrf fixture -TenantId tenant-a 6>$null
            $state = @{ Reads = 0; Seen = 0 }
            Mock Invoke-XdrPortalRequest {
                $state.Reads++
                if ($state.Deny) {
                    $error403 = [InvalidOperationException]::new('denied')
                    $error403.Data['XdrHttpStatusCode'] = 403
                    throw $error403
                }
                if ($state.Fail) { throw 'unavailable' }
                if ($state.Rotate) {
                    $WebSession.Cookies.Add([Net.Cookie]::new('sccauth','changed','/','security.microsoft.com'))
                    throw 'transport failed'
                }
                foreach ($id in 1,2) {
                    [pscustomobject]@{
                        Id = $id; ruleId = "r$id"; version = 1; updateKey = 'v1'; scope = 'Tags'
                        tags = @(if ($state.Reads -gt 1) { 'Servers' })
                    }
                }
            }
        }
        AfterEach {
            foreach ($item in $saved) {
                if ($item.Exists) { $variables.Set($item.Path, $item.Value) }
                else { $variables.Remove($item.Path) }
            }
        }

        It 'returns null without caching a response missing AlertThresholds' {
            Mock Invoke-XdrPortalRequest { [pscustomobject]@{ IsRecommendedTestModeEnabled = $false } }

            $result = Get-XdrIdentityAlertThreshold -ErrorAction Stop

            ($null -eq $result) | Should -BeTrue
            Get-XdrCache -CacheKey XdrIdentityAlertThreshold | Should -BeNullOrEmpty
        }

        It 'skips title enrichment for a single null threshold' {
            Mock Invoke-XdrPortalRequest { [pscustomobject]@{ AlertThresholds = @($null) } }
            $result = Get-XdrIdentityAlertThreshold -ErrorAction Stop
            ($null -eq $result) | Should -BeTrue
        }

        It 'preserves the provider error without an error context under <mode>' -ForEach @(
            @{ mode = 'Continue'; count = 1 }
            @{ mode = 'SilentlyContinue'; count = 0 }
        ) {
            $failure = [InvalidOperationException]::new('fixture provider failure')
            $output = @(Invoke-XdrPortalRead -Fetch { throw $failure } -NonTerminatingError `
                -ErrorAction $mode -ErrorVariable readErrors 2>&1)

            $output | Should -HaveCount $count
            $readErrors[-1] | Should -BeOfType ([Management.Automation.ErrorRecord])
            [object]::ReferenceEquals($failure, $readErrors[-1].Exception) | Should -BeTrue
            if ($mode -eq 'Continue') {
                $output[0] | Should -BeOfType ([Management.Automation.ErrorRecord])
                [object]::ReferenceEquals($failure, $output[0].Exception) | Should -BeTrue
            }
        }

        It 'warns on both cold and warm saved-function lists' {
            foreach ($pass in 1,2) {
                $null = Get-XdrAdvancedHuntingFunction -WarningAction SilentlyContinue -WarningVariable notices
                $notices | Should -HaveCount 1
                $notices[0].Message | Should -BeLike 'Without specifying an ID,*'
            }
            $state.Reads | Should -Be 1
        }

        It 'copies only the requested prefix on cold and warm reads' {
            $later = [pscustomobject]@{ Id = 2 }
            $getter = { $state.Seen++; 'later' }.GetNewClosure()
            $later | Add-Member ScriptProperty Probe $getter { param($value) }
            $state.Rows = @([pscustomobject]@{ Id = 1; Details = @{ Tags = @('original') } }, $later)
            Mock Invoke-XdrPortalRequest { return ,$state.Rows }

            foreach ($pass in 1,2) {
                $first = Get-XdrAdvancedHuntingFunction -WarningAction Ignore | Select-Object -First 1
                $first.Id | Should -Be 1
                $first.Details.Tags[0] | Should -BeExactly original
                $first.Id = 99
                $first.Details.Tags[0] = 'edited'
                $state.Seen | Should -Be 0
            }
            @(Get-XdrAdvancedHuntingFunction -WarningAction Ignore).Count | Should -Be 2
            $state.Seen | Should -Be 1
            Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
        }

        It 'adopts newly created headers when renewing a selector-only legacy session' {
            $script:headers = $null
            $script:XdrConnection = $null
            Clear-XdrCache -CacheKey XsrfToken
            Mock Invoke-XdrPortalRequest {
                $WebSession.Cookies.Add([Net.Cookie]::new('XSRF-TOKEN','renewed','/','security.microsoft.com'))
                @{ StatusCode = 200 }
            } -ParameterFilter { $RawResponse -and $Uri -eq 'https://security.microsoft.com/?tid=tenant-a' }
            Mock Invoke-XdrPortalRequest {
                [pscustomobject]@{ Tables = @([pscustomobject]@{ Name = 'Example' }) }
            } -ParameterFilter { $Uri -like '*/schema' -and $Headers['X-XSRF-TOKEN'] -eq 'renewed' }

            (Get-XdrAdvancedHuntingTableSchema -ErrorAction Stop).Name | Should -BeExactly Example
            (Get-XdrAdvancedHuntingTableSchema -ErrorAction Stop).Name | Should -BeExactly Example
            (Get-XdrCache -CacheKey XdrAdvancedHuntingTableSchema -TenantId tenant-a).Value.Name | Should -BeExactly Example
            Should -Invoke Invoke-XdrPortalRequest -Times 2 -Exactly
        }

        It 'allows the full Get | Remove pipeline and refetches on the next read' {
            Mock Invoke-XdrPortalWriteRequest { $state.Seen++ }
            Get-XdrAdvancedHuntingFunction -WarningAction Ignore | Remove-XdrAdvancedHuntingFunction -Confirm:$false -ErrorAction Stop
            $state.Seen | Should -Be 2
            $null = Get-XdrAdvancedHuntingFunction -WarningAction Ignore
            $state.Reads | Should -Be 2
        }

        It 'allows tag recovery to invalidate without truncating a rule pipeline' {
            Get-XdrEndpointConfigurationCustomCollectionRule | ForEach-Object {
                $state.Seen++
                if ($state.Seen -eq 1) {
                    $connection = Get-XdrPortalConnectionSnapshot
                    $state.Tags = Resolve-XdrCustomCollectionRuleTagPayload -Scope Tags -ExistingRule $_ `
                        -RefreshMissingTags -Connection $connection -RequestHeaders $connection.Headers
                }
            }
            $state.Seen | Should -Be 2
            $state.Tags | Should -Be 'Servers'
            $null = Get-XdrEndpointConfigurationCustomCollectionRule
            $state.Reads | Should -Be 3
        }

        It 'stops before row two on <change> (warm=<warm>)' -ForEach @(
            foreach ($warm in $false,$true) {
                foreach ($change in 'replacement','clear then replacement','denial','tenant clear','global clear') {
                    @{ warm = $warm; change = $change }
                }
            }
        ) {
            if ($warm) { $null = Get-XdrEndpointConfigurationAuthenticatedTelemetry }
            {
                Get-XdrEndpointConfigurationAuthenticatedTelemetry | ForEach-Object {
                    $state.Seen++
                    if ($state.Seen -ne 1) { return }
                    switch ($change) {
                        'tenant clear' { Clear-XdrCache -TenantId tenant-a; return }
                        'global clear' { Clear-XdrCache; return }
                        'clear then replacement' { Clear-XdrCache -CacheKey GetXdrEndpointConfigurationAuthenticatedTelemetry }
                        'denial' { $state.Deny = $true }
                    }
                    $null = Get-XdrEndpointConfigurationAuthenticatedTelemetry -Force -ErrorAction SilentlyContinue
                }
            } | Should -Throw $(if ($change -eq 'global clear') { '*connection changed*' } else { '*cached read was superseded*' })
            $state.Seen | Should -Be 1
        }

        It 'revokes the saved-function reader on a forced 403 after <prior> (warm=<warm>)' -ForEach @(
            foreach ($warm in $false,$true) {
                foreach ($prior in 'no change','remove','failed refresh') {
                    @{ warm = $warm; prior = $prior }
                }
            }
        ) {
            Mock Invoke-XdrPortalWriteRequest {}
            if ($warm) { $null = Get-XdrAdvancedHuntingFunction -WarningAction Ignore }
            {
                Get-XdrAdvancedHuntingFunction -WarningAction Ignore | ForEach-Object {
                    $state.Seen++
                    if ($state.Seen -eq 1) {
                        if ($prior -eq 'remove') {
                            $_ | Remove-XdrAdvancedHuntingFunction -Confirm:$false -ErrorAction Stop
                        } elseif ($prior -eq 'failed refresh') {
                            $state.Fail = $true
                            $null = Get-XdrAdvancedHuntingFunction -Force -WarningAction Ignore -ErrorAction SilentlyContinue
                            $state.Fail = $false
                        }
                        $state.Deny = $true
                        $null = Get-XdrAdvancedHuntingFunction -Force -WarningAction Ignore -ErrorAction SilentlyContinue
                    }
                }
            } | Should -Throw '*cached read was superseded*'
            $state.Seen | Should -Be 1
            $state.Reads | Should -Be (2 + [int]($prior -eq 'failed refresh'))
            Get-XdrCache -CacheKey XdrAdvancedHuntingFunction | Should -BeNullOrEmpty
        }

        It 'stops a detached reader on <scope> revocation even without a replacement slot' -ForEach @(
            @{ scope = 'key'; variant = '' }
            @{ scope = 'variants'; variant = 'A' }
            @{ scope = 'tenant'; variant = 'A' }
            @{ scope = 'global'; variant = 'A' }
        ) {
            # Keep the selector unchanged so only cache invalidation can stop this read.
            Clear-XdrCache -CacheKey XdrTenantId
            {
                Invoke-XdrPortalRead -CacheKey Example -Variant $variant -Fetch { 1,2 } | ForEach-Object {
                    $state.Seen++
                    if ($state.Seen -ne 1) { return }
                    Clear-XdrCache -CacheKey Example -IncludeVariants
                    switch ($scope) {
                        'key' { Clear-XdrCache -CacheKey Example -Revoke }
                        'variants' { Clear-XdrCache -CacheKey Example -Revoke -IncludeVariants }
                        'tenant' { Clear-XdrCache -TenantId tenant-a }
                        'global' { Clear-XdrCache }
                    }
                }
            } | Should -Throw '*cached read was superseded*'
            $state.Seen | Should -Be 1
        }

        It 'keeps a new variant reader alive across unrelated revocations' {
            Clear-XdrCache -CacheKey Example/A -Revoke
            Invoke-XdrPortalRead -CacheKey Example -Variant A -Fetch { 1,2 } | ForEach-Object {
                $state.Seen++
                if ($state.Seen -eq 1) {
                    Clear-XdrCache -CacheKey Example -IncludeVariants
                    Clear-XdrCache -CacheKey Example -Revoke
                    Clear-XdrCache -CacheKey Example/B -Revoke
                    Clear-XdrCache -TenantId tenant-b
                }
            }
            $state.Seen | Should -Be 2
        }

        It 'continues a warm reader when a retaining refresh fails' {
            $null = Get-XdrEndpointConfigurationAuthenticatedTelemetry
            $state.Fail = $true
            Get-XdrEndpointConfigurationAuthenticatedTelemetry | ForEach-Object {
                $state.Seen++
                if ($state.Seen -eq 1) { $null = Get-XdrEndpointConfigurationAuthenticatedTelemetry -Force -ErrorAction SilentlyContinue }
            }
            $state.Seen | Should -Be 2
            @(Get-XdrEndpointConfigurationAuthenticatedTelemetry).Count | Should -Be 2
            $state.Reads | Should -Be 2
        }

        It 'preserves auth change on <getter>' -ForEach @(
            'Get-XdrTenantContext','Get-XdrAdvancedHuntingTableSchema','Get-XdrEndpointConfigurationAuthenticatedTelemetry',
            'Get-XdrEndpointLicenseReport','Get-XdrStreamingApiConfiguration','Get-XdrIdentityAlertThreshold',
            'Get-XdrAdvancedHuntingFunction','Get-XdrEndpointConfigurationCustomCollectionRule','Get-XdrMtoTenantList' |
                ForEach-Object { @{ getter = $_ } }
        ) {
            $state.Rotate = $true
            { & $getter -Force -WarningAction Ignore -ErrorAction Continue } | Should -Throw '*XDR authentication changed during the read*'
            $script:session | Should -BeNullOrEmpty
            Get-XdrCache -CacheKey XdrTenantId | Should -BeNullOrEmpty
        }

        It 'detects mutable <field> between rows' -ForEach @(
            'header','session','origin','token','selector','generation' | ForEach-Object { @{ field = $_ } }
        ) {
            {
                Get-XdrEndpointConfigurationAuthenticatedTelemetry | ForEach-Object {
                    $state.Seen++
                    switch ($field) {
                        'header' { $script:headers['x-tid'] = 'other' }
                        'session' { $script:session.Headers['x-tid'] = 'other' }
                        'origin' { $script:XdrBaseUrl = 'https://security.microsoft.us/' }
                        'token' { $script:headers['X-XSRF-TOKEN'] = 'other' }
                        'selector' { Set-XdrCache -CacheKey XdrTenantId -Value other -TTLMinutes 5 }
                        'generation' { Set-XdrConnectionSettings -ResetWebSession }
                    }
                }
            } | Should -Throw '*XDR connection changed*'
            $state.Seen | Should -Be 1
        }

        It 'blocks a same-count routing change on case-sensitive <source> headers' -ForEach @(
            @{ source = 'session' }
            @{ source = 'request' }
        ) {
            if ($source -eq 'session') {
                $script:session.Headers = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
                $map = $script:session.Headers
            } else {
                $script:headers = [hashtable]::new($script:headers, [StringComparer]::Ordinal)
                $map = $script:headers
            }
            $map['unrelated'] = 'fixture'
            {
                Get-XdrEndpointConfigurationAuthenticatedTelemetry | ForEach-Object {
                    $state.Seen++
                    $null = $map.Remove('unrelated')
                    $map['X-Tid'] = 'other'
                }
            } | Should -Throw '*XDR connection changed*'
            $state.Seen | Should -Be 1
        }

        It 'does not republish an older fill after a nested request' {
            {
                Invoke-XdrPortalRead -CacheKey Example -Fetch {
                    $null = Invoke-XdrPortalRead -CacheKey Example -Fetch { 'new' }
                    'old'
                }
            } | Should -Throw '*superseded*'
            (Get-XdrCache -CacheKey Example).Value | Should -BeExactly new
        }

        It 'evicts variants and associated keys on a wrapped StatusCode denial' {
            $null = Invoke-XdrPortalRead -CacheKey Example -Variant A -Fetch { 'original' }
            Set-XdrCache -CacheKey Other -Value old -TTLMinutes 5
            $denied = [Net.Http.HttpRequestException]::new('forbidden', $null, [Net.HttpStatusCode]::Forbidden)
            {
                Invoke-XdrPortalRead -CacheKey Example -Variant B -EvictKeys Other -Fetch {
                    throw [Management.Automation.MethodInvocationException]::new('wrapped', $denied)
                }
            } | Should -Throw '*wrapped*'
            Get-XdrCache -CacheKey Other | Should -BeNullOrEmpty
            Invoke-XdrPortalRead -CacheKey Example -Variant A -Fetch { 'new' } | Should -BeExactly new
        }

        It 'copies integer dictionary keys as keys and isolates their values' {
            $raw = [Collections.Generic.Dictionary[int,object]]::new()
            $raw.Add(42, @{ Name = 'original' })
            $copy = Copy-XdrCachedValue $raw
            $copy[42].Name | Should -BeExactly original
            $copy[42].Name = 'edited'
            $raw[42].Name | Should -BeExactly original
        }

        It 'looks up sorted integer keys by value instead of position' {
            $raw = [Collections.Generic.SortedDictionary[int,object]]::new()
            $raw.Add(1, 'one')
            $raw.Add(2, 'two')
            $copy = Copy-XdrCachedValue $raw
            $copy[1] | Should -BeExactly one
            $copy[2] | Should -BeExactly two
        }

        It 'preserves case-insensitive PowerShell hashtable lookups and isolates edits' {
            $raw = @{ Name = 'original' }
            $copy = Copy-XdrCachedValue $raw
            $copy.name | Should -BeExactly original
            $copy.name = 'edited'
            $copy.Name | Should -BeExactly edited
            $raw.Name | Should -BeExactly original
        }

        It 'keeps an ordinal hashtable case-sensitive and isolates nested values' {
            $raw = [hashtable]::new([StringComparer]::Ordinal)
            $raw.Add('Tag', @{ Name = 'original' })
            $copy = Copy-XdrCachedValue $raw
            $copy.ContainsKey('tag') | Should -BeFalse
            $copy['Tag'].Name = 'edited'
            $raw['Tag'].Name | Should -BeExactly original
        }

        It 'uses PowerShell lookup semantics when a sorted map has no equality comparer' {
            $raw = [Collections.Generic.SortedDictionary[string,object]]::new()
            $raw.Add('Name', 'original')
            $copy = Copy-XdrCachedValue $raw
            $copy.name | Should -BeExactly original
        }

        It 'preserves case-insensitive ordered lookups and isolates edits' {
            $raw = [ordered]@{ Name = 'original' }
            $copy = Copy-XdrCachedValue $raw
            $copy.name | Should -BeExactly original
            $copy.name = 'edited'
            $copy.Name | Should -BeExactly edited
            $raw.Name | Should -BeExactly original
        }

        It 'keeps ordered keys that differ only by case in their original order' {
            $raw = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
            $raw.Add('Tag', 1)
            $raw.Add('tag', 2)
            $copy = Copy-XdrCachedValue $raw
            $copy.Count | Should -Be 2
            $copy['Tag'] | Should -Be 1
            $copy['tag'] | Should -Be 2
            @($copy.Keys) | Should -BeExactly @('Tag','tag')
        }

        It 'preserves distinct case-sensitive dictionary keys' {
            $raw = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
            $raw.Add('Tag', 1)
            $raw.Add('tag', 2)
            $copy = Copy-XdrCachedValue $raw
            $copy.Count | Should -Be 2
            $copy['Tag'] | Should -Be 1
            $copy['tag'] | Should -Be 2
        }

        It 'isolates nested column metadata even with the flat children hint' {
            $raw = [pscustomobject]@{ Columns = @([pscustomobject]@{ Name = 'C'; Metadata = @{ Tags = @('original') } }) }
            $copy = Copy-XdrCachedValue $raw -FlatChildren
            $copy.Columns[0].Metadata.Tags[0] = 'edited'
            $raw.Columns[0].Metadata.Tags[0] | Should -BeExactly original
        }

        It 'deep copies nested dictionaries, arrays of arbitrary rank and read-only URI properties' {
            $cube = [object[,,]]::new(2,2,2)
            $cube[1,1,1] = @{ value = 'original' }
            $raw = [pscustomobject]@{
                Map = [ordered]@{ Nested = @{ items = @(,@(,@(,@('leaf')))); empty = @() } }
                Cube = $cube
                Address = [uri]'https://example.test/a/b'
            }
            $copy = Copy-XdrCachedValue $raw
            $copy.Map.Nested.items[0][0][0][0] = 'changed'
            $copy.Cube[1,1,1].value = 'changed'
            $raw.Map.Nested.items[0][0][0][0] | Should -BeExactly leaf
            $raw.Cube[1,1,1].value | Should -BeExactly original
            $copy.Cube.Rank | Should -Be 3
            $copy.Map.Nested.empty.Length | Should -Be 0
            $copy.Address.Segments.Length | Should -Be 3
        }

        It 'preserves the expanded schema type and isolates columns on cold and warm reads' {
            $response = [pscustomobject]@{ Tables = @([pscustomobject]@{ Name = 'T'; Columns = @([pscustomobject]@{ Name = 'C' }) }) }
            Mock Invoke-XdrPortalRequest { $response }
            $expected = $response | Select-Object -ExpandProperty Tables
            $cold = Get-XdrAdvancedHuntingTableSchema
            $cold.Columns[0].Name = 'edited'
            $warm = Get-XdrAdvancedHuntingTableSchema
            $warm.PSObject.TypeNames | Should -Be $expected.PSObject.TypeNames
            $warm.Columns[0].Name | Should -BeExactly C
            Should -Invoke Invoke-XdrPortalRequest -Exactly -Times 1
        }

        It 'refuses conflicting TenantContext data and retries with the same connection' {
            Mock Invoke-XdrPortalRequest { @{ AuthInfo = @{ TenantId = 'tenant-b' } } }
            { Get-XdrTenantContext } | Should -Throw '*conflicts*'
            Get-XdrCache -CacheKey XdrTenantContext | Should -BeNullOrEmpty
            Mock Invoke-XdrPortalRequest { @{ AuthInfo = @{ TenantId = 'tenant-a' } } }
            (Get-XdrTenantContext).AuthInfo.TenantId | Should -BeExactly tenant-a
        }

        It 'merges an ordered header map and preserves singleton response arrays for uncached POSTs' {
            # Use the legacy dictionary interface to exercise non-hashtable session headers.
            $script:headers = [ordered]@{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a'; 'X-XSRF-TOKEN' = 'fixture' }
            $connection = Get-XdrPortalConnectionSnapshot -IncludeCacheScope
            Mock Invoke-XdrPortalRequest {
                $state.Sent = $Headers
                ,@('one')
            }
            $result = Invoke-XdrPortalRead -Connection $connection -CacheKey Example -TTLMinutes 0 -SingleObject -Fetch {
                param($bound)
                Invoke-XdrBoundPortalRead -Connection $bound -Method Post -Uri "$($bound.BaseUrl)/fixture" -Headers @{ test = 'value' } -Body '{}'
            }
            $result.GetType().IsArray | Should -BeTrue
            $result.Length | Should -Be 1
            $state.Sent.test | Should -BeExactly value
            $state.Sent['x-tid'] | Should -BeExactly tenant-a
            $script:headers.Contains('test') | Should -BeFalse
            Get-XdrCache -CacheKey Example | Should -BeNullOrEmpty
        }

        It 'keeps data origin-bound without discarding expired control metadata' {
            Set-XdrCache -CacheKey XdrTenantId -Value tenant-a -TTLMinutes -1
            Set-XdrCache -CacheKey Example -Value old -TTLMinutes -1
            Get-XdrCache -CacheKey Example | Should -BeNullOrEmpty
            Set-XdrCache -CacheKey Example -Value valid -TTLMinutes 1
            (Get-XdrCache -CacheKey Example).Value | Should -BeExactly valid
            $script:XdrBaseUrl = 'https://security.microsoft.us/'
            Get-XdrCache -CacheKey Example | Should -BeNullOrEmpty
            (Get-XdrCache -CacheKey XdrTenantId).Value | Should -BeExactly tenant-a
        }
    }
}
