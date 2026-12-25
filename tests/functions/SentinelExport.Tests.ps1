Describe 'Sentinel HTTP Data Collector export' {
    InModuleScope XDRInternals {
        BeforeEach {
            Set-XdrSentinelConnection -WorkspaceId 'synthetic' -SharedKey 'AQID' -Confirm:$false
            $script:received = [System.Collections.Generic.List[string]]::new()
            Mock Invoke-XdrPortalRequest {
                $script:received.Add([Text.Encoding]::UTF8.GetString($Body))
                [pscustomobject]@{StatusCode = 200}
            }
        }

        It 'sends explicit records as flat JSON arrays and passes through accepted originals' {
            $records = @([pscustomobject]@{id=1}, [pscustomobject]@{id=2}, [pscustomobject]@{id=3})
            $passed = Export-XdrToSentinel -FlattenInput -Data $records -LogType Example -BatchSize 2 -PassThru -TimestampField time
            $script:received.Count | Should -Be 2
            $script:received[0] | Should -Be '[{"id":1},{"id":2}]'
            $script:received[1] | Should -Be '[{"id":3}]'
            $passed.Count | Should -Be 3
            [object]::ReferenceEquals($passed[0], $records[0]) | Should -BeTrue
            Should -Invoke Invoke-XdrPortalRequest -Times 2 -Exactly -ParameterFilter {
                $Headers['time-generated-field'] -eq 'time' -and $Headers['Log-Type'] -eq 'Example'
            }
        }

        It 'signs the exact UTF-8 byte sequence it submits' {
            Mock Invoke-XdrPortalRequest {
                ($Body -is [byte[]]) | Should -BeTrue
                $wire = [Text.Encoding]::UTF8.GetString($Body)
                ($wire | ConvertFrom-Json)[0].label | Should -BeExactly 'é'
                $signed = "POST`n$($Body.Length)`napplication/json`nx-ms-date:$($Headers['x-ms-date'])`n/api/logs"
                $hmac = [Security.Cryptography.HMACSHA256]::new([Convert]::FromBase64String('AQID'))
                try { $signature = [Convert]::ToBase64String($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($signed))) }
                finally { $hmac.Dispose() }
                $Headers.Authorization | Should -BeExactly "SharedKey synthetic:$signature"
                [pscustomobject]@{StatusCode = 200}
            }
            Export-XdrToSentinel -Data @{label='é'} -LogType Example
            Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
        }

        It 'retains an unconfirmed batch and emits only previously accepted pipeline records' -ForEach @(
            @{failure='exception'}
            @{failure='HTTP 500'}
        ) {
            $script:failureMode = $failure
            Mock Invoke-XdrPortalRequest {
                $script:received.Add([Text.Encoding]::UTF8.GetString($Body))
                if ($script:received.Count -eq 1) { return [pscustomobject]@{StatusCode = 200} }
                if ($script:failureMode -eq 'exception') { throw 'simulated transport failure' }
                [pscustomobject]@{StatusCode = 500}
            }

            $passed = [System.Collections.Generic.List[int]]::new()
            $caught = $null
            try {
                1..5 | ForEach-Object { @{id=$_} } |
                    Export-XdrToSentinel -LogType Example -BatchSize 2 -PassThru |
                    ForEach-Object { $passed.Add($_.id) }
            }
            catch { $caught = $_ }
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchUnconfirmed'
            $caught.TargetObject.Count | Should -Be 2
            $caught.TargetObject[0].id | Should -Be 3
            $caught.TargetObject[1].id | Should -Be 4
            $passed.ToArray() -join ',' | Should -Be '1,2'
            Should -Invoke Invoke-XdrPortalRequest -Times 2 -Exactly
        }

        It 'retains the valid buffered record and null after a confirmed batch for <inputMode> input' -ForEach @(
            @{inputMode='explicit'}
            @{inputMode='pipeline'}
        ) {
            $records = @(@{id=1}, @{id=2}, @{id=3}, $null)
            $passed = [System.Collections.Generic.List[object]]::new()
            $caught = $null
            try {
                if ($inputMode -eq 'explicit') {
                    Export-XdrToSentinel -FlattenInput -Data $records -LogType Example -BatchSize 2 -PassThru |
                        ForEach-Object { $passed.Add($_) }
                }
                else {
                    $records | Export-XdrToSentinel -LogType Example -BatchSize 2 -PassThru -ErrorAction Stop |
                        ForEach-Object { $passed.Add($_) }
                }
            }
            catch { $caught = $_ }
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchPreparationFailed'
            $caught.Exception.Message | Should -Match 'before sending'
            $caught.TargetObject.Count | Should -Be 2
            [object]::ReferenceEquals($caught.TargetObject[0], $records[2]) | Should -BeTrue
            ($null -eq $caught.TargetObject[1]) | Should -BeTrue
            $passed.Count | Should -Be 2
            [object]::ReferenceEquals($passed[0], $records[0]) | Should -BeTrue
            [object]::ReferenceEquals($passed[1], $records[1]) | Should -BeTrue
            Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
        }

        It 'preserves one flush per input binding with legacy batch size <size>' -ForEach @(
            @{size=0}
            @{size=-2}
        ) {
            $records = @(@{id=1}, @{id=2})
            Export-XdrToSentinel -Data $records -LogType Example -BatchSize $size
            $records | Export-XdrToSentinel -LogType Example -BatchSize $size
            $script:received.Count | Should -Be 3
            $legacyBatch = [System.Collections.Generic.List[object]]::new()
            $legacyBatch.Add($records)
            $legacyJson = $legacyBatch | ConvertTo-Json -Depth 10 -Compress
            $script:received[0] | Should -BeExactly "[$legacyJson]"
            $script:received[1] | Should -Be '[{"id":1}]'
            $script:received[2] | Should -Be '[{"id":2}]'
        }

        It 'preserves published explicit <kind> grouping and the identities of confirmed inputs by default' -ForEach @(
            @{kind='array'}
            @{kind='list'}
        ) {
            $records = @(@{id=1}, @{id=2})
            if ($kind -eq 'list') {
                $collection = [System.Collections.Generic.List[object]]::new()
                foreach ($r in $records) { $collection.Add($r) }
            } else { $collection = $records }
            $legacyBatch = [System.Collections.Generic.List[object]]::new()
            $legacyBatch.Add($collection)
            $publishedBody = '[' + ($legacyBatch | ConvertTo-Json -Depth 10 -Compress) + ']'
            $passed = Export-XdrToSentinel -Data $collection -LogType Example -PassThru
            $script:received.Count | Should -Be 1
            $script:received[0] | Should -BeExactly $publishedBody
            $passed.Count | Should -Be 2
            [object]::ReferenceEquals($passed[0], $records[0]) | Should -BeTrue
            [object]::ReferenceEquals($passed[1], $records[1]) | Should -BeTrue
        }

        It 'keeps a null element in a valid default explicit <kind> and acknowledges its elements once' -ForEach @(
            @{kind='array'}
            @{kind='list'}
        ) {
            $records = @(@{id=1}, $null, @{id=2})
            if ($kind -eq 'list') {
                $collection = [System.Collections.Generic.List[object]]::new()
                foreach ($item in $records) { $collection.Add($item) }
            } else { $collection = $records }
            $legacy = [System.Collections.Generic.List[object]]::new()
            $legacy.Add($collection)
            $expected = '[' + ($legacy | ConvertTo-Json -Depth 10 -Compress) + ']'
            $passed = @(Export-XdrToSentinel -Data $collection -LogType Example -PassThru)
            $passed.Count | Should -Be 3
            [object]::ReferenceEquals($passed[0], $records[0]) | Should -BeTrue
            ($null -eq $passed[1]) | Should -BeTrue
            [object]::ReferenceEquals($passed[2], $records[2]) | Should -BeTrue
            $script:received[0] | Should -BeExactly $expected
            Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
        }

        It 'preserves empty default collections and sends zero records with flattening' {
            $empty = [object[]]@()
            $group = [System.Collections.Generic.List[object]]::new()
            $group.Add($empty)
            $expected = '[' + ($group | ConvertTo-Json -Depth 10 -Compress) + ']'
            @(Export-XdrToSentinel -Data $empty -LogType Example -PassThru).Count | Should -Be 0
            @(Export-XdrToSentinel -Data $empty -FlattenInput -LogType Example -PassThru).Count | Should -Be 0
            $script:received[0] | Should -BeExactly $expected
            Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
        }

        It 'retains each original from an unconfirmed legacy collection without acknowledging it' {
            $records = @(@{id=1}, @{id=2})
            Mock Invoke-XdrPortalRequest { throw 'simulated lost HTTP response' }
            $passed = [System.Collections.Generic.List[object]]::new()
            $caught = $null
            try {
                Export-XdrToSentinel -Data $records -LogType Example -PassThru |
                    ForEach-Object { $passed.Add($_) }
            }
            catch { $caught = $_ }
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchUnconfirmed'
            $caught.Exception.Message | Should -Match 'was not confirmed'
            $caught.TargetObject.Count | Should -Be 2
            [object]::ReferenceEquals($caught.TargetObject[0], $records[0]) | Should -BeTrue
            [object]::ReferenceEquals($caught.TargetObject[1], $records[1]) | Should -BeTrue
            $passed.Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
        }

        It 'keeps reused <kind> groups aligned with original records on HTTP <status>' -ForEach @(
            @{kind='array';status=200}
            @{kind='array';status=500}
            @{kind='list';status=200}
            @{kind='list';status=500}
        ) {
            $first = [pscustomobject]@{id=1}
            $second = [pscustomobject]@{id=2}
            if ($kind -eq 'array') { $collection = @($first) }
            else {
                $collection = [System.Collections.Generic.List[object]]::new()
                $collection.Add($first)
            }
            $script:mockStatus = $status
            Mock Invoke-XdrPortalRequest {
                $script:received.Add([Text.Encoding]::UTF8.GetString($Body))
                [pscustomobject]@{StatusCode = $script:mockStatus}
            }
            $passed = [System.Collections.Generic.List[object]]::new()
            $caught = $null
            try {
                & {
                    ,$collection
                    $collection[0] = $second
                    ,$collection
                } | Export-XdrToSentinel -LogType Example -PassThru |
                    ForEach-Object { $passed.Add($_) }
            }
            catch { $caught = $_ }

            $script:received.Count | Should -Be 1
            $ids = [regex]::Matches($script:received[0], '"id":([0-9]+)')
            @($ids | ForEach-Object { $_.Groups[1].Value }) -join ',' | Should -Be '1,2'
            if ($status -eq 200) {
                $caught | Should -BeNullOrEmpty
                $result = $passed
            }
            else {
                $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchUnconfirmed'
                $passed.Count | Should -Be 0
                $result = $caught.TargetObject
            }
            $result.Count | Should -Be 2
            [object]::ReferenceEquals($result[0], $first) | Should -BeTrue
            [object]::ReferenceEquals($result[1], $second) | Should -BeTrue
        }

        It 'keeps ETS metadata scoped to each empty legacy array' {
            $plain = [object[]]::new(0)
            $decorated = [object[]]::new(0)
            $decorated = Add-Member -InputObject $decorated -NotePropertyName EarlierGroup -NotePropertyValue 'only-in-decorated' -PassThru

            Export-XdrToSentinel -Data $plain -LogType Example
            Export-XdrToSentinel -Data $decorated -LogType Example
            Export-XdrToSentinel -Data $plain -LogType Example

            $script:received.Count | Should -Be 3
            $script:received[0] | Should -Not -Match 'EarlierGroup'
            $script:received[1] | Should -Match '"EarlierGroup":"only-in-decorated"'
            $script:received[2] | Should -BeExactly $script:received[0]
        }

        It 'returns buffered and already enumerated originals when <mode> enumeration fails' -ForEach @(
            @{mode='legacy';flatten=$false}
            @{mode='flattened';flatten=$true}
        ) {
            if (-not ('XdrSentinelThrowingEnumerable' -as [type])) {
                Add-Type @'
using System;
using System.Collections;
public sealed class XdrSentinelThrowingEnumerable : IEnumerable {
    private readonly object item;
    public XdrSentinelThrowingEnumerable(object item) { this.item = item; }
    public IEnumerator GetEnumerator() {
        yield return this.item;
        throw new InvalidOperationException("synthetic enumeration failure");
    }
}
'@
            }

            $first = [pscustomobject]@{id=1}
            $second = [pscustomobject]@{id=2}
            $failing = [XdrSentinelThrowingEnumerable]::new($second)
            $passed = [System.Collections.Generic.List[object]]::new()
            $caught = $null
            try {
                & { $first; ,$failing } | Export-XdrToSentinel -LogType Example -FlattenInput:$flatten -PassThru |
                    ForEach-Object { $passed.Add($_) }
            }
            catch { $caught = $_ }
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchPreparationFailed'
            $caught.TargetObject.Count | Should -Be 2
            [object]::ReferenceEquals($caught.TargetObject[0], $first) | Should -BeTrue
            [object]::ReferenceEquals($caught.TargetObject[1], $second) | Should -BeTrue
            $passed.Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -Times 0 -Exactly
        }

        It 'retains the batch on <failure> before transport' -ForEach @(
            @{failure='invalid signature key'}
            @{failure='serialization error'}
        ) {
            $records = @(@{id=1}, @{id=2})
            if ($failure -eq 'invalid signature key') {
                Set-XdrSentinelConnection -WorkspaceId 'synthetic' -SharedKey 'invalid!' -Confirm:$false
            }
            else {
                $records[1] = @{0='non-string key'}
            }

            $passed = [System.Collections.Generic.List[object]]::new()
            $caught = $null
            try {
                Export-XdrToSentinel -Data $records -LogType Example -PassThru |
                    ForEach-Object { $passed.Add($_) }
            }
            catch { $caught = $_ }
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchPreparationFailed'
            $caught.TargetObject.Count | Should -Be 2
            [object]::ReferenceEquals($caught.TargetObject[1], $records[1]) | Should -BeTrue
            $passed.Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -Times 0 -Exactly
        }

        It 'preserves the existing ten-level depth for a singleton record inside the batch array' {
            $record = @{id='leaf'}
            1..10 | ForEach-Object { $record = @{child=$record} }

            Export-XdrToSentinel -Data $record -LogType Example
            $script:received.Count | Should -Be 1
            $script:received[0] | Should -Match '"id":"leaf"'
        }

        It 'rejects <levels>-level JSON nesting and retains the original record' -ForEach @(
            @{levels=11}
            @{levels=12}
        ) {
            $record = @{id='leaf'}
            1..$levels | ForEach-Object { $record = @{child=$record} }

            $passed = [System.Collections.Generic.List[object]]::new()
            $caught = $null
            try {
                Export-XdrToSentinel -Data $record -LogType Example -PassThru |
                    ForEach-Object { $passed.Add($_) }
            }
            catch { $caught = $_ }
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchPreparationFailed'
            [object]::ReferenceEquals($caught.TargetObject[0], $record) | Should -BeTrue
            $passed.Count | Should -Be 0
            Should -Invoke Invoke-XdrPortalRequest -Times 0 -Exactly
        }

        It 'keeps the runtime representation of <kind> leaves at depth ten in a <batch> batch' -ForEach @(
            @{kind='Get-Date'; batch='mixed'}
            @{kind='ETS string'; batch='mixed'}
            @{kind='Get-Date'; batch='homogeneous'}
            @{kind='ETS string'; batch='homogeneous'}
        ) {
            if ($kind -eq 'Get-Date') { $deep = @{leaf = Get-Date -Date ([datetime]'2024-02-29T12:34:56')} }
            else { $deep = @{leaf = ('text' | Add-Member -NotePropertyName Note -NotePropertyValue 'extra' -PassThru)} }
            1..10 | ForEach-Object { $deep = @{child=$deep} }
            if ($batch -eq 'mixed') { $second = @{id=1} } else { $second = $deep }
            $expected = '[' + (ConvertTo-Json -InputObject $deep -Depth 10 -Compress) + ',' +
                (ConvertTo-Json -InputObject $second -Depth 10 -Compress) + ']'
            $passed = @($deep, $second) | Export-XdrToSentinel -LogType Example -PassThru
            $script:received.Count | Should -Be 1
            $script:received[0] | Should -BeExactly $expected
            [object]::ReferenceEquals($passed[0], $deep) | Should -BeTrue
        }

        It 'rejects a dictionary-valued ETS note beyond depth ten before submitting its batch' {
            $text = 'text' | Add-Member -NotePropertyName Note -NotePropertyValue @{marker='extra'} -PassThru
            $deep = @{leaf=$text}
            1..10 | ForEach-Object { $deep = @{child=$deep} }
            $caught = $null
            try { Export-XdrToSentinel -Data $deep -LogType Example -PassThru }
            catch { $caught = $_ }
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchPreparationFailed'
            [object]::ReferenceEquals($caught.TargetObject[0], $deep) | Should -BeTrue
            Should -Invoke Invoke-XdrPortalRequest -Times 0 -Exactly
        }

        It 'checks ETS members on dictionary records at the depth boundary' {
            $extended = @{id=1} | Add-Member -NotePropertyName Ext -NotePropertyValue 'valid' -PassThru
            $deep = $extended
            1..10 | ForEach-Object { $deep = @{child=$deep} }
            $passed = Export-XdrToSentinel -Data $deep -LogType Example -PassThru
            [object]::ReferenceEquals($passed, $deep) | Should -BeTrue
            $script:received[0] | Should -Match '"Ext":"valid"'

            $extended.PSObject.Properties['Ext'].Value = @{marker='too deep'}
            $caught = $null
            try { Export-XdrToSentinel -Data $deep -LogType Example -PassThru }
            catch { $caught = $_ }
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchPreparationFailed'
            [object]::ReferenceEquals($caught.TargetObject[0], $deep) | Should -BeTrue
            Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
        }

        It 'validates attached list notes without changing the published grouping of valid values' {
            $items = [System.Collections.Generic.List[object]]::new()
            $items.Add(@{id=1})
            $decorated = Add-Member -InputObject $items -NotePropertyName Label -NotePropertyValue 'good' -PassThru
            $legacy = [System.Collections.Generic.List[object]]::new()
            $legacy.Add($decorated)
            $expected = '[' + ($legacy | ConvertTo-Json -Depth 10 -Compress) + ']'
            Export-XdrToSentinel -Data $decorated -LogType Example
            $script:received[0] | Should -BeExactly $expected

            $decorated.PSObject.Properties['Label'].Value = @{marker='too deep'}
            $record = $decorated
            1..10 | ForEach-Object { $record = @{child=$record} }
            $caught = $null
            try { Export-XdrToSentinel -Data $record -LogType Example }
            catch { $caught = $_ }
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchPreparationFailed'
            [object]::ReferenceEquals($caught.TargetObject[0], $record) | Should -BeTrue
            Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
        }

        It 'preserves ordinary shared subobjects in multiple independent paths' {
            $shared = [pscustomobject]@{marker='shared'}
            $record = [ordered]@{first=$shared; second=$shared}
            $passed = Export-XdrToSentinel -Data $record -LogType Example -PassThru
            $script:received[0] | Should -BeExactly '[{"first":{"marker":"shared"},"second":{"marker":"shared"}}]'
            [object]::ReferenceEquals($passed, $record) | Should -BeTrue
        }

        It 'serializes URI leaves at valid logical depth <levels>' -ForEach @(@{levels=9}, @{levels=10}) {
            $record = @{u=[uri]'https://example.invalid/path'}
            1..$levels | ForEach-Object { $record = @{child=$record} }
            Export-XdrToSentinel -Data $record -LogType Example
            $script:received[0] | Should -Match '"u":"https://example.invalid/path"'
        }

        It 'preserves a depth-ten record in a default non-list collection' {
            $record = @{id='leaf'}
            1..10 | ForEach-Object { $record = @{child=$record} }
            $queue = [System.Collections.Queue]::new()
            $queue.Enqueue($record)
            $passed = Export-XdrToSentinel -Data $queue -LogType Example -PassThru
            [object]::ReferenceEquals($passed, $record) | Should -BeTrue
            $script:received[0] | Should -Match '"id":"leaf"'
        }

        It 'uses each computed value once when a legacy collection also includes a deep record' {
            $script:readCount = 0
            $shallow = [pscustomobject]@{id=1}
            $shallow | Add-Member ScriptProperty Tick { $script:readCount++; $script:readCount }
            $deep = @{id='leaf'}
            1..10 | ForEach-Object { $deep = @{child=$deep} }
            $passed = Export-XdrToSentinel -Data @($deep,$shallow) -LogType Example -PassThru
            $script:readCount | Should -Be 1
            $script:received[0] | Should -Match '"Tick":1'
            [object]::ReferenceEquals($passed[1], $shallow) | Should -BeTrue
        }

        It 'uses the actual computed wire value to reject an over-depth getter without rereading it' {
            $script:readCount = 0
            $record = [pscustomobject]@{id=1}
            $record | Add-Member ScriptProperty Detail { $script:readCount++; @{marker='deeper'} }
            1..10 | ForEach-Object { $record = @{child=$record} }
            $caught = $null
            try { Export-XdrToSentinel -Data $record -LogType Example -PassThru }
            catch { $caught = $_ }
            $script:readCount | Should -Be 1
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchPreparationFailed'
            [object]::ReferenceEquals($caught.TargetObject[0], $record) | Should -BeTrue
            Should -Invoke Invoke-XdrPortalRequest -Times 0 -Exactly
        }

        It 'reads each original getter once in native order and preserves a computed depth-ten <kind>' -ForEach @(
            @{kind='date'}
            @{kind='decorated string'}
            @{kind='dictionary'}
        ) {
            $script:getterTrace = [System.Collections.Generic.List[string]]::new()
            $leaf = [pscustomobject]@{id=1}
            $leaf | Add-Member ScriptProperty Before { $script:getterTrace.Add('before'); 'a' }
            if ($kind -eq 'date') {
                $leaf | Add-Member ScriptProperty Detail { $script:getterTrace.Add('detail'); Get-Date -Date ([datetime]'2024-02-29T12:34:56') }
            }
            elseif ($kind -eq 'decorated string') {
                $leaf | Add-Member ScriptProperty Detail { $script:getterTrace.Add('detail'); 'text' | Add-Member -NotePropertyName Note -NotePropertyValue 'detail' -PassThru }
            }
            else {
                $leaf | Add-Member ScriptProperty Detail { $script:getterTrace.Add('detail'); [ordered]@{value='text'; Note='detail'} }
            }
            $leaf | Add-Member ScriptProperty After { $script:getterTrace.Add('after'); 'z' }
            $getter = $leaf.PSObject.Properties['Detail'].GetterScript
            $record = $leaf
            1..10 | ForEach-Object { $record = [ordered]@{child=$record} }

            $expected = '[' + (ConvertTo-Json -InputObject $record -Depth 10 -Compress -WarningAction SilentlyContinue) + ']'
            $script:getterTrace.Clear()
            if ($kind -eq 'dictionary') {
                $caught = $null
                try { Export-XdrToSentinel -Data $record -LogType Example -PassThru }
                catch { $caught = $_ }
                $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchPreparationFailed'
                [object]::ReferenceEquals($caught.TargetObject[0], $record) | Should -BeTrue
                Should -Invoke Invoke-XdrPortalRequest -Times 0 -Exactly
            }
            else {
                $passed = Export-XdrToSentinel -Data $record -LogType Example -PassThru
                [object]::ReferenceEquals($passed, $record) | Should -BeTrue
                $script:received[0] | Should -BeExactly $expected
                Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
            }
            ($script:getterTrace -join ',') | Should -BeExactly 'before,detail,after'
            [object]::ReferenceEquals($getter, $leaf.PSObject.Properties['Detail'].GetterScript) | Should -BeTrue
        }

        It 'retains the published projection and getter count on a generic dictionary with <collision> membership' -ForEach @(
            @{collision='none'}
            @{collision='exact'}
            @{collision='case-insensitive'}
            @{collision='case-sensitive'}
        ) {
            $comparer = [StringComparer]::Ordinal
            if ($collision -eq 'case-insensitive') { $comparer = [StringComparer]::OrdinalIgnoreCase }
            $map = [System.Collections.Generic.Dictionary[string,object]]::new($comparer)
            $map.Add('id',1)
            if ($collision -eq 'exact') { $map.Add('Ext','original') }
            if ($collision -in 'case-sensitive','case-insensitive') { $map.Add('ext','original') }
            $script:dictionaryReads = 0
            $map = Add-Member -InputObject $map -MemberType ScriptProperty -Name Ext -Value { $script:dictionaryReads++; 'computed' } -Force -PassThru
            $map = Add-Member -InputObject $map -NotePropertyName Ordinary -NotePropertyValue 'value' -PassThru
            $legacy = [System.Collections.Generic.List[object]]::new()
            $legacy.Add($map)
            $expected = '[' + ($legacy | ConvertTo-Json -Depth 10 -Compress) + ']'
            $expectedReads = $script:dictionaryReads
            $script:dictionaryReads = 0
            $passed = Export-XdrToSentinel -Data $map -LogType Example -PassThru
            [object]::ReferenceEquals($passed, $map) | Should -BeTrue
            $script:received[0] | Should -BeExactly $expected
            $script:dictionaryReads | Should -Be $expectedReads
            Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
        }

        It 'validates case-distinct ETS data on a case-insensitive dictionary below <parent> properties' -ForEach @(
            @{parent='dictionary'}
            @{parent='PSCustomObject'}
        ) {
            $map = [System.Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
            $map.Add('ext','original')
            $map = Add-Member -InputObject $map -Name Ext -MemberType ScriptProperty -Value { @{value='too deep'} } -Force -PassThru
            $deep = $map
            1..10 | ForEach-Object {
                if ($parent -eq 'dictionary') { $deep = @{child=$deep} }
                else { $deep = [pscustomobject]@{child=$deep} }
            }
            $caught = $null
            try { Export-XdrToSentinel -Data $deep -LogType Example -PassThru }
            catch { $caught = $_ }
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchPreparationFailed'
            [object]::ReferenceEquals($caught.TargetObject[0], $deep) | Should -BeTrue
            Should -Invoke Invoke-XdrPortalRequest -Times 0 -Exactly
        }

        It 'matches native ETS exposure for <wrapping> <comparer> dictionaries below <parent> at depth <levels> with <collision> keys' -ForEach @(
            foreach ($wrapping in 'base','retained') {
                foreach ($comparer in 'ordinal','ignorecase') {
                    foreach ($parent in 'hashtable','PSCustomObject') {
                        foreach ($levels in 1,10) {
                            foreach ($collision in 'exact','case-distinct') {
                                @{wrapping=$wrapping; comparer=$comparer; parent=$parent; levels=$levels; collision=$collision}
                            }
                        }
                    }
                }
            }
        ) {
            $comparison = [StringComparer]::Ordinal
            if ($comparer -eq 'ignorecase') { $comparison = [StringComparer]::OrdinalIgnoreCase }
            $map = [System.Collections.Generic.Dictionary[string,object]]::new($comparison)
            if ($collision -eq 'exact') { $map.Add('Ext','input') } else { $map.Add('ext','input') }
            $script:mapReads = 0
            Add-Member -InputObject $map -NotePropertyName Extra -NotePropertyValue 'note'
            $getter = { $script:mapReads++; @{marker='computed'} }
            if ($wrapping -eq 'retained') {
                $record = Add-Member -InputObject $map -Name Ext -MemberType ScriptProperty -Value $getter -Force -PassThru
            }
            else {
                Add-Member -InputObject $map -Name Ext -MemberType ScriptProperty -Value $getter -Force
                $record = $map
            }
            1..$levels | ForEach-Object {
                if ($parent -eq 'hashtable') { $record = @{child=$record} }
                else { $record = [pscustomobject]@{child=$record} }
            }

            $legacy = [System.Collections.Generic.List[object]]::new()
            $legacy.Add($record)
            $expected = '[' + ($legacy | ConvertTo-Json -Depth 10 -Compress -WarningAction SilentlyContinue) + ']'
            $expectedReads = $script:mapReads
            $script:mapReads = 0
            if ($wrapping -eq 'retained' -and $levels -eq 10 -and $collision -eq 'case-distinct') {
                $caught = $null
                try { Export-XdrToSentinel -Data $record -LogType Example -PassThru }
                catch { $caught = $_ }
                $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchPreparationFailed'
                [object]::ReferenceEquals($caught.TargetObject[0], $record) | Should -BeTrue
                Should -Invoke Invoke-XdrPortalRequest -Times 0 -Exactly
            }
            else {
                $passed = Export-XdrToSentinel -Data $record -LogType Example -PassThru
                [object]::ReferenceEquals($passed, $record) | Should -BeTrue
                $script:received[0] | Should -BeExactly $expected
                Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
            }
            $script:mapReads | Should -Be $expectedReads
            if ($wrapping -eq 'base') { $script:mapReads | Should -Be 0 }
        }

        It 'enumerates an explicitly bound stateful input once to capture and send the same originals' {
            $script:readCount = 0
            $records = [object[]]@([pscustomobject]@{id=1}, [pscustomobject]@{id=2})
            $keep = [System.Func[object,bool]]{param($item) $script:readCount++; return $true}
            $source = [System.Linq.Enumerable]::Where($records, $keep)
            $passed = @(Export-XdrToSentinel -Data $source -LogType Example -PassThru)
            $script:readCount | Should -Be 2
            $script:received[0] | Should -Be '[[{"id":1},{"id":2}]]'
            [object]::ReferenceEquals($passed[0], $records[0]) | Should -BeTrue
            [object]::ReferenceEquals($passed[1], $records[1]) | Should -BeTrue
        }

        It 'stops a <kind> string ETS graph during preparation with the original intact' -ForEach @(
            @{kind='chain'}
            @{kind='cycle'}
        ) {
            if ($kind -eq 'chain') {
                $text = 'leaf'
                1..20 | ForEach-Object { $text = "level$_" | Add-Member -NotePropertyName Next -NotePropertyValue $text -PassThru }
            }
            else {
                $text = 'loop' | Add-Member -NotePropertyName Next -NotePropertyValue $null -PassThru
                $text.Next = $text
            }
            $record = @{chain=$text}
            $caught = $null
            try { Export-XdrToSentinel -Data $record -LogType Example -PassThru }
            catch { $caught = $_ }
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchPreparationFailed'
            [object]::ReferenceEquals($caught.TargetObject[0], $record) | Should -BeTrue
            Should -Invoke Invoke-XdrPortalRequest -Times 0 -Exactly
        }

        It 'checks field value bytes after JSON unescaping' {
            $record = @{quoted='"' * 32KB; unicode='é' * 16KB}
            Export-XdrToSentinel -Data $record -LogType Example
            $script:received.Count | Should -Be 1
            $readback = ($script:received[0] | ConvertFrom-Json)[0]
            $readback.quoted | Should -BeExactly $record.quoted
            $readback.unicode | Should -BeExactly $record.unicode
        }

        It 'preserves ordinary __type fields, adjacent keys and quoted field-like text in the wire payload' {
            $original = [ordered]@{
                __type = 'example'
                __type_ = 'other'
                __type__ = 'third'
                Values = 'value'
                note = '"__type":'
                nested = @([ordered]@{Values='sibling';__type='inner';__type_='neighbor'})
            }
            $result = Export-XdrToSentinel -Data $original -LogType Example -PassThru
            [object]::ReferenceEquals($result, $original) | Should -BeTrue
            $script:received[0] | Should -BeExactly (ConvertTo-Json -InputObject @($original) -Compress -Depth 12)
            Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
        }

        It 'enforces the field limit on a property named __type even when an adjacent key exists' {
            $record = [ordered]@{Values='sibling'; nested=@{__type='x' * (32KB + 1); __type_='small'}}
            $caught = $null
            try { Export-XdrToSentinel -Data $record -LogType Example }
            catch { $caught = $_ }
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelFieldTooLarge'
            [object]::ReferenceEquals($caught.TargetObject[0], $record) | Should -BeTrue
            Should -Invoke Invoke-XdrPortalRequest -Times 0 -Exactly
        }

        It 'rejects a nested field one UTF-8 byte over the limit and retains the complete batch' {
            $records = @(@{id=1}, @{Values='short'; details=@{items=@(('é' * 16KB) + 'a')}})
            $caught = $null
            try { Export-XdrToSentinel -LogType Example -Data $records -PassThru }
            catch { $caught = $_ }
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelFieldTooLarge'
            $caught.TargetObject.Count | Should -Be 2
            [object]::ReferenceEquals($caught.TargetObject[1], $records[1]) | Should -BeTrue
            Should -Invoke Invoke-XdrPortalRequest -Times 0 -Exactly
        }

        It 'enforces the batch byte boundary with records whose individual fields fit' {
            # Make two equal-shape batches. The first is exactly 30 MiB, the second is one byte over.
            $sample = [ordered]@{first='a' * 32KB; second='b' * 32KB}
            $jsonLength = [Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json $sample -Compress))
            $recordCount = [int][math]::Floor((30MB - 2) / (1 + $jsonLength))
            $records = [Collections.Generic.List[object]]::new()
            for ($i = 0; $i -lt $recordCount; $i++) { $records.Add($sample) }
            $last = [ordered]@{first='';second=''}
            $emptyLength = [Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json $last -Compress))
            $remaining = 30MB - 2 - $recordCount * ($jsonLength + 1) - $emptyLength
            $last.first = 'a' * [math]::Min(32KB, $remaining)
            $last.second = 'b' * ($remaining - $last.first.Length)
            $records.Add($last)
            Export-XdrToSentinel -FlattenInput -Data $records.ToArray() -BatchSize $records.Count -LogType Example
            $script:received.Count | Should -Be 1
            [Text.Encoding]::UTF8.GetByteCount($script:received[0]) | Should -Be 30MB

            $last.second += 'c'
            $caught = $null
            try { Export-XdrToSentinel -FlattenInput -Data $records.ToArray() -BatchSize $records.Count -LogType Example }
            catch { $caught = $_ }
            $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchTooLarge'
            $caught.TargetObject.Count | Should -Be $records.Count
            Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly
        }

        It 'warns about deprecated DCE routing and keeps the legacy workspace destination' {
            Set-XdrSentinelConnection -WorkspaceId 'synthetic' -SharedKey 'AQID' -DceEndpoint 'https://unused.invalid' -WarningVariable warnings -WarningAction SilentlyContinue -Confirm:$false
            "$warnings" | Should -Match 'deprecated and ignored'
            Export-XdrToSentinel -Data @{id=1} -LogType Example | Should -BeNullOrEmpty
            Should -Invoke Invoke-XdrPortalRequest -Times 1 -Exactly -ParameterFilter {
                $Uri -eq 'https://synthetic.ods.opinsights.azure.com/api/logs?api-version=2016-04-01'
            }
        }
    }
}

Describe 'Sentinel HTTP transport isolation' {
    It 'retains HTTP <Status> (<Encoding>) without following redirects or exposing request errors' -ForEach @(
        @{ Status = 302; Encoding = 'plain' }
        @{ Status = 307; Encoding = 'plain' }
        @{ Status = 500; Encoding = 'plain' }
        @{ Status = 302; Encoding = 'truncated' }
        @{ Status = 500; Encoding = 'truncated' }
        @{ Status = 403; Encoding = 'gzip' }
    ) {
        InModuleScope XDRInternals -Parameters @{ Status = $Status; Encoding = $Encoding } {
            param($Status, $Encoding)

            $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
            $server = [powershell]::Create()
            $requestDone = [Threading.ManualResetEventSlim]::new($false)
            try {
                $listener.Start()
                $uri = "http://127.0.0.1:$($listener.LocalEndpoint.Port)/api/logs"
                $serve = {
                    param($Listener, $Status, $Uri, $RequestDone, $Encoding)
                    $count = 0
                    while ($count -lt 2 -and -not $RequestDone.IsSet) {
                        if (-not $Listener.Pending()) {
                            Start-Sleep -Milliseconds 15
                            continue
                        }
                        $client = $Listener.AcceptTcpClient()
                        try {
                            $count++
                            $stream = $client.GetStream()
                            $stream.ReadTimeout = 5000
                            $reader = [IO.StreamReader]::new($stream)
                            $length = 0
                            $expectContinue = $false
                            while ($line = $reader.ReadLine()) {
                                if ($line -match '^Content-Length:\s*(\d+)$') { $length = [int]$Matches[1] }
                                if ($line -match '^Expect:\s*100-continue\s*$') { $expectContinue = $true }
                            }
                            if ($expectContinue) {
                                $continue = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 100 Continue`r`n`r`n")
                                $stream.Write($continue, 0, $continue.Length)
                            }
                            if ($length -gt 0) {
                                # This fixture has exactly one two-byte UTF-8 character.
                                $buffer = [char[]]::new($length - 1)
                                $null = $reader.ReadBlock($buffer, 0, $buffer.Length)
                                if ((-join $buffer) -cne '[{"Test":"é"}]') { throw 'Unexpected UTF-8 payload.' }
                                if ($length -ne [Text.Encoding]::UTF8.GetByteCount((-join $buffer))) { throw 'Wrong byte length.' }
                            }
                            # If the client follows the redirect, a second request can
                            # complete with HTTP 200. The exporter must never attempt it.
                            $reply = if ($count -eq 1) { $Status } else { 200 }
                            $body = if ($Encoding -eq 'plain') { '' } else { 'synthetic-invalid-response' }
                            $length = if ($Encoding -eq 'truncated') { $body.Length + 8 } else { $body.Length }
                            $contentEncoding = if ($Encoding -eq 'gzip') { "Content-Encoding: gzip`r`n" }
                            $message = "HTTP/1.1 $reply Synthetic`r`nLocation: $Uri/redirected`r`n${contentEncoding}Content-Length: $length`r`nConnection: close`r`n`r`n$body"
                            $bytes = [Text.Encoding]::ASCII.GetBytes($message)
                            $stream.Write($bytes, 0, $bytes.Length)
                        }
                        finally { $client.Dispose() }
                    }
                    return $count
                }
                $null = $server.AddScript($serve.ToString()).AddArgument($listener).AddArgument($Status).AddArgument($uri).AddArgument($requestDone).AddArgument($Encoding)
                $pending = $server.BeginInvoke()

                $nativeTransport = (Get-Command Invoke-XdrPortalRequest).ScriptBlock
                $loopbackUri = $uri
                $key = [Convert]::ToBase64String([byte[]](1..32))
                Mock Invoke-XdrPortalRequest {
                    & $nativeTransport -Uri $loopbackUri -Method $Method -Body $Body -Headers $Headers -ContentType $ContentType -RawResponse:$RawResponse -SkipHttpErrorCheck:$SkipHttpErrorCheck -TimeoutSeconds 3
                }
                Set-XdrSentinelConnection -WorkspaceId synthetic -SharedKey $key -Confirm:$false
                $failure = { [pscustomobject]@{ Test = 'é' } | Export-XdrToSentinel -LogType Example -ErrorAction Stop } |
                    Should -Throw -PassThru
                $requestDone.Set()
                $failure.Exception.Message | Should -Match 'was not confirmed'
                $failure.Exception.Message | Should -Not -Match 'SharedKey|synthetic-invalid-response'
                $failure.Exception.Message | Should -Match "The original POST returned HTTP $Status\."
                @($server.EndInvoke($pending))[0] | Should -Be 1
            }
            finally {
                $requestDone.Set()
                $listener.Stop()
                $server.Dispose()
                $requestDone.Dispose()
            }
        }
    }

    It 'preserves the original transport error on a refused connection' {
        InModuleScope XDRInternals {
            $socket = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork, [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
            try {
                $socket.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
                $uri = "http://127.0.0.1:$($socket.LocalEndPoint.Port)/api/logs"
                { Invoke-XdrPortalRequest -Uri $uri -Method Post -Body '{}' -RawResponse -SkipHttpErrorCheck -TimeoutSeconds 2 } |
                    Should -Throw
            }
            finally { $socket.Dispose() }
        }
    }

    It 'preserves XdrSentinelBatchUnconfirmed when Invoke-XdrPortalRequest throws without a response under strict mode' {
        InModuleScope XDRInternals {
            Set-XdrSentinelConnection -WorkspaceId 'synthetic' -SharedKey 'AQID' -Confirm:$false
            Mock Invoke-XdrPortalRequest {
                throw [System.TimeoutException]::new('simulated timeout with no response')
            }
            Set-StrictMode -Version Latest
            try {
                $caught = $null
                try {
                    Export-XdrToSentinel -Data @{ id = 1 } -LogType Example -ErrorAction Stop
                }
                catch { $caught = $_ }
                $caught | Should -Not -BeNullOrEmpty
                $caught.FullyQualifiedErrorId | Should -Match '^XdrSentinelBatchUnconfirmed'
                $caught.Exception.Message | Should -Match 'was not confirmed'
                $caught.Exception.Message | Should -Not -Match 'returned HTTP'
                $caught.Exception.Message | Should -Not -Match 'cannot be found on this object'
            }
            finally {
                Set-StrictMode -Off
            }
        }
    }
}
