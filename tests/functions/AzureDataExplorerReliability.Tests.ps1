Describe 'Azure Data Explorer request reliability' {
    BeforeEach {
        InModuleScope XDRInternals {
            $script:AzureDataExplorerConnection = [pscustomobject]@{
                ClusterUri = [uri]'https://fixture.kusto.windows.net'
                IngestionUri = [uri]'https://ingest-fixture.kusto.windows.net'
                Database = 'Fixture'
                AccessToken = $null
                TenantId = $null
                ManagedIdentityClientId = $null
            }
        }
        Mock Get-XdrAzureAccessToken { 'fixture-token' } -ModuleName XDRInternals
    }

    It 'rejects an incomplete v2 dataset with Raw=<Raw> and completion=<Completion>' -ForEach @(
        @{ Raw = $true; Completion = 'failed' }
        @{ Raw = $false; Completion = 'failed' }
        @{ Raw = $false; Completion = 'missing' }
        @{ Raw = $true; Completion = 'cancelled' }
        @{ Raw = $false; Completion = 'cancelled' }
    ) {
        $script:testCompletion = $Completion
        Mock Invoke-XdrAzureDataExplorerRestRequest {
            @{ FrameType = 'DataTable'; TableKind = 'PrimaryResult'; Columns = @(@{ ColumnName = 'Value' }); Rows = @(,@(42)) }
            if ($script:testCompletion -ne 'missing') {
                @{ FrameType = 'DataSetCompletion'; HasErrors = ($script:testCompletion -eq 'failed'); Cancelled = ($script:testCompletion -eq 'cancelled') }
            }
        } -ModuleName XDRInternals
        $output = [Collections.Generic.List[object]]::new()
        { Invoke-XdrAzureDataExplorerQuery -Query 'print 42' -Raw:$Raw | ForEach-Object { $output.Add($_) } } |
            Should -Throw '*completion*'
        $output.Count | Should -Be 0
    }

    It 'never replays an ambiguous <RequestPath> POST' -ForEach @(
        @{ RequestPath = '/v1/rest/mgmt' }
        @{ RequestPath = '/v1/rest/ingestion/queued/db/table' }
    ) {
        Mock Invoke-RestMethod { throw [IO.IOException]::new('unexpected EOF') } -ModuleName XDRInternals
        Mock Start-Sleep {} -ModuleName XDRInternals
        InModuleScope XDRInternals -Parameters @{ RequestPath = $RequestPath } {
            param($RequestPath)
            { Invoke-XdrAzureDataExplorerRestRequest -BaseUri 'https://fixture.invalid' -Token fixture -Path $RequestPath -Method POST -Body @{} } |
                Should -Throw '*EOF*'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly
        Should -Invoke Start-Sleep -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'renews a rejected provider token once, retaining it for the next operation' {
        InModuleScope XDRInternals {
            $context = New-XdrAzureDataExplorerRequestContext -Connection $script:AzureDataExplorerConnection
            Mock Get-XdrAzureAccessToken { 'renewed-token' }
            Mock Invoke-RestMethod {
                param($Headers)
                if ($Headers.Authorization -eq 'Bearer fixture-token') {
                    throw [Net.Http.HttpRequestException]::new('Unauthorized', $null, [Net.HttpStatusCode]::Unauthorized)
                }
                $Headers.Authorization | Should -Be 'Bearer renewed-token'
                @{ ok = $true }
            }
            foreach ($n in 1..2) {
                $r = Invoke-XdrAzureDataExplorerRestRequest -BaseUri 'https://fixture.invalid' -Path '/status' -Token $context.Token -RequestContext $context
                $r.ok | Should -BeTrue
            }
            Should -Invoke Get-XdrAzureAccessToken -Times 2 -Exactly
            Should -Invoke Invoke-RestMethod -Times 3 -Exactly
        }
    }

    It 'never swaps a caller-provided token for an ambient identity on 401' {
        InModuleScope XDRInternals {
            $script:AzureDataExplorerConnection.AccessToken = 'fixture-token'
            $context = New-XdrAzureDataExplorerRequestContext -Connection $script:AzureDataExplorerConnection
            Mock Invoke-RestMethod { throw [Net.Http.HttpRequestException]::new('Unauthorized', $null, [Net.HttpStatusCode]::Unauthorized) }
            { Invoke-XdrAzureDataExplorerRestRequest -BaseUri 'https://fixture.invalid' -Path '/status' -Token $context.Token -RequestContext $context } |
                Should -Throw '*Unauthorized*'
            Should -Invoke Invoke-RestMethod -Times 1 -Exactly
        }
    }

    It 'refreshes expired credentials before submitting a request' {
        InModuleScope XDRInternals {
            $payload = ConvertTo-XdrBase64Url -Bytes ([Text.Encoding]::UTF8.GetBytes('{"exp":1}'))
            $oldToken = "fixture.$payload.signature"
            Mock Get-XdrAzureAccessToken { $oldToken }
            $context = New-XdrAzureDataExplorerRequestContext -Connection $script:AzureDataExplorerConnection
            $context.Expires | Should -BeLessThan ([DateTimeOffset]::UtcNow)
            Mock Get-XdrAzureAccessToken { 'new-token' }
            Mock Invoke-RestMethod { param($Headers) $Headers.Authorization }
            $result = Invoke-XdrAzureDataExplorerRestRequest -BaseUri 'https://fixture.invalid' -Path '/status' -Token $oldToken -RequestContext $context
            $result | Should -Be 'Bearer new-token'
        }
    }

    It 'stops polling when the shared invocation deadline is exhausted between tables' {
        InModuleScope XDRInternals {
            $context = @{ Clock = [pscustomobject]@{ Elapsed = [timespan]::Zero }; Limit = [timespan]::FromSeconds(1) }
            Mock Get-XdrAzureDataExplorerQueuedIngestionStatus {
                param($RequestContext)
                $RequestContext.Clock.Elapsed = [timespan]::FromMilliseconds(950)
                [pscustomobject]@{ IsTerminal = $true }
            }
            $parameters = @{ IngestionUri = 'https://fixture.invalid'; Database = 'db'; OperationId = 'op'; Token = 'fixture'; RequestContext = $context }
            $first = Wait-XdrAzureDataExplorerQueuedIngestion @parameters -TableName 'first'
            $first.IsTerminal | Should -BeTrue
            Mock Get-XdrAzureDataExplorerQueuedIngestionStatus { [pscustomobject]@{ IsTerminal = $false } }
            Mock Start-Sleep {}
            { Wait-XdrAzureDataExplorerQueuedIngestion @parameters -TableName 'second' } | Should -Throw '*Timed out*'
            Should -Invoke Start-Sleep -Times 1 -Exactly -ParameterFilter { $Milliseconds -eq 50 }
        }
    }

    It 'requires a tracking ID before clearing tracked batches' {
        InModuleScope XDRInternals {
            Mock Send-XdrAzureDataExplorerQueuedIngestion { @{} }
            $blobs = [Collections.Generic.List[hashtable]]::new()
            $blobs.Add(@{ sourceId = 'fixture' })
            $size = 5L
            $ids = [Collections.Generic.List[string]]::new()
            { Submit-XdrAzureDataExplorerQueuedIngestionBatch -IngestionUri 'https://fixture.invalid' -Database 'db' -TableName 't' -MappingName 'm' -Token 'fixture' -PendingBlobs $blobs -PendingRawSizeBytes ([ref]$size) -QueuedOperationIds $ids -TrackIngestion } |
                Should -Throw '*tracking ID*'
            $blobs.Count | Should -Be 1
            $size | Should -Be 5
        }
    }

    It 'converts the Az.Accounts SecureString and frees its unmanaged copy in finally' {
        InModuleScope XDRInternals {
            function Get-AzAccessToken { param ($ResourceUrl) }
            Mock Get-AzAccessToken { @{ Token = ConvertTo-SecureString 'fixture-value' -AsPlainText -Force } }
            Invoke-XdrAzAccessTokenRequest -Resource 'https://fixture.invalid' | Should -Be 'fixture-value'
            $scriptBlock = (Get-Command Invoke-XdrAzAccessTokenRequest).ScriptBlock
            $cleanup = $scriptBlock.Ast.FindAll({
                    param($node)
                    $node -is [Management.Automation.Language.TryStatementAst] -and
                    $node.Finally.Extent.Text -match '::ZeroFreeBSTR'
                }, $true)
            $cleanup.Count | Should -Be 1
            $cleanup[0].Body.Extent.Text | Should -Match '::PtrToStringBSTR'
        }
    }
}
