Describe 'Action Center export and incident notifications' -Tag 'Functions' {
    BeforeEach {
        $script:originalCache = & (Get-Module XDRInternals) {
            $saved = $script:XdrCacheStore
            $script:XdrCacheStore = @{}
            $saved
        }
        $connection = [pscustomobject]@{
            TenantId = 'tenant-a'
            TenantHeader = 'tenant-a'
            Session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            Headers = @{ 'x-tid' = 'tenant-a' }
        }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrPortalConnectionSnapshot { $connection } -ModuleName XDRInternals
        Mock Get-XdrPortalBaseUrl { 'https://security.microsoft.us' } -ModuleName XDRInternals
        $bytes = [Text.Encoding]::UTF8.GetBytes("Action,Asset`r`nBlock,café`r`n")
        $fixture = @{
            StatusCode = 200
            Headers = @{ 'Content-Type' = @('text/csv; charset=utf-8') }
            RawContentStream = [IO.MemoryStream]::new($bytes)
            Content = '[{"Name":"one","Rules":[{"Id":1}],"Recipients":[]}]'
        }
        Mock Invoke-XdrPortalRequest { $fixture } -ModuleName XDRInternals
        $folder = [IO.Directory]::CreateDirectory((Join-Path $TestDrive ([guid]::NewGuid().ToString()))).FullName
        $fixture.Destination = Join-Path $folder 'out.csv'
    }

    AfterEach {
        & (Get-Module XDRInternals) { $script:XdrCacheStore = $originalCache }
    }

    It 'preserves bytes and creates literal directories with default history filters' {
        $target = Join-Path $folder '[new]/result.csv'
        $fixture.RawContentStream.Position = 3
        $result = Export-XdrActionsCenterHistory -Path $target -ToDate ([datetime]'2026-07-01T00:00:00Z').ToUniversalTime() -PassThru
        $result | Should -BeOfType IO.FileInfo
        $result.FullName | Should -Be $target
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($target)) | Should -Be ([Convert]::ToBase64String($bytes))
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'Get' -and $RawResponse -and $WebSession -eq $connection.Session -and
            -not [object]::ReferenceEquals($Headers, $connection.Headers) -and $Headers['x-tid'] -eq 'tenant-a' -and
            $Uri.AbsoluteUri -ceq 'https://security.microsoft.us/apiproxy/mtp/actionCenter/actioncenterui/history-actions/export?sortByField=eventTime&sortOrder=Descending&type=history&pageIndex=1&pageSize=9&toDate=2026-07-01T00%3A00%3A00.000Z&fromDate=2026-01-01T00%3A00%3A00.000Z'
        }
    }

    It 'maps friendly fields, escapes type and silently replaces only with Force' {
        [IO.File]::WriteAllText($fixture.Destination, 'old')
        { Export-XdrActionsCenterHistory -Path $fixture.Destination } | Should -Throw '*Force*'
        [IO.File]::ReadAllText($fixture.Destination) | Should -Be 'old'
        $output = Export-XdrActionsCenterHistory -OutFile $fixture.Destination -Force -SortByField ApprovalId -SortOrder Ascending -PageIndex 2 -PageSize 30 -Type 'a&b' -FromDate ([datetime]'2025-02-01T00:00:00Z') -ToDate ([datetime]'2026-01-01')
        $output | Should -BeNullOrEmpty
        [IO.File]::ReadAllText($fixture.Destination) | Should -Match 'café'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Uri.Query -like '*sortByField=bulkId&sortOrder=Ascending&type=a%26b&pageIndex=2&pageSize=30&*fromDate=2025-02-01*'
        }
    }

    It 'skips transport and disk changes under WhatIf' {
        Export-XdrActionsCenterHistory -Path $fixture.Destination -WhatIf
        Test-Path $fixture.Destination | Should -BeFalse
        [IO.File]::WriteAllText($fixture.Destination, 'old')
        Export-XdrActionsCenterHistory -Path $fixture.Destination -WhatIf
        [IO.File]::ReadAllText($fixture.Destination) | Should -Be 'old'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'rejects invalid paths and filters before transport' {
        { Export-XdrActionsCenterHistory -Path $TestDrive -Force } | Should -Throw '*directory*'
        { Export-XdrActionsCenterHistory -Path Env:out.csv } | Should -Throw '*FileSystem*'
        { Export-XdrActionsCenterHistory -Path $fixture.Destination -PageSize 0 } | Should -Throw
        { Export-XdrActionsCenterHistory -Path $fixture.Destination -FromDate (Get-Date) -Months 1 } | Should -Throw
        { Export-XdrActionsCenterHistory -Path $fixture.Destination -FromDate (Get-Date).AddDays(1) } | Should -Throw '*precede*'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 0 -Exactly
    }

    It 'preserves an existing file on empty, unexpected or unreadable responses' {
        [IO.File]::WriteAllText($fixture.Destination, 'old')
        $fixture.Headers['Content-Type'] = 'application/json'
        { Export-XdrActionsCenterHistory $fixture.Destination -Force } | Should -Throw '*CSV*'
        $fixture.Headers['Content-Type'] = 'text/csv'
        $fixture.RawContentStream = [IO.MemoryStream]::new()
        { Export-XdrActionsCenterHistory $fixture.Destination -Force } | Should -Throw '*CSV*'
        $fixture.RawContentStream = [pscustomobject]@{ Length = 1; Position = 0 }
        { Export-XdrActionsCenterHistory $fixture.Destination -Force } | Should -Throw
        [IO.File]::ReadAllText($fixture.Destination) | Should -Be 'old'
        @(Get-ChildItem $folder -Force).Count | Should -Be 1
    }

    It 'caches a singleton per tenant, preserving nested arrays and refreshing on Force' {
        $rule = Get-XdrConfigurationIncidentNotification
        $rule.Rules[0].Id | Should -Be 1
        $rule.Recipients.Count | Should -Be 0
        $fixture.Content = '[{"Name":"two"},{"Name":"three"}]'
        (Get-XdrConfigurationIncidentNotification).Name | Should -Be one
        @(Get-XdrConfigurationIncidentNotification -Force).Count | Should -Be 2
        $fixture.Content = '[]'
        @(Get-XdrConfigurationIncidentNotification).Count | Should -Be 2
        $connection.TenantId = $connection.TenantHeader = $connection.Headers['x-tid'] = 'tenant-b'
        @(Get-XdrConfigurationIncidentNotification).Count | Should -Be 0
        @(Get-XdrConfigurationIncidentNotification).Count | Should -Be 0
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 3 -Exactly
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 3 -Exactly -ParameterFilter {
            $Uri.AbsoluteUri -ceq 'https://security.microsoft.us/apiproxy/mtp/papin/api/cloud/public/internal/IncidentNotificationSettingsV2' -and
            $Method -eq 'Get' -and $RawResponse -and $WebSession -eq $connection.Session -and
            -not [object]::ReferenceEquals($Headers, $connection.Headers)
        }
    }

    It 'rejects invalid settings without caching any prefix' {
        foreach ($bad in 'null', '{}', '[{},null]', '[1]', '[invalid') {
            $fixture.Content = $bad
            { Get-XdrConfigurationIncidentNotification } | Should -Throw
        }
        $fixture.Content = '[{"Name":"ok"}]'
        (Get-XdrConfigurationIncidentNotification).Name | Should -Be ok
    }

    It 'does not overwrite a file created during the request' {
        Mock Invoke-XdrPortalRequest {
            [IO.File]::WriteAllText($fixture.Destination, 'concurrent')
            $fixture
        } -ModuleName XDRInternals
        { Export-XdrActionsCenterHistory -Path $fixture.Destination } | Should -Throw
        [IO.File]::ReadAllText($fixture.Destination) | Should -Be 'concurrent'
        @(Get-ChildItem $folder -Force).Count | Should -Be 1
    }

    It 'discards <Command> results when the connection changes during the request' -ForEach @(
        @{ Command = 'Get-XdrConfigurationIncidentNotification' }
        @{ Command = 'Export-XdrActionsCenterHistory' }
    ) {
        Mock Invoke-XdrPortalRequest {
            $fixture.RequestCompleted = $true
            $fixture
        } -ModuleName XDRInternals
        Mock Assert-XdrPortalConnection {
            if ($fixture.RequestCompleted) { throw 'connection changed' }
        } -ModuleName XDRInternals

        $parameters = @{}
        if ($Command -eq 'Export-XdrActionsCenterHistory') { $parameters.Path = $fixture.Destination }
        { & $Command @parameters } | Should -Throw '*connection changed*'
        Should -Invoke Invoke-XdrPortalRequest -ModuleName XDRInternals -Times 1 -Exactly
        Test-Path $fixture.Destination | Should -BeFalse
        & (Get-Module XDRInternals) { $script:XdrCacheStore.Count } | Should -Be 0
    }
}
