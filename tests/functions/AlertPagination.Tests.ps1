Describe 'Get-XdrAlert pagination' {
    BeforeEach {
        $script:requests = [System.Collections.Generic.List[object]]::new()
        $script:pages = @{}
        Mock Update-XdrConnectionSettings -ModuleName XDRInternals {}
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $request = ConvertFrom-Json -InputObject $Body
            $script:requests.Add($request)
            $page = $script:pages[[int]$request.pageNumber]
            if ($page -is [Exception]) { throw $page }
            if (-not $script:pages.ContainsKey([int]$request.pageNumber)) { throw 'Unexpected alert page' }
            if ($page -is [array]) { return ,$page }
            $page
        }
    }

    It 'requests only the selected numeric page with its normal filters' -ForEach @(
        @{ Arguments = @{}; ExpectedNumber = 1; ExpectedSize = 60; ExpectedDays = '7'; ExpectedOrder = 'desc' }
        @{ Arguments = @{ DaysAgo = 30 }; ExpectedNumber = 1; ExpectedSize = 60; ExpectedDays = '30'; ExpectedOrder = 'desc' }
        @{ Arguments = @{ PageNumber = 4; PageSize = 2; DaysAgo = 3; Order = 'asc'; Status = @('New'); Severity = @('High', 'Low') }
           ExpectedNumber = 4; ExpectedSize = 2; ExpectedDays = '3'; ExpectedOrder = 'asc' }
    ) {
        $script:pages[$ExpectedNumber] = [pscustomobject]@{
            entities = @([pscustomobject]@{ alertId = 'fixture' })
            nextPageParameters = 'opaque'
        }
        (Get-XdrAlert @Arguments -ErrorAction Stop).alertId | Should -BeExactly 'fixture'
        $script:requests.Count | Should -Be 1
        $request = $script:requests[0]
        $request.pageNumber | Should -Be $ExpectedNumber
        $request.pageSize | Should -Be $ExpectedSize
        $request.daysAgo | Should -BeExactly $ExpectedDays
        $request.order | Should -BeExactly $ExpectedOrder
        $request.sortByField | Should -BeExactly 'LastEventTime'
        $request.shouldReturnAlertsLinkedBy | Should -BeFalse
        $request.PSObject.Properties.Name | Should -Not -Contain 'nextPageParameters'
        if ($Arguments.ContainsKey('Status')) {
            $request.status | Should -Be @('New')
            $request.severity | Should -Be @('High', 'Low')
        } else {
            $request.PSObject.Properties.Name | Should -Not -Contain 'status'
        }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $Uri -eq 'https://security.microsoft.com/apiproxy/mtp/alertsApiService/alerts' -and $Method -eq 'Post' -and $ContentType -eq 'application/json'
        }
    }

    It 'sends the <Days> day range on every automatic page' -ForEach @(
        @{ Arguments = @{}; Days = '7' }
        @{ Arguments = @{ DaysAgo = 30; Status = @('New', 'InProgress') }; Days = '30' }
    ) {
        $script:pages[1] = [pscustomobject]@{ entities = @(); nextPageParameters = 'more' }
        $script:pages[2] = [pscustomobject]@{ entities = @() }

        @(Get-XdrAlert -All @Arguments -ErrorAction Stop) | Should -HaveCount 0
        $script:requests.pageNumber | Should -Be @(1, 2)
        foreach ($request in $script:requests) {
            $request.daysAgo | Should -BeExactly $Days
            if ($Arguments.ContainsKey('Status')) {
                $request.status | Should -Be @('New', 'InProgress')
            } else {
                $request.PSObject.Properties.Name | Should -Not -Contain 'status'
            }
        }
    }

    It 'accepts a successful page with an explicitly empty error list' {
        $script:pages[1] = [pscustomobject]@{
            success = $true
            entities = @([pscustomobject]@{ alertId = 'fixture' })
            errors = @()
        }
        (Get-XdrAlert -ErrorAction Stop).alertId | Should -BeExactly 'fixture'
        (Get-XdrAlert -All -ErrorAction Stop).alertId | Should -BeExactly 'fixture'
        $script:requests.pageNumber | Should -Be @(1, 1)
    }

    It 'preserves overlapping rows and order after repeated empty or duplicate-only pages' {
        $script:pages[1] = [pscustomobject]@{ entities = @([pscustomobject]@{ alertId = 'first' }); nextPageParameters = 'A' }
        $script:pages[2] = [pscustomobject]@{ entities = @([pscustomobject]@{ alertId = 'first' }); nextPageParameters = 'A' }
        $script:pages[3] = [pscustomobject]@{ entities = @(); nextPageParameters = 'A' }
        $script:pages[4] = [pscustomobject]@{ entities = @(); nextPageParameters = 'B' }
        $script:pages[5] = [pscustomobject]@{ entities = @(); nextPageParameters = 'A' }
        $script:pages[6] = [pscustomobject]@{ entities = @(); nextPageParameters = 'A' }
        $script:pages[7] = [pscustomobject]@{ entities = @([pscustomobject]@{ alertId = 'last' }) }

        $results = @(Get-XdrAlert -All -PageSize 2 -DaysAgo 3 -Order asc -Severity Low, High -Status New -ErrorAction Stop)
        $results.alertId | Should -Be @('first', 'first', 'last')
        $script:requests.pageNumber | Should -Be @(1..7)
        foreach ($request in $script:requests) {
            $request.PSObject.Properties.Name | Should -Not -Contain 'nextPageParameters'
            $request.daysAgo | Should -BeExactly '3'
            $request.pageSize | Should -Be 2
            $request.order | Should -BeExactly 'asc'
            $request.severity | Should -Be @('Low', 'High')
            $request.status | Should -Be @('New')
        }
    }

    It 'continues past eleven distinct empty hints and resets the budget after new IDs' {
        foreach ($page in 1..24) {
            $rows = @()
            if ($page -eq 12) { $rows = @([pscustomobject]@{ alertId = 'first' }) }
            if ($page -eq 24) { $rows = @([pscustomobject]@{ alertId = 'last' }) }
            $script:pages[$page] = [pscustomobject]@{ entities = $rows; nextPageParameters = "hint-$page" }
        }
        $script:pages[25] = [pscustomobject]@{ entities = @(); nextPageParameters = $null }

        @(Get-XdrAlert -All -PageSize 2 -ErrorAction Stop).alertId | Should -Be @('first', 'last')
        $script:requests.pageNumber | Should -Be @(1..25)
    }

    It 'continues without a marker on a full page and stops on an empty terminal page' {
        $script:pages[1] = [pscustomobject]@{ entities = @([pscustomobject]@{ alertId = 'first' }) }
        $script:pages[2] = [pscustomobject]@{ entities = @() }
        (Get-XdrAlert -All -PageSize 1 -ErrorAction Stop).alertId | Should -BeExactly 'first'
        $script:requests.pageNumber | Should -Be @(1, 2)
    }

    It 'returns no rows from an empty first terminal page' {
        $script:pages[1] = [pscustomobject]@{ entities = @() }
        @(Get-XdrAlert -All -ErrorAction Stop) | Should -HaveCount 0
        $script:requests.Count | Should -Be 1
    }

    It 'declines partial output on a later <Failure> under both error actions' -ForEach @(
        @{ Failure = 'refused numeric offset'; ExpectedError = '*numeric page refused*'; BadPage = [System.InvalidOperationException]::new('Synthetic numeric page refused') }
        @{ Failure = 'missing array'; ExpectedError = '*bounded entities array*'; BadPage = [pscustomobject]@{} }
        @{ Failure = 'wrapped envelope'; ExpectedError = '*bounded entities array*'; BadPage = ,([pscustomobject]@{ entities = @() }) }
        @{ Failure = 'scalar member'; ExpectedError = '*invalid alert page member*'; BadPage = [pscustomobject]@{ entities = @(0) } }
        @{ Failure = 'null member'; ExpectedError = '*invalid alert page member*'; BadPage = [pscustomobject]@{ entities = @($null) } }
        @{ Failure = 'oversized page'; ExpectedError = '*bounded entities array*'; BadPage = [pscustomobject]@{ entities = @([pscustomobject]@{}, [pscustomobject]@{}) } }
        @{ Failure = 'explicit error with rows'; ExpectedError = '*returned an error envelope*'; BadPage = [pscustomobject]@{ entities = @([pscustomobject]@{ alertId = 'misleading' }); error = [pscustomobject]@{ code = 'Synthetic' } } }
        @{ Failure = 'populated error list'; ExpectedError = '*returned an error envelope*'; BadPage = [pscustomobject]@{ entities = @(); errors = @([pscustomobject]@{ code = 'Synthetic' }) } }
        @{ Failure = 'rejected offset in a successful HTTP envelope'; ExpectedError = '*returned an error envelope*'; BadPage = [pscustomobject]@{ entities = @(); success = $false; errorCode = 'OffsetRefused' } }
    ) {
        $script:pages[1] = [pscustomobject]@{ entities = @([pscustomobject]@{ alertId = 'first' }); nextPageParameters = 'advertised' }
        $script:pages[2] = $BadPage

        $received = [System.Collections.Generic.List[object]]::new()
        { Get-XdrAlert -All -PageSize 1 -ErrorAction Stop | ForEach-Object { $received.Add($_) } } | Should -Throw $ExpectedError
        $received.Count | Should -Be 0
        $errors = @()
        @(Get-XdrAlert -All -PageSize 1 -ErrorAction Continue -ErrorVariable +errors 2>$null) | Should -HaveCount 0
        @($errors).Count | Should -BeGreaterThan 0
        $script:requests.pageNumber | Should -Be @(1, 2, 1, 2)
    }

    It 'rejects a populated array envelope before manual or automatic output' {
        $collection = ConvertFrom-Json -NoEnumerate -InputObject '[{"entities":[{"alertId":"x"},{"alertId":"y"}]}]'
        $script:pages[1] = $collection
        { Get-XdrAlert -ErrorAction Stop } | Should -Throw '*bounded entities array*'

        $script:pages[1] = [pscustomobject]@{ entities = @([pscustomobject]@{ alertId = 'first' }); nextPageParameters = 'next' }
        $script:pages[2] = $collection
        $received = [System.Collections.Generic.List[object]]::new()
        { Get-XdrAlert -All -ErrorAction Stop | ForEach-Object { $received.Add($_) } } | Should -Throw '*bounded entities array*'
        $received.Count | Should -Be 0
        $script:requests.pageNumber | Should -Be @(1, 1, 2)
    }

    It 'bounds true <Stall> under both error actions without emitting earlier rows' -ForEach @(
        @{ Stall = 'full duplicate-only pages'; Empty = $false }
        @{ Stall = 'marked empty pages'; Empty = $true }
    ) {
        $first = [pscustomobject]@{ alertId = 'first' }
        $script:pages[1] = [pscustomobject]@{ entities = @($first); nextPageParameters = 'start' }
        foreach ($page in 2..17) {
            $script:pages[$page] = if ($Empty) {
                [pscustomobject]@{ entities = @(); nextPageParameters = "opaque-$page" }
            } else {
                [pscustomobject]@{ entities = @($first) }
            }
        }

        $received = [System.Collections.Generic.List[object]]::new()
        { Get-XdrAlert -All -PageSize 1 -ErrorAction Stop | ForEach-Object { $received.Add($_) } } | Should -Throw '*16 consecutive pages without a new alert ID*'
        $received.Count | Should -Be 0
        $errors = @()
        @(Get-XdrAlert -All -PageSize 1 -ErrorAction Continue -ErrorVariable +errors 2>$null) | Should -HaveCount 0
        $errors[0].Exception.Message | Should -BeLike '*16 consecutive pages without a new alert ID*'
        $script:requests.pageNumber | Should -Be (@(1..17) + @(1..17))
    }
}
