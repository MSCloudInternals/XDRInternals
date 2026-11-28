Describe 'Get-XdrAlert pagination' {
    BeforeEach {
        Mock Update-XdrConnectionSettings -ModuleName XDRInternals {}
        Mock Invoke-RestMethod -ModuleName XDRInternals { throw 'Unexpected alert page' }
    }

    It 'continues after an empty intermediate page and preserves request filters' {
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter { ($Body | ConvertFrom-Json).pageNumber -eq 1 } {
            @{ entities = @(); nextPageParameters = 'synthetic-continuation-A' }
        }
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter { ($Body | ConvertFrom-Json).pageNumber -eq 2 } {
            @{ entities = @([pscustomobject]@{ alertId = 'fixture-alert' }) }
        }
        $results = @(Get-XdrAlert -All -PageSize 2 -DaysAgo 3 -Order asc -Severity Low, High -Status New -ErrorAction Stop)
        $results.alertId | Should -Be 'fixture-alert'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2 -Exactly -ParameterFilter {
            $request = $Body | ConvertFrom-Json
            $null -eq $request.nextPageParameters -and $request.daysAgo -eq '3' -and $request.pageSize -eq 2 -and $request.order -eq 'asc' -and
                ($request.severity -join ',') -eq 'Low,High' -and ($request.status -join ',') -eq 'New'
        }
    }

    It 'stops at an empty terminal page' {
        Mock Invoke-RestMethod -ModuleName XDRInternals { @{ entities = @() } }
        @(Get-XdrAlert -All -ErrorAction Stop).Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly
    }

    It 'retains integer page fallback for a full page without continuation' {
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter { ($Body | ConvertFrom-Json).pageNumber -eq 1 } {
            @{ entities = @([pscustomobject]@{ alertId = 'one' }) }
        }
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter { ($Body | ConvertFrom-Json).pageNumber -eq 2 } {
            @{ entities = @() }
        }
        (Get-XdrAlert -All -PageSize 1 -ErrorAction Stop).alertId | Should -Be 'one'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2 -Exactly
    }

    It 'terminates a cycle of empty continuations and returns no partial results' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = ($Body | ConvertFrom-Json).pageNumber
            if ($page -gt 4) { throw 'Unexpected extra request' }
            if ($page -eq 1) { return @{ entities = @([pscustomobject]@{ alertId = 'first' }); nextPageParameters = 'start' } }
            @{ entities = @(); nextPageParameters = if ($page -eq 3) { 'other' } else { 'repeated' } }
        }
        $received = [System.Collections.Generic.List[object]]::new()
        { Get-XdrAlert -All | ForEach-Object { $received.Add($_) } } | Should -Throw '*repeated a continuation*'
        $received.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 4 -Exactly
    }

    It 'bounds consecutive empty pages with distinct continuations' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = ($Body | ConvertFrom-Json).pageNumber
            if ($page -gt 11) { throw 'Unexpected extra request' }
            @{ entities = @(); nextPageParameters = "fixture-$page" }
        }
        { Get-XdrAlert -All } | Should -Throw '*consecutive empty pages*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 11 -Exactly
    }

    It 'detects populated pages that never advance even without a continuation' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if (($Body | ConvertFrom-Json).pageNumber -gt 2) { throw 'Unexpected extra request' }
            @{ entities = @([pscustomobject]@{ alertId = 'duplicate' }) }
        }
        { Get-XdrAlert -All -PageSize 1 } | Should -Throw '*repeated previously returned alerts*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2 -Exactly
    }

    It 'accepts a repeated marker when the page contains fresh alerts' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = ($Body | ConvertFrom-Json).pageNumber
            if ($page -gt 3) { throw 'Unexpected extra request' }
            if ($page -eq 3) { return @{ entities = @() } }
            @{ entities = @([pscustomobject]@{ alertId = "alert-$page" }); nextPageParameters = 'same' }
        }
        $result = @(Get-XdrAlert -All)
        ($result.alertId -join ',') | Should -Be 'alert-1,alert-2'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 3 -Exactly
    }

    It 'returns only the manually selected page even when a continuation is advertised' {
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter { ($Body | ConvertFrom-Json).pageNumber -eq 4 } {
            @{ entities = @(); nextPageParameters = 'synthetic-continuation-B' }
        }
        @(Get-XdrAlert -PageNumber 4 -ErrorAction Stop).Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly
    }
}
