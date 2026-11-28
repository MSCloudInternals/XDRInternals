Describe 'Get-XdrAlert pagination' {
    BeforeEach {
        Mock Update-XdrConnectionSettings -ModuleName XDRInternals {}
        Mock Invoke-RestMethod -ModuleName XDRInternals { throw 'Unexpected alert page' }
    }

    It 'continues after an empty intermediate page and preserves request filters' {
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter { ($Body | ConvertFrom-Json).pageNumber -eq 1 } {
            @{ entities = @(); nextPageParameters = @{ pageNumber = 2 } }
        }
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter { ($Body | ConvertFrom-Json).pageNumber -eq 2 } {
            @{ entities = @([pscustomobject]@{ alertId = 'fixture-alert' }) }
        }
        $results = @(Get-XdrAlert -All -PageSize 2 -DaysAgo 3 -Order asc -Severity Low, High -Status New -ErrorAction Stop)
        $results.alertId | Should -Be 'fixture-alert'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 2 -Exactly -ParameterFilter {
            $request = $Body | ConvertFrom-Json
            $request.daysAgo -eq '3' -and $request.pageSize -eq 2 -and $request.order -eq 'asc' -and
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

    It 'returns only the manually selected page even when a continuation is advertised' {
        Mock Invoke-RestMethod -ModuleName XDRInternals -ParameterFilter { ($Body | ConvertFrom-Json).pageNumber -eq 4 } {
            @{ entities = @(); nextPageParameters = @{ pageNumber = 5 } }
        }
        @(Get-XdrAlert -PageNumber 4 -ErrorAction Stop).Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly
    }
}
