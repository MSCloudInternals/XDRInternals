Describe 'Incident Associated Alerts pagination' {
    BeforeEach {
        Mock Get-XdrPortalBaseUrl -ModuleName XDRInternals { 'https://security.microsoft.com' }
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        InModuleScope XDRInternals {
            $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $script:headers = @{}
        }
        Mock Get-XdrCache {} -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
    }

    It 'reads and caches all <Total> pages beyond the explicit page selector limit' -ForEach @(
        @{ Total = 10 }, @{ Total = 11 }
    ) {
        $script:reportedTotal = $Total
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{ items = @([pscustomobject]@{alertId = ($Body | ConvertFrom-Json).PageIndex}); totalPagesAvailable = $script:reportedTotal }
        }
        $alerts = @(Get-XdrIncidentAssociatedAlert -IncidentId 42)
        $alerts | Should -HaveCount $Total
        ($alerts.alertId -join ',') | Should -BeExactly (1..$Total -join ',')
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times $Total
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $CacheKey -eq 'XdrIncidentAssociatedAlert_Verified_42' -and ($Value.alertId -join ',') -eq (1..$script:reportedTotal -join ',')
        }
    }

    It 'rejects an explicit page 11 before dispatch' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {}
        { Get-XdrIncidentAssociatedAlert -IncidentId 42 -PageIndex 11 } | Should -Throw
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0
    }

    It 'reads through the reported last page and caches alerts in server order with duplicates' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            switch (($Body | ConvertFrom-Json).PageIndex) {
                1 { [pscustomobject]@{items = @([pscustomobject]@{alertId = 'first'; GetType = 'alert payload'}, [pscustomobject]@{alertId = 'repeated'}); totalPagesAvailable = 3} }
                2 { [pscustomobject]@{items = @([pscustomobject]@{alertId = 'repeated'}); totalPagesAvailable = '3'} }
                3 { [pscustomobject]@{items = @([pscustomobject]@{alertId = 'last'}); totalPagesAvailable = 3} }
                default { throw 'Unexpected page index' }
            }
        }

        $alerts = @(Get-XdrIncidentAssociatedAlert -IncidentId 42)

        ($alerts.alertId -join ',') | Should -BeExactly 'first,repeated,repeated,last'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3 -ParameterFilter {
            $request = $Body | ConvertFrom-Json
            $Uri.AbsoluteUri -ceq 'https://security.microsoft.com/apiproxy/mtp/incidents/42/AssociatedAlerts?incidentId=42' -and
                $Method -eq 'Post' -and $ContentType -eq 'application/json' -and
                $request.LookBackInDays -eq 180 -and $request.PageSize -eq 30 -and
                $request.SortByField -ceq 'FirstEventTime' -and $request.SortOrder -eq 0 -and
                $request.GroupType -ceq 'GroupHash'
        }
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $CacheKey -eq 'XdrIncidentAssociatedAlert_Verified_42' -and
                $TTLMinutes -eq 10 -and ($Value.alertId -join ',') -ceq 'first,repeated,repeated,last'
        }
    }

    It 'reads additional pages when the reported page count grows in the fixture' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            switch (($Body | ConvertFrom-Json).PageIndex) {
                1 { [pscustomobject]@{items = @([pscustomobject]@{alertId = 'first'}); totalPagesAvailable = 2} }
                2 { [pscustomobject]@{items = @([pscustomobject]@{alertId = 'second'}); totalPagesAvailable = 3} }
                3 { [pscustomobject]@{items = @([pscustomobject]@{alertId = 'last'}); totalPagesAvailable = 3} }
                default { throw 'Unexpected page index' }
            }
        }

        (@(Get-XdrIncidentAssociatedAlert -IncidentId 42).alertId -join ',') | Should -BeExactly 'first,second,last'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'accepts an empty first page with a reported page count of <Total> in the fixture' -ForEach @(
        @{Total = 0}, @{Total = 1}
    ) {
        $script:emptyAlertPageCount = $Total
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{items = @(); totalPagesAvailable = $script:emptyAlertPageCount}
        }

        @(Get-XdrIncidentAssociatedAlert -IncidentId 42) | Should -HaveCount 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Value -is [array] -and $Value.Count -eq 0
        }
    }

    It 'publishes and caches no alerts when a later page has <Problem>' -ForEach @(
        @{Problem = 'a request error'; Response = $null; Message = '*Failed to retrieve*on page 2*'}
        @{Problem = 'an empty middle page'; Response = @{items = @(); totalPagesAvailable = 3}; Message = '*unexpected empty page*page 2*'}
        @{Problem = 'a shrinking total'; Response = @{items = @([pscustomobject]@{alertId = 'second'}); totalPagesAvailable = 2}; Message = '*page 2*decreased from 3 to 2*'}
        @{Problem = 'no items array'; Response = @{items = 'second'; totalPagesAvailable = 3}; Message = '*Invalid*page 2*'}
        @{Problem = 'no page count'; Response = @{items = @([pscustomobject]@{alertId = 'second'})}; Message = '*Invalid*page 2*'}
        @{Problem = 'a singleton page-count array'; Response = @{items = @([pscustomobject]@{alertId = 'second'}); totalPagesAvailable = @(3)}; Message = '*Invalid*page 2*scalar page count*'}
        @{Problem = 'a missing alert row'; Response = @{items = @($null); totalPagesAvailable = 3}; Message = '*page 2*alert row was missing*'}
        @{Problem = 'a scalar alert row'; Response = @{items = @($false); totalPagesAvailable = 3}; Message = '*page 2*alert row was invalid*'}
        @{Problem = 'a scalar alert row with PowerShell metadata'; Response = @{items = ,(Add-Member -InputObject $false -NotePropertyName Synthetic -NotePropertyValue $true -PassThru); totalPagesAvailable = 3}; Message = '*page 2*alert row was invalid*'}
        @{Problem = 'a nested singleton alert row'; Response = @{items = ,@([pscustomobject]@{alertId = 'nested'}); totalPagesAvailable = 3}; Message = '*page 2*alert row was invalid*'}
        @{Problem = 'too many alert rows'; Response = @{items = @(1..31 | ForEach-Object { [pscustomobject]@{alertId = $_} }); totalPagesAvailable = 3}; Message = '*page 2*more alerts than requested*'}
        @{Problem = 'an explicit service failure'; Response = @{success = $false; items = @([pscustomobject]@{alertId = 'second'}); totalPagesAvailable = 3}; Message = '*page 2*service reported failure*'}
        @{Problem = 'an invalid page count'; Response = @{items = @([pscustomobject]@{alertId = 'second'}); totalPagesAvailable = 'invalid'}; Message = '*Invalid*page 2*'}
    ) {
        $script:laterAlertPage = $Response
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            $page = ($Body | ConvertFrom-Json).PageIndex
            if ($page -eq 1) {
                return [pscustomobject]@{items = @([pscustomobject]@{alertId = 'first'}); totalPagesAvailable = 3}
            }
            if ($page -eq 3) {
                return [pscustomobject]@{items = @([pscustomobject]@{alertId = 'last'}); totalPagesAvailable = 3}
            }
            if ($page -ne 2) { throw 'Unexpected page index' }
            if ($null -eq $script:laterAlertPage) {
                throw 'Fixture request error'
            }
            [pscustomobject]$script:laterAlertPage
        }

        $published = [System.Collections.Generic.List[object]]::new()
        {
            Get-XdrIncidentAssociatedAlert -IncidentId 42 -ErrorAction Continue 2>$null |
                ForEach-Object { $published.Add($_) }
        } | Should -Throw -ExpectedMessage $Message

        $published | Should -HaveCount 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects a populated first page that reports zero pages' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{items = @([pscustomobject]@{alertId = 'unexpected'}); totalPagesAvailable = 0}
        }

        { Get-XdrIncidentAssociatedAlert -IncidentId 42 } | Should -Throw -ExpectedMessage '*page 1*reported zero pages*'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'rejects an explicit page that includes rows marked as a failed response' {
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{success = $false; items = @([pscustomobject]@{alertId = 'unexpected'})}
        }

        { Get-XdrIncidentAssociatedAlert -IncidentId 42 -PageIndex 1 } | Should -Throw -ExpectedMessage '*Failed to retrieve associated alerts*'
        Should -Invoke Set-XdrCache -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'ignores a legacy cached value that could contain a partial read' {
        Mock Get-XdrCache -ModuleName XDRInternals -ParameterFilter {
            $CacheKey -in 'XdrIncidentAssociatedAlert_42', 'XdrIncidentAssociatedAlert_Complete_42'
        } {
            [pscustomobject]@{NotValidAfter = (Get-Date).AddMinutes(10); Value = @('partial')}
        }
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{items = @([pscustomobject]@{alertId = 'fresh'}); totalPagesAvailable = 1}
        }

        (Get-XdrIncidentAssociatedAlert -IncidentId 42).alertId | Should -BeExactly 'fresh'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'uses a valid completed cache entry until Force requests a fresh read' {
        Mock Get-XdrCache -ModuleName XDRInternals -ParameterFilter {
            $CacheKey -eq 'XdrIncidentAssociatedAlert_Verified_42'
        } {
            [pscustomobject]@{NotValidAfter = (Get-Date).AddMinutes(10); Value = @([pscustomobject]@{alertId = 'cached'})}
        }
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            [pscustomobject]@{items = @([pscustomobject]@{alertId = 'fresh'}); totalPagesAvailable = 1}
        }

        (Get-XdrIncidentAssociatedAlert -IncidentId 42).alertId | Should -BeExactly 'cached'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0

        (Get-XdrIncidentAssociatedAlert -IncidentId 42 -Force).alertId | Should -BeExactly 'fresh'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
        Should -Invoke Clear-XdrCache -ModuleName XDRInternals -Exactly -Times 0 -ParameterFilter {
            $CacheKey -eq 'XdrIncidentAssociatedAlert_Verified_42'
        }
    }
}
