Describe 'Get-XdrIncidentCase' {
    BeforeEach {
        $script:caseId = '9007199254740993'
        $script:incident = [pscustomobject]@{
            id = $script:caseId
            incidentId = 217
            caseType = 'Incident'
            displayName = 'Synthetic incident case'
            caseStatus = [pscustomobject]@{ displayName = 'Active' }
        }
        $script:response = [pscustomobject]@{ value = @($script:incident); nextPageLink = $null }
        Mock Get-Date -ModuleName XDRInternals { [datetime]::new(2026, 12, 15, 5, 6, 7, 456, [DateTimeKind]::Utc) }
        Mock Update-XdrConnectionSettings -ModuleName XDRInternals {}
        Mock Invoke-RestMethod -ModuleName XDRInternals {
            if ($StatusCodeVariable) {
                # Mirror the HTTP status variable written by the real cmdlet into its caller.
                $frame = Get-PSCallStack | Where-Object { $_.Command -like 'Get-XdrIncidentCase*' } | Select-Object -First 1
                $frame.GetFrameVariables()[$StatusCodeVariable].Value = 200
            }
            if ($script:response -is [array]) { return ,$script:response }
            $script:response
        }
    }

    It 'lists broad recent incident cases with the exact observed lower-bound grammar' {
        $result = @(Get-XdrIncidentCase -ErrorAction Stop)

        $result.Count | Should -Be 1
        $result[0].id | Should -BeExactly $script:caseId
        $result[0].incidentId | Should -Be 217
        $result[0].caseStatus.displayName | Should -BeExactly 'Active'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/CaseManagement/be/cases/incidents/list' -and
            $Method -eq 'Post' -and $ContentType -ceq 'application/json' -and
            $Body -ceq '{"filter":"lastModifiedDateTime ge 2026-12-08T05:06:07.456Z"}'
        }
    }

    It 'serializes a typed offset timestamp in UTC and includes the exact observed priority ranges only as requested' {
        $cutoff = [datetimeoffset]::Parse('2025-04-30T08:15:00.125+05:30', [System.Globalization.CultureInfo]::InvariantCulture)
        $null = Get-XdrIncidentCase -LastModifiedSince $cutoff -Prioritized -ErrorAction Stop
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Method -eq 'Post' -and
            $Body -ceq '{"filter":"((priorityScore ge 86 and priorityScore le 100) or (priorityScore ge 15 and priorityScore le 85)) and lastModifiedDateTime ge 2025-04-30T02:45:00.125Z"}'
        }
    }

    It 'emits no objects for a valid empty terminal page' {
        $script:response = [pscustomobject]@{ value = @(); nextPageLink = $null }
        @(Get-XdrIncidentCase -ErrorAction Stop) | Should -HaveCount 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'uses the separate string case ID for the observed bodyless detail path' {
        $script:response = $script:incident
        $result = Get-XdrIncidentCase -CaseId $script:caseId -ErrorAction Stop
        $result.id | Should -BeExactly $script:caseId
        $result.incidentId | Should -Be 217
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1 -ParameterFilter {
            $Uri -ceq 'https://security.microsoft.com/apiproxy/mtp/CaseManagement/be/cases/incidents/9007199254740993' -and
            $Method -eq 'Get' -and $null -eq $Body
        }
    }

    It 'refuses a different case ID even when the response carries that number as incidentId' {
        $script:response = $script:incident
        { Get-XdrIncidentCase -CaseId '217' -ErrorAction Stop } | Should -Throw '*does not match*'
    }

    It 'rejects <Description> case selectors before connecting' -ForEach @(
        @{ Description = 'a numeric incident ID'; Selector = 217 }
        @{ Description = 'a collection'; Selector = @('21', '22') }
        @{ Description = 'URL syntax'; Selector = '1?tenant=other' }
        @{ Description = 'a newline'; Selector = "123`n" }
    ) {
        { Get-XdrIncidentCase -CaseId $Selector -ErrorAction Stop } | Should -Throw '*decimal string*'
        Should -Invoke Update-XdrConnectionSettings -ModuleName XDRInternals -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 0
    }

    It 'emits no earlier rows when a later list member has the wrong type or shape' -ForEach @(
        @{ CaseType = 'Generic'; IncidentId = 218 }
        @{ CaseType = 'incident'; IncidentId = 218 }
        @{ CaseType = 'Incident'; IncidentId = '218' }
    ) {
        $script:response.value += [pscustomobject]@{ caseType = $CaseType; id = '9007199254740994'; incidentId = $IncidentId }
        $rows = [System.Collections.Generic.List[object]]::new()
        { Get-XdrIncidentCase -ErrorAction Stop | ForEach-Object { $rows.Add($_) } } | Should -Throw '*Invalid incident case record*'
        $rows.Count | Should -Be 0
    }

    It 'refuses an explicit error even when the HTTP envelope also has a valid list' {
        $script:response | Add-Member -NotePropertyName success -NotePropertyValue $false
        { Get-XdrIncidentCase -ErrorAction Stop } | Should -Throw '*reported an error*'
    }

    It 'rejects a populated top-level JSON array as an envelope' {
        $script:response = ConvertFrom-Json -NoEnumerate -InputObject '[{"value":[{"id":"100","incidentId":1,"caseType":"Incident"},{"id":"101","incidentId":2,"caseType":"Incident"}],"nextPageLink":null}]'
        { Get-XdrIncidentCase -ErrorAction Stop } | Should -Throw '*one response object*'
    }

    It 'rejects <Label> continuation without issuing another request' -ForEach @(
        @{ Label = 'same-origin'; Continuation = '/apiproxy/mtp/CaseManagement/be/cases/incidents/list?cursor=synthetic'; ExpectedError = '*Invalid incident case list continuation*' }
        @{ Label = 'off-origin'; Continuation = 'https://example.invalid/next'; ExpectedError = '*Invalid incident case list continuation*' }
        @{ Label = 'unverified empty string'; Continuation = ''; ExpectedError = '*Invalid incident case list continuation*' }
        @{ Label = 'malformed object'; Continuation = [pscustomobject]@{ path = 'synthetic' }; ExpectedError = '*Invalid incident case list continuation*' }
    ) {
        $script:response.nextPageLink = $Continuation
        $rows = [System.Collections.Generic.List[object]]::new()
        { Get-XdrIncidentCase -ErrorAction Stop | ForEach-Object { $rows.Add($_) } } | Should -Throw $ExpectedError
        $rows.Count | Should -Be 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
    }

    It 'rejects a missing continuation field' {
        $script:response = [pscustomobject]@{ value = @() }
        { Get-XdrIncidentCase -ErrorAction Stop } | Should -Throw '*nextPageLink field*'
    }
}
