Describe 'Advanced Hunting query validation' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Invoke-RestMethod { throw 'Unexpected validation transport' } -ModuleName XDRInternals
        Mock Invoke-RestMethod { [pscustomobject]@{ IsAllowed = $true } } -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Post' -and
            $Uri -eq 'https://security.microsoft.com/apiproxy/hunting/huntingService/rules/validateQuery' -and
            $ContentType -eq 'application/json'
        }
    }

    It 'sends an explicit JSON null for an omitted hunting rule' {
        $result = Invoke-XdrHuntingQueryValidation -QueryText 'print 1' -ErrorAction Stop
        $result.IsAllowed | Should -BeTrue

        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -Scope It -ParameterFilter {
            $payload = ConvertFrom-Json -InputObject $Body -AsHashtable
            $payload.Count -eq 2 -and $payload.QueryText -ceq 'print 1' -and
                $payload.Contains('HuntingRule') -and $null -eq $payload.HuntingRule
        }
    }

    It 'serializes an explicitly supplied hunting rule' {
        $null = Invoke-XdrHuntingQueryValidation -QueryText 'print 1' -HuntingRule @{ Example = @{ Enabled = $false } } -ErrorAction Stop

        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 1 -Exactly -Scope It -ParameterFilter {
            $payload = ConvertFrom-Json -InputObject $Body -AsHashtable
            $payload.Count -eq 2 -and $payload.QueryText -ceq 'print 1' -and
                $payload.HuntingRule.Example.Enabled -is [bool] -and -not $payload.HuntingRule.Example.Enabled
        }
    }
}
