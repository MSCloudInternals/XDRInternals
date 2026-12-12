Describe 'Unified detection rule routing' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod { throw 'Unexpected hunting route' } -ModuleName XDRInternals
    }

    It 'uses the hunting proxy for unified detection rules' {
        Mock Invoke-RestMethod { @([pscustomobject]@{ Id = 42 }) } -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and $Uri -eq 'https://security.microsoft.com/apiproxy/hunting/huntingService/rules/unified?pageIndex=1&pageSize=10000&sortOrder=Ascending&isUnifiedRulesListEnabled=true'
        }
        @(Get-XdrAdvancedHuntingUnifiedDetectionRules -Force) | Should -HaveCount 1
    }
}
