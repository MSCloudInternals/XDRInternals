Describe 'Advanced Hunting table schema routing' {
    It 'fetches table metadata with one GET on the Hunting schema route' {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Get-XdrCache { $null } -ModuleName XDRInternals
        Mock Clear-XdrCache {} -ModuleName XDRInternals
        Mock Set-XdrCache {} -ModuleName XDRInternals
        Mock Invoke-RestMethod { throw 'Unexpected schema request' } -ModuleName XDRInternals
        Mock Invoke-RestMethod {
            [pscustomobject]@{ Tables = @([pscustomobject]@{ Name = 'FixtureTable' }) }
        } -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/hunting/huntingService/schema'
        }

        $tables = @(Get-XdrAdvancedHuntingTableSchema -Force -ErrorAction Stop)
        $tables | Should -HaveCount 1
        $tables[0].Name | Should -BeExactly 'FixtureTable'
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1
    }
}
