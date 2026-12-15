Describe 'Advanced Hunting query encoding' {
    BeforeEach {
        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Invoke-RestMethod { throw 'Unexpected hunting route' } -ModuleName XDRInternals
    }

    It 'uses the hunting proxy for query encoding' {
        Mock Invoke-RestMethod { 'encoded' } -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Post' -and $Uri -eq 'https://security.microsoft.com/apiproxy/hunting/huntingService/queries/encode' -and ($Body | ConvertFrom-Json).QueryText -eq 'DeviceEvents | where false'
        }
        ConvertTo-XdrEncodedAdvancedHuntingQuery -QueryText 'DeviceEvents | where false' -ErrorAction Stop | Should -Be 'encoded'
    }
}
