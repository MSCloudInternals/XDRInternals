Describe 'Advanced Hunting saved-function list caching' -Tag 'Functions', 'Cache' {
    BeforeAll {
        $module = Get-Module XDRInternals
    }

    BeforeEach {
        $priorCache = & $module { $script:XdrCacheStore }
        & $module { $script:XdrCacheStore = @{} }

        Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
        Mock Invoke-RestMethod { throw 'Unexpected hunting request' } -ModuleName XDRInternals
        Mock Invoke-RestMethod { ,@() } -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/hunting/huntingService/savedFunctions'
        }
    }

    AfterEach {
        & $module {
            param($PriorCache)
            $script:XdrCacheStore = $PriorCache
        } $priorCache
    }

    It 'caches a successful empty list and reuses it until forced' {
        @(Get-XdrAdvancedHuntingFunction -WarningAction SilentlyContinue -ErrorAction Stop) | Should -HaveCount 0

        $cache = & $module { Get-XdrCache -CacheKey 'XdrAdvancedHuntingFunction' }
        $cache.NotValidAfter | Should -BeGreaterThan (Get-Date)
        $cache.Value | Should -HaveCount 0
        @(Get-XdrAdvancedHuntingFunction -WarningAction SilentlyContinue -ErrorAction Stop) | Should -HaveCount 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 1

        @(Get-XdrAdvancedHuntingFunction -Force -WarningAction SilentlyContinue -ErrorAction Stop) | Should -HaveCount 0
        @(Get-XdrAdvancedHuntingFunction -WarningAction SilentlyContinue -ErrorAction Stop) | Should -HaveCount 0
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 2
    }

    It 'returns a provider error on forced refresh and leaves the cache empty' {
        $null = Get-XdrAdvancedHuntingFunction -WarningAction SilentlyContinue -ErrorAction Stop
        Mock Invoke-RestMethod {
            $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::Forbidden)
            throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('Synthetic provider failure', $response)
        } -ModuleName XDRInternals -ParameterFilter {
            $Method -eq 'Get' -and $Uri -ceq 'https://security.microsoft.com/apiproxy/hunting/huntingService/savedFunctions'
        }

        $result = @(Get-XdrAdvancedHuntingFunction -Force -WarningAction SilentlyContinue -ErrorAction Continue 2>&1)
        $result | Should -HaveCount 1
        $result[0] | Should -BeOfType ([System.Management.Automation.ErrorRecord])
        $result[0].Exception.Response.StatusCode | Should -Be ([System.Net.HttpStatusCode]::Forbidden)
        $cache = & $module { Get-XdrCache -CacheKey 'XdrAdvancedHuntingFunction' -ErrorAction SilentlyContinue }
        $cache | Should -BeNullOrEmpty

        { Get-XdrAdvancedHuntingFunction -WarningAction SilentlyContinue -ErrorAction Stop } | Should -Throw -ExceptionType ([Microsoft.PowerShell.Commands.HttpResponseException])
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Exactly -Times 3
    }
}
