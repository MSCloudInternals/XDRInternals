Describe 'Defender rule catalog reads' -Tag 'Functions' {
    InModuleScope XDRInternals {
        BeforeEach {
            $savedCache = $script:XdrCacheStore
            $script:XdrCacheStore = @{}
            Mock Update-XdrConnectionSettings {}
            Mock Invoke-WebRequest { throw 'Unexpected web request' }
            Mock Invoke-RestMethod { throw "Unexpected request: $Method $Uri" }
        }

        AfterEach {
            $script:XdrCacheStore = $savedCache
            Should -Invoke Invoke-RestMethod -Times 0 -Exactly -ParameterFilter { $Method -ne 'Get' }
            Should -Invoke Invoke-WebRequest -Times 0 -Exactly
        }

        Context '<Origin>' -ForEach @(
            @{ Origin = 'https://security.microsoft.com' }
            @{ Origin = 'https://security.microsoft.us' }
        ) {
            BeforeEach {
                Mock Get-XdrPortalBaseUrl { $Origin }
            }

            It 'reads unified detections through the hunting proxy' {
                $expectedUri = "$Origin/apiproxy/hunting/huntingService/rules/unified?pageIndex=1&pageSize=10000&sortOrder=Ascending&isUnifiedRulesListEnabled=true"
                $rows = @(
                    [pscustomobject]@{ Id = 42; Name = 'Alpha'; RuleTitle = 'Beta' }
                    [pscustomobject]@{ Id = 43; Name = 'Beta'; RuleTitle = 'Alpha' }
                )
                Mock Invoke-RestMethod { ,$rows } -ParameterFilter {
                    $Method -eq 'Get' -and $Uri.AbsoluteUri -ceq $expectedUri
                }

                (Get-XdrAdvancedHuntingUnifiedDetectionRules -Force -Name 'Alpha').Id | Should -Be 42
                ((Get-XdrAdvancedHuntingUnifiedDetectionRules).Id -join ',') | Should -Be '42,43'
                (Get-XdrAdvancedHuntingUnifiedDetectionRules -Name 'Beta').Id | Should -Be 43
                Should -Invoke Invoke-RestMethod -Exactly -Times 1
            }

            It '<Getter> refreshes the full suppression collection and filters by RuleTitle' -ForEach @(
                @{ Getter = 'Get-XdrConfigurationAlertTuning' }
                @{ Getter = 'Get-XdrSuppressionRule' }
            ) {
                $expectedUri = "$Origin/apiproxy/mtp/suppressionRulesService/suppressionRules"
                $fixture = @{ Rows = @([pscustomobject]@{ id = 'old'; RuleTitle = 'Alpha' }) }
                Mock Invoke-RestMethod { ,$fixture.Rows } -ParameterFilter {
                    $Method -eq 'Get' -and $Uri.AbsoluteUri -ceq $expectedUri
                }

                (& $Getter).id | Should -Be 'old'
                $fixture.Rows = @(
                    [pscustomobject]@{ id = 'a'; RuleTitle = 'Alpha'; name = 'Beta' }
                    [pscustomobject]@{ id = 'b'; RuleTitle = 'Beta'; name = 'Alpha' }
                )
                (& $Getter).id | Should -Be 'old'
                (& $Getter -Force -Name 'Alpha').id | Should -Be 'a'
                ((& $Getter).id -join ',') | Should -Be 'a,b'
                (& $Getter -Name 'Beta').id | Should -Be 'b'
                Should -Invoke Invoke-RestMethod -Exactly -Times 2
            }
        }
    }
}
