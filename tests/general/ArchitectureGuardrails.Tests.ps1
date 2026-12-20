Describe 'Public cmdlet architecture guardrails' {
    It 'does not serialize function definitions through the Function drive' {
        $publicFunctions = Join-Path $PSScriptRoot '../../XDRInternals/functions'
        $violations = Get-ChildItem -LiteralPath $publicFunctions -Filter '*.ps1' -File |
            Select-String -Pattern '\$\{function:[^}]+\}\s*\.\s*ToString\s*\('
        $violations | Should -BeNullOrEmpty
    }
}
