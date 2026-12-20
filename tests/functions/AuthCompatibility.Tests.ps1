BeforeDiscovery {
    $moduleRoot = Join-Path $PSScriptRoot '../../XDRInternals'
    $authFiles = @(
        Get-ChildItem (Join-Path $moduleRoot 'internal/functions') -File |
            Where-Object Name -in @( (Get-ChildItem (Join-Path $moduleRoot 'internal/functions') -Filter 'Invoke-Xdr*Authentication.ps1').Name; 'Connect-XdrAuthArtifacts.ps1' )
        Get-ChildItem (Join-Path $moduleRoot 'functions') -File -Filter 'Connect-XdrBy*.ps1'
    ) | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } }
}

Describe 'Windows PowerShell auth syntax' {
    It 'uses compatible syntax and guarded web parameters in <Name>' -ForEach $authFiles {
        $settings = @{
            IncludeRules = @('PSUseCompatibleSyntax')
            Rules        = @{ PSUseCompatibleSyntax = @{ Enable = $true; TargetVersions = @('5.1') } }
        }
        @(Invoke-ScriptAnalyzer -Path $Path -Settings $settings).Count | Should -Be 0
        $tokens = $null
        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$parseErrors)
        @($tokens | Where-Object { $_.Kind -eq 'Parameter' -and $_.ParameterName -in @('SkipHttpErrorCheck', 'MaximumRetryCount') }).Count |
            Should -Be 0
    }
}

InModuleScope XDRInternals {
    Describe 'Shared authentication web transport' {
        BeforeAll {
            if (-not ('XdrLegacyAuthResponseFixture' -as [type])) {
                Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Text;

public sealed class XdrLegacyAuthResponseFixture : WebResponse
{
    private readonly WebHeaderCollection headers = new WebHeaderCollection();
    public int StatusCode { get; private set; }
    public override WebHeaderCollection Headers { get { return headers; } }
    public override Uri ResponseUri { get { return new Uri("https://example.invalid/start"); } }
    public string CharacterSet { get { return "utf-8"; } }

    public XdrLegacyAuthResponseFixture(int status)
    {
        StatusCode = status;
        if (status == 302) headers.Add("Location", "/next");
    }

    public override Stream GetResponseStream()
    {
        return new MemoryStream(Encoding.UTF8.GetBytes("{\"pgid\":\"ConvergedTFA\"}"));
    }
}
'@
            }
        }

        BeforeEach {
            Mock Get-Command { @{ Parameters = @{} } } -ParameterFilter { $Name -eq 'Invoke-WebRequest' }
            Mock Invoke-WebRequest {
                $status = [int]([uri]$Uri).Segments[-1]
                $response = [XdrLegacyAuthResponseFixture]::new($status)
                throw [System.Net.WebException]::new('Fixture HTTP response', $null, [System.Net.WebExceptionStatus]::ProtocolError, $response)
            }
        }

        It 'captures a legacy redirect and its relative location by default' {
            $response = Invoke-XdrRedirectCapturingWebRequest -Uri 'https://example.invalid/302' -Method Get
            $response.StatusCode | Should -Be 302
            Get-XdrResponseLocation $response | Should -Be '/next'
            $response.BaseResponse.ResponseUri.AbsolutePath | Should -Be '/start'
        }

        It 'captures a legacy HTTP <Status> body only on request' -ForEach @(@{Status = 400}, @{Status = 503}) {
            $uri = "https://example.invalid/$Status"
            $response = Invoke-XdrRedirectCapturingWebRequest -Uri $uri -Method Post -AllowHttpErrorResponse
            $response.StatusCode | Should -Be $Status
            (Get-XdrAuthStateFromResponse $response).pgid | Should -Be 'ConvergedTFA'
            { Invoke-XdrRedirectCapturingWebRequest -Uri $uri -Method Post } | Should -Throw '*web request failed*'
        }
    }

    Describe 'TAP redirect handling' {
        It 'follows a redirect returned by the shared transport before the completion callback' {
            Mock Invoke-WebRequest { @{ Content = '{"urlPost":"/common/login"}' } }
            Mock Invoke-XdrRedirectCapturingWebRequest {
                if ($Method -eq 'Post') {
                    return @{ StatusCode = 302; Headers = @{ Location = '/common/resume' } }
                }
                return @{ StatusCode = 302; Headers = @{ Location = 'https://mysignins.microsoft.com/#code=fixture' } }
            }
            Mock Get-XdrBestEstsCookieValue { [string]::Empty }
            {
                Invoke-XdrTemporaryAccessPassAuthentication -Username 'fixture@example.invalid' -TenantId 'organizations' `
                    -TemporaryAccessPass ([System.Security.SecureString]::new())
            } | Should -Throw '*No ESTSAUTH cookie found*'
            Should -Invoke Invoke-XdrRedirectCapturingWebRequest -Times 1 -Exactly -ParameterFilter {
                $Method -eq 'GET' -and $Uri -eq 'https://login.microsoftonline.com/common/resume' -and -not $Body
            }
            Should -Invoke Invoke-XdrRedirectCapturingWebRequest -Times 2 -Exactly
        }
    }

    Describe 'TOTP interoperability' {
        BeforeAll {
            # Encode Appendix B's public SHA-1 key from its ASCII digit sequence.
            $bits = (0..19 | ForEach-Object { [Convert]::ToString(48 + (($_ + 1) % 10), 2).PadLeft(8, '0') }) -join ''
            $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
            $script:rfcBase32 = ([regex]::Matches($bits, '.{5}') | ForEach-Object {
                $alphabet[[Convert]::ToInt32($_.Value, 2)]
            }) -join ''
        }

        AfterAll { Remove-Variable -Name rfcBase32 -Scope Script -ErrorAction SilentlyContinue }

        It 'matches the RFC 6238 SHA-1 vectors for 8 digits and their 6-digit truncations' {
            # Checksum of the six Appendix B results and their six-digit suffixes, interleaved.
            $checksum = 5381L
            foreach ($second in 59L, 1111111109L, 1111111111L, 1234567890L, 2000000000L, 20000000000L) {
                $time = [DateTimeOffset]::FromUnixTimeSeconds($second)
                $eightDigits = Get-XdrTotpCode -Secret $script:rfcBase32 -Timestamp $time -Digits 8
                $sixDigits = Get-XdrTotpCode -Secret $script:rfcBase32 -Timestamp $time
                foreach ($character in ($eightDigits + $sixDigits).ToCharArray()) {
                    $checksum = (($checksum * 33) -bxor [int]$character) -band 4294967295L
                }
            }
            ($checksum -eq 0x8eecee87L) | Should -BeTrue
        }

        It 'accepts padded, spaced, and hyphenated keys and otpauth URIs for a <Length>-character key' -ForEach @(
            @{Length = 16}, @{Length = 22}, @{Length = 32}
        ) {
            $time = [DateTimeOffset]::FromUnixTimeSeconds(59)
            $raw = $script:rfcBase32.Substring(0, $Length)
            $padding = '=' * ((8 - $Length % 8) % 8)
            $formatted = $raw.Insert(4, " - `t").ToLowerInvariant() + $padding + " `r`n"
            $uri = 'otpauth://totp/Fixture?issuer=Fixture&secret=' + [uri]::EscapeDataString($formatted)
            $expected = Get-XdrTotpCode -Secret $raw -Timestamp $time
            ((Get-XdrTotpCode -Secret $formatted -Timestamp $time) -ceq $expected) | Should -BeTrue
            ((Get-XdrTotpCode -Secret $uri -Timestamp $time) -ceq $expected) | Should -BeTrue
        }
    }
}
