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
    Describe 'Authentication web transport over loopback' {
        BeforeAll {
            function Invoke-XdrLoopbackAuthRequest {
                param([int]$Status, [switch]$AllowHttpErrorResponse)

                $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
                $listener.Start()
                $server = [powershell]::Create()
                $serve = {
                    param($Listener, $Status)
                    $client = $Listener.AcceptTcpClient()
                    try {
                        $stream = $client.GetStream()
                        $stream.ReadTimeout = 3000
                        $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::ASCII)
                        while ($reader.ReadLine()) {}
                        $reason = @{ 200 = 'OK'; 302 = 'Found'; 400 = 'Bad Request'; 500 = 'Internal Server Error' }[$Status]
                        $headers = if ($Status -eq 302) { "Location: /next`r`n" } else { '' }
                        $contentType = if ($Status -eq 500) { 'text/html' } else { 'application/json' }
                        $body = if ($Status -eq 500) { '<html><body>fixture server error</body></html>' }
                            else { '{"pgid":"ConvergedTFA"}' }
                        $bytes = [Text.Encoding]::ASCII.GetBytes(
                            "HTTP/1.1 $Status $reason`r`n${headers}Content-Type: $contentType`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n$body")
                        $stream.Write($bytes, 0, $bytes.Length)
                    } finally {
                        $client.Dispose()
                    }
                }
                $operation = $server.AddScript($serve).AddArgument($listener).AddArgument($Status).BeginInvoke()
                try {
                    $uri = "http://127.0.0.1:$($listener.LocalEndpoint.Port)/start"
                    if ($AllowHttpErrorResponse) {
                        return Invoke-XdrRedirectCapturingWebRequest -Uri $uri -Method Get -AllowHttpErrorResponse
                    }
                    return Invoke-XdrRedirectCapturingWebRequest -Uri $uri -Method Get
                } finally {
                    $listener.Stop()
                    try {
                        if (-not $operation.AsyncWaitHandle.WaitOne(5000)) {
                            $server.Stop()
                            throw 'The loopback auth fixture failed to exit.'
                        }
                        $null = $server.EndInvoke($operation)
                    } finally {
                        $server.Dispose()
                    }
                }
            }
        }

        It 'returns a real HTTP 302 and its location with default parameters' {
            $response = Invoke-XdrLoopbackAuthRequest -Status 302
            [int]$response.StatusCode | Should -Be 302
            Get-XdrResponseLocation $response | Should -Be '/next'
        }

        It 'returns real HTTP <Status> only when explicitly allowed' -ForEach @(@{Status = 400}, @{Status = 500}) {
            $response = Invoke-XdrLoopbackAuthRequest -Status $Status -AllowHttpErrorResponse
            [int]$response.StatusCode | Should -Be $Status
            if ($Status -eq 400) {
                (Get-XdrAuthStateFromResponse $response).pgid | Should -Be 'ConvergedTFA'
            } else {
                $response.Content | Should -BeExactly '<html><body>fixture server error</body></html>'
            }
            { Invoke-XdrLoopbackAuthRequest -Status $Status } | Should -Throw '*Authentication web request failed*'
        }

        Context 'Windows PowerShell transport' {
            BeforeEach {
                Mock Get-Command { Microsoft.PowerShell.Core\Get-Command @PSBoundParameters }
                Mock Get-Command { @{ Parameters = @{} } } -ParameterFilter { $Name -eq 'Invoke-WebRequest' }
            }

            It 'preserves the real HTML error body and suppresses raw transport errors' {
                $originalErrorCount = $Error.Count
                $response = Invoke-XdrLoopbackAuthRequest -Status 500 -AllowHttpErrorResponse
                $response.StatusCode | Should -Be 500
                $response.Content | Should -BeExactly '<html><body>fixture server error</body></html>'
                $Error.Count | Should -Be $originalErrorCount

                $failure = { Invoke-XdrLoopbackAuthRequest -Status 500 } |
                    Should -Throw 'Authentication web request failed.' -PassThru
                $failure.Exception.Message | Should -BeExactly 'Authentication web request failed.'
            }

            It 'captures an HTTP <Status> from the legacy transport' -ForEach @(@{ Status = 200 }, @{ Status = 302 }) {
                $response = Invoke-XdrLoopbackAuthRequest -Status $Status
                $response.StatusCode | Should -Be $Status
                $response.BaseResponse.ResponseUri.AbsolutePath | Should -Be '/start'
                if ($Status -eq 302) { Get-XdrResponseLocation $response | Should -Be '/next' }
            }
        }
    }

    Describe 'Authentication response status' {
        It 'reports the Entra error in HTTP <Status> even with a location header' -ForEach @(@{Status = 400}, @{Status = 503}) {
            Mock Invoke-XdrRedirectCapturingWebRequest { throw 'An error response must never be followed.' }
            $response = @{
                StatusCode = $Status
                Headers = @{ Location = '/common/continue' }
                Content = '{"pgid":"ConvergedTFA","iErrorCode":53003,"sErrTxt":"AADSTS53003"}'
            }
            $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            { Resolve-XdrAuthenticationResponse -Response $response -Session $session -RejectErrors } |
                Should -Throw "*HTTP $Status*pgid=ConvergedTFA*iErrorCode=53003*sErrTxt=AADSTS53003*"
            Should -Invoke Invoke-XdrRedirectCapturingWebRequest -Times 0 -Exactly
        }

        It 'ignores a location header when the status is missing' {
            Mock Invoke-XdrRedirectCapturingWebRequest { throw 'A response without a status must never be followed.' }
            $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $response = @{ Headers = @{ Location = '/continue' }; Content = '{"pgid":"ConvergedTFA"}' }
            (Resolve-XdrAuthenticationResponse -Response $response -Session $session).AuthState.pgid | Should -Be 'ConvergedTFA'
            Should -Invoke Invoke-XdrRedirectCapturingWebRequest -Times 0 -Exactly
        }
    }

    Describe 'Entra query parsing' {
        It 'decodes names and values while retaining case-insensitive duplicate keys and literal plus signs' {
            $query = ConvertFrom-XdrAuthQueryString -Query '?%6Eame=one+two&NAME=three%2Bfour%3D&empty=&flag'
            $query.GetValues('name').Count | Should -Be 2
            $query.GetValues('name')[0] | Should -BeExactly 'one two'
            $query.GetValues('name')[1] | Should -BeExactly 'three+four='
            $query['empty'] | Should -BeExactly ''
            $query.GetValues([NullString]::Value)[0] | Should -BeExactly 'flag'
        }

        It 'rejects duplicate native callback code fields even when a name is encoded' {
            $callback = 'msauth.com.msauth.unsignedapp://auth'
            $response = @{ StatusCode = 302; Headers = @{ Location = "$($callback)?code=fixture&%63ODE=duplicate" } }
            $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            { Resolve-XdrAuthenticationResponse -Response $response -Session $session -NativeCallback $callback } |
                Should -Throw '*invalid completion callback*'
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

        AfterAll { $script:rfcBase32 = $null }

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
            @{Length = 16}, @{Length = 20}, @{Length = 26}, @{Length = 32}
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

        It 'rejects invalid unpadded Base32 length <Length>' -ForEach @(
            @{Length = 3}, @{Length = 6}, @{Length = 9}, @{Length = 22}
        ) {
            $invalid = $script:rfcBase32.Substring(0, $Length)
            { Get-XdrTotpCode -Secret $invalid } | Should -Throw '*Base32 TOTP secret has an invalid length*'
        }

        It 'rejects malformed Base32 padding' -ForEach @(
            @{ Invalid = 'AA=' }, @{ Invalid = 'A=AA' }, @{ Invalid = 'AAA=====' }, @{ Invalid = 'AAAAAAAA========' }
        ) {
            { Get-XdrTotpCode -Secret $Invalid } | Should -Throw '*Base32 TOTP secret has invalid padding*'
        }

        It 'accepts a correctly padded RFC 4648 key' {
            $time = [DateTimeOffset]::FromUnixTimeSeconds(59)
            $unpadded = Get-XdrTotpCode -Secret 'AA' -Timestamp $time
            ((Get-XdrTotpCode -Secret 'AA======' -Timestamp $time) -ceq $unpadded) | Should -BeTrue
        }

        It 'rejects duplicate otpauth secret parameters after decoding their names' {
            $uri = 'otpauth://totp/Fixture?secret=' + $script:rfcBase32 + '&%73ECRET=' + $script:rfcBase32
            { Get-XdrTotpCode -Secret $uri } | Should -Throw '*must contain one Base32 secret*'
        }
    }
}
