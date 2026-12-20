#region Private Helper Functions

function ConvertFrom-XdrAuthQueryString {
    param([string]$Query)

    $parameters = [System.Collections.Specialized.NameValueCollection]::new([StringComparer]::OrdinalIgnoreCase)
    $queryText = $Query -replace '^\?', ''
    if (-not $queryText) { return ,$parameters }

    foreach ($pair in ($queryText -split '&')) {
        $separator = $pair.IndexOf('=')
        if ($separator -lt 0) {
            $parameters.Add([NullString]::Value, [uri]::UnescapeDataString($pair.Replace('+', ' ')))
            continue
        }
        $name = [uri]::UnescapeDataString($pair.Substring(0, $separator).Replace('+', ' '))
        $value = [uri]::UnescapeDataString($pair.Substring($separator + 1).Replace('+', ' '))
        $parameters.Add($name, $value)
    }
    return ,$parameters
}

function Get-XdrTotpCode {
    <#
    .SYNOPSIS
        Computes a TOTP code from a base32-encoded secret.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$Secret,
        [ValidateSet(6, 8)][int]$Digits = 6,
        [ValidateRange(1, 2147483647)][int]$Period = 30,
        [Nullable[DateTimeOffset]]$Timestamp
    )

    # Decode base32
    $base32Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    $Secret = $Secret.Trim()
    if ($Secret.StartsWith('otpauth:', [StringComparison]::OrdinalIgnoreCase)) {
        $uri = $null
        if (-not [uri]::TryCreate($Secret, [UriKind]::Absolute, [ref]$uri) -or $uri.Host -ne 'totp') {
            throw 'Expected an otpauth TOTP URI.'
        }
        $query = ConvertFrom-XdrAuthQueryString -Query $uri.Query
        $secrets = @($query.GetValues('secret'))
        if ($secrets.Count -ne 1 -or [string]::IsNullOrWhiteSpace($secrets[0])) {
            throw 'The otpauth URI must contain one Base32 secret.'
        }
        if ($query['algorithm'] -and $query['algorithm'] -ne 'SHA1') {
            throw 'Only SHA1 TOTP secrets are supported.'
        }
        $Secret = $secrets[0]
    }
    $normalizedSecret = $Secret.ToUpperInvariant() -replace '[\s-]', ''
    $cleanSecret = $normalizedSecret.TrimEnd('=')
    $padding = $normalizedSecret.Length - $cleanSecret.Length
    if ($cleanSecret.Contains('=') -or ($padding -gt 0 -and
            ($padding -ne ((8 - $cleanSecret.Length % 8) % 8) -or $padding -notin @(1, 3, 4, 6)))) {
        throw 'The Base32 TOTP secret has invalid padding.'
    }
    if ($cleanSecret.Length -eq 0 -or $cleanSecret.Length % 8 -in @(1, 3, 6)) {
        throw 'The Base32 TOTP secret has an invalid length.'
    }
    $bits = ""
    foreach ($c in $cleanSecret.ToCharArray()) {
        $idx = $base32Chars.IndexOf($c)
        if ($idx -lt 0) { throw 'The TOTP secret contains an invalid Base32 character.' }
        $bits += [Convert]::ToString($idx, 2).PadLeft(5, '0')
    }
    $keyBytes = [byte[]]::new([Math]::Floor($bits.Length / 8))
    for ($i = 0; $i -lt $keyBytes.Length; $i++) {
        $keyBytes[$i] = [Convert]::ToByte($bits.Substring($i * 8, 8), 2)
    }

    # Time counter
    if ($null -eq $Timestamp) { $Timestamp = [DateTimeOffset]::UtcNow }
    $epoch = [long][Math]::Floor($Timestamp.ToUnixTimeSeconds() / $Period)
    $counterBytes = [BitConverter]::GetBytes($epoch)
    if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($counterBytes) }

    # HMAC-SHA1
    $hmac = New-Object System.Security.Cryptography.HMACSHA1(, $keyBytes)
    try {
        $hash = $hmac.ComputeHash($counterBytes)
    } finally {
        $hmac.Dispose()
    }

    # Dynamic truncation
    $offset = $hash[$hash.Length - 1] -band 0x0F
    $code = (([int]$hash[$offset] -band 0x7F) -shl 24) -bor
    ([int]$hash[$offset + 1] -shl 16) -bor
    ([int]$hash[$offset + 2] -shl 8) -bor
    [int]$hash[$offset + 3]

    return ($code % [int][Math]::Pow(10, $Digits)).ToString("D$Digits", [Globalization.CultureInfo]::InvariantCulture)
}

function Test-XdrMfaAuthSucceeded {
    param($Response)

    if (-not $Response) {
        return $false
    }

    if ($Response.ResultValue -eq 'AuthenticationSucceeded') {
        return $true
    }

    if ($Response.Success -eq $true -and $Response.ResultValue -eq 'Success') {
        return $true
    }

    return $false
}

function Get-XdrEstsApiHeaderSet {
    param($AuthState)

    $headers = @{}
    if (-not $AuthState) {
        return $headers
    }

    if ($AuthState.canary) {
        $headers['canary'] = [string]$AuthState.canary
    }

    if ($AuthState.correlationId) {
        $headers['client-request-id'] = [string]$AuthState.correlationId
    }

    if ($null -ne $AuthState.hpgid) {
        $headers['hpgid'] = [string]$AuthState.hpgid
    }

    if ($null -ne $AuthState.hpgact) {
        $headers['hpgact'] = [string]$AuthState.hpgact
    }

    $headers['Accept'] = 'application/json'
    $headers['X-Requested-With'] = 'XMLHttpRequest'

    return $headers
}

function Test-XdrProcessAuthRetryableError {
    param($ParsedState)

    if (-not $ParsedState) {
        return $false
    }

    if ($ParsedState.iErrorCode -notin @(90014, 9000410)) {
        return $false
    }

    $message = [string]$ParsedState.strServiceExceptionMessage
    return (
        $message -match "required field .*request.* missing" -or
        $message -match 'Malformed JSON'
    )
}

function Get-XdrProcessAuthRequestBody {
    param(
        [Parameter(Mandatory)]
        [string]$SelectedMethod,
        [Parameter(Mandatory)]
        [string]$Username,
        [Parameter(Mandatory)]
        [string]$ProcessRequest,
        [Parameter(Mandatory)]
        $BeginAuth,
        [Parameter(Mandatory)]
        $AuthState,
        [Nullable[long]]$MfaLastPollStart,
        [Nullable[long]]$MfaLastPollEnd,
        [switch]$AsForm
    )

    $context = if ($BeginAuth.Ctx) { $BeginAuth.Ctx } else { $AuthState.sCtx }
    if ($AsForm -or $SelectedMethod -eq 'PhoneAppNotification') {
        $body = [ordered]@{
            type               = 22
            request            = $ProcessRequest
            mfaAuthMethod      = $SelectedMethod
            login              = $Username
            flowToken          = $BeginAuth.FlowToken
            hpgrequestid       = $AuthState.correlationId
            canary             = $AuthState.canary
        }

        if ($SelectedMethod -eq 'PhoneAppNotification') {
            $body['sacxt'] = ''
            $body['hideSmsInMfaProofs'] = 'false'
        } else {
            $body['ctx'] = $context
        }

        if ($null -ne $MfaLastPollStart) {
            $body['mfaLastPollStart'] = [string]$MfaLastPollStart
        }

        if ($null -ne $MfaLastPollEnd) {
            $body['mfaLastPollEnd'] = [string]$MfaLastPollEnd
        }

        if ($null -ne $AuthState.i19) {
            $body['i19'] = [string]$AuthState.i19
        }

        return $body
    }

    return @{
        type      = 22
        FlowToken = $BeginAuth.FlowToken
        request   = $ProcessRequest
        ctx       = $context
    } | ConvertTo-Json
}

function Get-XdrEntraConfigurationJson {
    param([string]$Content)

    $start=-1
    $config=[regex]::Match($content,'\$Config\s*=\s*\{')
    if ($config.Success) { $start=$config.Index+$config.Length-1 }
    elseif (-not $content.TrimStart().StartsWith('{')) { throw 'Entra login returned an invalid configuration.' }
    $json = $content
    if ($start -ge 0) {
        $depth=0;$inString=$false;$escaped=$false;$end=-1
        for ($index=$start;$index -lt $content.Length;$index++) {
            $character=$content[$index]
            if ($inString) {
                if ($escaped) { $escaped=$false }
                elseif ($character -eq '\') { $escaped=$true }
                elseif ($character -eq '"') { $inString=$false }
            } elseif ($character -eq '"') { $inString=$true }
            elseif ($character -eq '{') { $depth++ }
            elseif ($character -eq '}') {
                $depth--
                if ($depth -eq 0) { $end=$index;break }
            }
        }
        if ($end -lt 0) { throw 'Entra login returned malformed configuration JSON.' }
        $json = $content.Substring($start, $end - $start + 1)
    }
    return $json
}

function Get-XdrAuthStateFromResponse {
    param($Response, [switch]$RejectMalformedConfiguration)

    $content = $Response.Content
    if ($content -isnot [string] -or [string]::IsNullOrWhiteSpace($content)) { return $null }

    $hasConfiguration = $content.TrimStart().StartsWith('{') -or $content -cmatch '\$Config\s*=\s*\{'
    try {
        if ($hasConfiguration) {
            return (Get-XdrEntraConfigurationJson -Content $content | ConvertFrom-Json -ErrorAction Stop)
        }
        if ($content -match '{(.*)}') {
            return ($Matches[0] | ConvertFrom-Json -ErrorAction Stop)
        }
    } catch {
        $Error.Remove($_)
        if ($hasConfiguration -and $RejectMalformedConfiguration) {
            throw 'Entra returned a malformed authentication response.'
        }
    }
    return $null
}

function Resolve-XdrAuthAbsoluteUri {
    param(
        [Parameter(Mandatory)]
        [string]$Uri,
        [string]$BaseUri = 'https://login.microsoftonline.com/'
    )

    if ([string]::IsNullOrWhiteSpace($Uri)) {
        return $null
    }

    return [uri]::new([uri]$BaseUri, $Uri).AbsoluteUri
}

function Get-XdrBestEstsCookieValue {
    param(
        [Parameter(Mandatory)]
        [Microsoft.PowerShell.Commands.WebRequestSession]$Session
    )

    $allCookies = @($Session.Cookies.GetCookies('https://login.microsoftonline.com'))
    $estsCookies = @($allCookies | Where-Object Name -Like 'ESTS*')
    if (-not $estsCookies) {
        return $null
    }

    $bestCookie = @(
        $allCookies | Where-Object Name -EQ 'ESTSAUTH'
        $allCookies | Where-Object Name -EQ 'ESTSAUTHPERSISTENT'
        $allCookies | Where-Object Name -EQ 'ESTSAUTHLIGHT'
        $estsCookies
    ) | Where-Object { $_ } | Sort-Object { $_.Value.Length } -Descending | Select-Object -First 1

    return $bestCookie.Value
}

function ConvertTo-XdrFormUrlEncodedBody {
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Data
    )

    return (@(
            foreach ($entry in $Data.GetEnumerator()) {
                "$([uri]::EscapeDataString([string]$entry.Key))=$([uri]::EscapeDataString([string]$entry.Value))"
            }
        ) -join '&')
}

function Get-XdrHtmlFormPost {
    param($Response)

    if ($null -eq $Response -or [string]::IsNullOrWhiteSpace($Response.Content)) {
        return $null
    }

    $actionMatch = [regex]::Match($Response.Content, 'action="([^"]+)"')
    if (-not $actionMatch.Success) {
        return $null
    }

    $action = $actionMatch.Groups[1].Value

    $fields = [ordered]@{}
    foreach ($match in [regex]::Matches($Response.Content, '<input[^>]+name="([^"]+)"[^>]+value="([^"]*)"')) {
        $fields[$match.Groups[1].Value] = $match.Groups[2].Value
    }

    if ($fields.Count -eq 0) {
        return $null
    }

    return [pscustomobject]@{
        Action = $action
        Fields = $fields
        Body   = ConvertTo-XdrFormUrlEncodedBody -Data $fields
    }
}

function Get-XdrResponseLocation {
    param($Response)

    if ($null -eq $Response) {
        return $null
    }

    if ($Response.Headers -and $Response.Headers.Location) {
        return [string]$Response.Headers.Location
    }

    if ($Response.BaseResponse -and $Response.BaseResponse.Headers -and $Response.BaseResponse.Headers['Location']) {
        return [string]$Response.BaseResponse.Headers['Location']
    }

    return $null
}

function Invoke-XdrRedirectCapturingWebRequest {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][string]$Method,
        [Microsoft.PowerShell.Commands.WebRequestSession]$Session,
        $Body,
        $Headers,
        [string]$ContentType,
        [int]$MaximumRedirection = 0,
        [switch]$AllowHttpErrorResponse
    )

    $supportsSkipHttpError = (Get-Command Invoke-WebRequest -ErrorAction Stop).Parameters.ContainsKey('SkipHttpErrorCheck')
    if (-not $supportsSkipHttpError) {
        $legacyResponse = $null
        try {
            $legacyRequest = [Net.HttpWebRequest]::Create($Uri)
            $legacyRequest.Method = $Method
            $legacyRequest.AllowAutoRedirect = $MaximumRedirection -gt 0
            if ($MaximumRedirection -gt 0) {
                $legacyRequest.MaximumAutomaticRedirections = $MaximumRedirection
            }
            $legacyRequest.AutomaticDecompression = [Net.DecompressionMethods]'GZip, Deflate'
            $requestHeaders = @{}
            if ($Session) {
                $legacyRequest.CookieContainer = $Session.Cookies
                $legacyRequest.UserAgent = $Session.UserAgent
                foreach ($name in $Session.Headers.Keys) { $requestHeaders[$name] = $Session.Headers[$name] }
            }
            if ($Headers) {
                foreach ($name in $Headers.Keys) { $requestHeaders[$name] = $Headers[$name] }
            }
            foreach ($name in $requestHeaders.Keys) {
                $value = $requestHeaders[$name] -join ', '
                switch ($name) {
                    'Accept' { $legacyRequest.Accept = $value }
                    'Content-Type' { $legacyRequest.ContentType = $value }
                    'Host' { $legacyRequest.Host = $value }
                    'Referer' { $legacyRequest.Referer = $value }
                    'User-Agent' { $legacyRequest.UserAgent = $value }
                    default { $legacyRequest.Headers[$name] = $value }
                }
            }
            if ($ContentType) { $legacyRequest.ContentType = $ContentType }
            if ($null -ne $Body) {
                if ($Body -is [System.Collections.IDictionary]) {
                    $Body = ConvertTo-XdrFormUrlEncodedBody -Data $Body
                }
                if (-not $legacyRequest.ContentType -and $Method -eq 'POST') {
                    $legacyRequest.ContentType = 'application/x-www-form-urlencoded'
                }
                [byte[]]$bytes = if ($Body -is [byte[]]) { $Body } else { [Text.Encoding]::UTF8.GetBytes([string]$Body) }
                $legacyRequest.ContentLength = $bytes.Length
                if ($bytes.Length -gt 0) {
                    $requestStream = $legacyRequest.GetRequestStream()
                    try { $requestStream.Write($bytes, 0, $bytes.Length) }
                    finally { $requestStream.Dispose() }
                }
            }

            try {
                $legacyResponse = $legacyRequest.GetResponse()
            } catch [Net.WebException] {
                $legacyResponse = $_.Exception.GetBaseException().Response
                $Error.Remove($_)
            }
            if ($legacyResponse) {
                $status = [int]$legacyResponse.StatusCode
                if (($status -ge 200 -and $status -lt 400) -or ($AllowHttpErrorResponse -and $status -ge 400 -and $status -lt 600)) {
                    $responseHeaders = @{}
                    foreach ($name in $legacyResponse.Headers.AllKeys) {
                        $responseHeaders[$name] = $legacyResponse.Headers.GetValues($name)
                    }
                    $encoding = [Text.Encoding]::UTF8
                    if ($legacyResponse.CharacterSet) {
                        try { $encoding = [Text.Encoding]::GetEncoding($legacyResponse.CharacterSet) }
                        catch { $Error.Remove($_) }
                    }
                    $response = [pscustomobject]@{
                        StatusCode   = $status
                        Headers      = $responseHeaders
                        Content      = ''
                        BaseResponse = [pscustomobject]@{ ResponseUri = $legacyResponse.ResponseUri }
                    }
                    $stream = $legacyResponse.GetResponseStream()
                    if ($stream) {
                        $buffer = [IO.MemoryStream]::new()
                        try {
                            $stream.CopyTo($buffer)
                            $buffer.Position = 0
                            $reader = [IO.StreamReader]::new($buffer, $encoding, $true, 1024, $true)
                            try { $response.Content = $reader.ReadToEnd() }
                            finally { $reader.Dispose() }
                            if ($PSVersionTable.PSEdition -eq 'Desktop' -and $status -ge 200 -and $status -lt 300 -and
                                $legacyResponse.ContentType -like 'text/html*') {
                                # Preserve the input fields supplied by Invoke-WebRequest on successful HTML pages.
                                $buffer.Position = 0
                                $html = [Microsoft.PowerShell.Commands.BasicHtmlWebResponseObject]::new($legacyResponse, $buffer)
                                $response | Add-Member -NotePropertyName InputFields -NotePropertyValue $html.InputFields
                            }
                        } finally {
                            $buffer.Dispose()
                        }
                    }
                    return $response
                }
            }
        } catch {
            $Error.Remove($_)
        } finally {
            if ($legacyResponse) { $legacyResponse.Close() }
        }
        throw 'Authentication web request failed.'
    }

    $request = @{
        Uri                = $Uri
        Method             = $Method
        UseBasicParsing    = $true
        MaximumRedirection = $MaximumRedirection
        Verbose            = $false
        Debug              = $false
        ErrorAction        = 'SilentlyContinue'
    }
    $request.SkipHttpErrorCheck = $true
    if ($null -ne $Session) { $request.WebSession = $Session }
    if ($null -ne $Body) { $request.Body = $Body }
    if ($null -ne $Headers) { $request.Headers = $Headers }
    if ($ContentType) { $request.ContentType = $ContentType }

    $transportErrors = @()
    try {
        $responses = @(Invoke-WebRequest @request -ErrorVariable transportErrors)
        if ($responses.Count -eq 1 -and $null -ne $responses[0]) {
            $response = $responses[0]
            $responseStatus = [int]$response.StatusCode
            foreach ($record in $transportErrors) {
                if ($record.FullyQualifiedErrorId -cne 'MaximumRedirectExceeded,Microsoft.PowerShell.Commands.InvokeWebRequestCommand' -or
                    $responseStatus -lt 300 -or $responseStatus -ge 400) {
                    throw 'Unexpected authentication transport error.'
                }
            }
            if ($null -eq $response.StatusCode -or ($responseStatus -ge 200 -and $responseStatus -lt 400) -or
                ($AllowHttpErrorResponse -and $responseStatus -ge 400 -and $responseStatus -lt 600)) {
                return $response
            }
        }
    } catch {
        $transportErrors += $_
    } finally {
        foreach ($record in $transportErrors) { $Error.Remove($record) }
    }

    throw 'Authentication web request failed.'
}

function Get-XdrSecurityPortalFormBody {
    param($Response)

    $requiredFields = @('code', 'id_token', 'state', 'session_state', 'correlation_id')
    $fields = @($Response.InputFields | Where-Object { $_.name -in $requiredFields })
    if ($fields.Count -eq 0) { return $null }

    $body = @{}
    foreach ($field in $requiredFields) {
        $matchesForField = @($fields | Where-Object { $_.name -eq $field })
        if ($matchesForField.Count -ne 1 -or $matchesForField[0].type -isnot [string] -or
            $matchesForField[0].type -ine 'hidden' -or $matchesForField[0].value -isnot [string] -or
            [string]::IsNullOrWhiteSpace($matchesForField[0].value)) {
            throw "Defender portal returned an invalid '$field' form field."
        }
        $body[$field] = $matchesForField[0].value
    }
    return $body
}

function Get-XdrAllowedAuthStateFromResponse {
    param($Response, [switch]$RejectErrors)

    $authState = Get-XdrAuthStateFromResponse -Response $Response -RejectMalformedConfiguration:$RejectErrors
    if ($authState.pgid -in @('ConvergedConsent', 'TenantRestrictions', 'ConvergedError')) {
        $diagnostic = Format-XdrAuthenticationDiagnostic -AuthState $authState
        throw "Entra requires consent or blocked sign-in. Complete any required action in the browser. $diagnostic"
    }
    if ($RejectErrors) { Assert-XdrAuthenticationStateHasNoError -AuthState $authState }
    return $authState
}

function Format-XdrAuthenticationDiagnostic {
    param($AuthState)

    $details = @(
        if ([string]$AuthState.pgid -cmatch '\A[A-Za-z][A-Za-z0-9_-]{0,63}\z') {
            "pgid=$($AuthState.pgid)"
        }
        foreach ($field in 'sErrorCode', 'iErrorCode', 'errorCode', 'error') {
            if ([string]$AuthState.$field -cmatch '\A(?:AADSTS)?([1-9][0-9]{0,7})\z') {
                "$field=$($Matches[1])"
            }
        }
        foreach ($field in 'sErrTxt', 'strMainMessage', 'strServiceExceptionMessage') {
            if ($AuthState.$field -is [string] -and $AuthState.$field.Trim()) {
                # Service text can contain submitted values. Include only recognized diagnostics.
                $message = [regex]::Match($AuthState.$field, 'AADSTS[0-9]{5,8}|Malformed JSON|required field request missing')
                if ($message.Success) { "$field=$($message.Value)" }
                else { "$field present (details suppressed)" }
            }
        }
        $correlation = [guid]::Empty
        if ([guid]::TryParseExact([string]$AuthState.correlationId, 'D', [ref]$correlation)) {
            "correlationId=$correlation"
        }
    )
    return $details -join '; '
}

function Assert-XdrAuthenticationStateHasNoError {
    param($AuthState)

    foreach ($field in 'sErrorCode', 'iErrorCode', 'errorCode', 'error', 'sErrTxt', 'strServiceExceptionMessage') {
        $value = $AuthState.$field
        if ($null -eq $value -or ($value -is [string] -and $value.Length -eq 0)) { continue }
        if ($field -in @('sErrorCode', 'iErrorCode', 'errorCode', 'error') -and
            ($value -is [string] -or $value -is [int] -or $value -is [long]) -and [string]$value -ceq '0') { continue }
        $diagnostic = Format-XdrAuthenticationDiagnostic -AuthState $AuthState
        throw "Entra reported an unsuccessful authentication response. $diagnostic"
    }
}

function Complete-XdrSecurityPortalFormPost {
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Body,
        [Parameter(Mandatory)][Microsoft.PowerShell.Commands.WebRequestSession]$Session,
        [uri]$PortalUri = 'https://security.microsoft.com/'
    )

    $method = 'Post'
    for ($redirects = 0; $redirects -le 5; $redirects++) {
        if ($PortalUri.Scheme -cne 'https' -or $PortalUri.Port -ne 443 -or
            $PortalUri.Host -ne 'security.microsoft.com' -or $PortalUri.UserInfo) {
            throw 'Defender portal returned an untrusted form or redirect destination.'
        }

        $request = @{ Uri = $PortalUri; Method = $method; Session = $Session; AllowHttpErrorResponse = $true }
        if ($method -eq 'Post') { $request.Body = $Body }
        try {
            $response = Invoke-XdrRedirectCapturingWebRequest @request
            $status = [int]$response.StatusCode
        } catch {
            $Error.Remove($_)
            throw 'Defender portal bootstrap request failed.'
        }

        if ($status -ge 200 -and $status -lt 300) {
            $null = Get-XdrAllowedAuthStateFromResponse -Response $response -RejectErrors
            return $response
        }
        if ($status -notin @(301, 302, 303)) { throw 'Defender portal returned an unexpected bootstrap status.' }
        if ($redirects -eq 5) { throw 'Defender portal bootstrap exceeded the redirect limit.' }

        $locations = @($response.Headers.Location)
        if ($locations.Count -ne 1 -or ($locations[0] -isnot [string] -and $locations[0] -isnot [uri]) -or
            [string]::IsNullOrWhiteSpace([string]$locations[0])) {
            throw 'Defender portal returned an invalid redirect.'
        }
        $next = $null
        if (-not [uri]::TryCreate($PortalUri, [string]$locations[0], [ref]$next)) {
            throw 'Defender portal returned an invalid redirect.'
        }
        $PortalUri = $next
        $method = 'Get'
    }
}

function Resolve-XdrAuthenticationResponse {
    param(
        $Response,
        [Parameter(Mandatory)]
        [Microsoft.PowerShell.Commands.WebRequestSession]$Session,
        [uri]$NativeCallback,
        [switch]$ValidateConfirmation,
        [switch]$RejectErrors
    )

    $currentResponse = $Response
    $authState = $null
    $formSubmitted = $false
    $redirectCount = 0

    while ($null -ne $currentResponse) {
        $status = [int]$currentResponse.StatusCode
        if ($status -ge 400) {
            $authState = Get-XdrAuthStateFromResponse -Response $currentResponse
            $diagnostic = Format-XdrAuthenticationDiagnostic -AuthState $authState
            throw "Entra returned HTTP $status. $diagnostic"
        }

        $location = if ($null -ne $currentResponse.StatusCode -and $status -ge 300 -and $status -lt 400) {
            Get-XdrResponseLocation -Response $currentResponse
        }
        if ($ValidateConfirmation) {
            if ($status -in @(301, 302, 303)) {
                if (@($currentResponse.Headers.Location).Count -ne 1 -or [string]::IsNullOrWhiteSpace($location)) {
                    throw 'Entra application confirmation returned an invalid redirect.'
                }
            } elseif ($status -lt 200 -or $status -ge 300) {
                throw 'Entra application confirmation returned an unsuccessful response.'
            } else {
                $location = $null
            }
        }
        if (-not $location) {
            $authState = Get-XdrAllowedAuthStateFromResponse -Response $currentResponse -RejectErrors:($ValidateConfirmation -or $RejectErrors)
            if ($authState -or $formSubmitted) { break }
            $formBody = Get-XdrSecurityPortalFormBody -Response $currentResponse
        } else {
            $formBody = $null
        }
        if ($formBody) {
            $portalUri = if ($currentResponse.BaseResponse.ResponseUri) {
                $currentResponse.BaseResponse.ResponseUri.GetLeftPart([UriPartial]::Path)
            } else {
                'https://security.microsoft.com/'
            }
            $currentResponse = Complete-XdrSecurityPortalFormPost -Body $formBody -Session $Session -PortalUri $portalUri
            $formSubmitted = $true
            continue
        }

        if (-not $location) {
            break
        }

        $baseUri = if ($currentResponse.BaseResponse -and $currentResponse.BaseResponse.ResponseUri) {
            $currentResponse.BaseResponse.ResponseUri
        } else {
            [uri]'https://login.microsoftonline.com/'
        }

        $nextUri = $null
        if (-not [uri]::TryCreate([uri]$baseUri, $location, [ref]$nextUri)) {
            throw 'Authentication returned an invalid redirect destination.'
        }
        if ($nextUri.Scheme -notin @('http', 'https')) {
            if ($ValidateConfirmation -or $NativeCallback) {
                $query = ConvertFrom-XdrAuthQueryString -Query $nextUri.Query
                $codes = @($query.GetValues('code'))
                if (-not $NativeCallback -or $nextUri.GetLeftPart([UriPartial]::Path) -cne $NativeCallback.AbsoluteUri -or
                    $nextUri.UserInfo -or $nextUri.Fragment -or $codes.Count -ne 1 -or
                    [string]::IsNullOrWhiteSpace($codes[0]) -or @($query.AllKeys | Where-Object { $_ -like 'error*' }).Count -gt 0) {
                    throw 'Entra application confirmation returned an invalid completion callback.'
                }
            }
            Write-Verbose 'Authentication redirect reached a native callback URI.'
            break
        }

        if ($nextUri.Scheme -cne 'https' -or $nextUri.Port -ne 443 -or $nextUri.UserInfo -or
            $nextUri.Host -notin @('login.microsoftonline.com', 'login.microsoft.com', 'login.windows.net', 'security.microsoft.com')) {
            throw 'Authentication returned an untrusted redirect destination.'
        }
        if ($redirectCount -ge 5) { throw 'Authentication exceeded the redirect limit.' }
        $currentResponse = Invoke-XdrRedirectCapturingWebRequest -Method Get -Uri $nextUri -Session $Session -AllowHttpErrorResponse
        $redirectCount++
    }

    return [pscustomobject]@{
        AuthState = $authState
        Response  = $currentResponse
    }
}

function Invoke-XdrEntraApplicationConfirmation {
    param(
        $AuthState,
        [uri]$AuthorizationUri,
        [guid]$ExpectedClientId,
        [Microsoft.PowerShell.Commands.WebRequestSession]$Session,
        [uri]$NativeCallback
    )

    $null = Assert-XdrPasskeyEntraUri $AuthorizationUri
    $clientFields = @{}
    foreach ($name in 'appId', 'clientId', 'client_id', 'applicationId', 'sClientId') {
        $property = $AuthState.PSObject.Properties[$name]
        if ($property) { $clientFields[$name] = $property.Value }
    }
    Assert-XdrPasskeyApplicationClient -Page $clientFields -AuthorizationUri $AuthorizationUri -ExpectedClientId $ExpectedClientId
    foreach ($name in 'canary', 'sFT', 'correlationId', 'sCtx') {
        if ($AuthState.$name -isnot [string] -or [string]::IsNullOrWhiteSpace($AuthState.$name)) {
            throw 'Entra application confirmation state is missing or malformed.'
        }
    }
    $body = @{
        ContinueAuth    = 'true'
        i19             = Get-Random -Minimum 1000 -Maximum 9999
        canary          = $AuthState.canary
        iscsrfspeedbump = 'false'
        flowToken       = $AuthState.sFT
        hpgrequestid    = $AuthState.correlationId
        ctx             = $AuthState.sCtx
    }
    try {
        $response = Invoke-XdrRedirectCapturingWebRequest -Uri 'https://login.microsoftonline.com/appverify' -Method Post -Body $body -Session $Session
    } catch {
        $Error.Remove($_)
        throw 'Entra application confirmation request failed.'
    }
    if ([int]$response.StatusCode -in @(307, 308)) {
        throw 'Entra application confirmation refused a POST-preserving redirect.'
    }
    Resolve-XdrAuthenticationResponse -Response $response -Session $Session -NativeCallback $NativeCallback -ValidateConfirmation
}

function Get-XdrSupportedMfaOption {
    param($AuthState)

    $descriptions = @{
        PhoneAppOTP          = 'Authenticator app code'
        PhoneAppNotification = 'Authenticator app approval'
        OneWaySMS            = 'Text message code'
    }

    $supportedMethods = [ordered]@{}
    foreach ($proof in @($AuthState.arrUserProofs)) {
        if (-not $proof.authMethodId -or -not $descriptions.ContainsKey($proof.authMethodId)) {
            continue
        }

        if ($supportedMethods.Contains($proof.authMethodId)) {
            continue
        }

        $supportedMethods[$proof.authMethodId] = [pscustomobject]@{
            AuthMethodId = $proof.authMethodId
            Description  = $descriptions[$proof.authMethodId]
            IsDefault    = [bool]$proof.isDefault
        }
    }

    return @(
        $supportedMethods.Values | Sort-Object -Property @(
            @{ Expression = { if ($_.IsDefault) { 0 } else { 1 } } },
            @{ Expression = { $_.AuthMethodId } }
        )
    )
}

function Select-XdrMfaMethod {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
    param(
        [Parameter(Mandatory)]
        [object[]]$SupportedMethods,
        [string]$PreferredMethod,
        [string]$TotpSecret
    )

    $supportedMethodIds = @($SupportedMethods | ForEach-Object AuthMethodId)

    if ($PreferredMethod) {
        if ($supportedMethodIds -contains $PreferredMethod) {
            return $PreferredMethod
        }

        throw "Requested MFA method '$PreferredMethod' is not offered for this sign-in. Supported methods: $($supportedMethodIds -join ', ')."
    }

    if ($TotpSecret -and $supportedMethodIds -contains 'PhoneAppOTP') {
        return 'PhoneAppOTP'
    }

    if ($SupportedMethods.Count -eq 1) {
        return $SupportedMethods[0].AuthMethodId
    }

    Write-Host 'Available MFA methods:'
    for ($i = 0; $i -lt $SupportedMethods.Count; $i++) {
        $method = $SupportedMethods[$i]
        $defaultSuffix = if ($method.IsDefault) { ' [default]' } else { '' }
        Write-Host "  [$($i + 1)] $($method.Description) ($($method.AuthMethodId))$defaultSuffix"
    }

    while ($true) {
        $selection = Read-Host "Select MFA method [1-$($SupportedMethods.Count)]"
        $index = 0
        if ([int]::TryParse($selection, [ref]$index) -and $index -ge 1 -and $index -le $SupportedMethods.Count) {
            return $SupportedMethods[$index - 1].AuthMethodId
        }

        Write-Host 'Invalid selection. Try again.'
    }
}

#endregion

function Invoke-XdrCredentialAuthentication {
    <#
    .SYNOPSIS
        Performs username/password + optional TOTP authentication against Entra ID and returns the ESTSAUTH cookie value.

    .DESCRIPTION
        Implements the full Entra ID web login flow programmatically: submits credentials to the
        /authorize endpoint, handles MFA challenges via the SAS (Server Authentication State) endpoints,
        and processes interrupt pages (KMSI, CMSI, ConvergedSignIn).

        This is an internal function used by Connect-XdrByCredential.

        Supported MFA methods:
          - PhoneAppOTP: Authenticator app TOTP code (computed automatically from -TotpSecret)
          - PhoneAppNotification: Push notification (polls for user approval, displays number match)
          - OneWaySMS: SMS code (prompts user to enter code from phone)

    .PARAMETER Username
        The user principal name (e.g., admin@contoso.com).

    .PARAMETER Password
        The password as a SecureString. The plain-text value is materialized only
        immediately before it is submitted to the Entra ID sign-in form.

    .PARAMETER TotpSecret
        Base32-encoded TOTP secret for automatic MFA code generation.
        This is the secret from the QR code when setting up Microsoft Authenticator
        (otpauth://totp/...?secret=JBSWY3DPEHPK3PXP).
        If not provided and MFA is required, the function will attempt push notification
        or prompt for a code.

    .PARAMETER MfaMethod
        Preferred MFA method. Valid values: PhoneAppOTP, PhoneAppNotification, OneWaySMS.
        If not specified, PhoneAppOTP is auto-selected only when -TotpSecret is provided and
        that method is actually offered. Otherwise, the function chooses the only supported inline
        method or prompts you when multiple supported inline methods are available.

    .PARAMETER UserAgent
        User-Agent string for HTTP requests.

    .EXAMPLE
        $password = ConvertTo-SecureString "MyPassword" -AsPlainText -Force
        Invoke-XdrCredentialAuthentication -Username "admin@contoso.com" -Password $password -TotpSecret "JBSWY3DPEHPK3PXP"

        Authenticates with a SecureString password and returns the ESTSAUTH cookie value.

    .OUTPUTS
        String - the ESTSAUTH cookie value suitable for passing to Connect-XdrByEstsCookie.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Username,

        [Parameter(Mandatory)]
        [SecureString]$Password,

        [string]$TotpSecret,

        [ValidateSet('PhoneAppOTP', 'PhoneAppNotification', 'OneWaySMS')]
        [string]$MfaMethod,

        [string]$UserAgent = (Get-XdrDefaultUserAgent)
    )

    #region Establish session and initiate authentication flow
    $authUrl = "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize" +
    "?response_type=code" +
    "&redirect_uri=msauth.com.msauth.unsignedapp://auth" +
    "&scope=https://graph.microsoft.com/.default" +
    "&client_id=04b07795-8ddb-461a-bbee-02f9e1bf7b46" +
    "&sso_reload=true" +
    "&login_hint=$([uri]::EscapeDataString($Username))"

    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $session.UserAgent = $UserAgent

    Write-Verbose "Initiating authentication flow for $Username..."
    $initialResponse = Invoke-XdrRedirectCapturingWebRequest -Uri $authUrl -Method Get -Session $session -AllowHttpErrorResponse

    $sessionInfo = Get-XdrAuthStateFromResponse -Response $initialResponse
    if (-not $sessionInfo) {
        throw "Unexpected response from Entra ID authentication endpoint."
    }

    if (-not $sessionInfo.urlPost) {
        if ($sessionInfo.sErrorCode) {
            throw "Authentication failed. $(Format-XdrAuthenticationDiagnostic -AuthState $sessionInfo)"
        }
        throw "Unexpected response: no urlPost in login page configuration."
    }
    Write-Verbose "Login page loaded (pgid: $($sessionInfo.pgid))"
    #endregion

    #region Submit credentials (type=11 = password)
    Write-Host "Submitting credentials for $Username..."
    $passwordHandle = [IntPtr]::Zero
    $plainPassword = $null

    try {
        $passwordHandle = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
        $plainPassword = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordHandle)

        $credBody = @{
            login        = $Username
            loginfmt     = $Username
            passwd       = $plainPassword
            type         = 11
            ps           = 2
            LoginOptions = 3
            flowToken    = $sessionInfo.sFT
            ctx          = $sessionInfo.sCtx
            canary       = $sessionInfo.canary
            hpgrequestid = $sessionInfo.correlationId
        }

        $credResponse = Invoke-XdrRedirectCapturingWebRequest -Method Post `
            -Uri $sessionInfo.urlPost `
            -Body $credBody `
            -Session $session -AllowHttpErrorResponse
    } finally {
        $plainPassword = $null
        if ($passwordHandle -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordHandle)
        }
    }

    $nativeCallback = [uri]'msauth.com.msauth.unsignedapp://auth'
    $credOutcome = Resolve-XdrAuthenticationResponse -Response $credResponse -Session $session -NativeCallback $nativeCallback
    $authState = $credOutcome.AuthState

    # Check for credential errors
    if ($authState.sErrorCode) {
        $errorMessages = @{
            '50126' = "Invalid username or password."
            '50053' = "Account is locked. Too many failed sign-in attempts."
            '50057' = "Account is disabled."
            '50055' = "Password has expired."
            '50056' = "Invalid or null password."
            '53003' = "Blocked by Conditional Access policy."
            '50034' = "User account not found."
        }
        $msg = $errorMessages[$authState.sErrorCode]
        if (-not $msg) { $msg = Format-XdrAuthenticationDiagnostic -AuthState $authState }
        throw "Authentication failed. $msg"
    }

    Write-Verbose "Credential submission succeeded (pgid: $($authState.pgid))"
    #endregion

    #region Handle MFA challenge (ConvergedTFA)
    if ($authState.pgid -eq 'ConvergedTFA') {
        Write-Host "MFA required."
        $sasHeaders = Get-XdrEstsApiHeaderSet -AuthState $authState

        # Determine MFA method
        $supportedMethods = Get-XdrSupportedMfaOption -AuthState $authState
        if (-not $supportedMethods) {
            $offeredMethods = @($authState.arrUserProofs | ForEach-Object authMethodId | Sort-Object -Unique)
            $offeredMethodsText = if ($offeredMethods) { $offeredMethods -join ', ' } else { 'none returned by service' }
            throw "No supported inline MFA methods were offered for this sign-in. Offered methods: $offeredMethodsText. Use Connect-XdrBySoftwarePasskey for passkey-based methods."
        }

        $selectedMethod = Select-XdrMfaMethod -SupportedMethods $supportedMethods -PreferredMethod $MfaMethod -TotpSecret $TotpSecret

        Write-Host "Using MFA method: $selectedMethod"
        Write-Verbose "Available methods: $(($supportedMethods | ForEach-Object { $_.AuthMethodId }) -join ', ')"

        $beginAuth = Invoke-XdrSasBeginAuth -SelectedMethod $selectedMethod -AuthState $authState -Session $session -Headers $sasHeaders -BeginAuthUri 'https://login.microsoftonline.com/common/SAS/BeginAuth' -FailureLabel 'MFA'

        # Get the verification code based on method
        $verificationCode = $null
        $processAuthPollStart = $null
        $processAuthPollEnd = $null

        switch ($selectedMethod) {
            'PhoneAppOTP' {
                if ($TotpSecret) {
                    $verificationCode = Get-XdrTotpCode -Secret $TotpSecret
                } else {
                    Write-Host "Enter the code from your authenticator app:"
                    $verificationCode = Read-Host "Code"
                }
            }
            'OneWaySMS' {
                Write-Host "An SMS has been sent to your phone."
                Write-Host "Enter the verification code:"
                $verificationCode = Read-Host "Code"
            }
            'PhoneAppNotification' {
                # Push notification - poll for approval
                $entropy = $beginAuth.Entropy
                if ($entropy -and $entropy -gt 0) {
                    Write-Host "Approve the sign-in request in your Authenticator app."
                    Write-Host "Number to match: $entropy" -ForegroundColor Yellow
                } else {
                    Write-Host "Approve the sign-in request in your Authenticator app."
                }

                $pollOutcome = Invoke-XdrSasPushNotificationPolling -SelectedMethod $selectedMethod -BeginAuth $beginAuth -AuthState $authState -Session $session -Headers $sasHeaders -EndAuthUri 'https://login.microsoftonline.com/common/SAS/EndAuth' -Deadline (Get-Date).AddSeconds(180) -FailureLabel 'Push notification' -TimeoutMessage 'Push notification timed out after {0} seconds.'
                $beginAuth = $pollOutcome.BeginAuth
                $processAuthPollStart = $pollOutcome.ProcessAuthPollStart
                $processAuthPollEnd = $pollOutcome.ProcessAuthPollEnd

                Write-Host "Push notification approved."
            }
        }

        # EndAuth - submit verification code (for OTP and SMS methods)
        if ($selectedMethod -ne 'PhoneAppNotification') {
            if (-not $verificationCode) {
                throw "No verification code provided for MFA method $selectedMethod."
            }

            $endBody = @{
                AuthMethodId       = $selectedMethod
                Method             = "EndAuth"
                SessionId          = $beginAuth.SessionId
                FlowToken          = $beginAuth.FlowToken
                Ctx                = $beginAuth.Ctx
                AdditionalAuthData = $verificationCode
                PollCount          = 1
            } | ConvertTo-Json

            Write-Verbose "Calling SAS/EndAuth with verification code..."
            $endAuth = Invoke-RestMethod -Method Post `
                -Uri "https://login.microsoftonline.com/common/SAS/EndAuth" `
                -Body $endBody -ContentType "application/json" `
                -Headers $sasHeaders `
                -WebSession $session -Verbose:$false

            if (-not (Test-XdrMfaAuthSucceeded -Response $endAuth)) {
                $result = if ($endAuth.ResultValue -in @('OathCodeIncorrect', 'AuthenticationFailed', 'UserAuthFailed')) { $endAuth.ResultValue }
                throw "MFA verification failed. $result Check the configured MFA method and the system clock."
            }

            Write-Host "MFA verification succeeded."
            $beginAuth = $endAuth  # Carry forward FlowToken for ProcessAuth
        }

        $processOutcome = Invoke-XdrSasProcessAuth -SelectedMethod $selectedMethod -Username $Username -BeginAuth $beginAuth -AuthState $authState -Session $session -Headers $sasHeaders -ProcessAuthUri 'https://login.microsoftonline.com/common/SAS/ProcessAuth' -MfaLastPollStart $processAuthPollStart -MfaLastPollEnd $processAuthPollEnd -NativeCallback $nativeCallback
        $processOutcome = $processOutcome.Outcome
        $authState = $processOutcome.AuthState

        if ($authState) {
            Write-Verbose "ProcessAuth response. $(Format-XdrAuthenticationDiagnostic -AuthState $authState)"
        } else {
            Write-Verbose 'ProcessAuth completed with a non-JSON terminal response.'
        }
    }

    #endregion

    #region Handle sign-in interruptions
    $interruptState = $authState

    $interruptHandlers = @{
        "KmsiInterrupt"   = @{
            Uri    = "https://login.microsoftonline.com/kmsi"
            Method = "Post"
            Body   = { @{
                    LoginOptions = 1
                    type         = 28
                    ctx          = $interruptState.sCtx
                    hpgrequestid = $interruptState.correlationId
                    flowToken    = $interruptState.sFT
                    canary       = $interruptState.canary
                    i19          = 4130
                } }
        }
        "ConvergedSignIn" = @{
            Uri    = { $sessionId = if ($null -ne $interruptState.arrSessions -and $null -ne $interruptState.arrSessions[0].id) { $interruptState.arrSessions[0].id } else { $interruptState.sessionId }; "$($interruptState.urlLogin)&sessionid=$sessionId" }
            Method = "Get"
        }
    }

    $loopCount = 0
    $lastPageId = $null
    $authFailed = $false
    $applicationConfirmed = $false

    while ($interruptState -and ($interruptState.pgid -in @('CmsiInterrupt', 'ConvergedProofUpRedirect') -or $interruptState.pgid -in $interruptHandlers.Keys)) {
        $currentPageId = $interruptState.pgid
        if ($currentPageId -eq 'CmsiInterrupt' -and $applicationConfirmed) {
            throw 'Entra repeated the application confirmation prompt.'
        }
        if ($currentPageId -eq $lastPageId -or ++$loopCount -gt 10) {
            $authFailed = $true
            Write-Verbose "Stuck in interrupt loop (lastPageId: $lastPageId, currentPageId: $currentPageId, loopCount: $loopCount)"
            break
        }
        $lastPageId = $currentPageId
        Write-Verbose "Handling interrupt: $currentPageId"
        if ($currentPageId -eq 'CmsiInterrupt') {
            $applicationConfirmed = $true
            $interruptOutcome = Invoke-XdrEntraApplicationConfirmation -AuthState $interruptState -AuthorizationUri $authUrl `
                -ExpectedClientId '04b07795-8ddb-461a-bbee-02f9e1bf7b46' -Session $session `
                -NativeCallback 'msauth.com.msauth.unsignedapp://auth'
        } elseif ($currentPageId -eq 'ConvergedProofUpRedirect') {
            Write-Verbose "MFA registration prompt detected, attempting to skip..."
            if ($interruptState.iRemainingDaysToSkipMfaRegistration -and $interruptState.iRemainingDaysToSkipMfaRegistration -gt 0) {
                $skipBody = @{
                    type      = 22
                    FlowToken = $interruptState.sFT
                    request   = $interruptState.sProofUpAuthState
                    ctx       = $interruptState.sProofUpAuthState
                } | ConvertTo-Json
                $skipResponse = Invoke-XdrRedirectCapturingWebRequest `
                    -Method Post `
                    -Uri "https://login.microsoftonline.com/common/SAS/ProcessAuth" `
                    -Body $skipBody `
                    -ContentType "application/json" `
                    -Headers (Get-XdrEstsApiHeaderSet -AuthState $interruptState) `
                    -Session $session -AllowHttpErrorResponse

                $skipResponseState = Get-XdrAuthStateFromResponse -Response $skipResponse

                if (Test-XdrProcessAuthRetryableError -ParsedState $skipResponseState) {
                    $formSkipBody = @{
                        type         = 22
                        request      = $interruptState.sProofUpAuthState
                        flowToken    = $interruptState.sFT
                        ctx          = $interruptState.sProofUpAuthState
                        canary       = $interruptState.canary
                        hpgrequestid = $interruptState.correlationId
                    }

                    Write-Verbose 'Proof-up skip ProcessAuth returned a retryable request parsing error. Retrying with login-form style field names.'
                    $skipResponse = Invoke-XdrRedirectCapturingWebRequest `
                        -Method Post `
                        -Uri "https://login.microsoftonline.com/common/SAS/ProcessAuth" `
                        -Body $formSkipBody `
                        -Session $session -AllowHttpErrorResponse
                }

                $interruptOutcome = Resolve-XdrAuthenticationResponse -Response $skipResponse -Session $session -NativeCallback $nativeCallback -RejectErrors
            } else {
                throw "MFA registration is required for this account and cannot be skipped."
            }
        } else {
            $handler = $interruptHandlers[$currentPageId]
            $reqParams = @{
                Uri                    = if ($handler.Uri -is [scriptblock]) { & $handler.Uri } else { $handler.Uri }
                Method                 = $handler.Method
                Session                = $session
                AllowHttpErrorResponse = $true
            }
            if ($handler.Body) { $reqParams.Body = & $handler.Body }
            $respFinalize = Invoke-XdrRedirectCapturingWebRequest @reqParams
            $interruptOutcome = Resolve-XdrAuthenticationResponse -Response $respFinalize -Session $session -NativeCallback $nativeCallback -RejectErrors
        }
        Start-Sleep -Milliseconds 300

        $interruptState = $interruptOutcome.AuthState
        if (-not $interruptState -or -not $interruptState.pgid) {
            break
        }
    }

    Assert-XdrAuthenticationStateHasNoError -AuthState $interruptState
    if ($authFailed -or $interruptState.pgid) {
        $diagnostic = Format-XdrAuthenticationDiagnostic -AuthState $interruptState
        throw "Entra sign-in did not complete. $diagnostic Review the MFA or sign-in requirements and complete any required action in the browser."
    }
    #endregion

    #region Verify and return ESTSAUTH cookie
    $allCookies = $session.Cookies.GetCookies("https://login.microsoftonline.com")
    Write-Verbose "Cookies present: $($allCookies.Name -join ', ')"

    $estsCookies = $allCookies | Where-Object Name -Like "ESTS*"
    if (-not $estsCookies) {
        throw "Authentication flow completed but no ESTS authentication cookie was obtained. Verify username, password, and MFA configuration."
    }

    # Pick the longest cookie (ESTSAUTHPERSISTENT is preferred when available)
    $bestCookie = @(
        $allCookies | Where-Object Name -EQ "ESTSAUTH"
        $allCookies | Where-Object Name -EQ "ESTSAUTHPERSISTENT"
        $allCookies | Where-Object Name -EQ "ESTSAUTHLIGHT"
    ) | Where-Object { $_ } | Sort-Object { $_.Value.Length } -Descending | Select-Object -First 1

    Write-Verbose "Obtained $($bestCookie.Name) cookie (length: $($bestCookie.Value.Length))"
    return $bestCookie.Value
    #endregion
}
