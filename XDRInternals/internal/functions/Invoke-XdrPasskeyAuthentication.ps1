#region Private Helper Functions

function ConvertTo-XdrBase64Url {
    param([byte[]]$Bytes)
    return [Convert]::ToBase64String($Bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=')
}

function ConvertFrom-XdrBase64Url {
    param([string]$Base64Url)
    $base64 = $Base64Url.Replace('-', '+').Replace('_', '/')
    $padding = (4 - ($base64.Length % 4)) % 4
    $base64 += '=' * $padding
    return [Convert]::FromBase64String($base64)
}

function ConvertFrom-XdrUuidToBase64Url {
    param([string]$Uuid)
    if ($Uuid -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') {
        return $Uuid
    }
    Write-Verbose "Converting UUID format credential ID to base64url"
    $hexString = $Uuid.Replace('-', '')
    $rawBytes = [byte[]]::new($hexString.Length / 2)
    for ($i = 0; $i -lt $hexString.Length; $i += 2) {
        $rawBytes[$i / 2] = [Convert]::ToByte($hexString.Substring($i, 2), 16)
    }
    $base64 = [Convert]::ToBase64String($rawBytes)
    return $base64.Replace('+', '-').Replace('/', '_').TrimEnd('=')
}

function ConvertFrom-XdrIeeeToDer {
    param([byte[]]$IeeeSignature)
    if ($IeeeSignature.Length -ne 64) {
        throw "Invalid IEEE P1363 signature length: $($IeeeSignature.Length). Expected 64 bytes for ES256."
    }
    $r = $IeeeSignature[0..31]
    $s = $IeeeSignature[32..63]
    while ($r.Length -gt 1 -and $r[0] -eq 0) { $r = $r[1..($r.Length - 1)] }
    while ($s.Length -gt 1 -and $s[0] -eq 0) { $s = $s[1..($s.Length - 1)] }
    if ($r[0] -ge 0x80) { $r = @(0) + $r }
    if ($s[0] -ge 0x80) { $s = @(0) + $s }
    $der = @(0x30, ($r.Length + $s.Length + 4), 0x02, $r.Length) + $r + @(0x02, $s.Length) + $s
    return [byte[]]$der
}

function ConvertTo-XdrPEMPrivateKey {
    param([string]$PrivateKey)
    if ($PrivateKey.Trim() -match "^-----BEGIN PRIVATE KEY-----") {
        return $PrivateKey
    }
    $cleanKey = $PrivateKey.Trim() -replace "`r|`n|\s", ""
    $cleanKey = $cleanKey -replace "-", "+" -replace "_", "/"
    $wrappedKey = ""
    for ($i = 0; $i -lt $cleanKey.Length; $i += 64) {
        if ($i + 64 -lt $cleanKey.Length) {
            $wrappedKey += $cleanKey.Substring($i, 64) + "`n"
        } else {
            $wrappedKey += $cleanKey.Substring($i)
        }
    }
    return "-----BEGIN PRIVATE KEY-----`n$wrappedKey`n-----END PRIVATE KEY-----"
}

function Lock-XdrPasskeyCounter {
    <#
    .SYNOPSIS
        Reserves a signature counter for a tracked local software passkey.

    .DESCRIPTION
        Reads the browser counter beside the credential and reserves the next
        value under an exclusive file lock. The caller releases the lock after
        submitting the assertion. Missing or zero browser counters leave the
        credential counter alone.

    .PARAMETER KeyFilePath
        Path to the local software passkey descriptor.

    .PARAMETER SignCount
        Signature counter supplied by the descriptor.

    .EXAMPLE
        $reservation = Lock-XdrPasskeyCounter -KeyFilePath $keyFile -SignCount $signCount
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$KeyFilePath,
        [Parameter(Mandatory)][int]$SignCount
    )

    $keyFile = Get-Item -LiteralPath $KeyFilePath -Force -ErrorAction Stop
    if ($keyFile -isnot [IO.FileInfo]) { return }
    $counterPath = $keyFile.FullName + '.browser-counter'
    $counter = Get-Item -LiteralPath $counterPath -Force -ErrorAction Ignore
    if ($null -eq $counter) { return }
    if ($counter -isnot [IO.FileInfo] -or ($counter.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The local passkey counter must be a regular file.'
    }

    $count = 0
    $counterText = [IO.File]::ReadAllText($counterPath).Trim()
    if ($counterText -cnotmatch '\A[0-9]+\z' -or -not [int]::TryParse($counterText, [Globalization.NumberStyles]::None,
        [Globalization.CultureInfo]::InvariantCulture, [ref]$count)) {
        throw 'The local passkey counter is malformed or out of range.'
    }
    if ($count -eq 0) { return }

    if (-not $IsWindows -and ([IO.File]::GetUnixFileMode($keyFile.DirectoryName) -band
            [IO.UnixFileMode]'GroupWrite, OtherWrite')) {
        throw 'The local passkey counter directory cannot be writable by other users.'
    }

    $lockPath = $counterPath + '.lock'
    if (($lockEntry = Get-Item -LiteralPath $lockPath -Force -ErrorAction Ignore) -and
        ($lockEntry -isnot [IO.FileInfo] -or ($lockEntry.Attributes -band [IO.FileAttributes]::ReparsePoint))) {
        throw 'The local passkey counter lock must be a regular file.'
    }

    $privateMode = [IO.UnixFileMode]'UserRead, UserWrite'
    $options = [IO.FileStreamOptions]::new()
    $options.Mode = [IO.FileMode]::OpenOrCreate
    $options.Access = [IO.FileAccess]::Write
    $options.Share = [IO.FileShare]::None
    if (-not $IsWindows) { $options.UnixCreateMode = $privateMode }

    $lock = $null
    $temporary = $null
    try {
        $lock = [IO.File]::Open($lockPath, $options)
        $counter = Get-Item -LiteralPath $counterPath -Force -ErrorAction Stop
        if ($counter -isnot [IO.FileInfo] -or ($counter.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'The local passkey counter must be a regular file.'
        }

        $observed = 0
        $counterText = [IO.File]::ReadAllText($counterPath).Trim()
        if ($counterText -cnotmatch '\A[0-9]+\z' -or -not [int]::TryParse($counterText,
            [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$observed)) {
            throw 'The local passkey counter is malformed or out of range.'
        }
        $previous = [Math]::Max($SignCount, [Math]::Max($count, $observed))
        if ($previous -eq [int]::MaxValue) { throw 'The local passkey counter is exhausted.' }
        $next = $previous + 1

        $options.Mode = [IO.FileMode]::CreateNew
        $temporary = $counterPath + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
        $stream = [IO.File]::Open($temporary, $options)
        try {
            $bytes = [Text.Encoding]::ASCII.GetBytes($next.ToString([Globalization.CultureInfo]::InvariantCulture) + "`n")
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally {
            $stream.Dispose()
        }
        [IO.File]::Move($temporary, $counterPath, $true)

        $reservation = [pscustomobject]@{ Count = $next; Lock = $lock }
        $lock = $null
        return $reservation
    } finally {
        if ($lock) { $lock.Dispose() }
        if ($temporary -and [IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    }
}

function New-XdrPasskeyAuthenticatorData {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Private helper for passkey data construction, not a state-changing cmdlet')]
    param(
        [Parameter(Mandatory)][string]$RpId,
        [int]$SignCount = 0,
        [byte]$Flags = 0x05
    )
    $rpIdBytes = [System.Text.Encoding]::UTF8.GetBytes($RpId)
    $rpIdHash = [System.Security.Cryptography.SHA256]::HashData($rpIdBytes)
    $cntBytes = [BitConverter]::GetBytes([int]$SignCount)
    if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($cntBytes) }
    $authData = [byte[]]::new(37)
    [Array]::Copy($rpIdHash, 0, $authData, 0, 32)
    $authData[32] = $Flags
    [Array]::Copy($cntBytes, 0, $authData, 33, 4)
    return $authData
}

function New-XdrPasskeySignature {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Private helper for passkey signature generation, not a state-changing cmdlet')]
    param(
        [Parameter(Mandatory)][string]$Challenge,
        [Parameter(Mandatory)][string]$Origin,
        [Parameter(Mandatory)][byte[]]$AuthDataBytes,
        [string]$PrivateKeyPem,
        $KeyVaultInfo,
        [string]$KeyVaultToken,
        [string]$KeyVaultApiVersion = '7.4'
    )
    $clientData = [ordered]@{
        challenge   = $Challenge
        crossOrigin = $false
        origin      = $Origin
        type        = "webauthn.get"
    }
    $clientJson = $clientData | ConvertTo-Json -Compress -Depth 10
    $clientBytes = [System.Text.Encoding]::UTF8.GetBytes($clientJson)
    $clientHash = [System.Security.Cryptography.SHA256]::HashData($clientBytes)
    $dataToSign = $AuthDataBytes + $clientHash
    $dataHash = [System.Security.Cryptography.SHA256]::HashData($dataToSign)
    Write-Verbose "Data to sign: $($dataToSign.Length) bytes, pre-hashed to $($dataHash.Length) bytes"

    if ($KeyVaultInfo -and $KeyVaultToken) {
        Write-Verbose "Signing with Azure Key Vault ($($KeyVaultInfo.vaultName)/$($KeyVaultInfo.keyName), api-version=$KeyVaultApiVersion)"
        $dataBase64Url = ConvertTo-XdrBase64Url -Bytes $dataHash
        $signUri = "https://$($KeyVaultInfo.vaultName).vault.azure.net/keys/$($KeyVaultInfo.keyName)/sign?api-version=$KeyVaultApiVersion"
        $kvHeaders = @{ "Authorization" = "Bearer $KeyVaultToken"; "Content-Type" = "application/json" }
        $body = @{ alg = "ES256"; value = $dataBase64Url } | ConvertTo-Json

        $maxRetries = 3
        $retryDelay = 1000
        $sigBytes = $null
        for ($attempt = 1; $attempt -le $maxRetries; $attempt++) {
            try {
                Write-Verbose "Key Vault sign attempt $attempt of $maxRetries..."
                $result = Invoke-RestMethod -Uri $signUri -Method POST -Headers $kvHeaders -Body $body -ErrorAction Stop
                if (-not $result.value) { throw "Key Vault returned empty signature" }
                $ieeeSignature = ConvertFrom-XdrBase64Url -Base64Url $result.value
                if ($ieeeSignature.Length -ne 64) {
                    Write-Warning "Unexpected IEEE signature length: $($ieeeSignature.Length) bytes (expected 64)"
                }
                $sigBytes = ConvertFrom-XdrIeeeToDer -IeeeSignature $ieeeSignature
                Write-Verbose "Key Vault signing succeeded (DER: $($sigBytes.Length) bytes)"
                break
            } catch {
                Write-Warning "Key Vault sign attempt $attempt failed: $($_.Exception.Message)"
                if ($attempt -lt $maxRetries) {
                    Start-Sleep -Milliseconds $retryDelay
                    $retryDelay *= 2
                } else {
                    throw "Key Vault signing failed after $maxRetries attempts: $($_.Exception.Message)"
                }
            }
        }
        if (-not $sigBytes) { throw "Key Vault signing failed: no signature generated" }
    } else {
        Write-Verbose "Signing with local private key"
        $ecdsa = [System.Security.Cryptography.ECDsa]::Create()
        try {
            $ecdsa.ImportFromPem($PrivateKeyPem)
            $sigBytes = $ecdsa.SignHash($dataHash, [System.Security.Cryptography.DSASignatureFormat]::Rfc3279DerSequence)
        } finally {
            $ecdsa.Dispose()
        }
        Write-Verbose "Local signing succeeded (DER: $($sigBytes.Length) bytes)"
    }

    return @{ Signature = $sigBytes; ClientData = $clientBytes }
}

function Get-XdrKeyVaultAccessToken {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
    param(
        [string]$KeyVaultTenantId,
        [string]$KeyVaultClientId
    )

    Get-XdrAzureAccessToken -Resource "https://vault.azure.net" `
        -TenantId $KeyVaultTenantId `
        -ManagedIdentityClientId $KeyVaultClientId `
        -ResourceDisplayName 'Azure Key Vault'
}

#endregion

# JSON credential file format:
#
# Local passkey (private key embedded in file):
# {
#   "credentialId":  "<base64url or UUID>",       Required: FIDO2 credential ID
#   "privateKey":    "-----BEGIN PRIVATE KEY...",  Required: EC private key in PEM format
#   "userHandle":    "<base64url>",                Required: FIDO2 user handle
#   "username":      "user@domain.com",            Required: user principal name
#   "relyingParty":  "login.microsoft.com",        Optional: defaults to login.microsoft.com
#   "url":           "https://login.microsoft.com" Optional: authentication server URL
# }
#
# Azure Key Vault passkey (private key secured in HSM):
# {
#   "credentialId":  "<base64url or UUID>",        Required: FIDO2 credential ID
#   "keyVault": {                                  Required: replaces privateKey
#     "vaultName": "kv-name",                      Required: Azure Key Vault name
#     "keyName":   "key-name",                     Required: key name within the vault
#     "keyId":     "https://..."                   Optional: full key ID URL (informational)
#   },
#   "userHandle":    "<base64url>",                Required: FIDO2 user handle
#   "username":      "user@domain.com",            Required: user principal name
#   "relyingParty":  "login.microsoft.com",        Optional: defaults to login.microsoft.com
#   "url":           "https://login.microsoft.com" Optional: authentication server URL
# }
#
# Legacy field aliases accepted:  userName -> username,  rpId -> relyingParty,
#   methodId -> credentialId,  keyValue -> privateKey,  counter -> signCount

function Assert-XdrPasskeyEntraUri {
    param($Uri)

    $parsed = $null
    if (-not [uri]::TryCreate([string]$Uri, [UriKind]::Absolute, [ref]$parsed) -or
        $parsed.Scheme -cne 'https' -or $parsed.Port -ne 443 -or $parsed.UserInfo -or
        $parsed.Host -notin @('login.microsoftonline.com', 'login.microsoft.com', 'login.windows.net')) {
        throw 'Untrusted Entra passkey request URL.'
    }
    return $parsed
}

function Invoke-XdrPasskeyLoginRequest {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)]$Session,
        [ValidateSet('Get', 'Post')][string]$Method = 'Get',
        [System.Collections.IDictionary]$Body,
        [switch]$AllowNoSession,
        [uri]$NativeCallback
    )

    $current = Assert-XdrPasskeyEntraUri $Uri
    for ($redirects = 0; $redirects -le 10; $redirects++) {
        $request = @{
            Uri = $current.AbsoluteUri
            Method = $Method
            WebSession = $Session
            MaximumRedirection = 0
            SkipHttpErrorCheck = $true
            UseBasicParsing = $true
            Verbose = $false
            Debug = $false
        }
        if ($null -ne $Body) { $request.Body = $Body }
        $transportErrors = @()
        try {
            # PowerShell emits a nonterminating error alongside the response when redirects are disabled.
            $responses = @(Invoke-WebRequest @request -ErrorAction SilentlyContinue -ErrorVariable transportErrors)
            if ($responses.Count -ne 1 -or $null -eq $responses[0]) { throw 'Missing or ambiguous response.' }
            $response = $responses[0]
            $status = $response.StatusCode
            if (($status -isnot [int] -and $status -isnot [System.Net.HttpStatusCode]) -or
                [int]$status -lt 200 -or [int]$status -ge 400) {
                throw 'Unsuccessful response.'
            }
            foreach ($record in $transportErrors) {
                if ($record.FullyQualifiedErrorId -cne 'MaximumRedirectExceeded,Microsoft.PowerShell.Commands.InvokeWebRequestCommand' -or
                    $status -notin @(301, 302, 303, 307, 308)) { throw 'Unexpected transport error.' }
            }
        } catch {
            $Error.Remove($_)
            throw 'Entra passkey request failed; details suppressed.'
        } finally {
            foreach ($record in $transportErrors) { $Error.Remove($record) }
        }

        if ([int]$status -lt 300) {
            return @{State = (Read-XdrPasskeyAssertionResponse -Response $response -AllowNoSession:$AllowNoSession); Completed = $false}
        }
        if ($status -notin @(301, 302, 303, 307, 308)) { throw 'Unexpected Entra passkey redirect status.' }
        if ($status -in @(307, 308) -and $Method -eq 'Post') { throw 'Entra passkey request refused a POST-preserving redirect.' }
        if ($redirects -eq 10) { throw 'Entra passkey request exceeded the redirect limit.' }

        $locations = @($response.Headers.Location)
        if ($locations.Count -ne 1 -or ($locations[0] -isnot [string] -and $locations[0] -isnot [uri]) -or
            [string]::IsNullOrWhiteSpace([string]$locations[0])) {
            throw 'Invalid Entra passkey redirect.'
        }
        try {
            $next = [uri]::new($current, [string]$locations[0])
        } catch {
            $Error.Remove($_)
            throw 'Invalid Entra passkey redirect.'
        }

        # A successful native callback is terminal. It is never sent as a web request.
        if ($NativeCallback -and $current.Host -eq 'login.microsoftonline.com' -and
            $next.GetLeftPart([UriPartial]::Path) -ceq $NativeCallback.AbsoluteUri) {
            $query = [System.Web.HttpUtility]::ParseQueryString($next.Query)
            $codes = @($query.GetValues('code'))
            if ($next.UserInfo -or $next.Fragment -or $codes.Count -ne 1 -or [string]::IsNullOrWhiteSpace($codes[0]) -or
                @($query.AllKeys | Where-Object { $_ -like 'error*' }).Count -gt 0) {
                throw 'Invalid Entra passkey completion callback.'
            }
            return @{State = @{}; Completed = $true}
        }

        $current = Assert-XdrPasskeyEntraUri $next.AbsoluteUri
        $Method = 'Get'
        $Body = $null
    }
}

function Assert-XdrPasskeyApplicationClient {
    param([System.Collections.IDictionary]$Page, [uri]$AuthorizationUri, [guid]$ExpectedClientId)

    $query = [System.Web.HttpUtility]::ParseQueryString($AuthorizationUri.Query)
    $clients = @($query.GetValues('client_id'))
    $client = [guid]::Empty
    if ($clients.Count -ne 1 -or -not [guid]::TryParse($clients[0], [ref]$client) -or $client -ne $ExpectedClientId) {
        throw 'Application confirmation requires the expected Entra public client.'
    }
    foreach ($name in 'appId', 'clientId', 'client_id', 'applicationId', 'sClientId') {
        if (-not $Page.Contains($name)) { continue }
        $value = $Page[$name]
        if ($value -isnot [string] -or -not [guid]::TryParse($value, [ref]$client) -or $client -ne $ExpectedClientId) {
            throw 'Application confirmation returned a conflicting or invalid client identifier.'
        }
    }
}

function Read-XdrPasskeyAssertionResponse {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param($Response, [switch]$AllowNoSession)
    if ($null -eq $Response -or $Response.Content -isnot [string]) { throw 'Entra login returned an invalid response.' }
    $content = $Response.Content
    if ($content.Length -gt 2097152) { throw 'Entra login returned an oversized response.' }
    $json = Get-XdrEntraConfigurationJson -Content $content
    $document = $null
    try {
        $document = [System.Text.Json.JsonDocument]::Parse($json)
        if ($document.RootElement.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
            throw 'Invalid Entra configuration object.'
        }
        $names = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($property in $document.RootElement.EnumerateObject()) {
            if (-not $names.Add($property.Name)) { throw 'Ambiguous Entra configuration fields.' }
        }
        $decoded = ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -ErrorAction Stop
    } catch {
        $Error.Remove($_)
        throw 'Entra login returned malformed configuration JSON or ambiguous configuration fields.'
    } finally {
        if ($null -ne $document) { $document.Dispose() }
    }
    $state = @{}
    foreach ($name in $decoded.Keys) { $state[$name] = $decoded[$name] }
    if ($state.Contains('pgid') -and ($state.pgid -isnot [string] -or [string]::IsNullOrWhiteSpace($state.pgid))) {
        throw 'Entra login returned an invalid page identifier.'
    }
    # A signed-out start may still offer the requested user's FIDO challenge.
    $noSession = $AllowNoSession -and $state.pgid -ceq 'ConvergedSignIn' -and [string]$state.sErrorCode -ceq '50058' -and
        $state.oGetCredTypeResult.Credentials.HasFido -eq $true -and
        -not [string]::IsNullOrWhiteSpace($state.sFidoChallenge) -and
        -not [string]::IsNullOrWhiteSpace($state.sFT) -and -not [string]::IsNullOrWhiteSpace($state.sCtx)
    foreach ($name in 'sErrorCode', 'errorCode', 'error', 'sErrTxt', 'strServiceExceptionMessage') {
        if ($name -eq 'sErrorCode' -and $noSession) { continue }
        $value = $state[$name]
        if ($null -eq $value -or ($value -is [string] -and $value.Length -eq 0)) { continue }
        if ($name -in 'sErrorCode', 'errorCode', 'error' -and
            (($value -is [int] -or $value -is [long]) -and $value -eq 0)) { continue }
        if ($name -in 'sErrorCode', 'errorCode', 'error' -and ($value -is [string] -or $value -is [long] -or $value -is [int]) -and
            [string]$value -cmatch '\A(?:AADSTS)?([0-9]{5,8})\z') {
            throw "Entra login was denied ($($Matches[1])); details suppressed."
        }
        throw 'Entra login was denied; details suppressed.'
    }
    return $state
}

function Invoke-XdrPasskeyAuthentication {
    <#
    .SYNOPSIS
        Performs FIDO2 passkey authentication against Entra ID and returns the ESTSAUTH cookie value.

    .DESCRIPTION
        Implements the FIDO2 WebAuthn authentication flow against Microsoft Entra ID using a software
        passkey credential. Supports both local passkeys (PEM private key in JSON) and Azure Key Vault
        backed passkeys (private key secured in HSM, referenced by vault/key name in JSON).

        For Key Vault passkeys, a Bearer token for vault.azure.net is obtained automatically via
        (in order): Az module (Get-AzAccessToken), Azure CLI (az account get-access-token), or IMDS
        managed identity. Providing -KeyVaultClientId selects user-assigned managed identity for IMDS;
        omitting it uses system-assigned managed identity.

        This is an internal function used by Connect-XdrBySoftwarePasskey.
        Requires PowerShell 7.0 or later for ECDsa PEM key support.

    .PARAMETER KeyFilePath
        Path to a JSON credential file. See the schema comment above this function for valid formats.

    .PARAMETER KeyVaultTenantId
        Azure AD tenant ID to scope the Key Vault access token. Used with Az module or Azure CLI.
        Not required when using IMDS managed identity.

    .PARAMETER KeyVaultClientId
        Client ID of a user-assigned managed identity for Key Vault access via IMDS.
        When not provided and IMDS is used, the system-assigned managed identity is used instead.

    .PARAMETER KeyVaultApiVersion
        Azure Key Vault REST API version to use for the Sign operation. Defaults to '7.4'.
        Update this if a newer stable API version is available and required.

    .PARAMETER UserAgent
        User-Agent string for HTTP requests.

    .EXAMPLE
        $estsAuth = Invoke-XdrPasskeyAuthentication -KeyFilePath ".github\secadmin.passkey"
        Connect-XdrByEstsCookie -EstsAuthCookieValue $estsAuth

        Performs passkey authentication with a local key and uses the result to connect.

    .OUTPUTS
        String — the ESTSAUTH cookie value suitable for passing to Connect-XdrByEstsCookie.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$KeyFilePath,

        [string]$KeyVaultTenantId,
        [string]$KeyVaultClientId,
        [string]$KeyVaultApiVersion = '7.4',
        [string]$UserAgent
    )

    if (-not $PSBoundParameters.ContainsKey('UserAgent') -or -not $UserAgent) {
        $UserAgent = Get-XdrDefaultUserAgent
    }
    #region Validate PowerShell version
    if ($PSVersionTable.PSVersion.Major -lt 7) {
        throw "Passkey authentication requires PowerShell 7 or later (for ECDsa PEM support). Current version: $($PSVersionTable.PSVersion)"
    }
    #endregion

    #region Load credential file
    if (-not (Test-Path $KeyFilePath)) {
        throw 'Passkey credential file not found.'
    }
    try {
        $keyData = Get-Content -LiteralPath $KeyFilePath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    } catch {
        $Error.Remove($_)
        throw 'Could not read the passkey credential file; details suppressed.'
    }

    $targetUser = if ($null -ne $keyData.username) { $keyData.username } else { $keyData.userName }
    if (-not $targetUser) { throw "Credential file is missing 'username' or 'userName' field" }

    $rpId = $keyData.relyingParty
    if ($null -eq $rpId) { $rpId = $keyData.rpId }
    if ($null -eq $rpId) { $rpId = "login.microsoft.com" }

    $rawUrl = if ($null -ne $keyData.url) { $keyData.url } else { "https://$rpId" }
    $origin = "https://$([uri]$rawUrl | Select-Object -ExpandProperty Host)"

    $userHandle = $keyData.userHandle
    if (-not $userHandle) { throw "Credential file is missing 'userHandle' field" }
    $userHandle = $userHandle.TrimEnd('=') -replace '\+', '-' -replace '/', '_'

    $credentialId = if ($null -ne $keyData.credentialId) { $keyData.credentialId } else { $keyData.methodId }
    if (-not $credentialId) { throw "Credential file is missing 'credentialId' field" }
    $credentialId = ($credentialId.TrimEnd('=') -replace '\+', '-' -replace '/', '_') | ForEach-Object { ConvertFrom-XdrUuidToBase64Url $_ }

    #endregion

    #region Determine signing mode and prepare credentials
    $useKeyVault = $null -ne $keyData.keyVault
    $kvInfo = $null
    $kvToken = $null
    $privateKeyPem = $null

    $signCount = $keyData.signCount
    if ($null -eq $signCount) { $signCount = $keyData.counter }
    if ($null -eq $signCount) { $signCount = 0 }
    $signCount = [int]$signCount

    if ($useKeyVault) {
        Write-Verbose 'Key Vault passkey detected'
        $kvInfo = @{
            vaultName = $keyData.keyVault.vaultName
            keyName   = $keyData.keyVault.keyName
            keyId     = $keyData.keyVault.keyId
        }
        Write-Verbose "Obtaining Key Vault access token..."
        $kvToken = Get-XdrKeyVaultAccessToken -KeyVaultTenantId $KeyVaultTenantId -KeyVaultClientId $KeyVaultClientId
        Write-Verbose "Key Vault access token obtained"
    } else {
        Write-Verbose "Local passkey detected"
        $privateKeySource = if ($null -ne $keyData.privateKey) { $keyData.privateKey } else { $keyData.keyValue }
        if (-not $privateKeySource) { throw "Credential file is missing 'privateKey' field (required for local passkeys)" }
        try {
            $privateKeyPem = ConvertTo-XdrPEMPrivateKey -PrivateKey $privateKeySource
        } catch {
            $Error.Remove($_)
            throw 'Could not parse the passkey private key; details suppressed.'
        }
    }
    #endregion

    #region Establish session and initiate FIDO2 authentication flow
    $expectedClientId = [guid]'04b07795-8ddb-461a-bbee-02f9e1bf7b46'
    $callback = 'msauth.com.msauth.unsignedapp://auth'
    $authUrl = "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize" +
               "?response_type=code" +
               "&redirect_uri=$callback" +
               "&scope=https://graph.microsoft.com/.default" +
               "&client_id=04b07795-8ddb-461a-bbee-02f9e1bf7b46" +
               "&sso_reload=true" +
               "&login_hint=$([uri]::EscapeDataString($targetUser))"

    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $session.UserAgent = $UserAgent

    Write-Verbose 'Initiating Entra authentication flow'
    $sessionInfo = (Invoke-XdrPasskeyLoginRequest -Uri $authUrl -Session $session -AllowNoSession).State
    if ($sessionInfo.pgid -and $sessionInfo.pgid -cne 'ConvergedSignIn') {
        throw 'Entra login start requires an unsupported interaction.'
    }
    if ($sessionInfo.oGetCredTypeResult.Credentials.HasFido -ne $true -or
        $sessionInfo.sFidoChallenge -isnot [string] -or [string]::IsNullOrWhiteSpace($sessionInfo.sFidoChallenge)) {
        throw 'Entra login did not offer a FIDO2 challenge.'
    }

    $serverChallenge = [System.Text.Encoding]::ASCII.GetBytes($sessionInfo.sFidoChallenge)
    Write-Verbose "Passkey challenge received"
    #endregion

    $reservation = $null
    try {
        if (-not $useKeyVault) {
            $reservation = Lock-XdrPasskeyCounter -KeyFilePath $KeyFilePath -SignCount $signCount
            if ($reservation) { $signCount = $reservation.Count }
        }

        #region Generate passkey assertion
        Write-Verbose "Generating passkey authenticator data and signature..."
        $authData = New-XdrPasskeyAuthenticatorData -RpId $rpId -SignCount $signCount

        $cryptoParams = @{
            Challenge          = ConvertTo-XdrBase64Url -Bytes $serverChallenge
            Origin             = $origin
            AuthDataBytes      = $authData
            KeyVaultApiVersion = $KeyVaultApiVersion
        }
        if ($useKeyVault) {
            $cryptoParams.KeyVaultInfo  = $kvInfo
            $cryptoParams.KeyVaultToken = $kvToken
        } else {
            $cryptoParams.PrivateKeyPem = $privateKeyPem
        }

        try {
            $crypto = New-XdrPasskeySignature @cryptoParams
        } catch {
            $Error.Remove($_)
            throw 'Passkey assertion generation failed; details suppressed.'
        }

        $fidoPayload = [ordered]@{
            id                = $credentialId
            clientDataJSON    = ConvertTo-XdrBase64Url -Bytes $crypto.ClientData
            authenticatorData = ConvertTo-XdrBase64Url -Bytes $authData
            signature         = ConvertTo-XdrBase64Url -Bytes $crypto.Signature
            userHandle        = $userHandle
        }
        $credentialsJson = $sessionInfo.oGetCredTypeResult.Credentials.FidoParams.AllowList -join ','
        Write-Verbose "Passkey assertion generated successfully"
        #endregion

        #region Submit pre-verification request
        Write-Verbose "Submitting pre-verification request..."
        $verifyUrl = "https://login.microsoft.com/common/fido/get?uiflavor=Web"
        $bodyVerify = @{
            allowedIdentities = 2
            canary            = $sessionInfo.sFT
            ServerChallenge   = $sessionInfo.sFT
            postBackUrl       = $sessionInfo.urlPost
            postBackUrlAad    = $sessionInfo.urlPostAad
            postBackUrlMsa    = $sessionInfo.urlPostMsa
            cancelUrl         = $sessionInfo.urlRefresh
            resumeUrl         = $sessionInfo.urlResume
            correlationId     = $sessionInfo.correlationId
            credentialsJson   = $credentialsJson
            ctx               = $sessionInfo.sCtx
            username          = $targetUser
            loginCanary       = $sessionInfo.canary
        }
        $responseInfo = (Invoke-XdrPasskeyLoginRequest -Uri $verifyUrl -Method Post -Body $bodyVerify -Session $session).State
        # The FIDO endpoint can label a ready-to-submit assertion as ConvergedSignIn.
        # Only this pre-verification stage accepts that page with complete assertion inputs.
        if ($responseInfo.pgid -and $responseInfo.pgid -cne 'ConvergedSignIn') {
            throw 'Entra passkey pre-verification requires an unsupported interaction.'
        }
        foreach ($name in 'sCrossDomainCanary', 'sessionId', 'sCtx', 'canary', 'sFT') {
            if ($responseInfo[$name] -isnot [string] -or [string]::IsNullOrWhiteSpace($responseInfo[$name])) {
                throw 'Entra passkey pre-verification returned incomplete or invalid assertion inputs.'
            }
        }
        #endregion

        #region Submit passkey assertion
        $loginUri = "https://login.microsoftonline.com/common/login"
        $payload = @{
            type         = 23
            ps           = 23
            assertion    = ($fidoPayload | ConvertTo-Json -Compress -Depth 10)
            lmcCanary    = $responseInfo.sCrossDomainCanary
            hpgrequestid = $responseInfo.sessionId
            ctx          = $responseInfo.sCtx
            canary       = $responseInfo.canary
            flowToken    = $responseInfo.sFT
        }

        Write-Verbose 'Submitting passkey assertion'
        $result = Invoke-XdrPasskeyLoginRequest -Uri $loginUri -Method Post -Body $payload -Session $session -NativeCallback $callback
        $page = $result.State
        # The assertion response can request KMSI or app confirmation. A sign-in restart stops here.
        if ($page.pgid -and $page.pgid -cnotin @('KmsiInterrupt', 'CmsiInterrupt')) {
            throw 'Entra assertion requires an unsupported pending interaction.'
        }
        if ($useKeyVault) { Start-Sleep -Milliseconds 500 }

        if (-not $result.Completed -and -not $page.pgid) {
            # Reload follows an assertion response without an error or pending interaction.
            $payload.flowToken = $sessionInfo.oGetCredTypeResult.FlowToken
            Write-Verbose 'Submitting SSO reload'
            $page = (Invoke-XdrPasskeyLoginRequest -Uri "${loginUri}?sso_reload=true" -Method Post -Body $payload -Session $session -NativeCallback $callback).State
            if ($useKeyVault) { Start-Sleep -Milliseconds 500 }
        }
        #endregion
    } finally {
        if ($reservation) { $reservation.Lock.Dispose() }
    }

    #region Handle Entra continuation pages
    $lastPageId = $null
    $applicationConfirmed = $false
    for ($interrupts = 0; $page.pgid; $interrupts++) {
        if ($page.pgid -ceq 'CmsiInterrupt') {
            if ($applicationConfirmed) { throw 'Application confirmation was already submitted.' }
            Assert-XdrPasskeyApplicationClient -Page $page -AuthorizationUri $authUrl -ExpectedClientId $expectedClientId
        }
        if ($interrupts -ge 10 -or $page.pgid -ceq $lastPageId) { throw 'Entra passkey continuation did not complete.' }
        $lastPageId = $page.pgid
        $method = 'Get'
        $body = $null
        switch -CaseSensitive ($page.pgid) {
            { $_ -cin @('CmsiInterrupt', 'KmsiInterrupt') } {
                foreach ($name in 'canary', 'sFT', 'correlationId', 'sCtx') {
                    if ($page[$name] -isnot [string] -or [string]::IsNullOrWhiteSpace($page[$name])) {
                        throw 'Entra passkey continuation state is missing or malformed.'
                    }
                }
                $method = 'Post'
                $body = @{canary=$page.canary; flowToken=$page.sFT; hpgrequestid=$page.correlationId; ctx=$page.sCtx}
                if ($page.pgid -ceq 'CmsiInterrupt') {
                    $uri = 'https://login.microsoftonline.com/appverify'
                    $body.ContinueAuth = 'true'
                    $body.iscsrfspeedbump = 'false'
                    $body.i19 = Get-Random -Minimum 1000 -Maximum 9999
                    $applicationConfirmed = $true
                } else {
                    $uri = 'https://login.microsoftonline.com/kmsi'
                    $body.LoginOptions = 1
                    $body.type = 28
                    $body.i19 = 4130
                }
            }
            'ConvergedSignIn' {
                $sessionId = if ($page.arrSessions -and $page.arrSessions[0].id) { $page.arrSessions[0].id } else { $page.sessionId }
                if ($page.urlLogin -isnot [string] -or [string]::IsNullOrWhiteSpace($page.urlLogin) -or
                    $sessionId -isnot [string] -or [string]::IsNullOrWhiteSpace($sessionId)) {
                    throw 'Entra session continuation state is missing or malformed.'
                }
                try {
                    $target = [uri]::new([uri]'https://login.microsoftonline.com/', $page.urlLogin)
                } catch {
                    $Error.Remove($_)
                    throw 'Invalid Entra session continuation URL.'
                }
                $null = Assert-XdrPasskeyEntraUri $target.AbsoluteUri
                if ($target.Host -ne 'login.microsoftonline.com' -or $target.Fragment) { throw 'Untrusted Entra session continuation URL.' }
                $builder = [UriBuilder]::new($target)
                $query = [System.Web.HttpUtility]::ParseQueryString($builder.Query)
                $query.Set('sessionid', $sessionId)
                $builder.Query = $query.ToString()
                $uri = $builder.Uri.AbsoluteUri
            }
            default { throw 'Entra login requires an unsupported pending interaction.' }
        }
        Write-Verbose "Handling interrupt: $($page.pgid)"
        $page = (Invoke-XdrPasskeyLoginRequest -Uri $uri -Method $method -Body $body -Session $session -NativeCallback $callback).State
        Start-Sleep -Milliseconds 300
    }
    #endregion

    if ($useKeyVault) { Start-Sleep -Milliseconds 500 }

    #region Verify and return ESTSAUTH cookie
    $allCookies = $session.Cookies.GetCookies("https://login.microsoftonline.com")
    Write-Verbose "Cookies present: $($allCookies.Name -join ', ')"

    $estsCookies = $allCookies | Where-Object Name -Like "ESTS*"
    if (-not $estsCookies) {
        throw "Authentication flow completed but no ESTS authentication cookie was obtained. The passkey credentials may be invalid or expired."
    }

    # Pick the longest cookie (ESTSAUTHPERSISTENT is preferred when available)
    $bestCookie = @(
        $allCookies | Where-Object Name -EQ "ESTSAUTH"
        $allCookies | Where-Object Name -EQ "ESTSAUTHPERSISTENT"
        $allCookies | Where-Object Name -EQ "ESTSAUTHLIGHT"
    ) | Where-Object { $_ } | Sort-Object { $_.Value.Length } -Descending | Select-Object -First 1

    if (-not $bestCookie -or [string]::IsNullOrWhiteSpace($bestCookie.Value)) {
        throw 'Entra login completed without a supported authentication cookie.'
    }
    Write-Verbose 'Obtained an Entra authentication cookie'
    return $bestCookie.Value
    #endregion
}
