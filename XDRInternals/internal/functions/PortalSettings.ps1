function Get-XdrPortalSettingsObject {
    <#
    .SYNOPSIS
        Reads a Defender portal settings object with strict JSON validation.

    .DESCRIPTION
        Reads the original HTTP response and validates its JSON content.
        Emits the parsed settings object when the response has an object at its root.

    .PARAMETER Uri
        The settings endpoint.
    .PARAMETER Path
        Relative path for a read bound to the active connection.
    .PARAMETER Connection
        The active portal connection snapshot.
    .PARAMETER SettingName
        The settings name used in caller-facing errors.

    .PARAMETER RejectPartialResponse
        Rejects HTTP 200 responses that advertise continuation or a content range.

    .EXAMPLE
        Get-XdrPortalSettingsObject -Uri $uri -Connection $connection -SettingName 'Account settings'
    #>
    [CmdletBinding(DefaultParameterSetName = 'Uri')]
    param (
        [Parameter(Mandatory, ParameterSetName = 'Uri')]
        [string]$Uri,

        [Parameter(Mandatory, ParameterSetName = 'Path')]
        [string]$Path,

        [Parameter(Mandatory)]
        [pscustomobject]$Connection,

        [Parameter(Mandatory)]
        [string]$SettingName,

        [Parameter()]
        [switch]$RejectPartialResponse
    )

    try {
        if ($PSCmdlet.ParameterSetName -eq 'Path') {
            $response = Invoke-XdrBoundPortalRead -Connection $Connection -Uri "$($Connection.BaseUrl)$Path" -RawResponse -ContentType ''
        } else {
            $response = Invoke-XdrPortalRequest -Uri $Uri -Method Get -WebSession $Connection.Session -Headers $Connection.Headers -RawResponse -SkipHttpErrorCheck
        }
    } catch {
        if ($PSCmdlet.ParameterSetName -eq 'Path' -and $_.Exception.Message -match '^(XDR authentication changed|The XDR connection changed)') { throw }
        throw "The Defender XDR $SettingName request failed."
    }
    ConvertFrom-XdrPortalSettingsResponse -Response $response -SettingName $SettingName -RejectPartialResponse:$RejectPartialResponse
}

function ConvertFrom-XdrPortalSettingsResponse {
    param($Response, [string]$SettingName, [switch]$RejectPartialResponse)

    if ($null -eq $response) {
        throw "The Defender XDR $SettingName request failed."
    }
    if ($response.StatusCode -ne 200) {
        $failure = [InvalidOperationException]::new("The Defender XDR $SettingName request returned HTTP $([int]$response.StatusCode).")
        $failure.Data['XdrHttpStatusCode'] = [int]$response.StatusCode
        throw $failure
    }

    if ($RejectPartialResponse -and $null -ne $response.Headers) {
        $partialResponse = [bool]($response.Headers.get_Keys() -match '^(content-range|x-ms-continuation(?:token|-token)?|continuation(?:token|-token)?|x-ms-next-page)$')
        if (-not $partialResponse -and $response.Headers.ContainsKey('Link')) {
            # Match complete link values and parameters so quoted titles and URI commas stay intact.
            $links = '(?:^|,)[ \t]*<[^>]*>((?:[^",]|"(?:\\.|[^"\\])*")*)'
            $parameters = ';[ \t]*([^=; \t]+)[ \t]*=[ \t]*(?:"((?:\\.|[^"\\])*)"|([^; \t]+))'
            foreach ($header in $response.Headers['Link']) {
                foreach ($link in [regex]::Matches($header, $links)) {
                    foreach ($parameter in [regex]::Matches($link.Groups[1].Value, $parameters)) {
                        if ($parameter.Groups[1].Value -eq 'rel') {
                            $relation = if ($parameter.Groups[2].Success) {
                                $parameter.Groups[2].Value -replace '\\(.)', '$1'
                            } else {
                                $parameter.Groups[3].Value
                            }
                            if (($relation -split '[ \t]+') -contains 'next') {
                                $partialResponse = $true
                            }
                        }
                    }
                }
            }
        }
        if ($partialResponse) {
            throw "The Defender XDR $SettingName response advertised partial results."
        }
    }

    # Validate before ConvertFrom-Json can collapse duplicate property names.
    $document = $null
    try {
        $optionsType = 'System.Text.Json.JsonDocumentOptions' -as [type]
        if ($optionsType -and $optionsType.GetProperty('AllowDuplicateProperties') -and
            (Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {
            $options = [System.Text.Json.JsonDocumentOptions]::new()
            $options.AllowDuplicateProperties = $false
            $document = [System.Text.Json.JsonDocument]::Parse([string]$response.Content, $options)
            $isObject = $document.RootElement.ValueKind -eq [System.Text.Json.JsonValueKind]::Object
            if (-not $isObject) { return }
            $settings = ConvertFrom-Json -InputObject $response.Content -NoEnumerate -DateKind String -ErrorAction Stop
        } else {
            # Desktop deserializers can discard duplicate keys and coerce date strings.
            # Consume contiguous JSON tokens only. Unescape only validated JSON strings.
            $json = [string]$response.Content
            $stringToken = '"(?>[^"\\\x00-\x1f]+|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"'
            $numberToken = '-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?'
            # A zero-length match at \z distinguishes clean EOF from a failed match.
            $token = [regex]"\G[ \t\r\n]*($stringToken|$numberToken|[{}\[\],:]|true|false|null|\z)[ \t\r\n]*"
            $cursor = @{ Match = $token.Match($json) }

            function Read-SettingsValue {
                param([int]$Depth)

                $value = $cursor.Match.Groups[1].Value
                $cursor.Match = $cursor.Match.NextMatch()
                if ($value -eq '{' -or $value -eq '[') {
                    if ($Depth -ge 64) { throw 'JSON nesting limit exceeded.' }
                    $object = $value -eq '{'
                    if ($object) {
                        $end = '}'
                        $record = [pscustomobject]@{}
                    } else {
                        $end = ']'
                        $items = [System.Collections.Generic.List[object]]::new()
                    }
                    if ($cursor.Match.Groups[1].Value -ne $end) {
                        do {
                            if ($object) {
                                $key = $cursor.Match.Groups[1].Value
                                if (-not $key.StartsWith('"')) { throw 'Expected a property name.' }
                                $key = [regex]::Unescape($key.Substring(1, $key.Length - 2))
                                if ($null -ne $record.PSObject.Properties[$key]) { throw 'Duplicate property.' }
                                $cursor.Match = $cursor.Match.NextMatch()
                                if ($cursor.Match.Groups[1].Value -ne ':') { throw 'Expected a colon.' }
                                $cursor.Match = $cursor.Match.NextMatch()
                            }
                            $child = Read-SettingsValue -Depth ($Depth + 1)
                            if ($object) {
                                $record.PSObject.Properties.Add([System.Management.Automation.PSNoteProperty]::new($key, $child))
                            } else {
                                $items.Add($child)
                            }
                            if ($cursor.Match.Groups[1].Value -eq $end) { break }
                            if ($cursor.Match.Groups[1].Value -ne ',') { throw 'Expected a comma.' }
                            $cursor.Match = $cursor.Match.NextMatch()
                        } while ($true)
                    }
                    $cursor.Match = $cursor.Match.NextMatch()
                    if ($object) { return $record }
                    return ,$items.ToArray()
                }
                if ($value.StartsWith('"')) { return [regex]::Unescape($value.Substring(1, $value.Length - 2)) }
                if ($value -eq 'null') { return $null }
                if ($value -eq 'true') { return $true }
                if ($value -eq 'false') { return $false }
                if ($value -notmatch '^[-0-9]') { throw 'Expected a JSON value.' }
                if ($value -notmatch '[.eE]') {
                    # An overflowing integer must never be rounded to a floating-point value.
                    return [long]::Parse($value, [cultureinfo]::InvariantCulture)
                }
                $number = [double]::Parse($value, [cultureinfo]::InvariantCulture)
                if ([double]::IsInfinity($number)) { throw 'JSON number out of range.' }
                return $number
            }

            $isObject = $cursor.Match.Groups[1].Value -eq '{'
            $settings = Read-SettingsValue -Depth 0
            if (-not $cursor.Match.Success -or $cursor.Match.Length -ne 0) { throw 'Unexpected trailing content.' }
            if (-not $isObject) { return }
        }
    } catch {
        throw "The Defender XDR $SettingName response contained invalid JSON."
    } finally {
        if ($null -ne $document) {
            $document.Dispose()
        }
    }
    if ($settings -is [pscustomobject]) {
        return $settings
    }
}
