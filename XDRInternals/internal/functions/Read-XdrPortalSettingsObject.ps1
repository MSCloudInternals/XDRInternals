function Read-XdrPortalSettingsObject {
    <#
    .SYNOPSIS
        Reads a Defender portal settings object with isolated HTTP and JSON diagnostics.

    .DESCRIPTION
        Reads and validates a JSON response inside the portal transport runspace.
        Emits the parsed settings object when the response has an object at its root.

    .PARAMETER Uri
        The settings endpoint.
    .PARAMETER Connection
        The active portal connection snapshot.
    .PARAMETER SettingName
        The settings name used in caller-facing errors.

    .PARAMETER RejectPartialResponse
        Rejects HTTP 200 responses that advertise continuation or a content range.

    .EXAMPLE
        Read-XdrPortalSettingsObject -Uri $uri -Connection $connection -SettingName 'Account settings'
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$Uri,

        [Parameter(Mandatory)]
        [pscustomobject]$Connection,

        [Parameter(Mandatory)]
        [string]$SettingName,

        [Parameter()]
        [switch]$RejectPartialResponse
    )

    $request = @{
        Uri = $Uri
        Method = 'Get'
        WebSession = $Connection.Session
        Headers = $Connection.Headers
    }
    if ($RejectPartialResponse) { $request.RejectPartialResponse = $true }

    $response = Invoke-XdrIsolatedHttpRequest -Request $request -Send {
        param($Request)
        $rejectPartial = $Request.ContainsKey('RejectPartialResponse')
        if ($rejectPartial) { $Request.Remove('RejectPartialResponse') }
        # Invoke-WebRequest merges explicit headers into the supplied session.
        $session = $Request.WebSession
        $originalHeaders = $session.Headers
        try {
            $session.Headers = [System.Collections.Generic.Dictionary[string, string]]::new(
                $originalHeaders, $originalHeaders.get_Comparer()
            )
            $response = Microsoft.PowerShell.Utility\Invoke-WebRequest @Request -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Ignore
        } catch {
            return
        } finally {
            $session.Headers = $originalHeaders
        }
        if ($null -eq $response) { return }
        $result = @{ StatusCode = $response.StatusCode }
        if ($response.StatusCode -eq 200) {
            if ($rejectPartial) {
                $result.PartialResponse = [bool]($response.Headers.get_Keys() -match '^(content-range|x-ms-continuation(?:token|-token)?|continuation(?:token|-token)?|x-ms-next-page)$')
                if (-not $result.PartialResponse -and $response.Headers.ContainsKey('Link')) {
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
                                        $result.PartialResponse = $true
                                    }
                                }
                            }
                        }
                    }
                }
            }
            # Validate before ConvertFrom-Json can collapse duplicate names. Keep parser errors private.
            try {
                $options = [System.Text.Json.JsonDocumentOptions]::new()
                $options.AllowDuplicateProperties = $false
                $document = [System.Text.Json.JsonDocument]::Parse($response.Content, $options)
                $document.Dispose()
                $result.Settings = ConvertFrom-Json -InputObject $response.Content -AsHashtable -NoEnumerate -DateKind String -ErrorAction Stop
            } catch {
                $result.InvalidJson = $true
            }
        }
        $result
    }

    if ($null -eq $response) {
        throw "The Defender XDR $SettingName request failed."
    }
    if ($response.StatusCode -ne 200) {
        throw "The Defender XDR $SettingName request returned HTTP $([int]$response.StatusCode)."
    }

    if ($RejectPartialResponse -and $response.PartialResponse) {
        throw "The Defender XDR $SettingName response advertised partial results."
    }

    if ($response.InvalidJson) {
        throw "The Defender XDR $SettingName response contained invalid JSON."
    }
    if ($response.Settings -is [System.Collections.IDictionary]) {
        return $response.Settings
    }
}
