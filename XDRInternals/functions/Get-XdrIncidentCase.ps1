function Get-XdrIncidentCase {
    <#
    .SYNOPSIS
        Retrieves incident cases from Case Management in Microsoft Defender.

    .DESCRIPTION
        Reads the Incident tab of the Cases queue or retrieves one incident case by its case ID.
        The list defaults to cases modified in the last seven days across priority scores.
        The list follows verified continuations for up to 100 pages. A failed or invalid page
        stops the request without returning a partial list. The Generic tab and legacy incident
        queue are separate portal surfaces.

    .PARAMETER CaseId
        The decimal string in the incident case's id property. The numeric incidentId
        property identifies the related incident and uses a different identity.

    .PARAMETER LastModifiedSince
        Inclusive lower bound for the case's last modification time. An explicit timestamp
        can include a UTC offset. By default, the list uses seven days before the current time.

    .PARAMETER Prioritized
        Applies the portal's observed Top and Medium priority score bands, 86–100 and 15–85.

    .EXAMPLE
        Get-XdrIncidentCase

        Lists incident cases modified in the last seven days.

    .EXAMPLE
        Get-XdrIncidentCase -LastModifiedSince ([datetimeoffset]::UtcNow.AddDays(-3)) -Prioritized

        Lists incident cases modified in the last three days within the two priority bands.

    .EXAMPLE
        $cases = @(Get-XdrIncidentCase)
        if ($cases.Count -gt 0) { Get-XdrIncidentCase -CaseId $cases[0].id }

        Retrieves the full record for the first case using its case ID.

    .OUTPUTS
        System.Management.Automation.PSCustomObject
        Incident case objects as returned by Case Management.
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'ById')]
        [object]$CaseId,

        [Parameter(ParameterSetName = 'List')]
        [datetimeoffset]$LastModifiedSince,

        [Parameter(ParameterSetName = 'List')]
        [switch]$Prioritized
    )

    begin {
        $byId = $PSCmdlet.ParameterSetName -eq 'ById'
        if ($byId -and ($CaseId -isnot [string] -or $CaseId -cnotmatch '\A[0-9]+\z')) {
            throw 'CaseId must be the decimal string from the case id property.'
        }

        Update-XdrConnectionSettings
    }

    process {
        if (-not $byId) {
            if (-not $PSBoundParameters.ContainsKey('LastModifiedSince')) {
                $LastModifiedSince = ([datetimeoffset](Get-Date)).AddDays(-7)
            }

            $timestamp = $LastModifiedSince.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [System.Globalization.CultureInfo]::InvariantCulture)
            $filter = "lastModifiedDateTime ge $timestamp"
            if ($Prioritized) {
                $filter = "((priorityScore ge 86 and priorityScore le 100) or (priorityScore ge 15 and priorityScore le 85)) and $filter"
            }

            $requestBody = @{ filter = $filter }
            $allCases = [System.Collections.Generic.List[object]]::new()
            $seenCaseIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            $seenTokens = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            $strictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)
            $linkPattern = '\A/api/cases/incidents/list\?(?:\$|%24)skipToken=(?<token>(?:[A-Za-z0-9._~!$''()*+,=:@/-]|%[0-9A-Fa-f]{2})+)\z'
            $pageNumber = 0
            $pageLimit = 100
        }

        do {
            try {
                if ($byId) {
                    $Uri = "https://security.microsoft.com/apiproxy/mtp/CaseManagement/be/cases/incidents/$CaseId"
                    $result = Invoke-RestMethod -Uri $Uri -Method Get -WebSession $script:session -Headers $script:headers -ErrorAction Stop
                } else {
                    $pageNumber++
                    $Uri = 'https://security.microsoft.com/apiproxy/mtp/CaseManagement/be/cases/incidents/list'
                    $body = ConvertTo-Json -InputObject $requestBody -Compress
                    $request = @{ Uri = $Uri; Method = 'Post'; Body = $body; ContentType = 'application/json' }
                    if ($null -ne $script:session) { $request.WebSession = $script:session }
                    if ($null -ne $script:headers) { $request.Headers = $script:headers }
                    $pageResponse = Invoke-XdrIsolatedHttpRequest -Request $request -Send {
                        param($Request)
                        try {
                            $status = $null
                            $response = Microsoft.PowerShell.Utility\Invoke-RestMethod @Request -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Stop -StatusCodeVariable status
                            if ($status -is [int]) {
                                if ($status -lt 200 -or $status -ge 300) { $response = $null }
                                [pscustomobject]@{ Status = $status; Response = $response }
                            }
                        } catch {
                            return
                        }
                    }
                    $result = $pageResponse.Response
                }
            } catch {
                if ($byId) {
                    throw [System.InvalidOperationException]::new('The incident case request failed.', $_.Exception)
                }

                # The transport exception may contain the opaque continuation token.
                throw "The incident case list request failed on page $pageNumber."
            }

            if (-not $byId) {
                if ($null -eq $pageResponse) {
                    throw "The incident case list returned no valid HTTP status on page $pageNumber."
                }
                if ($pageResponse.Status -lt 200 -or $pageResponse.Status -ge 300) {
                    throw "The incident case list returned HTTP $($pageResponse.Status) on page $pageNumber."
                }
            }

            if ($result -is [array] -or $result -isnot [pscustomobject]) {
                throw 'Invalid incident case response. Expected one response object.'
            }
            $errors = $result.errors
            if (($result.success -is [bool] -and -not $result.success) -or $null -ne $result.error -or
                ($null -ne $errors -and ($errors -isnot [array] -or $errors.Length -gt 0))) {
                throw 'Case Management reported an error in the incident case response.'
            }

            $cases = @($result)
            if (-not $byId) {
                if ($result.value -isnot [array] -or $null -eq $result.PSObject.Properties['nextPageLink']) {
                    throw 'Invalid incident case list. Expected a value array and a nextPageLink field.'
                }
                $cases = $result.value
            }

            foreach ($case in $cases) {
                if ($case -is [array] -or $case -isnot [pscustomobject] -or
                    $case.caseType -isnot [string] -or
                    -not [string]::Equals($case.caseType, 'Incident', [System.StringComparison]::Ordinal) -or
                    $case.id -isnot [string] -or $case.id -cnotmatch '\A[0-9]+\z' -or
                    ($case.incidentId -isnot [int] -and $case.incidentId -isnot [long]) -or $case.incidentId -lt 1) {
                    throw 'Invalid incident case record. Expected an Incident with a string case ID and a numeric incident ID.'
                }
            }

            if ($byId) {
                if (-not [string]::Equals($result.id, $CaseId, [System.StringComparison]::Ordinal)) {
                    throw 'The incident case response ID does not match the requested case ID.'
                }

                return $result
            }

            foreach ($case in $cases) {
                if (-not $seenCaseIds.Add($case.id)) {
                    throw 'Incident case pagination returned a duplicate case ID.'
                }
                $allCases.Add($case)
            }

            $link = $result.nextPageLink
            if ($null -eq $link) {
                return $allCases.ToArray()
            }

            if ($link -isnot [string] -or $link -cnotmatch $linkPattern) {
                throw 'Invalid incident case list continuation.'
            }
            if ($cases.Length -eq 0) {
                throw 'Incident case pagination returned an empty page with a continuation.'
            }
            if ($pageNumber -ge $pageLimit) {
                throw "The incident case list exceeded the $pageLimit-page limit."
            }

            # The backend link is never requested. Decode its token once and post it with the original filter.
            $encodedToken = $Matches.token
            try {
                $skipToken = [regex]::Replace($encodedToken, '(?:%[0-9A-Fa-f]{2})+', {
                    param($escaped)

                    $octets = $escaped.Value.Split('%', [System.StringSplitOptions]::RemoveEmptyEntries)
                    $bytes = [byte[]]::new($octets.Length)
                    for ($index = 0; $index -lt $octets.Length; $index++) {
                        $bytes[$index] = [Convert]::ToByte($octets[$index], 16)
                    }
                    return $strictUtf8.GetString($bytes)
                })
            } catch {
                throw 'Invalid incident case list continuation.'
            }
            if ([string]::IsNullOrWhiteSpace($skipToken) -or $skipToken -match '\p{Cc}') {
                throw 'Invalid incident case list continuation.'
            }
            if (-not $seenTokens.Add($skipToken)) {
                throw 'Incident case pagination returned a repeated continuation.'
            }
            $requestBody.skipToken = $skipToken
        } while ($true)
    }
}
