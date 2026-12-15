function Get-XdrIncidentCase {
    <#
    .SYNOPSIS
        Retrieves incident cases from Case Management in Microsoft Defender.

    .DESCRIPTION
        Reads the Incident tab of the Cases queue or retrieves one incident case by its case ID.
        The list defaults to cases modified in the last seven days across priority scores.
        When the service returns a continuation link, the command reports the incomplete list
        before emitting any rows. The Generic tab and legacy incident queue are separate portal surfaces.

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
        try {
            if ($byId) {
                $Uri = "https://security.microsoft.com/apiproxy/mtp/CaseManagement/be/cases/incidents/$CaseId"
                $result = Invoke-RestMethod -Uri $Uri -Method Get -WebSession $script:session -Headers $script:headers -ErrorAction Stop
            } else {
                if (-not $PSBoundParameters.ContainsKey('LastModifiedSince')) {
                    $LastModifiedSince = ([datetimeoffset](Get-Date)).AddDays(-7)
                }

                $timestamp = $LastModifiedSince.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [System.Globalization.CultureInfo]::InvariantCulture)
                $filter = "lastModifiedDateTime ge $timestamp"
                if ($Prioritized) {
                    $filter = "((priorityScore ge 86 and priorityScore le 100) or (priorityScore ge 15 and priorityScore le 85)) and $filter"
                }

                $Uri = 'https://security.microsoft.com/apiproxy/mtp/CaseManagement/be/cases/incidents/list'
                $body = ConvertTo-Json -InputObject @{ filter = $filter } -Compress
                $result = Invoke-RestMethod -Uri $Uri -Method Post -ContentType 'application/json' -Body $body -WebSession $script:session -Headers $script:headers -ErrorAction Stop
            }
        } catch {
            throw [System.InvalidOperationException]::new('The incident case request failed.', $_.Exception)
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
            if ($null -ne $result.nextPageLink) {
                if ($result.nextPageLink -is [string] -and -not [string]::IsNullOrWhiteSpace($result.nextPageLink)) {
                    throw 'The incident case list is incomplete. Case Management returned a continuation link.'
                }
                throw 'Invalid incident case list continuation.'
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

        if ($byId -and -not [string]::Equals($result.id, $CaseId, [System.StringComparison]::Ordinal)) {
            throw 'The incident case response ID does not match the requested case ID.'
        }

        return $cases
    }
}
