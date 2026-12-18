function Get-XdrIdentityIdentityCount {
    <#
    .SYNOPSIS
        Retrieves the total count of identities matching the specified filters.

    .DESCRIPTION
        Gets the total count of identities from Microsoft Defender for Identity based on the provided filters and search text.
        This is an internal function used for pagination support.

    .PARAMETER Filters
        The filters to apply when counting identities.

    .PARAMETER SearchText
        Text to search for in identities.

    .PARAMETER Headers
        The identity request headers captured for the inventory scan.

    .PARAMETER WebSession
        The web session captured for the inventory scan.

    .EXAMPLE
        Get-XdrIdentityIdentityCount -Filters @{} -SearchText "" -Headers (Get-XdrIdentityHeaders) -WebSession $script:session
        Gets the total count of all identities.

    .EXAMPLE
        Get-XdrIdentityIdentityCount -Filters @{ IdentityProviders = @{ has = @('ActiveDirectory') } } -SearchText "admin" -Headers (Get-XdrIdentityHeaders) -WebSession $script:session
        Gets the count of Active Directory identities matching "admin".
    #>
    [OutputType([int])]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [hashtable]$Filters,

        [Parameter()]
        [string]$SearchText = '',

        [Parameter(Mandatory)]
        [hashtable]$Headers,

        [Parameter(Mandatory)]
        [AllowNull()]
        [Microsoft.PowerShell.Commands.WebRequestSession]$WebSession
    )

    process {
        $body = @{
            Filters    = $Filters
            SearchText = $SearchText
        }

        try {
            $uri = 'https://security.microsoft.com/apiproxy/mdi/identity/userapiservice/identities/count'
            Write-Verbose "Retrieving XDR identity count (SearchText: '$SearchText')"
            $response = Invoke-RestMethod -Uri $uri -Method Post -ContentType 'application/json' -Body ($body | ConvertTo-Json -Depth 10) -WebSession $WebSession -Headers $Headers -ErrorAction Stop
        } catch {
            Write-Error -Exception $_.Exception `
                -ErrorId 'XdrIdentityIdentityCountRequestFailed' `
                -Category ConnectionError `
                -TargetObject $body `
                -Message "Failed to retrieve XDR identity count: $($_.Exception.Message)"
            throw
        }

        $candidates = ,$response
        if ($response -is [System.Management.Automation.PSCustomObject] -or $response -is [System.Collections.IDictionary]) {
            $candidates = @(
                foreach ($name in 'count', 'totalCount', 'value') {
                    if ($response -is [System.Collections.IDictionary]) {
                        if ($response.Contains($name)) { ,$response[$name] }
                    } elseif ($response.PSObject.Properties[$name]) {
                        ,$response.PSObject.Properties[$name].Value
                    }
                }
            )
            if ($null -ne $response.error -or
                ($null -ne $response.errors -and ($response.errors -isnot [array] -or $response.errors.Length -gt 0)) -or
                ($null -ne $response.success -and ($response.success -isnot [bool] -or -not $response.success))) {
                $candidates = @()
            }
        }

        $count = $null
        foreach ($candidate in $candidates) {
            $parsed = 0
            if (($candidate -isnot [int] -and $candidate -isnot [long] -and $candidate -isnot [string]) -or
                -not [int]::TryParse([string]$candidate, [ref]$parsed) -or $parsed -lt 0 -or
                ($null -ne $count -and $count -ne $parsed)) {
                $count = $null
                break
            }
            $count = $parsed
        }
        if ($null -eq $count) {
            Write-Error -ErrorId 'XdrIdentityIdentityCountInvalidResponse' -Category InvalidResult -Message 'Expected a consistent nonnegative integer identity count.' -ErrorAction Stop
        }

        return $count
    }
}


