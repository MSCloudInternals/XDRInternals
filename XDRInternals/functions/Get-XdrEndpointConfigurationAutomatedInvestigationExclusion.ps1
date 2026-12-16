function Get-XdrEndpointConfigurationAutomatedInvestigationExclusion {
    <#
    .SYNOPSIS
        Retrieves automated investigation memory or folder exclusions.

    .DESCRIPTION
        Gets memory-content ACL or folder exclusions from Defender for Endpoint.
        Responses are cached for 30 minutes per exclusion type.

    .PARAMETER Type
        Selects memory-content or folder exclusions.

    .PARAMETER Force
        Bypasses the cached response for this exclusion type.

    .EXAMPLE
        Get-XdrEndpointConfigurationAutomatedInvestigationExclusion -Type Folder

    .OUTPUTS
        Object
        Returns the API response, including its count and results properties.
        If paged, results contains rows from all pages in order and next is cleared.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [ValidateSet('MemoryContent', 'Folder')]
        [string]$Type,

        [Parameter()]
        [switch]$Force
    )

    begin {
        Update-XdrConnectionSettings
    }

    process {
        switch ($Type) {
            'Folder' {
                $canonicalType = 'Folder'
                $wireType = 'folder'
                $uri = 'https://security.microsoft.com/apiproxy/mtp/autoIr/folder_exclusion/all?page_size=99999&type=folder'
            }
            'MemoryContent' {
                $canonicalType = 'MemoryContent'
                $wireType = 'memory_content'
                $uri = 'https://security.microsoft.com/apiproxy/mtp/autoIr/acl/all?type=memory_content'
            }
        }
        $cacheKey = "GetXdrEndpointConfigurationAutomatedInvestigationExclusion$canonicalType"
        if ($Force) {
            Clear-XdrCache -CacheKey $cacheKey
        } else {
            $currentCacheValue = Get-XdrCache -CacheKey $cacheKey -ErrorAction SilentlyContinue
            if ($currentCacheValue.NotValidAfter -gt (Get-Date)) {
                return $currentCacheValue.Value
            }
        }

        $previousRedirectLimit = $script:session.MaximumRedirection
        try {
            $result = Invoke-RestMethod -Uri $uri -Method Get -ContentType 'application/json' -WebSession $script:session -Headers $script:headers -MaximumRedirection 0 -ErrorAction Stop
            if ($result -isnot [System.Management.Automation.PSCustomObject] -or -not $result.PSObject.Properties['count'] -or
                $result.results -isnot [System.Collections.IList]) {
                throw 'Invalid response. Expected count and a results array.'
            }

            $page = $result
            $next = $page.next
            if ($null -ne $next -and ($next -isnot [string] -or $next.Length -gt 0)) {
                $initialUri = [uri]$uri
                $pageUri = $initialUri
                $visited = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                $null = $visited.Add($initialUri.AbsoluteUri)
                $results = [System.Collections.Generic.List[object]]::new()
                $results.AddRange([object[]]$result.results)

                do {
                    # A server can vary the query without repeating a URL. Bound total work before sending another GET.
                    if ($visited.Count -ge 100) {
                        throw 'Automated investigation exclusion pagination exceeded the 100-page limit.'
                    }
                    $nextUri = $null
                    if ($next -isnot [string] -or [string]::IsNullOrWhiteSpace($next) -or
                        -not [uri]::TryCreate($pageUri, $next, [ref]$nextUri) -or
                        $nextUri.Scheme -ne $initialUri.Scheme -or $nextUri.Port -ne $initialUri.Port -or
                        $nextUri.Host -ne $initialUri.Host -or $nextUri.UserInfo -or $nextUri.Fragment -or
                        $nextUri.AbsolutePath -cne $initialUri.AbsolutePath -or -not $visited.Add($nextUri.AbsoluteUri)) {
                        throw 'Invalid automated investigation exclusion continuation link.'
                    }
                    $hasType = $false
                    foreach ($parameter in $nextUri.Query.TrimStart('?').Split('&')) {
                        $parts = $parameter.Split('=', 2)
                        if ([System.Net.WebUtility]::UrlDecode($parts[0]) -ieq 'type') {
                            if ($hasType -or $parts.Length -ne 2 -or [System.Net.WebUtility]::UrlDecode($parts[1]) -cne $wireType) {
                                throw 'Invalid automated investigation exclusion continuation link. Expected one matching type when supplied.'
                            }
                            $hasType = $true
                        }
                    }
                    $pageUri = $nextUri
                    $page = Invoke-RestMethod -Uri $pageUri.AbsoluteUri -Method Get -ContentType 'application/json' -WebSession $script:session -Headers $script:headers -MaximumRedirection 0 -ErrorAction Stop
                    if ($page -isnot [System.Management.Automation.PSCustomObject] -or $page.results -isnot [System.Collections.IList]) {
                        throw 'Invalid continuation response. Expected a results array.'
                    }
                    $results.AddRange([object[]]$page.results)
                    $next = $page.next
                } while ($null -ne $next -and ($next -isnot [string] -or $next.Length -gt 0))

                $result.results = $results.ToArray()
                $result.next = $null
            }
            Set-XdrCache -CacheKey $cacheKey -Value $result -TTLMinutes 30
            return $result
        } catch {
            Write-Error "Failed to retrieve automated investigation $Type exclusions: $_"
        } finally {
            if ($null -ne $script:session) {
                $script:session.MaximumRedirection = $previousRedirectLimit
            }
        }
    }
}
