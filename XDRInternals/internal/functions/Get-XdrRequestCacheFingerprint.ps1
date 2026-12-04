function Get-XdrRequestCacheFingerprint {
    <#
    .SYNOPSIS
        Gets a case-sensitive fingerprint of an HTTP request for cache lookup.
    .DESCRIPTION
        Hashes the method, URI and serialized request body so selectors are not exposed in cache diagnostics.
    .PARAMETER Method
        HTTP request method.
    .PARAMETER Uri
        Complete request URI.
    .PARAMETER Body
        Serialized body sent with the request.
    .EXAMPLE
        Get-XdrRequestCacheFingerprint -Method Get -Uri 'https://example.com/settings'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$Method,
        [Parameter(Mandatory)]
        [string]$Uri,
        [string]$Body
    )

    $bytes = [Text.Encoding]::UTF8.GetBytes("$Method`n$Uri`n$Body")
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
}
