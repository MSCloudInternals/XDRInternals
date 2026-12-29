function Get-XdrIdentityAlertThreshold {
    <#
    .SYNOPSIS
        Retrieves alert threshold configuration for Microsoft Defender for Identity.

    .DESCRIPTION
        Gets the alert threshold settings for Microsoft Defender for Identity detections.
        Alert thresholds determine the sensitivity level (High/Medium/Low) for various security alerts.
        The function maps internal alert names to user-friendly titles for better readability.
        This function includes caching support with a 30-minute TTL to reduce API calls.

    .PARAMETER Force
        Bypasses the cache and forces a fresh retrieval from the API.

    .EXAMPLE
        Get-XdrIdentityAlertThreshold
        Retrieves the alert threshold configuration using cached data if available.

    .EXAMPLE
        Get-XdrIdentityAlertThreshold -Force
        Forces a fresh retrieval of the alert threshold configuration, bypassing the cache.

    .EXAMPLE
        $thresholds = Get-XdrIdentityAlertThreshold
        $thresholds | Where-Object { $_.Threshold -eq "Low" }
        Retrieves all alerts configured with Low threshold.

    .EXAMPLE
        Get-XdrIdentityAlertThreshold | Format-Table AlertTitle, Threshold, AvailableThresholds -AutoSize
        Displays alert thresholds in a formatted table.

    .OUTPUTS
        Object
        Returns an array of alert threshold configurations with friendly names.
        Each object contains:
        - AlertName: Internal alert identifier
        - AlertTitle: User-friendly alert name
        - Threshold: Current threshold level (High/Medium/Low)
        - AvailableThresholds: Array of available threshold levels for this alert
    #>
    [CmdletBinding()]
    param (
        [Parameter()]
        [switch]$Force
    )

    Invoke-XdrPortalRead -Path '/apiproxy/aatp/api/alertthresholds/withExpiry' -AllowLegacyRouting `
        -CacheKey XdrIdentityAlertThreshold -TTLMinutes 30 -Force:$Force -EvictOnForce `
        -ErrorContext 'Failed to retrieve Identity alert threshold configuration' -NonTerminatingError -Transform {
        param($result)
        $alertNameMap = @{
            "AbnormalSensitiveGroupMembershipChangeSecurityAlert" = "Suspicious additions to sensitive groups"
            "AdfsDistributedKeyManagerReadSecurityAlert"          = "Suspected AD FS DKM key read"
            "BruteForceSecurityAlert"                             = "Suspected Brute Force attack (Kerberos, NTLM)"
            "DirectoryServicesReplicationSecurityAlert"           = "Suspected DCSync attack (replication of directory services)"
            "DnsReconnaissanceSecurityAlert"                      = "Network-mapping reconnaissance (DNS)"
            "ForgedPrincipalSecurityAlert"                        = "Suspected Golden Ticket usage (forged authorization data)"
            "GoldenTicketEncryptionDowngradeSecurityAlert"        = "Suspected Golden Ticket usage (encryption downgrade)"
            "LdapSearchReconnaissanceSecurityAlert"               = "Security principal reconnaissance (LDAP)"
            "PassTheCertificateSecurityAlert"                     = "Suspected identity theft (pass-the-certificate)"
            "PassTheTicketSecurityAlert"                          = "Suspected identity theft (pass-the-ticket)"
            "SamrReconnaissanceSecurityAlert"                     = "User and Group membership reconnaissance (SAMR)"
        }

        if ($result.AlertThresholds) {
            foreach ($alert in $result.AlertThresholds) {
                $title = $alertNameMap[$alert.AlertName]
                if (-not $title) { $title = $alert.AlertName }
                $alert | Add-Member -MemberType NoteProperty -Name AlertTitle -Value $title -Force
            }
        }
        return ,$result.AlertThresholds
    }
}
