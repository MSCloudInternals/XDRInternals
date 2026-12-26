function Get-XdrEndpointDeviceSecurityPolicy {
    <#
    .SYNOPSIS
        Lists endpoint security policy assignments for a Microsoft Defender device.

    .DESCRIPTION
        Returns one page of assignments per device. The portal supplies no total.
        Increment Page until a short or empty page is returned. Results are cached
        for five minutes per tenant, DeviceId, AadDeviceId, management mode,
        Page and PageSize.

    .PARAMETER DeviceId
        Defender machine identifier. Accepts MachineId, SenseMachineId or Id.

    .PARAMETER AadDeviceId
        Optional Microsoft Entra device identifier. The portal may reject requests
        without this identifier even for Defender-managed devices.

    .PARAMETER IsManagedByMde
        Whether Defender manages the device. Defaults to false and binds to
        IsManagedByMdatp on device inventory objects.

    .PARAMETER Page
        One-based page number. Defaults to 1.

    .PARAMETER PageSize
        Number of assignments to request. Defaults to 25.

    .PARAMETER Force
        Clears the cached page before reading the portal.

    .EXAMPLE
        Get-XdrEndpointDevice | Where-Object AadDeviceId | Get-XdrEndpointDeviceSecurityPolicy

    .EXAMPLE
        Get-XdrEndpointDeviceSecurityPolicy -DeviceId $device.MachineId -AadDeviceId $device.AadDeviceId -Page 2 -PageSize 10

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [Alias('MachineId', 'SenseMachineId', 'Id')]
        [ValidatePattern('\A[0-9a-fA-F]{40}\z')]
        [string]$DeviceId,

        [Parameter(ValueFromPipelineByPropertyName)]
        [string]$AadDeviceId,

        [Parameter(ValueFromPipelineByPropertyName)]
        [Alias('IsManagedByMdatp')]
        [bool]$IsManagedByMde = $false,

        [Parameter()]
        [ValidateRange(1, 2147483647)]
        [int]$Page = 1,

        [Parameter()]
        [ValidateRange(1, 2147483647)]
        [int]$PageSize = 25,

        [Parameter()]
        [switch]$Force
    )

    begin {
        $connection = Initialize-XdrCollectionReadConnection
    }

    process {
        $managed = $IsManagedByMde.ToString().ToLowerInvariant()
        $aad = [uri]::EscapeDataString([string]$AadDeviceId)
        $cache = @{
            CacheKey = "XdrEndpointDeviceSecurityPolicy_${DeviceId}_${aad}_${managed}_${Page}_$PageSize"
            TenantId = $connection.TenantId
            ExactTenant = $true
        }
        Assert-XdrPortalConnection -Connection $connection
        if ($Force) {
            Clear-XdrCache @cache
        } else {
            $cached = Get-XdrCache @cache -ErrorAction SilentlyContinue
            if ($cached.NotValidAfter -gt (Get-Date)) {
                Assert-XdrPortalConnection -Connection $connection
                return $cached.Value.policies
            }
        }

        $uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/unifiedExperience/mde/configurationManagement/mem/device/$DeviceId/policies?isManagedByMde=$managed&page=$Page&pageSize=$PageSize"
        if ($aad) { $uri += "&aadDeviceId=$aad" }

        Assert-XdrPortalConnection -Connection $connection
        $result = Invoke-XdrPortalRequest -Uri $uri -Method Get -ContentType 'application/json' -WebSession $connection.Session -Headers $connection.Headers.Clone() -RawResponse -SkipHttpErrorCheck -ErrorAction Stop
        Assert-XdrPortalConnection -Connection $connection
        switch ([int]$result.StatusCode) {
            200 {
                $response = ConvertFrom-Json -InputObject $result.Content -ErrorAction Stop
                if ($response.policies -isnot [System.Collections.IList]) {
                    throw 'Expected a policies collection from the device policy endpoint.'
                }
            }
            204 { $response = [pscustomobject]@{ policies = @() } }
            422 {
                Write-Error 'The portal rejected the device policy request (HTTP 422). Check AadDeviceId and IsManagedByMde.' -TargetObject $DeviceId
                return
            }
            default { throw "Device policy request failed (HTTP $($result.StatusCode))." }
        }

        Assert-XdrPortalConnection -Connection $connection
        Set-XdrCache @cache -Value $response -TTLMinutes 5
        Assert-XdrPortalConnection -Connection $connection
        return $response.policies
    }
}
