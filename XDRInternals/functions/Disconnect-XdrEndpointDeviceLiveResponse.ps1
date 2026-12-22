function Disconnect-XdrEndpointDeviceLiveResponse {
    <#
    .SYNOPSIS
        Closes an active Live Response session in Microsoft Defender XDR.

    .DESCRIPTION
        Closes an active Live Response session by calling the close_session API.
        This should be called when done with a Live Response session to free resources.
        Also clears the script-scoped LiveResponseSession variable if it matches.

    .PARAMETER SessionId
        The Live Response session ID to close (starts with CLR prefix).

    .PARAMETER Confirm
        Prompts for confirmation before closing the Live Response session.

    .PARAMETER WhatIf
        Shows what would happen without closing the session.

    .EXAMPLE
        Disconnect-XdrEndpointDeviceLiveResponse -SessionId "CLR0c33ce1c-1665-4e00-9059-8fa39da9e2cb"
        Closes the specified Live Response session.

    .EXAMPLE
        $sessions | Disconnect-XdrEndpointDeviceLiveResponse
        Closes Live Response sessions passed through the pipeline.

    .OUTPUTS
        Object
        Returns the API response.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$SessionId
    )

    begin {
        $connectionChecked = $false
    }

    process {
        if (-not $PSCmdlet.ShouldProcess($SessionId, 'Close Live Response session')) { return }
        if (-not $connectionChecked) {
            Update-XdrConnectionSettings
            $connectionChecked = $true
        }

        $body = @{
            session_id = $SessionId
        } | ConvertTo-Json -Depth 10

        try {
            $Uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/liveResponseApi/close_session?useV2Api=false&useV3Api=true"
            Write-Verbose "Closing Live Response session $SessionId"
            $result = Invoke-XdrPortalWriteRequest -Uri $Uri -Method Post -Body $body -WebSession $script:session -Headers $script:headers

            # Clear script-scoped session if it matches
            $activeSession = $ExecutionContext.SessionState.PSVariable.GetValue('script:LiveResponseSession')
            if ($activeSession -and $activeSession.SessionId -eq $SessionId) {
                $script:LiveResponseSession = $null
            }

            Write-Host "Live Response session closed." -ForegroundColor Yellow
            return $result
        } catch {
            Write-Error "Failed to close Live Response session: $_"
        }
    }

    end {
    }
}
