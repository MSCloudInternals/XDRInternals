function Get-XdrEndpointDeviceLiveResponseLibraryFile {
    <#
    .SYNOPSIS
        Downloads a file from the Live Response library.

    .DESCRIPTION
        Retrieves the content of a specific file from the Microsoft Defender XDR Live Response library.
        Accepts pipeline input from Get-XdrEndpointDeviceLiveResponseLibrary.
        With -OutputPath, saves the downloaded bytes directly. Without -OutputPath,
        returns text decoded as UTF-8 or using the encoding indicated by a byte-order mark.

    .PARAMETER FileName
        The name of the file to download from the library (e.g. 'PasskeyLogin.ps1').
        Accepts ValueFromPipelineByPropertyName, so objects from Get-XdrEndpointDeviceLiveResponseLibrary
        pipe directly using the file_name property.

    .PARAMETER OutputPath
        Optional filesystem path to save the original file bytes. Omit it to return text.

    .EXAMPLE
        Get-XdrEndpointDeviceLiveResponseLibraryFile -FileName 'PasskeyLogin.ps1'
        Returns the content of PasskeyLogin.ps1 as a string.

    .EXAMPLE
        Get-XdrEndpointDeviceLiveResponseLibraryFile -FileName 'PasskeyLogin.ps1' -OutputPath 'C:\Temp\PasskeyLogin.ps1'
        Downloads and saves the file to disk.

    .EXAMPLE
        Get-XdrEndpointDeviceLiveResponseLibrary | Where-Object file_name -eq 'PasskeyLogin.ps1' | Get-XdrEndpointDeviceLiveResponseLibraryFile
        Downloads a library file using pipeline input.

    .OUTPUTS
        System.String
        Returns the file content as a string when no OutputPath is specified.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('file_name')]
        [string]$FileName,

        [Parameter()]
        [string]$OutputPath
    )

    begin {
        Update-XdrConnectionSettings
    }

    process {
        try {
            $Uri = "$(Get-XdrPortalBaseUrl)/apiproxy/mtp/liveResponseApi/library/download_file?file_name=$([System.Uri]::EscapeDataString($FileName))"
            Write-Verbose "Downloading '$FileName' from Live Response library"
            $response = Invoke-XdrPortalRequest -Uri $Uri -Method Get -RawResponse -WebSession $script:session -Headers $script:headers -ErrorAction Stop
            if ($OutputPath) {
                $provider = $drive = $null
                $destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
                    $OutputPath, [ref]$provider, [ref]$drive
                )
                if ($provider.Name -ne 'FileSystem') {
                    throw 'OutputPath must be a filesystem path.'
                }
                [System.IO.File]::WriteAllBytes($destination, $response.RawContentStream.ToArray())
                Write-Verbose "Saved '$FileName' to '$OutputPath'"
            } else {
                $response.RawContentStream.Position = 0
                $reader = [System.IO.StreamReader]::new($response.RawContentStream, [System.Text.Encoding]::UTF8, $true)
                try {
                    return $reader.ReadToEnd()
                } finally {
                    $reader.Dispose()
                }
            }
        } catch {
            Write-Error "Failed to download '$FileName' from Live Response library: $_"
        }
    }

    end {
    }
}
