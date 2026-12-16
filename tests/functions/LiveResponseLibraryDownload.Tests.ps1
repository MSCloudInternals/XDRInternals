Describe 'Live Response library downloads' {
    InModuleScope XDRInternals {
        BeforeEach {
            Mock Update-XdrConnectionSettings {}
            Mock Invoke-WebRequest {
                [pscustomobject]@{
                    Headers = @{ 'Content-Type' = 'application/octet-stream' }
                    RawContentStream = [IO.MemoryStream]::new($bytes)
                }
            }
        }

        It 'preserves <Name> byte for byte on disk' -ForEach @(
            @{ Name = 'base64-looking script'; Bytes = [Text.Encoding]::ASCII.GetBytes('exit') }
            @{ Name = 'literal base64'; Bytes = [Text.Encoding]::ASCII.GetBytes("ZXhpdA==`r`n") }
            @{ Name = 'line endings and trailing whitespace'; Bytes = [Text.Encoding]::ASCII.GetBytes(" x `r`ny`n") }
            @{ Name = 'UTF-8 text'; Bytes = [Text.Encoding]::UTF8.GetBytes('Write-Output café') }
            @{ Name = 'UTF-8 BOM'; Bytes = [byte[]]([Text.Encoding]::UTF8.GetPreamble() + [Text.Encoding]::UTF8.GetBytes('café')) }
            @{ Name = 'UTF-16 LE'; Bytes = [byte[]]([Text.Encoding]::Unicode.GetPreamble() + [Text.Encoding]::Unicode.GetBytes('café')) }
            @{ Name = 'binary'; Bytes = [byte[]](0, 255, 254, 128, 4, 0, 17) }
            @{ Name = 'empty file'; Bytes = [byte[]]@() }
        ) {
            $destination = Join-Path $TestDrive 'output.bin'
            $output = @(Get-XdrEndpointDeviceLiveResponseLibraryFile -FileName 'fixture.ps1' -OutputPath $destination -ErrorAction Stop)
            $output | Should -HaveCount 0
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($destination)) | Should -BeExactly ([Convert]::ToBase64String($bytes))
        }

        It 'returns UTF-8 text without interpreting base64-looking characters' {
            $bytes = [Text.Encoding]::UTF8.GetBytes('exit')
            Get-XdrEndpointDeviceLiveResponseLibraryFile -FileName 'fixture.ps1' | Should -BeExactly 'exit'
        }

        It 'decodes BOM-marked text without returning the BOM' {
            $bytes = [byte[]]([Text.Encoding]::Unicode.GetPreamble() + [Text.Encoding]::Unicode.GetBytes("café`r`n"))
            Get-XdrEndpointDeviceLiveResponseLibraryFile -FileName 'fixture.ps1' | Should -BeExactly "café`r`n"
        }

        It 'uses the pipeline file name and resolves a relative PowerShell output path' {
            $bytes = [Text.Encoding]::ASCII.GetBytes('exit')
            Push-Location $TestDrive
            try {
                [pscustomobject]@{ file_name = 'test name+%.ps1' } |
                    Get-XdrEndpointDeviceLiveResponseLibraryFile -OutputPath '.\saved.ps1' -ErrorAction Stop
                [IO.File]::ReadAllText((Join-Path $TestDrive 'saved.ps1')) | Should -BeExactly 'exit'
            } finally {
                Pop-Location
            }
            Should -Invoke Invoke-WebRequest -Exactly -Times 1 -ParameterFilter {
                $Uri.AbsoluteUri -clike '*file_name=test%20name%2B%25.ps1'
            }
        }

        It 'keeps an existing file intact when the request fails' {
            $destination = Join-Path $TestDrive 'existing.ps1'
            [IO.File]::WriteAllText($destination, 'original')
            Mock Invoke-WebRequest { throw 'Fixture download failure' }
            {
                Get-XdrEndpointDeviceLiveResponseLibraryFile -FileName 'fixture.ps1' -OutputPath $destination -ErrorAction Stop
            } | Should -Throw '*Fixture download failure*'
            [IO.File]::ReadAllText($destination) | Should -BeExactly 'original'
        }
    }
}
