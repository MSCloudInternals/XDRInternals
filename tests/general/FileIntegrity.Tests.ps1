$moduleRoot = (Resolve-Path "$global:testroot\..").Path

. "$global:testroot\general\FileIntegrity.Exceptions.ps1"

Describe "Verifying integrity of module files" {
	BeforeAll {
		function Get-FileEncoding
		{
		<#
			.SYNOPSIS
				Tests a file for encoding.
			
			.DESCRIPTION
				Tests a file for encoding.
			
			.PARAMETER Path
				The file to test
		#>
			[CmdletBinding()]
			Param (
				[Parameter(Mandatory = $True, ValueFromPipelineByPropertyName = $True)]
				[Alias('FullName')]
				[string]
				$Path
			)
			
			if ($PSVersionTable.PSVersion.Major -lt 6)
			{
				[byte[]]$byte = get-content -Encoding byte -ReadCount 4 -TotalCount 4 -Path $Path
			}
			else
			{
				[byte[]]$byte = Get-Content -AsByteStream -ReadCount 4 -TotalCount 4 -Path $Path
			}
			
			if ($byte[0] -eq 0xef -and $byte[1] -eq 0xbb -and $byte[2] -eq 0xbf) { 'UTF8 BOM' }
			elseif ($byte[0] -eq 0xfe -and $byte[1] -eq 0xff) { 'Unicode' }
			elseif ($byte[0] -eq 0 -and $byte[1] -eq 0 -and $byte[2] -eq 0xfe -and $byte[3] -eq 0xff) { 'UTF32' }
			elseif ($byte[0] -eq 0x2b -and $byte[1] -eq 0x2f -and $byte[2] -eq 0x76) { 'UTF7' }
			else { 'Unknown' }
		}
	}

	$forbidden = $global:BannedCommands
	# Scan literal command targets once during discovery. Never resolve or run computed names.
	function Get-BannedCommandIndex($Ast, $Forbidden) {
		$lines = @{}
		foreach ($call in $Ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true)) {
			$target = $call.CommandElements[0]
			while ($target -is [System.Management.Automation.Language.ParenExpressionAst] -and
				$target.Pipeline -is [System.Management.Automation.Language.PipelineAst]) {
				$target = $target.Pipeline.GetPureExpression()
			}
			if ($target -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { continue }

			# Accept Module\Command and Module\Version\Command. Keep explicit paths intact.
			$parts = $target.Value.Split('\')
			if ($parts.Count -gt 1) {
				if ($parts[0] -in '', '.', '..', '~' -or $parts[0] -match '[:/]') { continue }
				if ($parts.Count -gt 3 -or ($parts.Count -eq 3 -and -not ($parts[1] -as [version]))) { continue }
			}
			$name = $parts[-1]
			if ($name -in $Forbidden) {
				$lines[$name] += @($target.Extent.StartLineNumber)
			}
		}
		$lines
	}

	Context 'Command detection' {
		foreach ($case in @(
			@{ Name = 'direct and nested calls'; Source = "Write-Output 1`nfunction F { & { Write-Output 2 } }"; Lines = '1,2' }
			@{ Name = 'module-qualified call'; Source = 'Microsoft.PowerShell.Utility\Write-Output 1'; Lines = '1' }
			@{ Name = 'version-qualified call'; Source = 'Microsoft.PowerShell.Utility\7.0.0.0\Write-Output 1'; Lines = '1' }
			@{ Name = 'module name with spaces'; Source = "& 'Team Tools\Write-Output' 1"; Lines = '1' }
			@{ Name = 'quoted call'; Source = "& 'Write-Output' 1"; Lines = '1' }
			@{ Name = 'mixed case and qualification'; Source = '& "Microsoft.PowerShell.Utility\wRiTe-OuTpUt" 1'; Lines = '1' }
			@{ Name = 'parenthesized literal'; Source = "& ('Write-Output') 1"; Lines = '1' }
			@{ Name = 'argument'; Source = 'Write-Verbose Write-Output'; Lines = '' }
			@{ Name = 'declaration'; Source = 'function Write-Output { 1 }'; Lines = '' }
			@{ Name = 'string and comment'; Source = '"Write-Output" # Write-Output'; Lines = '' }
			@{ Name = 'computed target'; Source = '& $command Write-Output'; Lines = '' }
			@{ Name = 'directory path'; Source = '& "Tools\bin\Write-Output" 1'; Lines = '' }
			@{ Name = 'drive path'; Source = '& "C:\Write-Output" 1'; Lines = '' }
			@{ Name = 'home path'; Source = "& '~\Write-Output' 1"; Lines = '' }
			@{ Name = 'home path with numeric directory'; Source = "& ('~\1.2\Write-Output') 1"; Lines = '' }
			@{ Name = 'relative path'; Source = '& ".\Write-Output" 1'; Lines = '' }
		)) {
			$errors = $null
			$ast = [System.Management.Automation.Language.Parser]::ParseInput($case.Source, [ref]$null, [ref]$errors)
			if ($errors) { throw "Invalid command detection example: $($case.Name)" }
			$lines = Get-BannedCommandIndex $ast $forbidden
			It "reports the expected call lines for $($case.Name)" -TestCases @{ actual = $lines['Write-Output']; expected = $case.Lines } {
				($actual -join ',') | Should -BeExactly $expected
			}
		}
	}

	Context "Validating PS1 Script files" {
		$allFiles = Get-ChildItem -Path $moduleRoot -Recurse | Where-Object Name -like "*.ps1" | Where-Object FullName -NotLike "$moduleRoot\tests\*"
		
		foreach ($file in $allFiles)
		{
			$name = $file.FullName.Replace("$moduleRoot\", '')
			
			It "[$name] Should have UTF8 encoding with Byte Order Mark" -TestCases @{ file = $file } {
				Get-FileEncoding -Path $file.FullName | Should -Be 'UTF8 BOM'
			}
			
			It "[$name] Should have no trailing space" -TestCases @{ file = $file } {
				($file | Select-String "\s$" | Where-Object { $_.Line.Trim().Length -gt 0}).LineNumber | Should -BeNullOrEmpty
			}
			
			$parseErrors = $null
			$ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$parseErrors)
			$lines = Get-BannedCommandIndex $ast $forbidden
			
			It "[$name] Should have no syntax errors" -TestCases @{ parseErrors = $parseErrors } {
				$parseErrors | Should -BeNullOrEmpty
			}
			
			foreach ($command in $forbidden)
			{
				if ($global:MayContainCommand["$command"] -notcontains $file.Name)
				{
					It "[$name] Should not use $command" -TestCases @{ callLines = $lines[$command] } {
						$callLines | Should -BeNullOrEmpty -Because 'matching line numbers indicate a forbidden invocation'
					}
				}
			}
		}
	}
	
	Context "Validating help.txt help files" {
		$allFiles = Get-ChildItem -Path $moduleRoot -Recurse | Where-Object Name -like "*.help.txt" | Where-Object FullName -NotLike "$moduleRoot\tests\*"
		
		foreach ($file in $allFiles)
		{
			$name = $file.FullName.Replace("$moduleRoot\", '')
			
			It "[$name] Should have UTF8 encoding" -TestCases @{ file = $file } {
				Get-FileEncoding -Path $file.FullName | Should -Be 'UTF8 BOM'
			}
			
			It "[$name] Should have no trailing space" -TestCases @{ file = $file } {
				($file | Select-String "\s$" | Where-Object { $_.Line.Trim().Length -gt 0 } | Measure-Object).Count | Should -Be 0
			}
		}
	}
}