<#
    .NOTES
        The original test this is based upon was written by June Blender.
		After several rounds of modifications it stands now as it is, but the honor remains hers.

		Thank you June, for all you have done!

    .DESCRIPTION
		This test evaluates the help for all commands in a module.

	.PARAMETER SkipTest
		Disables this test.
	
	.PARAMETER ModuleName
		Name of the module to be tested.
		The module must already be imported

	.PARAMETER ExceptionsFile
		File in which exceptions and adjustments are configured.
		In it there should be two arrays and a hashtable defined:
			$global:FunctionHelpTestExceptions
			$global:HelpTestEnumeratedArrays
			$global:HelpTestSkipParameterType
		These can be used to tweak the tests slightly in cases of need.
		See the example file for explanations on each of these usage and effect.
#>
[CmdletBinding()]
param (
	[switch]
	$SkipTest,
	
	[string]
	$ModuleName = "XDRInternals",
	
	[string]
	$ExceptionsFile = "$global:testroot\general\Help.Exceptions.ps1"
)
if ($SkipTest) { return }
. $ExceptionsFile

# The test runner also imports the script module to expose private functions for mocking.
# Use the manifest to select every public cmdlet, regardless of the source file layout.
$module = Get-Module -Name $ModuleName
$manifestPath = Join-Path $module.ModuleBase "$ModuleName.psd1"
$publicNames = (Import-PowerShellDataFile -LiteralPath $manifestPath).FunctionsToExport
$commands = Get-Command -Module $ModuleName -Name $publicNames -CommandType Function -ErrorAction Stop

## When testing help, remember that help is cached at the beginning of each session.
## To test, restart session.


foreach ($command in $commands) {
	$commandName = $command.Name
    
	# Skip all functions that are on the exclusions list
	if ($global:FunctionHelpTestExceptions -contains $commandName) { continue }
    
	# The module-qualified command fails on Microsoft.PowerShell.Archive cmdlets
	$Help = Get-Help $commandName -ErrorAction SilentlyContinue
	
	Describe "Test help for $commandName" {
        
		# If help is not found, synopsis in auto-generated help is the syntax diagram
		It "should not be auto-generated" -TestCases @{ Help = $Help } {
			$Help.Synopsis | Should -Not -BeLike '*`[`<CommonParameters`>`]*'
		}
        
		# Should be a description for every function
		It "gets description for $commandName" -TestCases @{ Help = $Help } {
			$Help.Description | Should -Not -BeNullOrEmpty
		}
        
		# Should be at least one example
		It "gets example code from $commandName" -TestCases @{ Help = $Help } {
			($Help.Examples.Example | Select-Object -First 1).Code | Should -Not -BeNullOrEmpty
		}
       
		Context "Test parameter help for $commandName" {
            
			$common = 'Debug', 'ErrorAction', 'ErrorVariable', 'InformationAction', 'InformationVariable', 'OutBuffer', 'OutVariable', 'PipelineVariable', 'Verbose', 'WarningAction', 'WarningVariable', 'ProgressAction'
            
			$parameters = $command.ParameterSets.Parameters | Sort-Object -Property Name -Unique | Where-Object Name -NotIn $common
			$parameterNames = $parameters.Name
			$HelpParameterNames = $Help.Parameters.Parameter.Name | Sort-Object -Unique
			# Help syntax items omit set names. Match each set by its non-common parameters.
			$syntaxByParameters = @{}
			foreach ($syntax in $Help.Syntax.SyntaxItem) {
				$signature = ($syntax.Parameter.Name | Where-Object { $_ -notin $common } | Sort-Object) -join ','
				$syntaxByParameters[$signature] = $syntax
			}
			$syntaxBySet = @{}
			foreach ($set in $command.ParameterSets) {
				$signature = ($set.Parameters.Name | Where-Object { $_ -notin $common } | Sort-Object) -join ','
				$syntaxBySet[$set.Name] = $syntaxByParameters[$signature]
			}
			foreach ($parameter in $parameters) {
				$parameterName = $parameter.Name
				$parameterHelp = $Help.parameters.parameter | Where-Object Name -EQ $parameterName
			
				# Should be a description for every parameter
				It "gets help for parameter: $parameterName : in $commandName" -TestCases @{ parameterHelp = $parameterHelp } {
					$parameterHelp.Description.Text | Should -Not -BeNullOrEmpty
				}
                
				$requirements = foreach ($set in $command.ParameterSets) {
					$setParameter = $set.Parameters | Where-Object Name -EQ $parameterName
					if ($null -eq $setParameter) { continue }
					$syntaxParameter = $syntaxBySet[$set.Name].Parameter | Where-Object Name -EQ $parameterName
					@{ Set = $set.Name; Expected = $setParameter.IsMandatory.ToString(); Actual = $syntaxParameter.Required }
				}
				It "help syntax for $parameterName in $commandName has correct Mandatory values" -TestCases @{ Requirements = $requirements } {
					foreach ($requirement in $Requirements) {
						$requirement.Actual | Should -Be $requirement.Expected -Because "of parameter set $($requirement.Set)"
					}
				}
                
				if ($HelpTestSkipParameterType[$commandName] -contains $parameterName) { continue }
                
				$codeType = $parameter.ParameterType.Name
                
				if ($parameter.ParameterType.IsEnum) {
					# Enumerations often have issues with the typename not being reliably available
					$names = $parameter.ParameterType::GetNames($parameter.ParameterType)
					# Parameter type in Help should match code
					It "help for $commandName has correct parameter type for $parameterName" -TestCases @{ parameterHelp = $parameterHelp; names = $names } {
						$parameterHelp.parameterValueGroup.parameterValue | Should -Be $names
					}
				} elseif ($parameter.ParameterType.FullName -in $HelpTestEnumeratedArrays) {
					# Enumerations often have issues with the typename not being reliably available
					$names = [Enum]::GetNames($parameter.ParameterType.DeclaredMembers[0].ReturnType)
					It "help for $commandName has correct parameter type for $parameterName" -TestCases @{ parameterHelp = $parameterHelp; names = $names } {
						$parameterHelp.parameterValueGroup.parameterValue | Should -Be $names
					}
				} else {
					# To avoid calling Trim method on a null object.
					$helpType = if ($parameterHelp.parameterValue) { $parameterHelp.parameterValue.Trim() }
					# Parameter type in Help should match code
					It "help for $commandName has correct parameter type for $parameterName" -TestCases @{ helpType = $helpType; codeType = $codeType } {
						$helpType | Should -Be $codeType
					}
				}
			}
			foreach ($helpParm in $HelpParameterNames) {
				# Shouldn't find extra parameters in help.
				It "finds help parameter in code: $helpParm" -TestCases @{ helpParm = $helpParm; parameterNames = $parameterNames } {
					$helpParm -in $parameterNames | Should -Be $true
				}
			}
		}
	}
}