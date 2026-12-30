# Use the real snapshot and routing checks with an isolated session for each example.
function Initialize-XdrSettingsFixture {
    Mock Update-XdrConnectionSettings {} -ModuleName XDRInternals
    & (Get-Module XDRInternals) {
        $variables = $ExecutionContext.SessionState.PSVariable
        $saved = foreach ($name in 'session', 'headers', 'XdrBaseUrl', 'XdrConnection', 'XdrRetainedBrowserProfilePath', 'XdrCacheStore', 'XdrCacheRevocations') {
            $path = "script:$name"
            @{ Path = $path; Exists = $null -ne $variables.Get($path); Value = $variables.GetValue($path) }
            $variables.Set($path, $null)
        }
        $script:XdrCacheStore = @{}
        $script:XdrCacheRevocations = @{}
        $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
        $script:headers = @{ 'x-tid' = 'tenant-a'; 'tenant-id' = 'tenant-a' }
        @{ Saved = $saved; Session = $script:session; Headers = $script:headers }
    }
}

function Restore-XdrSettingsFixture {
    param($Fixture)
    & (Get-Module XDRInternals) {
        param($Saved)
        $variables = $ExecutionContext.SessionState.PSVariable
        foreach ($item in $Saved) {
            if ($item.Exists) { $variables.Set($item.Path, $item.Value) }
            else { $variables.Remove($item.Path) }
        }
    } $Fixture.Saved
}
